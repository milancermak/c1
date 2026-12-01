//! Single-owner project authority (`c1_authority`), exclusive PID lock reclamation (`ProjectLock`),
//! and atomic WAL-consistent SQLite snapshot capture/staging.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c1_proto::core::{AuthorityRecord, AuthorityState, MovedTarget, ProjectSummary};
use ring::digest::{SHA256, digest as sha256_digest};
use rpi_durable::{SqliteOpenOptions, SqliteStorage};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use rustix::io::Errno;
use rustix::process::{Pid, test_kill_process};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const CREATE_AUTHORITY_SQL: &str = "
CREATE TABLE IF NOT EXISTS c1_authority (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    project_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'freezing', 'fenced', 'staging')),
    epoch INTEGER NOT NULL,
    owner_id TEXT NOT NULL,
    moved_to_owner_id TEXT,
    moved_to_socket TEXT,
    moved_to_epoch INTEGER,
    updated_at_ms INTEGER NOT NULL
);";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn state_to_sql(state: &AuthorityState) -> &'static str {
    match state {
        AuthorityState::Active => "active",
        AuthorityState::Freezing => "freezing",
        AuthorityState::Fenced => "fenced",
        AuthorityState::Staging => "staging",
    }
}

fn sql_to_state(raw: &str) -> Result<AuthorityState, String> {
    match raw {
        "active" => Ok(AuthorityState::Active),
        "freezing" => Ok(AuthorityState::Freezing),
        "fenced" => Ok(AuthorityState::Fenced),
        "staging" => Ok(AuthorityState::Staging),
        other => Err(format!("invalid c1_authority state {other:?}")),
    }
}

pub fn project_db_path(data_dir: &Path, project_id: &str) -> PathBuf {
    data_dir
        .join("projects")
        .join(project_id)
        .join("project.sqlite")
}

pub fn project_lock_path(data_dir: &Path, project_id: &str) -> PathBuf {
    data_dir
        .join("projects")
        .join(project_id)
        .join("project.lock")
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(sha256_digest(&SHA256, data).as_ref())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotBytes {
    pub bytes: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateAuthorityOptions {
    pub epoch: Option<u64>,
    pub owner_id: Option<String>,
    pub moved_to: Option<MovedTarget>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LockFilePayload {
    pid: u32,
    owner_id: String,
    acquired_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InspectLockPayload {
    #[serde(default)]
    pid: Option<i64>,
    #[serde(default)]
    owner_id: Option<String>,
}

fn is_pid_alive(raw_pid: i64) -> bool {
    let Ok(pid_i32) = i32::try_from(raw_pid) else {
        return false;
    };
    if pid_i32 <= 0 {
        return false;
    }
    let Some(pid) = Pid::from_raw(pid_i32) else {
        return false;
    };
    match test_kill_process(pid) {
        Ok(()) | Err(Errno::PERM) => true,
        Err(_) => false,
    }
}

/// Exclusive per-project `0600` lock file (`O_CREAT | O_EXCL`) with `kill(pid, 0)` stale-PID reclamation.
#[derive(Debug)]
pub struct ProjectLock {
    path: PathBuf,
    held: bool,
}

impl ProjectLock {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            held: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_held(&self) -> bool {
        self.held
    }

    pub fn acquire(&mut self, owner_id: &str) -> Result<(), String> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create project lock directory {}: {e}",
                    parent.display()
                )
            })?;
        }

        let current_pid = std::process::id();
        for _attempt in 0..2 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&self.path)
            {
                Ok(mut file) => {
                    let payload = LockFilePayload {
                        pid: current_pid,
                        owner_id: owner_id.to_owned(),
                        acquired_at_ms: now_unix_ms(),
                    };
                    let encoded = serde_json::to_vec(&payload)
                        .map_err(|e| format!("failed to serialize lock payload: {e}"))?;
                    if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
                        drop(file);
                        let _ = std::fs::remove_file(&self.path);
                        return Err(format!(
                            "failed to write project lock {}: {err}",
                            self.path.display()
                        ));
                    }
                    self.held = true;
                    return Ok(());
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Ok(raw_text) = std::fs::read_to_string(&self.path)
                        && let Ok(existing) = serde_json::from_str::<InspectLockPayload>(&raw_text)
                        && let Some(holder_pid) = existing.pid
                        && holder_pid != i64::from(current_pid)
                        && is_pid_alive(holder_pid)
                    {
                        let holder_owner =
                            existing.owner_id.unwrap_or_else(|| "unknown".to_owned());
                        return Err(format!(
                            "Project lock {} is held by live process {holder_pid} ({holder_owner})",
                            self.path.display()
                        ));
                    }
                    let _ = std::fs::remove_file(&self.path);
                }
                Err(err) => {
                    return Err(format!(
                        "failed to open project lock {}: {err}",
                        self.path.display()
                    ));
                }
            }
        }

        Err(format!(
            "Failed to acquire exclusive project lock {}",
            self.path.display()
        ))
    }

    pub fn release(&mut self) {
        if !self.held {
            return;
        }
        self.held = false;
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        self.release();
    }
}

struct RawAuthorityRow {
    project_id: String,
    state_raw: String,
    epoch: i64,
    owner_id: String,
    moved_to_owner_id: Option<String>,
    moved_to_socket: Option<String>,
    moved_to_epoch: Option<i64>,
    updated_at_ms: i64,
}

fn decode_authority_row(row: RawAuthorityRow) -> Result<AuthorityRecord, String> {
    let state = sql_to_state(&row.state_raw)?;
    let moved_to = match (
        row.moved_to_owner_id,
        row.moved_to_socket,
        row.moved_to_epoch,
    ) {
        (Some(owner_id), Some(socket), Some(epoch_raw)) => Some(MovedTarget {
            owner_id,
            socket,
            epoch: u64::try_from(epoch_raw).unwrap_or(0),
        }),
        _ => None,
    };
    Ok(AuthorityRecord {
        project_id: row.project_id,
        state,
        epoch: u64::try_from(row.epoch).unwrap_or(0),
        owner_id: row.owner_id,
        moved_to,
        updated_at_ms: u64::try_from(row.updated_at_ms).unwrap_or(0),
    })
}

fn query_singleton_authority(conn: &Connection) -> Result<Option<AuthorityRecord>, String> {
    let raw = conn
        .query_row(
            "SELECT project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms
             FROM c1_authority WHERE singleton = 1",
            [],
            |row| {
                Ok(RawAuthorityRow {
                    project_id: row.get(0)?,
                    state_raw: row.get(1)?,
                    epoch: row.get(2)?,
                    owner_id: row.get(3)?,
                    moved_to_owner_id: row.get(4)?,
                    moved_to_socket: row.get(5)?,
                    moved_to_epoch: row.get(6)?,
                    updated_at_ms: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(|e| format!("failed to query c1_authority: {e}"))?;

    raw.map(decode_authority_row).transpose()
}

#[allow(clippy::disallowed_methods)]
fn open_rw_conn(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create project db dir {}: {e}", parent.display()))?;
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("failed to open {}: {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_millis(5_000))
        .map_err(|e| format!("failed to set busy_timeout: {e}"))?;
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
        .map_err(|e| format!("failed to configure WAL/FULL pragmas: {e}"))?;
    Ok(conn)
}

pub fn ensure_authority_table(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(CREATE_AUTHORITY_SQL)
        .map_err(|e| format!("failed to create c1_authority table: {e}"))
}

/// Opens `project.sqlite` as a hardened `rpi_durable::SqliteStorage` (`WAL` + `synchronous = FULL`).
pub async fn open_hardened_project_storage(
    db_path: &Path,
    read_only: bool,
) -> Result<SqliteStorage, String> {
    if !read_only {
        let conn = open_rw_conn(db_path)?;
        ensure_authority_table(&conn)?;
    }
    let path_str = db_path
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 project db path: {}", db_path.display()))?;
    SqliteStorage::open_with_options(
        path_str,
        SqliteOpenOptions {
            read_only,
            ..SqliteOpenOptions::default()
        },
    )
    .await
    .map_err(|e| e.to_string())
}

#[allow(clippy::disallowed_methods)]
pub fn read_authority_sync(db_path: &Path) -> Result<Option<AuthorityRecord>, String> {
    if !db_path.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("failed to open {} read-only: {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_millis(5_000))
        .map_err(|e| format!("failed to set busy_timeout: {e}"))?;

    let has_table: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'c1_authority'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("failed to inspect sqlite_master: {e}"))?;
    if has_table.is_none() {
        return Ok(None);
    }
    query_singleton_authority(&conn)
}

pub fn init_or_read_authority_sync(
    db_path: &Path,
    project_id: &str,
    owner_id: &str,
    initial_epoch: u64,
) -> Result<AuthorityRecord, String> {
    let conn = open_rw_conn(db_path)?;
    ensure_authority_table(&conn)?;
    if let Some(existing) = query_singleton_authority(&conn)? {
        return Ok(existing);
    }
    let now = now_unix_ms();
    let epoch_i64 = i64::try_from(initial_epoch).unwrap_or(i64::MAX);
    let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
    conn.execute(
        "INSERT INTO c1_authority (singleton, project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms)
         VALUES (1, ?1, 'active', ?2, ?3, NULL, NULL, NULL, ?4)",
        params![project_id, epoch_i64, owner_id, now_i64],
    )
    .map_err(|e| format!("failed to insert initial c1_authority row: {e}"))?;

    Ok(AuthorityRecord {
        project_id: project_id.to_owned(),
        state: AuthorityState::Active,
        epoch: initial_epoch,
        owner_id: owner_id.to_owned(),
        moved_to: None,
        updated_at_ms: now,
    })
}

pub fn update_authority_sync(
    db_path: &Path,
    state: AuthorityState,
    options: Option<UpdateAuthorityOptions>,
) -> Result<AuthorityRecord, String> {
    let conn = open_rw_conn(db_path)?;
    ensure_authority_table(&conn)?;
    let current = query_singleton_authority(&conn)?
        .ok_or_else(|| format!("Missing c1_authority row in {}", db_path.display()))?;

    let opts = options.unwrap_or_default();
    let next_epoch = opts.epoch.unwrap_or(current.epoch);
    let next_owner = opts.owner_id.unwrap_or(current.owner_id);
    // Only `Fenced` rows retain a prior `moved_to` redirect when omitted; transitioning back to
    // `Active`, `Freezing`, or `Staging` (e.g. `project.takeover`) must clear stale redirects.
    let next_moved = match state {
        AuthorityState::Fenced => opts.moved_to.or(current.moved_to),
        AuthorityState::Active | AuthorityState::Freezing | AuthorityState::Staging => opts.moved_to,
    };
    let moved_owner = next_moved.as_ref().map(|m| m.owner_id.clone());
    let moved_socket = next_moved.as_ref().map(|m| m.socket.clone());
    let moved_epoch = next_moved
        .as_ref()
        .map(|m| i64::try_from(m.epoch).unwrap_or(i64::MAX));

    let now = now_unix_ms();
    let epoch_i64 = i64::try_from(next_epoch).unwrap_or(i64::MAX);
    let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);

    conn.execute(
        "UPDATE c1_authority
         SET state = ?1, epoch = ?2, owner_id = ?3, moved_to_owner_id = ?4, moved_to_socket = ?5, moved_to_epoch = ?6, updated_at_ms = ?7
         WHERE singleton = 1",
        params![
            state_to_sql(&state),
            epoch_i64,
            next_owner,
            moved_owner,
            moved_socket,
            moved_epoch,
            now_i64,
        ],
    )
    .map_err(|e| format!("failed to update c1_authority: {e}"))?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|e| format!("failed to checkpoint WAL after authority update: {e}"))?;

    query_singleton_authority(&conn)?
        .ok_or_else(|| "Failed to read updated c1_authority row".to_owned())
}

pub fn checkpoint_and_read_snapshot_sync(db_path: &Path) -> Result<SnapshotBytes, String> {
    let conn = open_rw_conn(db_path)?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .map_err(|e| format!("failed to checkpoint WAL for snapshot: {e}"))?;
    drop(conn);

    let bytes = std::fs::read(db_path)
        .map_err(|e| format!("failed to read snapshot {}: {e}", db_path.display()))?;
    let sha256 = sha256_bytes(&bytes);
    Ok(SnapshotBytes { bytes, sha256 })
}

/// Produces an atomic, transactionally consistent single-file snapshot of a live WAL-mode SQLite
/// database (including FTS5 tables) via `VACUUM INTO ?` without fencing the active primary writer.
pub fn read_live_snapshot_copy_sync(db_path: &Path) -> Result<SnapshotBytes, String> {
    let temp_copy = PathBuf::from(format!(
        "{}.standby-snap-{}-{}",
        db_path.display(),
        std::process::id(),
        Uuid::now_v7().simple()
    ));
    if temp_copy.exists() {
        let _ = std::fs::remove_file(&temp_copy);
    }
    let temp_str = temp_copy
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 temp snapshot path: {}", temp_copy.display()))?
        .to_owned();

    #[allow(clippy::disallowed_methods)]
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("failed to open {} for VACUUM INTO: {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_millis(5_000))
        .map_err(|e| format!("failed to set busy_timeout: {e}"))?;

    let vacuum_res = conn.execute("VACUUM INTO ?1", params![temp_str]);
    drop(conn);
    if let Err(err) = vacuum_res {
        let _ = std::fs::remove_file(&temp_copy);
        return Err(format!(
            "VACUUM INTO failed for {}: {err}",
            db_path.display()
        ));
    }

    let read_res = std::fs::read(&temp_copy);
    let _ = std::fs::remove_file(&temp_copy);
    let bytes = read_res
        .map_err(|e| format!("failed to read live snapshot {}: {e}", temp_copy.display()))?;
    let sha256 = sha256_bytes(&bytes);
    Ok(SnapshotBytes { bytes, sha256 })
}

pub fn stage_snapshot_sync(
    db_path: &Path,
    project_id: &str,
    new_epoch: u64,
    target_owner_id: &str,
    bytes: &[u8],
    expected_sha256: &str,
) -> Result<AuthorityRecord, String> {
    let actual_sha = sha256_bytes(bytes);
    if actual_sha != expected_sha256 {
        return Err(format!(
            "Snapshot SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"
        ));
    }

    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create project dir {}: {e}", parent.display()))?;
    }

    let stage_path = PathBuf::from(format!("{}.staging", db_path.display()));
    if stage_path.exists() {
        let _ = std::fs::remove_file(&stage_path);
    }
    {
        let mut stage_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage_path)
            .map_err(|e| format!("failed to create {}: {e}", stage_path.display()))?;
        stage_file
            .write_all(bytes)
            .and_then(|()| stage_file.sync_all())
            .map_err(|e| {
                let _ = std::fs::remove_file(&stage_path);
                format!("failed to write {}: {e}", stage_path.display())
            })?;
    }

    for suffix in ["-wal", "-shm"] {
        let stage_sidecar = PathBuf::from(format!("{}{suffix}", stage_path.display()));
        if stage_sidecar.exists() {
            let _ = std::fs::remove_file(&stage_sidecar);
        }
    }

    // Validate, stamp, and checkpoint `stage_path` BEFORE touching `db_path` or its WAL/SHM
    // sidecars so corrupt snapshots or mid-stage crashes never damage an existing database.
    let stamp_res: Result<(), String> = (|| {
        let conn = open_rw_conn(&stage_path)?;
        ensure_authority_table(&conn)?;
        let now_i64 = i64::try_from(now_unix_ms()).unwrap_or(i64::MAX);
        let epoch_i64 = i64::try_from(new_epoch).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO c1_authority (singleton, project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms)
             VALUES (1, ?1, 'staging', ?2, ?3, NULL, NULL, NULL, ?4)
             ON CONFLICT(singleton) DO UPDATE SET
               state = 'staging',
               epoch = excluded.epoch,
               owner_id = excluded.owner_id,
               moved_to_owner_id = NULL,
               moved_to_socket = NULL,
               moved_to_epoch = NULL,
               updated_at_ms = excluded.updated_at_ms",
            params![project_id, epoch_i64, target_owner_id, now_i64],
        )
        .map_err(|e| format!("failed to stamp staged c1_authority: {e}"))?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| format!("failed to checkpoint staged snapshot: {e}"))?;
        Ok(())
    })();

    for suffix in ["-wal", "-shm"] {
        let stage_sidecar = PathBuf::from(format!("{}{suffix}", stage_path.display()));
        if stage_sidecar.exists() {
            let _ = std::fs::remove_file(&stage_sidecar);
        }
    }

    if let Err(err) = stamp_res {
        let _ = std::fs::remove_file(&stage_path);
        return Err(err);
    }

    std::fs::File::open(&stage_path)
        .and_then(|f| f.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(&stage_path);
            format!("failed to fsync staged snapshot {}: {e}", stage_path.display())
        })?;

    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if sidecar.exists() {
            let _ = std::fs::remove_file(&sidecar);
        }
    }

    std::fs::rename(&stage_path, db_path).map_err(|e| {
        format!(
            "failed to rename staged snapshot into {}: {e}",
            db_path.display()
        )
    })?;

    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }

    read_authority_sync(db_path)?.ok_or_else(|| "Failed to read staged authority record".to_owned())
}

// ─── Pure Authority State Transitions (Production + Stateright Model #1) ────

/// Deterministic open-slot authority decision derived from on-disk `c1_authority`
/// and optional `profile.sqlite` higher-epoch knowledge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenSlotAuthorityPlan {
    OpenReadOnly(Option<AuthorityRecord>),
    AutoFenceAndOpenReadOnly {
        moved_to: MovedTarget,
        source_epoch: u64,
    },
    PromoteFreezingToActive {
        epoch: u64,
    },
    OpenWritable(AuthorityRecord),
    InitActive {
        epoch: u64,
    },
}

/// Pure single-writer open-slot authority planner.
///
/// Guarantees:
/// - `Fenced` NEVER opens writable.
/// - `Staging` ALWAYS opens read-only (even in `Active` daemon mode; only explicit
///   `move_activate` or confirmed `project.takeover` promotes `Staging -> Active`).
/// - ONLY `Freezing` (guaranteed pre-fence because `move_commit` fsyncs `Fenced`
///   before `transfer.activate` is ever sent) auto-recovers to `Active`.
/// - If `profile.sqlite` already observed a strictly higher epoch owned by another Core,
///   auto-fences on disk before opening read-only.
pub fn plan_open_slot_authority(
    existing: Option<&AuthorityRecord>,
    profile_summary: Option<&ProjectSummary>,
    local_owner_id: &str,
    is_standby_mode: bool,
    force_read_only: bool,
) -> Result<OpenSlotAuthorityPlan, String> {
    if force_read_only {
        return Ok(OpenSlotAuthorityPlan::OpenReadOnly(existing.cloned()));
    }

    if let Some(auth) = existing {
        if let Some(prof) = profile_summary
            && let Some(fenced) = transition_profile_sync_fence(auth, local_owner_id, prof)
            && let Some(moved_to) = fenced.moved_to
        {
            return Ok(OpenSlotAuthorityPlan::AutoFenceAndOpenReadOnly {
                moved_to,
                source_epoch: auth.epoch,
            });
        }

        match auth.state {
            AuthorityState::Fenced | AuthorityState::Staging => {
                Ok(OpenSlotAuthorityPlan::OpenReadOnly(Some(auth.clone())))
            }
            AuthorityState::Freezing => Ok(OpenSlotAuthorityPlan::PromoteFreezingToActive {
                epoch: auth.epoch,
            }),
            AuthorityState::Active => Ok(OpenSlotAuthorityPlan::OpenWritable(auth.clone())),
        }
    } else if is_standby_mode {
        Err("Standby project has no staged snapshot yet".to_owned())
    } else {
        Ok(OpenSlotAuthorityPlan::InitActive { epoch: 1 })
    }
}

/// Pure Phase-1 (`Active -> Freezing`) authority transition.
pub fn transition_move_prepare(
    current: &AuthorityRecord,
    local_owner_id: &str,
) -> Result<AuthorityRecord, String> {
    if current.state != AuthorityState::Active {
        return Err(format!(
            "Cannot prepare move for {}: state is {:?}, expected Active",
            current.project_id, current.state
        ));
    }
    Ok(AuthorityRecord {
        project_id: current.project_id.clone(),
        state: AuthorityState::Freezing,
        epoch: current.epoch,
        owner_id: local_owner_id.to_owned(),
        moved_to: None,
        updated_at_ms: current.updated_at_ms,
    })
}

/// Pure pre-fence rollback (`Freezing -> Active`). Never permits rolling back `Fenced`.
pub fn transition_move_rollback(
    current: &AuthorityRecord,
    local_owner_id: &str,
) -> Result<AuthorityRecord, String> {
    if current.state != AuthorityState::Freezing {
        return Err(format!(
            "Cannot roll back {}: state is {:?}, expected Freezing",
            current.project_id, current.state
        ));
    }
    Ok(AuthorityRecord {
        project_id: current.project_id.clone(),
        state: AuthorityState::Active,
        epoch: current.epoch,
        owner_id: local_owner_id.to_owned(),
        moved_to: None,
        updated_at_ms: current.updated_at_ms,
    })
}

/// Pure Phase-4a source fence (`Freezing -> Fenced` with strictly higher `moved_to.epoch`).
pub fn transition_move_commit_fence(
    current: &AuthorityRecord,
    local_owner_id: &str,
    moved_to: MovedTarget,
) -> Result<AuthorityRecord, String> {
    if current.state != AuthorityState::Freezing {
        return Err(format!(
            "Cannot commit fence for {}: state is {:?}, expected Freezing",
            current.project_id, current.state
        ));
    }
    if moved_to.epoch <= current.epoch {
        return Err(format!(
            "Refusing non-monotonic move fence for {}: target epoch {} <= source epoch {}",
            current.project_id, moved_to.epoch, current.epoch
        ));
    }
    Ok(AuthorityRecord {
        project_id: current.project_id.clone(),
        state: AuthorityState::Fenced,
        epoch: current.epoch,
        owner_id: local_owner_id.to_owned(),
        moved_to: Some(moved_to),
        updated_at_ms: current.updated_at_ms,
    })
}

/// Pure Phase-3 (`MoveStage`) transition on destination Core.
/// Rejects staging over a `Freezing` project or any state that already witnessed `>= new_epoch`.
pub fn transition_move_stage(
    current: Option<&AuthorityRecord>,
    project_id: &str,
    new_epoch: u64,
    target_owner_id: &str,
) -> Result<AuthorityRecord, String> {
    if new_epoch == 0 {
        return Err(format!(
            "Refusing stage for {project_id} with invalid epoch 0"
        ));
    }
    if let Some(existing) = current {
        if existing.state == AuthorityState::Freezing {
            return Err(format!("Project {project_id} is currently freezing"));
        }
        let highest_seen = existing
            .moved_to
            .as_ref()
            .map_or(existing.epoch, |m| existing.epoch.max(m.epoch));
        if existing.state == AuthorityState::Active {
            return Err(format!(
                "Refusing stage over writable active project {project_id} at epoch {}",
                existing.epoch
            ));
        }
        if existing.state == AuthorityState::Fenced && highest_seen >= new_epoch {
            return Err(format!(
                "Refusing stale stage for fenced project {project_id}: highest seen epoch {highest_seen} >= {new_epoch}"
            ));
        }
        if existing.state == AuthorityState::Staging && existing.epoch > new_epoch {
            return Err(format!(
                "Refusing stale stage for staged project {project_id}: staged epoch {} > {new_epoch}",
                existing.epoch
            ));
        }
    }
    Ok(AuthorityRecord {
        project_id: project_id.to_owned(),
        state: AuthorityState::Staging,
        epoch: new_epoch,
        owner_id: target_owner_id.to_owned(),
        moved_to: None,
        updated_at_ms: 0,
    })
}

/// Pure Phase-4b (`Staging -> Active`) destination activation at exact `expected_epoch`.
/// Permits idempotent retry if already `Active` at `expected_epoch` for `local_owner_id`.
pub fn transition_move_activate(
    current: Option<&AuthorityRecord>,
    expected_epoch: u64,
    local_owner_id: &str,
) -> Result<AuthorityRecord, String> {
    let Some(existing) = current else {
        return Err("No staged database found to activate".to_owned());
    };
    if existing.epoch != expected_epoch {
        return Err(format!(
            "Staged epoch mismatch for {}: expected {expected_epoch}, found {}",
            existing.project_id, existing.epoch
        ));
    }
    match &existing.state {
        AuthorityState::Staging => Ok(AuthorityRecord {
            project_id: existing.project_id.clone(),
            state: AuthorityState::Active,
            epoch: expected_epoch,
            owner_id: local_owner_id.to_owned(),
            moved_to: None,
            updated_at_ms: existing.updated_at_ms,
        }),
        AuthorityState::Active if existing.owner_id == local_owner_id => Ok(existing.clone()),
        other => Err(format!(
            "Cannot activate {}: authority state is {:?}, expected Staging",
            existing.project_id, other
        )),
    }
}

/// Pure explicit disaster-recovery takeover (`project.takeover`), strictly incrementing above
/// both local `epoch` and any known `moved_to.epoch`.
pub fn transition_takeover(
    current: Option<&AuthorityRecord>,
    local_owner_id: &str,
) -> Result<AuthorityRecord, String> {
    let Some(existing) = current else {
        return Err("No local database found to take over".to_owned());
    };
    if existing.state == AuthorityState::Freezing {
        return Err(format!("Project {} is currently freezing", existing.project_id));
    }
    let highest_known = existing
        .moved_to
        .as_ref()
        .map_or(existing.epoch, |m| existing.epoch.max(m.epoch));
    let next_epoch = highest_known.saturating_add(1);
    Ok(AuthorityRecord {
        project_id: existing.project_id.clone(),
        state: AuthorityState::Active,
        epoch: next_epoch,
        owner_id: local_owner_id.to_owned(),
        moved_to: None,
        updated_at_ms: existing.updated_at_ms,
    })
}

/// Pure non-fencing standby snapshot validation (`transfer.standby_receive`).
pub fn transition_standby_receive(
    current: Option<&AuthorityRecord>,
    project_id: &str,
    incoming_epoch: u64,
    local_owner_id: &str,
) -> Result<AuthorityRecord, String> {
    if let Some(existing) = current {
        if existing.state == AuthorityState::Active {
            return Err(format!(
                "Refusing standby_receive over writable active project {project_id}"
            ));
        }
        if existing.state == AuthorityState::Freezing {
            return Err(format!("Project {project_id} is freezing"));
        }
        let highest_seen = existing
            .moved_to
            .as_ref()
            .map_or(existing.epoch, |m| existing.epoch.max(m.epoch));
        if existing.state == AuthorityState::Fenced && highest_seen >= incoming_epoch {
            return Err(format!(
                "Refusing standby_receive over fenced project {project_id}: highest seen epoch {highest_seen} >= incoming epoch {incoming_epoch}"
            ));
        }
        if highest_seen > incoming_epoch {
            return Err(format!(
                "Refusing stale standby snapshot for {project_id}: incoming epoch {incoming_epoch} < local epoch {highest_seen}"
            ));
        }
    }
    Ok(AuthorityRecord {
        project_id: project_id.to_owned(),
        state: AuthorityState::Staging,
        epoch: incoming_epoch,
        owner_id: local_owner_id.to_owned(),
        moved_to: None,
        updated_at_ms: 0,
    })
}

/// Pure split-brain reconciliation rule executed whenever `profile.sync` delivers a merged
/// `ProjectSummary`. If another Core owns `local.project_id` at a strictly higher epoch
/// (or a newer epoch than an already-fenced redirect), returns the updated `Fenced` record.
pub fn transition_profile_sync_fence(
    local: &AuthorityRecord,
    local_owner_id: &str,
    remote_summary: &ProjectSummary,
) -> Option<AuthorityRecord> {
    if remote_summary.project_id != local.project_id {
        return None;
    }
    if remote_summary.owner_id == local_owner_id {
        return None;
    }
    let known_redirect_epoch = local
        .moved_to
        .as_ref()
        .map_or(local.epoch, |m| local.epoch.max(m.epoch));
    let remote_wins_equal_epoch = remote_summary.epoch == local.epoch
        && (remote_summary.updated_at_ms > local.updated_at_ms
            || (remote_summary.updated_at_ms == local.updated_at_ms
                && remote_summary.owner_id.as_str() > local_owner_id));
    let must_fence = match local.state {
        AuthorityState::Active | AuthorityState::Freezing | AuthorityState::Staging => {
            remote_summary.epoch > local.epoch || remote_wins_equal_epoch
        }
        AuthorityState::Fenced => remote_summary.epoch > known_redirect_epoch,
    };
    if !must_fence {
        return None;
    }
    Some(AuthorityRecord {
        project_id: local.project_id.clone(),
        state: AuthorityState::Fenced,
        epoch: local.epoch,
        owner_id: local_owner_id.to_owned(),
        moved_to: Some(MovedTarget {
            owner_id: remote_summary.owner_id.clone(),
            socket: remote_summary.owner_socket.clone(),
            epoch: remote_summary.epoch,
        }),
        updated_at_ms: local.updated_at_ms.max(remote_summary.updated_at_ms),
    })
}

// ─── Compile-Time Typestate 4-Phase Move Protocol ────────────────────────────

/// Linear typestate tokens enforcing Non-Negotiable Invariant #1 at compile time:
///
/// ```text
/// MoveFrozen ──► MoveSnapshotted ──► MoveStaged ──(fsync Fenced)──► MoveFenced ──► TransferActivateWire
///     │                 │                 │                              │
///     └── rollback      └── rollback      └── rollback                   └── NO rollback() exists!
/// ```
///
/// `TransferActivateWire` has private fields and can ONLY be constructed by consuming a
/// `MoveFenced` token produced after committing `AuthorityState::Fenced` to disk.
pub mod move_protocol {
    use c1_proto::core::{AuthorityRecord, AuthorityState, MovedTarget};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct TransferActivateWire {
        #[serde(rename = "type")]
        kind: String,
        project_id: String,
        expected_epoch: u64,
    }

    impl TransferActivateWire {
        pub fn project_id(&self) -> &str {
            &self.project_id
        }

        pub fn expected_epoch(&self) -> u64 {
            self.expected_epoch
        }
    }

    /// Phase 1 token: source Core is durably in `AuthorityState::Freezing`.
    #[derive(Debug)]
    pub struct MoveFrozen {
        project_id: String,
        source_epoch: u64,
    }

    /// Phase 2 token: WAL checkpointed and snapshot captured while still `Freezing`.
    #[derive(Debug)]
    pub struct MoveSnapshotted {
        project_id: String,
        source_epoch: u64,
        new_epoch: u64,
    }

    /// Phase 3 token: destination Core verified SHA-256 and wrote `AuthorityState::Staging`.
    #[derive(Debug)]
    pub struct MoveStaged {
        project_id: String,
        source_epoch: u64,
        new_epoch: u64,
        target_owner_id: String,
        target_socket: String,
    }

    /// Phase 4a token: source Core has durably committed `AuthorityState::Fenced` + `fsync`.
    /// Intentionally exposes NO rollback method.
    #[derive(Debug)]
    pub struct MoveFenced {
        project_id: String,
        source_epoch: u64,
        moved_to: MovedTarget,
    }

    impl MoveFrozen {
        pub fn from_freezing_authority(auth: &AuthorityRecord) -> Result<Self, String> {
            if auth.state != AuthorityState::Freezing {
                return Err(format!(
                    "MoveFrozen requires Freezing authority for {}, found {:?}",
                    auth.project_id, auth.state
                ));
            }
            Ok(Self {
                project_id: auth.project_id.clone(),
                source_epoch: auth.epoch,
            })
        }

        pub fn project_id(&self) -> &str {
            &self.project_id
        }

        pub fn source_epoch(&self) -> u64 {
            self.source_epoch
        }

        pub fn into_snapshotted(self) -> MoveSnapshotted {
            MoveSnapshotted {
                project_id: self.project_id,
                source_epoch: self.source_epoch,
                new_epoch: self.source_epoch.saturating_add(1),
            }
        }

        pub fn into_rollback_project_id(self) -> String {
            self.project_id
        }
    }

    impl MoveSnapshotted {
        pub fn project_id(&self) -> &str {
            &self.project_id
        }

        pub fn source_epoch(&self) -> u64 {
            self.source_epoch
        }

        pub fn new_epoch(&self) -> u64 {
            self.new_epoch
        }

        pub fn into_staged(self, target_owner_id: String, target_socket: String) -> MoveStaged {
            MoveStaged {
                project_id: self.project_id,
                source_epoch: self.source_epoch,
                new_epoch: self.new_epoch,
                target_owner_id,
                target_socket,
            }
        }

        pub fn into_rollback_project_id(self) -> String {
            self.project_id
        }
    }

    impl MoveStaged {
        pub fn project_id(&self) -> &str {
            &self.project_id
        }

        pub fn source_epoch(&self) -> u64 {
            self.source_epoch
        }

        pub fn new_epoch(&self) -> u64 {
            self.new_epoch
        }

        pub fn target_owner_id(&self) -> &str {
            &self.target_owner_id
        }

        pub fn target_socket(&self) -> &str {
            &self.target_socket
        }

        /// Transitions `MoveStaged -> MoveFenced` ONLY with proof that `Fenced` + `MovedTarget`
        /// at `new_epoch` has been durably persisted on the source Core.
        pub fn into_fenced(self, fenced_proof: &AuthorityRecord) -> Result<MoveFenced, String> {
            if fenced_proof.project_id != self.project_id {
                return Err(format!(
                    "MoveFenced proof project mismatch: expected {}, got {}",
                    self.project_id, fenced_proof.project_id
                ));
            }
            if fenced_proof.state != AuthorityState::Fenced {
                return Err(format!(
                    "MoveFenced proof requires Fenced authority for {}, got {:?}",
                    self.project_id, fenced_proof.state
                ));
            }
            let Some(ref moved_to) = fenced_proof.moved_to else {
                return Err(format!(
                    "MoveFenced proof for {} is missing MovedTarget",
                    self.project_id
                ));
            };
            if moved_to.epoch != self.new_epoch || moved_to.epoch <= self.source_epoch {
                return Err(format!(
                    "MoveFenced proof epoch mismatch for {}: moved_to.epoch={}, expected {}",
                    self.project_id, moved_to.epoch, self.new_epoch
                ));
            }
            Ok(MoveFenced {
                project_id: self.project_id,
                source_epoch: self.source_epoch,
                moved_to: moved_to.clone(),
            })
        }

        pub fn into_rollback_project_id(self) -> String {
            self.project_id
        }
    }

    impl MoveFenced {
        pub fn source_epoch(&self) -> u64 {
            self.source_epoch
        }

        pub fn moved_to(&self) -> &MovedTarget {
            &self.moved_to
        }

        /// Consumes the `MoveFenced` proof to build the sole authorized `transfer.activate` wire frame.
        pub fn into_activate_wire(self) -> TransferActivateWire {
            TransferActivateWire {
                kind: "transfer.activate".to_owned(),
                project_id: self.project_id,
                expected_epoch: self.moved_to.epoch,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::move_protocol::MoveFrozen;
    use super::*;

    fn auth(state: AuthorityState, epoch: u64, owner: &str, ts: u64) -> AuthorityRecord {
        AuthorityRecord {
            project_id: "p1".to_owned(),
            state,
            epoch,
            owner_id: owner.to_owned(),
            moved_to: None,
            updated_at_ms: ts,
        }
    }

    fn summary(owner: &str, socket: &str, epoch: u64, ts: u64) -> ProjectSummary {
        ProjectSummary {
            project_id: "p1".to_owned(),
            name: "Demo".to_owned(),
            workspace_path: "/ws".to_owned(),
            owner_id: owner.to_owned(),
            owner_socket: socket.to_owned(),
            epoch,
            created_at_ms: 1,
            updated_at_ms: ts,
        }
    }

    #[test]
    fn move_stage_and_standby_boundaries_kill_all_comparison_mutants() {
        // Epoch 0 rejected.
        assert!(transition_move_stage(None, "p1", 0, "core-b").is_err());
        // Fresh stage succeeds.
        let s1 = transition_move_stage(None, "p1", 2, "core-b").unwrap();
        assert_eq!(s1.state, AuthorityState::Staging);
        assert_eq!(s1.epoch, 2);

        // Idempotent re-stage at EQUAL epoch on Staging MUST succeed; strictly older MUST fail.
        assert!(transition_move_stage(Some(&s1), "p1", 2, "core-b").is_ok());
        assert!(transition_move_stage(Some(&s1), "p1", 1, "core-b").is_err());

        // Live Active or Freezing MUST be rejected regardless of epoch.
        let act = auth(AuthorityState::Active, 2, "core-b", 100);
        assert!(transition_move_stage(Some(&act), "p1", 3, "core-b").is_err());
        let frz = auth(AuthorityState::Freezing, 2, "core-b", 100);
        assert!(transition_move_stage(Some(&frz), "p1", 3, "core-b").is_err());

        // Fenced rejects <= highest_seen (including moved_to.epoch) and allows strictly higher.
        let mut fenced = auth(AuthorityState::Fenced, 2, "core-b", 100);
        fenced.moved_to = Some(MovedTarget {
            owner_id: "core-c".to_owned(),
            socket: "sim://c".to_owned(),
            epoch: 3,
        });
        assert!(transition_move_stage(Some(&fenced), "p1", 3, "core-b").is_err());
        assert!(transition_move_stage(Some(&fenced), "p1", 4, "core-b").is_ok());

        // Standby receive: rejects Active, Freezing, Fenced at <= highest_seen, and stale Staging;
        // allows Staging at equal/higher epoch and Fenced at strictly higher epoch.
        assert!(transition_standby_receive(Some(&act), "p1", 5, "core-b").is_err());
        assert!(transition_standby_receive(Some(&frz), "p1", 5, "core-b").is_err());
        assert!(transition_standby_receive(Some(&fenced), "p1", 3, "core-b").is_err());
        assert!(transition_standby_receive(Some(&fenced), "p1", 4, "core-b").is_ok());
        assert!(transition_standby_receive(Some(&s1), "p1", 1, "core-b").is_err());
        assert!(transition_standby_receive(Some(&s1), "p1", 2, "core-b").is_ok());
    }

    #[test]
    fn profile_sync_fence_exact_epoch_timestamp_owner_and_redirect_updates() {
        let local = auth(AuthorityState::Active, 3, "core-b", 1_000);

        // Wrong project or same owner -> None.
        let mut wrong_proj = summary("core-c", "sim://c", 9, 9_000);
        wrong_proj.project_id = "other".to_owned();
        assert!(transition_profile_sync_fence(&local, "core-b", &wrong_proj).is_none());
        assert!(
            transition_profile_sync_fence(&local, "core-b", &summary("core-b", "sim://b", 9, 9_000))
                .is_none()
        );

        // Strictly older epoch -> None.
        assert!(
            transition_profile_sync_fence(&local, "core-b", &summary("core-z", "sim://z", 2, 9_000))
                .is_none()
        );

        // Equal epoch: older timestamp -> None; newer timestamp -> Fenced.
        assert!(
            transition_profile_sync_fence(&local, "core-b", &summary("core-z", "sim://z", 3, 999))
                .is_none()
        );
        assert!(
            transition_profile_sync_fence(&local, "core-b", &summary("core-a", "sim://a", 3, 1_001))
                .is_some()
        );

        // Equal epoch + equal timestamp: lexical owner_id tie-break (> wins, < or == does NOT).
        assert!(
            transition_profile_sync_fence(&local, "core-b", &summary("core-a", "sim://a", 3, 1_000))
                .is_none()
        );
        let tied_win =
            transition_profile_sync_fence(&local, "core-b", &summary("core-c", "sim://c", 3, 1_000))
                .expect("lexically higher owner_id must fence on equal epoch+ts");
        assert_eq!(tied_win.state, AuthorityState::Fenced);
        assert_eq!(tied_win.moved_to.as_ref().unwrap().owner_id, "core-c");

        // Already Fenced: only updates redirect when remote epoch is STRICTLY > known_redirect_epoch.
        let mut already_fenced = auth(AuthorityState::Fenced, 2, "core-b", 1_000);
        already_fenced.moved_to = Some(MovedTarget {
            owner_id: "core-c".to_owned(),
            socket: "sim://c".to_owned(),
            epoch: 4,
        });
        assert!(
            transition_profile_sync_fence(
                &already_fenced,
                "core-b",
                &summary("core-d", "sim://d", 3, 9_000)
            )
            .is_none()
        );
        assert!(
            transition_profile_sync_fence(
                &already_fenced,
                "core-b",
                &summary("core-d", "sim://d", 4, 9_000)
            )
            .is_none()
        );
        let updated = transition_profile_sync_fence(
            &already_fenced,
            "core-b",
            &summary("core-d", "sim://d", 5, 9_000),
        )
        .expect("strictly newer epoch must update fenced redirect");
        assert_eq!(updated.moved_to.as_ref().unwrap().epoch, 5);
        assert_eq!(updated.moved_to.as_ref().unwrap().owner_id, "core-d");
    }

    #[test]
    fn move_protocol_typestate_rejects_bad_fenced_proofs() {
        let freezing = auth(AuthorityState::Freezing, 2, "core-a", 100);
        let make_staged = || {
            MoveFrozen::from_freezing_authority(&freezing)
                .unwrap()
                .into_snapshotted()
                .into_staged("core-b".to_owned(), "sim://b".to_owned())
        };

        // Wrong project, wrong state, missing moved_to, wrong moved_to.epoch all rejected.
        let mut bad_proj = auth(AuthorityState::Fenced, 2, "core-a", 100);
        bad_proj.project_id = "wrong".to_owned();
        bad_proj.moved_to = Some(MovedTarget {
            owner_id: "core-b".to_owned(),
            socket: "sim://b".to_owned(),
            epoch: 3,
        });
        assert!(make_staged().into_fenced(&bad_proj).is_err());

        let bad_state = auth(AuthorityState::Active, 2, "core-a", 100);
        assert!(make_staged().into_fenced(&bad_state).is_err());

        let no_target = auth(AuthorityState::Fenced, 2, "core-a", 100);
        assert!(make_staged().into_fenced(&no_target).is_err());

        let mut wrong_epoch = auth(AuthorityState::Fenced, 2, "core-a", 100);
        wrong_epoch.moved_to = Some(MovedTarget {
            owner_id: "core-b".to_owned(),
            socket: "sim://b".to_owned(),
            epoch: 4,
        });
        assert!(make_staged().into_fenced(&wrong_epoch).is_err());

        let mut good = auth(AuthorityState::Fenced, 2, "core-a", 100);
        good.moved_to = Some(MovedTarget {
            owner_id: "core-b".to_owned(),
            socket: "sim://b".to_owned(),
            epoch: 3,
        });
        let wire = make_staged().into_fenced(&good).unwrap().into_activate_wire();
        assert_eq!(wire.project_id(), "p1");
        assert_eq!(wire.expected_epoch(), 3);
    }

    #[test]
    fn sha256_bytes_matches_nist_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
