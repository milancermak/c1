//! Single-owner project authority (`c1_authority`), exclusive PID lock reclamation (`ProjectLock`),
//! and atomic WAL-consistent SQLite snapshot capture/staging.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c1_proto::core::{AuthorityRecord, AuthorityState, MovedTarget};
use rpi_durable::{SqliteOpenOptions, SqliteStorage};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use rustix::io::Errno;
use rustix::process::{Pid, test_kill_process};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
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
    let next_moved = opts.moved_to.or(current.moved_to);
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
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if sidecar.exists() {
            let _ = std::fs::remove_file(&sidecar);
        }
        let stage_sidecar = PathBuf::from(format!("{}{suffix}", stage_path.display()));
        if stage_sidecar.exists() {
            let _ = std::fs::remove_file(&stage_sidecar);
        }
    }

    {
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
    }

    for suffix in ["-wal", "-shm"] {
        let stage_sidecar = PathBuf::from(format!("{}{suffix}", stage_path.display()));
        if stage_sidecar.exists() {
            let _ = std::fs::remove_file(&stage_sidecar);
        }
    }

    std::fs::rename(&stage_path, db_path).map_err(|e| {
        format!(
            "failed to rename staged snapshot into {}: {e}",
            db_path.display()
        )
    })?;

    read_authority_sync(db_path)?.ok_or_else(|| "Failed to read staged authority record".to_owned())
}
