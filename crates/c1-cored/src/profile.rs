//! Operator-wide profile metadata store (`profile.sqlite` in OS-native config dir).
//!
//! Runs `rusqlite::Connection` on a dedicated OS worker thread (`WAL` + `synchronous = FULL`)
//! communicating via lock-free channels (`mpsc` + `oneshot`).
//! Never holds API keys, OAuth tokens, or transcripts.

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c1_proto::browser::BrowserSavedLoginView;
use c1_proto::core::{
    HostEntry, ModelSelection, OperatorPreferenceView, PreferenceEntry, ProjectSummary,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

pub const OP_PREF_PREFIX: &str = "op_pref:";
pub const EXPLAIN_COUNT_KEY: &str = "sys:explain_count";
pub const DEFAULT_MODEL_KEY: &str = "default_model";

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    owner_socket TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    host_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('core', 'executor')),
    endpoint TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    writer_host_id TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS preferences (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    writer_host_id TEXT NOT NULL DEFAULT '',
    deleted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS browser_saved_logins (
    profile_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    username_hint TEXT NOT NULL DEFAULT '',
    has_totp INTEGER NOT NULL DEFAULT 0,
    auto_save_disabled INTEGER NOT NULL DEFAULT 0,
    has_saved_credential INTEGER NOT NULL DEFAULT 1,
    updated_at_ms INTEGER NOT NULL,
    CHECK (NOT (auto_save_disabled != 0 AND has_saved_credential != 0)),
    PRIMARY KEY (profile_id, origin)
);
";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn lww_wins_or_equal(
    incoming_updated_at_ms: u64,
    incoming_writer: &str,
    existing_updated_at_ms: u64,
    existing_writer: &str,
) -> bool {
    if incoming_updated_at_ms != existing_updated_at_ms {
        incoming_updated_at_ms > existing_updated_at_ms
    } else {
        incoming_writer >= existing_writer
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertProjectInput {
    pub project_id: String,
    pub name: String,
    pub workspace_path: String,
    pub owner_id: String,
    pub owner_socket: String,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
}

impl From<ProjectSummary> for UpsertProjectInput {
    fn from(value: ProjectSummary) -> Self {
        Self {
            project_id: value.project_id,
            name: value.name,
            workspace_path: value.workspace_path,
            owner_id: value.owner_id,
            owner_socket: value.owner_socket,
            epoch: value.epoch,
            created_at_ms: Some(value.created_at_ms),
            updated_at_ms: Some(value.updated_at_ms),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertHostInput {
    pub host_id: String,
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub writer_host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
    #[serde(default)]
    pub deleted: bool,
}

impl From<HostEntry> for UpsertHostInput {
    fn from(value: HostEntry) -> Self {
        Self {
            host_id: value.host_id,
            name: value.name,
            kind: value.kind,
            endpoint: value.endpoint,
            writer_host_id: value.writer_host_id,
            updated_at_ms: Some(value.updated_at_ms),
            deleted: value.deleted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertPreferenceInput {
    pub key: String,
    pub value_json: String,
    pub writer_host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
    #[serde(default)]
    pub deleted: bool,
}

impl From<PreferenceEntry> for UpsertPreferenceInput {
    fn from(value: PreferenceEntry) -> Self {
        Self {
            key: value.key,
            value_json: value.value_json,
            writer_host_id: value.writer_host_id,
            updated_at_ms: Some(value.updated_at_ms),
            deleted: value.deleted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertOperatorPreferenceInput {
    pub key: String,
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    pub writer_host_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSyncSnapshot {
    pub projects: Vec<ProjectSummary>,
    pub hosts: Vec<HostEntry>,
    pub preferences: Vec<PreferenceEntry>,
}

/// Linear wrapper returned by `ProfileStore::import_sync_snapshot_for_reconcile` forcing callers
/// to reconcile higher-epoch remote project summaries (auto-fencing stale local slots) before
/// accessing the merged `ProfileSyncSnapshot`.
#[must_use = "merged profile sync snapshots must be reconciled against local project slots to prevent split-brain"]
#[derive(Debug, Clone)]
pub struct PendingProfileSyncReconciliation {
    merged: ProfileSyncSnapshot,
}

impl PendingProfileSyncReconciliation {
    pub async fn reconcile_with<F, Fut>(self, fence_fn: F) -> ProfileSyncSnapshot
    where
        F: FnOnce(Vec<ProjectSummary>) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        fence_fn(self.merged.projects.clone()).await;
        self.merged
    }
}

#[derive(Serialize, Deserialize)]
struct StoredOpPrefPayload {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    category: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ExplainCountPayload {
    #[serde(default)]
    count: Option<u64>,
}

enum Reply<T> {
    Async(oneshot::Sender<Result<T, String>>),
    Sync(std_mpsc::SyncSender<Result<T, String>>),
}

impl<T> Reply<T> {
    fn send(self, value: Result<T, String>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(value);
            }
            Self::Sync(tx) => {
                let _ = tx.send(value);
            }
        }
    }
}

enum ProfileCmd {
    ListProjects {
        reply: Reply<Vec<ProjectSummary>>,
    },
    GetProject {
        project_id: String,
        reply: Reply<Option<ProjectSummary>>,
    },
    UpsertProject {
        input: UpsertProjectInput,
        reply: Reply<ProjectSummary>,
    },
    DeleteProject {
        project_id: String,
        reply: Reply<bool>,
    },
    ListHosts {
        include_deleted: bool,
        reply: Reply<Vec<HostEntry>>,
    },
    GetHost {
        host_id: String,
        reply: Reply<Option<HostEntry>>,
    },
    UpsertHost {
        input: UpsertHostInput,
        reply: Reply<HostEntry>,
    },
    DeleteHost {
        host_id: String,
        writer_host_id: String,
        reply: Reply<bool>,
    },
    ListPreferences {
        include_deleted: bool,
        reply: Reply<Vec<PreferenceEntry>>,
    },
    GetPreference {
        key: String,
        reply: Reply<Option<PreferenceEntry>>,
    },
    UpsertPreference {
        input: UpsertPreferenceInput,
        reply: Reply<()>,
    },
    GetDefaultModel {
        reply: Reply<Option<ModelSelection>>,
    },
    SetDefaultModel {
        selection: ModelSelection,
        writer_host_id: String,
        reply: Reply<()>,
    },
    ListOperatorPreferences {
        reply: Reply<Vec<OperatorPreferenceView>>,
    },
    UpsertOperatorPreference {
        input: UpsertOperatorPreferenceInput,
        reply: Reply<OperatorPreferenceView>,
    },
    DeleteOperatorPreference {
        key: String,
        writer_host_id: String,
        reply: Reply<bool>,
    },
    IncrementExplainCount {
        writer_host_id: String,
        reply: Reply<u64>,
    },
    ListBrowserLogins {
        profile_id: Option<String>,
        include_disabled: bool,
        reply: Reply<Vec<BrowserSavedLoginView>>,
    },
    GetBrowserLoginMeta {
        profile_id: String,
        origin: String,
        reply: Reply<(Option<BrowserSavedLoginView>, bool)>,
    },
    UpsertBrowserLoginMeta {
        input: UpsertBrowserLoginMetaInput,
        reply: Reply<BrowserSavedLoginView>,
    },
    DeleteBrowserLoginMeta {
        profile_id: String,
        origin: String,
        disable_auto_save: bool,
        reply: Reply<bool>,
    },
    ExportSyncSnapshot {
        reply: Reply<ProfileSyncSnapshot>,
    },
    ImportSyncSnapshot {
        remote: ProfileSyncSnapshot,
        reply: Reply<ProfileSyncSnapshot>,
    },
    Close {
        reply: Reply<()>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertBrowserLoginMetaInput {
    pub profile_id: String,
    pub origin: String,
    pub username_hint: String,
    pub has_totp: bool,
    pub auto_save_disabled: bool,
    pub has_saved_credential: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserLoginMetaState {
    Saved {
        username_hint: String,
        has_totp: bool,
    },
    AutoSaveDisabled,
}

impl UpsertBrowserLoginMetaInput {
    pub fn validate_state(&self) -> Result<BrowserLoginMetaState, String> {
        if self.auto_save_disabled && self.has_saved_credential {
            return Err(
                "Invalid browser_saved_logins state: auto_save_disabled and has_saved_credential cannot both be true"
                    .to_owned(),
            );
        }
        if self.auto_save_disabled {
            Ok(BrowserLoginMetaState::AutoSaveDisabled)
        } else {
            Ok(BrowserLoginMetaState::Saved {
                username_hint: self.username_hint.clone(),
                has_totp: self.has_totp,
            })
        }
    }
}

struct ProfileDbWorker {
    conn: Connection,
}

impl ProfileDbWorker {
    #[allow(clippy::disallowed_methods)]
    fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create profile dir {}: {e}", parent.display()))?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }

        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("failed to open profile.sqlite {}: {e}", db_path.display()))?;

        conn.busy_timeout(Duration::from_millis(5_000))
            .map_err(|e| format!("failed to set profile busy_timeout: {e}"))?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
            .map_err(|e| format!("failed to configure profile WAL pragmas: {e}"))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("failed to initialize profile schema: {e}"))?;

        let worker = Self { conn };
        worker.migrate_legacy_columns()?;
        Ok(worker)
    }

    fn migrate_legacy_columns(&self) -> Result<(), String> {
        let mut stmt = self
            .conn
            .prepare("PRAGMA table_info(preferences)")
            .map_err(|e| format!("PRAGMA table_info(preferences) failed: {e}"))?;
        let names_iter = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("failed to query preferences columns: {e}"))?;
        let mut names = HashSet::new();
        for item in names_iter {
            names.insert(item.map_err(|e| format!("failed to read column name: {e}"))?);
        }
        drop(stmt);

        if !names.contains("writer_host_id") {
            self.conn
                .execute_batch(
                    "ALTER TABLE preferences ADD COLUMN writer_host_id TEXT NOT NULL DEFAULT '';",
                )
                .map_err(|e| format!("failed to migrate preferences.writer_host_id: {e}"))?;
        }
        if !names.contains("deleted") {
            self.conn
                .execute_batch(
                    "ALTER TABLE preferences ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0;",
                )
                .map_err(|e| format!("failed to migrate preferences.deleted: {e}"))?;
        }
        Ok(())
    }

    fn row_to_project(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectSummary> {
        let epoch_raw: i64 = row.get(5)?;
        let created_raw: i64 = row.get(6)?;
        let updated_raw: i64 = row.get(7)?;
        Ok(ProjectSummary {
            project_id: row.get(0)?,
            name: row.get(1)?,
            workspace_path: row.get(2)?,
            owner_id: row.get(3)?,
            owner_socket: row.get(4)?,
            epoch: u64::try_from(epoch_raw).unwrap_or(0),
            created_at_ms: u64::try_from(created_raw).unwrap_or(0),
            updated_at_ms: u64::try_from(updated_raw).unwrap_or(0),
        })
    }

    fn row_to_host(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostEntry> {
        let updated_raw: i64 = row.get(4)?;
        let deleted_raw: i64 = row.get(6)?;
        Ok(HostEntry {
            host_id: row.get(0)?,
            name: row.get(1)?,
            kind: row.get(2)?,
            endpoint: row.get(3)?,
            updated_at_ms: u64::try_from(updated_raw).unwrap_or(0),
            writer_host_id: row.get(5)?,
            deleted: deleted_raw != 0,
        })
    }

    fn row_to_preference(row: &rusqlite::Row<'_>) -> rusqlite::Result<PreferenceEntry> {
        let updated_raw: i64 = row.get(2)?;
        let deleted_raw: i64 = row.get(4)?;
        Ok(PreferenceEntry {
            key: row.get(0)?,
            value_json: row.get(1)?,
            updated_at_ms: u64::try_from(updated_raw).unwrap_or(0),
            writer_host_id: row.get(3)?,
            deleted: deleted_raw != 0,
        })
    }

    fn list_projects(&self) -> Result<Vec<ProjectSummary>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT project_id, name, workspace_path, owner_id, owner_socket, epoch, created_at_ms, updated_at_ms
                 FROM projects ORDER BY updated_at_ms DESC",
            )
            .map_err(|e| format!("failed to prepare list_projects: {e}"))?;
        let rows = stmt
            .query_map([], Self::row_to_project)
            .map_err(|e| format!("failed to query projects: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("failed to decode project row: {e}"))?);
        }
        Ok(out)
    }

    fn get_project(&self, project_id: &str) -> Result<Option<ProjectSummary>, String> {
        self.conn
            .query_row(
                "SELECT project_id, name, workspace_path, owner_id, owner_socket, epoch, created_at_ms, updated_at_ms
                 FROM projects WHERE project_id = ?1",
                params![project_id],
                Self::row_to_project,
            )
            .optional()
            .map_err(|e| format!("failed to get project {project_id}: {e}"))
    }

    fn upsert_project(&self, input: &UpsertProjectInput) -> Result<ProjectSummary, String> {
        let now = now_unix_ms();
        let created_at_ms = input.created_at_ms.unwrap_or(now);
        let updated_at_ms = input.updated_at_ms.unwrap_or(now);

        let mut merged_created_at_ms = created_at_ms;
        if let Some(existing) = self.get_project(&input.project_id)? {
            merged_created_at_ms = existing.created_at_ms.min(created_at_ms);
            let incoming_wins = input.epoch > existing.epoch
                || (input.epoch == existing.epoch
                    && (updated_at_ms > existing.updated_at_ms
                        || (updated_at_ms == existing.updated_at_ms
                            && input.owner_id >= existing.owner_id)));
            if !incoming_wins {
                if merged_created_at_ms < existing.created_at_ms {
                    let created_i64 = i64::try_from(merged_created_at_ms).unwrap_or(i64::MAX);
                    self.conn
                        .execute(
                            "UPDATE projects SET created_at_ms = ?1 WHERE project_id = ?2",
                            params![created_i64, input.project_id],
                        )
                        .map_err(|e| format!("failed to merge created_at_ms: {e}"))?;
                    let mut updated = existing;
                    updated.created_at_ms = merged_created_at_ms;
                    return Ok(updated);
                }
                return Ok(existing);
            }
        }

        let epoch_i64 = i64::try_from(input.epoch).unwrap_or(i64::MAX);
        let created_i64 = i64::try_from(merged_created_at_ms).unwrap_or(i64::MAX);
        let updated_i64 = i64::try_from(updated_at_ms).unwrap_or(i64::MAX);

        self.conn
            .execute(
                "INSERT INTO projects (project_id, name, workspace_path, owner_id, owner_socket, epoch, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(project_id) DO UPDATE SET
                   name = excluded.name,
                   workspace_path = excluded.workspace_path,
                   owner_id = excluded.owner_id,
                   owner_socket = excluded.owner_socket,
                   epoch = excluded.epoch,
                   created_at_ms = MIN(projects.created_at_ms, excluded.created_at_ms),
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    input.project_id,
                    input.name,
                    input.workspace_path,
                    input.owner_id,
                    input.owner_socket,
                    epoch_i64,
                    created_i64,
                    updated_i64,
                ],
            )
            .map_err(|e| format!("failed to upsert project {}: {e}", input.project_id))?;

        self.get_project(&input.project_id)?
            .ok_or_else(|| format!("failed to load project {} after upsert", input.project_id))
    }

    fn delete_project(&self, project_id: &str) -> Result<bool, String> {
        let changes = self
            .conn
            .execute(
                "DELETE FROM projects WHERE project_id = ?1",
                params![project_id],
            )
            .map_err(|e| format!("failed to delete project {project_id}: {e}"))?;
        Ok(changes > 0)
    }

    fn list_hosts(&self, include_deleted: bool) -> Result<Vec<HostEntry>, String> {
        let sql = if include_deleted {
            "SELECT host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted
             FROM hosts ORDER BY name ASC"
        } else {
            "SELECT host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted
             FROM hosts WHERE deleted = 0 ORDER BY name ASC"
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("failed to prepare list_hosts: {e}"))?;
        let rows = stmt
            .query_map([], Self::row_to_host)
            .map_err(|e| format!("failed to query hosts: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("failed to decode host row: {e}"))?);
        }
        Ok(out)
    }

    fn get_host(&self, host_id: &str) -> Result<Option<HostEntry>, String> {
        self.conn
            .query_row(
                "SELECT host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted
                 FROM hosts WHERE host_id = ?1",
                params![host_id],
                Self::row_to_host,
            )
            .optional()
            .map_err(|e| format!("failed to get host {host_id}: {e}"))
    }

    fn upsert_host(&self, input: &UpsertHostInput) -> Result<HostEntry, String> {
        if input.kind != "core" && input.kind != "executor" {
            return Err(format!(
                "invalid host kind {:?}; expected 'core' or 'executor'",
                input.kind
            ));
        }
        let updated_at_ms = input.updated_at_ms.unwrap_or_else(now_unix_ms);
        if let Some(existing) = self.get_host(&input.host_id)?
            && !lww_wins_or_equal(
                updated_at_ms,
                &input.writer_host_id,
                existing.updated_at_ms,
                &existing.writer_host_id,
            )
        {
            return Ok(existing);
        }

        let updated_i64 = i64::try_from(updated_at_ms).unwrap_or(i64::MAX);
        let deleted_i64 = i64::from(input.deleted);
        self.conn
            .execute(
                "INSERT INTO hosts (host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(host_id) DO UPDATE SET
                   name = excluded.name,
                   kind = excluded.kind,
                   endpoint = excluded.endpoint,
                   updated_at_ms = excluded.updated_at_ms,
                   writer_host_id = excluded.writer_host_id,
                   deleted = excluded.deleted",
                params![
                    input.host_id,
                    input.name,
                    input.kind,
                    input.endpoint,
                    updated_i64,
                    input.writer_host_id,
                    deleted_i64,
                ],
            )
            .map_err(|e| format!("failed to upsert host {}: {e}", input.host_id))?;

        self.get_host(&input.host_id)?
            .ok_or_else(|| format!("failed to load host {} after upsert", input.host_id))
    }

    fn delete_host(&self, host_id: &str, writer_host_id: &str) -> Result<bool, String> {
        let Some(existing) = self.get_host(host_id)? else {
            return Ok(false);
        };
        if existing.deleted {
            return Ok(false);
        }
        let updated_at_ms = now_unix_ms().max(existing.updated_at_ms.saturating_add(1));
        self.upsert_host(&UpsertHostInput {
            host_id: existing.host_id,
            name: existing.name,
            kind: existing.kind,
            endpoint: existing.endpoint,
            writer_host_id: writer_host_id.to_owned(),
            updated_at_ms: Some(updated_at_ms),
            deleted: true,
        })?;
        Ok(true)
    }

    fn list_preferences(&self, include_deleted: bool) -> Result<Vec<PreferenceEntry>, String> {
        let sql = if include_deleted {
            "SELECT key, value_json, updated_at_ms, writer_host_id, deleted
             FROM preferences ORDER BY key ASC"
        } else {
            "SELECT key, value_json, updated_at_ms, writer_host_id, deleted
             FROM preferences WHERE deleted = 0 ORDER BY key ASC"
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| format!("failed to prepare list_preferences: {e}"))?;
        let rows = stmt
            .query_map([], Self::row_to_preference)
            .map_err(|e| format!("failed to query preferences: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("failed to decode preference row: {e}"))?);
        }
        Ok(out)
    }

    fn get_preference(&self, key: &str) -> Result<Option<PreferenceEntry>, String> {
        self.conn
            .query_row(
                "SELECT key, value_json, updated_at_ms, writer_host_id, deleted
                 FROM preferences WHERE key = ?1",
                params![key],
                Self::row_to_preference,
            )
            .optional()
            .map_err(|e| format!("failed to get preference {key}: {e}"))
    }

    fn upsert_preference(&self, input: &UpsertPreferenceInput) -> Result<(), String> {
        let updated_at_ms = input.updated_at_ms.unwrap_or_else(now_unix_ms);
        if let Some(existing) = self.get_preference(&input.key)?
            && !lww_wins_or_equal(
                updated_at_ms,
                &input.writer_host_id,
                existing.updated_at_ms,
                &existing.writer_host_id,
            )
        {
            return Ok(());
        }

        let updated_i64 = i64::try_from(updated_at_ms).unwrap_or(i64::MAX);
        let deleted_i64 = i64::from(input.deleted);
        self.conn
            .execute(
                "INSERT INTO preferences (key, value_json, updated_at_ms, writer_host_id, deleted)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(key) DO UPDATE SET
                   value_json = excluded.value_json,
                   updated_at_ms = excluded.updated_at_ms,
                   writer_host_id = excluded.writer_host_id,
                   deleted = excluded.deleted",
                params![
                    input.key,
                    input.value_json,
                    updated_i64,
                    input.writer_host_id,
                    deleted_i64,
                ],
            )
            .map_err(|e| format!("failed to upsert preference {}: {e}", input.key))?;
        Ok(())
    }

    fn get_default_model(&self) -> Result<Option<ModelSelection>, String> {
        let Some(row) = self.get_preference(DEFAULT_MODEL_KEY)? else {
            return Ok(None);
        };
        if row.deleted {
            return Ok(None);
        }
        match serde_json::from_str::<ModelSelection>(&row.value_json) {
            Ok(sel) if !sel.provider.is_empty() && !sel.model_id.is_empty() => Ok(Some(sel)),
            _ => Ok(None),
        }
    }

    fn set_default_model(
        &self,
        selection: &ModelSelection,
        writer_host_id: &str,
    ) -> Result<(), String> {
        let existing = self.get_preference(DEFAULT_MODEL_KEY)?;
        let prev_ts = existing.map_or(0, |r| r.updated_at_ms);
        let updated_at_ms = now_unix_ms().max(prev_ts.saturating_add(1));
        let value_json = serde_json::to_string(selection)
            .map_err(|e| format!("failed to serialize default_model: {e}"))?;
        self.upsert_preference(&UpsertPreferenceInput {
            key: DEFAULT_MODEL_KEY.to_owned(),
            value_json,
            writer_host_id: writer_host_id.to_owned(),
            updated_at_ms: Some(updated_at_ms),
            deleted: false,
        })
    }

    fn list_operator_preferences(&self) -> Result<Vec<OperatorPreferenceView>, String> {
        let mut out = Vec::new();
        for row in self.list_preferences(false)? {
            let Some(short_key) = row.key.strip_prefix(OP_PREF_PREFIX) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<StoredOpPrefPayload>(&row.value_json) else {
                continue;
            };
            let Some(value) = parsed.value else {
                continue;
            };
            let label = parsed
                .label
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| short_key.to_owned());
            let category = if parsed.category.as_deref() == Some("general") {
                "general".to_owned()
            } else {
                "communication".to_owned()
            };
            out.push(OperatorPreferenceView {
                key: short_key.to_owned(),
                label,
                value,
                category,
                updated_at_ms: row.updated_at_ms,
            });
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.updated_at_ms));
        Ok(out)
    }

    fn upsert_operator_preference(
        &self,
        input: &UpsertOperatorPreferenceInput,
    ) -> Result<OperatorPreferenceView, String> {
        let full_key = format!("{OP_PREF_PREFIX}{}", input.key);
        let existing = self.get_preference(&full_key)?;
        let prev_ts = existing.map_or(0, |r| r.updated_at_ms);
        let updated_at_ms = now_unix_ms().max(prev_ts.saturating_add(1));
        let category = if input.category.as_deref() == Some("general") {
            "general".to_owned()
        } else {
            "communication".to_owned()
        };
        let value_json = serde_json::to_string(&StoredOpPrefPayload {
            label: Some(input.label.clone()),
            value: Some(input.value.clone()),
            category: Some(category.clone()),
        })
        .map_err(|e| format!("failed to serialize operator preference: {e}"))?;

        self.upsert_preference(&UpsertPreferenceInput {
            key: full_key,
            value_json,
            writer_host_id: input.writer_host_id.clone(),
            updated_at_ms: Some(updated_at_ms),
            deleted: false,
        })?;

        Ok(OperatorPreferenceView {
            key: input.key.clone(),
            label: input.label.clone(),
            value: input.value.clone(),
            category,
            updated_at_ms,
        })
    }

    fn delete_operator_preference(&self, key: &str, writer_host_id: &str) -> Result<bool, String> {
        let full_key = format!("{OP_PREF_PREFIX}{key}");
        let Some(existing) = self.get_preference(&full_key)? else {
            return Ok(false);
        };
        if existing.deleted {
            return Ok(false);
        }
        let updated_at_ms = now_unix_ms().max(existing.updated_at_ms.saturating_add(1));
        self.upsert_preference(&UpsertPreferenceInput {
            key: full_key,
            value_json: existing.value_json,
            writer_host_id: writer_host_id.to_owned(),
            updated_at_ms: Some(updated_at_ms),
            deleted: true,
        })?;
        Ok(true)
    }

    fn increment_explain_count(&self, writer_host_id: &str) -> Result<u64, String> {
        let existing = self.get_preference(EXPLAIN_COUNT_KEY)?;
        let mut prev = 0u64;
        let mut prev_ts = 0u64;
        if let Some(ref row) = existing {
            prev_ts = row.updated_at_ms;
            if !row.deleted
                && let Ok(parsed) = serde_json::from_str::<ExplainCountPayload>(&row.value_json)
                && let Some(c) = parsed.count
            {
                prev = c;
            }
        }
        let next = prev.saturating_add(1);
        let updated_at_ms = now_unix_ms().max(prev_ts.saturating_add(1));
        let value_json = serde_json::to_string(&ExplainCountPayload { count: Some(next) })
            .map_err(|e| format!("failed to serialize explain count: {e}"))?;
        self.upsert_preference(&UpsertPreferenceInput {
            key: EXPLAIN_COUNT_KEY.to_owned(),
            value_json,
            writer_host_id: writer_host_id.to_owned(),
            updated_at_ms: Some(updated_at_ms),
            deleted: false,
        })?;
        Ok(next)
    }

    fn row_to_browser_login(row: &rusqlite::Row<'_>) -> rusqlite::Result<(BrowserSavedLoginView, bool)> {
        let profile_id: String = row.get(0)?;
        let origin: String = row.get(1)?;
        let username_hint: String = row.get(2)?;
        let has_totp_i64: i64 = row.get(3)?;
        let auto_save_disabled_i64: i64 = row.get(4)?;
        let has_saved_cred_i64: i64 = row.get(5)?;
        let updated_i64: i64 = row.get(6)?;
        Ok((
            BrowserSavedLoginView {
                profile_id,
                origin,
                username_hint,
                has_totp: has_totp_i64 != 0,
                auto_save_disabled: auto_save_disabled_i64 != 0,
                updated_at_ms: u64::try_from(updated_i64.max(0)).unwrap_or(0),
            },
            has_saved_cred_i64 != 0,
        ))
    }

    fn list_browser_logins(
        &self,
        profile_id: Option<&str>,
        include_disabled: bool,
    ) -> Result<Vec<BrowserSavedLoginView>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT profile_id, origin, username_hint, has_totp, auto_save_disabled, has_saved_credential, updated_at_ms
                 FROM browser_saved_logins
                 ORDER BY profile_id ASC, origin ASC",
            )
            .map_err(|e| format!("failed to prepare list_browser_logins: {e}"))?;
        let rows = stmt
            .query_map([], Self::row_to_browser_login)
            .map_err(|e| format!("failed to query browser_saved_logins: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            let (view, has_cred) =
                item.map_err(|e| format!("failed to decode browser_saved_logins row: {e}"))?;
            if let Some(pid) = profile_id
                && view.profile_id != pid
            {
                continue;
            }
            if !has_cred && !include_disabled {
                continue;
            }
            out.push(view);
        }
        Ok(out)
    }

    fn get_browser_login_meta(
        &self,
        profile_id: &str,
        origin: &str,
    ) -> Result<(Option<BrowserSavedLoginView>, bool), String> {
        let row = self
            .conn
            .query_row(
                "SELECT profile_id, origin, username_hint, has_totp, auto_save_disabled, has_saved_credential, updated_at_ms
                 FROM browser_saved_logins WHERE profile_id = ?1 AND origin = ?2",
                params![profile_id, origin],
                Self::row_to_browser_login,
            )
            .optional()
            .map_err(|e| format!("failed to get browser_saved_logins ({profile_id}, {origin}): {e}"))?;
        match row {
            Some((view, has_cred)) => Ok((Some(view), has_cred)),
            None => Ok((None, false)),
        }
    }

    fn upsert_browser_login_meta(
        &self,
        input: &UpsertBrowserLoginMetaInput,
    ) -> Result<BrowserSavedLoginView, String> {
        let _state = input.validate_state()?;
        let updated_at_ms = input.updated_at_ms.unwrap_or_else(now_unix_ms);
        let updated_i64 = i64::try_from(updated_at_ms).unwrap_or(i64::MAX);
        self.conn
            .execute(
                "INSERT INTO browser_saved_logins (profile_id, origin, username_hint, has_totp, auto_save_disabled, has_saved_credential, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(profile_id, origin) DO UPDATE SET
                   username_hint = excluded.username_hint,
                   has_totp = excluded.has_totp,
                   auto_save_disabled = excluded.auto_save_disabled,
                   has_saved_credential = excluded.has_saved_credential,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    input.profile_id,
                    input.origin,
                    input.username_hint,
                    i64::from(input.has_totp),
                    i64::from(input.auto_save_disabled),
                    i64::from(input.has_saved_credential),
                    updated_i64,
                ],
            )
            .map_err(|e| format!("failed to upsert browser_saved_logins: {e}"))?;
        Ok(BrowserSavedLoginView {
            profile_id: input.profile_id.clone(),
            origin: input.origin.clone(),
            username_hint: input.username_hint.clone(),
            has_totp: input.has_totp,
            auto_save_disabled: input.auto_save_disabled,
            updated_at_ms,
        })
    }

    fn delete_browser_login_meta(
        &self,
        profile_id: &str,
        origin: &str,
        disable_auto_save: bool,
    ) -> Result<bool, String> {
        if disable_auto_save {
            let now_i64 = i64::try_from(now_unix_ms()).unwrap_or(i64::MAX);
            self.conn
                .execute(
                    "INSERT INTO browser_saved_logins (profile_id, origin, username_hint, has_totp, auto_save_disabled, has_saved_credential, updated_at_ms)
                     VALUES (?1, ?2, '', 0, 1, 0, ?3)
                     ON CONFLICT(profile_id, origin) DO UPDATE SET
                       username_hint = '',
                       has_totp = 0,
                       auto_save_disabled = 1,
                       has_saved_credential = 0,
                       updated_at_ms = excluded.updated_at_ms",
                    params![profile_id, origin, now_i64],
                )
                .map_err(|e| format!("failed disabling auto-save for ({profile_id}, {origin}): {e}"))?;
            Ok(true)
        } else {
            let changes = self
                .conn
                .execute(
                    "DELETE FROM browser_saved_logins WHERE profile_id = ?1 AND origin = ?2",
                    params![profile_id, origin],
                )
                .map_err(|e| format!("failed deleting browser_saved_logins ({profile_id}, {origin}): {e}"))?;
            Ok(changes > 0)
        }
    }

    fn export_sync_snapshot(&self) -> Result<ProfileSyncSnapshot, String> {
        Ok(ProfileSyncSnapshot {
            projects: self.list_projects()?,
            hosts: self.list_hosts(true)?,
            preferences: self.list_preferences(true)?,
        })
    }

    fn import_sync_snapshot(
        &mut self,
        remote: ProfileSyncSnapshot,
    ) -> Result<ProfileSyncSnapshot, String> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("failed to BEGIN IMMEDIATE profile sync: {e}"))?;

        let merge_res = (|| -> Result<(), String> {
            for proj in remote.projects {
                self.upsert_project(&UpsertProjectInput::from(proj))?;
            }
            for host in remote.hosts {
                self.upsert_host(&UpsertHostInput::from(host))?;
            }
            for pref in remote.preferences {
                self.upsert_preference(&UpsertPreferenceInput::from(pref))?;
            }
            Ok(())
        })();

        match merge_res {
            Ok(()) => {
                self.conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| format!("failed to COMMIT profile sync: {e}"))?;
                self.export_sync_snapshot()
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    fn checkpoint_and_close(self) {
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let _ = self.conn.close();
    }
}

/// Lock-free actor handle to the dedicated `profile.sqlite` worker thread.
#[derive(Clone)]
pub struct ProfileStore {
    tx: mpsc::UnboundedSender<ProfileCmd>,
}

impl std::fmt::Debug for ProfileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileStore").finish()
    }
}

impl ProfileStore {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, String> {
        let path_buf = db_path.as_ref().to_path_buf();
        let (init_tx, init_rx) = std_mpsc::sync_channel::<Result<(), String>>(1);
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ProfileCmd>();

        std::thread::Builder::new()
            .name("c1-profile-store".to_owned())
            .spawn(move || {
                let mut worker = match ProfileDbWorker::open(&path_buf) {
                    Ok(w) => {
                        let _ = init_tx.send(Ok(()));
                        w
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };

                while let Some(cmd) = cmd_rx.blocking_recv() {
                    match cmd {
                        ProfileCmd::ListProjects { reply } => {
                            reply.send(worker.list_projects());
                        }
                        ProfileCmd::GetProject { project_id, reply } => {
                            reply.send(worker.get_project(&project_id));
                        }
                        ProfileCmd::UpsertProject { input, reply } => {
                            reply.send(worker.upsert_project(&input));
                        }
                        ProfileCmd::DeleteProject { project_id, reply } => {
                            reply.send(worker.delete_project(&project_id));
                        }
                        ProfileCmd::ListHosts {
                            include_deleted,
                            reply,
                        } => {
                            reply.send(worker.list_hosts(include_deleted));
                        }
                        ProfileCmd::GetHost { host_id, reply } => {
                            reply.send(worker.get_host(&host_id));
                        }
                        ProfileCmd::UpsertHost { input, reply } => {
                            reply.send(worker.upsert_host(&input));
                        }
                        ProfileCmd::DeleteHost {
                            host_id,
                            writer_host_id,
                            reply,
                        } => {
                            reply.send(worker.delete_host(&host_id, &writer_host_id));
                        }
                        ProfileCmd::ListPreferences {
                            include_deleted,
                            reply,
                        } => {
                            reply.send(worker.list_preferences(include_deleted));
                        }
                        ProfileCmd::GetPreference { key, reply } => {
                            reply.send(worker.get_preference(&key));
                        }
                        ProfileCmd::UpsertPreference { input, reply } => {
                            reply.send(worker.upsert_preference(&input));
                        }
                        ProfileCmd::GetDefaultModel { reply } => {
                            reply.send(worker.get_default_model());
                        }
                        ProfileCmd::SetDefaultModel {
                            selection,
                            writer_host_id,
                            reply,
                        } => {
                            reply.send(worker.set_default_model(&selection, &writer_host_id));
                        }
                        ProfileCmd::ListOperatorPreferences { reply } => {
                            reply.send(worker.list_operator_preferences());
                        }
                        ProfileCmd::UpsertOperatorPreference { input, reply } => {
                            reply.send(worker.upsert_operator_preference(&input));
                        }
                        ProfileCmd::DeleteOperatorPreference {
                            key,
                            writer_host_id,
                            reply,
                        } => {
                            reply.send(worker.delete_operator_preference(&key, &writer_host_id));
                        }
                        ProfileCmd::IncrementExplainCount {
                            writer_host_id,
                            reply,
                        } => {
                            reply.send(worker.increment_explain_count(&writer_host_id));
                        }
                        ProfileCmd::ListBrowserLogins {
                            profile_id,
                            include_disabled,
                            reply,
                        } => {
                            reply.send(
                                worker.list_browser_logins(profile_id.as_deref(), include_disabled),
                            );
                        }
                        ProfileCmd::GetBrowserLoginMeta {
                            profile_id,
                            origin,
                            reply,
                        } => {
                            reply.send(worker.get_browser_login_meta(&profile_id, &origin));
                        }
                        ProfileCmd::UpsertBrowserLoginMeta { input, reply } => {
                            reply.send(worker.upsert_browser_login_meta(&input));
                        }
                        ProfileCmd::DeleteBrowserLoginMeta {
                            profile_id,
                            origin,
                            disable_auto_save,
                            reply,
                        } => {
                            reply.send(worker.delete_browser_login_meta(
                                &profile_id,
                                &origin,
                                disable_auto_save,
                            ));
                        }
                        ProfileCmd::ExportSyncSnapshot { reply } => {
                            reply.send(worker.export_sync_snapshot());
                        }
                        ProfileCmd::ImportSyncSnapshot { remote, reply } => {
                            reply.send(worker.import_sync_snapshot(remote));
                        }
                        ProfileCmd::Close { reply } => {
                            worker.checkpoint_and_close();
                            reply.send(Ok(()));
                            return;
                        }
                    }
                }
                worker.checkpoint_and_close();
            })
            .map_err(|e| format!("failed to spawn profile store worker thread: {e}"))?;

        init_rx
            .recv()
            .map_err(|_| "profile store worker exited during initialization".to_owned())??;

        Ok(Self { tx: cmd_tx })
    }

    async fn call_async<T>(&self, build: impl FnOnce(Reply<T>) -> ProfileCmd) -> Result<T, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(build(Reply::Async(tx)))
            .map_err(|_| "ProfileStore is closed".to_owned())?;
        rx.await
            .map_err(|_| "ProfileStore worker dropped reply".to_owned())?
    }

    fn call_sync<T>(&self, build: impl FnOnce(Reply<T>) -> ProfileCmd) -> Result<T, String> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        self.tx
            .send(build(Reply::Sync(tx)))
            .map_err(|_| "ProfileStore is closed".to_owned())?;
        rx.recv()
            .map_err(|_| "ProfileStore worker dropped reply".to_owned())?
    }

    pub async fn list_projects(&self) -> Result<Vec<ProjectSummary>, String> {
        self.call_async(|reply| ProfileCmd::ListProjects { reply })
            .await
    }

    pub fn list_projects_sync(&self) -> Result<Vec<ProjectSummary>, String> {
        self.call_sync(|reply| ProfileCmd::ListProjects { reply })
    }

    pub async fn get_project(&self, project_id: &str) -> Result<Option<ProjectSummary>, String> {
        let id = project_id.to_owned();
        self.call_async(|reply| ProfileCmd::GetProject {
            project_id: id,
            reply,
        })
        .await
    }

    pub fn get_project_sync(&self, project_id: &str) -> Result<Option<ProjectSummary>, String> {
        let id = project_id.to_owned();
        self.call_sync(|reply| ProfileCmd::GetProject {
            project_id: id,
            reply,
        })
    }

    pub async fn upsert_project(
        &self,
        input: UpsertProjectInput,
    ) -> Result<ProjectSummary, String> {
        self.call_async(|reply| ProfileCmd::UpsertProject { input, reply })
            .await
    }

    pub fn upsert_project_sync(&self, input: UpsertProjectInput) -> Result<ProjectSummary, String> {
        self.call_sync(|reply| ProfileCmd::UpsertProject { input, reply })
    }

    pub async fn delete_project(&self, project_id: &str) -> Result<bool, String> {
        let id = project_id.to_owned();
        self.call_async(|reply| ProfileCmd::DeleteProject {
            project_id: id,
            reply,
        })
        .await
    }

    pub fn delete_project_sync(&self, project_id: &str) -> Result<bool, String> {
        let id = project_id.to_owned();
        self.call_sync(|reply| ProfileCmd::DeleteProject {
            project_id: id,
            reply,
        })
    }

    pub async fn list_hosts(&self, include_deleted: bool) -> Result<Vec<HostEntry>, String> {
        self.call_async(|reply| ProfileCmd::ListHosts {
            include_deleted,
            reply,
        })
        .await
    }

    pub fn list_hosts_sync(&self, include_deleted: bool) -> Result<Vec<HostEntry>, String> {
        self.call_sync(|reply| ProfileCmd::ListHosts {
            include_deleted,
            reply,
        })
    }

    pub async fn get_host(&self, host_id: &str) -> Result<Option<HostEntry>, String> {
        let id = host_id.to_owned();
        self.call_async(|reply| ProfileCmd::GetHost { host_id: id, reply })
            .await
    }

    pub fn get_host_sync(&self, host_id: &str) -> Result<Option<HostEntry>, String> {
        let id = host_id.to_owned();
        self.call_sync(|reply| ProfileCmd::GetHost { host_id: id, reply })
    }

    pub async fn upsert_host(&self, input: UpsertHostInput) -> Result<HostEntry, String> {
        self.call_async(|reply| ProfileCmd::UpsertHost { input, reply })
            .await
    }

    pub fn upsert_host_sync(&self, input: UpsertHostInput) -> Result<HostEntry, String> {
        self.call_sync(|reply| ProfileCmd::UpsertHost { input, reply })
    }

    pub async fn delete_host(&self, host_id: &str, writer_host_id: &str) -> Result<bool, String> {
        let id = host_id.to_owned();
        let writer = writer_host_id.to_owned();
        self.call_async(|reply| ProfileCmd::DeleteHost {
            host_id: id,
            writer_host_id: writer,
            reply,
        })
        .await
    }

    pub fn delete_host_sync(&self, host_id: &str, writer_host_id: &str) -> Result<bool, String> {
        let id = host_id.to_owned();
        let writer = writer_host_id.to_owned();
        self.call_sync(|reply| ProfileCmd::DeleteHost {
            host_id: id,
            writer_host_id: writer,
            reply,
        })
    }

    pub async fn list_preferences(
        &self,
        include_deleted: bool,
    ) -> Result<Vec<PreferenceEntry>, String> {
        self.call_async(|reply| ProfileCmd::ListPreferences {
            include_deleted,
            reply,
        })
        .await
    }

    pub fn list_preferences_sync(
        &self,
        include_deleted: bool,
    ) -> Result<Vec<PreferenceEntry>, String> {
        self.call_sync(|reply| ProfileCmd::ListPreferences {
            include_deleted,
            reply,
        })
    }

    pub async fn get_preference(&self, key: &str) -> Result<Option<PreferenceEntry>, String> {
        let k = key.to_owned();
        self.call_async(|reply| ProfileCmd::GetPreference { key: k, reply })
            .await
    }

    pub fn get_preference_sync(&self, key: &str) -> Result<Option<PreferenceEntry>, String> {
        let k = key.to_owned();
        self.call_sync(|reply| ProfileCmd::GetPreference { key: k, reply })
    }

    pub async fn upsert_preference(&self, input: UpsertPreferenceInput) -> Result<(), String> {
        self.call_async(|reply| ProfileCmd::UpsertPreference { input, reply })
            .await
    }

    pub fn upsert_preference_sync(&self, input: UpsertPreferenceInput) -> Result<(), String> {
        self.call_sync(|reply| ProfileCmd::UpsertPreference { input, reply })
    }

    pub async fn get_default_model(&self) -> Result<Option<ModelSelection>, String> {
        self.call_async(|reply| ProfileCmd::GetDefaultModel { reply })
            .await
    }

    pub fn get_default_model_sync(&self) -> Result<Option<ModelSelection>, String> {
        self.call_sync(|reply| ProfileCmd::GetDefaultModel { reply })
    }

    pub async fn set_default_model(
        &self,
        selection: ModelSelection,
        writer_host_id: &str,
    ) -> Result<(), String> {
        let writer = writer_host_id.to_owned();
        self.call_async(|reply| ProfileCmd::SetDefaultModel {
            selection,
            writer_host_id: writer,
            reply,
        })
        .await
    }

    pub fn set_default_model_sync(
        &self,
        selection: ModelSelection,
        writer_host_id: &str,
    ) -> Result<(), String> {
        let writer = writer_host_id.to_owned();
        self.call_sync(|reply| ProfileCmd::SetDefaultModel {
            selection,
            writer_host_id: writer,
            reply,
        })
    }

    pub async fn list_operator_preferences(&self) -> Result<Vec<OperatorPreferenceView>, String> {
        self.call_async(|reply| ProfileCmd::ListOperatorPreferences { reply })
            .await
    }

    pub fn list_operator_preferences_sync(&self) -> Result<Vec<OperatorPreferenceView>, String> {
        self.call_sync(|reply| ProfileCmd::ListOperatorPreferences { reply })
    }

    pub async fn upsert_operator_preference(
        &self,
        input: UpsertOperatorPreferenceInput,
    ) -> Result<OperatorPreferenceView, String> {
        self.call_async(|reply| ProfileCmd::UpsertOperatorPreference { input, reply })
            .await
    }

    pub fn upsert_operator_preference_sync(
        &self,
        input: UpsertOperatorPreferenceInput,
    ) -> Result<OperatorPreferenceView, String> {
        self.call_sync(|reply| ProfileCmd::UpsertOperatorPreference { input, reply })
    }

    pub async fn delete_operator_preference(
        &self,
        key: &str,
        writer_host_id: &str,
    ) -> Result<bool, String> {
        let k = key.to_owned();
        let writer = writer_host_id.to_owned();
        self.call_async(|reply| ProfileCmd::DeleteOperatorPreference {
            key: k,
            writer_host_id: writer,
            reply,
        })
        .await
    }

    pub fn delete_operator_preference_sync(
        &self,
        key: &str,
        writer_host_id: &str,
    ) -> Result<bool, String> {
        let k = key.to_owned();
        let writer = writer_host_id.to_owned();
        self.call_sync(|reply| ProfileCmd::DeleteOperatorPreference {
            key: k,
            writer_host_id: writer,
            reply,
        })
    }

    pub async fn increment_explain_count(&self, writer_host_id: &str) -> Result<u64, String> {
        let writer = writer_host_id.to_owned();
        self.call_async(|reply| ProfileCmd::IncrementExplainCount {
            writer_host_id: writer,
            reply,
        })
        .await
    }

    pub fn increment_explain_count_sync(&self, writer_host_id: &str) -> Result<u64, String> {
        let writer = writer_host_id.to_owned();
        self.call_sync(|reply| ProfileCmd::IncrementExplainCount {
            writer_host_id: writer,
            reply,
        })
    }

    pub async fn list_browser_logins(
        &self,
        profile_id: Option<&str>,
        include_disabled: bool,
    ) -> Result<Vec<BrowserSavedLoginView>, String> {
        let pid = profile_id.map(str::to_owned);
        self.call_async(|reply| ProfileCmd::ListBrowserLogins {
            profile_id: pid,
            include_disabled,
            reply,
        })
        .await
    }

    pub async fn get_browser_login_meta(
        &self,
        profile_id: &str,
        origin: &str,
    ) -> Result<(Option<BrowserSavedLoginView>, bool), String> {
        let pid = profile_id.to_owned();
        let orig = origin.to_owned();
        self.call_async(|reply| ProfileCmd::GetBrowserLoginMeta {
            profile_id: pid,
            origin: orig,
            reply,
        })
        .await
    }

    pub async fn upsert_browser_login_meta(
        &self,
        input: UpsertBrowserLoginMetaInput,
    ) -> Result<BrowserSavedLoginView, String> {
        self.call_async(|reply| ProfileCmd::UpsertBrowserLoginMeta { input, reply })
            .await
    }

    pub async fn delete_browser_login_meta(
        &self,
        profile_id: &str,
        origin: &str,
        disable_auto_save: bool,
    ) -> Result<bool, String> {
        let pid = profile_id.to_owned();
        let orig = origin.to_owned();
        self.call_async(|reply| ProfileCmd::DeleteBrowserLoginMeta {
            profile_id: pid,
            origin: orig,
            disable_auto_save,
            reply,
        })
        .await
    }

    pub async fn export_sync_snapshot(&self) -> Result<ProfileSyncSnapshot, String> {
        self.call_async(|reply| ProfileCmd::ExportSyncSnapshot { reply })
            .await
    }

    pub fn export_sync_snapshot_sync(&self) -> Result<ProfileSyncSnapshot, String> {
        self.call_sync(|reply| ProfileCmd::ExportSyncSnapshot { reply })
    }

    pub async fn import_sync_snapshot(
        &self,
        remote: ProfileSyncSnapshot,
    ) -> Result<ProfileSyncSnapshot, String> {
        self.call_async(|reply| ProfileCmd::ImportSyncSnapshot { remote, reply })
            .await
    }

    pub async fn import_sync_snapshot_for_reconcile(
        &self,
        remote: ProfileSyncSnapshot,
    ) -> Result<PendingProfileSyncReconciliation, String> {
        #[allow(clippy::disallowed_methods)]
        let merged = self.import_sync_snapshot(remote).await?;
        Ok(PendingProfileSyncReconciliation { merged })
    }

    pub fn import_sync_snapshot_sync(
        &self,
        remote: ProfileSyncSnapshot,
    ) -> Result<ProfileSyncSnapshot, String> {
        self.call_sync(|reply| ProfileCmd::ImportSyncSnapshot { remote, reply })
    }

    pub async fn merge_sync(
        &self,
        remote: ProfileSyncSnapshot,
    ) -> Result<ProfileSyncSnapshot, String> {
        #[allow(clippy::disallowed_methods)]
        self.import_sync_snapshot(remote).await
    }

    pub fn merge_sync_sync(
        &self,
        remote: ProfileSyncSnapshot,
    ) -> Result<ProfileSyncSnapshot, String> {
        #[allow(clippy::disallowed_methods)]
        self.import_sync_snapshot_sync(remote)
    }

    pub async fn close(&self) -> Result<(), String> {
        self.call_async(|reply| ProfileCmd::Close { reply }).await
    }

    pub fn close_sync(&self) -> Result<(), String> {
        self.call_sync(|reply| ProfileCmd::Close { reply })
    }
}
