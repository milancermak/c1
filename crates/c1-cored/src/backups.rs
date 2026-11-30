//! Verified local SQLite project backups (`0600` permissions + SHA-256 manifest + `PRAGMA integrity_check`).

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use c1_proto::core::ProjectBackupView;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::authority::{read_live_snapshot_copy_sync, sha256_bytes};
use crate::shared::is_safe_id;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn project_backups_dir(data_dir: &Path, project_id: &str) -> Result<PathBuf, String> {
    if !is_safe_id(project_id) {
        return Err(format!("Invalid projectId for backups: {project_id}"));
    }
    Ok(data_dir.join("backups").join(project_id))
}

fn write_atomic_0600(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = PathBuf::from(format!("{}.tmp.{}", target.display(), std::process::id()));
    if tmp.exists() {
        let _ = std::fs::remove_file(&tmp);
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("failed to write {}: {e}", tmp.display())
        })?;
    drop(file);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to chmod {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, target).map_err(|e| {
        format!(
            "failed to rename {} -> {}: {e}",
            tmp.display(),
            target.display()
        )
    })
}

#[derive(Debug, Clone)]
pub struct CreateProjectBackupParams {
    pub data_dir: PathBuf,
    pub project_id: String,
    pub db_path: PathBuf,
    pub epoch: u64,
    pub owner_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupVerificationResult {
    pub backup_id: String,
    pub valid: bool,
    pub sha256_ok: bool,
    pub integrity_ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBackupBytes {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub backup_epoch: u64,
}

/// Creates a consistent, verified local SQLite backup (`backups/<project_id>/<backup_id>/snapshot.sqlite`
/// + `manifest.json`) with `0700`/`0600` permissions and SHA-256 manifest.
pub fn create_project_backup_sync(
    params: &CreateProjectBackupParams,
) -> Result<ProjectBackupView, String> {
    let project_dir = project_backups_dir(&params.data_dir, &params.project_id)?;
    std::fs::create_dir_all(&project_dir)
        .map_err(|e| format!("failed to create backup dir {}: {e}", project_dir.display()))?;
    std::fs::set_permissions(&project_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to chmod backup dir {}: {e}", project_dir.display()))?;

    let created_at_ms = now_unix_ms();
    let suffix = &Uuid::now_v7().simple().to_string()[..6];
    let backup_id = format!("bkp-{created_at_ms}-e{}-{suffix}", params.epoch);
    let snap = read_live_snapshot_copy_sync(&params.db_path)?;

    let entry_dir = project_dir.join(&backup_id);
    std::fs::create_dir_all(&entry_dir).map_err(|e| {
        format!(
            "failed to create backup entry dir {}: {e}",
            entry_dir.display()
        )
    })?;
    std::fs::set_permissions(&entry_dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
        format!(
            "failed to chmod backup entry dir {}: {e}",
            entry_dir.display()
        )
    })?;

    let sqlite_path = entry_dir.join("snapshot.sqlite");
    write_atomic_0600(&sqlite_path, &snap.bytes)?;

    let view = ProjectBackupView {
        backup_id: backup_id.clone(),
        project_id: params.project_id.clone(),
        epoch: params.epoch,
        owner_id: params.owner_id.clone(),
        path: sqlite_path.display().to_string(),
        sha256: snap.sha256,
        size_bytes: snap.bytes.len() as u64,
        created_at_ms,
    };

    let manifest_path = entry_dir.join("manifest.json");
    let mut manifest_json = serde_json::to_string_pretty(&view)
        .map_err(|e| format!("failed to serialize backup manifest: {e}"))?;
    manifest_json.push('\n');
    write_atomic_0600(&manifest_path, manifest_json.as_bytes())?;

    Ok(view)
}

fn resolve_backup_files(project_dir: &Path, backup_id: &str) -> Option<(PathBuf, PathBuf)> {
    let dir_manifest = project_dir.join(backup_id).join("manifest.json");
    let dir_sqlite = project_dir.join(backup_id).join("snapshot.sqlite");
    if dir_manifest.is_file() && dir_sqlite.is_file() {
        return Some((dir_manifest, dir_sqlite));
    }

    let flat_meta = project_dir.join(format!("{backup_id}.meta.json"));
    let flat_sqlite = project_dir.join(format!("{backup_id}.sqlite"));
    if flat_meta.is_file() && flat_sqlite.is_file() {
        return Some((flat_meta, flat_sqlite));
    }
    None
}

pub fn list_project_backups_sync(
    data_dir: &Path,
    project_id: &str,
) -> Result<Vec<ProjectBackupView>, String> {
    let dir = project_backups_dir(data_dir, project_id)?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries =
        std::fs::read_dir(&dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    let mut items = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let meta_candidate = if path.is_dir() {
            Some(path.join("manifest.json"))
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".meta.json"))
        {
            Some(path)
        } else {
            None
        };
        let Some(meta_path) = meta_candidate else {
            continue;
        };
        let Ok(raw) = std::fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<ProjectBackupView>(&raw) else {
            continue;
        };
        if !parsed.backup_id.is_empty() && Path::new(&parsed.path).is_file() {
            items.push(parsed);
        }
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
    items.truncate(20);
    Ok(items)
}

pub fn verify_project_backup_sync(
    data_dir: &Path,
    project_id: &str,
    backup_id: &str,
) -> BackupVerificationResult {
    if !is_safe_id(backup_id) {
        return BackupVerificationResult {
            backup_id: backup_id.to_owned(),
            valid: false,
            sha256_ok: false,
            integrity_ok: false,
            detail: format!("Invalid backupId: {backup_id}"),
        };
    }
    let Ok(dir) = project_backups_dir(data_dir, project_id) else {
        return BackupVerificationResult {
            backup_id: backup_id.to_owned(),
            valid: false,
            sha256_ok: false,
            integrity_ok: false,
            detail: format!("Invalid projectId: {project_id}"),
        };
    };
    let Some((manifest_path, sqlite_path)) = resolve_backup_files(&dir, backup_id) else {
        return BackupVerificationResult {
            backup_id: backup_id.to_owned(),
            valid: false,
            sha256_ok: false,
            integrity_ok: false,
            detail: format!("Backup {backup_id} not found"),
        };
    };

    let meta = match std::fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<ProjectBackupView>(&raw).ok())
    {
        Some(m) => m,
        None => {
            return BackupVerificationResult {
                backup_id: backup_id.to_owned(),
                valid: false,
                sha256_ok: false,
                integrity_ok: false,
                detail: format!("Malformed manifest for backup {backup_id}"),
            };
        }
    };

    let bytes = match std::fs::read(&sqlite_path) {
        Ok(b) => b,
        Err(err) => {
            return BackupVerificationResult {
                backup_id: backup_id.to_owned(),
                valid: false,
                sha256_ok: false,
                integrity_ok: false,
                detail: format!("Failed to read snapshot: {err}"),
            };
        }
    };

    let actual_sha = sha256_bytes(&bytes);
    let sha256_ok = actual_sha == meta.sha256;

    #[allow(clippy::disallowed_methods)]
    let (integrity_ok, integrity_msg) = match Connection::open_with_flags(
        &sqlite_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(conn) => {
            match conn.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0)) {
                Ok(msg) => {
                    let ok = msg == "ok";
                    (ok, msg)
                }
                Err(err) => (false, err.to_string()),
            }
        }
        Err(err) => (false, err.to_string()),
    };

    let valid = sha256_ok && integrity_ok;
    let short_sha: String = actual_sha.chars().take(12).collect();
    let detail = if valid {
        format!(
            "Verified SHA-256 ({short_sha}…) and SQLite integrity_check=ok ({} bytes)",
            bytes.len()
        )
    } else {
        let sha_label = if sha256_ok { "ok" } else { "MISMATCH" };
        format!("SHA-256={sha_label}, SQLite={integrity_msg}")
    };

    BackupVerificationResult {
        backup_id: backup_id.to_owned(),
        valid,
        sha256_ok,
        integrity_ok,
        detail,
    }
}

pub fn read_verified_backup_bytes_sync(
    data_dir: &Path,
    project_id: &str,
    backup_id: &str,
) -> Result<VerifiedBackupBytes, String> {
    let check = verify_project_backup_sync(data_dir, project_id, backup_id);
    if !check.valid {
        return Err(format!(
            "Refusing restore of unverified backup {backup_id}: {}",
            check.detail
        ));
    }
    let dir = project_backups_dir(data_dir, project_id)?;
    let (manifest_path, sqlite_path) = resolve_backup_files(&dir, backup_id)
        .ok_or_else(|| format!("Backup {backup_id} disappeared during verification"))?;
    let raw_meta = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read backup manifest: {e}"))?;
    let meta: ProjectBackupView = serde_json::from_str(&raw_meta)
        .map_err(|e| format!("failed to parse backup manifest: {e}"))?;
    let bytes =
        std::fs::read(&sqlite_path).map_err(|e| format!("failed to read backup snapshot: {e}"))?;

    Ok(VerifiedBackupBytes {
        bytes,
        sha256: meta.sha256,
        backup_epoch: meta.epoch,
    })
}
