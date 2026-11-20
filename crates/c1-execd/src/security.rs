use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use hmac::{Hmac, Mac};
use rustix::fs::{Mode, OFlags, openat};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TicketVerifier {
    secret: Vec<u8>,
    executor_id: String,
    generation: String,
    workspace_root: String,
}

impl TicketVerifier {
    pub fn new(
        secret: Vec<u8>,
        executor_id: String,
        generation: String,
        workspace_root: String,
    ) -> Self {
        Self {
            secret,
            executor_id,
            generation,
            workspace_root,
        }
    }

    pub fn verify(
        &self,
        ticket_hex: &str,
        project_id: &str,
        epoch: u64,
        action: &str,
        idempotency_key: &str,
        payload_digest: &str,
    ) -> Result<(), String> {
        let provided = hex::decode(ticket_hex).map_err(|_| "malformed capability ticket".to_owned())?;
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|_| "invalid verifier secret".to_owned())?;
        let canonical = format!(
            "c1.ticket/1|{}|{}|{}|{}|{}|{}|{}|{}",
            project_id,
            epoch,
            self.executor_id,
            self.generation,
            self.workspace_root,
            action,
            idempotency_key,
            payload_digest,
        );
        mac.update(canonical.as_bytes());
        mac.verify_slice(&provided)
            .map_err(|_| "capability ticket verification failed".to_owned())
    }
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Resolves `requested` inside `workspace_root` without allowing `..` traversal
/// or symlinks pointing outside the workspace root.
pub fn resolve_contained_dir(workspace_root: &Path, requested: Option<&str>) -> Result<PathBuf, String> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| format!("failed to canonicalize workspace root: {err}"))?;
    let Some(rel) = requested else {
        return Ok(canonical_root);
    };
    let req_path = Path::new(rel);
    let candidate = if req_path.is_absolute() {
        req_path.to_path_buf()
    } else {
        canonical_root.join(req_path)
    };
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|err| format!("path resolution failed: {err}"))?;
    if !canonical.starts_with(&canonical_root) {
        return Err("path escapes workspace root".to_owned());
    }
    Ok(canonical)
}

/// Reads a regular file inside `workspace_root` walking each segment via `openat`
/// with `O_NOFOLLOW` so symlinks cannot escape workspace containment.
pub fn read_contained_file(workspace_root: &Path, requested: &str) -> Result<String, String> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| format!("failed to canonicalize workspace root: {err}"))?;
    let req_path = Path::new(requested);
    let relative = if req_path.is_absolute() {
        req_path
            .strip_prefix(&canonical_root)
            .map_err(|_| "path escapes workspace root".to_owned())?
    } else {
        req_path
    };

    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path traversal outside workspace is forbidden".to_owned());
            }
        }
    }
    let Some((leaf, dirs)) = segments.split_last() else {
        return Err("cannot read workspace root directory as file".to_owned());
    };

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| format!("open workspace root failed: {err}"))?;

    for seg in dirs {
        dir_fd = openat(
            &dir_fd,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| format!("open directory segment failed (symlinks forbidden): {err}"))?;
    }

    let file_fd = openat(
        &dir_fd,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| format!("open file failed (symlinks forbidden): {err}"))?;

    let file = File::from(file_fd);
    let metadata = file
        .metadata()
        .map_err(|err| format!("stat failed: {err}"))?;
    if !metadata.is_file() {
        return Err("target is not a regular file".to_owned());
    }
    if metadata.len() > MAX_READ_BYTES {
        return Err(format!("file exceeds {MAX_READ_BYTES} byte read limit"));
    }
    let mut content = String::new();
    file.take(MAX_READ_BYTES)
        .read_to_string(&mut content)
        .map_err(|err| format!("utf-8 read failed: {err}"))?;
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_parent_traversal_and_symlink_escape() {
        let base = std::env::temp_dir().join(format!("c1-sec-test-{}", uuid::Uuid::new_v4()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let outside = base.join("secret.txt");
        std::fs::write(&outside, "top-secret").unwrap();
        std::fs::write(ws.join("ok.txt"), "hello").unwrap();
        symlink(&outside, ws.join("escape-link")).unwrap();

        assert_eq!(read_contained_file(&ws, "ok.txt").unwrap(), "hello");
        assert!(read_contained_file(&ws, "../secret.txt").is_err());
        assert!(read_contained_file(&ws, "escape-link").is_err());
        assert!(resolve_contained_dir(&ws, Some("..")).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
