use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct CapturedAttachment {
    pub id: String,
    pub file_name: String,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SavedFeedback {
    pub feedback_id: String,
    pub path: String,
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|err| format!("failed to create feedback directory {}: {err}", path.display()))?;
    let _ = std::fs::set_permissions(path, Permissions::from_mode(0o700));
    Ok(())
}

pub fn resolve_feedback_root() -> PathBuf {
    if let Ok(explicit) = std::env::var("C1_FEEDBACK_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(data_dir) = std::env::var("C1_DATA_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("feedback");
        }
    }
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"));
    #[cfg(target_os = "macos")]
    {
        home.join("Library")
            .join("Application Support")
            .join("c1")
            .join("data")
            .join("feedback")
    }
    #[cfg(not(target_os = "macos"))]
    {
        home.join(".local")
            .join("share")
            .join("c1")
            .join("data")
            .join("feedback")
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Captures a PNG screenshot into the private `0700` feedback captures directory.
/// When `C1_FEEDBACK_CAPTURE_PNG` is set (for isolated automated tests), copies
/// that synthetic PNG instead of invoking macOS `screencapture` on the desktop.
pub fn capture_screenshot(root: &Path) -> Result<CapturedAttachment, String> {
    let captures_dir = root.join("captures");
    ensure_private_dir(&captures_dir)?;

    let ts = now_ms();
    let id = format!("cap-{ts}");
    let file_name = format!("{id}.png");
    let dest = captures_dir.join(&file_name);

    if let Ok(fixture) = std::env::var("C1_FEEDBACK_CAPTURE_PNG") {
        let trimmed = fixture.trim();
        if !trimmed.is_empty() {
            std::fs::copy(trimmed, &dest)
                .map_err(|err| format!("failed to copy feedback capture fixture: {err}"))?;
            let _ = std::fs::set_permissions(&dest, Permissions::from_mode(0o600));
            let size_bytes = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
            return Ok(CapturedAttachment {
                id,
                file_name,
                path: dest.to_string_lossy().into_owned(),
                size_bytes,
            });
        }
    }

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("/usr/sbin/screencapture")
            .args(["-x", "-t", "png"])
            .arg(&dest)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|err| format!("failed to invoke screencapture: {err}"))?;
        if !status.success() {
            let _ = std::fs::remove_file(&dest);
            return Err(
                "Screenshot capture failed (check macOS Screen Recording permission)".to_owned(),
            );
        }
        let _ = std::fs::set_permissions(&dest, Permissions::from_mode(0o600));
        let size_bytes = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        if size_bytes == 0 {
            let _ = std::fs::remove_file(&dest);
            return Err("Screenshot capture produced an empty image".to_owned());
        }

        Ok(CapturedAttachment {
            id,
            file_name,
            path: dest.to_string_lossy().into_owned(),
            size_bytes,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (id, file_name, dest);
        Err("Interactive screenshot capture is not configured on this platform".to_owned())
    }
}

/// Removes a previously captured screenshot strictly inside `<root>/captures/`.
pub fn remove_capture(root: &Path, attachment_path: &str) -> Result<(), String> {
    let captures_dir = root.join("captures");
    let canonical_dir = std::fs::canonicalize(&captures_dir)
        .map_err(|_| "captures directory does not exist".to_owned())?;
    let target = Path::new(attachment_path);
    let canonical_target = std::fs::canonicalize(target)
        .map_err(|_| "capture attachment does not exist".to_owned())?;
    if !canonical_target.starts_with(&canonical_dir) || canonical_target == canonical_dir {
        return Err("Refusing to remove file outside feedback captures directory".to_owned());
    }
    std::fs::remove_file(&canonical_target)
        .map_err(|err| format!("failed to remove screenshot capture: {err}"))
}

/// Persists a local, reviewable feedback bundle (`0600` JSON, zero credentials).
pub fn save_feedback_bundle(
    root: &Path,
    project_id: &str,
    owner_id: &str,
    message: &str,
    attachments: &[CapturedAttachment],
) -> Result<SavedFeedback, String> {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return Err("Feedback message cannot be empty".to_owned());
    }
    ensure_private_dir(root)?;
    let ts = now_ms();
    let feedback_id = format!("fb-{ts}");
    let dest = root.join(format!("{feedback_id}.json"));

    let payload = serde_json::json!({
        "feedbackId": feedback_id,
        "createdAtMs": ts,
        "projectId": project_id,
        "ownerId": owner_id,
        "message": trimmed,
        "attachments": attachments.iter().map(|a| serde_json::json!({
            "id": a.id,
            "fileName": a.file_name,
            "path": a.path,
            "sizeBytes": a.size_bytes,
        })).collect::<Vec<_>>(),
    });
    let encoded = serde_json::to_string_pretty(&payload)
        .map_err(|err| format!("failed to encode feedback JSON: {err}"))?;

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&dest)
        .map_err(|err| format!("failed to create feedback bundle: {err}"))?;
    file.write_all(encoded.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|err| format!("failed to write feedback bundle: {err}"))?;
    let _ = std::fs::set_permissions(&dest, Permissions::from_mode(0o600));

    Ok(SavedFeedback {
        feedback_id,
        path: dest.to_string_lossy().into_owned(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn feedback_bundle_saves_and_refuses_outside_capture_removal() {
        let base = std::env::temp_dir().join(format!("c1-fb-test-{}", now_ms()));
        let captures = base.join("captures");
        ensure_private_dir(&captures).unwrap();
        let cap = captures.join("cap-1.png");
        std::fs::write(&cap, b"png-bytes").unwrap();
        let outside = base.join("outside.txt");
        std::fs::write(&outside, b"keep").unwrap();

        assert!(remove_capture(&base, outside.to_string_lossy().as_ref()).is_err());
        assert!(outside.exists());

        let saved = save_feedback_bundle(
            &base,
            "proj-1",
            "macbook",
            "Smooth native UX!",
            &[CapturedAttachment {
                id: "cap-1".to_owned(),
                file_name: "cap-1.png".to_owned(),
                path: cap.to_string_lossy().into_owned(),
                size_bytes: 9,
            }],
        )
        .unwrap();
        assert!(Path::new(&saved.path).is_file());
        let mode = std::fs::metadata(&saved.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        remove_capture(&base, cap.to_string_lossy().as_ref()).unwrap();
        assert!(!cap.exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
