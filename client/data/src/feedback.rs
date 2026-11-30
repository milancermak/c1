use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux", test))]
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
    capture_macos(&dest)?;

    #[cfg(target_os = "linux")]
    capture_linux(&dest)?;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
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
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (id, file_name, dest);
        Err("Interactive screenshot capture is not configured on this platform".to_owned())
    }
}

#[cfg(target_os = "macos")]
fn capture_macos(dest: &Path) -> Result<(), String> {
    let status = Command::new("/usr/sbin/screencapture")
        .args(["-x", "-t", "png"])
        .arg(dest)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("failed to invoke screencapture: {err}"))?;
    if !status.success() {
        let _ = std::fs::remove_file(dest);
        return Err(
            "Screenshot capture failed (check macOS Screen Recording permission)".to_owned(),
        );
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
enum LinuxCapturePlan {
    GrimSlurp { grim: PathBuf, slurp: PathBuf },
    GrimFull { grim: PathBuf },
    SingleTool { bin: PathBuf, args: &'static [&'static str] },
}

#[cfg(any(target_os = "linux", test))]
fn is_valid_slurp_geometry(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((pos, size)) = trimmed.split_once(' ') else {
        return false;
    };
    let Some((x, y)) = pos.split_once(',') else {
        return false;
    };
    let Some((w, h)) = size.split_once('x') else {
        return false;
    };
    x.parse::<i32>().is_ok()
        && y.parse::<i32>().is_ok()
        && w.parse::<u32>().is_ok_and(|v| v > 0)
        && h.parse::<u32>().is_ok_and(|v| v > 0)
}

#[cfg(any(target_os = "linux", test))]
fn find_executable_in_path(name: &str, path_var: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn select_linux_capture_plan(
    path_var: &str,
    has_wayland: bool,
    has_x11: bool,
) -> Result<LinuxCapturePlan, String> {
    if !has_wayland && !has_x11 {
        return Err(
            "No active Linux graphical session found (WAYLAND_DISPLAY / DISPLAY unset)".to_owned(),
        );
    }
    if has_wayland {
        if let Some(grim) = find_executable_in_path("grim", path_var) {
            if let Some(slurp) = find_executable_in_path("slurp", path_var) {
                return Ok(LinuxCapturePlan::GrimSlurp { grim, slurp });
            }
            return Ok(LinuxCapturePlan::GrimFull { grim });
        }
    }
    let fallbacks: [(&str, &[&str]); 4] = [
        ("gnome-screenshot", &["-a", "-f"]),
        ("spectacle", &["-r", "-b", "-n", "-o"]),
        ("scrot", &["-s"]),
        ("maim", &["-s"]),
    ];
    for (tool, args) in fallbacks {
        if let Some(bin) = find_executable_in_path(tool, path_var) {
            return Ok(LinuxCapturePlan::SingleTool { bin, args });
        }
    }
    Err(
        "No supported Linux screenshot tool found (install grim + slurp on Wayland, or gnome-screenshot / spectacle / scrot / maim on X11)"
            .to_owned(),
    )
}

#[cfg(any(target_os = "linux", test))]
fn run_linux_capture(
    dest: &Path,
    path_var: &str,
    has_wayland: bool,
    has_x11: bool,
) -> Result<(), String> {
    let plan = select_linux_capture_plan(path_var, has_wayland, has_x11)?;
    match plan {
        LinuxCapturePlan::GrimSlurp { grim, slurp } => {
            let sel = Command::new(&slurp)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|err| format!("failed to invoke slurp: {err}"))?;
            if !sel.status.success() {
                let stderr = String::from_utf8_lossy(&sel.stderr);
                if stderr.trim().is_empty()
                    || stderr.to_ascii_lowercase().contains("cancel")
                {
                    return Err("Screenshot capture cancelled".to_owned());
                }
                return Err(format!("slurp region selection failed: {}", stderr.trim()));
            }
            let geometry = String::from_utf8_lossy(&sel.stdout).trim().to_owned();
            if !is_valid_slurp_geometry(&geometry) {
                return Err(format!("slurp returned invalid geometry: {geometry:?}"));
            }
            let status = Command::new(&grim)
                .args(["-t", "png", "-g"])
                .arg(&geometry)
                .arg(dest)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|err| format!("failed to invoke grim: {err}"))?;
            if !status.status.success() {
                let _ = std::fs::remove_file(dest);
                let stderr = String::from_utf8_lossy(&status.stderr);
                return Err(format!("grim screenshot capture failed: {}", stderr.trim()));
            }
            Ok(())
        }
        LinuxCapturePlan::GrimFull { grim } => {
            let status = Command::new(&grim)
                .args(["-t", "png"])
                .arg(dest)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|err| format!("failed to invoke grim: {err}"))?;
            if !status.status.success() {
                let _ = std::fs::remove_file(dest);
                let stderr = String::from_utf8_lossy(&status.stderr);
                return Err(format!("grim screenshot capture failed: {}", stderr.trim()));
            }
            Ok(())
        }
        LinuxCapturePlan::SingleTool { bin, args } => {
            let status = Command::new(&bin)
                .args(args)
                .arg(dest)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|err| format!("failed to invoke {}: {err}", bin.display()))?;
            if !status.status.success() {
                let _ = std::fs::remove_file(dest);
                let stderr = String::from_utf8_lossy(&status.stderr);
                let msg = stderr.trim();
                if msg.is_empty() {
                    return Err("Screenshot capture cancelled or failed".to_owned());
                }
                return Err(format!("Screenshot capture failed: {msg}"));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn capture_linux(dest: &Path) -> Result<(), String> {
    let path_var = std::env::var("PATH").unwrap_or_default();
    let has_wayland = std::env::var("WAYLAND_DISPLAY")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let has_x11 = std::env::var("DISPLAY")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    run_linux_capture(dest, &path_var, has_wayland, has_x11)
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

    fn write_stub_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn slurp_geometry_validator_accepts_valid_boxes_and_rejects_malformed() {
        assert!(is_valid_slurp_geometry("10,20 300x200"));
        assert!(is_valid_slurp_geometry("-1920,0 1280x720\n"));
        assert!(!is_valid_slurp_geometry(""));
        assert!(!is_valid_slurp_geometry("10,20 0x200"));
        assert!(!is_valid_slurp_geometry("10,20 300x0"));
        assert!(!is_valid_slurp_geometry("-g 10,20 300x200"));
        assert!(!is_valid_slurp_geometry("10,20;rm -rf /"));
    }

    #[test]
    fn linux_capture_executes_grim_slurp_handles_cancel_and_falls_back() {
        let base = std::env::temp_dir().join(format!("c1-linux-cap-{}", now_ms()));
        let bin_dir = base.join("bin");
        let empty_dir = base.join("empty");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&empty_dir).unwrap();

        // Missing graphical session fails closed with clear message.
        let no_display = select_linux_capture_plan(&bin_dir.to_string_lossy(), false, false);
        assert!(no_display.unwrap_err().contains("graphical session"));

        // Missing tools fails closed with install guidance.
        let no_tools = select_linux_capture_plan(&empty_dir.to_string_lossy(), true, false);
        assert!(no_tools.unwrap_err().contains("grim + slurp"));

        // Wayland grim + slurp happy path.
        let geom_log = base.join("grim-args.txt");
        write_stub_script(&bin_dir, "slurp", "#!/bin/sh\nprintf '12,34 640x480\\n'\n");
        write_stub_script(
            &bin_dir,
            "grim",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nfor last; do :; done\nprintf 'PNGDATA' > \"$last\"\n",
                geom_log.display()
            ),
        );
        let dest = base.join("out.png");
        run_linux_capture(&dest, &bin_dir.to_string_lossy(), true, false).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"PNGDATA");
        let args_seen = std::fs::read_to_string(&geom_log).unwrap();
        assert_eq!(
            args_seen.lines().collect::<Vec<_>>(),
            vec!["-t", "png", "-g", "12,34 640x480", &dest.to_string_lossy()]
        );

        // User cancelling slurp (Esc -> exit 1 with "selection cancelled") returns clean cancel error.
        write_stub_script(
            &bin_dir,
            "slurp",
            "#!/bin/sh\necho 'selection cancelled' >&2\nexit 1\n",
        );
        let dest_cancel = base.join("cancel.png");
        let cancel_err =
            run_linux_capture(&dest_cancel, &bin_dir.to_string_lossy(), true, false).unwrap_err();
        assert_eq!(cancel_err, "Screenshot capture cancelled");
        assert!(!dest_cancel.exists());

        // Without slurp on Wayland, falls back to full-screen grim.
        std::fs::remove_file(bin_dir.join("slurp")).unwrap();
        let dest_full = base.join("full.png");
        run_linux_capture(&dest_full, &bin_dir.to_string_lossy(), true, false).unwrap();
        assert_eq!(std::fs::read(&dest_full).unwrap(), b"PNGDATA");
        let full_args = std::fs::read_to_string(&geom_log).unwrap();
        assert_eq!(
            full_args.lines().collect::<Vec<_>>(),
            vec!["-t", "png", &dest_full.to_string_lossy()]
        );

        // On X11 without Wayland, uses scrot/maim/etc.
        write_stub_script(
            &bin_dir,
            "scrot",
            "#!/bin/sh\nprintf 'X11PNG' > \"$2\"\n",
        );
        let dest_x11 = base.join("x11.png");
        run_linux_capture(&dest_x11, &bin_dir.to_string_lossy(), false, true).unwrap();
        assert_eq!(std::fs::read(&dest_x11).unwrap(), b"X11PNG");

        let _ = std::fs::remove_dir_all(&base);
    }
}
