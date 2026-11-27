use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Environment variable allowing tests or operators to pin a specific Chromium/Chrome binary.
pub const ENV_BROWSER_EXECUTABLE: &str = "C1_BROWSER_EXECUTABLE";

const SYSTEM_MAC_CANDIDATES: &[&str] = &[
    "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
];

const PATH_BINARY_CANDIDATES: &[&str] = &[
    "chrome-headless-shell",
    "google-chrome-for-testing",
    "google-chrome-stable",
    "google-chrome",
    "chromium",
    "chromium-browser",
];

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_in_managed_dir(cache_dir: &Path) -> Option<PathBuf> {
    let browsers_dir = cache_dir.join("browsers");
    let entries = std::fs::read_dir(browsers_dir).ok()?;
    for entry in entries.flatten() {
        let dir = entry.path();
        for rel in [
            "chrome-headless-shell",
            "chrome-headless-shell-mac-arm64/chrome-headless-shell",
            "chrome-headless-shell-mac-x64/chrome-headless-shell",
            "chrome-headless-shell-linux64/chrome-headless-shell",
            "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome",
        ] {
            let candidate = dir.join(rel);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Discovers a usable local Chromium / Chrome for Testing / Google Chrome binary without
/// downloading anything over the network.
pub fn discover_browser_executable(cache_dir: Option<&Path>) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var(ENV_BROWSER_EXECUTABLE) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_executable_file(&p) {
                return Some(p);
            }
        }
    }

    if let Some(cache) = cache_dir
        && let Some(managed) = find_in_managed_dir(cache)
    {
        return Some(managed);
    }

    #[cfg(target_os = "macos")]
    {
        for candidate in SYSTEM_MAC_CANDIDATES {
            let p = PathBuf::from(candidate);
            if is_executable_file(&p) {
                return Some(p);
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = SYSTEM_MAC_CANDIDATES;
    }

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            for bin_name in PATH_BINARY_CANDIDATES {
                let candidate = dir.join(bin_name);
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

/// Verifies `bytes` against an expected lowercase/uppercase 64-char SHA-256 hex digest.
pub fn verify_sha256_bytes(bytes: &[u8], expected_sha256_hex: &str) -> Result<(), String> {
    let normalized = expected_sha256_hex.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected_sha256_hex must be a 64-character hex SHA-256 digest".to_owned());
    }
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex::encode(hasher.finalize());
    if actual != normalized {
        return Err(format!(
            "browser artifact SHA-256 mismatch: expected {normalized}, got {actual}"
        ));
    }
    Ok(())
}

/// Builds hardened Chromium CLI flags for headless pipe-controlled automation:
/// - `--remote-debugging-pipe` (fd 3/4, zero TCP port opened)
/// - `--use-mock-keychain` + `--password-store=basic` (prevents macOS login Keychain modal popups)
/// - Disables Google background networking, sync, telemetry, CrUX, default apps, and component updater
pub fn build_chrome_launch_args(user_data_dir: &Path, proxy_server: Option<&str>) -> Vec<String> {
    let is_headless_shell = user_data_dir
        .to_str()
        .is_some_and(|s| s.contains("headless-shell"));
    let _ = is_headless_shell;

    let mut args = vec![
        "--headless=new".to_owned(),
        "--remote-debugging-pipe".to_owned(),
        format!("--user-data-dir={}", user_data_dir.display()),
        "--window-size=1280,800".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--use-mock-keychain".to_owned(),
        "--password-store=basic".to_owned(),
        "--disable-background-networking".to_owned(),
        "--disable-background-timer-throttling".to_owned(),
        "--disable-backgrounding-occluded-windows".to_owned(),
        "--disable-breakpad".to_owned(),
        "--disable-client-side-phishing-detection".to_owned(),
        "--disable-component-update".to_owned(),
        "--disable-default-apps".to_owned(),
        "--disable-dev-shm-usage".to_owned(),
        "--disable-domain-reliability".to_owned(),
        "--disable-extensions".to_owned(),
        "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider"
            .to_owned(),
        "--disable-hang-monitor".to_owned(),
        "--disable-ipc-flooding-protection".to_owned(),
        "--disable-popup-blocking".to_owned(),
        "--disable-prompt-on-repost".to_owned(),
        "--disable-renderer-backgrounding".to_owned(),
        "--disable-sync".to_owned(),
        "--metrics-recording-only".to_owned(),
        "--mute-audio".to_owned(),
        "--force-RendererAccessibility".to_owned(),
        "about:blank".to_owned(),
    ];

    if let Some(proxy) = proxy_server.map(str::trim).filter(|s| !s.is_empty()) {
        // Insert before trailing `about:blank` positional URL.
        let insert_idx = args.len().saturating_sub(1);
        args.insert(insert_idx, format!("--proxy-server={proxy}"));
    }

    args
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sha256_verifier_accepts_exact_digest_and_rejects_mismatch() {
        let payload = b"c1-browser-verified-artifact";
        let mut h = Sha256::new();
        h.update(payload);
        let digest = hex::encode(h.finalize());

        verify_sha256_bytes(payload, &digest).unwrap();
        verify_sha256_bytes(payload, &digest.to_ascii_uppercase()).unwrap();
        assert!(verify_sha256_bytes(b"tampered", &digest).is_err());
        assert!(verify_sha256_bytes(payload, "short").is_err());
    }

    #[test]
    fn launch_args_use_pipe_mock_keychain_and_disable_telemetry() {
        let args = build_chrome_launch_args(Path::new("/tmp/c1-prof"), Some("http://127.0.0.1:8888"));
        assert!(args.iter().any(|a| a == "--remote-debugging-pipe"));
        assert!(!args.iter().any(|a| a.starts_with("--remote-debugging-port")));
        assert!(args.iter().any(|a| a == "--use-mock-keychain"));
        assert!(args.iter().any(|a| a == "--password-store=basic"));
        assert!(args.iter().any(|a| a == "--disable-background-networking"));
        assert!(args.iter().any(|a| a == "--proxy-server=http://127.0.0.1:8888"));
        assert_eq!(args.last().map(String::as_str), Some("about:blank"));
    }
}
