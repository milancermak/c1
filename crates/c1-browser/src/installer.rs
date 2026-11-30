use std::path::{Path, PathBuf};

use serde_json::{Value as JsonValue, json};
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
/// - `--disable-blink-features=AutomationControlled` (keeps native `navigator.webdriver === false`)
/// - `--use-mock-keychain` + `--password-store=basic` (prevents macOS login Keychain modal popups)
/// - Disables Google background networking, sync, telemetry, CrUX, default apps, and component updater
pub fn build_chrome_launch_args(user_data_dir: &Path, proxy_server: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--headless=new".to_owned(),
        "--remote-debugging-pipe".to_owned(),
        "--disable-blink-features=AutomationControlled".to_owned(),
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

fn extract_chromium_version(raw_product: &str, clean_ua: &str) -> Option<String> {
    if let Some((_, ver)) = raw_product.trim().split_once('/') {
        let trimmed = ver.trim();
        if trimmed.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            return Some(trimmed.to_owned());
        }
    }
    for prefix in ["Chrome/", "Chromium/"] {
        if let Some(idx) = clean_ua.find(prefix) {
            let rest = &clean_ua[idx + prefix.len()..];
            let ver = rest.split_whitespace().next().unwrap_or("").trim();
            if ver.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return Some(ver.to_owned());
            }
        }
    }
    None
}

/// Builds `Emulation.setUserAgentOverride` parameters from `Browser.getVersion()` output so
/// `--headless=new` mirrors the exact Chromium build version, platform, and architecture across
/// `User-Agent`, `Sec-CH-UA*`, and `navigator.userAgentData` without leaking `"HeadlessChrome"`.
pub fn build_clean_user_agent_override(raw_user_agent: &str, raw_product: &str) -> Option<JsonValue> {
    let clean_ua = raw_user_agent
        .trim()
        .replace("HeadlessChrome/", "Chrome/")
        .replace("HeadlessChromium/", "Chromium/");
    if clean_ua.is_empty() {
        return None;
    }

    let Some(full_version) = extract_chromium_version(raw_product, &clean_ua) else {
        return Some(json!({ "userAgent": clean_ua }));
    };
    let major = full_version
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("136");

    let (platform, platform_version) = if clean_ua.contains("Macintosh") {
        ("macOS", "15.0.0")
    } else if clean_ua.contains("Windows") {
        ("Windows", "15.0.0")
    } else if clean_ua.contains("Android") {
        ("Android", "14.0.0")
    } else if cfg!(target_os = "macos") {
        ("macOS", "15.0.0")
    } else if cfg!(target_os = "windows") {
        ("Windows", "15.0.0")
    } else {
        ("Linux", "6.8.0")
    };

    let architecture = if cfg!(target_arch = "aarch64") {
        "arm"
    } else {
        "x86"
    };

    let include_google_chrome =
        !raw_product.contains("Chromium") || raw_product.contains("HeadlessChrome") || raw_product.contains("Chrome");

    let mut brands = vec![
        json!({ "brand": "Not:A-Brand", "version": "99" }),
        json!({ "brand": "Chromium", "version": major }),
    ];
    let mut full_version_list = vec![
        json!({ "brand": "Not:A-Brand", "version": "99.0.0.0" }),
        json!({ "brand": "Chromium", "version": full_version }),
    ];
    if include_google_chrome {
        brands.push(json!({ "brand": "Google Chrome", "version": major }));
        full_version_list.push(json!({ "brand": "Google Chrome", "version": full_version }));
    }

    Some(json!({
        "userAgent": clean_ua,
        "userAgentMetadata": {
            "brands": brands,
            "fullVersionList": full_version_list,
            "platform": platform,
            "platformVersion": platform_version,
            "architecture": architecture,
            "model": "",
            "mobile": clean_ua.contains("Mobile"),
            "bitness": "64",
            "wow64": false,
        }
    }))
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
        assert!(
            args.iter()
                .any(|a| a == "--disable-blink-features=AutomationControlled")
        );
        assert!(args.iter().any(|a| a == "--use-mock-keychain"));
        assert!(args.iter().any(|a| a == "--password-store=basic"));
        assert!(args.iter().any(|a| a == "--disable-background-networking"));
        assert!(args.iter().any(|a| a == "--proxy-server=http://127.0.0.1:8888"));
        assert_eq!(args.last().map(String::as_str), Some("about:blank"));
    }

    #[test]
    fn clean_user_agent_override_strips_headless_across_ua_and_client_hints() {
        let raw_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/146.0.7680.12 Safari/537.36";
        let override_params =
            build_clean_user_agent_override(raw_ua, "HeadlessChrome/146.0.7680.12").unwrap();
        let serialized = override_params.to_string();
        assert!(!serialized.contains("Headless"));
        assert_eq!(
            override_params["userAgent"].as_str(),
            Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.7680.12 Safari/537.36")
        );
        assert_eq!(
            override_params["userAgentMetadata"]["platform"].as_str(),
            Some("macOS")
        );
        assert_eq!(
            override_params["userAgentMetadata"]["mobile"].as_bool(),
            Some(false)
        );
        assert_eq!(
            override_params["userAgentMetadata"]["model"].as_str(),
            Some("")
        );
        let brands = override_params["userAgentMetadata"]["brands"]
            .as_array()
            .unwrap();
        assert!(
            brands
                .iter()
                .any(|b| b["brand"] == "Google Chrome" && b["version"] == "146")
        );
        let full_list = override_params["userAgentMetadata"]["fullVersionList"]
            .as_array()
            .unwrap();
        assert!(
            full_list
                .iter()
                .any(|b| b["brand"] == "Google Chrome" && b["version"] == "146.0.7680.12")
        );
    }
}
