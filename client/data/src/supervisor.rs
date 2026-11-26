use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use c1_proto::core::{C1Request, C1Response};
use c1_proto::identity::ComponentKeypair;

use crate::rpc;

#[derive(Debug, Clone)]
pub struct LocalAssets {
    pub execd_bin: PathBuf,
    pub keychain_bin: PathBuf,
    pub cored_bin: PathBuf,
}

#[derive(Debug, Clone)]
pub struct LocalPaths {
    pub run_dir: PathBuf,
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub core_socket: PathBuf,
    pub execd_socket: PathBuf,
    pub workspace: PathBuf,
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|err| format!("failed to create directory {}: {err}", path.display()))?;
    let _ = std::fs::set_permissions(path, Permissions::from_mode(0o700));
    Ok(())
}

fn read_or_create_core_keypair(config_dir: &Path) -> Result<ComponentKeypair, String> {
    if let Ok(env_seed) = std::env::var("C1_CORE_SEED") {
        let trimmed = env_seed.trim();
        if !trimmed.is_empty() {
            return ComponentKeypair::from_seed_hex(trimmed);
        }
    }

    ensure_private_dir(config_dir)?;
    let seed_path = config_dir.join("core.seed");
    let pub_path = config_dir.join("core.pub");
    if let Ok(existing) = std::fs::read_to_string(&seed_path) {
        let trimmed = existing.trim();
        if let Ok(kp) = ComponentKeypair::from_seed_hex(trimmed) {
            let _ = std::fs::set_permissions(&seed_path, Permissions::from_mode(0o600));
            return Ok(kp);
        }
    }

    let mut random_bytes = [0u8; 32];
    let mut urandom = File::open("/dev/urandom")
        .map_err(|err| format!("failed to open /dev/urandom for core Ed25519 seed: {err}"))?;
    urandom
        .read_exact(&mut random_bytes)
        .map_err(|err| format!("failed to read /dev/urandom for core Ed25519 seed: {err}"))?;

    let kp = ComponentKeypair::from_seed(random_bytes);
    let seed_hex = kp.seed_hex();
    let pub_hex = kp.public_key().to_hex();

    let mut seed_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&seed_path)
        .map_err(|err| format!("failed to write {}: {err}", seed_path.display()))?;
    seed_file
        .write_all(seed_hex.as_bytes())
        .and_then(|()| seed_file.write_all(b"\n"))
        .map_err(|err| format!("failed to flush {}: {err}", seed_path.display()))?;
    let _ = std::fs::set_permissions(&seed_path, Permissions::from_mode(0o600));

    if let Ok(mut pub_file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o644)
        .open(&pub_path)
    {
        let _ = pub_file
            .write_all(pub_hex.as_bytes())
            .and_then(|()| pub_file.write_all(b"\n"));
    }

    Ok(kp)
}

fn resolve_local_paths(core_socket_str: &str) -> Result<LocalPaths, String> {
    let core_socket = PathBuf::from(
        core_socket_str
            .strip_prefix("unix://")
            .unwrap_or(core_socket_str),
    );
    let default_run_dir = core_socket
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/tmp/c1-run"));

    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"));

    #[cfg(target_os = "macos")]
    let app_base = home.join("Library").join("Application Support").join("c1");
    #[cfg(not(target_os = "macos"))]
    let app_base = std::env::var("XDG_DATA_HOME")
        .map(|d| PathBuf::from(d).join("c1"))
        .unwrap_or_else(|_| home.join(".local").join("share").join("c1"));

    let run_dir = std::env::var("C1_RUN_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or(default_run_dir);
    let data_dir = std::env::var("C1_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| app_base.join("data"));
    let config_dir = std::env::var("C1_CONFIG_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| app_base.join("config"));
    let execd_socket = std::env::var("C1_EXECD_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| run_dir.join("c1-execd.sock"));
    let workspace = std::env::var("C1_WORKSPACE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or(home);

    Ok(LocalPaths {
        run_dir,
        data_dir,
        config_dir,
        core_socket,
        execd_socket,
        workspace,
    })
}

fn candidate_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(explicit) = std::env::var("C1_ROOT") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            roots.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        // App bundle layout: C1.app/Contents/MacOS/C1 -> C1.app/Contents/Resources
        if let Some(macos_dir) = exe.parent() {
            if let Some(contents_dir) = macos_dir.parent() {
                roots.push(contents_dir.join("Resources"));
            }
        }
        let mut cursor = exe.parent();
        for _ in 0..8 {
            if let Some(dir) = cursor {
                roots.push(dir.to_path_buf());
                cursor = dir.parent();
            } else {
                break;
            }
        }
    }
    // Compile-time dev workspace root fallback for local builds (`<repo>/client/data` -> `<repo>`).
    if let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
    {
        roots.push(repo_root.to_path_buf());
    }
    roots
}

fn first_existing(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_file()).cloned()
}

pub fn discover_local_assets() -> Result<LocalAssets, String> {
    let roots = candidate_roots();

    let execd_bin = std::env::var("C1_EXECD_BIN")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            let mut list = Vec::new();
            for r in &roots {
                list.push(r.join("bin").join("c1-execd"));
                list.push(r.join("target").join("release").join("c1-execd"));
                list.push(r.join("target").join("debug").join("c1-execd"));
            }
            first_existing(&list)
        })
        .ok_or_else(|| "could not locate c1-execd binary for local autostart".to_owned())?;

    let keychain_bin = std::env::var("C1_KEYCHAIN_BIN")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            let mut list = Vec::new();
            for r in &roots {
                list.push(r.join("bin").join("c1-keychain"));
                list.push(r.join("target").join("release").join("c1-keychain"));
                list.push(r.join("target").join("debug").join("c1-keychain"));
            }
            first_existing(&list)
        })
        .ok_or_else(|| "could not locate c1-keychain binary for local autostart".to_owned())?;

    let cored_bin = std::env::var("C1_CORED_BIN")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            let mut list = Vec::new();
            for r in &roots {
                list.push(r.join("bin").join("c1-cored"));
                list.push(r.join("target").join("release").join("c1-cored"));
                list.push(r.join("target").join("debug").join("c1-cored"));
            }
            first_existing(&list)
        })
        .ok_or_else(|| "could not locate c1-cored binary for local autostart".to_owned())?;

    Ok(LocalAssets {
        execd_bin,
        keychain_bin,
        cored_bin,
    })
}

fn sanitize_host_id(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "local-mac".to_owned()
    } else {
        trimmed.chars().take(32).collect()
    }
}

fn resolve_owner_id() -> String {
    if let Ok(explicit) = std::env::var("C1_OWNER_ID") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return sanitize_host_id(trimmed);
        }
    }
    if let Ok(output) = Command::new("/bin/hostname").arg("-s").output() {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            if !text.trim().is_empty() {
                return sanitize_host_id(&text);
            }
        }
    }
    "local-mac".to_owned()
}

fn open_log_pair(log_path: &Path) -> (Stdio, Stdio) {
    let open = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log_path);
    match open {
        Ok(file) => match file.try_clone() {
            Ok(cloned) => (Stdio::from(file), Stdio::from(cloned)),
            Err(_) => (Stdio::from(file), Stdio::null()),
        },
        Err(_) => (Stdio::null(), Stdio::null()),
    }
}

fn core_is_responding(endpoint: &str) -> bool {
    rpc::endpoint_looks_present(endpoint)
        && matches!(
            rpc::send_request(endpoint, &C1Request::Hello),
            Ok(C1Response::HelloOk { .. })
        )
}

fn should_autostart_process() -> bool {
    if std::env::var("C1_NO_AUTOSTART").ok().as_deref() == Some("1") {
        return false;
    }
    if std::env::var("C1_AUTOSTART").ok().as_deref() == Some("1") {
        return true;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let lossy = exe.to_string_lossy();
    // Auto-start when running as the real macOS app bundle or standalone C1 executable,
    // never inside cargo test harnesses or headless Exact contract test binaries.
    if lossy.contains(".app/Contents/MacOS/") {
        return true;
    }
    let name = exe
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name == "c1" || name == "client-apple"
}

/// Ensures local `c1-execd` and `c1-cored` are running in detached process groups
/// so closing or restarting `C1.app` never interrupts active conversations or jobs.
///
/// Returns `Ok(true)` if daemons were started by this call, or `Ok(false)` if
/// Core was already reachable or autostart is disabled / endpoint is remote.
pub fn ensure_local_daemons(endpoint: &str) -> Result<bool, String> {
    if rpc::is_remote_endpoint(endpoint) {
        return Ok(false);
    }
    if !should_autostart_process() {
        return Ok(false);
    }
    ensure_local_daemons_for_paths(endpoint, None)
}

pub fn ensure_local_daemons_for_paths(
    endpoint: &str,
    explicit_paths: Option<LocalPaths>,
) -> Result<bool, String> {
    if rpc::is_remote_endpoint(endpoint) {
        return Ok(false);
    }
    if core_is_responding(endpoint) {
        return Ok(false);
    }

    let paths = match explicit_paths {
        Some(p) => p,
        None => resolve_local_paths(endpoint)?,
    };
    let assets = discover_local_assets()?;
    ensure_private_dir(&paths.run_dir)?;
    ensure_private_dir(&paths.data_dir)?;
    ensure_private_dir(&paths.config_dir)?;
    let logs_dir = paths.data_dir.join("logs");
    ensure_private_dir(&logs_dir)?;

    let core_keypair = read_or_create_core_keypair(&paths.config_dir)?;
    let core_pubkey_hex = core_keypair.public_key().to_hex();
    let owner_id = resolve_owner_id();
    let mut started_any = false;

    // 1. Ensure detached local c1-execd is listening (receives ONLY Core's Ed25519 public key).
    if UnixStream::connect(&paths.execd_socket).is_err() {
        let execd_state = paths.data_dir.join("execd-state");
        ensure_private_dir(&execd_state)?;
        let (stdout, stderr) = open_log_pair(&logs_dir.join("c1-execd.log"));
        let mut cmd = Command::new(&assets.execd_bin);
        cmd.arg("--socket")
            .arg(&paths.execd_socket)
            .arg("--state-dir")
            .arg(&execd_state)
            .arg("--workspace")
            .arg(&paths.workspace)
            .arg("--executor-id")
            .arg(format!("exec-{owner_id}"))
            .env("C1_CORE_PUBKEY", &core_pubkey_hex)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0);
        cmd.spawn()
            .map_err(|err| format!("failed to spawn c1-execd: {err}"))?;
        started_any = true;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if UnixStream::connect(&paths.execd_socket).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if UnixStream::connect(&paths.execd_socket).is_err() {
            return Err(format!(
                "c1-execd did not start listening at {}",
                paths.execd_socket.display()
            ));
        }
    }

    // 2. Ensure detached local Rust c1-cored is listening.
    if !core_is_responding(endpoint) {
        let (stdout, stderr) = open_log_pair(&logs_dir.join("c1-cored.log"));
        let mut cmd = Command::new(&assets.cored_bin);
        cmd.arg("--socket")
            .arg(&paths.core_socket)
            .arg("--data-dir")
            .arg(&paths.data_dir)
            .arg("--config-dir")
            .arg(&paths.config_dir)
            .arg("--owner-id")
            .arg(&owner_id)
            .arg("--workspace")
            .arg(&paths.workspace)
            .arg("--execd-socket")
            .arg(&paths.execd_socket)
            .arg("--keychain-bin")
            .arg(&assets.keychain_bin)
            .arg("--mode")
            .arg("active")
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0);
        if std::env::var("C1_MODEL_MODE").ok().as_deref() == Some("faux") {
            cmd.arg("--faux");
        }
        if let Ok(service) = std::env::var("C1_KEYCHAIN_SERVICE") {
            if !service.trim().is_empty() {
                cmd.arg("--keychain-service").arg(service.trim());
            }
        }
        cmd.spawn()
            .map_err(|err| format!("failed to spawn c1-cored: {err}"))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if core_is_responding(endpoint) {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(75));
        }
        return Err(format!(
            "c1-cored did not become ready at {}",
            paths.core_socket.display()
        ));
    }

    Ok(started_any)
}

fn validate_oauth_open_url(url: &str, allow_loopback_http: bool) -> Result<&str, String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Refusing to open non-HTTPS or malformed authorization URL".to_owned());
    }

    let (is_https, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if allow_loopback_http {
        let Some(rest) = trimmed.strip_prefix("http://") else {
            return Err("Refusing to open non-HTTPS or malformed authorization URL".to_owned());
        };
        (false, rest)
    } else {
        return Err("Refusing to open non-HTTPS or malformed authorization URL".to_owned());
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err("Refusing to open non-HTTPS or malformed authorization URL".to_owned());
    }

    if !is_https {
        let is_valid_loopback = if let Some(after_v6) = authority.strip_prefix("[::1]") {
            after_v6.is_empty()
                || after_v6
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .is_some_and(|p| p > 0)
        } else {
            let (host, port_opt) = match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            };
            let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
            let port_ok = match port_opt {
                None => true,
                Some(p) => p.parse::<u16>().ok().is_some_and(|n| n > 0),
            };
            host_ok && port_ok
        };
        if !is_valid_loopback {
            return Err("Refusing to open non-HTTPS or malformed authorization URL".to_owned());
        }
    }

    Ok(trimmed)
}

/// Opens an `https://` OAuth authorization URL in the user's system browser.
/// Strictly refuses non-HTTPS schemes and control characters.
pub fn open_https_url(url: &str) -> Result<(), String> {
    open_oauth_url(url, false)
}

/// Opens an OAuth authorization URL in the user's system browser.
/// Strictly requires `https://` for external hosts; `http://127.0.0.1:...` / `http://localhost:...`
/// is permitted only when `allow_loopback_http` is true (private-net local MCP OAuth servers).
pub fn open_oauth_url(url: &str, allow_loopback_http: bool) -> Result<(), String> {
    let trimmed = validate_oauth_open_url(url, allow_loopback_http)?;
    #[cfg(target_os = "macos")]
    let launcher = "/usr/bin/open";
    #[cfg(not(target_os = "macos"))]
    let launcher = "xdg-open";

    Command::new(launcher)
        .arg("--")
        .arg(trimmed)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to launch browser: {err}"))?;
    Ok(())
}

/// Returns the operator's current local ISO-8601 timestamp and IANA timezone (best-effort),
/// attached to explicit user messages/explanations (never injected into cached system prompts).
pub fn current_local_time_and_tz() -> (Option<String>, Option<String>) {
    let local_iso = Command::new("/bin/date")
        .arg("+%Y-%m-%dT%H:%M:%S%z")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());

    let tz = std::fs::read_link("/etc/localtime")
        .ok()
        .and_then(|target| {
            let s = target.to_string_lossy().into_owned();
            s.split("zoneinfo/").nth(1).map(ToOwned::to_owned)
        })
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("/bin/date")
                .arg("+%Z")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .filter(|s| !s.is_empty())
        });

    (local_iso, tz)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sanitize_host_id_produces_safe_identifier() {
        assert_eq!(sanitize_host_id("M's MacBook Pro.local"), "m-s-macbook-pro-local");
        assert_eq!(sanitize_host_id("   "), "local-mac");
    }

    #[test]
    fn autostart_respects_remote_endpoints_without_spawning() {
        assert_eq!(
            ensure_local_daemons("ssh://briq/tmp/c1-cored.sock"),
            Ok(false)
        );
    }

    #[test]
    fn open_https_url_rejects_non_https_schemes() {
        assert!(open_https_url("http://example.com").is_err());
        assert!(open_https_url("file:///etc/passwd").is_err());
        assert!(open_https_url("javascript:alert(1)").is_err());
        assert!(open_https_url("https://example.com/a b").is_err());
        assert!(open_https_url("http://127.0.0.1:8080/authorize").is_err());
        assert!(validate_oauth_open_url("https://auth.example.com/authorize", false).is_ok());
        assert!(validate_oauth_open_url("https://user@auth.example.com/authorize", false).is_err());
        assert!(validate_oauth_open_url("http://127.0.0.1:8080/authorize", true).is_ok());
        assert!(validate_oauth_open_url("http://localhost:8080/authorize", true).is_ok());
        assert!(validate_oauth_open_url("http://[::1]:8080/authorize", true).is_ok());
        assert!(validate_oauth_open_url("http://localhost:pass@evil.com/phish", true).is_err());
        assert!(validate_oauth_open_url("http://127.0.0.1:80@evil.com/phish", true).is_err());
        assert!(validate_oauth_open_url("http://127.0.0.1.evil.com:8080/phish", true).is_err());
        assert!(validate_oauth_open_url("http://127.0.0.1:0/authorize", true).is_err());
        assert!(validate_oauth_open_url("http://169.254.169.254/latest", true).is_err());
        assert!(validate_oauth_open_url("http://127.0.0.1\\evil.com/phish", true).is_err());
        assert!(validate_oauth_open_url("https://auth.example.com\\evil.com/phish", false).is_err());
    }

    #[test]
    fn local_time_and_tz_returns_non_empty_iso_timestamp() {
        let (iso, tz) = current_local_time_and_tz();
        assert!(iso.as_deref().is_some_and(|s| s.contains('T')));
        assert!(tz.is_some());
    }

    #[test]
    fn autostart_spawns_detached_daemons_and_reattaches_cleanly() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = PathBuf::from(format!("/tmp/c1-sup-test-{now}"));
        let run_dir = base.join("run");
        let data_dir = base.join("data");
        let config_dir = base.join("config");
        let workspace = base.join("ws");
        std::fs::create_dir_all(&workspace).unwrap();

        let core_socket = run_dir.join("c1-cored.sock");
        let execd_socket = run_dir.join("c1-execd.sock");
        let endpoint = core_socket.to_string_lossy().into_owned();

        let paths = LocalPaths {
            run_dir,
            data_dir,
            config_dir: config_dir.clone(),
            core_socket,
            execd_socket: execd_socket.clone(),
            workspace,
        };

        let started = ensure_local_daemons_for_paths(&endpoint, Some(paths.clone())).unwrap();
        assert!(started, "first launch should start local daemons");

        // Ed25519 seed file must be 0600 and public key file must exist.
        let seed_meta = std::fs::metadata(config_dir.join("core.seed")).unwrap();
        assert_eq!(seed_meta.permissions().mode() & 0o777, 0o600);
        assert!(config_dir.join("core.pub").is_file());

        // Second call must re-attach without respawning.
        let started_again = ensure_local_daemons_for_paths(&endpoint, Some(paths)).unwrap();
        assert!(!started_again, "second launch must re-attach without respawning");

        // Capture core PID and gracefully shut down Core + terminate test execd.
        let hello = rpc::send_request(&endpoint, &C1Request::Hello).unwrap();
        assert!(matches!(hello, C1Response::HelloOk { .. }));
        let _ = rpc::send_request(&endpoint, &C1Request::Shutdown);

        // Terminate the isolated test execd process by matching its unique socket path.
        let _ = Command::new("/usr/bin/pkill")
            .arg("-f")
            .arg(execd_socket.to_string_lossy().as_ref())
            .status();
        std::thread::sleep(Duration::from_millis(150));
        let _ = std::fs::remove_dir_all(&base);
    }
}
