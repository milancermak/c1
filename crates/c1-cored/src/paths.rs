//! OS-native C1 directory resolution and Ed25519 Core identity key management.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use c1_proto::identity::ComponentKeypair;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C1Paths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub run_dir: PathBuf,
    pub profile_db_path: PathBuf,
    pub core_seed_path: PathBuf,
}

fn non_empty_env<F>(lookup: &F, key: &str) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_home_dir<F>(lookup: &F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    non_empty_env(lookup, "HOME").unwrap_or_else(|| PathBuf::from("/tmp"))
}

/// Resolves OS-native C1 directories (never `~/.c1`):
/// - macOS: `~/Library/Application Support/c1/{config,data,run}`
/// - Linux/other: `${XDG_CONFIG_HOME:-~/.config}/c1`, `${XDG_DATA_HOME:-~/.local/share}/c1`,
///   `${XDG_RUNTIME_DIR:-/tmp}/c1`
///   with `C1_CONFIG_DIR` / `C1_DATA_DIR` / `C1_RUN_DIR` overrides.
pub fn resolve_c1_paths_from<F>(lookup: F, is_macos: bool, home_dir: &Path) -> C1Paths
where
    F: Fn(&str) -> Option<String>,
{
    let (default_config, default_data, default_run) = if is_macos {
        let base = home_dir
            .join("Library")
            .join("Application Support")
            .join("c1");
        (base.join("config"), base.join("data"), base.join("run"))
    } else {
        let cfg_base =
            non_empty_env(&lookup, "XDG_CONFIG_HOME").unwrap_or_else(|| home_dir.join(".config"));
        let data_base = non_empty_env(&lookup, "XDG_DATA_HOME")
            .unwrap_or_else(|| home_dir.join(".local").join("share"));
        let run_base =
            non_empty_env(&lookup, "XDG_RUNTIME_DIR").unwrap_or_else(|| PathBuf::from("/tmp"));
        (
            cfg_base.join("c1"),
            data_base.join("c1"),
            run_base.join("c1"),
        )
    };

    let config_dir = non_empty_env(&lookup, "C1_CONFIG_DIR").unwrap_or(default_config);
    let data_dir = non_empty_env(&lookup, "C1_DATA_DIR").unwrap_or(default_data);
    let run_dir = non_empty_env(&lookup, "C1_RUN_DIR").unwrap_or(default_run);
    let profile_db_path = config_dir.join("profile.sqlite");
    let core_seed_path = config_dir.join("core.seed");

    C1Paths {
        config_dir,
        data_dir,
        run_dir,
        profile_db_path,
        core_seed_path,
    }
}

/// Resolves OS-native C1 directories from the current process environment and target OS.
pub fn resolve_c1_paths() -> C1Paths {
    let lookup = |key: &str| std::env::var(key).ok();
    let home = resolve_home_dir(&lookup);
    resolve_c1_paths_from(lookup, cfg!(target_os = "macos"), &home)
}

fn write_core_pub_file(config_dir: &Path, pub_hex: &str) -> Result<(), String> {
    let pub_path = config_dir.join("core.pub");
    let tmp_pub = config_dir.join(format!("core.pub.tmp.{}", std::process::id()));
    if tmp_pub.exists() {
        let _ = std::fs::remove_file(&tmp_pub);
    }
    let mut pub_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp_pub)
        .map_err(|e| format!("failed to create core.pub.tmp: {e}"))?;
    let formatted = format!("{pub_hex}\n");
    pub_file
        .write_all(formatted.as_bytes())
        .and_then(|()| pub_file.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp_pub);
            format!("failed to write core.pub.tmp: {e}")
        })?;
    drop(pub_file);
    std::fs::set_permissions(&tmp_pub, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("failed to chmod core.pub.tmp: {e}"))?;
    std::fs::rename(&tmp_pub, &pub_path).map_err(|e| format!("failed to rename core.pub: {e}"))?;
    Ok(())
}

/// Loads `<config_dir>/core.seed` (`0600` hex 32-byte Ed25519 seed) or generates one via
/// `ComponentKeypair::generate()`, writing `<config_dir>/core.seed` atomically (`0600`) and
/// `<config_dir>/core.pub` (`0644`) with the 64-hex public key.
pub fn load_or_create_core_keypair(config_dir: &Path) -> Result<ComponentKeypair, String> {
    std::fs::create_dir_all(config_dir)
        .map_err(|e| format!("failed to create config_dir {}: {e}", config_dir.display()))?;
    let _ = std::fs::set_permissions(config_dir, std::fs::Permissions::from_mode(0o700));

    let seed_path = config_dir.join("core.seed");
    match std::fs::symlink_metadata(&seed_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("refusing symlink or non-regular core.seed".to_owned());
            }
            std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to chmod core.seed: {e}"))?;
            let raw = Zeroizing::new(
                std::fs::read_to_string(&seed_path)
                    .map_err(|e| format!("failed to read core.seed: {e}"))?,
            );
            let kp = ComponentKeypair::from_seed_hex(&raw)?;
            write_core_pub_file(config_dir, &kp.public_key().to_hex())?;
            Ok(kp)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let kp = ComponentKeypair::generate()?;
            let tmp_seed = config_dir.join(format!("core.seed.tmp.{}", std::process::id()));
            if tmp_seed.exists() {
                let _ = std::fs::remove_file(&tmp_seed);
            }
            let hex_seed = Zeroizing::new(kp.seed_hex());
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_seed)
                .map_err(|e| format!("failed to create core.seed.tmp: {e}"))?;
            file.write_all(hex_seed.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_seed);
                    format!("failed to write core.seed.tmp: {e}")
                })?;
            drop(file);
            std::fs::set_permissions(&tmp_seed, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to chmod core.seed.tmp: {e}"))?;
            std::fs::rename(&tmp_seed, &seed_path)
                .map_err(|e| format!("failed to rename core.seed: {e}"))?;
            write_core_pub_file(config_dir, &kp.public_key().to_hex())?;
            Ok(kp)
        }
        Err(err) => Err(format!("failed to stat core.seed: {err}")),
    }
}
