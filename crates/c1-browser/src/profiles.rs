use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use url::Url;

const PROFILE_META_FILENAME: &str = "c1-profile-meta.json";

const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-csrf-token",
    "csrf-token",
    "x-amz-security-token",
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "totp",
    "otp",
    "passcode",
    "mfa_code",
    "session",
    "session_id",
    "sig",
    "signature",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredProfileMeta {
    pub profile_id: String,
    #[serde(default)]
    pub allow_in_multiplayer: bool,
    /// Monotonic per-origin sign-out timestamps (`origin -> unix_ms`).
    /// Enforces Amp-style *"sign-out always wins"*: any origin recorded here must have its
    /// cookies cleared if an active or newly opened session predates `signed_out_at_ms`.
    #[serde(default)]
    pub signed_out_origins: BTreeMap<String, u64>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Validates a browser profile identifier (`1..=32` lowercase ASCII alphanumeric, `-`, `_`,
/// starting with alphanumeric; never `.` or `..` or path separators).
pub fn validate_profile_id(profile_id: &str) -> Result<(), String> {
    if profile_id.is_empty() || profile_id.len() > 32 {
        return Err("profile_id must be 1..=32 characters".to_owned());
    }
    let bytes = profile_id.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err("profile_id must start with a lowercase letter or digit".to_owned());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(
            "profile_id may contain only lowercase ASCII letters, digits, '-' and '_'".to_owned(),
        );
    }
    Ok(())
}

pub fn canonical_origin(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("invalid origin URL '{raw}': {e}"))?;
    match parsed.scheme() {
        "https" | "http" => {}
        other => return Err(format!("unsupported origin scheme '{other}'")),
    }
    let Some(host) = parsed.host_str() else {
        return Err("origin URL missing host".to_owned());
    };
    let lower_host = host.to_ascii_lowercase();
    match parsed.port() {
        Some(port) => Ok(format!("{}://{lower_host}:{port}", parsed.scheme())),
        None => Ok(format!("{}://{lower_host}", parsed.scheme())),
    }
}

/// Ensures `<state_dir>/browser-profiles/<profile_id>/user-data` exists with `0700` permissions
/// and zero symlinks along the profile boundary.
pub fn ensure_profile_user_data_dir(state_dir: &Path, profile_id: &str) -> Result<PathBuf, String> {
    validate_profile_id(profile_id)?;
    let profiles_root = state_dir.join("browser-profiles");
    create_dir_0700(&profiles_root)?;
    let profile_dir = profiles_root.join(profile_id);
    create_dir_0700(&profile_dir)?;
    let user_data_dir = profile_dir.join("user-data");
    create_dir_0700(&user_data_dir)?;
    Ok(user_data_dir)
}

fn create_dir_0700(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-directory browser profile path {}",
                    path.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path)
                .map_err(|e| format!("failed to create directory {}: {e}", path.display()))?;
        }
        Err(err) => {
            return Err(format!("failed to stat {}: {err}", path.display()));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod 0700 {}: {e}", path.display()))?;
    }
    Ok(())
}

pub fn load_profile_meta(state_dir: &Path, profile_id: &str) -> Result<StoredProfileMeta, String> {
    validate_profile_id(profile_id)?;
    let meta_path = state_dir
        .join("browser-profiles")
        .join(profile_id)
        .join(PROFILE_META_FILENAME);
    match std::fs::symlink_metadata(&meta_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("refusing symlinked browser profile metadata".to_owned());
            }
            let raw = std::fs::read_to_string(&meta_path)
                .map_err(|e| format!("failed to read profile metadata: {e}"))?;
            serde_json::from_str::<StoredProfileMeta>(&raw)
                .map_err(|e| format!("corrupt profile metadata: {e}"))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(StoredProfileMeta {
            profile_id: profile_id.to_owned(),
            allow_in_multiplayer: false,
            signed_out_origins: BTreeMap::new(),
            updated_at_ms: 0,
        }),
        Err(err) => Err(format!("failed to stat profile metadata: {err}")),
    }
}

pub fn save_profile_meta(state_dir: &Path, meta: &StoredProfileMeta) -> Result<(), String> {
    validate_profile_id(&meta.profile_id)?;
    let _ = ensure_profile_user_data_dir(state_dir, &meta.profile_id)?;
    let profile_dir = state_dir.join("browser-profiles").join(&meta.profile_id);
    let final_path = profile_dir.join(PROFILE_META_FILENAME);
    let tmp_path = profile_dir.join("c1-profile-meta.json.tmp");
    let _ = std::fs::remove_file(&tmp_path);

    let encoded = serde_json::to_vec_pretty(meta)
        .map_err(|e| format!("failed to encode profile meta: {e}"))?;

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create profile meta tmp: {e}"))?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("failed to create profile meta tmp: {e}"))?;

    file.write_all(&encoded)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed to write profile meta tmp: {e}"))?;
    drop(file);
    std::fs::rename(&tmp_path, &final_path)
        .map_err(|e| format!("failed to commit profile meta: {e}"))?;
    Ok(())
}

/// Records an authoritative sign-out event for `origin` ("sign-out always wins").
pub fn record_profile_sign_out(
    state_dir: &Path,
    profile_id: &str,
    origin: &str,
    at_ms: u64,
) -> Result<String, String> {
    let norm_origin = canonical_origin(origin)?;
    let mut meta = load_profile_meta(state_dir, profile_id)?;
    let entry = meta
        .signed_out_origins
        .entry(norm_origin.clone())
        .or_insert(0);
    if at_ms >= *entry {
        *entry = at_ms;
    }
    meta.updated_at_ms = meta.updated_at_ms.max(at_ms);
    save_profile_meta(state_dir, &meta)?;
    Ok(norm_origin)
}

/// Redacts sensitive HTTP header values (`Cookie`, `Set-Cookie`, `Authorization`, API keys, CSRF).
pub fn redact_headers_map(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let lower = k.trim().to_ascii_lowercase();
        let is_sensitive = SENSITIVE_HEADER_NAMES.contains(&lower.as_str())
            || lower.contains("secret")
            || lower.contains("token")
            || lower.contains("cookie")
            || lower.contains("auth");
        if is_sensitive {
            out.insert(k.clone(), "[REDACTED]".to_owned());
        } else {
            out.insert(k.clone(), redact_url_query_secrets(v));
        }
    }
    out
}

/// Redacts secret-bearing query parameters in URLs returned in snapshots, logs, or network traces.
pub fn redact_url_query_secrets(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_owned();
    };
    if parsed.query().is_none() {
        return raw_url.to_owned();
    }
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            if SENSITIVE_QUERY_KEYS.contains(&lower.as_str()) {
                (k.into_owned(), "[REDACTED]".to_owned())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    {
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            qp.append_pair(&k, &v);
        }
    }
    parsed.into()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_validation_and_0700_meta_persistence() {
        assert!(validate_profile_id("default").is_ok());
        assert!(validate_profile_id("x-personal_1").is_ok());
        for bad in ["", "../escape", "Upper", "-dash", "a/b", "a.b", &"x".repeat(33)] {
            assert!(validate_profile_id(bad).is_err(), "must reject {bad}");
        }

        let dir = tempfile::tempdir().unwrap();
        let data_dir = ensure_profile_user_data_dir(dir.path(), "work-ops").unwrap();
        assert!(data_dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        let norm =
            record_profile_sign_out(dir.path(), "work-ops", "https://X.com/home", 5_000).unwrap();
        assert_eq!(norm, "https://x.com");
        let loaded = load_profile_meta(dir.path(), "work-ops").unwrap();
        assert_eq!(loaded.signed_out_origins.get("https://x.com"), Some(&5_000));
    }

    #[test]
    fn cookie_auth_headers_and_query_tokens_are_redacted() {
        let mut headers = BTreeMap::new();
        headers.insert("Cookie".to_owned(), "auth_token=supersecret123".to_owned());
        headers.insert("Authorization".to_owned(), "Bearer tok_abc".to_owned());
        headers.insert(
            "Referer".to_owned(),
            "https://app.example/cb?access_token=xyz987&page=2".to_owned(),
        );
        let redacted = redact_headers_map(&headers);
        assert_eq!(redacted.get("Cookie").unwrap(), "[REDACTED]");
        assert_eq!(redacted.get("Authorization").unwrap(), "[REDACTED]");
        let referer = redacted.get("Referer").unwrap();
        assert!(!referer.contains("xyz987"));
        assert!(referer.contains("page=2"));
    }
}
