//! Built-in Website Vault (`dev.c1.credentials.browser`) and pure-Rust RFC 6238 TOTP generator.
//!
//! Stores per-`(profileId, origin)` website credentials strictly inside host-local `c1-keychain`
//! (or `InMemoryBrowserVaultStore` in isolated unit/DST runs), communicating over `stdin`/`stdout`
//! pipes serialized by a lock-free Tokio actor. Plaintext usernames, passwords, and TOTP seeds are
//! `Zeroize`d on drop and never enter LLM context, transcripts, `project.sqlite`, or logs.

use core::fmt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::digest::{Context as Sha256Context, SHA256};
use ring::hmac::{HMAC_SHA1_FOR_LEGACY_USE_ONLY, HMAC_SHA256, HMAC_SHA512, Key, sign};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::shared::BoxFuture;

pub const BROWSER_VAULT_SERVICE: &str = "dev.c1.credentials.browser";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedTotpSpec {
    pub secret_bytes: Zeroizing<Vec<u8>>,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period_secs: u64,
}

impl fmt::Debug for ParsedTotpSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedTotpSpec")
            .field("secret_bytes", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .finish()
    }
}

/// Canonicalizes and validates an origin eligible for Website Vault storage/autofill:
/// - Must be `https://host[:nondefault_port]`, OR loopback `http://127.0.0.1[:port]` /
///   `http://localhost[:port]` / `http://[::1][:port]` for local dev and E2E verification.
/// - Rejects cleartext remote `http://`, userinfo (`user:pass@`), opaque origins, and invalid hosts.
pub fn canonical_vault_origin(raw_url_or_origin: &str) -> Result<String, String> {
    let trimmed = raw_url_or_origin.trim();
    if trimmed.is_empty() {
        return Err("Website credential origin must not be empty".to_owned());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid origin URL '{trimmed}': {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Refusing URL with embedded userinfo credentials".to_owned());
    }
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("URL '{trimmed}' is missing a host"))?
        .to_ascii_lowercase();
    let is_loopback_http = scheme == "http"
        && (host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1");
    if scheme != "https" && !is_loopback_http {
        return Err(format!(
            "Refusing insecure non-HTTPS origin '{scheme}://{host}' for credential storage/autofill"
        ));
    }
    match parsed.port() {
        Some(port) => Ok(format!("{scheme}://{host}:{port}")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

/// Validates a browser profile identifier (`1..=32` lowercase ASCII `[a-z0-9_-]`, starting alphanumeric).
pub fn validate_vault_profile_id(profile_id: &str) -> Result<String, String> {
    let p = profile_id.trim();
    if p.is_empty() || p.len() > 32 {
        return Err("Invalid browser profileId length".to_owned());
    }
    let mut bytes = p.bytes();
    let Some(first) = bytes.next() else {
        return Err("Empty browser profileId".to_owned());
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err("Browser profileId must start with lowercase ASCII letter or digit".to_owned());
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err("Browser profileId contains invalid characters".to_owned());
    }
    Ok(p.to_owned())
}

/// Produces a PII-minimized username hint (e.g. `al***@example.com` or `al***`) safe for
/// non-secret `profile.sqlite` metadata and Settings display while keeping the full username in
/// `c1-keychain`.
pub fn mask_username_hint(username: &str) -> String {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let prefix: String = local.chars().take(2).collect();
        let dom_clean: String = domain.chars().take(48).collect();
        if prefix.is_empty() {
            format!("***@{dom_clean}")
        } else {
            format!("{prefix}***@{dom_clean}")
        }
    } else {
        let count = trimmed.chars().count();
        if count <= 2 {
            let p: String = trimmed.chars().take(1).collect();
            format!("{p}***")
        } else {
            let p: String = trimmed.chars().take(2).collect();
            format!("{p}***")
        }
    }
}

pub fn make_browser_vault_account_key(profile_id: &str, canonical_origin: &str) -> String {
    let mut hasher = Sha256Context::new(&SHA256);
    hasher.update(profile_id.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(canonical_origin.as_bytes());
    let hex_digest = hex::encode(hasher.finish().as_ref());
    format!("{profile_id}.{}", &hex_digest[..24])
}

/// Decodes RFC 4648 Base32 (case-insensitive, ignoring spaces, hyphens, and `=` padding).
pub fn decode_base32_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in raw.bytes() {
        if matches!(ch, b' ' | b'\t' | b'\r' | b'\n' | b'-' | b'=') {
            continue;
        }
        let val: u32 = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'a'..=b'z' => u32::from(ch - b'a'),
            b'2'..=b'7' => u32::from(ch - b'2') + 26,
            _ => {
                return Err(
                    "Invalid Base32 character in TOTP secret (expected A-Z or 2-7)".to_owned(),
                );
            }
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("TOTP secret must not be empty".to_owned());
    }
    Ok(out)
}

/// Parses either a full `otpauth://totp/...` URI or a bare Base32 setup key.
pub fn parse_totp_input(raw: &str) -> Result<ParsedTotpSpec, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("TOTP setup key must not be empty".to_owned());
    }
    if trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("TOTP setup key must not contain control characters".to_owned());
    }

    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let url = Url::parse(trimmed).map_err(|e| format!("Invalid otpauth:// URI: {e}"))?;
        if url.host_str().map(str::to_ascii_lowercase).as_deref() != Some("totp") {
            return Err("Only otpauth://totp/... URIs are supported (not hotp)".to_owned());
        }
        let mut secret_param: Option<String> = None;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits: u32 = 6;
        let mut period_secs: u64 = 30;

        for (k, v) in url.query_pairs() {
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret_param = Some(v.into_owned()),
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" | "HMAC-SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" | "HMAC-SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" | "HMAC-SHA512" => TotpAlgorithm::Sha512,
                        other => return Err(format!("Unsupported TOTP algorithm '{other}'")),
                    };
                }
                "digits" => {
                    let parsed = v
                        .parse::<u32>()
                        .map_err(|_| format!("Invalid TOTP digits '{v}'"))?;
                    if parsed != 6 && parsed != 8 {
                        return Err("TOTP digits must be 6 or 8".to_owned());
                    }
                    digits = parsed;
                }
                "period" => {
                    let parsed = v
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid TOTP period '{v}'"))?;
                    if !(10..=300).contains(&parsed) {
                        return Err("TOTP period must be between 10 and 300 seconds".to_owned());
                    }
                    period_secs = parsed;
                }
                _ => {}
            }
        }
        let raw_secret = Zeroizing::new(
            secret_param.ok_or_else(|| "otpauth:// URI is missing ?secret= parameter".to_owned())?,
        );
        let secret_bytes = decode_base32_secret(&raw_secret)?;
        Ok(ParsedTotpSpec {
            secret_bytes,
            algorithm,
            digits,
            period_secs,
        })
    } else {
        let secret_bytes = decode_base32_secret(trimmed)?;
        Ok(ParsedTotpSpec {
            secret_bytes,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period_secs: 30,
        })
    }
}

/// Computes an RFC 6238 TOTP code at `unix_secs`.
pub fn compute_totp_at_unix_secs(
    spec: &ParsedTotpSpec,
    unix_secs: u64,
) -> Zeroizing<String> {
    let counter = unix_secs / spec.period_secs.max(1);
    let counter_be = counter.to_be_bytes();
    let key = match spec.algorithm {
        TotpAlgorithm::Sha1 => Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, &spec.secret_bytes),
        TotpAlgorithm::Sha256 => Key::new(HMAC_SHA256, &spec.secret_bytes),
        TotpAlgorithm::Sha512 => Key::new(HMAC_SHA512, &spec.secret_bytes),
    };
    let tag = sign(&key, &counter_be);
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[bytes.len() - 1] & 0x0f);
    let binary: u32 = ((u32::from(bytes[offset] & 0x7f)) << 24)
        | (u32::from(bytes[offset + 1]) << 16)
        | (u32::from(bytes[offset + 2]) << 8)
        | u32::from(bytes[offset + 3]);
    let modulus = if spec.digits == 8 {
        100_000_000u32
    } else {
        1_000_000u32
    };
    let otp = binary % modulus;
    let width = spec.digits as usize;
    Zeroizing::new(format!("{otp:0width$}"))
}

pub fn compute_current_totp(raw_totp_secret: &str) -> Result<Zeroizing<String>, String> {
    let spec = parse_totp_input(raw_totp_secret)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(compute_totp_at_unix_secs(&spec, now_secs))
}

/// Secret credential entry stored inside `c1-keychain` (`dev.c1.credentials.browser`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserWebsiteCredential {
    pub profile_id: String,
    pub origin: String,
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    pub updated_at_ms: u64,
}

impl Zeroize for BrowserWebsiteCredential {
    fn zeroize(&mut self) {
        self.profile_id.zeroize();
        self.origin.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        if let Some(ref mut t) = self.totp_secret {
            t.zeroize();
        }
        self.totp_secret = None;
        self.updated_at_ms = 0;
    }
}

impl Drop for BrowserWebsiteCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for BrowserWebsiteCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserWebsiteCredential")
            .field("profile_id", &self.profile_id)
            .field("origin", &self.origin)
            .field("username_hint", &mask_username_hint(&self.username))
            .field("password", &"[REDACTED]")
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

pub fn normalize_website_credential(
    raw: &BrowserWebsiteCredential,
) -> Result<BrowserWebsiteCredential, String> {
    let profile_id = validate_vault_profile_id(&raw.profile_id)?;
    let origin = canonical_vault_origin(&raw.origin)?;
    let username = raw.username.trim().to_owned();
    if username.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("Website username must not contain control characters".to_owned());
    }
    if raw.password.is_empty() {
        return Err("Website password must not be empty".to_owned());
    }
    if raw.password.contains('\0') {
        return Err("Website password must not contain NUL bytes".to_owned());
    }
    let totp_secret = match raw.totp_secret.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(s) => {
            let _ = parse_totp_input(s)?;
            Some(s.to_owned())
        }
    };
    let updated_at_ms = if raw.updated_at_ms == 0 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    } else {
        raw.updated_at_ms
    };
    Ok(BrowserWebsiteCredential {
        profile_id,
        origin,
        username,
        password: raw.password.clone(),
        totp_secret,
        updated_at_ms,
    })
}

pub trait BrowserVaultStore: Send + Sync {
    fn get_credential<'a>(
        &'a self,
        profile_id: &'a str,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<Option<BrowserWebsiteCredential>, String>>;

    fn set_credential<'a>(
        &'a self,
        cred: BrowserWebsiteCredential,
    ) -> BoxFuture<'a, Result<BrowserWebsiteCredential, String>>;

    fn delete_credential<'a>(
        &'a self,
        profile_id: &'a str,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

// ─── In-Memory Store (for isolated unit & DST tests) ─────────────────────────

enum InMemoryVaultCmd {
    Set {
        key: String,
        cred: Box<BrowserWebsiteCredential>,
        reply: oneshot::Sender<()>,
    },
    Delete {
        key: String,
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
pub struct InMemoryBrowserVaultStore {
    cmd_tx: mpsc::UnboundedSender<InMemoryVaultCmd>,
    snap_rx: watch::Receiver<Arc<BTreeMap<String, BrowserWebsiteCredential>>>,
}

impl Default for InMemoryBrowserVaultStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBrowserVaultStore {
    pub fn new() -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<InMemoryVaultCmd>();
        let (snap_tx, snap_rx) = watch::channel(Arc::new(BTreeMap::new()));
        let actor = async move {
            let mut map: BTreeMap<String, BrowserWebsiteCredential> = BTreeMap::new();
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    InMemoryVaultCmd::Set { key, cred, reply } => {
                        map.insert(key, *cred);
                        let _ = snap_tx.send(Arc::new(map.clone()));
                        let _ = reply.send(());
                    }
                    InMemoryVaultCmd::Delete { key, reply } => {
                        map.remove(&key);
                        let _ = snap_tx.send(Arc::new(map.clone()));
                        let _ = reply.send(());
                    }
                }
            }
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(actor);
        } else {
            let _ = std::thread::Builder::new()
                .name("c1-browser-mem-vault".to_owned())
                .spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(actor);
                    }
                });
        }
        Self { cmd_tx, snap_rx }
    }
}

impl BrowserVaultStore for InMemoryBrowserVaultStore {
    fn get_credential<'a>(
        &'a self,
        profile_id: &'a str,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<Option<BrowserWebsiteCredential>, String>> {
        Box::pin(async move {
            let prof = validate_vault_profile_id(profile_id)?;
            let orig = canonical_vault_origin(origin)?;
            let key = make_browser_vault_account_key(&prof, &orig);
            let snap = self.snap_rx.borrow().clone();
            Ok(snap.get(&key).cloned())
        })
    }

    fn set_credential<'a>(
        &'a self,
        cred: BrowserWebsiteCredential,
    ) -> BoxFuture<'a, Result<BrowserWebsiteCredential, String>> {
        Box::pin(async move {
            let normalized = normalize_website_credential(&cred)?;
            let key = make_browser_vault_account_key(&normalized.profile_id, &normalized.origin);
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(InMemoryVaultCmd::Set {
                    key,
                    cred: Box::new(normalized.clone()),
                    reply: tx,
                })
                .map_err(|_| "InMemoryBrowserVaultStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "InMemoryBrowserVaultStore actor dropped reply".to_owned())?;
            Ok(normalized)
        })
    }

    fn delete_credential<'a>(
        &'a self,
        profile_id: &'a str,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let prof = validate_vault_profile_id(profile_id)?;
            let orig = canonical_vault_origin(origin)?;
            let key = make_browser_vault_account_key(&prof, &orig);
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(InMemoryVaultCmd::Delete { key, reply: tx })
                .map_err(|_| "InMemoryBrowserVaultStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "InMemoryBrowserVaultStore actor dropped reply".to_owned())?;
            Ok(())
        })
    }
}

// ─── Actor-Serialized `c1-keychain` Store ────────────────────────────────────

#[derive(Debug, Clone)]
pub struct KeychainBrowserVaultOptions {
    pub binary_path: PathBuf,
    pub service_name: String,
    pub vault_dir: Option<PathBuf>,
    pub allow_insecure_textual_keyring: bool,
}

impl KeychainBrowserVaultOptions {
    pub fn new(binary_path: impl AsRef<Path>) -> Self {
        Self {
            binary_path: binary_path.as_ref().to_path_buf(),
            service_name: BROWSER_VAULT_SERVICE.to_owned(),
            vault_dir: None,
            allow_insecure_textual_keyring: false,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum KeychainPipeReq<'a> {
    Get {
        provider_id: &'a str,
    },
    Set {
        provider_id: &'a str,
        credential_type: &'a str,
        credential_json: &'a str,
    },
    Delete {
        provider_id: &'a str,
    },
}

#[derive(Deserialize)]
struct KeychainPipeResp {
    status: String,
    #[serde(default)]
    credential_json: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

async fn call_keychain_pipe(
    opts: &KeychainBrowserVaultOptions,
    req: &KeychainPipeReq<'_>,
) -> Result<KeychainPipeResp, String> {
    let mut payload = Zeroizing::new(
        serde_json::to_string(req)
            .map_err(|e| format!("failed encoding keychain request: {e}"))?,
    );
    payload.push('\n');

    let mut cmd = Command::new(&opts.binary_path);
    cmd.arg("--service").arg(&opts.service_name);
    if let Some(ref vdir) = opts.vault_dir {
        cmd.arg("--vault-dir").arg(vdir);
    }
    if opts.allow_insecure_textual_keyring {
        cmd.arg("--allow-insecure-textual-keyring");
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        let uid = rustix::process::geteuid().as_raw();
        let bus_path = format!("/run/user/{uid}/bus");
        if Path::new(&bus_path).exists() {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus_path}"));
        }
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "failed spawning c1-keychain ({}): {e}",
            opts.binary_path.display()
        )
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| format!("failed writing c1-keychain stdin: {e}"))?;
        let _ = stdin.shutdown().await;
    }
    payload.zeroize();

    let mut stdout_bytes = Zeroizing::new(Vec::new());
    let mut stderr_bytes = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out
            .read_to_end(std::ops::DerefMut::deref_mut(&mut stdout_bytes))
            .await;
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_end(&mut stderr_bytes).await;
    }
    let status = child
        .wait()
        .await
        .map_err(|e| format!("c1-keychain wait failed: {e}"))?;

    if let Ok(resp) = serde_json::from_slice::<KeychainPipeResp>(&stdout_bytes) {
        if resp.status == "ok" {
            return Ok(resp);
        }
        return Err(resp
            .message
            .unwrap_or_else(|| "c1-keychain returned error".to_owned()));
    }
    Err(format!(
        "c1-keychain exited with {status}: {}",
        String::from_utf8_lossy(&stderr_bytes).trim()
    ))
}

enum KeychainVaultCmd {
    Get {
        key: String,
        reply: oneshot::Sender<Result<Option<BrowserWebsiteCredential>, String>>,
    },
    Set {
        key: String,
        cred: Box<BrowserWebsiteCredential>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Delete {
        key: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
}

#[derive(Clone)]
pub struct KeychainBrowserVaultStore {
    cmd_tx: mpsc::UnboundedSender<KeychainVaultCmd>,
}

impl KeychainBrowserVaultStore {
    pub fn new(opts: KeychainBrowserVaultOptions) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<KeychainVaultCmd>();
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    KeychainVaultCmd::Get { key, reply } => {
                        let res = async {
                            let resp = call_keychain_pipe(
                                &opts,
                                &KeychainPipeReq::Get { provider_id: &key },
                            )
                            .await?;
                            let Some(mut raw_json) = resp.credential_json else {
                                return Ok(None);
                            };
                            let parsed =
                                serde_json::from_str::<BrowserWebsiteCredential>(&raw_json)
                                    .map_err(|e| format!("corrupt website credential entry: {e}"));
                            raw_json.zeroize();
                            parsed.map(Some)
                        }
                        .await;
                        let _ = reply.send(res);
                    }
                    KeychainVaultCmd::Set { key, cred, reply } => {
                        let res = async {
                            let mut serialized = Zeroizing::new(
                                serde_json::to_string(&*cred).map_err(|e| {
                                    format!("failed serializing website credential: {e}")
                                })?,
                            );
                            let r = call_keychain_pipe(
                                &opts,
                                &KeychainPipeReq::Set {
                                    provider_id: &key,
                                    credential_type: "website_login",
                                    credential_json: &serialized,
                                },
                            )
                            .await;
                            serialized.zeroize();
                            r.map(|_| ())
                        }
                        .await;
                        let _ = reply.send(res);
                    }
                    KeychainVaultCmd::Delete { key, reply } => {
                        let res = call_keychain_pipe(
                            &opts,
                            &KeychainPipeReq::Delete { provider_id: &key },
                        )
                        .await
                        .map(|_| ());
                        let _ = reply.send(res);
                    }
                }
            }
        });
        Self { cmd_tx }
    }
}

impl BrowserVaultStore for KeychainBrowserVaultStore {
    fn get_credential<'a>(
        &'a self,
        profile_id: &'a str,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<Option<BrowserWebsiteCredential>, String>> {
        Box::pin(async move {
            let prof = validate_vault_profile_id(profile_id)?;
            let orig = canonical_vault_origin(origin)?;
            let key = make_browser_vault_account_key(&prof, &orig);
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KeychainVaultCmd::Get { key, reply: tx })
                .map_err(|_| "KeychainBrowserVaultStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "KeychainBrowserVaultStore actor dropped reply".to_owned())?
        })
    }

    fn set_credential<'a>(
        &'a self,
        cred: BrowserWebsiteCredential,
    ) -> BoxFuture<'a, Result<BrowserWebsiteCredential, String>> {
        Box::pin(async move {
            let normalized = normalize_website_credential(&cred)?;
            let key = make_browser_vault_account_key(&normalized.profile_id, &normalized.origin);
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KeychainVaultCmd::Set {
                    key,
                    cred: Box::new(normalized.clone()),
                    reply: tx,
                })
                .map_err(|_| "KeychainBrowserVaultStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "KeychainBrowserVaultStore actor dropped reply".to_owned())??;
            Ok(normalized)
        })
    }

    fn delete_credential<'a>(
        &'a self,
        profile_id: &'a str,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let prof = validate_vault_profile_id(profile_id)?;
            let orig = canonical_vault_origin(origin)?;
            let key = make_browser_vault_account_key(&prof, &orig);
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KeychainVaultCmd::Delete { key, reply: tx })
                .map_err(|_| "KeychainBrowserVaultStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "KeychainBrowserVaultStore actor dropped reply".to_owned())?
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_official_test_vectors_sha1_sha256_sha512() {
        // Official RFC 6238 Appendix B ASCII seeds converted to Base32:
        // SHA1 (20 bytes "12345678901234567890"): GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        // SHA256 (32 bytes "12345678901234567890123456789012"):
        //   GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====
        // SHA512 (64 bytes):
        //   GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=
        let sha1 = parse_totp_input(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&algorithm=SHA1",
        )
        .unwrap();
        let sha256 = parse_totp_input(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&digits=8&algorithm=SHA256",
        )
        .unwrap();
        let sha512 = parse_totp_input(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=&digits=8&algorithm=SHA512",
        )
        .unwrap();

        assert_eq!(&*compute_totp_at_unix_secs(&sha1, 59), "94287082");
        assert_eq!(&*compute_totp_at_unix_secs(&sha256, 59), "46119246");
        assert_eq!(&*compute_totp_at_unix_secs(&sha512, 59), "90693936");

        assert_eq!(&*compute_totp_at_unix_secs(&sha1, 1_111_111_109), "07081804");
        assert_eq!(
            &*compute_totp_at_unix_secs(&sha256, 1_111_111_109),
            "68084774"
        );
        assert_eq!(
            &*compute_totp_at_unix_secs(&sha512, 1_111_111_109),
            "25091201"
        );

        assert_eq!(&*compute_totp_at_unix_secs(&sha1, 1_234_567_890), "89005924");
        assert_eq!(
            &*compute_totp_at_unix_secs(&sha256, 1_234_567_890),
            "91819424"
        );
        assert_eq!(
            &*compute_totp_at_unix_secs(&sha512, 1_234_567_890),
            "93441116"
        );

        // Bare spaced Base32 6-digit default (1Password / Google Authenticator copy format):
        let bare = parse_totp_input("JBSW Y3DP-EHPK 3PXP").unwrap();
        assert_eq!(bare.digits, 6);
        assert_eq!(bare.period_secs, 30);
        assert_eq!(bare.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(compute_totp_at_unix_secs(&bare, 1_700_000_000).len(), 6);
    }

    #[test]
    fn origin_validation_and_redacted_debug_are_strict() {
        assert_eq!(
            canonical_vault_origin("https://X.COM/login?next=%2Fhome").unwrap(),
            "https://x.com"
        );
        assert_eq!(
            canonical_vault_origin("http://127.0.0.1:8123/gate").unwrap(),
            "http://127.0.0.1:8123"
        );
        // Remote cleartext HTTP and userinfo must fail closed!
        assert!(canonical_vault_origin("http://x.com/login").is_err());
        assert!(canonical_vault_origin("https://user:pass@x.com").is_err());
        assert!(canonical_vault_origin("javascript:alert(1)").is_err());

        let cred = BrowserWebsiteCredential {
            profile_id: "default".to_owned(),
            origin: "https://x.com".to_owned(),
            username: "operator@private.example".to_owned(),
            password: "super-secret-password-99".to_owned(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_owned()),
            updated_at_ms: 100,
        };
        let dbg = format!("{cred:?}");
        assert!(!dbg.contains("super-secret-password-99"));
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(!dbg.contains("operator@private.example"));
        assert!(dbg.contains("op***@private.example"));
    }
}
