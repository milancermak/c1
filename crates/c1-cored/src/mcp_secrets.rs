//! Host-local MCP secret bundle validation, host-binding checks, and actor-serialized Keychain/in-memory stores.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use ring::digest::{Context as Sha256Context, SHA256, digest as sha256_digest};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroize;

use crate::shared::BoxFuture;

pub const DEFAULT_BASE_SERVICE: &str = "dev.c1.credentials";

/// OAuth 2.1 tokens and dynamic/manual client credentials for an MCP server,
/// zeroized on drop and redacted in `Debug`. Stored strictly in host-local Keychain.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpOAuthCredentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
}

impl McpOAuthCredentials {
    pub fn is_empty(&self) -> bool {
        self.access_token.is_none()
            && self.refresh_token.is_none()
            && self.client_id.is_none()
            && self.client_secret.is_none()
    }

    pub fn has_access_token(&self) -> bool {
        self.access_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
    }
}

impl Zeroize for McpOAuthCredentials {
    fn zeroize(&mut self) {
        if let Some(ref mut v) = self.access_token {
            v.zeroize();
        }
        self.access_token = None;
        if let Some(ref mut v) = self.refresh_token {
            v.zeroize();
        }
        self.refresh_token = None;
        self.expires_at_ms = None;
        if let Some(ref mut v) = self.token_type {
            v.zeroize();
        }
        self.token_type = None;
        if let Some(ref mut v) = self.scope {
            v.zeroize();
        }
        self.scope = None;
        if let Some(ref mut v) = self.issuer {
            v.zeroize();
        }
        self.issuer = None;
        if let Some(ref mut v) = self.token_endpoint {
            v.zeroize();
        }
        self.token_endpoint = None;
        if let Some(ref mut v) = self.resource {
            v.zeroize();
        }
        self.resource = None;
        if let Some(ref mut v) = self.client_id {
            v.zeroize();
        }
        self.client_id = None;
        if let Some(ref mut v) = self.client_secret {
            v.zeroize();
        }
        self.client_secret = None;
        if let Some(ref mut v) = self.token_endpoint_auth_method {
            v.zeroize();
        }
        self.token_endpoint_auth_method = None;
    }
}

impl Drop for McpOAuthCredentials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for McpOAuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpOAuthCredentials")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at_ms", &self.expires_at_ms)
            .field("token_type", &self.token_type)
            .field("scope", &self.scope)
            .field("issuer", &self.issuer)
            .field("token_endpoint", &self.token_endpoint)
            .field("resource", &self.resource)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .finish()
    }
}

/// Secret material for a single project MCP server, zeroized on drop and redacted in `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSecretBundle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<McpOAuthCredentials>,
}

impl McpSecretBundle {
    pub fn has_http_secrets(&self) -> bool {
        self.bearer_token.is_some()
            || !self.headers.is_empty()
            || self
                .oauth
                .as_ref()
                .is_some_and(McpOAuthCredentials::has_access_token)
    }

    pub fn has_static_secrets(&self) -> bool {
        self.bearer_token.is_some() || !self.headers.is_empty() || !self.env.is_empty()
    }
}

impl Zeroize for McpSecretBundle {
    fn zeroize(&mut self) {
        if let Some(ref mut token) = self.bearer_token {
            token.zeroize();
        }
        self.bearer_token = None;

        for (mut k, mut v) in std::mem::take(&mut self.headers) {
            k.zeroize();
            v.zeroize();
        }
        for (mut k, mut v) in std::mem::take(&mut self.env) {
            k.zeroize();
            v.zeroize();
        }
        for mut h in std::mem::take(&mut self.allowed_hosts) {
            h.zeroize();
        }
        if let Some(ref mut oauth) = self.oauth {
            oauth.zeroize();
        }
        self.oauth = None;
    }
}

impl Drop for McpSecretBundle {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for McpSecretBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        let redacted_env: BTreeMap<&str, &str> = self
            .env
            .keys()
            .map(|k| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("McpSecretBundle")
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("headers", &redacted_headers)
            .field("env", &redacted_env)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("oauth", &self.oauth)
            .finish()
    }
}

/// Non-secret metadata persisted in `C1McpServersDoc` after storing an `McpSecretBundle`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSecretMetadata {
    pub has_bearer_token: bool,
    pub secret_header_names: Vec<String>,
    pub secret_env_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub has_oauth_tokens: bool,
    #[serde(default)]
    pub has_oauth_client_secret: bool,
}

/// In-memory transfer entry used when an operator explicitly opts into `"include"` during `project.move`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerSecretTransferEntry {
    pub server_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
}

impl Zeroize for McpServerSecretTransferEntry {
    fn zeroize(&mut self) {
        self.server_id.zeroize();
        if let Some(ref mut token) = self.bearer_token {
            token.zeroize();
        }
        self.bearer_token = None;
        for (mut k, mut v) in std::mem::take(&mut self.headers) {
            k.zeroize();
            v.zeroize();
        }
        for (mut k, mut v) in std::mem::take(&mut self.env) {
            k.zeroize();
            v.zeroize();
        }
        for mut h in std::mem::take(&mut self.allowed_hosts) {
            h.zeroize();
        }
    }
}

impl Drop for McpServerSecretTransferEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for McpServerSecretTransferEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServerSecretTransferEntry")
            .field("server_id", &self.server_id)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("header_keys", &self.headers.keys().collect::<Vec<_>>())
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredSecretEnvelope {
    v: u8,
    project_id: String,
    server_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oauth: Option<McpOAuthCredentials>,
}

impl Drop for StoredSecretEnvelope {
    fn drop(&mut self) {
        if let Some(ref mut token) = self.bearer_token {
            token.zeroize();
        }
        for (mut k, mut v) in std::mem::take(&mut self.headers) {
            k.zeroize();
            v.zeroize();
        }
        for (mut k, mut v) in std::mem::take(&mut self.env) {
            k.zeroize();
            v.zeroize();
        }
        if let Some(ref mut oauth) = self.oauth {
            oauth.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct KeychainEntryMeta {
    #[serde(rename = "providerId")]
    provider_id: String,
}

#[derive(Deserialize)]
struct KeychainResponse {
    status: String,
    #[serde(default)]
    credential_json: Option<String>,
    #[serde(default)]
    entries: Option<Vec<KeychainEntryMeta>>,
    #[serde(default)]
    message: Option<String>,
}

pub fn is_valid_mcp_header_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

pub fn is_forbidden_mcp_header_name(header_name: &str) -> bool {
    matches!(
        header_name.trim().to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "proxy-connection"
            | "mcp-session-id"
    )
}

pub fn is_secret_like_mcp_header_name(header_name: &str) -> bool {
    let lower = header_name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    ) {
        return true;
    }
    let normalized = lower.replace(['_', '.'], "-");
    for seg in normalized.split('-') {
        if matches!(
            seg,
            "token" | "secret" | "password" | "credential" | "apikey" | "authkey"
        ) {
            return true;
        }
    }
    normalized.contains("api-key") || normalized.contains("auth-key")
}

pub fn is_safe_mcp_env_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 128 {
        return false;
    }
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn is_disallowed_mcp_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("C1_")
        || matches!(
            upper.as_str(),
            "PATH"
                | "HOME"
                | "TMPDIR"
                | "TEMP"
                | "TMP"
                | "BASH_ENV"
                | "ENV"
                | "IFS"
                | "ZDOTDIR"
                | "CDPATH"
                | "PROMPT_COMMAND"
        )
}

pub fn is_secret_like_mcp_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    for seg in upper.split('_') {
        if matches!(
            seg,
            "TOKEN" | "SECRET" | "PASSWORD" | "PASSWD" | "APIKEY" | "CREDENTIAL" | "CREDENTIALS"
        ) {
            return true;
        }
    }
    upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("ACCESS_KEY")
        || upper.contains("AUTH_KEY")
}

fn normalize_host_pattern(raw: &str) -> Result<String, String> {
    c1_proto::core::normalize_egress_host_pattern(raw)
}

/// Verifies that `target_host` is permitted by `bundle.allowed_hosts` before transmitting
/// `Authorization` or secret headers over Streamable HTTP.
pub fn verify_secret_host_allowed(
    bundle: &McpSecretBundle,
    target_host: &str,
) -> Result<(), String> {
    if !bundle.has_http_secrets() || bundle.allowed_hosts.is_empty() {
        return Ok(());
    }
    let clean_target = c1_proto::core::normalize_egress_host_pattern(target_host).unwrap_or_else(|_| {
        target_host
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(target_host.trim())
            .trim_end_matches('.')
            .to_ascii_lowercase()
    });

    let matched = bundle
        .allowed_hosts
        .iter()
        .any(|pattern_raw| c1_proto::core::egress_host_matches_pattern(&clean_target, pattern_raw));

    if matched {
        Ok(())
    } else {
        Err(format!(
            "MCP secret host mismatch: credentials are bound to {:?} and cannot be sent to \"{clean_target}\"",
            bundle.allowed_hosts
        ))
    }
}

pub fn make_mcp_secret_account_key(project_id: &str, server_id: &str) -> String {
    let mut hasher = Sha256Context::new(&SHA256);
    hasher.update(project_id.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(server_id.as_bytes());
    let full_hex = hex::encode(hasher.finish().as_ref());
    let prefix = &full_hex[..24];
    format!("mcp.{prefix}")
}

pub fn normalize_secret_bundle(
    bundle: &McpSecretBundle,
) -> Result<(McpSecretBundle, McpSecretMetadata), String> {
    let bearer_token = match &bundle.bearer_token {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                    return Err("Invalid control characters in MCP bearer_token secret".to_owned());
                }
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };

    let mut headers = BTreeMap::new();
    for (raw_key, raw_val) in &bundle.headers {
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        if !is_valid_mcp_header_name(key) || is_forbidden_mcp_header_name(key) {
            return Err(format!(
                "Invalid or forbidden MCP secret header name: {key}"
            ));
        }
        if val.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            return Err(format!(
                "Invalid control characters in MCP secret header {key}"
            ));
        }
        headers.insert(key.to_owned(), val.to_owned());
    }

    let mut allowed_hosts_set = BTreeSet::new();
    for raw_host in &bundle.allowed_hosts {
        if raw_host.trim().is_empty() {
            continue;
        }
        allowed_hosts_set.insert(normalize_host_pattern(raw_host)?);
    }
    let allowed_hosts: Vec<String> = allowed_hosts_set.into_iter().collect();

    let mut env = BTreeMap::new();
    for (raw_key, raw_val) in &bundle.env {
        let key = raw_key.trim();
        if key.is_empty() || raw_val.is_empty() {
            continue;
        }
        if !is_safe_mcp_env_key(key) {
            return Err(format!("Invalid MCP secret env var name: {key}"));
        }
        if is_disallowed_mcp_env_key(key) {
            return Err(format!("Refusing disallowed env var {key} as MCP secret"));
        }
        if raw_val.contains('\0') {
            return Err(format!("Invalid NUL byte in MCP secret env var {key}"));
        }
        if !allowed_hosts.is_empty() && raw_val.chars().any(|c| matches!(c, '\r' | '\n')) {
            return Err(format!(
                "Invalid CR/LF control characters in zero-secret proxy env var {key}"
            ));
        }
        env.insert(key.to_owned(), raw_val.clone());
    }

    fn clean_oauth_field(raw: Option<&String>, label: &str) -> Result<Option<String>, String> {
        let Some(val) = raw else {
            return Ok(None);
        };
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            return Err(format!("Invalid control characters in MCP OAuth {label}"));
        }
        Ok(Some(trimmed.to_owned()))
    }

    let oauth = match &bundle.oauth {
        Some(raw_oauth) => {
            let norm = McpOAuthCredentials {
                access_token: clean_oauth_field(raw_oauth.access_token.as_ref(), "access_token")?,
                refresh_token: clean_oauth_field(
                    raw_oauth.refresh_token.as_ref(),
                    "refresh_token",
                )?,
                expires_at_ms: raw_oauth.expires_at_ms,
                token_type: clean_oauth_field(raw_oauth.token_type.as_ref(), "token_type")?,
                scope: clean_oauth_field(raw_oauth.scope.as_ref(), "scope")?,
                issuer: clean_oauth_field(raw_oauth.issuer.as_ref(), "issuer")?,
                token_endpoint: clean_oauth_field(
                    raw_oauth.token_endpoint.as_ref(),
                    "token_endpoint",
                )?,
                resource: clean_oauth_field(raw_oauth.resource.as_ref(), "resource")?,
                client_id: clean_oauth_field(raw_oauth.client_id.as_ref(), "client_id")?,
                client_secret: clean_oauth_field(
                    raw_oauth.client_secret.as_ref(),
                    "client_secret",
                )?,
                token_endpoint_auth_method: clean_oauth_field(
                    raw_oauth.token_endpoint_auth_method.as_ref(),
                    "token_endpoint_auth_method",
                )?,
            };
            if norm.is_empty() { None } else { Some(norm) }
        }
        None => None,
    };

    if bearer_token.is_none() && headers.is_empty() && env.is_empty() && oauth.is_none() {
        return Err(
            "At least one non-empty bearerToken, header, env, or OAuth secret is required"
                .to_owned(),
        );
    }

    let secret_header_names: Vec<String> = headers.keys().cloned().collect();
    let secret_env_keys: Vec<String> = env.keys().cloned().collect();
    let has_oauth_tokens = oauth
        .as_ref()
        .is_some_and(McpOAuthCredentials::has_access_token);
    let has_oauth_client_secret = oauth
        .as_ref()
        .and_then(|o| o.client_secret.as_ref())
        .is_some();

    let metadata = McpSecretMetadata {
        has_bearer_token: bearer_token.is_some(),
        secret_header_names,
        secret_env_keys,
        allowed_hosts: allowed_hosts.clone(),
        has_oauth_tokens,
        has_oauth_client_secret,
    };
    let normalized = McpSecretBundle {
        bearer_token,
        headers,
        env,
        allowed_hosts,
        oauth,
    };
    Ok((normalized, metadata))
}

pub fn fingerprint_secret_bundle(bundle: Option<&McpSecretBundle>) -> String {
    let Some(b) = bundle else {
        return "none".to_owned();
    };
    let canonical_headers: Vec<(&str, &str)> = b
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let canonical_env: Vec<(&str, &str)> = b
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let oauth_fp = b.oauth.as_ref().map(|o| {
        serde_json::json!({
            "accessToken": o.access_token,
            "expiresAtMs": o.expires_at_ms,
            "scope": o.scope,
            "issuer": o.issuer,
            "clientId": o.client_id,
        })
    });
    let payload = serde_json::json!({
        "bearerToken": b.bearer_token,
        "headers": canonical_headers,
        "env": canonical_env,
        "allowedHosts": b.allowed_hosts,
        "oauth": oauth_fp,
    });
    let serialized = serde_json::to_string(&payload).unwrap_or_default();
    let digest = hex::encode(sha256_digest(&SHA256, serialized.as_bytes()).as_ref());
    digest[..16].to_owned()
}

pub trait McpSecretStore: Send + Sync {
    fn get_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<McpSecretBundle>, String>>;

    fn set_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
        bundle: McpSecretBundle,
    ) -> BoxFuture<'a, Result<McpSecretMetadata, String>>;

    fn delete_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn has_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>>;
}

// ─── Actor-Backed InMemoryMcpSecretStore ─────────────────────────────────────

enum InMemorySecretCmd {
    Set {
        account_key: String,
        bundle: Box<McpSecretBundle>,
        reply: oneshot::Sender<()>,
    },
    Delete {
        account_key: String,
        reply: oneshot::Sender<()>,
    },
}

/// Lock-free actor-backed in-memory `McpSecretStore` using `tokio::spawn` + `mpsc` + `watch`.
#[derive(Clone)]
pub struct InMemoryMcpSecretStore {
    cmd_tx: mpsc::UnboundedSender<InMemorySecretCmd>,
    snap_rx: watch::Receiver<Arc<BTreeMap<String, McpSecretBundle>>>,
}

impl Default for InMemoryMcpSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryMcpSecretStore {
    pub fn new() -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<InMemorySecretCmd>();
        let (snap_tx, snap_rx) = watch::channel(Arc::new(BTreeMap::new()));

        let actor = async move {
            let mut map: BTreeMap<String, McpSecretBundle> = BTreeMap::new();
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    InMemorySecretCmd::Set {
                        account_key,
                        bundle,
                        reply,
                    } => {
                        map.insert(account_key, *bundle);
                        let _ = snap_tx.send(Arc::new(map.clone()));
                        let _ = reply.send(());
                    }
                    InMemorySecretCmd::Delete { account_key, reply } => {
                        map.remove(&account_key);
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
                .name("c1-mcp-mem-secrets".to_owned())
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

impl McpSecretStore for InMemoryMcpSecretStore {
    fn get_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<McpSecretBundle>, String>> {
        let key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let snap = self.snap_rx.borrow().clone();
            Ok(snap.get(&key).cloned())
        })
    }

    fn set_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
        bundle: McpSecretBundle,
    ) -> BoxFuture<'a, Result<McpSecretMetadata, String>> {
        let key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let (normalized, metadata) = normalize_secret_bundle(&bundle)?;
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(InMemorySecretCmd::Set {
                    account_key: key,
                    bundle: Box::new(normalized),
                    reply: tx,
                })
                .map_err(|_| "InMemoryMcpSecretStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "InMemoryMcpSecretStore actor dropped reply".to_owned())?;
            Ok(metadata)
        })
    }

    fn delete_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(InMemorySecretCmd::Delete {
                    account_key: key,
                    reply: tx,
                })
                .map_err(|_| "InMemoryMcpSecretStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "InMemoryMcpSecretStore actor dropped reply".to_owned())?;
            Ok(())
        })
    }

    fn has_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        let key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let snap = self.snap_rx.borrow().clone();
            Ok(snap.contains_key(&key))
        })
    }
}

// ─── Actor-Serialized KeychainMcpSecretStore ─────────────────────────────────

#[derive(Debug, Clone)]
pub struct KeychainMcpSecretStoreOptions {
    pub binary_path: PathBuf,
    pub base_service_name: Option<String>,
    pub allow_insecure_textual_keyring: bool,
}

enum KeychainSecretCmd {
    Get {
        account_key: String,
        reply: oneshot::Sender<Result<Option<McpSecretBundle>, String>>,
    },
    Set {
        project_id: String,
        server_id: String,
        account_key: String,
        bundle: Box<McpSecretBundle>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Delete {
        account_key: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Has {
        account_key: String,
        reply: oneshot::Sender<Result<bool, String>>,
    },
}

struct KeychainActorState {
    binary_path: PathBuf,
    service_name: String,
    allow_insecure_textual_keyring: bool,
    cache: BTreeMap<String, Option<McpSecretBundle>>,
    index_cache: Option<BTreeSet<String>>,
}

impl KeychainActorState {
    async fn invoke(&self, request: &serde_json::Value) -> Result<KeychainResponse, String> {
        let mut cmd = Command::new(&self.binary_path);
        cmd.arg("--service").arg(&self.service_name);
        if self.allow_insecure_textual_keyring {
            cmd.arg("--allow-insecure-textual-keyring");
        }
        #[cfg(target_os = "linux")]
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            let uid = rustix::process::getuid().as_raw();
            let bus_path = format!("/run/user/{uid}/bus");
            if std::path::Path::new(&bus_path).exists() {
                cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus_path}"));
            }
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            format!(
                "Failed to spawn c1-keychain ({:?}): {err}",
                self.binary_path
            )
        })?;

        let mut payload =
            serde_json::to_string(request).map_err(|err| format!("JSON encode error: {err}"))?;
        payload.push('\n');

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(payload.as_bytes())
                .await
                .map_err(|err| format!("Failed writing to c1-keychain stdin: {err}"))?;
            let _ = stdin.shutdown().await;
        }
        payload.zeroize();

        let output = child
            .wait_with_output()
            .await
            .map_err(|err| format!("Failed waiting on c1-keychain: {err}"))?;

        let stdout_trimmed = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !stdout_trimmed.is_empty()
            && let Ok(parsed) = serde_json::from_str::<KeychainResponse>(&stdout_trimmed)
        {
            if parsed.status == "ok" {
                return Ok(parsed);
            }
            let code = output.status.code().unwrap_or(-1);
            return Err(parsed
                .message
                .unwrap_or_else(|| format!("c1-keychain error (exit {code})")));
        }

        let code = output.status.code().unwrap_or(-1);
        let stderr_trimmed = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let detail = if stderr_trimmed.is_empty() {
            "empty output".to_owned()
        } else {
            stderr_trimmed
        };
        Err(format!("c1-keychain failed (exit {code}): {detail}"))
    }

    async fn handle_has(&mut self, account_key: String) -> Result<bool, String> {
        if let Some(cached) = self.cache.get(&account_key) {
            return Ok(cached.is_some());
        }
        if let Some(ref index) = self.index_cache {
            return Ok(index.contains(&account_key));
        }
        let resp = self.invoke(&serde_json::json!({ "op": "list" })).await?;
        let mut entries = BTreeSet::new();
        for item in resp.entries.unwrap_or_default() {
            entries.insert(item.provider_id);
        }
        let present = entries.contains(&account_key);
        self.index_cache = Some(entries);
        Ok(present)
    }

    async fn handle_get(&mut self, account_key: String) -> Result<Option<McpSecretBundle>, String> {
        if let Some(cached) = self.cache.get(&account_key) {
            return Ok(cached.clone());
        }
        let resp = self
            .invoke(&serde_json::json!({
                "op": "get",
                "provider_id": account_key,
            }))
            .await?;

        let Some(mut raw_json) = resp.credential_json else {
            self.cache.insert(account_key, None);
            return Ok(None);
        };
        let parsed: StoredSecretEnvelope = serde_json::from_str(&raw_json)
            .map_err(|err| format!("Corrupt MCP secret envelope in Keychain: {err}"))?;
        raw_json.zeroize();

        let bundle = McpSecretBundle {
            bearer_token: parsed.bearer_token.clone(),
            headers: parsed.headers.clone(),
            env: parsed.env.clone(),
            allowed_hosts: parsed.allowed_hosts.clone(),
            oauth: parsed.oauth.clone(),
        };
        self.cache.insert(account_key, Some(bundle.clone()));
        Ok(Some(bundle))
    }

    async fn handle_set(
        &mut self,
        project_id: String,
        server_id: String,
        account_key: String,
        bundle: McpSecretBundle,
    ) -> Result<(), String> {
        let envelope = StoredSecretEnvelope {
            v: 1,
            project_id,
            server_id,
            bearer_token: bundle.bearer_token.clone(),
            headers: bundle.headers.clone(),
            env: bundle.env.clone(),
            allowed_hosts: bundle.allowed_hosts.clone(),
            oauth: bundle.oauth.clone(),
        };
        let mut credential_json = serde_json::to_string(&envelope)
            .map_err(|err| format!("Failed serializing MCP secret envelope: {err}"))?;
        let req = serde_json::json!({
            "op": "set",
            "provider_id": account_key,
            "credential_type": "mcp_secret",
            "credential_json": credential_json,
        });
        credential_json.zeroize();
        self.invoke(&req).await?;

        self.cache.insert(account_key.clone(), Some(bundle));
        if let Some(ref mut index) = self.index_cache {
            index.insert(account_key);
        }
        Ok(())
    }

    async fn handle_delete(&mut self, account_key: String) -> Result<(), String> {
        self.invoke(&serde_json::json!({
            "op": "delete",
            "provider_id": account_key,
        }))
        .await?;
        self.cache.insert(account_key.clone(), None);
        if let Some(ref mut index) = self.index_cache {
            index.remove(&account_key);
        }
        Ok(())
    }
}

/// Host-local OS Keychain store for project MCP credentials (`--service <baseService>.mcp`).
/// Serializes all reads and writes through one single-owner Tokio actor so `c1-keychain`'s
/// `__c1_provider_index__` read-modify-write never races across concurrent MCP servers.
#[derive(Clone)]
pub struct KeychainMcpSecretStore {
    cmd_tx: mpsc::UnboundedSender<KeychainSecretCmd>,
}

impl KeychainMcpSecretStore {
    pub fn new(options: KeychainMcpSecretStoreOptions) -> Self {
        let base = options
            .base_service_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_BASE_SERVICE);
        let service_name = format!("{base}.mcp");

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<KeychainSecretCmd>();
        let actor = async move {
            let mut state = KeychainActorState {
                binary_path: options.binary_path,
                service_name,
                allow_insecure_textual_keyring: options.allow_insecure_textual_keyring,
                cache: BTreeMap::new(),
                index_cache: None,
            };
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    KeychainSecretCmd::Get { account_key, reply } => {
                        let _ = reply.send(state.handle_get(account_key).await);
                    }
                    KeychainSecretCmd::Set {
                        project_id,
                        server_id,
                        account_key,
                        bundle,
                        reply,
                    } => {
                        let _ = reply.send(
                            state
                                .handle_set(project_id, server_id, account_key, *bundle)
                                .await,
                        );
                    }
                    KeychainSecretCmd::Delete { account_key, reply } => {
                        let _ = reply.send(state.handle_delete(account_key).await);
                    }
                    KeychainSecretCmd::Has { account_key, reply } => {
                        let _ = reply.send(state.handle_has(account_key).await);
                    }
                }
            }
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(actor);
        } else {
            let _ = std::thread::Builder::new()
                .name("c1-mcp-keychain".to_owned())
                .spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(actor);
                    }
                });
        }

        Self { cmd_tx }
    }
}

impl McpSecretStore for KeychainMcpSecretStore {
    fn get_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<McpSecretBundle>, String>> {
        let account_key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KeychainSecretCmd::Get {
                    account_key,
                    reply: tx,
                })
                .map_err(|_| "KeychainMcpSecretStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "KeychainMcpSecretStore actor dropped reply".to_owned())?
        })
    }

    fn set_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
        bundle: McpSecretBundle,
    ) -> BoxFuture<'a, Result<McpSecretMetadata, String>> {
        let project_owned = project_id.to_owned();
        let server_owned = server_id.to_owned();
        let account_key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let (normalized, metadata) = normalize_secret_bundle(&bundle)?;
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KeychainSecretCmd::Set {
                    project_id: project_owned,
                    server_id: server_owned,
                    account_key,
                    bundle: Box::new(normalized),
                    reply: tx,
                })
                .map_err(|_| "KeychainMcpSecretStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "KeychainMcpSecretStore actor dropped reply".to_owned())??;
            Ok(metadata)
        })
    }

    fn delete_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let account_key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KeychainSecretCmd::Delete {
                    account_key,
                    reply: tx,
                })
                .map_err(|_| "KeychainMcpSecretStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "KeychainMcpSecretStore actor dropped reply".to_owned())?
        })
    }

    fn has_secret<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        let account_key = make_mcp_secret_account_key(project_id, server_id);
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(KeychainSecretCmd::Has {
                    account_key,
                    reply: tx,
                })
                .map_err(|_| "KeychainMcpSecretStore actor terminated".to_owned())?;
            rx.await
                .map_err(|_| "KeychainMcpSecretStore actor dropped reply".to_owned())?
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn secret_allowed_hosts_rejects_wildcards_metadata_and_canonicalizes_ipv6() {
        for bad in [
            "*",
            "*.com",
            "169.254.169.254",
            "100.100.100.200",
            "fd00:0ec2::254",
            "::ffff:169.254.169.254",
            "metadata.google.internal",
            "*.internal.cloudapp.net",
            ".example.com",
            "api.github.com:443",
        ] {
            let bundle = McpSecretBundle {
                bearer_token: Some("tok".to_owned()),
                headers: BTreeMap::new(),
                env: BTreeMap::new(),
                allowed_hosts: vec![bad.to_owned()],
                oauth: None,
            };
            assert!(
                normalize_secret_bundle(&bundle).is_err(),
                "expected secret allowed_hosts to reject {bad:?}"
            );
        }

        let good_bundle = McpSecretBundle {
            bearer_token: Some("tok".to_owned()),
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: vec![
                "[0:0:0:0:0:0:0:1]".to_owned(),
                "*.Vendor.Test.".to_owned(),
            ],
            oauth: None,
        };
        let (norm, meta) = normalize_secret_bundle(&good_bundle).unwrap();
        assert_eq!(meta.allowed_hosts, vec!["*.vendor.test", "::1"]);
        assert!(verify_secret_host_allowed(&norm, "api.vendor.test").is_ok());
        assert!(verify_secret_host_allowed(&norm, "[0:0:0:0:0:0:0:1]").is_ok());
        assert!(verify_secret_host_allowed(&norm, "vendor.test").is_err());
        assert!(verify_secret_host_allowed(&norm, "evil.test").is_err());

        // Zero-secret proxy env vars must reject CR/LF control bytes when allowed_hosts is set.
        let crlf_env_bundle = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::from([("API_TOKEN".to_owned(), "tok\r\nX-Injected: 1".to_owned())]),
            allowed_hosts: vec!["api.vendor.test".to_owned()],
            oauth: None,
        };
        assert!(normalize_secret_bundle(&crlf_env_bundle).is_err());

        // OAuth credentials normalize cleanly and redact secrets in Debug.
        let oauth_bundle = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: vec!["mcp.example.com".to_owned()],
            oauth: Some(McpOAuthCredentials {
                access_token: Some("mcp-at-secret".to_owned()),
                refresh_token: Some("mcp-rt-secret".to_owned()),
                expires_at_ms: None,
                token_type: Some("Bearer".to_owned()),
                scope: Some("read".to_owned()),
                issuer: Some("https://auth.example.com".to_owned()),
                token_endpoint: None,
                resource: None,
                client_id: Some("cid-1".to_owned()),
                client_secret: Some("mcp-cs-secret".to_owned()),
                token_endpoint_auth_method: None,
            }),
        };
        let (norm_oauth, oauth_meta) = normalize_secret_bundle(&oauth_bundle).unwrap();
        assert!(oauth_meta.has_oauth_tokens);
        assert!(oauth_meta.has_oauth_client_secret);
        let dbg = format!("{norm_oauth:?}");
        assert!(!dbg.contains("mcp-at-secret"));
        assert!(!dbg.contains("mcp-rt-secret"));
        assert!(!dbg.contains("mcp-cs-secret"));
    }

    #[test]
    fn header_env_key_validators_account_keys_and_fingerprints_are_strict() {
        // Header name length & RFC 9110 token boundaries.
        assert!(!is_valid_mcp_header_name(""));
        assert!(is_valid_mcp_header_name(&"a".repeat(128)));
        assert!(!is_valid_mcp_header_name(&"a".repeat(129)));
        assert!(is_valid_mcp_header_name("X-Custom_Header.1~"));
        assert!(!is_valid_mcp_header_name("Bad Header"));
        assert!(!is_valid_mcp_header_name("Bad:Header"));

        // Forbidden hop-by-hop & session headers vs allowed headers.
        for h in [
            "Host",
            "content-length",
            "Transfer-Encoding",
            "Connection",
            "Keep-Alive",
            "Upgrade",
            "TE",
            "Trailer",
            "Proxy-Connection",
            "Mcp-Session-Id",
        ] {
            assert!(is_forbidden_mcp_header_name(h), "expected forbidden: {h}");
        }
        assert!(!is_forbidden_mcp_header_name("X-Api-Key"));

        // Secret-like header detection.
        for h in [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
            "X-API-Key",
            "X_Auth_Key",
            "X-Custom-Token",
            "X.Secret.Header",
            "X-User-Password",
            "X-Credential",
            "X-ApiKey",
        ] {
            assert!(is_secret_like_mcp_header_name(h), "expected secret-like: {h}");
        }
        assert!(!is_secret_like_mcp_header_name("Accept"));
        assert!(!is_secret_like_mcp_header_name("X-Request-Id"));

        // Safe & disallowed env keys.
        assert!(!is_safe_mcp_env_key(""));
        assert!(is_safe_mcp_env_key(&"A".repeat(128)));
        assert!(!is_safe_mcp_env_key(&"A".repeat(129)));
        assert!(is_safe_mcp_env_key("_FOO_1"));
        assert!(!is_safe_mcp_env_key("1FOO"));
        assert!(!is_safe_mcp_env_key("FOO-BAR"));

        for k in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "C1_EXECD_SECRET",
            "PATH",
            "HOME",
            "TMPDIR",
            "BASH_ENV",
            "IFS",
            "PROMPT_COMMAND",
        ] {
            assert!(is_disallowed_mcp_env_key(k), "expected disallowed: {k}");
        }
        assert!(!is_disallowed_mcp_env_key("GITHUB_TOKEN"));

        for k in [
            "GITHUB_TOKEN",
            "DB_SECRET",
            "USER_PASSWORD",
            "USER_PASSWD",
            "MY_APIKEY",
            "APP_CREDENTIAL",
            "APP_CREDENTIALS",
            "OPENAI_API_KEY",
            "SSH_PRIVATE_KEY",
            "AWS_ACCESS_KEY",
            "SVC_AUTH_KEY",
        ] {
            assert!(is_secret_like_mcp_env_key(k), "expected secret-like env: {k}");
        }
        assert!(!is_secret_like_mcp_env_key("LOG_LEVEL"));

        // Account keys must be collision-free across project/server split boundaries.
        let k1 = make_mcp_secret_account_key("ab", "cd");
        let k2 = make_mcp_secret_account_key("a", "bcd");
        assert!(k1.starts_with("mcp."));
        assert_eq!(k1.len(), 28);
        assert_ne!(k1, k2);

        // Bundle normalization rejects empty, control chars, forbidden headers, bad env keys.
        let empty = McpSecretBundle {
            bearer_token: Some("   ".to_owned()),
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth: None,
        };
        assert!(normalize_secret_bundle(&empty).is_err());

        for bad_tok in ["tok\n1", "tok\r1", "tok\x00a"] {
            let b = McpSecretBundle {
                bearer_token: Some(bad_tok.to_owned()),
                headers: BTreeMap::new(),
                env: BTreeMap::new(),
                allowed_hosts: Vec::new(),
                oauth: None,
            };
            assert!(normalize_secret_bundle(&b).is_err());
        }
        let forbidden_hdr = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::from([("Host".to_owned(), "evil.com".to_owned())]),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth: None,
        };
        assert!(normalize_secret_bundle(&forbidden_hdr).is_err());

        let disallowed_env = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::from([("LD_PRELOAD".to_owned(), "/tmp/x.so".to_owned())]),
            allowed_hosts: Vec::new(),
            oauth: None,
        };
        assert!(normalize_secret_bundle(&disallowed_env).is_err());

        let nul_env = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::from([("API_TOKEN".to_owned(), "abc\0def".to_owned())]),
            allowed_hosts: Vec::new(),
            oauth: None,
        };
        assert!(normalize_secret_bundle(&nul_env).is_err());

        // Host verification short-circuits when there are no HTTP secrets OR when allowed_hosts is empty.
        let env_only = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::from([("API_TOKEN".to_owned(), "sec".to_owned())]),
            allowed_hosts: vec!["api.example.com".to_owned()],
            oauth: None,
        };
        assert!(verify_secret_host_allowed(&env_only, "other.example.com").is_ok());
        let unbound_http = McpSecretBundle {
            bearer_token: Some("tok".to_owned()),
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth: None,
        };
        assert!(verify_secret_host_allowed(&unbound_http, "any.example.com").is_ok());

        // Normalization accepts valid header/env/oauth, skips blank keys/vals, rejects bad names and multiline proxy env.
        let mut rich_oauth = McpOAuthCredentials::default();
        rich_oauth.access_token = Some("  acc-1  ".to_owned());
        rich_oauth.refresh_token = Some("   ".to_owned());
        rich_oauth.expires_at_ms = Some(1234);
        rich_oauth.token_type = Some("Bearer".to_owned());
        rich_oauth.issuer = Some("https://auth.example.com".to_owned());
        let mut rich = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::from([
                ("".to_owned(), "ignored".to_owned()),
                ("X-Empty".to_owned(), "   ".to_owned()),
                ("X-Api-Key".to_owned(), "  val1  ".to_owned()),
            ]),
            env: BTreeMap::from([
                ("".to_owned(), "ignored".to_owned()),
                ("EMPTY_VAL".to_owned(), String::new()),
                ("API_TOKEN".to_owned(), "line1\nline2".to_owned()),
            ]),
            allowed_hosts: Vec::new(),
            oauth: Some(rich_oauth),
        };
        let (norm_rich, _) = normalize_secret_bundle(&rich).unwrap();
        assert_eq!(norm_rich.headers.get("X-Api-Key").map(String::as_str), Some("val1"));
        assert_eq!(norm_rich.headers.len(), 1);
        assert_eq!(norm_rich.env.get("API_TOKEN").map(String::as_str), Some("line1\nline2"));
        assert_eq!(norm_rich.env.len(), 1);
        let norm_oauth = norm_rich.oauth.as_ref().unwrap();
        assert_eq!(norm_oauth.access_token.as_deref(), Some("acc-1"));
        assert_eq!(norm_oauth.refresh_token, None);

        // Adding allowed_hosts makes multiline env fail CR/LF check.
        rich.allowed_hosts = vec!["api.example.com".to_owned()];
        assert!(normalize_secret_bundle(&rich).is_err());

        let bad_hdr = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::from([("Bad Header".to_owned(), "v".to_owned())]),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth: None,
        };
        assert!(normalize_secret_bundle(&bad_hdr).is_err());

        let bad_env = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::from([("1BAD".to_owned(), "v".to_owned())]),
            allowed_hosts: Vec::new(),
            oauth: None,
        };
        assert!(normalize_secret_bundle(&bad_env).is_err());

        let mut bad_oauth_creds = McpOAuthCredentials::default();
        bad_oauth_creds.access_token = Some("bad\ntok".to_owned());
        let bad_oauth = McpSecretBundle {
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth: Some(bad_oauth_creds),
        };
        assert!(normalize_secret_bundle(&bad_oauth).is_err());

        // Fingerprint changes whenever any secret field changes and returns "none" for None.
        assert_eq!(fingerprint_secret_bundle(None), "none");
        let b1 = McpSecretBundle {
            bearer_token: Some("tok1".to_owned()),
            headers: BTreeMap::from([("X-Key".to_owned(), "v1".to_owned())]),
            env: BTreeMap::new(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            oauth: None,
        };
        let mut b2 = b1.clone();
        b2.bearer_token = Some("tok2".to_owned());
        let fp1 = fingerprint_secret_bundle(Some(&b1));
        let fp2 = fingerprint_secret_bundle(Some(&b2));
        assert_eq!(fp1.len(), 16);
        assert_ne!(fp1, fp2);
    }
}
