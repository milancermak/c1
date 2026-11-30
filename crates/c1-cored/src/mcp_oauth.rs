//! MCP OAuth 2.1 engine (MCP Authorization Specification `2025-11-25`):
//! - RFC 9728 Protected Resource Metadata discovery (`WWW-Authenticate` + well-known fallback)
//! - RFC 8414 & OpenID Connect Authorization Server metadata discovery
//! - Mandatory PKCE `S256`, CSRF `state`, RFC 8707 `resource` indicator binding, RFC 9207 `iss` validation
//! - Manual `client_id` (+ optional Keychain `client_secret`), CIMD (`client_metadata_url`), and RFC 7591 DCR
//! - SSRF-hardened DNS-pinned `reqwest` client (`redirect::Policy::none()`, `no_proxy()`, HTTPS-only for non-loopback)
//! - Actor-serialized per-server automatic token refresh with atomic refresh-token rotation and honest `invalid_grant` handling

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use c1_proto::core::{McpAuthDiscoveryView, McpOAuthFlowView, normalize_egress_host_pattern};
use c1_proto::exec::SecretValue;
use c1_proto::oauth_loopback::{constant_time_eq, validate_loopback_redirect_uri};
use futures_util::StreamExt;
use rpi_ai::generate_pkce;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::mcp_secrets::{McpOAuthCredentials, McpSecretBundle, McpSecretStore};
use crate::mcp_ssrf::{
    MCP_DEFAULT_CONNECT_TIMEOUT_MS, build_pinned_mcp_http_client, validate_cimd_url,
    validate_mcp_oauth_http_url, validate_mcp_oauth_url_syntax,
};
use crate::shared::BoxFuture;

pub const MCP_OAUTH_SPEC_VERSION: &str = "2025-11-25";
pub const MCP_OAUTH_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MCP_OAUTH_HTTP_TIMEOUT_MS: u64 = 15_000;
pub const MCP_OAUTH_EXPIRY_SKEW_MS: u64 = 60_000;
pub const MCP_OAUTH_FLOW_TTL_MS: u64 = 15 * 60 * 1000;
pub const MCP_OAUTH_MANUAL_REDIRECT_URI: &str = "http://127.0.0.1:8765/oauth/callback";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn generate_csprng_state() -> String {
    let a = Uuid::new_v4().into_bytes();
    let b = Uuid::new_v4().into_bytes();
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(&a);
    raw[16..].copy_from_slice(&b);
    hex::encode(raw)
}

// ─── WWW-Authenticate Header Parsing (RFC 9110 / RFC 6750 / RFC 9728) ────────

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WwwAuthenticateChallenge {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_metadata: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

impl WwwAuthenticateChallenge {
    pub fn is_empty(&self) -> bool {
        self.resource_metadata.is_none()
            && self.scope.is_none()
            && self.error.is_none()
            && self.error_description.is_none()
    }

    pub fn is_insufficient_scope(&self) -> bool {
        self.error
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case("insufficient_scope"))
    }
}

/// Parses one or more `WWW-Authenticate` HTTP header values and extracts Bearer challenge parameters
/// (`resource_metadata`, `scope`, `error`, `error_description`).
pub fn parse_www_authenticate_headers<'a, I>(headers: I) -> Option<WwwAuthenticateChallenge>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut result = WwwAuthenticateChallenge::default();
    let mut found_bearer = false;

    for raw_header in headers {
        parse_single_www_authenticate_header(raw_header, &mut found_bearer, &mut result);
    }

    if found_bearer && !result.is_empty() {
        Some(result)
    } else {
        None
    }
}

fn parse_single_www_authenticate_header(
    raw: &str,
    found_bearer: &mut bool,
    out: &mut WwwAuthenticateChallenge,
) {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    let skip_ws_commas = |idx: &mut usize| {
        while *idx < len && (bytes[*idx].is_ascii_whitespace() || bytes[*idx] == b',') {
            *idx += 1;
        }
    };

    let read_token = |idx: &mut usize| -> String {
        let start = *idx;
        while *idx < len
            && !bytes[*idx].is_ascii_whitespace()
            && bytes[*idx] != b'='
            && bytes[*idx] != b','
            && bytes[*idx] != b'"'
        {
            *idx += 1;
        }
        String::from_utf8_lossy(&bytes[start..*idx]).into_owned()
    };

    let mut in_bearer = false;

    while i < len {
        skip_ws_commas(&mut i);
        if i >= len {
            break;
        }

        let tok = read_token(&mut i);
        if tok.is_empty() {
            i += 1;
            continue;
        }

        // Peek ahead past spaces to distinguish `scheme ...` from `param=value`.
        let mut peek = i;
        while peek < len && bytes[peek].is_ascii_whitespace() {
            peek += 1;
        }

        if peek < len && bytes[peek] == b'=' {
            i = peek + 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let val = if i < len && bytes[i] == b'"' {
                i += 1;
                let mut unescaped = Vec::new();
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        unescaped.push(bytes[i + 1]);
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        unescaped.push(bytes[i]);
                        i += 1;
                    }
                }
                String::from_utf8_lossy(&unescaped).into_owned()
            } else {
                let start = i;
                while i < len && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                String::from_utf8_lossy(&bytes[start..i]).into_owned()
            };

            if in_bearer {
                let clean = val.trim();
                if !clean.is_empty() {
                    match tok.to_ascii_lowercase().as_str() {
                        "resource_metadata" if out.resource_metadata.is_none() => {
                            out.resource_metadata = Some(clean.to_owned());
                        }
                        "scope" if out.scope.is_none() => {
                            out.scope = Some(clean.to_owned());
                        }
                        "error" if out.error.is_none() => {
                            out.error = Some(clean.to_owned());
                        }
                        "error_description" if out.error_description.is_none() => {
                            out.error_description = Some(clean.to_owned());
                        }
                        _ => {}
                    }
                }
            }
        } else {
            // New auth-scheme (e.g. "Bearer" or "Basic").
            in_bearer = tok.eq_ignore_ascii_case("bearer");
            if in_bearer {
                *found_bearer = true;
            }
            // Distinguish `scheme auth-param` (`name = value`, allowing RFC 9110 BWS around `=`)
            // from `scheme token68` (which may end with trailing `=` padding followed by `,`/ws/EOF).
            let mut look = peek;
            while look < len
                && !bytes[look].is_ascii_whitespace()
                && bytes[look] != b','
                && bytes[look] != b'='
            {
                look += 1;
            }
            let mut after_ws = look;
            while after_ws < len && bytes[after_ws].is_ascii_whitespace() {
                after_ws += 1;
            }
            let is_param_next = if look < len && bytes[look] == b'=' {
                // If `=` is immediately followed only by more `=` until `,`/ws/EOF, it's token68 padding.
                let mut pad = look;
                while pad < len && bytes[pad] == b'=' {
                    pad += 1;
                }
                let is_token68_padding =
                    pad >= len || bytes[pad] == b',' || bytes[pad].is_ascii_whitespace();
                !is_token68_padding
            } else {
                after_ws < len && bytes[after_ws] == b'='
            };

            if !is_param_next && peek < len && bytes[peek] != b',' {
                let mut end_tok = look;
                while end_tok < len && !bytes[end_tok].is_ascii_whitespace() && bytes[end_tok] != b','
                {
                    end_tok += 1;
                }
                i = end_tok;
            } else {
                i = peek;
            }
        }
    }
}

// ─── Canonical Resource Indicators (RFC 8707) & Discovery URLs ───────────────

/// Canonicalizes an MCP resource server URI per RFC 8707 §2 / MCP `2025-11-25`:
/// lowercase scheme & host, strip default ports and fragment, strip trailing `/` on root.
pub fn canonicalize_mcp_resource_url(raw_url: &str) -> Result<String, String> {
    let mut parsed =
        Url::parse(raw_url.trim()).map_err(|err| format!("Invalid MCP resource URL: {err}"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(format!(
            "MCP resource URL must use https: or http:, got {}:",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("MCP resource URL must not embed credentials".to_owned());
    }
    if parsed.fragment().is_some() {
        parsed.set_fragment(None);
    }
    let out = parsed.to_string();
    if parsed.path() == "/" && parsed.query().is_none() {
        Ok(out.trim_end_matches('/').to_owned())
    } else {
        Ok(out)
    }
}

/// Validates that the `resource` identifier returned by RFC 9728 Protected Resource Metadata
/// matches the target MCP server's canonical URL (exact origin match + equal or parent path prefix).
pub fn validate_prm_resource_matches(server_url: &str, prm_resource: &str) -> Result<String, String> {
    let raw_prm = Url::parse(prm_resource.trim())
        .map_err(|e| format!("Invalid PRM resource URL: {e}"))?;
    if raw_prm.fragment().is_some() {
        return Err("Protected Resource Metadata resource must not include a URL fragment".to_owned());
    }
    let server_canon = canonicalize_mcp_resource_url(server_url)?;
    let prm_canon = canonicalize_mcp_resource_url(prm_resource)?;

    let s = Url::parse(&server_canon).map_err(|e| format!("Invalid server URL: {e}"))?;
    let p = Url::parse(&prm_canon).map_err(|e| format!("Invalid PRM resource URL: {e}"))?;

    if s.scheme() != p.scheme()
        || s.host_str() != p.host_str()
        || s.port_or_known_default() != p.port_or_known_default()
    {
        return Err(format!(
            "Protected Resource Metadata resource \"{prm_canon}\" does not match MCP server origin \"{server_canon}\""
        ));
    }
    if p.query().is_some() && p.query() != s.query() {
        return Err(format!(
            "Protected Resource Metadata resource \"{prm_canon}\" query does not match MCP server \"{server_canon}\""
        ));
    }

    let s_path = s.path().trim_end_matches('/');
    let p_path = p.path().trim_end_matches('/');
    let path_ok = p_path.is_empty()
        || s_path == p_path
        || (s_path.starts_with(p_path)
            && s_path.as_bytes().get(p_path.len()) == Some(&b'/'));
    if !path_ok {
        return Err(format!(
            "Protected Resource Metadata resource \"{prm_canon}\" path does not cover MCP server \"{server_canon}\""
        ));
    }
    Ok(prm_canon)
}

fn origin_without_trailing_slash(url: &Url) -> Result<String, String> {
    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| format!("URL missing host: {url}"))?;
    let port_part = match url.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    Ok(format!("{scheme}://{host}{port_part}"))
}

/// Builds RFC 9728 fallback well-known Protected Resource Metadata URLs in priority order.
pub fn build_prm_well_known_urls(server_url: &str) -> Result<Vec<String>, String> {
    let parsed = Url::parse(server_url.trim())
        .map_err(|err| format!("Invalid MCP server URL for PRM discovery: {err}"))?;
    let origin = origin_without_trailing_slash(&parsed)?;
    let path = parsed.path().trim_end_matches('/');
    let mut urls = Vec::new();
    if !path.is_empty() && path != "/" {
        urls.push(format!("{origin}/.well-known/oauth-protected-resource{path}"));
    }
    urls.push(format!("{origin}/.well-known/oauth-protected-resource"));
    Ok(urls)
}

/// Builds RFC 8414 & OpenID Connect Authorization Server metadata discovery URLs in priority order.
pub fn build_as_metadata_urls(issuer: &str) -> Result<Vec<String>, String> {
    let parsed = Url::parse(issuer.trim())
        .map_err(|err| format!("Invalid authorization server issuer URL: {err}"))?;
    let origin = origin_without_trailing_slash(&parsed)?;
    let path = parsed.path().trim_end_matches('/');
    let mut urls = Vec::new();
    if !path.is_empty() && path != "/" {
        urls.push(format!(
            "{origin}/.well-known/oauth-authorization-server{path}"
        ));
        urls.push(format!("{origin}/.well-known/openid-configuration{path}"));
        urls.push(format!("{origin}{path}/.well-known/openid-configuration"));
    } else {
        urls.push(format!("{origin}/.well-known/oauth-authorization-server"));
        urls.push(format!("{origin}/.well-known/openid-configuration"));
    }
    Ok(urls)
}

// ─── SSRF-Pinned OAuth HTTP Transport ────────────────────────────────────────

struct OAuthHttpResponse {
    status: u16,
    www_authenticate: Option<WwwAuthenticateChallenge>,
    body: Vec<u8>,
}

async fn read_bounded_bytes(resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "OAuth HTTP response Content-Length ({cl} bytes) exceeded {max_bytes}-byte cap"
        ));
    }
    let mut stream = resp.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| format!("OAuth HTTP body read failed: {err}"))?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "OAuth HTTP response body exceeded {max_bytes}-byte cap"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn send_ssrf_pinned_oauth_request(
    method: reqwest::Method,
    raw_url: &str,
    allow_private_network: bool,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
) -> Result<OAuthHttpResponse, String> {
    let validated = validate_mcp_oauth_http_url(raw_url, allow_private_network).await?;
    let client = build_pinned_mcp_http_client(
        &validated,
        Duration::from_millis(MCP_DEFAULT_CONNECT_TIMEOUT_MS),
    )?;

    let mut req = client
        .request(method, validated.url.as_str())
        .header("MCP-Protocol-Version", MCP_OAUTH_SPEC_VERSION);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    if let Some(payload) = body {
        req = req.body(payload);
    }

    let timeout = Duration::from_millis(MCP_OAUTH_HTTP_TIMEOUT_MS);
    let resp = tokio::time::timeout(timeout, req.send())
        .await
        .map_err(|_| format!("OAuth HTTP request to {raw_url} timed out after {timeout:?}"))?
        .map_err(|err| format!("OAuth HTTP request to {raw_url} failed: {err}"))?;

    let status = resp.status().as_u16();
    if (300..400).contains(&status) {
        return Err(format!(
            "SSRF policy rejected OAuth HTTP redirect ({status}) from {raw_url}"
        ));
    }

    let www_auth_values: Vec<String> = resp
        .headers()
        .get_all("www-authenticate")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
        .collect();
    let www_authenticate =
        parse_www_authenticate_headers(www_auth_values.iter().map(String::as_str));

    let resp_body = tokio::time::timeout(
        timeout,
        read_bounded_bytes(resp, MCP_OAUTH_MAX_RESPONSE_BYTES),
    )
    .await
    .map_err(|_| format!("OAuth HTTP response body from {raw_url} timed out"))??;

    Ok(OAuthHttpResponse {
        status,
        www_authenticate,
        body: resp_body,
    })
}

// ─── Discovery & Registration Payloads ───────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
struct ProtectedResourceMetadataDoc {
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AuthorizationServerMetadataDoc {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    client_id_metadata_document_supported: bool,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DynamicClientRegistrationResp {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

fn deserialize_optional_expires_in<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Ok(Some(u))
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f >= 0.0
                && f <= u64::MAX as f64
            {
                Ok(Some(f as u64))
            } else {
                Err(serde::de::Error::custom("invalid numeric expires_in"))
            }
        }
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|_| serde::de::Error::custom("invalid string expires_in"))
            }
        }
        Some(_) => Err(serde::de::Error::custom("unexpected type for expires_in")),
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_expires_in")]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct OAuthErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Debug, Clone)]
struct DiscoveredOAuthMetadata {
    resource: String,
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
    client_id_metadata_document_supported: bool,
    authorization_response_iss_parameter_supported: bool,
    token_endpoint_auth_methods_supported: Vec<String>,
    scopes_supported: Vec<String>,
    suggested_scope: Option<String>,
}

fn is_read_only_scope_token(scope: &str) -> bool {
    let lower = scope.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "read" | "readonly" | "read_only" | "read-only")
        || lower.ends_with(":read")
        || lower.ends_with(".read")
        || lower.ends_with(":readonly")
        || lower.ends_with(".readonly")
        || lower.ends_with(":read_only")
        || lower.starts_with("read:")
        || lower.starts_with("read.")
        || lower.starts_with("read_")
}

/// Prefer explicit read-only scopes when a server advertises both read and write scopes
/// so initial OAuth sign-in follows least privilege and steps up on `insufficient_scope`.
pub fn select_minimal_default_scopes(scopes: &[String]) -> Option<String> {
    let mut cleaned: Vec<&str> = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for raw in scopes {
        for tok in raw.split_whitespace() {
            if !tok.is_empty() && seen.insert(tok) {
                cleaned.push(tok);
            }
        }
    }
    if cleaned.is_empty() {
        return None;
    }
    let read_only: Vec<&str> = cleaned
        .iter()
        .copied()
        .filter(|s| is_read_only_scope_token(s))
        .collect();
    if !read_only.is_empty() && read_only.len() < cleaned.len() {
        Some(read_only.join(" "))
    } else {
        Some(cleaned.join(" "))
    }
}

/// Probes an MCP server URL for RFC 9728 / RFC 8414 OAuth 2.1 metadata before asking the operator
/// for a static key. Fails closed (`Err`) on invalid URLs or SSRF-blocked addresses; returns
/// `Ok(McpAuthDiscoveryView { oauth_supported: false, .. })` when OAuth metadata is simply absent.
pub async fn discover_mcp_auth_for_url(
    server_url: &str,
    allow_private_network: bool,
) -> Result<McpAuthDiscoveryView, String> {
    let trimmed = server_url.trim();
    let _ = validate_mcp_oauth_url_syntax(trimmed, allow_private_network)?;
    let _ = validate_mcp_oauth_http_url(trimmed, allow_private_network)
        .await
        .map_err(|err| err.to_string())?;

    match discover_mcp_oauth_metadata(trimmed, allow_private_network, None).await {
        Ok(meta) => Ok(McpAuthDiscoveryView {
            oauth_supported: true,
            issuer: Some(meta.issuer),
            resource: Some(meta.resource),
            scopes_supported: meta.scopes_supported,
            suggested_scope: meta.suggested_scope,
            supports_dcr: meta.registration_endpoint.is_some(),
            supports_cimd: meta.client_id_metadata_document_supported,
            token_endpoint_auth_methods: meta.token_endpoint_auth_methods_supported,
            detail: None,
        }),
        Err(err) => {
            if err.contains("blocked by SSRF")
                || err.contains("SSRF")
                || err.contains("private network")
                || err.contains("loopback")
            {
                Err(err)
            } else {
                Ok(McpAuthDiscoveryView {
                    oauth_supported: false,
                    issuer: None,
                    resource: None,
                    scopes_supported: Vec::new(),
                    suggested_scope: None,
                    supports_dcr: false,
                    supports_cimd: false,
                    token_endpoint_auth_methods: Vec::new(),
                    detail: Some(err),
                })
            }
        }
    }
}

async fn discover_mcp_oauth_metadata(
    server_url: &str,
    allow_private_network: bool,
    hint_resource_metadata_url: Option<&str>,
) -> Result<DiscoveredOAuthMetadata, String> {
    let mut prm_candidates: Vec<String> = Vec::new();
    let mut challenge_scope: Option<String> = None;

    if let Some(hint) = hint_resource_metadata_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        prm_candidates.push(hint.to_owned());
    } else {
        // Probe the MCP endpoint with an unauthenticated initialize request to capture
        // RFC 9728 `WWW-Authenticate: Bearer resource_metadata="..."` and `scope`.
        let probe_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_OAUTH_SPEC_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "c1-core", "version": "0.1.0" },
            }
        })
        .to_string()
        .into_bytes();

        match send_ssrf_pinned_oauth_request(
            reqwest::Method::POST,
            server_url,
            allow_private_network,
            vec![
                ("Content-Type".to_owned(), "application/json".to_owned()),
                (
                    "Accept".to_owned(),
                    "application/json, text/event-stream".to_owned(),
                ),
            ],
            Some(probe_body),
        )
        .await
        {
            Ok(probe_resp) => {
                if (probe_resp.status == 401 || probe_resp.status == 403)
                    && let Some(challenge) = probe_resp.www_authenticate
                {
                    if let Some(rm) = challenge.resource_metadata {
                        prm_candidates.push(rm);
                    }
                    challenge_scope = challenge.scope;
                }
            }
            Err(err) if err.contains("SSRF policy") => {
                return Err(err);
            }
            Err(_) => {}
        }
    }

    // Append RFC 9728 well-known fallback candidates (deduplicated).
    for wk in build_prm_well_known_urls(server_url)? {
        if !prm_candidates.contains(&wk) {
            prm_candidates.push(wk);
        }
    }

    let mut prm_doc: Option<ProtectedResourceMetadataDoc> = None;
    let mut prm_errors: Vec<String> = Vec::new();
    for candidate in &prm_candidates {
        match send_ssrf_pinned_oauth_request(
            reqwest::Method::GET,
            candidate,
            allow_private_network,
            vec![("Accept".to_owned(), "application/json".to_owned())],
            None,
        )
        .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                match serde_json::from_slice::<ProtectedResourceMetadataDoc>(&resp.body) {
                    Ok(doc) => {
                        prm_doc = Some(doc);
                        break;
                    }
                    Err(err) => {
                        prm_errors.push(format!("{candidate}: invalid PRM JSON ({err})"));
                    }
                }
            }
            Ok(resp) => {
                prm_errors.push(format!("{candidate}: HTTP {}", resp.status));
            }
            Err(err) => {
                // Hard-fail immediately if any PRM candidate violated SSRF/redirect policy.
                if err.contains("SSRF policy") {
                    return Err(err);
                }
                prm_errors.push(format!("{candidate}: {err}"));
            }
        }
    }

    let prm = prm_doc.ok_or_else(|| {
        format!(
            "Failed discovering MCP OAuth Protected Resource Metadata (RFC 9728): {}",
            prm_errors.join("; ")
        )
    })?;

    let canonical_resource = match prm.resource.as_deref() {
        Some(res) if !res.trim().is_empty() => validate_prm_resource_matches(server_url, res)?,
        _ => canonicalize_mcp_resource_url(server_url)?,
    };

    let issuer = prm
        .authorization_servers
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .ok_or_else(|| {
            "Protected Resource Metadata document did not advertise any authorization_servers"
                .to_owned()
        })?
        .to_owned();

    // Validate issuer syntax & SSRF policy before probing AS well-known endpoints (RFC 8414 §2: no query/fragment).
    let parsed_issuer = validate_mcp_oauth_url_syntax(&issuer, allow_private_network)?;
    if parsed_issuer.query().is_some() {
        return Err(format!(
            "Authorization server issuer must not contain a query string (RFC 8414 §2): {issuer}"
        ));
    }

    let as_urls = build_as_metadata_urls(&issuer)?;
    let mut as_doc: Option<AuthorizationServerMetadataDoc> = None;
    let mut as_errors: Vec<String> = Vec::new();
    for as_url in &as_urls {
        match send_ssrf_pinned_oauth_request(
            reqwest::Method::GET,
            as_url,
            allow_private_network,
            vec![("Accept".to_owned(), "application/json".to_owned())],
            None,
        )
        .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                match serde_json::from_slice::<AuthorizationServerMetadataDoc>(&resp.body) {
                    Ok(doc) => {
                        as_doc = Some(doc);
                        break;
                    }
                    Err(err) => {
                        as_errors.push(format!("{as_url}: invalid AS metadata JSON ({err})"));
                    }
                }
            }
            Ok(resp) => {
                as_errors.push(format!("{as_url}: HTTP {}", resp.status));
            }
            Err(err) => {
                if err.contains("SSRF policy") {
                    return Err(err);
                }
                as_errors.push(format!("{as_url}: {err}"));
            }
        }
    }

    let as_meta = as_doc.ok_or_else(|| {
        format!(
            "Failed discovering OAuth Authorization Server metadata (RFC 8414/OIDC) for {issuer}: {}",
            as_errors.join("; ")
        )
    })?;

    if as_meta.issuer.trim() != issuer.trim() {
        return Err(format!(
            "Authorization Server metadata issuer mismatch: expected \"{issuer}\", got \"{}\"",
            as_meta.issuer
        ));
    }

    // Validate authorization_endpoint, token_endpoint, and optional registration_endpoint under SSRF rules.
    let parsed_auth_ep =
        validate_mcp_oauth_url_syntax(&as_meta.authorization_endpoint, allow_private_network)?;
    for (k, _) in parsed_auth_ep.query_pairs() {
        if matches!(
            k.as_ref(),
            "response_type"
                | "client_id"
                | "redirect_uri"
                | "code_challenge"
                | "code_challenge_method"
                | "state"
                | "resource"
                | "scope"
                | "code"
        ) {
            return Err(format!(
                "Authorization Server authorization_endpoint must not embed reserved OAuth query parameter \"{k}\""
            ));
        }
    }
    let _ = validate_mcp_oauth_url_syntax(&as_meta.token_endpoint, allow_private_network)?;
    if let Some(ref reg_ep) = as_meta.registration_endpoint
        && !reg_ep.trim().is_empty()
    {
        let _ = validate_mcp_oauth_url_syntax(reg_ep, allow_private_network)?;
    }

    // MCP 2025-11-25 mandates PKCE S256 support verification!
    let supports_s256 = as_meta
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == "S256");
    if !supports_s256 {
        return Err(
            "Authorization server does not advertise mandatory PKCE S256 support (code_challenge_methods_supported missing \"S256\")"
                .to_owned(),
        );
    }

    let scopes_supported: Vec<String> = prm
        .scopes_supported
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let suggested_scope = challenge_scope.or_else(|| select_minimal_default_scopes(&scopes_supported));

    Ok(DiscoveredOAuthMetadata {
        resource: canonical_resource,
        issuer: as_meta.issuer,
        authorization_endpoint: as_meta.authorization_endpoint,
        token_endpoint: as_meta.token_endpoint,
        registration_endpoint: as_meta
            .registration_endpoint
            .filter(|s| !s.trim().is_empty()),
        client_id_metadata_document_supported: as_meta.client_id_metadata_document_supported,
        authorization_response_iss_parameter_supported: as_meta
            .authorization_response_iss_parameter_supported,
        token_endpoint_auth_methods_supported: as_meta.token_endpoint_auth_methods_supported,
        scopes_supported,
        suggested_scope,
    })
}

fn select_client_auth_method(
    has_secret: bool,
    explicit_method: Option<&str>,
    supported_methods: &[String],
) -> String {
    if !has_secret {
        return "none".to_owned();
    }
    if let Some(explicit) = explicit_method.map(str::trim).filter(|s| !s.is_empty()) {
        return explicit.to_owned();
    }
    if supported_methods.is_empty()
        || supported_methods
            .iter()
            .any(|m| m == "client_secret_basic")
    {
        "client_secret_basic".to_owned()
    } else if supported_methods
        .iter()
        .any(|m| m == "client_secret_post")
    {
        "client_secret_post".to_owned()
    } else {
        "client_secret_basic".to_owned()
    }
}

pub fn merge_scope_list(
    extra_scopes: &[String],
    required_scope: Option<&str>,
    granted_scope: Option<&str>,
    configured_scopes: &[String],
    discovered_scope: Option<&str>,
) -> Option<String> {
    let mut ordered: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let push_tokens = |raw: &str, ordered: &mut Vec<String>, seen: &mut BTreeSet<String>| {
        for tok in raw.split_whitespace() {
            if !tok.is_empty() && seen.insert(tok.to_owned()) {
                ordered.push(tok.to_owned());
            }
        }
    };

    for s in configured_scopes {
        push_tokens(s, &mut ordered, &mut seen);
    }
    if let Some(granted) = granted_scope {
        push_tokens(granted, &mut ordered, &mut seen);
    }
    // If neither operator-configured scopes nor previously granted scopes provide a baseline
    // (for instance after `invalid_grant` cleared `granted_scope` while a step-up
    // `required_scope` remained pending), seed the minimal discovered baseline first so
    // step-up re-authorization never drops read scopes.
    if ordered.is_empty()
        && let Some(disc) = discovered_scope
    {
        push_tokens(disc, &mut ordered, &mut seen);
    }
    if let Some(req) = required_scope {
        push_tokens(req, &mut ordered, &mut seen);
    }
    for s in extra_scopes {
        push_tokens(s, &mut ordered, &mut seen);
    }

    if ordered.is_empty() {
        None
    } else {
        Some(ordered.join(" "))
    }
}

struct ParsedCallbackParams {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn parse_mcp_callback_input(raw: &str) -> Result<ParsedCallbackParams, String> {
    let trimmed = raw.trim();
    let mut out = ParsedCallbackParams {
        code: None,
        state: None,
        iss: None,
        error: None,
        error_description: None,
    };
    if trimmed.is_empty() {
        return Ok(out);
    }

    let mut apply_pair = |k: &str, v: String| -> Result<(), String> {
        if v.is_empty() {
            return Ok(());
        }
        match k {
            "code" => {
                if out.code.is_some() {
                    return Err("OAuth callback contained duplicate code parameter".to_owned());
                }
                out.code = Some(v);
            }
            "state" => {
                if out.state.is_some() {
                    return Err("OAuth callback contained duplicate state parameter".to_owned());
                }
                out.state = Some(v);
            }
            "iss" => {
                if out.iss.is_some() {
                    return Err("OAuth callback contained duplicate iss parameter".to_owned());
                }
                out.iss = Some(v);
            }
            "error" => {
                if out.error.is_some() {
                    return Err("OAuth callback contained duplicate error parameter".to_owned());
                }
                out.error = Some(v);
            }
            "error_description" => {
                if out.error_description.is_some() {
                    return Err(
                        "OAuth callback contained duplicate error_description parameter".to_owned(),
                    );
                }
                out.error_description = Some(v);
            }
            _ => {}
        }
        Ok(())
    };

    if let Ok(parsed) = Url::parse(trimmed) {
        for (k, v) in parsed.query_pairs() {
            apply_pair(k.as_ref(), v.into_owned())?;
        }
        return Ok(out);
    }

    if trimmed.contains('=') {
        let query = trimmed.trim_start_matches('?');
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            apply_pair(k.as_ref(), v.into_owned())?;
        }
        return Ok(out);
    }

    if let Some((c, s)) = trimmed.split_once('#') {
        if !c.is_empty() {
            out.code = Some(c.to_owned());
        }
        if !s.is_empty() {
            out.state = Some(s.to_owned());
        }
        return Ok(out);
    }

    out.code = Some(trimmed.to_owned());
    Ok(out)
}

async fn execute_token_request(
    token_endpoint: &str,
    allow_private_network: bool,
    mut form_pairs: Vec<(String, String)>,
    client_id: &str,
    client_secret: Option<&str>,
    auth_method: &str,
) -> Result<OAuthTokenResponse, (Option<String>, String)> {
    let mut headers = vec![
        (
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];

    if auth_method == "none" {
        form_pairs.push(("client_id".to_owned(), client_id.to_owned()));
    } else if let Some(secret) = client_secret.filter(|s| !s.is_empty()) {
        if auth_method == "client_secret_post" {
            form_pairs.push(("client_id".to_owned(), client_id.to_owned()));
            form_pairs.push(("client_secret".to_owned(), secret.to_owned()));
        } else {
            let encoded_id: String =
                url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
            let mut encoded_secret: String =
                url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
            let mut basic_raw = format!("{encoded_id}:{encoded_secret}");
            let mut b64 = BASE64_STANDARD.encode(basic_raw.as_bytes());
            encoded_secret.zeroize();
            basic_raw.zeroize();
            headers.push(("Authorization".to_owned(), format!("Basic {b64}")));
            b64.zeroize();
        }
    } else {
        form_pairs.push(("client_id".to_owned(), client_id.to_owned()));
    }

    let body_bytes = {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &form_pairs {
            serializer.append_pair(k, v);
        }
        let mut body_str = serializer.finish();
        let bytes = body_str.as_bytes().to_vec();
        body_str.zeroize();
        bytes
    };

    let resp = send_ssrf_pinned_oauth_request(
        reqwest::Method::POST,
        token_endpoint,
        allow_private_network,
        headers,
        Some(body_bytes),
    )
    .await
    .map_err(|err| (None, err))?;

    if !(200..300).contains(&resp.status) {
        let parsed_err = serde_json::from_slice::<OAuthErrorBody>(&resp.body).ok();
        let err_code = parsed_err.as_ref().and_then(|e| e.error.clone());
        let err_desc = parsed_err
            .as_ref()
            .and_then(|e| e.error_description.clone())
            .filter(|s| !s.trim().is_empty());
        let msg = match (&err_code, &err_desc) {
            (Some(c), Some(d)) => format!("OAuth token endpoint rejected request ({c}): {d}"),
            (Some(c), None) => format!("OAuth token endpoint rejected request ({c})"),
            _ => format!("OAuth token endpoint returned HTTP {}", resp.status),
        };
        return Err((err_code, msg));
    }

    let parsed: OAuthTokenResponse = serde_json::from_slice(&resp.body)
        .map_err(|err| (None, format!("Invalid OAuth token response JSON: {err}")))?;

    if parsed.access_token.trim().is_empty() {
        return Err((
            None,
            "OAuth token response contained an empty access_token".to_owned(),
        ));
    }
    if let Some(ref tt) = parsed.token_type
        && !tt.eq_ignore_ascii_case("bearer")
    {
        return Err((
            None,
            format!("Unsupported OAuth token_type \"{tt}\"; MCP requires Bearer tokens"),
        ));
    }

    Ok(parsed)
}

// ─── Actor-Backed McpOAuthManager ────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct McpOAuthStartInput {
    pub project_id: String,
    pub server_id: String,
    pub server_url: String,
    pub allow_private_network: bool,
    pub oauth_client_id: Option<String>,
    pub oauth_client_metadata_url: Option<String>,
    pub oauth_scopes: Vec<String>,
    pub granted_scope: Option<String>,
    pub required_scope: Option<String>,
    pub extra_scopes: Vec<String>,
    pub hint_resource_metadata_url: Option<String>,
    pub redirect_uri: Option<String>,
}

#[derive(Debug, Clone)]
pub struct McpOAuthCompletedMeta {
    pub project_id: String,
    pub server_id: String,
    pub issuer: String,
    pub scope: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub resource: String,
    pub flow: McpOAuthFlowView,
}

#[derive(Debug, Clone)]
pub struct McpOAuthRefreshOutcome {
    pub bundle: McpSecretBundle,
    pub refreshed: bool,
    pub expires_at_ms: Option<u64>,
    pub scope: Option<String>,
}

#[derive(Debug, Clone)]
pub enum McpOAuthRefreshError {
    AuthRequired(String),
    Transient(String),
}

impl std::fmt::Display for McpOAuthRefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthRequired(msg) | Self::Transient(msg) => write!(f, "{msg}"),
        }
    }
}

struct PendingMcpOAuthExchange {
    project_id: String,
    server_id: String,
    server_url: String,
    allow_private_network: bool,
    issuer: String,
    token_endpoint: String,
    resource: String,
    redirect_uri: String,
    client_id: String,
    client_secret: Option<String>,
    token_endpoint_auth_method: String,
    code_verifier: String,
    state: String,
    require_iss_param: bool,
    requested_scope: Option<String>,
}

impl Drop for PendingMcpOAuthExchange {
    fn drop(&mut self) {
        self.code_verifier.zeroize();
        self.state.zeroize();
        if let Some(ref mut s) = self.client_secret {
            s.zeroize();
        }
    }
}

/// Explicit lifecycle phase for an MCP OAuth 2.1 authorization flow.
/// Eliminates the implicit `"pending"` + `pending == None` sub-state and guarantees that
/// opportunistic TTL expiration only touches `Pending` flows (never an in-flight `Exchanging` flow).
enum McpOAuthFlowPhase {
    Pending {
        exchange: Box<PendingMcpOAuthExchange>,
        prompt_message: Option<String>,
    },
    Exchanging {
        expected_gen: u64,
    },
    Completed,
    Failed {
        error: String,
    },
    Cancelled,
}

/// Pure, I/O-free flow phase tag shared with Stateright Model #5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OAuthFlowPhaseTag {
    Pending,
    Exchanging { expected_gen: u64 },
    Completed,
    Failed,
    Cancelled,
}

/// Pure commit decision for an in-flight OAuth token exchange (shared by `McpOAuthManager`
/// and Stateright Model #5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OAuthSubmitCommitDecision {
    PersistAndComplete,
    MarkFailed,
    RejectFencedStale,
}

pub fn decide_oauth_submit_commit(
    phase: OAuthFlowPhaseTag,
    current_gen: u64,
    expected_gen: u64,
    exchange_succeeded: bool,
) -> OAuthSubmitCommitDecision {
    match phase {
        OAuthFlowPhaseTag::Exchanging {
            expected_gen: phase_gen,
        } if phase_gen == expected_gen && current_gen == expected_gen => {
            if exchange_succeeded {
                OAuthSubmitCommitDecision::PersistAndComplete
            } else {
                OAuthSubmitCommitDecision::MarkFailed
            }
        }
        _ => OAuthSubmitCommitDecision::RejectFencedStale,
    }
}

/// Pure commit decision for an in-flight OAuth token refresh (shared by `McpOAuthManager`
/// and Stateright Model #5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OAuthRefreshCommitDecision {
    FencedReadLatestOrAuthRequired,
    ApplyOutcome,
}

pub fn decide_oauth_refresh_commit(
    current_gen: u64,
    expected_gen: u64,
) -> OAuthRefreshCommitDecision {
    if current_gen != expected_gen {
        OAuthRefreshCommitDecision::FencedReadLatestOrAuthRequired
    } else {
        OAuthRefreshCommitDecision::ApplyOutcome
    }
}

impl McpOAuthFlowPhase {
    fn tag(&self) -> OAuthFlowPhaseTag {
        match self {
            Self::Pending { .. } => OAuthFlowPhaseTag::Pending,
            Self::Exchanging { expected_gen } => OAuthFlowPhaseTag::Exchanging {
                expected_gen: *expected_gen,
            },
            Self::Completed => OAuthFlowPhaseTag::Completed,
            Self::Failed { .. } => OAuthFlowPhaseTag::Failed,
            Self::Cancelled => OAuthFlowPhaseTag::Cancelled,
        }
    }

    fn status_str(&self) -> &'static str {
        match self {
            Self::Pending { .. } | Self::Exchanging { .. } => "pending",
            Self::Completed => "completed",
            Self::Failed { .. } => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn is_cancellable(&self) -> bool {
        matches!(self, Self::Pending { .. } | Self::Exchanging { .. })
    }
}

struct ActiveMcpOAuthFlow {
    flow_id: String,
    project_id: String,
    server_id: String,
    auth_url: Option<String>,
    redirect_uri: Option<String>,
    issuer: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
    instructions: Option<String>,
    created_at_ms: u64,
    phase: McpOAuthFlowPhase,
}

impl ActiveMcpOAuthFlow {
    fn to_view(&self) -> McpOAuthFlowView {
        let (prompt_message, error) = match &self.phase {
            McpOAuthFlowPhase::Pending { prompt_message, .. } => (prompt_message.clone(), None),
            McpOAuthFlowPhase::Failed { error } => (None, Some(error.clone())),
            McpOAuthFlowPhase::Exchanging { .. }
            | McpOAuthFlowPhase::Completed
            | McpOAuthFlowPhase::Cancelled => (None, None),
        };
        McpOAuthFlowView {
            flow_id: self.flow_id.clone(),
            project_id: self.project_id.clone(),
            server_id: self.server_id.clone(),
            status: self.phase.status_str().to_owned(),
            auth_url: self.auth_url.clone(),
            redirect_uri: self.redirect_uri.clone(),
            issuer: self.issuer.clone(),
            resource: self.resource.clone(),
            scope: self.scope.clone(),
            instructions: self.instructions.clone(),
            prompt_message,
            error,
        }
    }

    fn cancel_in_place(&mut self) {
        self.phase = McpOAuthFlowPhase::Cancelled;
    }
}

struct ExchangedTokens {
    issuer: String,
    scope: Option<String>,
    expires_at_ms: Option<u64>,
    resource: String,
    allowed_hosts: Vec<String>,
    oauth: McpOAuthCredentials,
}

enum RefreshFetchOutcome {
    AlreadyFresh(McpOAuthRefreshOutcome),
    Refreshed {
        bundle: McpSecretBundle,
        expires_at_ms: Option<u64>,
        scope: Option<String>,
    },
    PermanentGrantError {
        bundle: McpSecretBundle,
        msg: String,
    },
    AuthRequiredNoRevoke(String),
    Transient(String),
}

type BeginMcpSubmitReply =
    Result<(PendingMcpOAuthExchange, u64), Result<McpOAuthFlowView, String>>;
type CommitMcpSubmitReply = Result<Result<McpOAuthCompletedMeta, McpOAuthFlowView>, String>;
type RefreshReply = oneshot::Sender<Result<McpOAuthRefreshOutcome, McpOAuthRefreshError>>;

struct InflightRefresh {
    waiters: Vec<RefreshReply>,
}

enum McpOAuthActorCmd {
    RegisterFlow {
        flow: Box<ActiveMcpOAuthFlow>,
        reply: oneshot::Sender<McpOAuthFlowView>,
    },
    GetStatus {
        project_id: String,
        flow_id: String,
        reply: oneshot::Sender<Option<McpOAuthFlowView>>,
    },
    BeginSubmit {
        project_id: String,
        flow_id: String,
        reply: oneshot::Sender<BeginMcpSubmitReply>,
    },
    CommitSubmit {
        flow_id: String,
        key: (String, String),
        expected_gen: u64,
        outcome: Result<Box<ExchangedTokens>, String>,
        reply: oneshot::Sender<CommitMcpSubmitReply>,
    },
    CancelFlow {
        project_id: String,
        flow_id: String,
        reply: oneshot::Sender<Option<McpOAuthFlowView>>,
    },
    CancelServer {
        project_id: String,
        server_id: String,
        reply: oneshot::Sender<()>,
    },
    ClearServerOAuth {
        project_id: String,
        server_id: String,
        preserve_manual_client_secret: bool,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    DeleteServerSecret {
        project_id: String,
        server_id: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    CancelAll {
        reply: oneshot::Sender<()>,
    },
    RequestRefresh {
        project_id: String,
        server_id: String,
        allow_private_network: bool,
        failed_access_token: Option<String>,
        reply: RefreshReply,
    },
    CommitRefresh {
        key: (String, String),
        expected_gen: u64,
        failed_access_token: Option<String>,
        outcome: Box<RefreshFetchOutcome>,
    },
}

/// Lock-free single-owner actor managing MCP OAuth 2.1 authorization flows and
/// serialized per-server token refreshes with generation-fenced Keychain commits.
#[derive(Clone)]
pub struct McpOAuthManager {
    secrets: Arc<dyn McpSecretStore>,
    tx: mpsc::UnboundedSender<McpOAuthActorCmd>,
}

impl std::fmt::Debug for McpOAuthManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpOAuthManager").finish()
    }
}

fn bump_server_gen(gens: &mut BTreeMap<(String, String), u64>, key: &(String, String)) -> u64 {
    let entry = gens.entry(key.clone()).or_insert(0);
    *entry = entry.saturating_add(1);
    *entry
}

impl McpOAuthManager {
    pub fn new(secrets: Arc<dyn McpSecretStore>) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<McpOAuthActorCmd>();
        let tx_for_actor = tx.clone();
        let secrets_for_actor = Arc::clone(&secrets);

        let actor = async move {
            let mut flows: BTreeMap<String, ActiveMcpOAuthFlow> = BTreeMap::new();
            let mut inflight_refreshes: BTreeMap<(String, String), InflightRefresh> =
                BTreeMap::new();
            let mut server_gens: BTreeMap<(String, String), u64> = BTreeMap::new();

            while let Some(cmd) = rx.recv().await {
                // Prune expired `Pending` flows opportunistically without clobbering in-flight `Exchanging` flows.
                let now = now_unix_ms();
                for flow in flows.values_mut() {
                    if matches!(flow.phase, McpOAuthFlowPhase::Pending { .. })
                        && now.saturating_sub(flow.created_at_ms) > MCP_OAUTH_FLOW_TTL_MS
                    {
                        flow.phase = McpOAuthFlowPhase::Failed {
                            error: "OAuth authorization flow expired".to_owned(),
                        };
                    }
                }

                match cmd {
                    McpOAuthActorCmd::RegisterFlow { flow, reply } => {
                        for existing in flows.values_mut() {
                            if existing.project_id == flow.project_id
                                && existing.server_id == flow.server_id
                                && existing.phase.is_cancellable()
                            {
                                existing.cancel_in_place();
                            }
                        }
                        let view = flow.to_view();
                        flows.insert(flow.flow_id.clone(), *flow);
                        let _ = reply.send(view);
                    }
                    McpOAuthActorCmd::GetStatus {
                        project_id,
                        flow_id,
                        reply,
                    } => {
                        let view = flows
                            .get(&flow_id)
                            .filter(|f| f.project_id == project_id)
                            .map(ActiveMcpOAuthFlow::to_view);
                        let _ = reply.send(view);
                    }
                    McpOAuthActorCmd::BeginSubmit {
                        project_id,
                        flow_id,
                        reply,
                    } => {
                        let Some(flow) = flows.get_mut(&flow_id) else {
                            let _ =
                                reply.send(Err(Err(format!("Unknown MCP OAuth flow {flow_id}"))));
                            continue;
                        };
                        if flow.project_id != project_id {
                            let _ =
                                reply.send(Err(Err(format!("Unknown MCP OAuth flow {flow_id}"))));
                            continue;
                        }
                        match &flow.phase {
                            McpOAuthFlowPhase::Pending { .. } => {
                                let key = (flow.project_id.clone(), flow.server_id.clone());
                                let start_gen = server_gens.get(&key).copied().unwrap_or(0);
                                let prev = std::mem::replace(
                                    &mut flow.phase,
                                    McpOAuthFlowPhase::Exchanging {
                                        expected_gen: start_gen,
                                    },
                                );
                                if let McpOAuthFlowPhase::Pending { exchange, .. } = prev {
                                    let _ = reply.send(Ok((*exchange, start_gen)));
                                }
                            }
                            McpOAuthFlowPhase::Exchanging { .. } => {
                                let _ = reply.send(Err(Err(format!(
                                    "MCP OAuth flow {flow_id} is already completing"
                                ))));
                            }
                            McpOAuthFlowPhase::Completed
                            | McpOAuthFlowPhase::Failed { .. }
                            | McpOAuthFlowPhase::Cancelled => {
                                let _ = reply.send(Err(Ok(flow.to_view())));
                            }
                        }
                    }
                    McpOAuthActorCmd::CommitSubmit {
                        flow_id,
                        key,
                        expected_gen,
                        outcome,
                        reply,
                    } => {
                        let Some(flow) = flows.get_mut(&flow_id) else {
                            let _ = reply.send(Err(format!("MCP OAuth flow {flow_id} disappeared")));
                            continue;
                        };
                        let current_gen = server_gens.get(&key).copied().unwrap_or(0);
                        match decide_oauth_submit_commit(
                            flow.phase.tag(),
                            current_gen,
                            expected_gen,
                            outcome.is_ok(),
                        ) {
                            OAuthSubmitCommitDecision::RejectFencedStale => {
                                if flow.phase.is_cancellable() {
                                    flow.cancel_in_place();
                                }
                                let _ = reply.send(Ok(Err(flow.to_view())));
                                continue;
                            }
                            OAuthSubmitCommitDecision::MarkFailed => {
                                let msg = outcome
                                    .err()
                                    .unwrap_or_else(|| "OAuth token exchange failed".to_owned());
                                flow.phase = McpOAuthFlowPhase::Failed { error: msg };
                                let _ = reply.send(Ok(Err(flow.to_view())));
                                continue;
                            }
                            OAuthSubmitCommitDecision::PersistAndComplete => {
                                let Ok(exchanged) = outcome else {
                                    continue;
                                };
                                let existing = secrets_for_actor
                                    .get_secret(&key.0, &key.1)
                                    .await
                                    .ok()
                                    .flatten();
                                let bundle = McpSecretBundle {
                                    bearer_token: existing
                                        .as_ref()
                                        .and_then(|b| b.bearer_token.clone()),
                                    headers: existing
                                        .as_ref()
                                        .map(|b| b.headers.clone())
                                        .unwrap_or_default(),
                                    env: existing
                                        .as_ref()
                                        .map(|b| b.env.clone())
                                        .unwrap_or_default(),
                                    allowed_hosts: exchanged.allowed_hosts,
                                    oauth: Some(exchanged.oauth),
                                };
                                if let Err(err) = secrets_for_actor
                                    .set_secret(&key.0, &key.1, bundle)
                                    .await
                                {
                                    flow.phase = McpOAuthFlowPhase::Failed { error: err };
                                    let _ = reply.send(Ok(Err(flow.to_view())));
                                    continue;
                                }
                                bump_server_gen(&mut server_gens, &key);
                                flow.phase = McpOAuthFlowPhase::Completed;
                                let meta = McpOAuthCompletedMeta {
                                    project_id: key.0,
                                    server_id: key.1,
                                    issuer: exchanged.issuer,
                                    scope: exchanged.scope,
                                    expires_at_ms: exchanged.expires_at_ms,
                                    resource: exchanged.resource,
                                    flow: flow.to_view(),
                                };
                                let _ = reply.send(Ok(Ok(meta)));
                            }
                        }
                    }
                    McpOAuthActorCmd::CancelFlow {
                        project_id,
                        flow_id,
                        reply,
                    } => {
                        let view = flows
                            .get_mut(&flow_id)
                            .filter(|f| f.project_id == project_id)
                            .map(|f| {
                                f.cancel_in_place();
                                f.to_view()
                            });
                        let _ = reply.send(view);
                    }
                    McpOAuthActorCmd::CancelServer {
                        project_id,
                        server_id,
                        reply,
                    } => {
                        for flow in flows.values_mut() {
                            if flow.project_id == project_id
                                && flow.server_id == server_id
                                && flow.phase.is_cancellable()
                            {
                                flow.cancel_in_place();
                            }
                        }
                        let key = (project_id, server_id);
                        bump_server_gen(&mut server_gens, &key);
                        let _ = reply.send(());
                    }
                    McpOAuthActorCmd::ClearServerOAuth {
                        project_id,
                        server_id,
                        preserve_manual_client_secret,
                        reply,
                    } => {
                        for flow in flows.values_mut() {
                            if flow.project_id == project_id
                                && flow.server_id == server_id
                                && flow.phase.is_cancellable()
                            {
                                flow.cancel_in_place();
                            }
                        }
                        let key = (project_id.clone(), server_id.clone());
                        bump_server_gen(&mut server_gens, &key);
                        let res = match secrets_for_actor.get_secret(&project_id, &server_id).await {
                            Ok(Some(mut existing)) => {
                                let preserved_client_secret = preserve_manual_client_secret
                                    .then(|| {
                                        existing
                                            .oauth
                                            .as_ref()
                                            .and_then(|o| o.client_secret.clone())
                                    })
                                    .flatten();
                                let kept_client_secret = preserved_client_secret.is_some();
                                if existing.has_static_secrets() || kept_client_secret {
                                    existing.oauth = preserved_client_secret.map(|cs| {
                                        let mut creds = McpOAuthCredentials::default();
                                        creds.client_secret = Some(cs);
                                        creds
                                    });
                                    secrets_for_actor
                                        .set_secret(&project_id, &server_id, existing)
                                        .await
                                        .map(|_| kept_client_secret)
                                } else {
                                    secrets_for_actor
                                        .delete_secret(&project_id, &server_id)
                                        .await
                                        .map(|()| false)
                                }
                            }
                            Ok(None) => Ok(false),
                            Err(err) => Err(err),
                        };
                        let _ = reply.send(res);
                    }
                    McpOAuthActorCmd::DeleteServerSecret {
                        project_id,
                        server_id,
                        reply,
                    } => {
                        for flow in flows.values_mut() {
                            if flow.project_id == project_id
                                && flow.server_id == server_id
                                && flow.phase.is_cancellable()
                            {
                                flow.cancel_in_place();
                            }
                        }
                        let key = (project_id.clone(), server_id.clone());
                        bump_server_gen(&mut server_gens, &key);
                        let res = secrets_for_actor.delete_secret(&project_id, &server_id).await;
                        let _ = reply.send(res);
                    }
                    McpOAuthActorCmd::CancelAll { reply } => {
                        for flow in flows.values_mut() {
                            if flow.phase.is_cancellable() {
                                flow.cancel_in_place();
                            }
                        }
                        let _ = reply.send(());
                    }
                    McpOAuthActorCmd::RequestRefresh {
                        project_id,
                        server_id,
                        allow_private_network,
                        failed_access_token,
                        reply,
                    } => {
                        let key = (project_id.clone(), server_id.clone());
                        if let Some(existing) = inflight_refreshes.get_mut(&key) {
                            existing.waiters.push(reply);
                            continue;
                        }
                        let start_gen = server_gens.get(&key).copied().unwrap_or(0);
                        inflight_refreshes.insert(
                            key.clone(),
                            InflightRefresh {
                                waiters: vec![reply],
                            },
                        );
                        let secrets_clone = Arc::clone(&secrets_for_actor);
                        let done_tx = tx_for_actor.clone();
                        tokio::spawn(async move {
                            let outcome = fetch_single_token_refresh(
                                secrets_clone,
                                &project_id,
                                &server_id,
                                allow_private_network,
                                failed_access_token.as_deref(),
                            )
                            .await;
                            let _ = done_tx.send(McpOAuthActorCmd::CommitRefresh {
                                key,
                                expected_gen: start_gen,
                                failed_access_token,
                                outcome: Box::new(outcome),
                            });
                        });
                    }
                    McpOAuthActorCmd::CommitRefresh {
                        key,
                        expected_gen,
                        failed_access_token,
                        outcome,
                    } => {
                        let Some(inflight) = inflight_refreshes.remove(&key) else {
                            continue;
                        };
                        let current_gen = server_gens.get(&key).copied().unwrap_or(0);
                        let res: Result<McpOAuthRefreshOutcome, McpOAuthRefreshError> =
                            match decide_oauth_refresh_commit(current_gen, expected_gen) {
                                OAuthRefreshCommitDecision::FencedReadLatestOrAuthRequired => {
                                    // Server credentials were disconnected, deleted, reset, or freshly
                                    // re-authorized while this refresh was in flight. Never write or
                                    // delete Keychain from this stale refresh!
                                    match secrets_for_actor.get_secret(&key.0, &key.1).await {
                                        Ok(Some(bundle))
                                            if bundle.oauth.as_ref().is_some_and(|o| {
                                                o.has_access_token()
                                                    && failed_access_token
                                                        .as_deref()
                                                        .is_none_or(|f| {
                                                            o.access_token.as_deref() != Some(f)
                                                        })
                                                    && !is_token_expiring_soon(
                                                        o.expires_at_ms,
                                                        now_unix_ms(),
                                                    )
                                            }) =>
                                        {
                                            let expires_at_ms =
                                                bundle.oauth.as_ref().and_then(|o| o.expires_at_ms);
                                            let scope =
                                                bundle.oauth.as_ref().and_then(|o| o.scope.clone());
                                            Ok(McpOAuthRefreshOutcome {
                                                bundle,
                                                refreshed: true,
                                                expires_at_ms,
                                                scope,
                                            })
                                        }
                                        Ok(_) => Err(McpOAuthRefreshError::AuthRequired(format!(
                                            "MCP server \"{}\" OAuth credentials were disconnected or reset; reconnect OAuth",
                                            key.1
                                        ))),
                                        Err(err) => Err(McpOAuthRefreshError::Transient(err)),
                                    }
                                }
                                OAuthRefreshCommitDecision::ApplyOutcome => match *outcome {
                                    RefreshFetchOutcome::AlreadyFresh(out) => Ok(out),
                                    RefreshFetchOutcome::Refreshed {
                                        bundle,
                                        expires_at_ms,
                                        scope,
                                    } => match secrets_for_actor
                                        .set_secret(&key.0, &key.1, bundle.clone())
                                        .await
                                    {
                                        Ok(_) => Ok(McpOAuthRefreshOutcome {
                                            bundle,
                                            refreshed: true,
                                            expires_at_ms,
                                            scope,
                                        }),
                                        Err(err) => Err(McpOAuthRefreshError::Transient(err)),
                                    },
                                    RefreshFetchOutcome::PermanentGrantError {
                                        mut bundle,
                                        msg,
                                    } => {
                                        bump_server_gen(&mut server_gens, &key);
                                        let has_static_or_client_secret =
                                            bundle.has_static_secrets()
                                                || bundle
                                                    .oauth
                                                    .as_ref()
                                                    .and_then(|o| o.client_secret.as_ref())
                                                    .is_some();
                                        if has_static_or_client_secret {
                                            if let Some(ref mut oauth_mut) = bundle.oauth {
                                                oauth_mut.access_token = None;
                                                oauth_mut.refresh_token = None;
                                                oauth_mut.expires_at_ms = None;
                                            }
                                            let _ = secrets_for_actor
                                                .set_secret(&key.0, &key.1, bundle)
                                                .await;
                                        } else {
                                            let _ = secrets_for_actor
                                                .delete_secret(&key.0, &key.1)
                                                .await;
                                        }
                                        Err(McpOAuthRefreshError::AuthRequired(format!(
                                            "MCP OAuth refresh failed ({msg}); reconnect OAuth"
                                        )))
                                    }
                                    RefreshFetchOutcome::AuthRequiredNoRevoke(msg) => {
                                        Err(McpOAuthRefreshError::AuthRequired(msg))
                                    }
                                    RefreshFetchOutcome::Transient(msg) => {
                                        Err(McpOAuthRefreshError::Transient(msg))
                                    }
                                },
                            };
                        for w in inflight.waiters {
                            let _ = w.send(res.clone());
                        }
                    }
                }
            }
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(actor);
        } else {
            let _ = std::thread::Builder::new()
                .name("c1-mcp-oauth-mgr".to_owned())
                .spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(actor);
                    }
                });
        }

        Self { secrets, tx }
    }

    /// Runs RFC 9728 PRM discovery, RFC 8414/OIDC AS discovery, client resolution
    /// (manual `client_id` / CIMD / RFC 7591 DCR), and constructs a PKCE `S256` + RFC 8707
    /// authorization request.
    pub async fn start_flow(&self, input: McpOAuthStartInput) -> Result<McpOAuthFlowView, String> {
        let redirect_uri = match input
            .redirect_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ru) => validate_loopback_redirect_uri(ru)?,
            None => MCP_OAUTH_MANUAL_REDIRECT_URI.to_owned(),
        };
        let using_dynamic_loopback = input
            .redirect_uri
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

        let discovered = discover_mcp_oauth_metadata(
            &input.server_url,
            input.allow_private_network,
            input.hint_resource_metadata_url.as_deref(),
        )
        .await?;

        // Resolve OAuth client credentials (manual client_id > CIMD URL > RFC 7591 DCR).
        let existing_secret = self
            .secrets
            .get_secret(&input.project_id, &input.server_id)
            .await
            .ok()
            .flatten();
        let existing_client_secret = existing_secret
            .as_ref()
            .and_then(|b| b.oauth.as_ref())
            .and_then(|o| o.client_secret.clone());

        let (client_id, client_secret, auth_method) = if let Some(manual_id) = input
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let method = select_client_auth_method(
                existing_client_secret.is_some(),
                None,
                &discovered.token_endpoint_auth_methods_supported,
            );
            (manual_id.to_owned(), existing_client_secret, method)
        } else if let Some(cimd_raw) = input
            .oauth_client_metadata_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cimd_url = validate_cimd_url(cimd_raw, input.allow_private_network)?;
            if !discovered.client_id_metadata_document_supported {
                return Err(
                    "Authorization server does not advertise CIMD support (client_id_metadata_document_supported=false)"
                        .to_owned(),
                );
            }
            (cimd_url, None, "none".to_owned())
        } else {
            let Some(ref reg_ep) = discovered.registration_endpoint else {
                return Err(
                    "Authorization server does not support Dynamic Client Registration (no registration_endpoint); configure a Client ID or CIMD URL"
                        .to_owned(),
                );
            };
            let dcr_payload = serde_json::json!({
                "client_name": "C1",
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            })
            .to_string()
            .into_bytes();

            let dcr_resp = send_ssrf_pinned_oauth_request(
                reqwest::Method::POST,
                reg_ep,
                input.allow_private_network,
                vec![
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                    ("Accept".to_owned(), "application/json".to_owned()),
                ],
                Some(dcr_payload),
            )
            .await?;

            if !(200..300).contains(&dcr_resp.status) {
                let parsed_err = serde_json::from_slice::<OAuthErrorBody>(&dcr_resp.body).ok();
                let detail = match (
                    parsed_err.as_ref().and_then(|e| e.error.as_deref()),
                    parsed_err
                        .as_ref()
                        .and_then(|e| e.error_description.as_deref())
                        .filter(|s| !s.trim().is_empty()),
                ) {
                    (Some(c), Some(d)) => format!(" ({c}: {d})"),
                    (Some(c), None) => format!(" ({c})"),
                    _ => String::new(),
                };
                return Err(format!(
                    "Dynamic Client Registration failed at {reg_ep} (HTTP {}){detail}",
                    dcr_resp.status
                ));
            }
            let dcr: DynamicClientRegistrationResp = serde_json::from_slice(&dcr_resp.body)
                .map_err(|err| format!("Invalid DCR response JSON: {err}"))?;
            if dcr.client_id.trim().is_empty() {
                return Err("Dynamic Client Registration returned empty client_id".to_owned());
            }
            let secret = dcr.client_secret.filter(|s| !s.trim().is_empty());
            let method = select_client_auth_method(
                secret.is_some(),
                dcr.token_endpoint_auth_method.as_deref(),
                &discovered.token_endpoint_auth_methods_supported,
            );
            (dcr.client_id, secret, method)
        };

        let pkce = generate_pkce();
        let state = generate_csprng_state();
        let requested_scope = merge_scope_list(
            &input.extra_scopes,
            input.required_scope.as_deref(),
            input.granted_scope.as_deref(),
            &input.oauth_scopes,
            discovered.suggested_scope.as_deref(),
        );

        let mut auth_url = Url::parse(&discovered.authorization_endpoint)
            .map_err(|err| format!("Invalid authorization_endpoint URL: {err}"))?;
        {
            let mut qp = auth_url.query_pairs_mut();
            qp.append_pair("response_type", "code")
                .append_pair("client_id", &client_id)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("code_challenge", &pkce.challenge)
                .append_pair("code_challenge_method", "S256")
                .append_pair("state", &state)
                .append_pair("resource", &discovered.resource);
            if let Some(ref scope) = requested_scope {
                qp.append_pair("scope", scope);
            }
        }

        let short_uuid = &Uuid::now_v7().simple().to_string()[..12];
        let flow_id = format!("mcpoauth-{short_uuid}");
        let instructions = if using_dynamic_loopback {
            "Authorize in your browser — C1 will complete automatically on redirect (or paste the callback URL below)."
                .to_owned()
        } else {
            "Open the authorization URL in your browser and paste the full redirect callback URL below."
                .to_owned()
        };

        let active = ActiveMcpOAuthFlow {
            flow_id: flow_id.clone(),
            project_id: input.project_id.clone(),
            server_id: input.server_id.clone(),
            auth_url: Some(auth_url.to_string()),
            redirect_uri: Some(redirect_uri.clone()),
            issuer: Some(discovered.issuer.clone()),
            resource: Some(discovered.resource.clone()),
            scope: requested_scope.clone(),
            instructions: Some(instructions),
            created_at_ms: now_unix_ms(),
            phase: McpOAuthFlowPhase::Pending {
                prompt_message: Some("Paste redirect URL".to_owned()),
                exchange: Box::new(PendingMcpOAuthExchange {
                    project_id: input.project_id,
                    server_id: input.server_id,
                    server_url: input.server_url,
                    allow_private_network: input.allow_private_network,
                    issuer: discovered.issuer,
                    token_endpoint: discovered.token_endpoint,
                    resource: discovered.resource,
                    redirect_uri,
                    client_id,
                    client_secret,
                    token_endpoint_auth_method: auth_method,
                    code_verifier: pkce.verifier,
                    state,
                    require_iss_param: discovered.authorization_response_iss_parameter_supported,
                    requested_scope,
                }),
            },
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::RegisterFlow {
                flow: Box::new(active),
                reply: reply_tx,
            })
            .map_err(|_| "McpOAuthManager actor closed".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "McpOAuthManager actor dropped reply".to_owned())
    }

    pub async fn get_status(&self, project_id: &str, flow_id: &str) -> Option<McpOAuthFlowView> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::GetStatus {
                project_id: project_id.to_owned(),
                flow_id: flow_id.to_owned(),
                reply: tx,
            })
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Validates callback `state` (CSRF) and `iss` (RFC 9207), exchanges the authorization code
    /// with PKCE `code_verifier` + RFC 8707 `resource`, and atomically persists OAuth tokens
    /// into host-local `McpSecretStore`.
    pub async fn submit_callback(
        &self,
        project_id: &str,
        flow_id: &str,
        callback_input: &str,
    ) -> Result<Result<McpOAuthCompletedMeta, McpOAuthFlowView>, String> {
        let (begin_tx, begin_rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::BeginSubmit {
                project_id: project_id.to_owned(),
                flow_id: flow_id.to_owned(),
                reply: begin_tx,
            })
            .map_err(|_| "McpOAuthManager actor closed".to_owned())?;

        let (pending, start_gen) = match begin_rx
            .await
            .map_err(|_| "McpOAuthManager actor dropped reply".to_owned())?
        {
            Ok(pair) => pair,
            Err(Ok(existing_view)) => return Ok(Err(existing_view)),
            Err(Err(msg)) => return Err(msg),
        };

        let key = (pending.project_id.clone(), pending.server_id.clone());
        let exchange_result = validate_and_exchange_tokens(&pending, callback_input)
            .await
            .map(Box::new);

        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::CommitSubmit {
                flow_id: flow_id.to_owned(),
                key,
                expected_gen: start_gen,
                outcome: exchange_result,
                reply: done_tx,
            })
            .map_err(|_| "McpOAuthManager actor closed".to_owned())?;
        done_rx
            .await
            .map_err(|_| "McpOAuthManager actor dropped reply".to_owned())?
    }

    pub async fn clear_oauth_credentials(
        &self,
        project_id: &str,
        server_id: &str,
        preserve_manual_client_secret: bool,
    ) -> Result<bool, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::ClearServerOAuth {
                project_id: project_id.to_owned(),
                server_id: server_id.to_owned(),
                preserve_manual_client_secret,
                reply: tx,
            })
            .map_err(|_| "McpOAuthManager actor closed".to_owned())?;
        rx.await
            .map_err(|_| "McpOAuthManager actor dropped reply".to_owned())?
    }

    pub async fn delete_all_credentials(
        &self,
        project_id: &str,
        server_id: &str,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::DeleteServerSecret {
                project_id: project_id.to_owned(),
                server_id: server_id.to_owned(),
                reply: tx,
            })
            .map_err(|_| "McpOAuthManager actor closed".to_owned())?;
        rx.await
            .map_err(|_| "McpOAuthManager actor dropped reply".to_owned())?
    }

    /// Ensures a valid OAuth access token is present in host-local Keychain for `(project_id, server_id)`.
    /// If the token is near expiry (within 60s) or `failed_access_token` is supplied (after a 401),
    /// triggers a single actor-serialized refresh per `(project_id, server_id)`.
    pub async fn ensure_valid_bundle(
        &self,
        project_id: &str,
        server_id: &str,
        allow_private_network: bool,
        failed_access_token: Option<String>,
    ) -> Result<McpOAuthRefreshOutcome, McpOAuthRefreshError> {
        let current = self
            .secrets
            .get_secret(project_id, server_id)
            .await
            .map_err(McpOAuthRefreshError::Transient)?;

        let Some(bundle) = current else {
            return Err(McpOAuthRefreshError::AuthRequired(format!(
                "MCP server \"{server_id}\" has no OAuth credentials on this Core host; connect OAuth"
            )));
        };

        let Some(ref oauth) = bundle.oauth else {
            return Err(McpOAuthRefreshError::AuthRequired(format!(
                "MCP server \"{server_id}\" has no OAuth token in Keychain; connect OAuth"
            )));
        };

        let needs_refresh = if let Some(ref failed) = failed_access_token {
            oauth.access_token.as_deref() == Some(failed.as_str()) || !oauth.has_access_token()
        } else {
            !oauth.has_access_token() || is_token_expiring_soon(oauth.expires_at_ms, now_unix_ms())
        };

        if !needs_refresh {
            let expires_at_ms = oauth.expires_at_ms;
            let scope = oauth.scope.clone();
            return Ok(McpOAuthRefreshOutcome {
                bundle,
                refreshed: false,
                expires_at_ms,
                scope,
            });
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::RequestRefresh {
                project_id: project_id.to_owned(),
                server_id: server_id.to_owned(),
                allow_private_network,
                failed_access_token,
                reply: reply_tx,
            })
            .map_err(|_| {
                McpOAuthRefreshError::Transient("McpOAuthManager actor closed".to_owned())
            })?;

        reply_rx.await.map_err(|_| {
            McpOAuthRefreshError::Transient("McpOAuthManager actor dropped refresh reply".to_owned())
        })?
    }

    pub async fn cancel_flow(&self, project_id: &str, flow_id: &str) -> Option<McpOAuthFlowView> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(McpOAuthActorCmd::CancelFlow {
                project_id: project_id.to_owned(),
                flow_id: flow_id.to_owned(),
                reply: tx,
            })
            .ok()?;
        rx.await.ok().flatten()
    }

    pub async fn cancel_server(&self, project_id: &str, server_id: &str) {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(McpOAuthActorCmd::CancelServer {
                project_id: project_id.to_owned(),
                server_id: server_id.to_owned(),
                reply: tx,
            })
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    pub async fn cancel_all(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(McpOAuthActorCmd::CancelAll { reply: tx })
            .is_ok()
        {
            let _ = rx.await;
        }
    }
}

/// Fresh short-lived token lease ready to bind into outer `c1-execd`'s zero-secret egress proxy.
#[derive(Debug, Clone)]
pub struct ShortLivedTokenLease {
    pub header_name: String,
    pub header_value: SecretValue,
    pub allowed_hosts: Vec<String>,
    pub expires_at_ms: Option<u64>,
}

/// Extensible short-lived credential provider for `c1-execd` proxy bindings (backed by
/// `McpOAuthManager` today; ready for GitHub App / AWS STS / GCP short-lived token minters).
pub trait ShortLivedTokenProvider: Send + Sync {
    fn resolve_proxy_token<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
        allow_private_network: bool,
    ) -> BoxFuture<'a, Result<Option<ShortLivedTokenLease>, String>>;
}

impl ShortLivedTokenProvider for McpOAuthManager {
    fn resolve_proxy_token<'a>(
        &'a self,
        project_id: &'a str,
        server_id: &'a str,
        allow_private_network: bool,
    ) -> BoxFuture<'a, Result<Option<ShortLivedTokenLease>, String>> {
        Box::pin(async move {
            let outcome = self
                .ensure_valid_bundle(project_id, server_id, allow_private_network, None)
                .await
                .map_err(|err| match err {
                    McpOAuthRefreshError::AuthRequired(msg)
                    | McpOAuthRefreshError::Transient(msg) => msg,
                })?;

            let Some(oauth) = outcome.bundle.oauth.as_ref() else {
                return Ok(None);
            };
            let Some(access_token) = oauth
                .access_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(format!(
                    "OAuth credential for '{server_id}' has no valid access token; reconnect OAuth"
                ));
            };

            let token_type = oauth
                .token_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Bearer");

            let mut hosts: Vec<String> = outcome
                .bundle
                .allowed_hosts
                .iter()
                .filter_map(|h| normalize_egress_host_pattern(h).ok())
                .collect();
            if hosts.is_empty()
                && let Some(resource) = oauth.resource.as_deref()
                && let Ok(parsed) = Url::parse(resource)
                && let Some(host_str) = parsed.host_str()
                && let Ok(norm) = normalize_egress_host_pattern(host_str)
            {
                hosts.push(norm);
            }

            Ok(Some(ShortLivedTokenLease {
                header_name: "Authorization".to_owned(),
                header_value: SecretValue::new(format!("{token_type} {access_token}")),
                allowed_hosts: hosts,
                expires_at_ms: oauth.expires_at_ms,
            }))
        })
    }
}

async fn validate_and_exchange_tokens(
    pending: &PendingMcpOAuthExchange,
    callback_input: &str,
) -> Result<ExchangedTokens, String> {
    let parsed = parse_mcp_callback_input(callback_input)?;

    // 1. Mandatory CSRF state validation (constant-time).
    let Some(ref got_state) = parsed.state else {
        return Err("OAuth callback missing required CSRF state parameter".to_owned());
    };
    if !constant_time_eq(got_state.as_bytes(), pending.state.as_bytes()) {
        return Err("OAuth callback state mismatch (possible CSRF attack)".to_owned());
    }

    // 2. RFC 9207 issuer (`iss`) validation.
    if pending.require_iss_param {
        let Some(ref got_iss) = parsed.iss else {
            return Err(
                "OAuth callback missing required RFC 9207 iss parameter advertised by authorization server"
                    .to_owned(),
            );
        };
        if got_iss.trim() != pending.issuer.trim() {
            return Err(format!(
                "OAuth callback RFC 9207 iss mismatch: expected \"{}\", got \"{}\"",
                pending.issuer, got_iss
            ));
        }
    } else if let Some(ref got_iss) = parsed.iss
        && got_iss.trim() != pending.issuer.trim()
    {
        return Err(format!(
            "OAuth callback RFC 9207 iss mismatch: expected \"{}\", got \"{}\"",
            pending.issuer, got_iss
        ));
    }

    // 3. Handle OAuth error callback cleanly.
    if let Some(ref err_code) = parsed.error {
        let detail = parsed
            .error_description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        return Err(format!("Authorization denied ({err_code}){detail}"));
    }

    let Some(code) = parsed.code.filter(|c| !c.trim().is_empty()) else {
        return Err("OAuth callback missing authorization code".to_owned());
    };

    // 4. Token exchange with mandatory PKCE code_verifier & RFC 8707 resource.
    let form = vec![
        ("grant_type".to_owned(), "authorization_code".to_owned()),
        ("code".to_owned(), code),
        ("redirect_uri".to_owned(), pending.redirect_uri.clone()),
        ("code_verifier".to_owned(), pending.code_verifier.clone()),
        ("resource".to_owned(), pending.resource.clone()),
    ];

    let token_resp = execute_token_request(
        &pending.token_endpoint,
        pending.allow_private_network,
        form,
        &pending.client_id,
        pending.client_secret.as_deref(),
        &pending.token_endpoint_auth_method,
    )
    .await
    .map_err(|(_, msg)| msg)?;

    let now = now_unix_ms();
    let expires_at_ms = token_resp
        .expires_in
        .map(|secs| now.saturating_add(secs.saturating_mul(1000)));
    let granted_scope = token_resp
        .scope
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| pending.requested_scope.clone());

    let mut allowed_hosts = Vec::new();
    if let Ok(parsed_srv) = Url::parse(&pending.server_url)
        && let Some(host) = parsed_srv.host_str()
        && let Ok(norm) = normalize_egress_host_pattern(host)
    {
        allowed_hosts.push(norm);
    }

    let oauth = McpOAuthCredentials {
        access_token: Some(token_resp.access_token),
        refresh_token: token_resp.refresh_token.filter(|s| !s.trim().is_empty()),
        expires_at_ms,
        token_type: Some(
            token_resp
                .token_type
                .unwrap_or_else(|| "Bearer".to_owned()),
        ),
        scope: granted_scope.clone(),
        issuer: Some(pending.issuer.clone()),
        token_endpoint: Some(pending.token_endpoint.clone()),
        resource: Some(pending.resource.clone()),
        client_id: Some(pending.client_id.clone()),
        client_secret: pending.client_secret.clone(),
        token_endpoint_auth_method: Some(pending.token_endpoint_auth_method.clone()),
    };

    Ok(ExchangedTokens {
        issuer: pending.issuer.clone(),
        scope: granted_scope,
        expires_at_ms,
        resource: pending.resource.clone(),
        allowed_hosts,
        oauth,
    })
}

fn is_token_expiring_soon(expires_at_ms: Option<u64>, now_ms: u64) -> bool {
    expires_at_ms.is_some_and(|exp| now_ms.saturating_add(MCP_OAUTH_EXPIRY_SKEW_MS) >= exp)
}

async fn fetch_single_token_refresh(
    secrets: Arc<dyn McpSecretStore>,
    project_id: &str,
    server_id: &str,
    allow_private_network: bool,
    failed_access_token: Option<&str>,
) -> RefreshFetchOutcome {
    let current = match secrets.get_secret(project_id, server_id).await {
        Ok(c) => c,
        Err(err) => return RefreshFetchOutcome::Transient(err),
    };

    let Some(mut bundle) = current else {
        return RefreshFetchOutcome::AuthRequiredNoRevoke(format!(
            "MCP server \"{server_id}\" OAuth credentials missing; reconnect OAuth"
        ));
    };

    let Some(ref oauth) = bundle.oauth else {
        return RefreshFetchOutcome::AuthRequiredNoRevoke(format!(
            "MCP server \"{server_id}\" OAuth credentials missing; reconnect OAuth"
        ));
    };

    // Double-check after serialization: another concurrent refresh may have already rotated tokens!
    let already_fresh = match failed_access_token {
        Some(failed) => {
            oauth.has_access_token() && oauth.access_token.as_deref() != Some(failed)
        }
        None => {
            oauth.has_access_token() && !is_token_expiring_soon(oauth.expires_at_ms, now_unix_ms())
        }
    };
    if already_fresh {
        let expires_at_ms = oauth.expires_at_ms;
        let scope = oauth.scope.clone();
        return RefreshFetchOutcome::AlreadyFresh(McpOAuthRefreshOutcome {
            bundle,
            refreshed: true,
            expires_at_ms,
            scope,
        });
    }

    let Some(refresh_token) = oauth
        .refresh_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
    else {
        return RefreshFetchOutcome::AuthRequiredNoRevoke(format!(
            "MCP server \"{server_id}\" OAuth access token expired and no refresh token is stored; reconnect OAuth"
        ));
    };

    let Some(token_endpoint) = oauth
        .token_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
    else {
        return RefreshFetchOutcome::AuthRequiredNoRevoke(format!(
            "MCP server \"{server_id}\" OAuth token endpoint is missing; reconnect OAuth"
        ));
    };

    let Some(client_id) = oauth
        .client_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
    else {
        return RefreshFetchOutcome::AuthRequiredNoRevoke(format!(
            "MCP server \"{server_id}\" OAuth client_id is missing; reconnect OAuth"
        ));
    };

    let resource = oauth.resource.clone();
    let client_secret = oauth.client_secret.clone();
    let auth_method = oauth
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| {
            if client_secret.is_some() {
                "client_secret_basic".to_owned()
            } else {
                "none".to_owned()
            }
        });

    let mut form = vec![
        ("grant_type".to_owned(), "refresh_token".to_owned()),
        ("refresh_token".to_owned(), refresh_token.clone()),
    ];
    if let Some(ref res) = resource {
        form.push(("resource".to_owned(), res.clone()));
    }

    match execute_token_request(
        &token_endpoint,
        allow_private_network,
        form,
        &client_id,
        client_secret.as_deref(),
        &auth_method,
    )
    .await
    {
        Ok(refreshed_resp) => {
            let now = now_unix_ms();
            let new_expires = refreshed_resp
                .expires_in
                .map(|secs| now.saturating_add(secs.saturating_mul(1000)));
            let new_refresh = refreshed_resp
                .refresh_token
                .filter(|s| !s.trim().is_empty())
                .or(Some(refresh_token));
            let new_scope = refreshed_resp
                .scope
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| oauth.scope.clone());

            if let Some(ref mut oauth_mut) = bundle.oauth {
                oauth_mut.access_token = Some(refreshed_resp.access_token);
                oauth_mut.refresh_token = new_refresh;
                oauth_mut.expires_at_ms = new_expires;
                oauth_mut.scope = new_scope.clone();
                if let Some(tt) = refreshed_resp.token_type {
                    oauth_mut.token_type = Some(tt);
                }
            }

            RefreshFetchOutcome::Refreshed {
                bundle,
                expires_at_ms: new_expires,
                scope: new_scope,
            }
        }
        Err((err_code, msg)) => {
            let is_permanent_grant_err = matches!(
                err_code.as_deref(),
                Some("invalid_grant" | "invalid_client" | "unauthorized_client" | "access_denied")
            );
            if is_permanent_grant_err {
                RefreshFetchOutcome::PermanentGrantError { bundle, msg }
            } else {
                RefreshFetchOutcome::Transient(msg)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc9728_and_rfc6750_www_authenticate_headers() {
        let hdr = r#"Basic realm="ignore", Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="tools:read tools:write", error="insufficient_scope", error_description="Need \"write\" scope""#;
        let parsed = parse_www_authenticate_headers([hdr]).unwrap();
        assert_eq!(
            parsed.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource/mcp")
        );
        assert_eq!(parsed.scope.as_deref(), Some("tools:read tools:write"));
        assert_eq!(parsed.error.as_deref(), Some("insufficient_scope"));
        assert_eq!(
            parsed.error_description.as_deref(),
            Some("Need \"write\" scope")
        );
        assert!(parsed.is_insufficient_scope());

        // RFC 9110 BWS around `=`, padded token68 prior challenge, UTF-8 quoted text,
        // commas inside quotes, and trailing non-Bearer challenge isolation.
        let bws_hdr = r#"Basic dXNlcjpwYXNz==, Bearer resource_metadata = "https://mcp.example.com/prm", error = "insufficient_scope", scope = "read write", error_description = "Potřeba: read, write", Basic realm="other", scope="ignored""#;
        let bws = parse_www_authenticate_headers([bws_hdr]).unwrap();
        assert_eq!(
            bws.resource_metadata.as_deref(),
            Some("https://mcp.example.com/prm")
        );
        assert_eq!(bws.scope.as_deref(), Some("read write"));
        assert_eq!(bws.error.as_deref(), Some("insufficient_scope"));
        assert_eq!(
            bws.error_description.as_deref(),
            Some("Potřeba: read, write")
        );
    }

    #[test]
    fn parses_flexible_token_expires_in_and_rejects_duplicate_callback_params() {
        let str_exp: OAuthTokenResponse = serde_json::from_str(
            r#"{"access_token":"tok-1","expires_in":"3600","token_type":"Bearer"}"#,
        )
        .unwrap();
        assert_eq!(str_exp.expires_in, Some(3600));

        let float_exp: OAuthTokenResponse = serde_json::from_str(
            r#"{"access_token":"tok-2","expires_in":1800.0}"#,
        )
        .unwrap();
        assert_eq!(float_exp.expires_in, Some(1800));

        let null_exp: OAuthTokenResponse = serde_json::from_str(
            r#"{"access_token":"tok-3","expires_in":null}"#,
        )
        .unwrap();
        assert_eq!(null_exp.expires_in, None);

        assert!(
            parse_mcp_callback_input("http://127.0.0.1:8765/cb?code=a&state=s1&state=s2").is_err()
        );
        assert!(
            parse_mcp_callback_input(
                "http://127.0.0.1:8765/cb?code=a&state=s1&iss=https://a&iss=https://b"
            )
            .is_err()
        );
        assert!(
            parse_mcp_callback_input("http://127.0.0.1:8765/cb?code=a&code=b&state=s1").is_err()
        );
    }

    #[test]
    fn canonicalizes_and_validates_rfc8707_resource_and_well_known_urls() {
        assert_eq!(
            canonicalize_mcp_resource_url("HTTPS://MCP.Example.COM:443/").unwrap(),
            "https://mcp.example.com"
        );
        assert_eq!(
            canonicalize_mcp_resource_url("https://mcp.example.com/v1/mcp#frag").unwrap(),
            "https://mcp.example.com/v1/mcp"
        );
        assert!(canonicalize_mcp_resource_url("https://user@mcp.example.com/mcp").is_err());

        assert!(
            validate_prm_resource_matches(
                "https://mcp.example.com/v1/mcp",
                "https://mcp.example.com/v1/mcp"
            )
            .is_ok()
        );
        assert!(
            validate_prm_resource_matches(
                "https://mcp.example.com/v1/mcp",
                "https://mcp.example.com"
            )
            .is_ok()
        );
        assert!(
            validate_prm_resource_matches(
                "https://mcp.example.com/v1/mcp",
                "https://mcp.example.com/v2"
            )
            .is_err()
        );
        assert!(
            validate_prm_resource_matches(
                "https://mcp.example.com/v1/mcp",
                "https://evil.example.com/v1/mcp"
            )
            .is_err()
        );
        assert!(
            validate_prm_resource_matches(
                "https://mcp.example.com/v1/mcp?tenant=a",
                "https://mcp.example.com/v1/mcp?tenant=b"
            )
            .is_err()
        );
        assert!(
            validate_prm_resource_matches(
                "https://mcp.example.com/v1/mcp",
                "https://mcp.example.com/v1/mcp#frag"
            )
            .is_err()
        );

        assert_eq!(
            build_prm_well_known_urls("https://mcp.example.com/v1/mcp").unwrap(),
            vec![
                "https://mcp.example.com/.well-known/oauth-protected-resource/v1/mcp",
                "https://mcp.example.com/.well-known/oauth-protected-resource",
            ]
        );
        assert_eq!(
            build_as_metadata_urls("https://auth.example.com/tenant1").unwrap(),
            vec![
                "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
                "https://auth.example.com/.well-known/openid-configuration/tenant1",
                "https://auth.example.com/tenant1/.well-known/openid-configuration",
            ]
        );
    }

    #[test]
    fn cimd_and_oauth_ssrf_url_validators_enforce_https_and_block_imds_and_legacy_ipv4() {
        assert!(validate_cimd_url("https://client.example.com/oauth/client.json", false).is_ok());
        assert!(validate_cimd_url("https://client.example.com/", false).is_err());
        assert!(validate_cimd_url("https://client.example.com/a/../b.json", false).is_err());
        assert!(validate_cimd_url("http://client.example.com/client.json", true).is_err());
        assert!(validate_cimd_url("http://127.0.0.1:9000/client.json", true).is_ok());
        assert!(validate_cimd_url("http://127.0.0.1:9000/client.json", false).is_err());

        for bad in [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/metadata",
            "http://0x7f000001/token",
            "http://0x7f000001./token",
            "http://0x7f000001\\token",
            "http://2130706433/token",
            "http://2130706433./token",
            "http://0177.0.0.1/token",
            "http://0177.0.0.1./token",
            "http://127.1/token",
            "http://%31%32%37.0.0.1/token",
            "https://0x08080808./token",
            "http://192.168.1.50/token",
            "http://example.com/token",
            "https://[::ffff:169.254.169.254]/token",
            "https://[fd00:ec2::254]/token",
            "https://foo.internal.cloudapp.net/token",
            "file:///etc/passwd",
            "https://user:pass@auth.example.com/token",
        ] {
            let err = validate_mcp_oauth_url_syntax(bad, true)
                .expect_err(&format!("expected OAuth SSRF validator to reject {bad:?}"));
            assert!(
                err.contains("SSRF policy"),
                "expected SSRF policy error prefix for {bad:?}, got {err:?}"
            );
        }
        // Also verify plaintext http:// when allow_private_network=false includes SSRF policy prefix.
        let err_http = validate_mcp_oauth_url_syntax("http://evil.example.com/prm", false)
            .expect_err("expected http:// to fail");
        assert!(err_http.contains("SSRF policy"), "got {err_http:?}");
    }

    #[test]
    fn minimal_scope_selection_prefers_read_only_and_step_up_preserves_granted_scopes() {
        let mixed = vec![
            "tools:read".to_owned(),
            "tools:write".to_owned(),
            "issues.read".to_owned(),
            "issues.write".to_owned(),
        ];
        assert_eq!(
            select_minimal_default_scopes(&mixed).as_deref(),
            Some("tools:read issues.read")
        );

        let all_custom = vec!["custom:a".to_owned(), "custom:b".to_owned()];
        assert_eq!(
            select_minimal_default_scopes(&all_custom).as_deref(),
            Some("custom:a custom:b")
        );

        let stepped = merge_scope_list(
            &[],
            Some("tools:write"),
            Some("tools:read issues.read"),
            &[],
            Some("tools:read"),
        );
        assert_eq!(stepped.as_deref(), Some("tools:read issues.read tools:write"));
    }

    #[tokio::test]
    async fn discover_mcp_auth_fails_closed_on_ssrf_and_short_lived_provider_binds_or_rejects() {
        let ssrf_err = discover_mcp_auth_for_url("http://127.0.0.1:9999/mcp", false)
            .await
            .expect_err("loopback discovery must fail closed when allow_private_network=false");
        assert!(ssrf_err.contains("SSRF"), "got {ssrf_err}");

        let store = Arc::new(crate::mcp_secrets::InMemoryMcpSecretStore::new());
        let mut valid_oauth = McpOAuthCredentials::default();
        valid_oauth.access_token = Some("short-lived-access-1".to_owned());
        valid_oauth.expires_at_ms = Some(now_unix_ms() + 600_000);
        valid_oauth.token_type = Some("Bearer".to_owned());
        valid_oauth.scope = Some("tools:read".to_owned());
        valid_oauth.issuer = Some("https://auth.example.com".to_owned());
        valid_oauth.token_endpoint = Some("https://auth.example.com/token".to_owned());
        valid_oauth.resource = Some("https://mcp.example.com/v1".to_owned());
        valid_oauth.client_id = Some("cid-1".to_owned());
        valid_oauth.token_endpoint_auth_method = Some("none".to_owned());
        let mut valid_bundle = McpSecretBundle::default();
        valid_bundle.oauth = Some(valid_oauth);
        store
            .set_secret("proj-1", "linear", valid_bundle)
            .await
            .expect("store valid oauth bundle");

        let mgr = McpOAuthManager::new(store.clone());
        let lease = mgr
            .resolve_proxy_token("proj-1", "linear", false)
            .await
            .expect("resolve valid short-lived token")
            .expect("expected Some(lease)");
        assert_eq!(lease.header_name, "Authorization");
        assert_eq!(lease.header_value.expose(), "Bearer short-lived-access-1");
        assert_eq!(lease.allowed_hosts, vec!["mcp.example.com".to_owned()]);

        // Expired token with no refresh token must fail closed (never silently fall back).
        let mut expired_oauth = McpOAuthCredentials::default();
        expired_oauth.access_token = Some("expired-access".to_owned());
        expired_oauth.expires_at_ms = Some(1_000);
        expired_oauth.token_type = Some("Bearer".to_owned());
        expired_oauth.resource = Some("https://mcp.example.com/v1".to_owned());
        let mut expired_bundle = McpSecretBundle::default();
        expired_bundle.oauth = Some(expired_oauth);
        store
            .set_secret("proj-1", "expired-srv", expired_bundle)
            .await
            .expect("store expired bundle");
        let err = mgr
            .resolve_proxy_token("proj-1", "expired-srv", false)
            .await
            .expect_err("expired oauth token without refresh must fail closed");
        assert!(
            err.to_ascii_lowercase().contains("expired")
                || err.to_ascii_lowercase().contains("reconnect"),
            "unexpected error: {err}"
        );
    }
}
