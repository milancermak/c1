//! Pure-Rust MCP JSON-RPC 2.0 client supporting SSRF-pinned Streamable HTTP (JSON + SSE)
//! and sandboxed `c1-execd` `stdio` transports, managed by an actor-pooled `McpClientManager`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use c1_proto::core::normalize_egress_host_pattern;
use c1_proto::exec::{
    CapabilityDenied, CapabilityKind, ProxySecretBinding, SandboxCapabilities, SandboxTier,
    SecretValue,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

use crate::mcp_catalog::McpRawTool;
use crate::mcp_oauth::{WwwAuthenticateChallenge, parse_www_authenticate_headers};
use crate::mcp_secrets::{
    McpSecretBundle, fingerprint_secret_bundle, is_disallowed_mcp_env_key,
    is_forbidden_mcp_header_name, is_safe_mcp_env_key, is_valid_mcp_header_name,
    verify_secret_host_allowed,
};
use crate::mcp_ssrf::{
    MCP_DEFAULT_CONNECT_TIMEOUT_MS, MCP_MAX_RESPONSE_BYTES, ValidatedMcpUrl,
    build_pinned_mcp_http_client, validate_mcp_http_url, validate_mcp_oauth_http_url,
};
use crate::shared::{BoxFuture, StdioMcpEvent, StdioMcpSpawner, StdioMcpStartRequest};

pub const MCP_PROTOCOL_VERSION_LATEST: &str = "2025-11-25";
pub const MCP_PROTOCOL_VERSION_PREV: &str = "2025-03-26";
pub const MCP_PROTOCOL_VERSION_COMPAT: &str = "2024-11-05";
pub const MCP_MAX_TOOLS_LIST_PAGES: usize = 50;
pub const MCP_DEFAULT_IDLE_TIMEOUT_MS: u64 = 5 * 60 * 1000;
pub const MCP_DEFAULT_REQUEST_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAuthMode {
    #[default]
    Static,
    OAuth,
}

impl McpAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::OAuth => "oauth",
        }
    }

    pub fn parse(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim) {
            None | Some("") | Some("static") => Some(Self::Static),
            Some("oauth") => Some(Self::OAuth),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransportKind {
    StreamableHttp,
    Stdio,
}

impl McpTransportKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StreamableHttp => "streamable_http",
            Self::Stdio => "stdio",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "streamable_http" => Some(Self::StreamableHttp),
            "stdio" => Some(Self::Stdio),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConnectConfig {
    pub project_id: String,
    pub epoch: u64,
    pub server_id: String,
    pub name: String,
    pub transport: McpTransportKind,
    pub auth_mode: McpAuthMode,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub allow_private_network: bool,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub sandbox: SandboxTier,
    pub allowed_hosts: Vec<String>,
    pub egress_allowed_hosts: Vec<String>,
    pub config_digest: String,
    pub secret_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpResourcePayload {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum McpContentItem {
    Text {
        text: String,
    },
    Image {
        #[serde(default)]
        data: String,
        #[serde(default, rename = "mimeType", alias = "mime_type")]
        mime_type: String,
    },
    Audio {
        #[serde(default)]
        data: String,
        #[serde(default, rename = "mimeType", alias = "mime_type")]
        mime_type: String,
    },
    Resource {
        resource: McpResourcePayload,
    },
    ResourceLink {
        uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCallToolResult {
    #[serde(default)]
    pub content: Vec<McpContentItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<JsonValue>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(skip)]
    pub capability_violations: Vec<CapabilityDenied>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpListToolsResult {
    pub tools: Vec<McpRawTool>,
    pub protocol_version: Option<String>,
}

pub fn format_mcp_capability_denied_line(denied: &CapabilityDenied) -> String {
    match denied.kind {
        CapabilityKind::NetworkHost => format!(
            "Blocked outbound HTTPS to '{}': {}",
            denied.target, denied.reason
        ),
        CapabilityKind::SecretHostMismatch => format!(
            "Blocked credential transmission to unauthorized host '{}': {}",
            denied.target, denied.reason
        ),
        _ => format!(
            "Capability denied ({}) for '{}': {}",
            denied.kind.as_str(),
            denied.target,
            denied.reason
        ),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum McpClientError {
    Unauthorized {
        status: Option<u16>,
        message: String,
        www_authenticate: Option<WwwAuthenticateChallenge>,
    },
    HttpStatus {
        status: u16,
        message: String,
    },
    JsonRpc {
        code: i64,
        message: String,
        data: Option<JsonValue>,
    },
    CapabilityDenied {
        violations: Vec<CapabilityDenied>,
        detail: String,
    },
    Timeout(String),
    Transport(String),
}

impl McpClientError {
    pub fn www_authenticate(&self) -> Option<&WwwAuthenticateChallenge> {
        match self {
            Self::Unauthorized {
                www_authenticate, ..
            } => www_authenticate.as_ref(),
            _ => None,
        }
    }

    pub fn insufficient_scope(&self) -> Option<Option<&str>> {
        match self {
            Self::Unauthorized {
                status: Some(403),
                www_authenticate: Some(ch),
                ..
            } if ch.is_insufficient_scope() => Some(ch.scope.as_deref()),
            _ => None,
        }
    }

    pub fn is_http_401(&self) -> bool {
        matches!(
            self,
            Self::Unauthorized {
                status: Some(401),
                ..
            }
        )
    }
}

impl fmt::Display for McpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized {
                status: Some(code),
                message,
                ..
            } => write!(f, "MCP HTTP {code} unauthorized: {message}"),
            Self::Unauthorized {
                status: None,
                message,
                ..
            } => write!(f, "MCP unauthorized: {message}"),
            Self::HttpStatus { status, message } => write!(f, "MCP HTTP {status}: {message}"),
            Self::JsonRpc { code, message, .. } => {
                write!(f, "MCP JSON-RPC error ({code}): {message}")
            }
            Self::CapabilityDenied { violations, detail } => {
                let summary: Vec<String> = violations
                    .iter()
                    .map(format_mcp_capability_denied_line)
                    .collect();
                if summary.is_empty() {
                    write!(f, "{detail}")
                } else if detail.is_empty() {
                    write!(f, "{}", summary.join("; "))
                } else {
                    write!(f, "{} ({detail})", summary.join("; "))
                }
            }
            Self::Timeout(msg) => write!(f, "{msg}"),
            Self::Transport(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for McpClientError {}

pub fn is_mcp_auth_error_str(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("blocked outbound http")
        || lower.contains("blocked exfiltration")
        || lower.contains("blocked cleartext http")
        || lower.contains("blocked credential transmission")
        || lower.contains("secret placeholder")
        || lower.contains("allowed_network_hosts")
        || lower.contains("capability_denied")
    {
        return false;
    }
    lower.contains("unauthorized")
        || lower.contains("authentication required")
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == "401" || tok == "403")
}

pub fn is_mcp_auth_error(err: &McpClientError) -> bool {
    match err {
        McpClientError::CapabilityDenied { .. } => false,
        McpClientError::Unauthorized { .. } => true,
        McpClientError::HttpStatus {
            status: 401 | 403, ..
        } => true,
        other => is_mcp_auth_error_str(&other.to_string()),
    }
}

fn extract_jsonrpc_response_by_id(
    value: &JsonValue,
    expected_id: u64,
) -> Option<Result<JsonValue, McpClientError>> {
    if let Some(arr) = value.as_array() {
        for item in arr {
            if let Some(found) = extract_jsonrpc_response_by_id(item, expected_id) {
                return Some(found);
            }
        }
        return None;
    }

    let obj = value.as_object()?;
    let id_matches = match obj.get("id") {
        Some(JsonValue::Number(n)) => n.as_u64() == Some(expected_id),
        Some(JsonValue::String(s)) => s.parse::<u64>().ok() == Some(expected_id),
        _ => false,
    };
    if !id_matches {
        return None;
    }

    if let Some(err_val) = obj.get("error") {
        let err_obj = err_val.as_object();
        let code = err_obj
            .and_then(|o| o.get("code"))
            .and_then(JsonValue::as_i64)
            .unwrap_or(-32000);
        let message = err_obj
            .and_then(|o| o.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("JSON-RPC error")
            .to_owned();
        let data = err_obj.and_then(|o| o.get("data")).cloned();
        return Some(Err(McpClientError::JsonRpc {
            code,
            message,
            data,
        }));
    }

    if let Some(result) = obj.get("result") {
        return Some(Ok(result.clone()));
    }

    None
}

// ─── Incremental SSE Event Extractor ─────────────────────────────────────────

struct IncrementalSseReader {
    raw_buf: Vec<u8>,
}

impl IncrementalSseReader {
    fn new() -> Self {
        Self {
            raw_buf: Vec::new(),
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), McpClientError> {
        if self.raw_buf.len().saturating_add(chunk.len()) > MCP_MAX_RESPONSE_BYTES {
            return Err(McpClientError::Transport(format!(
                "MCP HTTP SSE response exceeded {MCP_MAX_RESPONSE_BYTES}-byte cap"
            )));
        }
        self.raw_buf.extend_from_slice(chunk);
        Ok(())
    }

    fn next_complete_event_data(&mut self) -> Option<(String, String)> {
        let len = self.raw_buf.len();
        let mut sep: Option<(usize, usize)> = None;
        let mut i = 0;
        while i + 1 < len {
            if self.raw_buf[i] == b'\n' && self.raw_buf[i + 1] == b'\n' {
                sep = Some((i, 2));
                break;
            }
            if i + 3 < len
                && self.raw_buf[i] == b'\r'
                && self.raw_buf[i + 1] == b'\n'
                && self.raw_buf[i + 2] == b'\r'
                && self.raw_buf[i + 3] == b'\n'
            {
                sep = Some((i, 4));
                break;
            }
            i += 1;
        }
        let (end_idx, sep_len) = sep?;
        let block_bytes: Vec<u8> = self.raw_buf.drain(..end_idx + sep_len).collect();
        let block_str = String::from_utf8_lossy(&block_bytes[..end_idx]);
        Self::parse_event_block(&block_str)
    }

    fn flush_remaining(&mut self) -> Option<(String, String)> {
        if self.raw_buf.is_empty() {
            return None;
        }
        let bytes = std::mem::take(&mut self.raw_buf);
        let text = String::from_utf8_lossy(&bytes);
        Self::parse_event_block(text.trim_end_matches(['\r', '\n']))
    }

    fn parse_event_block(block: &str) -> Option<(String, String)> {
        let mut event_type = String::from("message");
        let mut data_lines = Vec::new();
        for raw_line in block.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            let (field, raw_val) = match line.find(':') {
                Some(idx) => (&line[..idx], &line[idx + 1..]),
                None => (line, ""),
            };
            let val = raw_val.strip_prefix(' ').unwrap_or(raw_val);
            match field {
                "event" => event_type = val.trim().to_owned(),
                "data" => data_lines.push(val.to_owned()),
                _ => {}
            }
        }
        if data_lines.is_empty() {
            None
        } else {
            Some((event_type, data_lines.join("\n")))
        }
    }
}

// ─── Streamable HTTP Session Actor ───────────────────────────────────────────

#[derive(Clone)]
struct HttpRequestContext {
    client: reqwest::Client,
    url: String,
    headers: BTreeMap<String, String>,
    bearer_token: Option<String>,
    session_id: Option<String>,
    protocol_version: Option<String>,
}

async fn execute_http_jsonrpc_post(
    ctx: HttpRequestContext,
    expected_id: Option<u64>,
    body_json: String,
    timeout: Duration,
) -> Result<(Option<JsonValue>, Option<String>), McpClientError> {
    let run = async move {
        let mut req = ctx
            .client
            .post(&ctx.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream");

        for (k, v) in &ctx.headers {
            if is_valid_mcp_header_name(k) && !is_forbidden_mcp_header_name(k) {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        let has_explicit_auth = ctx
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("authorization"));
        if !has_explicit_auth && let Some(ref token) = ctx.bearer_token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(ref sid) = ctx.session_id {
            req = req.header("Mcp-Session-Id", sid.as_str());
        }
        if let Some(ref pv) = ctx.protocol_version {
            req = req.header("MCP-Protocol-Version", pv.as_str());
        }

        let resp = req
            .body(body_json)
            .send()
            .await
            .map_err(|err| McpClientError::Transport(format!("MCP HTTP POST failed: {err}")))?;

        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(McpClientError::Transport(format!(
                "MCP HTTP redirect ({status}) rejected by SSRF policy"
            )));
        }

        let new_session_id = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if status == 401 || status == 403 {
            let www_auth_values: Vec<String> = resp
                .headers()
                .get_all("www-authenticate")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(ToOwned::to_owned)
                .collect();
            let www_authenticate =
                parse_www_authenticate_headers(www_auth_values.iter().map(String::as_str));

            let err_body = read_bounded_body_bytes(resp, 4096)
                .await
                .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
                .unwrap_or_default();
            let detail = if let Some(ref ch) = www_authenticate
                && ch.is_insufficient_scope()
            {
                match (&ch.scope, &ch.error_description) {
                    (Some(sc), Some(desc)) => format!("insufficient_scope ({sc}): {desc}"),
                    (Some(sc), None) => format!("insufficient_scope ({sc})"),
                    (None, Some(desc)) => format!("insufficient_scope: {desc}"),
                    (None, None) => "insufficient_scope".to_owned(),
                }
            } else if err_body.is_empty() {
                format!("HTTP {status}")
            } else {
                err_body
            };
            return Err(McpClientError::Unauthorized {
                status: Some(status),
                message: detail,
                www_authenticate,
            });
        }

        if !(200..300).contains(&status) {
            let err_body = read_bounded_body_bytes(resp, 4096)
                .await
                .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
                .unwrap_or_default();
            let detail = if err_body.is_empty() {
                format!("HTTP {status}")
            } else {
                err_body
            };
            return Err(McpClientError::HttpStatus {
                status,
                message: detail,
            });
        }

        let Some(req_id) = expected_id else {
            return Ok((None, new_session_id));
        };

        if let Some(cl) = resp.content_length()
            && cl > MCP_MAX_RESPONSE_BYTES as u64
        {
            return Err(McpClientError::Transport(format!(
                "MCP HTTP response Content-Length ({cl} bytes) exceeds {MCP_MAX_RESPONSE_BYTES}-byte cap"
            )));
        }

        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if content_type.contains("text/event-stream") {
            let mut stream = resp.bytes_stream();
            let mut sse = IncrementalSseReader::new();
            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res.map_err(|err| {
                    McpClientError::Transport(format!("MCP SSE stream read error: {err}"))
                })?;
                sse.push_chunk(&chunk)?;
                while let Some((event_type, data)) = sse.next_complete_event_data() {
                    if (event_type.is_empty() || event_type == "message")
                        && let Ok(parsed) = serde_json::from_str::<JsonValue>(&data)
                        && let Some(matched) = extract_jsonrpc_response_by_id(&parsed, req_id)
                    {
                        return Ok((Some(matched?), new_session_id));
                    }
                }
            }
            if let Some((event_type, data)) = sse.flush_remaining()
                && (event_type.is_empty() || event_type == "message")
                && let Ok(parsed) = serde_json::from_str::<JsonValue>(&data)
                && let Some(matched) = extract_jsonrpc_response_by_id(&parsed, req_id)
            {
                return Ok((Some(matched?), new_session_id));
            }
            return Err(McpClientError::Transport(format!(
                "MCP SSE stream ended without a JSON-RPC response for request id {req_id}"
            )));
        }

        let raw_bytes = read_bounded_body_bytes(resp, MCP_MAX_RESPONSE_BYTES).await?;
        let parsed: JsonValue = serde_json::from_slice(&raw_bytes).map_err(|err| {
            McpClientError::Transport(format!(
                "Invalid JSON-RPC response from MCP HTTP server: {err}"
            ))
        })?;
        match extract_jsonrpc_response_by_id(&parsed, req_id) {
            Some(Ok(res)) => Ok((Some(res), new_session_id)),
            Some(Err(err)) => Err(err),
            None => Err(McpClientError::Transport(format!(
                "MCP HTTP JSON response missing matching request id {req_id}"
            ))),
        }
    };

    tokio::time::timeout(timeout, run).await.map_err(|_| {
        McpClientError::Timeout(format!("MCP HTTP request timed out after {timeout:?}"))
    })?
}

async fn read_bounded_body_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, McpClientError> {
    let mut stream = resp.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|err| McpClientError::Transport(format!("MCP HTTP body read error: {err}")))?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(McpClientError::Transport(format!(
                "MCP HTTP response exceeded {max_bytes}-byte cap"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

type RpcRequestOutcome = Result<(JsonValue, Vec<CapabilityDenied>), McpClientError>;

enum SessionTransportCmd {
    Request {
        method: String,
        params: Option<JsonValue>,
        timeout: Duration,
        reply: oneshot::Sender<RpcRequestOutcome>,
    },
    Notify {
        method: String,
        params: Option<JsonValue>,
        timeout: Duration,
        reply: oneshot::Sender<Result<(), McpClientError>>,
    },
    SetProtocolVersion {
        version: String,
    },
    Close {
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
struct McpTransportSession {
    cmd_tx: mpsc::UnboundedSender<SessionTransportCmd>,
    closed_rx: watch::Receiver<bool>,
    protocol_version: Option<String>,
}

impl McpTransportSession {
    fn is_closed(&self) -> bool {
        *self.closed_rx.borrow()
    }

    async fn request_with_violations(
        &self,
        method: &str,
        params: Option<JsonValue>,
        timeout: Duration,
    ) -> RpcRequestOutcome {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionTransportCmd::Request {
                method: method.to_owned(),
                params,
                timeout,
                reply: tx,
            })
            .map_err(|_| McpClientError::Transport("MCP transport session closed".to_owned()))?;
        rx.await
            .map_err(|_| McpClientError::Transport("MCP transport session dropped".to_owned()))?
    }

    async fn request(
        &self,
        method: &str,
        params: Option<JsonValue>,
        timeout: Duration,
    ) -> Result<JsonValue, McpClientError> {
        self.request_with_violations(method, params, timeout)
            .await
            .map(|(val, _)| val)
    }

    async fn notify(
        &self,
        method: &str,
        params: Option<JsonValue>,
        timeout: Duration,
    ) -> Result<(), McpClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionTransportCmd::Notify {
                method: method.to_owned(),
                params,
                timeout,
                reply: tx,
            })
            .map_err(|_| McpClientError::Transport("MCP transport session closed".to_owned()))?;
        rx.await
            .map_err(|_| McpClientError::Transport("MCP transport session dropped".to_owned()))?
    }

    async fn close(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(SessionTransportCmd::Close { reply: tx })
            .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(3), rx).await;
        }
    }
}

async fn spawn_http_transport_session(
    config: &McpConnectConfig,
    secret_bundle: Option<&McpSecretBundle>,
) -> Result<McpTransportSession, McpClientError> {
    let raw_url = config
        .url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            McpClientError::Transport(format!("MCP server {} is missing a URL", config.server_id))
        })?;

    let validated: ValidatedMcpUrl = if config.auth_mode == McpAuthMode::OAuth {
        validate_mcp_oauth_http_url(raw_url, config.allow_private_network).await
    } else {
        validate_mcp_http_url(raw_url, config.allow_private_network).await
    }
    .map_err(McpClientError::Transport)?;

    if let Some(bundle) = secret_bundle {
        verify_secret_host_allowed(bundle, &validated.host).map_err(McpClientError::Transport)?;
    }

    let client = build_pinned_mcp_http_client(
        &validated,
        Duration::from_millis(MCP_DEFAULT_CONNECT_TIMEOUT_MS),
    )
    .map_err(McpClientError::Transport)?;

    let mut merged_headers = BTreeMap::new();
    for (k, v) in &config.headers {
        let kt = k.trim();
        let vt = v.trim();
        if !kt.is_empty() && is_valid_mcp_header_name(kt) && !is_forbidden_mcp_header_name(kt) {
            merged_headers.insert(kt.to_owned(), vt.to_owned());
        }
    }
    if let Some(bundle) = secret_bundle
        && config.auth_mode == McpAuthMode::Static
    {
        for (k, v) in &bundle.headers {
            let kt = k.trim();
            let vt = v.trim();
            if !kt.is_empty() && is_valid_mcp_header_name(kt) && !is_forbidden_mcp_header_name(kt) {
                merged_headers.insert(kt.to_owned(), vt.to_owned());
            }
        }
    }
    let bearer_token = match config.auth_mode {
        McpAuthMode::OAuth => secret_bundle
            .and_then(|b| b.oauth.as_ref())
            .and_then(|o| o.access_token.clone()),
        McpAuthMode::Static => secret_bundle.and_then(|b| b.bearer_token.clone()),
    };
    let target_url = validated.url.to_string();

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SessionTransportCmd>();
    let (closed_tx, closed_rx) = watch::channel(false);
    let (sid_tx, mut sid_rx) = mpsc::unbounded_channel::<String>();

    tokio::spawn(async move {
        let mut next_id: u64 = 1;
        let mut session_id: Option<String> = None;
        let mut protocol_version: Option<String> = None;

        loop {
            tokio::select! {
                Some(new_sid) = sid_rx.recv() => {
                    session_id = Some(new_sid);
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    while let Ok(new_sid) = sid_rx.try_recv() {
                        session_id = Some(new_sid);
                    }
                    match cmd {
                        SessionTransportCmd::SetProtocolVersion { version } => {
                            protocol_version = Some(version);
                        }
                        SessionTransportCmd::Request {
                            method,
                            params,
                            timeout,
                            reply,
                        } => {
                            let req_id = next_id;
                            next_id = next_id.saturating_add(1);
                            let mut payload = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": method,
                            });
                            if let Some(p) = params
                                && let Some(obj) = payload.as_object_mut()
                            {
                                obj.insert("params".to_owned(), p);
                            }
                            let encoded = serde_json::to_string(&payload).unwrap_or_default();
                            let ctx = HttpRequestContext {
                                client: client.clone(),
                                url: target_url.clone(),
                                headers: merged_headers.clone(),
                                bearer_token: bearer_token.clone(),
                                session_id: session_id.clone(),
                                protocol_version: protocol_version.clone(),
                            };
                            let sid_tx_clone = sid_tx.clone();
                            tokio::spawn(async move {
                                let res = execute_http_jsonrpc_post(ctx, Some(req_id), encoded, timeout).await;
                                match res {
                                    Ok(( maybe_val, maybe_sid )) => {
                                        if let Some(sid) = maybe_sid {
                                            let _ = sid_tx_clone.send(sid);
                                        }
                                        let out = maybe_val
                                            .map(|v| (v, Vec::new()))
                                            .ok_or_else(|| {
                                                McpClientError::Transport(
                                                    "Missing JSON-RPC response body".to_owned(),
                                                )
                                            });
                                        let _ = reply.send(out);
                                    }
                                    Err(err) => {
                                        let _ = reply.send(Err(err));
                                    }
                                }
                            });
                        }
                        SessionTransportCmd::Notify {
                            method,
                            params,
                            timeout,
                            reply,
                        } => {
                            let mut payload = serde_json::json!({
                                "jsonrpc": "2.0",
                                "method": method,
                            });
                            if let Some(p) = params
                                && let Some(obj) = payload.as_object_mut()
                            {
                                obj.insert("params".to_owned(), p);
                            }
                            let encoded = serde_json::to_string(&payload).unwrap_or_default();
                            let ctx = HttpRequestContext {
                                client: client.clone(),
                                url: target_url.clone(),
                                headers: merged_headers.clone(),
                                bearer_token: bearer_token.clone(),
                                session_id: session_id.clone(),
                                protocol_version: protocol_version.clone(),
                            };
                            let sid_tx_clone = sid_tx.clone();
                            tokio::spawn(async move {
                                let res = execute_http_jsonrpc_post(ctx, None, encoded, timeout).await;
                                match res {
                                    Ok((_, maybe_sid)) => {
                                        if let Some(sid) = maybe_sid {
                                            let _ = sid_tx_clone.send(sid);
                                        }
                                        let _ = reply.send(Ok(()));
                                    }
                                    Err(err) => {
                                        let _ = reply.send(Err(err));
                                    }
                                }
                            });
                        }
                        SessionTransportCmd::Close { reply } => {
                            let _ = closed_tx.send(true);
                            if let Some(ref sid) = session_id {
                                let mut del = client.delete(&target_url).header("Mcp-Session-Id", sid.as_str());
                                for (k, v) in &merged_headers {
                                    del = del.header(k.as_str(), v.as_str());
                                }
                                if let Some(ref token) = bearer_token
                                    && !merged_headers.keys().any(|k| k.eq_ignore_ascii_case("authorization"))
                                {
                                    del = del.header("Authorization", format!("Bearer {token}"));
                                }
                                let _ = tokio::time::timeout(Duration::from_secs(2), del.send()).await;
                            }
                            let _ = reply.send(());
                            break;
                        }
                    }
                }
            }
        }
        let _ = closed_tx.send(true);
    });

    Ok(McpTransportSession {
        cmd_tx,
        closed_rx,
        protocol_version: None,
    })
}

// ─── Sandboxed Stdio Session Actor ───────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct StdioCapabilityDeniedEvent {
    pub server_id: String,
    pub executor_id: String,
    pub executor_generation: String,
    pub workspace_root: String,
    pub denied: CapabilityDenied,
}

pub type McpCapabilityDeniedFn =
    Arc<dyn Fn(StdioCapabilityDeniedEvent) -> BoxFuture<'static, ()> + Send + Sync>;

struct PendingStdioRequest {
    reply: oneshot::Sender<RpcRequestOutcome>,
    violations: Vec<CapabilityDenied>,
}

fn push_unique_violation(list: &mut Vec<CapabilityDenied>, denied: &CapabilityDenied) {
    if !list
        .iter()
        .any(|existing| existing.kind == denied.kind && existing.target == denied.target)
    {
        list.push(denied.clone());
    }
}

fn resolve_pending_with_error(pending: PendingStdioRequest, err: McpClientError) {
    if pending.violations.is_empty() {
        let _ = pending.reply.send(Err(err));
    } else {
        let _ = pending.reply.send(Err(McpClientError::CapabilityDenied {
            violations: pending.violations,
            detail: err.to_string(),
        }));
    }
}

async fn spawn_stdio_transport_session(
    config: &McpConnectConfig,
    secret_bundle: Option<&McpSecretBundle>,
    spawner: &Arc<dyn StdioMcpSpawner>,
    on_capability_denied: Option<McpCapabilityDeniedFn>,
) -> Result<McpTransportSession, McpClientError> {
    let command = config
        .command
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            McpClientError::Transport(format!(
                "MCP stdio server {} is missing a command",
                config.server_id
            ))
        })?;
    if command.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(McpClientError::Transport(format!(
            "MCP stdio server {} command contains forbidden control characters",
            config.server_id
        )));
    }
    if config.sandbox == SandboxTier::Unsandboxed {
        return Err(McpClientError::Transport(format!(
            "MCP stdio server {} refuses unsandboxed execution",
            config.server_id
        )));
    }

    let mut env_vars = BTreeMap::new();
    for (k, v) in &config.env {
        let kt = k.trim();
        if kt.is_empty() {
            continue;
        }
        if !is_safe_mcp_env_key(kt) || is_disallowed_mcp_env_key(kt) || v.contains('\0') {
            return Err(McpClientError::Transport(format!(
                "Invalid or disallowed env var {kt} on MCP stdio server {}",
                config.server_id
            )));
        }
        env_vars.insert(kt.to_owned(), v.clone());
    }

    let mut allowed_network_set = BTreeSet::new();
    for host in config
        .allowed_hosts
        .iter()
        .chain(config.egress_allowed_hosts.iter())
    {
        if let Ok(norm) = normalize_egress_host_pattern(host) {
            allowed_network_set.insert(norm);
        }
    }

    let mut bound_secrets = Vec::new();
    if let Some(bundle) = secret_bundle {
        let secret_hosts: Vec<String> = bundle
            .allowed_hosts
            .iter()
            .filter_map(|h| normalize_egress_host_pattern(h).ok())
            .collect();
        for host in &secret_hosts {
            allowed_network_set.insert(host.clone());
        }

        if !bundle.allowed_hosts.is_empty() && secret_hosts.is_empty() {
            return Err(McpClientError::Transport(format!(
                "Refusing stdio MCP secrets for {}: no valid allowedHosts remain after validation",
                config.server_id
            )));
        }

        if !secret_hosts.is_empty() {
            // Zero-secret credential proxy mode: child receives ONLY ephemeral `C1_PROXY_TOKEN_*`
            // placeholders; real secret values stay strictly in outer `c1-execd` proxy memory.
            for (k, v) in &bundle.env {
                let kt = k.trim();
                if kt.is_empty() {
                    continue;
                }
                if !is_safe_mcp_env_key(kt)
                    || is_disallowed_mcp_env_key(kt)
                    || v.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
                {
                    return Err(McpClientError::Transport(format!(
                        "Invalid or disallowed secret env var {kt} on MCP stdio server {}",
                        config.server_id
                    )));
                }
                let rand_hex = &Uuid::new_v4().simple().to_string()[..16];
                let placeholder = format!("C1_PROXY_TOKEN_{rand_hex}");
                env_vars.insert(kt.to_owned(), placeholder.clone());
                bound_secrets.push(ProxySecretBinding {
                    placeholder_token: placeholder,
                    header_name: "*".to_owned(),
                    secret_material: SecretValue::new(v.clone()),
                    allowed_hosts: secret_hosts.clone(),
                });
            }
            let has_explicit_auth_header = bundle
                .headers
                .keys()
                .any(|k| k.trim().eq_ignore_ascii_case("authorization"));
            if let Some(ref bearer) = bundle.bearer_token
                && !has_explicit_auth_header
            {
                bound_secrets.push(ProxySecretBinding {
                    placeholder_token: String::new(),
                    header_name: "Authorization".to_owned(),
                    secret_material: SecretValue::new(format!("Bearer {bearer}")),
                    allowed_hosts: secret_hosts.clone(),
                });
            } else if let Some(ref oauth) = bundle.oauth
                && !has_explicit_auth_header
            {
                let Some(access_token) = oauth
                    .access_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(McpClientError::Transport(format!(
                        "Refusing stdio MCP OAuth proxy binding for {}: missing access token",
                        config.server_id
                    )));
                };
                if let Some(exp_ms) = oauth.expires_at_ms {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                    if exp_ms <= now_ms.saturating_add(30_000) {
                        return Err(McpClientError::Transport(format!(
                            "Refusing stdio MCP OAuth proxy binding for {}: short-lived access token is expired or expiring",
                            config.server_id
                        )));
                    }
                }
                let token_type = oauth
                    .token_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Bearer");
                bound_secrets.push(ProxySecretBinding {
                    placeholder_token: String::new(),
                    header_name: "Authorization".to_owned(),
                    secret_material: SecretValue::new(format!("{token_type} {access_token}")),
                    allowed_hosts: secret_hosts.clone(),
                });
            }
            for (hdr, val) in &bundle.headers {
                let kt = hdr.trim();
                if !kt.is_empty()
                    && is_valid_mcp_header_name(kt)
                    && !is_forbidden_mcp_header_name(kt)
                {
                    bound_secrets.push(ProxySecretBinding {
                        placeholder_token: String::new(),
                        header_name: kt.to_owned(),
                        secret_material: SecretValue::new(val.clone()),
                        allowed_hosts: secret_hosts.clone(),
                    });
                }
            }
        } else {
            if bundle.bearer_token.is_some() || bundle.oauth.is_some() || !bundle.headers.is_empty()
            {
                return Err(McpClientError::Transport(format!(
                    "Refusing stdio MCP bearer/OAuth/header secrets for {} without explicit allowedHosts",
                    config.server_id
                )));
            }
            for (k, v) in &bundle.env {
                let kt = k.trim();
                if kt.is_empty() {
                    continue;
                }
                if !is_safe_mcp_env_key(kt) || is_disallowed_mcp_env_key(kt) || v.contains('\0') {
                    return Err(McpClientError::Transport(format!(
                        "Invalid or disallowed secret env var {kt} on MCP stdio server {}",
                        config.server_id
                    )));
                }
                env_vars.insert(kt.to_owned(), v.clone());
            }
        }
    }

    let capabilities = SandboxCapabilities {
        tier: config.sandbox,
        extra_ro_mounts: Vec::new(),
        extra_rw_mounts: Vec::new(),
        env_allowlist: Vec::new(),
        allowed_network_hosts: allowed_network_set.into_iter().collect(),
        bound_secrets,
        synthetic_home: true,
        enforce_egress_proxy: true,
    };

    let handle = spawner
        .start_stdio_mcp(StdioMcpStartRequest {
            project_id: config.project_id.clone(),
            epoch: config.epoch,
            server_id: config.server_id.clone(),
            command: command.to_owned(),
            args: config.args.clone(),
            cwd: config.cwd.clone(),
            sandbox: config.sandbox,
            env_vars,
            capabilities: Some(capabilities),
        })
        .await
        .map_err(|err| {
            McpClientError::Transport(format!(
                "c1-execd mcp_stdio_start failed for {}: {err}",
                config.server_id
            ))
        })?;

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SessionTransportCmd>();
    let (timeout_cancel_tx, mut timeout_cancel_rx) = mpsc::unbounded_channel::<u64>();
    let (closed_tx, closed_rx) = watch::channel(false);
    let server_id = config.server_id.clone();

    tokio::spawn(async move {
        let mut input_tx = Some(handle.input_tx);
        let mut events_rx = handle.events_rx;
        let session_executor_id = handle.executor_id;
        let session_executor_generation = handle.executor_generation;
        let session_workspace_root = handle.workspace_root;
        let mut next_id: u64 = 1;
        let mut pending: BTreeMap<u64, PendingStdioRequest> = BTreeMap::new();
        let mut stderr_tail: VecDeque<String> = VecDeque::with_capacity(16);

        let format_stderr_suffix = |tail: &VecDeque<String>| -> String {
            if tail.is_empty() {
                String::new()
            } else {
                format!(
                    " (stderr: {})",
                    tail.iter().cloned().collect::<Vec<_>>().join(" | ")
                )
            }
        };

        loop {
            tokio::select! {
                Some(cancelled_id) = timeout_cancel_rx.recv() => {
                    pending.remove(&cancelled_id);
                }
                maybe_event = events_rx.recv() => {
                    match maybe_event {
                        Some(StdioMcpEvent::StdoutLine(raw_line)) => {
                            let trimmed = raw_line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if trimmed.len() > MCP_MAX_RESPONSE_BYTES {
                                let err = McpClientError::Transport(format!(
                                    "stdio MCP {server_id} frame exceeded {MCP_MAX_RESPONSE_BYTES}-byte cap"
                                ));
                                for (_, waiter) in std::mem::take(&mut pending) {
                                    resolve_pending_with_error(waiter, err.clone());
                                }
                                break;
                            }
                            let Ok(parsed) = serde_json::from_str::<JsonValue>(trimmed) else {
                                continue;
                            };
                            let Some(obj) = parsed.as_object() else {
                                continue;
                            };
                            // Handle server-initiated requests (e.g. ping) cleanly so strict servers never hang.
                            if let Some(method) = obj.get("method").and_then(JsonValue::as_str) {
                                if let Some(req_id) = obj.get("id")
                                    && let Some(ref tx) = input_tx
                                {
                                    let reply_msg = if method == "ping" {
                                        serde_json::json!({
                                            "jsonrpc": "2.0",
                                            "id": req_id,
                                            "result": {},
                                        })
                                    } else {
                                        serde_json::json!({
                                            "jsonrpc": "2.0",
                                            "id": req_id,
                                            "error": {
                                                "code": -32601,
                                                "message": format!("Method not found: {method}"),
                                            },
                                        })
                                    };
                                    if let Ok(line) = serde_json::to_string(&reply_msg) {
                                        let _ = tx.send(line);
                                    }
                                }
                                continue;
                            }

                            let resp_id = match obj.get("id") {
                                Some(JsonValue::Number(n)) => n.as_u64(),
                                Some(JsonValue::String(s)) => s.parse::<u64>().ok(),
                                _ => None,
                            };
                            if let Some(id) = resp_id
                                && let Some(waiter) = pending.remove(&id)
                                && let Some(outcome) = extract_jsonrpc_response_by_id(&parsed, id)
                            {
                                match outcome {
                                    Ok(val) => {
                                        let _ = waiter.reply.send(Ok((val, waiter.violations)));
                                    }
                                    Err(err) => {
                                        resolve_pending_with_error(waiter, err);
                                    }
                                }
                            }
                        }
                        Some(StdioMcpEvent::StderrLine(err_line)) => {
                            let clean = err_line.trim();
                            if !clean.is_empty() {
                                if stderr_tail.len() >= 16 {
                                    stderr_tail.pop_front();
                                }
                                stderr_tail.push_back(clean.chars().take(200).collect());
                            }
                        }
                        Some(StdioMcpEvent::CapabilityDenied(denied)) => {
                            let msg = format_mcp_capability_denied_line(&denied);
                            if stderr_tail.len() >= 16 {
                                stderr_tail.pop_front();
                            }
                            stderr_tail.push_back(msg.chars().take(240).collect());
                            for entry in pending.values_mut() {
                                push_unique_violation(&mut entry.violations, &denied);
                            }
                            if let Some(ref cb) = on_capability_denied {
                                let fut = cb(StdioCapabilityDeniedEvent {
                                    server_id: server_id.clone(),
                                    executor_id: session_executor_id.clone(),
                                    executor_generation: session_executor_generation.clone(),
                                    workspace_root: session_workspace_root.clone(),
                                    denied,
                                });
                                let _ = tokio::time::timeout(Duration::from_secs(3), fut).await;
                            }
                        }
                        Some(StdioMcpEvent::Exited { exit_code, signal }) => {
                            let suffix = format_stderr_suffix(&stderr_tail);
                            let err = McpClientError::Transport(format!(
                                "stdio MCP {server_id} exited (code={exit_code:?}, signal={signal:?}){suffix}"
                            ));
                            for (_, waiter) in std::mem::take(&mut pending) {
                                resolve_pending_with_error(waiter, err.clone());
                            }
                            break;
                        }
                        None => {
                            let suffix = format_stderr_suffix(&stderr_tail);
                            let err = McpClientError::Transport(format!(
                                "stdio MCP {server_id} stream closed unexpectedly{suffix}"
                            ));
                            for (_, waiter) in std::mem::take(&mut pending) {
                                resolve_pending_with_error(waiter, err.clone());
                            }
                            break;
                        }
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    match cmd {
                        SessionTransportCmd::SetProtocolVersion { .. } => {}
                        SessionTransportCmd::Request {
                            method,
                            params,
                            timeout,
                            reply,
                        } => {
                            let Some(ref tx) = input_tx else {
                                let _ = reply.send(Err(McpClientError::Transport(format!(
                                    "stdio MCP {server_id} is closed"
                                ))));
                                continue;
                            };
                            let req_id = next_id;
                            next_id = next_id.saturating_add(1);
                            let mut payload = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": method,
                            });
                            if let Some(p) = params
                                && let Some(obj) = payload.as_object_mut()
                            {
                                obj.insert("params".to_owned(), p);
                            }
                            let line = serde_json::to_string(&payload).unwrap_or_default();
                            if tx.send(line).is_err() {
                                let _ = reply.send(Err(McpClientError::Transport(format!(
                                    "stdio MCP {server_id} stdin channel closed"
                                ))));
                                break;
                            }
                            let (inner_tx, inner_rx) = oneshot::channel();
                            pending.insert(
                                req_id,
                                PendingStdioRequest {
                                    reply: inner_tx,
                                    violations: Vec::new(),
                                },
                            );
                            let cancel_tx = timeout_cancel_tx.clone();
                            let srv = server_id.clone();
                            tokio::spawn(async move {
                                match tokio::time::timeout(timeout, inner_rx).await {
                                    Ok(Ok(res)) => {
                                        let _ = reply.send(res);
                                    }
                                    Ok(Err(_)) => {
                                        let _ = reply.send(Err(McpClientError::Transport(format!(
                                            "stdio MCP {srv} session closed before replying"
                                        ))));
                                    }
                                    Err(_) => {
                                        let _ = cancel_tx.send(req_id);
                                        let _ = reply.send(Err(McpClientError::Timeout(format!(
                                            "stdio MCP {srv} request {req_id} timed out after {timeout:?}"
                                        ))));
                                    }
                                }
                            });
                        }
                        SessionTransportCmd::Notify {
                            method,
                            params,
                            reply,
                            ..
                        } => {
                            let Some(ref tx) = input_tx else {
                                let _ = reply.send(Err(McpClientError::Transport(format!(
                                    "stdio MCP {server_id} is closed"
                                ))));
                                continue;
                            };
                            let mut payload = serde_json::json!({
                                "jsonrpc": "2.0",
                                "method": method,
                            });
                            if let Some(p) = params
                                && let Some(obj) = payload.as_object_mut()
                            {
                                obj.insert("params".to_owned(), p);
                            }
                            let line = serde_json::to_string(&payload).unwrap_or_default();
                            if tx.send(line).is_err() {
                                let _ = reply.send(Err(McpClientError::Transport(format!(
                                    "stdio MCP {server_id} stdin channel closed"
                                ))));
                                break;
                            }
                            let _ = reply.send(Ok(()));
                        }
                        SessionTransportCmd::Close { reply } => {
                            drop(input_tx.take());
                            for (_, waiter) in std::mem::take(&mut pending) {
                                resolve_pending_with_error(
                                    waiter,
                                    McpClientError::Transport(format!(
                                        "stdio MCP {server_id} closed"
                                    )),
                                );
                            }
                            let _ = closed_tx.send(true);
                            let _ = reply.send(());
                            break;
                        }
                    }
                }
            }
        }
        let _ = closed_tx.send(true);
    });

    Ok(McpTransportSession {
        cmd_tx,
        closed_rx,
        protocol_version: None,
    })
}

async fn perform_mcp_handshake(
    session: &mut McpTransportSession,
    timeout: Duration,
) -> Result<(), McpClientError> {
    let init_params = |version: &str| {
        serde_json::json!({
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {
                "name": "c1-core",
                "version": "0.1.0",
            },
        })
    };

    let init_res = match session
        .request(
            "initialize",
            Some(init_params(MCP_PROTOCOL_VERSION_LATEST)),
            timeout,
        )
        .await
    {
        Ok(res) => res,
        Err(McpClientError::JsonRpc { .. }) => {
            match session
                .request(
                    "initialize",
                    Some(init_params(MCP_PROTOCOL_VERSION_PREV)),
                    timeout,
                )
                .await
            {
                Ok(res) => res,
                Err(McpClientError::JsonRpc { .. }) => {
                    session
                        .request(
                            "initialize",
                            Some(init_params(MCP_PROTOCOL_VERSION_COMPAT)),
                            timeout,
                        )
                        .await?
                }
                Err(other) => return Err(other),
            }
        }
        Err(other) => return Err(other),
    };

    let negotiated = init_res
        .as_object()
        .and_then(|o| o.get("protocolVersion"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(MCP_PROTOCOL_VERSION_LATEST)
        .to_owned();

    let _ = session
        .cmd_tx
        .send(SessionTransportCmd::SetProtocolVersion {
            version: negotiated.clone(),
        });
    session.protocol_version = Some(negotiated);

    session
        .notify("notifications/initialized", None, timeout)
        .await?;
    Ok(())
}

async fn connect_initialized_session(
    config: &McpConnectConfig,
    secret_bundle: Option<&McpSecretBundle>,
    stdio_spawner: Option<&Arc<dyn StdioMcpSpawner>>,
    on_capability_denied: Option<McpCapabilityDeniedFn>,
    request_timeout: Duration,
) -> Result<McpTransportSession, McpClientError> {
    let mut session = match config.transport {
        McpTransportKind::StreamableHttp => {
            spawn_http_transport_session(config, secret_bundle).await?
        }
        McpTransportKind::Stdio => {
            let spawner = stdio_spawner.ok_or_else(|| {
                McpClientError::Transport(format!(
                    "MCP stdio transport is not configured for server {}",
                    config.server_id
                ))
            })?;
            spawn_stdio_transport_session(config, secret_bundle, spawner, on_capability_denied)
                .await?
        }
    };

    if let Err(err) = perform_mcp_handshake(&mut session, request_timeout).await {
        session.close().await;
        return Err(err);
    }
    Ok(session)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolsListPage {
    #[serde(default)]
    tools: Vec<McpRawTool>,
    #[serde(default)]
    next_cursor: Option<String>,
}

async fn list_all_tools_on_session(
    session: &McpTransportSession,
    timeout: Duration,
) -> Result<McpListToolsResult, McpClientError> {
    let mut all_tools = Vec::new();
    let mut cursor: Option<String> = None;

    for page_idx in 0..MCP_MAX_TOOLS_LIST_PAGES {
        let params = match &cursor {
            Some(c) => serde_json::json!({ "cursor": c }),
            None => serde_json::json!({}),
        };
        let raw = session.request("tools/list", Some(params), timeout).await?;
        let page: ToolsListPage = serde_json::from_value(raw).map_err(|err| {
            McpClientError::Transport(format!("Invalid MCP tools/list response: {err}"))
        })?;
        all_tools.extend(page.tools);

        let next = page
            .next_cursor
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());
        let Some(next_val) = next else {
            return Ok(McpListToolsResult {
                tools: all_tools,
                protocol_version: session.protocol_version.clone(),
            });
        };
        if cursor.as_deref() == Some(next_val.as_str()) {
            return Err(McpClientError::Transport(
                "MCP server returned duplicate pagination cursor in tools/list".to_owned(),
            ));
        }
        if page_idx + 1 == MCP_MAX_TOOLS_LIST_PAGES {
            return Err(McpClientError::Transport(format!(
                "MCP tools/list exceeded {MCP_MAX_TOOLS_LIST_PAGES}-page pagination cap"
            )));
        }
        cursor = Some(next_val);
    }

    Ok(McpListToolsResult {
        tools: all_tools,
        protocol_version: session.protocol_version.clone(),
    })
}

async fn call_tool_on_session(
    session: &McpTransportSession,
    tool_name: &str,
    tool_args: JsonValue,
    timeout: Duration,
) -> Result<McpCallToolResult, McpClientError> {
    let params = serde_json::json!({
        "name": tool_name,
        "arguments": tool_args,
    });
    let (raw, violations) = session
        .request_with_violations("tools/call", Some(params), timeout)
        .await?;
    let mut parsed: McpCallToolResult = serde_json::from_value(raw).map_err(|err| {
        McpClientError::Transport(format!("Invalid MCP tools/call response: {err}"))
    })?;
    parsed.capability_violations = violations;
    Ok(parsed)
}

// ─── Actor-Managed McpClientManager ──────────────────────────────────────────

#[derive(Clone, Default)]
pub struct McpClientManagerOptions {
    pub idle_timeout: Option<Duration>,
    pub request_timeout: Option<Duration>,
    pub stdio_spawner: Option<Arc<dyn StdioMcpSpawner>>,
    pub on_capability_denied: Option<McpCapabilityDeniedFn>,
}

#[derive(Clone, PartialEq, Eq)]
struct SessionPoolKey {
    server_id: String,
    config_digest: String,
    secret_revision: u64,
    secret_fingerprint: String,
    egress_allowed_hosts: Vec<String>,
}

type SessionReplyTx = oneshot::Sender<Result<McpTransportSession, McpClientError>>;

struct InflightConnect {
    key: SessionPoolKey,
    waiters: Vec<SessionReplyTx>,
}

struct PooledEntry {
    key: SessionPoolKey,
    session: McpTransportSession,
    last_used: Instant,
}

enum ManagerCmd {
    AcquireSession {
        config: Box<McpConnectConfig>,
        secret_bundle: Option<Box<McpSecretBundle>>,
        reply: oneshot::Sender<Result<McpTransportSession, McpClientError>>,
    },
    InvalidateIfMatches {
        server_id: String,
        config_digest: String,
        secret_revision: u64,
    },
    CloseServer {
        server_id: String,
        reply: oneshot::Sender<()>,
    },
    CloseAll {
        reply: oneshot::Sender<()>,
    },
    ActiveCount {
        reply: oneshot::Sender<usize>,
    },
}

enum ConnectedFinish {
    Done {
        server_id: String,
        key: SessionPoolKey,
        start_all_gen: u64,
        start_srv_gen: u64,
        result: Result<McpTransportSession, McpClientError>,
    },
}

/// Actor-managed MCP session pool caching live server connections by
/// `(server_id, config_digest, secret_revision, secret_fingerprint)` without mutexes.
#[derive(Clone)]
pub struct McpClientManager {
    cmd_tx: mpsc::UnboundedSender<ManagerCmd>,
    request_timeout: Duration,
}

impl Default for McpClientManager {
    fn default() -> Self {
        Self::new(McpClientManagerOptions::default())
    }
}

impl McpClientManager {
    pub fn new(options: McpClientManagerOptions) -> Self {
        let idle_timeout = options
            .idle_timeout
            .unwrap_or(Duration::from_millis(MCP_DEFAULT_IDLE_TIMEOUT_MS));
        let request_timeout = options
            .request_timeout
            .unwrap_or(Duration::from_millis(MCP_DEFAULT_REQUEST_TIMEOUT_MS));
        let stdio_spawner = options.stdio_spawner;
        let on_capability_denied = options.on_capability_denied;

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ManagerCmd>();
        let (done_tx, mut done_rx) = mpsc::unbounded_channel::<ConnectedFinish>();

        let actor = async move {
            let mut sessions: BTreeMap<String, PooledEntry> = BTreeMap::new();
            let mut inflight_waiters: BTreeMap<String, InflightConnect> = BTreeMap::new();
            let mut server_generations: BTreeMap<String, u64> = BTreeMap::new();
            let mut close_all_generation: u64 = 0;

            let sweep_period = idle_timeout
                .checked_div(2)
                .unwrap_or(Duration::from_secs(30))
                .max(Duration::from_millis(50));
            let mut sweep_interval = tokio::time::interval(sweep_period);
            sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = sweep_interval.tick() => {
                        let now = Instant::now();
                        let mut expired = Vec::new();
                        for (srv_id, entry) in &sessions {
                            if entry.session.is_closed() || now.duration_since(entry.last_used) >= idle_timeout {
                                expired.push(srv_id.clone());
                            }
                        }
                        for srv_id in expired {
                            if let Some(removed) = sessions.remove(&srv_id) {
                                tokio::spawn(async move {
                                    removed.session.close().await;
                                });
                            }
                        }
                    }
                    Some(ConnectedFinish::Done {
                        server_id,
                        key,
                        start_all_gen,
                        start_srv_gen,
                        result,
                    }) = done_rx.recv() => {
                        let waiters = inflight_waiters
                            .remove(&server_id)
                            .map(|entry| entry.waiters)
                            .unwrap_or_default();
                        let current_srv_gen = server_generations.get(&server_id).copied().unwrap_or(0);
                        if close_all_generation != start_all_gen || current_srv_gen != start_srv_gen {
                            if let Ok(stale_sess) = result {
                                tokio::spawn(async move {
                                    stale_sess.close().await;
                                });
                            }
                            let err = McpClientError::Transport(format!(
                                "MCP server \"{server_id}\" was closed or reconfigured during connect"
                            ));
                            for w in waiters {
                                let _ = w.send(Err(err.clone()));
                            }
                            continue;
                        }
                        match result {
                            Ok(session) => {
                                if let Some(prev) = sessions.insert(
                                    server_id,
                                    PooledEntry {
                                        key,
                                        session: session.clone(),
                                        last_used: Instant::now(),
                                    },
                                ) {
                                    tokio::spawn(async move {
                                        prev.session.close().await;
                                    });
                                }
                                for w in waiters {
                                    let _ = w.send(Ok(session.clone()));
                                }
                            }
                            Err(err) => {
                                for w in waiters {
                                    let _ = w.send(Err(err.clone()));
                                }
                            }
                        }
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        match cmd {
                            ManagerCmd::AcquireSession {
                                config,
                                secret_bundle,
                                reply,
                            } => {
                                let mut sorted_egress = config.egress_allowed_hosts.clone();
                                sorted_egress.sort();
                                sorted_egress.dedup();
                                let desired_key = SessionPoolKey {
                                    server_id: config.server_id.clone(),
                                    config_digest: config.config_digest.clone(),
                                    secret_revision: config.secret_revision,
                                    secret_fingerprint: fingerprint_secret_bundle(
                                        secret_bundle.as_deref(),
                                    ),
                                    egress_allowed_hosts: sorted_egress,
                                };

                                if let Some(existing) = sessions.get_mut(&config.server_id) {
                                    if !existing.session.is_closed() && existing.key == desired_key {
                                        existing.last_used = Instant::now();
                                        let _ = reply.send(Ok(existing.session.clone()));
                                        continue;
                                    }
                                    if let Some(stale) = sessions.remove(&config.server_id) {
                                        tokio::spawn(async move {
                                            stale.session.close().await;
                                        });
                                    }
                                }

                                if let Some(inflight) = inflight_waiters.get_mut(&config.server_id) {
                                    if inflight.key == desired_key {
                                        inflight.waiters.push(reply);
                                        continue;
                                    }
                                    // Config or secret changed mid-connect: bump generation and replace inflight entry.
                                    let next_gen = server_generations
                                        .get(&config.server_id)
                                        .copied()
                                        .unwrap_or(0)
                                        .saturating_add(1);
                                    server_generations.insert(config.server_id.clone(), next_gen);
                                    if let Some(old_inflight) = inflight_waiters.remove(&config.server_id) {
                                        let err = McpClientError::Transport(format!(
                                            "MCP server \"{}\" configuration changed during connect",
                                            config.server_id
                                        ));
                                        for w in old_inflight.waiters {
                                            let _ = w.send(Err(err.clone()));
                                        }
                                    }
                                }

                                let srv_id = config.server_id.clone();
                                let start_all_gen = close_all_generation;
                                let start_srv_gen = server_generations.get(&srv_id).copied().unwrap_or(0);
                                inflight_waiters.insert(
                                    srv_id.clone(),
                                    InflightConnect {
                                        key: desired_key.clone(),
                                        waiters: vec![reply],
                                    },
                                );

                                let spawner_clone = stdio_spawner.clone();
                                let on_denied_clone = on_capability_denied.clone();
                                let done_tx_clone = done_tx.clone();
                                tokio::spawn(async move {
                                    let res = connect_initialized_session(
                                        &config,
                                        secret_bundle.as_deref(),
                                        spawner_clone.as_ref(),
                                        on_denied_clone,
                                        request_timeout,
                                    )
                                    .await;
                                    let _ = done_tx_clone.send(ConnectedFinish::Done {
                                        server_id: srv_id,
                                        key: desired_key,
                                        start_all_gen,
                                        start_srv_gen,
                                        result: res,
                                    });
                                });
                            }
                            ManagerCmd::InvalidateIfMatches {
                                server_id,
                                config_digest,
                                secret_revision,
                            } => {
                                let matches_active = sessions.get(&server_id).is_some_and(|e| {
                                    e.key.config_digest == config_digest
                                        && e.key.secret_revision == secret_revision
                                });
                                if matches_active
                                    && let Some(removed) = sessions.remove(&server_id)
                                {
                                    tokio::spawn(async move {
                                        removed.session.close().await;
                                    });
                                }
                            }
                            ManagerCmd::CloseServer { server_id, reply } => {
                                let next_gen = server_generations
                                    .get(&server_id)
                                    .copied()
                                    .unwrap_or(0)
                                    .saturating_add(1);
                                server_generations.insert(server_id.clone(), next_gen);
                                if let Some(inflight) = inflight_waiters.remove(&server_id) {
                                    let err = McpClientError::Transport(format!(
                                        "MCP server \"{server_id}\" was closed"
                                    ));
                                    for w in inflight.waiters {
                                        let _ = w.send(Err(err.clone()));
                                    }
                                }
                                if let Some(removed) = sessions.remove(&server_id) {
                                    removed.session.close().await;
                                }
                                let _ = reply.send(());
                            }
                            ManagerCmd::CloseAll { reply } => {
                                close_all_generation = close_all_generation.saturating_add(1);
                                for (srv_id, inflight) in std::mem::take(&mut inflight_waiters) {
                                    let err = McpClientError::Transport(format!(
                                        "MCP server \"{srv_id}\" closed via close_all"
                                    ));
                                    for w in inflight.waiters {
                                        let _ = w.send(Err(err.clone()));
                                    }
                                }
                                let active: Vec<PooledEntry> =
                                    std::mem::take(&mut sessions).into_values().collect();
                                for entry in active {
                                    entry.session.close().await;
                                }
                                let _ = reply.send(());
                            }
                            ManagerCmd::ActiveCount { reply } => {
                                sessions.retain(|_, e| !e.session.is_closed());
                                let _ = reply.send(sessions.len());
                            }
                        }
                    }
                }
            }

            for (_, entry) in sessions {
                entry.session.close().await;
            }
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(actor);
        } else {
            let _ = std::thread::Builder::new()
                .name("c1-mcp-client-mgr".to_owned())
                .spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(actor);
                    }
                });
        }

        Self {
            cmd_tx,
            request_timeout,
        }
    }

    async fn acquire_session(
        &self,
        config: McpConnectConfig,
        secret_bundle: Option<McpSecretBundle>,
    ) -> Result<McpTransportSession, McpClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ManagerCmd::AcquireSession {
                config: Box::new(config),
                secret_bundle: secret_bundle.map(Box::new),
                reply: tx,
            })
            .map_err(|_| McpClientError::Transport("McpClientManager actor closed".to_owned()))?;
        rx.await.map_err(|_| {
            McpClientError::Transport("McpClientManager actor dropped reply".to_owned())
        })?
    }

    pub async fn list_tools(
        &self,
        config: McpConnectConfig,
        secret_bundle: Option<McpSecretBundle>,
    ) -> Result<McpListToolsResult, McpClientError> {
        let srv_id = config.server_id.clone();
        let cfg_digest = config.config_digest.clone();
        let sec_rev = config.secret_revision;
        let session = self.acquire_session(config, secret_bundle).await?;
        match list_all_tools_on_session(&session, self.request_timeout).await {
            Ok(res) => Ok(res),
            Err(err) => {
                let _ = self.cmd_tx.send(ManagerCmd::InvalidateIfMatches {
                    server_id: srv_id,
                    config_digest: cfg_digest,
                    secret_revision: sec_rev,
                });
                Err(err)
            }
        }
    }

    pub async fn call_tool(
        &self,
        config: McpConnectConfig,
        secret_bundle: Option<McpSecretBundle>,
        tool_name: &str,
        tool_args: JsonValue,
        timeout_ms: Option<u64>,
    ) -> Result<McpCallToolResult, McpClientError> {
        let srv_id = config.server_id.clone();
        let cfg_digest = config.config_digest.clone();
        let sec_rev = config.secret_revision;
        let timeout = timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.request_timeout);
        let session = self.acquire_session(config, secret_bundle).await?;
        match call_tool_on_session(&session, tool_name, tool_args, timeout).await {
            Ok(res) => Ok(res),
            Err(err) => {
                if session.is_closed() || is_mcp_auth_error(&err) {
                    let _ = self.cmd_tx.send(ManagerCmd::InvalidateIfMatches {
                        server_id: srv_id,
                        config_digest: cfg_digest,
                        secret_revision: sec_rev,
                    });
                }
                Err(err)
            }
        }
    }

    pub async fn close_server(&self, server_id: &str) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ManagerCmd::CloseServer {
                server_id: server_id.to_owned(),
                reply: tx,
            })
            .map_err(|_| "McpClientManager actor closed".to_owned())?;
        rx.await
            .map_err(|_| "McpClientManager actor dropped reply".to_owned())
    }

    pub async fn close_all(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ManagerCmd::CloseAll { reply: tx })
            .map_err(|_| "McpClientManager actor closed".to_owned())?;
        rx.await
            .map_err(|_| "McpClientManager actor dropped reply".to_owned())
    }

    pub async fn active_session_count(&self) -> usize {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ManagerCmd::ActiveCount { reply: tx })
            .is_err()
        {
            return 0;
        }
        rx.await.unwrap_or(0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod stdio_oauth_guard_tests {
    use super::*;
    use crate::mcp_secrets::McpOAuthCredentials;

    struct RejectSpawner;
    impl StdioMcpSpawner for RejectSpawner {
        fn start_stdio_mcp(
            &self,
            _request: StdioMcpStartRequest,
        ) -> BoxFuture<'_, Result<crate::shared::StdioMcpSessionHandle, String>> {
            Box::pin(async { Err("spawner should not be reached".to_owned()) })
        }
    }

    fn sample_stdio_config() -> McpConnectConfig {
        McpConnectConfig {
            project_id: "proj-1".to_owned(),
            epoch: 1,
            server_id: "srv-stdio".to_owned(),
            name: "Stdio Server".to_owned(),
            transport: McpTransportKind::Stdio,
            auth_mode: McpAuthMode::Static,
            url: None,
            headers: BTreeMap::new(),
            allow_private_network: false,
            command: Some("echo".to_owned()),
            args: vec!["hi".to_owned()],
            env: BTreeMap::new(),
            sandbox: SandboxTier::WorkspaceWrite,
            cwd: None,
            allowed_hosts: Vec::new(),
            egress_allowed_hosts: Vec::new(),
            config_digest: "cfg-1".to_owned(),
            secret_revision: 1,
        }
    }

    #[tokio::test]
    async fn stdio_oauth_proxy_binding_fails_closed_without_hosts_or_when_expired() {
        let cfg = sample_stdio_config();
        let spawner: Arc<dyn StdioMcpSpawner> = Arc::new(RejectSpawner);

        let mut oauth = McpOAuthCredentials::default();
        oauth.access_token = Some("tok-123".to_owned());
        oauth.expires_at_ms = Some(u64::MAX);
        let mut bundle_no_hosts = McpSecretBundle::default();
        bundle_no_hosts.oauth = Some(oauth.clone());
        let err_no_hosts =
            spawn_stdio_transport_session(&cfg, Some(&bundle_no_hosts), &spawner, None)
                .await
                .err()
                .expect("stdio oauth without allowedHosts must fail closed");
        assert!(err_no_hosts.to_string().contains("allowedHosts"));

        let mut expired_oauth = oauth;
        expired_oauth.expires_at_ms = Some(1_000);
        let mut bundle_expired = McpSecretBundle::default();
        bundle_expired.allowed_hosts = vec!["api.example.com".to_owned()];
        bundle_expired.oauth = Some(expired_oauth);
        let err_expired =
            spawn_stdio_transport_session(&cfg, Some(&bundle_expired), &spawner, None)
                .await
                .err()
                .expect("expired stdio oauth token must fail closed");
        assert!(err_expired.to_string().contains("expired"));
    }
}
