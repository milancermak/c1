//! Shared cross-module traits, constants, and pure text utilities inside `c1-cored`.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use c1_proto::core::{C1Request, C1Response};
use c1_proto::exec::{SandboxCapabilities, SandboxTier};
use rpi_ai::{AssistantContentBlock, Message, ToolResultContentBlock, UserContent, UserContentBlock};
use regex::Regex;
use tokio::sync::{mpsc, watch};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const C1_JOBS_DOC_KIND: &str = "c1.jobs";
pub const C1_MODULES_DOC_KIND: &str = "c1.modules";

/// Validates safe identifier format (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` without `..`).
pub fn is_safe_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 || id.contains("..") {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Strips append-only `<c1-module-active>`, `<c1-module-inactive/>`, and `<c1-integrations-hint>`
/// blocks from the end of user messages when extracting clean operator text.
pub fn strip_c1_turn_tail_tags(text: &str) -> String {
    static ACTIVE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static INACTIVE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static HINT_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut out = text.to_owned();
    if let Some(re) = ACTIVE_RE
        .get_or_init(|| Regex::new(r"(?is)\n*<c1-module-active\b[^>]*>.*?</c1-module-active>").ok())
    {
        out = re.replace_all(&out, "").into_owned();
    }
    if let Some(re) =
        INACTIVE_RE.get_or_init(|| Regex::new(r"(?i)\n*<c1-module-inactive\b[^>]*/>").ok())
    {
        out = re.replace_all(&out, "").into_owned();
    }
    if let Some(re) = HINT_RE.get_or_init(|| {
        Regex::new(r"(?is)\n*<c1-integrations-hint\b[^>]*>.*?</c1-integrations-hint>").ok()
    }) {
        out = re.replace_all(&out, "").into_owned();
    }
    out.trim().to_owned()
}

fn system_content_text(content: &rpi_ai::SystemContent) -> String {
    match content {
        rpi_ai::SystemContent::Text(s) => s.clone(),
        rpi_ai::SystemContent::Blocks(blocks) => blocks
            .iter()
            .map(|rpi_ai::SystemTextBlock::Text(t)| t.text.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Extracts readable text content from a `rpi_ai::Message` across all message variants.
pub fn extract_message_text(message: &Message) -> String {
    match message {
        Message::System(m) => system_content_text(&m.content),
        Message::Developer(m) => system_content_text(&m.content),
        Message::User(m) => match &m.content {
            UserContent::Text(s) => s.clone(),
            UserContent::Blocks(blocks) => blocks
                .iter()
                .filter_map(|b| match b {
                    UserContentBlock::Text(t) => Some(t.text.as_str()),
                    UserContentBlock::Image(_) => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
        },
        Message::Assistant(m) => m
            .content
            .iter()
            .filter_map(|b| match b {
                AssistantContentBlock::Text(t) => Some(t.text.clone()),
                AssistantContentBlock::ToolCall(tc) => Some(format!("[toolCall:{}]", tc.name)),
                AssistantContentBlock::Thinking(_) => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Message::ToolResult(m) => m
            .content
            .iter()
            .filter_map(|b| match b {
                ToolResultContentBlock::Text(t) => Some(t.text.as_str()),
                ToolResultContentBlock::Image(_) => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Message::ClassifierResult(_) => String::new(),
    }
}

/// Abstract runner allowing `malleability` `exec_template` module tools to run commands via `c1-execd`.
pub trait ExecTemplateRunner: Send + Sync {
    fn run_template_command<'a>(
        &'a self,
        project_id: &'a str,
        epoch: u64,
        idempotency_key: &'a str,
        command: &'a str,
        sandbox: SandboxTier,
        timeout_ms: Option<u64>,
    ) -> BoxFuture<'a, Result<(Option<i32>, String), String>>;
}

/// Event emitted from a sandboxed `c1-execd` `mcp_stdio_start` session.
#[derive(Debug, Clone)]
pub enum StdioMcpEvent {
    StdoutLine(String),
    StderrLine(String),
    Exited {
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
}

/// Handle to an active sandboxed `c1-execd` `stdio` MCP subprocess.
pub struct StdioMcpSessionHandle {
    pub pid: u32,
    pub input_tx: mpsc::UnboundedSender<String>,
    pub events_rx: mpsc::UnboundedReceiver<StdioMcpEvent>,
}

/// Parameters for spawning a sandboxed `stdio` MCP subprocess on `c1-execd`.
#[derive(Debug, Clone)]
pub struct StdioMcpStartRequest {
    pub project_id: String,
    pub epoch: u64,
    pub server_id: String,
    pub command: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub sandbox: SandboxTier,
    pub env_vars: BTreeMap<String, String>,
    pub capabilities: Option<SandboxCapabilities>,
}

/// Abstract bridge allowing `mcp_client` to spawn `stdio` MCP servers inside `c1-execd` without direct coupling.
pub trait StdioMcpSpawner: Send + Sync {
    fn start_stdio_mcp(
        &self,
        request: StdioMcpStartRequest,
    ) -> BoxFuture<'_, Result<StdioMcpSessionHandle, String>>;
}

/// Abstract daemon interface consumed by `C1WebGateway` (`web_gateway.rs`).
pub trait WebGatewayDaemon: Send + Sync {
    fn handle_rpc(&self, req: C1Request) -> BoxFuture<'_, C1Response>;
    fn active_project_id(&self) -> BoxFuture<'_, String>;
    fn is_any_slot_busy(&self) -> BoxFuture<'_, bool>;
    fn subscribe_changes(&self) -> watch::Receiver<u64>;
}
