#![forbid(unsafe_code)]
#![deny(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

mod attachments;
#[cfg(not(target_arch = "wasm32"))]
mod feedback;
#[cfg(not(target_arch = "wasm32"))]
mod rpc;
#[cfg(not(target_arch = "wasm32"))]
mod supervisor;
mod web;

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::mpsc;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use c1_proto::browser::{BrowserMouseButton, BrowserTrustedInput};
use c1_proto::core::{
    AuthorityState, C1Request, C1Response, CouncilParticipantInput, McpAuthDiscoveryView,
    McpCatalogToolView, McpMoveSecretServiceView, McpOAuthFlowView, McpServerView,
    McpSyncResultView, MovedTarget, OAuthFlowView, PolicyRuleView, ProjectModuleHookSpec,
    ProjectModuleToolSpec, find_curated_egress_pack,
};
use c1_proto::exec::CapabilityKind;
#[cfg(not(target_arch = "wasm32"))]
use c1_proto::oauth_loopback::{
    OAuthLoopbackCancelHandle, OAuthLoopbackListener, extract_query_param_from_url,
};
use exact_runner::{Answer, DataError, DataSource, Native, Outcome, Store, Value};

use crate::shapes::McpAuthDiscoveryReply;

#[allow(dead_code, clippy::all)]
pub(crate) mod shapes {
    include!(concat!(env!("OUT_DIR"), "/shapes.rs"));
}

#[cfg(not(target_arch = "wasm32"))]
use shapes::FeedbackAttachmentRow;
use shapes::{
    Ack, ApprovalItem, AuthPosture, AuthorityStateKind, BackupRow, BlockedEgressItem,
    BrowserFrameReply, BrowserHandoffItem, BrowserSavedLoginRow, BrowserTabRow, ChatRow,
    ContractValue, CouncilRow, EgressPackRow, ExplainReply, GlossaryCandidateRow, HostKind,
    HostRow, JobItem, LiveToolItem, McpAuthMode, McpCatalogToolRow, McpOAuthFlowReply,
    McpServerRow, McpSyncReply, McpTransport, MemoryRow, MessageItem, ModelRow, ModuleRow,
    MoveProjectReply, MoveSecretService, OAuthFlowReply, PolicyRuleRow, PreferenceRow, PresetRow,
    ProjectRow, ProviderRow, QuestionItem, QuestionOption, RecoveryItem, ScheduleRow, StatusTone,
    TimelineRow, VerificationRow, VerifyReply, WorkspaceSnapshot,
};

#[cfg(not(target_arch = "wasm32"))]
const TOPIC_WORKSPACE: &str = "workspace";

#[cfg(not(target_arch = "wasm32"))]
struct PollTarget {
    endpoint: String,
    project_id: Option<String>,
    conversation_id: Option<String>,
    memory_query: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OAuthLoopbackKind {
    Llm,
    Mcp,
}

#[derive(Default)]
pub struct C1Client {
    native: Native,
    #[cfg(not(target_arch = "wasm32"))]
    poller_tx: Option<mpsc::Sender<PollTarget>>,
    #[cfg(not(target_arch = "wasm32"))]
    active_endpoint: Option<String>,
    #[cfg(not(target_arch = "wasm32"))]
    endpoint_router: c1_proto::client_routing::ClientEndpointRouter,
    pub(crate) selected_project_id: Option<String>,
    pub(crate) selected_conversation_id: Option<String>,
    pub(crate) memory_query: String,
    pub(crate) glossary_candidates: Vec<GlossaryCandidateRow>,
    pub(crate) mcp_catalog_tools: Vec<McpCatalogToolRow>,
    pub(crate) mcp_catalog_last_query: Option<(String, String, String)>,
    pub(crate) move_secret_services: Vec<MoveSecretService>,
    #[cfg(not(target_arch = "wasm32"))]
    feedback_attachments: Vec<feedback::CapturedAttachment>,
    #[cfg(not(target_arch = "wasm32"))]
    active_llm_oauth_loopback: Option<OAuthLoopbackCancelHandle>,
    #[cfg(not(target_arch = "wasm32"))]
    active_mcp_oauth_loopback: Option<OAuthLoopbackCancelHandle>,
    #[cfg(not(target_arch = "wasm32"))]
    oauth_loopback_done_tx: Option<mpsc::Sender<(OAuthLoopbackKind, String, Option<String>)>>,
    #[cfg(not(target_arch = "wasm32"))]
    oauth_loopback_done_rx: Option<mpsc::Receiver<(OAuthLoopbackKind, String, Option<String>)>>,
    #[cfg(not(target_arch = "wasm32"))]
    last_completed_llm_oauth_flow_id: String,
    #[cfg(not(target_arch = "wasm32"))]
    last_completed_llm_oauth_error: String,
    #[cfg(not(target_arch = "wasm32"))]
    last_completed_mcp_oauth_flow_id: String,
    #[cfg(not(target_arch = "wasm32"))]
    last_completed_mcp_oauth_error: String,
    request_seq: u64,
    pub(crate) staged_attachments: Vec<attachments::StagedAttachment>,
    pub(crate) drop_stage: attachments::DropStageState,
    attachment_seq: u64,
    #[allow(dead_code)]
    pub(crate) web: web::WebState,
}

#[cfg(not(target_arch = "wasm32"))]
enum FetchResult {
    Snapshot(Box<WorkspaceSnapshot>),
    Redirect {
        moved_to: c1_proto::core::MovedTarget,
        project_id: String,
        fallback: Box<WorkspaceSnapshot>,
    },
}

pub(crate) struct WorkspaceBundleResponses {
    pub(crate) hello: Option<C1Response>,
    pub(crate) projects: Option<C1Response>,
    pub(crate) hosts: Option<C1Response>,
    pub(crate) credentials: Option<C1Response>,
    pub(crate) preferences: Option<C1Response>,
    pub(crate) recovery: Option<C1Response>,
    pub(crate) status: Option<C1Response>,
    pub(crate) models: Option<C1Response>,
    pub(crate) presets: Option<C1Response>,
}

pub(crate) fn empty_snapshot() -> WorkspaceSnapshot {
    WorkspaceSnapshot {
        connected: false,
        needs_auth: false,
        is_web: cfg!(target_arch = "wasm32"),
        can_capture_screen: !cfg!(target_arch = "wasm32"),
        project_id: String::new(),
        project_name: "C1".to_owned(),
        owner_id: String::new(),
        authority_state: AuthorityStateKind::Disconnected,
        epoch: 0.0,
        moved_to_label: String::new(),
        moved_to_owner: String::new(),
        moved_to_socket: String::new(),
        read_only: true,
        conversation_id: "0".to_owned(),
        active_chat_title: "Main".to_owned(),
        active_chat_is_fork: false,
        standby_label: String::new(),
        executor_label: "Default Core Executor".to_owned(),
        executor_is_custom: false,
        model_label: String::new(),
        draft: String::new(),
        busy: false,
        live_assistant_text: String::new(),
        run_failure: String::new(),
        projects: Vec::new(),
        chats: Vec::new(),
        messages: Vec::new(),
        approvals: Vec::new(),
        policy_rules: Vec::new(),
        blocked_egress: Vec::new(),
        egress_packs: Vec::new(),
        questions: Vec::new(),
        live_tools: Vec::new(),
        jobs: Vec::new(),
        hosts: Vec::new(),
        providers: Vec::new(),
        models: Vec::new(),
        modules: Vec::new(),
        mcp_servers: Vec::new(),
        mcp_catalog_tools: Vec::new(),
        move_secret_services: Vec::new(),
        presets: Vec::new(),
        memory_nodes: Vec::new(),
        glossary_candidates: Vec::new(),
        timeline: Vec::new(),
        schedules: Vec::new(),
        verifications: Vec::new(),
        councils: Vec::new(),
        backups: Vec::new(),
        recovery_items: Vec::new(),
        preferences: Vec::new(),
        feedback_attachments: Vec::new(),
        completed_llm_oauth_flow_id: String::new(),
        completed_llm_oauth_error: String::new(),
        completed_mcp_oauth_flow_id: String::new(),
        completed_mcp_oauth_error: String::new(),
        browser_tabs: Vec::new(),
        browser_handoffs: Vec::new(),
        browser_saved_logins: Vec::new(),
        attached_browser_profiles: Vec::new(),
    }
}

pub(crate) fn format_bytes(size: u64) -> String {
    if size >= 1024 * 1024 {
        format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
    } else if size >= 1024 {
        format!("{:.1} KB", size as f64 / 1024.0)
    } else {
        format!("{size} B")
    }
}

fn format_authority_state(state: &AuthorityState) -> AuthorityStateKind {
    match state {
        AuthorityState::Active => AuthorityStateKind::Active,
        AuthorityState::Freezing => AuthorityStateKind::Freezing,
        AuthorityState::Fenced => AuthorityStateKind::Fenced,
        AuthorityState::Staging => AuthorityStateKind::Staging,
    }
}

fn format_approval_tier_label(
    tier: u8,
    sandbox: Option<&str>,
    allow_sensitive: bool,
    mcp_server_id: Option<&str>,
) -> String {
    let effective_tier = if tier == 0 { 3 } else { tier };
    let mut parts = vec![format!("Tier {effective_tier}")];
    if let Some(sb) = sandbox {
        if !sb.is_empty() {
            parts.push(sb.to_owned());
        }
    }
    if let Some(srv) = mcp_server_id.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("MCP · {srv}"));
    }
    if allow_sensitive {
        parts.push("secrets".to_owned());
    }
    parts.join(" · ")
}

fn format_approval_grant_label(policy_scope_kind: Option<&str>) -> String {
    match policy_scope_kind {
        Some("mcp_server_write") => "Trust server & allow writes".to_owned(),
        Some("browser_profile_attach") => "Allow profile in project".to_owned(),
        _ => "Approve for session".to_owned(),
    }
}

fn format_policy_scope_label(rule: &PolicyRuleView) -> String {
    match rule.scope_kind.as_str() {
        "workspace_write_files" => "Workspace file writes (no secrets/.git)".to_owned(),
        "exec_workspace_write" => "Sandboxed workspace commands (no net/secrets)".to_owned(),
        "browser_profile_attach" => "Browser profile attached".to_owned(),
        "mcp_server_write" => match rule
            .mcp_server_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(server_id) => format!("MCP {server_id} · Trust server & allow writes"),
            None => "MCP · Trust server & allow writes".to_owned(),
        },
        "egress_host" => match rule
            .egress_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(host) => format!("Egress · {host}"),
            None => "Egress · domain".to_owned(),
        },
        "egress_pack" => {
            let pack_id = rule.egress_pack.as_deref().unwrap_or("");
            let pack_name = find_curated_egress_pack(pack_id)
                .map(|p| p.name)
                .unwrap_or(if pack_id.is_empty() { "pack" } else { pack_id });
            let count = rule.egress_hosts.len();
            if count > 0 {
                format!("Egress pack · {pack_name} ({count} hosts)")
            } else {
                format!("Egress pack · {pack_name}")
            }
        }
        other => other.to_owned(),
    }
}

pub(crate) fn parse_allowed_hosts_input(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn summarize_args(args: &serde_json::Value) -> String {
    if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
        let mut tags: Vec<String> = Vec::new();
        if let Some(cwd) = args
            .get("cwd")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tags.push(format!("[cwd: {cwd}]"));
        }
        if let Some(creds) = args.get("credentials").and_then(serde_json::Value::as_array) {
            let names: Vec<&str> = creds
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !names.is_empty() {
                tags.push(format!("[credentials: {}]", names.join(", ")));
            }
        }
        if tags.is_empty() {
            return cmd.to_owned();
        }
        return format!("{} {cmd}", tags.join(" "));
    }
    if args.get("server").and_then(|v| v.as_str()).is_some()
        && args.get("tool").and_then(|v| v.as_str()).is_some()
    {
        if let Some(inner) = args.get("arguments") {
            return serde_json::to_string(inner).unwrap_or_default();
        }
        return "{}".to_owned();
    }
    serde_json::to_string(args).unwrap_or_default()
}

pub(crate) fn format_mcp_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if arg.is_empty()
                || arg
                    .chars()
                    .any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '\\')
            {
                let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\"")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn parse_mcp_args(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err("Unterminated escape sequence in MCP args".to_owned());
                    }
                } else if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                        in_token = true;
                    } else {
                        return Err("Trailing backslash in MCP args".to_owned());
                    }
                } else if ch.is_whitespace() {
                    if in_token {
                        out.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else {
                    current.push(ch);
                    in_token = true;
                }
            }
        }
    }
    if quote.is_some() {
        return Err("Unterminated quote in MCP args".to_owned());
    }
    if in_token {
        out.push(current);
    }
    Ok(out)
}

pub(crate) fn format_header_lines(headers: &BTreeMap<String, String>) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn parse_header_lines(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(format!(
                "Invalid header line \"{trimmed}\" — expected \"Header-Name: value\""
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            return Err(format!(
                "Invalid header line \"{trimmed}\" — both header name and value are required"
            ));
        }
        map.insert(key.to_owned(), val.to_owned());
    }
    Ok(map)
}

pub(crate) fn format_env_lines(env: &BTreeMap<String, String>) -> String {
    env.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn parse_env_lines(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!(
                "Invalid env line \"{trimmed}\" — expected \"KEY=value\""
            ));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(format!(
                "Invalid env line \"{trimmed}\" — variable name cannot be empty"
            ));
        }
        map.insert(key.to_owned(), v.to_owned());
    }
    Ok(map)
}

fn format_secret_summary(s: &McpServerView) -> String {
    if !s.has_secret {
        return String::new();
    }
    let mut parts = Vec::new();
    if s.has_bearer_token {
        parts.push("Bearer token".to_owned());
    }
    if !s.secret_header_names.is_empty() {
        parts.push(format!("Headers ({})", s.secret_header_names.join(", ")));
    }
    if !s.secret_env_keys.is_empty() {
        parts.push(format!("Env ({})", s.secret_env_keys.join(", ")));
    }
    if !s.secret_allowed_hosts.is_empty() {
        parts.push(format!("Proxy hosts ({})", s.secret_allowed_hosts.join(", ")));
    }
    if parts.is_empty() {
        if s.auth_mode == "oauth" {
            if s.oauth_connected {
                "OAuth credentials".to_owned()
            } else {
                "OAuth client secret".to_owned()
            }
        } else {
            "Configured".to_owned()
        }
    } else {
        parts.join(" · ")
    }
}

fn format_oauth_status_label(s: &McpServerView) -> String {
    if !s.oauth_connected {
        return String::new();
    }
    let mut parts = Vec::new();
    if let Some(ref scope) = s.oauth_granted_scope {
        let trimmed = scope.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_owned());
        }
    }
    if let Some(ref issuer) = s.oauth_issuer {
        let trimmed = issuer.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_owned());
        }
    }
    if parts.is_empty() {
        "Connected".to_owned()
    } else {
        parts.join(" · ")
    }
}

const STATIC_KEY_STALE_MS: u64 = 90 * 24 * 60 * 60 * 1000;

fn current_epoch_ms_opt() -> Option<u64> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

fn format_auth_posture(
    posture: AuthPosture,
    secret_updated_at_ms: Option<u64>,
    ref_now_ms: Option<u64>,
    static_label: &str,
    none_label: &str,
) -> (String, StatusTone) {
    match posture {
        AuthPosture::Oauth => ("OAuth".to_owned(), StatusTone::Success),
        AuthPosture::StaticSecret => {
            let now_ms = current_epoch_ms_opt().or(ref_now_ms);
            let is_stale = match (secret_updated_at_ms, now_ms) {
                (Some(updated), Some(now)) => now.saturating_sub(updated) >= STATIC_KEY_STALE_MS,
                _ => false,
            };
            if is_stale {
                (format!("{static_label} · stale"), StatusTone::Warning)
            } else {
                (static_label.to_owned(), StatusTone::Secondary)
            }
        }
        AuthPosture::None => (none_label.to_owned(), StatusTone::Muted),
    }
}

fn map_proto_auth_posture(posture: c1_proto::core::AuthPosture) -> AuthPosture {
    match posture {
        c1_proto::core::AuthPosture::OAuth => AuthPosture::Oauth,
        c1_proto::core::AuthPosture::StaticSecret => AuthPosture::StaticSecret,
        c1_proto::core::AuthPosture::None => AuthPosture::None,
    }
}

fn mcp_server_view_to_row(s: McpServerView) -> McpServerRow {
    let secret_summary = format_secret_summary(&s);
    let oauth_status_label = format_oauth_status_label(&s);
    let transport: McpTransport = s.transport.parse().unwrap_or(McpTransport::StreamableHttp);
    let auth_mode: McpAuthMode = s.auth_mode.parse().unwrap_or(McpAuthMode::Static);
    let auth_posture = map_proto_auth_posture(s.auth_posture);
    let (auth_posture_label, auth_posture_tone) = format_auth_posture(
        auth_posture,
        s.secret_updated_at_ms,
        Some(s.updated_at_ms),
        "Static key",
        "",
    );
    let (status_label, status_tone) = if !s.enabled {
        ("Disabled".to_owned(), StatusTone::Muted)
    } else if s
        .oauth_required_scope
        .as_deref()
        .is_some_and(|sc| !sc.trim().is_empty())
    {
        ("Scope required".to_owned(), StatusTone::Warning)
    } else if s.auth_required {
        ("Auth required".to_owned(), StatusTone::Danger)
    } else if s.schema_change_pending {
        ("Schema changed".to_owned(), StatusTone::Warning)
    } else if s.last_error.as_deref().is_some_and(|e| !e.is_empty()) {
        ("Sync error".to_owned(), StatusTone::Danger)
    } else if s.last_synced_at_ms.is_some() {
        (
            format!("Synced · {} tool(s)", s.tool_count),
            StatusTone::Success,
        )
    } else if auth_mode == McpAuthMode::Oauth && s.oauth_connected {
        ("OAuth connected".to_owned(), StatusTone::Success)
    } else {
        ("Not synced".to_owned(), StatusTone::Muted)
    };

    let args_text = format_mcp_args(&s.args);
    let detail_label = if s.transport == "streamable_http" {
        let url = s.url.as_deref().unwrap_or("");
        let mut parts = vec!["HTTP".to_owned()];
        if s.auth_mode == "oauth" {
            parts.push("OAuth 2.1".to_owned());
        }
        parts.push(url.to_owned());
        if s.allow_private_network {
            parts.push("private net".to_owned());
        }
        parts.join(" · ")
    } else {
        let cmd = s.command.as_deref().unwrap_or("");
        if args_text.is_empty() {
            format!("stdio · {} · {cmd}", s.sandbox)
        } else {
            format!("stdio · {} · {cmd} {args_text}", s.sandbox)
        }
    };

    McpServerRow {
        server_id: s.server_id,
        name: s.name,
        enabled: s.enabled,
        transport,
        url: s.url.unwrap_or_default(),
        headers_text: format_header_lines(&s.headers),
        allow_private_network: s.allow_private_network,
        auth_mode,
        auth_posture,
        auth_posture_label,
        auth_posture_tone,
        oauth_available_hint: s.oauth_available_hint.unwrap_or(false),
        oauth_client_id: s.oauth_client_id.unwrap_or_default(),
        oauth_client_metadata_url: s.oauth_client_metadata_url.unwrap_or_default(),
        oauth_scopes_text: s.oauth_scopes.join(" "),
        oauth_connected: s.oauth_connected,
        oauth_issuer: s.oauth_issuer.unwrap_or_default(),
        oauth_granted_scope: s.oauth_granted_scope.unwrap_or_default(),
        oauth_required_scope: s.oauth_required_scope.unwrap_or_default(),
        oauth_status_label,
        command: s.command.unwrap_or_default(),
        args_text,
        cwd: s.cwd.unwrap_or_default(),
        env_text: format_env_lines(&s.env),
        allowed_hosts_text: s.allowed_hosts.join(", "),
        sandbox: s.sandbox,
        has_secret: s.has_secret,
        secret_summary,
        secret_allowed_hosts_text: s.secret_allowed_hosts.join(", "),
        auth_required: s.auth_required,
        schema_change_pending: s.schema_change_pending,
        schema_changed_summary: s.schema_changed_summary.unwrap_or_default(),
        tool_count: s.tool_count as f64,
        status_label,
        status_tone,
        detail_label,
        last_error: s.last_error.unwrap_or_default(),
    }
}

fn compact_ts_signature(raw: &str) -> String {
    let body = if let Some((_, after)) = raw.split_once("```ts") {
        after
            .split_once("```")
            .map(|(inner, _)| inner)
            .unwrap_or(after)
    } else if let Some((_, after)) = raw.split_once("```") {
        after
            .split_once("```")
            .map(|(inner, _)| inner)
            .unwrap_or(after)
    } else {
        raw
    };
    body.trim().to_owned()
}

pub(crate) fn mcp_catalog_tool_to_row(t: McpCatalogToolView) -> McpCatalogToolRow {
    let (safety_label, safety_tone) = if t.destructive_hint {
        ("destructive".to_owned(), StatusTone::Danger)
    } else if t.read_only_hint {
        ("read-only".to_owned(), StatusTone::Success)
    } else {
        ("write".to_owned(), StatusTone::Warning)
    };
    McpCatalogToolRow {
        key: format!("{}::{}", t.server_id, t.tool_name),
        server_id: t.server_id,
        tool_name: t.tool_name,
        description: t.description,
        ts_signature: compact_ts_signature(&t.ts_signature),
        safety_label,
        safety_tone,
    }
}

pub(crate) fn format_mcp_sync_summary(server_id: &str, sync: &McpSyncResultView) -> String {
    if sync.schema_change_pending {
        format!(
            "Schema changed on {server_id} (+{} / ~{} / -{}) — review and acknowledge",
            sync.added_tools.len(),
            sync.modified_tools.len(),
            sync.removed_tools.len()
        )
    } else {
        format!("Synced {server_id}: {} tool(s)", sync.tool_count)
    }
}

pub(crate) fn ok_mcp_sync(summary: impl Into<String>, schema_change_pending: bool) -> Value {
    McpSyncReply {
        ok: true,
        error: String::new(),
        summary: summary.into(),
        schema_change_pending,
    }
    .to_value()
}

pub(crate) fn err_mcp_sync(message: impl Into<String>) -> Value {
    McpSyncReply {
        ok: false,
        error: message.into(),
        summary: String::new(),
        schema_change_pending: false,
    }
    .to_value()
}

fn format_move_secret_kind(kind: &str) -> &str {
    match kind {
        "bearer_token" => "Bearer token",
        "headers" => "Secret headers",
        "env" => "Secret env",
        other => other,
    }
}

fn format_transport_label(transport: &str) -> &str {
    match transport {
        "streamable_http" => "HTTP",
        "stdio" => "stdio",
        other => other,
    }
}

pub(crate) fn map_move_secret_services(
    services: &[McpMoveSecretServiceView],
) -> (Vec<MoveSecretService>, String) {
    let rows: Vec<MoveSecretService> = services
        .iter()
        .map(|s| MoveSecretService {
            server_id: s.server_id.clone(),
            name: s.name.clone(),
            transport: format_transport_label(&s.transport).to_owned(),
            secret_kinds: s
                .secret_kinds
                .iter()
                .map(|k| format_move_secret_kind(k))
                .collect::<Vec<_>>()
                .join(", "),
        })
        .collect();
    let summary = rows
        .iter()
        .map(|r| format!("• {} ({}) — {} · {}", r.name, r.server_id, r.transport, r.secret_kinds))
        .collect::<Vec<_>>()
        .join("\n");
    (rows, summary)
}

pub(crate) fn ok_move_project() -> Value {
    MoveProjectReply {
        ok: true,
        error: String::new(),
        secrets_required: false,
        target_owner_id: String::new(),
        target_socket: String::new(),
        services_summary: String::new(),
    }
    .to_value()
}

pub(crate) fn err_move_project(message: impl Into<String>) -> Value {
    MoveProjectReply {
        ok: false,
        error: message.into(),
        secrets_required: false,
        target_owner_id: String::new(),
        target_socket: String::new(),
        services_summary: String::new(),
    }
    .to_value()
}

pub(crate) fn secrets_required_move_project(
    target_owner_id: String,
    target_socket: String,
    services_summary: String,
) -> Value {
    MoveProjectReply {
        ok: false,
        error: String::new(),
        secrets_required: true,
        target_owner_id,
        target_socket,
        services_summary,
    }
    .to_value()
}

#[cfg(not(target_arch = "wasm32"))]
fn is_core_reachable(endpoint: &str) -> bool {
    rpc::endpoint_looks_present(endpoint)
        && matches!(
            rpc::send_request(endpoint, &C1Request::Hello),
            Ok(C1Response::HelloOk { .. })
        )
}

#[cfg(not(target_arch = "wasm32"))]
fn fetch_workspace_once(
    endpoint: &str,
    requested_project: Option<&str>,
    requested_conversation: Option<&str>,
    memory_query: Option<&str>,
) -> FetchResult {
    let hello = rpc::send_request(endpoint, &C1Request::Hello).ok();
    let Some(C1Response::HelloOk {
        project_id: ref hello_project_id,
        ..
    }) = hello
    else {
        return FetchResult::Snapshot(Box::new(empty_snapshot()));
    };
    let projects_resp = rpc::send_request(endpoint, &C1Request::ProjectsList).ok();
    let active_project_id = match projects_resp {
        Some(C1Response::ProjectsListOk {
            ref active_project_id,
            ..
        }) => active_project_id.clone(),
        _ => hello_project_id.clone(),
    };
    let target_project_id = requested_project
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or(active_project_id);

    let hosts = rpc::send_request(endpoint, &C1Request::HostsList).ok();
    let credentials = rpc::send_request(endpoint, &C1Request::CredentialsList).ok();
    let preferences = rpc::send_request(endpoint, &C1Request::PrefsList).ok();
    let recovery = rpc::send_request(endpoint, &C1Request::RecoverySummary).ok();
    let status = rpc::send_request(
        endpoint,
        &C1Request::ProjectStatus {
            project_id: target_project_id.clone(),
            conversation_id: requested_conversation
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            memory_query: memory_query
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
        },
    )
    .ok();

    let moved_target = match status {
        Some(C1Response::ProjectMoved { ref moved_to, .. }) if moved_to.socket != endpoint => {
            Some(moved_to.clone())
        }
        _ => None,
    };

    let models = rpc::send_request(endpoint, &C1Request::ModelsList).ok();
    let presets = rpc::send_request(endpoint, &C1Request::ModulesPresets).ok();

    let snap = assemble_workspace_from_responses(
        WorkspaceBundleResponses {
            hello,
            projects: projects_resp,
            hosts,
            credentials,
            preferences,
            recovery,
            status,
            models,
            presets,
        },
        requested_project,
    );
    if let Some(moved_to) = moved_target {
        return FetchResult::Redirect {
            moved_to,
            project_id: target_project_id,
            fallback: Box::new(snap),
        };
    }
    FetchResult::Snapshot(Box::new(snap))
}

pub(crate) fn assemble_workspace_from_responses(
    bundle: WorkspaceBundleResponses,
    requested_project: Option<&str>,
) -> WorkspaceSnapshot {
    let Some(C1Response::HelloOk {
        owner_id,
        project_id: hello_project_id,
        authority,
        ..
    }) = bundle.hello
    else {
        return empty_snapshot();
    };

    let (active_project_id, raw_projects) = match bundle.projects {
        Some(C1Response::ProjectsListOk {
            active_project_id,
            projects,
        }) => (active_project_id, projects),
        _ => (hello_project_id, Vec::new()),
    };

    let target_project_id = requested_project
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or(active_project_id);

    let projects: Vec<ProjectRow> = raw_projects
        .iter()
        .map(|p| ProjectRow {
            id: p.project_id.clone(),
            name: p.name.clone(),
            workspace_path: p.workspace_path.clone(),
            owner_id: p.owner_id.clone(),
            owner_socket: p.owner_socket.clone(),
            epoch: p.epoch as f64,
            active: p.project_id == target_project_id,
        })
        .collect();

    let project_name = projects
        .iter()
        .find(|p| p.active)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| target_project_id.clone());

    let hosts: Vec<HostRow> = match bundle.hosts {
        Some(C1Response::HostsListOk { hosts }) => hosts
            .into_iter()
            .filter(|h| !h.deleted)
            .map(|h| HostRow {
                host_id: h.host_id,
                name: h.name,
                kind: h.kind.parse().unwrap_or(HostKind::Core),
                endpoint: h.endpoint,
            })
            .collect(),
        _ => Vec::new(),
    };

    let providers: Vec<ProviderRow> = match bundle.credentials {
        Some(C1Response::CredentialsListOk { providers }) => providers
            .into_iter()
            .map(|p| {
                let auth_posture = map_proto_auth_posture(p.auth_posture);
                let (auth_posture_label, auth_posture_tone) = if p.credential_type.as_deref()
                    == Some("builtin")
                {
                    ("Built-in".to_owned(), StatusTone::Success)
                } else {
                    format_auth_posture(
                        auth_posture,
                        p.secret_updated_at_ms,
                        None,
                        "API Key",
                        "Not set",
                    )
                };
                ProviderRow {
                    provider_id: p.provider_id,
                    configured: p.configured,
                    credential_type: p.credential_type.unwrap_or_default(),
                    auth_posture,
                    auth_posture_label,
                    auth_posture_tone,
                    oauth_available_hint: p.oauth_available_hint.unwrap_or(false),
                    supports_api_key: p.supports_api_key.unwrap_or(true),
                    supports_o_auth: p.supports_oauth.unwrap_or(false),
                    oauth_label: p.oauth_label.unwrap_or_default(),
                }
            })
            .collect(),
        _ => Vec::new(),
    };

    let preferences: Vec<PreferenceRow> = match bundle.preferences {
        Some(C1Response::PrefsListOk { preferences }) => preferences
            .into_iter()
            .map(|p| PreferenceRow {
                key: p.key,
                label: p.label,
                value: p.value,
                category: p.category,
            })
            .collect(),
        _ => Vec::new(),
    };

    let recovery_items: Vec<RecoveryItem> = match bundle.recovery {
        Some(C1Response::RecoverySummaryOk { items, .. }) => items
            .into_iter()
            .map(|r| RecoveryItem {
                project_id: r.project_id,
                project_name: r.project_name,
                owner_id: r.owner_id,
                owner_socket: r.owner_socket,
                conversation_id: r.conversation_id.unwrap_or_default(),
                chat_title: r.chat_title.unwrap_or_default(),
                kind: r.kind,
                title: r.title,
                detail: r.detail,
                severity: r.severity,
            })
            .collect(),
        _ => Vec::new(),
    };

    if let Some(C1Response::ProjectMoved { moved_to, .. }) = bundle.status {
        return unreachable_moved_snapshot(
            target_project_id,
            project_name,
            owner_id,
            moved_to,
            SharedWorkspaceLists {
                projects,
                hosts,
                providers,
                preferences,
                recovery_items,
            },
        );
    }

    let status_payload = match bundle.status {
        Some(C1Response::ProjectStatusOk(payload)) => Some(*payload),
        _ => None,
    };

    let mut snap = empty_snapshot();
    snap.connected = true;
    snap.project_id = target_project_id;
    snap.project_name = project_name;
    snap.owner_id = owner_id;
    snap.projects = projects;
    snap.hosts = hosts;
    snap.providers = providers;
    snap.preferences = preferences;
    snap.recovery_items = recovery_items;

    let mut active_model = None;
    let mut effective_authority = authority;

    if let Some(st) = status_payload {
        let active_conv_id = if st.conversation_id.is_empty() {
            "0".to_owned()
        } else {
            st.conversation_id
        };
        let mut active_chat_title = "Main".to_owned();
        let mut active_chat_is_fork = false;
        snap.chats = st
            .chats
            .into_iter()
            .map(|c| {
                let is_fork = c.parent_chat_id.is_some();
                let active = c.chat_id == active_conv_id;
                if active {
                    active_chat_title = c.title.clone();
                    active_chat_is_fork = is_fork;
                }
                ChatRow {
                    chat_id: c.chat_id,
                    title: c.title,
                    is_fork,
                    merged: c.merged_at_ms.is_some(),
                    active,
                }
            })
            .collect();
        snap.conversation_id = active_conv_id;
        snap.active_chat_title = active_chat_title;
        snap.active_chat_is_fork = active_chat_is_fork;
        snap.standby_label = st
            .standby
            .map(|sb| match sb.last_synced_epoch {
                Some(ep) => format!("Standby: {} (e{ep})", sb.target_owner_id),
                None => format!("Standby: {}", sb.target_owner_id),
            })
            .unwrap_or_default();

        if let Some(ex) = st.executor {
            snap.executor_is_custom = ex.mode == "custom";
            snap.executor_label = if ex.mode == "custom" {
                let id = ex
                    .executor_id
                    .or(ex.host_id)
                    .unwrap_or_else(|| ex.endpoint.clone());
                match ex.workspace_root {
                    Some(ws) => format!("Custom · {id} · {ws}"),
                    None => format!("Custom · {id}"),
                }
            } else {
                format!("Default · {}", ex.endpoint)
            };
        }

        snap.backups = st
            .backups
            .into_iter()
            .map(|b| BackupRow {
                backup_id: b.backup_id,
                epoch: b.epoch as f64,
                size_label: format_bytes(b.size_bytes),
                short_sha: b.sha256.chars().take(12).collect(),
            })
            .collect();

        snap.messages = st
            .messages
            .into_iter()
            .enumerate()
            .filter(|(_, m)| {
                let trimmed = m.text.trim();
                (m.role == "user" || m.role == "assistant")
                    && !trimmed.is_empty()
                    && !(trimmed.starts_with("[toolCall:") && trimmed.ends_with(']'))
            })
            .map(|(idx, m)| MessageItem {
                id: format!("m-{idx}"),
                mine: m.role == "user",
                role: m.role,
                text: m.text,
            })
            .collect();
        snap.approvals = st
            .approvals
            .into_iter()
            .filter(|a| a.status == "pending")
            .map(|a| {
                let effective_tier = if a.tier == 0 { 3 } else { a.tier };
                let tier_label = format_approval_tier_label(
                    effective_tier,
                    a.sandbox.as_deref(),
                    a.allow_sensitive,
                    a.mcp_server_id.as_deref(),
                );
                let display_tool_name = if a.tool_name == "mcp_invoke" {
                    match (
                        a.mcp_server_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                        a.mcp_tool_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    ) {
                        (Some(srv), Some(tool)) => format!("MCP · {srv} / {tool}"),
                        _ => a.tool_name,
                    }
                } else {
                    a.tool_name
                };
                let grant_label = format_approval_grant_label(a.policy_scope_kind.as_deref());
                ApprovalItem {
                    call_id: a.call_id,
                    tool_name: display_tool_name,
                    summary: summarize_args(&a.args),
                    scope_digest: a.scope_digest,
                    epoch: a.epoch as f64,
                    tier: effective_tier as f64,
                    tier_label,
                    sandbox: a.sandbox.unwrap_or_default(),
                    allow_sensitive: a.allow_sensitive,
                    risk_reason: a.risk_reason.unwrap_or_default(),
                    can_grant_epoch: a.can_grant_epoch && effective_tier == 2 && !a.allow_sensitive,
                    grant_label,
                }
            })
            .collect();
        let active_pack_rules: BTreeMap<String, String> = st
            .policy_rules
            .iter()
            .filter(|r| r.scope_kind == "egress_pack")
            .filter_map(|r| {
                r.egress_pack
                    .as_ref()
                    .map(|pid| (pid.clone(), r.rule_id.clone()))
            })
            .collect();
        snap.policy_rules = st
            .policy_rules
            .into_iter()
            .map(|r| PolicyRuleRow {
                scope_label: format_policy_scope_label(&r),
                rule_id: r.rule_id,
                scope_kind: r.scope_kind,
                epoch: r.epoch as f64,
                executor_id: r.executor_id,
            })
            .collect();
        snap.blocked_egress = st
            .blocked_egress
            .into_iter()
            .map(|b| {
                let is_danger = b.kind == CapabilityKind::SecretHostMismatch;
                let headline = match b.kind {
                    CapabilityKind::SecretHostMismatch => {
                        format!("Blocked secret transmission to {}", b.target)
                    }
                    CapabilityKind::NetworkHost => {
                        format!("Blocked outbound HTTPS to {}", b.target)
                    }
                    _ => format!("Blocked capability access to {}", b.target),
                };
                let suggested_grant = b.suggested_grant.unwrap_or_default();
                let suggested_pack = b.suggested_pack.unwrap_or_default();
                let suggested_pack_name = find_curated_egress_pack(&suggested_pack)
                    .map(|p| p.name.to_owned())
                    .unwrap_or_else(|| suggested_pack.clone());
                let can_allow = b.can_allow && !is_danger && !suggested_grant.is_empty();
                BlockedEgressItem {
                    violation_id: b.violation_id,
                    kind: b.kind.as_str().to_owned(),
                    target: b.target,
                    suggested_grant,
                    headline,
                    reason: b.reason,
                    source: b.source,
                    suggested_pack,
                    suggested_pack_name,
                    can_allow,
                    is_danger,
                    epoch: b.epoch as f64,
                }
            })
            .collect();
        snap.egress_packs = st
            .egress_packs
            .into_iter()
            .map(|p| {
                let rule_id = active_pack_rules
                    .get(&p.pack_id)
                    .cloned()
                    .unwrap_or_default();
                let active = !rule_id.is_empty();
                EgressPackRow {
                    pack_id: p.pack_id,
                    name: p.name,
                    hosts_label: p.hosts.join(", "),
                    active,
                    rule_id,
                }
            })
            .collect();
        snap.questions = st
            .questions
            .into_iter()
            .filter(|q| q.status == "pending")
            .map(|q| QuestionItem {
                question_id: q.question_id,
                prompt: q.prompt,
                options: q
                    .options
                    .into_iter()
                    .map(|label| QuestionOption { label })
                    .collect(),
                allow_free_text: q.allow_free_text,
            })
            .collect();
        snap.live_tools = st
            .live_tools
            .into_iter()
            .map(|t| LiveToolItem {
                call_id: t.call_id,
                name: t.name,
                status: t.status,
                output: t.output,
            })
            .collect();
        snap.jobs = st
            .jobs
            .into_iter()
            .map(|j| {
                let uncertain = j.state == "lost_on_executor_restart";
                let detail = if uncertain {
                    "Executor restarted — outcome uncertain, not replayed".to_owned()
                } else if j.state == "running" {
                    format!("running · {} bytes", j.cursor)
                } else {
                    match j.exit_code {
                        Some(code) => format!("exited ({code})"),
                        None => j.state.clone(),
                    }
                };
                JobItem {
                    call_id: j.call_id,
                    job_id: j.job_id,
                    executor_id: j.executor_id,
                    state: j.state,
                    detail,
                    uncertain,
                }
            })
            .collect();
        snap.modules = st
            .modules
            .into_iter()
            .map(|m| {
                let mut parts = Vec::new();
                parts.push(if m.enabled { "enabled" } else { "disabled" }.to_owned());
                if !m.tools.is_empty() {
                    parts.push(format!("{} tool(s)", m.tools.len()));
                }
                if !m.hooks.is_empty() {
                    parts.push(format!("{} hook(s)", m.hooks.len()));
                }
                ModuleRow {
                    module_id: m.module_id,
                    name: m.name,
                    version: m.version as f64,
                    enabled: m.enabled,
                    summary: parts.join(" · "),
                }
            })
            .collect();
        snap.mcp_servers = st
            .mcp_servers
            .into_iter()
            .map(mcp_server_view_to_row)
            .collect();
        snap.memory_nodes = st
            .memory_nodes
            .into_iter()
            .map(|n| MemoryRow {
                node_id: n.node_id,
                kind: n.kind,
                title: n.title,
                body: n.body,
                edge_count: n.edges.len() as f64,
            })
            .collect();
        snap.timeline = st
            .timeline
            .into_iter()
            .map(|ev| TimelineRow {
                event_id: ev.event_id,
                kind: ev.kind,
                source: ev.source,
                title: ev.title,
                detail: ev.detail.unwrap_or_default(),
            })
            .collect();
        snap.schedules = st
            .schedules
            .into_iter()
            .map(|sc| {
                let active = sc.status == "active";
                ScheduleRow {
                    schedule_id: sc.schedule_id,
                    title: sc.title,
                    status: sc.status,
                    detail: format!("{} · runs: {}", sc.action, sc.run_count),
                    active,
                }
            })
            .collect();
        snap.verifications = st
            .verifications
            .into_iter()
            .map(|v| VerificationRow {
                verification_id: v.verification_id,
                goal: v.goal,
                verdict: v.verdict.to_uppercase(),
                findings: v.findings,
                model_label: v.model_label,
            })
            .collect();
        snap.councils = st
            .councils
            .into_iter()
            .map(|c| {
                let board_count = c.board.len() as f64;
                let summary = c
                    .synthesis
                    .unwrap_or_else(|| format!("{} board notes so far", c.board.len()));
                CouncilRow {
                    council_id: c.council_id,
                    topic: c.topic,
                    status: c.status,
                    board_count,
                    summary,
                }
            })
            .collect();
        snap.browser_tabs = st
            .browser_tabs
            .into_iter()
            .map(|t| BrowserTabRow {
                tab_id: t.tab_id,
                profile_id: t.profile_id,
                url: t.url,
                title: t.title,
                active: t.active,
                handoff_active: t.handoff_active,
                handoff_reason: t.handoff_reason.unwrap_or_default(),
                snapshot_epoch: t.snapshot_epoch as f64,
            })
            .collect();
        snap.browser_handoffs = st
            .browser_handoffs
            .into_iter()
            .filter(|h| h.status == "pending")
            .map(|h| BrowserHandoffItem {
                handoff_id: h.handoff_id,
                profile_id: h.profile_id,
                tab_id: h.tab_id,
                url: h.url,
                reason: h.reason,
            })
            .collect();
        snap.browser_saved_logins = st
            .browser_saved_logins
            .into_iter()
            .map(|lg| {
                let key = format!("{}:{}", lg.profile_id, lg.origin);
                BrowserSavedLoginRow {
                    key,
                    profile_id: lg.profile_id,
                    origin: lg.origin,
                    username_hint: lg.username_hint,
                    has_totp: lg.has_totp,
                    auto_save_disabled: lg.auto_save_disabled,
                }
            })
            .collect();
        snap.attached_browser_profiles = st.attached_browser_profiles;

        snap.run_failure = st
            .run_failure
            .map(|f| match f.detail {
                Some(detail) if !detail.is_empty() => format!("{}: {detail}", f.reason),
                _ => f.reason,
            })
            .unwrap_or_default();
        snap.draft = st.draft;
        snap.busy = !st.is_idle;
        snap.read_only = st.read_only;
        snap.live_assistant_text = st.live_assistant_text;
        active_model = st.model;
        if st.authority.is_some() {
            effective_authority = st.authority;
        }
    }

    let selected_pair = active_model
        .as_ref()
        .map(|m| (m.provider.as_str(), m.model_id.as_str()));
    snap.model_label = active_model
        .as_ref()
        .map(|m| format!("{}/{}", m.provider, m.model_id))
        .unwrap_or_default();

    snap.models = match bundle.models {
        Some(C1Response::ModelsListOk { models, .. }) => models
            .into_iter()
            .take(40)
            .map(|m| {
                let selected = selected_pair == Some((m.provider.as_str(), m.model_id.as_str()));
                ModelRow {
                    provider: m.provider,
                    model_id: m.model_id,
                    name: m.name,
                    configured: m.configured,
                    selected,
                }
            })
            .collect(),
        _ => Vec::new(),
    };

    snap.presets = match bundle.presets {
        Some(C1Response::ModulesPresetsOk { presets }) => presets
            .into_iter()
            .map(|p| PresetRow {
                preset_id: p.preset_id,
                name: p.name,
                description: p.description,
                kind: p.kind,
            })
            .collect(),
        _ => Vec::new(),
    };

    if let Some(auth) = effective_authority {
        snap.authority_state = format_authority_state(&auth.state);
        snap.epoch = auth.epoch as f64;
        if let Some(t) = auth.moved_to {
            snap.moved_to_label = format!("{} (e{})", t.owner_id, t.epoch);
            snap.moved_to_owner = t.owner_id;
            snap.moved_to_socket = t.socket;
        }
    } else {
        snap.authority_state = AuthorityStateKind::Standby;
    }

    snap
}

struct SharedWorkspaceLists {
    projects: Vec<ProjectRow>,
    hosts: Vec<HostRow>,
    providers: Vec<ProviderRow>,
    preferences: Vec<PreferenceRow>,
    recovery_items: Vec<RecoveryItem>,
}

fn unreachable_moved_snapshot(
    project_id: String,
    project_name: String,
    owner_id: String,
    moved_to: MovedTarget,
    lists: SharedWorkspaceLists,
) -> WorkspaceSnapshot {
    let mut snap = empty_snapshot();
    snap.connected = true;
    snap.project_id = project_id;
    snap.project_name = project_name;
    snap.owner_id = owner_id;
    snap.authority_state = AuthorityStateKind::Unreachable;
    snap.epoch = moved_to.epoch as f64;
    snap.moved_to_label = format!("{} (e{})", moved_to.owner_id, moved_to.epoch);
    snap.moved_to_owner = moved_to.owner_id;
    snap.moved_to_socket = moved_to.socket;
    snap.read_only = true;
    snap.projects = lists.projects;
    snap.hosts = lists.hosts;
    snap.providers = lists.providers;
    snap.preferences = lists.preferences;
    snap.recovery_items = lists.recovery_items;
    snap
}

pub(crate) fn ok_ack() -> Value {
    Ack {
        ok: true,
        error: String::new(),
    }
    .to_value()
}

pub(crate) fn err_ack(message: impl Into<String>) -> Value {
    Ack {
        ok: false,
        error: message.into(),
    }
    .to_value()
}

pub(crate) fn ok_verify(summary: impl Into<String>) -> Value {
    VerifyReply {
        ok: true,
        error: String::new(),
        summary: summary.into(),
    }
    .to_value()
}

pub(crate) fn err_verify(message: impl Into<String>) -> Value {
    VerifyReply {
        ok: false,
        error: message.into(),
        summary: String::new(),
    }
    .to_value()
}

pub(crate) fn err_explain(message: impl Into<String>) -> Value {
    ExplainReply {
        ok: false,
        error: message.into(),
        explanation: String::new(),
        model_label: String::new(),
        learned_label: String::new(),
    }
    .to_value()
}

fn oauth_reply_from_view(flow: OAuthFlowView) -> Value {
    OAuthFlowReply {
        ok: flow.status != "failed",
        error: flow.error.unwrap_or_default(),
        flow_id: flow.flow_id,
        provider_id: flow.provider_id,
        status: flow.status,
        auth_url: flow.auth_url.unwrap_or_default(),
        instructions: flow.instructions.unwrap_or_default(),
        device_code: flow.device_code.unwrap_or_default(),
        prompt_message: flow.prompt_message.unwrap_or_default(),
    }
    .to_value()
}

pub(crate) fn err_oauth(message: impl Into<String>) -> Value {
    OAuthFlowReply {
        ok: false,
        error: message.into(),
        flow_id: String::new(),
        provider_id: String::new(),
        status: String::new(),
        auth_url: String::new(),
        instructions: String::new(),
        device_code: String::new(),
        prompt_message: String::new(),
    }
    .to_value()
}

fn mcp_oauth_reply_from_view(flow: McpOAuthFlowView) -> Value {
    McpOAuthFlowReply {
        ok: flow.status != "failed",
        error: flow.error.unwrap_or_default(),
        flow_id: flow.flow_id,
        server_id: flow.server_id,
        status: flow.status,
        auth_url: flow.auth_url.unwrap_or_default(),
        redirect_uri: flow.redirect_uri.unwrap_or_default(),
        issuer: flow.issuer.unwrap_or_default(),
        scope: flow.scope.unwrap_or_default(),
        instructions: flow.instructions.unwrap_or_default(),
        prompt_message: flow.prompt_message.unwrap_or_default(),
    }
    .to_value()
}

fn mcp_discover_auth_reply_from_view(d: McpAuthDiscoveryView) -> Value {
    let summary = if d.oauth_supported {
        let issuer = d.issuer.as_deref().unwrap_or("OAuth 2.1 server");
        match d.suggested_scope.as_deref() {
            Some(scope) if !scope.is_empty() => {
                format!("OAuth 2.1 supported ({issuer}) · default scope: {scope}")
            }
            _ => format!("OAuth 2.1 supported ({issuer})"),
        }
    } else {
        "No OAuth 2.1 metadata found — using Static / None auth".to_owned()
    };
    McpAuthDiscoveryReply {
        ok: true,
        error: String::new(),
        oauth_supported: d.oauth_supported,
        issuer: d.issuer.unwrap_or_default(),
        suggested_scope: d.suggested_scope.unwrap_or_default(),
        summary,
    }
    .to_value()
}

pub(crate) fn err_mcp_discover_auth(message: impl Into<String>) -> Value {
    McpAuthDiscoveryReply {
        ok: false,
        error: message.into(),
        oauth_supported: false,
        issuer: String::new(),
        suggested_scope: String::new(),
        summary: String::new(),
    }
    .to_value()
}

pub(crate) fn err_mcp_oauth(message: impl Into<String>) -> Value {
    McpOAuthFlowReply {
        ok: false,
        error: message.into(),
        flow_id: String::new(),
        server_id: String::new(),
        status: String::new(),
        auth_url: String::new(),
        redirect_uri: String::new(),
        issuer: String::new(),
        scope: String::new(),
        instructions: String::new(),
        prompt_message: String::new(),
    }
    .to_value()
}

pub(crate) fn error_for_source(source: &str, message: &str) -> Value {
    match source {
        "explainPassage" => err_explain(message),
        "moveProject" => err_move_project(message),
        "syncMcpServer" => err_mcp_sync(message),
        "startOAuth" | "pollOAuth" | "submitOAuthCode" | "cancelOAuth" => err_oauth(message),
        "discoverMcpAuth" => err_mcp_discover_auth(message),
        "startMcpOAuth" | "pollMcpOAuth" | "submitMcpOAuth" | "cancelMcpOAuth" => {
            err_mcp_oauth(message)
        }
        "scanGlossary"
        | "syncGlossaryFile"
        | "verifyHost"
        | "createProjectBackup"
        | "verifyProjectBackup"
        | "restoreProjectBackup"
        | "exportModule"
        | "previewModuleImport"
        | "submitFeedback" => err_verify(message),
        "browserNavigate"
        | "browserPollFrame"
        | "browserClickAt"
        | "browserWheelAt"
        | "browserSendKey"
        | "browserSetHandoff" => err_browser_frame(message),
        _ => err_ack(message),
    }
}

pub(crate) fn err_browser_frame(message: impl Into<String>) -> Value {
    BrowserFrameReply {
        ok: false,
        error: message.into(),
        profile_id: String::new(),
        tab_id: String::new(),
        url: String::new(),
        title: String::new(),
        handoff_active: false,
        handoff_reason: String::new(),
        snapshot_epoch: 0.0,
        frame_data_url: String::new(),
        frame_width: 1280.0,
        frame_height: 800.0,
        saved_login_origin: String::new(),
    }
    .to_value()
}

pub(crate) fn arg_num(args: &[Value], index: usize, source: &str) -> Result<f64, DataError> {
    match args.get(index) {
        Some(Value::Number(n)) => Ok(*n),
        _ => Err(DataError::BadArguments(format!(
            "{source}: expected number at arg {index}"
        ))),
    }
}

pub(crate) fn parse_mcp_catalog_query_key(
    args: &[Value],
) -> Result<(String, String, String), DataError> {
    let source = "searchMcpCatalog";
    let project_id = arg_str(args, 0, source)?.to_owned();
    let query_raw = arg_str(args, 1, source)?.trim();
    let query = if query_raw.is_empty() {
        "*".to_owned()
    } else {
        query_raw.to_owned()
    };
    let server_id = arg_str(args, 2, source)?.trim().to_lowercase();
    Ok((project_id, query, server_id))
}

pub(crate) fn arg_str<'a>(
    args: &'a [Value],
    index: usize,
    source: &str,
) -> Result<&'a str, DataError> {
    args.get(index)
        .and_then(Value::as_str)
        .ok_or_else(|| DataError::BadArguments(format!("{source}: expected string at arg {index}")))
}

pub(crate) fn arg_bool(args: &[Value], index: usize, source: &str) -> Result<bool, DataError> {
    args.get(index)
        .and_then(Value::as_bool)
        .ok_or_else(|| DataError::BadArguments(format!("{source}: expected bool at arg {index}")))
}

impl C1Client {
    fn mint_request_id(&mut self) -> String {
        self.request_seq = self.request_seq.saturating_add(1);
        #[cfg(not(target_arch = "wasm32"))]
        {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            format!("c1-mac-{now_ms}-{}", self.request_seq)
        }
        #[cfg(target_arch = "wasm32")]
        {
            format!("c1-web-{}", self.request_seq)
        }
    }

    pub(crate) fn build_standard_rpc_request(
        &mut self,
        source: &str,
        args: &[Value],
        local_time_iso: Option<String>,
        timezone: Option<String>,
    ) -> Result<C1Request, DataError> {
        let active_conv = self.selected_conversation_id.clone();
        let req = match source {
            "installPreset" => C1Request::ModulesInstallPreset {
                project_id: arg_str(args, 0, source)?.to_owned(),
                preset_id: arg_str(args, 1, source)?.to_owned(),
            },
            "importModule" => C1Request::ModulesImport {
                project_id: arg_str(args, 0, source)?.to_owned(),
                input: arg_str(args, 1, source)?.to_owned(),
                confirmed: true,
            },
            "browserNavigate" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let prof = arg_str(args, 1, source)?.trim();
                let tid = arg_str(args, 2, source)?.trim();
                let url = arg_str(args, 3, source)?.to_owned();
                let new_tab = arg_bool(args, 4, source)?;
                C1Request::BrowserNavigate {
                    project_id,
                    profile_id: if prof.is_empty() {
                        None
                    } else {
                        Some(prof.to_owned())
                    },
                    tab_id: if tid.is_empty() {
                        None
                    } else {
                        Some(tid.to_owned())
                    },
                    url,
                    new_tab,
                    allow_private_network: false,
                }
            }
            "browserSelectTab" => C1Request::BrowserSelectTab {
                project_id: arg_str(args, 0, source)?.to_owned(),
                profile_id: arg_str(args, 1, source)?.to_owned(),
                tab_id: arg_str(args, 2, source)?.to_owned(),
            },
            "browserCloseTab" => C1Request::BrowserCloseTab {
                project_id: arg_str(args, 0, source)?.to_owned(),
                profile_id: arg_str(args, 1, source)?.to_owned(),
                tab_id: arg_str(args, 2, source)?.to_owned(),
            },
            "browserSetHandoff" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let profile_id = arg_str(args, 1, source)?.to_owned();
                let tid = arg_str(args, 2, source)?.trim();
                let active = arg_bool(args, 3, source)?;
                let hid = arg_str(args, 4, source)?.trim();
                let note = arg_str(args, 5, source)?.trim();
                C1Request::BrowserSetHandoff {
                    project_id,
                    profile_id,
                    tab_id: if tid.is_empty() {
                        None
                    } else {
                        Some(tid.to_owned())
                    },
                    active,
                    handoff_id: if hid.is_empty() {
                        None
                    } else {
                        Some(hid.to_owned())
                    },
                    note: if note.is_empty() {
                        None
                    } else {
                        Some(note.to_owned())
                    },
                }
            }
            "browserPollFrame" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let prof = arg_str(args, 1, source)?.trim();
                let tid = arg_str(args, 2, source)?.trim();
                C1Request::BrowserPollFrame {
                    project_id,
                    profile_id: if prof.is_empty() {
                        None
                    } else {
                        Some(prof.to_owned())
                    },
                    tab_id: if tid.is_empty() {
                        None
                    } else {
                        Some(tid.to_owned())
                    },
                }
            }
            "browserClickAt" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let prof = arg_str(args, 1, source)?.trim();
                let tid = arg_str(args, 2, source)?.trim();
                let x = arg_num(args, 3, source)?.max(0.0).round() as u32;
                let y = arg_num(args, 4, source)?.max(0.0).round() as u32;
                let btn_raw = arg_str(args, 5, source)?.trim();
                let button = match btn_raw {
                    "right" => BrowserMouseButton::Right,
                    "middle" => BrowserMouseButton::Middle,
                    _ => BrowserMouseButton::Left,
                };
                C1Request::BrowserDispatchInput {
                    project_id,
                    profile_id: if prof.is_empty() {
                        None
                    } else {
                        Some(prof.to_owned())
                    },
                    tab_id: if tid.is_empty() {
                        None
                    } else {
                        Some(tid.to_owned())
                    },
                    input: BrowserTrustedInput::MouseClick {
                        x,
                        y,
                        button,
                        click_count: 1,
                    },
                }
            }
            "browserWheelAt" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let prof = arg_str(args, 1, source)?.trim();
                let tid = arg_str(args, 2, source)?.trim();
                let x = arg_num(args, 3, source)?.max(0.0).round() as u32;
                let y = arg_num(args, 4, source)?.max(0.0).round() as u32;
                let dx = arg_num(args, 5, source)?.round() as i32;
                let dy = arg_num(args, 6, source)?.round() as i32;
                C1Request::BrowserDispatchInput {
                    project_id,
                    profile_id: if prof.is_empty() {
                        None
                    } else {
                        Some(prof.to_owned())
                    },
                    tab_id: if tid.is_empty() {
                        None
                    } else {
                        Some(tid.to_owned())
                    },
                    input: BrowserTrustedInput::MouseWheel {
                        x,
                        y,
                        delta_x: dx,
                        delta_y: dy,
                    },
                }
            }
            "browserSendKey" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let prof = arg_str(args, 1, source)?.trim();
                let tid = arg_str(args, 2, source)?.trim();
                let key_name = arg_str(args, 3, source)?.to_owned();
                let text = arg_str(args, 4, source)?.to_owned();
                let input = if key_name == "InsertText" {
                    BrowserTrustedInput::InsertText { text }
                } else {
                    BrowserTrustedInput::KeyPress {
                        key: key_name,
                        text: if text.is_empty() { None } else { Some(text) },
                        modifiers: 0,
                    }
                };
                C1Request::BrowserDispatchInput {
                    project_id,
                    profile_id: if prof.is_empty() {
                        None
                    } else {
                        Some(prof.to_owned())
                    },
                    tab_id: if tid.is_empty() {
                        None
                    } else {
                        Some(tid.to_owned())
                    },
                    input,
                }
            }
            "deleteBrowserLogin" => C1Request::BrowserLoginDelete {
                profile_id: arg_str(args, 0, source)?.to_owned(),
                origin: arg_str(args, 1, source)?.to_owned(),
                disable_auto_save: arg_bool(args, 2, source)?,
            },
            "setBrowserLoginTotp" => {
                let profile_id = arg_str(args, 0, source)?.to_owned();
                let origin = arg_str(args, 1, source)?.to_owned();
                let secret = arg_str(args, 2, source)?.trim();
                C1Request::BrowserLoginSetTotp {
                    profile_id,
                    origin,
                    totp_secret: if secret.is_empty() {
                        None
                    } else {
                        Some(secret.to_owned())
                    },
                }
            }
            "attachBrowserProfile" => C1Request::BrowserAttachProfile {
                project_id: arg_str(args, 0, source)?.to_owned(),
                profile_id: arg_str(args, 1, source)?.to_owned(),
                attached: arg_bool(args, 2, source)?,
            },
            "setProjectExecutor" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let host_id = arg_str(args, 1, source)?.trim();
                let exec_endpoint = arg_str(args, 2, source)?.trim();
                C1Request::ProjectSetExecutor {
                    project_id,
                    host_id: if host_id.is_empty() {
                        None
                    } else {
                        Some(host_id.to_owned())
                    },
                    endpoint: if exec_endpoint.is_empty() {
                        None
                    } else {
                        Some(exec_endpoint.to_owned())
                    },
                    confirmed: true,
                }
            }
            "saveDraft" => C1Request::DraftSet {
                project_id: arg_str(args, 0, source)?.to_owned(),
                conversation_id: active_conv,
                text: arg_str(args, 1, source)?.to_owned(),
            },
            "submitMessage" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let content = arg_str(args, 1, source)?.to_owned();
                let expected = arg_str(args, 2, source)?.to_owned();
                let request_id = self.mint_request_id();
                let attachments = self
                    .staged_attachments
                    .iter()
                    .map(attachments::StagedAttachment::to_work_attachment)
                    .collect();
                C1Request::WorkSubmit {
                    project_id,
                    conversation_id: active_conv,
                    request_id,
                    content,
                    attachments,
                    expected_draft: Some(expected),
                    local_time_iso,
                    timezone,
                }
            }
            "answerQuestion" => C1Request::QuestionAnswer {
                project_id: arg_str(args, 0, source)?.to_owned(),
                conversation_id: active_conv,
                question_id: arg_str(args, 1, source)?.to_owned(),
                answer: arg_str(args, 2, source)?.to_owned(),
            },
            "upsertPreference" => C1Request::PrefsUpsert {
                key: arg_str(args, 0, source)?.to_owned(),
                label: arg_str(args, 1, source)?.to_owned(),
                value: arg_str(args, 2, source)?.to_owned(),
                category: Some("communication".to_owned()),
            },
            "deletePreference" => C1Request::PrefsDelete {
                key: arg_str(args, 0, source)?.to_owned(),
                confirmed: true,
            },
            "decideApproval" => {
                let grant_scope = args
                    .get(4)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                C1Request::ApprovalDecide {
                    project_id: arg_str(args, 0, source)?.to_owned(),
                    conversation_id: active_conv,
                    call_id: arg_str(args, 1, source)?.to_owned(),
                    decision: arg_str(args, 2, source)?.to_owned(),
                    scope_digest: arg_str(args, 3, source)?.to_owned(),
                    grant_scope,
                }
            }
            "revokePolicy" => {
                let raw_rule = arg_str(args, 1, source)?.trim();
                C1Request::PolicyRevoke {
                    project_id: arg_str(args, 0, source)?.to_owned(),
                    rule_id: if raw_rule.is_empty() {
                        None
                    } else {
                        Some(raw_rule.to_owned())
                    },
                }
            }
            "grantEgressHost" => {
                let host = arg_str(args, 1, source)?.trim().to_owned();
                let violation_id = args
                    .get(2)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                C1Request::EgressGrant {
                    project_id: arg_str(args, 0, source)?.to_owned(),
                    host: Some(host),
                    pack_id: None,
                    violation_id,
                }
            }
            "grantEgressPack" => {
                let pack_id = arg_str(args, 1, source)?.trim().to_owned();
                let violation_id = args
                    .get(2)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                C1Request::EgressGrant {
                    project_id: arg_str(args, 0, source)?.to_owned(),
                    host: None,
                    pack_id: Some(pack_id),
                    violation_id,
                }
            }
            "dismissBlockedEgress" => {
                let violation_id = args
                    .get(1)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                C1Request::EgressDismiss {
                    project_id: arg_str(args, 0, source)?.to_owned(),
                    violation_id,
                }
            }
            "abortWork" => C1Request::WorkAbort {
                project_id: arg_str(args, 0, source)?.to_owned(),
                conversation_id: active_conv,
                confirmed: true,
            },
            "setApiKey" => C1Request::CredentialsSetApiKey {
                provider_id: arg_str(args, 0, source)?.to_owned(),
                api_key: arg_str(args, 1, source)?.to_owned(),
            },
            "deleteApiKey" => C1Request::CredentialsDelete {
                provider_id: arg_str(args, 0, source)?.to_owned(),
                confirmed: true,
            },
            "selectModel" => C1Request::AgentSetModel {
                project_id: arg_str(args, 0, source)?.to_owned(),
                conversation_id: active_conv,
                provider: arg_str(args, 1, source)?.to_owned(),
                model_id: arg_str(args, 2, source)?.to_owned(),
            },
            "createProject" => C1Request::ProjectsCreate {
                project_id: None,
                name: arg_str(args, 0, source)?.to_owned(),
                workspace_path: arg_str(args, 1, source)?.to_owned(),
            },
            "upsertHost" => C1Request::HostsUpsert {
                host_id: arg_str(args, 0, source)?.to_owned(),
                name: arg_str(args, 1, source)?.to_owned(),
                kind: arg_str(args, 2, source)?.to_owned(),
                endpoint: arg_str(args, 3, source)?.to_owned(),
            },
            "deleteHost" => C1Request::HostsDelete {
                host_id: arg_str(args, 0, source)?.to_owned(),
                confirmed: true,
            },
            "syncStandby" => C1Request::StandbyConfigure {
                project_id: arg_str(args, 0, source)?.to_owned(),
                target_owner_id: arg_str(args, 1, source)?.to_owned(),
                target_socket: arg_str(args, 2, source)?.to_owned(),
            },
            "forkChat" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let src = arg_str(args, 1, source)?.trim();
                let title = arg_str(args, 2, source)?.trim();
                let quote = arg_str(args, 3, source)?.trim();
                C1Request::ChatFork {
                    project_id,
                    source_conversation_id: if src.is_empty() {
                        None
                    } else {
                        Some(src.to_owned())
                    },
                    at_entry_id: None,
                    title: if title.is_empty() {
                        None
                    } else {
                        Some(title.to_owned())
                    },
                    quote: if quote.is_empty() {
                        None
                    } else {
                        Some(quote.to_owned())
                    },
                }
            }
            "mergeFork" => C1Request::ChatMergeFork {
                project_id: arg_str(args, 0, source)?.to_owned(),
                fork_conversation_id: arg_str(args, 1, source)?.to_owned(),
                summary: arg_str(args, 2, source)?.to_owned(),
                confirmed: true,
            },
            "upsertModule" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let module_id = arg_str(args, 1, source)?.to_owned();
                let name = arg_str(args, 2, source)?.to_owned();
                let enabled = arg_bool(args, 3, source)?;
                let prompt = arg_str(args, 4, source)?.trim();
                let hook_mode = arg_str(args, 5, source)?;
                let tool_name = arg_str(args, 6, source)?.trim();
                let tool_cmd = arg_str(args, 7, source)?.trim();

                let mut hooks = Vec::new();
                if hook_mode == "afterRun" {
                    hooks.push(ProjectModuleHookSpec {
                        trigger: "afterRun".to_owned(),
                        action: "record_timeline".to_owned(),
                        event_kind: Some("run_completed".to_owned()),
                        continue_on_concerns: None,
                    });
                } else if hook_mode == "onYield" {
                    hooks.push(ProjectModuleHookSpec {
                        trigger: "onYield".to_owned(),
                        action: "verify_answer".to_owned(),
                        event_kind: None,
                        continue_on_concerns: Some(true),
                    });
                }
                let mut tools = Vec::new();
                if !tool_name.is_empty() && !tool_cmd.is_empty() {
                    tools.push(ProjectModuleToolSpec {
                        name: tool_name.to_owned(),
                        description: format!("Module tool {tool_name}"),
                        kind: "exec_template".to_owned(),
                        command_template: Some(tool_cmd.to_owned()),
                        memory_kind: None,
                        event_kind: None,
                    });
                }
                C1Request::ModulesUpsert {
                    project_id,
                    module_id,
                    name,
                    enabled,
                    prompt_section: if prompt.is_empty() {
                        None
                    } else {
                        Some(prompt.to_owned())
                    },
                    tools,
                    hooks,
                }
            }
            "deleteModule" => C1Request::ModulesDelete {
                project_id: arg_str(args, 0, source)?.to_owned(),
                module_id: arg_str(args, 1, source)?.to_owned(),
                confirmed: true,
            },
            "upsertMemory" => C1Request::MemoryUpsert {
                project_id: arg_str(args, 0, source)?.to_owned(),
                node_id: None,
                kind: arg_str(args, 1, source)?.to_owned(),
                title: arg_str(args, 2, source)?.to_owned(),
                body: arg_str(args, 3, source)?.to_owned(),
                tags: Vec::new(),
                source_chat_id: active_conv,
                source_entry_id: None,
            },
            "deleteMemory" => C1Request::MemoryDelete {
                project_id: arg_str(args, 0, source)?.to_owned(),
                node_id: arg_str(args, 1, source)?.to_owned(),
                confirmed: true,
            },
            "createSchedule" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let title = arg_str(args, 1, source)?.to_owned();
                let delay_sec: f64 = arg_str(args, 2, source)?.trim().parse().unwrap_or(3.0);
                let delay_ms = (delay_sec.max(0.1) * 1000.0) as u64;
                let action = arg_str(args, 3, source)?.to_owned();
                let payload = arg_str(args, 4, source)?.to_owned();
                C1Request::SchedulesCreate {
                    project_id,
                    title,
                    delay_ms: Some(delay_ms),
                    run_at_ms: None,
                    interval_ms: None,
                    max_runs: None,
                    action,
                    payload,
                    conversation_id: active_conv,
                }
            }
            "cancelSchedule" => C1Request::SchedulesCancel {
                project_id: arg_str(args, 0, source)?.to_owned(),
                schedule_id: arg_str(args, 1, source)?.to_owned(),
                confirmed: true,
            },
            "runVerification" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let conv = arg_str(args, 1, source)?.trim();
                let goal = arg_str(args, 2, source)?.to_owned();
                C1Request::VerificationRun {
                    project_id,
                    conversation_id: if conv.is_empty() {
                        None
                    } else {
                        Some(conv.to_owned())
                    },
                    goal,
                    model: None,
                }
            }
            "deleteMcpServer" => C1Request::McpDelete {
                project_id: arg_str(args, 0, source)?.to_owned(),
                server_id: arg_str(args, 1, source)?.to_owned(),
                confirmed: true,
            },
            "deleteMcpSecret" => C1Request::McpDeleteSecret {
                project_id: arg_str(args, 0, source)?.to_owned(),
                server_id: arg_str(args, 1, source)?.to_owned(),
                confirmed: true,
            },
            "runCouncil" => C1Request::CouncilRun {
                project_id: arg_str(args, 0, source)?.to_owned(),
                topic: arg_str(args, 1, source)?.to_owned(),
                participants: vec![
                    CouncilParticipantInput {
                        id: "architect".to_owned(),
                        role: "Architect".to_owned(),
                        model: None,
                    },
                    CouncilParticipantInput {
                        id: "security".to_owned(),
                        role: "Security Auditor".to_owned(),
                        model: None,
                    },
                ],
                max_rounds: Some(2),
            },
            _ => return Err(DataError::UnknownSource(source.into())),
        };
        Ok(req)
    }

    pub(crate) fn build_move_project_request(args: &[Value]) -> Result<C1Request, DataError> {
        let project_id = arg_str(args, 0, "moveProject")?.to_owned();
        let target_owner_id = arg_str(args, 1, "moveProject")?.to_owned();
        let target_socket = arg_str(args, 2, "moveProject")?.to_owned();
        let migrate = args
            .get(3)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Ok(C1Request::ProjectMove {
            project_id,
            target_socket,
            target_owner_id,
            migrate_mcp_secrets: migrate,
        })
    }

    pub(crate) fn build_mcp_upsert_request(
        args: &[Value],
    ) -> Result<Result<C1Request, String>, DataError> {
        let source = "upsertMcpServer";
        let project_id = arg_str(args, 0, source)?.to_owned();
        let server_id = arg_str(args, 1, source)?.trim().to_lowercase();
        let name = arg_str(args, 2, source)?.trim().to_owned();
        let enabled = arg_bool(args, 3, source)?;
        let transport = arg_str(args, 4, source)?.trim().to_owned();
        let url_raw = arg_str(args, 5, source)?.trim().to_owned();
        let headers_raw = arg_str(args, 6, source)?;
        let allow_private_network = arg_bool(args, 7, source)?;
        let cmd_raw = arg_str(args, 8, source)?.trim().to_owned();
        let args_raw = arg_str(args, 9, source)?;
        let cwd_raw = arg_str(args, 10, source)?.trim().to_owned();
        let env_raw = arg_str(args, 11, source)?;
        let sandbox_raw = arg_str(args, 12, source)?.trim().to_owned();
        let allowed_hosts_raw = args.get(13).and_then(Value::as_str).unwrap_or("");
        let auth_mode_raw = args
            .get(14)
            .and_then(Value::as_str)
            .unwrap_or("static")
            .trim()
            .to_owned();
        let oauth_client_id_raw = args
            .get(15)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let oauth_cimd_raw = args
            .get(16)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let oauth_scopes_raw = args.get(17).and_then(Value::as_str).unwrap_or("");

        let headers = if transport == "streamable_http" {
            match parse_header_lines(headers_raw) {
                Ok(h) => h,
                Err(msg) => return Ok(Err(msg)),
            }
        } else {
            BTreeMap::new()
        };
        let (parsed_args, env, allowed_hosts) = if transport == "stdio" {
            let parsed_args = match parse_mcp_args(args_raw) {
                Ok(a) => a,
                Err(msg) => return Ok(Err(msg)),
            };
            let env = match parse_env_lines(env_raw) {
                Ok(e) => e,
                Err(msg) => return Ok(Err(msg)),
            };
            (parsed_args, env, parse_allowed_hosts_input(allowed_hosts_raw))
        } else {
            (Vec::new(), BTreeMap::new(), Vec::new())
        };

        let is_oauth = transport == "streamable_http" && auth_mode_raw == "oauth";
        let oauth_scopes: Vec<String> = if is_oauth {
            oauth_scopes_raw
                .split_whitespace()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        };

        Ok(Ok(C1Request::McpUpsert {
            project_id,
            server_id,
            name,
            enabled,
            transport: transport.clone(),
            url: if transport == "streamable_http" && !url_raw.is_empty() {
                Some(url_raw)
            } else {
                None
            },
            headers,
            allow_private_network: if transport == "streamable_http" {
                Some(allow_private_network)
            } else {
                None
            },
            auth_mode: if transport == "streamable_http" {
                Some(if is_oauth {
                    "oauth".to_owned()
                } else {
                    "static".to_owned()
                })
            } else {
                None
            },
            oauth_client_id: if is_oauth && !oauth_client_id_raw.is_empty() {
                Some(oauth_client_id_raw)
            } else {
                None
            },
            oauth_client_metadata_url: if is_oauth && !oauth_cimd_raw.is_empty() {
                Some(oauth_cimd_raw)
            } else {
                None
            },
            oauth_scopes,
            command: if transport == "stdio" && !cmd_raw.is_empty() {
                Some(cmd_raw)
            } else {
                None
            },
            args: parsed_args,
            cwd: if transport == "stdio" && !cwd_raw.is_empty() {
                Some(cwd_raw)
            } else {
                None
            },
            env,
            allowed_hosts,
            sandbox: if transport == "stdio" {
                Some(if sandbox_raw.is_empty() {
                    "read_only".to_owned()
                } else {
                    sandbox_raw
                })
            } else {
                None
            },
        }))
    }

    pub(crate) fn build_mcp_set_secret_request(
        args: &[Value],
    ) -> Result<Result<C1Request, String>, DataError> {
        let source = "setMcpSecret";
        let project_id = arg_str(args, 0, source)?.to_owned();
        let server_id = arg_str(args, 1, source)?.trim().to_lowercase();
        let bearer_raw = arg_str(args, 2, source)?.trim().to_owned();
        let headers_raw = arg_str(args, 3, source)?;
        let env_raw = arg_str(args, 4, source)?;
        let allowed_hosts_raw = args.get(5).and_then(Value::as_str).unwrap_or("");
        let oauth_client_secret_raw = args
            .get(6)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();

        let headers = match parse_header_lines(headers_raw) {
            Ok(h) => h,
            Err(msg) => return Ok(Err(msg)),
        };
        let env = match parse_env_lines(env_raw) {
            Ok(e) => e,
            Err(msg) => return Ok(Err(msg)),
        };
        if bearer_raw.is_empty()
            && headers.is_empty()
            && env.is_empty()
            && oauth_client_secret_raw.is_empty()
        {
            return Ok(Err(
                "Enter at least one bearer token, secret header, secret env var, or OAuth client secret".to_owned(),
            ));
        }
        Ok(Ok(C1Request::McpSetSecret {
            project_id,
            server_id,
            bearer_token: if bearer_raw.is_empty() {
                None
            } else {
                Some(bearer_raw)
            },
            headers,
            env,
            allowed_hosts: parse_allowed_hosts_input(allowed_hosts_raw),
            oauth_client_secret: if oauth_client_secret_raw.is_empty() {
                None
            } else {
                Some(oauth_client_secret_raw)
            },
        }))
    }

    pub(crate) fn clear_project_local_caches(&mut self) {
        self.glossary_candidates.clear();
        self.mcp_catalog_tools.clear();
        self.mcp_catalog_last_query = None;
        self.move_secret_services.clear();
        self.staged_attachments.clear();
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                prev.cancel();
            }
            self.last_completed_mcp_oauth_flow_id.clear();
            self.last_completed_mcp_oauth_error.clear();
        }
    }

    pub(crate) fn apply_mcp_catalog_search_response(
        &mut self,
        key: &(String, String, String),
        response: &Result<C1Response, String>,
    ) -> Value {
        let stale = self.mcp_catalog_last_query.as_ref() != Some(key)
            || self
                .selected_project_id
                .as_deref()
                .is_some_and(|sel| !sel.is_empty() && sel != key.0);
        if stale {
            return ok_ack();
        }
        match response {
            Ok(C1Response::McpCatalogSearchOk { tools }) => {
                self.mcp_catalog_tools = tools
                    .iter()
                    .cloned()
                    .map(mcp_catalog_tool_to_row)
                    .collect();
                ok_ack()
            }
            Ok(C1Response::Error { message, .. })
            | Ok(C1Response::ProjectMoved { message, .. }) => err_ack(message),
            Ok(_) => err_ack("Unexpected response from Core"),
            Err(err) => err_ack(err),
        }
    }

    pub(crate) fn apply_move_project_response(
        &mut self,
        response: &Result<C1Response, String>,
    ) -> (Value, bool) {
        match response {
            Ok(C1Response::Ok { .. }) => {
                self.move_secret_services.clear();
                (ok_move_project(), true)
            }
            Ok(C1Response::ProjectMoveSecretsRequired {
                target_owner_id,
                target_socket,
                services,
                ..
            }) => {
                let (rows, summary) = map_move_secret_services(services);
                self.move_secret_services = rows;
                (
                    secrets_required_move_project(
                        target_owner_id.clone(),
                        target_socket.clone(),
                        summary,
                    ),
                    false,
                )
            }
            Ok(C1Response::ProjectMoved { message, .. })
            | Ok(C1Response::Error { message, .. }) => (err_move_project(message), false),
            Ok(_) => {
                self.move_secret_services.clear();
                (ok_move_project(), true)
            }
            Err(err) => (err_move_project(err), false),
        }
    }

    pub(crate) fn apply_standard_rpc_response(
        &mut self,
        source: &str,
        response: Result<C1Response, String>,
    ) -> Value {
        match response {
            Ok(C1Response::Ok { data }) => {
                if source == "submitMessage" {
                    self.staged_attachments.clear();
                } else if source == "createProject" {
                    if let Some(new_id) = data
                        .as_ref()
                        .and_then(|d| d.get("project"))
                        .and_then(|p| p.get("projectId"))
                        .and_then(|v| v.as_str())
                    {
                        self.selected_project_id = Some(new_id.to_owned());
                        self.selected_conversation_id = None;
                        self.memory_query.clear();
                        self.clear_project_local_caches();
                        #[cfg(not(target_arch = "wasm32"))]
                        self.push_poll_target();
                    }
                } else if source == "forkChat" {
                    if let Some(chat_id) = data
                        .as_ref()
                        .and_then(|d| d.get("chatId"))
                        .and_then(|v| v.as_str())
                    {
                        self.selected_conversation_id = Some(chat_id.to_owned());
                        #[cfg(not(target_arch = "wasm32"))]
                        self.push_poll_target();
                    }
                } else if source == "mergeFork" {
                    if let Some(parent_id) = data
                        .as_ref()
                        .and_then(|d| d.get("parentChatId"))
                        .and_then(|v| v.as_str())
                    {
                        self.selected_conversation_id = if parent_id.is_empty() {
                            None
                        } else {
                            Some(parent_id.to_owned())
                        };
                        #[cfg(not(target_arch = "wasm32"))]
                        self.push_poll_target();
                    }
                }
                #[cfg(not(target_arch = "wasm32"))]
                self.native.changed(TOPIC_WORKSPACE);
                ok_ack()
            }
            Ok(C1Response::ProjectMoved { message, .. }) => err_ack(message),
            Ok(C1Response::Error { message, .. }) => err_ack(message),
            Ok(_) => ok_ack(),
            Err(err) => err_ack(err),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn map_special_rpc_response(
        &mut self,
        source: &str,
        response: &Result<C1Response, String>,
    ) -> Option<Value> {
        match source {
            "browserNavigate"
            | "browserPollFrame"
            | "browserClickAt"
            | "browserWheelAt"
            | "browserSendKey"
            | "browserSetHandoff" => Some(match response {
                Ok(C1Response::BrowserFrameOk {
                    profile_id,
                    tab_id,
                    url,
                    title,
                    handoff_active,
                    handoff_reason,
                    snapshot_epoch,
                    frame_data_url,
                    frame_width,
                    frame_height,
                    saved_login_origin,
                    vault_warning,
                }) => BrowserFrameReply {
                    ok: true,
                    error: vault_warning.clone().unwrap_or_default(),
                    profile_id: profile_id.clone(),
                    tab_id: tab_id.clone(),
                    url: url.clone(),
                    title: title.clone(),
                    handoff_active: *handoff_active,
                    handoff_reason: handoff_reason.clone().unwrap_or_default(),
                    snapshot_epoch: *snapshot_epoch as f64,
                    frame_data_url: frame_data_url.clone().unwrap_or_default(),
                    frame_width: *frame_width as f64,
                    frame_height: *frame_height as f64,
                    saved_login_origin: saved_login_origin.clone().unwrap_or_default(),
                }
                .to_value(),
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_browser_frame(message),
                Ok(_) => err_browser_frame("Unexpected browser response from Core"),
                Err(err) => err_browser_frame(err),
            }),
            "explainPassage" => Some(match response {
                Ok(C1Response::ChatExplainOk {
                    explanation,
                    model_label,
                    learned_preference,
                    ..
                }) => ExplainReply {
                    ok: true,
                    error: String::new(),
                    explanation: explanation.clone(),
                    model_label: model_label.clone(),
                    learned_label: learned_preference
                        .as_ref()
                        .map(|p| p.label.clone())
                        .unwrap_or_default(),
                }
                .to_value(),
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_explain(message),
                Ok(_) => err_explain("Unexpected response from Core"),
                Err(err) => err_explain(err),
            }),
            "startOAuth" | "pollOAuth" | "submitOAuthCode" | "cancelOAuth" => Some(match response {
                Ok(C1Response::AuthOAuthOk { flow }) => oauth_reply_from_view(flow.clone()),
                Ok(C1Response::Error { message, .. }) => err_oauth(message),
                Ok(_) => err_oauth("Unexpected response from Core"),
                Err(err) => err_oauth(err),
            }),
            "discoverMcpAuth" => Some(match response {
                Ok(C1Response::McpDiscoverAuthOk { discovery }) => {
                    mcp_discover_auth_reply_from_view(discovery.clone())
                }
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_mcp_discover_auth(message),
                Ok(_) => err_mcp_discover_auth("Unexpected response from Core"),
                Err(err) => err_mcp_discover_auth(err),
            }),
            "startMcpOAuth" | "pollMcpOAuth" | "submitMcpOAuth" | "cancelMcpOAuth" => {
                Some(match response {
                    Ok(C1Response::McpOAuthOk { flow, .. }) => {
                        mcp_oauth_reply_from_view((**flow).clone())
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => err_mcp_oauth(message),
                    Ok(_) => err_mcp_oauth("Unexpected response from Core"),
                    Err(err) => err_mcp_oauth(err),
                })
            }
            "scanGlossary" => Some(match response {
                Ok(C1Response::GlossaryScanOk {
                    candidates,
                    existing_file_found,
                    ..
                }) => {
                    let new_count = candidates.iter().filter(|c| c.status == "new").count();
                    let disputed_count =
                        candidates.iter().filter(|c| c.status == "disputed").count();
                    let total = candidates.len();
                    self.glossary_candidates = candidates
                        .iter()
                        .map(|c| GlossaryCandidateRow {
                            term: c.term.clone(),
                            definition: c.definition.clone(),
                            source: c.source.clone(),
                            status: c.status.clone(),
                        })
                        .collect();
                    let file_note = if *existing_file_found {
                        "GLOSSARY.md found"
                    } else {
                        "no GLOSSARY.md yet"
                    };
                    ok_verify(format!(
                        "{total} term(s): {new_count} new, {disputed_count} disputed ({file_note})"
                    ))
                }
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            "syncGlossaryFile" => Some(match response {
                Ok(C1Response::GlossarySyncFileOk {
                    path,
                    term_count,
                    bytes_written,
                }) => ok_verify(format!(
                    "Wrote {path} ({term_count} term(s), {})",
                    format_bytes(*bytes_written)
                )),
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            "verifyHost" => Some(match response {
                Ok(C1Response::HostsVerifyOk { result }) => {
                    if result.ok {
                        let id = result
                            .identity
                            .clone()
                            .unwrap_or_else(|| result.host_id.clone());
                        let ws = result
                            .workspace_root
                            .as_ref()
                            .map(|w| format!(" · {w}"))
                            .unwrap_or_default();
                        ok_verify(format!("Verified {id} ({} ms){ws}", result.latency_ms))
                    } else {
                        err_verify(
                            result
                                .error
                                .clone()
                                .unwrap_or_else(|| "Verification failed".to_owned()),
                        )
                    }
                }
                Ok(C1Response::Error { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            "createProjectBackup" => Some(match response {
                Ok(C1Response::ProjectBackupOk { backup }) => ok_verify(format!(
                    "Backed up {} ({}, sha256 {}…)",
                    backup.backup_id,
                    format_bytes(backup.size_bytes),
                    backup.sha256.chars().take(12).collect::<String>()
                )),
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            "verifyProjectBackup" => Some(match response {
                Ok(C1Response::ProjectVerifyBackupOk { valid, detail, .. }) => {
                    if *valid {
                        ok_verify(detail.clone())
                    } else {
                        err_verify(detail.clone())
                    }
                }
                Ok(C1Response::Error { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            "restoreProjectBackup" => Some(match response {
                Ok(C1Response::ProjectRestoreBackupOk {
                    backup_id,
                    safety_backup_id,
                    new_epoch,
                }) => {
                    self.clear_project_local_caches();
                    ok_verify(format!(
                        "Restored {backup_id} at e{new_epoch} (safety backup: {safety_backup_id})"
                    ))
                }
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            "syncMcpServer" => Some(match response {
                Ok(C1Response::McpSyncOk { server, sync }) => ok_mcp_sync(
                    format_mcp_sync_summary(&server.server_id, sync),
                    sync.schema_change_pending,
                ),
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_mcp_sync(message),
                Ok(_) => err_mcp_sync("Unexpected response from Core"),
                Err(err) => err_mcp_sync(err),
            }),
            "exportModule" => Some(match response {
                Ok(C1Response::ModulesExportOk { deep_link, .. }) => ok_verify(deep_link.clone()),
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            "previewModuleImport" => Some(match response {
                Ok(C1Response::ModulesPreviewImportOk { preview }) => {
                    let caps = preview
                        .capabilities
                        .iter()
                        .map(|c| format!("• {c}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ok_verify(format!(
                        "{} ({}) — {} tool(s), {} hook(s)\n{caps}",
                        preview.name, preview.module_id, preview.tool_count, preview.hook_count
                    ))
                }
                Ok(C1Response::Error { message, .. }) => err_verify(message),
                Ok(_) => err_verify("Unexpected response from Core"),
                Err(err) => err_verify(err),
            }),
            _ => None,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl C1Client {
    fn current_endpoint(&mut self) -> Option<String> {
        if self.active_endpoint.is_none() {
            self.active_endpoint = rpc::resolve_core_endpoint();
        }
        self.active_endpoint.clone()
    }

    fn push_poll_target(&self) {
        if let Some(tx) = &self.poller_tx {
            if let Some(endpoint) = &self.active_endpoint {
                let _ = tx.send(PollTarget {
                    endpoint: endpoint.clone(),
                    project_id: self.selected_project_id.clone(),
                    conversation_id: self.selected_conversation_id.clone(),
                    memory_query: if self.memory_query.trim().is_empty() {
                        None
                    } else {
                        Some(self.memory_query.clone())
                    },
                });
            }
        }
    }

    fn ensure_poller(&mut self) {
        if self.poller_tx.is_some() {
            self.push_poll_target();
            return;
        }
        let Some(initial_endpoint) = self.current_endpoint() else {
            return;
        };
        let (tx, rx) = mpsc::channel::<PollTarget>();
        let initial_project = self.selected_project_id.clone();
        let initial_conv = self.selected_conversation_id.clone();
        let initial_mem = if self.memory_query.trim().is_empty() {
            None
        } else {
            Some(self.memory_query.clone())
        };
        self.poller_tx = Some(tx);
        let native = self.native.clone();

        std::thread::spawn(move || {
            let mut target = PollTarget {
                endpoint: initial_endpoint,
                project_id: initial_project,
                conversation_id: initial_conv,
                memory_query: initial_mem,
            };
            let mut last_signature = String::new();
            let mut last_autostart_attempt: Option<Instant> = None;
            loop {
                while let Ok(updated) = rx.try_recv() {
                    if updated.endpoint != target.endpoint
                        || updated.project_id != target.project_id
                        || updated.conversation_id != target.conversation_id
                        || updated.memory_query != target.memory_query
                    {
                        last_signature.clear();
                        target = updated;
                    }
                }
                let mut busy = false;
                if let Ok(C1Response::HelloOk {
                    project_id: hello_proj,
                    ..
                }) = rpc::send_request(&target.endpoint, &C1Request::Hello)
                {
                    let proj = target.project_id.clone().unwrap_or(hello_proj);
                    if let Ok(status) = rpc::send_request(
                        &target.endpoint,
                        &C1Request::ProjectStatus {
                            project_id: proj,
                            conversation_id: target.conversation_id.clone(),
                            memory_query: target.memory_query.clone(),
                        },
                    ) {
                        if let C1Response::ProjectStatusOk(ref payload) = status {
                            busy = !payload.is_idle
                                || payload.councils.iter().any(|c| c.status == "running")
                                || payload.schedules.iter().any(|s| s.status == "active");
                        }
                        if let Ok(sig) = serde_json::to_string(&status) {
                            if sig != last_signature {
                                last_signature = sig;
                                native.changed(TOPIC_WORKSPACE);
                            }
                        }
                    }
                } else {
                    let should_try = match last_autostart_attempt {
                        None => true,
                        Some(prev) => prev.elapsed() >= Duration::from_secs(15),
                    };
                    if should_try {
                        last_autostart_attempt = Some(Instant::now());
                        if matches!(supervisor::ensure_local_daemons(&target.endpoint), Ok(true)) {
                            last_signature.clear();
                            native.changed(TOPIC_WORKSPACE);
                        }
                    }
                }
                let delay_ms = if rpc::is_remote_endpoint(&target.endpoint) {
                    if busy { 350 } else { 1200 }
                } else if busy {
                    200
                } else {
                    800
                };
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        });
    }

    fn ensure_oauth_loopback_done_tx(
        &mut self,
    ) -> mpsc::Sender<(OAuthLoopbackKind, String, Option<String>)> {
        if let Some(ref tx) = self.oauth_loopback_done_tx {
            return tx.clone();
        }
        let (tx, rx) = mpsc::channel();
        self.oauth_loopback_done_tx = Some(tx.clone());
        self.oauth_loopback_done_rx = Some(rx);
        tx
    }

    fn drain_oauth_loopback_completions(&mut self) {
        if let Some(ref rx) = self.oauth_loopback_done_rx {
            while let Ok((kind, flow_id, err)) = rx.try_recv() {
                match kind {
                    OAuthLoopbackKind::Llm => {
                        self.last_completed_llm_oauth_flow_id = flow_id;
                        self.last_completed_llm_oauth_error = err.unwrap_or_default();
                    }
                    OAuthLoopbackKind::Mcp => {
                        self.last_completed_mcp_oauth_flow_id = flow_id;
                        self.last_completed_mcp_oauth_error = err.unwrap_or_default();
                    }
                }
            }
        }
    }

    fn attach_client_local_state(&mut self, mut snap: WorkspaceSnapshot) -> WorkspaceSnapshot {
        self.drain_oauth_loopback_completions();
        snap.glossary_candidates = self.glossary_candidates.clone();
        snap.mcp_catalog_tools = self.mcp_catalog_tools.clone();
        snap.move_secret_services = self.move_secret_services.clone();
        snap.feedback_attachments = self
            .feedback_attachments
            .iter()
            .map(|a| FeedbackAttachmentRow {
                id: a.id.clone(),
                file_name: a.file_name.clone(),
                path: a.path.clone(),
                size_label: format_bytes(a.size_bytes),
            })
            .collect();
        snap.completed_llm_oauth_flow_id = self.last_completed_llm_oauth_flow_id.clone();
        snap.completed_llm_oauth_error = self.last_completed_llm_oauth_error.clone();
        snap.completed_mcp_oauth_flow_id = self.last_completed_mcp_oauth_flow_id.clone();
        snap.completed_mcp_oauth_error = self.last_completed_mcp_oauth_error.clone();
        snap
    }

    fn fetch_workspace_following_redirects(&mut self) -> WorkspaceSnapshot {
        let Some(mut endpoint) = self.current_endpoint() else {
            return self.attach_client_local_state(empty_snapshot());
        };
        if !rpc::endpoint_looks_present(&endpoint) {
            return self.attach_client_local_state(empty_snapshot());
        }
        let mem_q = if self.memory_query.trim().is_empty() {
            None
        } else {
            Some(self.memory_query.clone())
        };
        let mut visited = std::collections::BTreeSet::new();
        visited.insert(endpoint.clone());
        let mut requested_project = self.selected_project_id.clone();
        let mut requested_conversation = self.selected_conversation_id.clone();
        let mut snap = empty_snapshot();
        for _hop in 0..4 {
            match fetch_workspace_once(
                &endpoint,
                requested_project.as_deref(),
                requested_conversation.as_deref(),
                mem_q.as_deref(),
            ) {
                FetchResult::Snapshot(s) => {
                    if s.connected && !s.project_id.is_empty() {
                        self.selected_project_id = Some(s.project_id.clone());
                    }
                    snap = *s;
                    break;
                }
                FetchResult::Redirect {
                    moved_to,
                    project_id,
                    fallback,
                } => {
                    match self.endpoint_router.decide_redirect(
                        &project_id,
                        &endpoint,
                        &moved_to,
                        &mut visited,
                        is_core_reachable,
                    ) {
                        c1_proto::client_routing::RedirectDecision::Follow {
                            endpoint: new_endpoint,
                            ..
                        } => {
                            self.active_endpoint = Some(new_endpoint.clone());
                            self.selected_project_id = Some(project_id.clone());
                            self.selected_conversation_id = None;
                            self.clear_project_local_caches();
                            self.push_poll_target();
                            endpoint = new_endpoint;
                            requested_project = Some(project_id);
                            requested_conversation = None;
                        }
                        c1_proto::client_routing::RedirectDecision::ReadOnlyUnreachable { .. }
                        | c1_proto::client_routing::RedirectDecision::Ignore { .. } => {
                            snap = *fallback;
                            break;
                        }
                    }
                }
            }
        }
        self.attach_client_local_state(snap)
    }

    fn dispatch_mutation(&mut self, source: &str, args: &[Value]) -> Result<Value, DataError> {
        if source == "selectChat" {
            let chat_id = arg_str(args, 0, source)?.trim();
            self.selected_conversation_id = if chat_id.is_empty() {
                None
            } else {
                Some(chat_id.to_owned())
            };
            self.push_poll_target();
            self.native.changed(TOPIC_WORKSPACE);
            return Ok(ok_ack());
        }
        if source == "searchMemory" {
            self.memory_query = arg_str(args, 0, source)?.to_owned();
            self.push_poll_target();
            self.native.changed(TOPIC_WORKSPACE);
            return Ok(ok_ack());
        }
        if source == "captureFeedbackScreenshot" {
            let root = feedback::resolve_feedback_root();
            return match feedback::capture_screenshot(&root) {
                Ok(cap) => {
                    self.feedback_attachments.push(cap);
                    self.native.changed(TOPIC_WORKSPACE);
                    Ok(ok_ack())
                }
                Err(err) => Ok(err_ack(err)),
            };
        }
        if source == "removeFeedbackScreenshot" {
            let path = arg_str(args, 0, source)?;
            let root = feedback::resolve_feedback_root();
            return match feedback::remove_capture(&root, path) {
                Ok(()) => {
                    self.feedback_attachments.retain(|a| a.path != path);
                    self.native.changed(TOPIC_WORKSPACE);
                    Ok(ok_ack())
                }
                Err(err) => Ok(err_ack(err)),
            };
        }
        if source == "submitFeedback" {
            let project_id = arg_str(args, 0, source)?;
            let owner_id = arg_str(args, 1, source)?;
            let message = arg_str(args, 2, source)?;
            let root = feedback::resolve_feedback_root();
            let count = self.feedback_attachments.len();
            return match feedback::save_feedback_bundle(
                &root,
                project_id,
                owner_id,
                message,
                &self.feedback_attachments,
            ) {
                Ok(saved) => {
                    self.feedback_attachments.clear();
                    self.native.changed(TOPIC_WORKSPACE);
                    Ok(ok_verify(format!(
                        "Saved {} ({count} screenshot(s)) · {}",
                        saved.feedback_id, saved.path
                    )))
                }
                Err(err) => Ok(err_verify(err)),
            };
        }

        let Some(endpoint) = self.current_endpoint() else {
            return Ok(error_for_source(source, "Core endpoint is not configured"));
        };
        self.dispatch_mutation_to(&endpoint, source, args)
    }

    fn dispatch_mutation_to(
        &mut self,
        endpoint: &str,
        source: &str,
        args: &[Value],
    ) -> Result<Value, DataError> {
        match source {
            "selectProject" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let owner_socket = arg_str(args, 1, source)?;
                let target_endpoint = if !owner_socket.is_empty()
                    && owner_socket != endpoint
                    && is_core_reachable(owner_socket)
                {
                    owner_socket.to_owned()
                } else {
                    endpoint.to_owned()
                };
                match rpc::send_request(
                    &target_endpoint,
                    &C1Request::ProjectSelect {
                        project_id: project_id.clone(),
                    },
                ) {
                    Ok(C1Response::Ok { .. }) => {
                        self.active_endpoint = Some(target_endpoint);
                        self.selected_project_id = Some(project_id);
                        self.selected_conversation_id = None;
                        self.memory_query.clear();
                        self.clear_project_local_caches();
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(ok_ack());
                    }
                    Ok(C1Response::ProjectMoved {
                        moved_to, message, ..
                    }) => {
                        let mut visited = std::collections::BTreeSet::new();
                        visited.insert(target_endpoint.clone());
                        if let c1_proto::client_routing::RedirectDecision::Follow {
                            endpoint: next_socket,
                            ..
                        } = self.endpoint_router.decide_redirect(
                            &project_id,
                            &target_endpoint,
                            &moved_to,
                            &mut visited,
                            is_core_reachable,
                        ) {
                            let _ = rpc::send_request(
                                &next_socket,
                                &C1Request::ProjectSelect {
                                    project_id: project_id.clone(),
                                },
                            );
                            self.active_endpoint = Some(next_socket);
                            self.selected_project_id = Some(project_id);
                            self.selected_conversation_id = None;
                            self.memory_query.clear();
                            self.clear_project_local_caches();
                            self.push_poll_target();
                            self.native.changed(TOPIC_WORKSPACE);
                            return Ok(ok_ack());
                        }
                        self.selected_project_id = Some(project_id);
                        self.selected_conversation_id = None;
                        self.clear_project_local_caches();
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(err_ack(message));
                    }
                    Ok(C1Response::Error { message, .. }) => return Ok(err_ack(message)),
                    Ok(_) => {
                        self.selected_project_id = Some(project_id);
                        self.selected_conversation_id = None;
                        self.clear_project_local_caches();
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(ok_ack());
                    }
                    Err(err) => return Ok(err_ack(err)),
                }
            }
            "switchCore" => {
                let target_endpoint = arg_str(args, 0, source)?;
                let project_id = arg_str(args, 1, source)?.to_owned();
                if !is_core_reachable(target_endpoint) {
                    return Ok(err_ack(format!(
                        "Destination Core at {target_endpoint} is unreachable"
                    )));
                }
                let _ = rpc::send_request(
                    target_endpoint,
                    &C1Request::ProjectSelect {
                        project_id: project_id.clone(),
                    },
                );
                self.active_endpoint = Some(target_endpoint.to_owned());
                self.selected_project_id = Some(project_id);
                self.selected_conversation_id = None;
                self.clear_project_local_caches();
                self.push_poll_target();
                self.native.changed(TOPIC_WORKSPACE);
                return Ok(ok_ack());
            }
            "moveProject" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let target_socket = arg_str(args, 2, source)?.to_owned();
                let req = Self::build_move_project_request(args)?;
                let resp = rpc::send_request(endpoint, &req);
                let (val, moved_ok) = self.apply_move_project_response(&resp);
                if moved_ok {
                    if is_core_reachable(&target_socket) {
                        self.active_endpoint = Some(target_socket);
                    }
                    self.selected_project_id = Some(project_id);
                    self.clear_project_local_caches();
                    self.push_poll_target();
                }
                self.native.changed(TOPIC_WORKSPACE);
                return Ok(val);
            }
            "upsertMcpServer" => {
                if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                    prev.cancel();
                }
                let req = match Self::build_mcp_upsert_request(args)? {
                    Ok(r) => r,
                    Err(msg) => return Ok(err_ack(msg)),
                };
                let resp = rpc::send_request(endpoint, &req);
                return Ok(self.apply_standard_rpc_response(source, resp));
            }
            "deleteMcpServer" | "deleteMcpSecret" => {
                if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                    prev.cancel();
                }
                let req = self.build_standard_rpc_request(source, args, None, None)?;
                let resp = rpc::send_request(endpoint, &req);
                return Ok(self.apply_standard_rpc_response(source, resp));
            }
            "toggleMcpServer" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let server_id = arg_str(args, 1, source)?.trim().to_lowercase();
                let enabled = arg_bool(args, 2, source)?;
                let list_resp = rpc::send_request(
                    endpoint,
                    &C1Request::McpList {
                        project_id: project_id.clone(),
                    },
                );
                let existing = match list_resp {
                    Ok(C1Response::McpListOk { servers }) => servers
                        .into_iter()
                        .find(|s| s.server_id == server_id),
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => {
                        return Ok(err_ack(message));
                    }
                    Err(err) => return Ok(err_ack(err)),
                    _ => None,
                };
                let Some(s) = existing else {
                    return Ok(err_ack(format!("MCP server {server_id} not found")));
                };
                let req = C1Request::McpUpsert {
                    project_id,
                    server_id: s.server_id,
                    name: s.name,
                    enabled,
                    transport: s.transport,
                    url: s.url,
                    headers: s.headers,
                    allow_private_network: Some(s.allow_private_network),
                    auth_mode: Some(s.auth_mode),
                    oauth_client_id: s.oauth_client_id,
                    oauth_client_metadata_url: s.oauth_client_metadata_url,
                    oauth_scopes: s.oauth_scopes,
                    command: s.command,
                    args: s.args,
                    cwd: s.cwd,
                    env: s.env,
                    allowed_hosts: s.allowed_hosts,
                    sandbox: Some(s.sandbox),
                };
                let resp = rpc::send_request(endpoint, &req);
                return Ok(self.apply_standard_rpc_response(source, resp));
            }
            "syncMcpServer" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let server_id = arg_str(args, 1, source)?.trim().to_lowercase();
                let acknowledge = arg_bool(args, 2, source)?;
                let req = C1Request::McpSync {
                    project_id,
                    server_id,
                    acknowledge_schema_change: Some(acknowledge),
                };
                let resp = rpc::send_request(endpoint, &req);
                self.native.changed(TOPIC_WORKSPACE);
                return Ok(self
                    .map_special_rpc_response(source, &resp)
                    .unwrap_or_else(|| err_mcp_sync("Unexpected response from Core")));
            }
            "setMcpSecret" => {
                let req = match Self::build_mcp_set_secret_request(args)? {
                    Ok(r) => r,
                    Err(msg) => return Ok(err_ack(msg)),
                };
                let resp = rpc::send_request(endpoint, &req);
                return Ok(self.apply_standard_rpc_response(source, resp));
            }
            "searchMcpCatalog" => {
                let key = parse_mcp_catalog_query_key(args)?;
                self.mcp_catalog_last_query = Some(key.clone());
                let req = C1Request::McpCatalogSearch {
                    project_id: key.0.clone(),
                    query: key.1.clone(),
                    server_id: if key.2.is_empty() {
                        None
                    } else {
                        Some(key.2.clone())
                    },
                    limit: Some(25),
                };
                let resp = rpc::send_request(endpoint, &req);
                let out = self.apply_mcp_catalog_search_response(&key, &resp);
                self.native.changed(TOPIC_WORKSPACE);
                return Ok(out);
            }
            "toggleModule" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let module_id = arg_str(args, 1, source)?.to_owned();
                let enabled = arg_bool(args, 2, source)?;
                let status = rpc::send_request(
                    endpoint,
                    &C1Request::ProjectStatus {
                        project_id: project_id.clone(),
                        conversation_id: None,
                        memory_query: None,
                    },
                );
                let existing = match status {
                    Ok(C1Response::ProjectStatusOk(p)) => p
                        .modules
                        .into_iter()
                        .find(|m| m.module_id == module_id),
                    _ => None,
                };
                let Some(m) = existing else {
                    return Ok(err_ack(format!("Module {module_id} not found")));
                };
                let req = C1Request::ModulesUpsert {
                    project_id,
                    module_id: m.module_id,
                    name: m.name,
                    enabled,
                    prompt_section: m.prompt_section,
                    tools: m.tools,
                    hooks: m.hooks,
                };
                return match rpc::send_request(endpoint, &req) {
                    Ok(C1Response::Ok { .. }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(ok_ack())
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_ack(message)),
                    Ok(_) => Ok(ok_ack()),
                    Err(err) => Ok(err_ack(err)),
                };
            }
            "openRecoveryItem" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let owner_socket = arg_str(args, 1, source)?;
                let conversation_id = arg_str(args, 2, source)?.trim().to_owned();
                let target_endpoint = if !owner_socket.is_empty()
                    && owner_socket != endpoint
                    && is_core_reachable(owner_socket)
                {
                    owner_socket.to_owned()
                } else {
                    endpoint.to_owned()
                };
                match rpc::send_request(
                    &target_endpoint,
                    &C1Request::ProjectSelect {
                        project_id: project_id.clone(),
                    },
                ) {
                    Ok(C1Response::Ok { .. }) => {
                        self.active_endpoint = Some(target_endpoint);
                        self.selected_project_id = Some(project_id);
                        self.selected_conversation_id = if conversation_id.is_empty() {
                            None
                        } else {
                            Some(conversation_id)
                        };
                        self.memory_query.clear();
                        self.clear_project_local_caches();
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(ok_ack());
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => return Ok(err_ack(message)),
                    Ok(_) => {
                        self.active_endpoint = Some(target_endpoint);
                        self.selected_project_id = Some(project_id);
                        self.selected_conversation_id = if conversation_id.is_empty() {
                            None
                        } else {
                            Some(conversation_id)
                        };
                        self.memory_query.clear();
                        self.clear_project_local_caches();
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(ok_ack());
                    }
                    Err(err) => return Ok(err_ack(err)),
                }
            }
            "explainPassage" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let passage = arg_str(args, 1, source)?.to_owned();
                let (local_time_iso, timezone) = supervisor::current_local_time_and_tz();
                let req = C1Request::ChatExplain {
                    project_id,
                    conversation_id: self.selected_conversation_id.clone(),
                    passage,
                    local_time_iso,
                    timezone,
                };
                return match rpc::send_request(endpoint, &req) {
                    Ok(C1Response::ChatExplainOk {
                        explanation,
                        model_label,
                        learned_preference,
                        ..
                    }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(ExplainReply {
                            ok: true,
                            error: String::new(),
                            explanation,
                            model_label,
                            learned_label: learned_preference.map(|p| p.label).unwrap_or_default(),
                        }
                        .to_value())
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_explain(message)),
                    Ok(_) => Ok(err_explain("Unexpected response from Core")),
                    Err(err) => Ok(err_explain(err)),
                };
            }
            "startOAuth" => {
                let provider_id = arg_str(args, 0, source)?.to_owned();
                if let Some(prev) = self.active_llm_oauth_loopback.take() {
                    prev.cancel();
                }
                let use_loopback = std::env::var("C1_NO_LOOPBACK").ok().as_deref() != Some("1");
                let bound_listener = if use_loopback {
                    match provider_id.as_str() {
                        "google-gemini-cli" | "google-antigravity" => {
                            OAuthLoopbackListener::bind("/oauth2callback", None).ok()
                        }
                        "openai-codex" => {
                            OAuthLoopbackListener::bind_localhost("/auth/callback", Some(1455)).ok()
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let redirect_uri = bound_listener.as_ref().map(OAuthLoopbackListener::redirect_uri);
                return match rpc::send_request(
                    endpoint,
                    &C1Request::AuthOAuthStart {
                        provider_id,
                        redirect_uri,
                    },
                ) {
                    Ok(C1Response::AuthOAuthOk { flow }) => {
                        if let Some(listener) = bound_listener {
                            if flow.status == "pending" {
                                if let Some(ref auth_url) = flow.auth_url {
                                    if let Some(expected_state) =
                                        extract_query_param_from_url(auth_url, "state")
                                    {
                                        if let Ok(handle) = listener
                                            .start(expected_state, Duration::from_secs(300))
                                        {
                                            self.active_llm_oauth_loopback =
                                                Some(handle.cancel_handle());
                                            let ep_owned = endpoint.to_owned();
                                            let flow_id_owned = flow.flow_id.clone();
                                            let native_notify = self.native.clone();
                                            let done_tx = self.ensure_oauth_loopback_done_tx();
                                            let _ = std::thread::Builder::new()
                                                .name("c1-llm-oauth-finish".to_owned())
                                                .spawn(move || match handle.wait() {
                                                    Ok(cb) => {
                                                        let err = match rpc::send_request(
                                                            &ep_owned,
                                                            &C1Request::AuthOAuthSubmit {
                                                                flow_id: flow_id_owned.clone(),
                                                                response: cb.callback_url,
                                                            },
                                                        ) {
                                                            Ok(C1Response::AuthOAuthOk { flow }) => {
                                                                flow.error
                                                            }
                                                            Ok(C1Response::Error {
                                                                message, ..
                                                            }) => Some(message),
                                                            Ok(_) => Some(
                                                                "Unexpected response from Core"
                                                                    .to_owned(),
                                                            ),
                                                            Err(err) => Some(err),
                                                        };
                                                        let _ = done_tx.send((
                                                            OAuthLoopbackKind::Llm,
                                                            flow_id_owned,
                                                            err,
                                                        ));
                                                        native_notify.changed(TOPIC_WORKSPACE);
                                                    }
                                                    Err(err)
                                                        if err
                                                            .to_ascii_lowercase()
                                                            .contains("cancel") => {}
                                                    Err(err) => {
                                                        let _ = done_tx.send((
                                                            OAuthLoopbackKind::Llm,
                                                            flow_id_owned,
                                                            Some(err),
                                                        ));
                                                        native_notify.changed(TOPIC_WORKSPACE);
                                                    }
                                                });
                                        }
                                    }
                                }
                            }
                        }
                        if !cfg!(test) && std::env::var("C1_NO_BROWSER").ok().as_deref() != Some("1") {
                            if let Some(ref url) = flow.auth_url {
                                let _ = supervisor::open_https_url(url);
                            }
                        }
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(oauth_reply_from_view(flow))
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_oauth(message)),
                    Ok(_) => Ok(err_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_oauth(err)),
                };
            }
            "pollOAuth" => {
                let flow_id = arg_str(args, 0, source)?.to_owned();
                return match rpc::send_request(endpoint, &C1Request::AuthOAuthStatus { flow_id }) {
                    Ok(C1Response::AuthOAuthOk { flow }) => {
                        if flow.status != "pending" {
                            if let Some(prev) = self.active_llm_oauth_loopback.take() {
                                prev.cancel();
                            }
                        }
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(oauth_reply_from_view(flow))
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_oauth(message)),
                    Ok(_) => Ok(err_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_oauth(err)),
                };
            }
            "submitOAuthCode" => {
                let flow_id = arg_str(args, 0, source)?.to_owned();
                let response = arg_str(args, 1, source)?.to_owned();
                if let Some(prev) = self.active_llm_oauth_loopback.take() {
                    prev.cancel();
                }
                return match rpc::send_request(
                    endpoint,
                    &C1Request::AuthOAuthSubmit { flow_id, response },
                ) {
                    Ok(C1Response::AuthOAuthOk { flow }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(oauth_reply_from_view(flow))
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_oauth(message)),
                    Ok(_) => Ok(err_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_oauth(err)),
                };
            }
            "cancelOAuth" => {
                let flow_id = arg_str(args, 0, source)?.to_owned();
                if let Some(prev) = self.active_llm_oauth_loopback.take() {
                    prev.cancel();
                }
                return match rpc::send_request(endpoint, &C1Request::AuthOAuthCancel { flow_id }) {
                    Ok(C1Response::AuthOAuthOk { flow }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(oauth_reply_from_view(flow))
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_oauth(message)),
                    Ok(_) => Ok(err_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_oauth(err)),
                };
            }
            "discoverMcpAuth" => {
                let url = arg_str(args, 0, source)?.trim().to_owned();
                let allow_private_network = arg_bool(args, 1, source)?;
                return match rpc::send_request(
                    endpoint,
                    &C1Request::McpDiscoverAuth {
                        url,
                        allow_private_network: Some(allow_private_network),
                    },
                ) {
                    Ok(C1Response::McpDiscoverAuthOk { discovery }) => {
                        Ok(mcp_discover_auth_reply_from_view(discovery))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => {
                        Ok(err_mcp_discover_auth(message))
                    }
                    Ok(_) => Ok(err_mcp_discover_auth("Unexpected response from Core")),
                    Err(err) => Ok(err_mcp_discover_auth(err)),
                };
            }
            "startMcpOAuth" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let server_id = arg_str(args, 1, source)?.trim().to_lowercase();
                if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                    prev.cancel();
                }
                let use_loopback = std::env::var("C1_NO_LOOPBACK").ok().as_deref() != Some("1");
                let bound_listener = if use_loopback {
                    OAuthLoopbackListener::bind("/oauth/callback", None).ok()
                } else {
                    None
                };
                let redirect_uri = bound_listener.as_ref().map(OAuthLoopbackListener::redirect_uri);
                return match rpc::send_request(
                    endpoint,
                    &C1Request::McpOAuthStart {
                        project_id: project_id.clone(),
                        server_id,
                        redirect_uri,
                        extra_scopes: Vec::new(),
                    },
                ) {
                    Ok(C1Response::McpOAuthOk { flow, .. }) => {
                        let flow = *flow;
                        if let Some(listener) = bound_listener {
                            if flow.status == "pending" {
                                if let Some(ref auth_url) = flow.auth_url {
                                    if let Some(expected_state) =
                                        extract_query_param_from_url(auth_url, "state")
                                    {
                                        if let Ok(handle) = listener
                                            .start(expected_state, Duration::from_secs(300))
                                        {
                                            self.active_mcp_oauth_loopback =
                                                Some(handle.cancel_handle());
                                            let ep_owned = endpoint.to_owned();
                                            let pid_owned = project_id;
                                            let flow_id_owned = flow.flow_id.clone();
                                            let native_notify = self.native.clone();
                                            let done_tx = self.ensure_oauth_loopback_done_tx();
                                            let _ = std::thread::Builder::new()
                                                .name("c1-mcp-oauth-finish".to_owned())
                                                .spawn(move || match handle.wait() {
                                                    Ok(cb) => {
                                                        let err = match rpc::send_request(
                                                            &ep_owned,
                                                            &C1Request::McpOAuthSubmit {
                                                                project_id: pid_owned,
                                                                flow_id: flow_id_owned.clone(),
                                                                callback_url: cb.callback_url,
                                                            },
                                                        ) {
                                                            Ok(C1Response::McpOAuthOk {
                                                                flow, ..
                                                            }) => flow.error,
                                                            Ok(C1Response::Error {
                                                                message, ..
                                                            })
                                                            | Ok(C1Response::ProjectMoved {
                                                                message,
                                                                ..
                                                            }) => Some(message),
                                                            Ok(_) => Some(
                                                                "Unexpected response from Core"
                                                                    .to_owned(),
                                                            ),
                                                            Err(err) => Some(err),
                                                        };
                                                        let _ = done_tx.send((
                                                            OAuthLoopbackKind::Mcp,
                                                            flow_id_owned,
                                                            err,
                                                        ));
                                                        native_notify.changed(TOPIC_WORKSPACE);
                                                    }
                                                    Err(err)
                                                        if err
                                                            .to_ascii_lowercase()
                                                            .contains("cancel") => {}
                                                    Err(err) => {
                                                        let _ = done_tx.send((
                                                            OAuthLoopbackKind::Mcp,
                                                            flow_id_owned,
                                                            Some(err),
                                                        ));
                                                        native_notify.changed(TOPIC_WORKSPACE);
                                                    }
                                                });
                                        }
                                    }
                                }
                            }
                        }
                        if !cfg!(test) && std::env::var("C1_NO_BROWSER").ok().as_deref() != Some("1") {
                            if let Some(ref url) = flow.auth_url {
                                let _ = supervisor::open_oauth_url(url, true);
                            }
                        }
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(mcp_oauth_reply_from_view(flow))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_mcp_oauth(message)),
                    Ok(_) => Ok(err_mcp_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_mcp_oauth(err)),
                };
            }
            "pollMcpOAuth" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let flow_id = arg_str(args, 1, source)?.to_owned();
                return match rpc::send_request(
                    endpoint,
                    &C1Request::McpOAuthStatus {
                        project_id,
                        flow_id,
                    },
                ) {
                    Ok(C1Response::McpOAuthOk { flow, .. }) => {
                        let flow = *flow;
                        if flow.status != "pending" {
                            if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                                prev.cancel();
                            }
                        }
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(mcp_oauth_reply_from_view(flow))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_mcp_oauth(message)),
                    Ok(_) => Ok(err_mcp_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_mcp_oauth(err)),
                };
            }
            "submitMcpOAuth" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let flow_id = arg_str(args, 1, source)?.to_owned();
                let callback_url = arg_str(args, 2, source)?.to_owned();
                if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                    prev.cancel();
                }
                return match rpc::send_request(
                    endpoint,
                    &C1Request::McpOAuthSubmit {
                        project_id,
                        flow_id,
                        callback_url,
                    },
                ) {
                    Ok(C1Response::McpOAuthOk { flow, .. }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(mcp_oauth_reply_from_view(*flow))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_mcp_oauth(message)),
                    Ok(_) => Ok(err_mcp_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_mcp_oauth(err)),
                };
            }
            "cancelMcpOAuth" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let flow_id = arg_str(args, 1, source)?.to_owned();
                if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                    prev.cancel();
                }
                return match rpc::send_request(
                    endpoint,
                    &C1Request::McpOAuthCancel {
                        project_id,
                        flow_id,
                    },
                ) {
                    Ok(C1Response::McpOAuthOk { flow, .. }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(mcp_oauth_reply_from_view(*flow))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_mcp_oauth(message)),
                    Ok(_) => Ok(err_mcp_oauth("Unexpected response from Core")),
                    Err(err) => Ok(err_mcp_oauth(err)),
                };
            }
            "disconnectMcpOAuth" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let server_id = arg_str(args, 1, source)?.trim().to_lowercase();
                if let Some(prev) = self.active_mcp_oauth_loopback.take() {
                    prev.cancel();
                }
                let resp = rpc::send_request(
                    endpoint,
                    &C1Request::McpOAuthDisconnect {
                        project_id,
                        server_id,
                        confirmed: true,
                    },
                );
                return Ok(self.apply_standard_rpc_response(source, resp));
            }
            "openOAuthUrl" => {
                let url = arg_str(args, 0, source)?;
                return match supervisor::open_oauth_url(url, true) {
                    Ok(()) => Ok(ok_ack()),
                    Err(err) => Ok(err_ack(err)),
                };
            }
            "scanGlossary" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                return match rpc::send_request(endpoint, &C1Request::GlossaryScan { project_id }) {
                    Ok(C1Response::GlossaryScanOk {
                        candidates,
                        existing_file_found,
                        ..
                    }) => {
                        let new_count = candidates.iter().filter(|c| c.status == "new").count();
                        let disputed_count =
                            candidates.iter().filter(|c| c.status == "disputed").count();
                        let total = candidates.len();
                        self.glossary_candidates = candidates
                            .into_iter()
                            .map(|c| GlossaryCandidateRow {
                                term: c.term,
                                definition: c.definition,
                                source: c.source,
                                status: c.status,
                            })
                            .collect();
                        self.native.changed(TOPIC_WORKSPACE);
                        let file_note = if existing_file_found {
                            "GLOSSARY.md found"
                        } else {
                            "no GLOSSARY.md yet"
                        };
                        Ok(ok_verify(format!(
                            "{total} term(s): {new_count} new, {disputed_count} disputed ({file_note})"
                        )))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            "syncGlossaryFile" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                return match rpc::send_request(
                    endpoint,
                    &C1Request::GlossarySyncFile {
                        project_id,
                        path: None,
                        confirmed: true,
                    },
                ) {
                    Ok(C1Response::GlossarySyncFileOk {
                        path,
                        term_count,
                        bytes_written,
                    }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(ok_verify(format!(
                            "Wrote {path} ({term_count} term(s), {})",
                            format_bytes(bytes_written)
                        )))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            "verifyHost" => {
                let host_id = arg_str(args, 0, source)?.to_owned();
                let kind = arg_str(args, 1, source)?.to_owned();
                let target_ep = arg_str(args, 2, source)?.to_owned();
                return match rpc::send_request(
                    endpoint,
                    &C1Request::HostsVerify {
                        host_id: Some(host_id),
                        kind,
                        endpoint: target_ep,
                    },
                ) {
                    Ok(C1Response::HostsVerifyOk { result }) => {
                        if result.ok {
                            let id = result.identity.unwrap_or(result.host_id);
                            let ws = result
                                .workspace_root
                                .map(|w| format!(" · {w}"))
                                .unwrap_or_default();
                            Ok(ok_verify(format!(
                                "Verified {id} ({} ms){ws}",
                                result.latency_ms
                            )))
                        } else {
                            Ok(err_verify(
                                result
                                    .error
                                    .unwrap_or_else(|| "Verification failed".to_owned()),
                            ))
                        }
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            "createProjectBackup" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                return match rpc::send_request(endpoint, &C1Request::ProjectBackup { project_id }) {
                    Ok(C1Response::ProjectBackupOk { backup }) => {
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(ok_verify(format!(
                            "Backed up {} ({}, sha256 {}…)",
                            backup.backup_id,
                            format_bytes(backup.size_bytes),
                            backup.sha256.chars().take(12).collect::<String>()
                        )))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            "verifyProjectBackup" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let backup_id = arg_str(args, 1, source)?.to_owned();
                return match rpc::send_request(
                    endpoint,
                    &C1Request::ProjectVerifyBackup {
                        project_id,
                        backup_id,
                    },
                ) {
                    Ok(C1Response::ProjectVerifyBackupOk { valid, detail, .. }) => {
                        if valid {
                            Ok(ok_verify(detail))
                        } else {
                            Ok(err_verify(detail))
                        }
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            "restoreProjectBackup" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let backup_id = arg_str(args, 1, source)?.to_owned();
                return match rpc::send_request(
                    endpoint,
                    &C1Request::ProjectRestoreBackup {
                        project_id,
                        backup_id,
                        confirmed: true,
                    },
                ) {
                    Ok(C1Response::ProjectRestoreBackupOk {
                        backup_id,
                        safety_backup_id,
                        new_epoch,
                    }) => {
                        self.glossary_candidates.clear();
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(ok_verify(format!(
                            "Restored {backup_id} at e{new_epoch} (safety backup: {safety_backup_id})"
                        )))
                    }
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            "exportModule" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let module_id = arg_str(args, 1, source)?.to_owned();
                return match rpc::send_request(
                    endpoint,
                    &C1Request::ModulesExport {
                        project_id,
                        module_id,
                    },
                ) {
                    Ok(C1Response::ModulesExportOk { deep_link, .. }) => Ok(ok_verify(deep_link)),
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            "previewModuleImport" => {
                let input = arg_str(args, 0, source)?.to_owned();
                return match rpc::send_request(endpoint, &C1Request::ModulesPreviewImport { input })
                {
                    Ok(C1Response::ModulesPreviewImportOk { preview }) => {
                        let caps = preview
                            .capabilities
                            .iter()
                            .map(|c| format!("• {c}"))
                            .collect::<Vec<_>>()
                            .join("\n");
                        Ok(ok_verify(format!(
                            "{} ({}) — {} tool(s), {} hook(s)\n{caps}",
                            preview.name,
                            preview.module_id,
                            preview.tool_count,
                            preview.hook_count
                        )))
                    }
                    Ok(C1Response::Error { message, .. }) => Ok(err_verify(message)),
                    Ok(_) => Ok(err_verify("Unexpected response from Core")),
                    Err(err) => Ok(err_verify(err)),
                };
            }
            _ => {}
        }

        let (local_time_iso, timezone) = if source == "submitMessage" {
            supervisor::current_local_time_and_tz()
        } else {
            (None, None)
        };
        let req = self.build_standard_rpc_request(source, args, local_time_iso, timezone)?;
        let resp = rpc::send_request(endpoint, &req);
        if let Some(special) = self.map_special_rpc_response(source, &resp) {
            self.native.changed(TOPIC_WORKSPACE);
            return Ok(special);
        }
        Ok(self.apply_standard_rpc_response(source, resp))
    }
}

impl DataSource for C1Client {
    fn grants(&self) -> &str {
        #[cfg(target_arch = "wasm32")]
        {
            web::web_grants()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            "fs.read doc:/"
        }
    }

    fn query(&mut self, source: &str, _args: &[Value]) -> Result<Value, DataError> {
        match source {
            "loadWorkspace" => Ok(empty_snapshot().to_value()),
            "watchEvents" => Ok(web::live_event_value(0)),
            "loadStagedAttachments" => Ok(Value::list(Vec::new())),
            _ => Err(DataError::Unavailable(format!(
                "{source} is unavailable during build-time bake"
            ))),
        }
    }

    fn answer(
        &mut self,
        #[allow(unused_variables)] store: &mut Store,
        source: &str,
        args: &[Value],
    ) -> Result<Answer, DataError> {
        match source {
            "loadStagedAttachments" => {
                return Ok(Answer::Now(attachments::list_rows_value(
                    &self.staged_attachments,
                )));
            }
            "stageDroppedFiles" => {
                return Ok(attachments::start_stage_dropped_files(
                    &mut self.drop_stage,
                    &self.staged_attachments,
                    args,
                ));
            }
            "removeStagedAttachment" => {
                let id = arg_str(args, 0, source)?;
                self.staged_attachments.retain(|a| a.id != id);
                return Ok(Answer::Now(ok_ack()));
            }
            _ => {}
        }
        #[cfg(target_arch = "wasm32")]
        {
            web::answer_web(self, source, args)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if source == "watchEvents" {
                return Ok(Answer::Now(web::live_event_value(0)));
            }
            if source == "pairWeb" || source == "logoutWeb" {
                return Ok(Answer::Now(ok_ack()));
            }
            if source == "loadWorkspace" {
                store.observe_topic(TOPIC_WORKSPACE);
                self.ensure_poller();
                let snapshot = self.fetch_workspace_following_redirects();
                return Ok(Answer::Now(snapshot.to_value()));
            }
            self.dispatch_mutation(source, args).map(Answer::Now)
        }
    }

    fn parse(
        &mut self,
        #[allow(unused_variables)] _store: &mut Store,
        source: &str,
        #[allow(unused_variables)] args: &[Value],
        outcome: Outcome,
    ) -> Result<Answer, DataError> {
        if source == "stageDroppedFiles" {
            return Ok(attachments::handle_stage_outcome(
                &mut self.drop_stage,
                &mut self.staged_attachments,
                &mut self.attachment_seq,
                outcome,
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            web::parse_web(self, source, args, outcome)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Err(DataError::Unavailable(format!(
                "unexpected async outcome for native source {source}"
            )))
        }
    }

    fn native(&self) -> Option<Native> {
        Some(self.native.clone())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use std::io::{BufRead, BufReader, Write};
    #[cfg(not(target_arch = "wasm32"))]
    use std::os::unix::net::UnixListener;

    #[test]
    fn bake_query_matches_contract_workspace_shape() {
        let mut client = C1Client::default();
        let val = client.query("loadWorkspace", &[]).unwrap();
        let decoded = WorkspaceSnapshot::from_value(&val).unwrap();
        assert!(!decoded.connected);
        assert_eq!(decoded.project_name, "C1");
        assert!(decoded.read_only);
        let ev = client.query("watchEvents", &[]).unwrap();
        let live = shapes::LiveEvent::from_value(&ev).unwrap();
        assert_eq!(live.seq, 0.0);
    }

    #[test]
    fn web_state_machine_handles_origin_auth_batch_and_sse_events() {
        use exact_runner::{Message, Outcome, Response};

        let mut client = C1Client::default();
        // 1. Cold boot asks for same-origin bootstrap asset.
        let Answer::Later(req1) = web::answer_web(&mut client, "loadWorkspace", &[]).unwrap()
        else {
            panic!("expected origin fetch");
        };
        assert_eq!(req1.url, "/assets/c1-origin.json");

        // 2. Origin returned -> asks /api/session.
        let Answer::Later(req2) = web::parse_web(
            &mut client,
            "loadWorkspace",
            &[],
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"origin":"http://127.0.0.1:4310"}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected session fetch");
        };
        assert_eq!(req2.url, "http://127.0.0.1:4310/api/session");

        // 3. Unauthenticated session -> needs_auth snapshot.
        let Answer::Now(val3) = web::parse_web(
            &mut client,
            "loadWorkspace",
            &[],
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"authenticated":false,"csrfToken":""}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected needs_auth snapshot");
        };
        let snap3 = WorkspaceSnapshot::from_value(&val3).unwrap();
        assert!(snap3.needs_auth);
        assert!(snap3.is_web);
        assert!(!snap3.can_capture_screen);

        // 4. Pairing stores CSRF in memory only and returns ok_ack.
        let Answer::Later(pair_req) =
            web::answer_web(&mut client, "pairWeb", &[Value::str("secret-token-123456")]).unwrap()
        else {
            panic!("expected pair POST");
        };
        assert_eq!(pair_req.url, "http://127.0.0.1:4310/api/session/pair");
        let Answer::Now(pair_val) = web::parse_web(
            &mut client,
            "pairWeb",
            &[Value::str("secret-token-123456")],
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"ok":true,"csrfToken":"csrf-abc-999"}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected pair ack");
        };
        assert!(Ack::from_value(&pair_val).unwrap().ok);

        // 5. Next loadWorkspace sends single /api/rpc/batch with X-C1-CSRF.
        let Answer::Later(batch_req) = web::answer_web(&mut client, "loadWorkspace", &[]).unwrap()
        else {
            panic!("expected batch POST");
        };
        assert_eq!(batch_req.url, "http://127.0.0.1:4310/api/rpc/batch");
        assert!(batch_req
            .headers
            .iter()
            .any(|(k, v)| k == "x-c1-csrf" && v == "csrf-abc-999"));

        // 6. SSE event stream bumps LiveEvent.seq cleanly.
        let Answer::Later(ev_req) =
            web::answer_web(&mut client, "watchEvents", &[Value::Number(1.0)]).unwrap()
        else {
            panic!("expected SSE stream request");
        };
        assert!(ev_req.stream);
        assert_eq!(ev_req.url, "http://127.0.0.1:4310/api/events");
        let Answer::Now(ev_val) = web::parse_web(
            &mut client,
            "watchEvents",
            &[Value::Number(1.0)],
            Outcome::Message(Message {
                data: r#"{"seq":7}"#.to_owned(),
                ..Message::default()
            }),
        )
        .unwrap()
        else {
            panic!("expected live event");
        };
        assert_eq!(shapes::LiveEvent::from_value(&ev_val).unwrap().seq, 7.0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn snapshot_and_m3_mutations_roundtrip_over_unix_socket() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_str = format!("/tmp/c1-client-m3-test-{now}.sock");
        let _ = std::fs::remove_file(&sock_str);
        let listener = UnixListener::bind(&sock_str).unwrap();

        let server = std::thread::spawn(move || {
            let mut seen_types = Vec::new();
            for stream in listener.incoming().take(29) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let req_type = req["type"].as_str().unwrap().to_owned();
                seen_types.push(req_type.clone());

                let reply = match req_type.as_str() {
                    "hello" => r#"{"type":"hello.ok","ownerId":"core-mac","projectId":"proj-1","authority":{"projectId":"proj-1","state":"active","epoch":2,"ownerId":"core-mac","updatedAtMs":1000},"pid":42,"modelMode":"live"}"#,
                    "projects.list" => r#"{"type":"projects.list.ok","activeProjectId":"proj-1","projects":[{"projectId":"proj-1","name":"C1 Core","workspacePath":"/tmp/ws","ownerId":"core-mac","ownerSocket":"/tmp/c1.sock","epoch":2,"createdAtMs":900,"updatedAtMs":1000}]}"#,
                    "hosts.list" => r#"{"type":"hosts.list.ok","hosts":[{"hostId":"linux-box","name":"Linux Box","kind":"core","endpoint":"/tmp/linux.sock","updatedAtMs":1000,"writerHostId":"core-mac","deleted":false}]}"#,
                    "credentials.list" => r#"{"type":"credentials.list.ok","providers":[{"providerId":"anthropic","configured":true,"credentialType":"api_key","supportsApiKey":true,"supportsOAuth":true,"oauthLabel":"Anthropic OAuth"}]}"#,
                    "prefs.list" => r#"{"type":"prefs.list.ok","preferences":[{"key":"clarity-examples","label":"Plain language","value":"Use examples","category":"communication","updatedAtMs":1000}]}"#,
                    "recovery.summary" => r#"{"type":"recovery.summary.ok","scannedProjects":1,"items":[{"projectId":"proj-1","projectName":"C1 Core","ownerId":"core-mac","ownerSocket":"/tmp/c1.sock","conversationId":"0","chatTitle":"Main","kind":"pending_question","title":"Deploy target?","detail":"Main · awaiting answer","severity":"action"}]}"#,
                    "project.status" => r#"{"type":"project.status.ok","authority":{"projectId":"proj-1","state":"active","epoch":2,"ownerId":"core-mac","updatedAtMs":1000},"readOnly":false,"conversationId":"0","model":{"provider":"anthropic","modelId":"claude-sonnet-4-6"},"draft":"hello draft","approvals":[],"questions":[{"questionId":"q:1","callId":"c1","taskId":"7","prompt":"Deploy target?","options":["briq","local"],"allowFreeText":true,"status":"pending","createdAtMs":1000}],"jobs":[],"messages":[{"entryId":"1","role":"user","text":"hi"},{"entryId":"2","role":"assistant","text":"hello"}],"liveAssistantText":"","liveTools":[],"isIdle":true,"sleepingTasks":[],"submissions":[],"chats":[{"chatId":"0","title":"Main","createdAtMs":0},{"chatId":"1","title":"Fork A","parentChatId":"0","createdAtMs":100}],"modules":[{"moduleId":"rel","name":"Release","version":1,"enabled":true,"tools":[],"hooks":[],"updatedAtMs":100}],"memoryNodes":[{"nodeId":"m1","kind":"decision","title":"FTS5","body":"Use FTS5","tags":[],"createdAtMs":100,"updatedAtMs":100,"edges":[]}],"timeline":[{"eventId":"e1","kind":"module","source":"module:rel","title":"Installed","createdAtMs":100}],"schedules":[{"scheduleId":"s1","title":"Ping","taskId":"9","action":"timeline_event","payload":"hi","nextRunAtMs":2000,"runCount":0,"status":"active","createdAtMs":100}],"verifications":[{"verificationId":"v1","targetConversationId":"0","goal":"check","verdict":"pass","findings":"ok","modelLabel":"c1-faux/faux-1","trigger":"manual","createdAtMs":100}],"councils":[{"councilId":"c1","topic":"design","status":"completed","maxRounds":2,"participants":[],"board":[],"synthesis":"done","createdAtMs":100}]}"#,
                    "models.list" => r#"{"type":"models.list.ok","defaultModel":{"provider":"anthropic","modelId":"claude-sonnet-4-6"},"models":[{"provider":"anthropic","modelId":"claude-sonnet-4-6","name":"Claude Sonnet 4.6","configured":true}]}"#,
                    "modules.presets" => r#"{"type":"modules.presets.ok","presets":[{"presetId":"glossary-keeper","name":"Glossary Keeper","description":"Tracks terms","kind":"glossary"}]}"#,
                    "modules.install_preset" => r#"{"type":"ok","data":{"moduleId":"glossary-keeper","version":1}}"#,
                    "glossary.scan" => r#"{"type":"glossary.scan.ok","candidates":[{"term":"Core","definition":"Coordinator","source":"memory:m1","status":"new"}],"existingFileFound":false,"glossaryNodeCount":1}"#,
                    "glossary.sync_file" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"glossary.sync_file.ok","path":"GLOSSARY.md","termCount":1,"bytesWritten":64}"#
                    }
                    "hosts.verify" => r#"{"type":"hosts.verify.ok","result":{"hostId":"briq","kind":"executor","endpoint":"ssh://briq/tmp/e.sock","ok":true,"latencyMs":12,"identity":"briq-execd","workspaceRoot":"/tmp/ws"}}"#,
                    "project.set_executor" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"executor":{"mode":"custom"}}}"#
                    }
                    "project.backup" => r#"{"type":"project.backup.ok","backup":{"backupId":"bkp-1","projectId":"proj-1","epoch":2,"ownerId":"core-mac","path":"/tmp/bkp-1.sqlite","sha256":"abcdef1234567890","sizeBytes":4096,"createdAtMs":1000}}"#,
                    "project.verify_backup" => r#"{"type":"project.verify_backup.ok","backupId":"bkp-1","valid":true,"sha256Ok":true,"integrityOk":true,"detail":"Verified SHA-256 and SQLite integrity_check=ok"}"#,
                    "chat.fork" => r#"{"type":"ok","data":{"chatId":"1","title":"Fork A"}}"#,
                    "chat.merge_fork" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"parentChatId":"0"}}"#
                    }
                    "modules.upsert" => r#"{"type":"ok","data":{"moduleId":"rel","version":2}}"#,
                    "modules.delete" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"deleted":true}}"#
                    }
                    "memory.upsert" => r#"{"type":"ok","data":{"node":{"nodeId":"m2"}}}"#,
                    "memory.delete" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"deleted":true}}"#
                    }
                    "schedules.create" => r#"{"type":"ok","data":{"scheduleId":"s2"}}"#,
                    "verification.run" => r#"{"type":"ok","data":{"verificationId":"v2"}}"#,
                    "council.run" => r#"{"type":"ok","data":{"councilId":"c2"}}"#,
                    "question.answer" => r#"{"type":"ok","data":{"questionId":"q:1","answered":true}}"#,
                    "chat.explain" => r#"{"type":"chat.explain.ok","passage":"test","explanation":"Clear explanation.","modelLabel":"c1-faux/faux-1","learnedPreference":{"key":"clarity-examples","label":"Plain language","value":"Use examples","category":"communication","updatedAtMs":1001}}"#,
                    "prefs.upsert" => r#"{"type":"ok","data":{"saved":true}}"#,
                    "prefs.delete" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"deleted":true}}"#
                    }
                    _ => r#"{"type":"error","code":"unexpected","message":"unexpected"}"#,
                };
                stream.write_all(reply.as_bytes()).unwrap();
                stream.write_all(b"\n").unwrap();
            }
            seen_types
        });

        let FetchResult::Snapshot(snapshot) = fetch_workspace_once(&sock_str, None, None, None)
        else {
            return;
        };
        let roundtrip = WorkspaceSnapshot::from_value(&snapshot.to_value()).unwrap();
        assert!(roundtrip.connected);
        assert_eq!(roundtrip.chats.len(), 2);
        assert_eq!(roundtrip.modules.len(), 1);
        assert_eq!(roundtrip.memory_nodes.len(), 1);
        assert_eq!(roundtrip.timeline.len(), 1);
        assert_eq!(roundtrip.schedules.len(), 1);
        assert_eq!(roundtrip.verifications.len(), 1);
        assert_eq!(roundtrip.councils.len(), 1);
        assert_eq!(roundtrip.questions.len(), 1);
        assert_eq!(roundtrip.questions[0].options.len(), 2);
        assert_eq!(roundtrip.recovery_items.len(), 1);
        assert_eq!(roundtrip.preferences.len(), 1);
        assert!(roundtrip.providers[0].supports_o_auth);

        let mut client = C1Client::default();
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "forkChat",
                        &[
                            Value::from("proj-1"),
                            Value::from("0"),
                            Value::from("Fork A"),
                            Value::from("quoted text"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert_eq!(client.selected_conversation_id.as_deref(), Some("1"));
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "mergeFork",
                        &[Value::from("proj-1"), Value::from("1"), Value::from("summary")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert_eq!(client.selected_conversation_id.as_deref(), Some("0"));
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "upsertModule",
                        &[
                            Value::from("proj-1"),
                            Value::from("rel"),
                            Value::from("Release"),
                            Value::Bool(true),
                            Value::from(""),
                            Value::from("afterRun"),
                            Value::from(""),
                            Value::from(""),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "deleteModule",
                        &[Value::from("proj-1"), Value::from("rel")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "upsertMemory",
                        &[
                            Value::from("proj-1"),
                            Value::from("fact"),
                            Value::from("Title"),
                            Value::from("Body"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "deleteMemory",
                        &[Value::from("proj-1"), Value::from("m1")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "createSchedule",
                        &[
                            Value::from("proj-1"),
                            Value::from("Ping"),
                            Value::from("2"),
                            Value::from("timeline_event"),
                            Value::from("hello"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "runVerification",
                        &[Value::from("proj-1"), Value::from("0"), Value::from("check")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "runCouncil",
                        &[Value::from("proj-1"), Value::from("design")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "answerQuestion",
                        &[Value::from("proj-1"), Value::from("q:1"), Value::from("briq")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        let explained = ExplainReply::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "explainPassage",
                    &[Value::from("proj-1"), Value::from("test")],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(explained.ok);
        assert_eq!(explained.explanation, "Clear explanation.");
        assert_eq!(explained.learned_label, "Plain language");
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "upsertPreference",
                        &[
                            Value::from("concise"),
                            Value::from("Concise"),
                            Value::from("Be brief"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "deletePreference",
                        &[Value::from("concise")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "installPreset",
                        &[Value::from("proj-1"), Value::from("glossary-keeper")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            VerifyReply::from_value(
                &client
                    .dispatch_mutation_to(&sock_str, "scanGlossary", &[Value::from("proj-1")])
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert_eq!(client.glossary_candidates.len(), 1);
        assert!(
            VerifyReply::from_value(
                &client
                    .dispatch_mutation_to(&sock_str, "syncGlossaryFile", &[Value::from("proj-1")])
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            VerifyReply::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "verifyHost",
                        &[
                            Value::from("briq"),
                            Value::from("executor"),
                            Value::from("ssh://briq/tmp/e.sock"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "setProjectExecutor",
                        &[
                            Value::from("proj-1"),
                            Value::from("briq"),
                            Value::from("ssh://briq/tmp/e.sock"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            VerifyReply::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "createProjectBackup",
                        &[Value::from("proj-1")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            VerifyReply::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "verifyProjectBackup",
                        &[Value::from("proj-1"), Value::from("bkp-1")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 29);
        let _ = std::fs::remove_file(&sock_str);
    }

    #[test]
    fn projects_tiered_approvals_policy_rules_and_epoch_grant_requests() {
        let status_json = r#"{
            "type":"project.status.ok",
            "authority":{"projectId":"proj-1","state":"active","epoch":3,"ownerId":"core-mac","updatedAtMs":1000},
            "readOnly":false,
            "conversationId":"0",
            "draft":"",
            "approvals":[
                {
                    "callId":"c-t2",
                    "taskId":"1",
                    "toolName":"exec_job",
                    "args":{"command":"cargo test","sandbox":"workspace_write"},
                    "scopeDigest":"d-t2",
                    "epoch":3,
                    "status":"pending",
                    "tier":2,
                    "sandbox":"workspace_write",
                    "allowSensitive":false,
                    "riskReason":"Sandboxed workspace-write command (no network, no secrets)",
                    "canGrantEpoch":true,
                    "policyScopeKind":"exec_workspace_write"
                },
                {
                    "callId":"c-t3",
                    "taskId":"2",
                    "toolName":"exec_job",
                    "args":{"command":"cat .env","allowSecrets":true},
                    "scopeDigest":"d-t3",
                    "epoch":3,
                    "status":"pending",
                    "tier":3,
                    "sandbox":"workspace_write",
                    "allowSensitive":true,
                    "riskReason":"Explicitly requests workspace secret file access",
                    "canGrantEpoch":true
                }
            ],
            "policyRules":[
                {
                    "ruleId":"pol-1",
                    "scopeKind":"workspace_write_files",
                    "epoch":3,
                    "executorId":"exec-local",
                    "executorGeneration":"gen-1",
                    "workspaceRoot":"/tmp/ws",
                    "createdAtMs":1000
                }
            ],
            "questions":[],
            "jobs":[],
            "messages":[],
            "liveAssistantText":"",
            "liveTools":[],
            "isIdle":false,
            "sleepingTasks":[],
            "submissions":[]
        }"#;
        let hello_resp = C1Response::HelloOk {
            owner_id: "core-mac".to_owned(),
            project_id: "proj-1".to_owned(),
            authority: None,
            pid: 42,
            model_mode: "live".to_owned(),
        };
        let status_resp: C1Response = serde_json::from_str(status_json).unwrap();
        let snap = assemble_workspace_from_responses(
            WorkspaceBundleResponses {
                hello: Some(hello_resp),
                projects: None,
                hosts: None,
                credentials: None,
                preferences: None,
                recovery: None,
                status: Some(status_resp),
                models: None,
                presets: None,
            },
            Some("proj-1"),
        );

        assert_eq!(snap.approvals.len(), 2);
        let t2 = snap.approvals.iter().find(|a| a.call_id == "c-t2").unwrap();
        assert_eq!(t2.tier, 2.0);
        assert_eq!(t2.tier_label, "Tier 2 · workspace_write");
        assert!(t2.can_grant_epoch);

        let t3 = snap.approvals.iter().find(|a| a.call_id == "c-t3").unwrap();
        assert_eq!(t3.tier, 3.0);
        assert_eq!(t3.tier_label, "Tier 3 · workspace_write · secrets");
        assert_eq!(t3.summary, "cat .env");
        assert!(
            !t3.can_grant_epoch,
            "Client UI must never render Approve for session on Tier-3 or secret-access cards"
        );
        assert_eq!(
            summarize_args(&serde_json::json!({ "command": "ls", "cwd": ".secrets" })),
            "[cwd: .secrets] ls"
        );

        assert_eq!(snap.policy_rules.len(), 1);
        assert_eq!(snap.policy_rules[0].rule_id, "pol-1");
        assert_eq!(snap.policy_rules[0].scope_kind, "workspace_write_files");

        let mut client = C1Client::default();
        let epoch_req = client
            .build_standard_rpc_request(
                "decideApproval",
                &[
                    Value::from("proj-1"),
                    Value::from("c-t2"),
                    Value::from("approve"),
                    Value::from("d-t2"),
                    Value::from("epoch"),
                ],
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            epoch_req,
            C1Request::ApprovalDecide {
                grant_scope: Some(ref g),
                ..
            } if g == "epoch"
        ));

        let revoke_one = client
            .build_standard_rpc_request(
                "revokePolicy",
                &[Value::from("proj-1"), Value::from("pol-1")],
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            revoke_one,
            C1Request::PolicyRevoke {
                rule_id: Some(ref id),
                ..
            } if id == "pol-1"
        ));

        let revoke_all = client
            .build_standard_rpc_request(
                "revokePolicy",
                &[Value::from("proj-1"), Value::from("")],
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            revoke_all,
            C1Request::PolicyRevoke { rule_id: None, .. }
        ));
    }

    #[test]
    fn mcp_approvals_policy_rules_parsers_and_server_statuses() {
        assert_eq!(
            parse_mcp_args(r#"-y "@scope/my server" --flag="a b""#).unwrap(),
            vec!["-y", "@scope/my server", "--flag=a b"]
        );
        assert!(parse_mcp_args("\"unterminated").is_err());
        let roundtrip_args = vec![
            "-y".to_owned(),
            "hello world".to_owned(),
            "--x=\"1\"".to_owned(),
            "it's".to_owned(),
            "--expr='a b'".to_owned(),
            r"C:\tmp\it's".to_owned(),
            String::new(),
        ];
        assert_eq!(
            parse_mcp_args(&format_mcp_args(&roundtrip_args)).unwrap(),
            roundtrip_args
        );
        // Verify error_for_source returns matching contract shapes when endpoint is absent.
        let missing_move = MoveProjectReply::from_value(&error_for_source(
            "moveProject",
            "Core endpoint is not configured",
        ))
        .unwrap();
        assert!(!missing_move.ok);
        assert!(!missing_move.secrets_required);
        let missing_sync = McpSyncReply::from_value(&error_for_source(
            "syncMcpServer",
            "Core endpoint is not configured",
        ))
        .unwrap();
        assert!(!missing_sync.ok);

        let headers = parse_header_lines("X-Client: c1\n\nAccept: application/json").unwrap();
        assert_eq!(headers.get("X-Client").map(String::as_str), Some("c1"));
        assert!(parse_header_lines("InvalidHeaderLine").is_err());

        let env = parse_env_lines("LOG_LEVEL=info\nTOKEN_EXPR=a=b=c").unwrap();
        assert_eq!(env.get("TOKEN_EXPR").map(String::as_str), Some("a=b=c"));
        assert!(parse_env_lines("NO_EQUALS").is_err());

        let status_json = r#"{
            "type":"project.status.ok",
            "authority":{"projectId":"proj-1","state":"active","epoch":4,"ownerId":"core-mac","updatedAtMs":1000},
            "readOnly":false,
            "conversationId":"0",
            "draft":"",
            "approvals":[
                {
                    "callId":"c-mcp-w",
                    "taskId":"10",
                    "toolName":"mcp_invoke",
                    "args":{"server":"weather-api","tool":"createAlertRule","arguments":{"city":"Prague","threshold":30}},
                    "scopeDigest":"d-mcp-w",
                    "epoch":4,
                    "status":"pending",
                    "tier":2,
                    "allowSensitive":false,
                    "riskReason":"Non-destructive MCP write tool on weather-api",
                    "canGrantEpoch":true,
                    "policyScopeKind":"mcp_server_write",
                    "mcpServerId":"weather-api",
                    "mcpToolName":"createAlertRule"
                },
                {
                    "callId":"c-mcp-d",
                    "taskId":"11",
                    "toolName":"mcp_invoke",
                    "args":{"server":"weather-api","tool":"deleteAllAlerts","arguments":{}},
                    "scopeDigest":"d-mcp-d",
                    "epoch":4,
                    "status":"pending",
                    "tier":3,
                    "allowSensitive":false,
                    "riskReason":"Destructive MCP tool requires per-call approval",
                    "canGrantEpoch":false,
                    "mcpServerId":"weather-api",
                    "mcpToolName":"deleteAllAlerts"
                }
            ],
            "policyRules":[
                {
                    "ruleId":"pol-mcp-1",
                    "scopeKind":"mcp_server_write",
                    "epoch":4,
                    "executorId":"mcp-http",
                    "executorGeneration":"mcp-http",
                    "workspaceRoot":"/tmp/ws",
                    "mcpServerId":"weather-api",
                    "mcpCatalogDigest":"abc123",
                    "createdAtMs":1000
                }
            ],
            "mcpServers":[
                {
                    "serverId":"weather-api",
                    "name":"Weather API",
                    "enabled":true,
                    "transport":"streamable_http",
                    "url":"https://weather.example/mcp",
                    "headers":{"X-Client":"c1"},
                    "allowPrivateNetwork":false,
                    "args":[],
                    "env":{},
                    "sandbox":"read_only",
                    "hasSecret":true,
                    "hasBearerToken":true,
                    "secretHeaderNames":["X-Api-Key"],
                    "secretEnvKeys":[],
                    "authRequired":false,
                    "configDigest":"cfg1",
                    "catalogDigest":"cat2",
                    "acknowledgedCatalogDigest":"cat1",
                    "schemaChangePending":true,
                    "schemaChangedSummary":"Modified: getWeatherForecast",
                    "toolCount":3,
                    "lastSyncedAtMs":1000,
                    "createdAtMs":900,
                    "updatedAtMs":1000
                },
                {
                    "serverId":"crm-stdio",
                    "name":"CRM Local",
                    "enabled":true,
                    "transport":"stdio",
                    "headers":{},
                    "allowPrivateNetwork":false,
                    "command":"node",
                    "args":["server.mjs","--mode","ro"],
                    "env":{"LOG":"info"},
                    "sandbox":"read_only",
                    "hasSecret":true,
                    "hasBearerToken":false,
                    "secretHeaderNames":[],
                    "secretEnvKeys":["CRM_TOKEN"],
                    "authRequired":true,
                    "configDigest":"cfg2",
                    "schemaChangePending":false,
                    "toolCount":0,
                    "createdAtMs":900,
                    "updatedAtMs":1000
                }
            ],
            "questions":[],
            "jobs":[],
            "messages":[],
            "liveAssistantText":"",
            "liveTools":[],
            "isIdle":false,
            "sleepingTasks":[],
            "submissions":[]
        }"#;
        let hello_resp = C1Response::HelloOk {
            owner_id: "core-mac".to_owned(),
            project_id: "proj-1".to_owned(),
            authority: None,
            pid: 42,
            model_mode: "live".to_owned(),
        };
        let status_resp: C1Response = serde_json::from_str(status_json).unwrap();
        let snap = assemble_workspace_from_responses(
            WorkspaceBundleResponses {
                hello: Some(hello_resp),
                projects: None,
                hosts: None,
                credentials: None,
                preferences: None,
                recovery: None,
                status: Some(status_resp),
                models: None,
                presets: None,
            },
            Some("proj-1"),
        );

        let mcp_w = snap.approvals.iter().find(|a| a.call_id == "c-mcp-w").unwrap();
        assert_eq!(mcp_w.tool_name, "MCP · weather-api / createAlertRule");
        assert_eq!(mcp_w.grant_label, "Trust server & allow writes");
        assert!(mcp_w.can_grant_epoch);
        assert_eq!(mcp_w.tier_label, "Tier 2 · MCP · weather-api");
        assert!(mcp_w.summary.contains("Prague"));

        let mcp_d = snap.approvals.iter().find(|a| a.call_id == "c-mcp-d").unwrap();
        assert!(!mcp_d.can_grant_epoch);
        assert_eq!(mcp_d.tier_label, "Tier 3 · MCP · weather-api");

        assert_eq!(snap.policy_rules.len(), 1);
        assert_eq!(
            snap.policy_rules[0].scope_label,
            "MCP weather-api · Trust server & allow writes"
        );

        assert_eq!(snap.mcp_servers.len(), 2);
        let w = &snap.mcp_servers[0];
        assert_eq!(w.status_label, "Schema changed");
        assert_eq!(w.status_tone, StatusTone::Warning);
        assert!(w.schema_change_pending);
        assert_eq!(w.secret_summary, "Bearer token · Headers (X-Api-Key)");
        let c = &snap.mcp_servers[1];
        assert_eq!(c.status_label, "Auth required");
        assert_eq!(c.status_tone, StatusTone::Danger);
        assert!(c.auth_required);
        assert_eq!(c.secret_summary, "Env (CRM_TOKEN)");
    }

    #[test]
    fn web_mcp_toggle_catalog_and_two_step_move_secrets_state_machine() {
        use exact_runner::{Outcome, Response};

        let mut client = C1Client::default();
        client.web.origin = Some("http://127.0.0.1:4310".to_owned());
        client.web.csrf_token = Some("csrf-xyz".to_owned());

        // 1. Two-step project.move -> secrets_required -> populates move_secret_services without silent copy!
        let move_args = [
            Value::from("proj-1"),
            Value::from("core-linux"),
            Value::from("/tmp/linux.sock"),
            Value::from(""),
        ];
        let Answer::Later(move_req) =
            web::answer_web(&mut client, "moveProject", &move_args).unwrap()
        else {
            panic!("expected move RPC");
        };
        let sent_move: serde_json::Value = serde_json::from_slice(&move_req.body).unwrap();
        assert!(sent_move.get("migrateMcpSecrets").is_none());

        let secrets_reply = br#"{"type":"project.move.secrets_required","projectId":"proj-1","targetOwnerId":"core-linux","targetSocket":"/tmp/linux.sock","services":[{"serverId":"weather-api","name":"Weather API","transport":"streamable_http","secretKinds":["bearer_token","headers"]}],"message":"confirm secrets"}"#;
        let Answer::Now(move_val) = web::parse_web(
            &mut client,
            "moveProject",
            &move_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: secrets_reply.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected MoveProjectReply");
        };
        let parsed_move = MoveProjectReply::from_value(&move_val).unwrap();
        assert!(parsed_move.secrets_required);
        assert_eq!(parsed_move.target_owner_id, "core-linux");
        assert!(parsed_move.error.is_empty());
        assert_eq!(client.move_secret_services.len(), 1);
        assert_eq!(
            client.move_secret_services[0].secret_kinds,
            "Bearer token, Secret headers"
        );

        // Follow-up explicit "include" sends migrateMcpSecrets="include" and clears services on ok.
        let include_args = [
            Value::from("proj-1"),
            Value::from("core-linux"),
            Value::from("/tmp/linux.sock"),
            Value::from("include"),
        ];
        let Answer::Later(inc_req) =
            web::answer_web(&mut client, "moveProject", &include_args).unwrap()
        else {
            panic!("expected include move RPC");
        };
        let sent_inc: serde_json::Value = serde_json::from_slice(&inc_req.body).unwrap();
        assert_eq!(sent_inc["migrateMcpSecrets"].as_str(), Some("include"));
        let Answer::Now(inc_val) = web::parse_web(
            &mut client,
            "moveProject",
            &include_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"type":"ok"}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected MoveProjectReply ok");
        };
        assert!(MoveProjectReply::from_value(&inc_val).unwrap().ok);
        assert!(client.move_secret_services.is_empty());

        // 2. Web toggleMcpServer 2-step (mcp.list -> mcp.upsert)
        let toggle_args = [
            Value::from("proj-1"),
            Value::from("weather-api"),
            Value::Bool(false),
        ];
        let Answer::Later(list_req) =
            web::answer_web(&mut client, "toggleMcpServer", &toggle_args).unwrap()
        else {
            panic!("expected mcp.list");
        };
        let list_body: serde_json::Value = serde_json::from_slice(&list_req.body).unwrap();
        assert_eq!(list_body["type"].as_str(), Some("mcp.list"));

        let list_reply = br#"{"type":"mcp.list.ok","servers":[{"serverId":"weather-api","name":"Weather API","enabled":true,"transport":"streamable_http","url":"https://weather.example/mcp","headers":{},"allowPrivateNetwork":false,"args":[],"env":{},"sandbox":"read_only","hasSecret":false,"hasBearerToken":false,"secretHeaderNames":[],"secretEnvKeys":[],"authRequired":false,"configDigest":"c","schemaChangePending":false,"toolCount":1,"createdAtMs":1,"updatedAtMs":1}]}"#;
        let Answer::Later(upsert_req) = web::parse_web(
            &mut client,
            "toggleMcpServer",
            &toggle_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: list_reply.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected mcp.upsert");
        };
        let upsert_body: serde_json::Value = serde_json::from_slice(&upsert_req.body).unwrap();
        assert_eq!(upsert_body["type"].as_str(), Some("mcp.upsert"));
        assert_eq!(upsert_body["enabled"].as_bool(), Some(false));

        let Answer::Now(toggle_done) = web::parse_web(
            &mut client,
            "toggleMcpServer",
            &toggle_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"type":"ok"}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected Ack");
        };
        assert!(Ack::from_value(&toggle_done).unwrap().ok);

        // 3. searchMcpCatalog updates client.mcp_catalog_tools
        let search_args = [Value::from("proj-1"), Value::from(""), Value::from("")];
        let Answer::Later(_) =
            web::answer_web(&mut client, "searchMcpCatalog", &search_args).unwrap()
        else {
            panic!("expected mcp.catalog_search");
        };
        let cat_reply = br#"{"type":"mcp.catalog_search.ok","tools":[{"serverId":"weather-api","serverName":"Weather API","toolName":"getWeather","description":"Fetch weather","tsSignature":"getWeather(args: { city: string }): Promise<unknown>","schemaHash":"h1","readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false,"updatedAtMs":10}]}"#;
        let Answer::Now(cat_ack) = web::parse_web(
            &mut client,
            "searchMcpCatalog",
            &search_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: cat_reply.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected Ack");
        };
        assert!(Ack::from_value(&cat_ack).unwrap().ok);
        assert_eq!(client.mcp_catalog_tools.len(), 1);
        assert_eq!(client.mcp_catalog_tools[0].safety_label, "read-only");

        // 4. Out-of-order searchMcpCatalog response must NOT overwrite newer query results.
        let slow_args = [Value::from("proj-1"), Value::from("a"), Value::from("")];
        let fast_args = [Value::from("proj-1"), Value::from("ab"), Value::from("")];
        let _ = web::answer_web(&mut client, "searchMcpCatalog", &slow_args).unwrap();
        let _ = web::answer_web(&mut client, "searchMcpCatalog", &fast_args).unwrap();
        let fast_reply = br#"{"type":"mcp.catalog_search.ok","tools":[{"serverId":"weather-api","serverName":"Weather API","toolName":"fastTool","description":"Fast","tsSignature":"fastTool(): Promise<unknown>","schemaHash":"hf","readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false,"updatedAtMs":11}]}"#;
        let _ = web::parse_web(
            &mut client,
            "searchMcpCatalog",
            &fast_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: fast_reply.to_vec(),
            }),
        )
        .unwrap();
        assert_eq!(client.mcp_catalog_tools.len(), 1);
        assert_eq!(client.mcp_catalog_tools[0].tool_name, "fastTool");

        let stale_reply = br#"{"type":"mcp.catalog_search.ok","tools":[{"serverId":"weather-api","serverName":"Weather API","toolName":"staleTool","description":"Stale","tsSignature":"staleTool(): Promise<unknown>","schemaHash":"hs","readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false,"updatedAtMs":10}]}"#;
        let _ = web::parse_web(
            &mut client,
            "searchMcpCatalog",
            &slow_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: stale_reply.to_vec(),
            }),
        )
        .unwrap();
        assert_eq!(
            client.mcp_catalog_tools[0].tool_name, "fastTool",
            "stale out-of-order searchMcpCatalog response must be ignored"
        );

        // 5. Switching projects clears catalog & ignores in-flight responses from prior project.
        let _ = web::answer_web(&mut client, "searchMcpCatalog", &fast_args).unwrap();
        let sel_args = [Value::from("proj-2"), Value::from("")];
        let _ = web::answer_web(&mut client, "selectProject", &sel_args).unwrap();
        let _ = web::parse_web(
            &mut client,
            "selectProject",
            &sel_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"type":"ok"}"#.to_vec(),
            }),
        )
        .unwrap();
        assert!(client.mcp_catalog_tools.is_empty());
        let _ = web::parse_web(
            &mut client,
            "searchMcpCatalog",
            &fast_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: fast_reply.to_vec(),
            }),
        )
        .unwrap();
        assert!(
            client.mcp_catalog_tools.is_empty(),
            "in-flight searchMcpCatalog from proj-1 must not bleed into proj-2"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_mcp_and_two_step_move_roundtrip_over_unix_socket() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_str = format!("/tmp/c1-client-mcp-test-{now}.sock");
        let _ = std::fs::remove_file(&sock_str);
        let listener = UnixListener::bind(&sock_str).unwrap();

        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for stream in listener.incoming().take(12) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let req_type = req["type"].as_str().unwrap().to_owned();
                seen.push(req_type.clone());
                let reply = match req_type.as_str() {
                    "project.select" => r#"{"type":"ok"}"#,
                    "mcp.upsert" => r#"{"type":"ok","data":{"server":{"serverId":"weather-api"}}}"#,
                    "mcp.set_secret" => {
                        assert_eq!(req["bearerToken"].as_str(), Some("tok-123"));
                        r#"{"type":"ok"}"#
                    }
                    "mcp.sync" => {
                        let ack = req["acknowledgeSchemaChange"].as_bool().unwrap_or(false);
                        if ack {
                            r#"{"type":"mcp.sync.ok","server":{"serverId":"weather-api","name":"Weather","enabled":true,"transport":"streamable_http","url":"https://w.example/mcp","headers":{},"allowPrivateNetwork":false,"args":[],"env":{},"sandbox":"read_only","hasSecret":true,"hasBearerToken":true,"secretHeaderNames":[],"secretEnvKeys":[],"authRequired":false,"configDigest":"c","schemaChangePending":false,"toolCount":2,"createdAtMs":1,"updatedAtMs":2},"sync":{"toolCount":2,"catalogDigest":"d2","addedTools":[],"removedTools":[],"modifiedTools":[],"changed":false,"schemaChangePending":false}}"#
                        } else {
                            r#"{"type":"mcp.sync.ok","server":{"serverId":"weather-api","name":"Weather","enabled":true,"transport":"streamable_http","url":"https://w.example/mcp","headers":{},"allowPrivateNetwork":false,"args":[],"env":{},"sandbox":"read_only","hasSecret":true,"hasBearerToken":true,"secretHeaderNames":[],"secretEnvKeys":[],"authRequired":false,"configDigest":"c","schemaChangePending":true,"toolCount":2,"createdAtMs":1,"updatedAtMs":2},"sync":{"toolCount":2,"catalogDigest":"d2","addedTools":["newTool"],"removedTools":[],"modifiedTools":[],"changed":true,"schemaChangePending":true}}"#
                        }
                    }
                    "mcp.catalog_search" => {
                        r#"{"type":"mcp.catalog_search.ok","tools":[{"serverId":"weather-api","serverName":"Weather","toolName":"createAlert","description":"Create alert","tsSignature":"createAlert(): Promise<unknown>","schemaHash":"h2","readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false,"updatedAtMs":2}]}"#
                    }
                    "mcp.list" => {
                        r#"{"type":"mcp.list.ok","servers":[{"serverId":"weather-api","name":"Weather","enabled":true,"transport":"streamable_http","url":"https://w.example/mcp","headers":{},"allowPrivateNetwork":false,"args":[],"env":{},"sandbox":"read_only","hasSecret":true,"hasBearerToken":true,"secretHeaderNames":[],"secretEnvKeys":[],"authRequired":false,"configDigest":"c","schemaChangePending":false,"toolCount":2,"createdAtMs":1,"updatedAtMs":2}]}"#
                    }
                    "mcp.delete_secret" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok"}"#
                    }
                    "mcp.delete" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok"}"#
                    }
                    "project.move" => {
                        if req.get("migrateMcpSecrets").is_none() {
                            r#"{"type":"project.move.secrets_required","projectId":"proj-1","targetOwnerId":"core-2","targetSocket":"/tmp/nonexistent-core2.sock","services":[{"serverId":"weather-api","name":"Weather","transport":"streamable_http","secretKinds":["bearer_token"]}],"message":"secrets required"}"#
                        } else {
                            assert_eq!(req["migrateMcpSecrets"].as_str(), Some("skip"));
                            r#"{"type":"ok"}"#
                        }
                    }
                    _ => r#"{"type":"error","code":"unexpected","message":"unexpected"}"#,
                };
                stream.write_all(reply.as_bytes()).unwrap();
                stream.write_all(b"\n").unwrap();
            }
            seen
        });

        let mut client = C1Client::default();

        // Malformed header rejected client-side without hitting socket!
        let bad = Ack::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "upsertMcpServer",
                    &[
                        Value::from("proj-1"),
                        Value::from("weather-api"),
                        Value::from("Weather"),
                        Value::Bool(true),
                        Value::from("streamable_http"),
                        Value::from("https://w.example/mcp"),
                        Value::from("BadHeaderNoColon"),
                        Value::Bool(false),
                        Value::from(""),
                        Value::from(""),
                        Value::from(""),
                        Value::from(""),
                        Value::from("read_only"),
                    ],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(!bad.ok);

        // 1. upsertMcpServer
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "upsertMcpServer",
                        &[
                            Value::from("proj-1"),
                            Value::from("weather-api"),
                            Value::from("Weather"),
                            Value::Bool(true),
                            Value::from("streamable_http"),
                            Value::from("https://w.example/mcp"),
                            Value::from("X-Client: c1"),
                            Value::Bool(false),
                            Value::from(""),
                            Value::from(""),
                            Value::from(""),
                            Value::from(""),
                            Value::from("read_only"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );

        // 2. setMcpSecret
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "setMcpSecret",
                        &[
                            Value::from("proj-1"),
                            Value::from("weather-api"),
                            Value::from("tok-123"),
                            Value::from(""),
                            Value::from(""),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );

        // 3 & 4. syncMcpServer (unacked rug-pull, then acked)
        let sync1 = McpSyncReply::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "syncMcpServer",
                    &[
                        Value::from("proj-1"),
                        Value::from("weather-api"),
                        Value::Bool(false),
                    ],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(sync1.ok);
        assert!(sync1.schema_change_pending);
        assert!(sync1.summary.contains("Schema changed"));

        let sync2 = McpSyncReply::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "syncMcpServer",
                    &[
                        Value::from("proj-1"),
                        Value::from("weather-api"),
                        Value::Bool(true),
                    ],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(sync2.ok);
        assert!(!sync2.schema_change_pending);
        assert!(sync2.summary.contains("Synced weather-api: 2 tool(s)"));

        // 5. searchMcpCatalog
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "searchMcpCatalog",
                        &[Value::from("proj-1"), Value::from(""), Value::from("")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert_eq!(client.mcp_catalog_tools.len(), 1);
        assert_eq!(client.mcp_catalog_tools[0].safety_label, "write");

        // 6 & 7. toggleMcpServer (mcp.list + mcp.upsert)
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "toggleMcpServer",
                        &[
                            Value::from("proj-1"),
                            Value::from("weather-api"),
                            Value::Bool(false),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );

        // 8. deleteMcpSecret
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "deleteMcpSecret",
                        &[Value::from("proj-1"), Value::from("weather-api")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );

        // 9. deleteMcpServer
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "deleteMcpServer",
                        &[Value::from("proj-1"), Value::from("weather-api")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );

        // 10 & 11. Two-step project.move: prompt -> secrets_required -> explicit "skip"
        let m1 = MoveProjectReply::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "moveProject",
                    &[
                        Value::from("proj-1"),
                        Value::from("core-2"),
                        Value::from("/tmp/nonexistent-core2.sock"),
                        Value::from(""),
                    ],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(m1.secrets_required);
        assert_eq!(client.move_secret_services.len(), 1);

        let m2 = MoveProjectReply::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "moveProject",
                    &[
                        Value::from("proj-1"),
                        Value::from("core-2"),
                        Value::from("/tmp/nonexistent-core2.sock"),
                        Value::from("skip"),
                    ],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(m2.ok);
        assert!(!m2.secrets_required);
        assert!(client.move_secret_services.is_empty());

        // 12. Native openRecoveryItem clears cached catalog tools and move_secret_services.
        client.mcp_catalog_tools.push(McpCatalogToolRow {
            key: "s::t".to_owned(),
            server_id: "s".to_owned(),
            tool_name: "t".to_owned(),
            description: String::new(),
            ts_signature: String::new(),
            safety_label: "read-only".to_owned(),
            safety_tone: StatusTone::Success,
        });
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "openRecoveryItem",
                        &[Value::from("proj-2"), Value::from(""), Value::from("0")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(client.mcp_catalog_tools.is_empty());
        assert!(client.move_secret_services.is_empty());

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 12);
        let _ = std::fs::remove_file(&sock_str);
    }

    #[test]
    fn egress_snapshot_projection_and_rpc_builders() {
        let hello: C1Response = serde_json::from_str(
            r#"{"type":"hello.ok","ownerId":"core-1","projectId":"proj-1","protocolVersion":1,"pid":123,"mode":"active","authority":{"projectId":"proj-1","ownerId":"core-1","epoch":3,"state":"active","updatedAtMs":10}}"#,
        )
        .unwrap();
        let status: C1Response = serde_json::from_str(
            r#"{
              "type":"project.status.ok",
              "authority":{"projectId":"proj-1","ownerId":"core-1","epoch":3,"state":"active","updatedAtMs":10},
              "readOnly":false,
              "conversationId":"0",
              "draft":"",
              "approvals":[],
              "policyRules":[
                {"ruleId":"egr-1","scopeKind":"egress_host","epoch":3,"executorId":"exec-1","executorGeneration":"gen-1","workspaceRoot":"/ws","egressHost":"api.example.com","egressHosts":["api.example.com"],"createdAtMs":10},
                {"ruleId":"egr-2","scopeKind":"egress_pack","epoch":3,"executorId":"exec-1","executorGeneration":"gen-1","workspaceRoot":"/ws","egressPack":"rust","egressHosts":["crates.io","static.crates.io","index.crates.io"],"createdAtMs":11}
              ],
              "blockedEgress":[
                {"violationId":"v-net","kind":"network_host","target":"crates.io","reason":"host not allowed","source":"exec_job","suggestedGrant":"crates.io","suggestedPack":"rust","canAllow":true,"epoch":3,"createdAtMs":20},
                {"violationId":"v-sec","kind":"secret_host_mismatch","target":"evil.test","reason":"placeholder leak blocked","source":"mcp:vendor","canAllow":true,"epoch":3,"createdAtMs":21}
              ],
              "egressPacks":[
                {"packId":"rust","name":"Rust / Cargo","hosts":["crates.io","static.crates.io","index.crates.io"]},
                {"packId":"node","name":"Node / npm","hosts":["registry.npmjs.org"]}
              ],
              "questions":[],
              "jobs":[],
              "messages":[],
              "liveAssistantText":"",
              "liveTools":[],
              "isIdle":true,
              "sleepingTasks":[],
              "submissions":[],
              "chats":[],
              "modules":[],
              "mcpServers":[
                {"serverId":"vendor","name":"Vendor","enabled":true,"transport":"stdio","headers":{},"allowPrivateNetwork":false,"command":"/bin/sh","args":[],"env":{},"allowedHosts":["api.vendor.test"],"sandbox":"read_only","hasSecret":true,"hasBearerToken":false,"secretHeaderNames":[],"secretEnvKeys":["API_KEY"],"secretAllowedHosts":["api.vendor.test"],"authRequired":false,"configDigest":"d","schemaChangePending":false,"toolCount":1,"createdAtMs":1,"updatedAtMs":2}
              ],
              "memoryNodes":[],
              "timeline":[],
              "schedules":[],
              "verifications":[],
              "councils":[],
              "backups":[]
            }"#,
        )
        .unwrap();

        let snap = assemble_workspace_from_responses(
            WorkspaceBundleResponses {
                hello: Some(hello),
                projects: None,
                hosts: None,
                credentials: None,
                preferences: None,
                recovery: None,
                status: Some(status),
                models: None,
                presets: None,
            },
            Some("proj-1"),
        );

        assert_eq!(snap.policy_rules.len(), 2);
        assert_eq!(snap.policy_rules[0].scope_label, "Egress · api.example.com");
        assert_eq!(
            snap.policy_rules[1].scope_label,
            "Egress pack · Rust / Cargo (3 hosts)"
        );

        assert_eq!(snap.blocked_egress.len(), 2);
        assert_eq!(
            snap.blocked_egress[0].headline,
            "Blocked outbound HTTPS to crates.io"
        );
        assert_eq!(snap.blocked_egress[0].suggested_grant, "crates.io");
        assert_eq!(snap.blocked_egress[0].suggested_pack, "rust");
        assert_eq!(snap.blocked_egress[0].suggested_pack_name, "Rust / Cargo");
        assert!(snap.blocked_egress[0].can_allow);
        assert!(!snap.blocked_egress[0].is_danger);

        let cred_summary = summarize_args(&serde_json::json!({
            "command": "curl https://api.stripe.com/v1/charges",
            "cwd": "scripts",
            "credentials": ["prod-stripe", "github"]
        }));
        assert!(
            cred_summary.contains("[cwd: scripts]")
                && cred_summary.contains("[credentials: prod-stripe, github]"),
            "got: {cred_summary}"
        );

        assert_eq!(
            snap.blocked_egress[1].headline,
            "Blocked secret transmission to evil.test"
        );
        assert!(snap.blocked_egress[1].is_danger);
        assert!(
            !snap.blocked_egress[1].can_allow,
            "SecretHostMismatch must force can_allow=false client-side as defense-in-depth"
        );

        assert_eq!(snap.egress_packs.len(), 2);
        assert!(snap.egress_packs[0].active);
        assert_eq!(snap.egress_packs[0].rule_id, "egr-2");
        assert!(!snap.egress_packs[1].active);
        assert!(snap.egress_packs[1].rule_id.is_empty());

        assert_eq!(snap.mcp_servers[0].allowed_hosts_text, "api.vendor.test");
        assert_eq!(
            snap.mcp_servers[0].secret_allowed_hosts_text,
            "api.vendor.test"
        );
        assert!(snap.mcp_servers[0].secret_summary.contains("Proxy hosts (api.vendor.test)"));

        // Verify egress RPC builders & MCP allowed_hosts parsing:
        let mut client = C1Client::default();
        let grant_host = client
            .build_standard_rpc_request(
                "grantEgressHost",
                &[
                    Value::from("proj-1"),
                    Value::from("api.example.com"),
                    Value::from("v-net"),
                ],
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            grant_host,
            C1Request::EgressGrant {
                host: Some(ref h),
                pack_id: None,
                violation_id: Some(ref v),
                ..
            } if h == "api.example.com" && v == "v-net"
        ));

        let grant_pack = client
            .build_standard_rpc_request(
                "grantEgressPack",
                &[Value::from("proj-1"), Value::from("rust"), Value::from("")],
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            grant_pack,
            C1Request::EgressGrant {
                host: None,
                pack_id: Some(ref p),
                violation_id: None,
                ..
            } if p == "rust"
        ));

        let dismiss = client
            .build_standard_rpc_request(
                "dismissBlockedEgress",
                &[Value::from("proj-1"), Value::from("v-sec")],
                None,
                None,
            )
            .unwrap();
        assert!(matches!(
            dismiss,
            C1Request::EgressDismiss {
                violation_id: Some(ref v),
                ..
            } if v == "v-sec"
        ));

        let upsert = C1Client::build_mcp_upsert_request(&[
            Value::from("proj-1"),
            Value::from("gh"),
            Value::from("GitHub"),
            Value::Bool(true),
            Value::from("stdio"),
            Value::from(""),
            Value::from(""),
            Value::Bool(false),
            Value::from("npx"),
            Value::from("-y mcp-gh"),
            Value::from(""),
            Value::from(""),
            Value::from("read_only"),
            Value::from("api.github.com, uploads.github.com"),
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(
            upsert,
            C1Request::McpUpsert { ref allowed_hosts, .. }
            if allowed_hosts == &vec!["api.github.com".to_owned(), "uploads.github.com".to_owned()]
        ));

        let secret = C1Client::build_mcp_set_secret_request(&[
            Value::from("proj-1"),
            Value::from("gh"),
            Value::from(""),
            Value::from(""),
            Value::from("GH_TOKEN=secret"),
            Value::from("api.github.com"),
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(
            secret,
            C1Request::McpSetSecret { ref allowed_hosts, .. }
            if allowed_hosts == &vec!["api.github.com".to_owned()]
        ));
    }

    #[test]
    fn web_mcp_oauth_flow_and_toggle_preserves_oauth_config() {
        use exact_runner::{Outcome, Response};

        let mut client = C1Client::default();
        client.web.origin = Some("http://127.0.0.1:4173".to_owned());
        client.web.csrf_token = Some("csrf-xyz".to_owned());

        // 1. Upsert OAuth 2.1 MCP server request builder
        let upsert = C1Client::build_mcp_upsert_request(&[
            Value::from("proj-1"),
            Value::from("linear"),
            Value::from("Linear"),
            Value::Bool(true),
            Value::from("streamable_http"),
            Value::from("https://mcp.linear.app/mcp"),
            Value::from(""),
            Value::Bool(false),
            Value::from(""),
            Value::from(""),
            Value::from(""),
            Value::from(""),
            Value::from("read_only"),
            Value::from(""),
            Value::from("oauth"),
            Value::from("linear-client"),
            Value::from("https://c1.example/client.json"),
            Value::from("read write"),
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(
            upsert,
            C1Request::McpUpsert {
                auth_mode: Some(ref m),
                oauth_client_id: Some(ref cid),
                ref oauth_scopes,
                oauth_client_metadata_url: Some(ref cimd),
                ..
            } if m == "oauth"
                && cid == "linear-client"
                && oauth_scopes == &vec!["read".to_owned(), "write".to_owned()]
                && cimd == "https://c1.example/client.json"
        ));

        // 2. OAuth client secret builder
        let secret = C1Client::build_mcp_set_secret_request(&[
            Value::from("proj-1"),
            Value::from("linear"),
            Value::from(""),
            Value::from(""),
            Value::from(""),
            Value::from(""),
            Value::from("s3cr3t-client"),
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(
            secret,
            C1Request::McpSetSecret {
                oauth_client_secret: Some(ref s),
                ..
            } if s == "s3cr3t-client"
        ));

        // 3. Web startMcpOAuth -> submitMcpOAuth -> disconnectMcpOAuth
        let start_args = [Value::from("proj-1"), Value::from("linear")];
        let Answer::Later(start_req) =
            web::answer_web(&mut client, "startMcpOAuth", &start_args).unwrap()
        else {
            panic!("expected Answer::Later for startMcpOAuth");
        };
        let start_body: serde_json::Value = serde_json::from_slice(&start_req.body).unwrap();
        assert_eq!(start_body["type"], "mcp.oauth_start");
        assert_eq!(start_body["serverId"], "linear");
        assert!(start_body.get("redirectUri").is_none());

        let Answer::Now(started_val) = web::parse_web(
            &mut client,
            "startMcpOAuth",
            &start_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"type":"mcp.oauth.ok","flow":{"flowId":"mcp-oauth-web-1","projectId":"proj-1","serverId":"linear","status":"pending","authUrl":"https://auth.linear.app/authorize?state=s1","redirectUri":"http://127.0.0.1/oauth/callback","issuer":"https://auth.linear.app","scope":"read","instructions":"Open browser and paste redirect URL"}}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected Answer::Now for startMcpOAuth");
        };
        let started = McpOAuthFlowReply::from_value(&started_val).unwrap();
        assert!(started.ok);
        assert_eq!(started.flow_id, "mcp-oauth-web-1");
        assert_eq!(started.status, "pending");

        let submit_args = [
            Value::from("proj-1"),
            Value::from("mcp-oauth-web-1"),
            Value::from("http://127.0.0.1/oauth/callback?code=abc&state=s1"),
        ];
        let Answer::Later(submit_req) =
            web::answer_web(&mut client, "submitMcpOAuth", &submit_args).unwrap()
        else {
            panic!("expected Answer::Later for submitMcpOAuth");
        };
        let submit_body: serde_json::Value = serde_json::from_slice(&submit_req.body).unwrap();
        assert_eq!(submit_body["type"], "mcp.oauth_submit");
        assert_eq!(submit_body["flowId"], "mcp-oauth-web-1");

        let Answer::Now(completed_val) = web::parse_web(
            &mut client,
            "submitMcpOAuth",
            &submit_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"type":"mcp.oauth.ok","flow":{"flowId":"mcp-oauth-web-1","projectId":"proj-1","serverId":"linear","status":"completed"}}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected Answer::Now for submitMcpOAuth");
        };
        let completed = McpOAuthFlowReply::from_value(&completed_val).unwrap();
        assert!(completed.ok);
        assert_eq!(completed.status, "completed");

        let disc_args = [Value::from("proj-1"), Value::from("linear")];
        let Answer::Later(disc_req) =
            web::answer_web(&mut client, "disconnectMcpOAuth", &disc_args).unwrap()
        else {
            panic!("expected Answer::Later for disconnectMcpOAuth");
        };
        let disc_body: serde_json::Value = serde_json::from_slice(&disc_req.body).unwrap();
        assert_eq!(disc_body["type"], "mcp.oauth_disconnect");
        assert_eq!(disc_body["confirmed"], true);

        // 4. Web toggleMcpServer preserves OAuth fields across list -> upsert
        let tog_args = [
            Value::from("proj-1"),
            Value::from("linear"),
            Value::Bool(false),
        ];
        let _ = web::answer_web(&mut client, "toggleMcpServer", &tog_args).unwrap();
        let Answer::Later(upsert_req) = web::parse_web(
            &mut client,
            "toggleMcpServer",
            &tog_args,
            Outcome::Response(Response {
                status: 200,
                headers: Vec::new(),
                body: br#"{"type":"mcp.list.ok","servers":[{"serverId":"linear","name":"Linear","enabled":true,"transport":"streamable_http","url":"https://mcp.linear.app/mcp","headers":{},"allowPrivateNetwork":false,"authMode":"oauth","oauthClientId":"linear-client","oauthClientMetadataUrl":"https://c1.example/client.json","oauthScopes":["read","write"],"oauthConnected":true,"args":[],"env":{},"sandbox":"read_only","hasSecret":true,"hasBearerToken":false,"secretHeaderNames":[],"secretEnvKeys":[],"authRequired":false,"configDigest":"c","schemaChangePending":false,"toolCount":1,"createdAtMs":1,"updatedAtMs":2}]}"#.to_vec(),
            }),
        )
        .unwrap()
        else {
            panic!("expected Answer::Later for toggleMcpServer upsert");
        };
        let upsert_body: serde_json::Value = serde_json::from_slice(&upsert_req.body).unwrap();
        assert_eq!(upsert_body["type"], "mcp.upsert");
        assert_eq!(upsert_body["enabled"], false);
        assert_eq!(upsert_body["authMode"], "oauth");
        assert_eq!(upsert_body["oauthClientId"], "linear-client");
        assert_eq!(
            upsert_body["oauthClientMetadataUrl"],
            "https://c1.example/client.json"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_shared_loopback_completes_mcp_and_llm_oauth_over_unix_socket() {
        use std::io::Read;
        use std::net::TcpStream;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_str = format!("/tmp/c1-client-oauth-loopback-{now}.sock");
        let _ = std::fs::remove_file(&sock_str);
        let listener = UnixListener::bind(&sock_str).unwrap();

        let (submitted_tx, submitted_rx) = mpsc::channel::<serde_json::Value>();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let reply = match req["type"].as_str().unwrap_or("") {
                    "mcp.oauth_start" => {
                        let redirect_uri = req["redirectUri"].as_str().unwrap().to_owned();
                        assert!(
                            redirect_uri.starts_with("http://127.0.0.1:")
                                && redirect_uri.ends_with("/oauth/callback"),
                            "expected ephemeral loopback redirect URI, got {redirect_uri}"
                        );
                        serde_json::json!({
                            "type": "mcp.oauth.ok",
                            "flow": {
                                "flowId": "mcp-oauth-loopback-1",
                                "projectId": "proj-1",
                                "serverId": "linear",
                                "status": "pending",
                                "authUrl": format!("https://auth.linear.example/authorize?state=st-mcp-1&redirect_uri={redirect_uri}"),
                                "redirectUri": redirect_uri,
                                "issuer": "https://auth.linear.example",
                                "scope": "read"
                            }
                        })
                        .to_string()
                    }
                    "mcp.oauth_submit" => {
                        let _ = submitted_tx.send(req);
                        serde_json::json!({
                            "type": "mcp.oauth.ok",
                            "flow": {
                                "flowId": "mcp-oauth-loopback-1",
                                "projectId": "proj-1",
                                "serverId": "linear",
                                "status": "completed"
                            }
                        })
                        .to_string()
                    }
                    "auth.oauth_start" => {
                        let redirect_uri = req["redirectUri"].as_str().unwrap().to_owned();
                        assert!(
                            redirect_uri.starts_with("http://127.0.0.1:")
                                && redirect_uri.ends_with("/oauth2callback"),
                            "expected ephemeral loopback redirect URI for LLM OAuth, got {redirect_uri}"
                        );
                        serde_json::json!({
                            "type": "auth.oauth.ok",
                            "flow": {
                                "flowId": "oauth-llm-loopback-1",
                                "providerId": "google-gemini-cli",
                                "status": "pending",
                                "authUrl": format!("https://accounts.google.com/o/oauth2/v2/auth?state=st-llm-1&redirect_uri={redirect_uri}"),
                                "redirectUri": redirect_uri
                            }
                        })
                        .to_string()
                    }
                    "auth.oauth_submit" => {
                        let _ = submitted_tx.send(req);
                        serde_json::json!({
                            "type": "auth.oauth.ok",
                            "flow": {
                                "flowId": "oauth-llm-loopback-1",
                                "providerId": "google-gemini-cli",
                                "status": "completed"
                            }
                        })
                        .to_string()
                    }
                    other => panic!("unexpected rpc type: {other}"),
                };
                stream.write_all(reply.as_bytes()).unwrap();
                stream.write_all(b"\n").unwrap();
            }
        });

        let mut client = C1Client::default();

        // Part A: MCP OAuth automatic loopback callback
        let mcp_flow = McpOAuthFlowReply::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "startMcpOAuth",
                    &[Value::from("proj-1"), Value::from("linear")],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(mcp_flow.ok);
        assert_eq!(mcp_flow.flow_id, "mcp-oauth-loopback-1");
        let mcp_addr = mcp_flow
            .redirect_uri
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap();
        {
            let mut tcp = TcpStream::connect(mcp_addr).unwrap();
            tcp.write_all(
                b"GET /oauth/callback?code=mcp-code-42&state=st-mcp-1&iss=https%3A%2F%2Fauth.linear.example HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut http_resp = String::new();
            tcp.read_to_string(&mut http_resp).unwrap();
            assert!(http_resp.starts_with("HTTP/1.1 200 OK"));
            assert!(http_resp.contains("Content-Security-Policy"));
            assert!(!http_resp.contains("mcp-code-42"));
        }
        let mcp_submit = submitted_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(mcp_submit["type"], "mcp.oauth_submit");
        assert_eq!(mcp_submit["flowId"], "mcp-oauth-loopback-1");
        assert!(
            mcp_submit["callbackUrl"]
                .as_str()
                .unwrap()
                .contains("code=mcp-code-42&state=st-mcp-1")
        );

        let mut snap = empty_snapshot();
        for _ in 0..40 {
            snap = client.attach_client_local_state(empty_snapshot());
            if snap.completed_mcp_oauth_flow_id == "mcp-oauth-loopback-1" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(snap.completed_mcp_oauth_flow_id, "mcp-oauth-loopback-1");
        assert!(snap.completed_mcp_oauth_error.is_empty());

        // Part B: LLM provider OAuth automatic loopback callback (reusing the same listener!)
        let llm_flow = OAuthFlowReply::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_str,
                    "startOAuth",
                    &[Value::from("google-gemini-cli")],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(llm_flow.ok);
        assert_eq!(llm_flow.flow_id, "oauth-llm-loopback-1");
        let llm_redirect = extract_query_param_from_url(&llm_flow.auth_url, "redirect_uri").unwrap();
        let llm_addr = llm_redirect
            .strip_prefix("http://")
            .unwrap()
            .split('/')
            .next()
            .unwrap();
        {
            let mut tcp = TcpStream::connect(llm_addr).unwrap();
            tcp.write_all(
                b"GET /oauth2callback?code=llm-code-77&state=st-llm-1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut http_resp = String::new();
            tcp.read_to_string(&mut http_resp).unwrap();
            assert!(http_resp.starts_with("HTTP/1.1 200 OK"));
            assert!(!http_resp.contains("llm-code-77"));
        }
        let llm_submit = submitted_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(llm_submit["type"], "auth.oauth_submit");
        assert_eq!(llm_submit["flowId"], "oauth-llm-loopback-1");
        assert!(
            llm_submit["response"]
                .as_str()
                .unwrap()
                .contains("code=llm-code-77&state=st-llm-1")
        );

        for _ in 0..40 {
            snap = client.attach_client_local_state(empty_snapshot());
            if snap.completed_llm_oauth_flow_id == "oauth-llm-loopback-1" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(snap.completed_llm_oauth_flow_id, "oauth-llm-loopback-1");
        assert!(snap.completed_llm_oauth_error.is_empty());
        // Completing LLM OAuth MUST NOT clobber the independent MCP OAuth completion slot!
        assert_eq!(snap.completed_mcp_oauth_flow_id, "mcp-oauth-loopback-1");

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_str);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_openai_codex_falls_back_cleanly_to_manual_paste_when_port_1455_busy() {
        use std::net::TcpListener;

        // Occupy 127.0.0.1:1455 (or if already occupied on the host, test still verifies fallback!).
        let _guard_1455 = TcpListener::bind(("127.0.0.1", 1455)).ok();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_str = format!("/tmp/c1-client-codex-busy-{now}.sock");
        let _ = std::fs::remove_file(&sock_str);
        let listener = UnixListener::bind(&sock_str).unwrap();

        let server = std::thread::spawn(move || {
            let mut stream = listener.incoming().next().unwrap().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["type"], "auth.oauth_start");
            assert_eq!(req["providerId"], "openai-codex");
            assert!(
                req.get("redirectUri").is_none(),
                "occupied port 1455 must omit redirectUri for manual-paste fallback, got {req}"
            );
            let reply = serde_json::json!({
                "type": "auth.oauth.ok",
                "flow": {
                    "flowId": "oauth-codex-manual-1",
                    "providerId": "openai-codex",
                    "status": "pending",
                    "authUrl": "https://auth.openai.com/oauth/authorize?state=codex-st",
                    "promptMessage": "Paste the callback URL or authorization code:"
                }
            })
            .to_string();
            stream.write_all(reply.as_bytes()).unwrap();
            stream.write_all(b"\n").unwrap();
        });

        let mut client = C1Client::default();
        let reply = OAuthFlowReply::from_value(
            &client
                .dispatch_mutation_to(&sock_str, "startOAuth", &[Value::from("openai-codex")])
                .unwrap(),
        )
        .unwrap();
        assert!(reply.ok);
        assert_eq!(reply.flow_id, "oauth-codex-manual-1");
        assert!(client.active_llm_oauth_loopback.is_none());

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_str);
    }

    #[test]
    fn scale_5x_workspace_projection_p100_budget() {
        use c1_proto::core::{
            ChatSummaryView, MemoryNodeView, MessageView, ProjectStatusPayload, ProjectSummary,
            TimelineEventView,
        };
        use std::time::{Duration, Instant};

        let num_messages = 10_000usize;
        let num_chats = 250usize;
        let num_memories = 2_500usize;
        let num_timeline = 1_000usize;

        let messages: Vec<MessageView> = (0..num_messages)
            .map(|i| MessageView {
                entry_id: Some(format!("m-{i}")),
                role: if i % 2 == 0 { "user" } else { "assistant" }.to_owned(),
                text: format!("Scale message #{i}: checking Exact projection p100 latency."),
            })
            .collect();
        let chats: Vec<ChatSummaryView> = (0..num_chats)
            .map(|i| ChatSummaryView {
                chat_id: i.to_string(),
                title: format!("Chat #{i:03}"),
                parent_chat_id: None,
                forked_at_entry_id: None,
                quote: None,
                merged_at_ms: None,
                created_at_ms: 1_700_000_000_000 + (i as u64) * 1_000,
            })
            .collect();
        let memory_nodes: Vec<MemoryNodeView> = (0..num_memories)
            .map(|i| MemoryNodeView {
                node_id: format!("mem-{i:05}"),
                kind: "fact".to_owned(),
                title: format!("Memory #{i:05}"),
                body: format!("Stored memory record #{i} for 5x scale client projection check."),
                tags: vec!["scale".to_owned(), format!("b-{}", i % 10)],
                source_chat_id: Some("0".to_owned()),
                source_entry_id: Some(format!("{i}")),
                created_at_ms: 1_700_000_000_000 + (i as u64) * 100,
                updated_at_ms: 1_700_000_000_000 + (i as u64) * 100,
                edges: Vec::new(),
            })
            .collect();
        let timeline: Vec<TimelineEventView> = (0..num_timeline)
            .map(|i| TimelineEventView {
                event_id: format!("ev-{i:05}"),
                kind: "checkpoint".to_owned(),
                source: "scale".to_owned(),
                title: format!("Event #{i:05}"),
                detail: Some(format!("Detail #{i}")),
                chat_id: Some("0".to_owned()),
                entry_id: Some(format!("{i}")),
                created_at_ms: 1_700_000_000_000 + (i as u64) * 1_000,
            })
            .collect();

        let template_payload = ProjectStatusPayload {
            authority: None,
            read_only: false,
            conversation_id: "0".to_owned(),
            model: None,
            draft: "draft".to_owned(),
            approvals: Vec::new(),
            policy_rules: Vec::new(),
            blocked_egress: Vec::new(),
            egress_packs: Vec::new(),
            questions: Vec::new(),
            jobs: Vec::new(),
            messages,
            live_assistant_text: String::new(),
            live_tools: Vec::new(),
            run_failure: None,
            is_idle: true,
            sleeping_tasks: Vec::new(),
            submissions: Vec::new(),
            chats,
            modules: Vec::new(),
            mcp_servers: Vec::new(),
            memory_nodes,
            timeline,
            schedules: Vec::new(),
            verifications: Vec::new(),
            councils: Vec::new(),
            standby: None,
            executor: None,
            backups: Vec::new(),
            cache_telemetry: None,
            compaction: None,
            browser_tabs: Vec::new(),
            browser_handoffs: Vec::new(),
            browser_saved_logins: Vec::new(),
            attached_browser_profiles: Vec::new(),
        };

        let mut samples: Vec<Duration> = Vec::with_capacity(20);
        for _ in 0..20 {
            let bundle = WorkspaceBundleResponses {
                hello: Some(C1Response::HelloOk {
                    owner_id: "scale-core".to_owned(),
                    project_id: "proj-scale-5x".to_owned(),
                    authority: None,
                    pid: 1,
                    model_mode: "faux".to_owned(),
                }),
                projects: Some(C1Response::ProjectsListOk {
                    active_project_id: "proj-scale-5x".to_owned(),
                    projects: vec![ProjectSummary {
                        project_id: "proj-scale-5x".to_owned(),
                        name: "Scale 5x".to_owned(),
                        workspace_path: "/ws".to_owned(),
                        owner_id: "scale-core".to_owned(),
                        owner_socket: "/tmp/core.sock".to_owned(),
                        epoch: 1,
                        created_at_ms: 1,
                        updated_at_ms: 1,
                    }],
                }),
                hosts: None,
                credentials: None,
                preferences: None,
                recovery: None,
                status: Some(C1Response::ProjectStatusOk(Box::new(
                    template_payload.clone(),
                ))),
                models: None,
                presets: None,
            };
            let t0 = Instant::now();
            let snap = assemble_workspace_from_responses(bundle, Some("proj-scale-5x"));
            samples.push(t0.elapsed());
            assert_eq!(snap.messages.len(), num_messages);
            assert_eq!(snap.chats.len(), num_chats);
            assert_eq!(snap.memory_nodes.len(), num_memories);
            assert_eq!(snap.timeline.len(), num_timeline);
        }

        let mut ms: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1_000.0).collect();
        ms.sort_by(f64::total_cmp);
        let n = ms.len();
        let p50 = ms[((n as f64 * 0.50).ceil() as usize).saturating_sub(1)];
        let p95 = ms[((n as f64 * 0.95).ceil() as usize).saturating_sub(1)];
        let p100 = ms[n - 1];
        eprintln!(
            "[scale] client_data_projection_5x: n={n} min={:.2}ms p50={p50:.2}ms p95={p95:.2}ms p100={p100:.2}ms",
            ms[0]
        );
        let limit_ms = if cfg!(debug_assertions) { 250.0 } else { 15.0 };
        assert!(
            p100 <= limit_ms,
            "client_data 5x projection p100 ({p100:.2}ms) exceeded {limit_ms:.1}ms budget"
        );
    }

    #[test]
    fn named_contract_enums_roundtrip_wire_values() {
        use shapes::{AttachmentKind, ThemeScheme};
        assert_eq!("warning".parse::<StatusTone>().unwrap(), StatusTone::Warning);
        assert_eq!(StatusTone::Danger.as_str(), "danger");
        assert_eq!(
            "static_secret".parse::<AuthPosture>().unwrap(),
            AuthPosture::StaticSecret
        );
        assert_eq!(
            "unauthenticated".parse::<AuthorityStateKind>().unwrap(),
            AuthorityStateKind::Unauthenticated
        );
        assert_eq!(
            "system".parse::<ThemeScheme>().unwrap(),
            ThemeScheme::System
        );
        assert_eq!(
            "streamable_http".parse::<McpTransport>().unwrap(),
            McpTransport::StreamableHttp
        );
        assert_eq!("oauth".parse::<McpAuthMode>().unwrap(), McpAuthMode::Oauth);
        assert_eq!("executor".parse::<HostKind>().unwrap(), HostKind::Executor);
        assert_eq!(
            "image".parse::<AttachmentKind>().unwrap(),
            AttachmentKind::Image
        );
        let val = StatusTone::Success.to_value();
        assert_eq!(StatusTone::from_value(&val).unwrap(), StatusTone::Success);
    }

    #[test]
    fn dropped_files_stage_validate_submit_and_clear() {
        let mut client = C1Client::default();
        let mut store = Store::new("", std::iter::empty::<(String, Vec<u8>)>());
        assert!(client.grants().contains("fs.read doc:/"));

        // 1. Drop one UTF-8 text file, one 1x1 PNG image, one traversal handle, and one binary file.
        let files = Value::list(vec![
            Value::str("doc:/1/notes.md"),
            Value::str("doc:/2/shot.png"),
            Value::str("doc:/3/../escape.txt"),
            Value::str("doc:/4/raw.bin"),
        ]);
        let ans = client
            .answer(&mut store, "stageDroppedFiles", &[files])
            .unwrap();
        let Answer::Later(_) = ans else {
            panic!("expected fs.stat for notes.md");
        };

        // notes.md stat -> readFile
        let ans = client
            .parse(
                &mut store,
                "stageDroppedFiles",
                &[],
                Outcome::Storage(br#"{"size":11,"isDirectory":false}"#.to_vec()),
            )
            .unwrap();
        assert!(matches!(ans, Answer::Later(_)));
        // "hello world" in base64 = aGVsbG8gd29ybGQ=
        let ans = client
            .parse(
                &mut store,
                "stageDroppedFiles",
                &[],
                Outcome::Storage(br#"{"base64":"aGVsbG8gd29ybGQ="}"#.to_vec()),
            )
            .unwrap();
        assert!(matches!(ans, Answer::Later(_)), "should advance to shot.png");

        // shot.png stat -> readFile
        let ans = client
            .parse(
                &mut store,
                "stageDroppedFiles",
                &[],
                Outcome::Storage(br#"{"size":67,"isDirectory":false}"#.to_vec()),
            )
            .unwrap();
        assert!(matches!(ans, Answer::Later(_)));
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
        let ans = client
            .parse(
                &mut store,
                "stageDroppedFiles",
                &[],
                Outcome::Storage(format!(r#"{{"base64":"{png_b64}"}}"#).into_bytes()),
            )
            .unwrap();
        assert!(matches!(ans, Answer::Later(_)), "should advance to raw.bin");

        // raw.bin stat -> readFile with NUL byte -> refused
        let ans = client
            .parse(
                &mut store,
                "stageDroppedFiles",
                &[],
                Outcome::Storage(br#"{"size":4,"isDirectory":false}"#.to_vec()),
            )
            .unwrap();
        assert!(matches!(ans, Answer::Later(_)));
        // [0x00, 0xff, 0x01, 0x02] in base64 = AP8BAg==
        let ans = client
            .parse(
                &mut store,
                "stageDroppedFiles",
                &[],
                Outcome::Storage(br#"{"base64":"AP8BAg=="}"#.to_vec()),
            )
            .unwrap();
        let Answer::Now(val) = ans else {
            panic!("expected final Ack");
        };
        let ack = Ack::from_value(&val).unwrap();
        assert!(!ack.ok);
        assert!(ack.error.contains("Refused invalid file handle"));
        assert!(ack.error.contains("Unsupported binary file: raw.bin"));

        // Both valid files ARE staged despite the skipped invalid ones.
        assert_eq!(client.staged_attachments.len(), 2);
        assert_eq!(client.staged_attachments[0].name, "notes.md");
        assert_eq!(
            client.staged_attachments[0].text.as_deref(),
            Some("hello world")
        );
        assert_eq!(client.staged_attachments[1].name, "shot.png");
        assert_eq!(
            client.staged_attachments[1].data_base64.as_deref(),
            Some(png_b64)
        );

        // 2. submitMessage packages attachments into C1Request::WorkSubmit and clears on Ok.
        let req = client
            .build_standard_rpc_request(
                "submitMessage",
                &[Value::str("p1"), Value::str("review these"), Value::str("review these")],
                None,
                None,
            )
            .unwrap();
        match req {
            C1Request::WorkSubmit { attachments, .. } => {
                assert_eq!(attachments.len(), 2);
                assert_eq!(attachments[0].name, "notes.md");
                assert_eq!(attachments[1].mime_type, "image/png");
            }
            other => panic!("expected WorkSubmit, got {other:?}"),
        }

        let ack_val = client.apply_standard_rpc_response(
            "submitMessage",
            Ok(C1Response::Ok { data: None }),
        );
        assert!(Ack::from_value(&ack_val).unwrap().ok);
        assert!(client.staged_attachments.is_empty());
    }
}
