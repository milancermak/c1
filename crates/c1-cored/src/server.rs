//! `C1CoreDaemon`: `c1.proto/1` Unix socket RPC server, multi-project slot coordinator,
//! 4-phase fenced project mobility, standby sync/takeover, and `WebGatewayDaemon` bridge.
//!
//! Coordinates all daemon and per-slot mutable state via lock-free Tokio actors and channels
//! (`mpsc`, `oneshot`, `watch`) and `Atomic*` primitives (`Mutex`/`RwLock` free).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use c1_proto::browser::{
    BrowserOpRequest, BrowserOpResponse, BrowserReadMode, BrowserSavedLoginView, BrowserTabView,
    BrowserTrustedInput, CapturedBrowserLogin,
};
use c1_proto::core::{
    AuthorityRecord, AuthorityState, BlockedEgressView, BrowserHandoffView, C1Request, C1Response,
    ChatSummaryView, CouncilView, CredentialStatusEntry, HostVerifyResult, LiveToolView,
    MessageView, ModelCatalogEntry, ModelSelection, MovedTarget, PendingApprovalView,
    PendingQuestionView, PolicyRuleView, ProjectExecutorView, ProjectModuleHookSpec,
    ProjectModuleToolSpec, ProjectModuleView, ProjectStatusPayload, ProjectSummary,
    RecoveryItemView, RunFailureView, ScheduleView, StandbyPeerView, SubmissionView,
    TimelineEventView, TrackedJobView, VerificationView, WorkAttachment,
    curated_egress_pack_views, find_curated_egress_pack, normalize_egress_host_pattern,
};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{
    BoundedJsonReader, BoundedLine, JsonLineWriter, RpcConnection, RpcConnector, RpcListener,
    UnixRpcConnector, UnixRpcListener,
};
use rpi_ai::{
    AssistantContentBlock, Credential, CredentialKind, ImageContent, Message, StopReason,
    TextContent, ToolResultContentBlock, UserContent, UserContentBlock, UserMessage,
    default_allowed_hosts_for_provider,
};
use rpi_codemode::{CodemodeSandbox, CodemodeSandboxOptions};
use rpi_durable::{
    ASSISTANT_ENTRY, AgentChange, COMPACTION_ENTRY, CommitChange, CommitPublication,
    ConversationId, ConversationQuery, DurableCodemodeOptions, EntryDraft, EntryId, EntryQuery,
    GENERATION_TASK_NAME, GatedStorage, Harness, HarnessOptions, HarnessSettings, LiveToolStatus,
    ModelRef, ParkResolution, ParkStatus, ROOT_CONVERSATION_ID, Registry, RegistryReader,
    SYSTEM_ENTRY, ScanOrder, Session, SessionOptions, SqliteStorage, Storage, SubmissionQuery,
    SubmissionState, SubmitInTxOutcome, SubmitInputOptions, SubmitWriteOptions, TOOL_RESULT_ENTRY,
    TaskId, TaskOutcome, TaskQuery, TaskState, TaskStatus, USER_ENTRY, WhenBusy, WhenIdle,
    build_conversation_snapshot, create_codemode_extension, is_valid_id, live_doc, parks_doc,
    read_context_session,
};
use rpi_foundation::{Context, JsonObject, JsonValue, background_context};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, watch};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::authority::move_protocol::{MoveFrozen, TransferActivateWire};
use crate::authority::{
    OpenSlotAuthorityPlan, ProjectLock, UpdateAuthorityOptions, checkpoint_and_read_snapshot_sync,
    init_or_read_authority_sync, open_hardened_project_storage, plan_open_slot_authority,
    project_db_path, project_lock_path, read_authority_sync, read_live_snapshot_copy_sync,
    sha256_bytes, stage_snapshot_sync, transition_move_activate, transition_move_commit_fence,
    transition_move_prepare, transition_move_rollback, transition_move_stage,
    transition_profile_sync_fence, transition_standby_receive, transition_takeover,
    update_authority_sync,
};
use crate::backups::{
    CreateProjectBackupParams, create_project_backup_sync, list_project_backups_sync,
    read_verified_backup_bytes_sync, verify_project_backup_sync,
};
use crate::browser::{
    BrowserHandoffOrigin, BrowserHandoffPhase, C1BrowserExtensionDeps, OnBrowserReauthFn,
    StoredBrowserHandoff, apply_resolve_browser_handoff, apply_start_browser_handoff,
    c1_browser_sessions_doc, create_browser_codemode_globals, create_c1_browser_extension,
    resolve_browser_handoff, resolve_matching_handoffs_on_slot, secondary_browser_catalog_tools,
};
use crate::browser_vault::{
    BrowserVaultStore, BrowserWebsiteCredential, InMemoryBrowserVaultStore,
    KeychainBrowserVaultOptions, KeychainBrowserVaultStore, canonical_vault_origin,
    mask_username_hint, parse_totp_input,
};
use crate::compaction::{
    C1CompactionStrategy, DEFAULT_KEEP_RECENT_TOKENS, DEFAULT_RESERVE_TOKENS,
    KvCacheTelemetryInput, c1_compaction_doc, compaction_doc_to_view, compute_kv_cache_telemetry,
    resolve_default_cache_retention,
};
use crate::credentials::{KeychainCredentialStore, KeychainStoreOptions};
use crate::exec_client::{
    BrowserOpParams, ExecClient, ExecHelloInfo, ExecStreamOpener, FsReadParams, JobCancelParams,
    parse_sandbox_tier,
};
use crate::glossary::{
    C1_MODULE_PRESETS, GlossaryChatMessage, GlossaryScanInput, find_module_preset,
    render_glossary_markdown, scan_glossary_candidates,
};
use crate::malleability::{
    C1CouncilRunnerTask, C1ScheduleRunnerTask, C1TimelineRecordTask, C1VerifyAnswerTask,
    CouncilTaskInput, ExplainPassageOptions, ModuleRuntimeDeps, ScheduleTaskInput, StoredChatMeta, StoredCouncilParticipant, StoredModuleHook,
    StoredModuleSpec, StoredModuleTool, StoredTimelineEvent, TimelineRecordInput,
    VerifyAnswerInput, answer_question, c1_chats_doc, c1_councils_doc, c1_executor_doc,
    c1_modules_doc, c1_questions_doc, c1_schedules_doc, c1_standby_doc, c1_timeline_doc,
    c1_verifications_doc, chat_to_view, council_to_view, create_c1_os_extension,
    explain_passage_with_model, is_safe_module_id, module_to_view, normalize_module_hooks,
    normalize_module_tools, parse_conversation_id, push_timeline_event, question_to_view,
    schedule_to_view, sync_modules_to_registry, timeline_to_view, verification_to_view,
};
use crate::mcp::{
    C1McpExtensionDeps, MCP_HTTP_EXECUTOR_SENTINEL, McpInvokeAccessTier,
    McpUpsertTransitionInput, StoredMcpServerConfig, TurnTailModuleInput, TurnTailModuleToolInput,
    apply_mcp_upsert_transition, apply_sync_diff_to_server, build_turn_tail_injection,
    c1_mcp_servers_doc, c1_turn_tail_state_doc, catalog_tool_to_view,
    create_c1_mcp_extension, has_unacknowledged_schema_change, is_safe_mcp_server_id,
    mcp_server_to_connect_config_with_egress, mcp_server_to_move_secret_view, mcp_server_to_view,
    recompute_server_config_digest, validate_and_prepare_mcp_invoke_call,
};
use crate::mcp_catalog::{CatalogSearchOptions, McpCatalogStore};
use crate::mcp_client::{
    McpAuthMode, McpClientError, McpClientManager, McpTransportKind, StdioCapabilityDeniedEvent,
    is_mcp_auth_error,
};
use crate::mcp_oauth::{
    McpOAuthManager, McpOAuthRefreshError, McpOAuthStartInput, ShortLivedTokenProvider,
    discover_mcp_auth_for_url,
};
use crate::mcp_secrets::{
    InMemoryMcpSecretStore, KeychainMcpSecretStore, KeychainMcpSecretStoreOptions, McpSecretBundle,
    McpSecretStore, McpServerSecretTransferEntry, is_disallowed_mcp_env_key,
    is_forbidden_mcp_header_name, is_safe_mcp_env_key, is_secret_like_mcp_env_key,
    is_secret_like_mcp_header_name, is_valid_mcp_header_name,
};
use crate::mcp_ssrf::{validate_cimd_url, validate_mcp_http_url, validate_mcp_oauth_http_url};
use crate::memory::{MemoryLinkInput, MemoryQueryOptions, MemoryUpsertInput, ProjectMemoryStore};
use crate::models::{BuildC1ModelsOptions, BuiltModels, C1ModelMode, build_c1_models};
use crate::module_share::{export_module_bundle, parse_module_bundle_or_link};
use crate::oauth::{OAuthFlowManager, oauth_provider_label, supports_oauth};
use crate::paths::load_or_create_core_keypair;
use crate::profile::{
    ProfileStore, ProfileSyncSnapshot, UpsertBrowserLoginMetaInput, UpsertHostInput,
    UpsertOperatorPreferenceInput, UpsertProjectInput,
};
use crate::records::ProjectRecordsStore;
use crate::remote_job::{ExecExtensionDeps, create_exec_extension};
use crate::security::{
    BrowserProfileAttachCheck, C1SecurityGate, CrossEpochRebindDecision, DecideApprovalParams,
    ExecutorIdentitySnapshot, GrantScope, McpGateResolution, PolicyRevokeFilter, PolicyScopeKind,
    RecordBlockedEgressInput, SecurityPolicyContext, StoredPolicyRule, ToolCallClassification,
    approvals_doc, blocked_egress_to_view, c1_blocked_egress_doc, c1_draft_doc, c1_jobs_doc,
    c1_policy_rules_doc, decide_parked_approval, dismiss_all_active_blocked_egress,
    is_sensitive_workspace_path, plan_cross_epoch_rebind, policy_rule_to_view,
    record_blocked_egress_entry, resolve_active_egress_hosts, resolve_matching_blocked_egress,
    revoke_policy_rules, sort_extensions_canonically, stored_approval_to_view,
};
use crate::shared::{
    BoxFuture, StdioMcpSessionHandle, StdioMcpSpawner, StdioMcpStartRequest, WebGatewayDaemon,
    extract_message_text, is_safe_id, strip_c1_turn_tail_tags,
};

const MAX_CORE_WIRE_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MUTATION_BUSY_GRACE_MS: u64 = 1_500;
const STANDBY_SYNC_DEBOUNCE_MS: u64 = 250;

const KNOWN_CREDENTIAL_PROVIDERS: &[&str] = &[
    "anthropic",
    "baseten",
    "cerebras",
    "cloudflare-ai-gateway",
    "deepseek",
    "fireworks",
    "github-copilot",
    "google",
    "google-gemini-cli",
    "google-antigravity",
    "google-vertex",
    "groq",
    "huggingface",
    "kimi-coding",
    "meta",
    "minimax",
    "mistral",
    "moonshotai",
    "nvidia",
    "openai",
    "openai-codex",
    "opencode",
    "opencode-go",
    "openrouter",
    "together",
    "typesafe",
    "vercel-ai-gateway",
    "xai",
    "zai",
];

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn short_random_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    let suffix: String = raw.chars().take(12).collect();
    format!("{prefix}-{suffix}")
}

fn slugify_project_id(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 36 {
            break;
        }
    }
    let clean = slug.trim_matches('-');
    let base = if clean.is_empty() { "proj" } else { clean };
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    format!("{base}-{suffix}")
}

fn error_resp(code: impl Into<String>, message: impl Into<String>) -> C1Response {
    C1Response::Error {
        code: code.into(),
        message: message.into(),
    }
}

fn project_moved_resp(project_id: &str, moved_to: &MovedTarget) -> C1Response {
    C1Response::ProjectMoved {
        project_id: project_id.to_owned(),
        moved_to: moved_to.clone(),
        message: format!(
            "Project {project_id} moved to {} ({}) at epoch {}",
            moved_to.owner_id, moved_to.socket, moved_to.epoch
        ),
    }
}

fn bump_change(tx: &watch::Sender<u64>) {
    tx.send_modify(|seq| {
        *seq = seq.wrapping_add(1);
    });
}

// ─── Public Configuration & Mobility Types ───────────────────────────────────

/// Startup authority mode for `C1CoreDaemon`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonMode {
    #[default]
    Active,
    Standby,
}

impl DaemonMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Standby => "standby",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "active" => Ok(Self::Active),
            "standby" => Ok(Self::Standby),
            other => Err(format!(
                "invalid daemon mode {other:?}; expected 'active' or 'standby'"
            )),
        }
    }
}

/// Configuration for starting a `C1CoreDaemon` instance.
#[derive(Clone)]
pub struct CoreDaemonConfig {
    pub socket_path: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub owner_id: String,
    pub project_id: String,
    pub project_name: Option<String>,
    pub workspace_path: PathBuf,
    pub execd_socket: String,
    pub core_keypair: Option<ComponentKeypair>,
    pub mode: DaemonMode,
    pub model_mode: C1ModelMode,
    pub faux_command: Option<String>,
    pub keychain_bin: Option<PathBuf>,
    pub keychain_service: Option<String>,
    pub allow_insecure_textual_keyring: bool,
    pub mcp_secrets: Option<Arc<dyn McpSecretStore>>,
}

impl std::fmt::Debug for CoreDaemonConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreDaemonConfig")
            .field("socket_path", &self.socket_path)
            .field("config_dir", &self.config_dir)
            .field("data_dir", &self.data_dir)
            .field("owner_id", &self.owner_id)
            .field("project_id", &self.project_id)
            .field("mode", &self.mode)
            .field("model_mode", &self.model_mode)
            .finish()
    }
}

/// Optional in-memory simulation and isolated-eval seams (`C1CoreDaemon::start_with_sim_hooks`).
#[derive(Clone, Default)]
pub struct CoreSimHooks {
    /// When set, `C1CoreDaemon` skips binding a real Unix socket on disk and advertises this
    /// logical endpoint (e.g., `sim://mac-core.sock`) in `ProfileStore` and `MovedTarget`.
    pub sim_endpoint: Option<String>,
    /// Custom peer-Core stream opener for `transfer.*`, `Hello`, and `profile.sync` RPCs.
    pub peer_stream_opener: Option<ExecStreamOpener>,
    /// Custom Executor stream opener injected into all `ExecClient` instances.
    pub exec_stream_opener: Option<ExecStreamOpener>,
    /// Optional isolated `CredentialStore` override (e.g. ephemeral `InMemoryCredentialStore`
    /// for live eval runs so the operator's host OS Keychain is never touched).
    pub credentials: Option<Arc<dyn rpi_ai::CredentialStore>>,
    /// Optional isolated `BrowserVaultStore` override for tests and simulations.
    pub browser_vault: Option<Arc<dyn BrowserVaultStore>>,
    /// Optional additional custom models to register onto `Models` on startup.
    pub extra_models: Vec<rpi_ai::Model>,
}

/// Aggregated token, cost, tool-call, and KV prefix-cache metrics for a single conversation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationEvalMetrics {
    pub assistant_turns: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub total_cost_usd: f64,
    pub provider_billed_turns: u64,
    pub tool_calls_total: u64,
    pub tool_errors_total: u64,
    pub tool_calls_by_name: BTreeMap<String, u64>,
    pub tool_errors_by_name: BTreeMap<String, u64>,
    #[serde(default)]
    pub tool_error_samples: Vec<String>,
    #[serde(default)]
    pub compaction_checkpoints: Vec<String>,
    #[serde(default)]
    pub exec_commands: Vec<String>,
    #[serde(default)]
    pub post_compaction_exec_commands: Vec<String>,
    pub cache_telemetry: c1_proto::core::KvCacheTelemetryView,
}

/// Phase-1 (`MovePrepare`) result for a fenced project relocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMove {
    pub project_id: String,
    pub name: String,
    pub workspace_path: String,
    pub db_path: PathBuf,
    pub source_epoch: u64,
}

/// Phase-2 (`MoveSnapshot`) verified SQLite + optional MCP secret transfer bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveSnapshotBundle {
    pub project_id: String,
    pub name: String,
    pub workspace_path: String,
    pub source_epoch: u64,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub mcp_secrets: Vec<McpServerSecretTransferEntry>,
}

/// Phase-3 (`MoveStage`) input applied on a standby/destination Core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveStageInput {
    pub project_id: String,
    pub name: String,
    pub workspace_path: String,
    pub new_epoch: u64,
    pub target_owner_id: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub mcp_secrets: Vec<McpServerSecretTransferEntry>,
}

// ─── Peer-to-Peer Wire Transfer Messages ─────────────────────────────────────

#[derive(Deserialize)]
struct WireTypePeek<'a> {
    #[serde(borrow, rename = "type")]
    kind: Option<&'a str>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransferStageWire {
    #[serde(rename = "type")]
    kind: String,
    project_id: String,
    name: String,
    workspace_path: String,
    new_epoch: u64,
    target_owner_id: String,
    snapshot_base64: String,
    sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mcp_secrets: Vec<McpServerSecretTransferEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransferStandbyReceiveWire {
    #[serde(rename = "type")]
    kind: String,
    project_id: String,
    name: String,
    workspace_path: String,
    epoch: u64,
    owner_id: String,
    owner_socket: String,
    snapshot_base64: String,
    sha256: String,
}

type BoxAsyncRead = std::pin::Pin<Box<dyn AsyncRead + Send>>;
type BoxAsyncWrite = std::pin::Pin<Box<dyn AsyncWrite + Send>>;

struct PeerCoreStream {
    reader: BoundedJsonReader<BoxAsyncRead>,
    writer: JsonLineWriter<BoxAsyncWrite>,
    _child: Option<Child>,
}

fn percent_decode_socket_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                char::from(bytes[idx + 1]).to_digit(16),
                char::from(bytes[idx + 2]).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_safe_ssh_token(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('-')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_remote_bin_path(bin: &str) -> bool {
    !bin.is_empty()
        && !bin.starts_with('-')
        && !bin.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&'
                        | '|'
                        | '`'
                        | '$'
                        | '<'
                        | '>'
                        | '\\'
                        | '\''
                        | '"'
                        | '\0'
                        | '\r'
                        | '\n'
                )
        })
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn spawn_peer_stdio_bridge(program: &str, args: &[String]) -> Result<PeerCoreStream, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn peer Core bridge ({program}): {e}"))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to capture peer bridge stdin".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture peer bridge stdout".to_owned())?;
    let r_box: BoxAsyncRead = Box::pin(stdout);
    let w_box: BoxAsyncWrite = Box::pin(stdin);
    Ok(PeerCoreStream {
        reader: BoundedJsonReader::new(r_box, MAX_CORE_WIRE_FRAME_BYTES),
        writer: JsonLineWriter::new(w_box),
        _child: Some(child),
    })
}

async fn open_peer_core_stream(
    endpoint: &str,
    peer_opener: Option<&ExecStreamOpener>,
) -> Result<PeerCoreStream, String> {
    if let Some(opener) = peer_opener {
        let (r_box, w_box) = opener(endpoint)
            .await
            .map_err(|e| format!("failed connecting to simulated peer Core {endpoint}: {e}"))?;
        return Ok(PeerCoreStream {
            reader: BoundedJsonReader::new(r_box, MAX_CORE_WIRE_FRAME_BYTES),
            writer: JsonLineWriter::new(w_box),
            _child: None,
        });
    }
    if endpoint.starts_with("ssh://") {
        let parsed =
            Url::parse(endpoint).map_err(|e| format!("invalid peer SSH endpoint URL: {e}"))?;
        let host = parsed.host_str().unwrap_or("");
        if !is_safe_ssh_token(host) {
            return Err(format!("Invalid SSH host in peer endpoint: {host}"));
        }
        let user = parsed.username();
        if !user.is_empty() && !is_safe_ssh_token(user) {
            return Err(format!("Invalid SSH user in peer endpoint: {user}"));
        }
        let remote_socket = percent_decode_socket_path(parsed.path());
        if !remote_socket.starts_with('/')
            || remote_socket.contains('\0')
            || remote_socket.contains('\r')
            || remote_socket.contains('\n')
        {
            return Err(format!(
                "Peer SSH endpoint must include an absolute remote socket path: {endpoint}"
            ));
        }
        let bin = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "bin").then(|| v.into_owned()))
            .unwrap_or_else(|| "c1-cored".to_owned());
        if !is_safe_remote_bin_path(&bin) {
            return Err(format!("Invalid remote binary path in peer endpoint: {bin}"));
        }
        let target = if user.is_empty() {
            host.to_owned()
        } else {
            format!("{user}@{host}")
        };
        let remote_cmd = format!(
            "{} attach --socket {}",
            shell_quote(&bin),
            shell_quote(&remote_socket)
        );
        let mut args = vec![
            "-T".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ConnectTimeout=10".to_owned(),
        ];
        if let Some(port) = parsed.port() {
            args.push("-p".to_owned());
            args.push(port.to_string());
        }
        args.push("--".to_owned());
        args.push(target);
        args.push(remote_cmd);
        return spawn_peer_stdio_bridge("ssh", &args);
    }

    if endpoint.starts_with("attach://") {
        let parsed =
            Url::parse(endpoint).map_err(|e| format!("invalid attach:// peer URL: {e}"))?;
        let socket_path = percent_decode_socket_path(parsed.path());
        if !socket_path.starts_with('/')
            || socket_path.contains('\0')
            || socket_path.contains('\r')
            || socket_path.contains('\n')
        {
            return Err(format!(
                "attach:// peer URL requires an absolute socket path: {endpoint}"
            ));
        }
        let bin = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "bin").then(|| v.into_owned()))
            .unwrap_or_else(|| "c1-cored".to_owned());
        if !is_safe_remote_bin_path(&bin) {
            return Err(format!("Invalid attach binary path in peer endpoint: {bin}"));
        }
        let args = vec!["attach".to_owned(), "--socket".to_owned(), socket_path];
        return spawn_peer_stdio_bridge(&bin, &args);
    }

    let unix_path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
    let conn = UnixRpcConnector::new(Path::new(unix_path))
        .connect()
        .await
        .map_err(|e| format!("failed connecting to peer Core socket {unix_path}: {e}"))?;
    let (_peer, read_half, write_half) = conn.into_split();
    let r_box: BoxAsyncRead = Box::pin(read_half);
    let w_box: BoxAsyncWrite = Box::pin(write_half);
    Ok(PeerCoreStream {
        reader: BoundedJsonReader::new(r_box, MAX_CORE_WIRE_FRAME_BYTES),
        writer: JsonLineWriter::new(w_box),
        _child: None,
    })
}

async fn send_peer_core_payload<T: Serialize>(
    endpoint: &str,
    payload: &T,
    timeout: Duration,
    peer_opener: Option<&ExecStreamOpener>,
) -> Result<C1Response, String> {
    let fut = async {
        let mut stream = open_peer_core_stream(endpoint, peer_opener).await?;
        let mut encoded = serde_json::to_string(payload)
            .map_err(|e| format!("failed encoding peer payload: {e}"))?;
        let send_res = stream.writer.send_line(&encoded).await;
        encoded.zeroize();
        send_res.map_err(|e| format!("failed sending peer payload to {endpoint}: {e}"))?;
        match stream.reader.recv_json::<C1Response>().await {
            Ok(Some(resp)) => Ok(resp),
            Ok(None) => Err(format!("peer Core {endpoint} closed stream without reply")),
            Err(err) => Err(format!("failed reading reply from peer Core {endpoint}: {err}")),
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("timed out waiting for peer Core {endpoint} after {timeout:?}"))?
}

// ─── Per-Slot Dynamic Runtime Bridges (Zero Mutex/RwLock) ────────────────────

#[derive(Clone)]
struct SlotExecBridge {
    project_id: String,
    exec_rx: watch::Receiver<ExecClient>,
    epoch: Arc<AtomicU64>,
    closing: Arc<AtomicBool>,
    mcp_secrets: Arc<dyn McpSecretStore>,
    mcp_oauth: McpOAuthManager,
    change_tx: Arc<watch::Sender<u64>>,
}

impl ExecExtensionDeps for SlotExecBridge {
    fn project_id(&self) -> &str {
        &self.project_id
    }

    fn get_exec_client(&self) -> ExecClient {
        self.exec_rx.borrow().clone()
    }

    fn get_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn is_core_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    fn mcp_secret_store(&self) -> Option<Arc<dyn McpSecretStore>> {
        Some(Arc::clone(&self.mcp_secrets))
    }

    fn short_lived_token_provider(&self) -> Option<Arc<dyn ShortLivedTokenProvider>> {
        Some(Arc::new(self.mcp_oauth.clone()))
    }

    fn notify_state_change(&self) {
        bump_change(&self.change_tx);
    }
}

impl StdioMcpSpawner for SlotExecBridge {
    fn start_stdio_mcp(
        &self,
        request: StdioMcpStartRequest,
    ) -> BoxFuture<'_, Result<StdioMcpSessionHandle, String>> {
        let client = self.exec_rx.borrow().clone();
        Box::pin(async move {
            client
                .start_stdio_mcp_session(request)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

struct SlotSecurityPolicy {
    project_id: String,
    name_rx: watch::Receiver<String>,
    epoch: Arc<AtomicU64>,
    exec_rx: watch::Receiver<ExecClient>,
    session_rx: watch::Receiver<Option<Session>>,
    profile: ProfileStore,
    mcp_catalog: McpCatalogStore,
    module_order_rx: watch::Receiver<Arc<Vec<String>>>,
}

impl SecurityPolicyContext for SlotSecurityPolicy {
    fn project_id(&self) -> &str {
        &self.project_id
    }

    fn get_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn get_executor_identity(&self) -> BoxFuture<'_, Result<ExecutorIdentitySnapshot, String>> {
        let client = self.exec_rx.borrow().clone();
        Box::pin(async move {
            let hello = client.hello().await.map_err(|e| e.to_string())?;
            Ok(ExecutorIdentitySnapshot {
                executor_id: hello.executor_id,
                executor_generation: hello.generation,
                workspace_root: hello.workspace_root,
            })
        })
    }

    fn resolve_mcp_invoke<'a>(
        &'a self,
        raw_args: &'a JsonValue,
    ) -> Option<BoxFuture<'a, McpGateResolution>> {
        let maybe_session = self.session_rx.borrow().clone();
        let catalog = self.mcp_catalog.clone();
        let exec_client = self.exec_rx.borrow().clone();
        Some(Box::pin(async move {
            let Some(session) = maybe_session else {
                return McpGateResolution::Denied {
                    code: "session_unavailable".to_owned(),
                    message: "Project session is not ready yet".to_owned(),
                    capability_denied: None,
                };
            };
            let bg = background_context();
            let servers = session
                .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items)
                .unwrap_or_default();

            let prepared =
                match validate_and_prepare_mcp_invoke_call(raw_args, &servers, &catalog).await {
                    Ok(ok) => ok,
                    Err(err) => {
                        return McpGateResolution::Denied {
                            code: err.code,
                            message: err.message,
                            capability_denied: None,
                        };
                    }
                };

            let executor_identity = match prepared.server.transport {
                McpTransportKind::StreamableHttp => ExecutorIdentitySnapshot {
                    executor_id: MCP_HTTP_EXECUTOR_SENTINEL.to_owned(),
                    executor_generation: MCP_HTTP_EXECUTOR_SENTINEL.to_owned(),
                    workspace_root: String::new(),
                },
                McpTransportKind::Stdio => match exec_client.hello().await {
                    Ok(h) => ExecutorIdentitySnapshot {
                        executor_id: h.executor_id,
                        executor_generation: h.generation,
                        workspace_root: h.workspace_root,
                    },
                    Err(err) => {
                        return McpGateResolution::Denied {
                            code: "executor_unavailable".to_owned(),
                            message: format!(
                                "Executor unavailable for stdio MCP server \"{}\": {err}",
                                prepared.server.server_id
                            ),
                            capability_denied: None,
                        };
                    }
                },
            };

            let classification = match prepared.access_tier {
                McpInvokeAccessTier::ReadOnlyAuto => ToolCallClassification {
                    tier: 1,
                    sandbox: None,
                    allow_sensitive: false,
                    risk_reason: format!(
                        "Read-only MCP tool {}/{}",
                        prepared.server.server_id, prepared.tool.tool_name
                    ),
                    can_grant_epoch: false,
                    policy_scope_kind: None,
                },
                McpInvokeAccessTier::ServerWrite => ToolCallClassification {
                    tier: 2,
                    sandbox: None,
                    allow_sensitive: false,
                    risk_reason: format!(
                        "External MCP write tool {}/{}",
                        prepared.server.server_id, prepared.tool.tool_name
                    ),
                    can_grant_epoch: true,
                    policy_scope_kind: Some(PolicyScopeKind::McpServerWrite),
                },
                McpInvokeAccessTier::ExplicitPerCall => {
                    let reason = if prepared.schema_change_pending {
                        format!(
                            "MCP server \"{}\" catalog schema changed since last acknowledgment",
                            prepared.server.server_id
                        )
                    } else {
                        format!(
                            "Destructive MCP tool {}/{} requires explicit per-call approval",
                            prepared.server.server_id, prepared.tool.tool_name
                        )
                    };
                    ToolCallClassification {
                        tier: 3,
                        sandbox: None,
                        allow_sensitive: false,
                        risk_reason: reason,
                        can_grant_epoch: false,
                        policy_scope_kind: None,
                    }
                }
            };

            let mut eff_map = JsonObject::new();
            eff_map.insert(
                "server".to_owned(),
                JsonValue::String(prepared.server.server_id.clone()),
            );
            eff_map.insert(
                "tool".to_owned(),
                JsonValue::String(prepared.tool.tool_name.clone()),
            );
            eff_map.insert(
                "arguments".to_owned(),
                JsonValue::Object(prepared.validated_args),
            );
            let catalog_digest = prepared
                .server
                .catalog_digest
                .clone()
                .unwrap_or_else(|| prepared.tool.schema_hash.clone());

            McpGateResolution::Resolved {
                effective_args: JsonValue::Object(eff_map),
                classification,
                executor_identity,
                mcp_server_id: prepared.server.server_id,
                mcp_tool_name: prepared.tool.tool_name,
                mcp_config_digest: prepared.server.config_digest,
                mcp_catalog_digest: catalog_digest,
            }
        }))
    }

    fn get_module_order(&self, module_id: &str) -> usize {
        self.module_order_rx
            .borrow()
            .iter()
            .position(|m| m == module_id)
            .unwrap_or(usize::MAX)
    }

    fn project_display_name(&self) -> String {
        let name = self.name_rx.borrow().clone();
        if name.trim().is_empty() {
            self.project_id.clone()
        } else {
            name
        }
    }

    fn check_browser_profile_requires_attachment<'a>(
        &'a self,
        profile_id: &'a str,
    ) -> BoxFuture<'a, BrowserProfileAttachCheck> {
        let profile_store = self.profile.clone();
        let exec_client = self.exec_rx.borrow().clone();
        let project_id = self.project_id.clone();
        let epoch = self.get_epoch();
        Box::pin(async move {
            let saved = match profile_store
                .list_browser_logins(Some(profile_id), false)
                .await
            {
                Ok(list) => list,
                Err(err) => {
                    return BrowserProfileAttachCheck::ExecutorUnavailable(format!(
                        "failed querying profile browser logins: {err}"
                    ));
                }
            };
            if !saved.is_empty() {
                return BrowserProfileAttachCheck::Required {
                    saved_origins: saved.into_iter().map(|v| v.origin).collect(),
                };
            }
            let op_fut = exec_client.browser_op(BrowserOpParams {
                project_id,
                epoch,
                idempotency_key: format!("gate-prof-{}", Uuid::now_v7().simple()),
                request: BrowserOpRequest::CheckProfileState {
                    profile_id: profile_id.to_owned(),
                },
                expected_hello: None,
            });
            match tokio::time::timeout(Duration::from_millis(800), op_fut).await {
                Ok(Ok((
                    _,
                    BrowserOpResponse::ProfileState {
                        has_existing_data: true,
                        ..
                    },
                ))) => BrowserProfileAttachCheck::Required {
                    saved_origins: Vec::new(),
                },
                Ok(Ok((
                    _,
                    BrowserOpResponse::ProfileState {
                        has_existing_data: false,
                        ..
                    },
                ))) => BrowserProfileAttachCheck::NotRequired,
                Ok(Ok(_)) => BrowserProfileAttachCheck::ExecutorUnavailable(
                    "unexpected response to CheckProfileState".to_owned(),
                ),
                Ok(Err(err)) => BrowserProfileAttachCheck::ExecutorUnavailable(err.message),
                Err(_) => BrowserProfileAttachCheck::ExecutorUnavailable(
                    "CheckProfileState timed out after 800ms".to_owned(),
                ),
            }
        })
    }
}

struct ModuleSyncCmd {
    registry: Registry,
    modules: BTreeMap<String, StoredModuleSpec>,
    deps: ModuleRuntimeDeps,
    reply: oneshot::Sender<Result<(), String>>,
}

#[derive(Clone)]
struct ModuleSyncActor {
    tx: mpsc::UnboundedSender<ModuleSyncCmd>,
}

impl ModuleSyncActor {
    fn spawn() -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<ModuleSyncCmd>();
        tokio::spawn(async move {
            let mut installed_ids = BTreeSet::new();
            while let Some(cmd) = rx.recv().await {
                let res = sync_modules_to_registry(
                    &cmd.registry,
                    &cmd.modules,
                    &mut installed_ids,
                    &cmd.deps,
                )
                .map_err(|e| e.to_string());
                let _ = cmd.reply.send(res);
            }
        });
        Self { tx }
    }

    async fn sync(
        &self,
        registry: Registry,
        modules: BTreeMap<String, StoredModuleSpec>,
        deps: ModuleRuntimeDeps,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ModuleSyncCmd {
                registry,
                modules,
                deps,
                reply: tx,
            })
            .map_err(|_| "ModuleSyncActor closed".to_owned())?;
        rx.await
            .map_err(|_| "ModuleSyncActor dropped reply".to_owned())?
    }
}

// ─── Project Slot Handle & Assembly ──────────────────────────────────────────

type InspectProjectFn =
    Arc<dyn Fn(String, Option<String>) -> BoxFuture<'static, String> + Send + Sync>;

#[derive(Clone)]
struct SlotHandle {
    project_id: String,
    name_rx: watch::Receiver<String>,
    workspace_path: String,
    db_path: PathBuf,
    read_only: bool,
    authority: Option<AuthorityRecord>,
    epoch: Arc<AtomicU64>,
    closing: Arc<AtomicBool>,
    exec_tx: Arc<watch::Sender<ExecClient>>,
    exec_rx: watch::Receiver<ExecClient>,
    standby_tx: Arc<watch::Sender<Option<StandbyPeerView>>>,
    standby_rx: watch::Receiver<Option<StandbyPeerView>>,
    module_order_tx: Arc<watch::Sender<Arc<Vec<String>>>>,
    module_sync: ModuleSyncActor,
    module_deps: ModuleRuntimeDeps,
    storage: GatedStorage<SqliteStorage>,
    harness: Harness,
    memory: ProjectMemoryStore,
    records: ProjectRecordsStore,
    mcp_catalog: McpCatalogStore,
    mcp_clients: McpClientManager,
}

impl SlotHandle {
    fn authority(&self) -> Option<AuthorityRecord> {
        self.authority.clone()
    }

    fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn exec_client(&self) -> ExecClient {
        self.exec_rx.borrow().clone()
    }

    fn project_name(&self) -> String {
        self.name_rx.borrow().clone()
    }

    async fn resolve_egress_hosts(&self, ctx: &Context) -> Vec<String> {
        let Ok(Ok(hello)) =
            tokio::time::timeout(Duration::from_millis(500), self.exec_client().hello()).await
        else {
            return Vec::new();
        };
        let Some(policy_doc) = self
            .harness
            .session()
            .snapshot_conversation(c1_policy_rules_doc(), ROOT_CONVERSATION_ID, ctx)
            .await
            .ok()
            .flatten()
        else {
            return Vec::new();
        };
        resolve_active_egress_hosts(
            Some(&policy_doc),
            &self.project_id,
            self.current_epoch(),
            &hello.executor_id,
            &hello.generation,
            &hello.workspace_root,
        )
    }

    async fn sync_modules(&self) -> Result<(), String> {
        let bg = background_context();
        let modules = self
            .harness
            .session()
            .snapshot_conversation(c1_modules_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .map_err(|e| e.to_string())?
            .map(|d| d.items)
            .unwrap_or_default();
        let mut order: Vec<String> = modules.keys().cloned().collect();
        order.sort();
        let _ = self.module_order_tx.send(Arc::new(order));
        self.module_sync
            .sync(
                self.harness.registry().clone(),
                modules,
                self.module_deps.clone(),
            )
            .await
    }

    async fn shutdown_slot(&self, fence_first: bool) {
        self.closing.store(true, Ordering::Release);
        if fence_first {
            self.storage.fence();
        }
        let bg = background_context();
        let _ = self.harness.close(&bg).await;
        let _ = self.mcp_clients.close_all().await;
        let _ = self.mcp_catalog.close().await;
        let _ = self.records.close().await;
        let _ = self.memory.close().await;
    }
}

struct OpenSlotParams {
    project_id: String,
    name: String,
    workspace_path: String,
    data_dir: PathBuf,
    owner_id: String,
    owner_socket: String,
    default_execd_socket: String,
    exec_stream_opener: Option<ExecStreamOpener>,
    core_keypair: ComponentKeypair,
    daemon_mode: DaemonMode,
    built_models: BuiltModels,
    default_model: ModelSelection,
    mcp_secrets: Arc<dyn McpSecretStore>,
    mcp_oauth: McpOAuthManager,
    browser_vault: Arc<dyn BrowserVaultStore>,
    codemode_sandbox: Arc<CodemodeSandbox>,
    profile: ProfileStore,
    change_tx: Arc<watch::Sender<u64>>,
    standby_sync_tx: mpsc::UnboundedSender<String>,
    inspect_cb: InspectProjectFn,
    reauth_cb: OnBrowserReauthFn,
    force_read_only: bool,
    existing_lock: Option<ProjectLock>,
}

fn spawn_slot_commit_observer(
    project_id: String,
    harness: Harness,
    change_tx: Arc<watch::Sender<u64>>,
    standby_sync_tx: mpsc::UnboundedSender<String>,
) {
    let Ok(mut commit_rx) = harness.session().observe_commits() else {
        return;
    };
    tokio::spawn(async move {
        let mut handled_gen_tasks: BTreeSet<TaskId> = BTreeSet::new();
        let mut watched_verifier_tasks: BTreeMap<TaskId, ConversationId> = BTreeMap::new();

        while let Some(publication) = commit_rx.recv().await {
            bump_change(&change_tx);
            let has_non_standby_mutation = publication.changes.iter().any(|change| match change {
                CommitChange::DocumentChange { record, .. }
                | CommitChange::DocumentRetire { record, .. }
                | CommitChange::DocumentCopy { record, .. } => {
                    record.kind != crate::malleability::C1_STANDBY_DOC_KIND
                }
                _ => true,
            });
            if has_non_standby_mutation {
                let _ = standby_sync_tx.send(project_id.clone());
            }
            process_commit_hooks(
                &harness,
                &publication,
                &mut handled_gen_tasks,
                &mut watched_verifier_tasks,
            )
            .await;
        }
    });
}

async fn process_commit_hooks(
    harness: &Harness,
    publication: &CommitPublication,
    handled_gen_tasks: &mut BTreeSet<TaskId>,
    watched_verifier_tasks: &mut BTreeMap<TaskId, ConversationId>,
) {
    let bg = background_context();
    for change in &publication.changes {
        let CommitChange::Task(task_rec) = change else {
            continue;
        };

        if let Some(&target_conv_id) = watched_verifier_tasks.get(&task_rec.id)
            && let TaskState::Terminal {
                outcome: TaskOutcome::Completed { ref result },
            } = task_rec.state
        {
            watched_verifier_tasks.remove(&task_rec.id);
            if let Some(cont_prompt) = result.get("continue").and_then(JsonValue::as_str)
                && let Ok(conv) = harness.conversation(target_conv_id, &bg).await
            {
                let _ = conv.submit_text(cont_prompt.to_owned(), &bg).await;
            }
            continue;
        }

        if task_rec.kind != GENERATION_TASK_NAME {
            continue;
        }
        let TaskState::Terminal {
            outcome: TaskOutcome::Completed { ref result },
        } = task_rec.state
        else {
            continue;
        };
        if !handled_gen_tasks.insert(task_rec.id) {
            continue;
        }
        if handled_gen_tasks.len() > 512
            && let Some(&oldest) = handled_gen_tasks.iter().next()
        {
            handled_gen_tasks.remove(&oldest);
        }

        let Some(modules_doc) = harness
            .session()
            .snapshot_conversation(c1_modules_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
        else {
            continue;
        };

        let answer_entry_id = result
            .get("answerEntryId")
            .and_then(JsonValue::as_i64)
            .map(|id| id.to_string());
        let conv_id = task_rec.conversation_id;

        for spec in modules_doc.items.values().filter(|m| m.enabled) {
            for hook in &spec.hooks {
                if hook.trigger == "afterRun" && hook.action == "record_timeline" {
                    let ev_kind = hook
                        .event_kind
                        .clone()
                        .unwrap_or_else(|| "run_completed".to_owned());
                    let task_spec = C1TimelineRecordTask::spec();
                    let mod_id = spec.module_id.clone();
                    let mod_name = spec.name.clone();
                    let chat_str = conv_id.to_string();
                    let entry_str = answer_entry_id.clone();
                    if harness
                        .session()
                        .commit(
                            move |tx| {
                                let task_spec = task_spec.clone();
                                let ev_kind = ev_kind.clone();
                                let mod_id = mod_id.clone();
                                let mod_name = mod_name.clone();
                                let chat_str = chat_str.clone();
                                let entry_str = entry_str.clone();
                                async move {
                                    let mut opts =
                                        rpi_durable::TaskOptions::conversation_owned(
                                            ROOT_CONVERSATION_ID,
                                        );
                                    opts.background = true;
                                    tx.create_task(
                                        &task_spec,
                                        TimelineRecordInput {
                                            event_kind: ev_kind,
                                            source: format!("module:{mod_id}"),
                                            title: format!("{mod_name}: turn completed"),
                                            detail: None,
                                            chat_id: Some(chat_str),
                                            entry_id: entry_str,
                                        },
                                        opts,
                                    )
                                    .await
                                }
                            },
                            &bg,
                        )
                        .await
                        .is_ok()
                    {
                        harness.scheduler().wake();
                    }
                } else if hook.trigger == "onYield" && hook.action == "verify_answer" {
                    let ctx_view = read_context_session(harness.session(), conv_id, &bg)
                        .await
                        .ok();
                    let last_user = ctx_view
                        .as_ref()
                        .and_then(|v| {
                            v.messages
                                .iter()
                                .rev()
                                .find(|m| matches!(m, Message::User(_)))
                        })
                        .map(|m| strip_c1_turn_tail_tags(&extract_message_text(m)))
                        .unwrap_or_default();
                    if last_user.starts_with("Independent read-only verifier reported concerns:") {
                        continue;
                    }
                    let goal = if last_user.is_empty() {
                        format!("Verify latest response in module {}", spec.name)
                    } else {
                        last_user.chars().take(240).collect()
                    };
                    let ver_id = short_random_id("ver");
                    if let Ok(v_tid) = C1VerifyAnswerTask::spawn(
                        harness,
                        VerifyAnswerInput {
                            verification_id: ver_id,
                            target_conversation_id: conv_id.to_string(),
                            target_entry_id: answer_entry_id.clone(),
                            goal,
                            answer_text: None,
                            provider: None,
                            model_id: None,
                            trigger: "on_yield".to_owned(),
                            continue_on_concerns: hook.continue_on_concerns,
                        },
                        &bg,
                    )
                    .await
                        && hook.continue_on_concerns
                    {
                        watched_verifier_tasks.insert(v_tid, conv_id);
                    }
                }
            }
        }
    }
}

async fn open_project_slot(
    params: OpenSlotParams,
) -> Result<(SlotHandle, Option<ProjectLock>), String> {
    Box::pin(open_project_slot_inner(params)).await
}

async fn open_project_slot_inner(
    params: OpenSlotParams,
) -> Result<(SlotHandle, Option<ProjectLock>), String> {
    let db_path = project_db_path(&params.data_dir, &params.project_id);
    if !params.workspace_path.trim().is_empty() {
        let _ = std::fs::create_dir_all(&params.workspace_path);
    }

    let existing_auth = read_authority_sync(&db_path)?;
    let profile_summary = params
        .profile
        .get_project(&params.project_id)
        .await
        .ok()
        .flatten();
    let authority_plan = plan_open_slot_authority(
        existing_auth.as_ref(),
        profile_summary.as_ref(),
        &params.owner_id,
        params.daemon_mode == DaemonMode::Standby,
        params.force_read_only,
    )?;

    let (read_only, authority, lock) = match authority_plan {
        OpenSlotAuthorityPlan::OpenReadOnly(auth_opt) => (true, auth_opt, None),
        OpenSlotAuthorityPlan::AutoFenceAndOpenReadOnly {
            moved_to,
            source_epoch,
        } => {
            let fenced_auth = update_authority_sync(
                &db_path,
                AuthorityState::Fenced,
                Some(UpdateAuthorityOptions {
                    epoch: Some(source_epoch),
                    owner_id: Some(params.owner_id.clone()),
                    moved_to: Some(moved_to),
                }),
            )?;
            (true, Some(fenced_auth), None)
        }
        OpenSlotAuthorityPlan::PromoteFreezingToActive { epoch } => {
            let mut lk = match params.existing_lock {
                Some(held) => held,
                None => {
                    let mut fresh = ProjectLock::new(project_lock_path(
                        &params.data_dir,
                        &params.project_id,
                    ));
                    fresh.acquire(&params.owner_id)?;
                    fresh
                }
            };
            let normalized_auth = match update_authority_sync(
                &db_path,
                AuthorityState::Active,
                Some(UpdateAuthorityOptions {
                    epoch: Some(epoch),
                    owner_id: Some(params.owner_id.clone()),
                    moved_to: None,
                }),
            ) {
                Ok(updated) => updated,
                Err(err) => {
                    lk.release();
                    return Err(err);
                }
            };
            (false, Some(normalized_auth), Some(lk))
        }
        OpenSlotAuthorityPlan::OpenWritable(auth) => {
            let lk = match params.existing_lock {
                Some(held) => held,
                None => {
                    let mut fresh = ProjectLock::new(project_lock_path(
                        &params.data_dir,
                        &params.project_id,
                    ));
                    fresh.acquire(&params.owner_id)?;
                    fresh
                }
            };
            (false, Some(auth), Some(lk))
        }
        OpenSlotAuthorityPlan::InitActive { epoch } => {
            let mut lk = match params.existing_lock {
                Some(held) => held,
                None => {
                    let mut fresh = ProjectLock::new(project_lock_path(
                        &params.data_dir,
                        &params.project_id,
                    ));
                    fresh.acquire(&params.owner_id)?;
                    fresh
                }
            };
            let created_auth = match init_or_read_authority_sync(
                &db_path,
                &params.project_id,
                &params.owner_id,
                epoch,
            ) {
                Ok(a) => a,
                Err(err) => {
                    lk.release();
                    return Err(err);
                }
            };
            (false, Some(created_auth), Some(lk))
        }
    };

    let sqlite_storage = open_hardened_project_storage(&db_path, read_only).await?;
    let gated_storage = GatedStorage::new(sqlite_storage);

    let memory = ProjectMemoryStore::open_lazy(&db_path, read_only)?;
    if !read_only {
        memory.ensure_schema().await?;
    }

    let records = ProjectRecordsStore::open_lazy(&db_path, read_only)?;
    if !read_only {
        records.ensure_schema().await?;
    }

    let mcp_catalog = if read_only && !db_path.exists() {
        McpCatalogStore::in_memory()?
    } else {
        match McpCatalogStore::open(&db_path) {
            Ok(store) => store,
            Err(_) if read_only => McpCatalogStore::in_memory()?,
            Err(err) => return Err(err),
        }
    };
    if !read_only {
        let _ = mcp_catalog
            .replace_server_tools(
                "c1.browser",
                "C1 Browser",
                secondary_browser_catalog_tools(),
            )
            .await;
    }

    let initial_epoch = authority.as_ref().map_or(1, |a| a.epoch);
    let epoch = Arc::new(AtomicU64::new(initial_epoch));
    let closing = Arc::new(AtomicBool::new(false));

    let initial_exec = match params.exec_stream_opener.clone() {
        Some(opener) => ExecClient::with_stream_opener(
            params.default_execd_socket.clone(),
            c1_proto::ticket::TicketSigner::new(params.core_keypair.clone()),
            opener,
        ),
        None => ExecClient::new(
            params.default_execd_socket.clone(),
            params.core_keypair.clone(),
        ),
    };
    let (exec_tx, exec_rx) = watch::channel(initial_exec);
    let exec_tx = Arc::new(exec_tx);

    let exec_bridge = SlotExecBridge {
        project_id: params.project_id.clone(),
        exec_rx: exec_rx.clone(),
        epoch: Arc::clone(&epoch),
        closing: Arc::clone(&closing),
        mcp_secrets: Arc::clone(&params.mcp_secrets),
        mcp_oauth: params.mcp_oauth.clone(),
        change_tx: Arc::clone(&params.change_tx),
    };

    let (session_tx, session_rx) = watch::channel::<Option<Session>>(None);
    let (registry_tx, registry_rx) = watch::channel::<Option<Registry>>(None);
    let (module_order_tx, module_order_rx) = watch::channel(Arc::new(Vec::<String>::new()));
    let module_order_tx = Arc::new(module_order_tx);
    let module_sync = ModuleSyncActor::spawn();

    let session_rx_for_cap_denied = session_rx.clone();
    let epoch_for_cap_denied = Arc::clone(&epoch);
    let change_tx_for_cap_denied = Arc::clone(&params.change_tx);
    let on_capability_denied: crate::mcp_client::McpCapabilityDeniedFn = Arc::new(
        move |ev: StdioCapabilityDeniedEvent| -> BoxFuture<'static, ()> {
            let maybe_sess = session_rx_for_cap_denied.borrow().clone();
            let current_epoch = epoch_for_cap_denied.load(Ordering::Acquire);
            let change_tx = Arc::clone(&change_tx_for_cap_denied);
            Box::pin(async move {
                let Some(sess) = maybe_sess else {
                    return;
                };
                if sess.is_read_only() {
                    return;
                }
                let bg = background_context();
                let now_ms = now_unix_ms();
                let executor_id = ev.executor_id;
                let executor_generation = ev.executor_generation;
                let workspace_root = ev.workspace_root;
                let denied = ev.denied;
                let source = format!("mcp:{}", ev.server_id);
                let detail = denied.reason.clone();
                let target = denied.target.clone();
                let kind = denied.kind;
                let _ = sess
                    .commit(
                        move |tx| {
                            let executor_id = executor_id.clone();
                            let executor_generation = executor_generation.clone();
                            let workspace_root = workspace_root.clone();
                            let source = source.clone();
                            let denied = denied.clone();
                            let detail = detail.clone();
                            let target = target.clone();
                            async move {
                                if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                                    tx.create_root_conversation().await?;
                                }
                                if matches!(
                                    denied.kind,
                                    c1_proto::exec::CapabilityKind::NetworkHost
                                        | c1_proto::exec::CapabilityKind::SecretHostMismatch
                                ) {
                                    let mut doc = tx
                                        .conversation_doc(
                                            c1_blocked_egress_doc(),
                                            ROOT_CONVERSATION_ID,
                                        )
                                        .await?;
                                    record_blocked_egress_entry(
                                        &mut doc,
                                        &RecordBlockedEgressInput {
                                            denied: &denied,
                                            source: &source,
                                            call_id: None,
                                            epoch: current_epoch,
                                            executor_id: &executor_id,
                                            executor_generation: &executor_generation,
                                            workspace_root: &workspace_root,
                                            now_ms,
                                        },
                                    );
                                    doc.flush()?;
                                }

                                let mut timeline = tx
                                    .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                    .await?;
                                let title = match kind {
                                    c1_proto::exec::CapabilityKind::SecretHostMismatch => {
                                        format!("Blocked credential transmission to {target}")
                                    }
                                    c1_proto::exec::CapabilityKind::NetworkHost => {
                                        format!("Blocked outbound HTTPS to {target}")
                                    }
                                    _ => format!("Blocked capability access to {target}"),
                                };
                                push_timeline_event(
                                    &mut timeline,
                                    StoredTimelineEvent {
                                        event_id: short_random_id("evt"),
                                        kind: "capability_denied".to_owned(),
                                        source,
                                        title,
                                        detail: Some(detail),
                                        chat_id: None,
                                        entry_id: None,
                                        created_at_ms: now_ms,
                                    },
                                );
                                timeline.flush()?;
                                Ok(())
                            }
                        },
                        &bg,
                    )
                    .await;
                bump_change(&change_tx);
            })
        },
    );

    let mcp_clients = McpClientManager::new(crate::mcp_client::McpClientManagerOptions {
        idle_timeout: None,
        request_timeout: None,
        stdio_spawner: Some(Arc::new(exec_bridge.clone())),
        on_capability_denied: Some(on_capability_denied),
    });

    let session_rx_for_mcp_servers = session_rx.clone();
    let get_servers = Arc::new(move || -> BoxFuture<'static, BTreeMap<String, StoredMcpServerConfig>> {
        let maybe_sess = session_rx_for_mcp_servers.borrow().clone();
        Box::pin(async move {
            let Some(sess) = maybe_sess else {
                return BTreeMap::new();
            };
            let bg = background_context();
            sess.snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items)
                .unwrap_or_default()
        })
    });

    let session_rx_for_mcp_mods = session_rx.clone();
    let get_modules = Arc::new(move || -> BoxFuture<'static, BTreeMap<String, TurnTailModuleInput>> {
        let maybe_sess = session_rx_for_mcp_mods.borrow().clone();
        Box::pin(async move {
            let Some(sess) = maybe_sess else {
                return BTreeMap::new();
            };
            let bg = background_context();
            let raw = sess
                .snapshot_conversation(c1_modules_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items)
                .unwrap_or_default();
            raw.into_iter()
                .map(|(k, v)| (k, stored_module_to_turn_tail(&v)))
                .collect()
        })
    });

    let session_rx_for_auth_req = session_rx.clone();
    let change_tx_for_auth_req = Arc::clone(&params.change_tx);
    let mark_auth_required = (!read_only).then(|| -> crate::mcp::MarkServerAuthRequiredFn {
        Arc::new(move |server_id: String, reason: String| {
            let maybe_sess = session_rx_for_auth_req.borrow().clone();
            let change_tx = Arc::clone(&change_tx_for_auth_req);
            Box::pin(async move {
                let Some(sess) = maybe_sess else {
                    return;
                };
                if sess.is_read_only() {
                    return;
                }
                let bg = background_context();
                let now_ms = now_unix_ms();
                let _ = sess
                    .commit(
                        move |tx| {
                            let sid = server_id.clone();
                            let reason = reason.clone();
                            async move {
                                let mut doc = tx
                                    .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                                    .await?;
                                if let Some(srv) = doc.items.get_mut(&sid) {
                                    srv.auth_required = true;
                                    let oauth_lost = srv.auth_mode == McpAuthMode::OAuth;
                                    if oauth_lost {
                                        srv.oauth_connected = false;
                                        srv.oauth_granted_scope = None;
                                        srv.oauth_expires_at_ms = None;
                                        srv.config_digest = recompute_server_config_digest(srv);
                                    }
                                    srv.last_error = Some(reason);
                                    srv.updated_at_ms = now_ms;
                                    doc.flush()?;
                                    if oauth_lost {
                                        let mut policy_doc = tx
                                            .conversation_doc(
                                                c1_policy_rules_doc(),
                                                ROOT_CONVERSATION_ID,
                                            )
                                            .await?;
                                        if revoke_policy_rules(
                                            &mut policy_doc,
                                            &PolicyRevokeFilter::McpServer(sid),
                                            now_ms,
                                        ) > 0
                                        {
                                            policy_doc.flush()?;
                                        }
                                    }
                                }
                                Ok(())
                            }
                        },
                        &bg,
                    )
                    .await;
                bump_change(&change_tx);
            })
        })
    });

    let session_rx_for_egress = session_rx.clone();
    let exec_rx_for_egress = exec_rx.clone();
    let epoch_for_egress = Arc::clone(&epoch);
    let project_id_for_egress = params.project_id.clone();
    let get_egress_hosts: crate::mcp::GetEgressHostsFn = Arc::new(move || {
        let maybe_sess = session_rx_for_egress.borrow().clone();
        let exec_client = exec_rx_for_egress.borrow().clone();
        let current_epoch = epoch_for_egress.load(Ordering::Acquire);
        let project_id = project_id_for_egress.clone();
        Box::pin(async move {
            let Some(sess) = maybe_sess else {
                return Vec::new();
            };
            let Ok(Ok(hello)) =
                tokio::time::timeout(Duration::from_millis(500), exec_client.hello()).await
            else {
                return Vec::new();
            };
            let bg = background_context();
            let Some(policy_doc) = sess
                .snapshot_conversation(c1_policy_rules_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
            else {
                return Vec::new();
            };
            resolve_active_egress_hosts(
                Some(&policy_doc),
                &project_id,
                current_epoch,
                &hello.executor_id,
                &hello.generation,
                &hello.workspace_root,
            )
        })
    });

    let session_rx_for_step_up = session_rx.clone();
    let change_tx_for_step_up = Arc::clone(&params.change_tx);
    let mark_oauth_step_up = (!read_only).then(|| -> crate::mcp::MarkServerOAuthStepUpFn {
        Arc::new(
            move |server_id: String,
                  required_scope: Option<String>,
                  resource_metadata_url: Option<String>,
                  reason: String| {
                let maybe_sess = session_rx_for_step_up.borrow().clone();
                let change_tx = Arc::clone(&change_tx_for_step_up);
                Box::pin(async move {
                    let Some(sess) = maybe_sess else {
                        return;
                    };
                    if sess.is_read_only() {
                        return;
                    }
                    let bg = background_context();
                    let now_ms = now_unix_ms();
                    let _ = sess
                        .commit(
                            move |tx| {
                                let sid = server_id.clone();
                                let req_scope = required_scope.clone();
                                let rm_url = resource_metadata_url.clone();
                                let reason = reason.clone();
                                async move {
                                    let mut doc = tx
                                        .conversation_doc(
                                            c1_mcp_servers_doc(),
                                            ROOT_CONVERSATION_ID,
                                        )
                                        .await?;
                                    if let Some(srv) = doc.items.get_mut(&sid) {
                                        srv.auth_required = true;
                                        if req_scope.is_some() {
                                            srv.oauth_required_scope = req_scope;
                                        }
                                        if rm_url.is_some() {
                                            srv.oauth_resource_metadata_url = rm_url;
                                        }
                                        srv.last_error = Some(reason);
                                        srv.updated_at_ms = now_ms;
                                        doc.flush()?;
                                    }
                                    Ok(())
                                }
                            },
                            &bg,
                        )
                        .await;
                    bump_change(&change_tx);
                })
            },
        )
    });

    let session_rx_for_oauth_meta = session_rx.clone();
    let change_tx_for_oauth_meta = Arc::clone(&params.change_tx);
    let on_oauth_token_refreshed =
        (!read_only).then(|| -> crate::mcp::OnOAuthTokenRefreshedFn {
            Arc::new(
                move |server_id: String, expires_at_ms: Option<u64>, scope: Option<String>| {
                    let maybe_sess = session_rx_for_oauth_meta.borrow().clone();
                    let change_tx = Arc::clone(&change_tx_for_oauth_meta);
                    Box::pin(async move {
                        let Some(sess) = maybe_sess else {
                            return;
                        };
                        if sess.is_read_only() {
                            return;
                        }
                        let bg = background_context();
                        let now_ms = now_unix_ms();
                        let _ = sess
                            .commit(
                                move |tx| {
                                    let sid = server_id.clone();
                                    let scope = scope.clone();
                                    async move {
                                        let mut doc = tx
                                            .conversation_doc(
                                                c1_mcp_servers_doc(),
                                                ROOT_CONVERSATION_ID,
                                            )
                                            .await?;
                                        if let Some(srv) = doc.items.get_mut(&sid) {
                                            srv.oauth_expires_at_ms = expires_at_ms;
                                            if scope.is_some() {
                                                srv.oauth_granted_scope = scope;
                                            }
                                            srv.updated_at_ms = now_ms;
                                            doc.flush()?;
                                        }
                                        Ok(())
                                    }
                                },
                                &bg,
                            )
                            .await;
                        bump_change(&change_tx);
                    })
                },
            )
        });

    let epoch_for_mcp = Arc::clone(&epoch);
    let get_servers_for_browser = Arc::clone(&get_servers);
    let get_egress_for_browser = Arc::clone(&get_egress_hosts);
    let mcp_ext = create_c1_mcp_extension(C1McpExtensionDeps {
        project_id: params.project_id.clone(),
        get_epoch: Some(Arc::new(move || epoch_for_mcp.load(Ordering::Acquire))),
        catalog: mcp_catalog.clone(),
        clients: mcp_clients.clone(),
        secrets: Arc::clone(&params.mcp_secrets),
        oauth_manager: Some(params.mcp_oauth.clone()),
        get_servers,
        get_modules,
        get_egress_hosts: Some(get_egress_hosts),
        mark_server_auth_required: mark_auth_required,
        mark_server_oauth_step_up: mark_oauth_step_up,
        on_oauth_token_refreshed,
    });

    let epoch_for_mod = Arc::clone(&epoch);
    let mut base_mod_deps = ModuleRuntimeDeps::new(
        params.project_id.clone(),
        memory.clone(),
        params.built_models.models.clone(),
        Arc::new(exec_bridge.clone()),
    );
    base_mod_deps.records = Some(records.clone());
    base_mod_deps.get_epoch = Arc::new(move || epoch_for_mod.load(Ordering::Acquire));
    base_mod_deps.inspect_project = Arc::clone(&params.inspect_cb);

    let deps_for_callback = base_mod_deps.clone();
    let session_rx_for_mod_cb = session_rx.clone();
    let registry_rx_for_mod_cb = registry_rx.clone();
    let mod_sync_for_cb = module_sync.clone();
    let mod_order_tx_for_cb = Arc::clone(&module_order_tx);
    base_mod_deps.on_modules_changed = Arc::new(move || {
        let maybe_sess = session_rx_for_mod_cb.borrow().clone();
        let maybe_reg = registry_rx_for_mod_cb.borrow().clone();
        let sync_actor = mod_sync_for_cb.clone();
        let order_tx = Arc::clone(&mod_order_tx_for_cb);
        let deps_inner = deps_for_callback.clone();
        Box::pin(async move {
            let (Some(sess), Some(reg)) = (maybe_sess, maybe_reg) else {
                return;
            };
            let bg = background_context();
            let mods = sess
                .snapshot_conversation(c1_modules_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items)
                .unwrap_or_default();
            let mut order: Vec<String> = mods.keys().cloned().collect();
            order.sort();
            let _ = order_tx.send(Arc::new(order));
            let _ = sync_actor.sync(reg, mods, deps_inner).await;
        })
    });

    let epoch_for_browser = Arc::clone(&epoch);
    let exec_rx_for_browser = exec_rx.clone();
    let change_tx_for_browser = Arc::clone(&params.change_tx);
    let browser_deps = C1BrowserExtensionDeps {
        project_id: params.project_id.clone(),
        get_epoch: Arc::new(move || epoch_for_browser.load(Ordering::Acquire)),
        get_primary_exec: Arc::new(move || exec_rx_for_browser.borrow().clone()),
        get_local_desktop_exec: Arc::new(|| None),
        get_mcp_servers: get_servers_for_browser,
        get_egress_hosts: get_egress_for_browser,
        browser_vault: Arc::clone(&params.browser_vault),
        on_reauth_succeeded: Arc::clone(&params.reauth_cb),
        notify_change: Arc::new(move || bump_change(&change_tx_for_browser)),
    };
    let browser_globals = create_browser_codemode_globals(browser_deps.clone());
    let browser_ext = create_c1_browser_extension(browser_deps);

    let codemode_ext = create_codemode_extension(
        DurableCodemodeOptions::new(Arc::clone(&params.codemode_sandbox))
            .with_globals(browser_globals),
    );
    let exec_ext = create_exec_extension(Arc::new(exec_bridge));
    let os_ext = create_c1_os_extension(base_mod_deps.clone());

    let mut extensions = vec![codemode_ext, exec_ext, browser_ext, mcp_ext, os_ext];
    sort_extensions_canonically(&mut extensions, |_| usize::MAX);

    let (name_tx, name_rx) = watch::channel(params.name.clone());
    let _ = name_tx;

    let (gate_reg_tx, gate_reg_rx) = watch::channel::<Option<RegistryReader>>(None);
    let sec_policy = SlotSecurityPolicy {
        project_id: params.project_id.clone(),
        name_rx: name_rx.clone(),
        epoch: Arc::clone(&epoch),
        exec_rx: exec_rx.clone(),
        session_rx,
        profile: params.profile.clone(),
        mcp_catalog: mcp_catalog.clone(),
        module_order_rx,
    };
    let gateway =
        Arc::new(C1SecurityGate::new(Arc::new(sec_policy)).with_registry_watch(gate_reg_rx));
    let compaction = Arc::new(C1CompactionStrategy::new());

    let settings = HarnessSettings {
        default_model: Some(ModelRef::new(
            &params.default_model.provider,
            &params.default_model.model_id,
        )),
        default_cache_retention: resolve_default_cache_retention(),
        compaction_reserve_tokens: DEFAULT_RESERVE_TOKENS,
        compaction_keep_recent_tokens: DEFAULT_KEEP_RECENT_TOKENS,
        auto_compact: true,
        ..HarnessSettings::default()
    };

    let session_options = SessionOptions {
        read_only,
        ..SessionOptions::default()
    };

    let change_tx_for_report = Arc::clone(&params.change_tx);
    let harness_opts = HarnessOptions {
        session_options,
        settings,
        models: Some(params.built_models.models.clone()),
        extensions,
        tools: Vec::new(),
        sections: Vec::new(),
        tasks: Vec::new(),
        gateway: Some(gateway),
        compaction: Some(compaction),
        telemetry: None,
        on_report: Some(Arc::new(move |_rep| {
            bump_change(&change_tx_for_report);
        })),
        // Start paused until `session_tx`, `registry_tx`, `gate_reg_tx`, `exec_tx`,
        // `standby_tx`, and dynamic modules are initialized, then resume when writable.
        start_paused: true,
    };

    let bg = background_context();
    let harness = Harness::open(gated_storage.clone(), harness_opts, &bg)
        .await
        .map_err(|e| format!("failed opening Harness for {}: {e}", params.project_id))?;

    let _ = session_tx.send(Some(harness.session().clone()));
    let _ = registry_tx.send(Some(harness.registry().clone()));
    let _ = gate_reg_tx.send(Some(harness.registry().reader()));

    let persisted_standby = harness
        .session()
        .snapshot_conversation(c1_standby_doc(), ROOT_CONVERSATION_ID, &bg)
        .await
        .ok()
        .flatten()
        .and_then(|d| d.peer);
    let (standby_tx_raw, standby_rx) = watch::channel(persisted_standby);
    let standby_tx = Arc::new(standby_tx_raw);

    let slot_handle = SlotHandle {
        project_id: params.project_id.clone(),
        name_rx,
        workspace_path: params.workspace_path.clone(),
        db_path,
        read_only,
        authority: authority.clone(),
        epoch,
        closing,
        exec_tx: Arc::clone(&exec_tx),
        exec_rx,
        standby_tx,
        standby_rx,
        module_order_tx,
        module_sync,
        module_deps: base_mod_deps,
        storage: gated_storage,
        harness: harness.clone(),
        memory,
        records,
        mcp_catalog,
        mcp_clients,
    };

    if !read_only {
        let _ = harness
            .root_conversation(&bg)
            .await
            .map_err(|e| format!("failed initializing root conversation: {e}"))?;

        if let Ok(Some(exec_doc)) = harness
            .session()
            .snapshot_conversation(c1_executor_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            && exec_doc.mode != "default"
            && let Some(ref ep) = exec_doc.endpoint
            && !ep.trim().is_empty()
        {
            let restored_exec = match params.exec_stream_opener.clone() {
                Some(opener) => ExecClient::with_stream_opener(
                    ep.clone(),
                    c1_proto::ticket::TicketSigner::new(params.core_keypair.clone()),
                    opener,
                ),
                None => ExecClient::new(ep.clone(), params.core_keypair.clone()),
            };
            let _ = exec_tx.send(restored_exec);
        }

        if let Ok(Some(sb_doc)) = harness
            .session()
            .snapshot_conversation(c1_standby_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            && sb_doc.peer.is_some()
        {
            let _ = slot_handle.standby_tx.send(sb_doc.peer);
        }

        let _ = slot_handle.sync_modules().await;
        spawn_slot_commit_observer(
            params.project_id.clone(),
            harness.clone(),
            Arc::clone(&params.change_tx),
            params.standby_sync_tx,
        );
        harness.scheduler().resume();

        if let Some(ref auth) = authority {
            let _ = params
                .profile
                .upsert_project(UpsertProjectInput {
                    project_id: params.project_id,
                    name: params.name,
                    workspace_path: params.workspace_path,
                    owner_id: auth.owner_id.clone(),
                    owner_socket: params.owner_socket,
                    epoch: auth.epoch,
                    created_at_ms: None,
                    updated_at_ms: Some(auth.updated_at_ms),
                })
                .await;
        }
    }

    Ok((slot_handle, lock))
}

fn stored_module_to_turn_tail(spec: &StoredModuleSpec) -> TurnTailModuleInput {
    TurnTailModuleInput {
        module_id: spec.module_id.clone(),
        name: spec.name.clone(),
        version: spec.version,
        enabled: spec.enabled,
        prompt_section: spec.prompt_section.clone(),
        tools: spec
            .tools
            .iter()
            .map(|t| TurnTailModuleToolInput {
                name: t.name.clone(),
                description: t.description.clone(),
                kind: t.kind.clone(),
            })
            .collect(),
    }
}

// ─── Destination Post-Move / Post-Takeover Reconciliation ────────────────────

async fn reconcile_mcp_auth_on_destination(
    slot: &SlotHandle,
    mcp_secrets: &Arc<dyn McpSecretStore>,
    failed_secret_writes: &BTreeMap<String, String>,
) {
    if slot.read_only {
        return;
    }
    let bg = background_context();
    let servers = slot
        .harness
        .session()
        .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
        .await
        .ok()
        .flatten()
        .map(|d| d.items)
        .unwrap_or_default();

    let mut updates: Vec<(String, bool, Option<String>)> = Vec::new();
    for srv in servers.values() {
        if let Some(err_msg) = failed_secret_writes.get(&srv.server_id) {
            updates.push((
                srv.server_id.clone(),
                true,
                Some(format!(
                    "Failed persisting transferred MCP credentials to host Keychain: {err_msg}; reconfigure via mcp.set_secret"
                )),
            ));
        } else if srv.auth_mode == McpAuthMode::OAuth {
            let has_oauth = mcp_secrets
                .get_secret(&slot.project_id, &srv.server_id)
                .await
                .ok()
                .flatten()
                .and_then(|b| b.oauth.clone())
                .is_some_and(|o| o.has_access_token());
            let reason = (!has_oauth).then(|| {
                "Host-local MCP OAuth credentials are missing on this Core host; reconnect OAuth"
                    .to_owned()
            });
            updates.push((srv.server_id.clone(), !has_oauth, reason));
        } else if srv.has_secret {
            let present = mcp_secrets
                .has_secret(&slot.project_id, &srv.server_id)
                .await
                .unwrap_or(false);
            let reason = (!present).then(|| {
                "Host-local MCP credentials are missing on this Core host; configure via mcp.set_secret"
                    .to_owned()
            });
            updates.push((srv.server_id.clone(), !present, reason));
        }
    }
    if updates.is_empty() {
        return;
    }
    let now_ms = now_unix_ms();
    let _ = slot
        .harness
        .session()
        .commit(
            move |tx| {
                let updates = updates.clone();
                async move {
                    let mut doc = tx
                        .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                        .await?;
                    let mut dirty = false;
                    for (sid, auth_req, err_opt) in updates {
                        if let Some(srv) = doc.items.get_mut(&sid) {
                            let oauth_lost = srv.auth_mode == McpAuthMode::OAuth && auth_req;
                            let oauth_changed = oauth_lost
                                && (srv.oauth_connected
                                    || srv.oauth_granted_scope.is_some()
                                    || srv.oauth_expires_at_ms.is_some());
                            if srv.auth_required != auth_req
                                || srv.last_error != err_opt
                                || oauth_changed
                            {
                                srv.auth_required = auth_req;
                                srv.last_error = err_opt;
                                if oauth_lost {
                                    srv.oauth_connected = false;
                                    srv.oauth_granted_scope = None;
                                    srv.oauth_expires_at_ms = None;
                                    srv.config_digest = recompute_server_config_digest(srv);
                                }
                                srv.updated_at_ms = now_ms;
                                dirty = true;
                            }
                        }
                    }
                    if dirty {
                        doc.flush()?;
                    }
                    Ok(())
                }
            },
            &bg,
        )
        .await;
}

async fn rebind_stale_epoch_approvals_for_conversation(
    slot: &SlotHandle,
    conv_id: ConversationId,
    ctx: &Context,
    settle_invalidated_mcp: bool,
) {
    if slot.read_only {
        return;
    }
    let current_epoch = slot.current_epoch();
    let Some(approvals_snap) = slot
        .harness
        .session()
        .snapshot_conversation(approvals_doc(), conv_id, ctx)
        .await
        .ok()
        .flatten()
    else {
        return;
    };

    let pending_entries: Vec<_> = approvals_snap
        .items
        .values()
        .filter(|e| e.status == "pending")
        .cloned()
        .collect();
    if pending_entries.is_empty() {
        return;
    }

    let need_live_exec = pending_entries
        .iter()
        .any(|e| e.executor_id != MCP_HTTP_EXECUTOR_SENTINEL);
    let live_exec = if need_live_exec {
        slot.exec_client()
            .hello()
            .await
            .ok()
            .map(|h| ExecutorIdentitySnapshot {
                executor_id: h.executor_id,
                executor_generation: h.generation,
                workspace_root: h.workspace_root,
            })
    } else {
        None
    };

    let need_mcp = pending_entries.iter().any(|e| e.mcp_server_id.is_some());
    let mcp_servers = if need_mcp {
        slot.harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, ctx)
            .await
            .ok()
            .flatten()
            .map(|d| d.items)
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    let mut rebound = Vec::new();
    let mut invalidated: Vec<(String, String)> = Vec::new();
    for entry in pending_entries {
        let live_mcp = entry
            .mcp_server_id
            .as_deref()
            .and_then(|sid| mcp_servers.get(sid));
        match plan_cross_epoch_rebind(
            &slot.project_id,
            &entry,
            current_epoch,
            live_exec.as_ref(),
            live_mcp,
        ) {
            CrossEpochRebindDecision::Unchanged => {}
            CrossEpochRebindDecision::Rebound(updated) => rebound.push(*updated),
            CrossEpochRebindDecision::InvalidateAndDeny { reason } => {
                if settle_invalidated_mcp || entry.epoch != current_epoch {
                    invalidated.push((entry.call_id, reason));
                }
            }
        }
    }

    if rebound.is_empty() && invalidated.is_empty() {
        return;
    }

    let invalidated_for_tx = invalidated.clone();
    let _ = slot
        .harness
        .session()
        .commit(
            move |tx| {
                let rebound = rebound.clone();
                let invalidated_for_tx = invalidated_for_tx.clone();
                async move {
                    let mut app_doc = tx.conversation_doc(approvals_doc(), conv_id).await?;
                    let mut pk_doc = tx.conversation_doc(parks_doc(), conv_id).await?;
                    for entry in rebound {
                        if app_doc
                            .items
                            .get(&entry.call_id)
                            .is_some_and(|cur| cur.status == "pending")
                        {
                            let view = stored_approval_to_view(&entry);
                            if let Some(park_entry) = pk_doc.parks.get_mut(&entry.call_id)
                                && park_entry.status == ParkStatus::Pending
                                && let Ok(val) = serde_json::to_value(&view)
                            {
                                park_entry.payload = val;
                            }
                            app_doc.items.insert(entry.call_id.clone(), entry);
                        }
                    }
                    for (call_id, _reason) in invalidated_for_tx {
                        if let Some(cur) = app_doc.items.get_mut(&call_id)
                            && cur.status == "pending"
                        {
                            cur.status = "denied".to_owned();
                        }
                    }
                    app_doc.flush()?;
                    pk_doc.flush()?;
                    Ok(())
                }
            },
            ctx,
        )
        .await;

    for (call_id, reason) in invalidated {
        let _ = slot
            .harness
            .resolve_park(
                conv_id,
                &call_id,
                ParkResolution::Deny {
                    message: reason,
                    capability_violation: None,
                },
                ctx,
            )
            .await;
    }
}

async fn rebind_all_stale_epoch_approvals(slot: &SlotHandle) {
    if slot.read_only {
        return;
    }
    let bg = background_context();
    let Ok(convs) = slot
        .harness
        .session()
        .storage()
        .scan_conversations(&ConversationQuery::default(), 200, None, &bg)
        .await
    else {
        return;
    };
    for conv in convs.items {
        rebind_stale_epoch_approvals_for_conversation(slot, conv.id, &bg, true).await;
    }
}

// ─── Lock-Free Daemon Slot Coordinator Actor ─────────────────────────────────

#[derive(Clone)]
struct PreparedMoveRecord {
    prepared: PreparedMove,
    authority: AuthorityRecord,
    mcp_servers_with_secrets: Vec<String>,
}

enum SlotEntry {
    Open {
        handle: Box<SlotHandle>,
        lock: Option<ProjectLock>,
    },
    Freezing {
        record: Box<PreparedMoveRecord>,
        lock: Option<ProjectLock>,
    },
}

enum SlotLookup {
    Open(Box<SlotHandle>),
    Freezing(AuthorityRecord),
    Missing,
}

enum DaemonActorCmd {
    GetSlot {
        project_id: String,
        reply: oneshot::Sender<SlotLookup>,
    },
    ListOpenSlots {
        reply: oneshot::Sender<Vec<SlotHandle>>,
    },
    AcquireTransition {
        project_id: String,
        reply: oneshot::Sender<Option<SlotEntry>>,
    },
    FinishTransition {
        project_id: String,
        entry: Option<SlotEntry>,
    },
    TakeAllSlotsForShutdown {
        reply: oneshot::Sender<Vec<SlotEntry>>,
    },
}

struct TransitionGuard {
    tx: mpsc::UnboundedSender<DaemonActorCmd>,
    project_id: String,
    finished: bool,
}

impl TransitionGuard {
    fn finish(mut self, entry: Option<SlotEntry>) {
        self.finished = true;
        let _ = self.tx.send(DaemonActorCmd::FinishTransition {
            project_id: self.project_id.clone(),
            entry,
        });
    }
}

impl Drop for TransitionGuard {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.tx.send(DaemonActorCmd::FinishTransition {
                project_id: self.project_id.clone(),
                entry: None,
            });
        }
    }
}

fn spawn_daemon_slot_actor() -> mpsc::UnboundedSender<DaemonActorCmd> {
    let (tx, mut rx) = mpsc::unbounded_channel::<DaemonActorCmd>();
    tokio::spawn(async move {
        let mut slots: BTreeMap<String, SlotEntry> = BTreeMap::new();
        let mut transitioning: BTreeMap<
            String,
            std::collections::VecDeque<oneshot::Sender<Option<SlotEntry>>>,
        > = BTreeMap::new();

        while let Some(cmd) = rx.recv().await {
            match cmd {
                DaemonActorCmd::GetSlot { project_id, reply } => {
                    let out = match slots.get(&project_id) {
                        Some(SlotEntry::Open { handle, .. }) => SlotLookup::Open(handle.clone()),
                        Some(SlotEntry::Freezing { record, .. }) => {
                            SlotLookup::Freezing(record.authority.clone())
                        }
                        None => SlotLookup::Missing,
                    };
                    let _ = reply.send(out);
                }
                DaemonActorCmd::ListOpenSlots { reply } => {
                    let list = slots
                        .values()
                        .filter_map(|e| match e {
                            SlotEntry::Open { handle, .. } => Some((**handle).clone()),
                            SlotEntry::Freezing { .. } => None,
                        })
                        .collect();
                    let _ = reply.send(list);
                }
                DaemonActorCmd::AcquireTransition { project_id, reply } => {
                    if let Some(waiters) = transitioning.get_mut(&project_id) {
                        waiters.push_back(reply);
                    } else {
                        transitioning.insert(project_id.clone(), std::collections::VecDeque::new());
                        let current = slots.remove(&project_id);
                        let _ = reply.send(current);
                    }
                }
                DaemonActorCmd::FinishTransition { project_id, entry } => {
                    if let Some(e) = entry {
                        slots.insert(project_id.clone(), e);
                    } else {
                        slots.remove(&project_id);
                    }
                    let next_waiter = transitioning
                        .get_mut(&project_id)
                        .and_then(|q| q.pop_front());
                    if let Some(waiter_reply) = next_waiter {
                        let current = slots.remove(&project_id);
                        let _ = waiter_reply.send(current);
                    } else {
                        transitioning.remove(&project_id);
                    }
                }
                DaemonActorCmd::TakeAllSlotsForShutdown { reply } => {
                    let taken: Vec<SlotEntry> = std::mem::take(&mut slots).into_values().collect();
                    let _ = reply.send(taken);
                }
            }
        }
    });
    tx
}

// ─── `C1CoreDaemon` Implementation ───────────────────────────────────────────

struct CoreDaemonInner {
    config: CoreDaemonConfig,
    sim_hooks: CoreSimHooks,
    socket_path: PathBuf,
    socket_str: String,
    core_keypair: ComponentKeypair,
    profile: ProfileStore,
    built_models: BuiltModels,
    mcp_secrets: Arc<dyn McpSecretStore>,
    mcp_oauth: McpOAuthManager,
    browser_vault: Arc<dyn BrowserVaultStore>,
    oauth_manager: OAuthFlowManager,
    codemode_sandbox: Arc<CodemodeSandbox>,
    actor_tx: mpsc::UnboundedSender<DaemonActorCmd>,
    standby_sync_tx: mpsc::UnboundedSender<String>,
    active_project_tx: watch::Sender<String>,
    active_project_rx: watch::Receiver<String>,
    default_model_tx: watch::Sender<ModelSelection>,
    default_model_rx: watch::Receiver<ModelSelection>,
    busy_until_ms: Arc<AtomicU64>,
    change_tx: Arc<watch::Sender<u64>>,
    change_rx: watch::Receiver<u64>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

/// Durable C1 Core daemon (`c1-cored`) serving `c1.proto/1` over a `0600` Unix domain socket
/// and implementing `WebGatewayDaemon` for `C1WebGateway`.
#[derive(Clone)]
pub struct C1CoreDaemon {
    inner: Arc<CoreDaemonInner>,
}

impl std::fmt::Debug for C1CoreDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C1CoreDaemon")
            .field("owner_id", &self.inner.config.owner_id)
            .field("socket_path", &self.inner.socket_path)
            .field("mode", &self.inner.config.mode)
            .field("model_mode", &self.inner.config.model_mode)
            .finish()
    }
}

fn canonicalize_socket_target(raw: &Path) -> Result<PathBuf, String> {
    let parent = raw
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating socket parent dir {}: {e}", parent.display()))?;
    let canon_parent = std::fs::canonicalize(parent)
        .map_err(|e| format!("failed canonicalizing {}: {e}", parent.display()))?;
    let file_name = raw
        .file_name()
        .ok_or_else(|| format!("socket path has no file name: {}", raw.display()))?;
    Ok(canon_parent.join(file_name))
}

fn resolve_keychain_binary(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        return Some(p.to_path_buf());
    }
    if let Ok(env_bin) = std::env::var("C1_KEYCHAIN_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(cur_exe) = std::env::current_exe()
        && let Some(dir) = cur_exe.parent()
    {
        let sibling = dir.join("c1-keychain");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

impl C1CoreDaemon {
    /// Starts `C1CoreDaemon`, binding `config.socket_path` (`0600` + same-UID peer enforcement),
    /// loading or creating `<config_dir>/core.seed`, initializing `profile.sqlite`, and opening
    /// the initial project slot when in `DaemonMode::Active` (or staged `Standby`).
    pub async fn start(config: CoreDaemonConfig) -> Result<Self, String> {
        Self::start_with_sim_hooks(config, CoreSimHooks::default()).await
    }

    /// Starts `C1CoreDaemon` with optional in-memory simulation hooks (`c1-sim`).
    pub async fn start_with_sim_hooks(
        config: CoreDaemonConfig,
        sim_hooks: CoreSimHooks,
    ) -> Result<Self, String> {
        if !is_safe_id(&config.project_id) {
            return Err(format!("Invalid initial projectId: {}", config.project_id));
        }
        std::fs::create_dir_all(&config.config_dir).map_err(|e| {
            format!(
                "failed creating config_dir {}: {e}",
                config.config_dir.display()
            )
        })?;
        std::fs::create_dir_all(&config.data_dir).map_err(|e| {
            format!(
                "failed creating data_dir {}: {e}",
                config.data_dir.display()
            )
        })?;
        if !config.workspace_path.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(&config.workspace_path);
        }

        let (socket_path, socket_str) = match sim_hooks.sim_endpoint.clone() {
            Some(ep) => (config.socket_path.clone(), ep),
            None => {
                let canon = canonicalize_socket_target(&config.socket_path)?;
                let s = canon.display().to_string();
                (canon, s)
            }
        };

        let core_keypair = match config.core_keypair.clone() {
            Some(kp) => kp,
            None => load_or_create_core_keypair(&config.config_dir)?,
        };

        let profile = ProfileStore::open(config.config_dir.join("profile.sqlite"))?;

        let keychain_bin = resolve_keychain_binary(config.keychain_bin.as_deref());
        let credentials_opt: Option<Arc<dyn rpi_ai::CredentialStore>> =
            if let Some(override_store) = sim_hooks.credentials.clone() {
                Some(override_store)
            } else if config.model_mode == C1ModelMode::Live || config.keychain_bin.is_some() {
                keychain_bin.as_ref().map(|bin| {
                    let mut opts = KeychainStoreOptions::new(bin);
                    opts.service_name = config.keychain_service.clone();
                    opts.allow_insecure_textual_keyring = config.allow_insecure_textual_keyring;
                    Arc::new(KeychainCredentialStore::new(opts)) as Arc<dyn rpi_ai::CredentialStore>
                })
            } else {
                None
            };

        let built_models = build_c1_models(BuildC1ModelsOptions {
            mode: config.model_mode,
            credentials: credentials_opt,
            faux_command: config.faux_command.clone(),
            transport: None,
            oauth_http: None,
        });
        for extra_model in &sim_hooks.extra_models {
            built_models.models.upsert_custom_model(extra_model.clone());
        }

        let mcp_secrets: Arc<dyn McpSecretStore> = match config.mcp_secrets.clone() {
            Some(store) => store,
            None => {
                if (config.model_mode == C1ModelMode::Live || config.keychain_bin.is_some())
                    && let Some(ref bin) = keychain_bin
                {
                    Arc::new(KeychainMcpSecretStore::new(KeychainMcpSecretStoreOptions {
                        binary_path: bin.clone(),
                        base_service_name: config.keychain_service.clone(),
                        allow_insecure_textual_keyring: config.allow_insecure_textual_keyring,
                    }))
                } else {
                    Arc::new(InMemoryMcpSecretStore::new())
                }
            }
        };

        let browser_vault: Arc<dyn BrowserVaultStore> = match sim_hooks.browser_vault.clone() {
            Some(store) => store,
            None => {
                if (config.model_mode == C1ModelMode::Live || config.keychain_bin.is_some())
                    && let Some(bin) = keychain_bin
                {
                    let mut opts = KeychainBrowserVaultOptions::new(bin);
                    opts.allow_insecure_textual_keyring = config.allow_insecure_textual_keyring;
                    Arc::new(KeychainBrowserVaultStore::new(opts))
                } else {
                    Arc::new(InMemoryBrowserVaultStore::new())
                }
            }
        };

        let saved_default = profile.get_default_model().await.ok().flatten();
        let initial_default_model = saved_default
            .filter(|sel| {
                built_models
                    .models
                    .get_model(&sel.provider, &sel.model_id)
                    .is_some()
            })
            .unwrap_or_else(|| built_models.default_model.clone());

        let mcp_oauth = McpOAuthManager::new(Arc::clone(&mcp_secrets));
        let oauth_manager = OAuthFlowManager::new(
            Arc::clone(&built_models.credentials),
            config.owner_id.clone(),
        );
        let codemode_sandbox = Arc::new(
            CodemodeSandbox::new(CodemodeSandboxOptions::default())
                .map_err(|e| format!("failed creating CodemodeSandbox: {e}"))?,
        );

        let actor_tx = spawn_daemon_slot_actor();
        let (standby_sync_tx, standby_sync_rx) = mpsc::unbounded_channel::<String>();
        let (active_project_tx, active_project_rx) = watch::channel(config.project_id.clone());
        let (default_model_tx, default_model_rx) = watch::channel(initial_default_model);
        let (change_tx_raw, change_rx) = watch::channel(1_u64);
        let change_tx = Arc::new(change_tx_raw);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let listener = if sim_hooks.sim_endpoint.is_some() {
            None
        } else {
            Some(UnixRpcListener::bind(&socket_path).map_err(|e| {
                format!(
                    "failed binding Core UnixRpcListener {}: {e}",
                    socket_path.display()
                )
            })?)
        };

        let daemon = Self {
            inner: Arc::new(CoreDaemonInner {
                config: config.clone(),
                sim_hooks,
                socket_path,
                socket_str,
                core_keypair,
                profile,
                built_models,
                mcp_secrets,
                mcp_oauth,
                browser_vault,
                oauth_manager,
                codemode_sandbox,
                actor_tx,
                standby_sync_tx,
                active_project_tx,
                active_project_rx,
                default_model_tx,
                default_model_rx,
                busy_until_ms: Arc::new(AtomicU64::new(0)),
                change_tx,
                change_rx,
                shutdown_tx,
                shutdown_rx,
            }),
        };

        daemon.spawn_standby_sync_debouncer(standby_sync_rx);

        let initial_db = project_db_path(&config.data_dir, &config.project_id);
        if config.mode == DaemonMode::Active || initial_db.exists() {
            let initial_name = config
                .project_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| config.project_id.clone());
            let ws_str = std::fs::canonicalize(&config.workspace_path)
                .unwrap_or_else(|_| config.workspace_path.clone())
                .display()
                .to_string();
            let _ = daemon
                .ensure_slot_open(
                    &config.project_id,
                    Some(&initial_name),
                    Some(&ws_str),
                    config.mode == DaemonMode::Standby,
                )
                .await
                .map_err(|resp| match resp {
                    C1Response::Error { message, .. } => message,
                    other => format!("failed opening initial project slot: {other:?}"),
                })?;
        }

        if let Some(unix_listener) = listener {
            daemon.spawn_accept_loop(unix_listener);
        }
        Ok(daemon)
    }

    pub fn socket_path(&self) -> &Path {
        &self.inner.socket_path
    }

    pub fn socket_str(&self) -> &str {
        &self.inner.socket_str
    }

    /// Serves a single `c1.proto/1` + `transfer.*` wire connection over any `RpcConnection`
    /// (used by `c1-sim` to attach `C1CoreDaemon` directly onto `SimNetwork`).
    pub async fn serve_connection<C: RpcConnection>(&self, conn: C) {
        self.serve_unix_connection(conn).await;
    }

    pub fn owner_id(&self) -> &str {
        &self.inner.config.owner_id
    }

    pub fn core_keypair(&self) -> &ComponentKeypair {
        &self.inner.core_keypair
    }

    pub fn wait_for_shutdown(&self) -> watch::Receiver<bool> {
        self.inner.shutdown_rx.clone()
    }

    pub fn lookup_model(&self, provider: &str, model_id: &str) -> Option<rpi_ai::Model> {
        self.inner
            .built_models
            .models
            .get_model(provider, model_id)
    }

    pub fn upsert_custom_model(&self, model: rpi_ai::Model) {
        self.inner.built_models.models.upsert_custom_model(model);
    }

    /// Reads exact token, billed-cost, tool-call, tool-error, and KV prefix-cache metrics
    /// from the durable conversation log for eval and benchmark reporting.
    pub async fn conversation_eval_metrics(
        &self,
        project_id: &str,
        conversation_id: Option<&str>,
    ) -> Result<ConversationEvalMetrics, String> {
        let slot = self
            .ensure_slot_open(
                project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
            .map_err(|resp| format!("failed opening project {project_id}: {resp:?}"))?;
        let conv_id = parse_conversation_id(conversation_id);
        let bg = background_context();
        let snap = build_conversation_snapshot(slot.harness.session(), conv_id, &bg)
            .await
            .map_err(|e| format!("failed reading conversation snapshot: {e}"))?;
        let storage = slot.harness.session().storage();
        let mut all_entries = Vec::new();
        let mut cursor = None;
        let query = EntryQuery {
            conversation_id: conv_id,
            min_entry_id: None,
            max_entry_id: None,
            order: Some(ScanOrder::Ascending),
        };
        loop {
            let page = storage
                .scan_entries(&query, 500, cursor.as_ref(), &bg)
                .await
                .map_err(|e| format!("failed scanning full conversation entries: {e}"))?;
            all_entries.extend(page.items);
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }

        let mut assistant_turns = 0_u64;
        let mut input_tokens = 0_u64;
        let mut output_tokens = 0_u64;
        let mut cache_read_tokens = 0_u64;
        let mut cache_write_tokens = 0_u64;
        let mut reasoning_tokens = 0_u64;
        let mut total_cost_usd = 0.0_f64;
        let mut provider_billed_turns = 0_u64;
        let mut tool_calls_total = 0_u64;
        let mut tool_errors_total = 0_u64;
        let mut tool_calls_by_name: BTreeMap<String, u64> = BTreeMap::new();
        let mut tool_errors_by_name: BTreeMap<String, u64> = BTreeMap::new();
        let mut tool_error_samples: Vec<String> = Vec::new();
        let mut compaction_checkpoints: Vec<String> = Vec::new();
        let mut exec_commands: Vec<String> = Vec::new();
        let mut post_compaction_exec_commands: Vec<String> = Vec::new();

        let last_compaction_idx = all_entries
            .iter()
            .rposition(|e| e.kind == COMPACTION_ENTRY.kind);

        for (entry_idx, entry) in all_entries.iter().enumerate() {
            let Some(ref msgs) = entry.model else {
                continue;
            };
            if entry.kind == COMPACTION_ENTRY.kind {
                for m in msgs {
                    let txt = extract_message_text(m);
                    if !txt.trim().is_empty() {
                        compaction_checkpoints.push(txt);
                    }
                }
                continue;
            }
            let after_last_compaction = last_compaction_idx.is_some_and(|ci| entry_idx > ci);
            for msg in msgs {
                match msg {
                    Message::Assistant(asst) => {
                        assistant_turns = assistant_turns.saturating_add(1);
                        input_tokens = input_tokens.saturating_add(asst.usage.input);
                        output_tokens = output_tokens.saturating_add(asst.usage.output);
                        cache_read_tokens = cache_read_tokens.saturating_add(asst.usage.cache_read);
                        cache_write_tokens =
                            cache_write_tokens.saturating_add(asst.usage.cache_write);
                        reasoning_tokens =
                            reasoning_tokens.saturating_add(asst.usage.reasoning.unwrap_or(0));
                        if asst.usage.cost.total.is_finite() && asst.usage.cost.total >= 0.0 {
                            total_cost_usd += asst.usage.cost.total;
                        }
                        if asst.usage.cost.total_from_provider == Some(true) {
                            provider_billed_turns = provider_billed_turns.saturating_add(1);
                        }
                        for block in &asst.content {
                            if let AssistantContentBlock::ToolCall(tc) = block {
                                tool_calls_total = tool_calls_total.saturating_add(1);
                                *tool_calls_by_name.entry(tc.name.clone()).or_insert(0) += 1;
                                if tc.name == "exec_job"
                                    && let Some(cmd) =
                                        tc.arguments.get("command").and_then(JsonValue::as_str)
                                {
                                    exec_commands.push(cmd.to_owned());
                                    if after_last_compaction {
                                        post_compaction_exec_commands.push(cmd.to_owned());
                                    }
                                }
                            }
                        }
                    }
                    Message::ToolResult(tr) if tr.is_error => {
                        tool_errors_total = tool_errors_total.saturating_add(1);
                        *tool_errors_by_name.entry(tr.tool_name.clone()).or_insert(0) += 1;
                        if tool_error_samples.len() < 6 {
                            let snippet: String = tool_blocks_to_text(&tr.content)
                                .chars()
                                .take(240)
                                .collect();
                            tool_error_samples.push(format!("{}: {}", tr.tool_name, snippet));
                        }
                    }
                    _ => {}
                }
            }
        }

        // Prefer durable `pi.usage` cumulative totals when populated, since it includes
        // compaction summarization LLM calls in addition to pre- and post-compaction turns.
        let doc_usage = rpi_durable::harness::total_usage(&snap.usage);
        if doc_usage.total_tokens > 0 || doc_usage.cost.total > 0.0 {
            input_tokens = input_tokens.max(doc_usage.input);
            output_tokens = output_tokens.max(doc_usage.output);
            cache_read_tokens = cache_read_tokens.max(doc_usage.cache_read);
            cache_write_tokens = cache_write_tokens.max(doc_usage.cache_write);
            if let Some(r) = doc_usage.reasoning {
                reasoning_tokens = reasoning_tokens.max(r);
            }
            if doc_usage.cost.total.is_finite() && doc_usage.cost.total >= 0.0 {
                total_cost_usd = total_cost_usd.max(doc_usage.cost.total);
            }
        }

        let active_model_obj = snap
            .agent
            .model
            .as_ref()
            .and_then(|sel| slot.harness.models().get_model(&sel.provider, &sel.model_id));
        let cache_telemetry = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &snap.messages,
            model: active_model_obj.as_ref(),
            models: Some(slot.harness.models()),
            cache_retention: snap.agent.cache_retention,
            now_ms: now_unix_ms(),
        });

        Ok(ConversationEvalMetrics {
            assistant_turns,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            reasoning_tokens,
            total_cost_usd,
            provider_billed_turns,
            tool_calls_total,
            tool_errors_total,
            tool_calls_by_name,
            tool_errors_by_name,
            tool_error_samples,
            compaction_checkpoints,
            exec_commands,
            post_compaction_exec_commands,
            cache_telemetry,
        })
    }

    /// Cleanly drains all active `Harness` slots, closes MCP sessions/SQLite stores,
    /// removes the Unix socket, and signals shutdown completion.
    pub async fn shutdown(&self) -> Result<(), String> {
        let _ = self.inner.shutdown_tx.send(true);
        self.inner.oauth_manager.cancel_all().await;
        self.inner.mcp_oauth.cancel_all().await;

        let (tx, rx) = oneshot::channel();
        if self
            .inner
            .actor_tx
            .send(DaemonActorCmd::TakeAllSlotsForShutdown { reply: tx })
            .is_ok()
            && let Ok(entries) = rx.await
        {
            for entry in entries {
                match entry {
                    SlotEntry::Open { handle, mut lock } => {
                        handle.shutdown_slot(false).await;
                        if let Some(ref mut lk) = lock {
                            lk.release();
                        }
                    }
                    SlotEntry::Freezing { mut lock, .. } => {
                        if let Some(ref mut lk) = lock {
                            lk.release();
                        }
                    }
                }
            }
        }

        let _ = self.inner.profile.close().await;
        if self.inner.sim_hooks.sim_endpoint.is_none() {
            let _ = std::fs::remove_file(&self.inner.socket_path);
        }
        Ok(())
    }

    fn spawn_accept_loop(&self, mut listener: UnixRpcListener) {
        let daemon = self.clone();
        let mut shutdown_rx = self.inner.shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok(conn) => {
                                let conn_daemon = daemon.clone();
                                tokio::spawn(async move {
                                    conn_daemon.serve_unix_connection(conn).await;
                                });
                            }
                            Err(_) => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });
    }

    async fn serve_unix_connection<C: RpcConnection>(&self, conn: C) {
        let (_peer, mut reader, mut writer) =
            conn.into_json_stream(MAX_CORE_WIRE_FRAME_BYTES).into_parts();
        let (resp_tx, mut resp_rx) = mpsc::unbounded_channel::<C1Response>();

        let writer_task = tokio::spawn(async move {
            while let Some(resp) = resp_rx.recv().await {
                if writer.send_json(&resp).await.is_err() {
                    break;
                }
            }
        });

        loop {
            match reader.next_line().await {
                Ok(BoundedLine::Line(raw_line)) => {
                    if raw_line.trim().is_empty() {
                        continue;
                    }
                    let tx = resp_tx.clone();
                    let daemon = self.clone();
                    tokio::spawn(async move {
                        let resp = daemon.dispatch_wire_line(raw_line).await;
                        let _ = tx.send(resp);
                    });
                }
                Ok(BoundedLine::TooLarge) => {
                    let _ = resp_tx.send(error_resp(
                        "frame_too_large",
                        format!("RPC frame exceeded {MAX_CORE_WIRE_FRAME_BYTES} byte limit"),
                    ));
                }
                Ok(BoundedLine::Eof) | Err(_) => {
                    break;
                }
            }
        }

        drop(resp_tx);
        let _ = writer_task.await;
    }

    async fn dispatch_wire_line(&self, mut raw_line: String) -> C1Response {
        let trimmed = raw_line.trim();
        let peek_kind = serde_json::from_str::<WireTypePeek<'_>>(trimmed)
            .ok()
            .and_then(|p| p.kind)
            .map(str::to_owned);

        match peek_kind.as_deref() {
            Some("transfer.stage") => {
                let parsed = serde_json::from_str::<TransferStageWire>(trimmed);
                raw_line.zeroize();
                let mut msg = match parsed {
                    Ok(m) => m,
                    Err(e) => {
                        return error_resp("invalid_request", format!("Invalid transfer.stage: {e}"));
                    }
                };
                let bytes = match BASE64_STANDARD.decode(msg.snapshot_base64.trim()) {
                    Ok(b) => b,
                    Err(e) => {
                        return error_resp(
                            "invalid_snapshot",
                            format!("Invalid base64 snapshot: {e}"),
                        );
                    }
                };
                let secrets = std::mem::take(&mut msg.mcp_secrets);
                match self
                    .move_stage(MoveStageInput {
                        project_id: msg.project_id,
                        name: msg.name,
                        workspace_path: msg.workspace_path,
                        new_epoch: msg.new_epoch,
                        target_owner_id: msg.target_owner_id,
                        bytes,
                        sha256: msg.sha256,
                        mcp_secrets: secrets,
                    })
                    .await
                {
                    Ok(auth) => C1Response::Ok {
                        data: serde_json::to_value(auth).ok(),
                    },
                    Err(err) => error_resp("stage_failed", err),
                }
            }
            Some("transfer.activate") => {
                let msg = match serde_json::from_str::<TransferActivateWire>(trimmed) {
                    Ok(m) => m,
                    Err(e) => {
                        return error_resp(
                            "invalid_request",
                            format!("Invalid transfer.activate: {e}"),
                        );
                    }
                };
                match self
                    .move_activate(msg.project_id(), msg.expected_epoch())
                    .await
                {
                    Ok(auth) => C1Response::Ok {
                        data: serde_json::to_value(auth).ok(),
                    },
                    Err(err) => error_resp("activate_failed", err),
                }
            }
            Some("transfer.standby_receive") => {
                let msg = match serde_json::from_str::<TransferStandbyReceiveWire>(trimmed) {
                    Ok(m) => m,
                    Err(e) => {
                        return error_resp(
                            "invalid_request",
                            format!("Invalid transfer.standby_receive: {e}"),
                        );
                    }
                };
                let bytes = match BASE64_STANDARD.decode(msg.snapshot_base64.trim()) {
                    Ok(b) => b,
                    Err(e) => {
                        return error_resp(
                            "invalid_snapshot",
                            format!("Invalid standby base64 snapshot: {e}"),
                        );
                    }
                };
                match self
                    .standby_receive(
                        &msg.project_id,
                        &msg.name,
                        &msg.workspace_path,
                        msg.epoch,
                        &msg.owner_id,
                        &msg.owner_socket,
                        &bytes,
                        &msg.sha256,
                    )
                    .await
                {
                    Ok(auth) => C1Response::Ok {
                        data: serde_json::to_value(auth).ok(),
                    },
                    Err(err) => error_resp("standby_receive_failed", err),
                }
            }
            _ => match serde_json::from_str::<C1Request>(trimmed) {
                Ok(req) => self.dispatch_rpc(req).await,
                Err(err) => error_resp("invalid_request", format!("Malformed C1Request JSON: {err}")),
            },
        }
    }

    fn build_inspect_callback(&self) -> InspectProjectFn {
        let weak_inner = Arc::downgrade(&self.inner);
        Arc::new(move |target_project_id: String, query: Option<String>| {
            let weak_inner = weak_inner.clone();
            Box::pin(async move {
                let Some(inner) = weak_inner.upgrade() else {
                    return "Core daemon is shutting down.".to_owned();
                };
                let daemon = C1CoreDaemon { inner };
                let resp = daemon
                    .dispatch_rpc(C1Request::ProjectStatus {
                        project_id: target_project_id.clone(),
                        conversation_id: None,
                        memory_query: query,
                    })
                    .await;
                match resp {
                    C1Response::ProjectStatusOk(payload) => {
                        let epoch = payload.authority.as_ref().map_or(0, |a| a.epoch);
                        let state = payload
                            .authority
                            .as_ref()
                            .map(|a| format!("{:?}", a.state))
                            .unwrap_or_else(|| "unknown".to_owned());
                        let mem_lines: Vec<String> = payload
                            .memory_nodes
                            .iter()
                            .take(5)
                            .map(|n| format!("- [{}] {}: {}", n.kind, n.title, n.body))
                            .collect();
                        let mem_section = if mem_lines.is_empty() {
                            "(no matching memory entries)".to_owned()
                        } else {
                            mem_lines.join("\n")
                        };
                        format!(
                            "Project {target_project_id} (state={state}, epoch={epoch}, idle={}):\nMessages: {}\nMemory:\n{mem_section}",
                            payload.is_idle,
                            payload.messages.len()
                        )
                    }
                    C1Response::Error { message, .. } => {
                        format!("Unable to inspect project \"{target_project_id}\": {message}")
                    }
                    _ => format!(
                        "Project \"{target_project_id}\" was not found in the Operator Directory."
                    ),
                }
            })
        })
    }

    pub fn browser_vault(&self) -> &Arc<dyn BrowserVaultStore> {
        &self.inner.browser_vault
    }

    fn build_reauth_callback(&self, source_project_id: &str) -> OnBrowserReauthFn {
        let weak_inner = Arc::downgrade(&self.inner);
        let source_pid = source_project_id.to_owned();
        Arc::new(
            move |profile_id: String,
                  expected_origin: Option<String>,
                  snapshot_epoch: u64| {
                let weak_inner = weak_inner.clone();
                let source_pid = source_pid.clone();
                Box::pin(async move {
                    let Some(inner) = weak_inner.upgrade() else {
                        return;
                    };
                    let daemon = C1CoreDaemon { inner };
                    daemon
                        .wake_sibling_handoffs(
                            &source_pid,
                            &profile_id,
                            expected_origin.as_deref(),
                            snapshot_epoch,
                        )
                        .await;
                })
            },
        )
    }

    async fn wake_sibling_handoffs(
        &self,
        source_project_id: &str,
        profile_id: &str,
        expected_origin: Option<&str>,
        snapshot_epoch: u64,
    ) {
        let (tx, rx) = oneshot::channel();
        if self
            .inner
            .actor_tx
            .send(DaemonActorCmd::ListOpenSlots { reply: tx })
            .is_err()
        {
            return;
        }
        let Ok(slots) = rx.await else {
            return;
        };
        let bg = background_context();
        let mut any_woke = false;
        for slot in slots {
            if slot.project_id == source_project_id || slot.read_only {
                continue;
            }
            if let Ok(count) = resolve_matching_handoffs_on_slot(
                &slot.harness,
                profile_id,
                expected_origin,
                snapshot_epoch,
                &bg,
            )
            .await
                && count > 0
            {
                any_woke = true;
            }
        }
        if any_woke {
            self.note_mutation();
        }
    }

    fn build_open_slot_params(
        &self,
        project_id: String,
        name: String,
        workspace_path: String,
        daemon_mode: DaemonMode,
        force_read_only: bool,
        existing_lock: Option<ProjectLock>,
    ) -> OpenSlotParams {
        let default_model = self.inner.default_model_rx.borrow().clone();
        let reauth_cb = self.build_reauth_callback(&project_id);
        OpenSlotParams {
            project_id,
            name,
            workspace_path,
            data_dir: self.inner.config.data_dir.clone(),
            owner_id: self.inner.config.owner_id.clone(),
            owner_socket: self.inner.socket_str.clone(),
            default_execd_socket: self.inner.config.execd_socket.clone(),
            exec_stream_opener: self.inner.sim_hooks.exec_stream_opener.clone(),
            core_keypair: self.inner.core_keypair.clone(),
            daemon_mode,
            built_models: self.inner.built_models.clone(),
            default_model,
            mcp_secrets: Arc::clone(&self.inner.mcp_secrets),
            mcp_oauth: self.inner.mcp_oauth.clone(),
            browser_vault: Arc::clone(&self.inner.browser_vault),
            codemode_sandbox: Arc::clone(&self.inner.codemode_sandbox),
            profile: self.inner.profile.clone(),
            change_tx: Arc::clone(&self.inner.change_tx),
            standby_sync_tx: self.inner.standby_sync_tx.clone(),
            inspect_cb: self.build_inspect_callback(),
            reauth_cb,
            force_read_only,
            existing_lock,
        }
    }

    async fn acquire_transition(
        &self,
        project_id: &str,
    ) -> Result<(Option<SlotEntry>, TransitionGuard), String> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .actor_tx
            .send(DaemonActorCmd::AcquireTransition {
                project_id: project_id.to_owned(),
                reply: tx,
            })
            .map_err(|_| "Daemon slot actor closed".to_owned())?;
        let current = rx
            .await
            .map_err(|_| "Daemon slot actor dropped transition reply".to_owned())?;
        Ok((
            current,
            TransitionGuard {
                tx: self.inner.actor_tx.clone(),
                project_id: project_id.to_owned(),
                finished: false,
            },
        ))
    }

    async fn lookup_slot(&self, project_id: &str) -> SlotLookup {
        let (tx, rx) = oneshot::channel();
        if self
            .inner
            .actor_tx
            .send(DaemonActorCmd::GetSlot {
                project_id: project_id.to_owned(),
                reply: tx,
            })
            .is_err()
        {
            return SlotLookup::Missing;
        }
        rx.await.unwrap_or(SlotLookup::Missing)
    }

    async fn resolve_project_metadata(
        &self,
        project_id: &str,
        fallback_name: Option<&str>,
        fallback_ws: Option<&str>,
    ) -> (String, String) {
        if let Ok(Some(summary)) = self.inner.profile.get_project(project_id).await {
            return (summary.name, summary.workspace_path);
        }
        let name = fallback_name
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                (project_id == self.inner.config.project_id)
                    .then(|| self.inner.config.project_name.clone())
                    .flatten()
            })
            .unwrap_or_else(|| project_id.to_owned());
        let ws = fallback_ws
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                std::fs::canonicalize(&self.inner.config.workspace_path)
                    .unwrap_or_else(|_| self.inner.config.workspace_path.clone())
                    .display()
                    .to_string()
            });
        (name, ws)
    }

    #[allow(clippy::result_large_err)]
    async fn ensure_slot_open(
        &self,
        project_id: &str,
        name_hint: Option<&str>,
        ws_hint: Option<&str>,
        force_read_only: bool,
    ) -> Result<SlotHandle, C1Response> {
        if !is_safe_id(project_id) {
            return Err(error_resp(
                "invalid_project_id",
                format!("Invalid projectId: {project_id}"),
            ));
        }

        match self.lookup_slot(project_id).await {
            SlotLookup::Open(handle) => return Ok(*handle),
            SlotLookup::Freezing(_) => {
                return Err(error_resp(
                    "project_freezing",
                    format!("Project {project_id} is currently freezing for relocation"),
                ));
            }
            SlotLookup::Missing => {}
        }

        let db_path = project_db_path(&self.inner.config.data_dir, project_id);
        let known_in_profile = self
            .inner
            .profile
            .get_project(project_id)
            .await
            .ok()
            .flatten();
        if !db_path.exists()
            && known_in_profile.is_none()
            && name_hint.is_none()
            && project_id != self.inner.config.project_id
        {
            return Err(error_resp(
                "project_not_found",
                format!("Unknown projectId: {project_id}"),
            ));
        }

        let (existing, guard) = self
            .acquire_transition(project_id)
            .await
            .map_err(|e| error_resp("internal_error", e))?;

        match existing {
            Some(SlotEntry::Open { handle, lock }) => {
                let cloned = (*handle).clone();
                guard.finish(Some(SlotEntry::Open { handle, lock }));
                return Ok(cloned);
            }
            Some(SlotEntry::Freezing { record, lock }) => {
                guard.finish(Some(SlotEntry::Freezing { record, lock }));
                return Err(error_resp(
                    "project_freezing",
                    format!("Project {project_id} is currently freezing for relocation"),
                ));
            }
            None => {}
        }

        let (name, workspace_path) = self
            .resolve_project_metadata(project_id, name_hint, ws_hint)
            .await;

        match open_project_slot(self.build_open_slot_params(
            project_id.to_owned(),
            name,
            workspace_path,
            self.inner.config.mode,
            force_read_only,
            None,
        ))
        .await
        {
            Ok((handle, lock)) => {
                let ret = handle.clone();
                guard.finish(Some(SlotEntry::Open {
                    handle: Box::new(handle),
                    lock,
                }));
                Ok(ret)
            }
            Err(err) => {
                guard.finish(None);
                Err(error_resp("slot_open_failed", err))
            }
        }
    }

    #[allow(clippy::result_large_err)]
    async fn ensure_writable_slot(&self, project_id: &str) -> Result<SlotHandle, C1Response> {
        let slot = self.ensure_slot_open(project_id, None, None, false).await?;
        if slot.read_only {
            if let Some(auth) = slot.authority() {
                if auth.state == AuthorityState::Fenced
                    && let Some(ref moved_to) = auth.moved_to
                {
                    return Err(project_moved_resp(project_id, moved_to));
                }
                return Err(error_resp(
                    "read_only",
                    format!(
                        "Project {project_id} is read-only on this Core (state={:?})",
                        auth.state
                    ),
                ));
            }
            return Err(error_resp(
                "read_only",
                format!("Project {project_id} is read-only on this Core"),
            ));
        }
        Ok(slot)
    }

    fn note_mutation(&self) {
        let until = now_unix_ms().saturating_add(MUTATION_BUSY_GRACE_MS);
        self.inner.busy_until_ms.store(until, Ordering::Release);
        bump_change(&self.inner.change_tx);
    }

    fn schedule_standby_sync(&self, project_id: &str) {
        let _ = self.inner.standby_sync_tx.send(project_id.to_owned());
    }

    fn spawn_standby_sync_debouncer(&self, mut rx: mpsc::UnboundedReceiver<String>) {
        let weak_inner = Arc::downgrade(&self.inner);
        let mut shutdown_rx = self.inner.shutdown_rx.clone();
        tokio::spawn(async move {
            let mut deadlines: BTreeMap<String, tokio::time::Instant> = BTreeMap::new();
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let next_due = deadlines
                    .iter()
                    .min_by_key(|(_, due)| **due)
                    .map(|(pid, due)| (pid.clone(), *due));

                match next_due {
                    None => {
                        tokio::select! {
                            maybe_pid = rx.recv() => {
                                let Some(pid) = maybe_pid else { break; };
                                deadlines.insert(
                                    pid,
                                    tokio::time::Instant::now()
                                        + Duration::from_millis(STANDBY_SYNC_DEBOUNCE_MS),
                                );
                            }
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                    Some((due_pid, due_at)) => {
                        tokio::select! {
                            maybe_pid = rx.recv() => {
                                let Some(pid) = maybe_pid else { break; };
                                deadlines.insert(
                                    pid,
                                    tokio::time::Instant::now()
                                        + Duration::from_millis(STANDBY_SYNC_DEBOUNCE_MS),
                                );
                            }
                            _ = tokio::time::sleep_until(due_at) => {
                                deadlines.remove(&due_pid);
                                let Some(inner) = weak_inner.upgrade() else {
                                    break;
                                };
                                let daemon = C1CoreDaemon { inner };
                                let _ = daemon.push_configured_standby_sync(&due_pid).await;
                            }
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    async fn push_configured_standby_sync(&self, project_id: &str) -> Result<(), String> {
        let SlotLookup::Open(slot) = self.lookup_slot(project_id).await else {
            return Ok(());
        };
        if slot.read_only
            || slot
                .authority()
                .is_none_or(|a| a.state != AuthorityState::Active)
        {
            return Ok(());
        }
        let Some(peer) = slot.standby_rx.borrow().clone() else {
            return Ok(());
        };
        let _ = self
            .push_standby_sync_to_peer(
                &slot,
                project_id,
                peer.target_owner_id,
                peer.target_socket,
            )
            .await?;
        Ok(())
    }

    async fn push_standby_sync_to_peer(
        &self,
        slot: &SlotHandle,
        project_id: &str,
        peer_owner: String,
        peer_socket: String,
    ) -> Result<(u64, String, StandbyPeerView), String> {
        let db_path = slot.db_path.clone();
        let snap = tokio::task::spawn_blocking(move || read_live_snapshot_copy_sync(&db_path))
            .await
            .map_err(|e| format!("standby snapshot worker panicked: {e}"))??;

        let epoch = slot.current_epoch();
        let wire = TransferStandbyReceiveWire {
            kind: "transfer.standby_receive".to_owned(),
            project_id: project_id.to_owned(),
            name: slot.project_name(),
            workspace_path: slot.workspace_path.clone(),
            epoch,
            owner_id: self.inner.config.owner_id.clone(),
            owner_socket: self.inner.socket_str.clone(),
            snapshot_base64: BASE64_STANDARD.encode(&snap.bytes),
            sha256: snap.sha256.clone(),
        };

        let peer_opener = self.inner.sim_hooks.peer_stream_opener.as_ref();
        match send_peer_core_payload(&peer_socket, &wire, Duration::from_secs(30), peer_opener).await {
            Ok(C1Response::Ok { .. }) => {}
            Ok(C1Response::Error { message, .. }) => return Err(message),
            Ok(other) => return Err(format!("Unexpected peer response: {other:?}")),
            Err(err) => return Err(err),
        }

        if let Ok(prof_snap) = self.inner.profile.export_sync_snapshot().await {
            let _ = send_peer_core_payload(
                &peer_socket,
                &C1Request::ProfileSync {
                    source_owner_id: self.inner.config.owner_id.clone(),
                    projects: prof_snap.projects,
                    hosts: prof_snap.hosts,
                    preferences: prof_snap.preferences,
                },
                Duration::from_secs(5),
                peer_opener,
            )
            .await;
        }

        let now_ms = now_unix_ms();
        let updated_peer = StandbyPeerView {
            target_owner_id: peer_owner,
            target_socket: peer_socket,
            last_synced_at_ms: Some(now_ms),
            last_synced_epoch: Some(epoch),
        };
        let _ = slot.standby_tx.send(Some(updated_peer.clone()));
        let bg = background_context();
        let peer_for_tx = updated_peer.clone();
        let _ = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let peer_for_tx = peer_for_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_standby_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        doc.peer = Some(peer_for_tx);
                        doc.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await;
        bump_change(&self.inner.change_tx);
        Ok((epoch, snap.sha256, updated_peer))
    }

    async fn reconcile_profile_sync_fencing(&self, merged_projects: &[ProjectSummary]) {
        for proj in merged_projects {
            if proj.owner_id == self.inner.config.owner_id || !is_safe_id(&proj.project_id) {
                continue;
            }
            let db_path = project_db_path(&self.inner.config.data_dir, &proj.project_id);
            let slot_loaded = !matches!(self.lookup_slot(&proj.project_id).await, SlotLookup::Missing);
            if !slot_loaded && !db_path.exists() {
                continue;
            }
            self.auto_fence_project_if_stale(proj).await;
        }
    }

    async fn auto_fence_project_if_stale(&self, remote_summary: &ProjectSummary) {
        let project_id = &remote_summary.project_id;
        let Ok((current, guard)) = self.acquire_transition(project_id).await else {
            return;
        };
        let db_path = project_db_path(&self.inner.config.data_dir, project_id);

        let local_auth = match current {
            Some(SlotEntry::Open { ref handle, .. }) => handle
                .authority()
                .or_else(|| read_authority_sync(&db_path).ok().flatten()),
            Some(SlotEntry::Freezing { ref record, .. }) => Some(record.authority.clone()),
            None => read_authority_sync(&db_path).ok().flatten(),
        };
        let Some(local_auth) = local_auth else {
            guard.finish(current);
            return;
        };

        let Some(fenced_target) =
            transition_profile_sync_fence(&local_auth, &self.inner.config.owner_id, remote_summary)
        else {
            guard.finish(current);
            return;
        };

        let was_open = matches!(current, Some(SlotEntry::Open { .. }));
        let (name_hint, ws_hint) = match current {
            Some(SlotEntry::Open { handle, mut lock }) => {
                let nm = handle.project_name();
                let ws = handle.workspace_path.clone();
                handle.shutdown_slot(true).await;
                if let Some(ref mut lk) = lock {
                    lk.release();
                }
                (Some(nm), Some(ws))
            }
            Some(SlotEntry::Freezing { record, mut lock }) => {
                if let Some(ref mut lk) = lock {
                    lk.release();
                }
                (
                    Some(record.prepared.name),
                    Some(record.prepared.workspace_path),
                )
            }
            None => (None, None),
        };

        if update_authority_sync(
            &db_path,
            AuthorityState::Fenced,
            Some(UpdateAuthorityOptions {
                epoch: Some(fenced_target.epoch),
                owner_id: Some(self.inner.config.owner_id.clone()),
                moved_to: fenced_target.moved_to,
            }),
        )
        .is_err()
        {
            guard.finish(None);
            return;
        }

        if was_open {
            let (name, workspace_path) = self
                .resolve_project_metadata(project_id, name_hint.as_deref(), ws_hint.as_deref())
                .await;
            if let Ok((ro_handle, ro_lock)) = open_project_slot(self.build_open_slot_params(
                project_id.clone(),
                name,
                workspace_path,
                self.inner.config.mode,
                true,
                None,
            ))
            .await
            {
                guard.finish(Some(SlotEntry::Open {
                    handle: Box::new(ro_handle),
                    lock: ro_lock,
                }));
            } else {
                guard.finish(None);
            }
        } else {
            guard.finish(None);
        }
        bump_change(&self.inner.change_tx);
    }

    // ─── Explicit 4-Phase Fenced Project Mobility API ────────────────────────

    /// **Phase 1 (`MovePrepare`)**: Transitions `Active -> Freezing`, fences `GatedStorage`,
    /// marks `closing = true` (so any attached `c1-execd` stream detaches cleanly WITHOUT
    /// cancelling the remote job!), and drains `Harness` + SQLite handles.
    pub async fn move_prepare(&self, project_id: &str) -> Result<PreparedMove, String> {
        let (prepared, _frozen) = self.move_prepare_typed(project_id).await?;
        Ok(prepared)
    }

    async fn move_prepare_typed(
        &self,
        project_id: &str,
    ) -> Result<(PreparedMove, MoveFrozen), String> {
        let _ = self
            .ensure_writable_slot(project_id)
            .await
            .map_err(|e| format!("cannot prepare move: {e:?}"))?;

        let (current, guard) = self.acquire_transition(project_id).await?;
        let Some(SlotEntry::Open { handle, lock }) = current else {
            guard.finish(current);
            return Err(format!("Project {project_id} is not open in Active state"));
        };

        if handle.read_only {
            let auth = handle.authority();
            guard.finish(Some(SlotEntry::Open { handle, lock }));
            if let Some(AuthorityRecord {
                state: AuthorityState::Fenced,
                moved_to: Some(target),
                ..
            }) = auth
            {
                return Err(format!(
                    "Project {project_id} already moved to {} at epoch {}",
                    target.socket, target.epoch
                ));
            }
            return Err(format!("Project {project_id} is read-only"));
        }

        let current_auth = handle
            .authority()
            .ok_or_else(|| format!("Missing authority record for project {project_id}"))?;
        if let Err(err) = transition_move_prepare(&current_auth, &self.inner.config.owner_id) {
            guard.finish(Some(SlotEntry::Open { handle, lock }));
            return Err(err);
        }

        let bg = background_context();
        let mcp_servers_with_secrets: Vec<String> = handle
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .map(|d| {
                d.items
                    .values()
                    .filter(|s| s.has_secret)
                    .map(|s| s.server_id.clone())
                    .collect()
            })
            .unwrap_or_default();

        let source_epoch = handle.current_epoch();
        let name = handle.project_name();
        let workspace_path = handle.workspace_path.clone();
        let db_path = handle.db_path.clone();

        // Fence storage & detach closing flag BEFORE draining Harness so in-flight `exec_job`
        // tasks drop `job_attach` cleanly without calling `job_cancel` on `c1-execd`!
        handle.shutdown_slot(true).await;

        let freezing_auth = update_authority_sync(&db_path, AuthorityState::Freezing, None)?;
        let frozen_token = MoveFrozen::from_freezing_authority(&freezing_auth)?;
        let prepared = PreparedMove {
            project_id: project_id.to_owned(),
            name,
            workspace_path,
            db_path,
            source_epoch,
        };

        guard.finish(Some(SlotEntry::Freezing {
            record: Box::new(PreparedMoveRecord {
                prepared: prepared.clone(),
                authority: freezing_auth,
                mcp_servers_with_secrets,
            }),
            lock,
        }));
        bump_change(&self.inner.change_tx);
        Ok((prepared, frozen_token))
    }

    /// **Phase 2 (`MoveSnapshot`)**: Checkpoints WAL (`PRAGMA wal_checkpoint(TRUNCATE)`),
    /// reads the verified single-file SQLite image + SHA-256 digest, and optionally bundles
    /// host-local MCP secrets in memory when `include_mcp_secrets == true`.
    pub async fn move_snapshot(
        &self,
        project_id: &str,
        include_mcp_secrets: bool,
    ) -> Result<MoveSnapshotBundle, String> {
        let (current, guard) = self.acquire_transition(project_id).await?;
        let Some(SlotEntry::Freezing { record, lock }) = current else {
            guard.finish(current);
            return Err(format!(
                "Project {project_id} must be in Freezing state before move_snapshot"
            ));
        };

        let db_path = record.prepared.db_path.clone();
        let secret_server_ids = record.mcp_servers_with_secrets.clone();
        let prep = record.prepared.clone();

        let snap_res = tokio::task::spawn_blocking(move || checkpoint_and_read_snapshot_sync(&db_path))
            .await
            .map_err(|e| format!("snapshot worker panicked: {e}"))?;

        let snap = match snap_res {
            Ok(s) => s,
            Err(err) => {
                guard.finish(Some(SlotEntry::Freezing { record, lock }));
                return Err(err);
            }
        };

        let mut mcp_secrets = Vec::new();
        if include_mcp_secrets {
            for sid in secret_server_ids {
                if let Ok(Some(bundle)) = self.inner.mcp_secrets.get_secret(project_id, &sid).await
                {
                    mcp_secrets.push(McpServerSecretTransferEntry {
                        server_id: sid,
                        bearer_token: bundle.bearer_token.clone(),
                        headers: bundle.headers.clone(),
                        env: bundle.env.clone(),
                        allowed_hosts: bundle.allowed_hosts.clone(),
                    });
                }
            }
        }

        guard.finish(Some(SlotEntry::Freezing { record, lock }));
        Ok(MoveSnapshotBundle {
            project_id: prep.project_id,
            name: prep.name,
            workspace_path: prep.workspace_path,
            source_epoch: prep.source_epoch,
            bytes: snap.bytes,
            sha256: snap.sha256,
            mcp_secrets,
        })
    }

    fn staged_secret_scope(project_id: &str) -> String {
        format!("__c1_stage__:{project_id}")
    }

    fn staged_secret_ids_path(&self, project_id: &str) -> PathBuf {
        self.inner
            .config
            .data_dir
            .join("projects")
            .join(project_id)
            .join(".staged-secret-ids.json")
    }

    fn read_staged_secret_ids_sync(path: &Path) -> Result<Vec<String>, String> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| {
            format!(
                "Failed to read staged MCP secret manifest {}: {e}",
                path.display()
            )
        })?;
        serde_json::from_str::<Vec<String>>(&raw).map_err(|e| {
            format!(
                "Failed to parse staged MCP secret manifest {}: {e}",
                path.display()
            )
        })
    }

    fn write_staged_secret_ids_sync(path: &Path, ids: &[String]) -> Result<(), String> {
        if ids.is_empty() {
            if path.exists() {
                std::fs::remove_file(path).map_err(|e| {
                    format!(
                        "Failed to remove staged MCP secret manifest {}: {e}",
                        path.display()
                    )
                })?;
            }
            return Ok(());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create staged secret directory {}: {e}",
                    parent.display()
                )
            })?;
        }
        let encoded = serde_json::to_vec(ids)
            .map_err(|e| format!("Failed to encode staged MCP secret manifest: {e}"))?;
        let tmp_path = path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path).map_err(|e| {
                format!(
                    "Failed to open temp staged secret manifest {}: {e}",
                    tmp_path.display()
                )
            })?;
            file.write_all(&encoded)
                .and_then(|()| file.sync_all())
                .map_err(|e| {
                    format!(
                        "Failed to write staged secret manifest {}: {e}",
                        tmp_path.display()
                    )
                })?;
        }
        std::fs::rename(&tmp_path, path).map_err(|e| {
            format!(
                "Failed to commit staged secret manifest {}: {e}",
                path.display()
            )
        })?;
        Ok(())
    }

    /// Rolls a `Freezing` slot back to `Active` on the source Core if Phase 2/3 fails prior to fencing.
    pub async fn move_rollback(&self, project_id: &str) -> Result<AuthorityRecord, String> {
        let (current, guard) = self.acquire_transition(project_id).await?;
        let Some(SlotEntry::Freezing { record, lock }) = current else {
            guard.finish(current);
            return Err(format!("Project {project_id} is not in Freezing state"));
        };

        let next_auth =
            match transition_move_rollback(&record.authority, &self.inner.config.owner_id) {
                Ok(a) => a,
                Err(err) => {
                    guard.finish(Some(SlotEntry::Freezing { record, lock }));
                    return Err(err);
                }
            };

        let restored_auth = update_authority_sync(
            &record.prepared.db_path,
            next_auth.state,
            Some(UpdateAuthorityOptions {
                epoch: Some(next_auth.epoch),
                owner_id: Some(next_auth.owner_id),
                moved_to: None,
            }),
        )?;

        let (handle, held_lock) = open_project_slot(self.build_open_slot_params(
            project_id.to_owned(),
            record.prepared.name,
            record.prepared.workspace_path,
            DaemonMode::Active,
            false,
            lock,
        ))
        .await?;

        guard.finish(Some(SlotEntry::Open {
            handle: Box::new(handle),
            lock: held_lock,
        }));
        bump_change(&self.inner.change_tx);
        Ok(restored_auth)
    }

    /// **Phase 3 (`MoveStage`)**: Verifies SHA-256 on the destination/standby Core, atomically writes
    /// `project.sqlite` in `AuthorityState::Staging` at `new_epoch`, and durably stages any
    /// transferred MCP secrets into the host-local `McpSecretStore` staging scope (with a `0600`
    /// non-secret ID manifest so staged secrets survive a destination Core restart before activation).
    pub async fn move_stage(&self, input: MoveStageInput) -> Result<AuthorityRecord, String> {
        if !is_safe_id(&input.project_id) {
            return Err(format!("Invalid projectId: {}", input.project_id));
        }

        let actual_sha = sha256_bytes(&input.bytes);
        if actual_sha != input.sha256 {
            return Err(format!(
                "Snapshot SHA-256 mismatch: expected {}, got {actual_sha}",
                input.sha256
            ));
        }

        let (current, guard) = self.acquire_transition(&input.project_id).await?;
        let db_path = project_db_path(&self.inner.config.data_dir, &input.project_id);
        let owner_for_stage = if input.target_owner_id.trim().is_empty() {
            self.inner.config.owner_id.clone()
        } else {
            input.target_owner_id.clone()
        };

        let existing_auth = match &current {
            Some(SlotEntry::Open { handle, .. }) => handle.authority(),
            Some(SlotEntry::Freezing { record, .. }) => Some(record.authority.clone()),
            None => read_authority_sync(&db_path).ok().flatten(),
        };

        if let Err(err) = transition_move_stage(
            existing_auth.as_ref(),
            &input.project_id,
            input.new_epoch,
            &owner_for_stage,
        ) {
            guard.finish(current);
            return Err(err);
        }

        if let Some(SlotEntry::Open { handle, mut lock }) = current {
            handle.shutdown_slot(true).await;
            if let Some(ref mut lk) = lock {
                lk.release();
            }
        }

        let pid_for_stage = input.project_id.clone();
        let bytes = input.bytes;
        let expected_sha = input.sha256;
        let new_epoch = input.new_epoch;

        let owner_for_blocking = owner_for_stage.clone();
        let db_for_stage = db_path.clone();
        let staged_auth = tokio::task::spawn_blocking(move || {
            stage_snapshot_sync(
                &db_for_stage,
                &pid_for_stage,
                new_epoch,
                &owner_for_blocking,
                &bytes,
                &expected_sha,
            )
        })
        .await
        .map_err(|e| format!("stage_snapshot worker panicked: {e}"))??;

        let stage_scope = Self::staged_secret_scope(&input.project_id);
        let manifest_path = self.staged_secret_ids_path(&input.project_id);
        if let Ok(prev_ids) = Self::read_staged_secret_ids_sync(&manifest_path) {
            for old_sid in prev_ids {
                let _ = self
                    .inner
                    .mcp_secrets
                    .delete_secret(&stage_scope, &old_sid)
                    .await;
            }
        }

        let mut staged_ids: Vec<String> = Vec::with_capacity(input.mcp_secrets.len());
        for entry in &input.mcp_secrets {
            if let Err(err) = self
                .inner
                .mcp_secrets
                .set_secret(
                    &stage_scope,
                    &entry.server_id,
                    McpSecretBundle {
                        bearer_token: entry.bearer_token.clone(),
                        headers: entry.headers.clone(),
                        env: entry.env.clone(),
                        allowed_hosts: entry.allowed_hosts.clone(),
                        oauth: None,
                    },
                )
                .await
            {
                for written_sid in &staged_ids {
                    let _ = self
                        .inner
                        .mcp_secrets
                        .delete_secret(&stage_scope, written_sid)
                        .await;
                }
                let _ = Self::write_staged_secret_ids_sync(&manifest_path, &[]);
                guard.finish(None);
                return Err(format!(
                    "Failed to durably stage MCP secret for server {}: {err}",
                    entry.server_id
                ));
            }
            staged_ids.push(entry.server_id.clone());
        }

        if let Err(err) = Self::write_staged_secret_ids_sync(&manifest_path, &staged_ids) {
            for written_sid in &staged_ids {
                let _ = self
                    .inner
                    .mcp_secrets
                    .delete_secret(&stage_scope, written_sid)
                    .await;
            }
            guard.finish(None);
            return Err(err);
        }

        // Seed project metadata (`name`, `workspace_path`) without claiming active ownership at
        // `new_epoch` prior to `move_activate`: advertising an unactivated `Staging` epoch via
        // `profile.sync` could prematurely auto-fence a source Core before Phase 4a `move_commit`.
        let _ = self
            .inner
            .profile
            .upsert_project(UpsertProjectInput {
                project_id: input.project_id.clone(),
                name: input.name,
                workspace_path: input.workspace_path,
                owner_id: owner_for_stage,
                owner_socket: self.inner.socket_str.clone(),
                epoch: 0,
                created_at_ms: None,
                updated_at_ms: Some(staged_auth.updated_at_ms),
            })
            .await;

        guard.finish(None);
        bump_change(&self.inner.change_tx);
        Ok(staged_auth)
    }

    /// **Phase 4b (`MoveActivate` on destination Core)**: Promotes durably staged MCP secrets into
    /// live host-local `McpSecretStore` entries (explicitly surfacing any Keychain write failure and
    /// marking failed servers `auth_required`), acquires `ProjectLock`, transitions `Staging -> Active`
    /// at `expected_epoch`, opens writable `Harness`, reconciles MCP auth, and rebinds parked approvals.
    pub async fn move_activate(
        &self,
        project_id: &str,
        expected_epoch: u64,
    ) -> Result<AuthorityRecord, String> {
        let (current, guard) = self.acquire_transition(project_id).await?;
        if matches!(current, Some(SlotEntry::Freezing { .. })) {
            guard.finish(current);
            return Err(format!("Project {project_id} is freezing on this Core"));
        }

        let db_path = project_db_path(&self.inner.config.data_dir, project_id);
        let cur_auth = match &current {
            Some(SlotEntry::Open { handle, .. }) => handle
                .authority()
                .or_else(|| read_authority_sync(&db_path).ok().flatten()),
            _ => match read_authority_sync(&db_path) {
                Ok(auth) => auth,
                Err(err) => {
                    guard.finish(current);
                    return Err(err);
                }
            },
        };
        let next_auth = match transition_move_activate(
            cur_auth.as_ref(),
            expected_epoch,
            &self.inner.config.owner_id,
        ) {
            Ok(a) => a,
            Err(err) => {
                guard.finish(current);
                return Err(err);
            }
        };

        let stage_scope = Self::staged_secret_scope(project_id);
        let manifest_path = self.staged_secret_ids_path(project_id);
        let mut failed_secret_writes: BTreeMap<String, String> = BTreeMap::new();
        let mut remaining_staged_ids: Vec<String> = Vec::new();
        let staged_ids = match Self::read_staged_secret_ids_sync(&manifest_path) {
            Ok(ids) => ids,
            Err(err) => {
                failed_secret_writes.insert("*".to_owned(), err);
                Vec::new()
            }
        };

        // Fast idempotent path: if already Active & open writable at `expected_epoch` with no
        // pending staged secrets to retry, return cleanly without disrupting live tasks.
        if let Some(ref existing_auth) = cur_auth
            && existing_auth.state == AuthorityState::Active
            && existing_auth.epoch == expected_epoch
            && existing_auth.owner_id == self.inner.config.owner_id
            && staged_ids.is_empty()
            && failed_secret_writes.is_empty()
            && matches!(current, Some(SlotEntry::Open { ref handle, .. }) if !handle.read_only)
        {
            let active_copy = existing_auth.clone();
            guard.finish(current);
            return Ok(active_copy);
        }

        if let Some(SlotEntry::Open { handle, mut lock }) = current {
            handle.shutdown_slot(true).await;
            if let Some(ref mut lk) = lock {
                lk.release();
            }
        }

        for sid in staged_ids {
            match self.inner.mcp_secrets.get_secret(&stage_scope, &sid).await {
                Ok(Some(bundle)) => {
                    match self
                        .inner
                        .mcp_secrets
                        .set_secret(project_id, &sid, bundle)
                        .await
                    {
                        Ok(_) => {
                            let _ = self
                                .inner
                                .mcp_secrets
                                .delete_secret(&stage_scope, &sid)
                                .await;
                        }
                        Err(err) => {
                            failed_secret_writes.insert(
                                sid.clone(),
                                format!(
                                    "Failed to persist migrated MCP secret into destination secret store: {err}"
                                ),
                            );
                            remaining_staged_ids.push(sid);
                        }
                    }
                }
                Ok(None) => {
                    failed_secret_writes.insert(
                        sid,
                        "Staged MCP secret was missing from destination secret store during activation"
                            .to_owned(),
                    );
                }
                Err(err) => {
                    failed_secret_writes.insert(
                        sid.clone(),
                        format!(
                            "Failed to read staged MCP secret from destination secret store: {err}"
                        ),
                    );
                    remaining_staged_ids.push(sid);
                }
            }
        }
        let _ = Self::write_staged_secret_ids_sync(&manifest_path, &remaining_staged_ids);

        let mut lock = ProjectLock::new(project_lock_path(&self.inner.config.data_dir, project_id));
        lock.acquire(&self.inner.config.owner_id)?;

        let active_auth = match update_authority_sync(
            &db_path,
            next_auth.state,
            Some(UpdateAuthorityOptions {
                epoch: Some(next_auth.epoch),
                owner_id: Some(next_auth.owner_id),
                moved_to: None,
            }),
        ) {
            Ok(a) => a,
            Err(err) => {
                lock.release();
                guard.finish(None);
                return Err(err);
            }
        };

        let (name, workspace_path) = self
            .resolve_project_metadata(project_id, None, None)
            .await;
        let (handle, held_lock) = match open_project_slot(self.build_open_slot_params(
            project_id.to_owned(),
            name,
            workspace_path,
            DaemonMode::Active,
            false,
            Some(lock),
        ))
        .await
        {
            Ok(pair) => pair,
            Err(err) => {
                guard.finish(None);
                return Err(err);
            }
        };

        reconcile_mcp_auth_on_destination(&handle, &self.inner.mcp_secrets, &failed_secret_writes)
            .await;
        rebind_all_stale_epoch_approvals(&handle).await;

        let _ = self.inner.active_project_tx.send(project_id.to_owned());
        guard.finish(Some(SlotEntry::Open {
            handle: Box::new(handle),
            lock: held_lock,
        }));
        self.note_mutation();

        if !failed_secret_writes.is_empty() {
            let summary = failed_secret_writes
                .iter()
                .map(|(sid, msg)| format!("{sid}: {msg}"))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(format!(
                "Activated project {project_id} at epoch {expected_epoch}, but failed to persist migrated MCP secrets (affected servers marked authRequired): {summary}"
            ));
        }

        Ok(active_auth)
    }

    /// **Phase 4a (`MoveCommit` on source Core)**: Stamps `Freezing -> Fenced` with `MovedTarget`
    /// (`fsync`) BEFORE destination activation, updates `ProfileStore`, releases `ProjectLock`,
    /// and reopens the slot in read-only mode so status inspection succeeds while mutating RPCs
    /// return `C1Response::ProjectMoved`.
    pub async fn move_commit(
        &self,
        project_id: &str,
        target_owner_id: &str,
        target_socket: &str,
        new_epoch: u64,
    ) -> Result<AuthorityRecord, String> {
        let (current, guard) = self.acquire_transition(project_id).await?;
        let Some(SlotEntry::Freezing { record, mut lock }) = current else {
            guard.finish(current);
            return Err(format!("Project {project_id} is not in Freezing state"));
        };

        let moved_target = MovedTarget {
            owner_id: target_owner_id.to_owned(),
            socket: target_socket.to_owned(),
            epoch: new_epoch,
        };
        let next_auth = match transition_move_commit_fence(
            &record.authority,
            &self.inner.config.owner_id,
            moved_target,
        ) {
            Ok(a) => a,
            Err(err) => {
                guard.finish(Some(SlotEntry::Freezing { record, lock }));
                return Err(err);
            }
        };

        let fenced_auth = update_authority_sync(
            &record.prepared.db_path,
            next_auth.state,
            Some(UpdateAuthorityOptions {
                epoch: Some(next_auth.epoch),
                owner_id: Some(next_auth.owner_id),
                moved_to: next_auth.moved_to,
            }),
        )?;

        if let Some(ref mut lk) = lock {
            lk.release();
        }

        let _ = self
            .inner
            .profile
            .upsert_project(UpsertProjectInput {
                project_id: project_id.to_owned(),
                name: record.prepared.name.clone(),
                workspace_path: record.prepared.workspace_path.clone(),
                owner_id: target_owner_id.to_owned(),
                owner_socket: target_socket.to_owned(),
                epoch: new_epoch,
                created_at_ms: None,
                updated_at_ms: Some(fenced_auth.updated_at_ms),
            })
            .await;

        let ro_slot = open_project_slot(self.build_open_slot_params(
            project_id.to_owned(),
            record.prepared.name,
            record.prepared.workspace_path,
            self.inner.config.mode,
            true,
            None,
        ))
        .await
        .ok();

        match ro_slot {
            Some((handle, ro_lock)) => {
                guard.finish(Some(SlotEntry::Open {
                    handle: Box::new(handle),
                    lock: ro_lock,
                }));
            }
            None => {
                guard.finish(None);
            }
        }
        bump_change(&self.inner.change_tx);
        Ok(fenced_auth)
    }

    /// Receives a non-fencing standby snapshot (`VACUUM INTO`) from an active peer Core.
    #[allow(clippy::too_many_arguments)]
    pub async fn standby_receive(
        &self,
        project_id: &str,
        name: &str,
        workspace_path: &str,
        epoch: u64,
        owner_id: &str,
        owner_socket: &str,
        bytes: &[u8],
        sha256: &str,
    ) -> Result<AuthorityRecord, String> {
        if !is_safe_id(project_id) {
            return Err(format!("Invalid projectId: {project_id}"));
        }
        let actual_sha = sha256_bytes(bytes);
        if actual_sha != sha256 {
            return Err(format!(
                "Snapshot SHA-256 mismatch: expected {sha256}, got {actual_sha}"
            ));
        }
        let (current, guard) = self.acquire_transition(project_id).await?;
        let db_path = project_db_path(&self.inner.config.data_dir, project_id);

        let existing_auth = match &current {
            Some(SlotEntry::Open { handle, .. }) => handle.authority(),
            Some(SlotEntry::Freezing { record, .. }) => Some(record.authority.clone()),
            None => read_authority_sync(&db_path).ok().flatten(),
        };

        if let Err(err) = transition_standby_receive(
            existing_auth.as_ref(),
            project_id,
            epoch,
            &self.inner.config.owner_id,
        ) {
            guard.finish(current);
            return Err(err);
        }

        if let Some(SlotEntry::Open { handle, mut lock }) = current {
            if !handle.read_only {
                guard.finish(Some(SlotEntry::Open { handle, lock }));
                return Err(format!(
                    "Refusing standby_receive over writable active project {project_id}"
                ));
            }
            handle.shutdown_slot(true).await;
            if let Some(ref mut lk) = lock {
                lk.release();
            }
        }

        let pid_owned = project_id.to_owned();
        let self_owner = self.inner.config.owner_id.clone();
        let bytes_vec = bytes.to_vec();
        let sha_owned = sha256.to_owned();

        let staged_auth = tokio::task::spawn_blocking(move || {
            stage_snapshot_sync(
                &db_path,
                &pid_owned,
                epoch,
                &self_owner,
                &bytes_vec,
                &sha_owned,
            )
        })
        .await
        .map_err(|e| format!("standby stage worker panicked: {e}"))??;

        let _ = self
            .inner
            .profile
            .upsert_project(UpsertProjectInput {
                project_id: project_id.to_owned(),
                name: name.to_owned(),
                workspace_path: workspace_path.to_owned(),
                owner_id: owner_id.to_owned(),
                owner_socket: owner_socket.to_owned(),
                epoch,
                created_at_ms: None,
                updated_at_ms: Some(staged_auth.updated_at_ms),
            })
            .await;

        if let Ok((ro_handle, ro_lock)) = open_project_slot(self.build_open_slot_params(
            project_id.to_owned(),
            name.to_owned(),
            workspace_path.to_owned(),
            DaemonMode::Standby,
            true,
            None,
        ))
        .await
        {
            guard.finish(Some(SlotEntry::Open {
                handle: Box::new(ro_handle),
                lock: ro_lock,
            }));
        } else {
            guard.finish(None);
        }

        bump_change(&self.inner.change_tx);
        Ok(staged_auth)
    }

    // ─── Exhaustive `C1Request` Dispatch ─────────────────────────────────────

    pub async fn dispatch_rpc(&self, req: C1Request) -> C1Response {
        Box::pin(self.dispatch_rpc_inner(req)).await
    }

    async fn dispatch_rpc_inner(&self, req: C1Request) -> C1Response {
        match req {
            C1Request::Hello => self.rpc_hello().await,
            C1Request::ProjectsList => self.rpc_projects_list().await,
            C1Request::ProjectsCreate {
                project_id,
                name,
                workspace_path,
            } => self.rpc_projects_create(project_id, name, workspace_path).await,
            C1Request::ProjectSelect { project_id } => self.rpc_project_select(project_id).await,
            C1Request::HostsList => self.rpc_hosts_list().await,
            C1Request::HostsUpsert {
                host_id,
                name,
                kind,
                endpoint,
            } => self.rpc_hosts_upsert(host_id, name, kind, endpoint).await,
            C1Request::HostsDelete { host_id, confirmed } => {
                self.rpc_hosts_delete(host_id, confirmed).await
            }
            C1Request::HostsVerify {
                host_id,
                kind,
                endpoint,
            } => self.rpc_hosts_verify(host_id, kind, endpoint).await,
            C1Request::ProfileSync {
                source_owner_id: _,
                projects,
                hosts,
                preferences,
            } => self.rpc_profile_sync(projects, hosts, preferences).await,
            C1Request::CredentialsList => self.rpc_credentials_list().await,
            C1Request::CredentialsSetApiKey {
                provider_id,
                api_key,
            } => self.rpc_credentials_set_api_key(provider_id, api_key).await,
            C1Request::CredentialsDelete {
                provider_id,
                confirmed,
            } => self.rpc_credentials_delete(provider_id, confirmed).await,
            C1Request::ModelsList => self.rpc_models_list().await,
            C1Request::AgentSetModel {
                project_id,
                conversation_id,
                provider,
                model_id,
            } => {
                self.rpc_agent_set_model(project_id, conversation_id, provider, model_id)
                    .await
            }
            C1Request::AgentSetExtensions {
                project_id,
                conversation_id,
                extensions,
            } => {
                self.rpc_agent_set_extensions(project_id, conversation_id, extensions)
                    .await
            }
            C1Request::ProjectStatus {
                project_id,
                conversation_id,
                memory_query,
            } => {
                Box::pin(self.rpc_project_status(project_id, conversation_id, memory_query)).await
            }
            C1Request::DraftSet {
                project_id,
                conversation_id,
                text,
            } => self.rpc_draft_set(project_id, conversation_id, text).await,
            C1Request::WorkSubmit {
                project_id,
                conversation_id,
                request_id,
                content,
                attachments,
                expected_draft,
                local_time_iso,
                timezone,
            } => {
                Box::pin(self.rpc_work_submit(WorkSubmitRpcParams {
                    project_id,
                    conversation_id,
                    request_id,
                    content,
                    attachments,
                    expected_draft,
                    local_time_iso,
                    timezone,
                }))
                .await
            }
            C1Request::WorkAbort {
                project_id,
                conversation_id,
                confirmed,
            } => {
                self.rpc_work_abort(project_id, conversation_id, confirmed)
                    .await
            }
            C1Request::ApprovalDecide {
                project_id,
                conversation_id,
                call_id,
                decision,
                scope_digest,
                grant_scope,
            } => {
                self.rpc_approval_decide(ApprovalDecideRpcParams {
                    project_id,
                    conversation_id,
                    call_id,
                    decision,
                    scope_digest,
                    grant_scope,
                })
                .await
            }
            C1Request::PolicyRevoke {
                project_id,
                rule_id,
            } => self.rpc_policy_revoke(project_id, rule_id).await,
            C1Request::EgressGrant {
                project_id,
                host,
                pack_id,
                violation_id,
            } => {
                self.rpc_egress_grant(project_id, host, pack_id, violation_id)
                    .await
            }
            C1Request::EgressDismiss {
                project_id,
                violation_id,
            } => self.rpc_egress_dismiss(project_id, violation_id).await,
            C1Request::QuestionAnswer {
                project_id,
                conversation_id,
                question_id,
                answer,
            } => {
                self.rpc_question_answer(project_id, conversation_id, question_id, answer)
                    .await
            }
            C1Request::ChatExplain {
                project_id,
                conversation_id,
                passage,
                local_time_iso,
                timezone,
            } => {
                self.rpc_chat_explain(
                    project_id,
                    conversation_id,
                    passage,
                    local_time_iso,
                    timezone,
                )
                .await
            }
            C1Request::PrefsList => self.rpc_prefs_list().await,
            C1Request::PrefsUpsert {
                key,
                label,
                value,
                category,
            } => self.rpc_prefs_upsert(key, label, value, category).await,
            C1Request::PrefsDelete { key, confirmed } => {
                self.rpc_prefs_delete(key, confirmed).await
            }
            C1Request::RecoverySummary => self.rpc_recovery_summary().await,
            C1Request::AuthOAuthStart {
                provider_id,
                redirect_uri,
            } => match self
                .inner
                .oauth_manager
                .start_with_redirect_uri(&provider_id, redirect_uri.as_deref())
                .await
            {
                Ok(flow) => C1Response::AuthOAuthOk { flow },
                Err(e) => error_resp("oauth_error", e),
            },
            C1Request::AuthOAuthStatus { flow_id } => {
                match self.inner.oauth_manager.get_status(&flow_id).await {
                    Some(flow) => C1Response::AuthOAuthOk { flow },
                    None => error_resp("not_found", format!("Unknown OAuth flow {flow_id}")),
                }
            }
            C1Request::AuthOAuthSubmit { flow_id, response } => {
                match self
                    .inner
                    .oauth_manager
                    .submit_prompt(&flow_id, &response)
                    .await
                {
                    Ok(flow) => {
                        bump_change(&self.inner.change_tx);
                        C1Response::AuthOAuthOk { flow }
                    }
                    Err(e) => error_resp("oauth_error", e),
                }
            }
            C1Request::AuthOAuthCancel { flow_id } => {
                match self.inner.oauth_manager.cancel(&flow_id).await {
                    Some(flow) => C1Response::AuthOAuthOk { flow },
                    None => error_resp("not_found", format!("Unknown OAuth flow {flow_id}")),
                }
            }
            C1Request::ChatFork {
                project_id,
                source_conversation_id,
                at_entry_id,
                title,
                quote,
            } => {
                self.rpc_chat_fork(project_id, source_conversation_id, at_entry_id, title, quote)
                    .await
            }
            C1Request::ChatMergeFork {
                project_id,
                fork_conversation_id,
                summary,
                confirmed,
            } => {
                self.rpc_chat_merge_fork(project_id, fork_conversation_id, summary, confirmed)
                    .await
            }
            C1Request::ModulesPresets => C1Response::ModulesPresetsOk {
                presets: C1_MODULE_PRESETS.iter().map(|p| p.preset.clone()).collect(),
            },
            C1Request::ModulesInstallPreset {
                project_id,
                preset_id,
            } => self.rpc_modules_install_preset(project_id, preset_id).await,
            C1Request::ModulesUpsert {
                project_id,
                module_id,
                name,
                enabled,
                prompt_section,
                tools,
                hooks,
            } => {
                self.rpc_modules_upsert(ModulesUpsertRpcParams {
                    project_id,
                    module_id,
                    name,
                    enabled,
                    prompt_section,
                    tools,
                    hooks,
                })
                .await
            }
            C1Request::ModulesDelete {
                project_id,
                module_id,
                confirmed,
            } => {
                self.rpc_modules_delete(project_id, module_id, confirmed)
                    .await
            }
            C1Request::ModulesExport {
                project_id,
                module_id,
            } => self.rpc_modules_export(project_id, module_id).await,
            C1Request::ModulesPreviewImport { input } => {
                match parse_module_bundle_or_link(&input) {
                    Ok(parsed) => C1Response::ModulesPreviewImportOk {
                        preview: parsed.preview,
                    },
                    Err(e) => error_resp("invalid_module_bundle", e),
                }
            }
            C1Request::ModulesImport {
                project_id,
                input,
                confirmed,
            } => self.rpc_modules_import(project_id, input, confirmed).await,
            C1Request::MemoryUpsert {
                project_id,
                node_id,
                kind,
                title,
                body,
                tags,
                source_chat_id,
                source_entry_id,
            } => {
                self.rpc_memory_upsert(
                    project_id,
                    MemoryUpsertInput {
                        node_id,
                        kind,
                        title,
                        body,
                        tags,
                        source_chat_id,
                        source_entry_id,
                    },
                )
                .await
            }
            C1Request::MemoryLink {
                project_id,
                from_node_id,
                to_node_id,
                relation,
            } => {
                self.rpc_memory_link(project_id, from_node_id, to_node_id, relation)
                    .await
            }
            C1Request::MemorySearch {
                project_id,
                query,
                kind,
                limit,
            } => self.rpc_memory_search(project_id, query, kind, limit).await,
            C1Request::MemoryDelete {
                project_id,
                node_id,
                confirmed,
            } => self.rpc_memory_delete(project_id, node_id, confirmed).await,
            C1Request::TimelineAppend {
                project_id,
                kind,
                title,
                detail,
                source,
            } => {
                self.rpc_timeline_append(project_id, kind, title, detail, source)
                    .await
            }
            C1Request::SchedulesCreate {
                project_id,
                title,
                delay_ms,
                run_at_ms,
                interval_ms,
                max_runs,
                action,
                payload,
                conversation_id,
            } => {
                self.rpc_schedules_create(SchedulesCreateRpcParams {
                    project_id,
                    title,
                    delay_ms,
                    run_at_ms,
                    interval_ms,
                    max_runs,
                    action,
                    payload,
                    conversation_id,
                })
                .await
            }
            C1Request::SchedulesCancel {
                project_id,
                schedule_id,
                confirmed,
            } => {
                self.rpc_schedules_cancel(project_id, schedule_id, confirmed)
                    .await
            }
            C1Request::VerificationRun {
                project_id,
                conversation_id,
                goal,
                model,
            } => {
                self.rpc_verification_run(project_id, conversation_id, goal, model)
                    .await
            }
            C1Request::CouncilRun {
                project_id,
                topic,
                participants,
                max_rounds,
            } => {
                self.rpc_council_run(project_id, topic, participants, max_rounds)
                    .await
            }
            C1Request::StandbyConfigure {
                project_id,
                target_owner_id,
                target_socket,
            } => {
                self.rpc_standby_configure(project_id, target_owner_id, target_socket)
                    .await
            }
            C1Request::StandbySync {
                project_id,
                target_owner_id,
                target_socket,
            } => {
                self.rpc_standby_sync(project_id, target_owner_id, target_socket)
                    .await
            }
            C1Request::ProjectTakeover {
                project_id,
                confirmed,
            } => self.rpc_project_takeover(project_id, confirmed).await,
            C1Request::ProjectMove {
                project_id,
                target_socket,
                target_owner_id,
                migrate_mcp_secrets,
            } => {
                self.rpc_project_move(
                    project_id,
                    target_socket,
                    target_owner_id,
                    migrate_mcp_secrets,
                )
                .await
            }
            C1Request::FsRead { project_id, path } => self.rpc_fs_read(project_id, path).await,
            C1Request::GlossaryScan { project_id } => self.rpc_glossary_scan(project_id).await,
            C1Request::GlossarySyncFile {
                project_id,
                path,
                confirmed,
            } => self.rpc_glossary_sync_file(project_id, path, confirmed).await,
            C1Request::ProjectSetExecutor {
                project_id,
                host_id,
                endpoint,
                confirmed,
            } => {
                self.rpc_project_set_executor(project_id, host_id, endpoint, confirmed)
                    .await
            }
            C1Request::ProjectBackup { project_id } => self.rpc_project_backup(project_id).await,
            C1Request::ProjectBackupsList { project_id } => {
                self.rpc_project_backups_list(project_id).await
            }
            C1Request::ProjectVerifyBackup {
                project_id,
                backup_id,
            } => self.rpc_project_verify_backup(project_id, backup_id).await,
            C1Request::ProjectRestoreBackup {
                project_id,
                backup_id,
                confirmed,
            } => {
                self.rpc_project_restore_backup(project_id, backup_id, confirmed)
                    .await
            }
            C1Request::ChatCompact {
                project_id,
                conversation_id,
                instructions,
            } => {
                self.rpc_chat_compact(project_id, conversation_id, instructions)
                    .await
            }
            C1Request::CompactionConfigure {
                project_id,
                conversation_id,
                enabled,
                reserve_tokens,
                keep_recent_tokens,
                background_tokens,
                override_model,
            } => {
                self.rpc_compaction_configure(CompactionConfigureRpcParams {
                    project_id,
                    conversation_id,
                    enabled,
                    reserve_tokens,
                    keep_recent_tokens,
                    background_tokens,
                    override_model,
                })
                .await
            }
            C1Request::McpList { project_id } => self.rpc_mcp_list(project_id).await,
            C1Request::McpUpsert {
                project_id,
                server_id,
                name,
                enabled,
                transport,
                url,
                headers,
                allow_private_network,
                auth_mode,
                oauth_client_id,
                oauth_client_metadata_url,
                oauth_scopes,
                command,
                args,
                cwd,
                env,
                allowed_hosts,
                sandbox,
            } => {
                self.rpc_mcp_upsert(McpUpsertRpcParams {
                    project_id,
                    server_id,
                    name,
                    enabled,
                    transport,
                    url,
                    headers,
                    allow_private_network,
                    auth_mode,
                    oauth_client_id,
                    oauth_client_metadata_url,
                    oauth_scopes,
                    command,
                    args,
                    cwd,
                    env,
                    allowed_hosts,
                    sandbox,
                })
                .await
            }
            C1Request::McpDelete {
                project_id,
                server_id,
                confirmed,
            } => self.rpc_mcp_delete(project_id, server_id, confirmed).await,
            C1Request::McpSync {
                project_id,
                server_id,
                acknowledge_schema_change,
            } => {
                self.rpc_mcp_sync(project_id, server_id, acknowledge_schema_change)
                    .await
            }
            C1Request::McpSetSecret {
                project_id,
                server_id,
                bearer_token,
                headers,
                env,
                allowed_hosts,
                oauth_client_secret,
            } => {
                self.rpc_mcp_set_secret(
                    project_id,
                    server_id,
                    bearer_token,
                    headers,
                    env,
                    allowed_hosts,
                    oauth_client_secret,
                )
                .await
            }
            C1Request::McpDeleteSecret {
                project_id,
                server_id,
                confirmed,
            } => {
                self.rpc_mcp_delete_secret(project_id, server_id, confirmed)
                    .await
            }
            C1Request::McpDiscoverAuth {
                url,
                allow_private_network,
            } => {
                self.rpc_mcp_discover_auth(url, allow_private_network.unwrap_or(false))
                    .await
            }
            C1Request::McpOAuthStart {
                project_id,
                server_id,
                redirect_uri,
                extra_scopes,
            } => {
                self.rpc_mcp_oauth_start(project_id, server_id, redirect_uri, extra_scopes)
                    .await
            }
            C1Request::McpOAuthStatus {
                project_id,
                flow_id,
            } => self.rpc_mcp_oauth_status(project_id, flow_id).await,
            C1Request::McpOAuthSubmit {
                project_id,
                flow_id,
                callback_url,
            } => {
                self.rpc_mcp_oauth_submit(project_id, flow_id, callback_url)
                    .await
            }
            C1Request::McpOAuthCancel {
                project_id,
                flow_id,
            } => self.rpc_mcp_oauth_cancel(project_id, flow_id).await,
            C1Request::McpOAuthDisconnect {
                project_id,
                server_id,
                confirmed,
            } => {
                self.rpc_mcp_oauth_disconnect(project_id, server_id, confirmed)
                    .await
            }
            C1Request::McpCatalogSearch {
                project_id,
                query,
                server_id,
                limit,
            } => {
                self.rpc_mcp_catalog_search(project_id, query, server_id, limit)
                    .await
            }
            C1Request::BrowserNavigate {
                project_id,
                profile_id,
                tab_id,
                url,
                new_tab,
                allow_private_network,
            } => {
                self.rpc_browser_navigate(
                    project_id,
                    profile_id,
                    tab_id,
                    url,
                    new_tab,
                    allow_private_network,
                )
                .await
            }
            C1Request::BrowserSelectTab {
                project_id,
                profile_id,
                tab_id,
            } => {
                self.rpc_browser_select_tab(project_id, profile_id, tab_id)
                    .await
            }
            C1Request::BrowserCloseTab {
                project_id,
                profile_id,
                tab_id,
            } => {
                self.rpc_browser_close_tab(project_id, profile_id, tab_id)
                    .await
            }
            C1Request::BrowserSetHandoff {
                project_id,
                profile_id,
                tab_id,
                active,
                handoff_id,
                note,
            } => {
                self.rpc_browser_set_handoff(
                    project_id, profile_id, tab_id, active, handoff_id, note,
                )
                .await
            }
            C1Request::BrowserPollFrame {
                project_id,
                profile_id,
                tab_id,
            } => {
                self.rpc_browser_poll_frame(project_id, profile_id, tab_id)
                    .await
            }
            C1Request::BrowserDispatchInput {
                project_id,
                profile_id,
                tab_id,
                input,
            } => {
                self.rpc_browser_dispatch_input(project_id, profile_id, tab_id, input)
                    .await
            }
            C1Request::BrowserLoginsList { profile_id } => {
                self.rpc_browser_logins_list(profile_id).await
            }
            C1Request::BrowserLoginDelete {
                profile_id,
                origin,
                disable_auto_save,
            } => {
                self.rpc_browser_login_delete(profile_id, origin, disable_auto_save)
                    .await
            }
            C1Request::BrowserLoginSetTotp {
                profile_id,
                origin,
                totp_secret,
            } => {
                self.rpc_browser_login_set_totp(profile_id, origin, totp_secret)
                    .await
            }
            C1Request::BrowserAttachProfile {
                project_id,
                profile_id,
                attached,
            } => {
                self.rpc_browser_attach_profile(project_id, profile_id, attached)
                    .await
            }
            C1Request::Shutdown => {
                let daemon = self.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = daemon.shutdown().await;
                });
                C1Response::Ok { data: None }
            }
        }
    }

    // ─── Individual RPC Handlers ─────────────────────────────────────────────

    async fn rpc_hello(&self) -> C1Response {
        let active_id = self.inner.active_project_rx.borrow().clone();
        let authority = match self.lookup_slot(&active_id).await {
            SlotLookup::Open(handle) => handle.authority(),
            SlotLookup::Freezing(auth) => Some(auth),
            SlotLookup::Missing => {
                let db_path = project_db_path(&self.inner.config.data_dir, &active_id);
                read_authority_sync(&db_path).ok().flatten()
            }
        };
        C1Response::HelloOk {
            owner_id: self.inner.config.owner_id.clone(),
            project_id: active_id,
            authority,
            pid: std::process::id(),
            model_mode: self.inner.config.model_mode.as_str().to_owned(),
        }
    }

    async fn rpc_projects_list(&self) -> C1Response {
        let active_project_id = self.inner.active_project_rx.borrow().clone();
        match self.inner.profile.list_projects().await {
            Ok(projects) => C1Response::ProjectsListOk {
                active_project_id,
                projects,
            },
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_projects_create(
        &self,
        project_id: Option<String>,
        name: String,
        workspace_path: String,
    ) -> C1Response {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return error_resp("invalid_argument", "Project name must not be empty");
        }
        let clean_ws = workspace_path.trim();
        if clean_ws.is_empty() {
            return error_resp("invalid_argument", "workspacePath must not be empty");
        }
        let pid = match project_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                if !is_safe_id(explicit) {
                    return error_resp(
                        "invalid_project_id",
                        format!("Invalid projectId: {explicit}"),
                    );
                }
                explicit.to_owned()
            }
            None => slugify_project_id(clean_name),
        };

        if let Err(err) = std::fs::create_dir_all(clean_ws) {
            return error_resp(
                "invalid_workspace",
                format!("Failed creating workspace directory {clean_ws}: {err}"),
            );
        }
        let canon_ws = std::fs::canonicalize(clean_ws)
            .unwrap_or_else(|_| PathBuf::from(clean_ws))
            .display()
            .to_string();

        match self
            .ensure_slot_open(&pid, Some(clean_name), Some(&canon_ws), false)
            .await
        {
            Ok(slot) => {
                let epoch = slot.current_epoch();
                let summary = self
                    .inner
                    .profile
                    .upsert_project(UpsertProjectInput {
                        project_id: pid.clone(),
                        name: clean_name.to_owned(),
                        workspace_path: canon_ws.clone(),
                        owner_id: self.inner.config.owner_id.clone(),
                        owner_socket: self.inner.socket_str.clone(),
                        epoch,
                        created_at_ms: None,
                        updated_at_ms: None,
                    })
                    .await
                    .ok();
                let _ = self.inner.active_project_tx.send(pid.clone());
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "project": summary,
                        "projectId": pid,
                        "name": clean_name,
                        "workspacePath": canon_ws,
                        "epoch": epoch,
                    })),
                }
            }
            Err(resp) => resp,
        }
    }

    async fn rpc_project_select(&self, project_id: String) -> C1Response {
        if !is_safe_id(&project_id) {
            return error_resp(
                "invalid_project_id",
                format!("Invalid projectId: {project_id}"),
            );
        }
        let db_path = project_db_path(&self.inner.config.data_dir, &project_id);
        let in_profile = self
            .inner
            .profile
            .get_project(&project_id)
            .await
            .ok()
            .flatten();
        if !db_path.exists() && in_profile.is_none() {
            return error_resp(
                "project_not_found",
                format!("Unknown projectId: {project_id}"),
            );
        }

        if db_path.exists()
            && let Err(resp) = self
                .ensure_slot_open(
                    &project_id,
                    in_profile.as_ref().map(|p| p.name.as_str()),
                    in_profile.as_ref().map(|p| p.workspace_path.as_str()),
                    self.inner.config.mode == DaemonMode::Standby,
                )
                .await
        {
            return resp;
        }

        let _ = self.inner.active_project_tx.send(project_id.clone());
        bump_change(&self.inner.change_tx);
        C1Response::Ok {
            data: Some(serde_json::json!({
                "activeProjectId": project_id,
            })),
        }
    }

    async fn rpc_hosts_list(&self) -> C1Response {
        match self.inner.profile.list_hosts(false).await {
            Ok(hosts) => C1Response::HostsListOk { hosts },
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_hosts_upsert(
        &self,
        host_id: String,
        name: String,
        kind: String,
        endpoint: String,
    ) -> C1Response {
        if !is_safe_id(&host_id) {
            return error_resp("invalid_argument", format!("Invalid hostId: {host_id}"));
        }
        if name.trim().is_empty() || endpoint.trim().is_empty() {
            return error_resp("invalid_argument", "Host name and endpoint are required");
        }
        match self
            .inner
            .profile
            .upsert_host(UpsertHostInput {
                host_id,
                name: name.trim().to_owned(),
                kind: kind.trim().to_owned(),
                endpoint: endpoint.trim().to_owned(),
                writer_host_id: self.inner.config.owner_id.clone(),
                updated_at_ms: None,
                deleted: false,
            })
            .await
        {
            Ok(entry) => {
                bump_change(&self.inner.change_tx);
                C1Response::Ok {
                    data: serde_json::to_value(entry).ok(),
                }
            }
            Err(e) => error_resp("invalid_argument", e),
        }
    }

    async fn rpc_hosts_delete(&self, host_id: String, confirmed: bool) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Deleting a host requires confirmed=true",
            );
        }
        match self
            .inner
            .profile
            .delete_host(&host_id, &self.inner.config.owner_id)
            .await
        {
            Ok(deleted) => {
                bump_change(&self.inner.change_tx);
                C1Response::Ok {
                    data: Some(serde_json::json!({ "deleted": deleted })),
                }
            }
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_hosts_verify(
        &self,
        host_id: Option<String>,
        kind: String,
        endpoint: String,
    ) -> C1Response {
        let clean_kind = kind.trim().to_owned();
        let clean_ep = endpoint.trim().to_owned();
        let hid = host_id.unwrap_or_else(|| "adhoc".to_owned());
        let started = Instant::now();

        if clean_kind == "executor" {
            let probe = match self.inner.sim_hooks.exec_stream_opener.clone() {
                Some(opener) => ExecClient::with_stream_opener(
                    clean_ep.clone(),
                    c1_proto::ticket::TicketSigner::new(self.inner.core_keypair.clone()),
                    opener,
                ),
                None => ExecClient::new(clean_ep.clone(), self.inner.core_keypair.clone()),
            };
            let probe_res = tokio::time::timeout(Duration::from_secs(5), probe.hello()).await;
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
            let result = match probe_res {
                Ok(Ok(h)) => HostVerifyResult {
                    host_id: hid,
                    kind: clean_kind,
                    endpoint: clean_ep,
                    ok: true,
                    latency_ms,
                    identity: Some(format!("{}@{}", h.executor_id, h.generation)),
                    workspace_root: Some(h.workspace_root),
                    error: None,
                },
                Ok(Err(err)) => HostVerifyResult {
                    host_id: hid,
                    kind: clean_kind,
                    endpoint: clean_ep,
                    ok: false,
                    latency_ms,
                    identity: None,
                    workspace_root: None,
                    error: Some(err.to_string()),
                },
                Err(_) => HostVerifyResult {
                    host_id: hid,
                    kind: clean_kind,
                    endpoint: clean_ep,
                    ok: false,
                    latency_ms,
                    identity: None,
                    workspace_root: None,
                    error: Some("Timed out probing executor hello".to_owned()),
                },
            };
            return C1Response::HostsVerifyOk { result };
        }

        if clean_kind == "core" {
            let probe_res = send_peer_core_payload(
                &clean_ep,
                &C1Request::Hello,
                Duration::from_secs(5),
                self.inner.sim_hooks.peer_stream_opener.as_ref(),
            )
            .await;
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
            let result = match probe_res {
                Ok(C1Response::HelloOk { owner_id, pid, .. }) => HostVerifyResult {
                    host_id: hid,
                    kind: clean_kind,
                    endpoint: clean_ep,
                    ok: true,
                    latency_ms,
                    identity: Some(format!("{owner_id} (pid {pid})")),
                    workspace_root: None,
                    error: None,
                },
                Ok(C1Response::Error { message, .. }) => HostVerifyResult {
                    host_id: hid,
                    kind: clean_kind,
                    endpoint: clean_ep,
                    ok: false,
                    latency_ms,
                    identity: None,
                    workspace_root: None,
                    error: Some(message),
                },
                Ok(other) => HostVerifyResult {
                    host_id: hid,
                    kind: clean_kind,
                    endpoint: clean_ep,
                    ok: false,
                    latency_ms,
                    identity: None,
                    workspace_root: None,
                    error: Some(format!("Unexpected peer response: {other:?}")),
                },
                Err(err) => HostVerifyResult {
                    host_id: hid,
                    kind: clean_kind,
                    endpoint: clean_ep,
                    ok: false,
                    latency_ms,
                    identity: None,
                    workspace_root: None,
                    error: Some(err),
                },
            };
            return C1Response::HostsVerifyOk { result };
        }

        error_resp(
            "invalid_argument",
            format!("Unsupported host kind {clean_kind:?}; expected 'core' or 'executor'"),
        )
    }

    async fn rpc_profile_sync(
        &self,
        projects: Vec<ProjectSummary>,
        hosts: Vec<c1_proto::core::HostEntry>,
        preferences: Vec<c1_proto::core::PreferenceEntry>,
    ) -> C1Response {
        match self
            .inner
            .profile
            .import_sync_snapshot_for_reconcile(ProfileSyncSnapshot {
                projects,
                hosts,
                preferences,
            })
            .await
        {
            Ok(pending) => {
                let merged = pending
                    .reconcile_with(|projs| async move {
                        self.reconcile_profile_sync_fencing(&projs).await;
                    })
                    .await;
                if let Ok(Some(sel)) = self.inner.profile.get_default_model().await
                    && self
                        .inner
                        .built_models
                        .models
                        .get_model(&sel.provider, &sel.model_id)
                        .is_some()
                {
                    let _ = self.inner.default_model_tx.send(sel);
                }
                bump_change(&self.inner.change_tx);
                C1Response::ProfileSyncOk {
                    owner_id: self.inner.config.owner_id.clone(),
                    projects: merged.projects,
                    hosts: merged.hosts,
                    preferences: merged.preferences,
                }
            }
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_credentials_list(&self) -> C1Response {
        let stored = self
            .inner
            .built_models
            .credentials
            .list(None)
            .await
            .unwrap_or_default();
        let mut by_provider: BTreeMap<String, CredentialKind> = BTreeMap::new();
        for info in stored {
            by_provider.insert(info.provider, info.kind);
        }

        let mut all_ids: BTreeSet<String> = KNOWN_CREDENTIAL_PROVIDERS
            .iter()
            .map(|&s| s.to_owned())
            .collect();
        for id in by_provider.keys() {
            all_ids.insert(id.clone());
        }
        for model in self.inner.built_models.models.get_models(None) {
            all_ids.insert(model.provider);
        }

        let mut providers = Vec::with_capacity(all_ids.len());
        for pid in all_ids {
            let is_faux = pid == "c1-faux";
            let kind = by_provider.get(&pid).copied();
            let configured = is_faux || kind.is_some();
            let cred_type = if is_faux {
                Some("builtin".to_owned())
            } else {
                kind.map(|k| match k {
                    CredentialKind::ApiKey => "api_key".to_owned(),
                    CredentialKind::OAuth => "oauth".to_owned(),
                })
            };
            let auth_posture = if is_faux {
                c1_proto::core::AuthPosture::None
            } else {
                match kind {
                    Some(CredentialKind::OAuth) => c1_proto::core::AuthPosture::OAuth,
                    Some(CredentialKind::ApiKey) => c1_proto::core::AuthPosture::StaticSecret,
                    None => c1_proto::core::AuthPosture::None,
                }
            };
            let (token_expires_at_ms, secret_updated_at_ms) = if !is_faux && kind.is_some() {
                match self
                    .inner
                    .built_models
                    .credentials
                    .read(&pid, None)
                    .await
                    .ok()
                    .flatten()
                {
                    Some(Credential::OAuth { expires, .. }) if expires > 0 => {
                        (u64::try_from(expires).ok(), None)
                    }
                    Some(Credential::ApiKey { metadata, .. }) => (
                        None,
                        metadata
                            .get("updated_at_ms")
                            .and_then(|s| s.parse::<u64>().ok()),
                    ),
                    _ => (None, None),
                }
            } else {
                (None, None)
            };
            let can_oauth = supports_oauth(&pid);
            let oauth_available_hint =
                if can_oauth && auth_posture == c1_proto::core::AuthPosture::StaticSecret {
                    Some(true)
                } else {
                    None
                };
            providers.push(CredentialStatusEntry {
                configured,
                credential_type: cred_type,
                auth_posture,
                token_expires_at_ms,
                secret_updated_at_ms,
                oauth_available_hint,
                supports_api_key: Some(!matches!(
                    pid.as_str(),
                    "openai-codex"
                        | "github-copilot"
                        | "google-gemini-cli"
                        | "google-antigravity"
                )),
                supports_oauth: Some(can_oauth),
                oauth_label: oauth_provider_label(&pid).map(str::to_owned),
                provider_id: pid,
            });
        }

        C1Response::CredentialsListOk { providers }
    }

    async fn rpc_credentials_set_api_key(
        &self,
        provider_id: String,
        mut api_key: String,
    ) -> C1Response {
        let provider = provider_id.trim();
        let trimmed_key = api_key.trim().to_owned();
        api_key.zeroize();
        if provider.is_empty() || trimmed_key.is_empty() {
            return error_resp("invalid_argument", "providerId and apiKey are required");
        }
        let mut metadata = BTreeMap::new();
        metadata.insert("updated_at_ms".to_owned(), now_unix_ms().to_string());
        let cred = Credential::ApiKey {
            key: trimmed_key.into(),
            allowed_hosts: default_allowed_hosts_for_provider(provider),
            metadata,
        };
        match self
            .inner
            .built_models
            .credentials
            .write(provider, cred, None)
            .await
        {
            Ok(()) => {
                bump_change(&self.inner.change_tx);
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "providerId": provider,
                        "configured": true,
                    })),
                }
            }
            Err(e) => error_resp("credential_error", e.message),
        }
    }

    async fn rpc_credentials_delete(&self, provider_id: String, confirmed: bool) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Deleting credentials requires confirmed=true",
            );
        }
        let provider = provider_id.trim();
        match self
            .inner
            .built_models
            .credentials
            .delete(provider, None)
            .await
        {
            Ok(()) => {
                bump_change(&self.inner.change_tx);
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "providerId": provider,
                        "deleted": true,
                    })),
                }
            }
            Err(e) => error_resp("credential_error", e.message),
        }
    }

    async fn rpc_models_list(&self) -> C1Response {
        let configured_set: BTreeSet<String> = self
            .inner
            .built_models
            .credentials
            .list(None)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.provider)
            .collect();

        let models = self
            .inner
            .built_models
            .models
            .get_models(None)
            .into_iter()
            .map(|m| {
                let configured = m.provider == "c1-faux" || configured_set.contains(&m.provider);
                ModelCatalogEntry {
                    provider: m.provider,
                    model_id: m.id,
                    name: m.name,
                    configured,
                }
            })
            .collect();

        C1Response::ModelsListOk {
            default_model: self.inner.default_model_rx.borrow().clone(),
            models,
        }
    }

    async fn rpc_agent_set_model(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        provider: String,
        model_id: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        if slot
            .harness
            .models()
            .get_model(&provider, &model_id)
            .is_none()
        {
            return error_resp(
                "unknown_model",
                format!("Model {provider}/{model_id} is not registered"),
            );
        }
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let bg = background_context();
        let conv = match open_or_root_conversation(&slot.harness, conv_id, &bg).await {
            Ok(c) => c,
            Err(e) => return error_resp("not_found", e),
        };
        let change = AgentChange {
            model: Some(Some(ModelRef::new(&provider, &model_id))),
            ..AgentChange::default()
        };
        if let Err(err) = conv.configure(change, &bg).await {
            return error_resp("configure_failed", err.to_string());
        }

        if conv_id == ROOT_CONVERSATION_ID {
            let sel = ModelSelection {
                provider: provider.clone(),
                model_id: model_id.clone(),
            };
            let _ = self
                .inner
                .profile
                .set_default_model(sel.clone(), &self.inner.config.owner_id)
                .await;
            let _ = self.inner.default_model_tx.send(sel);
        }
        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({
                "provider": provider,
                "modelId": model_id,
            })),
        }
    }

    async fn rpc_agent_set_extensions(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        extensions: Vec<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let bg = background_context();
        let conv = match open_or_root_conversation(&slot.harness, conv_id, &bg).await {
            Ok(c) => c,
            Err(e) => return error_resp("not_found", e),
        };
        let change = AgentChange {
            extensions: Some(extensions.clone()),
            ..AgentChange::default()
        };
        if let Err(err) = conv.configure(change, &bg).await {
            return error_resp("configure_failed", err.to_string());
        }
        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({ "extensions": extensions })),
        }
    }

    async fn rpc_project_status(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        memory_query: Option<String>,
    ) -> C1Response {
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };

        let bg = background_context();
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        if !slot.read_only && conv_id == ROOT_CONVERSATION_ID {
            let _ = slot.harness.root_conversation(&bg).await;
        }

        rebind_stale_epoch_approvals_for_conversation(&slot, conv_id, &bg, true).await;

        let conv_exists = slot
            .harness
            .session()
            .storage()
            .conversation(conv_id, &bg)
            .await
            .ok()
            .flatten()
            .is_some();

        let snap = if conv_exists {
            match build_conversation_snapshot(slot.harness.session(), conv_id, &bg).await {
                Ok(s) => Some(s),
                Err(e) => return error_resp("status_error", e.to_string()),
            }
        } else {
            None
        };

        let default_model = self.inner.default_model_rx.borrow().clone();
        let model = snap
            .as_ref()
            .and_then(|s| s.agent.model.as_ref())
            .map(|m| ModelSelection {
                provider: m.provider.clone(),
                model_id: m.model_id.clone(),
            })
            .or(Some(default_model));

        let draft = if conv_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_draft_doc(), conv_id, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.text)
                .unwrap_or_default()
        } else {
            String::new()
        };

        let approvals: Vec<PendingApprovalView> = if conv_exists {
            slot.harness
                .session()
                .snapshot_conversation(approvals_doc(), conv_id, &bg)
                .await
                .ok()
                .flatten()
                .map(|doc| {
                    doc.items
                        .values()
                        .filter(|e| e.status == "pending")
                        .map(stored_approval_to_view)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let current_epoch = slot.current_epoch();
        let root_exists = slot
            .harness
            .session()
            .storage()
            .conversation(ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .is_some();

        let live_hello =
            tokio::time::timeout(Duration::from_millis(200), slot.exec_client().hello())
                .await
                .ok()
                .and_then(Result::ok);

        let policy_rules: Vec<PolicyRuleView> = if root_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_policy_rules_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|doc| {
                    doc.items
                        .values()
                        .filter(|r| {
                            if r.revoked_at_ms.is_some() || r.epoch != current_epoch {
                                return false;
                            }
                            if let Some(ref h) = live_hello
                                && r.executor_id != MCP_HTTP_EXECUTOR_SENTINEL
                            {
                                return r.executor_id == h.executor_id
                                    && r.executor_generation == h.generation
                                    && r.workspace_root == h.workspace_root;
                            }
                            true
                        })
                        .map(policy_rule_to_view)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let blocked_egress: Vec<BlockedEgressView> = if root_exists {
            let mut list: Vec<BlockedEgressView> = slot
                .harness
                .session()
                .snapshot_conversation(c1_blocked_egress_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|doc| {
                    doc.items
                        .values()
                        .filter(|entry| {
                            if entry.epoch != current_epoch
                                || entry.resolved_at_ms.is_some()
                                || entry.dismissed_at_ms.is_some()
                            {
                                return false;
                            }
                            if let Some(ref h) = live_hello
                                && !entry.executor_generation.is_empty()
                            {
                                return entry.executor_id == h.executor_id
                                    && entry.executor_generation == h.generation
                                    && entry.workspace_root == h.workspace_root;
                            }
                            true
                        })
                        .map(blocked_egress_to_view)
                        .collect()
                })
                .unwrap_or_default();
            list.sort_by_key(|v| std::cmp::Reverse(v.created_at_ms));
            list
        } else {
            Vec::new()
        };
        let egress_packs = curated_egress_pack_views();

        let questions: Vec<PendingQuestionView> = if conv_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_questions_doc(), conv_id, &bg)
                .await
                .ok()
                .flatten()
                .map(|doc| {
                    doc.items
                        .values()
                        .filter(|q| q.status == "pending")
                        .map(question_to_view)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let jobs: Vec<TrackedJobView> = if conv_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_jobs_doc(), conv_id, &bg)
                .await
                .ok()
                .flatten()
                .map(|doc| {
                    doc.items
                        .values()
                        .map(|j| TrackedJobView {
                            call_id: j.call_id.clone(),
                            idempotency_key: j.idempotency_key.clone(),
                            job_id: j.job_id.clone(),
                            executor_id: j.executor_id.clone(),
                            executor_generation: j.executor_generation.clone(),
                            started_at_epoch: j.started_at_epoch,
                            cursor: j.cursor,
                            state: j.state.clone(),
                            exit_code: j.exit_code,
                            truncated: Some(j.truncated),
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let messages = snap
            .as_ref()
            .map(|s| entries_to_message_views(&s.entries))
            .unwrap_or_default();

        let live_assistant_text = snap
            .as_ref()
            .and_then(|s| s.live.generation.as_ref())
            .map(|g| extract_message_text(&Message::Assistant(g.partial.clone())))
            .unwrap_or_default();

        let live_tools: Vec<LiveToolView> = snap
            .as_ref()
            .map(|s| {
                s.live
                    .tools
                    .values()
                    .chain(s.live.nested_tools.values())
                    .map(|t| LiveToolView {
                        call_id: t.call_id.clone(),
                        name: t.tool_name.clone(),
                        status: match t.status {
                            LiveToolStatus::Running => "running".to_owned(),
                            LiveToolStatus::Parked => "parked".to_owned(),
                            LiveToolStatus::Completed => "completed".to_owned(),
                            LiveToolStatus::Failed => "failed".to_owned(),
                        },
                        output: tool_blocks_to_text(&t.content),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let is_idle = snap.as_ref().is_none_or(|s| !s.is_busy);

        let (sleeping_tasks, run_failure) = if conv_exists {
            collect_task_views(&slot, conv_id, is_idle, &bg).await
        } else {
            (Vec::new(), None)
        };

        let submissions: Vec<SubmissionView> = if conv_exists {
            slot.harness
                .session()
                .storage()
                .scan_submissions(
                    &SubmissionQuery {
                        conversation_id: Some(conv_id),
                        ..SubmissionQuery::default()
                    },
                    50,
                    None,
                    &bg,
                )
                .await
                .map(|page| {
                    page.items
                        .into_iter()
                        .map(|sub| SubmissionView {
                            id: sub.id.to_string(),
                            request_id: sub.request_id,
                            status: format_submission_state(&sub.state),
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let chats: Vec<ChatSummaryView> = if root_exists {
            let mut list: Vec<ChatSummaryView> = slot
                .harness
                .session()
                .snapshot_conversation(c1_chats_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items.values().map(chat_to_view).collect())
                .unwrap_or_default();
            list.sort_by_key(|c| std::cmp::Reverse(c.created_at_ms));
            list
        } else {
            Vec::new()
        };

        let modules: Vec<ProjectModuleView> = if root_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_modules_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items.values().map(module_to_view).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mcp_servers: Vec<c1_proto::core::McpServerView> = if root_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items.values().map(mcp_server_to_view).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let memory_nodes = match memory_query.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => slot
                .memory
                .search(q, MemoryQueryOptions::default())
                .await
                .unwrap_or_default(),
            None => slot
                .memory
                .list(MemoryQueryOptions::default())
                .await
                .unwrap_or_default(),
        };

        let timeline: Vec<TimelineEventView> = if root_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_timeline_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.events.iter().rev().map(timeline_to_view).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let schedules: Vec<ScheduleView> = if root_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_schedules_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items.values().map(schedule_to_view).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let verifications: Vec<VerificationView> = if root_exists {
            let mut list: Vec<VerificationView> = slot
                .harness
                .session()
                .snapshot_conversation(c1_verifications_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items.values().map(verification_to_view).collect())
                .unwrap_or_default();
            list.sort_by_key(|v| std::cmp::Reverse(v.created_at_ms));
            list
        } else {
            Vec::new()
        };

        let councils: Vec<CouncilView> = if root_exists {
            let mut list: Vec<CouncilView> = slot
                .harness
                .session()
                .snapshot_conversation(c1_councils_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .map(|d| d.items.values().map(council_to_view).collect())
                .unwrap_or_default();
            list.sort_by_key(|c| std::cmp::Reverse(c.created_at_ms));
            list
        } else {
            Vec::new()
        };

        let executor = build_executor_view(&slot, root_exists, live_hello.as_ref(), &bg).await;
        let backups =
            list_project_backups_sync(&self.inner.config.data_dir, &project_id).unwrap_or_default();

        let active_model_obj = model
            .as_ref()
            .and_then(|sel| slot.harness.models().get_model(&sel.provider, &sel.model_id));
        let now_ms = now_unix_ms();
        let cache_telemetry = Some(compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: snap.as_ref().map_or(&[], |s| s.messages.as_slice()),
            model: active_model_obj.as_ref(),
            models: Some(slot.harness.models()),
            cache_retention: snap.as_ref().and_then(|s| s.agent.cache_retention),
            now_ms,
        }));

        let compaction_doc_snap = if conv_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_compaction_doc(), conv_id, &bg)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let compaction = Some(compaction_doc_to_view(compaction_doc_snap.as_ref()));

        let standby = slot.standby_rx.borrow().clone();

        let browser_doc = if root_exists {
            slot.harness
                .session()
                .snapshot_conversation(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let browser_tabs: Vec<BrowserTabView> = browser_doc
            .as_ref()
            .map(|d| d.tabs.values().cloned().collect())
            .unwrap_or_default();
        let browser_handoffs: Vec<BrowserHandoffView> = browser_doc
            .as_ref()
            .map(|d| {
                d.active_handoffs
                    .values()
                    .filter(|h| h.is_pending())
                    .map(|h| BrowserHandoffView {
                        handoff_id: h.handoff_id.clone(),
                        profile_id: h.profile_id.clone(),
                        tab_id: h.tab_id.clone(),
                        url: h.url.clone(),
                        reason: h.reason.clone(),
                        status: h.status_str().to_owned(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let attached_browser_profiles: Vec<String> = browser_doc
            .as_ref()
            .map(|d| d.attached_profiles.iter().cloned().collect())
            .unwrap_or_default();
        let browser_saved_logins: Vec<BrowserSavedLoginView> = self
            .inner
            .profile
            .list_browser_logins(None, true)
            .await
            .unwrap_or_default();

        C1Response::ProjectStatusOk(Box::new(ProjectStatusPayload {
            authority: slot.authority(),
            read_only: slot.read_only,
            conversation_id: conv_id.to_string(),
            model,
            draft,
            approvals,
            policy_rules,
            blocked_egress,
            egress_packs,
            questions,
            jobs,
            messages,
            live_assistant_text,
            live_tools,
            run_failure,
            is_idle,
            sleeping_tasks,
            submissions,
            chats,
            modules,
            mcp_servers,
            memory_nodes,
            timeline,
            schedules,
            verifications,
            councils,
            standby,
            executor: Some(executor),
            backups,
            cache_telemetry,
            compaction,
            browser_tabs,
            browser_handoffs,
            browser_saved_logins,
            attached_browser_profiles,
        }))
    }

    async fn rpc_draft_set(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        text: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let bg = background_context();
        if let Err(e) = open_or_root_conversation(&slot.harness, conv_id, &bg).await {
            return error_resp("not_found", e);
        }
        let now_ms = now_unix_ms();
        match slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let text = text.clone();
                    async move {
                        let mut guard = tx.conversation_doc(c1_draft_doc(), conv_id).await?;
                        guard.text = text;
                        guard.updated_at_ms = now_ms;
                        guard.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await
        {
            Ok(()) => {
                self.note_mutation();
                C1Response::Ok { data: None }
            }
            Err(e) => error_resp("draft_error", e.to_string()),
        }
    }

    async fn rpc_work_submit(&self, params: WorkSubmitRpcParams) -> C1Response {
        let slot = match self.ensure_writable_slot(&params.project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let clean_req_id = params.request_id.trim().to_owned();
        if clean_req_id.is_empty() {
            return error_resp("invalid_argument", "requestId must not be empty");
        }
        let validated_attachments = match validate_work_attachments(&params.attachments) {
            Ok(v) => v,
            Err(msg) => return error_resp("invalid_argument", msg),
        };
        if params.content.trim().is_empty() && validated_attachments.is_empty() {
            return error_resp(
                "invalid_argument",
                "content or at least one attachment is required",
            );
        }

        let conv_id = parse_conversation_id(params.conversation_id.as_deref());
        let bg = background_context();
        let conv = match open_or_root_conversation(&slot.harness, conv_id, &bg).await {
            Ok(c) => c,
            Err(e) => return error_resp("not_found", e),
        };

        let _ = (&params.local_time_iso, &params.timezone);
        let expected_draft = params.expected_draft;
        let content_raw = params.content;
        let now_ms = now_unix_ms();
        let req_id_tx = clean_req_id.clone();
        let conv_tx = conv.clone();
        let bg_tx = bg.clone();

        let commit_res = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let expected_draft = expected_draft.clone();
                    let content_raw = content_raw.clone();
                    let validated_attachments = validated_attachments.clone();
                    let req_id = req_id_tx.clone();
                    let conv = conv_tx.clone();
                    let ctx = bg_tx.clone();
                    async move {
                        if let Some(existing) = tx.submission_by_request(conv_id, &req_id).await? {
                            return Ok(SubmitInTxOutcome::Admitted {
                                submission: existing,
                                wake_scheduler: false,
                                deduplicated: true,
                            });
                        }

                        let modules_doc = tx
                            .conversation_doc(c1_modules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let modules_map: BTreeMap<String, TurnTailModuleInput> = modules_doc
                            .items
                            .iter()
                            .map(|(k, v)| (k.clone(), stored_module_to_turn_tail(v)))
                            .collect();
                        let mcp_doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let mcp_servers_map = mcp_doc.items.clone();

                        let mut tail_guard = tx
                            .conversation_doc(c1_turn_tail_state_doc(), conv_id)
                            .await?;
                        let mut draft_guard = tx.conversation_doc(c1_draft_doc(), conv_id).await?;

                        let tail = build_turn_tail_injection(
                            &mut tail_guard,
                            &modules_map,
                            &mcp_servers_map,
                        );
                        let user_content =
                            build_work_user_content(&content_raw, &validated_attachments, &tail);

                        let outcome = conv
                            .submit_in_tx(
                                &tx,
                                SubmitInputOptions {
                                    content: user_content,
                                    request_id: Some(req_id),
                                    when_busy: WhenBusy::FollowUp,
                                    when_idle: WhenIdle::Run,
                                    model_override: None,
                                    data: None,
                                },
                                &ctx,
                            )
                            .await?;

                        if matches!(
                            outcome,
                            SubmitInTxOutcome::Admitted {
                                deduplicated: false,
                                ..
                            }
                        ) {
                            tail_guard.flush()?;
                            let should_clear_draft = match expected_draft.as_deref() {
                                None => !draft_guard.text.is_empty(),
                                Some(exp) => {
                                    draft_guard.text == exp && !draft_guard.text.is_empty()
                                }
                            };
                            if should_clear_draft {
                                draft_guard.text.clear();
                                draft_guard.updated_at_ms = now_ms;
                                draft_guard.flush()?;
                            }
                        }

                        Ok(outcome)
                    }
                },
                &bg,
            )
            .await;

        match commit_res {
            Ok(SubmitInTxOutcome::Admitted {
                submission,
                wake_scheduler,
                deduplicated,
            }) => {
                if wake_scheduler {
                    slot.harness.scheduler().wake();
                }
                if !deduplicated {
                    self.note_mutation();
                }
                let data = if deduplicated {
                    serde_json::json!({
                        "submissionId": submission.id.to_string(),
                        "deduplicated": true,
                    })
                } else {
                    serde_json::json!({
                        "submissionId": submission.id.to_string(),
                    })
                };
                C1Response::Ok { data: Some(data) }
            }
            Ok(SubmitInTxOutcome::RejectedBusy) => {
                error_resp("conversation_busy", "Conversation is busy")
            }
            Ok(SubmitInTxOutcome::RejectedIdle) => {
                error_resp("conversation_idle", "Conversation is idle")
            }
            Err(e) => error_resp("submit_error", e.to_string()),
        }
    }

    async fn rpc_work_abort(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Aborting active work requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let bg = background_context();
        let conv = match open_or_root_conversation(&slot.harness, conv_id, &bg).await {
            Ok(c) => c,
            Err(e) => return error_resp("not_found", e),
        };

        let cancelled_tasks = conv.abort("Aborted by operator", &bg).await.unwrap_or(0);

        let running_jobs: Vec<_> = slot
            .harness
            .session()
            .snapshot_conversation(c1_jobs_doc(), conv_id, &bg)
            .await
            .ok()
            .flatten()
            .map(|d| {
                d.items
                    .values()
                    .filter(|j| j.state == "running")
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let exec_client = slot.exec_client();
        let epoch = slot.current_epoch();
        let mut cancelled_jobs = 0_usize;
        for job in &running_jobs {
            if exec_client
                .job_cancel(JobCancelParams {
                    project_id: project_id.clone(),
                    epoch,
                    job_id: job.job_id.clone(),
                    idempotency_key: job.idempotency_key.clone(),
                    expected_hello: None,
                })
                .await
                .is_ok()
            {
                cancelled_jobs += 1;
            }
        }

        let job_call_ids: Vec<String> = running_jobs.into_iter().map(|j| j.call_id).collect();
        let _ = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let job_call_ids = job_call_ids.clone();
                    async move {
                        if !job_call_ids.is_empty() {
                            let mut jdoc = tx.conversation_doc(c1_jobs_doc(), conv_id).await?;
                            for cid in &job_call_ids {
                                if let Some(item) = jdoc.items.get_mut(cid) {
                                    item.state = "cancelled".to_owned();
                                }
                            }
                            jdoc.flush()?;
                        }

                        let mut adoc = tx.conversation_doc(approvals_doc(), conv_id).await?;
                        let mut approvals_dirty = false;
                        for entry in adoc.items.values_mut() {
                            if entry.status == "pending" {
                                entry.status = "cancelled".to_owned();
                                approvals_dirty = true;
                            }
                        }
                        if approvals_dirty {
                            adoc.flush()?;
                        }

                        let mut live = tx.conversation_doc(live_doc(), conv_id).await?;
                        live.run = None;
                        live.generation = None;
                        live.tools.clear();
                        live.nested_tools.clear();
                        live.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await;

        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({
                "cancelledTasks": cancelled_tasks,
                "cancelledJobs": cancelled_jobs,
            })),
        }
    }

    async fn rpc_approval_decide(&self, params: ApprovalDecideRpcParams) -> C1Response {
        let slot = match self.ensure_writable_slot(&params.project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let approve = match params.decision.trim() {
            "approve" => true,
            "deny" => false,
            other => {
                return error_resp(
                    "invalid_argument",
                    format!("Invalid approval decision {other:?}; expected 'approve' or 'deny'"),
                );
            }
        };
        let grant_scope = match params.grant_scope.as_deref().map(str::trim) {
            None | Some("") | Some("once") => GrantScope::Once,
            Some("epoch") => GrantScope::Epoch,
            Some(other) => {
                return error_resp(
                    "invalid_argument",
                    format!("Invalid grantScope {other:?}; expected 'once' or 'epoch'"),
                );
            }
        };

        let conv_id = parse_conversation_id(params.conversation_id.as_deref());
        let bg = background_context();
        rebind_stale_epoch_approvals_for_conversation(&slot, conv_id, &bg, false).await;

        let live_executor = if approve {
            let pending_exec_id = slot
                .harness
                .session()
                .snapshot_conversation(approvals_doc(), conv_id, &bg)
                .await
                .ok()
                .flatten()
                .and_then(|d| d.items.get(&params.call_id).map(|e| e.executor_id.clone()));

            if pending_exec_id.as_deref() == Some(MCP_HTTP_EXECUTOR_SENTINEL) {
                Some(ExecutorIdentitySnapshot {
                    executor_id: MCP_HTTP_EXECUTOR_SENTINEL.to_owned(),
                    executor_generation: MCP_HTTP_EXECUTOR_SENTINEL.to_owned(),
                    workspace_root: String::new(),
                })
            } else {
                match slot.exec_client().hello().await {
                    Ok(h) => Some(ExecutorIdentitySnapshot {
                        executor_id: h.executor_id,
                        executor_generation: h.generation,
                        workspace_root: h.workspace_root,
                    }),
                    Err(e) => {
                        return error_resp(
                            "executor_unavailable",
                            format!("Cannot verify executor identity for approval: {e}"),
                        );
                    }
                }
            }
        } else {
            None
        };

        match decide_parked_approval(
            &slot.harness,
            DecideApprovalParams {
                project_id: params.project_id,
                conversation_id: conv_id,
                call_id: params.call_id,
                approve,
                scope_digest: params.scope_digest,
                current_epoch: slot.current_epoch(),
                grant_scope,
                live_executor,
            },
            &bg,
        )
        .await
        {
            Ok(outcome) => {
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "status": outcome.status,
                        "signal": "delivered",
                        "policyRuleId": outcome.created_policy_rule.map(|r| r.rule_id),
                    })),
                }
            }
            Err(msg) => {
                let code = if msg.contains("scopeDigest mismatch") {
                    "scope_digest_mismatch"
                } else if msg.contains("epoch") {
                    "stale_epoch"
                } else if msg.contains("Unknown approval") {
                    "not_found"
                } else {
                    "approval_error"
                };
                error_resp(code, msg)
            }
        }
    }

    async fn rpc_policy_revoke(&self, project_id: String, rule_id: Option<String>) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();
        let now_ms = now_unix_ms();
        let current_epoch = slot.current_epoch();

        let res: Result<Result<usize, String>, _> = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let rule_id = rule_id.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let filter = if let Some(ref target_id) = rule_id {
                            if !doc.items.contains_key(target_id) {
                                return Ok(Err(format!("Unknown policy ruleId: {target_id}")));
                            }
                            PolicyRevokeFilter::RuleId(target_id.clone())
                        } else {
                            PolicyRevokeFilter::CurrentEpoch(current_epoch)
                        };
                        let count = revoke_policy_rules(&mut doc, &filter, now_ms);
                        if count > 0 {
                            doc.flush()?;
                        }
                        Ok(Ok(count))
                    }
                },
                &bg,
            )
            .await;

        match res {
            Ok(Ok(revoked_count)) => {
                if revoked_count > 0 {
                    let _ = slot.mcp_clients.close_all().await;
                }
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({ "revokedCount": revoked_count })),
                }
            }
            Ok(Err(msg)) => error_resp("not_found", msg),
            Err(e) => error_resp("policy_error", e.to_string()),
        }
    }

    async fn rpc_egress_grant(
        &self,
        project_id: String,
        host: Option<String>,
        pack_id: Option<String>,
        _violation_id: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let clean_host = host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clean_pack = pack_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let (scope_kind, egress_host, egress_pack, granted_hosts, timeline_title) =
            match (clean_host, clean_pack) {
                (Some(raw_host), None) => match normalize_egress_host_pattern(&raw_host) {
                    Ok(norm) => {
                        let title = format!("Allowed outbound HTTPS to {norm}");
                        (
                            PolicyScopeKind::EgressHost,
                            Some(norm.clone()),
                            None,
                            vec![norm],
                            title,
                        )
                    }
                    Err(err) => return error_resp("invalid_argument", err),
                },
                (None, Some(raw_pack)) => match find_curated_egress_pack(&raw_pack) {
                    Some(pack) => {
                        let hosts: Vec<String> =
                            pack.hosts.iter().map(|h| (*h).to_owned()).collect();
                        let title = format!(
                            "Allowed egress pack {} ({} hosts)",
                            pack.name,
                            hosts.len()
                        );
                        (
                            PolicyScopeKind::EgressPack,
                            None,
                            Some(pack.pack_id.to_owned()),
                            hosts,
                            title,
                        )
                    }
                    None => {
                        return error_resp(
                            "invalid_argument",
                            format!("Unknown curated egress pack: {raw_pack}"),
                        );
                    }
                },
                _ => {
                    return error_resp(
                        "invalid_argument",
                        "egress.grant requires exactly one of 'host' or 'packId'",
                    );
                }
            };

        let hello =
            match tokio::time::timeout(Duration::from_secs(5), slot.exec_client().hello()).await {
                Ok(Ok(h)) => h,
                Ok(Err(err)) => return error_resp("executor_unreachable", err.to_string()),
                Err(_) => {
                    return error_resp(
                        "executor_unreachable",
                        "Timed out fetching live executor identity for egress grant",
                    );
                }
            };

        let bg = background_context();
        let now_ms = now_unix_ms();
        let current_epoch = slot.current_epoch();
        let pid_tx = project_id.clone();
        let exec_id_tx = hello.executor_id.clone();
        let exec_gen_tx = hello.generation.clone();
        let ws_root_tx = hello.workspace_root.clone();

        let saved: Result<(PolicyRuleView, bool), _> = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let pid_tx = pid_tx.clone();
                    let exec_id_tx = exec_id_tx.clone();
                    let exec_gen_tx = exec_gen_tx.clone();
                    let ws_root_tx = ws_root_tx.clone();
                    let egress_host = egress_host.clone();
                    let egress_pack = egress_pack.clone();
                    let granted_hosts = granted_hosts.clone();
                    let timeline_title = timeline_title.clone();
                    async move {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;

                        let existing = policy_doc
                            .items
                            .values()
                            .find(|r| {
                                r.revoked_at_ms.is_none()
                                    && r.project_id == pid_tx
                                    && r.epoch == current_epoch
                                    && r.executor_id == exec_id_tx
                                    && r.executor_generation == exec_gen_tx
                                    && r.workspace_root == ws_root_tx
                                    && r.scope_kind == scope_kind
                                    && r.egress_host == egress_host
                                    && r.egress_pack == egress_pack
                            })
                            .cloned();

                        let (active_rule, created_new) = if let Some(rule) = existing {
                            (rule, false)
                        } else {
                            let rule_id = short_random_id("egr");
                            let rule = StoredPolicyRule {
                                rule_id: rule_id.clone(),
                                project_id: pid_tx,
                                epoch: current_epoch,
                                executor_id: exec_id_tx,
                                executor_generation: exec_gen_tx,
                                workspace_root: ws_root_tx,
                                scope_kind,
                                mcp_server_id: None,
                                mcp_config_digest: None,
                                mcp_catalog_digest: None,
                                egress_host,
                                egress_pack,
                                created_at_ms: now_ms,
                                revoked_at_ms: None,
                            };
                            policy_doc.items.insert(rule_id, rule.clone());
                            policy_doc.flush()?;
                            (rule, true)
                        };

                        let mut blocked_doc = tx
                            .conversation_doc(c1_blocked_egress_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if resolve_matching_blocked_egress(&mut blocked_doc, &granted_hosts, now_ms)
                            > 0
                        {
                            blocked_doc.flush()?;
                        }

                        if created_new {
                            let mut timeline = tx
                                .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            push_timeline_event(
                                &mut timeline,
                                StoredTimelineEvent {
                                    event_id: short_random_id("evt"),
                                    kind: "egress_granted".to_owned(),
                                    source: "operator".to_owned(),
                                    title: timeline_title,
                                    detail: Some(granted_hosts.join(", ")),
                                    chat_id: None,
                                    entry_id: None,
                                    created_at_ms: now_ms,
                                },
                            );
                            timeline.flush()?;
                        }

                        Ok((policy_rule_to_view(&active_rule), created_new))
                    }
                },
                &bg,
            )
            .await;

        match saved {
            Ok((view, created_new)) => {
                if created_new {
                    let _ = slot.mcp_clients.close_all().await;
                }
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(view).ok(),
                }
            }
            Err(e) => error_resp("egress_error", e.to_string()),
        }
    }

    async fn rpc_egress_dismiss(
        &self,
        project_id: String,
        violation_id: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let clean_vid = violation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let bg = background_context();
        let now_ms = now_unix_ms();
        let current_epoch = slot.current_epoch();

        let res: Result<Result<usize, String>, _> = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let clean_vid = clean_vid.clone();
                    async move {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let mut doc = tx
                            .conversation_doc(c1_blocked_egress_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let mut dismissed = 0usize;
                        if let Some(ref vid) = clean_vid {
                            let Some(entry) = doc.items.get_mut(vid) else {
                                return Ok(Err(format!(
                                    "Unknown blocked egress violationId: {vid}"
                                )));
                            };
                            if entry.dismissed_at_ms.is_none() && entry.resolved_at_ms.is_none() {
                                entry.dismissed_at_ms = Some(now_ms);
                                dismissed = 1;
                            }
                        } else {
                            for entry in doc.items.values_mut() {
                                if entry.epoch == current_epoch
                                    && entry.dismissed_at_ms.is_none()
                                    && entry.resolved_at_ms.is_none()
                                {
                                    entry.dismissed_at_ms = Some(now_ms);
                                    dismissed += 1;
                                }
                            }
                        }
                        if dismissed > 0 {
                            doc.flush()?;
                        }
                        Ok(Ok(dismissed))
                    }
                },
                &bg,
            )
            .await;

        match res {
            Ok(Ok(dismissed_count)) => {
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({ "dismissedCount": dismissed_count })),
                }
            }
            Ok(Err(msg)) => error_resp("not_found", msg),
            Err(e) => error_resp("egress_error", e.to_string()),
        }
    }

    async fn rpc_question_answer(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        question_id: String,
        answer: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let bg = background_context();
        match answer_question(&slot.harness, conv_id, &question_id, &answer, &bg).await {
            Ok(view) => {
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(view).ok(),
                }
            }
            Err(e) => error_resp("question_error", e.to_string()),
        }
    }

    async fn rpc_chat_explain(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        passage: String,
        local_time_iso: Option<String>,
        timezone: Option<String>,
    ) -> C1Response {
        let clean_passage = passage.trim().to_owned();
        if clean_passage.is_empty() {
            return error_resp("invalid_argument", "passage must not be empty");
        }
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let bg = background_context();
        let selection = slot
            .harness
            .session()
            .snapshot_conversation(rpi_durable::agent_doc(), conv_id, &bg)
            .await
            .ok()
            .flatten()
            .and_then(|a| a.model)
            .map(|m| ModelSelection {
                provider: m.provider,
                model_id: m.model_id,
            })
            .or_else(|| Some(self.inner.default_model_rx.borrow().clone()));

        let prefs = self
            .inner
            .profile
            .list_operator_preferences()
            .await
            .unwrap_or_default();

        let res = explain_passage_with_model(ExplainPassageOptions {
            models: slot.harness.models(),
            selection: selection.as_ref(),
            passage: &clean_passage,
            preferences: &prefs,
            local_time_iso: local_time_iso.as_deref(),
            timezone: timezone.as_deref(),
        })
        .await;

        let mut learned_preference = None;
        if !slot.read_only
            && let Ok(count) = self
                .inner
                .profile
                .increment_explain_count(&self.inner.config.owner_id)
                .await
            && count == 3
            && !prefs.iter().any(|p| p.key == "explain_style")
        {
            learned_preference = self
                .inner
                .profile
                .upsert_operator_preference(UpsertOperatorPreferenceInput {
                    key: "explain_style".to_owned(),
                    label: "Explanation style".to_owned(),
                    value: "Include plain-language summaries and concrete examples for dense technical passages.".to_owned(),
                    category: Some("communication".to_owned()),
                    writer_host_id: self.inner.config.owner_id.clone(),
                })
                .await
                .ok();
        }

        C1Response::ChatExplainOk {
            passage: clean_passage,
            explanation: res.explanation,
            model_label: res.model_label,
            learned_preference,
        }
    }

    async fn rpc_prefs_list(&self) -> C1Response {
        match self.inner.profile.list_operator_preferences().await {
            Ok(preferences) => C1Response::PrefsListOk { preferences },
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_prefs_upsert(
        &self,
        key: String,
        label: String,
        value: String,
        category: Option<String>,
    ) -> C1Response {
        if !is_safe_id(&key) {
            return error_resp("invalid_argument", format!("Invalid preference key: {key}"));
        }
        if value.trim().is_empty() {
            return error_resp("invalid_argument", "Preference value must not be empty");
        }
        match self
            .inner
            .profile
            .upsert_operator_preference(UpsertOperatorPreferenceInput {
                key,
                label,
                value,
                category,
                writer_host_id: self.inner.config.owner_id.clone(),
            })
            .await
        {
            Ok(view) => {
                bump_change(&self.inner.change_tx);
                C1Response::Ok {
                    data: serde_json::to_value(view).ok(),
                }
            }
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_prefs_delete(&self, key: String, confirmed: bool) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Deleting an operator preference requires confirmed=true",
            );
        }
        match self
            .inner
            .profile
            .delete_operator_preference(&key, &self.inner.config.owner_id)
            .await
        {
            Ok(deleted) => {
                bump_change(&self.inner.change_tx);
                C1Response::Ok {
                    data: Some(serde_json::json!({ "deleted": deleted })),
                }
            }
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_recovery_summary(&self) -> C1Response {
        let projects = self.inner.profile.list_projects().await.unwrap_or_default();
        let scanned_projects = projects.len() as u64;
        let mut items: Vec<RecoveryItemView> = Vec::new();
        let mut seen_browser_handoffs: BTreeSet<(String, String)> = BTreeSet::new();
        let bg = background_context();

        for proj in projects {
            let db_path = project_db_path(&self.inner.config.data_dir, &proj.project_id);
            if let Ok(Some(auth)) = read_authority_sync(&db_path) {
                match auth.state {
                    AuthorityState::Fenced => {
                        let moved_desc = auth
                            .moved_to
                            .as_ref()
                            .map(|m| format!("{} ({}) @ epoch {}", m.owner_id, m.socket, m.epoch))
                            .unwrap_or_else(|| "another Core".to_owned());
                        items.push(RecoveryItemView {
                            project_id: proj.project_id.clone(),
                            project_name: proj.name.clone(),
                            owner_id: proj.owner_id.clone(),
                            owner_socket: proj.owner_socket.clone(),
                            conversation_id: None,
                            chat_title: None,
                            kind: "fenced".to_owned(),
                            title: "Project relocated to another Core".to_owned(),
                            detail: format!("Active write authority moved to {moved_desc}"),
                            severity: "info".to_owned(),
                        });
                    }
                    AuthorityState::Staging => {
                        items.push(RecoveryItemView {
                            project_id: proj.project_id.clone(),
                            project_name: proj.name.clone(),
                            owner_id: proj.owner_id.clone(),
                            owner_socket: proj.owner_socket.clone(),
                            conversation_id: None,
                            chat_title: None,
                            kind: "standby_staged".to_owned(),
                            title: "Standby snapshot staged".to_owned(),
                            detail: format!("Ready at epoch {} (takeover available)", auth.epoch),
                            severity: "info".to_owned(),
                        });
                    }
                    AuthorityState::Freezing => {
                        items.push(RecoveryItemView {
                            project_id: proj.project_id.clone(),
                            project_name: proj.name.clone(),
                            owner_id: proj.owner_id.clone(),
                            owner_socket: proj.owner_socket.clone(),
                            conversation_id: None,
                            chat_title: None,
                            kind: "freezing".to_owned(),
                            title: "Relocation freeze in progress".to_owned(),
                            detail: format!("Freezing at epoch {}", auth.epoch),
                            severity: "warning".to_owned(),
                        });
                    }
                    AuthorityState::Active => {}
                }
            }

            if let SlotLookup::Open(slot) = self.lookup_slot(&proj.project_id).await {
                if let Ok(Some(approvals)) = slot
                    .harness
                    .session()
                    .snapshot_conversation(approvals_doc(), ROOT_CONVERSATION_ID, &bg)
                    .await
                {
                    let pending_count = approvals
                        .items
                        .values()
                        .filter(|a| a.status == "pending")
                        .count();
                    if pending_count > 0 {
                        items.push(RecoveryItemView {
                            project_id: proj.project_id.clone(),
                            project_name: proj.name.clone(),
                            owner_id: proj.owner_id.clone(),
                            owner_socket: proj.owner_socket.clone(),
                            conversation_id: Some(ROOT_CONVERSATION_ID.to_string()),
                            chat_title: Some("Main".to_owned()),
                            kind: "pending_approval".to_owned(),
                            title: format!("{pending_count} pending tool approval(s)"),
                            detail: "Execution is durably parked awaiting operator decision"
                                .to_owned(),
                            severity: "warning".to_owned(),
                        });
                    }
                }

                if let Ok(Some(questions)) = slot
                    .harness
                    .session()
                    .snapshot_conversation(c1_questions_doc(), ROOT_CONVERSATION_ID, &bg)
                    .await
                {
                    let q_count = questions
                        .items
                        .values()
                        .filter(|q| q.status == "pending")
                        .count();
                    if q_count > 0 {
                        items.push(RecoveryItemView {
                            project_id: proj.project_id.clone(),
                            project_name: proj.name.clone(),
                            owner_id: proj.owner_id.clone(),
                            owner_socket: proj.owner_socket.clone(),
                            conversation_id: Some(ROOT_CONVERSATION_ID.to_string()),
                            chat_title: Some("Main".to_owned()),
                            kind: "pending_question".to_owned(),
                            title: format!("{q_count} pending operator question(s)"),
                            detail: "Agent is waiting for operator clarification".to_owned(),
                            severity: "warning".to_owned(),
                        });
                    }
                }

                if let Ok(Some(draft)) = slot
                    .harness
                    .session()
                    .snapshot_conversation(c1_draft_doc(), ROOT_CONVERSATION_ID, &bg)
                    .await
                    && !draft.text.trim().is_empty()
                {
                    items.push(RecoveryItemView {
                        project_id: proj.project_id.clone(),
                        project_name: proj.name.clone(),
                        owner_id: proj.owner_id.clone(),
                        owner_socket: proj.owner_socket.clone(),
                        conversation_id: Some(ROOT_CONVERSATION_ID.to_string()),
                        chat_title: Some("Main".to_owned()),
                        kind: "unsent_draft".to_owned(),
                        title: "Unsent draft preserved".to_owned(),
                        detail: draft.text.chars().take(120).collect(),
                        severity: "info".to_owned(),
                    });
                }

                if let Ok(Some(browser_doc)) = slot
                    .harness
                    .session()
                    .snapshot_conversation(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID, &bg)
                    .await
                {
                    for h in browser_doc
                        .active_handoffs
                        .values()
                        .filter(|h| h.is_pending())
                    {
                        let origin_key = canonical_vault_origin(&h.url)
                            .unwrap_or_else(|_| h.url.trim().to_ascii_lowercase());
                        if seen_browser_handoffs.insert((h.profile_id.clone(), origin_key.clone()))
                        {
                            items.push(RecoveryItemView {
                                project_id: proj.project_id.clone(),
                                project_name: proj.name.clone(),
                                owner_id: proj.owner_id.clone(),
                                owner_socket: proj.owner_socket.clone(),
                                conversation_id: Some(h.conversation_id().to_string()),
                                chat_title: Some("Main".to_owned()),
                                kind: "browser_handoff".to_owned(),
                                title: format!(
                                    "Browser Step-In needed on profile \"{}\"",
                                    h.profile_id
                                ),
                                detail: format!("{} ({})", h.reason, origin_key),
                                severity: "warning".to_owned(),
                            });
                        }
                    }
                }

                if let Ok(Some(mcp_doc)) = slot
                    .harness
                    .session()
                    .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
                    .await
                {
                    for srv in mcp_doc.items.values() {
                        if srv.auth_required {
                            items.push(RecoveryItemView {
                                project_id: proj.project_id.clone(),
                                project_name: proj.name.clone(),
                                owner_id: proj.owner_id.clone(),
                                owner_socket: proj.owner_socket.clone(),
                                conversation_id: None,
                                chat_title: None,
                                kind: "mcp_auth_required".to_owned(),
                                title: format!("MCP server \"{}\" needs credentials", srv.name),
                                detail: srv.last_error.clone().unwrap_or_else(|| {
                                    if srv.auth_mode == McpAuthMode::OAuth {
                                        if let Some(ref sc) = srv.oauth_required_scope {
                                            format!("Reconnect OAuth to grant required scope: {sc}")
                                        } else {
                                            "Connect OAuth 2.1 credentials on this Core host"
                                                .to_owned()
                                        }
                                    } else {
                                        "Configure host-local secret via mcp.set_secret".to_owned()
                                    }
                                }),
                                severity: "warning".to_owned(),
                            });
                        } else if has_unacknowledged_schema_change(srv) {
                            items.push(RecoveryItemView {
                                project_id: proj.project_id.clone(),
                                project_name: proj.name.clone(),
                                owner_id: proj.owner_id.clone(),
                                owner_socket: proj.owner_socket.clone(),
                                conversation_id: None,
                                chat_title: None,
                                kind: "mcp_schema_changed".to_owned(),
                                title: format!("MCP server \"{}\" schema changed", srv.name),
                                detail: srv
                                    .schema_changed_summary
                                    .clone()
                                    .unwrap_or_else(|| "Review and acknowledge via mcp.sync".to_owned()),
                                severity: "warning".to_owned(),
                            });
                        }
                    }
                }
            }
        }

        C1Response::RecoverySummaryOk {
            items,
            scanned_projects,
        }
    }

    async fn rpc_chat_fork(
        &self,
        project_id: String,
        source_conversation_id: Option<String>,
        at_entry_id: Option<String>,
        title: Option<String>,
        quote: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let source_id = parse_conversation_id(source_conversation_id.as_deref());
        let bg = background_context();
        let source_conv = match open_or_root_conversation(&slot.harness, source_id, &bg).await {
            Ok(c) => c,
            Err(e) => return error_resp("not_found", e),
        };

        let parsed_at: Option<EntryId> = match at_entry_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match raw.parse::<i64>() {
                Ok(id) if is_valid_id(id) => Some(id),
                _ => {
                    return error_resp("invalid_argument", format!("Invalid atEntryId: {raw}"));
                }
            },
            None => None,
        };

        let latest_id = slot
            .harness
            .session()
            .latest_entry_id(source_id, &bg)
            .await
            .ok()
            .flatten();

        let forked_conv = if parsed_at.is_some() || latest_id.is_some() {
            match source_conv.fork(parsed_at, &bg).await {
                Ok(c) => c,
                Err(e) => return error_resp("fork_failed", e.to_string()),
            }
        } else {
            match slot.harness.create_conversation(&bg).await {
                Ok(c) => c,
                Err(e) => return error_resp("fork_failed", e.to_string()),
            }
        };

        let fork_id_str = forked_conv.id().to_string();
        let clean_title = title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Side thread {fork_id_str}"));
        let clean_quote = quote
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let forked_at_str = parsed_at.or(latest_id).map(|id| id.to_string());
        let now_ms = now_unix_ms();

        let meta = StoredChatMeta {
            chat_id: fork_id_str.clone(),
            title: clean_title.clone(),
            parent_chat_id: Some(source_id.to_string()),
            forked_at_entry_id: forked_at_str,
            quote: clean_quote.clone(),
            merged_at_ms: None,
            created_at_ms: now_ms,
        };
        let meta_for_tx = meta.clone();
        let event_id = short_random_id("evt");

        if let Err(e) = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let meta_for_tx = meta_for_tx.clone();
                    let event_id = event_id.clone();
                    let clean_title = clean_title.clone();
                    let fork_id_str = fork_id_str.clone();
                    async move {
                        let mut chats = tx
                            .conversation_doc(c1_chats_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        chats
                            .items
                            .insert(meta_for_tx.chat_id.clone(), meta_for_tx);
                        chats.flush()?;

                        let mut tl = tx
                            .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        push_timeline_event(
                            &mut tl,
                            StoredTimelineEvent {
                                event_id,
                                kind: "fork".to_owned(),
                                source: "chat.fork".to_owned(),
                                title: format!("Created side chat \"{clean_title}\""),
                                detail: None,
                                chat_id: Some(fork_id_str),
                                entry_id: None,
                                created_at_ms: now_ms,
                            },
                        );
                        tl.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await
        {
            return error_resp("fork_failed", e.to_string());
        }

        if let Some(ref q) = clean_quote {
            let fork_cid = forked_conv.id();
            let q_draft = format!("> {q}\n\n");
            let _ = slot
                .harness
                .session()
                .commit(
                    move |tx| {
                        let q_draft = q_draft.clone();
                        async move {
                            let mut d = tx.conversation_doc(c1_draft_doc(), fork_cid).await?;
                            d.text = q_draft;
                            d.updated_at_ms = now_ms;
                            d.flush()?;
                            Ok(())
                        }
                    },
                    &bg,
                )
                .await;
        }

        self.note_mutation();
        C1Response::Ok {
            data: serde_json::to_value(chat_to_view(&meta)).ok(),
        }
    }

    async fn rpc_chat_merge_fork(
        &self,
        project_id: String,
        fork_conversation_id: String,
        summary: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Merging a forked chat requires confirmed=true",
            );
        }
        let clean_summary = summary.trim().to_owned();
        if clean_summary.is_empty() {
            return error_resp("invalid_argument", "Merge summary must not be empty");
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();

        let existing_meta = slot
            .harness
            .session()
            .snapshot_conversation(c1_chats_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .and_then(|d| d.items.get(&fork_conversation_id).cloned());

        let Some(meta) = existing_meta else {
            return error_resp(
                "not_found",
                format!("Unknown forked chat: {fork_conversation_id}"),
            );
        };
        if meta.merged_at_ms.is_some() {
            return error_resp(
                "already_merged",
                format!("Chat {fork_conversation_id} has already been merged"),
            );
        }

        let parent_id = parse_conversation_id(meta.parent_chat_id.as_deref());
        let parent_conv = match open_or_root_conversation(&slot.harness, parent_id, &bg).await {
            Ok(c) => c,
            Err(e) => return error_resp("not_found", e),
        };

        let now_ms = now_unix_ms();
        let now_i64 = i64::try_from(now_ms).unwrap_or(0);
        let merge_note = format!(
            "[Merged side chat \"{}\" ({})]\n{}",
            meta.title, fork_conversation_id, clean_summary
        );
        if let Err(err) = parent_conv
            .write_entry(
                SubmitWriteOptions {
                    draft: EntryDraft::new(USER_ENTRY.kind).with_model(vec![Message::User(
                        UserMessage {
                            content: UserContent::Text(merge_note),
                            timestamp: now_i64,
                        },
                    )]),
                    request_id: None,
                    when_busy: WhenBusy::Queue,
                },
                &bg,
            )
            .await
        {
            return error_resp("merge_failed", err.to_string());
        }

        let fork_id_for_tx = fork_conversation_id.clone();
        let title_for_tx = meta.title.clone();
        let summary_for_tx = clean_summary.clone();
        let event_id = short_random_id("evt");
        let _ = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let fork_id_for_tx = fork_id_for_tx.clone();
                    let title_for_tx = title_for_tx.clone();
                    let summary_for_tx = summary_for_tx.clone();
                    let event_id = event_id.clone();
                    async move {
                        let mut chats = tx
                            .conversation_doc(c1_chats_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if let Some(m) = chats.items.get_mut(&fork_id_for_tx) {
                            m.merged_at_ms = Some(now_ms);
                        }
                        chats.flush()?;

                        let mut tl = tx
                            .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        push_timeline_event(
                            &mut tl,
                            StoredTimelineEvent {
                                event_id,
                                kind: "merge".to_owned(),
                                source: "chat.merge_fork".to_owned(),
                                title: format!("Merged side chat \"{title_for_tx}\""),
                                detail: Some(summary_for_tx.chars().take(240).collect()),
                                chat_id: Some(parent_id.to_string()),
                                entry_id: None,
                                created_at_ms: now_ms,
                            },
                        );
                        tl.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await;

        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({
                "chatId": fork_conversation_id,
                "mergedInto": parent_id.to_string(),
                "mergedAtMs": now_ms,
            })),
        }
    }

    async fn rpc_modules_install_preset(
        &self,
        project_id: String,
        preset_id: String,
    ) -> C1Response {
        let Some(preset) = find_module_preset(&preset_id) else {
            return error_resp(
                "not_found",
                format!("Unknown module preset: {preset_id}"),
            );
        };
        self.rpc_modules_upsert(ModulesUpsertRpcParams {
            project_id,
            module_id: preset.module_id,
            name: preset.preset.name,
            enabled: true,
            prompt_section: Some(preset.prompt_section),
            tools: preset.tools,
            hooks: preset.hooks,
        })
        .await
    }

    async fn rpc_modules_upsert(&self, params: ModulesUpsertRpcParams) -> C1Response {
        let slot = match self.ensure_writable_slot(&params.project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let mod_id = params.module_id.trim().to_ascii_lowercase();
        if !is_safe_module_id(&mod_id) {
            return error_resp("invalid_argument", format!("Invalid moduleId: {mod_id}"));
        }
        let clean_name = params.name.trim().to_owned();
        if clean_name.is_empty() || clean_name.chars().count() > 80 {
            return error_resp(
                "invalid_argument",
                "Module name must be between 1 and 80 characters",
            );
        }
        let tools: Vec<StoredModuleTool> = match normalize_module_tools(&params.tools) {
            Ok(t) => t,
            Err(e) => return error_resp("invalid_argument", e),
        };
        let hooks: Vec<StoredModuleHook> = match normalize_module_hooks(&params.hooks) {
            Ok(h) => h,
            Err(e) => return error_resp("invalid_argument", e),
        };
        let prompt_section = params
            .prompt_section
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let bg = background_context();
        let now_ms = now_unix_ms();
        let event_id = short_random_id("evt");
        let enabled = params.enabled;

        let saved_res = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let mod_id = mod_id.clone();
                    let clean_name = clean_name.clone();
                    let prompt_section = prompt_section.clone();
                    let tools = tools.clone();
                    let hooks = hooks.clone();
                    let event_id = event_id.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_modules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let prev = doc.items.get(&mod_id).cloned();
                        let next_ver = prev.as_ref().map_or(1, |p| p.version + 1);
                        let created_at = prev
                            .as_ref()
                            .and_then(|p| p.created_at_ms.or(Some(p.updated_at_ms)))
                            .unwrap_or(now_ms);
                        let spec = StoredModuleSpec {
                            module_id: mod_id.clone(),
                            name: clean_name.clone(),
                            version: next_ver,
                            enabled,
                            prompt_section,
                            tools,
                            hooks,
                            created_at_ms: Some(created_at),
                            updated_at_ms: now_ms,
                        };
                        doc.items.insert(mod_id.clone(), spec.clone());
                        doc.flush()?;

                        let mut tl = tx
                            .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        push_timeline_event(
                            &mut tl,
                            StoredTimelineEvent {
                                event_id,
                                kind: "module".to_owned(),
                                source: format!("module:{mod_id}"),
                                title: format!("Upserted module \"{clean_name}\" v{next_ver}"),
                                detail: Some(
                                    if enabled { "enabled" } else { "disabled" }.to_owned(),
                                ),
                                chat_id: None,
                                entry_id: None,
                                created_at_ms: now_ms,
                            },
                        );
                        tl.flush()?;
                        Ok(spec)
                    }
                },
                &bg,
            )
            .await;

        let spec = match saved_res {
            Ok(s) => s,
            Err(e) => return error_resp("module_error", e.to_string()),
        };

        if let Err(err) = slot.sync_modules().await {
            return error_resp("module_compile_error", err);
        }

        self.note_mutation();
        C1Response::Ok {
            data: serde_json::to_value(module_to_view(&spec)).ok(),
        }
    }

    async fn rpc_modules_delete(
        &self,
        project_id: String,
        module_id: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Deleting a project module requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();
        let mod_id = module_id.trim().to_ascii_lowercase();
        let now_ms = now_unix_ms();
        let event_id = short_random_id("evt");

        let removed = match slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let mod_id = mod_id.clone();
                    let event_id = event_id.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_modules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let existed = doc.items.remove(&mod_id).is_some();
                        if existed {
                            doc.flush()?;
                            let mut tl = tx
                                .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            push_timeline_event(
                                &mut tl,
                                StoredTimelineEvent {
                                    event_id,
                                    kind: "module".to_owned(),
                                    source: format!("module:{mod_id}"),
                                    title: format!("Deleted module \"{mod_id}\""),
                                    detail: None,
                                    chat_id: None,
                                    entry_id: None,
                                    created_at_ms: now_ms,
                                },
                            );
                            tl.flush()?;
                        }
                        Ok(existed)
                    }
                },
                &bg,
            )
            .await
        {
            Ok(r) => r,
            Err(e) => return error_resp("module_error", e.to_string()),
        };

        let _ = slot.sync_modules().await;
        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({ "deleted": removed })),
        }
    }

    async fn rpc_modules_export(&self, project_id: String, module_id: String) -> C1Response {
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();
        let mod_id = module_id.trim().to_ascii_lowercase();
        let maybe_spec = slot
            .harness
            .session()
            .snapshot_conversation(c1_modules_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .and_then(|d| d.items.get(&mod_id).cloned());

        let Some(spec) = maybe_spec else {
            return error_resp("not_found", format!("Unknown moduleId: {mod_id}"));
        };
        match export_module_bundle(&spec) {
            Ok(exported) => C1Response::ModulesExportOk {
                module_id: spec.module_id,
                bundle_json: exported.bundle_json,
                deep_link: exported.deep_link,
            },
            Err(e) => error_resp("export_failed", e),
        }
    }

    async fn rpc_modules_import(
        &self,
        project_id: String,
        input: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Importing a project module requires confirmed=true",
            );
        }
        let parsed = match parse_module_bundle_or_link(&input) {
            Ok(p) => p,
            Err(e) => return error_resp("invalid_module_bundle", e),
        };
        self.rpc_modules_upsert(ModulesUpsertRpcParams {
            project_id,
            module_id: parsed.bundle.module_id,
            name: parsed.bundle.name,
            enabled: true,
            prompt_section: parsed.bundle.prompt_section,
            tools: parsed.bundle.tools,
            hooks: parsed.bundle.hooks,
        })
        .await
    }

    async fn rpc_memory_upsert(
        &self,
        project_id: String,
        input: MemoryUpsertInput,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        match slot.memory.upsert(input).await {
            Ok(node) => {
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(node).ok(),
                }
            }
            Err(e) => error_resp("memory_error", e),
        }
    }

    async fn rpc_memory_link(
        &self,
        project_id: String,
        from_node_id: String,
        to_node_id: String,
        relation: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        match slot
            .memory
            .link_nodes(MemoryLinkInput {
                from_node_id,
                to_node_id,
                relation,
            })
            .await
        {
            Ok(edge) => {
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(edge).ok(),
                }
            }
            Err(e) => error_resp("memory_error", e),
        }
    }

    async fn rpc_memory_search(
        &self,
        project_id: String,
        query: String,
        kind: Option<String>,
        limit: Option<u32>,
    ) -> C1Response {
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        match slot
            .memory
            .search(
                &query,
                MemoryQueryOptions {
                    kind,
                    tag: None,
                    tags: Vec::new(),
                    limit: limit.map(|l| l as usize),
                },
            )
            .await
        {
            Ok(nodes) => C1Response::MemorySearchOk { nodes },
            Err(e) => error_resp("memory_error", e),
        }
    }

    async fn rpc_memory_delete(
        &self,
        project_id: String,
        node_id: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Deleting a memory node requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        match slot.memory.delete(&node_id).await {
            Ok(deleted) => {
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({ "deleted": deleted })),
                }
            }
            Err(e) => error_resp("memory_error", e),
        }
    }

    async fn rpc_timeline_append(
        &self,
        project_id: String,
        kind: String,
        title: String,
        detail: Option<String>,
        source: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        if title.trim().is_empty() {
            return error_resp("invalid_argument", "Timeline title must not be empty");
        }
        let bg = background_context();
        let now_ms = now_unix_ms();
        let event = StoredTimelineEvent {
            event_id: short_random_id("evt"),
            kind: if kind.trim().is_empty() {
                "note".to_owned()
            } else {
                kind.trim().to_owned()
            },
            source: source
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "operator".to_owned()),
            title: title.trim().to_owned(),
            detail,
            chat_id: None,
            entry_id: None,
            created_at_ms: now_ms,
        };
        let ev_for_tx = event.clone();
        match slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let ev_for_tx = ev_for_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        push_timeline_event(&mut doc, ev_for_tx);
                        doc.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await
        {
            Ok(()) => {
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(timeline_to_view(&event)).ok(),
                }
            }
            Err(e) => error_resp("timeline_error", e.to_string()),
        }
    }

    async fn rpc_schedules_create(&self, params: SchedulesCreateRpcParams) -> C1Response {
        let slot = match self.ensure_writable_slot(&params.project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        if !matches!(params.action.as_str(), "record_note" | "submit_prompt") {
            return error_resp(
                "invalid_argument",
                format!(
                    "Unsupported schedule action {:?}; expected 'record_note' or 'submit_prompt'",
                    params.action
                ),
            );
        }
        if params.title.trim().is_empty() || params.payload.trim().is_empty() {
            return error_resp(
                "invalid_argument",
                "Schedule title and payload are required",
            );
        }

        let now_ms = now_unix_ms();
        let run_at_ms = params
            .run_at_ms
            .unwrap_or_else(|| now_ms.saturating_add(params.delay_ms.unwrap_or(1_000)));
        let schedule_id = short_random_id("sched");
        let bg = background_context();

        match C1ScheduleRunnerTask::spawn(
            &slot.harness,
            ScheduleTaskInput {
                schedule_id: schedule_id.clone(),
                title: params.title.trim().to_owned(),
                run_at_ms,
                interval_ms: params.interval_ms,
                max_runs: params.max_runs,
                action: params.action,
                payload: params.payload,
                conversation_id: params.conversation_id,
            },
            &bg,
        )
        .await
        {
            Ok(tid) => {
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "scheduleId": schedule_id,
                        "taskId": tid.to_string(),
                    })),
                }
            }
            Err(e) => error_resp("schedule_error", e.to_string()),
        }
    }

    async fn rpc_schedules_cancel(
        &self,
        project_id: String,
        schedule_id: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Cancelling a schedule requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();
        let sid = schedule_id.clone();

        let task_id_opt = match slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid = sid.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_schedules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let Some(entry) = doc.items.get_mut(&sid) else {
                            return Ok(None);
                        };
                        entry.status = "cancelled".to_owned();
                        let tid_str = entry.task_id.clone();
                        doc.flush()?;
                        Ok(Some(tid_str))
                    }
                },
                &bg,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return error_resp("schedule_error", e.to_string()),
        };

        let Some(tid_str) = task_id_opt else {
            return error_resp("not_found", format!("Unknown scheduleId: {schedule_id}"));
        };
        if let Ok(raw_tid) = tid_str.parse::<TaskId>() {
            let _ = slot
                .harness
                .scheduler()
                .cancel_task(raw_tid, "Schedule cancelled by operator", &bg)
                .await;
        }
        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({
                "scheduleId": schedule_id,
                "cancelled": true,
            })),
        }
    }

    async fn rpc_verification_run(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        goal: String,
        model: Option<ModelSelection>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let clean_goal = goal.trim().to_owned();
        if clean_goal.is_empty() {
            return error_resp("invalid_argument", "Verification goal must not be empty");
        }
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let ver_id = short_random_id("ver");
        let bg = background_context();

        match C1VerifyAnswerTask::spawn(
            &slot.harness,
            VerifyAnswerInput {
                verification_id: ver_id.clone(),
                target_conversation_id: conv_id.to_string(),
                target_entry_id: None,
                goal: clean_goal,
                answer_text: None,
                provider: model.as_ref().map(|m| m.provider.clone()),
                model_id: model.as_ref().map(|m| m.model_id.clone()),
                trigger: "manual".to_owned(),
                continue_on_concerns: false,
            },
            &bg,
        )
        .await
        {
            Ok(tid) => {
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "verificationId": ver_id,
                        "taskId": tid.to_string(),
                    })),
                }
            }
            Err(e) => error_resp("verification_error", e.to_string()),
        }
    }

    async fn rpc_council_run(
        &self,
        project_id: String,
        topic: String,
        participants: Vec<c1_proto::core::CouncilParticipantInput>,
        max_rounds: Option<u32>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let clean_topic = topic.trim().to_owned();
        if clean_topic.is_empty() {
            return error_resp("invalid_argument", "Council topic must not be empty");
        }
        if participants.is_empty() {
            return error_resp(
                "invalid_argument",
                "At least one council participant is required",
            );
        }

        let default_sel = self.inner.default_model_rx.borrow().clone();
        let stored_participants: Vec<StoredCouncilParticipant> = participants
            .into_iter()
            .take(6)
            .map(|p| {
                let sel = p.model.unwrap_or_else(|| default_sel.clone());
                StoredCouncilParticipant {
                    id: p.id,
                    role: p.role,
                    model_label: format!("{}/{}", sel.provider, sel.model_id),
                    provider: Some(sel.provider),
                    model_id: Some(sel.model_id),
                }
            })
            .collect();

        let council_id = short_random_id("council");
        let rounds = u64::from(max_rounds.unwrap_or(2).clamp(1, 5));
        let bg = background_context();

        match C1CouncilRunnerTask::spawn(
            &slot.harness,
            CouncilTaskInput {
                council_id: council_id.clone(),
                topic: clean_topic,
                max_rounds: rounds,
                participants: stored_participants,
            },
            &bg,
        )
        .await
        {
            Ok(tid) => {
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "councilId": council_id,
                        "taskId": tid.to_string(),
                    })),
                }
            }
            Err(e) => error_resp("council_error", e.to_string()),
        }
    }

    async fn rpc_standby_configure(
        &self,
        project_id: String,
        target_owner_id: String,
        target_socket: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        if target_owner_id.trim().is_empty() || target_socket.trim().is_empty() {
            return error_resp(
                "invalid_argument",
                "targetOwnerId and targetSocket are required",
            );
        }
        let view = StandbyPeerView {
            target_owner_id: target_owner_id.trim().to_owned(),
            target_socket: target_socket.trim().to_owned(),
            last_synced_at_ms: None,
            last_synced_epoch: None,
        };
        let bg = background_context();
        let peer_for_tx = view.clone();
        if let Err(err) = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let peer_for_tx = peer_for_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_standby_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        doc.peer = Some(peer_for_tx);
                        doc.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await
        {
            return error_resp("standby_error", err.to_string());
        }
        let _ = slot.standby_tx.send(Some(view.clone()));
        self.schedule_standby_sync(&project_id);
        bump_change(&self.inner.change_tx);
        C1Response::Ok {
            data: serde_json::to_value(view).ok(),
        }
    }

    async fn rpc_standby_sync(
        &self,
        project_id: String,
        target_owner_id: Option<String>,
        target_socket: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let existing_peer = slot.standby_rx.borrow().clone();
        let resolved_owner = target_owner_id
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing_peer.as_ref().map(|p| p.target_owner_id.clone()));
        let resolved_socket = target_socket
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing_peer.as_ref().map(|p| p.target_socket.clone()));

        let (Some(peer_owner), Some(peer_socket)) = (resolved_owner, resolved_socket) else {
            return error_resp(
                "standby_not_configured",
                "No standby peer configured; call standby.configure or pass targetOwnerId/targetSocket",
            );
        };

        match self
            .push_standby_sync_to_peer(&slot, &project_id, peer_owner, peer_socket)
            .await
        {
            Ok((epoch, sha256, updated_peer)) => C1Response::Ok {
                data: Some(serde_json::json!({
                    "syncedEpoch": epoch,
                    "sha256": sha256,
                    "standby": updated_peer,
                })),
            },
            Err(err) => error_resp("standby_sync_failed", err),
        }
    }

    async fn rpc_project_takeover(&self, project_id: String, confirmed: bool) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Project takeover requires confirmed=true",
            );
        }
        if !is_safe_id(&project_id) {
            return error_resp(
                "invalid_project_id",
                format!("Invalid projectId: {project_id}"),
            );
        }
        let (current, guard) = match self.acquire_transition(&project_id).await {
            Ok(pair) => pair,
            Err(e) => return error_resp("internal_error", e),
        };
        if matches!(current, Some(SlotEntry::Freezing { .. })) {
            guard.finish(current);
            return error_resp("project_freezing", "Project is currently freezing");
        }

        let db_path = project_db_path(&self.inner.config.data_dir, &project_id);
        let prior_auth = match &current {
            Some(SlotEntry::Open { handle, .. }) => handle
                .authority()
                .or_else(|| read_authority_sync(&db_path).ok().flatten()),
            _ => read_authority_sync(&db_path).ok().flatten(),
        };
        let next_auth = match transition_takeover(prior_auth.as_ref(), &self.inner.config.owner_id)
        {
            Ok(a) => a,
            Err(err) => {
                guard.finish(current);
                let code = if prior_auth.is_none() {
                    "not_found"
                } else {
                    "takeover_failed"
                };
                return error_resp(code, err);
            }
        };
        let previous_epoch = prior_auth.as_ref().map_or(0, |a| a.epoch);
        let new_epoch = next_auth.epoch;

        if let Some(SlotEntry::Open { handle, mut lock }) = current {
            handle.shutdown_slot(true).await;
            if let Some(ref mut lk) = lock {
                lk.release();
            }
        }

        let mut lock = ProjectLock::new(project_lock_path(&self.inner.config.data_dir, &project_id));
        if let Err(err) = lock.acquire(&self.inner.config.owner_id) {
            guard.finish(None);
            return error_resp("lock_failed", err);
        }

        if let Err(err) = update_authority_sync(
            &db_path,
            next_auth.state,
            Some(UpdateAuthorityOptions {
                epoch: Some(next_auth.epoch),
                owner_id: Some(next_auth.owner_id),
                moved_to: None,
            }),
        ) {
            lock.release();
            guard.finish(None);
            return error_resp("takeover_failed", err);
        }

        let (name, workspace_path) = self
            .resolve_project_metadata(&project_id, None, None)
            .await;

        match open_project_slot(self.build_open_slot_params(
            project_id.clone(),
            name,
            workspace_path,
            DaemonMode::Active,
            false,
            Some(lock),
        ))
        .await
        {
            Ok((handle, held_lock)) => {
                reconcile_mcp_auth_on_destination(
                    &handle,
                    &self.inner.mcp_secrets,
                    &BTreeMap::new(),
                )
                .await;
                rebind_all_stale_epoch_approvals(&handle).await;
                let _ = self.inner.active_project_tx.send(project_id.clone());
                guard.finish(Some(SlotEntry::Open {
                    handle: Box::new(handle),
                    lock: held_lock,
                }));
                self.note_mutation();
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "projectId": project_id,
                        "previousEpoch": previous_epoch,
                        "newEpoch": new_epoch,
                        "ownerId": self.inner.config.owner_id,
                    })),
                }
            }
            Err(err) => {
                guard.finish(None);
                error_resp("takeover_failed", err)
            }
        }
    }

    async fn rpc_project_move(
        &self,
        project_id: String,
        target_socket: String,
        target_owner_id: String,
        migrate_mcp_secrets: Option<String>,
    ) -> C1Response {
        let clean_socket = target_socket.trim().to_owned();
        let clean_owner = target_owner_id.trim().to_owned();
        if clean_socket.is_empty() || clean_owner.is_empty() {
            return error_resp(
                "invalid_argument",
                "targetSocket and targetOwnerId are required",
            );
        }
        if clean_socket == self.inner.socket_str && clean_owner == self.inner.config.owner_id {
            return error_resp(
                "invalid_argument",
                "Refusing to relocate project onto the same Core instance",
            );
        }

        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };

        let secret_mode = match migrate_mcp_secrets.as_deref().map(str::trim) {
            None | Some("") | Some("prompt") => "prompt",
            Some("include") => "include",
            Some("skip") => "skip",
            Some(other) => {
                return error_resp(
                    "invalid_argument",
                    format!(
                        "Invalid migrateMcpSecrets {other:?}; expected 'prompt', 'include', or 'skip'"
                    ),
                );
            }
        };

        let bg = background_context();
        let secret_services: Vec<_> = slot
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .map(|d| {
                d.items
                    .values()
                    .filter_map(mcp_server_to_move_secret_view)
                    .collect()
            })
            .unwrap_or_default();

        if !secret_services.is_empty() && secret_mode == "prompt" {
            return C1Response::ProjectMoveSecretsRequired {
                project_id,
                target_owner_id: clean_owner,
                target_socket: clean_socket,
                services: secret_services,
                message: "Project has host-local MCP secrets; choose whether to include or skip them during relocation.".to_owned(),
            };
        }

        let include_secrets = secret_mode == "include";

        // Phase 1: Prepare & freeze source slot (`Active -> Freezing`).
        let (prep, frozen_token) = match self.move_prepare_typed(&project_id).await {
            Ok(pair) => pair,
            Err(err) => return error_resp("prepare_failed", err),
        };

        // Phase 2: Checkpoint WAL & capture verified snapshot.
        let mut snap = match self
            .move_snapshot(frozen_token.project_id(), include_secrets)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                let rollback_id = frozen_token.into_rollback_project_id();
                let _ = self.move_rollback(&rollback_id).await;
                return error_resp("snapshot_failed", err);
            }
        };
        let snapshotted_token = frozen_token.into_snapshotted();
        let new_epoch = snapshotted_token.new_epoch();

        let stage_wire = TransferStageWire {
            kind: "transfer.stage".to_owned(),
            project_id: project_id.clone(),
            name: snap.name.clone(),
            workspace_path: snap.workspace_path.clone(),
            new_epoch,
            target_owner_id: clean_owner.clone(),
            snapshot_base64: BASE64_STANDARD.encode(&snap.bytes),
            sha256: snap.sha256.clone(),
            mcp_secrets: std::mem::take(&mut snap.mcp_secrets),
        };

        // Phase 3: Stage snapshot on destination Core (`Staging` at `new_epoch`).
        let peer_opener = self.inner.sim_hooks.peer_stream_opener.as_ref();
        let stage_res = send_peer_core_payload(
            &clean_socket,
            &stage_wire,
            Duration::from_secs(30),
            peer_opener,
        )
        .await;
        match stage_res {
            Ok(C1Response::Ok { .. }) => {}
            Ok(C1Response::Error { message, .. }) => {
                let rollback_id = snapshotted_token.into_rollback_project_id();
                let _ = self.move_rollback(&rollback_id).await;
                return error_resp("stage_failed", message);
            }
            Ok(other) => {
                let rollback_id = snapshotted_token.into_rollback_project_id();
                let _ = self.move_rollback(&rollback_id).await;
                return error_resp(
                    "stage_failed",
                    format!("Unexpected stage reply: {other:?}"),
                );
            }
            Err(err) => {
                let rollback_id = snapshotted_token.into_rollback_project_id();
                let _ = self.move_rollback(&rollback_id).await;
                return error_resp("stage_failed", err);
            }
        }
        let staged_token =
            snapshotted_token.into_staged(clean_owner.clone(), clean_socket.clone());

        // Phase 4a (Invariant #1 — fence BEFORE activate):
        // Commit `Freezing -> Fenced` (+ fsync) on the source Core BEFORE sending
        // `transfer.activate`. `MoveFenced` exposes NO rollback method, making split-brain
        // impossible even if the network drops the activation ACK.
        let fenced_auth = match self
            .move_commit(
                staged_token.project_id(),
                staged_token.target_owner_id(),
                staged_token.target_socket(),
                staged_token.new_epoch(),
            )
            .await
        {
            Ok(auth) => auth,
            Err(err) => {
                let rollback_id = staged_token.into_rollback_project_id();
                let _ = self.move_rollback(&rollback_id).await;
                return error_resp("commit_failed", err);
            }
        };

        let fenced_token = match staged_token.into_fenced(&fenced_auth) {
            Ok(tok) => tok,
            Err(err) => return error_resp("commit_failed", err),
        };

        // Phase 4b: Activate destination Core at `new_epoch`. Source is already durably `Fenced`
        // and MUST NEVER roll back from here on.
        let activate_wire = fenced_token.into_activate_wire();
        let activate_res = send_peer_core_payload(
            &clean_socket,
            &activate_wire,
            Duration::from_secs(30),
            peer_opener,
        )
        .await;
        match activate_res {
            Ok(C1Response::Ok { .. }) => {}
            Ok(C1Response::Error { message, .. }) => {
                return error_resp("activate_failed", message);
            }
            Ok(other) => {
                return error_resp(
                    "activate_failed",
                    format!("Unexpected activate reply: {other:?}"),
                );
            }
            Err(err) => {
                return error_resp("activate_failed", err);
            }
        }

        if let Ok(prof_snap) = self.inner.profile.export_sync_snapshot().await {
            let _ = send_peer_core_payload(
                &clean_socket,
                &C1Request::ProfileSync {
                    source_owner_id: self.inner.config.owner_id.clone(),
                    projects: prof_snap.projects,
                    hosts: prof_snap.hosts,
                    preferences: prof_snap.preferences,
                },
                Duration::from_secs(5),
                peer_opener,
            )
            .await;
        }

        C1Response::Ok {
            data: Some(serde_json::json!({
                "projectId": project_id,
                "previousEpoch": prep.source_epoch,
                "newEpoch": new_epoch,
                "movedTo": {
                    "ownerId": clean_owner,
                    "socket": clean_socket,
                    "epoch": new_epoch,
                },
            })),
        }
    }

    async fn rpc_fs_read(&self, project_id: String, path: String) -> C1Response {
        if is_sensitive_workspace_path(&path, None) {
            return error_resp(
                "secret_path_denied",
                format!("Refusing direct fs.read of sensitive workspace path: {path}"),
            );
        }
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let epoch = slot.current_epoch();
        match slot
            .exec_client()
            .fs_read_slice(FsReadParams {
                project_id,
                epoch,
                path,
                offset: Some(1),
                limit: Some(500),
                hashline: Some(false),
                allow_sensitive: false,
                expected_hello: None,
            })
            .await
        {
            Ok(res) => C1Response::Ok {
                data: Some(serde_json::json!({
                    "path": res.path,
                    "content": res.content,
                    "totalLines": res.total_lines,
                    "startLine": res.start_line,
                    "endLine": res.end_line,
                    "truncated": res.truncated,
                })),
            },
            Err(err) => error_resp(err.code, err.message),
        }
    }

    async fn rpc_glossary_scan(&self, project_id: String) -> C1Response {
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();
        let existing_md = slot
            .exec_client()
            .fs_read(FsReadParams {
                project_id: project_id.clone(),
                epoch: slot.current_epoch(),
                path: "GLOSSARY.md".to_owned(),
                offset: None,
                limit: None,
                hashline: Some(false),
                allow_sensitive: false,
                expected_hello: None,
            })
            .await
            .ok();

        let mem_nodes = slot
            .memory
            .list(MemoryQueryOptions {
                limit: Some(200),
                ..MemoryQueryOptions::default()
            })
            .await
            .unwrap_or_default();

        let chat_msgs: Vec<GlossaryChatMessage> =
            read_context_session(slot.harness.session(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .map(|v| {
                    v.messages
                        .iter()
                        .filter(|m| matches!(m, Message::User(_) | Message::Assistant(_)))
                        .map(|m| GlossaryChatMessage {
                            role: m.role_str().to_owned(),
                            text: strip_c1_turn_tail_tags(&extract_message_text(m)),
                        })
                        .collect()
                })
                .unwrap_or_default();

        let scan = scan_glossary_candidates(GlossaryScanInput {
            messages: &chat_msgs,
            memory_nodes: &mem_nodes,
            existing_markdown: existing_md.as_deref(),
        });

        C1Response::GlossaryScanOk {
            candidates: scan.candidates,
            existing_file_found: scan.existing_file_found,
            glossary_node_count: scan.glossary_node_count,
        }
    }

    async fn rpc_glossary_sync_file(
        &self,
        project_id: String,
        path: Option<String>,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Writing GLOSSARY.md requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let rel_path = path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("GLOSSARY.md")
            .to_owned();
        if rel_path.contains("..")
            || rel_path.starts_with('/')
            || is_sensitive_workspace_path(&rel_path, None)
        {
            return error_resp(
                "invalid_path",
                format!("Invalid or disallowed glossary target path: {rel_path}"),
            );
        }

        let mem_nodes = slot
            .memory
            .list(MemoryQueryOptions {
                limit: Some(200),
                ..MemoryQueryOptions::default()
            })
            .await
            .unwrap_or_default();

        let rendered = render_glossary_markdown(&slot.project_name(), &mem_nodes);
        match slot
            .exec_client()
            .fs_write(crate::exec_client::FsWriteParams {
                project_id: project_id.clone(),
                epoch: slot.current_epoch(),
                path: rel_path.clone(),
                content: rendered.markdown,
                allow_sensitive: false,
                expected_hello: None,
            })
            .await
        {
            Ok(out) => {
                self.note_mutation();
                C1Response::GlossarySyncFileOk {
                    path: out.path,
                    term_count: rendered.term_count,
                    bytes_written: out.bytes_written,
                }
            }
            Err(err) => error_resp(err.code, err.message),
        }
    }

    async fn rpc_project_set_executor(
        &self,
        project_id: String,
        host_id: Option<String>,
        endpoint: Option<String>,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Changing a project's executor requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };

        let clean_hid = host_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clean_ep = endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let (mode, resolved_hid, resolved_ep) = if let Some(ref hid) = clean_hid {
            let Some(host) = self.inner.profile.get_host(hid).await.ok().flatten() else {
                return error_resp("not_found", format!("Unknown executor hostId: {hid}"));
            };
            if host.deleted || host.kind != "executor" {
                return error_resp(
                    "invalid_argument",
                    format!("Host {hid} is not an active executor host"),
                );
            }
            ("host".to_owned(), Some(hid.clone()), host.endpoint)
        } else if let Some(ep) = clean_ep {
            ("custom".to_owned(), None, ep)
        } else {
            (
                "default".to_owned(),
                None,
                self.inner.config.execd_socket.clone(),
            )
        };

        let new_client = match self.inner.sim_hooks.exec_stream_opener.clone() {
            Some(opener) => ExecClient::with_stream_opener(
                resolved_ep.clone(),
                c1_proto::ticket::TicketSigner::new(self.inner.core_keypair.clone()),
                opener,
            ),
            None => ExecClient::new(resolved_ep.clone(), self.inner.core_keypair.clone()),
        };
        let hello = match tokio::time::timeout(Duration::from_secs(5), new_client.hello()).await {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => return error_resp("executor_unreachable", e.to_string()),
            Err(_) => {
                return error_resp(
                    "executor_unreachable",
                    format!("Timed out connecting to executor {resolved_ep}"),
                );
            }
        };

        let now_ms = now_unix_ms();
        let bg = background_context();
        let mode_tx = mode.clone();
        let hid_tx = resolved_hid.clone();
        let ep_tx = resolved_ep.clone();
        let exec_id_tx = hello.executor_id.clone();
        let ws_root_tx = hello.workspace_root.clone();

        if let Err(err) = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let mode_tx = mode_tx.clone();
                    let hid_tx = hid_tx.clone();
                    let ep_tx = ep_tx.clone();
                    let exec_id_tx = exec_id_tx.clone();
                    let ws_root_tx = ws_root_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_executor_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        doc.mode = mode_tx;
                        doc.host_id = hid_tx;
                        doc.endpoint = Some(ep_tx);
                        doc.executor_id = Some(exec_id_tx);
                        doc.workspace_root = Some(ws_root_tx);
                        doc.updated_at_ms = now_ms;
                        doc.flush()?;

                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if revoke_policy_rules(
                            &mut policy_doc,
                            &PolicyRevokeFilter::AllActive,
                            now_ms,
                        ) > 0
                        {
                            policy_doc.flush()?;
                        }

                        let mut blocked_doc = tx
                            .conversation_doc(c1_blocked_egress_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if dismiss_all_active_blocked_egress(&mut blocked_doc, now_ms) > 0 {
                            blocked_doc.flush()?;
                        }
                        Ok(())
                    }
                },
                &bg,
            )
            .await
        {
            return error_resp("executor_error", err.to_string());
        }

        let _ = slot.exec_tx.send(new_client);
        let _ = slot.mcp_clients.close_all().await;
        rebind_all_stale_epoch_approvals(&slot).await;

        let view = ProjectExecutorView {
            mode,
            host_id: resolved_hid,
            endpoint: resolved_ep,
            executor_id: Some(hello.executor_id),
            workspace_root: Some(hello.workspace_root),
        };
        self.note_mutation();
        C1Response::Ok {
            data: serde_json::to_value(view).ok(),
        }
    }

    async fn rpc_project_backup(&self, project_id: String) -> C1Response {
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let params = CreateProjectBackupParams {
            data_dir: self.inner.config.data_dir.clone(),
            project_id,
            db_path: slot.db_path.clone(),
            epoch: slot.current_epoch(),
            owner_id: self.inner.config.owner_id.clone(),
        };
        match tokio::task::spawn_blocking(move || create_project_backup_sync(&params)).await {
            Ok(Ok(backup)) => {
                bump_change(&self.inner.change_tx);
                C1Response::ProjectBackupOk { backup }
            }
            Ok(Err(e)) => error_resp("backup_error", e),
            Err(e) => error_resp("backup_error", e.to_string()),
        }
    }

    async fn rpc_project_backups_list(&self, project_id: String) -> C1Response {
        let data_dir = self.inner.config.data_dir.clone();
        match tokio::task::spawn_blocking(move || list_project_backups_sync(&data_dir, &project_id))
            .await
        {
            Ok(Ok(backups)) => C1Response::ProjectBackupsListOk { backups },
            Ok(Err(e)) => error_resp("backup_error", e),
            Err(e) => error_resp("backup_error", e.to_string()),
        }
    }

    async fn rpc_project_verify_backup(&self, project_id: String, backup_id: String) -> C1Response {
        let data_dir = self.inner.config.data_dir.clone();
        match tokio::task::spawn_blocking(move || {
            verify_project_backup_sync(&data_dir, &project_id, &backup_id)
        })
        .await
        {
            Ok(res) => C1Response::ProjectVerifyBackupOk {
                backup_id: res.backup_id,
                valid: res.valid,
                sha256_ok: res.sha256_ok,
                integrity_ok: res.integrity_ok,
                detail: res.detail,
            },
            Err(e) => error_resp("backup_error", e.to_string()),
        }
    }

    async fn rpc_project_restore_backup(
        &self,
        project_id: String,
        backup_id: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Restoring a project backup requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };

        let data_dir_verify = self.inner.config.data_dir.clone();
        let pid_verify = project_id.clone();
        let bid_verify = backup_id.clone();
        let verified = match tokio::task::spawn_blocking(move || {
            read_verified_backup_bytes_sync(&data_dir_verify, &pid_verify, &bid_verify)
        })
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return error_resp("restore_verification_failed", e),
            Err(e) => return error_resp("restore_verification_failed", e.to_string()),
        };

        let safety_params = CreateProjectBackupParams {
            data_dir: self.inner.config.data_dir.clone(),
            project_id: project_id.clone(),
            db_path: slot.db_path.clone(),
            epoch: slot.current_epoch(),
            owner_id: self.inner.config.owner_id.clone(),
        };
        let safety_backup = match tokio::task::spawn_blocking(move || {
            create_project_backup_sync(&safety_params)
        })
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return error_resp("safety_backup_failed", e),
            Err(e) => return error_resp("safety_backup_failed", e.to_string()),
        };

        let (current, guard) = match self.acquire_transition(&project_id).await {
            Ok(pair) => pair,
            Err(e) => return error_resp("internal_error", e),
        };

        let (cur_epoch, name, workspace_path, db_path, existing_lock) = match current {
            Some(SlotEntry::Open { handle, lock }) => {
                let ep = handle.current_epoch();
                let nm = handle.project_name();
                let ws = handle.workspace_path.clone();
                let db = handle.db_path.clone();
                handle.shutdown_slot(true).await;
                (ep, nm, ws, db, lock)
            }
            Some(SlotEntry::Freezing { record, lock }) => {
                guard.finish(Some(SlotEntry::Freezing { record, lock }));
                return error_resp("project_freezing", "Project is currently freezing");
            }
            None => {
                guard.finish(None);
                return error_resp("not_found", format!("Project {project_id} closed"));
            }
        };

        let new_epoch = cur_epoch.max(verified.backup_epoch).saturating_add(1);
        let db_for_stage = db_path.clone();
        let pid_for_stage = project_id.clone();
        let owner_for_stage = self.inner.config.owner_id.clone();

        let stage_res = tokio::task::spawn_blocking(move || -> Result<AuthorityRecord, String> {
            stage_snapshot_sync(
                &db_for_stage,
                &pid_for_stage,
                new_epoch,
                &owner_for_stage,
                &verified.bytes,
                &verified.sha256,
            )?;
            update_authority_sync(
                &db_for_stage,
                AuthorityState::Active,
                Some(UpdateAuthorityOptions {
                    epoch: Some(new_epoch),
                    owner_id: Some(owner_for_stage),
                    moved_to: None,
                }),
            )
        })
        .await;

        if let Err(err) = stage_res.map_err(|e| e.to_string()).and_then(|r| r) {
            guard.finish(None);
            return error_resp("restore_failed", err);
        }

        match open_project_slot(self.build_open_slot_params(
            project_id.clone(),
            name,
            workspace_path,
            DaemonMode::Active,
            false,
            existing_lock,
        ))
        .await
        {
            Ok((reopened, held_lock)) => {
                reconcile_mcp_auth_on_destination(
                    &reopened,
                    &self.inner.mcp_secrets,
                    &BTreeMap::new(),
                )
                .await;
                rebind_all_stale_epoch_approvals(&reopened).await;
                guard.finish(Some(SlotEntry::Open {
                    handle: Box::new(reopened),
                    lock: held_lock,
                }));
                self.note_mutation();
                C1Response::ProjectRestoreBackupOk {
                    backup_id,
                    safety_backup_id: safety_backup.backup_id,
                    new_epoch,
                }
            }
            Err(err) => {
                guard.finish(None);
                error_resp("restore_failed", err)
            }
        }
    }

    async fn rpc_chat_compact(
        &self,
        project_id: String,
        conversation_id: Option<String>,
        instructions: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let conv_id = parse_conversation_id(conversation_id.as_deref());
        let bg = background_context();
        let conv = match open_or_root_conversation(&slot.harness, conv_id, &bg).await {
            Ok(c) => c,
            Err(e) => return error_resp("not_found", e),
        };

        let entry_res = conv.compact(instructions, &bg).await;
        let comp_doc = slot
            .harness
            .session()
            .snapshot_conversation(c1_compaction_doc(), conv_id, &bg)
            .await
            .ok()
            .flatten();

        match entry_res {
            Ok(maybe_entry) => {
                self.note_mutation();
                let view = compaction_doc_to_view(comp_doc.as_ref());
                C1Response::Ok {
                    data: Some(serde_json::json!({
                        "compacted": maybe_entry.is_some(),
                        "entryId": maybe_entry.map(|e| e.id.to_string()),
                        "compaction": view,
                    })),
                }
            }
            Err(e) => error_resp("compaction_error", e.to_string()),
        }
    }

    async fn rpc_compaction_configure(
        &self,
        params: CompactionConfigureRpcParams,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&params.project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        if let Some(Some(ref sel)) = params.override_model
            && slot
                .harness
                .models()
                .get_model(&sel.provider, &sel.model_id)
                .is_none()
        {
            return error_resp(
                "unknown_model",
                format!(
                    "Compaction override model {}/{} is not registered",
                    sel.provider, sel.model_id
                ),
            );
        }

        let conv_id = parse_conversation_id(params.conversation_id.as_deref());
        let bg = background_context();
        if let Err(e) = open_or_root_conversation(&slot.harness, conv_id, &bg).await {
            return error_resp("not_found", e);
        }

        match slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let override_model = params.override_model.clone();
                    async move {
                        let mut doc = tx.conversation_doc(c1_compaction_doc(), conv_id).await?;
                        if let Some(en) = params.enabled {
                            doc.enabled = Some(en);
                        }
                        if let Some(rt) = params.reserve_tokens {
                            doc.reserve_tokens = Some(rt.max(1_024));
                        }
                        if let Some(krt) = params.keep_recent_tokens {
                            doc.keep_recent_tokens = Some(krt.max(1_024));
                        }
                        if let Some(bt) = params.background_tokens {
                            doc.background_tokens = Some(bt.max(4_096));
                        }
                        if let Some(ovr) = override_model {
                            match ovr {
                                Some(sel) => {
                                    doc.override_provider = Some(sel.provider);
                                    doc.override_model_id = Some(sel.model_id);
                                }
                                None => {
                                    doc.override_provider = None;
                                    doc.override_model_id = None;
                                }
                            }
                        }
                        let snap = (*doc).clone();
                        doc.flush()?;
                        Ok(snap)
                    }
                },
                &bg,
            )
            .await
        {
            Ok(updated) => {
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(compaction_doc_to_view(Some(&updated))).ok(),
                }
            }
            Err(e) => error_resp("compaction_error", e.to_string()),
        }
    }

    async fn rpc_mcp_list(&self, project_id: String) -> C1Response {
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();
        let servers: Vec<_> = slot
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .map(|d| d.items.values().map(mcp_server_to_view).collect())
            .unwrap_or_default();
        C1Response::McpListOk { servers }
    }

    async fn rpc_mcp_upsert(&self, params: McpUpsertRpcParams) -> C1Response {
        let slot = match self.ensure_writable_slot(&params.project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let sid = params.server_id.trim().to_ascii_lowercase();
        if !is_safe_mcp_server_id(&sid) {
            return error_resp("invalid_argument", format!("Invalid MCP serverId: {sid}"));
        }
        let clean_name = params.name.trim().to_owned();
        if clean_name.is_empty() {
            return error_resp("invalid_argument", "MCP server name must not be empty");
        }
        let Some(transport_kind) = McpTransportKind::parse(&params.transport) else {
            return error_resp(
                "invalid_argument",
                format!(
                    "Unsupported MCP transport {:?}; expected 'streamable_http' or 'stdio'",
                    params.transport
                ),
            );
        };
        let Some(sandbox_tier) = parse_sandbox_tier(params.sandbox.as_deref()) else {
            return error_resp(
                "invalid_argument",
                format!("Invalid MCP sandbox tier: {:?}", params.sandbox),
            );
        };

        let mut clean_headers = BTreeMap::new();
        for (k, v) in &params.headers {
            let kt = k.trim();
            let vt = v.trim();
            if kt.is_empty() {
                continue;
            }
            if !is_valid_mcp_header_name(kt) || is_forbidden_mcp_header_name(kt) {
                return error_resp(
                    "invalid_argument",
                    format!("Invalid or forbidden MCP header name: {kt}"),
                );
            }
            if is_secret_like_mcp_header_name(kt) {
                return error_resp(
                    "secret_in_config_forbidden",
                    format!(
                        "Secret-like header {kt:?} must be stored via mcp.set_secret, never in plaintext config"
                    ),
                );
            }
            clean_headers.insert(kt.to_owned(), vt.to_owned());
        }

        let mut clean_env = BTreeMap::new();
        for (k, v) in &params.env {
            let kt = k.trim();
            if kt.is_empty() {
                continue;
            }
            if !is_safe_mcp_env_key(kt) || is_disallowed_mcp_env_key(kt) {
                return error_resp(
                    "invalid_argument",
                    format!("Invalid or disallowed MCP env key: {kt}"),
                );
            }
            if is_secret_like_mcp_env_key(kt) {
                return error_resp(
                    "secret_in_config_forbidden",
                    format!(
                        "Secret-like env var {kt:?} must be stored via mcp.set_secret, never in plaintext config"
                    ),
                );
            }
            clean_env.insert(kt.to_owned(), v.clone());
        }

        let mut clean_allowed_hosts_set = BTreeSet::new();
        for raw_host in &params.allowed_hosts {
            let trimmed = raw_host.trim();
            if trimmed.is_empty() {
                continue;
            }
            match normalize_egress_host_pattern(trimmed) {
                Ok(norm) => {
                    clean_allowed_hosts_set.insert(norm);
                }
                Err(err) => return error_resp("invalid_argument", err),
            }
        }
        let clean_allowed_hosts: Vec<String> = clean_allowed_hosts_set.into_iter().collect();

        let allow_priv = params.allow_private_network.unwrap_or(false);
        let Some(auth_mode) = McpAuthMode::parse(params.auth_mode.as_deref()) else {
            return error_resp(
                "invalid_argument",
                format!(
                    "Unsupported MCP authMode {:?}; expected 'static' or 'oauth'",
                    params.auth_mode
                ),
            );
        };
        if transport_kind == McpTransportKind::Stdio && auth_mode == McpAuthMode::OAuth {
            return error_resp(
                "invalid_argument",
                "MCP OAuth 2.1 authMode is only supported on streamable_http servers",
            );
        }

        let clean_oauth_client_id = if auth_mode == McpAuthMode::OAuth {
            params
                .oauth_client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            None
        };
        if let Some(ref cid) = clean_oauth_client_id
            && (cid.len() > 256 || cid.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return error_resp(
                "invalid_argument",
                "Invalid oauthClientId: must not contain control characters or whitespace",
            );
        }

        let clean_oauth_cimd_url = if auth_mode == McpAuthMode::OAuth {
            match params
                .oauth_client_metadata_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_cimd) => match validate_cimd_url(raw_cimd, allow_priv) {
                    Ok(valid) => Some(valid),
                    Err(err) => return error_resp("invalid_argument", err),
                },
                None => None,
            }
        } else {
            None
        };

        let mut clean_oauth_scopes = Vec::new();
        if auth_mode == McpAuthMode::OAuth {
            let mut seen = BTreeSet::new();
            for raw_sc in &params.oauth_scopes {
                for tok in raw_sc.split_whitespace() {
                    if !tok.is_empty() && seen.insert(tok.to_owned()) {
                        if tok.chars().any(|c| c.is_control()) {
                            return error_resp(
                                "invalid_argument",
                                "Invalid control characters in oauthScopes",
                            );
                        }
                        clean_oauth_scopes.push(tok.to_owned());
                    }
                }
            }
        }

        let clean_url = params
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clean_cmd = params
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clean_cwd = params
            .cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        match transport_kind {
            McpTransportKind::StreamableHttp => {
                let Some(ref url_str) = clean_url else {
                    return error_resp(
                        "invalid_argument",
                        "streamable_http MCP server requires a URL",
                    );
                };
                let validate_res = if auth_mode == McpAuthMode::OAuth {
                    validate_mcp_oauth_http_url(url_str, allow_priv).await
                } else {
                    validate_mcp_http_url(url_str, allow_priv).await
                };
                if let Err(err) = validate_res {
                    return error_resp("ssrf_blocked", err);
                }
            }
            McpTransportKind::Stdio => {
                if clean_cmd.is_none() {
                    return error_resp(
                        "invalid_argument",
                        "stdio MCP server requires a non-empty command",
                    );
                }
            }
        }

        let bg = background_context();
        let now_ms = now_unix_ms();
        let enabled = params.enabled;
        let args_vec = params.args;
        let sid_for_tx = sid.clone();

        let saved_res = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid = sid_for_tx.clone();
                    let clean_name = clean_name.clone();
                    let clean_url = clean_url.clone();
                    let clean_headers = clean_headers.clone();
                    let clean_oauth_client_id = clean_oauth_client_id.clone();
                    let clean_oauth_cimd_url = clean_oauth_cimd_url.clone();
                    let clean_oauth_scopes = clean_oauth_scopes.clone();
                    let clean_cmd = clean_cmd.clone();
                    let args_vec = args_vec.clone();
                    let clean_cwd = clean_cwd.clone();
                    let clean_env = clean_env.clone();
                    let clean_allowed_hosts = clean_allowed_hosts.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let prev = doc.items.get(&sid).cloned();
                        let outcome = apply_mcp_upsert_transition(
                            prev.as_ref(),
                            McpUpsertTransitionInput {
                                server_id: sid.clone(),
                                name: clean_name,
                                enabled,
                                transport: transport_kind,
                                url: clean_url,
                                headers: clean_headers,
                                allow_private_network: allow_priv,
                                auth_mode,
                                oauth_client_id: clean_oauth_client_id,
                                oauth_client_metadata_url: clean_oauth_cimd_url,
                                oauth_scopes: clean_oauth_scopes,
                                command: clean_cmd,
                                args: args_vec,
                                cwd: clean_cwd,
                                env: clean_env,
                                allowed_hosts: clean_allowed_hosts,
                                sandbox: sandbox_tier,
                                now_ms,
                            },
                        );
                        doc.items.insert(sid.clone(), outcome.server.clone());
                        doc.flush()?;

                        if outcome.revoke_policy_rules {
                            let mut policy_doc = tx
                                .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            if revoke_policy_rules(
                                &mut policy_doc,
                                &PolicyRevokeFilter::McpServer(sid),
                                now_ms,
                            ) > 0
                            {
                                policy_doc.flush()?;
                            }
                        }

                        Ok(outcome)
                    }
                },
                &bg,
            )
            .await;

        match saved_res {
            Ok(outcome) => {
                if outcome.clear_oauth_tokens {
                    let _ = self
                        .inner
                        .mcp_oauth
                        .clear_oauth_credentials(&params.project_id, &sid, false)
                        .await;
                }
                if outcome.clear_catalog {
                    let _ = slot.mcp_catalog.delete_server_tools(&sid).await;
                }
                if outcome.close_session {
                    let _ = slot.mcp_clients.close_server(&sid).await;
                }
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(mcp_server_to_view(&outcome.server)).ok(),
                }
            }
            Err(e) => error_resp("mcp_error", e.to_string()),
        }
    }

    async fn rpc_mcp_delete(
        &self,
        project_id: String,
        server_id: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Deleting an MCP server requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let sid = server_id.trim().to_ascii_lowercase();
        let _ = self
            .inner
            .mcp_oauth
            .delete_all_credentials(&project_id, &sid)
            .await;
        let _ = slot.mcp_clients.close_server(&sid).await;
        let _ = slot.mcp_catalog.delete_server_tools(&sid).await;

        let bg = background_context();
        let now_ms = now_unix_ms();
        let sid_tx = sid.clone();
        let existed = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid_tx = sid_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let removed = doc.items.remove(&sid_tx).is_some();
                        if removed {
                            doc.flush()?;
                        }

                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if revoke_policy_rules(
                            &mut policy_doc,
                            &PolicyRevokeFilter::McpServer(sid_tx),
                            now_ms,
                        ) > 0
                        {
                            policy_doc.flush()?;
                        }
                        Ok(removed)
                    }
                },
                &bg,
            )
            .await
            .unwrap_or(false);

        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({
                "serverId": sid,
                "deleted": existed,
            })),
        }
    }

    async fn rpc_mcp_sync(
        &self,
        project_id: String,
        server_id: String,
        acknowledge_schema_change: Option<bool>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let sid = server_id.trim().to_ascii_lowercase();
        let bg = background_context();

        let Some(server_cfg) = slot
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .and_then(|d| d.items.get(&sid).cloned())
        else {
            return error_resp("not_found", format!("Unknown MCP serverId: {sid}"));
        };

        let mut refreshed_oauth_meta: Option<(Option<u64>, Option<String>)> = None;
        let mut secret_bundle = if server_cfg.auth_mode == McpAuthMode::OAuth {
            match self
                .inner
                .mcp_oauth
                .ensure_valid_bundle(&project_id, &sid, server_cfg.allow_private_network, None)
                .await
            {
                Ok(outcome) => {
                    if outcome.refreshed {
                        refreshed_oauth_meta = Some((outcome.expires_at_ms, outcome.scope.clone()));
                    }
                    Some(outcome.bundle)
                }
                Err(McpOAuthRefreshError::AuthRequired(msg)) => {
                    let sid_err = sid.clone();
                    let msg_tx = msg.clone();
                    let now_ms = now_unix_ms();
                    let _ = slot
                        .harness
                        .session()
                        .commit(
                            move |tx| {
                                let sid_err = sid_err.clone();
                                let msg_tx = msg_tx.clone();
                                async move {
                                    let mut doc = tx
                                        .conversation_doc(
                                            c1_mcp_servers_doc(),
                                            ROOT_CONVERSATION_ID,
                                        )
                                        .await?;
                                    if let Some(s) = doc.items.get_mut(&sid_err) {
                                        s.auth_required = true;
                                        s.oauth_connected = false;
                                        s.oauth_granted_scope = None;
                                        s.oauth_expires_at_ms = None;
                                        s.last_error = Some(msg_tx);
                                        s.config_digest = recompute_server_config_digest(s);
                                        s.updated_at_ms = now_ms;
                                        doc.flush()?;
                                        let mut policy_doc = tx
                                            .conversation_doc(
                                                c1_policy_rules_doc(),
                                                ROOT_CONVERSATION_ID,
                                            )
                                            .await?;
                                        if revoke_policy_rules(
                                            &mut policy_doc,
                                            &PolicyRevokeFilter::McpServer(sid_err),
                                            now_ms,
                                        ) > 0
                                        {
                                            policy_doc.flush()?;
                                        }
                                    }
                                    Ok(())
                                }
                            },
                            &bg,
                        )
                        .await;
                    self.note_mutation();
                    return error_resp("mcp_auth_required", msg);
                }
                Err(McpOAuthRefreshError::Transient(msg)) => {
                    return error_resp("mcp_oauth_refresh_failed", msg);
                }
            }
        } else {
            match self.inner.mcp_secrets.get_secret(&project_id, &sid).await {
                Ok(b) => b,
                Err(e) => return error_resp("mcp_secret_error", e),
            }
        };

        if server_cfg.auth_mode == McpAuthMode::Static && server_cfg.has_secret && secret_bundle.is_none() {
            let sid_err = sid.clone();
            let now_ms = now_unix_ms();
            let _ = slot
                .harness
                .session()
                .commit(
                    move |tx| {
                        let sid_err = sid_err.clone();
                        async move {
                            let mut doc = tx
                                .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            if let Some(s) = doc.items.get_mut(&sid_err) {
                                s.auth_required = true;
                                s.last_error = Some(
                                    "Host-local MCP credentials are missing on this Core host"
                                        .to_owned(),
                                );
                                s.updated_at_ms = now_ms;
                                doc.flush()?;
                            }
                            Ok(())
                        }
                    },
                    &bg,
                )
                .await;
            return error_resp(
                "mcp_auth_required",
                format!("MCP server \"{sid}\" requires host-local credentials via mcp.set_secret"),
            );
        }

        let egress_hosts = if server_cfg.transport == McpTransportKind::Stdio {
            slot.resolve_egress_hosts(&bg).await
        } else {
            Vec::new()
        };
        let connect_cfg = mcp_server_to_connect_config_with_egress(
            &project_id,
            slot.current_epoch(),
            &server_cfg,
            egress_hosts,
        );
        let mut list_attempt = slot
            .mcp_clients
            .list_tools(connect_cfg.clone(), secret_bundle.clone())
            .await;

        if let Err(ref first_err) = list_attempt
            && first_err.is_http_401()
            && server_cfg.auth_mode == McpAuthMode::OAuth
        {
            let failed_token = secret_bundle
                .as_ref()
                .and_then(|b| b.oauth.as_ref())
                .and_then(|o| o.access_token.clone());
            match self
                .inner
                .mcp_oauth
                .ensure_valid_bundle(
                    &project_id,
                    &sid,
                    server_cfg.allow_private_network,
                    failed_token,
                )
                .await
            {
                Ok(outcome) => {
                    refreshed_oauth_meta = Some((outcome.expires_at_ms, outcome.scope.clone()));
                    secret_bundle = Some(outcome.bundle);
                    list_attempt = slot
                        .mcp_clients
                        .list_tools(connect_cfg, secret_bundle)
                        .await;
                }
                Err(McpOAuthRefreshError::AuthRequired(msg)) => {
                    let sid_err = sid.clone();
                    let msg_tx = msg.clone();
                    let rm_hint_tx = first_err
                        .www_authenticate()
                        .and_then(|c| c.resource_metadata.clone());
                    let now_ms = now_unix_ms();
                    let _ = slot
                        .harness
                        .session()
                        .commit(
                            move |tx| {
                                let sid_err = sid_err.clone();
                                let msg_tx = msg_tx.clone();
                                let rm_hint_tx = rm_hint_tx.clone();
                                async move {
                                    let mut doc = tx
                                        .conversation_doc(
                                            c1_mcp_servers_doc(),
                                            ROOT_CONVERSATION_ID,
                                        )
                                        .await?;
                                    if let Some(s) = doc.items.get_mut(&sid_err) {
                                        s.auth_required = true;
                                        s.oauth_connected = false;
                                        s.oauth_granted_scope = None;
                                        s.oauth_expires_at_ms = None;
                                        if rm_hint_tx.is_some() {
                                            s.oauth_resource_metadata_url = rm_hint_tx;
                                        }
                                        s.last_error = Some(msg_tx);
                                        s.config_digest = recompute_server_config_digest(s);
                                        s.updated_at_ms = now_ms;
                                        doc.flush()?;
                                        let mut policy_doc = tx
                                            .conversation_doc(
                                                c1_policy_rules_doc(),
                                                ROOT_CONVERSATION_ID,
                                            )
                                            .await?;
                                        if revoke_policy_rules(
                                            &mut policy_doc,
                                            &PolicyRevokeFilter::McpServer(sid_err),
                                            now_ms,
                                        ) > 0
                                        {
                                            policy_doc.flush()?;
                                        }
                                    }
                                    Ok(())
                                }
                            },
                            &bg,
                        )
                        .await;
                    self.note_mutation();
                    return error_resp("mcp_auth_required", msg);
                }
                Err(McpOAuthRefreshError::Transient(_)) => {}
            }
        }

        let list_res = match list_attempt {
            Ok(r) => r,
            Err(err) => {
                let is_cap_denied = matches!(err, McpClientError::CapabilityDenied { .. });
                let step_up_scope = err.insufficient_scope().map(|opt| opt.map(ToOwned::to_owned));
                let rm_hint = err
                    .www_authenticate()
                    .and_then(|c| c.resource_metadata.clone());
                let is_auth = !is_cap_denied && (step_up_scope.is_some() || is_mcp_auth_error(&err));
                let msg = if let Some(ref sc_opt) = step_up_scope {
                    match sc_opt.as_deref() {
                        Some(sc) => format!(
                            "Additional OAuth scope required ({sc}); reconnect OAuth to grant step-up scope"
                        ),
                        None => "Additional OAuth scope required (insufficient_scope); reconnect OAuth".to_owned(),
                    }
                } else {
                    err.to_string()
                };
                let sid_err = sid.clone();
                let msg_tx = msg.clone();
                let req_scope_tx = step_up_scope.clone().flatten();
                let rm_hint_tx = rm_hint.clone();
                let now_ms = now_unix_ms();
                let _ = slot
                    .harness
                    .session()
                    .commit(
                        move |tx| {
                            let sid_err = sid_err.clone();
                            let msg_tx = msg_tx.clone();
                            let req_scope_tx = req_scope_tx.clone();
                            let rm_hint_tx = rm_hint_tx.clone();
                            async move {
                                let mut doc = tx
                                    .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                                    .await?;
                                if let Some(s) = doc.items.get_mut(&sid_err) {
                                    if is_auth {
                                        s.auth_required = true;
                                    }
                                    if req_scope_tx.is_some() {
                                        s.oauth_required_scope = req_scope_tx;
                                    }
                                    if rm_hint_tx.is_some() {
                                        s.oauth_resource_metadata_url = rm_hint_tx;
                                        if s.auth_mode == McpAuthMode::Static {
                                            s.oauth_available_hint = Some(true);
                                        }
                                    }
                                    s.last_error = Some(msg_tx);
                                    s.updated_at_ms = now_ms;
                                    doc.flush()?;
                                }
                                Ok(())
                            }
                        },
                        &bg,
                    )
                    .await;
                self.note_mutation();
                let code = if is_cap_denied {
                    "capability_denied"
                } else if step_up_scope.is_some() {
                    "mcp_insufficient_scope"
                } else if is_auth {
                    "mcp_auth_required"
                } else {
                    "mcp_sync_failed"
                };
                return error_resp(code, msg);
            }
        };

        let diff = match slot
            .mcp_catalog
            .sync_server_tools(&sid, &server_cfg.name, list_res.tools)
            .await
        {
            Ok(d) => d,
            Err(e) => return error_resp("mcp_catalog_error", e),
        };

        let now_ms = now_unix_ms();
        let ack = acknowledge_schema_change.unwrap_or(false);
        let proto_ver = list_res.protocol_version;
        let diff_tx = diff.clone();
        let sid_tx = sid.clone();

        let update_res = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid_tx = sid_tx.clone();
                    let diff_tx = diff_tx.clone();
                    let proto_ver = proto_ver.clone();
                    let refreshed_oauth_meta_tx = refreshed_oauth_meta.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let Some(srv) = doc.items.get_mut(&sid_tx) else {
                            return Ok(None);
                        };
                        let sync_view =
                            apply_sync_diff_to_server(srv, &diff_tx, proto_ver, ack, now_ms);
                        srv.oauth_required_scope = None;
                        if let Some((exp, ref sc)) = refreshed_oauth_meta_tx {
                            srv.oauth_expires_at_ms = exp;
                            if sc.is_some() {
                                srv.oauth_granted_scope = sc.clone();
                            }
                        }
                        let should_revoke = diff_tx.changed || has_unacknowledged_schema_change(srv);
                        let srv_view = mcp_server_to_view(srv);
                        doc.flush()?;

                        if should_revoke {
                            let mut policy_doc = tx
                                .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            if revoke_policy_rules(
                                &mut policy_doc,
                                &PolicyRevokeFilter::McpServer(sid_tx),
                                now_ms,
                            ) > 0
                            {
                                policy_doc.flush()?;
                            }
                        }
                        Ok(Some((srv_view, sync_view)))
                    }
                },
                &bg,
            )
            .await;

        match update_res {
            Ok(Some((srv_view, sync_view))) => {
                self.note_mutation();
                C1Response::McpSyncOk {
                    server: Box::new(srv_view),
                    sync: sync_view,
                }
            }
            Ok(None) => error_resp("not_found", format!("MCP server {sid} was deleted")),
            Err(e) => error_resp("mcp_error", e.to_string()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn rpc_mcp_set_secret(
        &self,
        project_id: String,
        server_id: String,
        bearer_token: Option<String>,
        headers: BTreeMap<String, String>,
        env: BTreeMap<String, String>,
        allowed_hosts: Vec<String>,
        oauth_client_secret: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let sid = server_id.trim().to_ascii_lowercase();
        let bg = background_context();

        let Some(server_cfg) = slot
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .and_then(|d| d.items.get(&sid).cloned())
        else {
            return error_resp("not_found", format!("Unknown MCP serverId: {sid}"));
        };

        let mut clean_allowed_hosts_set = BTreeSet::new();
        for raw_host in &allowed_hosts {
            let trimmed = raw_host.trim();
            if trimmed.is_empty() {
                continue;
            }
            match normalize_egress_host_pattern(trimmed) {
                Ok(norm) => {
                    clean_allowed_hosts_set.insert(norm);
                }
                Err(err) => return error_resp("invalid_argument", err),
            }
        }
        let mut clean_allowed_hosts: Vec<String> = clean_allowed_hosts_set.into_iter().collect();
        if clean_allowed_hosts.is_empty()
            && server_cfg.transport == McpTransportKind::StreamableHttp
            && let Some(ref raw_url) = server_cfg.url
            && let Ok(parsed) = Url::parse(raw_url)
            && let Some(host) = parsed.host_str()
            && let Ok(norm) = normalize_egress_host_pattern(host)
        {
            clean_allowed_hosts.push(norm);
        }
        let has_non_empty_headers = headers
            .iter()
            .any(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty());
        if server_cfg.transport == McpTransportKind::Stdio
            && clean_allowed_hosts.is_empty()
            && (has_non_empty_headers
                || bearer_token.as_deref().is_some_and(|t| !t.trim().is_empty()))
        {
            return error_resp(
                "invalid_argument",
                "Stdio MCP bearerToken/headers credentials require non-empty allowedHosts for zero-secret proxy injection",
            );
        }

        let clean_oauth_secret = oauth_client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let existing_oauth = self
            .inner
            .mcp_secrets
            .get_secret(&project_id, &sid)
            .await
            .ok()
            .flatten()
            .and_then(|b| b.oauth.clone());
        let merged_oauth = if let Some(cs) = clean_oauth_secret {
            let mut creds = existing_oauth.unwrap_or_default();
            creds.client_secret = Some(cs);
            Some(creds)
        } else {
            existing_oauth
        };

        let meta = match self
            .inner
            .mcp_secrets
            .set_secret(
                &project_id,
                &sid,
                McpSecretBundle {
                    bearer_token,
                    headers,
                    env,
                    allowed_hosts: clean_allowed_hosts,
                    oauth: merged_oauth,
                },
            )
            .await
        {
            Ok(m) => m,
            Err(e) => return error_resp("mcp_secret_error", e),
        };

        let _ = slot.mcp_clients.close_server(&sid).await;
        let now_ms = now_unix_ms();
        let sid_tx = sid.clone();

        match slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid_tx = sid_tx.clone();
                    let meta = meta.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let Some(srv) = doc.items.get_mut(&sid_tx) else {
                            return Ok(None);
                        };
                        srv.has_secret = true;
                        srv.has_bearer_token = meta.has_bearer_token;
                        srv.secret_header_names = meta.secret_header_names;
                        srv.secret_env_keys = meta.secret_env_keys;
                        srv.secret_allowed_hosts = meta.allowed_hosts;
                        srv.secret_revision = srv.secret_revision.saturating_add(1);
                        srv.secret_updated_at_ms = Some(now_ms);
                        if srv.auth_mode == McpAuthMode::Static || meta.has_oauth_tokens {
                            srv.auth_required = false;
                            srv.last_error = None;
                        }
                        srv.config_digest = recompute_server_config_digest(srv);
                        srv.updated_at_ms = now_ms;
                        let view = mcp_server_to_view(srv);
                        doc.flush()?;

                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if revoke_policy_rules(
                            &mut policy_doc,
                            &PolicyRevokeFilter::McpServer(sid_tx),
                            now_ms,
                        ) > 0
                        {
                            policy_doc.flush()?;
                        }
                        Ok(Some(view))
                    }
                },
                &bg,
            )
            .await
        {
            Ok(Some(view)) => {
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(view).ok(),
                }
            }
            Ok(None) => error_resp("not_found", format!("MCP server {sid} was deleted")),
            Err(e) => error_resp("mcp_error", e.to_string()),
        }
    }

    async fn rpc_mcp_delete_secret(
        &self,
        project_id: String,
        server_id: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Deleting MCP credentials requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let sid = server_id.trim().to_ascii_lowercase();
        if let Err(e) = self
            .inner
            .mcp_oauth
            .delete_all_credentials(&project_id, &sid)
            .await
        {
            return error_resp("mcp_secret_error", e);
        }
        let _ = slot.mcp_clients.close_server(&sid).await;

        let bg = background_context();
        let now_ms = now_unix_ms();
        let sid_tx = sid.clone();
        let _ = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid_tx = sid_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if let Some(srv) = doc.items.get_mut(&sid_tx) {
                            srv.has_secret = false;
                            srv.has_bearer_token = false;
                            srv.secret_header_names.clear();
                            srv.secret_env_keys.clear();
                            srv.secret_allowed_hosts.clear();
                            srv.oauth_connected = false;
                            srv.oauth_issuer = None;
                            srv.oauth_granted_scope = None;
                            srv.oauth_required_scope = None;
                            srv.oauth_expires_at_ms = None;
                            srv.secret_revision = srv.secret_revision.saturating_add(1);
                            srv.auth_required = srv.auth_mode == McpAuthMode::OAuth;
                            srv.config_digest = recompute_server_config_digest(srv);
                            srv.updated_at_ms = now_ms;
                            doc.flush()?;
                        }

                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if revoke_policy_rules(
                            &mut policy_doc,
                            &PolicyRevokeFilter::McpServer(sid_tx),
                            now_ms,
                        ) > 0
                        {
                            policy_doc.flush()?;
                        }
                        Ok(())
                    }
                },
                &bg,
            )
            .await;

        self.note_mutation();
        C1Response::Ok {
            data: Some(serde_json::json!({
                "serverId": sid,
                "deleted": true,
            })),
        }
    }

    async fn rpc_mcp_discover_auth(
        &self,
        url: String,
        allow_private_network: bool,
    ) -> C1Response {
        match discover_mcp_auth_for_url(&url, allow_private_network).await {
            Ok(discovery) => {
                if discovery.oauth_supported {
                    let target_norm = url.trim().trim_end_matches('/').to_ascii_lowercase();
                    let (tx, rx) = oneshot::channel();
                    if self
                        .inner
                        .actor_tx
                        .send(DaemonActorCmd::ListOpenSlots { reply: tx })
                        .is_ok()
                        && let Ok(slots) = rx.await
                    {
                        let bg = background_context();
                        let now_ms = now_unix_ms();
                        let mut mutated = false;
                        for slot in slots {
                            if slot.read_only {
                                continue;
                            }
                            let target_c = target_norm.clone();
                            let changed = slot
                                .harness
                                .session()
                                .commit(
                                    move |tx| {
                                        let target_c = target_c.clone();
                                        async move {
                                            if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none()
                                            {
                                                return Ok(false);
                                            }
                                            let mut doc = tx
                                                .conversation_doc(
                                                    c1_mcp_servers_doc(),
                                                    ROOT_CONVERSATION_ID,
                                                )
                                                .await?;
                                            let mut any = false;
                                            for srv in doc.items.values_mut() {
                                                if srv.auth_mode == McpAuthMode::Static
                                                    && srv
                                                        .url
                                                        .as_deref()
                                                        .map(|u| {
                                                            u.trim()
                                                                .trim_end_matches('/')
                                                                .to_ascii_lowercase()
                                                        })
                                                        .as_deref()
                                                        == Some(target_c.as_str())
                                                    && srv.oauth_available_hint != Some(true)
                                                {
                                                    srv.oauth_available_hint = Some(true);
                                                    srv.updated_at_ms = now_ms;
                                                    any = true;
                                                }
                                            }
                                            if any {
                                                doc.flush()?;
                                            }
                                            Ok(any)
                                        }
                                    },
                                    &bg,
                                )
                                .await
                                .unwrap_or(false);
                            mutated |= changed;
                        }
                        if mutated {
                            self.note_mutation();
                        }
                    }
                }
                C1Response::McpDiscoverAuthOk { discovery }
            }
            Err(err) => error_resp("mcp_discover_auth_failed", err),
        }
    }

    async fn rpc_mcp_oauth_start(
        &self,
        project_id: String,
        server_id: String,
        redirect_uri: Option<String>,
        extra_scopes: Vec<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let sid = server_id.trim().to_ascii_lowercase();
        let bg = background_context();

        let Some(server_cfg) = slot
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .and_then(|d| d.items.get(&sid).cloned())
        else {
            return error_resp("not_found", format!("Unknown MCP serverId: {sid}"));
        };

        if server_cfg.transport != McpTransportKind::StreamableHttp {
            return error_resp(
                "invalid_argument",
                format!("MCP server \"{sid}\" is not a streamable_http server"),
            );
        }
        if server_cfg.auth_mode != McpAuthMode::OAuth {
            return error_resp(
                "invalid_argument",
                format!("MCP server \"{sid}\" is not configured with authMode=\"oauth\""),
            );
        }
        let Some(server_url) = server_cfg.url.clone() else {
            return error_resp(
                "invalid_argument",
                format!("MCP server \"{sid}\" is missing a URL"),
            );
        };

        match self
            .inner
            .mcp_oauth
            .start_flow(McpOAuthStartInput {
                project_id,
                server_id: sid,
                server_url,
                allow_private_network: server_cfg.allow_private_network,
                oauth_client_id: server_cfg.oauth_client_id,
                oauth_client_metadata_url: server_cfg.oauth_client_metadata_url,
                oauth_scopes: server_cfg.oauth_scopes,
                granted_scope: server_cfg.oauth_granted_scope,
                required_scope: server_cfg.oauth_required_scope,
                extra_scopes,
                hint_resource_metadata_url: server_cfg.oauth_resource_metadata_url,
                redirect_uri,
            })
            .await
        {
            Ok(flow) => C1Response::McpOAuthOk {
                flow: Box::new(flow),
                server: None,
            },
            Err(err) => {
                let code = if err.contains("SSRF policy") {
                    "ssrf_blocked"
                } else {
                    "mcp_oauth_error"
                };
                error_resp(code, err)
            }
        }
    }

    async fn rpc_mcp_oauth_status(&self, project_id: String, flow_id: String) -> C1Response {
        match self.inner.mcp_oauth.get_status(&project_id, &flow_id).await {
            Some(flow) => C1Response::McpOAuthOk {
                flow: Box::new(flow),
                server: None,
            },
            None => error_resp("not_found", format!("Unknown MCP OAuth flow {flow_id}")),
        }
    }

    async fn rpc_mcp_oauth_submit(
        &self,
        project_id: String,
        flow_id: String,
        callback_url: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };

        let submit_res = match self
            .inner
            .mcp_oauth
            .submit_callback(&project_id, &flow_id, &callback_url)
            .await
        {
            Ok(res) => res,
            Err(err) => return error_resp("mcp_oauth_error", err),
        };

        let completed = match submit_res {
            Ok(meta) => meta,
            Err(flow_view) => {
                if let Some(ref err_msg) = flow_view.error {
                    let code = if err_msg.contains("SSRF policy") {
                        "ssrf_blocked"
                    } else {
                        "mcp_oauth_error"
                    };
                    return error_resp(code, err_msg.clone());
                }
                return C1Response::McpOAuthOk {
                    flow: Box::new(flow_view),
                    server: None,
                };
            }
        };

        let sid = completed.server_id.clone();
        let _ = slot.mcp_clients.close_server(&sid).await;

        let bg = background_context();
        let now_ms = now_unix_ms();
        let sid_tx = sid.clone();
        let issuer_tx = completed.issuer.clone();
        let scope_tx = completed.scope.clone();
        let exp_tx = completed.expires_at_ms;

        let updated = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid_tx = sid_tx.clone();
                    let issuer_tx = issuer_tx.clone();
                    let scope_tx = scope_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let Some(srv) = doc.items.get_mut(&sid_tx) else {
                            return Ok(None);
                        };
                        srv.has_secret = true;
                        srv.oauth_connected = true;
                        srv.oauth_issuer = Some(issuer_tx);
                        srv.oauth_granted_scope = scope_tx;
                        srv.oauth_required_scope = None;
                        srv.oauth_expires_at_ms = exp_tx;
                        srv.auth_required = false;
                        srv.last_error = None;
                        srv.secret_revision = srv.secret_revision.saturating_add(1);
                        srv.config_digest = recompute_server_config_digest(srv);
                        srv.updated_at_ms = now_ms;
                        let view = mcp_server_to_view(srv);
                        doc.flush()?;

                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if revoke_policy_rules(
                            &mut policy_doc,
                            &PolicyRevokeFilter::McpServer(sid_tx),
                            now_ms,
                        ) > 0
                        {
                            policy_doc.flush()?;
                        }
                        Ok(Some(view))
                    }
                },
                &bg,
            )
            .await;

        match updated {
            Ok(Some(view)) => {
                self.note_mutation();
                C1Response::McpOAuthOk {
                    flow: Box::new(completed.flow),
                    server: Some(Box::new(view)),
                }
            }
            Ok(None) => error_resp("not_found", format!("MCP server {sid} was deleted")),
            Err(e) => error_resp("mcp_error", e.to_string()),
        }
    }

    async fn rpc_mcp_oauth_cancel(&self, project_id: String, flow_id: String) -> C1Response {
        match self.inner.mcp_oauth.cancel_flow(&project_id, &flow_id).await {
            Some(flow) => C1Response::McpOAuthOk {
                flow: Box::new(flow),
                server: None,
            },
            None => error_resp("not_found", format!("Unknown MCP OAuth flow {flow_id}")),
        }
    }

    async fn rpc_mcp_oauth_disconnect(
        &self,
        project_id: String,
        server_id: String,
        confirmed: bool,
    ) -> C1Response {
        if !confirmed {
            return error_resp(
                "confirmation_required",
                "Disconnecting MCP OAuth credentials requires confirmed=true",
            );
        }
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let sid = server_id.trim().to_ascii_lowercase();
        let bg = background_context();
        let has_manual_client_id = slot
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .and_then(|d| d.items.get(&sid).cloned())
            .and_then(|s| s.oauth_client_id)
            .is_some();

        // Atomically cancel pending flows, bump generation, and clear OAuth tokens from Keychain.
        let kept_client_secret = match self
            .inner
            .mcp_oauth
            .clear_oauth_credentials(&project_id, &sid, has_manual_client_id)
            .await
        {
            Ok(kept) => kept,
            Err(e) => return error_resp("mcp_secret_error", e),
        };
        let _ = slot.mcp_clients.close_server(&sid).await;

        let now_ms = now_unix_ms();
        let sid_tx = sid.clone();
        let updated = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let sid_tx = sid_tx.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let Some(srv) = doc.items.get_mut(&sid_tx) else {
                            return Ok(None);
                        };
                        srv.oauth_connected = false;
                        srv.oauth_issuer = None;
                        srv.oauth_granted_scope = None;
                        srv.oauth_required_scope = None;
                        srv.oauth_expires_at_ms = None;
                        srv.has_secret = kept_client_secret
                            || srv.has_bearer_token
                            || !srv.secret_header_names.is_empty()
                            || !srv.secret_env_keys.is_empty();
                        srv.auth_required = srv.auth_mode == McpAuthMode::OAuth;
                        srv.last_error = None;
                        srv.secret_revision = srv.secret_revision.saturating_add(1);
                        srv.config_digest = recompute_server_config_digest(srv);
                        srv.updated_at_ms = now_ms;
                        let view = mcp_server_to_view(srv);
                        doc.flush()?;

                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if revoke_policy_rules(
                            &mut policy_doc,
                            &PolicyRevokeFilter::McpServer(sid_tx),
                            now_ms,
                        ) > 0
                        {
                            policy_doc.flush()?;
                        }
                        Ok(Some(view))
                    }
                },
                &bg,
            )
            .await;

        match updated {
            Ok(Some(view)) => {
                self.note_mutation();
                C1Response::Ok {
                    data: serde_json::to_value(view).ok(),
                }
            }
            Ok(None) => error_resp("not_found", format!("MCP server {sid} was deleted")),
            Err(e) => error_resp("mcp_error", e.to_string()),
        }
    }

    async fn rpc_mcp_catalog_search(
        &self,
        project_id: String,
        query: String,
        server_id: Option<String>,
        limit: Option<u32>,
    ) -> C1Response {
        let slot = match self
            .ensure_slot_open(
                &project_id,
                None,
                None,
                self.inner.config.mode == DaemonMode::Standby,
            )
            .await
        {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let bg = background_context();
        let enabled_ids: Vec<String> = slot
            .harness
            .session()
            .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &bg)
            .await
            .ok()
            .flatten()
            .map(|d| {
                d.items
                    .values()
                    .filter(|s| s.enabled)
                    .map(|s| s.server_id.clone())
                    .collect()
            })
            .unwrap_or_default();

        match slot
            .mcp_catalog
            .search(
                &query,
                CatalogSearchOptions {
                    server_id: server_id
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty()),
                    enabled_server_ids: Some(enabled_ids),
                    limit: Some(limit.map_or(15, |l| l as usize).clamp(1, 25)),
                },
            )
            .await
        {
            Ok(records) => C1Response::McpCatalogSearchOk {
                tools: records.iter().map(catalog_tool_to_view).collect(),
            },
            Err(e) => error_resp("mcp_catalog_error", e),
        }
    }

    async fn check_any_slot_busy(&self) -> bool {
        if now_unix_ms() < self.inner.busy_until_ms.load(Ordering::Acquire) {
            return true;
        }
        let (tx, rx) = oneshot::channel();
        if self
            .inner
            .actor_tx
            .send(DaemonActorCmd::ListOpenSlots { reply: tx })
            .is_err()
        {
            return false;
        }
        let Ok(slots) = rx.await else {
            return false;
        };
        let bg = background_context();
        for slot in slots {
            if slot.read_only {
                continue;
            }
            let insp = slot.harness.scheduler().inspection();
            if !insp.running_tasks.is_empty() || insp.runnable_count > 0 {
                return true;
            }
            if let Ok(page) = slot
                .harness
                .session()
                .storage()
                .scan_tasks(
                    &TaskQuery {
                        background: Some(false),
                        ..TaskQuery::default()
                    },
                    32,
                    None,
                    &bg,
                )
                .await
                && page
                    .items
                    .iter()
                    .any(|t| t.state.status() != TaskStatus::Terminal)
            {
                return true;
            }
        }
        false
    }
}

impl WebGatewayDaemon for C1CoreDaemon {
    fn handle_rpc(&self, req: C1Request) -> BoxFuture<'_, C1Response> {
        Box::pin(async move { self.dispatch_rpc(req).await })
    }

    fn active_project_id(&self) -> BoxFuture<'_, String> {
        let id = self.inner.active_project_rx.borrow().clone();
        Box::pin(async move { id })
    }

    fn is_any_slot_busy(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.check_any_slot_busy().await })
    }

    fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.inner.change_rx.clone()
    }
}

// ─── Parameter Structs (Enforcing <= 7 Arguments) ────────────────────────────

const MAX_WORK_ATTACHMENTS: usize = 5;
const MAX_WORK_TEXT_ATTACHMENT_BYTES: usize = 256 * 1024;
const MAX_WORK_IMAGE_ATTACHMENT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
enum ValidatedWorkAttachment {
    Text {
        name: String,
        mime_type: String,
        text: String,
    },
    Image {
        name: String,
        mime_type: String,
        data_base64: String,
    },
}

fn sanitize_attachment_name(raw: &str) -> Result<String, String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '<' && *c != '>' && *c != '"')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err("attachment name must not be empty".to_owned());
    }
    Ok(trimmed.chars().take(160).collect())
}

fn validate_work_attachments(
    attachments: &[WorkAttachment],
) -> Result<Vec<ValidatedWorkAttachment>, String> {
    if attachments.len() > MAX_WORK_ATTACHMENTS {
        return Err(format!(
            "at most {MAX_WORK_ATTACHMENTS} attachments are allowed per message"
        ));
    }
    let mut out = Vec::with_capacity(attachments.len());
    for att in attachments {
        let name = sanitize_attachment_name(&att.name)?;
        match (&att.text, &att.data_base64) {
            (Some(text), None) => {
                if text.len() > MAX_WORK_TEXT_ATTACHMENT_BYTES {
                    return Err(format!(
                        "text attachment '{name}' exceeds {} KiB limit",
                        MAX_WORK_TEXT_ATTACHMENT_BYTES / 1024
                    ));
                }
                let mime = if att.mime_type.trim().is_empty() {
                    "text/plain".to_owned()
                } else {
                    att.mime_type.trim().chars().take(80).collect()
                };
                out.push(ValidatedWorkAttachment::Text {
                    name,
                    mime_type: mime,
                    text: text.clone(),
                });
            }
            (None, Some(b64)) => {
                let mime = att.mime_type.trim().to_ascii_lowercase();
                if !matches!(
                    mime.as_str(),
                    "image/png" | "image/jpeg" | "image/webp" | "image/gif"
                ) {
                    return Err(format!(
                        "unsupported image MIME type '{mime}' for attachment '{name}'"
                    ));
                }
                let decoded = BASE64_STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|_| format!("invalid base64 data for image attachment '{name}'"))?;
                if decoded.is_empty() || decoded.len() > MAX_WORK_IMAGE_ATTACHMENT_BYTES {
                    return Err(format!(
                        "image attachment '{name}' must be between 1 B and {} MiB",
                        MAX_WORK_IMAGE_ATTACHMENT_BYTES / (1024 * 1024)
                    ));
                }
                out.push(ValidatedWorkAttachment::Image {
                    name,
                    mime_type: mime,
                    data_base64: b64.clone(),
                });
            }
            _ => {
                return Err(format!(
                    "attachment '{name}' must specify exactly one of text or dataBase64"
                ));
            }
        }
    }
    Ok(out)
}

fn build_work_user_content(
    content_raw: &str,
    attachments: &[ValidatedWorkAttachment],
    tail: &str,
) -> UserContent {
    let mut text_parts: Vec<String> = Vec::new();
    let trimmed = content_raw.trim();
    if !trimmed.is_empty() {
        text_parts.push(content_raw.to_owned());
    }
    let mut image_blocks: Vec<UserContentBlock> = Vec::new();
    let mut image_names: Vec<String> = Vec::new();
    for att in attachments {
        match att {
            ValidatedWorkAttachment::Text {
                name,
                mime_type,
                text,
            } => {
                text_parts.push(format!(
                    "<attachment name=\"{name}\" mime=\"{mime_type}\">\n{text}\n</attachment>"
                ));
            }
            ValidatedWorkAttachment::Image {
                name,
                mime_type,
                data_base64,
            } => {
                image_names.push(name.clone());
                image_blocks.push(UserContentBlock::Image(ImageContent {
                    data: data_base64.clone(),
                    mime_type: mime_type.clone(),
                }));
            }
        }
    }
    if text_parts.is_empty() && !image_names.is_empty() {
        text_parts.push(format!("Attached image(s): {}", image_names.join(", ")));
    }
    if !tail.is_empty() {
        text_parts.push(tail.to_owned());
    }
    let full_text = text_parts.join("\n\n");
    if image_blocks.is_empty() {
        UserContent::Text(full_text)
    } else {
        let mut blocks = Vec::with_capacity(image_blocks.len() + 1);
        if !full_text.is_empty() {
            blocks.push(UserContentBlock::Text(TextContent::new(full_text)));
        }
        blocks.extend(image_blocks);
        UserContent::Blocks(blocks)
    }
}

struct WorkSubmitRpcParams {
    project_id: String,
    conversation_id: Option<String>,
    request_id: String,
    content: String,
    attachments: Vec<WorkAttachment>,
    expected_draft: Option<String>,
    local_time_iso: Option<String>,
    timezone: Option<String>,
}

struct ApprovalDecideRpcParams {
    project_id: String,
    conversation_id: Option<String>,
    call_id: String,
    decision: String,
    scope_digest: String,
    grant_scope: Option<String>,
}

struct ModulesUpsertRpcParams {
    project_id: String,
    module_id: String,
    name: String,
    enabled: bool,
    prompt_section: Option<String>,
    tools: Vec<ProjectModuleToolSpec>,
    hooks: Vec<ProjectModuleHookSpec>,
}

struct SchedulesCreateRpcParams {
    project_id: String,
    title: String,
    delay_ms: Option<u64>,
    run_at_ms: Option<u64>,
    interval_ms: Option<u64>,
    max_runs: Option<u64>,
    action: String,
    payload: String,
    conversation_id: Option<String>,
}

struct CompactionConfigureRpcParams {
    project_id: String,
    conversation_id: Option<String>,
    enabled: Option<bool>,
    reserve_tokens: Option<u64>,
    keep_recent_tokens: Option<u64>,
    background_tokens: Option<u64>,
    override_model: Option<Option<ModelSelection>>,
}

struct McpUpsertRpcParams {
    project_id: String,
    server_id: String,
    name: String,
    enabled: bool,
    transport: String,
    url: Option<String>,
    headers: BTreeMap<String, String>,
    allow_private_network: Option<bool>,
    auth_mode: Option<String>,
    oauth_client_id: Option<String>,
    oauth_client_metadata_url: Option<String>,
    oauth_scopes: Vec<String>,
    command: Option<String>,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
    allowed_hosts: Vec<String>,
    sandbox: Option<String>,
}

// ─── Status View Helpers ─────────────────────────────────────────────────────

async fn open_or_root_conversation(
    harness: &Harness,
    conv_id: ConversationId,
    ctx: &Context,
) -> Result<rpi_durable::Conversation, String> {
    if conv_id == ROOT_CONVERSATION_ID {
        harness
            .root_conversation(ctx)
            .await
            .map_err(|e| e.to_string())
    } else {
        harness
            .conversation(conv_id, ctx)
            .await
            .map_err(|e| e.to_string())
    }
}

fn tool_blocks_to_text(blocks: &[ToolResultContentBlock]) -> String {
    blocks
        .iter()
        .filter_map(|b| match b {
            ToolResultContentBlock::Text(t) => Some(t.text.as_str()),
            ToolResultContentBlock::Image(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn entries_to_message_views(entries: &[rpi_durable::EntryRecord]) -> Vec<MessageView> {
    let mut views = Vec::new();
    for entry in entries {
        if entry.kind == SYSTEM_ENTRY.kind {
            continue;
        }
        let entry_id_str = Some(entry.id.to_string());
        if entry.kind == COMPACTION_ENTRY.kind {
            if let Some(ref msgs) = entry.model {
                for m in msgs {
                    let txt = extract_message_text(m);
                    if !txt.trim().is_empty() {
                        views.push(MessageView {
                            entry_id: entry_id_str.clone(),
                            role: "compaction".to_owned(),
                            text: txt,
                        });
                    }
                }
            }
            continue;
        }
        if !matches!(
            entry.kind.as_str(),
            k if k == USER_ENTRY.kind || k == ASSISTANT_ENTRY.kind || k == TOOL_RESULT_ENTRY.kind
        ) {
            continue;
        }
        let Some(ref msgs) = entry.model else {
            continue;
        };
        for msg in msgs {
            match msg {
                Message::User(_) => {
                    let cleaned = strip_c1_turn_tail_tags(&extract_message_text(msg));
                    if !cleaned.is_empty() {
                        views.push(MessageView {
                            entry_id: entry_id_str.clone(),
                            role: "user".to_owned(),
                            text: cleaned,
                        });
                    }
                }
                Message::Assistant(asst) => {
                    if matches!(
                        asst.stop_reason,
                        StopReason::Aborted | StopReason::Error | StopReason::Deferred
                    ) && asst
                        .content
                        .iter()
                        .all(|b| !matches!(b, AssistantContentBlock::Text(_)))
                    {
                        continue;
                    }
                    let txt = extract_message_text(msg);
                    if !txt.is_empty() {
                        views.push(MessageView {
                            entry_id: entry_id_str.clone(),
                            role: "assistant".to_owned(),
                            text: txt,
                        });
                    }
                }
                Message::ToolResult(_) => {
                    let txt = extract_message_text(msg);
                    views.push(MessageView {
                        entry_id: entry_id_str.clone(),
                        role: "toolResult".to_owned(),
                        text: txt,
                    });
                }
                _ => {}
            }
        }
    }
    views
}

fn format_submission_state(state: &SubmissionState) -> String {
    match state {
        SubmissionState::InputQueued | SubmissionState::WriteQueued => "queued".to_owned(),
        SubmissionState::InputPlaced { .. } | SubmissionState::ContinuePlaced => {
            "running".to_owned()
        }
        SubmissionState::InputDone { .. }
        | SubmissionState::WriteDone { .. }
        | SubmissionState::ContinueDone { .. } => "done".to_owned(),
        SubmissionState::InputUnanswered { reason, .. }
        | SubmissionState::WriteUnanswered { reason, .. }
        | SubmissionState::ContinueUnanswered { reason, .. } => format!("unanswered:{reason}"),
    }
}

async fn collect_task_views(
    slot: &SlotHandle,
    conv_id: ConversationId,
    is_idle: bool,
    ctx: &Context,
) -> (Vec<String>, Option<RunFailureView>) {
    let Ok(page) = slot
        .harness
        .session()
        .storage()
        .scan_tasks(
            &TaskQuery {
                conversation_id: Some(conv_id),
                ..TaskQuery::default()
            },
            100,
            None,
            ctx,
        )
        .await
    else {
        return (Vec::new(), None);
    };

    let mut sleeping = Vec::new();
    let mut latest_gen: Option<&rpi_durable::TaskRecord> = None;

    for task in &page.items {
        if matches!(task.state, TaskState::Sleeping { .. }) {
            sleeping.push(task.id.to_string());
        }
        if task.kind == GENERATION_TASK_NAME
            && latest_gen.is_none_or(|prev| task.id > prev.id)
        {
            latest_gen = Some(task);
        }
    }

    let mut run_failure = None;
    if is_idle
        && let Some(gen_rec) = latest_gen
        && let Some(TaskOutcome::Failed { error, .. } | TaskOutcome::Faulted { error }) =
            gen_rec.state.outcome()
    {
        let cap_denied = error
            .detail
            .as_ref()
            .and_then(|d| d.get("capabilityDenied"))
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        run_failure = Some(RunFailureView {
            reason: error.message.clone(),
            detail: error.detail.as_ref().map(ToString::to_string),
            capability_denied: cap_denied,
        });
    }

    (sleeping, run_failure)
}

async fn build_executor_view(
    slot: &SlotHandle,
    root_exists: bool,
    live_hello: Option<&ExecHelloInfo>,
    ctx: &Context,
) -> ProjectExecutorView {
    let doc = if root_exists {
        slot.harness
            .session()
            .snapshot_conversation(c1_executor_doc(), ROOT_CONVERSATION_ID, ctx)
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let client = slot.exec_client();
    let endpoint = client.endpoint().to_owned();
    let mode = doc
        .as_ref()
        .map(|d| d.mode.clone())
        .unwrap_or_else(|| "default".to_owned());
    let host_id = doc.as_ref().and_then(|d| d.host_id.clone());

    let mut executor_id = doc.as_ref().and_then(|d| d.executor_id.clone());
    let mut workspace_root = doc.as_ref().and_then(|d| d.workspace_root.clone());

    if executor_id.is_none() || workspace_root.is_none() {
        if let Some(hello) = live_hello {
            executor_id = Some(hello.executor_id.clone());
            workspace_root = Some(hello.workspace_root.clone());
        } else if let Ok(Ok(hello)) =
            tokio::time::timeout(Duration::from_millis(400), client.hello()).await
        {
            executor_id = Some(hello.executor_id);
            workspace_root = Some(hello.workspace_root);
        }
    }

    ProjectExecutorView {
        mode,
        host_id,
        endpoint,
        executor_id,
        workspace_root,
    }
}

impl C1CoreDaemon {
    async fn persist_browser_tab_meta(&self, slot: &SlotHandle, tab: BrowserTabView) {
        if slot.read_only {
            return;
        }
        let bg = background_context();
        let _ = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let tab = tab.clone();
                    async move {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let mut doc = tx
                            .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        doc.attached_profiles.insert(tab.profile_id.clone());
                        for existing in doc.tabs.values_mut() {
                            if existing.profile_id == tab.profile_id {
                                existing.active = false;
                            }
                        }
                        doc.tabs
                            .insert(format!("{}:{}", tab.profile_id, tab.tab_id), tab);
                        doc.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await;
        self.note_mutation();
    }

    async fn maybe_persist_captured_login(
        &self,
        captured: Option<CapturedBrowserLogin>,
    ) -> Result<Option<String>, String> {
        let Some(mut cap) = captured else {
            return Ok(None);
        };
        let prof = if cap.profile_id.trim().is_empty() {
            "default".to_owned()
        } else {
            cap.profile_id.trim().to_owned()
        };
        let orig = match canonical_vault_origin(&cap.origin) {
            Ok(o) => o,
            Err(err) => {
                cap.zeroize();
                return Err(format!("Skipped auto-save for ineligible origin: {err}"));
            }
        };
        if let Ok((Some(meta), _)) = self
            .inner
            .profile
            .get_browser_login_meta(&prof, &orig)
            .await
            && meta.auto_save_disabled
        {
            cap.zeroize();
            return Ok(None);
        }

        let existing_totp = self
            .inner
            .browser_vault
            .get_credential(&prof, &orig)
            .await
            .ok()
            .flatten()
            .and_then(|c| c.totp_secret.clone());
        let has_totp = existing_totp
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let hint = mask_username_hint(&cap.username);
        let now_ms = now_unix_ms();
        let cred = BrowserWebsiteCredential {
            profile_id: prof.clone(),
            origin: orig.clone(),
            username: cap.username.clone(),
            password: cap.password.clone(),
            totp_secret: existing_totp,
            updated_at_ms: now_ms,
        };
        cap.zeroize();

        if let Err(err) = self.inner.browser_vault.set_credential(cred).await {
            return Err(format!(
                "Login succeeded for {orig}, but saving to C1 Keychain failed: {err}"
            ));
        }
        if let Err(err) = self
            .inner
            .profile
            .upsert_browser_login_meta(UpsertBrowserLoginMetaInput {
                profile_id: prof,
                origin: orig.clone(),
                username_hint: hint,
                has_totp,
                auto_save_disabled: false,
                has_saved_credential: true,
                updated_at_ms: Some(now_ms),
            })
            .await
        {
            return Err(format!(
                "Saved login to C1 Keychain for {orig}, but updating profile index failed: {err}"
            ));
        }
        self.note_mutation();
        Ok(Some(orig))
    }

    async fn rpc_browser_navigate(
        &self,
        project_id: String,
        profile_id: Option<String>,
        tab_id: Option<String>,
        url: String,
        new_tab: bool,
        allow_private_network: bool,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let prof = profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        let trimmed = url.trim();
        let normalized_url = if matches!(trimmed, "__back" | "__forward" | "__reload" | "about:blank")
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
        {
            trimmed.to_owned()
        } else if trimmed.starts_with("localhost") || trimmed.starts_with("127.0.0.1") {
            format!("http://{trimmed}")
        } else {
            format!("https://{trimmed}")
        };
        let auto_private = allow_private_network
            || normalized_url.starts_with("http://localhost")
            || normalized_url.starts_with("http://127.0.0.1");

        let exec = slot.exec_client();
        let epoch = slot.current_epoch();
        let nav_res = exec
            .browser_op(BrowserOpParams {
                project_id: project_id.clone(),
                epoch,
                idempotency_key: format!("ui-nav-{}", Uuid::now_v7().simple()),
                request: BrowserOpRequest::Navigate {
                    profile_id: prof.clone(),
                    tab_id: tab_id.filter(|s| !s.trim().is_empty()),
                    url: normalized_url,
                    mode: BrowserReadMode::Axtree,
                    section: None,
                    focus: None,
                    since_last: false,
                    allow_private_network: auto_private,
                    allowed_origins: Vec::new(),
                    blocked_origins: Vec::new(),
                    new_tab,
                    operator_initiated: true,
                },
                expected_hello: None,
            })
            .await;

        let (_, page_resp) = match nav_res {
            Ok(pair) => pair,
            Err(err) => return error_resp(err.code, err.message),
        };

        let resolved_tab_id = match &page_resp {
            BrowserOpResponse::Page {
                profile_id: p,
                tab_id: t,
                url: u,
                title,
                snapshot_epoch,
                handoff_active,
                handoff_reason,
                ..
            } => {
                self.persist_browser_tab_meta(
                    &slot,
                    BrowserTabView {
                        tab_id: t.clone(),
                        profile_id: p.clone(),
                        url: u.clone(),
                        title: title.clone(),
                        active: true,
                        handoff_active: *handoff_active,
                        handoff_reason: handoff_reason.clone(),
                        snapshot_epoch: *snapshot_epoch,
                    },
                )
                .await;
                t.clone()
            }
            _ => String::new(),
        };

        self.rpc_browser_poll_frame(project_id, Some(prof), Some(resolved_tab_id))
            .await
    }

    async fn rpc_browser_select_tab(
        &self,
        project_id: String,
        profile_id: String,
        tab_id: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let prof = if profile_id.trim().is_empty() {
            "default".to_owned()
        } else {
            profile_id.trim().to_owned()
        };
        match slot
            .exec_client()
            .browser_op(BrowserOpParams {
                project_id: project_id.clone(),
                epoch: slot.current_epoch(),
                idempotency_key: format!("ui-sel-{}", Uuid::now_v7().simple()),
                request: BrowserOpRequest::SelectTab {
                    profile_id: prof.clone(),
                    tab_id: tab_id.clone(),
                },
                expected_hello: None,
            })
            .await
        {
            Ok((_, BrowserOpResponse::Tabs { tabs, .. })) => {
                let bg = background_context();
                let _ = slot
                    .harness
                    .session()
                    .commit(
                        move |tx| {
                            let tabs = tabs.clone();
                            let prof = prof.clone();
                            async move {
                                if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                                    tx.create_root_conversation().await?;
                                }
                                let mut doc = tx
                                    .conversation_doc(
                                        c1_browser_sessions_doc(),
                                        ROOT_CONVERSATION_ID,
                                    )
                                    .await?;
                                doc.tabs.retain(|_, v| v.profile_id != prof);
                                for t in tabs {
                                    doc.tabs
                                        .insert(format!("{}:{}", t.profile_id, t.tab_id), t);
                                }
                                doc.flush()?;
                                Ok(())
                            }
                        },
                        &bg,
                    )
                    .await;
                self.note_mutation();
                C1Response::Ok { data: None }
            }
            Ok(_) => C1Response::Ok { data: None },
            Err(err) => error_resp(err.code, err.message),
        }
    }

    async fn rpc_browser_close_tab(
        &self,
        project_id: String,
        profile_id: String,
        tab_id: String,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let prof = if profile_id.trim().is_empty() {
            "default".to_owned()
        } else {
            profile_id.trim().to_owned()
        };
        match slot
            .exec_client()
            .browser_op(BrowserOpParams {
                project_id: project_id.clone(),
                epoch: slot.current_epoch(),
                idempotency_key: format!("ui-close-{}", Uuid::now_v7().simple()),
                request: BrowserOpRequest::CloseTab {
                    profile_id: prof.clone(),
                    tab_id: tab_id.clone(),
                },
                expected_hello: None,
            })
            .await
        {
            Ok((_, BrowserOpResponse::Tabs { tabs, .. })) => {
                let bg = background_context();
                let _ = slot
                    .harness
                    .session()
                    .commit(
                        move |tx| {
                            let tabs = tabs.clone();
                            let prof = prof.clone();
                            async move {
                                if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                                    tx.create_root_conversation().await?;
                                }
                                let mut doc = tx
                                    .conversation_doc(
                                        c1_browser_sessions_doc(),
                                        ROOT_CONVERSATION_ID,
                                    )
                                    .await?;
                                doc.tabs.retain(|_, v| v.profile_id != prof);
                                for t in tabs {
                                    doc.tabs
                                        .insert(format!("{}:{}", t.profile_id, t.tab_id), t);
                                }
                                doc.flush()?;
                                Ok(())
                            }
                        },
                        &bg,
                    )
                    .await;
                self.note_mutation();
                C1Response::Ok { data: None }
            }
            Ok(_) => C1Response::Ok { data: None },
            Err(err) => error_resp(err.code, err.message),
        }
    }

    async fn rpc_browser_set_handoff(
        &self,
        project_id: String,
        profile_id: String,
        tab_id: Option<String>,
        active: bool,
        handoff_id: Option<String>,
        note: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let prof = if profile_id.trim().is_empty() {
            "default".to_owned()
        } else {
            profile_id.trim().to_owned()
        };
        let bg = background_context();
        let exec = slot.exec_client();
        let epoch = slot.current_epoch();

        if !active {
            // Check if there is an active parked or manual handoff to resolve!
            let sessions = slot
                .harness
                .session()
                .snapshot_conversation(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID, &bg)
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
            let target_hid = handoff_id
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    sessions
                        .is_tab_locked_by_handoff(
                            &prof,
                            tab_id.as_deref().filter(|s| !s.trim().is_empty()),
                        )
                        .map(|h| h.handoff_id.clone())
                });
            if let Some(hid) = target_hid {
                let (resolved_handoff, captured_login) = match resolve_browser_handoff(
                    &slot.harness,
                    &exec,
                    &project_id,
                    epoch,
                    &hid,
                    note.as_deref().unwrap_or(""),
                    &bg,
                )
                .await
                {
                    Ok(pair) => pair,
                    Err(err) => return error_resp("handoff_error", err),
                };
                let (saved_from_release, warn_from_release) =
                    match self.maybe_persist_captured_login(captured_login).await {
                        Ok(origin) => (origin, None),
                        Err(w) => (None, Some(w)),
                    };
                let resolved_origin = canonical_vault_origin(&resolved_handoff.url).ok();
                self.wake_sibling_handoffs(
                    &project_id,
                    &resolved_handoff.profile_id,
                    resolved_origin.as_deref(),
                    resolved_handoff.snapshot_epoch_after().unwrap_or(1),
                )
                .await;
                self.note_mutation();
                let mut frame_resp = self
                    .rpc_browser_poll_frame(project_id, Some(prof), tab_id)
                    .await;
                if let C1Response::BrowserFrameOk {
                    ref mut saved_login_origin,
                    ref mut vault_warning,
                    ..
                } = frame_resp
                {
                    if saved_login_origin.is_none() {
                        *saved_login_origin = saved_from_release;
                    }
                    if vault_warning.is_none() {
                        *vault_warning = warn_from_release;
                    }
                }
                return frame_resp;
            }
        }

        // Operator-initiated Step In (or direct SetHandoff toggle)
        let reason_str = note
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Operator Step-In".to_owned());
        match exec
            .browser_op(BrowserOpParams {
                project_id: project_id.clone(),
                epoch,
                idempotency_key: format!("ui-handoff-{}", Uuid::now_v7().simple()),
                request: BrowserOpRequest::SetHandoff {
                    profile_id: prof.clone(),
                    tab_id: tab_id.clone().filter(|s| !s.trim().is_empty()),
                    active,
                    reason: active.then_some(reason_str.clone()),
                },
                expected_hello: None,
            })
            .await
        {
            Ok((_, BrowserOpResponse::HandoffState {
                profile_id: p,
                tab_id: t,
                url,
                title,
                handoff_active,
                handoff_reason,
                snapshot_epoch,
                frame_jpeg_base64,
                frame_width,
                frame_height,
                captured_login,
            })) => {
                let (saved_login_origin, vault_warning) =
                    match self.maybe_persist_captured_login(captured_login).await {
                        Ok(origin) => (origin, None),
                        Err(w) => (None, Some(w)),
                    };
                if !handoff_active {
                    let resolved_origin = canonical_vault_origin(&url).ok();
                    self.wake_sibling_handoffs(
                        &project_id,
                        &p,
                        resolved_origin.as_deref(),
                        snapshot_epoch,
                    )
                    .await;
                }
                let p_clone = p.clone();
                let t_clone = t.clone();
                let u_clone = url.clone();
                let title_clone = title.clone();
                let hr_clone = handoff_reason.clone();
                let now_ms = now_unix_ms();
                let _ = slot
                    .harness
                    .session()
                    .commit(
                        move |tx| {
                            let p = p_clone.clone();
                            let t = t_clone.clone();
                            let u = u_clone.clone();
                            let title = title_clone.clone();
                            let hr = hr_clone.clone();
                            let reason_str = reason_str.clone();
                            async move {
                                if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                                    tx.create_root_conversation().await?;
                                }
                                let mut doc = tx
                                    .conversation_doc(
                                        c1_browser_sessions_doc(),
                                        ROOT_CONVERSATION_ID,
                                    )
                                    .await?;
                                doc.attached_profiles.insert(p.clone());
                                let tab_key = format!("{p}:{t}");
                                let manual_hid = format!("manual:{tab_key}");
                                if handoff_active {
                                    apply_start_browser_handoff(
                                        &mut doc,
                                        StoredBrowserHandoff {
                                            handoff_id: manual_hid,
                                            origin: BrowserHandoffOrigin::Manual,
                                            profile_id: p,
                                            tab_id: t,
                                            url: u,
                                            reason: reason_str,
                                            phase: BrowserHandoffPhase::Pending,
                                            created_at_ms: now_ms,
                                        },
                                        title,
                                        snapshot_epoch,
                                    );
                                } else if doc.active_handoffs.contains_key(&manual_hid) {
                                    let _ = apply_resolve_browser_handoff(
                                        &mut doc,
                                        &manual_hid,
                                        Some(&u),
                                        snapshot_epoch,
                                        now_ms,
                                    );
                                } else {
                                    doc.tabs.insert(
                                        tab_key,
                                        BrowserTabView {
                                            tab_id: t,
                                            profile_id: p,
                                            url: u,
                                            title,
                                            active: true,
                                            handoff_active: false,
                                            handoff_reason: hr,
                                            snapshot_epoch,
                                        },
                                    );
                                }
                                doc.flush()?;
                                Ok(())
                            }
                        },
                        &bg,
                    )
                    .await;
                self.note_mutation();
                C1Response::BrowserFrameOk {
                    profile_id: p,
                    tab_id: t,
                    url,
                    title,
                    handoff_active,
                    handoff_reason,
                    snapshot_epoch,
                    frame_data_url: frame_jpeg_base64
                        .map(|b64| format!("data:image/jpeg;base64,{b64}")),
                    frame_width,
                    frame_height,
                    saved_login_origin,
                    vault_warning,
                }
            }
            Ok(_) => error_resp("protocol_error", "Unexpected browser handoff response"),
            Err(err) => error_resp(err.code, err.message),
        }
    }

    async fn rpc_browser_poll_frame(
        &self,
        project_id: String,
        profile_id: Option<String>,
        tab_id: Option<String>,
    ) -> C1Response {
        let slot = match self.ensure_slot_open(&project_id, None, None, false).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let prof = profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        match slot
            .exec_client()
            .browser_op(BrowserOpParams {
                project_id: project_id.clone(),
                epoch: slot.current_epoch(),
                idempotency_key: format!("ui-frame-{}", Uuid::now_v7().simple()),
                request: BrowserOpRequest::ScreencastPoll {
                    profile_id: prof,
                    tab_id: tab_id.filter(|s| !s.trim().is_empty()),
                    max_width: Some(1280),
                    max_height: Some(800),
                },
                expected_hello: None,
            })
            .await
        {
            Ok((_, BrowserOpResponse::HandoffState {
                profile_id,
                tab_id,
                url,
                title,
                handoff_active,
                handoff_reason,
                snapshot_epoch,
                frame_jpeg_base64,
                frame_width,
                frame_height,
                captured_login,
            })) => {
                let (saved_login_origin, vault_warning) =
                    match self.maybe_persist_captured_login(captured_login).await {
                        Ok(origin) => (origin, None),
                        Err(w) => (None, Some(w)),
                    };
                C1Response::BrowserFrameOk {
                    profile_id,
                    tab_id,
                    url,
                    title,
                    handoff_active,
                    handoff_reason,
                    snapshot_epoch,
                    frame_data_url: frame_jpeg_base64
                        .map(|b64| format!("data:image/jpeg;base64,{b64}")),
                    frame_width,
                    frame_height,
                    saved_login_origin,
                    vault_warning,
                }
            }
            Ok(_) => error_resp("protocol_error", "Unexpected screencast poll response"),
            Err(err) => error_resp(err.code, err.message),
        }
    }

    async fn rpc_browser_dispatch_input(
        &self,
        project_id: String,
        profile_id: Option<String>,
        tab_id: Option<String>,
        input: BrowserTrustedInput,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let prof = profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        match slot
            .exec_client()
            .browser_op(BrowserOpParams {
                project_id: project_id.clone(),
                epoch: slot.current_epoch(),
                idempotency_key: format!("ui-inp-{}", Uuid::now_v7().simple()),
                request: BrowserOpRequest::DispatchInput {
                    profile_id: prof,
                    tab_id: tab_id.filter(|s| !s.trim().is_empty()),
                    input,
                },
                expected_hello: None,
            })
            .await
        {
            Ok((_, BrowserOpResponse::HandoffState {
                profile_id,
                tab_id,
                url,
                title,
                handoff_active,
                handoff_reason,
                snapshot_epoch,
                frame_jpeg_base64,
                frame_width,
                frame_height,
                captured_login,
            })) => {
                let (saved_login_origin, vault_warning) =
                    match self.maybe_persist_captured_login(captured_login).await {
                        Ok(origin) => (origin, None),
                        Err(w) => (None, Some(w)),
                    };
                self.persist_browser_tab_meta(
                    &slot,
                    BrowserTabView {
                        tab_id: tab_id.clone(),
                        profile_id: profile_id.clone(),
                        url: url.clone(),
                        title: title.clone(),
                        active: true,
                        handoff_active,
                        handoff_reason: handoff_reason.clone(),
                        snapshot_epoch,
                    },
                )
                .await;
                C1Response::BrowserFrameOk {
                    profile_id,
                    tab_id,
                    url,
                    title,
                    handoff_active,
                    handoff_reason,
                    snapshot_epoch,
                    frame_data_url: frame_jpeg_base64
                        .map(|b64| format!("data:image/jpeg;base64,{b64}")),
                    frame_width,
                    frame_height,
                    saved_login_origin,
                    vault_warning,
                }
            }
            Ok(_) => error_resp("protocol_error", "Unexpected browser input response"),
            Err(err) => error_resp(err.code, err.message),
        }
    }

    async fn rpc_browser_logins_list(&self, profile_id: Option<String>) -> C1Response {
        let filter = profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match self.inner.profile.list_browser_logins(filter, true).await {
            Ok(logins) => C1Response::BrowserLoginsListOk { logins },
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_browser_login_delete(
        &self,
        profile_id: String,
        origin: String,
        disable_auto_save: bool,
    ) -> C1Response {
        let prof = if profile_id.trim().is_empty() {
            "default".to_owned()
        } else {
            profile_id.trim().to_owned()
        };
        let orig = match canonical_vault_origin(&origin) {
            Ok(o) => o,
            Err(e) => return error_resp("invalid_origin", e),
        };
        if let Err(err) = self.inner.browser_vault.delete_credential(&prof, &orig).await {
            return error_resp(
                "vault_error",
                format!("Failed removing website credential from C1 Keychain: {err}"),
            );
        }
        match self
            .inner
            .profile
            .delete_browser_login_meta(&prof, &orig, disable_auto_save)
            .await
        {
            Ok(_) => {
                self.note_mutation();
                C1Response::Ok { data: None }
            }
            Err(e) => error_resp("profile_error", e),
        }
    }

    async fn rpc_browser_login_set_totp(
        &self,
        profile_id: String,
        origin: String,
        totp_secret: Option<String>,
    ) -> C1Response {
        let prof = if profile_id.trim().is_empty() {
            "default".to_owned()
        } else {
            profile_id.trim().to_owned()
        };
        let orig = match canonical_vault_origin(&origin) {
            Ok(o) => o,
            Err(e) => return error_resp("invalid_origin", e),
        };
        let mut raw_secret = totp_secret.unwrap_or_default();
        let clean_totp = {
            let trimmed = raw_secret.trim();
            if trimmed.is_empty() {
                None
            } else {
                if let Err(err) = parse_totp_input(trimmed) {
                    raw_secret.zeroize();
                    return error_resp("invalid_totp", err);
                }
                Some(trimmed.to_owned())
            }
        };
        raw_secret.zeroize();

        let existing = match self.inner.browser_vault.get_credential(&prof, &orig).await {
            Ok(Some(c)) => c,
            Ok(None) => {
                return error_resp(
                    "credential_not_found",
                    format!(
                        "No saved login found in c1-keychain for ({prof}, {orig}); sign in once via Step In first."
                    ),
                );
            }
            Err(e) => return error_resp("vault_error", e),
        };

        let has_totp = clean_totp.is_some();
        let hint = mask_username_hint(&existing.username);
        let now_ms = now_unix_ms();
        let updated = BrowserWebsiteCredential {
            profile_id: prof.clone(),
            origin: orig.clone(),
            username: existing.username.clone(),
            password: existing.password.clone(),
            totp_secret: clean_totp,
            updated_at_ms: now_ms,
        };
        if let Err(e) = self.inner.browser_vault.set_credential(updated).await {
            return error_resp("vault_error", e);
        }
        if let Err(e) = self
            .inner
            .profile
            .upsert_browser_login_meta(UpsertBrowserLoginMetaInput {
                profile_id: prof,
                origin: orig,
                username_hint: hint,
                has_totp,
                auto_save_disabled: false,
                has_saved_credential: true,
                updated_at_ms: Some(now_ms),
            })
            .await
        {
            return error_resp("profile_error", e);
        }
        self.note_mutation();
        C1Response::Ok { data: None }
    }

    async fn rpc_browser_attach_profile(
        &self,
        project_id: String,
        profile_id: String,
        attached: bool,
    ) -> C1Response {
        let slot = match self.ensure_writable_slot(&project_id).await {
            Ok(s) => s,
            Err(resp) => return resp,
        };
        let prof = profile_id.trim().to_owned();
        if prof.is_empty() || !is_safe_id(&prof) {
            return error_resp("invalid_profile_id", format!("Invalid profileId: {prof}"));
        }
        let bg = background_context();
        if let Err(e) = slot
            .harness
            .session()
            .commit(
                move |tx| {
                    let prof = prof.clone();
                    async move {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let mut doc = tx
                            .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        if attached {
                            doc.attached_profiles.insert(prof);
                        } else {
                            doc.attached_profiles.remove(&prof);
                        }
                        doc.flush()?;
                        Ok(())
                    }
                },
                &bg,
            )
            .await
        {
            return error_resp("storage_error", e.to_string());
        }
        self.note_mutation();
        C1Response::Ok { data: None }
    }
}

#[cfg(test)]
mod work_attachment_tests {
    use super::*;

    #[test]
    fn validates_and_builds_multimodal_user_content_and_rejects_abuse() {
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
        let validated = validate_work_attachments(&[
            WorkAttachment {
                name: "notes.md".to_owned(),
                mime_type: "text/markdown".to_owned(),
                size_bytes: 5,
                text: Some("hello".to_owned()),
                data_base64: None,
            },
            WorkAttachment {
                name: "shot.png".to_owned(),
                mime_type: "image/png".to_owned(),
                size_bytes: 67,
                text: None,
                data_base64: Some(png_b64.to_owned()),
            },
        ])
        .unwrap();

        let content = build_work_user_content("Check this", &validated, "");
        assert!(matches!(content, UserContent::Blocks(_)));
        if let UserContent::Blocks(blocks) = content {
            assert_eq!(blocks.len(), 2);
            assert!(matches!(&blocks[0], UserContentBlock::Text(_)));
            if let UserContentBlock::Text(t) = &blocks[0] {
                assert!(t.text.contains("Check this"));
                assert!(
                    t.text
                        .contains("<attachment name=\"notes.md\" mime=\"text/markdown\">")
                );
                assert!(t.text.contains("hello"));
            }
            assert!(matches!(&blocks[1], UserContentBlock::Image(_)));
            if let UserContentBlock::Image(img) = &blocks[1] {
                assert_eq!(img.mime_type, "image/png");
                assert_eq!(img.data, png_b64);
            }
        }

        // Reject unsupported image MIME (SVG XSS vector).
        let svg_err = validate_work_attachments(&[WorkAttachment {
            name: "bad.svg".to_owned(),
            mime_type: "image/svg+xml".to_owned(),
            size_bytes: 10,
            text: None,
            data_base64: Some("PHN2Zz48L3N2Zz4=".to_owned()),
        }]);
        assert!(svg_err.is_err());

        // Reject > MAX_WORK_ATTACHMENTS.
        let too_many: Vec<WorkAttachment> = (0..=MAX_WORK_ATTACHMENTS)
            .map(|i| WorkAttachment {
                name: format!("f{i}.txt"),
                mime_type: "text/plain".to_owned(),
                size_bytes: 1,
                text: Some("a".to_owned()),
                data_base64: None,
            })
            .collect();
        assert!(validate_work_attachments(&too_many).is_err());
    }
}
