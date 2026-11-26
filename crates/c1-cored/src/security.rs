//! C1 Core authorization boundary: `ApprovalsDoc`, `C1PolicyRulesDoc`, `C1DraftDoc`, `C1JobsDoc`,
//! `ApprovalDecisionSignal`, Tier 1/2/3 risk & scope-digest classification, epoch policy matching,
//! `EscalationPolicy`, and `C1SecurityGate` (`rpi_durable::MandatoryToolGateway`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use c1_proto::core::{PendingApprovalView, PolicyRuleView};
use c1_proto::exec::{CapabilityDenied, CapabilityKind, SandboxTier};
use rpi_durable::{
    DocSpec, DocToken, DocumentForkPolicy, DurableError, Extension, GatewayCapabilityViolation,
    GatewayDecision, Harness, MandatoryToolGateway, ParkResolution, ROOT_CONVERSATION_ID,
    RegistryReader, SignalDefinition, SignalToken, TaskId, ToolGatewayContext,
    canonicalize_json_value, define_signal, latest_semantics,
};
use rpi_foundation::{Context, JsonObject, JsonValue};
use rpi_schema::{lit, obj, req, str_schema, union_of};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::exec_client::{ExecClient, parse_sandbox_tier};
use crate::shared::{BoxFuture, C1_JOBS_DOC_KIND};

pub const APPROVALS_DOC_KIND: &str = "c1.approvals";
pub const C1_POLICY_RULES_DOC_KIND: &str = "c1.policy_rules";
pub const C1_DRAFT_DOC_KIND: &str = "c1.draft";
pub const APPROVAL_DECISION_SIGNAL_NAME: &str = "c1.approval.decision";

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDecisionPayload {
    pub decision: String,
    pub scope_digest: String,
}

pub fn approval_decision_signal() -> &'static SignalToken<ApprovalDecisionPayload> {
    static SIG: OnceLock<Option<SignalToken<ApprovalDecisionPayload>>> = OnceLock::new();
    let opt = SIG.get_or_init(|| {
        let schema = obj([
            (
                "decision",
                req(union_of(vec![lit("approve"), lit("deny"), lit("rebind")])),
            ),
            ("scopeDigest", req(str_schema())),
        ]);
        define_signal(SignalDefinition {
            name: APPROVAL_DECISION_SIGNAL_NAME.to_owned(),
            version: 1,
            schema,
            migrate: None,
        })
        .ok()
    });
    match opt {
        Some(tok) => tok,
        None => loop {
            std::hint::spin_loop();
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeKind {
    WorkspaceWriteFiles,
    ExecWorkspaceWrite,
    McpServerWrite,
}

impl PolicyScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceWriteFiles => "workspace_write_files",
            Self::ExecWorkspaceWrite => "exec_workspace_write",
            Self::McpServerWrite => "mcp_server_write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantSource {
    Explicit,
    PolicyRule,
}

impl ApprovalGrantSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::PolicyRule => "policy_rule",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredApprovalEntry {
    pub call_id: String,
    pub task_id: String,
    pub raw_task_id: TaskId,
    pub tool_name: String,
    pub args: JsonValue,
    pub scope_digest: String,
    pub epoch: u64,
    pub status: String,
    pub tier: u8,
    #[serde(default)]
    pub sandbox: Option<SandboxTier>,
    pub allow_sensitive: bool,
    pub risk_reason: String,
    pub can_grant_epoch: bool,
    #[serde(default)]
    pub policy_scope_kind: Option<PolicyScopeKind>,
    pub grant_source: ApprovalGrantSource,
    #[serde(default)]
    pub policy_rule_id: Option<String>,
    pub executor_id: String,
    pub executor_generation: String,
    pub workspace_root: String,
    #[serde(default)]
    pub mcp_server_id: Option<String>,
    #[serde(default)]
    pub mcp_tool_name: Option<String>,
    #[serde(default)]
    pub mcp_config_digest: Option<String>,
    #[serde(default)]
    pub mcp_catalog_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_denied: Option<CapabilityDenied>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalsState {
    #[serde(default)]
    pub items: BTreeMap<String, StoredApprovalEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredPolicyRule {
    pub rule_id: String,
    pub project_id: String,
    pub epoch: u64,
    pub executor_id: String,
    pub executor_generation: String,
    pub workspace_root: String,
    pub scope_kind: PolicyScopeKind,
    #[serde(default)]
    pub mcp_server_id: Option<String>,
    #[serde(default)]
    pub mcp_config_digest: Option<String>,
    #[serde(default)]
    pub mcp_catalog_digest: Option<String>,
    pub created_at_ms: u64,
    #[serde(default)]
    pub revoked_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRulesState {
    #[serde(default)]
    pub items: BTreeMap<String, StoredPolicyRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DraftState {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredJobRecord {
    pub call_id: String,
    pub idempotency_key: String,
    pub job_id: String,
    pub executor_id: String,
    pub executor_generation: String,
    pub started_at_epoch: u64,
    pub cursor: u64,
    pub state: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub truncated: bool,
    pub approved_scope_digest: String,
    #[serde(default)]
    pub accumulated_output: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobsState {
    #[serde(default)]
    pub items: BTreeMap<String, StoredJobRecord>,
}

fn build_singleton_map_doc<T>(kind: &'static str) -> DocToken<T> {
    DocToken::from_spec(DocSpec {
        kind: kind.to_owned(),
        version: 1,
        semantics: latest_semantics(DocumentForkPolicy::Initial),
        is_family: false,
        initial: Arc::new(|_seed| {
            let mut root = JsonObject::new();
            root.insert("items".to_owned(), JsonValue::Object(JsonObject::new()));
            Ok(root)
        }),
        migrate: None,
        checkpoint_when: Arc::new(|_val, _ops, _info| false),
    })
}

pub fn approvals_doc() -> &'static DocToken<ApprovalsState> {
    static DOC: OnceLock<DocToken<ApprovalsState>> = OnceLock::new();
    DOC.get_or_init(|| build_singleton_map_doc(APPROVALS_DOC_KIND))
}

/// Durable project-scoped Tier-2 epoch policy rules stored strictly on `ROOT_CONVERSATION_ID`.
/// Never injected into `PromptSection`s so provider KV prefix caching stays byte-identical.
pub fn c1_policy_rules_doc() -> &'static DocToken<PolicyRulesState> {
    static DOC: OnceLock<DocToken<PolicyRulesState>> = OnceLock::new();
    DOC.get_or_init(|| build_singleton_map_doc(C1_POLICY_RULES_DOC_KIND))
}

pub fn c1_draft_doc() -> &'static DocToken<DraftState> {
    static DOC: OnceLock<DocToken<DraftState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: C1_DRAFT_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("text".to_owned(), JsonValue::String(String::new()));
                root.insert("updatedAtMs".to_owned(), JsonValue::from(0));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

pub fn c1_jobs_doc() -> &'static DocToken<JobsState> {
    static DOC: OnceLock<DocToken<JobsState>> = OnceLock::new();
    DOC.get_or_init(|| build_singleton_map_doc(C1_JOBS_DOC_KIND))
}

pub fn c1_security_doc_specs() -> Vec<DocSpec> {
    vec![
        approvals_doc().spec.clone(),
        c1_policy_rules_doc().spec.clone(),
        c1_draft_doc().spec.clone(),
        c1_jobs_doc().spec.clone(),
    ]
}

pub fn policy_rule_to_view(rule: &StoredPolicyRule) -> PolicyRuleView {
    PolicyRuleView {
        rule_id: rule.rule_id.clone(),
        scope_kind: rule.scope_kind.as_str().to_owned(),
        epoch: rule.epoch,
        executor_id: rule.executor_id.clone(),
        executor_generation: rule.executor_generation.clone(),
        workspace_root: rule.workspace_root.clone(),
        mcp_server_id: rule.mcp_server_id.clone(),
        mcp_catalog_digest: rule.mcp_catalog_digest.clone(),
        created_at_ms: rule.created_at_ms,
    }
}

pub fn stored_approval_to_view(entry: &StoredApprovalEntry) -> PendingApprovalView {
    PendingApprovalView {
        call_id: entry.call_id.clone(),
        task_id: entry.task_id.clone(),
        tool_name: entry.tool_name.clone(),
        args: entry.args.clone(),
        scope_digest: entry.scope_digest.clone(),
        epoch: entry.epoch,
        status: entry.status.clone(),
        tier: entry.tier,
        sandbox: entry.sandbox.map(|s| s.as_str().to_owned()),
        allow_sensitive: entry.allow_sensitive,
        risk_reason: Some(entry.risk_reason.clone()),
        can_grant_epoch: entry.can_grant_epoch,
        grant_source: Some(entry.grant_source.as_str().to_owned()),
        policy_scope_kind: entry.policy_scope_kind.map(|k| k.as_str().to_owned()),
        mcp_server_id: entry.mcp_server_id.clone(),
        mcp_tool_name: entry.mcp_tool_name.clone(),
        capability_denied: entry.capability_denied.clone(),
    }
}

#[derive(Debug, Clone)]
pub struct PolicyMatchContext<'a> {
    pub project_id: &'a str,
    pub epoch: u64,
    pub executor_id: &'a str,
    pub executor_generation: &'a str,
    pub workspace_root: &'a str,
    pub scope_kind: PolicyScopeKind,
    pub mcp_server_id: Option<&'a str>,
    pub mcp_config_digest: Option<&'a str>,
    pub mcp_catalog_digest: Option<&'a str>,
}

pub fn policy_rule_matches_context(rule: &StoredPolicyRule, ctx: &PolicyMatchContext<'_>) -> bool {
    if rule.revoked_at_ms.is_some()
        || rule.project_id != ctx.project_id
        || rule.epoch != ctx.epoch
        || rule.executor_id != ctx.executor_id
        || rule.executor_generation != ctx.executor_generation
        || rule.workspace_root != ctx.workspace_root
        || rule.scope_kind != ctx.scope_kind
    {
        return false;
    }
    if ctx.scope_kind == PolicyScopeKind::McpServerWrite {
        return ctx.mcp_server_id.is_some()
            && ctx.mcp_config_digest.is_some()
            && ctx.mcp_catalog_digest.is_some()
            && rule.mcp_server_id.as_deref() == ctx.mcp_server_id
            && rule.mcp_config_digest.as_deref() == ctx.mcp_config_digest
            && rule.mcp_catalog_digest.as_deref() == ctx.mcp_catalog_digest;
    }
    true
}

#[derive(Debug, Clone)]
pub struct ScopeDigestParams<'a> {
    pub project_id: &'a str,
    pub epoch: u64,
    pub executor_id: &'a str,
    pub executor_generation: &'a str,
    pub workspace_root: &'a str,
    pub task_id: &'a str,
    pub call_id: &'a str,
    pub tool_name: &'a str,
    pub args: &'a JsonValue,
    pub allow_sensitive: bool,
    pub mcp_server_id: Option<&'a str>,
    pub mcp_config_digest: Option<&'a str>,
    pub mcp_catalog_digest: Option<&'a str>,
}

pub fn compute_scope_digest(params: &ScopeDigestParams<'_>) -> String {
    let mut obj = JsonObject::new();
    obj.insert(
        "v".to_owned(),
        JsonValue::String("c1.approval/1".to_owned()),
    );
    obj.insert(
        "projectId".to_owned(),
        JsonValue::String(params.project_id.to_owned()),
    );
    obj.insert("epoch".to_owned(), JsonValue::from(params.epoch));
    obj.insert(
        "executorId".to_owned(),
        JsonValue::String(params.executor_id.to_owned()),
    );
    obj.insert(
        "executorGeneration".to_owned(),
        JsonValue::String(params.executor_generation.to_owned()),
    );
    obj.insert(
        "workspaceRoot".to_owned(),
        JsonValue::String(params.workspace_root.to_owned()),
    );
    obj.insert(
        "taskId".to_owned(),
        JsonValue::String(params.task_id.to_owned()),
    );
    obj.insert(
        "callId".to_owned(),
        JsonValue::String(params.call_id.to_owned()),
    );
    obj.insert(
        "toolName".to_owned(),
        JsonValue::String(params.tool_name.to_owned()),
    );
    obj.insert("args".to_owned(), params.args.clone());
    obj.insert(
        "allowSensitive".to_owned(),
        JsonValue::Bool(params.allow_sensitive),
    );
    if let Some(sid) = params.mcp_server_id {
        obj.insert("mcpServerId".to_owned(), JsonValue::String(sid.to_owned()));
    }
    if let Some(cfg) = params.mcp_config_digest {
        obj.insert(
            "mcpConfigDigest".to_owned(),
            JsonValue::String(cfg.to_owned()),
        );
    }
    if let Some(cat) = params.mcp_catalog_digest {
        obj.insert(
            "mcpCatalogDigest".to_owned(),
            JsonValue::String(cat.to_owned()),
        );
    }

    let canonical = canonicalize_json_value(&JsonValue::Object(obj));
    let raw = serde_json::to_string(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

// ─── Secret-Segment Floor & Command Risk Classification ───────────────────

const SECRET_CONFIG_EXTENSIONS: &[&str] = &[
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".conf",
    ".txt",
    ".xml",
    ".properties",
];

pub fn is_sensitive_segment(raw_seg: &str) -> bool {
    let seg = raw_seg.trim().to_ascii_lowercase();
    if seg.is_empty() || seg == "." {
        return false;
    }
    if seg == ".env" || seg.starts_with(".env.") || seg == ".envrc" || seg.ends_with(".env") {
        return true;
    }
    if seg.ends_with(".pem")
        || seg.ends_with(".key")
        || seg.ends_with(".p12")
        || seg.ends_with(".pfx")
    {
        return true;
    }
    if matches!(seg.as_str(), ".npmrc" | ".netrc" | ".pypirc") {
        return true;
    }
    if seg == ".ssh"
        || seg == ".secrets"
        || seg.starts_with("id_rsa")
        || seg.starts_with("id_ed25519")
    {
        return true;
    }
    if seg == "credentials" || seg == "secrets" {
        return true;
    }
    if (seg.contains("credentials") || seg.contains("secret"))
        && SECRET_CONFIG_EXTENSIONS
            .iter()
            .any(|ext| seg.ends_with(ext))
    {
        return true;
    }
    false
}

pub fn normalize_workspace_relative_segments(
    requested: &str,
    workspace_root: Option<&str>,
) -> Option<Vec<String>> {
    let mut target = requested.replace('\\', "/");
    if target.starts_with('/') {
        let root = workspace_root?;
        let norm_root = root.replace('\\', "/").trim_end_matches('/').to_owned();
        if target == norm_root {
            target.clear();
        } else {
            target = target.strip_prefix(&format!("{norm_root}/"))?.to_owned();
        }
    }
    let mut segments = Vec::new();
    for part in target.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        segments.push(part.to_owned());
    }
    Some(segments)
}

pub fn is_sensitive_workspace_path(requested: &str, workspace_root: Option<&str>) -> bool {
    if let Some(segments) = normalize_workspace_relative_segments(requested, workspace_root) {
        return segments.iter().any(|s| is_sensitive_segment(s));
    }
    requested.split(['/', '\\']).any(is_sensitive_segment)
}

pub fn is_sensitive_file_pattern(pattern: &str) -> bool {
    for raw_seg in pattern.split(['/', '\\']) {
        let seg = raw_seg.trim().to_ascii_lowercase();
        if seg.is_empty() || seg == "." || seg == "*" {
            continue;
        }
        if is_sensitive_segment(&seg) {
            return true;
        }
        if seg == ".env*" || seg.starts_with(".env*") || seg == ".env?" {
            return true;
        }
    }
    false
}

fn secret_ref_regexes() -> &'static [Regex] {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        [
            r#"(?i)(?:^|[\s"'`=:/\\<({;,|])(\.env(?:\.[^\s"'`]+|rc)?|[^\s"'`/\\<({;,|]+\.env)(?:$|[\s"'`:/\\;|&)}>])"#,
            r#"(?i)(?:^|[\s"'`=:/\\<({;,|])(\.npmrc|\.netrc|\.pypirc|\.ssh|\.secrets|id_rsa[^\s"'`/\\]*|id_ed25519[^\s"'`/\\]*)(?:$|[\s"'`:/\\;|&)}>])"#,
            r#"(?i)(?:^|[\s"'`=:/\\<({;,|])(credentials|secrets)(?:$|[\s"'`:/\\;|&)}>])"#,
            r#"(?i)\.(?:pem|key|p12|pfx)(?:$|[\s"'`:/\\;|&)}>])"#,
            r#"(?i)(?:~|\$\{?HOME\}?)/\.(?:ssh|aws|gnupg|kube|config/c1|local/share/c1)"#,
            r#"(?i)Library/Keychains|Application Support/c1|c1-keychain|C1_EXECD_SECRET|C1_WEB_PAIR_TOKEN"#,
            r#"(?i)(?:credentials|secret)[^\s"'`/\\]*\.(?:json|yaml|yml|toml|ini|conf|txt|xml|properties)(?:$|[\s"'`:/\\;|&)}>])"#,
        ]
        .into_iter()
        .filter_map(|pat| Regex::new(pat).ok())
        .collect()
    })
}

fn destructive_command_regexes() -> &'static [Regex] {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        [
            r#"(?i)\brm\s+[^\n;|&]*-(?:[a-zA-Z]*r[a-zA-Z]*\b|-recursive\b)"#,
            r#"(?i)\bgit\s+(?:-[^\n;|&]*\s+)?push\s+[^\n;|&]*(?:--force|-f\b|--force-with-lease)"#,
            r#"(?i)\bgit\s+(?:-[^\n;|&]*\s+)?reset\s+--hard\b"#,
            r#"(?i)\bgit\s+(?:-[^\n;|&]*\s+)?clean\s+[^\n;|&]*-[a-zA-Z]*f"#,
            r#"(?i)\bgit\s+(?:-[^\n;|&]*\s+)?checkout\s+--\s+\."#,
            r#"\bgit\s+(?:-[^\n;|&]*\s+)?branch\s+-D\b"#,
            r#"(?i)\b(?:mv|rm)\s+[^\n;|&]*\.git(?:$|[\s/;"'`|&)])"#,
            r#"\b(?:sudo|su)\b"#,
            r#"(?i)\b(?:chmod\s+-[a-zA-Z]*R|chown|mkfs(?:\.[a-z0-9]+)?|dd\s+if=|shutdown|reboot|killall|pkill)\b"#,
            r#"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh)\b"#,
            r#"(?i)\.git/(?:hooks|config(?:\.worktree)?)\b"#,
            r#":\(\)\s*\{"#,
        ]
        .into_iter()
        .filter_map(|pat| Regex::new(pat).ok())
        .collect()
    })
}

pub fn command_references_secrets(command: &str) -> bool {
    secret_ref_regexes().iter().any(|re| re.is_match(command))
}

pub fn command_has_destructive_pattern(command: &str) -> bool {
    destructive_command_regexes()
        .iter()
        .any(|re| re.is_match(command))
}

fn is_git_internal_segments(segments: &[String]) -> bool {
    segments.iter().any(|seg| seg.eq_ignore_ascii_case(".git"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallClassification {
    pub tier: u8,
    pub sandbox: Option<SandboxTier>,
    pub allow_sensitive: bool,
    pub risk_reason: String,
    pub can_grant_epoch: bool,
    pub policy_scope_kind: Option<PolicyScopeKind>,
}

pub fn is_approval_exempt_tool(extension_name: Option<&str>, tool_name: &str) -> bool {
    match extension_name {
        Some("codemode") => tool_name == "codemode",
        Some("c1.mcp") | Some("pi.tool-search") => tool_name == "tool_search",
        Some("c1-os") => matches!(
            tool_name,
            "c1_memory_search" | "c1_memory_write" | "c1_ask_questions" | "c1_classify"
        ),
        None => matches!(
            tool_name,
            "codemode"
                | "tool_search"
                | "c1_memory_search"
                | "c1_memory_write"
                | "c1_ask_questions"
                | "c1_classify"
        ),
        Some(_) => false,
    }
}

pub fn classify_tool_call(
    tool_name: &str,
    args: &JsonValue,
    workspace_root: Option<&str>,
    extension_name: Option<&str>,
) -> ToolCallClassification {
    let rec = args.as_object();
    let raw_path = rec.and_then(|m| m.get("path")).and_then(JsonValue::as_str);
    let is_exec_extension = extension_name.is_none() || extension_name == Some("c1.exec");

    if is_exec_extension && matches!(tool_name, "fs_read" | "fs_list" | "fs_search") {
        if let Some(p) = raw_path {
            let Some(segments) = normalize_workspace_relative_segments(p, workspace_root) else {
                return ToolCallClassification {
                    tier: 3,
                    sandbox: None,
                    allow_sensitive: false,
                    risk_reason: "Path escapes workspace containment".to_owned(),
                    can_grant_epoch: false,
                    policy_scope_kind: None,
                };
            };
            if segments.iter().any(|s| is_sensitive_segment(s)) {
                return ToolCallClassification {
                    tier: 3,
                    sandbox: None,
                    allow_sensitive: true,
                    risk_reason: "Accesses sensitive secret/credential path".to_owned(),
                    can_grant_epoch: false,
                    policy_scope_kind: None,
                };
            }
        } else if tool_name == "fs_read" {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: false,
                risk_reason: "Missing file path for fs_read".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if let Some(file_pat) = rec
            .and_then(|m| m.get("filePattern"))
            .and_then(JsonValue::as_str)
            && is_sensitive_file_pattern(file_pat)
        {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: true,
                risk_reason: "Searches sensitive secret/credential file pattern".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        return ToolCallClassification {
            tier: 1,
            sandbox: None,
            allow_sensitive: false,
            risk_reason: "Read-only workspace inspection".to_owned(),
            can_grant_epoch: false,
            policy_scope_kind: None,
        };
    }

    if is_exec_extension && matches!(tool_name, "fs_edit" | "fs_write") {
        let Some(p) = raw_path else {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: false,
                risk_reason: "Missing target path for workspace file write".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        };
        let Some(segments) = normalize_workspace_relative_segments(p, workspace_root) else {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: false,
                risk_reason: "Path escapes workspace containment".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        };
        if is_git_internal_segments(&segments) {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: false,
                risk_reason: "Targets protected .git metadata".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }
        if segments.iter().any(|s| is_sensitive_segment(s)) {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: true,
                risk_reason: "Modifies sensitive secret/credential path".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }
        return ToolCallClassification {
            tier: 2,
            sandbox: None,
            allow_sensitive: false,
            risk_reason: "Modifies workspace files (outside secrets & .git)".to_owned(),
            can_grant_epoch: true,
            policy_scope_kind: Some(PolicyScopeKind::WorkspaceWriteFiles),
        };
    }

    if is_exec_extension && tool_name == "exec_job" {
        let raw_sandbox_val = rec.and_then(|m| m.get("sandbox"));
        let sandbox = match raw_sandbox_val {
            None | Some(JsonValue::Null) => Some(SandboxTier::WorkspaceWrite),
            Some(JsonValue::String(s)) => parse_sandbox_tier(Some(s)),
            Some(_) => None,
        };
        let allow_secrets = rec
            .and_then(|m| m.get("allowSecrets"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let command = rec
            .and_then(|m| m.get("command"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let raw_cwd = rec.and_then(|m| m.get("cwd")).and_then(JsonValue::as_str);

        let Some(tier_sbx) = sandbox else {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: false,
                risk_reason: format!("Unknown sandbox tier {raw_sandbox_val:?}"),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        };

        let cwd_segments = match raw_cwd {
            Some(cwd) => match normalize_workspace_relative_segments(cwd, workspace_root) {
                Some(segs) => Some(segs),
                None => {
                    return ToolCallClassification {
                        tier: 3,
                        sandbox: Some(tier_sbx),
                        allow_sensitive: false,
                        risk_reason: "Working directory escapes workspace containment".to_owned(),
                        can_grant_epoch: false,
                        policy_scope_kind: None,
                    };
                }
            },
            None => None,
        };

        if allow_secrets {
            let risk_reason = match tier_sbx {
                SandboxTier::Unsandboxed => {
                    "Unsandboxed command explicitly requesting workspace secret access (allowSecrets=true)"
                }
                SandboxTier::WorkspaceWriteNet => {
                    "Sandboxed command with outbound network AND workspace secret access (allowSecrets=true)"
                }
                _ => "Explicitly requests workspace secret file access (allowSecrets=true)",
            };
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: true,
                risk_reason: risk_reason.to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if tier_sbx == SandboxTier::Unsandboxed {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: "Runs without OS sandbox isolation (unsandboxed)".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if tier_sbx == SandboxTier::WorkspaceWriteNet {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: "Sandboxed command with outbound network access".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if let Some(ref segs) = cwd_segments
            && (is_git_internal_segments(segs) || segs.iter().any(|s| is_sensitive_segment(s)))
        {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: "Working directory targets protected or sensitive path".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if command_references_secrets(command) {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: "Command references sensitive secret/credential paths".to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if command_has_destructive_pattern(command) {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: "Contains potentially destructive or high-risk command pattern"
                    .to_owned(),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        let risk_reason = if tier_sbx == SandboxTier::ReadOnly {
            "Sandboxed read-only command (no writes, no network, no secrets)"
        } else {
            "Sandboxed workspace-write command (no network, no secrets)"
        };
        return ToolCallClassification {
            tier: 2,
            sandbox: Some(tier_sbx),
            allow_sensitive: false,
            risk_reason: risk_reason.to_owned(),
            can_grant_epoch: true,
            policy_scope_kind: Some(PolicyScopeKind::ExecWorkspaceWrite),
        };
    }

    let risk_reason = match tool_name {
        "c1_module_upsert" => "Administrative project module modification",
        "c1_inspect_project" => "Cross-project read-only inspection",
        _ => "Requires explicit per-call operator approval",
    };
    ToolCallClassification {
        tier: 3,
        sandbox: None,
        allow_sensitive: false,
        risk_reason: risk_reason.to_owned(),
        can_grant_epoch: false,
        policy_scope_kind: None,
    }
}

// ─── EscalationPolicy (`CapabilityDenied` -> Operator-Legible Views) ──────

pub fn capability_denied_to_gateway_violation(
    denied: &CapabilityDenied,
) -> GatewayCapabilityViolation {
    GatewayCapabilityViolation {
        kind: denied.kind.as_str().to_owned(),
        target: denied.target.clone(),
        reason: denied.reason.clone(),
        suggested_grant: denied.suggested_grant.clone(),
    }
}

#[derive(Debug, Clone)]
pub struct EscalationContext {
    pub call_id: String,
    pub task_id: String,
    pub tool_name: String,
    pub args: JsonValue,
    pub scope_digest: String,
    pub epoch: u64,
    pub sandbox: Option<SandboxTier>,
}

/// Converts executor/gateway `CapabilityDenied` violations into structured `GatewayCapabilityViolation`
/// and operator-legible `PendingApprovalView` items.
pub trait EscalationPolicy: Send + Sync {
    fn to_gateway_violation(&self, denied: &CapabilityDenied) -> GatewayCapabilityViolation {
        capability_denied_to_gateway_violation(denied)
    }

    fn format_operator_reason(&self, denied: &CapabilityDenied) -> String;

    fn to_pending_approval_view(
        &self,
        ctx: &EscalationContext,
        denied: &CapabilityDenied,
    ) -> PendingApprovalView;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultEscalationPolicy;

impl EscalationPolicy for DefaultEscalationPolicy {
    fn format_operator_reason(&self, denied: &CapabilityDenied) -> String {
        match denied.kind {
            CapabilityKind::SecretPath => format!(
                "Blocked access to sensitive workspace secret path '{}' ({})",
                denied.target, denied.reason
            ),
            CapabilityKind::FsRead => format!(
                "Blocked read outside permitted sandbox scope '{}' ({})",
                denied.target, denied.reason
            ),
            CapabilityKind::FsWrite => format!(
                "Blocked write outside permitted sandbox scope '{}' ({})",
                denied.target, denied.reason
            ),
            CapabilityKind::NetworkHost => format!(
                "Blocked outbound network connection to '{}' ({})",
                denied.target, denied.reason
            ),
            CapabilityKind::SecretHostMismatch => format!(
                "Refused credential transmission to unauthorized host '{}' ({})",
                denied.target, denied.reason
            ),
            CapabilityKind::EnvVar => format!(
                "Blocked ambient environment variable '{}' ({})",
                denied.target, denied.reason
            ),
            CapabilityKind::UnsandboxedExec => format!(
                "Blocked unsandboxed command execution '{}' ({})",
                denied.target, denied.reason
            ),
        }
    }

    fn to_pending_approval_view(
        &self,
        ctx: &EscalationContext,
        denied: &CapabilityDenied,
    ) -> PendingApprovalView {
        let is_sensitive = matches!(
            denied.kind,
            CapabilityKind::SecretPath | CapabilityKind::SecretHostMismatch
        );
        PendingApprovalView {
            call_id: ctx.call_id.clone(),
            task_id: ctx.task_id.clone(),
            tool_name: ctx.tool_name.clone(),
            args: ctx.args.clone(),
            scope_digest: ctx.scope_digest.clone(),
            epoch: ctx.epoch,
            status: "pending".to_owned(),
            tier: 3,
            sandbox: ctx.sandbox.map(|s| s.as_str().to_owned()),
            allow_sensitive: is_sensitive,
            risk_reason: Some(self.format_operator_reason(denied)),
            can_grant_epoch: false,
            grant_source: Some("explicit".to_owned()),
            policy_scope_kind: None,
            mcp_server_id: None,
            mcp_tool_name: None,
            capability_denied: Some(denied.clone()),
        }
    }
}

// ─── `SecurityPolicyContext` & `C1SecurityGate` (`MandatoryToolGateway`) ──

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutorIdentitySnapshot {
    pub executor_id: String,
    pub executor_generation: String,
    pub workspace_root: String,
}

#[derive(Debug, Clone)]
pub enum McpGateResolution {
    Denied {
        code: String,
        message: String,
        capability_denied: Option<CapabilityDenied>,
    },
    Resolved {
        effective_args: JsonValue,
        classification: ToolCallClassification,
        executor_identity: ExecutorIdentitySnapshot,
        mcp_server_id: String,
        mcp_tool_name: String,
        mcp_config_digest: String,
        mcp_catalog_digest: String,
    },
}

pub trait SecurityPolicyContext: Send + Sync + 'static {
    fn project_id(&self) -> &str;

    fn get_epoch(&self) -> u64;

    fn get_executor_identity(&self) -> BoxFuture<'_, Result<ExecutorIdentitySnapshot, String>>;

    fn resolve_mcp_invoke<'a>(
        &'a self,
        _raw_args: &'a JsonValue,
    ) -> Option<BoxFuture<'a, McpGateResolution>> {
        None
    }

    fn get_module_order(&self, _module_id: &str) -> usize {
        usize::MAX
    }
}

/// Ready-to-use `SecurityPolicyContext` backed by an `AtomicU64` epoch and live `ExecClient`.
#[derive(Clone)]
pub struct ExecClientSecurityPolicy {
    project_id: String,
    epoch: Arc<AtomicU64>,
    exec_client: ExecClient,
}

impl ExecClientSecurityPolicy {
    pub fn new(
        project_id: impl Into<String>,
        epoch: Arc<AtomicU64>,
        exec_client: ExecClient,
    ) -> Self {
        Self {
            project_id: project_id.into(),
            epoch,
            exec_client,
        }
    }

    pub fn epoch_handle(&self) -> &Arc<AtomicU64> {
        &self.epoch
    }
}

impl SecurityPolicyContext for ExecClientSecurityPolicy {
    fn project_id(&self) -> &str {
        &self.project_id
    }

    fn get_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn get_executor_identity(&self) -> BoxFuture<'_, Result<ExecutorIdentitySnapshot, String>> {
        Box::pin(async move {
            let hello = self.exec_client.hello().await.map_err(|e| e.to_string())?;
            Ok(ExecutorIdentitySnapshot {
                executor_id: hello.executor_id,
                executor_generation: hello.generation,
                workspace_root: hello.workspace_root,
            })
        })
    }
}

fn find_tool_extension_name(registry: Option<&RegistryReader>, tool_name: &str) -> Option<String> {
    let reg = registry?;
    let snap = reg.snapshot();
    for (ext_name, ext) in &snap.extensions {
        if ext.tools.iter().any(|t| t.name == tool_name) {
            return Some(ext_name.clone());
        }
    }
    None
}

/// Core-enforced `MandatoryToolGateway` gating every side-effecting tool invocation across
/// `Model`, `Direct`, and nested `Codemode` execution paths.
#[derive(Clone)]
pub struct C1SecurityGate {
    policy: Arc<dyn SecurityPolicyContext>,
    escalation: Arc<dyn EscalationPolicy>,
    registry: Option<RegistryReader>,
}

impl C1SecurityGate {
    pub fn new(policy: Arc<dyn SecurityPolicyContext>) -> Self {
        Self {
            policy,
            escalation: Arc::new(DefaultEscalationPolicy),
            registry: None,
        }
    }

    pub fn with_registry(mut self, registry: RegistryReader) -> Self {
        self.registry = Some(registry);
        self
    }

    pub fn with_escalation_policy(mut self, escalation: Arc<dyn EscalationPolicy>) -> Self {
        self.escalation = escalation;
        self
    }

    pub fn policy(&self) -> &Arc<dyn SecurityPolicyContext> {
        &self.policy
    }

    pub fn escalation(&self) -> &Arc<dyn EscalationPolicy> {
        &self.escalation
    }
}

impl MandatoryToolGateway for C1SecurityGate {
    fn authorize<'a>(
        &'a self,
        ctx: ToolGatewayContext,
    ) -> BoxFuture<'a, Result<GatewayDecision, DurableError>> {
        Box::pin(async move {
            if ctx.tool_name == "c1_module_upsert" && ctx.conversation_id != ROOT_CONVERSATION_ID {
                return Ok(GatewayDecision::Deny {
                    message: format!(
                        "C1 administrative tool {} is permitted only on the root conversation",
                        ctx.tool_name
                    ),
                    capability_violation: None,
                });
            }

            let ext_name = find_tool_extension_name(self.registry.as_ref(), &ctx.tool_name);
            if is_approval_exempt_tool(ext_name.as_deref(), &ctx.tool_name) {
                return Ok(GatewayDecision::Allow {
                    modified_args: None,
                });
            }

            // Allow seamless re-attachment to an already-approved detached job across Core restarts/moves.
            let existing_jobs = ctx
                .session
                .snapshot_conversation(c1_jobs_doc(), ctx.conversation_id, &ctx.context)
                .await?;
            if let Some(ref jobs_state) = existing_jobs
                && let Some(tracked) = jobs_state.items.get(&ctx.call_id)
                && !tracked.approved_scope_digest.is_empty()
            {
                return Ok(GatewayDecision::Allow {
                    modified_args: None,
                });
            }

            // Explicit operator denial is terminal for this call_id even across executor restarts.
            let existing_approvals = ctx
                .session
                .snapshot_conversation(approvals_doc(), ctx.conversation_id, &ctx.context)
                .await?;
            let existing_entry = existing_approvals
                .as_ref()
                .and_then(|st| st.items.get(&ctx.call_id))
                .cloned();
            if existing_entry
                .as_ref()
                .is_some_and(|entry| entry.status == "denied")
            {
                return Ok(GatewayDecision::Deny {
                    message: format!(
                        "Operator denied tool call {} ({})",
                        ctx.tool_name, ctx.call_id
                    ),
                    capability_violation: None,
                });
            }

            let clear_stale_pending = || async {
                if existing_entry
                    .as_ref()
                    .is_some_and(|e| e.status == "pending")
                {
                    let cid = ctx.conversation_id;
                    let call_id = ctx.call_id.clone();
                    let _ = ctx
                        .session
                        .commit(
                            move |tx| {
                                let call_id = call_id.clone();
                                async move {
                                    let mut guard =
                                        tx.conversation_doc(approvals_doc(), cid).await?;
                                    if guard
                                        .items
                                        .get(&call_id)
                                        .is_some_and(|e| e.status == "pending")
                                    {
                                        guard.items.remove(&call_id);
                                        guard.flush()?;
                                    }
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await;
                }
            };

            let epoch = self.policy.get_epoch();
            let mut effective_args = ctx.arguments.clone();
            let mut modified_args: Option<JsonValue> = None;
            let exec_id: ExecutorIdentitySnapshot;
            let classification: ToolCallClassification;
            let mut mcp_meta: Option<(String, String, String, String)> = None;

            if (ext_name.as_deref() == Some("c1.mcp") || ext_name.is_none())
                && ctx.tool_name == "mcp_invoke"
            {
                let Some(resolve_fut) = self.policy.resolve_mcp_invoke(&ctx.arguments) else {
                    clear_stale_pending().await;
                    return Ok(GatewayDecision::Deny {
                        message: "MCP security resolver is not configured on this Core".to_owned(),
                        capability_violation: None,
                    });
                };
                match resolve_fut.await {
                    McpGateResolution::Denied {
                        message,
                        capability_denied,
                        ..
                    } => {
                        clear_stale_pending().await;
                        let violation = capability_denied
                            .as_ref()
                            .map(|d| self.escalation.to_gateway_violation(d));
                        return Ok(GatewayDecision::Deny {
                            message,
                            capability_violation: violation,
                        });
                    }
                    McpGateResolution::Resolved {
                        effective_args: next_args,
                        classification: cls,
                        executor_identity,
                        mcp_server_id,
                        mcp_tool_name,
                        mcp_config_digest,
                        mcp_catalog_digest,
                    } => {
                        if next_args != ctx.arguments {
                            modified_args = Some(next_args.clone());
                        }
                        effective_args = next_args;
                        exec_id = executor_identity;
                        classification = cls;
                        mcp_meta = Some((
                            mcp_server_id,
                            mcp_tool_name,
                            mcp_config_digest,
                            mcp_catalog_digest,
                        ));
                    }
                }
            } else {
                exec_id = match self.policy.get_executor_identity().await {
                    Ok(id) => id,
                    Err(err) => {
                        return Ok(GatewayDecision::Deny {
                            message: format!("Executor unavailable during authorization: {err}"),
                            capability_violation: None,
                        });
                    }
                };
                classification = classify_tool_call(
                    &ctx.tool_name,
                    &ctx.arguments,
                    Some(&exec_id.workspace_root),
                    ext_name.as_deref(),
                );
            }

            if classification.tier == 1 {
                clear_stale_pending().await;
                return Ok(GatewayDecision::Allow { modified_args });
            }

            let task_id_str = ctx.task_id.to_string();
            let scope_digest = compute_scope_digest(&ScopeDigestParams {
                project_id: self.policy.project_id(),
                epoch,
                executor_id: &exec_id.executor_id,
                executor_generation: &exec_id.executor_generation,
                workspace_root: &exec_id.workspace_root,
                task_id: &task_id_str,
                call_id: &ctx.call_id,
                tool_name: &ctx.tool_name,
                args: &effective_args,
                allow_sensitive: classification.allow_sensitive,
                mcp_server_id: mcp_meta.as_ref().map(|m| m.0.as_str()),
                mcp_config_digest: mcp_meta.as_ref().map(|m| m.2.as_str()),
                mcp_catalog_digest: mcp_meta.as_ref().map(|m| m.3.as_str()),
            });

            if let Some(ref existing) = existing_entry
                && existing.status == "approved"
                && existing.scope_digest == scope_digest
                && existing.epoch == epoch
            {
                return Ok(GatewayDecision::Allow { modified_args });
            }

            // Tier-2 session/epoch policy check: strictly bound to the live 5-tuple
            // (project_id, epoch, executor_id, executor_generation, workspace_root) + scope_kind
            // (+ MCP server/config/catalog digests) and NEVER grants sensitive secret access.
            if classification.tier == 2
                && classification.can_grant_epoch
                && !classification.allow_sensitive
                && let Some(scope_kind) = classification.policy_scope_kind
            {
                let policy_state = ctx
                    .session
                    .snapshot_conversation(
                        c1_policy_rules_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?;
                let matched_rule = policy_state.as_ref().and_then(|doc| {
                    doc.items
                        .values()
                        .find(|rule| {
                            policy_rule_matches_context(
                                rule,
                                &PolicyMatchContext {
                                    project_id: self.policy.project_id(),
                                    epoch,
                                    executor_id: &exec_id.executor_id,
                                    executor_generation: &exec_id.executor_generation,
                                    workspace_root: &exec_id.workspace_root,
                                    scope_kind,
                                    mcp_server_id: mcp_meta.as_ref().map(|m| m.0.as_str()),
                                    mcp_config_digest: mcp_meta.as_ref().map(|m| m.2.as_str()),
                                    mcp_catalog_digest: mcp_meta.as_ref().map(|m| m.3.as_str()),
                                },
                            )
                        })
                        .cloned()
                });

                if let Some(rule) = matched_rule {
                    let audit_entry = StoredApprovalEntry {
                        call_id: ctx.call_id.clone(),
                        task_id: task_id_str,
                        raw_task_id: ctx.task_id,
                        tool_name: ctx.tool_name.clone(),
                        args: effective_args,
                        scope_digest,
                        epoch,
                        status: "approved".to_owned(),
                        tier: classification.tier,
                        sandbox: classification.sandbox,
                        allow_sensitive: false,
                        risk_reason: classification.risk_reason,
                        can_grant_epoch: true,
                        policy_scope_kind: Some(scope_kind),
                        grant_source: ApprovalGrantSource::PolicyRule,
                        policy_rule_id: Some(rule.rule_id),
                        executor_id: exec_id.executor_id,
                        executor_generation: exec_id.executor_generation,
                        workspace_root: exec_id.workspace_root,
                        mcp_server_id: mcp_meta.as_ref().map(|m| m.0.clone()),
                        mcp_tool_name: mcp_meta.as_ref().map(|m| m.1.clone()),
                        mcp_config_digest: mcp_meta.as_ref().map(|m| m.2.clone()),
                        mcp_catalog_digest: mcp_meta.as_ref().map(|m| m.3.clone()),
                        capability_denied: None,
                    };
                    let conv_id = ctx.conversation_id;
                    let call_id = ctx.call_id.clone();
                    ctx.session
                        .commit(
                            move |tx| {
                                let entry = audit_entry.clone();
                                let call_id = call_id.clone();
                                async move {
                                    let mut guard =
                                        tx.conversation_doc(approvals_doc(), conv_id).await?;
                                    guard.items.insert(call_id, entry);
                                    guard.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await?;
                    return Ok(GatewayDecision::Allow { modified_args });
                }
            }

            let capability_denied = if classification.allow_sensitive {
                let target = effective_args
                    .get("path")
                    .and_then(JsonValue::as_str)
                    .or_else(|| {
                        effective_args
                            .get("filePattern")
                            .and_then(JsonValue::as_str)
                    })
                    .unwrap_or(&ctx.tool_name)
                    .to_owned();
                Some(CapabilityDenied {
                    kind: CapabilityKind::SecretPath,
                    target,
                    reason: classification.risk_reason.clone(),
                    suggested_grant: Some("allow_sensitive".to_owned()),
                })
            } else {
                None
            };

            let pending_entry = StoredApprovalEntry {
                call_id: ctx.call_id.clone(),
                task_id: task_id_str,
                raw_task_id: ctx.task_id,
                tool_name: ctx.tool_name.clone(),
                args: effective_args,
                scope_digest: scope_digest.clone(),
                epoch,
                status: "pending".to_owned(),
                tier: classification.tier,
                sandbox: classification.sandbox,
                allow_sensitive: classification.allow_sensitive,
                risk_reason: classification.risk_reason,
                can_grant_epoch: classification.can_grant_epoch,
                policy_scope_kind: classification.policy_scope_kind,
                grant_source: ApprovalGrantSource::Explicit,
                policy_rule_id: None,
                executor_id: exec_id.executor_id,
                executor_generation: exec_id.executor_generation,
                workspace_root: exec_id.workspace_root,
                mcp_server_id: mcp_meta.as_ref().map(|m| m.0.clone()),
                mcp_tool_name: mcp_meta.as_ref().map(|m| m.1.clone()),
                mcp_config_digest: mcp_meta.as_ref().map(|m| m.2.clone()),
                mcp_catalog_digest: mcp_meta.as_ref().map(|m| m.3.clone()),
                capability_denied,
            };

            let pending_view = stored_approval_to_view(&pending_entry);
            let park_payload = serde_json::to_value(&pending_view).unwrap_or_else(|_| {
                serde_json::json!({
                    "callId": ctx.call_id,
                    "scopeDigest": scope_digest,
                    "epoch": epoch,
                })
            });

            let conv_id = ctx.conversation_id;
            let call_id = ctx.call_id.clone();
            ctx.session
                .commit(
                    move |tx| {
                        let entry = pending_entry.clone();
                        let call_id = call_id.clone();
                        async move {
                            let mut guard = tx.conversation_doc(approvals_doc(), conv_id).await?;
                            if let Some(existing) = guard.items.get(&call_id)
                                && existing.scope_digest == entry.scope_digest
                                && existing.epoch == entry.epoch
                                && existing.status != "pending"
                            {
                                return Ok(());
                            }
                            guard.items.insert(call_id, entry);
                            guard.flush()?;
                            Ok(())
                        }
                    },
                    &ctx.context,
                )
                .await?;

            Ok(GatewayDecision::Park { park_payload })
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantScope {
    Once,
    Epoch,
}

#[derive(Debug, Clone)]
pub struct DecideApprovalParams {
    pub project_id: String,
    pub conversation_id: rpi_durable::ConversationId,
    pub call_id: String,
    pub approve: bool,
    pub scope_digest: String,
    pub current_epoch: u64,
    pub grant_scope: GrantScope,
    pub live_executor: Option<ExecutorIdentitySnapshot>,
}

#[derive(Debug, Clone)]
pub struct DecideApprovalOutcome {
    pub status: String,
    pub created_policy_rule: Option<StoredPolicyRule>,
}

/// Atomically validates `scope_digest` + `epoch` (+ live executor identity for epoch grants),
/// updates `ApprovalsDoc` (and `C1PolicyRulesDoc` on `ROOT_CONVERSATION_ID` when `GrantScope::Epoch`),
/// and wakes the parked `ToolTask` via `Harness::resolve_park`.
pub async fn decide_parked_approval(
    harness: &Harness,
    params: DecideApprovalParams,
    context: &Context,
) -> Result<DecideApprovalOutcome, String> {
    if params.grant_scope == GrantScope::Epoch && !params.approve {
        return Err("grantScope 'epoch' is only allowed when decision is 'approve'".to_owned());
    }

    let now_ms = now_unix_ms();
    let params_for_tx = params.clone();

    let tx_outcome: Result<(String, Option<StoredPolicyRule>), String> = harness
        .session()
        .commit(
            move |tx| {
                let p = params_for_tx.clone();
                async move {
                    let mut approvals = tx
                        .conversation_doc(approvals_doc(), p.conversation_id)
                        .await?;
                    let Some(existing) = approvals.items.get(&p.call_id).cloned() else {
                        return Ok(Err(format!("Unknown approval callId {}", p.call_id)));
                    };
                    if existing.status != "pending" {
                        return Ok(Err(format!(
                            "Approval {} is already {}",
                            p.call_id, existing.status
                        )));
                    }
                    if existing.scope_digest != p.scope_digest {
                        return Ok(Err(format!(
                            "Refusing approval: scopeDigest mismatch for {}",
                            p.call_id
                        )));
                    }
                    if existing.epoch != p.current_epoch {
                        return Ok(Err(format!(
                            "Approval entry epoch {} does not match current epoch {}",
                            existing.epoch, p.current_epoch
                        )));
                    }

                    let mut created_rule: Option<StoredPolicyRule> = None;
                    if p.grant_scope == GrantScope::Epoch {
                        let Some(scope_kind) = existing.policy_scope_kind else {
                            return Ok(Err(format!(
                                "Tool call {} ({}) is Tier 3 and cannot grant an epoch policy rule",
                                existing.tool_name, p.call_id
                            )));
                        };
                        if !existing.can_grant_epoch || existing.allow_sensitive {
                            return Ok(Err(format!(
                                "Tool call {} ({}) cannot grant an epoch policy rule",
                                existing.tool_name, p.call_id
                            )));
                        }
                        if let Some(ref live) = p.live_executor
                            && (live.executor_id != existing.executor_id
                                || live.executor_generation != existing.executor_generation
                                || live.workspace_root != existing.workspace_root)
                        {
                            return Ok(Err(
                                "Refusing epoch policy grant: active executor identity or generation changed since approval was created"
                                    .to_owned(),
                            ));
                        }

                        // Ensure ROOT_CONVERSATION_ID exists before opening `c1_policy_rules_doc`.
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let mut policy_doc = tx
                            .conversation_doc(c1_policy_rules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        let already = policy_doc
                            .items
                            .values()
                            .find(|rule| {
                                policy_rule_matches_context(
                                    rule,
                                    &PolicyMatchContext {
                                        project_id: &p.project_id,
                                        epoch: existing.epoch,
                                        executor_id: &existing.executor_id,
                                        executor_generation: &existing.executor_generation,
                                        workspace_root: &existing.workspace_root,
                                        scope_kind,
                                        mcp_server_id: existing.mcp_server_id.as_deref(),
                                        mcp_config_digest: existing.mcp_config_digest.as_deref(),
                                        mcp_catalog_digest: existing.mcp_catalog_digest.as_deref(),
                                    },
                                )
                            })
                            .cloned();

                        if let Some(found) = already {
                            created_rule = Some(found);
                        } else {
                            let short = &Uuid::now_v7().simple().to_string()[..8];
                            let rule_id = format!("pol-{short}");
                            let rule = StoredPolicyRule {
                                rule_id: rule_id.clone(),
                                project_id: p.project_id.clone(),
                                epoch: existing.epoch,
                                executor_id: existing.executor_id.clone(),
                                executor_generation: existing.executor_generation.clone(),
                                workspace_root: existing.workspace_root.clone(),
                                scope_kind,
                                mcp_server_id: existing.mcp_server_id.clone(),
                                mcp_config_digest: existing.mcp_config_digest.clone(),
                                mcp_catalog_digest: existing.mcp_catalog_digest.clone(),
                                created_at_ms: now_ms,
                                revoked_at_ms: None,
                            };
                            policy_doc.items.insert(rule_id, rule.clone());
                            policy_doc.flush()?;
                            created_rule = Some(rule);
                        }
                    }

                    let next_status = if p.approve { "approved" } else { "denied" }.to_owned();
                    let mut updated = existing;
                    updated.status = next_status.clone();
                    updated.grant_source = ApprovalGrantSource::Explicit;
                    approvals.items.insert(p.call_id.clone(), updated);
                    approvals.flush()?;

                    Ok(Ok((next_status, created_rule)))
                }
            },
            context,
        )
        .await
        .map_err(|e| e.to_string())?;

    let (status, created_policy_rule) = tx_outcome?;

    let resolution = if params.approve {
        ParkResolution::Approve {
            modified_args: None,
        }
    } else {
        ParkResolution::Deny {
            message: format!("Operator denied tool call ({})", params.call_id),
            capability_violation: None,
        }
    };

    harness
        .resolve_park(params.conversation_id, &params.call_id, resolution, context)
        .await
        .map_err(|e| e.to_string())?;

    Ok(DecideApprovalOutcome {
        status,
        created_policy_rule,
    })
}

// ─── Canonical Extension / Tool / Section Ordering (KV Cache Stability) ───

const CANONICAL_BUILTIN_EXTENSION_ORDER: &[&str] =
    &["codemode", "c1.exec", "c1.mcp", "c1-os", "c1-compaction"];

pub fn canonical_extension_rank(name: &str) -> usize {
    if let Some(idx) = CANONICAL_BUILTIN_EXTENSION_ORDER
        .iter()
        .position(|&n| n == name)
    {
        return idx;
    }
    if name.starts_with("c1-mod:") {
        return 2_000;
    }
    1_000
}

pub fn canonicalize_extension(mut extension: Extension) -> Extension {
    extension.tools.sort_by(|a, b| a.name.cmp(&b.name));
    extension
        .sections
        .sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.key.cmp(&b.key)));
    extension
}

pub fn sort_extensions_canonically<F>(extensions: &mut [Extension], get_module_order: F)
where
    F: Fn(&str) -> usize,
{
    for ext in extensions.iter_mut() {
        ext.tools.sort_by(|a, b| a.name.cmp(&b.name));
        ext.sections
            .sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.key.cmp(&b.key)));
    }
    extensions.sort_by(|a, b| {
        let rank_cmp = canonical_extension_rank(&a.name).cmp(&canonical_extension_rank(&b.name));
        if rank_cmp != core::cmp::Ordering::Equal {
            return rank_cmp;
        }
        if let (Some(mod_a), Some(mod_b)) = (
            a.name.strip_prefix("c1-mod:"),
            b.name.strip_prefix("c1-mod:"),
        ) {
            let ord_cmp = get_module_order(mod_a).cmp(&get_module_order(mod_b));
            if ord_cmp != core::cmp::Ordering::Equal {
                return ord_cmp;
            }
        }
        a.name.cmp(&b.name)
    });
}
