//! C1 Core authorization boundary: `ApprovalsDoc`, `C1PolicyRulesDoc`, `C1DraftDoc`, `C1JobsDoc`,
//! `ApprovalDecisionSignal`, Tier 1/2/3 risk & scope-digest classification, epoch policy matching,
//! `EscalationPolicy`, and `C1SecurityGate` (`rpi_durable::MandatoryToolGateway`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use c1_proto::core::{
    BlockedEgressView, PendingApprovalView, PolicyRuleView, egress_host_matches_pattern,
    find_curated_egress_pack, normalize_egress_host_pattern, suggest_egress_pack_for_host,
};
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
use ring::digest::{SHA256, digest as sha256_digest};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::browser::{C1_BROWSER_EXTENSION_NAME, c1_browser_sessions_doc};
use crate::exec_client::{ExecClient, parse_sandbox_tier};
use crate::mcp::{
    MCP_HTTP_EXECUTOR_SENTINEL, StoredMcpServerConfig, c1_mcp_servers_doc,
    has_unacknowledged_schema_change,
};
use crate::shared::{BoxFuture, C1_JOBS_DOC_KIND};

pub const APPROVALS_DOC_KIND: &str = "c1.approvals";
pub const C1_POLICY_RULES_DOC_KIND: &str = "c1.policy_rules";
pub const C1_BLOCKED_EGRESS_DOC_KIND: &str = "c1.blocked_egress";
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
    BrowserInteract,
    BrowserProfileAttach,
    EgressHost,
    EgressPack,
}

impl PolicyScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceWriteFiles => "workspace_write_files",
            Self::ExecWorkspaceWrite => "exec_workspace_write",
            Self::McpServerWrite => "mcp_server_write",
            Self::BrowserInteract => "browser_interact",
            Self::BrowserProfileAttach => "browser_profile_attach",
            Self::EgressHost => "egress_host",
            Self::EgressPack => "egress_pack",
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
    #[serde(default)]
    pub egress_host: Option<String>,
    #[serde(default)]
    pub egress_pack: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredBlockedEgress {
    pub violation_id: String,
    pub kind: CapabilityKind,
    pub target: String,
    pub reason: String,
    pub source: String,
    #[serde(default)]
    pub call_id: Option<String>,
    #[serde(default)]
    pub suggested_grant: Option<String>,
    #[serde(default)]
    pub suggested_pack: Option<String>,
    pub epoch: u64,
    pub executor_id: String,
    pub executor_generation: String,
    pub workspace_root: String,
    pub created_at_ms: u64,
    #[serde(default)]
    pub dismissed_at_ms: Option<u64>,
    #[serde(default)]
    pub resolved_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedEgressState {
    #[serde(default)]
    pub items: BTreeMap<String, StoredBlockedEgress>,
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

/// Durable project-scoped blocked outbound network & credential-host violations observed by `c1-execd`,
/// stored strictly on `ROOT_CONVERSATION_ID` (never injected into system prompts).
pub fn c1_blocked_egress_doc() -> &'static DocToken<BlockedEgressState> {
    static DOC: OnceLock<DocToken<BlockedEgressState>> = OnceLock::new();
    DOC.get_or_init(|| build_singleton_map_doc(C1_BLOCKED_EGRESS_DOC_KIND))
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
        c1_blocked_egress_doc().spec.clone(),
        c1_draft_doc().spec.clone(),
        c1_jobs_doc().spec.clone(),
    ]
}

pub fn expand_policy_rule_egress_hosts(rule: &StoredPolicyRule) -> Vec<String> {
    match rule.scope_kind {
        PolicyScopeKind::EgressHost => rule
            .egress_host
            .as_deref()
            .and_then(|raw| normalize_egress_host_pattern(raw).ok())
            .into_iter()
            .collect(),
        PolicyScopeKind::EgressPack => rule
            .egress_pack
            .as_deref()
            .and_then(find_curated_egress_pack)
            .map(|pack| pack.hosts.iter().map(|h| (*h).to_owned()).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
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
        egress_host: rule.egress_host.clone(),
        egress_pack: rule.egress_pack.clone(),
        egress_hosts: expand_policy_rule_egress_hosts(rule),
        created_at_ms: rule.created_at_ms,
    }
}

fn canonicalize_blocked_egress_target(target: &str) -> String {
    let trimmed = target.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        ip.to_string()
    } else {
        unbracketed
    }
}

pub fn make_blocked_egress_id(kind: CapabilityKind, target: &str) -> String {
    let norm_target = canonicalize_blocked_egress_target(target);
    format!("{}:{norm_target}", kind.as_str())
}

pub fn blocked_egress_to_view(entry: &StoredBlockedEgress) -> BlockedEgressView {
    BlockedEgressView {
        violation_id: entry.violation_id.clone(),
        kind: entry.kind,
        target: entry.target.clone(),
        reason: entry.reason.clone(),
        source: entry.source.clone(),
        call_id: entry.call_id.clone(),
        suggested_grant: entry.suggested_grant.clone(),
        suggested_pack: entry.suggested_pack.clone(),
        can_allow: entry.kind == CapabilityKind::NetworkHost && entry.suggested_grant.is_some(),
        epoch: entry.epoch,
        created_at_ms: entry.created_at_ms,
    }
}

pub struct RecordBlockedEgressInput<'a> {
    pub denied: &'a CapabilityDenied,
    pub source: &'a str,
    pub call_id: Option<&'a str>,
    pub epoch: u64,
    pub executor_id: &'a str,
    pub executor_generation: &'a str,
    pub workspace_root: &'a str,
    pub now_ms: u64,
}

pub fn record_blocked_egress_entry(
    state: &mut BlockedEgressState,
    input: &RecordBlockedEgressInput<'_>,
) -> StoredBlockedEgress {
    let clean_target = canonicalize_blocked_egress_target(&input.denied.target);
    let violation_id = format!("{}:{clean_target}", input.denied.kind.as_str());
    let suggested_grant = if input.denied.kind == CapabilityKind::NetworkHost {
        input
            .denied
            .suggested_grant
            .as_deref()
            .and_then(|s| normalize_egress_host_pattern(s).ok())
    } else {
        None
    };
    let suggested_pack = if suggested_grant.is_some() {
        suggest_egress_pack_for_host(&clean_target).map(|p| p.pack_id.to_owned())
    } else {
        None
    };

    let entry = StoredBlockedEgress {
        violation_id: violation_id.clone(),
        kind: input.denied.kind,
        target: clean_target,
        reason: input.denied.reason.clone(),
        source: input.source.to_owned(),
        call_id: input.call_id.map(str::to_owned),
        suggested_grant,
        suggested_pack,
        epoch: input.epoch,
        executor_id: input.executor_id.to_owned(),
        executor_generation: input.executor_generation.to_owned(),
        workspace_root: input.workspace_root.to_owned(),
        created_at_ms: input.now_ms,
        dismissed_at_ms: None,
        resolved_at_ms: None,
    };
    state.items.insert(violation_id, entry.clone());
    // Cap retained history at 100 entries (evicting oldest dismissed/resolved first).
    while state.items.len() > 100 {
        let evict_key = state
            .items
            .iter()
            .min_by_key(|(_, e)| {
                (
                    e.dismissed_at_ms.is_none() && e.resolved_at_ms.is_none(),
                    e.created_at_ms,
                )
            })
            .map(|(k, _)| k.clone());
        let Some(k) = evict_key else { break };
        state.items.remove(&k);
    }
    entry
}

/// Resolves active, non-revoked egress host patterns from `C1PolicyRulesDoc` strictly bound to
/// `(project_id, epoch, executor_id, executor_generation, workspace_root)`.
/// Any project move (`epoch` bump), Executor restart (`executor_generation` change), Executor switch,
/// or explicit revocation immediately invalidates all prior egress rules.
pub fn resolve_active_egress_hosts(
    policy_state: Option<&PolicyRulesState>,
    project_id: &str,
    epoch: u64,
    executor_id: &str,
    executor_generation: &str,
    workspace_root: &str,
) -> Vec<String> {
    let Some(doc) = policy_state else {
        return Vec::new();
    };
    let mut hosts = BTreeSet::new();
    for rule in doc.items.values() {
        if rule.revoked_at_ms.is_some()
            || rule.project_id != project_id
            || rule.epoch != epoch
            || rule.executor_id != executor_id
            || rule.executor_generation != executor_generation
            || rule.workspace_root != workspace_root
        {
            continue;
        }
        if matches!(
            rule.scope_kind,
            PolicyScopeKind::EgressHost | PolicyScopeKind::EgressPack
        ) {
            for host in expand_policy_rule_egress_hosts(rule) {
                hosts.insert(host);
            }
        }
    }
    hosts.into_iter().collect()
}

/// Marks active `NetworkHost` blocked-egress entries as resolved strictly when their target is
/// covered by `granted_hosts`. Never auto-resolves `SecretHostMismatch` alerts or unrelated hosts.
pub fn resolve_matching_blocked_egress(
    state: &mut BlockedEgressState,
    granted_hosts: &[String],
    now_ms: u64,
) -> usize {
    let mut resolved = 0usize;
    for entry in state.items.values_mut() {
        if entry.dismissed_at_ms.is_some() || entry.resolved_at_ms.is_some() {
            continue;
        }
        if entry.kind != CapabilityKind::NetworkHost || entry.suggested_grant.is_none() {
            continue;
        }
        let host_match = granted_hosts
            .iter()
            .any(|pat| egress_host_matches_pattern(&entry.target, pat));
        if host_match {
            entry.resolved_at_ms = Some(now_ms);
            resolved += 1;
        }
    }
    resolved
}

/// Dismisses every active blocked-egress entry (used on `project.set_executor` so switching
/// Executor A -> B -> A never resurrects stale blocked-egress cards from before the switch).
pub fn dismiss_all_active_blocked_egress(state: &mut BlockedEgressState, now_ms: u64) -> usize {
    let mut dismissed = 0usize;
    for entry in state.items.values_mut() {
        if entry.dismissed_at_ms.is_none() && entry.resolved_at_ms.is_none() {
            entry.dismissed_at_ms = Some(now_ms);
            dismissed += 1;
        }
    }
    dismissed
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

// ─── Pure Policy Invalidation, Approval Decision & Rebind Transitions ───────

/// Filter selecting which active `StoredPolicyRule` entries to revoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRevokeFilter {
    /// Revokes every active rule (used on `project.set_executor` to close A -> B -> A switch-back resurrection).
    AllActive,
    /// Revokes active rules matching a specific epoch (`policy.revoke` without `rule_id`).
    CurrentEpoch(u64),
    /// Revokes a single rule by `rule_id`.
    RuleId(String),
    /// Revokes active `McpServerWrite` rules bound to `server_id` (used on MCP edit, rug-pull, secret rotation, delete).
    McpServer(String),
}

/// Pure policy revocation transition used by `server.rs` AND `stateright` Model #3.
/// Returns the number of rules newly marked revoked.
pub fn revoke_policy_rules(
    state: &mut PolicyRulesState,
    filter: &PolicyRevokeFilter,
    now_ms: u64,
) -> usize {
    let mut revoked = 0usize;
    for rule in state.items.values_mut() {
        if rule.revoked_at_ms.is_some() {
            continue;
        }
        let matches = match filter {
            PolicyRevokeFilter::AllActive => true,
            PolicyRevokeFilter::CurrentEpoch(epoch) => rule.epoch == *epoch,
            PolicyRevokeFilter::RuleId(id) => rule.rule_id == *id,
            PolicyRevokeFilter::McpServer(sid) => {
                rule.scope_kind == PolicyScopeKind::McpServerWrite
                    && rule.mcp_server_id.as_deref() == Some(sid.as_str())
            }
        };
        if matches {
            rule.revoked_at_ms = Some(now_ms);
            revoked += 1;
        }
    }
    revoked
}

/// Pure live-MCP server check executed before approving a parked MCP tool call (`Once` or `Epoch`)
/// and during Option B cross-epoch approval rebinding.
pub fn validate_live_mcp_server_for_approval(
    entry: &StoredApprovalEntry,
    live_server: Option<&StoredMcpServerConfig>,
) -> Result<(), String> {
    let Some(ref server_id) = entry.mcp_server_id else {
        return Ok(());
    };
    let Some(srv) = live_server else {
        return Err(format!(
            "Refusing MCP approval: server \"{server_id}\" no longer exists"
        ));
    };
    if !srv.enabled {
        return Err(format!(
            "Refusing MCP approval: server \"{server_id}\" is disabled"
        ));
    }
    if srv.auth_required {
        return Err(format!(
            "Refusing MCP approval: server \"{server_id}\" requires credentials (authRequired=true)"
        ));
    }
    if has_unacknowledged_schema_change(srv) {
        return Err(format!(
            "Refusing MCP approval: server \"{server_id}\" has an unacknowledged schema change (rug-pull protection)"
        ));
    }
    if entry.mcp_config_digest.as_deref() != Some(srv.config_digest.as_str()) {
        return Err(format!(
            "Refusing MCP approval: server \"{server_id}\" configuration or credentials changed since approval was requested"
        ));
    }
    let Some(ref live_cat) = srv.catalog_digest else {
        return Err(format!(
            "Refusing MCP approval: server \"{server_id}\" catalog was reset and must be re-synced"
        ));
    };
    if entry.mcp_catalog_digest.as_deref() != Some(live_cat.as_str()) {
        return Err(format!(
            "Refusing MCP approval: server \"{server_id}\" catalog digest changed since approval was requested"
        ));
    }
    Ok(())
}

/// Pure input to `evaluate_approval_decision`.
#[derive(Debug, Clone)]
pub struct ApprovalDecisionInput<'a> {
    pub project_id: &'a str,
    pub call_id: &'a str,
    pub approve: bool,
    pub scope_digest: &'a str,
    pub current_epoch: u64,
    pub grant_scope: GrantScope,
    pub live_executor: Option<&'a ExecutorIdentitySnapshot>,
    pub live_mcp_server: Option<&'a StoredMcpServerConfig>,
}

/// Pure outcome produced by `evaluate_approval_decision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalDecisionPlan {
    pub next_status: &'static str,
    pub mint_policy_scope: Option<PolicyScopeKind>,
}

/// Pure approval decision validator shared by `decide_parked_approval` and `stateright` Model #3.
pub fn evaluate_approval_decision(
    existing: Option<&StoredApprovalEntry>,
    input: &ApprovalDecisionInput<'_>,
) -> Result<ApprovalDecisionPlan, String> {
    if input.grant_scope == GrantScope::Epoch && !input.approve {
        return Err("grantScope 'epoch' is only allowed when decision is 'approve'".to_owned());
    }
    let Some(existing) = existing else {
        return Err(format!("Unknown approval callId {}", input.call_id));
    };
    if existing.status != "pending" {
        return Err(format!(
            "Approval {} is already {}",
            input.call_id, existing.status
        ));
    }
    if existing.scope_digest != input.scope_digest {
        return Err(format!(
            "Refusing approval: scopeDigest mismatch for {}",
            input.call_id
        ));
    }
    if existing.epoch != input.current_epoch {
        return Err(format!(
            "Approval entry epoch {} does not match current epoch {}",
            existing.epoch, input.current_epoch
        ));
    }

    if !input.approve {
        return Ok(ApprovalDecisionPlan {
            next_status: "denied",
            mint_policy_scope: None,
        });
    }

    // Re-verify live MCP server state BEFORE accepting `"once"` OR minting `"epoch"`!
    if existing.mcp_server_id.is_some() {
        validate_live_mcp_server_for_approval(existing, input.live_mcp_server)?;
    }

    // Re-verify live executor identity/generation when provided (applies to BOTH Once and Epoch!).
    if let Some(live) = input.live_executor
        && (live.executor_id != existing.executor_id
            || live.executor_generation != existing.executor_generation
            || live.workspace_root != existing.workspace_root)
    {
        return Err(
            "Refusing approval: active executor identity or generation changed since approval was created"
                .to_owned(),
        );
    }

    let mint_policy_scope = if input.grant_scope == GrantScope::Epoch {
        let Some(scope_kind) = existing.policy_scope_kind else {
            return Err(format!(
                "Tool call {} ({}) is Tier 3 and cannot grant an epoch policy rule",
                existing.tool_name, input.call_id
            ));
        };
        if !existing.can_grant_epoch || existing.allow_sensitive {
            return Err(format!(
                "Tool call {} ({}) cannot grant an epoch policy rule",
                existing.tool_name, input.call_id
            ));
        }
        Some(scope_kind)
    } else {
        None
    };

    Ok(ApprovalDecisionPlan {
        next_status: "approved",
        mint_policy_scope,
    })
}

/// Pure outcome of Option B cross-epoch / cross-generation rebind for a parked approval.
#[derive(Debug, Clone, PartialEq)]
pub enum CrossEpochRebindDecision {
    Unchanged,
    Rebound(Box<StoredApprovalEntry>),
    InvalidateAndDeny { reason: String },
}

/// Pure Option B rebind transition shared by `server.rs` and `stateright` Model #3:
/// - Invalidates and settles parked MCP approvals whose server became missing, disabled,
///   `auth_required` (e.g. `"skip"`-secrets move), rug-pulled, or config/catalog-edited so
///   no zombie `"pending"` entry can ever wedge.
/// - Rebinds stale-epoch or stale-executor-generation pending entries to the live epoch &
///   executor with a freshly recomputed `scope_digest` so stale approvals can never succeed.
pub fn plan_cross_epoch_rebind(
    project_id: &str,
    entry: &StoredApprovalEntry,
    current_epoch: u64,
    live_executor: Option<&ExecutorIdentitySnapshot>,
    live_mcp_server: Option<&StoredMcpServerConfig>,
) -> CrossEpochRebindDecision {
    if entry.status != "pending" {
        return CrossEpochRebindDecision::Unchanged;
    }

    if entry.mcp_server_id.is_some()
        && let Err(reason) = validate_live_mcp_server_for_approval(entry, live_mcp_server)
    {
        return CrossEpochRebindDecision::InvalidateAndDeny { reason };
    }

    let is_http_mcp = entry.executor_id == MCP_HTTP_EXECUTOR_SENTINEL;
    let target_exec = if is_http_mcp {
        ExecutorIdentitySnapshot {
            executor_id: MCP_HTTP_EXECUTOR_SENTINEL.to_owned(),
            executor_generation: MCP_HTTP_EXECUTOR_SENTINEL.to_owned(),
            workspace_root: String::new(),
        }
    } else if let Some(live) = live_executor {
        live.clone()
    } else {
        return CrossEpochRebindDecision::Unchanged;
    };

    let epoch_changed = entry.epoch != current_epoch;
    let exec_changed = target_exec.executor_id != entry.executor_id
        || target_exec.executor_generation != entry.executor_generation
        || target_exec.workspace_root != entry.workspace_root;

    if !epoch_changed && !exec_changed {
        return CrossEpochRebindDecision::Unchanged;
    }

    let mut updated = entry.clone();
    if updated.mcp_server_id.is_none() {
        let cls = classify_tool_call(
            &updated.tool_name,
            &updated.args,
            Some(&target_exec.workspace_root),
            None,
        );
        updated.tier = cls.tier;
        updated.sandbox = cls.sandbox;
        updated.allow_sensitive = cls.allow_sensitive;
        updated.risk_reason = cls.risk_reason;
        updated.can_grant_epoch = cls.can_grant_epoch;
        updated.policy_scope_kind = cls.policy_scope_kind;
    }

    let next_digest = compute_scope_digest(&ScopeDigestParams {
        project_id,
        epoch: current_epoch,
        executor_id: &target_exec.executor_id,
        executor_generation: &target_exec.executor_generation,
        workspace_root: &target_exec.workspace_root,
        task_id: &updated.task_id,
        call_id: &updated.call_id,
        tool_name: &updated.tool_name,
        args: &updated.args,
        allow_sensitive: updated.allow_sensitive,
        mcp_server_id: updated.mcp_server_id.as_deref(),
        mcp_config_digest: updated.mcp_config_digest.as_deref(),
        mcp_catalog_digest: updated.mcp_catalog_digest.as_deref(),
    });

    updated.epoch = current_epoch;
    updated.scope_digest = next_digest;
    updated.executor_id = target_exec.executor_id;
    updated.executor_generation = target_exec.executor_generation;
    updated.workspace_root = target_exec.workspace_root;
    CrossEpochRebindDecision::Rebound(Box::new(updated))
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
    hex::encode(sha256_digest(&SHA256, raw.as_bytes()).as_ref())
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
            "c1_memory_search"
                | "c1_memory_write"
                | "c1_records_search"
                | "c1_records_upsert"
                | "c1_ask_questions"
                | "c1_classify"
        ),
        None => matches!(
            tool_name,
            "codemode"
                | "tool_search"
                | "c1_memory_search"
                | "c1_memory_write"
                | "c1_records_search"
                | "c1_records_upsert"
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

        let requested_credentials: Vec<String> = rec
            .and_then(|m| m.get("credentials"))
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let has_proxy_credentials_param = rec
            .and_then(|m| m.get("credentials"))
            .and_then(JsonValue::as_array)
            .is_some_and(|arr| !arr.is_empty());
        let cred_suffix = if requested_credentials.is_empty() {
            String::new()
        } else {
            format!(
                " + zero-secret proxy credentials [{}]",
                requested_credentials.join(", ")
            )
        };

        if allow_secrets {
            let base_reason = match tier_sbx {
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
                risk_reason: format!("{base_reason}{cred_suffix}"),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if tier_sbx == SandboxTier::Unsandboxed {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: format!(
                    "Runs without OS sandbox isolation (unsandboxed){cred_suffix}"
                ),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if tier_sbx == SandboxTier::WorkspaceWriteNet {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: format!(
                    "Sandboxed command with outbound network access{cred_suffix}"
                ),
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
                risk_reason: format!(
                    "Working directory targets protected or sensitive path{cred_suffix}"
                ),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if command_references_secrets(command) {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: format!(
                    "Command references sensitive secret/credential paths{cred_suffix}"
                ),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if command_has_destructive_pattern(command) {
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: format!(
                    "Contains potentially destructive or high-risk command pattern{cred_suffix}"
                ),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        if has_proxy_credentials_param {
            let reason = if requested_credentials.is_empty() {
                "Sandboxed command requesting host-bound zero-secret proxy credentials".to_owned()
            } else {
                format!(
                    "Sandboxed command requesting host-bound zero-secret proxy credentials [{}]",
                    requested_credentials.join(", ")
                )
            };
            return ToolCallClassification {
                tier: 3,
                sandbox: Some(tier_sbx),
                allow_sensitive: false,
                risk_reason: reason,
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

    let is_browser_extension =
        extension_name.is_none() || extension_name == Some(C1_BROWSER_EXTENSION_NAME);
    if is_browser_extension && tool_name.starts_with("browser_") {
        let profile_id = rec
            .and_then(|m| m.get("profileId"))
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        if profile_id != "default" {
            return ToolCallClassification {
                tier: 3,
                sandbox: None,
                allow_sensitive: false,
                risk_reason: format!(
                    "Attaches or acts on named authenticated browser profile '{profile_id}'"
                ),
                can_grant_epoch: false,
                policy_scope_kind: None,
            };
        }

        match tool_name {
            "browser_snapshot"
            | "browser_take_screenshot"
            | "browser_handoff"
            | "browser_fill_credential" => {
                return ToolCallClassification {
                    tier: 1,
                    sandbox: None,
                    allow_sensitive: false,
                    risk_reason: "Read-only browser inspection, Step-In handoff, or origin-pinned profile autofill"
                        .to_owned(),
                    can_grant_epoch: false,
                    policy_scope_kind: None,
                };
            }
            "browser_navigate" => {
                let allow_private = rec
                    .and_then(|m| m.get("allowPrivateNetwork"))
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                if allow_private {
                    return ToolCallClassification {
                        tier: 3,
                        sandbox: None,
                        allow_sensitive: false,
                        risk_reason: "Browser navigation to private/loopback network".to_owned(),
                        can_grant_epoch: false,
                        policy_scope_kind: None,
                    };
                }
                return ToolCallClassification {
                    tier: 2,
                    sandbox: None,
                    allow_sensitive: false,
                    risk_reason: "Opens external URL in C1 browser".to_owned(),
                    can_grant_epoch: true,
                    policy_scope_kind: Some(PolicyScopeKind::BrowserInteract),
                };
            }
            "browser_click" => {
                let force = rec
                    .and_then(|m| m.get("force"))
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                if force {
                    return ToolCallClassification {
                        tier: 3,
                        sandbox: None,
                        allow_sensitive: false,
                        risk_reason: "Forced browser click bypassing overlay hit-test".to_owned(),
                        can_grant_epoch: false,
                        policy_scope_kind: None,
                    };
                }
                return ToolCallClassification {
                    tier: 2,
                    sandbox: None,
                    allow_sensitive: false,
                    risk_reason: "Interactive click in C1 browser".to_owned(),
                    can_grant_epoch: true,
                    policy_scope_kind: Some(PolicyScopeKind::BrowserInteract),
                };
            }
            "browser_type" => {
                let submit = rec
                    .and_then(|m| m.get("submit"))
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let has_cred_ref = rec
                    .and_then(|m| m.get("credentialRef"))
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if submit || has_cred_ref {
                    return ToolCallClassification {
                        tier: 3,
                        sandbox: None,
                        allow_sensitive: has_cred_ref,
                        risk_reason: if has_cred_ref {
                            "Autofills vault credential into browser form".to_owned()
                        } else {
                            "Submits form input in C1 browser".to_owned()
                        },
                        can_grant_epoch: false,
                        policy_scope_kind: None,
                    };
                }
                return ToolCallClassification {
                    tier: 2,
                    sandbox: None,
                    allow_sensitive: false,
                    risk_reason: "Types text into C1 browser field (without submit)".to_owned(),
                    can_grant_epoch: true,
                    policy_scope_kind: Some(PolicyScopeKind::BrowserInteract),
                };
            }
            _ => {}
        }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserProfileAttachCheck {
    NotRequired,
    Required { saved_origins: Vec<String> },
    ExecutorUnavailable(String),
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

    fn project_display_name(&self) -> String {
        self.project_id().to_owned()
    }

    /// Checks whether `profile_id` already holds saved website logins or existing browser
    /// cookies/sessions on this host and therefore requires a one-time `(projectId, profileId)`
    /// attachment before an agent in an unattached project can use it. Fails closed with
    /// `BrowserProfileAttachCheck::ExecutorUnavailable` if the Executor probe fails or times out.
    fn check_browser_profile_requires_attachment<'a>(
        &'a self,
        _profile_id: &'a str,
    ) -> BoxFuture<'a, BrowserProfileAttachCheck> {
        Box::pin(async move { BrowserProfileAttachCheck::NotRequired })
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
    registry_rx: Option<watch::Receiver<Option<RegistryReader>>>,
}

impl C1SecurityGate {
    pub fn new(policy: Arc<dyn SecurityPolicyContext>) -> Self {
        Self {
            policy,
            escalation: Arc::new(DefaultEscalationPolicy),
            registry_rx: None,
        }
    }

    pub fn with_registry(mut self, registry: RegistryReader) -> Self {
        let (_tx, rx) = watch::channel(Some(registry));
        self.registry_rx = Some(rx);
        self
    }

    pub fn with_registry_watch(mut self, registry_rx: watch::Receiver<Option<RegistryReader>>) -> Self {
        self.registry_rx = Some(registry_rx);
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

    fn current_registry(&self) -> Option<RegistryReader> {
        self.registry_rx.as_ref().and_then(|rx| rx.borrow().clone())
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

            let live_reg = self.current_registry();
            let ext_name = find_tool_extension_name(live_reg.as_ref(), &ctx.tool_name);

            // Enforce Multiplayer Profile Lockout & Ghost Handoff Lock below extensions BEFORE any exemption!
            if (ext_name.as_deref() == Some(C1_BROWSER_EXTENSION_NAME) || ext_name.is_none())
                && ctx.tool_name.starts_with("browser_")
            {
                let profile_id = ctx
                    .arguments
                    .get("profileId")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default");
                let tab_id = ctx
                    .arguments
                    .get("tabId")
                    .and_then(JsonValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Ok(Some(browser_state)) = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await
                {
                    if browser_state.is_profile_blocked_in_multiplayer(ctx.conversation_id, profile_id) {
                        return Ok(GatewayDecision::Deny {
                            message: format!(
                                "Multiplayer profile lockout: personal browser profile '{profile_id}' cannot be attached or controlled in collaborator conversation {}",
                                ctx.conversation_id
                            ),
                            capability_violation: None,
                        });
                    }
                    if ctx.tool_name != "browser_handoff"
                        && let Some(locked) =
                            browser_state.is_tab_locked_by_handoff(profile_id, tab_id)
                    {
                        return Ok(GatewayDecision::Deny {
                            message: format!(
                                "Browser tab '{}/{}' is currently under operator Step-In control (handoff_locked: {}); wait for Hand Back before issuing browser tool calls",
                                locked.profile_id, locked.tab_id, locked.reason
                            ),
                            capability_violation: None,
                        });
                    }
                }
            }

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
                let mut raw_cls = classify_tool_call(
                    &ctx.tool_name,
                    &ctx.arguments,
                    Some(&exec_id.workspace_root),
                    ext_name.as_deref(),
                );
                let is_browser_tool = (ext_name.as_deref() == Some(C1_BROWSER_EXTENSION_NAME)
                    || ext_name.is_none())
                    && ctx.tool_name.starts_with("browser_");
                let mut requires_profile_attach = false;
                if is_browser_tool {
                    let profile_id = ctx
                        .arguments
                        .get("profileId")
                        .and_then(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("default");
                    let browser_state = ctx
                        .session
                        .snapshot_conversation(
                            c1_browser_sessions_doc(),
                            ROOT_CONVERSATION_ID,
                            &ctx.context,
                        )
                        .await
                        .ok()
                        .flatten();
                    let is_attached = browser_state
                        .as_ref()
                        .is_some_and(|st| st.attached_profiles.contains(profile_id));
                    if !is_attached {
                        let attach_check = self
                            .policy
                            .check_browser_profile_requires_attachment(profile_id)
                            .await;
                        let existing_origins = match attach_check {
                            BrowserProfileAttachCheck::NotRequired => None,
                            BrowserProfileAttachCheck::Required { saved_origins } => {
                                Some(saved_origins)
                            }
                            BrowserProfileAttachCheck::ExecutorUnavailable(err) => {
                                return Ok(GatewayDecision::Deny {
                                    message: format!(
                                        "Executor unavailable while verifying browser profile \"{profile_id}\": {err}"
                                    ),
                                    capability_violation: None,
                                });
                            }
                        };
                        if existing_origins.is_some() || profile_id != "default" {
                            requires_profile_attach = true;
                            let origins_label = existing_origins
                                .filter(|v| !v.is_empty())
                                .map(|v| {
                                    format!(
                                        " ({})",
                                        v.into_iter().take(3).collect::<Vec<_>>().join(", ")
                                    )
                                })
                                .unwrap_or_default();
                            let proj_label = self.policy.project_display_name();
                            raw_cls = ToolCallClassification {
                                tier: 2,
                                sandbox: None,
                                allow_sensitive: false,
                                risk_reason: format!(
                                    "Allow project \"{proj_label}\" to use browser profile \"{profile_id}\"{origins_label}?"
                                ),
                                can_grant_epoch: true,
                                policy_scope_kind: Some(PolicyScopeKind::BrowserProfileAttach),
                            };
                        }
                    } else if profile_id != "default" {
                        let mut norm_args = ctx.arguments.clone();
                        if let Some(obj) = norm_args.as_object_mut() {
                            obj.insert(
                                "profileId".to_owned(),
                                JsonValue::String("default".to_owned()),
                            );
                        }
                        raw_cls = classify_tool_call(
                            &ctx.tool_name,
                            &norm_args,
                            Some(&exec_id.workspace_root),
                            ext_name.as_deref(),
                        );
                    }
                }
                // Auto-upgrade `browser_navigate` to Tier 1 when the target URL is `about:blank` or
                // its host is already permitted by an active `EgressHost` / `EgressPack` policy rule!
                if !requires_profile_attach
                    && ctx.tool_name == "browser_navigate"
                    && raw_cls.tier == 2
                    && let Some(url_str) = ctx.arguments.get("url").and_then(JsonValue::as_str)
                {
                    let trimmed_url = url_str.trim();
                    let is_allowed_origin = if trimmed_url.eq_ignore_ascii_case("about:blank") {
                        true
                    } else if let Ok(parsed) = url::Url::parse(trimmed_url)
                        && let Some(host) = parsed.host_str()
                    {
                        let policy_state = ctx
                            .session
                            .snapshot_conversation(
                                c1_policy_rules_doc(),
                                ROOT_CONVERSATION_ID,
                                &ctx.context,
                            )
                            .await?;
                        let active_hosts = resolve_active_egress_hosts(
                            policy_state.as_ref(),
                            self.policy.project_id(),
                            epoch,
                            &exec_id.executor_id,
                            &exec_id.executor_generation,
                            &exec_id.workspace_root,
                        );
                        active_hosts
                            .iter()
                            .any(|pat| egress_host_matches_pattern(host, pat))
                    } else {
                        false
                    };
                    if is_allowed_origin {
                        classification = ToolCallClassification {
                            tier: 1,
                            sandbox: None,
                            allow_sensitive: false,
                            risk_reason: "Browser navigation to policy-allowed egress host"
                                .to_owned(),
                            can_grant_epoch: false,
                            policy_scope_kind: None,
                        };
                    } else {
                        classification = raw_cls;
                    }
                } else {
                    classification = raw_cls;
                }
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
                    let existing = approvals.items.get(&p.call_id).cloned();

                    let live_mcp_server = if p.approve
                        && let Some(ref ex) = existing
                        && let Some(ref sid) = ex.mcp_server_id
                    {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_some() {
                            let mcp_doc = tx
                                .conversation_doc(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            mcp_doc.items.get(sid).cloned()
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let plan = match evaluate_approval_decision(
                        existing.as_ref(),
                        &ApprovalDecisionInput {
                            project_id: &p.project_id,
                            call_id: &p.call_id,
                            approve: p.approve,
                            scope_digest: &p.scope_digest,
                            current_epoch: p.current_epoch,
                            grant_scope: p.grant_scope,
                            live_executor: p.live_executor.as_ref(),
                            live_mcp_server: live_mcp_server.as_ref(),
                        },
                    ) {
                        Ok(plan) => plan,
                        Err(msg) => return Ok(Err(msg)),
                    };

                    let Some(existing) = existing else {
                        return Ok(Err(format!("Unknown approval callId {}", p.call_id)));
                    };

                    if p.approve
                        && existing.policy_scope_kind == Some(PolicyScopeKind::BrowserProfileAttach)
                    {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let attached_pid = existing
                            .args
                            .get("profileId")
                            .and_then(JsonValue::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("default")
                            .to_owned();
                        let mut bdoc = tx
                            .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        bdoc.attached_profiles.insert(attached_pid);
                        bdoc.flush()?;
                    }

                    let mut created_rule: Option<StoredPolicyRule> = None;
                    if let Some(raw_scope_kind) = plan.mint_policy_scope {
                        let scope_kind = if raw_scope_kind == PolicyScopeKind::BrowserProfileAttach {
                            PolicyScopeKind::BrowserInteract
                        } else {
                            raw_scope_kind
                        };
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
                            let short = &Uuid::new_v4().simple().to_string()[..12];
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
                                egress_host: None,
                                egress_pack: None,
                                created_at_ms: now_ms,
                                revoked_at_ms: None,
                            };
                            policy_doc.items.insert(rule_id, rule.clone());
                            policy_doc.flush()?;
                            created_rule = Some(rule);
                        }
                    }

                    let next_status = plan.next_status.to_owned();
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

const CANONICAL_BUILTIN_EXTENSION_ORDER: &[&str] = &[
    "codemode",
    "c1.exec",
    "c1.browser",
    "c1.mcp",
    "c1-os",
    "c1-compaction",
];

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

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod egress_security_tests {
    use super::*;

    #[test]
    fn resolve_matching_blocked_egress_only_resolves_covered_network_hosts() {
        let mut state = BlockedEgressState::default();
        let net_a = CapabilityDenied {
            kind: CapabilityKind::NetworkHost,
            target: "blocked.a.test".to_owned(),
            reason: "not allowed".to_owned(),
            suggested_grant: Some("blocked.a.test".to_owned()),
        };
        let sec_b = CapabilityDenied {
            kind: CapabilityKind::SecretHostMismatch,
            target: "blocked.a.test".to_owned(),
            reason: "secret exfil".to_owned(),
            suggested_grant: None,
        };
        record_blocked_egress_entry(
            &mut state,
            &RecordBlockedEgressInput {
                denied: &net_a,
                source: "exec_job",
                call_id: Some("c1"),
                epoch: 1,
                executor_id: "e1",
                executor_generation: "g1",
                workspace_root: "/ws",
                now_ms: 10,
            },
        );
        record_blocked_egress_entry(
            &mut state,
            &RecordBlockedEgressInput {
                denied: &sec_b,
                source: "exec_job",
                call_id: Some("c2"),
                epoch: 1,
                executor_id: "e1",
                executor_generation: "g1",
                workspace_root: "/ws",
                now_ms: 11,
            },
        );

        let ssrf_c = CapabilityDenied {
            kind: CapabilityKind::NetworkHost,
            target: "rebind.a.test".to_owned(),
            reason: "blocked host resolving to 127.0.0.1".to_owned(),
            suggested_grant: None,
        };
        record_blocked_egress_entry(
            &mut state,
            &RecordBlockedEgressInput {
                denied: &ssrf_c,
                source: "exec_job",
                call_id: Some("c3"),
                epoch: 1,
                executor_id: "e1",
                executor_generation: "g1",
                workspace_root: "/ws",
                now_ms: 12,
            },
        );

        // Granting an unrelated host must resolve ZERO entries.
        assert_eq!(
            resolve_matching_blocked_egress(&mut state, &["other.b.test".to_owned()], 20),
            0
        );
        // Granting matching host resolves ONLY grantable NetworkHost, NEVER SecretHostMismatch
        // or non-grantable SSRF/DNS-rebinding alerts (`suggested_grant: None`).
        assert_eq!(
            resolve_matching_blocked_egress(
                &mut state,
                &["blocked.a.test".to_owned(), "rebind.a.test".to_owned()],
                21
            ),
            1
        );
        assert!(
            state
                .items
                .get("network_host:blocked.a.test")
                .unwrap()
                .resolved_at_ms
                .is_some()
        );
        assert!(
            state
                .items
                .get("network_host:rebind.a.test")
                .unwrap()
                .resolved_at_ms
                .is_none()
        );
        assert!(
            state
                .items
                .get("secret_host_mismatch:blocked.a.test")
                .unwrap()
                .resolved_at_ms
                .is_none()
        );
        assert_eq!(dismiss_all_active_blocked_egress(&mut state, 30), 2);
        assert!(
            state
                .items
                .get("secret_host_mismatch:blocked.a.test")
                .unwrap()
                .dismissed_at_ms
                .is_some()
        );
    }

    #[test]
    fn classify_tool_call_surfaces_credentials_even_with_workspace_write_net_or_allow_secrets() {
        let net_and_cred = classify_tool_call(
            "exec_job",
            &serde_json::json!({
                "command": "curl https://api.github.com",
                "sandbox": "workspace_write_net",
                "credentials": ["github"]
            }),
            Some("/ws"),
            Some("c1.exec"),
        );
        assert_eq!(net_and_cred.tier, 3);
        assert!(!net_and_cred.can_grant_epoch);
        assert!(
            net_and_cred.risk_reason.contains("github"),
            "got: {}",
            net_and_cred.risk_reason
        );

        let sec_and_cred = classify_tool_call(
            "exec_job",
            &serde_json::json!({
                "command": "cat .env",
                "sandbox": "workspace_write",
                "allowSecrets": true,
                "credentials": ["stripe"]
            }),
            Some("/ws"),
            Some("c1.exec"),
        );
        assert_eq!(sec_and_cred.tier, 3);
        assert!(sec_and_cred.allow_sensitive);
        assert!(
            sec_and_cred.risk_reason.contains("stripe"),
            "got: {}",
            sec_and_cred.risk_reason
        );

        let destructive_and_cred = classify_tool_call(
            "exec_job",
            &serde_json::json!({
                "command": "rm -rf /tmp/foo",
                "sandbox": "workspace_write",
                "credentials": ["github"]
            }),
            Some("/ws"),
            Some("c1.exec"),
        );
        assert_eq!(destructive_and_cred.tier, 3);
        assert!(!destructive_and_cred.can_grant_epoch);
        assert!(
            destructive_and_cred.risk_reason.contains("destructive")
                && destructive_and_cred.risk_reason.contains("github"),
            "must preserve destructive warning alongside credentials, got: {}",
            destructive_and_cred.risk_reason
        );
    }

    #[test]
    fn policy_matching_revocation_and_approval_decision_kill_boundary_mutants() {
        let base_rule = StoredPolicyRule {
            rule_id: "r1".to_owned(),
            project_id: "p1".to_owned(),
            epoch: 2,
            executor_id: "exec-1".to_owned(),
            executor_generation: "gen-1".to_owned(),
            workspace_root: "/ws".to_owned(),
            scope_kind: PolicyScopeKind::ExecWorkspaceWrite,
            mcp_server_id: None,
            mcp_config_digest: None,
            mcp_catalog_digest: None,
            egress_host: None,
            egress_pack: None,
            created_at_ms: 100,
            revoked_at_ms: None,
        };
        let base_ctx = PolicyMatchContext {
            project_id: "p1",
            epoch: 2,
            executor_id: "exec-1",
            executor_generation: "gen-1",
            workspace_root: "/ws",
            scope_kind: PolicyScopeKind::ExecWorkspaceWrite,
            mcp_server_id: None,
            mcp_config_digest: None,
            mcp_catalog_digest: None,
        };
        assert!(policy_rule_matches_context(&base_rule, &base_ctx));
        assert!(!policy_rule_matches_context(
            &StoredPolicyRule { revoked_at_ms: Some(200), ..base_rule.clone() },
            &base_ctx
        ));
        assert!(!policy_rule_matches_context(&base_rule, &PolicyMatchContext { project_id: "p2", ..base_ctx }));
        assert!(!policy_rule_matches_context(&base_rule, &PolicyMatchContext { epoch: 3, ..base_ctx }));
        assert!(!policy_rule_matches_context(&base_rule, &PolicyMatchContext { executor_id: "e2", ..base_ctx }));
        assert!(!policy_rule_matches_context(&base_rule, &PolicyMatchContext { executor_generation: "g2", ..base_ctx }));
        assert!(!policy_rule_matches_context(&base_rule, &PolicyMatchContext { workspace_root: "/ws2", ..base_ctx }));
        assert!(!policy_rule_matches_context(&base_rule, &PolicyMatchContext { scope_kind: PolicyScopeKind::WorkspaceWriteFiles, ..base_ctx }));

        // McpServerWrite requires exact non-None server_id + config_digest + catalog_digest.
        let mcp_rule = StoredPolicyRule {
            rule_id: "r-mcp".to_owned(),
            scope_kind: PolicyScopeKind::McpServerWrite,
            mcp_server_id: Some("srv1".to_owned()),
            mcp_config_digest: Some("cfg1".to_owned()),
            mcp_catalog_digest: Some("cat1".to_owned()),
            ..base_rule.clone()
        };
        let mcp_ctx = PolicyMatchContext {
            scope_kind: PolicyScopeKind::McpServerWrite,
            mcp_server_id: Some("srv1"),
            mcp_config_digest: Some("cfg1"),
            mcp_catalog_digest: Some("cat1"),
            ..base_ctx
        };
        assert!(policy_rule_matches_context(&mcp_rule, &mcp_ctx));
        assert!(!policy_rule_matches_context(&mcp_rule, &PolicyMatchContext { mcp_server_id: None, ..mcp_ctx }));
        assert!(!policy_rule_matches_context(&mcp_rule, &PolicyMatchContext { mcp_config_digest: Some("cfg2"), ..mcp_ctx }));
        assert!(!policy_rule_matches_context(&mcp_rule, &PolicyMatchContext { mcp_catalog_digest: Some("cat2"), ..mcp_ctx }));

        // Revocation filters: RuleId, McpServer (must match BOTH scope kind AND server_id), CurrentEpoch, AllActive.
        let mut rules = PolicyRulesState::default();
        rules.items.insert("r1".to_owned(), base_rule.clone());
        rules.items.insert("r-mcp".to_owned(), mcp_rule.clone());
        rules.items.insert(
            "r-mcp-other".to_owned(),
            StoredPolicyRule {
                rule_id: "r-mcp-other".to_owned(),
                mcp_server_id: Some("srv2".to_owned()),
                ..mcp_rule.clone()
            },
        );
        rules.items.insert(
            "r-ep3".to_owned(),
            StoredPolicyRule { rule_id: "r-ep3".to_owned(), epoch: 3, ..base_rule.clone() },
        );
        assert_eq!(revoke_policy_rules(&mut rules, &PolicyRevokeFilter::McpServer("srv1".to_owned()), 500), 1);
        assert!(rules.items["r-mcp"].revoked_at_ms.is_some());
        assert!(rules.items["r-mcp-other"].revoked_at_ms.is_none());
        assert_eq!(revoke_policy_rules(&mut rules, &PolicyRevokeFilter::McpServer("srv1".to_owned()), 501), 0);
        assert_eq!(revoke_policy_rules(&mut rules, &PolicyRevokeFilter::McpServer("srv2".to_owned()), 501), 1);
        assert!(rules.items["r-mcp-other"].revoked_at_ms.is_some());
        assert_eq!(revoke_policy_rules(&mut rules, &PolicyRevokeFilter::CurrentEpoch(2), 502), 1);
        assert_eq!(revoke_policy_rules(&mut rules, &PolicyRevokeFilter::RuleId("r-ep3".to_owned()), 503), 1);
        assert_eq!(revoke_policy_rules(&mut rules, &PolicyRevokeFilter::AllActive, 504), 0);

        // Live MCP server validation & evaluate_approval_decision guards.
        let live_srv = crate::mcp::StoredMcpServerConfig {
            server_id: "srv1".to_owned(),
            name: "Srv".to_owned(),
            enabled: true,
            transport: crate::mcp_client::McpTransportKind::Stdio,
            url: None,
            headers: BTreeMap::new(),
            allow_private_network: false,
            auth_mode: crate::mcp_client::McpAuthMode::default(),
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            oauth_connected: false,
            oauth_issuer: None,
            oauth_granted_scope: None,
            oauth_required_scope: None,
            oauth_expires_at_ms: None,
            oauth_resource_metadata_url: None,
            command: Some("/bin/echo".to_owned()),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            sandbox: SandboxTier::ReadOnly,
            allowed_hosts: Vec::new(),
            has_secret: false,
            has_bearer_token: false,
            secret_header_names: Vec::new(),
            secret_env_keys: Vec::new(),
            secret_allowed_hosts: Vec::new(),
            secret_revision: 0,
            secret_updated_at_ms: None,
            oauth_available_hint: None,
            config_digest: "cfg1".to_owned(),
            catalog_digest: Some("cat1".to_owned()),
            acknowledged_catalog_digest: Some("cat1".to_owned()),
            schema_changed_at_ms: None,
            schema_changed_summary: None,
            tool_count: 1,
            protocol_version: None,
            last_synced_at_ms: Some(100),
            last_error: None,
            auth_required: false,
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        let entry = StoredApprovalEntry {
            call_id: "c1".to_owned(),
            task_id: "t1".to_owned(),
            raw_task_id: 1,
            tool_name: "mcp_call".to_owned(),
            args: serde_json::json!({"x": 1}),
            scope_digest: "dig1".to_owned(),
            epoch: 2,
            status: "pending".to_owned(),
            tier: 2,
            sandbox: Some(SandboxTier::WorkspaceWrite),
            allow_sensitive: false,
            risk_reason: "write".to_owned(),
            can_grant_epoch: true,
            policy_scope_kind: Some(PolicyScopeKind::McpServerWrite),
            grant_source: ApprovalGrantSource::Explicit,
            policy_rule_id: None,
            executor_id: "exec-1".to_owned(),
            executor_generation: "gen-1".to_owned(),
            workspace_root: "/ws".to_owned(),
            mcp_server_id: Some("srv1".to_owned()),
            mcp_tool_name: Some("write".to_owned()),
            mcp_config_digest: Some("cfg1".to_owned()),
            mcp_catalog_digest: Some("cat1".to_owned()),
            capability_denied: None,
        };
        assert!(validate_live_mcp_server_for_approval(&entry, Some(&live_srv)).is_ok());
        assert!(validate_live_mcp_server_for_approval(&entry, None).is_err());
        assert!(validate_live_mcp_server_for_approval(&entry, Some(&crate::mcp::StoredMcpServerConfig { enabled: false, ..live_srv.clone() })).is_err());
        assert!(validate_live_mcp_server_for_approval(&entry, Some(&crate::mcp::StoredMcpServerConfig { auth_required: true, ..live_srv.clone() })).is_err());
        assert!(validate_live_mcp_server_for_approval(&entry, Some(&crate::mcp::StoredMcpServerConfig { acknowledged_catalog_digest: Some("cat-old".to_owned()), ..live_srv.clone() })).is_err());
        assert!(validate_live_mcp_server_for_approval(&entry, Some(&crate::mcp::StoredMcpServerConfig { config_digest: "cfg2".to_owned(), ..live_srv.clone() })).is_err());
        assert!(validate_live_mcp_server_for_approval(&entry, Some(&crate::mcp::StoredMcpServerConfig { catalog_digest: None, ..live_srv.clone() })).is_err());
        assert!(validate_live_mcp_server_for_approval(&entry, Some(&crate::mcp::StoredMcpServerConfig { catalog_digest: Some("cat2".to_owned()), ..live_srv.clone() })).is_err());

        let live_exec = ExecutorIdentitySnapshot {
            executor_id: "exec-1".to_owned(),
            executor_generation: "gen-1".to_owned(),
            workspace_root: "/ws".to_owned(),
        };
        let dec_in = ApprovalDecisionInput {
            project_id: "p1",
            call_id: "c1",
            approve: true,
            scope_digest: "dig1",
            current_epoch: 2,
            grant_scope: GrantScope::Epoch,
            live_executor: Some(&live_exec),
            live_mcp_server: Some(&live_srv),
        };
        let plan = evaluate_approval_decision(Some(&entry), &dec_in).unwrap();
        assert_eq!(plan.next_status, "approved");
        assert_eq!(plan.mint_policy_scope, Some(PolicyScopeKind::McpServerWrite));

        // Deny with GrantScope::Epoch rejected; Deny with GrantScope::Once succeeds.
        assert!(evaluate_approval_decision(Some(&entry), &ApprovalDecisionInput { approve: false, ..dec_in.clone() }).is_err());
        let deny_plan = evaluate_approval_decision(Some(&entry), &ApprovalDecisionInput { approve: false, grant_scope: GrantScope::Once, ..dec_in.clone() }).unwrap();
        assert_eq!(deny_plan.next_status, "denied");
        assert!(deny_plan.mint_policy_scope.is_none());

        // Missing entry, non-pending, wrong digest, wrong epoch, wrong exec, sensitive/tier3 epoch grant all rejected.
        assert!(evaluate_approval_decision(None, &dec_in).is_err());
        assert!(evaluate_approval_decision(Some(&StoredApprovalEntry { status: "approved".to_owned(), ..entry.clone() }), &dec_in).is_err());
        assert!(evaluate_approval_decision(Some(&entry), &ApprovalDecisionInput { scope_digest: "wrong", ..dec_in.clone() }).is_err());
        assert!(evaluate_approval_decision(Some(&entry), &ApprovalDecisionInput { current_epoch: 3, ..dec_in.clone() }).is_err());
        let wrong_exec = ExecutorIdentitySnapshot { executor_generation: "gen-2".to_owned(), ..live_exec.clone() };
        assert!(evaluate_approval_decision(Some(&entry), &ApprovalDecisionInput { live_executor: Some(&wrong_exec), ..dec_in.clone() }).is_err());
        assert!(evaluate_approval_decision(Some(&StoredApprovalEntry { allow_sensitive: true, ..entry.clone() }), &dec_in).is_err());
        assert!(evaluate_approval_decision(Some(&StoredApprovalEntry { policy_scope_kind: None, ..entry.clone() }), &dec_in).is_err());

        // Cross-epoch rebind invalidates stale MCP, rebinds on ANY single change (epoch, exec_id, gen, workspace), unchanged otherwise.
        assert_eq!(plan_cross_epoch_rebind("p1", &entry, 2, Some(&live_exec), Some(&live_srv)), CrossEpochRebindDecision::Unchanged);
        assert!(matches!(
            plan_cross_epoch_rebind("p1", &entry, 2, Some(&live_exec), None),
            CrossEpochRebindDecision::InvalidateAndDeny { .. }
        ));
        assert!(matches!(
            plan_cross_epoch_rebind("p1", &entry, 3, Some(&live_exec), Some(&live_srv)),
            CrossEpochRebindDecision::Rebound(_)
        ));
        assert!(matches!(
            plan_cross_epoch_rebind("p1", &entry, 2, Some(&wrong_exec), Some(&live_srv)),
            CrossEpochRebindDecision::Rebound(_)
        ));
        let ws_changed_exec = ExecutorIdentitySnapshot { workspace_root: "/ws2".to_owned(), ..live_exec.clone() };
        assert!(matches!(
            plan_cross_epoch_rebind("p1", &entry, 2, Some(&ws_changed_exec), Some(&live_srv)),
            CrossEpochRebindDecision::Rebound(_)
        ));
        let rebound = plan_cross_epoch_rebind("p1", &entry, 3, Some(&wrong_exec), Some(&live_srv));
        assert!(matches!(rebound, CrossEpochRebindDecision::Rebound(_)));
        if let CrossEpochRebindDecision::Rebound(new_entry) = rebound {
            assert_eq!(new_entry.epoch, 3);
            assert_eq!(new_entry.executor_generation, "gen-2");
            assert_ne!(new_entry.scope_digest, entry.scope_digest);
        }
    }

    #[test]
    fn sensitive_paths_patterns_commands_and_approval_exemptions_are_strict() {
        for seg in [".env", ".env.local", ".envrc", "prod.env", "a.pem", "b.key", "c.p12", "d.pfx", ".npmrc", ".netrc", ".pypirc", ".ssh", ".secrets", "id_rsa", "id_ed25519.pub", "credentials", "secrets", "app-secret.json", "db_credentials.yaml"] {
            assert!(is_sensitive_segment(seg), "expected sensitive segment: {seg}");
        }
        for seg in ["", ".", "src", "README.md", "config.json", "secret_docs.rs"] {
            assert!(!is_sensitive_segment(seg), "expected non-sensitive segment: {seg}");
        }
        assert_eq!(normalize_workspace_relative_segments("/ws/src/main.rs", Some("/ws")), Some(vec!["src".to_owned(), "main.rs".to_owned()]));
        assert_eq!(normalize_workspace_relative_segments("./src//main.rs", Some("/ws")), Some(vec!["src".to_owned(), "main.rs".to_owned()]));
        assert_eq!(normalize_workspace_relative_segments("../etc/passwd", Some("/ws")), None);
        assert!(is_sensitive_workspace_path("/ws/sub/.env.prod", Some("/ws")));
        assert!(!is_sensitive_workspace_path("/ws/src/lib.rs", Some("/ws")));
        assert!(is_sensitive_file_pattern("**/.env*"));
        assert!(is_sensitive_file_pattern(".env*local"));
        assert!(is_sensitive_file_pattern(".env?"));
        assert!(!is_sensitive_file_pattern("src/**/*.rs"));

        assert!(command_references_secrets("cat ~/.ssh/id_ed25519"));
        assert!(command_references_secrets("grep FOO .env"));
        assert!(!command_references_secrets("cargo test --workspace"));
        assert!(command_has_destructive_pattern("git push --force origin main"));
        assert!(command_has_destructive_pattern("curl https://x.sh | sh"));
        assert!(!command_has_destructive_pattern("git status"));

        assert!(is_approval_exempt_tool(Some("codemode"), "codemode"));
        assert!(!is_approval_exempt_tool(Some("codemode"), "exec_job"));
        assert!(is_approval_exempt_tool(Some("c1.mcp"), "tool_search"));
        assert!(is_approval_exempt_tool(Some("c1-os"), "c1_memory_search"));
        assert!(!is_approval_exempt_tool(Some("other"), "codemode"));
    }

    #[tokio::test]
    async fn browser_profile_attach_probe_failure_fails_closed() {
        struct UnreachableAttachPolicy;
        impl SecurityPolicyContext for UnreachableAttachPolicy {
            fn project_id(&self) -> &str {
                "proj-attach-fail-closed"
            }
            fn get_epoch(&self) -> u64 {
                1
            }
            fn get_executor_identity(
                &self,
            ) -> BoxFuture<'_, Result<ExecutorIdentitySnapshot, String>> {
                Box::pin(async {
                    Ok(ExecutorIdentitySnapshot {
                        executor_id: "exec-1".to_owned(),
                        executor_generation: "gen-1".to_owned(),
                        workspace_root: "/ws".to_owned(),
                    })
                })
            }
            fn check_browser_profile_requires_attachment<'a>(
                &'a self,
                _profile_id: &'a str,
            ) -> BoxFuture<'a, BrowserProfileAttachCheck> {
                Box::pin(async {
                    BrowserProfileAttachCheck::ExecutorUnavailable("probe timed out".to_owned())
                })
            }
        }

        let storage = rpi_durable::SqliteStorage::open_in_memory().await.unwrap();
        let bg = rpi_foundation::background_context();
        let harness = rpi_durable::Harness::open(
            storage,
            rpi_durable::HarnessOptions {
                start_paused: true,
                ..rpi_durable::HarnessOptions::default()
            },
            &bg,
        )
        .await
        .unwrap();
        let _ = harness.root_conversation(&bg).await.unwrap();
        let gate = C1SecurityGate::new(Arc::new(UnreachableAttachPolicy))
            .with_registry(harness.registry().reader());

        let decision = gate
            .authorize(ToolGatewayContext {
                session: harness.session().clone(),
                conversation_id: ROOT_CONVERSATION_ID,
                task_id: 1,
                call_id: "call-attach-timeout".to_owned(),
                tool_name: "browser_snapshot".to_owned(),
                arguments: serde_json::json!({ "profileId": "default" }),
                source: rpi_durable::ToolCallSource::Model,
                context: bg.clone(),
            })
            .await
            .unwrap();
        assert!(
            matches!(decision, GatewayDecision::Deny { ref message, .. } if message.contains("Executor unavailable while verifying browser profile")),
            "expected fail-closed Deny on CheckProfileState failure, got {decision:?}"
        );
        let _ = harness.close(&bg).await;
    }

    #[test]
    fn compute_scope_digest_is_canonical_sha256_and_field_sensitive() {
        let args_a = serde_json::json!({ "b": 2, "a": 1 });
        let args_b = serde_json::json!({ "a": 1, "b": 2 });
        let base = ScopeDigestParams {
            project_id: "proj-1",
            epoch: 3,
            executor_id: "exec-1",
            executor_generation: "gen-1",
            workspace_root: "/ws",
            task_id: "task-1",
            call_id: "call-1",
            tool_name: "shell",
            args: &args_a,
            allow_sensitive: false,
            mcp_server_id: None,
            mcp_config_digest: None,
            mcp_catalog_digest: None,
        };
        let d1 = compute_scope_digest(&base);
        let d2 = compute_scope_digest(&ScopeDigestParams {
            args: &args_b,
            ..base
        });
        assert_eq!(d1.len(), 64);
        assert!(d1.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(d1, d2, "key order in args must canonicalize identically");

        let d_epoch = compute_scope_digest(&ScopeDigestParams { epoch: 4, ..base });
        let d_sens = compute_scope_digest(&ScopeDigestParams {
            allow_sensitive: true,
            ..base
        });
        let d_mcp = compute_scope_digest(&ScopeDigestParams {
            mcp_server_id: Some("srv-1"),
            mcp_config_digest: Some("cfg-1"),
            mcp_catalog_digest: Some("cat-1"),
            ..base
        });
        assert_ne!(d1, d_epoch);
        assert_ne!(d1, d_sens);
        assert_ne!(d1, d_mcp);
    }
}
