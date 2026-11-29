//! Static `c1.exec` extension registering the 6 workspace/execution tools (`exec_job`, `fs_read`,
//! `fs_write`, `fs_edit`, `fs_list`, `fs_search`) with `C1JobsDoc` durable tracking and automatic
//! `job_attach(cursor)` re-attachment across `c1-execd attach` drops and Core restarts/moves.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use c1_proto::exec::{
    CapabilityDenied, CapabilityKind, JobRecord, JobState, ProxySecretBinding,
    SandboxCapabilities, SandboxTier, SecretValue,
};
use rpi_ai::{TextContent, ToolResultContentBlock};
use rpi_durable::{
    DurableError, Extension, ParkStatus, ROOT_CONVERSATION_ID, ToolDiagnostic, ToolExecuteContext,
    ToolExecutionResult, ToolReplayPolicy, define_tool, parks_doc,
};
use rpi_foundation::JsonValue;
use rpi_schema::{
    ArrayOptions, NumberOptions, StringOptions, arr_with, bool_desc, int_with, obj, opt, req,
    str_desc, str_schema,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::exec_client::{
    ExecClient, ExecClientError, ExecHelloInfo, FsEditRequestParams, FsListParams, FsReadParams,
    FsSearchParams, FsWriteParams, JobAttachParams, JobCancelParams, JobStartParams,
    parse_sandbox_tier,
};
use crate::malleability::{StoredTimelineEvent, c1_timeline_doc, push_timeline_event};
use crate::mcp::c1_mcp_servers_doc;
use crate::mcp_oauth::ShortLivedTokenProvider;
use crate::mcp_secrets::{
    McpSecretStore, is_forbidden_mcp_header_name, is_valid_mcp_header_name,
};
use crate::security::{
    ApprovalGrantSource, RecordBlockedEgressInput, StoredJobRecord, approvals_doc,
    c1_blocked_egress_doc, c1_jobs_doc, c1_policy_rules_doc, c1_security_doc_specs,
    capability_denied_to_gateway_violation, record_blocked_egress_entry,
    resolve_active_egress_hosts,
};
use crate::shared::BoxFuture;

const MAX_IN_DOC_OUTPUT_BYTES: usize = 256 * 1024;
const CURSOR_COMMIT_INTERVAL: Duration = Duration::from_millis(250);
const CURSOR_COMMIT_BYTES: u64 = 256 * 1024;
const MIN_JOB_TIMEOUT_MS: u64 = 1_000;
const MAX_JOB_TIMEOUT_MS: u64 = 3_600_000;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub trait ExecExtensionDeps: Send + Sync + 'static {
    fn project_id(&self) -> &str;
    fn get_exec_client(&self) -> ExecClient;
    fn get_epoch(&self) -> u64;
    fn is_core_closing(&self) -> bool;

    fn mcp_secret_store(&self) -> Option<Arc<dyn McpSecretStore>> {
        None
    }

    fn short_lived_token_provider(&self) -> Option<Arc<dyn ShortLivedTokenProvider>> {
        None
    }

    fn notify_state_change(&self) {}
}

/// Choke-point runner interface used by dynamic module `exec_template` tools so every
/// command execution routes through `run_detached_exec_job` (`C1JobsDoc`, live updates,
/// Core-move re-attachment, `work.abort`, and `lost_on_executor_restart`).
pub trait DetachedJobRunner: Send + Sync {
    fn run_detached_job<'a>(
        &'a self,
        params: DetachedExecJobParams,
        ctx: &'a ToolExecuteContext,
    ) -> BoxFuture<'a, Result<ToolExecutionResult, DurableError>>;
}

impl<T: ExecExtensionDeps> DetachedJobRunner for T {
    fn run_detached_job<'a>(
        &'a self,
        params: DetachedExecJobParams,
        ctx: &'a ToolExecuteContext,
    ) -> BoxFuture<'a, Result<ToolExecutionResult, DurableError>> {
        Box::pin(async move { run_detached_exec_job(self, params, ctx).await })
    }
}

// ─── Pure Detached-Job Lifecycle Transitions (Production + Stateright Model #2) ─

/// Entry decision upon entering or replaying `run_detached_exec_job` for a tool `call_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobEntryAction {
    StartNew,
    AttachExisting {
        job_id: String,
        cursor: u64,
    },
    AlreadyExited {
        job_id: String,
        exit_code: Option<i32>,
        truncated: bool,
    },
    SettleLostOnRestart {
        job_id: String,
        prior_generation: String,
    },
}

/// Pure generation-fenced entry transition for Invariant #2:
/// - Never starts a second execution when `C1JobsDoc` already tracks `call_id`.
/// - If executor `generation` changed and executor did not persist `JobState::Exited`,
///   always settles as `SettleLostOnRestart` (`is_error = true`) instead of replaying.
pub fn decide_job_entry_action(
    tracked: Option<&StoredJobRecord>,
    live_generation: &str,
    executor_status: Option<&JobState>,
) -> JobEntryAction {
    let Some(prior) = tracked else {
        return JobEntryAction::StartNew;
    };
    if prior.state == "lost_on_executor_restart" {
        return JobEntryAction::SettleLostOnRestart {
            job_id: prior.job_id.clone(),
            prior_generation: prior.executor_generation.clone(),
        };
    }
    if prior.state == "exited" {
        return JobEntryAction::AlreadyExited {
            job_id: prior.job_id.clone(),
            exit_code: prior.exit_code,
            truncated: prior.truncated,
        };
    }
    if prior.executor_generation != live_generation {
        if matches!(executor_status, Some(JobState::Exited { .. })) {
            return JobEntryAction::AttachExisting {
                job_id: prior.job_id.clone(),
                cursor: prior.cursor,
            };
        }
        return JobEntryAction::SettleLostOnRestart {
            job_id: prior.job_id.clone(),
            prior_generation: prior.executor_generation.clone(),
        };
    }
    JobEntryAction::AttachExisting {
        job_id: prior.job_id.clone(),
        cursor: prior.cursor,
    }
}

/// Pure reconnect/error decision when `job_attach` terminates with an error or abort signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachErrorAction {
    DetachWithoutCancel,
    CancelAndAbort,
    SettleExited,
    SettleLostOnRestart,
    RetryAttach,
    FailAttach,
}

pub fn decide_attach_error_action(
    aborted: bool,
    is_core_closing: bool,
    tracked_generation: &str,
    reconnected_generation: Option<&str>,
    status_on_reconnect: Option<&JobState>,
    attempt: u32,
    max_attempts: u32,
) -> AttachErrorAction {
    if aborted {
        return if is_core_closing {
            AttachErrorAction::DetachWithoutCancel
        } else {
            AttachErrorAction::CancelAndAbort
        };
    }
    if let Some(new_gen) = reconnected_generation
        && new_gen != tracked_generation
    {
        return if matches!(status_on_reconnect, Some(JobState::Exited { .. })) {
            if attempt.saturating_add(1) < max_attempts {
                AttachErrorAction::RetryAttach
            } else {
                AttachErrorAction::SettleExited
            }
        } else {
            AttachErrorAction::SettleLostOnRestart
        };
    }
    if attempt.saturating_add(1) >= max_attempts {
        AttachErrorAction::FailAttach
    } else {
        AttachErrorAction::RetryAttach
    }
}

/// Pure terminal outcome classifier for a detached executor job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalJobOutcome {
    LostOnRestart,
    Exited {
        exit_code: Option<i32>,
        timed_out: bool,
        is_error: bool,
    },
}

pub fn decide_terminal_job_outcome(state: &JobState, timed_out: bool) -> TerminalJobOutcome {
    match state {
        JobState::LostOnExecutorRestart { .. } => TerminalJobOutcome::LostOnRestart,
        JobState::Exited { exit_code, .. } => TerminalJobOutcome::Exited {
            exit_code: *exit_code,
            timed_out,
            is_error: *exit_code != Some(0) || timed_out,
        },
        JobState::Running { .. } => TerminalJobOutcome::Exited {
            exit_code: None,
            timed_out,
            is_error: true,
        },
    }
}

/// Pure monotonic output-cursor accumulator that deduplicates full AND partially overlapping
/// chunks across `job_attach(cursor)` reconnects without losing or duplicating bytes.
pub fn apply_output_chunk(
    cursor: &mut u64,
    accumulated: &mut String,
    offset: u64,
    data: &str,
    cap_bytes: usize,
) -> bool {
    let chunk_bytes = data.len() as u64;
    let next_cursor = offset.saturating_add(chunk_bytes);
    if next_cursor <= *cursor {
        return false;
    }
    let slice_start = if offset < *cursor {
        let overlap = usize::try_from((*cursor).saturating_sub(offset)).unwrap_or(data.len());
        let mut idx = overlap.min(data.len());
        while idx < data.len() && !data.is_char_boundary(idx) {
            idx += 1;
        }
        idx
    } else {
        0
    };
    *cursor = next_cursor;
    if slice_start < data.len() {
        append_utf8_bounded(accumulated, &data[slice_start..], cap_bytes);
    }
    true
}

/// Ready-to-use `ExecExtensionDeps` backed by `AtomicU64` epoch and `AtomicBool` closing state.
#[derive(Clone)]
pub struct SimpleExecExtensionDeps {
    project_id: String,
    exec_client: ExecClient,
    epoch: Arc<AtomicU64>,
    closing: Arc<AtomicBool>,
}

impl SimpleExecExtensionDeps {
    pub fn new(
        project_id: impl Into<String>,
        exec_client: ExecClient,
        epoch: Arc<AtomicU64>,
        closing: Arc<AtomicBool>,
    ) -> Self {
        Self {
            project_id: project_id.into(),
            exec_client,
            epoch,
            closing,
        }
    }
}

impl ExecExtensionDeps for SimpleExecExtensionDeps {
    fn project_id(&self) -> &str {
        &self.project_id
    }

    fn get_exec_client(&self) -> ExecClient {
        self.exec_client.clone()
    }

    fn get_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn is_core_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }
}

fn format_exec_error_result(code_fallback: &str, err: ExecClientError) -> ToolExecutionResult {
    let diag_code = if err.code.is_empty() {
        code_fallback.to_owned()
    } else {
        err.code.clone()
    };
    let mut details_map = serde_json::Map::new();
    details_map.insert("code".to_owned(), JsonValue::String(diag_code.clone()));
    details_map.insert("message".to_owned(), JsonValue::String(err.message.clone()));

    let mut diag_data = None;
    if let Some(cap) = err.capability_denied.as_deref() {
        if let Ok(cap_val) = serde_json::to_value(cap) {
            details_map.insert("capabilityDenied".to_owned(), cap_val.clone());
            diag_data = Some(cap_val);
        }
        let violation = capability_denied_to_gateway_violation(cap);
        if let Ok(v_val) = serde_json::to_value(&violation) {
            details_map.insert("capabilityViolation".to_owned(), v_val);
        }
    }

    let mut res = ToolExecutionResult::error_text(err.message.clone())
        .with_details(JsonValue::Object(details_map));
    res.diagnostics = Some(vec![ToolDiagnostic {
        level: "error".to_owned(),
        message: format!("[{diag_code}] {}", err.message),
        data: diag_data,
    }]);
    res
}

fn format_job_capability_violations(
    display_out: &mut String,
    details_map: &mut serde_json::Map<String, JsonValue>,
    violations: &[CapabilityDenied],
    is_err: bool,
) -> Option<Vec<ToolDiagnostic>> {
    if violations.is_empty() {
        return None;
    }

    for v in violations {
        let summary_line = match v.kind {
            CapabilityKind::NetworkHost => {
                if v.suggested_grant.is_some() {
                    format!(
                        "Blocked outbound HTTPS to '{}' — {}. [c1-execd] capability denied ({}): {} — {}",
                        v.target,
                        v.reason,
                        v.kind.as_str(),
                        v.target,
                        v.reason
                    )
                } else {
                    format!(
                        "Blocked outbound network to '{}' — {} (blocked by SSRF policy). [c1-execd] capability denied ({}): {} — {}",
                        v.target,
                        v.reason,
                        v.kind.as_str(),
                        v.target,
                        v.reason
                    )
                }
            }
            CapabilityKind::SecretHostMismatch => format!(
                "Blocked credential transmission to unauthorized host '{}' — {}. [c1-execd] capability denied ({}): {} — {}",
                v.target,
                v.reason,
                v.kind.as_str(),
                v.target,
                v.reason
            ),
            _ => format!(
                "[c1-execd] capability denied ({}): {} — {}",
                v.kind.as_str(),
                v.target,
                v.reason
            ),
        };
        if !display_out.contains(&summary_line) {
            if !display_out.is_empty() && !display_out.ends_with('\n') {
                display_out.push('\n');
            }
            display_out.push_str(&summary_line);
        }
    }

    if let Ok(arr_val) = serde_json::to_value(violations) {
        details_map.insert("capabilityViolations".to_owned(), arr_val);
    }
    if let Some(first) = violations.first() {
        if let Ok(cap_val) = serde_json::to_value(first) {
            details_map.insert("capabilityDenied".to_owned(), cap_val);
        }
        let gw_violation = capability_denied_to_gateway_violation(first);
        if let Ok(v_val) = serde_json::to_value(&gw_violation) {
            details_map.insert("capabilityViolation".to_owned(), v_val);
        }
    }

    let level = if is_err { "error" } else { "warning" };
    let diags = violations
        .iter()
        .map(|v| ToolDiagnostic {
            level: level.to_owned(),
            message: format!(
                "[capability_denied:{}] {} — {}",
                v.kind.as_str(),
                v.target,
                v.reason
            ),
            data: serde_json::to_value(v).ok(),
        })
        .collect();
    Some(diags)
}

async fn has_explicit_call_approval(
    ctx: &ToolExecuteContext,
    epoch: u64,
    hello: &ExecHelloInfo,
    require_sensitive: bool,
    require_tier3: bool,
) -> Result<bool, DurableError> {
    let approvals = ctx
        .session
        .snapshot_conversation(approvals_doc(), ctx.conversation_id, &ctx.context)
        .await?;
    let Some(entry) = approvals.as_ref().and_then(|st| st.items.get(&ctx.call_id)) else {
        return Ok(false);
    };

    if entry.grant_source != ApprovalGrantSource::Explicit
        || (require_sensitive && !entry.allow_sensitive)
        || (require_tier3 && entry.tier < 3)
        || entry.epoch != epoch
        || entry.executor_id != hello.executor_id
        || entry.executor_generation != hello.generation
        || entry.workspace_root != hello.workspace_root
    {
        return Ok(false);
    }

    if entry.status == "approved" {
        return Ok(true);
    }

    // Also recognize resolution via `Harness::resolve_park` on `ParksDoc` when `entry` was parked
    // by `C1SecurityGate` for this exact `(call_id, scope_digest, epoch)`.
    let parks = ctx
        .session
        .snapshot_conversation(parks_doc(), ctx.conversation_id, &ctx.context)
        .await?;
    if let Some(parked) = parks.as_ref().and_then(|p| p.parks.get(&ctx.call_id))
        && parked.status == ParkStatus::Approved
        && parked
            .payload
            .get("scopeDigest")
            .and_then(JsonValue::as_str)
            == Some(entry.scope_digest.as_str())
    {
        return Ok(true);
    }

    Ok(false)
}

async fn has_explicit_sensitive_approval(
    ctx: &ToolExecuteContext,
    epoch: u64,
    hello: &ExecHelloInfo,
) -> Result<bool, DurableError> {
    has_explicit_call_approval(ctx, epoch, hello, true, true).await
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedExecJobParams {
    pub command: String,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub sandbox: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<i64>,
    #[serde(default)]
    pub allow_secrets: Option<bool>,
    #[serde(default)]
    pub credentials: Vec<String>,
    #[serde(default)]
    pub idempotency_prefix: Option<String>,
    #[serde(default)]
    pub trim_output: bool,
}

fn sanitize_proxy_token_segment(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_owned();
    if trimmed.is_empty() {
        "CRED".to_owned()
    } else {
        trimmed
    }
}

fn allocate_exec_placeholder_token(
    used: &mut BTreeSet<String>,
    preferred_suffix: &str,
    server_slug: &str,
) -> String {
    const PREFIX: &str = "C1_PROXY_TOKEN_";
    const MAX_SUFFIX: usize = 96; // keeps full env var name well under 128-byte limit
    let trim_seg = |s: &str, max: usize| -> String {
        s.chars().take(max).collect::<String>().trim_matches('_').to_owned()
    };
    let pref = trim_seg(preferred_suffix, MAX_SUFFIX);
    let srv = trim_seg(server_slug, 32);
    let primary = format!("{PREFIX}{pref}");
    if used.insert(primary.clone()) {
        return primary;
    }
    let scoped = format!("{PREFIX}{srv}_{}", trim_seg(&pref, MAX_SUFFIX.saturating_sub(srv.len() + 1)));
    if used.insert(scoped.clone()) {
        return scoped;
    }
    let base_scoped = trim_seg(&format!("{srv}_{pref}"), MAX_SUFFIX.saturating_sub(8));
    let mut n = 2u32;
    loop {
        let candidate = format!("{PREFIX}{base_scoped}_{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n = n.saturating_add(1);
    }
}

async fn resolve_exec_job_capabilities(
    deps: &dyn ExecExtensionDeps,
    ctx: &ToolExecuteContext,
    sandbox: SandboxTier,
    epoch: u64,
    hello: &ExecHelloInfo,
    credentials: &[String],
) -> Result<Option<SandboxCapabilities>, String> {
    if sandbox == SandboxTier::Unsandboxed {
        if !credentials.is_empty() {
            return Err(
                "Refusing zero-secret proxy credentials on unsandboxed exec_job; use a sandboxed tier"
                    .to_owned(),
            );
        }
        return Ok(None);
    }

    let root_exists = ctx
        .session
        .storage()
        .conversation(ROOT_CONVERSATION_ID, &ctx.context)
        .await
        .ok()
        .flatten()
        .is_some();

    let policy_state = if root_exists {
        ctx.session
            .snapshot_conversation(c1_policy_rules_doc(), ROOT_CONVERSATION_ID, &ctx.context)
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let mut allowed_hosts_set: BTreeSet<String> = resolve_active_egress_hosts(
        policy_state.as_ref(),
        deps.project_id(),
        epoch,
        &hello.executor_id,
        &hello.generation,
        &hello.workspace_root,
    )
    .into_iter()
    .collect();

    let mut bound_secrets = Vec::new();
    if !credentials.is_empty() {
        let Some(secret_store) = deps.mcp_secret_store() else {
            return Err(
                "Host-local credential store is unavailable for exec_job proxy bindings".to_owned(),
            );
        };
        let mcp_servers_state = if root_exists {
            ctx.session
                .snapshot_conversation(c1_mcp_servers_doc(), ROOT_CONVERSATION_ID, &ctx.context)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let mut used_tokens = BTreeSet::new();
        let mut seen_servers = BTreeSet::new();
        for raw_srv in credentials {
            let sid = raw_srv.trim().to_ascii_lowercase();
            if sid.is_empty() || !seen_servers.insert(sid.clone()) {
                continue;
            }
            let bundle = secret_store
                .get_secret(deps.project_id(), &sid)
                .await
                .map_err(|e| format!("Failed reading host-local secret for '{sid}': {e}"))?
                .ok_or_else(|| {
                    format!(
                        "No host-local credential bundle found for '{sid}'. Configure it via mcp.set_secret first."
                    )
                })?;

            let allow_private_net = mcp_servers_state
                .as_ref()
                .and_then(|d| d.items.get(&sid))
                .is_some_and(|s| s.allow_private_network);

            let oauth_lease = if bundle.oauth.is_some() {
                let Some(token_provider) = deps.short_lived_token_provider() else {
                    return Err(format!(
                        "Short-lived OAuth token provider is unavailable for credential '{sid}'"
                    ));
                };
                token_provider
                    .resolve_proxy_token(deps.project_id(), &sid, allow_private_net)
                    .await?
            } else {
                None
            };

            let mut clean_secret_hosts = Vec::new();
            let mut seen_secret_hosts = BTreeSet::new();
            for host in &bundle.allowed_hosts {
                if let Ok(norm) = c1_proto::core::normalize_egress_host_pattern(host)
                    && seen_secret_hosts.insert(norm.clone())
                {
                    allowed_hosts_set.insert(norm.clone());
                    clean_secret_hosts.push(norm);
                }
            }
            if let Some(ref lease) = oauth_lease {
                for host in &lease.allowed_hosts {
                    if let Ok(norm) = c1_proto::core::normalize_egress_host_pattern(host)
                        && seen_secret_hosts.insert(norm.clone())
                    {
                        allowed_hosts_set.insert(norm.clone());
                        clean_secret_hosts.push(norm);
                    }
                }
            }
            if clean_secret_hosts.is_empty() {
                return Err(format!(
                    "Refusing to bind credential '{sid}' into exec_job because allowedHosts is empty; bind explicit allowedHosts first"
                ));
            }
            let srv_slug = sanitize_proxy_token_segment(&sid, 32);

            if let Some(lease) = oauth_lease {
                let placeholder = allocate_exec_placeholder_token(
                    &mut used_tokens,
                    &format!("{srv_slug}_OAUTH_TOKEN"),
                    &srv_slug,
                );
                bound_secrets.push(ProxySecretBinding {
                    placeholder_token: placeholder,
                    header_name: lease.header_name,
                    secret_material: lease.header_value,
                    allowed_hosts: clean_secret_hosts.clone(),
                });
            }

            if let Some(ref bearer) = bundle.bearer_token {
                let placeholder = allocate_exec_placeholder_token(
                    &mut used_tokens,
                    &format!("{srv_slug}_TOKEN"),
                    &srv_slug,
                );
                bound_secrets.push(ProxySecretBinding {
                    placeholder_token: placeholder,
                    header_name: "Authorization".to_owned(),
                    secret_material: SecretValue::new(bearer.clone()),
                    allowed_hosts: clean_secret_hosts.clone(),
                });
            }
            for (hdr, val) in &bundle.headers {
                let hdr_trimmed = hdr.trim();
                if hdr_trimmed.is_empty()
                    || !is_valid_mcp_header_name(hdr_trimmed)
                    || is_forbidden_mcp_header_name(hdr_trimmed)
                {
                    continue;
                }
                let hdr_slug = sanitize_proxy_token_segment(hdr_trimmed, 48);
                let placeholder = allocate_exec_placeholder_token(
                    &mut used_tokens,
                    &format!("{srv_slug}_{hdr_slug}"),
                    &srv_slug,
                );
                bound_secrets.push(ProxySecretBinding {
                    placeholder_token: placeholder,
                    header_name: hdr_trimmed.to_owned(),
                    secret_material: SecretValue::new(val.clone()),
                    allowed_hosts: clean_secret_hosts.clone(),
                });
            }
            for (env_k, val) in &bundle.env {
                let key_slug = sanitize_proxy_token_segment(env_k, 48);
                let placeholder =
                    allocate_exec_placeholder_token(&mut used_tokens, &key_slug, &srv_slug);
                bound_secrets.push(ProxySecretBinding {
                    placeholder_token: placeholder,
                    header_name: "*".to_owned(),
                    secret_material: SecretValue::new(val.clone()),
                    allowed_hosts: clean_secret_hosts.clone(),
                });
            }
        }
    }

    let allowed_network_hosts: Vec<String> = allowed_hosts_set.into_iter().collect();

    Ok(Some(SandboxCapabilities {
        tier: sandbox,
        extra_ro_mounts: Vec::new(),
        extra_rw_mounts: Vec::new(),
        env_allowlist: Vec::new(),
        allowed_network_hosts,
        bound_secrets,
        synthetic_home: true,
        enforce_egress_proxy: true,
    }))
}

fn append_utf8_bounded(acc: &mut String, chunk: &str, cap_bytes: usize) {
    if acc.len() >= cap_bytes {
        return;
    }
    let rem = cap_bytes - acc.len();
    if chunk.len() <= rem {
        acc.push_str(chunk);
        return;
    }
    let valid_end = chunk
        .char_indices()
        .take_while(|(idx, ch)| idx + ch.len_utf8() <= rem)
        .last()
        .map_or(0, |(idx, ch)| idx + ch.len_utf8());
    acc.push_str(&chunk[..valid_end]);
}

pub async fn run_detached_exec_job(
    deps: &dyn ExecExtensionDeps,
    params: DetachedExecJobParams,
    ctx: &ToolExecuteContext,
) -> Result<ToolExecutionResult, DurableError> {
    let Some(sandbox): Option<SandboxTier> = parse_sandbox_tier(params.sandbox.as_deref()) else {
        let msg = format!(
            "Invalid sandbox tier {:?}; expected read_only, workspace_write, workspace_write_net, or unsandboxed",
            params.sandbox
        );
        return Ok(ToolExecutionResult::error_text(msg));
    };

    let timeout_ms: Option<u64> = match params.timeout_ms {
        None => None,
        Some(raw) => match u64::try_from(raw) {
            Ok(val) if (MIN_JOB_TIMEOUT_MS..=MAX_JOB_TIMEOUT_MS).contains(&val) => Some(val),
            _ => {
                let msg = format!(
                    "Invalid timeoutMs {raw}; expected integer in {MIN_JOB_TIMEOUT_MS}..={MAX_JOB_TIMEOUT_MS}"
                );
                return Ok(ToolExecutionResult::error_text(msg));
            }
        },
    };

    let exec_client = deps.get_exec_client();
    let prefix = params.idempotency_prefix.as_deref().unwrap_or("c1.exec");
    let idempotency_key = format!("{prefix}:{}:{}", ctx.conversation_id, ctx.call_id);
    let epoch = deps.get_epoch();

    let hello = match exec_client.hello().await {
        Ok(h) => h,
        Err(err) => return Ok(format_exec_error_result("exec_hello_failed", err)),
    };

    let existing_jobs = ctx
        .session
        .snapshot_conversation(c1_jobs_doc(), ctx.conversation_id, &ctx.context)
        .await?;
    let mut tracked = existing_jobs
        .as_ref()
        .and_then(|st| st.items.get(&ctx.call_id))
        .cloned();

    let prior_exec_status = if let Some(ref prior) = tracked
        && prior.state != "exited"
        && prior.state != "lost_on_executor_restart"
        && prior.executor_generation != hello.generation
    {
        exec_client
            .job_status(&prior.job_id)
            .await
            .ok()
            .map(|r| r.state)
    } else {
        None
    };

    match decide_job_entry_action(tracked.as_ref(), &hello.generation, prior_exec_status.as_ref()) {
        JobEntryAction::SettleLostOnRestart {
            job_id,
            prior_generation,
        } => {
            let conv_id = ctx.conversation_id;
            let call_id = ctx.call_id.clone();
            ctx.session
                .commit(
                    move |tx| {
                        let call_id = call_id.clone();
                        async move {
                            let mut doc = tx.conversation_doc(c1_jobs_doc(), conv_id).await?;
                            if let Some(item) = doc.items.get_mut(&call_id) {
                                item.state = "lost_on_executor_restart".to_owned();
                                doc.flush()?;
                            }
                            Ok(())
                        }
                    },
                    &ctx.context,
                )
                .await?;

            let prior_out = tracked
                .as_ref()
                .map(|p| p.accumulated_output.clone())
                .unwrap_or_default();
            let prior_exec_id = tracked
                .as_ref()
                .map(|p| p.executor_id.as_str())
                .unwrap_or(hello.executor_id.as_str());
            let msg = format!(
                "Job {job_id} was running when executor {prior_exec_id} restarted (prior generation {prior_generation}, current {}). Outcome is uncertain; command was NOT replayed.",
                hello.generation
            );
            return Ok(
                ToolExecutionResult::error_text(msg).with_details(serde_json::json!({
                    "jobId": job_id,
                    "status": "lost_on_executor_restart",
                    "exitCode": null,
                    "output": prior_out,
                    "truncated": false,
                    "timedOut": false,
                })),
            );
        }
        JobEntryAction::AlreadyExited {
            job_id,
            exit_code,
            truncated,
        } => {
            let prior_out = tracked
                .as_ref()
                .map(|p| p.accumulated_output.clone())
                .unwrap_or_default();
            let normalized_out = if params.trim_output {
                prior_out.trim()
            } else {
                prior_out.as_str()
            };
            let exit_label = exit_code.map_or_else(|| "null".to_owned(), |c| c.to_string());
            let display_out = if !normalized_out.is_empty() {
                normalized_out.to_owned()
            } else {
                format!("(Command completed with no output; exit_code={exit_label})")
            };
            let is_err = exit_code != Some(0);
            let mut res = if is_err {
                ToolExecutionResult::error_text(display_out)
            } else {
                ToolExecutionResult::text(display_out)
            };
            res.details = Some(serde_json::json!({
                "jobId": job_id,
                "status": "exited",
                "exitCode": exit_code,
                "output": prior_out,
                "truncated": truncated,
                "timedOut": false,
            }));
            return Ok(res);
        }
        JobEntryAction::AttachExisting { .. } => {}
        JobEntryAction::StartNew => {
            let approvals = ctx
                .session
                .snapshot_conversation(approvals_doc(), ctx.conversation_id, &ctx.context)
                .await?;
            let approval_digest = approvals
                .as_ref()
                .and_then(|st| st.items.get(&ctx.call_id))
                .map(|e| e.scope_digest.clone())
                .unwrap_or_else(|| format!("approved:{}", ctx.call_id));

            let mut allow_sensitive = false;
            if params.allow_secrets == Some(true) {
                if !has_explicit_sensitive_approval(ctx, epoch, &hello).await? {
                    let msg = "Refusing exec_job with allowSecrets=true without an explicit sensitive-access approval for this call";
                    return Ok(ToolExecutionResult::error_text(msg));
                }
                allow_sensitive = true;
            }
            if !params.credentials.is_empty()
                && !has_explicit_call_approval(ctx, epoch, &hello, false, true).await?
            {
                let msg = "Refusing exec_job with zero-secret proxy credentials without an explicit Tier-3 approval for this call";
                return Ok(ToolExecutionResult::error_text(msg));
            }

            let capabilities = match resolve_exec_job_capabilities(
                deps,
                ctx,
                sandbox,
                epoch,
                &hello,
                &params.credentials,
            )
            .await
            {
                Ok(caps) => caps,
                Err(msg) => return Ok(ToolExecutionResult::error_text(msg)),
            };

            #[allow(clippy::disallowed_methods)]
            let started = match exec_client
                .job_start(JobStartParams {
                    project_id: deps.project_id().to_owned(),
                    epoch,
                    idempotency_key: idempotency_key.clone(),
                    command: params.command.clone(),
                    cwd: params.cwd.clone(),
                    sandbox,
                    timeout_ms,
                    allow_sensitive,
                    capabilities,
                    expected_hello: Some(hello.clone()),
                })
                .await
            {
                Ok(res) => res,
                Err(err) => return Ok(format_exec_error_result("job_start_failed", err)),
            };

            let record = StoredJobRecord {
                call_id: ctx.call_id.clone(),
                idempotency_key: idempotency_key.clone(),
                job_id: started.job.job_id.clone(),
                executor_id: started.hello.executor_id,
                executor_generation: started.hello.generation,
                started_at_epoch: epoch,
                cursor: 0,
                state: "running".to_owned(),
                exit_code: None,
                truncated: false,
                approved_scope_digest: approval_digest,
                accumulated_output: String::new(),
            };

            let conv_id = ctx.conversation_id;
            let call_id = ctx.call_id.clone();
            let record_for_tx = record.clone();
            ctx.session
                .commit(
                    move |tx| {
                        let call_id = call_id.clone();
                        let rec = record_for_tx.clone();
                        async move {
                            let mut doc = tx.conversation_doc(c1_jobs_doc(), conv_id).await?;
                            doc.items.insert(call_id, rec);
                            doc.flush()?;
                            Ok(())
                        }
                    },
                    &ctx.context,
                )
                .await?;
            tracked = Some(record);
        }
    }

    let Some(tracked_job) = tracked else {
        return Err(DurableError::custom(
            "Failed to initialize tracked job state",
        ));
    };

    let mut cursor = tracked_job.cursor;
    let mut accumulated = tracked_job.accumulated_output.clone();
    let mut last_committed_cursor = cursor;
    let mut last_commit_at: Option<Instant> = None;

    if !accumulated.is_empty() {
        ctx.emit_update(rpi_durable::ToolUpdate {
            content: Some(vec![ToolResultContentBlock::Text(TextContent::new(
                accumulated.clone(),
            ))]),
            details: None,
            diagnostics: None,
        });
    }

    const MAX_ATTACH_ATTEMPTS: u32 = 20;
    let mut final_job: Option<JobRecord> = None;
    for attempt in 0..MAX_ATTACH_ATTEMPTS {
        #[allow(clippy::disallowed_methods)]
        let attach_res = exec_client
            .job_attach(
                JobAttachParams {
                    job_id: tracked_job.job_id.clone(),
                    epoch: deps.get_epoch(),
                    cursor,
                    signal: ctx.context.abort_signal().cloned(),
                },
                |offset, data| {
                    let should_apply = apply_output_chunk(
                        &mut cursor,
                        &mut accumulated,
                        offset,
                        &data,
                        MAX_IN_DOC_OUTPUT_BYTES,
                    );
                    if should_apply {
                        ctx.emit_update(rpi_durable::ToolUpdate {
                            content: Some(vec![ToolResultContentBlock::Text(TextContent::new(
                                accumulated.clone(),
                            ))]),
                            details: None,
                            diagnostics: None,
                        });
                    }

                    let should_commit = should_apply
                        && (last_commit_at.is_none_or(|t| t.elapsed() >= CURSOR_COMMIT_INTERVAL)
                            || cursor.saturating_sub(last_committed_cursor) >= CURSOR_COMMIT_BYTES);

                    let session = ctx.session.clone();
                    let conv_id = ctx.conversation_id;
                    let call_id = ctx.call_id.clone();
                    let run_ctx = ctx.context.clone();
                    let snap_cursor = cursor;
                    let snap_acc = if should_commit {
                        last_committed_cursor = cursor;
                        last_commit_at = Some(Instant::now());
                        Some(accumulated.clone())
                    } else {
                        None
                    };

                    async move {
                        if let Some(acc_val) = snap_acc {
                            let _ = session
                                .commit(
                                    move |tx| {
                                        let call_id = call_id.clone();
                                        let acc_val = acc_val.clone();
                                        async move {
                                            let mut doc =
                                                tx.conversation_doc(c1_jobs_doc(), conv_id).await?;
                                            if let Some(item) = doc.items.get_mut(&call_id) {
                                                item.cursor = snap_cursor;
                                                item.accumulated_output = acc_val;
                                                doc.flush()?;
                                            }
                                            Ok(())
                                        }
                                    },
                                    &run_ctx,
                                )
                                .await;
                        }
                    }
                },
            )
            .await;

        match attach_res {
            Ok(done_job) => {
                final_job = Some(done_job);
                break;
            }
            Err(err) => {
                if ctx.context.is_aborted() {
                    match decide_attach_error_action(
                        true,
                        deps.is_core_closing(),
                        &tracked_job.executor_generation,
                        None,
                        None,
                        attempt,
                        MAX_ATTACH_ATTEMPTS,
                    ) {
                        AttachErrorAction::CancelAndAbort => {
                            if let Ok(live_hello) = exec_client.hello().await {
                                let _ = exec_client
                                    .job_cancel(JobCancelParams {
                                        project_id: deps.project_id().to_owned(),
                                        epoch: deps.get_epoch(),
                                        job_id: tracked_job.job_id.clone(),
                                        idempotency_key: idempotency_key.clone(),
                                        expected_hello: Some(live_hello),
                                    })
                                    .await;
                            }
                            return Err(DurableError::Aborted(err.message));
                        }
                        _ => {
                            return Err(DurableError::Aborted(err.message));
                        }
                    }
                }

                tokio::time::sleep(Duration::from_millis(250)).await;
                let re_hello = exec_client.reconnect().await.ok();
                let re_gen = re_hello.as_ref().map(|h| h.generation.as_str());
                let status_on_reconnect = if re_gen.is_some_and(|g| g != tracked_job.executor_generation) {
                    exec_client.job_status(&tracked_job.job_id).await.ok()
                } else {
                    None
                };

                match decide_attach_error_action(
                    false,
                    deps.is_core_closing(),
                    &tracked_job.executor_generation,
                    re_gen,
                    status_on_reconnect.as_ref().map(|r| &r.state),
                    attempt,
                    MAX_ATTACH_ATTEMPTS,
                ) {
                    AttachErrorAction::SettleExited => {
                        final_job = status_on_reconnect;
                        break;
                    }
                    AttachErrorAction::SettleLostOnRestart => {
                        let gen_str = re_hello
                            .map(|h| h.generation)
                            .unwrap_or_else(|| tracked_job.executor_generation.clone());
                        final_job = Some(JobRecord {
                            job_id: tracked_job.job_id.clone(),
                            project_id: deps.project_id().to_owned(),
                            idempotency_key: idempotency_key.clone(),
                            generation: gen_str,
                            owner_epoch: deps.get_epoch(),
                            command: params.command.clone(),
                            cwd: params.cwd.clone().unwrap_or_default(),
                            sandbox,
                            started_at_ms: 0,
                            bytes_written: cursor,
                            truncated: false,
                            cancel_requested: false,
                            timed_out: false,
                            capability_violations: Vec::new(),
                            state: JobState::LostOnExecutorRestart {
                                prior_generation: tracked_job.executor_generation.clone(),
                            },
                        });
                        break;
                    }
                    AttachErrorAction::FailAttach => {
                        return Ok(format_exec_error_result("job_attach_failed", err));
                    }
                    AttachErrorAction::RetryAttach
                    | AttachErrorAction::DetachWithoutCancel
                    | AttachErrorAction::CancelAndAbort => {}
                }
            }
        }
    }

    let Some(completed_job) = final_job else {
        return Err(DurableError::custom(format!(
            "Failed to collect terminal state for job {}",
            tracked_job.job_id
        )));
    };

    let (exit_code, timed_out, is_err) = match decide_terminal_job_outcome(
        &completed_job.state,
        completed_job.timed_out,
    ) {
        TerminalJobOutcome::LostOnRestart => {
            let conv_id = ctx.conversation_id;
            let call_id = ctx.call_id.clone();
            let final_cursor = cursor;
            let final_acc = accumulated.clone();
            ctx.session
                .commit(
                    move |tx| {
                        let call_id = call_id.clone();
                        let final_acc = final_acc.clone();
                        async move {
                            let mut doc = tx.conversation_doc(c1_jobs_doc(), conv_id).await?;
                            if let Some(item) = doc.items.get_mut(&call_id) {
                                item.state = "lost_on_executor_restart".to_owned();
                                item.cursor = final_cursor;
                                item.accumulated_output = final_acc;
                                doc.flush()?;
                            }
                            Ok(())
                        }
                    },
                    &ctx.context,
                )
                .await?;

            let msg = format!(
                "Job {} lost on executor restart; outcome is uncertain. Command was NOT replayed.",
                completed_job.job_id
            );
            return Ok(
                ToolExecutionResult::error_text(msg).with_details(serde_json::json!({
                    "jobId": completed_job.job_id,
                    "status": "lost_on_executor_restart",
                    "exitCode": null,
                    "output": accumulated,
                    "truncated": completed_job.truncated,
                    "timedOut": false,
                })),
            );
        }
        TerminalJobOutcome::Exited {
            exit_code,
            timed_out,
            is_error,
        } => (exit_code, timed_out, is_error),
    };
    let truncated = completed_job.truncated;

    {
        let conv_id = ctx.conversation_id;
        let call_id = ctx.call_id.clone();
        let final_cursor = cursor;
        let final_acc = accumulated.clone();
        ctx.session
            .commit(
                move |tx| {
                    let call_id = call_id.clone();
                    let final_acc = final_acc.clone();
                    async move {
                        let mut doc = tx.conversation_doc(c1_jobs_doc(), conv_id).await?;
                        if let Some(item) = doc.items.get_mut(&call_id) {
                            item.state = "exited".to_owned();
                            item.exit_code = exit_code;
                            item.truncated = truncated;
                            item.cursor = final_cursor;
                            item.accumulated_output = final_acc;
                            doc.flush()?;
                        }
                        Ok(())
                    }
                },
                &ctx.context,
            )
            .await?;
    }

    let normalized_out = if params.trim_output {
        accumulated.trim()
    } else {
        accumulated.as_str()
    };
    let exit_label = exit_code.map_or_else(|| "null".to_owned(), |c| c.to_string());
    let mut display_out = if !normalized_out.is_empty() {
        normalized_out.to_owned()
    } else if timed_out {
        "(Command timed out with no output)".to_owned()
    } else {
        format!("(Command completed with no output; exit_code={exit_label})")
    };
    if timed_out && !display_out.contains("timed out") {
        display_out.push_str("\n[c1-execd] job timed out");
    }

    let status_str = if timed_out { "timed_out" } else { "exited" };
    let mut details_map = serde_json::Map::new();
    details_map.insert(
        "jobId".to_owned(),
        JsonValue::String(completed_job.job_id.clone()),
    );
    details_map.insert(
        "status".to_owned(),
        JsonValue::String(status_str.to_owned()),
    );
    details_map.insert(
        "exitCode".to_owned(),
        exit_code.map_or(JsonValue::Null, JsonValue::from),
    );
    details_map.insert("output".to_owned(), JsonValue::String(accumulated));
    details_map.insert("truncated".to_owned(), JsonValue::Bool(truncated));
    details_map.insert("timedOut".to_owned(), JsonValue::Bool(timed_out));

    let diagnostics = format_job_capability_violations(
        &mut display_out,
        &mut details_map,
        &completed_job.capability_violations,
        is_err,
    );

    if !completed_job.capability_violations.is_empty() {
        let violations = completed_job.capability_violations.clone();
        let source = params
            .idempotency_prefix
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .unwrap_or("exec_job")
            .to_owned();
        let call_id = ctx.call_id.clone();
        let chat_id_str = ctx.conversation_id.to_string();
        let violation_epoch = deps.get_epoch();
        let exec_id = tracked_job.executor_id.clone();
        let exec_gen = tracked_job.executor_generation.clone();
        let ws_root = hello.workspace_root.clone();
        let now_ms = now_unix_ms();

        let violations_for_egress = violations.clone();
        let source_for_egress = source.clone();
        let call_id_for_egress = call_id.clone();
        let _ = ctx
            .session
            .commit(
                move |tx| {
                    let violations = violations_for_egress.clone();
                    let source = source_for_egress.clone();
                    let call_id = call_id_for_egress.clone();
                    let exec_id = exec_id.clone();
                    let exec_gen = exec_gen.clone();
                    let ws_root = ws_root.clone();
                    async move {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let mut blocked_doc = tx
                            .conversation_doc(c1_blocked_egress_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        for denied in &violations {
                            if matches!(
                                denied.kind,
                                CapabilityKind::NetworkHost | CapabilityKind::SecretHostMismatch
                            ) {
                                record_blocked_egress_entry(
                                    &mut blocked_doc,
                                    &RecordBlockedEgressInput {
                                        denied,
                                        source: &source,
                                        call_id: Some(&call_id),
                                        epoch: violation_epoch,
                                        executor_id: &exec_id,
                                        executor_generation: &exec_gen,
                                        workspace_root: &ws_root,
                                        now_ms,
                                    },
                                );
                            }
                        }
                        blocked_doc.flush()?;
                        Ok(())
                    }
                },
                &ctx.context,
            )
            .await;

        let _ = ctx
            .session
            .commit(
                move |tx| {
                    let violations = violations.clone();
                    let source = source.clone();
                    let chat_id_str = chat_id_str.clone();
                    async move {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            return Ok(());
                        }
                        let mut tl = tx
                            .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        for denied in &violations {
                            let title = match denied.kind {
                                CapabilityKind::NetworkHost => {
                                    format!("Blocked outbound HTTPS to {}", denied.target)
                                }
                                CapabilityKind::SecretHostMismatch => {
                                    format!(
                                        "Blocked secret transmission to {}",
                                        denied.target
                                    )
                                }
                                _ => format!(
                                    "Blocked {} ({})",
                                    denied.kind.as_str(),
                                    denied.target
                                ),
                            };
                            let short = &Uuid::new_v4().simple().to_string()[..12];
                            push_timeline_event(
                                &mut tl,
                                StoredTimelineEvent {
                                    event_id: format!("tl-{short}"),
                                    kind: "capability_denied".to_owned(),
                                    source: source.clone(),
                                    title,
                                    detail: Some(denied.reason.clone()),
                                    chat_id: Some(chat_id_str.clone()),
                                    entry_id: None,
                                    created_at_ms: now_ms,
                                },
                            );
                        }
                        tl.flush()?;
                        Ok(())
                    }
                },
                &ctx.context,
            )
            .await;

        deps.notify_state_change();
    }

    let mut res = if is_err {
        ToolExecutionResult::error_text(display_out)
    } else {
        ToolExecutionResult::text(display_out)
    };
    res.details = Some(JsonValue::Object(details_map));
    res.diagnostics = diagnostics;
    Ok(res)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsReadToolArgs {
    path: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsWriteToolArgs {
    path: String,
    content: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsEditToolArgs {
    path: String,
    #[serde(default)]
    start_line: Option<u64>,
    #[serde(default)]
    start_hash: Option<String>,
    #[serde(default)]
    end_line: Option<u64>,
    #[serde(default)]
    end_hash: Option<String>,
    #[serde(default)]
    old_text: Option<String>,
    new_text: String,
    #[serde(default)]
    replace_all: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsListToolArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    max_depth: Option<u32>,
    #[serde(default)]
    include_hidden: Option<bool>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FsSearchToolArgs {
    query: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    case_sensitive: Option<bool>,
    #[serde(default)]
    file_pattern: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

/// Builds the static `"c1.exec"` extension registering `exec_job`, `fs_edit`, `fs_list`,
/// `fs_read`, `fs_search`, and `fs_write` in canonical alphabetical order along with C1's
/// durable security/job documents.
pub fn create_exec_extension(deps: Arc<dyn ExecExtensionDeps>) -> Extension {
    let exec_job_params = obj([
        (
            "command",
            req(str_desc("Shell command to execute on the detached c1-execd daemon.")),
        ),
        (
            "cwd",
            opt(str_desc("Optional workspace-relative working directory.")),
        ),
        (
            "sandbox",
            opt(str_desc(
                "OS sandbox tier: 'read_only', 'workspace_write' (default), 'workspace_write_net', or 'unsandboxed'.",
            )),
        ),
        (
            "timeoutMs",
            opt(int_with(NumberOptions {
                description: Some(
                    "Optional command timeout in milliseconds (default 300000, range 1000..=3600000)."
                        .to_owned(),
                ),
                ..NumberOptions::default()
            })),
        ),
        (
            "allowSecrets",
            opt(bool_desc(
                "Allow reading/writing sensitive workspace secret files (.env*, *.pem, *.key, etc.). Always requires explicit Tier-3 approval (default false).",
            )),
        ),
        (
            "credentials",
            opt(arr_with(
                str_schema(),
                ArrayOptions {
                    description: Some(
                        "Optional list of configured MCP serverIds whose host-bound credentials should be injected strictly by the outer egress proxy via C1_PROXY_TOKEN_* env placeholders (child never sees raw secrets; always requires explicit Tier-3 approval)."
                            .to_owned(),
                    ),
                    ..ArrayOptions::default()
                },
            )),
        ),
    ]);

    let deps_exec = Arc::clone(&deps);
    let mut exec_job_tool = define_tool(
        "exec_job",
        "Run a detached shell command on c1-execd with OS sandboxing and durable re-attachment across Core moves.",
        exec_job_params,
        move |args: DetachedExecJobParams, ctx: ToolExecuteContext| {
            let deps = Arc::clone(&deps_exec);
            async move { run_detached_exec_job(deps.as_ref(), args, &ctx).await }
        },
    );
    exec_job_tool.replay = ToolReplayPolicy::Safe;

    let fs_read_params = obj([
        (
            "path",
            req(str_desc("Workspace-relative file path to read.")),
        ),
        (
            "offset",
            opt(int_with(NumberOptions {
                description: Some("1-indexed starting line number (default 1).".to_owned()),
                ..NumberOptions::default()
            })),
        ),
        (
            "limit",
            opt(int_with(NumberOptions {
                description: Some(
                    "Maximum number of lines to read (default 200, max 1000).".to_owned(),
                ),
                ..NumberOptions::default()
            })),
        ),
    ]);

    let deps_read = Arc::clone(&deps);
    let mut fs_read_tool = define_tool(
        "fs_read",
        "Read a workspace-contained file with `<line>:<2-char-hash>| <content>` hashline prefixes and pagination (Tier-1 auto-ticketed for non-sensitive files).",
        fs_read_params,
        move |args: FsReadToolArgs, ctx: ToolExecuteContext| {
            let deps = Arc::clone(&deps_read);
            async move {
                let client = deps.get_exec_client();
                let epoch = deps.get_epoch();
                let hello = match client.hello().await {
                    Ok(h) => h,
                    Err(e) => return Ok(format_exec_error_result("fs_read_failed", e)),
                };
                let allow_sensitive = has_explicit_sensitive_approval(&ctx, epoch, &hello).await?;
                match client
                    .fs_read_slice(FsReadParams {
                        project_id: deps.project_id().to_owned(),
                        epoch,
                        path: args.path,
                        offset: Some(args.offset.unwrap_or(1)),
                        limit: Some(args.limit.unwrap_or(200)),
                        hashline: Some(true),
                        allow_sensitive,
                        expected_hello: Some(hello),
                    })
                    .await
                {
                    Ok(res) => {
                        let header = if res.total_lines == 0 {
                            format!("[{} (empty file, 0 lines)]", res.path)
                        } else {
                            let trunc_note = if res.truncated {
                                " (truncated; pass offset to read more)"
                            } else {
                                ""
                            };
                            format!(
                                "[{} lines {}-{} of {}{trunc_note}]",
                                res.path, res.start_line, res.end_line, res.total_lines
                            )
                        };
                        let text = if res.content.is_empty() {
                            header
                        } else {
                            format!("{header}\n{}", res.content)
                        };
                        Ok(
                            ToolExecutionResult::text(text).with_details(serde_json::json!({
                                "path": res.path,
                                "content": res.content,
                                "totalLines": res.total_lines,
                                "startLine": res.start_line,
                                "endLine": res.end_line,
                                "truncated": res.truncated,
                            })),
                        )
                    }
                    Err(err) => Ok(format_exec_error_result("fs_read_failed", err)),
                }
            }
        },
    );
    fs_read_tool.replay = ToolReplayPolicy::Safe;

    let fs_edit_params = obj([
        (
            "path",
            req(str_desc("Workspace-relative file path to edit.")),
        ),
        (
            "startLine",
            opt(int_with(NumberOptions {
                description: Some(
                    "1-indexed start line for hashline range edit (preferred).".to_owned(),
                ),
                ..NumberOptions::default()
            })),
        ),
        (
            "startHash",
            opt(str_desc(
                "2-char hex hash of startLine from fs_read (<line>:<hash>|).",
            )),
        ),
        (
            "endLine",
            opt(int_with(NumberOptions {
                description: Some(
                    "1-indexed inclusive end line for hashline range edit (defaults to startLine)."
                        .to_owned(),
                ),
                ..NumberOptions::default()
            })),
        ),
        (
            "endHash",
            opt(str_desc(
                "2-char hex hash of endLine from fs_read (defaults to startHash when single-line).",
            )),
        ),
        (
            "oldText",
            opt(str_desc(
                "Fallback exact/fuzzy search text when not using startLine/startHash.",
            )),
        ),
        (
            "newText",
            req(str_desc(
                "Replacement text for the targeted line range or oldText.",
            )),
        ),
        (
            "replaceAll",
            opt(bool_desc(
                "Replace all occurrences when using oldText mode (default false).",
            )),
        ),
    ]);

    let deps_edit = Arc::clone(&deps);
    let mut fs_edit_tool = define_tool(
        "fs_edit",
        "Surgically edit a workspace-contained file using either `<line>:<2-char-hash>` hashline range replacement (`startLine` + `startHash`, optional `endLine` + `endHash`, `newText`) with optimistic concurrency verification, or `oldText`/`newText` exact + whitespace-normalized fuzzy fallback.",
        fs_edit_params,
        move |args: FsEditToolArgs, ctx: ToolExecuteContext| {
            let deps = Arc::clone(&deps_edit);
            async move {
                let client = deps.get_exec_client();
                let epoch = deps.get_epoch();
                let hello = match client.hello().await {
                    Ok(h) => h,
                    Err(e) => return Ok(format_exec_error_result("fs_edit_failed", e)),
                };
                let allow_sensitive = has_explicit_sensitive_approval(&ctx, epoch, &hello).await?;
                match client
                    .fs_edit(FsEditRequestParams {
                        project_id: deps.project_id().to_owned(),
                        epoch,
                        path: args.path,
                        start_line: args.start_line,
                        start_hash: args.start_hash,
                        end_line: args.end_line,
                        end_hash: args.end_hash,
                        old_text: args.old_text,
                        new_text: args.new_text,
                        replace_all: args.replace_all,
                        allow_sensitive,
                        expected_hello: Some(hello),
                    })
                    .await
                {
                    Ok(res) => {
                        let summary = format!(
                            "Edited {} (mode={}, replacements={}, bytes={}):\n{}",
                            res.path,
                            res.mode_used,
                            res.replacements,
                            res.bytes_written,
                            res.diff_preview
                        );
                        Ok(
                            ToolExecutionResult::text(summary).with_details(serde_json::json!({
                                "path": res.path,
                                "modeUsed": res.mode_used,
                                "replacements": res.replacements,
                                "bytesWritten": res.bytes_written,
                                "diffPreview": res.diff_preview,
                            })),
                        )
                    }
                    Err(err) => Ok(format_exec_error_result("fs_edit_failed", err)),
                }
            }
        },
    );
    fs_edit_tool.replay = ToolReplayPolicy::Unsafe;

    let fs_write_params = obj([
        (
            "path",
            req(str_desc(
                "Workspace-relative file path to create or atomically overwrite.",
            )),
        ),
        (
            "content",
            req(rpi_schema::str_with(StringOptions {
                description: Some("Full UTF-8 file contents to write atomically.".to_owned()),
                ..StringOptions::default()
            })),
        ),
    ]);

    let deps_write = Arc::clone(&deps);
    let mut fs_write_tool = define_tool(
        "fs_write",
        "Create or overwrite a workspace-contained file atomically via sibling temp file + fsync + renameat.",
        fs_write_params,
        move |args: FsWriteToolArgs, ctx: ToolExecuteContext| {
            let deps = Arc::clone(&deps_write);
            async move {
                let client = deps.get_exec_client();
                let epoch = deps.get_epoch();
                let hello = match client.hello().await {
                    Ok(h) => h,
                    Err(e) => return Ok(format_exec_error_result("fs_write_failed", e)),
                };
                let allow_sensitive = has_explicit_sensitive_approval(&ctx, epoch, &hello).await?;
                match client
                    .fs_write(FsWriteParams {
                        project_id: deps.project_id().to_owned(),
                        epoch,
                        path: args.path,
                        content: args.content,
                        allow_sensitive,
                        expected_hello: Some(hello),
                    })
                    .await
                {
                    Ok(res) => Ok(ToolExecutionResult::text(format!(
                        "Wrote {} ({} bytes)",
                        res.path, res.bytes_written
                    ))
                    .with_details(serde_json::json!({
                        "path": res.path,
                        "bytesWritten": res.bytes_written,
                    }))),
                    Err(err) => Ok(format_exec_error_result("fs_write_failed", err)),
                }
            }
        },
    );
    fs_write_tool.replay = ToolReplayPolicy::Unsafe;

    let fs_list_params = obj([
        (
            "path",
            opt(str_desc(
                "Optional workspace-relative directory path (default '.').",
            )),
        ),
        (
            "maxDepth",
            opt(int_with(NumberOptions {
                description: Some("Maximum recursion depth (default 3, max 8).".to_owned()),
                ..NumberOptions::default()
            })),
        ),
        (
            "includeHidden",
            opt(bool_desc(
                "Include dotfiles/hidden entries (default false).",
            )),
        ),
        (
            "limit",
            opt(int_with(NumberOptions {
                description: Some("Maximum entries to return (default 200, max 1000).".to_owned()),
                ..NumberOptions::default()
            })),
        ),
    ]);

    let deps_list = Arc::clone(&deps);
    let mut fs_list_tool = define_tool(
        "fs_list",
        "List workspace-contained directory entries without traversing symlinks (Tier-1 auto-ticketed for non-sensitive paths).",
        fs_list_params,
        move |args: FsListToolArgs, ctx: ToolExecuteContext| {
            let deps = Arc::clone(&deps_list);
            async move {
                let client = deps.get_exec_client();
                let epoch = deps.get_epoch();
                let hello = match client.hello().await {
                    Ok(h) => h,
                    Err(e) => return Ok(format_exec_error_result("fs_list_failed", e)),
                };
                let allow_sensitive = has_explicit_sensitive_approval(&ctx, epoch, &hello).await?;
                match client
                    .fs_list(FsListParams {
                        project_id: deps.project_id().to_owned(),
                        epoch,
                        path: args.path,
                        max_depth: args.max_depth,
                        include_hidden: args.include_hidden,
                        limit: args.limit,
                        allow_sensitive,
                        expected_hello: Some(hello),
                    })
                    .await
                {
                    Ok(res) => {
                        let mapped: Vec<JsonValue> = res
                            .entries
                            .iter()
                            .map(|e| {
                                serde_json::json!({
                                    "path": e.path,
                                    "kind": e.kind,
                                    "sizeBytes": e.size_bytes,
                                })
                            })
                            .collect();
                        let text = if res.entries.is_empty() {
                            format!("[{}: 0 entries]", res.path)
                        } else {
                            let trunc = if res.truncated { " (truncated)" } else { "" };
                            let mut lines = vec![format!(
                                "[{}: {} entries{trunc}]",
                                res.path,
                                res.entries.len()
                            )];
                            for e in &res.entries {
                                if e.kind == "dir" {
                                    lines.push(format!("{}/", e.path));
                                } else {
                                    lines.push(format!("{} ({}B)", e.path, e.size_bytes));
                                }
                            }
                            lines.join("\n")
                        };
                        Ok(
                            ToolExecutionResult::text(text).with_details(serde_json::json!({
                                "path": res.path,
                                "entries": mapped,
                                "truncated": res.truncated,
                            })),
                        )
                    }
                    Err(err) => Ok(format_exec_error_result("fs_list_failed", err)),
                }
            }
        },
    );
    fs_list_tool.replay = ToolReplayPolicy::Safe;

    let fs_search_params = obj([
        (
            "query",
            req(str_desc("Text query to search across workspace files.")),
        ),
        (
            "path",
            opt(str_desc(
                "Optional workspace-relative directory or single file path to scope the search.",
            )),
        ),
        (
            "caseSensitive",
            opt(bool_desc("Case-sensitive search (default false).")),
        ),
        (
            "filePattern",
            opt(str_desc("Optional filename filter (e.g. '*.rs', '*.ts').")),
        ),
        (
            "limit",
            opt(int_with(NumberOptions {
                description: Some("Maximum matches to return (default 100, max 500).".to_owned()),
                ..NumberOptions::default()
            })),
        ),
    ]);

    let deps_search = deps;
    let mut fs_search_tool = define_tool(
        "fs_search",
        "Search workspace-contained files and return `<path>:<line>:<2-char-hash>| <text>` matches ready for `fs_read` or `fs_edit` (Tier-1 auto-ticketed; automatically skips sensitive `.env*` / secret files).",
        fs_search_params,
        move |args: FsSearchToolArgs, ctx: ToolExecuteContext| {
            let deps = Arc::clone(&deps_search);
            async move {
                let client = deps.get_exec_client();
                let epoch = deps.get_epoch();
                let hello = match client.hello().await {
                    Ok(h) => h,
                    Err(e) => return Ok(format_exec_error_result("fs_search_failed", e)),
                };
                let allow_sensitive = has_explicit_sensitive_approval(&ctx, epoch, &hello).await?;
                match client
                    .fs_search(FsSearchParams {
                        project_id: deps.project_id().to_owned(),
                        epoch,
                        query: args.query,
                        path: args.path,
                        case_sensitive: args.case_sensitive,
                        file_pattern: args.file_pattern,
                        limit: args.limit,
                        allow_sensitive,
                        expected_hello: Some(hello),
                    })
                    .await
                {
                    Ok(res) => {
                        let mapped: Vec<JsonValue> = res
                            .matches
                            .iter()
                            .map(|m| {
                                serde_json::json!({
                                    "path": m.path,
                                    "line": m.line,
                                    "hash": m.hash,
                                    "text": m.text,
                                })
                            })
                            .collect();
                        let text = if res.matches.is_empty() {
                            format!("No matches for \"{}\".", res.query)
                        } else {
                            let trunc = if res.truncated { " (truncated)" } else { "" };
                            let mut lines = vec![format!(
                                "[{} match(es) for \"{}\"{trunc}]",
                                res.matches.len(),
                                res.query
                            )];
                            for m in &res.matches {
                                lines.push(format!("{}:{}:{}| {}", m.path, m.line, m.hash, m.text));
                            }
                            lines.join("\n")
                        };
                        Ok(
                            ToolExecutionResult::text(text).with_details(serde_json::json!({
                                "query": res.query,
                                "matches": mapped,
                                "truncated": res.truncated,
                            })),
                        )
                    }
                    Err(err) => Ok(format_exec_error_result("fs_search_failed", err)),
                }
            }
        },
    );
    fs_search_tool.replay = ToolReplayPolicy::Safe;

    Extension {
        name: "c1.exec".to_owned(),
        tools: vec![
            exec_job_tool,
            fs_edit_tool,
            fs_list_tool,
            fs_read_tool,
            fs_search_tool,
            fs_write_tool,
        ],
        sections: Vec::new(),
        tasks: Vec::new(),
        docs: c1_security_doc_specs(),
        before_tool: None,
        after_tool: None,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use c1_proto::exec::CapabilityKind;

    #[test]
    fn surfaces_job_capability_violations_in_output_details_and_diagnostics() {
        let violations = vec![
            CapabilityDenied {
                kind: CapabilityKind::NetworkHost,
                target: "blocked.example.test".to_owned(),
                reason: "outbound host 'blocked.example.test' is not in allowed_network_hosts"
                    .to_owned(),
                suggested_grant: Some("blocked.example.test".to_owned()),
            },
            CapabilityDenied {
                kind: CapabilityKind::SecretHostMismatch,
                target: "other.allowed.test".to_owned(),
                reason: "blocked exfiltration of secret placeholder 'C1_PROXY_TOKEN_12345678'"
                    .to_owned(),
                suggested_grant: None,
            },
        ];

        let mut display = "curl: (56) CONNECT tunnel failed, response 403".to_owned();
        let mut details = serde_json::Map::new();
        let diags = format_job_capability_violations(&mut display, &mut details, &violations, true)
            .expect("must emit diagnostics");

        assert!(display.contains("capability denied (network_host): blocked.example.test"));
        assert!(display.contains("capability denied (secret_host_mismatch): other.allowed.test"));
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].level, "error");
        assert!(diags[0].message.contains("[capability_denied:network_host]"));
        assert_eq!(
            details["capabilityDenied"]["kind"],
            JsonValue::String("network_host".to_owned())
        );
        assert_eq!(
            details["capabilityViolation"]["target"],
            JsonValue::String("blocked.example.test".to_owned())
        );
        assert_eq!(details["capabilityViolations"].as_array().unwrap().len(), 2);
    }
}
