//! Static `c1.exec` extension registering the 6 workspace/execution tools (`exec_job`, `fs_read`,
//! `fs_write`, `fs_edit`, `fs_list`, `fs_search`) with `C1JobsDoc` durable tracking and automatic
//! `job_attach(cursor)` re-attachment across `c1-execd attach` drops and Core restarts/moves.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use c1_proto::exec::{CapabilityDenied, JobRecord, JobState, SandboxTier};
use rpi_ai::{TextContent, ToolResultContentBlock};
use rpi_durable::{
    DurableError, Extension, ParkStatus, ToolDiagnostic, ToolExecuteContext, ToolExecutionResult,
    ToolReplayPolicy, define_tool, parks_doc,
};
use rpi_foundation::JsonValue;
use rpi_schema::{NumberOptions, StringOptions, bool_desc, int_with, obj, opt, req, str_desc};
use serde::Deserialize;

use crate::exec_client::{
    ExecClient, ExecClientError, ExecHelloInfo, FsEditRequestParams, FsListParams, FsReadParams,
    FsSearchParams, FsWriteParams, JobAttachParams, JobCancelParams, JobStartParams,
    parse_sandbox_tier,
};
use crate::security::{
    ApprovalGrantSource, StoredJobRecord, approvals_doc, c1_jobs_doc, c1_security_doc_specs,
    capability_denied_to_gateway_violation,
};

const MAX_IN_DOC_OUTPUT_BYTES: usize = 256 * 1024;
const CURSOR_COMMIT_INTERVAL: Duration = Duration::from_millis(250);
const CURSOR_COMMIT_BYTES: u64 = 256 * 1024;
const MIN_JOB_TIMEOUT_MS: u64 = 1_000;
const MAX_JOB_TIMEOUT_MS: u64 = 3_600_000;

pub trait ExecExtensionDeps: Send + Sync + 'static {
    fn project_id(&self) -> &str;
    fn get_exec_client(&self) -> ExecClient;
    fn get_epoch(&self) -> u64;
    fn is_core_closing(&self) -> bool;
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
        let line = format!(
            "[c1-execd] capability denied ({}): {} — {}",
            v.kind.as_str(),
            v.target,
            v.reason
        );
        if !display_out.contains(&line) {
            if !display_out.is_empty() && !display_out.ends_with('\n') {
                display_out.push('\n');
            }
            display_out.push_str(&line);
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

async fn has_explicit_sensitive_approval(
    ctx: &ToolExecuteContext,
    epoch: u64,
    hello: &ExecHelloInfo,
) -> Result<bool, DurableError> {
    let approvals = ctx
        .session
        .snapshot_conversation(approvals_doc(), ctx.conversation_id, &ctx.context)
        .await?;
    let Some(entry) = approvals.as_ref().and_then(|st| st.items.get(&ctx.call_id)) else {
        return Ok(false);
    };

    if entry.grant_source != ApprovalGrantSource::Explicit
        || !entry.allow_sensitive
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
    pub idempotency_prefix: Option<String>,
    #[serde(default)]
    pub trim_output: bool,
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

    if let Some(ref prior) = tracked {
        if prior.executor_generation != hello.generation {
            let status_record = exec_client.job_status(&prior.job_id).await.ok();
            let is_exited = status_record
                .as_ref()
                .is_some_and(|r| matches!(r.state, JobState::Exited { .. }));
            if !is_exited {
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

                let msg = format!(
                    "Job {} was running when executor {} restarted (prior generation {}, current {}). Outcome is uncertain; command was NOT replayed.",
                    prior.job_id, prior.executor_id, prior.executor_generation, hello.generation
                );
                return Ok(
                    ToolExecutionResult::error_text(msg).with_details(serde_json::json!({
                        "jobId": prior.job_id,
                        "status": "lost_on_executor_restart",
                        "exitCode": null,
                        "output": prior.accumulated_output,
                        "truncated": false,
                        "timedOut": false,
                    })),
                );
            }
        }
    } else {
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
                capabilities: None,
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

    let mut final_job: Option<JobRecord> = None;
    for attempt in 0..20 {
        let attach_res = exec_client
            .job_attach(
                JobAttachParams {
                    job_id: tracked_job.job_id.clone(),
                    epoch: deps.get_epoch(),
                    cursor,
                    signal: ctx.context.abort_signal().cloned(),
                },
                |offset, data| {
                    let chunk_bytes = data.len() as u64;
                    let next_cursor = offset.saturating_add(chunk_bytes);
                    let should_apply = next_cursor > cursor;
                    if should_apply {
                        cursor = next_cursor;
                        append_utf8_bounded(&mut accumulated, &data, MAX_IN_DOC_OUTPUT_BYTES);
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
                    if !deps.is_core_closing()
                        && let Ok(live_hello) = exec_client.hello().await
                    {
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

                tokio::time::sleep(Duration::from_millis(250)).await;
                if let Ok(re_hello) = exec_client.reconnect().await
                    && re_hello.generation != tracked_job.executor_generation
                {
                    let status = exec_client.job_status(&tracked_job.job_id).await.ok();
                    final_job = Some(status.unwrap_or(JobRecord {
                        job_id: tracked_job.job_id.clone(),
                        project_id: deps.project_id().to_owned(),
                        idempotency_key: idempotency_key.clone(),
                        generation: re_hello.generation,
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
                    }));
                    break;
                }

                if attempt == 19 {
                    return Ok(format_exec_error_result("job_attach_failed", err));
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

    if matches!(completed_job.state, JobState::LostOnExecutorRestart { .. }) {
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

    let exit_code = match completed_job.state {
        JobState::Exited { exit_code, .. } => exit_code,
        _ => None,
    };
    let timed_out = completed_job.timed_out;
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
    let is_err = exit_code != Some(0) || timed_out;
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
                "Optional workspace-relative subdirectory to scope the search.",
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
