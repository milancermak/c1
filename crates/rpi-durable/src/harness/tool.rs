use std::sync::{Arc, OnceLock};
use std::time::Instant;

use rpi_ai::utils::validate_and_coerce;
use rpi_ai::{NestedToolCallRecord, NestedToolCallStatus, NestedToolCalls, TextContent, ToolResultContentBlock};
use rpi_foundation::{JsonObject, JsonValue, background_context};
use rpi_telemetry::SpanAttributes;
use serde::{Deserialize, Serialize};

use crate::documents::{DocFamilyToken, DocSpec};
use crate::errors::{DurableError, SessionError};
use crate::harness::agent::{add_agent_tools, agent_doc, resolve_agent};
use crate::harness::gateway::{
    GatewayCapabilityViolation, GatewayDecision, ToolCallSource, ToolGatewayContext,
};
use crate::harness::live::{LiveToolState, LiveToolStatus, live_doc};
use crate::harness::parks::{
    ParkResolution, ParkStatus, ParkedToolEntry, park_resolution_signal, parks_doc,
};
use crate::harness::telemetry::{record_span_event, set_span_attributes};
use crate::harness::types::{
    AfterToolContext, BeforeToolContext, BeforeToolDecision, ExecutableTask, NestedToolCallInput,
    NestedToolExecutionResult, TaskExecutionContext, TaskSleepOptions, TaskStepResult,
    TaskWaitOptions, ToolExecuteContext, ToolExecutionOutcome, ToolExecutionResult,
    ToolReplayPolicy, ToolUpdate,
};
use crate::harness::usage::{record_tool_usage, usage_doc};
use crate::ids::{ConversationId, TaskId};
use crate::session::Session;
use crate::signals::{SignalState, read_signal};
use crate::tasks::TaskSpec;
use crate::types::{
    CommitChange, DocumentSemantics, JoinPolicy, TaskOptions, TaskOutcome, TaskStatus,
};

pub const TOOL_TASK_NAME: &str = "pi.tool";
pub const TOOL_TASK_VERSION: u32 = 4;
pub const NESTED_CALL_DOC_KIND: &str = "pi.tool.nested-call";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolTaskInput {
    pub call_id: String,
    pub tool_name: String,
    pub arguments: JsonValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_error: Option<String>,
    #[serde(default = "default_tool_source")]
    pub source: ToolCallSource,
    #[serde(default)]
    pub nested: bool,
}

fn default_tool_source() -> ToolCallSource {
    ToolCallSource::Model
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolTaskOutput {
    pub call_id: String,
    pub tool_name: String,
    pub result: ToolExecutionResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested_calls: Option<NestedToolCalls>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedCallSeed {
    pub call_id: String,
    pub tool_name: String,
    pub arguments: JsonValue,
}

/// Task-scoped document family (`pi.tool.nested-call` v1) recording nested child tool calls
/// for crash/park replay without re-executing settled calls.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedCallState {
    pub call_id: String,
    pub tool_name: String,
    pub arguments: JsonValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_task_id: Option<TaskId>,
    #[serde(default)]
    pub settled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<NestedToolExecutionResult>,
}

pub fn nested_call_doc() -> &'static DocFamilyToken<NestedCallState, NestedCallSeed> {
    static DOC: OnceLock<DocFamilyToken<NestedCallState, NestedCallSeed>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocFamilyToken::from_spec(DocSpec {
            kind: NESTED_CALL_DOC_KIND.to_owned(),
            version: 1,
            semantics: DocumentSemantics::Task,
            is_family: true,
            initial: Arc::new(|seed| {
                let Some(raw_seed) = seed else {
                    return Ok(JsonObject::new());
                };
                let parsed: NestedCallSeed =
                    serde_json::from_value(raw_seed.clone()).map_err(|e| e.to_string())?;
                let state = NestedCallState {
                    call_id: parsed.call_id,
                    tool_name: parsed.tool_name,
                    arguments: parsed.arguments,
                    child_task_id: None,
                    settled: false,
                    result: None,
                };
                match serde_json::to_value(state).map_err(|e| e.to_string())? {
                    JsonValue::Object(obj) => Ok(obj),
                    _ => Ok(JsonObject::new()),
                }
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

pub fn tool_task_spec() -> TaskSpec<ToolTaskInput, JsonValue, ToolTaskOutput> {
    TaskSpec::new(
        TOOL_TASK_NAME,
        TOOL_TASK_VERSION,
        Arc::new(|input| {
            Ok(serde_json::json!({
                "phase": "gate",
                "arguments": input.arguments,
            }))
        }),
    )
}

fn capability_denied_result(
    message: String,
    violation: Option<GatewayCapabilityViolation>,
) -> ToolExecutionResult {
    let mut res = ToolExecutionResult::error_text(message.clone());
    if let Some(v) = violation
        && let Ok(v_json) = serde_json::to_value(&v)
    {
        res.details = Some(serde_json::json!({
            "denied": true,
            "message": message,
            "capabilityViolation": v_json,
        }));
    }
    res
}

async fn update_live_tool(
    session: &Session,
    conversation_id: ConversationId,
    nested: bool,
    state: LiveToolState,
) {
    let ctx = background_context();
    let _ = session
        .commit(
            move |tx| {
                let st = state.clone();
                async move {
                    let mut live = tx.conversation_doc(live_doc(), conversation_id).await?;
                    if nested {
                        live.nested_tools.insert(st.call_id.clone(), st);
                    } else {
                        live.tools.insert(st.call_id.clone(), st);
                    }
                    live.flush()?;
                    Ok(())
                }
            },
            &ctx,
        )
        .await;
}

async fn finalize_tool_result(
    ctx: &TaskExecutionContext,
    input: &ToolTaskInput,
    result: ToolExecutionResult,
    nested_calls: Option<NestedToolCalls>,
    duration_ms: u64,
) -> Result<TaskStepResult, DurableError> {
    let conv_id = ctx.record.conversation_id;
    let task_id = ctx.record.id;
    let now_ms = ctx.session.now_ms();
    let call_id = input.call_id.clone();
    let tool_name = input.tool_name.clone();
    let args = input.arguments.clone();
    let nested = input.nested;
    let res_for_commit = result.clone();

    ctx.session
        .commit(
            move |tx| {
                let call_id = call_id.clone();
                let tool_name = tool_name.clone();
                let args = args.clone();
                let res = res_for_commit.clone();
                async move {
                    if let Some(ref ctrl) = res.control
                        && let Some(ref add_names) = ctrl.add_tools
                        && !add_names.is_empty()
                    {
                        add_agent_tools(&tx, conv_id, add_names).await?;
                    }
                    if let Some(ref u) = res.usage {
                        let mut usage_guard = tx.conversation_doc(usage_doc(), conv_id).await?;
                        record_tool_usage(&mut usage_guard, &tool_name, u);
                        usage_guard.flush()?;
                    }
                    let mut live = tx.conversation_doc(live_doc(), conv_id).await?;
                    let live_entry = LiveToolState {
                        call_id: call_id.clone(),
                        task_id,
                        tool_name,
                        status: if res.is_error {
                            LiveToolStatus::Failed
                        } else {
                            LiveToolStatus::Completed
                        },
                        arguments: args,
                        content: res.content.clone(),
                        details: res.details.clone(),
                        diagnostics: res.diagnostics.clone().unwrap_or_default(),
                        is_error: res.is_error,
                        started_at: now_ms.saturating_sub(i64::try_from(duration_ms).unwrap_or(0)),
                        updated_at: now_ms,
                    };
                    if nested {
                        live.nested_tools.insert(call_id, live_entry);
                    } else {
                        live.tools.insert(call_id, live_entry);
                    }
                    live.flush()?;
                    Ok(())
                }
            },
            &ctx.context,
        )
        .await?;

    let output = ToolTaskOutput {
        call_id: input.call_id.clone(),
        tool_name: input.tool_name.clone(),
        result,
        nested_calls,
        duration_ms,
    };
    let output_json =
        serde_json::to_value(output).map_err(|e| DurableError::custom(e.to_string()))?;
    Ok(TaskStepResult::Done {
        result: output_json,
    })
}

async fn park_tool_call(
    ctx: &TaskExecutionContext,
    input: &ToolTaskInput,
    coerced_args: &JsonValue,
    park_payload: JsonValue,
) -> Result<TaskStepResult, DurableError> {
    let conv_id = ctx.record.conversation_id;
    let task_id = ctx.record.id;
    let now_ms = ctx.session.now_ms();
    let entry = ParkedToolEntry {
        call_id: input.call_id.clone(),
        task_id,
        conversation_id: conv_id,
        tool_name: input.tool_name.clone(),
        arguments: coerced_args.clone(),
        source: input.source,
        payload: park_payload,
        status: ParkStatus::Pending,
        created_at: now_ms,
        resolved_at: None,
        resolution: None,
    };
    let call_id = input.call_id.clone();
    let tool_name = input.tool_name.clone();
    let nested = input.nested;
    let args_clone = coerced_args.clone();

    ctx.session
        .commit(
            move |tx| {
                let entry = entry.clone();
                let call_id = call_id.clone();
                let tool_name = tool_name.clone();
                let args_clone = args_clone.clone();
                async move {
                    let mut parks = tx.conversation_doc(parks_doc(), conv_id).await?;
                    parks.parks.insert(call_id.clone(), entry);
                    parks.flush()?;

                    let mut live = tx.conversation_doc(live_doc(), conv_id).await?;
                    let live_state = LiveToolState {
                        call_id: call_id.clone(),
                        task_id,
                        tool_name,
                        status: LiveToolStatus::Parked,
                        arguments: args_clone,
                        content: Vec::new(),
                        details: None,
                        diagnostics: Vec::new(),
                        is_error: false,
                        started_at: now_ms,
                        updated_at: now_ms,
                    };
                    if nested {
                        live.nested_tools.insert(call_id, live_state);
                    } else {
                        live.tools.insert(call_id, live_state);
                    }
                    live.flush()?;
                    Ok(())
                }
            },
            &ctx.context,
        )
        .await?;

    let sig_key = park_resolution_signal()
        .key(&input.call_id)
        .map_err(DurableError::invalid_argument)?;

    Ok(TaskStepResult::Sleep(TaskSleepOptions {
        checkpoint: serde_json::json!({
            "phase": "gateway_parked",
            "arguments": coerced_args,
        }),
        until: None,
        signals: Some(vec![sig_key]),
    }))
}

pub(crate) const CHILD_PARKED_SENTINEL_PREFIX: &str = "__pi_durable_child_parked__:";

pub fn encode_child_parked_error(task_id: TaskId) -> DurableError {
    DurableError::Failed(format!("{CHILD_PARKED_SENTINEL_PREFIX}{task_id}"))
}

pub fn decode_child_parked_error(err: &DurableError) -> Option<TaskId> {
    if let DurableError::Failed(msg) = err
        && let Some(rest) = msg.strip_prefix(CHILD_PARKED_SENTINEL_PREFIX)
    {
        return rest.parse::<TaskId>().ok();
    }
    None
}

/// Built-in durable `pi.tool` v4 `ExecutableTask` with `rpi-schema` validation/coercion,
/// unconditional `MandatoryToolGateway` evaluation, `ParksDoc` suspension/resume, live updates,
/// and durable nested child tool replay.
pub fn tool_task() -> ExecutableTask {
    ExecutableTask {
        name: TOOL_TASK_NAME.to_owned(),
        version: TOOL_TASK_VERSION,
        initial: Arc::new(|raw| {
            let args = raw.get("arguments").cloned().unwrap_or(JsonValue::Null);
            Ok(serde_json::json!({
                "phase": "gate",
                "arguments": args,
            }))
        }),
        migrate: Some(Arc::new(|old, _from| Ok(old.clone()))),
        run: Arc::new(|ctx: TaskExecutionContext| {
            Box::pin(async move {
                let input: ToolTaskInput = serde_json::from_value(ctx.record.input.clone())
                    .map_err(|e| DurableError::invalid_argument(format!("Invalid ToolTaskInput: {e}")))?;

                let mut span_attrs = SpanAttributes::new();
                span_attrs.insert("tool.name".to_owned(), input.tool_name.clone().into());
                span_attrs.insert("tool.call_id".to_owned(), input.call_id.clone().into());
                span_attrs.insert("tool.source".to_owned(), input.source.as_str().into());
                set_span_attributes(&ctx.context, span_attrs);

                let conv_id = ctx.record.conversation_id;
                let agent_state = ctx
                    .session
                    .snapshot_conversation(agent_doc(), conv_id, &ctx.context)
                    .await?
                    .unwrap_or_default();
                let resolved_agent = resolve_agent(&agent_state, &ctx.registry, &ctx.settings);

                let Some(tool_reg) = resolved_agent.all_tools.get(&input.tool_name).cloned() else {
                    let res = ToolExecutionResult::error_text(format!(
                        "Tool \"{}\" is not registered",
                        input.tool_name
                    ));
                    return finalize_tool_result(&ctx, &input, res, None, 0).await;
                };

                // Restart safety check: if this task already entered `"execute"` before a crash/restart
                // and the tool is `Unsafe` to replay, return an interrupted error instead of re-executing side effects.
                let phase = ctx.phase().to_owned();
                if phase == "execute"
                    && ctx.record.restarts.unwrap_or(0) > 0
                    && tool_reg.replay == ToolReplayPolicy::Unsafe
                    && ctx.record.state.checkpoint().and_then(|c| c.get("resumedFromChild")).is_none()
                {
                    let res = ToolExecutionResult::error_text(format!(
                        "Tool \"{}\" was interrupted by restart and is not marked replay-safe",
                        input.tool_name
                    ));
                    return finalize_tool_result(&ctx, &input, res, None, 0).await;
                }

                let mut working_args = ctx
                    .checkpoint()
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| input.arguments.clone());

                if phase == "gate" {
                    // 0. Enforce tool caller restrictions (`callers: ["model"]` blocks nested/codemode calls).
                    if (input.nested || input.source == ToolCallSource::Codemode)
                        && !tool_reg.allows_tool_caller()
                    {
                        let res = ToolExecutionResult::error_text(format!(
                            "Tool \"{}\" is not callable from codemode or nested tool execution",
                            input.tool_name
                        ));
                        return finalize_tool_result(&ctx, &input, res, None, 0).await;
                    }

                    // 1. Validate & coerce arguments via `rpi-schema`.
                    let coerced = match validate_and_coerce(
                        &tool_reg.name,
                        &tool_reg.parameters,
                        &working_args,
                        input.arguments_error.as_deref(),
                    ) {
                        Ok(val) => val,
                        Err(validation_err) => {
                            let res = ToolExecutionResult::error_text(validation_err);
                            return finalize_tool_result(&ctx, &input, res, None, 0).await;
                        }
                    };
                    working_args = coerced;

                    // 2. Unconditional `MandatoryToolGateway` evaluation (runs even with zero `AgentDoc` extensions!).
                    if let Some(ref gateway) = ctx.gateway {
                        let decision = gateway
                            .authorize(ToolGatewayContext {
                                conversation_id: conv_id,
                                task_id: ctx.record.id,
                                call_id: input.call_id.clone(),
                                tool_name: input.tool_name.clone(),
                                arguments: working_args.clone(),
                                source: input.source,
                                session: ctx.session.clone(),
                                context: ctx.context.clone(),
                            })
                            .await?;

                        match decision {
                            GatewayDecision::Allow { modified_args } => {
                                if let Some(modified) = modified_args {
                                    working_args = modified;
                                }
                            }
                            GatewayDecision::Deny {
                                message,
                                capability_violation,
                            } => {
                                let res = capability_denied_result(message, capability_violation);
                                return finalize_tool_result(&ctx, &input, res, None, 0).await;
                            }
                            GatewayDecision::Park { park_payload } => {
                                return park_tool_call(&ctx, &input, &working_args, park_payload)
                                    .await;
                            }
                        }
                    }

                    // 3. Extension `before_tool` hooks.
                    for hook in &resolved_agent.before_tool_hooks {
                        let hook_res = hook(BeforeToolContext {
                            conversation_id: conv_id,
                            task_id: ctx.record.id,
                            call_id: input.call_id.clone(),
                            tool_name: input.tool_name.clone(),
                            arguments: working_args.clone(),
                            session: ctx.session.clone(),
                            context: ctx.context.clone(),
                        })
                        .await?;
                        match hook_res {
                            BeforeToolDecision::Proceed { modified_args } => {
                                if let Some(modified) = modified_args {
                                    working_args = modified;
                                }
                            }
                            BeforeToolDecision::ShortCircuit(short_res) => {
                                return finalize_tool_result(&ctx, &input, short_res, None, 0)
                                    .await;
                            }
                            BeforeToolDecision::Park(park) => {
                                let payload = park.payload.unwrap_or_else(|| {
                                    serde_json::json!({ "reason": park.reason })
                                });
                                return park_tool_call(&ctx, &input, &working_args, payload).await;
                            }
                        }
                    }

                    return Ok(TaskStepResult::Checkpoint {
                        checkpoint: serde_json::json!({
                            "phase": "execute",
                            "arguments": working_args,
                            "replay": tool_reg.replay.as_str(),
                        }),
                    });
                }

                if phase == "gateway_parked" {
                    let resolution = match read_signal(
                        ctx.record.memos.as_ref(),
                        park_resolution_signal(),
                        &input.call_id,
                    ) {
                        Ok(Some(SignalState::Value(res))) => res,
                        Ok(Some(SignalState::Expired)) => {
                            let res = ToolExecutionResult::error_text("Parked tool approval expired");
                            return finalize_tool_result(&ctx, &input, res, None, 0).await;
                        }
                        Ok(None) => {
                            // Spurious wake: keep sleeping on `park_resolution_signal`.
                            let sig_key = park_resolution_signal()
                                .key(&input.call_id)
                                .map_err(DurableError::invalid_argument)?;
                            return Ok(TaskStepResult::Sleep(TaskSleepOptions {
                                checkpoint: ctx.checkpoint().clone(),
                                until: None,
                                signals: Some(vec![sig_key]),
                            }));
                        }
                        Err(err) => return Err(DurableError::custom(err)),
                    };

                    match resolution {
                        ParkResolution::Deny {
                            message,
                            capability_violation,
                        } => {
                            let res = capability_denied_result(message, capability_violation);
                            return finalize_tool_result(&ctx, &input, res, None, 0).await;
                        }
                        ParkResolution::Approve { modified_args } => {
                            if let Some(modified) = modified_args {
                                working_args = modified;
                            }
                            return Ok(TaskStepResult::Checkpoint {
                                checkpoint: serde_json::json!({
                                    "phase": "execute",
                                    "arguments": working_args,
                                    "replay": tool_reg.replay.as_str(),
                                }),
                            });
                        }
                    }
                }

                // Phase: "execute"
                let started_at_ms = ctx.session.now_ms();
                let timer_start = Instant::now();

                update_live_tool(
                    &ctx.session,
                    conv_id,
                    input.nested,
                    LiveToolState {
                        call_id: input.call_id.clone(),
                        task_id: ctx.record.id,
                        tool_name: input.tool_name.clone(),
                        status: LiveToolStatus::Running,
                        arguments: working_args.clone(),
                        content: Vec::new(),
                        details: None,
                        diagnostics: Vec::new(),
                        is_error: false,
                        started_at: started_at_ms,
                        updated_at: started_at_ms,
                    },
                )
                .await;

                let session_for_update = ctx.session.clone();
                let call_id_for_update = input.call_id.clone();
                let tool_name_for_update = input.tool_name.clone();
                let args_for_update = working_args.clone();
                let task_id = ctx.record.id;
                let nested_flag = input.nested;

                let on_update = Arc::new(move |upd: ToolUpdate| {
                    let session = session_for_update.clone();
                    let cid = call_id_for_update.clone();
                    let tname = tool_name_for_update.clone();
                    let args = args_for_update.clone();
                    tokio::spawn(async move {
                        let now = session.now_ms();
                        update_live_tool(
                            &session,
                            conv_id,
                            nested_flag,
                            LiveToolState {
                                call_id: cid,
                                task_id,
                                tool_name: tname,
                                status: LiveToolStatus::Running,
                                arguments: args,
                                content: upd.content.unwrap_or_default(),
                                details: upd.details,
                                diagnostics: upd.diagnostics.unwrap_or_default(),
                                is_error: false,
                                started_at: started_at_ms,
                                updated_at: now,
                            },
                        )
                        .await;
                    });
                });

                let parent_replay_safe = tool_reg.replay == ToolReplayPolicy::Safe;
                let nested_seq_counter = Arc::new(std::sync::atomic::AtomicU64::new(1));
                let ctx_for_nested = ctx.clone();

                let invoke_tool: crate::harness::types::NestedToolInvokeFn =
                    Arc::new(move |nested_in: NestedToolCallInput| {
                        let ctx_n = ctx_for_nested.clone();
                        let seq_counter = Arc::clone(&nested_seq_counter);
                        Box::pin(async move {
                        let n_seq =
                            seq_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let nested_call_id = nested_in
                            .call_id
                            .clone()
                            .unwrap_or_else(|| format!("nested-{}-{n_seq}", ctx_n.record.id));
                        let seed = NestedCallSeed {
                            call_id: nested_call_id.clone(),
                            tool_name: nested_in.name.clone(),
                            arguments: nested_in.arguments.clone(),
                        };

                        // 1. Check `NESTED_CALL_DOC` for an existing settled or in-flight child task!
                        let existing_state = ctx_n
                            .session
                            .commit(
                                |tx| {
                                    let key = nested_call_id.clone();
                                    let seed = seed.clone();
                                    async move {
                                        let guard = tx
                                            .task_doc_family(
                                                nested_call_doc(),
                                                ctx_n.record.id,
                                                key,
                                                &seed,
                                            )
                                            .await?;
                                        Ok((*guard).clone())
                                    }
                                },
                                &ctx_n.context,
                            )
                            .await?;

                        if existing_state.settled
                            && let Some(replayed) = existing_state.result
                        {
                            let mut attrs = SpanAttributes::new();
                            attrs.insert("nested.call_id".to_owned(), nested_call_id.into());
                            attrs.insert("nested.tool_name".to_owned(), nested_in.name.into());
                            record_span_event(&ctx_n.context, "pi.durable.replay", attrs);
                            return Ok(replayed);
                        }

                        let child_task_id = if let Some(existing_tid) = existing_state.child_task_id
                        {
                            existing_tid
                        } else {
                            let child_input = ToolTaskInput {
                                call_id: nested_call_id.clone(),
                                tool_name: nested_in.name.clone(),
                                arguments: nested_in.arguments.clone(),
                                arguments_error: None,
                                source: nested_in.source.unwrap_or(ToolCallSource::Codemode),
                                nested: true,
                            };
                            let spec = tool_task_spec();
                            let parent_tid = ctx_n.record.id;
                            let cid = ctx_n.record.conversation_id;
                            let key = nested_call_id.clone();
                            let seed_clone = seed.clone();
                            let spawned_id = ctx_n
                                .session
                                .commit(
                                    move |tx| {
                                        let spec = spec.clone();
                                        let child_input = child_input.clone();
                                        let key = key.clone();
                                        let seed_clone = seed_clone.clone();
                                        async move {
                                            let mut opts = TaskOptions::task_owned(parent_tid);
                                            opts.conversation_id = Some(cid);
                                            opts.abandon_on_restart = !parent_replay_safe;
                                            let tid =
                                                tx.create_task(&spec, child_input, opts).await?;
                                            let mut guard = tx
                                                .task_doc_family(
                                                    nested_call_doc(),
                                                    parent_tid,
                                                    key,
                                                    &seed_clone,
                                                )
                                                .await?;
                                            guard.child_task_id = Some(tid);
                                            guard.flush()?;
                                            Ok::<TaskId, SessionError>(tid)
                                        }
                                    },
                                    &ctx_n.context,
                                )
                                .await?;
                            (ctx_n.wake_scheduler)();
                            spawned_id
                        };

                        // 2. Observe child task until `Terminal` or signal-only `Sleeping` (parked!).
                        let mut commit_rx = ctx_n.session.observe_commits()?;
                        loop {
                            ctx_n.context.check_aborted()?;
                            if let Some(task_rec) = ctx_n
                                .session
                                .storage()
                                .task(child_task_id, &ctx_n.context)
                                .await
                                .map_err(DurableError::from)?
                            {
                                match task_rec.state {
                                    crate::types::TaskState::Terminal { outcome } => {
                                        let nested_res = match outcome {
                                            TaskOutcome::Completed { result } => {
                                                let parsed: ToolTaskOutput =
                                                    serde_json::from_value(result).map_err(|e| {
                                                        DurableError::custom(format!(
                                                            "Invalid child ToolTaskOutput: {e}"
                                                        ))
                                                    })?;
                                                NestedToolExecutionResult {
                                                    call_id: nested_call_id.clone(),
                                                    content: parsed.result.content,
                                                    details: parsed.result.details,
                                                    is_error: parsed.result.is_error,
                                                    usage: parsed.result.usage,
                                                    duration_ms: parsed.duration_ms,
                                                }
                                            }
                                            TaskOutcome::Failed { error, .. }
                                            | TaskOutcome::Faulted { error } => {
                                                NestedToolExecutionResult {
                                                    call_id: nested_call_id.clone(),
                                                    content: vec![ToolResultContentBlock::Text(
                                                        TextContent::new(error.message),
                                                    )],
                                                    details: error.detail,
                                                    is_error: true,
                                                    usage: None,
                                                    duration_ms: 0,
                                                }
                                            }
                                            TaskOutcome::Aborted { reason, .. } => {
                                                NestedToolExecutionResult {
                                                    call_id: nested_call_id.clone(),
                                                    content: vec![ToolResultContentBlock::Text(
                                                        TextContent::new(
                                                            reason.unwrap_or_else(|| {
                                                                "Aborted".to_owned()
                                                            }),
                                                        ),
                                                    )],
                                                    details: None,
                                                    is_error: true,
                                                    usage: None,
                                                    duration_ms: 0,
                                                }
                                            }
                                            TaskOutcome::Orphaned { reason } => {
                                                NestedToolExecutionResult {
                                                    call_id: nested_call_id.clone(),
                                                    content: vec![ToolResultContentBlock::Text(
                                                        TextContent::new(reason),
                                                    )],
                                                    details: None,
                                                    is_error: true,
                                                    usage: None,
                                                    duration_ms: 0,
                                                }
                                            }
                                        };

                                        let parent_tid = ctx_n.record.id;
                                        let key = nested_call_id.clone();
                                        let seed_clone = seed.clone();
                                        let res_to_save = nested_res.clone();
                                        ctx_n
                                            .session
                                            .commit(
                                                move |tx| {
                                                    let key = key.clone();
                                                    let seed_clone = seed_clone.clone();
                                                    let res_to_save = res_to_save.clone();
                                                    async move {
                                                        let mut guard = tx
                                                            .task_doc_family(
                                                                nested_call_doc(),
                                                                parent_tid,
                                                                key,
                                                                &seed_clone,
                                                            )
                                                            .await?;
                                                        guard.settled = true;
                                                        guard.result = Some(res_to_save);
                                                        guard.flush()?;
                                                        Ok(())
                                                    }
                                                },
                                                &ctx_n.context,
                                            )
                                            .await?;

                                        return Ok(nested_res);
                                    }
                                    crate::types::TaskState::Sleeping { until: None, .. } => {
                                        // Child task parked on an external signal (e.g., `ParksDoc` approval)!
                                        // Suspend the parent task cleanly into `TaskState::Waiting`!
                                        return Err(encode_child_parked_error(child_task_id));
                                    }
                                    _ => {}
                                }
                            }

                            tokio::select! {
                                maybe_pub = commit_rx.recv() => {
                                    let Some(pub_batch) = maybe_pub else {
                                        return Err(DurableError::closed("Session closed while awaiting nested tool"));
                                    };
                                    let _ = pub_batch.changes.iter().any(|c| matches!(c, CommitChange::Task(t) if t.id == child_task_id && t.state.status() == TaskStatus::Terminal));
                                }
                                aborted = async {
                                    if let Some(sig) = ctx_n.context.abort_signal() {
                                        Some(sig.cancelled().await)
                                    } else {
                                        std::future::pending::<Option<rpi_foundation::ContextAborted>>().await
                                    }
                                } => {
                                    if let Some(ab) = aborted {
                                        return Err(DurableError::Aborted(ab.reason));
                                    }
                                }
                            }
                        }
                    })
                });

                let exec_ctx = ToolExecuteContext::new(
                    conv_id,
                    ctx.record.id,
                    input.call_id.clone(),
                    input.tool_name.clone(),
                    input.source,
                    ctx.session.clone(),
                    ctx.models.clone(),
                    ctx.registry.clone(),
                    ctx.context.clone(),
                    on_update,
                    invoke_tool,
                );

                let exec_res = (tool_reg.execute)(working_args.clone(), exec_ctx).await;
                let duration_ms = u64::try_from(timer_start.elapsed().as_millis()).unwrap_or(0);

                let mut final_result = match exec_res {
                    Ok(ToolExecutionOutcome::Completed(res)) => res,
                    Ok(ToolExecutionOutcome::Parked(park)) => {
                        let payload = park
                            .payload
                            .unwrap_or_else(|| serde_json::json!({ "reason": park.reason }));
                        return park_tool_call(&ctx, &input, &working_args, payload).await;
                    }
                    Ok(ToolExecutionOutcome::WaitOnChildren(child_ids)) => {
                        return Ok(TaskStepResult::Wait(TaskWaitOptions {
                            checkpoint: serde_json::json!({
                                "phase": "execute",
                                "arguments": working_args,
                                "replay": tool_reg.replay.as_str(),
                                "resumedFromChild": true,
                            }),
                            on: child_ids,
                            policy: JoinPolicy::AllSettled,
                        }));
                    }
                    Err(ref err) if decode_child_parked_error(err).is_some() => {
                        let parked_child_id = decode_child_parked_error(err).unwrap_or(0);
                        return Ok(TaskStepResult::Wait(TaskWaitOptions {
                            checkpoint: serde_json::json!({
                                "phase": "execute",
                                "arguments": working_args,
                                "replay": tool_reg.replay.as_str(),
                                "resumedFromChild": true,
                            }),
                            on: vec![parked_child_id],
                            policy: JoinPolicy::AllSettled,
                        }));
                    }
                    Err(DurableError::Aborted(reason)) => {
                        return Ok(TaskStepResult::Abort {
                            reason: Some(reason),
                            result: None,
                        });
                    }
                    Err(err) => ToolExecutionResult::error_text(err.to_string()),
                };

                // Run extension `after_tool` hooks.
                for hook in &resolved_agent.after_tool_hooks {
                    final_result = hook(AfterToolContext {
                        conversation_id: conv_id,
                        task_id: ctx.record.id,
                        call_id: input.call_id.clone(),
                        tool_name: input.tool_name.clone(),
                        arguments: working_args.clone(),
                        result: final_result,
                        session: ctx.session.clone(),
                        context: ctx.context.clone(),
                    })
                    .await?;
                }

                // Collect any nested call records from `details.nestedCalls` if provided by `codemode`.
                let nested_calls = final_result
                    .details
                    .as_ref()
                    .and_then(|d| d.get("nestedCalls"))
                    .and_then(|nc| serde_json::from_value::<NestedToolCalls>(nc.clone()).ok())
                    .or_else(|| {
                        let _ = (NestedToolCallRecord {
                            id: String::new(),
                            name: String::new(),
                            arguments: None,
                            arguments_bytes: None,
                            status: NestedToolCallStatus::Ok,
                            duration_ms: None,
                            error: None,
                        },);
                        None
                    });

                finalize_tool_result(&ctx, &input, final_result, nested_calls, duration_ms).await
            })
        }),
    }
}
