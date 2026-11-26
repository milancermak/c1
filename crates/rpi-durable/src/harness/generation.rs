use std::sync::Arc;

use rpi_ai::utils::{
    RetryPolicy, compute_retry_delay_ms, is_context_overflow, is_retryable_assistant_error,
};
use rpi_ai::{
    AssistantContentBlock, Message, SimpleStreamOptions, StopReason, StreamContext, StreamOptions,
    TextContent, ToolCall, ToolResultContentBlock, ToolResultMessage, clamp_reasoning,
};
use rpi_foundation::{JsonValue, background_context};
use serde::{Deserialize, Serialize};

use crate::entries::{ASSISTANT_ENTRY, TOOL_RESULT_ENTRY};
use crate::errors::{DurableError, SessionError};
use crate::harness::agent::{agent_doc, resolve_agent};
use crate::harness::compaction::{
    CompactionCheckContext, estimate_active_context_tokens, run_compaction_with_strategy,
};
use crate::harness::context::read_context_session;
use crate::harness::gateway::ToolCallSource;
use crate::harness::inbox::{InboxItemKind, place_inbox_items};
use crate::harness::live::{LiveGeneration, LiveRun, live_doc};
use crate::harness::partial_changes::PartialAssistantTracker;
use crate::harness::prompt::{plan_system_entry, render_prompt_state};
use crate::harness::provider::ensure_provider_session_id;
use crate::harness::tool::{ToolTaskInput, ToolTaskOutput, tool_task_spec};
use crate::harness::transcript::ResolvedTranscript;
use crate::harness::types::{
    ExecutableTask, ModelRef, TaskExecutionContext, TaskStepResult, TaskWaitOptions,
};
use crate::harness::usage::{record_model_usage, usage_doc};
use crate::ids::{ConversationId, SubmissionId, TaskId};
use crate::tasks::TaskSpec;
use crate::types::{
    EntryDraft, JoinPolicy, SubmissionSettlement, TaskOptions, TaskOutcome, TaskOutcomeError,
};

pub const GENERATION_TASK_NAME: &str = "pi.generation";
pub const GENERATION_TASK_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerationTaskInput {
    pub trigger: String,
    #[serde(default)]
    pub submission_ids: Vec<SubmissionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_override: Option<ModelRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenerationCheckpoint {
    phase: String,
    #[serde(default)]
    turns: u32,
    #[serde(default)]
    submission_ids: Vec<SubmissionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model_override: Option<ModelRef>,
    #[serde(default)]
    active_tool_tasks: Vec<TaskId>,
    #[serde(default)]
    remaining_tool_calls: Vec<ToolCall>,
    #[serde(default)]
    retry_attempt: u32,
    #[serde(default)]
    compacted_this_turn: bool,
    #[serde(default)]
    overflow_compacted: bool,
}

impl GenerationCheckpoint {
    fn initial(input: &GenerationTaskInput) -> Self {
        Self {
            phase: "turn_start".to_owned(),
            turns: 0,
            submission_ids: input.submission_ids.clone(),
            model_override: input.model_override.clone(),
            active_tool_tasks: Vec::new(),
            remaining_tool_calls: Vec::new(),
            retry_attempt: 0,
            compacted_this_turn: false,
            overflow_compacted: false,
        }
    }
}

pub fn generation_task_spec() -> TaskSpec<GenerationTaskInput, JsonValue, JsonValue> {
    TaskSpec::new(
        GENERATION_TASK_NAME,
        GENERATION_TASK_VERSION,
        Arc::new(|input| {
            let cp = GenerationCheckpoint::initial(input);
            serde_json::to_value(cp).map_err(|e| e.to_string())
        }),
    )
}

async fn settle_submissions_unanswered(
    ctx: &TaskExecutionContext,
    conv_id: ConversationId,
    submission_ids: &[SubmissionId],
    reason: &str,
    detail: Option<JsonValue>,
) {
    let ids = submission_ids.to_vec();
    let reason_str = reason.to_owned();
    let bg = background_context();
    let _ = ctx
        .session
        .commit(
            move |tx| {
                let ids = ids.clone();
                let reason_str = reason_str.clone();
                let detail = detail.clone();
                async move {
                    for sid in ids {
                        tx.settle_submission(
                            sid,
                            SubmissionSettlement::Unanswered {
                                reason: reason_str.clone(),
                                detail: detail.clone(),
                            },
                        )
                        .await?;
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
}

/// Built-in durable `pi.generation` v3 `ExecutableTask`.
pub fn generation_task() -> ExecutableTask {
    ExecutableTask {
        name: GENERATION_TASK_NAME.to_owned(),
        version: GENERATION_TASK_VERSION,
        initial: Arc::new(|raw| {
            let input: GenerationTaskInput = serde_json::from_value(raw.clone()).unwrap_or(
                GenerationTaskInput {
                    trigger: "input".to_owned(),
                    submission_ids: Vec::new(),
                    model_override: None,
                },
            );
            let cp = GenerationCheckpoint::initial(&input);
            serde_json::to_value(cp).map_err(|e| e.to_string())
        }),
        migrate: Some(Arc::new(|old, _from| Ok(old.clone()))),
        run: Arc::new(|ctx: TaskExecutionContext| {
            Box::pin(async move {
                let input: GenerationTaskInput = serde_json::from_value(ctx.record.input.clone())
                    .map_err(|e| {
                        DurableError::invalid_argument(format!("Invalid GenerationTaskInput: {e}"))
                    })?;
                let mut cp: GenerationCheckpoint =
                    serde_json::from_value(ctx.checkpoint().clone())
                        .unwrap_or_else(|_| GenerationCheckpoint::initial(&input));

                let conv_id = ctx.record.conversation_id;
                let task_id = ctx.record.id;

                if cp.phase == "collect_tools" {
                    return run_collect_tools_phase(&ctx, conv_id, task_id, &mut cp).await;
                }

                // Phase: "turn_start"
                // 1. Drain any queued inbox items at the turn boundary and update `LiveDoc.run`.
                let now_ms = ctx.session.now_ms();
                let trigger_str = input.trigger.clone();
                let turns_num = cp.turns;
                let placed_items = ctx
                    .session
                    .commit(
                        move |tx| {
                            let trigger_str = trigger_str.clone();
                            async move {
                                let placed = place_inbox_items(&tx, conv_id, now_ms, false).await?;
                                let mut live = tx.conversation_doc(live_doc(), conv_id).await?;
                                live.run = Some(LiveRun {
                                    task_id,
                                    trigger: trigger_str,
                                    turns: turns_num,
                                    started_at: live
                                        .run
                                        .as_ref()
                                        .map_or(now_ms, |r| r.started_at),
                                });
                                live.flush()?;
                                Ok::<_, SessionError>(placed)
                            }
                        },
                        &ctx.context,
                    )
                    .await?;

                for p in placed_items {
                    if p.kind == InboxItemKind::Input && !cp.submission_ids.contains(&p.submission_id)
                    {
                        cp.submission_ids.push(p.submission_id);
                    }
                    if p.model_override.is_some() {
                        cp.model_override = p.model_override;
                    }
                }

                // 2. Resolve canonical agent configuration and active model.
                let agent_state = ctx
                    .session
                    .snapshot_conversation(agent_doc(), conv_id, &ctx.context)
                    .await?
                    .unwrap_or_default();
                let resolved_agent = resolve_agent(&agent_state, &ctx.registry, &ctx.settings);
                let Some(model_ref) = cp
                    .model_override
                    .clone()
                    .or_else(|| resolved_agent.model.clone())
                else {
                    let msg = "No model is configured for conversation".to_owned();
                    settle_submissions_unanswered(&ctx, conv_id, &cp.submission_ids, "error", None)
                        .await;
                    return Ok(TaskStepResult::Fail {
                        error: TaskOutcomeError::new(msg),
                        result: None,
                    });
                };

                let Some(model) = ctx.models.get_model(&model_ref.provider, &model_ref.model_id)
                else {
                    let msg = format!(
                        "Model {}/{} is not registered in Models",
                        model_ref.provider, model_ref.model_id
                    );
                    settle_submissions_unanswered(&ctx, conv_id, &cp.submission_ids, "error", None)
                        .await;
                    return Ok(TaskStepResult::Fail {
                        error: TaskOutcomeError::new(msg),
                        result: None,
                    });
                };

                // 3. Render canonical prompt & active tools and append `pi.system` only if changed.
                let rendered =
                    render_prompt_state(&resolved_agent, conv_id, &ctx.session, &ctx.context)
                        .await?;
                let mut view = read_context_session(&ctx.session, conv_id, &ctx.context).await?;
                if let Some(sys_draft) =
                    plan_system_entry(&view.messages, &rendered, ctx.session.now_ms())
                {
                    ctx.session
                        .commit(
                            move |tx| {
                                let draft = sys_draft.clone();
                                async move { tx.append_entry(conv_id, draft).await }
                            },
                            &ctx.context,
                        )
                        .await?;
                    view = read_context_session(&ctx.session, conv_id, &ctx.context).await?;
                }

                // 4. Check `CompactionStrategy::should_compact` before streaming.
                if ctx.settings.auto_compact && !cp.compacted_this_turn {
                    let overrides = ctx
                        .compaction
                        .resolve_overrides(
                            &ctx.session,
                            conv_id,
                            &model,
                            &ctx.settings,
                            &ctx.context,
                        )
                        .await?;
                    let auto_enabled = overrides.as_ref().and_then(|o| o.enabled).unwrap_or(true);
                    if auto_enabled {
                        let reserve_tokens = overrides
                            .as_ref()
                            .and_then(|o| o.reserve_tokens)
                            .unwrap_or(ctx.settings.compaction_reserve_tokens);
                        let keep_recent_tokens = overrides
                            .as_ref()
                            .and_then(|o| o.keep_recent_tokens)
                            .unwrap_or(ctx.settings.compaction_keep_recent_tokens);
                        let background_tokens = overrides
                            .as_ref()
                            .and_then(|o| o.background_tokens)
                            .or(ctx.settings.compaction_background_tokens);

                        let usage_snap = ctx
                            .session
                            .snapshot_conversation(usage_doc(), conv_id, &ctx.context)
                            .await?
                            .unwrap_or_default();
                        let transcript_snap =
                            ResolvedTranscript::from_messages(view.messages.clone());
                        let est_tokens = estimate_active_context_tokens(&transcript_snap.messages);
                        let check_ctx = CompactionCheckContext {
                            conversation_id: conv_id,
                            model: model.clone(),
                            transcript: transcript_snap,
                            entries: view.entries.clone(),
                            estimated_context_tokens: est_tokens,
                            reserve_tokens,
                            keep_recent_tokens,
                            background_tokens,
                            usage: usage_snap,
                            overflow_triggered: false,
                        };
                        if ctx.compaction.should_compact(&check_ctx) {
                            let compacted_entry = run_compaction_with_strategy(
                                &ctx.session,
                                &ctx.models,
                                &ctx.registry,
                                ctx.compaction.as_ref(),
                                &ctx.settings,
                                conv_id,
                                "threshold",
                                None,
                                &ctx.context,
                            )
                            .await?;
                            cp.compacted_this_turn = true;
                            if compacted_entry.is_some() {
                                view = read_context_session(&ctx.session, conv_id, &ctx.context)
                                    .await?;
                                // Ensure post-compaction window still leads with canonical `pi.system` baseline!
                                if let Some(sys_draft) = plan_system_entry(
                                    &view.messages,
                                    &rendered,
                                    ctx.session.now_ms(),
                                ) {
                                    ctx.session
                                        .commit(
                                            move |tx| {
                                                let draft = sys_draft.clone();
                                                async move { tx.append_entry(conv_id, draft).await }
                                            },
                                            &ctx.context,
                                        )
                                        .await?;
                                    view =
                                        read_context_session(&ctx.session, conv_id, &ctx.context)
                                            .await?;
                                }
                            }
                        }
                    }
                }

                // 5. Stream assistant generation via `Models::stream_simple` and publish `LiveDoc` partials.
                let provider_session_id = ctx
                    .session
                    .commit(
                        |tx| async move { ensure_provider_session_id(&tx, conv_id).await },
                        &ctx.context,
                    )
                    .await?;

                let reasoning = clamp_reasoning(
                    &model,
                    resolved_agent.thinking_level.into_thinking_level(),
                );
                let stream_opts = SimpleStreamOptions {
                    stream: StreamOptions {
                        signal: ctx.context.abort_signal().cloned(),
                        cache_retention: Some(resolved_agent.cache_retention),
                        transport: Some(resolved_agent.transport),
                        session_id: Some(provider_session_id),
                        telemetry: Some(ctx.context.telemetry().clone()),
                        ..StreamOptions::default()
                    },
                    reasoning,
                    thinking_budgets: None,
                    ..SimpleStreamOptions::default()
                };
                let stream_ctx = StreamContext {
                    system_prompt: None,
                    messages: view.messages,
                    tools: None,
                };

                let mut stream = ctx.models.stream_simple(&model, &stream_ctx, &stream_opts);
                let mut tracker = PartialAssistantTracker::new();

                while let Some(ev) = stream.next().await {
                    if let Some(partial) = tracker.apply(&ev) {
                        let provider_str = model.provider.clone();
                        let model_str = model.id.clone();
                        let upd_now = ctx.session.now_ms();
                        let _ = ctx
                            .session
                            .commit(
                                move |tx| {
                                    let partial = partial.clone();
                                    let provider_str = provider_str.clone();
                                    let model_str = model_str.clone();
                                    async move {
                                        let mut live =
                                            tx.conversation_doc(live_doc(), conv_id).await?;
                                        live.generation = Some(LiveGeneration {
                                            task_id,
                                            provider: provider_str,
                                            model_id: model_str,
                                            partial,
                                            updated_at: upd_now,
                                        });
                                        live.flush()?;
                                        Ok(())
                                    }
                                },
                                &ctx.context,
                            )
                            .await;
                    }
                }

                let final_message = stream.result().await;
                if let Err(aborted) = ctx.context.check_aborted() {
                    settle_submissions_unanswered(
                        &ctx,
                        conv_id,
                        &cp.submission_ids,
                        "aborted",
                        None,
                    )
                    .await;
                    return Err(DurableError::Aborted(aborted.reason));
                }

                // 6. Record usage & handle error / overflow / retry.
                {
                    let msg_usage = final_message.usage.clone();
                    let prov = final_message.provider.clone();
                    let mid = final_message.model.clone();
                    ctx.session
                        .commit(
                            move |tx| {
                                let msg_usage = msg_usage.clone();
                                let prov = prov.clone();
                                let mid = mid.clone();
                                async move {
                                    let mut u_guard =
                                        tx.conversation_doc(usage_doc(), conv_id).await?;
                                    record_model_usage(&mut u_guard, &prov, &mid, &msg_usage);
                                    u_guard.flush()?;

                                    let mut live =
                                        tx.conversation_doc(live_doc(), conv_id).await?;
                                    live.generation = None;
                                    live.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await?;
                }

                if final_message.stop_reason == StopReason::Error {
                    if !cp.overflow_compacted
                        && is_context_overflow(&final_message, Some(model.context_window))
                    {
                        let compacted = run_compaction_with_strategy(
                            &ctx.session,
                            &ctx.models,
                            &ctx.registry,
                            ctx.compaction.as_ref(),
                            &ctx.settings,
                            conv_id,
                            "overflow",
                            None,
                            &ctx.context,
                        )
                        .await?;
                        if compacted.is_some() {
                            cp.overflow_compacted = true;
                            cp.compacted_this_turn = true;
                            let next_cp = serde_json::to_value(&cp)
                                .map_err(|e| DurableError::custom(e.to_string()))?;
                            return Ok(TaskStepResult::Checkpoint {
                                checkpoint: next_cp,
                            });
                        }
                    }

                    if is_retryable_assistant_error(&final_message) && cp.retry_attempt < 3 {
                        cp.retry_attempt += 1;
                        let policy = RetryPolicy {
                            enabled: true,
                            max_retries: 3,
                            base_delay_ms: ctx.settings.retry_base_delay_ms,
                            max_delay_ms: ctx.settings.retry_max_delay_ms,
                        };
                        let delay_ms = compute_retry_delay_ms(&policy, cp.retry_attempt, None)
                            .unwrap_or(ctx.settings.retry_base_delay_ms)
                            .min(ctx.settings.retry_max_delay_ms);
                        let next_cp = serde_json::to_value(&cp)
                            .map_err(|e| DurableError::custom(e.to_string()))?;
                        return Ok(TaskStepResult::Retry {
                            checkpoint: next_cp,
                            delay_ms,
                            error: final_message
                                .error_message
                                .clone()
                                .unwrap_or_else(|| "Retryable model error".to_owned()),
                        });
                    }

                    let err_msg = final_message
                        .error_message
                        .clone()
                        .unwrap_or_else(|| "Assistant model returned an error".to_owned());
                    settle_submissions_unanswered(&ctx, conv_id, &cp.submission_ids, "error", None)
                        .await;
                    return Ok(TaskStepResult::Fail {
                        error: TaskOutcomeError::new(err_msg),
                        result: None,
                    });
                }

                cp.retry_attempt = 0;
                let tool_calls: Vec<ToolCall> = final_message
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        AssistantContentBlock::ToolCall(tc) => Some(tc.clone()),
                        _ => None,
                    })
                    .collect();

                let can_run_tools = !tool_calls.is_empty()
                    && (cp.turns as usize) < resolved_agent.max_tool_rounds;

                if !can_run_tools {
                    // Append final assistant entry, check for any queued follow-up inputs, or settle run!
                    let msg_clone = final_message.clone();
                    let sub_ids = cp.submission_ids.clone();
                    let commit_now = ctx.session.now_ms();
                    let (asst_entry, follow_ups) = ctx
                        .session
                        .commit(
                            move |tx| {
                                let msg_clone = msg_clone.clone();
                                let sub_ids = sub_ids.clone();
                                async move {
                                    let entry = tx
                                        .append_entry(
                                            conv_id,
                                            EntryDraft::new(ASSISTANT_ENTRY.kind)
                                                .with_model(vec![Message::Assistant(msg_clone)]),
                                        )
                                        .await?;
                                    let placed =
                                        place_inbox_items(&tx, conv_id, commit_now, false).await?;
                                    let has_input_followup =
                                        placed.iter().any(|p| p.kind == InboxItemKind::Input);
                                    if !has_input_followup {
                                        for sid in sub_ids {
                                            tx.settle_submission(
                                                sid,
                                                SubmissionSettlement::Done { answer: entry.id },
                                            )
                                            .await?;
                                        }
                                        let mut live =
                                            tx.conversation_doc(live_doc(), conv_id).await?;
                                        live.run = None;
                                        live.generation = None;
                                        live.tools.clear();
                                        live.nested_tools.clear();
                                        live.flush()?;
                                    }
                                    Ok::<_, SessionError>((entry, placed))
                                }
                            },
                            &ctx.context,
                        )
                        .await?;

                    let new_inputs: Vec<_> = follow_ups
                        .into_iter()
                        .filter(|p| p.kind == InboxItemKind::Input)
                        .collect();
                    if !new_inputs.is_empty() {
                        // Settle previous batch to `asst_entry.id` and continue for the newly placed follow-up inputs!
                        let prev_subs = std::mem::take(&mut cp.submission_ids);
                        let ans_id = asst_entry.id;
                        ctx.session
                            .commit(
                                move |tx| {
                                    let prev_subs = prev_subs.clone();
                                    async move {
                                        for sid in prev_subs {
                                            tx.settle_submission(
                                                sid,
                                                SubmissionSettlement::Done { answer: ans_id },
                                            )
                                            .await?;
                                        }
                                        Ok(())
                                    }
                                },
                                &ctx.context,
                            )
                            .await?;

                        for inp in new_inputs {
                            cp.submission_ids.push(inp.submission_id);
                            if inp.model_override.is_some() {
                                cp.model_override = inp.model_override;
                            }
                        }
                        cp.turns += 1;
                        cp.compacted_this_turn = false;
                        let next_cp = serde_json::to_value(&cp)
                            .map_err(|e| DurableError::custom(e.to_string()))?;
                        return Ok(TaskStepResult::Checkpoint {
                            checkpoint: next_cp,
                        });
                    }

                    return Ok(TaskStepResult::Done {
                        result: serde_json::json!({
                            "answerEntryId": asst_entry.id,
                            "turns": cp.turns + 1,
                        }),
                    });
                }

                // Append assistant message with tool calls and spawn child `ToolTask`s!
                let calls_to_spawn = if resolved_agent.parallel_tool_calls {
                    cp.remaining_tool_calls.clear();
                    tool_calls
                } else {
                    let mut iter = tool_calls.into_iter();
                    let first = iter.next().into_iter().collect::<Vec<_>>();
                    cp.remaining_tool_calls = iter.collect();
                    first
                };

                let msg_clone = final_message.clone();
                let spec = tool_task_spec();
                let spawned_ids = ctx
                    .session
                    .commit(
                        move |tx| {
                            let msg_clone = msg_clone.clone();
                            let calls = calls_to_spawn.clone();
                            let spec = spec.clone();
                            async move {
                                tx.append_entry(
                                    conv_id,
                                    EntryDraft::new(ASSISTANT_ENTRY.kind)
                                        .with_model(vec![Message::Assistant(msg_clone)]),
                                )
                                .await?;
                                let mut ids = Vec::with_capacity(calls.len());
                                for tc in calls {
                                    let tool_in = ToolTaskInput {
                                        call_id: tc.id,
                                        tool_name: tc.name,
                                        arguments: JsonValue::Object(tc.arguments),
                                        arguments_error: tc.arguments_error,
                                        source: ToolCallSource::Model,
                                        nested: false,
                                    };
                                    let mut opts = TaskOptions::task_owned(task_id);
                                    opts.conversation_id = Some(conv_id);
                                    let tid = tx.create_task(&spec, tool_in, opts).await?;
                                    ids.push(tid);
                                }
                                Ok::<Vec<TaskId>, SessionError>(ids)
                            }
                        },
                        &ctx.context,
                    )
                    .await?;

                cp.phase = "collect_tools".to_owned();
                cp.active_tool_tasks = spawned_ids.clone();
                let next_cp =
                    serde_json::to_value(&cp).map_err(|e| DurableError::custom(e.to_string()))?;

                Ok(TaskStepResult::Wait(TaskWaitOptions {
                    checkpoint: next_cp,
                    on: spawned_ids,
                    policy: JoinPolicy::AllSettled,
                }))
            })
        }),
    }
}

async fn run_collect_tools_phase(
    ctx: &TaskExecutionContext,
    conv_id: ConversationId,
    task_id: TaskId,
    cp: &mut GenerationCheckpoint,
) -> Result<TaskStepResult, DurableError> {
    let mut tool_messages: Vec<(ToolResultMessage, bool)> = Vec::new();
    let now_ms = ctx.session.now_ms();

    for &child_id in &cp.active_tool_tasks {
        let Some(child_rec) = ctx
            .session
            .storage()
            .task(child_id, &ctx.context)
            .await
            .map_err(DurableError::from)?
        else {
            continue;
        };
        let input_fallback: Option<ToolTaskInput> =
            serde_json::from_value(child_rec.input.clone()).ok();
        let fallback_call_id = input_fallback
            .as_ref()
            .map(|i| i.call_id.clone())
            .unwrap_or_else(|| format!("call-{child_id}"));
        let fallback_name = input_fallback
            .as_ref()
            .map(|i| i.tool_name.clone())
            .unwrap_or_else(|| "unknown".to_owned());

        match child_rec.state.outcome() {
            Some(TaskOutcome::Completed { result }) => {
                if let Ok(parsed) = serde_json::from_value::<ToolTaskOutput>(result.clone()) {
                    let stop_requested = parsed
                        .result
                        .control
                        .as_ref()
                        .and_then(|c| c.stop_run)
                        .unwrap_or(false);
                    let tr = ToolResultMessage {
                        tool_call_id: parsed.call_id,
                        tool_name: parsed.tool_name,
                        content: parsed.result.content,
                        details: parsed.result.details,
                        usage: parsed.result.usage,
                        nested_calls: parsed.nested_calls,
                        is_error: parsed.result.is_error,
                        timestamp: now_ms,
                        duration_ms: Some(parsed.duration_ms),
                    };
                    tool_messages.push((tr, stop_requested));
                }
            }
            Some(TaskOutcome::Failed { error, .. } | TaskOutcome::Faulted { error }) => {
                tool_messages.push((
                    ToolResultMessage {
                        tool_call_id: fallback_call_id,
                        tool_name: fallback_name,
                        content: vec![ToolResultContentBlock::Text(TextContent::new(
                            error.message.clone(),
                        ))],
                        details: error.detail.clone(),
                        usage: None,
                        nested_calls: None,
                        is_error: true,
                        timestamp: now_ms,
                        duration_ms: None,
                    },
                    false,
                ));
            }
            Some(TaskOutcome::Aborted { reason, .. }) => {
                tool_messages.push((
                    ToolResultMessage {
                        tool_call_id: fallback_call_id,
                        tool_name: fallback_name,
                        content: vec![ToolResultContentBlock::Text(TextContent::new(
                            reason
                                .clone()
                                .unwrap_or_else(|| "Tool call aborted".to_owned()),
                        ))],
                        details: None,
                        usage: None,
                        nested_calls: None,
                        is_error: true,
                        timestamp: now_ms,
                        duration_ms: None,
                    },
                    false,
                ));
            }
            Some(TaskOutcome::Orphaned { reason }) => {
                tool_messages.push((
                    ToolResultMessage {
                        tool_call_id: fallback_call_id,
                        tool_name: fallback_name,
                        content: vec![ToolResultContentBlock::Text(TextContent::new(
                            reason.clone(),
                        ))],
                        details: None,
                        usage: None,
                        nested_calls: None,
                        is_error: true,
                        timestamp: now_ms,
                        duration_ms: None,
                    },
                    false,
                ));
            }
            None => {}
        }
    }

    let stop_run = tool_messages.iter().any(|(_, stop)| *stop);
    let msgs_for_commit: Vec<ToolResultMessage> =
        tool_messages.into_iter().map(|(m, _)| m).collect();

    let steered = ctx
        .session
        .commit(
            move |tx| {
                let msgs = msgs_for_commit.clone();
                async move {
                    for tr in msgs {
                        tx.append_entry(
                            conv_id,
                            EntryDraft::new(TOOL_RESULT_ENTRY.kind)
                                .with_model(vec![Message::ToolResult(tr)]),
                        )
                        .await?;
                    }
                    place_inbox_items(&tx, conv_id, now_ms, true).await
                }
            },
            &ctx.context,
        )
        .await?;

    let has_steer = !steered.is_empty();
    for s in steered {
        if s.kind == InboxItemKind::Input && !cp.submission_ids.contains(&s.submission_id) {
            cp.submission_ids.push(s.submission_id);
        }
        if s.model_override.is_some() {
            cp.model_override = s.model_override;
        }
    }

    if stop_run {
        cp.remaining_tool_calls.clear();
        cp.active_tool_tasks.clear();
        let view = read_context_session(&ctx.session, conv_id, &ctx.context).await?;
        let last_entry_id = view.latest_entry_id.unwrap_or(1);
        let sub_ids = cp.submission_ids.clone();
        ctx.session
            .commit(
                move |tx| {
                    let sub_ids = sub_ids.clone();
                    async move {
                        for sid in sub_ids {
                            tx.settle_submission(
                                sid,
                                SubmissionSettlement::Done {
                                    answer: last_entry_id,
                                },
                            )
                            .await?;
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
                &ctx.context,
            )
            .await?;
        return Ok(TaskStepResult::Done {
            result: serde_json::json!({
                "answerEntryId": last_entry_id,
                "turns": cp.turns + 1,
                "stoppedByTool": true,
            }),
        });
    }

    if !has_steer && !cp.remaining_tool_calls.is_empty() {
        let next_call = cp.remaining_tool_calls.remove(0);
        let spec = tool_task_spec();
        let next_tid = ctx
            .session
            .commit(
                move |tx| {
                    let tc = next_call.clone();
                    let spec = spec.clone();
                    async move {
                        let tool_in = ToolTaskInput {
                            call_id: tc.id,
                            tool_name: tc.name,
                            arguments: JsonValue::Object(tc.arguments),
                            arguments_error: tc.arguments_error,
                            source: ToolCallSource::Model,
                            nested: false,
                        };
                        let mut opts = TaskOptions::task_owned(task_id);
                        opts.conversation_id = Some(conv_id);
                        tx.create_task(&spec, tool_in, opts).await
                    }
                },
                &ctx.context,
            )
            .await?;

        cp.active_tool_tasks = vec![next_tid];
        let next_cp = serde_json::to_value(cp).map_err(|e| DurableError::custom(e.to_string()))?;
        return Ok(TaskStepResult::Wait(TaskWaitOptions {
            checkpoint: next_cp,
            on: vec![next_tid],
            policy: JoinPolicy::AllSettled,
        }));
    }

    // Move to next assistant generation turn!
    cp.remaining_tool_calls.clear();
    cp.active_tool_tasks.clear();
    cp.phase = "turn_start".to_owned();
    cp.turns += 1;
    cp.compacted_this_turn = false;
    let next_cp = serde_json::to_value(cp).map_err(|e| DurableError::custom(e.to_string()))?;
    Ok(TaskStepResult::Checkpoint {
        checkpoint: next_cp,
    })
}
