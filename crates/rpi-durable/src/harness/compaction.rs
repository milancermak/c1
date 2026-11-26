use std::collections::HashSet;
use std::sync::Arc;

use rpi_ai::utils::{
    assistant_content_text, calculate_context_tokens, estimate_message_tokens, user_content_text,
};
use rpi_ai::{
    AssistantContentBlock, CacheRetention, Message, Model, Models, SimpleStreamOptions, StopReason,
    StreamContext, StreamOptions, SystemContent, SystemMessage, TextContent, ToolResultContentBlock,
    Usage, UserContent, UserContentBlock, UserMessage, clamp_reasoning,
};
use rpi_foundation::{Context, JsonValue};
use serde::{Deserialize, Serialize};

use crate::entries::COMPACTION_ENTRY;
use crate::errors::{DurableError, SessionError};
use crate::harness::agent::{agent_doc, resolve_agent};
use crate::harness::context::{contribute_entry, read_context_session};
use crate::harness::provider::ensure_provider_session_id;
use crate::harness::transcript::ResolvedTranscript;
use crate::harness::types::{
    ContextView, ExecutableTask, HarnessSettings, TaskExecutionContext, TaskStepResult,
};
use crate::harness::usage::{UsageState, record_model_usage, usage_doc};
use crate::ids::{ConversationId, EntryId};
use crate::session::{Session, Tx};
use crate::storage::BoxFuture;
use crate::types::{ContextEdit, EntryDraft, EntryHeadDraft, EntryRecord, TaskOutcomeError};

pub const COMPACTION_TASK_NAME: &str = "pi.compaction";
pub const COMPACTION_TASK_VERSION: u32 = 1;
pub const TOOL_RESULT_MAX_CHARS: usize = 2_000;

pub const SUMMARY_PREFIX: &str =
    "The conversation history before this point was compacted into the following summary:\n\n<summary>\n";
pub const SUMMARY_SUFFIX: &str = "\n</summary>";

pub const SUMMARIZATION_SYSTEM_PROMPT: &str = "You are a context summarization assistant. Your task is to read a conversation between a user and an AI assistant, then produce a structured summary following the exact format specified.\n\nDo NOT continue the conversation. Do NOT respond to any questions in the conversation. ONLY output the structured summary.";

pub const SUMMARIZATION_PROMPT: &str = "The messages above are a conversation to summarize. Create a structured context checkpoint summary that another LLM will use to continue the work. If the conversation starts with an earlier summary, preserve its information and fold the newer messages into it.\n\nUse this EXACT format:\n\n## Goal\n[What is the user trying to accomplish? Can be multiple items if the session covers different tasks.]\n\n## Constraints & Preferences\n- [Any constraints, preferences, or requirements mentioned by user]\n- [Or \"(none)\" if none were mentioned]\n\n## Progress\n### Done\n- [x] [Completed tasks/changes]\n\n### In Progress\n- [ ] [Current work]\n\n### Blocked\n- [Issues preventing progress, if any]\n\n## Key Decisions\n- **[Decision]**: [Brief rationale]\n\n## Next Steps\n1. [Ordered list of what should happen next]\n\n## Critical Context\n- [Any data, examples, or references needed to continue]\n- [Or \"(none)\" if not applicable]\n\nKeep each section concise. Preserve exact file paths, function names, and error messages.";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactionTaskInput {
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
}

/// Optional per-conversation compaction overrides resolved by a `CompactionStrategy`
/// before checking thresholds or selecting the compaction cut point.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactionPolicyOverrides {
    pub enabled: Option<bool>,
    pub reserve_tokens: Option<u64>,
    pub keep_recent_tokens: Option<u64>,
    pub background_tokens: Option<u64>,
}

/// Context passed to `CompactionStrategy::should_compact`.
#[derive(Clone)]
pub struct CompactionCheckContext {
    pub conversation_id: ConversationId,
    pub model: Model,
    pub transcript: ResolvedTranscript,
    pub entries: Vec<EntryRecord>,
    pub estimated_context_tokens: u64,
    pub reserve_tokens: u64,
    pub keep_recent_tokens: u64,
    pub background_tokens: Option<u64>,
    pub usage: UsageState,
    pub overflow_triggered: bool,
}

/// Rich context passed to `CompactionStrategy::compact`, exposing the full cached prefix
/// (`transcript.system_message`, `transcript.tools`, `transcript.messages`), `Model`, `Models`,
/// conversation entries, cut selection, and token/cost usage for both cold serialized and warm-prefix fork
/// (Warm-Prefix Fork with `rpi_ai::ApiCacheRules`).
#[derive(Clone)]
pub struct CompactionRunContext {
    pub conversation_id: ConversationId,
    pub reason: String,
    pub model: Model,
    pub models: Models,
    pub transcript: ResolvedTranscript,
    pub entries: Vec<EntryRecord>,
    pub first_kept_entry_id: Option<EntryId>,
    pub summarized_messages: Vec<Message>,
    pub usage: UsageState,
    pub settings: HarnessSettings,
    pub custom_instructions: Option<String>,
    pub provider_session_id: Option<String>,
    pub session: Session,
    pub context: Context,
}

/// Result returned by `CompactionStrategy::compact`.
#[derive(Debug, Clone, PartialEq)]
pub enum CompactionOutcome {
    Skipped {
        reason: String,
    },
    Compacted {
        summary: String,
        first_kept_entry_id: Option<EntryId>,
        usage: Option<Usage>,
        data: Option<JsonValue>,
    },
}

/// Pluggable compaction strategy trait (`HarnessOptions.compaction`).
pub trait CompactionStrategy: Send + Sync + 'static {
    fn resolve_overrides<'a>(
        &'a self,
        _session: &'a Session,
        _conversation_id: ConversationId,
        _model: &'a Model,
        _settings: &'a HarnessSettings,
        _context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<CompactionPolicyOverrides>, DurableError>> {
        Box::pin(async { Ok(None) })
    }

    fn should_compact(&self, ctx: &CompactionCheckContext) -> bool;

    fn compact<'a>(
        &'a self,
        ctx: CompactionRunContext,
    ) -> BoxFuture<'a, Result<CompactionOutcome, DurableError>>;
}

/// Estimates active context tokens from the last settled assistant usage + trailing messages,
/// falling back to character-based token estimation across `messages`.
pub fn estimate_active_context_tokens(messages: &[Message]) -> u64 {
    let mut last_asst_idx: Option<usize> = None;
    let mut base_tokens = 0_u64;
    for (idx, msg) in messages.iter().enumerate() {
        if let Message::Assistant(asst) = msg {
            let ct = calculate_context_tokens(&asst.usage);
            if ct > 0 {
                last_asst_idx = Some(idx);
                base_tokens = ct;
            }
        }
    }
    match last_asst_idx {
        Some(idx) => {
            let trailing: u64 = messages[idx + 1..]
                .iter()
                .map(estimate_message_tokens)
                .sum();
            base_tokens.saturating_add(trailing)
        }
        None => messages.iter().map(estimate_message_tokens).sum(),
    }
}

/// Selects the index in `view.entries` of the first entry to keep (`firstKept`), matching upstream `selectCut`.
pub fn select_cut(view: &ContextView, keep_recent_tokens: u64) -> Option<usize> {
    let mut edits = std::collections::BTreeMap::new();
    for entry in &view.entries {
        if let Some(ref entry_edits) = entry.edits {
            for e in entry_edits {
                let target = match e {
                    ContextEdit::Omit { target } | ContextEdit::Replace { target, .. } => *target,
                };
                edits.insert(target, e.clone());
            }
        }
    }
    let contributions: Vec<Vec<Message>> = view
        .entries
        .iter()
        .map(|e| contribute_entry(e, edits.get(&e.id)))
        .collect();

    let start = usize::from(view.head_marker.is_some());
    if start >= contributions.len() {
        return None;
    }

    let mut candidates = Vec::new();
    for idx in start..contributions.len() {
        if is_cut_candidate(&contributions, idx) {
            candidates.push(idx);
        }
    }
    if candidates.is_empty() {
        return None;
    }

    let mut kept = 0_u64;
    let mut chosen_cut: Option<usize> = None;
    for idx in (start..contributions.len()).rev() {
        for msg in &contributions[idx] {
            kept = kept.saturating_add(estimate_message_tokens(msg));
        }
        if kept < keep_recent_tokens {
            continue;
        }
        chosen_cut = candidates
            .iter()
            .copied()
            .find(|&c| c >= idx)
            .or_else(|| candidates.last().copied());
        break;
    }

    let cut = chosen_cut?;
    let has_summarizable = (start..cut).any(|i| !contributions[i].is_empty());
    if has_summarizable {
        Some(cut)
    } else {
        None
    }
}

fn is_cut_candidate(contributions: &[Vec<Message>], index: usize) -> bool {
    let Some(first) = contributions[index].first() else {
        return false;
    };
    if matches!(first, Message::Assistant(_)) {
        return true;
    }
    if !matches!(first, Message::User(_)) {
        return false;
    }
    // Never cut at a user entry if a tool result from the preceding assistant still follows it.
    let mut prev_call_ids = HashSet::new();
    for prev_idx in (0..index).rev() {
        for msg in &contributions[prev_idx] {
            if let Message::Assistant(asst) = msg {
                for b in &asst.content {
                    if let AssistantContentBlock::ToolCall(tc) = b {
                        prev_call_ids.insert(tc.id.as_str());
                    }
                }
                if !prev_call_ids.is_empty() {
                    for follow_msgs in &contributions[(index + 1)..] {
                        for fmsg in follow_msgs {
                            if matches!(fmsg, Message::Assistant(_)) {
                                return true;
                            }
                            if let Message::ToolResult(tr) = fmsg
                                && prev_call_ids.contains(tr.tool_call_id.as_str())
                            {
                                return false;
                            }
                        }
                    }
                }
                return true;
            }
        }
    }
    true
}

/// Extracts the messages to summarize prior to `cut_index` in `view.entries`.
pub fn summarized_messages(view: &ContextView, cut_index: usize) -> Vec<Message> {
    let mut edits = std::collections::BTreeMap::new();
    for entry in &view.entries {
        if let Some(ref entry_edits) = entry.edits {
            for e in entry_edits {
                let target = match e {
                    ContextEdit::Omit { target } | ContextEdit::Replace { target, .. } => *target,
                };
                edits.insert(target, e.clone());
            }
        }
    }
    let mut msgs = Vec::new();
    for entry in view.entries.iter().take(cut_index) {
        msgs.extend(contribute_entry(entry, edits.get(&entry.id)));
    }
    crate::harness::context::order_tool_results(msgs)
}

/// Serializes messages into plain-text transcript format matching upstream `serializeConversation`.
pub fn serialize_conversation(messages: &[Message]) -> String {
    let mut parts = Vec::new();
    for msg in messages {
        match msg {
            Message::User(u) => {
                let text = user_content_text(&u.content, "\n");
                if !text.is_empty() {
                    parts.push(format!("[User]: {text}"));
                }
            }
            Message::Assistant(a) => {
                let text = assistant_content_text(&a.content, "\n");
                let mut calls = Vec::new();
                for block in &a.content {
                    if let AssistantContentBlock::ToolCall(tc) = block {
                        let args_str: Vec<String> = tc
                            .arguments
                            .iter()
                            .map(|(k, v)| {
                                format!(
                                    "{k}={}",
                                    serde_json::to_string(v).unwrap_or_else(|_| "null".to_owned())
                                )
                            })
                            .collect();
                        calls.push(format!("{}({})", tc.name, args_str.join(", ")));
                    }
                }
                if !text.is_empty() {
                    parts.push(format!("[Assistant]: {text}"));
                }
                if !calls.is_empty() {
                    parts.push(format!("[Assistant tool calls]: {}", calls.join("; ")));
                }
            }
            Message::ToolResult(tr) => {
                let text: String = tr
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ToolResultContentBlock::Text(t) => Some(t.text.as_str()),
                        ToolResultContentBlock::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    let truncated = if text.chars().count() <= TOOL_RESULT_MAX_CHARS {
                        text
                    } else {
                        let head: String = text.chars().take(TOOL_RESULT_MAX_CHARS).collect();
                        let omitted = text.chars().count() - TOOL_RESULT_MAX_CHARS;
                        format!("{head}\n\n[... {omitted} more characters truncated]")
                    };
                    parts.push(format!("[Tool result]: {truncated}"));
                }
            }
            Message::System(_) | Message::Developer(_) | Message::ClassifierResult(_) => {}
        }
    }
    parts.join("\n\n")
}

pub fn format_compaction_summary(summary: &str) -> String {
    format!("{SUMMARY_PREFIX}{summary}{SUMMARY_SUFFIX}")
}

/// Upstream default cold serialized-transcript compaction strategy (dedicated summarizer prompt with `CacheRetention::None`).
#[derive(Debug, Clone, Default)]
pub struct DefaultColdSerializedCompaction;

impl CompactionStrategy for DefaultColdSerializedCompaction {
    fn should_compact(&self, ctx: &CompactionCheckContext) -> bool {
        if ctx.overflow_triggered {
            return true;
        }
        if ctx.model.context_window == 0 {
            return false;
        }
        let budget = ctx.model.context_window.saturating_sub(ctx.reserve_tokens);
        ctx.estimated_context_tokens > budget
    }

    fn compact<'a>(
        &'a self,
        ctx: CompactionRunContext,
    ) -> BoxFuture<'a, Result<CompactionOutcome, DurableError>> {
        Box::pin(async move {
            let Some(first_kept) = ctx.first_kept_entry_id else {
                return Ok(CompactionOutcome::Skipped {
                    reason: "Nothing eligible to compact".to_owned(),
                });
            };
            if ctx.summarized_messages.is_empty() {
                return Ok(CompactionOutcome::Skipped {
                    reason: "No messages before cut point".to_owned(),
                });
            }

            let now_ms = ctx.session.now_ms();
            let serialized = serialize_conversation(&ctx.summarized_messages);
            let focus = match &ctx.custom_instructions {
                Some(inst) if !inst.trim().is_empty() => format!("\n\nAdditional focus: {inst}"),
                _ => String::new(),
            };
            let prompt_text =
                format!("<conversation>\n{serialized}\n</conversation>\n\n{SUMMARIZATION_PROMPT}{focus}");

            let stream_ctx = StreamContext {
                system_prompt: None,
                messages: vec![
                    Message::System(SystemMessage {
                        content: SystemContent::Text(SUMMARIZATION_SYSTEM_PROMPT.to_owned()),
                        sections: None,
                        tools_added: None,
                        tools_removed: None,
                        timestamp: now_ms,
                    }),
                    Message::User(UserMessage {
                        content: UserContent::Blocks(vec![UserContentBlock::Text(
                            TextContent::new(prompt_text),
                        )]),
                        timestamp: now_ms,
                    }),
                ],
                tools: None,
            };

            let reserve_cap = (ctx.settings.compaction_reserve_tokens * 4) / 5;
            let max_tokens = if ctx.model.max_tokens > 0 {
                reserve_cap.min(ctx.model.max_tokens)
            } else {
                reserve_cap.max(4096)
            };

            let agent_state = ctx
                .session
                .snapshot_conversation(agent_doc(), ctx.conversation_id, &ctx.context)
                .await?
                .unwrap_or_default();
            let reasoning = clamp_reasoning(
                &ctx.model,
                agent_state
                    .thinking_level
                    .unwrap_or(ctx.settings.default_thinking_level)
                    .into_thinking_level(),
            );

            let options = SimpleStreamOptions {
                stream: StreamOptions {
                    max_tokens: Some(max_tokens.max(256)),
                    signal: ctx.context.abort_signal().cloned(),
                    cache_retention: Some(CacheRetention::None),
                    session_id: ctx.provider_session_id,
                    telemetry: Some(ctx.context.telemetry().clone()),
                    ..StreamOptions::default()
                },
                reasoning,
                thinking_budgets: None,
                ..SimpleStreamOptions::default()
            };

            let response = ctx
                .models
                .complete_simple(&ctx.model, &stream_ctx, &options)
                .await;
            ctx.context.check_aborted()?;

            if response.stop_reason == StopReason::Error {
                return Err(DurableError::custom(
                    response
                        .error_message
                        .unwrap_or_else(|| "Summarization model failed".to_owned()),
                ));
            }
            let summary = assistant_content_text(&response.content, "\n");
            if summary.trim().is_empty() {
                return Err(DurableError::custom("Summarization produced empty text"));
            }

            Ok(CompactionOutcome::Compacted {
                summary,
                first_kept_entry_id: Some(first_kept),
                usage: Some(response.usage),
                data: None,
            })
        })
    }
}

/// Appends a `pi.compaction` head-marker entry inside `tx`, matching upstream `placeSummary`.
pub async fn commit_compaction_entry(
    tx: &Tx,
    conversation_id: ConversationId,
    reason: &str,
    summary: &str,
    first_kept_entry_id: Option<EntryId>,
    extra_data: Option<JsonValue>,
    now_ms: i64,
) -> Result<EntryRecord, SessionError> {
    let formatted = format_compaction_summary(summary);
    let head_draft = match first_kept_entry_id {
        Some(kept_id) => EntryHeadDraft::Entry(kept_id),
        None => EntryHeadDraft::SelfEntry,
    };
    let mut data_obj = serde_json::Map::new();
    data_obj.insert("reason".to_owned(), JsonValue::String(reason.to_owned()));
    if let Some(JsonValue::Object(extra)) = extra_data {
        for (k, v) in extra {
            data_obj.insert(k, v);
        }
    }
    let draft = EntryDraft::new(COMPACTION_ENTRY.kind)
        .with_head(head_draft)
        .with_model(vec![Message::User(UserMessage {
            content: UserContent::Blocks(vec![UserContentBlock::Text(TextContent::new(formatted))]),
            timestamp: now_ms,
        })])
        .with_data(JsonValue::Object(data_obj));
    tx.append_entry(conversation_id, draft).await
}

/// Executes `CompactionStrategy::compact` for `conversation_id` and commits any resulting `CompactionEntry`.
#[allow(clippy::too_many_arguments)]
pub async fn run_compaction_with_strategy(
    session: &Session,
    models: &Models,
    registry: &crate::harness::registry_reader::RegistryReader,
    strategy: &dyn CompactionStrategy,
    settings: &HarnessSettings,
    conversation_id: ConversationId,
    reason: &str,
    custom_instructions: Option<String>,
    context: &Context,
) -> Result<Option<EntryRecord>, DurableError> {
    let agent_state = session
        .snapshot_conversation(agent_doc(), conversation_id, context)
        .await?
        .unwrap_or_default();
    let resolved_agent = resolve_agent(&agent_state, registry, settings);
    let model_ref = resolved_agent
        .model
        .ok_or_else(|| DurableError::custom("No model is configured for compaction"))?;
    let model = models
        .get_model(&model_ref.provider, &model_ref.model_id)
        .ok_or_else(|| {
            DurableError::not_found(format!(
                "Model {}/{} is not available",
                model_ref.provider, model_ref.model_id
            ))
        })?;

    let overrides = strategy
        .resolve_overrides(session, conversation_id, &model, settings, context)
        .await?;
    let mut effective_settings = settings.clone();
    if let Some(ref ovr) = overrides {
        if let Some(reserve) = ovr.reserve_tokens {
            effective_settings.compaction_reserve_tokens = reserve;
        }
        if let Some(keep_recent) = ovr.keep_recent_tokens {
            effective_settings.compaction_keep_recent_tokens = keep_recent;
        }
        if let Some(bg) = ovr.background_tokens {
            effective_settings.compaction_background_tokens = Some(bg);
        }
    }

    let view = read_context_session(session, conversation_id, context).await?;
    let transcript = ResolvedTranscript::from_messages(view.messages.clone());
    let cut = select_cut(&view, effective_settings.compaction_keep_recent_tokens);
    let first_kept_entry_id = cut.and_then(|idx| view.entries.get(idx).map(|e| e.id));
    let msgs_to_summarize = match cut {
        Some(idx) => summarized_messages(&view, idx),
        None => view.messages.clone(),
    };

    let usage = session
        .snapshot_conversation(usage_doc(), conversation_id, context)
        .await?
        .unwrap_or_default();
    let provider_session_id = session
        .commit(
            |tx| async move { ensure_provider_session_id(&tx, conversation_id).await },
            context,
        )
        .await?;

    let run_ctx = CompactionRunContext {
        conversation_id,
        reason: reason.to_owned(),
        model: model.clone(),
        models: models.clone(),
        transcript,
        entries: view.entries,
        first_kept_entry_id,
        summarized_messages: msgs_to_summarize,
        usage,
        settings: effective_settings,
        custom_instructions,
        provider_session_id: Some(provider_session_id),
        session: session.clone(),
        context: context.clone(),
    };

    let outcome = strategy.compact(run_ctx).await?;
    match outcome {
        CompactionOutcome::Skipped { .. } => Ok(None),
        CompactionOutcome::Compacted {
            summary,
            first_kept_entry_id: chosen_kept,
            usage: comp_usage,
            data,
        } => {
            let now_ms = session.now_ms();
            let reason_owned = reason.to_owned();
            let provider = model.provider.clone();
            let model_id = model.id.clone();
            let entry = session
                .commit(
                    move |tx| {
                        let summary = summary.clone();
                        let reason_str = reason_owned.clone();
                        let comp_usage = comp_usage.clone();
                        let data = data.clone();
                        let provider = provider.clone();
                        let model_id = model_id.clone();
                        async move {
                            if let Some(ref u) = comp_usage {
                                let mut usage_guard =
                                    tx.conversation_doc(usage_doc(), conversation_id).await?;
                                record_model_usage(&mut usage_guard, &provider, &model_id, u);
                                usage_guard.flush()?;
                            }
                            commit_compaction_entry(
                                &tx,
                                conversation_id,
                                &reason_str,
                                &summary,
                                chosen_kept,
                                data,
                                now_ms,
                            )
                            .await
                        }
                    },
                    context,
                )
                .await?;
            Ok(Some(entry))
        }
    }
}

/// Built-in durable `pi.compaction` v1 `ExecutableTask`.
pub fn compaction_task() -> ExecutableTask {
    ExecutableTask {
        name: COMPACTION_TASK_NAME.to_owned(),
        version: COMPACTION_TASK_VERSION,
        initial: Arc::new(|_raw| Ok(serde_json::json!({ "phase": "run" }))),
        migrate: None,
        run: Arc::new(|ctx: TaskExecutionContext| {
            Box::pin(async move {
                let input: CompactionTaskInput =
                    serde_json::from_value(ctx.record.input.clone()).unwrap_or_default();
                let reason = if input.reason.is_empty() {
                    "manual".to_owned()
                } else {
                    input.reason
                };
                match run_compaction_with_strategy(
                    &ctx.session,
                    &ctx.models,
                    &ctx.registry,
                    ctx.compaction.as_ref(),
                    &ctx.settings,
                    ctx.record.conversation_id,
                    &reason,
                    input.instructions,
                    &ctx.context,
                )
                .await
                {
                    Ok(Some(entry)) => Ok(TaskStepResult::Done {
                        result: serde_json::json!({ "entryId": entry.id }),
                    }),
                    Ok(None) => Ok(TaskStepResult::Done {
                        result: serde_json::json!({}),
                    }),
                    Err(err) => Ok(TaskStepResult::Fail {
                        error: TaskOutcomeError::new(err.to_string()),
                        result: None,
                    }),
                }
            })
        }),
    }
}
