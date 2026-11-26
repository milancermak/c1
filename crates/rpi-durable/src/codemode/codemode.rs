use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use rpi_ai::{
    ConstrainedSamplingConfig, ConstrainedSamplingSetting, GrammarFormat, NestedToolCallRecord,
    NestedToolCallStatus, TextContent, ToolResultContentBlock, Usage,
};
use rpi_codemode::{
     CODEMODE_SOURCE_GRAMMAR, CallOutcome, CallTarget, CodemodeDeclaredGlobal,
    CodemodeDeclaredTool, CodemodeHostCall, CodemodeOutputItem, CodemodeRunOptions,
    CodemodeSandbox, Execution, ExecutionEvent, InlineCodemodeSandbox, SandboxError, StoreWrite,
    parse_codemode_source, to_codemode_identifier,
};
use rpi_foundation::{JsonObject, JsonValue};
use rpi_schema::{obj_open, req, str_schema};
use rpi_telemetry::SpanAttributes;
use serde::{Deserialize, Serialize};

use crate::codemode::describe::{CODEMODE_TOOL_NAME, render_codemode_prompt_section};
use crate::codemode::models::{CodemodeGlobal, create_ai_complete_global};
use crate::codemode::output::format_codemode_result;
use crate::documents::{DocSpec, DocToken, rewindable_semantics};
use crate::errors::{DurableError, SessionError};
use crate::harness::agent::{agent_doc, resolve_agent};
use crate::harness::define::{define_extension, section_with_priority};
use crate::harness::gateway::ToolCallSource;
use crate::harness::telemetry::record_span_event;
use crate::harness::tool::decode_child_parked_error;
use crate::harness::types::{
    Extension, HarnessSettings, NestedToolCallInput, NestedToolExecutionResult, ToolCaller,
    ToolExecuteContext, ToolExecutionOutcome, ToolExecutionResult, ToolRegistration,
    ToolReplayPolicy, ToolUpdate,
};
use crate::harness::usage::add_usage;
use crate::ids::ConversationId;
use crate::session::Session;
use crate::types::{DocumentForkPolicy, DocumentSemantics};

pub const CODEMODE_STORE_DOC_KIND: &str = "pi.codemode.store";
pub const CODEMODE_RUN_DOC_KIND: &str = "pi.codemode.run";
pub const CODEMODE_JOURNAL_DOC_KIND: &str = "pi.codemode.journal";
pub const CODEMODE_EXTENSION_NAME: &str = "codemode";

/// Abstraction over `CodemodeSandbox` (worker thread) and `InlineCodemodeSandbox` (Tokio task).
pub trait CodemodeRunner: Send + Sync + 'static {
    fn start(&self, code: &str, options: CodemodeRunOptions) -> Result<Execution, SandboxError>;
}

impl CodemodeRunner for CodemodeSandbox {
    fn start(&self, code: &str, options: CodemodeRunOptions) -> Result<Execution, SandboxError> {
        CodemodeSandbox::start(self, code, options)
    }
}

impl CodemodeRunner for InlineCodemodeSandbox {
    fn start(&self, code: &str, options: CodemodeRunOptions) -> Result<Execution, SandboxError> {
        InlineCodemodeSandbox::start(self, code, options)
    }
}

impl<T: CodemodeRunner + ?Sized> CodemodeRunner for Arc<T> {
    fn start(&self, code: &str, options: CodemodeRunOptions) -> Result<Execution, SandboxError> {
        (**self).start(code, options)
    }
}

/// Durable per-conversation `store(key, value)` / `load(key)` document (`pi.codemode.store` v1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeStoreState {
    #[serde(default)]
    pub values: BTreeMap<String, JsonValue>,
}

pub fn codemode_store_doc() -> &'static DocToken<CodemodeStoreState> {
    static DOC: OnceLock<DocToken<CodemodeStoreState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: CODEMODE_STORE_DOC_KIND.to_owned(),
            version: 1,
            semantics: rewindable_semantics(DocumentForkPolicy::AsOf),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("values".to_owned(), JsonValue::Object(JsonObject::new()));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, info| info.deltas_since_base >= 64),
        })
    })
}

/// Task-scoped deterministic VM start snapshot (`pi.codemode.run` v1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeRunState {
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub started_at: f64,
    #[serde(default)]
    pub seed: u32,
    #[serde(default)]
    pub tools: Vec<CodemodeDeclaredTool>,
    #[serde(default)]
    pub globals: Vec<CodemodeDeclaredGlobal>,
    #[serde(default)]
    pub initial_store: BTreeMap<String, JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ToolExecutionResult>,
}

pub fn codemode_run_doc() -> &'static DocToken<CodemodeRunState> {
    static DOC: OnceLock<DocToken<CodemodeRunState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: CODEMODE_RUN_DOC_KIND.to_owned(),
            version: 1,
            semantics: DocumentSemantics::Task,
            is_family: false,
            initial: Arc::new(|_seed| Ok(JsonObject::new())),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

/// Single recorded host call outcome inside `pi.codemode.journal` v1, indexed by `seq`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeJournalEntry {
    pub seq: u64,
    pub call_id: u64,
    pub at: f64,
    pub target: CallTarget,
    pub name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_properties: Option<serde_json::Map<String, JsonValue>>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

impl CodemodeJournalEntry {
    pub fn to_call_outcome(&self) -> CallOutcome {
        if self.ok {
            CallOutcome::Resolved(self.value.clone())
        } else {
            CallOutcome::Rejected {
                message: self
                    .error_message
                    .clone()
                    .unwrap_or_else(|| format!("Call {} failed", self.name)),
                properties: self.error_properties.clone(),
            }
        }
    }
}

/// Task-scoped replay journal (`pi.codemode.journal` v1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeJournalState {
    #[serde(default)]
    pub entries: Vec<CodemodeJournalEntry>,
}

pub fn codemode_journal_doc() -> &'static DocToken<CodemodeJournalState> {
    static DOC: OnceLock<DocToken<CodemodeJournalState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: CODEMODE_JOURNAL_DOC_KIND.to_owned(),
            version: 1,
            semantics: DocumentSemantics::Task,
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("entries".to_owned(), JsonValue::Array(Vec::new()));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

/// Convenience helper reading the current durable `CodemodeStoreState` for `conversation_id`.
pub async fn read_codemode_store(
    session: &Session,
    conversation_id: ConversationId,
    context: &rpi_foundation::Context,
) -> Result<BTreeMap<String, JsonValue>, DurableError> {
    let snap = session
        .snapshot_conversation(codemode_store_doc(), conversation_id, context)
        .await?
        .unwrap_or_default();
    Ok(snap.values)
}

#[derive(Clone)]
pub struct DurableCodemodeOptions {
    pub sandbox: Arc<dyn CodemodeRunner>,
    pub globals: Vec<CodemodeGlobal>,
    pub enable_model_globals: bool,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: Option<usize>,
    pub section_priority: i32,
}

impl DurableCodemodeOptions {
    pub fn new<R: CodemodeRunner>(sandbox: R) -> Self {
        Self {
            sandbox: Arc::new(sandbox),
            globals: Vec::new(),
            enable_model_globals: false,
            timeout_ms: None,
            memory_limit_bytes: None,
            section_priority: 50,
        }
    }

    pub fn with_globals(mut self, globals: Vec<CodemodeGlobal>) -> Self {
        self.globals = globals;
        self
    }

    pub fn with_model_globals(mut self, enabled: bool) -> Self {
        self.enable_model_globals = enabled;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }
}

struct MappedJournalOutcome {
    ok: bool,
    value: Option<JsonValue>,
    error_message: Option<String>,
    error_properties: Option<serde_json::Map<String, JsonValue>>,
}

fn nested_result_to_journal_outcome(
    tool_name: &str,
    res: &NestedToolExecutionResult,
) -> MappedJournalOutcome {
    let joined_text: String = res
        .content
        .iter()
        .filter_map(|b| match b {
            ToolResultContentBlock::Text(t) => Some(t.text.as_str()),
            ToolResultContentBlock::Image(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n");

    if res.is_error {
        let props = res.details.as_ref().and_then(JsonValue::as_object).cloned();
        let msg = if joined_text.is_empty() {
            format!("Tool {tool_name} failed")
        } else {
            joined_text
        };
        return MappedJournalOutcome {
            ok: false,
            value: None,
            error_message: Some(msg),
            error_properties: props,
        };
    }

    if let Some(ref details) = res.details {
        return MappedJournalOutcome {
            ok: true,
            value: Some(details.clone()),
            error_message: None,
            error_properties: None,
        };
    }
    if joined_text.is_empty() {
        return MappedJournalOutcome {
            ok: true,
            value: None,
            error_message: None,
            error_properties: None,
        };
    }
    if let Ok(parsed_json) = serde_json::from_str::<JsonValue>(&joined_text) {
        return MappedJournalOutcome {
            ok: true,
            value: Some(parsed_json),
            error_message: None,
            error_properties: None,
        };
    }
    MappedJournalOutcome {
        ok: true,
        value: Some(JsonValue::String(joined_text)),
        error_message: None,
        error_properties: None,
    }
}

/// Creates the durable `codemode` `ToolRegistration` (`replay: Safe`) with deterministic
/// `CodemodeRunDoc` + `CodemodeJournalDoc` replay and `CodemodeStoreDoc` persistence.
pub fn create_codemode_tool(options: DurableCodemodeOptions) -> ToolRegistration {
    let mut globals_map: BTreeMap<String, CodemodeGlobal> = BTreeMap::new();
    if options.enable_model_globals {
        let g = create_ai_complete_global();
        globals_map.insert(g.name.clone(), g);
    }
    for g in options.globals {
        globals_map.insert(g.name.clone(), g);
    }
    let globals_arc = Arc::new(globals_map);
    let sandbox = Arc::clone(&options.sandbox);
    let default_timeout = options.timeout_ms;
    let default_mem_limit = options.memory_limit_bytes;

    let schema = obj_open([(
        "code",
        req(str_schema()),
    )]);

    let mut lark_variants = BTreeMap::new();
    lark_variants.insert(
        GrammarFormat::OpenAiLark,
        CODEMODE_SOURCE_GRAMMAR.to_owned(),
    );

    ToolRegistration {
        name: CODEMODE_TOOL_NAME.to_owned(),
        description: "Execute JavaScript in a deterministic QuickJS sandbox with access to `tools.*`, durable `store(k, v)` / `load(k)`, and `text(...)`.".to_owned(),
        parameters: schema,
        constrained_sampling: Some(ConstrainedSamplingSetting::Enabled(
            ConstrainedSamplingConfig::Grammar {
                variants: lark_variants,
            },
        )),
        replay: ToolReplayPolicy::Safe,
        default_active: true,
        callers: Some(vec![ToolCaller::Model]),
        execute: Arc::new(move |raw_args: JsonValue, ctx: ToolExecuteContext| {
            let sandbox = Arc::clone(&sandbox);
            let globals_map = Arc::clone(&globals_arc);
            Box::pin(async move {
                let raw_code = raw_args
                    .get("code")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        DurableError::invalid_argument("codemode requires string argument `code`")
                    })?;

                let parsed_source = match parse_codemode_source(raw_code) {
                    Ok(p) => p,
                    Err(src_err) => {
                        return Ok(ToolExecutionOutcome::Completed(
                            ToolExecutionResult::error_text(src_err.to_string()),
                        ));
                    }
                };

                let agent_state = ctx
                    .session
                    .snapshot_conversation(agent_doc(), ctx.conversation_id, &ctx.context)
                    .await?
                    .unwrap_or_default();
                let resolved_agent =
                    resolve_agent(&agent_state, &ctx.registry, &HarnessSettings::default());

                // Build canonical tool & global declarations for initial start.
                let mut declared_tools: Vec<CodemodeDeclaredTool> = resolved_agent
                    .all_tools
                    .values()
                    .filter(|t| t.name != CODEMODE_TOOL_NAME && t.allows_tool_caller())
                    .map(|t| {
                        CodemodeDeclaredTool::new(t.name.clone())
                            .with_js_name(to_codemode_identifier(&t.name))
                            .with_description(t.description.clone())
                    })
                    .collect();
                declared_tools.sort_by(|a, b| a.name.cmp(&b.name));

                let mut declared_globals: Vec<CodemodeDeclaredGlobal> = globals_map
                    .values()
                    .map(|g| CodemodeDeclaredGlobal::new(g.name.clone(), g.spread))
                    .collect();
                declared_globals.sort_by(|a, b| a.name.cmp(&b.name));

                let task_id = ctx.task_id;
                let conv_id = ctx.conversation_id;
                let now_ms = ctx.session.now_ms();
                let seed_init = (u32::try_from(task_id & 0xffff_ffff).unwrap_or(1)) ^ 0x9e37_79b9;

                let (run_state, journal_state) = ctx
                    .session
                    .commit(
                        move |tx| {
                            let d_tools = declared_tools.clone();
                            let d_globals = declared_globals.clone();
                            async move {
                                let mut run_guard = tx.task_doc(codemode_run_doc(), task_id).await?;
                                if !run_guard.initialized {
                                    let store_guard = tx
                                        .conversation_doc(codemode_store_doc(), conv_id)
                                        .await?;
                                    run_guard.initialized = true;
                                    run_guard.started_at = now_ms as f64;
                                    run_guard.seed = seed_init;
                                    run_guard.tools = d_tools;
                                    run_guard.globals = d_globals;
                                    run_guard.initial_store = store_guard.values.clone();
                                    store_guard.flush()?;
                                }
                                let r_snap = (*run_guard).clone();
                                run_guard.flush()?;

                                let j_guard = tx.task_doc(codemode_journal_doc(), task_id).await?;
                                let j_snap = (*j_guard).clone();
                                j_guard.flush()?;
                                Ok::<_, SessionError>((r_snap, j_snap))
                            }
                        },
                        &ctx.context,
                    )
                    .await?;

                if let Some(done_result) = run_state.result {
                    return Ok(ToolExecutionOutcome::Completed(done_result));
                }

                let timeout_ms = parsed_source.options.timeout_ms.or(default_timeout);
                let mut run_opts = CodemodeRunOptions::new(run_state.started_at, run_state.seed);
                run_opts.tools = run_state.tools.clone();
                run_opts.globals = run_state.globals.clone();
                run_opts.store = run_state.initial_store.clone();
                run_opts.context = ctx.context.clone();
                run_opts.signal = ctx.context.abort_signal().cloned();
                run_opts.timeout_ms = timeout_ms;
                if let Some(mem) = default_mem_limit {
                    run_opts.memory_limit_bytes = Some(Some(mem));
                }

                let mut exec = sandbox
                    .start(&parsed_source.code, run_opts)
                    .map_err(|e| DurableError::custom(e.to_string()))?;

                let mut journal_by_seq: BTreeMap<u64, CodemodeJournalEntry> = BTreeMap::new();
                let mut max_replayed_seq = 0_u64;
                for entry in journal_state.entries {
                    if entry.seq > max_replayed_seq {
                        max_replayed_seq = entry.seq;
                    }
                    journal_by_seq.insert(entry.seq, entry);
                }

                let mut next_seq: u64 = 1;
                let mut waiting_calls: BTreeMap<u64, CodemodeHostCall> = BTreeMap::new();
                let mut streamed_text: Vec<String> = Vec::new();
                let mut nested_records: Vec<NestedToolCallRecord> = Vec::new();
                let mut total_nested_usage: Option<Usage> = None;

                while let Some(ev) = exec.next_event().await {
                    match ev {
                        ExecutionEvent::Started(fingerprint) => {
                            if let Some(ref prev_fp) = run_state.fingerprint {
                                if prev_fp != &fingerprint {
                                    exec.abort("QuickJS VM fingerprint mismatch on replay");
                                    return Ok(ToolExecutionOutcome::Completed(
                                        ToolExecutionResult::error_text(format!(
                                            "Codemode replay fingerprint mismatch: expected {prev_fp}, got {fingerprint}"
                                        )),
                                    ));
                                }
                            } else {
                                let fp_clone = fingerprint;
                                ctx.session
                                    .commit(
                                        move |tx| {
                                            let fp = fp_clone.clone();
                                            async move {
                                                let mut rg =
                                                    tx.task_doc(codemode_run_doc(), task_id).await?;
                                                rg.fingerprint = Some(fp);
                                                rg.flush()?;
                                                Ok(())
                                            }
                                        },
                                        &ctx.context,
                                    )
                                    .await?;
                            }
                        }
                        ExecutionEvent::Output(item) => {
                            if let CodemodeOutputItem::Text { ref text, .. } = item {
                                streamed_text.push(text.clone());
                                ctx.emit_update(ToolUpdate {
                                    content: Some(vec![ToolResultContentBlock::Text(
                                        TextContent::new(streamed_text.join("\n")),
                                    )]),
                                    details: None,
                                    diagnostics: None,
                                });
                            }
                        }
                        ExecutionEvent::Idle { .. } => {}
                        ExecutionEvent::Call(host_call) => {
                            waiting_calls.insert(host_call.id, host_call);

                            // 1. Replay any journaled `seq` entries whose `call_id` has been issued!
                            while let Some(replayed_entry) = journal_by_seq.get(&next_seq).cloned() {
                                let Some(matched_call) =
                                    waiting_calls.remove(&replayed_entry.call_id)
                                else {
                                    break;
                                };

                                let mut replay_attrs = SpanAttributes::new();
                                replay_attrs
                                    .insert("codemode.seq".to_owned(), replayed_entry.seq.into());
                                replay_attrs.insert(
                                    "codemode.call_id".to_owned(),
                                    replayed_entry.call_id.into(),
                                );
                                replay_attrs.insert(
                                    "codemode.name".to_owned(),
                                    replayed_entry.name.clone().into(),
                                );
                                record_span_event(&ctx.context, "pi.durable.replay", replay_attrs);

                                if let Some(ref u) = replayed_entry.usage {
                                    let slot = total_nested_usage.get_or_insert_with(Usage::default);
                                    add_usage(slot, u);
                                }
                                if matched_call.target == CallTarget::Tool {
                                    nested_records.push(NestedToolCallRecord {
                                        id: format!("{}:call:{}", ctx.call_id, matched_call.id),
                                        name: matched_call.name.clone(),
                                        arguments: matched_call
                                            .args
                                            .as_ref()
                                            .and_then(JsonValue::as_object)
                                            .cloned(),
                                        arguments_bytes: None,
                                        status: if replayed_entry.ok {
                                            NestedToolCallStatus::Ok
                                        } else {
                                            NestedToolCallStatus::Error
                                        },
                                        duration_ms: Some(replayed_entry.duration_ms),
                                        error: replayed_entry.error_message.clone(),
                                    });
                                }

                                exec.deliver(
                                    replayed_entry.seq,
                                    replayed_entry.at,
                                    replayed_entry.call_id,
                                    replayed_entry.to_call_outcome(),
                                )
                                .map_err(|e| DurableError::custom(e.to_string()))?;
                                next_seq += 1;
                            }

                            // 2. Once all journaled `seq <= max_replayed_seq` have been replayed, execute live calls!
                            if next_seq > max_replayed_seq {
                                let ready_ids: Vec<u64> = waiting_calls.keys().copied().collect();
                                for cid in ready_ids {
                                    let Some(live_call) = waiting_calls.remove(&cid) else {
                                        continue;
                                    };
                                    let seq = next_seq;
                                    let nested_cid = format!("{}:call:{}", ctx.call_id, live_call.id);

                                    let journal_entry = match live_call.target {
                                        CallTarget::Tool => {
                                            let args_val = live_call.args.clone().unwrap_or_else(
                                                || JsonValue::Object(JsonObject::new()),
                                            );
                                            let nested_res = match ctx
                                                .call_nested_tool(NestedToolCallInput {
                                                    name: live_call.name.clone(),
                                                    arguments: args_val.clone(),
                                                    call_id: Some(nested_cid.clone()),
                                                    source: Some(ToolCallSource::Codemode),
                                                })
                                                .await
                                            {
                                                Ok(r) => r,
                                                Err(err) => {
                                                    exec.abort("Nested tool suspended or failed");
                                                    if let Some(parked_child_id) =
                                                        decode_child_parked_error(&err)
                                                    {
                                                        return Ok(
                                                            ToolExecutionOutcome::WaitOnChildren(
                                                                vec![parked_child_id],
                                                            ),
                                                        );
                                                    }
                                                    return Err(err);
                                                }
                                            };

                                            let at_ms = (ctx.session.now_ms() as f64)
                                                .max(run_state.started_at);
                                            let mapped = nested_result_to_journal_outcome(
                                                &live_call.name,
                                                &nested_res,
                                            );
                                            let ok = mapped.ok;
                                            let value = mapped.value;
                                            let error_message = mapped.error_message;
                                            let error_properties = mapped.error_properties;

                                            if let Some(ref u) = nested_res.usage {
                                                let slot = total_nested_usage
                                                    .get_or_insert_with(Usage::default);
                                                add_usage(slot, u);
                                            }
                                            nested_records.push(NestedToolCallRecord {
                                                id: nested_cid,
                                                name: live_call.name.clone(),
                                                arguments: args_val.as_object().cloned(),
                                                arguments_bytes: None,
                                                status: if ok {
                                                    NestedToolCallStatus::Ok
                                                } else {
                                                    NestedToolCallStatus::Error
                                                },
                                                duration_ms: Some(nested_res.duration_ms),
                                                error: error_message.clone(),
                                            });

                                            CodemodeJournalEntry {
                                                seq,
                                                call_id: live_call.id,
                                                at: at_ms,
                                                target: CallTarget::Tool,
                                                name: live_call.name,
                                                ok,
                                                value,
                                                error_message,
                                                error_properties,
                                                duration_ms: nested_res.duration_ms,
                                                usage: nested_res.usage,
                                            }
                                        }
                                        CallTarget::Global => {
                                            let started = std::time::Instant::now();
                                            let global_out = match globals_map.get(&live_call.name)
                                            {
                                                Some(g) => {
                                                    (g.execute)(live_call.args.clone(), ctx.clone())
                                                        .await
                                                }
                                                None => Err(DurableError::not_found(format!(
                                                    "Global \"{}\" is not registered",
                                                    live_call.name
                                                ))),
                                            };
                                            let dur = u64::try_from(started.elapsed().as_millis())
                                                .unwrap_or(0);
                                            let at_ms = (ctx.session.now_ms() as f64)
                                                .max(run_state.started_at);
                                            match global_out {
                                                Ok(val) => CodemodeJournalEntry {
                                                    seq,
                                                    call_id: live_call.id,
                                                    at: at_ms,
                                                    target: CallTarget::Global,
                                                    name: live_call.name,
                                                    ok: true,
                                                    value: val,
                                                    error_message: None,
                                                    error_properties: None,
                                                    duration_ms: dur,
                                                    usage: None,
                                                },
                                                Err(err) => CodemodeJournalEntry {
                                                    seq,
                                                    call_id: live_call.id,
                                                    at: at_ms,
                                                    target: CallTarget::Global,
                                                    name: live_call.name,
                                                    ok: false,
                                                    value: None,
                                                    error_message: Some(err.to_string()),
                                                    error_properties: None,
                                                    duration_ms: dur,
                                                    usage: None,
                                                },
                                            }
                                        }
                                    };

                                    // Persist `journal_entry` durably BEFORE delivering to QuickJS!
                                    let entry_to_save = journal_entry.clone();
                                    ctx.session
                                        .commit(
                                            move |tx| {
                                                let entry_to_save = entry_to_save.clone();
                                                async move {
                                                    let mut jg = tx
                                                        .task_doc(codemode_journal_doc(), task_id)
                                                        .await?;
                                                    if !jg.entries.iter().any(|e| e.seq == entry_to_save.seq) {
                                                        jg.entries.push(entry_to_save);
                                                    }
                                                    jg.flush()?;
                                                    Ok(())
                                                }
                                            },
                                            &ctx.context,
                                        )
                                        .await?;

                                    exec.deliver(
                                        journal_entry.seq,
                                        journal_entry.at,
                                        journal_entry.call_id,
                                        journal_entry.to_call_outcome(),
                                    )
                                    .map_err(|e| DurableError::custom(e.to_string()))?;
                                    next_seq += 1;
                                }
                            }
                        }
                        ExecutionEvent::Settled(settled) => {
                            let formatted = format_codemode_result(
                                &settled,
                                nested_records,
                                total_nested_usage,
                            );

                            // Apply `store()` / `delete` writes to `CodemodeStoreDoc` via `DocGuard` (minimal Chord deltas!)
                            // and record settled result in `CodemodeRunDoc` atomically!
                            let ordered_writes = settled.writes.clone();
                            let store_writes = settled.store_writes.clone();
                            let ok_flag = settled.ok;
                            let res_to_save = formatted.clone();

                            ctx.session
                                .commit(
                                    move |tx| {
                                        let ordered_writes = ordered_writes.clone();
                                        let store_writes = store_writes.clone();
                                        let res_to_save = res_to_save.clone();
                                        async move {
                                            if ok_flag
                                                && (!ordered_writes.is_empty()
                                                    || !store_writes.set.is_empty()
                                                    || !store_writes.delete.is_empty())
                                            {
                                                let mut store_guard = tx
                                                    .conversation_doc(codemode_store_doc(), conv_id)
                                                    .await?;
                                                if !ordered_writes.is_empty() {
                                                    for w in ordered_writes {
                                                        match w {
                                                            StoreWrite::Set { key, value } => {
                                                                store_guard
                                                                    .values
                                                                    .insert(key, value);
                                                            }
                                                            StoreWrite::Delete { key } => {
                                                                store_guard.values.remove(&key);
                                                            }
                                                        }
                                                    }
                                                } else {
                                                    for key in store_writes.delete {
                                                        store_guard.values.remove(&key);
                                                    }
                                                    for (key, val) in store_writes.set {
                                                        store_guard.values.insert(key, val);
                                                    }
                                                }
                                                store_guard.flush()?;
                                            }

                                            let mut run_guard =
                                                tx.task_doc(codemode_run_doc(), task_id).await?;
                                            run_guard.result = Some(res_to_save);
                                            run_guard.flush()?;
                                            Ok(())
                                        }
                                    },
                                    &ctx.context,
                                )
                                .await?;

                            return Ok(ToolExecutionOutcome::Completed(formatted));
                        }
                    }
                }

                Ok(ToolExecutionOutcome::Completed(
                    ToolExecutionResult::error_text(
                        "Codemode sandbox channel closed before settling",
                    ),
                ))
            })
        }),
    }
}

/// Creates the `codemode` `Extension` registering the `codemode` tool, its TypeScript
/// declaration prompt section, and the `pi.codemode.*` documents.
pub fn create_codemode_extension(options: DurableCodemodeOptions) -> Extension {
    let mut globals_vec = options.globals.clone();
    if options.enable_model_globals {
        globals_vec.push(create_ai_complete_global());
    }
    let priority = options.section_priority;
    let tool = create_codemode_tool(options);

    let mut ext = define_extension(CODEMODE_EXTENSION_NAME);
    ext.tools.push(tool);
    ext.docs.push(codemode_store_doc().spec.clone());
    ext.docs.push(codemode_run_doc().spec.clone());
    ext.docs.push(codemode_journal_doc().spec.clone());

    let globals_for_sec = globals_vec;
    ext.sections.push(section_with_priority(
        CODEMODE_EXTENSION_NAME,
        priority,
        move |_sec_ctx| {
            let globals = globals_for_sec.clone();
            async move {
                // Static section header; active callable tools are also declared in `toolsAdded`
                // and can be inspected dynamically.
                let text = render_codemode_prompt_section(&[], &globals);
                Ok(Some(text))
            }
        },
    ));
    ext
}
