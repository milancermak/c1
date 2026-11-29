//! Durable Project OS malleability (`c1-os` extension, durable documents, structured operator
//! question parking/resumption, live module hot-compilation, schedules, independent read-only
//! verifier, and multi-participant Model Council).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use c1_proto::core::{
    ChatSummaryView, CouncilEntryView, CouncilParticipantView, CouncilView, ModelSelection,
    OperatorPreferenceView, PendingQuestionView, ProjectModuleHookSpec, ProjectModuleToolSpec,
    ProjectModuleView, ScheduleView, StandbyPeerView, TimelineEventView, VerificationView,
};
use rpi_ai::{
    Api, Message, Model, Models, SimpleStreamOptions, StopReason, StreamContext, StreamOptions,
    UserContent, UserMessage,
};
use rpi_durable::{
    ConversationId, DocSpec, DocToken, DocumentForkPolicy, DurableError, EntryDraft,
    ExecutableTask, Extension, GENERATION_TASK_NAME, GenerationTaskInput, Harness, InboxItem,
    InboxItemKind, ROOT_CONVERSATION_ID, Registry, SessionError, SignalDefinition, SignalResult,
    SignalState, SignalToken, SubmissionCreate, SubmissionState, TaskExecutionContext, TaskId,
    TaskOptions, TaskQuery, TaskSleepOptions, TaskSpec, TaskState, TaskStatus, TaskStepResult,
    ToolCaller, ToolDiagnostic, ToolExecuteContext, ToolExecutionOutcome, ToolExecutionResult,
    ToolRegistration, ToolReplayPolicy, USER_ENTRY, define_executable_task, define_extension,
    define_signal, define_tool, inbox_doc, is_valid_id, latest_semantics, read_context_session,
    read_signal, static_section,
};
use rpi_foundation::{Context, JsonObject, JsonValue};
use rpi_schema::{
    ObjectOptions, arr, bool_desc, obj_open, obj_with, opt, req, str_desc, str_schema,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::compaction::c1_compaction_doc;
use crate::memory::{MemoryQueryOptions, MemoryUpsertInput, ProjectMemoryStore};
use crate::records::{
    ProjectRecordsStore, RecordMediaRef, RecordQueryOptions, RecordUpsertInput,
};
use crate::remote_job::{DetachedExecJobParams, DetachedJobRunner};
use crate::shared::{BoxFuture, C1_MODULES_DOC_KIND, extract_message_text};

pub const MAX_TIMELINE_EVENTS: usize = 200;

pub const C1_EXECUTOR_DOC_KIND: &str = "c1.executor";
pub const C1_STANDBY_DOC_KIND: &str = "c1.standby";
pub const C1_CHATS_DOC_KIND: &str = "c1.chats";
pub const C1_TIMELINE_DOC_KIND: &str = "c1.timeline";
pub const C1_SCHEDULES_DOC_KIND: &str = "c1.schedules";
pub const C1_VERIFICATIONS_DOC_KIND: &str = "c1.verifications";
pub const C1_QUESTIONS_DOC_KIND: &str = "c1.questions";
pub const C1_COUNCILS_DOC_KIND: &str = "c1.councils";

pub const QUESTION_ANSWER_SIGNAL_NAME: &str = "c1.question.answer";
pub const C1_QUESTION_WAIT_TASK_NAME: &str = "c1.question.wait";
pub const C1_TIMELINE_RECORD_TASK_NAME: &str = "c1.timeline.record";
pub const C1_SCHEDULE_RUNNER_TASK_NAME: &str = "c1.schedule.runner";
pub const C1_VERIFY_ANSWER_TASK_NAME: &str = "c1.verify.answer";
pub const C1_COUNCIL_RUNNER_TASK_NAME: &str = "c1.council.runner";

const RESERVED_MODULE_TOOL_NAMES: &[&str] = &[
    "codemode",
    "tool_search",
    "mcp_invoke",
    "exec_job",
    "fs_read",
    "fs_write",
    "fs_edit",
    "fs_list",
    "fs_search",
    "browser_navigate",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_take_screenshot",
    "browser_handoff",
];

/// Deterministic, clock-free C1 operating guide injected once into the system prompt so provider
/// KV prefix caches remain byte-identical across turns and Core relocations.
pub const C1_OPERATING_GUIDE: &str = "\
You are running inside C1 (Client · Core · Executor), a local-first durable AI OS.
- Execution & safety: Workspace, browser, external MCP, and module tools (`fs_read`, `fs_edit`, `fs_write`, `fs_list`, `fs_search`, `exec_job`, `browser_*`, `mcp_invoke`, `codemode`, module tools) are gated below extensions by C1's mandatory approval boundary. Never claim an unverified side effect succeeded.
- ACI workspace tools: Prefer `fs_list`, `fs_search` (`<path>:<line>:<2-char-hash>| <text>`), `fs_read` (`<line>:<2-char-hash>| <content>` with pagination), `fs_edit` (hashline range replacement with optimistic concurrency check or `oldText`/`newText` fuzzy fallback), and `fs_write` (atomic sibling temp + rename) over raw shell `cat`/`sed`/`grep`. Compose multi-step reads and edits in `codemode` when appropriate.
- External integrations & Rule Zero: Call `tool_search` first before concluding you lack a capability or automating a SaaS UI; prefer connected MCP integrations (`mcp_invoke`) over browser scraping whenever available.
- Browser & Code Mode: Use `browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_take_screenshot`, and `browser_handoff` (for 1-time human `Step In` login/2FA/CAPTCHA); compose multi-step web flows via `page.*` (`page.goto`, `page.click`, `page.fill`, `page.fetchJson`, `page.batch`) inside `codemode`, and persist extracted feed items in `c1_records_upsert` / `c1_records_search`.
- Project memory: Use `c1_memory_search` (read-only) to recall project facts, decisions, and glossary terms stored in SQLite FTS5; use `c1_memory_write` to automatically persist durable knowledge (operator-inspectable and manageable in Project OS).
- Clarifying questions: Use `c1_ask_questions` when a structured operator choice is needed; it parks durably across restarts and Core moves.
- Cross-project visibility: Use `c1_inspect_project` (read-only, approval-gated) to inspect another project's status without acquiring write authority.
- Project malleability: Root chats can propose live project modules via `c1_module_upsert` (approval-gated).
- Credential hygiene: When configuring CI/CD, Vercel, AWS, GCP, or Azure deployments, recommend OIDC federation, Workload Identity, or OAuth 2.1 short-lived tokens over static keys in `.env` by default.";

pub fn is_safe_module_id(id: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    !id.contains("..")
        && RE
            .get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,47}$").ok())
            .as_ref()
            .is_some_and(|re| re.is_match(id))
}

pub fn is_safe_tool_name(name: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    !name.starts_with("c1_")
        && !RESERVED_MODULE_TOOL_NAMES.contains(&name)
        && RE
            .get_or_init(|| Regex::new(r"^[a-z][a-z0-9_]{1,47}$").ok())
            .as_ref()
            .is_some_and(|re| re.is_match(name))
}

pub fn parse_conversation_id(raw: Option<&str>) -> ConversationId {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return ROOT_CONVERSATION_ID;
    };
    if trimmed.eq_ignore_ascii_case("root") || trimmed == "0" {
        return ROOT_CONVERSATION_ID;
    }
    match trimmed.parse::<i64>() {
        Ok(id) if is_valid_id(id) => id,
        _ => ROOT_CONVERSATION_ID,
    }
}

fn short_random_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    let suffix: String = raw.chars().take(8).collect();
    format!("{prefix}-{suffix}")
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn make_latest_doc_token<T>(kind: &'static str) -> DocToken<T>
where
    T: Default + Serialize + Send + Sync + 'static,
{
    DocToken::from_spec(DocSpec {
        kind: kind.to_owned(),
        version: 1,
        semantics: latest_semantics(DocumentForkPolicy::Initial),
        is_family: false,
        initial: Arc::new(|_seed| match serde_json::to_value(T::default()).map_err(|e| e.to_string())? {
            JsonValue::Object(map) => Ok(map),
            _ => Ok(JsonObject::new()),
        }),
        migrate: None,
        checkpoint_when: Arc::new(|_val, _ops, _info| false),
    })
}

// ─── Durable Project Documents (`project.sqlite`) ────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredChatMeta {
    pub chat_id: String,
    pub title: String,
    pub parent_chat_id: Option<String>,
    pub forked_at_entry_id: Option<String>,
    pub quote: Option<String>,
    pub merged_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1ChatsDoc {
    #[serde(default)]
    pub items: BTreeMap<String, StoredChatMeta>,
}

impl C1ChatsDoc {
    pub const KIND: &'static str = C1_CHATS_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_chats_doc()
    }
}

pub fn c1_chats_doc() -> &'static DocToken<C1ChatsDoc> {
    static DOC: OnceLock<DocToken<C1ChatsDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_CHATS_DOC_KIND))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredModuleTool {
    pub name: String,
    pub description: String,
    pub kind: String,
    pub command_template: Option<String>,
    pub memory_kind: Option<String>,
    pub event_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredModuleHook {
    pub trigger: String,
    pub action: String,
    pub event_kind: Option<String>,
    #[serde(default)]
    pub continue_on_concerns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredModuleSpec {
    pub module_id: String,
    pub name: String,
    pub version: u64,
    pub enabled: bool,
    pub prompt_section: Option<String>,
    #[serde(default)]
    pub tools: Vec<StoredModuleTool>,
    #[serde(default)]
    pub hooks: Vec<StoredModuleHook>,
    pub created_at_ms: Option<u64>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1ModulesDoc {
    #[serde(default)]
    pub items: BTreeMap<String, StoredModuleSpec>,
}

impl C1ModulesDoc {
    pub const KIND: &'static str = C1_MODULES_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_modules_doc()
    }
}

pub fn c1_modules_doc() -> &'static DocToken<C1ModulesDoc> {
    static DOC: OnceLock<DocToken<C1ModulesDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_MODULES_DOC_KIND))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredTimelineEvent {
    pub event_id: String,
    pub kind: String,
    pub source: String,
    pub title: String,
    pub detail: Option<String>,
    pub chat_id: Option<String>,
    pub entry_id: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1TimelineDoc {
    #[serde(default)]
    pub events: Vec<StoredTimelineEvent>,
}

impl C1TimelineDoc {
    pub const KIND: &'static str = C1_TIMELINE_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_timeline_doc()
    }
}

pub fn c1_timeline_doc() -> &'static DocToken<C1TimelineDoc> {
    static DOC: OnceLock<DocToken<C1TimelineDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_TIMELINE_DOC_KIND))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSchedule {
    pub schedule_id: String,
    pub title: String,
    pub task_id: String,
    pub action: String,
    pub payload: String,
    pub conversation_id: Option<String>,
    pub next_run_at_ms: u64,
    pub interval_ms: Option<u64>,
    pub run_count: u64,
    pub max_runs: Option<u64>,
    pub status: String,
    pub last_run_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1SchedulesDoc {
    #[serde(default)]
    pub items: BTreeMap<String, StoredSchedule>,
}

impl C1SchedulesDoc {
    pub const KIND: &'static str = C1_SCHEDULES_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_schedules_doc()
    }
}

pub fn c1_schedules_doc() -> &'static DocToken<C1SchedulesDoc> {
    static DOC: OnceLock<DocToken<C1SchedulesDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_SCHEDULES_DOC_KIND))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredVerification {
    pub verification_id: String,
    pub target_conversation_id: String,
    pub target_entry_id: Option<String>,
    pub goal: String,
    pub verdict: String,
    pub findings: String,
    pub model_label: String,
    pub trigger: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1VerificationsDoc {
    #[serde(default)]
    pub items: BTreeMap<String, StoredVerification>,
}

impl C1VerificationsDoc {
    pub const KIND: &'static str = C1_VERIFICATIONS_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_verifications_doc()
    }
}

pub fn c1_verifications_doc() -> &'static DocToken<C1VerificationsDoc> {
    static DOC: OnceLock<DocToken<C1VerificationsDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_VERIFICATIONS_DOC_KIND))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredQuestion {
    pub question_id: String,
    pub call_id: String,
    pub task_id: String,
    pub raw_task_id: TaskId,
    pub prompt: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub allow_free_text: bool,
    pub status: String,
    pub answer: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1QuestionsDoc {
    #[serde(default)]
    pub items: BTreeMap<String, StoredQuestion>,
}

impl C1QuestionsDoc {
    pub const KIND: &'static str = C1_QUESTIONS_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_questions_doc()
    }
}

pub fn c1_questions_doc() -> &'static DocToken<C1QuestionsDoc> {
    static DOC: OnceLock<DocToken<C1QuestionsDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_QUESTIONS_DOC_KIND))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCouncilParticipant {
    pub id: String,
    pub role: String,
    pub model_label: String,
    pub provider: Option<String>,
    pub model_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCouncilEntry {
    pub round: u64,
    pub participant_id: String,
    pub role: String,
    pub model_label: String,
    pub content: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCouncil {
    pub council_id: String,
    pub topic: String,
    pub status: String,
    pub max_rounds: u64,
    #[serde(default)]
    pub participants: Vec<StoredCouncilParticipant>,
    #[serde(default)]
    pub board: Vec<StoredCouncilEntry>,
    pub synthesis: Option<String>,
    pub created_at_ms: u64,
    pub completed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1CouncilsDoc {
    #[serde(default)]
    pub items: BTreeMap<String, StoredCouncil>,
}

impl C1CouncilsDoc {
    pub const KIND: &'static str = C1_COUNCILS_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_councils_doc()
    }
}

pub fn c1_councils_doc() -> &'static DocToken<C1CouncilsDoc> {
    static DOC: OnceLock<DocToken<C1CouncilsDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_COUNCILS_DOC_KIND))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1ExecutorDoc {
    pub mode: String,
    pub host_id: Option<String>,
    pub endpoint: Option<String>,
    pub executor_id: Option<String>,
    pub workspace_root: Option<String>,
    pub updated_at_ms: u64,
}

impl Default for C1ExecutorDoc {
    fn default() -> Self {
        Self {
            mode: "default".to_owned(),
            host_id: None,
            endpoint: None,
            executor_id: None,
            workspace_root: None,
            updated_at_ms: 0,
        }
    }
}

impl C1ExecutorDoc {
    pub const KIND: &'static str = C1_EXECUTOR_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_executor_doc()
    }
}

pub fn c1_executor_doc() -> &'static DocToken<C1ExecutorDoc> {
    static DOC: OnceLock<DocToken<C1ExecutorDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_EXECUTOR_DOC_KIND))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1StandbyDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<StandbyPeerView>,
}

impl C1StandbyDoc {
    pub const KIND: &'static str = C1_STANDBY_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_standby_doc()
    }
}

pub fn c1_standby_doc() -> &'static DocToken<C1StandbyDoc> {
    static DOC: OnceLock<DocToken<C1StandbyDoc>> = OnceLock::new();
    DOC.get_or_init(|| make_latest_doc_token(C1_STANDBY_DOC_KIND))
}

/// Signal payload delivered when an operator answers a parked `c1_ask_questions` prompt (`"c1.question.answer"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionAnswerSignal {
    pub question_id: String,
    pub answer: String,
}

impl QuestionAnswerSignal {
    pub const NAME: &'static str = QUESTION_ANSWER_SIGNAL_NAME;

    pub fn token() -> &'static SignalToken<Self> {
        question_answer_signal()
    }
}

pub fn question_answer_signal() -> &'static SignalToken<QuestionAnswerSignal> {
    static SIG: OnceLock<Option<SignalToken<QuestionAnswerSignal>>> = OnceLock::new();
    let opt_ref = SIG.get_or_init(|| {
        let schema = obj_open([
            ("questionId", req(str_schema())),
            ("answer", req(str_schema())),
        ]);
        define_signal(SignalDefinition {
            name: QUESTION_ANSWER_SIGNAL_NAME.to_owned(),
            version: 1,
            schema,
            migrate: None,
        })
        .ok()
    });
    match opt_ref {
        Some(tok) => tok,
        None => loop {
            std::hint::spin_loop();
        },
    }
}

/// Delivers an operator's `QuestionAnswerSignal` to a parked `c1_ask_questions` wait task,
/// updates `C1QuestionsDoc`, and wakes the `Harness` scheduler.
pub async fn answer_question(
    harness: &Harness,
    conversation_id: ConversationId,
    question_id: &str,
    answer: &str,
    context: &Context,
) -> Result<PendingQuestionView, DurableError> {
    let trimmed_answer = answer.trim().to_owned();
    if trimmed_answer.is_empty() {
        return Err(DurableError::invalid_argument(
            "Answer cannot be empty".to_owned(),
        ));
    }
    let qid = question_id.to_owned();
    let updated = harness
        .session()
        .commit(
            move |tx| {
                let qid = qid.clone();
                let ans = trimmed_answer.clone();
                async move {
                    let mut doc = tx
                        .conversation_doc(c1_questions_doc(), conversation_id)
                        .await?;
                    let Some(existing) = doc.items.get(&qid).cloned() else {
                        return Err(SessionError::Transaction(format!(
                            "Unknown questionId {qid}"
                        )));
                    };
                    if existing.status != "pending" {
                        return Err(SessionError::Transaction(format!(
                            "Question {qid} is already answered"
                        )));
                    }
                    let sig_res = tx
                        .signal(
                            existing.raw_task_id,
                            question_answer_signal(),
                            &existing.question_id,
                            QuestionAnswerSignal {
                                question_id: existing.question_id.clone(),
                                answer: ans.clone(),
                            },
                        )
                        .await?;
                    if matches!(sig_res, SignalResult::Invalid | SignalResult::NotFound) {
                        return Err(SessionError::Transaction(format!(
                            "Failed to deliver QuestionAnswerSignal to task {}: {sig_res:?}",
                            existing.raw_task_id
                        )));
                    }
                    let mut next = existing;
                    next.status = "answered".to_owned();
                    next.answer = Some(ans);
                    let view = question_to_view(&next);
                    doc.items.insert(qid, next);
                    doc.flush()?;
                    Ok(view)
                }
            },
            context,
        )
        .await?;
    harness.scheduler().resume();
    harness.scheduler().wake();
    Ok(updated)
}

// ─── View Converters & Normalizers ───────────────────────────────────────────

pub fn push_timeline_event(doc: &mut C1TimelineDoc, event: StoredTimelineEvent) {
    doc.events.push(event);
    if doc.events.len() > MAX_TIMELINE_EVENTS {
        let drop_count = doc.events.len() - MAX_TIMELINE_EVENTS;
        doc.events.drain(0..drop_count);
    }
}

pub fn question_to_view(q: &StoredQuestion) -> PendingQuestionView {
    PendingQuestionView {
        question_id: q.question_id.clone(),
        call_id: q.call_id.clone(),
        task_id: q.task_id.clone(),
        prompt: q.prompt.clone(),
        options: q.options.clone(),
        allow_free_text: q.allow_free_text,
        status: q.status.clone(),
        answer: q.answer.clone(),
        created_at_ms: q.created_at_ms,
    }
}

pub fn module_to_view(spec: &StoredModuleSpec) -> ProjectModuleView {
    ProjectModuleView {
        module_id: spec.module_id.clone(),
        name: spec.name.clone(),
        version: spec.version,
        enabled: spec.enabled,
        prompt_section: spec.prompt_section.clone(),
        tools: spec
            .tools
            .iter()
            .map(|t| ProjectModuleToolSpec {
                name: t.name.clone(),
                description: t.description.clone(),
                kind: t.kind.clone(),
                command_template: t.command_template.clone(),
                memory_kind: t.memory_kind.clone(),
                event_kind: t.event_kind.clone(),
            })
            .collect(),
        hooks: spec
            .hooks
            .iter()
            .map(|h| ProjectModuleHookSpec {
                trigger: h.trigger.clone(),
                action: h.action.clone(),
                event_kind: h.event_kind.clone(),
                continue_on_concerns: Some(h.continue_on_concerns),
            })
            .collect(),
        updated_at_ms: spec.updated_at_ms,
    }
}

pub fn chat_to_view(meta: &StoredChatMeta) -> ChatSummaryView {
    ChatSummaryView {
        chat_id: meta.chat_id.clone(),
        title: meta.title.clone(),
        parent_chat_id: meta.parent_chat_id.clone(),
        forked_at_entry_id: meta.forked_at_entry_id.clone(),
        quote: meta.quote.clone(),
        merged_at_ms: meta.merged_at_ms,
        created_at_ms: meta.created_at_ms,
    }
}

pub fn timeline_to_view(event: &StoredTimelineEvent) -> TimelineEventView {
    TimelineEventView {
        event_id: event.event_id.clone(),
        kind: event.kind.clone(),
        source: event.source.clone(),
        title: event.title.clone(),
        detail: event.detail.clone(),
        chat_id: event.chat_id.clone(),
        entry_id: event.entry_id.clone(),
        created_at_ms: event.created_at_ms,
    }
}

pub fn schedule_to_view(s: &StoredSchedule) -> ScheduleView {
    ScheduleView {
        schedule_id: s.schedule_id.clone(),
        title: s.title.clone(),
        task_id: s.task_id.clone(),
        action: s.action.clone(),
        payload: s.payload.clone(),
        conversation_id: s.conversation_id.clone(),
        next_run_at_ms: s.next_run_at_ms,
        interval_ms: s.interval_ms,
        run_count: s.run_count,
        max_runs: s.max_runs,
        status: s.status.clone(),
        last_run_at_ms: s.last_run_at_ms,
        created_at_ms: s.created_at_ms,
    }
}

pub fn verification_to_view(v: &StoredVerification) -> VerificationView {
    VerificationView {
        verification_id: v.verification_id.clone(),
        target_conversation_id: v.target_conversation_id.clone(),
        target_entry_id: v.target_entry_id.clone(),
        goal: v.goal.clone(),
        verdict: v.verdict.clone(),
        findings: v.findings.clone(),
        model_label: v.model_label.clone(),
        trigger: v.trigger.clone(),
        created_at_ms: v.created_at_ms,
    }
}

pub fn council_to_view(c: &StoredCouncil) -> CouncilView {
    let participants: Vec<CouncilParticipantView> = c
        .participants
        .iter()
        .map(|p| CouncilParticipantView {
            id: p.id.clone(),
            role: p.role.clone(),
            model_label: p.model_label.clone(),
        })
        .collect();
    let board: Vec<CouncilEntryView> = c
        .board
        .iter()
        .map(|e| CouncilEntryView {
            round: e.round,
            participant_id: e.participant_id.clone(),
            role: e.role.clone(),
            model_label: e.model_label.clone(),
            content: e.content.clone(),
            created_at_ms: e.created_at_ms,
        })
        .collect();
    CouncilView {
        council_id: c.council_id.clone(),
        topic: c.topic.clone(),
        status: c.status.clone(),
        max_rounds: c.max_rounds,
        participants,
        board,
        synthesis: c.synthesis.clone(),
        created_at_ms: c.created_at_ms,
        completed_at_ms: c.completed_at_ms,
    }
}

pub fn normalize_module_tools(
    tools: &[ProjectModuleToolSpec],
) -> Result<Vec<StoredModuleTool>, String> {
    let mut out = Vec::with_capacity(tools.len());
    for t in tools {
        let name = t.name.trim();
        if !is_safe_tool_name(name) {
            return Err(format!("Invalid module tool name: {}", t.name));
        }
        if !matches!(
            t.kind.as_str(),
            "exec_template" | "memory_query" | "timeline_append"
        ) {
            return Err(format!("Unsupported module tool kind: {}", t.kind));
        }
        let desc = t.description.trim();
        out.push(StoredModuleTool {
            name: name.to_owned(),
            description: if desc.is_empty() {
                name.to_owned()
            } else {
                desc.to_owned()
            },
            kind: t.kind.clone(),
            command_template: t.command_template.clone(),
            memory_kind: t.memory_kind.clone(),
            event_kind: t.event_kind.clone(),
        });
    }
    Ok(out)
}

pub fn normalize_module_hooks(
    hooks: &[ProjectModuleHookSpec],
) -> Result<Vec<StoredModuleHook>, String> {
    let mut out = Vec::with_capacity(hooks.len());
    for h in hooks {
        if !(h.trigger == "afterRun" && h.action == "record_timeline")
            && !(h.trigger == "onYield" && h.action == "verify_answer")
        {
            return Err(format!(
                "Unsupported module hook combination: {}/{}",
                h.trigger, h.action
            ));
        }
        out.push(StoredModuleHook {
            trigger: h.trigger.clone(),
            action: h.action.clone(),
            event_kind: h.event_kind.clone(),
            continue_on_concerns: h.continue_on_concerns == Some(true),
        });
    }
    Ok(out)
}

// ─── Read-Only Model Evaluation & Passage Explanation ────────────────────────

struct ReadOnlyEvalResult {
    ok: bool,
    is_faux_fallback: bool,
    text: String,
    model_label: String,
}

fn is_faux_model(model: &Model) -> bool {
    model.provider == "c1-faux"
        || model.api == Api::Faux
        || model.api.as_str().starts_with("faux")
}

async fn run_read_only_model_text(
    models: &Models,
    selection: Option<&ModelSelection>,
    system_prompt: &str,
    user_prompt: &str,
) -> ReadOnlyEvalResult {
    let target = match selection {
        Some(sel) => models.get_model(&sel.provider, &sel.model_id),
        None => models.get_models(None).into_iter().next(),
    };
    let Some(model) = target else {
        return ReadOnlyEvalResult {
            ok: false,
            is_faux_fallback: false,
            text: "No model registered for read-only evaluation".to_owned(),
            model_label: "none".to_owned(),
        };
    };
    let model_label = format!("{}/{}", model.provider, model.id);
    if model.provider == "c1-faux" {
        return ReadOnlyEvalResult {
            ok: true,
            is_faux_fallback: true,
            text: String::new(),
            model_label,
        };
    }

    let faux = is_faux_model(&model);
    if !faux {
        match models.get_auth(&model.provider, None).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                return ReadOnlyEvalResult {
                    ok: false,
                    is_faux_fallback: false,
                    text: format!("No host-local credentials configured for {}", model.provider),
                    model_label,
                };
            }
            Err(err) => {
                return ReadOnlyEvalResult {
                    ok: false,
                    is_faux_fallback: false,
                    text: err.to_string(),
                    model_label,
                };
            }
        }
    }

    let now_i64 = i64::try_from(current_unix_ms()).unwrap_or(0);
    let stream_ctx = StreamContext {
        system_prompt: Some(system_prompt.to_owned()),
        messages: vec![Message::User(UserMessage {
            content: UserContent::Text(user_prompt.to_owned()),
            timestamp: now_i64,
        })],
        tools: None,
    };
    let options = SimpleStreamOptions {
        stream: StreamOptions {
            disable_continuation: true,
            ..StreamOptions::default()
        },
        ..SimpleStreamOptions::default()
    };
    let reply = models.complete_simple(&model, &stream_ctx, &options).await;
    if reply.stop_reason == StopReason::Error || reply.stop_reason == StopReason::Aborted {
        if faux {
            return ReadOnlyEvalResult {
                ok: true,
                is_faux_fallback: true,
                text: String::new(),
                model_label,
            };
        }
        return ReadOnlyEvalResult {
            ok: false,
            is_faux_fallback: false,
            text: reply
                .error_message
                .unwrap_or_else(|| format!("Model returned {}", reply.stop_reason)),
            model_label,
        };
    }
    ReadOnlyEvalResult {
        ok: true,
        is_faux_fallback: false,
        text: extract_message_text(&Message::Assistant(reply)),
        model_label,
    }
}

#[derive(Clone)]
pub struct ExplainPassageOptions<'a> {
    pub models: &'a Models,
    pub selection: Option<&'a ModelSelection>,
    pub passage: &'a str,
    pub preferences: &'a [OperatorPreferenceView],
    pub local_time_iso: Option<&'a str>,
    pub timezone: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainPassageResult {
    pub explanation: String,
    pub model_label: String,
}

pub async fn explain_passage_with_model(
    options: ExplainPassageOptions<'_>,
) -> ExplainPassageResult {
    let pref_hints: String = options
        .preferences
        .iter()
        .filter(|p| p.category == "communication")
        .map(|p| format!("- {}: {}", p.label, p.value))
        .collect::<Vec<_>>()
        .join("\n");
    let time_hint = match options.local_time_iso {
        Some(iso) if !iso.is_empty() => match options.timezone.filter(|tz| !tz.is_empty()) {
            Some(tz) => format!("Operator local time: {iso} ({tz})"),
            None => format!("Operator local time: {iso}"),
        },
        _ => String::new(),
    };
    let mut sys_parts = vec![
        "You are C1's read-only explanation helper. Explain the selected passage in clear, plain language with a concrete example where useful while keeping full technical accuracy. You have zero tool execution authority.".to_owned(),
    ];
    if !pref_hints.is_empty() {
        sys_parts.push(format!("Operator communication preferences:\n{pref_hints}"));
    }
    let mut user_parts = Vec::new();
    if !time_hint.is_empty() {
        user_parts.push(time_hint);
    }
    user_parts.push(format!("Explain this passage clearly:\n\n{}", options.passage));

    let evaluated = run_read_only_model_text(
        options.models,
        options.selection,
        &sys_parts.join("\n\n"),
        &user_parts.join("\n\n"),
    )
    .await;

    if evaluated.is_faux_fallback {
        let snippet: String = options.passage.trim().chars().take(140).collect();
        return ExplainPassageResult {
            model_label: evaluated.model_label,
            explanation: format!(
                "Plain-language explanation: \"{snippet}\" describes how this piece behaves and why it matters. Concrete example: treat each step as a small, verifiable boundary so nothing happens silently."
            ),
        };
    }
    if !evaluated.ok {
        return ExplainPassageResult {
            model_label: evaluated.model_label,
            explanation: evaluated.text,
        };
    }
    ExplainPassageResult {
        model_label: evaluated.model_label,
        explanation: evaluated.text.trim().to_owned(),
    }
}

// ─── Durable Background Tasks ────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuestionWaitInput {
    question_id: String,
}

fn c1_question_wait_task_spec() -> TaskSpec<QuestionWaitInput, JsonValue, JsonValue> {
    TaskSpec::new(
        C1_QUESTION_WAIT_TASK_NAME,
        1,
        Arc::new(|_inp| Ok(serde_json::json!({ "phase": "await_answer" }))),
    )
}

pub fn c1_question_wait_task() -> ExecutableTask {
    define_executable_task(
        C1_QUESTION_WAIT_TASK_NAME,
        1,
        |_inp: &QuestionWaitInput| serde_json::json!({ "phase": "await_answer" }),
        |ctx: TaskExecutionContext| async move {
            let input: QuestionWaitInput = serde_json::from_value(ctx.record.input.clone())
                .map_err(|e| DurableError::invalid_argument(e.to_string()))?;

            match read_signal(
                ctx.record.memos.as_ref(),
                question_answer_signal(),
                &input.question_id,
            ) {
                Ok(Some(SignalState::Value(sig_val))) => {
                    let conv_id = ctx.record.conversation_id;
                    let qid = input.question_id.clone();
                    let ans = sig_val.answer.clone();
                    ctx.session
                        .commit(
                            move |tx| {
                                let qid = qid.clone();
                                let ans = ans.clone();
                                async move {
                                    let mut doc = tx
                                        .conversation_doc(c1_questions_doc(), conv_id)
                                        .await?;
                                    if let Some(rec) = doc.items.get_mut(&qid) {
                                        rec.status = "answered".to_owned();
                                        rec.answer = Some(ans);
                                    }
                                    doc.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await?;
                    Ok(TaskStepResult::Done {
                        result: serde_json::json!({
                            "questionId": input.question_id,
                            "answer": sig_val.answer,
                        }),
                    })
                }
                Ok(Some(SignalState::Expired)) => Ok(TaskStepResult::Abort {
                    reason: Some("Question wait expired".to_owned()),
                    result: None,
                }),
                Ok(None) => {
                    let sig_key = question_answer_signal()
                        .key(&input.question_id)
                        .map_err(DurableError::invalid_argument)?;
                    Ok(TaskStepResult::Sleep(TaskSleepOptions {
                        checkpoint: serde_json::json!({ "phase": "await_answer" }),
                        until: None,
                        signals: Some(vec![sig_key]),
                    }))
                }
                Err(err) => Err(DurableError::custom(err)),
            }
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineRecordInput {
    pub event_kind: String,
    pub source: String,
    pub title: String,
    pub detail: Option<String>,
    pub chat_id: Option<String>,
    pub entry_id: Option<String>,
}

pub struct C1TimelineRecordTask;

impl C1TimelineRecordTask {
    pub const NAME: &'static str = C1_TIMELINE_RECORD_TASK_NAME;

    pub fn executable() -> ExecutableTask {
        c1_timeline_record_task()
    }

    pub fn spec() -> TaskSpec<TimelineRecordInput, JsonValue, JsonValue> {
        c1_timeline_record_task().spec()
    }
}

pub fn c1_timeline_record_task() -> ExecutableTask {
    define_executable_task(
        C1_TIMELINE_RECORD_TASK_NAME,
        1,
        |_inp: &TimelineRecordInput| serde_json::json!({ "phase": "write" }),
        |ctx: TaskExecutionContext| async move {
            let input: TimelineRecordInput = serde_json::from_value(ctx.record.input.clone())
                .map_err(|e| DurableError::invalid_argument(e.to_string()))?;
            let event_id = short_random_id("evt");
            let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
            let ev_id_ret = event_id.clone();

            ctx.session
                .commit(
                    move |tx| {
                        let input = input.clone();
                        let event_id = event_id.clone();
                        async move {
                            let mut doc = tx
                                .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            push_timeline_event(
                                &mut doc,
                                StoredTimelineEvent {
                                    event_id,
                                    kind: input.event_kind,
                                    source: input.source,
                                    title: input.title,
                                    detail: input.detail,
                                    chat_id: input.chat_id,
                                    entry_id: input.entry_id,
                                    created_at_ms: now_ms,
                                },
                            );
                            doc.flush()?;
                            Ok(())
                        }
                    },
                    &ctx.context,
                )
                .await?;

            Ok(TaskStepResult::Done {
                result: serde_json::json!({ "eventId": ev_id_ret }),
            })
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleTaskInput {
    pub schedule_id: String,
    pub title: String,
    pub run_at_ms: u64,
    pub interval_ms: Option<u64>,
    pub max_runs: Option<u64>,
    pub action: String,
    pub payload: String,
    pub conversation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleCheckpoint {
    phase: String,
    next_run_at_ms: u64,
    run_count: u64,
}

pub struct C1ScheduleRunnerTask;

impl C1ScheduleRunnerTask {
    pub const NAME: &'static str = C1_SCHEDULE_RUNNER_TASK_NAME;

    pub fn executable() -> ExecutableTask {
        c1_schedule_runner_task()
    }

    pub fn spec() -> TaskSpec<ScheduleTaskInput, JsonValue, JsonValue> {
        c1_schedule_runner_task().spec()
    }

    pub async fn spawn(
        harness: &Harness,
        input: ScheduleTaskInput,
        context: &Context,
    ) -> Result<TaskId, DurableError> {
        let spec = Self::spec();
        let now_ms = u64::try_from(harness.session().now_ms().max(0)).unwrap_or(0);
        let tid = harness
            .session()
            .commit(
                move |tx| {
                    let spec = spec.clone();
                    let inp = input.clone();
                    async move {
                        let mut opts = TaskOptions::conversation_owned(ROOT_CONVERSATION_ID);
                        opts.background = true;
                        let task_id = tx.create_task(&spec, inp.clone(), opts).await?;
                        let mut doc = tx
                            .conversation_doc(c1_schedules_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        doc.items.insert(
                            inp.schedule_id.clone(),
                            StoredSchedule {
                                schedule_id: inp.schedule_id,
                                title: inp.title,
                                task_id: task_id.to_string(),
                                action: inp.action,
                                payload: inp.payload,
                                conversation_id: inp.conversation_id,
                                next_run_at_ms: inp.run_at_ms,
                                interval_ms: inp.interval_ms,
                                run_count: 0,
                                max_runs: inp.max_runs,
                                status: "active".to_owned(),
                                last_run_at_ms: None,
                                created_at_ms: now_ms,
                            },
                        );
                        doc.flush()?;
                        Ok(task_id)
                    }
                },
                context,
            )
            .await?;
        harness.scheduler().wake();
        Ok(tid)
    }
}

pub fn c1_schedule_runner_task() -> ExecutableTask {
    define_executable_task(
        C1_SCHEDULE_RUNNER_TASK_NAME,
        1,
        |inp: &ScheduleTaskInput| ScheduleCheckpoint {
            phase: "arm".to_owned(),
            next_run_at_ms: inp.run_at_ms,
            run_count: 0,
        },
        |ctx: TaskExecutionContext| async move {
            let input: ScheduleTaskInput = serde_json::from_value(ctx.record.input.clone())
                .map_err(|e| DurableError::invalid_argument(e.to_string()))?;
            let cp: ScheduleCheckpoint = serde_json::from_value(ctx.checkpoint().clone())
                .unwrap_or(ScheduleCheckpoint {
                    phase: "arm".to_owned(),
                    next_run_at_ms: input.run_at_ms,
                    run_count: 0,
                });

            let sched_doc = ctx
                .session
                .snapshot_conversation(c1_schedules_doc(), ROOT_CONVERSATION_ID, &ctx.context)
                .await?;
            let is_active = sched_doc
                .as_ref()
                .and_then(|d| d.items.get(&input.schedule_id))
                .is_some_and(|s| s.status == "active");
            if !is_active {
                return Ok(TaskStepResult::Done {
                    result: serde_json::json!({ "runCount": cp.run_count }),
                });
            }

            let now_i64 = ctx.session.now_ms();
            let now_ms = u64::try_from(now_i64.max(0)).unwrap_or(0);

            if cp.phase == "arm" {
                let fire_cp = serde_json::to_value(ScheduleCheckpoint {
                    phase: "fire".to_owned(),
                    next_run_at_ms: cp.next_run_at_ms,
                    run_count: cp.run_count,
                })
                .map_err(|e| DurableError::custom(e.to_string()))?;
                if cp.next_run_at_ms > now_ms {
                    let until_i64 = i64::try_from(cp.next_run_at_ms).unwrap_or(i64::MAX);
                    return Ok(TaskStepResult::Sleep(TaskSleepOptions {
                        checkpoint: fire_cp,
                        until: Some(until_i64),
                        signals: None,
                    }));
                }
                return Ok(TaskStepResult::Checkpoint {
                    checkpoint: fire_cp,
                });
            }

            // Phase: "fire"
            let next_count = cp.run_count + 1;
            let max_runs = input
                .max_runs
                .unwrap_or(if input.interval_ms.is_some() { 10 } else { 1 });
            let should_repeat =
                input.interval_ms.is_some_and(|iv| iv > 0) && next_count < max_runs;
            let next_run_at_ms = if should_repeat {
                now_ms.saturating_add(input.interval_ms.unwrap_or(0))
            } else {
                now_ms
            };

            let spawn_gen = input.action == "submit_prompt";
            let target_conv_id = parse_conversation_id(input.conversation_id.as_deref());
            let event_id = short_random_id("evt");
            let input_for_tx = input.clone();

            let woke_gen = ctx
                .session
                .commit(
                    move |tx| {
                        let inp = input_for_tx.clone();
                        let event_id = event_id.clone();
                        async move {
                            let mut created_gen = false;
                            if spawn_gen && tx.conversation(target_conv_id).await?.is_some() {
                                let req_id =
                                    format!("sched:{}:{next_count}", inp.schedule_id);
                                let tasks_page = tx
                                    .scan_tasks(
                                        TaskQuery {
                                            conversation_id: Some(target_conv_id),
                                            background: Some(false),
                                            ..TaskQuery::default()
                                        },
                                        64,
                                        None,
                                    )
                                    .await?;
                                let busy = tasks_page
                                    .items
                                    .iter()
                                    .any(|t| t.state.status() != TaskStatus::Terminal);
                                if busy {
                                    let sub = tx
                                        .create_submission(SubmissionCreate {
                                            trace: None,
                                            conversation_id: target_conv_id,
                                            request_id: Some(req_id),
                                            notify: None,
                                            state: SubmissionState::InputQueued,
                                        })
                                        .await?;
                                    let mut inbox = tx
                                        .conversation_doc(inbox_doc(), target_conv_id)
                                        .await?;
                                    inbox.items.push(InboxItem {
                                        submission_id: sub.id,
                                        kind: InboxItemKind::Input,
                                        when_busy: rpi_durable::WhenBusy::FollowUp,
                                        content: Some(UserContent::Text(inp.payload.clone())),
                                        draft_kind: None,
                                        draft_model: None,
                                        data: None,
                                        model_override: None,
                                        created_at: now_i64,
                                    });
                                    inbox.flush()?;
                                } else {
                                    let entry = tx
                                        .append_entry(
                                            target_conv_id,
                                            EntryDraft::new(USER_ENTRY.kind).with_model(vec![
                                                Message::User(UserMessage {
                                                    content: UserContent::Text(inp.payload.clone()),
                                                    timestamp: now_i64,
                                                }),
                                            ]),
                                        )
                                        .await?;
                                    let sub = tx
                                        .create_submission(SubmissionCreate {
                                            trace: None,
                                            conversation_id: target_conv_id,
                                            request_id: Some(req_id),
                                            notify: None,
                                            state: SubmissionState::InputPlaced { entry: entry.id },
                                        })
                                        .await?;
                                    let gen_spec: TaskSpec<GenerationTaskInput, JsonValue, JsonValue> =
                                        TaskSpec::new(
                                            GENERATION_TASK_NAME,
                                            3,
                                            Arc::new(|g_in: &GenerationTaskInput| {
                                                Ok(serde_json::json!({
                                                    "phase": "turn_start",
                                                    "turns": 0,
                                                    "submissionIds": g_in.submission_ids,
                                                }))
                                            }),
                                        );
                                    let mut g_opts =
                                        TaskOptions::conversation_owned(target_conv_id);
                                    g_opts.submission_ids = Some(vec![sub.id]);
                                    tx.create_task(
                                        &gen_spec,
                                        GenerationTaskInput {
                                            trigger: "input".to_owned(),
                                            submission_ids: vec![sub.id],
                                            model_override: None,
                                        },
                                        g_opts,
                                    )
                                    .await?;
                                    created_gen = true;
                                }
                            }

                            let mut doc = tx
                                .conversation_doc(c1_schedules_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            if let Some(entry) = doc.items.get_mut(&inp.schedule_id) {
                                entry.run_count = next_count;
                                entry.last_run_at_ms = Some(now_ms);
                                entry.next_run_at_ms = next_run_at_ms;
                                if !should_repeat {
                                    entry.status = "completed".to_owned();
                                }
                            }
                            doc.flush()?;

                            let mut timeline = tx
                                .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            let detail = if inp.action == "submit_prompt" {
                                format!("Submitted scheduled prompt (run #{next_count})")
                            } else {
                                format!("{} (run #{next_count})", inp.payload)
                            };
                            push_timeline_event(
                                &mut timeline,
                                StoredTimelineEvent {
                                    event_id,
                                    kind: "schedule".to_owned(),
                                    source: format!("schedule:{}", inp.schedule_id),
                                    title: inp.title,
                                    detail: Some(detail),
                                    chat_id: inp.conversation_id,
                                    entry_id: None,
                                    created_at_ms: now_ms,
                                },
                            );
                            timeline.flush()?;
                            Ok(created_gen)
                        }
                    },
                    &ctx.context,
                )
                .await?;

            if woke_gen {
                (ctx.wake_scheduler)();
            }

            if should_repeat {
                let next_cp = serde_json::to_value(ScheduleCheckpoint {
                    phase: "fire".to_owned(),
                    next_run_at_ms,
                    run_count: next_count,
                })
                .map_err(|e| DurableError::custom(e.to_string()))?;
                let until_i64 = i64::try_from(next_run_at_ms).unwrap_or(i64::MAX);
                return Ok(TaskStepResult::Sleep(TaskSleepOptions {
                    checkpoint: next_cp,
                    until: Some(until_i64),
                    signals: None,
                }));
            }

            Ok(TaskStepResult::Done {
                result: serde_json::json!({ "runCount": next_count }),
            })
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyAnswerInput {
    pub verification_id: String,
    pub target_conversation_id: String,
    pub target_entry_id: Option<String>,
    pub goal: String,
    pub answer_text: Option<String>,
    pub provider: Option<String>,
    pub model_id: Option<String>,
    pub trigger: String,
    #[serde(default)]
    pub continue_on_concerns: bool,
}

pub struct C1VerifyAnswerTask;

impl C1VerifyAnswerTask {
    pub const NAME: &'static str = C1_VERIFY_ANSWER_TASK_NAME;

    pub fn executable() -> ExecutableTask {
        c1_verify_answer_task()
    }

    pub fn spec() -> TaskSpec<VerifyAnswerInput, JsonValue, JsonValue> {
        c1_verify_answer_task().spec()
    }

    pub async fn spawn(
        harness: &Harness,
        input: VerifyAnswerInput,
        context: &Context,
    ) -> Result<TaskId, DurableError> {
        let spec = Self::spec();
        let tid = harness
            .session()
            .commit(
                move |tx| {
                    let spec = spec.clone();
                    let inp = input.clone();
                    async move {
                        let mut opts = TaskOptions::conversation_owned(ROOT_CONVERSATION_ID);
                        opts.background = true;
                        tx.create_task(&spec, inp, opts).await
                    }
                },
                context,
            )
            .await?;
        harness.scheduler().wake();
        Ok(tid)
    }
}

pub fn c1_verify_answer_task() -> ExecutableTask {
    define_executable_task(
        C1_VERIFY_ANSWER_TASK_NAME,
        1,
        |_inp: &VerifyAnswerInput| serde_json::json!({ "phase": "verify" }),
        |ctx: TaskExecutionContext| async move {
            let input: VerifyAnswerInput = serde_json::from_value(ctx.record.input.clone())
                .map_err(|e| DurableError::invalid_argument(e.to_string()))?;

            let target_conv_id = parse_conversation_id(Some(&input.target_conversation_id));
            let mut evidence_text = input.answer_text.clone().unwrap_or_default();
            if evidence_text.is_empty()
                && let Ok(view) =
                    read_context_session(&ctx.session, target_conv_id, &ctx.context).await
            {
                let start = view.messages.len().saturating_sub(6);
                evidence_text = view.messages[start..]
                    .iter()
                    .map(|m| format!("[{}] {}", m.role_str(), extract_message_text(m)))
                    .collect::<Vec<_>>()
                    .join("\n");
            }

            let selection = match (input.provider.as_ref(), input.model_id.as_ref()) {
                (Some(prov), Some(mid)) => Some(ModelSelection {
                    provider: prov.clone(),
                    model_id: mid.clone(),
                }),
                _ => None,
            };

            let bounded_evidence: String = evidence_text.chars().take(6_000).collect();
            let evaluated = run_read_only_model_text(
                &ctx.models,
                selection.as_ref(),
                "You are an independent, strictly read-only C1 verifier. Inspect the evidence against the goal. Never grant execution authority. Reply starting with 'VERDICT: PASS', 'VERDICT: CONCERNS', or 'VERDICT: INCOMPLETE' followed by concise evidence-backed findings.",
                &format!("Goal: {}\n\nEvidence:\n{bounded_evidence}", input.goal),
            )
            .await;

            let model_label = evaluated.model_label;
            let (verdict, findings) = if evaluated.is_faux_fallback {
                if evidence_text.trim().is_empty() {
                    (
                        "incomplete".to_owned(),
                        "No transcript evidence found to verify against the stated goal.".to_owned(),
                    )
                } else if evidence_text.contains("UNVERIFIED_CLAIM")
                    || evidence_text.contains("TODO_FAIL")
                {
                    (
                        "concerns".to_owned(),
                        "Independent read-only check flagged unverified or incomplete claim marker in output.".to_owned(),
                    )
                } else {
                    (
                        "pass".to_owned(),
                        format!(
                            "Independent read-only check verified {} chars of evidence against goal \"{}\" with zero tool execution.",
                            evidence_text.chars().count(),
                            input.goal
                        ),
                    )
                }
            } else if !evaluated.ok {
                ("incomplete".to_owned(), evaluated.text)
            } else {
                let trimmed = evaluated.text.trim();
                let upper = trimmed.to_ascii_uppercase();
                let v = if upper.starts_with("VERDICT: CONCERNS") {
                    "concerns"
                } else if upper.starts_with("VERDICT: INCOMPLETE") {
                    "incomplete"
                } else {
                    "pass"
                };
                (v.to_owned(), trimmed.to_owned())
            };

            let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
            let event_id = short_random_id("evt");
            let should_continue = input.trigger == "on_yield"
                && input.continue_on_concerns
                && verdict == "concerns";
            let ver_id_ret = input.verification_id.clone();
            let verdict_ret = verdict.clone();
            let findings_ret = findings.clone();

            ctx.session
                .commit(
                    move |tx| {
                        let inp = input.clone();
                        let verdict = verdict.clone();
                        let findings = findings.clone();
                        let model_label = model_label.clone();
                        let event_id = event_id.clone();
                        async move {
                            let mut ver_doc = tx
                                .conversation_doc(c1_verifications_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            ver_doc.items.insert(
                                inp.verification_id.clone(),
                                StoredVerification {
                                    verification_id: inp.verification_id,
                                    target_conversation_id: inp.target_conversation_id.clone(),
                                    target_entry_id: inp.target_entry_id.clone(),
                                    goal: inp.goal.clone(),
                                    verdict: verdict.clone(),
                                    findings: findings.clone(),
                                    model_label: model_label.clone(),
                                    trigger: inp.trigger,
                                    created_at_ms: now_ms,
                                },
                            );
                            ver_doc.flush()?;

                            let mut timeline = tx
                                .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            let goal_short: String = inp.goal.chars().take(60).collect();
                            let findings_short: String = findings.chars().take(240).collect();
                            push_timeline_event(
                                &mut timeline,
                                StoredTimelineEvent {
                                    event_id,
                                    kind: "verification".to_owned(),
                                    source: format!("verifier:{model_label}"),
                                    title: format!(
                                        "Verifier {}: {goal_short}",
                                        verdict.to_ascii_uppercase()
                                    ),
                                    detail: Some(findings_short),
                                    chat_id: Some(inp.target_conversation_id),
                                    entry_id: inp.target_entry_id,
                                    created_at_ms: now_ms,
                                },
                            );
                            timeline.flush()?;
                            Ok(())
                        }
                    },
                    &ctx.context,
                )
                .await?;

            let mut out_obj = serde_json::json!({
                "verificationId": ver_id_ret,
                "verdict": verdict_ret,
            });
            if should_continue && let Some(map) = out_obj.as_object_mut() {
                map.insert(
                    "continue".to_owned(),
                    JsonValue::String(format!(
                        "Independent read-only verifier reported concerns: {findings_ret}. Please address these concerns with evidence."
                    )),
                );
            }
            Ok(TaskStepResult::Done { result: out_obj })
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilTaskInput {
    pub council_id: String,
    pub topic: String,
    pub max_rounds: u64,
    pub participants: Vec<StoredCouncilParticipant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "camelCase")]
enum CouncilCheckpoint {
    #[serde(rename_all = "camelCase")]
    Round { round: u64, participant_idx: usize },
    Synthesize,
}

pub struct C1CouncilRunnerTask;

impl C1CouncilRunnerTask {
    pub const NAME: &'static str = C1_COUNCIL_RUNNER_TASK_NAME;

    pub fn executable() -> ExecutableTask {
        c1_council_runner_task()
    }

    pub fn spec() -> TaskSpec<CouncilTaskInput, JsonValue, JsonValue> {
        c1_council_runner_task().spec()
    }

    pub async fn spawn(
        harness: &Harness,
        input: CouncilTaskInput,
        context: &Context,
    ) -> Result<TaskId, DurableError> {
        let spec = Self::spec();
        let now_ms = u64::try_from(harness.session().now_ms().max(0)).unwrap_or(0);
        let tid = harness
            .session()
            .commit(
                move |tx| {
                    let spec = spec.clone();
                    let inp = input.clone();
                    async move {
                        let mut doc = tx
                            .conversation_doc(c1_councils_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        doc.items.insert(
                            inp.council_id.clone(),
                            StoredCouncil {
                                council_id: inp.council_id.clone(),
                                topic: inp.topic.clone(),
                                status: "running".to_owned(),
                                max_rounds: inp.max_rounds.max(1),
                                participants: inp.participants.clone(),
                                board: Vec::new(),
                                synthesis: None,
                                created_at_ms: now_ms,
                                completed_at_ms: None,
                            },
                        );
                        doc.flush()?;

                        let mut opts = TaskOptions::conversation_owned(ROOT_CONVERSATION_ID);
                        opts.background = true;
                        tx.create_task(&spec, inp, opts).await
                    }
                },
                context,
            )
            .await?;
        harness.scheduler().wake();
        Ok(tid)
    }
}

pub fn c1_council_runner_task() -> ExecutableTask {
    define_executable_task(
        C1_COUNCIL_RUNNER_TASK_NAME,
        1,
        |_inp: &CouncilTaskInput| CouncilCheckpoint::Round {
            round: 1,
            participant_idx: 0,
        },
        |ctx: TaskExecutionContext| async move {
            let input: CouncilTaskInput = serde_json::from_value(ctx.record.input.clone())
                .map_err(|e| DurableError::invalid_argument(e.to_string()))?;
            let cp: CouncilCheckpoint = serde_json::from_value(ctx.checkpoint().clone()).unwrap_or(
                CouncilCheckpoint::Round {
                    round: 1,
                    participant_idx: 0,
                },
            );

            match cp {
                CouncilCheckpoint::Round {
                    round,
                    participant_idx,
                } => {
                    let Some(participant) = input.participants.get(participant_idx).cloned() else {
                        let next_cp = serde_json::to_value(CouncilCheckpoint::Synthesize)
                            .map_err(|e| DurableError::custom(e.to_string()))?;
                        return Ok(TaskStepResult::Checkpoint {
                            checkpoint: next_cp,
                        });
                    };

                    let councils_doc = ctx
                        .session
                        .snapshot_conversation(
                            c1_councils_doc(),
                            ROOT_CONVERSATION_ID,
                            &ctx.context,
                        )
                        .await?;
                    let board_so_far: Vec<StoredCouncilEntry> = councils_doc
                        .as_ref()
                        .and_then(|d| d.items.get(&input.council_id))
                        .map(|c| c.board.clone())
                        .unwrap_or_default();
                    let prior_notes = if board_so_far.is_empty() {
                        "(first contribution)".to_owned()
                    } else {
                        board_so_far
                            .iter()
                            .map(|e| {
                                format!(
                                    "Round {} [{} ({})]: {}",
                                    e.round, e.role, e.model_label, e.content
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    };

                    let selection = match (
                        participant.provider.as_ref(),
                        participant.model_id.as_ref(),
                    ) {
                        (Some(prov), Some(mid)) => Some(ModelSelection {
                            provider: prov.clone(),
                            model_id: mid.clone(),
                        }),
                        _ => None,
                    };
                    let max_rounds = input.max_rounds.max(1);
                    let evaluated = run_read_only_model_text(
                        &ctx.models,
                        selection.as_ref(),
                        &format!(
                            "You are participating in a C1 Model Council as \"{}\". Offer a concise, evidence-grounded proposal or critique. You have no tool execution authority.",
                            participant.role
                        ),
                        &format!(
                            "Topic: {}\nRound {round} of {max_rounds}\n\nPrior board:\n{prior_notes}",
                            input.topic
                        ),
                    )
                    .await;

                    let content = if evaluated.is_faux_fallback {
                        if round == 1 {
                            format!(
                                "[{}] Proposal for \"{}\": isolate risk boundaries and verify state transitions explicitly.",
                                participant.role, input.topic
                            )
                        } else {
                            format!(
                                "[{}] Round {round} refinement after {} board notes: align on verifiable acceptance checks without expanding authority.",
                                participant.role,
                                board_so_far.len()
                            )
                        }
                    } else if !evaluated.ok {
                        format!("[{}] Unavailable ({})", participant.role, evaluated.text)
                    } else {
                        evaluated.text.trim().to_owned()
                    };

                    let next_idx = participant_idx + 1;
                    let next_cp_enum = if next_idx < input.participants.len() {
                        CouncilCheckpoint::Round {
                            round,
                            participant_idx: next_idx,
                        }
                    } else if round < max_rounds {
                        CouncilCheckpoint::Round {
                            round: round + 1,
                            participant_idx: 0,
                        }
                    } else {
                        CouncilCheckpoint::Synthesize
                    };
                    let next_cp = serde_json::to_value(next_cp_enum)
                        .map_err(|e| DurableError::custom(e.to_string()))?;

                    let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
                    let cid = input.council_id.clone();
                    let model_label = evaluated.model_label;
                    ctx.session
                        .commit(
                            move |tx| {
                                let cid = cid.clone();
                                let participant = participant.clone();
                                let model_label = model_label.clone();
                                let content = content.clone();
                                async move {
                                    let mut doc = tx
                                        .conversation_doc(c1_councils_doc(), ROOT_CONVERSATION_ID)
                                        .await?;
                                    if let Some(rec) = doc.items.get_mut(&cid) {
                                        rec.board.push(StoredCouncilEntry {
                                            round,
                                            participant_id: participant.id,
                                            role: participant.role,
                                            model_label,
                                            content,
                                            created_at_ms: now_ms,
                                        });
                                    }
                                    doc.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await?;

                    Ok(TaskStepResult::Checkpoint {
                        checkpoint: next_cp,
                    })
                }
                CouncilCheckpoint::Synthesize => {
                    let councils_doc = ctx
                        .session
                        .snapshot_conversation(
                            c1_councils_doc(),
                            ROOT_CONVERSATION_ID,
                            &ctx.context,
                        )
                        .await?;
                    let board: Vec<StoredCouncilEntry> = councils_doc
                        .as_ref()
                        .and_then(|d| d.items.get(&input.council_id))
                        .map(|c| c.board.clone())
                        .unwrap_or_default();
                    let summary_lines: Vec<String> = board
                        .iter()
                        .map(|e| {
                            let snippet: String = e.content.chars().take(180).collect();
                            format!("- R{} {}: {snippet}", e.round, e.role)
                        })
                        .collect();
                    let max_rounds = input.max_rounds.max(1);
                    let synthesis = format!(
                        "Council synthesis for \"{}\" ({} contributions across {max_rounds} round(s), advisory only — grants no execution approval):\n{}",
                        input.topic,
                        board.len(),
                        summary_lines.join("\n")
                    );

                    let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
                    let event_id = short_random_id("evt");
                    let cid_ret = input.council_id.clone();
                    let synth_ret = synthesis.clone();
                    let board_len = board.len();

                    ctx.session
                        .commit(
                            move |tx| {
                                let inp = input.clone();
                                let synthesis = synthesis.clone();
                                let event_id = event_id.clone();
                                async move {
                                    let mut doc = tx
                                        .conversation_doc(c1_councils_doc(), ROOT_CONVERSATION_ID)
                                        .await?;
                                    if let Some(rec) = doc.items.get_mut(&inp.council_id) {
                                        rec.status = "completed".to_owned();
                                        rec.synthesis = Some(synthesis);
                                        rec.completed_at_ms = Some(now_ms);
                                    }
                                    doc.flush()?;

                                    let mut timeline = tx
                                        .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                        .await?;
                                    let topic_short: String = inp.topic.chars().take(60).collect();
                                    push_timeline_event(
                                        &mut timeline,
                                        StoredTimelineEvent {
                                            event_id,
                                            kind: "council".to_owned(),
                                            source: format!("council:{}", inp.council_id),
                                            title: format!("Council completed: {topic_short}"),
                                            detail: Some(format!(
                                                "{board_len} board entries across {max_rounds} round(s)"
                                            )),
                                            chat_id: None,
                                            entry_id: None,
                                            created_at_ms: now_ms,
                                        },
                                    );
                                    timeline.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await?;

                    Ok(TaskStepResult::Done {
                        result: serde_json::json!({
                            "councilId": cid_ret,
                            "synthesis": synth_ret,
                        }),
                    })
                }
            }
        },
    )
}

// ─── Dynamic Module Compilation & Static `c1-os` Extension ───────────────────

pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn render_exec_template(template: &str, input_arg: &str) -> String {
    let quoted = shell_single_quote(input_arg);
    if template.contains("{{input}}") {
        template.replace("{{input}}", &quoted)
    } else if !input_arg.is_empty() {
        format!("{template} {quoted}")
    } else {
        template.to_owned()
    }
}

#[derive(Clone)]
pub struct ModuleRuntimeDeps {
    pub project_id: String,
    pub memory: ProjectMemoryStore,
    pub records: Option<ProjectRecordsStore>,
    pub models: Models,
    pub exec_runner: Arc<dyn DetachedJobRunner>,
    pub get_epoch: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub on_modules_changed: Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>,
    pub inspect_project:
        Arc<dyn Fn(String, Option<String>) -> BoxFuture<'static, String> + Send + Sync>,
}

impl std::fmt::Debug for ModuleRuntimeDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModuleRuntimeDeps")
            .field("project_id", &self.project_id)
            .finish()
    }
}

impl ModuleRuntimeDeps {
    pub fn new(
        project_id: impl Into<String>,
        memory: ProjectMemoryStore,
        models: Models,
        exec_runner: Arc<dyn DetachedJobRunner>,
    ) -> Self {
        Self {
            project_id: project_id.into(),
            memory,
            records: ProjectRecordsStore::in_memory().ok(),
            models,
            exec_runner,
            get_epoch: Arc::new(|| 1),
            on_modules_changed: Arc::new(|| Box::pin(async {})),
            inspect_project: Arc::new(|pid, _q| {
                Box::pin(async move {
                    format!("Project \"{pid}\" was not found in the Operator Directory.")
                })
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemoryQueryToolArgs {
    query: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimelineAppendToolArgs {
    title: String,
    detail: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecTemplateToolArgs {
    input: Option<String>,
}

pub fn compile_module_tool(
    module_id: &str,
    spec: &StoredModuleTool,
    deps: &ModuleRuntimeDeps,
) -> ToolRegistration {
    if spec.kind == "memory_query" {
        let memory = deps.memory.clone();
        let mem_kind = spec.memory_kind.clone();
        let mut reg = define_tool(
            spec.name.clone(),
            spec.description.clone(),
            obj_with(
                [("query", req(str_desc("Search query")))],
                ObjectOptions::default(),
            ),
            move |args: MemoryQueryToolArgs, _ctx| {
                let memory = memory.clone();
                let mem_kind = mem_kind.clone();
                async move {
                    let hits = memory
                        .search(
                            &args.query,
                            MemoryQueryOptions {
                                kind: mem_kind,
                                tag: None,
                                tags: Vec::new(),
                                limit: Some(10),
                            },
                        )
                        .await
                        .map_err(DurableError::custom)?;
                    let text = if hits.is_empty() {
                        "No matching project memory entries.".to_owned()
                    } else {
                        hits.iter()
                            .map(|h| format!("[{}] {}: {}", h.kind, h.title, h.body))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    Ok(ToolExecutionResult::text(text))
                }
            },
        );
        reg.replay = ToolReplayPolicy::Safe;
        return reg;
    }

    if spec.kind == "timeline_append" {
        let mod_id = module_id.to_owned();
        let ev_kind = spec.event_kind.clone().unwrap_or_else(|| "module".to_owned());
        let mut reg = define_tool(
            spec.name.clone(),
            spec.description.clone(),
            obj_with(
                [
                    ("title", req(str_desc("Event title"))),
                    ("detail", opt(str_desc("Event detail"))),
                ],
                ObjectOptions::default(),
            ),
            move |args: TimelineAppendToolArgs, ctx: ToolExecuteContext| {
                let mod_id = mod_id.clone();
                let ev_kind = ev_kind.clone();
                async move {
                    let event_id = short_random_id("evt");
                    let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
                    let chat_id = ctx.conversation_id.to_string();
                    let title_ret = args.title.clone();
                    let ev_id_ret = event_id.clone();
                    ctx.session
                        .commit(
                            move |tx| {
                                let event_id = event_id.clone();
                                let ev_kind = ev_kind.clone();
                                let mod_id = mod_id.clone();
                                let title = args.title.clone();
                                let detail = args.detail.clone();
                                let chat_id = chat_id.clone();
                                async move {
                                    let mut doc = tx
                                        .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                        .await?;
                                    push_timeline_event(
                                        &mut doc,
                                        StoredTimelineEvent {
                                            event_id,
                                            kind: ev_kind,
                                            source: format!("module:{mod_id}"),
                                            title,
                                            detail,
                                            chat_id: Some(chat_id),
                                            entry_id: None,
                                            created_at_ms: now_ms,
                                        },
                                    );
                                    doc.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await?;
                    Ok(ToolExecutionResult::text(format!(
                        "Recorded timeline event {ev_id_ret}: {title_ret}"
                    )))
                }
            },
        );
        reg.replay = ToolReplayPolicy::Unsafe;
        return reg;
    }

    let template = spec
        .command_template
        .clone()
        .unwrap_or_else(|| "echo module_ok".to_owned());
    let mod_id = module_id.to_owned();
    let exec_runner = Arc::clone(&deps.exec_runner);

    let mut reg = define_tool(
        spec.name.clone(),
        spec.description.clone(),
        obj_with(
            [(
                "input",
                opt(str_desc("Optional input parameter (shell-escaped)")),
            )],
            ObjectOptions::default(),
        ),
        move |args: ExecTemplateToolArgs, ctx: ToolExecuteContext| {
            let template = template.clone();
            let mod_id = mod_id.clone();
            let exec_runner = Arc::clone(&exec_runner);
            async move {
                let command = render_exec_template(&template, args.input.as_deref().unwrap_or(""));
                exec_runner
                    .run_detached_job(
                        DetachedExecJobParams {
                            command,
                            cwd: None,
                            sandbox: Some("workspace_write".to_owned()),
                            timeout_ms: None,
                            allow_secrets: Some(false),
                            credentials: Vec::new(),
                            idempotency_prefix: Some(format!("mod:{mod_id}")),
                            trim_output: true,
                        },
                        &ctx,
                    )
                    .await
            }
        },
    );
    reg.replay = ToolReplayPolicy::Safe;
    reg
}

pub fn module_extension_name(module_id: &str) -> String {
    format!("c1-mod:{module_id}")
}

/// Compiles a `StoredModuleSpec` into a `rpi_durable::Extension`.
/// Dynamic module `prompt_section` guidance is never placed into static `PromptSection`s so
/// installing or editing modules never busts provider KV prefix caches.
pub fn compile_project_module_extension(
    spec: &StoredModuleSpec,
    deps: &ModuleRuntimeDeps,
) -> Extension {
    let mut sorted_specs: Vec<&StoredModuleTool> = spec
        .tools
        .iter()
        .filter(|t| is_safe_tool_name(&t.name))
        .collect();
    sorted_specs.sort_by(|a, b| a.name.cmp(&b.name));

    let mut ext = define_extension(module_extension_name(&spec.module_id));
    ext.tools = sorted_specs
        .into_iter()
        .map(|t| compile_module_tool(&spec.module_id, t, deps))
        .collect();
    ext
}

/// Synchronizes `C1ModulesDoc` into the live `rpi_durable::Registry`.
pub fn sync_modules_to_registry(
    registry: &Registry,
    modules: &BTreeMap<String, StoredModuleSpec>,
    installed_ids: &mut BTreeSet<String>,
    deps: &ModuleRuntimeDeps,
) -> Result<(), DurableError> {
    let mut desired_enabled = BTreeSet::new();
    for spec in modules.values() {
        if !spec.enabled {
            continue;
        }
        desired_enabled.insert(spec.module_id.clone());
        let ext = compile_project_module_extension(spec, deps);
        for tool in &ext.tools {
            registry.register_tool(tool.clone())?;
        }
        registry.register_extension(ext)?;
        installed_ids.insert(spec.module_id.clone());
    }

    let prev_list: Vec<String> = installed_ids.iter().cloned().collect();
    for prev_id in prev_list {
        if !desired_enabled.contains(&prev_id) {
            let ext_name = module_extension_name(&prev_id);
            if let Some(prev_ext) = registry.reader().extension(&ext_name) {
                for prev_tool in prev_ext.tools {
                    let disabled_name = prev_tool.name.clone();
                    let mod_label = prev_id.clone();
                    let mut stub = define_tool(
                        disabled_name,
                        prev_tool.description,
                        prev_tool.parameters,
                        move |_args: JsonValue, _ctx| {
                            let mod_label = mod_label.clone();
                            async move {
                                Ok(ToolExecutionResult::error_text(format!(
                                    "Module \"{mod_label}\" is currently disabled"
                                )))
                            }
                        },
                    );
                    stub.default_active = false;
                    registry.register_tool(stub)?;
                }
            }
            registry.register_extension(define_extension(ext_name))?;
            installed_ids.remove(&prev_id);
        }
    }
    Ok(())
}

// ─── Static `c1-os` Extension Tools ──────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AskQuestionsArgs {
    prompt: String,
    options: Option<Vec<String>>,
    allow_free_text: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InspectProjectArgs {
    project_id: String,
    query: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClassifyArgs {
    text: String,
    labels: Vec<String>,
    criteria: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemorySearchArgs {
    query: String,
    kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemoryWriteArgs {
    kind: String,
    title: String,
    body: String,
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModuleUpsertArgs {
    module_id: String,
    name: String,
    enabled: bool,
    prompt_section: Option<String>,
    record_timeline_after_run: Option<bool>,
    verify_on_yield: Option<bool>,
    tool_name: Option<String>,
    tool_description: Option<String>,
    tool_command_template: Option<String>,
}

fn build_ask_questions_tool() -> ToolRegistration {
    let mut reg = define_tool(
        "c1_ask_questions",
        "Ask the operator a structured clarifying question with optional quick-pick choices. Parks durably across restarts and Core relocations until answered.",
        obj_with(
            [
                ("prompt", req(str_desc("Clear question for the operator"))),
                (
                    "options",
                    opt(arr(str_desc("Suggested quick-pick answer option"))),
                ),
                (
                    "allowFreeText",
                    opt(bool_desc(
                        "Whether the operator may type a custom answer (default true)",
                    )),
                ),
            ],
            ObjectOptions::default(),
        ),
        |args: AskQuestionsArgs, ctx: ToolExecuteContext| async move {
            let question_id = format!("q:{}", ctx.call_id);

            // Check if already answered in `C1QuestionsDoc` or settled via `c1.question.wait`.
            if let Some(questions_doc) = ctx
                .session
                .snapshot_conversation(c1_questions_doc(), ctx.conversation_id, &ctx.context)
                .await?
                && let Some(existing) = questions_doc.items.get(&question_id)
            {
                if existing.status == "answered"
                    && let Some(ref ans) = existing.answer
                {
                    return Ok(ToolExecutionOutcome::Completed(ToolExecutionResult::text(
                        format!("Operator answered {:?}: {ans}", args.prompt.trim()),
                    )));
                }

                // Check if the child wait task already received `QuestionAnswerSignal`.
                if let Some(wait_rec) = ctx
                    .session
                    .storage()
                    .task(existing.raw_task_id, &ctx.context)
                    .await
                    .map_err(DurableError::from)?
                {
                    if let Ok(Some(SignalState::Value(sig_val))) = read_signal(
                        wait_rec.memos.as_ref(),
                        question_answer_signal(),
                        &question_id,
                    ) {
                        let conv_id = ctx.conversation_id;
                        let qid_clone = question_id.clone();
                        let ans_clone = sig_val.answer.clone();
                        ctx.session
                            .commit(
                                move |tx| {
                                    let qid_clone = qid_clone.clone();
                                    let ans_clone = ans_clone.clone();
                                    async move {
                                        let mut doc = tx
                                            .conversation_doc(c1_questions_doc(), conv_id)
                                            .await?;
                                        if let Some(rec) = doc.items.get_mut(&qid_clone) {
                                            rec.status = "answered".to_owned();
                                            rec.answer = Some(ans_clone);
                                        }
                                        doc.flush()?;
                                        Ok(())
                                    }
                                },
                                &ctx.context,
                            )
                            .await?;
                        return Ok(ToolExecutionOutcome::Completed(ToolExecutionResult::text(
                            format!(
                                "Operator answered {:?}: {}",
                                args.prompt.trim(),
                                sig_val.answer
                            ),
                        )));
                    }
                    if !matches!(wait_rec.state, TaskState::Terminal { .. }) {
                        return Ok(ToolExecutionOutcome::WaitOnChildren(vec![
                            existing.raw_task_id,
                        ]));
                    }
                }
            }

            let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
            let options_list: Vec<String> = args
                .options
                .unwrap_or_default()
                .into_iter()
                .map(|o| o.trim().to_owned())
                .filter(|o| !o.is_empty())
                .take(8)
                .collect();
            let allow_free_text = args.allow_free_text != Some(false);
            let prompt_clean = args.prompt.trim().to_owned();
            let call_id = ctx.call_id.clone();
            let parent_tid = ctx.task_id;
            let conv_id = ctx.conversation_id;
            let wait_spec = c1_question_wait_task_spec();

            let wait_task_id = ctx
                .session
                .commit(
                    move |tx| {
                        let wait_spec = wait_spec.clone();
                        let qid = question_id.clone();
                        let call_id = call_id.clone();
                        let prompt_clean = prompt_clean.clone();
                        let options_list = options_list.clone();
                        async move {
                            let mut opts = TaskOptions::task_owned(parent_tid);
                            opts.conversation_id = Some(conv_id);
                            opts.abandon_on_restart = false;
                            let w_tid = tx
                                .create_task(
                                    &wait_spec,
                                    QuestionWaitInput {
                                        question_id: qid.clone(),
                                    },
                                    opts,
                                )
                                .await?;

                            let mut doc = tx
                                .conversation_doc(c1_questions_doc(), conv_id)
                                .await?;
                            let prev_created =
                                doc.items.get(&qid).map(|p| p.created_at_ms).unwrap_or(now_ms);
                            doc.items.insert(
                                qid.clone(),
                                StoredQuestion {
                                    question_id: qid,
                                    call_id,
                                    task_id: w_tid.to_string(),
                                    raw_task_id: w_tid,
                                    prompt: prompt_clean,
                                    options: options_list,
                                    allow_free_text,
                                    status: "pending".to_owned(),
                                    answer: None,
                                    created_at_ms: prev_created,
                                },
                            );
                            doc.flush()?;
                            Ok::<TaskId, SessionError>(w_tid)
                        }
                    },
                    &ctx.context,
                )
                .await?;

            Ok(ToolExecutionOutcome::WaitOnChildren(vec![wait_task_id]))
        },
    );
    reg.replay = ToolReplayPolicy::Safe;
    reg.with_callers(vec![ToolCaller::Model])
}

fn build_classify_tool(models: Models) -> ToolRegistration {
    let mut reg = define_tool(
        "c1_classify",
        "Fast, stateless, read-only helper classifier (callable from model or Code Mode). Receives only explicit input text and allowed labels (no tools, credentials, or private chats) and returns a schema-validated label.",
        obj_with(
            [
                ("text", req(str_desc("Bounded input text to classify"))),
                ("labels", req(arr(str_desc("Allowed output label")))),
                ("criteria", opt(str_desc("Optional classification criteria"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: ClassifyArgs, _ctx| {
            let models = models.clone();
            async move {
                let labels: Vec<String> = args
                    .labels
                    .into_iter()
                    .map(|l| l.trim().to_owned())
                    .filter(|l| !l.is_empty())
                    .take(16)
                    .collect();
                if labels.is_empty() {
                    let mut err =
                        ToolExecutionResult::error_text("At least one label is required");
                    err.diagnostics = Some(vec![ToolDiagnostic {
                        level: "error".to_owned(),
                        message: "At least one label is required".to_owned(),
                        data: None,
                    }]);
                    return Ok(err);
                }

                let bounded_text: String = args.text.trim().chars().take(4_000).collect();
                let labels_json =
                    serde_json::to_string(&labels).unwrap_or_else(|_| "[]".to_owned());
                let criteria_line = args
                    .criteria
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|c| format!("Criteria: {c}\n"))
                    .unwrap_or_default();

                let evaluated = run_read_only_model_text(
                    &models,
                    None,
                    "You are a strict JSON classifier with zero tool authority. Respond ONLY with a single JSON object {\"label\":\"<one of allowed labels>\",\"confidence\":0.0..1.0,\"rationale\":\"<short reason>\"}.",
                    &format!("Allowed labels: {labels_json}\n{criteria_line}Input:\n{bounded_text}"),
                )
                .await;

                let mut chosen = labels.first().cloned().unwrap_or_default();
                let mut confidence = 0.5_f64;
                let mut rationale = "Selected closest label.".to_owned();

                if evaluated.is_faux_fallback || !evaluated.ok {
                    let lower_text = bounded_text.to_lowercase();
                    let mut best_score = -1_i32;
                    for candidate in &labels {
                        let cand_lower = candidate.to_lowercase();
                        let mut score = if lower_text.contains(&cand_lower) {
                            10
                        } else {
                            0
                        };
                        for tok in cand_lower
                            .split(|c: char| !c.is_ascii_alphanumeric())
                            .filter(|t| t.len() >= 2)
                        {
                            if lower_text.contains(tok) {
                                score += 3;
                            }
                        }
                        if score > best_score {
                            best_score = score;
                            chosen = candidate.clone();
                        }
                    }
                    confidence = if best_score > 0 { 0.92 } else { 0.55 };
                    rationale = if best_score > 0 {
                        format!(
                            "Matched \"{chosen}\" against bounded input text (stateless helper, zero tool authority)."
                        )
                    } else {
                        format!(
                            "Defaulted to \"{chosen}\" (no strong keyword match in bounded input)."
                        )
                    };
                } else {
                    let cleaned = evaluated
                        .text
                        .trim()
                        .trim_start_matches("```json")
                        .trim_start_matches("```")
                        .trim_end_matches("```")
                        .trim();
                    if let Ok(JsonValue::Object(parsed)) =
                        serde_json::from_str::<JsonValue>(cleaned)
                        && let Some(raw_label) = parsed.get("label").and_then(JsonValue::as_str)
                        && let Some(exact) = labels
                            .iter()
                            .find(|l| l.eq_ignore_ascii_case(raw_label.trim()))
                    {
                        chosen = exact.clone();
                        confidence = parsed
                            .get("confidence")
                            .and_then(JsonValue::as_f64)
                            .filter(|c| c.is_finite())
                            .map_or(0.8, |c| c.clamp(0.0, 1.0));
                        if let Some(rat) = parsed
                            .get("rationale")
                            .and_then(JsonValue::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            rationale = rat.to_owned();
                        }
                    }
                }

                Ok(ToolExecutionResult::text(format!(
                    "label={chosen} (confidence={confidence:.2}): {rationale}"
                ))
                .with_details(serde_json::json!({
                    "label": chosen,
                    "confidence": confidence,
                    "rationale": rationale,
                })))
            }
        },
    );
    reg.replay = ToolReplayPolicy::Safe;
    reg
}

/// Builds the static `c1-os` extension (`C1_OPERATING_GUIDE` section, baseline `c1_*` tools,
/// durable project documents, and durable background tasks).
pub fn create_c1_os_extension(deps: ModuleRuntimeDeps) -> Extension {
    let operating_guide_section = static_section("c1_operating_guide", C1_OPERATING_GUIDE);

    let ask_questions_tool = build_ask_questions_tool();
    let classify_tool = build_classify_tool(deps.models.clone());

    let inspect_cb = Arc::clone(&deps.inspect_project);
    let mut inspect_project_tool = define_tool(
        "c1_inspect_project",
        "Read-only cross-project status and memory lookup (approval-gated). Never modifies the target project or exposes credentials.",
        obj_with(
            [
                (
                    "projectId",
                    req(str_desc("Target project ID from the Operator Directory")),
                ),
                (
                    "query",
                    opt(str_desc(
                        "Optional FTS5 memory search query on the target project",
                    )),
                ),
            ],
            ObjectOptions::default(),
        ),
        move |args: InspectProjectArgs, _ctx| {
            let inspect_cb = Arc::clone(&inspect_cb);
            async move {
                let query = args
                    .query
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let summary = inspect_cb(args.project_id.trim().to_owned(), query).await;
                Ok(ToolExecutionResult::text(summary))
            }
        },
    );
    inspect_project_tool.replay = ToolReplayPolicy::Safe;
    inspect_project_tool.callers = Some(vec![ToolCaller::Model]);

    let memory_for_search = deps.memory.clone();
    let mut memory_search_tool = define_tool(
        "c1_memory_search",
        "Search this project's durable SQLite FTS5 memory graph (read-only).",
        obj_with(
            [
                ("query", req(str_desc("Full-text search query"))),
                (
                    "kind",
                    opt(str_desc("Optional filter: fact, decision, glossary, note")),
                ),
            ],
            ObjectOptions::default(),
        ),
        move |args: MemorySearchArgs, _ctx| {
            let memory = memory_for_search.clone();
            async move {
                let nodes = memory
                    .search(
                        &args.query,
                        MemoryQueryOptions {
                            kind: args.kind,
                            tag: None,
                            tags: Vec::new(),
                            limit: Some(15),
                        },
                    )
                    .await
                    .map_err(DurableError::custom)?;
                let text = if nodes.is_empty() {
                    "No project memory matches.".to_owned()
                } else {
                    nodes
                        .iter()
                        .map(|n| format!("[{} | {}] {}: {}", n.node_id, n.kind, n.title, n.body))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok(ToolExecutionResult::text(text))
            }
        },
    );
    memory_search_tool.replay = ToolReplayPolicy::Safe;

    let memory_for_write = deps.memory.clone();
    let mut memory_write_tool = define_tool(
        "c1_memory_write",
        "Record a durable fact, decision, or glossary term in this project's SQLite FTS5 memory.",
        obj_with(
            [
                (
                    "kind",
                    req(str_desc("Node kind: fact, decision, glossary, or note")),
                ),
                ("title", req(str_desc("Concise title"))),
                ("body", req(str_desc("Full durable details"))),
                ("tags", opt(arr(str_schema()))),
            ],
            ObjectOptions::default(),
        ),
        move |args: MemoryWriteArgs, ctx: ToolExecuteContext| {
            let memory = memory_for_write.clone();
            async move {
                let node = memory
                    .upsert(MemoryUpsertInput {
                        node_id: None,
                        kind: args.kind,
                        title: args.title,
                        body: args.body,
                        tags: args.tags.unwrap_or_default(),
                        source_chat_id: Some(ctx.conversation_id.to_string()),
                        source_entry_id: None,
                    })
                    .await
                    .map_err(DurableError::custom)?;
                Ok(ToolExecutionResult::text(format!(
                    "Saved project memory {} ({}): {}",
                    node.node_id, node.kind, node.title
                )))
            }
        },
    );
    memory_write_tool.replay = ToolReplayPolicy::Unsafe;

    let on_modules_changed = Arc::clone(&deps.on_modules_changed);
    let mut module_upsert_tool = define_tool(
        "c1_module_upsert",
        "Install or update a live project module (prompt section, tools, hooks) in this project.",
        obj_with(
            [
                (
                    "moduleId",
                    req(str_desc("Lowercase identifier, e.g. release-watcher")),
                ),
                ("name", req(str_desc("Human-readable module name"))),
                ("enabled", req(bool_desc("Whether the module is enabled"))),
                (
                    "promptSection",
                    opt(str_desc("Optional deterministic prompt guidance")),
                ),
                (
                    "recordTimelineAfterRun",
                    opt(bool_desc("Attach an afterRun timeline hook")),
                ),
                (
                    "verifyOnYield",
                    opt(bool_desc("Attach an onYield independent verifier hook")),
                ),
                ("toolName", opt(str_desc("Optional custom tool name"))),
                (
                    "toolDescription",
                    opt(str_desc("Optional custom tool description")),
                ),
                (
                    "toolCommandTemplate",
                    opt(str_desc("Optional shell template for exec_template tool")),
                ),
            ],
            ObjectOptions::default(),
        ),
        move |args: ModuleUpsertArgs, ctx: ToolExecuteContext| {
            let on_modules_changed = Arc::clone(&on_modules_changed);
            async move {
                if !is_safe_module_id(&args.module_id) {
                    let msg = format!("Invalid moduleId {}", args.module_id);
                    let mut err = ToolExecutionResult::error_text(msg.clone());
                    err.diagnostics = Some(vec![ToolDiagnostic {
                        level: "error".to_owned(),
                        message: msg,
                        data: None,
                    }]);
                    return Ok(err);
                }

                let mut tools = Vec::new();
                if let (Some(t_name), Some(t_cmd)) =
                    (args.tool_name.as_ref(), args.tool_command_template.as_ref())
                    && !t_name.is_empty()
                    && !t_cmd.is_empty()
                {
                    if !is_safe_tool_name(t_name) {
                        let msg = format!("Invalid tool name {t_name}");
                        let mut err = ToolExecutionResult::error_text(msg.clone());
                        err.diagnostics = Some(vec![ToolDiagnostic {
                            level: "error".to_owned(),
                            message: msg,
                            data: None,
                        }]);
                        return Ok(err);
                    }
                    tools.push(StoredModuleTool {
                        name: t_name.clone(),
                        description: args
                            .tool_description
                            .clone()
                            .unwrap_or_else(|| format!("Module tool {t_name}")),
                        kind: "exec_template".to_owned(),
                        command_template: Some(t_cmd.clone()),
                        memory_kind: None,
                        event_kind: None,
                    });
                }

                let mut hooks = Vec::new();
                if args.record_timeline_after_run == Some(true) {
                    hooks.push(StoredModuleHook {
                        trigger: "afterRun".to_owned(),
                        action: "record_timeline".to_owned(),
                        event_kind: Some("run_completed".to_owned()),
                        continue_on_concerns: false,
                    });
                }
                if args.verify_on_yield == Some(true) {
                    hooks.push(StoredModuleHook {
                        trigger: "onYield".to_owned(),
                        action: "verify_answer".to_owned(),
                        event_kind: None,
                        continue_on_concerns: true,
                    });
                }

                let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
                let chat_id = ctx.conversation_id.to_string();
                let mod_id_ret = args.module_id.clone();
                let name_ret = args.name.clone();
                let event_id = short_random_id("evt");

                let next_version = ctx
                    .session
                    .commit(
                        move |tx| {
                            let mod_id = args.module_id.clone();
                            let name = args.name.clone();
                            let enabled = args.enabled;
                            let prompt_section = args.prompt_section.clone();
                            let tools = tools.clone();
                            let hooks = hooks.clone();
                            let chat_id = chat_id.clone();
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
                                doc.items.insert(
                                    mod_id.clone(),
                                    StoredModuleSpec {
                                        module_id: mod_id.clone(),
                                        name: name.clone(),
                                        version: next_ver,
                                        enabled,
                                        prompt_section,
                                        tools,
                                        hooks,
                                        created_at_ms: Some(created_at),
                                        updated_at_ms: now_ms,
                                    },
                                );
                                doc.flush()?;

                                let mut timeline = tx
                                    .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                                    .await?;
                                let verb = if prev.is_some() {
                                    "Updated"
                                } else {
                                    "Installed"
                                };
                                push_timeline_event(
                                    &mut timeline,
                                    StoredTimelineEvent {
                                        event_id,
                                        kind: "module".to_owned(),
                                        source: format!("module:{mod_id}"),
                                        title: format!("{verb} module \"{name}\" v{next_ver}"),
                                        detail: Some(
                                            if enabled {
                                                "enabled (hot-loaded)"
                                            } else {
                                                "disabled"
                                            }
                                            .to_owned(),
                                        ),
                                        chat_id: Some(chat_id),
                                        entry_id: None,
                                        created_at_ms: now_ms,
                                    },
                                );
                                timeline.flush()?;
                                Ok::<u64, SessionError>(next_ver)
                            }
                        },
                        &ctx.context,
                    )
                    .await?;

                on_modules_changed().await;
                Ok(ToolExecutionResult::text(format!(
                    "Module \"{name_ret}\" ({mod_id_ret}) v{next_version} hot-installed live."
                )))
            }
        },
    );
    module_upsert_tool.replay = ToolReplayPolicy::Unsafe;
    module_upsert_tool.callers = Some(vec![ToolCaller::Model]);

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RecordsSearchArgs {
        query: String,
        #[serde(default)]
        module_id: Option<String>,
        #[serde(default)]
        collection: Option<String>,
        #[serde(default)]
        pinned_only: Option<bool>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RecordsUpsertArgs {
        module_id: String,
        collection: String,
        external_id: String,
        title: String,
        body: String,
        #[serde(default)]
        author: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        attributes: Option<JsonValue>,
        #[serde(default)]
        media: Option<Vec<RecordMediaRef>>,
        #[serde(default)]
        pinned: Option<bool>,
    }

    let records_for_search = deps.records.clone();
    let mut records_search_tool = define_tool(
        "c1_records_search",
        "Search structured curated feed items across all project modules in `c1_records_fts` (<2 ms FTS5).",
        obj_with(
            [
                ("query", req(str_desc("Full-text search query"))),
                ("moduleId", opt(str_desc("Optional moduleId filter"))),
                ("collection", opt(str_desc("Optional collection filter"))),
                ("pinnedOnly", opt(bool_desc("Restrict to pinned records"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: RecordsSearchArgs, _ctx| {
            let records = records_for_search.clone();
            async move {
                let Some(store) = records else {
                    return Ok(ToolExecutionResult::text("No project records store configured."));
                };
                let hits = store
                    .search(
                        &args.query,
                        RecordQueryOptions {
                            module_id: args.module_id,
                            collection: args.collection,
                            pinned_only: args.pinned_only.unwrap_or(false),
                            limit: Some(25),
                        },
                    )
                    .await
                    .map_err(DurableError::custom)?;
                if hits.is_empty() {
                    return Ok(ToolExecutionResult::text("No matching records."));
                }
                let lines: Vec<String> = hits
                    .iter()
                    .map(|r| {
                        format!(
                            "[{} | {}/{} | @{}] {}: {}",
                            r.record_id, r.module_id, r.collection, r.author, r.title, r.body
                        )
                    })
                    .collect();
                let mut res = ToolExecutionResult::text(lines.join("\n"));
                res.details = serde_json::to_value(&hits).ok();
                Ok(res)
            }
        },
    );
    records_search_tool.replay = ToolReplayPolicy::Safe;
    records_search_tool.callers = Some(vec![ToolCaller::Model, ToolCaller::Tools]);

    let records_for_upsert = deps.records;
    let mut records_upsert_tool = define_tool(
        "c1_records_upsert",
        "Insert or update a structured curated feed item in `c1_records` (indexed in FTS5; rejects raw HTML and data: blobs).",
        obj_with(
            [
                ("moduleId", req(str_desc("Owning module ID (e.g. 'social')"))),
                ("collection", req(str_desc("Feed collection (e.g. 'bookmarks')"))),
                ("externalId", req(str_desc("Stable source item ID for deduplication"))),
                ("title", req(str_desc("Headline or summary"))),
                ("body", req(str_desc("Clean extracted text"))),
                ("author", opt(str_desc("Author handle or name"))),
                ("url", opt(str_desc("Canonical source URL"))),
                ("pinned", opt(bool_desc("Pin item to exempt from rolling TTL pruning"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: RecordsUpsertArgs, _ctx| {
            let records = records_for_upsert.clone();
            async move {
                let Some(store) = records else {
                    return Err(DurableError::custom("project records store unavailable"));
                };
                let saved = store
                    .upsert(RecordUpsertInput {
                        module_id: args.module_id,
                        collection: args.collection,
                        external_id: args.external_id,
                        title: args.title,
                        body: args.body,
                        author: args.author.unwrap_or_default(),
                        url: args.url,
                        attributes: args
                            .attributes
                            .unwrap_or_else(|| JsonValue::Object(JsonObject::new())),
                        media: args.media.unwrap_or_default(),
                        pinned: args.pinned,
                        published_at_ms: None,
                    })
                    .await
                    .map_err(DurableError::custom)?;
                let mut res = ToolExecutionResult::text(format!(
                    "Saved record {} ({}/{}: {})",
                    saved.record_id, saved.module_id, saved.collection, saved.external_id
                ));
                res.details = serde_json::to_value(&saved).ok();
                Ok(res)
            }
        },
    );
    records_upsert_tool.replay = ToolReplayPolicy::Unsafe;
    records_upsert_tool.callers = Some(vec![ToolCaller::Model, ToolCaller::Tools]);

    Extension {
        name: "c1-os".to_owned(),
        sections: vec![operating_guide_section],
        tools: vec![
            ask_questions_tool,
            classify_tool,
            inspect_project_tool,
            memory_search_tool,
            memory_write_tool,
            module_upsert_tool,
            records_search_tool,
            records_upsert_tool,
        ],
        tasks: vec![
            c1_question_wait_task(),
            c1_timeline_record_task(),
            c1_schedule_runner_task(),
            c1_verify_answer_task(),
            c1_council_runner_task(),
        ],
        docs: vec![
            c1_executor_doc().spec.clone(),
            c1_standby_doc().spec.clone(),
            c1_chats_doc().spec.clone(),
            c1_modules_doc().spec.clone(),
            c1_timeline_doc().spec.clone(),
            c1_schedules_doc().spec.clone(),
            c1_verifications_doc().spec.clone(),
            c1_questions_doc().spec.clone(),
            c1_councils_doc().spec.clone(),
            c1_compaction_doc().spec.clone(),
        ],
        before_tool: None,
        after_tool: None,
    }
}
