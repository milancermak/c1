use std::collections::BTreeMap;
use std::sync::Arc;

use rpi_ai::{
    CacheRetention, ConstrainedSamplingSetting, Message, Model, ModelThinkingLevel, Models,
    Tool, ToolResultContentBlock, Transport, Usage, UserContent,
};
use rpi_foundation::{Context, JsonValue};
use rpi_schema::JsonSchema;
use rpi_telemetry::TelemetryHandle;
use serde::{Deserialize, Serialize};

use crate::documents::DocSpec;
use crate::errors::DurableError;
use crate::harness::compaction::CompactionStrategy;
use crate::harness::gateway::{MandatoryToolGateway, ToolCallSource};
use crate::harness::parks::ToolPark;
use crate::harness::registry_reader::RegistryReader;
use crate::ids::{ConversationId, EntryId, SubmissionId, TaskId};
use crate::session::Session;
use crate::storage::BoxFuture;
use crate::tasks::TaskSpec;
use crate::types::{
    EntryDraft, EntryRecord, JoinPolicy, SignalKey, TaskOptions, TaskOutcomeError, TaskRecord,
};

/// Provider + model ID pair persisted in `AgentDoc` and task inputs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelRef {
    pub provider: String,
    pub model_id: String,
}

impl ModelRef {
    pub fn new(provider: impl Into<String>, model_id: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            model_id: model_id.into(),
        }
    }

    pub fn from_model(model: &Model) -> Self {
        Self {
            provider: model.provider.clone(),
            model_id: model.id.clone(),
        }
    }
}

/// Crash/restart replay safety classification for tools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolReplayPolicy {
    Safe,
    #[default]
    Unsafe,
}

impl ToolReplayPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Unsafe => "unsafe",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDiagnostic {
    pub level: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonValue>,
}

/// Optional control directives returned by a tool (`control: { addTools, stopRun }`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolControl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_tools: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_run: Option<bool>,
}

/// Streaming partial update emitted by a running tool (`on_update`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Vec<ToolResultContentBlock>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Vec<ToolDiagnostic>>,
}

/// Final result returned by a tool execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolExecutionResult {
    pub content: Vec<ToolResultContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<JsonValue>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<ToolControl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Vec<ToolDiagnostic>>,
}

impl ToolExecutionResult {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![ToolResultContentBlock::Text(rpi_ai::TextContent::new(text))],
            details: None,
            is_error: false,
            usage: None,
            control: None,
            diagnostics: None,
        }
    }

    pub fn error_text(message: impl Into<String>) -> Self {
        Self {
            content: vec![ToolResultContentBlock::Text(rpi_ai::TextContent::new(
                message,
            ))],
            details: None,
            is_error: true,
            usage: None,
            control: None,
            diagnostics: None,
        }
    }

    pub fn with_details(mut self, details: JsonValue) -> Self {
        self.details = Some(details);
        self
    }

    pub fn with_control(mut self, control: ToolControl) -> Self {
        self.control = Some(control);
        self
    }

    pub fn with_usage(mut self, usage: Usage) -> Self {
        self.usage = Some(usage);
        self
    }
}

/// Outcome of invoking a `ToolRegistration::execute` handler.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolExecutionOutcome {
    Completed(ToolExecutionResult),
    Parked(ToolPark),
    WaitOnChildren(Vec<TaskId>),
}

impl From<ToolExecutionResult> for ToolExecutionOutcome {
    fn from(res: ToolExecutionResult) -> Self {
        Self::Completed(res)
    }
}

impl From<ToolPark> for ToolExecutionOutcome {
    fn from(park: ToolPark) -> Self {
        Self::Parked(park)
    }
}

/// Request to invoke a nested tool inside a parent `ToolTask` (e.g., from `codemode`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedToolCallInput {
    pub name: String,
    pub arguments: JsonValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ToolCallSource>,
}

/// Result of a nested child `ToolTask` invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedToolExecutionResult {
    pub call_id: String,
    pub content: Vec<ToolResultContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<JsonValue>,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    pub duration_ms: u64,
}

pub type ToolUpdateFn = Arc<dyn Fn(ToolUpdate) + Send + Sync>;
pub type NestedToolInvokeFn = Arc<
    dyn Fn(NestedToolCallInput) -> BoxFuture<'static, Result<NestedToolExecutionResult, DurableError>>
        + Send
        + Sync,
>;

/// Runtime context supplied to `ToolRegistration::execute`.
#[derive(Clone)]
pub struct ToolExecuteContext {
    pub conversation_id: ConversationId,
    pub task_id: TaskId,
    pub call_id: String,
    pub tool_name: String,
    pub source: ToolCallSource,
    pub session: Session,
    pub models: Models,
    pub registry: RegistryReader,
    pub context: Context,
    on_update: ToolUpdateFn,
    invoke_tool: NestedToolInvokeFn,
}

impl std::fmt::Debug for ToolExecuteContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolExecuteContext")
            .field("conversation_id", &self.conversation_id)
            .field("task_id", &self.task_id)
            .field("call_id", &self.call_id)
            .field("tool_name", &self.tool_name)
            .field("source", &self.source)
            .finish()
    }
}

impl ToolExecuteContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conversation_id: ConversationId,
        task_id: TaskId,
        call_id: String,
        tool_name: String,
        source: ToolCallSource,
        session: Session,
        models: Models,
        registry: RegistryReader,
        context: Context,
        on_update: ToolUpdateFn,
        invoke_tool: NestedToolInvokeFn,
    ) -> Self {
        Self {
            conversation_id,
            task_id,
            call_id,
            tool_name,
            source,
            session,
            models,
            registry,
            context,
            on_update,
            invoke_tool,
        }
    }

    pub fn emit_update(&self, update: ToolUpdate) {
        (self.on_update)(update);
    }

    pub async fn call_nested_tool(
        &self,
        input: NestedToolCallInput,
    ) -> Result<NestedToolExecutionResult, DurableError> {
        (self.invoke_tool)(input).await
    }
}

pub type ToolExecutorFn = Arc<
    dyn Fn(JsonValue, ToolExecuteContext) -> BoxFuture<'static, Result<ToolExecutionOutcome, DurableError>>
        + Send
        + Sync,
>;

/// Allowed invocation origins for a registered tool (`"model"` direct calls vs `"tools"` nested/codemode calls).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolCaller {
    Model,
    Tools,
}

/// Registered tool definition with schema validation, replay classification, and async executor.
#[derive(Clone)]
pub struct ToolRegistration {
    pub name: String,
    pub description: String,
    pub parameters: JsonSchema,
    pub constrained_sampling: Option<ConstrainedSamplingSetting>,
    pub replay: ToolReplayPolicy,
    pub default_active: bool,
    pub callers: Option<Vec<ToolCaller>>,
    pub execute: ToolExecutorFn,
}

impl std::fmt::Debug for ToolRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolRegistration")
            .field("name", &self.name)
            .field("replay", &self.replay)
            .field("default_active", &self.default_active)
            .field("callers", &self.callers)
            .finish()
    }
}

impl ToolRegistration {
    pub fn with_callers(mut self, callers: Vec<ToolCaller>) -> Self {
        self.callers = Some(callers);
        self
    }

    pub fn allows_model_caller(&self) -> bool {
        self.callers
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&ToolCaller::Model))
    }

    pub fn allows_tool_caller(&self) -> bool {
        self.callers
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&ToolCaller::Tools))
    }

    pub fn to_declaration(&self) -> Tool {
        Tool {
            name: self.name.clone(),
            description: self.description.clone(),
            parameters: crate::harness::json::canonicalize_json_value(&self.parameters),
            constrained_sampling: self.constrained_sampling.clone(),
        }
    }
}

/// Context passed when rendering dynamic system prompt sections.
#[derive(Clone)]
pub struct PromptSectionContext {
    pub conversation_id: ConversationId,
    pub session: Session,
    pub context: Context,
}

pub type PromptSectionFn = Arc<
    dyn Fn(PromptSectionContext) -> BoxFuture<'static, Result<Option<String>, DurableError>>
        + Send
        + Sync,
>;

/// Priority-ordered system prompt section (`(priority, key)` canonical ordering).
#[derive(Clone)]
pub struct PromptSection {
    pub key: String,
    pub priority: i32,
    pub render: PromptSectionFn,
}

impl std::fmt::Debug for PromptSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptSection")
            .field("key", &self.key)
            .field("priority", &self.priority)
            .finish()
    }
}

#[derive(Clone)]
pub struct BeforeToolContext {
    pub conversation_id: ConversationId,
    pub task_id: TaskId,
    pub call_id: String,
    pub tool_name: String,
    pub arguments: JsonValue,
    pub session: Session,
    pub context: Context,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BeforeToolDecision {
    Proceed { modified_args: Option<JsonValue> },
    ShortCircuit(ToolExecutionResult),
    Park(ToolPark),
}

pub type BeforeToolHook = Arc<
    dyn Fn(BeforeToolContext) -> BoxFuture<'static, Result<BeforeToolDecision, DurableError>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub struct AfterToolContext {
    pub conversation_id: ConversationId,
    pub task_id: TaskId,
    pub call_id: String,
    pub tool_name: String,
    pub arguments: JsonValue,
    pub result: ToolExecutionResult,
    pub session: Session,
    pub context: Context,
}

pub type AfterToolHook = Arc<
    dyn Fn(AfterToolContext) -> BoxFuture<'static, Result<ToolExecutionResult, DurableError>>
        + Send
        + Sync,
>;

/// Bundled agent extension registering tools, prompt sections, tasks, documents, and hooks.
#[derive(Clone, Default)]
pub struct Extension {
    pub name: String,
    pub tools: Vec<ToolRegistration>,
    pub sections: Vec<PromptSection>,
    pub tasks: Vec<ExecutableTask>,
    pub docs: Vec<DocSpec>,
    pub before_tool: Option<BeforeToolHook>,
    pub after_tool: Option<AfterToolHook>,
}

impl std::fmt::Debug for Extension {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extension")
            .field("name", &self.name)
            .field("tools_count", &self.tools.len())
            .field("sections_count", &self.sections.len())
            .finish()
    }
}

/// Persisted `pi.agent` v1 conversation document state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_level: Option<ModelThinkingLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_retention: Option<CacheRetention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallel_tool_calls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_rounds: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sections: BTreeMap<String, Option<String>>,
}

/// Partial mutation patch applied via `Conversation::configure`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentChange {
    pub model: Option<Option<ModelRef>>,
    pub thinking_level: Option<Option<ModelThinkingLevel>>,
    pub cache_retention: Option<Option<CacheRetention>>,
    pub transport: Option<Option<Transport>>,
    pub parallel_tool_calls: Option<bool>,
    pub max_tool_rounds: Option<usize>,
    pub extensions: Option<Vec<String>>,
    pub add_tools: Vec<String>,
    pub disable_tools: Vec<String>,
    pub sections: BTreeMap<String, Option<String>>,
}

/// Resolved effective agent configuration for a conversation turn.
#[derive(Clone)]
pub struct ResolvedAgent {
    pub state: AgentState,
    pub model: Option<ModelRef>,
    pub thinking_level: ModelThinkingLevel,
    pub cache_retention: CacheRetention,
    pub transport: Transport,
    pub parallel_tool_calls: bool,
    pub max_tool_rounds: usize,
    pub sections: Vec<PromptSection>,
    pub section_overrides: BTreeMap<String, Option<String>>,
    pub active_tools: Vec<ToolRegistration>,
    pub all_tools: BTreeMap<String, ToolRegistration>,
    pub before_tool_hooks: Vec<BeforeToolHook>,
    pub after_tool_hooks: Vec<AfterToolHook>,
}

/// Diagnostic report emitted by scheduler/harness operations.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub kind: String,
    pub message: String,
    pub conversation_id: Option<ConversationId>,
    pub task_id: Option<TaskId>,
    pub detail: Option<JsonValue>,
}

pub type ReportFn = Arc<dyn Fn(Report) + Send + Sync>;

/// Operational settings for `TaskScheduler` and `Harness`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessSettings {
    pub concurrency: usize,
    pub max_tool_rounds: usize,
    pub max_task_restarts: u32,
    pub retry_base_delay_ms: u64,
    pub retry_max_delay_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub live_flush_interval_ms: u64,
    pub compaction_reserve_tokens: u64,
    pub compaction_keep_recent_tokens: u64,
    pub compaction_background_tokens: Option<u64>,
    pub auto_compact: bool,
    pub default_parallel_tool_calls: bool,
    pub default_model: Option<ModelRef>,
    pub default_thinking_level: ModelThinkingLevel,
    pub default_cache_retention: CacheRetention,
    pub default_transport: Transport,
    pub default_extensions: Vec<String>,
}

impl Default for HarnessSettings {
    fn default() -> Self {
        Self {
            concurrency: 16,
            max_tool_rounds: 64,
            max_task_restarts: 5,
            retry_base_delay_ms: 50,
            retry_max_delay_ms: 5_000,
            heartbeat_interval_ms: 10_000,
            live_flush_interval_ms: 25,
            compaction_reserve_tokens: 16_384,
            compaction_keep_recent_tokens: 20_000,
            compaction_background_tokens: None,
            auto_compact: true,
            default_parallel_tool_calls: true,
            default_model: None,
            default_thinking_level: ModelThinkingLevel::Off,
            default_cache_retention: CacheRetention::Short,
            default_transport: Transport::Auto,
            default_extensions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TaskSleepOptions {
    pub checkpoint: JsonValue,
    pub until: Option<i64>,
    pub signals: Option<Vec<SignalKey>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TaskWaitOptions {
    pub checkpoint: JsonValue,
    pub on: Vec<TaskId>,
    pub policy: JoinPolicy,
}

/// Transition returned by a single phase execution of an `ExecutableTask`.
#[derive(Debug, Clone, PartialEq)]
pub enum TaskStepResult {
    Checkpoint {
        checkpoint: JsonValue,
    },
    Sleep(TaskSleepOptions),
    Wait(TaskWaitOptions),
    Retry {
        checkpoint: JsonValue,
        delay_ms: u64,
        error: String,
    },
    Done {
        result: JsonValue,
    },
    Fail {
        error: TaskOutcomeError,
        result: Option<JsonValue>,
    },
    Abort {
        reason: Option<String>,
        result: Option<JsonValue>,
    },
}

/// Execution context passed into `ExecutableTask::run`.
#[derive(Clone)]
pub struct TaskExecutionContext {
    pub record: TaskRecord,
    pub session: Session,
    pub models: Models,
    pub registry: RegistryReader,
    pub gateway: Option<Arc<dyn MandatoryToolGateway>>,
    pub compaction: Arc<dyn CompactionStrategy>,
    pub settings: HarnessSettings,
    pub telemetry: TelemetryHandle,
    pub context: Context,
    pub report: ReportFn,
    pub wake_scheduler: Arc<dyn Fn() + Send + Sync>,
}

impl TaskExecutionContext {
    pub fn checkpoint(&self) -> &JsonValue {
        self.record
            .state
            .checkpoint()
            .unwrap_or(&JsonValue::Null)
    }

    pub fn phase(&self) -> &str {
        self.checkpoint()
            .get("phase")
            .and_then(JsonValue::as_str)
            .unwrap_or("start")
    }

    pub fn emit_report(&self, kind: impl Into<String>, message: impl Into<String>, detail: Option<JsonValue>) {
        (self.report)(Report {
            kind: kind.into(),
            message: message.into(),
            conversation_id: Some(self.record.conversation_id),
            task_id: Some(self.record.id),
            detail,
        });
    }

    pub async fn spawn_child<I, S, R>(
        &self,
        spec: &TaskSpec<I, S, R>,
        input: I,
        abandon_on_restart: bool,
    ) -> Result<TaskId, DurableError>
    where
        I: Serialize + Send + 'static,
    {
        let parent_id = self.record.id;
        let conv_id = self.record.conversation_id;
        let initial_cp = (spec.initial)(&input).map_err(DurableError::invalid_argument)?;
        let raw_in =
            serde_json::to_value(&input).map_err(|e| DurableError::invalid_argument(e.to_string()))?;
        let spec_name = spec.name.clone();
        let spec_ver = spec.version;
        let id = self
            .session
            .commit(
                move |tx| {
                    let raw_in = raw_in.clone();
                    let initial_cp = initial_cp.clone();
                    let spec_name = spec_name.clone();
                    async move {
                        let mut opts = TaskOptions::task_owned(parent_id);
                        opts.conversation_id = Some(conv_id);
                        opts.abandon_on_restart = abandon_on_restart;
                        let raw_spec: TaskSpec<JsonValue, JsonValue, JsonValue> = TaskSpec::new(
                            spec_name,
                            spec_ver,
                            Arc::new(move |_| Ok(initial_cp.clone())),
                        );
                        tx.create_task(&raw_spec, raw_in, opts).await
                    }
                },
                &self.context,
            )
            .await?;
        (self.wake_scheduler)();
        Ok(id)
    }
}

pub type TaskRunFn = Arc<
    dyn Fn(TaskExecutionContext) -> BoxFuture<'static, Result<TaskStepResult, DurableError>>
        + Send
        + Sync,
>;
pub type RawTaskInitialFn = Arc<dyn Fn(&JsonValue) -> Result<JsonValue, String> + Send + Sync>;
pub type RawTaskMigrateFn =
    Arc<dyn Fn(&JsonValue, u32) -> Result<JsonValue, String> + Send + Sync>;

/// Runtime executable task combining durable initialization/migration with an async phase runner.
#[derive(Clone)]
pub struct ExecutableTask {
    pub name: String,
    pub version: u32,
    pub initial: RawTaskInitialFn,
    pub migrate: Option<RawTaskMigrateFn>,
    pub run: TaskRunFn,
}

impl std::fmt::Debug for ExecutableTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutableTask")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish()
    }
}

impl ExecutableTask {
    pub fn spec<I, S, R>(&self) -> TaskSpec<I, S, R>
    where
        I: Serialize + Send + Sync + 'static,
    {
        let init_fn = Arc::clone(&self.initial);
        TaskSpec::new(
            self.name.clone(),
            self.version,
            Arc::new(move |input| {
                let raw = serde_json::to_value(input).map_err(|e| e.to_string())?;
                init_fn(&raw)
            }),
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WhenBusy {
    Steer,
    #[default]
    FollowUp,
    Queue,
    Reject,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WhenIdle {
    #[default]
    Run,
    Queue,
    Reject,
}

#[derive(Debug, Clone)]
pub struct SubmitInputOptions {
    pub content: UserContent,
    pub request_id: Option<String>,
    pub when_busy: WhenBusy,
    pub when_idle: WhenIdle,
    pub model_override: Option<ModelRef>,
    pub data: Option<JsonValue>,
}

impl SubmitInputOptions {
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            content: UserContent::Text(text.into()),
            request_id: None,
            when_busy: WhenBusy::FollowUp,
            when_idle: WhenIdle::Run,
            model_override: None,
            data: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SubmitContinueOptions {
    pub request_id: Option<String>,
    pub model_override: Option<ModelRef>,
}

#[derive(Debug, Clone)]
pub struct SubmitWriteOptions {
    pub draft: EntryDraft,
    pub request_id: Option<String>,
    pub when_busy: WhenBusy,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubmissionOutcome {
    pub submission_id: SubmissionId,
    pub entry_id: Option<EntryId>,
    pub answer_entry_id: Option<EntryId>,
}

/// Active context window view derived from conversation entries since the latest head marker.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ContextView {
    pub head_marker: Option<EntryRecord>,
    pub entries: Vec<EntryRecord>,
    pub messages: Vec<Message>,
    pub latest_entry_id: Option<EntryId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerInspection {
    pub paused: bool,
    pub draining: bool,
    pub running_tasks: Vec<TaskId>,
    pub runnable_count: usize,
    pub sleeping_timers: usize,
}
