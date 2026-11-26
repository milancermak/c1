//! `rpi-durable`: Durable SQLite/in-memory storage, transactional sessions, task scheduler,
//! agent harness, durable Code Mode replay, tool search, `MandatoryToolGateway`, and `CompactionStrategy`.

pub mod codemode;
pub mod documents;
pub mod entries;
pub mod errors;
pub mod harness;
pub mod ids;
pub mod search;
pub mod session;
pub mod signals;
pub mod storage;
pub mod tasks;
pub mod timers;
pub mod tool_search;
pub mod truncate;
pub mod types;

pub use codemode::{
    CODEMODE_EXTENSION_NAME, CODEMODE_JOURNAL_DOC_KIND, CODEMODE_RUN_DOC_KIND,
    CODEMODE_STORE_DOC_KIND, CODEMODE_TOOL_NAME, CodemodeGlobal, CodemodeJournalEntry,
    CodemodeJournalState, CodemodeRunState, CodemodeRunner, CodemodeStoreState,
    DurableCodemodeOptions, codemode_journal_doc, codemode_run_doc, codemode_store_doc,
    create_ai_complete_global, create_codemode_extension, create_codemode_tool,
    read_codemode_store, render_codemode_prompt_section,
};
pub use documents::{
    DocCheckpointFn, DocDefinition, DocFamilyDefinition, DocFamilyToken, DocMigrateFn, DocSpec,
    DocToken, address_id, check_record_scope, check_record_version, define_doc, define_doc_family,
    document_create, latest_semantics, materialize_document, materialize_document_value,
    rewindable_semantics,
};
pub use entries::{
    ASSISTANT_ENTRY, COMPACTION_ENTRY, EntryToken, RESET_ENTRY, SYSTEM_ENTRY, TOOL_RESULT_ENTRY,
    USER_ENTRY, define_entry,
};
pub use errors::{
    ConflictError, ConversationBusy, ConversationIdle, DurableError, ReadAfterWrite,
    ReadOnlySession, SessionError, SessionFailed, StorageError, StorageRequestError, error_message,
};
pub use harness::{
    AGENT_DOC_KIND, AfterToolContext, AfterToolHook, AgentChange, AgentState, BeforeToolContext,
    BeforeToolDecision, BeforeToolHook, COMPACTION_TASK_NAME, CompactionCheckContext,
    CompactionOutcome, CompactionPolicyOverrides, CompactionRunContext, CompactionStrategy,
    CompactionTaskInput, ContextView, Conversation, ConversationSnapshot,
    DefaultColdSerializedCompaction, ExecutableTask, Extension, GENERATION_TASK_NAME,
    GatewayCapabilityViolation, GatewayDecision, GenerationTaskInput, Harness, HarnessOptions,
    HarnessSettings, INBOX_DOC_KIND, InboxItem, InboxItemKind, LIVE_DOC_KIND, LiveGeneration,
    LiveRun, LiveState, LiveToolState, LiveToolStatus, MandatoryToolGateway, ModelRef,
    NESTED_CALL_DOC_KIND, NestedCallSeed, NestedCallState, NestedToolCallInput,
    NestedToolExecutionResult, PARK_RESOLUTION_SIGNAL_NAME, PARKS_DOC_KIND, PROVIDER_DOC_KIND,
    ParkResolution, ParkStatus, ParkedToolEntry, ParksState, PromptSection, PromptSectionContext,
    ProviderState, Registry, RegistryReader, Report, ReportFn, ResolvedAgent, ResolvedTranscript,
    SchedulerInspection, SubmissionHandle, SubmissionOutcome, SubmitContinueOptions,
    SubmitInTxOutcome, SubmitInputOptions, SubmitWriteOptions, TOOL_TASK_NAME,
    TaskExecutionContext, TaskGraph, TaskScheduler, TaskSchedulerConfig, TaskSleepOptions,
    TaskStepResult, TaskWaitOptions, ToolCallSource, ToolCaller, ToolControl, ToolDiagnostic,
    ToolExecuteContext, ToolExecutionOutcome, ToolExecutionResult, ToolGatewayContext, ToolPark,
    ToolRegistration, ToolReplayPolicy, ToolTaskInput, ToolTaskOutput, ToolUpdate, USAGE_DOC_KIND,
    UsageState, WhenBusy, WhenIdle, add_agent_tools, agent_doc, build_conversation_snapshot,
    canonicalize_json_object, canonicalize_json_value, commit_compaction_entry, compaction_task,
    configure_agent, create_registry, define_executable_task, define_extension, define_tool,
    durable_telemetry_schema, generation_task, inbox_doc, json_equal, live_doc, nested_call_doc,
    park_resolution_signal, parks_doc, plan_system_entry, provider_doc, read_context_session,
    read_context_tx, render_prompt_state, resolve_agent, resolve_conversation_transcript,
    run_compaction_with_strategy, section_with_priority, select_cut, serialize_conversation,
    static_section, static_section_with_priority, tool_task, usage_doc, watch_conversation,
};
pub use ids::{
    ConversationId, DocumentId, EntryId, MAX_SAFE_ID, ROOT_CONVERSATION_ID, Seq, SubmissionId,
    TaskId, id_from_number, is_safe_integer, is_valid_id, is_valid_seq, seq_from_number,
};
pub use search::{SearchableDocument, rank_documents, tokenize};
pub use session::{
    CachedStorage, CachedStorageSizes, ClockFn, ConversationCreatedHook,
    ConversationLineageSegment, ConversationTails, DocGuard, ForkDocumentCopy, Session,
    SessionOptions, SessionStats, Tx, TxScope, WriterStats, active_telemetry_span,
    conversation_lineage, create_session, prepare_fork_document_copies, with_active_span,
};
pub use signals::{
    SignalDefinition, SignalDelivery, SignalMigrateFn, SignalResult, SignalState, SignalToken,
    SleepWake, check_sleep, define_signal, deliver_signal, is_settled, read_signal,
    signal_memo_name, sleep_due, sleep_wake, submission_settled_signal,
};
pub use storage::{
    BoxFuture, CURRENT_SQLITE_SCHEMA_VERSION, CommitReceive, DEFAULT_SQLITE_SCHEMA, GatedStorage,
    MemoryStorage, SqliteIndexes, SqliteOpenOptions, SqliteSchema, SqliteStorage, SqliteTables,
    Storage, commit_writes, create_sqlite_migrations, create_sqlite_schema,
    extract_entry_searchable_text, next_cursor, scan_start,
};
pub use tasks::{TaskSpec, define_task};
pub use timers::{DisarmFn, HostTimers, MAX_TIMER_DELAY_MS, SetTimerFn, TimerOptions, native_timer};
pub use tool_search::{
    DeferredToolDescriptor, DeferredToolRouter, InMemoryDeferredToolRouter, MCP_INVOKE_TOOL_NAME,
    TOOL_SEARCH_EXTENSION_NAME, TOOL_SEARCH_TOOL_NAME, ToolSearchOptions, create_mcp_invoke_tool,
    create_routed_tool_search_extension, create_static_tool_search_tool,
    create_tool_search_extension, create_tool_search_tool,
};
pub use truncate::{
    ContentTotals, DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES, TruncateOptions, TruncatedBy,
    TruncationResult, format_size, truncate_head, truncate_head_of, utf8_byte_length,
};
pub use types::{
    CheckpointInfo, CommitChange, CommitOptions, CommitPersistence, CommitPublication,
    CommitResult, ContextEdit, ConversationOwner, ConversationOwnership, ConversationParent,
    ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentContent,
    DocumentCopySource, DocumentCreate, DocumentForkPolicy, DocumentHistory, DocumentPoint,
    DocumentQuery, DocumentRecord, DocumentScope, DocumentSemantics, EntryDraft, EntryHeadDraft,
    EntryQuery, EntryRecord, EntrySearchHit, EntrySearchQuery, JoinPolicy, Page, ScanOrder,
    SessionEnd, SignalKey, StorageWrite, StoredDocument, StoredEntry, SubmissionCreate,
    SubmissionNotify, SubmissionQuery, SubmissionRecord, SubmissionSettlement, SubmissionState,
    SubmissionStatus, TaskAbortReason, TaskMemos, TaskOptions, TaskOutcome, TaskOutcomeError,
    TaskOwnership, TaskQuery, TaskRecord, TaskState, TaskStatus, TraceOption, WakeReason,
};
