//! `pi-durable`: Durable SQLite/in-memory storage, transactional sessions, and agent harness.

pub mod documents;
pub mod entries;
pub mod errors;
pub mod ids;
pub mod search;
pub mod session;
pub mod signals;
pub mod storage;
pub mod tasks;
pub mod timers;
pub mod truncate;
pub mod types;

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
    ConflictError, ConversationBusy, ConversationIdle, ReadAfterWrite, ReadOnlySession,
    SessionError, SessionFailed, StorageError, StorageRequestError, error_message,
};
pub use ids::{
    ConversationId, DocumentId, EntryId, MAX_SAFE_ID, ROOT_CONVERSATION_ID, Seq, SubmissionId,
    TaskId, id_from_number, is_safe_integer, is_valid_id, is_valid_seq, seq_from_number,
};
pub use search::{SearchableDocument, rank_documents, tokenize};
pub use session::{
    CachedStorage, CachedStorageSizes, ClockFn, ConversationLineageSegment, ConversationTails,
    DocGuard, ForkDocumentCopy, Session, SessionOptions, SessionStats, Tx, TxScope, WriterStats,
    conversation_lineage, create_session, prepare_fork_document_copies,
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
