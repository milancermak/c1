use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use rpi_foundation::{Context, DeltaOp, JsonObject, JsonValue, copy_json, diff_revisions};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::{mpsc, oneshot};

use crate::documents::{
    DocFamilyToken, DocSpec, DocToken, address_id, check_record_scope, create_address_id,
    document_create, materialize_document_value, record_address_id,
};
use crate::entries::EntryToken;
use crate::errors::{ReadAfterWrite, SessionError};
use crate::ids::{
    ConversationId, DocumentId, EntryId, ROOT_CONVERSATION_ID, Seq, SubmissionId, TaskId,
};
use crate::session::doc_guard::{DocGuard, DocGuardFlush};
use crate::session::forks::prepare_fork_document_copies;
use crate::session::session::{ConversationCreatedHook, SessionHost};
use crate::signals::{SignalResult, SignalToken, deliver_signal, is_settled, submission_settled_signal};
use crate::tasks::TaskSpec;
use crate::types::{
    CheckpointInfo, CommitChange, ConversationOwner, ConversationOwnership, ConversationParent,
    ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentContent,
    DocumentCopySource, DocumentCreate, DocumentForkPolicy, DocumentPoint, DocumentRecord,
    DocumentScope, EntryDraft, EntryHeadDraft, EntryQuery, EntryRecord, EntrySearchHit,
    EntrySearchQuery, Page, StorageWrite, StoredEntry, SubmissionCreate, SubmissionNotify,
    SubmissionRecord, SubmissionSettlement, SubmissionState, SubmissionStatus, TaskOptions,
    TaskOwnership, TaskQuery, TaskRecord, TaskState, TaskStatus, TraceOption,
};

const INTERNAL_SCAN_PAGE_SIZE: usize = 256;

#[derive(Debug, Clone, Default)]
pub struct TxScope {
    pub conversation_id: Option<ConversationId>,
    pub task_id: Option<TaskId>,
}

#[derive(Debug, Clone)]
pub(crate) struct LoadedDocSnapshot {
    pub record: DocumentRecord,
    pub stored_version: u32,
    pub deltas_since_base: usize,
    pub latest_seq: Seq,
    pub value: JsonObject,
}

#[derive(Debug, Clone)]
pub(crate) enum AdoptedDocAction {
    Created {
        address_id: String,
        record: DocumentRecord,
        version: u32,
        value: JsonObject,
        conversation_id: Option<ConversationId>,
    },
    Changed {
        address_id: String,
        record: DocumentRecord,
        version: u32,
        value: JsonObject,
        ops: Vec<DeltaOp>,
        wrote_base: bool,
        conversation_id: Option<ConversationId>,
    },
    Retired {
        address_id: String,
        record: DocumentRecord,
        conversation_id: Option<ConversationId>,
    },
    Copied {
        record: DocumentRecord,
        conversation_id: ConversationId,
        source: DocumentCopySource,
    },
}

pub(crate) struct AssembledTx {
    pub writes: Vec<StorageWrite>,
    pub doc_actions: Vec<AdoptedDocAction>,
}

#[derive(Debug, Clone)]
enum SubmissionChange {
    Placed { entry: EntryId },
    Settle(SubmissionSettlement),
}

fn apply_submission_change(
    current: &SubmissionRecord,
    change: &SubmissionChange,
) -> Result<Option<SubmissionRecord>, SessionError> {
    if current.is_settled() {
        return Ok(None);
    }
    match change {
        SubmissionChange::Placed { entry } => {
            if current.status() != SubmissionStatus::Queued {
                return Err(SessionError::Transaction(format!(
                    "Submission {} is not queued",
                    current.id
                )));
            }
            let next_state = match current.state {
                SubmissionState::InputQueued => SubmissionState::InputPlaced { entry: *entry },
                SubmissionState::WriteQueued => SubmissionState::WriteDone { entry: *entry },
                _ => {
                    return Err(SessionError::Transaction(format!(
                        "Submission {} cannot be placed",
                        current.id
                    )));
                }
            };
            let mut next = current.clone();
            next.state = next_state;
            Ok(Some(next))
        }
        SubmissionChange::Settle(SubmissionSettlement::Done { answer }) => {
            let next_state = match current.state {
                SubmissionState::InputPlaced { entry } => SubmissionState::InputDone {
                    entry,
                    answer: *answer,
                },
                SubmissionState::ContinuePlaced => SubmissionState::ContinueDone { answer: *answer },
                _ => {
                    return Err(SessionError::Transaction(format!(
                        "Submission {} is not a placed input or continue",
                        current.id
                    )));
                }
            };
            let mut next = current.clone();
            next.state = next_state;
            Ok(Some(next))
        }
        SubmissionChange::Settle(SubmissionSettlement::Unanswered { reason, detail }) => {
            let next_state = match &current.state {
                SubmissionState::InputQueued => SubmissionState::InputUnanswered {
                    entry: None,
                    reason: reason.clone(),
                    detail: detail.clone(),
                },
                SubmissionState::InputPlaced { entry } => SubmissionState::InputUnanswered {
                    entry: Some(*entry),
                    reason: reason.clone(),
                    detail: detail.clone(),
                },
                SubmissionState::WriteQueued => SubmissionState::WriteUnanswered {
                    reason: reason.clone(),
                    detail: detail.clone(),
                },
                SubmissionState::ContinuePlaced => SubmissionState::ContinueUnanswered {
                    reason: reason.clone(),
                    detail: detail.clone(),
                },
                _ => return Ok(None),
            };
            let mut next = current.clone();
            next.state = next_state;
            Ok(Some(next))
        }
    }
}

#[derive(Debug, Clone)]
enum TaskWriteKind {
    Create,
    Replace,
}

#[derive(Debug, Clone, Default)]
struct TaskSlot {
    committed: Option<Option<TaskRecord>>,
    write: Option<(TaskWriteKind, TaskRecord)>,
}

type SignalDeliverFn = Box<dyn FnOnce(Option<&TaskRecord>, i64) -> crate::signals::SignalDelivery + Send>;

enum StagedDocTarget {
    Loaded {
        snapshot: LoadedDocSnapshot,
        spec: DocSpec,
        current_value: JsonObject,
        ops: Vec<DeltaOp>,
        open_guard: bool,
    },
    Created {
        record: DocumentCreate,
        spec: DocSpec,
        current_value: JsonObject,
        open_guard: bool,
    },
    ForkCopy {
        record: DocumentCreate,
        source: DocumentCopySource,
    },
    RetireOnly {
        record: DocumentRecord,
        latest_seq: Option<Seq>,
    },
}

struct StagedDocSlot {
    address_id: String,
    address: DocumentAddress,
    target: StagedDocTarget,
    retire_on_commit: bool,
}

pub(crate) enum TxCmd {
    Conversation {
        id: ConversationId,
        reply: oneshot::Sender<Result<Option<ConversationRecord>, SessionError>>,
    },
    Entry {
        id: EntryId,
        kind_filter: Option<&'static str>,
        reply: oneshot::Sender<Result<Option<EntryRecord>, SessionError>>,
    },
    Task {
        id: TaskId,
        reply: oneshot::Sender<Result<Option<TaskRecord>, SessionError>>,
    },
    ScanConversations {
        query: ConversationQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<ConversationRecord>, SessionError>>,
    },
    ScanEntries {
        query: EntryQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<EntryRecord>, SessionError>>,
    },
    SearchEntries {
        query: EntrySearchQuery,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<EntrySearchHit>, SessionError>>,
    },
    LatestHeadMarker {
        conversation_id: ConversationId,
        reply: oneshot::Sender<Result<Option<EntryRecord>, SessionError>>,
    },
    LatestEntryId {
        conversation_id: ConversationId,
        reply: oneshot::Sender<Result<Option<EntryId>, SessionError>>,
    },
    ScanTasks {
        query: TaskQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<TaskRecord>, SessionError>>,
    },
    Submission {
        id: SubmissionId,
        reply: oneshot::Sender<Result<Option<SubmissionRecord>, SessionError>>,
    },
    SubmissionByRequest {
        conversation_id: ConversationId,
        request_id: String,
        reply: oneshot::Sender<Result<Option<SubmissionRecord>, SessionError>>,
    },
    CreateConversation {
        parent: Option<ConversationParent>,
        ownership: ConversationOwnership,
        reserved_id: Option<ConversationId>,
        reply: oneshot::Sender<Result<ConversationRecord, SessionError>>,
    },
    AppendEntry {
        conversation_id: ConversationId,
        draft: EntryDraft,
        reply: oneshot::Sender<Result<EntryRecord, SessionError>>,
    },
    CreateTask {
        kind: String,
        version: u32,
        input: JsonValue,
        initial_checkpoint: JsonValue,
        options: TaskOptions,
        reply: oneshot::Sender<Result<TaskId, SessionError>>,
    },
    SetTask {
        record: TaskRecord,
        reply: oneshot::Sender<Result<(), SessionError>>,
    },
    CreateSubmission {
        create: SubmissionCreate,
        reply: oneshot::Sender<Result<SubmissionRecord, SessionError>>,
    },
    SettleSubmission {
        id: SubmissionId,
        settlement: SubmissionSettlement,
        reply: oneshot::Sender<Result<(), SessionError>>,
    },
    PlaceSubmission {
        id: SubmissionId,
        entry: EntryId,
        reply: oneshot::Sender<Result<(), SessionError>>,
    },
    DeliverSignal {
        task_id: TaskId,
        deliver_fn: SignalDeliverFn,
        reply: oneshot::Sender<Result<SignalResult, SessionError>>,
    },
    AcquireDoc {
        spec: DocSpec,
        address: DocumentAddress,
        seed: Option<JsonValue>,
        reply: oneshot::Sender<Result<(usize, JsonObject), SessionError>>,
    },
    RetireDoc {
        spec: DocSpec,
        address: DocumentAddress,
        reply: oneshot::Sender<Result<(), SessionError>>,
    },
    HasTableWrite {
        reply: oneshot::Sender<bool>,
    },
    VisibleEntry {
        conversation_id: ConversationId,
        id: EntryId,
        reply: oneshot::Sender<Result<Option<StoredEntry>, SessionError>>,
    },
}

/// Transaction handle passed into `Session::commit` closures (`@earendil-works/pi-durable` `Tx`).
#[derive(Clone)]
pub struct Tx {
    session_id: u64,
    context: Context,
    on_conversation_created: Option<ConversationCreatedHook>,
    cmd_tx: mpsc::UnboundedSender<TxCmd>,
    flush_tx: mpsc::UnboundedSender<DocGuardFlush>,
}

impl std::fmt::Debug for Tx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tx")
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl Tx {
    pub(crate) fn new(
        session_id: u64,
        context: Context,
        on_conversation_created: Option<ConversationCreatedHook>,
        cmd_tx: mpsc::UnboundedSender<TxCmd>,
        flush_tx: mpsc::UnboundedSender<DocGuardFlush>,
    ) -> Self {
        Self {
            session_id,
            context,
            on_conversation_created,
            cmd_tx,
            flush_tx,
        }
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn context(&self) -> &Context {
        &self.context
    }

    pub async fn has_table_write(&self) -> Result<bool, SessionError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(TxCmd::HasTableWrite { reply: tx })
            .map_err(|_| SessionError::Transaction("Transaction has settled".to_owned()))?;
        rx.await
            .map_err(|_| SessionError::Transaction("Transaction has settled".to_owned()))
    }

    pub async fn visible_entry(
        &self,
        conversation_id: ConversationId,
        id: EntryId,
    ) -> Result<Option<StoredEntry>, SessionError> {
        self.call(|reply| TxCmd::VisibleEntry {
            conversation_id,
            id,
            reply,
        })
        .await
    }

    async fn call<R>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<R, SessionError>>) -> TxCmd,
    ) -> Result<R, SessionError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(make(tx))
            .map_err(|_| SessionError::Transaction("Transaction has settled".to_owned()))?;
        rx.await
            .map_err(|_| SessionError::Transaction("Transaction has settled".to_owned()))?
    }

    // ─── Table Reads ──────────────────────────────────────────────────────

    pub async fn conversation(
        &self,
        id: ConversationId,
    ) -> Result<Option<ConversationRecord>, SessionError> {
        self.call(|reply| TxCmd::Conversation { id, reply }).await
    }

    pub async fn entry(&self, id: EntryId) -> Result<Option<EntryRecord>, SessionError> {
        self.call(|reply| TxCmd::Entry {
            id,
            kind_filter: None,
            reply,
        })
        .await
    }

    pub async fn typed_entry<D>(
        &self,
        token: EntryToken<D>,
        id: EntryId,
    ) -> Result<Option<EntryRecord>, SessionError> {
        self.call(|reply| TxCmd::Entry {
            id,
            kind_filter: Some(token.kind),
            reply,
        })
        .await
    }

    pub async fn task(&self, id: TaskId) -> Result<Option<TaskRecord>, SessionError> {
        self.call(|reply| TxCmd::Task { id, reply }).await
    }

    pub async fn scan_conversations(
        &self,
        query: ConversationQuery,
        limit: usize,
        cursor: Option<Cursor>,
    ) -> Result<Page<ConversationRecord>, SessionError> {
        self.call(|reply| TxCmd::ScanConversations {
            query,
            limit,
            cursor,
            reply,
        })
        .await
    }

    pub async fn scan_entries(
        &self,
        query: EntryQuery,
        limit: usize,
        cursor: Option<Cursor>,
    ) -> Result<Page<EntryRecord>, SessionError> {
        self.call(|reply| TxCmd::ScanEntries {
            query,
            limit,
            cursor,
            reply,
        })
        .await
    }

    pub async fn search_entries(
        &self,
        query: EntrySearchQuery,
        limit: usize,
    ) -> Result<Vec<EntrySearchHit>, SessionError> {
        self.call(|reply| TxCmd::SearchEntries {
            query,
            limit,
            reply,
        })
        .await
    }

    pub async fn latest_head_marker(
        &self,
        conversation_id: ConversationId,
    ) -> Result<Option<EntryRecord>, SessionError> {
        self.call(|reply| TxCmd::LatestHeadMarker {
            conversation_id,
            reply,
        })
        .await
    }

    pub async fn latest_entry_id(
        &self,
        conversation_id: ConversationId,
    ) -> Result<Option<EntryId>, SessionError> {
        self.call(|reply| TxCmd::LatestEntryId {
            conversation_id,
            reply,
        })
        .await
    }

    pub async fn scan_tasks(
        &self,
        query: TaskQuery,
        limit: usize,
        cursor: Option<Cursor>,
    ) -> Result<Page<TaskRecord>, SessionError> {
        self.call(|reply| TxCmd::ScanTasks {
            query,
            limit,
            cursor,
            reply,
        })
        .await
    }

    pub async fn submission(
        &self,
        id: SubmissionId,
    ) -> Result<Option<SubmissionRecord>, SessionError> {
        self.call(|reply| TxCmd::Submission { id, reply }).await
    }

    pub async fn submission_by_request(
        &self,
        conversation_id: ConversationId,
        request_id: impl Into<String>,
    ) -> Result<Option<SubmissionRecord>, SessionError> {
        let request_id = request_id.into();
        self.call(|reply| TxCmd::SubmissionByRequest {
            conversation_id,
            request_id,
            reply,
        })
        .await
    }

    // ─── Table Writes ─────────────────────────────────────────────────────

    pub async fn create_conversation(
        &self,
        ownership: ConversationOwnership,
    ) -> Result<ConversationRecord, SessionError> {
        let record = self
            .call(|reply| TxCmd::CreateConversation {
                parent: None,
                ownership,
                reserved_id: None,
                reply,
            })
            .await?;
        if let Some(ref hook) = self.on_conversation_created {
            hook(self.clone(), record.clone()).await?;
        }
        Ok(record)
    }

    pub async fn create_root_conversation(&self) -> Result<ConversationRecord, SessionError> {
        let record = self
            .call(|reply| TxCmd::CreateConversation {
                parent: None,
                ownership: ConversationOwnership::Ownerless,
                reserved_id: Some(ROOT_CONVERSATION_ID),
                reply,
            })
            .await?;
        if let Some(ref hook) = self.on_conversation_created {
            hook(self.clone(), record.clone()).await?;
        }
        Ok(record)
    }

    pub async fn fork_conversation(
        &self,
        parent_conversation_id: ConversationId,
        at: EntryId,
        ownership: ConversationOwnership,
    ) -> Result<ConversationRecord, SessionError> {
        let record = self
            .call(|reply| TxCmd::CreateConversation {
                parent: Some(ConversationParent {
                    conversation_id: parent_conversation_id,
                    at,
                }),
                ownership,
                reserved_id: None,
                reply,
            })
            .await?;
        if let Some(ref hook) = self.on_conversation_created {
            hook(self.clone(), record.clone()).await?;
        }
        Ok(record)
    }

    pub async fn append_entry(
        &self,
        conversation_id: ConversationId,
        draft: EntryDraft,
    ) -> Result<EntryRecord, SessionError> {
        self.call(|reply| TxCmd::AppendEntry {
            conversation_id,
            draft,
            reply,
        })
        .await
    }

    pub async fn create_task<I, S, R>(
        &self,
        task: &TaskSpec<I, S, R>,
        input: I,
        options: TaskOptions,
    ) -> Result<TaskId, SessionError>
    where
        I: Serialize,
    {
        let initial_checkpoint = (task.initial)(&input).map_err(SessionError::Transaction)?;
        let input_json = serde_json::to_value(&input)
            .map_err(|e| SessionError::Transaction(e.to_string()))?;
        self.call(|reply| TxCmd::CreateTask {
            kind: task.name.clone(),
            version: task.version,
            input: input_json,
            initial_checkpoint,
            options,
            reply,
        })
        .await
    }

    pub async fn set_task(&self, record: TaskRecord) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::SetTask { record, reply }).await
    }

    pub async fn create_submission(
        &self,
        create: SubmissionCreate,
    ) -> Result<SubmissionRecord, SessionError> {
        self.call(|reply| TxCmd::CreateSubmission { create, reply })
            .await
    }

    pub async fn settle_submission(
        &self,
        id: SubmissionId,
        settlement: SubmissionSettlement,
    ) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::SettleSubmission {
            id,
            settlement,
            reply,
        })
        .await
    }

    pub async fn place_submission(
        &self,
        id: SubmissionId,
        entry: EntryId,
    ) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::PlaceSubmission { id, entry, reply })
            .await
    }

    pub async fn signal<T>(
        &self,
        task_id: TaskId,
        token: &SignalToken<T>,
        key: impl Into<String>,
        value: T,
    ) -> Result<SignalResult, SessionError>
    where
        T: Serialize + Send + 'static,
    {
        let tok = token.clone();
        let key_str = key.into();
        self.call(|reply| TxCmd::DeliverSignal {
            task_id,
            deliver_fn: Box::new(move |rec, now_ms| deliver_signal(rec, &tok, &key_str, &value, now_ms)),
            reply,
        })
        .await
    }

    // ─── Typed Document Guards (`DocGuard<T>`) ────────────────────────────

    pub async fn session_doc<T>(&self, token: &DocToken<T>) -> Result<DocGuard<T>, SessionError>
    where
        T: Serialize + DeserializeOwned,
    {
        self.acquire_guard(
            token.spec.clone(),
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Session,
                key: None,
            },
            None,
        )
        .await
    }

    pub async fn conversation_doc<T>(
        &self,
        token: &DocToken<T>,
        conversation_id: ConversationId,
    ) -> Result<DocGuard<T>, SessionError>
    where
        T: Serialize + DeserializeOwned,
    {
        self.acquire_guard(
            token.spec.clone(),
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Conversation { conversation_id },
                key: None,
            },
            None,
        )
        .await
    }

    pub async fn task_doc<T>(
        &self,
        token: &DocToken<T>,
        task_id: TaskId,
    ) -> Result<DocGuard<T>, SessionError>
    where
        T: Serialize + DeserializeOwned,
    {
        self.acquire_guard(
            token.spec.clone(),
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Task { task_id },
                key: None,
            },
            None,
        )
        .await
    }

    pub async fn session_doc_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        key: impl Into<String>,
        seed: &S,
    ) -> Result<DocGuard<T>, SessionError>
    where
        T: Serialize + DeserializeOwned,
        S: Serialize,
    {
        let seed_json =
            serde_json::to_value(seed).map_err(|e| SessionError::Transaction(e.to_string()))?;
        self.acquire_guard(
            token.spec.clone(),
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Session,
                key: Some(key.into()),
            },
            Some(seed_json),
        )
        .await
    }

    pub async fn conversation_doc_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        conversation_id: ConversationId,
        key: impl Into<String>,
        seed: &S,
    ) -> Result<DocGuard<T>, SessionError>
    where
        T: Serialize + DeserializeOwned,
        S: Serialize,
    {
        let seed_json =
            serde_json::to_value(seed).map_err(|e| SessionError::Transaction(e.to_string()))?;
        self.acquire_guard(
            token.spec.clone(),
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Conversation { conversation_id },
                key: Some(key.into()),
            },
            Some(seed_json),
        )
        .await
    }

    pub async fn task_doc_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        task_id: TaskId,
        key: impl Into<String>,
        seed: &S,
    ) -> Result<DocGuard<T>, SessionError>
    where
        T: Serialize + DeserializeOwned,
        S: Serialize,
    {
        let seed_json =
            serde_json::to_value(seed).map_err(|e| SessionError::Transaction(e.to_string()))?;
        self.acquire_guard(
            token.spec.clone(),
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Task { task_id },
                key: Some(key.into()),
            },
            Some(seed_json),
        )
        .await
    }

    async fn acquire_guard<T>(
        &self,
        spec: DocSpec,
        address: DocumentAddress,
        seed: Option<JsonValue>,
    ) -> Result<DocGuard<T>, SessionError>
    where
        T: Serialize + DeserializeOwned,
    {
        let (slot_id, initial_obj) = self
            .call(|reply| TxCmd::AcquireDoc {
                spec,
                address,
                seed,
                reply,
            })
            .await?;
        DocGuard::from_json_object(slot_id, initial_obj, self.flush_tx.clone())
    }

    // ─── Document Retirements ─────────────────────────────────────────────

    pub async fn retire_session_doc<T>(&self, token: &DocToken<T>) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::RetireDoc {
            spec: token.spec.clone(),
            address: DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Session,
                key: None,
            },
            reply,
        })
        .await
    }

    pub async fn retire_conversation_doc<T>(
        &self,
        token: &DocToken<T>,
        conversation_id: ConversationId,
    ) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::RetireDoc {
            spec: token.spec.clone(),
            address: DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Conversation { conversation_id },
                key: None,
            },
            reply,
        })
        .await
    }

    pub async fn retire_task_doc<T>(
        &self,
        token: &DocToken<T>,
        task_id: TaskId,
    ) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::RetireDoc {
            spec: token.spec.clone(),
            address: DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Task { task_id },
                key: None,
            },
            reply,
        })
        .await
    }

    pub async fn retire_session_doc_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        key: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::RetireDoc {
            spec: token.spec.clone(),
            address: DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Session,
                key: Some(key.into()),
            },
            reply,
        })
        .await
    }

    pub async fn retire_conversation_doc_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        conversation_id: ConversationId,
        key: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::RetireDoc {
            spec: token.spec.clone(),
            address: DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Conversation { conversation_id },
                key: Some(key.into()),
            },
            reply,
        })
        .await
    }

    pub async fn retire_task_doc_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        task_id: TaskId,
        key: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.call(|reply| TxCmd::RetireDoc {
            spec: token.spec.clone(),
            address: DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Task { task_id },
                key: Some(key.into()),
            },
            reply,
        })
        .await
    }
}

pub(crate) struct TransactionState {
    host: Arc<SessionHost>,
    context: Context,
    scope: TxScope,
    has_table_write: bool,
    writes: Vec<StorageWrite>,
    created_conversation_ids: HashSet<ConversationId>,
    fork_source_conversation_ids: HashSet<ConversationId>,
    fork_source_document_ids: HashSet<DocumentId>,
    tasks_by_id: BTreeMap<TaskId, TaskSlot>,
    submissions: BTreeMap<SubmissionId, SubmissionRecord>,
    submission_changes: Vec<(SubmissionId, SubmissionChange)>,
    documents: Vec<StagedDocSlot>,
    latest_doc_by_address: HashMap<String, usize>,
    guard_error: Option<String>,
}

impl TransactionState {
    pub fn new(host: Arc<SessionHost>, context: Context, scope: TxScope) -> Self {
        Self {
            host,
            context,
            scope,
            has_table_write: false,
            writes: Vec::new(),
            created_conversation_ids: HashSet::new(),
            fork_source_conversation_ids: HashSet::new(),
            fork_source_document_ids: HashSet::new(),
            tasks_by_id: BTreeMap::new(),
            submissions: BTreeMap::new(),
            submission_changes: Vec::new(),
            documents: Vec::new(),
            latest_doc_by_address: HashMap::new(),
            guard_error: None,
        }
    }

    pub fn apply_guard_flush(&mut self, flush: DocGuardFlush) {
        let Some(slot) = self.documents.get_mut(flush.slot_id) else {
            return;
        };
        match flush.result {
            Err(err) => {
                if self.guard_error.is_none() {
                    self.guard_error = Some(err);
                }
            }
            Ok((after_obj, new_ops)) => match &mut slot.target {
                StagedDocTarget::Loaded {
                    current_value,
                    ops,
                    open_guard,
                    ..
                } => {
                    *current_value = after_obj;
                    ops.extend(new_ops);
                    *open_guard = false;
                }
                StagedDocTarget::Created {
                    current_value,
                    open_guard,
                    ..
                } => {
                    *current_value = after_obj;
                    *open_guard = false;
                }
                _ => {}
            },
        }
    }

    fn check_read_allowed(&self, method: &str) -> Result<(), SessionError> {
        if self.has_table_write {
            Err(SessionError::ReadAfterWrite(ReadAfterWrite::new(format!(
                "Tx.{method}()"
            ))))
        } else {
            Ok(())
        }
    }

    pub async fn handle_cmd(
        &mut self,
        cmd: TxCmd,
        flush_rx: &mut mpsc::UnboundedReceiver<DocGuardFlush>,
    ) {
        while let Ok(flush) = flush_rx.try_recv() {
            self.apply_guard_flush(flush);
        }
        match cmd {
            TxCmd::Conversation { id, reply } => {
                let res = match self.check_read_allowed("conversation") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .conversation(id, &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::Entry {
                id,
                kind_filter,
                reply,
            } => {
                let res = match self.check_read_allowed("entry") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .entry(id, &self.context)
                        .await
                        .map(|opt| {
                            opt.map(|s| s.entry)
                                .filter(|e| kind_filter.is_none_or(|k| e.kind == k))
                        })
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::Task { id, reply } => {
                let res = match self.check_read_allowed("task") {
                    Err(e) => Err(e),
                    Ok(()) => self.committed_task(id).await,
                };
                let _ = reply.send(res);
            }
            TxCmd::ScanConversations {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = match self.check_read_allowed("scanConversations") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .scan_conversations(&query, limit, cursor.as_ref(), &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::ScanEntries {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = match self.check_read_allowed("scanEntries") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .scan_entries(&query, limit, cursor.as_ref(), &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::SearchEntries {
                query,
                limit,
                reply,
            } => {
                let res = match self.check_read_allowed("searchEntries") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .search_entries(&query, limit, &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::LatestHeadMarker {
                conversation_id,
                reply,
            } => {
                let res = match self.check_read_allowed("latestHeadMarker") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .latest_head_marker(conversation_id, None, &self.context)
                        .await,
                };
                let _ = reply.send(res);
            }
            TxCmd::LatestEntryId {
                conversation_id,
                reply,
            } => {
                let res = match self.check_read_allowed("latestEntryId") {
                    Err(e) => Err(e),
                    Ok(()) => self.host.latest_entry_id(conversation_id, &self.context).await,
                };
                let _ = reply.send(res);
            }
            TxCmd::ScanTasks {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = match self.check_read_allowed("scanTasks") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .scan_tasks(&query, limit, cursor.as_ref(), &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::Submission { id, reply } => {
                let res = match self.check_read_allowed("submission") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .submission(id, &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::SubmissionByRequest {
                conversation_id,
                request_id,
                reply,
            } => {
                let res = match self.check_read_allowed("submissionByRequest") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .submission_by_request(conversation_id, &request_id, &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
            TxCmd::CreateConversation {
                parent,
                ownership,
                reserved_id,
                reply,
            } => {
                self.has_table_write = true;
                let res = self
                    .stage_conversation(parent, ownership, reserved_id)
                    .await;
                let _ = reply.send(res);
            }
            TxCmd::AppendEntry {
                conversation_id,
                draft,
                reply,
            } => {
                self.has_table_write = true;
                let res = self.stage_append_entry(conversation_id, draft).await;
                let _ = reply.send(res);
            }
            TxCmd::CreateTask {
                kind,
                version,
                input,
                initial_checkpoint,
                options,
                reply,
            } => {
                self.has_table_write = true;
                let res = self
                    .stage_create_task(kind, version, input, initial_checkpoint, options)
                    .await;
                let _ = reply.send(res);
            }
            TxCmd::SetTask { record, reply } => {
                self.has_table_write = true;
                let res = self.stage_task(record);
                let _ = reply.send(res);
            }
            TxCmd::CreateSubmission { create, reply } => {
                self.has_table_write = true;
                let res = self.stage_create_submission(create).await;
                let _ = reply.send(res);
            }
            TxCmd::SettleSubmission {
                id,
                settlement,
                reply,
            } => {
                self.has_table_write = true;
                self.submission_changes
                    .push((id, SubmissionChange::Settle(settlement)));
                let _ = reply.send(Ok(()));
            }
            TxCmd::PlaceSubmission { id, entry, reply } => {
                self.has_table_write = true;
                self.submission_changes
                    .push((id, SubmissionChange::Placed { entry }));
                let _ = reply.send(Ok(()));
            }
            TxCmd::DeliverSignal {
                task_id,
                deliver_fn,
                reply,
            } => {
                let res = match self.check_read_allowed("signal") {
                    Err(e) => Err(e),
                    Ok(()) => self.stage_signal(task_id, deliver_fn).await,
                };
                let _ = reply.send(res);
            }
            TxCmd::AcquireDoc {
                spec,
                address,
                seed,
                reply,
            } => {
                let res = self.acquire_doc(spec, address, seed).await;
                let _ = reply.send(res);
            }
            TxCmd::RetireDoc {
                spec,
                address,
                reply,
            } => {
                let res = self.retire_doc(spec, address).await;
                let _ = reply.send(res);
            }
            TxCmd::HasTableWrite { reply } => {
                let _ = reply.send(self.has_table_write);
            }
            TxCmd::VisibleEntry {
                conversation_id,
                id,
                reply,
            } => {
                let res = match self.check_read_allowed("visibleEntry") {
                    Err(e) => Err(e),
                    Ok(()) => self
                        .host
                        .storage
                        .visible_entry(conversation_id, id, &self.context)
                        .await
                        .map_err(SessionError::from),
                };
                let _ = reply.send(res);
            }
        }
    }

    async fn stage_conversation(
        &mut self,
        parent: Option<ConversationParent>,
        ownership: ConversationOwnership,
        reserved_id: Option<ConversationId>,
    ) -> Result<ConversationRecord, SessionError> {
        let id = match reserved_id {
            Some(rid) => rid,
            None => self.host.storage.mint_id().await?,
        };
        let owner = match ownership {
            ConversationOwnership::Ownerless => None,
            ConversationOwnership::Task { task_id } => {
                let owner_task = self.current_task(task_id).await?.ok_or_else(|| {
                    SessionError::Transaction(format!(
                        "Conversation owner task {task_id} does not exist"
                    ))
                })?;
                Some(ConversationOwner {
                    conversation_id: owner_task.conversation_id,
                    task_id,
                })
            }
        };
        let record = ConversationRecord { id, parent, owner };
        if let Some(p) = parent {
            let copies = prepare_fork_document_copies(
                self.host.storage.as_ref(),
                p.conversation_id,
                p.at,
                id,
                &self.context,
            )
            .await?;
            for copy in copies {
                self.fork_source_document_ids.insert(copy.source.id);
                let addr_id = create_address_id(&copy.record);
                let addr = copy.record.address();
                let slot_idx = self.documents.len();
                self.documents.push(StagedDocSlot {
                    address_id: addr_id.clone(),
                    address: addr,
                    target: StagedDocTarget::ForkCopy {
                        record: copy.record,
                        source: copy.source,
                    },
                    retire_on_commit: false,
                });
                self.latest_doc_by_address.insert(addr_id, slot_idx);
            }
            self.fork_source_conversation_ids.insert(p.conversation_id);
        }
        self.created_conversation_ids.insert(id);
        self.writes.push(StorageWrite::Conversation(record.clone()));
        Ok(record)
    }

    async fn stage_append_entry(
        &mut self,
        conversation_id: ConversationId,
        draft: EntryDraft,
    ) -> Result<EntryRecord, SessionError> {
        self.require_conversation(conversation_id).await?;
        let id = self.host.storage.mint_id().await?;
        let head = match draft.head {
            Some(EntryHeadDraft::SelfEntry) => Some(id),
            Some(EntryHeadDraft::Entry(h)) => Some(h),
            None => None,
        };
        let record = EntryRecord {
            id,
            conversation_id,
            kind: draft.kind,
            model: draft.model,
            data: draft.data.as_ref().map(copy_json),
            head,
            edits: draft.edits,
            by_task_id: self.scope.task_id,
        };
        self.writes.push(StorageWrite::Entry(record.clone()));
        Ok(record)
    }

    async fn stage_create_task(
        &mut self,
        kind: String,
        version: u32,
        input: JsonValue,
        initial_checkpoint: JsonValue,
        mut options: TaskOptions,
    ) -> Result<TaskId, SessionError> {
        if let Some(ref sub_ids) = options.submission_ids {
            let mut trace_opt = TraceOption::Inherit;
            let mut links_vec = Vec::new();
            for (idx, &sub_id) in sub_ids.iter().enumerate() {
                let sub = match self.submissions.get(&sub_id).cloned() {
                    Some(s) => Some(s),
                    None => self.host.storage.submission(sub_id, &self.context).await?,
                };
                if idx == 0 {
                    trace_opt = match sub.and_then(|s| s.trace) {
                        Some(t) => TraceOption::Explicit(t),
                        None => TraceOption::Root,
                    };
                } else if let Some(t) = sub.and_then(|s| s.trace) {
                    links_vec.push(t);
                }
            }
            options.trace = trace_opt;
            if !links_vec.is_empty() {
                options.links = Some(links_vec);
            }
        }

        let owner_record = match options.ownership {
            TaskOwnership::Conversation => None,
            TaskOwnership::Task { task_id } => {
                let owner = self.current_task(task_id).await?.ok_or_else(|| {
                    SessionError::Transaction(format!("Task owner {task_id} does not exist"))
                })?;
                if options.background {
                    return Err(SessionError::Transaction(
                        "A child task cannot be background".to_owned(),
                    ));
                }
                if let Some(cid) = options.conversation_id
                    && cid != owner.conversation_id
                {
                    return Err(SessionError::Transaction(format!(
                        "A child task lives in its owner's conversation {}",
                        owner.conversation_id
                    )));
                }
                Some(owner)
            }
        };

        let conversation_id = owner_record
            .as_ref()
            .map(|o| o.conversation_id)
            .or(options.conversation_id)
            .or(self.scope.conversation_id)
            .ok_or_else(|| {
                SessionError::Transaction(
                    "Tx.create_task() requires options.conversation_id".to_owned(),
                )
            })?;
        self.require_conversation(conversation_id).await?;

        let id = self.host.storage.mint_id().await?;
        let trace = match options.trace {
            TraceOption::Root => None,
            TraceOption::Explicit(t) => Some(t),
            TraceOption::Inherit => self
                .context
                .telemetry()
                .propagation()
                .and_then(|p| p.inject(self.context.telemetry())),
        };
        let record = TaskRecord {
            trace,
            links: options.links,
            id,
            conversation_id,
            kind,
            version,
            input: copy_json(&input),
            owner: owner_record.map(|o| o.id),
            background: options.background,
            abort_requested: false,
            abort_reason: None,
            abandon_on_restart: if options.abandon_on_restart {
                Some(true)
            } else {
                None
            },
            started_at: None,
            ended_at: None,
            restarts: None,
            state: TaskState::Pending {
                checkpoint: copy_json(&initial_checkpoint),
                wake: None,
            },
            memos: None,
        };
        self.tasks_by_id.entry(id).or_default().write = Some((TaskWriteKind::Create, record));
        Ok(id)
    }

    fn stage_task(&mut self, mut value: TaskRecord) -> Result<(), SessionError> {
        let now_ms = self.host.now_ms();
        let slot = self.tasks_by_id.entry(value.id).or_default();
        if let Some((_, ref candidate)) = slot.write {
            if candidate.state.status() == TaskStatus::Terminal {
                return Err(SessionError::Transaction(format!(
                    "Task {} already has a terminal candidate",
                    value.id
                )));
            }
            if candidate.conversation_id != value.conversation_id {
                return Err(SessionError::Transaction(format!(
                    "Task {} cannot change conversations",
                    value.id
                )));
            }
            let status = value.state.status();
            if status != TaskStatus::Terminal
                && status != TaskStatus::Completing
                && let Some(ref prev_memos) = candidate.memos
            {
                let mut merged = prev_memos.clone();
                if let Some(new_memos) = value.memos.take() {
                    merged.extend(new_memos);
                }
                value.memos = Some(merged);
            }
            value.started_at = candidate.started_at.or(value.started_at).or_else(|| {
                if status == TaskStatus::Running {
                    Some(now_ms)
                } else {
                    None
                }
            });
            value.ended_at = candidate.ended_at.or(value.ended_at).or_else(|| {
                if status == TaskStatus::Terminal {
                    Some(now_ms)
                } else {
                    None
                }
            });
        } else {
            let status = value.state.status();
            if value.started_at.is_none() && status == TaskStatus::Running {
                value.started_at = Some(now_ms);
            }
            if value.ended_at.is_none() && status == TaskStatus::Terminal {
                value.ended_at = Some(now_ms);
            }
        }
        let kind = match slot.write {
            Some((TaskWriteKind::Create, _)) => TaskWriteKind::Create,
            _ => TaskWriteKind::Replace,
        };
        slot.write = Some((kind, value));
        Ok(())
    }

    async fn stage_create_submission(
        &mut self,
        create: SubmissionCreate,
    ) -> Result<SubmissionRecord, SessionError> {
        self.require_conversation(create.conversation_id).await?;
        let id = self.host.storage.mint_id().await?;
        let record = SubmissionRecord {
            trace: create.trace,
            id,
            conversation_id: create.conversation_id,
            request_id: create.request_id,
            notify: create.notify,
            state: create.state,
        };
        self.submissions.insert(id, record.clone());
        Ok(record)
    }

    async fn stage_signal(
        &mut self,
        task_id: TaskId,
        deliver_fn: SignalDeliverFn,
    ) -> Result<SignalResult, SessionError> {
        let committed = self.committed_task(task_id).await?;
        let target = self
            .tasks_by_id
            .get(&task_id)
            .and_then(|s| s.write.as_ref().map(|(_, r)| r.clone()))
            .or(committed);
        let delivered = deliver_fn(target.as_ref(), self.host.now_ms());
        if let Some(updated) = delivered.record {
            self.has_table_write = true;
            self.stage_task(updated)?;
        }
        Ok(delivered.result)
    }

    async fn acquire_doc(
        &mut self,
        spec: DocSpec,
        address: DocumentAddress,
        seed: Option<JsonValue>,
    ) -> Result<(usize, JsonObject), SessionError> {
        if let DocumentScope::Task { task_id } = address.scope
            && self
                .tasks_by_id
                .get(&task_id)
                .and_then(|s| s.write.as_ref())
                .is_some_and(|(_, r)| r.state.status() == TaskStatus::Terminal)
        {
            return Err(SessionError::Transaction(format!(
                "Task {task_id} is terminal"
            )));
        }

        let addr_id = address_id(&address);
        let mut skip_load = false;

        if let Some(&latest_idx) = self.latest_doc_by_address.get(&addr_id) {
            let latest_retire = self.documents[latest_idx].retire_on_commit;
            if latest_retire {
                skip_load = true;
            } else {
                // Re-use existing live slot in this transaction!
                enum ExistingKind {
                    StillBorrowed,
                    Reuse(usize, JsonObject),
                    UpgradeForkCopy(usize, DocumentCreate, DocumentCopySource),
                }
                let kind = match &mut self.documents[latest_idx].target {
                    StagedDocTarget::Loaded {
                        current_value,
                        open_guard,
                        ..
                    } => {
                        if *open_guard {
                            ExistingKind::StillBorrowed
                        } else {
                            *open_guard = true;
                            ExistingKind::Reuse(latest_idx, current_value.clone())
                        }
                    }
                    StagedDocTarget::Created {
                        current_value,
                        open_guard,
                        ..
                    } => {
                        if *open_guard {
                            ExistingKind::StillBorrowed
                        } else {
                            *open_guard = true;
                            ExistingKind::Reuse(latest_idx, current_value.clone())
                        }
                    }
                    StagedDocTarget::ForkCopy { record, source } => {
                        ExistingKind::UpgradeForkCopy(latest_idx, record.clone(), *source)
                    }
                    StagedDocTarget::RetireOnly { .. } => {
                        skip_load = true;
                        ExistingKind::Reuse(usize::MAX, JsonObject::new())
                    }
                };
                match kind {
                    ExistingKind::StillBorrowed => {
                        return Err(SessionError::Transaction(format!(
                            "Document {} still has an active DocGuard in this transaction; drop or flush it first",
                            spec.kind
                        )));
                    }
                    ExistingKind::Reuse(idx, obj) if idx != usize::MAX => {
                        return Ok((idx, obj));
                    }
                    ExistingKind::UpgradeForkCopy(idx, record, source) => {
                        let stored = self
                            .host
                            .storage
                            .document(source.id, source.at, &self.context)
                            .await?
                            .ok_or_else(|| {
                                SessionError::Transaction(format!(
                                    "Fork source document {} cannot be read",
                                    source.id
                                ))
                            })?;
                        if !matches!(stored.record.scope, DocumentScope::Conversation { .. })
                            || stored.record.kind != record.kind
                            || stored.record.key != record.key
                            || stored.record.history != record.history
                            || stored.record.fork != record.fork
                        {
                            return Err(SessionError::Transaction(format!(
                                "Fork source document {} does not match the copied record",
                                source.id
                            )));
                        }
                        let fake_record = record.to_record(0, None);
                        let value = materialize_document_value(
                            &spec,
                            &fake_record,
                            stored.version,
                            &stored.value,
                        )?;
                        self.documents[idx].target = StagedDocTarget::Created {
                            record,
                            spec,
                            current_value: value.clone(),
                            open_guard: true,
                        };
                        return Ok((idx, value));
                    }
                    _ => {}
                }
            }
        }

        if !skip_load
            && let Some(loaded) = self
                .host
                .load_document(&spec, &addr_id, &address, &self.context)
                .await?
        {
            let initial = loaded.value.clone();
            let slot_idx = self.documents.len();
            self.documents.push(StagedDocSlot {
                address_id: addr_id.clone(),
                address,
                target: StagedDocTarget::Loaded {
                    snapshot: loaded,
                    spec,
                    current_value: initial.clone(),
                    ops: Vec::new(),
                    open_guard: true,
                },
                retire_on_commit: false,
            });
            self.latest_doc_by_address.insert(addr_id, slot_idx);
            return Ok((slot_idx, initial));
        }

        match address.scope {
            DocumentScope::Session => {}
            DocumentScope::Conversation { conversation_id } => {
                self.require_conversation(conversation_id).await?;
            }
            DocumentScope::Task { task_id } => {
                let task = self.current_task(task_id).await?.ok_or_else(|| {
                    SessionError::Transaction(format!("Task {task_id} does not exist"))
                })?;
                if task.state.status() == TaskStatus::Terminal {
                    return Err(SessionError::Transaction(format!(
                        "Task {task_id} is terminal"
                    )));
                }
            }
        }

        let initial_obj = (spec.initial)(seed.as_ref()).map_err(SessionError::Transaction)?;
        let id = self.host.storage.mint_id().await?;
        let create = document_create(&spec, &address, id)?;
        let slot_idx = self.documents.len();
        self.documents.push(StagedDocSlot {
            address_id: addr_id.clone(),
            address,
            target: StagedDocTarget::Created {
                record: create,
                spec,
                current_value: initial_obj.clone(),
                open_guard: true,
            },
            retire_on_commit: false,
        });
        self.latest_doc_by_address.insert(addr_id, slot_idx);
        Ok((slot_idx, initial_obj))
    }

    async fn retire_doc(
        &mut self,
        spec: DocSpec,
        address: DocumentAddress,
    ) -> Result<(), SessionError> {
        let addr_id = address_id(&address);
        if let Some(&latest_idx) = self.latest_doc_by_address.get(&addr_id) {
            if self.documents[latest_idx].retire_on_commit {
                return Ok(());
            }
            match &self.documents[latest_idx].target {
                StagedDocTarget::ForkCopy { record, .. } => {
                    let fake = record.to_record(0, None);
                    check_record_scope(&spec, &fake)?;
                }
                StagedDocTarget::Loaded { .. } | StagedDocTarget::Created { .. } => {}
                StagedDocTarget::RetireOnly { .. } => return Ok(()),
            }
            self.documents[latest_idx].retire_on_commit = true;
            return Ok(());
        }

        if let Some((record, latest_seq)) = self
            .host
            .find_current_document(&addr_id, &address, &self.context)
            .await?
        {
            check_record_scope(&spec, &record)?;
            let slot_idx = self.documents.len();
            self.documents.push(StagedDocSlot {
                address_id: addr_id.clone(),
                address,
                target: StagedDocTarget::RetireOnly { record, latest_seq },
                retire_on_commit: true,
            });
            self.latest_doc_by_address.insert(addr_id, slot_idx);
        }
        Ok(())
    }

    async fn require_conversation(&self, id: ConversationId) -> Result<(), SessionError> {
        if self.created_conversation_ids.contains(&id) {
            return Ok(());
        }
        if self.host.storage.conversation(id, &self.context).await?.is_none() {
            return Err(SessionError::Transaction(format!(
                "Conversation {id} does not exist"
            )));
        }
        Ok(())
    }

    async fn committed_task(&mut self, id: TaskId) -> Result<Option<TaskRecord>, SessionError> {
        if let Some(cached) = self
            .tasks_by_id
            .get(&id)
            .and_then(|s| s.committed.clone())
        {
            return Ok(cached);
        }
        let fetched = self.host.storage.task(id, &self.context).await?;
        self.tasks_by_id.entry(id).or_default().committed = Some(fetched.clone());
        Ok(fetched)
    }

    async fn current_task(&mut self, id: TaskId) -> Result<Option<TaskRecord>, SessionError> {
        if let Some(candidate) = self
            .tasks_by_id
            .get(&id)
            .and_then(|s| s.write.as_ref().map(|(_, r)| r.clone()))
        {
            return Ok(Some(candidate));
        }
        self.committed_task(id).await
    }

    pub async fn assemble(mut self) -> Result<AssembledTx, SessionError> {
        if let Some(err) = self.guard_error.take() {
            return Err(SessionError::Transaction(err));
        }

        for slot in &self.documents {
            let is_open = match &slot.target {
                StagedDocTarget::Loaded { open_guard, .. }
                | StagedDocTarget::Created { open_guard, .. } => *open_guard,
                _ => false,
            };
            if is_open {
                return Err(SessionError::Transaction(
                    "Session commit callback settled before dropping all DocGuards".to_owned(),
                ));
            }
        }

        // Validate fork-source immutability inside the fork transaction.
        for slot in &self.documents {
            let mutates_or_retires = slot.retire_on_commit
                || match &slot.target {
                    StagedDocTarget::Loaded {
                        snapshot,
                        spec,
                        ops,
                        ..
                    } => snapshot.stored_version < spec.version || !ops.is_empty(),
                    StagedDocTarget::Created { .. } => true,
                    StagedDocTarget::ForkCopy { .. } => false,
                    StagedDocTarget::RetireOnly { .. } => true,
                };
            if !mutates_or_retires {
                continue;
            }
            let (maybe_id, scope, fork_policy) = match &slot.target {
                StagedDocTarget::Loaded { snapshot, .. } => (
                    Some(snapshot.record.id),
                    snapshot.record.scope,
                    snapshot.record.fork,
                ),
                StagedDocTarget::RetireOnly { record, .. } => {
                    (Some(record.id), record.scope, record.fork)
                }
                StagedDocTarget::Created { record, .. }
                | StagedDocTarget::ForkCopy { record, .. } => {
                    (Some(record.id), record.scope, record.fork)
                }
            };
            if let Some(doc_id) = maybe_id
                && self.fork_source_document_ids.contains(&doc_id)
            {
                return Err(SessionError::Transaction(format!(
                    "Cannot change fork source document {doc_id} in the fork transaction"
                )));
            }
            if let DocumentScope::Conversation { conversation_id } = scope
                && self.fork_source_conversation_ids.contains(&conversation_id)
                && fork_policy == Some(DocumentForkPolicy::Current)
            {
                return Err(SessionError::Transaction(format!(
                    "Cannot fork conversation {conversation_id} while changing its current-policy documents"
                )));
            }
        }

        // Validate owners of created conversations and tasks.
        let mut owners_to_check: Vec<(&'static str, TaskId)> = Vec::new();
        for w in &self.writes {
            if let StorageWrite::Conversation(conv) = w
                && let Some(owner) = conv.owner
            {
                owners_to_check.push(("Conversation owner task", owner.task_id));
            }
        }
        for slot in self.tasks_by_id.values() {
            if let Some((TaskWriteKind::Create, ref rec)) = slot.write
                && let Some(owner_id) = rec.owner
            {
                owners_to_check.push(("Task owner", owner_id));
            }
        }
        for (what, owner_task_id) in owners_to_check {
            let owner_task = self.current_task(owner_task_id).await?.ok_or_else(|| {
                SessionError::Transaction(format!("{what} {owner_task_id} does not exist"))
            })?;
            let st = owner_task.state.status();
            if st == TaskStatus::Terminal || st == TaskStatus::Completing {
                return Err(SessionError::Transaction(format!(
                    "{what} {owner_task_id} is {}",
                    st.as_str()
                )));
            }
            if owner_task.abort_requested {
                return Err(SessionError::Transaction(format!(
                    "{what} {owner_task_id} is abort-marked"
                )));
            }
        }

        // Validate task replacements against committed task records.
        let task_ids: Vec<TaskId> = self.tasks_by_id.keys().copied().collect();
        for id in task_ids {
            let replacement_conv_id = match self
                .tasks_by_id
                .get(&id)
                .and_then(|s| s.write.as_ref())
            {
                Some((TaskWriteKind::Replace, rec)) => Some(rec.conversation_id),
                _ => None,
            };
            if let Some(next_conv_id) = replacement_conv_id {
                let committed = self.committed_task(id).await?.ok_or_else(|| {
                    SessionError::Transaction(format!("Task {id} does not exist"))
                })?;
                if committed.state.status() == TaskStatus::Terminal {
                    return Err(SessionError::Transaction(format!(
                        "Task {id} is already terminal"
                    )));
                }
                if committed.conversation_id != next_conv_id {
                    return Err(SessionError::Transaction(format!(
                        "Task {id} cannot change conversations"
                    )));
                }
            }
        }

        // Terminal task settlement automatically retires all live task documents owned by that task.
        let mut terminal_task_ids = HashSet::new();
        for slot in self.tasks_by_id.values() {
            if let Some((_, ref rec)) = slot.write
                && rec.state.status() == TaskStatus::Terminal
            {
                terminal_task_ids.insert(rec.id);
            }
        }
        if !terminal_task_ids.is_empty() {
            let mut retiring_ids = HashSet::new();
            for doc in &mut self.documents {
                if let DocumentScope::Task { task_id } = doc.address.scope
                    && terminal_task_ids.contains(&task_id)
                {
                    doc.retire_on_commit = true;
                    match &doc.target {
                        StagedDocTarget::Loaded { snapshot, .. } => {
                            retiring_ids.insert(snapshot.record.id);
                        }
                        StagedDocTarget::Created { record, .. }
                        | StagedDocTarget::ForkCopy { record, .. } => {
                            retiring_ids.insert(record.id);
                        }
                        StagedDocTarget::RetireOnly { record, .. } => {
                            retiring_ids.insert(record.id);
                        }
                    }
                }
            }
            for &task_id in &terminal_task_ids {
                if matches!(
                    self.tasks_by_id.get(&task_id).and_then(|s| s.write.as_ref()),
                    Some((TaskWriteKind::Create, _))
                ) {
                    continue;
                }
                let mut cursor: Option<Cursor> = None;
                loop {
                    let page = self
                        .host
                        .storage
                        .scan_documents(
                            &crate::types::DocumentQuery {
                                scope: DocumentScope::Task { task_id },
                                at: DocumentPoint::Current,
                                kind: None,
                            },
                            INTERNAL_SCAN_PAGE_SIZE,
                            cursor.as_ref(),
                            &self.context,
                        )
                        .await?;
                    for rec in page.items {
                        if retiring_ids.insert(rec.id) {
                            let addr_id = record_address_id(&rec);
                            let addr = rec.address();
                            self.documents.push(StagedDocSlot {
                                address_id: addr_id,
                                address: addr,
                                target: StagedDocTarget::RetireOnly {
                                    record: rec,
                                    latest_seq: None,
                                },
                                retire_on_commit: true,
                            });
                        }
                    }
                    match page.next {
                        Some(next) => cursor = Some(next),
                        None => break,
                    }
                }
            }
        }

        // Resolve submission placements, settlements, and `SubmissionSettled` notifications.
        let mut settling: Vec<SubmissionRecord> = self
            .submissions
            .values()
            .filter(|s| is_settled(s))
            .cloned()
            .collect();
        let changes = std::mem::take(&mut self.submission_changes);
        for (id, change) in changes {
            let current = match self.submissions.get(&id).cloned() {
                Some(s) => s,
                None => self
                    .host
                    .storage
                    .submission(id, &self.context)
                    .await?
                    .ok_or_else(|| {
                        SessionError::Transaction(format!("Submission {id} does not exist"))
                    })?,
            };
            if let Some(next) = apply_submission_change(&current, &change)? {
                let settled_now = is_settled(&next);
                self.submissions.insert(id, next.clone());
                if settled_now {
                    settling.push(next);
                }
            }
        }
        for sub in settling {
            if let Some(ref notify) = sub.notify {
                self.notify_settled(&sub, notify).await?;
            }
        }

        // Resolve publication conversation IDs for task-scoped documents.
        let mut task_pub_convs: HashMap<TaskId, Option<ConversationId>> = HashMap::new();
        let doc_task_ids: Vec<TaskId> = self
            .documents
            .iter()
            .filter_map(|doc| match doc.address.scope {
                DocumentScope::Task { task_id } => Some(task_id),
                _ => None,
            })
            .collect();
        for task_id in doc_task_ids {
            if let std::collections::hash_map::Entry::Vacant(e) = task_pub_convs.entry(task_id) {
                let conv_id = self.current_task(task_id).await?.map(|t| t.conversation_id);
                e.insert(conv_id);
            }
        }

        // Assemble final `StorageWrite`s and `AdoptedDocAction`s!
        let mut writes = self.writes;
        for sub in self.submissions.into_values() {
            writes.push(StorageWrite::Submission(sub));
        }

        for slot in self.tasks_by_id.into_values() {
            if let Some((_kind, rec)) = slot.write {
                writes.push(StorageWrite::Task(rec));
            }
        }

        let mut doc_actions = Vec::new();
        for slot in self.documents {
            let conv_id = match slot.address.scope {
                DocumentScope::Session => None,
                DocumentScope::Conversation { conversation_id } => Some(conversation_id),
                DocumentScope::Task { task_id } => task_pub_convs.get(&task_id).copied().flatten(),
            };
            match slot.target {
                StagedDocTarget::Created {
                    record,
                    spec,
                    current_value,
                    ..
                } => {
                    writes.push(StorageWrite::DocumentCreate {
                        record: record.clone(),
                        version: spec.version,
                        value: current_value.clone(),
                    });
                    if slot.retire_on_commit {
                        writes.push(StorageWrite::DocumentRetire {
                            id: record.id,
                            expected_seq: None,
                        });
                        doc_actions.push(AdoptedDocAction::Retired {
                            address_id: slot.address_id,
                            record: record.to_record(0, Some(0)),
                            conversation_id: conv_id,
                        });
                    } else {
                        doc_actions.push(AdoptedDocAction::Created {
                            address_id: slot.address_id,
                            record: record.to_record(0, None),
                            version: spec.version,
                            value: current_value,
                            conversation_id: conv_id,
                        });
                    }
                }
                StagedDocTarget::ForkCopy { record, source } => {
                    writes.push(StorageWrite::DocumentCopy {
                        record: record.clone(),
                        source,
                    });
                    if slot.retire_on_commit {
                        writes.push(StorageWrite::DocumentRetire {
                            id: record.id,
                            expected_seq: None,
                        });
                        doc_actions.push(AdoptedDocAction::Retired {
                            address_id: slot.address_id,
                            record: record.to_record(0, Some(0)),
                            conversation_id: conv_id,
                        });
                    } else if let Some(cid) = conv_id {
                        doc_actions.push(AdoptedDocAction::Copied {
                            record: record.to_record(0, None),
                            conversation_id: cid,
                            source,
                        });
                    }
                }
                StagedDocTarget::RetireOnly { record, latest_seq } => {
                    if slot.retire_on_commit {
                        writes.push(StorageWrite::DocumentRetire {
                            id: record.id,
                            expected_seq: latest_seq,
                        });
                        doc_actions.push(AdoptedDocAction::Retired {
                            address_id: slot.address_id,
                            record,
                            conversation_id: conv_id,
                        });
                    }
                }
                StagedDocTarget::Loaded {
                    snapshot,
                    spec,
                    current_value,
                    ..
                } => {
                    let net_ops = diff_revisions(
                        &JsonValue::Object(snapshot.value.clone()),
                        &JsonValue::Object(current_value.clone()),
                    );
                    let version_upgraded = snapshot.stored_version < spec.version;
                    let has_change = version_upgraded || !net_ops.is_empty();

                    if has_change {
                        let write_base = version_upgraded
                            || matches!(net_ops.first(), Some(DeltaOp::Replace(_)))
                            || (spec.checkpoint_when)(
                                &current_value,
                                &net_ops,
                                CheckpointInfo {
                                    deltas_since_base: snapshot.deltas_since_base,
                                },
                            );
                        let content = if write_base {
                            DocumentContent::Base {
                                version: spec.version,
                                value: current_value.clone(),
                            }
                        } else {
                            DocumentContent::Delta {
                                version: spec.version,
                                ops: net_ops.clone(),
                            }
                        };
                        writes.push(StorageWrite::DocumentChange {
                            id: snapshot.record.id,
                            content,
                            expected_seq: Some(snapshot.latest_seq),
                        });
                        if !slot.retire_on_commit {
                            doc_actions.push(AdoptedDocAction::Changed {
                                address_id: slot.address_id.clone(),
                                record: snapshot.record.clone(),
                                version: spec.version,
                                value: current_value,
                                ops: net_ops,
                                wrote_base: write_base,
                                conversation_id: conv_id,
                            });
                        }
                    }

                    if slot.retire_on_commit {
                        writes.push(StorageWrite::DocumentRetire {
                            id: snapshot.record.id,
                            expected_seq: if has_change {
                                None
                            } else {
                                Some(snapshot.latest_seq)
                            },
                        });
                        doc_actions.push(AdoptedDocAction::Retired {
                            address_id: slot.address_id,
                            record: snapshot.record,
                            conversation_id: conv_id,
                        });
                    }
                }
            }
        }

        Ok(AssembledTx {
            writes,
            doc_actions,
        })
    }

    async fn notify_settled(
        &mut self,
        record: &SubmissionRecord,
        notify: &SubmissionNotify,
    ) -> Result<(), SessionError> {
        let committed = self.committed_task(notify.task_id).await?;
        let target = self
            .tasks_by_id
            .get(&notify.task_id)
            .and_then(|s| s.write.as_ref().map(|(_, r)| r.clone()))
            .or(committed);
        let delivered = deliver_signal(
            target.as_ref(),
            submission_settled_signal(),
            &notify.key,
            record,
            self.host.now_ms(),
        );
        if let Some(updated) = delivered.record {
            self.stage_task(updated)?;
        }
        Ok(())
    }
}

pub(crate) fn build_commit_publication(
    seq: Seq,
    writes: &[StorageWrite],
    doc_actions: &[AdoptedDocAction],
) -> CommitPublicationLite {
    let mut changes = Vec::new();
    for write in writes {
        match write {
            StorageWrite::Conversation(c) => changes.push(CommitChange::Conversation(c.clone())),
            StorageWrite::Entry(e) => changes.push(CommitChange::Entry(e.clone())),
            StorageWrite::Task(t) => changes.push(CommitChange::Task(t.clone())),
            StorageWrite::Submission(s) => changes.push(CommitChange::Submission(s.clone())),
            _ => {}
        }
    }
    for action in doc_actions {
        match action {
            AdoptedDocAction::Created {
                record,
                version,
                value,
                conversation_id,
                ..
            } => {
                let mut stamped = record.clone();
                stamped.created_at = seq;
                changes.push(CommitChange::DocumentChange {
                    record: stamped,
                    conversation_id: *conversation_id,
                    version: *version,
                    value: value.clone(),
                    ops: Vec::new(),
                });
            }
            AdoptedDocAction::Changed {
                record,
                version,
                value,
                ops,
                conversation_id,
                ..
            } => {
                changes.push(CommitChange::DocumentChange {
                    record: record.clone(),
                    conversation_id: *conversation_id,
                    version: *version,
                    value: value.clone(),
                    ops: ops.clone(),
                });
            }
            AdoptedDocAction::Retired {
                record,
                conversation_id,
                ..
            } => {
                let mut stamped = record.clone();
                if stamped.created_at == 0 {
                    stamped.created_at = seq;
                }
                stamped.retired_at = Some(seq);
                changes.push(CommitChange::DocumentRetire {
                    record: stamped,
                    conversation_id: *conversation_id,
                });
            }
            AdoptedDocAction::Copied {
                record,
                conversation_id,
                source,
            } => {
                let mut stamped = record.clone();
                stamped.created_at = seq;
                changes.push(CommitChange::DocumentCopy {
                    record: stamped,
                    conversation_id: *conversation_id,
                    source: *source,
                });
            }
        }
    }
    CommitPublicationLite { seq, changes }
}

pub(crate) struct CommitPublicationLite {
    pub seq: Seq,
    pub changes: Vec<CommitChange>,
}
