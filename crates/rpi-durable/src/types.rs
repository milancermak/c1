use std::collections::BTreeMap;
use std::fmt;

use rpi_ai::Message;
use rpi_foundation::{DeltaOp, JsonObject, JsonValue};
use rpi_telemetry::TelemetryCarrier;
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::errors::ConflictError;
use crate::ids::{ConversationId, DocumentId, EntryId, Seq, SubmissionId, TaskId};

/// Preserves explicit JSON `null` (`Some(JsonValue::Null)`) vs omitted field (`None`).
fn deserialize_optional_json<'de, D>(deserializer: D) -> Result<Option<JsonValue>, D::Error>
where
    D: Deserializer<'de>,
{
    JsonValue::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanOrder {
    Ascending,
    Descending,
}

impl ScanOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascending => "ascending",
            Self::Descending => "descending",
        }
    }
}

/// Backend-owned JSON continuation state round-tripped across paginated scans.
pub type Cursor = JsonObject;

/// One ordered scan page and its optional continuation cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T, C = Cursor> {
    pub items: Vec<T>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<C>,
}

impl<T, C> Page<T, C> {
    pub fn empty() -> Self {
        Self {
            items: Vec::new(),
            next: None,
        }
    }
}

// ─── Conversations ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationParent {
    pub conversation_id: ConversationId,
    pub at: EntryId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationOwner {
    pub conversation_id: ConversationId,
    pub task_id: TaskId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationRecord {
    pub id: ConversationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ConversationParent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<ConversationOwner>,
}

impl ConversationRecord {
    pub fn root(id: ConversationId) -> Self {
        Self {
            id,
            parent: None,
            owner: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ConversationOwnership {
    Ownerless,
    #[serde(rename_all = "camelCase")]
    Task {
        task_id: TaskId,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_conversation_id: Option<ConversationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_task_id: Option<TaskId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<ScanOrder>,
}

// ─── Entries ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawContextEdit", into = "RawContextEdit")]
pub enum ContextEdit {
    Omit {
        target: EntryId,
    },
    Replace {
        target: EntryId,
        messages: Vec<Message>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawContextEdit {
    target: EntryId,
    action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    messages: Option<Vec<Message>>,
}

impl From<ContextEdit> for RawContextEdit {
    fn from(edit: ContextEdit) -> Self {
        match edit {
            ContextEdit::Omit { target } => Self {
                target,
                action: "omit".to_owned(),
                messages: None,
            },
            ContextEdit::Replace { target, messages } => Self {
                target,
                action: "replace".to_owned(),
                messages: Some(messages),
            },
        }
    }
}

impl TryFrom<RawContextEdit> for ContextEdit {
    type Error = String;

    fn try_from(raw: RawContextEdit) -> Result<Self, Self::Error> {
        match raw.action.as_str() {
            "omit" => Ok(Self::Omit { target: raw.target }),
            "replace" => {
                let messages = raw
                    .messages
                    .ok_or_else(|| "ContextEdit replace missing messages".to_owned())?;
                Ok(Self::Replace {
                    target: raw.target,
                    messages,
                })
            }
            other => Err(format!("Unknown ContextEdit action: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRecord {
    pub id: EntryId,
    pub conversation_id: ConversationId,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Vec<Message>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_json"
    )]
    pub data: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edits: Option<Vec<ContextEdit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_task_id: Option<TaskId>,
}

impl EntryRecord {
    pub fn basic(id: EntryId, conversation_id: ConversationId, kind: impl Into<String>) -> Self {
        Self {
            id,
            conversation_id,
            kind: kind.into(),
            model: None,
            data: None,
            head: None,
            edits: None,
            by_task_id: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryHeadDraft {
    Entry(EntryId),
    SelfEntry,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EntryDraft {
    pub kind: String,
    pub model: Option<Vec<Message>>,
    pub data: Option<JsonValue>,
    pub head: Option<EntryHeadDraft>,
    pub edits: Option<Vec<ContextEdit>>,
}

impl EntryDraft {
    pub fn new(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            model: None,
            data: None,
            head: None,
            edits: None,
        }
    }

    pub fn with_data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    pub fn with_model(mut self, model: Vec<Message>) -> Self {
        self.model = Some(model);
        self
    }

    pub fn with_head(mut self, head: EntryHeadDraft) -> Self {
        self.head = Some(head);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredEntry {
    pub entry: EntryRecord,
    pub commit_seq: Seq,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryQuery {
    pub conversation_id: ConversationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_entry_id: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entry_id: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<ScanOrder>,
}

impl EntryQuery {
    pub fn new(conversation_id: ConversationId) -> Self {
        Self {
            conversation_id,
            min_entry_id: None,
            max_entry_id: None,
            order: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySearchQuery {
    pub conversation_id: ConversationId,
    pub query: String,
    pub min_entry_id: Option<EntryId>,
    pub max_entry_id: Option<EntryId>,
}

impl EntrySearchQuery {
    pub fn new(conversation_id: ConversationId, query: impl Into<String>) -> Self {
        Self {
            conversation_id,
            query: query.into(),
            min_entry_id: None,
            max_entry_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EntrySearchHit {
    pub entry: EntryRecord,
    pub text: String,
}

// ─── Submissions ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmissionNotify {
    pub task_id: TaskId,
    pub key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubmissionStatus {
    Queued,
    Placed,
    Done,
    Unanswered,
}

impl SubmissionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Placed => "placed",
            Self::Done => "done",
            Self::Unanswered => "unanswered",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SubmissionState {
    InputQueued,
    InputPlaced {
        entry: EntryId,
    },
    InputDone {
        entry: EntryId,
        answer: EntryId,
    },
    InputUnanswered {
        entry: Option<EntryId>,
        reason: String,
        detail: Option<JsonValue>,
    },
    WriteQueued,
    WriteDone {
        entry: EntryId,
    },
    WriteUnanswered {
        reason: String,
        detail: Option<JsonValue>,
    },
    ContinuePlaced,
    ContinueDone {
        answer: EntryId,
    },
    ContinueUnanswered {
        reason: String,
        detail: Option<JsonValue>,
    },
}

impl SubmissionState {
    pub fn status(&self) -> SubmissionStatus {
        match self {
            Self::InputQueued | Self::WriteQueued => SubmissionStatus::Queued,
            Self::InputPlaced { .. } | Self::ContinuePlaced => SubmissionStatus::Placed,
            Self::InputDone { .. } | Self::WriteDone { .. } | Self::ContinueDone { .. } => {
                SubmissionStatus::Done
            }
            Self::InputUnanswered { .. }
            | Self::WriteUnanswered { .. }
            | Self::ContinueUnanswered { .. } => SubmissionStatus::Unanswered,
        }
    }

    pub fn type_str(&self) -> &'static str {
        match self {
            Self::InputQueued
            | Self::InputPlaced { .. }
            | Self::InputDone { .. }
            | Self::InputUnanswered { .. } => "input",
            Self::WriteQueued | Self::WriteDone { .. } | Self::WriteUnanswered { .. } => "write",
            Self::ContinuePlaced | Self::ContinueDone { .. } | Self::ContinueUnanswered { .. } => {
                "continue"
            }
        }
    }

    pub fn entry(&self) -> Option<EntryId> {
        match self {
            Self::InputPlaced { entry }
            | Self::InputDone { entry, .. }
            | Self::WriteDone { entry } => Some(*entry),
            Self::InputUnanswered { entry, .. } => *entry,
            _ => None,
        }
    }

    pub fn answer(&self) -> Option<EntryId> {
        match self {
            Self::InputDone { answer, .. } | Self::ContinueDone { answer } => Some(*answer),
            _ => None,
        }
    }

    pub fn detail(&self) -> Option<&JsonValue> {
        match self {
            Self::InputUnanswered { detail, .. }
            | Self::WriteUnanswered { detail, .. }
            | Self::ContinueUnanswered { detail, .. } => detail.as_ref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawSubmissionRecord", into = "RawSubmissionRecord")]
pub struct SubmissionRecord {
    pub trace: Option<TelemetryCarrier>,
    pub id: SubmissionId,
    pub conversation_id: ConversationId,
    pub request_id: Option<String>,
    pub notify: Option<SubmissionNotify>,
    pub state: SubmissionState,
}

impl SubmissionRecord {
    pub fn status(&self) -> SubmissionStatus {
        self.state.status()
    }

    pub fn is_settled(&self) -> bool {
        matches!(
            self.status(),
            SubmissionStatus::Done | SubmissionStatus::Unanswered
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSubmissionRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trace: Option<TelemetryCarrier>,
    id: SubmissionId,
    conversation_id: ConversationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notify: Option<SubmissionNotify>,
    #[serde(rename = "type")]
    sub_type: String,
    status: SubmissionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answer: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_json"
    )]
    detail: Option<JsonValue>,
}

impl From<SubmissionRecord> for RawSubmissionRecord {
    fn from(rec: SubmissionRecord) -> Self {
        let sub_type = rec.state.type_str().to_owned();
        let status = rec.state.status();
        let (entry, answer, reason, detail) = match rec.state {
            SubmissionState::InputQueued
            | SubmissionState::WriteQueued
            | SubmissionState::ContinuePlaced => (None, None, None, None),
            SubmissionState::InputPlaced { entry } | SubmissionState::WriteDone { entry } => {
                (Some(entry), None, None, None)
            }
            SubmissionState::InputDone { entry, answer } => (Some(entry), Some(answer), None, None),
            SubmissionState::ContinueDone { answer } => (None, Some(answer), None, None),
            SubmissionState::InputUnanswered {
                entry,
                reason,
                detail,
            } => (entry, None, Some(reason), detail),
            SubmissionState::WriteUnanswered { reason, detail }
            | SubmissionState::ContinueUnanswered { reason, detail } => {
                (None, None, Some(reason), detail)
            }
        };
        Self {
            trace: rec.trace,
            id: rec.id,
            conversation_id: rec.conversation_id,
            request_id: rec.request_id,
            notify: rec.notify,
            sub_type,
            status,
            entry,
            answer,
            reason,
            detail,
        }
    }
}

impl TryFrom<RawSubmissionRecord> for SubmissionRecord {
    type Error = String;

    fn try_from(raw: RawSubmissionRecord) -> Result<Self, Self::Error> {
        let state = match (raw.sub_type.as_str(), raw.status) {
            ("input", SubmissionStatus::Queued) => SubmissionState::InputQueued,
            ("input", SubmissionStatus::Placed) => SubmissionState::InputPlaced {
                entry: raw
                    .entry
                    .ok_or_else(|| "placed input submission missing entry".to_owned())?,
            },
            ("input", SubmissionStatus::Done) => SubmissionState::InputDone {
                entry: raw
                    .entry
                    .ok_or_else(|| "done input submission missing entry".to_owned())?,
                answer: raw
                    .answer
                    .ok_or_else(|| "done input submission missing answer".to_owned())?,
            },
            ("input", SubmissionStatus::Unanswered) => SubmissionState::InputUnanswered {
                entry: raw.entry,
                reason: raw
                    .reason
                    .ok_or_else(|| "unanswered input submission missing reason".to_owned())?,
                detail: raw.detail,
            },
            ("write", SubmissionStatus::Queued) => SubmissionState::WriteQueued,
            ("write", SubmissionStatus::Done) => SubmissionState::WriteDone {
                entry: raw
                    .entry
                    .ok_or_else(|| "done write submission missing entry".to_owned())?,
            },
            ("write", SubmissionStatus::Unanswered) => SubmissionState::WriteUnanswered {
                reason: raw
                    .reason
                    .ok_or_else(|| "unanswered write submission missing reason".to_owned())?,
                detail: raw.detail,
            },
            ("continue", SubmissionStatus::Placed) => SubmissionState::ContinuePlaced,
            ("continue", SubmissionStatus::Done) => SubmissionState::ContinueDone {
                answer: raw
                    .answer
                    .ok_or_else(|| "done continue submission missing answer".to_owned())?,
            },
            ("continue", SubmissionStatus::Unanswered) => SubmissionState::ContinueUnanswered {
                reason: raw
                    .reason
                    .ok_or_else(|| "unanswered continue submission missing reason".to_owned())?,
                detail: raw.detail,
            },
            (other_type, other_status) => {
                return Err(format!(
                    "Invalid submission type/status combination: {other_type}/{:?}",
                    other_status
                ));
            }
        };
        Ok(Self {
            trace: raw.trace,
            id: raw.id,
            conversation_id: raw.conversation_id,
            request_id: raw.request_id,
            notify: raw.notify,
            state,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubmissionCreate {
    pub trace: Option<TelemetryCarrier>,
    pub conversation_id: ConversationId,
    pub request_id: Option<String>,
    pub notify: Option<SubmissionNotify>,
    pub state: SubmissionState,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SubmissionSettlement {
    Done {
        answer: EntryId,
    },
    Unanswered {
        reason: String,
        detail: Option<JsonValue>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmissionQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<ConversationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<SubmissionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<ScanOrder>,
}

// ─── Tasks & Signals ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SignalKey {
    pub signal: String,
    pub key: String,
}

impl SignalKey {
    pub fn new(signal: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            signal: signal.into(),
            key: key.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JoinPolicy {
    FailFast,
    AllSettled,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "camelCase")]
pub enum WakeReason {
    Time,
    Expired,
    Signal { signal: String, key: String },
    Tasks { ended: Vec<TaskId> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum TaskOwnership {
    Conversation,
    #[serde(rename_all = "camelCase")]
    Task {
        task_id: TaskId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskAbortReason {
    Restart,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskOutcomeError {
    pub message: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_json"
    )]
    pub detail: Option<JsonValue>,
}

impl TaskOutcomeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            detail: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawTaskOutcome", into = "RawTaskOutcome")]
pub enum TaskOutcome {
    Completed {
        result: JsonValue,
    },
    Failed {
        error: TaskOutcomeError,
        result: Option<JsonValue>,
    },
    Aborted {
        reason: Option<String>,
        result: Option<JsonValue>,
    },
    Orphaned {
        reason: String,
    },
    Faulted {
        error: TaskOutcomeError,
    },
}

#[derive(Serialize, Deserialize)]
struct RawTaskOutcome {
    status: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_json"
    )]
    result: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<TaskOutcomeError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl From<TaskOutcome> for RawTaskOutcome {
    fn from(outcome: TaskOutcome) -> Self {
        match outcome {
            TaskOutcome::Completed { result } => Self {
                status: "completed".to_owned(),
                result: Some(result),
                error: None,
                reason: None,
            },
            TaskOutcome::Failed { error, result } => Self {
                status: "failed".to_owned(),
                result,
                error: Some(error),
                reason: None,
            },
            TaskOutcome::Aborted { reason, result } => Self {
                status: "aborted".to_owned(),
                result,
                error: None,
                reason,
            },
            TaskOutcome::Orphaned { reason } => Self {
                status: "orphaned".to_owned(),
                result: None,
                error: None,
                reason: Some(reason),
            },
            TaskOutcome::Faulted { error } => Self {
                status: "faulted".to_owned(),
                result: None,
                error: Some(error),
                reason: None,
            },
        }
    }
}

impl TryFrom<RawTaskOutcome> for TaskOutcome {
    type Error = String;

    fn try_from(raw: RawTaskOutcome) -> Result<Self, Self::Error> {
        match raw.status.as_str() {
            "completed" => Ok(Self::Completed {
                result: raw.result.unwrap_or(JsonValue::Null),
            }),
            "failed" => Ok(Self::Failed {
                error: raw
                    .error
                    .ok_or_else(|| "failed TaskOutcome missing error".to_owned())?,
                result: raw.result,
            }),
            "aborted" => Ok(Self::Aborted {
                reason: raw.reason,
                result: raw.result,
            }),
            "orphaned" => Ok(Self::Orphaned {
                reason: raw
                    .reason
                    .ok_or_else(|| "orphaned TaskOutcome missing reason".to_owned())?,
            }),
            "faulted" => Ok(Self::Faulted {
                error: raw
                    .error
                    .ok_or_else(|| "faulted TaskOutcome missing error".to_owned())?,
            }),
            other => Err(format!("Unknown TaskOutcome status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Pending,
    Running,
    Waiting,
    Sleeping,
    Completing,
    Terminal,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Sleeping => "sleeping",
            Self::Completing => "completing",
            Self::Terminal => "terminal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawTaskState", into = "RawTaskState")]
pub enum TaskState {
    Pending {
        checkpoint: JsonValue,
        wake: Option<WakeReason>,
    },
    Running {
        checkpoint: JsonValue,
        wake: Option<WakeReason>,
    },
    Waiting {
        checkpoint: JsonValue,
        on: Vec<TaskId>,
        policy: JoinPolicy,
    },
    Sleeping {
        checkpoint: JsonValue,
        until: Option<i64>,
        signals: Option<Vec<SignalKey>>,
    },
    Completing {
        outcome: TaskOutcome,
    },
    Terminal {
        outcome: TaskOutcome,
    },
}

impl TaskState {
    pub fn status(&self) -> TaskStatus {
        match self {
            Self::Pending { .. } => TaskStatus::Pending,
            Self::Running { .. } => TaskStatus::Running,
            Self::Waiting { .. } => TaskStatus::Waiting,
            Self::Sleeping { .. } => TaskStatus::Sleeping,
            Self::Completing { .. } => TaskStatus::Completing,
            Self::Terminal { .. } => TaskStatus::Terminal,
        }
    }

    pub fn checkpoint(&self) -> Option<&JsonValue> {
        match self {
            Self::Pending { checkpoint, .. }
            | Self::Running { checkpoint, .. }
            | Self::Waiting { checkpoint, .. }
            | Self::Sleeping { checkpoint, .. } => Some(checkpoint),
            Self::Completing { .. } | Self::Terminal { .. } => None,
        }
    }

    pub fn outcome(&self) -> Option<&TaskOutcome> {
        match self {
            Self::Completing { outcome } | Self::Terminal { outcome } => Some(outcome),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct RawTaskState {
    status: TaskStatus,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_json"
    )]
    checkpoint: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wake: Option<WakeReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on: Option<Vec<TaskId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<JoinPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signals: Option<Vec<SignalKey>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome: Option<TaskOutcome>,
}

impl From<TaskState> for RawTaskState {
    fn from(state: TaskState) -> Self {
        let status = state.status();
        match state {
            TaskState::Pending { checkpoint, wake } | TaskState::Running { checkpoint, wake } => {
                Self {
                    status,
                    checkpoint: Some(checkpoint),
                    wake,
                    on: None,
                    policy: None,
                    until: None,
                    signals: None,
                    outcome: None,
                }
            }
            TaskState::Waiting {
                checkpoint,
                on,
                policy,
            } => Self {
                status,
                checkpoint: Some(checkpoint),
                wake: None,
                on: Some(on),
                policy: Some(policy),
                until: None,
                signals: None,
                outcome: None,
            },
            TaskState::Sleeping {
                checkpoint,
                until,
                signals,
            } => Self {
                status,
                checkpoint: Some(checkpoint),
                wake: None,
                on: None,
                policy: None,
                until,
                signals,
                outcome: None,
            },
            TaskState::Completing { outcome } | TaskState::Terminal { outcome } => Self {
                status,
                checkpoint: None,
                wake: None,
                on: None,
                policy: None,
                until: None,
                signals: None,
                outcome: Some(outcome),
            },
        }
    }
}

impl TryFrom<RawTaskState> for TaskState {
    type Error = String;

    fn try_from(raw: RawTaskState) -> Result<Self, Self::Error> {
        match raw.status {
            TaskStatus::Pending => Ok(Self::Pending {
                checkpoint: raw
                    .checkpoint
                    .ok_or_else(|| "pending TaskState missing checkpoint".to_owned())?,
                wake: raw.wake,
            }),
            TaskStatus::Running => Ok(Self::Running {
                checkpoint: raw
                    .checkpoint
                    .ok_or_else(|| "running TaskState missing checkpoint".to_owned())?,
                wake: raw.wake,
            }),
            TaskStatus::Waiting => Ok(Self::Waiting {
                checkpoint: raw
                    .checkpoint
                    .ok_or_else(|| "waiting TaskState missing checkpoint".to_owned())?,
                on: raw
                    .on
                    .ok_or_else(|| "waiting TaskState missing `on`".to_owned())?,
                policy: raw
                    .policy
                    .ok_or_else(|| "waiting TaskState missing `policy`".to_owned())?,
            }),
            TaskStatus::Sleeping => Ok(Self::Sleeping {
                checkpoint: raw
                    .checkpoint
                    .ok_or_else(|| "sleeping TaskState missing checkpoint".to_owned())?,
                until: raw.until,
                signals: raw.signals,
            }),
            TaskStatus::Completing => Ok(Self::Completing {
                outcome: raw
                    .outcome
                    .ok_or_else(|| "completing TaskState missing outcome".to_owned())?,
            }),
            TaskStatus::Terminal => Ok(Self::Terminal {
                outcome: raw
                    .outcome
                    .ok_or_else(|| "terminal TaskState missing outcome".to_owned())?,
            }),
        }
    }
}

pub type TaskMemos = BTreeMap<String, JsonValue>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<TelemetryCarrier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<TelemetryCarrier>>,
    pub id: TaskId,
    pub conversation_id: ConversationId,
    pub kind: String,
    pub version: u32,
    pub input: JsonValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<TaskId>,
    pub background: bool,
    pub abort_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abort_reason: Option<TaskAbortReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abandon_on_restart: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarts: Option<u32>,
    pub state: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memos: Option<TaskMemos>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceOption {
    Inherit,
    Root,
    Explicit(TelemetryCarrier),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskOptions {
    pub trace: TraceOption,
    pub links: Option<Vec<TelemetryCarrier>>,
    pub ownership: TaskOwnership,
    pub conversation_id: Option<ConversationId>,
    pub background: bool,
    pub abandon_on_restart: bool,
    pub submission_ids: Option<Vec<SubmissionId>>,
}

impl TaskOptions {
    pub fn conversation_owned(conversation_id: ConversationId) -> Self {
        Self {
            trace: TraceOption::Inherit,
            links: None,
            ownership: TaskOwnership::Conversation,
            conversation_id: Some(conversation_id),
            background: false,
            abandon_on_restart: false,
            submission_ids: None,
        }
    }

    pub fn task_owned(owner_task_id: TaskId) -> Self {
        Self {
            trace: TraceOption::Inherit,
            links: None,
            ownership: TaskOwnership::Task {
                task_id: owner_task_id,
            },
            conversation_id: None,
            background: false,
            abandon_on_restart: false,
            submission_ids: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<ConversationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TaskStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abort_requested: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<ScanOrder>,
}

// ─── Documents ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DocumentScope {
    Session,
    #[serde(rename_all = "camelCase")]
    Conversation {
        conversation_id: ConversationId,
    },
    #[serde(rename_all = "camelCase")]
    Task {
        task_id: TaskId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DocumentHistory {
    Latest,
    Rewindable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DocumentForkPolicy {
    AsOf,
    Current,
    Initial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DocumentSemantics {
    Session,
    Conversation {
        history: DocumentHistory,
        fork: DocumentForkPolicy,
    },
    Task,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CheckpointInfo {
    pub deltas_since_base: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentCreate {
    pub id: DocumentId,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub scope: DocumentScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<DocumentHistory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<DocumentForkPolicy>,
}

impl DocumentCreate {
    pub fn session(id: DocumentId, kind: impl Into<String>, key: Option<String>) -> Self {
        Self {
            id,
            kind: kind.into(),
            key,
            scope: DocumentScope::Session,
            history: None,
            fork: None,
        }
    }

    pub fn conversation(
        id: DocumentId,
        conversation_id: ConversationId,
        kind: impl Into<String>,
        key: Option<String>,
        history: DocumentHistory,
        fork: DocumentForkPolicy,
    ) -> Self {
        Self {
            id,
            kind: kind.into(),
            key,
            scope: DocumentScope::Conversation { conversation_id },
            history: Some(history),
            fork: Some(fork),
        }
    }

    pub fn task(
        id: DocumentId,
        task_id: TaskId,
        kind: impl Into<String>,
        key: Option<String>,
    ) -> Self {
        Self {
            id,
            kind: kind.into(),
            key,
            scope: DocumentScope::Task { task_id },
            history: None,
            fork: None,
        }
    }

    pub fn to_record(&self, created_at: Seq, retired_at: Option<Seq>) -> DocumentRecord {
        DocumentRecord {
            id: self.id,
            kind: self.kind.clone(),
            key: self.key.clone(),
            scope: self.scope,
            history: self.history,
            fork: self.fork,
            created_at,
            retired_at,
        }
    }

    pub fn address(&self) -> DocumentAddress {
        DocumentAddress {
            kind: self.kind.clone(),
            scope: self.scope,
            key: self.key.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentRecord {
    pub id: DocumentId,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub scope: DocumentScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<DocumentHistory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<DocumentForkPolicy>,
    pub created_at: Seq,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<Seq>,
}

impl DocumentRecord {
    pub fn is_current_only(&self) -> bool {
        !matches!(self.scope, DocumentScope::Conversation { .. })
            || self.history == Some(DocumentHistory::Latest)
    }

    pub fn is_alive_at(&self, at: DocumentPoint) -> bool {
        match at {
            DocumentPoint::Current => self.retired_at.is_none(),
            DocumentPoint::Seq(seq) => {
                self.created_at <= seq && self.retired_at.is_none_or(|ret| seq < ret)
            }
        }
    }

    pub fn address(&self) -> DocumentAddress {
        DocumentAddress {
            kind: self.kind.clone(),
            scope: self.scope,
            key: self.key.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DocumentPoint {
    Current,
    Seq(Seq),
}

impl Serialize for DocumentPoint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Current => serializer.serialize_str("current"),
            Self::Seq(seq) => serializer.serialize_i64(*seq),
        }
    }
}

impl<'de> Deserialize<'de> for DocumentPoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = JsonValue::deserialize(deserializer)?;
        match raw {
            JsonValue::String(s) if s == "current" => Ok(Self::Current),
            JsonValue::Number(n) => n
                .as_i64()
                .map(Self::Seq)
                .ok_or_else(|| DeError::custom("DocumentPoint seq must be an integer")),
            _ => Err(DeError::custom(
                "DocumentPoint must be \"current\" or an integer seq",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentAddress {
    pub kind: String,
    pub scope: DocumentScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentQuery {
    pub scope: DocumentScope,
    pub at: DocumentPoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum DocumentContent {
    Base { version: u32, value: JsonObject },
    Delta { version: u32, ops: Vec<DeltaOp> },
}

impl DocumentContent {
    pub fn version(&self) -> u32 {
        match self {
            Self::Base { version, .. } | Self::Delta { version, .. } => *version,
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Base { .. } => "base",
            Self::Delta { .. } => "delta",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentCopySource {
    pub id: DocumentId,
    pub at: DocumentPoint,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredDocument {
    pub record: DocumentRecord,
    pub version: u32,
    pub value: JsonObject,
    pub deltas_since_base: usize,
    #[serde(default)]
    pub latest_seq: Seq,
}

// ─── Storage Writes & Publications ────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum StorageWrite {
    Conversation(ConversationRecord),
    Entry(EntryRecord),
    Task(TaskRecord),
    Submission(SubmissionRecord),
    DocumentCreate {
        record: DocumentCreate,
        version: u32,
        value: JsonObject,
    },
    DocumentCopy {
        record: DocumentCreate,
        source: DocumentCopySource,
    },
    DocumentChange {
        id: DocumentId,
        content: DocumentContent,
        /// Optional optimistic CAS precondition (`None` disables CAS for raw batch writes).
        expected_seq: Option<Seq>,
    },
    DocumentRetire {
        id: DocumentId,
        /// Optional optimistic CAS precondition (`None` disables CAS for raw batch writes).
        expected_seq: Option<Seq>,
    },
}

impl StorageWrite {
    pub fn doc_change(id: DocumentId, content: DocumentContent) -> Self {
        Self::DocumentChange {
            id,
            content,
            expected_seq: None,
        }
    }

    pub fn doc_change_cas(id: DocumentId, content: DocumentContent, expected_seq: Seq) -> Self {
        Self::DocumentChange {
            id,
            content,
            expected_seq: Some(expected_seq),
        }
    }

    pub fn doc_retire(id: DocumentId) -> Self {
        Self::DocumentRetire {
            id,
            expected_seq: None,
        }
    }

    pub fn doc_retire_cas(id: DocumentId, expected_seq: Seq) -> Self {
        Self::DocumentRetire {
            id,
            expected_seq: Some(expected_seq),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitResult {
    pub stored: usize,
    pub refused: Option<ConflictError>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CommitChange {
    Conversation(ConversationRecord),
    Entry(EntryRecord),
    Task(TaskRecord),
    Submission(SubmissionRecord),
    DocumentChange {
        record: DocumentRecord,
        conversation_id: Option<ConversationId>,
        version: u32,
        value: JsonObject,
        ops: Vec<DeltaOp>,
    },
    DocumentRetire {
        record: DocumentRecord,
        conversation_id: Option<ConversationId>,
    },
    DocumentCopy {
        record: DocumentRecord,
        conversation_id: ConversationId,
        source: DocumentCopySource,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommitPublication {
    pub seq: Seq,
    pub changes: Vec<CommitChange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitPersistence {
    Immediate,
    Deferred { within_ms: Option<u64> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitOptions {
    pub persistence: CommitPersistence,
    pub max_cas_retries: usize,
}

impl Default for CommitOptions {
    fn default() -> Self {
        Self {
            persistence: CommitPersistence::Immediate,
            max_cas_retries: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEnd {
    Closed,
    Failed(String),
}

impl fmt::Display for SessionEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("closed"),
            Self::Failed(err) => write!(f, "failed: {err}"),
        }
    }
}
