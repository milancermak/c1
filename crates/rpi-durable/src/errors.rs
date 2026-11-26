use std::fmt;

use rpi_foundation::ContextAborted;
use rpi_telemetry::{SpanErrorDetail, SpanFailure};

use crate::ids::ConversationId;

/// Formats an error without panicking.
pub fn error_message(error: &dyn fmt::Display) -> String {
    error.to_string()
}

/// A transaction read a table after its first table write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadAfterWrite {
    pub operation: String,
    pub message: String,
}

impl ReadAfterWrite {
    pub fn new(operation: impl Into<String>) -> Self {
        let operation = operation.into();
        let message = format!("{operation} cannot read tables after the first table write");
        Self { operation, message }
    }
}

impl fmt::Display for ReadAfterWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReadAfterWrite {}

/// A Storage read rejected an invalid request (unknown conversation, malformed cursor, or current-only history)
/// with no durable effect. Fails only that read, not the Session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRequestError {
    pub message: String,
}

impl StorageRequestError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for StorageRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StorageRequestError {}

/// Durable check or optimistic CAS conflict refusing one commit batch without corrupting state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictError {
    pub message: String,
}

impl ConflictError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ConflictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error: {}", self.message)
    }
}

impl std::error::Error for ConflictError {}

/// The Session failed after an unrecoverable storage or adoption failure; close and reopen it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFailed {
    pub cause: String,
}

impl SessionFailed {
    pub fn new(cause: impl Into<String>) -> Self {
        Self {
            cause: cause.into(),
        }
    }
}

impl fmt::Display for SessionFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Session failed after a storage error; close and reopen it ({})",
            self.cause
        )
    }
}

impl std::error::Error for SessionFailed {}

/// Read-only Session/Harness refused a mutating operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOnlySession {
    pub what: String,
    pub message: String,
}

impl ReadOnlySession {
    pub fn new(what: impl Into<String>) -> Self {
        let what = what.into();
        let message = format!("Read-only Harness: {what} refused");
        Self { what, message }
    }
}

impl fmt::Display for ReadOnlySession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReadOnlySession {}

/// A submission reached a busy conversation and was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationBusy {
    pub conversation_id: ConversationId,
}

impl fmt::Display for ConversationBusy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Conversation {} is busy", self.conversation_id)
    }
}

impl std::error::Error for ConversationBusy {}

/// An input with `whenIdle: "reject"` reached an idle conversation and was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationIdle {
    pub conversation_id: ConversationId,
}

impl fmt::Display for ConversationIdle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Conversation {} is idle", self.conversation_id)
    }
}

impl std::error::Error for ConversationIdle {}

/// Unified error type returned by `Storage` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// Invalid request (`StorageRequestError` in upstream): fails only the individual read, not the Session.
    Request(String),
    /// Caller cancellation: fails only the cancelled read, not the Session.
    Aborted(String),
    /// Storage backend has already been closed.
    Closed(String),
    /// Storage has been fenced by `GatedStorage::fence()`.
    Fenced(String),
    /// Durable commit precondition / CAS / global ID / document action refusal.
    Conflict(String),
    /// Backend failure (SQLite I/O, migration failure, worker disconnect, ID exhaustion, JSON corruption).
    Backend(String),
}

impl StorageError {
    pub fn is_request_or_aborted(&self) -> bool {
        matches!(self, Self::Request(_) | Self::Aborted(_))
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(msg)
            | Self::Aborted(msg)
            | Self::Closed(msg)
            | Self::Fenced(msg)
            | Self::Conflict(msg)
            | Self::Backend(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<StorageRequestError> for StorageError {
    fn from(err: StorageRequestError) -> Self {
        Self::Request(err.message)
    }
}

impl From<ConflictError> for StorageError {
    fn from(err: ConflictError) -> Self {
        Self::Conflict(err.message)
    }
}

impl From<ContextAborted> for StorageError {
    fn from(err: ContextAborted) -> Self {
        Self::Aborted(err.reason)
    }
}

impl SpanFailure for StorageError {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        let name = match self {
            Self::Request(_) => "StorageRequestError",
            Self::Aborted(_) => "AbortError",
            Self::Closed(_) => "StorageClosedError",
            Self::Fenced(_) => "StorageFencedError",
            Self::Conflict(_) => "ConflictError",
            Self::Backend(_) => "StorageError",
        };
        Some(SpanErrorDetail {
            name: name.to_owned(),
            message: self.to_string(),
        })
    }
}

/// Unified error type returned by transactional `Session` and `Tx` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    Storage(StorageError),
    SessionFailed(SessionFailed),
    ReadOnly(ReadOnlySession),
    ReadAfterWrite(ReadAfterWrite),
    Closed(String),
    Aborted(String),
    Transaction(String),
}

impl SessionError {
    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Storage(StorageError::Conflict(_)))
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(err) => Display::fmt(err, f),
            Self::SessionFailed(err) => Display::fmt(err, f),
            Self::ReadOnly(err) => Display::fmt(err, f),
            Self::ReadAfterWrite(err) => Display::fmt(err, f),
            Self::Closed(msg) | Self::Aborted(msg) | Self::Transaction(msg) => f.write_str(msg),
        }
    }
}

use std::fmt::Display;

impl std::error::Error for SessionError {}

impl From<StorageError> for SessionError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<SessionFailed> for SessionError {
    fn from(err: SessionFailed) -> Self {
        Self::SessionFailed(err)
    }
}

impl From<ReadOnlySession> for SessionError {
    fn from(err: ReadOnlySession) -> Self {
        Self::ReadOnly(err)
    }
}

impl From<ReadAfterWrite> for SessionError {
    fn from(err: ReadAfterWrite) -> Self {
        Self::ReadAfterWrite(err)
    }
}

impl From<ContextAborted> for SessionError {
    fn from(err: ContextAborted) -> Self {
        Self::Aborted(err.reason)
    }
}

impl SpanFailure for SessionError {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        match self {
            Self::Storage(err) => err.span_error_detail(),
            Self::SessionFailed(err) => Some(SpanErrorDetail {
                name: "SessionFailed".to_owned(),
                message: err.to_string(),
            }),
            Self::ReadOnly(err) => Some(SpanErrorDetail {
                name: "ReadOnlySession".to_owned(),
                message: err.to_string(),
            }),
            Self::ReadAfterWrite(err) => Some(SpanErrorDetail {
                name: "ReadAfterWrite".to_owned(),
                message: err.to_string(),
            }),
            Self::Closed(msg) => Some(SpanErrorDetail {
                name: "SessionClosed".to_owned(),
                message: msg.clone(),
            }),
            Self::Aborted(msg) => Some(SpanErrorDetail {
                name: "AbortError".to_owned(),
                message: msg.clone(),
            }),
            Self::Transaction(msg) => Some(SpanErrorDetail {
                name: "TransactionError".to_owned(),
                message: msg.clone(),
            }),
        }
    }
}

/// Unified error type returned by `Harness`, `Conversation`, `TaskScheduler`, and strategy traits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurableError {
    Session(SessionError),
    Busy(ConversationBusy),
    Idle(ConversationIdle),
    NotFound(String),
    InvalidArgument(String),
    Aborted(String),
    Closed(String),
    Failed(String),
}

impl DurableError {
    pub fn custom(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::InvalidArgument(message.into())
    }

    pub fn closed(message: impl Into<String>) -> Self {
        Self::Closed(message.into())
    }

    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Busy(_))
    }

    pub fn is_idle(&self) -> bool {
        matches!(self, Self::Idle(_))
    }

    pub fn is_read_only(&self) -> bool {
        matches!(self, Self::Session(SessionError::ReadOnly(_)))
    }
}

impl fmt::Display for DurableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(err) => Display::fmt(err, f),
            Self::Busy(err) => Display::fmt(err, f),
            Self::Idle(err) => Display::fmt(err, f),
            Self::NotFound(msg)
            | Self::InvalidArgument(msg)
            | Self::Aborted(msg)
            | Self::Closed(msg)
            | Self::Failed(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DurableError {}

impl From<SessionError> for DurableError {
    fn from(err: SessionError) -> Self {
        match err {
            SessionError::Aborted(msg) => Self::Aborted(msg),
            SessionError::Closed(msg) => Self::Closed(msg),
            other => Self::Session(other),
        }
    }
}

impl From<StorageError> for DurableError {
    fn from(err: StorageError) -> Self {
        Self::Session(SessionError::Storage(err))
    }
}

impl From<ConversationBusy> for DurableError {
    fn from(err: ConversationBusy) -> Self {
        Self::Busy(err)
    }
}

impl From<ConversationIdle> for DurableError {
    fn from(err: ConversationIdle) -> Self {
        Self::Idle(err)
    }
}

impl From<ReadOnlySession> for DurableError {
    fn from(err: ReadOnlySession) -> Self {
        Self::Session(SessionError::ReadOnly(err))
    }
}

impl From<ReadAfterWrite> for DurableError {
    fn from(err: ReadAfterWrite) -> Self {
        Self::Session(SessionError::ReadAfterWrite(err))
    }
}

impl From<SessionFailed> for DurableError {
    fn from(err: SessionFailed) -> Self {
        Self::Session(SessionError::SessionFailed(err))
    }
}

impl From<ContextAborted> for DurableError {
    fn from(err: ContextAborted) -> Self {
        Self::Aborted(err.reason)
    }
}

impl From<String> for DurableError {
    fn from(msg: String) -> Self {
        Self::Failed(msg)
    }
}

impl From<&str> for DurableError {
    fn from(msg: &str) -> Self {
        Self::Failed(msg.to_owned())
    }
}

impl SpanFailure for DurableError {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        match self {
            Self::Session(err) => err.span_error_detail(),
            Self::Busy(err) => Some(SpanErrorDetail {
                name: "ConversationBusy".to_owned(),
                message: err.to_string(),
            }),
            Self::Idle(err) => Some(SpanErrorDetail {
                name: "ConversationIdle".to_owned(),
                message: err.to_string(),
            }),
            Self::NotFound(msg) => Some(SpanErrorDetail {
                name: "NotFoundError".to_owned(),
                message: msg.clone(),
            }),
            Self::InvalidArgument(msg) => Some(SpanErrorDetail {
                name: "RangeError".to_owned(),
                message: msg.clone(),
            }),
            Self::Aborted(msg) => Some(SpanErrorDetail {
                name: "AbortError".to_owned(),
                message: msg.clone(),
            }),
            Self::Closed(msg) => Some(SpanErrorDetail {
                name: "HarnessClosed".to_owned(),
                message: msg.clone(),
            }),
            Self::Failed(msg) => Some(SpanErrorDetail {
                name: "DurableError".to_owned(),
                message: msg.clone(),
            }),
        }
    }
}
