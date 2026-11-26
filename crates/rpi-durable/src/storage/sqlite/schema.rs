use std::sync::LazyLock;

pub use rpi_foundation::validate_sqlite_schema_prefix;

use crate::errors::StorageError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteTables {
    pub durable_schema: String,
    pub durable_metadata: String,
    pub record_ids: String,
    pub conversations: String,
    pub entries: String,
    pub tasks: String,
    pub submissions: String,
    pub documents: String,
    pub document_revisions: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteIndexes {
    pub conversations_by_owner_conversation: String,
    pub conversations_by_owner_task: String,
    pub entries_by_conversation: String,
    pub entry_heads_by_conversation: String,
    pub tasks_by_status: String,
    pub tasks_by_conversation: String,
    pub tasks_by_kind: String,
    pub tasks_by_abort_requested: String,
    pub tasks_by_background: String,
    pub submissions_by_request: String,
    pub submissions_by_conversation: String,
    pub submissions_by_status: String,
    pub documents_by_address: String,
    pub documents_by_scope: String,
    pub documents_by_scope_kind: String,
    pub document_revisions_by_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSchema {
    pub tables: SqliteTables,
    pub indexes: SqliteIndexes,
}

fn build_schema(p: &str) -> SqliteSchema {
    SqliteSchema {
        tables: SqliteTables {
            durable_schema: format!("{p}durable_schema"),
            durable_metadata: format!("{p}durable_metadata"),
            record_ids: format!("{p}record_ids"),
            conversations: format!("{p}conversations"),
            entries: format!("{p}entries"),
            tasks: format!("{p}tasks"),
            submissions: format!("{p}submissions"),
            documents: format!("{p}documents"),
            document_revisions: format!("{p}document_revisions"),
        },
        indexes: SqliteIndexes {
            conversations_by_owner_conversation: format!("{p}conversations_by_owner_conversation"),
            conversations_by_owner_task: format!("{p}conversations_by_owner_task"),
            entries_by_conversation: format!("{p}entries_by_conversation"),
            entry_heads_by_conversation: format!("{p}entry_heads_by_conversation"),
            tasks_by_status: format!("{p}tasks_by_status"),
            tasks_by_conversation: format!("{p}tasks_by_conversation"),
            tasks_by_kind: format!("{p}tasks_by_kind"),
            tasks_by_abort_requested: format!("{p}tasks_by_abort_requested"),
            tasks_by_background: format!("{p}tasks_by_background"),
            submissions_by_request: format!("{p}submissions_by_request"),
            submissions_by_conversation: format!("{p}submissions_by_conversation"),
            submissions_by_status: format!("{p}submissions_by_status"),
            documents_by_address: format!("{p}documents_by_address"),
            documents_by_scope: format!("{p}documents_by_scope"),
            documents_by_scope_kind: format!("{p}documents_by_scope_kind"),
            document_revisions_by_kind: format!("{p}document_revisions_by_kind"),
        },
    }
}

/// Build the SQLite table and index identifiers matching `@earendil-works/pi-durable/storage/sqlite/schema`.
pub fn create_sqlite_schema(prefix: Option<&str>) -> Result<SqliteSchema, StorageError> {
    if let Some(p) = prefix {
        validate_sqlite_schema_prefix(p).map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(build_schema(p))
    } else {
        Ok(build_schema(""))
    }
}

pub static DEFAULT_SQLITE_SCHEMA: LazyLock<SqliteSchema> = LazyLock::new(|| build_schema(""));
