use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::errors::StorageError;
use crate::types::{DocumentAddress, DocumentRecord, DocumentScope};

pub fn parse_json<T: DeserializeOwned>(raw: &str) -> Result<T, StorageError> {
    serde_json::from_str(raw).map_err(|e| StorageError::Backend(e.to_string()))
}

pub fn encode_json<T: Serialize>(value: &T) -> Result<String, StorageError> {
    serde_json::to_string(value).map_err(|e| StorageError::Backend(e.to_string()))
}

/// Encodes an indexed string column via JSON serialization (`JSON.stringify`), matching upstream `encodeIndexedString`.
pub fn encode_indexed_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeColumns {
    pub scope_kind: &'static str,
    pub owner_id: i64,
}

pub fn scope_columns(scope: &DocumentScope) -> ScopeColumns {
    match scope {
        DocumentScope::Session => ScopeColumns {
            scope_kind: "session",
            owner_id: 0,
        },
        DocumentScope::Conversation { conversation_id } => ScopeColumns {
            scope_kind: "conversation",
            owner_id: *conversation_id,
        },
        DocumentScope::Task { task_id } => ScopeColumns {
            scope_kind: "task",
            owner_id: *task_id,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressParts {
    pub kind: String,
    pub scope_kind: &'static str,
    pub owner_id: i64,
    pub family: i64,
    pub key_value: String,
}

pub fn address_parts(address: &DocumentAddress) -> AddressParts {
    let scope = scope_columns(&address.scope);
    AddressParts {
        kind: encode_indexed_string(&address.kind),
        scope_kind: scope.scope_kind,
        owner_id: scope.owner_id,
        family: i64::from(address.key.is_some()),
        key_value: encode_indexed_string(address.key.as_deref().unwrap_or("")),
    }
}

pub fn address_columns_key(
    kind: &str,
    scope_kind: &str,
    owner_id: i64,
    family: i64,
    key_value: &str,
) -> String {
    serde_json::to_string(&serde_json::json!([
        kind, scope_kind, owner_id, family, key_value
    ]))
    .unwrap_or_default()
}

pub fn address_key(address: &DocumentAddress) -> String {
    let parts = address_parts(address);
    address_columns_key(
        &parts.kind,
        parts.scope_kind,
        parts.owner_id,
        parts.family,
        &parts.key_value,
    )
}

pub fn is_current_only(record: &DocumentRecord) -> bool {
    record.is_current_only()
}
