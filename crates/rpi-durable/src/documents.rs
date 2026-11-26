use std::marker::PhantomData;
use std::sync::Arc;

use rpi_foundation::{DeltaOp, JsonObject, JsonValue, copy_json};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::errors::SessionError;
use crate::ids::DocumentId;
use crate::types::{
    CheckpointInfo, DocumentAddress, DocumentCreate, DocumentForkPolicy, DocumentHistory,
    DocumentRecord, DocumentScope, DocumentSemantics, StoredDocument,
};

pub type DocInitialFn =
    Arc<dyn Fn(Option<&JsonValue>) -> Result<JsonObject, String> + Send + Sync>;
pub type DocMigrateFn =
    Arc<dyn Fn(&JsonObject, u32) -> Result<JsonObject, String> + Send + Sync + 'static>;
pub type DocCheckpointFn =
    Arc<dyn Fn(&JsonObject, &[DeltaOp], CheckpointInfo) -> bool + Send + Sync + 'static>;

/// Runtime definition for a singleton or family document (`@earendil-works/pi-durable/documents`).
#[derive(Clone)]
pub struct DocSpec {
    pub kind: String,
    pub version: u32,
    pub semantics: DocumentSemantics,
    pub is_family: bool,
    pub initial: DocInitialFn,
    pub migrate: Option<DocMigrateFn>,
    pub checkpoint_when: DocCheckpointFn,
}

impl std::fmt::Debug for DocSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocSpec")
            .field("kind", &self.kind)
            .field("version", &self.version)
            .field("semantics", &self.semantics)
            .field("is_family", &self.is_family)
            .finish()
    }
}

/// Typed singleton document token (`SessionDocToken`, `ConversationDocToken`, `TaskDocToken`).
#[derive(Debug, Clone)]
pub struct DocToken<T = JsonObject> {
    pub spec: DocSpec,
    _marker: PhantomData<fn() -> T>,
}

impl<T> DocToken<T> {
    pub const fn from_spec(spec: DocSpec) -> Self {
        Self {
            spec,
            _marker: PhantomData,
        }
    }
}

/// Typed keyed document family token (`SessionDocFamilyToken`, etc.).
#[derive(Debug, Clone)]
pub struct DocFamilyToken<T = JsonObject, S = JsonValue> {
    pub spec: DocSpec,
    _marker: PhantomData<fn(S) -> T>,
}

impl<T, S> DocFamilyToken<T, S> {
    pub const fn from_spec(spec: DocSpec) -> Self {
        Self {
            spec,
            _marker: PhantomData,
        }
    }
}

pub struct DocDefinition<T> {
    pub kind: String,
    pub version: u32,
    pub semantics: DocumentSemantics,
    pub initial: Box<dyn Fn() -> T + Send + Sync>,
    pub migrate: Option<DocMigrateFn>,
    pub checkpoint_when: Option<DocCheckpointFn>,
}

pub struct DocFamilyDefinition<T, S> {
    pub kind: String,
    pub version: u32,
    pub semantics: DocumentSemantics,
    pub initial: Box<dyn Fn(&S) -> T + Send + Sync>,
    pub migrate: Option<DocMigrateFn>,
    pub checkpoint_when: Option<DocCheckpointFn>,
}

fn default_checkpoint() -> DocCheckpointFn {
    Arc::new(|_val, _ops, info| info.deltas_since_base >= 64)
}

fn serialize_root_object<T: Serialize>(kind: &str, value: &T) -> Result<JsonObject, String> {
    match serde_json::to_value(value).map_err(|e| e.to_string())? {
        JsonValue::Object(map) => Ok(map),
        _ => Err(format!("Document {kind} root value must serialize to a JSON object")),
    }
}

/// Defines a typed singleton document token.
pub fn define_doc<T>(def: DocDefinition<T>) -> Result<DocToken<T>, String>
where
    T: Serialize + DeserializeOwned + Send + Sync + 'static,
{
    if def.version < 1 {
        return Err(format!(
            "Document {} version must be a positive integer",
            def.kind
        ));
    }
    let kind_name = def.kind.clone();
    let init_fn = def.initial;
    let spec = DocSpec {
        kind: def.kind,
        version: def.version,
        semantics: def.semantics,
        is_family: false,
        initial: Arc::new(move |_seed| {
            let val = init_fn();
            serialize_root_object(&kind_name, &val)
        }),
        migrate: def.migrate,
        checkpoint_when: def.checkpoint_when.unwrap_or_else(default_checkpoint),
    };
    Ok(DocToken {
        spec,
        _marker: PhantomData,
    })
}

/// Defines a typed keyed document family token.
pub fn define_doc_family<T, S>(def: DocFamilyDefinition<T, S>) -> Result<DocFamilyToken<T, S>, String>
where
    T: Serialize + DeserializeOwned + Send + Sync + 'static,
    S: Serialize + DeserializeOwned + Send + Sync + 'static,
{
    if def.version < 1 {
        return Err(format!(
            "Document {} version must be a positive integer",
            def.kind
        ));
    }
    let kind_name = def.kind.clone();
    let init_fn = def.initial;
    let spec = DocSpec {
        kind: def.kind,
        version: def.version,
        semantics: def.semantics,
        is_family: true,
        initial: Arc::new(move |seed| {
            let raw_seed = seed
                .cloned()
                .ok_or_else(|| format!("Document family {kind_name} requires a seed"))?;
            let typed_seed: S = serde_json::from_value(raw_seed).map_err(|e| e.to_string())?;
            let val = init_fn(&typed_seed);
            serialize_root_object(&kind_name, &val)
        }),
        migrate: def.migrate,
        checkpoint_when: def.checkpoint_when.unwrap_or_else(default_checkpoint),
    };
    Ok(DocFamilyToken {
        spec,
        _marker: PhantomData,
    })
}

/// Stable JSON string identity of one logical document address (`JSON.stringify([kind, scopeKind, owner, key ?? null])`).
pub fn address_id(address: &DocumentAddress) -> String {
    let (scope_kind, owner) = match address.scope {
        DocumentScope::Session => ("session", JsonValue::Null),
        DocumentScope::Conversation { conversation_id } => {
            ("conversation", JsonValue::from(conversation_id))
        }
        DocumentScope::Task { task_id } => ("task", JsonValue::from(task_id)),
    };
    let key_val = match &address.key {
        Some(k) => JsonValue::String(k.clone()),
        None => JsonValue::Null,
    };
    let tuple = JsonValue::Array(vec![
        JsonValue::String(address.kind.clone()),
        JsonValue::String(scope_kind.to_owned()),
        owner,
        key_val,
    ]);
    serde_json::to_string(&tuple).unwrap_or_default()
}

pub fn record_address_id(record: &DocumentRecord) -> String {
    address_id(&record.address())
}

pub fn create_address_id(create: &DocumentCreate) -> String {
    address_id(&create.address())
}

/// Builds the `DocumentCreate` record for a new incarnation at `address`.
pub fn document_create(
    spec: &DocSpec,
    address: &DocumentAddress,
    id: DocumentId,
) -> Result<DocumentCreate, SessionError> {
    match (address.scope, spec.semantics) {
        (DocumentScope::Session, DocumentSemantics::Session) => Ok(DocumentCreate::session(
            id,
            address.kind.clone(),
            address.key.clone(),
        )),
        (DocumentScope::Task { task_id }, DocumentSemantics::Task) => Ok(DocumentCreate::task(
            id,
            task_id,
            address.kind.clone(),
            address.key.clone(),
        )),
        (
            DocumentScope::Conversation { conversation_id },
            DocumentSemantics::Conversation { history, fork },
        ) => Ok(DocumentCreate::conversation(
            id,
            conversation_id,
            address.kind.clone(),
            address.key.clone(),
            history,
            fork,
        )),
        _ => Err(SessionError::Transaction(format!(
            "Document {} scope does not match definition semantics",
            address.kind
        ))),
    }
}

/// Rejects typed access whose token disagrees with the persisted scope, history, or fork semantics.
pub fn check_record_scope(spec: &DocSpec, record: &DocumentRecord) -> Result<(), SessionError> {
    let matches_semantics = match (record.scope, spec.semantics) {
        (DocumentScope::Session, DocumentSemantics::Session) => true,
        (DocumentScope::Task { .. }, DocumentSemantics::Task) => true,
        (
            DocumentScope::Conversation { .. },
            DocumentSemantics::Conversation {
                history: expected_history,
                fork: expected_fork,
            },
        ) => record.history == Some(expected_history) && record.fork == Some(expected_fork),
        _ => false,
    };
    if !matches_semantics {
        return Err(SessionError::Transaction(format!(
            "Document {} ({}) does not match the supplied definition semantics",
            record.id, record.kind
        )));
    }
    Ok(())
}

/// Rejects typed access to a stored version the supplied definition cannot use.
pub fn check_record_version(
    spec: &DocSpec,
    record: &DocumentRecord,
    stored_version: u32,
) -> Result<(), SessionError> {
    if stored_version > spec.version {
        return Err(SessionError::Transaction(format!(
            "Document {} ({}) has newer version {} than {}",
            record.id, record.kind, stored_version, spec.version
        )));
    }
    if stored_version < spec.version && spec.migrate.is_none() {
        return Err(SessionError::Transaction(format!(
            "Document {} ({}) requires migration from version {}",
            record.id, record.kind, stored_version
        )));
    }
    Ok(())
}

/// Validates and materializes a detached stored value for typed access.
pub fn materialize_document(
    spec: &DocSpec,
    stored: &StoredDocument,
) -> Result<JsonObject, SessionError> {
    materialize_document_value(spec, &stored.record, stored.version, &stored.value)
}

pub fn materialize_document_value(
    spec: &DocSpec,
    record: &DocumentRecord,
    stored_version: u32,
    value: &JsonObject,
) -> Result<JsonObject, SessionError> {
    check_record_scope(spec, record)?;
    check_record_version(spec, record, stored_version)?;
    if stored_version == spec.version {
        return Ok(value.clone());
    }
    let Some(migrate) = &spec.migrate else {
        return Err(SessionError::Transaction(format!(
            "Document {} ({}) requires migration from version {}",
            record.id, record.kind, stored_version
        )));
    };
    let migrated = migrate(value, stored_version).map_err(SessionError::Transaction)?;
    match copy_json(&JsonValue::Object(migrated)) {
        JsonValue::Object(map) => Ok(map),
        _ => Err(SessionError::Transaction(format!(
            "Document {} migration must return a JSON object",
            record.kind
        ))),
    }
}

/// Helper constructor for rewindable conversation document semantics.
pub const fn rewindable_semantics(fork: DocumentForkPolicy) -> DocumentSemantics {
    DocumentSemantics::Conversation {
        history: DocumentHistory::Rewindable,
        fork,
    }
}

/// Helper constructor for latest-only conversation document semantics.
pub const fn latest_semantics(fork: DocumentForkPolicy) -> DocumentSemantics {
    DocumentSemantics::Conversation {
        history: DocumentHistory::Latest,
        fork,
    }
}
