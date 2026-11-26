use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use rpi_foundation::{JsonObject, JsonValue};
use rpi_schema::{obj_open, opt, req, str_schema, unknown_schema};
use serde::{Deserialize, Serialize};

use crate::documents::{DocSpec, DocToken, latest_semantics};
use crate::harness::gateway::{GatewayCapabilityViolation, ToolCallSource};
use crate::ids::{ConversationId, TaskId};
use crate::signals::{SignalDefinition, SignalToken, define_builtin_signal};
use crate::types::DocumentForkPolicy;

pub const PARKS_DOC_KIND: &str = "pi.parks";
pub const PARK_RESOLUTION_SIGNAL_NAME: &str = "pi.park-resolution";

/// Lifecycle status of a durably parked tool invocation in `ParksDoc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParkStatus {
    Pending,
    Approved,
    Denied,
}

/// Operator resolution applied to a parked tool call via `resolve_park`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
pub enum ParkResolution {
    #[serde(rename_all = "camelCase")]
    Approve {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        modified_args: Option<JsonValue>,
    },
    #[serde(rename_all = "camelCase")]
    Deny {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_violation: Option<GatewayCapabilityViolation>,
    },
}

/// Record stored per `call_id` inside `ParksDoc.parks`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParkedToolEntry {
    pub call_id: String,
    pub task_id: TaskId,
    pub conversation_id: ConversationId,
    pub tool_name: String,
    pub arguments: JsonValue,
    pub source: ToolCallSource,
    pub payload: JsonValue,
    pub status: ParkStatus,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<ParkResolution>,
}

/// Root JSON value of `pi.parks` v1.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParksState {
    #[serde(default)]
    pub parks: BTreeMap<String, ParkedToolEntry>,
}

/// Returns the singleton `pi.parks` conversation document token.
pub fn parks_doc() -> &'static DocToken<ParksState> {
    static DOC: OnceLock<DocToken<ParksState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: PARKS_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("parks".to_owned(), JsonValue::Object(JsonObject::new()));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|val, _ops, _info| {
                val.get("parks")
                    .and_then(JsonValue::as_object)
                    .is_none_or(JsonObject::is_empty)
            }),
        })
    })
}

/// Returns the built-in `pi.park-resolution` signal token delivered by `resolve_park`.
pub fn park_resolution_signal() -> &'static SignalToken<ParkResolution> {
    static SIG: OnceLock<SignalToken<ParkResolution>> = OnceLock::new();
    SIG.get_or_init(|| {
        let schema = obj_open([
            ("action", req(str_schema())),
            ("modifiedArgs", opt(unknown_schema())),
            ("message", opt(str_schema())),
            ("capabilityViolation", opt(unknown_schema())),
        ]);
        define_builtin_signal(SignalDefinition {
            name: PARK_RESOLUTION_SIGNAL_NAME.to_owned(),
            version: 1,
            schema,
            migrate: None,
        })
    })
}

/// Upstream `ToolPark` suspension marker allowing tools/hooks to suspend execution durably.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolPark {
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<JsonValue>,
}

impl ToolPark {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            payload: None,
        }
    }

    pub fn with_payload(mut self, payload: JsonValue) -> Self {
        self.payload = Some(payload);
        self
    }
}

impl fmt::Display for ToolPark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for ToolPark {}
