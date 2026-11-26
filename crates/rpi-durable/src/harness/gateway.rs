use rpi_foundation::{Context, JsonValue};
use serde::{Deserialize, Serialize};

use crate::errors::DurableError;
use crate::ids::{ConversationId, TaskId};
use crate::session::Session;
use crate::storage::BoxFuture;

/// Origin of a tool invocation evaluated by `MandatoryToolGateway`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ToolCallSource {
    Model,
    Direct,
    Codemode,
}

impl ToolCallSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Direct => "direct",
            Self::Codemode => "codemode",
        }
    }
}

/// Structured capability-denied metadata returned when `MandatoryToolGateway` denies a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayCapabilityViolation {
    pub kind: String,
    pub target: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_grant: Option<String>,
}

/// Authorization decision returned by `MandatoryToolGateway::authorize`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum GatewayDecision {
    #[serde(rename_all = "camelCase")]
    Allow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        modified_args: Option<JsonValue>,
    },
    #[serde(rename_all = "camelCase")]
    Park {
        park_payload: JsonValue,
    },
    #[serde(rename_all = "camelCase")]
    Deny {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_violation: Option<GatewayCapabilityViolation>,
    },
}

/// Invocation context supplied to `MandatoryToolGateway::authorize`.
#[derive(Clone)]
pub struct ToolGatewayContext {
    pub conversation_id: ConversationId,
    pub task_id: TaskId,
    pub call_id: String,
    pub tool_name: String,
    pub arguments: JsonValue,
    pub source: ToolCallSource,
    pub session: Session,
    pub context: Context,
}

impl std::fmt::Debug for ToolGatewayContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolGatewayContext")
            .field("conversation_id", &self.conversation_id)
            .field("task_id", &self.task_id)
            .field("call_id", &self.call_id)
            .field("tool_name", &self.tool_name)
            .field("arguments", &self.arguments)
            .field("source", &self.source)
            .finish()
    }
}

/// Unconditional security & authorization gateway evaluated below all `AgentDoc` extensions
/// on every tool invocation (`Model`, `Direct`, and nested `Codemode` calls).
pub trait MandatoryToolGateway: Send + Sync + 'static {
    fn authorize<'a>(
        &'a self,
        ctx: ToolGatewayContext,
    ) -> BoxFuture<'a, Result<GatewayDecision, DurableError>>;
}
