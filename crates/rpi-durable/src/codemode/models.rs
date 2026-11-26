use std::sync::Arc;

use rpi_ai::utils::assistant_content_text;
use rpi_ai::{
    Message, SimpleStreamOptions, StopReason, StreamContext, StreamOptions, TextContent,
    UserContent, UserContentBlock, UserMessage,
};
use rpi_codemode::GlobalDeclaration;
use rpi_foundation::JsonValue;
use serde::Deserialize;

use crate::errors::DurableError;
use crate::harness::types::ToolExecuteContext;
use crate::storage::BoxFuture;

pub type CodemodeGlobalExecutor = Arc<
    dyn Fn(Option<JsonValue>, ToolExecuteContext) -> BoxFuture<'static, Result<Option<JsonValue>, DurableError>>
        + Send
        + Sync,
>;

/// Host global function exposed inside `codemode` scripts (e.g., `ai.complete(...)`).
#[derive(Clone)]
pub struct CodemodeGlobal {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Option<JsonValue>,
    pub output_schema: Option<JsonValue>,
    pub signature: Option<String>,
    pub spread: bool,
    pub execute: CodemodeGlobalExecutor,
}

impl std::fmt::Debug for CodemodeGlobal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodemodeGlobal")
            .field("name", &self.name)
            .field("spread", &self.spread)
            .finish()
    }
}

impl CodemodeGlobal {
    pub fn to_declaration(&self) -> GlobalDeclaration {
        GlobalDeclaration {
            name: self.name.clone(),
            description: self.description.clone(),
            input_schema: self.input_schema.clone(),
            output_schema: self.output_schema.clone(),
            signature: self.signature.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AiCompleteArgs {
    provider: String,
    model_id: String,
    prompt: String,
    #[serde(default)]
    max_tokens: Option<u32>,
}

/// Optional `ai.complete` global allowing `codemode` scripts to invoke `Models::complete_simple`.
pub fn create_ai_complete_global() -> CodemodeGlobal {
    CodemodeGlobal {
        name: "ai.complete".to_owned(),
        description: Some("Run a one-shot text completion against a configured model.".to_owned()),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {
                "provider": { "type": "string" },
                "modelId": { "type": "string" },
                "prompt": { "type": "string" },
                "maxTokens": { "type": "integer" }
            },
            "required": ["provider", "modelId", "prompt"]
        })),
        output_schema: Some(serde_json::json!({ "type": "string" })),
        signature: None,
        spread: false,
        execute: Arc::new(|raw_args, ctx| {
            Box::pin(async move {
                let raw = raw_args.unwrap_or(JsonValue::Null);
                let args: AiCompleteArgs = serde_json::from_value(raw)
                    .map_err(|e| DurableError::invalid_argument(format!("Invalid ai.complete args: {e}")))?;
                let model = ctx
                    .models
                    .get_model(&args.provider, &args.model_id)
                    .ok_or_else(|| {
                        DurableError::not_found(format!(
                            "Model {}/{} not found",
                            args.provider, args.model_id
                        ))
                    })?;
                let stream_ctx = StreamContext {
                    system_prompt: None,
                    messages: vec![Message::User(UserMessage {
                        content: UserContent::Blocks(vec![UserContentBlock::Text(
                            TextContent::new(args.prompt),
                        )]),
                        timestamp: ctx.session.now_ms(),
                    })],
                    tools: None,
                };
                let opts = SimpleStreamOptions {
                    stream: StreamOptions {
                        max_tokens: args.max_tokens.map(u64::from),
                        signal: ctx.context.abort_signal().cloned(),
                        telemetry: Some(ctx.context.telemetry().clone()),
                        ..StreamOptions::default()
                    },
                    reasoning: None,
                    thinking_budgets: None,
                    ..SimpleStreamOptions::default()
                };
                let reply = ctx.models.complete_simple(&model, &stream_ctx, &opts).await;
                if reply.stop_reason == StopReason::Error {
                    return Err(DurableError::custom(
                        reply
                            .error_message
                            .unwrap_or_else(|| "ai.complete failed".to_owned()),
                    ));
                }
                Ok(Some(JsonValue::String(assistant_content_text(
                    &reply.content,
                    "\n",
                ))))
            })
        }),
    }
}
