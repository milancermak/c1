use rpi_ai::utils::{
    get_current_system_message, get_current_system_prompt, get_current_tools, normalize_context,
};
use rpi_ai::{Message, StreamContext, SystemMessage, Tool};

use crate::harness::context::read_context_session;
use crate::ids::ConversationId;
use crate::session::Session;

/// Resolved transcript snapshot ready for `Models::stream_simple` or `CompactionStrategy`
/// (including warm-prefix fork compaction where the exact cached prefix `system_message` + `tools` + `messages` is preserved).
#[derive(Debug, Clone, Default)]
pub struct ResolvedTranscript {
    pub system_message: Option<SystemMessage>,
    pub system_prompt: Option<String>,
    pub tools: Vec<Tool>,
    pub messages: Vec<Message>,
    pub raw_messages: Vec<Message>,
}

impl ResolvedTranscript {
    pub fn from_messages(raw_messages: Vec<Message>) -> Self {
        let normalized = normalize_context(&StreamContext {
            system_prompt: None,
            messages: raw_messages.clone(),
            tools: None,
        });
        let system_message = get_current_system_message(&normalized.messages);
        let raw_prompt = get_current_system_prompt(&normalized.messages);
        let system_prompt = if raw_prompt.is_empty() && system_message.is_none() {
            None
        } else {
            Some(raw_prompt)
        };
        let tools = get_current_tools(&normalized.messages);
        Self {
            system_message,
            system_prompt,
            tools,
            messages: normalized.messages,
            raw_messages,
        }
    }

    pub fn to_stream_context(&self) -> StreamContext {
        StreamContext {
            system_prompt: None,
            messages: self.messages.clone(),
            tools: None,
        }
    }
}

pub async fn resolve_conversation_transcript(
    session: &Session,
    conversation_id: ConversationId,
    context: &rpi_foundation::Context,
) -> Result<ResolvedTranscript, crate::errors::SessionError> {
    let view = read_context_session(session, conversation_id, context).await?;
    Ok(ResolvedTranscript::from_messages(view.messages))
}
