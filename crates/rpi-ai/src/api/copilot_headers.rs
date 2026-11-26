use std::collections::BTreeMap;

use crate::types::{Message, UserContent, UserContentBlock};

/// Infers GitHub Copilot `X-Initiator` header (`"user"` vs `"agent"`).
pub fn infer_copilot_initiator(messages: &[Message]) -> &'static str {
    match messages.last() {
        Some(msg) if !matches!(msg, Message::User(_)) => "agent",
        _ => "user",
    }
}

/// Returns true when any `User` or `ToolResult` message in `messages` carries an image block.
pub fn has_copilot_vision_input(messages: &[Message]) -> bool {
    messages.iter().any(|msg| match msg {
        Message::User(u) => match &u.content {
            UserContent::Text(_) => false,
            UserContent::Blocks(blocks) => blocks
                .iter()
                .any(|b| matches!(b, UserContentBlock::Image(_))),
        },
        Message::ToolResult(tr) => tr
            .content
            .iter()
            .any(|b| matches!(b, UserContentBlock::Image(_))),
        _ => false,
    })
}

/// Builds GitHub Copilot dynamic request headers (`buildCopilotDynamicHeaders` in upstream).
pub fn build_copilot_dynamic_headers(
    messages: &[Message],
    has_images: bool,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert(
        "X-Initiator".to_owned(),
        infer_copilot_initiator(messages).to_owned(),
    );
    headers.insert("Openai-Intent".to_owned(), "conversation-edits".to_owned());
    if has_images {
        headers.insert("Copilot-Vision-Request".to_owned(), "true".to_owned());
    }
    headers
}
