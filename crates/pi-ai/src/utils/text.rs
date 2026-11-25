use crate::types::{
    AssistantContentBlock, SystemContent, SystemMessage, SystemTextBlock, UserContent,
    UserContentBlock,
};

pub fn system_content_text(content: &SystemContent, separator: &str) -> String {
    match content {
        SystemContent::Text(s) => s.clone(),
        SystemContent::Blocks(blocks) => blocks
            .iter()
            .map(|SystemTextBlock::Text(t)| t.text.as_str())
            .collect::<Vec<_>>()
            .join(separator),
    }
}

pub fn user_content_text(content: &UserContent, separator: &str) -> String {
    match content {
        UserContent::Text(s) => s.clone(),
        UserContent::Blocks(blocks) => blocks
            .iter()
            .filter_map(|b| match b {
                UserContentBlock::Text(t) => Some(t.text.as_str()),
                UserContentBlock::Image(_) => None,
            })
            .collect::<Vec<_>>()
            .join(separator),
    }
}

pub fn assistant_content_text(content: &[AssistantContentBlock], separator: &str) -> String {
    content
        .iter()
        .filter_map(|b| match b {
            AssistantContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(separator)
}

/// Renders a system message as a complete prompt: base content followed by non-null sections.
pub fn get_system_message_text(message: &SystemMessage) -> String {
    let mut parts = Vec::new();
    let head = system_content_text(&message.content, "\n");
    if !head.is_empty() {
        parts.push(head);
    }
    if let Some(sections) = &message.sections {
        for text in sections.values().flatten() {
            if !text.is_empty() {
                parts.push(text.clone());
            }
        }
    }
    parts.join("\n\n")
}

/// Renders a mid-conversation `SystemMessage` update with explicit section framing.
pub fn render_system_message_update(message: &SystemMessage) -> String {
    let mut parts = Vec::new();
    let head = system_content_text(&message.content, "\n");
    if !head.is_empty() {
        parts.push(head);
    }
    if let Some(sections) = &message.sections {
        for (name, value) in sections {
            match value {
                None => parts.push(format!("Removed system prompt section \"{name}\".")),
                Some(body) => parts.push(format!(
                    "Updated system prompt section \"{name}\":\n\n{body}"
                )),
            }
        }
    }
    parts.join("\n\n")
}

/// UTF-8 character-safe owned substring slice (`text[start_char..end_char]`).
pub fn owned_slice(text: &str, start_chars: usize, max_chars: usize) -> String {
    text.chars().skip(start_chars).take(max_chars).collect()
}
