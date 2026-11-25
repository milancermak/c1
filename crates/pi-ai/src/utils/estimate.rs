use serde::{Deserialize, Serialize};

use crate::types::{
    AssistantContentBlock, Message, StopReason, Usage, UserContent, UserContentBlock,
};
use crate::utils::text::{get_system_message_text, system_content_text};

pub const CHARS_PER_TOKEN: f64 = 3.5;
pub const ESTIMATED_IMAGE_CHARS: usize = 4800;

/// Returns reported total context tokens (`usage.total_tokens`, or the sum of token categories).
pub fn calculate_context_tokens(usage: &Usage) -> u64 {
    if usage.total_tokens > 0 {
        usage.total_tokens
    } else {
        usage
            .input
            .saturating_add(usage.output)
            .saturating_add(usage.cache_read)
            .saturating_add(usage.cache_write)
    }
}

pub fn estimate_text_tokens(text: &str) -> u64 {
    let chars = text.chars().count();
    ((chars as f64) / CHARS_PER_TOKEN).ceil() as u64
}

fn estimate_blocks_chars(blocks: &[UserContentBlock]) -> usize {
    let mut chars = 0usize;
    for block in blocks {
        match block {
            UserContentBlock::Text(t) => chars = chars.saturating_add(t.text.chars().count()),
            UserContentBlock::Image(_) => chars = chars.saturating_add(ESTIMATED_IMAGE_CHARS),
        }
    }
    chars
}

fn estimate_user_content_tokens(content: &UserContent) -> u64 {
    let chars = match content {
        UserContent::Text(s) => s.chars().count(),
        UserContent::Blocks(blocks) => estimate_blocks_chars(blocks),
    };
    ((chars as f64) / CHARS_PER_TOKEN).ceil() as u64
}

fn estimate_json_tokens<T: Serialize>(value: Option<&[T]>) -> u64 {
    let Some(items) = value else {
        return 0;
    };
    if items.is_empty() {
        return 0;
    }
    match serde_json::to_string(items) {
        Ok(s) => estimate_text_tokens(&s),
        Err(_) => 0,
    }
}

/// Estimates token count for a single `Message`, matching upstream `utils/estimate.js`.
pub fn estimate_message_tokens(message: &Message) -> u64 {
    match message {
        Message::System(sys) => estimate_text_tokens(&get_system_message_text(sys))
            .saturating_add(estimate_json_tokens(sys.tools_added.as_deref()))
            .saturating_add(estimate_json_tokens(sys.tools_removed.as_deref())),
        Message::Developer(dev) => estimate_text_tokens(&system_content_text(&dev.content, "\n")),
        Message::User(user) => estimate_user_content_tokens(&user.content),
        Message::ToolResult(tr) => {
            let chars = estimate_blocks_chars(&tr.content);
            ((chars as f64) / CHARS_PER_TOKEN).ceil() as u64
        }
        Message::Assistant(asst) => {
            let mut chars = 0usize;
            for block in &asst.content {
                match block {
                    AssistantContentBlock::Text(t) => {
                        chars = chars.saturating_add(t.text.chars().count());
                    }
                    AssistantContentBlock::Thinking(th) => {
                        chars = chars.saturating_add(th.thinking.chars().count());
                    }
                    AssistantContentBlock::ToolCall(tc) => {
                        let args_len = serde_json::to_string(&tc.arguments)
                            .map_or(2, |s| s.chars().count());
                        chars = chars
                            .saturating_add(tc.name.chars().count())
                            .saturating_add(args_len);
                    }
                }
            }
            ((chars as f64) / CHARS_PER_TOKEN).ceil() as u64
        }
        Message::ClassifierResult(cls) => serde_json::to_string(&cls.answers)
            .map(|s| estimate_text_tokens(&s))
            .unwrap_or(0),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextTokenEstimate {
    pub tokens: u64,
    pub usage_tokens: u64,
    pub trailing_tokens: u64,
    pub last_usage_index: Option<usize>,
}

/// Estimates total active context tokens by anchoring on the latest valid assistant `Usage`
/// and adding heuristic token estimates for trailing messages.
pub fn estimate_context_tokens(messages: &[Message]) -> ContextTokenEstimate {
    let mut latest_prefix_ts = i64::MIN;
    let mut last_usage: Option<(usize, u64)> = None;

    for (idx, msg) in messages.iter().enumerate() {
        if let Message::Assistant(asst) = msg {
            let applies_to_prefix = asst.timestamp >= latest_prefix_ts;
            let usage_tokens = calculate_context_tokens(&asst.usage);
            if applies_to_prefix
                && !matches!(asst.stop_reason, StopReason::Aborted | StopReason::Error)
                && usage_tokens > 0
            {
                last_usage = Some((idx, usage_tokens));
            }
        }
        latest_prefix_ts = latest_prefix_ts.max(msg.timestamp());
    }

    if let Some((usage_idx, usage_tokens)) = last_usage {
        let mut trailing_tokens = 0u64;
        for msg in messages.iter().skip(usage_idx + 1) {
            trailing_tokens = trailing_tokens.saturating_add(estimate_message_tokens(msg));
        }
        return ContextTokenEstimate {
            tokens: usage_tokens.saturating_add(trailing_tokens),
            usage_tokens,
            trailing_tokens,
            last_usage_index: Some(usage_idx),
        };
    }

    let mut total = 0u64;
    for msg in messages {
        total = total.saturating_add(estimate_message_tokens(msg));
    }
    ContextTokenEstimate {
        tokens: total,
        usage_tokens: 0,
        trailing_tokens: total,
        last_usage_index: None,
    }
}
