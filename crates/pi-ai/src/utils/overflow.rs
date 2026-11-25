use std::sync::OnceLock;

use regex::Regex;

use crate::types::{AssistantMessage, StopReason};

fn overflow_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        let pattern = [
            r"prompt (?:is )?too long",
            r"prompt exceeds max length",
            r"request_too_large",
            r"input is too long for requested model",
            r"exceeds the context window",
            r"exceeds (?:the )?(?:model'?s )?maximum context length(?: of [\d,]+ tokens?|\s*\([\d,]+\))",
            r"context window exceeded",
            r"input token count.*exceeds the maximum",
            r"maximum prompt length is \d+",
            r"reduce the length of the messages",
            r"maximum context length is \d+ tokens",
            r"exceeds (?:the )?maximum allowed input length of [\d,]+ tokens?",
            r"input \(\d+ tokens\) is longer than the model'?s context length \(\d+ tokens\)",
            r"exceeds the limit of \d+",
            r"exceeds the available context size",
            r"greater than the context length",
            r"context window exceeds limit",
            r"exceeded model token limit",
            r"too large for model with \d+ maximum context length",
            r"prompt has [\d,]+ tokens?, but the configured context size is [\d,]+ tokens?",
            r"model_context_window_exceeded",
            r"prompt too long; exceeded (?:max )?context length",
            r"range of input length should be",
            r"context[_ ]length[_ ]exceeded",
            r"too many tokens",
            r"token limit exceeded",
            r"^(?:[\w -]+ API error \(413\):|413(?:\s|:|$))",
        ]
        .join("|");
        Regex::new(&format!("(?i){pattern}")).ok()
    })
    .as_ref()
}

fn non_overflow_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        let pattern = [
            r"^(?:Throttling error|Service unavailable):",
            r"rate limit",
            r"too many requests",
        ]
        .join("|");
        Regex::new(&format!("(?i){pattern}")).ok()
    })
    .as_ref()
}

fn cerebras_bodyless_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^4(?:00|13)\s*(?:status code)?\s*\(no body\)").ok())
        .as_ref()
}

/// Detects context-window overflow across explicit provider error strings, silent overflow,
/// and zero-output length truncation (`isContextOverflow` in upstream `pi-ai`).
pub fn is_context_overflow(message: &AssistantMessage, context_window: Option<u64>) -> bool {
    if message.stop_reason == StopReason::Error
        && let Some(ref err_msg) = message.error_message
        && !non_overflow_regex().is_some_and(|re| re.is_match(err_msg))
    {
        if overflow_regex().is_some_and(|re| re.is_match(err_msg)) {
            return true;
        }
        if message.provider == "cerebras"
            && cerebras_bodyless_regex().is_some_and(|re| re.is_match(err_msg))
        {
            return true;
        }
    }

    if let Some(cw) = context_window
        && cw > 0
    {
        let input_tokens = message.usage.input.saturating_add(message.usage.cache_read);
        if message.stop_reason == StopReason::Stop && input_tokens > cw {
            return true;
        }
        if message.stop_reason == StopReason::Length
            && message.usage.output == 0
            && (input_tokens as f64) >= (cw as f64) * 0.99
        {
            return true;
        }
    }

    false
}

pub fn is_recoverable_length(message: &AssistantMessage, desired_max_output: u64) -> bool {
    message.stop_reason == StopReason::Length
        && desired_max_output > 0
        && message.usage.output < desired_max_output
}
