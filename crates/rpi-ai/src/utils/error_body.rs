use serde::{Deserialize, Serialize};

use crate::utils::text::owned_slice;

pub const MAX_PROVIDER_ERROR_BODY_CHARS: usize = 4000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedProviderError {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub message: String,
    pub message_carries_body: bool,
}

pub fn truncate_error_text(text: &str, max_chars: usize) -> String {
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return text.to_owned();
    }
    let head = owned_slice(text, 0, max_chars);
    format!(
        "{head}... [truncated {} chars]",
        total_chars.saturating_sub(max_chars)
    )
}

pub fn normalize_provider_error(
    status: Option<u16>,
    raw_body: Option<&str>,
    message: &str,
) -> NormalizedProviderError {
    let body = raw_body
        .map(str::trim)
        .filter(|b| !b.is_empty() && *b != "{}")
        .map(|b| truncate_error_text(b, MAX_PROVIDER_ERROR_BODY_CHARS));
    let message_carries_body = match &body {
        None => true,
        Some(b) => message.contains(b.as_str()),
    };
    NormalizedProviderError {
        status,
        body,
        message: message.to_owned(),
        message_carries_body,
    }
}

pub fn format_provider_error(norm: &NormalizedProviderError, prefix: Option<&str>) -> String {
    if norm.message_carries_body || norm.status.is_none() || norm.body.is_none() {
        return match (prefix, norm.status) {
            (Some(p), Some(code)) => format!("{p} ({code}): {}", norm.message),
            _ => norm.message.clone(),
        };
    }
    let code = norm.status.unwrap_or(500);
    let body = norm.body.as_deref().unwrap_or("");
    match prefix {
        Some(p) => format!("{p} ({code}): {body}"),
        None => format!("{code}: {body}"),
    }
}
