use std::collections::BTreeMap;
use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

use rpi_foundation::AbortSignal;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::types::{AssistantMessage, StopReason};

pub const DEFAULT_MAX_AGENT_RETRY_DELAY_MS: u64 = 60_000;

fn non_retryable_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        let pattern = [
            "GoUsageLimitError",
            "FreeUsageLimitError",
            "Monthly usage limit reached",
            "available balance",
            "insufficient_quota",
            "out of budget",
            "quota exceeded",
            "billing",
            "subscription_sharing_usage_limit_exceeded",
            "subscription_sharing_workplace_individual_usage_limit_exceeded",
            r#""code"\s*:\s*"?1308(?:$|[^0-9])"#,
        ]
        .join("|");
        Regex::new(&format!("(?i){pattern}")).ok()
    })
    .as_ref()
}

fn retryable_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        let pattern = [
            "overloaded",
            "server_busy",
            "servers are currently busy",
            "currently experiencing high demand",
            "model is at capacity",
            "rate.?limit",
            "too many requests",
            r"(?:^|[^a-zA-Z0-9])(?:429|500|502|503|504|520|524)(?:$|[^a-zA-Z0-9])",
            "service.?(?:is.?)?(?:temporarily.?)?unavailable",
            "server.?error",
            "internal.?error",
            "provider.?returned.?(?:an.?)?error",
            "exceeded request buffer limit while retrying upstream",
            "unable to forward upstream",
            "upstream.?request.?failed",
            "upstream_stream_read_error",
            "stream was interrupted",
            "http/?2 stream failed",
            "network.?error",
            "connection.?error",
            "connection.?refused",
            "connection.?lost",
            "connection.?closed",
            "other side closed",
            "fetch failed",
            r"request to \S+ failed, reason:",
            "getaddrinfo",
            r"\b(?:ECONNRESET|ECONNABORTED|ECONNREFUSED|ETIMEDOUT|EPIPE)\b",
            "connection reset by peer",
            "ENOTFOUND",
            "EAI_AGAIN",
            "upstream.?connect",
            "reset before headers",
            "socket hang up",
            "socket connection was closed",
            "timed? out",
            "timeout",
            "terminated",
            "websocket.?closed",
            "websocket.?error",
            "websocket.?connection.?limit.?reached",
            "ended without",
            "stream ended before message_stop",
            "stream ended before a terminal response event",
            "http2 request did not get a response",
            "stream disconnected before completion",
            "cut short after the reply had begun",
            "pending stream has been canceled",
            "retry delay",
            "you can retry your request",
            "try your request again",
            "please retry your request",
            "ResourceExhausted",
            "subscription_sharing_usage_unavailable",
            "subscription_sharing_user_unavailable",
        ]
        .join("|");
        Regex::new(&format!("(?i){pattern}")).ok()
    })
    .as_ref()
}

/// Classifies whether a failed `AssistantMessage` failed due to a transient provider/network error.
pub fn is_retryable_assistant_error(message: &AssistantMessage) -> bool {
    if message.stop_reason != StopReason::Error {
        return false;
    }
    let Some(ref err_msg) = message.error_message else {
        return false;
    };
    if err_msg.is_empty() {
        return false;
    }
    if non_retryable_regex().is_some_and(|re| re.is_match(err_msg)) {
        return false;
    }
    retryable_regex().is_some_and(|re| re.is_match(err_msg))
}

fn header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    target: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

/// Parses `retry-after-ms` or `retry-after` (numeric seconds) into milliseconds.
pub fn parse_retry_after_ms(headers: &BTreeMap<String, String>) -> Option<u64> {
    if let Some(raw_ms) = header_case_insensitive(headers, "retry-after-ms")
        && let Ok(ms_f) = raw_ms.trim().parse::<f64>()
        && ms_f.is_finite()
    {
        return Some(ms_f.max(0.0).ceil() as u64);
    }
    if let Some(raw_sec) = header_case_insensitive(headers, "retry-after")
        && let Ok(secs) = raw_sec.trim().parse::<f64>()
        && secs.is_finite()
    {
        return Some((secs * 1000.0).max(0.0).ceil() as u64);
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetryPolicy {
    pub enabled: bool,
    pub max_retries: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_retries: 3,
            base_delay_ms: 1000,
            max_delay_ms: DEFAULT_MAX_AGENT_RETRY_DELAY_MS,
        }
    }
}

/// Computes backoff delay in milliseconds for `attempt` (1-indexed), validating optional
/// server-requested `retry_after_ms` against `policy.max_delay_ms` (when `> 0`).
pub fn compute_retry_delay_ms(
    policy: &RetryPolicy,
    attempt: u32,
    retry_after_ms: Option<u64>,
) -> Result<u64, String> {
    if let Some(server_delay) = retry_after_ms {
        if policy.max_delay_ms > 0 && server_delay > policy.max_delay_ms {
            return Err(format!(
                "Server requested {}s retry delay (max: {}s)",
                server_delay.div_ceil(1000),
                policy.max_delay_ms.div_ceil(1000)
            ));
        }
        return Ok(server_delay);
    }
    let shift = attempt.saturating_sub(1).min(62);
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let raw = policy.base_delay_ms.saturating_mul(factor);
    if policy.max_delay_ms > 0 {
        Ok(raw.min(policy.max_delay_ms))
    } else {
        Ok(raw)
    }
}

/// Executes an assistant-producing future with bounded exponential retry on transient errors.
pub async fn retry_assistant_call<F, Fut>(
    mut produce: F,
    policy: Option<&RetryPolicy>,
    signal: Option<&AbortSignal>,
) -> AssistantMessage
where
    F: FnMut() -> Fut,
    Fut: Future<Output = AssistantMessage>,
{
    let max_attempts = policy.filter(|p| p.enabled).map_or(0, |p| p.max_retries);
    let default_policy = RetryPolicy::default();
    let active_policy = policy.unwrap_or(&default_policy);
    let mut attempt = 0u32;

    loop {
        let response = produce().await;
        if response.stop_reason == StopReason::Aborted {
            return response;
        }
        if response.stop_reason != StopReason::Error {
            return response;
        }
        if attempt >= max_attempts || !is_retryable_assistant_error(&response) {
            return response;
        }
        attempt += 1;
        let delay_ms = compute_retry_delay_ms(active_policy, attempt, None)
            .unwrap_or(active_policy.max_delay_ms);

        let sleep_fut = tokio::time::sleep(Duration::from_millis(delay_ms));
        if let Some(sig) = signal {
            if sig.is_aborted() {
                let mut aborted = response;
                aborted.stop_reason = StopReason::Aborted;
                aborted.error_message = None;
                return aborted;
            }
            tokio::select! {
                biased;
                _ = sig.cancelled() => {
                    let mut aborted = response;
                    aborted.stop_reason = StopReason::Aborted;
                    aborted.error_message = None;
                    return aborted;
                }
                () = sleep_fut => {}
            }
        } else {
            sleep_fut.await;
        }
    }
}
