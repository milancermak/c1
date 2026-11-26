pub mod anthropic;
pub mod github_copilot;
pub mod google;
pub mod openai_codex;
pub mod pkce;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use rpi_foundation::AbortSignal;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::utils::models_error::{ModelsError, ModelsErrorCode};

pub use anthropic::{AnthropicAuthorizationRequest, AnthropicOAuth};
pub use github_copilot::{GitHubCopilotOAuth, derive_copilot_base_url};
pub use google::{
    GoogleAntigravityOAuth, GoogleAuthorizationRequest, GoogleGeminiCliOAuth, GoogleOAuthConfig,
};
pub use openai_codex::{
    OpenAiCodexAuthorizationRequest, OpenAiCodexDeviceCode, OpenAiCodexOAuth,
};
pub use pkce::{
    ParsedAuthorizationInput, PkcePair, base64url_encode, generate_pkce,
    parse_authorization_input, pkce_from_verifier,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
}

impl OAuthHttpRequest {
    pub fn post_json(url: impl Into<String>, payload: &serde_json::Value) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".to_owned(), "application/json".to_owned());
        headers.insert("Accept".to_owned(), "application/json".to_owned());
        Self {
            method: "POST".to_owned(),
            url: url.into(),
            headers,
            body: Some(payload.to_string()),
        }
    }

    pub fn post_form(url: impl Into<String>, pairs: &[(&str, &str)]) -> Self {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            serializer.append_pair(k, v);
        }
        let mut headers = BTreeMap::new();
        headers.insert(
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        );
        headers.insert("Accept".to_owned(), "application/json".to_owned());
        Self {
            method: "POST".to_owned(),
            url: url.into(),
            headers,
            body: Some(serializer.finish()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl OAuthHttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Transport-agnostic HTTP seam for OAuth PKCE exchanges, refreshes, and RFC 8628 device-code polling.
pub trait OAuthHttpClient: Send + Sync {
    fn execute<'a>(
        &'a self,
        request: OAuthHttpRequest,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthHttpResponse, ModelsError>> + Send + 'a>>;
}

/// Validates that `raw` is a well-formed `http:` or `https:` URL (preventing custom scheme injection).
pub fn trusted_http_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    match parsed.scheme() {
        "https" | "http" => Some(parsed.to_string()),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodeStart {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub interval_seconds: u64,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePollStep<T> {
    Pending,
    SlowDown { interval_seconds: Option<u64> },
    Complete(T),
    Failed(String),
}

const DEFAULT_POLL_INTERVAL_SECONDS: u64 = 5;
const MINIMUM_INTERVAL_MS: u64 = 1000;
const SLOW_DOWN_INCREMENT_MS: u64 = 5000;

async fn abortable_sleep(ms: u64, signal: Option<&AbortSignal>) -> Result<(), ModelsError> {
    let dur = Duration::from_millis(ms);
    if let Some(sig) = signal {
        sig.check()
            .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
        tokio::select! {
            biased;
            aborted = sig.cancelled() => Err(ModelsError::new(ModelsErrorCode::Aborted, aborted.reason)),
            () = tokio::time::sleep(dur) => Ok(()),
        }
    } else {
        tokio::time::sleep(dur).await;
        Ok(())
    }
}

/// RFC 8628 device-code polling loop supporting `slow_down` interval escalation and cancellation.
pub async fn poll_oauth_device_code_flow<T, F, Fut>(
    interval_seconds: Option<u64>,
    expires_in_seconds: u64,
    wait_before_first_poll: bool,
    min_interval_ms_override: Option<u64>,
    signal: Option<&AbortSignal>,
    mut poll_fn: F,
) -> Result<T, ModelsError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<DevicePollStep<T>, ModelsError>>,
{
    let min_floor = min_interval_ms_override.unwrap_or(MINIMUM_INTERVAL_MS);
    let mut interval_ms = interval_seconds
        .unwrap_or(DEFAULT_POLL_INTERVAL_SECONDS)
        .saturating_mul(1000)
        .max(min_floor);
    let started = Instant::now();
    let timeout = Duration::from_secs(expires_in_seconds.max(1));
    let mut slow_down_count = 0usize;

    if wait_before_first_poll {
        let rem = timeout.saturating_sub(started.elapsed());
        if !rem.is_zero() {
            let sleep_ms = u64::try_from(rem.as_millis())
                .unwrap_or(u64::MAX)
                .min(interval_ms);
            abortable_sleep(sleep_ms, signal).await?;
        }
    }

    while started.elapsed() < timeout {
        if let Some(sig) = signal {
            sig.check()
                .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
        }
        match poll_fn().await? {
            DevicePollStep::Complete(val) => return Ok(val),
            DevicePollStep::Failed(msg) => {
                return Err(ModelsError::new(ModelsErrorCode::OAuth, msg));
            }
            DevicePollStep::Pending => {}
            DevicePollStep::SlowDown {
                interval_seconds: server_interval,
            } => {
                slow_down_count += 1;
                interval_ms = match server_interval {
                    Some(secs) if secs > 0 => secs.saturating_mul(1000).max(min_floor),
                    _ => interval_ms
                        .saturating_add(SLOW_DOWN_INCREMENT_MS)
                        .max(min_floor),
                };
            }
        }
        let rem = timeout.saturating_sub(started.elapsed());
        if rem.is_zero() {
            break;
        }
        let sleep_ms = u64::try_from(rem.as_millis())
            .unwrap_or(u64::MAX)
            .min(interval_ms);
        abortable_sleep(sleep_ms, signal).await?;
    }

    let msg = if slow_down_count > 0 {
        "Device flow timed out after one or more slow_down responses"
    } else {
        "Device flow timed out"
    };
    Err(ModelsError::new(ModelsErrorCode::OAuth, msg))
}
