use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rpi_foundation::{AbortSignal, JsonValue};
use url::Url;

use crate::auth::oauth::{
    DeviceCodeStart, DevicePollStep, OAuthHttpClient, OAuthHttpRequest,
    poll_oauth_device_code_flow, trusted_http_url,
};
use crate::auth::resolve::OAuthRefresher;
use crate::auth::types::{Credential, SecretString, default_allowed_hosts_for_provider};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

pub const GITHUB_COPILOT_CLIENT_ID: &str = "Iv1.b507a08c87ecfe98";
const EXPIRY_MARGIN_MS: i64 = 5 * 60 * 1000;

fn copilot_headers() -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("User-Agent".to_owned(), "GitHubCopilotChat/0.35.0".to_owned());
    h.insert("Editor-Version".to_owned(), "vscode/1.107.0".to_owned());
    h.insert(
        "Editor-Plugin-Version".to_owned(),
        "copilot-chat/0.35.0".to_owned(),
    );
    h.insert(
        "Copilot-Integration-Id".to_owned(),
        "vscode-chat".to_owned(),
    );
    h
}

pub fn normalize_github_domain(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let url_str = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&url_str).ok()?;
    parsed.host_str().map(str::to_owned)
}

/// Extracts `proxy-ep=...` from a Copilot token (`proxy.individual.githubcopilot.com` ->
/// `https://api.individual.githubcopilot.com`), matching upstream `getGitHubCopilotBaseUrl`.
pub fn derive_copilot_base_url(token: &str, enterprise_domain: Option<&str>) -> String {
    for part in token.split(';') {
        if let Some(proxy_host) = part.trim().strip_prefix("proxy-ep=")
            && !proxy_host.is_empty()
        {
            let api_host = match proxy_host.strip_prefix("proxy.") {
                Some(rest) => format!("api.{rest}"),
                None => proxy_host.to_owned(),
            };
            return format!("https://{api_host}");
        }
    }
    if let Some(ent) = enterprise_domain.and_then(normalize_github_domain) {
        return format!("https://copilot-api.{ent}");
    }
    "https://api.individual.githubcopilot.com".to_owned()
}

/// GitHub Copilot RFC 8628 Device-Code & internal v2 token exchange flow.
#[derive(Clone)]
pub struct GitHubCopilotOAuth {
    http: Arc<dyn OAuthHttpClient>,
}

impl GitHubCopilotOAuth {
    pub fn new(http: Arc<dyn OAuthHttpClient>) -> Self {
        Self { http }
    }

    pub async fn start_device_flow(
        &self,
        enterprise_domain: Option<&str>,
        signal: Option<&AbortSignal>,
    ) -> Result<DeviceCodeStart, ModelsError> {
        let domain = enterprise_domain
            .and_then(normalize_github_domain)
            .unwrap_or_else(|| "github.com".to_owned());
        let url = format!("https://{domain}/login/device/code");

        let mut req = OAuthHttpRequest::post_form(
            url,
            &[
                ("client_id", GITHUB_COPILOT_CLIENT_ID),
                ("scope", "read:user"),
            ],
        );
        req.headers
            .insert("User-Agent".to_owned(), "GitHubCopilotChat/0.35.0".to_owned());

        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "GitHub Copilot device code start failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let val: JsonValue = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Invalid GitHub device code response JSON: {e}"),
            )
        })?;

        let device_code = val
            .get("device_code")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ModelsError::new(ModelsErrorCode::OAuth, "Missing device_code in response")
            })?
            .to_owned();
        let user_code = val
            .get("user_code")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ModelsError::new(ModelsErrorCode::OAuth, "Missing user_code in response")
            })?
            .to_owned();
        let raw_uri = val
            .get("verification_uri")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ModelsError::new(ModelsErrorCode::OAuth, "Missing verification_uri")
            })?;
        let verification_uri = trusted_http_url(raw_uri).ok_or_else(|| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                "Untrusted verification_uri in device code response",
            )
        })?;
        let interval_seconds = val
            .get("interval")
            .and_then(JsonValue::as_u64)
            .unwrap_or(5);
        let expires_in_seconds = val
            .get("expires_in")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| ModelsError::new(ModelsErrorCode::OAuth, "Missing expires_in"))?;

        Ok(DeviceCodeStart {
            device_code,
            user_code,
            verification_uri,
            interval_seconds,
            expires_in_seconds,
        })
    }

    pub async fn poll_github_access_token_once(
        &self,
        enterprise_domain: Option<&str>,
        device_code: &str,
        signal: Option<&AbortSignal>,
    ) -> Result<DevicePollStep<SecretString>, ModelsError> {
        let domain = enterprise_domain
            .and_then(normalize_github_domain)
            .unwrap_or_else(|| "github.com".to_owned());
        let url = format!("https://{domain}/login/oauth/access_token");

        let mut req = OAuthHttpRequest::post_form(
            url,
            &[
                ("client_id", GITHUB_COPILOT_CLIENT_ID),
                ("device_code", device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ],
        );
        req.headers
            .insert("User-Agent".to_owned(), "GitHubCopilotChat/0.35.0".to_owned());

        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "GitHub device token poll failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let val: JsonValue = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Invalid GitHub device token JSON: {e}"),
            )
        })?;
        if let Some(tok) = val
            .get("access_token")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        {
            return Ok(DevicePollStep::Complete(SecretString::new(tok)));
        }
        if let Some(err_code) = val.get("error").and_then(JsonValue::as_str) {
            match err_code {
                "authorization_pending" => return Ok(DevicePollStep::Pending),
                "slow_down" => {
                    let next_interval = val.get("interval").and_then(JsonValue::as_u64);
                    return Ok(DevicePollStep::SlowDown {
                        interval_seconds: next_interval,
                    });
                }
                _ => {
                    let desc = val
                        .get("error_description")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    let suffix = if desc.is_empty() {
                        String::new()
                    } else {
                        format!(": {desc}")
                    };
                    return Ok(DevicePollStep::Failed(format!(
                        "Device flow failed: {err_code}{suffix}"
                    )));
                }
            }
        }
        Ok(DevicePollStep::Failed(
            "Invalid GitHub device token response".to_owned(),
        ))
    }

    pub async fn complete_device_flow(
        &self,
        enterprise_domain: Option<&str>,
        device: &DeviceCodeStart,
        wait_before_first_poll: bool,
        min_interval_ms_override: Option<u64>,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let github_token = poll_oauth_device_code_flow(
            Some(device.interval_seconds),
            device.expires_in_seconds,
            wait_before_first_poll,
            min_interval_ms_override,
            signal,
            || {
                self.poll_github_access_token_once(
                    enterprise_domain,
                    &device.device_code,
                    signal,
                )
            },
        )
        .await?;

        self.refresh_copilot_token(&github_token, enterprise_domain, now_ms, signal)
            .await
    }

    pub async fn refresh_copilot_token(
        &self,
        github_refresh_token: &SecretString,
        enterprise_domain: Option<&str>,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let domain = enterprise_domain
            .and_then(normalize_github_domain)
            .unwrap_or_else(|| "github.com".to_owned());
        let url = format!("https://api.{domain}/copilot_internal/v2/token");

        let mut headers = copilot_headers();
        headers.insert("Accept".to_owned(), "application/json".to_owned());
        headers.insert(
            "Authorization".to_owned(),
            format!("Bearer {}", github_refresh_token.expose_secret()),
        );
        let req = OAuthHttpRequest {
            method: "GET".to_owned(),
            url,
            headers,
            body: None,
        };
        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "GitHub Copilot token exchange failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let val: JsonValue = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Invalid Copilot token response JSON: {e}"),
            )
        })?;
        let token = val
            .get("token")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ModelsError::new(ModelsErrorCode::OAuth, "Missing Copilot token"))?
            .to_owned();
        let expires_at_secs = val
            .get("expires_at")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| {
                ModelsError::new(ModelsErrorCode::OAuth, "Missing Copilot expires_at")
            })?;
        let expires = expires_at_secs
            .saturating_mul(1000)
            .saturating_sub(EXPIRY_MARGIN_MS)
            .max(now_ms);

        let mut allowed_hosts = default_allowed_hosts_for_provider("github-copilot");
        let derived_base = derive_copilot_base_url(&token, enterprise_domain);
        if let Ok(parsed) = Url::parse(&derived_base)
            && let Some(host) = parsed.host_str()
            && !allowed_hosts.iter().any(|h| h == host)
        {
            allowed_hosts.push(host.to_owned());
        }

        let mut extra = BTreeMap::new();
        if let Some(ent) = enterprise_domain.and_then(normalize_github_domain) {
            extra.insert("enterpriseUrl".to_owned(), JsonValue::String(ent));
        }

        Ok(Credential::OAuth {
            access: SecretString::new(token),
            refresh: github_refresh_token.clone(),
            expires,
            project_id: None,
            email: None,
            allowed_hosts,
            extra,
        })
    }
}

impl OAuthRefresher for GitHubCopilotOAuth {
    fn refresh<'a>(
        &'a self,
        credential: &'a Credential,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Credential, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            let Credential::OAuth {
                refresh, extra, ..
            } = credential
            else {
                return Err(ModelsError::new(
                    ModelsErrorCode::OAuth,
                    "Expected OAuth credential for GitHub Copilot refresh",
                ));
            };
            let enterprise = extra.get("enterpriseUrl").and_then(JsonValue::as_str);
            self.refresh_copilot_token(refresh, enterprise, now_ms, None)
                .await
        })
    }
}
