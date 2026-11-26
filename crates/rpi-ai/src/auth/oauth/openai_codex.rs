use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use rpi_foundation::{AbortSignal, JsonValue};
use serde::Deserialize;
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::auth::oauth::pkce::{PkcePair, generate_pkce, parse_authorization_input};
use crate::auth::oauth::{DevicePollStep, OAuthHttpClient, OAuthHttpRequest};
use crate::auth::resolve::OAuthRefresher;
use crate::auth::types::{Credential, SecretString, default_allowed_hosts_for_provider};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

pub const OPENAI_CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const OPENAI_CODEX_AUTHORIZE_URL: &str = "https://auth.openai.com/oauth/authorize";
pub const OPENAI_CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
pub const OPENAI_CODEX_REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
pub const OPENAI_CODEX_DEVICE_USER_CODE_URL: &str =
    "https://auth.openai.com/api/accounts/deviceauth/usercode";
pub const OPENAI_CODEX_DEVICE_TOKEN_URL: &str =
    "https://auth.openai.com/api/accounts/deviceauth/token";
pub const OPENAI_CODEX_DEVICE_VERIFICATION_URI: &str = "https://auth.openai.com/codex/device";
pub const OPENAI_CODEX_DEVICE_REDIRECT_URI: &str = "https://auth.openai.com/deviceauth/callback";
pub const OPENAI_CODEX_SCOPE: &str = "openid profile email offline_access";
const JWT_CLAIM_PATH: &str = "https://api.openai.com/auth";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAiCodexAuthorizationRequest {
    pub url: String,
    pub verifier: String,
    pub challenge: String,
    pub state: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAiCodexDeviceCode {
    pub device_auth_id: String,
    pub user_code: String,
    pub verification_uri: String,
    pub interval_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAiCodexDeviceAuthorization {
    pub authorization_code: String,
    pub code_verifier: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
}

pub fn extract_chatgpt_account_id_from_jwt(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .or_else(|_| STANDARD_NO_PAD.decode(payload_b64.trim_end_matches('=')))
        .ok()?;
    let val: JsonValue = serde_json::from_slice(&decoded).ok()?;
    val.get(JWT_CLAIM_PATH)?
        .get("chatgpt_account_id")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// OpenAI Codex OAuth PKCE & device-code state machine.
#[derive(Clone)]
pub struct OpenAiCodexOAuth {
    http: Arc<dyn OAuthHttpClient>,
}

impl OpenAiCodexOAuth {
    pub fn new(http: Arc<dyn OAuthHttpClient>) -> Self {
        Self { http }
    }

    pub fn build_authorization_request(
        originator: Option<&str>,
        custom_redirect_uri: Option<&str>,
    ) -> Result<OpenAiCodexAuthorizationRequest, ModelsError> {
        let state = hex::encode(Uuid::new_v4().into_bytes());
        Self::build_authorization_request_with_pkce(
            generate_pkce(),
            state,
            originator,
            custom_redirect_uri,
        )
    }

    pub fn build_authorization_request_with_pkce(
        pkce: PkcePair,
        state: String,
        originator: Option<&str>,
        custom_redirect_uri: Option<&str>,
    ) -> Result<OpenAiCodexAuthorizationRequest, ModelsError> {
        let redirect_uri = custom_redirect_uri
            .unwrap_or(OPENAI_CODEX_REDIRECT_URI)
            .to_owned();
        let mut url = Url::parse(OPENAI_CODEX_AUTHORIZE_URL).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Invalid OpenAI Codex authorize URL: {e}"),
            )
        })?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", OPENAI_CODEX_CLIENT_ID)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", OPENAI_CODEX_SCOPE)
            .append_pair("code_challenge", &pkce.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            .append_pair("id_token_add_organizations", "true")
            .append_pair("codex_cli_simplified_flow", "true")
            .append_pair("originator", originator.unwrap_or("pi"));

        Ok(OpenAiCodexAuthorizationRequest {
            url: url.to_string(),
            verifier: pkce.verifier,
            challenge: pkce.challenge,
            state,
            redirect_uri,
        })
    }

    pub async fn exchange_authorization_input(
        &self,
        raw_input: &str,
        auth_req: &OpenAiCodexAuthorizationRequest,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let parsed = parse_authorization_input(raw_input);
        if let Some(ref received_state) = parsed.state
            && received_state != &auth_req.state
        {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                "OpenAI Codex OAuth state mismatch",
            ));
        }
        let Some(code) = parsed.code.filter(|c| !c.is_empty()) else {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                "Missing OpenAI Codex authorization code",
            ));
        };
        self.exchange_code_with_verifier(
            &code,
            &auth_req.verifier,
            &auth_req.redirect_uri,
            now_ms,
            signal,
        )
        .await
    }

    pub async fn exchange_code_with_verifier(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let req = OAuthHttpRequest::post_form(
            OPENAI_CODEX_TOKEN_URL,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", OPENAI_CODEX_CLIENT_ID),
                ("code", code),
                ("code_verifier", verifier),
                ("redirect_uri", redirect_uri),
            ],
        );
        let resp = self.http.execute(req, signal).await?;
        self.credential_from_token_response(resp, "exchange", now_ms)
    }

    pub async fn start_device_auth(
        &self,
        signal: Option<&AbortSignal>,
    ) -> Result<OpenAiCodexDeviceCode, ModelsError> {
        let req = OAuthHttpRequest::post_json(
            OPENAI_CODEX_DEVICE_USER_CODE_URL,
            &json!({ "client_id": OPENAI_CODEX_CLIENT_ID }),
        );
        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "OpenAI Codex device code request failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let val: JsonValue = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Invalid OpenAI Codex device code JSON: {e}"),
            )
        })?;
        let device_auth_id = val
            .get("device_auth_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ModelsError::new(ModelsErrorCode::OAuth, "Missing device_auth_id in response")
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
        let interval_seconds = val
            .get("interval")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            })
            .unwrap_or(5);

        Ok(OpenAiCodexDeviceCode {
            device_auth_id,
            user_code,
            verification_uri: OPENAI_CODEX_DEVICE_VERIFICATION_URI.to_owned(),
            interval_seconds,
        })
    }

    pub async fn poll_device_auth_once(
        &self,
        device: &OpenAiCodexDeviceCode,
        signal: Option<&AbortSignal>,
    ) -> Result<DevicePollStep<OpenAiCodexDeviceAuthorization>, ModelsError> {
        let req = OAuthHttpRequest::post_json(
            OPENAI_CODEX_DEVICE_TOKEN_URL,
            &json!({
                "device_auth_id": device.device_auth_id,
                "user_code": device.user_code,
            }),
        );
        let resp = self.http.execute(req, signal).await?;
        if resp.is_success() {
            let val: JsonValue = serde_json::from_str(&resp.body).map_err(|e| {
                ModelsError::new(
                    ModelsErrorCode::OAuth,
                    format!("Invalid OpenAI Codex device token JSON: {e}"),
                )
            })?;
            let Some(authorization_code) = val
                .get("authorization_code")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Ok(DevicePollStep::Failed(
                    "Missing authorization_code in device auth response".to_owned(),
                ));
            };
            let Some(code_verifier) = val
                .get("code_verifier")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Ok(DevicePollStep::Failed(
                    "Missing code_verifier in device auth response".to_owned(),
                ));
            };
            return Ok(DevicePollStep::Complete(OpenAiCodexDeviceAuthorization {
                authorization_code: authorization_code.to_owned(),
                code_verifier: code_verifier.to_owned(),
            }));
        }

        if resp.status == 403 || resp.status == 404 {
            return Ok(DevicePollStep::Pending);
        }

        if let Ok(val) = serde_json::from_str::<JsonValue>(&resp.body) {
            let err_code = val
                .get("error")
                .and_then(|e| e.as_str().or_else(|| e.get("code").and_then(JsonValue::as_str)));
            if err_code == Some("deviceauth_authorization_pending") {
                return Ok(DevicePollStep::Pending);
            }
            if err_code == Some("slow_down") {
                return Ok(DevicePollStep::SlowDown {
                    interval_seconds: None,
                });
            }
        }

        Ok(DevicePollStep::Failed(format!(
            "OpenAI Codex device auth failed (HTTP {}): {}",
            resp.status, resp.body
        )))
    }

    pub async fn refresh_token(
        &self,
        refresh_token: &SecretString,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let req = OAuthHttpRequest::post_form(
            OPENAI_CODEX_TOKEN_URL,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token.expose_secret()),
                ("client_id", OPENAI_CODEX_CLIENT_ID),
            ],
        );
        let resp = self.http.execute(req, signal).await?;
        self.credential_from_token_response(resp, "refresh", now_ms)
    }

    fn credential_from_token_response(
        &self,
        resp: crate::auth::oauth::OAuthHttpResponse,
        operation: &str,
        now_ms: i64,
    ) -> Result<Credential, ModelsError> {
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "OpenAI Codex token {operation} failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let parsed: TokenResponse = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("OpenAI Codex token {operation} invalid JSON: {e}"),
            )
        })?;
        let account_id = extract_chatgpt_account_id_from_jwt(&parsed.access_token).ok_or_else(|| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                "Failed to extract chatgpt_account_id from OpenAI Codex access token",
            )
        })?;

        let mut extra = BTreeMap::new();
        extra.insert("accountId".to_owned(), JsonValue::String(account_id.clone()));

        Ok(Credential::OAuth {
            access: SecretString::new(parsed.access_token),
            refresh: SecretString::new(parsed.refresh_token),
            expires: now_ms.saturating_add(parsed.expires_in.saturating_mul(1000)),
            project_id: Some(account_id),
            email: None,
            allowed_hosts: default_allowed_hosts_for_provider("openai-codex"),
            extra,
        })
    }
}

impl OAuthRefresher for OpenAiCodexOAuth {
    fn refresh<'a>(
        &'a self,
        credential: &'a Credential,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Credential, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            let Credential::OAuth { refresh, .. } = credential else {
                return Err(ModelsError::new(
                    ModelsErrorCode::OAuth,
                    "Expected OAuth credential for OpenAI Codex refresh",
                ));
            };
            self.refresh_token(refresh, now_ms, None).await
        })
    }
}
