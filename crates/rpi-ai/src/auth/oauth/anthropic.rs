use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rpi_foundation::AbortSignal;
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::auth::oauth::pkce::{PkcePair, generate_pkce, parse_authorization_input};
use crate::auth::oauth::{OAuthHttpClient, OAuthHttpRequest};
use crate::auth::resolve::OAuthRefresher;
use crate::auth::types::{Credential, SecretString, default_allowed_hosts_for_provider};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

pub const ANTHROPIC_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
pub const ANTHROPIC_AUTHORIZE_URL: &str = "https://claude.ai/oauth/authorize";
pub const ANTHROPIC_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
pub const ANTHROPIC_DEFAULT_REDIRECT_URI: &str = "http://localhost:53692/callback";
pub const ANTHROPIC_COPY_CODE_REDIRECT_URI: &str =
    "https://platform.claude.com/oauth/code/callback";
pub const ANTHROPIC_SCOPES: &str = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload";
const EXPIRY_MARGIN_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnthropicAuthorizationRequest {
    pub url: String,
    pub verifier: String,
    pub challenge: String,
    pub state: String,
    pub redirect_uri: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
}

/// Anthropic (Claude Pro/Max) OAuth PKCE state machine.
#[derive(Clone)]
pub struct AnthropicOAuth {
    http: Arc<dyn OAuthHttpClient>,
}

impl AnthropicOAuth {
    pub fn new(http: Arc<dyn OAuthHttpClient>) -> Self {
        Self { http }
    }

    pub fn build_authorization_request(
        copy_code_mode: bool,
        custom_redirect_uri: Option<&str>,
    ) -> Result<AnthropicAuthorizationRequest, ModelsError> {
        Self::build_authorization_request_with_pkce(
            generate_pkce(),
            copy_code_mode,
            custom_redirect_uri,
        )
    }

    pub fn build_authorization_request_with_pkce(
        pkce: PkcePair,
        copy_code_mode: bool,
        custom_redirect_uri: Option<&str>,
    ) -> Result<AnthropicAuthorizationRequest, ModelsError> {
        let redirect_uri = match custom_redirect_uri {
            Some(uri) => uri.to_owned(),
            None if copy_code_mode => ANTHROPIC_COPY_CODE_REDIRECT_URI.to_owned(),
            None => ANTHROPIC_DEFAULT_REDIRECT_URI.to_owned(),
        };

        let mut url = Url::parse(ANTHROPIC_AUTHORIZE_URL).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Invalid Anthropic authorize URL: {e}"),
            )
        })?;
        url.query_pairs_mut()
            .append_pair("code", "true")
            .append_pair("client_id", ANTHROPIC_CLIENT_ID)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", ANTHROPIC_SCOPES)
            .append_pair("code_challenge", &pkce.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &pkce.verifier);

        Ok(AnthropicAuthorizationRequest {
            url: url.to_string(),
            state: pkce.verifier.clone(),
            verifier: pkce.verifier,
            challenge: pkce.challenge,
            redirect_uri,
        })
    }

    pub async fn exchange_authorization_input(
        &self,
        raw_input: &str,
        auth_req: &AnthropicAuthorizationRequest,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let parsed = parse_authorization_input(raw_input);
        if let Some(ref received_state) = parsed.state
            && received_state != &auth_req.state
        {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                "Anthropic OAuth state mismatch",
            ));
        }
        let Some(code) = parsed.code.filter(|c| !c.is_empty()) else {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                "Missing Anthropic authorization code",
            ));
        };
        let state = parsed.state.as_deref().unwrap_or(&auth_req.state);

        let req = OAuthHttpRequest::post_json(
            ANTHROPIC_TOKEN_URL,
            &json!({
                "grant_type": "authorization_code",
                "client_id": ANTHROPIC_CLIENT_ID,
                "code": code,
                "state": state,
                "redirect_uri": auth_req.redirect_uri,
                "code_verifier": auth_req.verifier,
            }),
        );
        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "Anthropic token exchange failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let data: TokenResponse = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Anthropic token exchange returned invalid JSON: {e}"),
            )
        })?;
        let expires = now_ms
            .saturating_add(data.expires_in.saturating_mul(1000))
            .saturating_sub(EXPIRY_MARGIN_MS);

        Ok(Credential::OAuth {
            access: SecretString::new(data.access_token),
            refresh: SecretString::new(data.refresh_token),
            expires,
            project_id: None,
            email: None,
            allowed_hosts: default_allowed_hosts_for_provider("anthropic"),
            extra: BTreeMap::new(),
        })
    }

    pub async fn refresh_token(
        &self,
        refresh_token: &SecretString,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let req = OAuthHttpRequest::post_json(
            ANTHROPIC_TOKEN_URL,
            &json!({
                "grant_type": "refresh_token",
                "client_id": ANTHROPIC_CLIENT_ID,
                "refresh_token": refresh_token.expose_secret(),
            }),
        );
        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "Anthropic token refresh failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let data: TokenResponse = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Anthropic token refresh returned invalid JSON: {e}"),
            )
        })?;
        let expires = now_ms
            .saturating_add(data.expires_in.saturating_mul(1000))
            .saturating_sub(EXPIRY_MARGIN_MS);

        Ok(Credential::OAuth {
            access: SecretString::new(data.access_token),
            refresh: SecretString::new(data.refresh_token),
            expires,
            project_id: None,
            email: None,
            allowed_hosts: default_allowed_hosts_for_provider("anthropic"),
            extra: BTreeMap::new(),
        })
    }
}

impl OAuthRefresher for AnthropicOAuth {
    fn refresh<'a>(
        &'a self,
        credential: &'a Credential,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Credential, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            let Credential::OAuth { refresh, .. } = credential else {
                return Err(ModelsError::new(
                    ModelsErrorCode::OAuth,
                    "Expected OAuth credential for Anthropic refresh",
                ));
            };
            self.refresh_token(refresh, now_ms, None).await
        })
    }
}
