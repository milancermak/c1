use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rpi_foundation::AbortSignal;
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use crate::auth::oauth::pkce::{PkcePair, generate_pkce, parse_authorization_input};
use crate::auth::oauth::{OAuthHttpClient, OAuthHttpRequest};
use crate::auth::resolve::OAuthRefresher;
use crate::auth::types::{Credential, SecretString, default_allowed_hosts_for_provider};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

pub const GOOGLE_AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_DEFAULT_SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile";
pub const GOOGLE_DEFAULT_REDIRECT_URI: &str = "http://127.0.0.1:8085/oauth2callback";
const EXPIRY_MARGIN_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone)]
pub struct GoogleOAuthConfig {
    pub provider_id: String,
    pub client_id: String,
    pub client_secret: Option<SecretString>,
    pub redirect_uri: String,
    pub scopes: String,
}

impl GoogleOAuthConfig {
    pub fn gemini_cli(client_id: impl Into<String>, client_secret: Option<SecretString>) -> Self {
        Self {
            provider_id: "google-gemini-cli".to_owned(),
            client_id: client_id.into(),
            client_secret,
            redirect_uri: GOOGLE_DEFAULT_REDIRECT_URI.to_owned(),
            scopes: GOOGLE_DEFAULT_SCOPES.to_owned(),
        }
    }

    pub fn antigravity(client_id: impl Into<String>, client_secret: Option<SecretString>) -> Self {
        Self {
            provider_id: "google-antigravity".to_owned(),
            client_id: client_id.into(),
            client_secret,
            redirect_uri: GOOGLE_DEFAULT_REDIRECT_URI.to_owned(),
            scopes: GOOGLE_DEFAULT_SCOPES.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleAuthorizationRequest {
    pub url: String,
    pub verifier: String,
    pub challenge: String,
    pub state: String,
    pub redirect_uri: String,
}

#[derive(Deserialize)]
struct GoogleTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    expires_in: i64,
}

#[derive(Clone)]
struct GoogleOAuthCore {
    config: GoogleOAuthConfig,
    http: Arc<dyn OAuthHttpClient>,
}

impl GoogleOAuthCore {
    fn build_authorization_request(
        &self,
        pkce: PkcePair,
        state: String,
        custom_redirect_uri: Option<&str>,
    ) -> Result<GoogleAuthorizationRequest, ModelsError> {
        let redirect_uri = custom_redirect_uri
            .unwrap_or(&self.config.redirect_uri)
            .to_owned();
        let mut url = Url::parse(GOOGLE_AUTHORIZE_URL).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Invalid Google authorize URL: {e}"),
            )
        })?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &self.config.scopes)
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent")
            .append_pair("code_challenge", &pkce.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state);

        Ok(GoogleAuthorizationRequest {
            url: url.to_string(),
            verifier: pkce.verifier,
            challenge: pkce.challenge,
            state,
            redirect_uri,
        })
    }

    async fn exchange_authorization_input(
        &self,
        raw_input: &str,
        auth_req: &GoogleAuthorizationRequest,
        project_id: Option<String>,
        email: Option<String>,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let parsed = parse_authorization_input(raw_input);
        if let Some(ref received_state) = parsed.state
            && received_state != &auth_req.state
        {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                "Google OAuth state mismatch",
            ));
        }
        let Some(code) = parsed.code.filter(|c| !c.is_empty()) else {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                "Missing Google authorization code",
            ));
        };

        let mut pairs: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("client_id", &self.config.client_id),
            ("code", &code),
            ("redirect_uri", &auth_req.redirect_uri),
            ("code_verifier", &auth_req.verifier),
        ];
        if let Some(secret) = &self.config.client_secret {
            pairs.push(("client_secret", secret.expose_secret()));
        }

        let req = OAuthHttpRequest::post_form(GOOGLE_TOKEN_URL, &pairs);
        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "Google OAuth code exchange failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let data: GoogleTokenResponse = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Google OAuth token response invalid JSON: {e}"),
            )
        })?;
        let refresh = data.refresh_token.ok_or_else(|| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                "Google OAuth token response omitted refresh_token",
            )
        })?;

        let expires = now_ms
            .saturating_add(data.expires_in.saturating_mul(1000))
            .saturating_sub(EXPIRY_MARGIN_MS);

        Ok(Credential::OAuth {
            access: SecretString::new(data.access_token),
            refresh: SecretString::new(refresh),
            expires,
            project_id,
            email,
            allowed_hosts: default_allowed_hosts_for_provider(&self.config.provider_id),
            extra: BTreeMap::new(),
        })
    }

    async fn refresh_token(
        &self,
        previous: &Credential,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        let Credential::OAuth {
            refresh: prev_refresh,
            project_id,
            email,
            allowed_hosts,
            extra,
            ..
        } = previous
        else {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                "Expected OAuth credential for Google refresh",
            ));
        };

        let mut pairs: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("client_id", &self.config.client_id),
            ("refresh_token", prev_refresh.expose_secret()),
        ];
        if let Some(secret) = &self.config.client_secret {
            pairs.push(("client_secret", secret.expose_secret()));
        }

        let req = OAuthHttpRequest::post_form(GOOGLE_TOKEN_URL, &pairs);
        let resp = self.http.execute(req, signal).await?;
        if !resp.is_success() {
            return Err(ModelsError::new(
                ModelsErrorCode::OAuth,
                format!(
                    "Google OAuth refresh failed (HTTP {}): {}",
                    resp.status, resp.body
                ),
            ));
        }
        let data: GoogleTokenResponse = serde_json::from_str(&resp.body).map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::OAuth,
                format!("Google OAuth refresh invalid JSON: {e}"),
            )
        })?;
        // Google often omits `refresh_token` when refreshing an existing grant; retain the prior token.
        let next_refresh = data
            .refresh_token
            .map(SecretString::new)
            .unwrap_or_else(|| prev_refresh.clone());
        let expires = now_ms
            .saturating_add(data.expires_in.saturating_mul(1000))
            .saturating_sub(EXPIRY_MARGIN_MS);

        Ok(Credential::OAuth {
            access: SecretString::new(data.access_token),
            refresh: next_refresh,
            expires,
            project_id: project_id.clone(),
            email: email.clone(),
            allowed_hosts: if allowed_hosts.is_empty() {
                default_allowed_hosts_for_provider(&self.config.provider_id)
            } else {
                allowed_hosts.clone()
            },
            extra: extra.clone(),
        })
    }
}

/// Google Gemini CLI OAuth 2.0 S256 PKCE flow.
#[derive(Clone)]
pub struct GoogleGeminiCliOAuth {
    core: GoogleOAuthCore,
}

impl GoogleGeminiCliOAuth {
    pub fn new(config: GoogleOAuthConfig, http: Arc<dyn OAuthHttpClient>) -> Self {
        Self {
            core: GoogleOAuthCore { config, http },
        }
    }

    pub fn build_authorization_request(
        &self,
        custom_redirect_uri: Option<&str>,
    ) -> Result<GoogleAuthorizationRequest, ModelsError> {
        let state = hex::encode(Uuid::new_v4().into_bytes());
        self.core
            .build_authorization_request(generate_pkce(), state, custom_redirect_uri)
    }

    pub async fn exchange_authorization_input(
        &self,
        raw_input: &str,
        auth_req: &GoogleAuthorizationRequest,
        project_id: Option<String>,
        email: Option<String>,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        self.core
            .exchange_authorization_input(
                raw_input, auth_req, project_id, email, now_ms, signal,
            )
            .await
    }

    pub async fn refresh_credential(
        &self,
        credential: &Credential,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        self.core.refresh_token(credential, now_ms, signal).await
    }
}

impl OAuthRefresher for GoogleGeminiCliOAuth {
    fn refresh<'a>(
        &'a self,
        credential: &'a Credential,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Credential, ModelsError>> + Send + 'a>> {
        Box::pin(async move { self.refresh_credential(credential, now_ms, None).await })
    }
}

/// Google Cloud Code / Antigravity OAuth 2.0 S256 PKCE flow.
#[derive(Clone)]
pub struct GoogleAntigravityOAuth {
    core: GoogleOAuthCore,
}

impl GoogleAntigravityOAuth {
    pub fn new(config: GoogleOAuthConfig, http: Arc<dyn OAuthHttpClient>) -> Self {
        Self {
            core: GoogleOAuthCore { config, http },
        }
    }

    pub fn build_authorization_request(
        &self,
        custom_redirect_uri: Option<&str>,
    ) -> Result<GoogleAuthorizationRequest, ModelsError> {
        let state = hex::encode(Uuid::new_v4().into_bytes());
        self.core
            .build_authorization_request(generate_pkce(), state, custom_redirect_uri)
    }

    pub async fn exchange_authorization_input(
        &self,
        raw_input: &str,
        auth_req: &GoogleAuthorizationRequest,
        project_id: Option<String>,
        email: Option<String>,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        self.core
            .exchange_authorization_input(
                raw_input, auth_req, project_id, email, now_ms, signal,
            )
            .await
    }

    pub async fn refresh_credential(
        &self,
        credential: &Credential,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Credential, ModelsError> {
        self.core.refresh_token(credential, now_ms, signal).await
    }
}

impl OAuthRefresher for GoogleAntigravityOAuth {
    fn refresh<'a>(
        &'a self,
        credential: &'a Credential,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Credential, ModelsError>> + Send + 'a>> {
        Box::pin(async move { self.refresh_credential(credential, now_ms, None).await })
    }
}
