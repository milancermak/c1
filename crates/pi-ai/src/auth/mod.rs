pub mod credential_store;
pub mod oauth;
pub mod resolve;
pub mod types;

pub use credential_store::{CredentialStore, InMemoryCredentialStore};
pub use oauth::{
    AnthropicAuthorizationRequest, AnthropicOAuth, DeviceCodeStart, DevicePollStep,
    GitHubCopilotOAuth, GoogleAntigravityOAuth, GoogleAuthorizationRequest, GoogleGeminiCliOAuth,
    GoogleOAuthConfig, OAuthHttpClient, OAuthHttpRequest, OAuthHttpResponse,
    OpenAiCodexAuthorizationRequest, OpenAiCodexDeviceCode, OpenAiCodexOAuth,
    ParsedAuthorizationInput, PkcePair, derive_copilot_base_url, generate_pkce,
    parse_authorization_input, pkce_from_verifier, poll_oauth_device_code_flow, trusted_http_url,
};
pub use resolve::{
    AuthContext, DEFAULT_OAUTH_MIN_VALIDITY_MS, EnvAuthFallback, MapEnvFallback, OAuthRefresher,
    ProcessEnvFallback, provider_default_env_vars, resolve_api_key, resolve_credential,
};
pub use types::{
    Credential, CredentialInfo, CredentialKind, ResolvedAuth, SecretString,
    default_allowed_hosts_for_provider, host_matches_allowlist,
};
