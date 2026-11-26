//! Interactive, non-blocking OAuth login flow coordinator (`OAuthFlowManager`).
//!
//! Drives `rpi-ai` OAuth flows (`anthropic`, `openai-codex`, `github-copilot` device code,
//! `google-gemini-cli`, and `google-antigravity`) over `OAuthHttpClient` (`ReqwestHttpTransport`),
//! persisting completed OAuth credentials directly into `CredentialStore` and never exposing
//! tokens over RPC or SQLite.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use c1_proto::core::OAuthFlowView;
use c1_proto::oauth_loopback::validate_loopback_redirect_uri;
use rpi_ai::{
    AnthropicAuthorizationRequest, AnthropicOAuth, AuthContext, Credential, CredentialStore,
    GitHubCopilotOAuth, GoogleAntigravityOAuth, GoogleAuthorizationRequest, GoogleGeminiCliOAuth,
    GoogleOAuthConfig, ModelsError, ModelsErrorCode, OAuthHttpClient,
    OpenAiCodexAuthorizationRequest, OpenAiCodexOAuth, ReqwestHttpTransport,
};
use rpi_foundation::AbortController;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

pub const DEFAULT_GEMINI_CLI_CLIENT_ID: &str =
    "681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com";
pub const DEFAULT_ANTIGRAVITY_CLIENT_ID: &str =
    "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com";

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub fn supports_oauth(provider_id: &str) -> bool {
    matches!(
        provider_id,
        "anthropic"
            | "openai-codex"
            | "github-copilot"
            | "google-gemini-cli"
            | "google-antigravity"
    )
}

pub fn oauth_provider_label(provider_id: &str) -> Option<&'static str> {
    match provider_id {
        "anthropic" => Some("Claude Pro / Max (OAuth)"),
        "openai-codex" => Some("ChatGPT / Codex (OAuth)"),
        "github-copilot" => Some("GitHub Copilot (Device Code)"),
        "google-gemini-cli" => Some("Google Gemini CLI (OAuth)"),
        "google-antigravity" => Some("Google Cloud Code / Antigravity (OAuth)"),
        _ => None,
    }
}

/// Registers all built-in OAuth token refreshers onto `auth_context`.
pub fn register_builtin_oauth_refreshers(
    auth_context: &AuthContext,
    http: Arc<dyn OAuthHttpClient>,
    gemini_cli_config: Option<GoogleOAuthConfig>,
    antigravity_config: Option<GoogleOAuthConfig>,
) {
    auth_context.register_oauth_refresher(
        "anthropic",
        Arc::new(AnthropicOAuth::new(Arc::clone(&http))),
    );
    auth_context.register_oauth_refresher(
        "openai-codex",
        Arc::new(OpenAiCodexOAuth::new(Arc::clone(&http))),
    );
    auth_context.register_oauth_refresher(
        "github-copilot",
        Arc::new(GitHubCopilotOAuth::new(Arc::clone(&http))),
    );
    let gemini_cfg = gemini_cli_config
        .unwrap_or_else(|| GoogleOAuthConfig::gemini_cli(DEFAULT_GEMINI_CLI_CLIENT_ID, None));
    auth_context.register_oauth_refresher(
        "google-gemini-cli",
        Arc::new(GoogleGeminiCliOAuth::new(gemini_cfg, Arc::clone(&http))),
    );
    let agy_cfg = antigravity_config
        .unwrap_or_else(|| GoogleOAuthConfig::antigravity(DEFAULT_ANTIGRAVITY_CLIENT_ID, None));
    auth_context.register_oauth_refresher(
        "google-antigravity",
        Arc::new(GoogleAntigravityOAuth::new(agy_cfg, http)),
    );
}

#[derive(Clone)]
enum PendingExchangeKind {
    Anthropic(AnthropicAuthorizationRequest),
    OpenAiCodex(OpenAiCodexAuthorizationRequest),
    GoogleGeminiCli {
        config: GoogleOAuthConfig,
        req: GoogleAuthorizationRequest,
    },
    GoogleAntigravity {
        config: GoogleOAuthConfig,
        req: GoogleAuthorizationRequest,
    },
}

struct ActiveOAuthFlow {
    flow_id: String,
    provider_id: String,
    abort: AbortController,
    status: String,
    auth_url: Option<String>,
    redirect_uri: Option<String>,
    instructions: Option<String>,
    device_code: Option<String>,
    verification_uri: Option<String>,
    prompt_message: Option<String>,
    prompt_type: Option<String>,
    error: Option<String>,
    pending_exchange: Option<PendingExchangeKind>,
}

impl ActiveOAuthFlow {
    fn to_view(&self) -> OAuthFlowView {
        OAuthFlowView {
            flow_id: self.flow_id.clone(),
            provider_id: self.provider_id.clone(),
            status: self.status.clone(),
            auth_url: self.auth_url.clone(),
            redirect_uri: self.redirect_uri.clone(),
            instructions: self.instructions.clone(),
            device_code: self.device_code.clone(),
            verification_uri: self.verification_uri.clone(),
            prompt_message: self.prompt_message.clone(),
            prompt_type: self.prompt_type.clone(),
            error: self.error.clone(),
        }
    }

    fn cancel_in_place(&mut self) {
        self.status = "cancelled".to_owned();
        self.abort.abort("OAuth flow cancelled");
        self.prompt_message = None;
        self.prompt_type = None;
        self.pending_exchange = None;
    }
}

#[derive(Clone)]
pub struct OAuthManagerOptions {
    pub credentials: Arc<dyn CredentialStore>,
    pub http: Arc<dyn OAuthHttpClient>,
    pub device_id: String,
    pub gemini_cli_config: GoogleOAuthConfig,
    pub antigravity_config: GoogleOAuthConfig,
    pub device_poll_min_interval_ms: Option<u64>,
}

impl OAuthManagerOptions {
    pub fn new(credentials: Arc<dyn CredentialStore>, device_id: impl Into<String>) -> Self {
        Self {
            credentials,
            http: Arc::new(ReqwestHttpTransport::new()),
            device_id: device_id.into(),
            gemini_cli_config: GoogleOAuthConfig::gemini_cli(DEFAULT_GEMINI_CLI_CLIENT_ID, None),
            antigravity_config: GoogleOAuthConfig::antigravity(DEFAULT_ANTIGRAVITY_CLIENT_ID, None),
            device_poll_min_interval_ms: None,
        }
    }
}

type BeginSubmitReply =
    Result<(String, AbortController, PendingExchangeKind), Result<OAuthFlowView, String>>;

enum OAuthActorCmd {
    RegisterFlow {
        flow: Box<ActiveOAuthFlow>,
        reply: oneshot::Sender<OAuthFlowView>,
    },
    GetStatus {
        flow_id: String,
        reply: oneshot::Sender<Option<OAuthFlowView>>,
    },
    BeginSubmit {
        flow_id: String,
        reply: oneshot::Sender<BeginSubmitReply>,
    },
    CompleteFlow {
        flow_id: String,
        outcome: Result<(), (bool, String)>,
        reply: Option<oneshot::Sender<OAuthFlowView>>,
    },
    Cancel {
        flow_id: String,
        reply: oneshot::Sender<Option<OAuthFlowView>>,
    },
    CancelAll {
        reply: oneshot::Sender<()>,
    },
}

/// Actor-backed manager for interactive OAuth PKCE & RFC 8628 device-code login sessions.
#[derive(Clone)]
pub struct OAuthFlowManager {
    options: Arc<OAuthManagerOptions>,
    tx: mpsc::UnboundedSender<OAuthActorCmd>,
}

impl std::fmt::Debug for OAuthFlowManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthFlowManager")
            .field("device_id", &self.options.device_id)
            .finish()
    }
}

impl OAuthFlowManager {
    pub fn new(credentials: Arc<dyn CredentialStore>, device_id: impl Into<String>) -> Self {
        Self::with_options(OAuthManagerOptions::new(credentials, device_id))
    }

    pub fn with_http_client(
        credentials: Arc<dyn CredentialStore>,
        http: Arc<dyn OAuthHttpClient>,
        device_id: impl Into<String>,
    ) -> Self {
        let mut opts = OAuthManagerOptions::new(credentials, device_id);
        opts.http = http;
        Self::with_options(opts)
    }

    pub fn with_options(options: OAuthManagerOptions) -> Self {
        let options_arc = Arc::new(options);
        let (tx, mut rx) = mpsc::unbounded_channel::<OAuthActorCmd>();

        tokio::spawn(async move {
            let mut flows: BTreeMap<String, ActiveOAuthFlow> = BTreeMap::new();

            while let Some(cmd) = rx.recv().await {
                match cmd {
                    OAuthActorCmd::RegisterFlow { flow, reply } => {
                        for existing in flows.values_mut() {
                            if existing.provider_id == flow.provider_id
                                && existing.status == "pending"
                            {
                                existing.cancel_in_place();
                            }
                        }
                        let view = flow.to_view();
                        flows.insert(flow.flow_id.clone(), *flow);
                        let _ = reply.send(view);
                    }
                    OAuthActorCmd::GetStatus { flow_id, reply } => {
                        let view = flows.get(&flow_id).map(ActiveOAuthFlow::to_view);
                        let _ = reply.send(view);
                    }
                    OAuthActorCmd::BeginSubmit { flow_id, reply } => {
                        let Some(flow) = flows.get_mut(&flow_id) else {
                            let _ = reply.send(Err(Err(format!("Unknown OAuth flow {flow_id}"))));
                            continue;
                        };
                        if flow.status != "pending" {
                            let _ = reply.send(Err(Ok(flow.to_view())));
                            continue;
                        }
                        let Some(exchange) = flow.pending_exchange.take() else {
                            let _ = reply.send(Err(Err(format!(
                                "OAuth flow {flow_id} is not awaiting manual input"
                            ))));
                            continue;
                        };
                        flow.prompt_message = None;
                        flow.prompt_type = None;
                        let _ = reply.send(Ok((
                            flow.provider_id.clone(),
                            flow.abort.clone(),
                            exchange,
                        )));
                    }
                    OAuthActorCmd::CompleteFlow {
                        flow_id,
                        outcome,
                        reply,
                    } => {
                        if let Some(flow) = flows.get_mut(&flow_id) {
                            if flow.status == "pending" {
                                match outcome {
                                    Ok(()) => {
                                        flow.status = "completed".to_owned();
                                        flow.prompt_message = None;
                                        flow.prompt_type = None;
                                        flow.pending_exchange = None;
                                    }
                                    Err((was_aborted, msg)) => {
                                        flow.status =
                                            if was_aborted || flow.abort.signal().is_aborted() {
                                                "cancelled".to_owned()
                                            } else {
                                                "failed".to_owned()
                                            };
                                        flow.error = Some(msg);
                                        flow.prompt_message = None;
                                        flow.prompt_type = None;
                                        flow.pending_exchange = None;
                                    }
                                }
                            }
                            if let Some(tx_reply) = reply {
                                let _ = tx_reply.send(flow.to_view());
                            }
                        }
                    }
                    OAuthActorCmd::Cancel { flow_id, reply } => {
                        let view = flows.get_mut(&flow_id).map(|flow| {
                            flow.cancel_in_place();
                            flow.to_view()
                        });
                        let _ = reply.send(view);
                    }
                    OAuthActorCmd::CancelAll { reply } => {
                        for flow in flows.values_mut() {
                            if flow.status == "pending" {
                                flow.cancel_in_place();
                            }
                        }
                        let _ = reply.send(());
                    }
                }
            }
        });

        Self {
            options: options_arc,
            tx,
        }
    }

    pub async fn start(&self, provider_id: &str) -> Result<OAuthFlowView, String> {
        self.start_with_redirect_uri(provider_id, None).await
    }

    pub async fn start_with_redirect_uri(
        &self,
        provider_id: &str,
        custom_redirect_uri: Option<&str>,
    ) -> Result<OAuthFlowView, String> {
        let provider = provider_id.trim();
        if !supports_oauth(provider) {
            return Err(format!(
                "Provider {provider} does not support OAuth sign-in"
            ));
        }
        let validated_redirect_uri = match custom_redirect_uri
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ru) => Some(validate_loopback_redirect_uri(ru)?),
            None => None,
        };
        let has_loopback = validated_redirect_uri.is_some();

        let short_uuid = &Uuid::now_v7().simple().to_string()[..12];
        let flow_id = format!("oauth-{short_uuid}");
        let abort = AbortController::new();
        let signal = abort.signal();

        let flow = match provider {
            "anthropic" => {
                let auth_req = AnthropicOAuth::build_authorization_request(
                    !has_loopback,
                    validated_redirect_uri.as_deref(),
                )
                .map_err(|e| e.message)?;
                ActiveOAuthFlow {
                    flow_id,
                    provider_id: provider.to_owned(),
                    abort,
                    status: "pending".to_owned(),
                    auth_url: Some(auth_req.url.clone()),
                    redirect_uri: Some(auth_req.redirect_uri.clone()),
                    instructions: Some(if has_loopback {
                        "Authorize in your browser — C1 will complete automatically on redirect (or paste the callback URL / code below).".to_owned()
                    } else {
                        "Open the authorization URL in your browser and paste the authorization code.".to_owned()
                    }),
                    device_code: None,
                    verification_uri: None,
                    prompt_message: Some("Paste the authorization code (code#state):".to_owned()),
                    prompt_type: Some("manual_code".to_owned()),
                    error: None,
                    pending_exchange: Some(PendingExchangeKind::Anthropic(auth_req)),
                }
            }
            "openai-codex" => {
                let auth_req = OpenAiCodexOAuth::build_authorization_request(
                    Some("c1"),
                    validated_redirect_uri.as_deref(),
                )
                .map_err(|e| e.message)?;
                ActiveOAuthFlow {
                    flow_id,
                    provider_id: provider.to_owned(),
                    abort,
                    status: "pending".to_owned(),
                    auth_url: Some(auth_req.url.clone()),
                    redirect_uri: Some(auth_req.redirect_uri.clone()),
                    instructions: Some(if has_loopback {
                        "Authorize in your browser — C1 will complete automatically on redirect (or paste the callback URL below).".to_owned()
                    } else {
                        "Authorize in your browser and paste the redirect URL or authorization code.".to_owned()
                    }),
                    device_code: None,
                    verification_uri: None,
                    prompt_message: Some(
                        "Paste the callback URL or authorization code:".to_owned(),
                    ),
                    prompt_type: Some("manual_code".to_owned()),
                    error: None,
                    pending_exchange: Some(PendingExchangeKind::OpenAiCodex(auth_req)),
                }
            }
            "google-gemini-cli" => {
                let cfg = self.options.gemini_cli_config.clone();
                let oauth = GoogleGeminiCliOAuth::new(cfg.clone(), Arc::clone(&self.options.http));
                let auth_req = oauth
                    .build_authorization_request(validated_redirect_uri.as_deref())
                    .map_err(|e| e.message)?;
                ActiveOAuthFlow {
                    flow_id,
                    provider_id: provider.to_owned(),
                    abort,
                    status: "pending".to_owned(),
                    auth_url: Some(auth_req.url.clone()),
                    redirect_uri: Some(auth_req.redirect_uri.clone()),
                    instructions: Some(if has_loopback {
                        "Sign in with Google — C1 will complete automatically on redirect (or paste the callback URL below).".to_owned()
                    } else {
                        "Sign in with Google and paste the redirect URL or authorization code.".to_owned()
                    }),
                    device_code: None,
                    verification_uri: None,
                    prompt_message: Some(
                        "Paste the callback URL or authorization code:".to_owned(),
                    ),
                    prompt_type: Some("manual_code".to_owned()),
                    error: None,
                    pending_exchange: Some(PendingExchangeKind::GoogleGeminiCli {
                        config: cfg,
                        req: auth_req,
                    }),
                }
            }
            "google-antigravity" => {
                let cfg = self.options.antigravity_config.clone();
                let oauth =
                    GoogleAntigravityOAuth::new(cfg.clone(), Arc::clone(&self.options.http));
                let auth_req = oauth
                    .build_authorization_request(validated_redirect_uri.as_deref())
                    .map_err(|e| e.message)?;
                ActiveOAuthFlow {
                    flow_id,
                    provider_id: provider.to_owned(),
                    abort,
                    status: "pending".to_owned(),
                    auth_url: Some(auth_req.url.clone()),
                    redirect_uri: Some(auth_req.redirect_uri.clone()),
                    instructions: Some(if has_loopback {
                        "Sign in with Google — C1 will complete automatically on redirect (or paste the callback URL below).".to_owned()
                    } else {
                        "Sign in with Google and paste the redirect URL or authorization code.".to_owned()
                    }),
                    device_code: None,
                    verification_uri: None,
                    prompt_message: Some(
                        "Paste the callback URL or authorization code:".to_owned(),
                    ),
                    prompt_type: Some("manual_code".to_owned()),
                    error: None,
                    pending_exchange: Some(PendingExchangeKind::GoogleAntigravity {
                        config: cfg,
                        req: auth_req,
                    }),
                }
            }
            "github-copilot" => {
                let copilot = GitHubCopilotOAuth::new(Arc::clone(&self.options.http));
                let dc = copilot
                    .start_device_flow(None, Some(&signal))
                    .await
                    .map_err(|e| e.message)?;
                let instructions =
                    format!("Enter code {} at {}", dc.user_code, dc.verification_uri);
                let active = ActiveOAuthFlow {
                    flow_id: flow_id.clone(),
                    provider_id: provider.to_owned(),
                    abort: abort.clone(),
                    status: "pending".to_owned(),
                    auth_url: Some(dc.verification_uri.clone()),
                    redirect_uri: None,
                    instructions: Some(instructions),
                    device_code: Some(dc.user_code.clone()),
                    verification_uri: Some(dc.verification_uri.clone()),
                    prompt_message: None,
                    prompt_type: None,
                    error: None,
                    pending_exchange: None,
                };

                let (reg_tx, reg_rx) = oneshot::channel();
                self.tx
                    .send(OAuthActorCmd::RegisterFlow {
                        flow: Box::new(active),
                        reply: reg_tx,
                    })
                    .map_err(|_| "OAuthFlowManager closed".to_owned())?;
                let initial_view = reg_rx
                    .await
                    .map_err(|_| "OAuthFlowManager actor dropped reply".to_owned())?;

                let poll_opts = Arc::clone(&self.options);
                let poll_tx = self.tx.clone();
                let poll_signal = abort.signal();
                let poll_flow_id = flow_id;
                tokio::spawn(async move {
                    let copilot_poll = GitHubCopilotOAuth::new(Arc::clone(&poll_opts.http));
                    let res = copilot_poll
                        .complete_device_flow(
                            None,
                            &dc,
                            true,
                            poll_opts.device_poll_min_interval_ms,
                            now_unix_ms(),
                            Some(&poll_signal),
                        )
                        .await;
                    let outcome = match res {
                        Ok(cred) => poll_opts
                            .credentials
                            .write("github-copilot", cred, Some(&poll_signal))
                            .await
                            .map_err(|e| (e.code == ModelsErrorCode::Aborted, e.message)),
                        Err(err) => Err((err.code == ModelsErrorCode::Aborted, err.message)),
                    };
                    let _ = poll_tx.send(OAuthActorCmd::CompleteFlow {
                        flow_id: poll_flow_id,
                        outcome,
                        reply: None,
                    });
                });

                return Ok(initial_view);
            }
            other => {
                return Err(format!("Unsupported OAuth provider: {other}"));
            }
        };

        let (reg_tx, reg_rx) = oneshot::channel();
        self.tx
            .send(OAuthActorCmd::RegisterFlow {
                flow: Box::new(flow),
                reply: reg_tx,
            })
            .map_err(|_| "OAuthFlowManager closed".to_owned())?;
        reg_rx
            .await
            .map_err(|_| "OAuthFlowManager actor dropped reply".to_owned())
    }

    pub async fn get_status(&self, flow_id: &str) -> Option<OAuthFlowView> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(OAuthActorCmd::GetStatus {
                flow_id: flow_id.to_owned(),
                reply: tx,
            })
            .ok()?;
        rx.await.ok().flatten()
    }

    pub async fn submit_prompt(
        &self,
        flow_id: &str,
        response: &str,
    ) -> Result<OAuthFlowView, String> {
        let (begin_tx, begin_rx) = oneshot::channel();
        self.tx
            .send(OAuthActorCmd::BeginSubmit {
                flow_id: flow_id.to_owned(),
                reply: begin_tx,
            })
            .map_err(|_| "OAuthFlowManager closed".to_owned())?;

        let (provider_id, abort, exchange) = match begin_rx
            .await
            .map_err(|_| "OAuthFlowManager actor dropped reply".to_owned())?
        {
            Ok(tuple) => tuple,
            Err(early) => return early,
        };

        let signal = abort.signal();
        let now_ms = now_unix_ms();
        let cred_res: Result<Credential, ModelsError> = match exchange {
            PendingExchangeKind::Anthropic(auth_req) => {
                AnthropicOAuth::new(Arc::clone(&self.options.http))
                    .exchange_authorization_input(response, &auth_req, now_ms, Some(&signal))
                    .await
            }
            PendingExchangeKind::OpenAiCodex(auth_req) => {
                OpenAiCodexOAuth::new(Arc::clone(&self.options.http))
                    .exchange_authorization_input(response, &auth_req, now_ms, Some(&signal))
                    .await
            }
            PendingExchangeKind::GoogleGeminiCli { config, req } => {
                GoogleGeminiCliOAuth::new(config, Arc::clone(&self.options.http))
                    .exchange_authorization_input(response, &req, None, None, now_ms, Some(&signal))
                    .await
            }
            PendingExchangeKind::GoogleAntigravity { config, req } => {
                GoogleAntigravityOAuth::new(config, Arc::clone(&self.options.http))
                    .exchange_authorization_input(response, &req, None, None, now_ms, Some(&signal))
                    .await
            }
        };

        let outcome = match cred_res {
            Ok(cred) => self
                .options
                .credentials
                .write(&provider_id, cred, Some(&signal))
                .await
                .map_err(|e| (e.code == ModelsErrorCode::Aborted, e.message)),
            Err(err) => Err((err.code == ModelsErrorCode::Aborted, err.message)),
        };

        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(OAuthActorCmd::CompleteFlow {
                flow_id: flow_id.to_owned(),
                outcome,
                reply: Some(done_tx),
            })
            .map_err(|_| "OAuthFlowManager closed".to_owned())?;
        done_rx
            .await
            .map_err(|_| "OAuthFlowManager actor dropped reply".to_owned())
    }

    pub async fn cancel(&self, flow_id: &str) -> Option<OAuthFlowView> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(OAuthActorCmd::Cancel {
                flow_id: flow_id.to_owned(),
                reply: tx,
            })
            .ok()?;
        rx.await.ok().flatten()
    }

    pub async fn cancel_all(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(OAuthActorCmd::CancelAll { reply: tx }).is_ok() {
            let _ = rx.await;
        }
    }
}
