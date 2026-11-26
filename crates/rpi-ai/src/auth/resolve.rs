use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rpi_foundation::AbortSignal;
use tokio::sync::{mpsc, oneshot, watch};

use crate::auth::credential_store::CredentialStore;
use crate::auth::oauth::derive_copilot_base_url;
use crate::auth::types::{
    Credential, ResolvedAuth, SecretString, default_allowed_hosts_for_provider,
};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

/// Default minimum remaining OAuth validity window (5 minutes) before triggering single-flight refresh.
pub const DEFAULT_OAUTH_MIN_VALIDITY_MS: i64 = 5 * 60 * 1000;

/// Explicit opt-in fallback for ambient environment variables.
/// Never enabled by default: `AuthContext::new` resolves strictly from `CredentialStore`.
pub trait EnvAuthFallback: Send + Sync {
    fn get_env(&self, var_name: &str) -> Option<SecretString>;

    fn file_exists(&self, _path: &str) -> bool {
        false
    }
}

/// Opt-in fallback that reads `std::env::var` when explicitly attached via `AuthContext::with_env_fallback`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnvFallback;

impl EnvAuthFallback for ProcessEnvFallback {
    fn get_env(&self, var_name: &str) -> Option<SecretString> {
        let val = std::env::var(var_name).ok()?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(SecretString::new(trimmed.to_owned()))
        }
    }
}

/// Deterministic map-backed `EnvAuthFallback` for unit and integration tests.
#[derive(Clone, Default)]
pub struct MapEnvFallback {
    vars: BTreeMap<String, SecretString>,
}

impl std::fmt::Debug for MapEnvFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MapEnvFallback")
            .field("keys", &self.vars.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl MapEnvFallback {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_var(mut self, name: impl Into<String>, value: impl Into<SecretString>) -> Self {
        self.vars.insert(name.into(), value.into());
        self
    }
}

impl EnvAuthFallback for MapEnvFallback {
    fn get_env(&self, var_name: &str) -> Option<SecretString> {
        self.vars.get(var_name).cloned()
    }
}

/// Standard environment variable names associated with known providers when `EnvAuthFallback` is enabled.
pub fn provider_default_env_vars(provider: &str) -> &'static [&'static str] {
    match provider {
        "anthropic" => &[
            "ANTHROPIC_OAUTH_TOKEN",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
        ],
        "openai" => &["OPENAI_API_KEY"],
        "google" => &["GEMINI_API_KEY"],
        "google-vertex" => &["GOOGLE_CLOUD_API_KEY"],
        "deepseek" => &["DEEPSEEK_API_KEY"],
        "zai" => &["ZAI_API_KEY"],
        "zai-coding-cn" => &["ZAI_CODING_CN_API_KEY"],
        "openrouter" => &["OPENROUTER_API_KEY"],
        "github-copilot" => &["COPILOT_GITHUB_TOKEN"],
        "xai" => &["XAI_API_KEY"],
        "azure" => &["AZURE_OPENAI_API_KEY"],
        "mistral" => &["MISTRAL_API_KEY"],
        _ => &[],
    }
}

/// Pluggable OAuth token refresher invoked under `AuthContext`'s single-flight actor.
pub trait OAuthRefresher: Send + Sync {
    fn refresh<'a>(
        &'a self,
        credential: &'a Credential,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Credential, ModelsError>> + Send + 'a>>;
}

enum RefreshActorCmd {
    EnsureFresh {
        provider: String,
        min_validity_ms: i64,
        now_ms: i64,
        store: Arc<dyn CredentialStore>,
        refresher: Arc<dyn OAuthRefresher>,
        reply: oneshot::Sender<Result<Option<Credential>, ModelsError>>,
    },
    Completed {
        provider: String,
        result: Result<Option<Credential>, ModelsError>,
    },
}

type RefreshReply = Result<Option<Credential>, ModelsError>;
type RefreshWaiterList = Vec<oneshot::Sender<RefreshReply>>;
type RefresherMap = BTreeMap<String, Arc<dyn OAuthRefresher>>;

fn spawn_refresh_dedup_actor() -> mpsc::UnboundedSender<RefreshActorCmd> {
    let (tx, mut rx) = mpsc::unbounded_channel::<RefreshActorCmd>();
    let loop_tx = tx.clone();
    tokio::spawn(async move {
        let mut in_flight: BTreeMap<String, RefreshWaiterList> = BTreeMap::new();

        while let Some(cmd) = rx.recv().await {
            match cmd {
                RefreshActorCmd::EnsureFresh {
                    provider,
                    min_validity_ms,
                    now_ms,
                    store,
                    refresher,
                    reply,
                } => {
                    if let Some(waiters) = in_flight.get_mut(&provider) {
                        waiters.push(reply);
                        continue;
                    }
                    in_flight.insert(provider.clone(), vec![reply]);
                    let done_tx = loop_tx.clone();
                    let prov_key = provider.clone();

                    tokio::spawn(async move {
                        let outcome = run_single_refresh(
                            &prov_key,
                            min_validity_ms,
                            now_ms,
                            store,
                            refresher,
                        )
                        .await;
                        let _ = done_tx.send(RefreshActorCmd::Completed {
                            provider: prov_key,
                            result: outcome,
                        });
                    });
                }
                RefreshActorCmd::Completed { provider, result } => {
                    if let Some(waiters) = in_flight.remove(&provider) {
                        for waiter in waiters {
                            let _ = waiter.send(result.clone());
                        }
                    }
                }
            }
        }
    });
    tx
}

async fn run_single_refresh(
    provider: &str,
    min_validity_ms: i64,
    now_ms: i64,
    store: Arc<dyn CredentialStore>,
    refresher: Arc<dyn OAuthRefresher>,
) -> Result<Option<Credential>, ModelsError> {
    let current = store.read(provider, None).await?;
    let Some(cred) = current else {
        return Ok(None);
    };
    let Credential::OAuth {
        expires,
        ref allowed_hosts,
        ..
    } = cred
    else {
        return Ok(Some(cred));
    };

    if now_ms.saturating_add(min_validity_ms) < expires {
        return Ok(Some(cred));
    }

    let mut refreshed = refresher.refresh(&cred, now_ms).await?;
    if let Credential::OAuth {
        allowed_hosts: ref mut next_hosts,
        ..
    } = refreshed
        && next_hosts.is_empty()
    {
        *next_hosts = if allowed_hosts.is_empty() {
            default_allowed_hosts_for_provider(provider)
        } else {
            allowed_hosts.clone()
        };
    }

    store.write(provider, refreshed.clone(), None).await?;
    Ok(Some(refreshed))
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Zero-trust authentication coordinator.
///
/// By default, resolves credentials exclusively from `CredentialStore` (and explicit per-call
/// overrides), ignoring ambient `std::env::var` and host credential files unless an explicit
/// `EnvAuthFallback` is attached. Deduplicates concurrent OAuth refreshes per provider via a
/// single-owner Tokio actor loop (zero `Mutex`/`RwLock`).
#[derive(Clone)]
pub struct AuthContext {
    store: Arc<dyn CredentialStore>,
    env_fallback: Option<Arc<dyn EnvAuthFallback>>,
    refreshers_tx: Arc<watch::Sender<Arc<RefresherMap>>>,
    refreshers_rx: watch::Receiver<Arc<RefresherMap>>,
    refresh_actor: Option<mpsc::UnboundedSender<RefreshActorCmd>>,
    min_oauth_validity_ms: i64,
}

impl std::fmt::Debug for AuthContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthContext")
            .field("has_env_fallback", &self.env_fallback.is_some())
            .field("min_oauth_validity_ms", &self.min_oauth_validity_ms)
            .finish()
    }
}

impl AuthContext {
    /// Creates a strict zero-trust `AuthContext` backed solely by `store`.
    pub fn new(store: Arc<dyn CredentialStore>) -> Self {
        let (refreshers_tx, refreshers_rx) = watch::channel(Arc::new(BTreeMap::new()));
        let refresh_actor = if tokio::runtime::Handle::try_current().is_ok() {
            Some(spawn_refresh_dedup_actor())
        } else {
            None
        };
        Self {
            store,
            env_fallback: None,
            refreshers_tx: Arc::new(refreshers_tx),
            refreshers_rx,
            refresh_actor,
            min_oauth_validity_ms: DEFAULT_OAUTH_MIN_VALIDITY_MS,
        }
    }

    pub fn strict(store: Arc<dyn CredentialStore>) -> Self {
        Self::new(store)
    }

    /// Explicitly opts into ambient environment fallback when `CredentialStore` has no entry.
    pub fn with_env_fallback(mut self, fallback: Arc<dyn EnvAuthFallback>) -> Self {
        self.env_fallback = Some(fallback);
        self
    }

    pub fn with_min_oauth_validity_ms(mut self, min_validity_ms: i64) -> Self {
        self.min_oauth_validity_ms = min_validity_ms.max(0);
        self
    }

    pub fn register_oauth_refresher(
        &self,
        provider: impl Into<String>,
        refresher: Arc<dyn OAuthRefresher>,
    ) {
        let key = provider.into();
        self.refreshers_tx.send_modify(|map_arc| {
            Arc::make_mut(map_arc).insert(key, refresher);
        });
    }

    pub fn credential_store(&self) -> &Arc<dyn CredentialStore> {
        &self.store
    }

    pub async fn resolve_credential(
        &self,
        provider: &str,
        signal: Option<&AbortSignal>,
    ) -> Result<Option<Credential>, ModelsError> {
        self.resolve_credential_at(provider, current_unix_ms(), signal)
            .await
    }

    pub async fn resolve_credential_at(
        &self,
        provider: &str,
        now_ms: i64,
        signal: Option<&AbortSignal>,
    ) -> Result<Option<Credential>, ModelsError> {
        if let Some(sig) = signal {
            sig.check()
                .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
        }

        let stored = self.store.read(provider, signal).await?;
        if let Some(cred) = stored {
            if let Credential::OAuth { expires, .. } = &cred
                && now_ms.saturating_add(self.min_oauth_validity_ms) >= *expires
            {
                let refresher = self.refreshers_rx.borrow().get(provider).cloned();
                let Some(refresher) = refresher else {
                    return Err(ModelsError::new(
                        ModelsErrorCode::OAuth,
                        format!(
                            "OAuth credential for {provider} is expired and no refresher is registered"
                        ),
                    ));
                };
                return self
                    .ensure_fresh_oauth(provider, now_ms, refresher, signal)
                    .await;
            }
            return Ok(Some(cred));
        }

        if let Some(fallback) = &self.env_fallback {
            for env_var in provider_default_env_vars(provider) {
                if let Some(secret) = fallback.get_env(env_var) {
                    let mut metadata = BTreeMap::new();
                    metadata.insert("env_var".to_owned(), (*env_var).to_owned());
                    return Ok(Some(Credential::ApiKey {
                        key: secret,
                        allowed_hosts: default_allowed_hosts_for_provider(provider),
                        metadata,
                    }));
                }
            }
        }

        Ok(None)
    }

    async fn ensure_fresh_oauth(
        &self,
        provider: &str,
        now_ms: i64,
        refresher: Arc<dyn OAuthRefresher>,
        signal: Option<&AbortSignal>,
    ) -> Result<Option<Credential>, ModelsError> {
        let Some(actor_tx) = &self.refresh_actor else {
            return run_single_refresh(
                provider,
                self.min_oauth_validity_ms,
                now_ms,
                Arc::clone(&self.store),
                refresher,
            )
            .await;
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        actor_tx
            .send(RefreshActorCmd::EnsureFresh {
                provider: provider.to_owned(),
                min_validity_ms: self.min_oauth_validity_ms,
                now_ms,
                store: Arc::clone(&self.store),
                refresher,
                reply: reply_tx,
            })
            .map_err(|_| {
                ModelsError::new(ModelsErrorCode::OAuth, "OAuth refresh coordinator closed")
            })?;

        if let Some(sig) = signal {
            tokio::select! {
                biased;
                aborted = sig.cancelled() => Err(ModelsError::new(ModelsErrorCode::Aborted, aborted.reason)),
                res = reply_rx => res.map_err(|_| ModelsError::new(ModelsErrorCode::OAuth, "OAuth refresh waiter dropped"))?,
            }
        } else {
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::OAuth, "OAuth refresh waiter dropped")
            })?
        }
    }

    pub async fn resolve_api_key(
        &self,
        provider: &str,
        api_key_override: Option<&str>,
        signal: Option<&AbortSignal>,
    ) -> Result<Option<SecretString>, ModelsError> {
        let resolved = self.resolve_auth(provider, api_key_override, signal).await?;
        Ok(resolved.and_then(|r| r.api_key))
    }

    pub async fn resolve_auth(
        &self,
        provider: &str,
        api_key_override: Option<&str>,
        signal: Option<&AbortSignal>,
    ) -> Result<Option<ResolvedAuth>, ModelsError> {
        if let Some(sig) = signal {
            sig.check()
                .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
        }
        if let Some(raw_override) = api_key_override
            && !raw_override.is_empty()
        {
            return Ok(Some(ResolvedAuth {
                api_key: Some(SecretString::new(raw_override)),
                headers: BTreeMap::new(),
                base_url: None,
                allowed_hosts: default_allowed_hosts_for_provider(provider),
                source: "override".to_owned(),
                credential: None,
            }));
        }

        let Some(cred) = self.resolve_credential(provider, signal).await? else {
            return Ok(None);
        };

        match &cred {
            Credential::ApiKey {
                key,
                allowed_hosts,
                metadata,
            } => {
                let mut headers = BTreeMap::new();
                let source = metadata
                    .get("env_var")
                    .cloned()
                    .unwrap_or_else(|| "stored credential".to_owned());
                if provider == "anthropic" && source == "ANTHROPIC_AUTH_TOKEN" {
                    headers.insert(
                        "Authorization".to_owned(),
                        format!("Bearer {}", key.expose_secret()),
                    );
                    return Ok(Some(ResolvedAuth {
                        api_key: None,
                        headers,
                        base_url: None,
                        allowed_hosts: allowed_hosts.clone(),
                        source,
                        credential: Some(cred),
                    }));
                }
                Ok(Some(ResolvedAuth {
                    api_key: Some(key.clone()),
                    headers,
                    base_url: None,
                    allowed_hosts: allowed_hosts.clone(),
                    source,
                    credential: Some(cred),
                }))
            }
            Credential::OAuth {
                access,
                allowed_hosts,
                extra,
                ..
            } => {
                let base_url = if provider == "github-copilot" {
                    let enterprise = extra
                        .get("enterpriseUrl")
                        .and_then(|v| v.as_str());
                    Some(derive_copilot_base_url(access.expose_secret(), enterprise))
                } else {
                    None
                };
                Ok(Some(ResolvedAuth {
                    api_key: Some(access.clone()),
                    headers: BTreeMap::new(),
                    base_url,
                    allowed_hosts: allowed_hosts.clone(),
                    source: "OAuth".to_owned(),
                    credential: Some(cred),
                }))
            }
        }
    }
}

pub async fn resolve_credential(
    ctx: &AuthContext,
    provider: &str,
    signal: Option<&AbortSignal>,
) -> Result<Option<Credential>, ModelsError> {
    ctx.resolve_credential(provider, signal).await
}

pub async fn resolve_api_key(
    ctx: &AuthContext,
    provider: &str,
    api_key_override: Option<&str>,
    signal: Option<&AbortSignal>,
) -> Result<Option<SecretString>, ModelsError> {
    ctx.resolve_api_key(provider, api_key_override, signal).await
}
