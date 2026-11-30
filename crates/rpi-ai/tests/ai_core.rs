#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rpi_ai::utils::{
    RetryPolicy, ToolCallArgumentsStream, calculate_context_tokens, compute_retry_delay_ms,
    declarations_equal, estimate_context_tokens, estimate_message_tokens, format_provider_error,
    get_current_system_message, get_current_tools, get_identity_headers, is_context_overflow,
    is_retryable_assistant_error, lead_with_system, normalize_context, normalize_provider_error,
    parse_retry_after_ms, parse_streaming_json, sanitize_surrogates, sanitize_utf16_surrogates,
    transform_messages, validate_tool_arguments, validate_tool_call,
};
use rpi_ai::{
    AnthropicOAuth, Api, ApiCacheRules, AssistantContentBlock, AssistantMessage,
    AssistantMessageEvent, AuthContext, CacheRetention, CacheWarmingPhase, ClientAttribution,
    ClientIdentity, Credential, CredentialKind, CredentialStore, FauxMessageOptions,
    FauxModelDefinition, FauxProvider, FauxProviderOptions, GitHubCopilotOAuth,
    GoogleAntigravityOAuth, GoogleGeminiCliOAuth, GoogleOAuthConfig, InMemoryCredentialStore,
    InMemoryModelsStore, MapEnvFallback, Message, Model, ModelCost, ModelCostTier,
    ModelInputModality, ModelThinkingLevel, Models, ModelsError, ModelsErrorCode, ModelsOptions,
    ModelsStore, OAuthHttpClient, OAuthHttpRequest, OAuthHttpResponse, OAuthRefresher,
    OpenAiCodexOAuth, SecretString, SimpleStreamOptions, StopReason, StoredProviderModels,
    StreamContext, StreamOptions, SystemContent, SystemMessage, TextContent, ThinkingContent,
    ThinkingLevel, Tool, ToolCall, ToolReference, ToolResultMessage, Usage, UserContent,
    UserContentBlock, calculate_cost, clamp_reasoning, default_allowed_hosts_for_provider,
    derive_copilot_base_url, faux_assistant_message, faux_text, faux_thinking, faux_tool_call,
    is_tool_choice_none_cache_safe, load_builtin_catalog, models_are_equal,
    parse_authorization_input, pkce_from_verifier, prompt_cache_ttl_ms,
    resolve_cache_safe_fork_reasoning, should_warm_cache, supports_xhigh,
};
use rpi_foundation::{AbortController, AbortSignal, JsonObject};
use rpi_schema::{int_schema, obj, opt, req, str_schema};
use rpi_telemetry::{InMemoryTelemetry, MetricQuery, TraceQuery};
use serde_json::json;
use tokio::sync::watch;

// ---------- 1. Filtered Model Catalog & Active Models Retention ----------

#[test]
fn filtered_catalog_drops_deprecated_models_and_retains_active_models() {
    let catalog = load_builtin_catalog().expect("builtin catalog should parse cleanly");

    let expected_providers = [
        "anthropic",
        "baseten",
        "cerebras",
        "cloudflare-ai-gateway",
        "deepseek",
        "fireworks",
        "github-copilot",
        "google",
        "google-vertex",
        "groq",
        "huggingface",
        "kimi-coding",
        "meta",
        "minimax",
        "mistral",
        "moonshotai",
        "nvidia",
        "openai",
        "openai-codex",
        "opencode",
        "opencode-go",
        "openrouter",
        "together",
        "typesafe",
        "vercel-ai-gateway",
        "xai",
        "zai",
    ];
    assert_eq!(catalog.providers.len(), expected_providers.len());
    for prov in expected_providers {
        assert!(
            catalog.providers.contains_key(prov),
            "missing active provider {prov}"
        );
        assert!(
            !catalog.all_models(Some(prov)).is_empty(),
            "provider {prov} should retain active models"
        );
        assert!(
            !default_allowed_hosts_for_provider(prov).is_empty(),
            "provider {prov} must have non-empty default_allowed_hosts_for_provider"
        );
    }
    // Regional Chinese variants remain excluded.
    for excluded in [
        "minimax-cn",
        "moonshotai-cn",
        "zai-coding-cn",
        "qwen-token-plan",
        "qwen-token-plan-cn",
        "xiaomi",
        "ant-ling",
    ] {
        assert!(
            !catalog.providers.contains_key(excluded),
            "excluded regional provider {excluded} should not be active"
        );
    }
    assert!(
        catalog.dropped_count > 10,
        "expected deprecated models to be pruned, dropped={}",
        catalog.dropped_count
    );

    // Deprecated models must be absent across providers.
    assert!(catalog.get_chat_model("openai", "gpt-4").is_none());
    assert!(catalog.get_chat_model("openai", "gpt-4-turbo").is_none());
    assert!(
        catalog
            .get_chat_model("openai", "gpt-4o-2024-08-06")
            .is_none()
    );
    assert!(catalog.get_chat_model("openai", "gpt-4.1").is_none());
    assert!(catalog.get_chat_model("openai", "gpt-4.1-mini").is_none());
    assert!(catalog.get_chat_model("openai", "o1").is_none());
    assert!(catalog.get_chat_model("openai", "o1-pro").is_none());
    assert!(catalog.get_chat_model("openai", "o3-mini").is_none());
    assert!(catalog.get_chat_model("google", "gemini-2.5-pro").is_none());
    assert!(
        catalog
            .get_chat_model("google", "gemini-2.5-flash")
            .is_none()
    );
    assert!(
        catalog
            .get_chat_model("google", "gemini-3-flash-preview")
            .is_none()
    );
    assert!(
        catalog
            .get_chat_model("google", "gemini-3.1-pro-preview")
            .is_none()
    );
    assert!(catalog.get_chat_model("zai", "glm-4.7").is_none());
    assert!(
        catalog
            .get_chat_model("openrouter", "openai/gpt-4o-2024-08-06")
            .is_none()
    );

    // Active models must be retained.
    assert!(
        catalog
            .get_chat_model("anthropic", "claude-sonnet-4-5")
            .is_some()
    );
    assert!(
        catalog
            .get_chat_model("anthropic", "claude-opus-5-5")
            .is_some()
    );
    assert!(
        catalog
            .get_chat_model("anthropic", "claude-haiku-5-5")
            .is_some()
    );
    assert!(catalog.get_chat_model("openai", "gpt-6.2-astra").is_some());
    assert!(catalog.get_chat_model("openai", "gpt-5.4").is_some());
    assert!(
        catalog
            .get_chat_model("openai-codex", "gpt-6.2-astra")
            .is_some()
    );
    assert!(
        catalog
            .get_chat_model("google", "gemini-4-argon")
            .is_some()
    );
    assert!(
        catalog
            .get_chat_model("google-vertex", "gemini-4-argon")
            .is_some()
    );
    assert!(
        catalog
            .get_chat_model("deepseek", "deepseek-flash")
            .is_some()
    );
    assert!(catalog.get_chat_model("zai", "glm-5.3").is_some());
    assert!(
        catalog
            .get_chat_model("github-copilot", "claude-opus-5.5")
            .is_some()
    );
    assert!(catalog.get_chat_model("xai", "grok-4.7").is_some());
}

#[test]
fn catalog_filter_rules_and_pkce_s256_rfc7636_vector() {
    use rpi_ai::CatalogFilter;

    let builtin = CatalogFilter::default_builtin().expect("builtin filter loads");
    assert_eq!(builtin.active_providers.len(), 27);
    assert!(builtin.is_provider_active("openai"));
    assert!(builtin.is_provider_active("anthropic"));
    assert!(builtin.is_provider_active("deepseek"));
    assert!(builtin.is_provider_active("zai"));
    assert!(!builtin.is_provider_active("minimax-cn"));
    assert!(!builtin.is_model_allowed("openai", "gpt-4"));
    assert!(!builtin.is_model_allowed("openrouter", "openai/gpt-4o-2024-08-06"));
    assert!(builtin.is_model_allowed("openai", "gpt-5.4"));
    assert!(builtin.keep_models.is_empty());
    assert!(CatalogFilter::from_json_str("{not-json").is_err());
    let parsed = CatalogFilter::from_json_str(
        r#"{"active_providers":["openai"],"drop_model_patterns":["gpt-4*"],"keep_models":[]}"#,
    )
    .expect("valid filter JSON parses");
    assert_eq!(parsed.active_providers, vec!["openai"]);

    // Custom filter: keep_models overrides drop_model_patterns for both bare and qualified IDs.
    let custom = CatalogFilter {
        active_providers: vec!["openai".to_owned(), "openrouter".to_owned()],
        drop_model_patterns: vec!["gpt-4*".to_owned()],
        keep_models: vec![
            "gpt-4-special".to_owned(),
            "openrouter/openai/gpt-4-pinned".to_owned(),
        ],
    };
    assert!(custom.is_model_allowed("openai", "gpt-4-special"));
    assert!(custom.is_model_allowed("openrouter", "openai/gpt-4-pinned"));
    assert!(!custom.is_model_allowed("openai", "gpt-4-turbo"));
    assert!(!custom.is_model_allowed("anthropic", "claude-opus-5-5"));

    // RFC 7636 Appendix B S256 PKCE test vector.
    let pkce = pkce_from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert_eq!(pkce.verifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert_eq!(pkce.challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
}

// ---------- 2. Cliff Tier Cost Math, Reasoning Clamping & ApiCacheRules ----------

#[test]
fn cliff_tier_cost_math_reasoning_clamping_and_cache_rules() {
    let catalog = load_builtin_catalog().unwrap();
    let gpt_54 = catalog.get_chat_model("openai", "gpt-5.4").unwrap();
    // gpt-5.4 base: input=2.5, output=15, cacheRead=0.25, tier above_tokens=272000 -> input=5, output=22.5, cacheRead=0.5

    // Exactly at cliff (272_000) does NOT trigger `input_tokens > above_tokens`.
    let mut below_usage = Usage {
        input: 72_000,
        cache_read: 200_000,
        cache_write: 0,
        output: 10_000,
        ..Usage::default()
    };
    let below_cost = calculate_cost(&gpt_54, &mut below_usage);
    assert!((below_cost.input - (72_000.0 * 2.5 / 1_000_000.0)).abs() < 1e-9);
    assert!((below_cost.cache_read - (200_000.0 * 0.25 / 1_000_000.0)).abs() < 1e-9);
    assert!((below_cost.output - (10_000.0 * 15.0 / 1_000_000.0)).abs() < 1e-9);

    // 1 token above cliff (272_001) applies tier rates to the FULL category.
    let mut above_usage = Usage {
        input: 72_001,
        cache_read: 200_000,
        cache_write: 0,
        output: 10_000,
        ..Usage::default()
    };
    let above_cost = calculate_cost(&gpt_54, &mut above_usage);
    assert!((above_cost.input - (72_001.0 * 5.0 / 1_000_000.0)).abs() < 1e-9);
    assert!((above_cost.cache_read - (200_000.0 * 0.5 / 1_000_000.0)).abs() < 1e-9);
    assert!((above_cost.output - (10_000.0 * 22.5 / 1_000_000.0)).abs() < 1e-9);
    assert_eq!(above_cost.total_from_provider, Some(false));

    // Anthropic 1h cache write charges 2x base input for `cache_write_1h` and regular `cache_write` for short writes.
    let opus = catalog
        .get_chat_model("anthropic", "claude-opus-5-5")
        .unwrap();
    // opus-5-5: input=4, cacheWrite=5
    let mut anthropic_usage = Usage {
        input: 1_000,
        output: 500,
        cache_read: 0,
        cache_write: 10_000,
        cache_write_1h: Some(4_000),
        ..Usage::default()
    };
    let anthropic_cost = calculate_cost(&opus, &mut anthropic_usage);
    // short_write = 6_000 * 5 = 30_000; long_write = 4_000 * (4 * 2) = 32_000 -> 62_000 / 1e6 = 0.062
    assert!((anthropic_cost.cache_write - 0.062).abs() < 1e-9);

    // Reasoning clamping & xhigh support.
    assert!(supports_xhigh(&opus));
    let sonnet_45 = catalog
        .get_chat_model("anthropic", "claude-sonnet-4-5")
        .unwrap();
    assert!(!supports_xhigh(&sonnet_45));
    // opus-5-5 disables `minimal` (`"minimal": null`), so clamping Minimal moves upward to Low.
    assert_eq!(
        clamp_reasoning(&opus, Some(ThinkingLevel::Minimal)),
        Some(ThinkingLevel::Low)
    );
    // sonnet-4-5 does not support XHigh or Max, so clamping XHigh steps down to High.
    assert_eq!(
        clamp_reasoning(&sonnet_45, Some(ThinkingLevel::XHigh)),
        Some(ThinkingLevel::High)
    );
    assert!(models_are_equal(Some(&opus), Some(&opus)));
    assert!(!models_are_equal(Some(&opus), Some(&sonnet_45)));

    // ApiCacheRules & cache warming.
    assert!(!is_tool_choice_none_cache_safe(&opus));
    assert!(is_tool_choice_none_cache_safe(&gpt_54));
    let google_argon = catalog
        .get_chat_model("google", "gemini-4-argon")
        .unwrap();
    assert!(is_tool_choice_none_cache_safe(&google_argon));

    // Opus 5.5 supports mid-convo effort and cannot disable thinking (`off: null`), so warm fork drops effort to Low.
    assert_eq!(
        resolve_cache_safe_fork_reasoning(&opus, Some(ModelThinkingLevel::High), false),
        Some(ThinkingLevel::Low)
    );
    // Sonnet 4.5 does NOT support mid-convo effort, so warm fork preserves High to avoid busting prefix cache!
    assert_eq!(
        resolve_cache_safe_fork_reasoning(&sonnet_45, Some(ModelThinkingLevel::High), false),
        Some(ThinkingLevel::High)
    );
    // Cold serialized-transcript compaction can freely disable thinking on Sonnet 4.5.
    assert_eq!(
        resolve_cache_safe_fork_reasoning(&sonnet_45, Some(ModelThinkingLevel::High), true),
        None
    );

    assert_eq!(
        prompt_cache_ttl_ms(&opus, Some(CacheRetention::Short), false),
        Some(300_000)
    );
    assert_eq!(
        prompt_cache_ttl_ms(&opus, Some(CacheRetention::Long), false),
        Some(3_600_000)
    );
    assert_eq!(
        prompt_cache_ttl_ms(&gpt_54, Some(CacheRetention::Short), false),
        Some(300_000)
    );
    assert!(!ApiCacheRules::for_model(&opus).is_tool_choice_none_cache_safe());
    // Large prompt on adaptive-thinking Opus should warm cache during streaming.
    assert!(should_warm_cache(
        &opus,
        100_000,
        CacheWarmingPhase::Streaming,
        Some(ThinkingLevel::High)
    ));
    // Non-adaptive reasoning on Sonnet 4.5 cannot safely replay with max_tokens=1.
    assert!(!should_warm_cache(
        &sonnet_45,
        100_000,
        CacheWarmingPhase::Streaming,
        Some(ThinkingLevel::High)
    ));
}

// ---------- 3. SecretString Redaction, Allowed Hosts & Zero-Trust Auth Isolation ----------

#[tokio::test]
async fn secret_string_redaction_host_binding_and_zero_trust_isolation() {
    let raw = "sk-live-ultra-secret-value-999";
    let secret = SecretString::new(raw);
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(secret.expose_secret(), raw);

    let cred = Credential::api_key("anthropic", secret.clone());
    assert!(
        !format!("{cred:?}").contains("sk-live-ultra-secret"),
        "Debug formatting of Credential must never expose raw secret"
    );
    assert!(cred.is_host_allowed("api.anthropic.com"));
    assert!(cred.is_host_allowed("https://api.anthropic.com/v1/messages"));
    assert!(!cred.is_host_allowed("evil-anthropic.com"));
    assert!(!cred.is_host_allowed("https://attacker.example/v1/messages"));

    let vertex_hosts = default_allowed_hosts_for_provider("google-vertex");
    let vertex_cred = Credential::api_key_with_hosts("vertex-key", vertex_hosts, BTreeMap::new());
    assert!(vertex_cred.is_host_allowed("https://us-central1-aiplatform.googleapis.com/v1"));
    assert!(!vertex_cred.is_host_allowed("https://googleapis.com"));
    assert!(!vertex_cred.is_host_allowed("https://googleapis.com.evil.org"));

    // Explicit storage JSON round-trip.
    let stored_json = cred.to_storage_json().unwrap();
    let restored = Credential::from_storage_json("anthropic", &stored_json).unwrap();
    assert_eq!(restored, cred);

    // Zero-trust isolation: empty CredentialStore returns None by default; opt-in fallback works only when attached.
    let store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
    let strict_ctx = AuthContext::new(Arc::clone(&store));
    assert!(
        strict_ctx
            .resolve_api_key("openai", None, None)
            .await
            .unwrap()
            .is_none()
    );

    // Explicit per-call override works even when store is empty.
    let override_key = strict_ctx
        .resolve_api_key("openai", Some("sk-per-call"), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(override_key.expose_secret(), "sk-per-call");

    // Opt-in MapEnvFallback resolves only when explicitly configured.
    let env_fallback = Arc::new(MapEnvFallback::new().with_var("OPENAI_API_KEY", "sk-from-opt-in"));
    let opt_in_ctx = AuthContext::new(Arc::clone(&store)).with_env_fallback(env_fallback);
    let resolved_opt_in = opt_in_ctx
        .resolve_api_key("openai", None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved_opt_in.expose_secret(), "sk-from-opt-in");

    // Stored credential always takes precedence over opt-in env fallback, and `list()` never exposes secrets.
    store
        .write("openai", Credential::api_key("openai", "sk-stored-wins"), None)
        .await
        .unwrap();
    let winner = opt_in_ctx
        .resolve_api_key("openai", None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(winner.expose_secret(), "sk-stored-wins");

    let listed = store.list(None).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].provider, "openai");
    assert_eq!(listed[0].kind, CredentialKind::ApiKey);
    assert_eq!(listed[0].allowed_hosts, vec!["api.openai.com".to_owned()]);
    let listed_json = serde_json::to_string(&listed).unwrap();
    assert!(!listed_json.contains("sk-stored-wins"));
}

// ---------- 4. Single-Flight Concurrent OAuth Refresh Deduplication ----------

struct CountingRefresher {
    calls: Arc<AtomicUsize>,
}

impl OAuthRefresher for CountingRefresher {
    fn refresh<'a>(
        &'a self,
        credential: &'a Credential,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Credential, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::time::sleep(Duration::from_millis(40)).await;
            let Credential::OAuth { allowed_hosts, .. } = credential else {
                return Err(ModelsError::new(ModelsErrorCode::OAuth, "expected oauth"));
            };
            Ok(Credential::OAuth {
                access: SecretString::new(format!("fresh-access-{n}")),
                refresh: SecretString::new(format!("rotated-refresh-{n}")),
                expires: now_ms + 3_600_000,
                project_id: Some("proj-1".to_owned()),
                email: None,
                allowed_hosts: allowed_hosts.clone(),
                extra: BTreeMap::new(),
            })
        })
    }
}

#[tokio::test]
async fn single_flight_oauth_refresh_deduplicates_concurrent_callers() {
    let store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
    // Already expired (`expires = 1_000`).
    store
        .write(
            "anthropic",
            Credential::oauth("anthropic", "stale-access", "initial-refresh", 1_000),
            None,
        )
        .await
        .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let auth_ctx = AuthContext::new(Arc::clone(&store));
    auth_ctx.register_oauth_refresher(
        "anthropic",
        Arc::new(CountingRefresher {
            calls: Arc::clone(&calls),
        }),
    );

    let mut tasks = Vec::new();
    for _ in 0..12 {
        let ctx = auth_ctx.clone();
        tasks.push(tokio::spawn(async move {
            ctx.resolve_credential_at("anthropic", 50_000, None)
                .await
                .unwrap()
                .unwrap()
        }));
    }

    let results = futures_util::future::join_all(tasks).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "12 concurrent callers must trigger exactly 1 OAuth refresh"
    );

    for res in results {
        let cred = res.unwrap();
        assert_eq!(cred.kind(), CredentialKind::OAuth);
        if let Credential::OAuth {
            access, refresh, ..
        } = cred
        {
            assert_eq!(access.expose_secret(), "fresh-access-1");
            assert_eq!(refresh.expose_secret(), "rotated-refresh-1");
        }
    }

    // Subsequent call sees persisted fresh credential with zero extra refreshes.
    let cached = auth_ctx
        .resolve_credential_at("anthropic", 60_000, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    if let Credential::OAuth { access, .. } = cached {
        assert_eq!(access.expose_secret(), "fresh-access-1");
    }
}

// ---------- 5. PKCE S256 Vector & Mock OAuth Flows ----------

#[derive(Clone)]
struct QueuedOAuthHttpClient {
    tx: Arc<watch::Sender<(VecDeque<OAuthHttpResponse>, Vec<OAuthHttpRequest>)>>,
    rx: watch::Receiver<(VecDeque<OAuthHttpResponse>, Vec<OAuthHttpRequest>)>,
}

impl QueuedOAuthHttpClient {
    fn new(responses: Vec<OAuthHttpResponse>) -> Self {
        let (tx, rx) = watch::channel((VecDeque::from(responses), Vec::new()));
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    fn requests(&self) -> Vec<OAuthHttpRequest> {
        self.rx.borrow().1.clone()
    }
}

impl OAuthHttpClient for QueuedOAuthHttpClient {
    fn execute<'a>(
        &'a self,
        request: OAuthHttpRequest,
        _signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthHttpResponse, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            let mut next_resp = None;
            self.tx.send_modify(|(queue, reqs)| {
                reqs.push(request);
                next_resp = queue.pop_front();
            });
            next_resp.ok_or_else(|| {
                ModelsError::new(ModelsErrorCode::OAuth, "Mock HTTP queue exhausted")
            })
        })
    }
}

fn json_http_ok(body: serde_json::Value) -> OAuthHttpResponse {
    OAuthHttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: body.to_string(),
    }
}

#[tokio::test]
async fn pkce_rfc7636_vector_and_oauth_provider_flows() {
    // RFC 7636 Appendix B exact S256 vector.
    let pair = pkce_from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert_eq!(
        pair.challenge,
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    // Authorization input formats.
    let p_url = parse_authorization_input("http://localhost:53692/callback?code=abc123&state=st99");
    assert_eq!(p_url.code.as_deref(), Some("abc123"));
    assert_eq!(p_url.state.as_deref(), Some("st99"));

    let p_hash = parse_authorization_input("code_xyz#state_xyz");
    assert_eq!(p_hash.code.as_deref(), Some("code_xyz"));
    assert_eq!(p_hash.state.as_deref(), Some("state_xyz"));

    let p_qs = parse_authorization_input("code=qcode&state=qstate");
    assert_eq!(p_qs.code.as_deref(), Some("qcode"));
    assert_eq!(p_qs.state.as_deref(), Some("qstate"));

    let p_raw = parse_authorization_input("  bare-auth-code  ");
    assert_eq!(p_raw.code.as_deref(), Some("bare-auth-code"));
    assert_eq!(p_raw.state, None);

    // 5a. Anthropic PKCE exchange + state mismatch rejection.
    let anthropic_http = QueuedOAuthHttpClient::new(vec![json_http_ok(json!({
        "access_token": "ant-acc-1",
        "refresh_token": "ant-ref-1",
        "expires_in": 3600
    }))]);
    let anthropic_oauth = AnthropicOAuth::new(Arc::new(anthropic_http.clone()));
    let ant_req = AnthropicOAuth::build_authorization_request(true, None).unwrap();
    assert!(ant_req.url.contains("code_challenge_method=S256"));
    assert!(
        anthropic_oauth
            .exchange_authorization_input("code1#wrong_state", &ant_req, 1_000, None)
            .await
            .is_err()
    );
    let ant_cred = anthropic_oauth
        .exchange_authorization_input(
            &format!("ant_code_ok#{}", ant_req.state),
            &ant_req,
            1_000_000,
            None,
        )
        .await
        .unwrap();
    assert!(ant_cred.is_host_allowed("api.anthropic.com"));

    // 5b. OpenAI Codex PKCE exchange with JWT accountId extraction.
    let header_b64 = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#.as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct_codex_42"
            }
        })
        .to_string()
        .as_bytes(),
    );
    let fake_jwt = format!("{header_b64}.{payload_b64}.sig");
    let codex_http = QueuedOAuthHttpClient::new(vec![json_http_ok(json!({
        "access_token": fake_jwt,
        "refresh_token": "codex-ref-1",
        "expires_in": 1800
    }))]);
    let codex_oauth = OpenAiCodexOAuth::new(Arc::new(codex_http));
    let codex_req = OpenAiCodexOAuth::build_authorization_request(Some("pi"), None).unwrap();
    let codex_cred = codex_oauth
        .exchange_authorization_input(
            &format!(
                "http://localhost:1455/auth/callback?code=cdx1&state={}",
                codex_req.state
            ),
            &codex_req,
            2_000_000,
            None,
        )
        .await
        .unwrap();
    if let Credential::OAuth {
        project_id,
        allowed_hosts,
        ..
    } = codex_cred
    {
        assert_eq!(project_id.as_deref(), Some("acct_codex_42"));
        assert!(allowed_hosts.contains(&"chatgpt.com".to_owned()));
    }

    // 5c. GitHub Copilot device-code flow (`pending` -> `slow_down` -> `complete` -> v2 token).
    let copilot_tok = "tid=1;exp=9999999;proxy-ep=proxy.enterprise-test.githubcopilot.com";
    assert_eq!(
        derive_copilot_base_url(copilot_tok, None),
        "https://api.enterprise-test.githubcopilot.com"
    );
    let copilot_http = QueuedOAuthHttpClient::new(vec![
        json_http_ok(json!({
            "device_code": "gh_dev_1",
            "user_code": "ABCD-1234",
            "verification_uri": "https://github.com/login/device",
            "interval": 1,
            "expires_in": 900
        })),
        json_http_ok(json!({ "error": "authorization_pending" })),
        json_http_ok(json!({ "error": "slow_down", "interval": 1 })),
        json_http_ok(json!({ "access_token": "ghu_user_token_1" })),
        json_http_ok(json!({
            "token": copilot_tok,
            "expires_at": 5_000
        })),
    ]);
    let copilot_oauth = GitHubCopilotOAuth::new(Arc::new(copilot_http.clone()));
    let dev_start = copilot_oauth.start_device_flow(None, None).await.unwrap();
    assert_eq!(dev_start.user_code, "ABCD-1234");
    let copilot_cred = copilot_oauth
        .complete_device_flow(None, &dev_start, false, Some(1), 1_000_000, None)
        .await
        .unwrap();
    assert!(copilot_cred.is_host_allowed("api.enterprise-test.githubcopilot.com"));
    assert_eq!(copilot_http.requests().len(), 5);

    // 5d. Google Gemini CLI & Antigravity OAuth (preserving unrotated refresh token on refresh).
    let google_http = QueuedOAuthHttpClient::new(vec![
        json_http_ok(json!({
            "access_token": "ya29.initial",
            "refresh_token": "1//google-refresh-keep",
            "expires_in": 3600
        })),
        json_http_ok(json!({
            "access_token": "ya29.refreshed",
            "expires_in": 3600
        })),
        json_http_ok(json!({
            "access_token": "ya29.agy",
            "refresh_token": "1//agy-refresh",
            "expires_in": 3600
        })),
    ]);
    let gemini_oauth = GoogleGeminiCliOAuth::new(
        GoogleOAuthConfig::gemini_cli("gem-client-id", None),
        Arc::new(google_http.clone()),
    );
    let gem_req = gemini_oauth.build_authorization_request(None).unwrap();
    assert!(gem_req.url.contains("access_type=offline"));
    let gem_cred = gemini_oauth
        .exchange_authorization_input(
            &format!("?code=g_code_1&state={}", gem_req.state),
            &gem_req,
            Some("gcp-proj-7".to_owned()),
            Some("dev@example.com".to_owned()),
            1_000_000,
            None,
        )
        .await
        .unwrap();
    let gem_refreshed = gemini_oauth
        .refresh_credential(&gem_cred, 2_000_000, None)
        .await
        .unwrap();
    if let Credential::OAuth {
        access,
        refresh,
        project_id,
        email,
        ..
    } = &gem_refreshed
    {
        assert_eq!(access.expose_secret(), "ya29.refreshed");
        assert_eq!(refresh.expose_secret(), "1//google-refresh-keep");
        assert_eq!(project_id.as_deref(), Some("gcp-proj-7"));
        assert_eq!(email.as_deref(), Some("dev@example.com"));
    }
    assert!(gem_refreshed.is_host_allowed("cloudcode-pa.googleapis.com"));

    let agy_oauth = GoogleAntigravityOAuth::new(
        GoogleOAuthConfig::antigravity("agy-client-id", Some(SecretString::new("agy-sec"))),
        Arc::new(google_http),
    );
    let agy_req = agy_oauth.build_authorization_request(None).unwrap();
    let agy_cred = agy_oauth
        .exchange_authorization_input(
            &format!("g_code_2#{}", agy_req.state),
            &agy_req,
            None,
            None,
            1_000_000,
            None,
        )
        .await
        .unwrap();
    assert!(agy_cred.is_host_allowed("generativelanguage.googleapis.com"));
}

// ---------- 6. Transcript, lead_with_system, & Orphaned Tool Call Transformation ----------

#[test]
fn transcript_replay_and_message_transformation() {
    let tool_a = Tool {
        name: "read_file".to_owned(),
        description: "Read file".to_owned(),
        parameters: obj([("path", req(str_schema()))]),
        constrained_sampling: None,
    };
    let tool_b = Tool {
        name: "write_file".to_owned(),
        description: "Write file".to_owned(),
        parameters: obj([("path", req(str_schema())), ("body", req(str_schema()))]),
        constrained_sampling: None,
    };
    assert!(declarations_equal(&tool_a, &tool_a.clone()));
    assert!(!declarations_equal(&tool_a, &tool_b));

    let ctx = StreamContext {
        system_prompt: Some("Base prompt".to_owned()),
        tools: Some(vec![tool_a.clone(), tool_b.clone()]),
        messages: vec![
            Message::User(rpi_ai::UserMessage {
                content: UserContent::from("First user turn"),
                timestamp: 10,
            }),
            Message::System(SystemMessage {
                content: SystemContent::from("Mid-turn policy addition"),
                sections: Some(BTreeMap::from([
                    ("rules".to_owned(), Some("<rules>strict</rules>".to_owned())),
                    ("obsolete".to_owned(), Some("old".to_owned())),
                ])),
                tools_added: None,
                tools_removed: Some(vec![ToolReference {
                    name: "write_file".to_owned(),
                }]),
                timestamp: 20,
            }),
            Message::System(SystemMessage {
                content: SystemContent::from(""),
                sections: Some(BTreeMap::from([("obsolete".to_owned(), None)])),
                tools_added: None,
                tools_removed: None,
                timestamp: 30,
            }),
        ],
    };

    let normalized = normalize_context(&ctx);
    let active_tools = get_current_tools(&normalized.messages);
    assert_eq!(active_tools.len(), 1);
    assert_eq!(active_tools[0].name, "read_file");

    let collapsed = lead_with_system(&normalized);
    assert_eq!(collapsed.messages.len(), 2);
    let head_sys = get_current_system_message(&collapsed.messages).unwrap();
    assert!(
        rpi_ai::utils::get_system_message_text(&head_sys).contains("Base prompt\n\nMid-turn policy addition\n\n<rules>strict</rules>")
    );
    assert!(!rpi_ai::utils::get_system_message_text(&head_sys).contains("old"));

    // Cross-model transformation + orphaned tool call synthesis + mid-turn system holdback.
    let target_model = Model {
        id: "claude-opus-5-5".to_owned(),
        name: "Claude Opus 5.5".to_owned(),
        api: Api::AnthropicMessages,
        provider: "anthropic".to_owned(),
        base_url: "https://api.anthropic.com".to_owned(),
        reasoning: true,
        input: vec![ModelInputModality::Text], // non-vision to also test image downgrade!
        input_limits: None,
        cost: ModelCost {
            input: 4.0,
            output: 20.0,
            cache_read: 0.2,
            cache_write: 5.0,
            tiers: Some(vec![ModelCostTier {
                above_tokens: 200_000,
                input: 8.0,
                output: 40.0,
                cache_read: 0.4,
                cache_write: 10.0,
            }]),
        },
        headers: None,
        thinking_level_map: None,
        prompt_cache: None,
        context_window: 1_000_000,
        max_tokens: 128_000,
        sampling_params: None,
        sampling_params_by_thinking_level: None,
        compat: None,
    };

    let foreign_assistant = AssistantMessage {
        content: vec![
            AssistantContentBlock::Thinking(ThinkingContent {
                thinking: "foreign secret chain of thought".to_owned(),
                thinking_signature: Some("foreign-sig".to_owned()),
                redacted: None,
            }),
            AssistantContentBlock::ToolCall(ToolCall {
                id: "call|invalid|chars|1".to_owned(),
                name: "read_file".to_owned(),
                arguments: JsonObject::new(),
                thought_signature: Some("foreign-thought".to_owned()),
                namespace: None,
                arguments_error: None,
            }),
            AssistantContentBlock::ToolCall(ToolCall {
                id: "call|orphaned|2".to_owned(),
                name: "read_file".to_owned(),
                arguments: JsonObject::new(),
                thought_signature: None,
                namespace: None,
                arguments_error: None,
            }),
        ],
        api: Api::OpenAiResponses,
        provider: "openai".to_owned(),
        model: "gpt-6.2-astra".to_owned(),
        response_model: None,
        response_id: None,
        provider_thinking_level: None,
        thinking_level: None,
        diagnostics: None,
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        deferred: None,
        error_message: None,
        raw_stop_reason: None,
        end_turn: None,
        timestamp: 100,
        duration_ms: None,
    };

    let errored_assistant = AssistantMessage {
        stop_reason: StopReason::Error,
        error_message: Some("500 internal error".to_owned()),
        ..foreign_assistant.clone()
    };

    let raw_history = vec![
        Message::User(rpi_ai::UserMessage {
            content: UserContent::Blocks(vec![
                UserContentBlock::Text(TextContent::new("Inspect screenshot")),
                UserContentBlock::Image(rpi_ai::ImageContent {
                    data: "aGVsbG8=".to_owned(),
                    mime_type: "image/png".to_owned(),
                }),
            ]),
            timestamp: 90,
        }),
        Message::Assistant(foreign_assistant),
        Message::System(SystemMessage {
            content: SystemContent::from("Mid-tool system note"),
            sections: None,
            tools_added: None,
            tools_removed: None,
            timestamp: 105,
        }),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "call|invalid|chars|1".to_owned(),
            tool_name: "read_file".to_owned(),
            content: vec![UserContentBlock::Text(TextContent::new("contents ok"))],
            details: None,
            usage: None,
            nested_calls: None,
            is_error: false,
            timestamp: 110,
            duration_ms: None,
        }),
        Message::Assistant(errored_assistant),
        Message::User(rpi_ai::UserMessage {
            content: UserContent::from("Continue"),
            timestamp: 120,
        }),
    ];

    let transformed = transform_messages(&raw_history, &target_model, None);
    // Expected sequence:
    // [0] User (with image downgraded to text placeholder)
    // [1] Assistant (foreign thinking dropped, tool call IDs sanitized, thought_signature stripped)
    // [2] ToolResult for call_invalid_chars_1 (remapped ID)
    // [3] Synthetic error ToolResult for call_orphaned_2
    // [4] Held SystemMessage ("Mid-tool system note")
    // (errored_assistant skipped!)
    // [5] User ("Continue")
    assert_eq!(transformed.len(), 6);

    assert!(matches!(&transformed[0], Message::User(_)));
    if let Message::User(u0) = &transformed[0] {
        let txt = rpi_ai::utils::user_content_text(&u0.content, "\n");
        assert!(txt.contains("(image omitted: model does not support images)"));
    }

    if let Message::Assistant(a1) = &transformed[1] {
        assert_eq!(
            a1.content.len(),
            2,
            "foreign thinking block must be stripped"
        );
        if let AssistantContentBlock::ToolCall(tc0) = &a1.content[0] {
            assert_eq!(tc0.id, "call_invalid_chars_1");
            assert!(tc0.thought_signature.is_none());
        }
    }

    if let Message::ToolResult(tr1) = &transformed[2] {
        assert_eq!(tr1.tool_call_id, "call_invalid_chars_1");
        assert!(!tr1.is_error);
    }

    assert!(matches!(&transformed[3], Message::ToolResult(_)));
    if let Message::ToolResult(tr_synth) = &transformed[3] {
        assert_eq!(tr_synth.tool_call_id, "call_orphaned_2");
        assert!(tr_synth.is_error);
    }

    assert!(matches!(&transformed[4], Message::System(_)));
    assert!(matches!(&transformed[5], Message::User(_)));
}

// ---------- 7. Streaming JSON Partial Repair & Tool Schema Coercion ----------

#[test]
fn streaming_json_incremental_repair_and_schema_coercion() {
    let mut stream = ToolCallArgumentsStream::new();

    let p1 = stream.append(r#"{"path": "/src/li"#);
    assert_eq!(p1.get("path"), Some(&json!("/src/li")));

    // Split mid-escape `\"` across chunks: held back until second char arrives!
    let p2 = stream.append(r#"b.rs", "note": "quote \"#);
    assert_eq!(p2.get("path"), Some(&json!("/src/lib.rs")));
    assert_eq!(p2.get("note"), Some(&json!("quote ")));

    let p3 = stream.append(r#""ok\"", "lines": [10, 2"#);
    assert_eq!(p3.get("note"), Some(&json!("quote \"ok\"")));
    assert_eq!(p3.get("lines"), Some(&json!([10, 2])));

    let p4 = stream.append(r#"5], "active": tr"#);
    assert_eq!(p4.get("lines"), Some(&json!([10, 25])));
    assert_eq!(p4.get("active"), Some(&json!(true)));

    let p5 = stream.append(r#"ue, "ratio": 1.5e+"#);
    assert_eq!(p5.get("ratio"), Some(&json!(1.5)));

    let p6 = stream.append("2}");
    assert_eq!(p6.get("ratio"), Some(&json!(150.0)));

    let finished = stream.finish();
    assert!(finished.arguments_error.is_none());
    assert_eq!(finished.arguments.get("path"), Some(&json!("/src/lib.rs")));

    // Truncated array/object standalone `parse_streaming_json`.
    let repaired_val = parse_streaming_json(r#"{"items": [{"name": "alpha"}, {"name": "be"#);
    assert_eq!(
        repaired_val,
        json!({"items": [{"name": "alpha"}, {"name": "be"}]})
    );

    // Schema validation + string-to-integer coercion via `rpi-schema`.
    let search_tool = Tool {
        name: "search".to_owned(),
        description: "Search lines".to_owned(),
        parameters: obj([("query", req(str_schema())), ("limit", opt(int_schema()))]),
        constrained_sampling: None,
    };
    let mut raw_args = JsonObject::new();
    raw_args.insert("query".to_owned(), json!("needle"));
    raw_args.insert("limit".to_owned(), json!("25"));
    let call = ToolCall {
        id: "call_1".to_owned(),
        name: "search".to_owned(),
        arguments: raw_args,
        thought_signature: None,
        namespace: None,
        arguments_error: None,
    };
    let coerced = validate_tool_call(std::slice::from_ref(&search_tool), &call).unwrap();
    assert_eq!(coerced.get("query"), Some(&json!("needle")));
    assert_eq!(coerced.get("limit"), Some(&json!(25)));
    // Original ToolCall in transcript remains unmutated (`"25"` string).
    assert_eq!(call.arguments.get("limit"), Some(&json!("25")));

    // Invalid tool arguments produce a formatted dotted error message.
    let bad_call = ToolCall {
        id: "call_2".to_owned(),
        name: "search".to_owned(),
        arguments: JsonObject::new(),
        thought_signature: None,
        namespace: None,
        arguments_error: None,
    };
    let err_msg = validate_tool_arguments(&search_tool, &bad_call).unwrap_err();
    assert!(err_msg.contains("Validation failed for tool \"search\""));
}

// ---------- 8. FauxProvider Streaming, Multi-Turn Tool Loop, Watch & Telemetry ----------

#[tokio::test]
async fn faux_provider_streaming_multi_turn_tools_watch_and_telemetry() {
    let mem_telemetry = InMemoryTelemetry::new();
    let telemetry_handle = mem_telemetry.handle();

    let models_store: Arc<dyn ModelsStore> = Arc::new(InMemoryModelsStore::new());
    let models = Models::new(ModelsOptions {
        auth_context: None,
        models_store: Some(Arc::clone(&models_store)),
        identity: None,
        load_builtin_catalog: false,
    });
    let mut change_rx = models.subscribe_changes();

    let faux = FauxProvider::new(FauxProviderOptions {
        api: Some(Api::Faux),
        provider: Some("faux-test".to_owned()),
        models: vec![FauxModelDefinition {
            id: "faux-coder".to_owned(),
            name: Some("Faux Coder".to_owned()),
            reasoning: true,
            input: vec![ModelInputModality::Text],
            input_limits: None,
            cost: ModelCost {
                input: 2.0,
                output: 10.0,
                cache_read: 0.2,
                cache_write: 2.5,
                tiers: None,
            },
            context_window: 128_000,
            max_tokens: 16_384,
        }],
        tokens_per_chunk: 2,
        tokens_per_second: None,
    });
    faux.register(&models);

    // Watch notification fires on provider registration.
    change_rx.changed().await.unwrap();
    assert!(
        change_rx
            .borrow()
            .provider_ids
            .contains(&"faux-test".to_owned())
    );

    // ModelsStore round-trip check.
    let model = models.get_model("faux-test", "faux-coder").unwrap();
    models_store
        .write(
            "faux-test",
            StoredProviderModels {
                models: vec![rpi_ai::AnyModel::Chat(model.clone())],
                checked_at: 12345,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        models_store
            .read("faux-test", None)
            .await
            .unwrap()
            .unwrap()
            .checked_at,
        12345
    );

    let calc_tool = Tool {
        name: "add".to_owned(),
        description: "Add two integers".to_owned(),
        parameters: obj([("a", req(int_schema())), ("b", req(int_schema()))]),
        constrained_sampling: None,
    };

    let mut call_args = JsonObject::new();
    call_args.insert("a".to_owned(), json!(19));
    call_args.insert("b".to_owned(), json!(23));

    faux.set_responses(vec![
        faux_assistant_message(
            vec![
                faux_thinking("Need to compute 19 + 23 via tool."),
                faux_tool_call("add", call_args, Some("call-add-1".to_owned())),
            ],
            FauxMessageOptions {
                stop_reason: Some(StopReason::ToolUse),
                ..FauxMessageOptions::default()
            },
        ),
        faux_assistant_message(
            vec![faux_text("The sum is 42.")],
            FauxMessageOptions::default(),
        ),
    ]);
    assert_eq!(faux.pending_count(), 2);

    let mut ctx = StreamContext {
        system_prompt: Some("You are a precise calculator assistant.".to_owned()),
        messages: vec![Message::User(rpi_ai::UserMessage {
            content: UserContent::from("What is 19 + 23?"),
            timestamp: 1_000,
        })],
        tools: Some(vec![calc_tool.clone()]),
    };
    let opts = SimpleStreamOptions {
        stream: StreamOptions {
            session_id: Some("sess-multi-turn-1".to_owned()),
            telemetry: Some(telemetry_handle),
            ..StreamOptions::default()
        },
        reasoning: Some(ThinkingLevel::Low),
        ..SimpleStreamOptions::default()
    };

    // Turn 1: stream events and verify multi-chunk deltas + tool call validation.
    let mut stream_1 = models.stream_simple(&model, &ctx, &opts);
    let mut thinking_deltas = 0usize;
    let mut tool_deltas = 0usize;
    while let Some(ev) = stream_1.next().await {
        match ev {
            AssistantMessageEvent::ThinkingDelta { .. } => thinking_deltas += 1,
            AssistantMessageEvent::ToolCallDelta { .. } => tool_deltas += 1,
            _ => {}
        }
    }
    assert!(thinking_deltas > 1, "expected chunked thinking deltas");
    assert!(tool_deltas > 1, "expected chunked toolcall deltas");

    let turn_1_msg = stream_1.result().await;
    assert_eq!(turn_1_msg.stop_reason, StopReason::ToolUse);
    assert!(turn_1_msg.usage.cache_write > 0);
    assert_eq!(turn_1_msg.usage.cache_read, 0);

    let extracted_call = turn_1_msg
        .content
        .iter()
        .find_map(|b| match b {
            AssistantContentBlock::ToolCall(tc) => Some(tc.clone()),
            _ => None,
        })
        .unwrap();
    let validated = validate_tool_call(&[calc_tool], &extracted_call).unwrap();
    let sum = validated["a"].as_i64().unwrap() + validated["b"].as_i64().unwrap();
    assert_eq!(sum, 42);

    ctx.messages.push(Message::Assistant(turn_1_msg));
    ctx.messages.push(Message::ToolResult(ToolResultMessage {
        tool_call_id: extracted_call.id,
        tool_name: "add".to_owned(),
        content: vec![UserContentBlock::Text(TextContent::new(sum.to_string()))],
        details: None,
        usage: None,
        nested_calls: None,
        is_error: false,
        timestamp: 2_000,
        duration_ms: Some(1),
    }));

    // Turn 2: same session_id hits simulated prompt cache (`cache_read > 0`).
    let turn_2_msg = models.complete_simple(&model, &ctx, &opts).await;
    assert_eq!(turn_2_msg.stop_reason, StopReason::Stop);
    assert!(
        turn_2_msg.usage.cache_read > 0,
        "expected simulated KV prefix cache hit on Turn 2"
    );
    assert_eq!(
        rpi_ai::utils::assistant_content_text(&turn_2_msg.content, ""),
        "The sum is 42."
    );
    assert_eq!(faux.pending_count(), 0);
    assert_eq!(faux.recorded_requests().len(), 2);

    // Abort handling check.
    let abort_ctrl = AbortController::new();
    abort_ctrl.abort("user cancelled");
    faux.append_responses(vec![faux_assistant_message(
        "never reached",
        FauxMessageOptions::default(),
    )]);
    let aborted_msg = models
        .complete(
            &model,
            &ctx,
            &StreamOptions {
                signal: Some(abort_ctrl.signal()),
                ..StreamOptions::default()
            },
        )
        .await;
    assert_eq!(aborted_msg.stop_reason, StopReason::Aborted);

    // Verify telemetry spans & metrics were recorded cleanly.
    let traces = mem_telemetry.find_traces(TraceQuery::default()).await;
    assert!(
        traces.traces.len() >= 2,
        "expected recorded pi.ai.request spans"
    );
    let token_metrics = mem_telemetry
        .find_metrics(MetricQuery {
            name: "pi.ai.tokens".to_owned(),
            start_min: None,
            start_max: None,
            attributes: None,
        })
        .await;
    assert!(!token_metrics.is_empty());
}

// ---------- 9. Estimate, Retry, Overflow, Unicode, Error Body & Identity ----------

#[test]
fn estimate_retry_overflow_unicode_error_body_and_identity() {
    let mut base_err = faux_assistant_message("", FauxMessageOptions::default());
    base_err.stop_reason = StopReason::Error;

    base_err.error_message = Some("HTTP 429 Too Many Requests: rate limit reached".to_owned());
    assert!(is_retryable_assistant_error(&base_err));
    assert!(!is_context_overflow(&base_err, Some(200_000)));

    base_err.error_message =
        Some(r#"429 {"error":{"code":"insufficient_quota","message":"billing"}}"#.to_owned());
    assert!(!is_retryable_assistant_error(&base_err));

    base_err.error_message = Some(r#"429 {"code":"1308","message":"plan limit"}"#.to_owned());
    assert!(!is_retryable_assistant_error(&base_err));

    base_err.error_message =
        Some("prompt is too long: 215000 tokens > 200000 maximum".to_owned());
    assert!(is_context_overflow(&base_err, Some(200_000)));

    // Silent overflow & zero-output length truncation.
    let mut silent_ok = faux_assistant_message("ok", FauxMessageOptions::default());
    silent_ok.usage.input = 150_000;
    silent_ok.usage.cache_read = 60_000;
    assert!(is_context_overflow(&silent_ok, Some(200_000)));

    let mut length_zero = faux_assistant_message("", FauxMessageOptions::default());
    length_zero.stop_reason = StopReason::Length;
    length_zero.usage.input = 199_000;
    length_zero.usage.output = 0;
    assert!(is_context_overflow(&length_zero, Some(200_000)));

    // Retry-After parsing & delay calculation.
    let headers = BTreeMap::from([("Retry-After".to_owned(), "2.5".to_owned())]);
    assert_eq!(parse_retry_after_ms(&headers), Some(2_500));
    let policy = RetryPolicy {
        enabled: true,
        max_retries: 3,
        base_delay_ms: 500,
        max_delay_ms: 5_000,
    };
    assert_eq!(compute_retry_delay_ms(&policy, 1, None).unwrap(), 500);
    assert_eq!(compute_retry_delay_ms(&policy, 3, None).unwrap(), 2_000);
    assert!(compute_retry_delay_ms(&policy, 1, Some(10_000)).is_err());

    // Token estimation.
    let mut asst = faux_assistant_message("hello world", FauxMessageOptions::default());
    asst.timestamp = 100;
    asst.usage.input = 500;
    asst.usage.output = 20;
    asst.usage.total_tokens = 520;
    assert_eq!(calculate_context_tokens(&asst.usage), 520);
    let trail_user = Message::User(rpi_ai::UserMessage {
        content: UserContent::from("follow-up question text"),
        timestamp: 200,
    });
    let est = estimate_context_tokens(&[Message::Assistant(asst), trail_user.clone()]);
    assert_eq!(est.usage_tokens, 520);
    assert_eq!(est.trailing_tokens, estimate_message_tokens(&trail_user));
    assert_eq!(est.tokens, 520 + est.trailing_tokens);

    // Surrogate sanitization (preserves paired emoji, drops unpaired surrogates).
    assert_eq!(sanitize_surrogates("Hello 🙈 World"), "Hello 🙈 World");
    let raw_utf16 = [
        u16::from(b'A'),
        0xD83D, // unpaired high surrogate
        u16::from(b'B'),
        0xDC00, // unpaired low surrogate
        u16::from(b'C'),
    ];
    assert_eq!(sanitize_utf16_surrogates(&raw_utf16), "ABC");

    // Provider error formatting & attribution headers.
    let norm = normalize_provider_error(Some(502), Some("bad gateway html"), "Connection failed");
    assert_eq!(
        format_provider_error(&norm, Some("OpenRouter")),
        "OpenRouter (502): bad gateway html"
    );

    let id = ClientIdentity {
        user_agent: None,
        attribution: Some(ClientAttribution {
            name: "pi".to_owned(),
            url: "https://pi.dev".to_owned(),
            categories: vec!["cli-agent".to_owned()],
        }),
        version: Some("0.1.0".to_owned()),
    };
    let id_headers = get_identity_headers("openrouter", "https://openrouter.ai/api/v1", Some(&id));
    assert_eq!(
        id_headers.get("HTTP-Referer").map(String::as_str),
        Some("https://pi.dev")
    );
    assert_eq!(
        id_headers.get("X-OpenRouter-Title").map(String::as_str),
        Some("pi")
    );
}
