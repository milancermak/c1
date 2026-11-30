//! `rpi-ai`: Model catalog, transcript, zero-trust auth, and provider runtime.

pub mod api;
pub mod auth;
pub mod cache_rules;
pub mod catalog;
pub mod event_stream;
pub mod faux;
pub mod images;
pub mod models;
pub mod models_store;
pub mod stream;
pub mod telemetry;
pub mod types;
pub mod utils;

pub use api::{
    AnthropicMessagesProvider, GoogleGeminiCliProvider, GoogleGenerativeAiProvider,
    GoogleVertexProvider, HttpBodyStream, HttpRequest, HttpResponse, HttpTransport,
    HttpTransportError, MistralConversationsProvider, OpenAiCodexResponsesProvider,
    OpenAiCompletionsProvider, OpenAiDecisionsProvider, OpenAiResponsesProvider,
    OpenRouterImagesProvider, ReqwestHttpTransport, SseEvent, SseParser, TransportSecurityPolicy,
    TypesafeSystemOneProvider, builtin_api_providers, builtin_classifier_api_providers,
    builtin_image_api_providers, create_builtin_api_provider, extract_codex_account_id,
    resolve_codex_url, validate_outbound_request,
};

pub use auth::{
    AnthropicAuthorizationRequest, AnthropicOAuth, AuthContext, Credential, CredentialInfo,
    CredentialKind, CredentialStore, DEFAULT_OAUTH_MIN_VALIDITY_MS, DeviceCodeStart,
    DevicePollStep, EnvAuthFallback, GitHubCopilotOAuth, GoogleAntigravityOAuth,
    GoogleAuthorizationRequest, GoogleGeminiCliOAuth, GoogleOAuthConfig, InMemoryCredentialStore,
    MapEnvFallback, OAuthHttpClient, OAuthHttpRequest, OAuthHttpResponse, OAuthRefresher,
    OpenAiCodexAuthorizationRequest, OpenAiCodexDeviceCode, OpenAiCodexOAuth,
    ParsedAuthorizationInput, PkcePair, ProcessEnvFallback, ResolvedAuth, SecretString,
    default_allowed_hosts_for_provider, derive_copilot_base_url, generate_pkce,
    host_matches_allowlist, parse_authorization_input, pkce_from_verifier,
    poll_oauth_device_code_flow, provider_default_env_vars, resolve_api_key, resolve_credential,
    trusted_http_url,
};
pub use cache_rules::{
    ApiCacheRules, CACHE_WARMING_IDLE_CONTINUATION_PROBABILITY, CACHE_WARMING_MAX_AGE_MS,
    CACHE_WARMING_MAX_IDLE_AGE_MS, CACHE_WARMING_MINIMUM_EXPECTED_SAVINGS, CacheWarmingAction,
    CacheWarmingEvaluation, CacheWarmingPhase, DEFAULT_WARM_TTL_MS, evaluate_cache_warming,
    get_cache_warming_delay_ms, get_cache_warming_request_options, get_prompt_cache_ttl_ms,
    is_cache_warming_replayable, is_tool_choice_none_cache_safe, prompt_cache_ttl_ms,
    resolve_cache_safe_fork_reasoning, should_warm_cache,
};
pub use catalog::{
    CatalogFilter, DEFAULT_CATALOG_FILTER_JSON, EMBEDDED_PROVIDER_CATALOGS, FilteredCatalog,
    glob_match, load_builtin_catalog, load_catalog_with_filter, parse_provider_catalog_json,
};
pub use event_stream::{
    AssistantMessageEvent, AssistantMessageEventStream, AssistantMessageEventStreamWriter,
    create_assistant_message_event_stream,
};
pub use faux::{
    FauxContent, FauxMessageOptions, FauxModelDefinition, FauxProvider, FauxProviderOptions,
    FauxRecordedRequest, FauxResponseStep, faux_assistant_message, faux_text, faux_thinking,
    faux_tool_call,
};
pub use images::{
    ImageApiRegistry, generate_image, generate_image_with_transport, generate_images,
    get_builtin_image_model, get_builtin_image_models, get_builtin_image_providers,
    get_images_api_provider, register_images_api_provider,
};
pub use models::{
    Models, ModelsChangeEvent, ModelsOptions, any_models_are_equal, calculate_cost,
    clamp_reasoning, clamp_thinking_level, get_supported_thinking_levels, models_are_equal,
    resolve_tier_rates, supports_xhigh,
};
pub use models_store::{InMemoryModelsStore, ModelsStore, StoredProviderModels};
pub use stream::{
    complete, complete_simple, complete_simple_with_transport, complete_with_transport,
    get_api_provider, register_api_provider, register_builtin_api_providers, stream, stream_simple,
    stream_simple_with_transport, stream_with_transport,
};
pub use telemetry::{ModelRequestObserver, ai_telemetry_schema, observe_model_request};
pub use types::{
    AnthropicAllowedFallbackModel, AnthropicMessagesCompat, AnyModel, Api, ApiProvider,
    AssistantContentBlock, AssistantImages, AssistantMessage, AssistantMessageDiagnostic,
    CacheRetention, ClassifierAnswer, ClassifierApiProvider, ClassifierBoolCriteria,
    ClassifierContext, ClassifierModel, ClassifierOptions, ClassifierQuestion,
    ClassifierResultMessage, ConstrainedSamplingConfig, ConstrainedSamplingSetting,
    ConstrainedStrictness, DeferredHandle, DeferredPreference, DeferredWindow, DeveloperMessage,
    DiagnosticErrorInfo, GrammarFormat, ImageApiProvider, ImageContent, ImageModel, ImagesContext,
    ImagesOptions, KnownProvider, Message, Model, ModelCompat, ModelCost, ModelCostRates,
    ModelCostTier, ModelImageInputLimits, ModelImageResizeOptions, ModelInputLimits,
    ModelInputModality, ModelOutputModality, ModelPromptCache, ModelThinkingLevel, ModelType,
    NestedToolCallRecord, NestedToolCallStatus, NestedToolCalls, OpenAiCompletionsCompat,
    OpenAiResponsesCompat, Provider, ProviderId, SimpleStreamOptions, StopReason, StreamContext,
    StreamOptions, SystemContent, SystemMessage, SystemTextBlock, TextContent, ThinkingBudgets,
    ThinkingContent, ThinkingLevel, ThinkingLevelMap, Tool, ToolCall, ToolChoice, ToolReference,
    ToolResultContentBlock, ToolResultMessage, TranscriptContext, Transport, Usage, UsageCost,
    UserContent, UserContentBlock, UserMessage,
};
pub use utils::identity::{ClientAttribution, ClientIdentity};
pub use utils::models_error::{ModelsError, ModelsErrorCode};
