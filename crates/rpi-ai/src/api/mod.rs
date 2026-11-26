//! HTTP/SSE wire adapters, Zero-Trust `HttpTransport`, incremental SSE framing,
//! and shared provider request/response utilities.

use std::sync::Arc;

use crate::auth::AuthContext;
use crate::types::{Api, ApiProvider, ClassifierApiProvider, ImageApiProvider};

pub mod anthropic_messages;
pub mod classifier_shared;
pub mod constrained_sampling;
pub mod copilot_headers;
pub use copilot_headers as github_copilot_headers;
pub mod google_generative_ai;
pub mod google_shared;
pub mod google_vertex;
pub mod mistral_conversations;
pub mod openai_codex_responses;
pub mod openai_completions;
pub mod openai_decisions;
pub mod openai_prompt_cache;
pub mod openai_responses;
pub mod openai_responses_shared;
pub mod openrouter_images;
pub mod shared;
pub mod simple_options;
pub mod sse;
pub mod strict_tool_limits;
pub mod system_one_shared;
pub mod transport;

pub use anthropic_messages::AnthropicMessagesProvider;
pub use google_generative_ai::{GoogleGeminiCliProvider, GoogleGenerativeAiProvider};
pub use google_vertex::GoogleVertexProvider;
pub use mistral_conversations::MistralConversationsProvider;
pub use openai_codex_responses::{
    OpenAiCodexResponsesProvider, extract_codex_account_id, resolve_codex_url,
};
pub use openai_completions::OpenAiCompletionsProvider;
pub use openai_decisions::OpenAiDecisionsProvider;
pub use openai_responses::OpenAiResponsesProvider;
pub use openrouter_images::OpenRouterImagesProvider;
pub use sse::{SseEvent, SseParser};
pub use system_one_shared::TypesafeSystemOneProvider;
pub use transport::{
    HttpBodyStream, HttpRequest, HttpResponse, HttpTransport, HttpTransportError,
    ReqwestHttpTransport, TransportSecurityPolicy, validate_outbound_request,
};

fn attach_auth<T>(provider: T, auth_context: Option<&AuthContext>, attach: impl FnOnce(T, AuthContext) -> T) -> T {
    match auth_context {
        Some(ctx) => attach(provider, ctx.clone()),
        None => provider,
    }
}

/// Instantiates all built-in `ApiProvider` wire adapters backed by `transport` and optional `auth_context`.
pub fn builtin_api_providers(
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> Vec<Arc<dyn ApiProvider>> {
    let auth_ref = auth_context.as_ref();
    vec![
        Arc::new(attach_auth(
            AnthropicMessagesProvider::new(Arc::clone(&transport)),
            auth_ref,
            AnthropicMessagesProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            OpenAiResponsesProvider::new(Arc::clone(&transport)),
            auth_ref,
            OpenAiResponsesProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            OpenAiCodexResponsesProvider::new(Arc::clone(&transport)),
            auth_ref,
            OpenAiCodexResponsesProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            OpenAiCompletionsProvider::new(Arc::clone(&transport)),
            auth_ref,
            OpenAiCompletionsProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            OpenAiDecisionsProvider::new(Arc::clone(&transport)),
            auth_ref,
            OpenAiDecisionsProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            TypesafeSystemOneProvider::new(Arc::clone(&transport)),
            auth_ref,
            TypesafeSystemOneProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            GoogleGenerativeAiProvider::new(Arc::clone(&transport)),
            auth_ref,
            GoogleGenerativeAiProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            GoogleGeminiCliProvider::new(Arc::clone(&transport)),
            auth_ref,
            GoogleGeminiCliProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            GoogleVertexProvider::new(Arc::clone(&transport)),
            auth_ref,
            GoogleVertexProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            MistralConversationsProvider::new(Arc::clone(&transport)),
            auth_ref,
            MistralConversationsProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            OpenRouterImagesProvider::new(transport),
            auth_ref,
            OpenRouterImagesProvider::with_auth_context,
        )),
    ]
}

/// Instantiates a single built-in `ApiProvider` for `api` if supported.
pub fn create_builtin_api_provider(
    api: &Api,
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> Option<Arc<dyn ApiProvider>> {
    let auth_ref = auth_context.as_ref();
    match api {
        Api::AnthropicMessages => Some(Arc::new(attach_auth(
            AnthropicMessagesProvider::new(transport),
            auth_ref,
            AnthropicMessagesProvider::with_auth_context,
        ))),
        Api::OpenAiResponses => Some(Arc::new(attach_auth(
            OpenAiResponsesProvider::new(transport),
            auth_ref,
            OpenAiResponsesProvider::with_auth_context,
        ))),
        Api::OpenAiCodexResponses => Some(Arc::new(attach_auth(
            OpenAiCodexResponsesProvider::new(transport),
            auth_ref,
            OpenAiCodexResponsesProvider::with_auth_context,
        ))),
        Api::OpenAiCompletions => Some(Arc::new(attach_auth(
            OpenAiCompletionsProvider::new(transport),
            auth_ref,
            OpenAiCompletionsProvider::with_auth_context,
        ))),
        Api::OpenAiDecisions => Some(Arc::new(attach_auth(
            OpenAiDecisionsProvider::new(transport),
            auth_ref,
            OpenAiDecisionsProvider::with_auth_context,
        ))),
        Api::TypesafeSystemOne => Some(Arc::new(attach_auth(
            TypesafeSystemOneProvider::new(transport),
            auth_ref,
            TypesafeSystemOneProvider::with_auth_context,
        ))),
        Api::GoogleGenerativeAi => Some(Arc::new(attach_auth(
            GoogleGenerativeAiProvider::new(transport),
            auth_ref,
            GoogleGenerativeAiProvider::with_auth_context,
        ))),
        Api::GoogleGeminiCli => Some(Arc::new(attach_auth(
            GoogleGeminiCliProvider::new(transport),
            auth_ref,
            GoogleGeminiCliProvider::with_auth_context,
        ))),
        Api::GoogleVertex => Some(Arc::new(attach_auth(
            GoogleVertexProvider::new(transport),
            auth_ref,
            GoogleVertexProvider::with_auth_context,
        ))),
        Api::MistralConversations => Some(Arc::new(attach_auth(
            MistralConversationsProvider::new(transport),
            auth_ref,
            MistralConversationsProvider::with_auth_context,
        ))),
        Api::OpenRouterImages => Some(Arc::new(attach_auth(
            OpenRouterImagesProvider::new(transport),
            auth_ref,
            OpenRouterImagesProvider::with_auth_context,
        ))),
        _ => None,
    }
}

/// Instantiates all built-in `ImageApiProvider` adapters.
pub fn builtin_image_api_providers(
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> Vec<Arc<dyn ImageApiProvider>> {
    let provider = match auth_context {
        Some(auth) => OpenRouterImagesProvider::new(transport).with_auth_context(auth),
        None => OpenRouterImagesProvider::new(transport),
    };
    vec![Arc::new(provider)]
}

/// Instantiates all built-in `ClassifierApiProvider` adapters.
pub fn builtin_classifier_api_providers(
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> Vec<Arc<dyn ClassifierApiProvider>> {
    let auth_ref = auth_context.as_ref();
    vec![
        Arc::new(attach_auth(
            OpenAiDecisionsProvider::new(Arc::clone(&transport)),
            auth_ref,
            OpenAiDecisionsProvider::with_auth_context,
        )),
        Arc::new(attach_auth(
            TypesafeSystemOneProvider::new(transport),
            auth_ref,
            TypesafeSystemOneProvider::with_auth_context,
        )),
    ]
}
