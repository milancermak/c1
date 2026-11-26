//! Top-level `stream`, `stream_simple`, `complete`, `complete_simple` entrypoints and
//! built-in `ApiProvider` registration helpers.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use tokio::sync::watch;

use crate::api::shared::{ObservedStreamWriter, initial_assistant_message};
use crate::api::transport::{HttpTransport, ReqwestHttpTransport};
use crate::api::{
    builtin_api_providers, builtin_classifier_api_providers, builtin_image_api_providers,
    create_builtin_api_provider,
};
use crate::auth::AuthContext;
use crate::event_stream::AssistantMessageEventStream;
use crate::models::Models;
use crate::types::{
    Api, ApiProvider, AssistantMessage, Model, SimpleStreamOptions, StopReason, StreamContext,
    StreamOptions,
};
use crate::utils::transcript::normalize_context;

/// Registers all built-in HTTP/SSE wire adapters (`ApiProvider`, `ImageApiProvider`, and
/// `ClassifierApiProvider`) onto `models`.
pub fn register_builtin_api_providers(
    models: &Models,
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) {
    let effective_auth = auth_context.or_else(|| Some(models.auth_context().clone()));
    for provider in builtin_api_providers(Arc::clone(&transport), effective_auth.clone()) {
        models.register_api_provider(provider);
    }
    for img_provider in builtin_image_api_providers(Arc::clone(&transport), effective_auth.clone())
    {
        models.register_image_api_provider(img_provider);
    }
    for cls_provider in builtin_classifier_api_providers(transport, effective_auth) {
        models.register_classifier_api_provider(cls_provider);
    }
}

struct GlobalApiRegistry {
    tx: watch::Sender<Arc<BTreeMap<Api, Arc<dyn ApiProvider>>>>,
    rx: watch::Receiver<Arc<BTreeMap<Api, Arc<dyn ApiProvider>>>>,
}

fn global_api_registry() -> &'static GlobalApiRegistry {
    static REGISTRY: OnceLock<GlobalApiRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let transport: Arc<dyn HttpTransport> = Arc::new(ReqwestHttpTransport::new());
        let mut map = BTreeMap::new();
        for provider in builtin_api_providers(transport, None) {
            map.insert(provider.api(), provider);
        }
        let (tx, rx) = watch::channel(Arc::new(map));
        GlobalApiRegistry { tx, rx }
    })
}

/// Registers or overrides an `ApiProvider` in the default process-wide `stream` registry.
pub fn register_api_provider(provider: Arc<dyn ApiProvider>) {
    global_api_registry().tx.send_modify(|arc_map| {
        Arc::make_mut(arc_map).insert(provider.api(), provider);
    });
}

/// Looks up an `ApiProvider` in the default process-wide `stream` registry.
pub fn get_api_provider(api: &Api) -> Option<Arc<dyn ApiProvider>> {
    global_api_registry().rx.borrow().get(api).cloned()
}

fn missing_provider_stream(
    model: &Model,
    options: &StreamOptions,
) -> AssistantMessageEventStream {
    let (writer, outer) = ObservedStreamWriter::channel(model, options, None);
    let mut err_msg = initial_assistant_message(model, None);
    err_msg.stop_reason = StopReason::Error;
    err_msg.error_message = Some(format!(
        "No ApiProvider registered for {}/{} ({})",
        model.provider, model.id, model.api
    ));
    tokio::spawn(async move {
        writer.finish_error(err_msg).await;
    });
    outer
}

/// Streams a model response using the registered `ApiProvider` for `model.api`
/// (backed by Zero-Trust `ReqwestHttpTransport` by default).
pub fn stream(
    model: &Model,
    context: &StreamContext,
    options: &StreamOptions,
) -> AssistantMessageEventStream {
    let Some(provider) = get_api_provider(&model.api) else {
        return missing_provider_stream(model, options);
    };
    let transcript = normalize_context(context);
    provider.stream(model, &transcript, options)
}

/// Streams a model response using an explicit `HttpTransport` and optional `AuthContext`.
pub fn stream_with_transport(
    model: &Model,
    context: &StreamContext,
    options: &StreamOptions,
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> AssistantMessageEventStream {
    let Some(provider) = create_builtin_api_provider(&model.api, transport, auth_context) else {
        return missing_provider_stream(model, options);
    };
    let transcript = normalize_context(context);
    provider.stream(model, &transcript, options)
}

/// Streams a model response with provider-neutral `SimpleStreamOptions` (`reasoning`, `tool_choice`,
/// `thinking_budgets`).
pub fn stream_simple(
    model: &Model,
    context: &StreamContext,
    options: &SimpleStreamOptions,
) -> AssistantMessageEventStream {
    let Some(provider) = get_api_provider(&model.api) else {
        return missing_provider_stream(model, &options.stream);
    };
    let transcript = normalize_context(context);
    provider.stream_simple(model, &transcript, options)
}

/// Streams a model response with `SimpleStreamOptions` over an explicit `HttpTransport` and optional `AuthContext`.
pub fn stream_simple_with_transport(
    model: &Model,
    context: &StreamContext,
    options: &SimpleStreamOptions,
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> AssistantMessageEventStream {
    let Some(provider) = create_builtin_api_provider(&model.api, transport, auth_context) else {
        return missing_provider_stream(model, &options.stream);
    };
    let transcript = normalize_context(context);
    provider.stream_simple(model, &transcript, options)
}

/// Awaits the final settled `AssistantMessage` from `stream(model, context, options)`.
pub async fn complete(
    model: &Model,
    context: &StreamContext,
    options: &StreamOptions,
) -> AssistantMessage {
    stream(model, context, options).result().await
}

/// Awaits the final settled `AssistantMessage` from `stream_with_transport(...)`.
pub async fn complete_with_transport(
    model: &Model,
    context: &StreamContext,
    options: &StreamOptions,
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> AssistantMessage {
    stream_with_transport(model, context, options, transport, auth_context)
        .result()
        .await
}

/// Awaits the final settled `AssistantMessage` from `stream_simple(model, context, options)`.
pub async fn complete_simple(
    model: &Model,
    context: &StreamContext,
    options: &SimpleStreamOptions,
) -> AssistantMessage {
    stream_simple(model, context, options).result().await
}

/// Awaits the final settled `AssistantMessage` from `stream_simple_with_transport(...)`.
pub async fn complete_simple_with_transport(
    model: &Model,
    context: &StreamContext,
    options: &SimpleStreamOptions,
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> AssistantMessage {
    stream_simple_with_transport(model, context, options, transport, auth_context)
        .result()
        .await
}
