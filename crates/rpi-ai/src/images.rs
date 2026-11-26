//! Image generation registry, catalog helpers, and top-level `generate_image` / `generate_images` APIs
//! matching upstream `images.js`, `images-api-registry.js`, and `image-models.js`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use tokio::sync::watch;

use crate::api::builtin_image_api_providers;
use crate::api::openrouter_images::OpenRouterImagesProvider;
use crate::api::shared::current_unix_ms;
use crate::api::transport::{HttpTransport, ReqwestHttpTransport};
use crate::auth::AuthContext;
use crate::catalog::load_builtin_catalog;
use crate::types::{
    Api, AssistantImages, ImageApiProvider, ImageModel, ImagesContext, ImagesOptions, StopReason,
};

type ImageProviderMap = BTreeMap<Api, Arc<dyn ImageApiProvider>>;

/// Lock-free registry of `ImageApiProvider` implementations keyed by `Api`.
#[derive(Clone)]
pub struct ImageApiRegistry {
    tx: Arc<watch::Sender<Arc<ImageProviderMap>>>,
    rx: watch::Receiver<Arc<ImageProviderMap>>,
}

impl std::fmt::Debug for ImageApiRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<Api> = self.rx.borrow().keys().cloned().collect();
        f.debug_struct("ImageApiRegistry")
            .field("apis", &keys)
            .finish()
    }
}

impl Default for ImageApiRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ImageApiRegistry {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(Arc::new(BTreeMap::new()));
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn with_builtins(
        transport: Arc<dyn HttpTransport>,
        auth_context: Option<AuthContext>,
    ) -> Self {
        let mut initial = BTreeMap::new();
        for provider in builtin_image_api_providers(transport, auth_context) {
            initial.insert(provider.api(), provider);
        }
        let (tx, rx) = watch::channel(Arc::new(initial));
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn register(&self, provider: Arc<dyn ImageApiProvider>) {
        self.tx.send_modify(|arc_map| {
            Arc::make_mut(arc_map).insert(provider.api(), provider);
        });
    }

    pub fn get(&self, api: &Api) -> Option<Arc<dyn ImageApiProvider>> {
        self.rx.borrow().get(api).cloned()
    }
}

fn default_image_registry() -> &'static ImageApiRegistry {
    static REGISTRY: OnceLock<ImageApiRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let transport: Arc<dyn HttpTransport> = Arc::new(ReqwestHttpTransport::new());
        ImageApiRegistry::with_builtins(transport, None)
    })
}

/// Registers an `ImageApiProvider` in the process-wide image API registry.
pub fn register_images_api_provider(provider: Arc<dyn ImageApiProvider>) {
    default_image_registry().register(provider);
}

/// Looks up a registered `ImageApiProvider` by `Api`.
pub fn get_images_api_provider(api: &Api) -> Option<Arc<dyn ImageApiProvider>> {
    default_image_registry().get(api)
}

/// Generates images through the registered `ImageApiProvider` for `model.api`
/// (`generateImages` in upstream `images.js`).
pub async fn generate_images(
    model: &ImageModel,
    context: &ImagesContext,
    options: &ImagesOptions,
) -> AssistantImages {
    let Some(provider) = get_images_api_provider(&model.api) else {
        return AssistantImages {
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            output: Vec::new(),
            response_id: None,
            usage: None,
            stop_reason: StopReason::Error,
            error_message: Some(format!("No API provider registered for api: {}", model.api)),
            timestamp: current_unix_ms(),
        };
    };
    provider.generate_images(model, context, options).await
}

/// Top-level `generate_image` convenience alias matching `generate_images`.
pub async fn generate_image(
    model: &ImageModel,
    context: &ImagesContext,
    options: &ImagesOptions,
) -> AssistantImages {
    generate_images(model, context, options).await
}

/// Generates images using an explicit `HttpTransport` and optional `AuthContext` without mutating
/// global registry state.
pub async fn generate_image_with_transport(
    model: &ImageModel,
    context: &ImagesContext,
    options: &ImagesOptions,
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
) -> AssistantImages {
    match model.api {
        Api::OpenRouterImages => {
            let provider = match auth_context {
                Some(auth) => OpenRouterImagesProvider::new(transport).with_auth_context(auth),
                None => OpenRouterImagesProvider::new(transport),
            };
            provider.generate_images_request(model, context, options).await
        }
        _ => AssistantImages {
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            output: Vec::new(),
            response_id: None,
            usage: None,
            stop_reason: StopReason::Error,
            error_message: Some(format!("No API provider registered for api: {}", model.api)),
            timestamp: current_unix_ms(),
        },
    }
}

/// Returns built-in catalog `ImageModel`s, optionally filtered by `provider`.
pub fn get_builtin_image_models(provider: Option<&str>) -> Vec<ImageModel> {
    let Ok(catalog) = load_builtin_catalog() else {
        return Vec::new();
    };
    match provider {
        Some(pid) => catalog
            .providers
            .get(pid)
            .map(|models| {
                models
                    .iter()
                    .filter_map(|m| m.as_image().cloned())
                    .collect()
            })
            .unwrap_or_default(),
        None => catalog
            .providers
            .values()
            .flat_map(|models| models.iter().filter_map(|m| m.as_image().cloned()))
            .collect(),
    }
}

/// Looks up a single built-in `ImageModel` by `(provider, model_id)`.
pub fn get_builtin_image_model(provider: &str, model_id: &str) -> Option<ImageModel> {
    get_builtin_image_models(Some(provider))
        .into_iter()
        .find(|m| m.id == model_id)
}

/// Lists provider IDs in the built-in catalog that expose at least one `ImageModel`.
pub fn get_builtin_image_providers() -> Vec<String> {
    let Ok(catalog) = load_builtin_catalog() else {
        return Vec::new();
    };
    catalog
        .providers
        .iter()
        .filter(|(_, models)| models.iter().any(|m| m.as_image().is_some()))
        .map(|(pid, _)| pid.clone())
        .collect()
}
