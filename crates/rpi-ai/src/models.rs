use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use rpi_foundation::{Context, NativeWatch, background_context};
use tokio::sync::watch;

use crate::api::shared::{current_unix_ms, has_non_empty_header, has_option_header};
use crate::api::transport::HttpTransport;
use crate::auth::{AuthContext, Credential, CredentialStore, InMemoryCredentialStore, ResolvedAuth};
use crate::catalog::{FilteredCatalog, load_builtin_catalog};
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::models_store::ModelsStore;
use crate::stream::register_builtin_api_providers;
use crate::telemetry::observe_model_request;
use crate::types::{
    AnyModel, Api, ApiProvider, AssistantImages, AssistantMessage, ClassifierApiProvider,
    ClassifierContext, ClassifierModel, ClassifierOptions, ClassifierResultMessage,
    ImageApiProvider, ImageModel, ImagesContext, ImagesOptions, Model, ModelCostRates,
    ModelThinkingLevel, ModelType, Provider, SimpleStreamOptions, StopReason, StreamContext,
    StreamOptions, ThinkingLevel, Usage, UsageCost,
};
use crate::utils::identity::{
    ClientIdentity, get_opencode_session_headers, merge_client_identity,
};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};
use crate::utils::transcript::normalize_context;

/// Resolves the active cost rates for `input_tokens`, applying cliff pricing (`above_tokens`)
/// across the full token category when `input_tokens > tier.above_tokens`.
pub fn resolve_tier_rates(model: &Model, input_tokens: u64) -> ModelCostRates {
    let mut rates = model.cost.base_rates();
    let mut matched_threshold: Option<u64> = None;

    for tier in model.cost.tiers.as_deref().unwrap_or(&[]) {
        if input_tokens > tier.above_tokens
            && matched_threshold.is_none_or(|prev| tier.above_tokens > prev)
        {
            rates = tier.as_rates();
            matched_threshold = Some(tier.above_tokens);
        }
    }
    rates
}

/// Computes catalog-derived usage cost, including `model.cost.tiers` cliff pricing and
/// Anthropic 2x 1h cache-write pricing, matching upstream `models.js` `calculateCost`.
pub fn calculate_cost(model: &Model, usage: &mut Usage) -> UsageCost {
    let input_tokens = usage
        .input
        .saturating_add(usage.cache_read)
        .saturating_add(usage.cache_write);
    let rates = resolve_tier_rates(model, input_tokens);

    let long_write = usage.cache_write_1h.unwrap_or(0).min(usage.cache_write);
    let short_write = usage.cache_write.saturating_sub(long_write);

    usage.cost.input = (rates.input / 1_000_000.0) * (usage.input as f64);
    usage.cost.output = (rates.output / 1_000_000.0) * (usage.output as f64);
    usage.cost.cache_read = (rates.cache_read / 1_000_000.0) * (usage.cache_read as f64);
    usage.cost.cache_write = (rates.cache_write * (short_write as f64)
        + rates.input * 2.0 * (long_write as f64))
        / 1_000_000.0;
    usage.cost.total =
        usage.cost.input + usage.cost.output + usage.cost.cache_read + usage.cost.cache_write;
    usage.cost.total_from_provider = Some(false);
    usage.cost.clone()
}

/// Lists supported `ModelThinkingLevel`s for `model`, matching upstream `getSupportedThinkingLevels`.
pub fn get_supported_thinking_levels(model: &Model) -> Vec<ModelThinkingLevel> {
    if !model.reasoning {
        return vec![ModelThinkingLevel::Off];
    }
    ModelThinkingLevel::ALL
        .into_iter()
        .filter(|level| {
            let mapped = model.thinking_level_map.as_ref().and_then(|m| m.get(level));
            if mapped == Some(&None) {
                return false;
            }
            if matches!(level, ModelThinkingLevel::XHigh | ModelThinkingLevel::Max) {
                return matches!(mapped, Some(Some(_)));
            }
            true
        })
        .collect()
}

/// Returns true when `model` explicitly supports `ThinkingLevel::XHigh`.
pub fn supports_xhigh(model: &Model) -> bool {
    get_supported_thinking_levels(model).contains(&ModelThinkingLevel::XHigh)
}

/// Clamps a `ModelThinkingLevel` to the closest supported level on `model` (searching upward first,
/// then downward), matching upstream `clampThinkingLevel`.
pub fn clamp_thinking_level(model: &Model, level: ModelThinkingLevel) -> ModelThinkingLevel {
    let available = get_supported_thinking_levels(model);
    if available.contains(&level) {
        return level;
    }
    let Some(req_idx) = ModelThinkingLevel::ALL.iter().position(|c| *c == level) else {
        return available.first().copied().unwrap_or(ModelThinkingLevel::Off);
    };
    for candidate in ModelThinkingLevel::ALL.iter().skip(req_idx) {
        if available.contains(candidate) {
            return *candidate;
        }
    }
    for candidate in ModelThinkingLevel::ALL.iter().take(req_idx).rev() {
        if available.contains(candidate) {
            return *candidate;
        }
    }
    available.first().copied().unwrap_or(ModelThinkingLevel::Off)
}

/// Clamps an optional `ThinkingLevel` against `model` capabilities (`clamp_reasoning`).
pub fn clamp_reasoning(model: &Model, level: Option<ThinkingLevel>) -> Option<ThinkingLevel> {
    if !model.reasoning {
        return None;
    }
    let requested = level?;
    clamp_thinking_level(model, ModelThinkingLevel::from(requested)).into_thinking_level()
}

/// Compares two optional chat models by `id` and `provider` (`modelsAreEqual` in upstream).
pub fn models_are_equal(a: Option<&Model>, b: Option<&Model>) -> bool {
    let (Some(left), Some(right)) = (a, b) else {
        return false;
    };
    left.id == right.id && left.provider == right.provider
}

/// Compares two optional `AnyModel`s by `model_type`, `id`, and `provider`.
pub fn any_models_are_equal(a: Option<&AnyModel>, b: Option<&AnyModel>) -> bool {
    let (Some(left), Some(right)) = (a, b) else {
        return false;
    };
    left.model_type() == right.model_type()
        && left.id() == right.id()
        && left.provider() == right.provider()
}

/// Immutable snapshot published on every catalog/provider/custom-model change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelsChangeEvent {
    pub revision: u64,
    pub provider_ids: Vec<String>,
    pub model_count: usize,
}

#[derive(Clone, Default)]
struct RegistryState {
    revision: u64,
    providers: BTreeMap<String, Provider>,
    custom_models: BTreeMap<(String, String), AnyModel>,
    global_api_providers: BTreeMap<Api, Arc<dyn ApiProvider>>,
    image_api_providers: BTreeMap<Api, Arc<dyn ImageApiProvider>>,
    classifier_api_providers: BTreeMap<Api, Arc<dyn ClassifierApiProvider>>,
}

impl RegistryState {
    fn to_event(&self) -> ModelsChangeEvent {
        let mut provider_ids: Vec<String> = self.providers.keys().cloned().collect();
        for (prov, _) in self.custom_models.keys() {
            if !provider_ids.contains(prov) {
                provider_ids.push(prov.clone());
            }
        }
        provider_ids.sort();
        let model_count = self.all_models(None).len();
        ModelsChangeEvent {
            revision: self.revision,
            provider_ids,
            model_count,
        }
    }

    fn all_models(&self, provider: Option<&str>) -> Vec<AnyModel> {
        let mut out: Vec<AnyModel> = match provider {
            Some(pid) => self
                .providers
                .get(pid)
                .map(|p| p.models.clone())
                .unwrap_or_default(),
            None => self
                .providers
                .values()
                .flat_map(|p| p.models.iter().cloned())
                .collect(),
        };

        for ((prov_id, _model_id), custom) in &self.custom_models {
            if provider.is_some_and(|target| target != prov_id) {
                continue;
            }
            if let Some(existing) = out.iter_mut().find(|m| {
                m.provider() == custom.provider()
                    && m.id() == custom.id()
                    && m.model_type() == custom.model_type()
            }) {
                *existing = custom.clone();
            } else {
                out.push(custom.clone());
            }
        }
        out
    }

    fn resolve_api_provider(&self, model: &Model) -> Option<Arc<dyn ApiProvider>> {
        if let Some(prov) = self.providers.get(&model.provider)
            && let Some(api_impl) = prov.api_providers.get(&model.api)
        {
            return Some(Arc::clone(api_impl));
        }
        self.global_api_providers.get(&model.api).cloned()
    }
}

pub struct ModelsOptions {
    pub auth_context: Option<AuthContext>,
    pub models_store: Option<Arc<dyn ModelsStore>>,
    pub identity: Option<ClientIdentity>,
    pub load_builtin_catalog: bool,
}

impl Default for ModelsOptions {
    fn default() -> Self {
        Self {
            auth_context: None,
            models_store: None,
            identity: None,
            load_builtin_catalog: true,
        }
    }
}

/// Lock-free `Models` registry & coordinator backed by copy-on-write `watch::Sender` snapshots,
/// `AuthContext`, and optional `rpi_foundation::NativeWatch` change notifications.
#[derive(Clone)]
pub struct Models {
    state_tx: Arc<watch::Sender<Arc<RegistryState>>>,
    state_rx: watch::Receiver<Arc<RegistryState>>,
    auth_context: AuthContext,
    models_store: Option<Arc<dyn ModelsStore>>,
    identity: Option<ClientIdentity>,
    change_watch: Option<NativeWatch<ModelsChangeEvent>>,
}

impl std::fmt::Debug for Models {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.state_rx.borrow();
        f.debug_struct("Models")
            .field("revision", &snap.revision)
            .field("providers_len", &snap.providers.len())
            .field("custom_models_len", &snap.custom_models.len())
            .finish()
    }
}

impl Default for Models {
    fn default() -> Self {
        Self::new(ModelsOptions::default())
    }
}

impl Models {
    pub fn new(options: ModelsOptions) -> Self {
        let mut initial = RegistryState::default();
        if options.load_builtin_catalog
            && let Ok(catalog) = load_builtin_catalog()
        {
            Self::populate_from_catalog(&mut initial, &catalog);
        }
        let initial_event = initial.to_event();
        let (state_tx, state_rx) = watch::channel(Arc::new(initial));
        let change_watch = if tokio::runtime::Handle::try_current().is_ok() {
            Some(NativeWatch::new(initial_event, None))
        } else {
            None
        };
        let auth_context = options.auth_context.unwrap_or_else(|| {
            let store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
            AuthContext::new(store)
        });
        Self {
            state_tx: Arc::new(state_tx),
            state_rx,
            auth_context,
            models_store: options.models_store,
            identity: options.identity,
            change_watch,
        }
    }

    /// Creates a `Models` coordinator with all built-in HTTP/SSE wire adapters, image providers,
    /// and classifier providers pre-registered on `transport`.
    pub fn with_builtin_providers(
        mut options: ModelsOptions,
        transport: Arc<dyn HttpTransport>,
        auth_context: Option<AuthContext>,
    ) -> Self {
        if options.auth_context.is_none()
            && let Some(ref auth) = auth_context
        {
            options.auth_context = Some(auth.clone());
        }
        let models = Self::new(options);
        let effective_auth = auth_context.unwrap_or_else(|| models.auth_context().clone());
        register_builtin_api_providers(&models, transport, Some(effective_auth));
        models
    }

    pub fn from_catalog(catalog: &FilteredCatalog, auth_context: AuthContext) -> Self {
        let mut initial = RegistryState::default();
        Self::populate_from_catalog(&mut initial, catalog);
        let initial_event = initial.to_event();
        let (state_tx, state_rx) = watch::channel(Arc::new(initial));
        let change_watch = if tokio::runtime::Handle::try_current().is_ok() {
            Some(NativeWatch::new(initial_event, None))
        } else {
            None
        };
        Self {
            state_tx: Arc::new(state_tx),
            state_rx,
            auth_context,
            models_store: None,
            identity: None,
            change_watch,
        }
    }

    fn populate_from_catalog(state: &mut RegistryState, catalog: &FilteredCatalog) {
        for (provider_id, models) in &catalog.providers {
            let base_url = models.iter().find_map(|m| match m {
                AnyModel::Chat(c) if !c.base_url.is_empty() => Some(c.base_url.clone()),
                AnyModel::Image(i) if !i.base_url.is_empty() => Some(i.base_url.clone()),
                AnyModel::Classifier(cl) if !cl.base_url.is_empty() => Some(cl.base_url.clone()),
                _ => None,
            });
            let mut prov = Provider::new(provider_id.clone(), provider_id.clone(), models.clone());
            prov.base_url = base_url;
            state.providers.insert(provider_id.clone(), prov);
        }
    }

    fn mutate(&self, f: impl FnOnce(&mut RegistryState)) {
        let mut next_event = ModelsChangeEvent::default();
        self.state_tx.send_modify(|arc_state| {
            let state = Arc::make_mut(arc_state);
            f(state);
            state.revision = state.revision.saturating_add(1);
            next_event = state.to_event();
        });
        if let Some(watch_handle) = &self.change_watch {
            watch_handle.advance(next_event, background_context());
        }
    }

    pub fn watch(&self) -> Option<NativeWatch<ModelsChangeEvent>> {
        self.change_watch.clone()
    }

    pub fn subscribe_changes(&self) -> watch::Receiver<ModelsChangeEvent> {
        let current = self.state_rx.borrow().to_event();
        let (tx, rx) = watch::channel(current);
        let mut state_rx = self.state_rx.clone();
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                while state_rx.changed().await.is_ok() {
                    let ev = state_rx.borrow_and_update().to_event();
                    if tx.send(ev).is_err() {
                        break;
                    }
                }
            });
        }
        rx
    }

    pub fn auth_context(&self) -> &AuthContext {
        &self.auth_context
    }

    pub fn models_store(&self) -> Option<&Arc<dyn ModelsStore>> {
        self.models_store.as_ref()
    }

    pub fn set_provider(&self, provider: Provider) {
        self.mutate(|state| {
            state.providers.insert(provider.id.clone(), provider);
        });
    }

    pub fn delete_provider(&self, provider_id: &str) {
        self.mutate(|state| {
            state.providers.remove(provider_id);
        });
    }

    pub fn clear_providers(&self) {
        self.mutate(|state| {
            state.providers.clear();
            state.custom_models.clear();
        });
    }

    pub fn register_api_provider(&self, api_provider: Arc<dyn ApiProvider>) {
        self.mutate(|state| {
            state
                .global_api_providers
                .insert(api_provider.api(), api_provider);
        });
    }

    pub fn register_image_api_provider(&self, image_provider: Arc<dyn ImageApiProvider>) {
        self.mutate(|state| {
            state
                .image_api_providers
                .insert(image_provider.api(), image_provider);
        });
    }

    pub fn register_classifier_api_provider(
        &self,
        classifier_provider: Arc<dyn ClassifierApiProvider>,
    ) {
        self.mutate(|state| {
            state
                .classifier_api_providers
                .insert(classifier_provider.api(), classifier_provider);
        });
    }

    pub fn upsert_custom_model(&self, model: Model) {
        self.upsert_custom_any_model(AnyModel::Chat(model));
    }

    pub fn upsert_custom_any_model(&self, model: AnyModel) {
        let key = (model.provider().to_owned(), model.id().to_owned());
        self.mutate(|state| {
            state.custom_models.insert(key, model);
        });
    }

    pub fn remove_custom_model(&self, provider: &str, model_id: &str) {
        self.mutate(|state| {
            state
                .custom_models
                .remove(&(provider.to_owned(), model_id.to_owned()));
        });
    }

    pub fn get_providers(&self) -> Vec<Provider> {
        self.state_rx.borrow().providers.values().cloned().collect()
    }

    pub fn get_provider(&self, provider_id: &str) -> Option<Provider> {
        self.state_rx.borrow().providers.get(provider_id).cloned()
    }

    pub fn get_models(&self, provider: Option<&str>) -> Vec<Model> {
        self.state_rx
            .borrow()
            .all_models(provider)
            .into_iter()
            .filter_map(|m| m.as_chat().cloned())
            .collect()
    }

    pub fn get_all_models(&self, provider: Option<&str>) -> Vec<AnyModel> {
        self.state_rx.borrow().all_models(provider)
    }

    pub fn get_models_of_type(&self, model_type: ModelType, provider: Option<&str>) -> Vec<AnyModel> {
        self.get_all_models(provider)
            .into_iter()
            .filter(|m| m.model_type() == model_type)
            .collect()
    }

    pub fn get_model(&self, provider: &str, model_id: &str) -> Option<Model> {
        self.get_models(Some(provider))
            .into_iter()
            .find(|m| m.id == model_id)
    }

    pub fn get_image_model(&self, provider: &str, model_id: &str) -> Option<ImageModel> {
        self.get_all_models(Some(provider))
            .into_iter()
            .find_map(|m| m.as_image().filter(|img| img.id == model_id).cloned())
    }

    pub fn get_classifier_model(&self, provider: &str, model_id: &str) -> Option<ClassifierModel> {
        self.get_all_models(Some(provider))
            .into_iter()
            .find_map(|m| m.as_classifier().filter(|cls| cls.id == model_id).cloned())
    }

    pub async fn get_auth(
        &self,
        provider: &str,
        api_key_override: Option<&str>,
    ) -> Result<Option<ResolvedAuth>, ModelsError> {
        self.auth_context
            .resolve_auth(provider, api_key_override, None)
            .await
    }

    pub fn stream(
        &self,
        model: &Model,
        context: &StreamContext,
        options: &StreamOptions,
    ) -> AssistantMessageEventStream {
        let simple = SimpleStreamOptions {
            stream: options.clone(),
            ..SimpleStreamOptions::default()
        };
        self.dispatch_stream(model, context, simple, false)
    }

    pub async fn complete(
        &self,
        model: &Model,
        context: &StreamContext,
        options: &StreamOptions,
    ) -> AssistantMessage {
        self.stream(model, context, options).result().await
    }

    pub fn stream_simple(
        &self,
        model: &Model,
        context: &StreamContext,
        options: &SimpleStreamOptions,
    ) -> AssistantMessageEventStream {
        self.dispatch_stream(model, context, options.clone(), true)
    }

    pub async fn complete_simple(
        &self,
        model: &Model,
        context: &StreamContext,
        options: &SimpleStreamOptions,
    ) -> AssistantMessage {
        self.stream_simple(model, context, options).result().await
    }

    pub async fn generate_images(
        &self,
        model: &ImageModel,
        context: &ImagesContext,
        options: &ImagesOptions,
    ) -> AssistantImages {
        let provider_opt = self
            .state_rx
            .borrow()
            .image_api_providers
            .get(&model.api)
            .cloned();
        let Some(img_provider) = provider_opt else {
            return AssistantImages {
                api: model.api.clone(),
                provider: model.provider.clone(),
                model: model.id.clone(),
                output: Vec::new(),
                response_id: None,
                usage: None,
                stop_reason: StopReason::Error,
                error_message: Some(format!(
                    "No ImageApiProvider registered for {}/{} ({})",
                    model.provider, model.id, model.api
                )),
                timestamp: current_unix_ms(),
            };
        };

        let had_explicit_api_key = options.api_key.as_deref().is_some_and(|k| !k.is_empty());
        let mut req_model = model.clone();
        let mut req_opts = options.clone();
        req_opts.identity = merge_client_identity(self.identity.as_ref(), req_opts.identity.as_ref());

        match self
            .auth_context
            .resolve_auth(
                &model.provider,
                req_opts.api_key.as_deref(),
                req_opts.signal.as_ref(),
            )
            .await
        {
            Ok(Some(resolved)) => {
                if !had_explicit_api_key {
                    req_opts.api_key = resolved
                        .api_key
                        .as_ref()
                        .map(|s| s.expose_secret().to_owned());
                }
                if let Some(base_url) = resolved.base_url {
                    req_model.base_url = base_url;
                }
                if req_opts.allowed_hosts.is_none()
                    && (!had_explicit_api_key || resolved.credential.is_some())
                    && !resolved.allowed_hosts.is_empty()
                {
                    req_opts.allowed_hosts = Some(resolved.allowed_hosts);
                }
                if !resolved.headers.is_empty() {
                    let mut merged = req_opts.headers.unwrap_or_default();
                    for (k, v) in resolved.headers {
                        merged.entry(k).or_insert(Some(v));
                    }
                    req_opts.headers = Some(merged);
                }
            }
            Ok(None) => {}
            Err(err) => {
                let stop = if err.code == ModelsErrorCode::Aborted
                    || req_opts.signal.as_ref().is_some_and(|s| s.is_aborted())
                {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                return AssistantImages {
                    api: model.api.clone(),
                    provider: model.provider.clone(),
                    model: model.id.clone(),
                    output: Vec::new(),
                    response_id: None,
                    usage: None,
                    stop_reason: stop,
                    error_message: Some(err.to_string()),
                    timestamp: current_unix_ms(),
                };
            }
        }

        img_provider
            .generate_images(&req_model, context, &req_opts)
            .await
    }

    pub async fn generate_image(
        &self,
        model: &ImageModel,
        context: &ImagesContext,
        options: &ImagesOptions,
    ) -> AssistantImages {
        self.generate_images(model, context, options).await
    }

    pub async fn classify(
        &self,
        model: &ClassifierModel,
        context: &ClassifierContext,
        options: &ClassifierOptions,
    ) -> ClassifierResultMessage {
        let provider_opt = self
            .state_rx
            .borrow()
            .classifier_api_providers
            .get(&model.api)
            .cloned();
        let Some(cls_provider) = provider_opt else {
            return ClassifierResultMessage {
                api: model.api.clone(),
                provider: model.provider.clone(),
                model: model.id.clone(),
                answers: BTreeMap::new(),
                usage: None,
                stop_reason: StopReason::Error,
                error_message: Some(format!(
                    "No ClassifierApiProvider registered for {}/{} ({})",
                    model.provider, model.id, model.api
                )),
                timestamp: current_unix_ms(),
            };
        };

        let had_explicit_api_key = options.api_key.as_deref().is_some_and(|k| !k.is_empty());
        let mut req_model = model.clone();
        let mut req_opts = options.clone();
        req_opts.identity = merge_client_identity(self.identity.as_ref(), req_opts.identity.as_ref());

        match self
            .auth_context
            .resolve_auth(
                &model.provider,
                req_opts.api_key.as_deref(),
                req_opts.signal.as_ref(),
            )
            .await
        {
            Ok(Some(resolved)) => {
                if !had_explicit_api_key {
                    req_opts.api_key = resolved
                        .api_key
                        .as_ref()
                        .map(|s| s.expose_secret().to_owned());
                }
                if let Some(base_url) = resolved.base_url {
                    req_model.base_url = base_url;
                }
                if req_opts.allowed_hosts.is_none()
                    && (!had_explicit_api_key || resolved.credential.is_some())
                    && !resolved.allowed_hosts.is_empty()
                {
                    req_opts.allowed_hosts = Some(resolved.allowed_hosts);
                }
                if !resolved.headers.is_empty() {
                    let mut merged = req_opts.headers.unwrap_or_default();
                    for (k, v) in resolved.headers {
                        merged.entry(k).or_insert(Some(v));
                    }
                    req_opts.headers = Some(merged);
                }
            }
            Ok(None) => {}
            Err(err) => {
                let stop = if err.code == ModelsErrorCode::Aborted
                    || req_opts.signal.as_ref().is_some_and(|s| s.is_aborted())
                {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                return ClassifierResultMessage {
                    api: model.api.clone(),
                    provider: model.provider.clone(),
                    model: model.id.clone(),
                    answers: BTreeMap::new(),
                    usage: None,
                    stop_reason: stop,
                    error_message: Some(err.to_string()),
                    timestamp: current_unix_ms(),
                };
            }
        }

        cls_provider.classify(&req_model, context, &req_opts).await
    }

    fn dispatch_stream(
        &self,
        model: &Model,
        context: &StreamContext,
        mut simple_options: SimpleStreamOptions,
        use_simple: bool,
    ) -> AssistantMessageEventStream {
        let transcript = normalize_context(context);
        let (writer, outer_stream) = AssistantMessageEventStream::channel();
        let models_clone = self.clone();
        let model_clone = model.clone();
        let tel_handle = simple_options.stream.telemetry.take();
        let observer = observe_model_request(
            model,
            tel_handle.as_ref(),
            simple_options.reasoning,
            false,
        );

        tokio::spawn(async move {
            let started_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));

            let api_impl = {
                let snap = models_clone.state_rx.borrow();
                snap.resolve_api_provider(&model_clone)
            };
            let Some(api_provider) = api_impl else {
                let err_msg = setup_error_message(
                    &model_clone,
                    format!(
                        "No ApiProvider registered for {}/{} ({})",
                        model_clone.provider, model_clone.id, model_clone.api
                    ),
                    started_ms,
                    StopReason::Error,
                );
                let ev = AssistantMessageEvent::Error {
                    reason: StopReason::Error,
                    error: err_msg.clone(),
                };
                observer.on_event(&ev);
                observer.finish(Some(&err_msg)).await;
                writer.push(ev);
                writer.end(Some(err_msg));
                return;
            };

            // Faux providers and explicit auth headers do not require stored credentials.
            let is_faux = model_clone.api == Api::Faux
                || model_clone.api.as_str().starts_with("faux");
            let has_header_auth = ["authorization", "x-api-key", "x-goog-api-key", "cf-aig-authorization"]
                .iter()
                .any(|hdr| {
                    has_option_header(simple_options.stream.headers.as_ref(), hdr)
                        || model_clone
                            .headers
                            .as_ref()
                            .is_some_and(|m| has_non_empty_header(m, hdr))
                });
            let had_explicit_api_key = simple_options
                .stream
                .api_key
                .as_deref()
                .is_some_and(|k| !k.is_empty());

            let auth_res = models_clone
                .auth_context
                .resolve_auth(
                    &model_clone.provider,
                    simple_options.stream.api_key.as_deref(),
                    simple_options.stream.signal.as_ref(),
                )
                .await;

            let mut request_model = model_clone.clone();
            match auth_res {
                Ok(Some(resolved)) => {
                    if !had_explicit_api_key {
                        simple_options.stream.api_key = resolved
                            .api_key
                            .as_ref()
                            .map(|s| s.expose_secret().to_owned());
                    }
                    if let Some(base_url) = resolved.base_url {
                        request_model.base_url = base_url;
                    }
                    if simple_options.stream.allowed_hosts.is_none()
                        && (!had_explicit_api_key || resolved.credential.is_some())
                        && !resolved.allowed_hosts.is_empty()
                    {
                        simple_options.stream.allowed_hosts = Some(resolved.allowed_hosts);
                    }
                    if !resolved.headers.is_empty() {
                        let mut merged = simple_options.stream.headers.unwrap_or_default();
                        for (k, v) in resolved.headers {
                            merged.entry(k).or_insert(Some(v));
                        }
                        simple_options.stream.headers = Some(merged);
                    }
                    if let Some(Credential::OAuth { project_id, .. }) = resolved.credential
                        && simple_options.stream.project.is_none()
                    {
                        simple_options.stream.project = project_id;
                    }
                }
                Ok(None) if is_faux || has_header_auth => {}
                Ok(None) => {
                    let aborted = simple_options
                        .stream
                        .signal
                        .as_ref()
                        .is_some_and(|s| s.is_aborted());
                    let stop = if aborted {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    let err_msg = setup_error_message(
                        &model_clone,
                        format!("Provider is not configured: {}", model_clone.provider),
                        started_ms,
                        stop,
                    );
                    let ev = AssistantMessageEvent::Error {
                        reason: stop,
                        error: err_msg.clone(),
                    };
                    observer.on_event(&ev);
                    observer.finish(Some(&err_msg)).await;
                    writer.push(ev);
                    writer.end(Some(err_msg));
                    return;
                }
                Err(err) => {
                    let aborted = simple_options
                        .stream
                        .signal
                        .as_ref()
                        .is_some_and(|s| s.is_aborted())
                        || err.code == ModelsErrorCode::Aborted;
                    let stop = if aborted {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    let err_msg =
                        setup_error_message(&model_clone, err.to_string(), started_ms, stop);
                    let ev = AssistantMessageEvent::Error {
                        reason: stop,
                        error: err_msg.clone(),
                    };
                    observer.on_event(&ev);
                    observer.finish(Some(&err_msg)).await;
                    writer.push(ev);
                    writer.end(Some(err_msg));
                    return;
                }
            }

            if let Some(session_headers) = get_opencode_session_headers(
                &request_model.provider,
                &request_model.base_url,
                simple_options.stream.session_id.as_deref(),
            ) {
                let mut merged = simple_options.stream.headers.unwrap_or_default();
                for (k, v) in session_headers {
                    merged.entry(k).or_insert(Some(v));
                }
                simple_options.stream.headers = Some(merged);
            }

            simple_options.stream.identity = merge_client_identity(
                models_clone.identity.as_ref(),
                simple_options.stream.identity.as_ref(),
            );

            let mut inner = if use_simple {
                api_provider.stream_simple(&request_model, &transcript, &simple_options)
            } else {
                api_provider.stream(&request_model, &transcript, &simple_options.stream)
            };

            let mut final_msg: Option<AssistantMessage> = None;
            while let Some(ev) = StreamExt::next(&mut inner).await {
                observer.on_event(&ev);
                match &ev {
                    AssistantMessageEvent::Done { message, .. } => {
                        final_msg = Some(message.clone());
                    }
                    AssistantMessageEvent::Error { error, .. } => {
                        final_msg = Some(error.clone());
                    }
                    _ => {}
                }
                writer.push(ev);
            }
            let settled = match final_msg {
                Some(m) => m,
                None => inner.result().await,
            };
            observer.finish(Some(&settled)).await;
            writer.end(Some(settled));
        });

        outer_stream
    }

    pub fn notify_watch_context(&self, ctx: Context) {
        if let Some(watch_handle) = &self.change_watch {
            let ev = self.state_rx.borrow().to_event();
            watch_handle.advance(ev, ctx);
        }
    }
}

fn setup_error_message(
    model: &Model,
    error_message: String,
    timestamp: i64,
    stop_reason: StopReason,
) -> AssistantMessage {
    AssistantMessage {
        content: Vec::new(),
        api: model.api.clone(),
        provider: model.provider.clone(),
        model: model.id.clone(),
        response_model: None,
        response_id: None,
        provider_thinking_level: None,
        thinking_level: None,
        diagnostics: None,
        usage: Usage::default(),
        stop_reason,
        deferred: None,
        error_message: Some(error_message),
        raw_stop_reason: None,
        end_turn: None,
        timestamp,
        duration_ms: None,
    }
}
