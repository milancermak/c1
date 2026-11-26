use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rpi_foundation::JsonObject;
use tokio::sync::watch;

use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::models::{Models, calculate_cost};
use crate::types::{
    AnyModel, Api, ApiProvider, AssistantContentBlock, AssistantMessage, CacheRetention,
    DeferredHandle, Message, Model, ModelCost, ModelInputLimits, ModelInputModality, Provider,
    SimpleStreamOptions, StopReason, StreamOptions, TextContent, ThinkingContent, ToolCall,
    TranscriptContext, Usage, UserContent, UserContentBlock,
};
use crate::utils::streaming_json::ToolCallArgumentsStream;
use crate::utils::text::get_system_message_text;

const DEFAULT_API: &str = "faux";
const DEFAULT_PROVIDER: &str = "faux";
const DEFAULT_MODEL_ID: &str = "faux-1";
const DEFAULT_MODEL_NAME: &str = "Faux Model";
const DEFAULT_BASE_URL: &str = "http://localhost:0";
const DEFAULT_TOKENS_PER_CHUNK: usize = 4;

static NEXT_FAUX_ID: AtomicU64 = AtomicU64::new(1);

fn next_faux_id(prefix: &str) -> String {
    let seq = NEXT_FAUX_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[derive(Debug, Clone)]
pub struct FauxModelDefinition {
    pub id: String,
    pub name: Option<String>,
    pub reasoning: bool,
    pub input: Vec<ModelInputModality>,
    pub input_limits: Option<ModelInputLimits>,
    pub cost: ModelCost,
    pub context_window: u64,
    pub max_tokens: u64,
}

impl Default for FauxModelDefinition {
    fn default() -> Self {
        Self {
            id: DEFAULT_MODEL_ID.to_owned(),
            name: Some(DEFAULT_MODEL_NAME.to_owned()),
            reasoning: false,
            input: vec![ModelInputModality::Text, ModelInputModality::Image],
            input_limits: None,
            cost: ModelCost::default(),
            context_window: 128_000,
            max_tokens: 16_384,
        }
    }
}

pub fn faux_text(text: impl Into<String>) -> AssistantContentBlock {
    AssistantContentBlock::Text(TextContent::new(text))
}

pub fn faux_thinking(thinking: impl Into<String>) -> AssistantContentBlock {
    AssistantContentBlock::Thinking(ThinkingContent::new(thinking))
}

pub fn faux_tool_call(
    name: impl Into<String>,
    arguments: JsonObject,
    id: Option<String>,
) -> AssistantContentBlock {
    AssistantContentBlock::ToolCall(ToolCall {
        id: id.unwrap_or_else(|| next_faux_id("tool")),
        name: name.into(),
        arguments,
        thought_signature: None,
        namespace: None,
        arguments_error: None,
    })
}

#[derive(Debug, Clone)]
pub enum FauxContent {
    Text(String),
    Block(AssistantContentBlock),
    Blocks(Vec<AssistantContentBlock>),
}

impl FauxContent {
    pub fn into_blocks(self) -> Vec<AssistantContentBlock> {
        match self {
            Self::Text(s) => vec![faux_text(s)],
            Self::Block(b) => vec![b],
            Self::Blocks(bs) => bs,
        }
    }
}

impl From<&str> for FauxContent {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<String> for FauxContent {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<AssistantContentBlock> for FauxContent {
    fn from(value: AssistantContentBlock) -> Self {
        Self::Block(value)
    }
}

impl From<Vec<AssistantContentBlock>> for FauxContent {
    fn from(value: Vec<AssistantContentBlock>) -> Self {
        Self::Blocks(value)
    }
}

#[derive(Debug, Clone, Default)]
pub struct FauxMessageOptions {
    pub stop_reason: Option<StopReason>,
    pub deferred: Option<DeferredHandle>,
    pub error_message: Option<String>,
    pub response_id: Option<String>,
    pub timestamp: Option<i64>,
}

pub fn faux_assistant_message(
    content: impl Into<FauxContent>,
    options: FauxMessageOptions,
) -> AssistantMessage {
    let blocks = content.into().into_blocks();
    let has_tool_call = blocks
        .iter()
        .any(|b| matches!(b, AssistantContentBlock::ToolCall(_)));
    let default_stop = if has_tool_call {
        StopReason::ToolUse
    } else {
        StopReason::Stop
    };
    AssistantMessage {
        content: blocks,
        api: Api::Faux,
        provider: DEFAULT_PROVIDER.to_owned(),
        model: DEFAULT_MODEL_ID.to_owned(),
        response_model: None,
        response_id: options.response_id,
        provider_thinking_level: None,
        thinking_level: None,
        diagnostics: None,
        usage: Usage::default(),
        stop_reason: options.stop_reason.unwrap_or(default_stop),
        deferred: options.deferred,
        error_message: options.error_message,
        raw_stop_reason: None,
        end_turn: None,
        timestamp: options.timestamp.unwrap_or_else(current_unix_ms),
        duration_ms: None,
    }
}

/// Recorded request captured by `FauxProvider` for deterministic test assertions.
#[derive(Debug, Clone)]
pub struct FauxRecordedRequest {
    pub call_index: usize,
    pub model: Model,
    pub context: TranscriptContext,
    pub options: SimpleStreamOptions,
}

#[derive(Clone)]
pub enum FauxResponseStep {
    Static(Box<AssistantMessage>),
    Dynamic(Arc<dyn Fn(&FauxRecordedRequest) -> AssistantMessage + Send + Sync>),
}

impl From<AssistantMessage> for FauxResponseStep {
    fn from(value: AssistantMessage) -> Self {
        Self::Static(Box::new(value))
    }
}

impl<F> From<F> for FauxResponseStep
where
    F: Fn(&FauxRecordedRequest) -> AssistantMessage + Send + Sync + 'static,
{
    fn from(value: F) -> Self {
        Self::Dynamic(Arc::new(value))
    }
}

#[derive(Debug, Clone)]
pub struct FauxProviderOptions {
    pub api: Option<Api>,
    pub provider: Option<String>,
    pub models: Vec<FauxModelDefinition>,
    pub tokens_per_chunk: usize,
    pub tokens_per_second: Option<f64>,
}

impl Default for FauxProviderOptions {
    fn default() -> Self {
        Self {
            api: None,
            provider: None,
            models: Vec::new(),
            tokens_per_chunk: DEFAULT_TOKENS_PER_CHUNK,
            tokens_per_second: None,
        }
    }
}

#[derive(Clone, Default)]
struct FauxState {
    pending: VecDeque<FauxResponseStep>,
    recorded: Vec<FauxRecordedRequest>,
    prompt_cache: BTreeMap<String, Vec<String>>,
    call_count: usize,
}

/// Deterministic streaming `FauxProvider` with zero `Mutex`/`RwLock`.
#[derive(Clone)]
pub struct FauxProvider {
    api: Api,
    provider_id: String,
    models: Vec<Model>,
    tokens_per_chunk: usize,
    tokens_per_second: Option<f64>,
    state_tx: Arc<watch::Sender<FauxState>>,
    state_rx: watch::Receiver<FauxState>,
}

impl std::fmt::Debug for FauxProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.state_rx.borrow();
        f.debug_struct("FauxProvider")
            .field("api", &self.api)
            .field("provider_id", &self.provider_id)
            .field("models_len", &self.models.len())
            .field("pending_count", &snap.pending.len())
            .field("call_count", &snap.call_count)
            .finish()
    }
}

impl Default for FauxProvider {
    fn default() -> Self {
        Self::new(FauxProviderOptions::default())
    }
}

impl FauxProvider {
    pub fn new(options: FauxProviderOptions) -> Self {
        let api = options
            .api
            .unwrap_or_else(|| Api::from_wire(&next_faux_id(DEFAULT_API)));
        let provider_id = options
            .provider
            .unwrap_or_else(|| DEFAULT_PROVIDER.to_owned());
        let defs = if options.models.is_empty() {
            vec![FauxModelDefinition::default()]
        } else {
            options.models
        };
        let models = defs
            .into_iter()
            .map(|def| Model {
                name: def.name.unwrap_or_else(|| def.id.clone()),
                id: def.id,
                api: api.clone(),
                provider: provider_id.clone(),
                base_url: DEFAULT_BASE_URL.to_owned(),
                reasoning: def.reasoning,
                input: def.input,
                input_limits: def.input_limits,
                cost: def.cost,
                headers: None,
                thinking_level_map: None,
                prompt_cache: None,
                context_window: def.context_window,
                max_tokens: def.max_tokens,
                sampling_params: None,
                sampling_params_by_thinking_level: None,
                compat: None,
            })
            .collect();

        let (state_tx, state_rx) = watch::channel(FauxState::default());
        Self {
            api,
            provider_id,
            models,
            tokens_per_chunk: options.tokens_per_chunk.max(1),
            tokens_per_second: options.tokens_per_second,
            state_tx: Arc::new(state_tx),
            state_rx,
        }
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn models(&self) -> &[Model] {
        &self.models
    }

    pub fn default_model(&self) -> Model {
        self.models.first().cloned().unwrap_or_else(|| Model {
            id: DEFAULT_MODEL_ID.to_owned(),
            name: DEFAULT_MODEL_NAME.to_owned(),
            api: self.api.clone(),
            provider: self.provider_id.clone(),
            base_url: DEFAULT_BASE_URL.to_owned(),
            reasoning: false,
            input: vec![ModelInputModality::Text],
            input_limits: None,
            cost: ModelCost::default(),
            headers: None,
            thinking_level_map: None,
            prompt_cache: None,
            context_window: 128_000,
            max_tokens: 16_384,
            sampling_params: None,
            sampling_params_by_thinking_level: None,
            compat: None,
        })
    }

    pub fn get_model(&self, model_id: &str) -> Option<Model> {
        self.models.iter().find(|m| m.id == model_id).cloned()
    }

    pub fn set_responses<I, S>(&self, responses: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<FauxResponseStep>,
    {
        let next_queue: VecDeque<FauxResponseStep> =
            responses.into_iter().map(Into::into).collect();
        self.state_tx.send_modify(|st| {
            st.pending = next_queue;
        });
    }

    pub fn append_responses<I, S>(&self, responses: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<FauxResponseStep>,
    {
        let extra: Vec<FauxResponseStep> = responses.into_iter().map(Into::into).collect();
        self.state_tx.send_modify(|st| {
            st.pending.extend(extra);
        });
    }

    pub fn pending_count(&self) -> usize {
        self.state_rx.borrow().pending.len()
    }

    pub fn call_count(&self) -> usize {
        self.state_rx.borrow().call_count
    }

    pub fn recorded_requests(&self) -> Vec<FauxRecordedRequest> {
        self.state_rx.borrow().recorded.clone()
    }

    /// Converts this `FauxProvider` into a `Provider` bundle ready for `Models::set_provider`.
    pub fn to_provider(&self) -> Provider {
        let any_models = self
            .models
            .iter()
            .cloned()
            .map(AnyModel::Chat)
            .collect::<Vec<_>>();
        Provider::new(
            self.provider_id.clone(),
            self.provider_id.clone(),
            any_models,
        )
        .with_api_provider(Arc::new(self.clone()))
    }

    /// Registers this `FauxProvider` and its `ApiProvider` adapter on `models`.
    pub fn register(&self, models: &Models) {
        models.set_provider(self.to_provider());
        models.register_api_provider(Arc::new(self.clone()));
    }

    fn execute_stream(
        &self,
        model: &Model,
        context: &TranscriptContext,
        simple_options: &SimpleStreamOptions,
    ) -> AssistantMessageEventStream {
        let mut step_opt: Option<FauxResponseStep> = None;
        let mut record_opt: Option<FauxRecordedRequest> = None;

        self.state_tx.send_modify(|st| {
            st.call_count = st.call_count.saturating_add(1);
            let rec = FauxRecordedRequest {
                call_index: st.call_count,
                model: model.clone(),
                context: context.clone(),
                options: simple_options.clone(),
            };
            st.recorded.push(rec.clone());
            step_opt = st.pending.pop_front();
            record_opt = Some(rec);
        });

        let (writer, stream) = AssistantMessageEventStream::channel();
        let api = self.api.clone();
        let provider_id = self.provider_id.clone();
        let req_model = model.clone();
        let ctx_clone = context.clone();
        let opts_clone = simple_options.clone();
        let tokens_per_chunk = self.tokens_per_chunk;
        let tokens_per_second = self.tokens_per_second;
        let state_tx = Arc::clone(&self.state_tx);

        tokio::spawn(async move {
            let Some(rec) = record_opt else {
                writer.end(None);
                return;
            };
            let mut message = match step_opt {
                Some(FauxResponseStep::Static(msg)) => *msg,
                Some(FauxResponseStep::Dynamic(factory)) => factory(&rec),
                None => AssistantMessage {
                    content: Vec::new(),
                    api: api.clone(),
                    provider: provider_id.clone(),
                    model: req_model.id.clone(),
                    response_model: None,
                    response_id: None,
                    provider_thinking_level: None,
                    thinking_level: None,
                    diagnostics: None,
                    usage: Usage::default(),
                    stop_reason: StopReason::Error,
                    deferred: None,
                    error_message: Some("No more faux responses queued".to_owned()),
                    raw_stop_reason: None,
                    end_turn: None,
                    timestamp: current_unix_ms(),
                    duration_ms: None,
                },
            };

            message.api = api;
            message.provider = provider_id;
            message.model = req_model.id.clone();
            apply_faux_usage_estimate(
                &mut message,
                &req_model,
                &ctx_clone,
                &opts_clone.stream,
                &state_tx,
            );

            stream_with_deltas(
                &writer,
                message,
                tokens_per_chunk,
                tokens_per_second,
                opts_clone.stream.signal.as_ref(),
            )
            .await;
        });

        stream
    }
}

impl ApiProvider for FauxProvider {
    fn api(&self) -> Api {
        self.api.clone()
    }

    fn stream(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &StreamOptions,
    ) -> AssistantMessageEventStream {
        let simple = SimpleStreamOptions {
            stream: options.clone(),
            ..SimpleStreamOptions::default()
        };
        self.execute_stream(model, context, &simple)
    }

    fn stream_simple(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &SimpleStreamOptions,
    ) -> AssistantMessageEventStream {
        self.execute_stream(model, context, options)
    }
}

fn blocks_to_text(blocks: &[UserContentBlock]) -> String {
    blocks
        .iter()
        .map(|b| match b {
            UserContentBlock::Text(t) => t.text.clone(),
            UserContentBlock::Image(img) => {
                format!("[image:{}:{}]", img.mime_type, img.data.len())
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn assistant_blocks_to_text(blocks: &[AssistantContentBlock]) -> String {
    blocks
        .iter()
        .map(|b| match b {
            AssistantContentBlock::Text(t) => t.text.clone(),
            AssistantContentBlock::Thinking(th) => th.thinking.clone(),
            AssistantContentBlock::ToolCall(tc) => {
                let args =
                    serde_json::to_string(&tc.arguments).unwrap_or_else(|_| "{}".to_owned());
                format!("{}:{args}", tc.name)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn message_to_prompt_part(msg: &Message) -> String {
    let body = match msg {
        Message::System(sys) => {
            let mut parts = Vec::new();
            let txt = get_system_message_text(sys);
            if !txt.is_empty() {
                parts.push(txt);
            }
            for rem in sys.tools_removed.as_deref().unwrap_or(&[]) {
                if let Ok(j) = serde_json::to_string(rem) {
                    parts.push(format!("tool-:{j}"));
                }
            }
            for add in sys.tools_added.as_deref().unwrap_or(&[]) {
                if let Ok(j) = serde_json::to_string(add) {
                    parts.push(format!("tool+:{j}"));
                }
            }
            parts.join("\n")
        }
        Message::Developer(dev) => crate::utils::text::system_content_text(&dev.content, "\n"),
        Message::User(u) => match &u.content {
            UserContent::Text(s) => s.clone(),
            UserContent::Blocks(bs) => blocks_to_text(bs),
        },
        Message::Assistant(a) => assistant_blocks_to_text(&a.content),
        Message::ToolResult(tr) => {
            let mut parts = vec![tr.tool_name.clone()];
            if !tr.content.is_empty() {
                parts.push(blocks_to_text(&tr.content));
            }
            parts.join("\n")
        }
        Message::ClassifierResult(cls) => {
            serde_json::to_string(&cls.answers).unwrap_or_default()
        }
    };
    format!("{}:{body}", msg.role_str())
}

fn joined_char_len(parts: &[String], count: usize) -> usize {
    let mut len = if count > 0 { (count - 1) * 2 } else { 0 };
    for part in parts.iter().take(count) {
        len = len.saturating_add(part.chars().count());
    }
    len
}

fn common_char_prefix_len(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count()
}

fn common_prompt_prefix_chars(previous: &[String], current: &[String]) -> usize {
    let mut idx = 0usize;
    while idx < previous.len() && idx < current.len() && previous[idx] == current[idx] {
        idx += 1;
    }
    let rest = |msgs: &[String]| -> String {
        if idx >= msgs.len() {
            String::new()
        } else {
            let joined = msgs[idx..].join("\n\n");
            if idx > 0 {
                format!("\n\n{joined}")
            } else {
                joined
            }
        }
    };
    joined_char_len(previous, idx)
        .saturating_add(common_char_prefix_len(&rest(previous), &rest(current)))
}

fn apply_faux_usage_estimate(
    message: &mut AssistantMessage,
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    state_tx: &watch::Sender<FauxState>,
) {
    let prompt_parts: Vec<String> = context
        .messages
        .iter()
        .map(message_to_prompt_part)
        .collect();
    let prompt_chars = joined_char_len(&prompt_parts, prompt_parts.len());
    let prompt_tokens = (prompt_chars.div_ceil(4)) as u64;
    let output_chars = assistant_blocks_to_text(&message.content).chars().count();
    let output_tokens = (output_chars.div_ceil(4)) as u64;

    let mut input = prompt_tokens;
    let mut cache_read = 0u64;
    let mut cache_write = 0u64;

    if let Some(ref sid) = options.session_id
        && options.cache_retention != Some(CacheRetention::None)
    {
        state_tx.send_modify(|st| {
            if let Some(prev) = st.prompt_cache.get(sid) {
                let cached_chars = common_prompt_prefix_chars(prev, &prompt_parts);
                cache_read = (cached_chars.div_ceil(4)) as u64;
                cache_write = prompt_tokens.saturating_sub(cache_read);
            } else {
                cache_write = prompt_tokens;
            }
            input = 0;
            st.prompt_cache.insert(sid.clone(), prompt_parts);
        });
    }

    message.usage = Usage {
        input,
        output: output_tokens,
        cache_read,
        cache_write,
        cache_write_1h: None,
        reasoning: None,
        total_tokens: input
            .saturating_add(output_tokens)
            .saturating_add(cache_read)
            .saturating_add(cache_write),
        cost: Default::default(),
    };
    calculate_cost(model, &mut message.usage);
}

fn split_by_tokens_per_chunk(text: &str, tokens_per_chunk: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let chars_per_chunk = tokens_per_chunk.max(1).saturating_mul(4);
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(chars_per_chunk)
        .map(|slice| slice.iter().collect::<String>())
        .collect()
}

async fn pace_chunk(chunk: &str, tokens_per_second: Option<f64>) {
    match tokens_per_second {
        Some(tps) if tps > 0.0 && tps.is_finite() => {
            let est_tokens = (chunk.chars().count().div_ceil(4)).max(1) as f64;
            let delay_ms = ((est_tokens / tps) * 1000.0) as u64;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            } else {
                tokio::task::yield_now().await;
            }
        }
        _ => {
            tokio::task::yield_now().await;
        }
    }
}

fn make_aborted(partial: &AssistantMessage) -> AssistantMessage {
    let mut aborted = partial.clone();
    aborted.stop_reason = StopReason::Aborted;
    aborted.error_message = Some("Request was aborted".to_owned());
    aborted.timestamp = current_unix_ms();
    aborted
}

async fn stream_with_deltas(
    writer: &crate::event_stream::AssistantMessageEventStreamWriter,
    message: AssistantMessage,
    tokens_per_chunk: usize,
    tokens_per_second: Option<f64>,
    signal: Option<&rpi_foundation::AbortSignal>,
) {
    if matches!(message.stop_reason, StopReason::Error | StopReason::Aborted)
        && message.content.is_empty()
    {
        writer.push(AssistantMessageEvent::Error {
            reason: message.stop_reason,
            error: message.clone(),
        });
        writer.end(Some(message));
        return;
    }

    let mut partial = message.clone();
    partial.content.clear();
    partial.stop_reason = StopReason::Pending;

    if signal.is_some_and(|s| s.is_aborted()) {
        let aborted = make_aborted(&partial);
        writer.push(AssistantMessageEvent::Error {
            reason: StopReason::Aborted,
            error: aborted.clone(),
        });
        writer.end(Some(aborted));
        return;
    }

    writer.push(AssistantMessageEvent::Start {
        partial: partial.clone(),
    });

    for (index, block) in message.content.iter().enumerate() {
        if signal.is_some_and(|s| s.is_aborted()) {
            let aborted = make_aborted(&partial);
            writer.push(AssistantMessageEvent::Error {
                reason: StopReason::Aborted,
                error: aborted.clone(),
            });
            writer.end(Some(aborted));
            return;
        }

        match block {
            AssistantContentBlock::Thinking(th) => {
                partial
                    .content
                    .push(AssistantContentBlock::Thinking(ThinkingContent::new("")));
                writer.push(AssistantMessageEvent::ThinkingStart {
                    content_index: index,
                    partial: partial.clone(),
                });
                for chunk in split_by_tokens_per_chunk(&th.thinking, tokens_per_chunk) {
                    pace_chunk(&chunk, tokens_per_second).await;
                    if signal.is_some_and(|s| s.is_aborted()) {
                        let aborted = make_aborted(&partial);
                        writer.push(AssistantMessageEvent::Error {
                            reason: StopReason::Aborted,
                            error: aborted.clone(),
                        });
                        writer.end(Some(aborted));
                        return;
                    }
                    if let Some(AssistantContentBlock::Thinking(cur)) =
                        partial.content.get_mut(index)
                    {
                        cur.thinking.push_str(&chunk);
                    }
                    writer.push(AssistantMessageEvent::ThinkingDelta {
                        content_index: index,
                        delta: chunk,
                        partial: partial.clone(),
                    });
                }
                if let Some(AssistantContentBlock::Thinking(cur)) = partial.content.get_mut(index) {
                    *cur = th.clone();
                }
                writer.push(AssistantMessageEvent::ThinkingEnd {
                    content_index: index,
                    content: th.thinking.clone(),
                    partial: partial.clone(),
                });
            }
            AssistantContentBlock::Text(txt) => {
                partial
                    .content
                    .push(AssistantContentBlock::Text(TextContent::new("")));
                writer.push(AssistantMessageEvent::TextStart {
                    content_index: index,
                    partial: partial.clone(),
                });
                for chunk in split_by_tokens_per_chunk(&txt.text, tokens_per_chunk) {
                    pace_chunk(&chunk, tokens_per_second).await;
                    if signal.is_some_and(|s| s.is_aborted()) {
                        let aborted = make_aborted(&partial);
                        writer.push(AssistantMessageEvent::Error {
                            reason: StopReason::Aborted,
                            error: aborted.clone(),
                        });
                        writer.end(Some(aborted));
                        return;
                    }
                    if let Some(AssistantContentBlock::Text(cur)) = partial.content.get_mut(index) {
                        cur.text.push_str(&chunk);
                    }
                    writer.push(AssistantMessageEvent::TextDelta {
                        content_index: index,
                        delta: chunk,
                        partial: partial.clone(),
                    });
                }
                if let Some(AssistantContentBlock::Text(cur)) = partial.content.get_mut(index) {
                    *cur = txt.clone();
                }
                writer.push(AssistantMessageEvent::TextEnd {
                    content_index: index,
                    content: txt.text.clone(),
                    partial: partial.clone(),
                });
            }
            AssistantContentBlock::ToolCall(tc) => {
                partial.content.push(AssistantContentBlock::ToolCall(ToolCall {
                    id: tc.id.clone(),
                    name: tc.name.clone(),
                    arguments: JsonObject::new(),
                    thought_signature: None,
                    namespace: tc.namespace.clone(),
                    arguments_error: None,
                }));
                writer.push(AssistantMessageEvent::ToolCallStart {
                    content_index: index,
                    partial: partial.clone(),
                });

                let serialized_args =
                    serde_json::to_string(&tc.arguments).unwrap_or_else(|_| "{}".to_owned());
                let mut arg_stream = ToolCallArgumentsStream::new();
                for chunk in split_by_tokens_per_chunk(&serialized_args, tokens_per_chunk) {
                    pace_chunk(&chunk, tokens_per_second).await;
                    if signal.is_some_and(|s| s.is_aborted()) {
                        let aborted = make_aborted(&partial);
                        writer.push(AssistantMessageEvent::Error {
                            reason: StopReason::Aborted,
                            error: aborted.clone(),
                        });
                        writer.end(Some(aborted));
                        return;
                    }
                    let partial_args = arg_stream.append(&chunk);
                    if let Some(AssistantContentBlock::ToolCall(cur)) =
                        partial.content.get_mut(index)
                    {
                        cur.arguments = partial_args;
                    }
                    writer.push(AssistantMessageEvent::ToolCallDelta {
                        content_index: index,
                        delta: chunk,
                        partial: partial.clone(),
                    });
                }

                if let Some(AssistantContentBlock::ToolCall(cur)) = partial.content.get_mut(index) {
                    *cur = tc.clone();
                }
                writer.push(AssistantMessageEvent::ToolCallEnd {
                    content_index: index,
                    tool_call: tc.clone(),
                    partial: partial.clone(),
                });
            }
        }
    }

    match message.stop_reason {
        StopReason::Error | StopReason::Aborted => {
            writer.push(AssistantMessageEvent::Error {
                reason: message.stop_reason,
                error: message.clone(),
            });
            writer.end(Some(message));
        }
        StopReason::Pending => {
            let mut err_msg = message;
            err_msg.stop_reason = StopReason::Error;
            err_msg.error_message = Some("Faux response ended without a stop reason".to_owned());
            writer.push(AssistantMessageEvent::Error {
                reason: StopReason::Error,
                error: err_msg.clone(),
            });
            writer.end(Some(err_msg));
        }
        reason => {
            writer.push(AssistantMessageEvent::Done {
                reason,
                message: message.clone(),
            });
            writer.end(Some(message));
        }
    }
}
