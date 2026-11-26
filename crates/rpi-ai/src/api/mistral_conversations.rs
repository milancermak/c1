//! Native Mistral Chat Completions (`mistral-conversations`) HTTP/SSE wire adapter.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use rpi_foundation::{JsonObject, JsonValue};
use serde_json::json;
use url::Url;

use crate::api::constrained_sampling::{
    get_json_schema_tool_parameters, resolve_json_schema_strict_sampling,
};
use crate::api::shared::{
    ObservedStreamWriter, context_from_signal, has_option_header, initial_assistant_message,
    merge_header_layers, resolve_cache_retention, resolve_stream_request_auth,
    send_provider_request, set_header_case_insensitive, short_hash,
};
use crate::api::simple_options::build_base_options;
use crate::api::sse::SseParser;
use crate::api::transport::{HttpRequest, HttpTransport};
use crate::auth::AuthContext;
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::models::{calculate_cost, clamp_thinking_level};
use crate::types::{
    Api, ApiProvider, AssistantContentBlock, AssistantMessage, CacheRetention, Message, Model,
    ModelInputModality, ModelThinkingLevel, SimpleStreamOptions, StopReason, StreamOptions,
    TextContent, ThinkingContent, ThinkingLevel, Tool, ToolCall, ToolChoice, TranscriptContext,
    UserContent, UserContentBlock,
};
use crate::utils::identity::get_identity_headers;
use crate::utils::sanitize_unicode::sanitize_surrogates;
use crate::utils::streaming_json::ToolCallArgumentsStream;
use crate::utils::text::{get_system_message_text, render_system_message_update};
use crate::utils::transcript::{get_current_tools, resolve_transcript, transform_messages};

const DEFAULT_MISTRAL_BASE_URL: &str = "https://api.mistral.ai";
const MISTRAL_TOOL_CALL_ID_LENGTH: usize = 9;

#[derive(Clone)]
pub struct MistralConversationsProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl MistralConversationsProvider {
    pub fn new(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport,
            auth_context: None,
        }
    }

    pub fn with_auth_context(mut self, auth_context: AuthContext) -> Self {
        self.auth_context = Some(auth_context);
        self
    }

    fn dispatch(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &StreamOptions,
        reasoning_effort: Option<String>,
        prompt_mode: Option<String>,
    ) -> AssistantMessageEventStream {
        let transport = Arc::clone(&self.transport);
        let auth_context = self.auth_context.clone();
        let model_owned = model.clone();
        let context_owned = context.clone();
        let options_owned = options.clone();
        let (writer, outer) = ObservedStreamWriter::channel(&model_owned, &options_owned, None);

        tokio::spawn(async move {
            run_mistral_stream(
                transport,
                auth_context,
                model_owned,
                context_owned,
                options_owned,
                reasoning_effort,
                prompt_mode,
                writer,
            )
            .await;
        });

        outer
    }
}

impl ApiProvider for MistralConversationsProvider {
    fn api(&self) -> Api {
        Api::MistralConversations
    }

    fn stream(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &StreamOptions,
    ) -> AssistantMessageEventStream {
        self.dispatch(model, context, options, None, None)
    }

    fn stream_simple(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &SimpleStreamOptions,
    ) -> AssistantMessageEventStream {
        let base = build_base_options(model, context, options, None);
        let active_level: Option<ThinkingLevel> = options.reasoning.and_then(|level| {
            clamp_thinking_level(model, ModelThinkingLevel::from(level)).into_thinking_level()
        });

        let (reasoning_effort, prompt_mode) = if model.reasoning {
            if let Some(ref effort_map) = model.thinking_level_map {
                let effort = match active_level {
                    Some(level) => effort_map
                        .get(&ModelThinkingLevel::from(level))
                        .and_then(|v| v.as_deref())
                        .map(str::to_owned)
                        .or_else(|| Some("high".to_owned())),
                    None => effort_map
                        .get(&ModelThinkingLevel::Off)
                        .and_then(|v| v.as_deref())
                        .map(str::to_owned),
                };
                (effort, None)
            } else if active_level.is_some() {
                (None, Some("reasoning".to_owned()))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        self.dispatch(model, context, &base, reasoning_effort, prompt_mode)
    }
}

/// Deterministic collision-free 9-character alphanumeric tool call ID normalizer required by Mistral.
struct MistralToolCallIdNormalizer {
    id_map: HashMap<String, String>,
    reverse_map: HashMap<String, String>,
}

impl MistralToolCallIdNormalizer {
    fn new() -> Self {
        Self {
            id_map: HashMap::new(),
            reverse_map: HashMap::new(),
        }
    }

    fn normalize(&mut self, id: &str) -> String {
        if let Some(existing) = self.id_map.get(id) {
            return existing.clone();
        }
        let mut attempt = 0usize;
        loop {
            let candidate = derive_mistral_tool_call_id(id, attempt);
            match self.reverse_map.get(&candidate) {
                None => {
                    self.id_map.insert(id.to_owned(), candidate.clone());
                    self.reverse_map.insert(candidate.clone(), id.to_owned());
                    return candidate;
                }
                Some(owner) if owner == id => return candidate,
                Some(_) => {
                    attempt += 1;
                }
            }
        }
    }
}

pub fn derive_mistral_tool_call_id(id: &str, attempt: usize) -> String {
    let normalized: String = id.chars().filter(char::is_ascii_alphanumeric).collect();
    if attempt == 0 && normalized.len() == MISTRAL_TOOL_CALL_ID_LENGTH {
        return normalized;
    }
    let seed_base = if normalized.is_empty() {
        id
    } else {
        normalized.as_str()
    };
    let seed = if attempt == 0 {
        seed_base.to_owned()
    } else {
        format!("{seed_base}:{attempt}")
    };
    let mut hashed: String = short_hash(&seed)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(MISTRAL_TOOL_CALL_ID_LENGTH)
        .collect();
    while hashed.len() < MISTRAL_TOOL_CALL_ID_LENGTH {
        hashed.push('0');
    }
    hashed
}

fn should_use_prompt_caching(options: &StreamOptions) -> bool {
    let retention = resolve_cache_retention(options.cache_retention, options.env.as_ref());
    retention != CacheRetention::None
        && options
            .session_id
            .as_deref()
            .is_some_and(|s| !s.is_empty())
}

fn resolve_mistral_url(base_url: &str) -> Result<String, String> {
    let raw = if base_url.trim().is_empty() {
        DEFAULT_MISTRAL_BASE_URL
    } else {
        base_url.trim()
    };
    let mut parsed =
        Url::parse(raw).map_err(|e| format!("Invalid Mistral base_url {raw:?}: {e}"))?;
    let trimmed_path = parsed.path().trim_end_matches('/');
    parsed.set_path(&format!("{trimmed_path}/"));
    parsed
        .join("v1/chat/completions")
        .map(|u| u.to_string())
        .map_err(|e| format!("Failed joining Mistral endpoint URL: {e}"))
}

fn build_mistral_headers(
    model: &Model,
    api_key: &str,
    options: &StreamOptions,
) -> BTreeMap<String, String> {
    let mut base = get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref());
    set_header_case_insensitive(&mut base, "accept", "text/event-stream");
    set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {api_key}"));
    set_header_case_insensitive(&mut base, "content-type", "application/json");

    let mut headers = if let Some(ref model_headers) = model.headers {
        merge_header_layers(&[&base, model_headers], options.headers.as_ref())
    } else {
        merge_header_layers(&[&base], options.headers.as_ref())
    };

    let has_explicit_affinity = model
        .headers
        .as_ref()
        .is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("x-affinity")))
        || has_option_header(options.headers.as_ref(), "x-affinity");

    if should_use_prompt_caching(options)
        && !has_explicit_affinity
        && let Some(ref session_id) = options.session_id
    {
        set_header_case_insensitive(&mut headers, "x-affinity", session_id);
    }

    headers
}

fn map_tool_choice(choice: &ToolChoice) -> JsonValue {
    match choice {
        ToolChoice::Auto => json!("auto"),
        ToolChoice::None => json!("none"),
    }
}

fn to_function_tools(
    tools: &[Tool],
    supports_strict_mode: bool,
) -> Result<Vec<JsonValue>, String> {
    let mut out = Vec::with_capacity(tools.len());
    for tool in tools {
        let strict = resolve_json_schema_strict_sampling(tool, supports_strict_mode, None)?;
        let params = get_json_schema_tool_parameters(tool, strict, None)?;
        out.push(json!({
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": params,
                "strict": strict.unwrap_or(false),
            }
        }));
    }
    Ok(out)
}

fn build_tool_result_text(
    text: &str,
    has_images: bool,
    supports_images: bool,
    is_error: bool,
) -> String {
    let trimmed = text.trim();
    let error_prefix = if is_error { "[tool error] " } else { "" };
    if !trimmed.is_empty() {
        let image_suffix = if has_images && !supports_images {
            "\n[tool image omitted: model does not support images]"
        } else {
            ""
        };
        return format!("{error_prefix}{trimmed}{image_suffix}");
    }
    if has_images {
        if supports_images {
            return if is_error {
                "[tool error] (see attached image)".to_owned()
            } else {
                "(see attached image)".to_owned()
            };
        }
        return if is_error {
            "[tool error] (image omitted: model does not support images)".to_owned()
        } else {
            "(image omitted: model does not support images)".to_owned()
        };
    }
    if is_error {
        "[tool error] (no tool output)".to_owned()
    } else {
        "(no tool output)".to_owned()
    }
}

fn to_chat_messages(messages: &[Message], supports_images: bool) -> Vec<JsonValue> {
    let mut out = Vec::new();
    for (idx, msg) in messages.iter().enumerate() {
        match msg {
            Message::System(sys) => {
                let text = if idx == 0 {
                    get_system_message_text(sys)
                } else {
                    render_system_message_update(sys)
                };
                if !text.is_empty() {
                    out.push(json!({
                        "role": "system",
                        "content": sanitize_surrogates(&text),
                    }));
                }
            }
            Message::Developer(dev) => {
                let text = crate::utils::text::system_content_text(&dev.content, "\n");
                if !text.is_empty() {
                    out.push(json!({
                        "role": "system",
                        "content": sanitize_surrogates(&text),
                    }));
                }
            }
            Message::User(user) => match &user.content {
                UserContent::Text(text) => {
                    out.push(json!({
                        "role": "user",
                        "content": sanitize_surrogates(text),
                    }));
                }
                UserContent::Blocks(blocks) => {
                    let had_images = blocks
                        .iter()
                        .any(|b| matches!(b, UserContentBlock::Image(_)));
                    let mut parts = Vec::new();
                    for block in blocks {
                        match block {
                            UserContentBlock::Text(t) => {
                                parts.push(json!({
                                    "type": "text",
                                    "text": sanitize_surrogates(&t.text),
                                }));
                            }
                            UserContentBlock::Image(img) if supports_images => {
                                parts.push(json!({
                                    "type": "image_url",
                                    "image_url": format!("data:{};base64,{}", img.mime_type, img.data),
                                }));
                            }
                            UserContentBlock::Image(_) => {}
                        }
                    }
                    if !parts.is_empty() {
                        out.push(json!({
                            "role": "user",
                            "content": parts,
                        }));
                    } else if had_images && !supports_images {
                        out.push(json!({
                            "role": "user",
                            "content": "(image omitted: model does not support images)",
                        }));
                    }
                }
            },
            Message::Assistant(asst) => {
                let mut content_parts = Vec::new();
                let mut tool_calls = Vec::new();
                for block in &asst.content {
                    match block {
                        AssistantContentBlock::Text(t) => {
                            if !t.text.trim().is_empty() {
                                content_parts.push(json!({
                                    "type": "text",
                                    "text": sanitize_surrogates(&t.text),
                                }));
                            }
                        }
                        AssistantContentBlock::Thinking(th) => {
                            if !th.thinking.trim().is_empty() {
                                content_parts.push(json!({
                                    "type": "thinking",
                                    "thinking": [{
                                        "type": "text",
                                        "text": sanitize_surrogates(&th.thinking),
                                    }],
                                }));
                            }
                        }
                        AssistantContentBlock::ToolCall(tc) => {
                            let args_str = serde_json::to_string(&tc.arguments)
                                .unwrap_or_else(|_| "{}".to_owned());
                            tool_calls.push(json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": args_str,
                                },
                                "index": 0,
                            }));
                        }
                    }
                }
                if !content_parts.is_empty() || !tool_calls.is_empty() {
                    let mut msg_obj = JsonObject::new();
                    msg_obj.insert("role".to_owned(), json!("assistant"));
                    msg_obj.insert("prefix".to_owned(), json!(false));
                    if !content_parts.is_empty() {
                        msg_obj.insert("content".to_owned(), JsonValue::Array(content_parts));
                    }
                    if !tool_calls.is_empty() {
                        msg_obj.insert("tool_calls".to_owned(), JsonValue::Array(tool_calls));
                    }
                    out.push(JsonValue::Object(msg_obj));
                }
            }
            Message::ToolResult(tr) => {
                let text_result = tr
                    .content
                    .iter()
                    .filter_map(|p| match p {
                        crate::types::ToolResultContentBlock::Text(t) => {
                            Some(sanitize_surrogates(&t.text))
                        }
                        crate::types::ToolResultContentBlock::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let has_images = tr
                    .content
                    .iter()
                    .any(|p| matches!(p, crate::types::ToolResultContentBlock::Image(_)));
                let tool_text =
                    build_tool_result_text(&text_result, has_images, supports_images, tr.is_error);
                let mut tool_content = vec![json!({ "type": "text", "text": tool_text })];
                if supports_images {
                    for p in &tr.content {
                        if let crate::types::ToolResultContentBlock::Image(img) = p {
                            tool_content.push(json!({
                                "type": "image_url",
                                "image_url": format!("data:{};base64,{}", img.mime_type, img.data),
                            }));
                        }
                    }
                }
                out.push(json!({
                    "role": "tool",
                    "tool_call_id": tr.tool_call_id,
                    "name": tr.tool_name,
                    "content": tool_content,
                }));
            }
            Message::ClassifierResult(_) => {}
        }
    }
    out
}

fn build_chat_payload(
    model: &Model,
    context: &TranscriptContext,
    messages: &[Message],
    options: &StreamOptions,
    reasoning_effort: Option<&str>,
    prompt_mode: Option<&str>,
) -> Result<JsonValue, String> {
    let supports_images = model.input.contains(&ModelInputModality::Image);
    let mut payload = JsonObject::new();
    payload.insert("model".to_owned(), json!(model.id));
    payload.insert("stream".to_owned(), json!(true));
    payload.insert(
        "messages".to_owned(),
        JsonValue::Array(to_chat_messages(messages, supports_images)),
    );

    let current_tools = get_current_tools(&context.messages);
    let supports_strict_mode = model
        .compat
        .as_ref()
        .and_then(|c| c.supports_strict_mode)
        .unwrap_or(false);
    if !current_tools.is_empty() {
        payload.insert(
            "tools".to_owned(),
            JsonValue::Array(to_function_tools(&current_tools, supports_strict_mode)?),
        );
    }
    if let Some(temp) = options.temperature {
        payload.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = options.max_tokens {
        payload.insert("max_tokens".to_owned(), json!(max_tokens));
    }
    if let Some(ref tool_choice) = options.tool_choice {
        payload.insert("tool_choice".to_owned(), map_tool_choice(tool_choice));
    }
    if let Some(mode) = prompt_mode {
        payload.insert("prompt_mode".to_owned(), json!(mode));
    }
    if let Some(effort) = reasoning_effort {
        payload.insert("reasoning_effort".to_owned(), json!(effort));
    }
    if should_use_prompt_caching(options)
        && let Some(ref session_id) = options.session_id
    {
        payload.insert("prompt_cache_key".to_owned(), json!(session_id));
    }
    Ok(JsonValue::Object(payload))
}

fn map_chat_stop_reason(reason: Option<&str>) -> (StopReason, Option<String>) {
    match reason {
        None | Some("stop") => (StopReason::Stop, None),
        Some("length" | "model_length") => (StopReason::Length, None),
        Some("tool_calls") => (StopReason::ToolUse, None),
        Some("error") => (
            StopReason::Error,
            Some("Provider stopped with: error (server error)".to_owned()),
        ),
        Some(other) => (
            StopReason::Error,
            Some(format!("Provider stopped with: {other}")),
        ),
    }
}

fn get_mistral_cached_prompt_tokens(usage: &JsonValue, prompt_tokens: u64) -> u64 {
    let raw = usage
        .pointer("/promptTokensDetails/cachedTokens")
        .or_else(|| usage.pointer("/prompt_tokens_details/cached_tokens"))
        .or_else(|| usage.pointer("/promptTokenDetails/cachedTokens"))
        .or_else(|| usage.pointer("/prompt_token_details/cached_tokens"))
        .or_else(|| usage.get("numCachedTokens"))
        .or_else(|| usage.get("num_cached_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    raw.min(prompt_tokens)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveBlockKind {
    Text,
    Thinking,
}

struct OpenToolCall {
    content_index: usize,
    arguments: ToolCallArgumentsStream,
}

fn finish_active_block(
    active: &mut Option<(ActiveBlockKind, usize)>,
    output: &AssistantMessage,
    writer: &ObservedStreamWriter,
) {
    let Some((kind, idx)) = active.take() else {
        return;
    };
    match (kind, output.content.get(idx)) {
        (ActiveBlockKind::Text, Some(AssistantContentBlock::Text(t))) => {
            writer.push(AssistantMessageEvent::TextEnd {
                content_index: idx,
                content: t.text.clone(),
                partial: output.clone(),
            });
        }
        (ActiveBlockKind::Thinking, Some(AssistantContentBlock::Thinking(th))) => {
            writer.push(AssistantMessageEvent::ThinkingEnd {
                content_index: idx,
                content: th.thinking.clone(),
                partial: output.clone(),
            });
        }
        _ => {}
    }
}

fn append_text_delta(
    text_delta: String,
    active_block: &mut Option<(ActiveBlockKind, usize)>,
    output: &mut AssistantMessage,
    writer: &ObservedStreamWriter,
) {
    if text_delta.is_empty() {
        return;
    }
    if active_block.map(|(k, _)| k) != Some(ActiveBlockKind::Text) {
        finish_active_block(active_block, output, writer);
        let idx = output.content.len();
        output.content.push(AssistantContentBlock::Text(TextContent {
            text: String::new(),
            text_signature: None,
        }));
        *active_block = Some((ActiveBlockKind::Text, idx));
        writer.push(AssistantMessageEvent::TextStart {
            content_index: idx,
            partial: output.clone(),
        });
    }
    if let Some((_, idx)) = *active_block
        && let Some(AssistantContentBlock::Text(t)) = output.content.get_mut(idx)
    {
        t.text.push_str(&text_delta);
        writer.push(AssistantMessageEvent::TextDelta {
            content_index: idx,
            delta: text_delta,
            partial: output.clone(),
        });
    }
}

fn append_thinking_delta(
    thinking_delta: String,
    active_block: &mut Option<(ActiveBlockKind, usize)>,
    output: &mut AssistantMessage,
    writer: &ObservedStreamWriter,
) {
    if thinking_delta.is_empty() {
        return;
    }
    if active_block.map(|(k, _)| k) != Some(ActiveBlockKind::Thinking) {
        finish_active_block(active_block, output, writer);
        let idx = output.content.len();
        output
            .content
            .push(AssistantContentBlock::Thinking(ThinkingContent {
                thinking: String::new(),
                thinking_signature: None,
                redacted: None,
            }));
        *active_block = Some((ActiveBlockKind::Thinking, idx));
        writer.push(AssistantMessageEvent::ThinkingStart {
            content_index: idx,
            partial: output.clone(),
        });
    }
    if let Some((_, idx)) = *active_block
        && let Some(AssistantContentBlock::Thinking(th)) = output.content.get_mut(idx)
    {
        th.thinking.push_str(&thinking_delta);
        writer.push(AssistantMessageEvent::ThinkingDelta {
            content_index: idx,
            delta: thinking_delta,
            partial: output.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mistral_stream(
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
    model: Model,
    context: TranscriptContext,
    options: StreamOptions,
    reasoning_effort: Option<String>,
    prompt_mode: Option<String>,
    writer: ObservedStreamWriter,
) {
    let mut output = initial_assistant_message(&model, None);
    let resolved = match resolve_stream_request_auth(&model, &options, auth_context.as_ref()).await
    {
        Ok(r) => r,
        Err(err) => {
            output.stop_reason = err.stop_reason;
            output.error_message = Some(err.message);
            writer.finish_error(output).await;
            return;
        }
    };

    let Some(api_key) = resolved
        .options
        .api_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        output.stop_reason = StopReason::Error;
        output.error_message = Some(format!("No API key for provider: {}", resolved.model.provider));
        writer.finish_error(output).await;
        return;
    };

    let supports_mid_convo = resolved
        .model
        .compat
        .as_ref()
        .and_then(|c| c.supports_mid_convo_system_messages)
        .unwrap_or(false);
    let normalized_context = resolve_transcript(&context, supports_mid_convo);

    let transformed_messages = {
        let id_normalizer = RefCell::new(MistralToolCallIdNormalizer::new());
        let norm_fn = |id: &str, _m: &Model, _a: &AssistantMessage| -> String {
            id_normalizer.borrow_mut().normalize(id)
        };
        transform_messages(&normalized_context.messages, &resolved.model, Some(&norm_fn))
    };

    let payload = match build_chat_payload(
        &resolved.model,
        &normalized_context,
        &transformed_messages,
        &resolved.options,
        reasoning_effort.as_deref(),
        prompt_mode.as_deref(),
    ) {
        Ok(p) => p,
        Err(err) => {
            output.stop_reason = StopReason::Error;
            output.error_message = Some(err);
            writer.finish_error(output).await;
            return;
        }
    };

    let url = match resolve_mistral_url(&resolved.model.base_url) {
        Ok(u) => u,
        Err(err) => {
            output.stop_reason = StopReason::Error;
            output.error_message = Some(err);
            writer.finish_error(output).await;
            return;
        }
    };

    let headers = build_mistral_headers(&resolved.model, &api_key, &resolved.options);
    let mut req = match HttpRequest::post_json(url, &payload) {
        Ok(r) => r.with_headers(headers),
        Err(err) => {
            output.stop_reason = StopReason::Error;
            output.error_message = Some(format!("Failed serializing Mistral payload: {err}"));
            writer.finish_error(output).await;
            return;
        }
    };
    if let Some(allowed_hosts) = resolved.options.allowed_hosts.clone() {
        req = req.with_allowed_hosts(allowed_hosts);
    }

    let ctx = context_from_signal(resolved.options.signal.as_ref());
    let response = match send_provider_request(
        transport.as_ref(),
        &req,
        &ctx,
        resolved.options.max_retries,
        resolved.options.max_retry_delay_ms,
        &[],
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            output.stop_reason = if err.aborted
                || resolved
                    .options
                    .signal
                    .as_ref()
                    .is_some_and(|s| s.is_aborted())
            {
                StopReason::Aborted
            } else {
                StopReason::Error
            };
            output.error_message = Some(err.format(None));
            writer.finish_error(output).await;
            return;
        }
    };

    writer.push(AssistantMessageEvent::Start {
        partial: output.clone(),
    });

    let mut parser = SseParser::new(response.body).with_idle_timeout_ms(resolved.options.timeout_ms);
    let mut active_block: Option<(ActiveBlockKind, usize)> = None;
    let mut tool_calls_by_key: BTreeMap<String, OpenToolCall> = BTreeMap::new();
    let mut saw_finish_reason = false;

    loop {
        match parser.next_event(&ctx).await {
            Ok(Some(ev)) => {
                let data = ev.data.trim();
                if data.is_empty() {
                    continue;
                }
                if data == "[DONE]" {
                    break;
                }
                let chunk: JsonValue = match serde_json::from_str(data) {
                    Ok(v) => v,
                    Err(err) => {
                        output.stop_reason = StopReason::Error;
                        output.error_message =
                            Some(format!("Invalid Mistral streaming JSON event: {err}"));
                        writer.finish_error(output).await;
                        return;
                    }
                };
                if output.response_id.is_none()
                    && let Some(id) = chunk
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                {
                    output.response_id = Some(id.to_owned());
                }

                if let Some(usage) = chunk.get("usage").filter(|u| u.is_object()) {
                    let prompt_tokens = usage
                        .get("prompt_tokens")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                    let cached_prompt_tokens =
                        get_mistral_cached_prompt_tokens(usage, prompt_tokens);
                    output.usage.input = prompt_tokens.saturating_sub(cached_prompt_tokens);
                    output.usage.output = usage
                        .get("completion_tokens")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                    output.usage.cache_read = cached_prompt_tokens;
                    output.usage.cache_write = 0;
                    output.usage.total_tokens = usage
                        .get("total_tokens")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or_else(|| {
                            output.usage.input
                                + output.usage.output
                                + output.usage.cache_read
                                + output.usage.cache_write
                        });
                    calculate_cost(&resolved.model, &mut output.usage);
                }

                let Some(choice) = chunk
                    .get("choices")
                    .and_then(JsonValue::as_array)
                    .and_then(|arr| arr.first())
                else {
                    continue;
                };

                if let Some(reason) = choice.get("finish_reason").and_then(JsonValue::as_str) {
                    saw_finish_reason = true;
                    output.raw_stop_reason = Some(reason.to_owned());
                    let (mapped, err_msg) = map_chat_stop_reason(Some(reason));
                    output.stop_reason = mapped;
                    if let Some(msg) = err_msg {
                        output.error_message = Some(msg);
                    }
                }

                let Some(delta) = choice.get("delta") else {
                    continue;
                };

                if let Some(content) = delta.get("content") {
                    match content {
                        JsonValue::String(s) => {
                            append_text_delta(
                                sanitize_surrogates(s),
                                &mut active_block,
                                &mut output,
                                &writer,
                            );
                        }
                        JsonValue::Array(items) => {
                            for item in items {
                                if let Some(s) = item.as_str() {
                                    append_text_delta(
                                        sanitize_surrogates(s),
                                        &mut active_block,
                                        &mut output,
                                        &writer,
                                    );
                                    continue;
                                }
                                let kind = item.get("type").and_then(JsonValue::as_str);
                                if kind == Some("thinking") {
                                    let raw_delta = item
                                        .get("thinking")
                                        .and_then(JsonValue::as_array)
                                        .map(|parts| {
                                            parts
                                                .iter()
                                                .filter_map(|p| {
                                                    p.get("text").and_then(JsonValue::as_str)
                                                })
                                                .collect::<String>()
                                        })
                                        .unwrap_or_default();
                                    append_thinking_delta(
                                        sanitize_surrogates(&raw_delta),
                                        &mut active_block,
                                        &mut output,
                                        &writer,
                                    );
                                } else if kind == Some("text") {
                                    let text_delta = sanitize_surrogates(
                                        item.get("text").and_then(JsonValue::as_str).unwrap_or(""),
                                    );
                                    append_text_delta(
                                        text_delta,
                                        &mut active_block,
                                        &mut output,
                                        &writer,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }

                if let Some(tool_calls) = delta.get("tool_calls").and_then(JsonValue::as_array) {
                    for tc in tool_calls {
                        finish_active_block(&mut active_block, &output, &writer);
                        let index_val = tc.get("index").and_then(JsonValue::as_u64);
                        let raw_id = tc
                            .get("id")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty() && *s != "null");
                        let call_id = match raw_id {
                            Some(id) => id.to_owned(),
                            None => derive_mistral_tool_call_id(
                                &format!("toolcall:{}", index_val.unwrap_or(0)),
                                0,
                            ),
                        };
                        let key = index_val
                            .map(|i| format!("idx:{i}"))
                            .unwrap_or_else(|| call_id.clone());
                        let fn_name = tc
                            .pointer("/function/name")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_owned();

                        if !tool_calls_by_key.contains_key(&key) {
                            let content_index = output.content.len();
                            output.content.push(AssistantContentBlock::ToolCall(ToolCall {
                                id: call_id,
                                name: fn_name,
                                arguments: JsonObject::new(),
                                thought_signature: None,
                                namespace: None,
                                arguments_error: None,
                            }));
                            tool_calls_by_key.insert(
                                key.clone(),
                                OpenToolCall {
                                    content_index,
                                    arguments: ToolCallArgumentsStream::new(),
                                },
                            );
                            writer.push(AssistantMessageEvent::ToolCallStart {
                                content_index,
                                partial: output.clone(),
                            });
                        }

                        let args_delta = match tc.pointer("/function/arguments") {
                            Some(JsonValue::String(s)) => s.clone(),
                            Some(other) if !other.is_null() => {
                                serde_json::to_string(other).unwrap_or_else(|_| "{}".to_owned())
                            }
                            _ => String::new(),
                        };

                        if let Some(open) = tool_calls_by_key.get_mut(&key) {
                            let parsed_partial = open.arguments.append(&args_delta);
                            if let Some(AssistantContentBlock::ToolCall(block)) =
                                output.content.get_mut(open.content_index)
                            {
                                block.arguments = parsed_partial;
                            }
                            writer.push(AssistantMessageEvent::ToolCallDelta {
                                content_index: open.content_index,
                                delta: args_delta,
                                partial: output.clone(),
                            });
                        }
                    }
                }
            }
            Ok(None) => break,
            Err(err) => {
                output.stop_reason = if resolved
                    .options
                    .signal
                    .as_ref()
                    .is_some_and(|s| s.is_aborted())
                {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                output.error_message = Some(format!("Mistral stream error: {err}"));
                writer.finish_error(output).await;
                return;
            }
        }
    }

    finish_active_block(&mut active_block, &output, &writer);
    for open in tool_calls_by_key.values_mut() {
        let finished = open.arguments.finish();
        if let Some(AssistantContentBlock::ToolCall(block)) =
            output.content.get_mut(open.content_index)
        {
            block.arguments = finished.arguments;
            block.arguments_error = finished.arguments_error;
            let tc_clone = block.clone();
            writer.push(AssistantMessageEvent::ToolCallEnd {
                content_index: open.content_index,
                tool_call: tc_clone,
                partial: output.clone(),
            });
        }
    }

    if resolved
        .options
        .signal
        .as_ref()
        .is_some_and(|s| s.is_aborted())
    {
        output.stop_reason = StopReason::Aborted;
        output.error_message = Some("Request was aborted".to_owned());
        writer.finish_error(output).await;
        return;
    }
    if !saw_finish_reason {
        output.stop_reason = StopReason::Error;
        output.error_message = Some("Mistral stream ended without a finish reason".to_owned());
        writer.finish_error(output).await;
        return;
    }
    if matches!(output.stop_reason, StopReason::Error | StopReason::Aborted) {
        writer.finish_error(output).await;
        return;
    }

    writer.finish_done(output).await;
}
