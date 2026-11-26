use std::collections::BTreeMap;
use std::sync::Arc;

use rpi_foundation::JsonValue;
use serde_json::json;

use crate::api::constrained_sampling::create_grammar_tool_input_properties;
use crate::api::copilot_headers::{build_copilot_dynamic_headers, has_copilot_vision_input};
use crate::api::openai_prompt_cache::clamp_openai_prompt_cache_key;
use crate::api::openai_responses_shared::{
    ConvertResponsesMessagesOptions, ResponsesStreamState, ResponsesToolOptions,
    convert_responses_messages, convert_responses_tools, get_responses_tool_support,
};
use crate::api::shared::{
    ObservedStreamWriter, context_from_signal, has_non_empty_header, has_option_header,
    initial_assistant_message, is_openrouter_model, merge_header_layers, resolve_cache_retention,
    resolve_stream_request_auth, send_provider_request, set_header_case_insensitive,
};
use crate::api::simple_options::{build_base_options, resolve_sampling_params};
use crate::api::sse::SseParser;
use crate::api::transport::{HttpRequest, HttpTransport};
use crate::auth::AuthContext;
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::models::clamp_thinking_level;
use crate::types::{
    Api, ApiProvider, CacheRetention, Model, ModelThinkingLevel, SimpleStreamOptions, StopReason,
    StreamOptions, ThinkingLevel, ToolChoice, TranscriptContext,
};
use crate::utils::identity::get_identity_headers;
use crate::utils::transcript::{get_declared_tools, resolve_transcript, resolve_transcript_tools};

const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";
const OPENAI_TOOL_CALL_PROVIDERS: &[&str] = &["openai", "openai-codex", "opencode"];
const OPENAI_RESPONSES_MIN_OUTPUT_TOKENS: u64 = 16;
const CONFIGURATION_UPDATE_REQUEST_EFFORT: &str = "medium";
const CHATGPT_USAGE_URL: &str = "https://chatgpt.com/settings/usage";
const CHATGPT_WORKSPACE_LIMIT_HINT: &str = "You've reached your ChatGPT workspace's usage limit. Ask your workspace admin to increase it at admin.openai.com -> Workspace -> Usage limits.";

#[derive(Clone, Debug)]
struct ResolvedResponsesCompat {
    supports_mid_convo_system_messages: bool,
    session_affinity_format: String,
    prompt_cache_key_mode: String,
    supports_long_cache_retention: bool,
    supports_strict_mode: bool,
    supports_openai_grammar_tools: bool,
    supports_additional_tools: bool,
    supports_tool_search: bool,
    supports_explicit_prompt_cache_mode: bool,
    supports_max_output_tokens: bool,
    supports_mid_convo_effort: bool,
}

fn get_compat(model: &Model) -> ResolvedResponsesCompat {
    let default_affinity = if is_openrouter_model(model) {
        "openrouter"
    } else {
        "openai"
    };
    let c = model.compat.as_ref();
    ResolvedResponsesCompat {
        supports_mid_convo_system_messages: c
            .and_then(|x| x.supports_mid_convo_system_messages)
            .unwrap_or(false),
        session_affinity_format: c
            .and_then(|x| x.session_affinity_format.clone())
            .unwrap_or_else(|| default_affinity.to_owned()),
        prompt_cache_key_mode: c
            .and_then(|x| x.prompt_cache_key_mode.clone())
            .unwrap_or_else(|| "auto".to_owned()),
        supports_long_cache_retention: c
            .and_then(|x| x.supports_long_cache_retention)
            .unwrap_or(true),
        supports_strict_mode: c.and_then(|x| x.supports_strict_mode).unwrap_or(false),
        supports_openai_grammar_tools: c
            .and_then(|x| x.supports_openai_grammar_tools)
            .unwrap_or(false),
        supports_additional_tools: c.and_then(|x| x.supports_additional_tools).unwrap_or(false),
        supports_tool_search: c.and_then(|x| x.supports_tool_search).unwrap_or(false),
        supports_explicit_prompt_cache_mode: c
            .and_then(|x| x.supports_explicit_prompt_cache_mode)
            .unwrap_or(false),
        supports_max_output_tokens: c
            .and_then(|x| x.supports_max_output_tokens)
            .unwrap_or(true),
        supports_mid_convo_effort: c.and_then(|x| x.supports_mid_convo_effort).unwrap_or(false),
    }
}

fn is_chatgpt_sign_in(model: &Model, api_key: Option<&str>) -> bool {
    model.provider == "openai"
        && model.base_url.trim_end_matches('/') == "https://api.openai.com/v1"
        && api_key.is_some_and(|k| !k.is_empty() && !k.starts_with("sk-"))
}

fn parse_thinking_level(raw: &str) -> Option<ModelThinkingLevel> {
    match raw {
        "off" | "none" => Some(ModelThinkingLevel::Off),
        "minimal" => Some(ModelThinkingLevel::Minimal),
        "low" => Some(ModelThinkingLevel::Low),
        "medium" => Some(ModelThinkingLevel::Medium),
        "high" => Some(ModelThinkingLevel::High),
        "xhigh" => Some(ModelThinkingLevel::XHigh),
        "max" => Some(ModelThinkingLevel::Max),
        _ => None,
    }
}

fn map_level_effort(model: &Model, effort: &str) -> String {
    if let Some(lvl) = parse_thinking_level(effort)
        && let Some(Some(mapped)) = model.thinking_level_map.as_ref().and_then(|m| m.get(&lvl))
    {
        return mapped.clone();
    }
    effort.to_owned()
}

fn get_configuration_update_effort(
    model: &Model,
    options: &StreamOptions,
    compat: &ResolvedResponsesCompat,
) -> Option<String> {
    let req_eff = options.reasoning_effort.as_deref()?;
    if !compat.supports_mid_convo_effort || is_chatgpt_sign_in(model, options.api_key.as_deref()) {
        return None;
    }
    Some(map_level_effort(model, req_eff))
}

fn resolve_responses_url(base_url: &str) -> String {
    let base = if base_url.trim().is_empty() {
        DEFAULT_OPENAI_BASE_URL
    } else {
        base_url.trim()
    };
    let clean = base.trim_end_matches('/');
    if clean.ends_with("/responses") {
        clean.to_owned()
    } else if clean == "https://api.openai.com" {
        "https://api.openai.com/v1/responses".to_owned()
    } else {
        format!("{clean}/responses")
    }
}

fn build_headers(
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    compat: &ResolvedResponsesCompat,
    cache_session_id: Option<&str>,
) -> Result<BTreeMap<String, String>, String> {
    let mut base = get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref());
    set_header_case_insensitive(&mut base, "accept", "text/event-stream");

    if model.provider == "github-copilot" {
        let has_images = has_copilot_vision_input(&context.messages);
        for (k, v) in build_copilot_dynamic_headers(&context.messages, has_images) {
            set_header_case_insensitive(&mut base, &k, &v);
        }
    }

    if let Some(sid) = cache_session_id {
        if compat.session_affinity_format == "openrouter" {
            set_header_case_insensitive(&mut base, "x-session-id", sid);
        } else {
            if compat.session_affinity_format == "openai" {
                set_header_case_insensitive(&mut base, "session-id", sid);
            }
            set_header_case_insensitive(&mut base, "x-client-request-id", sid);
        }
    }

    if let Some(key) = options.api_key.as_deref().filter(|k| !k.is_empty()) {
        set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {key}"));
    }

    let empty = BTreeMap::new();
    let model_hdrs = model.headers.as_ref().unwrap_or(&empty);
    let merged = merge_header_layers(&[&base, model_hdrs], options.headers.as_ref());

    if !has_non_empty_header(&merged, "authorization")
        && !has_non_empty_header(&merged, "cf-aig-authorization")
    {
        return Err(format!("No API key for provider: {}", model.provider));
    }
    Ok(merged)
}

fn build_params(
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    compat: &ResolvedResponsesCompat,
    grammar_props: &BTreeMap<String, String>,
    configuration_update_effort: Option<&str>,
) -> Result<JsonValue, String> {
    let tool_support = get_responses_tool_support(
        compat.supports_mid_convo_system_messages,
        compat.supports_additional_tools,
        compat.supports_tool_search,
    );
    let transcript_tools = resolve_transcript_tools(&context.messages, tool_support);
    let tool_opts = ResponsesToolOptions {
        default_strict: Some(false),
        supports_strict_mode: compat.supports_strict_mode,
        supports_openai_grammar_tools: compat.supports_openai_grammar_tools,
        tool_search_result: false,
    };
    let input_items = convert_responses_messages(
        model,
        context,
        OPENAI_TOOL_CALL_PROVIDERS,
        &ConvertResponsesMessagesOptions {
            grammar_tool_input_properties: grammar_props,
            supports_mid_convo_system_messages: compat.supports_mid_convo_system_messages,
            supports_additional_tools: compat.supports_additional_tools,
            supports_tool_search: compat.supports_tool_search,
            tool_options: tool_opts,
            configuration_update_effort,
        },
    )?;

    let cache_retention = resolve_cache_retention(options.cache_retention, options.env.as_ref());
    let send_cache_key =
        cache_retention != CacheRetention::None && compat.prompt_cache_key_mode != "disabled";
    let omit_unsupported = is_chatgpt_sign_in(model, options.api_key.as_deref());

    let mut body = serde_json::Map::new();
    body.insert("model".to_owned(), JsonValue::String(model.id.clone()));
    body.insert("input".to_owned(), JsonValue::Array(input_items));
    body.insert("stream".to_owned(), JsonValue::Bool(true));
    body.insert("store".to_owned(), JsonValue::Bool(false));

    if send_cache_key
        && let Some(key) = clamp_openai_prompt_cache_key(options.session_id.as_deref())
    {
        body.insert("prompt_cache_key".to_owned(), JsonValue::String(key));
    }
    if !omit_unsupported {
        if cache_retention == CacheRetention::Long
            && compat.supports_long_cache_retention
            && !compat.supports_explicit_prompt_cache_mode
        {
            body.insert(
                "prompt_cache_retention".to_owned(),
                JsonValue::String("24h".to_owned()),
            );
        }
        if compat.supports_explicit_prompt_cache_mode {
            if cache_retention == CacheRetention::None {
                body.insert("prompt_cache_options".to_owned(), json!({ "mode": "explicit" }));
            } else if cache_retention == CacheRetention::Long && compat.supports_long_cache_retention
            {
                body.insert("prompt_cache_options".to_owned(), json!({ "ttl": "30m" }));
            }
        }
    }

    if let Some(max_tok) = options.max_tokens
        && max_tok > 0
        && compat.supports_max_output_tokens
        && !omit_unsupported
    {
        body.insert(
            "max_output_tokens".to_owned(),
            JsonValue::from(max_tok.max(OPENAI_RESPONSES_MIN_OUTPUT_TOKENS)),
        );
    }
    if let Some(temp) = options.temperature
        && !omit_unsupported
    {
        body.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(ref tier) = options.service_tier {
        body.insert("service_tier".to_owned(), JsonValue::String(tier.clone()));
    }
    if !transcript_tools.request_tools.is_empty() {
        body.insert(
            "tools".to_owned(),
            JsonValue::Array(convert_responses_tools(&transcript_tools.request_tools, tool_opts)?),
        );
    }
    if let Some(tc) = options.tool_choice {
        let s = match tc {
            ToolChoice::Auto => "auto",
            ToolChoice::None => "none",
        };
        body.insert("tool_choice".to_owned(), JsonValue::String(s.to_owned()));
    }

    let reasoning_effort = options
        .reasoning_effort
        .clone()
        .or_else(|| options.reasoning_summary.as_ref().map(|_| "medium".to_owned()));

    if model.reasoning {
        let off_explicitly_null = model
            .thinking_level_map
            .as_ref()
            .and_then(|m| m.get(&ModelThinkingLevel::Off))
            == Some(&None);

        if let Some(ref req_eff) = reasoning_effort {
            let mapped = options
                .reasoning_effort
                .as_deref()
                .map_or_else(|| req_eff.clone(), |e| map_level_effort(model, e));
            let effort = if configuration_update_effort.is_none() {
                mapped
            } else {
                CONFIGURATION_UPDATE_REQUEST_EFFORT.to_owned()
            };
            let summary = options.reasoning_summary.as_deref().unwrap_or("auto");
            body.insert(
                "reasoning".to_owned(),
                json!({
                    "effort": effort,
                    "summary": summary,
                }),
            );
            body.insert(
                "include".to_owned(),
                json!(["reasoning.encrypted_content"]),
            );
        } else if model.provider != "github-copilot" && !off_explicitly_null {
            let off_val = model
                .thinking_level_map
                .as_ref()
                .and_then(|m| m.get(&ModelThinkingLevel::Off))
                .and_then(Clone::clone)
                .unwrap_or_else(|| "none".to_owned());
            body.insert("reasoning".to_owned(), json!({ "effort": off_val }));
        }

        if model.provider == "xai" {
            body.insert(
                "include".to_owned(),
                json!(["reasoning.encrypted_content"]),
            );
        }
    }

    let level_for_sampling = reasoning_effort
        .as_deref()
        .and_then(parse_thinking_level)
        .unwrap_or(ModelThinkingLevel::Off);
    if let Some(sampling) = resolve_sampling_params(
        model,
        level_for_sampling,
        options.sampling_params.as_ref(),
    ) {
        for (k, v) in sampling {
            body.insert(k, v);
        }
    }

    Ok(JsonValue::Object(body))
}

fn enrich_chatgpt_limit_error(msg: String) -> String {
    if msg.contains("subscription_sharing_usage_limit_exceeded") {
        format!("{msg}\nCheck your ChatGPT usage: {CHATGPT_USAGE_URL}")
    } else if msg.contains("subscription_sharing_workplace_individual_usage_limit_exceeded") {
        format!("{msg}\n{CHATGPT_WORKSPACE_LIMIT_HINT}")
    } else {
        msg
    }
}

/// OpenAI Responses SSE wire adapter (`Api::OpenAiResponses` — `"openai-responses"`).
#[derive(Clone)]
pub struct OpenAiResponsesProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl OpenAiResponsesProvider {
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

    fn spawn_stream(
        &self,
        model: Model,
        context: TranscriptContext,
        options: StreamOptions,
        reasoning_hint: Option<ThinkingLevel>,
    ) -> AssistantMessageEventStream {
        let compat = get_compat(&model);
        let normalized_context =
            resolve_transcript(&context, compat.supports_mid_convo_system_messages);
        let (writer, outer_stream) = ObservedStreamWriter::channel(&model, &options, reasoning_hint);
        let transport = Arc::clone(&self.transport);
        let auth_ctx = self.auth_context.clone();

        tokio::spawn(async move {
            let mut output = initial_assistant_message(&model, None);
            let ctx = context_from_signal(options.signal.as_ref());

            let resolved = match resolve_stream_request_auth(&model, &options, auth_ctx.as_ref()).await {
                Ok(r) => r,
                Err(fail) => {
                    output.stop_reason = fail.stop_reason;
                    output.error_message = Some(fail.message);
                    writer.finish_error(output).await;
                    return;
                }
            };
            let req_model = resolved.model;
            let req_opts = resolved.options;
            let req_compat = get_compat(&req_model);

            let cfg_effort = get_configuration_update_effort(&req_model, &req_opts, &req_compat);
            if let Some(ref eff) = cfg_effort {
                output.provider_thinking_level = Some(eff.clone());
            }

            let cache_retention =
                resolve_cache_retention(req_opts.cache_retention, req_opts.env.as_ref());
            let cache_session_id = if cache_retention == CacheRetention::None {
                None
            } else {
                req_opts.session_id.as_deref()
            };

            let grammar_props = match create_grammar_tool_input_properties(
                &get_declared_tools(&normalized_context.messages),
                req_compat.supports_openai_grammar_tools,
            ) {
                Ok(p) => p,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let headers = match build_headers(
                &req_model,
                &normalized_context,
                &req_opts,
                &req_compat,
                cache_session_id,
            ) {
                Ok(h) => h,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let body = match build_params(
                &req_model,
                &normalized_context,
                &req_opts,
                &req_compat,
                &grammar_props,
                cfg_effort.as_deref(),
            ) {
                Ok(b) => b,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let url = resolve_responses_url(&req_model.base_url);
            let http_req = match HttpRequest::post_json(url, &body) {
                Ok(r) => r
                    .with_headers(headers)
                    .with_allowed_hosts(req_opts.allowed_hosts.clone().unwrap_or_default())
                    .with_timeout_ms(req_opts.timeout_ms),
                Err(e) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(e.to_string());
                    writer.finish_error(output).await;
                    return;
                }
            };

            let prefix = if req_model.provider == "openai" {
                "OpenAI API error".to_owned()
            } else {
                format!("{} API error", req_model.provider)
            };

            let response = match send_provider_request(
                transport.as_ref(),
                &http_req,
                &ctx,
                req_opts.max_retries,
                req_opts.max_retry_delay_ms,
                &[],
            )
            .await
            {
                Ok(r) => r,
                Err(err) => {
                    output.stop_reason = if err.aborted || ctx.is_aborted() {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(enrich_chatgpt_limit_error(err.format(Some(&prefix))));
                    writer.finish_error(output).await;
                    return;
                }
            };

            writer.push(AssistantMessageEvent::Start {
                partial: output.clone(),
            });

            let mut sse = SseParser::new(response.body).with_idle_timeout_ms(req_opts.timeout_ms);
            let mut state = ResponsesStreamState::new(
                &grammar_props,
                req_opts.service_tier.as_deref(),
                false,
            );

            let outcome: Result<(), String> = async {
                while let Some(frame) = sse.next_event(&ctx).await.map_err(|e| e.to_string())? {
                    if frame.is_done() || frame.data.trim().is_empty() {
                        continue;
                    }
                    let ev = serde_json::from_str::<JsonValue>(&frame.data)
                        .map_err(|e| format!("Invalid OpenAI Responses SSE JSON: {e}"))?;
                    state.handle_event(&ev, &req_model, &mut output, &writer)?;
                }
                state.validate_completion(&output, "OpenAI Responses")?;
                if ctx.is_aborted() {
                    return Err("Request was aborted".to_owned());
                }
                if output.stop_reason == StopReason::Pending {
                    return Err("OpenAI Responses stream ended without a stop reason".to_owned());
                }
                if matches!(output.stop_reason, StopReason::Aborted | StopReason::Error) {
                    return Err(output
                        .error_message
                        .clone()
                        .unwrap_or_else(|| "An unknown error occurred".to_owned()));
                }
                Ok(())
            }
            .await;

            match outcome {
                Ok(()) => writer.finish_done(output).await,
                Err(msg) => {
                    output.stop_reason = if ctx.is_aborted() {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(enrich_chatgpt_limit_error(msg));
                    writer.finish_error(output).await;
                }
            }
        });

        outer_stream
    }
}

impl ApiProvider for OpenAiResponsesProvider {
    fn api(&self) -> Api {
        Api::OpenAiResponses
    }

    fn stream(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &StreamOptions,
    ) -> AssistantMessageEventStream {
        self.spawn_stream(model.clone(), context.clone(), options.clone(), None)
    }

    fn stream_simple(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &SimpleStreamOptions,
    ) -> AssistantMessageEventStream {
        let has_auth_or_store = self.auth_context.is_some()
            || options.stream.api_key.as_deref().is_some_and(|k| !k.is_empty())
            || has_option_header(options.stream.headers.as_ref(), "authorization")
            || has_option_header(options.stream.headers.as_ref(), "cf-aig-authorization")
            || model
                .headers
                .as_ref()
                .is_some_and(|h| has_non_empty_header(h, "authorization"));

        if !has_auth_or_store {
            let (writer, outer) =
                ObservedStreamWriter::channel(model, &options.stream, options.reasoning);
            let mut err_msg = initial_assistant_message(model, None);
            err_msg.stop_reason = StopReason::Error;
            err_msg.error_message = Some(format!("No API key for provider: {}", model.provider));
            tokio::spawn(async move {
                writer.finish_error(err_msg).await;
            });
            return outer;
        }

        let mut base = build_base_options(model, context, options, options.stream.api_key.as_deref());
        let clamped = options
            .reasoning
            .map(|r| clamp_thinking_level(model, ModelThinkingLevel::from(r)));
        base.reasoning_effort = match clamped {
            None | Some(ModelThinkingLevel::Off) => None,
            Some(lvl) => Some(lvl.as_str().to_owned()),
        };
        self.spawn_stream(model.clone(), context.clone(), base, options.reasoning)
    }
}
