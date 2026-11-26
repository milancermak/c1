use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use rpi_foundation::JsonValue;
use serde_json::json;

use crate::api::constrained_sampling::create_grammar_tool_input_properties;
use crate::api::openai_prompt_cache::clamp_openai_prompt_cache_key;
use crate::api::openai_responses_shared::{
    ConvertResponsesMessagesOptions, ResponsesStreamState, ResponsesToolOptions,
    convert_responses_messages, convert_responses_tools, get_responses_tool_support,
};
use crate::api::shared::{
    ObservedStreamWriter, context_from_signal, current_unix_ms, initial_assistant_message,
    merge_header_layers, resolve_stream_request_auth, send_provider_request,
    set_header_case_insensitive,
};
use crate::api::simple_options::build_base_options;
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

const DEFAULT_CODEX_BASE_URL: &str = "https://chatgpt.com/backend-api";
const JWT_CLAIM_PATH: &str = "https://api.openai.com/auth";
const CODEX_TOOL_CALL_PROVIDERS: &[&str] = &["openai", "openai-codex", "opencode"];
const MIN_OUTPUT_TOKENS: u64 = 16;
const CONFIGURATION_UPDATE_REQUEST_EFFORT: &str = "medium";

pub fn resolve_codex_url(base_url: &str) -> String {
    let raw = if base_url.trim().is_empty() {
        DEFAULT_CODEX_BASE_URL
    } else {
        base_url.trim()
    };
    let normalized = raw.trim_end_matches('/');
    if normalized.ends_with("/codex/responses") {
        normalized.to_owned()
    } else if normalized.ends_with("/codex") {
        format!("{normalized}/responses")
    } else {
        format!("{normalized}/codex/responses")
    }
}

fn decode_jwt_segment(segment: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .or_else(|_| URL_SAFE.decode(segment))
        .or_else(|_| {
            let rem = segment.len() % 4;
            let padded = if rem == 0 {
                segment.to_owned()
            } else {
                format!("{segment}{}", "=".repeat(4 - rem))
            };
            URL_SAFE.decode(&padded).or_else(|_| STANDARD.decode(&padded))
        })
        .ok()
}

/// Extracts `chatgpt_account_id` from a ChatGPT/Codex OAuth JWT access token.
pub fn extract_codex_account_id(token: &str) -> Result<String, String> {
    let mut parts = token.split('.');
    let Some(_hdr) = parts.next() else {
        return Err("Failed to extract accountId from token".to_owned());
    };
    let Some(payload_seg) = parts.next() else {
        return Err("Failed to extract accountId from token".to_owned());
    };
    if parts.next().is_none() || parts.next().is_some() {
        return Err("Failed to extract accountId from token".to_owned());
    }
    let decoded = decode_jwt_segment(payload_seg)
        .ok_or_else(|| "Failed to extract accountId from token".to_owned())?;
    let payload: JsonValue = serde_json::from_slice(&decoded)
        .map_err(|_| "Failed to extract accountId from token".to_owned())?;
    let account_id = payload
        .get(JWT_CLAIM_PATH)
        .and_then(|c| c.get("chatgpt_account_id"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Failed to extract accountId from token".to_owned())?;
    Ok(account_id.to_owned())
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

fn resolve_reasoning_effort(model: &Model, effort: &str) -> Option<String> {
    if effort == "none" {
        return match model
            .thinking_level_map
            .as_ref()
            .and_then(|m| m.get(&ModelThinkingLevel::Off))
        {
            None => Some("none".to_owned()),
            Some(mapped) => mapped.clone(),
        };
    }
    if let Some(lvl) = parse_thinking_level(effort)
        && let Some(entry) = model.thinking_level_map.as_ref().and_then(|m| m.get(&lvl))
    {
        return entry.clone();
    }
    Some(effort.to_owned())
}

fn get_configuration_update_effort(model: &Model, options: &StreamOptions) -> Option<String> {
    if model
        .compat
        .as_ref()
        .and_then(|c| c.supports_mid_convo_effort)
        != Some(true)
    {
        return None;
    }
    let req_eff = options.reasoning_effort.as_deref()?;
    resolve_reasoning_effort(model, req_eff)
}

fn build_sse_headers(
    model: &Model,
    options: &StreamOptions,
    account_id: &str,
    token: &str,
    session_id: Option<&str>,
) -> BTreeMap<String, String> {
    let mut base = BTreeMap::new();
    base.insert("originator".to_owned(), "pi".to_owned());
    for (k, v) in get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref())
    {
        set_header_case_insensitive(&mut base, &k, &v);
    }

    let empty = BTreeMap::new();
    let model_hdrs = model.headers.as_ref().unwrap_or(&empty);
    let mut headers = merge_header_layers(&[&base, model_hdrs], options.headers.as_ref());

    set_header_case_insensitive(&mut headers, "Authorization", &format!("Bearer {token}"));
    set_header_case_insensitive(&mut headers, "chatgpt-account-id", account_id);
    set_header_case_insensitive(&mut headers, "OpenAI-Beta", "responses=experimental");
    set_header_case_insensitive(&mut headers, "accept", "text/event-stream");
    set_header_case_insensitive(&mut headers, "content-type", "application/json");
    if let Some(sid) = session_id {
        set_header_case_insensitive(&mut headers, "session-id", sid);
        set_header_case_insensitive(&mut headers, "x-client-request-id", sid);
    }
    headers
}

fn build_request_body(
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    cache_session_id: Option<&str>,
    grammar_props: &BTreeMap<String, String>,
    configuration_update_effort: Option<&str>,
) -> Result<JsonValue, String> {
    let c = model.compat.as_ref();
    let supports_strict = c.and_then(|x| x.supports_strict_mode).unwrap_or(true);
    let supports_grammar = c
        .and_then(|x| x.supports_openai_grammar_tools)
        .unwrap_or(false);
    let supports_mid_sys = c
        .and_then(|x| x.supports_mid_convo_system_messages)
        .unwrap_or(false);
    let supports_add_tools = c.and_then(|x| x.supports_additional_tools).unwrap_or(false);
    let supports_tool_search = c.and_then(|x| x.supports_tool_search).unwrap_or(false);
    let supports_max_out = c.and_then(|x| x.supports_max_output_tokens).unwrap_or(true);

    let tool_support =
        get_responses_tool_support(supports_mid_sys, supports_add_tools, supports_tool_search);
    let transcript_tools = resolve_transcript_tools(&context.messages, tool_support);
    let tool_opts = ResponsesToolOptions {
        default_strict: None,
        supports_strict_mode: supports_strict,
        supports_openai_grammar_tools: supports_grammar,
        tool_search_result: false,
    };

    let messages = convert_responses_messages(
        model,
        context,
        CODEX_TOOL_CALL_PROVIDERS,
        &ConvertResponsesMessagesOptions {
            grammar_tool_input_properties: grammar_props,
            supports_mid_convo_system_messages: supports_mid_sys,
            supports_additional_tools: supports_add_tools,
            supports_tool_search,
            tool_options: tool_opts,
            configuration_update_effort,
        },
    )?;

    let verbosity = options.text_verbosity.as_deref().unwrap_or("low");
    let tc_str = match options.tool_choice.unwrap_or(ToolChoice::Auto) {
        ToolChoice::Auto => "auto",
        ToolChoice::None => "none",
    };

    let mut body = serde_json::Map::new();
    body.insert("model".to_owned(), JsonValue::String(model.id.clone()));
    body.insert("store".to_owned(), JsonValue::Bool(false));
    body.insert("stream".to_owned(), JsonValue::Bool(true));
    body.insert("input".to_owned(), JsonValue::Array(messages));
    body.insert("text".to_owned(), json!({ "verbosity": verbosity }));
    body.insert(
        "include".to_owned(),
        json!(["reasoning.encrypted_content"]),
    );
    if let Some(sid) = cache_session_id {
        body.insert(
            "prompt_cache_key".to_owned(),
            JsonValue::String(sid.to_owned()),
        );
    }
    body.insert("tool_choice".to_owned(), JsonValue::String(tc_str.to_owned()));
    body.insert("parallel_tool_calls".to_owned(), JsonValue::Bool(true));

    if let Some(max_tok) = options.max_tokens
        && max_tok > 0
        && supports_max_out
    {
        body.insert(
            "max_output_tokens".to_owned(),
            JsonValue::from(max_tok.max(MIN_OUTPUT_TOKENS)),
        );
    }
    if let Some(temp) = options.temperature {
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

    if let Some(ref req_eff) = options.reasoning_effort {
        let effort_opt = if configuration_update_effort.is_none() {
            resolve_reasoning_effort(model, req_eff)
        } else {
            Some(CONFIGURATION_UPDATE_REQUEST_EFFORT.to_owned())
        };
        if let Some(eff) = effort_opt {
            let summary = options.reasoning_summary.as_deref().unwrap_or("auto");
            body.insert(
                "reasoning".to_owned(),
                json!({
                    "effort": eff,
                    "summary": summary,
                }),
            );
        }
    } else if model.reasoning {
        let off_explicitly_null = model
            .thinking_level_map
            .as_ref()
            .and_then(|m| m.get(&ModelThinkingLevel::Off))
            == Some(&None);
        if !off_explicitly_null {
            let off_val = model
                .thinking_level_map
                .as_ref()
                .and_then(|m| m.get(&ModelThinkingLevel::Off))
                .and_then(Clone::clone)
                .unwrap_or_else(|| "none".to_owned());
            body.insert("reasoning".to_owned(), json!({ "effort": off_val }));
        }
    }

    Ok(JsonValue::Object(body))
}

fn format_codex_error_body(status: Option<u16>, raw_body: Option<&str>, fallback: String) -> String {
    let Some(raw) = raw_body.filter(|s| !s.trim().is_empty()) else {
        return fallback;
    };
    if let Ok(parsed) = serde_json::from_str::<JsonValue>(raw)
        && let Some(err) = parsed.get("error").and_then(JsonValue::as_object)
    {
        let code = err
            .get("code")
            .or_else(|| err.get("type"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let lower_code = code.to_ascii_lowercase();
        let is_limit = lower_code.contains("usage_limit_reached")
            || lower_code.contains("usage_not_included")
            || lower_code.contains("rate_limit_exceeded")
            || status == Some(429);
        if is_limit {
            let plan = err
                .get("plan_type")
                .and_then(JsonValue::as_str)
                .map(|p| format!(" ({} plan)", p.to_ascii_lowercase()))
                .unwrap_or_default();
            let when = err
                .get("resets_at")
                .and_then(JsonValue::as_i64)
                .map(|ts| {
                    let diff_ms = (ts * 1000).saturating_sub(current_unix_ms()).max(0);
                    let mins = (diff_ms + 30_000) / 60_000;
                    format!(" Try again in ~{mins} min.")
                })
                .unwrap_or_default();
            return format!("You have hit your ChatGPT usage limit{plan}.{when}")
                .trim()
                .to_owned();
        }
        if let Some(msg) = err.get("message").and_then(JsonValue::as_str)
            && !msg.is_empty()
        {
            return msg.to_owned();
        }
    }
    fallback
}

/// ChatGPT Codex Responses SSE wire adapter (`Api::OpenAiCodexResponses` — `"openai-codex-responses"`).
#[derive(Clone)]
pub struct OpenAiCodexResponsesProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl OpenAiCodexResponsesProvider {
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
        let supports_mid = model
            .compat
            .as_ref()
            .and_then(|c| c.supports_mid_convo_system_messages)
            .unwrap_or(false);
        let normalized_context = resolve_transcript(&context, supports_mid);
        let (writer, outer_stream) = ObservedStreamWriter::channel(&model, &options, reasoning_hint);
        let transport = Arc::clone(&self.transport);
        let auth_ctx = self.auth_context.clone();

        tokio::spawn(async move {
            let mut output = initial_assistant_message(&model, Some(Api::OpenAiCodexResponses));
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

            let Some(token) = req_opts.api_key.as_deref().filter(|k| !k.is_empty()) else {
                output.stop_reason = StopReason::Error;
                output.error_message =
                    Some(format!("No API key for provider: {}", req_model.provider));
                writer.finish_error(output).await;
                return;
            };

            let account_id = match extract_codex_account_id(token) {
                Ok(id) => id,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let cfg_effort = get_configuration_update_effort(&req_model, &req_opts);
            if let Some(ref eff) = cfg_effort {
                output.provider_thinking_level = Some(eff.clone());
            }

            let supports_grammar = req_model
                .compat
                .as_ref()
                .and_then(|c| c.supports_openai_grammar_tools)
                .unwrap_or(false);
            let grammar_props = match create_grammar_tool_input_properties(
                &get_declared_tools(&normalized_context.messages),
                supports_grammar,
            ) {
                Ok(p) => p,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let cache_session_id = if req_opts.cache_retention == Some(CacheRetention::None) {
                None
            } else {
                req_opts.session_id.as_deref()
            };
            let codex_session_id = clamp_openai_prompt_cache_key(cache_session_id);

            let body = match build_request_body(
                &req_model,
                &normalized_context,
                &req_opts,
                codex_session_id.as_deref(),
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

            let headers = build_sse_headers(
                &req_model,
                &req_opts,
                &account_id,
                token,
                codex_session_id.as_deref(),
            );
            let url = resolve_codex_url(&req_model.base_url);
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
                    let formatted = format_codex_error_body(
                        err.status,
                        err.body.as_deref(),
                        err.format(None),
                    );
                    output.error_message = Some(formatted);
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
                true,
            );

            let outcome: Result<(), String> = async {
                while let Some(frame) = sse.next_event(&ctx).await.map_err(|e| e.to_string())? {
                    if frame.is_done() || frame.data.trim().is_empty() {
                        continue;
                    }
                    let ev = serde_json::from_str::<JsonValue>(&frame.data)
                        .map_err(|e| format!("Invalid Codex SSE JSON: {e}"))?;
                    state.handle_event(&ev, &req_model, &mut output, &writer)?;
                    if state.saw_terminal {
                        break;
                    }
                }
                state.validate_completion(&output, "Codex")?;
                if ctx.is_aborted() {
                    return Err("Request was aborted".to_owned());
                }
                if output.stop_reason == StopReason::Pending {
                    return Err("Codex stream ended without a stop reason".to_owned());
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
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                }
            }
        });

        outer_stream
    }
}

impl ApiProvider for OpenAiCodexResponsesProvider {
    fn api(&self) -> Api {
        Api::OpenAiCodexResponses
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
        if self.auth_context.is_none()
            && !options.stream.api_key.as_deref().is_some_and(|k| !k.is_empty())
        {
            let (writer, outer) =
                ObservedStreamWriter::channel(model, &options.stream, options.reasoning);
            let mut err_msg = initial_assistant_message(model, Some(Api::OpenAiCodexResponses));
            err_msg.stop_reason = StopReason::Error;
            err_msg.error_message = Some(format!("No API key for provider: {}", model.provider));
            tokio::spawn(async move {
                writer.finish_error(err_msg).await;
            });
            return outer;
        }

        let mut base = build_base_options(model, context, options, options.stream.api_key.as_deref());
        let clamped = options.reasoning.map_or(ModelThinkingLevel::Off, |r| {
            clamp_thinking_level(model, ModelThinkingLevel::from(r))
        });
        base.reasoning_effort = if clamped != ModelThinkingLevel::Off {
            Some(clamped.as_str().to_owned())
        } else if model.reasoning {
            Some("none".to_owned())
        } else {
            None
        };
        self.spawn_stream(model.clone(), context.clone(), base, options.reasoning)
    }
}
