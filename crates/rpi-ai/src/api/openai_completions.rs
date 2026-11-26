use std::collections::BTreeMap;
use std::sync::Arc;

use rpi_foundation::{JsonObject, JsonValue};
use serde_json::json;

use crate::api::constrained_sampling::{
    GrammarInputBuffer, append_grammar_tool_input_json_delta, close_grammar_tool_input_json,
    create_grammar_tool_input_properties, get_grammar_tool_input, get_json_schema_tool_parameters,
    resolve_grammar_constrained_sampling, resolve_json_schema_strict_sampling,
};
use crate::api::copilot_headers::{build_copilot_dynamic_headers, has_copilot_vision_input};
use crate::api::openai_prompt_cache::clamp_openai_prompt_cache_key;
use crate::api::shared::{
    ObservedStreamWriter, apply_openrouter_reported_cost, context_from_signal,
    has_non_empty_header, has_option_header, initial_assistant_message, is_openrouter_model,
    merge_header_layers, resolve_cache_retention, resolve_stream_request_auth,
    send_provider_request, set_header_case_insensitive, short_hash,
};
use crate::api::simple_options::{
    build_base_options, clamp_thinking_budget_to_answer_room, resolve_sampling_params,
    thinking_budget_for_level,
};
use crate::api::sse::SseParser;
use crate::api::transport::{HttpRequest, HttpTransport};
use crate::auth::AuthContext;
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::models::{calculate_cost, clamp_thinking_level};
use crate::types::{
    Api, ApiProvider, AssistantContentBlock, AssistantMessage, CacheRetention, Message, Model,
    ModelInputModality, ModelThinkingLevel, SimpleStreamOptions, StopReason, StreamOptions,
    TextContent, ThinkingContent, ThinkingLevel, Tool, ToolCall, ToolChoice, TranscriptContext,
    Usage, UserContent, UserContentBlock,
};
use crate::utils::identity::get_identity_headers;
use crate::utils::sanitize_unicode::sanitize_surrogates;
use crate::utils::streaming_json::ToolCallArgumentsStream;
use crate::utils::text::{get_system_message_text, render_system_message_update};
use crate::utils::transcript::{
    TranscriptToolSupport, get_declared_tools, resolve_transcript, resolve_transcript_tools,
    transform_messages,
};

const DEFAULT_COMPLETIONS_BASE_URL: &str = "https://api.openai.com/v1";
const REASONING_FIELDS: &[&str] = &["reasoning_content", "reasoning", "reasoning_text"];

#[derive(Clone, Debug)]
struct ResolvedCompletionsCompat {
    supports_store: bool,
    supports_developer_role: bool,
    supports_reasoning_effort: bool,
    supports_usage_in_streaming: bool,
    supports_finish_reason: bool,
    max_tokens_field: String,
    requires_tool_result_name: bool,
    requires_assistant_after_tool_result: bool,
    requires_non_null_assistant_content: bool,
    requires_tools_with_tool_history: bool,
    requires_thinking_as_text: bool,
    requires_reasoning_content_on_assistant_messages: bool,
    thinking_format: String,
    open_router_routing: Option<JsonObject>,
    vercel_gateway_routing: Option<JsonObject>,
    chat_template_kwargs: Option<JsonObject>,
    chat_template_args: Option<JsonObject>,
    zai_tool_stream: bool,
    supports_thinking_token_budget: bool,
    thinking_token_budget_field: Option<String>,
    supports_strict_mode: bool,
    supports_openai_grammar_tools: bool,
    supports_mid_convo_system_messages: bool,
    supports_mid_convo_tool_additions: bool,
    cache_control_format: Option<String>,
    send_session_affinity_headers: bool,
    session_affinity_format: String,
    supports_long_cache_retention: bool,
    prompt_cache_key_mode: Option<String>,
    vllm_priority: Option<i64>,
}

fn detect_compat(model: &Model) -> ResolvedCompletionsCompat {
    let p = model.provider.as_str();
    let b = model.base_url.as_str();
    let lower_b = b.to_ascii_lowercase();

    let is_zai = p == "zai"
        || p == "zai-coding-cn"
        || b.contains("api.z.ai")
        || b.contains("open.bigmodel.cn");
    let is_together =
        p == "together" || b.contains("api.together.ai") || b.contains("api.together.xyz");
    let is_moonshot =
        p == "moonshotai" || p == "moonshotai-cn" || b.contains("api.moonshot.");
    let is_openrouter = p == "openrouter" || b.contains("openrouter.ai");
    let is_cf_workers = p == "cloudflare-workers-ai" || b.contains("api.cloudflare.com");
    let is_cf_gateway =
        p == "cloudflare-ai-gateway" || b.contains("gateway.ai.cloudflare.com");
    let is_nvidia = p == "nvidia" || b.contains("integrate.api.nvidia.com");
    let is_ant_ling = p == "ant-ling" || b.contains("api.ant-ling.com");
    let is_cerebras = p == "cerebras" || b.contains("cerebras.ai");
    let is_deepseek = p == "deepseek" || lower_b.contains("deepseek.com");
    let is_grok = p == "xai" || b.contains("api.x.ai");
    let is_openai = p == "openai" || b.contains("api.openai.com");

    let is_non_standard = is_nvidia
        || is_cerebras
        || is_grok
        || is_together
        || b.contains("chutes.ai")
        || is_deepseek
        || is_zai
        || is_moonshot
        || p == "opencode"
        || b.contains("opencode.ai")
        || is_cf_workers
        || is_cf_gateway
        || is_ant_ling;

    let use_max_tokens = b.contains("chutes.ai")
        || is_deepseek
        || is_moonshot
        || is_cf_gateway
        || is_together
        || is_nvidia
        || is_ant_ling
        || is_zai;

    let thinking_format = if is_deepseek {
        "deepseek"
    } else if is_zai {
        "zai"
    } else if is_together {
        "together"
    } else if is_ant_ling {
        "ant-ling"
    } else if is_openrouter {
        "openrouter"
    } else {
        "openai"
    };

    let cache_control_format =
        (p == "openrouter" && model.id.starts_with("anthropic/")).then(|| "anthropic".to_owned());

    ResolvedCompletionsCompat {
        supports_store: !is_non_standard,
        supports_developer_role: is_openai,
        supports_reasoning_effort: !is_grok
            && !is_zai
            && !is_moonshot
            && !is_together
            && !is_cf_gateway
            && !is_nvidia
            && !is_ant_ling,
        supports_usage_in_streaming: true,
        supports_finish_reason: true,
        max_tokens_field: if use_max_tokens {
            "max_tokens".to_owned()
        } else {
            "max_completion_tokens".to_owned()
        },
        requires_tool_result_name: false,
        requires_assistant_after_tool_result: false,
        requires_non_null_assistant_content: false,
        requires_tools_with_tool_history: false,
        requires_thinking_as_text: false,
        requires_reasoning_content_on_assistant_messages: is_deepseek,
        thinking_format: thinking_format.to_owned(),
        open_router_routing: None,
        vercel_gateway_routing: None,
        chat_template_kwargs: None,
        chat_template_args: None,
        zai_tool_stream: false,
        supports_thinking_token_budget: false,
        thinking_token_budget_field: None,
        supports_strict_mode: false,
        supports_openai_grammar_tools: false,
        supports_mid_convo_system_messages: false,
        supports_mid_convo_tool_additions: false,
        cache_control_format,
        send_session_affinity_headers: is_openrouter,
        session_affinity_format: if is_openrouter {
            "openrouter".to_owned()
        } else {
            "openai".to_owned()
        },
        supports_long_cache_retention: !(is_together
            || is_cf_workers
            || is_cf_gateway
            || is_nvidia
            || is_ant_ling),
        prompt_cache_key_mode: None,
        vllm_priority: None,
    }
}

fn get_compat(model: &Model) -> ResolvedCompletionsCompat {
    let mut d = detect_compat(model);
    let Some(c) = &model.compat else {
        return d;
    };
    if let Some(v) = c.supports_store {
        d.supports_store = v;
    }
    if let Some(v) = c.supports_developer_role {
        d.supports_developer_role = v;
    }
    if let Some(v) = c.supports_reasoning_effort {
        d.supports_reasoning_effort = v;
    }
    if let Some(v) = c.supports_usage_in_streaming {
        d.supports_usage_in_streaming = v;
    }
    if let Some(v) = c.supports_finish_reason {
        d.supports_finish_reason = v;
    }
    if let Some(ref v) = c.max_tokens_field {
        d.max_tokens_field = v.clone();
    }
    if let Some(v) = c.requires_tool_result_name {
        d.requires_tool_result_name = v;
    }
    if let Some(v) = c.requires_assistant_after_tool_result {
        d.requires_assistant_after_tool_result = v;
    }
    if let Some(v) = c.requires_non_null_assistant_content {
        d.requires_non_null_assistant_content = v;
    }
    if let Some(v) = c.requires_tools_with_tool_history {
        d.requires_tools_with_tool_history = v;
    }
    if let Some(v) = c.requires_thinking_as_text {
        d.requires_thinking_as_text = v;
    }
    if let Some(v) = c.requires_reasoning_content_on_assistant_messages {
        d.requires_reasoning_content_on_assistant_messages = v;
    }
    if let Some(ref v) = c.thinking_format {
        d.thinking_format = v.clone();
    }
    if let Some(ref v) = c.open_router_routing {
        d.open_router_routing = Some(v.clone());
    }
    if let Some(ref v) = c.vercel_gateway_routing {
        d.vercel_gateway_routing = Some(v.clone());
    }
    if let Some(ref v) = c.chat_template_kwargs {
        d.chat_template_kwargs = Some(v.clone());
    }
    if let Some(ref v) = c.chat_template_args {
        d.chat_template_args = Some(v.clone());
    }
    if let Some(v) = c.zai_tool_stream {
        d.zai_tool_stream = v;
    }
    if let Some(v) = c.supports_thinking_token_budget {
        d.supports_thinking_token_budget = v;
    }
    if let Some(ref v) = c.thinking_token_budget_field {
        d.thinking_token_budget_field = Some(v.clone());
    }
    if let Some(v) = c.supports_strict_mode {
        d.supports_strict_mode = v;
    }
    if let Some(v) = c.supports_openai_grammar_tools {
        d.supports_openai_grammar_tools = v;
    }
    if let Some(v) = c.supports_mid_convo_system_messages {
        d.supports_mid_convo_system_messages = v;
    }
    if let Some(v) = c.supports_mid_convo_tool_additions {
        d.supports_mid_convo_tool_additions = v;
    }
    if let Some(ref v) = c.cache_control_format {
        d.cache_control_format = Some(v.clone());
    }
    if let Some(v) = c.send_session_affinity_headers {
        d.send_session_affinity_headers = v;
    }
    if let Some(ref v) = c.session_affinity_format {
        d.session_affinity_format = v.clone();
    }
    if let Some(v) = c.supports_long_cache_retention {
        d.supports_long_cache_retention = v;
    }
    if let Some(ref v) = c.prompt_cache_key_mode {
        d.prompt_cache_key_mode = Some(v.clone());
    }
    if let Some(v) = c.vllm_priority {
        d.vllm_priority = Some(v);
    }
    d
}

fn resolve_completions_url(base_url: &str) -> String {
    let base = if base_url.trim().is_empty() {
        DEFAULT_COMPLETIONS_BASE_URL
    } else {
        base_url.trim()
    };
    let clean = base.trim_end_matches('/');
    if clean.ends_with("/chat/completions") {
        clean.to_owned()
    } else if clean == "https://api.openai.com" {
        "https://api.openai.com/v1/chat/completions".to_owned()
    } else {
        format!("{clean}/chat/completions")
    }
}

fn has_tool_history(messages: &[Message]) -> bool {
    messages.iter().any(|msg| match msg {
        Message::ToolResult(_) => true,
        Message::Assistant(a) => a
            .content
            .iter()
            .any(|b| matches!(b, AssistantContentBlock::ToolCall(_))),
        _ => false,
    })
}

fn is_openai_reasoning_detail(detail: &JsonValue) -> bool {
    let Some(obj) = detail.as_object() else {
        return false;
    };
    let id_ok = obj
        .get("id")
        .is_none_or(|v| v.is_null() || v.is_string());
    let fmt_ok = obj.get("format").is_none_or(JsonValue::is_string);
    let idx_ok = obj.get("index").is_none_or(JsonValue::is_number);
    if !id_ok || !fmt_ok || !idx_ok {
        return false;
    }
    match obj.get("type").and_then(JsonValue::as_str) {
        Some("reasoning.summary") => obj.get("summary").is_some_and(JsonValue::is_string),
        Some("reasoning.encrypted") => obj.get("data").is_some_and(JsonValue::is_string),
        Some("reasoning.text") => {
            obj.get("text").is_some_and(JsonValue::is_string)
                && obj
                    .get("signature")
                    .is_none_or(|v| v.is_null() || v.is_string())
        }
        _ => false,
    }
}

fn parse_openai_reasoning_details(sig: Option<&str>) -> Option<Vec<JsonValue>> {
    let raw = sig.filter(|s| !s.is_empty())?;
    let parsed = serde_json::from_str::<JsonValue>(raw).ok()?;
    let arr = parsed.as_array()?;
    if arr.is_empty() || !arr.iter().all(is_openai_reasoning_detail) {
        return None;
    }
    Some(arr.clone())
}

fn parse_legacy_encrypted_reasoning_detail(sig: Option<&str>) -> Option<JsonValue> {
    let raw = sig.filter(|s| !s.is_empty())?;
    let parsed = serde_json::from_str::<JsonValue>(raw).ok()?;
    if is_openai_reasoning_detail(&parsed)
        && parsed.get("type").and_then(JsonValue::as_str) == Some("reasoning.encrypted")
        && parsed
            .get("id")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty())
        && parsed
            .get("data")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.is_empty())
    {
        Some(parsed)
    } else {
        None
    }
}

fn append_openai_reasoning_detail(details: &mut Vec<JsonValue>, incoming: &JsonValue) {
    let Some(in_obj) = incoming.as_object() else {
        return;
    };
    let in_type = in_obj.get("type").and_then(JsonValue::as_str).unwrap_or("");
    if let Some(last) = details.last_mut().and_then(JsonValue::as_object_mut) {
        let last_type = last.get("type").and_then(JsonValue::as_str).unwrap_or("");
        if in_type == "reasoning.text" && last_type == "reasoning.text" {
            let add = in_obj.get("text").and_then(JsonValue::as_str).unwrap_or("");
            let next_text = format!(
                "{}{add}",
                last.get("text").and_then(JsonValue::as_str).unwrap_or("")
            );
            last.insert("text".to_owned(), JsonValue::String(next_text));
            if last
                .get("signature")
                .and_then(JsonValue::as_str)
                .is_none_or(str::is_empty)
                && let Some(sig) = in_obj.get("signature")
            {
                last.insert("signature".to_owned(), sig.clone());
            }
            fill_common_detail_fields(last, in_obj);
            return;
        }
        if in_type == "reasoning.summary" && last_type == "reasoning.summary" {
            let add = in_obj
                .get("summary")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let next_sum = format!(
                "{}{add}",
                last.get("summary").and_then(JsonValue::as_str).unwrap_or("")
            );
            last.insert("summary".to_owned(), JsonValue::String(next_sum));
            fill_common_detail_fields(last, in_obj);
            return;
        }
    }
    details.push(incoming.clone());
}

fn fill_common_detail_fields(
    target: &mut serde_json::Map<String, JsonValue>,
    source: &serde_json::Map<String, JsonValue>,
) {
    if target.get("id").is_none_or(JsonValue::is_null)
        && let Some(id) = source.get("id")
    {
        target.insert("id".to_owned(), id.clone());
    }
    if target
        .get("format")
        .and_then(JsonValue::as_str)
        .is_none_or(str::is_empty)
        && let Some(fmt) = source.get("format")
    {
        target.insert("format".to_owned(), fmt.clone());
    }
    if target.get("index").is_none_or(JsonValue::is_null)
        && let Some(idx) = source.get("index")
    {
        target.insert("index".to_owned(), idx.clone());
    }
}

fn convert_tools(tools: &[Tool], compat: &ResolvedCompletionsCompat) -> Result<Vec<JsonValue>, String> {
    let mut out = Vec::with_capacity(tools.len());
    for tool in tools {
        if let Some(grammar) =
            resolve_grammar_constrained_sampling(tool, compat.supports_openai_grammar_tools)?
        {
            out.push(json!({
                "type": "custom",
                "custom": {
                    "name": tool.name,
                    "description": tool.description,
                    "format": {
                        "type": "grammar",
                        "grammar": {
                            "syntax": grammar.format,
                            "definition": grammar.definition,
                        }
                    }
                }
            }));
            continue;
        }
        let strict = resolve_json_schema_strict_sampling(tool, compat.supports_strict_mode, None)?;
        let params = get_json_schema_tool_parameters(tool, strict, None)?;
        let mut fn_obj = serde_json::Map::new();
        fn_obj.insert("name".to_owned(), JsonValue::String(tool.name.clone()));
        fn_obj.insert(
            "description".to_owned(),
            JsonValue::String(tool.description.clone()),
        );
        fn_obj.insert("parameters".to_owned(), params);
        if compat.supports_strict_mode {
            fn_obj.insert(
                "strict".to_owned(),
                JsonValue::Bool(strict.unwrap_or(false)),
            );
        }
        out.push(json!({
            "type": "function",
            "function": fn_obj,
        }));
    }
    Ok(out)
}

fn sanitize_id_chars(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn convert_messages(
    model: &Model,
    context: &TranscriptContext,
    compat: &ResolvedCompletionsCompat,
    grammar_props: &BTreeMap<String, String>,
) -> Result<Vec<JsonValue>, String> {
    let normalized = resolve_transcript(context, compat.supports_mid_convo_system_messages);
    let norm_fn = |id: &str, _m: &Model, _a: &AssistantMessage| -> String {
        if let Some((call_raw, item_raw)) = id.split_once('|') {
            let call_id = sanitize_id_chars(call_raw);
            let item_id = sanitize_id_chars(item_raw);
            let combined = if item_id.is_empty() {
                call_id.clone()
            } else {
                format!("{call_id}_{item_id}")
            };
            if combined.len() <= 40 {
                return combined;
            }
            let hash: String = short_hash(id).chars().take(8).collect();
            let prefix_len = 40usize.saturating_sub(hash.len() + 1).max(1);
            let prefix: String = call_id.chars().take(prefix_len).collect();
            return format!("{prefix}_{hash}");
        }
        if model.provider == "openai" && id.len() > 40 {
            return id.chars().take(40).collect();
        }
        id.to_owned()
    };

    let transformed = transform_messages(&normalized.messages, model, Some(&norm_fn));
    let tool_support =
        if compat.supports_mid_convo_system_messages && compat.supports_mid_convo_tool_additions {
            TranscriptToolSupport::Additions
        } else {
            TranscriptToolSupport::None
        };
    let transcript_tools = resolve_transcript_tools(&normalized.messages, tool_support);
    let instruction_role = if model.reasoning && compat.supports_developer_role {
        "developer"
    } else {
        "system"
    };

    let mut params: Vec<JsonValue> = Vec::new();
    let mut last_role: Option<&str> = None;
    let mut system_index = 0usize;
    let mut idx = 0usize;

    while idx < transformed.len() {
        let msg = &transformed[idx];
        if compat.requires_assistant_after_tool_result
            && last_role == Some("toolResult")
            && matches!(msg, Message::User(_))
        {
            params.push(json!({
                "role": "assistant",
                "content": "I have processed the tool results.",
            }));
        }

        match msg {
            Message::System(sys) => {
                let added_tools = if system_index >= transcript_tools.folded_system_messages {
                    sys.tools_added.as_deref().unwrap_or(&[])
                } else {
                    &[]
                };
                system_index += 1;
                if !added_tools.is_empty() {
                    params.push(json!({
                        "role": "system",
                        "tools": convert_tools(added_tools, compat)?,
                    }));
                }
                let text = if idx == 0 {
                    get_system_message_text(sys)
                } else {
                    render_system_message_update(sys)
                };
                if !text.is_empty() {
                    params.push(json!({
                        "role": instruction_role,
                        "content": sanitize_surrogates(&text),
                    }));
                }
                last_role = Some("system");
            }
            Message::Developer(dev) => {
                let text = crate::utils::text::system_content_text(&dev.content, "\n");
                if !text.is_empty() {
                    params.push(json!({
                        "role": instruction_role,
                        "content": sanitize_surrogates(&text),
                    }));
                }
                last_role = Some("developer");
            }
            Message::User(user) => {
                match &user.content {
                    UserContent::Text(s) => {
                        params.push(json!({
                            "role": "user",
                            "content": sanitize_surrogates(s),
                        }));
                    }
                    UserContent::Blocks(items) => {
                        let content: Vec<JsonValue> = items
                            .iter()
                            .filter(|item| match item {
                                UserContentBlock::Text(t) => !t.text.is_empty(),
                                UserContentBlock::Image(_) => true,
                            })
                            .map(|item| match item {
                                UserContentBlock::Text(t) => json!({
                                    "type": "text",
                                    "text": sanitize_surrogates(&t.text),
                                }),
                                UserContentBlock::Image(img) => json!({
                                    "type": "image_url",
                                    "image_url": {
                                        "url": format!("data:{};base64,{}", img.mime_type, img.data),
                                    },
                                }),
                            })
                            .collect();
                        if content.is_empty() {
                            idx += 1;
                            continue;
                        }
                        params.push(json!({
                            "role": "user",
                            "content": content,
                        }));
                    }
                }
                last_role = Some("user");
            }
            Message::Assistant(asst) => {
                let mut asst_obj = serde_json::Map::new();
                asst_obj.insert(
                    "role".to_owned(),
                    JsonValue::String("assistant".to_owned()),
                );
                let default_content = if compat.requires_assistant_after_tool_result
                    || compat.requires_non_null_assistant_content
                {
                    JsonValue::String(String::new())
                } else {
                    JsonValue::Null
                };
                asst_obj.insert("content".to_owned(), default_content);

                let text_parts: Vec<JsonValue> = asst
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        AssistantContentBlock::Text(t) if !t.text.trim().is_empty() => Some(json!({
                            "type": "text",
                            "text": sanitize_surrogates(&t.text),
                        })),
                        _ => None,
                    })
                    .collect();
                let assistant_text: String = text_parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(JsonValue::as_str))
                    .collect();

                let thinking_blocks: Vec<&ThinkingContent> = asst
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        AssistantContentBlock::Thinking(th) => Some(th),
                        _ => None,
                    })
                    .collect();
                let tool_calls: Vec<&ToolCall> = asst
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        AssistantContentBlock::ToolCall(tc) => Some(tc),
                        _ => None,
                    })
                    .collect();

                let signed_details = thinking_blocks
                    .iter()
                    .find_map(|b| parse_openai_reasoning_details(b.thinking_signature.as_deref()));
                let legacy_details: Vec<JsonValue> = tool_calls
                    .iter()
                    .filter_map(|tc| {
                        parse_legacy_encrypted_reasoning_detail(tc.thought_signature.as_deref())
                    })
                    .collect();
                let preserved_details = signed_details
                    .or_else(|| (!legacy_details.is_empty()).then_some(legacy_details));

                let non_empty_thinking: Vec<&&ThinkingContent> = thinking_blocks
                    .iter()
                    .filter(|b| !b.thinking.trim().is_empty())
                    .collect();

                if !non_empty_thinking.is_empty() {
                    if compat.requires_thinking_as_text {
                        let thinking_text = non_empty_thinking
                            .iter()
                            .map(|b| sanitize_surrogates(&b.thinking))
                            .collect::<Vec<_>>()
                            .join("\n\n");
                        let mut combined = vec![json!({ "type": "text", "text": thinking_text })];
                        combined.extend(text_parts);
                        asst_obj.insert("content".to_owned(), JsonValue::Array(combined));
                    } else {
                        if !assistant_text.is_empty() {
                            asst_obj.insert(
                                "content".to_owned(),
                                JsonValue::String(assistant_text),
                            );
                        }
                        if preserved_details.is_none()
                            && let Some(first_th) = non_empty_thinking.first()
                        {
                            let mut sig = first_th
                                .thinking_signature
                                .as_deref()
                                .unwrap_or("");
                            if model.provider == "opencode-go" && sig == "reasoning" {
                                sig = "reasoning_content";
                            }
                            if REASONING_FIELDS.contains(&sig) {
                                let joined = non_empty_thinking
                                    .iter()
                                    .map(|b| b.thinking.as_str())
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                asst_obj.insert(sig.to_owned(), JsonValue::String(joined));
                            } else if compat.requires_reasoning_content_on_assistant_messages {
                                let joined = non_empty_thinking
                                    .iter()
                                    .map(|b| b.thinking.as_str())
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                asst_obj.insert(
                                    "reasoning_content".to_owned(),
                                    JsonValue::String(joined),
                                );
                            }
                        }
                    }
                } else if !assistant_text.is_empty() {
                    asst_obj.insert("content".to_owned(), JsonValue::String(assistant_text));
                }

                if !tool_calls.is_empty() {
                    let mut wire_calls = Vec::with_capacity(tool_calls.len());
                    for tc in &tool_calls {
                        if let Some(prop) = grammar_props.get(&tc.name) {
                            let inp = get_grammar_tool_input(&tc.name, &tc.arguments, prop)?;
                            wire_calls.push(json!({
                                "id": tc.id,
                                "type": "custom",
                                "custom": {
                                    "name": tc.name,
                                    "input": sanitize_surrogates(&inp),
                                }
                            }));
                        } else {
                            let args_str = serde_json::to_string(&tc.arguments)
                                .unwrap_or_else(|_| "{}".to_owned());
                            wire_calls.push(json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": args_str,
                                }
                            }));
                        }
                    }
                    asst_obj.insert("tool_calls".to_owned(), JsonValue::Array(wire_calls));
                }

                if let Some(details) = preserved_details {
                    asst_obj.insert("reasoning_details".to_owned(), JsonValue::Array(details));
                }
                if compat.requires_reasoning_content_on_assistant_messages
                    && model.reasoning
                    && !asst_obj.contains_key("reasoning_content")
                {
                    asst_obj.insert(
                        "reasoning_content".to_owned(),
                        JsonValue::String(String::new()),
                    );
                }

                let has_content = match asst_obj.get("content") {
                    Some(JsonValue::String(s)) => !s.is_empty(),
                    Some(JsonValue::Array(a)) => !a.is_empty(),
                    _ => false,
                };
                if !has_content && !asst_obj.contains_key("tool_calls") {
                    idx += 1;
                    continue;
                }
                params.push(JsonValue::Object(asst_obj));
                last_role = Some("assistant");
            }
            Message::ToolResult(_) => {
                let mut image_blocks: Vec<JsonValue> = Vec::new();
                let mut j = idx;
                while let Some(Message::ToolResult(tr)) = transformed.get(j) {
                    let text_res = tr
                        .content
                        .iter()
                        .filter_map(|b| match b {
                            UserContentBlock::Text(t) => Some(t.text.as_str()),
                            UserContentBlock::Image(_) => None,
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let has_images = tr
                        .content
                        .iter()
                        .any(|b| matches!(b, UserContentBlock::Image(_)));
                    let body_text = if !text_res.trim().is_empty() {
                        text_res.as_str()
                    } else if has_images {
                        "(see attached image)"
                    } else {
                        "(no tool output)"
                    };

                    let mut tr_obj = serde_json::Map::new();
                    tr_obj.insert("role".to_owned(), JsonValue::String("tool".to_owned()));
                    tr_obj.insert(
                        "content".to_owned(),
                        JsonValue::String(sanitize_surrogates(body_text)),
                    );
                    tr_obj.insert(
                        "tool_call_id".to_owned(),
                        JsonValue::String(tr.tool_call_id.clone()),
                    );
                    if compat.requires_tool_result_name && !tr.tool_name.is_empty() {
                        tr_obj.insert("name".to_owned(), JsonValue::String(tr.tool_name.clone()));
                    }
                    params.push(JsonValue::Object(tr_obj));

                    if has_images && model.input.contains(&ModelInputModality::Image) {
                        for b in &tr.content {
                            if let UserContentBlock::Image(img) = b {
                                image_blocks.push(json!({
                                    "type": "image_url",
                                    "image_url": {
                                        "url": format!("data:{};base64,{}", img.mime_type, img.data),
                                    }
                                }));
                            }
                        }
                    }
                    j += 1;
                }
                idx = j.saturating_sub(1);
                if !image_blocks.is_empty() {
                    if compat.requires_assistant_after_tool_result {
                        params.push(json!({
                            "role": "assistant",
                            "content": "I have processed the tool results.",
                        }));
                    }
                    let mut user_parts =
                        vec![json!({ "type": "text", "text": "Attached image(s) from tool result:" })];
                    user_parts.extend(image_blocks);
                    params.push(json!({
                        "role": "user",
                        "content": user_parts,
                    }));
                    last_role = Some("user");
                } else {
                    last_role = Some("toolResult");
                }
            }
            Message::ClassifierResult(_) => {}
        }
        idx += 1;
    }

    Ok(params)
}

fn add_cache_control_to_text_content(msg: &mut JsonValue, cache_control: &JsonValue) -> bool {
    let Some(obj) = msg.as_object_mut() else {
        return false;
    };
    match obj.get_mut("content") {
        Some(JsonValue::String(s)) => {
            if s.is_empty() {
                return false;
            }
            let text = s.clone();
            obj.insert(
                "content".to_owned(),
                json!([{
                    "type": "text",
                    "text": text,
                    "cache_control": cache_control,
                }]),
            );
            true
        }
        Some(JsonValue::Array(arr)) => {
            for part in arr.iter_mut().rev() {
                if let Some(p_obj) = part.as_object_mut()
                    && p_obj.get("type").and_then(JsonValue::as_str) == Some("text")
                {
                    p_obj.insert("cache_control".to_owned(), cache_control.clone());
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn apply_anthropic_cache_control(
    messages: &mut [JsonValue],
    tools: Option<&mut Vec<JsonValue>>,
    cache_control: &JsonValue,
) {
    for msg in messages.iter_mut() {
        let role = msg.get("role").and_then(JsonValue::as_str);
        if matches!(role, Some("system" | "developer")) {
            let _ = add_cache_control_to_text_content(msg, cache_control);
            break;
        }
    }
    if let Some(tool_list) = tools
        && let Some(last_tool) = tool_list.last_mut().and_then(JsonValue::as_object_mut)
    {
        last_tool.insert("cache_control".to_owned(), cache_control.clone());
    }
    for msg in messages.iter_mut().rev() {
        let role = msg.get("role").and_then(JsonValue::as_str);
        if matches!(role, Some("user" | "assistant" | "tool"))
            && add_cache_control_to_text_content(msg, cache_control)
        {
            break;
        }
    }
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

fn map_level_effort_opt(model: &Model, effort: &str) -> Option<String> {
    if let Some(lvl) = parse_thinking_level(effort)
        && let Some(entry) = model.thinking_level_map.as_ref().and_then(|m| m.get(&lvl))
    {
        return entry.clone();
    }
    Some(effort.to_owned())
}

fn build_chat_template_values(
    model: &Model,
    reasoning_effort: Option<&str>,
    values: &JsonObject,
    thinking_budget: Option<u64>,
) -> Option<JsonValue> {
    let mut resolved = serde_json::Map::new();
    for (k, v) in values {
        let Some(obj) = v.as_object() else {
            resolved.insert(k.clone(), v.clone());
            continue;
        };
        if reasoning_effort.is_none()
            && obj.get("omitWhenOff").and_then(JsonValue::as_bool) == Some(true)
        {
            continue;
        }
        match obj.get("$var").and_then(JsonValue::as_str) {
            Some("thinking.enabled") => {
                resolved.insert(k.clone(), JsonValue::Bool(reasoning_effort.is_some()));
            }
            Some("thinking.budget") => {
                if let Some(b) = thinking_budget {
                    resolved.insert(k.clone(), JsonValue::from(b));
                }
            }
            _ => {
                let mapped = match reasoning_effort {
                    Some(eff) => map_level_effort_opt(model, eff),
                    None => model
                        .thinking_level_map
                        .as_ref()
                        .and_then(|m| m.get(&ModelThinkingLevel::Off))
                        .and_then(Clone::clone),
                };
                if let Some(m) = mapped {
                    resolved.insert(k.clone(), JsonValue::String(m));
                }
            }
        }
    }
    (!resolved.is_empty()).then_some(JsonValue::Object(resolved))
}

fn build_params(
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    compat: &ResolvedCompletionsCompat,
    cache_retention: CacheRetention,
    grammar_props: &BTreeMap<String, String>,
) -> Result<JsonValue, String> {
    let tool_support =
        if compat.supports_mid_convo_system_messages && compat.supports_mid_convo_tool_additions {
            TranscriptToolSupport::Additions
        } else {
            TranscriptToolSupport::None
        };
    let transcript_tools = resolve_transcript_tools(&context.messages, tool_support);
    let mut messages = convert_messages(model, context, compat, grammar_props)?;

    let cache_control = if compat.cache_control_format.as_deref() == Some("anthropic")
        && cache_retention != CacheRetention::None
    {
        if cache_retention == CacheRetention::Long && compat.supports_long_cache_retention {
            Some(json!({ "type": "ephemeral", "ttl": "1h" }))
        } else {
            Some(json!({ "type": "ephemeral" }))
        }
    } else {
        None
    };

    let key_mode = compat.prompt_cache_key_mode.as_deref().unwrap_or("auto");
    let supports_cache_key = key_mode == "enabled"
        || (key_mode == "auto"
            && (model.base_url.contains("api.openai.com")
                || (cache_retention == CacheRetention::Long
                    && compat.supports_long_cache_retention)));

    let mut body = serde_json::Map::new();
    body.insert("model".to_owned(), JsonValue::String(model.id.clone()));
    body.insert("stream".to_owned(), JsonValue::Bool(true));

    if cache_retention != CacheRetention::None
        && supports_cache_key
        && let Some(key) = clamp_openai_prompt_cache_key(options.session_id.as_deref())
    {
        body.insert("prompt_cache_key".to_owned(), JsonValue::String(key));
    }
    if cache_retention == CacheRetention::Long && compat.supports_long_cache_retention {
        body.insert(
            "prompt_cache_retention".to_owned(),
            JsonValue::String("24h".to_owned()),
        );
    }
    if compat.supports_usage_in_streaming {
        body.insert("stream_options".to_owned(), json!({ "include_usage": true }));
    }
    if compat.supports_store {
        body.insert("store".to_owned(), JsonValue::Bool(false));
    }
    if let Some(max_tok) = options.max_tokens
        && max_tok > 0
    {
        if compat.max_tokens_field == "max_tokens" {
            body.insert("max_tokens".to_owned(), JsonValue::from(max_tok));
        } else {
            body.insert("max_completion_tokens".to_owned(), JsonValue::from(max_tok));
        }
    }
    if let Some(temp) = options.temperature {
        body.insert("temperature".to_owned(), json!(temp));
    }

    let mut wire_tools: Option<Vec<JsonValue>> = if !transcript_tools.request_tools.is_empty() {
        Some(convert_tools(&transcript_tools.request_tools, compat)?)
    } else if compat.requires_tools_with_tool_history && has_tool_history(&context.messages) {
        Some(Vec::new())
    } else {
        None
    };

    if let Some(ref cc) = cache_control {
        apply_anthropic_cache_control(&mut messages, wire_tools.as_mut(), cc);
    }
    body.insert("messages".to_owned(), JsonValue::Array(messages));

    if let Some(tools_arr) = wire_tools {
        let non_empty = !tools_arr.is_empty();
        body.insert("tools".to_owned(), JsonValue::Array(tools_arr));
        if non_empty && compat.zai_tool_stream {
            body.insert("tool_stream".to_owned(), JsonValue::Bool(true));
        }
    }
    if let Some(tc) = options.tool_choice {
        let s = match tc {
            ToolChoice::Auto => "auto",
            ToolChoice::None => "none",
        };
        body.insert("tool_choice".to_owned(), JsonValue::String(s.to_owned()));
    }
    if let Some(prio) = compat.vllm_priority {
        body.insert("priority".to_owned(), JsonValue::from(prio));
    }

    let req_effort = options.reasoning_effort.as_deref();
    let ceiling = options.max_tokens.unwrap_or(model.max_tokens);
    let clamped_budget = req_effort
        .and_then(parse_thinking_level)
        .and_then(ModelThinkingLevel::into_thinking_level)
        .filter(|_| model.reasoning)
        .and_then(|lvl| {
            let b = clamp_thinking_budget_to_answer_room(
                thinking_budget_for_level(lvl, options.thinking_budgets.as_ref()),
                ceiling,
            );
            (b > 0).then_some(b)
        });

    let off_explicitly_null = model
        .thinking_level_map
        .as_ref()
        .and_then(|m| m.get(&ModelThinkingLevel::Off))
        == Some(&None);
    let off_mapped = model
        .thinking_level_map
        .as_ref()
        .and_then(|m| m.get(&ModelThinkingLevel::Off))
        .and_then(Clone::clone);

    if model.reasoning {
        match compat.thinking_format.as_str() {
            "zai" => {
                if let Some(eff) = req_effort {
                    body.insert(
                        "thinking".to_owned(),
                        json!({ "type": "enabled", "clear_thinking": false }),
                    );
                    if compat.supports_reasoning_effort
                        && let Some(m) = map_level_effort_opt(model, eff)
                    {
                        body.insert("reasoning_effort".to_owned(), JsonValue::String(m));
                    }
                } else {
                    body.insert("thinking".to_owned(), json!({ "type": "disabled" }));
                }
            }
            "qwen" => {
                body.insert(
                    "enable_thinking".to_owned(),
                    JsonValue::Bool(req_effort.is_some()),
                );
                if let Some(eff) = req_effort
                    && compat.supports_reasoning_effort
                    && let Some(m) = map_level_effort_opt(model, eff)
                {
                    body.insert("reasoning_effort".to_owned(), JsonValue::String(m));
                }
            }
            "qwen-chat-template" => {
                body.insert(
                    "chat_template_kwargs".to_owned(),
                    json!({
                        "enable_thinking": req_effort.is_some(),
                        "preserve_thinking": true,
                    }),
                );
            }
            "chat-template" => {
                if let Some(ref kwargs) = compat.chat_template_kwargs
                    && let Some(val) =
                        build_chat_template_values(model, req_effort, kwargs, clamped_budget)
                {
                    body.insert("chat_template_kwargs".to_owned(), val);
                }
            }
            "baseten" => {
                if let Some(ref args) = compat.chat_template_args
                    && let Some(val) =
                        build_chat_template_values(model, req_effort, args, clamped_budget)
                {
                    body.insert("chat_template_args".to_owned(), val);
                }
                if compat.supports_reasoning_effort {
                    let eff_val = match req_effort {
                        Some(e) => map_level_effort_opt(model, e),
                        None => off_mapped.clone(),
                    };
                    if let Some(m) = eff_val {
                        body.insert("reasoning_effort".to_owned(), JsonValue::String(m));
                    }
                }
            }
            "deepseek" => {
                if let Some(eff) = req_effort {
                    body.insert("thinking".to_owned(), json!({ "type": "enabled" }));
                    if compat.supports_reasoning_effort
                        && let Some(m) = map_level_effort_opt(model, eff)
                    {
                        body.insert("reasoning_effort".to_owned(), JsonValue::String(m));
                    }
                } else if !off_explicitly_null {
                    body.insert("thinking".to_owned(), json!({ "type": "disabled" }));
                }
            }
            "openrouter" => {
                if let Some(eff) = req_effort {
                    let m = map_level_effort_opt(model, eff).unwrap_or_else(|| eff.to_owned());
                    body.insert("reasoning".to_owned(), json!({ "effort": m }));
                } else if !off_explicitly_null {
                    let m = off_mapped.clone().unwrap_or_else(|| "none".to_owned());
                    body.insert("reasoning".to_owned(), json!({ "effort": m }));
                }
            }
            "ant-ling" => {
                if let Some(eff) = req_effort
                    && let Some(Some(mapped)) = parse_thinking_level(eff).and_then(|l| {
                        model.thinking_level_map.as_ref().and_then(|m| m.get(&l))
                    })
                {
                    body.insert("reasoning".to_owned(), json!({ "effort": mapped }));
                }
            }
            "together" => {
                body.insert(
                    "reasoning".to_owned(),
                    json!({ "enabled": req_effort.is_some() }),
                );
                if let Some(eff) = req_effort
                    && compat.supports_reasoning_effort
                    && let Some(m) = map_level_effort_opt(model, eff)
                {
                    body.insert("reasoning_effort".to_owned(), JsonValue::String(m));
                }
            }
            "string-thinking" => {
                if let Some(eff) = req_effort {
                    let m = map_level_effort_opt(model, eff).unwrap_or_else(|| eff.to_owned());
                    body.insert("thinking".to_owned(), JsonValue::String(m));
                } else if !off_explicitly_null {
                    let m = off_mapped.clone().unwrap_or_else(|| "none".to_owned());
                    body.insert("thinking".to_owned(), JsonValue::String(m));
                }
            }
            _ => {
                if compat.supports_reasoning_effort {
                    if let Some(eff) = req_effort {
                        if let Some(m) = map_level_effort_opt(model, eff) {
                            body.insert("reasoning_effort".to_owned(), JsonValue::String(m));
                        }
                    } else if let Some(off_str) = off_mapped {
                        body.insert("reasoning_effort".to_owned(), JsonValue::String(off_str));
                    }
                }
            }
        }
    }

    let budget_field = compat
        .thinking_token_budget_field
        .clone()
        .or_else(|| compat.supports_thinking_token_budget.then(|| "thinking_token_budget".to_owned()));
    if let (Some(field), Some(budget)) = (budget_field, clamped_budget) {
        body.insert(field, JsonValue::from(budget));
    }

    if let Some(ref routing) = compat.open_router_routing
        && !routing.is_empty()
    {
        let map: serde_json::Map<String, JsonValue> =
            routing.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        body.insert("provider".to_owned(), JsonValue::Object(map));
    }
    if let Some(ref gw) = compat.vercel_gateway_routing {
        let mut gw_opts = serde_json::Map::new();
        if let Some(only) = gw.get("only") {
            gw_opts.insert("only".to_owned(), only.clone());
        }
        if let Some(order) = gw.get("order") {
            gw_opts.insert("order".to_owned(), order.clone());
        }
        if !gw_opts.is_empty() {
            body.insert(
                "providerOptions".to_owned(),
                json!({ "gateway": gw_opts }),
            );
        }
    }

    let samp_level = req_effort
        .and_then(parse_thinking_level)
        .unwrap_or(ModelThinkingLevel::Off);
    if let Some(sampling) =
        resolve_sampling_params(model, samp_level, options.sampling_params.as_ref())
    {
        for (k, v) in sampling {
            body.insert(k, v);
        }
    }

    Ok(JsonValue::Object(body))
}

fn build_headers(
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    compat: &ResolvedCompletionsCompat,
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
    if let Some(sid) = cache_session_id
        && compat.send_session_affinity_headers
    {
        if compat.session_affinity_format == "openrouter" {
            set_header_case_insensitive(&mut base, "x-session-id", sid);
        } else {
            if compat.session_affinity_format == "openai" {
                set_header_case_insensitive(&mut base, "session_id", sid);
            }
            set_header_case_insensitive(&mut base, "x-client-request-id", sid);
            set_header_case_insensitive(&mut base, "x-session-affinity", sid);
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

fn parse_chunk_usage(raw_usage: &JsonValue, model: &Model) -> Usage {
    let obj = raw_usage.as_object();
    let prompt_tokens = obj
        .and_then(|o| o.get("prompt_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let cache_read = obj
        .and_then(|o| o.get("prompt_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(JsonValue::as_u64)
        .or_else(|| {
            obj.and_then(|o| o.get("prompt_cache_hit_tokens"))
                .and_then(JsonValue::as_u64)
        })
        .or_else(|| {
            obj.and_then(|o| o.get("cached_tokens"))
                .and_then(JsonValue::as_u64)
        })
        .unwrap_or(0);
    let cache_write = obj
        .and_then(|o| o.get("prompt_tokens_details"))
        .and_then(|d| d.get("cache_write_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);

    let input = prompt_tokens
        .saturating_sub(cache_read)
        .saturating_sub(cache_write);
    let output = obj
        .and_then(|o| o.get("completion_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let reasoning = obj
        .and_then(|o| o.get("completion_tokens_details"))
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(JsonValue::as_u64)
        .or_else(|| {
            obj.and_then(|o| o.get("reasoning_tokens"))
                .and_then(JsonValue::as_u64)
        })
        .unwrap_or(0);

    let mut usage = Usage {
        input,
        output,
        cache_read,
        cache_write,
        cache_write_1h: None,
        reasoning: Some(reasoning),
        total_tokens: input
            .saturating_add(output)
            .saturating_add(cache_read)
            .saturating_add(cache_write),
        cost: Default::default(),
    };
    calculate_cost(model, &mut usage);
    if is_openrouter_model(model) {
        apply_openrouter_reported_cost(&mut usage, raw_usage);
    }
    usage
}

fn map_stop_reason(reason: &str) -> (StopReason, Option<String>) {
    match reason {
        "stop" | "end" => (StopReason::Stop, None),
        "length" => (StopReason::Length, None),
        "function_call" | "tool_calls" => (StopReason::ToolUse, None),
        "content_filter" => (
            StopReason::Error,
            Some("Provider finish_reason: content_filter".to_owned()),
        ),
        "network_error" => (
            StopReason::Error,
            Some("Provider finish_reason: network_error".to_owned()),
        ),
        other => (
            StopReason::Error,
            Some(format!("Provider finish_reason: {other}")),
        ),
    }
}

enum ToolCallInputState {
    Json(Box<ToolCallArgumentsStream>),
    Custom {
        property: String,
        buffer: GrammarInputBuffer,
    },
}

struct ActiveToolCallState {
    content_index: usize,
    stream_index: Option<u64>,
    input: ToolCallInputState,
}

/// OpenAI Chat Completions SSE wire adapter (`Api::OpenAiCompletions` — `"openai-completions"`).
#[derive(Clone)]
pub struct OpenAiCompletionsProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl OpenAiCompletionsProvider {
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

            let cache_retention =
                resolve_cache_retention(req_opts.cache_retention, req_opts.env.as_ref());
            let cache_session_id = if cache_retention == CacheRetention::None {
                None
            } else {
                req_opts.session_id.as_deref()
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
                cache_retention,
                &grammar_props,
            ) {
                Ok(b) => b,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let url = resolve_completions_url(&req_model.base_url);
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
                    output.error_message = Some(err.format(None));
                    writer.finish_error(output).await;
                    return;
                }
            };

            writer.push(AssistantMessageEvent::Start {
                partial: output.clone(),
            });

            let mut sse = SseParser::new(response.body).with_idle_timeout_ms(req_opts.timeout_ms);
            let mut text_block_idx: Option<usize> = None;
            let mut thinking_block_idx: Option<usize> = None;
            let mut streamed_reasoning_details: Option<Vec<JsonValue>> = None;
            let mut has_finish_reason = false;
            let mut tool_states: Vec<ActiveToolCallState> = Vec::new();
            let mut by_stream_index: BTreeMap<u64, usize> = BTreeMap::new();
            let mut by_tool_id: BTreeMap<String, usize> = BTreeMap::new();

            let stream_res: Result<(), String> = async {
                while let Some(frame) = sse.next_event(&ctx).await.map_err(|e| e.to_string())? {
                    if frame.is_done() || frame.data.trim().is_empty() {
                        continue;
                    }
                    let chunk = serde_json::from_str::<JsonValue>(&frame.data)
                        .map_err(|e| format!("Invalid Chat Completions SSE JSON: {e}"))?;
                    let Some(chunk_obj) = chunk.as_object() else {
                        continue;
                    };

                    if output.response_id.is_none()
                        && let Some(id) = chunk_obj
                            .get("id")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                    {
                        output.response_id = Some(id.to_owned());
                    }
                    if output.response_model.is_none()
                        && let Some(cm) = chunk_obj
                            .get("model")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty() && *s != req_model.id)
                    {
                        output.response_model = Some(cm.to_owned());
                    }
                    if let Some(u) = chunk_obj.get("usage").filter(|v| !v.is_null()) {
                        output.usage = parse_chunk_usage(u, &req_model);
                    }

                    let Some(choice) = chunk_obj
                        .get("choices")
                        .and_then(JsonValue::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(JsonValue::as_object)
                    else {
                        continue;
                    };

                    if chunk_obj.get("usage").is_none_or(JsonValue::is_null)
                        && let Some(cu) = choice.get("usage").filter(|v| !v.is_null())
                    {
                        output.usage = parse_chunk_usage(cu, &req_model);
                    }

                    if let Some(fr) = choice.get("finish_reason").and_then(JsonValue::as_str) {
                        output.raw_stop_reason = Some(fr.to_owned());
                        let (mapped, err_opt) = map_stop_reason(fr);
                        output.stop_reason = mapped;
                        if let Some(e) = err_opt {
                            output.error_message = Some(e);
                        }
                        has_finish_reason = true;
                    }

                    let Some(delta) = choice.get("delta").and_then(JsonValue::as_object) else {
                        continue;
                    };

                    let mut found_reasoning: Option<(&str, &str)> = None;
                    for field in REASONING_FIELDS {
                        if let Some(val) = delta
                            .get(*field)
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            found_reasoning = Some((*field, val));
                            break;
                        }
                    }

                    if let Some((field_name, piece)) = found_reasoning {
                        let sig = if req_model.provider == "opencode-go" && field_name == "reasoning"
                        {
                            "reasoning_content"
                        } else {
                            field_name
                        };
                        let c_idx = match thinking_block_idx {
                            Some(i) => i,
                            None => {
                                output.content.push(AssistantContentBlock::Thinking(
                                    ThinkingContent {
                                        thinking: String::new(),
                                        thinking_signature: Some(sig.to_owned()),
                                        redacted: None,
                                    },
                                ));
                                let i = output.content.len() - 1;
                                thinking_block_idx = Some(i);
                                writer.push(AssistantMessageEvent::ThinkingStart {
                                    content_index: i,
                                    partial: output.clone(),
                                });
                                i
                            }
                        };
                        if let Some(AssistantContentBlock::Thinking(th)) =
                            output.content.get_mut(c_idx)
                        {
                            th.thinking.push_str(piece);
                            writer.push(AssistantMessageEvent::ThinkingDelta {
                                content_index: c_idx,
                                delta: piece.to_owned(),
                                partial: output.clone(),
                            });
                        }
                    }

                    if let Some(details_arr) =
                        delta.get("reasoning_details").and_then(JsonValue::as_array)
                    {
                        for det in details_arr {
                            if !is_openai_reasoning_detail(det) {
                                continue;
                            }
                            if thinking_block_idx.is_none() {
                                output.content.push(AssistantContentBlock::Thinking(
                                    ThinkingContent {
                                        thinking: String::new(),
                                        thinking_signature: Some(String::new()),
                                        redacted: None,
                                    },
                                ));
                                let i = output.content.len() - 1;
                                thinking_block_idx = Some(i);
                                writer.push(AssistantMessageEvent::ThinkingStart {
                                    content_index: i,
                                    partial: output.clone(),
                                });
                            }
                            let list = streamed_reasoning_details.get_or_insert_with(Vec::new);
                            append_openai_reasoning_detail(list, det);
                        }
                    }

                    if let Some(content_piece) = delta
                        .get("content")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        let c_idx = match text_block_idx {
                            Some(i) => i,
                            None => {
                                output
                                    .content
                                    .push(AssistantContentBlock::Text(TextContent::new("")));
                                let i = output.content.len() - 1;
                                text_block_idx = Some(i);
                                writer.push(AssistantMessageEvent::TextStart {
                                    content_index: i,
                                    partial: output.clone(),
                                });
                                i
                            }
                        };
                        if let Some(AssistantContentBlock::Text(t)) = output.content.get_mut(c_idx)
                        {
                            t.text.push_str(content_piece);
                            writer.push(AssistantMessageEvent::TextDelta {
                                content_index: c_idx,
                                delta: content_piece.to_owned(),
                                partial: output.clone(),
                            });
                        }
                    }

                    if let Some(tc_arr) = delta.get("tool_calls").and_then(JsonValue::as_array) {
                        for tc_item in tc_arr {
                            let Some(tc_obj) = tc_item.as_object() else {
                                continue;
                            };
                            let stream_idx = tc_obj.get("index").and_then(JsonValue::as_u64);
                            let tc_id = tc_obj
                                .get("id")
                                .and_then(JsonValue::as_str)
                                .filter(|s| !s.is_empty());
                            let fn_obj = tc_obj.get("function").and_then(JsonValue::as_object);
                            let custom_obj = tc_obj.get("custom").and_then(JsonValue::as_object);
                            let name = fn_obj
                                .and_then(|f| f.get("name"))
                                .and_then(JsonValue::as_str)
                                .or_else(|| {
                                    custom_obj
                                        .and_then(|c| c.get("name"))
                                        .and_then(JsonValue::as_str)
                                })
                                .unwrap_or("");
                            let is_custom = custom_obj.is_some() && fn_obj.is_none();

                            let existing_state_idx = stream_idx
                                .and_then(|si| by_stream_index.get(&si).copied())
                                .or_else(|| tc_id.and_then(|id| by_tool_id.get(id).copied()));

                            let state_idx = match existing_state_idx {
                                Some(si) => si,
                                None => {
                                    let custom_prop = is_custom.then(|| {
                                        grammar_props
                                            .get(name)
                                            .cloned()
                                            .unwrap_or_else(|| "input".to_owned())
                                    });
                                    let mut initial_args = JsonObject::new();
                                    let input_state = match custom_prop {
                                        Some(prop) => {
                                            initial_args.insert(
                                                prop.clone(),
                                                JsonValue::String(String::new()),
                                            );
                                            ToolCallInputState::Custom {
                                                property: prop,
                                                buffer: GrammarInputBuffer::default(),
                                            }
                                        }
                                        None => ToolCallInputState::Json(Box::new(
                                            ToolCallArgumentsStream::new(),
                                        )),
                                    };
                                    output.content.push(AssistantContentBlock::ToolCall(ToolCall {
                                        id: tc_id.unwrap_or("").to_owned(),
                                        name: name.to_owned(),
                                        arguments: initial_args,
                                        thought_signature: None,
                                        namespace: None,
                                        arguments_error: None,
                                    }));
                                    let c_idx = output.content.len() - 1;
                                    let si = tool_states.len();
                                    tool_states.push(ActiveToolCallState {
                                        content_index: c_idx,
                                        stream_index: stream_idx,
                                        input: input_state,
                                    });
                                    if let Some(s_idx) = stream_idx {
                                        by_stream_index.insert(s_idx, si);
                                    }
                                    if let Some(id) = tc_id {
                                        by_tool_id.insert(id.to_owned(), si);
                                    }
                                    writer.push(AssistantMessageEvent::ToolCallStart {
                                        content_index: c_idx,
                                        partial: output.clone(),
                                    });
                                    si
                                }
                            };

                            let Some(state) = tool_states.get_mut(state_idx) else {
                                continue;
                            };
                            if let Some(s_idx) = stream_idx
                                && state.stream_index.is_none()
                            {
                                state.stream_index = Some(s_idx);
                                by_stream_index.insert(s_idx, state_idx);
                            }
                            let c_idx = state.content_index;

                            if let Some(AssistantContentBlock::ToolCall(tc)) =
                                output.content.get_mut(c_idx)
                            {
                                if tc.id.is_empty()
                                    && let Some(id) = tc_id
                                {
                                    tc.id = id.to_owned();
                                    by_tool_id.insert(id.to_owned(), state_idx);
                                }
                                if tc.name.is_empty() && !name.is_empty() {
                                    tc.name = name.to_owned();
                                }
                                if is_custom
                                    && matches!(state.input, ToolCallInputState::Json(_))
                                {
                                    let prop = grammar_props
                                        .get(&tc.name)
                                        .cloned()
                                        .unwrap_or_else(|| "input".to_owned());
                                    let mut a = JsonObject::new();
                                    a.insert(prop.clone(), JsonValue::String(String::new()));
                                    tc.arguments = a;
                                    state.input = ToolCallInputState::Custom {
                                        property: prop,
                                        buffer: GrammarInputBuffer::default(),
                                    };
                                }

                                let mut emitted_delta = String::new();
                                match &mut state.input {
                                    ToolCallInputState::Json(arg_stream) => {
                                        if let Some(args_piece) = fn_obj
                                            .and_then(|f| f.get("arguments"))
                                            .and_then(JsonValue::as_str)
                                            .filter(|s| !s.is_empty())
                                        {
                                            emitted_delta = args_piece.to_owned();
                                            tc.arguments = arg_stream.append(args_piece);
                                        }
                                    }
                                    ToolCallInputState::Custom { property, buffer } => {
                                        if let Some(in_piece) = custom_obj
                                            .and_then(|c| c.get("input"))
                                            .and_then(JsonValue::as_str)
                                            .filter(|s| !s.is_empty())
                                        {
                                            emitted_delta = append_grammar_tool_input_json_delta(
                                                buffer, property, in_piece,
                                            )?
                                            .unwrap_or_default();
                                            tc.arguments.insert(
                                                property.clone(),
                                                JsonValue::String(buffer.input.clone()),
                                            );
                                        }
                                    }
                                }
                                writer.push(AssistantMessageEvent::ToolCallDelta {
                                    content_index: c_idx,
                                    delta: emitted_delta,
                                    partial: output.clone(),
                                });
                            }
                        }
                    }
                }

                // Finalize blocks in exact content order.
                let mut tc_state_by_content: BTreeMap<usize, ToolCallInputState> = tool_states
                    .into_iter()
                    .map(|s| (s.content_index, s.input))
                    .collect();

                for idx in 0..output.content.len() {
                    let kind = match output.content.get(idx) {
                        Some(AssistantContentBlock::Text(_)) => 0,
                        Some(AssistantContentBlock::Thinking(_)) => 1,
                        Some(AssistantContentBlock::ToolCall(_)) => 2,
                        None => continue,
                    };
                    match kind {
                        0 => {
                            let content = match output.content.get(idx) {
                                Some(AssistantContentBlock::Text(t)) => t.text.clone(),
                                _ => String::new(),
                            };
                            writer.push(AssistantMessageEvent::TextEnd {
                                content_index: idx,
                                content,
                                partial: output.clone(),
                            });
                        }
                        1 => {
                            let content = if let Some(AssistantContentBlock::Thinking(th)) =
                                output.content.get_mut(idx)
                            {
                                if let Some(ref details) = streamed_reasoning_details {
                                    th.thinking_signature = Some(
                                        serde_json::to_string(details)
                                            .unwrap_or_else(|_| "[]".to_owned()),
                                    );
                                }
                                th.thinking.clone()
                            } else {
                                String::new()
                            };
                            writer.push(AssistantMessageEvent::ThinkingEnd {
                                content_index: idx,
                                content,
                                partial: output.clone(),
                            });
                        }
                        _ => {
                            if let Some(input_state) = tc_state_by_content.remove(&idx) {
                                match input_state {
                                    ToolCallInputState::Custom {
                                        property,
                                        mut buffer,
                                    } => {
                                        if let Some(delta) =
                                            close_grammar_tool_input_json(&mut buffer, &property, None)?
                                        {
                                            writer.push(AssistantMessageEvent::ToolCallDelta {
                                                content_index: idx,
                                                delta,
                                                partial: output.clone(),
                                            });
                                        }
                                    }
                                    ToolCallInputState::Json(arg_stream) => {
                                        let parsed = arg_stream.finish();
                                        if let Some(AssistantContentBlock::ToolCall(tc)) =
                                            output.content.get_mut(idx)
                                        {
                                            tc.arguments = parsed.arguments;
                                            tc.arguments_error = parsed.arguments_error;
                                        }
                                    }
                                }
                            }
                            if let Some(AssistantContentBlock::ToolCall(tc)) =
                                output.content.get(idx)
                            {
                                let call = tc.clone();
                                writer.push(AssistantMessageEvent::ToolCallEnd {
                                    content_index: idx,
                                    tool_call: call,
                                    partial: output.clone(),
                                });
                            }
                        }
                    }
                }

                if ctx.is_aborted() || output.stop_reason == StopReason::Aborted {
                    return Err("Request was aborted".to_owned());
                }
                if !has_finish_reason && !req_compat.supports_finish_reason {
                    output.stop_reason = if output
                        .content
                        .iter()
                        .any(|b| matches!(b, AssistantContentBlock::ToolCall(_)))
                    {
                        StopReason::ToolUse
                    } else {
                        StopReason::Stop
                    };
                }
                if output.stop_reason == StopReason::Error {
                    return Err(output
                        .error_message
                        .clone()
                        .unwrap_or_else(|| "Provider returned an error stop reason".to_owned()));
                }
                if (req_compat.supports_finish_reason && !has_finish_reason)
                    || output.stop_reason == StopReason::Pending
                {
                    return Err("Stream ended without finish_reason".to_owned());
                }
                Ok(())
            }
            .await;

            match stream_res {
                Ok(()) => writer.finish_done(output).await,
                Err(msg) => {
                    if let Some(ref details) = streamed_reasoning_details {
                        for block in &mut output.content {
                            if let AssistantContentBlock::Thinking(th) = block {
                                th.thinking_signature = Some(
                                    serde_json::to_string(details)
                                        .unwrap_or_else(|_| "[]".to_owned()),
                                );
                            }
                        }
                    }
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

impl ApiProvider for OpenAiCompletionsProvider {
    fn api(&self) -> Api {
        Api::OpenAiCompletions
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
        base.thinking_budgets = options.thinking_budgets.clone();
        self.spawn_stream(model.clone(), context.clone(), base, options.reasoning)
    }
}
