use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rpi_foundation::{JsonObject, JsonValue};
use serde_json::json;

use crate::api::constrained_sampling::{
    get_json_schema_tool_parameters, prefers_json_schema_strict_sampling,
    resolve_json_schema_strict_sampling,
};
use crate::api::copilot_headers::{build_copilot_dynamic_headers, has_copilot_vision_input};
use crate::api::shared::{
    ObservedStreamWriter, append_diagnostic, apply_openrouter_reported_cost, context_from_signal,
    has_non_empty_header, has_option_header, initial_assistant_message, is_openrouter_model,
    merge_header_layers, resolve_cache_retention, resolve_stream_request_auth,
    send_provider_request, set_header_case_insensitive,
};
use crate::api::simple_options::{
    adjust_max_tokens_for_thinking, build_base_options, clamp_max_tokens_to_context,
};
use crate::api::sse::SseParser;
use crate::api::strict_tool_limits::{
    has_exceeded_strict_tool_limits, is_strict_tool_limit_error_message,
    mark_strict_tool_limits_exceeded,
};
use crate::api::transport::{HttpRequest, HttpTransport};
use crate::auth::AuthContext;
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::models::calculate_cost;
use crate::types::{
    Api, ApiProvider, AssistantContentBlock, AssistantMessage, CacheRetention, ImageContent,
    Message, Model, ModelThinkingLevel, SimpleStreamOptions, StopReason, StreamOptions,
    TextContent, ThinkingContent, ThinkingLevel, Tool, ToolCall, ToolChoice, ToolResultContentBlock,
    ToolResultMessage, TranscriptContext, UserContent, UserContentBlock,
};
use crate::utils::identity::get_identity_headers;
use crate::utils::json_parse::parse_json_with_repair;
use crate::utils::sanitize_unicode::sanitize_surrogates;
use crate::utils::streaming_json::ToolCallArgumentsStream;
use crate::utils::text::{get_system_message_text, render_system_message_update};
use crate::utils::transcript::{
    get_current_tools, get_initial_system_message, resolve_transcript,
    split_error_tool_result_images, transform_messages,
};

const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";
const ANTHROPIC_VERSION: &str = "2023-06-01";
const CLAUDE_CODE_VERSION: &str = "2.1.322";

const FINE_GRAINED_TOOL_STREAMING_BETA: &str = "fine-grained-tool-streaming-2025-05-14";
const INTERLEAVED_THINKING_BETA: &str = "interleaved-thinking-2025-05-14";
const SERVER_SIDE_FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
const MID_CONVERSATION_OUTPUT_CONFIG_BETA: &str = "mid-conversation-output-config-2026-07-01";
const THINKING_BINDING_CONTROLS_BETA: &str = "thinking-binding-controls-2026-08-01";
const INLINE_TOOLS_BETA: &str = "inline-tools-2026-09-15";

const CLAUDE_CODE_TOOLS: &[&str] = &[
    "Read",
    "Write",
    "Edit",
    "Bash",
    "Grep",
    "Glob",
    "AskUserQuestion",
    "EnterPlanMode",
    "ExitPlanMode",
    "KillShell",
    "NotebookEdit",
    "Skill",
    "Task",
    "TaskOutput",
    "TodoWrite",
    "WebFetch",
    "WebSearch",
];

fn to_claude_code_name(name: &str) -> String {
    CLAUDE_CODE_TOOLS
        .iter()
        .find(|cand| cand.eq_ignore_ascii_case(name))
        .map_or_else(|| name.to_owned(), |c| (*c).to_owned())
}

fn from_claude_code_name(name: &str, tools: &[Tool]) -> String {
    if let Some(matched) = tools
        .iter()
        .find(|tool| tool.name.eq_ignore_ascii_case(name))
    {
        return matched.name.clone();
    }
    name.to_owned()
}

fn is_oauth_token(api_key: &str) -> bool {
    api_key.contains("sk-ant-oat")
}

#[derive(Clone, Debug)]
struct ResolvedAnthropicCompat {
    supports_eager_tool_input_streaming: bool,
    supports_long_cache_retention: bool,
    send_session_affinity_headers: bool,
    session_affinity_format: Option<String>,
    supports_cache_control_on_tools: bool,
    supports_temperature: bool,
    allow_empty_signature: bool,
    supports_strict_tools: bool,
    supports_mid_convo_system_messages: bool,
    supports_mid_convo_tool_changes: bool,
}

fn get_anthropic_compat(model: &Model) -> ResolvedAnthropicCompat {
    let is_openrouter = is_openrouter_model(model);
    let c = model.compat.as_ref();
    ResolvedAnthropicCompat {
        supports_eager_tool_input_streaming: c
            .and_then(|x| x.supports_eager_tool_input_streaming)
            .unwrap_or(true),
        supports_long_cache_retention: c
            .and_then(|x| x.supports_long_cache_retention)
            .unwrap_or(true),
        send_session_affinity_headers: c
            .and_then(|x| x.send_session_affinity_headers)
            .unwrap_or(is_openrouter),
        session_affinity_format: c
            .and_then(|x| x.session_affinity_format.clone())
            .or_else(|| is_openrouter.then(|| "openrouter".to_owned())),
        supports_cache_control_on_tools: c
            .and_then(|x| x.supports_cache_control_on_tools)
            .unwrap_or(true),
        supports_temperature: c.and_then(|x| x.supports_temperature).unwrap_or(true),
        allow_empty_signature: c.and_then(|x| x.allow_empty_signature).unwrap_or(false),
        supports_strict_tools: c.and_then(|x| x.supports_strict_tools).unwrap_or(false),
        supports_mid_convo_system_messages: c
            .and_then(|x| x.supports_mid_convo_system_messages)
            .unwrap_or(false),
        supports_mid_convo_tool_changes: c
            .and_then(|x| x.supports_mid_convo_tool_changes)
            .unwrap_or(false),
    }
}

fn get_cache_control(
    _model: &Model,
    compat: &ResolvedAnthropicCompat,
    cache_retention: Option<CacheRetention>,
    env: Option<&BTreeMap<String, String>>,
) -> (CacheRetention, Option<JsonValue>) {
    let retention = resolve_cache_retention(cache_retention, env);
    if retention == CacheRetention::None {
        return (retention, None);
    }
    if retention == CacheRetention::Long && compat.supports_long_cache_retention {
        (
            retention,
            Some(json!({ "type": "ephemeral", "ttl": "1h" })),
        )
    } else {
        (retention, Some(json!({ "type": "ephemeral" })))
    }
}

fn resolve_anthropic_url(base_url: &str) -> String {
    let base = if base_url.trim().is_empty() {
        DEFAULT_ANTHROPIC_BASE_URL
    } else {
        base_url.trim()
    };
    let clean = base.trim_end_matches('/');
    if clean.ends_with("/messages") {
        format!("{clean}?beta=true")
    } else if clean.ends_with("/v1") {
        format!("{clean}/messages?beta=true")
    } else {
        format!("{clean}/v1/messages?beta=true")
    }
}

fn normalize_tool_call_id(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

fn convert_image_block(image: &ImageContent) -> JsonValue {
    json!({
        "type": "image",
        "source": {
            "type": "base64",
            "media_type": image.mime_type,
            "data": image.data,
        }
    })
}

fn convert_content_blocks(content: &[ToolResultContentBlock]) -> JsonValue {
    let has_images = content
        .iter()
        .any(|c| matches!(c, UserContentBlock::Image(_)));
    if !has_images {
        let joined = content
            .iter()
            .filter_map(|c| match c {
                UserContentBlock::Text(t) => Some(t.text.as_str()),
                UserContentBlock::Image(_) => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        return JsonValue::String(sanitize_surrogates(&joined));
    }

    let mut blocks: Vec<JsonValue> = content
        .iter()
        .map(|b| match b {
            UserContentBlock::Text(t) => json!({
                "type": "text",
                "text": sanitize_surrogates(&t.text),
            }),
            UserContentBlock::Image(img) => convert_image_block(img),
        })
        .collect();

    let has_text = blocks
        .iter()
        .any(|b| b.get("type").and_then(JsonValue::as_str) == Some("text"));
    if !has_text {
        blocks.insert(
            0,
            json!({
                "type": "text",
                "text": "(see attached image)",
            }),
        );
    }
    JsonValue::Array(blocks)
}

fn convert_tool_result(msg: &ToolResultMessage, content: &[ToolResultContentBlock]) -> JsonValue {
    json!({
        "type": "tool_result",
        "tool_use_id": msg.tool_call_id,
        "content": convert_content_blocks(content),
        "is_error": msg.is_error,
    })
}

fn is_anthropic_strict_unsupported_keyword(key: &str, value: &JsonValue) -> bool {
    const UNSUPPORTED: &[&str] = &[
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "maxItems",
        "uniqueItems",
        "minContains",
        "maxContains",
        "minProperties",
        "maxProperties",
    ];
    const FORMATS: &[&str] = &[
        "date-time",
        "time",
        "date",
        "duration",
        "email",
        "hostname",
        "uri",
        "ipv4",
        "ipv6",
        "uuid",
    ];
    if UNSUPPORTED.contains(&key) {
        return true;
    }
    if key == "minItems" {
        return value.as_u64() != Some(0) && value.as_u64() != Some(1);
    }
    if key == "format" {
        return value
            .as_str()
            .is_none_or(|fmt| !FORMATS.contains(&fmt));
    }
    false
}

fn convert_tools(
    tools: &[Tool],
    is_oauth: bool,
    supports_eager_streaming: bool,
    supports_strict_tools: bool,
    cache_control: Option<&JsonValue>,
    disable_preferred_strict: bool,
) -> Result<(Vec<JsonValue>, bool), String> {
    let mut out = Vec::with_capacity(tools.len());
    let mut has_preferred_strict = false;

    for (idx, tool) in tools.iter().enumerate() {
        let strict = if disable_preferred_strict && prefers_json_schema_strict_sampling(tool) {
            None
        } else {
            resolve_json_schema_strict_sampling(
                tool,
                supports_strict_tools,
                Some(&is_anthropic_strict_unsupported_keyword),
            )?
        };
        if strict == Some(true) && prefers_json_schema_strict_sampling(tool) {
            has_preferred_strict = true;
        }

        let parameters = get_json_schema_tool_parameters(
            tool,
            strict,
            Some(&is_anthropic_strict_unsupported_keyword),
        )?;
        let schema_obj = parameters.as_object();

        let mut legacy = serde_json::Map::new();
        legacy.insert("type".to_owned(), JsonValue::String("object".to_owned()));
        legacy.insert(
            "properties".to_owned(),
            schema_obj
                .and_then(|o| o.get("properties"))
                .cloned()
                .unwrap_or_else(|| json!({})),
        );
        legacy.insert(
            "required".to_owned(),
            schema_obj
                .and_then(|o| o.get("required"))
                .cloned()
                .unwrap_or_else(|| json!([])),
        );
        if let Some(add_props) = schema_obj.and_then(|o| o.get("additionalProperties")) {
            legacy.insert("additionalProperties".to_owned(), add_props.clone());
        }
        if let Some(defs) = schema_obj.and_then(|o| o.get("$defs")) {
            legacy.insert("$defs".to_owned(), defs.clone());
        }
        if let Some(defs) = schema_obj.and_then(|o| o.get("definitions")) {
            legacy.insert("definitions".to_owned(), defs.clone());
        }

        let input_schema = if strict == Some(true) {
            let mut merged = schema_obj.cloned().unwrap_or_default();
            for (k, v) in legacy {
                merged.insert(k, v);
            }
            JsonValue::Object(merged)
        } else {
            JsonValue::Object(legacy)
        };

        let mut def = serde_json::Map::new();
        def.insert(
            "name".to_owned(),
            JsonValue::String(if is_oauth {
                to_claude_code_name(&tool.name)
            } else {
                tool.name.clone()
            }),
        );
        def.insert(
            "description".to_owned(),
            JsonValue::String(tool.description.clone()),
        );
        if supports_eager_streaming {
            def.insert("eager_input_streaming".to_owned(), JsonValue::Bool(true));
        }
        if strict == Some(true) {
            def.insert("strict".to_owned(), JsonValue::Bool(true));
        }
        def.insert("input_schema".to_owned(), input_schema);
        if idx + 1 == tools.len()
            && let Some(cc) = cache_control
        {
            def.insert("cache_control".to_owned(), cc.clone());
        }
        out.push(JsonValue::Object(def));
    }

    Ok((out, has_preferred_strict))
}

fn is_anthropic_effort(val: Option<&str>) -> bool {
    matches!(
        val,
        Some("low" | "medium" | "high" | "xhigh" | "max")
    )
}

struct ConvertedMessages {
    messages: Vec<JsonValue>,
    assistant_levels: BTreeMap<usize, String>,
}

type NativeToolConverter<'a> = dyn Fn(&[Tool]) -> Result<Vec<JsonValue>, String> + 'a;

fn convert_messages(
    transformed_messages: &[Message],
    is_oauth: bool,
    cache_control: Option<&JsonValue>,
    allow_empty_signature: bool,
    managed_provider: Option<&str>,
    native_tool_converter: Option<&NativeToolConverter<'_>>,
) -> Result<ConvertedMessages, String> {
    let mut params: Vec<JsonValue> = Vec::new();
    let mut assistant_levels: BTreeMap<usize, String> = BTreeMap::new();
    let mut pending_system_messages: Vec<JsonValue> = Vec::new();

    let mut idx = 0usize;
    while idx < transformed_messages.len() {
        match &transformed_messages[idx] {
            Message::System(sys) => {
                let text = render_system_message_update(sys);
                let mut blocks: Vec<JsonValue> = Vec::new();
                if !text.is_empty() {
                    blocks.push(json!({
                        "type": "text",
                        "text": sanitize_surrogates(&text),
                    }));
                }
                if let Some(conv_fn) = native_tool_converter {
                    let added = sys.tools_added.as_deref().unwrap_or(&[]);
                    let redefined: BTreeSet<&str> =
                        added.iter().map(|t| t.name.as_str()).collect();
                    for rem in sys.tools_removed.as_deref().unwrap_or(&[]) {
                        if redefined.contains(rem.name.as_str()) {
                            continue;
                        }
                        blocks.push(json!({
                            "type": "tool_removal",
                            "tool": {
                                "type": "tool_reference",
                                "name": if is_oauth { to_claude_code_name(&rem.name) } else { rem.name.clone() },
                            }
                        }));
                    }
                    for definition in conv_fn(added)? {
                        blocks.push(json!({
                            "type": "tool_addition",
                            "tool": {
                                "type": "tool_definition",
                                "definition": definition,
                            }
                        }));
                    }
                }
                if !blocks.is_empty() {
                    pending_system_messages.push(json!({
                        "role": "system",
                        "content": blocks,
                    }));
                }
            }
            Message::User(user) => match &user.content {
                UserContent::Text(text) => {
                    if !text.trim().is_empty() {
                        params.push(json!({
                            "role": "user",
                            "content": sanitize_surrogates(text),
                        }));
                    }
                }
                UserContent::Blocks(items) => {
                    let filtered: Vec<JsonValue> = items
                        .iter()
                        .filter_map(|item| match item {
                            UserContentBlock::Text(t) => {
                                (!t.text.trim().is_empty()).then(|| {
                                    json!({
                                        "type": "text",
                                        "text": sanitize_surrogates(&t.text),
                                    })
                                })
                            }
                            UserContentBlock::Image(img) => Some(convert_image_block(img)),
                        })
                        .collect();
                    if !filtered.is_empty() {
                        params.push(json!({
                            "role": "user",
                            "content": filtered,
                        }));
                    }
                }
            },
            Message::Assistant(asst) => {
                let mut blocks: Vec<JsonValue> = Vec::new();
                for block in &asst.content {
                    match block {
                        AssistantContentBlock::Text(t) => {
                            if !t.text.trim().is_empty() {
                                blocks.push(json!({
                                    "type": "text",
                                    "text": sanitize_surrogates(&t.text),
                                }));
                            }
                        }
                        AssistantContentBlock::Thinking(th) => {
                            if th.redacted == Some(true) {
                                blocks.push(json!({
                                    "type": "redacted_thinking",
                                    "data": th.thinking_signature,
                                }));
                                continue;
                            }
                            let sig = th.thinking_signature.as_deref().unwrap_or("");
                            let has_sig = !sig.trim().is_empty();
                            if th.thinking.trim().is_empty() && !has_sig {
                                continue;
                            }
                            if !has_sig {
                                if allow_empty_signature {
                                    blocks.push(json!({
                                        "type": "thinking",
                                        "thinking": sanitize_surrogates(&th.thinking),
                                        "signature": "",
                                    }));
                                } else {
                                    blocks.push(json!({
                                        "type": "text",
                                        "text": sanitize_surrogates(&th.thinking),
                                    }));
                                }
                            } else {
                                blocks.push(json!({
                                    "type": "thinking",
                                    "thinking": sanitize_surrogates(&th.thinking),
                                    "signature": sig,
                                }));
                            }
                        }
                        AssistantContentBlock::ToolCall(tc) => {
                            blocks.push(json!({
                                "type": "tool_use",
                                "id": tc.id,
                                "name": if is_oauth { to_claude_code_name(&tc.name) } else { tc.name.clone() },
                                "input": tc.arguments,
                            }));
                        }
                    }
                }
                if blocks.is_empty() {
                    idx += 1;
                    continue;
                }
                params.append(&mut pending_system_messages);
                let msg_index = params.len();
                params.push(json!({
                    "role": "assistant",
                    "content": blocks,
                }));
                if let Some(prov) = managed_provider
                    && asst.api == Api::AnthropicMessages
                    && asst.provider == prov
                    && is_anthropic_effort(asst.provider_thinking_level.as_deref())
                    && let Some(ref lvl) = asst.provider_thinking_level
                {
                    assistant_levels.insert(msg_index, lvl.clone());
                }
            }
            Message::ToolResult(_) => {
                let mut tool_results = Vec::new();
                let mut error_images = Vec::new();
                let mut j = idx;
                while let Some(Message::ToolResult(tr)) = transformed_messages.get(j) {
                    if let Some(split) = split_error_tool_result_images(tr) {
                        tool_results.push(convert_tool_result(tr, &split.content));
                        error_images.push(json!({
                            "type": "text",
                            "text": split.caption,
                        }));
                        for img in &split.images {
                            error_images.push(convert_image_block(img));
                        }
                    } else {
                        tool_results.push(convert_tool_result(tr, &tr.content));
                    }
                    j += 1;
                }
                idx = j.saturating_sub(1);
                tool_results.extend(error_images);
                params.push(json!({
                    "role": "user",
                    "content": tool_results,
                }));
            }
            Message::Developer(_) | Message::ClassifierResult(_) => {}
        }
        idx += 1;
    }

    params.append(&mut pending_system_messages);

    if let Some(cc) = cache_control
        && let Some(last_msg) = params.last_mut()
        && let Some(obj) = last_msg.as_object_mut()
        && matches!(obj.get("role").and_then(JsonValue::as_str), Some("user" | "system"))
    {
        match obj.get_mut("content") {
            Some(JsonValue::Array(arr)) => {
                if let Some(last_block) = arr.last_mut().and_then(JsonValue::as_object_mut)
                    && matches!(
                        last_block.get("type").and_then(JsonValue::as_str),
                        Some("text" | "image" | "tool_result" | "tool_addition" | "tool_removal")
                    )
                {
                    last_block.insert("cache_control".to_owned(), cc.clone());
                }
            }
            Some(JsonValue::String(s)) => {
                let text = s.clone();
                obj.insert(
                    "content".to_owned(),
                    json!([{
                        "type": "text",
                        "text": text,
                        "cache_control": cc,
                    }]),
                );
            }
            _ => {}
        }
    }

    Ok(ConvertedMessages {
        messages: params,
        assistant_levels,
    })
}

fn insert_thinking_level_messages(
    converted: ConvertedMessages,
    active_effort: &str,
) -> Vec<JsonValue> {
    let mut out = Vec::with_capacity(converted.messages.len() + converted.assistant_levels.len() + 1);
    for (idx, msg) in converted.messages.into_iter().enumerate() {
        if let Some(hist) = converted.assistant_levels.get(&idx) {
            out.push(json!({
                "role": "system",
                "content": [],
                "output_config": { "effort": hist },
            }));
        }
        out.push(msg);
    }
    out.push(json!({
        "role": "system",
        "content": [],
        "output_config": { "effort": active_effort },
    }));
    out
}

fn get_beta_features(
    model: &Model,
    compat: &ResolvedAnthropicCompat,
    context: &TranscriptContext,
    options: &StreamOptions,
    is_oauth: bool,
    native_tool_changes: bool,
) -> Vec<String> {
    let mut configured: Option<Option<&str>> = None;
    if let Some(model_hdrs) = &model.headers {
        for (k, v) in model_hdrs {
            if k.eq_ignore_ascii_case("anthropic-beta") {
                configured = Some(Some(v.as_str()));
            }
        }
    }
    if let Some(opt_hdrs) = &options.headers {
        for (k, v) in opt_hdrs {
            if k.eq_ignore_ascii_case("anthropic-beta") {
                configured = Some(v.as_deref());
            }
        }
    }

    if let Some(explicit) = configured {
        let Some(raw) = explicit else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        return raw
            .split(',')
            .map(str::trim)
            .filter(|f| !f.is_empty() && seen.insert((*f).to_owned()))
            .map(str::to_owned)
            .collect();
    }

    let mut features: Vec<&str> = Vec::new();
    if is_oauth {
        features.push("claude-code-20250219");
        features.push("oauth-2025-04-20");
    }
    if !get_current_tools(&context.messages).is_empty() && !compat.supports_eager_tool_input_streaming {
        features.push(FINE_GRAINED_TOOL_STREAMING_BETA);
    }
    let force_adaptive = model
        .compat
        .as_ref()
        .and_then(|c| c.force_adaptive_thinking)
        == Some(true);
    if model.reasoning
        && options.thinking_enabled == Some(true)
        && options.interleaved_thinking.unwrap_or(true)
        && !force_adaptive
    {
        features.push(INTERLEAVED_THINKING_BETA);
    }
    if model
        .compat
        .as_ref()
        .and_then(|c| c.allowed_fallback_models.as_ref())
        .is_some_and(|f| !f.is_empty())
    {
        features.push(SERVER_SIDE_FALLBACK_BETA);
    }
    if model
        .compat
        .as_ref()
        .and_then(|c| c.supports_mid_convo_effort)
        == Some(true)
    {
        features.push(MID_CONVERSATION_OUTPUT_CONFIG_BETA);
        features.push(THINKING_BINDING_CONTROLS_BETA);
    }
    if native_tool_changes {
        features.push(INLINE_TOOLS_BETA);
    }

    let mut seen = BTreeSet::new();
    features
        .into_iter()
        .filter(|f| seen.insert(*f))
        .map(str::to_owned)
        .collect()
}

struct BuiltAnthropicRequest {
    body: JsonValue,
    betas: Vec<String>,
    has_preferred_strict_tools: bool,
    provider_thinking_level: Option<String>,
}

fn build_params(
    model: &Model,
    context: &TranscriptContext,
    is_oauth: bool,
    options: &StreamOptions,
    disable_preferred_strict: bool,
) -> Result<BuiltAnthropicRequest, String> {
    let compat = get_anthropic_compat(model);
    let (_retention, cache_control) = get_cache_control(
        model,
        &compat,
        options.cache_retention,
        options.env.as_ref(),
    );

    let initial_sys = get_initial_system_message(&context.messages);
    let initial_sys_text = initial_sys
        .map(get_system_message_text)
        .unwrap_or_default();

    let norm_fn = |id: &str, _m: &Model, _a: &AssistantMessage| normalize_tool_call_id(id);
    let transformed = transform_messages(&context.messages, model, Some(&norm_fn));
    let conv_slice = if initial_sys.is_some() {
        transformed.get(1..).unwrap_or(&[])
    } else {
        transformed.as_slice()
    };

    let initial_tools = initial_sys
        .and_then(|s| s.tools_added.as_deref())
        .unwrap_or(&[]);
    let native_tool_changes = compat.supports_mid_convo_system_messages
        && compat.supports_mid_convo_tool_changes
        && !initial_tools.is_empty();

    let off_explicitly_null = model
        .thinking_level_map
        .as_ref()
        .and_then(|m| m.get(&ModelThinkingLevel::Off))
        == Some(&None);
    let thinking_disabled =
        model.reasoning && options.thinking_enabled == Some(false) && !off_explicitly_null;
    let effort_messages = model
        .compat
        .as_ref()
        .and_then(|c| c.supports_mid_convo_effort)
        == Some(true)
        && !thinking_disabled;

    let mut has_preferred_strict_tools = false;
    let inline_conv = |tools: &[Tool]| -> Result<Vec<JsonValue>, String> {
        let (defs, pref) = convert_tools(
            tools,
            is_oauth,
            compat.supports_eager_tool_input_streaming,
            compat.supports_strict_tools,
            None,
            disable_preferred_strict,
        )?;
        let _ = pref;
        Ok(defs)
    };

    let converted = convert_messages(
        conv_slice,
        is_oauth,
        cache_control.as_ref(),
        compat.allow_empty_signature,
        effort_messages.then_some(model.provider.as_str()),
        native_tool_changes.then_some(&inline_conv as &dyn Fn(&[Tool]) -> Result<Vec<JsonValue>, String>),
    )?;

    let active_effort = options
        .reasoning_effort
        .as_deref()
        .unwrap_or("high")
        .to_owned();
    let betas = get_beta_features(
        model,
        &compat,
        context,
        options,
        is_oauth,
        native_tool_changes,
    );

    let wire_messages = if effort_messages {
        insert_thinking_level_messages(converted, &active_effort)
    } else {
        converted.messages
    };

    let mut body = serde_json::Map::new();
    body.insert("model".to_owned(), JsonValue::String(model.id.clone()));
    body.insert("messages".to_owned(), JsonValue::Array(wire_messages));
    body.insert(
        "max_tokens".to_owned(),
        JsonValue::from(options.max_tokens.unwrap_or(model.max_tokens)),
    );
    body.insert("stream".to_owned(), JsonValue::Bool(true));

    if is_oauth {
        let mut sys_blocks = Vec::new();
        let mut cc_ident = serde_json::Map::new();
        cc_ident.insert("type".to_owned(), JsonValue::String("text".to_owned()));
        cc_ident.insert(
            "text".to_owned(),
            JsonValue::String("You are Claude Code, Anthropic's official CLI for Claude.".to_owned()),
        );
        if let Some(ref cc) = cache_control {
            cc_ident.insert("cache_control".to_owned(), cc.clone());
        }
        sys_blocks.push(JsonValue::Object(cc_ident));
        if !initial_sys_text.is_empty() {
            let mut blk = serde_json::Map::new();
            blk.insert("type".to_owned(), JsonValue::String("text".to_owned()));
            blk.insert(
                "text".to_owned(),
                JsonValue::String(sanitize_surrogates(&initial_sys_text)),
            );
            if let Some(ref cc) = cache_control {
                blk.insert("cache_control".to_owned(), cc.clone());
            }
            sys_blocks.push(JsonValue::Object(blk));
        }
        body.insert("system".to_owned(), JsonValue::Array(sys_blocks));
    } else if !initial_sys_text.is_empty() {
        let mut blk = serde_json::Map::new();
        blk.insert("type".to_owned(), JsonValue::String("text".to_owned()));
        blk.insert(
            "text".to_owned(),
            JsonValue::String(sanitize_surrogates(&initial_sys_text)),
        );
        if let Some(ref cc) = cache_control {
            blk.insert("cache_control".to_owned(), cc.clone());
        }
        body.insert("system".to_owned(), JsonValue::Array(vec![JsonValue::Object(blk)]));
    }

    let supports_mid_effort = model
        .compat
        .as_ref()
        .and_then(|c| c.supports_mid_convo_effort)
        == Some(true);
    if let Some(temp) = options.temperature
        && options.thinking_enabled != Some(true)
        && !supports_mid_effort
        && compat.supports_temperature
    {
        body.insert("temperature".to_owned(), json!(temp));
    }

    let tool_cc = if compat.supports_cache_control_on_tools {
        cache_control.as_ref()
    } else {
        None
    };

    if native_tool_changes {
        let (mut defs, pref) = convert_tools(
            initial_tools,
            is_oauth,
            compat.supports_eager_tool_input_streaming,
            compat.supports_strict_tools,
            tool_cc,
            disable_preferred_strict,
        )?;
        has_preferred_strict_tools |= pref;
        defs.push(json!({
            "name": "__pi_deferred_placeholder__",
            "description": "Reserved placeholder. Never available. Never call this.",
            "input_schema": { "type": "object", "properties": {}, "required": [] },
            "defer_loading": true,
        }));
        body.insert("tools".to_owned(), JsonValue::Array(defs));
    } else {
        // Exact caller/transcript tool order preserved for >90% KV prefix-cache hit rate.
        let tools = get_current_tools(&context.messages);
        if !tools.is_empty() {
            let (defs, pref) = convert_tools(
                &tools,
                is_oauth,
                compat.supports_eager_tool_input_streaming,
                compat.supports_strict_tools,
                tool_cc,
                disable_preferred_strict,
            )?;
            has_preferred_strict_tools |= pref;
            body.insert("tools".to_owned(), JsonValue::Array(defs));
        }
    }

    if thinking_disabled {
        body.insert("thinking".to_owned(), json!({ "type": "disabled" }));
    } else if effort_messages {
        let display = options.thinking_display.as_deref().unwrap_or("summarized");
        body.insert(
            "thinking".to_owned(),
            json!({
                "type": "adaptive",
                "display": display,
                "block_binding": { "prefix_mismatch_behavior": "drop_block" },
            }),
        );
        body.insert("output_config".to_owned(), json!({ "effort": "low" }));
    } else if model.reasoning && options.thinking_enabled == Some(true) {
        let display = options.thinking_display.as_deref().unwrap_or("summarized");
        let force_adaptive = model
            .compat
            .as_ref()
            .and_then(|c| c.force_adaptive_thinking)
            == Some(true);
        if force_adaptive {
            body.insert(
                "thinking".to_owned(),
                json!({ "type": "adaptive", "display": display }),
            );
            if let Some(ref eff) = options.reasoning_effort {
                body.insert("output_config".to_owned(), json!({ "effort": eff }));
            }
        } else {
            let budget = options.thinking_budget_tokens.unwrap_or(1024).max(1024);
            body.insert(
                "thinking".to_owned(),
                json!({
                    "type": "enabled",
                    "budget_tokens": budget,
                    "display": display,
                }),
            );
        }
    }

    if let Some(user_id) = options
        .metadata
        .as_ref()
        .and_then(|m| m.get("user_id"))
        .and_then(JsonValue::as_str)
    {
        body.insert("metadata".to_owned(), json!({ "user_id": user_id }));
    }

    if let Some(tc) = options.tool_choice {
        let tc_str = match tc {
            ToolChoice::Auto => "auto",
            ToolChoice::None => "none",
        };
        body.insert("tool_choice".to_owned(), json!({ "type": tc_str }));
    }

    if let Some(fallbacks) = model
        .compat
        .as_ref()
        .and_then(|c| c.allowed_fallback_models.as_ref())
        .filter(|f| !f.is_empty())
    {
        let fb_arr: Vec<JsonValue> = fallbacks
            .iter()
            .map(|f| json!({ "model": f.model }))
            .collect();
        body.insert("fallbacks".to_owned(), JsonValue::Array(fb_arr));
    }

    Ok(BuiltAnthropicRequest {
        body: JsonValue::Object(body),
        betas,
        has_preferred_strict_tools,
        provider_thinking_level: effort_messages.then_some(active_effort),
    })
}

fn build_anthropic_headers(
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    api_key: Option<&str>,
    is_oauth: bool,
    betas: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let compat = get_anthropic_compat(model);
    let retention = resolve_cache_retention(options.cache_retention, options.env.as_ref());
    let cache_session_id = if retention == CacheRetention::None {
        None
    } else {
        options.session_id.as_deref()
    };

    let mut base = BTreeMap::new();
    base.insert("accept".to_owned(), "application/json".to_owned());
    base.insert("anthropic-version".to_owned(), ANTHROPIC_VERSION.to_owned());
    base.insert(
        "anthropic-dangerous-direct-browser-access".to_owned(),
        "true".to_owned(),
    );

    if model.provider == "github-copilot" {
        let id_hdrs = get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref());
        for (k, v) in id_hdrs {
            set_header_case_insensitive(&mut base, &k, &v);
        }
        let has_images = has_copilot_vision_input(&context.messages);
        for (k, v) in build_copilot_dynamic_headers(&context.messages, has_images) {
            set_header_case_insensitive(&mut base, &k, &v);
        }
        if let Some(key) = api_key.filter(|k| !k.is_empty()) {
            set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {key}"));
        }
    } else if is_oauth {
        set_header_case_insensitive(
            &mut base,
            "user-agent",
            &format!("claude-cli/{CLAUDE_CODE_VERSION}"),
        );
        set_header_case_insensitive(&mut base, "x-app", "cli");
        if let Some(key) = api_key.filter(|k| !k.is_empty()) {
            set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {key}"));
        }
    } else {
        let id_hdrs = get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref());
        for (k, v) in id_hdrs {
            set_header_case_insensitive(&mut base, &k, &v);
        }
        if let Some(sid) = cache_session_id
            && compat.send_session_affinity_headers
        {
            let h_name = if compat.session_affinity_format.as_deref() == Some("openrouter") {
                "x-session-id"
            } else {
                "x-session-affinity"
            };
            set_header_case_insensitive(&mut base, h_name, sid);
        }
        if let Some(key) = api_key.filter(|k| !k.is_empty()) {
            set_header_case_insensitive(&mut base, "x-api-key", key);
        }
    }

    let empty = BTreeMap::new();
    let model_hdrs = model.headers.as_ref().unwrap_or(&empty);
    let mut merged = merge_header_layers(&[&base, model_hdrs], options.headers.as_ref());

    if !betas.is_empty() {
        set_header_case_insensitive(&mut merged, "anthropic-beta", &betas.join(","));
    } else if options
        .headers
        .as_ref()
        .is_some_and(|m| m.iter().any(|(k, v)| k.eq_ignore_ascii_case("anthropic-beta") && v.is_none()))
    {
        // Explicitly suppressed by caller via None.
    }

    let has_auth = has_non_empty_header(&merged, "authorization")
        || has_non_empty_header(&merged, "x-api-key")
        || has_non_empty_header(&merged, "cf-aig-authorization");
    if !has_auth {
        return Err(format!("No API key for provider: {}", model.provider));
    }

    Ok(merged)
}

fn map_stop_reason(reason: &str, stop_details: Option<&JsonValue>) -> Result<(StopReason, Option<String>), String> {
    match reason {
        "end_turn" | "pause_turn" | "stop_sequence" => Ok((StopReason::Stop, None)),
        "max_tokens" => Ok((StopReason::Length, None)),
        "tool_use" => Ok((StopReason::ToolUse, None)),
        "refusal" => {
            let msg = stop_details
                .and_then(|d| d.get("explanation"))
                .and_then(JsonValue::as_str)
                .unwrap_or("The model refused to complete the request")
                .to_owned();
            Ok((StopReason::Error, Some(msg)))
        }
        "sensitive" => Ok((
            StopReason::Error,
            Some("Provider stopped with: sensitive".to_owned()),
        )),
        other => Err(format!("Unhandled stop reason: {other}")),
    }
}

fn map_thinking_level_to_effort(model: &Model, level: ThinkingLevel) -> String {
    if let Some(Some(mapped)) = model
        .thinking_level_map
        .as_ref()
        .and_then(|m| m.get(&ModelThinkingLevel::from(level)))
    {
        return mapped.clone();
    }
    match level {
        ThinkingLevel::Minimal | ThinkingLevel::Low => "low".to_owned(),
        ThinkingLevel::Medium => "medium".to_owned(),
        ThinkingLevel::High | ThinkingLevel::XHigh | ThinkingLevel::Max => "high".to_owned(),
    }
}

struct OpenAnthropicBlock {
    content_index: usize,
    arguments: Option<ToolCallArgumentsStream>,
}

/// Anthropic Messages SSE wire adapter (`Api::AnthropicMessages` — `"anthropic-messages"`).
#[derive(Clone)]
pub struct AnthropicMessagesProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl AnthropicMessagesProvider {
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
        let compat = get_anthropic_compat(&model);
        let normalized_context =
            resolve_transcript(&context, compat.supports_mid_convo_system_messages);
        let current_tools = get_current_tools(&normalized_context.messages);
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

            let api_key = req_opts.api_key.as_deref();
            let is_oauth = req_model.provider != "github-copilot"
                && (resolved.is_oauth_credential || api_key.is_some_and(is_oauth_token));

            let mut disable_preferred_strict =
                has_exceeded_strict_tool_limits(req_opts.session_id.as_deref());
            let mut usage_model = req_model.clone();
            let mut input_transformations: Option<Vec<JsonValue>> = None;

            let response = loop {
                if let Err(aborted) = ctx.check_aborted() {
                    output.stop_reason = StopReason::Aborted;
                    output.error_message = Some(aborted.reason);
                    writer.finish_error(output).await;
                    return;
                }

                let built = match build_params(
                    &req_model,
                    &normalized_context,
                    is_oauth,
                    &req_opts,
                    disable_preferred_strict,
                ) {
                    Ok(b) => b,
                    Err(msg) => {
                        output.stop_reason = StopReason::Error;
                        output.error_message = Some(msg);
                        writer.finish_error(output).await;
                        return;
                    }
                };
                if let Some(ref eff) = built.provider_thinking_level {
                    output.provider_thinking_level = Some(eff.clone());
                }

                let headers = match build_anthropic_headers(
                    &req_model,
                    &normalized_context,
                    &req_opts,
                    api_key,
                    is_oauth,
                    &built.betas,
                ) {
                    Ok(h) => h,
                    Err(msg) => {
                        output.stop_reason = StopReason::Error;
                        output.error_message = Some(msg);
                        writer.finish_error(output).await;
                        return;
                    }
                };

                let url = resolve_anthropic_url(&req_model.base_url);
                let http_req = match HttpRequest::post_json(url, &built.body) {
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

                match send_provider_request(
                    transport.as_ref(),
                    &http_req,
                    &ctx,
                    req_opts.max_retries,
                    req_opts.max_retry_delay_ms,
                    &[],
                )
                .await
                {
                    Ok(resp) => break resp,
                    Err(http_err) => {
                        if !http_err.aborted
                            && !disable_preferred_strict
                            && built.has_preferred_strict_tools
                            && http_err.status == Some(400)
                            && http_err
                                .body
                                .as_deref()
                                .is_some_and(is_strict_tool_limit_error_message)
                        {
                            disable_preferred_strict = true;
                            mark_strict_tool_limits_exceeded(req_opts.session_id.as_deref());
                            append_diagnostic(
                                &mut output,
                                "anthropic_strict_tools_fallback",
                                http_err.format(None),
                                Some(json!({ "reason": "strict_tool_limits_exceeded" })),
                            );
                            continue;
                        }
                        output.stop_reason = if http_err.aborted || ctx.is_aborted() {
                            StopReason::Aborted
                        } else {
                            StopReason::Error
                        };
                        output.error_message = Some(http_err.format(Some("Anthropic API error")));
                        writer.finish_error(output).await;
                        return;
                    }
                }
            };

            writer.push(AssistantMessageEvent::Start {
                partial: output.clone(),
            });

            let mut sse = SseParser::new(response.body).with_idle_timeout_ms(req_opts.timeout_ms);
            let mut open_blocks: BTreeMap<u64, OpenAnthropicBlock> = BTreeMap::new();
            let mut saw_message_start = false;
            let mut saw_message_stop = false;

            let stream_outcome: Result<(), String> = async {
                while let Some(frame) = sse.next_event(&ctx).await.map_err(|e| e.to_string())? {
                    let ev_name = frame.event.as_deref().unwrap_or("");
                    if ev_name == "error" {
                        return Err(frame.data);
                    }
                    if !matches!(
                        ev_name,
                        "message_start"
                            | "message_delta"
                            | "message_stop"
                            | "content_block_start"
                            | "content_block_delta"
                            | "content_block_stop"
                    ) {
                        continue;
                    }

                    let event = parse_json_with_repair(&frame.data).map_err(|e| {
                        format!(
                            "Could not parse Anthropic SSE event {ev_name}: {e}; data={}",
                            frame.data
                        )
                    })?;
                    let ev_type = event
                        .get("type")
                        .and_then(JsonValue::as_str)
                        .unwrap_or(ev_name);

                    match ev_type {
                        "message_start" => {
                            saw_message_start = true;
                            if let Some(msg_obj) = event.get("message").and_then(JsonValue::as_object) {
                                if let Some(id) = msg_obj.get("id").and_then(JsonValue::as_str) {
                                    output.response_id = Some(id.to_owned());
                                }
                                if let Some(arr) = msg_obj
                                    .get("input_transformations")
                                    .and_then(JsonValue::as_array)
                                {
                                    input_transformations = Some(arr.clone());
                                }
                                if let Some(resp_model) =
                                    msg_obj.get("model").and_then(JsonValue::as_str)
                                    && resp_model != req_model.id
                                {
                                    output.response_model = Some(resp_model.to_owned());
                                    if let Some(fb) = req_model
                                        .compat
                                        .as_ref()
                                        .and_then(|c| c.allowed_fallback_models.as_ref())
                                        .and_then(|list| {
                                            list.iter().find(|f| {
                                                f.provider == req_model.provider
                                                    && f.model == resp_model
                                            })
                                        })
                                    {
                                        usage_model.id = resp_model.to_owned();
                                        usage_model.cost = fb.cost.clone();
                                    }
                                }
                                if let Some(u) = msg_obj.get("usage").and_then(JsonValue::as_object) {
                                    output.usage.input = u
                                        .get("input_tokens")
                                        .and_then(JsonValue::as_u64)
                                        .unwrap_or(0);
                                    output.usage.output = u
                                        .get("output_tokens")
                                        .and_then(JsonValue::as_u64)
                                        .unwrap_or(0);
                                    output.usage.cache_read = u
                                        .get("cache_read_input_tokens")
                                        .and_then(JsonValue::as_u64)
                                        .unwrap_or(0);
                                    output.usage.cache_write = u
                                        .get("cache_creation_input_tokens")
                                        .and_then(JsonValue::as_u64)
                                        .unwrap_or(0);
                                    output.usage.cache_write_1h = Some(
                                        u.get("cache_creation")
                                            .and_then(|c| c.get("ephemeral_1h_input_tokens"))
                                            .and_then(JsonValue::as_u64)
                                            .unwrap_or(0),
                                    );
                                    output.usage.total_tokens = output
                                        .usage
                                        .input
                                        .saturating_add(output.usage.output)
                                        .saturating_add(output.usage.cache_read)
                                        .saturating_add(output.usage.cache_write);
                                    calculate_cost(&usage_model, &mut output.usage);
                                }
                            }
                        }
                        "content_block_start" => {
                            let idx = event.get("index").and_then(JsonValue::as_u64).unwrap_or(0);
                            let Some(cb) = event.get("content_block").and_then(JsonValue::as_object)
                            else {
                                continue;
                            };
                            match cb.get("type").and_then(JsonValue::as_str).unwrap_or("") {
                                "fallback" => {
                                    if !output.content.is_empty() {
                                        return Err(
                                            "Anthropic performed an unsupported mid-output model fallback"
                                                .to_owned(),
                                        );
                                    }
                                }
                                "text" => {
                                    let initial = cb
                                        .get("text")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    output
                                        .content
                                        .push(AssistantContentBlock::Text(TextContent::new(initial)));
                                    let c_idx = output.content.len() - 1;
                                    open_blocks.insert(
                                        idx,
                                        OpenAnthropicBlock {
                                            content_index: c_idx,
                                            arguments: None,
                                        },
                                    );
                                    writer.push(AssistantMessageEvent::TextStart {
                                        content_index: c_idx,
                                        partial: output.clone(),
                                    });
                                }
                                "thinking" => {
                                    let initial = cb
                                        .get("thinking")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    let sig = cb
                                        .get("signature")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    output.content.push(AssistantContentBlock::Thinking(
                                        ThinkingContent {
                                            thinking: initial,
                                            thinking_signature: Some(sig),
                                            redacted: None,
                                        },
                                    ));
                                    let c_idx = output.content.len() - 1;
                                    open_blocks.insert(
                                        idx,
                                        OpenAnthropicBlock {
                                            content_index: c_idx,
                                            arguments: None,
                                        },
                                    );
                                    writer.push(AssistantMessageEvent::ThinkingStart {
                                        content_index: c_idx,
                                        partial: output.clone(),
                                    });
                                }
                                "redacted_thinking" => {
                                    let data = cb
                                        .get("data")
                                        .and_then(JsonValue::as_str)
                                        .map(str::to_owned);
                                    output.content.push(AssistantContentBlock::Thinking(
                                        ThinkingContent {
                                            thinking: "[Reasoning redacted]".to_owned(),
                                            thinking_signature: data,
                                            redacted: Some(true),
                                        },
                                    ));
                                    let c_idx = output.content.len() - 1;
                                    open_blocks.insert(
                                        idx,
                                        OpenAnthropicBlock {
                                            content_index: c_idx,
                                            arguments: None,
                                        },
                                    );
                                    writer.push(AssistantMessageEvent::ThinkingStart {
                                        content_index: c_idx,
                                        partial: output.clone(),
                                    });
                                }
                                "tool_use" => {
                                    let id = cb
                                        .get("id")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    let raw_name =
                                        cb.get("name").and_then(JsonValue::as_str).unwrap_or("");
                                    let name = if is_oauth {
                                        from_claude_code_name(raw_name, &current_tools)
                                    } else {
                                        raw_name.to_owned()
                                    };
                                    let initial_args: JsonObject = cb
                                        .get("input")
                                        .and_then(JsonValue::as_object)
                                        .map(|m| {
                                            m.iter()
                                                .map(|(k, v)| (k.clone(), v.clone()))
                                                .collect()
                                        })
                                        .unwrap_or_default();
                                    output.content.push(AssistantContentBlock::ToolCall(ToolCall {
                                        id,
                                        name,
                                        arguments: initial_args,
                                        thought_signature: None,
                                        namespace: None,
                                        arguments_error: None,
                                    }));
                                    let c_idx = output.content.len() - 1;
                                    open_blocks.insert(
                                        idx,
                                        OpenAnthropicBlock {
                                            content_index: c_idx,
                                            arguments: Some(ToolCallArgumentsStream::new()),
                                        },
                                    );
                                    writer.push(AssistantMessageEvent::ToolCallStart {
                                        content_index: c_idx,
                                        partial: output.clone(),
                                    });
                                }
                                _ => {}
                            }
                        }
                        "content_block_delta" => {
                            let idx = event.get("index").and_then(JsonValue::as_u64).unwrap_or(0);
                            let Some(delta_obj) = event.get("delta").and_then(JsonValue::as_object)
                            else {
                                continue;
                            };
                            let Some(open) = open_blocks.get_mut(&idx) else {
                                continue;
                            };
                            let c_idx = open.content_index;
                            match delta_obj.get("type").and_then(JsonValue::as_str).unwrap_or("") {
                                "text_delta" => {
                                    let piece = delta_obj
                                        .get("text")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("");
                                    if let Some(AssistantContentBlock::Text(t)) =
                                        output.content.get_mut(c_idx)
                                    {
                                        t.text.push_str(piece);
                                        writer.push(AssistantMessageEvent::TextDelta {
                                            content_index: c_idx,
                                            delta: piece.to_owned(),
                                            partial: output.clone(),
                                        });
                                    }
                                }
                                "thinking_delta" => {
                                    let piece = delta_obj
                                        .get("thinking")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("");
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
                                "signature_delta" => {
                                    let sig_piece = delta_obj
                                        .get("signature")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("");
                                    if let Some(AssistantContentBlock::Thinking(th)) =
                                        output.content.get_mut(c_idx)
                                    {
                                        th.thinking_signature
                                            .get_or_insert_with(String::new)
                                            .push_str(sig_piece);
                                    }
                                }
                                "input_json_delta" => {
                                    let partial_json = delta_obj
                                        .get("partial_json")
                                        .and_then(JsonValue::as_str)
                                        .unwrap_or("");
                                    if let Some(ref mut arg_stream) = open.arguments
                                        && let Some(AssistantContentBlock::ToolCall(tc)) =
                                            output.content.get_mut(c_idx)
                                    {
                                        tc.arguments = arg_stream.append(partial_json);
                                        writer.push(AssistantMessageEvent::ToolCallDelta {
                                            content_index: c_idx,
                                            delta: partial_json.to_owned(),
                                            partial: output.clone(),
                                        });
                                    }
                                }
                                _ => {}
                            }
                        }
                        "content_block_stop" => {
                            let idx = event.get("index").and_then(JsonValue::as_u64).unwrap_or(0);
                            if let Some(open) = open_blocks.remove(&idx) {
                                let c_idx = open.content_index;
                                match output.content.get_mut(c_idx) {
                                    Some(AssistantContentBlock::Text(t)) => {
                                        let content = t.text.clone();
                                        writer.push(AssistantMessageEvent::TextEnd {
                                            content_index: c_idx,
                                            content,
                                            partial: output.clone(),
                                        });
                                    }
                                    Some(AssistantContentBlock::Thinking(th)) => {
                                        if th.thinking_signature
                                            .as_deref()
                                            .is_some_and(str::is_empty)
                                        {
                                            th.thinking_signature = None;
                                        }
                                        let content = th.thinking.clone();
                                        writer.push(AssistantMessageEvent::ThinkingEnd {
                                            content_index: c_idx,
                                            content,
                                            partial: output.clone(),
                                        });
                                    }
                                    Some(AssistantContentBlock::ToolCall(tc)) => {
                                        if let Some(arg_stream) = open.arguments {
                                            let parsed = arg_stream.finish();
                                            if !arg_stream.text().is_empty()
                                                || tc.arguments.is_empty()
                                            {
                                                tc.arguments = parsed.arguments;
                                                tc.arguments_error = parsed.arguments_error;
                                            }
                                        }
                                        let call = tc.clone();
                                        writer.push(AssistantMessageEvent::ToolCallEnd {
                                            content_index: c_idx,
                                            tool_call: call,
                                            partial: output.clone(),
                                        });
                                    }
                                    None => {}
                                }
                            }
                        }
                        "message_delta" => {
                            if let Some(arr) = event
                                .get("input_transformations")
                                .and_then(JsonValue::as_array)
                            {
                                input_transformations = Some(arr.clone());
                            }
                            if let Some(delta_obj) = event.get("delta").and_then(JsonValue::as_object)
                                && let Some(sr) =
                                    delta_obj.get("stop_reason").and_then(JsonValue::as_str)
                            {
                                output.raw_stop_reason = Some(sr.to_owned());
                                let (mapped, err_opt) =
                                    map_stop_reason(sr, delta_obj.get("stop_details"))?;
                                output.stop_reason = mapped;
                                if let Some(err_msg) = err_opt {
                                    output.error_message = Some(err_msg);
                                }
                            }
                            if let Some(u_val) = event.get("usage")
                                && let Some(u) = u_val.as_object()
                            {
                                if let Some(v) = u.get("input_tokens").and_then(JsonValue::as_u64) {
                                    output.usage.input = v;
                                }
                                if let Some(v) = u.get("output_tokens").and_then(JsonValue::as_u64)
                                {
                                    output.usage.output = v;
                                }
                                if let Some(v) = u
                                    .get("cache_read_input_tokens")
                                    .and_then(JsonValue::as_u64)
                                {
                                    output.usage.cache_read = v;
                                }
                                if let Some(v) = u
                                    .get("cache_creation_input_tokens")
                                    .and_then(JsonValue::as_u64)
                                {
                                    output.usage.cache_write = v;
                                }
                                if let Some(v) = u
                                    .get("cache_creation")
                                    .and_then(|c| c.get("ephemeral_1h_input_tokens"))
                                    .and_then(JsonValue::as_u64)
                                {
                                    output.usage.cache_write_1h = Some(v);
                                }
                                if let Some(v) = u
                                    .get("output_tokens_details")
                                    .and_then(|d| d.get("thinking_tokens"))
                                    .and_then(JsonValue::as_u64)
                                {
                                    output.usage.reasoning = Some(v);
                                }
                                output.usage.total_tokens = output
                                    .usage
                                    .input
                                    .saturating_add(output.usage.output)
                                    .saturating_add(output.usage.cache_read)
                                    .saturating_add(output.usage.cache_write);
                                calculate_cost(&usage_model, &mut output.usage);
                                if is_openrouter_model(&req_model) {
                                    apply_openrouter_reported_cost(&mut output.usage, u_val);
                                }
                            }
                        }
                        "message_stop" => {
                            saw_message_stop = true;
                        }
                        _ => {}
                    }
                }

                if saw_message_start && !saw_message_stop {
                    return Err("Anthropic stream ended before message_stop".to_owned());
                }
                if ctx.is_aborted() {
                    return Err("Request was aborted".to_owned());
                }
                if output.stop_reason == StopReason::Pending {
                    return Err("Anthropic stream ended without a stop reason".to_owned());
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

            match stream_outcome {
                Ok(()) => {
                    if let Some(trans) = input_transformations.filter(|t| !t.is_empty()) {
                        append_diagnostic(
                            &mut output,
                            "anthropic_input_transformations",
                            "Anthropic applied input transformations",
                            Some(json!({ "transformations": trans })),
                        );
                    }
                    writer.finish_done(output).await;
                }
                Err(err_msg) => {
                    output.stop_reason = if ctx.is_aborted() {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(err_msg);
                    writer.finish_error(output).await;
                }
            }
        });

        outer_stream
    }
}

impl ApiProvider for AnthropicMessagesProvider {
    fn api(&self) -> Api {
        Api::AnthropicMessages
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
            || has_option_header(options.stream.headers.as_ref(), "x-api-key")
            || has_option_header(options.stream.headers.as_ref(), "cf-aig-authorization")
            || model
                .headers
                .as_ref()
                .is_some_and(|h| has_non_empty_header(h, "authorization") || has_non_empty_header(h, "x-api-key"));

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
        let Some(reasoning) = options.reasoning else {
            base.thinking_enabled = Some(false);
            return self.spawn_stream(model.clone(), context.clone(), base, None);
        };

        let force_adaptive = model
            .compat
            .as_ref()
            .and_then(|c| c.force_adaptive_thinking)
            == Some(true);
        if force_adaptive {
            base.thinking_enabled = Some(true);
            base.reasoning_effort = Some(map_thinking_level_to_effort(model, reasoning));
            return self.spawn_stream(model.clone(), context.clone(), base, Some(reasoning));
        }

        let adjusted = adjust_max_tokens_for_thinking(
            base.max_tokens,
            model.max_tokens,
            reasoning,
            options.thinking_budgets.as_ref(),
        );
        let max_tokens = clamp_max_tokens_to_context(model, context, adjusted.max_tokens);
        let budget_cap = adjusted
            .thinking_budget
            .min(max_tokens.saturating_sub(1024));
        base.max_tokens = Some(max_tokens);
        base.thinking_enabled = Some(true);
        base.thinking_budget_tokens = Some(u32::try_from(budget_cap).unwrap_or(u32::MAX));
        self.spawn_stream(model.clone(), context.clone(), base, Some(reasoning))
    }
}
