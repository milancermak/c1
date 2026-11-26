use std::sync::atomic::{AtomicU64, Ordering};

use rpi_foundation::{Context, JsonObject, JsonValue};
use serde_json::json;

use crate::api::constrained_sampling::{
    get_json_schema_tool_parameters, resolve_json_schema_strict_sampling,
};
use crate::api::shared::{ObservedStreamWriter, current_unix_ms};
use crate::api::sse::SseParser;
use crate::api::transport::HttpResponse;
use crate::event_stream::AssistantMessageEvent;
use crate::models::{calculate_cost, clamp_thinking_level};
use crate::types::{
    AssistantContentBlock, AssistantMessage, Message, Model, ModelInputModality,
    ModelThinkingLevel, SimpleStreamOptions, StopReason, StreamOptions, TextContent,
    ThinkingBudgets, ThinkingContent, ThinkingLevel, Tool, ToolCall, ToolChoice,
    TranscriptContext, Usage, UserContent, UserContentBlock,
};
use crate::utils::sanitize_unicode::sanitize_surrogates;
use crate::utils::text::get_system_message_text;
use crate::utils::transcript::{
    collapse_system_messages, get_current_tools, get_initial_system_message, transform_messages,
    without_initial_system_message,
};

static TOOL_CALL_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn resolve_google_thinking_level(
    model: &Model,
    level: ModelThinkingLevel,
) -> Result<ThinkingLevel, String> {
    let mapped = model
        .thinking_level_map
        .as_ref()
        .and_then(|m| m.get(&level))
        .and_then(Option::as_deref);
    let candidate = mapped
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| level.as_str().to_owned());
    match candidate.as_str() {
        "minimal" => Ok(ThinkingLevel::Minimal),
        "low" => Ok(ThinkingLevel::Low),
        "medium" => Ok(ThinkingLevel::Medium),
        "high" => Ok(ThinkingLevel::High),
        other => Err(format!(
            "Unsupported Google thinking level mapping for {}/{}: {} -> {}",
            model.provider, model.id, level, other
        )),
    }
}

pub fn uses_google_thinking_level(model: &Model) -> bool {
    let id = model.id.to_ascii_lowercase();
    if id == "gemini-flash-latest"
        || id == "gemini-flash-lite-latest"
        || id.contains("gemma-4")
        || id.contains("gemma4")
    {
        return true;
    }
    if let Some(rest) = id.strip_prefix("gemini-3") {
        let after_minor = if let Some(dot_rest) = rest.strip_prefix('.') {
            dot_rest.trim_start_matches(|c: char| c.is_ascii_digit())
        } else {
            rest
        };
        if after_minor.starts_with("-pro") || after_minor.starts_with("-flash") {
            return true;
        }
    }
    if let Some(major) = get_gemini_major_version(&id)
        && major >= 4
    {
        return true;
    }
    false
}

pub fn to_google_thinking_level(level: ThinkingLevel) -> &'static str {
    match level {
        ThinkingLevel::Minimal => "MINIMAL",
        ThinkingLevel::Low => "LOW",
        ThinkingLevel::Medium => "MEDIUM",
        ThinkingLevel::High | ThinkingLevel::XHigh | ThinkingLevel::Max => "HIGH",
    }
}

pub fn get_disabled_google_thinking_config(model: &Model) -> Result<JsonValue, String> {
    if !uses_google_thinking_level(model) {
        return Ok(json!({ "thinkingBudget": 0 }));
    }
    let fallback = clamp_thinking_level(model, ModelThinkingLevel::Off);
    if fallback == ModelThinkingLevel::Off {
        return Ok(json!({ "thinkingBudget": 0 }));
    }
    let resolved = resolve_google_thinking_level(model, fallback)?;
    Ok(json!({ "thinkingLevel": to_google_thinking_level(resolved) }))
}

pub fn get_google_budget(
    model: &Model,
    level: ThinkingLevel,
    custom_budgets: Option<&ThinkingBudgets>,
    include_flash_lite: bool,
) -> i64 {
    let custom = match level {
        ThinkingLevel::Minimal => custom_budgets.and_then(|b| b.minimal),
        ThinkingLevel::Low => custom_budgets.and_then(|b| b.low),
        ThinkingLevel::Medium => custom_budgets.and_then(|b| b.medium),
        ThinkingLevel::High => custom_budgets.and_then(|b| b.high),
        ThinkingLevel::XHigh => custom_budgets.and_then(|b| b.xhigh),
        ThinkingLevel::Max => custom_budgets.and_then(|b| b.max),
    };
    if let Some(val) = custom {
        return i64::from(val);
    }
    if model.id.contains("2.5-pro") {
        return match level {
            ThinkingLevel::Minimal => 128,
            ThinkingLevel::Low => 2048,
            ThinkingLevel::Medium => 8192,
            ThinkingLevel::High | ThinkingLevel::XHigh | ThinkingLevel::Max => 32_768,
        };
    }
    if include_flash_lite && model.id.contains("2.5-flash-lite") {
        return match level {
            ThinkingLevel::Minimal => 512,
            ThinkingLevel::Low => 2048,
            ThinkingLevel::Medium => 8192,
            ThinkingLevel::High | ThinkingLevel::XHigh | ThinkingLevel::Max => 24_576,
        };
    }
    if model.id.contains("2.5-flash") {
        return match level {
            ThinkingLevel::Minimal => 128,
            ThinkingLevel::Low => 2048,
            ThinkingLevel::Medium => 8192,
            ThinkingLevel::High | ThinkingLevel::XHigh | ThinkingLevel::Max => 24_576,
        };
    }
    -1
}

pub fn is_thinking_part(part: &serde_json::Map<String, JsonValue>) -> bool {
    part.get("thought").and_then(JsonValue::as_bool) == Some(true)
}

pub fn retain_thought_signature(
    existing: Option<&str>,
    incoming: Option<&str>,
) -> Option<String> {
    if let Some(inc) = incoming.filter(|s| !s.is_empty()) {
        return Some(inc.to_owned());
    }
    existing.map(str::to_owned)
}

fn is_valid_thought_signature(sig: Option<&str>) -> bool {
    let Some(s) = sig.filter(|x| !x.is_empty()) else {
        return false;
    };
    if s.len() % 4 != 0 {
        return false;
    }
    let trimmed = s.trim_end_matches('=');
    let pad_len = s.len() - trimmed.len();
    pad_len <= 2
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn resolve_thought_signature(is_same: bool, sig: Option<&str>) -> Option<String> {
    (is_same && is_valid_thought_signature(sig))
        .then(|| sig.map(str::to_owned))
        .flatten()
}

pub fn get_gemini_major_version(model_id: &str) -> Option<u32> {
    let lower = model_id.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("gemini-live-")
        .or_else(|| lower.strip_prefix("gemini-"))?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

pub fn requires_tool_call_id(model_id: &str) -> bool {
    model_id.starts_with("claude-")
        || model_id.starts_with("gpt-oss-")
        || get_gemini_major_version(model_id).is_some_and(|v| v >= 3)
}

fn supports_multimodal_function_response(model_id: &str) -> bool {
    match get_gemini_major_version(model_id) {
        Some(v) => v >= 3,
        None => true,
    }
}

pub fn supports_google_strict_tool_sampling(model_id: &str) -> bool {
    get_gemini_major_version(model_id).is_some_and(|v| v >= 3)
}

pub fn convert_google_messages(model: &Model, context: &TranscriptContext) -> Vec<JsonValue> {
    let collapsed = collapse_system_messages(context);
    let conversation = without_initial_system_message(&collapsed.messages);

    let norm_fn = |id: &str, _m: &Model, _a: &AssistantMessage| -> String {
        if !requires_tool_call_id(&model.id) {
            return id.to_owned();
        }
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
    };

    let transformed = transform_messages(conversation, model, Some(&norm_fn));
    let mut contents: Vec<JsonValue> = Vec::new();

    for msg in &transformed {
        match msg {
            Message::User(user) => match &user.content {
                UserContent::Text(s) => {
                    contents.push(json!({
                        "role": "user",
                        "parts": [{ "text": sanitize_surrogates(s) }],
                    }));
                }
                UserContent::Blocks(items) => {
                    let parts: Vec<JsonValue> = items
                        .iter()
                        .map(|item| match item {
                            UserContentBlock::Text(t) => {
                                json!({ "text": sanitize_surrogates(&t.text) })
                            }
                            UserContentBlock::Image(img) => json!({
                                "inlineData": {
                                    "mimeType": img.mime_type,
                                    "data": img.data,
                                }
                            }),
                        })
                        .collect();
                    if !parts.is_empty() {
                        contents.push(json!({
                            "role": "user",
                            "parts": parts,
                        }));
                    }
                }
            },
            Message::Assistant(asst) => {
                let mut parts: Vec<JsonValue> = Vec::new();
                let is_same = asst.provider == model.provider && asst.model == model.id;

                for block in &asst.content {
                    match block {
                        AssistantContentBlock::Text(t) => {
                            let sig = resolve_thought_signature(is_same, t.text_signature.as_deref());
                            if t.text.trim().is_empty() && sig.is_none() {
                                continue;
                            }
                            let mut p = serde_json::Map::new();
                            p.insert(
                                "text".to_owned(),
                                JsonValue::String(sanitize_surrogates(&t.text)),
                            );
                            if let Some(s) = sig {
                                p.insert("thoughtSignature".to_owned(), JsonValue::String(s));
                            }
                            parts.push(JsonValue::Object(p));
                        }
                        AssistantContentBlock::Thinking(th) => {
                            if is_same {
                                let sig = resolve_thought_signature(
                                    is_same,
                                    th.thinking_signature.as_deref(),
                                );
                                if th.thinking.trim().is_empty() && sig.is_none() {
                                    continue;
                                }
                                let mut p = serde_json::Map::new();
                                p.insert("thought".to_owned(), JsonValue::Bool(true));
                                p.insert(
                                    "text".to_owned(),
                                    JsonValue::String(sanitize_surrogates(&th.thinking)),
                                );
                                if let Some(s) = sig {
                                    p.insert("thoughtSignature".to_owned(), JsonValue::String(s));
                                }
                                parts.push(JsonValue::Object(p));
                            } else if !th.thinking.trim().is_empty() {
                                parts.push(json!({
                                    "text": sanitize_surrogates(&th.thinking),
                                }));
                            }
                        }
                        AssistantContentBlock::ToolCall(tc) => {
                            let sig =
                                resolve_thought_signature(is_same, tc.thought_signature.as_deref());
                            let mut fc = serde_json::Map::new();
                            fc.insert("name".to_owned(), JsonValue::String(tc.name.clone()));
                            let args_map: serde_json::Map<String, JsonValue> = tc
                                .arguments
                                .iter()
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect();
                            fc.insert("args".to_owned(), JsonValue::Object(args_map));
                            if requires_tool_call_id(&model.id) {
                                fc.insert("id".to_owned(), JsonValue::String(tc.id.clone()));
                            }
                            let mut p = serde_json::Map::new();
                            p.insert("functionCall".to_owned(), JsonValue::Object(fc));
                            if let Some(s) = sig {
                                p.insert("thoughtSignature".to_owned(), JsonValue::String(s));
                            }
                            parts.push(JsonValue::Object(p));
                        }
                    }
                }
                if !parts.is_empty() {
                    contents.push(json!({
                        "role": "model",
                        "parts": parts,
                    }));
                }
            }
            Message::ToolResult(tr) => {
                let text_res = tr
                    .content
                    .iter()
                    .filter_map(|c| match c {
                        UserContentBlock::Text(t) => Some(t.text.as_str()),
                        UserContentBlock::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let images: Vec<_> = if model.input.contains(&ModelInputModality::Image) {
                    tr.content
                        .iter()
                        .filter_map(|c| match c {
                            UserContentBlock::Image(img) => Some(img),
                            UserContentBlock::Text(_) => None,
                        })
                        .collect()
                } else {
                    Vec::new()
                };

                let has_text = !text_res.trim().is_empty();
                let has_images = !images.is_empty();
                let multimodal = supports_multimodal_function_response(&model.id);

                let resp_val = if has_text {
                    sanitize_surrogates(&text_res)
                } else if has_images {
                    "(see attached image)".to_owned()
                } else {
                    String::new()
                };

                let image_parts: Vec<JsonValue> = images
                    .iter()
                    .map(|img| {
                        json!({
                            "inlineData": {
                                "mimeType": img.mime_type,
                                "data": img.data,
                            }
                        })
                    })
                    .collect();

                let mut fn_resp = serde_json::Map::new();
                fn_resp.insert("name".to_owned(), JsonValue::String(tr.tool_name.clone()));
                fn_resp.insert(
                    "response".to_owned(),
                    if tr.is_error {
                        json!({ "error": resp_val })
                    } else {
                        json!({ "output": resp_val })
                    },
                );
                if has_images && multimodal {
                    fn_resp.insert("parts".to_owned(), JsonValue::Array(image_parts.clone()));
                }
                if requires_tool_call_id(&model.id) {
                    fn_resp.insert(
                        "id".to_owned(),
                        JsonValue::String(tr.tool_call_id.clone()),
                    );
                }
                let fr_part = json!({ "functionResponse": fn_resp });

                let merged_into_prev = if let Some(last_obj) =
                    contents.last_mut().and_then(JsonValue::as_object_mut)
                    && last_obj.get("role").and_then(JsonValue::as_str) == Some("user")
                    && let Some(parts_arr) = last_obj.get_mut("parts").and_then(JsonValue::as_array_mut)
                    && parts_arr
                        .iter()
                        .any(|p| p.get("functionResponse").is_some())
                {
                    parts_arr.push(fr_part.clone());
                    true
                } else {
                    false
                };

                if !merged_into_prev {
                    contents.push(json!({
                        "role": "user",
                        "parts": [fr_part],
                    }));
                }

                if has_images && !multimodal {
                    let mut extra = vec![json!({ "text": "Tool result image:" })];
                    extra.extend(image_parts);
                    contents.push(json!({
                        "role": "user",
                        "parts": extra,
                    }));
                }
            }
            Message::System(_) | Message::Developer(_) | Message::ClassifierResult(_) => {}
        }
    }

    contents
}

fn sanitize_for_open_api(schema: &JsonValue) -> JsonValue {
    const META: &[&str] = &[
        "$schema",
        "$id",
        "$anchor",
        "$dynamicAnchor",
        "$vocabulary",
        "$comment",
        "$defs",
        "definitions",
    ];
    let Some(obj) = schema.as_object() else {
        return schema.clone();
    };
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        if META.contains(&k.as_str()) {
            continue;
        }
        out.insert(k.clone(), sanitize_for_open_api(v));
    }
    JsonValue::Object(out)
}

fn rewrite_const_as_enum(schema: &JsonValue, is_name_map: bool) -> JsonValue {
    const NAME_MAPS: &[&str] = &[
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
        "dependencies",
    ];
    const SUBSCHEMAS: &[&str] = &[
        "additionalProperties",
        "unevaluatedProperties",
        "propertyNames",
        "items",
        "prefixItems",
        "additionalItems",
        "unevaluatedItems",
        "contains",
        "allOf",
        "anyOf",
        "oneOf",
        "not",
        "if",
        "then",
        "else",
        "contentSchema",
    ];

    if let Some(arr) = schema.as_array() {
        return JsonValue::Array(
            arr.iter()
                .map(|item| rewrite_const_as_enum(item, false))
                .collect(),
        );
    }
    let Some(obj) = schema.as_object() else {
        return schema.clone();
    };

    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        if is_name_map || SUBSCHEMAS.contains(&k.as_str()) {
            out.insert(k.clone(), rewrite_const_as_enum(v, false));
        } else if NAME_MAPS.contains(&k.as_str()) {
            out.insert(k.clone(), rewrite_const_as_enum(v, true));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }

    if !is_name_map
        && !out.contains_key("enum")
        && let Some(const_val) = out.get("const")
        && (const_val.is_string() || const_val.is_number())
    {
        let cloned = const_val.clone();
        out.remove("const");
        out.insert("enum".to_owned(), JsonValue::Array(vec![cloned]));
    }
    JsonValue::Object(out)
}

pub fn convert_google_tools(
    tools: &[Tool],
    use_legacy_parameters: bool,
    supports_strict_mode: bool,
) -> Result<Option<Vec<JsonValue>>, String> {
    if tools.is_empty() {
        return Ok(None);
    }
    let mut decls = Vec::with_capacity(tools.len());
    for tool in tools {
        let strict = resolve_json_schema_strict_sampling(tool, supports_strict_mode, None)?;
        let params = get_json_schema_tool_parameters(tool, strict, None)?;
        let mut d = serde_json::Map::new();
        d.insert("name".to_owned(), JsonValue::String(tool.name.clone()));
        d.insert(
            "description".to_owned(),
            JsonValue::String(tool.description.clone()),
        );
        if use_legacy_parameters {
            d.insert("parameters".to_owned(), sanitize_for_open_api(&params));
        } else {
            d.insert(
                "parametersJsonSchema".to_owned(),
                rewrite_const_as_enum(&params, false),
            );
        }
        decls.push(JsonValue::Object(d));
    }
    Ok(Some(vec![json!({ "functionDeclarations": decls })]))
}

pub fn resolve_google_function_calling_mode(
    tools: &[Tool],
    tool_choice: Option<ToolChoice>,
    supports_strict_mode: bool,
) -> Result<Option<&'static str>, String> {
    let mut use_strict = false;
    for tool in tools {
        if resolve_json_schema_strict_sampling(tool, supports_strict_mode, None)? == Some(true) {
            use_strict = true;
            break;
        }
    }
    if tool_choice == Some(ToolChoice::None) {
        return Ok(Some("NONE"));
    }
    if use_strict {
        return Ok(Some("VALIDATED"));
    }
    Ok(match tool_choice {
        Some(ToolChoice::Auto) => Some("AUTO"),
        Some(ToolChoice::None) => Some("NONE"),
        None => None,
    })
}

pub fn build_google_generate_content_body(
    model: &Model,
    context: &TranscriptContext,
    options: &StreamOptions,
    use_legacy_parameters: bool,
) -> Result<JsonValue, String> {
    let collapsed = collapse_system_messages(context);
    let contents = convert_google_messages(model, &collapsed);
    let initial_sys = get_initial_system_message(&collapsed.messages);
    let current_tools = get_current_tools(&collapsed.messages);

    let mut body = serde_json::Map::new();
    body.insert("contents".to_owned(), JsonValue::Array(contents));

    if let Some(sys) = initial_sys {
        let sys_text = get_system_message_text(sys);
        if !sys_text.is_empty() {
            body.insert(
                "systemInstruction".to_owned(),
                json!({
                    "parts": [{ "text": sanitize_surrogates(&sys_text) }],
                }),
            );
        }
    }

    let supports_strict = supports_google_strict_tool_sampling(&model.id);
    if let Some(tools_json) =
        convert_google_tools(&current_tools, use_legacy_parameters, supports_strict)?
    {
        body.insert("tools".to_owned(), JsonValue::Array(tools_json));
    }
    if !current_tools.is_empty()
        && let Some(mode) =
            resolve_google_function_calling_mode(&current_tools, options.tool_choice, supports_strict)?
    {
        body.insert(
            "toolConfig".to_owned(),
            json!({ "functionCallingConfig": { "mode": mode } }),
        );
    }

    let mut gen_cfg = serde_json::Map::new();
    if let Some(temp) = options.temperature {
        gen_cfg.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tok) = options.max_tokens {
        gen_cfg.insert("maxOutputTokens".to_owned(), JsonValue::from(max_tok));
    }

    if model.reasoning {
        match options.thinking_enabled {
            Some(true) => {
                let mut t_cfg = serde_json::Map::new();
                t_cfg.insert("includeThoughts".to_owned(), JsonValue::Bool(true));
                if let Some(ref lvl) = options.google_thinking_level {
                    t_cfg.insert(
                        "thinkingLevel".to_owned(),
                        JsonValue::String(lvl.clone()),
                    );
                } else if let Some(budget) = options.thinking_budget_tokens {
                    if budget == u32::MAX {
                        t_cfg.insert("thinkingBudget".to_owned(), JsonValue::from(-1));
                    } else {
                        t_cfg.insert("thinkingBudget".to_owned(), JsonValue::from(budget));
                    }
                }
                gen_cfg.insert("thinkingConfig".to_owned(), JsonValue::Object(t_cfg));
            }
            Some(false) => {
                gen_cfg.insert(
                    "thinkingConfig".to_owned(),
                    get_disabled_google_thinking_config(model)?,
                );
            }
            None => {}
        }
    }

    if !gen_cfg.is_empty() {
        body.insert("generationConfig".to_owned(), JsonValue::Object(gen_cfg));
    }

    Ok(JsonValue::Object(body))
}

pub fn map_google_stop_reason(reason: &str) -> Result<StopReason, String> {
    match reason {
        "STOP" => Ok(StopReason::Stop),
        "MAX_TOKENS" | "CONTINUATION" => Ok(StopReason::Length),
        "BLOCKLIST"
        | "PROHIBITED_CONTENT"
        | "SPII"
        | "SAFETY"
        | "IMAGE_SAFETY"
        | "IMAGE_PROHIBITED_CONTENT"
        | "IMAGE_RECITATION"
        | "IMAGE_OTHER"
        | "RECITATION"
        | "FINISH_REASON_UNSPECIFIED"
        | "OTHER"
        | "LANGUAGE"
        | "MALFORMED_FUNCTION_CALL"
        | "UNEXPECTED_TOOL_CALL"
        | "TOO_MANY_TOOL_CALLS"
        | "NO_IMAGE" => Ok(StopReason::Error),
        other => Err(format!("Unhandled stop reason: {other}")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenGoogleBlockKind {
    Text,
    Thinking,
}

fn close_open_google_block(
    open_kind: &mut Option<OpenGoogleBlockKind>,
    output: &AssistantMessage,
    writer: &ObservedStreamWriter,
) {
    let Some(kind) = open_kind.take() else {
        return;
    };
    let idx = output.content.len().saturating_sub(1);
    match (kind, output.content.get(idx)) {
        (OpenGoogleBlockKind::Text, Some(AssistantContentBlock::Text(t))) => {
            writer.push(AssistantMessageEvent::TextEnd {
                content_index: idx,
                content: t.text.clone(),
                partial: output.clone(),
            });
        }
        (OpenGoogleBlockKind::Thinking, Some(AssistantContentBlock::Thinking(th))) => {
            writer.push(AssistantMessageEvent::ThinkingEnd {
                content_index: idx,
                content: th.thinking.clone(),
                partial: output.clone(),
            });
        }
        _ => {}
    }
}

/// Consumes a Google `:streamGenerateContent?alt=sse` response stream (also unwrapping Cloud Code Assist
/// `{"response": ...}` envelopes when present).
pub async fn process_google_sse_stream(
    response: HttpResponse,
    ctx: &Context,
    timeout_ms: Option<u64>,
    model: &Model,
    output: &mut AssistantMessage,
    writer: &ObservedStreamWriter,
    stream_label: &str,
) -> Result<(), String> {
    let mut sse = SseParser::new(response.body).with_idle_timeout_ms(timeout_ms);
    let mut open_kind: Option<OpenGoogleBlockKind> = None;

    while let Some(frame) = sse.next_event(ctx).await.map_err(|e| e.to_string())? {
        if frame.is_done() || frame.data.trim().is_empty() {
            continue;
        }
        if frame.event.as_deref() == Some("error") {
            return Err(frame.data);
        }
        let raw_chunk = serde_json::from_str::<JsonValue>(&frame.data)
            .map_err(|e| format!("Invalid {stream_label} SSE JSON: {e}"))?;

        if let Some(err_obj) = raw_chunk.get("error") {
            let msg = err_obj
                .get("message")
                .and_then(JsonValue::as_str)
                .map_or_else(|| err_obj.to_string(), str::to_owned);
            return Err(msg);
        }

        let chunk = raw_chunk
            .get("response")
            .filter(|v| v.is_object())
            .unwrap_or(&raw_chunk);

        if output.response_id.is_none()
            && let Some(rid) = chunk
                .get("responseId")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
        {
            output.response_id = Some(rid.to_owned());
        }

        let candidate = chunk
            .get("candidates")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(JsonValue::as_object);

        if let Some(cand) = candidate {
            if let Some(parts) = cand
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(JsonValue::as_array)
            {
                for part_val in parts {
                    let Some(part) = part_val.as_object() else {
                        continue;
                    };
                    let part_sig = part.get("thoughtSignature").and_then(JsonValue::as_str);

                    if let Some(text_piece) = part.get("text").and_then(JsonValue::as_str) {
                        let is_thinking = is_thinking_part(part);
                        let target_kind = if is_thinking {
                            OpenGoogleBlockKind::Thinking
                        } else {
                            OpenGoogleBlockKind::Text
                        };

                        if open_kind != Some(target_kind) {
                            close_open_google_block(&mut open_kind, output, writer);
                            if is_thinking {
                                output.content.push(AssistantContentBlock::Thinking(
                                    ThinkingContent::new(""),
                                ));
                                let idx = output.content.len() - 1;
                                open_kind = Some(OpenGoogleBlockKind::Thinking);
                                writer.push(AssistantMessageEvent::ThinkingStart {
                                    content_index: idx,
                                    partial: output.clone(),
                                });
                            } else {
                                output
                                    .content
                                    .push(AssistantContentBlock::Text(TextContent::new("")));
                                let idx = output.content.len() - 1;
                                open_kind = Some(OpenGoogleBlockKind::Text);
                                writer.push(AssistantMessageEvent::TextStart {
                                    content_index: idx,
                                    partial: output.clone(),
                                });
                            }
                        }

                        let idx = output.content.len() - 1;
                        if is_thinking {
                            if let Some(AssistantContentBlock::Thinking(th)) =
                                output.content.get_mut(idx)
                            {
                                th.thinking.push_str(text_piece);
                                th.thinking_signature = retain_thought_signature(
                                    th.thinking_signature.as_deref(),
                                    part_sig,
                                );
                            }
                            writer.push(AssistantMessageEvent::ThinkingDelta {
                                content_index: idx,
                                delta: text_piece.to_owned(),
                                partial: output.clone(),
                            });
                        } else {
                            if let Some(AssistantContentBlock::Text(t)) =
                                output.content.get_mut(idx)
                            {
                                t.text.push_str(text_piece);
                                t.text_signature =
                                    retain_thought_signature(t.text_signature.as_deref(), part_sig);
                            }
                            writer.push(AssistantMessageEvent::TextDelta {
                                content_index: idx,
                                delta: text_piece.to_owned(),
                                partial: output.clone(),
                            });
                        }
                    }

                    if let Some(fc) = part.get("functionCall").and_then(JsonValue::as_object) {
                        close_open_google_block(&mut open_kind, output, writer);

                        let fc_name = fc.get("name").and_then(JsonValue::as_str).unwrap_or("");
                        let provided_id = fc
                            .get("id")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty());
                        let is_dup = provided_id.is_some_and(|pid| {
                            output.content.iter().any(|b| {
                                matches!(b, AssistantContentBlock::ToolCall(tc) if tc.id == pid)
                            })
                        });
                        let tc_id = match provided_id {
                            Some(pid) if !is_dup => pid.to_owned(),
                            _ => {
                                let seq = TOOL_CALL_COUNTER.fetch_add(1, Ordering::Relaxed);
                                format!("{fc_name}_{}_{seq}", current_unix_ms())
                            }
                        };
                        let args: JsonObject = fc
                            .get("args")
                            .and_then(JsonValue::as_object)
                            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                            .unwrap_or_default();
                        let args_delta =
                            serde_json::to_string(&args).unwrap_or_else(|_| "{}".to_owned());

                        let tool_call = ToolCall {
                            id: tc_id,
                            name: fc_name.to_owned(),
                            arguments: args,
                            thought_signature: part_sig
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                            namespace: None,
                            arguments_error: None,
                        };
                        output
                            .content
                            .push(AssistantContentBlock::ToolCall(tool_call.clone()));
                        let idx = output.content.len() - 1;
                        writer.push(AssistantMessageEvent::ToolCallStart {
                            content_index: idx,
                            partial: output.clone(),
                        });
                        writer.push(AssistantMessageEvent::ToolCallDelta {
                            content_index: idx,
                            delta: args_delta,
                            partial: output.clone(),
                        });
                        writer.push(AssistantMessageEvent::ToolCallEnd {
                            content_index: idx,
                            tool_call,
                            partial: output.clone(),
                        });
                    }
                }
            }

            if let Some(fr) = cand.get("finishReason").and_then(JsonValue::as_str) {
                output.raw_stop_reason = Some(fr.to_owned());
                output.stop_reason = map_google_stop_reason(fr)?;
                if output
                    .content
                    .iter()
                    .any(|b| matches!(b, AssistantContentBlock::ToolCall(_)))
                    && output.stop_reason == StopReason::Stop
                {
                    output.stop_reason = StopReason::ToolUse;
                }
            }
        }

        if let Some(um) = chunk.get("usageMetadata").and_then(JsonValue::as_object) {
            let prompt_tok = um
                .get("promptTokenCount")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let cached_tok = um
                .get("cachedContentTokenCount")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let cand_tok = um
                .get("candidatesTokenCount")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let thoughts_tok = um
                .get("thoughtsTokenCount")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let total_tok = um
                .get("totalTokenCount")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);

            output.usage = Usage {
                input: prompt_tok.saturating_sub(cached_tok),
                output: cand_tok.saturating_add(thoughts_tok),
                cache_read: cached_tok,
                cache_write: 0,
                cache_write_1h: None,
                reasoning: Some(thoughts_tok),
                total_tokens: total_tok,
                cost: Default::default(),
            };
            calculate_cost(model, &mut output.usage);
        }
    }

    close_open_google_block(&mut open_kind, output, writer);

    if ctx.is_aborted() {
        return Err("Request was aborted".to_owned());
    }
    if output.stop_reason == StopReason::Pending {
        return Err(format!("{stream_label} stream ended without a finish reason"));
    }
    if matches!(output.stop_reason, StopReason::Aborted | StopReason::Error) {
        return Err(match &output.raw_stop_reason {
            Some(raw) => format!("Provider stopped with: {raw}"),
            None => "An unknown error occurred".to_owned(),
        });
    }
    Ok(())
}

pub fn apply_google_simple_thinking(
    model: &Model,
    base: &mut StreamOptions,
    options: &SimpleStreamOptions,
    include_flash_lite: bool,
) -> Result<(), String> {
    let Some(reasoning) = options.reasoning else {
        base.thinking_enabled = Some(false);
        return Ok(());
    };
    let clamped = clamp_thinking_level(model, ModelThinkingLevel::from(reasoning));
    if clamped == ModelThinkingLevel::Off {
        base.thinking_enabled = Some(false);
        return Ok(());
    }
    let resolved = resolve_google_thinking_level(model, clamped)?;
    base.thinking_enabled = Some(true);
    if uses_google_thinking_level(model) {
        base.google_thinking_level = Some(to_google_thinking_level(resolved).to_owned());
    } else {
        let budget = get_google_budget(
            model,
            resolved,
            options.thinking_budgets.as_ref(),
            include_flash_lite,
        );
        base.thinking_budget_tokens = Some(if budget < 0 {
            u32::MAX
        } else {
            u32::try_from(budget).unwrap_or(u32::MAX)
        });
    }
    Ok(())
}
