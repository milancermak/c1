use std::collections::{BTreeMap, BTreeSet};

use rpi_foundation::{JsonObject, JsonValue};
use serde_json::json;

use crate::api::constrained_sampling::{
    GrammarInputBuffer, append_grammar_tool_input_json_delta, close_grammar_tool_input_json,
    get_grammar_tool_input, get_json_schema_tool_parameters, resolve_grammar_constrained_sampling,
    resolve_json_schema_strict_sampling,
};
use crate::api::shared::{ObservedStreamWriter, append_diagnostic, short_hash};
use crate::event_stream::AssistantMessageEvent;
use crate::models::calculate_cost;
use crate::types::{
    AssistantContentBlock, AssistantMessage, Message, Model, ModelInputModality, StopReason,
    TextContent, ThinkingContent, Tool, ToolCall, ToolResultContentBlock, TranscriptContext, Usage,
    UserContent, UserContentBlock,
};
use crate::utils::sanitize_unicode::sanitize_surrogates;
use crate::utils::streaming_json::ToolCallArgumentsStream;
use crate::utils::text::{get_system_message_text, render_system_message_update};
use crate::utils::transcript::{
    TranscriptToolSupport, resolve_transcript, resolve_transcript_tools, transform_messages,
};

pub fn encode_text_signature_v1(id: &str, phase: Option<&str>) -> String {
    match phase {
        Some(p) if !p.is_empty() => json!({ "v": 1, "id": id, "phase": p }).to_string(),
        _ => json!({ "v": 1, "id": id }).to_string(),
    }
}

pub struct ParsedTextSignature {
    pub id: String,
    pub phase: Option<String>,
}

pub fn parse_text_signature(signature: Option<&str>) -> Option<ParsedTextSignature> {
    let sig = signature.filter(|s| !s.is_empty())?;
    if sig.starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<JsonValue>(sig)
        && parsed.get("v").and_then(JsonValue::as_u64) == Some(1)
        && let Some(id) = parsed.get("id").and_then(JsonValue::as_str)
    {
        let phase = parsed
            .get("phase")
            .and_then(JsonValue::as_str)
            .filter(|p| matches!(*p, "commentary" | "final_answer"))
            .map(str::to_owned);
        return Some(ParsedTextSignature {
            id: id.to_owned(),
            phase,
        });
    }
    Some(ParsedTextSignature {
        id: sig.to_owned(),
        phase: None,
    })
}

fn convert_tool_result_output(model: &Model, content: &[ToolResultContentBlock]) -> JsonValue {
    let text_result = content
        .iter()
        .filter_map(|c| match c {
            UserContentBlock::Text(t) => Some(t.text.as_str()),
            UserContentBlock::Image(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let images: Vec<_> = content
        .iter()
        .filter_map(|c| match c {
            UserContentBlock::Image(img) => Some(img),
            UserContentBlock::Text(_) => None,
        })
        .collect();
    let has_text = !text_result.trim().is_empty();

    if images.is_empty() || !model.input.contains(&ModelInputModality::Image) {
        let fallback = if has_text {
            text_result.as_str()
        } else if !images.is_empty() {
            "(see attached image)"
        } else {
            "(no tool output)"
        };
        return JsonValue::String(sanitize_surrogates(fallback));
    }

    let mut out = Vec::new();
    if has_text {
        out.push(json!({
            "type": "input_text",
            "text": sanitize_surrogates(&text_result),
        }));
    }
    for img in images {
        out.push(json!({
            "type": "input_image",
            "detail": "auto",
            "image_url": format!("data:{};base64,{}", img.mime_type, img.data),
        }));
    }
    JsonValue::Array(out)
}

#[derive(Debug, Clone, Copy)]
pub struct ResponsesToolOptions {
    pub default_strict: Option<bool>,
    pub supports_strict_mode: bool,
    pub supports_openai_grammar_tools: bool,
    pub tool_search_result: bool,
}

impl Default for ResponsesToolOptions {
    fn default() -> Self {
        Self {
            default_strict: Some(false),
            supports_strict_mode: true,
            supports_openai_grammar_tools: false,
            tool_search_result: false,
        }
    }
}

pub fn get_responses_tool_support(
    supports_mid_convo_system_messages: bool,
    supports_additional_tools: bool,
    supports_tool_search: bool,
) -> TranscriptToolSupport {
    if supports_mid_convo_system_messages && supports_additional_tools {
        TranscriptToolSupport::Changes
    } else if supports_tool_search {
        TranscriptToolSupport::Additions
    } else {
        TranscriptToolSupport::None
    }
}

fn render_incremental_tools_notice(unavailable: &BTreeSet<String>) -> String {
    let notice = "This is an incremental tools update. Previously declared tools remain available unless explicitly marked unavailable. A tool declared again here is available again, and its latest definition replaces the earlier one.";
    if unavailable.is_empty() {
        notice.to_owned()
    } else {
        let joined = unavailable.iter().cloned().collect::<Vec<_>>().join(", ");
        format!("{notice}\nStill unavailable: {joined}.")
    }
}

fn render_tool_removal_notice(names: &[String]) -> String {
    let bullets = names
        .iter()
        .map(|n| format!("- {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("The following tools are no longer available. Do not call them:\n{bullets}")
}

fn normalize_id_part(part: &str) -> String {
    let mut sanitized: String = part
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.len() > 64 {
        sanitized.truncate(64);
    }
    sanitized.trim_end_matches('_').to_owned()
}

pub struct ConvertResponsesMessagesOptions<'a> {
    pub grammar_tool_input_properties: &'a BTreeMap<String, String>,
    pub supports_mid_convo_system_messages: bool,
    pub supports_additional_tools: bool,
    pub supports_tool_search: bool,
    pub tool_options: ResponsesToolOptions,
    pub configuration_update_effort: Option<&'a str>,
}

pub fn convert_responses_messages(
    model: &Model,
    context: &TranscriptContext,
    allowed_tool_call_providers: &[&str],
    options: &ConvertResponsesMessagesOptions<'_>,
) -> Result<Vec<JsonValue>, String> {
    let normalized_context =
        resolve_transcript(context, options.supports_mid_convo_system_messages);
    let mut messages: Vec<JsonValue> = Vec::new();

    let norm_fn = |id: &str, _target: &Model, source: &AssistantMessage| -> String {
        if !allowed_tool_call_providers.contains(&model.provider.as_str()) {
            return normalize_id_part(id);
        }
        let Some((call_id, item_id)) = id.split_once('|') else {
            return normalize_id_part(id);
        };
        let norm_call = normalize_id_part(call_id);
        let is_foreign = source.provider != model.provider || source.api != model.api;
        let mut norm_item = if is_foreign {
            let hashed = format!("fc_{}", short_hash(item_id));
            hashed.chars().take(64).collect::<String>()
        } else {
            normalize_id_part(item_id)
        };
        if !norm_item.starts_with("fc_") {
            norm_item = normalize_id_part(&format!("fc_{norm_item}"));
        }
        format!("{norm_call}|{norm_item}")
    };

    let transformed = transform_messages(&normalized_context.messages, model, Some(&norm_fn));
    let tool_support = get_responses_tool_support(
        options.supports_mid_convo_system_messages,
        options.supports_additional_tools,
        options.supports_tool_search,
    );
    let transcript_tools = resolve_transcript_tools(&normalized_context.messages, tool_support);

    let supports_dev = model
        .compat
        .as_ref()
        .and_then(|c| c.supports_developer_role)
        .unwrap_or(true);
    let instruction_role = if model.reasoning && supports_dev {
        "developer"
    } else {
        "system"
    };

    let mut declared_additional_tools = false;
    let mut unavailable_tools: BTreeSet<String> = BTreeSet::new();
    let mut msg_index = 0usize;
    let mut system_index = 0usize;

    for (source_index, msg) in transformed.iter().enumerate() {
        let is_leading_system = source_index == 0 && matches!(msg, Message::System(_));
        match msg {
            Message::System(sys) => {
                let anchors_tool_changes = system_index >= transcript_tools.folded_system_messages;
                system_index += 1;

                if anchors_tool_changes {
                    let tools = sys.tools_added.as_deref().unwrap_or(&[]);
                    for t in tools {
                        unavailable_tools.remove(&t.name);
                    }
                    if !tools.is_empty() {
                        match tool_support {
                            TranscriptToolSupport::Changes => {
                                if declared_additional_tools {
                                    messages.push(json!({
                                        "role": instruction_role,
                                        "content": render_incremental_tools_notice(&unavailable_tools),
                                    }));
                                }
                                declared_additional_tools = true;
                                messages.push(json!({
                                    "type": "additional_tools",
                                    "role": "developer",
                                    "tools": convert_responses_tools(tools, options.tool_options)?,
                                }));
                            }
                            TranscriptToolSupport::Additions => {
                                let names: Vec<&str> =
                                    tools.iter().map(|t| t.name.as_str()).collect();
                                let call_id = format!(
                                    "pi_tool_load_{}",
                                    short_hash(&format!("system:{msg_index}:{}", names.join(",")))
                                );
                                messages.push(json!({
                                    "type": "tool_search_call",
                                    "call_id": call_id,
                                    "execution": "client",
                                    "status": "completed",
                                    "arguments": {
                                        "query": names.join(" "),
                                        "limit": names.len(),
                                    },
                                }));
                                let mut ts_opts = options.tool_options;
                                ts_opts.tool_search_result = true;
                                messages.push(json!({
                                    "type": "tool_search_output",
                                    "call_id": call_id,
                                    "execution": "client",
                                    "status": "completed",
                                    "tools": convert_responses_tools(tools, ts_opts)?,
                                }));
                            }
                            TranscriptToolSupport::None => {}
                        }
                    }
                }

                let mut parts = Vec::new();
                let base_text = if is_leading_system {
                    get_system_message_text(sys)
                } else {
                    render_system_message_update(sys)
                };
                if !base_text.is_empty() {
                    parts.push(base_text);
                }
                if anchors_tool_changes {
                    let added_names: BTreeSet<&str> = sys
                        .tools_added
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .map(|t| t.name.as_str())
                        .collect();
                    let removed: Vec<String> = sys
                        .tools_removed
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .filter(|r| !added_names.contains(r.name.as_str()))
                        .map(|r| r.name.clone())
                        .collect();
                    if !removed.is_empty() {
                        parts.push(render_tool_removal_notice(&removed));
                    }
                    for name in removed {
                        unavailable_tools.insert(name);
                    }
                }
                let joined = parts.join("\n\n");
                if !joined.is_empty() {
                    messages.push(json!({
                        "role": instruction_role,
                        "content": sanitize_surrogates(&joined),
                    }));
                }
            }
            Message::Developer(dev) => {
                let text = crate::utils::text::system_content_text(&dev.content, "\n");
                if !text.is_empty() {
                    messages.push(json!({
                        "role": instruction_role,
                        "content": sanitize_surrogates(&text),
                    }));
                }
            }
            Message::User(user) => match &user.content {
                UserContent::Text(s) => {
                    messages.push(json!({
                        "role": "user",
                        "content": [{ "type": "input_text", "text": sanitize_surrogates(s) }],
                    }));
                }
                UserContent::Blocks(items) => {
                    let content: Vec<JsonValue> = items
                        .iter()
                        .map(|item| match item {
                            UserContentBlock::Text(t) => json!({
                                "type": "input_text",
                                "text": sanitize_surrogates(&t.text),
                            }),
                            UserContentBlock::Image(img) => json!({
                                "type": "input_image",
                                "detail": "auto",
                                "image_url": format!("data:{};base64,{}", img.mime_type, img.data),
                            }),
                        })
                        .collect();
                    if !content.is_empty() {
                        messages.push(json!({
                            "role": "user",
                            "content": content,
                        }));
                    }
                }
            },
            Message::Assistant(asst) => {
                let mut output_items: Vec<JsonValue> = Vec::new();
                let is_same_prov_and_api =
                    asst.provider == model.provider && asst.api == model.api;
                let is_same_model = is_same_prov_and_api && asst.model == model.id;
                let is_diff_model = is_same_prov_and_api && asst.model != model.id;
                let mut text_block_idx = 0usize;

                for block in &asst.content {
                    match block {
                        AssistantContentBlock::Thinking(th) => {
                            if let Some(ref sig) = th.thinking_signature
                                && let Ok(item) = serde_json::from_str::<JsonValue>(sig)
                            {
                                output_items.push(item);
                            }
                        }
                        AssistantContentBlock::Text(t) => {
                            let parsed_sig = parse_text_signature(t.text_signature.as_deref());
                            let fallback_id = if text_block_idx == 0 {
                                format!("msg_pi_{msg_index}")
                            } else {
                                format!("msg_pi_{msg_index}_{text_block_idx}")
                            };
                            text_block_idx += 1;
                            let mut msg_id = parsed_sig
                                .as_ref()
                                .map_or(fallback_id, |s| s.id.clone());
                            if msg_id.len() > 64 {
                                msg_id = format!("msg_{}", short_hash(&msg_id));
                            }
                            let mut item = serde_json::Map::new();
                            item.insert("type".to_owned(), JsonValue::String("message".to_owned()));
                            item.insert(
                                "role".to_owned(),
                                JsonValue::String("assistant".to_owned()),
                            );
                            item.insert(
                                "content".to_owned(),
                                json!([{
                                    "type": "output_text",
                                    "text": sanitize_surrogates(&t.text),
                                    "annotations": [],
                                }]),
                            );
                            item.insert(
                                "status".to_owned(),
                                JsonValue::String("completed".to_owned()),
                            );
                            item.insert("id".to_owned(), JsonValue::String(msg_id));
                            if let Some(phase) = parsed_sig.and_then(|s| s.phase) {
                                item.insert("phase".to_owned(), JsonValue::String(phase));
                            }
                            output_items.push(JsonValue::Object(item));
                        }
                        AssistantContentBlock::ToolCall(tc) => {
                            let (call_id, item_id_raw) = match tc.id.split_once('|') {
                                Some((c, i)) => (c, Some(i)),
                                None => (tc.id.as_str(), None),
                            };
                            let custom_prop = options.grammar_tool_input_properties.get(&tc.name);
                            let prefix = if custom_prop.is_none() { "fc_" } else { "ctc_" };
                            let item_id = item_id_raw.filter(|id| {
                                !is_diff_model && id.starts_with(prefix)
                            });

                            if let Some(prop) = custom_prop {
                                let input = get_grammar_tool_input(&tc.name, &tc.arguments, prop)?;
                                let mut item = serde_json::Map::new();
                                item.insert(
                                    "type".to_owned(),
                                    JsonValue::String("custom_tool_call".to_owned()),
                                );
                                if let Some(iid) = item_id {
                                    item.insert("id".to_owned(), JsonValue::String(iid.to_owned()));
                                }
                                item.insert(
                                    "call_id".to_owned(),
                                    JsonValue::String(call_id.to_owned()),
                                );
                                item.insert(
                                    "name".to_owned(),
                                    JsonValue::String(tc.name.clone()),
                                );
                                item.insert(
                                    "input".to_owned(),
                                    JsonValue::String(sanitize_surrogates(&input)),
                                );
                                if is_same_model
                                    && let Some(ref ns) = tc.namespace
                                {
                                    item.insert(
                                        "namespace".to_owned(),
                                        JsonValue::String(ns.clone()),
                                    );
                                }
                                output_items.push(JsonValue::Object(item));
                            } else {
                                let args_json = serde_json::to_string(&tc.arguments)
                                    .unwrap_or_else(|_| "{}".to_owned());
                                let mut item = serde_json::Map::new();
                                item.insert(
                                    "type".to_owned(),
                                    JsonValue::String("function_call".to_owned()),
                                );
                                if let Some(iid) = item_id {
                                    item.insert("id".to_owned(), JsonValue::String(iid.to_owned()));
                                }
                                item.insert(
                                    "call_id".to_owned(),
                                    JsonValue::String(call_id.to_owned()),
                                );
                                item.insert(
                                    "name".to_owned(),
                                    JsonValue::String(tc.name.clone()),
                                );
                                item.insert("arguments".to_owned(), JsonValue::String(args_json));
                                if is_same_model
                                    && let Some(ref ns) = tc.namespace
                                {
                                    item.insert(
                                        "namespace".to_owned(),
                                        JsonValue::String(ns.clone()),
                                    );
                                }
                                output_items.push(JsonValue::Object(item));
                            }
                        }
                    }
                }

                if !output_items.is_empty() {
                    if options.configuration_update_effort.is_some()
                        && is_same_model
                        && let Some(ref prev_eff) = asst.provider_thinking_level
                    {
                        messages.push(json!({
                            "type": "configuration_update",
                            "reasoning": { "effort": prev_eff },
                        }));
                    }
                    messages.extend(output_items);
                }
            }
            Message::ToolResult(tr) => {
                let call_id = tr
                    .tool_call_id
                    .split('|')
                    .next()
                    .unwrap_or(&tr.tool_call_id);
                let out_val = convert_tool_result_output(model, &tr.content);
                let item_type = if options.grammar_tool_input_properties.contains_key(&tr.tool_name)
                {
                    "custom_tool_call_output"
                } else {
                    "function_call_output"
                };
                messages.push(json!({
                    "type": item_type,
                    "call_id": call_id,
                    "output": out_val,
                }));
            }
            Message::ClassifierResult(_) => {}
        }

        if !is_leading_system {
            msg_index += 1;
        }
    }

    if let Some(cfg_eff) = options.configuration_update_effort {
        messages.push(json!({
            "type": "configuration_update",
            "reasoning": { "effort": cfg_eff },
        }));
    }

    Ok(messages)
}

/// Converts tools into OpenAI Responses declarations in exact caller order.
pub fn convert_responses_tools(
    tools: &[Tool],
    options: ResponsesToolOptions,
) -> Result<Vec<JsonValue>, String> {
    let mut out = Vec::with_capacity(tools.len());
    for tool in tools {
        if let Some(grammar) =
            resolve_grammar_constrained_sampling(tool, options.supports_openai_grammar_tools)?
        {
            let mut obj = serde_json::Map::new();
            obj.insert("type".to_owned(), JsonValue::String("custom".to_owned()));
            obj.insert("name".to_owned(), JsonValue::String(tool.name.clone()));
            obj.insert(
                "description".to_owned(),
                JsonValue::String(tool.description.clone()),
            );
            obj.insert(
                "format".to_owned(),
                json!({
                    "type": "grammar",
                    "syntax": grammar.format,
                    "definition": grammar.definition,
                }),
            );
            if options.tool_search_result {
                obj.insert("defer_loading".to_owned(), JsonValue::Bool(true));
            }
            out.push(JsonValue::Object(obj));
            continue;
        }

        let constrained_strict =
            resolve_json_schema_strict_sampling(tool, options.supports_strict_mode, None)?;
        let strict_opt = constrained_strict.or(options.default_strict);
        let params = get_json_schema_tool_parameters(
            tool,
            (strict_opt == Some(true)).then_some(true),
            None,
        )?;

        let mut fn_tool = serde_json::Map::new();
        fn_tool.insert("type".to_owned(), JsonValue::String("function".to_owned()));
        fn_tool.insert("name".to_owned(), JsonValue::String(tool.name.clone()));
        fn_tool.insert(
            "description".to_owned(),
            JsonValue::String(tool.description.clone()),
        );
        fn_tool.insert("parameters".to_owned(), params);
        if options.tool_search_result {
            fn_tool.insert("defer_loading".to_owned(), JsonValue::Bool(true));
        }
        if options.supports_strict_mode {
            match strict_opt {
                Some(b) => {
                    fn_tool.insert("strict".to_owned(), JsonValue::Bool(b));
                }
                None => {
                    fn_tool.insert("strict".to_owned(), JsonValue::Null);
                }
            }
        }
        out.push(JsonValue::Object(fn_tool));
    }
    Ok(out)
}

enum ToolSlotInput {
    Json(Box<ToolCallArgumentsStream>),
    Custom {
        property: String,
        buffer: GrammarInputBuffer,
        unsent: String,
    },
}

enum SlotKind {
    Thinking,
    Text,
    ToolCall(ToolSlotInput),
}

struct OutputSlot {
    content_index: usize,
    kind: SlotKind,
}

fn map_responses_stop_reason(
    status: Option<&str>,
    incomplete_reason: Option<&str>,
) -> Result<(StopReason, Option<String>), String> {
    let Some(st) = status else {
        return Ok((StopReason::Stop, None));
    };
    match st {
        "completed" | "in_progress" | "queued" => Ok((StopReason::Stop, None)),
        "incomplete" => {
            if incomplete_reason == Some("max_output_tokens") {
                Ok((StopReason::Length, None))
            } else {
                let msg = match incomplete_reason {
                    Some(r) => format!("Response incomplete: {r}"),
                    None => "Response incomplete without a provider reason".to_owned(),
                };
                Ok((StopReason::Error, Some(msg)))
            }
        }
        "failed" | "cancelled" => Ok((StopReason::Error, None)),
        other => Err(format!("Unhandled stop reason: {other}")),
    }
}

pub struct ResponsesStreamState<'a> {
    pub saw_terminal: bool,
    slots: BTreeMap<u64, OutputSlot>,
    unfinished_tool_calls: BTreeSet<usize>,
    reasoning_blocks_by_id: BTreeMap<String, usize>,
    grammar_props: &'a BTreeMap<String, String>,
    request_service_tier: Option<&'a str>,
    is_codex: bool,
}

impl<'a> ResponsesStreamState<'a> {
    pub fn new(
        grammar_props: &'a BTreeMap<String, String>,
        request_service_tier: Option<&'a str>,
        is_codex: bool,
    ) -> Self {
        Self {
            saw_terminal: false,
            slots: BTreeMap::new(),
            unfinished_tool_calls: BTreeSet::new(),
            reasoning_blocks_by_id: BTreeMap::new(),
            grammar_props,
            request_service_tier,
            is_codex,
        }
    }

    fn create_slot(
        &mut self,
        output_index: u64,
        item: &JsonValue,
        output: &mut AssistantMessage,
        writer: &ObservedStreamWriter,
    ) {
        let Some(item_obj) = item.as_object() else {
            return;
        };
        match item_obj.get("type").and_then(JsonValue::as_str).unwrap_or("") {
            "reasoning" => {
                output
                    .content
                    .push(AssistantContentBlock::Thinking(ThinkingContent::new("")));
                let c_idx = output.content.len() - 1;
                self.slots.insert(
                    output_index,
                    OutputSlot {
                        content_index: c_idx,
                        kind: SlotKind::Thinking,
                    },
                );
                writer.push(AssistantMessageEvent::ThinkingStart {
                    content_index: c_idx,
                    partial: output.clone(),
                });
            }
            "message" => {
                if item_obj.get("phase").and_then(JsonValue::as_str) == Some("final_answer") {
                    output.stop_reason = StopReason::Stop;
                }
                output
                    .content
                    .push(AssistantContentBlock::Text(TextContent::new("")));
                let c_idx = output.content.len() - 1;
                self.slots.insert(
                    output_index,
                    OutputSlot {
                        content_index: c_idx,
                        kind: SlotKind::Text,
                    },
                );
                writer.push(AssistantMessageEvent::TextStart {
                    content_index: c_idx,
                    partial: output.clone(),
                });
            }
            "function_call" => {
                let call_id = item_obj
                    .get("call_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let item_id = item_obj.get("id").and_then(JsonValue::as_str).unwrap_or("");
                let name = item_obj
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned();
                let namespace = item_obj
                    .get("namespace")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                let mut arg_stream = ToolCallArgumentsStream::new();
                let initial_args = item_obj
                    .get("arguments")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(JsonObject::new, |s| arg_stream.append(s));

                output.content.push(AssistantContentBlock::ToolCall(ToolCall {
                    id: format!("{call_id}|{item_id}"),
                    name,
                    arguments: initial_args,
                    thought_signature: None,
                    namespace,
                    arguments_error: None,
                }));
                let c_idx = output.content.len() - 1;
                self.unfinished_tool_calls.insert(c_idx);
                self.slots.insert(
                    output_index,
                    OutputSlot {
                        content_index: c_idx,
                        kind: SlotKind::ToolCall(ToolSlotInput::Json(Box::new(arg_stream))),
                    },
                );
                writer.push(AssistantMessageEvent::ToolCallStart {
                    content_index: c_idx,
                    partial: output.clone(),
                });
            }
            "custom_tool_call" => {
                let call_id = item_obj
                    .get("call_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let item_id = item_obj.get("id").and_then(JsonValue::as_str).unwrap_or("");
                let name = item_obj
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_owned();
                let namespace = item_obj
                    .get("namespace")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                let prop = self
                    .grammar_props
                    .get(&name)
                    .cloned()
                    .unwrap_or_else(|| "input".to_owned());
                let initial_in = item_obj
                    .get("input")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let mut buffer = GrammarInputBuffer::default();
                let unsent = append_grammar_tool_input_json_delta(&mut buffer, &prop, initial_in)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let mut args = JsonObject::new();
                args.insert(prop.clone(), JsonValue::String(initial_in.to_owned()));

                output.content.push(AssistantContentBlock::ToolCall(ToolCall {
                    id: format!("{call_id}|{item_id}"),
                    name,
                    arguments: args,
                    thought_signature: None,
                    namespace,
                    arguments_error: None,
                }));
                let c_idx = output.content.len() - 1;
                self.unfinished_tool_calls.insert(c_idx);
                self.slots.insert(
                    output_index,
                    OutputSlot {
                        content_index: c_idx,
                        kind: SlotKind::ToolCall(ToolSlotInput::Custom {
                            property: prop,
                            buffer,
                            unsent,
                        }),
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

    pub fn handle_event(
        &mut self,
        event: &JsonValue,
        model: &Model,
        output: &mut AssistantMessage,
        writer: &ObservedStreamWriter,
    ) -> Result<(), String> {
        let Some(ev_obj) = event.as_object() else {
            return Ok(());
        };
        let Some(ev_type) = ev_obj.get("type").and_then(JsonValue::as_str) else {
            return Ok(());
        };
        let out_idx = ev_obj
            .get("output_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);

        match ev_type {
            "response.created" => {
                if let Some(id) = ev_obj
                    .get("response")
                    .and_then(|r| r.get("id"))
                    .and_then(JsonValue::as_str)
                {
                    output.response_id = Some(id.to_owned());
                }
            }
            "response.output_item.added" => {
                if let Some(item) = ev_obj.get("item") {
                    self.create_slot(out_idx, item, output, writer);
                }
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                let delta = ev_obj.get("delta").and_then(JsonValue::as_str).unwrap_or("");
                if let Some(slot) = self.slots.get(&out_idx)
                    && matches!(slot.kind, SlotKind::Thinking)
                    && let Some(AssistantContentBlock::Thinking(th)) =
                        output.content.get_mut(slot.content_index)
                {
                    th.thinking.push_str(delta);
                    writer.push(AssistantMessageEvent::ThinkingDelta {
                        content_index: slot.content_index,
                        delta: delta.to_owned(),
                        partial: output.clone(),
                    });
                }
            }
            "response.reasoning_summary_part.done" => {
                if let Some(slot) = self.slots.get(&out_idx)
                    && matches!(slot.kind, SlotKind::Thinking)
                    && let Some(AssistantContentBlock::Thinking(th)) =
                        output.content.get_mut(slot.content_index)
                {
                    th.thinking.push_str("\n\n");
                    writer.push(AssistantMessageEvent::ThinkingDelta {
                        content_index: slot.content_index,
                        delta: "\n\n".to_owned(),
                        partial: output.clone(),
                    });
                }
            }
            "response.output_text.delta" | "response.refusal.delta" => {
                let delta = ev_obj.get("delta").and_then(JsonValue::as_str).unwrap_or("");
                if let Some(slot) = self.slots.get(&out_idx)
                    && matches!(slot.kind, SlotKind::Text)
                    && let Some(AssistantContentBlock::Text(t)) =
                        output.content.get_mut(slot.content_index)
                {
                    t.text.push_str(delta);
                    writer.push(AssistantMessageEvent::TextDelta {
                        content_index: slot.content_index,
                        delta: delta.to_owned(),
                        partial: output.clone(),
                    });
                }
            }
            "response.function_call_arguments.delta" => {
                let delta = ev_obj.get("delta").and_then(JsonValue::as_str).unwrap_or("");
                if let Some(slot) = self.slots.get_mut(&out_idx)
                    && let SlotKind::ToolCall(ToolSlotInput::Json(ref mut arg_stream)) = slot.kind
                    && let Some(AssistantContentBlock::ToolCall(tc)) =
                        output.content.get_mut(slot.content_index)
                {
                    tc.arguments = arg_stream.append(delta);
                    writer.push(AssistantMessageEvent::ToolCallDelta {
                        content_index: slot.content_index,
                        delta: delta.to_owned(),
                        partial: output.clone(),
                    });
                }
            }
            "response.function_call_arguments.done" => {
                let full_args = ev_obj
                    .get("arguments")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                if let Some(slot) = self.slots.get_mut(&out_idx)
                    && let SlotKind::ToolCall(ToolSlotInput::Json(ref mut arg_stream)) = slot.kind
                    && let Some(AssistantContentBlock::ToolCall(tc)) =
                        output.content.get_mut(slot.content_index)
                {
                    let replaced = arg_stream.replace(full_args);
                    tc.arguments = replaced.arguments;
                    if let Some(delta) = replaced.delta.filter(|d| !d.is_empty()) {
                        writer.push(AssistantMessageEvent::ToolCallDelta {
                            content_index: slot.content_index,
                            delta,
                            partial: output.clone(),
                        });
                    }
                }
            }
            "response.custom_tool_call_input.delta" => {
                let delta = ev_obj.get("delta").and_then(JsonValue::as_str).unwrap_or("");
                if let Some(slot) = self.slots.get_mut(&out_idx)
                    && let SlotKind::ToolCall(ToolSlotInput::Custom {
                        ref property,
                        ref mut buffer,
                        ref mut unsent,
                    }) = slot.kind
                    && let Some(AssistantContentBlock::ToolCall(tc)) =
                        output.content.get_mut(slot.content_index)
                {
                    let json_delta =
                        append_grammar_tool_input_json_delta(buffer, property, delta)?;
                    tc.arguments
                        .insert(property.clone(), JsonValue::String(buffer.input.clone()));
                    let emitted = if unsent.is_empty() {
                        json_delta
                    } else {
                        let mut s = std::mem::take(unsent);
                        if let Some(jd) = json_delta {
                            s.push_str(&jd);
                        }
                        Some(s)
                    };
                    if let Some(d) = emitted {
                        writer.push(AssistantMessageEvent::ToolCallDelta {
                            content_index: slot.content_index,
                            delta: d,
                            partial: output.clone(),
                        });
                    }
                }
            }
            "response.custom_tool_call_input.done" => {
                let final_in = ev_obj.get("input").and_then(JsonValue::as_str);
                if let Some(slot) = self.slots.get_mut(&out_idx)
                    && let SlotKind::ToolCall(ToolSlotInput::Custom {
                        ref property,
                        ref mut buffer,
                        ref mut unsent,
                    }) = slot.kind
                    && let Some(AssistantContentBlock::ToolCall(tc)) =
                        output.content.get_mut(slot.content_index)
                {
                    let json_delta = close_grammar_tool_input_json(buffer, property, final_in)?;
                    tc.arguments
                        .insert(property.clone(), JsonValue::String(buffer.input.clone()));
                    let emitted = if unsent.is_empty() {
                        json_delta
                    } else {
                        let mut s = std::mem::take(unsent);
                        if let Some(jd) = json_delta {
                            s.push_str(&jd);
                        }
                        Some(s)
                    };
                    if let Some(d) = emitted {
                        writer.push(AssistantMessageEvent::ToolCallDelta {
                            content_index: slot.content_index,
                            delta: d,
                            partial: output.clone(),
                        });
                    }
                }
            }
            "response.output_item.done" => {
                let Some(item) = ev_obj.get("item") else {
                    return Ok(());
                };
                let Some(item_obj) = item.as_object() else {
                    return Ok(());
                };
                if item_obj.get("type").and_then(JsonValue::as_str) == Some("message")
                    && item_obj.get("phase").and_then(JsonValue::as_str) == Some("final_answer")
                {
                    output.stop_reason = StopReason::Stop;
                }
                if !self.slots.contains_key(&out_idx) {
                    self.create_slot(out_idx, item, output, writer);
                }
                let Some(mut slot) = self.slots.remove(&out_idx) else {
                    return Ok(());
                };
                let c_idx = slot.content_index;
                match (
                    item_obj.get("type").and_then(JsonValue::as_str).unwrap_or(""),
                    &mut slot.kind,
                ) {
                    ("reasoning", SlotKind::Thinking) => {
                        let summary_text = item_obj
                            .get("summary")
                            .and_then(JsonValue::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|s| s.get("text").and_then(JsonValue::as_str))
                                    .collect::<Vec<_>>()
                                    .join("\n\n")
                            })
                            .unwrap_or_default();
                        let content_text = item_obj
                            .get("content")
                            .and_then(JsonValue::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|c| c.get("text").and_then(JsonValue::as_str))
                                    .collect::<Vec<_>>()
                                    .join("\n\n")
                            })
                            .unwrap_or_default();

                        if let Some(AssistantContentBlock::Thinking(th)) =
                            output.content.get_mut(c_idx)
                        {
                            if !summary_text.is_empty() {
                                th.thinking = summary_text;
                            } else if !content_text.is_empty() {
                                th.thinking = content_text;
                            }
                            th.thinking_signature = Some(item.to_string());
                            if let Some(id) = item_obj.get("id").and_then(JsonValue::as_str) {
                                self.reasoning_blocks_by_id.insert(id.to_owned(), c_idx);
                            }
                            let content = th.thinking.clone();
                            writer.push(AssistantMessageEvent::ThinkingEnd {
                                content_index: c_idx,
                                content,
                                partial: output.clone(),
                            });
                        }
                    }
                    ("message", SlotKind::Text) => {
                        let full_text = item_obj
                            .get("content")
                            .and_then(JsonValue::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|c| {
                                        if c.get("type").and_then(JsonValue::as_str)
                                            == Some("output_text")
                                        {
                                            c.get("text").and_then(JsonValue::as_str)
                                        } else {
                                            c.get("refusal").and_then(JsonValue::as_str)
                                        }
                                    })
                                    .collect::<String>()
                            })
                            .unwrap_or_default();
                        let item_id = item_obj.get("id").and_then(JsonValue::as_str).unwrap_or("");
                        let phase = item_obj.get("phase").and_then(JsonValue::as_str);

                        if let Some(AssistantContentBlock::Text(t)) = output.content.get_mut(c_idx)
                        {
                            if !full_text.is_empty() {
                                t.text = full_text;
                            }
                            let final_text = t.text.clone();
                            t.text_signature = Some(encode_text_signature_v1(item_id, phase));
                            writer.push(AssistantMessageEvent::TextEnd {
                                content_index: c_idx,
                                content: final_text,
                                partial: output.clone(),
                            });
                        }
                    }
                    ("function_call", SlotKind::ToolCall(ToolSlotInput::Json(arg_stream))) => {
                        if let Some(args_str) =
                            item_obj.get("arguments").and_then(JsonValue::as_str)
                            && !args_str.is_empty()
                        {
                            arg_stream.replace(args_str);
                        }
                        let parsed = arg_stream.finish();
                        self.unfinished_tool_calls.remove(&c_idx);
                        if let Some(AssistantContentBlock::ToolCall(tc)) =
                            output.content.get_mut(c_idx)
                        {
                            tc.arguments = parsed.arguments;
                            tc.arguments_error = parsed.arguments_error;
                            if let Some(ns) =
                                item_obj.get("namespace").and_then(JsonValue::as_str)
                            {
                                tc.namespace = Some(ns.to_owned());
                            }
                            let call = tc.clone();
                            writer.push(AssistantMessageEvent::ToolCallEnd {
                                content_index: c_idx,
                                tool_call: call,
                                partial: output.clone(),
                            });
                        }
                    }
                    (
                        "custom_tool_call",
                        SlotKind::ToolCall(ToolSlotInput::Custom {
                            property,
                            buffer,
                            unsent,
                        }),
                    ) => {
                        let final_in = item_obj.get("input").and_then(JsonValue::as_str);
                        let json_delta =
                            close_grammar_tool_input_json(buffer, property, final_in)?;
                        self.unfinished_tool_calls.remove(&c_idx);
                        let mut call_and_delta: Option<(Option<String>, ToolCall)> = None;
                        if let Some(AssistantContentBlock::ToolCall(tc)) =
                            output.content.get_mut(c_idx)
                        {
                            tc.arguments
                                .insert(property.clone(), JsonValue::String(buffer.input.clone()));
                            if let Some(ns) =
                                item_obj.get("namespace").and_then(JsonValue::as_str)
                            {
                                tc.namespace = Some(ns.to_owned());
                            }
                            let emitted = if unsent.is_empty() {
                                json_delta
                            } else {
                                let mut s = std::mem::take(unsent);
                                if let Some(jd) = json_delta {
                                    s.push_str(&jd);
                                }
                                Some(s)
                            };
                            call_and_delta = Some((emitted, tc.clone()));
                        }
                        if let Some((emitted, call)) = call_and_delta {
                            if let Some(d) = emitted {
                                writer.push(AssistantMessageEvent::ToolCallDelta {
                                    content_index: c_idx,
                                    delta: d,
                                    partial: output.clone(),
                                });
                            }
                            writer.push(AssistantMessageEvent::ToolCallEnd {
                                content_index: c_idx,
                                tool_call: call,
                                partial: output.clone(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            "response.completed" | "response.incomplete" | "response.done" => {
                self.saw_terminal = true;
                let resp = ev_obj.get("response");
                if let Some(end_turn) = resp
                    .and_then(|r| r.get("end_turn"))
                    .and_then(JsonValue::as_bool)
                {
                    output.end_turn = Some(end_turn);
                }
                if let Some(resp_items) = resp
                    .and_then(|r| r.get("output"))
                    .and_then(JsonValue::as_array)
                {
                    self.backfill_reasoning_signatures(resp_items, output);
                }
                if let Some(trans) = resp
                    .and_then(|r| r.get("input_transformations"))
                    .and_then(JsonValue::as_array)
                {
                    append_reasoning_removals(output, trans);
                }
                if let Some(id) = resp
                    .and_then(|r| r.get("id"))
                    .and_then(JsonValue::as_str)
                {
                    output.response_id = Some(id.to_owned());
                }
                if let Some(resp_model) = resp
                    .and_then(|r| r.get("model"))
                    .and_then(JsonValue::as_str)
                    .filter(|m| !m.is_empty() && *m != model.id)
                {
                    output.response_model = Some(resp_model.to_owned());
                }
                if let Some(u) = resp
                    .and_then(|r| r.get("usage"))
                    .and_then(JsonValue::as_object)
                {
                    let cached = u
                        .get("input_tokens_details")
                        .and_then(|d| d.get("cached_tokens"))
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                    let cache_write = u
                        .get("input_tokens_details")
                        .and_then(|d| d.get("cache_write_tokens"))
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                    let raw_in = u.get("input_tokens").and_then(JsonValue::as_u64).unwrap_or(0);
                    let out_tok = u.get("output_tokens").and_then(JsonValue::as_u64).unwrap_or(0);
                    let reasoning_tok = u
                        .get("output_tokens_details")
                        .and_then(|d| d.get("reasoning_tokens"))
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                    let total_tok = u.get("total_tokens").and_then(JsonValue::as_u64).unwrap_or(0);

                    output.usage = Usage {
                        input: raw_in.saturating_sub(cached).saturating_sub(cache_write),
                        output: out_tok,
                        cache_read: cached,
                        cache_write,
                        cache_write_1h: None,
                        reasoning: Some(reasoning_tok),
                        total_tokens: total_tok,
                        cost: Default::default(),
                    };
                }
                calculate_cost(model, &mut output.usage);
                let resp_tier = resp
                    .and_then(|r| r.get("service_tier"))
                    .and_then(JsonValue::as_str);
                let effective_tier = if self.is_codex
                    && resp_tier == Some("default")
                    && matches!(self.request_service_tier, Some("flex" | "priority"))
                {
                    self.request_service_tier
                } else {
                    resp_tier.or(self.request_service_tier)
                };
                apply_service_tier_pricing(&mut output.usage, effective_tier, model, self.is_codex);

                let raw_status = resp
                    .and_then(|r| r.get("status"))
                    .and_then(JsonValue::as_str);
                let status = if self.is_codex {
                    raw_status.filter(|s| {
                        matches!(
                            *s,
                            "completed"
                                | "incomplete"
                                | "failed"
                                | "cancelled"
                                | "queued"
                                | "in_progress"
                        )
                    })
                } else {
                    raw_status
                };
                let inc_reason = resp
                    .and_then(|r| r.get("incomplete_details"))
                    .and_then(|d| d.get("reason"))
                    .and_then(JsonValue::as_str);
                output.raw_stop_reason = match (status, inc_reason) {
                    (Some(st), Some(ir)) => Some(format!("{st}.{ir}")),
                    (Some(st), None) => Some(st.to_owned()),
                    (None, Some(ir)) => Some(ir.to_owned()),
                    (None, None) => None,
                };
                let (mapped_stop, err_msg) = map_responses_stop_reason(status, inc_reason)?;
                output.stop_reason = mapped_stop;
                output.error_message = err_msg;
                if output
                    .content
                    .iter()
                    .any(|b| matches!(b, AssistantContentBlock::ToolCall(_)))
                    && output.stop_reason == StopReason::Stop
                {
                    output.stop_reason = StopReason::ToolUse;
                }
            }
            "error" => {
                let code = ev_obj
                    .get("code")
                    .and_then(JsonValue::as_str)
                    .or_else(|| {
                        ev_obj
                            .get("error")
                            .and_then(|e| e.get("code"))
                            .and_then(JsonValue::as_str)
                    })
                    .unwrap_or("unknown");
                let msg = ev_obj
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .or_else(|| {
                        ev_obj
                            .get("error")
                            .and_then(|e| e.get("message"))
                            .and_then(JsonValue::as_str)
                    })
                    .unwrap_or("Unknown error");
                return Err(if self.is_codex {
                    format!("Codex error: {msg}")
                } else {
                    format!("Error Code {code}: {msg}")
                });
            }
            "response.failed" => {
                self.saw_terminal = true;
                let resp = ev_obj.get("response");
                output.raw_stop_reason = resp
                    .and_then(|r| r.get("status"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                let err_obj = resp.and_then(|r| r.get("error"));
                let inc = resp
                    .and_then(|r| r.get("incomplete_details"))
                    .and_then(|d| d.get("reason"))
                    .and_then(JsonValue::as_str);
                let msg = if let Some(eo) = err_obj.and_then(JsonValue::as_object) {
                    let code = eo.get("code").and_then(JsonValue::as_str).unwrap_or("unknown");
                    let m = eo
                        .get("message")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("no message");
                    if self.is_codex {
                        m.to_owned()
                    } else {
                        format!("{code}: {m}")
                    }
                } else if let Some(r) = inc {
                    format!("incomplete: {r}")
                } else {
                    "Unknown error (no error details in response)".to_owned()
                };
                return Err(msg);
            }
            _ => {}
        }
        Ok(())
    }

    fn backfill_reasoning_signatures(
        &self,
        response_output: &[JsonValue],
        output: &mut AssistantMessage,
    ) {
        for item in response_output {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if obj.get("type").and_then(JsonValue::as_str) != Some("reasoning") {
                continue;
            }
            let Some(enc) = obj.get("encrypted_content").and_then(JsonValue::as_str) else {
                continue;
            };
            let Some(id) = obj.get("id").and_then(JsonValue::as_str) else {
                continue;
            };
            let Some(&c_idx) = self.reasoning_blocks_by_id.get(id) else {
                continue;
            };
            if let Some(AssistantContentBlock::Thinking(th)) = output.content.get_mut(c_idx)
                && let Some(ref sig) = th.thinking_signature
                && let Ok(mut stored) = serde_json::from_str::<JsonValue>(sig)
                && let Some(stored_obj) = stored.as_object_mut()
                && stored_obj
                    .get("encrypted_content")
                    .and_then(JsonValue::as_str)
                    .is_none_or(str::is_empty)
            {
                stored_obj.insert(
                    "encrypted_content".to_owned(),
                    JsonValue::String(enc.to_owned()),
                );
                th.thinking_signature = Some(stored.to_string());
            }
        }
    }

    pub fn validate_completion(&self, output: &AssistantMessage, label: &str) -> Result<(), String> {
        if !self.saw_terminal {
            return Err(format!(
                "{label} stream ended before a terminal response event"
            ));
        }
        if output.stop_reason == StopReason::ToolUse {
            for &c_idx in &self.unfinished_tool_calls {
                if let Some(AssistantContentBlock::ToolCall(tc)) = output.content.get(c_idx) {
                    return Err(format!(
                        "{label} stream completed with an unfinished tool call: {} ({})",
                        tc.name, tc.id
                    ));
                }
            }
        }
        Ok(())
    }
}

fn append_reasoning_removals(output: &mut AssistantMessage, transformations: &[JsonValue]) {
    let removals: Vec<JsonValue> = transformations
        .iter()
        .filter_map(|t| {
            let obj = t.as_object()?;
            if obj.get("type").and_then(JsonValue::as_str) == Some("reasoning")
                && obj.get("action").and_then(JsonValue::as_str) == Some("removed")
                && obj.get("reason").and_then(JsonValue::as_str) != Some("turn_boundary")
            {
                Some(json!({
                    "type": obj.get("type"),
                    "id": obj.get("id"),
                    "action": obj.get("action"),
                    "reason": obj.get("reason"),
                }))
            } else {
                None
            }
        })
        .collect();
    if removals.is_empty() {
        return;
    }
    append_diagnostic(
        output,
        "openai_input_transformations",
        "OpenAI withheld replayed reasoning items",
        Some(json!({ "transformations": removals })),
    );
}

pub fn apply_service_tier_pricing(
    usage: &mut Usage,
    service_tier: Option<&str>,
    model: &Model,
    is_codex: bool,
) {
    let mult = match service_tier {
        Some("flex") => 0.5,
        Some("priority") => {
            if model.id == "gpt-5.5" {
                2.5
            } else {
                2.0
            }
        }
        Some("fast") if !is_codex => {
            if model.id == "gpt-5.5" {
                2.5
            } else {
                2.0
            }
        }
        _ => 1.0,
    };
    if (mult - 1.0_f64).abs() < f64::EPSILON {
        return;
    }
    usage.cost.input *= mult;
    usage.cost.output *= mult;
    usage.cost.cache_read *= mult;
    usage.cost.cache_write *= mult;
    usage.cost.total =
        usage.cost.input + usage.cost.output + usage.cost.cache_read + usage.cost.cache_write;
}
