use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::types::{
    AssistantContentBlock, AssistantMessage, ImageContent, Message, Model, ModelInputModality,
    StopReason, StreamContext, SystemContent, SystemMessage, TextContent, Tool, ToolCall,
    ToolReference, ToolResultContentBlock, ToolResultMessage, TranscriptContext, UserContent,
    UserContentBlock,
};
use crate::utils::text::{get_system_message_text, system_content_text};

const NON_VISION_USER_IMAGE_PLACEHOLDER: &str = "(image omitted: model does not support images)";
const NON_VISION_TOOL_IMAGE_PLACEHOLDER: &str =
    "(tool image omitted: model does not support images)";
const ERROR_TOOL_IMAGE_PLACEHOLDER: &str = "(image attached after the tool results)";

/// Builds the leading `SystemMessage` when `system_prompt` or `tools` is non-empty.
pub fn create_initial_system_message(
    system_prompt: Option<&str>,
    tools: Option<&[Tool]>,
) -> Option<SystemMessage> {
    let has_prompt = system_prompt.is_some_and(|s| !s.is_empty());
    let has_tools = tools.is_some_and(|t| !t.is_empty());
    if !has_prompt && !has_tools {
        return None;
    }
    Some(SystemMessage {
        content: SystemContent::Text(system_prompt.unwrap_or("").to_owned()),
        sections: None,
        tools_added: if has_tools {
            tools.map(<[Tool]>::to_vec)
        } else {
            None
        },
        tools_removed: None,
        timestamp: 0,
    })
}

/// Folds `StreamContext.system_prompt` and `StreamContext.tools` into a leading `SystemMessage`.
pub fn normalize_context(context: &StreamContext) -> TranscriptContext {
    let initial = create_initial_system_message(
        context.system_prompt.as_deref(),
        context.tools.as_deref(),
    );
    let mut messages = Vec::with_capacity(context.messages.len() + usize::from(initial.is_some()));
    if let Some(sys) = initial {
        messages.push(Message::System(sys));
    }
    messages.extend(context.messages.iter().cloned());
    TranscriptContext::from_normalized(messages)
}

pub fn get_initial_system_message(messages: &[Message]) -> Option<&SystemMessage> {
    match messages.first() {
        Some(Message::System(sys)) => Some(sys),
        _ => None,
    }
}

pub fn without_initial_system_message(messages: &[Message]) -> &[Message] {
    if get_initial_system_message(messages).is_some() {
        messages.get(1..).unwrap_or(&[])
    } else {
        messages
    }
}

/// Resolves the active tool declarations after replaying every `SystemMessage` delta in order.
pub fn get_current_tools(messages: &[Message]) -> Vec<Tool> {
    let mut order: Vec<String> = Vec::new();
    let mut by_name: BTreeMap<String, Tool> = BTreeMap::new();

    for msg in messages {
        let Message::System(sys) = msg else {
            continue;
        };
        for removed in sys.tools_removed.as_deref().unwrap_or(&[]) {
            by_name.remove(&removed.name);
            order.retain(|n| n != &removed.name);
        }
        for added in sys.tools_added.as_deref().unwrap_or(&[]) {
            if !by_name.contains_key(&added.name) {
                order.push(added.name.clone());
            } else {
                // JS `Map.set` preserves insertion order when overwriting; keep existing position.
            }
            by_name.insert(added.name.clone(), added.clone());
        }
    }

    order
        .into_iter()
        .filter_map(|name| by_name.remove(&name))
        .collect()
}

/// Replays every `SystemMessage` into a single consolidated leading `SystemMessage`.
pub fn get_current_system_message(messages: &[Message]) -> Option<SystemMessage> {
    let mut content_parts: Vec<String> = Vec::new();
    let mut sections: BTreeMap<String, String> = BTreeMap::new();
    let mut first_timestamp: Option<i64> = None;

    for msg in messages {
        let Message::System(sys) = msg else {
            continue;
        };
        if first_timestamp.is_none() {
            first_timestamp = Some(sys.timestamp);
        }
        let text = system_content_text(&sys.content, "\n");
        if !text.is_empty() {
            content_parts.push(text);
        }
        if let Some(sec_map) = &sys.sections {
            for (name, val) in sec_map {
                match val {
                    None => {
                        sections.remove(name);
                    }
                    Some(v) => {
                        sections.insert(name.clone(), v.clone());
                    }
                }
            }
        }
    }

    let tools = get_current_tools(messages);
    if first_timestamp.is_none() && tools.is_empty() {
        return None;
    }

    let mapped_sections = if sections.is_empty() {
        None
    } else {
        Some(
            sections
                .into_iter()
                .map(|(k, v)| (k, Some(v)))
                .collect::<BTreeMap<_, _>>(),
        )
    };

    Some(SystemMessage {
        content: SystemContent::Text(content_parts.join("\n\n")),
        sections: mapped_sections,
        tools_added: (!tools.is_empty()).then_some(tools),
        tools_removed: None,
        timestamp: first_timestamp.unwrap_or(0),
    })
}

pub fn get_current_system_prompt(messages: &[Message]) -> String {
    get_current_system_message(messages)
        .map(|m| get_system_message_text(&m))
        .unwrap_or_default()
}

/// Rebuilds the transcript so a single consolidated `SystemMessage` leads and all later
/// mid-conversation `SystemMessage`s are folded into it (`collapseSystemMessages` / `leadWithSystem`).
pub fn collapse_system_messages(context: &TranscriptContext) -> TranscriptContext {
    let head = get_current_system_message(&context.messages);
    let mut out = Vec::with_capacity(context.messages.len());
    if let Some(sys) = head {
        out.push(Message::System(sys));
    }
    for msg in &context.messages {
        if !matches!(msg, Message::System(_)) {
            out.push(msg.clone());
        }
    }
    TranscriptContext::from_normalized(out)
}

/// Alias matching spike terminology (`lead_with_system`).
pub fn lead_with_system(context: &TranscriptContext) -> TranscriptContext {
    collapse_system_messages(context)
}

/// Preserves mid-conversation `SystemMessage`s when supported, otherwise collapses them to lead.
pub fn resolve_transcript(
    context: &TranscriptContext,
    supports_mid_convo_system_messages: bool,
) -> TranscriptContext {
    if supports_mid_convo_system_messages {
        context.clone()
    } else {
        collapse_system_messages(context)
    }
}

pub fn to_tool_declaration(tool: &Tool) -> Tool {
    Tool {
        name: tool.name.clone(),
        description: tool.description.clone(),
        parameters: tool.parameters.clone(),
        constrained_sampling: tool.constrained_sampling.clone(),
    }
}

/// Compares two tool declarations structurally via canonical JSON value equality.
pub fn declarations_equal(left: &Tool, right: &Tool) -> bool {
    let l_val = serde_json::to_value(to_tool_declaration(left)).ok();
    let r_val = serde_json::to_value(to_tool_declaration(right)).ok();
    l_val.is_some() && l_val == r_val
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ToolStateChanges {
    pub tools_added: Vec<Tool>,
    pub tools_removed: Vec<ToolReference>,
}

pub fn get_tool_state_changes(previous: &[Tool], current: &[Tool]) -> ToolStateChanges {
    let prev_map: BTreeMap<&str, &Tool> = previous.iter().map(|t| (t.name.as_str(), t)).collect();
    let curr_map: BTreeMap<&str, &Tool> = current.iter().map(|t| (t.name.as_str(), t)).collect();

    let tools_added = current
        .iter()
        .filter(|tool| match prev_map.get(tool.name.as_str()) {
            None => true,
            Some(prev) => !declarations_equal(prev, tool),
        })
        .map(to_tool_declaration)
        .collect();

    let tools_removed = previous
        .iter()
        .filter(|tool| match curr_map.get(tool.name.as_str()) {
            None => true,
            Some(curr) => !declarations_equal(tool, curr),
        })
        .map(|tool| ToolReference {
            name: tool.name.clone(),
        })
        .collect();

    ToolStateChanges {
        tools_added,
        tools_removed,
    }
}

pub fn get_declared_tools(messages: &[Message]) -> Vec<Tool> {
    let mut order: Vec<String> = Vec::new();
    let mut defs: BTreeMap<String, Tool> = BTreeMap::new();
    for msg in messages {
        let Message::System(sys) = msg else {
            continue;
        };
        for tool in sys.tools_added.as_deref().unwrap_or(&[]) {
            if !defs.contains_key(&tool.name) {
                order.push(tool.name.clone());
            }
            defs.insert(tool.name.clone(), tool.clone());
        }
    }
    order
        .into_iter()
        .filter_map(|name| defs.remove(&name))
        .collect()
}

pub fn has_tool_redefinitions(messages: &[Message]) -> bool {
    let mut declared: BTreeMap<String, Tool> = BTreeMap::new();
    for msg in messages {
        let Message::System(sys) = msg else {
            continue;
        };
        for tool in sys.tools_added.as_deref().unwrap_or(&[]) {
            if let Some(prev) = declared.get(&tool.name)
                && !declarations_equal(prev, tool)
            {
                return true;
            }
            declared.insert(tool.name.clone(), tool.clone());
        }
    }
    false
}

fn find_last_non_additive_tool_change(system_messages: &[&SystemMessage]) -> Option<usize> {
    let mut declared = BTreeSet::new();
    let mut last = None;
    for (idx, sys) in system_messages.iter().enumerate() {
        if sys.tools_removed.as_ref().is_some_and(|r| !r.is_empty()) {
            last = Some(idx);
        }
        for tool in sys.tools_added.as_deref().unwrap_or(&[]) {
            if !declared.insert(tool.name.clone()) {
                last = Some(idx);
            }
        }
    }
    last
}

pub fn has_non_additive_tool_changes(messages: &[Message]) -> bool {
    let sys_msgs: Vec<&SystemMessage> = messages
        .iter()
        .filter_map(|m| match m {
            Message::System(s) => Some(s),
            _ => None,
        })
        .collect();
    find_last_non_additive_tool_change(&sys_msgs).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranscriptToolSupport {
    None,
    Additions,
    Changes,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TranscriptToolResolution {
    pub request_tools: Vec<Tool>,
    pub folded_system_messages: usize,
}

pub fn resolve_transcript_tools(
    messages: &[Message],
    support: TranscriptToolSupport,
) -> TranscriptToolResolution {
    let sys_msgs: Vec<Message> = messages
        .iter()
        .filter(|m| matches!(m, Message::System(_)))
        .cloned()
        .collect();

    match support {
        TranscriptToolSupport::None => TranscriptToolResolution {
            request_tools: get_current_tools(&sys_msgs),
            folded_system_messages: sys_msgs.len(),
        },
        TranscriptToolSupport::Changes => TranscriptToolResolution {
            request_tools: Vec::new(),
            folded_system_messages: 0,
        },
        TranscriptToolSupport::Additions => {
            let sys_refs: Vec<&SystemMessage> = sys_msgs
                .iter()
                .filter_map(|m| match m {
                    Message::System(s) => Some(s),
                    _ => None,
                })
                .collect();
            let min_fold = usize::from(get_initial_system_message(messages).is_some());
            let non_add = find_last_non_additive_tool_change(&sys_refs).map_or(0, |idx| idx + 1);
            let folded = min_fold.max(non_add);
            let prefix = sys_msgs.get(..folded).unwrap_or(&[]);
            TranscriptToolResolution {
                request_tools: get_current_tools(prefix),
                folded_system_messages: folded,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitErrorToolImages {
    pub content: Vec<ToolResultContentBlock>,
    pub caption: String,
    pub images: Vec<ImageContent>,
}

/// Splits images out of error `ToolResultMessage`s for APIs that reject images inside error results.
pub fn split_error_tool_result_images(msg: &ToolResultMessage) -> Option<SplitErrorToolImages> {
    if !msg.is_error {
        return None;
    }
    let images: Vec<ImageContent> = msg
        .content
        .iter()
        .filter_map(|b| match b {
            UserContentBlock::Image(img) => Some(img.clone()),
            UserContentBlock::Text(_) => None,
        })
        .collect();
    if images.is_empty() {
        return None;
    }
    Some(SplitErrorToolImages {
        content: replace_images_with_placeholder(&msg.content, ERROR_TOOL_IMAGE_PLACEHOLDER),
        caption: format!(
            "Images from the error result of tool call {} ({}):",
            msg.tool_call_id, msg.tool_name
        ),
        images,
    })
}

fn replace_images_with_placeholder(
    content: &[UserContentBlock],
    placeholder: &str,
) -> Vec<UserContentBlock> {
    let mut result = Vec::with_capacity(content.len());
    let mut prev_was_placeholder = false;
    for block in content {
        match block {
            UserContentBlock::Image(_) => {
                if !prev_was_placeholder {
                    result.push(UserContentBlock::Text(TextContent::new(placeholder)));
                }
                prev_was_placeholder = true;
            }
            UserContentBlock::Text(t) => {
                prev_was_placeholder = t.text == placeholder;
                result.push(UserContentBlock::Text(t.clone()));
            }
        }
    }
    result
}

/// Default cross-provider tool-call ID sanitizer (`^[a-zA-Z0-9_-]{1,64}$`).
pub fn sanitize_tool_call_id(raw_id: &str) -> String {
    let mut cleaned: String = raw_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        cleaned.push_str("call_0");
    }
    if cleaned.len() > 64 {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(raw_id.as_bytes());
        let suffix = hex::encode(&hasher.finalize()[..6]);
        cleaned.truncate(51);
        cleaned.push('_');
        cleaned.push_str(&suffix);
    }
    cleaned
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Custom tool-call ID normalizer callback signature for cross-model transcript transforms.
pub type ToolCallIdNormalizer<'a> = &'a dyn Fn(&str, &Model, &AssistantMessage) -> String;

/// Transforms transcript messages for `model`, matching upstream `api/transform-messages.js`:
/// - Downgrades unsupported image blocks on non-vision models
/// - Drops cross-model thinking blocks (or converts to text when `requires_thinking_as_text`),
///   strips foreign signatures, and normalizes cross-model tool-call IDs
/// - Drops errored/aborted assistant turns
/// - Inserts synthetic error `ToolResultMessage`s for orphaned tool calls while preserving
///   transparent mid-turn `SystemMessage` ordering.
pub fn transform_messages(
    messages: &[Message],
    model: &Model,
    normalize_tool_call_id: Option<ToolCallIdNormalizer<'_>>,
) -> Vec<Message> {
    let supports_images = model.input.contains(&ModelInputModality::Image);
    let requires_thinking_as_text = model
        .compat
        .as_ref()
        .and_then(|c| c.requires_thinking_as_text)
        == Some(true);

    let mut tool_call_id_map: BTreeMap<String, String> = BTreeMap::new();
    let mut first_pass: Vec<Message> = Vec::with_capacity(messages.len());

    for msg in messages {
        match msg {
            Message::System(_) | Message::Developer(_) | Message::ClassifierResult(_) => {
                first_pass.push(msg.clone());
            }
            Message::User(user) => {
                if supports_images {
                    first_pass.push(Message::User(user.clone()));
                } else {
                    let next_content = match &user.content {
                        UserContent::Text(s) => UserContent::Text(s.clone()),
                        UserContent::Blocks(blocks) => UserContent::Blocks(
                            replace_images_with_placeholder(
                                blocks,
                                NON_VISION_USER_IMAGE_PLACEHOLDER,
                            ),
                        ),
                    };
                    let mut copy = user.clone();
                    copy.content = next_content;
                    first_pass.push(Message::User(copy));
                }
            }
            Message::ToolResult(tr) => {
                let mut copy = tr.clone();
                if !supports_images {
                    copy.content = replace_images_with_placeholder(
                        &copy.content,
                        NON_VISION_TOOL_IMAGE_PLACEHOLDER,
                    );
                }
                if let Some(mapped_id) = tool_call_id_map.get(&copy.tool_call_id) {
                    copy.tool_call_id = mapped_id.clone();
                }
                first_pass.push(Message::ToolResult(copy));
            }
            Message::Assistant(asst) => {
                let is_same_model = asst.provider == model.provider
                    && asst.api == model.api
                    && asst.model == model.id;

                let mut next_blocks = Vec::with_capacity(asst.content.len());
                for block in &asst.content {
                    match block {
                        AssistantContentBlock::Thinking(thinking) => {
                            if !is_same_model {
                                if requires_thinking_as_text
                                    && thinking.redacted != Some(true)
                                    && !thinking.thinking.trim().is_empty()
                                {
                                    next_blocks.push(AssistantContentBlock::Text(TextContent::new(
                                        thinking.thinking.clone(),
                                    )));
                                }
                                continue;
                            }
                            if thinking.redacted == Some(true)
                                || thinking.thinking_signature.is_some()
                                || !thinking.thinking.trim().is_empty()
                            {
                                next_blocks
                                    .push(AssistantContentBlock::Thinking(thinking.clone()));
                            }
                        }
                        AssistantContentBlock::Text(text) => {
                            if is_same_model {
                                next_blocks.push(AssistantContentBlock::Text(text.clone()));
                            } else {
                                next_blocks
                                    .push(AssistantContentBlock::Text(TextContent::new(
                                        text.text.clone(),
                                    )));
                            }
                        }
                        AssistantContentBlock::ToolCall(tc) => {
                            let mut next_tc = tc.clone();
                            if !is_same_model {
                                next_tc.thought_signature = None;
                                let normalized = match normalize_tool_call_id {
                                    Some(f) => f(&tc.id, model, asst),
                                    None => sanitize_tool_call_id(&tc.id),
                                };
                                if normalized != tc.id {
                                    tool_call_id_map.insert(tc.id.clone(), normalized.clone());
                                    next_tc.id = normalized;
                                }
                            }
                            next_blocks.push(AssistantContentBlock::ToolCall(next_tc));
                        }
                    }
                }

                let mut copy = asst.clone();
                copy.content = next_blocks;
                first_pass.push(Message::Assistant(copy));
            }
        }
    }

    // Second pass: skip errored/aborted assistant messages and synthesize missing tool results.
    let mut result: Vec<Message> = Vec::with_capacity(first_pass.len());
    let mut pending_tool_calls: Vec<ToolCall> = Vec::new();
    let mut existing_result_ids: BTreeSet<String> = BTreeSet::new();
    let mut held_system_messages: Vec<Message> = Vec::new();

    let close_pending = |out: &mut Vec<Message>,
                         pending: &mut Vec<ToolCall>,
                         seen: &mut BTreeSet<String>,
                         held_sys: &mut Vec<Message>| {
        if !pending.is_empty() {
            let now = current_unix_ms();
            for tc in pending.drain(..) {
                if !seen.contains(&tc.id) {
                    out.push(Message::ToolResult(ToolResultMessage {
                        tool_call_id: tc.id,
                        tool_name: tc.name,
                        content: vec![UserContentBlock::Text(TextContent::new(
                            "No result provided",
                        ))],
                        details: None,
                        usage: None,
                        nested_calls: None,
                        is_error: true,
                        timestamp: now,
                        duration_ms: None,
                    }));
                }
            }
            seen.clear();
        }
        out.append(held_sys);
    };

    for msg in first_pass {
        match msg {
            Message::Assistant(asst) => {
                close_pending(
                    &mut result,
                    &mut pending_tool_calls,
                    &mut existing_result_ids,
                    &mut held_system_messages,
                );
                if matches!(asst.stop_reason, StopReason::Error | StopReason::Aborted) {
                    continue;
                }
                let calls: Vec<ToolCall> = asst
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        AssistantContentBlock::ToolCall(tc) => Some(tc.clone()),
                        _ => None,
                    })
                    .collect();
                if !calls.is_empty() {
                    pending_tool_calls = calls;
                    existing_result_ids.clear();
                }
                result.push(Message::Assistant(asst));
            }
            Message::ToolResult(tr) => {
                existing_result_ids.insert(tr.tool_call_id.clone());
                result.push(Message::ToolResult(tr));
            }
            Message::System(sys) => {
                if !pending_tool_calls.is_empty() {
                    held_system_messages.push(Message::System(sys));
                } else {
                    result.push(Message::System(sys));
                }
            }
            Message::User(user) => {
                close_pending(
                    &mut result,
                    &mut pending_tool_calls,
                    &mut existing_result_ids,
                    &mut held_system_messages,
                );
                result.push(Message::User(user));
            }
            other => {
                result.push(other);
            }
        }
    }

    close_pending(
        &mut result,
        &mut pending_tool_calls,
        &mut existing_result_ids,
        &mut held_system_messages,
    );
    result
}
