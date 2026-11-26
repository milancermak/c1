use std::collections::{BTreeMap, HashMap};

use rpi_ai::{
    AssistantContentBlock, Message, StopReason, TextContent, ToolResultContentBlock,
    ToolResultMessage,
};

use crate::entries::SYSTEM_ENTRY;
use crate::errors::SessionError;
use crate::harness::types::ContextView;
use crate::harness::util::scan_all;
use crate::ids::{ConversationId, EntryId};
use crate::session::{Session, Tx};
use crate::types::{ContextEdit, EntryQuery, EntryRecord, ScanOrder};

pub const MISSING_TOOL_RESULT_TEXT: &str =
    "Tool result unavailable: history ends before this call completed.";

/// Reads the active context entries and derived `Message` list inside a transaction `Tx`.
pub async fn read_context_tx(
    tx: &Tx,
    conversation_id: ConversationId,
) -> Result<ContextView, SessionError> {
    let head_marker = tx.latest_head_marker(conversation_id).await?;
    let min_entry_id = head_marker.as_ref().and_then(|m| m.head);
    let range = scan_all(|limit, cursor| {
        let q = EntryQuery {
            conversation_id,
            min_entry_id,
            max_entry_id: None,
            order: Some(ScanOrder::Ascending),
        };
        tx.scan_entries(q, limit, cursor)
    })
    .await?;

    Ok(build_context_view(head_marker, range))
}

/// Reads the active context entries and derived `Message` list directly from `Session`, optionally bounded at `at`.
pub async fn read_context_session(
    session: &Session,
    conversation_id: ConversationId,
    context: &rpi_foundation::Context,
) -> Result<ContextView, SessionError> {
    read_context_session_at(session, conversation_id, None, context).await
}

pub async fn read_context_session_at(
    session: &Session,
    conversation_id: ConversationId,
    max_entry_id: Option<EntryId>,
    context: &rpi_foundation::Context,
) -> Result<ContextView, SessionError> {
    let head_marker = session
        .latest_head_marker(conversation_id, max_entry_id, context)
        .await?;
    let min_entry_id = head_marker.as_ref().and_then(|m| m.head);
    let storage = session.storage();
    let range = scan_all(|limit, cursor| {
        let q = EntryQuery {
            conversation_id,
            min_entry_id,
            max_entry_id,
            order: Some(ScanOrder::Ascending),
        };
        async move {
            storage
                .scan_entries(&q, limit, cursor.as_ref(), context)
                .await
                .map_err(SessionError::Storage)
        }
    })
    .await?;

    Ok(build_context_view(head_marker, range))
}

pub fn build_context_view(
    head_marker: Option<EntryRecord>,
    range: Vec<EntryRecord>,
) -> ContextView {
    let latest_entry_id = range.last().map(|e| e.id);
    let mut effective_edits: BTreeMap<EntryId, ContextEdit> = BTreeMap::new();
    for entry in &range {
        if let Some(ref edits) = entry.edits {
            for edit in edits {
                let target = match edit {
                    ContextEdit::Omit { target } | ContextEdit::Replace { target, .. } => *target,
                };
                effective_edits.insert(target, edit.clone());
            }
        }
    }

    // Matches upstream `selectActive(head, range)`: head marker leads, followed by non-head entries in `range`.
    let active: Vec<EntryRecord> = match &head_marker {
        None => range,
        Some(head) => {
            let mut v = Vec::with_capacity(range.len() + 1);
            v.push(head.clone());
            for entry in range {
                if entry.head.is_none() {
                    v.push(entry);
                }
            }
            v
        }
    };

    let baseline_sys = find_baseline(head_marker.as_ref(), &active);
    let mut raw_messages = Vec::new();
    for entry in &active {
        let contributed = contribute(entry, effective_edits.get(&entry.id));
        raw_messages.extend(contributed);
    }

    let ordered = order_tool_results(raw_messages);
    let messages = lead_with_system(ordered, baseline_sys.as_ref());

    ContextView {
        head_marker,
        entries: active,
        messages,
        latest_entry_id,
    }
}

/// Derives messages for an ordered slice of entries without an explicit head marker.
pub fn derive_context_messages(entries: &[EntryRecord]) -> Vec<Message> {
    let head = entries.iter().rfind(|e| e.head.is_some()).cloned();
    build_context_view(head, entries.to_vec()).messages
}

pub fn contribute_entry(entry: &EntryRecord, edit: Option<&ContextEdit>) -> Vec<Message> {
    contribute(entry, edit)
}

fn is_excluded_stop_reason(reason: StopReason) -> bool {
    matches!(
        reason,
        StopReason::Aborted | StopReason::Error | StopReason::Deferred
    )
}

fn contribute(entry: &EntryRecord, edit: Option<&ContextEdit>) -> Vec<Message> {
    let source: &[Message] = match edit {
        Some(ContextEdit::Omit { .. }) => return Vec::new(),
        Some(ContextEdit::Replace { messages, .. }) => messages.as_slice(),
        None => entry.model.as_deref().unwrap_or(&[]),
    };
    source
        .iter()
        .filter(|msg| match msg {
            Message::Assistant(asst) => !is_excluded_stop_reason(asst.stop_reason),
            _ => true,
        })
        .cloned()
        .collect()
}

fn carries_system_message(entry: &EntryRecord) -> bool {
    let in_model = entry
        .model
        .as_ref()
        .is_some_and(|msgs| msgs.iter().any(|m| matches!(m, Message::System(_))));
    let in_edits = entry.edits.as_ref().is_some_and(|edits| {
        edits.iter().any(|e| match e {
            ContextEdit::Replace { messages, .. } => {
                messages.iter().any(|m| matches!(m, Message::System(_)))
            }
            ContextEdit::Omit { .. } => false,
        })
    });
    in_model || in_edits
}

fn find_baseline(head: Option<&EntryRecord>, active: &[EntryRecord]) -> Option<Message> {
    for entry in active {
        if let Some(h) = head
            && entry.id <= h.id
        {
            continue;
        }
        if entry.kind == SYSTEM_ENTRY.kind {
            return entry
                .model
                .as_ref()
                .and_then(|msgs| msgs.iter().find(|m| matches!(m, Message::System(_))))
                .cloned();
        }
        if head.is_none() && carries_system_message(entry) {
            return None;
        }
    }
    None
}

fn lead_with_system(messages: Vec<Message>, baseline: Option<&Message>) -> Vec<Message> {
    let Some(idx) = messages.iter().position(|m| matches!(m, Message::System(_))) else {
        return messages;
    };
    if idx == 0 {
        return messages;
    }
    let sys = &messages[idx];
    let is_baseline = baseline.is_some_and(|b| b == sys);
    let only_users_precede = messages[..idx]
        .iter()
        .all(|m| matches!(m, Message::User(_)));
    if !is_baseline && !only_users_precede {
        return messages;
    }
    let mut reordered = Vec::with_capacity(messages.len());
    reordered.push(messages[idx].clone());
    reordered.extend_from_slice(&messages[..idx]);
    reordered.extend_from_slice(&messages[idx + 1..]);
    reordered
}

/// Places each assistant's tool results directly after it in call order, synthesizing missing
/// results if history ended mid-turn (`harness/context.js` `orderToolResults`).
pub fn order_tool_results(messages: Vec<Message>) -> Vec<Message> {
    let mut ordered = Vec::with_capacity(messages.len());
    for index in 0..messages.len() {
        let message = &messages[index];
        if matches!(message, Message::ToolResult(_)) {
            continue;
        }
        ordered.push(message.clone());
        let Message::Assistant(asst) = message else {
            continue;
        };
        let calls: Vec<&rpi_ai::ToolCall> = asst
            .content
            .iter()
            .filter_map(|b| match b {
                AssistantContentBlock::ToolCall(tc) => Some(tc),
                _ => None,
            })
            .collect();
        if calls.is_empty() {
            continue;
        }

        let mut results_by_id: HashMap<&str, usize> = HashMap::new();
        let mut next = index + 1;
        while next < messages.len() && !matches!(messages[next], Message::Assistant(_)) {
            if let Message::ToolResult(ref tr) = messages[next] {
                results_by_id.entry(tr.tool_call_id.as_str()).or_insert(next);
            }
            next += 1;
        }

        for call in calls {
            if let Some(&res_idx) = results_by_id.get(call.id.as_str()) {
                ordered.push(messages[res_idx].clone());
            } else {
                ordered.push(Message::ToolResult(ToolResultMessage {
                    tool_call_id: call.id.clone(),
                    tool_name: call.name.clone(),
                    content: vec![ToolResultContentBlock::Text(TextContent::new(
                        MISSING_TOOL_RESULT_TEXT,
                    ))],
                    details: None,
                    usage: None,
                    nested_calls: None,
                    is_error: true,
                    timestamp: asst.timestamp,
                    duration_ms: None,
                }));
            }
        }
    }
    ordered
}
