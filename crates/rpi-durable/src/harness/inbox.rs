use std::sync::{Arc, OnceLock};

use rpi_ai::{Message, UserContent, UserMessage};
use rpi_foundation::{JsonObject, JsonValue};
use serde::{Deserialize, Serialize};

use crate::documents::{DocSpec, DocToken, latest_semantics};
use crate::entries::USER_ENTRY;
use crate::errors::SessionError;
use crate::harness::types::{ModelRef, WhenBusy};
use crate::ids::{ConversationId, EntryId, SubmissionId};
use crate::session::Tx;
use crate::types::{DocumentForkPolicy, EntryDraft};

pub const INBOX_DOC_KIND: &str = "pi.inbox";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboxItemKind {
    Input,
    Write,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxItem {
    pub submission_id: SubmissionId,
    pub kind: InboxItemKind,
    pub when_busy: WhenBusy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<UserContent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_model: Option<Vec<Message>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_override: Option<ModelRef>,
    pub created_at: i64,
}

/// Root JSON value of `pi.inbox` v1.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxState {
    #[serde(default)]
    pub items: Vec<InboxItem>,
}

/// Returns the singleton `pi.inbox` v1 conversation document token.
pub fn inbox_doc() -> &'static DocToken<InboxState> {
    static DOC: OnceLock<DocToken<InboxState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: INBOX_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("items".to_owned(), JsonValue::Array(Vec::new()));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|val, _ops, _info| {
                val.get("items")
                    .and_then(JsonValue::as_array)
                    .is_none_or(Vec::is_empty)
            }),
        })
    })
}

pub async fn enqueue_inbox_item(
    tx: &Tx,
    conversation_id: ConversationId,
    item: InboxItem,
) -> Result<(), SessionError> {
    let mut guard = tx.conversation_doc(inbox_doc(), conversation_id).await?;
    guard.items.push(item);
    guard.flush()?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PlacedInboxSubmission {
    pub submission_id: SubmissionId,
    pub entry_id: EntryId,
    pub kind: InboxItemKind,
    pub model_override: Option<ModelRef>,
}

/// Places matching queued `InboxItem`s into conversation entries and advances their submissions.
pub async fn place_inbox_items(
    tx: &Tx,
    conversation_id: ConversationId,
    now_ms: i64,
    steer_only: bool,
) -> Result<Vec<PlacedInboxSubmission>, SessionError> {
    let mut guard = tx.conversation_doc(inbox_doc(), conversation_id).await?;
    if guard.items.is_empty() {
        return Ok(Vec::new());
    }

    let mut matched = Vec::new();
    let mut remaining = Vec::new();
    for item in guard.items.drain(..) {
        if !steer_only || item.when_busy == WhenBusy::Steer {
            matched.push(item);
        } else {
            remaining.push(item);
        }
    }
    guard.items = remaining;
    guard.flush()?;

    let mut placed = Vec::with_capacity(matched.len());
    for item in matched {
        let draft = match item.kind {
            InboxItemKind::Input => {
                let content = item
                    .content
                    .unwrap_or_else(|| UserContent::Text(String::new()));
                let mut d = EntryDraft::new(USER_ENTRY.kind).with_model(vec![Message::User(
                    UserMessage {
                        content,
                        timestamp: now_ms,
                    },
                )]);
                if let Some(data) = item.data {
                    d = d.with_data(data);
                }
                d
            }
            InboxItemKind::Write => {
                let mut d = EntryDraft::new(
                    item.draft_kind
                        .unwrap_or_else(|| "pi.custom".to_owned()),
                );
                if let Some(msgs) = item.draft_model {
                    d = d.with_model(msgs);
                }
                if let Some(data) = item.data {
                    d = d.with_data(data);
                }
                d
            }
        };
        let entry = tx.append_entry(conversation_id, draft).await?;
        tx.place_submission(item.submission_id, entry.id).await?;
        placed.push(PlacedInboxSubmission {
            submission_id: item.submission_id,
            entry_id: entry.id,
            kind: item.kind,
            model_override: item.model_override,
        });
    }
    Ok(placed)
}
