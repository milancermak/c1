use std::collections::HashSet;

use rpi_foundation::Context;

use crate::documents::create_address_id;
use crate::errors::{SessionError, StorageError};
use crate::ids::{ConversationId, EntryId};
use crate::storage::Storage;
use crate::types::{
    ConversationRecord, Cursor, DocumentCopySource, DocumentCreate, DocumentForkPolicy,
    DocumentHistory, DocumentPoint, DocumentQuery, DocumentScope,
};

const SCAN_PAGE_SIZE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkDocumentCopy {
    pub record: DocumentCreate,
    pub source: DocumentCopySource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationLineageSegment {
    pub conversation: ConversationRecord,
    /// Inclusive upper entry ID inherited from this segment (`None` for the leaf conversation itself).
    pub max_entry_id: Option<EntryId>,
}

/// Walks the full fork ancestry chain from root conversation down to `conversation_id` (oldest segment first).
pub async fn conversation_lineage<S: Storage + ?Sized>(
    storage: &S,
    conversation_id: ConversationId,
    context: &Context,
) -> Result<Vec<ConversationLineageSegment>, StorageError> {
    let mut segments = Vec::new();
    let mut current_id = conversation_id;
    let mut upper: Option<EntryId> = None;
    loop {
        let conv = storage
            .conversation(current_id, context)
            .await?
            .ok_or_else(|| {
                StorageError::Request(format!("Unknown conversation: {current_id}"))
            })?;
        segments.push(ConversationLineageSegment {
            conversation: conv.clone(),
            max_entry_id: upper,
        });
        let Some(parent) = conv.parent else {
            break;
        };
        upper = Some(upper.map_or(parent.at, |u| u.min(parent.at)));
        current_id = parent.conversation_id;
    }
    segments.reverse();
    Ok(segments)
}

/// Selects every persisted conversation document copied by a fork (`@earendil-works/pi-durable/session/forks`).
pub async fn prepare_fork_document_copies<S: Storage + ?Sized>(
    storage: &S,
    parent_conversation_id: ConversationId,
    at: EntryId,
    child_conversation_id: ConversationId,
    context: &Context,
) -> Result<Vec<ForkDocumentCopy>, SessionError> {
    let entry = storage
        .visible_entry(parent_conversation_id, at, context)
        .await?
        .ok_or_else(|| {
            SessionError::Transaction(format!(
                "Entry {at} is not visible from conversation {parent_conversation_id}"
            ))
        })?;

    let mut copies = Vec::new();
    let mut copied_addresses = HashSet::new();

    collect_copies(
        storage,
        DocumentScope::Conversation {
            conversation_id: entry.entry.conversation_id,
        },
        DocumentPoint::Seq(entry.commit_seq),
        DocumentForkPolicy::AsOf,
        child_conversation_id,
        &mut copies,
        &mut copied_addresses,
        context,
    )
    .await?;

    collect_copies(
        storage,
        DocumentScope::Conversation {
            conversation_id: parent_conversation_id,
        },
        DocumentPoint::Current,
        DocumentForkPolicy::Current,
        child_conversation_id,
        &mut copies,
        &mut copied_addresses,
        context,
    )
    .await?;

    Ok(copies)
}

#[allow(clippy::too_many_arguments)]
async fn collect_copies<S: Storage + ?Sized>(
    storage: &S,
    scope: DocumentScope,
    at: DocumentPoint,
    policy: DocumentForkPolicy,
    child_conversation_id: ConversationId,
    copies: &mut Vec<ForkDocumentCopy>,
    copied_addresses: &mut HashSet<String>,
    context: &Context,
) -> Result<(), SessionError> {
    let mut cursor: Option<Cursor> = None;
    loop {
        let page = storage
            .scan_documents(
                &DocumentQuery {
                    scope,
                    at,
                    kind: None,
                },
                SCAN_PAGE_SIZE,
                cursor.as_ref(),
                context,
            )
            .await?;
        for source in page.items {
            if !matches!(source.scope, DocumentScope::Conversation { .. })
                || source.fork != Some(policy)
            {
                continue;
            }
            let id = storage.mint_id().await?;
            let history = source.history.unwrap_or(DocumentHistory::Latest);
            let record = DocumentCreate::conversation(
                id,
                child_conversation_id,
                source.kind.clone(),
                source.key.clone(),
                history,
                policy,
            );
            let copy_address = create_address_id(&record);
            if !copied_addresses.insert(copy_address) {
                let member = match &record.key {
                    None => record.kind.clone(),
                    Some(k) => format!("{}/{k}", record.kind),
                };
                return Err(SessionError::Transaction(format!(
                    "Fork selects multiple source documents for {member}"
                )));
            }
            copies.push(ForkDocumentCopy {
                record,
                source: DocumentCopySource { id: source.id, at },
            });
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(())
}
