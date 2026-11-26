pub mod gated;
pub mod memory;
pub mod scan;
pub mod sqlite;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub use gated::GatedStorage;
pub use memory::MemoryStorage;
use rpi_ai::{
    AssistantContentBlock, Message, SystemContent, UserContent, UserContentBlock,
};
use rpi_foundation::{Context, JsonValue};
pub use scan::{ScanStart, cursor_id, next_cursor, paginate, scan_start};
pub use sqlite::{
    CURRENT_SQLITE_SCHEMA_VERSION, DEFAULT_SQLITE_SCHEMA, SqliteIndexes, SqliteOpenOptions,
    SqliteSchema, SqliteStorage, SqliteTables, create_sqlite_migrations, create_sqlite_schema,
};

use crate::errors::StorageError;
use crate::ids::{ConversationId, DocumentId, EntryId, Seq, SubmissionId, TaskId};
use crate::search::{SearchableDocument, rank_documents};
use crate::types::{
    CommitResult, ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentPoint,
    DocumentQuery, DocumentRecord, EntryQuery, EntryRecord, EntrySearchHit, EntrySearchQuery, Page,
    ScanOrder, StorageWrite, StoredDocument, StoredEntry, SubmissionQuery, SubmissionRecord,
    TaskQuery, TaskRecord,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type CommitReceive<'a> = &'a mut (dyn FnMut(usize, Seq) + Send);

/// Atomic persistence boundary for Durable Session records (`@earendil-works/pi-durable` `Storage`).
pub trait Storage: Send + Sync + 'static {
    fn commit<'a>(
        &'a self,
        batches: &'a [Vec<StorageWrite>],
        receive: CommitReceive<'a>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<CommitResult, StorageError>>;

    fn mint_id(&self) -> BoxFuture<'_, Result<i64, StorageError>>;

    fn conversation<'a>(
        &'a self,
        id: ConversationId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, StorageError>>;

    fn scan_conversations<'a>(
        &'a self,
        query: &'a ConversationQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<ConversationRecord>, StorageError>>;

    fn entry<'a>(
        &'a self,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>>;

    fn visible_entry<'a>(
        &'a self,
        conversation_id: ConversationId,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>>;

    fn find_latest_head_marker<'a>(
        &'a self,
        conversation_id: ConversationId,
        at_or_before_entry_id: Option<EntryId>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<EntryRecord>, StorageError>>;

    fn scan_entries<'a>(
        &'a self,
        query: &'a EntryQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<EntryRecord>, StorageError>>;

    fn search_entries<'a>(
        &'a self,
        query: &'a EntrySearchQuery,
        limit: usize,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Vec<EntrySearchHit>, StorageError>> {
        Box::pin(async move { default_search_entries(self, query, limit, context).await })
    }

    fn task<'a>(
        &'a self,
        id: TaskId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>, StorageError>>;

    fn scan_tasks<'a>(
        &'a self,
        query: &'a TaskQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<TaskRecord>, StorageError>>;

    fn submission<'a>(
        &'a self,
        id: SubmissionId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>>;

    fn scan_submissions<'a>(
        &'a self,
        query: &'a SubmissionQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<SubmissionRecord>, StorageError>>;

    fn submission_by_request<'a>(
        &'a self,
        conversation_id: ConversationId,
        request_id: &'a str,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>>;

    fn find_document<'a>(
        &'a self,
        address: &'a DocumentAddress,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<DocumentRecord>, StorageError>>;

    fn document<'a>(
        &'a self,
        id: DocumentId,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredDocument>, StorageError>>;

    fn scan_documents<'a>(
        &'a self,
        query: &'a DocumentQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<DocumentRecord>, StorageError>>;

    fn close<'a>(&'a self, context: &'a Context) -> BoxFuture<'a, Result<(), StorageError>>;
}

impl<S: Storage + ?Sized> Storage for Arc<S> {
    fn commit<'a>(
        &'a self,
        batches: &'a [Vec<StorageWrite>],
        receive: CommitReceive<'a>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<CommitResult, StorageError>> {
        (**self).commit(batches, receive, context)
    }

    fn mint_id(&self) -> BoxFuture<'_, Result<i64, StorageError>> {
        (**self).mint_id()
    }

    fn conversation<'a>(
        &'a self,
        id: ConversationId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, StorageError>> {
        (**self).conversation(id, context)
    }

    fn scan_conversations<'a>(
        &'a self,
        query: &'a ConversationQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<ConversationRecord>, StorageError>> {
        (**self).scan_conversations(query, limit, cursor, context)
    }

    fn entry<'a>(
        &'a self,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        (**self).entry(id, context)
    }

    fn visible_entry<'a>(
        &'a self,
        conversation_id: ConversationId,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        (**self).visible_entry(conversation_id, id, context)
    }

    fn find_latest_head_marker<'a>(
        &'a self,
        conversation_id: ConversationId,
        at_or_before_entry_id: Option<EntryId>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<EntryRecord>, StorageError>> {
        (**self).find_latest_head_marker(conversation_id, at_or_before_entry_id, context)
    }

    fn scan_entries<'a>(
        &'a self,
        query: &'a EntryQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<EntryRecord>, StorageError>> {
        (**self).scan_entries(query, limit, cursor, context)
    }

    fn search_entries<'a>(
        &'a self,
        query: &'a EntrySearchQuery,
        limit: usize,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Vec<EntrySearchHit>, StorageError>> {
        (**self).search_entries(query, limit, context)
    }

    fn task<'a>(
        &'a self,
        id: TaskId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>, StorageError>> {
        (**self).task(id, context)
    }

    fn scan_tasks<'a>(
        &'a self,
        query: &'a TaskQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<TaskRecord>, StorageError>> {
        (**self).scan_tasks(query, limit, cursor, context)
    }

    fn submission<'a>(
        &'a self,
        id: SubmissionId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        (**self).submission(id, context)
    }

    fn scan_submissions<'a>(
        &'a self,
        query: &'a SubmissionQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<SubmissionRecord>, StorageError>> {
        (**self).scan_submissions(query, limit, cursor, context)
    }

    fn submission_by_request<'a>(
        &'a self,
        conversation_id: ConversationId,
        request_id: &'a str,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        (**self).submission_by_request(conversation_id, request_id, context)
    }

    fn find_document<'a>(
        &'a self,
        address: &'a DocumentAddress,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<DocumentRecord>, StorageError>> {
        (**self).find_document(address, at, context)
    }

    fn document<'a>(
        &'a self,
        id: DocumentId,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredDocument>, StorageError>> {
        (**self).document(id, at, context)
    }

    fn scan_documents<'a>(
        &'a self,
        query: &'a DocumentQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<DocumentRecord>, StorageError>> {
        (**self).scan_documents(query, limit, cursor, context)
    }

    fn close<'a>(&'a self, context: &'a Context) -> BoxFuture<'a, Result<(), StorageError>> {
        (**self).close(context)
    }
}

/// Commits `writes` as a single atomic batch and returns its assigned `Seq`,
/// or `Err(StorageError::Conflict)` if refused (`@earendil-works/pi-durable/testing` `commitWrites`).
pub async fn commit_writes<S: Storage + ?Sized>(
    storage: &S,
    writes: Vec<StorageWrite>,
    context: &Context,
) -> Result<Seq, StorageError> {
    let mut stored_seq: Option<Seq> = None;
    let batches = [writes];
    let result = storage
        .commit(
            &batches,
            &mut |_index, seq| {
                stored_seq = Some(seq);
            },
            context,
        )
        .await?;
    if result.stored == 0 {
        if let Some(refused) = result.refused {
            return Err(StorageError::Conflict(refused.message));
        }
        return Err(StorageError::Backend(
            "Storage commit stored 0 batches without refusal".to_owned(),
        ));
    }
    stored_seq.ok_or_else(|| {
        StorageError::Backend("Storage commit did not invoke receive callback".to_owned())
    })
}

/// Extracts plain searchable text from an `EntryRecord`'s model messages and JSON `data`.
pub fn extract_entry_searchable_text(entry: &EntryRecord) -> String {
    let mut parts = Vec::new();
    if let Some(messages) = &entry.model {
        for msg in messages {
            match msg {
                Message::User(u) => collect_user_content(&u.content, &mut parts),
                Message::System(s) => collect_system_content(&s.content, &mut parts),
                Message::Developer(d) => collect_system_content(&d.content, &mut parts),
                Message::Assistant(a) => {
                    for block in &a.content {
                        match block {
                            AssistantContentBlock::Text(t) => parts.push(t.text.clone()),
                            AssistantContentBlock::Thinking(th) => parts.push(th.thinking.clone()),
                            AssistantContentBlock::ToolCall(tc) => {
                                parts.push(tc.name.clone());
                                collect_json_strings(
                                    &JsonValue::Object(tc.arguments.clone()),
                                    &mut parts,
                                );
                            }
                        }
                    }
                }
                Message::ToolResult(tr) => {
                    parts.push(tr.tool_name.clone());
                    for block in &tr.content {
                        if let UserContentBlock::Text(t) = block {
                            parts.push(t.text.clone());
                        }
                    }
                    if let Some(details) = &tr.details {
                        collect_json_strings(details, &mut parts);
                    }
                }
                Message::ClassifierResult(_) => {}
            }
        }
    }
    if let Some(data) = &entry.data {
        collect_json_strings(data, &mut parts);
    }
    parts.join("\n")
}

fn collect_user_content(content: &UserContent, out: &mut Vec<String>) {
    match content {
        UserContent::Text(s) => out.push(s.clone()),
        UserContent::Blocks(blocks) => {
            for b in blocks {
                if let UserContentBlock::Text(t) = b {
                    out.push(t.text.clone());
                }
            }
        }
    }
}

fn collect_system_content(content: &SystemContent, out: &mut Vec<String>) {
    match content {
        SystemContent::Text(s) => out.push(s.clone()),
        SystemContent::Blocks(blocks) => {
            for b in blocks {
                let rpi_ai::SystemTextBlock::Text(t) = b;
                out.push(t.text.clone());
            }
        }
    }
}

fn collect_json_strings(val: &JsonValue, out: &mut Vec<String>) {
    match val {
        JsonValue::String(s) => out.push(s.clone()),
        JsonValue::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        JsonValue::Object(map) => {
            for v in map.values() {
                collect_json_strings(v, out);
            }
        }
        _ => {}
    }
}

pub async fn default_search_entries<S: Storage + ?Sized>(
    storage: &S,
    query: &EntrySearchQuery,
    limit: usize,
    context: &Context,
) -> Result<Vec<EntrySearchHit>, StorageError> {
    context.check_aborted()?;
    let scan_query = EntryQuery {
        conversation_id: query.conversation_id,
        min_entry_id: query.min_entry_id,
        max_entry_id: query.max_entry_id,
        order: Some(ScanOrder::Descending),
    };
    let mut entries_by_key: HashMap<String, (EntryRecord, String)> = HashMap::new();
    let mut docs: Vec<SearchableDocument> = Vec::new();
    let mut cursor: Option<Cursor> = None;

    loop {
        let page = storage
            .scan_entries(&scan_query, 256, cursor.as_ref(), context)
            .await?;
        for entry in page.items {
            let text = extract_entry_searchable_text(&entry);
            let doc_id = entry.id.to_string();
            docs.push(SearchableDocument {
                name: String::new(),
                text: text.clone(),
                namespace_text: Some(entry.kind.clone()),
            });
            // Tag each searchable document with unique key while avoiding skewing name match weight:
            if let Some(last) = docs.last_mut() {
                last.name = format!("entry_{doc_id}");
            }
            entries_by_key.insert(format!("entry_{doc_id}"), (entry, text));
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    if limit == 0 || query.query.trim().is_empty() {
        return Ok(Vec::new());
    }

    let ranked = rank_documents(&query.query, &docs, limit);
    let mut hits = Vec::with_capacity(ranked.len());
    for key in ranked {
        if let Some((entry, text)) = entries_by_key.remove(&key) {
            hits.push(EntrySearchHit { entry, text });
        }
    }
    Ok(hits)
}
