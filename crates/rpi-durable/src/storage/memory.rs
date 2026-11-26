use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use rpi_foundation::{Context, JsonValue, apply_delta_in_place};
use tokio::sync::oneshot;

use crate::errors::{ConflictError, StorageError};
use crate::ids::{
    ConversationId, DocumentId, EntryId, MAX_SAFE_ID, Seq, SubmissionId, TaskId, id_from_number,
    is_safe_integer, seq_from_number,
};
use crate::storage::scan::{ScanStart, cursor_id, paginate, scan_start};
use crate::storage::{BoxFuture, CommitReceive, Storage};
use crate::types::{
    CommitResult, ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentContent,
    DocumentCreate, DocumentPoint, DocumentQuery, DocumentRecord, DocumentScope, EntryQuery,
    EntryRecord, Page, ScanOrder, StorageWrite, StoredDocument, StoredEntry, SubmissionQuery,
    SubmissionRecord, SubmissionStatus, TaskQuery, TaskRecord, TaskStatus,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordTable {
    Conversation,
    Entry,
    Task,
    Submission,
    Document,
}

impl RecordTable {
    fn as_str(self) -> &'static str {
        match self {
            Self::Conversation => "conversation",
            Self::Entry => "entry",
            Self::Task => "task",
            Self::Submission => "submission",
            Self::Document => "document",
        }
    }
}

#[derive(Debug, Clone)]
struct StoredRevision {
    seq: Seq,
    content: DocumentContent,
}

#[derive(Debug, Clone)]
struct MemoryDocument {
    record: DocumentRecord,
    revisions: Vec<StoredRevision>,
}

#[derive(Debug, Clone, Default)]
struct AddressIndex {
    current_id: Option<DocumentId>,
    ids: Vec<DocumentId>,
}

struct MemoryState {
    record_types: HashMap<i64, RecordTable>,
    conversations: HashMap<ConversationId, ConversationRecord>,
    conversation_ids: Vec<ConversationId>,
    conversation_ids_by_owner_conversation: HashMap<ConversationId, Vec<ConversationId>>,
    conversation_ids_by_owner_task: HashMap<TaskId, Vec<ConversationId>>,
    entries: HashMap<EntryId, EntryRecord>,
    entry_ids: HashMap<ConversationId, Vec<EntryId>>,
    head_entry_ids: HashMap<ConversationId, Vec<EntryId>>,
    entry_commit_seqs: HashMap<EntryId, Seq>,
    tasks: HashMap<TaskId, TaskRecord>,
    task_ids: Vec<TaskId>,
    task_ids_by_status: HashMap<TaskStatus, Vec<TaskId>>,
    submissions: HashMap<SubmissionId, SubmissionRecord>,
    submission_ids: Vec<SubmissionId>,
    submission_ids_by_status: HashMap<SubmissionStatus, Vec<SubmissionId>>,
    submission_ids_by_request: HashMap<ConversationId, HashMap<String, SubmissionId>>,
    documents: HashMap<DocumentId, MemoryDocument>,
    document_addresses: HashMap<String, AddressIndex>,
    document_ids_by_scope: HashMap<String, Vec<DocumentId>>,
    next_id: i64,
    next_seq: Seq,
    closed: bool,
}

#[derive(Debug, Clone)]
struct PreparedDocAction {
    create: Option<DocumentCreate>,
    content: Option<DocumentContent>,
    retire: bool,
    expected_seq: Option<Seq>,
}

fn lower_bound(ids: &[i64], target: i64) -> usize {
    ids.partition_point(|&id| id < target)
}

fn upper_bound(ids: &[i64], target: i64) -> usize {
    ids.partition_point(|&id| id <= target)
}

fn insert_sorted(ids: &mut Vec<i64>, id: i64) {
    if ids.last().is_none_or(|&last| last < id) {
        ids.push(id);
    } else {
        let pos = lower_bound(ids, id);
        if ids.get(pos) != Some(&id) {
            ids.insert(pos, id);
        }
    }
}

fn remove_sorted(ids: &mut Vec<i64>, id: i64) {
    let pos = lower_bound(ids, id);
    if ids.get(pos) == Some(&id) {
        ids.remove(pos);
    }
}

fn scope_key(scope: &DocumentScope) -> String {
    match scope {
        DocumentScope::Session => "[\"session\"]".to_owned(),
        DocumentScope::Conversation { conversation_id } => {
            format!("[\"conversation\",{conversation_id}]")
        }
        DocumentScope::Task { task_id } => format!("[\"task\",{task_id}]"),
    }
}

fn address_key(address: &DocumentAddress) -> String {
    let key_part = match &address.key {
        None => serde_json::json!(["singleton"]),
        Some(k) => serde_json::json!(["family", k]),
    };
    serde_json::to_string(&serde_json::json!([
        address.kind,
        scope_key(&address.scope),
        key_part
    ]))
    .unwrap_or_default()
}

fn scan_indexes(ids: &[i64], start: ScanStart) -> Vec<usize> {
    match start.order {
        ScanOrder::Ascending => {
            let first = match start.after {
                None => 0,
                Some(after) => upper_bound(ids, after),
            };
            (first..ids.len()).collect()
        }
        ScanOrder::Descending => {
            let end = match start.after {
                None => ids.len(),
                Some(after) => lower_bound(ids, after),
            };
            (0..end).rev().collect()
        }
    }
}

impl MemoryState {
    fn new() -> Self {
        Self {
            record_types: HashMap::new(),
            conversations: HashMap::new(),
            conversation_ids: Vec::new(),
            conversation_ids_by_owner_conversation: HashMap::new(),
            conversation_ids_by_owner_task: HashMap::new(),
            entries: HashMap::new(),
            entry_ids: HashMap::new(),
            head_entry_ids: HashMap::new(),
            entry_commit_seqs: HashMap::new(),
            tasks: HashMap::new(),
            task_ids: Vec::new(),
            task_ids_by_status: HashMap::new(),
            submissions: HashMap::new(),
            submission_ids: Vec::new(),
            submission_ids_by_status: HashMap::new(),
            submission_ids_by_request: HashMap::new(),
            documents: HashMap::new(),
            document_addresses: HashMap::new(),
            document_ids_by_scope: HashMap::new(),
            next_id: 2,
            next_seq: 1,
            closed: false,
        }
    }

    fn assert_open(&self) -> Result<(), StorageError> {
        if self.closed {
            Err(StorageError::Closed("MemoryStorage is closed".to_owned()))
        } else {
            Ok(())
        }
    }

    fn mint_id(&mut self) -> Result<i64, StorageError> {
        self.assert_open()?;
        if !is_safe_integer(self.next_id) || self.next_id > MAX_SAFE_ID {
            return Err(StorageError::Backend("ID space is exhausted".to_owned()));
        }
        let id = id_from_number(self.next_id);
        self.next_id += 1;
        Ok(id)
    }

    fn commit(
        &mut self,
        batches: Vec<Vec<StorageWrite>>,
    ) -> Result<(Vec<Seq>, Option<ConflictError>), StorageError> {
        self.assert_open()?;
        let mut seqs = Vec::with_capacity(batches.len());
        let mut refused = None;
        for writes in batches {
            match self.prepare_and_apply_batch(writes) {
                Ok(seq) => seqs.push(seq),
                Err(conflict) => {
                    refused = Some(conflict);
                    break;
                }
            }
        }
        Ok((seqs, refused))
    }

    fn prepare_and_apply_batch(&mut self, writes: Vec<StorageWrite>) -> Result<Seq, ConflictError> {
        let seq = seq_from_number(self.next_seq);
        if !is_safe_integer(seq) {
            return Err(ConflictError::new(format!(
                "Commit sequence {seq} does not strictly increase"
            )));
        }
        let resolved_writes = self.resolve_document_copies(writes)?;
        self.check_global_ids(&resolved_writes)?;
        let actions = Self::prepare_document_actions(&resolved_writes)?;
        self.check_document_actions(&actions)?;
        self.apply_prepared_commit(resolved_writes, actions, seq);
        Ok(seq)
    }

    fn resolve_document_copies(
        &self,
        writes: Vec<StorageWrite>,
    ) -> Result<Vec<StorageWrite>, ConflictError> {
        if !writes
            .iter()
            .any(|w| matches!(w, StorageWrite::DocumentCopy { .. }))
        {
            return Ok(writes);
        }
        let mut changed_doc_ids = HashSet::new();
        for w in &writes {
            match w {
                StorageWrite::DocumentCreate { record, .. }
                | StorageWrite::DocumentCopy { record, .. } => {
                    changed_doc_ids.insert(record.id);
                }
                StorageWrite::DocumentChange { id, .. }
                | StorageWrite::DocumentRetire { id, .. } => {
                    changed_doc_ids.insert(*id);
                }
                _ => {}
            }
        }

        let mut out = Vec::with_capacity(writes.len());
        for w in writes {
            let StorageWrite::DocumentCopy { record, source } = w else {
                out.push(w);
                continue;
            };
            if changed_doc_ids.contains(&source.id) {
                return Err(ConflictError::new(format!(
                    "Document copy {} was rejected: Fork source document {} is changed in the copy batch",
                    record.id, source.id
                )));
            }
            let stored = self
                .materialize_document(source.id, source.at)
                .map_err(|e| {
                    ConflictError::new(format!("Document copy {} was rejected: {e}", record.id))
                })?
                .ok_or_else(|| {
                    ConflictError::new(format!(
                        "Document copy {} was rejected: Fork source document {} cannot be read",
                        record.id, source.id
                    ))
                })?;

            if !matches!(stored.record.scope, DocumentScope::Conversation { .. })
                || !matches!(record.scope, DocumentScope::Conversation { .. })
                || stored.record.kind != record.kind
                || stored.record.key != record.key
                || stored.record.history != record.history
                || stored.record.fork != record.fork
            {
                return Err(ConflictError::new(format!(
                    "Document copy {} was rejected: Fork source document {} does not match the copied record",
                    record.id, source.id
                )));
            }
            out.push(StorageWrite::DocumentCreate {
                record,
                version: stored.version,
                value: stored.value,
            });
        }
        Ok(out)
    }

    fn check_global_ids(&self, writes: &[StorageWrite]) -> Result<(), ConflictError> {
        let mut claimed: HashMap<i64, RecordTable> = HashMap::new();
        for write in writes {
            let (id, table) = match write {
                StorageWrite::Conversation(v) => (v.id, RecordTable::Conversation),
                StorageWrite::Entry(v) => (v.id, RecordTable::Entry),
                StorageWrite::Task(v) => (v.id, RecordTable::Task),
                StorageWrite::Submission(v) => (v.id, RecordTable::Submission),
                StorageWrite::DocumentCreate { record, .. }
                | StorageWrite::DocumentCopy { record, .. } => (record.id, RecordTable::Document),
                StorageWrite::DocumentChange { .. } | StorageWrite::DocumentRetire { .. } => {
                    continue;
                }
            };
            let existing = self.record_types.get(&id).copied();
            let earlier = claimed.get(&id).copied();
            match table {
                RecordTable::Conversation | RecordTable::Entry | RecordTable::Document => {
                    if let Some(ex) = existing {
                        return Err(ConflictError::new(format!(
                            "ID {id} already belongs to {}",
                            ex.as_str()
                        )));
                    }
                    if earlier.is_some() {
                        return Err(ConflictError::new(format!(
                            "ID {id} is written more than once"
                        )));
                    }
                }
                RecordTable::Task | RecordTable::Submission => {
                    if let Some(ex) = existing
                        && ex != table
                    {
                        return Err(ConflictError::new(format!(
                            "ID {id} already belongs to {}",
                            ex.as_str()
                        )));
                    }
                    if let Some(prev) = earlier
                        && prev != table
                    {
                        return Err(ConflictError::new(format!(
                            "ID {id} is written as two record types"
                        )));
                    }
                }
            }
            claimed.insert(id, table);
        }
        Ok(())
    }

    fn prepare_document_actions(
        writes: &[StorageWrite],
    ) -> Result<BTreeMap<DocumentId, PreparedDocAction>, ConflictError> {
        let mut actions: BTreeMap<DocumentId, PreparedDocAction> = BTreeMap::new();
        for write in writes {
            match write {
                StorageWrite::DocumentCreate {
                    record,
                    version,
                    value,
                } => {
                    let action = actions.entry(record.id).or_insert(PreparedDocAction {
                        create: None,
                        content: None,
                        retire: false,
                        expected_seq: None,
                    });
                    if action.create.is_some() || action.content.is_some() {
                        return Err(ConflictError::new(format!(
                            "Document {} has more than one content command",
                            record.id
                        )));
                    }
                    action.create = Some(record.clone());
                    action.content = Some(DocumentContent::Base {
                        version: *version,
                        value: value.clone(),
                    });
                }
                StorageWrite::DocumentChange {
                    id,
                    content,
                    expected_seq,
                } => {
                    let action = actions.entry(*id).or_insert(PreparedDocAction {
                        create: None,
                        content: None,
                        retire: false,
                        expected_seq: None,
                    });
                    if action.content.is_some() {
                        return Err(ConflictError::new(format!(
                            "Document {id} has more than one content command"
                        )));
                    }
                    action.content = Some(content.clone());
                    if expected_seq.is_some() {
                        action.expected_seq = *expected_seq;
                    }
                }
                StorageWrite::DocumentRetire { id, expected_seq } => {
                    let action = actions.entry(*id).or_insert(PreparedDocAction {
                        create: None,
                        content: None,
                        retire: false,
                        expected_seq: None,
                    });
                    if action.retire {
                        return Err(ConflictError::new(format!(
                            "Document {id} is retired more than once"
                        )));
                    }
                    action.retire = true;
                    if action.expected_seq.is_none() {
                        action.expected_seq = *expected_seq;
                    }
                }
                _ => {}
            }
        }
        Ok(actions)
    }

    fn check_document_actions(
        &self,
        actions: &BTreeMap<DocumentId, PreparedDocAction>,
    ) -> Result<(), ConflictError> {
        let mut live_counts: HashMap<String, i64> = HashMap::new();
        for (&id, action) in actions {
            let existing = self.documents.get(&id);
            if action.create.is_none() && existing.is_none() {
                return Err(ConflictError::new(format!("Unknown document: {id}")));
            }
            if action.create.is_some() && existing.is_some() {
                return Err(ConflictError::new(format!("Document {id} already exists")));
            }
            if let Some(ex) = existing
                && ex.record.retired_at.is_some()
            {
                return Err(ConflictError::new(format!("Document {id} is retired")));
            }
            let previous = existing.and_then(|ex| ex.revisions.last());
            if let Some(expected_seq) = action.expected_seq {
                let actual_seq = previous.map(|r| r.seq);
                if actual_seq != Some(expected_seq) {
                    return Err(ConflictError::new(format!(
                        "Document {id} CAS conflict: expected seq {expected_seq}, found {actual_seq:?}"
                    )));
                }
            }
            if let Some(DocumentContent::Delta { version, .. }) = &action.content {
                let Some(prev) = previous else {
                    return Err(ConflictError::new(format!("Document {id} delta has no base")));
                };
                if prev.content.version() != *version {
                    return Err(ConflictError::new(format!(
                        "Document {id} version transition requires a base"
                    )));
                }
            }

            let addr_key = if let Some(create) = &action.create {
                address_key(&create.address())
            } else if let Some(ex) = existing {
                address_key(&ex.record.address())
            } else {
                continue;
            };
            let current_id = self
                .document_addresses
                .get(&addr_key)
                .and_then(|idx| idx.current_id);
            let live = live_counts
                .entry(addr_key)
                .or_insert_with(|| i64::from(current_id.is_some()));
            if action.retire && current_id == Some(id) {
                *live -= 1;
            }
            if action.create.is_some() && !action.retire {
                *live += 1;
            }
        }
        for &live in live_counts.values() {
            if live > 1 {
                return Err(ConflictError::new(
                    "Document address already has a current incarnation",
                ));
            }
        }
        Ok(())
    }

    fn apply_prepared_commit(
        &mut self,
        writes: Vec<StorageWrite>,
        actions: BTreeMap<DocumentId, PreparedDocAction>,
        seq: Seq,
    ) {
        for write in writes {
            match write {
                StorageWrite::Conversation(value) => {
                    let id = value.id;
                    self.record_types.insert(id, RecordTable::Conversation);
                    insert_sorted(&mut self.conversation_ids, id);
                    if let Some(owner) = value.owner {
                        insert_sorted(
                            self.conversation_ids_by_owner_conversation
                                .entry(owner.conversation_id)
                                .or_default(),
                            id,
                        );
                        insert_sorted(
                            self.conversation_ids_by_owner_task
                                .entry(owner.task_id)
                                .or_default(),
                            id,
                        );
                    }
                    self.conversations.insert(id, value);
                    self.next_id = self.next_id.max(id.saturating_add(1));
                }
                StorageWrite::Entry(value) => {
                    let id = value.id;
                    self.record_types.insert(id, RecordTable::Entry);
                    self.entry_commit_seqs.insert(id, seq);
                    insert_sorted(self.entry_ids.entry(value.conversation_id).or_default(), id);
                    if value.head.is_some() {
                        insert_sorted(
                            self.head_entry_ids.entry(value.conversation_id).or_default(),
                            id,
                        );
                    }
                    self.entries.insert(id, value);
                    self.next_id = self.next_id.max(id.saturating_add(1));
                }
                StorageWrite::Task(value) => {
                    let id = value.id;
                    let new_status = value.state.status();
                    self.record_types.insert(id, RecordTable::Task);
                    if let Some(prev) = self.tasks.get(&id) {
                        let prev_status = prev.state.status();
                        if prev_status != new_status {
                            if let Some(list) = self.task_ids_by_status.get_mut(&prev_status) {
                                remove_sorted(list, id);
                            }
                            insert_sorted(
                                self.task_ids_by_status.entry(new_status).or_default(),
                                id,
                            );
                        }
                    } else {
                        insert_sorted(&mut self.task_ids, id);
                        insert_sorted(self.task_ids_by_status.entry(new_status).or_default(), id);
                    }
                    self.tasks.insert(id, value);
                    self.next_id = self.next_id.max(id.saturating_add(1));
                }
                StorageWrite::Submission(value) => {
                    let id = value.id;
                    let new_status = value.status();
                    self.record_types.insert(id, RecordTable::Submission);
                    if let Some(prev) = self.submissions.get(&id) {
                        let prev_status = prev.status();
                        if prev_status != new_status {
                            if let Some(list) = self.submission_ids_by_status.get_mut(&prev_status)
                            {
                                remove_sorted(list, id);
                            }
                            insert_sorted(
                                self.submission_ids_by_status.entry(new_status).or_default(),
                                id,
                            );
                        }
                        if let Some(prev_req) = &prev.request_id
                            && let Some(reqs) =
                                self.submission_ids_by_request.get_mut(&prev.conversation_id)
                            && reqs.get(prev_req) == Some(&id)
                        {
                            reqs.remove(prev_req);
                            if reqs.is_empty() {
                                self.submission_ids_by_request.remove(&prev.conversation_id);
                            }
                        }
                    } else {
                        insert_sorted(&mut self.submission_ids, id);
                        insert_sorted(
                            self.submission_ids_by_status.entry(new_status).or_default(),
                            id,
                        );
                    }
                    if let Some(req_id) = &value.request_id {
                        self.submission_ids_by_request
                            .entry(value.conversation_id)
                            .or_default()
                            .insert(req_id.clone(), id);
                    }
                    self.submissions.insert(id, value);
                    self.next_id = self.next_id.max(id.saturating_add(1));
                }
                StorageWrite::DocumentCreate { .. }
                | StorageWrite::DocumentCopy { .. }
                | StorageWrite::DocumentChange { .. }
                | StorageWrite::DocumentRetire { .. } => {}
            }
        }

        // Existing retirements first so an address replaced in the same batch updates `current_id` cleanly.
        for (&id, action) in &actions {
            if action.create.is_some() {
                continue;
            }
            if let Some(stored) = self.documents.get_mut(&id) {
                if let Some(content) = &action.content {
                    let rev = StoredRevision {
                        seq,
                        content: content.clone(),
                    };
                    if matches!(content, DocumentContent::Base { .. })
                        && stored.record.is_current_only()
                    {
                        stored.revisions.clear();
                    }
                    stored.revisions.push(rev);
                }
                if action.retire {
                    stored.record.retired_at = Some(seq);
                    if stored.record.is_current_only() {
                        stored.revisions.clear();
                    }
                    let addr_key = address_key(&stored.record.address());
                    if let Some(addr_idx) = self.document_addresses.get_mut(&addr_key)
                        && addr_idx.current_id == Some(id)
                    {
                        addr_idx.current_id = None;
                    }
                }
            }
        }

        for (id, action) in actions {
            let Some(create) = action.create else {
                continue;
            };
            let retired_at = if action.retire { Some(seq) } else { None };
            let record = create.to_record(seq, retired_at);
            let mut revisions = Vec::new();
            if !(action.retire && record.is_current_only())
                && let Some(content) = action.content
            {
                revisions.push(StoredRevision { seq, content });
            }
            let addr_key = address_key(&record.address());
            let scope_k = scope_key(&record.scope);
            self.record_types.insert(id, RecordTable::Document);
            let addr_idx = self.document_addresses.entry(addr_key).or_default();
            insert_sorted(&mut addr_idx.ids, id);
            if !action.retire {
                addr_idx.current_id = Some(id);
            }
            insert_sorted(self.document_ids_by_scope.entry(scope_k).or_default(), id);
            self.documents
                .insert(id, MemoryDocument { record, revisions });
            self.next_id = self.next_id.max(id.saturating_add(1));
        }

        self.next_seq = seq + 1;
    }

    fn materialize_document(
        &self,
        id: DocumentId,
        at: DocumentPoint,
    ) -> Result<Option<StoredDocument>, StorageError> {
        let Some(stored) = self.documents.get(&id) else {
            return Ok(None);
        };
        if !matches!(at, DocumentPoint::Current) && stored.record.is_current_only() {
            return Err(StorageError::Request(format!(
                "Document {id} does not retain historical content"
            )));
        }
        if !stored.record.is_alive_at(at) {
            return Ok(None);
        }
        let revisions: Vec<&StoredRevision> = match at {
            DocumentPoint::Current => stored.revisions.iter().collect(),
            DocumentPoint::Seq(seq) => stored.revisions.iter().filter(|r| r.seq <= seq).collect(),
        };
        let Some(base_pos) = revisions
            .iter()
            .rposition(|r| matches!(r.content, DocumentContent::Base { .. }))
        else {
            return Err(StorageError::Backend(format!(
                "Document {id} is missing a required base"
            )));
        };
        let base_rev = revisions[base_pos];
        let DocumentContent::Base {
            version: base_version,
            value: ref base_obj,
        } = base_rev.content
        else {
            return Err(StorageError::Backend(format!(
                "Document {id} is missing a required base"
            )));
        };
        let mut current = JsonValue::Object(base_obj.clone());
        let mut latest_seq = base_rev.seq;
        for rev in &revisions[base_pos + 1..] {
            let DocumentContent::Delta { version, ref ops } = rev.content else {
                return Err(StorageError::Backend(format!(
                    "Document {id} crosses a stored version boundary without a base"
                )));
            };
            if version != base_version {
                return Err(StorageError::Backend(format!(
                    "Document {id} crosses a stored version boundary without a base"
                )));
            }
            apply_delta_in_place(&mut current, ops)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            latest_seq = rev.seq;
        }
        let JsonValue::Object(value_obj) = current else {
            return Err(StorageError::Backend(format!(
                "Document {id} root replaced with non-object value"
            )));
        };
        Ok(Some(StoredDocument {
            record: stored.record.clone(),
            version: base_version,
            value: value_obj,
            deltas_since_base: revisions.len() - base_pos - 1,
            latest_seq,
        }))
    }

    fn visible_entries_desc(
        &self,
        conversation_id: ConversationId,
        min_entry_id: Option<EntryId>,
        max_entry_id: Option<EntryId>,
        max_items: usize,
    ) -> Result<Vec<EntryRecord>, StorageError> {
        if !self.conversations.contains_key(&conversation_id) {
            return Err(StorageError::Request(format!(
                "Unknown conversation: {conversation_id}"
            )));
        }
        let lower = min_entry_id.unwrap_or(i64::MIN);
        let mut upper = max_entry_id.unwrap_or(i64::MAX);
        let mut current_id = conversation_id;
        let mut out = Vec::new();
        loop {
            if let Some(ids) = self.entry_ids.get(&current_id) {
                let end = upper_bound(ids, upper);
                for &id in ids[..end].iter().rev() {
                    if id < lower {
                        break;
                    }
                    if let Some(entry) = self.entries.get(&id) {
                        out.push(entry.clone());
                        if out.len() >= max_items {
                            return Ok(out);
                        }
                    }
                }
            }
            let Some(conv) = self.conversations.get(&current_id) else {
                break;
            };
            let Some(parent) = conv.parent else {
                break;
            };
            upper = upper.min(parent.at);
            if upper < lower {
                break;
            }
            current_id = parent.conversation_id;
        }
        Ok(out)
    }

    fn visible_entries_asc(
        &self,
        conversation_id: ConversationId,
        min_entry_id: Option<EntryId>,
        max_entry_id: Option<EntryId>,
        max_items: usize,
    ) -> Result<Vec<EntryRecord>, StorageError> {
        if !self.conversations.contains_key(&conversation_id) {
            return Err(StorageError::Request(format!(
                "Unknown conversation: {conversation_id}"
            )));
        }
        let lower = min_entry_id.unwrap_or(i64::MIN);
        let mut upper = max_entry_id.unwrap_or(i64::MAX);
        let mut segments = Vec::new();
        let mut current_id = conversation_id;
        loop {
            segments.push((current_id, upper));
            let Some(conv) = self.conversations.get(&current_id) else {
                break;
            };
            let Some(parent) = conv.parent else {
                break;
            };
            upper = upper.min(parent.at);
            if upper < lower {
                break;
            }
            current_id = parent.conversation_id;
        }

        let mut out = Vec::new();
        for &(seg_conv_id, seg_upper) in segments.iter().rev() {
            if let Some(ids) = self.entry_ids.get(&seg_conv_id) {
                let start = lower_bound(ids, lower);
                for &id in &ids[start..] {
                    if id > seg_upper {
                        break;
                    }
                    if let Some(entry) = self.entries.get(&id) {
                        out.push(entry.clone());
                        if out.len() >= max_items {
                            return Ok(out);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn find_latest_head_marker(
        &self,
        conversation_id: ConversationId,
        at_or_before_entry_id: Option<EntryId>,
    ) -> Result<Option<EntryRecord>, StorageError> {
        if !self.conversations.contains_key(&conversation_id) {
            return Err(StorageError::Request(format!(
                "Unknown conversation: {conversation_id}"
            )));
        }
        let mut current_id = conversation_id;
        let mut upper = at_or_before_entry_id.unwrap_or(i64::MAX);
        loop {
            if let Some(head_ids) = self.head_entry_ids.get(&current_id) {
                let end = upper_bound(head_ids, upper);
                if end > 0
                    && let Some(entry) = self.entries.get(&head_ids[end - 1])
                {
                    return Ok(Some(entry.clone()));
                }
            }
            let Some(conv) = self.conversations.get(&current_id) else {
                return Ok(None);
            };
            let Some(parent) = conv.parent else {
                return Ok(None);
            };
            upper = upper.min(parent.at);
            current_id = parent.conversation_id;
        }
    }
}

type CommitReply = oneshot::Sender<Result<(Vec<Seq>, Option<ConflictError>), StorageError>>;

enum MemoryCmd {
    MintId(oneshot::Sender<Result<i64, StorageError>>),
    Commit {
        batches: Vec<Vec<StorageWrite>>,
        reply: CommitReply,
    },
    Conversation {
        id: ConversationId,
        reply: oneshot::Sender<Result<Option<ConversationRecord>, StorageError>>,
    },
    ScanConversations {
        query: ConversationQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<ConversationRecord>, StorageError>>,
    },
    Entry {
        id: EntryId,
        reply: oneshot::Sender<Result<Option<StoredEntry>, StorageError>>,
    },
    VisibleEntry {
        conversation_id: ConversationId,
        id: EntryId,
        reply: oneshot::Sender<Result<Option<StoredEntry>, StorageError>>,
    },
    FindLatestHeadMarker {
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
        reply: oneshot::Sender<Result<Option<EntryRecord>, StorageError>>,
    },
    ScanEntries {
        query: EntryQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<EntryRecord>, StorageError>>,
    },
    Task {
        id: TaskId,
        reply: oneshot::Sender<Result<Option<TaskRecord>, StorageError>>,
    },
    ScanTasks {
        query: TaskQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<TaskRecord>, StorageError>>,
    },
    Submission {
        id: SubmissionId,
        reply: oneshot::Sender<Result<Option<SubmissionRecord>, StorageError>>,
    },
    ScanSubmissions {
        query: SubmissionQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<SubmissionRecord>, StorageError>>,
    },
    SubmissionByRequest {
        conversation_id: ConversationId,
        request_id: String,
        reply: oneshot::Sender<Result<Option<SubmissionRecord>, StorageError>>,
    },
    FindDocument {
        address: DocumentAddress,
        at: DocumentPoint,
        reply: oneshot::Sender<Result<Option<DocumentRecord>, StorageError>>,
    },
    Document {
        id: DocumentId,
        at: DocumentPoint,
        reply: oneshot::Sender<Result<Option<StoredDocument>, StorageError>>,
    },
    ScanDocuments {
        query: DocumentQuery,
        limit: usize,
        cursor: Option<Cursor>,
        reply: oneshot::Sender<Result<Page<DocumentRecord>, StorageError>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), StorageError>>,
    },
}

fn run_memory_worker(rx: mpsc::Receiver<MemoryCmd>) {
    let mut state = MemoryState::new();
    while let Ok(cmd) = rx.recv() {
        match cmd {
            MemoryCmd::MintId(reply) => {
                let _ = reply.send(state.mint_id());
            }
            MemoryCmd::Commit { batches, reply } => {
                let _ = reply.send(state.commit(batches));
            }
            MemoryCmd::Conversation { id, reply } => {
                let res = state
                    .assert_open()
                    .map(|()| state.conversations.get(&id).cloned());
                let _ = reply.send(res);
            }
            MemoryCmd::ScanConversations {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = (|| {
                    state.assert_open()?;
                    let empty = Vec::new();
                    let ids = if let Some(owner_task_id) = query.owner_task_id {
                        state
                            .conversation_ids_by_owner_task
                            .get(&owner_task_id)
                            .unwrap_or(&empty)
                    } else if let Some(owner_conv_id) = query.owner_conversation_id {
                        state
                            .conversation_ids_by_owner_conversation
                            .get(&owner_conv_id)
                            .unwrap_or(&empty)
                    } else {
                        &state.conversation_ids
                    };
                    let start = scan_start(query.order, cursor.as_ref(), ScanOrder::Ascending)?;
                    let mut values = Vec::new();
                    for idx in scan_indexes(ids, start) {
                        if values.len() > limit {
                            break;
                        }
                        if let Some(conv) = state.conversations.get(&ids[idx]) {
                            if let Some(owner_conv_id) = query.owner_conversation_id
                                && conv.owner.map(|o| o.conversation_id) != Some(owner_conv_id)
                            {
                                continue;
                            }
                            values.push(conv.clone());
                        }
                    }
                    Ok(paginate(values, limit, start.order, |c| c.id))
                })();
                let _ = reply.send(res);
            }
            MemoryCmd::Entry { id, reply } => {
                let res = state.assert_open().map(|()| {
                    state.entries.get(&id).and_then(|e| {
                        let seq = state.entry_commit_seqs.get(&id).copied()?;
                        Some(StoredEntry {
                            entry: e.clone(),
                            commit_seq: seq,
                        })
                    })
                });
                let _ = reply.send(res);
            }
            MemoryCmd::VisibleEntry {
                conversation_id,
                id,
                reply,
            } => {
                let res = (|| {
                    state.assert_open()?;
                    let found = state
                        .visible_entries_desc(conversation_id, Some(id), Some(id), 1)?
                        .into_iter()
                        .next();
                    Ok(found.and_then(|e| {
                        let seq = state.entry_commit_seqs.get(&id).copied()?;
                        Some(StoredEntry {
                            entry: e,
                            commit_seq: seq,
                        })
                    }))
                })();
                let _ = reply.send(res);
            }
            MemoryCmd::FindLatestHeadMarker {
                conversation_id,
                at_or_before,
                reply,
            } => {
                let res = state
                    .assert_open()
                    .and_then(|()| state.find_latest_head_marker(conversation_id, at_or_before));
                let _ = reply.send(res);
            }
            MemoryCmd::ScanEntries {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = (|| {
                    state.assert_open()?;
                    let start = scan_start(query.order, cursor.as_ref(), ScanOrder::Descending)?;
                    let mut min_id = query.min_entry_id;
                    let mut max_id = query.max_entry_id;
                    if let Some(after) = start.after {
                        match start.order {
                            ScanOrder::Descending => {
                                max_id = Some(max_id.unwrap_or(after).min(after.saturating_sub(1)));
                            }
                            ScanOrder::Ascending => {
                                min_id = Some(min_id.unwrap_or(after).max(after.saturating_add(1)));
                            }
                        }
                    }
                    if let (Some(lo), Some(hi)) = (min_id, max_id)
                        && lo > hi
                    {
                        if !state.conversations.contains_key(&query.conversation_id) {
                            return Err(StorageError::Request(format!(
                                "Unknown conversation: {}",
                                query.conversation_id
                            )));
                        }
                        return Ok(Page::empty());
                    }
                    let values = match start.order {
                        ScanOrder::Descending => state.visible_entries_desc(
                            query.conversation_id,
                            min_id,
                            max_id,
                            limit.saturating_add(1),
                        )?,
                        ScanOrder::Ascending => state.visible_entries_asc(
                            query.conversation_id,
                            min_id,
                            max_id,
                            limit.saturating_add(1),
                        )?,
                    };
                    Ok(paginate(values, limit, start.order, |e| e.id))
                })();
                let _ = reply.send(res);
            }
            MemoryCmd::Task { id, reply } => {
                let res = state
                    .assert_open()
                    .map(|()| state.tasks.get(&id).cloned());
                let _ = reply.send(res);
            }
            MemoryCmd::ScanTasks {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = (|| {
                    state.assert_open()?;
                    let start = scan_start(query.order, cursor.as_ref(), ScanOrder::Ascending)?;
                    let empty = Vec::new();
                    let ids = match query.status {
                        None => &state.task_ids,
                        Some(st) => state.task_ids_by_status.get(&st).unwrap_or(&empty),
                    };
                    let mut values = Vec::new();
                    for idx in scan_indexes(ids, start) {
                        if values.len() > limit {
                            break;
                        }
                        if let Some(task) = state.tasks.get(&ids[idx]) {
                            if let Some(conv_id) = query.conversation_id
                                && task.conversation_id != conv_id
                            {
                                continue;
                            }
                            if let Some(ref kind) = query.kind
                                && &task.kind != kind
                            {
                                continue;
                            }
                            if let Some(abort_req) = query.abort_requested
                                && task.abort_requested != abort_req
                            {
                                continue;
                            }
                            if let Some(bg) = query.background
                                && task.background != bg
                            {
                                continue;
                            }
                            values.push(task.clone());
                        }
                    }
                    Ok(paginate(values, limit, start.order, |t| t.id))
                })();
                let _ = reply.send(res);
            }
            MemoryCmd::Submission { id, reply } => {
                let res = state
                    .assert_open()
                    .map(|()| state.submissions.get(&id).cloned());
                let _ = reply.send(res);
            }
            MemoryCmd::ScanSubmissions {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = (|| {
                    state.assert_open()?;
                    let start = scan_start(query.order, cursor.as_ref(), ScanOrder::Ascending)?;
                    let empty = Vec::new();
                    let ids = match query.status {
                        None => &state.submission_ids,
                        Some(st) => state.submission_ids_by_status.get(&st).unwrap_or(&empty),
                    };
                    let mut values = Vec::new();
                    for idx in scan_indexes(ids, start) {
                        if values.len() > limit {
                            break;
                        }
                        if let Some(sub) = state.submissions.get(&ids[idx]) {
                            if let Some(conv_id) = query.conversation_id
                                && sub.conversation_id != conv_id
                            {
                                continue;
                            }
                            values.push(sub.clone());
                        }
                    }
                    Ok(paginate(values, limit, start.order, |s| s.id))
                })();
                let _ = reply.send(res);
            }
            MemoryCmd::SubmissionByRequest {
                conversation_id,
                request_id,
                reply,
            } => {
                let res = state.assert_open().map(|()| {
                    state
                        .submission_ids_by_request
                        .get(&conversation_id)
                        .and_then(|reqs| reqs.get(&request_id))
                        .and_then(|id| state.submissions.get(id).cloned())
                });
                let _ = reply.send(res);
            }
            MemoryCmd::FindDocument { address, at, reply } => {
                let res = state.assert_open().map(|()| {
                    let addr_k = address_key(&address);
                    let idx = state.document_addresses.get(&addr_k)?;
                    match at {
                        DocumentPoint::Current => {
                            let cur_id = idx.current_id?;
                            state.documents.get(&cur_id).map(|d| d.record.clone())
                        }
                        DocumentPoint::Seq(_) => {
                            for id in &idx.ids {
                                if let Some(doc) = state.documents.get(id)
                                    && doc.record.is_alive_at(at)
                                {
                                    return Some(doc.record.clone());
                                }
                            }
                            None
                        }
                    }
                });
                let _ = reply.send(res);
            }
            MemoryCmd::Document { id, at, reply } => {
                let res = state
                    .assert_open()
                    .and_then(|()| state.materialize_document(id, at));
                let _ = reply.send(res);
            }
            MemoryCmd::ScanDocuments {
                query,
                limit,
                cursor,
                reply,
            } => {
                let res = (|| {
                    state.assert_open()?;
                    let after = cursor_id(cursor.as_ref())?;
                    let empty = Vec::new();
                    let scope_k = scope_key(&query.scope);
                    let ids = state.document_ids_by_scope.get(&scope_k).unwrap_or(&empty);
                    let start = match after {
                        None => 0,
                        Some(after_id) => upper_bound(ids, after_id),
                    };
                    let mut values = Vec::new();
                    for &id in &ids[start..] {
                        if values.len() > limit {
                            break;
                        }
                        if let Some(doc) = state.documents.get(&id) {
                            if let Some(ref k) = query.kind
                                && &doc.record.kind != k
                            {
                                continue;
                            }
                            if doc.record.is_alive_at(query.at) {
                                values.push(doc.record.clone());
                            }
                        }
                    }
                    Ok(paginate(values, limit, ScanOrder::Ascending, |d| d.id))
                })();
                let _ = reply.send(res);
            }
            MemoryCmd::Close { reply } => {
                state.closed = true;
                let _ = reply.send(Ok(()));
                break;
            }
        }
    }
}

/// Detached actor-backed in-memory `Storage` implementation (`@earendil-works/pi-durable/storage/memory`).
#[derive(Clone)]
pub struct MemoryStorage {
    tx: mpsc::Sender<MemoryCmd>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for MemoryStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStorage")
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish()
    }
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStorage {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || run_memory_worker(rx));
        Self {
            tx,
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn request<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T, StorageError>>) -> MemoryCmd,
    ) -> Result<T, StorageError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(StorageError::Closed("MemoryStorage is closed".to_owned()));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(make_cmd(reply_tx))
            .map_err(|_| StorageError::Closed("MemoryStorage is closed".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Closed("MemoryStorage is closed".to_owned()))?
    }
}

impl Storage for MemoryStorage {
    fn commit<'a>(
        &'a self,
        batches: &'a [Vec<StorageWrite>],
        receive: CommitReceive<'a>,
        _context: &'a Context,
    ) -> BoxFuture<'a, Result<CommitResult, StorageError>> {
        Box::pin(async move {
            let owned_batches = batches.to_vec();
            let (seqs, refused) = self
                .request(|reply| MemoryCmd::Commit {
                    batches: owned_batches,
                    reply,
                })
                .await?;
            for (idx, &seq) in seqs.iter().enumerate() {
                receive(idx, seq);
            }
            Ok(CommitResult {
                stored: seqs.len(),
                refused,
            })
        })
    }

    fn mint_id(&self) -> BoxFuture<'_, Result<i64, StorageError>> {
        Box::pin(async move { self.request(MemoryCmd::MintId).await })
    }

    fn conversation<'a>(
        &'a self,
        id: ConversationId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| MemoryCmd::Conversation { id, reply })
                .await
        })
    }

    fn scan_conversations<'a>(
        &'a self,
        query: &'a ConversationQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<ConversationRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let q = query.clone();
            let c = cursor.cloned();
            self.request(|reply| MemoryCmd::ScanConversations {
                query: q,
                limit,
                cursor: c,
                reply,
            })
            .await
        })
    }

    fn entry<'a>(
        &'a self,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| MemoryCmd::Entry { id, reply }).await
        })
    }

    fn visible_entry<'a>(
        &'a self,
        conversation_id: ConversationId,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| MemoryCmd::VisibleEntry {
                conversation_id,
                id,
                reply,
            })
            .await
        })
    }

    fn find_latest_head_marker<'a>(
        &'a self,
        conversation_id: ConversationId,
        at_or_before_entry_id: Option<EntryId>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<EntryRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| MemoryCmd::FindLatestHeadMarker {
                conversation_id,
                at_or_before: at_or_before_entry_id,
                reply,
            })
            .await
        })
    }

    fn scan_entries<'a>(
        &'a self,
        query: &'a EntryQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<EntryRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let q = query.clone();
            let c = cursor.cloned();
            self.request(|reply| MemoryCmd::ScanEntries {
                query: q,
                limit,
                cursor: c,
                reply,
            })
            .await
        })
    }

    fn task<'a>(
        &'a self,
        id: TaskId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| MemoryCmd::Task { id, reply }).await
        })
    }

    fn scan_tasks<'a>(
        &'a self,
        query: &'a TaskQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<TaskRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let q = query.clone();
            let c = cursor.cloned();
            self.request(|reply| MemoryCmd::ScanTasks {
                query: q,
                limit,
                cursor: c,
                reply,
            })
            .await
        })
    }

    fn submission<'a>(
        &'a self,
        id: SubmissionId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| MemoryCmd::Submission { id, reply })
                .await
        })
    }

    fn scan_submissions<'a>(
        &'a self,
        query: &'a SubmissionQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<SubmissionRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let q = query.clone();
            let c = cursor.cloned();
            self.request(|reply| MemoryCmd::ScanSubmissions {
                query: q,
                limit,
                cursor: c,
                reply,
            })
            .await
        })
    }

    fn submission_by_request<'a>(
        &'a self,
        conversation_id: ConversationId,
        request_id: &'a str,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let req_id = request_id.to_owned();
            self.request(|reply| MemoryCmd::SubmissionByRequest {
                conversation_id,
                request_id: req_id,
                reply,
            })
            .await
        })
    }

    fn find_document<'a>(
        &'a self,
        address: &'a DocumentAddress,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<DocumentRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let addr = address.clone();
            self.request(|reply| MemoryCmd::FindDocument {
                address: addr,
                at,
                reply,
            })
            .await
        })
    }

    fn document<'a>(
        &'a self,
        id: DocumentId,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredDocument>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| MemoryCmd::Document { id, at, reply })
                .await
        })
    }

    fn scan_documents<'a>(
        &'a self,
        query: &'a DocumentQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<DocumentRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let q = query.clone();
            let c = cursor.cloned();
            self.request(|reply| MemoryCmd::ScanDocuments {
                query: q,
                limit,
                cursor: c,
                reply,
            })
            .await
        })
    }

    fn close<'a>(&'a self, _context: &'a Context) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            if self.closed.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            if self.tx.send(MemoryCmd::Close { reply: reply_tx }).is_ok() {
                let _ = reply_rx.await;
            }
            Ok(())
        })
    }
}
