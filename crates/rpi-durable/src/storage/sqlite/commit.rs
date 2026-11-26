use std::collections::{BTreeMap, HashMap, HashSet};

use rpi_foundation::JsonValue;

use crate::errors::{ConflictError, StorageError};
use crate::ids::{DocumentId, Seq};
use crate::storage::sqlite::rows::{
    AddressParts, address_columns_key, address_key, address_parts, encode_indexed_string,
    encode_json, is_current_only, parse_json,
};
use crate::storage::sqlite::schema::SqliteTables;
use crate::storage::sqlite::statements::{
    SqlCell, insert_rows, read_rows_i64, read_rows_json, run_for_each_i64,
};
use crate::types::{
    DocumentContent, DocumentCopySource, DocumentCreate, DocumentRecord, StorageWrite,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordClaim {
    pub id: i64,
    pub table: &'static str,
}

pub fn claim_of(write: &StorageWrite) -> Option<RecordClaim> {
    match write {
        StorageWrite::Conversation(v) => Some(RecordClaim {
            id: v.id,
            table: "conversation",
        }),
        StorageWrite::Entry(v) => Some(RecordClaim {
            id: v.id,
            table: "entry",
        }),
        StorageWrite::Task(v) => Some(RecordClaim {
            id: v.id,
            table: "task",
        }),
        StorageWrite::Submission(v) => Some(RecordClaim {
            id: v.id,
            table: "submission",
        }),
        StorageWrite::DocumentCreate { record, .. }
        | StorageWrite::DocumentCopy { record, .. } => Some(RecordClaim {
            id: record.id,
            table: "document",
        }),
        StorageWrite::DocumentChange { .. } | StorageWrite::DocumentRetire { .. } => None,
    }
}

#[derive(Debug, Clone)]
pub struct SqliteDocAction {
    pub create: Option<DocumentCreate>,
    pub copy: Option<DocumentCopySource>,
    pub content: Option<DocumentContent>,
    pub retire: bool,
    pub expected_seq: Option<Seq>,
}

pub fn prepare_document_actions(
    writes: &[StorageWrite],
) -> Result<BTreeMap<DocumentId, SqliteDocAction>, ConflictError> {
    let mut actions: BTreeMap<DocumentId, SqliteDocAction> = BTreeMap::new();
    for write in writes {
        match write {
            StorageWrite::DocumentCreate {
                record,
                version,
                value,
            } => {
                let action = actions.entry(record.id).or_insert(SqliteDocAction {
                    create: None,
                    copy: None,
                    content: None,
                    retire: false,
                    expected_seq: None,
                });
                if action.create.is_some() || action.content.is_some() || action.copy.is_some() {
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
            StorageWrite::DocumentCopy { record, source } => {
                let action = actions.entry(record.id).or_insert(SqliteDocAction {
                    create: None,
                    copy: None,
                    content: None,
                    retire: false,
                    expected_seq: None,
                });
                if action.create.is_some() || action.content.is_some() || action.copy.is_some() {
                    return Err(ConflictError::new(format!(
                        "Document {} has more than one content command",
                        record.id
                    )));
                }
                action.create = Some(record.clone());
                action.copy = Some(*source);
            }
            StorageWrite::DocumentChange {
                id,
                content,
                expected_seq,
            } => {
                let action = actions.entry(*id).or_insert(SqliteDocAction {
                    create: None,
                    copy: None,
                    content: None,
                    retire: false,
                    expected_seq: None,
                });
                if action.content.is_some() || action.copy.is_some() || action.create.is_some() {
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
                let action = actions.entry(*id).or_insert(SqliteDocAction {
                    create: None,
                    copy: None,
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

pub struct CommitState {
    record_ids: HashMap<i64, String>,
    documents: HashMap<DocumentId, DocumentRecord>,
    versions: HashMap<DocumentId, u32>,
    latest_seqs: HashMap<DocumentId, Seq>,
    current: HashMap<String, Option<DocumentId>>,
}

impl CommitState {
    pub fn read(
        conn: &rusqlite::Connection,
        tables: &SqliteTables,
        batches: &[Vec<StorageWrite>],
    ) -> Result<Self, StorageError> {
        let mut ids: Vec<i64> = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut doc_ids: Vec<i64> = Vec::new();
        let mut seen_doc_ids = HashSet::new();
        let mut rev_probe_ids: Vec<i64> = Vec::new();
        let mut seen_probe_ids = HashSet::new();
        let mut addresses: BTreeMap<String, AddressParts> = BTreeMap::new();

        for writes in batches {
            for write in writes {
                if let Some(claim) = claim_of(write)
                    && seen_ids.insert(claim.id)
                {
                    ids.push(claim.id);
                }
                match write {
                    StorageWrite::DocumentCreate { record, .. }
                    | StorageWrite::DocumentCopy { record, .. } => {
                        if seen_doc_ids.insert(record.id) {
                            doc_ids.push(record.id);
                        }
                        let addr = record.address();
                        addresses
                            .entry(address_key(&addr))
                            .or_insert_with(|| address_parts(&addr));
                    }
                    StorageWrite::DocumentChange {
                        id,
                        content,
                        expected_seq,
                    } => {
                        if seen_doc_ids.insert(*id) {
                            doc_ids.push(*id);
                        }
                        if (matches!(content, DocumentContent::Delta { .. })
                            || expected_seq.is_some())
                            && seen_probe_ids.insert(*id)
                        {
                            rev_probe_ids.push(*id);
                        }
                    }
                    StorageWrite::DocumentRetire { id, expected_seq } => {
                        if seen_doc_ids.insert(*id) {
                            doc_ids.push(*id);
                        }
                        if expected_seq.is_some() && seen_probe_ids.insert(*id) {
                            rev_probe_ids.push(*id);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut record_ids = HashMap::new();
        let rec_sql = format!(
            "SELECT id, record_type FROM {} WHERE id IN (SELECT value FROM json_each(?1))",
            tables.record_ids
        );
        for (id, record_type) in read_rows_i64(conn, &rec_sql, &ids, |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            record_ids.insert(id, record_type);
        }

        let mut documents = HashMap::new();
        let doc_sql = format!(
            "SELECT record FROM {} WHERE id IN (SELECT value FROM json_each(?1))",
            tables.documents
        );
        for raw_rec in read_rows_i64(conn, &doc_sql, &doc_ids, |row| row.get::<_, String>(0))? {
            let rec: DocumentRecord = parse_json(&raw_rec)?;
            documents.insert(rec.id, rec);
        }

        let mut versions = HashMap::new();
        let mut latest_seqs = HashMap::new();
        let probe_sql = format!(
            "SELECT requested.value AS document_id,
                (SELECT seq FROM {} WHERE document_id = requested.value ORDER BY seq DESC LIMIT 1) AS latest_seq,
                (SELECT version FROM {} WHERE document_id = requested.value ORDER BY seq DESC LIMIT 1) AS version
             FROM json_each(?1) AS requested",
            tables.document_revisions, tables.document_revisions
        );
        for (doc_id, seq_opt, ver_opt) in
            read_rows_i64(conn, &probe_sql, &rev_probe_ids, |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<u32>>(2)?,
                ))
            })?
        {
            if let Some(s) = seq_opt {
                latest_seqs.insert(doc_id, s);
            }
            if let Some(v) = ver_opt {
                versions.insert(doc_id, v);
            }
        }

        let current = read_current(conn, tables, &addresses)?;
        Ok(Self {
            record_ids,
            documents,
            versions,
            latest_seqs,
            current,
        })
    }

    pub fn check(
        &self,
        writes: &[StorageWrite],
        actions: &BTreeMap<DocumentId, SqliteDocAction>,
    ) -> Result<(), ConflictError> {
        self.check_ids(writes)?;
        self.check_documents(actions)
    }

    pub fn apply(
        &mut self,
        writes: &[StorageWrite],
        actions: &BTreeMap<DocumentId, SqliteDocAction>,
        seq: Seq,
    ) {
        for write in writes {
            if let Some(claim) = claim_of(write) {
                self.record_ids.insert(claim.id, claim.table.to_owned());
            }
        }
        for (&id, action) in actions {
            if action.create.is_none()
                && action.retire
                && let Some(existing) = self.documents.get(&id).cloned()
            {
                let mut updated = existing;
                updated.retired_at = Some(seq);
                let k = address_key(&updated.address());
                if self.current.get(&k).copied().flatten() == Some(id) {
                    self.current.insert(k, None);
                }
                self.documents.insert(id, updated);
            }
            if let Some(content) = &action.content
                && action.create.is_none()
            {
                self.versions.insert(id, content.version());
                self.latest_seqs.insert(id, seq);
            }
        }
        for (&id, action) in actions {
            if let Some(create) = &action.create {
                let retired_at = if action.retire { Some(seq) } else { None };
                let record = create.to_record(seq, retired_at);
                if !action.retire {
                    self.current
                        .insert(address_key(&record.address()), Some(id));
                }
                self.documents.insert(id, record);
                if let Some(content) = &action.content {
                    self.versions.insert(id, content.version());
                    self.latest_seqs.insert(id, seq);
                }
            }
        }
    }

    pub fn document(&self, id: DocumentId) -> Option<&DocumentRecord> {
        self.documents.get(&id)
    }

    fn check_ids(&self, writes: &[StorageWrite]) -> Result<(), ConflictError> {
        let mut claimed: HashMap<i64, &'static str> = HashMap::new();
        for write in writes {
            let Some(claim) = claim_of(write) else {
                continue;
            };
            let existing = self.record_ids.get(&claim.id).map(String::as_str);
            let earlier = claimed.get(&claim.id).copied();
            if matches!(claim.table, "conversation" | "entry" | "document") {
                if let Some(ex) = existing {
                    return Err(ConflictError::new(format!(
                        "ID {} already belongs to {ex}",
                        claim.id
                    )));
                }
                if earlier.is_some() {
                    return Err(ConflictError::new(format!(
                        "ID {} is written more than once",
                        claim.id
                    )));
                }
            } else {
                if let Some(ex) = existing
                    && ex != claim.table
                {
                    return Err(ConflictError::new(format!(
                        "ID {} already belongs to {ex}",
                        claim.id
                    )));
                }
                if let Some(prev) = earlier
                    && prev != claim.table
                {
                    return Err(ConflictError::new(format!(
                        "ID {} is written as two record types",
                        claim.id
                    )));
                }
            }
            claimed.insert(claim.id, claim.table);
        }
        Ok(())
    }

    fn check_documents(
        &self,
        actions: &BTreeMap<DocumentId, SqliteDocAction>,
    ) -> Result<(), ConflictError> {
        let mut live_counts: HashMap<String, i64> = HashMap::new();
        for (&id, action) in actions {
            if let Some(copy_src) = action.copy
                && actions.contains_key(&copy_src.id)
            {
                return Err(ConflictError::new(format!(
                    "Document copy {id} source is changed in the copy batch"
                )));
            }
            let existing = self.documents.get(&id);
            if action.create.is_none() && existing.is_none() {
                return Err(ConflictError::new(format!("Unknown document: {id}")));
            }
            if action.create.is_some() && existing.is_some() {
                return Err(ConflictError::new(format!("Document {id} already exists")));
            }
            if let Some(ex) = existing
                && ex.retired_at.is_some()
            {
                return Err(ConflictError::new(format!("Document {id} is retired")));
            }
            if let Some(expected_seq) = action.expected_seq {
                let actual_seq = self.latest_seqs.get(&id).copied();
                if actual_seq != Some(expected_seq) {
                    return Err(ConflictError::new(format!(
                        "Document {id} CAS conflict: expected seq {expected_seq}, found {actual_seq:?}"
                    )));
                }
            }
            if let Some(DocumentContent::Delta { version, .. }) = &action.content {
                let Some(&prev_version) = self.versions.get(&id) else {
                    return Err(ConflictError::new(format!("Document {id} delta has no base")));
                };
                if prev_version != *version {
                    return Err(ConflictError::new(format!(
                        "Document {id} version transition requires a base"
                    )));
                }
            }
            if action.create.is_none() && !action.retire {
                continue;
            }
            let addr_key = if let Some(create) = &action.create {
                address_key(&create.address())
            } else if let Some(ex) = existing {
                address_key(&ex.address())
            } else {
                continue;
            };
            let live = live_counts.entry(addr_key.clone()).or_insert_with(|| {
                i64::from(self.current.get(&addr_key).copied().flatten().is_some())
            });
            if action.retire && existing.is_some() {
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
}

fn read_current(
    conn: &rusqlite::Connection,
    tables: &SqliteTables,
    addresses: &BTreeMap<String, AddressParts>,
) -> Result<HashMap<String, Option<DocumentId>>, StorageError> {
    let mut current: HashMap<String, Option<DocumentId>> = HashMap::new();
    for key in addresses.keys() {
        current.insert(key.clone(), None);
    }
    if addresses.is_empty() {
        return Ok(current);
    }
    let addr_tuples: Vec<JsonValue> = addresses
        .values()
        .map(|p| {
            serde_json::json!([p.kind, p.scope_kind, p.owner_id, p.family, p.key_value])
        })
        .collect();
    let sql = format!(
        "SELECT document.id, document.kind, document.scope_kind, document.owner_id, document.family, document.key_value
         FROM json_each(?1) AS address JOIN {} AS document
         ON document.kind = json_extract(address.value, '$[0]')
         AND document.scope_kind = json_extract(address.value, '$[1]')
         AND document.owner_id = json_extract(address.value, '$[2]')
         AND document.family = json_extract(address.value, '$[3]')
         AND document.key_value = json_extract(address.value, '$[4]')
         WHERE document.retired_at IS NULL",
        tables.documents
    );
    for (id, kind, scope_kind, owner_id, family, key_val) in
        read_rows_json(conn, &sql, &addr_tuples, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?
    {
        current.insert(
            address_columns_key(&kind, &scope_kind, owner_id, family, &key_val),
            Some(id),
        );
    }
    Ok(current)
}

#[derive(Default)]
pub struct PendingWrites {
    record_ids: BTreeMap<i64, &'static str>,
    conversations: Vec<Vec<SqlCell>>,
    entries: Vec<Vec<SqlCell>>,
    tasks: BTreeMap<i64, Vec<SqlCell>>,
    submissions: BTreeMap<i64, Vec<SqlCell>>,
    documents: BTreeMap<DocumentId, DocumentRecord>,
    cleared: BTreeMap<DocumentId, ()>,
    revisions: BTreeMap<DocumentId, Vec<Vec<SqlCell>>>,
}

impl PendingWrites {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(
        &mut self,
        writes: &[StorageWrite],
        actions: &BTreeMap<DocumentId, SqliteDocAction>,
        seq: Seq,
        state: &CommitState,
    ) -> Result<(), StorageError> {
        for write in writes {
            self.add_write(write, seq)?;
        }
        for (&id, action) in actions {
            if let Some(record) = state.document(id) {
                self.add_document(id, action, seq, record)?;
            }
        }
        Ok(())
    }

    fn add_write(&mut self, write: &StorageWrite, seq: Seq) -> Result<(), StorageError> {
        if let Some(claim) = claim_of(write) {
            self.record_ids.insert(claim.id, claim.table);
        }
        match write {
            StorageWrite::Conversation(val) => {
                self.conversations.push(vec![
                    SqlCell::Int(val.id),
                    val.owner
                        .map_or(SqlCell::Null, |o| SqlCell::Int(o.conversation_id)),
                    val.owner.map_or(SqlCell::Null, |o| SqlCell::Int(o.task_id)),
                    SqlCell::Text(encode_json(val)?),
                ]);
            }
            StorageWrite::Entry(val) => {
                self.entries.push(vec![
                    SqlCell::Int(val.id),
                    SqlCell::Int(val.conversation_id),
                    val.head.map_or(SqlCell::Null, SqlCell::Int),
                    SqlCell::Int(seq),
                    SqlCell::Text(encode_json(val)?),
                ]);
            }
            StorageWrite::Task(val) => {
                self.tasks.insert(
                    val.id,
                    vec![
                        SqlCell::Int(val.id),
                        SqlCell::Int(val.conversation_id),
                        SqlCell::Text(encode_indexed_string(&val.kind)),
                        SqlCell::Text(val.state.status().as_str().to_owned()),
                        SqlCell::Int(i64::from(val.abort_requested)),
                        SqlCell::Int(i64::from(val.background)),
                        SqlCell::Text(encode_json(val)?),
                    ],
                );
            }
            StorageWrite::Submission(val) => {
                self.submissions.insert(
                    val.id,
                    vec![
                        SqlCell::Int(val.id),
                        SqlCell::Int(val.conversation_id),
                        val.request_id.as_deref().map_or(SqlCell::Null, |req| {
                            SqlCell::Text(encode_indexed_string(req))
                        }),
                        SqlCell::Text(val.status().as_str().to_owned()),
                        SqlCell::Text(encode_json(val)?),
                    ],
                );
            }
            _ => {}
        }
        Ok(())
    }

    fn add_document(
        &mut self,
        id: DocumentId,
        action: &SqliteDocAction,
        seq: Seq,
        record: &DocumentRecord,
    ) -> Result<(), StorageError> {
        if action.create.is_some() || action.retire {
            self.documents.insert(id, record.clone());
        }
        if let Some(content) = &action.content {
            if matches!(content, DocumentContent::Base { .. }) && is_current_only(record) {
                self.clear(id);
            }
            let encoded = match content {
                DocumentContent::Base { value, .. } => encode_json(value)?,
                DocumentContent::Delta { ops, .. } => encode_json(ops)?,
            };
            self.revisions.entry(id).or_default().push(vec![
                SqlCell::Int(id),
                SqlCell::Int(seq),
                SqlCell::Text(content.kind_str().to_owned()),
                SqlCell::Int(i64::from(content.version())),
                SqlCell::Text(encoded),
            ]);
        }
        if action.retire && is_current_only(record) {
            self.clear(id);
        }
        Ok(())
    }

    fn clear(&mut self, id: DocumentId) {
        self.cleared.insert(id, ());
        self.revisions.remove(&id);
    }

    pub fn flush(
        &mut self,
        conn: &rusqlite::Connection,
        tables: &SqliteTables,
    ) -> Result<(), StorageError> {
        let rec_id_rows: Vec<Vec<SqlCell>> = std::mem::take(&mut self.record_ids)
            .into_iter()
            .map(|(id, tbl)| vec![SqlCell::Int(id), SqlCell::Text(tbl.to_owned())])
            .collect();
        insert_rows(
            conn,
            &tables.record_ids,
            &["id", "record_type"],
            rec_id_rows,
            "ON CONFLICT(id) DO NOTHING",
        )?;

        let conv_rows = std::mem::take(&mut self.conversations);
        insert_rows(
            conn,
            &tables.conversations,
            &["id", "owner_conversation_id", "owner_task_id", "record"],
            conv_rows,
            "",
        )?;

        let entry_rows = std::mem::take(&mut self.entries);
        insert_rows(
            conn,
            &tables.entries,
            &["id", "conversation_id", "head", "commit_seq", "record"],
            entry_rows,
            "",
        )?;

        let task_rows: Vec<Vec<SqlCell>> = std::mem::take(&mut self.tasks).into_values().collect();
        insert_rows(
            conn,
            &tables.tasks,
            &[
                "id",
                "conversation_id",
                "kind",
                "status",
                "abort_requested",
                "background",
                "record",
            ],
            task_rows,
            "ON CONFLICT(id) DO UPDATE SET conversation_id = excluded.conversation_id, kind = excluded.kind, status = excluded.status, abort_requested = excluded.abort_requested, background = excluded.background, record = excluded.record",
        )?;

        let sub_rows: Vec<Vec<SqlCell>> =
            std::mem::take(&mut self.submissions).into_values().collect();
        insert_rows(
            conn,
            &tables.submissions,
            &["id", "conversation_id", "request_id", "status", "record"],
            sub_rows,
            "ON CONFLICT(id) DO UPDATE SET conversation_id = excluded.conversation_id, request_id = excluded.request_id, status = excluded.status, record = excluded.record",
        )?;

        let docs_taken = std::mem::take(&mut self.documents);
        let mut doc_rows = Vec::with_capacity(docs_taken.len());
        for record in docs_taken.into_values() {
            let parts = address_parts(&record.address());
            doc_rows.push(vec![
                SqlCell::Int(record.id),
                SqlCell::Text(parts.kind),
                SqlCell::Int(parts.family),
                SqlCell::Text(parts.key_value),
                SqlCell::Text(parts.scope_kind.to_owned()),
                SqlCell::Int(parts.owner_id),
                SqlCell::Int(record.created_at),
                record.retired_at.map_or(SqlCell::Null, SqlCell::Int),
                SqlCell::Text(encode_json(&record)?),
            ]);
        }
        insert_rows(
            conn,
            &tables.documents,
            &[
                "id",
                "kind",
                "family",
                "key_value",
                "scope_kind",
                "owner_id",
                "created_at",
                "retired_at",
                "record",
            ],
            doc_rows,
            "ON CONFLICT(id) DO UPDATE SET retired_at = excluded.retired_at, record = excluded.record",
        )?;

        let cleared_ids: Vec<i64> = std::mem::take(&mut self.cleared).into_keys().collect();
        if !cleared_ids.is_empty() {
            let del_sql = format!(
                "DELETE FROM {} WHERE document_id IN (SELECT value FROM json_each(?1))",
                tables.document_revisions
            );
            run_for_each_i64(conn, &del_sql, &cleared_ids)?;
        }

        let rev_rows: Vec<Vec<SqlCell>> = std::mem::take(&mut self.revisions)
            .into_values()
            .flatten()
            .collect();
        insert_rows(
            conn,
            &tables.document_revisions,
            &["document_id", "seq", "kind", "version", "content"],
            rev_rows,
            "",
        )?;

        Ok(())
    }
}
