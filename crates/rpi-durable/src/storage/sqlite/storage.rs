use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use rpi_foundation::{Context, DeltaOp, JsonObject, JsonValue, apply_delta_in_place};
use rusqlite::types::Value as SqlValue;
use rusqlite::{OpenFlags, OptionalExtension, TransactionBehavior};
use tokio::sync::{oneshot, watch};

use crate::errors::{ConflictError, StorageError};
use crate::ids::{
    ConversationId, DocumentId, EntryId, MAX_SAFE_ID, Seq, SubmissionId, TaskId, id_from_number,
    is_safe_integer, seq_from_number,
};
use crate::storage::scan::{ScanStart, cursor_id, paginate, scan_start};
use crate::storage::sqlite::commit::{
    CommitState, PendingWrites, SqliteDocAction, claim_of, prepare_document_actions,
};
use crate::storage::sqlite::migrations::{
    apply_sqlite_migrations_for_schema, verify_readonly_sqlite_schema,
};
use crate::storage::sqlite::rows::{
    address_parts, encode_indexed_string, is_current_only, parse_json, scope_columns,
};
use crate::storage::sqlite::schema::{SqliteSchema, create_sqlite_schema};
use crate::storage::{BoxFuture, CommitReceive, Storage};
use crate::types::{
    CommitResult, ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentContent,
    DocumentPoint, DocumentQuery, DocumentRecord, DocumentScope, EntryQuery, EntryRecord, Page,
    ScanOrder, StorageWrite, StoredDocument, StoredEntry, SubmissionQuery, SubmissionRecord,
    TaskQuery, TaskRecord,
};

#[derive(Debug, Clone)]
pub struct SqliteOpenOptions {
    pub prefix: Option<String>,
    pub read_only: bool,
    pub busy_timeout_ms: u64,
    pub wal_auto_checkpoint_pages: u32,
}

impl Default for SqliteOpenOptions {
    fn default() -> Self {
        Self {
            prefix: None,
            read_only: false,
            busy_timeout_ms: 5_000,
            wal_auto_checkpoint_pages: 1_000,
        }
    }
}

struct SqliteWorker {
    conn: rusqlite::Connection,
    schema: SqliteSchema,
    read_only: bool,
    next_id: Arc<AtomicI64>,
}

fn scan_sql(start: ScanStart) -> (&'static str, i64, &'static str) {
    match start.order {
        ScanOrder::Ascending => ("id > ?", start.after.unwrap_or(-1), "ASC"),
        ScanOrder::Descending => ("id < ?", start.after.unwrap_or(MAX_SAFE_ID), "DESC"),
    }
}

impl SqliteWorker {
    #[allow(clippy::disallowed_methods)]
    fn open(
        path: &str,
        options: &SqliteOpenOptions,
        next_id_shared: Arc<AtomicI64>,
    ) -> Result<Self, StorageError> {
        let schema = create_sqlite_schema(options.prefix.as_deref())?;
        let mut conn = if path == ":memory:" {
            rusqlite::Connection::open_in_memory()
                .map_err(|e| StorageError::Backend(e.to_string()))?
        } else if options.read_only {
            rusqlite::Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?
        } else {
            if let Some(parent) = Path::new(path).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| StorageError::Backend(e.to_string()))?;
            }
            rusqlite::Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?
        };

        conn.busy_timeout(Duration::from_millis(options.busy_timeout_ms))
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        if options.read_only {
            conn.execute_batch("PRAGMA foreign_keys = ON;")
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            verify_readonly_sqlite_schema(&conn, &schema)?;
        } else {
            conn.execute_batch(&format!(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 PRAGMA foreign_keys = ON;
                 PRAGMA wal_autocheckpoint = {};",
                options.wal_auto_checkpoint_pages
            ))
            .map_err(|e| StorageError::Backend(e.to_string()))?;
            apply_sqlite_migrations_for_schema(&mut conn, &schema)?;
        }

        let meta_sql = format!(
            "SELECT next_id, next_seq FROM {} WHERE singleton = 1",
            schema.tables.durable_metadata
        );
        let metadata: Option<(String, i64)> = conn
            .query_row(&meta_sql, [], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let Some((next_id_str, _next_seq)) = metadata else {
            return Err(StorageError::Backend(
                "Durable SQLite metadata is missing".to_owned(),
            ));
        };
        let parsed_next_id: i64 = next_id_str
            .parse()
            .map_err(|e| StorageError::Backend(format!("Invalid next_id {next_id_str:?}: {e}")))?;
        next_id_shared.store(parsed_next_id, Ordering::Release);

        Ok(Self {
            conn,
            schema,
            read_only: options.read_only,
            next_id: next_id_shared,
        })
    }

    fn commit(
        &mut self,
        batches: Vec<Vec<StorageWrite>>,
    ) -> Result<(Vec<Seq>, Option<ConflictError>), StorageError> {
        if self.read_only {
            return Err(StorageError::Backend(
                "SqliteStorage is opened read-only".to_owned(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let meta_sql = format!(
            "SELECT next_id, next_seq FROM {} WHERE singleton = 1",
            self.schema.tables.durable_metadata
        );
        let metadata: Option<(String, i64)> = tx
            .query_row(&meta_sql, [], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let Some((stored_next_id_str, mut next_seq)) = metadata else {
            return Err(StorageError::Backend(
                "Durable SQLite metadata is missing".to_owned(),
            ));
        };
        let stored_next_id = stored_next_id_str
            .parse::<i64>()
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut candidate_next_id = self.next_id.load(Ordering::Acquire).max(stored_next_id);
        let mut state = CommitState::read(&tx, &self.schema.tables, &batches)?;
        let mut pending = PendingWrites::new();
        let mut seqs = Vec::with_capacity(batches.len());
        let mut refused: Option<ConflictError> = None;

        for writes in &batches {
            match Self::check_batch(&tx, &self.schema, &state, &mut pending, writes)? {
                Err(conflict) => {
                    refused = Some(conflict);
                    break;
                }
                Ok(actions) => {
                    let seq = seq_from_number(next_seq);
                    next_seq += 1;
                    state.apply(writes, &actions, seq);
                    pending.add(writes, &actions, seq, &state)?;
                    seqs.push(seq);
                    for w in writes {
                        if let Some(claim) = claim_of(w) {
                            candidate_next_id = candidate_next_id.max(claim.id.saturating_add(1));
                        }
                    }
                }
            }
        }

        pending.flush(&tx, &self.schema.tables)?;
        if !seqs.is_empty() {
            let update_meta = format!(
                "UPDATE {} SET next_id = ?1, next_seq = ?2 WHERE singleton = 1",
                self.schema.tables.durable_metadata
            );
            tx.execute(&update_meta, rusqlite::params![candidate_next_id.to_string(), next_seq])
                .map_err(|e| StorageError::Backend(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        self.next_id.fetch_max(candidate_next_id, Ordering::AcqRel);
        Ok((seqs, refused))
    }

    fn check_batch(
        conn: &rusqlite::Connection,
        schema: &SqliteSchema,
        state: &CommitState,
        pending: &mut PendingWrites,
        writes: &[StorageWrite],
    ) -> Result<Result< std::collections::BTreeMap<DocumentId, SqliteDocAction>, ConflictError>, StorageError> {
        let mut actions = match prepare_document_actions(writes) {
            Ok(act) => act,
            Err(conflict) => return Ok(Err(conflict)),
        };
        if let Err(conflict) = state.check(writes, &actions) {
            return Ok(Err(conflict));
        }
        if !actions.values().any(|a| a.copy.is_some()) {
            return Ok(Ok(actions));
        }

        pending.flush(conn, &schema.tables)?;
        for (&id, action) in &mut actions {
            let Some(copy_src) = action.copy else {
                continue;
            };
            let stored = match Self::materialize_document_on(
                conn,
                schema,
                copy_src.id,
                copy_src.at,
            ) {
                Ok(Some(doc)) => doc,
                Ok(None) => {
                    return Ok(Err(ConflictError::new(format!(
                        "Document copy {id} was rejected: Fork source document {} cannot be read",
                        copy_src.id
                    ))));
                }
                Err(StorageError::Request(msg)) => {
                    return Ok(Err(ConflictError::new(format!(
                        "Document copy {id} was rejected: {msg}"
                    ))));
                }
                Err(other) => return Err(other),
            };
            let Some(create) = &action.create else {
                return Ok(Err(ConflictError::new(format!(
                    "Document copy {id} was rejected"
                ))));
            };
            if !matches!(stored.record.scope, DocumentScope::Conversation { .. })
                || !matches!(create.scope, DocumentScope::Conversation { .. })
                || stored.record.kind != create.kind
                || stored.record.key != create.key
                || stored.record.history != create.history
                || stored.record.fork != create.fork
            {
                return Ok(Err(ConflictError::new(format!(
                    "Document copy {id} was rejected: Fork source document {} does not match the copied record",
                    copy_src.id
                ))));
            }
            action.content = Some(DocumentContent::Base {
                version: stored.version,
                value: stored.value,
            });
        }

        Ok(Ok(actions))
    }

    fn read_conversation(
        &self,
        id: ConversationId,
    ) -> Result<Option<ConversationRecord>, StorageError> {
        let sql = format!(
            "SELECT record FROM {} WHERE id = ?1",
            self.schema.tables.conversations
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let raw: Option<String> = stmt
            .query_row([id], |row| row.get(0))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        raw.as_deref().map(parse_json).transpose()
    }

    fn scan_conversations(
        &self,
        query: &ConversationQuery,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page<ConversationRecord>, StorageError> {
        let start = scan_start(query.order, cursor, ScanOrder::Ascending)?;
        let (clause, param, direction) = scan_sql(start);
        let mut clauses = vec![clause];
        let mut params: Vec<SqlValue> = vec![SqlValue::Integer(param)];
        if let Some(owner_conv_id) = query.owner_conversation_id {
            clauses.push("owner_conversation_id = ?");
            params.push(SqlValue::Integer(owner_conv_id));
        }
        if let Some(owner_task_id) = query.owner_task_id {
            clauses.push("owner_task_id = ?");
            params.push(SqlValue::Integer(owner_task_id));
        }
        let sql_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        params.push(SqlValue::Integer(sql_limit));
        let sql = format!(
            "SELECT record FROM {} WHERE {} ORDER BY id {direction} LIMIT ?",
            self.schema.tables.conversations,
            clauses.join(" AND ")
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), |row| {
                row.get::<_, String>(0)
            })
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let mut values = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| StorageError::Backend(e.to_string()))?;
            values.push(parse_json(&raw)?);
        }
        Ok(paginate(values, limit, start.order, |c: &ConversationRecord| {
            c.id
        }))
    }

    fn read_entry(
        &self,
        conversation_id: Option<ConversationId>,
        id: EntryId,
    ) -> Result<Option<StoredEntry>, StorageError> {
        let mut conv = match conversation_id {
            None => None,
            Some(cid) => Some(self.read_conversation(cid)?.ok_or_else(|| {
                StorageError::Request(format!("Unknown conversation: {cid}"))
            })?),
        };

        let sql = format!(
            "SELECT record, commit_seq FROM {} WHERE id = ?1",
            self.schema.tables.entries
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let row: Option<(String, i64)> = stmt
            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let Some((raw_rec, commit_seq)) = row else {
            return Ok(None);
        };
        let entry: EntryRecord = parse_json(&raw_rec)?;

        if let Some(mut cur_conv) = conv.take() {
            let mut upper = i64::MAX;
            while cur_conv.id != entry.conversation_id {
                let Some(parent) = cur_conv.parent else {
                    return Ok(None);
                };
                upper = upper.min(parent.at);
                let Some(next_conv) = self.read_conversation(parent.conversation_id)? else {
                    return Ok(None);
                };
                cur_conv = next_conv;
            }
            if entry.id > upper {
                return Ok(None);
            }
        }

        Ok(Some(StoredEntry {
            entry,
            commit_seq: seq_from_number(commit_seq),
        }))
    }

    fn find_latest_head_marker(
        &self,
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
    ) -> Result<Option<EntryRecord>, StorageError> {
        let mut conv = self.read_conversation(conversation_id)?.ok_or_else(|| {
            StorageError::Request(format!("Unknown conversation: {conversation_id}"))
        })?;
        let mut upper = at_or_before;
        loop {
            let raw: Option<String> = match upper {
                None => {
                    let sql = format!(
                        "SELECT record FROM {} WHERE conversation_id = ?1 AND head IS NOT NULL ORDER BY id DESC LIMIT 1",
                        self.schema.tables.entries
                    );
                    let mut stmt = self
                        .conn
                        .prepare_cached(&sql)
                        .map_err(|e| StorageError::Backend(e.to_string()))?;
                    stmt.query_row([conv.id], |r| r.get(0))
                        .optional()
                        .map_err(|e| StorageError::Backend(e.to_string()))?
                }
                Some(cap) => {
                    let sql = format!(
                        "SELECT record FROM {} WHERE conversation_id = ?1 AND head IS NOT NULL AND id <= ?2 ORDER BY id DESC LIMIT 1",
                        self.schema.tables.entries
                    );
                    let mut stmt = self
                        .conn
                        .prepare_cached(&sql)
                        .map_err(|e| StorageError::Backend(e.to_string()))?;
                    stmt.query_row([conv.id, cap], |r| r.get(0))
                        .optional()
                        .map_err(|e| StorageError::Backend(e.to_string()))?
                }
            };
            if let Some(raw_rec) = raw {
                return parse_json(&raw_rec).map(Some);
            }
            let Some(parent) = conv.parent else {
                return Ok(None);
            };
            upper = Some(upper.map_or(parent.at, |u| u.min(parent.at)));
            let Some(next_conv) = self.read_conversation(parent.conversation_id)? else {
                return Ok(None);
            };
            conv = next_conv;
        }
    }

    fn scan_entries(
        &self,
        query: &EntryQuery,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page<EntryRecord>, StorageError> {
        let start = scan_start(query.order, cursor, ScanOrder::Descending)?;
        if start.order == ScanOrder::Ascending {
            return self.scan_entries_ascending(query, limit, start.after);
        }
        let mut conv = self
            .read_conversation(query.conversation_id)?
            .ok_or_else(|| {
                StorageError::Request(format!("Unknown conversation: {}", query.conversation_id))
            })?;
        let mut upper = query.max_entry_id;
        if let Some(after) = start.after {
            let cap = after.saturating_sub(1);
            upper = Some(upper.map_or(cap, |u| u.min(cap)));
        }
        let mut values: Vec<EntryRecord> = Vec::new();
        loop {
            let mut clauses = vec!["conversation_id = ?"];
            let mut params: Vec<SqlValue> = vec![SqlValue::Integer(conv.id)];
            if let Some(min_id) = query.min_entry_id {
                clauses.push("id >= ?");
                params.push(SqlValue::Integer(min_id));
            }
            if let Some(max_id) = upper {
                clauses.push("id <= ?");
                params.push(SqlValue::Integer(max_id));
            }
            let needed = limit.saturating_add(1).saturating_sub(values.len());
            params.push(SqlValue::Integer(
                i64::try_from(needed).unwrap_or(i64::MAX),
            ));
            let sql = format!(
                "SELECT record FROM {} WHERE {} ORDER BY id DESC LIMIT ?",
                self.schema.tables.entries,
                clauses.join(" AND ")
            );
            let mut stmt = self
                .conn
                .prepare_cached(&sql)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params), |r| r.get::<_, String>(0))
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            for row in rows {
                let raw = row.map_err(|e| StorageError::Backend(e.to_string()))?;
                values.push(parse_json(&raw)?);
            }
            if values.len() > limit {
                break;
            }
            let Some(parent) = conv.parent else {
                break;
            };
            let next_upper = upper.map_or(parent.at, |u| u.min(parent.at));
            if query.min_entry_id.is_some_and(|min_id| next_upper < min_id) {
                break;
            }
            upper = Some(next_upper);
            let Some(next_conv) = self.read_conversation(parent.conversation_id)? else {
                break;
            };
            conv = next_conv;
        }
        Ok(paginate(values, limit, ScanOrder::Descending, |e| e.id))
    }

    fn scan_entries_ascending(
        &self,
        query: &EntryQuery,
        limit: usize,
        after: Option<i64>,
    ) -> Result<Page<EntryRecord>, StorageError> {
        let mut conv = self
            .read_conversation(query.conversation_id)?
            .ok_or_else(|| {
                StorageError::Request(format!("Unknown conversation: {}", query.conversation_id))
            })?;
        let mut segments: Vec<(ConversationId, Option<EntryId>)> = Vec::new();
        let mut upper = query.max_entry_id;
        loop {
            segments.push((conv.id, upper));
            let Some(parent) = conv.parent else {
                break;
            };
            let next_upper = upper.map_or(parent.at, |u| u.min(parent.at));
            if query.min_entry_id.is_some_and(|min_id| next_upper < min_id) {
                break;
            }
            upper = Some(next_upper);
            let Some(next_conv) = self.read_conversation(parent.conversation_id)? else {
                break;
            };
            conv = next_conv;
        }

        let mut lower = query.min_entry_id;
        if let Some(after_id) = after {
            let floor = after_id.saturating_add(1);
            lower = Some(lower.map_or(floor, |l| l.max(floor)));
        }

        let mut values: Vec<EntryRecord> = Vec::new();
        for &(seg_conv_id, seg_upper) in segments.iter().rev() {
            let mut clauses = vec!["conversation_id = ?"];
            let mut params: Vec<SqlValue> = vec![SqlValue::Integer(seg_conv_id)];
            if let Some(lo) = lower {
                clauses.push("id >= ?");
                params.push(SqlValue::Integer(lo));
            }
            if let Some(hi) = seg_upper {
                clauses.push("id <= ?");
                params.push(SqlValue::Integer(hi));
            }
            let needed = limit.saturating_add(1).saturating_sub(values.len());
            params.push(SqlValue::Integer(
                i64::try_from(needed).unwrap_or(i64::MAX),
            ));
            let sql = format!(
                "SELECT record FROM {} WHERE {} ORDER BY id ASC LIMIT ?",
                self.schema.tables.entries,
                clauses.join(" AND ")
            );
            let mut stmt = self
                .conn
                .prepare_cached(&sql)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params), |r| r.get::<_, String>(0))
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            for row in rows {
                let raw = row.map_err(|e| StorageError::Backend(e.to_string()))?;
                values.push(parse_json(&raw)?);
            }
            if values.len() > limit {
                break;
            }
        }
        Ok(paginate(values, limit, ScanOrder::Ascending, |e| e.id))
    }

    fn read_task(&self, id: TaskId) -> Result<Option<TaskRecord>, StorageError> {
        let sql = format!("SELECT record FROM {} WHERE id = ?1", self.schema.tables.tasks);
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let raw: Option<String> = stmt
            .query_row([id], |r| r.get(0))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        raw.as_deref().map(parse_json).transpose()
    }

    fn scan_tasks(
        &self,
        query: &TaskQuery,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page<TaskRecord>, StorageError> {
        let start = scan_start(query.order, cursor, ScanOrder::Ascending)?;
        let (clause, param, direction) = scan_sql(start);
        let mut clauses = vec![clause];
        let mut params: Vec<SqlValue> = vec![SqlValue::Integer(param)];
        if let Some(conv_id) = query.conversation_id {
            clauses.push("conversation_id = ?");
            params.push(SqlValue::Integer(conv_id));
        }
        if let Some(ref kind) = query.kind {
            clauses.push("kind = ?");
            params.push(SqlValue::Text(encode_indexed_string(kind)));
        }
        if let Some(status) = query.status {
            clauses.push("status = ?");
            params.push(SqlValue::Text(status.as_str().to_owned()));
        }
        if let Some(abort_req) = query.abort_requested {
            clauses.push("abort_requested = ?");
            params.push(SqlValue::Integer(i64::from(abort_req)));
        }
        if let Some(bg) = query.background {
            clauses.push("background = ?");
            params.push(SqlValue::Integer(i64::from(bg)));
        }
        params.push(SqlValue::Integer(
            i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX),
        ));
        let sql = format!(
            "SELECT record FROM {} WHERE {} ORDER BY id {direction} LIMIT ?",
            self.schema.tables.tasks,
            clauses.join(" AND ")
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), |r| r.get::<_, String>(0))
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let mut values = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| StorageError::Backend(e.to_string()))?;
            values.push(parse_json(&raw)?);
        }
        Ok(paginate(values, limit, start.order, |t: &TaskRecord| t.id))
    }

    fn read_submission(&self, id: SubmissionId) -> Result<Option<SubmissionRecord>, StorageError> {
        let sql = format!(
            "SELECT record FROM {} WHERE id = ?1",
            self.schema.tables.submissions
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let raw: Option<String> = stmt
            .query_row([id], |r| r.get(0))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        raw.as_deref().map(parse_json).transpose()
    }

    fn scan_submissions(
        &self,
        query: &SubmissionQuery,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page<SubmissionRecord>, StorageError> {
        let start = scan_start(query.order, cursor, ScanOrder::Ascending)?;
        let (clause, param, direction) = scan_sql(start);
        let mut clauses = vec![clause];
        let mut params: Vec<SqlValue> = vec![SqlValue::Integer(param)];
        if let Some(conv_id) = query.conversation_id {
            clauses.push("conversation_id = ?");
            params.push(SqlValue::Integer(conv_id));
        }
        if let Some(status) = query.status {
            clauses.push("status = ?");
            params.push(SqlValue::Text(status.as_str().to_owned()));
        }
        params.push(SqlValue::Integer(
            i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX),
        ));
        let sql = format!(
            "SELECT record FROM {} WHERE {} ORDER BY id {direction} LIMIT ?",
            self.schema.tables.submissions,
            clauses.join(" AND ")
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), |r| r.get::<_, String>(0))
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let mut values = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| StorageError::Backend(e.to_string()))?;
            values.push(parse_json(&raw)?);
        }
        Ok(paginate(values, limit, start.order, |s: &SubmissionRecord| {
            s.id
        }))
    }

    fn submission_by_request(
        &self,
        conversation_id: ConversationId,
        request_id: &str,
    ) -> Result<Option<SubmissionRecord>, StorageError> {
        let sql = format!(
            "SELECT record FROM {} WHERE conversation_id = ?1 AND request_id = ?2",
            self.schema.tables.submissions
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let raw: Option<String> = stmt
            .query_row(
                rusqlite::params![conversation_id, encode_indexed_string(request_id)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        raw.as_deref().map(parse_json).transpose()
    }

    fn find_document(
        &self,
        address: &DocumentAddress,
        at: DocumentPoint,
    ) -> Result<Option<DocumentRecord>, StorageError> {
        let parts = address_parts(address);
        let raw: Option<String> = match at {
            DocumentPoint::Current => {
                let sql = format!(
                    "SELECT record FROM {}
                     WHERE kind = ?1 AND scope_kind = ?2 AND owner_id = ?3 AND family = ?4 AND key_value = ?5
                     AND retired_at IS NULL ORDER BY created_at DESC LIMIT 1",
                    self.schema.tables.documents
                );
                let mut stmt = self
                    .conn
                    .prepare_cached(&sql)
                    .map_err(|e| StorageError::Backend(e.to_string()))?;
                stmt.query_row(
                    rusqlite::params![
                        parts.kind,
                        parts.scope_kind,
                        parts.owner_id,
                        parts.family,
                        parts.key_value
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StorageError::Backend(e.to_string()))?
            }
            DocumentPoint::Seq(seq) => {
                let sql = format!(
                    "SELECT record FROM {}
                     WHERE kind = ?1 AND scope_kind = ?2 AND owner_id = ?3 AND family = ?4 AND key_value = ?5
                     AND created_at <= ?6 AND (retired_at IS NULL OR retired_at > ?6)
                     ORDER BY created_at DESC LIMIT 1",
                    self.schema.tables.documents
                );
                let mut stmt = self
                    .conn
                    .prepare_cached(&sql)
                    .map_err(|e| StorageError::Backend(e.to_string()))?;
                stmt.query_row(
                    rusqlite::params![
                        parts.kind,
                        parts.scope_kind,
                        parts.owner_id,
                        parts.family,
                        parts.key_value,
                        seq
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StorageError::Backend(e.to_string()))?
            }
        };
        raw.as_deref().map(parse_json).transpose()
    }

    fn document(
        &mut self,
        id: DocumentId,
        at: DocumentPoint,
    ) -> Result<Option<StoredDocument>, StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let res = Self::materialize_document_on(&tx, &self.schema, id, at)?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(res)
    }

    fn materialize_document_on(
        conn: &rusqlite::Connection,
        schema: &SqliteSchema,
        id: DocumentId,
        at: DocumentPoint,
    ) -> Result<Option<StoredDocument>, StorageError> {
        let doc_sql = format!("SELECT record FROM {} WHERE id = ?1", schema.tables.documents);
        let mut doc_stmt = conn
            .prepare_cached(&doc_sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let raw_rec: Option<String> = doc_stmt
            .query_row([id], |r| r.get(0))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let Some(raw_rec) = raw_rec else {
            return Ok(None);
        };
        let record: DocumentRecord = parse_json(&raw_rec)?;
        if !matches!(at, DocumentPoint::Current) && is_current_only(&record) {
            return Err(StorageError::Request(format!(
                "Document {id} does not retain historical content"
            )));
        }
        if !record.is_alive_at(at) {
            return Ok(None);
        }
        let upper = match at {
            DocumentPoint::Current => MAX_SAFE_ID,
            DocumentPoint::Seq(seq) => seq,
        };
        let base_sql = format!(
            "SELECT seq, version, content FROM {}
             WHERE document_id = ?1 AND kind = 'base' AND seq <= ?2 ORDER BY seq DESC LIMIT 1",
            schema.tables.document_revisions
        );
        let mut base_stmt = conn
            .prepare_cached(&base_sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let base: Option<(i64, u32, String)> = base_stmt
            .query_row([id, upper], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let Some((base_seq, base_version, base_content)) = base else {
            return Err(StorageError::Backend(format!(
                "Document {id} is missing a required base"
            )));
        };
        let base_obj: JsonObject = parse_json(&base_content)?;
        let mut current = JsonValue::Object(base_obj);
        let mut latest_seq = seq_from_number(base_seq);

        let tail_sql = format!(
            "SELECT seq, kind, version, content FROM {}
             WHERE document_id = ?1 AND seq > ?2 AND seq <= ?3 ORDER BY seq",
            schema.tables.document_revisions
        );
        let mut tail_stmt = conn
            .prepare_cached(&tail_sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = tail_stmt
            .query_map([id, base_seq, upper], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut deltas_since_base = 0usize;
        for row in rows {
            let (rev_seq, kind, version, content) =
                row.map_err(|e| StorageError::Backend(e.to_string()))?;
            if kind != "delta" || version != base_version {
                return Err(StorageError::Backend(format!(
                    "Document {id} crosses a stored version boundary without a base"
                )));
            }
            let ops: Vec<DeltaOp> = parse_json(&content)?;
            apply_delta_in_place(&mut current, &ops)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            latest_seq = seq_from_number(rev_seq);
            deltas_since_base += 1;
        }

        let JsonValue::Object(value) = current else {
            return Err(StorageError::Backend(format!(
                "Document {id} root replaced with non-object value"
            )));
        };
        Ok(Some(StoredDocument {
            record,
            version: base_version,
            value,
            deltas_since_base,
            latest_seq,
        }))
    }

    fn scan_documents(
        &self,
        query: &DocumentQuery,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page<DocumentRecord>, StorageError> {
        let after = cursor_id(cursor)?.unwrap_or(-1);
        let scope = scope_columns(&query.scope);
        let mut clauses = vec!["scope_kind = ?", "owner_id = ?", "id > ?"];
        let mut params: Vec<SqlValue> = vec![
            SqlValue::Text(scope.scope_kind.to_owned()),
            SqlValue::Integer(scope.owner_id),
            SqlValue::Integer(after),
        ];
        if let Some(ref kind) = query.kind {
            clauses.push("kind = ?");
            params.push(SqlValue::Text(encode_indexed_string(kind)));
        }
        match query.at {
            DocumentPoint::Current => {
                clauses.push("retired_at IS NULL");
            }
            DocumentPoint::Seq(seq) => {
                clauses.push("created_at <= ?");
                clauses.push("(retired_at IS NULL OR retired_at > ?)");
                params.push(SqlValue::Integer(seq));
                params.push(SqlValue::Integer(seq));
            }
        }
        params.push(SqlValue::Integer(
            i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX),
        ));
        let sql = format!(
            "SELECT record FROM {} WHERE {} ORDER BY id LIMIT ?",
            self.schema.tables.documents,
            clauses.join(" AND ")
        );
        let mut stmt = self
            .conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), |r| r.get::<_, String>(0))
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let mut values = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| StorageError::Backend(e.to_string()))?;
            values.push(parse_json(&raw)?);
        }
        Ok(paginate(values, limit, ScanOrder::Ascending, |d: &DocumentRecord| {
            d.id
        }))
    }

    fn close(self) -> Result<(), StorageError> {
        if !self.read_only {
            let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        self.conn
            .close()
            .map_err(|(_, e)| StorageError::Backend(e.to_string()))
    }
}

type CommitReply = oneshot::Sender<Result<(Vec<Seq>, Option<ConflictError>), StorageError>>;

enum SqliteCmd {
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
        conversation_id: Option<ConversationId>,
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

fn run_sqlite_worker(mut worker: SqliteWorker, rx: mpsc::Receiver<SqliteCmd>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            SqliteCmd::Commit { batches, reply } => {
                let _ = reply.send(worker.commit(batches));
            }
            SqliteCmd::Conversation { id, reply } => {
                let _ = reply.send(worker.read_conversation(id));
            }
            SqliteCmd::ScanConversations {
                query,
                limit,
                cursor,
                reply,
            } => {
                let _ = reply.send(worker.scan_conversations(&query, limit, cursor.as_ref()));
            }
            SqliteCmd::Entry {
                conversation_id,
                id,
                reply,
            } => {
                let _ = reply.send(worker.read_entry(conversation_id, id));
            }
            SqliteCmd::FindLatestHeadMarker {
                conversation_id,
                at_or_before,
                reply,
            } => {
                let _ = reply.send(worker.find_latest_head_marker(conversation_id, at_or_before));
            }
            SqliteCmd::ScanEntries {
                query,
                limit,
                cursor,
                reply,
            } => {
                let _ = reply.send(worker.scan_entries(&query, limit, cursor.as_ref()));
            }
            SqliteCmd::Task { id, reply } => {
                let _ = reply.send(worker.read_task(id));
            }
            SqliteCmd::ScanTasks {
                query,
                limit,
                cursor,
                reply,
            } => {
                let _ = reply.send(worker.scan_tasks(&query, limit, cursor.as_ref()));
            }
            SqliteCmd::Submission { id, reply } => {
                let _ = reply.send(worker.read_submission(id));
            }
            SqliteCmd::ScanSubmissions {
                query,
                limit,
                cursor,
                reply,
            } => {
                let _ = reply.send(worker.scan_submissions(&query, limit, cursor.as_ref()));
            }
            SqliteCmd::SubmissionByRequest {
                conversation_id,
                request_id,
                reply,
            } => {
                let _ = reply.send(worker.submission_by_request(conversation_id, &request_id));
            }
            SqliteCmd::FindDocument { address, at, reply } => {
                let _ = reply.send(worker.find_document(&address, at));
            }
            SqliteCmd::Document { id, at, reply } => {
                let _ = reply.send(worker.document(id, at));
            }
            SqliteCmd::ScanDocuments {
                query,
                limit,
                cursor,
                reply,
            } => {
                let _ = reply.send(worker.scan_documents(&query, limit, cursor.as_ref()));
            }
            SqliteCmd::Close { reply } => {
                let _ = reply.send(worker.close());
                return;
            }
        }
    }
}

/// Portable SQLite `Storage` owning its `rusqlite::Connection` on a dedicated OS worker thread
/// (`@earendil-works/pi-durable/storage/sqlite`). Dedicated OS worker thread; never blocks Tokio worker threads.
#[derive(Clone)]
pub struct SqliteStorage {
    tx: mpsc::Sender<SqliteCmd>,
    next_id: Arc<AtomicI64>,
    closed: Arc<AtomicBool>,
    close_done_tx: Arc<watch::Sender<Option<Result<(), StorageError>>>>,
    close_done_rx: watch::Receiver<Option<Result<(), StorageError>>>,
}

impl std::fmt::Debug for SqliteStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStorage")
            .field("closed", &self.closed.load(Ordering::Acquire))
            .field("next_id", &self.next_id.load(Ordering::Acquire))
            .finish()
    }
}

impl SqliteStorage {
    /// Opens or creates SQLite durable storage at `path` (supports file paths and `":memory:"`).
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path_str = path.as_ref().to_string_lossy().into_owned();
        Self::open_with_options(&path_str, SqliteOpenOptions::default()).await
    }

    /// Opens an isolated in-memory SQLite durable storage instance.
    pub async fn open_in_memory() -> Result<Self, StorageError> {
        Self::open_with_options(":memory:", SqliteOpenOptions::default()).await
    }

    /// Opens SQLite durable storage with custom schema prefix, mode, or busy timeout options.
    pub async fn open_with_options(
        path: &str,
        options: SqliteOpenOptions,
    ) -> Result<Self, StorageError> {
        let path_owned = path.to_owned();
        let next_id = Arc::new(AtomicI64::new(2));
        let next_id_worker = Arc::clone(&next_id);
        let (tx, rx) = mpsc::channel();
        let (init_tx, init_rx) = oneshot::channel();

        std::thread::spawn(move || {
            match SqliteWorker::open(&path_owned, &options, next_id_worker) {
                Ok(worker) => {
                    if init_tx.send(Ok(())).is_ok() {
                        run_sqlite_worker(worker, rx);
                    }
                }
                Err(err) => {
                    let _ = init_tx.send(Err(err));
                }
            }
        });

        init_rx
            .await
            .map_err(|_| StorageError::Backend("SQLite worker failed during open".to_owned()))??;

        let (close_done_tx, close_done_rx) = watch::channel(None);
        Ok(Self {
            tx,
            next_id,
            closed: Arc::new(AtomicBool::new(false)),
            close_done_tx: Arc::new(close_done_tx),
            close_done_rx,
        })
    }

    fn assert_open(&self) -> Result<(), StorageError> {
        if self.closed.load(Ordering::Acquire) {
            Err(StorageError::Closed("SqliteStorage is closed".to_owned()))
        } else {
            Ok(())
        }
    }

    async fn request<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T, StorageError>>) -> SqliteCmd,
    ) -> Result<T, StorageError> {
        self.assert_open()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(make_cmd(reply_tx))
            .map_err(|_| StorageError::Closed("SqliteStorage is closed".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Closed("SqliteStorage is closed".to_owned()))?
    }
}

impl Storage for SqliteStorage {
    fn commit<'a>(
        &'a self,
        batches: &'a [Vec<StorageWrite>],
        receive: CommitReceive<'a>,
        _context: &'a Context,
    ) -> BoxFuture<'a, Result<CommitResult, StorageError>> {
        Box::pin(async move {
            let owned_batches = batches.to_vec();
            let (seqs, refused) = self
                .request(|reply| SqliteCmd::Commit {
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
        Box::pin(async move {
            self.assert_open()?;
            let minted = self
                .next_id
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    if !is_safe_integer(cur) || cur > MAX_SAFE_ID {
                        None
                    } else {
                        Some(cur + 1)
                    }
                })
                .map_err(|_| StorageError::Backend("ID space is exhausted".to_owned()))?;
            Ok(id_from_number(minted))
        })
    }

    fn conversation<'a>(
        &'a self,
        id: ConversationId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            self.request(|reply| SqliteCmd::Conversation { id, reply })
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
            self.request(|reply| SqliteCmd::ScanConversations {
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
            self.request(|reply| SqliteCmd::Entry {
                conversation_id: None,
                id,
                reply,
            })
            .await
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
            self.request(|reply| SqliteCmd::Entry {
                conversation_id: Some(conversation_id),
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
            self.request(|reply| SqliteCmd::FindLatestHeadMarker {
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
            self.request(|reply| SqliteCmd::ScanEntries {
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
            self.request(|reply| SqliteCmd::Task { id, reply }).await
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
            self.request(|reply| SqliteCmd::ScanTasks {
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
            self.request(|reply| SqliteCmd::Submission { id, reply })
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
            self.request(|reply| SqliteCmd::ScanSubmissions {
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
            self.request(|reply| SqliteCmd::SubmissionByRequest {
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
            self.request(|reply| SqliteCmd::FindDocument {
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
            self.request(|reply| SqliteCmd::Document { id, at, reply })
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
            self.request(|reply| SqliteCmd::ScanDocuments {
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
            if !self.closed.swap(true, Ordering::AcqRel) {
                let (reply_tx, reply_rx) = oneshot::channel();
                let res = if self.tx.send(SqliteCmd::Close { reply: reply_tx }).is_ok() {
                    reply_rx.await.unwrap_or(Ok(()))
                } else {
                    Ok(())
                };
                let _ = self.close_done_tx.send(Some(res.clone()));
                return res;
            }
            let mut rx = self.close_done_rx.clone();
            loop {
                if let Some(res) = rx.borrow_and_update().clone() {
                    return res;
                }
                if rx.changed().await.is_err() {
                    return Ok(());
                }
            }
        })
    }
}
