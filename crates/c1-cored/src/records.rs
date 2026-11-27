//! Shared per-project structured feed & curation store (`c1_records` + `c1_records_fts` FTS5).
//!
//! Modeled on `memory.rs`: runs on a dedicated OS worker thread owning `rusqlite::Connection`
//! via lock-free `mpsc`/`oneshot` channels (zero `Mutex`/`RwLock`), enforces strict anti-bloat
//! payload hygiene (rejecting inline base64/data-URI media and raw HTML dumps), optionally
//! validates `attributes_json` against an `rpi_schema::Schema`, and runs automatic rolling
//! retention pruning for unpinned feed items while preserving `pinned = 1` items forever.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rpi_schema::{CompileOptions, JsonSchema, ParseResult, compile, format_validation_path};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

pub const DEFAULT_MAX_UNPINNED_PER_FEED: usize = 5_000;
pub const DEFAULT_UNPINNED_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
const MAX_TITLE_BYTES: usize = 2_048;
const MAX_BODY_BYTES: usize = 65_536;
const MAX_ATTRIBUTES_JSON_BYTES: usize = 32_768;
const MAX_MEDIA_JSON_BYTES: usize = 16_384;

const RECORDS_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS c1_records (
    record_id TEXT PRIMARY KEY,
    module_id TEXT NOT NULL,
    collection TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    author TEXT NOT NULL DEFAULT '',
    url TEXT,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    media_json TEXT NOT NULL DEFAULT '[]',
    pinned INTEGER NOT NULL DEFAULT 0,
    published_at_ms INTEGER,
    ingested_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(module_id, collection, external_id)
);
CREATE INDEX IF NOT EXISTS idx_c1_records_feed_time
    ON c1_records(module_id, collection, ingested_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_c1_records_pinned_time
    ON c1_records(pinned, ingested_at_ms ASC);
CREATE VIRTUAL TABLE IF NOT EXISTS c1_records_fts USING fts5(
    record_id UNINDEXED,
    module_id,
    collection,
    title,
    body,
    author,
    attributes_tokens
);
CREATE TRIGGER IF NOT EXISTS trg_c1_records_ai AFTER INSERT ON c1_records BEGIN
    INSERT INTO c1_records_fts (
        rowid, record_id, module_id, collection, title, body, author, attributes_tokens
    )
    VALUES (
        new.rowid,
        new.record_id,
        new.module_id,
        new.collection,
        new.title,
        new.body,
        new.author,
        replace(replace(replace(replace(replace(new.attributes_json, '{', ' '), '}', ' '), '\"', ' '), ':', ' '), ',', ' ')
    );
END;
CREATE TRIGGER IF NOT EXISTS trg_c1_records_au AFTER UPDATE ON c1_records BEGIN
    DELETE FROM c1_records_fts WHERE rowid = old.rowid;
    INSERT INTO c1_records_fts (
        rowid, record_id, module_id, collection, title, body, author, attributes_tokens
    )
    VALUES (
        new.rowid,
        new.record_id,
        new.module_id,
        new.collection,
        new.title,
        new.body,
        new.author,
        replace(replace(replace(replace(replace(new.attributes_json, '{', ' '), '}', ' '), '\"', ' '), ':', ' '), ',', ' ')
    );
END;
CREATE TRIGGER IF NOT EXISTS trg_c1_records_ad AFTER DELETE ON c1_records BEGIN
    DELETE FROM c1_records_fts WHERE rowid = old.rowid;
END;
";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordMediaRef {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blurhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
    /// Populated ONLY when `pinned == true` and durable blob persistence is requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectRecordView {
    pub record_id: String,
    pub module_id: String,
    pub collection: String,
    pub external_id: String,
    pub title: String,
    pub body: String,
    pub author: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub attributes: JsonValue,
    pub media: Vec<RecordMediaRef>,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at_ms: Option<u64>,
    pub ingested_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct RecordUpsertInput {
    pub module_id: String,
    pub collection: String,
    pub external_id: String,
    pub title: String,
    pub body: String,
    pub author: String,
    pub url: Option<String>,
    pub attributes: JsonValue,
    pub media: Vec<RecordMediaRef>,
    pub pinned: Option<bool>,
    pub published_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RecordQueryOptions {
    pub module_id: Option<String>,
    pub collection: Option<String>,
    pub pinned_only: bool,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
pub struct RecordRetentionPolicy {
    pub max_unpinned_per_feed: usize,
    pub max_age_ms: u64,
}

impl Default for RecordRetentionPolicy {
    fn default() -> Self {
        Self {
            max_unpinned_per_feed: DEFAULT_MAX_UNPINNED_PER_FEED,
            max_age_ms: DEFAULT_UNPINNED_RETENTION_MS,
        }
    }
}

enum RecordsBackendTarget {
    InMemory,
    File { path: PathBuf, read_only: bool },
}

enum RecordsCmd {
    EnsureSchema {
        reply: oneshot::Sender<Result<(), String>>,
    },
    UpsertBatch {
        inputs: Vec<RecordUpsertInput>,
        attributes_schema: Option<Box<JsonSchema>>,
        retention: RecordRetentionPolicy,
        now_override_ms: Option<u64>,
        reply: oneshot::Sender<Result<Vec<ProjectRecordView>, String>>,
    },
    SetPinned {
        record_id: String,
        pinned: bool,
        reply: oneshot::Sender<Result<Option<ProjectRecordView>, String>>,
    },
    Delete {
        record_id: String,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    List {
        options: RecordQueryOptions,
        reply: oneshot::Sender<Result<Vec<ProjectRecordView>, String>>,
    },
    Search {
        query: String,
        options: RecordQueryOptions,
        reply: oneshot::Sender<Result<Vec<ProjectRecordView>, String>>,
    },
    Prune {
        module_id: String,
        collection: String,
        policy: RecordRetentionPolicy,
        now_ms: u64,
        reply: oneshot::Sender<Result<usize, String>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), String>>,
    },
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn short_record_id() -> String {
    format!("rec-{}", Uuid::new_v4().simple())
}

fn contains_inline_binary_or_raw_html_bloat(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("data:image/")
        || lower.contains("data:video/")
        || lower.contains("data:audio/")
        || lower.contains("data:application/octet-stream")
    {
        return true;
    }
    if lower.contains("<!doctype html") || lower.contains("<html") {
        return true;
    }
    false
}

pub fn validate_record_input(
    input: &RecordUpsertInput,
    attributes_schema: Option<&JsonSchema>,
) -> Result<(String, String), String> {
    let mod_id = input.module_id.trim();
    let coll = input.collection.trim();
    let ext_id = input.external_id.trim();
    if mod_id.is_empty() || mod_id.len() > 64 {
        return Err("module_id must be 1..=64 chars".to_owned());
    }
    if coll.is_empty() || coll.len() > 64 {
        return Err("collection must be 1..=64 chars".to_owned());
    }
    if ext_id.is_empty() || ext_id.len() > 256 {
        return Err("external_id must be 1..=256 chars".to_owned());
    }
    if input.title.len() > MAX_TITLE_BYTES {
        return Err(format!("record title exceeds {MAX_TITLE_BYTES} byte limit"));
    }
    if input.body.len() > MAX_BODY_BYTES {
        return Err(format!("record body exceeds {MAX_BODY_BYTES} byte limit"));
    }
    if contains_inline_binary_or_raw_html_bloat(&input.body)
        || contains_inline_binary_or_raw_html_bloat(&input.title)
    {
        return Err(
            "c1_records rejects inline data: media URIs and raw HTML page dumps; store clean text and media URL references"
                .to_owned(),
        );
    }

    if !input.attributes.is_object() {
        return Err("record attributes must be a JSON object".to_owned());
    }
    if let Some(schema) = attributes_schema {
        let validator = compile(schema.clone(), CompileOptions::default())
            .map_err(|e| format!("invalid attributes schema: {e}"))?;
        if let ParseResult::Err(issues) = validator.parse(&input.attributes)
            && let Some(first) = issues.first()
        {
            return Err(format!(
                "record attributes failed schema validation at '{}': {}",
                format_validation_path(&first.path),
                first.message
            ));
        }
    }
    let attrs_raw =
        serde_json::to_string(&input.attributes).map_err(|e| format!("attributes json: {e}"))?;
    if attrs_raw.len() > MAX_ATTRIBUTES_JSON_BYTES {
        return Err(format!(
            "attributes_json exceeds {MAX_ATTRIBUTES_JSON_BYTES} byte cap"
        ));
    }
    if contains_inline_binary_or_raw_html_bloat(&attrs_raw) {
        return Err("attributes_json cannot embed inline data: media URIs or raw HTML".to_owned());
    }

    for media in &input.media {
        let u = media.url.trim();
        if u.is_empty() || u.starts_with("data:") {
            return Err(
                "media_json entries must reference http(s) URLs (inline data: URIs are forbidden)"
                    .to_owned(),
            );
        }
        if media.blob_sha256.is_some() && input.pinned != Some(true) {
            return Err(
                "durable blob_sha256 references are allowed only on pinned records".to_owned(),
            );
        }
    }
    let media_raw =
        serde_json::to_string(&input.media).map_err(|e| format!("media json: {e}"))?;
    if media_raw.len() > MAX_MEDIA_JSON_BYTES {
        return Err(format!(
            "media_json exceeds {MAX_MEDIA_JSON_BYTES} byte cap"
        ));
    }

    Ok((attrs_raw, media_raw))
}

fn sanitize_fts_query(input: &str) -> Option<String> {
    let mut tokens = Vec::new();
    for raw_word in input.split_whitespace() {
        let cleaned: String = raw_word
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !cleaned.is_empty() {
            tokens.push(format!("\"{cleaned}\"*"));
        }
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" AND "))
    }
}

fn open_connection(target: &RecordsBackendTarget) -> Result<(Connection, bool), String> {
    match target {
        RecordsBackendTarget::InMemory => {
            let conn = Connection::open_in_memory()
                .map_err(|e| format!("in-memory records open: {e}"))?;
            conn.execute_batch(RECORDS_SCHEMA_SQL)
                .map_err(|e| format!("in-memory records schema: {e}"))?;
            Ok((conn, false))
        }
        RecordsBackendTarget::File { path, read_only } => {
            if *read_only {
                let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                let conn = Connection::open_with_flags(path, flags)
                    .map_err(|e| format!("read-only records open: {e}"))?;
                let _ = conn.busy_timeout(Duration::from_millis(5_000));
                Ok((conn, true))
            } else {
                let conn =
                    Connection::open(path).map_err(|e| format!("records sqlite open: {e}"))?;
                let _ = conn.busy_timeout(Duration::from_millis(5_000));
                let _ = conn.pragma_update(None, "journal_mode", "WAL");
                let _ = conn.pragma_update(None, "synchronous", "NORMAL");
                conn.execute_batch(RECORDS_SCHEMA_SQL)
                    .map_err(|e| format!("records schema init: {e}"))?;
                Ok((conn, false))
            }
        }
    }
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1 LIMIT 1",
        params![name],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn row_to_view(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectRecordView> {
    let attrs_raw: String = row.get(8)?;
    let media_raw: String = row.get(9)?;
    let pinned_int: i64 = row.get(10)?;
    let pub_ms: Option<i64> = row.get(11)?;
    let ing_ms: i64 = row.get(12)?;
    let upd_ms: i64 = row.get(13)?;

    Ok(ProjectRecordView {
        record_id: row.get(0)?,
        module_id: row.get(1)?,
        collection: row.get(2)?,
        external_id: row.get(3)?,
        title: row.get(4)?,
        body: row.get(5)?,
        author: row.get(6)?,
        url: row.get(7)?,
        attributes: serde_json::from_str(&attrs_raw)
            .unwrap_or_else(|_| JsonValue::Object(serde_json::Map::new())),
        media: serde_json::from_str(&media_raw).unwrap_or_default(),
        pinned: pinned_int != 0,
        published_at_ms: pub_ms.and_then(|v| u64::try_from(v).ok()),
        ingested_at_ms: u64::try_from(ing_ms).unwrap_or(0),
        updated_at_ms: u64::try_from(upd_ms).unwrap_or(0),
    })
}

fn prune_feed_in_tx(
    tx: &rusqlite::Transaction<'_>,
    module_id: &str,
    collection: &str,
    policy: RecordRetentionPolicy,
    now_ms: u64,
) -> Result<usize, String> {
    let mut deleted = 0usize;
    let cutoff_ms = i64::try_from(now_ms.saturating_sub(policy.max_age_ms)).unwrap_or(0);
    deleted += tx
        .execute(
            "DELETE FROM c1_records
             WHERE module_id = ?1 AND collection = ?2 AND pinned = 0 AND ingested_at_ms < ?3",
            params![module_id, collection, cutoff_ms],
        )
        .map_err(|e| format!("prune ttl failed: {e}"))?;

    let cap = i64::try_from(policy.max_unpinned_per_feed).unwrap_or(5_000);
    deleted += tx
        .execute(
            "DELETE FROM c1_records
             WHERE record_id IN (
                 SELECT record_id FROM c1_records
                 WHERE module_id = ?1 AND collection = ?2 AND pinned = 0
                 ORDER BY ingested_at_ms DESC, record_id DESC
                 LIMIT -1 OFFSET ?3
             )",
            params![module_id, collection, cap],
        )
        .map_err(|e| format!("prune count cap failed: {e}"))?;

    Ok(deleted)
}

#[derive(Clone)]
pub struct ProjectRecordsStore {
    tx: mpsc::UnboundedSender<RecordsCmd>,
}

impl std::fmt::Debug for ProjectRecordsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectRecordsStore")
            .finish_non_exhaustive()
    }
}

impl ProjectRecordsStore {
    pub fn in_memory() -> Result<Self, String> {
        Ok(Self::spawn_worker(RecordsBackendTarget::InMemory))
    }

    pub fn open_lazy(path: impl AsRef<Path>, read_only: bool) -> Result<Self, String> {
        Ok(Self::spawn_worker(RecordsBackendTarget::File {
            path: path.as_ref().to_path_buf(),
            read_only,
        }))
    }

    fn spawn_worker(target: RecordsBackendTarget) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<RecordsCmd>();
        std::thread::spawn(move || {
            let mut lazy_conn: Option<(Connection, bool)> = None;

            fn ensure_conn<'a>(
                slot: &'a mut Option<(Connection, bool)>,
                target: &RecordsBackendTarget,
            ) -> Result<&'a mut (Connection, bool), String> {
                if slot.is_none() {
                    *slot = Some(open_connection(target)?);
                }
                slot.as_mut()
                    .ok_or_else(|| "records sqlite connection unavailable".to_owned())
            }

            while let Some(cmd) = rx.blocking_recv() {
                match cmd {
                    RecordsCmd::EnsureSchema { reply } => {
                        let res = ensure_conn(&mut lazy_conn, &target).map(|_| ());
                        let _ = reply.send(res);
                    }
                    RecordsCmd::UpsertBatch {
                        inputs,
                        attributes_schema,
                        retention,
                        now_override_ms,
                        reply,
                    } => {
                        let res = (|| -> Result<Vec<ProjectRecordView>, String> {
                            let (conn, ro) = ensure_conn(&mut lazy_conn, &target)?;
                            if *ro {
                                return Err("project records store is read-only".to_owned());
                            }
                            let now_ms = now_override_ms.unwrap_or_else(current_unix_ms);
                            let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
                            let mut validated = Vec::with_capacity(inputs.len());
                            for item in &inputs {
                                let (attrs_raw, media_raw) =
                                    validate_record_input(item, attributes_schema.as_deref())?;
                                validated.push((attrs_raw, media_raw));
                            }

                            let tx_db = conn
                                .transaction_with_behavior(TransactionBehavior::Immediate)
                                .map_err(|e| format!("records tx begin: {e}"))?;
                            let mut out = Vec::with_capacity(inputs.len());
                            let mut touched_feeds: std::collections::BTreeSet<(String, String)> =
                                std::collections::BTreeSet::new();

                            for (item, (attrs_raw, media_raw)) in inputs.into_iter().zip(validated)
                            {
                                let mod_id = item.module_id.trim().to_owned();
                                let coll = item.collection.trim().to_owned();
                                let ext_id = item.external_id.trim().to_owned();
                                touched_feeds.insert((mod_id.clone(), coll.clone()));

                                let existing: Option<(String, i64, i64)> = tx_db
                                    .query_row(
                                        "SELECT record_id, pinned, ingested_at_ms
                                         FROM c1_records
                                         WHERE module_id = ?1 AND collection = ?2 AND external_id = ?3",
                                        params![mod_id, coll, ext_id],
                                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                                    )
                                    .optional()
                                    .map_err(|e| format!("records lookup: {e}"))?;

                                let (rec_id, pinned_flag, ingested_i64) = match existing {
                                    Some((rid, prev_pin, prev_ing)) => {
                                        let next_pin = match item.pinned {
                                            Some(true) => 1_i64,
                                            Some(false) => 0_i64,
                                            None => prev_pin,
                                        };
                                        (rid, next_pin, prev_ing)
                                    }
                                    None => (
                                        short_record_id(),
                                        i64::from(item.pinned.unwrap_or(false)),
                                        now_i64,
                                    ),
                                };
                                let pub_i64 =
                                    item.published_at_ms.and_then(|v| i64::try_from(v).ok());

                                tx_db
                                    .execute(
                                        "INSERT INTO c1_records (
                                            record_id, module_id, collection, external_id,
                                            title, body, author, url, attributes_json, media_json,
                                            pinned, published_at_ms, ingested_at_ms, updated_at_ms
                                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                                         ON CONFLICT(module_id, collection, external_id) DO UPDATE SET
                                            title = excluded.title,
                                            body = excluded.body,
                                            author = excluded.author,
                                            url = excluded.url,
                                            attributes_json = excluded.attributes_json,
                                            media_json = excluded.media_json,
                                            pinned = excluded.pinned,
                                            published_at_ms = excluded.published_at_ms,
                                            updated_at_ms = excluded.updated_at_ms",
                                        params![
                                            rec_id,
                                            mod_id,
                                            coll,
                                            ext_id,
                                            item.title,
                                            item.body,
                                            item.author,
                                            item.url,
                                            attrs_raw,
                                            media_raw,
                                            pinned_flag,
                                            pub_i64,
                                            ingested_i64,
                                            now_i64
                                        ],
                                    )
                                    .map_err(|e| format!("records upsert: {e}"))?;

                                out.push(ProjectRecordView {
                                    record_id: rec_id,
                                    module_id: mod_id,
                                    collection: coll,
                                    external_id: ext_id,
                                    title: item.title,
                                    body: item.body,
                                    author: item.author,
                                    url: item.url,
                                    attributes: item.attributes,
                                    media: item.media,
                                    pinned: pinned_flag != 0,
                                    published_at_ms: item.published_at_ms,
                                    ingested_at_ms: u64::try_from(ingested_i64).unwrap_or(now_ms),
                                    updated_at_ms: now_ms,
                                });
                            }

                            for (m_id, c_id) in touched_feeds {
                                prune_feed_in_tx(&tx_db, &m_id, &c_id, retention, now_ms)?;
                            }

                            tx_db
                                .commit()
                                .map_err(|e| format!("records tx commit: {e}"))?;
                            Ok(out)
                        })();
                        let _ = reply.send(res);
                    }
                    RecordsCmd::SetPinned {
                        record_id,
                        pinned,
                        reply,
                    } => {
                        let res = (|| -> Result<Option<ProjectRecordView>, String> {
                            let (conn, ro) = ensure_conn(&mut lazy_conn, &target)?;
                            if *ro {
                                return Err("project records store is read-only".to_owned());
                            }
                            let now_i64 = i64::try_from(current_unix_ms()).unwrap_or(i64::MAX);
                            conn.execute(
                                "UPDATE c1_records SET pinned = ?1, updated_at_ms = ?2 WHERE record_id = ?3",
                                params![i64::from(pinned), now_i64, record_id],
                            )
                            .map_err(|e| format!("records set_pinned: {e}"))?;
                            conn.query_row(
                                "SELECT record_id, module_id, collection, external_id, title, body,
                                        author, url, attributes_json, media_json, pinned,
                                        published_at_ms, ingested_at_ms, updated_at_ms
                                 FROM c1_records WHERE record_id = ?1",
                                params![record_id],
                                row_to_view,
                            )
                            .optional()
                            .map_err(|e| format!("records fetch after pin: {e}"))
                        })();
                        let _ = reply.send(res);
                    }
                    RecordsCmd::Delete { record_id, reply } => {
                        let res = (|| -> Result<bool, String> {
                            let (conn, ro) = ensure_conn(&mut lazy_conn, &target)?;
                            if *ro {
                                return Err("project records store is read-only".to_owned());
                            }
                            let n = conn
                                .execute(
                                    "DELETE FROM c1_records WHERE record_id = ?1",
                                    params![record_id],
                                )
                                .map_err(|e| format!("records delete: {e}"))?;
                            Ok(n > 0)
                        })();
                        let _ = reply.send(res);
                    }
                    RecordsCmd::List { options, reply } => {
                        let res = (|| -> Result<Vec<ProjectRecordView>, String> {
                            let (conn, ro) = ensure_conn(&mut lazy_conn, &target)?;
                            if *ro && !table_exists(conn, "c1_records") {
                                return Ok(Vec::new());
                            }
                            let lim = i64::try_from(options.limit.unwrap_or(50).clamp(1, 500))
                                .unwrap_or(50);
                            let mut stmt = conn
                                .prepare(
                                    "SELECT record_id, module_id, collection, external_id, title, body,
                                            author, url, attributes_json, media_json, pinned,
                                            published_at_ms, ingested_at_ms, updated_at_ms
                                     FROM c1_records
                                     WHERE (?1 IS NULL OR module_id = ?1)
                                       AND (?2 IS NULL OR collection = ?2)
                                       AND (?3 = 0 OR pinned = 1)
                                     ORDER BY ingested_at_ms DESC, record_id DESC
                                     LIMIT ?4",
                                )
                                .map_err(|e| format!("records list prepare: {e}"))?;
                            let rows = stmt
                                .query_map(
                                    params![
                                        options.module_id,
                                        options.collection,
                                        i64::from(options.pinned_only),
                                        lim
                                    ],
                                    row_to_view,
                                )
                                .map_err(|e| format!("records list query: {e}"))?;
                            rows.collect::<Result<Vec<_>, _>>()
                                .map_err(|e| format!("records list row: {e}"))
                        })();
                        let _ = reply.send(res);
                    }
                    RecordsCmd::Search {
                        query,
                        options,
                        reply,
                    } => {
                        let res = (|| -> Result<Vec<ProjectRecordView>, String> {
                            let (conn, ro) = ensure_conn(&mut lazy_conn, &target)?;
                            if *ro && !table_exists(conn, "c1_records_fts") {
                                return Ok(Vec::new());
                            }
                            let Some(fts_expr) = sanitize_fts_query(&query) else {
                                return Ok(Vec::new());
                            };
                            let lim = i64::try_from(options.limit.unwrap_or(25).clamp(1, 200))
                                .unwrap_or(25);
                            let mut stmt = conn
                                .prepare(
                                    "SELECT r.record_id, r.module_id, r.collection, r.external_id,
                                            r.title, r.body, r.author, r.url, r.attributes_json,
                                            r.media_json, r.pinned, r.published_at_ms,
                                            r.ingested_at_ms, r.updated_at_ms
                                     FROM c1_records_fts f
                                     JOIN c1_records r ON r.rowid = f.rowid
                                     WHERE c1_records_fts MATCH ?1
                                       AND (?2 IS NULL OR r.module_id = ?2)
                                       AND (?3 IS NULL OR r.collection = ?3)
                                       AND (?4 = 0 OR r.pinned = 1)
                                     ORDER BY bm25(c1_records_fts), r.ingested_at_ms DESC
                                     LIMIT ?5",
                                )
                                .map_err(|e| format!("records search prepare: {e}"))?;
                            let rows = stmt
                                .query_map(
                                    params![
                                        fts_expr,
                                        options.module_id,
                                        options.collection,
                                        i64::from(options.pinned_only),
                                        lim
                                    ],
                                    row_to_view,
                                )
                                .map_err(|e| format!("records search query: {e}"))?;
                            rows.collect::<Result<Vec<_>, _>>()
                                .map_err(|e| format!("records search row: {e}"))
                        })();
                        let _ = reply.send(res);
                    }
                    RecordsCmd::Prune {
                        module_id,
                        collection,
                        policy,
                        now_ms,
                        reply,
                    } => {
                        let res = (|| -> Result<usize, String> {
                            let (conn, ro) = ensure_conn(&mut lazy_conn, &target)?;
                            if *ro {
                                return Err("project records store is read-only".to_owned());
                            }
                            let tx_db = conn
                                .transaction_with_behavior(TransactionBehavior::Immediate)
                                .map_err(|e| format!("records prune tx: {e}"))?;
                            let deleted =
                                prune_feed_in_tx(&tx_db, &module_id, &collection, policy, now_ms)?;
                            tx_db
                                .commit()
                                .map_err(|e| format!("records prune commit: {e}"))?;
                            Ok(deleted)
                        })();
                        let _ = reply.send(res);
                    }
                    RecordsCmd::Close { reply } => {
                        drop(lazy_conn.take());
                        let _ = reply.send(Ok(()));
                        break;
                    }
                }
            }
        });
        Self { tx }
    }

    pub async fn ensure_schema(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RecordsCmd::EnsureSchema { reply: tx })
            .map_err(|_| "records worker closed".to_owned())?;
        rx.await
            .map_err(|_| "records worker dropped reply".to_owned())?
    }

    pub async fn upsert(&self, input: RecordUpsertInput) -> Result<ProjectRecordView, String> {
        let mut batch = self
            .upsert_batch(vec![input], None, RecordRetentionPolicy::default(), None)
            .await?;
        batch
            .pop()
            .ok_or_else(|| "upsert returned empty batch".to_owned())
    }

    pub async fn upsert_batch(
        &self,
        inputs: Vec<RecordUpsertInput>,
        attributes_schema: Option<JsonSchema>,
        retention: RecordRetentionPolicy,
        now_override_ms: Option<u64>,
    ) -> Result<Vec<ProjectRecordView>, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RecordsCmd::UpsertBatch {
                inputs,
                attributes_schema: attributes_schema.map(Box::new),
                retention,
                now_override_ms,
                reply: tx,
            })
            .map_err(|_| "records worker closed".to_owned())?;
        rx.await
            .map_err(|_| "records worker dropped reply".to_owned())?
    }

    pub async fn set_pinned(
        &self,
        record_id: &str,
        pinned: bool,
    ) -> Result<Option<ProjectRecordView>, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RecordsCmd::SetPinned {
                record_id: record_id.to_owned(),
                pinned,
                reply: tx,
            })
            .map_err(|_| "records worker closed".to_owned())?;
        rx.await
            .map_err(|_| "records worker dropped reply".to_owned())?
    }

    pub async fn delete(&self, record_id: &str) -> Result<bool, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RecordsCmd::Delete {
                record_id: record_id.to_owned(),
                reply: tx,
            })
            .map_err(|_| "records worker closed".to_owned())?;
        rx.await
            .map_err(|_| "records worker dropped reply".to_owned())?
    }

    pub async fn list(
        &self,
        options: RecordQueryOptions,
    ) -> Result<Vec<ProjectRecordView>, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RecordsCmd::List { options, reply: tx })
            .map_err(|_| "records worker closed".to_owned())?;
        rx.await
            .map_err(|_| "records worker dropped reply".to_owned())?
    }

    pub async fn search(
        &self,
        query: &str,
        options: RecordQueryOptions,
    ) -> Result<Vec<ProjectRecordView>, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RecordsCmd::Search {
                query: query.to_owned(),
                options,
                reply: tx,
            })
            .map_err(|_| "records worker closed".to_owned())?;
        rx.await
            .map_err(|_| "records worker dropped reply".to_owned())?
    }

    pub async fn prune(
        &self,
        module_id: &str,
        collection: &str,
        policy: RecordRetentionPolicy,
        now_ms: u64,
    ) -> Result<usize, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RecordsCmd::Prune {
                module_id: module_id.to_owned(),
                collection: collection.to_owned(),
                policy,
                now_ms,
                reply: tx,
            })
            .map_err(|_| "records worker closed".to_owned())?;
        rx.await
            .map_err(|_| "records worker dropped reply".to_owned())?
    }

    pub async fn close(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(RecordsCmd::Close { reply: tx }).is_err() {
            return Ok(());
        }
        rx.await.unwrap_or(Ok(()))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use rpi_schema::{obj, req, str_schema};
    use serde_json::json;

    #[tokio::test]
    async fn anti_bloat_rejects_data_uris_and_html_and_enforces_schema_and_pinned_retention() {
        let store = ProjectRecordsStore::in_memory().unwrap();

        // 1. Inline data:image URI in body or media must fail closed.
        let bad_media = RecordUpsertInput {
            module_id: "social".to_owned(),
            collection: "likes".to_owned(),
            external_id: "p1".to_owned(),
            title: "Post".to_owned(),
            body: "Clean".to_owned(),
            author: "ada".to_owned(),
            url: Some("https://x.com/ada/status/1".to_owned()),
            attributes: json!({}),
            media: vec![RecordMediaRef {
                url: "data:image/png;base64,iVBORw0KGgo=".to_owned(),
                mime_type: None,
                width: None,
                height: None,
                blurhash: None,
                alt: None,
                blob_sha256: None,
            }],
            pinned: None,
            published_at_ms: None,
        };
        assert!(store.upsert(bad_media).await.is_err());

        // 2. Raw HTML dump in body must fail closed.
        let bad_html = RecordUpsertInput {
            module_id: "social".to_owned(),
            collection: "likes".to_owned(),
            external_id: "p2".to_owned(),
            title: "Dump".to_owned(),
            body: "<!DOCTYPE html><html><body>raw</body></html>".to_owned(),
            author: "ada".to_owned(),
            url: None,
            attributes: json!({}),
            media: Vec::new(),
            pinned: None,
            published_at_ms: None,
        };
        assert!(store.upsert(bad_html).await.is_err());

        // 3. Schema validation on attributes_json.
        let attr_schema = obj([("handle", req(str_schema()))]);
        let invalid_attr = RecordUpsertInput {
            module_id: "social".to_owned(),
            collection: "likes".to_owned(),
            external_id: "p3".to_owned(),
            title: "Tweet".to_owned(),
            body: "Hello".to_owned(),
            author: "ada".to_owned(),
            url: None,
            attributes: json!({ "wrong": 123 }),
            media: Vec::new(),
            pinned: None,
            published_at_ms: None,
        };
        assert!(
            store
                .upsert_batch(
                    vec![invalid_attr],
                    Some(attr_schema.clone()),
                    RecordRetentionPolicy::default(),
                    Some(10_000),
                )
                .await
                .is_err()
        );

        // 4. Rolling retention prunes unpinned rows past cap/TTL while preserving pinned = 1 forever!
        let policy = RecordRetentionPolicy {
            max_unpinned_per_feed: 2,
            max_age_ms: 1_000,
        };
        let pinned_old = RecordUpsertInput {
            module_id: "social".to_owned(),
            collection: "likes".to_owned(),
            external_id: "keep-pinned".to_owned(),
            title: "Architecture Thread".to_owned(),
            body: "Zero-copy CDP pipes beat WebSocket".to_owned(),
            author: "grace".to_owned(),
            url: Some("https://x.com/grace/status/10".to_owned()),
            attributes: json!({ "handle": "@grace" }),
            media: Vec::new(),
            pinned: Some(true),
            published_at_ms: Some(100),
        };
        store
            .upsert_batch(
                vec![pinned_old],
                Some(attr_schema.clone()),
                policy,
                Some(500),
            )
            .await
            .unwrap();

        let mut unpinned = Vec::new();
        for i in 1..=4 {
            unpinned.push(RecordUpsertInput {
                module_id: "social".to_owned(),
                collection: "likes".to_owned(),
                external_id: format!("u{i}"),
                title: format!("Item {i}"),
                body: format!("Feed note {i} rustlang"),
                author: "linus".to_owned(),
                url: None,
                attributes: json!({ "handle": "@linus" }),
                media: Vec::new(),
                pinned: Some(false),
                published_at_ms: None,
            });
        }
        store
            .upsert_batch(unpinned, Some(attr_schema), policy, Some(5_000))
            .await
            .unwrap();

        let all = store.list(RecordQueryOptions::default()).await.unwrap();
        // 1 pinned (from t=500, well past 1,000ms TTL!) + at most 2 unpinned = 3 total!
        assert_eq!(all.len(), 3);
        assert!(all.iter().any(|r| r.external_id == "keep-pinned" && r.pinned));

        let fts_hits = store
            .search("Zero-copy", RecordQueryOptions::default())
            .await
            .unwrap();
        assert_eq!(fts_hits.len(), 1);
        assert_eq!(fts_hits[0].external_id, "keep-pinned");
    }
}
