//! Per-project durable SQLite + FTS5 memory store (`c1_memory_nodes`, `c1_memory_edges`, `c1_memory_fts`).
//!
//! Uses a dedicated OS worker thread owning `rusqlite::Connection` and communicating via
//! lock-free `tokio::sync::mpsc` + `tokio::sync::oneshot` channels (zero `Mutex`/`RwLock`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c1_proto::core::{MemoryEdgeView, MemoryNodeView};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const MEMORY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS c1_memory_nodes (
    node_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    source_chat_id TEXT,
    source_entry_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS c1_memory_edges (
    edge_id TEXT PRIMARY KEY,
    from_node_id TEXT NOT NULL,
    to_node_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_c1_memory_edges_from ON c1_memory_edges(from_node_id);
CREATE INDEX IF NOT EXISTS idx_c1_memory_edges_to ON c1_memory_edges(to_node_id);
CREATE VIRTUAL TABLE IF NOT EXISTS c1_memory_fts USING fts5(
    node_id UNINDEXED,
    title,
    body,
    tags,
    kind
);
CREATE TRIGGER IF NOT EXISTS trg_c1_memory_nodes_ai AFTER INSERT ON c1_memory_nodes BEGIN
    DELETE FROM c1_memory_fts WHERE node_id = new.node_id;
    INSERT INTO c1_memory_fts (node_id, title, body, tags, kind)
    VALUES (
        new.node_id,
        new.title,
        new.body,
        replace(replace(replace(replace(new.tags_json, '[', ' '), ']', ' '), '\"', ' '), ',', ' '),
        new.kind
    );
END;
CREATE TRIGGER IF NOT EXISTS trg_c1_memory_nodes_au AFTER UPDATE ON c1_memory_nodes BEGIN
    DELETE FROM c1_memory_fts WHERE node_id = old.node_id;
    INSERT INTO c1_memory_fts (node_id, title, body, tags, kind)
    VALUES (
        new.node_id,
        new.title,
        new.body,
        replace(replace(replace(replace(new.tags_json, '[', ' '), ']', ' '), '\"', ' '), ',', ' '),
        new.kind
    );
END;
CREATE TRIGGER IF NOT EXISTS trg_c1_memory_nodes_ad AFTER DELETE ON c1_memory_nodes BEGIN
    DELETE FROM c1_memory_fts WHERE node_id = old.node_id;
END;
";

#[derive(Debug, Clone, Default)]
pub struct MemoryUpsertInput {
    pub node_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub source_chat_id: Option<String>,
    pub source_entry_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MemoryLinkInput {
    pub from_node_id: String,
    pub to_node_id: String,
    pub relation: String,
}

#[derive(Debug, Clone, Default)]
pub struct MemoryQueryOptions {
    pub kind: Option<String>,
    pub tag: Option<String>,
    pub tags: Vec<String>,
    pub limit: Option<usize>,
}

#[derive(Debug)]
struct RawMemoryNodeRow {
    node_id: String,
    kind: String,
    title: String,
    body: String,
    tags_json: String,
    source_chat_id: Option<String>,
    source_entry_id: Option<String>,
    created_at_ms: u64,
    updated_at_ms: u64,
}

enum MemoryBackendTarget {
    InMemory,
    File { path: PathBuf, read_only: bool },
}

enum MemoryCmd {
    EnsureSchema {
        reply: oneshot::Sender<Result<(), String>>,
    },
    Upsert {
        input: MemoryUpsertInput,
        reply: oneshot::Sender<Result<MemoryNodeView, String>>,
    },
    Link {
        input: MemoryLinkInput,
        reply: oneshot::Sender<Result<MemoryEdgeView, String>>,
    },
    Delete {
        node_id: String,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    List {
        options: MemoryQueryOptions,
        reply: oneshot::Sender<Result<Vec<MemoryNodeView>, String>>,
    },
    Search {
        query: String,
        options: MemoryQueryOptions,
        reply: oneshot::Sender<Result<Vec<MemoryNodeView>, String>>,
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

fn short_random_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    let suffix: String = raw.chars().take(8).collect();
    format!("{prefix}-{suffix}")
}

fn parse_tags(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn sanitize_fts_query(input: &str) -> Option<String> {
    let tokens: Vec<String> = input
        .split_whitespace()
        .map(|tok| tok.replace('"', "").trim().to_owned())
        .filter(|tok| !tok.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }
    Some(
        tokens
            .into_iter()
            .map(|t| format!("\"{t}\"*"))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn has_memory_tables(conn: &Connection) -> Result<bool, String> {
    let found: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'c1_memory_nodes'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(found.is_some())
}

fn ensure_schema_on_conn(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;",
    )
    .map_err(|e| e.to_string())?;
    conn.execute_batch(MEMORY_SCHEMA_SQL)
        .map_err(|e| e.to_string())?;
    // Backfill any pre-trigger rows that are not yet indexed in `c1_memory_fts`.
    conn.execute_batch(
        "INSERT INTO c1_memory_fts (node_id, title, body, tags, kind)
         SELECT n.node_id, n.title, n.body,
                replace(replace(replace(replace(n.tags_json, '[', ' '), ']', ' '), '\"', ' '), ',', ' '),
                n.kind
         FROM c1_memory_nodes n
         WHERE NOT EXISTS (SELECT 1 FROM c1_memory_fts f WHERE f.node_id = n.node_id);",
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn open_conn_for_target(
    target: &MemoryBackendTarget,
    create_if_missing: bool,
) -> Result<Option<Connection>, String> {
    match target {
        MemoryBackendTarget::InMemory => {
            let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
            ensure_schema_on_conn(&conn)?;
            Ok(Some(conn))
        }
        MemoryBackendTarget::File { path, read_only } => {
            if (*read_only || !create_if_missing) && !path.exists() {
                return Ok(None);
            }
            let conn = if *read_only {
                Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(|e| e.to_string())?
            } else {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(|e| e.to_string())?
            };
            conn.busy_timeout(Duration::from_millis(5_000))
                .map_err(|e| e.to_string())?;
            if !*read_only && create_if_missing {
                ensure_schema_on_conn(&conn)?;
            }
            Ok(Some(conn))
        }
    }
}

fn load_edges_for_nodes(
    conn: &Connection,
    node_ids: &[String],
) -> Result<BTreeMap<String, Vec<MemoryEdgeView>>, String> {
    let mut map: BTreeMap<String, Vec<MemoryEdgeView>> = BTreeMap::new();
    if node_ids.is_empty() {
        return Ok(map);
    }
    let placeholders = std::iter::repeat_n("?", node_ids.len())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT edge_id, from_node_id, to_node_id, relation, created_at_ms
         FROM c1_memory_edges
         WHERE from_node_id IN ({placeholders}) OR to_node_id IN ({placeholders})
         ORDER BY created_at_ms DESC"
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let mut bind_vals: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(node_ids.len() * 2);
    for id in node_ids {
        bind_vals.push(id);
    }
    for id in node_ids {
        bind_vals.push(id);
    }
    let rows = stmt
        .query_map(bind_vals.as_slice(), |row| {
            let created_raw: i64 = row.get(4)?;
            Ok(MemoryEdgeView {
                edge_id: row.get(0)?,
                from_node_id: row.get(1)?,
                to_node_id: row.get(2)?,
                relation: row.get(3)?,
                created_at_ms: u64::try_from(created_raw.max(0)).unwrap_or(0),
            })
        })
        .map_err(|e| e.to_string())?;

    for edge_res in rows {
        let edge = edge_res.map_err(|e| e.to_string())?;
        map.entry(edge.from_node_id.clone())
            .or_default()
            .push(edge.clone());
        if edge.to_node_id != edge.from_node_id {
            map.entry(edge.to_node_id.clone()).or_default().push(edge);
        }
    }
    Ok(map)
}

fn row_to_node(row: RawMemoryNodeRow, edges: Vec<MemoryEdgeView>) -> MemoryNodeView {
    MemoryNodeView {
        node_id: row.node_id,
        kind: row.kind,
        title: row.title,
        body: row.body,
        tags: parse_tags(&row.tags_json),
        source_chat_id: row.source_chat_id,
        source_entry_id: row.source_entry_id,
        created_at_ms: row.created_at_ms,
        updated_at_ms: row.updated_at_ms,
        edges,
    }
}

fn read_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMemoryNodeRow> {
    let created_raw: i64 = row.get(7)?;
    let updated_raw: i64 = row.get(8)?;
    Ok(RawMemoryNodeRow {
        node_id: row.get(0)?,
        kind: row.get(1)?,
        title: row.get(2)?,
        body: row.get(3)?,
        tags_json: row.get(4)?,
        source_chat_id: row.get(5)?,
        source_entry_id: row.get(6)?,
        created_at_ms: u64::try_from(created_raw.max(0)).unwrap_or(0),
        updated_at_ms: u64::try_from(updated_raw.max(0)).unwrap_or(0),
    })
}

fn required_tags_lower(options: &MemoryQueryOptions) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ref single) = options.tag {
        let t = single.trim().to_ascii_lowercase();
        if !t.is_empty() {
            out.push(t);
        }
    }
    for t in &options.tags {
        let norm = t.trim().to_ascii_lowercase();
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

fn node_matches_tags(tags: &[String], required_lower: &[String]) -> bool {
    if required_lower.is_empty() {
        return true;
    }
    required_lower
        .iter()
        .all(|req| tags.iter().any(|t| t.eq_ignore_ascii_case(req)))
}

struct MemoryWorker {
    target: MemoryBackendTarget,
    conn: Option<Connection>,
    schema_ready: bool,
}

impl MemoryWorker {
    fn ensure_writable_conn(&mut self) -> Result<&mut Connection, String> {
        if let MemoryBackendTarget::File { read_only: true, .. } = self.target {
            return Err("ProjectMemoryStore is opened read-only".to_owned());
        }
        if self.conn.is_none() {
            self.conn = open_conn_for_target(&self.target, true)?;
            self.schema_ready = self.conn.is_some();
        } else if !self.schema_ready
            && let Some(ref conn) = self.conn
        {
            ensure_schema_on_conn(conn)?;
            self.schema_ready = true;
        }
        self.conn
            .as_mut()
            .ok_or_else(|| "Failed to open SQLite connection for ProjectMemoryStore".to_owned())
    }

    fn ensure_readable_conn(&mut self) -> Result<Option<&Connection>, String> {
        if self.conn.is_none() {
            self.conn = open_conn_for_target(&self.target, false)?;
        }
        let Some(ref conn) = self.conn else {
            return Ok(None);
        };
        if !self.schema_ready && !has_memory_tables(conn)? {
            return Ok(None);
        }
        Ok(self.conn.as_ref())
    }

    fn handle_upsert(&mut self, input: MemoryUpsertInput) -> Result<MemoryNodeView, String> {
        let kind_trimmed = input.kind.trim();
        let kind = if kind_trimmed.is_empty() {
            "fact".to_owned()
        } else {
            kind_trimmed.to_owned()
        };
        let title = input.title.trim().to_owned();
        let body = input.body.trim().to_owned();
        if title.is_empty() {
            return Err("Memory title must not be empty".to_owned());
        }
        if body.is_empty() {
            return Err("Memory body must not be empty".to_owned());
        }
        let node_id = input
            .node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| short_random_id("mem"), str::to_owned);
        let tags: Vec<String> = input
            .tags
            .into_iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();
        let tags_json = serde_json::to_string(&tags).map_err(|e| e.to_string())?;
        let now_ms = current_unix_ms();
        let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);

        let conn = self.ensure_writable_conn()?;
        {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            let existing_created: Option<i64> = tx
                .query_row(
                    "SELECT created_at_ms FROM c1_memory_nodes WHERE node_id = ?1",
                    params![&node_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            let created_i64 = existing_created.unwrap_or(now_i64);

            tx.execute(
                "INSERT INTO c1_memory_nodes (
                    node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(node_id) DO UPDATE SET
                    kind = excluded.kind,
                    title = excluded.title,
                    body = excluded.body,
                    tags_json = excluded.tags_json,
                    source_chat_id = COALESCE(excluded.source_chat_id, c1_memory_nodes.source_chat_id),
                    source_entry_id = COALESCE(excluded.source_entry_id, c1_memory_nodes.source_entry_id),
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    &node_id,
                    &kind,
                    &title,
                    &body,
                    &tags_json,
                    input.source_chat_id.as_deref(),
                    input.source_entry_id.as_deref(),
                    created_i64,
                    now_i64,
                ],
            )
            .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
        }

        let stored = conn
            .query_row(
                "SELECT node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms
                 FROM c1_memory_nodes WHERE node_id = ?1",
                params![&node_id],
                read_node_row,
            )
            .map_err(|e| e.to_string())?;
        let mut edges_map = load_edges_for_nodes(conn, std::slice::from_ref(&node_id))?;
        let edges = edges_map.remove(&node_id).unwrap_or_default();
        Ok(row_to_node(stored, edges))
    }

    fn handle_link(&mut self, input: MemoryLinkInput) -> Result<MemoryEdgeView, String> {
        let relation_trimmed = input.relation.trim();
        let relation = if relation_trimmed.is_empty() {
            "relates_to".to_owned()
        } else {
            relation_trimmed.to_owned()
        };
        let edge_id = short_random_id("edge");
        let now_ms = current_unix_ms();
        let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);

        let conn = self.ensure_writable_conn()?;
        let from_exists: Option<String> = conn
            .query_row(
                "SELECT node_id FROM c1_memory_nodes WHERE node_id = ?1",
                params![&input.from_node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let to_exists: Option<String> = conn
            .query_row(
                "SELECT node_id FROM c1_memory_nodes WHERE node_id = ?1",
                params![&input.to_node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if from_exists.is_none() || to_exists.is_none() {
            return Err(format!(
                "Cannot link missing memory node(s): {} -> {}",
                input.from_node_id, input.to_node_id
            ));
        }

        conn.execute(
            "INSERT INTO c1_memory_edges (edge_id, from_node_id, to_node_id, relation, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                &edge_id,
                &input.from_node_id,
                &input.to_node_id,
                &relation,
                now_i64
            ],
        )
        .map_err(|e| e.to_string())?;

        Ok(MemoryEdgeView {
            edge_id,
            from_node_id: input.from_node_id,
            to_node_id: input.to_node_id,
            relation,
            created_at_ms: now_ms,
        })
    }

    fn handle_delete(&mut self, node_id: &str) -> Result<bool, String> {
        if let MemoryBackendTarget::File {
            ref path,
            read_only,
        } = self.target
        {
            if read_only {
                return Err("ProjectMemoryStore is opened read-only".to_owned());
            }
            if !path.exists() {
                return Ok(false);
            }
        }
        let Some(conn_ref) = self.ensure_readable_conn()? else {
            return Ok(false);
        };
        let _ = conn_ref;
        let Some(conn) = self.conn.as_mut() else {
            return Ok(false);
        };
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let changes = tx
            .execute(
                "DELETE FROM c1_memory_nodes WHERE node_id = ?1",
                params![node_id],
            )
            .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM c1_memory_edges WHERE from_node_id = ?1 OR to_node_id = ?1",
            params![node_id],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(changes > 0)
    }

    fn handle_list(&mut self, options: &MemoryQueryOptions) -> Result<Vec<MemoryNodeView>, String> {
        let Some(conn) = self.ensure_readable_conn()? else {
            return Ok(Vec::new());
        };
        let limit = options.limit.unwrap_or(40).clamp(1, 200);
        let req_tags = required_tags_lower(options);
        let fetch_limit = if req_tags.is_empty() { limit } else { 200 };
        let fetch_limit_i64 = i64::try_from(fetch_limit).unwrap_or(200);

        let kind_filter = options
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let raw_rows: Vec<RawMemoryNodeRow> = if let Some(kind) = kind_filter {
            let mut stmt = conn
                .prepare(
                    "SELECT node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms
                     FROM c1_memory_nodes
                     WHERE kind = ?1
                     ORDER BY updated_at_ms DESC, rowid DESC
                     LIMIT ?2",
                )
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map(params![kind, fetch_limit_i64], read_node_row)
                .map_err(|e| e.to_string())?;
            mapped
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|e| e.to_string())?
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms
                     FROM c1_memory_nodes
                     ORDER BY updated_at_ms DESC, rowid DESC
                     LIMIT ?1",
                )
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map(params![fetch_limit_i64], read_node_row)
                .map_err(|e| e.to_string())?;
            mapped
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|e| e.to_string())?
        };

        let filtered_rows: Vec<RawMemoryNodeRow> = raw_rows
            .into_iter()
            .filter(|r| node_matches_tags(&parse_tags(&r.tags_json), &req_tags))
            .take(limit)
            .collect();
        let ids: Vec<String> = filtered_rows.iter().map(|r| r.node_id.clone()).collect();
        let mut edges_by_node = load_edges_for_nodes(conn, &ids)?;
        Ok(filtered_rows
            .into_iter()
            .map(|r| {
                let edges = edges_by_node.remove(&r.node_id).unwrap_or_default();
                row_to_node(r, edges)
            })
            .collect())
    }

    fn handle_search(
        &mut self,
        query: &str,
        options: &MemoryQueryOptions,
    ) -> Result<Vec<MemoryNodeView>, String> {
        let Some(fts_query) = sanitize_fts_query(query) else {
            return self.handle_list(options);
        };
        let Some(conn) = self.ensure_readable_conn()? else {
            return Ok(Vec::new());
        };
        let limit = options.limit.unwrap_or(25).clamp(1, 100);
        let req_tags = required_tags_lower(options);
        let fetch_limit = if req_tags.is_empty() { limit } else { 200 };
        let fetch_limit_i64 = i64::try_from(fetch_limit).unwrap_or(200);

        let kind_filter = options
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let raw_rows: Vec<RawMemoryNodeRow> = if let Some(kind) = kind_filter {
            let mut stmt = conn
                .prepare(
                    "SELECT n.node_id, n.kind, n.title, n.body, n.tags_json, n.source_chat_id, n.source_entry_id, n.created_at_ms, n.updated_at_ms
                     FROM c1_memory_fts f
                     JOIN c1_memory_nodes n ON n.node_id = f.node_id
                     WHERE c1_memory_fts MATCH ?1 AND n.kind = ?2
                     ORDER BY bm25(c1_memory_fts), n.updated_at_ms DESC
                     LIMIT ?3",
                )
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map(params![&fts_query, kind, fetch_limit_i64], read_node_row)
                .map_err(|e| e.to_string())?;
            mapped
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|e| e.to_string())?
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT n.node_id, n.kind, n.title, n.body, n.tags_json, n.source_chat_id, n.source_entry_id, n.created_at_ms, n.updated_at_ms
                     FROM c1_memory_fts f
                     JOIN c1_memory_nodes n ON n.node_id = f.node_id
                     WHERE c1_memory_fts MATCH ?1
                     ORDER BY bm25(c1_memory_fts), n.updated_at_ms DESC
                     LIMIT ?2",
                )
                .map_err(|e| e.to_string())?;
            let mapped = stmt
                .query_map(params![&fts_query, fetch_limit_i64], read_node_row)
                .map_err(|e| e.to_string())?;
            mapped
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|e| e.to_string())?
        };

        let filtered_rows: Vec<RawMemoryNodeRow> = raw_rows
            .into_iter()
            .filter(|r| node_matches_tags(&parse_tags(&r.tags_json), &req_tags))
            .take(limit)
            .collect();
        let ids: Vec<String> = filtered_rows.iter().map(|r| r.node_id.clone()).collect();
        let mut edges_by_node = load_edges_for_nodes(conn, &ids)?;
        Ok(filtered_rows
            .into_iter()
            .map(|r| {
                let edges = edges_by_node.remove(&r.node_id).unwrap_or_default();
                row_to_node(r, edges)
            })
            .collect())
    }
}

fn run_memory_worker(mut worker: MemoryWorker, mut rx: mpsc::UnboundedReceiver<MemoryCmd>) {
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            MemoryCmd::EnsureSchema { reply } => {
                let res = worker.ensure_writable_conn().map(|_| ());
                let _ = reply.send(res);
            }
            MemoryCmd::Upsert { input, reply } => {
                let res = worker.handle_upsert(input);
                let _ = reply.send(res);
            }
            MemoryCmd::Link { input, reply } => {
                let res = worker.handle_link(input);
                let _ = reply.send(res);
            }
            MemoryCmd::Delete { node_id, reply } => {
                let res = worker.handle_delete(&node_id);
                let _ = reply.send(res);
            }
            MemoryCmd::List { options, reply } => {
                let res = worker.handle_list(&options);
                let _ = reply.send(res);
            }
            MemoryCmd::Search {
                query,
                options,
                reply,
            } => {
                let res = worker.handle_search(&query, &options);
                let _ = reply.send(res);
            }
            MemoryCmd::Close { reply } => {
                let res = match worker.conn.take() {
                    Some(conn) => conn.close().map_err(|(_, e)| e.to_string()),
                    None => Ok(()),
                };
                let _ = reply.send(res);
                break;
            }
        }
    }
}

/// Lock-free handle to a per-project SQLite + FTS5 memory graph (`project.sqlite` or standalone).
#[derive(Clone, Debug)]
pub struct ProjectMemoryStore {
    cmd_tx: mpsc::UnboundedSender<MemoryCmd>,
}

impl ProjectMemoryStore {
    /// Opens (and initializes FTS5 schema + triggers on) a SQLite database file or `:memory:`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let p = path.as_ref();
        if p == Path::new(":memory:") {
            return Self::open_in_memory();
        }
        Self::spawn_worker(
            MemoryBackendTarget::File {
                path: p.to_path_buf(),
                read_only: false,
            },
            true,
        )
    }

    /// Opens an isolated in-memory SQLite + FTS5 store.
    pub fn open_in_memory() -> Result<Self, String> {
        Self::spawn_worker(MemoryBackendTarget::InMemory, true)
    }

    /// Opens a lazy SQLite store handle (defers opening `path` until first operation or `ensure_schema`).
    pub fn open_lazy(path: impl AsRef<Path>, read_only: bool) -> Result<Self, String> {
        Self::spawn_worker(
            MemoryBackendTarget::File {
                path: path.as_ref().to_path_buf(),
                read_only,
            },
            false,
        )
    }

    fn spawn_worker(target: MemoryBackendTarget, eager_init: bool) -> Result<Self, String> {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        std::thread::Builder::new()
            .name("c1-memory-sqlite".to_owned())
            .spawn(move || {
                let mut worker = MemoryWorker {
                    target,
                    conn: None,
                    schema_ready: false,
                };
                if eager_init
                    && let Err(err) = worker.ensure_writable_conn()
                {
                    let _ = init_tx.send(Err(err));
                    return;
                }
                let _ = init_tx.send(Ok(()));
                run_memory_worker(worker, cmd_rx);
            })
            .map_err(|e| format!("Failed to spawn ProjectMemoryStore worker thread: {e}"))?;

        init_rx
            .recv()
            .map_err(|_| "ProjectMemoryStore worker exited during startup".to_owned())??;
        Ok(Self { cmd_tx })
    }

    async fn call<R>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<R, String>>) -> MemoryCmd,
    ) -> Result<R, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(make(tx))
            .map_err(|_| "ProjectMemoryStore worker is closed".to_owned())?;
        rx.await
            .map_err(|_| "ProjectMemoryStore worker dropped reply".to_owned())?
    }

    pub async fn ensure_schema(&self) -> Result<(), String> {
        self.call(|reply| MemoryCmd::EnsureSchema { reply }).await
    }

    pub async fn upsert(&self, input: MemoryUpsertInput) -> Result<MemoryNodeView, String> {
        self.call(|reply| MemoryCmd::Upsert { input, reply }).await
    }

    pub async fn upsert_node(&self, input: MemoryUpsertInput) -> Result<MemoryNodeView, String> {
        self.upsert(input).await
    }

    pub async fn link_nodes(&self, input: MemoryLinkInput) -> Result<MemoryEdgeView, String> {
        self.call(|reply| MemoryCmd::Link { input, reply }).await
    }

    pub async fn delete(&self, node_id: &str) -> Result<bool, String> {
        let owned = node_id.to_owned();
        self.call(|reply| MemoryCmd::Delete {
            node_id: owned,
            reply,
        })
        .await
    }

    pub async fn delete_node(&self, node_id: &str) -> Result<bool, String> {
        self.delete(node_id).await
    }

    pub async fn list(&self, options: MemoryQueryOptions) -> Result<Vec<MemoryNodeView>, String> {
        self.call(|reply| MemoryCmd::List { options, reply }).await
    }

    pub async fn list_nodes(
        &self,
        options: MemoryQueryOptions,
    ) -> Result<Vec<MemoryNodeView>, String> {
        self.list(options).await
    }

    pub async fn search(
        &self,
        query: &str,
        options: MemoryQueryOptions,
    ) -> Result<Vec<MemoryNodeView>, String> {
        let owned_query = query.to_owned();
        self.call(|reply| MemoryCmd::Search {
            query: owned_query,
            options,
            reply,
        })
        .await
    }

    pub async fn close(&self) -> Result<(), String> {
        self.call(|reply| MemoryCmd::Close { reply }).await
    }
}
