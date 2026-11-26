//! Per-project SQLite FTS5 MCP tool catalog with deterministic rug-pull digesting on a dedicated worker thread.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rpi_codemode::{RenderToolOptions, ToolDeclaration, render_tool_sample};
use rpi_durable::canonicalize_json_value;
use rusqlite::{Connection, types::Value as SqlValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};

const MCP_CATALOG_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS c1_mcp_tools (
	tool_key TEXT PRIMARY KEY,
	server_id TEXT NOT NULL,
	server_name TEXT NOT NULL,
	tool_name TEXT NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	input_schema_json TEXT NOT NULL,
	output_schema_json TEXT,
	annotations_json TEXT NOT NULL DEFAULT '{}',
	ts_signature TEXT NOT NULL,
	schema_hash TEXT NOT NULL,
	read_only_hint INTEGER NOT NULL DEFAULT 0,
	destructive_hint INTEGER NOT NULL DEFAULT 0,
	idempotent_hint INTEGER NOT NULL DEFAULT 0,
	open_world_hint INTEGER NOT NULL DEFAULT 1,
	updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_c1_mcp_tools_server ON c1_mcp_tools(server_id);
CREATE VIRTUAL TABLE IF NOT EXISTS c1_mcp_tools_fts USING fts5(
	tool_key UNINDEXED,
	server_id,
	tool_name_tokens,
	description,
	param_tokens,
	tokenize='porter unicode61'
);
";

fn default_object_schema() -> JsonValue {
    serde_json::json!({
        "type": "object",
        "properties": {}
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolAnnotations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world_hint: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpRawTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_object_schema", alias = "input_schema")]
    pub input_schema: JsonValue,
    #[serde(
        default,
        alias = "output_schema",
        skip_serializing_if = "Option::is_none"
    )]
    pub output_schema: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<McpToolAnnotations>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogToolRecord {
    pub tool_key: String,
    pub server_id: String,
    pub server_name: String,
    pub tool_name: String,
    pub title: String,
    pub description: String,
    pub input_schema: JsonValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<JsonValue>,
    pub annotations: McpToolAnnotations,
    pub ts_signature: String,
    pub schema_hash: String,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogToolSearchHit {
    pub tool_key: String,
    pub server_id: String,
    pub server_name: String,
    pub tool_name: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_signature: Option<String>,
    pub schema_hash: String,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
    pub updated_at_ms: u64,
}

impl CatalogToolRecord {
    pub fn into_search_hit(self, include_schema: bool) -> CatalogToolSearchHit {
        CatalogToolSearchHit {
            tool_key: self.tool_key,
            server_id: self.server_id,
            server_name: self.server_name,
            tool_name: self.tool_name,
            title: self.title,
            description: self.description,
            input_schema: if include_schema {
                Some(self.input_schema)
            } else {
                None
            },
            output_schema: if include_schema {
                self.output_schema
            } else {
                None
            },
            ts_signature: if include_schema {
                Some(self.ts_signature)
            } else {
                None
            },
            schema_hash: self.schema_hash,
            read_only_hint: self.read_only_hint,
            destructive_hint: self.destructive_hint,
            idempotent_hint: self.idempotent_hint,
            open_world_hint: self.open_world_hint,
            updated_at_ms: self.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerCatalogDiff {
    pub tool_count: usize,
    pub catalog_digest: String,
    pub previous_catalog_digest: Option<String>,
    pub added_tools: Vec<String>,
    pub removed_tools: Vec<String>,
    pub modified_tools: Vec<String>,
    pub changed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CatalogSearchOptions {
    pub server_id: Option<String>,
    pub enabled_server_ids: Option<Vec<String>>,
    pub limit: Option<usize>,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

pub fn make_catalog_tool_key(server_id: &str, tool_name: &str) -> String {
    format!("{server_id}::{tool_name}")
}

/// Splits camelCase, PascalCase, acronyms (`HTTPResponse`), `snake_case`, `kebab-case`, and
/// `dot.case` / `slash/case` identifiers into space-separated search tokens while preserving
/// the original identifier.
pub fn split_identifier_tokens(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut buf = String::with_capacity(trimmed.len() + 8);
    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | '.' | '/' | ':' | '\\') || ch.is_whitespace() {
            buf.push(' ');
            continue;
        }
        if idx > 0 {
            let prev = chars[idx - 1];
            let next = chars.get(idx + 1).copied();
            let camel_boundary =
                (prev.is_ascii_lowercase() || prev.is_ascii_digit()) && ch.is_ascii_uppercase();
            let acronym_boundary = prev.is_ascii_uppercase()
                && ch.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase());
            if camel_boundary || acronym_boundary {
                buf.push(' ');
            }
        }
        buf.push(ch);
    }

    let split = buf.split_whitespace().collect::<Vec<_>>().join(" ");
    if split.eq_ignore_ascii_case(trimmed) {
        split
    } else {
        format!("{split} {trimmed}")
    }
}

fn extract_param_tokens(schema: &JsonValue) -> String {
    fn visit(node: &JsonValue, depth: usize, parts: &mut Vec<String>) {
        if depth > 4 {
            return;
        }
        let Some(rec) = node.as_object() else {
            return;
        };
        if let Some(props) = rec.get("properties").and_then(JsonValue::as_object) {
            for (prop_name, prop_schema) in props {
                let split_name = split_identifier_tokens(prop_name);
                if !split_name.is_empty() {
                    parts.push(split_name);
                }
                if let Some(prop_obj) = prop_schema.as_object() {
                    if let Some(desc) = prop_obj.get("description").and_then(JsonValue::as_str) {
                        let clean = desc.trim();
                        if !clean.is_empty() {
                            let capped: String = clean.chars().take(160).collect();
                            parts.push(capped);
                        }
                    }
                    visit(prop_schema, depth + 1, parts);
                }
            }
        }
        if let Some(items) = rec.get("items") {
            visit(items, depth + 1, parts);
        }
    }

    let mut parts = Vec::new();
    visit(schema, 0, &mut parts);
    parts.join(" ").chars().take(4000).collect()
}

fn normalize_tool_title(tool: &McpRawTool) -> String {
    if let Some(ref t) = tool.title {
        let trimmed = t.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    tool.annotations
        .as_ref()
        .and_then(|a| a.title.as_deref())
        .map(str::trim)
        .unwrap_or("")
        .to_owned()
}

fn normalize_input_schema(raw: &JsonValue) -> JsonValue {
    if raw.is_object() {
        canonicalize_json_value(raw)
    } else {
        default_object_schema()
    }
}

pub fn compute_mcp_tool_schema_hash(tool: &McpRawTool) -> String {
    let name = tool.name.trim();
    let title = normalize_tool_title(tool);
    let description = tool.description.as_deref().map(str::trim).unwrap_or("");
    let input_schema = normalize_input_schema(&tool.input_schema);
    let output_schema = tool
        .output_schema
        .as_ref()
        .filter(|v| v.is_object())
        .map(canonicalize_json_value)
        .unwrap_or(JsonValue::Null);
    let annotations_val = tool
        .annotations
        .as_ref()
        .and_then(|a| serde_json::to_value(a).ok())
        .map(|v| canonicalize_json_value(&v))
        .unwrap_or_else(|| JsonValue::Object(Map::new()));

    let canonical = canonicalize_json_value(&serde_json::json!({
        "v": "c1.mcp.tool/1",
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": input_schema,
        "outputSchema": output_schema,
        "annotations": annotations_val,
    }));
    let encoded = serde_json::to_string(&canonical).unwrap_or_default();
    sha256_hex(&encoded)
}

pub fn compute_server_catalog_digest(entries: &[(String, String)]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let pairs: Vec<[&str; 2]> = sorted
        .iter()
        .map(|(name, hash)| [name.as_str(), hash.as_str()])
        .collect();
    let payload = canonicalize_json_value(&serde_json::json!({
        "v": "c1.mcp.catalog/1",
        "tools": pairs,
    }));
    let encoded = serde_json::to_string(&payload).unwrap_or_default();
    sha256_hex(&encoded)
}

/// Computes the deterministic catalog digest directly from a list of MCP tools.
pub fn compute_catalog_digest(tools: &[McpRawTool]) -> String {
    let mut deduped: BTreeMap<String, &McpRawTool> = BTreeMap::new();
    for tool in tools {
        let name = tool.name.trim();
        if !name.is_empty() {
            deduped.insert(name.to_owned(), tool);
        }
    }
    let entries: Vec<(String, String)> = deduped
        .into_iter()
        .map(|(name, tool)| (name, compute_mcp_tool_schema_hash(tool)))
        .collect();
    compute_server_catalog_digest(&entries)
}

fn render_catalog_signature(
    name: &str,
    description: &str,
    input_schema: &JsonValue,
    output_schema: Option<&JsonValue>,
) -> String {
    let mut decl = ToolDeclaration::new(name)
        .with_description(description)
        .with_input_schema(input_schema.clone());
    if let Some(out) = output_schema {
        decl = decl.with_output_schema(out.clone());
    }
    let rendered = render_tool_sample(
        &decl,
        &RenderToolOptions {
            input_max_chars: Some(2400),
        },
    );
    let trimmed = rendered.trim();
    if trimmed.is_empty() {
        format!("{name}(args: Record<string, unknown>): Promise<unknown>;")
    } else {
        trimmed.to_owned()
    }
}

struct FtsQueries {
    primary: String,
    fallback: Option<String>,
}

fn build_fts_queries(raw_query: &str) -> Option<FtsQueries> {
    let expanded = split_identifier_tokens(raw_query).to_lowercase();
    let mut unique_tokens = Vec::new();
    let mut seen = BTreeSet::new();
    for token in expanded
        .split(|c: char| !c.is_alphanumeric())
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        if seen.insert(token.to_owned()) {
            unique_tokens.push(token.to_owned());
            if unique_tokens.len() >= 12 {
                break;
            }
        }
    }
    if unique_tokens.is_empty() {
        return None;
    }
    let terms: Vec<String> = unique_tokens.iter().map(|t| format!("\"{t}\"*")).collect();
    let primary = terms.join(" ");
    let fallback = if terms.len() >= 2 {
        Some(terms.join(" OR "))
    } else {
        None
    };
    Some(FtsQueries { primary, fallback })
}

fn row_to_catalog_tool(row: &rusqlite::Row<'_>) -> rusqlite::Result<CatalogToolRecord> {
    let tool_key: String = row.get("tool_key")?;
    let server_id: String = row.get("server_id")?;
    let server_name: String = row.get("server_name")?;
    let tool_name: String = row.get("tool_name")?;
    let title: String = row.get("title")?;
    let description: String = row.get("description")?;
    let input_schema_json: String = row.get("input_schema_json")?;
    let output_schema_json: Option<String> = row.get("output_schema_json")?;
    let annotations_json: String = row.get("annotations_json")?;
    let ts_signature: String = row.get("ts_signature")?;
    let schema_hash: String = row.get("schema_hash")?;
    let read_only_hint: i64 = row.get("read_only_hint")?;
    let destructive_hint: i64 = row.get("destructive_hint")?;
    let idempotent_hint: i64 = row.get("idempotent_hint")?;
    let open_world_hint: i64 = row.get("open_world_hint")?;
    let updated_at_ms_raw: i64 = row.get("updated_at_ms")?;

    let input_schema = serde_json::from_str::<JsonValue>(&input_schema_json)
        .ok()
        .filter(JsonValue::is_object)
        .unwrap_or_else(default_object_schema);

    let output_schema = output_schema_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<JsonValue>(s).ok())
        .filter(JsonValue::is_object);

    let annotations =
        serde_json::from_str::<McpToolAnnotations>(&annotations_json).unwrap_or_default();

    Ok(CatalogToolRecord {
        tool_key,
        server_id,
        server_name,
        tool_name,
        title,
        description,
        input_schema,
        output_schema,
        annotations,
        ts_signature,
        schema_hash,
        read_only_hint: read_only_hint == 1,
        destructive_hint: destructive_hint == 1,
        idempotent_hint: idempotent_hint == 1,
        open_world_hint: open_world_hint == 1,
        updated_at_ms: u64::try_from(updated_at_ms_raw).unwrap_or(0),
    })
}

struct NormalizedCatalogTool {
    tool_key: String,
    name: String,
    title: String,
    description: String,
    input_schema: JsonValue,
    output_schema: Option<JsonValue>,
    annotations: McpToolAnnotations,
    read_only_hint: bool,
    destructive_hint: bool,
    idempotent_hint: bool,
    open_world_hint: bool,
    schema_hash: String,
    ts_signature: String,
}

fn sync_server_tools_on_conn(
    conn: &Connection,
    server_id: &str,
    server_name: &str,
    tools: Vec<McpRawTool>,
) -> Result<ServerCatalogDiff, String> {
    let now_ms = i64::try_from(now_epoch_ms()).unwrap_or(i64::MAX);

    let mut deduped: BTreeMap<String, McpRawTool> = BTreeMap::new();
    for tool in tools {
        let trimmed = tool.name.trim();
        if !trimmed.is_empty() {
            deduped.insert(trimmed.to_owned(), tool);
        }
    }

    let mut normalized = Vec::with_capacity(deduped.len());
    for (name, tool) in deduped {
        let title = normalize_tool_title(&tool);
        let description = tool
            .description
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        let input_schema = normalize_input_schema(&tool.input_schema);
        let output_schema = tool
            .output_schema
            .as_ref()
            .filter(|v| v.is_object())
            .map(canonicalize_json_value);
        let annotations = tool.annotations.clone().unwrap_or_default();
        let read_only_hint = annotations.read_only_hint == Some(true);
        let destructive_hint = annotations.destructive_hint == Some(true);
        let idempotent_hint = annotations.idempotent_hint == Some(true);
        let open_world_hint = annotations.open_world_hint != Some(false);
        let schema_hash = compute_mcp_tool_schema_hash(&tool);
        let ts_signature =
            render_catalog_signature(&name, &description, &input_schema, output_schema.as_ref());
        normalized.push(NormalizedCatalogTool {
            tool_key: make_catalog_tool_key(server_id, &name),
            name,
            title,
            description,
            input_schema,
            output_schema,
            annotations,
            read_only_hint,
            destructive_hint,
            idempotent_hint,
            open_world_hint,
            schema_hash,
            ts_signature,
        });
    }

    let digest_pairs: Vec<(String, String)> = normalized
        .iter()
        .map(|t| (t.name.clone(), t.schema_hash.clone()))
        .collect();
    let catalog_digest = compute_server_catalog_digest(&digest_pairs);

    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|err| format!("Failed beginning MCP catalog transaction: {err}"))?;

    let tx_result: Result<ServerCatalogDiff, String> = (|| {
        let mut prev_by_name = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT tool_name, schema_hash FROM c1_mcp_tools WHERE server_id = ?1")
                .map_err(|err| format!("Failed preparing catalog read: {err}"))?;
            let rows = stmt
                .query_map([server_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|err| format!("Failed querying previous catalog tools: {err}"))?;
            for row in rows {
                let (name, hash) =
                    row.map_err(|err| format!("Failed reading catalog row: {err}"))?;
                prev_by_name.insert(name, hash);
            }
        }

        let previous_catalog_digest = if prev_by_name.is_empty() {
            None
        } else {
            let prev_pairs: Vec<(String, String)> = prev_by_name
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Some(compute_server_catalog_digest(&prev_pairs))
        };

        let next_names: BTreeSet<&str> = normalized.iter().map(|t| t.name.as_str()).collect();
        let mut added_tools = Vec::new();
        let mut modified_tools = Vec::new();
        let mut removed_tools = Vec::new();

        for item in &normalized {
            match prev_by_name.get(&item.name) {
                None => added_tools.push(item.name.clone()),
                Some(prev_hash) if prev_hash != &item.schema_hash => {
                    modified_tools.push(item.name.clone());
                }
                Some(_) => {}
            }
        }
        for prev_name in prev_by_name.keys() {
            if !next_names.contains(prev_name.as_str()) {
                removed_tools.push(prev_name.clone());
            }
        }

        conn.execute(
            "DELETE FROM c1_mcp_tools_fts WHERE tool_key IN (SELECT tool_key FROM c1_mcp_tools WHERE server_id = ?1)",
            [server_id],
        )
        .map_err(|err| format!("Failed clearing FTS rows for {server_id}: {err}"))?;

        conn.execute("DELETE FROM c1_mcp_tools WHERE server_id = ?1", [server_id])
            .map_err(|err| format!("Failed clearing catalog rows for {server_id}: {err}"))?;

        let mut insert_row = conn
            .prepare(
                "INSERT INTO c1_mcp_tools (
					tool_key, server_id, server_name, tool_name, title, description,
					input_schema_json, output_schema_json, annotations_json, ts_signature,
					schema_hash, read_only_hint, destructive_hint, idempotent_hint, open_world_hint, updated_at_ms
				) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            )
            .map_err(|err| format!("Failed preparing catalog insert: {err}"))?;

        let mut insert_fts = conn
            .prepare(
                "INSERT INTO c1_mcp_tools_fts (
					tool_key, server_id, tool_name_tokens, description, param_tokens
				) VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|err| format!("Failed preparing FTS insert: {err}"))?;

        let server_tokens = format!(
            "{} {}",
            split_identifier_tokens(server_id),
            split_identifier_tokens(server_name)
        )
        .trim()
        .to_owned();

        for item in &normalized {
            let input_json =
                serde_json::to_string(&item.input_schema).unwrap_or_else(|_| "{}".to_owned());
            let output_json = item
                .output_schema
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok());
            let annotations_json =
                serde_json::to_string(&item.annotations).unwrap_or_else(|_| "{}".to_owned());

            insert_row
                .execute(rusqlite::params![
                    item.tool_key,
                    server_id,
                    server_name,
                    item.name,
                    item.title,
                    item.description,
                    input_json,
                    output_json,
                    annotations_json,
                    item.ts_signature,
                    item.schema_hash,
                    i64::from(item.read_only_hint),
                    i64::from(item.destructive_hint),
                    i64::from(item.idempotent_hint),
                    i64::from(item.open_world_hint),
                    now_ms,
                ])
                .map_err(|err| format!("Failed inserting catalog tool {}: {err}", item.tool_key))?;

            let name_tokens = if item.title.is_empty() {
                split_identifier_tokens(&item.name)
            } else {
                format!(
                    "{} {}",
                    split_identifier_tokens(&item.name),
                    split_identifier_tokens(&item.title)
                )
            };
            let param_tokens = extract_param_tokens(&item.input_schema);
            insert_fts
                .execute(rusqlite::params![
                    item.tool_key,
                    server_tokens,
                    name_tokens.trim(),
                    item.description,
                    param_tokens,
                ])
                .map_err(|err| format!("Failed inserting FTS row {}: {err}", item.tool_key))?;
        }

        let changed = previous_catalog_digest
            .as_ref()
            .is_some_and(|prev| prev != &catalog_digest);

        Ok(ServerCatalogDiff {
            tool_count: normalized.len(),
            catalog_digest,
            previous_catalog_digest,
            added_tools,
            removed_tools,
            modified_tools,
            changed,
        })
    })();

    match tx_result {
        Ok(diff) => {
            conn.execute_batch("COMMIT")
                .map_err(|err| format!("Failed committing MCP catalog transaction: {err}"))?;
            Ok(diff)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

fn delete_server_tools_on_conn(conn: &Connection, server_id: &str) -> Result<usize, String> {
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|err| format!("Failed beginning delete transaction: {err}"))?;
    let res: Result<usize, String> = (|| {
        conn.execute(
            "DELETE FROM c1_mcp_tools_fts WHERE tool_key IN (SELECT tool_key FROM c1_mcp_tools WHERE server_id = ?1)",
            [server_id],
        )
        .map_err(|err| format!("Failed deleting FTS rows for {server_id}: {err}"))?;
        let deleted = conn
            .execute("DELETE FROM c1_mcp_tools WHERE server_id = ?1", [server_id])
            .map_err(|err| format!("Failed deleting catalog rows for {server_id}: {err}"))?;
        Ok(deleted)
    })();
    match res {
        Ok(count) => {
            conn.execute_batch("COMMIT")
                .map_err(|err| format!("Failed committing delete transaction: {err}"))?;
            Ok(count)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

fn get_tool_on_conn(
    conn: &Connection,
    server_id: &str,
    tool_name: &str,
) -> Result<Option<CatalogToolRecord>, String> {
    let key = make_catalog_tool_key(server_id, tool_name);
    let mut stmt = conn
        .prepare("SELECT * FROM c1_mcp_tools WHERE tool_key = ?1")
        .map_err(|err| format!("Failed preparing get_tool query: {err}"))?;
    let mut rows = stmt
        .query([key])
        .map_err(|err| format!("Failed executing get_tool query: {err}"))?;
    match rows
        .next()
        .map_err(|err| format!("Failed reading get_tool row: {err}"))?
    {
        Some(row) => row_to_catalog_tool(row)
            .map(Some)
            .map_err(|err| format!("Failed decoding catalog row: {err}")),
        None => Ok(None),
    }
}

fn find_tools_by_name_on_conn(
    conn: &Connection,
    tool_name: &str,
    enabled_server_ids: &[String],
    limit: usize,
) -> Result<Vec<CatalogToolRecord>, String> {
    let trimmed = tool_name.trim();
    if trimmed.is_empty() || enabled_server_ids.is_empty() {
        return Ok(Vec::new());
    }
    let clamped = i64::try_from(limit.clamp(1, 25)).unwrap_or(25);
    let placeholders = std::iter::repeat_n("?", enabled_server_ids.len())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT * FROM c1_mcp_tools WHERE tool_name = ? AND server_id IN ({placeholders}) ORDER BY server_id ASC LIMIT ?"
    );
    let mut params = Vec::with_capacity(enabled_server_ids.len() + 2);
    params.push(SqlValue::Text(trimmed.to_owned()));
    for id in enabled_server_ids {
        params.push(SqlValue::Text(id.clone()));
    }
    params.push(SqlValue::Integer(clamped));

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| format!("Failed preparing find_tools_by_name: {err}"))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params), row_to_catalog_tool)
        .map_err(|err| format!("Failed querying tools by name: {err}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|err| format!("Failed reading tool row: {err}"))?);
    }
    Ok(out)
}

fn list_server_tools_on_conn(
    conn: &Connection,
    server_id: &str,
    limit: usize,
) -> Result<Vec<CatalogToolRecord>, String> {
    let clamped = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
    let mut stmt = conn
        .prepare("SELECT * FROM c1_mcp_tools WHERE server_id = ?1 ORDER BY tool_name ASC LIMIT ?2")
        .map_err(|err| format!("Failed preparing list_server_tools: {err}"))?;
    let rows = stmt
        .query_map(rusqlite::params![server_id, clamped], row_to_catalog_tool)
        .map_err(|err| format!("Failed querying server tools: {err}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|err| format!("Failed reading server tool row: {err}"))?);
    }
    Ok(out)
}

fn search_on_conn(
    conn: &Connection,
    query: &str,
    options: &CatalogSearchOptions,
) -> Result<Vec<CatalogToolRecord>, String> {
    let limit = i64::try_from(options.limit.unwrap_or(8).clamp(1, 25)).unwrap_or(8);

    if let Some(ref enabled) = options.enabled_server_ids {
        if enabled.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(ref srv) = options.server_id
            && !enabled.iter().any(|e| e == srv)
        {
            return Ok(Vec::new());
        }
    }

    let trimmed = query.trim();
    let mut filter_clauses: Vec<String> = Vec::new();
    let mut filter_params: Vec<SqlValue> = Vec::new();

    if let Some(ref srv) = options.server_id {
        filter_clauses.push("t.server_id = ?".to_owned());
        filter_params.push(SqlValue::Text(srv.clone()));
    } else if let Some(ref enabled) = options.enabled_server_ids {
        let placeholders = std::iter::repeat_n("?", enabled.len())
            .collect::<Vec<_>>()
            .join(", ");
        filter_clauses.push(format!("t.server_id IN ({placeholders})"));
        for id in enabled {
            filter_params.push(SqlValue::Text(id.clone()));
        }
    }

    if trimmed.is_empty() || trimmed == "*" {
        let where_sql = if filter_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", filter_clauses.join(" AND "))
        };
        let sql = format!(
            "SELECT t.* FROM c1_mcp_tools t {where_sql} ORDER BY t.server_id ASC, t.tool_name ASC LIMIT ?"
        );
        let mut params = filter_params;
        params.push(SqlValue::Integer(limit));
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| format!("Failed preparing browse query: {err}"))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), row_to_catalog_tool)
            .map_err(|err| format!("Failed executing browse query: {err}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| format!("Failed reading browse row: {err}"))?);
        }
        return Ok(out);
    }

    let Some(fts) = build_fts_queries(trimmed) else {
        return Ok(Vec::new());
    };

    let run_fts = |match_expr: &str| -> Result<Vec<CatalogToolRecord>, String> {
        let extra_where = if filter_clauses.is_empty() {
            String::new()
        } else {
            format!("AND {}", filter_clauses.join(" AND "))
        };
        let sql = format!(
            "SELECT t.*
			 FROM c1_mcp_tools_fts f
			 JOIN c1_mcp_tools t ON t.tool_key = f.tool_key
			 WHERE c1_mcp_tools_fts MATCH ? {extra_where}
			 ORDER BY bm25(c1_mcp_tools_fts, 0.0, 2.0, 5.0, 1.5, 0.75), t.server_id ASC, t.tool_name ASC
			 LIMIT ?"
        );
        let mut params = Vec::with_capacity(filter_params.len() + 2);
        params.push(SqlValue::Text(match_expr.to_owned()));
        params.extend(filter_params.iter().cloned());
        params.push(SqlValue::Integer(limit));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| format!("Failed preparing FTS5 query: {err}"))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params), row_to_catalog_tool)
            .map_err(|err| format!("Failed executing FTS5 query: {err}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| format!("Failed reading FTS5 row: {err}"))?);
        }
        Ok(out)
    };

    let mut rows = run_fts(&fts.primary)?;
    if rows.is_empty()
        && let Some(ref fallback) = fts.fallback
    {
        rows = run_fts(fallback)?;
    }
    Ok(rows)
}

// ─── Dedicated Worker-Thread Actor ───────────────────────────────────────────

enum CatalogCmd {
    EnsureSchema {
        reply: oneshot::Sender<Result<(), String>>,
    },
    SyncServerTools {
        server_id: String,
        server_name: String,
        tools: Vec<McpRawTool>,
        reply: oneshot::Sender<Result<ServerCatalogDiff, String>>,
    },
    DeleteServerTools {
        server_id: String,
        reply: oneshot::Sender<Result<usize, String>>,
    },
    GetTool {
        server_id: String,
        tool_name: String,
        reply: oneshot::Sender<Result<Option<CatalogToolRecord>, String>>,
    },
    FindToolsByName {
        tool_name: String,
        enabled_server_ids: Vec<String>,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<CatalogToolRecord>, String>>,
    },
    ListServerTools {
        server_id: String,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<CatalogToolRecord>, String>>,
    },
    Search {
        query: String,
        options: CatalogSearchOptions,
        reply: oneshot::Sender<Result<Vec<CatalogToolRecord>, String>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), String>>,
    },
}

enum CatalogDbTarget {
    File(PathBuf),
    Memory,
}

/// Per-project SQLite FTS5 MCP tool catalog owning a `rusqlite::Connection` on a dedicated
/// background worker thread (`WAL` + `synchronous = FULL`), keeping MCP tool schemas out of
/// static LLM prompt prefixes and detecting schema mutations ("rug pulls") deterministically.
#[derive(Clone)]
pub struct McpCatalogStore {
    cmd_tx: mpsc::UnboundedSender<CatalogCmd>,
}

impl McpCatalogStore {
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self, String> {
        Self::spawn_worker(CatalogDbTarget::File(db_path.into()))
    }

    pub fn in_memory() -> Result<Self, String> {
        Self::spawn_worker(CatalogDbTarget::Memory)
    }

    fn spawn_worker(target: CatalogDbTarget) -> Result<Self, String> {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<CatalogCmd>();
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        std::thread::Builder::new()
            .name("c1-mcp-catalog".to_owned())
            .spawn(move || {
                let open_res: Result<Connection, String> = (|| {
                    let conn = match target {
                        CatalogDbTarget::File(ref path) => {
                            if let Some(parent) = path.parent()
                                && !parent.as_os_str().is_empty()
                            {
                                std::fs::create_dir_all(parent).map_err(|err| {
                                    format!(
                                        "Failed creating parent directory for {:?}: {err}",
                                        path
                                    )
                                })?;
                            }
                            Connection::open(path).map_err(|err| {
                                format!("Failed opening MCP catalog SQLite DB {:?}: {err}", path)
                            })?
                        }
                        CatalogDbTarget::Memory => Connection::open_in_memory().map_err(|err| {
                            format!("Failed opening in-memory MCP catalog DB: {err}")
                        })?,
                    };
                    conn.busy_timeout(Duration::from_millis(5000))
                        .map_err(|err| format!("Failed configuring SQLite busy_timeout: {err}"))?;
                    if matches!(target, CatalogDbTarget::File(_)) {
                        conn.pragma_update(None, "journal_mode", "WAL")
                            .map_err(|err| format!("Failed enabling WAL mode: {err}"))?;
                        conn.pragma_update(None, "synchronous", "FULL")
                            .map_err(|err| format!("Failed setting synchronous=FULL: {err}"))?;
                    }
                    conn.execute_batch(MCP_CATALOG_SCHEMA_SQL)
                        .map_err(|err| format!("Failed initializing MCP catalog schema: {err}"))?;
                    Ok(conn)
                })();

                let conn = match open_res {
                    Ok(c) => {
                        let _ = init_tx.send(Ok(()));
                        c
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };

                while let Some(cmd) = cmd_rx.blocking_recv() {
                    match cmd {
                        CatalogCmd::EnsureSchema { reply } => {
                            let res = conn
                                .execute_batch(MCP_CATALOG_SCHEMA_SQL)
                                .map_err(|err| format!("Failed ensuring catalog schema: {err}"));
                            let _ = reply.send(res);
                        }
                        CatalogCmd::SyncServerTools {
                            server_id,
                            server_name,
                            tools,
                            reply,
                        } => {
                            let res =
                                sync_server_tools_on_conn(&conn, &server_id, &server_name, tools);
                            let _ = reply.send(res);
                        }
                        CatalogCmd::DeleteServerTools { server_id, reply } => {
                            let res = delete_server_tools_on_conn(&conn, &server_id);
                            let _ = reply.send(res);
                        }
                        CatalogCmd::GetTool {
                            server_id,
                            tool_name,
                            reply,
                        } => {
                            let res = get_tool_on_conn(&conn, &server_id, &tool_name);
                            let _ = reply.send(res);
                        }
                        CatalogCmd::FindToolsByName {
                            tool_name,
                            enabled_server_ids,
                            limit,
                            reply,
                        } => {
                            let res = find_tools_by_name_on_conn(
                                &conn,
                                &tool_name,
                                &enabled_server_ids,
                                limit,
                            );
                            let _ = reply.send(res);
                        }
                        CatalogCmd::ListServerTools {
                            server_id,
                            limit,
                            reply,
                        } => {
                            let res = list_server_tools_on_conn(&conn, &server_id, limit);
                            let _ = reply.send(res);
                        }
                        CatalogCmd::Search {
                            query,
                            options,
                            reply,
                        } => {
                            let res = search_on_conn(&conn, &query, &options);
                            let _ = reply.send(res);
                        }
                        CatalogCmd::Close { reply } => {
                            let close_res = conn
                                .close()
                                .map_err(|(_, err)| format!("Failed closing catalog DB: {err}"));
                            let _ = reply.send(close_res);
                            return;
                        }
                    }
                }
            })
            .map_err(|err| format!("Failed spawning MCP catalog worker thread: {err}"))?;

        init_rx
            .recv()
            .map_err(|_| "MCP catalog worker thread exited during initialization".to_owned())??;

        Ok(Self { cmd_tx })
    }

    pub async fn ensure_schema(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(CatalogCmd::EnsureSchema { reply: tx })
            .map_err(|_| "McpCatalogStore worker closed".to_owned())?;
        rx.await
            .map_err(|_| "McpCatalogStore worker dropped reply".to_owned())?
    }

    pub async fn sync_server_tools(
        &self,
        server_id: &str,
        server_name: &str,
        tools: Vec<McpRawTool>,
    ) -> Result<ServerCatalogDiff, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(CatalogCmd::SyncServerTools {
                server_id: server_id.to_owned(),
                server_name: server_name.to_owned(),
                tools,
                reply: tx,
            })
            .map_err(|_| "McpCatalogStore worker closed".to_owned())?;
        rx.await
            .map_err(|_| "McpCatalogStore worker dropped reply".to_owned())?
    }

    pub async fn replace_server_tools(
        &self,
        server_id: &str,
        server_name: &str,
        tools: Vec<McpRawTool>,
    ) -> Result<ServerCatalogDiff, String> {
        self.sync_server_tools(server_id, server_name, tools).await
    }

    pub async fn delete_server_tools(&self, server_id: &str) -> Result<usize, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(CatalogCmd::DeleteServerTools {
                server_id: server_id.to_owned(),
                reply: tx,
            })
            .map_err(|_| "McpCatalogStore worker closed".to_owned())?;
        rx.await
            .map_err(|_| "McpCatalogStore worker dropped reply".to_owned())?
    }

    pub async fn get_tool(
        &self,
        server_id: &str,
        tool_name: &str,
    ) -> Result<Option<CatalogToolRecord>, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(CatalogCmd::GetTool {
                server_id: server_id.to_owned(),
                tool_name: tool_name.to_owned(),
                reply: tx,
            })
            .map_err(|_| "McpCatalogStore worker closed".to_owned())?;
        rx.await
            .map_err(|_| "McpCatalogStore worker dropped reply".to_owned())?
    }

    pub async fn find_tools_by_name(
        &self,
        tool_name: &str,
        enabled_server_ids: &[String],
        limit: usize,
    ) -> Result<Vec<CatalogToolRecord>, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(CatalogCmd::FindToolsByName {
                tool_name: tool_name.to_owned(),
                enabled_server_ids: enabled_server_ids.to_vec(),
                limit,
                reply: tx,
            })
            .map_err(|_| "McpCatalogStore worker closed".to_owned())?;
        rx.await
            .map_err(|_| "McpCatalogStore worker dropped reply".to_owned())?
    }

    pub async fn list_server_tools(
        &self,
        server_id: &str,
        limit: usize,
    ) -> Result<Vec<CatalogToolRecord>, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(CatalogCmd::ListServerTools {
                server_id: server_id.to_owned(),
                limit,
                reply: tx,
            })
            .map_err(|_| "McpCatalogStore worker closed".to_owned())?;
        rx.await
            .map_err(|_| "McpCatalogStore worker dropped reply".to_owned())?
    }

    pub async fn search(
        &self,
        query: &str,
        options: CatalogSearchOptions,
    ) -> Result<Vec<CatalogToolRecord>, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(CatalogCmd::Search {
                query: query.to_owned(),
                options,
                reply: tx,
            })
            .map_err(|_| "McpCatalogStore worker closed".to_owned())?;
        rx.await
            .map_err(|_| "McpCatalogStore worker dropped reply".to_owned())?
    }

    /// 4-parameter FTS5 BM25 catalog search (`query`, `server_id`, `include_schema`, `limit`)
    /// with fallback for empty/`*` browse queries, omitting parameter schemas when `include_schema == false`.
    pub async fn search_tools(
        &self,
        query: &str,
        server_id: Option<&str>,
        include_schema: bool,
        limit: usize,
    ) -> Result<Vec<CatalogToolSearchHit>, String> {
        let records = self
            .search(
                query,
                CatalogSearchOptions {
                    server_id: server_id
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty()),
                    enabled_server_ids: None,
                    limit: Some(limit),
                },
            )
            .await?;
        Ok(records
            .into_iter()
            .map(|r| r.into_search_hit(include_schema))
            .collect())
    }

    pub async fn close(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(CatalogCmd::Close { reply: tx }).is_err() {
            return Ok(());
        }
        rx.await.unwrap_or(Ok(()))
    }
}
