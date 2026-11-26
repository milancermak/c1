use rpi_foundation::JsonValue;
use rusqlite::types::Value as SqlValue;

use crate::errors::StorageError;

const LARGE_ROW_CHARACTERS: usize = 8 * 1024;
const MAX_PARAMETERS: usize = 100;
const MAX_ARRAY_CHARACTERS: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub enum SqlCell {
    Null,
    Int(i64),
    Text(String),
}

impl SqlCell {
    fn to_json_value(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Int(n) => JsonValue::from(*n),
            Self::Text(s) => JsonValue::String(s.clone()),
        }
    }

    fn to_rusqlite_value(&self) -> SqlValue {
        match self {
            Self::Null => SqlValue::Null,
            Self::Int(n) => SqlValue::Integer(*n),
            Self::Text(s) => SqlValue::Text(s.clone()),
        }
    }
}

fn json_arrays(parts: Vec<String>) -> Vec<String> {
    let mut arrays = Vec::new();
    let mut chunk: Vec<String> = Vec::new();
    let mut length = 2usize;
    for part in parts {
        if !chunk.is_empty() && length + 1 + part.len() > MAX_ARRAY_CHARACTERS {
            arrays.push(format!("[{}]", chunk.join(",")));
            chunk.clear();
            length = 2;
        }
        length += usize::from(!chunk.is_empty()) + part.len();
        chunk.push(part);
    }
    if !chunk.is_empty() {
        arrays.push(format!("[{}]", chunk.join(",")));
    }
    arrays
}

/// Reads rows matching a `json_each(?1)` array of `i64` IDs in bounded chunks.
pub fn read_rows_i64<T>(
    conn: &rusqlite::Connection,
    sql: &str,
    ids: &[i64],
    mut map_row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StorageError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<String> = ids.iter().map(ToString::to_string).collect();
    let mut out = Vec::new();
    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    for array in json_arrays(parts) {
        let rows = stmt
            .query_map([array], &mut map_row)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        for row in rows {
            out.push(row.map_err(|e| StorageError::Backend(e.to_string()))?);
        }
    }
    Ok(out)
}

/// Reads rows matching a `json_each(?1)` array of JSON-encoded items.
pub fn read_rows_json<T>(
    conn: &rusqlite::Connection,
    sql: &str,
    values: &[JsonValue],
    mut map_row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StorageError> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::with_capacity(values.len());
    for v in values {
        parts.push(serde_json::to_string(v).map_err(|e| StorageError::Backend(e.to_string()))?);
    }
    let mut out = Vec::new();
    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    for array in json_arrays(parts) {
        let rows = stmt
            .query_map([array], &mut map_row)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        for row in rows {
            out.push(row.map_err(|e| StorageError::Backend(e.to_string()))?);
        }
    }
    Ok(out)
}

/// Executes a bulk statement (e.g. `DELETE ... WHERE id IN (SELECT value FROM json_each(?1))`) over `ids`.
pub fn run_for_each_i64(
    conn: &rusqlite::Connection,
    sql: &str,
    ids: &[i64],
) -> Result<(), StorageError> {
    if ids.is_empty() {
        return Ok(());
    }
    let parts: Vec<String> = ids.iter().map(ToString::to_string).collect();
    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    for array in json_arrays(parts) {
        stmt.execute([array])
            .map_err(|e| StorageError::Backend(e.to_string()))?;
    }
    Ok(())
}

/// Inserts `rows` into `table` with optional upsert `conflict` clause, using `json_each` for compact rows
/// and power-of-two multi-row bound statements for rows exceeding `LARGE_ROW_CHARACTERS` (`@earendil-works/pi-durable/storage/sqlite/statements`).
pub fn insert_rows(
    conn: &rusqlite::Connection,
    table: &str,
    columns: &[&str],
    rows: Vec<Vec<SqlCell>>,
    conflict: &str,
) -> Result<(), StorageError> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut small: Vec<String> = Vec::new();
    let mut large: Vec<Vec<SqlCell>> = Vec::new();
    for row in rows {
        let mut text_bytes = 0usize;
        for cell in &row {
            if let SqlCell::Text(s) = cell {
                text_bytes += s.len();
            }
        }
        if text_bytes > LARGE_ROW_CHARACTERS {
            large.push(row);
        } else {
            let json_row = JsonValue::Array(row.iter().map(SqlCell::to_json_value).collect());
            small.push(
                serde_json::to_string(&json_row)
                    .map_err(|e| StorageError::Backend(e.to_string()))?,
            );
        }
    }

    let names = columns.join(", ");
    if !small.is_empty() {
        let cells: Vec<String> = (0..columns.len())
            .map(|idx| format!("json_extract(item.value, '$[{idx}]')"))
            .collect();
        let sql = format!(
            "INSERT INTO {table} ({names}) SELECT {} FROM json_each(?1) AS item WHERE true {conflict}",
            cells.join(", ")
        );
        let mut stmt = conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        for array in json_arrays(small) {
            stmt.execute([array])
                .map_err(|e| StorageError::Backend(e.to_string()))?;
        }
    }

    if !large.is_empty() {
        insert_bound(
            conn,
            &format!("INSERT INTO {table} ({names}) VALUES"),
            columns.len(),
            &large,
            conflict,
        )?;
    }

    Ok(())
}

fn insert_bound(
    conn: &rusqlite::Connection,
    head: &str,
    width: usize,
    rows: &[Vec<SqlCell>],
    conflict: &str,
) -> Result<(), StorageError> {
    let row_placeholders = format!("({})", vec!["?"; width].join(", "));
    let mut size = 1usize;
    while size * 2 * width <= MAX_PARAMETERS {
        size *= 2;
    }
    let mut start = 0usize;
    while start < rows.len() {
        while size > rows.len() - start {
            size /= 2;
        }
        let chunk = &rows[start..start + size];
        let values_clause = vec![row_placeholders.as_str(); size].join(", ");
        let sql = format!("{head} {values_clause} {conflict}");
        let mut params = Vec::with_capacity(size * width);
        for row in chunk {
            for cell in row {
                params.push(cell.to_rusqlite_value());
            }
        }
        let mut stmt = conn
            .prepare_cached(&sql)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        stmt.execute(rusqlite::params_from_iter(params))
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        start += size;
    }
    Ok(())
}
