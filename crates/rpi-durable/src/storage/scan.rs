use rpi_foundation::JsonValue;

use crate::errors::StorageError;
use crate::ids::is_safe_integer;
use crate::types::{Cursor, Page, ScanOrder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanStart {
    pub order: ScanOrder,
    pub after: Option<i64>,
}

/// Resolves a scan's order and continuation position (`@earendil-works/pi-durable/storage/scan`).
pub fn scan_start(
    requested: Option<ScanOrder>,
    cursor: Option<&Cursor>,
    fallback: ScanOrder,
) -> Result<ScanStart, StorageError> {
    let Some(cursor) = cursor else {
        return Ok(ScanStart {
            order: requested.unwrap_or(fallback),
            after: None,
        });
    };

    let after = cursor
        .get("after")
        .and_then(JsonValue::as_i64)
        .filter(|&v| is_safe_integer(v))
        .ok_or_else(|| StorageError::Request("Invalid storage cursor".to_owned()))?;

    let stored = match cursor.get("order") {
        None => None,
        Some(JsonValue::String(s)) if s == "ascending" => Some(ScanOrder::Ascending),
        Some(JsonValue::String(s)) if s == "descending" => Some(ScanOrder::Descending),
        Some(_) => return Err(StorageError::Request("Invalid storage cursor".to_owned())),
    };

    let order = stored.unwrap_or(fallback);
    if let Some(req) = requested
        && req != order
    {
        return Err(StorageError::Request(format!(
            "The cursor continues a {} scan; the query asks for {}",
            order.as_str(),
            req.as_str()
        )));
    }

    Ok(ScanStart {
        order,
        after: Some(after),
    })
}

/// Extracts `after` from a document scan cursor (`scanDocuments` is always ascending).
pub fn cursor_id(cursor: Option<&Cursor>) -> Result<Option<i64>, StorageError> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    let Some(raw_after) = cursor.get("after") else {
        return Ok(None);
    };
    let after = raw_after
        .as_i64()
        .filter(|&v| is_safe_integer(v))
        .ok_or_else(|| StorageError::Request("Invalid storage cursor".to_owned()))?;
    Ok(Some(after))
}

/// Builds the continuation cursor for a scan whose last returned item has `id`.
pub fn next_cursor(id: i64, order: ScanOrder) -> Cursor {
    let mut map = Cursor::new();
    map.insert("after".to_owned(), JsonValue::from(id));
    map.insert(
        "order".to_owned(),
        JsonValue::String(order.as_str().to_owned()),
    );
    map
}

/// Slices at most `limit` items from `values` (collected up to `limit + 1`) and attaches `next` if truncated.
pub fn paginate<T>(
    mut values: Vec<T>,
    limit: usize,
    order: ScanOrder,
    id_of: impl Fn(&T) -> i64,
) -> Page<T> {
    if values.len() <= limit {
        return Page {
            items: values,
            next: None,
        };
    }
    values.truncate(limit);
    let next = values.last().map(|last| next_cursor(id_of(last), order));
    Page {
        items: values,
        next,
    }
}
