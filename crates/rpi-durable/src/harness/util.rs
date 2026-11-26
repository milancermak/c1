use std::future::Future;

use crate::types::{Cursor, Page};

pub const DEFAULT_SCAN_LIMIT: usize = 256;

/// Collects every item across paginated scans.
pub async fn scan_all<T, E, F, Fut>(mut page_fn: F) -> Result<Vec<T>, E>
where
    F: FnMut(usize, Option<Cursor>) -> Fut,
    Fut: Future<Output = Result<Page<T>, E>>,
{
    let mut out = Vec::new();
    let mut cursor: Option<Cursor> = None;
    loop {
        let page = page_fn(DEFAULT_SCAN_LIMIT, cursor).await?;
        out.extend(page.items);
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(out)
}
