use std::marker::PhantomData;

use rpi_foundation::JsonValue;

use crate::types::EntryRecord;

/// Typed entry kind token with narrowing check (`@earendil-works/pi-durable/entries`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryToken<D = JsonValue> {
    pub kind: &'static str,
    _marker: PhantomData<fn() -> D>,
}

impl<D> EntryToken<D> {
    pub const fn new(kind: &'static str) -> Self {
        Self {
            kind,
            _marker: PhantomData,
        }
    }

    pub fn matches(&self, entry: Option<&EntryRecord>) -> bool {
        entry.is_some_and(|e| e.kind == self.kind)
    }
}

/// Define a runtime entry token from a non-empty string.
pub fn define_entry(kind: &str) -> Result<String, String> {
    if kind.is_empty() {
        return Err("Entry kind must be a non-empty string".to_owned());
    }
    Ok(kind.to_owned())
}

pub const USER_ENTRY: EntryToken<()> = EntryToken::new("pi.user");
pub const ASSISTANT_ENTRY: EntryToken<()> = EntryToken::new("pi.assistant");
pub const SYSTEM_ENTRY: EntryToken<()> = EntryToken::new("pi.system");
pub const TOOL_RESULT_ENTRY: EntryToken<JsonValue> = EntryToken::new("pi.tool-result");
pub const RESET_ENTRY: EntryToken<()> = EntryToken::new("pi.reset");
pub const COMPACTION_ENTRY: EntryToken<()> = EntryToken::new("pi.compaction");
