pub type ConversationId = i64;
pub type EntryId = i64;
pub type TaskId = i64;
pub type SubmissionId = i64;
pub type DocumentId = i64;
pub type Seq = i64;

/// The root conversation always uses this reserved ID (`1`).
pub const ROOT_CONVERSATION_ID: ConversationId = 1;

/// Maximum IEEE-754 / JavaScript safe integer (`2^53 - 1`), matching `@earendil-works/pi-durable`.
pub const MAX_SAFE_ID: i64 = 9_007_199_254_740_991;

/// Apply an ID brand at a numeric allocation or decoding boundary.
#[inline]
pub const fn id_from_number(value: i64) -> i64 {
    value
}

/// Apply the commit-sequence brand at a storage boundary.
#[inline]
pub const fn seq_from_number(value: i64) -> Seq {
    value
}

/// Checks whether `value` lies within JavaScript's `Number.isSafeInteger` range.
#[inline]
pub const fn is_safe_integer(value: i64) -> bool {
    value >= -MAX_SAFE_ID && value <= MAX_SAFE_ID
}

/// Checks whether `value` is a positive safe record ID (`1..=MAX_SAFE_ID`).
#[inline]
pub const fn is_valid_id(value: i64) -> bool {
    value >= 1 && value <= MAX_SAFE_ID
}

/// Checks whether `value` is a positive safe commit sequence (`1..=MAX_SAFE_ID`).
#[inline]
pub const fn is_valid_seq(value: Seq) -> bool {
    value >= 1 && value <= MAX_SAFE_ID
}
