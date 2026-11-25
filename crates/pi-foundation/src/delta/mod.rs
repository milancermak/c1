pub mod apply;
pub mod diff;
pub mod pending;

use std::fmt;

pub use apply::{apply_delta, apply_delta_batches, apply_delta_in_place};
pub use diff::{MAX_DELTA_OPERATIONS, diff_revisions};
pub use pending::{MAX_PENDING_OPS, PendingBatch, PendingOps};
use serde::de::{SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::json::JsonValue;

pub const RESERVED_SEGMENTS: &[&str] = &["__proto__", "constructor", "prototype"];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

impl From<&str> for PathSegment {
    fn from(value: &str) -> Self {
        Self::Key(value.to_owned())
    }
}

impl From<String> for PathSegment {
    fn from(value: String) -> Self {
        Self::Key(value)
    }
}

impl From<usize> for PathSegment {
    fn from(value: usize) -> Self {
        Self::Index(value)
    }
}

impl Serialize for PathSegment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Key(k) => serializer.serialize_str(k),
            Self::Index(i) => serializer.serialize_u64(*i as u64),
        }
    }
}

impl<'de> Deserialize<'de> for PathSegment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = JsonValue::deserialize(deserializer)?;
        match value {
            JsonValue::String(s) => Ok(Self::Key(s)),
            JsonValue::Number(n) => {
                if let Some(u) = n.as_u64()
                    && let Ok(idx) = usize::try_from(u)
                {
                    return Ok(Self::Index(idx));
                }
                Err(serde::de::Error::custom(
                    "path segment number must be a non-negative integer",
                ))
            }
            _ => Err(serde::de::Error::custom(
                "path segment must be a string or non-negative integer",
            )),
        }
    }
}

pub type DeltaPath = Vec<PathSegment>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaError {
    UnsafePathSegment(String),
    InvalidOp(String),
    UnresolvablePath(DeltaPath),
    UnknownPathRef(usize),
}

impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafePathSegment(seg) => write!(f, "unsafe path segment: {seg}"),
            Self::InvalidOp(msg) => write!(f, "invalid delta op: {msg}"),
            Self::UnresolvablePath(path) => write!(f, "unresolvable path: {path:?}"),
            Self::UnknownPathRef(id) => write!(f, "unresolvable wire path id: {id}"),
        }
    }
}

impl std::error::Error for DeltaError {}

pub fn is_reserved_segment(segment: &str) -> bool {
    RESERVED_SEGMENTS.contains(&segment)
}

pub fn validate_safe_path(path: &[PathSegment]) -> Result<(), DeltaError> {
    for seg in path {
        if let PathSegment::Key(key) = seg
            && is_reserved_segment(key)
        {
            return Err(DeltaError::UnsafePathSegment(key.clone()));
        }
    }
    Ok(())
}

/// Decoded Chord delta operation (`r`, `s`, `d`, `a`, `t`, `p`, `m`).
/// Serializes and deserializes identically to `@earendil-works/chord/delta` JSON tuples.
#[derive(Debug, Clone, PartialEq)]
pub enum DeltaOp {
    Replace(JsonValue),
    Set {
        path: DeltaPath,
        value: JsonValue,
    },
    Delete {
        path: DeltaPath,
    },
    Append {
        path: DeltaPath,
        text: String,
    },
    Truncate {
        path: DeltaPath,
        drop_utf16_units: usize,
    },
    Splice {
        path: DeltaPath,
        index: usize,
        remove: usize,
        items: Vec<JsonValue>,
    },
    Permute {
        path: DeltaPath,
        order: Vec<usize>,
    },
}

impl DeltaOp {
    pub fn validate(&self) -> Result<(), DeltaError> {
        match self {
            Self::Replace(_) => Ok(()),
            Self::Set { path, .. }
            | Self::Delete { path }
            | Self::Append { path, .. }
            | Self::Truncate { path, .. } => {
                if path.is_empty() {
                    return Err(DeltaError::InvalidOp("path is empty".to_owned()));
                }
                validate_safe_path(path)
            }
            Self::Splice { path, .. } => validate_safe_path(path),
            Self::Permute { path, order } => {
                validate_safe_path(path)?;
                validate_permutation(order)
            }
        }
    }
}

pub fn validate_permutation(order: &[usize]) -> Result<(), DeltaError> {
    let mut seen = vec![false; order.len()];
    for &idx in order {
        let Some(slot) = seen.get_mut(idx) else {
            return Err(DeltaError::InvalidOp(
                "m permutation index out of bounds".to_owned(),
            ));
        };
        if *slot {
            return Err(DeltaError::InvalidOp(
                "m permutation is not a bijection".to_owned(),
            ));
        }
        *slot = true;
    }
    Ok(())
}

pub fn is_base_batch(ops: &[DeltaOp]) -> bool {
    matches!(ops.first(), Some(DeltaOp::Replace(_)))
}

impl Serialize for DeltaOp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Replace(val) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("r")?;
                seq.serialize_element(val)?;
                seq.end()
            }
            Self::Set { path, value } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("s")?;
                seq.serialize_element(path)?;
                seq.serialize_element(value)?;
                seq.end()
            }
            Self::Delete { path } => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("d")?;
                seq.serialize_element(path)?;
                seq.end()
            }
            Self::Append { path, text } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("a")?;
                seq.serialize_element(path)?;
                seq.serialize_element(text)?;
                seq.end()
            }
            Self::Truncate {
                path,
                drop_utf16_units,
            } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("t")?;
                seq.serialize_element(path)?;
                seq.serialize_element(drop_utf16_units)?;
                seq.end()
            }
            Self::Splice {
                path,
                index,
                remove,
                items,
            } => {
                let mut seq = serializer.serialize_seq(Some(5))?;
                seq.serialize_element("p")?;
                seq.serialize_element(path)?;
                seq.serialize_element(index)?;
                seq.serialize_element(remove)?;
                seq.serialize_element(items)?;
                seq.end()
            }
            Self::Permute { path, order } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("m")?;
                seq.serialize_element(path)?;
                seq.serialize_element(order)?;
                seq.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for DeltaOp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DeltaOpVisitor;
        impl<'de> Visitor<'de> for DeltaOpVisitor {
            type Value = DeltaOp;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Chord delta tuple array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let verb: String = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("empty delta tuple"))?;
                let op = match verb.as_str() {
                    "r" => {
                        let val: JsonValue = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("r missing value"))?;
                        DeltaOp::Replace(val)
                    }
                    "s" => {
                        let path: DeltaPath = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("s missing path"))?;
                        let value: JsonValue = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("s missing value"))?;
                        DeltaOp::Set { path, value }
                    }
                    "d" => {
                        let path: DeltaPath = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("d missing path"))?;
                        DeltaOp::Delete { path }
                    }
                    "a" => {
                        let path: DeltaPath = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("a missing path"))?;
                        let text: String = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("a missing text"))?;
                        DeltaOp::Append { path, text }
                    }
                    "t" => {
                        let path: DeltaPath = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("t missing path"))?;
                        let drop_utf16_units: usize = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("t missing count"))?;
                        DeltaOp::Truncate {
                            path,
                            drop_utf16_units,
                        }
                    }
                    "p" => {
                        let path: DeltaPath = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("p missing path"))?;
                        let index: usize = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("p missing index"))?;
                        let remove: usize = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("p missing remove"))?;
                        let items: Vec<JsonValue> = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("p missing items"))?;
                        DeltaOp::Splice {
                            path,
                            index,
                            remove,
                            items,
                        }
                    }
                    "m" => {
                        let path: DeltaPath = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("m missing path"))?;
                        let order: Vec<usize> = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::custom("m missing permutation"))?;
                        DeltaOp::Permute { path, order }
                    }
                    other => {
                        return Err(serde::de::Error::custom(format!(
                            "unknown delta op verb: {other}"
                        )));
                    }
                };
                if seq.next_element::<JsonValue>()?.is_some() {
                    return Err(serde::de::Error::custom("extra elements in delta tuple"));
                }
                op.validate().map_err(serde::de::Error::custom)?;
                Ok(op)
            }
        }
        deserializer.deserialize_seq(DeltaOpVisitor)
    }
}

/// Longest suffix of `a` (in UTF-16 code units, matching JS `String`) that is a prefix of `b`.
/// Returns the shared length in UTF-16 code units (`0` if none).
pub fn overlap(a: &str, b: &str, scan_utf16: usize) -> usize {
    if a.is_empty() || b.is_empty() || scan_utf16 == 0 {
        return 0;
    }
    let a_u16: Vec<u16> = a.encode_utf16().collect();
    let b_u16: Vec<u16> = b.encode_utf16().collect();
    let tail = if a_u16.len() > scan_utf16 {
        &a_u16[a_u16.len() - scan_utf16..]
    } else {
        &a_u16[..]
    };

    let probe = 64usize.min(b_u16.len());
    let max_candidates = 8usize;
    for h in [probe, 1] {
        let head = &b_u16[..h];
        let mut tried = 0usize;
        let mut start = 0usize;
        while start + h <= tail.len() {
            let Some(rel) = tail[start..].windows(h).position(|w| w == head) else {
                break;
            };
            let k = start + rel;
            tried += 1;
            if tried > max_candidates {
                break;
            }
            let n = tail.len() - k;
            if n <= b_u16.len() && tail[k..] == b_u16[..n] {
                return n;
            }
            start = k + 1;
        }
        if h == 1 {
            break;
        }
    }
    0
}

pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

pub(crate) fn slice_after_utf16(s: &str, skip_u16: usize) -> String {
    if skip_u16 == 0 {
        return s.to_owned();
    }
    let units: Vec<u16> = s.encode_utf16().skip(skip_u16).collect();
    String::from_utf16_lossy(&units)
}

/// Wire delta encoder: interns paths on second use (`["#", id, path]`) and omits repeated intra-batch paths.
#[derive(Debug, Default)]
pub struct DeltaEncoder {
    seen: std::collections::HashSet<DeltaPath>,
    ids: std::collections::HashMap<DeltaPath, usize>,
    next_id: usize,
}

impl DeltaEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn encode(&mut self, ops: &[DeltaOp]) -> Vec<JsonValue> {
        let mut previous: Option<&DeltaPath> = None;
        let mut out = Vec::with_capacity(ops.len());
        for op in ops {
            if let DeltaOp::Replace(val) = op {
                out.push(serde_json::json!(["r", val]));
                self.seen.clear();
                self.ids.clear();
                self.next_id = 0;
                previous = None;
                continue;
            }
            let path = match op {
                DeltaOp::Set { path, .. }
                | DeltaOp::Delete { path }
                | DeltaOp::Append { path, .. }
                | DeltaOp::Truncate { path, .. }
                | DeltaOp::Splice { path, .. }
                | DeltaOp::Permute { path, .. } => path,
                DeltaOp::Replace(_) => continue,
            };

            if previous == Some(path) {
                match op {
                    DeltaOp::Set { value, .. } => out.push(serde_json::json!(["s", value])),
                    DeltaOp::Delete { .. } => out.push(serde_json::json!(["d"])),
                    DeltaOp::Append { text, .. } => out.push(serde_json::json!(["a", text])),
                    DeltaOp::Truncate {
                        drop_utf16_units, ..
                    } => out.push(serde_json::json!(["t", drop_utf16_units])),
                    DeltaOp::Splice {
                        index,
                        remove,
                        items,
                        ..
                    } => out.push(serde_json::json!(["p", index, remove, items])),
                    DeltaOp::Permute { order, .. } => out.push(serde_json::json!(["m", order])),
                    DeltaOp::Replace(_) => {}
                }
                continue;
            }

            let ref_json = if let Some(&id) = self.ids.get(path) {
                serde_json::json!(id)
            } else if self.seen.contains(path) {
                let id = self.next_id;
                self.next_id += 1;
                self.ids.insert(path.clone(), id);
                out.push(serde_json::json!(["#", id, path]));
                serde_json::json!(id)
            } else {
                self.seen.insert(path.clone());
                serde_json::to_value(path).unwrap_or(JsonValue::Array(Vec::new()))
            };

            match op {
                DeltaOp::Set { value, .. } => out.push(serde_json::json!(["s", ref_json, value])),
                DeltaOp::Delete { .. } => out.push(serde_json::json!(["d", ref_json])),
                DeltaOp::Append { text, .. } => out.push(serde_json::json!(["a", ref_json, text])),
                DeltaOp::Truncate {
                    drop_utf16_units, ..
                } => out.push(serde_json::json!(["t", ref_json, drop_utf16_units])),
                DeltaOp::Splice {
                    index,
                    remove,
                    items,
                    ..
                } => out.push(serde_json::json!(["p", ref_json, index, remove, items])),
                DeltaOp::Permute { order, .. } => out.push(serde_json::json!(["m", ref_json, order])),
                DeltaOp::Replace(_) => {}
            }
            previous = Some(path);
        }
        out
    }
}

/// Matching wire delta decoder for `DeltaEncoder`.
#[derive(Debug, Default)]
pub struct DeltaDecoder {
    paths: std::collections::HashMap<usize, DeltaPath>,
}

impl DeltaDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn decode(&mut self, wire: &[JsonValue]) -> Result<Vec<DeltaOp>, DeltaError> {
        let mut previous: Option<DeltaPath> = None;
        let mut out = Vec::with_capacity(wire.len());
        for raw in wire {
            let Some(arr) = raw.as_array() else {
                return Err(DeltaError::InvalidOp("wire op is not an array".to_owned()));
            };
            let Some(verb) = arr.first().and_then(JsonValue::as_str) else {
                return Err(DeltaError::InvalidOp("wire op missing verb".to_owned()));
            };
            if verb == "#" {
                if arr.len() != 3 {
                    return Err(DeltaError::InvalidOp("# arity".to_owned()));
                }
                let id = parse_usize(&arr[1], "# id")?;
                let path: DeltaPath = serde_json::from_value(arr[2].clone())
                    .map_err(|e| DeltaError::InvalidOp(e.to_string()))?;
                validate_safe_path(&path)?;
                self.paths.insert(id, path);
                continue;
            }
            if verb == "r" {
                if arr.len() != 2 {
                    return Err(DeltaError::InvalidOp("r arity".to_owned()));
                }
                out.push(DeltaOp::Replace(arr[1].clone()));
                self.paths.clear();
                previous = None;
                continue;
            }

            let short = (verb == "d" && arr.len() == 1)
                || (verb != "d" && verb != "p" && arr.len() == 2)
                || (verb == "p" && arr.len() == 4);

            let path = if short {
                previous
                    .clone()
                    .ok_or_else(|| DeltaError::UnresolvablePath(Vec::new()))?
            } else {
                let ref_val = arr
                    .get(1)
                    .ok_or_else(|| DeltaError::InvalidOp("missing path ref".to_owned()))?;
                let resolved = if let Some(id_u64) = ref_val.as_u64() {
                    let id = usize::try_from(id_u64)
                        .map_err(|_| DeltaError::InvalidOp("bad path id".to_owned()))?;
                    self.paths
                        .get(&id)
                        .cloned()
                        .ok_or(DeltaError::UnknownPathRef(id))?
                } else if ref_val.is_array() {
                    let inline: DeltaPath = serde_json::from_value(ref_val.clone())
                        .map_err(|e| DeltaError::InvalidOp(e.to_string()))?;
                    validate_safe_path(&inline)?;
                    inline
                } else {
                    return Err(DeltaError::InvalidOp("path is not an array or id".to_owned()));
                };
                previous = Some(resolved.clone());
                resolved
            };

            let arg_offset = if short { 1 } else { 2 };
            let decoded = match verb {
                "s" => {
                    let val = arr
                        .get(arg_offset)
                        .ok_or_else(|| DeltaError::InvalidOp("s arity".to_owned()))?
                        .clone();
                    DeltaOp::Set { path, value: val }
                }
                "d" => {
                    if arr.len() != arg_offset {
                        return Err(DeltaError::InvalidOp("d arity".to_owned()));
                    }
                    DeltaOp::Delete { path }
                }
                "a" => {
                    let text = arr
                        .get(arg_offset)
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| DeltaError::InvalidOp("a value".to_owned()))?
                        .to_owned();
                    DeltaOp::Append { path, text }
                }
                "t" => {
                    let count = parse_usize(
                        arr.get(arg_offset)
                            .ok_or_else(|| DeltaError::InvalidOp("t arity".to_owned()))?,
                        "t count",
                    )?;
                    DeltaOp::Truncate {
                        path,
                        drop_utf16_units: count,
                    }
                }
                "p" => {
                    if arr.len() != arg_offset + 3 {
                        return Err(DeltaError::InvalidOp("p arity".to_owned()));
                    }
                    let index = parse_usize(&arr[arg_offset], "p index")?;
                    let remove = parse_usize(&arr[arg_offset + 1], "p remove")?;
                    let items = arr[arg_offset + 2]
                        .as_array()
                        .ok_or_else(|| DeltaError::InvalidOp("p items".to_owned()))?
                        .clone();
                    DeltaOp::Splice {
                        path,
                        index,
                        remove,
                        items,
                    }
                }
                "m" => {
                    let raw_order = arr
                        .get(arg_offset)
                        .and_then(JsonValue::as_array)
                        .ok_or_else(|| DeltaError::InvalidOp("m permutation".to_owned()))?;
                    let mut order = Vec::with_capacity(raw_order.len());
                    for item in raw_order {
                        order.push(parse_usize(item, "m index")?);
                    }
                    DeltaOp::Permute { path, order }
                }
                other => return Err(DeltaError::InvalidOp(format!("unknown op verb: {other}"))),
            };
            decoded.validate()?;
            out.push(decoded);
        }
        Ok(out)
    }
}

fn parse_usize(value: &JsonValue, label: &str) -> Result<usize, DeltaError> {
    let Some(u) = value.as_u64() else {
        return Err(DeltaError::InvalidOp(label.to_owned()));
    };
    usize::try_from(u).map_err(|_| DeltaError::InvalidOp(label.to_owned()))
}
