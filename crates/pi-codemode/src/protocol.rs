use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const PRELUDE_SOURCE: &str = include_str!("../assets/prelude.js");
pub const PRELUDE_HASH: &str = "4dce1bde";
pub const QUICKJS_WASI_VERSION: &str = "3.6.2";
pub const DETERMINISTIC_VERSION: u32 = 1;

pub const MAX_STORE_VALUE_CHARS: usize = 256 * 1024;
pub const MAX_STORE_TOTAL_CHARS: usize = 1024 * 1024;
pub const MAX_OUTPUT_CHARS: usize = 16 * 1024 * 1024;
pub const MAX_OUTPUT_ITEMS: usize = 100_000;
pub const JOBS_PER_POLL: u64 = 50;

/// FNV-1a over UTF-16 code units formatted as 8 lowercase hex digits, identical to `vm.js`.
pub fn fnv1a_utf16_hex(text: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for unit in text.encode_utf16() {
        hash ^= u32::from(unit);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallTarget {
    Tool,
    Global,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum CodemodeOutputItem {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        console: bool,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodemodeCallStatus {
    Ok,
    Error,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeCall {
    pub name: String,
    pub status: CodemodeCallStatus,
    pub duration_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodemodeErrorKind {
    Script,
    Timeout,
    Aborted,
    Sandbox,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodeError {
    pub kind: CodemodeErrorKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
}

impl CodemodeError {
    pub fn script(
        name: Option<String>,
        message: impl Into<String>,
        stack: Option<String>,
    ) -> Self {
        Self {
            kind: CodemodeErrorKind::Script,
            name,
            message: message.into(),
            stack,
        }
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self {
            kind: CodemodeErrorKind::Timeout,
            name: None,
            message: message.into(),
            stack: None,
        }
    }

    pub fn aborted(message: impl Into<String>) -> Self {
        Self {
            kind: CodemodeErrorKind::Aborted,
            name: None,
            message: message.into(),
            stack: None,
        }
    }

    pub fn sandbox(message: impl Into<String>) -> Self {
        Self {
            kind: CodemodeErrorKind::Sandbox,
            name: None,
            message: message.into(),
            stack: None,
        }
    }
}

impl fmt::Display for CodemodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = &self.name {
            write!(f, "{name}: {}", self.message)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl std::error::Error for CodemodeError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreWrite {
    Set { key: String, value: Value },
    Delete { key: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodeStoreWrites {
    pub set: BTreeMap<String, Value>,
    pub delete: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodeDuring {
    pub seq: u64,
    pub issued: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodeHostCall {
    pub id: u64,
    pub target: CallTarget,
    pub name: String,
    pub args: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallOutcome {
    Resolved(Option<Value>),
    Rejected {
        message: String,
        properties: Option<Map<String, Value>>,
    },
}

pub type CodemodeOutcome = CallOutcome;

impl CallOutcome {
    pub fn resolved(value: Value) -> Self {
        Self::Resolved(Some(value))
    }

    pub fn resolved_undefined() -> Self {
        Self::Resolved(None)
    }

    pub fn rejected(message: impl Into<String>) -> Self {
        Self::Rejected {
            message: message.into(),
            properties: None,
        }
    }

    pub fn rejected_with_properties(
        message: impl Into<String>,
        properties: Map<String, Value>,
    ) -> Self {
        Self::Rejected {
            message: message.into(),
            properties: Some(properties),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionOutcome {
    Completed {
        value: Option<Value>,
        writes: CodemodeStoreWrites,
    },
    Failed {
        error: CodemodeError,
        writes: CodemodeStoreWrites,
    },
    Aborted {
        reason: String,
        writes: CodemodeStoreWrites,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CodemodeError>,
    pub output: Vec<CodemodeOutputItem>,
    pub calls: Vec<CodemodeCall>,
    pub store_writes: CodemodeStoreWrites,
    #[serde(skip)]
    pub writes: Vec<StoreWrite>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub during: Option<CodemodeDuring>,
}

impl CodemodeResult {
    pub fn ok(
        value: Option<Value>,
        output: Vec<CodemodeOutputItem>,
        calls: Vec<CodemodeCall>,
        store_writes: CodemodeStoreWrites,
        writes: Vec<StoreWrite>,
        during: Option<CodemodeDuring>,
    ) -> Self {
        Self {
            ok: true,
            value,
            error: None,
            output,
            calls,
            store_writes,
            writes,
            during,
        }
    }

    pub fn err(
        error: CodemodeError,
        output: Vec<CodemodeOutputItem>,
        calls: Vec<CodemodeCall>,
        during: Option<CodemodeDuring>,
    ) -> Self {
        Self {
            ok: false,
            value: None,
            error: Some(error),
            output,
            calls,
            store_writes: CodemodeStoreWrites::default(),
            writes: Vec::new(),
            during,
        }
    }

    pub fn outcome(&self) -> ExecutionOutcome {
        if self.ok {
            ExecutionOutcome::Completed {
                value: self.value.clone(),
                writes: self.store_writes.clone(),
            }
        } else {
            let err = self
                .error
                .clone()
                .unwrap_or_else(|| CodemodeError::sandbox("Execution failed"));
            if err.kind == CodemodeErrorKind::Aborted {
                ExecutionOutcome::Aborted {
                    reason: err.message,
                    writes: self.store_writes.clone(),
                }
            } else {
                ExecutionOutcome::Failed {
                    error: err,
                    writes: self.store_writes.clone(),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExecutionEvent {
    Started(String),
    Output(CodemodeOutputItem),
    Call(CodemodeHostCall),
    Idle { seq: u64, issued: u64 },
    Settled(CodemodeResult),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeError {
    pub message: String,
}

impl BridgeError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BridgeError {}

pub fn parse_bridge_json(json: &str, what: &str) -> Result<Value, BridgeError> {
    serde_json::from_str(json).map_err(|_| BridgeError::new(format!("{what} is not valid JSON")))
}

pub fn parse_store_writes(
    json: &str,
) -> Result<(CodemodeStoreWrites, Vec<StoreWrite>), BridgeError> {
    let parsed = parse_bridge_json(json, "store writes")?;
    let Some(entries) = parsed.as_array() else {
        return Err(BridgeError::new("store writes are not an array"));
    };
    let mut store_writes = CodemodeStoreWrites::default();
    let mut log = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(tuple) = entry.as_array() else {
            return Err(BridgeError::new("store writes contain a malformed entry"));
        };
        match tuple.as_slice() {
            [Value::String(key)] => {
                store_writes.delete.push(key.clone());
                log.push(StoreWrite::Delete { key: key.clone() });
            }
            [Value::String(key), Value::String(raw_val)] => {
                let key_quoted =
                    serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
                let value = parse_bridge_json(raw_val, &format!("store value for {key_quoted}"))?;
                store_writes.set.insert(key.clone(), value.clone());
                log.push(StoreWrite::Set {
                    key: key.clone(),
                    value,
                });
            }
            _ => {
                return Err(BridgeError::new("store writes contain a malformed entry"));
            }
        }
    }
    Ok((store_writes, log))
}

pub fn parse_script_error(json: &str) -> Result<CodemodeError, BridgeError> {
    let parsed = parse_bridge_json(json, "script error")?;
    let Some(obj) = parsed.as_object() else {
        return Err(BridgeError::new("script error is not an object"));
    };
    let Some(message) = obj.get("message").and_then(Value::as_str) else {
        return Err(BridgeError::new("script error is malformed"));
    };
    let name = match obj.get("name") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(BridgeError::new("script error is malformed")),
    };
    let stack = match obj.get("stack") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(BridgeError::new("script error is malformed")),
    };
    Ok(CodemodeError::script(name, message.to_owned(), stack))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DeterministicConfig {
    pub started_at: f64,
    pub seed: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VmToolSpec {
    pub name: String,
    pub js_name: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct VmGlobalSpec {
    pub name: String,
    pub spread: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct VmStartData {
    pub code: String,
    pub tools: Vec<VmToolSpec>,
    pub globals: Vec<VmGlobalSpec>,
    pub memory_limit_bytes: Option<usize>,
    pub store: BTreeMap<String, String>,
    pub deterministic: Option<DeterministicConfig>,
}

#[derive(Debug, Clone)]
pub(crate) enum WorkerToHostMessage {
    Started {
        fingerprint: String,
    },
    Output {
        item: CodemodeOutputItem,
    },
    Call {
        id: u64,
        target: CallTarget,
        name: String,
        args: Option<String>,
    },
    Idle {
        seq: u64,
        issued: u64,
    },
    DoneOk {
        value: Option<String>,
        writes: String,
        during: Option<CodemodeDuring>,
    },
    DoneErr {
        error: String,
        during: Option<CodemodeDuring>,
    },
    Crash {
        message: String,
    },
}

impl WorkerToHostMessage {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::DoneOk { .. } | Self::DoneErr { .. } | Self::Crash { .. }
        )
    }
}

#[derive(Debug, Clone)]
pub(crate) enum VmOutput {
    Message(WorkerToHostMessage),
    BudgetExhausted { budget: u64 },
}

#[derive(Debug, Clone)]
pub(crate) struct HostToWorkerMessage {
    pub id: u64,
    pub ok: bool,
    pub payload: Option<String>,
    pub properties: Option<String>,
    pub seq: Option<u64>,
    pub now: Option<f64>,
}
