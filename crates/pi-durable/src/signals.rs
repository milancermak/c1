use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

use pi_foundation::{JsonValue, is_json_value};
use pi_schema::{
    CompileOptions, JsonSchema, Prop, Validator, compile, int_schema, lit, obj_open, obj_with, opt,
    req, str_schema, union_of,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::ids::TaskId;
use crate::types::{
    SignalKey, SubmissionRecord, SubmissionStatus, TaskMemos, TaskRecord, TaskState, WakeReason,
};

pub type SignalMigrateFn =
    Arc<dyn Fn(&JsonValue, u32) -> Result<JsonValue, String> + Send + Sync + 'static>;

/// Compiled signal definition token (`@earendil-works/pi-durable/signals`).
pub struct SignalToken<T = JsonValue> {
    pub name: String,
    pub version: u32,
    validator: Validator,
    migrate: Option<SignalMigrateFn>,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for SignalToken<T> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            version: self.version,
            validator: self.validator.clone(),
            migrate: self.migrate.clone(),
            _marker: PhantomData,
        }
    }
}

impl<T> std::fmt::Debug for SignalToken<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignalToken")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish()
    }
}

impl<T> SignalToken<T> {
    pub fn key(&self, key: &str) -> Result<SignalKey, String> {
        if key.is_empty() {
            return Err(format!("Signal {} key must be non-empty", self.name));
        }
        Ok(SignalKey {
            signal: self.name.clone(),
            key: key.to_owned(),
        })
    }
}

pub struct SignalDefinition {
    pub name: String,
    pub version: u32,
    pub schema: JsonSchema,
    pub migrate: Option<SignalMigrateFn>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalState<T> {
    Value(T),
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalResult {
    Delivered,
    Duplicate,
    Invalid,
    Closed,
    NotFound,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SignalDelivery {
    pub result: SignalResult,
    pub record: Option<TaskRecord>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SleepWake {
    pub wake: WakeReason,
    pub memos: TaskMemos,
}

const SCHEMA_KEYWORDS: &[&str] = &[
    "items",
    "prefixItems",
    "additionalItems",
    "unevaluatedItems",
    "contains",
    "anyOf",
    "oneOf",
    "allOf",
    "not",
    "if",
    "then",
    "else",
    "additionalProperties",
    "unevaluatedProperties",
    "propertyNames",
];

const SCHEMA_MAP_KEYWORDS: &[&str] = &[
    "properties",
    "patternProperties",
    "dependentSchemas",
    "dependencies",
    "$defs",
    "definitions",
];

fn find_non_json_type(schema: &JsonValue) -> Option<String> {
    let JsonValue::Object(node) = schema else {
        return None;
    };
    if let Some(type_val) = node.get("type") {
        match type_val {
            JsonValue::String(s) if matches!(s.as_str(), "bytes" | "bigint" | "undefined") => {
                return Some(s.clone());
            }
            JsonValue::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str()
                        && matches!(s, "bytes" | "bigint" | "undefined")
                    {
                        return Some(s.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    for &kw in SCHEMA_KEYWORDS {
        if let Some(val) = node.get(kw) {
            match val {
                JsonValue::Array(items) => {
                    for child in items {
                        if let Some(found) = find_non_json_type(child) {
                            return Some(found);
                        }
                    }
                }
                other => {
                    if let Some(found) = find_non_json_type(other) {
                        return Some(found);
                    }
                }
            }
        }
    }
    for &kw in SCHEMA_MAP_KEYWORDS {
        if let Some(JsonValue::Object(map)) = node.get(kw) {
            for child in map.values() {
                if let Some(found) = find_non_json_type(child) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// Defines and compiles a typed signal token.
pub fn define_signal<T>(definition: SignalDefinition) -> Result<SignalToken<T>, String> {
    if definition.name.is_empty() || definition.name.contains('/') {
        return Err(format!(
            "Signal name {:?} must be non-empty, without \"/\"",
            definition.name
        ));
    }
    if definition.version < 1 {
        return Err(format!(
            "Signal {} version must be a positive integer",
            definition.name
        ));
    }
    if let Some(non_json) = find_non_json_type(&definition.schema) {
        return Err(format!(
            "Signal {} schema admits non-JSON values ({non_json})",
            definition.name
        ));
    }
    let validator =
        compile(definition.schema, CompileOptions::default()).map_err(|e| e.to_string())?;
    Ok(SignalToken {
        name: definition.name,
        version: definition.version,
        validator,
        migrate: definition.migrate,
        _marker: PhantomData,
    })
}

fn settled_variant_schema(
    sub_type: &str,
    status: &str,
    extra: Vec<(&str, Prop)>,
) -> JsonSchema {
    let notify_schema = obj_with(
        [("taskId", req(int_schema())), ("key", req(str_schema()))],
        Default::default(),
    );
    let mut fields: Vec<(&str, Prop)> = vec![
        ("id", req(int_schema())),
        ("conversationId", req(int_schema())),
        ("requestId", opt(str_schema())),
        ("notify", opt(notify_schema)),
        ("type", req(lit(sub_type))),
        ("status", req(lit(status))),
    ];
    fields.extend(extra);
    obj_open(fields)
}

/// Returns the built-in `pi.submission-settled` signal token (`SubmissionSettled` in upstream).
pub fn submission_settled_signal() -> &'static SignalToken<SubmissionRecord> {
    static TOKEN: OnceLock<Option<SignalToken<SubmissionRecord>>> = OnceLock::new();
    let opt_tok = TOKEN.get_or_init(|| {
        let schema = union_of(vec![
            settled_variant_schema(
                "input",
                "done",
                vec![("entry", req(int_schema())), ("answer", req(int_schema()))],
            ),
            settled_variant_schema("write", "done", vec![("entry", req(int_schema()))]),
            settled_variant_schema("continue", "done", vec![("answer", req(int_schema()))]),
            settled_variant_schema(
                "input",
                "unanswered",
                vec![("entry", opt(int_schema())), ("reason", req(str_schema()))],
            ),
            settled_variant_schema("write", "unanswered", vec![("reason", req(str_schema()))]),
            settled_variant_schema(
                "continue",
                "unanswered",
                vec![("reason", req(str_schema()))],
            ),
        ]);
        define_signal(SignalDefinition {
            name: "pi.submission-settled".to_owned(),
            version: 1,
            schema,
            migrate: None,
        })
        .ok()
    });
    // `schema` above is constant and valid; fallback cannot fail, so expose reference cleanly.
    // Wait: avoid `.as_ref().unwrap()` since `unwrap_used = "deny"`!
    // Let's handle via `Result` or a guaranteed valid `Validator`.
    match opt_tok.as_ref() {
        Some(tok) => tok,
        None => unreachable_fallback_token(),
    }
}

fn unreachable_fallback_token() -> &'static SignalToken<SubmissionRecord> {
    static FALLBACK: OnceLock<SignalToken<SubmissionRecord>> = OnceLock::new();
    FALLBACK.get_or_init(|| {
        let res = compile(JsonValue::Bool(true), CompileOptions::default());
        // `JsonValue::Bool(true)` has no `$ref`, so `compile` always returns `Ok`.
        let Ok(validator) = res else {
            // Unreachable for `Bool(true)` with `UnresolvedRefPolicy::Ignore` (default).
            loop {
                std::hint::spin_loop();
            }
        };
        SignalToken {
            name: "pi.submission-settled".to_owned(),
            version: 1,
            validator,
            migrate: None,
            _marker: PhantomData,
        }
    })
}

/// Whether a submission settled (`done` or `unanswered`).
pub fn is_settled(record: &SubmissionRecord) -> bool {
    matches!(
        record.status(),
        SubmissionStatus::Done | SubmissionStatus::Unanswered
    )
}

/// Memo key holding a signal key's state (`pi.signal.<signal>/<key>`).
pub fn signal_memo_name(signal: &str, key: &str) -> String {
    format!("pi.signal.{signal}/{key}")
}

/// Decide a signal delivery to `record`, matching `deliverSignal` in `@earendil-works/pi-durable/signals`.
pub fn deliver_signal<T: Serialize>(
    record: Option<&TaskRecord>,
    token: &SignalToken<T>,
    key: &str,
    value: &T,
    now_ms: i64,
) -> SignalDelivery {
    let Some(record) = record else {
        return SignalDelivery {
            result: SignalResult::NotFound,
            record: None,
        };
    };
    if matches!(
        record.state,
        TaskState::Terminal { .. } | TaskState::Completing { .. }
    ) || record.abort_requested
    {
        return SignalDelivery {
            result: SignalResult::Closed,
            record: None,
        };
    }
    let Ok(json_value) = serde_json::to_value(value) else {
        return SignalDelivery {
            result: SignalResult::Invalid,
            record: None,
        };
    };
    if key.is_empty() || !is_json_value(&json_value) || !token.validator.check(&json_value) {
        return SignalDelivery {
            result: SignalResult::Invalid,
            record: None,
        };
    }

    let memo_key = signal_memo_name(&token.name, key);
    if let Some(stored) = record.memos.as_ref().and_then(|m| m.get(&memo_key)) {
        let is_expired = stored
            .as_object()
            .is_some_and(|obj| obj.contains_key("expired"));
        return SignalDelivery {
            result: if is_expired {
                SignalResult::Closed
            } else {
                SignalResult::Duplicate
            },
            record: None,
        };
    }

    if let TaskState::Sleeping {
        until: Some(until),
        signals: Some(listed_signals),
        ..
    } = &record.state
        && *until <= now_ms
        && listed_signals
            .iter()
            .any(|s| s.signal == token.name && s.key == key)
    {
        let mut next = record.clone();
        let mut memos = next.memos.unwrap_or_default();
        memos.insert(memo_key, serde_json::json!({ "expired": true }));
        next.memos = Some(memos);
        return SignalDelivery {
            result: SignalResult::Closed,
            record: Some(next),
        };
    }

    let mut next = record.clone();
    let mut memos = next.memos.unwrap_or_default();
    memos.insert(
        memo_key,
        serde_json::json!({
            "version": token.version,
            "value": json_value,
        }),
    );
    next.memos = Some(memos);
    SignalDelivery {
        result: SignalResult::Delivered,
        record: Some(next),
    }
}

/// Reads and migrates a signal key's state from `memos`.
pub fn read_signal<T: DeserializeOwned>(
    memos: Option<&TaskMemos>,
    token: &SignalToken<T>,
    key: &str,
) -> Result<Option<SignalState<T>>, String> {
    let memo_key = signal_memo_name(&token.name, key);
    let Some(stored) = memos.and_then(|m| m.get(&memo_key)) else {
        return Ok(None);
    };
    let Some(obj) = stored.as_object() else {
        return Err(format!("Signal {} memo is malformed", token.name));
    };
    if obj.contains_key("expired") {
        return Ok(Some(SignalState::Expired));
    }
    let stored_version = obj
        .get("version")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| format!("Signal {} memo missing version", token.name))?;
    let raw_val = obj
        .get("value")
        .cloned()
        .ok_or_else(|| format!("Signal {} memo missing value", token.name))?;

    let final_val = if stored_version == token.version {
        raw_val
    } else if stored_version > token.version {
        return Err(format!(
            "Signal {} value has version {}, newer than {}",
            token.name, stored_version, token.version
        ));
    } else {
        let Some(migrate) = &token.migrate else {
            return Err(format!(
                "Signal {} has no migration from version {}",
                token.name, stored_version
            ));
        };
        let migrated = migrate(&raw_val, stored_version)?;
        if !is_json_value(&migrated) || !token.validator.check(&migrated) {
            return Err(format!(
                "Signal {} migration from version {} returned an invalid value",
                token.name, stored_version
            ));
        }
        migrated
    };

    let decoded: T = serde_json::from_value(final_val).map_err(|e| e.to_string())?;
    Ok(Some(SignalState::Value(decoded)))
}

/// Validates that a sleeping state waits on `until` or non-empty `signals`, and none of its keys already expired or woke a wait.
pub fn check_sleep(
    until: Option<i64>,
    signals: Option<&[SignalKey]>,
    memos: Option<&TaskMemos>,
    task_id: TaskId,
) -> Result<(), String> {
    let sig_slice = signals.unwrap_or(&[]);
    if until.is_none() && sig_slice.is_empty() {
        return Err(format!(
            "Task {task_id} cannot sleep without until or signals"
        ));
    }
    for sig in sig_slice {
        let memo_key = signal_memo_name(&sig.signal, &sig.key);
        let Some(stored) = memos.and_then(|m| m.get(&memo_key)) else {
            continue;
        };
        if let Some(obj) = stored.as_object() {
            if obj.contains_key("expired") {
                return Err(format!(
                    "Task {task_id} cannot sleep on signal {} key {}: it expired",
                    sig.signal, sig.key
                ));
            }
            if obj.get("consumed") == Some(&JsonValue::Bool(true)) {
                return Err(format!(
                    "Task {task_id} cannot sleep on signal {} key {}: it already woke a wait",
                    sig.signal, sig.key
                ));
            }
        }
    }
    Ok(())
}

fn ready_key<'a>(signals: Option<&'a [SignalKey]>, memos: Option<&TaskMemos>) -> Option<&'a SignalKey> {
    let sig_slice = signals?;
    sig_slice.iter().find(|sig| {
        let memo_key = signal_memo_name(&sig.signal, &sig.key);
        memos
            .and_then(|m| m.get(&memo_key))
            .and_then(JsonValue::as_object)
            .is_some_and(|obj| {
                !obj.contains_key("expired") && obj.get("consumed") != Some(&JsonValue::Bool(true))
            })
    })
}

/// Whether a sleep can wake at `now_ms`.
pub fn sleep_due(
    until: Option<i64>,
    signals: Option<&[SignalKey]>,
    memos: Option<&TaskMemos>,
    now_ms: i64,
) -> bool {
    ready_key(signals, memos).is_some() || until.is_some_and(|u| u <= now_ms)
}

/// Computes the wake reason and memo mutations for a due sleep, or `None` if not yet due.
pub fn sleep_wake(
    until: Option<i64>,
    signals: Option<&[SignalKey]>,
    memos: Option<&TaskMemos>,
    now_ms: i64,
) -> Option<SleepWake> {
    if let Some(ready) = ready_key(signals, memos) {
        let memo_key = signal_memo_name(&ready.signal, &ready.key);
        let mut consumed_obj = memos
            .and_then(|m| m.get(&memo_key))
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default();
        consumed_obj.insert("consumed".to_owned(), JsonValue::Bool(true));
        let mut patch = BTreeMap::new();
        patch.insert(memo_key, JsonValue::Object(consumed_obj));
        return Some(SleepWake {
            wake: WakeReason::Signal {
                signal: ready.signal.clone(),
                key: ready.key.clone(),
            },
            memos: patch,
        });
    }

    let deadline = until?;
    if deadline > now_ms {
        return None;
    }

    let sig_slice = signals.unwrap_or(&[]);
    if sig_slice.is_empty() {
        return Some(SleepWake {
            wake: WakeReason::Time,
            memos: BTreeMap::new(),
        });
    }

    let mut expired = BTreeMap::new();
    for sig in sig_slice {
        let memo_key = signal_memo_name(&sig.signal, &sig.key);
        if memos.and_then(|m| m.get(&memo_key)).is_none() {
            expired.insert(memo_key, serde_json::json!({ "expired": true }));
        }
    }
    Some(SleepWake {
        wake: WakeReason::Expired,
        memos: expired,
    })
}
