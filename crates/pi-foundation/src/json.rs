pub type JsonValue = serde_json::Value;
pub type JsonObject = serde_json::Map<String, serde_json::Value>;

/// Returns a detached clone of a strict JSON value.
pub fn copy_json(value: &JsonValue) -> JsonValue {
    value.clone()
}

/// Verifies that `value` contains only finite strict JSON primitives, arrays, and objects.
pub fn is_json_value(value: &JsonValue) -> bool {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::String(_) => true,
        JsonValue::Number(n) => {
            n.is_i64() || n.is_u64() || n.as_f64().is_some_and(f64::is_finite)
        }
        JsonValue::Array(items) => items.iter().all(is_json_value),
        JsonValue::Object(map) => map.values().all(is_json_value),
    }
}
