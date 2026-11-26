use rpi_foundation::{JsonObject, JsonValue};

/// Structural JSON equality matching upstream `harness/json.js`.
pub fn json_equal(a: &JsonValue, b: &JsonValue) -> bool {
    a == b
}

/// Recursively canonicalizes JSON objects with lexicographically sorted keys so
/// tool parameter schemas and configuration snapshots never emit spurious diffs.
pub fn canonicalize_json_value(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::String(_) => {
            value.clone()
        }
        JsonValue::Array(items) => {
            JsonValue::Array(items.iter().map(canonicalize_json_value).collect())
        }
        JsonValue::Object(map) => JsonValue::Object(canonicalize_json_object(map)),
    }
}

/// Recursively canonicalizes a `JsonObject` in strict lexicographical key order.
pub fn canonicalize_json_object(map: &JsonObject) -> JsonObject {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut out = JsonObject::new();
    for key in keys {
        if let Some(val) = map.get(key) {
            out.insert(key.clone(), canonicalize_json_value(val));
        }
    }
    out
}
