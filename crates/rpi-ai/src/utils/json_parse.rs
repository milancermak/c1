use rpi_foundation::{JsonObject, JsonValue};

use crate::utils::streaming_json::StreamingJsonParser;

fn is_valid_json_escape(ch: char) -> bool {
    matches!(ch, '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't')
}

fn escape_control_char(ch: char) -> String {
    match ch {
        '\u{0008}' => "\\b".to_owned(),
        '\u{000C}' => "\\f".to_owned(),
        '\n' => "\\n".to_owned(),
        '\r' => "\\r".to_owned(),
        '\t' => "\\t".to_owned(),
        other => format!("\\u{:04x}", u32::from(other)),
    }
}

/// Repairs malformed JSON string literals by escaping raw control characters (`0x00..=0x1F`)
/// and doubling backslashes before invalid escape sequences, matching upstream `repairJson`.
pub fn repair_json(json: &str) -> String {
    let chars: Vec<char> = json.chars().collect();
    let mut repaired = String::with_capacity(json.len());
    let mut in_string = false;
    let mut idx = 0usize;

    while idx < chars.len() {
        let ch = chars[idx];
        if !in_string {
            repaired.push(ch);
            if ch == '"' {
                in_string = true;
            }
            idx += 1;
            continue;
        }
        if ch == '"' {
            repaired.push(ch);
            in_string = false;
            idx += 1;
            continue;
        }
        if ch == '\\' {
            let Some(&next_ch) = chars.get(idx + 1) else {
                repaired.push_str("\\\\");
                idx += 1;
                continue;
            };
            if next_ch == 'u'
                && let Some(hex_slice) = chars.get(idx + 2..idx + 6)
                && hex_slice.iter().all(|c| c.is_ascii_hexdigit())
            {
                repaired.push_str("\\u");
                for &hc in hex_slice {
                    repaired.push(hc);
                }
                idx += 6;
                continue;
            }
            if is_valid_json_escape(next_ch) {
                repaired.push('\\');
                repaired.push(next_ch);
                idx += 2;
                continue;
            }
            repaired.push_str("\\\\");
            idx += 1;
            continue;
        }
        if u32::from(ch) <= 0x1F {
            repaired.push_str(&escape_control_char(ch));
        } else {
            repaired.push(ch);
        }
        idx += 1;
    }

    repaired
}

pub fn parse_json_with_repair(json: &str) -> Result<JsonValue, String> {
    match serde_json::from_str::<JsonValue>(json) {
        Ok(val) => Ok(val),
        Err(first_err) => {
            let repaired = repair_json(json);
            if repaired != json
                && let Ok(val) = serde_json::from_str::<JsonValue>(&repaired)
            {
                return Ok(val);
            }
            Err(first_err.to_string())
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedToolCallArguments {
    pub arguments: JsonObject,
    pub arguments_error: Option<String>,
}

/// Parses complete tool-call argument text once streaming finishes, reporting `arguments_error`
/// when the completed payload is not a JSON object.
pub fn parse_tool_call_arguments(json: &str) -> ParsedToolCallArguments {
    if json.trim().is_empty() {
        return ParsedToolCallArguments {
            arguments: JsonObject::new(),
            arguments_error: None,
        };
    }
    match parse_json_with_repair(json) {
        Ok(JsonValue::Object(obj)) => ParsedToolCallArguments {
            arguments: obj,
            arguments_error: None,
        },
        Ok(_) => ParsedToolCallArguments {
            arguments: JsonObject::new(),
            arguments_error: Some(format!(
                "Tool arguments must be a JSON object\n\nReceived arguments:\n{json}"
            )),
        },
        Err(err) => ParsedToolCallArguments {
            arguments: JsonObject::new(),
            arguments_error: Some(format!("{err}\n\nReceived arguments:\n{json}")),
        },
    }
}

/// Tolerantly parses incomplete or truncated JSON (objects, arrays, strings, numbers, booleans),
/// repairing unclosed quotes, brackets, braces, and escapes during SSE streaming.
pub fn parse_streaming_json(partial_json: &str) -> JsonValue {
    let trimmed = partial_json.trim();
    if trimmed.is_empty() {
        return JsonValue::Object(JsonObject::new());
    }
    if let Ok(val) = parse_json_with_repair(trimmed) {
        return val;
    }
    let mut parser = StreamingJsonParser::new();
    parser.append(trimmed);
    parser
        .snapshot()
        .unwrap_or_else(|| JsonValue::Object(JsonObject::new()))
}
