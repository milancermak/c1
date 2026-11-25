use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CODEMODE_OPTIONS_PREFIX: &str = "// @options:";
pub const MAX_TIMEOUT_MS: u64 = 2_147_483_647;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const SUPPORTED_FIELDS_TEXT: &str = "`max_output_tokens` and `timeout_ms`";

pub const CODEMODE_SOURCE_GRAMMAR: &str = r"
start: options_source | plain_source
options_source: OPTIONS_LINE NEWLINE SOURCE
plain_source: SOURCE

OPTIONS_LINE: /[ \t]*\/\/ @options:[^\r\n]*/
NEWLINE: /\r?\n/
SOURCE: /[\s\S]+/
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodemodeSourceError {
    pub message: String,
}

impl CodemodeSourceError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CodemodeSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CodemodeSourceError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeSourceOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

pub type CodemodeCallOptions = CodemodeSourceOptions;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCodemodeSource {
    pub code: String,
    pub options: CodemodeSourceOptions,
}

fn trim_js(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

fn trim_start_js(s: &str) -> &str {
    s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

fn as_safe_non_negative_integer(value: &Value) -> Option<u64> {
    if let Some(u) = value.as_u64() {
        if u <= MAX_SAFE_INTEGER {
            return Some(u);
        }
        return None;
    }
    if let Some(f) = value.as_f64()
        && f.is_finite()
        && f >= 0.0
        && f.fract() == 0.0
        && f <= (MAX_SAFE_INTEGER as f64)
    {
        return Some(f as u64);
    }
    None
}

fn parse_options(directive: &str) -> Result<CodemodeSourceOptions, CodemodeSourceError> {
    if directive.is_empty() {
        return Err(CodemodeSourceError::new(format!(
            "@options must be a JSON object with supported fields {SUPPORTED_FIELDS_TEXT}"
        )));
    }
    let value: Value = serde_json::from_str(directive).map_err(|err| {
        CodemodeSourceError::new(format!(
            "@options must be valid JSON with supported fields {SUPPORTED_FIELDS_TEXT}: {err}"
        ))
    })?;
    let Some(fields) = value.as_object() else {
        return Err(CodemodeSourceError::new(format!(
            "@options must be a JSON object with supported fields {SUPPORTED_FIELDS_TEXT}"
        )));
    };
    for key in fields.keys() {
        if key != "max_output_tokens" && key != "timeout_ms" {
            return Err(CodemodeSourceError::new(format!(
                "@options only supports {SUPPORTED_FIELDS_TEXT}; got `{key}`"
            )));
        }
    }
    let mut options = CodemodeSourceOptions::default();
    if let Some(raw_tokens) = fields.get("max_output_tokens") {
        let Some(tokens) = as_safe_non_negative_integer(raw_tokens) else {
            return Err(CodemodeSourceError::new(
                "@options field `max_output_tokens` must be a non-negative safe integer",
            ));
        };
        options.max_output_tokens = Some(tokens);
    }
    if let Some(raw_timeout) = fields.get("timeout_ms") {
        let Some(timeout) = as_safe_non_negative_integer(raw_timeout) else {
            return Err(CodemodeSourceError::new(format!(
                "@options field `timeout_ms` must be a positive integer up to {MAX_TIMEOUT_MS}"
            )));
        };
        if timeout == 0 || timeout > MAX_TIMEOUT_MS {
            return Err(CodemodeSourceError::new(format!(
                "@options field `timeout_ms` must be a positive integer up to {MAX_TIMEOUT_MS}"
            )));
        }
        options.timeout_ms = Some(timeout);
    }
    Ok(options)
}

pub fn parse_codemode_source(input: &str) -> Result<ParsedCodemodeSource, CodemodeSourceError> {
    if trim_js(input).is_empty() {
        return Err(CodemodeSourceError::new(
            "Expected JavaScript source text (non-empty). Provide JS only, optionally with a first line `// @options: {\"max_output_tokens\": 1000}`.",
        ));
    }
    let lines: Vec<&str> = input.split('\n').collect();
    if let Some((idx, _)) = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, line)| trim_start_js(line).starts_with(CODEMODE_OPTIONS_PREFIX))
    {
        return Err(CodemodeSourceError::new(format!(
            "The {CODEMODE_OPTIONS_PREFIX} line must be the first line of the input; found one on line {}",
            idx + 1
        )));
    }
    let first_line = lines
        .first()
        .copied()
        .unwrap_or("")
        .strip_suffix('\r')
        .unwrap_or_else(|| lines.first().copied().unwrap_or(""));
    let trimmed = trim_start_js(first_line);
    let Some(rest) = trimmed.strip_prefix(CODEMODE_OPTIONS_PREFIX) else {
        return Ok(ParsedCodemodeSource {
            code: input.to_owned(),
            options: CodemodeSourceOptions::default(),
        });
    };
    let code = match input.find('\n') {
        Some(newline) => &input[newline..],
        None => "",
    };
    if trim_js(code).is_empty() {
        return Err(CodemodeSourceError::new(
            "The @options line must be followed by JavaScript source on subsequent lines",
        ));
    }
    let options = parse_options(trim_js(rest))?;
    Ok(ParsedCodemodeSource {
        code: code.to_owned(),
        options,
    })
}
