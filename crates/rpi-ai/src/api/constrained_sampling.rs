use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rpi_foundation::{JsonObject, JsonValue};
use rpi_schema::JsonSchema;

use crate::types::{
    ConstrainedSamplingConfig, ConstrainedSamplingSetting, ConstrainedStrictness, GrammarFormat,
    Tool,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedStrictJsonSchemaError(pub String);

impl fmt::Display for UnsupportedStrictJsonSchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedStrictJsonSchemaError {}

const UNSUPPORTED_STRICT_SCHEMA_KEYS: &[&str] = &[
    "$ref",
    "$defs",
    "definitions",
    "allOf",
    "oneOf",
    "patternProperties",
    "dependentSchemas",
    "dependencies",
    "unevaluatedProperties",
    "propertyNames",
    "contains",
    "prefixItems",
    "not",
    "if",
    "then",
    "else",
];

pub type UnsupportedKeywordPredicate<'a> = &'a dyn Fn(&str, &JsonValue) -> bool;

fn is_structured_schema(schema: &JsonValue) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    let has_obj_or_arr_type = match obj.get("type") {
        Some(JsonValue::String(t)) => t == "object" || t == "array",
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str().is_some_and(|t| t == "object" || t == "array")),
        _ => false,
    };
    has_obj_or_arr_type || obj.contains_key("properties") || obj.contains_key("items")
}

fn schema_allows_null(schema: &JsonValue) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    match obj.get("type") {
        Some(JsonValue::String(t)) if t == "null" => return true,
        Some(JsonValue::Array(arr)) if arr.iter().any(|v| v.as_str() == Some("null")) => {
            return true;
        }
        _ => {}
    }
    if obj.get("const") == Some(&JsonValue::Null) {
        return true;
    }
    if obj
        .get("enum")
        .and_then(JsonValue::as_array)
        .is_some_and(|arr| arr.contains(&JsonValue::Null))
    {
        return true;
    }
    obj.get("anyOf")
        .and_then(JsonValue::as_array)
        .is_some_and(|variants| variants.iter().any(schema_allows_null))
}

fn make_json_schema_node_strict(
    schema: &mut JsonValue,
    is_unsupported_keyword: Option<UnsupportedKeywordPredicate<'_>>,
) -> Result<(), UnsupportedStrictJsonSchemaError> {
    let Some(obj) = schema.as_object_mut() else {
        return Err(UnsupportedStrictJsonSchemaError(
            "boolean schemas are unsupported".to_owned(),
        ));
    };

    for key in UNSUPPORTED_STRICT_SCHEMA_KEYS {
        if obj.contains_key(*key) {
            return Err(UnsupportedStrictJsonSchemaError(format!(
                "{key} schemas are unsupported"
            )));
        }
    }

    if let Some(pred) = is_unsupported_keyword {
        for (k, v) in obj.iter() {
            if pred(k, v) {
                return Err(UnsupportedStrictJsonSchemaError(format!(
                    "{k}: {v} is unsupported"
                )));
            }
        }
    }

    if !obj.contains_key("type") && !obj.contains_key("anyOf") && !obj.contains_key("enum") {
        return Err(UnsupportedStrictJsonSchemaError(
            "schemas without a type are unsupported".to_owned(),
        ));
    }

    if let Some(any_of_val) = obj.get_mut("anyOf") {
        let Some(variants) = any_of_val.as_array_mut() else {
            return Err(UnsupportedStrictJsonSchemaError(
                "anyOf must contain at least one schema".to_owned(),
            ));
        };
        if variants.is_empty() {
            return Err(UnsupportedStrictJsonSchemaError(
                "anyOf must contain at least one schema".to_owned(),
            ));
        }
        for variant in variants {
            if is_structured_schema(variant) {
                return Err(UnsupportedStrictJsonSchemaError(
                    "object and array unions are unsupported".to_owned(),
                ));
            }
            make_json_schema_node_strict(variant, is_unsupported_keyword)?;
        }
    }

    if let Some(items_val) = obj.get_mut("items") {
        if items_val.is_array() {
            return Err(UnsupportedStrictJsonSchemaError(
                "tuple schemas are unsupported".to_owned(),
            ));
        }
        make_json_schema_node_strict(items_val, is_unsupported_keyword)?;
    }

    let is_object_schema = obj.get("type").and_then(JsonValue::as_str) == Some("object");
    if obj.contains_key("properties") && !is_object_schema {
        return Err(UnsupportedStrictJsonSchemaError(
            "properties require type object".to_owned(),
        ));
    }
    if !is_object_schema {
        return Ok(());
    }

    if let Some(add_props) = obj.get("additionalProperties")
        && add_props != &JsonValue::Bool(false)
    {
        return Err(UnsupportedStrictJsonSchemaError(
            "schema-valued or true additionalProperties is unsupported".to_owned(),
        ));
    }

    if let Some(props) = obj.get("properties")
        && !props.is_object()
    {
        return Err(UnsupportedStrictJsonSchemaError(
            "object properties must be a schema map".to_owned(),
        ));
    }

    let mut required_set = BTreeSet::new();
    if let Some(req_val) = obj.get("required") {
        let Some(req_arr) = req_val.as_array() else {
            return Err(UnsupportedStrictJsonSchemaError(
                "object required must be a string array".to_owned(),
            ));
        };
        for item in req_arr {
            let Some(s) = item.as_str() else {
                return Err(UnsupportedStrictJsonSchemaError(
                    "object required must be a string array".to_owned(),
                ));
            };
            required_set.insert(s.to_owned());
        }
    }

    let mut prop_names = Vec::new();
    if let Some(props_val) = obj.get_mut("properties")
        && let Some(props_map) = props_val.as_object_mut()
    {
        prop_names = props_map.keys().cloned().collect();
        for req_key in &required_set {
            if !props_map.contains_key(req_key) {
                return Err(UnsupportedStrictJsonSchemaError(
                    "required contains an unknown property".to_owned(),
                ));
            }
        }
        for (key, prop_schema) in props_map.iter_mut() {
            make_json_schema_node_strict(prop_schema, is_unsupported_keyword)?;
            if !required_set.contains(key) && !schema_allows_null(prop_schema) {
                let original = prop_schema.clone();
                let mut null_type = serde_json::Map::new();
                null_type.insert("type".to_owned(), JsonValue::String("null".to_owned()));
                let mut union_obj = serde_json::Map::new();
                union_obj.insert(
                    "anyOf".to_owned(),
                    JsonValue::Array(vec![original, JsonValue::Object(null_obj_to_value(null_type))]),
                );
                *prop_schema = JsonValue::Object(union_obj);
            }
        }
    } else if !required_set.is_empty() {
        return Err(UnsupportedStrictJsonSchemaError(
            "required contains an unknown property".to_owned(),
        ));
    }

    obj.insert(
        "required".to_owned(),
        JsonValue::Array(prop_names.into_iter().map(JsonValue::String).collect()),
    );
    obj.insert("additionalProperties".to_owned(), JsonValue::Bool(false));
    Ok(())
}

fn null_obj_to_value(map: serde_json::Map<String, JsonValue>) -> serde_json::Map<String, JsonValue> {
    map
}

/// Converts a JSON schema into the strict subset expected by provider constrained sampling.
pub fn make_strict_json_schema(
    schema: &JsonSchema,
    is_unsupported_keyword: Option<UnsupportedKeywordPredicate<'_>>,
) -> Result<JsonSchema, UnsupportedStrictJsonSchemaError> {
    let mut cloned = schema.clone();
    if !cloned.is_object() {
        return Err(UnsupportedStrictJsonSchemaError(
            "root schema must have type object".to_owned(),
        ));
    }
    make_json_schema_node_strict(&mut cloned, is_unsupported_keyword)?;
    if cloned
        .as_object()
        .and_then(|o| o.get("type"))
        .and_then(JsonValue::as_str)
        != Some("object")
    {
        return Err(UnsupportedStrictJsonSchemaError(
            "root schema must have type object".to_owned(),
        ));
    }
    Ok(cloned)
}

pub fn prefers_json_schema_strict_sampling(tool: &Tool) -> bool {
    matches!(
        tool.constrained_sampling,
        Some(ConstrainedSamplingSetting::Enabled(
            ConstrainedSamplingConfig::JsonSchema {
                strict: ConstrainedStrictness::Prefer
            }
        ))
    )
}

pub fn get_json_schema_tool_parameters(
    tool: &Tool,
    strict: Option<bool>,
    is_unsupported_keyword: Option<UnsupportedKeywordPredicate<'_>>,
) -> Result<JsonSchema, String> {
    if strict == Some(true) {
        make_strict_json_schema(&tool.parameters, is_unsupported_keyword)
            .map_err(|e| e.to_string())
    } else {
        Ok(tool.parameters.clone())
    }
}

/// Decides whether `tool` should be sent in strict JSON-schema mode.
pub fn resolve_json_schema_strict_sampling(
    tool: &Tool,
    supports_strict_mode: bool,
    is_unsupported_keyword: Option<UnsupportedKeywordPredicate<'_>>,
) -> Result<Option<bool>, String> {
    let Some(ConstrainedSamplingSetting::Enabled(ConstrainedSamplingConfig::JsonSchema { strict })) =
        &tool.constrained_sampling
    else {
        return Ok(None);
    };

    if supports_strict_mode {
        match make_strict_json_schema(&tool.parameters, is_unsupported_keyword) {
            Ok(_) => return Ok(Some(true)),
            Err(err) => {
                if *strict != ConstrainedStrictness::Require {
                    return Ok(None);
                }
                return Err(format!(
                    "Tool \"{}\" requires JSON-schema constrained sampling, but {}.",
                    tool.name, err.0
                ));
            }
        }
    }

    if *strict == ConstrainedStrictness::Require {
        return Err(format!(
            "Tool \"{}\" requires JSON-schema constrained sampling, but strict tools are unsupported.",
            tool.name
        ));
    }
    Ok(None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGrammarSampling {
    pub format: String,
    pub definition: String,
    pub input_property: String,
}

fn infer_grammar_input_property(tool: &Tool) -> Result<String, String> {
    let Some(schema) = tool.parameters.as_object() else {
        return Err("grammar constrained sampling requires an object parameter schema".to_owned());
    };
    if schema.get("type").and_then(JsonValue::as_str) != Some("object") {
        return Err("grammar constrained sampling requires an object parameter schema".to_owned());
    }
    let Some(req_arr) = schema.get("required").and_then(JsonValue::as_array) else {
        return Err(
            "grammar constrained sampling requires exactly one required string property".to_owned(),
        );
    };
    if req_arr.len() != 1 {
        return Err(
            "grammar constrained sampling requires exactly one required string property".to_owned(),
        );
    }
    let Some(prop_name) = req_arr.first().and_then(JsonValue::as_str) else {
        return Err(
            "grammar constrained sampling requires exactly one required string property".to_owned(),
        );
    };
    let Some(prop_def) = schema
        .get("properties")
        .and_then(JsonValue::as_object)
        .and_then(|p| p.get(prop_name))
        .and_then(JsonValue::as_object)
    else {
        return Err(format!(
            "grammar constrained sampling requires a properties entry for {prop_name}"
        ));
    };
    if prop_def.get("type").and_then(JsonValue::as_str) != Some("string") {
        return Err(format!(
            "grammar constrained sampling property {prop_name} must have type string"
        ));
    }
    Ok(prop_name.to_owned())
}

pub fn resolve_grammar_constrained_sampling(
    tool: &Tool,
    supports_openai_grammar_tools: bool,
) -> Result<Option<ResolvedGrammarSampling>, String> {
    let Some(ConstrainedSamplingSetting::Enabled(ConstrainedSamplingConfig::Grammar { variants })) =
        &tool.constrained_sampling
    else {
        return Ok(None);
    };
    if !supports_openai_grammar_tools {
        return Ok(None);
    }

    let lark = variants
        .get(&GrammarFormat::OpenAiLark)
        .filter(|s| !s.trim().is_empty());
    let regex = variants
        .get(&GrammarFormat::OpenAiRegex)
        .filter(|s| !s.trim().is_empty());

    let (format, definition) = if let Some(def) = lark {
        ("lark".to_owned(), def.clone())
    } else if let Some(def) = regex {
        ("regex".to_owned(), def.clone())
    } else {
        return Err(format!(
            "Tool \"{}\" cannot use grammar constrained sampling: no supported grammar variant was provided.",
            tool.name
        ));
    };

    let input_property = infer_grammar_input_property(tool).map_err(|msg| {
        format!(
            "Tool \"{}\" cannot use grammar constrained sampling: {msg}.",
            tool.name
        )
    })?;

    Ok(Some(ResolvedGrammarSampling {
        format,
        definition,
        input_property,
    }))
}

pub fn create_grammar_tool_input_properties(
    tools: &[Tool],
    supports_openai_grammar_tools: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for tool in tools {
        if let Some(grammar) =
            resolve_grammar_constrained_sampling(tool, supports_openai_grammar_tools)?
        {
            map.insert(tool.name.clone(), grammar.input_property);
        }
    }
    Ok(map)
}

pub fn get_grammar_tool_input(
    tool_name: &str,
    arguments: &JsonObject,
    input_property: &str,
) -> Result<String, String> {
    match arguments.get(input_property).and_then(JsonValue::as_str) {
        Some(s) => Ok(s.to_owned()),
        None => Err(format!(
            "Grammar tool call \"{tool_name}\" requires argument \"{input_property}\" to be a string."
        )),
    }
}

#[derive(Debug, Clone, Default)]
pub struct GrammarInputBuffer {
    pub input: String,
    pub started: bool,
    pub closed: bool,
}

fn json_escaped_inner(text: &str) -> String {
    let quoted = serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned());
    quoted
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or("")
        .to_owned()
}

fn grammar_tool_input_json_start(buffer: &mut GrammarInputBuffer, input_property: &str) -> String {
    if buffer.started {
        return String::new();
    }
    buffer.started = true;
    let prop_json =
        serde_json::to_string(input_property).unwrap_or_else(|_| "\"input\"".to_owned());
    format!("{{{prop_json}:\"")
}

pub fn append_grammar_tool_input_json_delta(
    buffer: &mut GrammarInputBuffer,
    input_property: &str,
    input_delta: &str,
) -> Result<Option<String>, String> {
    if buffer.closed {
        return Err(format!(
            "grammar tool input for property \"{input_property}\" changed after it was closed"
        ));
    }
    if input_delta.is_empty() {
        return Ok(None);
    }
    buffer.input.push_str(input_delta);
    let prefix = grammar_tool_input_json_start(buffer, input_property);
    Ok(Some(format!("{prefix}{}", json_escaped_inner(input_delta))))
}

pub fn close_grammar_tool_input_json(
    buffer: &mut GrammarInputBuffer,
    input_property: &str,
    final_input: Option<&str>,
) -> Result<Option<String>, String> {
    if buffer.closed {
        if final_input.is_none() || final_input == Some(buffer.input.as_str()) {
            return Ok(None);
        }
        return Err(format!(
            "grammar tool input for property \"{input_property}\" changed after it was closed"
        ));
    }
    if let Some(full) = final_input
        && !full.starts_with(&buffer.input)
    {
        return Err(format!(
            "grammar tool input for property \"{input_property}\" changed non-monotonically"
        ));
    }
    let rest = match final_input {
        None => "",
        Some(full) => &full[buffer.input.len()..],
    };
    let rest_escaped = json_escaped_inner(rest);
    if let Some(full) = final_input {
        buffer.input = full.to_owned();
    }
    buffer.closed = true;
    let prefix = grammar_tool_input_json_start(buffer, input_property);
    Ok(Some(format!("{prefix}{rest_escaped}\"}}")))
}
