use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::identifier::{is_js_identifier, to_codemode_identifier};

pub const DEFAULT_INPUT_SCHEMA_MAX_CHARS: usize = 16_000;

const INDENT: &str = "  ";
const MAX_REF_EXPANSIONS: usize = 32;
const MAX_TAG_CHARS: usize = 80;

const TAG_KEYWORDS: &[&str] = &[
    "minimum",
    "exclusiveMinimum",
    "maximum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "pattern",
    "format",
    "minItems",
    "maxItems",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDeclaration {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
}

impl ToolDeclaration {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: None,
            input_schema: None,
            output_schema: None,
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn with_input_schema(mut self, schema: Value) -> Self {
        self.input_schema = Some(schema);
        self
    }

    pub fn with_output_schema(mut self, schema: Value) -> Self {
        self.output_schema = Some(schema);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalDeclaration {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RenderDeclarationsOptions {
    pub tools: Vec<ToolDeclaration>,
    pub globals: Vec<GlobalDeclaration>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RenderToolOptions {
    pub input_max_chars: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SchemaToTypeOptions {
    pub max_chars: Option<usize>,
}

pub fn render_declarations(options: &RenderDeclarationsOptions) -> String {
    let mut sections = Vec::new();
    if !options.tools.is_empty() {
        let members: Vec<String> = options
            .tools
            .iter()
            .map(|tool| {
                format!(
                    "{}{INDENT}{}",
                    doc_comment(tool.description.as_deref(), INDENT),
                    render_tool_signature(tool, &RenderToolOptions::default())
                )
            })
            .collect();
        sections.push(format!("declare const tools: {{\n{}\n}};", members.join("\n")));
    }

    let mut namespaces: Vec<(String, Vec<String>)> = Vec::new();
    for global in &options.globals {
        if let Some(dot) = global.name.find('.') {
            let ns = &global.name[..dot];
            let member_name = &global.name[dot + 1..];
            let rendered = render_global(member_name, global, INDENT);
            if let Some((_, members)) = namespaces.iter_mut().find(|(k, _)| k == ns) {
                members.push(rendered);
            } else {
                namespaces.push((ns.to_owned(), vec![rendered]));
            }
        } else {
            sections.push(render_global(&format!("declare function {}", global.name), global, ""));
        }
    }

    for (namespace, members) in namespaces {
        sections.push(format!(
            "declare const {namespace}: {{\n{}\n}};",
            members.join("\n")
        ));
    }

    sections.join("\n\n")
}

pub fn render_tool_signature(tool: &ToolDeclaration, options: &RenderToolOptions) -> String {
    let max_chars = options.input_max_chars.unwrap_or(DEFAULT_INPUT_SCHEMA_MAX_CHARS);
    let input = match &tool.input_schema {
        None => "unknown".to_owned(),
        Some(schema) => schema_to_type(
            schema,
            &SchemaToTypeOptions {
                max_chars: Some(max_chars),
            },
        ),
    };
    let output = render_tool_output_type(tool.output_schema.as_ref());
    format!(
        "{}(args: {input}): Promise<{output}>;",
        to_codemode_identifier(&tool.name)
    )
}

pub fn render_tool_declaration(tool: &ToolDeclaration, options: &RenderToolOptions) -> String {
    format!(
        "declare const tools: {{ {} }};",
        render_tool_signature(tool, options)
    )
}

pub fn render_tool_sample(tool: &ToolDeclaration, options: &RenderToolOptions) -> String {
    let declaration = render_tool_declaration(tool, options);
    let desc = tool.description.as_deref().map(str::trim).unwrap_or("");
    format!("{desc}\n\ncodemode tool declaration:\n```ts\n{declaration}\n```")
}

pub fn render_tool_output_type(schema: Option<&Value>) -> String {
    match schema {
        None => "unknown".to_owned(),
        Some(s) => schema_to_type(s, &SchemaToTypeOptions::default()),
    }
}

pub fn schema_to_type(schema: &Value, options: &SchemaToTypeOptions) -> String {
    let mut ctx_tagged = TypeContext {
        root: schema,
        resolving: BTreeSet::new(),
        expansions: 0,
        tags: true,
    };
    let typed = to_type(schema, &mut ctx_tagged);
    let Some(max_chars) = options.max_chars else {
        return typed;
    };
    if utf16_len(&typed) <= max_chars {
        return typed;
    }
    let mut ctx_untagged = TypeContext {
        root: schema,
        resolving: BTreeSet::new(),
        expansions: 0,
        tags: false,
    };
    let untagged = to_type(schema, &mut ctx_untagged);
    if utf16_len(&untagged) <= max_chars {
        untagged
    } else {
        "unknown".to_owned()
    }
}

pub fn resolve_schema_ref<'a>(ref_str: &str, root: &'a Value) -> Option<&'a Value> {
    if ref_str != "#" && !ref_str.starts_with("#/") {
        return None;
    }
    let mut current = root;
    if ref_str.len() > 2 {
        for segment in ref_str[2..].split('/').filter(|s| !s.is_empty()) {
            let decoded = percent_decode_utf8(segment)?;
            let key = decoded.replace("~1", "/").replace("~0", "~");
            let obj = current.as_object()?;
            current = obj.get(&key)?;
        }
    }
    if current.is_boolean() || current.is_object() {
        Some(current)
    } else {
        None
    }
}

struct TypeContext<'a> {
    root: &'a Value,
    resolving: BTreeSet<String>,
    expansions: usize,
    tags: bool,
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    if !input.contains('%') {
        return Some(input.to_owned());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[idx + 1] as char).to_digit(16)?;
            let lo = (bytes[idx + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn render_global(head: &str, global: &GlobalDeclaration, indent: &str) -> String {
    let comment = doc_comment(global.description.as_deref(), indent);
    if let Some(sig) = &global.signature {
        return format!("{comment}{indent}{head}{sig};");
    }
    let input = match &global.input_schema {
        None => "unknown".to_owned(),
        Some(s) => schema_to_type(s, &SchemaToTypeOptions::default()),
    };
    let output = match &global.output_schema {
        None => "unknown".to_owned(),
        Some(s) => schema_to_type(s, &SchemaToTypeOptions::default()),
    };
    format!("{comment}{indent}{head}(args: {input}): Promise<{output}>;")
}

fn split_crlf_lines(text: &str) -> Vec<&str> {
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

fn doc_comment(description: Option<&str>, indent: &str) -> String {
    let text = description.map(str::trim).unwrap_or("");
    if text.is_empty() {
        return String::new();
    }
    let escaped = text.replace("*/", "*\\/");
    let lines = split_crlf_lines(&escaped);
    if lines.len() == 1 {
        return format!("{indent}/** {} */\n", lines[0]);
    }
    let body: Vec<String> = lines
        .into_iter()
        .map(|line| {
            if line.is_empty() {
                format!("{indent} *")
            } else {
                format!("{indent} * {line}")
            }
        })
        .collect();
    format!("{indent}/**\n{}\n{indent} */\n", body.join("\n"))
}

fn property_key(name: &str) -> String {
    if is_js_identifier(name) {
        name.to_owned()
    } else {
        serde_json::to_string(name).unwrap_or_else(|_| format!("\"{name}\""))
    }
}

fn union_types(types: impl IntoIterator<Item = String>) -> String {
    let mut unique: Vec<String> = Vec::new();
    for ty in types {
        if !unique.contains(&ty) {
            unique.push(ty);
        }
    }
    if unique.iter().any(|t| t == "unknown") {
        return "unknown".to_owned();
    }
    if unique.is_empty() {
        "never".to_owned()
    } else {
        unique.join(" | ")
    }
}

fn js_json_stringify(val: &Value) -> String {
    match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                format_js_number(f)
            } else {
                n.to_string()
            }
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(js_json_stringify).collect();
            format!("[{}]", inner.join(","))
        }
        Value::Object(map) => {
            let inner: Vec<String> = map
                .iter()
                .map(|(k, v)| {
                    let key_json =
                        serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\""));
                    format!("{key_json}:{}", js_json_stringify(v))
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        _ => serde_json::to_string(val).unwrap_or_else(|_| "unknown".to_owned()),
    }
}

fn format_js_number(f: f64) -> String {
    if !f.is_finite() {
        return "null".to_owned();
    }
    if f == 0.0 {
        return "0".to_owned();
    }
    if f.fract() == 0.0 && f.abs() < 1e21 {
        return format!("{f:.0}");
    }
    f.to_string()
}

fn to_type(schema: &Value, ctx: &mut TypeContext<'_>) -> String {
    match schema {
        Value::Bool(true) => return "unknown".to_owned(),
        Value::Bool(false) => return "never".to_owned(),
        Value::Object(_) => {}
        _ => return "unknown".to_owned(),
    }
    let Some(obj) = schema.as_object() else {
        return "unknown".to_owned();
    };

    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        if ctx.resolving.contains(ref_str) || ctx.expansions >= MAX_REF_EXPANSIONS {
            return "unknown".to_owned();
        }
        let Some(target) = resolve_schema_ref(ref_str, ctx.root) else {
            return "unknown".to_owned();
        };
        ctx.expansions += 1;
        ctx.resolving.insert(ref_str.to_owned());
        let result = to_type(target, ctx);
        ctx.resolving.remove(ref_str);
        return result;
    }

    if let Some(const_val) = obj.get("const") {
        return js_json_stringify(const_val);
    }

    if let Some(Value::Array(enum_vals)) = obj.get("enum") {
        return union_types(enum_vals.iter().map(js_json_stringify));
    }

    let variants = obj
        .get("anyOf")
        .and_then(Value::as_array)
        .or_else(|| obj.get("oneOf").and_then(Value::as_array));
    if let Some(variants) = variants {
        let rendered: Vec<String> = variants.iter().map(|v| to_type(v, ctx)).collect();
        return union_types(rendered);
    }

    if let Some(Value::Array(all_of)) = obj.get("allOf") {
        let parts: Vec<String> = all_of
            .iter()
            .map(|part| to_type(part, ctx))
            .filter(|part| part != "unknown")
            .collect();
        if parts.is_empty() {
            return "unknown".to_owned();
        }
        return parts
            .into_iter()
            .map(|part| {
                if part.contains(" | ") {
                    format!("({part})")
                } else {
                    part
                }
            })
            .collect::<Vec<_>>()
            .join(" & ");
    }

    if let Some(Value::Array(types)) = obj.get("type") {
        let rendered: Vec<String> = types
            .iter()
            .map(|entry| {
                let mut cloned = obj.clone();
                cloned.insert("type".to_owned(), entry.clone());
                to_type(&Value::Object(cloned), ctx)
            })
            .collect();
        return union_types(rendered);
    }

    match obj.get("type") {
        Some(Value::String(ty)) => match ty.as_str() {
            "string" => "string".to_owned(),
            "number" | "integer" => "number".to_owned(),
            "boolean" => "boolean".to_owned(),
            "null" => "null".to_owned(),
            "array" => array_type(obj, ctx),
            "object" => object_type(obj, ctx),
            _ => "unknown".to_owned(),
        },
        None => {
            if obj.contains_key("properties")
                || obj.contains_key("additionalProperties")
                || obj.contains_key("required")
            {
                object_type(obj, ctx)
            } else if obj.contains_key("items") || obj.contains_key("prefixItems") {
                array_type(obj, ctx)
            } else {
                "unknown".to_owned()
            }
        }
        Some(_) => "unknown".to_owned(),
    }
}

fn array_type(obj: &Map<String, Value>, ctx: &mut TypeContext<'_>) -> String {
    if let Some(items) = obj.get("items")
        && !items.is_array()
    {
        return format!("Array<{}>", to_type(items, ctx));
    }
    let tuple = obj
        .get("prefixItems")
        .and_then(Value::as_array)
        .or_else(|| obj.get("items").and_then(Value::as_array));
    if let Some(tuple) = tuple
        && !tuple.is_empty()
    {
        let rendered: Vec<String> = tuple.iter().map(|item| to_type(item, ctx)).collect();
        return format!("[{}]", rendered.join(", "));
    }
    "unknown[]".to_owned()
}

fn is_line_terminator(ch: char) -> bool {
    matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}')
}

fn escape_line_terminators(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if is_line_terminator(ch) {
            out.push_str(&format!("\\u{:04x}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_lower_bound(keyword: &str) -> bool {
    matches!(
        keyword,
        "minimum" | "exclusiveMinimum" | "minLength" | "minItems"
    )
}

fn is_upper_bound(keyword: &str) -> bool {
    matches!(
        keyword,
        "maximum" | "exclusiveMaximum" | "maxLength" | "maxItems"
    )
}

fn normalize_draft04_bounds(schema: &Map<String, Value>) -> Map<String, Value> {
    let mut normalized = schema.clone();
    if normalized.get("exclusiveMinimum") == Some(&Value::Bool(true)) {
        if let Some(min) = normalized.remove("minimum") {
            normalized.insert("exclusiveMinimum".to_owned(), min);
        } else {
            normalized.remove("exclusiveMinimum");
        }
    }
    if normalized.get("exclusiveMaximum") == Some(&Value::Bool(true)) {
        if let Some(max) = normalized.remove("maximum") {
            normalized.insert("exclusiveMaximum".to_owned(), max);
        } else {
            normalized.remove("exclusiveMaximum");
        }
    }
    normalized
}

fn schema_has_integer_type(schema: &Map<String, Value>) -> bool {
    match schema.get("type") {
        Some(Value::String(s)) => s == "integer",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("integer")),
        _ => false,
    }
}

fn constraint_tags(schema: &Value) -> String {
    let Some(property) = schema.as_object() else {
        return String::new();
    };
    let variants = property
        .get("anyOf")
        .and_then(Value::as_array)
        .or_else(|| property.get("oneOf").and_then(Value::as_array));
    let branch_obj = variants.and_then(|list| {
        let non_null: Vec<&Value> = list
            .iter()
            .filter(|variant| {
                variant
                    .as_object()
                    .and_then(|o| o.get("type"))
                    .and_then(Value::as_str)
                    != Some("null")
            })
            .collect();
        if non_null.len() == 1 {
            non_null[0].as_object()
        } else {
            None
        }
    });

    let mut schemas = vec![normalize_draft04_bounds(property)];
    if let Some(branch) = branch_obj {
        schemas.push(normalize_draft04_bounds(branch));
    }

    let mut tags: Vec<String> = Vec::new();
    if schemas.iter().any(schema_has_integer_type) {
        tags.push("@integer".to_owned());
    }

    for &keyword in TAG_KEYWORDS {
        if is_lower_bound(keyword) || is_upper_bound(keyword) {
            let numbers: Vec<f64> = schemas
                .iter()
                .filter_map(|s| s.get(keyword).and_then(Value::as_f64))
                .collect();
            if numbers.is_empty() {
                continue;
            }
            let bound = if is_lower_bound(keyword) {
                numbers.into_iter().fold(f64::NEG_INFINITY, f64::max)
            } else {
                numbers.into_iter().fold(f64::INFINITY, f64::min)
            };
            tags.push(format!("@{keyword} {}", format_js_number(bound)));
            continue;
        }
        let mut seen: Vec<String> = Vec::new();
        for s in &schemas {
            let rendered = match s.get(keyword) {
                Some(Value::Number(n)) => n.as_f64().map(format_js_number),
                Some(Value::String(st)) => Some(st.clone()),
                _ => None,
            };
            if let Some(val) = rendered
                && !seen.contains(&val)
            {
                seen.push(val.clone());
                tags.push(format!("@{keyword} {val}"));
            }
        }
    }

    if schemas
        .iter()
        .any(|s| s.get("uniqueItems") == Some(&Value::Bool(true)))
    {
        tags.push("@uniqueItems".to_owned());
    }

    if let Some(default_val) = property.get("default")
        && !default_val.is_null()
    {
        tags.push(format!("@default {}", js_json_stringify(default_val)));
    }

    if property.get("deprecated") == Some(&Value::Bool(true)) {
        tags.push("@deprecated".to_owned());
    }

    tags.into_iter()
        .filter(|tag| utf16_len(tag) <= MAX_TAG_CHARS)
        .map(|tag| escape_line_terminators(&tag))
        .collect::<Vec<_>>()
        .join(" ")
}

fn object_type(obj: &Map<String, Value>, ctx: &mut TypeContext<'_>) -> String {
    let empty_props = Map::new();
    let properties = obj
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty_props);

    let required: BTreeSet<&str> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut names: Vec<&String> = properties.keys().collect();
    names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));

    let mut members: Vec<String> = names
        .iter()
        .map(|name| {
            let optional = if required.contains(name.as_str()) {
                ""
            } else {
                "?"
            };
            let prop_schema = &properties[*name];
            format!(
                "{}{optional}: {};",
                property_key(name),
                to_type(prop_schema, ctx)
            )
        })
        .collect();

    match obj.get("additionalProperties") {
        Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            members.push("[key: string]: unknown;".to_owned());
        }
        Some(additional) => {
            let ty = to_type(additional, ctx);
            members.push(format!("[key: string]: {ty};"));
        }
        None => {
            if names.is_empty() {
                members.push("[key: string]: unknown;".to_owned());
            }
        }
    }

    if members.is_empty() {
        return "{}".to_owned();
    }

    let comments: Vec<Vec<String>> = names
        .iter()
        .map(|name| {
            let prop = &properties[*name];
            let desc = prop
                .as_object()
                .and_then(|o| o.get("description"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let mut lines: Vec<String> = desc
                .split(is_line_terminator)
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            if ctx.tags {
                let tags = constraint_tags(prop);
                if !tags.is_empty() {
                    lines.push(tags);
                }
            }
            lines
        })
        .collect();

    if !comments.iter().any(|c| !c.is_empty()) {
        return format!("{{ {} }}", members.join(" "));
    }

    let mut lines = vec!["{".to_owned()];
    for (idx, comment) in comments.iter().enumerate() {
        for line in comment {
            lines.push(format!("{INDENT}// {line}"));
        }
        lines.push(format!(
            "{INDENT}{}",
            members[idx].replace('\n', &format!("\n{INDENT}"))
        ));
    }
    for member in members.iter().skip(names.len()) {
        lines.push(format!("{INDENT}{member}"));
    }
    lines.push("}".to_owned());
    lines.join("\n")
}
