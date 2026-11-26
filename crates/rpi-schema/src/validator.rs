use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value;

use crate::JsonSchema;
use crate::checks::EvalContext;
use crate::coerce::coerce_value;
use crate::explain::explain_errors;
pub use crate::explain::ValidationError;
use crate::formats::{FormatFn, builtin_formats};
use crate::resolver::{DEFAULT_BASE, Resolver, SchemaDraft, UnresolvedRefPolicy};

#[derive(Clone, Default)]
pub struct CompileOptions {
    pub draft: SchemaDraft,
    pub coerce: bool,
    pub unresolved_refs: UnresolvedRefPolicy,
    pub enable_builtin_formats: bool,
    pub custom_formats: BTreeMap<String, FormatFn>,
    pub schemas: BTreeMap<String, JsonSchema>,
}

impl fmt::Debug for CompileOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompileOptions")
            .field("draft", &self.draft)
            .field("coerce", &self.coerce)
            .field("unresolved_refs", &self.unresolved_refs)
            .field("enable_builtin_formats", &self.enable_builtin_formats)
            .field("custom_formats_len", &self.custom_formats.len())
            .field("schemas_len", &self.schemas.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaCompileError(pub String);

impl fmt::Display for SchemaCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SchemaCompileError {}

#[derive(Debug, Clone, PartialEq)]
pub enum ParseResult {
    Ok(Value),
    Err(Vec<ValidationError>),
}

impl ParseResult {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(_))
    }

    pub fn into_result(self) -> Result<Value, Vec<ValidationError>> {
        match self {
            Self::Ok(v) => Ok(v),
            Self::Err(e) => Err(e),
        }
    }
}

#[derive(Clone)]
pub struct Validator {
    schema: JsonSchema,
    resolver: Resolver,
    formats: Option<BTreeMap<String, FormatFn>>,
    coerce_enabled: bool,
}

impl fmt::Debug for Validator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Validator")
            .field("coerce_enabled", &self.coerce_enabled)
            .finish()
    }
}

/// Compiles a JSON Schema into a `Validator` (`@earendil-works/pi-schema`).
pub fn compile(schema: JsonSchema, options: CompileOptions) -> Result<Validator, SchemaCompileError> {
    let mut resolver = Resolver::new(
        schema.clone(),
        options.draft,
        options.unresolved_refs,
        &options.schemas,
    );
    if options.unresolved_refs == UnresolvedRefPolicy::Error {
        verify_refs(&schema, DEFAULT_BASE, &mut resolver).map_err(SchemaCompileError)?;
    }

    let formats = if options.enable_builtin_formats || !options.custom_formats.is_empty() {
        let mut map = if options.enable_builtin_formats {
            builtin_formats()
        } else {
            BTreeMap::new()
        };
        for (k, f) in options.custom_formats {
            map.insert(k, f);
        }
        Some(map)
    } else {
        None
    };

    Ok(Validator {
        schema,
        resolver,
        formats,
        coerce_enabled: options.coerce,
    })
}

fn verify_refs(node: &Value, base: &str, resolver: &mut Resolver) -> Result<(), String> {
    let Some(obj) = node.as_object() else {
        return Ok(());
    };
    let current_base = resolver.base_for(node, base);
    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        let _ = resolver.resolve(ref_str, &current_base)?;
    }
    for sub in obj.values() {
        match sub {
            Value::Object(_) => verify_refs(sub, &current_base, resolver)?,
            Value::Array(list) => {
                for item in list {
                    verify_refs(item, &current_base, resolver)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl Validator {
    pub fn schema(&self) -> &JsonSchema {
        &self.schema
    }

    pub fn check(&self, value: &Value) -> bool {
        let mut resolver = self.resolver.clone();
        EvalContext::new(&mut resolver, self.formats.as_ref()).check_node(
            &self.schema,
            DEFAULT_BASE,
            value,
        )
    }

    pub fn errors(&self, value: &Value) -> Vec<ValidationError> {
        if self.check(value) {
            return Vec::new();
        }
        let mut resolver = self.resolver.clone();
        explain_errors(&self.schema, &mut resolver, self.formats.as_ref(), value)
    }

    pub fn validate(&self, value: &Value) -> ParseResult {
        if self.check(value) {
            ParseResult::Ok(value.clone())
        } else {
            ParseResult::Err(self.errors(value))
        }
    }

    pub fn coerce(&self, value: &Value) -> Value {
        let mut resolver = self.resolver.clone();
        coerce_value(&self.schema, &mut resolver, self.formats.as_ref(), value)
    }

    pub fn parse(&self, value: &Value) -> ParseResult {
        if self.coerce_enabled {
            let coerced = self.coerce(value);
            self.validate(&coerced)
        } else {
            self.validate(value)
        }
    }
}

/// Converts a JSON Pointer error path (`/edits/0/oldText`) into dotted tool-error notation
/// (`edits.0.oldText`, or `root` when empty), matching `@earendil-works/pi-ai/utils/validation`.
pub fn format_validation_path(pointer: &str) -> String {
    if pointer.is_empty() {
        return "root".to_owned();
    }
    pointer
        .strip_prefix('/')
        .unwrap_or(pointer)
        .split('/')
        .map(|seg| seg.replace("~1", "/").replace("~0", "~"))
        .collect::<Vec<_>>()
        .join(".")
}

/// Validates and coerces LLM tool-call arguments against `parameters_schema`, formatting
/// human/model-legible errors identically to `@earendil-works/pi-ai/utils/validation`.
pub fn validate_tool_arguments(
    tool_name: &str,
    parameters_schema: &JsonSchema,
    arguments: &Value,
    arguments_error: Option<&str>,
) -> Result<Value, String> {
    if let Some(raw_err) = arguments_error {
        return Err(format!("Invalid arguments for tool \"{tool_name}\": {raw_err}"));
    }
    let validator = compile(
        parameters_schema.clone(),
        CompileOptions {
            coerce: true,
            enable_builtin_formats: true,
            unresolved_refs: UnresolvedRefPolicy::Reject,
            ..CompileOptions::default()
        },
    )
    .map_err(|e| format!("Validation failed for tool \"{tool_name}\": {e}"))?;

    match validator.parse(arguments) {
        ParseResult::Ok(coerced) => Ok(coerced),
        ParseResult::Err(errors) => {
            let bullets = errors
                .iter()
                .map(|err| format!("  - {}: {}", format_validation_path(&err.path), err.message))
                .collect::<Vec<_>>()
                .join("\n");
            let pretty_args =
                serde_json::to_string_pretty(arguments).unwrap_or_else(|_| "null".to_owned());
            Err(format!(
                "Validation failed for tool \"{tool_name}\":\n{bullets}\n\nReceived arguments:\n{pretty_args}"
            ))
        }
    }
}
