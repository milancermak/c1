use rpi_foundation::{JsonObject, JsonValue};
use rpi_schema::JsonSchema;

use crate::types::{Tool, ToolCall};

/// Validates and coerces arbitrary JSON arguments against `schema` using `rpi-schema`.
pub fn validate_and_coerce(
    tool_name: &str,
    schema: &JsonSchema,
    arguments: &JsonValue,
    arguments_error: Option<&str>,
) -> Result<JsonValue, String> {
    rpi_schema::validate_tool_arguments(tool_name, schema, arguments, arguments_error)
}

/// Validates and coerces `tool_call.arguments` against `tool.parameters` without mutating
/// the original `ToolCall` in the transcript, matching upstream `utils/validation.js`.
pub fn validate_tool_arguments(tool: &Tool, tool_call: &ToolCall) -> Result<JsonObject, String> {
    let args_value = JsonValue::Object(tool_call.arguments.clone());
    let coerced = validate_and_coerce(
        &tool.name,
        &tool.parameters,
        &args_value,
        tool_call.arguments_error.as_deref(),
    )?;
    match coerced {
        JsonValue::Object(obj) => Ok(obj),
        other => Err(format!(
            "Validation failed for tool \"{}\": expected object arguments, got {}",
            tool.name, other
        )),
    }
}

/// Finds `tool_call.name` in `tools` and validates + coerces its arguments.
pub fn validate_tool_call(tools: &[Tool], tool_call: &ToolCall) -> Result<JsonObject, String> {
    let Some(tool) = tools.iter().find(|t| t.name == tool_call.name) else {
        return Err(format!("Tool \"{}\" not found", tool_call.name));
    };
    validate_tool_arguments(tool, tool_call)
}
