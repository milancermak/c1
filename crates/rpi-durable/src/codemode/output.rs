use rpi_ai::{
    ImageContent, NestedToolCallRecord, NestedToolCalls, TextContent, ToolResultContentBlock, Usage,
};
use rpi_codemode::{CodemodeOutputItem, CodemodeResult};
use rpi_foundation::JsonValue;

use crate::harness::types::ToolExecutionResult;
use crate::truncate::{TruncateOptions, truncate_head};

/// Converts a settled `CodemodeResult` into a `ToolExecutionResult` with bounded text output
/// and structured `nestedCalls` metadata.
pub fn format_codemode_result(
    result: &CodemodeResult,
    nested_records: Vec<NestedToolCallRecord>,
    aggregated_usage: Option<Usage>,
) -> ToolExecutionResult {
    let mut blocks: Vec<ToolResultContentBlock> = Vec::new();
    let mut text_parts: Vec<String> = Vec::new();

    for item in &result.output {
        match item {
            CodemodeOutputItem::Text { text, .. } => {
                text_parts.push(text.clone());
            }
            CodemodeOutputItem::Image { data, mime_type } => {
                if !text_parts.is_empty() {
                    let joined = text_parts.join("\n");
                    let trunc = truncate_head(&joined, TruncateOptions::default());
                    blocks.push(ToolResultContentBlock::Text(TextContent::new(trunc.content)));
                    text_parts.clear();
                }
                blocks.push(ToolResultContentBlock::Image(ImageContent {
                    data: data.clone(),
                    mime_type: mime_type.clone(),
                }));
            }
        }
    }

    if let Some(ref val) = result.value
        && !val.is_null()
    {
        match val {
            JsonValue::String(s) => text_parts.push(s.clone()),
            other => {
                if let Ok(pretty) = serde_json::to_string_pretty(other) {
                    text_parts.push(pretty);
                }
            }
        }
    }

    if !result.ok
        && let Some(ref err) = result.error
    {
        if let Some(ref stack) = err.stack {
            text_parts.push(format!("{err}\n{stack}"));
        } else {
            text_parts.push(err.to_string());
        }
    }

    if !text_parts.is_empty() {
        let joined = text_parts.join("\n");
        let trunc = truncate_head(&joined, TruncateOptions::default());
        blocks.push(ToolResultContentBlock::Text(TextContent::new(trunc.content)));
    }

    if blocks.is_empty() {
        blocks.push(ToolResultContentBlock::Text(TextContent::new(
            if result.ok {
                "(completed with no output)"
            } else {
                "Execution failed"
            },
        )));
    }

    let nested_calls = NestedToolCalls {
        calls: nested_records,
        complete: result.ok,
    };

    let mut details = serde_json::Map::new();
    details.insert("ok".to_owned(), JsonValue::Bool(result.ok));
    if let Some(ref v) = result.value {
        details.insert("value".to_owned(), v.clone());
    }
    if let Ok(nc_json) = serde_json::to_value(&nested_calls) {
        details.insert("nestedCalls".to_owned(), nc_json);
    }

    let mut out = ToolExecutionResult {
        content: blocks,
        details: Some(JsonValue::Object(details)),
        is_error: !result.ok,
        usage: aggregated_usage,
        control: None,
        diagnostics: None,
    };
    if !result.ok {
        out.is_error = true;
    }
    out
}
