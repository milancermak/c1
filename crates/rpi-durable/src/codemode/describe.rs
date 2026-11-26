use rpi_codemode::{
    GlobalDeclaration, RenderDeclarationsOptions, ToolDeclaration, render_declarations,
    to_codemode_identifier,
};

use crate::codemode::models::CodemodeGlobal;
use crate::harness::types::ToolRegistration;

pub const CODEMODE_TOOL_NAME: &str = "codemode";

/// Renders TypeScript ambient declarations and usage instructions for `codemode` prompt sections.
pub fn render_codemode_prompt_section(
    tools: &[ToolRegistration],
    globals: &[CodemodeGlobal],
) -> String {
    let mut tool_decls: Vec<ToolDeclaration> = tools
        .iter()
        .filter(|t| t.name != CODEMODE_TOOL_NAME && t.allows_tool_caller())
        .map(|t| {
            ToolDeclaration::new(t.name.clone())
                .with_description(t.description.clone())
                .with_input_schema(crate::harness::json::canonicalize_json_value(&t.parameters))
        })
        .collect();
    tool_decls.sort_by(|a, b| {
        to_codemode_identifier(&a.name)
            .cmp(&to_codemode_identifier(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut global_decls: Vec<GlobalDeclaration> =
        globals.iter().map(CodemodeGlobal::to_declaration).collect();
    global_decls.sort_by(|a, b| a.name.cmp(&b.name));

    let rendered = render_declarations(&RenderDeclarationsOptions {
        tools: tool_decls,
        globals: global_decls,
    });

    format!(
        "## Code Mode (`codemode`)\n\
         Write async JavaScript using `await tools.<name>(args)` to orchestrate multiple tool calls, \
         `store(key, value)` / `load(key)` to persist JSON state across turns, and `text(...)` or `return` to emit output.\n\n\
         ```ts\n{rendered}\n```"
    )
}
