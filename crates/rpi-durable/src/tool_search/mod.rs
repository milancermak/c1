#[allow(clippy::module_inception)]
pub mod tool_search;

pub use tool_search::{
    DeferredToolDescriptor, DeferredToolRouter, InMemoryDeferredToolRouter, MCP_INVOKE_TOOL_NAME,
    TOOL_SEARCH_EXTENSION_NAME, TOOL_SEARCH_TOOL_NAME, ToolSearchOptions, create_mcp_invoke_tool,
    create_routed_tool_search_extension, create_static_tool_search_tool,
    create_tool_search_extension, create_tool_search_tool,
};
