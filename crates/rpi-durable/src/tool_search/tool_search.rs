use std::collections::BTreeMap;
use std::sync::Arc;

use rpi_foundation::JsonValue;
use rpi_schema::{JsonSchema, int_schema, obj_with, opt, req, str_schema, unknown_schema};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::errors::DurableError;
use crate::harness::agent::{agent_doc, resolve_agent};
use crate::harness::define::{define_extension, define_tool};
use crate::harness::types::{
    Extension, HarnessSettings, ToolControl, ToolExecuteContext, ToolExecutionResult,
    ToolRegistration, ToolReplayPolicy,
};
use crate::search::{SearchableDocument, rank_documents};
use crate::storage::BoxFuture;

pub const TOOL_SEARCH_TOOL_NAME: &str = "tool_search";
pub const MCP_INVOKE_TOOL_NAME: &str = "mcp_invoke";
pub const TOOL_SEARCH_EXTENSION_NAME: &str = "pi.tool-search";

#[derive(Debug, Clone, Default)]
pub struct ToolSearchOptions {
    pub default_limit: usize,
    pub max_limit: usize,
}

impl ToolSearchOptions {
    pub fn resolved_default_limit(&self) -> usize {
        if self.default_limit == 0 {
            5
        } else {
            self.default_limit
        }
    }

    pub fn resolved_max_limit(&self) -> usize {
        if self.max_limit == 0 {
            20
        } else {
            self.max_limit
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolSearchArgs {
    query: String,
    #[serde(default)]
    limit: Option<usize>,
}

/// Upstream `tool_search` tool: BM25-ranks registered tools and dynamically activates
/// discovered deferred tools via `control: { addTools }` (`AgentDoc.addedTools`).
pub fn create_tool_search_tool(options: ToolSearchOptions) -> ToolRegistration {
    let default_limit = options.resolved_default_limit();
    let max_limit = options.resolved_max_limit();

    let schema = obj_with(
        [
            ("query", req(str_schema())),
            ("limit", opt(int_schema())),
        ],
        Default::default(),
    );

    let mut tool = define_tool(
        TOOL_SEARCH_TOOL_NAME,
        "Search available deferred tools by keyword or capability and activate matching tools.",
        schema,
        move |args: ToolSearchArgs, ctx: ToolExecuteContext| async move {
            let limit = args.limit.unwrap_or(default_limit).clamp(1, max_limit);
            let agent_state = ctx
                .session
                .snapshot_conversation(agent_doc(), ctx.conversation_id, &ctx.context)
                .await?
                .unwrap_or_default();
            let resolved = resolve_agent(
                &agent_state,
                &ctx.registry,
                &HarnessSettings::default(),
            );

            let docs: Vec<SearchableDocument> = resolved
                .all_tools
                .values()
                .filter(|t| t.name != TOOL_SEARCH_TOOL_NAME)
                .map(|t| SearchableDocument::new(t.name.clone(), t.description.clone()))
                .collect();

            let hits = rank_documents(&args.query, &docs, limit);
            if hits.is_empty() {
                return Ok(ToolExecutionResult::text(format!(
                    "No tools matched query {:?}.",
                    args.query
                )));
            }

            let mut add_tools = Vec::new();
            let mut lines = Vec::new();
            for hit in &hits {
                if let Some(reg) = resolved.all_tools.get(hit) {
                    if !reg.default_active {
                        add_tools.push(reg.name.clone());
                    }
                    lines.push(format!("- {}: {}", reg.name, reg.description));
                }
            }
            add_tools.sort();
            add_tools.dedup();

            let mut res = ToolExecutionResult::text(format!(
                "Activated {} matching tool(s):\n{}",
                hits.len(),
                lines.join("\n")
            ))
            .with_details(serde_json::json!({
                "matches": hits,
                "addedTools": add_tools,
            }));

            if !add_tools.is_empty() {
                res = res.with_control(ToolControl {
                    add_tools: Some(add_tools),
                    stop_run: None,
                });
            }
            Ok(res)
        },
    );
    tool.replay = ToolReplayPolicy::Safe;
    tool
}

/// Creates an `Extension` registering `tool_search` alongside `deferred_tools` (`default_active = false`).
pub fn create_tool_search_extension(
    deferred_tools: Vec<ToolRegistration>,
    options: ToolSearchOptions,
) -> Extension {
    let mut ext = define_extension(TOOL_SEARCH_EXTENSION_NAME);
    ext.tools.push(create_tool_search_tool(options));
    for mut t in deferred_tools {
        t.default_active = false;
        ext.tools.push(t);
    }
    ext
}

// ─── KV-Cache-Preserving Static Discovery (`DeferredToolRouter`) ─────────────

/// Schema & metadata descriptor for a deferred external/MCP tool discovered via `tool_search`
/// and invoked via `mcp_invoke` **without** mutating the static top-level tool declaration list!
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeferredToolDescriptor {
    pub name: String,
    pub description: String,
    pub parameters: JsonSchema,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

/// Router trait for KV-cache-preserving static tool discovery (`tool_search` + `mcp_invoke`).
///
/// Keeping top-level tool declarations fixed (`tool_search` + `mcp_invoke`) avoids `pi.system`
/// `toolsAdded` churn so the LLM provider's prompt KV prefix cache stays 100% warm!
pub trait DeferredToolRouter: Send + Sync + 'static {
    fn search<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
        ctx: &'a ToolExecuteContext,
    ) -> BoxFuture<'a, Result<Vec<DeferredToolDescriptor>, DurableError>>;

    fn invoke<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: JsonValue,
        ctx: ToolExecuteContext,
    ) -> BoxFuture<'a, Result<ToolExecutionResult, DurableError>>;
}

/// Lock-free in-memory `DeferredToolRouter` backed by `tokio::sync::watch` for dynamic catalogs.
#[derive(Clone)]
pub struct InMemoryDeferredToolRouter {
    tx: Arc<watch::Sender<Arc<BTreeMap<String, ToolRegistration>>>>,
    rx: watch::Receiver<Arc<BTreeMap<String, ToolRegistration>>>,
}

impl Default for InMemoryDeferredToolRouter {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl InMemoryDeferredToolRouter {
    pub fn new(tools: Vec<ToolRegistration>) -> Self {
        let mut map = BTreeMap::new();
        for t in tools {
            map.insert(t.name.clone(), t);
        }
        let (tx, rx) = watch::channel(Arc::new(map));
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn upsert_tool(&self, tool: ToolRegistration) {
        let mut next = (**self.rx.borrow()).clone();
        next.insert(tool.name.clone(), tool);
        let _ = self.tx.send(Arc::new(next));
    }
}

impl DeferredToolRouter for InMemoryDeferredToolRouter {
    fn search<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
        _ctx: &'a ToolExecuteContext,
    ) -> BoxFuture<'a, Result<Vec<DeferredToolDescriptor>, DurableError>> {
        Box::pin(async move {
            let snap = self.rx.borrow().clone();
            let docs: Vec<SearchableDocument> = snap
                .values()
                .map(|t| SearchableDocument::new(t.name.clone(), t.description.clone()))
                .collect();
            let hits = rank_documents(query, &docs, limit);
            let mut out = Vec::with_capacity(hits.len());
            for name in hits {
                if let Some(t) = snap.get(&name) {
                    out.push(DeferredToolDescriptor {
                        name: t.name.clone(),
                        description: t.description.clone(),
                        parameters: crate::harness::json::canonicalize_json_value(&t.parameters),
                        server: None,
                    });
                }
            }
            Ok(out)
        })
    }

    fn invoke<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: JsonValue,
        ctx: ToolExecuteContext,
    ) -> BoxFuture<'a, Result<ToolExecutionResult, DurableError>> {
        let target_name = tool_name.to_owned();
        Box::pin(async move {
            let snap = self.rx.borrow().clone();
            let Some(reg) = snap.get(&target_name).cloned() else {
                return Ok(ToolExecutionResult::error_text(format!(
                    "Deferred tool \"{target_name}\" not found"
                )));
            };
            let coerced = match rpi_ai::utils::validate_and_coerce(
                &reg.name,
                &reg.parameters,
                &arguments,
                None,
            ) {
                Ok(v) => v,
                Err(err) => return Ok(ToolExecutionResult::error_text(err)),
            };
            match (reg.execute)(coerced, ctx).await? {
                crate::harness::types::ToolExecutionOutcome::Completed(res) => Ok(res),
                crate::harness::types::ToolExecutionOutcome::Parked(park) => {
                    Err(DurableError::custom(format!(
                        "Deferred tool \"{target_name}\" requested park: {}",
                        park.reason
                    )))
                }
                crate::harness::types::ToolExecutionOutcome::WaitOnChildren(_) => {
                    Err(DurableError::custom(format!(
                        "Deferred tool \"{target_name}\" cannot wait on children directly"
                    )))
                }
            }
        })
    }
}

/// Static KV-cache-preserving `tool_search` returning full JSON schemas in tool output
/// WITHOUT emitting `control.addTools` (zero `pi.system` mutation!).
pub fn create_static_tool_search_tool(
    router: Arc<dyn DeferredToolRouter>,
    options: ToolSearchOptions,
) -> ToolRegistration {
    let default_limit = options.resolved_default_limit();
    let max_limit = options.resolved_max_limit();
    let schema = obj_with(
        [
            ("query", req(str_schema())),
            ("limit", opt(int_schema())),
        ],
        Default::default(),
    );

    let mut tool = define_tool(
        TOOL_SEARCH_TOOL_NAME,
        "Search deferred tools by keyword and inspect their parameter schemas for `mcp_invoke`.",
        schema,
        move |args: ToolSearchArgs, ctx: ToolExecuteContext| {
            let router = Arc::clone(&router);
            async move {
                let limit = args.limit.unwrap_or(default_limit).clamp(1, max_limit);
                let descriptors = router.search(&args.query, limit, &ctx).await?;
                if descriptors.is_empty() {
                    return Ok(ToolExecutionResult::text(format!(
                        "No deferred tools matched query {:?}.",
                        args.query
                    )));
                }
                let formatted = serde_json::to_string_pretty(&descriptors)
                    .unwrap_or_else(|_| "[]".to_owned());
                Ok(ToolExecutionResult::text(formatted).with_details(serde_json::json!({
                    "tools": descriptors,
                })))
            }
        },
    );
    tool.replay = ToolReplayPolicy::Safe;
    tool
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpInvokeArgs {
    tool: String,
    #[serde(default = "empty_json_object_val")]
    arguments: JsonValue,
}

fn empty_json_object_val() -> JsonValue {
    JsonValue::Object(serde_json::Map::new())
}

/// Static KV-cache-preserving `mcp_invoke` proxy tool routing calls through `DeferredToolRouter`.
pub fn create_mcp_invoke_tool(router: Arc<dyn DeferredToolRouter>) -> ToolRegistration {
    let schema = obj_with(
        [
            ("tool", req(str_schema())),
            ("arguments", opt(unknown_schema())),
        ],
        Default::default(),
    );

    define_tool(
        MCP_INVOKE_TOOL_NAME,
        "Invoke a deferred tool discovered via `tool_search` by passing its `tool` name and `arguments`.",
        schema,
        move |args: McpInvokeArgs, ctx: ToolExecuteContext| {
            let router = Arc::clone(&router);
            async move { router.invoke(&args.tool, args.arguments, ctx).await }
        },
    )
}

/// Creates a KV-cache-preserving `Extension` exposing static `tool_search` + `mcp_invoke`.
pub fn create_routed_tool_search_extension(
    router: Arc<dyn DeferredToolRouter>,
    options: ToolSearchOptions,
) -> Extension {
    let mut ext = define_extension(TOOL_SEARCH_EXTENSION_NAME);
    ext.tools
        .push(create_static_tool_search_tool(Arc::clone(&router), options));
    ext.tools.push(create_mcp_invoke_tool(router));
    ext
}
