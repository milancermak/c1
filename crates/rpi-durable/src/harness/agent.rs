use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use rpi_foundation::JsonObject;

use crate::documents::{DocSpec, DocToken, rewindable_semantics};
use crate::errors::SessionError;
use crate::harness::registry_reader::RegistryReader;
use crate::harness::types::{
    AgentChange, AgentState, HarnessSettings, PromptSection, ResolvedAgent, ToolRegistration,
};
use crate::ids::ConversationId;
use crate::session::Tx;
use crate::types::DocumentForkPolicy;

pub const AGENT_DOC_KIND: &str = "pi.agent";

/// Returns the singleton `pi.agent` rewindable conversation document token.
pub fn agent_doc() -> &'static DocToken<AgentState> {
    static DOC: OnceLock<DocToken<AgentState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: AGENT_DOC_KIND.to_owned(),
            version: 1,
            semantics: rewindable_semantics(DocumentForkPolicy::AsOf),
            is_family: false,
            initial: Arc::new(|_seed| Ok(JsonObject::new())),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| true),
        })
    })
}

/// Initializes `pi.agent` for a newly created conversation using default extensions if not already set.
pub async fn init_conversation_agent(
    tx: &Tx,
    conversation_id: ConversationId,
    settings: &HarnessSettings,
) -> Result<AgentState, SessionError> {
    let mut guard = tx.conversation_doc(agent_doc(), conversation_id).await?;
    if guard.extensions.is_empty() && !settings.default_extensions.is_empty() {
        let mut exts = settings.default_extensions.clone();
        exts.sort();
        exts.dedup();
        guard.extensions = exts;
    }
    if guard.model.is_none()
        && let Some(ref default_model) = settings.default_model
    {
        guard.model = Some(default_model.clone());
    }
    let state = (*guard).clone();
    guard.flush()?;
    Ok(state)
}

/// Applies an `AgentChange` patch to `pi.agent`, canonicalizing list orderings to avoid diff churn.
pub async fn configure_agent(
    tx: &Tx,
    conversation_id: ConversationId,
    change: AgentChange,
) -> Result<AgentState, SessionError> {
    let mut guard = tx.conversation_doc(agent_doc(), conversation_id).await?;
    if let Some(model_opt) = change.model {
        guard.model = model_opt;
    }
    if let Some(thinking_opt) = change.thinking_level {
        guard.thinking_level = thinking_opt;
    }
    if let Some(retention_opt) = change.cache_retention {
        guard.cache_retention = retention_opt;
    }
    if let Some(transport_opt) = change.transport {
        guard.transport = transport_opt;
    }
    if let Some(parallel) = change.parallel_tool_calls {
        guard.parallel_tool_calls = Some(parallel);
    }
    if let Some(max_rounds) = change.max_tool_rounds {
        guard.max_tool_rounds = Some(max_rounds);
    }
    if let Some(mut exts) = change.extensions {
        exts.sort();
        exts.dedup();
        guard.extensions = exts;
    }
    if !change.add_tools.is_empty() {
        let mut added: BTreeSet<String> = guard.added_tools.iter().cloned().collect();
        let mut disabled: BTreeSet<String> = guard.disabled_tools.iter().cloned().collect();
        for name in change.add_tools {
            disabled.remove(&name);
            added.insert(name);
        }
        guard.added_tools = added.into_iter().collect();
        guard.disabled_tools = disabled.into_iter().collect();
    }
    if !change.disable_tools.is_empty() {
        let mut added: BTreeSet<String> = guard.added_tools.iter().cloned().collect();
        let mut disabled: BTreeSet<String> = guard.disabled_tools.iter().cloned().collect();
        for name in change.disable_tools {
            added.remove(&name);
            disabled.insert(name);
        }
        guard.added_tools = added.into_iter().collect();
        guard.disabled_tools = disabled.into_iter().collect();
    }
    for (key, value) in change.sections {
        guard.sections.insert(key, value);
    }
    let snapshot = (*guard).clone();
    guard.flush()?;
    Ok(snapshot)
}

/// Dynamically adds deferred tools to `pi.agent.addedTools` in canonical sorted order.
pub async fn add_agent_tools(
    tx: &Tx,
    conversation_id: ConversationId,
    names: &[String],
) -> Result<Vec<String>, SessionError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let mut guard = tx.conversation_doc(agent_doc(), conversation_id).await?;
    let mut added_set: BTreeSet<String> = guard.added_tools.iter().cloned().collect();
    let mut disabled_set: BTreeSet<String> = guard.disabled_tools.iter().cloned().collect();
    let mut newly_added = Vec::new();
    for name in names {
        disabled_set.remove(name);
        if added_set.insert(name.clone()) {
            newly_added.push(name.clone());
        }
    }
    guard.added_tools = added_set.into_iter().collect();
    guard.disabled_tools = disabled_set.into_iter().collect();
    guard.flush()?;
    newly_added.sort();
    Ok(newly_added)
}

/// Resolves the canonical `ResolvedAgent` from `AgentState`, `RegistryReader`, and `HarnessSettings`.
///
/// Enforces the **>90% KV Prefix-Cache Invariant**:
/// 1. Prompt sections are deduplicated by `key` and sorted strictly by `(priority, key)`.
/// 2. Active tools are deduplicated by `name` and sorted strictly by `name` (lexicographical order).
pub fn resolve_agent(
    state: &AgentState,
    registry: &RegistryReader,
    settings: &HarnessSettings,
) -> ResolvedAgent {
    let snap = registry.snapshot();

    let mut enabled_ext_names: BTreeSet<String> = if state.extensions.is_empty() {
        settings.default_extensions.iter().cloned().collect()
    } else {
        state.extensions.iter().cloned().collect()
    };
    // Ensure deterministic order regardless of registration/config order.
    let ordered_exts: Vec<String> = enabled_ext_names.iter().cloned().collect();
    let _ = &mut enabled_ext_names;

    let mut sections_by_key: BTreeMap<String, PromptSection> = snap.base_sections.clone();
    let mut all_tools: BTreeMap<String, ToolRegistration> = snap.base_tools.clone();
    let mut before_tool_hooks = Vec::new();
    let mut after_tool_hooks = Vec::new();

    for ext_name in &ordered_exts {
        if let Some(ext) = snap.extensions.get(ext_name) {
            for sec in &ext.sections {
                sections_by_key.insert(sec.key.clone(), sec.clone());
            }
            for tool in &ext.tools {
                all_tools.insert(tool.name.clone(), tool.clone());
            }
            if let Some(ref hook) = ext.before_tool {
                before_tool_hooks.push(Arc::clone(hook));
            }
            if let Some(ref hook) = ext.after_tool {
                after_tool_hooks.push(Arc::clone(hook));
            }
        }
    }

    // Apply explicit `AgentState.sections` overrides cleanly while preserving priority if already defined.
    for (key, override_val) in &state.sections {
        if override_val.is_some() && !sections_by_key.contains_key(key) {
            let text_clone = override_val.clone();
            sections_by_key.insert(
                key.clone(),
                PromptSection {
                    key: key.clone(),
                    priority: 0,
                    render: Arc::new(move |_ctx| {
                        let t = text_clone.clone();
                        Box::pin(async move { Ok(t) })
                    }),
                },
            );
        }
    }

    let mut sections: Vec<PromptSection> = sections_by_key.into_values().collect();
    sections.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.key.cmp(&b.key)));

    let added_set: BTreeSet<&str> = state.added_tools.iter().map(String::as_str).collect();
    let disabled_set: BTreeSet<&str> = state.disabled_tools.iter().map(String::as_str).collect();

    // `all_tools` is a `BTreeMap<String, ToolRegistration>`, so iteration is already strictly sorted by `name`!
    let active_tools: Vec<ToolRegistration> = all_tools
        .values()
        .filter(|tool| {
            !disabled_set.contains(tool.name.as_str())
                && (tool.default_active || added_set.contains(tool.name.as_str()))
        })
        .cloned()
        .collect();

    ResolvedAgent {
        state: state.clone(),
        model: state
            .model
            .clone()
            .or_else(|| settings.default_model.clone()),
        thinking_level: state
            .thinking_level
            .unwrap_or(settings.default_thinking_level),
        cache_retention: state
            .cache_retention
            .unwrap_or(settings.default_cache_retention),
        transport: state.transport.unwrap_or(settings.default_transport),
        parallel_tool_calls: state
            .parallel_tool_calls
            .unwrap_or(settings.default_parallel_tool_calls),
        max_tool_rounds: state.max_tool_rounds.unwrap_or(settings.max_tool_rounds),
        sections,
        section_overrides: state.sections.clone(),
        active_tools,
        all_tools,
        before_tool_hooks,
        after_tool_hooks,
    }
}
