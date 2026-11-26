use std::collections::BTreeMap;

use rpi_ai::utils::{declarations_equal, get_current_system_message, get_current_tools};
use rpi_ai::{Message, SystemContent, SystemMessage, Tool, ToolReference};
use rpi_foundation::Context;

use crate::entries::SYSTEM_ENTRY;
use crate::errors::DurableError;
use crate::harness::types::{PromptSectionContext, ResolvedAgent};
use crate::ids::ConversationId;
use crate::session::Session;
use crate::types::EntryDraft;

/// Rendered canonical system prompt sections and active tool declarations.
#[derive(Debug, Clone)]
pub struct RenderedPromptState {
    pub ordered_keys: Vec<String>,
    pub sections: BTreeMap<String, Option<String>>,
    pub full_text: String,
    pub tools: Vec<Tool>,
}

/// Evaluates all sections in canonical `(priority, key)` order and builds canonical `Tool` declarations.
pub async fn render_prompt_state(
    agent: &ResolvedAgent,
    conversation_id: ConversationId,
    session: &Session,
    context: &Context,
) -> Result<RenderedPromptState, DurableError> {
    let mut ordered_keys = Vec::with_capacity(agent.sections.len());
    let mut sections_map = BTreeMap::new();
    let mut blocks = Vec::new();

    for sec in &agent.sections {
        ordered_keys.push(sec.key.clone());
        let rendered = if let Some(explicit) = agent.section_overrides.get(&sec.key) {
            explicit.clone()
        } else {
            (sec.render)(PromptSectionContext {
                conversation_id,
                session: session.clone(),
                context: context.clone(),
            })
            .await?
        };

        let normalized = rendered.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        if let Some(ref text) = normalized {
            blocks.push(text.clone());
        }
        sections_map.insert(sec.key.clone(), normalized);
    }

    // `agent.active_tools` is already canonicalized and sorted by `tool.name`.
    let mut tools: Vec<Tool> = agent
        .active_tools
        .iter()
        .filter(|t| t.allows_model_caller())
        .map(crate::harness::types::ToolRegistration::to_declaration)
        .collect();
    tools.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(RenderedPromptState {
        ordered_keys,
        sections: sections_map,
        full_text: blocks.join("\n\n"),
        tools,
    })
}

/// Plans zero or one `pi.system` entry draft by diffing the rendered canonical prompt & tools
/// against the current transcript state.
///
/// Guarantees **zero spurious `pi.system` diff churn** when sections and tool declarations are unchanged.
pub fn plan_system_entry(
    existing_messages: &[Message],
    rendered: &RenderedPromptState,
    now_ms: i64,
) -> Option<EntryDraft> {
    let prev_sys = get_current_system_message(existing_messages);
    let prev_tools = get_current_tools(existing_messages);

    if prev_sys.is_none() && prev_tools.is_empty() {
        // Initial system entry: only emit if we have non-empty prompt or tools.
        if rendered.full_text.is_empty() && rendered.tools.is_empty() {
            return None;
        }
        let non_null_sections: BTreeMap<String, Option<String>> = rendered
            .sections
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let sys_msg = SystemMessage {
            content: SystemContent::Text(rendered.full_text.clone()),
            sections: if non_null_sections.is_empty() {
                None
            } else {
                Some(non_null_sections)
            },
            tools_added: if rendered.tools.is_empty() {
                None
            } else {
                Some(rendered.tools.clone())
            },
            tools_removed: None,
            timestamp: now_ms,
        };
        return Some(EntryDraft::new(SYSTEM_ENTRY.kind).with_model(vec![Message::System(sys_msg)]));
    }

    // Diff sections against previous system message.
    let mut changed_sections: BTreeMap<String, Option<String>> = BTreeMap::new();
    let prev_sections = prev_sys.as_ref().and_then(|s| s.sections.as_ref());

    if let Some(prev_map) = prev_sections {
        for (k, next_val) in &rendered.sections {
            let prev_val = prev_map.get(k).and_then(Clone::clone);
            if &prev_val != next_val {
                changed_sections.insert(k.clone(), next_val.clone());
            }
        }
        for (prev_k, prev_v) in prev_map {
            if prev_v.is_some() && !rendered.sections.contains_key(prev_k) {
                changed_sections.insert(prev_k.clone(), None);
            }
        }
    } else {
        let prev_text = prev_sys
            .as_ref()
            .map(|s| rpi_ai::utils::system_content_text(&s.content, "\n\n"))
            .unwrap_or_default();
        if prev_text != rendered.full_text {
            for (k, v) in &rendered.sections {
                if v.is_some() {
                    changed_sections.insert(k.clone(), v.clone());
                }
            }
        }
    }

    // Diff canonical tool declarations against `prev_tools`.
    let prev_by_name: BTreeMap<&str, &Tool> =
        prev_tools.iter().map(|t| (t.name.as_str(), t)).collect();
    let next_by_name: BTreeMap<&str, &Tool> = rendered
        .tools
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();

    let mut tools_added: Vec<Tool> = Vec::new();
    for tool in &rendered.tools {
        match prev_by_name.get(tool.name.as_str()) {
            Some(existing) if declarations_equal(existing, tool) => {}
            _ => tools_added.push(tool.clone()),
        }
    }

    let mut tools_removed: Vec<ToolReference> = Vec::new();
    for prev_tool in &prev_tools {
        if !next_by_name.contains_key(prev_tool.name.as_str()) {
            tools_removed.push(ToolReference {
                name: prev_tool.name.clone(),
            });
        }
    }

    let prev_full_text = prev_sys
        .as_ref()
        .map(|s| rpi_ai::utils::system_content_text(&s.content, "\n\n"))
        .unwrap_or_default();
    let text_changed = prev_full_text != rendered.full_text;

    if changed_sections.is_empty() && !text_changed && tools_added.is_empty() && tools_removed.is_empty() {
        return None;
    }

    let sys_msg = SystemMessage {
        content: SystemContent::Text(rendered.full_text.clone()),
        sections: if changed_sections.is_empty() {
            None
        } else {
            Some(changed_sections)
        },
        tools_added: if tools_added.is_empty() {
            None
        } else {
            Some(tools_added)
        },
        tools_removed: if tools_removed.is_empty() {
            None
        } else {
            Some(tools_removed)
        },
        timestamp: now_ms,
    };
    Some(EntryDraft::new(SYSTEM_ENTRY.kind).with_model(vec![Message::System(sys_msg)]))
}
