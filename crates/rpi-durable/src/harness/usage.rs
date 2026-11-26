use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use rpi_ai::Usage;
use rpi_foundation::{JsonObject, JsonValue};
use serde::{Deserialize, Serialize};

use crate::documents::{DocSpec, DocToken, latest_semantics};
use crate::types::DocumentForkPolicy;

pub const USAGE_DOC_KIND: &str = "pi.usage";

/// Cumulative conversation token & cost usage across models and tools (`pi.usage` v1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageState {
    #[serde(default)]
    pub models: BTreeMap<String, Usage>,
    #[serde(default)]
    pub tools: BTreeMap<String, Usage>,
}

/// Returns the singleton `pi.usage` conversation document token.
pub fn usage_doc() -> &'static DocToken<UsageState> {
    static DOC: OnceLock<DocToken<UsageState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: USAGE_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("models".to_owned(), JsonValue::Object(JsonObject::new()));
                root.insert("tools".to_owned(), JsonValue::Object(JsonObject::new()));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| true),
        })
    })
}

pub fn empty_usage() -> Usage {
    Usage::default()
}

pub fn add_usage(target: &mut Usage, delta: &Usage) {
    target.input = target.input.saturating_add(delta.input);
    target.output = target.output.saturating_add(delta.output);
    target.cache_read = target.cache_read.saturating_add(delta.cache_read);
    target.cache_write = target.cache_write.saturating_add(delta.cache_write);
    if let Some(cw1h) = delta.cache_write_1h {
        target.cache_write_1h = Some(target.cache_write_1h.unwrap_or(0).saturating_add(cw1h));
    }
    if let Some(r) = delta.reasoning {
        target.reasoning = Some(target.reasoning.unwrap_or(0).saturating_add(r));
    }
    target.total_tokens = target.total_tokens.saturating_add(delta.total_tokens);
    target.cost.input += delta.cost.input;
    target.cost.output += delta.cost.output;
    target.cost.cache_read += delta.cost.cache_read;
    target.cost.cache_write += delta.cost.cache_write;
    target.cost.total += delta.cost.total;
}

pub fn add_usage_state(target: &mut UsageState, delta: &UsageState) {
    for (k, u) in &delta.models {
        let entry = target.models.entry(k.clone()).or_default();
        add_usage(entry, u);
    }
    for (k, u) in &delta.tools {
        let entry = target.tools.entry(k.clone()).or_default();
        add_usage(entry, u);
    }
}

pub fn model_usage_key(provider: &str, model_id: &str) -> String {
    format!("{provider}/{model_id}")
}

pub fn record_model_usage(state: &mut UsageState, provider: &str, model_id: &str, delta: &Usage) {
    let key = model_usage_key(provider, model_id);
    let slot = state.models.entry(key).or_default();
    add_usage(slot, delta);
}

pub fn record_tool_usage(state: &mut UsageState, tool_name: &str, delta: &Usage) {
    let slot = state.tools.entry(tool_name.to_owned()).or_default();
    add_usage(slot, delta);
}

pub fn total_usage(state: &UsageState) -> Usage {
    let mut sum = Usage::default();
    for u in state.models.values() {
        add_usage(&mut sum, u);
    }
    for u in state.tools.values() {
        add_usage(&mut sum, u);
    }
    sum
}
