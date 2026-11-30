use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{AnyModel, ClassifierModel, ImageModel, Model};

/// Embedded `catalog-filter.json` rules.
pub const DEFAULT_CATALOG_FILTER_JSON: &str = include_str!("../catalog-filter.json");

const ANTHROPIC_JSON: &str = include_str!("../data/anthropic.json");
const BASETEN_JSON: &str = include_str!("../data/baseten.json");
const CEREBRAS_JSON: &str = include_str!("../data/cerebras.json");
const CLOUDFLARE_AI_GATEWAY_JSON: &str = include_str!("../data/cloudflare-ai-gateway.json");
const DEEPSEEK_JSON: &str = include_str!("../data/deepseek.json");
const FIREWORKS_JSON: &str = include_str!("../data/fireworks.json");
const GITHUB_COPILOT_JSON: &str = include_str!("../data/github-copilot.json");
const GOOGLE_JSON: &str = include_str!("../data/google.json");
const GOOGLE_VERTEX_JSON: &str = include_str!("../data/google-vertex.json");
const GROQ_JSON: &str = include_str!("../data/groq.json");
const HUGGINGFACE_JSON: &str = include_str!("../data/huggingface.json");
const KIMI_CODING_JSON: &str = include_str!("../data/kimi-coding.json");
const META_JSON: &str = include_str!("../data/meta.json");
const MINIMAX_JSON: &str = include_str!("../data/minimax.json");
const MISTRAL_JSON: &str = include_str!("../data/mistral.json");
const MOONSHOTAI_JSON: &str = include_str!("../data/moonshotai.json");
const NVIDIA_JSON: &str = include_str!("../data/nvidia.json");
const OPENAI_JSON: &str = include_str!("../data/openai.json");
const OPENAI_CODEX_JSON: &str = include_str!("../data/openai-codex.json");
const OPENCODE_JSON: &str = include_str!("../data/opencode.json");
const OPENCODE_GO_JSON: &str = include_str!("../data/opencode-go.json");
const OPENROUTER_JSON: &str = include_str!("../data/openrouter.json");
const TOGETHER_JSON: &str = include_str!("../data/together.json");
const TYPESAFE_JSON: &str = include_str!("../data/typesafe.json");
const VERCEL_AI_GATEWAY_JSON: &str = include_str!("../data/vercel-ai-gateway.json");
const XAI_JSON: &str = include_str!("../data/xai.json");
const ZAI_JSON: &str = include_str!("../data/zai.json");

pub const EMBEDDED_PROVIDER_CATALOGS: [(&str, &str); 27] = [
    ("anthropic", ANTHROPIC_JSON),
    ("baseten", BASETEN_JSON),
    ("cerebras", CEREBRAS_JSON),
    ("cloudflare-ai-gateway", CLOUDFLARE_AI_GATEWAY_JSON),
    ("deepseek", DEEPSEEK_JSON),
    ("fireworks", FIREWORKS_JSON),
    ("github-copilot", GITHUB_COPILOT_JSON),
    ("google", GOOGLE_JSON),
    ("google-vertex", GOOGLE_VERTEX_JSON),
    ("groq", GROQ_JSON),
    ("huggingface", HUGGINGFACE_JSON),
    ("kimi-coding", KIMI_CODING_JSON),
    ("meta", META_JSON),
    ("minimax", MINIMAX_JSON),
    ("mistral", MISTRAL_JSON),
    ("moonshotai", MOONSHOTAI_JSON),
    ("nvidia", NVIDIA_JSON),
    ("openai", OPENAI_JSON),
    ("openai-codex", OPENAI_CODEX_JSON),
    ("opencode", OPENCODE_JSON),
    ("opencode-go", OPENCODE_GO_JSON),
    ("openrouter", OPENROUTER_JSON),
    ("together", TOGETHER_JSON),
    ("typesafe", TYPESAFE_JSON),
    ("vercel-ai-gateway", VERCEL_AI_GATEWAY_JSON),
    ("xai", XAI_JSON),
    ("zai", ZAI_JSON),
];

/// Declarative provider and model pruning filter loaded from `catalog-filter.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogFilter {
    #[serde(default)]
    pub active_providers: Vec<String>,
    #[serde(default)]
    pub drop_model_patterns: Vec<String>,
    #[serde(default)]
    pub keep_models: Vec<String>,
}

impl CatalogFilter {
    pub fn default_builtin() -> Result<Self, String> {
        Self::from_json_str(DEFAULT_CATALOG_FILTER_JSON)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        serde_json::from_str(raw).map_err(|e| format!("Invalid catalog-filter.json: {e}"))
    }

    pub fn is_provider_active(&self, provider: &str) -> bool {
        if self.active_providers.is_empty() {
            return true;
        }
        self.active_providers.iter().any(|p| p == provider)
    }

    pub fn is_model_allowed(&self, provider: &str, model_id: &str) -> bool {
        if !self.is_provider_active(provider) {
            return false;
        }
        let qualified = format!("{provider}/{model_id}");
        if self
            .keep_models
            .iter()
            .any(|k| k == model_id || k == &qualified)
        {
            return true;
        }

        let stripped_vendor = strip_vendor_prefix(model_id);
        for pattern in &self.drop_model_patterns {
            if glob_match(pattern, model_id) || glob_match(pattern, stripped_vendor) {
                return false;
            }
        }
        true
    }
}

fn strip_vendor_prefix(model_id: &str) -> &str {
    match model_id.rsplit_once('/') {
        Some((_, tail)) => tail,
        None => model_id,
    }
}

/// Simple `*` wildcard matcher (allocation-free, deterministic, no regex compilation overhead).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pat = pattern.as_bytes();
    let txt = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < txt.len() {
        if let Some(&pb) = pat.get(pi)
            && pb == txt[ti]
        {
            pi += 1;
            ti += 1;
        } else if pat.get(pi) == Some(&b'*') {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }

    while pat.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == pat.len()
}

/// Parsed and filtered provider model catalog.
#[derive(Debug, Clone, Default)]
pub struct FilteredCatalog {
    pub providers: BTreeMap<String, Vec<AnyModel>>,
    pub dropped_count: usize,
}

impl FilteredCatalog {
    pub fn chat_models(&self, provider: Option<&str>) -> Vec<Model> {
        match provider {
            Some(pid) => self
                .providers
                .get(pid)
                .map(|list| list.iter().filter_map(|m| m.as_chat().cloned()).collect())
                .unwrap_or_default(),
            None => self
                .providers
                .values()
                .flat_map(|list| list.iter().filter_map(|m| m.as_chat().cloned()))
                .collect(),
        }
    }

    pub fn get_chat_model(&self, provider: &str, model_id: &str) -> Option<Model> {
        self.providers
            .get(provider)?
            .iter()
            .filter_map(AnyModel::as_chat)
            .find(|m| m.id == model_id)
            .cloned()
    }

    pub fn all_models(&self, provider: Option<&str>) -> Vec<AnyModel> {
        match provider {
            Some(pid) => self.providers.get(pid).cloned().unwrap_or_default(),
            None => self.providers.values().flatten().cloned().collect(),
        }
    }

    pub fn provider_ids(&self) -> BTreeSet<String> {
        self.providers.keys().cloned().collect()
    }
}

/// Parses one upstream `providers/data/<provider>.json` document, applying `filter`.
pub fn parse_provider_catalog_json(
    provider: &str,
    raw_json: &str,
    filter: &CatalogFilter,
) -> Result<(Vec<AnyModel>, usize), String> {
    if !filter.is_provider_active(provider) {
        return Ok((Vec::new(), 0));
    }

    let groups: BTreeMap<String, BTreeMap<String, Value>> = serde_json::from_str(raw_json)
        .map_err(|e| format!("Failed parsing catalog JSON for {provider}: {e}"))?;

    let mut kept = Vec::new();
    let mut dropped = 0usize;

    for entries in groups.into_values() {
        for (_key, entry_val) in entries {
            let (model_id, kind) = {
                let Some(obj) = entry_val.as_object() else {
                    continue;
                };
                let Some(id_str) = obj.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if !filter.is_model_allowed(provider, id_str) {
                    dropped += 1;
                    continue;
                }
                let kind_str = obj.get("type").and_then(Value::as_str).unwrap_or("chat");
                (id_str.to_owned(), kind_str.to_owned())
            };
            match kind.as_str() {
                "chat" => {
                    let chat: Model = serde_json::from_value(entry_val).map_err(|e| {
                        format!("Failed deserializing chat model {provider}/{model_id}: {e}")
                    })?;
                    kept.push(AnyModel::Chat(chat));
                }
                "image" => {
                    let img: ImageModel = serde_json::from_value(entry_val).map_err(|e| {
                        format!("Failed deserializing image model {provider}/{model_id}: {e}")
                    })?;
                    kept.push(AnyModel::Image(img));
                }
                "classifier" => {
                    let cls: ClassifierModel =
                        serde_json::from_value(entry_val).map_err(|e| {
                            format!(
                                "Failed deserializing classifier model {provider}/{model_id}: {e}"
                            )
                        })?;
                    kept.push(AnyModel::Classifier(cls));
                }
                _ => {
                    // Forward-compatible: ignore unknown model types introduced by newer catalogs.
                }
            }
        }
    }

    Ok((kept, dropped))
}

/// Loads all embedded upstream provider catalogs filtered by `filter`.
pub fn load_catalog_with_filter(filter: &CatalogFilter) -> Result<FilteredCatalog, String> {
    let mut providers = BTreeMap::new();
    let mut dropped_count = 0usize;

    for (provider, raw_json) in EMBEDDED_PROVIDER_CATALOGS {
        if !filter.is_provider_active(provider) {
            continue;
        }
        let (models, dropped) = parse_provider_catalog_json(provider, raw_json, filter)?;
        dropped_count += dropped;
        providers.insert(provider.to_owned(), models);
    }

    Ok(FilteredCatalog {
        providers,
        dropped_count,
    })
}

/// Loads the default built-in filtered catalog using `crates/rpi-ai/catalog-filter.json`.
pub fn load_builtin_catalog() -> Result<FilteredCatalog, String> {
    let filter = CatalogFilter::default_builtin()?;
    load_catalog_with_filter(&filter)
}
