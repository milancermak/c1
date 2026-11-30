use serde::{Deserialize, Serialize};

use crate::models::{calculate_cost, clamp_thinking_level, get_supported_thinking_levels};
use crate::types::{
    Api, CacheRetention, Model, ModelThinkingLevel, StreamOptions, ThinkingLevel, Usage,
};

/// Default implicit prompt-cache TTL when a provider offers discounted cache reads
/// without advertising an explicit `model.prompt_cache` tier (5 minutes).
pub const DEFAULT_WARM_TTL_MS: u64 = 300_000;

/// Streaming warming never continues past 60 minutes after the originating real request.
pub const CACHE_WARMING_MAX_AGE_MS: u64 = 60 * 60_000;

/// Idle warming uses a 30-minute horizon.
pub const CACHE_WARMING_MAX_IDLE_AGE_MS: u64 = 30 * 60_000;

/// Minimum expected USD savings required before firing a cache-warming request.
pub const CACHE_WARMING_MINIMUM_EXPECTED_SAVINGS: f64 = 0.05;

/// Empirical probability that an idle session continues before cache expiry.
pub const CACHE_WARMING_IDLE_CONTINUATION_PROBABILITY: f64 = 0.15;

/// Explicit per-API KV prefix-cache invariants so callers and compaction forks never guess
/// which request fields bust provider prompt caches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiCacheRules {
    pub api: Api,
    /// True when setting `tool_choice: None` while keeping `tools` in the request preserves
    /// the cached prompt prefix. False on Anthropic Messages & Bedrock Converse.
    pub tool_choice_none_cache_safe: bool,
    /// True when top-level reasoning/thinking parameters form part of the cached prompt prefix.
    pub top_level_thinking_in_prefix: bool,
    /// Implicit fallback TTL in milliseconds when discounted cache reads exist.
    pub default_implicit_ttl_ms: u64,
}

impl ApiCacheRules {
    pub fn for_api(api: &Api) -> Self {
        let tool_choice_none_cache_safe = matches!(
            api,
            Api::OpenAiResponses
                | Api::OpenAiCodexResponses
                | Api::AzureOpenAiResponses
                | Api::OpenAiCompletions
                | Api::GoogleGenerativeAi
                | Api::GoogleGeminiCli
                | Api::GoogleVertex
                | Api::MistralConversations
        );
        let top_level_thinking_in_prefix = matches!(
            api,
            Api::AnthropicMessages
                | Api::OpenAiResponses
                | Api::OpenAiCodexResponses
                | Api::AzureOpenAiResponses
                | Api::OpenAiCompletions
        );
        Self {
            api: api.clone(),
            tool_choice_none_cache_safe,
            top_level_thinking_in_prefix,
            default_implicit_ttl_ms: DEFAULT_WARM_TTL_MS,
        }
    }

    pub fn for_model(model: &Model) -> Self {
        let mut rules = Self::for_api(&model.api);
        // DeepSeek's OpenAI-compatible chat template drops/rewrites the tools section when
        // `tool_choice: "none"` is sent, busting the KV prefix right after the system prompt.
        if is_deepseek_family(model) {
            rules.tool_choice_none_cache_safe = false;
        }
        rules
    }

    pub fn is_tool_choice_none_cache_safe(&self) -> bool {
        self.tool_choice_none_cache_safe
    }

    pub fn resolve_cache_safe_fork_reasoning(
        &self,
        model: &Model,
        active_thinking_level: Option<ModelThinkingLevel>,
        cold_serialized: bool,
    ) -> Option<ThinkingLevel> {
        resolve_cache_safe_fork_reasoning(model, active_thinking_level, cold_serialized)
    }

    pub fn prompt_cache_ttl_ms(
        &self,
        model: &Model,
        cache_retention: Option<CacheRetention>,
        cache_observed: bool,
    ) -> Option<u64> {
        prompt_cache_ttl_ms(model, cache_retention, cache_observed)
    }
}

/// Returns true only on models/APIs where `tool_choice: None` keeps `tools` intact and preserves
/// the message-level KV prefix cache.
pub fn is_tool_choice_none_cache_safe(model: &Model) -> bool {
    ApiCacheRules::for_model(model).tool_choice_none_cache_safe
}

fn is_deepseek_family(model: &Model) -> bool {
    let provider = model.provider.trim().to_ascii_lowercase();
    if provider == "deepseek" {
        return true;
    }
    let id = model.id.trim().to_ascii_lowercase();
    if id.starts_with("deepseek/") || id.starts_with("~deepseek/") || id.starts_with("deepseek") {
        return true;
    }
    model
        .compat
        .as_ref()
        .and_then(|c| c.thinking_format.as_deref())
        == Some("deepseek")
}

fn is_google_family(model: &Model) -> bool {
    let provider = model.provider.trim().to_ascii_lowercase();
    if provider == "google" || provider == "google-gemini-cli" || provider == "google-vertex" {
        return true;
    }
    let id = model.id.trim().to_ascii_lowercase();
    id.starts_with("google/")
        || id.starts_with("~google/")
        || id.starts_with("gemini")
        || id.starts_with("gemma")
}

/// Resolves the lowest reasoning level for a forked request (such as warm-prefix compaction)
/// without invalidating the active KV prefix cache.
pub fn resolve_cache_safe_fork_reasoning(
    model: &Model,
    active_thinking_level: Option<ModelThinkingLevel>,
    cold_serialized: bool,
) -> Option<ThinkingLevel> {
    if !model.reasoning {
        return None;
    }

    let supported = get_supported_thinking_levels(model);
    let off_explicitly_null = model
        .thinking_level_map
        .as_ref()
        .and_then(|m| m.get(&ModelThinkingLevel::Off))
        == Some(&None);
    let can_disable_thinking =
        supported.contains(&ModelThinkingLevel::Off) && !off_explicitly_null;
    let lowest_enabled = clamp_thinking_level(model, ModelThinkingLevel::Low).into_thinking_level();

    if cold_serialized {
        return if can_disable_thinking {
            None
        } else {
            lowest_enabled
        };
    }

    let active_is_off = matches!(active_thinking_level, None | Some(ModelThinkingLevel::Off));
    let supports_mid_convo_effort = matches!(
        model.api,
        Api::AnthropicMessages
            | Api::OpenAiResponses
            | Api::OpenAiCodexResponses
            | Api::AzureOpenAiResponses
    ) && model
        .compat
        .as_ref()
        .and_then(|c| c.supports_mid_convo_effort)
        == Some(true);

    if supports_mid_convo_effort {
        if active_is_off {
            if model.api == Api::AnthropicMessages && !can_disable_thinking {
                return lowest_enabled;
            }
            return None;
        }
        return lowest_enabled;
    }

    let completions_locks_thinking = model.api == Api::OpenAiCompletions
        && model
            .compat
            .as_ref()
            .and_then(|c| c.thinking_format.as_deref())
            .is_some_and(|fmt| {
                fmt == "deepseek"
                    || fmt == "zai"
                    || (fmt == "openrouter" && !is_google_family(model))
            });

    if matches!(
        model.api,
        Api::AnthropicMessages
            | Api::OpenAiResponses
            | Api::OpenAiCodexResponses
            | Api::AzureOpenAiResponses
    ) || completions_locks_thinking
    {
        let active = active_thinking_level?;
        if active == ModelThinkingLevel::Off {
            return None;
        }
        return clamp_thinking_level(model, active).into_thinking_level();
    }

    if can_disable_thinking {
        None
    } else {
        lowest_enabled
    }
}

/// Exact catalog TTL from `model.prompt_cache` for `retention`, matching upstream `getPromptCacheTtlMs`.
pub fn get_prompt_cache_ttl_ms(
    model: &Model,
    retention: Option<CacheRetention>,
) -> Option<u64> {
    let tier = retention.unwrap_or(CacheRetention::Short);
    let cache = model.prompt_cache.as_ref()?;
    let seconds = match tier {
        CacheRetention::None => return None,
        CacheRetention::Short => cache.short?,
        CacheRetention::Long => cache.long?,
    };
    Some(seconds.saturating_mul(1000))
}

/// Resolves effective prompt-cache TTL in milliseconds, falling back to `DEFAULT_WARM_TTL_MS`
/// when catalog pricing or observed responses confirm discounted cache reads.
pub fn prompt_cache_ttl_ms(
    model: &Model,
    cache_retention: Option<CacheRetention>,
    cache_observed: bool,
) -> Option<u64> {
    let retention = cache_retention.unwrap_or(CacheRetention::Short);
    if retention == CacheRetention::None {
        return None;
    }
    if let Some(explicit) = get_prompt_cache_ttl_ms(model, Some(retention))
        && explicit > 0
    {
        return Some(explicit);
    }
    if let Some(short_secs) = model.prompt_cache.as_ref().and_then(|c| c.short)
        && short_secs > 0
    {
        return Some(short_secs.saturating_mul(1000));
    }
    let has_catalog_discount = model.cost.input > 0.0
        && model.cost.cache_read > 0.0
        && model.cost.cache_read < model.cost.input;
    if has_catalog_discount || cache_observed {
        Some(DEFAULT_WARM_TTL_MS)
    } else {
        None
    }
}

/// Refresh at 90% of `ttl_ms` while preserving at least 10 seconds of safety margin.
pub fn get_cache_warming_delay_ms(ttl_ms: u64) -> Option<u64> {
    if ttl_ms <= 10_000 {
        return None;
    }
    let ninety_pct = ((ttl_ms as f64) * 0.9).floor() as u64;
    let margin_capped = ttl_ms.saturating_sub(10_000);
    Some(ninety_pct.min(margin_capped).max(1))
}

/// Whether replaying a request with `max_tokens = 1` preserves its cache entry.
pub fn is_cache_warming_replayable(model: &Model, reasoning: Option<ThinkingLevel>) -> bool {
    if reasoning.is_none() || model.api != Api::AnthropicMessages {
        return true;
    }
    model
        .compat
        .as_ref()
        .and_then(|c| c.force_adaptive_thinking)
        == Some(true)
}

/// Builds request options for a 1-token cache-warming replay without mutating thread state.
pub fn get_cache_warming_request_options(base: &StreamOptions) -> StreamOptions {
    let mut next = base.clone();
    next.max_tokens = Some(1);
    next.disable_continuation = true;
    next.max_retries = Some(0);
    next
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheWarmingPhase {
    Streaming,
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheWarmingAction {
    Warm,
    Stop,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheWarmingEvaluation {
    pub phase: CacheWarmingPhase,
    pub warm_cost: f64,
    pub miss_cost: f64,
    pub continuation_probability: f64,
    pub expected_savings: f64,
    pub economics_available: bool,
    pub action: CacheWarmingAction,
}

fn price_tokens(model: &Model, input: u64, output: u64, cache_read: u64, cache_write: u64) -> f64 {
    let mut usage = Usage {
        input,
        output,
        cache_read,
        cache_write,
        ..Usage::default()
    };
    calculate_cost(model, &mut usage).total
}

/// Evaluates whether sending a 1-token cache-warming request has positive expected value.
pub fn evaluate_cache_warming(
    model: &Model,
    prompt_tokens: u64,
    phase: CacheWarmingPhase,
) -> CacheWarmingEvaluation {
    let cache_hit_cost = price_tokens(model, 0, 0, prompt_tokens, 0);
    let cache_miss_cost = if model.cost.cache_write > 0.0 {
        price_tokens(model, 0, 0, 0, prompt_tokens)
    } else {
        price_tokens(model, prompt_tokens, 0, 0, 0)
    };
    let warm_cost = price_tokens(model, 0, 1, prompt_tokens, 0);
    let miss_cost = (cache_miss_cost - cache_hit_cost).max(0.0);
    let continuation_probability = match phase {
        CacheWarmingPhase::Idle => CACHE_WARMING_IDLE_CONTINUATION_PROBABILITY,
        CacheWarmingPhase::Streaming => 1.0,
    };
    let economics_available = prompt_tokens > 0 && (cache_hit_cost > 0.0 || cache_miss_cost > 0.0);
    let expected_savings = continuation_probability * miss_cost - warm_cost;
    let action = if expected_savings >= CACHE_WARMING_MINIMUM_EXPECTED_SAVINGS {
        CacheWarmingAction::Warm
    } else {
        CacheWarmingAction::Stop
    };
    CacheWarmingEvaluation {
        phase,
        warm_cost,
        miss_cost,
        continuation_probability,
        expected_savings,
        economics_available,
        action,
    }
}

/// Convenience predicate combining replayability and expected-savings evaluation.
pub fn should_warm_cache(
    model: &Model,
    prompt_tokens: u64,
    phase: CacheWarmingPhase,
    reasoning: Option<ThinkingLevel>,
) -> bool {
    is_cache_warming_replayable(model, reasoning)
        && evaluate_cache_warming(model, prompt_tokens, phase).action == CacheWarmingAction::Warm
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ModelCompat, ModelCost, ModelInputModality};

    fn sample_model(provider: &str, id: &str, api: Api, thinking_format: Option<&str>) -> Model {
        Model {
            id: id.to_owned(),
            name: id.to_owned(),
            api,
            provider: provider.to_owned(),
            base_url: "https://example.invalid/v1".to_owned(),
            reasoning: true,
            input: vec![ModelInputModality::Text],
            input_limits: None,
            cost: ModelCost::default(),
            headers: None,
            thinking_level_map: None,
            prompt_cache: None,
            context_window: 128_000,
            max_tokens: 16_384,
            sampling_params: None,
            sampling_params_by_thinking_level: None,
            compat: thinking_format.map(|fmt| ModelCompat {
                thinking_format: Some(fmt.to_owned()),
                ..ModelCompat::default()
            }),
        }
    }

    #[test]
    fn deepseek_models_disable_tool_choice_none_to_preserve_kv_prefix() {
        let or_deepseek = sample_model(
            "openrouter",
            "deepseek/deepseek-v4.1-flash",
            Api::OpenAiCompletions,
            Some("openrouter"),
        );
        let direct_deepseek = sample_model(
            "deepseek",
            "deepseek-chat",
            Api::OpenAiCompletions,
            Some("deepseek"),
        );
        let or_openai = sample_model(
            "openrouter",
            "openai/gpt-6-luna",
            Api::OpenAiCompletions,
            Some("openrouter"),
        );
        let anthropic = sample_model(
            "openrouter",
            "anthropic/claude-haiku-5.5",
            Api::AnthropicMessages,
            None,
        );

        assert!(!is_tool_choice_none_cache_safe(&or_deepseek));
        assert!(!ApiCacheRules::for_model(&or_deepseek).is_tool_choice_none_cache_safe());
        assert!(!is_tool_choice_none_cache_safe(&direct_deepseek));
        assert!(is_tool_choice_none_cache_safe(&or_openai));
        assert!(!is_tool_choice_none_cache_safe(&anthropic));
    }
}
