use rpi_foundation::JsonObject;

use crate::models::clamp_thinking_level;
use crate::types::{
    Model, ModelThinkingLevel, SimpleStreamOptions, StreamOptions, ThinkingBudgets, ThinkingLevel,
    TranscriptContext,
};
use crate::utils::estimate::estimate_context_tokens;

const CONTEXT_SAFETY_TOKENS: u64 = 4096;
const CONTEXT_SAFETY_RATIO: f64 = 0.15;
const MIN_OUTPUT_WITH_RATIO_MARGIN: u64 = 32_768;
const MIN_MAX_TOKENS: u64 = 1;

/// Tokens always left for the answer when a thinking budget shares the response ceiling.
pub const MIN_ANSWER_TOKENS: u64 = 1024;

pub const DEFAULT_THINKING_BUDGET_MINIMAL: u32 = 1024;
pub const DEFAULT_THINKING_BUDGET_LOW: u32 = 2048;
pub const DEFAULT_THINKING_BUDGET_MEDIUM: u32 = 8192;
pub const DEFAULT_THINKING_BUDGET_HIGH: u32 = 16_384;

/// Fits `max_tokens` into `model.context_window`, leaving safety room for provider tokenizer variance.
pub fn clamp_max_tokens_to_context(
    model: &Model,
    context: &TranscriptContext,
    max_tokens: u64,
) -> u64 {
    if model.context_window == 0 {
        return max_tokens.max(MIN_MAX_TOKENS);
    }
    let input = estimate_context_tokens(&context.messages).tokens;
    let ratio_margin = ((input as f64) * CONTEXT_SAFETY_RATIO).ceil() as u64;
    let margin = CONTEXT_SAFETY_TOKENS.max(ratio_margin);

    let room_with_ratio = model
        .context_window
        .saturating_sub(input)
        .saturating_sub(margin);
    let room = if room_with_ratio < MIN_OUTPUT_WITH_RATIO_MARGIN {
        let fixed_room = model
            .context_window
            .saturating_sub(input)
            .saturating_sub(CONTEXT_SAFETY_TOKENS);
        MIN_OUTPUT_WITH_RATIO_MARGIN.min(fixed_room)
    } else {
        room_with_ratio
    };

    max_tokens.min(room.max(MIN_MAX_TOKENS))
}

/// Merges `model.sampling_params`, `model.sampling_params_by_thinking_level[effective]`, and
/// `request_params` in upstream precedence order.
pub fn resolve_sampling_params(
    model: &Model,
    thinking_level: ModelThinkingLevel,
    request_params: Option<&JsonObject>,
) -> Option<JsonObject> {
    let effective = clamp_thinking_level(model, thinking_level);
    let level_params = model
        .sampling_params_by_thinking_level
        .as_ref()
        .and_then(|map| map.get(&effective));

    if model.sampling_params.is_none() && level_params.is_none() && request_params.is_none() {
        return None;
    }

    let mut merged = JsonObject::new();
    if let Some(base) = &model.sampling_params {
        for (k, v) in base {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(per_level) = level_params {
        for (k, v) in per_level {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(req) = request_params {
        for (k, v) in req {
            merged.insert(k.clone(), v.clone());
        }
    }
    Some(merged)
}

/// Builds base `StreamOptions` from `SimpleStreamOptions`, clamping `max_tokens` to context window
/// and merging sampling parameters (`buildBaseOptions` in upstream `simple-options.js`).
pub fn build_base_options(
    model: &Model,
    context: &TranscriptContext,
    options: &SimpleStreamOptions,
    api_key_override: Option<&str>,
) -> StreamOptions {
    let thinking_level = options
        .reasoning
        .map_or(ModelThinkingLevel::Off, ModelThinkingLevel::from);
    let sampling_params = resolve_sampling_params(
        model,
        thinking_level,
        options.stream.sampling_params.as_ref(),
    );
    let requested_max = options.stream.max_tokens.unwrap_or(model.max_tokens);
    let max_tokens = clamp_max_tokens_to_context(model, context, requested_max);

    let mut base = options.stream.clone();
    base.sampling_params = sampling_params;
    base.max_tokens = Some(max_tokens);
    base.tool_choice = options.tool_choice.or(base.tool_choice);
    base.thinking_budgets = options
        .thinking_budgets
        .clone()
        .or(base.thinking_budgets);
    if let Some(key) = api_key_override.filter(|k| !k.is_empty()) {
        base.api_key = Some(key.to_owned());
    }
    base
}

/// Clamps `XHigh` and `Max` down to `High` for token-budget reasoning helpers (`clampReasoning` in upstream).
pub fn clamp_budget_reasoning_level(effort: ThinkingLevel) -> ThinkingLevel {
    match effort {
        ThinkingLevel::XHigh | ThinkingLevel::Max => ThinkingLevel::High,
        other => other,
    }
}

/// Resolves token budget for `reasoning_level` with optional `ThinkingBudgets` overrides.
pub fn thinking_budget_for_level(
    reasoning_level: ThinkingLevel,
    custom_budgets: Option<&ThinkingBudgets>,
) -> u64 {
    let clamped = clamp_budget_reasoning_level(reasoning_level);
    let custom = match clamped {
        ThinkingLevel::Minimal => custom_budgets.and_then(|b| b.minimal),
        ThinkingLevel::Low => custom_budgets.and_then(|b| b.low),
        ThinkingLevel::Medium => custom_budgets.and_then(|b| b.medium),
        ThinkingLevel::High => custom_budgets.and_then(|b| b.high),
        ThinkingLevel::XHigh => custom_budgets.and_then(|b| b.xhigh),
        ThinkingLevel::Max => custom_budgets.and_then(|b| b.max),
    };
    let default_val = match clamped {
        ThinkingLevel::Minimal => DEFAULT_THINKING_BUDGET_MINIMAL,
        ThinkingLevel::Low => DEFAULT_THINKING_BUDGET_LOW,
        ThinkingLevel::Medium => DEFAULT_THINKING_BUDGET_MEDIUM,
        ThinkingLevel::High | ThinkingLevel::XHigh | ThinkingLevel::Max => {
            DEFAULT_THINKING_BUDGET_HIGH
        }
    };
    u64::from(custom.unwrap_or(default_val))
}

/// Caps `thinking_budget` so at least `MIN_ANSWER_TOKENS` remain under `ceiling`.
pub fn clamp_thinking_budget_to_answer_room(thinking_budget: u64, ceiling: u64) -> u64 {
    thinking_budget.min(ceiling.saturating_sub(MIN_ANSWER_TOKENS))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdjustedThinkingMaxTokens {
    pub max_tokens: u64,
    pub thinking_budget: u64,
}

/// Adjusts `max_tokens` and `thinking_budget` for budget-based reasoning models.
pub fn adjust_max_tokens_for_thinking(
    base_max_tokens: Option<u64>,
    model_max_tokens: u64,
    reasoning_level: ThinkingLevel,
    custom_budgets: Option<&ThinkingBudgets>,
) -> AdjustedThinkingMaxTokens {
    let mut thinking_budget = thinking_budget_for_level(reasoning_level, custom_budgets);
    let max_tokens = match base_max_tokens {
        None => model_max_tokens,
        Some(base) => base.saturating_add(thinking_budget).min(model_max_tokens),
    };
    if max_tokens <= thinking_budget {
        thinking_budget = clamp_thinking_budget_to_answer_room(thinking_budget, max_tokens);
    }
    AdjustedThinkingMaxTokens {
        max_tokens,
        thinking_budget,
    }
}
