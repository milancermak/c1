//! Warm-prefix fork & cold-serialized SSSM compaction (`C1CompactionStrategy`),
//! ROI + `model.cost.tiers` pricing-cliff gate, deterministic Core state extraction,
//! and KV prefix-cache hit-rate telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use c1_proto::core::{
    CompactionDecisionView, CompactionStatusView, KvCacheTelemetryView, KvCacheTurnSampleView,
    ModelSelection,
};
use rpi_ai::utils::{
    calculate_context_tokens, estimate_message_tokens, get_current_system_message,
};
use rpi_ai::{
    Api, AssistantContentBlock, AssistantMessage, CacheRetention, Message, Model, ModelCostRates,
    Models, NestedToolCallStatus, SimpleStreamOptions, StopReason,
    StreamContext, StreamOptions, SystemMessage, TextContent, ToolCall, ToolChoice,
    ToolResultContentBlock, ToolResultMessage, Usage, UserContent, UserContentBlock, UserMessage,
    is_tool_choice_none_cache_safe, prompt_cache_ttl_ms, resolve_cache_safe_fork_reasoning,
    resolve_tier_rates,
};
use rpi_durable::{
    BoxFuture, COMPACTION_ENTRY, CompactionCheckContext, CompactionOutcome,
    CompactionPolicyOverrides, CompactionRunContext, CompactionStrategy, ContextEdit, ContextView,
    ConversationId, DocSpec, DocToken, DocumentForkPolicy, DurableError, EntryId, EntryRecord,
    HarnessSettings, ROOT_CONVERSATION_ID, SYSTEM_ENTRY, Session, USER_ENTRY, agent_doc,
    latest_semantics, select_cut,
};
use rpi_foundation::{JsonObject, JsonValue};
use regex::Regex;
use serde::{Deserialize, Serialize};

pub use crate::compaction_prompts::{
    COMPACTION_PROMPT_HEADERS, COMPACTION_PROMPT_TEMPLATES, CompactionPromptId,
    CompactionPromptSpec, LEGACY_CHECKPOINT_HEADER, ModelFamily, build_compaction_prompt,
    is_compaction_prompt_header, is_compaction_prompt_text, resolve_compaction_prompt_spec,
    resolve_model_family,
};
use crate::malleability::{StoredModuleSpec, c1_modules_doc};
use crate::shared::{C1_JOBS_DOC_KIND, extract_message_text, strip_c1_turn_tail_tags};

pub const C1_COMPACTION_DOC_KIND: &str = "c1.compaction";
pub const SSSM_CHECKPOINT_KIND: &str = "c1.sssm.checkpoint/1";
pub const KV_CACHE_ALERT_THRESHOLD: f64 = 0.85;
pub const KV_CACHE_MIN_ALERT_TOKENS: u64 = 256;

const CACHE_WARM_SAFETY_MARGIN_MS: u64 = 10_000;
const WARM_PREFIX_FORK_MIN_HEADROOM_TOKENS: u64 = 3_072;
pub const DEFAULT_RESERVE_TOKENS: u64 = 16_384;
pub const DEFAULT_KEEP_RECENT_TOKENS: u64 = 20_000;
pub const DEFAULT_BACKGROUND_TOKENS: u64 = 32_768;
const DEFAULT_SUMMARY_OUTPUT_TOKENS: u64 = 1_200;
const DEFAULT_REREAD_RISK_TOKENS: u64 = 500;
const ESTIMATED_CHECKPOINT_TOKENS: u64 = 1_400;
pub const MIN_TOKEN_REDUCTION: u64 = 4_000;
pub const MIN_TOKEN_REDUCTION_RATIO: f64 = 0.20;
const LOCAL_COMPACTION_MIN_TOKENS: u64 = 24_000;
const MAX_OPERATOR_MESSAGES: usize = 12;
const MAX_OPERATOR_MESSAGE_CHARS: usize = 1_500;
const MAX_OPERATOR_BLOCK_CHARS: usize = 6_000;
const MAX_ANCHOR_FILES: usize = 12;
const MAX_ANCHORS_PER_FILE: usize = 16;
const MAX_ANCHOR_LINE_CHARS: usize = 140;
const MAX_COMMAND_EXITS: usize = 15;
const MAX_COLD_TOOL_RESULT_CHARS: usize = 1_500;

pub const REQUIRED_CHECKPOINT_SECTIONS: &[&str] = &[
    "## Goal & Current Phase",
    "## Operator Decisions, Preferences & Constraints",
    "## Architectural Decisions & Confirmed Facts",
    "## Progress",
    "## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
    "## Open Questions & Blockers",
];

/// Execution strategy selected for context compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompactionMode {
    #[serde(rename = "warm_prefix_fork")]
    WarmPrefixFork,
    #[serde(rename = "cold_serialized")]
    ColdSerialized,
}

impl CompactionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarmPrefixFork => "warm_prefix_fork",
            Self::ColdSerialized => "cold_serialized",
        }
    }
}

impl std::fmt::Display for CompactionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Gate outcome strategy (`warm_prefix_fork`, `cold_serialized`, or `decline`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompactionGateStrategy {
    #[serde(rename = "warm_prefix_fork")]
    WarmPrefixFork,
    #[serde(rename = "cold_serialized")]
    ColdSerialized,
    #[serde(rename = "decline")]
    Decline,
}

impl CompactionGateStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarmPrefixFork => "warm_prefix_fork",
            Self::ColdSerialized => "cold_serialized",
            Self::Decline => "decline",
        }
    }
}

impl From<CompactionMode> for CompactionGateStrategy {
    fn from(mode: CompactionMode) -> Self {
        match mode {
            CompactionMode::WarmPrefixFork => Self::WarmPrefixFork,
            CompactionMode::ColdSerialized => Self::ColdSerialized,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShouldCompactReasonCode {
    ManualOverride,
    OverflowRequired,
    ContextWindowHardLimit,
    PricingCliffImminent,
    PhaseBoundaryPositiveRoi,
    PositiveRoiWarmCache,
    UncachedOrLocalComputeSavings,
    ColdCacheMidPauseDeclined,
    NegativeRoiDeclined,
    InsufficientReductionDeclined,
}

impl ShouldCompactReasonCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManualOverride => "manual_override",
            Self::OverflowRequired => "overflow_required",
            Self::ContextWindowHardLimit => "context_window_hard_limit",
            Self::PricingCliffImminent => "pricing_cliff_imminent",
            Self::PhaseBoundaryPositiveRoi => "phase_boundary_positive_roi",
            Self::PositiveRoiWarmCache => "positive_roi_warm_cache",
            Self::UncachedOrLocalComputeSavings => "uncached_or_local_compute_savings",
            Self::ColdCacheMidPauseDeclined => "cold_cache_mid_pause_declined",
            Self::NegativeRoiDeclined => "negative_roi_declined",
            Self::InsufficientReductionDeclined => "insufficient_reduction_declined",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCompactionDecision {
    pub timestamp_ms: u64,
    pub reason: String,
    pub compact: bool,
    pub strategy: CompactionGateStrategy,
    pub reason_code: ShouldCompactReasonCode,
    pub explanation: String,
    pub model_label: String,
    pub model_family: ModelFamily,
    pub context_tokens: u64,
    pub post_compact_tokens: u64,
    pub token_reduction: u64,
    pub cache_warm: bool,
    pub cache_discount_ratio: f64,
    pub next_pricing_cliff_tokens: Option<u64>,
    pub net_savings_usd: f64,
    pub payback_turns: Option<f64>,
    pub compaction_cache_read_tokens: Option<u64>,
    pub compaction_cache_write_tokens: Option<u64>,
    pub compaction_input_tokens: Option<u64>,
    pub compaction_hit_rate: Option<f64>,
}

/// Durable per-conversation compaction telemetry & override document (`"c1.compaction"`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1CompactionDoc {
    pub override_provider: Option<String>,
    pub override_model_id: Option<String>,
    #[serde(default)]
    pub checkpoint_count: u64,
    pub last_checkpoint_at_ms: Option<u64>,
    pub last_strategy: Option<CompactionMode>,
    pub last_recorded_task_id: Option<i64>,
    pub last_decision: Option<StoredCompactionDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_recent_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_tokens: Option<u64>,
}

impl C1CompactionDoc {
    pub const KIND: &'static str = C1_COMPACTION_DOC_KIND;

    pub fn token() -> &'static DocToken<Self> {
        c1_compaction_doc()
    }
}

pub fn c1_compaction_doc() -> &'static DocToken<C1CompactionDoc> {
    static DOC: OnceLock<DocToken<C1CompactionDoc>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: C1_COMPACTION_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                match serde_json::to_value(C1CompactionDoc::default()).map_err(|e| e.to_string())? {
                    JsonValue::Object(map) => Ok(map),
                    _ => Ok(JsonObject::new()),
                }
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

/// Converts a `C1CompactionDoc` state into its wire `CompactionStatusView` representation.
pub fn compaction_doc_to_view(doc: Option<&C1CompactionDoc>) -> CompactionStatusView {
    let override_model = doc.and_then(|d| {
        match (d.override_provider.as_ref(), d.override_model_id.as_ref()) {
            (Some(provider), Some(model_id)) => Some(ModelSelection {
                provider: provider.clone(),
                model_id: model_id.clone(),
            }),
            _ => None,
        }
    });
    let last_decision = doc.and_then(|d| d.last_decision.as_ref()).map(|dec| {
        CompactionDecisionView {
            timestamp_ms: dec.timestamp_ms,
            reason: dec.reason.clone(),
            compact: dec.compact,
            strategy: dec.strategy.as_str().to_owned(),
            reason_code: dec.reason_code.as_str().to_owned(),
            explanation: dec.explanation.clone(),
            model_label: dec.model_label.clone(),
            model_family: dec.model_family.as_str().to_owned(),
            context_tokens: dec.context_tokens,
            post_compact_tokens: dec.post_compact_tokens,
            token_reduction: dec.token_reduction,
            cache_warm: dec.cache_warm,
            cache_discount_ratio: dec.cache_discount_ratio,
            next_pricing_cliff_tokens: dec.next_pricing_cliff_tokens,
            net_savings_usd: dec.net_savings_usd,
            payback_turns: dec.payback_turns,
            compaction_cache_read_tokens: dec.compaction_cache_read_tokens,
            compaction_cache_write_tokens: dec.compaction_cache_write_tokens,
            compaction_input_tokens: dec.compaction_input_tokens,
            compaction_hit_rate: dec.compaction_hit_rate,
        }
    });
    CompactionStatusView {
        checkpoint_kind: SSSM_CHECKPOINT_KIND.to_owned(),
        checkpoint_count: doc.map_or(0, |d| d.checkpoint_count),
        last_checkpoint_at_ms: doc.and_then(|d| d.last_checkpoint_at_ms),
        last_strategy: doc
            .and_then(|d| d.last_strategy)
            .map(|s| s.as_str().to_owned()),
        override_model,
        last_decision,
    }
}

pub fn resolve_default_cache_retention() -> CacheRetention {
    match std::env::var("PI_CACHE_RETENTION").ok().as_deref() {
        Some("long") => CacheRetention::Long,
        _ => CacheRetention::Short,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PricingCliff {
    pub cliff_tokens: u64,
    pub multiplier: f64,
    pub margin_tokens: u64,
}

/// Checks whether `context_tokens` is within 10% (capped at 16K tokens) of a surcharge pricing
/// cliff in `model.cost.tiers` that compacting to `post_compact_tokens` avoids.
pub fn find_next_pricing_cliff(
    model: &Model,
    context_tokens: u64,
    post_compact_tokens: u64,
) -> Option<PricingCliff> {
    let mut tiers = model.cost.tiers.clone().unwrap_or_default();
    if tiers.is_empty() {
        return None;
    }
    tiers.sort_by_key(|t| t.above_tokens);

    let base_input = model.cost.input;
    let base_cache_read = model.cost.cache_read;
    let base_output = model.cost.output;

    for tier in tiers {
        let is_surcharge = tier.input > base_input
            || tier.cache_read > base_cache_read
            || tier.output > base_output;
        if !is_surcharge || tier.above_tokens == 0 {
            continue;
        }
        let cliff_tokens = tier.above_tokens;
        let margin_tokens = 16_384_u64.min(((cliff_tokens as f64) * 0.1).floor() as u64);
        if context_tokens >= cliff_tokens.saturating_sub(margin_tokens)
            && post_compact_tokens < cliff_tokens
        {
            let multiplier = if base_input > 0.0 {
                tier.input / base_input
            } else {
                2.0
            };
            return Some(PricingCliff {
                cliff_tokens,
                multiplier,
                margin_tokens,
            });
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheWarmth {
    pub warm: bool,
    pub ttl_ms: Option<u64>,
    pub elapsed_ms: Option<u64>,
}

pub fn is_prompt_cache_warm(
    model: &Model,
    last_response_at_ms: Option<u64>,
    now_ms: u64,
    cache_retention: Option<CacheRetention>,
    cache_observed: bool,
) -> CacheWarmth {
    let ttl_ms = prompt_cache_ttl_ms(model, cache_retention, cache_observed);
    let (Some(ttl), Some(last_ms)) = (ttl_ms, last_response_at_ms) else {
        return CacheWarmth {
            warm: false,
            ttl_ms,
            elapsed_ms: None,
        };
    };
    let elapsed_ms = now_ms.saturating_sub(last_ms);
    let margin = if ttl > CACHE_WARM_SAFETY_MARGIN_MS {
        CACHE_WARM_SAFETY_MARGIN_MS
    } else {
        0
    };
    CacheWarmth {
        warm: elapsed_ms <= ttl.saturating_sub(margin),
        ttl_ms: Some(ttl),
        elapsed_ms: Some(elapsed_ms),
    }
}

#[derive(Debug, Clone)]
pub struct ShouldCompactInput {
    pub model: Model,
    pub reason: String,
    pub context_tokens: u64,
    pub post_compact_tokens: u64,
    pub summarized_tokens: u64,
    pub phase_boundary: bool,
    pub expected_remaining_turns: Option<u64>,
    pub last_response_at_ms: Option<u64>,
    pub now_ms: u64,
    pub cache_retention: Option<CacheRetention>,
    pub cache_observed: bool,
    pub reserve_tokens: Option<u64>,
    pub background_tokens: Option<u64>,
    pub summary_output_tokens: Option<u64>,
    pub reread_risk_tokens: Option<u64>,
    pub has_override_model: bool,
}

impl ShouldCompactInput {
    pub fn new(
        model: Model,
        reason: impl Into<String>,
        context_tokens: u64,
        post_compact_tokens: u64,
        summarized_tokens: u64,
        now_ms: u64,
    ) -> Self {
        Self {
            model,
            reason: reason.into(),
            context_tokens,
            post_compact_tokens,
            summarized_tokens,
            phase_boundary: false,
            expected_remaining_turns: None,
            last_response_at_ms: None,
            now_ms,
            cache_retention: None,
            cache_observed: false,
            reserve_tokens: None,
            background_tokens: None,
            summary_output_tokens: None,
            reread_risk_tokens: None,
            has_override_model: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ShouldCompactMetrics {
    pub context_tokens: u64,
    pub post_compact_tokens: u64,
    pub token_reduction: u64,
    pub cache_warm: bool,
    pub cache_ttl_ms: Option<u64>,
    pub ms_since_last_response: Option<u64>,
    pub cache_discount_ratio: f64,
    pub next_pricing_cliff_tokens: Option<u64>,
    pub pricing_cliff_multiplier: Option<f64>,
    pub upfront_cost_usd: f64,
    pub expected_savings_usd: f64,
    pub net_savings_usd: f64,
    pub payback_turns: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ShouldCompactDecision {
    pub compact: bool,
    pub strategy: CompactionGateStrategy,
    pub reason_code: ShouldCompactReasonCode,
    pub explanation: String,
    pub metrics: ShouldCompactMetrics,
}

/// Evaluates whether compacting `context_tokens` -> `post_compact_tokens` is required or achieves
/// positive USD / compute ROI given provider cache warmth and `model.cost.tiers` pricing cliffs.
pub fn should_compact(input: &ShouldCompactInput) -> ShouldCompactDecision {
    let context_tokens = input.context_tokens;
    let post_compact_tokens = input.post_compact_tokens;
    let summarized_tokens = input.summarized_tokens;
    let token_reduction = context_tokens.saturating_sub(post_compact_tokens);
    let reserve_tokens = input.reserve_tokens.unwrap_or(DEFAULT_RESERVE_TOKENS);
    let summary_output_tokens = input
        .summary_output_tokens
        .unwrap_or(DEFAULT_SUMMARY_OUTPUT_TOKENS);
    let reread_risk_tokens = input
        .reread_risk_tokens
        .unwrap_or(DEFAULT_REREAD_RISK_TOKENS);
    let expected_remaining_turns = input.expected_remaining_turns.unwrap_or(6).max(1);
    let cache_retention = input
        .cache_retention
        .unwrap_or_else(resolve_default_cache_retention);

    let warmth = is_prompt_cache_warm(
        &input.model,
        input.last_response_at_ms,
        input.now_ms,
        Some(cache_retention),
        input.cache_observed,
    );

    let can_use_warm_fork = warmth.warm
        && input.reason != "overflow"
        && !input.has_override_model
        && (input.model.context_window == 0
            || context_tokens.saturating_add(WARM_PREFIX_FORK_MIN_HEADROOM_TOKENS)
                < input.model.context_window);
    let active_mode = if can_use_warm_fork {
        CompactionMode::WarmPrefixFork
    } else {
        CompactionMode::ColdSerialized
    };

    let rates = resolve_tier_rates(&input.model, context_tokens);
    let post_rates = resolve_tier_rates(&input.model, post_compact_tokens);
    let cache_discount_ratio = if rates.input > 0.0
        && rates.cache_read > 0.0
        && rates.cache_read < rates.input
    {
        rates.cache_read / rates.input
    } else {
        1.0
    };

    let cliff = find_next_pricing_cliff(&input.model, context_tokens, post_compact_tokens);

    let is_long_anthropic_write = cache_retention == CacheRetention::Long
        && input.model.api == Api::AnthropicMessages
        && input
            .model
            .prompt_cache
            .as_ref()
            .and_then(|c| c.long)
            .is_some();
    let effective_write_rate = |tier_rates: &ModelCostRates| -> f64 {
        if is_long_anthropic_write {
            tier_rates.input * 2.0
        } else if tier_rates.cache_write > 0.0 {
            tier_rates.cache_write
        } else {
            tier_rates.input
        }
    };

    let p_input = rates.input / 1_000_000.0;
    let p_output = rates.output / 1_000_000.0;
    let p_cache_read =
        (if rates.cache_read > 0.0 { rates.cache_read } else { rates.input }) / 1_000_000.0;
    let p_cache_write = effective_write_rate(&rates) / 1_000_000.0;
    let p_post_cache_read = (if post_rates.cache_read > 0.0 {
        post_rates.cache_read
    } else {
        post_rates.input
    }) / 1_000_000.0;
    let p_post_cache_write = effective_write_rate(&post_rates) / 1_000_000.0;

    let summarize_input_cost = if can_use_warm_fork {
        (summarized_tokens as f64) * p_cache_read + 1_000.0 * p_cache_write
    } else {
        (summarized_tokens.min(32_000) as f64) * p_input
    };
    let summarize_output_cost = (summary_output_tokens as f64) * p_output;
    let reread_risk_cost = (reread_risk_tokens as f64) * p_input;

    let reanchor_cost = if warmth.warm {
        (post_compact_tokens as f64) * (p_post_cache_write - p_post_cache_read).max(0.0)
    } else {
        0.0
    };
    let cold_turn_one_write_savings = if warmth.warm {
        0.0
    } else {
        ((context_tokens as f64) * p_cache_write
            - (post_compact_tokens as f64) * p_post_cache_write)
            .max(0.0)
    };
    let upfront_cost_usd =
        summarize_input_cost + summarize_output_cost + reanchor_cost + reread_risk_cost;

    let per_turn_savings_usd = ((context_tokens as f64) * p_cache_read
        - (post_compact_tokens as f64) * p_post_cache_read)
        .max(0.0);
    let expected_savings_usd = if warmth.warm {
        (expected_remaining_turns as f64) * per_turn_savings_usd
    } else {
        cold_turn_one_write_savings
            + (expected_remaining_turns.saturating_sub(1) as f64) * per_turn_savings_usd
    };
    let net_savings_usd = expected_savings_usd - upfront_cost_usd;
    let payback_turns = if warmth.warm {
        if per_turn_savings_usd > 0.0 {
            upfront_cost_usd / per_turn_savings_usd
        } else {
            f64::INFINITY
        }
    } else if cold_turn_one_write_savings >= upfront_cost_usd {
        1.0
    } else if per_turn_savings_usd > 0.0 {
        1.0 + (upfront_cost_usd - cold_turn_one_write_savings) / per_turn_savings_usd
    } else {
        f64::INFINITY
    };

    let metrics = ShouldCompactMetrics {
        context_tokens,
        post_compact_tokens,
        token_reduction,
        cache_warm: warmth.warm,
        cache_ttl_ms: warmth.ttl_ms,
        ms_since_last_response: warmth.elapsed_ms,
        cache_discount_ratio,
        next_pricing_cliff_tokens: cliff.map(|c| c.cliff_tokens),
        pricing_cliff_multiplier: cliff.map(|c| c.multiplier),
        upfront_cost_usd,
        expected_savings_usd,
        net_savings_usd,
        payback_turns,
    };

    if input.reason == "manual" {
        return ShouldCompactDecision {
            compact: true,
            strategy: CompactionGateStrategy::from(active_mode),
            reason_code: ShouldCompactReasonCode::ManualOverride,
            explanation: if can_use_warm_fork {
                "Manual compaction requested while prefix cache is warm (warm_prefix_fork)."
                    .to_owned()
            } else {
                "Manual compaction requested on cold/override cache (cold_serialized).".to_owned()
            },
            metrics,
        };
    }

    if input.reason == "overflow" {
        return ShouldCompactDecision {
            compact: true,
            strategy: CompactionGateStrategy::ColdSerialized,
            reason_code: ShouldCompactReasonCode::OverflowRequired,
            explanation:
                "Context overflow requires cold_serialized truncated serialization to recover fit."
                    .to_owned(),
            metrics,
        };
    }

    if input.model.context_window > 0
        && context_tokens >= input.model.context_window.saturating_sub(reserve_tokens)
    {
        let headroom = input.model.context_window.saturating_sub(reserve_tokens);
        return ShouldCompactDecision {
            compact: true,
            strategy: CompactionGateStrategy::from(active_mode),
            reason_code: ShouldCompactReasonCode::ContextWindowHardLimit,
            explanation: format!(
                "Active context ({context_tokens} tokens) reached hard window headroom ({headroom} tokens)."
            ),
            metrics,
        };
    }

    let reduction_ratio = if context_tokens > 0 {
        (token_reduction as f64) / (context_tokens as f64)
    } else {
        0.0
    };
    if token_reduction < MIN_TOKEN_REDUCTION || reduction_ratio < MIN_TOKEN_REDUCTION_RATIO {
        let pct = (reduction_ratio * 100.0).round() as i64;
        return ShouldCompactDecision {
            compact: false,
            strategy: CompactionGateStrategy::Decline,
            reason_code: ShouldCompactReasonCode::InsufficientReductionDeclined,
            explanation: format!(
                "Declined compaction: reduction of {token_reduction} tokens ({pct}%) is too small to justify prefix reset."
            ),
            metrics,
        };
    }

    if let Some(c) = cliff {
        return ShouldCompactDecision {
            compact: true,
            strategy: CompactionGateStrategy::from(active_mode),
            reason_code: ShouldCompactReasonCode::PricingCliffImminent,
            explanation: format!(
                "Active context ({context_tokens} tokens) is approaching/crossing {}-token pricing cliff ({:.1}x tier); compacting to ~{post_compact_tokens} tokens avoids surcharge.",
                c.cliff_tokens, c.multiplier
            ),
            metrics,
        };
    }

    if let Some(bg_tokens) = input.background_tokens
        && input.reason == "threshold"
        && input.model.context_window > 0
    {
        let bg_trigger = input
            .model
            .context_window
            .saturating_sub(reserve_tokens)
            .saturating_sub(bg_tokens);
        if context_tokens < bg_trigger {
            return ShouldCompactDecision {
                compact: false,
                strategy: CompactionGateStrategy::Decline,
                reason_code: ShouldCompactReasonCode::NegativeRoiDeclined,
                explanation: format!(
                    "Declined compaction: active context ({context_tokens} tokens) is below configured background threshold ({bg_trigger} tokens)."
                ),
                metrics,
            };
        }
    }

    if !warmth.warm && cache_discount_ratio < 0.9 && !input.phase_boundary {
        return ShouldCompactDecision {
            compact: false,
            strategy: CompactionGateStrategy::Decline,
            reason_code: ShouldCompactReasonCode::ColdCacheMidPauseDeclined,
            explanation:
                "Declined compaction: prompt cache is cold mid-pause and no pricing cliff or context limit is imminent."
                    .to_owned(),
            metrics,
        };
    }

    if input.model.cost.input == 0.0 || cache_discount_ratio >= 0.9 {
        if context_tokens >= LOCAL_COMPACTION_MIN_TOKENS
            && (input.phase_boundary || token_reduction >= 12_000)
        {
            return ShouldCompactDecision {
                compact: true,
                strategy: CompactionGateStrategy::from(active_mode),
                reason_code: ShouldCompactReasonCode::UncachedOrLocalComputeSavings,
                explanation: format!(
                    "Compacting uncached/local context ({context_tokens} -> ~{post_compact_tokens} tokens) for lower attention and KV compute latency."
                ),
                metrics,
            };
        }
        return ShouldCompactDecision {
            compact: false,
            strategy: CompactionGateStrategy::Decline,
            reason_code: ShouldCompactReasonCode::NegativeRoiDeclined,
            explanation: format!(
                "Context ({context_tokens} tokens) is below the {LOCAL_COMPACTION_MIN_TOKENS}-token uncached compaction threshold."
            ),
            metrics,
        };
    }

    if input.phase_boundary
        && expected_remaining_turns >= 4
        && context_tokens >= LOCAL_COMPACTION_MIN_TOKENS
        && net_savings_usd > 0.0
    {
        return ShouldCompactDecision {
            compact: true,
            strategy: CompactionGateStrategy::from(active_mode),
            reason_code: ShouldCompactReasonCode::PhaseBoundaryPositiveRoi,
            explanation: format!(
                "Clean phase boundary with positive ROI (net savings ~${net_savings_usd:.4}, payback {payback_turns:.1} turns)."
            ),
            metrics,
        };
    }

    if can_use_warm_fork && net_savings_usd > 0.0 {
        return ShouldCompactDecision {
            compact: true,
            strategy: CompactionGateStrategy::WarmPrefixFork,
            reason_code: ShouldCompactReasonCode::PositiveRoiWarmCache,
            explanation: format!(
                "Warm-prefix fork achieves positive ROI (net savings ~${net_savings_usd:.4}, payback {payback_turns:.1} turns)."
            ),
            metrics,
        };
    }

    let payback_label = if payback_turns.is_finite() {
        format!("{payback_turns:.1}")
    } else {
        "inf".to_owned()
    };
    ShouldCompactDecision {
        compact: false,
        strategy: CompactionGateStrategy::Decline,
        reason_code: ShouldCompactReasonCode::NegativeRoiDeclined,
        explanation: format!(
            "Declined compaction: upfront cost (${upfront_cost_usd:.4}) exceeds {expected_remaining_turns}-turn savings (${expected_savings_usd:.4}, payback {payback_label} turns)."
        ),
        metrics,
    }
}

// ─── KV Prefix-Cache Hit-Rate Telemetry ──────────────────────────────────────

pub fn compute_turn_cache_hit_rate(usage: &Usage) -> (u64, f64) {
    let total_prompt_tokens = usage
        .input
        .saturating_add(usage.cache_read)
        .saturating_add(usage.cache_write);
    let hit_rate = if total_prompt_tokens > 0 {
        (usage.cache_read as f64) / (total_prompt_tokens as f64)
    } else {
        0.0
    };
    (total_prompt_tokens, hit_rate)
}

#[derive(Clone)]
pub struct KvCacheTelemetryInput<'a> {
    pub messages: &'a [Message],
    pub model: Option<&'a Model>,
    pub models: Option<&'a Models>,
    pub cache_retention: Option<CacheRetention>,
    pub now_ms: u64,
}

/// Computes per-turn and aggregate KV prefix-cache hit-rate telemetry, flagging `< 0.85` alerts
/// on steady-state turns (`same_model_turn_count >= 2`) when `total_prompt_tokens >= 256`.
pub fn compute_kv_cache_telemetry(input: KvCacheTelemetryInput<'_>) -> KvCacheTelemetryView {
    let mut recent_turns: Vec<KvCacheTurnSampleView> = Vec::new();
    let retention = input
        .cache_retention
        .unwrap_or_else(resolve_default_cache_retention);
    let active_model_label = input
        .model
        .map(|m| format!("{}/{}", m.provider, m.id));
    let mut cache_observed_by_model: BTreeSet<String> = BTreeSet::new();

    let mut turn_index = 0_u64;
    let mut same_model_turn_count = 0_u64;
    let mut prev_model_label: Option<String> = None;
    let mut steady_state_turn_count = 0_u64;
    let mut total_input_tokens = 0_u64;
    let mut total_cache_read_tokens = 0_u64;
    let mut total_cache_write_tokens = 0_u64;
    let mut steady_input_tokens = 0_u64;
    let mut steady_cache_read_tokens = 0_u64;
    let mut steady_cache_write_tokens = 0_u64;
    let mut low_hit_rate_alerts = 0_u64;
    let mut last_response_at_ms: Option<u64> = None;
    let mut last_active_model_response_at_ms: Option<u64> = None;

    for msg in input.messages {
        let Message::Assistant(asst) = msg else {
            continue;
        };
        if matches!(
            asst.stop_reason,
            StopReason::Error | StopReason::Aborted | StopReason::Pending | StopReason::Deferred
        ) {
            continue;
        }
        let (total_prompt_tokens, hit_rate) = compute_turn_cache_hit_rate(&asst.usage);
        if total_prompt_tokens == 0 {
            continue;
        }

        let model_label = format!("{}/{}", asst.provider, asst.model);
        turn_index += 1;
        if prev_model_label.as_deref() == Some(model_label.as_str()) {
            same_model_turn_count += 1;
        } else {
            same_model_turn_count = 1;
        }
        prev_model_label = Some(model_label.clone());

        total_input_tokens = total_input_tokens.saturating_add(asst.usage.input);
        total_cache_read_tokens = total_cache_read_tokens.saturating_add(asst.usage.cache_read);
        total_cache_write_tokens = total_cache_write_tokens.saturating_add(asst.usage.cache_write);
        if asst.usage.cache_read > 0 || asst.usage.cache_write > 0 {
            cache_observed_by_model.insert(model_label.clone());
        }

        let ts_u64 = u64::try_from(asst.timestamp.max(0)).unwrap_or(0);
        let response_end_ms = ts_u64.saturating_add(asst.duration_ms.unwrap_or(0));
        last_response_at_ms = Some(response_end_ms);
        if active_model_label.is_none()
            || active_model_label.as_deref() == Some(model_label.as_str())
        {
            last_active_model_response_at_ms = Some(response_end_ms);
        }

        let is_steady_state = same_model_turn_count >= 2;
        if is_steady_state {
            steady_state_turn_count += 1;
            steady_input_tokens = steady_input_tokens.saturating_add(asst.usage.input);
            steady_cache_read_tokens =
                steady_cache_read_tokens.saturating_add(asst.usage.cache_read);
            steady_cache_write_tokens =
                steady_cache_write_tokens.saturating_add(asst.usage.cache_write);
        }

        let catalog_model = if let Some(active) = input.model
            && active_model_label.as_deref() == Some(model_label.as_str())
        {
            Some(active.clone())
        } else {
            input
                .models
                .and_then(|ms| ms.get_model(&asst.provider, &asst.model))
        };
        let model_cache_observed = cache_observed_by_model.contains(&model_label);
        let turn_cache_applicable = match catalog_model.as_ref() {
            Some(tm) => prompt_cache_ttl_ms(tm, Some(retention), model_cache_observed).is_some(),
            None => model_cache_observed,
        };
        let below_threshold = turn_cache_applicable
            && is_steady_state
            && total_prompt_tokens >= KV_CACHE_MIN_ALERT_TOKENS
            && hit_rate < KV_CACHE_ALERT_THRESHOLD;
        if below_threshold {
            low_hit_rate_alerts += 1;
        }

        recent_turns.push(KvCacheTurnSampleView {
            turn_index,
            model_label,
            input_tokens: asst.usage.input,
            cache_read_tokens: asst.usage.cache_read,
            cache_write_tokens: asst.usage.cache_write,
            total_prompt_tokens,
            hit_rate,
            below_threshold,
            timestamp_ms: ts_u64,
        });
    }

    let overall_prompt_tokens = total_input_tokens
        .saturating_add(total_cache_read_tokens)
        .saturating_add(total_cache_write_tokens);
    let overall_hit_rate = if overall_prompt_tokens > 0 {
        (total_cache_read_tokens as f64) / (overall_prompt_tokens as f64)
    } else {
        0.0
    };
    let steady_prompt_tokens = steady_input_tokens
        .saturating_add(steady_cache_read_tokens)
        .saturating_add(steady_cache_write_tokens);
    let steady_state_hit_rate = if steady_prompt_tokens > 0 {
        (steady_cache_read_tokens as f64) / (steady_prompt_tokens as f64)
    } else {
        0.0
    };
    let last_turn_hit_rate = recent_turns.last().map(|t| t.hit_rate);

    let active_cache_observed = active_model_label
        .as_ref()
        .is_some_and(|lbl| cache_observed_by_model.contains(lbl));
    let warmth = match input.model {
        Some(m) => is_prompt_cache_warm(
            m,
            last_active_model_response_at_ms,
            input.now_ms,
            Some(retention),
            active_cache_observed,
        ),
        None => CacheWarmth {
            warm: false,
            ttl_ms: None,
            elapsed_ms: None,
        },
    };

    let tail_start = recent_turns.len().saturating_sub(20);
    KvCacheTelemetryView {
        turn_count: turn_index,
        steady_state_turn_count,
        total_input_tokens,
        total_cache_read_tokens,
        total_cache_write_tokens,
        overall_hit_rate,
        steady_state_hit_rate,
        last_turn_hit_rate,
        low_hit_rate_alerts,
        alert_threshold: KV_CACHE_ALERT_THRESHOLD,
        cache_warm: warmth.warm,
        cache_ttl_ms: warmth.ttl_ms,
        last_response_at_ms,
        recent_turns: recent_turns.split_off(tail_start),
    }
}

// ─── Deterministic Core State Extraction & SSSM Checkpoint Rendering ─────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileModifyAction {
    Edited,
    Written,
}

impl FileModifyAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edited => "edited",
            Self::Written => "written",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicModifiedFile {
    pub path: String,
    pub action: FileModifyAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicCommandExit {
    pub command: String,
    pub exit_code: Option<i32>,
    pub status: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicActiveModule {
    pub module_id: String,
    pub name: String,
    pub version: u64,
    pub prompt_section: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeterministicCheckpointState {
    pub operator_messages: Vec<String>,
    pub modified_files: Vec<DeterministicModifiedFile>,
    pub verified_anchors: BTreeMap<String, Vec<String>>,
    pub command_exits: Vec<DeterministicCommandExit>,
    pub active_modules: Vec<DeterministicActiveModule>,
}

/// Lightweight snapshot projection of `c1.jobs` so `compaction.rs` stays decoupled from `security.rs`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrackedJobSummary {
    #[serde(default)]
    pub state: String,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobsDocSnapshot {
    #[serde(default)]
    items: BTreeMap<String, TrackedJobSummary>,
}

fn c1_jobs_snapshot_doc() -> &'static DocToken<JobsDocSnapshot> {
    static DOC: OnceLock<DocToken<JobsDocSnapshot>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: C1_JOBS_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("items".to_owned(), JsonValue::Object(JsonObject::new()));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

fn sanitize_reserved_tags(text: &str) -> String {
    static RESERVED_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = RESERVED_RE
        .get_or_init(|| {
            Regex::new(
                r"(?i)<(/?)(c1-sssm-checkpoint|c1-operator-messages|c1-modified-files|c1-verified-anchors|c1-command-exits|c1-active-modules|c1-module-active|c1-module-inactive|c1-integrations-hint)\b",
            )
            .ok()
        })
        .as_ref()
    else {
        return text.to_owned();
    };
    re.replace_all(text, "[tag:$1$2").into_owned()
}

fn is_synthetic_compaction_text(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("The conversation history before this point was compacted")
        || trimmed.starts_with("<c1-sssm-checkpoint")
        || is_compaction_prompt_text(trimmed)
}

fn extract_xml_block(text: &str, tag: &str) -> Option<String> {
    let open_pattern = format!(r"(?i)<{tag}(?:\s[^>]*)?>");
    let open_re = Regex::new(&open_pattern).ok()?;
    let open_match = open_re.find(text)?;
    let start_idx = open_match.end();
    let close_tag = format!("</{tag}>");
    let rel_close = text[start_idx..].find(&close_tag)?;
    Some(text[start_idx..start_idx + rel_close].trim().to_owned())
}

fn unescape_xml_attr(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
}

/// Parses deterministic Core state blocks embedded in an earlier `<c1-sssm-checkpoint ...>` entry.
pub fn parse_prior_checkpoint_deterministic_state(
    text: &str,
) -> Option<DeterministicCheckpointState> {
    if !text.contains("<c1-sssm-checkpoint") {
        return None;
    }

    static NUMBERED_LINE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static MOD_FILE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ANCHOR_HEADING_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ANCHOR_LINE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CMD_EXIT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ACTIVE_MOD_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut operator_messages: Vec<String> = Vec::new();
    if let Some(op_block) = extract_xml_block(text, "c1-operator-messages")
        && op_block != "(none)"
    {
        let num_re = NUMBERED_LINE_RE.get_or_init(|| Regex::new(r"^\d+\.\s+(.*)$").ok());
        let mut current: Vec<String> = Vec::new();
        for line in op_block.split('\n') {
            if let Some(re) = num_re.as_ref()
                && let Some(caps) = re.captures(line)
            {
                if !current.is_empty() {
                    operator_messages.push(current.join("\n").trim().to_owned());
                }
                current = vec![caps.get(1).map_or("", |m| m.as_str()).to_owned()];
            } else if !current.is_empty() {
                current.push(line.strip_prefix("   ").unwrap_or(line).to_owned());
            }
        }
        if !current.is_empty() {
            operator_messages.push(current.join("\n").trim().to_owned());
        }
    }

    let mut modified_files: Vec<DeterministicModifiedFile> = Vec::new();
    if let Some(mod_block) = extract_xml_block(text, "c1-modified-files")
        && mod_block != "(none)"
        && let Some(re) = MOD_FILE_RE
            .get_or_init(|| Regex::new(r"^-\s+(.+?)\s+\((edited|written)\)\s*$").ok())
            .as_ref()
    {
        for line in mod_block.split('\n') {
            if let Some(caps) = re.captures(line.trim())
                && let (Some(p), Some(act)) = (caps.get(1), caps.get(2))
            {
                let action = if act.as_str() == "written" {
                    FileModifyAction::Written
                } else {
                    FileModifyAction::Edited
                };
                modified_files.push(DeterministicModifiedFile {
                    path: p.as_str().to_owned(),
                    action,
                });
            }
        }
    }

    let mut verified_anchors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(anchor_block) = extract_xml_block(text, "c1-verified-anchors")
        && anchor_block != "(none)"
    {
        let heading_re = ANCHOR_HEADING_RE.get_or_init(|| Regex::new(r"^###\s+(.+?)\s*$").ok());
        let anchor_re =
            ANCHOR_LINE_RE.get_or_init(|| Regex::new(r"^\d+:[0-9a-fA-F]{2,8}\|").ok());
        let mut active_path: Option<String> = None;
        for line in anchor_block.split('\n') {
            let trimmed = line.trim();
            if let Some(re) = heading_re.as_ref()
                && let Some(caps) = re.captures(trimmed)
                && let Some(p) = caps.get(1)
            {
                let path_str = p.as_str().to_owned();
                verified_anchors.entry(path_str.clone()).or_default();
                active_path = Some(path_str);
                continue;
            }
            if let Some(ref p) = active_path
                && anchor_re
                    .as_ref()
                    .is_some_and(|re| re.is_match(trimmed))
            {
                verified_anchors
                    .entry(p.clone())
                    .or_default()
                    .push(trimmed.to_owned());
            }
        }
    }

    let mut command_exits: Vec<DeterministicCommandExit> = Vec::new();
    if let Some(cmd_block) = extract_xml_block(text, "c1-command-exits")
        && cmd_block != "(none)"
        && let Some(re) = CMD_EXIT_RE
            .get_or_init(|| {
                Regex::new(r"^-\s+\[exit=([^,\]]+)(?:,\s*status=([^\]]+))?\]\s+(.+)$").ok()
            })
            .as_ref()
    {
        for line in cmd_block.split('\n') {
            if let Some(caps) = re.captures(line.trim())
                && let Some(cmd_m) = caps.get(3)
            {
                let raw_exit = caps.get(1).map_or("unknown", |m| m.as_str().trim());
                let parsed_exit = raw_exit.parse::<i32>().ok();
                let status = caps
                    .get(2)
                    .map(|m| m.as_str().trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        if parsed_exit == Some(0) {
                            "exited".to_owned()
                        } else {
                            "error".to_owned()
                        }
                    });
                command_exits.push(DeterministicCommandExit {
                    command: cmd_m.as_str().trim().to_owned(),
                    exit_code: parsed_exit,
                    status,
                    is_error: parsed_exit != Some(0),
                });
            }
        }
    }

    let mut active_modules: Vec<DeterministicActiveModule> = Vec::new();
    if let Some(mods_block) = extract_xml_block(text, "c1-active-modules")
        && mods_block != "(none)"
        && let Some(re) = ACTIVE_MOD_RE
            .get_or_init(|| {
                Regex::new(
                    r#"(?is)<c1-module-active\s+id="([^"]+)"\s+name="([^"]+)"\s+version="(\d+)">(.*?)</c1-module-active>"#,
                )
                .ok()
            })
            .as_ref()
    {
        for caps in re.captures_iter(&mods_block) {
            let mod_id = unescape_xml_attr(caps.get(1).map_or("", |m| m.as_str().trim()));
            let name = unescape_xml_attr(caps.get(2).map_or("", |m| m.as_str().trim()));
            let version = caps
                .get(3)
                .and_then(|m| m.as_str().parse::<u64>().ok())
                .unwrap_or(1);
            let prompt_sec = caps.get(4).map_or("", |m| m.as_str().trim()).to_owned();
            if !mod_id.is_empty() && !prompt_sec.is_empty() {
                active_modules.push(DeterministicActiveModule {
                    name: if name.is_empty() {
                        mod_id.clone()
                    } else {
                        name
                    },
                    module_id: mod_id,
                    version,
                    prompt_section: prompt_sec,
                });
            }
        }
    }

    Some(DeterministicCheckpointState {
        operator_messages,
        modified_files,
        verified_anchors,
        command_exits,
        active_modules,
    })
}

fn normalize_workspace_path(raw: &str) -> String {
    let mut normalized = raw.trim().replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_owned();
    }
    let mut out = String::with_capacity(normalized.len());
    let mut prev_slash = false;
    for ch in normalized.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            out.push(ch);
        }
    }
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    let head: String = text.chars().take(max_chars).collect();
    format!("{head}...")
}

fn truncate_inline(text: &str, max_chars: usize) -> String {
    let single_line = text.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_owned();
    }
    let keep = max_chars.saturating_sub(3).max(1);
    let head: String = trimmed.chars().take(keep).collect();
    format!("{head}...")
}

fn extract_tool_result_text(message: &ToolResultMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|b| match b {
            ToolResultContentBlock::Text(t) => Some(t.text.as_str()),
            ToolResultContentBlock::Image(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_hashline_anchors_from_lines<'a, I>(lines: I) -> BTreeMap<u64, String>
where
    I: IntoIterator<Item = &'a str>,
{
    static HASHLINE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let mut map = BTreeMap::new();
    let Some(re) = HASHLINE_RE
        .get_or_init(|| Regex::new(r"^(\d+):([0-9a-fA-F]{2,8})\|\s?(.*)$").ok())
        .as_ref()
    else {
        return map;
    };
    for raw in lines {
        let Some(caps) = re.captures(raw.trim_end_matches('\r')) else {
            continue;
        };
        let Some(line_num) = caps.get(1).and_then(|m| m.as_str().parse::<u64>().ok()) else {
            continue;
        };
        let hash = caps
            .get(2)
            .map_or("", |m| m.as_str())
            .to_ascii_lowercase();
        let snippet = truncate_inline(
            caps.get(3).map_or("", |m| m.as_str()),
            MAX_ANCHOR_LINE_CHARS,
        );
        map.insert(line_num, format!("{line_num}:{hash}| {snippet}"));
    }
    map
}

fn extract_string_field_from_args_preview(raw: &str, field: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(JsonValue::Object(obj)) = serde_json::from_str::<JsonValue>(trimmed) {
        return obj.get(field).and_then(JsonValue::as_str).map(str::to_owned);
    }
    let pattern = format!(r#""{}"\s*:\s*"((?:\\.|[^"\\])*)(?:"|\.\.\.$|$)"#, regex::escape(field));
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(trimmed)?;
    let captured = caps.get(1)?.as_str().trim_end_matches('\\');
    serde_json::from_str::<String>(&format!("\"{captured}\""))
        .ok()
        .or_else(|| Some(captured.to_owned()))
}

fn bound_operator_messages(messages: &[String]) -> Vec<String> {
    let Some(first) = messages.first() else {
        return Vec::new();
    };
    let tail_slice = &messages[1..];
    let tail_start = tail_slice.len().saturating_sub(MAX_OPERATOR_MESSAGES - 1);
    let tail_candidates = &tail_slice[tail_start..];

    let mut total_chars = first.chars().count();
    let mut chosen_tail_rev: Vec<String> = Vec::new();
    for candidate in tail_candidates.iter().rev() {
        let cand_len = candidate.chars().count();
        if total_chars + cand_len > MAX_OPERATOR_BLOCK_CHARS {
            break;
        }
        chosen_tail_rev.push(candidate.clone());
        total_chars += cand_len;
    }
    chosen_tail_rev.reverse();

    let mut kept = Vec::with_capacity(1 + chosen_tail_rev.len());
    kept.push(first.clone());
    kept.extend(chosen_tail_rev);
    kept
}

#[derive(Default)]
pub struct DeterministicExtractInput<'a> {
    pub entries: &'a [EntryRecord],
    pub messages: &'a [Message],
    pub jobs: Option<&'a BTreeMap<String, TrackedJobSummary>>,
    pub modules: Option<&'a BTreeMap<String, StoredModuleSpec>>,
}

struct NestedEffect<'a> {
    name: &'a str,
    status: &'a str,
    path: Option<&'a str>,
    command: Option<&'a str>,
    job: Option<&'a TrackedJobSummary>,
}

/// Deterministically extracts verbatim operator messages, modified file paths, verified
/// `<line>:<hash>` file anchors, command exit codes, and active module guidance, folding forward
/// prior SSSM checkpoints without drift.
pub fn extract_deterministic_state(
    input: DeterministicExtractInput<'_>,
) -> DeterministicCheckpointState {
    static FS_READ_RANGE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FS_READ_EMPTY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FS_SEARCH_LINE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FS_EDIT_HEADER_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FS_WRITE_HEADER_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static EXIT_CODE_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let fs_read_range_re = FS_READ_RANGE_RE
        .get_or_init(|| Regex::new(r"^\[(.+?)\s+lines\s+\d+-\d+\s+of\s+(\d+)").ok())
        .as_ref();
    let fs_read_empty_re = FS_READ_EMPTY_RE
        .get_or_init(|| Regex::new(r"^\[(.+?)\s+\(empty file").ok())
        .as_ref();
    let fs_search_line_re = FS_SEARCH_LINE_RE
        .get_or_init(|| Regex::new(r"^(.+?):(\d+):([0-9a-fA-F]{2,8})\|\s?(.*)$").ok())
        .as_ref();
    let fs_edit_header_re = FS_EDIT_HEADER_RE
        .get_or_init(|| Regex::new(r"^Edited\s+(.+?)\s+\(").ok())
        .as_ref();
    let fs_write_header_re = FS_WRITE_HEADER_RE
        .get_or_init(|| Regex::new(r"^Wrote\s+(.+?)\s+\(\d+\s+bytes\)").ok())
        .as_ref();
    let exit_code_re = EXIT_CODE_RE
        .get_or_init(|| Regex::new(r"exit_code=(-?\d+)").ok())
        .as_ref();

    let mut operator_messages: Vec<String> = Vec::new();
    let mut modified_by_path: BTreeMap<String, FileModifyAction> = BTreeMap::new();
    let mut anchors_by_file: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    let mut file_touch_order: Vec<String> = Vec::new();
    let mut command_exits: Vec<DeterministicCommandExit> = Vec::new();
    let mut prior_active_modules: BTreeMap<String, DeterministicActiveModule> = BTreeMap::new();

    let touch_file = |order: &mut Vec<String>, path: &str| {
        if let Some(pos) = order.iter().position(|p| p == path) {
            order.remove(pos);
        }
        order.push(path.to_owned());
    };

    let merge_anchors = |anchors: &mut BTreeMap<String, BTreeMap<u64, String>>,
                         order: &mut Vec<String>,
                         file_path: &str,
                         parsed: BTreeMap<u64, String>,
                         replace_existing: bool| {
        if replace_existing {
            anchors.remove(file_path);
        }
        if parsed.is_empty() {
            return;
        }
        let target = anchors.entry(file_path.to_owned()).or_default();
        for (line_num, formatted) in parsed {
            target.insert(line_num, formatted);
        }
        touch_file(order, file_path);
    };

    // 1. Fold forward prior `CompactionEntry` checkpoints cleanly.
    let prior_seed_messages: Vec<&Message> = if !input.entries.is_empty() {
        input
            .entries
            .iter()
            .filter(|e| e.kind == COMPACTION_ENTRY.kind)
            .filter_map(|e| e.model.as_ref())
            .flatten()
            .collect()
    } else {
        input.messages.iter().collect()
    };

    for message in prior_seed_messages {
        if !matches!(message, Message::User(_)) {
            continue;
        }
        let text = extract_message_text(message);
        let Some(prior) = parse_prior_checkpoint_deterministic_state(&text) else {
            continue;
        };
        for op in prior.operator_messages {
            if !op.is_empty() && !operator_messages.contains(&op) {
                operator_messages.push(op);
            }
        }
        for modified in prior.modified_files {
            let norm = normalize_workspace_path(&modified.path);
            if !norm.is_empty() {
                modified_by_path.insert(norm.clone(), modified.action);
                touch_file(&mut file_touch_order, &norm);
            }
        }
        for (file_path, lines) in prior.verified_anchors {
            let norm = normalize_workspace_path(&file_path);
            if !norm.is_empty() {
                let parsed = parse_hashline_anchors_from_lines(lines.iter().map(String::as_str));
                merge_anchors(
                    &mut anchors_by_file,
                    &mut file_touch_order,
                    &norm,
                    parsed,
                    false,
                );
            }
        }
        command_exits.extend(prior.command_exits);
        for m in prior.active_modules {
            prior_active_modules.insert(m.module_id.clone(), m);
        }
    }

    // 2. Collect verbatim real operator messages.
    if !input.entries.is_empty() {
        for entry in input.entries {
            if entry.kind == COMPACTION_ENTRY.kind {
                continue;
            }
            if !(entry.kind == USER_ENTRY.kind || !entry.kind.starts_with("pi.")) {
                continue;
            }
            for msg in entry.model.as_deref().unwrap_or(&[]) {
                if !matches!(msg, Message::User(_)) {
                    continue;
                }
                let cleaned =
                    strip_c1_turn_tail_tags(&extract_message_text(msg).replace("\r\n", "\n"));
                let trimmed = cleaned.trim();
                if trimmed.is_empty() || is_synthetic_compaction_text(trimmed) {
                    continue;
                }
                let bounded = truncate_chars(trimmed, MAX_OPERATOR_MESSAGE_CHARS);
                if !operator_messages.contains(&bounded) {
                    operator_messages.push(bounded);
                }
            }
        }
    } else {
        for msg in input.messages {
            if !matches!(msg, Message::User(_)) {
                continue;
            }
            let cleaned = strip_c1_turn_tail_tags(&extract_message_text(msg).replace("\r\n", "\n"));
            let trimmed = cleaned.trim();
            if trimmed.is_empty() || is_synthetic_compaction_text(trimmed) {
                continue;
            }
            let bounded = truncate_chars(trimmed, MAX_OPERATOR_MESSAGE_CHARS);
            if !operator_messages.contains(&bounded) {
                operator_messages.push(bounded);
            }
        }
    }

    // 3. Index assistant tool calls by ID.
    let mut calls_by_id: BTreeMap<String, &ToolCall> = BTreeMap::new();
    for msg in input.messages {
        if let Message::Assistant(asst) = msg {
            for block in &asst.content {
                if let AssistantContentBlock::ToolCall(tc) = block {
                    calls_by_id.insert(tc.id.clone(), tc);
                }
            }
        }
    }

    fn record_nested_effect(
        modified_by_path: &mut BTreeMap<String, FileModifyAction>,
        anchors_by_file: &mut BTreeMap<String, BTreeMap<u64, String>>,
        file_touch_order: &mut Vec<String>,
        command_exits: &mut Vec<DeterministicCommandExit>,
        eff: NestedEffect<'_>,
    ) {
        let touch = |order: &mut Vec<String>, path: &str| {
            if let Some(pos) = order.iter().position(|p| p == path) {
                order.remove(pos);
            }
            order.push(path.to_owned());
        };
        let nested_path = eff.path.map(normalize_workspace_path).unwrap_or_default();
        if eff.name == "fs_edit" && eff.status == "ok" && !nested_path.is_empty() {
            modified_by_path.insert(nested_path.clone(), FileModifyAction::Edited);
            anchors_by_file.remove(&nested_path);
            touch(file_touch_order, &nested_path);
        } else if eff.name == "fs_write" && eff.status == "ok" && !nested_path.is_empty() {
            modified_by_path.insert(nested_path.clone(), FileModifyAction::Written);
            anchors_by_file.remove(&nested_path);
            touch(file_touch_order, &nested_path);
        } else if eff.name == "exec_job" || eff.job.is_some() {
            let cmd = eff
                .command
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(eff.name);
            let exit_code = eff
                .job
                .and_then(|j| j.exit_code)
                .or_else(|| (eff.status == "ok").then_some(0));
            let status = eff
                .job
                .map(|j| j.state.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(eff.status)
                .to_owned();
            let is_error = eff.status != "ok"
                || exit_code.is_some_and(|c| c != 0)
                || status == "lost_on_executor_restart";
            command_exits.push(DeterministicCommandExit {
                command: truncate_inline(cmd, 120),
                exit_code,
                status,
                is_error,
            });
        }
    }

    // 4. Replay tool results in chronological order.
    for msg in input.messages {
        let Message::ToolResult(tr) = msg else {
            continue;
        };
        let call = calls_by_id.get(&tr.tool_call_id).copied();
        let text = extract_tool_result_text(tr);

        if let Some(ref nested) = tr.nested_calls {
            for nc in &nested.calls {
                let composite_id = format!("{}/{}", tr.tool_call_id, nc.id);
                let job = input
                    .jobs
                    .and_then(|j| j.get(&composite_id).or_else(|| j.get(&nc.id)));
                let status_str = match nc.status {
                    NestedToolCallStatus::Ok => "ok",
                    NestedToolCallStatus::Error => "error",
                    NestedToolCallStatus::Unfinished => "unfinished",
                };
                let arg_path = nc
                    .arguments
                    .as_ref()
                    .and_then(|a| a.get("path"))
                    .and_then(JsonValue::as_str);
                let arg_cmd = nc
                    .arguments
                    .as_ref()
                    .and_then(|a| a.get("command"))
                    .and_then(JsonValue::as_str);
                record_nested_effect(
                    &mut modified_by_path,
                    &mut anchors_by_file,
                    &mut file_touch_order,
                    &mut command_exits,
                    NestedEffect {
                        name: &nc.name,
                        status: status_str,
                        path: arg_path,
                        command: arg_cmd,
                        job,
                    },
                );
            }
        } else if tr.tool_name == "codemode"
            && let Some(JsonValue::Object(ref details_obj)) = tr.details
            && let Some(JsonValue::Array(rows)) = details_obj.get("calls")
        {
            for raw_row in rows {
                let Some(row) = raw_row.as_object() else {
                    continue;
                };
                let (Some(name), Some(status)) = (
                    row.get("name").and_then(JsonValue::as_str),
                    row.get("status").and_then(JsonValue::as_str),
                ) else {
                    continue;
                };
                let raw_args = row.get("args").and_then(JsonValue::as_str).unwrap_or("");
                let nested_call_id = match row.get("id") {
                    Some(JsonValue::Number(n)) => format!("{}/c{n}", tr.tool_call_id),
                    Some(JsonValue::String(s)) => format!("{}/c{s}", tr.tool_call_id),
                    _ => String::new(),
                };
                let job = (!nested_call_id.is_empty())
                    .then(|| input.jobs.and_then(|j| j.get(&nested_call_id)))
                    .flatten();
                let parsed_path = extract_string_field_from_args_preview(raw_args, "path");
                let parsed_cmd = extract_string_field_from_args_preview(raw_args, "command");
                record_nested_effect(
                    &mut modified_by_path,
                    &mut anchors_by_file,
                    &mut file_touch_order,
                    &mut command_exits,
                    NestedEffect {
                        name,
                        status,
                        path: parsed_path.as_deref(),
                        command: parsed_cmd.as_deref(),
                        job,
                    },
                );
            }
        }

        if tr.tool_name == "fs_read" && !tr.is_error {
            let lines: Vec<&str> = text.split('\n').collect();
            let header = lines.first().copied().unwrap_or("");
            let range_caps = fs_read_range_re.and_then(|re| re.captures(header));
            let empty_caps = fs_read_empty_re.and_then(|re| re.captures(header));
            let path_from_args = call
                .and_then(|c| c.arguments.get("path"))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            let raw_path = range_caps
                .as_ref()
                .and_then(|c| c.get(1).map(|m| m.as_str()))
                .or_else(|| {
                    empty_caps
                        .as_ref()
                        .and_then(|c| c.get(1).map(|m| m.as_str()))
                })
                .filter(|s| !s.is_empty())
                .unwrap_or(path_from_args);
            let file_path = normalize_workspace_path(raw_path);
            if !file_path.is_empty() {
                if empty_caps.is_some() {
                    anchors_by_file.remove(&file_path);
                    touch_file(&mut file_touch_order, &file_path);
                } else {
                    if let Some(total_lines) = range_caps
                        .as_ref()
                        .and_then(|c| c.get(2))
                        .and_then(|m| m.as_str().parse::<u64>().ok())
                        && let Some(existing) = anchors_by_file.get_mut(&file_path)
                    {
                        existing.retain(|&line_num, _| line_num <= total_lines);
                    }
                    let parsed = parse_hashline_anchors_from_lines(lines.iter().copied());
                    merge_anchors(
                        &mut anchors_by_file,
                        &mut file_touch_order,
                        &file_path,
                        parsed,
                        false,
                    );
                }
            }
            continue;
        }

        if tr.tool_name == "fs_search" && !tr.is_error {
            let mut grouped: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
            if let Some(re) = fs_search_line_re {
                for line in text.split('\n') {
                    let Some(caps) = re.captures(line.trim_end_matches('\r')) else {
                        continue;
                    };
                    let Some(raw_p) = caps.get(1).map(|m| m.as_str()) else {
                        continue;
                    };
                    let file_path = normalize_workspace_path(raw_p);
                    if file_path.is_empty() {
                        continue;
                    }
                    let Some(line_num) = caps.get(2).and_then(|m| m.as_str().parse::<u64>().ok())
                    else {
                        continue;
                    };
                    let hash = caps
                        .get(3)
                        .map_or("", |m| m.as_str())
                        .to_ascii_lowercase();
                    let snippet = truncate_inline(
                        caps.get(4).map_or("", |m| m.as_str()),
                        MAX_ANCHOR_LINE_CHARS,
                    );
                    grouped
                        .entry(file_path)
                        .or_default()
                        .insert(line_num, format!("{line_num}:{hash}| {snippet}"));
                }
            }
            for (file_path, parsed) in grouped {
                merge_anchors(
                    &mut anchors_by_file,
                    &mut file_touch_order,
                    &file_path,
                    parsed,
                    false,
                );
            }
            continue;
        }

        if tr.tool_name == "fs_edit" && !tr.is_error {
            let lines: Vec<&str> = text.split('\n').collect();
            let header = lines.first().copied().unwrap_or("");
            let header_path = fs_edit_header_re
                .and_then(|re| re.captures(header))
                .and_then(|c| c.get(1).map(|m| m.as_str()));
            let path_from_args = call
                .and_then(|c| c.arguments.get("path"))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            let file_path =
                normalize_workspace_path(header_path.filter(|s| !s.is_empty()).unwrap_or(path_from_args));
            if !file_path.is_empty() {
                modified_by_path.insert(file_path.clone(), FileModifyAction::Edited);
                let parsed = parse_hashline_anchors_from_lines(lines.iter().copied());
                merge_anchors(
                    &mut anchors_by_file,
                    &mut file_touch_order,
                    &file_path,
                    parsed,
                    true,
                );
                touch_file(&mut file_touch_order, &file_path);
            }
            continue;
        }

        if tr.tool_name == "fs_write" && !tr.is_error {
            let header_path = fs_write_header_re
                .and_then(|re| re.captures(text.trim()))
                .and_then(|c| c.get(1).map(|m| m.as_str()));
            let path_from_args = call
                .and_then(|c| c.arguments.get("path"))
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .unwrap_or("");
            let file_path =
                normalize_workspace_path(header_path.filter(|s| !s.is_empty()).unwrap_or(path_from_args));
            if !file_path.is_empty() {
                modified_by_path.insert(file_path.clone(), FileModifyAction::Written);
                anchors_by_file.remove(&file_path);
                touch_file(&mut file_touch_order, &file_path);
            }
            continue;
        }

        let tracked_job = input.jobs.and_then(|j| j.get(&tr.tool_call_id));
        if tr.tool_name == "exec_job" || tracked_job.is_some() {
            let raw_command = if let Some(cmd) = call
                .and_then(|c| c.arguments.get("command"))
                .and_then(JsonValue::as_str)
            {
                cmd.to_owned()
            } else if let Some(inp) = call
                .and_then(|c| c.arguments.get("input"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
            {
                format!("{} {inp}", tr.tool_name)
            } else {
                tr.tool_name.clone()
            };

            let mut exit_code: Option<i32> = tracked_job.and_then(|j| j.exit_code);
            let mut status: String = tracked_job
                .map(|j| j.state.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if tr.is_error {
                        "error".to_owned()
                    } else {
                        "exited".to_owned()
                    }
                });
            if exit_code.is_none() {
                if let Some(parsed_exit) = exit_code_re
                    .and_then(|re| re.captures(&text))
                    .and_then(|c| c.get(1))
                    .and_then(|m| m.as_str().parse::<i32>().ok())
                {
                    exit_code = Some(parsed_exit);
                } else if text.contains("lost_on_executor_restart") || text.contains("restarted") {
                    status = "lost_on_executor_restart".to_owned();
                } else if !tr.is_error {
                    exit_code = Some(0);
                }
            }
            let is_error = tr.is_error
                || exit_code.is_some_and(|c| c != 0)
                || status == "lost_on_executor_restart";
            command_exits.push(DeterministicCommandExit {
                command: truncate_inline(&raw_command, 120),
                exit_code,
                status,
                is_error,
            });
        }
    }

    let bounded_operator_messages = bound_operator_messages(&operator_messages);
    let modified_files: Vec<DeterministicModifiedFile> = modified_by_path
        .iter()
        .map(|(path, &action)| DeterministicModifiedFile {
            path: path.clone(),
            action,
        })
        .collect();

    let mut prioritized_files: Vec<String> = anchors_by_file.keys().cloned().collect();
    prioritized_files.sort_by(|a, b| {
        let a_mod = modified_by_path.contains_key(a);
        let b_mod = modified_by_path.contains_key(b);
        b_mod.cmp(&a_mod).then_with(|| {
            let a_idx = file_touch_order.iter().rposition(|p| p == a).unwrap_or(0);
            let b_idx = file_touch_order.iter().rposition(|p| p == b).unwrap_or(0);
            b_idx.cmp(&a_idx)
        })
    });

    let mut verified_anchors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file_path in prioritized_files.into_iter().take(MAX_ANCHOR_FILES) {
        if let Some(line_map) = anchors_by_file.get(&file_path)
            && !line_map.is_empty()
        {
            let lines: Vec<String> = line_map
                .values()
                .take(MAX_ANCHORS_PER_FILE)
                .cloned()
                .collect();
            verified_anchors.insert(file_path, lines);
        }
    }

    let exit_start = command_exits.len().saturating_sub(MAX_COMMAND_EXITS);
    let recent_command_exits = command_exits[exit_start..].to_vec();

    let active_modules: Vec<DeterministicActiveModule> = match input.modules {
        Some(mods_map) => {
            let mut out: Vec<DeterministicActiveModule> = mods_map
                .values()
                .filter(|m| {
                    m.enabled
                        && m.prompt_section
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty())
                })
                .map(|m| DeterministicActiveModule {
                    module_id: m.module_id.clone(),
                    name: m.name.clone(),
                    version: m.version,
                    prompt_section: m
                        .prompt_section
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                })
                .collect();
            out.sort_by(|a, b| a.module_id.cmp(&b.module_id));
            out
        }
        None => prior_active_modules.into_values().collect(),
    };

    DeterministicCheckpointState {
        operator_messages: bounded_operator_messages,
        modified_files,
        verified_anchors,
        command_exits: recent_command_exits,
        active_modules,
    }
}

pub fn normalize_checkpoint_markdown(raw: &str) -> String {
    static FENCED_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let mut cleaned = raw.trim().to_owned();
    if let Some(re) = FENCED_RE
        .get_or_init(|| Regex::new(r"(?is)^```(?:markdown|md)?\s*\n(.*?)\n```$").ok())
        .as_ref()
        && let Some(caps) = re.captures(&cleaned)
        && let Some(inner) = caps.get(1)
    {
        cleaned = inner.as_str().trim().to_owned();
    }
    cleaned = sanitize_reserved_tags(&cleaned);

    let lower = cleaned.to_lowercase();
    let mut missing: Vec<String> = Vec::new();
    for &heading in REQUIRED_CHECKPOINT_SECTIONS {
        if !lower.contains(&heading.to_lowercase()) {
            missing.push(format!("{heading}\n- (none)"));
        }
    }
    if !missing.is_empty() {
        let appended = missing.join("\n\n");
        cleaned = if cleaned.is_empty() {
            appended
        } else {
            format!("{cleaned}\n\n{appended}")
        };
    }
    cleaned
}

pub struct SssmCheckpointRenderParams<'a> {
    pub strategy: CompactionMode,
    pub model_label: &'a str,
    pub family: ModelFamily,
    pub reason: &'a str,
    pub semantic_markdown: &'a str,
    pub deterministic: &'a DeterministicCheckpointState,
}

fn escape_checkpoint_xml_attr(value: &str) -> String {
    sanitize_reserved_tags(value)
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Renders the `<c1-sssm-checkpoint kind="c1.sssm.checkpoint/1" ...>` hybrid working-memory block.
pub fn render_sssm_checkpoint(params: SssmCheckpointRenderParams<'_>) -> String {
    let normalized_semantic = normalize_checkpoint_markdown(params.semantic_markdown);

    let op_block = if params.deterministic.operator_messages.is_empty() {
        "(none)".to_owned()
    } else {
        params
            .deterministic
            .operator_messages
            .iter()
            .enumerate()
            .map(|(idx, msg)| {
                let indented = sanitize_reserved_tags(msg).replace('\n', "\n   ");
                format!("{}. {indented}", idx + 1)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let mod_block = if params.deterministic.modified_files.is_empty() {
        "(none)".to_owned()
    } else {
        params
            .deterministic
            .modified_files
            .iter()
            .map(|f| format!("- {} ({})", sanitize_reserved_tags(&f.path), f.action.as_str()))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let anchor_block = if params.deterministic.verified_anchors.is_empty() {
        "(none)".to_owned()
    } else {
        params
            .deterministic
            .verified_anchors
            .iter()
            .map(|(file_path, lines)| {
                let rendered_lines = lines
                    .iter()
                    .map(|l| sanitize_reserved_tags(l))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!("### {}\n{rendered_lines}", sanitize_reserved_tags(file_path))
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    };

    let cmd_block = if params.deterministic.command_exits.is_empty() {
        "(none)".to_owned()
    } else {
        params
            .deterministic
            .command_exits
            .iter()
            .map(|c| {
                let exit_str = match c.exit_code {
                    Some(code) => code.to_string(),
                    None => "unknown".to_owned(),
                };
                format!(
                    "- [exit={exit_str}, status={}] {}",
                    c.status,
                    sanitize_reserved_tags(&c.command)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let prompt_id = resolve_compaction_prompt_spec(params.family).id;
    let mut sections = vec![
        format!(
            r#"<c1-sssm-checkpoint kind="{SSSM_CHECKPOINT_KIND}" version="{SSSM_CHECKPOINT_KIND}" strategy="{}" model="{}" family="{}" prompt="{}" reason="{}">"#,
            params.strategy.as_str(),
            escape_checkpoint_xml_attr(params.model_label),
            params.family.as_str(),
            prompt_id.as_str(),
            escape_checkpoint_xml_attr(params.reason),
        ),
        normalized_semantic,
        String::new(),
        "<c1-operator-messages>".to_owned(),
        op_block,
        "</c1-operator-messages>".to_owned(),
        String::new(),
        "<c1-modified-files>".to_owned(),
        mod_block,
        "</c1-modified-files>".to_owned(),
        String::new(),
        "<c1-verified-anchors>".to_owned(),
        anchor_block,
        "</c1-verified-anchors>".to_owned(),
        String::new(),
        "<c1-command-exits>".to_owned(),
        cmd_block,
        "</c1-command-exits>".to_owned(),
    ];

    if !params.deterministic.active_modules.is_empty() {
        sections.push(String::new());
        sections.push("<c1-active-modules>".to_owned());
        for m in &params.deterministic.active_modules {
            sections.push(format!(
                "<c1-module-active id=\"{}\" name=\"{}\" version=\"{}\">\n{}\n</c1-module-active>",
                escape_checkpoint_xml_attr(&m.module_id),
                escape_checkpoint_xml_attr(&m.name),
                m.version,
                sanitize_reserved_tags(&m.prompt_section),
            ));
        }
        sections.push("</c1-active-modules>".to_owned());
    }

    sections.push("</c1-sssm-checkpoint>".to_owned());
    sections.join("\n")
}

// ─── Warm-Prefix Fork & Cold-Serialized Transcript Builders ──────────────────

fn contribute_entry_messages(entry: &EntryRecord, edit: Option<&ContextEdit>) -> Vec<Message> {
    let raw: &[Message] = match edit {
        Some(ContextEdit::Omit { .. }) => return Vec::new(),
        Some(ContextEdit::Replace { messages, .. }) => messages.as_slice(),
        None => entry.model.as_deref().unwrap_or(&[]),
    };
    raw.iter()
        .filter(|msg| match msg {
            Message::Assistant(a) => !matches!(
                a.stop_reason,
                StopReason::Aborted | StopReason::Error | StopReason::Deferred
            ),
            _ => true,
        })
        .cloned()
        .collect()
}

fn find_baseline_system_message(
    entries: &[EntryRecord],
    edits: &BTreeMap<EntryId, ContextEdit>,
) -> Option<SystemMessage> {
    let head_id = entries
        .first()
        .filter(|e| e.head.is_some())
        .map(|e| e.id);
    for entry in entries {
        if let Some(hid) = head_id
            && entry.id <= hid
        {
            continue;
        }
        let contributed = contribute_entry_messages(entry, edits.get(&entry.id));
        if entry.kind == SYSTEM_ENTRY.kind {
            for msg in contributed {
                if let Message::System(sys) = msg {
                    return Some(sys);
                }
            }
            return None;
        }
        if head_id.is_none() && contributed.iter().any(|m| matches!(m, Message::System(_))) {
            return None;
        }
    }
    None
}

fn model_supports_mid_convo_system_messages(model: &Model) -> bool {
    if matches!(
        model.api,
        Api::AnthropicMessages
            | Api::OpenAiResponses
            | Api::OpenAiCodexResponses
            | Api::AzureOpenAiResponses
            | Api::OpenAiCompletions
    ) {
        return model
            .compat
            .as_ref()
            .and_then(|c| c.supports_mid_convo_system_messages)
            == Some(true);
    }
    false
}

/// Reconstructs the exact warm KV-cached prefix (`[Message::System(tools+sections), ...prefix_messages, checkpoint_prompt]`)
/// so Anthropic, OpenAI, Gemini, and `FauxProvider` hit 90–98% of the cached prefix on `warm_prefix_fork`.
pub fn build_warm_fork_messages(
    entries: &[EntryRecord],
    messages: &[Message],
    checkpoint_prompt: &str,
    now_ms: i64,
    baseline_system: Option<&SystemMessage>,
    collapsed_system: Option<&SystemMessage>,
) -> Option<Vec<Message>> {
    if messages.is_empty() {
        return None;
    }

    let empty_edits = BTreeMap::new();
    let fallback_baseline = find_baseline_system_message(entries, &empty_edits);
    let baseline = baseline_system.or(fallback_baseline.as_ref());

    let mut ordered = messages.to_vec();
    let sys_idx = ordered.iter().position(|m| matches!(m, Message::System(_)));

    match sys_idx {
        None => {
            let leading = collapsed_system.or(baseline)?;
            let mut with_sys = Vec::with_capacity(ordered.len() + 2);
            with_sys.push(Message::System(leading.clone()));
            with_sys.extend(ordered);
            ordered = with_sys;
        }
        Some(idx) if idx > 0 => {
            let only_users_before = ordered[..idx].iter().all(|m| matches!(m, Message::User(_)));
            let matches_baseline = match (&ordered[idx], baseline) {
                (Message::System(sys_msg), Some(base_sys)) => sys_msg == base_sys,
                _ => false,
            };
            if only_users_before || matches_baseline {
                let sys_msg = ordered.remove(idx);
                ordered.insert(0, sys_msg);
            }
        }
        Some(_) => {}
    }

    if let Some(collapsed) = collapsed_system
        && matches!(ordered.first(), Some(Message::System(_)))
    {
        let mut next = Vec::with_capacity(ordered.len() + 1);
        next.push(Message::System(collapsed.clone()));
        for m in ordered.into_iter().skip(1) {
            if !matches!(m, Message::System(_)) {
                next.push(m);
            }
        }
        ordered = next;
    }

    if !matches!(ordered.first(), Some(Message::System(_))) {
        return None;
    }

    // Never send a trailing assistant turn with unanswered tool calls.
    if let Some(Message::Assistant(last_asst)) = ordered.last()
        && last_asst
            .content
            .iter()
            .any(|b| matches!(b, AssistantContentBlock::ToolCall(_)))
    {
        return None;
    }

    ordered.push(Message::User(UserMessage {
        content: UserContent::Blocks(vec![UserContentBlock::Text(TextContent::new(
            checkpoint_prompt,
        ))]),
        timestamp: now_ms,
    }));
    Some(ordered)
}

/// Serializes conversation messages for `cold_serialized` compaction, bounding each tool result to
/// `1,500` characters and clamping overall transcript length to `max_chars`.
pub fn serialize_transcript_for_cold_compaction(messages: &[Message], max_chars: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    for message in messages {
        match message {
            Message::System(_) | Message::Developer(_) | Message::ClassifierResult(_) => {}
            Message::User(_) => {
                let text = extract_message_text(message);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    parts.push(format!("[User]: {trimmed}"));
                }
            }
            Message::Assistant(asst) => {
                let text_parts: Vec<&str> = asst
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        AssistantContentBlock::Text(t) => Some(t.text.as_str()),
                        _ => None,
                    })
                    .collect();
                let call_parts: Vec<String> = asst
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        AssistantContentBlock::ToolCall(tc) => {
                            let args_json = serde_json::to_string(&tc.arguments)
                                .unwrap_or_else(|_| "{}".to_owned());
                            let clipped_args: String = args_json.chars().take(400).collect();
                            Some(format!("{}({clipped_args})", tc.name))
                        }
                        _ => None,
                    })
                    .collect();
                if !text_parts.is_empty() {
                    parts.push(format!("[Assistant]: {}", text_parts.join("\n")));
                }
                if !call_parts.is_empty() {
                    parts.push(format!("[Assistant tool calls]: {}", call_parts.join("; ")));
                }
            }
            Message::ToolResult(tr) => {
                let raw = extract_tool_result_text(tr);
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    let char_count = trimmed.chars().count();
                    let clipped = if char_count <= MAX_COLD_TOOL_RESULT_CHARS {
                        trimmed.to_owned()
                    } else {
                        let head: String = trimmed.chars().take(MAX_COLD_TOOL_RESULT_CHARS).collect();
                        let omitted = char_count - MAX_COLD_TOOL_RESULT_CHARS;
                        format!("{head}\n[... {omitted} chars truncated]")
                    };
                    let err_suffix = if tr.is_error { ", ERROR" } else { "" };
                    parts.push(format!(
                        "[Tool result ({}{err_suffix})]: {clipped}",
                        tr.tool_name
                    ));
                }
            }
        }
    }

    let joined = parts.join("\n\n");
    let joined_chars = joined.chars().count();
    if joined_chars <= max_chars {
        return joined;
    }

    let head_budget = max_chars / 4;
    let tail_budget = max_chars
        .saturating_sub(head_budget)
        .saturating_sub(128)
        .max(1_000)
        .min(joined_chars.saturating_sub(head_budget));
    let omitted = joined_chars.saturating_sub(head_budget + tail_budget);
    let head: String = joined.chars().take(head_budget).collect();
    let tail: String = joined
        .chars()
        .skip(joined_chars.saturating_sub(tail_budget))
        .collect();
    format!(
        "{head}\n\n[... {omitted} middle transcript characters omitted to fit compaction window ...]\n\n{tail}"
    )
}

pub fn compute_warm_fork_max_tokens(model: &Model, context_tokens: u64) -> u64 {
    let model_cap = if model.max_tokens > 0 {
        model.max_tokens
    } else {
        8_192
    };
    if model.context_window == 0 {
        return 8_192_u64.min(model_cap);
    }
    let remaining_headroom = model
        .context_window
        .saturating_sub(context_tokens)
        .saturating_sub(1_500)
        .max(1_024);
    8_192_u64.min(model_cap).min(remaining_headroom)
}

pub fn compute_cold_serialized_budget(model: &Model) -> (u64, usize) {
    let model_cap = if model.max_tokens > 0 {
        model.max_tokens
    } else {
        8_192
    };
    if model.context_window == 0 {
        return (8_192_u64.min(model_cap), 80_000);
    }
    let quarter_win = (model.context_window / 4).max(1_024);
    let max_tokens = 8_192_u64.min(model_cap).min(quarter_win);
    let input_token_budget = model
        .context_window
        .saturating_sub(max_tokens)
        .saturating_sub(2_048)
        .max(1_024);
    let max_serial_chars = (((input_token_budget as f64) * 2.5).floor() as usize).clamp(2_500, 120_000);
    (max_tokens, max_serial_chars)
}

fn extract_valid_summary_text(message: &AssistantMessage) -> Option<String> {
    if message.stop_reason != StopReason::Stop
        || message
            .content
            .iter()
            .any(|b| matches!(b, AssistantContentBlock::ToolCall(_)))
    {
        return None;
    }
    let text = message
        .content
        .iter()
        .filter_map(|b| match b {
            AssistantContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

struct TailWindowMetrics {
    kept_recent_tokens: u64,
    summarized_tokens: u64,
    measured_context_tokens: u64,
    last_response_at_ms: Option<u64>,
    cache_observed: bool,
    baseline_system: Option<SystemMessage>,
    collapsed_system: Option<SystemMessage>,
}

fn scan_entries_for_compaction(
    entries: &[EntryRecord],
    first_kept_entry_id: Option<EntryId>,
    summarized_messages: &[Message],
    active_model: &Model,
) -> TailWindowMetrics {
    let mut edits = BTreeMap::new();
    for entry in entries {
        if let Some(ref entry_edits) = entry.edits {
            for e in entry_edits {
                let target = match e {
                    ContextEdit::Omit { target } | ContextEdit::Replace { target, .. } => *target,
                };
                edits.insert(target, e.clone());
            }
        }
    }

    let head_id = entries
        .first()
        .filter(|e| e.head.is_some())
        .map(|e| e.id);

    let kept_entries: Vec<&EntryRecord> = match first_kept_entry_id {
        Some(first_kept) => entries
            .iter()
            .filter(|e| {
                if let Some(hid) = head_id
                    && e.id <= hid
                {
                    return false;
                }
                e.id >= first_kept
            })
            .collect(),
        None => Vec::new(),
    };

    let mut kept_recent_tokens = 0_u64;
    for entry in &kept_entries {
        for msg in contribute_entry_messages(entry, edits.get(&entry.id)) {
            kept_recent_tokens = kept_recent_tokens.saturating_add(estimate_message_tokens(&msg));
        }
    }

    let summarized_tokens: u64 = summarized_messages
        .iter()
        .map(estimate_message_tokens)
        .sum();

    let active_messages: Vec<Message> = entries
        .iter()
        .flat_map(|e| contribute_entry_messages(e, edits.get(&e.id)))
        .collect();

    let active_model_label = format!("{}/{}", active_model.provider, active_model.id);
    let mut measured_idx: Option<usize> = None;
    let mut measured_base = 0_u64;
    let mut last_response_at_ms: Option<u64> = None;
    let mut cache_observed = false;

    for (idx, msg) in active_messages.iter().enumerate().rev() {
        let Message::Assistant(asst) = msg else {
            continue;
        };
        if asst.stop_reason == StopReason::Pending {
            continue;
        }
        let msg_label = format!("{}/{}", asst.provider, asst.model);
        if msg_label == active_model_label {
            if last_response_at_ms.is_none() {
                let ts = u64::try_from(asst.timestamp.max(0)).unwrap_or(0);
                last_response_at_ms = Some(ts.saturating_add(asst.duration_ms.unwrap_or(0)));
            }
            if asst.usage.cache_read > 0 || asst.usage.cache_write > 0 {
                cache_observed = true;
            }
        }
        if measured_idx.is_none() {
            let ct = calculate_context_tokens(&asst.usage);
            if ct > 0 {
                measured_idx = Some(idx);
                measured_base = ct;
            }
        }
    }

    let measured_context_tokens = match measured_idx {
        Some(idx) => {
            let trailing: u64 = active_messages[idx + 1..]
                .iter()
                .map(estimate_message_tokens)
                .sum();
            measured_base.saturating_add(trailing)
        }
        None => 0,
    };

    let baseline_system = find_baseline_system_message(entries, &edits);
    let has_tail_system_mutation = kept_entries.iter().any(|entry| {
        if entry.kind != SYSTEM_ENTRY.kind {
            return false;
        }
        contribute_entry_messages(entry, edits.get(&entry.id))
            .into_iter()
            .filter_map(|m| match m {
                Message::System(s) => Some(s),
                _ => None,
            })
            .any(|s| Some(&s) != baseline_system.as_ref())
    });

    let collapsed_system =
        if has_tail_system_mutation && !model_supports_mid_convo_system_messages(active_model) {
            get_current_system_message(&active_messages)
        } else {
            None
        };

    TailWindowMetrics {
        kept_recent_tokens,
        summarized_tokens,
        measured_context_tokens,
        last_response_at_ms,
        cache_observed,
        baseline_system,
        collapsed_system,
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Pluggable C1 SSSM compaction strategy implementing `rpi_durable::CompactionStrategy` with
/// `warm_prefix_fork` primary execution, `cold_serialized` fallback, ROI + `model.cost.tiers`
/// cliff gating, and deterministic Core state preservation.
#[derive(Clone)]
pub struct C1CompactionStrategy {
    clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    cache_retention: Option<CacheRetention>,
}

impl std::fmt::Debug for C1CompactionStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C1CompactionStrategy")
            .field("has_custom_clock", &self.clock.is_some())
            .field("cache_retention", &self.cache_retention)
            .finish()
    }
}

impl Default for C1CompactionStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl C1CompactionStrategy {
    pub fn new() -> Self {
        Self {
            clock: None,
            cache_retention: None,
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn with_cache_retention(mut self, retention: CacheRetention) -> Self {
        self.cache_retention = Some(retention);
        self
    }

    fn now_ms(&self, session_now_ms: Option<i64>) -> u64 {
        if let Some(ref cb) = self.clock {
            return cb();
        }
        if let Some(s_now) = session_now_ms {
            return u64::try_from(s_now.max(0)).unwrap_or(0);
        }
        current_unix_ms()
    }
}

impl CompactionStrategy for C1CompactionStrategy {
    fn resolve_overrides<'a>(
        &'a self,
        session: &'a Session,
        conversation_id: ConversationId,
        _model: &'a Model,
        _settings: &'a HarnessSettings,
        context: &'a rpi_foundation::Context,
    ) -> BoxFuture<'a, Result<Option<CompactionPolicyOverrides>, DurableError>> {
        Box::pin(async move {
            let doc = session
                .snapshot_conversation(c1_compaction_doc(), conversation_id, context)
                .await?;
            Ok(doc.map(|d| CompactionPolicyOverrides {
                enabled: d.enabled,
                reserve_tokens: d.reserve_tokens,
                keep_recent_tokens: d.keep_recent_tokens,
                background_tokens: d.background_tokens,
            }))
        })
    }

    fn should_compact(&self, ctx: &CompactionCheckContext) -> bool {
        if ctx.overflow_triggered {
            return true;
        }

        let head_marker = ctx
            .entries
            .first()
            .filter(|e| e.head.is_some())
            .cloned();
        let latest_entry_id = ctx.entries.last().map(|e| e.id);
        let view = ContextView {
            head_marker,
            entries: ctx.entries.clone(),
            messages: ctx.transcript.raw_messages.clone(),
            latest_entry_id,
        };
        let cut = select_cut(&view, ctx.keep_recent_tokens);
        let hard_budget = ctx.model.context_window.saturating_sub(ctx.reserve_tokens);
        if cut.is_none()
            && (ctx.model.context_window == 0 || ctx.estimated_context_tokens < hard_budget)
        {
            return false;
        }

        let first_kept = cut.and_then(|idx| view.entries.get(idx).map(|e| e.id));
        let summarized_msgs: Vec<Message> = match cut {
            Some(idx) => {
                let mut edits = BTreeMap::new();
                for entry in &view.entries {
                    if let Some(ref ee) = entry.edits {
                        for e in ee {
                            let t = match e {
                                ContextEdit::Omit { target }
                                | ContextEdit::Replace { target, .. } => *target,
                            };
                            edits.insert(t, e.clone());
                        }
                    }
                }
                view.entries
                    .iter()
                    .take(idx)
                    .flat_map(|e| contribute_entry_messages(e, edits.get(&e.id)))
                    .collect()
            }
            None => view.messages.clone(),
        };

        let metrics = scan_entries_for_compaction(
            &ctx.entries,
            first_kept,
            &summarized_msgs,
            &ctx.model,
        );
        let context_tokens = ctx
            .estimated_context_tokens
            .max(metrics.measured_context_tokens)
            .max(metrics.summarized_tokens.saturating_add(metrics.kept_recent_tokens));
        let post_compact_tokens = metrics
            .kept_recent_tokens
            .saturating_add(ESTIMATED_CHECKPOINT_TOKENS);

        let mut gate_input = ShouldCompactInput::new(
            ctx.model.clone(),
            "threshold",
            context_tokens,
            post_compact_tokens,
            metrics.summarized_tokens,
            self.now_ms(None),
        );
        gate_input.last_response_at_ms = metrics.last_response_at_ms;
        gate_input.cache_retention = self.cache_retention;
        gate_input.cache_observed = metrics.cache_observed;
        gate_input.reserve_tokens = Some(ctx.reserve_tokens);
        gate_input.background_tokens = ctx.background_tokens;

        should_compact(&gate_input).compact
    }

    fn compact<'a>(
        &'a self,
        ctx: CompactionRunContext,
    ) -> BoxFuture<'a, Result<CompactionOutcome, DurableError>> {
        Box::pin(async move {
            if ctx.summarized_messages.is_empty() {
                return Ok(CompactionOutcome::Skipped {
                    reason: "No messages eligible to compact".to_owned(),
                });
            }

            let agent_state = ctx
                .session
                .snapshot_conversation(agent_doc(), ctx.conversation_id, &ctx.context)
                .await?
                .unwrap_or_default();
            let compaction_doc = ctx
                .session
                .snapshot_conversation(c1_compaction_doc(), ctx.conversation_id, &ctx.context)
                .await?
                .unwrap_or_default();

            if ctx.reason == "threshold" && compaction_doc.enabled == Some(false) {
                return Ok(CompactionOutcome::Skipped {
                    reason: "Automatic compaction is disabled for this conversation".to_owned(),
                });
            }

            let jobs_doc = ctx
                .session
                .snapshot_conversation(c1_jobs_snapshot_doc(), ctx.conversation_id, &ctx.context)
                .await?;
            let modules_doc = ctx
                .session
                .snapshot_conversation(c1_modules_doc(), ROOT_CONVERSATION_ID, &ctx.context)
                .await?;

            let override_model = match (
                compaction_doc.override_provider.as_deref(),
                compaction_doc.override_model_id.as_deref(),
            ) {
                (Some(prov), Some(mid)) => ctx.models.get_model(prov, mid),
                _ => None,
            };

            let scan = scan_entries_for_compaction(
                &ctx.entries,
                ctx.first_kept_entry_id,
                &ctx.summarized_messages,
                &ctx.model,
            );
            let context_tokens = scan
                .measured_context_tokens
                .max(scan.summarized_tokens.saturating_add(scan.kept_recent_tokens));
            let post_compact_tokens = scan
                .kept_recent_tokens
                .saturating_add(ESTIMATED_CHECKPOINT_TOKENS);
            let now_i64 = ctx.session.now_ms();
            let now_ms = self.now_ms(Some(now_i64));
            let cache_retention = self
                .cache_retention
                .or(agent_state.cache_retention)
                .unwrap_or(ctx.settings.default_cache_retention);
            let reserve_tokens = compaction_doc
                .reserve_tokens
                .unwrap_or(ctx.settings.compaction_reserve_tokens);
            let background_tokens = compaction_doc
                .background_tokens
                .or(ctx.settings.compaction_background_tokens);

            let mut gate_input = ShouldCompactInput::new(
                ctx.model.clone(),
                ctx.reason.clone(),
                context_tokens,
                post_compact_tokens,
                scan.summarized_tokens,
                now_ms,
            );
            gate_input.last_response_at_ms = scan.last_response_at_ms;
            gate_input.cache_retention = Some(cache_retention);
            gate_input.cache_observed = scan.cache_observed;
            gate_input.reserve_tokens = Some(reserve_tokens);
            gate_input.background_tokens = background_tokens;
            gate_input.has_override_model = override_model.is_some();

            let gate = should_compact(&gate_input);
            let active_model_label = format!("{}/{}", ctx.model.provider, ctx.model.id);
            let active_family = resolve_model_family(&ctx.model);

            if !gate.compact {
                let declined = StoredCompactionDecision {
                    timestamp_ms: now_ms,
                    reason: ctx.reason.clone(),
                    compact: false,
                    strategy: CompactionGateStrategy::Decline,
                    reason_code: gate.reason_code,
                    explanation: gate.explanation.clone(),
                    model_label: active_model_label,
                    model_family: active_family,
                    context_tokens: gate.metrics.context_tokens,
                    post_compact_tokens: gate.metrics.post_compact_tokens,
                    token_reduction: gate.metrics.token_reduction,
                    cache_warm: gate.metrics.cache_warm,
                    cache_discount_ratio: gate.metrics.cache_discount_ratio,
                    next_pricing_cliff_tokens: gate.metrics.next_pricing_cliff_tokens,
                    net_savings_usd: gate.metrics.net_savings_usd,
                    payback_turns: gate
                        .metrics
                        .payback_turns
                        .is_finite()
                        .then_some(gate.metrics.payback_turns),
                    compaction_cache_read_tokens: None,
                    compaction_cache_write_tokens: None,
                    compaction_input_tokens: None,
                    compaction_hit_rate: None,
                };
                if !ctx.session.is_read_only() {
                    let conv_id = ctx.conversation_id;
                    let dec_clone = declined.clone();
                    let _ = ctx
                        .session
                        .commit(
                            move |tx| {
                                let dec_clone = dec_clone.clone();
                                async move {
                                    let mut guard =
                                        tx.conversation_doc(c1_compaction_doc(), conv_id).await?;
                                    guard.last_decision = Some(dec_clone);
                                    guard.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await;
                }
                return Ok(CompactionOutcome::Skipped {
                    reason: gate.explanation,
                });
            }

            let deterministic = extract_deterministic_state(DeterministicExtractInput {
                entries: &ctx.entries,
                messages: &ctx.summarized_messages,
                jobs: jobs_doc.as_ref().map(|j| &j.items),
                modules: modules_doc.as_ref().map(|m| &m.items),
            });

            let mut used_strategy = match gate.strategy {
                CompactionGateStrategy::WarmPrefixFork => CompactionMode::WarmPrefixFork,
                _ => CompactionMode::ColdSerialized,
            };
            let mut used_model = if used_strategy == CompactionMode::ColdSerialized {
                override_model.clone().unwrap_or_else(|| ctx.model.clone())
            } else {
                ctx.model.clone()
            };
            let mut used_family = resolve_model_family(&used_model);
            let mut semantic_markdown: Option<String> = None;
            let mut reply_usage: Option<Usage> = None;
            let mut failure_reason: Option<String> = None;

            let active_thinking = agent_state
                .thinking_level
                .or(Some(ctx.settings.default_thinking_level));

            // 1. Execute `warm_prefix_fork` when selected, preserving exact cached `system_message` + `tools` + prefix!
            if used_strategy == CompactionMode::WarmPrefixFork {
                let prompt =
                    build_compaction_prompt(active_family, ctx.custom_instructions.as_deref());
                let baseline_sys = scan
                    .baseline_system
                    .as_ref()
                    .or(ctx.transcript.system_message.as_ref());
                let warm_messages = build_warm_fork_messages(
                    &ctx.entries,
                    &ctx.summarized_messages,
                    &prompt,
                    now_i64,
                    baseline_sys,
                    scan.collapsed_system.as_ref(),
                );
                match warm_messages {
                    None => {
                        used_strategy = CompactionMode::ColdSerialized;
                        used_model = override_model.clone().unwrap_or_else(|| ctx.model.clone());
                        used_family = resolve_model_family(&used_model);
                    }
                    Some(messages_with_prompt) => {
                        let reasoning = resolve_cache_safe_fork_reasoning(
                            &ctx.model,
                            active_thinking,
                            false,
                        );
                        let max_tokens = compute_warm_fork_max_tokens(&ctx.model, context_tokens);
                        let safe_tool_choice = is_tool_choice_none_cache_safe(&ctx.model)
                            .then_some(ToolChoice::None);
                        let options = SimpleStreamOptions {
                            stream: StreamOptions {
                                cache_retention: Some(cache_retention),
                                disable_continuation: true,
                                max_tokens: Some(max_tokens),
                                session_id: ctx.provider_session_id.clone(),
                                tool_choice: safe_tool_choice,
                                signal: ctx.context.abort_signal().cloned(),
                                telemetry: Some(ctx.context.telemetry().clone()),
                                ..StreamOptions::default()
                            },
                            tool_choice: safe_tool_choice,
                            reasoning,
                            ..SimpleStreamOptions::default()
                        };
                        let stream_ctx = StreamContext {
                            system_prompt: None,
                            messages: messages_with_prompt,
                            tools: None,
                        };
                        let reply = ctx
                            .models
                            .complete_simple(&ctx.model, &stream_ctx, &options)
                            .await;
                        ctx.context.check_aborted()?;
                        reply_usage = Some(reply.usage.clone());
                        semantic_markdown = extract_valid_summary_text(&reply);
                        if semantic_markdown.is_none() {
                            failure_reason = Some(reply.error_message.unwrap_or_else(|| {
                                format!(
                                    "warm_prefix_fork returned stopReason={}",
                                    reply.stop_reason
                                )
                            }));
                            used_strategy = CompactionMode::ColdSerialized;
                            used_model =
                                override_model.clone().unwrap_or_else(|| ctx.model.clone());
                            used_family = resolve_model_family(&used_model);
                        }
                    }
                }
            }

            // 2. Execute `cold_serialized` if chosen or as clean fallback when `warm_prefix_fork` emits a tool call / errors.
            if semantic_markdown.is_none() {
                let (max_tokens, max_serial_chars) = compute_cold_serialized_budget(&used_model);
                let serialized = serialize_transcript_for_cold_compaction(
                    &ctx.summarized_messages,
                    max_serial_chars,
                );
                let prompt =
                    build_compaction_prompt(used_family, ctx.custom_instructions.as_deref());
                let reasoning =
                    resolve_cache_safe_fork_reasoning(&used_model, active_thinking, true);
                let options = SimpleStreamOptions {
                    stream: StreamOptions {
                        cache_retention: Some(CacheRetention::None),
                        disable_continuation: true,
                        max_tokens: Some(max_tokens),
                        session_id: None,
                        signal: ctx.context.abort_signal().cloned(),
                        telemetry: Some(ctx.context.telemetry().clone()),
                        ..StreamOptions::default()
                    },
                    reasoning,
                    ..SimpleStreamOptions::default()
                };
                let stream_ctx = StreamContext {
                    system_prompt: Some(
                        "You are C1's context compaction summarizer. Read the serialized transcript and produce ONLY the requested working-memory checkpoint Markdown. Never continue the task or call any tools.".to_owned(),
                    ),
                    messages: vec![Message::User(UserMessage {
                        content: UserContent::Blocks(vec![UserContentBlock::Text(
                            TextContent::new(format!(
                                "<conversation>\n{serialized}\n</conversation>\n\n{prompt}"
                            )),
                        )]),
                        timestamp: now_i64,
                    })],
                    tools: None,
                };
                let reply = ctx
                    .models
                    .complete_simple(&used_model, &stream_ctx, &options)
                    .await;
                ctx.context.check_aborted()?;
                reply_usage = Some(reply.usage.clone());
                semantic_markdown = extract_valid_summary_text(&reply);
                if semantic_markdown.is_none() {
                    failure_reason = Some(reply.error_message.unwrap_or_else(|| {
                        format!("cold_serialized returned stopReason={}", reply.stop_reason)
                    }));
                }
            }

            let used_model_label = format!("{}/{}", used_model.provider, used_model.id);

            // Decline proactive threshold compaction rather than degrading context if both summarizer attempts failed.
            if semantic_markdown.is_none() && ctx.reason == "threshold" {
                let usage_hit = reply_usage.as_ref().map(compute_turn_cache_hit_rate);
                let failed_record = StoredCompactionDecision {
                    timestamp_ms: now_ms,
                    reason: ctx.reason.clone(),
                    compact: false,
                    strategy: CompactionGateStrategy::Decline,
                    reason_code: gate.reason_code,
                    explanation: format!(
                        "Compaction declined after model summary failure: {}",
                        failure_reason.as_deref().unwrap_or("no summary text")
                    ),
                    model_label: used_model_label,
                    model_family: used_family,
                    context_tokens: gate.metrics.context_tokens,
                    post_compact_tokens: gate.metrics.post_compact_tokens,
                    token_reduction: gate.metrics.token_reduction,
                    cache_warm: gate.metrics.cache_warm,
                    cache_discount_ratio: gate.metrics.cache_discount_ratio,
                    next_pricing_cliff_tokens: gate.metrics.next_pricing_cliff_tokens,
                    net_savings_usd: gate.metrics.net_savings_usd,
                    payback_turns: gate
                        .metrics
                        .payback_turns
                        .is_finite()
                        .then_some(gate.metrics.payback_turns),
                    compaction_cache_read_tokens: reply_usage.as_ref().map(|u| u.cache_read),
                    compaction_cache_write_tokens: reply_usage.as_ref().map(|u| u.cache_write),
                    compaction_input_tokens: reply_usage.as_ref().map(|u| u.input),
                    compaction_hit_rate: usage_hit.map(|(_, hr)| hr),
                };
                if !ctx.session.is_read_only() {
                    let conv_id = ctx.conversation_id;
                    let dec_clone = failed_record.clone();
                    let _ = ctx
                        .session
                        .commit(
                            move |tx| {
                                let dec_clone = dec_clone.clone();
                                async move {
                                    let mut guard =
                                        tx.conversation_doc(c1_compaction_doc(), conv_id).await?;
                                    guard.last_decision = Some(dec_clone);
                                    guard.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await;
                }
                return Ok(CompactionOutcome::Skipped {
                    reason: failed_record.explanation,
                });
            }

            let final_semantic = semantic_markdown.unwrap_or_else(|| {
                let fail_msg = failure_reason.as_deref().unwrap_or("unavailable");
                format!(
                    "## Goal & Current Phase\n\
                     - Continue from the deterministic state preserved below.\n\n\
                     ## Operator Decisions, Preferences & Constraints\n\
                     - See the verbatim operator messages block preserved below.\n\n\
                     ## Architectural Decisions & Confirmed Facts\n\
                     - (none)\n\n\
                     ## Progress\n\
                     - Done: See the modified files and command exits blocks preserved below.\n\
                     - In Progress: Resuming after compaction fallback.\n\
                     - Pending: Continue active task using the verified file anchors preserved below.\n\n\
                     ## Ruled-Out Hypotheses & Traps (Do Not Repeat)\n\
                     - (none)\n\n\
                     ## Open Questions & Blockers\n\
                     - Semantic compaction model call failed ({fail_msg}); deterministic Core state was preserved cleanly."
                )
            });

            let summary = render_sssm_checkpoint(SssmCheckpointRenderParams {
                strategy: used_strategy,
                model_label: &used_model_label,
                family: used_family,
                reason: &ctx.reason,
                semantic_markdown: &final_semantic,
                deterministic: &deterministic,
            });

            let usage_hit = reply_usage.as_ref().map(compute_turn_cache_hit_rate);
            let completed_record = StoredCompactionDecision {
                timestamp_ms: now_ms,
                reason: ctx.reason.clone(),
                compact: true,
                strategy: CompactionGateStrategy::from(used_strategy),
                reason_code: gate.reason_code,
                explanation: gate.explanation,
                model_label: used_model_label,
                model_family: used_family,
                context_tokens: gate.metrics.context_tokens,
                post_compact_tokens: gate.metrics.post_compact_tokens,
                token_reduction: gate.metrics.token_reduction,
                cache_warm: gate.metrics.cache_warm,
                cache_discount_ratio: gate.metrics.cache_discount_ratio,
                next_pricing_cliff_tokens: gate.metrics.next_pricing_cliff_tokens,
                net_savings_usd: gate.metrics.net_savings_usd,
                payback_turns: gate
                    .metrics
                    .payback_turns
                    .is_finite()
                    .then_some(gate.metrics.payback_turns),
                compaction_cache_read_tokens: reply_usage.as_ref().map(|u| u.cache_read),
                compaction_cache_write_tokens: reply_usage.as_ref().map(|u| u.cache_write),
                compaction_input_tokens: reply_usage.as_ref().map(|u| u.input),
                compaction_hit_rate: usage_hit.map(|(_, hr)| hr),
            };

            if !ctx.session.is_read_only() {
                let conv_id = ctx.conversation_id;
                let dec_clone = completed_record;
                ctx.session
                    .commit(
                        move |tx| {
                            let dec_clone = dec_clone.clone();
                            async move {
                                let mut guard =
                                    tx.conversation_doc(c1_compaction_doc(), conv_id).await?;
                                guard.checkpoint_count = guard.checkpoint_count.saturating_add(1);
                                guard.last_checkpoint_at_ms = Some(now_ms);
                                guard.last_strategy = Some(used_strategy);
                                guard.last_decision = Some(dec_clone);
                                guard.flush()?;
                                Ok(())
                            }
                        },
                        &ctx.context,
                    )
                    .await?;
            }

            Ok(CompactionOutcome::Compacted {
                summary,
                first_kept_entry_id: ctx.first_kept_entry_id,
                usage: reply_usage,
                data: Some(serde_json::json!({
                    "strategy": used_strategy.as_str(),
                    "checkpointKind": SSSM_CHECKPOINT_KIND,
                })),
            })
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use rpi_ai::{ModelCost, ModelCostTier, ModelPromptCache, UsageCost};

    fn test_anthropic_model() -> Model {
        Model {
            id: "claude-opus-4-7".to_owned(),
            name: "Claude Opus 4.7".to_owned(),
            api: Api::AnthropicMessages,
            provider: "anthropic".to_owned(),
            base_url: "https://api.anthropic.com".to_owned(),
            reasoning: true,
            input: Vec::new(),
            input_limits: None,
            cost: ModelCost {
                input: 5.0,
                output: 25.0,
                cache_read: 0.5,
                cache_write: 6.25,
                tiers: Some(vec![
                    ModelCostTier {
                        above_tokens: 200_000,
                        input: 10.0,
                        output: 37.5,
                        cache_read: 1.0,
                        cache_write: 12.5,
                    },
                    ModelCostTier {
                        above_tokens: 100_000,
                        input: 5.0,
                        output: 25.0,
                        cache_read: 0.5,
                        cache_write: 6.25,
                    },
                ]),
            },
            headers: None,
            thinking_level_map: None,
            prompt_cache: Some(ModelPromptCache {
                short: Some(300),
                long: Some(3_600),
            }),
            context_window: 400_000,
            max_tokens: 32_000,
            sampling_params: None,
            sampling_params_by_thinking_level: None,
            compat: None,
        }
    }

    fn approx_eq(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn pricing_cliff_and_prompt_cache_warmth_boundaries_are_exact() {
        let mut model = test_anthropic_model();
        // Unsorted tiers with non-surcharge and zero-threshold tiers:
        // 200k cliff has margin min(16_384, floor(200_000 * 0.1)) = 16_384 -> trigger at 183_616.
        assert!(find_next_pricing_cliff(&model, 183_615, 20_000).is_none());
        let cliff_200k = find_next_pricing_cliff(&model, 183_616, 199_999).unwrap();
        assert_eq!(cliff_200k.cliff_tokens, 200_000);
        assert_eq!(cliff_200k.margin_tokens, 16_384);
        assert!(approx_eq(cliff_200k.multiplier, 2.0));
        // post_compact_tokens == cliff_tokens does NOT avoid the cliff.
        assert!(find_next_pricing_cliff(&model, 183_616, 200_000).is_none());

        // Smaller cliff where 10% < 16_384: 100_000 -> margin 10_000 -> trigger at 90_000.
        // Also test surcharge via cache_read-only and output-only, plus zero above_tokens skipped,
        // plus sorting so smaller cliff wins over larger cliff.
        model.cost.tiers = Some(vec![
            ModelCostTier {
                above_tokens: 0,
                input: 99.0,
                output: 99.0,
                cache_read: 99.0,
                cache_write: 99.0,
            },
            ModelCostTier {
                above_tokens: 200_000,
                input: 15.0,
                output: 25.0,
                cache_read: 0.5,
                cache_write: 6.25,
            },
            ModelCostTier {
                above_tokens: 100_000,
                input: 5.0,
                output: 25.0,
                cache_read: 0.8, // cache_read-only surcharge
                cache_write: 6.25,
            },
        ]);
        assert!(find_next_pricing_cliff(&model, 89_999, 20_000).is_none());
        let cliff_100k = find_next_pricing_cliff(&model, 90_000, 99_999).unwrap();
        assert_eq!(cliff_100k.cliff_tokens, 100_000);
        assert_eq!(cliff_100k.margin_tokens, 10_000);
        assert!(approx_eq(cliff_100k.multiplier, 1.0));

        // Output-only surcharge and base_input == 0.0 -> multiplier defaults to 2.0.
        model.cost.input = 0.0;
        model.cost.tiers = Some(vec![ModelCostTier {
            above_tokens: 50_000,
            input: 0.0,
            output: 30.0,
            cache_read: 0.5,
            cache_write: 6.25,
        }]);
        let cliff_out = find_next_pricing_cliff(&model, 45_000, 10_000).unwrap();
        assert_eq!(cliff_out.cliff_tokens, 50_000);
        assert_eq!(cliff_out.margin_tokens, 5_000);
        assert!(approx_eq(cliff_out.multiplier, 2.0));

        // Volume-discount tier (lower rates than base) must NOT trigger a surcharge cliff.
        let mut disc_model = test_anthropic_model();
        disc_model.cost.tiers = Some(vec![ModelCostTier {
            above_tokens: 50_000,
            input: 2.0,
            output: 10.0,
            cache_read: 0.2,
            cache_write: 2.0,
        }]);
        assert!(find_next_pricing_cliff(&disc_model, 49_000, 10_000).is_none());

        // Empty / None tiers -> None.
        model.cost.tiers = None;
        assert!(find_next_pricing_cliff(&model, 195_000, 10_000).is_none());

        // is_prompt_cache_warm exact TTL - 10_000ms margin and ttl <= 10_000ms fallback.
        let m = test_anthropic_model();
        let none_w = is_prompt_cache_warm(&m, None, 1_000_000, Some(CacheRetention::Short), false);
        assert!(!none_w.warm);
        assert_eq!(none_w.ttl_ms, Some(300_000));
        assert_eq!(none_w.elapsed_ms, None);

        // Short TTL = 300_000, margin = 10_000 -> warm iff elapsed <= 290_000.
        let at_edge = is_prompt_cache_warm(
            &m,
            Some(1_000_000 - 290_000),
            1_000_000,
            Some(CacheRetention::Short),
            false,
        );
        assert!(at_edge.warm);
        assert_eq!(at_edge.elapsed_ms, Some(290_000));
        assert_eq!(at_edge.ttl_ms, Some(300_000));

        let past_edge = is_prompt_cache_warm(
            &m,
            Some(1_000_000 - 290_001),
            1_000_000,
            Some(CacheRetention::Short),
            false,
        );
        assert!(!past_edge.warm);
        assert_eq!(past_edge.elapsed_ms, Some(290_001));

        // Tiny TTL == CACHE_WARM_SAFETY_MARGIN_MS (10s = 10_000ms) -> margin is 0, warm iff elapsed <= 10_000.
        let mut tiny_ttl_model = test_anthropic_model();
        tiny_ttl_model.prompt_cache = Some(ModelPromptCache {
            short: Some(10),
            long: None,
        });
        assert!(
            is_prompt_cache_warm(&tiny_ttl_model, Some(90_000), 100_000, Some(CacheRetention::Short), false)
                .warm
        );
        assert!(
            !is_prompt_cache_warm(&tiny_ttl_model, Some(89_999), 100_000, Some(CacheRetention::Short), false)
                .warm
        );
    }

    #[test]
    fn should_compact_decision_tree_and_roi_math_boundaries_are_exact() {
        let model = test_anthropic_model();
        let now_ms = 1_000_000_u64;

        // 1. Exact USD ROI arithmetic on warm Anthropic cache (short vs long 2x write).
        let mut warm = ShouldCompactInput::new(model.clone(), "threshold", 100_000, 20_000, 80_000, now_ms);
        warm.last_response_at_ms = Some(now_ms - 5_000);
        warm.cache_retention = Some(CacheRetention::Short);
        warm.expected_remaining_turns = Some(10);
        warm.summary_output_tokens = Some(1_000);
        warm.reread_risk_tokens = Some(400);
        let d_warm = should_compact(&warm);
        // rates: input=5, output=25, cache_read=0.5, cache_write=6.25 (per 1M)
        // summarize_input = 80_000 * 0.5e-6 + 1_000 * 6.25e-6 = 0.04625
        // summarize_output = 1_000 * 25e-6 = 0.025
        // reread_risk = 400 * 5e-6 = 0.002
        // reanchor = 20_000 * (6.25 - 0.5)e-6 = 0.115
        // upfront = 0.18825; per_turn = (100_000 - 20_000) * 0.5e-6 = 0.04; expected = 0.40; net = 0.21175
        assert!(d_warm.compact);
        assert_eq!(d_warm.strategy, CompactionGateStrategy::WarmPrefixFork);
        assert_eq!(d_warm.reason_code, ShouldCompactReasonCode::PositiveRoiWarmCache);
        assert!(approx_eq(d_warm.metrics.cache_discount_ratio, 0.1));
        assert!(approx_eq(d_warm.metrics.upfront_cost_usd, 0.18825));
        assert!(approx_eq(d_warm.metrics.expected_savings_usd, 0.40));
        assert!(approx_eq(d_warm.metrics.net_savings_usd, 0.21175));
        assert!(approx_eq(d_warm.metrics.payback_turns, 0.18825 / 0.04));

        // Long Anthropic retention uses input * 2.0 (= 10.0) for effective write rate!
        let mut warm_long = warm.clone();
        warm_long.cache_retention = Some(CacheRetention::Long);
        let d_long = should_compact(&warm_long);
        // summarize_input = 80_000*0.5e-6 + 1_000*10e-6 = 0.05; reanchor = 20_000*(10-0.5)e-6 = 0.19
        // upfront = 0.05 + 0.025 + 0.002 + 0.19 = 0.267
        assert!(approx_eq(d_long.metrics.upfront_cost_usd, 0.267));
        assert!(approx_eq(d_long.metrics.net_savings_usd, 0.40 - 0.267));

        // Negative ROI on warm cache (only 2 remaining turns -> 0.08 < 0.18825) declines!
        let mut neg_warm = warm.clone();
        neg_warm.expected_remaining_turns = Some(2);
        let d_neg = should_compact(&neg_warm);
        assert!(!d_neg.compact);
        assert_eq!(d_neg.strategy, CompactionGateStrategy::Decline);
        assert_eq!(d_neg.reason_code, ShouldCompactReasonCode::NegativeRoiDeclined);
        assert!(d_neg.metrics.net_savings_usd < 0.0);

        // 2. ContextWindowHardLimit exact boundary (`context_window - reserve_tokens`)
        // AND warm-fork headroom boundary (`context + 3_072 < context_window` vs `==`).
        let mut hard = ShouldCompactInput::new(model.clone(), "threshold", 383_616, 20_000, 363_616, now_ms);
        hard.last_response_at_ms = Some(now_ms - 1_000);
        hard.cache_retention = Some(CacheRetention::Short);
        let d_hard = should_compact(&hard);
        assert!(d_hard.compact);
        assert_eq!(d_hard.reason_code, ShouldCompactReasonCode::ContextWindowHardLimit);
        assert_eq!(d_hard.strategy, CompactionGateStrategy::WarmPrefixFork);

        // Exactly at warm headroom cutoff: 400_000 - 3_072 = 396_928 -> cannot use warm fork -> ColdSerialized.
        let mut tight = hard.clone();
        tight.context_tokens = 400_000 - WARM_PREFIX_FORK_MIN_HEADROOM_TOKENS;
        let d_tight = should_compact(&tight);
        assert_eq!(d_tight.reason_code, ShouldCompactReasonCode::ContextWindowHardLimit);
        assert_eq!(d_tight.strategy, CompactionGateStrategy::ColdSerialized);
        // 1 token below cutoff still uses WarmPrefixFork.
        tight.context_tokens -= 1;
        let d_tight_ok = should_compact(&tight);
        assert_eq!(d_tight_ok.strategy, CompactionGateStrategy::WarmPrefixFork);

        // 3. Minimum reduction gate: BOTH `< 4_000` tokens (even if >= 20%) AND `< 20%` (even if >= 4_000).
        let mut low_abs = ShouldCompactInput::new(model.clone(), "threshold", 10_000, 6_001, 3_999, now_ms);
        low_abs.last_response_at_ms = Some(now_ms - 1_000);
        low_abs.cache_retention = Some(CacheRetention::Short);
        assert_eq!(
            should_compact(&low_abs).reason_code,
            ShouldCompactReasonCode::InsufficientReductionDeclined
        );
        let mut low_ratio = ShouldCompactInput::new(model.clone(), "threshold", 100_000, 80_001, 19_999, now_ms);
        low_ratio.last_response_at_ms = Some(now_ms - 1_000);
        low_ratio.cache_retention = Some(CacheRetention::Short);
        let d_low_ratio = should_compact(&low_ratio);
        assert_eq!(
            d_low_ratio.reason_code,
            ShouldCompactReasonCode::InsufficientReductionDeclined
        );
        assert!(d_low_ratio.explanation.contains("(20%)"));
        // Exact 20.0% reduction (>= 4_000 tokens) must pass the minimum-reduction gate!
        let mut exact_20 = ShouldCompactInput::new(model.clone(), "threshold", 100_000, 80_000, 20_000, now_ms);
        exact_20.last_response_at_ms = Some(now_ms - 1_000);
        exact_20.cache_retention = Some(CacheRetention::Short);
        assert_ne!(
            should_compact(&exact_20).reason_code,
            ShouldCompactReasonCode::InsufficientReductionDeclined
        );
        // Exact 4_000-token reduction (>= 20%) must pass the minimum-reduction gate!
        let mut exact_4k = ShouldCompactInput::new(model.clone(), "threshold", 10_000, 6_000, 4_000, now_ms);
        exact_4k.last_response_at_ms = Some(now_ms - 1_000);
        exact_4k.cache_retention = Some(CacheRetention::Short);
        assert_ne!(
            should_compact(&exact_4k).reason_code,
            ShouldCompactReasonCode::InsufficientReductionDeclined
        );
        // Zero context_window disables hard-limit check (does NOT trigger ContextWindowHardLimit).
        let mut zero_win_model = model.clone();
        zero_win_model.context_window = 0;
        zero_win_model.cost.tiers = None;
        let zero_win = ShouldCompactInput::new(zero_win_model, "threshold", 100_000, 20_000, 80_000, now_ms);
        assert_ne!(
            should_compact(&zero_win).reason_code,
            ShouldCompactReasonCode::ContextWindowHardLimit
        );
        // Zero cache_read & cache_write rates fall back to input rate (5.0) rather than 0.0.
        let mut no_cache_read = model.clone();
        no_cache_read.cost.cache_read = 0.0;
        no_cache_read.cost.cache_write = 0.0;
        no_cache_read.cost.tiers = None;
        let mut no_cr_in = ShouldCompactInput::new(no_cache_read, "threshold", 30_000, 15_000, 15_000, now_ms);
        no_cr_in.last_response_at_ms = Some(now_ms - 1_000);
        no_cr_in.cache_retention = Some(CacheRetention::Short);
        no_cr_in.expected_remaining_turns = Some(2);
        no_cr_in.summary_output_tokens = Some(1_000);
        no_cr_in.reread_risk_tokens = Some(0);
        let d_no_cr = should_compact(&no_cr_in);
        assert!(approx_eq(d_no_cr.metrics.cache_discount_ratio, 1.0));
        // upfront = (15_000 + 1_000)*5e-6 + 1_000*25e-6 = 0.105; expected = 2 * (30_000 - 15_000)*5e-6 = 0.15
        assert!(approx_eq(d_no_cr.metrics.upfront_cost_usd, 0.105));
        assert!(approx_eq(d_no_cr.metrics.expected_savings_usd, 0.15));
        // Zero context_tokens -> reduction_ratio 0.0 -> InsufficientReductionDeclined.
        let zero_ctx = ShouldCompactInput::new(model.clone(), "threshold", 0, 0, 0, now_ms);
        assert_eq!(
            should_compact(&zero_ctx).reason_code,
            ShouldCompactReasonCode::InsufficientReductionDeclined
        );

        // 4. `background_tokens` threshold gate: `bg_trigger = 400_000 - 16_384 - 32_768 = 350_848`.
        // Use a model without pricing cliff so we reach the background_tokens gate cleanly.
        let mut no_cliff_model = model.clone();
        no_cliff_model.cost.tiers = None;
        let mut bg = ShouldCompactInput::new(no_cliff_model.clone(), "threshold", 350_847, 20_000, 330_847, now_ms);
        bg.last_response_at_ms = Some(now_ms - 1_000);
        bg.cache_retention = Some(CacheRetention::Short);
        bg.background_tokens = Some(DEFAULT_BACKGROUND_TOKENS);
        let d_bg_below = should_compact(&bg);
        assert!(!d_bg_below.compact);
        assert_eq!(d_bg_below.reason_code, ShouldCompactReasonCode::NegativeRoiDeclined);
        bg.context_tokens = 350_848;
        let d_bg_at = should_compact(&bg);
        assert!(d_bg_at.compact);
        assert_eq!(d_bg_at.reason_code, ShouldCompactReasonCode::PositiveRoiWarmCache);

        // 5. PhaseBoundaryPositiveRoi on cold cache (tests cold turn-1 write savings & payback_turns).
        let mut cold_phase = ShouldCompactInput::new(no_cliff_model.clone(), "threshold", 100_000, 20_000, 60_000, now_ms);
        cold_phase.last_response_at_ms = Some(now_ms - 600_000); // cold
        cold_phase.cache_retention = Some(CacheRetention::Short);
        cold_phase.phase_boundary = true;
        cold_phase.expected_remaining_turns = Some(4);
        cold_phase.summary_output_tokens = Some(1_000);
        cold_phase.reread_risk_tokens = Some(400);
        let d_cold_phase = should_compact(&cold_phase);
        // Cold summarize_input = min(60_000, 32_000)*5e-6 = 0.16; out=0.025; reread=0.002; reanchor=0 -> upfront=0.187
        // cold_turn_one_write_savings = (100_000 - 20_000) * 6.25e-6 = 0.50 >= upfront -> payback_turns = 1.0!
        // expected_savings = 0.50 + (4-1) * 0.04 = 0.62; net = 0.62 - 0.187 = 0.433
        assert!(d_cold_phase.compact);
        assert_eq!(d_cold_phase.strategy, CompactionGateStrategy::ColdSerialized);
        assert_eq!(d_cold_phase.reason_code, ShouldCompactReasonCode::PhaseBoundaryPositiveRoi);
        assert!(approx_eq(d_cold_phase.metrics.upfront_cost_usd, 0.187));
        assert!(approx_eq(d_cold_phase.metrics.expected_savings_usd, 0.62));
        assert!(approx_eq(d_cold_phase.metrics.net_savings_usd, 0.433));
        assert!(approx_eq(d_cold_phase.metrics.payback_turns, 1.0));

        // PhaseBoundary requires expected_remaining_turns >= 4 AND context_tokens >= 24_000.
        let mut cold_phase_3 = cold_phase.clone();
        cold_phase_3.expected_remaining_turns = Some(3);
        assert_eq!(
            should_compact(&cold_phase_3).reason_code,
            ShouldCompactReasonCode::NegativeRoiDeclined
        );
        let mut cold_phase_small = cold_phase.clone();
        cold_phase_small.context_tokens = 23_999;
        cold_phase_small.post_compact_tokens = 10_000;
        cold_phase_small.summarized_tokens = 13_999;
        assert_eq!(
            should_compact(&cold_phase_small).reason_code,
            ShouldCompactReasonCode::NegativeRoiDeclined
        );

        // Cold cache where turn-1 write savings < upfront -> payback_turns = 1 + (upfront - turn1)/per_turn.
        let mut cold_slow_payback = cold_phase.clone();
        cold_slow_payback.context_tokens = 30_000;
        cold_slow_payback.post_compact_tokens = 20_000;
        cold_slow_payback.summarized_tokens = 32_000;
        let d_slow = should_compact(&cold_slow_payback);
        // turn1 = 10_000 * 6.25e-6 = 0.0625 < upfront (0.187); per_turn = 10_000 * 0.5e-6 = 0.005
        assert!(approx_eq(d_slow.metrics.payback_turns, 1.0 + (0.187 - 0.0625) / 0.005));

        // 6. Uncached / local model (`cost.input == 0.0` or `cache_discount_ratio >= 0.9`).
        let mut local_model = no_cliff_model.clone();
        local_model.cost = ModelCost {
            input: 0.0,
            output: 0.0,
            cache_read: 0.0,
            cache_write: 0.0,
            tiers: None,
        };
        let local_small = ShouldCompactInput::new(local_model.clone(), "threshold", 23_999, 10_000, 13_999, now_ms);
        let d_local_small = should_compact(&local_small);
        assert!(!d_local_small.compact);
        assert_eq!(d_local_small.reason_code, ShouldCompactReasonCode::NegativeRoiDeclined);
        assert!(d_local_small.metrics.payback_turns.is_infinite() || approx_eq(d_local_small.metrics.payback_turns, 1.0));

        // `context >= 24_000` with `token_reduction == 12_000` (no phase boundary) triggers UncachedOrLocalComputeSavings.
        let local_ok = ShouldCompactInput::new(local_model.clone(), "threshold", 24_000, 12_000, 12_000, now_ms);
        assert_eq!(
            should_compact(&local_ok).reason_code,
            ShouldCompactReasonCode::UncachedOrLocalComputeSavings
        );
        // `token_reduction == 11_999` without phase boundary declines, with phase boundary compacts!
        let mut local_11999 = ShouldCompactInput::new(local_model, "threshold", 24_000, 12_001, 11_999, now_ms);
        assert_eq!(
            should_compact(&local_11999).reason_code,
            ShouldCompactReasonCode::NegativeRoiDeclined
        );
        local_11999.phase_boundary = true;
        assert_eq!(
            should_compact(&local_11999).reason_code,
            ShouldCompactReasonCode::UncachedOrLocalComputeSavings
        );

        // `cache_discount_ratio == 0.9` also routes to uncached compute path (and skips cold-cache mid-pause decline).
        let mut low_discount = no_cliff_model;
        low_discount.cost.cache_read = 4.5; // 4.5 / 5.0 == 0.9
        low_discount.cost.cache_write = 0.0; // exercises fallback to tier_rates.input
        let d_low_disc = should_compact(&ShouldCompactInput::new(
            low_discount,
            "threshold",
            30_000,
            18_000,
            12_000,
            now_ms,
        ));
        assert_eq!(d_low_disc.reason_code, ShouldCompactReasonCode::UncachedOrLocalComputeSavings);
        assert!(approx_eq(d_low_disc.metrics.cache_discount_ratio, 0.9));

        // Exact break-even (net_savings_usd == 0.0) must decline for BOTH PhaseBoundaryPositiveRoi and PositiveRoiWarmCache.
        let mut breakeven_model = test_anthropic_model();
        breakeven_model.cost = ModelCost {
            input: 1.0,
            output: 1.0,
            cache_read: 0.5,
            cache_write: 1.0,
            tiers: None,
        };
        let mut breakeven = ShouldCompactInput::new(breakeven_model, "threshold", 32_000, 16_000, 16_000, now_ms);
        breakeven.last_response_at_ms = Some(now_ms - 1_000);
        breakeven.cache_retention = Some(CacheRetention::Short);
        breakeven.phase_boundary = true;
        breakeven.expected_remaining_turns = Some(4);
        breakeven.summary_output_tokens = Some(15_000);
        breakeven.reread_risk_tokens = Some(0);
        let d_be = should_compact(&breakeven);
        assert_eq!(d_be.metrics.net_savings_usd, 0.0);
        assert!(!d_be.compact);
        assert_eq!(d_be.reason_code, ShouldCompactReasonCode::NegativeRoiDeclined);

        // Warm cache with 0 per-turn savings AND 0 upfront cost yields +inf (never NaN).
        let mut zero_cost_warm = warm;
        zero_cost_warm.model.cost = ModelCost {
            input: 0.0,
            output: 0.0,
            cache_read: 0.0,
            cache_write: 0.0,
            tiers: None,
        };
        zero_cost_warm.post_compact_tokens = zero_cost_warm.context_tokens;
        assert!(should_compact(&zero_cost_warm).metrics.payback_turns.is_infinite());
    }

    #[test]
    fn kv_cache_telemetry_boundaries_and_truncation_are_exact() {
        let zero_usage = Usage {
            input: 0,
            output: 10,
            cache_read: 0,
            cache_write: 0,
            cache_write_1h: None,
            reasoning: None,
            total_tokens: 10,
            cost: UsageCost::default(),
        };
        assert_eq!(compute_turn_cache_hit_rate(&zero_usage), (0, 0.0));

        let model = test_anthropic_model();
        let make_msg = |model_id: &str,
                        stop: StopReason,
                        input: u64,
                        cache_read: u64,
                        cache_write: u64,
                        ts: i64,
                        dur: Option<u64>| {
            Message::Assistant(AssistantMessage {
                content: vec![AssistantContentBlock::Text(TextContent {
                    text: "ok".to_owned(),
                    text_signature: None,
                })],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_owned(),
                model: model_id.to_owned(),
                response_model: None,
                response_id: None,
                provider_thinking_level: None,
                thinking_level: None,
                diagnostics: None,
                usage: Usage {
                    input,
                    output: 10,
                    cache_read,
                    cache_write,
                    cache_write_1h: None,
                    reasoning: None,
                    total_tokens: input + cache_read + cache_write + 10,
                    cost: UsageCost::default(),
                },
                stop_reason: stop,
                deferred: None,
                error_message: None,
                raw_stop_reason: None,
                end_turn: None,
                timestamp: ts,
                duration_ms: dur,
            })
        };

        let mut msgs = vec![
            // Ignored stop reasons and zero-token turn:
            make_msg("claude-opus-4-7", StopReason::Error, 100, 0, 500, 100, None),
            make_msg("claude-opus-4-7", StopReason::Aborted, 100, 0, 500, 200, None),
            make_msg("claude-opus-4-7", StopReason::Pending, 100, 0, 500, 300, None),
            make_msg("claude-opus-4-7", StopReason::Deferred, 100, 0, 500, 400, None),
            make_msg("claude-opus-4-7", StopReason::Stop, 0, 0, 0, 500, None),
            // Turn 1 (not steady state):
            make_msg("claude-opus-4-7", StopReason::Stop, 100, 0, 900, 1_000, Some(50)),
            // Turn 2 (steady state, exact 255 tokens < 256 -> NO alert even at 0% hit rate):
            make_msg("claude-opus-4-7", StopReason::Stop, 255, 0, 0, 2_000, Some(50)),
            // Turn 3 (steady state, exact 256 tokens, 217/256 = 0.8476 < 0.85 -> ALERT!):
            make_msg("claude-opus-4-7", StopReason::Stop, 39, 217, 0, 3_000, Some(50)),
            // Turn 4 (steady state, 1000 tokens, 850/1000 == 0.85 -> NO alert!):
            make_msg("claude-opus-4-7", StopReason::Stop, 150, 850, 0, 4_000, Some(50)),
            // Turn 5 (model switch resets same_model_turn_count to 1 -> NOT steady state -> NO alert):
            make_msg("claude-sonnet-4-6", StopReason::Stop, 500, 0, 500, 5_000, Some(200)),
        ];

        // Also check uncatalogued non-active model without cache observation does NOT inherit active model's TTL,
        // and either cache_read > 0 OR cache_write > 0 independently marks cache observed!
        let non_cached_msgs = vec![
            make_msg("other-uncached", StopReason::Stop, 400, 0, 0, 1_000, None),
            make_msg("other-uncached", StopReason::Stop, 400, 0, 0, 2_000, None),
        ];
        let tel_other = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &non_cached_msgs,
            model: Some(&model),
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 3_000,
        });
        assert_eq!(tel_other.steady_state_turn_count, 1);
        assert_eq!(tel_other.low_hit_rate_alerts, 0);

        let read_only_obs = vec![
            make_msg("custom-read-obs", StopReason::Stop, 100, 500, 0, 1_000, None),
            make_msg("custom-read-obs", StopReason::Stop, 400, 0, 0, 2_000, None),
        ];
        let tel_read_obs = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &read_only_obs,
            model: Some(&model),
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 3_000,
        });
        assert_eq!(tel_read_obs.low_hit_rate_alerts, 1);

        let write_only_obs = vec![
            make_msg("custom-write-obs", StopReason::Stop, 100, 0, 500, 1_000, None),
            make_msg("custom-write-obs", StopReason::Stop, 400, 0, 0, 2_000, None),
        ];
        let tel_write_obs = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &write_only_obs,
            model: Some(&model),
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 3_000,
        });
        assert_eq!(tel_write_obs.low_hit_rate_alerts, 1);

        // Non-active model responding recently must NOT warm the stale active model's TTL.
        let stale_active_msgs = vec![
            make_msg("claude-opus-4-7", StopReason::Stop, 100, 500, 0, 1_000, None),
            make_msg("claude-sonnet-4-6", StopReason::Stop, 100, 500, 0, 499_000, None),
        ];
        let tel_stale_active = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &stale_active_msgs,
            model: Some(&model),
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 500_000,
        });
        assert_eq!(tel_stale_active.last_response_at_ms, Some(499_000));
        assert!(!tel_stale_active.cache_warm);

        let tel = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &msgs,
            model: Some(&model),
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 10_000,
        });
        assert_eq!(tel.turn_count, 5);
        assert_eq!(tel.steady_state_turn_count, 3);
        assert_eq!(tel.low_hit_rate_alerts, 1);
        assert_eq!(tel.total_input_tokens, 100 + 255 + 39 + 150 + 500);
        assert_eq!(tel.total_cache_read_tokens, 217 + 850);
        assert_eq!(tel.total_cache_write_tokens, 900 + 500);
        let overall_den = (tel.total_input_tokens + tel.total_cache_read_tokens + tel.total_cache_write_tokens) as f64;
        assert!(approx_eq(tel.overall_hit_rate, tel.total_cache_read_tokens as f64 / overall_den));
        let steady_den = (255 + 39 + 150 + 217 + 850) as f64;
        assert!(approx_eq(tel.steady_state_hit_rate, (217 + 850) as f64 / steady_den));
        assert!(approx_eq(tel.last_turn_hit_rate.unwrap(), 0.0));
        // last_response_at_ms tracks latest turn including duration_ms (5_000 + 200 = 5_200).
        assert_eq!(tel.last_response_at_ms, Some(5_200));
        // Active model (opus) last responded at 4_050; at now_ms = 10_000 it is warm.
        assert!(tel.cache_warm);
        assert_eq!(tel.cache_ttl_ms, Some(300_000));
        assert!(!tel.recent_turns[0].below_threshold);
        assert!(!tel.recent_turns[1].below_threshold);
        assert!(tel.recent_turns[2].below_threshold);
        assert!(!tel.recent_turns[3].below_threshold);
        assert!(!tel.recent_turns[4].below_threshold);

        // Verify 20-turn tail truncation on recent_turns and empty telemetry defaults.
        for i in 0..25_i64 {
            msgs.push(make_msg(
                "claude-opus-4-7",
                StopReason::Stop,
                10,
                990,
                0,
                6_000 + i * 100,
                Some(10),
            ));
        }
        let tel_long = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &msgs,
            model: None,
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 20_000,
        });
        assert_eq!(tel_long.turn_count, 30);
        assert_eq!(tel_long.recent_turns.len(), 20);
        assert_eq!(tel_long.recent_turns[0].turn_index, 11);
        assert_eq!(tel_long.recent_turns[19].turn_index, 30);
        assert!(!tel_long.cache_warm);
        assert_eq!(tel_long.cache_ttl_ms, None);

        let tel_empty = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &[],
            model: Some(&model),
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 10_000,
        });
        assert_eq!(tel_empty.turn_count, 0);
        assert!(approx_eq(tel_empty.overall_hit_rate, 0.0));
        assert!(approx_eq(tel_empty.steady_state_hit_rate, 0.0));
        assert_eq!(tel_empty.last_turn_hit_rate, None);
        assert!(!tel_empty.cache_warm);
    }
}
