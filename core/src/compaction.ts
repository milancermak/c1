import type { Context } from "@earendil-works/chord/context";
import {
	type Api,
	type AssistantMessage,
	type CacheRetention,
	clampThinkingLevel,
	getPromptCacheTtlMs,
	getSupportedThinkingLevels,
	hasApi,
	type Message,
	type Model,
	type ModelCostRates,
	type Models,
	type ModelThinkingLevel,
	type SimpleStreamOptions,
	type SystemMessage,
	type ThinkingLevel,
	type ToolCall,
	type ToolResultMessage,
	type Usage,
} from "@earendil-works/pi-ai";
import { calculateContextTokens, estimateMessageTokens } from "@earendil-works/pi-ai/utils/estimate";
import {
	AgentDoc,
	CompactionEntry,
	type CompactionReason,
	type CompactionSettings,
	CompactionTask,
	type ConversationId,
	defineDoc,
	defineExtension,
	type EntryRecord,
	type Extension,
	GenerationTask,
	hook,
	type JsonObject,
	ProviderDoc,
	SystemEntry,
	UserEntry,
} from "@earendil-works/pi-durable";
import { extractMessageText } from "./models.js";
import type {
	CompactionDecisionView,
	CompactionStatusView,
	KvCacheTelemetryView,
	KvCacheTurnSampleView,
	ModelSelection,
} from "./proto/types.js";
import { C1JobsDoc, type StoredJobRecord } from "./security.js";

export const SSSM_CHECKPOINT_KIND = "c1.sssm.checkpoint/1" as const;
export const KV_CACHE_ALERT_THRESHOLD = 0.85;
export const KV_CACHE_MIN_ALERT_TOKENS = 256;

const DEFAULT_IMPLICIT_CACHE_TTL_MS = 300_000;
const CACHE_WARM_SAFETY_MARGIN_MS = 10_000;
const DEFAULT_RESERVE_TOKENS = 16_384;
const DEFAULT_KEEP_RECENT_TOKENS = 20_000;
const DEFAULT_BACKGROUND_TOKENS = 32_768;
const DEFAULT_SUMMARY_OUTPUT_TOKENS = 1_200;
const DEFAULT_REREAD_RISK_TOKENS = 500;
const ESTIMATED_CHECKPOINT_TOKENS = 1_400;
const MIN_TOKEN_REDUCTION = 4_000;
const MIN_TOKEN_REDUCTION_RATIO = 0.2;
const LOCAL_COMPACTION_MIN_TOKENS = 24_000;
const MAX_OPERATOR_MESSAGES = 12;
const MAX_OPERATOR_MESSAGE_CHARS = 1_500;
const MAX_OPERATOR_BLOCK_CHARS = 6_000;
const MAX_ANCHOR_FILES = 12;
const MAX_ANCHORS_PER_FILE = 16;
const MAX_ANCHOR_LINE_CHARS = 140;
const MAX_COMMAND_EXITS = 15;
const MAX_SCHOOL_A_TOOL_RESULT_CHARS = 1_500;

export type ModelFamily = "anthropic" | "openai" | "google" | "deepseek" | "default";
export type CompactionStrategy = "school_b_warm_fork" | "school_a_cold_serialized";
export type CompactionGateStrategy = CompactionStrategy | "decline";

export type ShouldCompactReasonCode =
	| "manual_override"
	| "overflow_required"
	| "context_window_hard_limit"
	| "pricing_cliff_imminent"
	| "phase_boundary_positive_roi"
	| "positive_roi_warm_cache"
	| "uncached_or_local_compute_savings"
	| "cold_cache_mid_pause_declined"
	| "negative_roi_declined"
	| "insufficient_reduction_declined";

export const REQUIRED_CHECKPOINT_SECTIONS = [
	"## Goal & Current Phase",
	"## Operator Decisions, Preferences & Constraints",
	"## Architectural Decisions & Confirmed Facts",
	"## Progress",
	"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
	"## Open Questions & Blockers",
] as const;

export interface StoredCompactionDecision extends JsonObject {
	timestampMs: number;
	reason: CompactionReason;
	compact: boolean;
	strategy: CompactionGateStrategy;
	reasonCode: ShouldCompactReasonCode;
	explanation: string;
	modelLabel: string;
	modelFamily: ModelFamily;
	contextTokens: number;
	postCompactTokens: number;
	tokenReduction: number;
	cacheWarm: boolean;
	cacheDiscountRatio: number;
	nextPricingCliffTokens: number | null;
	netSavingsUsd: number;
	paybackTurns: number | null;
	compactionCacheReadTokens: number | null;
	compactionCacheWriteTokens: number | null;
	compactionInputTokens: number | null;
	compactionHitRate: number | null;
}

export interface CompactionDocState extends JsonObject {
	overrideProvider: string | null;
	overrideModelId: string | null;
	checkpointCount: number;
	lastCheckpointAtMs: number | null;
	lastStrategy: CompactionStrategy | null;
	lastDecision: StoredCompactionDecision | null;
}

export const C1CompactionDoc = defineDoc<CompactionDocState>({
	kind: "c1.compaction",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({
		overrideProvider: null,
		overrideModelId: null,
		checkpointCount: 0,
		lastCheckpointAtMs: null,
		lastStrategy: null,
		lastDecision: null,
	}),
	checkpointWhen: () => false,
});

export function compactionDocToView(doc: CompactionDocState | undefined): CompactionStatusView {
	const overrideModel: ModelSelection | undefined =
		doc !== undefined && doc.overrideProvider !== null && doc.overrideModelId !== null
			? { provider: doc.overrideProvider, modelId: doc.overrideModelId }
			: undefined;
	const d = doc?.lastDecision ?? null;
	const lastDecision: CompactionDecisionView | undefined =
		d === null
			? undefined
			: {
					timestampMs: d.timestampMs,
					reason: d.reason,
					compact: d.compact,
					strategy: d.strategy,
					reasonCode: d.reasonCode,
					explanation: d.explanation,
					modelLabel: d.modelLabel,
					modelFamily: d.modelFamily,
					contextTokens: d.contextTokens,
					postCompactTokens: d.postCompactTokens,
					tokenReduction: d.tokenReduction,
					cacheWarm: d.cacheWarm,
					cacheDiscountRatio: d.cacheDiscountRatio,
					...(d.nextPricingCliffTokens === null ? {} : { nextPricingCliffTokens: d.nextPricingCliffTokens }),
					netSavingsUsd: d.netSavingsUsd,
					...(d.paybackTurns === null ? {} : { paybackTurns: d.paybackTurns }),
					...(d.compactionCacheReadTokens === null ? {} : { compactionCacheReadTokens: d.compactionCacheReadTokens }),
					...(d.compactionCacheWriteTokens === null
						? {}
						: { compactionCacheWriteTokens: d.compactionCacheWriteTokens }),
					...(d.compactionInputTokens === null ? {} : { compactionInputTokens: d.compactionInputTokens }),
					...(d.compactionHitRate === null ? {} : { compactionHitRate: d.compactionHitRate }),
				};
	return {
		checkpointKind: SSSM_CHECKPOINT_KIND,
		checkpointCount: doc?.checkpointCount ?? 0,
		...(doc?.lastCheckpointAtMs == null ? {} : { lastCheckpointAtMs: doc.lastCheckpointAtMs }),
		...(doc?.lastStrategy == null ? {} : { lastStrategy: doc.lastStrategy }),
		...(overrideModel === undefined ? {} : { overrideModel }),
		...(lastDecision === undefined ? {} : { lastDecision }),
	};
}

// ---------- Provider / Model-Family Helpers ----------

export function resolveModelFamily(model: Pick<Model<Api>, "provider" | "id" | "api">): ModelFamily {
	const provider = model.provider.toLowerCase();
	const id = model.id.toLowerCase();
	const api = model.api.toLowerCase();

	if (provider === "anthropic" || api === "anthropic-messages" || id.includes("claude")) {
		return "anthropic";
	}
	if (
		provider === "openai" ||
		provider === "openai-codex" ||
		provider === "azure" ||
		/(^|[/:_-])(gpt-|o[134](-|$)|codex)/.test(id)
	) {
		return "openai";
	}
	if (
		provider === "google" ||
		provider === "google-vertex" ||
		api === "google-generative-ai" ||
		api === "google-vertex" ||
		id.includes("gemini") ||
		id.includes("gemma")
	) {
		return "google";
	}
	if (provider === "deepseek" || id.includes("deepseek")) {
		return "deepseek";
	}
	return "default";
}

/**
 * Only pass `toolChoice: "none"` on APIs where keeping `tools` in the request while setting
 * `toolChoice: "none"` does not strip `tools` or invalidate the message-level prefix cache.
 * - Bedrock omits `toolConfig` entirely when `toolChoice === "none"`, which busts the prefix cache.
 * - Anthropic keys request/thread prefix fingerprints on `tool_choice`; rely on instruction guardrails there.
 */
export function isToolChoiceNoneCacheSafe(model: Pick<Model<Api>, "api">): boolean {
	switch (model.api) {
		case "openai-responses":
		case "openai-codex-responses":
		case "azure-openai-responses":
		case "openai-completions":
		case "google-generative-ai":
		case "google-vertex":
		case "mistral-conversations":
			return true;
		default:
			return false;
	}
}

export function resolveCompactionReasoning(
	model: Model<Api>,
	activeThinkingLevel: ModelThinkingLevel | undefined,
	strategy: CompactionStrategy,
): ThinkingLevel | undefined {
	if (!model.reasoning) return undefined;

	// Legacy budget-based Anthropic models key message-level prompt caches on `thinking.budget_tokens`.
	// Changing thinking on/off during a warm School B fork would bust the cached prefix.
	if (
		strategy === "school_b_warm_fork" &&
		hasApi(model, "anthropic-messages") &&
		model.compat?.forceAdaptiveThinking !== true
	) {
		if (activeThinkingLevel === undefined || activeThinkingLevel === "off") return undefined;
		const clamped = clampThinkingLevel(model, activeThinkingLevel);
		return clamped === "off" ? undefined : clamped;
	}

	const supported = getSupportedThinkingLevels(model);
	if (supported.includes("off") && model.thinkingLevelMap?.off !== null) {
		return undefined;
	}
	const lowClamped = clampThinkingLevel(model, "low");
	return lowClamped === "off" ? undefined : lowClamped;
}

export function resolveTierRates(model: Model<Api>, inputTokens: number): ModelCostRates {
	let rates: ModelCostRates = model.cost;
	let matchedThreshold = -1;
	for (const tier of model.cost.tiers ?? []) {
		if (inputTokens > tier.inputTokensAbove && tier.inputTokensAbove > matchedThreshold) {
			rates = tier;
			matchedThreshold = tier.inputTokensAbove;
		}
	}
	return rates;
}

export function findNextPricingCliff(
	model: Model<Api>,
	contextTokens: number,
	postCompactTokens: number,
): { readonly cliffTokens: number; readonly multiplier: number; readonly marginTokens: number } | null {
	const tiers = [...(model.cost.tiers ?? [])].sort((a, b) => a.inputTokensAbove - b.inputTokensAbove);
	if (tiers.length === 0) return null;

	const baseInput = model.cost.input;
	const baseCacheRead = model.cost.cacheRead;
	const baseOutput = model.cost.output;

	for (const tier of tiers) {
		const isSurcharge = tier.input > baseInput || tier.cacheRead > baseCacheRead || tier.output > baseOutput;
		if (!isSurcharge || tier.inputTokensAbove <= 0) continue;

		const cliffTokens = tier.inputTokensAbove;
		const marginTokens = Math.min(16_384, Math.floor(cliffTokens * 0.1));
		if (contextTokens >= cliffTokens - marginTokens && postCompactTokens < cliffTokens) {
			const multiplier = baseInput > 0 ? tier.input / baseInput : 2;
			return { cliffTokens, multiplier, marginTokens };
		}
	}
	return null;
}

export function resolvePromptCacheTtlMs(
	model: Model<Api>,
	cacheRetention: CacheRetention | undefined = "short",
	cacheObserved = false,
): number | null {
	if (cacheRetention === "none") return null;
	const piTtl = getPromptCacheTtlMs(model, { cacheRetention });
	if (piTtl !== undefined && piTtl > 0) return piTtl;
	if (model.promptCache?.short !== undefined && model.promptCache.short > 0) {
		return model.promptCache.short * 1000;
	}
	const hasCatalogDiscount =
		model.cost.input > 0 && model.cost.cacheRead > 0 && model.cost.cacheRead < model.cost.input;
	if (hasCatalogDiscount || cacheObserved) {
		return DEFAULT_IMPLICIT_CACHE_TTL_MS;
	}
	return null;
}

export function isPromptCacheWarm(
	model: Model<Api>,
	lastResponseAtMs: number | undefined,
	nowMs: number,
	cacheRetention: CacheRetention | undefined = "short",
	cacheObserved = false,
): { readonly warm: boolean; readonly ttlMs: number | null; readonly elapsedMs: number | null } {
	const ttlMs = resolvePromptCacheTtlMs(model, cacheRetention, cacheObserved);
	if (ttlMs === null || lastResponseAtMs === undefined) {
		return { warm: false, ttlMs, elapsedMs: null };
	}
	const elapsedMs = Math.max(0, nowMs - lastResponseAtMs);
	const margin = ttlMs > CACHE_WARM_SAFETY_MARGIN_MS ? CACHE_WARM_SAFETY_MARGIN_MS : 0;
	return { warm: elapsedMs <= ttlMs - margin, ttlMs, elapsedMs };
}

// ---------- shouldCompact() Cost-Check Gate ----------

export interface ShouldCompactInput {
	readonly model: Model<Api>;
	readonly reason: CompactionReason;
	readonly contextTokens: number;
	readonly postCompactTokens: number;
	readonly summarizedTokens: number;
	readonly phaseBoundary?: boolean;
	readonly expectedRemainingTurns?: number;
	readonly lastResponseAtMs?: number;
	readonly nowMs: number;
	readonly cacheRetention?: CacheRetention;
	readonly cacheObserved?: boolean;
	readonly reserveTokens?: number;
	readonly summaryOutputTokens?: number;
	readonly rereadRiskTokens?: number;
	readonly hasOverrideModel?: boolean;
}

export interface ShouldCompactDecision {
	readonly compact: boolean;
	readonly strategy: CompactionGateStrategy;
	readonly reasonCode: ShouldCompactReasonCode;
	readonly explanation: string;
	readonly metrics: {
		readonly contextTokens: number;
		readonly postCompactTokens: number;
		readonly tokenReduction: number;
		readonly cacheWarm: boolean;
		readonly cacheTtlMs: number | null;
		readonly msSinceLastResponse: number | null;
		readonly cacheDiscountRatio: number;
		readonly nextPricingCliffTokens: number | null;
		readonly pricingCliffMultiplier: number | null;
		readonly upfrontCostUsd: number;
		readonly expectedSavingsUsd: number;
		readonly netSavingsUsd: number;
		readonly paybackTurns: number;
	};
}

export function shouldCompact(input: ShouldCompactInput): ShouldCompactDecision {
	const contextTokens = Math.max(0, Math.round(input.contextTokens));
	const postCompactTokens = Math.max(0, Math.round(input.postCompactTokens));
	const summarizedTokens = Math.max(0, Math.round(input.summarizedTokens));
	const tokenReduction = Math.max(0, contextTokens - postCompactTokens);
	const reserveTokens = input.reserveTokens ?? DEFAULT_RESERVE_TOKENS;
	const summaryOutputTokens = input.summaryOutputTokens ?? DEFAULT_SUMMARY_OUTPUT_TOKENS;
	const rereadRiskTokens = input.rereadRiskTokens ?? DEFAULT_REREAD_RISK_TOKENS;
	const phaseBoundary = input.phaseBoundary === true;
	const expectedRemainingTurns = input.expectedRemainingTurns ?? (phaseBoundary ? 6 : 6);
	const cacheRetention = input.cacheRetention ?? "short";

	const warmth = isPromptCacheWarm(
		input.model,
		input.lastResponseAtMs,
		input.nowMs,
		cacheRetention,
		input.cacheObserved === true,
	);
	const canUseWarmFork =
		warmth.warm &&
		input.reason !== "overflow" &&
		input.hasOverrideModel !== true &&
		(input.model.contextWindow <= 0 || contextTokens + 1_500 < input.model.contextWindow);
	const activeStrategy: CompactionStrategy = canUseWarmFork ? "school_b_warm_fork" : "school_a_cold_serialized";

	const rates = resolveTierRates(input.model, contextTokens);
	const postRates = resolveTierRates(input.model, postCompactTokens);
	const cacheDiscountRatio =
		rates.input > 0 && rates.cacheRead > 0 && rates.cacheRead < rates.input ? rates.cacheRead / rates.input : 1;

	const cliff = findNextPricingCliff(input.model, contextTokens, postCompactTokens);

	const pInput = rates.input / 1_000_000;
	const pOutput = rates.output / 1_000_000;
	const pCacheRead = (rates.cacheRead > 0 ? rates.cacheRead : rates.input) / 1_000_000;
	const pPostCacheRead = (postRates.cacheRead > 0 ? postRates.cacheRead : postRates.input) / 1_000_000;
	const pPostCacheWrite = (postRates.cacheWrite > 0 ? postRates.cacheWrite : postRates.input) / 1_000_000;

	const summarizeInputCost = canUseWarmFork
		? summarizedTokens * pCacheRead + 1_000 * pInput
		: Math.min(summarizedTokens, 32_000) * pInput;
	const summarizeOutputCost = summaryOutputTokens * pOutput;
	const reanchorCost = postCompactTokens * Math.max(0, pPostCacheWrite - pPostCacheRead);
	const rereadRiskCost = rereadRiskTokens * pInput;
	const upfrontCostUsd = summarizeInputCost + summarizeOutputCost + reanchorCost + rereadRiskCost;

	const perTurnSavingsUsd = Math.max(0, contextTokens * pCacheRead - postCompactTokens * pPostCacheRead);
	const expectedSavingsUsd = expectedRemainingTurns * perTurnSavingsUsd;
	const netSavingsUsd = expectedSavingsUsd - upfrontCostUsd;
	const paybackTurns = perTurnSavingsUsd > 0 ? upfrontCostUsd / perTurnSavingsUsd : Number.POSITIVE_INFINITY;

	const metrics = {
		contextTokens,
		postCompactTokens,
		tokenReduction,
		cacheWarm: warmth.warm,
		cacheTtlMs: warmth.ttlMs,
		msSinceLastResponse: warmth.elapsedMs,
		cacheDiscountRatio,
		nextPricingCliffTokens: cliff?.cliffTokens ?? null,
		pricingCliffMultiplier: cliff?.multiplier ?? null,
		upfrontCostUsd,
		expectedSavingsUsd,
		netSavingsUsd,
		paybackTurns,
	};

	if (input.reason === "manual") {
		return {
			compact: true,
			strategy: activeStrategy,
			reasonCode: "manual_override",
			explanation: canUseWarmFork
				? "Manual compaction requested while prefix cache is warm (School B warm fork)."
				: "Manual compaction requested on cold/override cache (School A truncated serialization).",
			metrics,
		};
	}

	if (input.reason === "overflow") {
		return {
			compact: true,
			strategy: "school_a_cold_serialized",
			reasonCode: "overflow_required",
			explanation: "Context overflow requires School A truncated serialization to recover fit.",
			metrics,
		};
	}

	if (input.model.contextWindow > 0 && contextTokens >= input.model.contextWindow - reserveTokens) {
		return {
			compact: true,
			strategy: activeStrategy,
			reasonCode: "context_window_hard_limit",
			explanation: `Active context (${contextTokens} tokens) reached hard window headroom (${input.model.contextWindow - reserveTokens} tokens).`,
			metrics,
		};
	}

	const reductionRatio = contextTokens > 0 ? tokenReduction / contextTokens : 0;
	if (tokenReduction < MIN_TOKEN_REDUCTION || reductionRatio < MIN_TOKEN_REDUCTION_RATIO) {
		return {
			compact: false,
			strategy: "decline",
			reasonCode: "insufficient_reduction_declined",
			explanation: `Declined compaction: reduction of ${tokenReduction} tokens (${Math.round(reductionRatio * 100)}%) is too small to justify prefix reset.`,
			metrics,
		};
	}

	if (cliff !== null) {
		return {
			compact: true,
			strategy: activeStrategy,
			reasonCode: "pricing_cliff_imminent",
			explanation: `Active context (${contextTokens} tokens) is approaching/crossing ${cliff.cliffTokens}-token pricing cliff (${cliff.multiplier.toFixed(1)}x tier); compacting to ~${postCompactTokens} tokens avoids surcharge.`,
			metrics,
		};
	}

	// Never fire an unnecessary cold compaction mid-pause on commercial prompt-cached models.
	if (!warmth.warm && cacheDiscountRatio < 0.9 && !phaseBoundary) {
		return {
			compact: false,
			strategy: "decline",
			reasonCode: "cold_cache_mid_pause_declined",
			explanation:
				"Declined compaction: prompt cache is cold mid-pause and no pricing cliff or context limit is imminent.",
			metrics,
		};
	}

	// Local / open-weight / uncached models: no prefix-cache discount penalty, so compact for attention/KV compute speedups.
	if (input.model.cost.input === 0 || cacheDiscountRatio >= 0.9) {
		if (contextTokens >= LOCAL_COMPACTION_MIN_TOKENS && (phaseBoundary || tokenReduction >= 12_000)) {
			return {
				compact: true,
				strategy: activeStrategy,
				reasonCode: "uncached_or_local_compute_savings",
				explanation: `Compacting uncached/local context (${contextTokens} -> ~${postCompactTokens} tokens) for lower attention and KV compute latency.`,
				metrics,
			};
		}
		return {
			compact: false,
			strategy: "decline",
			reasonCode: "negative_roi_declined",
			explanation: `Context (${contextTokens} tokens) is below the ${LOCAL_COMPACTION_MIN_TOKENS}-token uncached compaction threshold.`,
			metrics,
		};
	}

	if (
		phaseBoundary &&
		expectedRemainingTurns >= 4 &&
		contextTokens >= LOCAL_COMPACTION_MIN_TOKENS &&
		netSavingsUsd > 0
	) {
		return {
			compact: true,
			strategy: activeStrategy,
			reasonCode: "phase_boundary_positive_roi",
			explanation: `Clean phase boundary with positive ROI (net savings ~$${netSavingsUsd.toFixed(4)}, payback ${paybackTurns.toFixed(1)} turns).`,
			metrics,
		};
	}

	if (canUseWarmFork && netSavingsUsd > 0) {
		return {
			compact: true,
			strategy: "school_b_warm_fork",
			reasonCode: "positive_roi_warm_cache",
			explanation: `Warm-prefix School B fork achieves positive ROI (net savings ~$${netSavingsUsd.toFixed(4)}, payback ${paybackTurns.toFixed(1)} turns).`,
			metrics,
		};
	}

	return {
		compact: false,
		strategy: "decline",
		reasonCode: "negative_roi_declined",
		explanation: `Declined compaction: upfront cost ($${upfrontCostUsd.toFixed(4)}) exceeds ${expectedRemainingTurns}-turn savings ($${expectedSavingsUsd.toFixed(4)}, payback ${Number.isFinite(paybackTurns) ? paybackTurns.toFixed(1) : "inf"} turns).`,
		metrics,
	};
}

/**
 * Align `pi-durable`'s background threshold compaction with `pi-ai` `model.cost.tiers`
 * pricing cliffs (e.g., 100K on Haiku 5.5, 200K on Gemini 3.1 Pro, 272K on GPT-5.4/6)
 * so `beforeCompact` + `shouldCompact()` runs right before a long-context surcharge.
 */
export function buildHarnessCompactionSettings(models: Models): CompactionSettings {
	const modelOverrides: Record<string, { backgroundTokens: number }> = {};
	for (const model of models.getModels()) {
		if (model.contextWindow <= 0 || !model.cost.tiers || model.cost.tiers.length === 0) continue;
		const surchargeTier = [...model.cost.tiers]
			.sort((a, b) => a.inputTokensAbove - b.inputTokensAbove)
			.find(
				(t) =>
					t.inputTokensAbove > 0 &&
					(t.input > model.cost.input || t.cacheRead > model.cost.cacheRead || t.output > model.cost.output),
			);
		if (surchargeTier === undefined) continue;

		const reserve = Math.min(DEFAULT_RESERVE_TOKENS, Math.floor(model.contextWindow * 0.2));
		const blocking = model.contextWindow - reserve;
		const margin = Math.min(16_384, Math.floor(surchargeTier.inputTokensAbove * 0.1));
		const targetTrigger = Math.max(LOCAL_COMPACTION_MIN_TOKENS, surchargeTier.inputTokensAbove - margin);
		if (targetTrigger < blocking) {
			modelOverrides[`${model.provider}/${model.id}`] = {
				backgroundTokens: Math.max(DEFAULT_BACKGROUND_TOKENS, blocking - targetTrigger),
			};
		}
	}

	return {
		enabled: true,
		reserveTokens: DEFAULT_RESERVE_TOKENS,
		keepRecentTokens: DEFAULT_KEEP_RECENT_TOKENS,
		backgroundTokens: DEFAULT_BACKGROUND_TOKENS,
		...(Object.keys(modelOverrides).length === 0 ? {} : { modelOverrides }),
	};
}

// ---------- Per-Model-Family Compaction Prompt Templates ----------

const CHECKPOINT_HEADER = "[C1 HARNESS CHECKPOINT — DO NOT CONTINUE THE TASK OR CALL ANY TOOLS]";

const SESSION_RISK_ADAPTATION_LINE =
	"Before writing the sections, identify in 2-3 bullets the highest-risk details in this specific conversation that would cause rework if forgotten, then make sure every one appears in the sections below.";

const REQUIRED_SECTIONS_SPEC = [
	"## Goal & Current Phase",
	"- Active objective and where we are right now.",
	"",
	"## Operator Decisions, Preferences & Constraints",
	"- Explicit rules, trade-offs, scope limits, and preferences the operator stated (include the *why* when given).",
	"",
	"## Architectural Decisions & Confirmed Facts",
	"- Verified findings from code/docs/tests and design choices already settled (cite exact file paths and symbol names, not line numbers).",
	"",
	"## Progress",
	"- Done: verified completed work.",
	"- In Progress: partially completed changes or unverified edits.",
	"- Pending: concrete next steps in order.",
	"",
	"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
	"- Approaches tried and rejected, failing assumptions, or subtle gotchas we hit.",
	"",
	"## Open Questions & Blockers",
	"- Unresolved ambiguities, pending approvals, or unverified risks.",
].join("\n");

export function buildCompactionPrompt(family: ModelFamily, instructions?: string): string {
	const focus =
		instructions !== undefined && instructions.trim().length > 0
			? `\n\nAdditional operator focus: ${instructions.trim()}`
			: "";

	switch (family) {
		case "anthropic":
			return [
				CHECKPOINT_HEADER,
				"",
				"<checkpoint_instructions>",
				"Pause execution immediately. Your sole job right now is to emit a concise, high-fidelity working-memory checkpoint so you can resume cleanly after older turns are compacted.",
				"If an earlier checkpoint appears near the start of the conversation, fold every still-active item forward so nothing unresolved is lost.",
				"</checkpoint_instructions>",
				"",
				"<negative_constraints>",
				"- Do NOT call any tools.",
				"- Do NOT continue the task or answer earlier questions.",
				"- Do NOT paste raw file contents, full diffs, line hashes, or long logs: C1 Core separately preserves verbatim operator messages, modified file paths, latest `<line>:<hash>` file anchors, and command exit statuses.",
				"- Do NOT omit any required heading; write `- (none)` if empty.",
				"</negative_constraints>",
				"",
				"<session_risk_scan>",
				SESSION_RISK_ADAPTATION_LINE,
				"</session_risk_scan>",
				"",
				"<output_format>",
				"Write ONLY the checkpoint in Markdown using these exact section headings:",
				"",
				REQUIRED_SECTIONS_SPEC,
				"</output_format>",
				focus,
			]
				.join("\n")
				.trim();

		case "openai":
			return [
				CHECKPOINT_HEADER,
				"",
				"Pause task execution and generate a working-memory checkpoint for continuation after context compaction.",
				"",
				"MANDATORY RULES:",
				"1. Call ZERO tools.",
				"2. Do NOT continue work, answer prior prompts, or dump raw file contents, diffs, line hashes, or verbose logs.",
				"3. C1 Core separately preserves verbatim operator messages, modified file paths, latest `<line>:<hash>` file anchors, and command exit statuses — focus strictly on semantic working memory.",
				"4. If a prior checkpoint appears at the start of history, fold all still-active items forward without losing unresolved constraints or blockers.",
				"5. Emit every required heading below verbatim; write `- (none)` when empty.",
				"",
				"STEP 1 — Session Risk Scan:",
				SESSION_RISK_ADAPTATION_LINE,
				"",
				"STEP 2 — Checkpoint Output (exact Markdown sections only):",
				"",
				REQUIRED_SECTIONS_SPEC,
				focus,
			]
				.join("\n")
				.trim();

		case "google":
			return [
				CHECKPOINT_HEADER,
				"",
				"Pause execution. Produce a concise, high-signal working-memory checkpoint in Markdown so execution resumes cleanly after older turns are compacted.",
				"",
				"### Guardrails",
				"- Do NOT invoke any tools or continue the task.",
				"- Do NOT answer earlier questions or copy raw file contents, diffs, line hashes, or long command logs (C1 Core already retains verbatim operator messages, modified file paths, latest `<line>:<hash>` anchors, and command exit codes separately).",
				"- Fold any still-active items from an earlier checkpoint near the start of the transcript forward so nothing active is dropped.",
				"- Keep every section heading exact; write `- (none)` for empty sections.",
				"",
				"### Pre-Section Risk Check",
				SESSION_RISK_ADAPTATION_LINE,
				"",
				"### Required Checkpoint Sections",
				"",
				REQUIRED_SECTIONS_SPEC,
				focus,
			]
				.join("\n")
				.trim();

		case "deepseek":
			return [
				CHECKPOINT_HEADER,
				"",
				"Stop and output ONLY a structured working-memory checkpoint for post-compaction continuation.",
				"Constraints: NO tool calls; NO task continuation; NO raw file dumps, diffs, line hashes, or long logs (C1 Core separately stores verbatim operator messages, modified paths, latest `<line>:<hash>` anchors, and command exit codes). Fold forward still-active items from any earlier checkpoint.",
				"",
				SESSION_RISK_ADAPTATION_LINE,
				"",
				"Output exact Markdown headings below (write `- (none)` if empty):",
				"",
				REQUIRED_SECTIONS_SPEC,
				focus,
			]
				.join("\n")
				.trim();

		default:
			return [
				CHECKPOINT_HEADER,
				"",
				"Pause execution. Your only job right now is to write a concise, high-fidelity working-memory checkpoint so you can continue this work cleanly after older turns are compacted.",
				"",
				"Do NOT call any tools, do NOT answer earlier questions, and do NOT repeat raw file contents or diffs. C1 Core is already preserving verbatim operator messages, modified file paths, latest `<line>:<hash>` file anchors, and command exit statuses separately — do NOT waste space manually listing line hashes or copying long logs.",
				"",
				"If an earlier checkpoint appears near the start of the conversation, fold any still-active items forward so nothing unresolved is lost.",
				"",
				SESSION_RISK_ADAPTATION_LINE,
				"",
				"Write ONLY the checkpoint using these exact sections (omit nothing that is still active; write `(none)` if empty):",
				"",
				REQUIRED_SECTIONS_SPEC,
				focus,
			]
				.join("\n")
				.trim();
	}
}

// ---------- Deterministic Core State Extraction & Checkpoint Rendering ----------

export interface DeterministicModifiedFile {
	readonly path: string;
	readonly action: "edited" | "written";
}

export interface DeterministicCommandExit {
	readonly command: string;
	readonly exitCode: number | null;
	readonly status: string;
	readonly isError: boolean;
}

export interface DeterministicCheckpointState {
	readonly operatorMessages: readonly string[];
	readonly modifiedFiles: readonly DeterministicModifiedFile[];
	readonly verifiedAnchors: Readonly<Record<string, readonly string[]>>;
	readonly commandExits: readonly DeterministicCommandExit[];
}

const RESERVED_TAG_RE =
	/<(\/?)(c1-sssm-checkpoint|c1-operator-messages|c1-modified-files|c1-verified-anchors|c1-command-exits)\b/gi;

function sanitizeReservedTags(text: string): string {
	return text.replace(RESERVED_TAG_RE, "[tag:$1$2");
}

function isSyntheticCompactionText(text: string): boolean {
	const trimmed = text.trimStart();
	return (
		trimmed.startsWith("The conversation history before this point was compacted") ||
		trimmed.startsWith("<c1-sssm-checkpoint") ||
		trimmed.startsWith(CHECKPOINT_HEADER)
	);
}

function extractXmlBlock(text: string, tag: string): string | null {
	const openRe = new RegExp(`<${tag}(?:\\s[^>]*)?>`, "i");
	const openMatch = openRe.exec(text);
	if (openMatch === null) return null;
	const startIdx = openMatch.index + openMatch[0].length;
	const closeTag = `</${tag}>`;
	const closeIdx = text.indexOf(closeTag, startIdx);
	if (closeIdx === -1) return null;
	return text.slice(startIdx, closeIdx).trim();
}

export function parsePriorCheckpointDeterministicState(text: string): DeterministicCheckpointState | null {
	if (!text.includes("<c1-sssm-checkpoint")) return null;

	const operatorMessages: string[] = [];
	const opBlock = extractXmlBlock(text, "c1-operator-messages");
	if (opBlock !== null && opBlock !== "(none)") {
		let current: string[] = [];
		for (const line of opBlock.split("\n")) {
			// Only unindented numbered lines start a new operator message; continuation lines are indented by 3 spaces.
			const numbered = /^\d+\.\s+(.*)$/.exec(line);
			if (numbered !== null) {
				if (current.length > 0) operatorMessages.push(current.join("\n").trim());
				current = [numbered[1] ?? ""];
			} else if (current.length > 0) {
				current.push(line.startsWith("   ") ? line.slice(3) : line);
			}
		}
		if (current.length > 0) operatorMessages.push(current.join("\n").trim());
	}

	const modifiedFiles: DeterministicModifiedFile[] = [];
	const modBlock = extractXmlBlock(text, "c1-modified-files");
	if (modBlock !== null && modBlock !== "(none)") {
		for (const line of modBlock.split("\n")) {
			const match = /^-\s+(.+?)\s+\((edited|written)\)\s*$/.exec(line.trim());
			if (match?.[1] && (match[2] === "edited" || match[2] === "written")) {
				modifiedFiles.push({ path: match[1], action: match[2] });
			}
		}
	}

	const verifiedAnchors: Record<string, string[]> = {};
	const anchorBlock = extractXmlBlock(text, "c1-verified-anchors");
	if (anchorBlock !== null && anchorBlock !== "(none)") {
		let activePath: string | null = null;
		for (const line of anchorBlock.split("\n")) {
			const heading = /^###\s+(.+?)\s*$/.exec(line.trim());
			if (heading?.[1]) {
				activePath = heading[1];
				verifiedAnchors[activePath] ??= [];
				continue;
			}
			if (activePath !== null && /^\d+:[0-9a-f]{2}\|/.test(line.trim())) {
				verifiedAnchors[activePath]?.push(line.trim());
			}
		}
	}

	const commandExits: DeterministicCommandExit[] = [];
	const cmdBlock = extractXmlBlock(text, "c1-command-exits");
	if (cmdBlock !== null && cmdBlock !== "(none)") {
		for (const line of cmdBlock.split("\n")) {
			const match = /^-\s+\[exit=([^,\]]+)(?:,\s*status=([^\]]+))?\]\s+(.+)$/.exec(line.trim());
			if (match?.[3]) {
				const rawExit = match[1]?.trim() ?? "unknown";
				const parsedExit = /^-?\d+$/.test(rawExit) ? Number(rawExit) : null;
				const status = match[2]?.trim() || (parsedExit === 0 ? "exited" : "error");
				commandExits.push({
					command: match[3].trim(),
					exitCode: parsedExit,
					status,
					isError: parsedExit !== 0,
				});
			}
		}
	}

	return { operatorMessages, modifiedFiles, verifiedAnchors, commandExits };
}

function truncateInline(text: string, maxChars: number): string {
	const singleLine = text.replace(/\r?\n/g, " ").trim();
	if (singleLine.length <= maxChars) return singleLine;
	return `${singleLine.slice(0, Math.max(1, maxChars - 3))}...`;
}

function extractToolResultText(message: ToolResultMessage): string {
	return message.content.flatMap((block) => (block.type === "text" ? [block.text] : [])).join("\n");
}

function parseHashlineAnchorsFromLines(lines: readonly string[]): Map<number, string> {
	const map = new Map<number, string>();
	for (const raw of lines) {
		const m = /^(\d+):([0-9a-f]{2})\|\s?(.*)$/.exec(raw);
		if (m === null) continue;
		const lineNum = Number(m[1]);
		const hash = m[2] ?? "";
		const snippet = truncateInline(m[3] ?? "", MAX_ANCHOR_LINE_CHARS);
		map.set(lineNum, `${lineNum}:${hash}| ${snippet}`);
	}
	return map;
}

export function extractDeterministicState(input: {
	readonly entries?: readonly EntryRecord[];
	readonly messages: readonly Message[];
	readonly jobs?: Readonly<Record<string, StoredJobRecord>>;
}): DeterministicCheckpointState {
	const operatorMessages: string[] = [];
	const modifiedByPath = new Map<string, "edited" | "written">();
	// Map of filePath -> Map<lineNumber, "<line>:<hash>| <snippet>">
	const anchorsByFile = new Map<string, Map<number, string>>();
	const fileTouchOrder: string[] = [];
	const commandExits: DeterministicCommandExit[] = [];

	const touchFile = (filePath: string): void => {
		const idx = fileTouchOrder.indexOf(filePath);
		if (idx !== -1) fileTouchOrder.splice(idx, 1);
		fileTouchOrder.push(filePath);
	};

	const mergeAnchors = (filePath: string, parsed: Map<number, string>, replaceExisting: boolean): void => {
		if (replaceExisting) {
			anchorsByFile.delete(filePath);
		}
		if (parsed.size === 0) return;
		let target = anchorsByFile.get(filePath);
		if (target === undefined) {
			target = new Map<number, string>();
			anchorsByFile.set(filePath, target);
		}
		for (const [lineNum, formatted] of parsed.entries()) {
			target.set(lineNum, formatted);
		}
		touchFile(filePath);
	};

	// 1. Seed from any prior `c1.sssm.checkpoint/1` compaction entry at the start of history.
	for (const message of input.messages) {
		if (message.role !== "user") continue;
		const text = extractMessageText(message);
		const prior = parsePriorCheckpointDeterministicState(text);
		if (prior === null) continue;
		for (const op of prior.operatorMessages) {
			if (op.length > 0 && !operatorMessages.includes(op)) operatorMessages.push(op);
		}
		for (const mod of prior.modifiedFiles) {
			modifiedByPath.set(mod.path, mod.action);
			touchFile(mod.path);
		}
		for (const [filePath, lines] of Object.entries(prior.verifiedAnchors)) {
			mergeAnchors(filePath, parseHashlineAnchorsFromLines(lines), false);
		}
		for (const cmd of prior.commandExits) {
			commandExits.push(cmd);
		}
	}

	// 2. Collect verbatim operator messages (distinguishing real operator turns from synthetic compaction summaries).
	if (input.entries !== undefined && input.entries.length > 0) {
		for (const entry of input.entries) {
			if (entry.kind === CompactionEntry.kind) continue;
			for (const msg of entry.model ?? []) {
				if (msg.role !== "user") continue;
				const text = extractMessageText(msg).trim();
				if (text.length === 0 || isSyntheticCompactionText(text)) continue;
				if (entry.kind === UserEntry.kind || !entry.kind.startsWith("pi.")) {
					const bounded =
						text.length > MAX_OPERATOR_MESSAGE_CHARS ? `${text.slice(0, MAX_OPERATOR_MESSAGE_CHARS)}...` : text;
					if (!operatorMessages.includes(bounded)) {
						operatorMessages.push(bounded);
					}
				}
			}
		}
	} else {
		for (const msg of input.messages) {
			if (msg.role !== "user") continue;
			const text = extractMessageText(msg).trim();
			if (text.length === 0 || isSyntheticCompactionText(text)) continue;
			const bounded =
				text.length > MAX_OPERATOR_MESSAGE_CHARS ? `${text.slice(0, MAX_OPERATOR_MESSAGE_CHARS)}...` : text;
			if (!operatorMessages.includes(bounded)) {
				operatorMessages.push(bounded);
			}
		}
	}

	// 3. Index assistant tool calls so results can resolve exact paths and commands.
	const callsById = new Map<string, ToolCall>();
	for (const msg of input.messages) {
		if (msg.role !== "assistant") continue;
		for (const block of msg.content) {
			if (block.type === "toolCall") {
				callsById.set(block.id, block);
			}
		}
	}

	// 4. Replay tool results in chronological order so latest edits invalidate stale pre-edit anchors.
	for (const msg of input.messages) {
		if (msg.role !== "toolResult") continue;
		const call = callsById.get(msg.toolCallId);
		const text = extractToolResultText(msg);

		// Also inspect nested calls made from QuickJS `codemode`.
		if (msg.nestedCalls !== undefined) {
			for (const nested of msg.nestedCalls.calls) {
				const nestedPath =
					nested.arguments !== undefined && typeof nested.arguments.path === "string"
						? nested.arguments.path.trim()
						: "";
				if (nested.name === "fs_edit" && nested.status === "ok" && nestedPath.length > 0) {
					modifiedByPath.set(nestedPath, "edited");
					anchorsByFile.delete(nestedPath);
					touchFile(nestedPath);
				} else if (nested.name === "fs_write" && nested.status === "ok" && nestedPath.length > 0) {
					modifiedByPath.set(nestedPath, "written");
					anchorsByFile.delete(nestedPath);
					touchFile(nestedPath);
				} else if (nested.name === "exec_job") {
					const job = input.jobs?.[nested.id];
					const cmd =
						nested.arguments !== undefined && typeof nested.arguments.command === "string"
							? nested.arguments.command
							: nested.name;
					const exitCode = job?.exitCode ?? (nested.status === "ok" ? 0 : null);
					const status = job?.state ?? nested.status;
					commandExits.push({
						command: truncateInline(cmd, 120),
						exitCode,
						status,
						isError: nested.status !== "ok" || (exitCode !== null && exitCode !== 0),
					});
				}
			}
		}

		if (msg.toolName === "fs_read" && !msg.isError) {
			const lines = text.split("\n");
			const headerMatch = /^\[(.+?)\s+(?:lines\s+\d+-\d+\s+of\s+\d+|\(empty file)/.exec(lines[0] ?? "");
			const pathFromArgs =
				call !== undefined && typeof call.arguments.path === "string" ? call.arguments.path.trim() : "";
			const filePath = headerMatch?.[1]?.trim() || pathFromArgs;
			if (filePath.length > 0) {
				mergeAnchors(filePath, parseHashlineAnchorsFromLines(lines.slice(1)), false);
			}
			continue;
		}

		if (msg.toolName === "fs_search" && !msg.isError) {
			const grouped = new Map<string, Map<number, string>>();
			for (const line of text.split("\n")) {
				const m = /^(.+?):(\d+):([0-9a-f]{2})\|\s?(.*)$/.exec(line);
				if (m === null || !m[1]) continue;
				const filePath = m[1].trim();
				const lineNum = Number(m[2]);
				const hash = m[3] ?? "";
				const snippet = truncateInline(m[4] ?? "", MAX_ANCHOR_LINE_CHARS);
				let fileMap = grouped.get(filePath);
				if (fileMap === undefined) {
					fileMap = new Map<number, string>();
					grouped.set(filePath, fileMap);
				}
				fileMap.set(lineNum, `${lineNum}:${hash}| ${snippet}`);
			}
			for (const [filePath, parsed] of grouped.entries()) {
				mergeAnchors(filePath, parsed, false);
			}
			continue;
		}

		if (msg.toolName === "fs_edit" && !msg.isError) {
			const lines = text.split("\n");
			const headerMatch = /^Edited\s+(.+?)\s+\(/.exec(lines[0] ?? "");
			const pathFromArgs =
				call !== undefined && typeof call.arguments.path === "string" ? call.arguments.path.trim() : "";
			const filePath = headerMatch?.[1]?.trim() || pathFromArgs;
			if (filePath.length > 0) {
				modifiedByPath.set(filePath, "edited");
				// Invalidate pre-edit anchors and replace with the fresh diffPreview anchors from `fs_edit`.
				mergeAnchors(filePath, parseHashlineAnchorsFromLines(lines.slice(1)), true);
				touchFile(filePath);
			}
			continue;
		}

		if (msg.toolName === "fs_write" && !msg.isError) {
			const headerMatch = /^Wrote\s+(.+?)\s+\(\d+\s+bytes\)/.exec(text.trim());
			const pathFromArgs =
				call !== undefined && typeof call.arguments.path === "string" ? call.arguments.path.trim() : "";
			const filePath = headerMatch?.[1]?.trim() || pathFromArgs;
			if (filePath.length > 0) {
				modifiedByPath.set(filePath, "written");
				// File contents were replaced wholesale; drop stale pre-write line hashes.
				anchorsByFile.delete(filePath);
				touchFile(filePath);
			}
			continue;
		}

		const trackedJob = input.jobs?.[msg.toolCallId];
		if (msg.toolName === "exec_job" || trackedJob !== undefined) {
			const rawCommand =
				call !== undefined && typeof call.arguments.command === "string"
					? call.arguments.command
					: call !== undefined && typeof call.arguments.input === "string" && call.arguments.input.length > 0
						? `${msg.toolName} ${call.arguments.input}`
						: msg.toolName;
			let exitCode: number | null = trackedJob?.exitCode ?? null;
			let status: string = trackedJob?.state ?? (msg.isError ? "error" : "exited");
			if (exitCode === null) {
				const exitMatch = /exit_code=(-?\d+)/.exec(text);
				if (exitMatch !== null && exitMatch[1] !== undefined) {
					exitCode = Number(exitMatch[1]);
				} else if (text.includes("lost_on_executor_restart") || text.includes("restarted")) {
					status = "lost_on_executor_restart";
				} else if (!msg.isError) {
					exitCode = 0;
				}
			}
			commandExits.push({
				command: truncateInline(rawCommand, 120),
				exitCode,
				status,
				isError: msg.isError || (exitCode !== null && exitCode !== 0) || status === "lost_on_executor_restart",
			});
		}
	}

	// Bound operator messages while always preserving the opening goal message #1 + newest preferences.
	const boundedOperatorMessages = boundOperatorMessages(operatorMessages);

	const modifiedFiles: DeterministicModifiedFile[] = [...modifiedByPath.entries()]
		.sort(([a], [b]) => a.localeCompare(b))
		.map(([path, action]) => ({ path, action }));

	// Prioritize modified files + most recently touched files for anchors.
	const prioritizedFiles = [...anchorsByFile.keys()].sort((a, b) => {
		const aMod = modifiedByPath.has(a) ? 1 : 0;
		const bMod = modifiedByPath.has(b) ? 1 : 0;
		if (aMod !== bMod) return bMod - aMod;
		return fileTouchOrder.lastIndexOf(b) - fileTouchOrder.lastIndexOf(a);
	});
	const verifiedAnchors: Record<string, string[]> = {};
	for (const filePath of prioritizedFiles.slice(0, MAX_ANCHOR_FILES)) {
		const lineMap = anchorsByFile.get(filePath);
		if (lineMap === undefined || lineMap.size === 0) continue;
		const sortedLines = [...lineMap.entries()]
			.sort(([lineA], [lineB]) => lineA - lineB)
			.slice(0, MAX_ANCHORS_PER_FILE)
			.map(([, formatted]) => formatted);
		verifiedAnchors[filePath] = sortedLines;
	}

	const recentCommandExits = commandExits.slice(-MAX_COMMAND_EXITS);

	return {
		operatorMessages: boundedOperatorMessages,
		modifiedFiles,
		verifiedAnchors,
		commandExits: recentCommandExits,
	};
}

function boundOperatorMessages(messages: readonly string[]): string[] {
	if (messages.length === 0) return [];
	const first = messages[0] ?? "";
	const tailCandidates = messages.slice(1).slice(-(MAX_OPERATOR_MESSAGES - 1));
	const kept: string[] = [first];
	let totalChars = first.length;
	const chosenTail: string[] = [];
	for (let i = tailCandidates.length - 1; i >= 0; i--) {
		const candidate = tailCandidates[i];
		if (candidate === undefined) continue;
		if (totalChars + candidate.length > MAX_OPERATOR_BLOCK_CHARS) break;
		chosenTail.unshift(candidate);
		totalChars += candidate.length;
	}
	kept.push(...chosenTail);
	return kept;
}

export function normalizeCheckpointMarkdown(raw: string): string {
	let cleaned = raw.trim();
	const fenced = /^```(?:markdown|md)?\s*\n([\s\S]*?)\n```$/i.exec(cleaned);
	if (fenced !== null && fenced[1] !== undefined) {
		cleaned = fenced[1].trim();
	}
	cleaned = sanitizeReservedTags(cleaned);

	const lower = cleaned.toLowerCase();
	const missingSections: string[] = [];
	for (const heading of REQUIRED_CHECKPOINT_SECTIONS) {
		if (!lower.includes(heading.toLowerCase())) {
			missingSections.push(`${heading}\n- (none)`);
		}
	}
	if (missingSections.length > 0) {
		cleaned = cleaned.length > 0 ? `${cleaned}\n\n${missingSections.join("\n\n")}` : missingSections.join("\n\n");
	}
	return cleaned;
}

export function renderSssmCheckpoint(params: {
	readonly strategy: CompactionStrategy;
	readonly modelLabel: string;
	readonly family: ModelFamily;
	readonly reason: CompactionReason;
	readonly semanticMarkdown: string;
	readonly deterministic: DeterministicCheckpointState;
}): string {
	const normalizedSemantic = normalizeCheckpointMarkdown(params.semanticMarkdown);

	const opBlock =
		params.deterministic.operatorMessages.length === 0
			? "(none)"
			: params.deterministic.operatorMessages
					.map((msg, idx) => `${idx + 1}. ${sanitizeReservedTags(msg).replaceAll("\n", "\n   ")}`)
					.join("\n");

	const modBlock =
		params.deterministic.modifiedFiles.length === 0
			? "(none)"
			: params.deterministic.modifiedFiles.map((f) => `- ${sanitizeReservedTags(f.path)} (${f.action})`).join("\n");

	const anchorEntries = Object.entries(params.deterministic.verifiedAnchors).sort(([a], [b]) => a.localeCompare(b));
	const anchorBlock =
		anchorEntries.length === 0
			? "(none)"
			: anchorEntries
					.map(
						([filePath, lines]) =>
							`### ${sanitizeReservedTags(filePath)}\n${lines.map((l) => sanitizeReservedTags(l)).join("\n")}`,
					)
					.join("\n\n");

	const cmdBlock =
		params.deterministic.commandExits.length === 0
			? "(none)"
			: params.deterministic.commandExits
					.map((c) => {
						const exitStr = c.exitCode === null ? "unknown" : String(c.exitCode);
						return `- [exit=${exitStr}, status=${c.status}] ${sanitizeReservedTags(c.command)}`;
					})
					.join("\n");

	return [
		`<c1-sssm-checkpoint version="${SSSM_CHECKPOINT_KIND}" strategy="${params.strategy}" model="${sanitizeReservedTags(params.modelLabel)}" family="${params.family}" reason="${params.reason}">`,
		normalizedSemantic,
		"",
		"<c1-operator-messages>",
		opBlock,
		"</c1-operator-messages>",
		"",
		"<c1-modified-files>",
		modBlock,
		"</c1-modified-files>",
		"",
		"<c1-verified-anchors>",
		anchorBlock,
		"</c1-verified-anchors>",
		"",
		"<c1-command-exits>",
		cmdBlock,
		"</c1-command-exits>",
		"</c1-sssm-checkpoint>",
	].join("\n");
}

// ---------- School B Warm-Prefix & School A Serialized Message Builders ----------

function findBaselineSystemMessage(entries: readonly EntryRecord[]): SystemMessage | undefined {
	const head = entries[0]?.head !== undefined ? entries[0] : undefined;
	for (const entry of entries) {
		if (head !== undefined && entry.id <= head.id) continue;
		if (entry.kind === SystemEntry.kind) {
			return entry.model?.find((m): m is SystemMessage => m.role === "system");
		}
		if (head === undefined && entry.model?.some((m) => m.role === "system")) {
			return undefined;
		}
	}
	return undefined;
}

/**
 * Reconstruct the exact warm KV-cached prefix (`[leadingSystem(tools+sections), ...prefixMessages, checkpointPrompt]`)
 * matching `pi-durable`'s `leadWithSystem` ordering so Anthropic, OpenAI, Google, and DeepSeek
 * hit 90–98% of the cached prefix on the forked School B compaction call.
 * Returns `undefined` when no leading system message is available in the prefix.
 */
export function buildWarmForkMessages(
	entries: readonly EntryRecord[],
	messages: readonly Message[],
	checkpointPrompt: string,
	nowMs: number,
): Message[] | undefined {
	if (messages.length === 0) return undefined;

	const baseline = findBaselineSystemMessage(entries);
	let ordered = [...messages];
	const sysIdx = ordered.findIndex((m) => m.role === "system");
	if (sysIdx === -1) return undefined;

	if (sysIdx > 0) {
		const sysMsg = ordered[sysIdx];
		const onlyUsersBefore = ordered.slice(0, sysIdx).every((m) => m.role === "user");
		const matchesBaseline =
			baseline !== undefined &&
			sysMsg !== undefined &&
			sysMsg.role === "system" &&
			sysMsg.timestamp === baseline.timestamp &&
			JSON.stringify(sysMsg) === JSON.stringify(baseline);
		if (sysMsg !== undefined && (onlyUsersBefore || matchesBaseline)) {
			ordered = [sysMsg, ...ordered.slice(0, sysIdx), ...ordered.slice(sysIdx + 1)];
		}
	}

	if (ordered[0]?.role !== "system") return undefined;

	// Never send a trailing assistant turn with unanswered tool calls.
	const lastMsg = ordered.at(-1);
	if (lastMsg?.role === "assistant" && lastMsg.content.some((b) => b.type === "toolCall")) {
		return undefined;
	}

	ordered.push({
		role: "user",
		content: [{ type: "text", text: checkpointPrompt }],
		timestamp: nowMs,
	});
	return ordered;
}

export function serializeTranscriptForSchoolA(messages: readonly Message[], maxChars = 100_000): string {
	const parts: string[] = [];
	for (const message of messages) {
		if (message.role === "system") continue;
		if (message.role === "user") {
			const text = extractMessageText(message).trim();
			if (text.length > 0) parts.push(`[User]: ${text}`);
		} else if (message.role === "assistant") {
			const textParts = message.content.flatMap((block) => (block.type === "text" ? [block.text] : []));
			const callParts = message.content.flatMap((block) =>
				block.type === "toolCall" ? [`${block.name}(${JSON.stringify(block.arguments).slice(0, 400)})`] : [],
			);
			if (textParts.length > 0) parts.push(`[Assistant]: ${textParts.join("\n")}`);
			if (callParts.length > 0) parts.push(`[Assistant tool calls]: ${callParts.join("; ")}`);
		} else if (message.role === "toolResult") {
			const raw = extractToolResultText(message).trim();
			if (raw.length > 0) {
				const clipped =
					raw.length <= MAX_SCHOOL_A_TOOL_RESULT_CHARS
						? raw
						: `${raw.slice(0, MAX_SCHOOL_A_TOOL_RESULT_CHARS)}\n[... ${raw.length - MAX_SCHOOL_A_TOOL_RESULT_CHARS} chars truncated]`;
				parts.push(`[Tool result (${message.toolName}${message.isError ? ", ERROR" : ""})]: ${clipped}`);
			}
		}
	}

	const joined = parts.join("\n\n");
	if (joined.length <= maxChars) return joined;

	const headBudget = Math.floor(maxChars * 0.25);
	const tailBudget = Math.max(1_000, maxChars - headBudget - 128);
	const omitted = joined.length - headBudget - tailBudget;
	return `${joined.slice(0, headBudget)}\n\n[... ${omitted} middle transcript characters omitted to fit compaction window ...]\n\n${joined.slice(joined.length - tailBudget)}`;
}

// ---------- KV Prefix-Cache Hit-Rate Telemetry ----------

export function computeTurnCacheHitRate(usage: Usage): {
	readonly totalPromptTokens: number;
	readonly hitRate: number;
} {
	const totalPromptTokens = usage.input + usage.cacheRead + usage.cacheWrite;
	const hitRate = totalPromptTokens > 0 ? usage.cacheRead / totalPromptTokens : 0;
	return { totalPromptTokens, hitRate };
}

export function computeKvCacheTelemetry(input: {
	readonly messages: readonly Message[];
	readonly model?: Model<Api>;
	readonly cacheRetention?: CacheRetention;
	readonly nowMs: number;
}): KvCacheTelemetryView {
	const recentTurns: KvCacheTurnSampleView[] = [];
	let turnIndex = 0;
	let steadyStateTurnCount = 0;
	let totalInputTokens = 0;
	let totalCacheReadTokens = 0;
	let totalCacheWriteTokens = 0;
	let steadyInputTokens = 0;
	let steadyCacheReadTokens = 0;
	let steadyCacheWriteTokens = 0;
	let lowHitRateAlerts = 0;
	let lastResponseAtMs: number | undefined;
	let cacheObserved = false;

	const cacheApplicable =
		input.model !== undefined
			? resolvePromptCacheTtlMs(input.model, input.cacheRetention ?? "short", cacheObserved) !== null
			: cacheObserved;

	for (const msg of input.messages) {
		if (msg.role !== "assistant") continue;
		if (msg.stopReason === "error" || msg.stopReason === "aborted" || msg.stopReason === "pending") continue;
		const { totalPromptTokens, hitRate } = computeTurnCacheHitRate(msg.usage);
		if (totalPromptTokens <= 0) continue;

		turnIndex += 1;
		totalInputTokens += msg.usage.input;
		totalCacheReadTokens += msg.usage.cacheRead;
		totalCacheWriteTokens += msg.usage.cacheWrite;
		if (msg.usage.cacheRead > 0 || msg.usage.cacheWrite > 0) {
			cacheObserved = true;
		}
		lastResponseAtMs = msg.timestamp + (msg.durationMs ?? 0);

		const isSteadyState = turnIndex >= 2;
		if (isSteadyState) {
			steadyStateTurnCount += 1;
			steadyInputTokens += msg.usage.input;
			steadyCacheReadTokens += msg.usage.cacheRead;
			steadyCacheWriteTokens += msg.usage.cacheWrite;
		}
		const turnCacheApplicable = cacheApplicable || cacheObserved;
		const belowThreshold =
			turnCacheApplicable &&
			isSteadyState &&
			totalPromptTokens >= KV_CACHE_MIN_ALERT_TOKENS &&
			hitRate < KV_CACHE_ALERT_THRESHOLD;
		if (belowThreshold) {
			lowHitRateAlerts += 1;
		}

		recentTurns.push({
			turnIndex,
			modelLabel: `${msg.provider}/${msg.model}`,
			inputTokens: msg.usage.input,
			cacheReadTokens: msg.usage.cacheRead,
			cacheWriteTokens: msg.usage.cacheWrite,
			totalPromptTokens,
			hitRate,
			belowThreshold,
			timestampMs: msg.timestamp,
		});
	}

	const overallPromptTokens = totalInputTokens + totalCacheReadTokens + totalCacheWriteTokens;
	const overallHitRate = overallPromptTokens > 0 ? totalCacheReadTokens / overallPromptTokens : 0;
	const steadyPromptTokens = steadyInputTokens + steadyCacheReadTokens + steadyCacheWriteTokens;
	const steadyStateHitRate = steadyPromptTokens > 0 ? steadyCacheReadTokens / steadyPromptTokens : 0;
	const lastTurnHitRate = recentTurns.at(-1)?.hitRate;

	const warmth =
		input.model !== undefined
			? isPromptCacheWarm(input.model, lastResponseAtMs, input.nowMs, input.cacheRetention ?? "short", cacheObserved)
			: { warm: false, ttlMs: null, elapsedMs: null };

	return {
		turnCount: turnIndex,
		steadyStateTurnCount,
		totalInputTokens,
		totalCacheReadTokens,
		totalCacheWriteTokens,
		overallHitRate,
		steadyStateHitRate,
		...(lastTurnHitRate === undefined ? {} : { lastTurnHitRate }),
		lowHitRateAlerts,
		alertThreshold: KV_CACHE_ALERT_THRESHOLD,
		cacheWarm: warmth.warm,
		...(warmth.ttlMs === null ? {} : { cacheTtlMs: warmth.ttlMs }),
		...(lastResponseAtMs === undefined ? {} : { lastResponseAtMs }),
		recentTurns: recentTurns.slice(-20),
	};
}

// ---------- Extension Hook Integration (CompactionTask.beforeCompact + GenerationTask.afterResponse) ----------

function extractValidSummaryText(message: AssistantMessage): string | undefined {
	if (message.stopReason !== "stop" || message.content.some((block) => block.type === "toolCall")) {
		return undefined;
	}
	const text = message.content
		.flatMap((block) => (block.type === "text" ? [block.text] : []))
		.join("\n")
		.trim();
	return text.length > 0 ? text : undefined;
}

export interface C1CompactionExtensionDeps {
	readonly ownerLabel?: string;
	readonly warnOnLowCacheHitRate?: (info: {
		readonly conversationId: ConversationId;
		readonly modelLabel: string;
		readonly turnIndex: number;
		readonly hitRate: number;
		readonly totalPromptTokens: number;
		readonly cacheReadTokens: number;
		readonly cacheWriteTokens: number;
		readonly inputTokens: number;
	}) => void;
	readonly recordCompactionResult?: (
		conversationId: ConversationId,
		record: {
			readonly decision: StoredCompactionDecision;
			readonly completedCheckpoint: boolean;
			readonly usedStrategy?: CompactionStrategy;
			readonly modelKey?: string;
			readonly usage?: Usage;
		},
		context: Context,
	) => Promise<void>;
	readonly getStreamCacheRetention?: () => CacheRetention | undefined;
}

export function createC1CompactionExtension(deps: C1CompactionExtensionDeps = {}): Extension {
	// Track steady-state turn counters per conversation (reset when a head marker advances) for live alerts.
	const seenTurnCountByConv = new Map<string, number>();

	const beforeCompactHook = hook(CompactionTask, {
		beforeCompact: async (compaction, api, context) => {
			const agent = await api.snapshot(AgentDoc, api.conversationId, context);
			const activeRef = agent?.model;
			const activeModel =
				activeRef === undefined ? undefined : api.models.getModel(activeRef.provider, activeRef.modelId);
			if (activeRef === undefined || activeModel === undefined) {
				return undefined;
			}

			const compactionDoc = await api.snapshot(C1CompactionDoc, api.conversationId, context);
			const jobsDoc = await api.snapshot(C1JobsDoc, api.conversationId, context);
			const providerDoc = await api.snapshot(ProviderDoc, api.conversationId, context);
			const overrideModel =
				compactionDoc !== undefined && compactionDoc.overrideProvider !== null && compactionDoc.overrideModelId !== null
					? api.models.getModel(compactionDoc.overrideProvider, compactionDoc.overrideModelId)
					: undefined;

			// Inspect recent committed entries to measure last response warmth, cache activity, and kept tail size.
			const recentPage = await api.entries({ order: "descending" }, 64, undefined, context);
			let lastResponseAtMs: number | undefined;
			let cacheObserved = false;
			let measuredContextTokens = 0;
			let keptRecentTokens = 0;
			for (const entry of recentPage.items) {
				const entryMessages = entry.model ?? [];
				if (entry.id >= compaction.firstKept) {
					for (const msg of entryMessages) {
						if (msg.role === "assistant" && (msg.stopReason === "error" || msg.stopReason === "aborted")) continue;
						keptRecentTokens += estimateMessageTokens(msg);
					}
				}
				if (lastResponseAtMs === undefined) {
					for (let i = entryMessages.length - 1; i >= 0; i--) {
						const msg = entryMessages[i];
						if (msg === undefined || msg.role !== "assistant") continue;
						if (msg.stopReason === "error" || msg.stopReason === "aborted" || msg.stopReason === "pending") continue;
						lastResponseAtMs = msg.timestamp + (msg.durationMs ?? 0);
						if (msg.usage.cacheRead > 0 || msg.usage.cacheWrite > 0) cacheObserved = true;
						const ctxTokens = calculateContextTokens(msg.usage);
						if (ctxTokens > 0) measuredContextTokens = ctxTokens;
						break;
					}
				}
				if (entry.id < compaction.firstKept && lastResponseAtMs !== undefined) {
					break;
				}
			}

			let summarizedTokens = 0;
			for (const msg of compaction.messages) {
				summarizedTokens += estimateMessageTokens(msg);
			}
			const contextTokens = Math.max(measuredContextTokens, summarizedTokens + keptRecentTokens);
			const postCompactTokens = keptRecentTokens + ESTIMATED_CHECKPOINT_TOKENS;
			const nowMs = api.now();
			const cacheRetention = deps.getStreamCacheRetention?.() ?? "short";
			const reserveTokens = agent?.compaction?.reserveTokens ?? DEFAULT_RESERVE_TOKENS;

			const gate = shouldCompact({
				model: activeModel,
				reason: compaction.reason,
				contextTokens,
				postCompactTokens,
				summarizedTokens,
				...(lastResponseAtMs === undefined ? {} : { lastResponseAtMs }),
				nowMs,
				cacheRetention,
				cacheObserved,
				reserveTokens,
				hasOverrideModel: overrideModel !== undefined,
			});

			const activeModelLabel = `${activeModel.provider}/${activeModel.id}`;
			const activeFamily = resolveModelFamily(activeModel);

			if (!gate.compact) {
				const declinedRecord: StoredCompactionDecision = {
					timestampMs: nowMs,
					reason: compaction.reason,
					compact: false,
					strategy: "decline",
					reasonCode: gate.reasonCode,
					explanation: gate.explanation,
					modelLabel: activeModelLabel,
					modelFamily: activeFamily,
					contextTokens: gate.metrics.contextTokens,
					postCompactTokens: gate.metrics.postCompactTokens,
					tokenReduction: gate.metrics.tokenReduction,
					cacheWarm: gate.metrics.cacheWarm,
					cacheDiscountRatio: gate.metrics.cacheDiscountRatio,
					nextPricingCliffTokens: gate.metrics.nextPricingCliffTokens,
					netSavingsUsd: gate.metrics.netSavingsUsd,
					paybackTurns: Number.isFinite(gate.metrics.paybackTurns) ? gate.metrics.paybackTurns : null,
					compactionCacheReadTokens: null,
					compactionCacheWriteTokens: null,
					compactionInputTokens: null,
					compactionHitRate: null,
				};
				await deps.recordCompactionResult?.(
					api.conversationId,
					{ decision: declinedRecord, completedCheckpoint: false },
					context,
				);
				return { decline: true };
			}

			const deterministic = extractDeterministicState({
				entries: compaction.entries,
				messages: compaction.messages,
				...(jobsDoc === undefined ? {} : { jobs: jobsDoc.items }),
			});

			let usedStrategy: CompactionStrategy =
				gate.strategy === "school_b_warm_fork" ? "school_b_warm_fork" : "school_a_cold_serialized";
			let usedModel =
				usedStrategy === "school_a_cold_serialized" && overrideModel !== undefined ? overrideModel : activeModel;
			let usedFamily = resolveModelFamily(usedModel);
			let semanticMarkdown: string | undefined;
			let replyUsage: Usage | undefined;
			let failureReason: string | undefined;

			// 1. Attempt School B (warm-prefix fork on primary flagship model) when eligible.
			if (usedStrategy === "school_b_warm_fork") {
				const prompt = buildCompactionPrompt(activeFamily, compaction.instructions);
				const warmMessages = buildWarmForkMessages(compaction.entries, compaction.messages, prompt, nowMs);
				if (warmMessages === undefined) {
					usedStrategy = "school_a_cold_serialized";
					usedModel = overrideModel ?? activeModel;
					usedFamily = resolveModelFamily(usedModel);
				} else {
					const reasoning = resolveCompactionReasoning(activeModel, agent?.thinkingLevel, "school_b_warm_fork");
					const maxTokens = Math.min(8_192, activeModel.maxTokens > 0 ? activeModel.maxTokens : 8_192);
					const options: SimpleStreamOptions = {
						cacheRetention,
						disableContinuation: true,
						maxTokens,
						...(providerDoc?.sessionId === undefined ? {} : { sessionId: providerDoc.sessionId }),
						...(isToolChoiceNoneCacheSafe(activeModel) ? { toolChoice: "none" } : {}),
						...(reasoning === undefined ? {} : { reasoning }),
						...(context.abortSignal === undefined ? {} : { signal: context.abortSignal }),
					};
					try {
						const reply = await api.models.completeSimple(activeModel, { messages: warmMessages }, options);
						context.abortSignal?.throwIfAborted();
						replyUsage = reply.usage;
						semanticMarkdown = extractValidSummaryText(reply);
						if (semanticMarkdown === undefined) {
							failureReason = reply.errorMessage ?? `School B returned stopReason=${reply.stopReason}`;
							usedStrategy = "school_a_cold_serialized";
							usedModel = overrideModel ?? activeModel;
							usedFamily = resolveModelFamily(usedModel);
						}
					} catch (err) {
						if (context.abortSignal?.aborted) throw err;
						failureReason = err instanceof Error ? err.message : String(err);
						usedStrategy = "school_a_cold_serialized";
						usedModel = overrideModel ?? activeModel;
						usedFamily = resolveModelFamily(usedModel);
					}
				}
			}

			// 2. Run School A (truncated serialization on primary or configured override model) if chosen or as fallback.
			if (semanticMarkdown === undefined) {
				const maxSerialChars =
					usedModel.contextWindow > 0
						? Math.min(120_000, Math.max(16_000, Math.floor((usedModel.contextWindow - 8_192) * 3)))
						: 80_000;
				const serialized = serializeTranscriptForSchoolA(compaction.messages, maxSerialChars);
				const prompt = buildCompactionPrompt(usedFamily, compaction.instructions);
				const reasoning = resolveCompactionReasoning(usedModel, agent?.thinkingLevel, "school_a_cold_serialized");
				const maxTokens = Math.min(8_192, usedModel.maxTokens > 0 ? usedModel.maxTokens : 8_192);
				const options: SimpleStreamOptions = {
					cacheRetention: "none",
					disableContinuation: true,
					maxTokens,
					...(reasoning === undefined ? {} : { reasoning }),
					...(context.abortSignal === undefined ? {} : { signal: context.abortSignal }),
				};
				try {
					const reply = await api.models.completeSimple(
						usedModel,
						{
							systemPrompt:
								"You are C1's context compaction summarizer. Read the serialized transcript and produce ONLY the requested working-memory checkpoint Markdown. Never continue the task or call any tools.",
							messages: [
								{
									role: "user",
									content: [{ type: "text", text: `<conversation>\n${serialized}\n</conversation>\n\n${prompt}` }],
									timestamp: nowMs,
								},
							],
						},
						options,
					);
					context.abortSignal?.throwIfAborted();
					replyUsage = reply.usage;
					semanticMarkdown = extractValidSummaryText(reply);
					if (semanticMarkdown === undefined) {
						failureReason = reply.errorMessage ?? `School A returned stopReason=${reply.stopReason}`;
					}
				} catch (err) {
					if (context.abortSignal?.aborted) throw err;
					failureReason = err instanceof Error ? err.message : String(err);
				}
			}

			const usedModelLabel = `${usedModel.provider}/${usedModel.id}`;

			// If proactive threshold compaction failed to obtain a flagship summary, decline rather than degrading context.
			if (semanticMarkdown === undefined && compaction.reason === "threshold") {
				const failedRecord: StoredCompactionDecision = {
					timestampMs: nowMs,
					reason: compaction.reason,
					compact: false,
					strategy: "decline",
					reasonCode: gate.reasonCode,
					explanation: `Compaction declined after model summary failure: ${failureReason ?? "no summary text"}`,
					modelLabel: usedModelLabel,
					modelFamily: usedFamily,
					contextTokens: gate.metrics.contextTokens,
					postCompactTokens: gate.metrics.postCompactTokens,
					tokenReduction: gate.metrics.tokenReduction,
					cacheWarm: gate.metrics.cacheWarm,
					cacheDiscountRatio: gate.metrics.cacheDiscountRatio,
					nextPricingCliffTokens: gate.metrics.nextPricingCliffTokens,
					netSavingsUsd: gate.metrics.netSavingsUsd,
					paybackTurns: Number.isFinite(gate.metrics.paybackTurns) ? gate.metrics.paybackTurns : null,
					compactionCacheReadTokens: replyUsage?.cacheRead ?? null,
					compactionCacheWriteTokens: replyUsage?.cacheWrite ?? null,
					compactionInputTokens: replyUsage?.input ?? null,
					compactionHitRate: replyUsage !== undefined ? computeTurnCacheHitRate(replyUsage).hitRate : null,
				};
				await deps.recordCompactionResult?.(
					api.conversationId,
					{ decision: failedRecord, completedCheckpoint: false },
					context,
				);
				return { decline: true };
			}

			// Overflow or manual fallback: preserve full deterministic state honestly if the LLM call failed.
			const finalSemantic =
				semanticMarkdown ??
				[
					"## Goal & Current Phase",
					"- Continue from the deterministic state preserved below.",
					"",
					"## Operator Decisions, Preferences & Constraints",
					"- See verbatim `<c1-operator-messages>` preserved below.",
					"",
					"## Architectural Decisions & Confirmed Facts",
					"- (none)",
					"",
					"## Progress",
					"- Done: See `<c1-modified-files>` and `<c1-command-exits>` preserved below.",
					"- In Progress: Resuming after compaction fallback.",
					"- Pending: Continue active task using preserved `<c1-verified-anchors>`.",
					"",
					"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
					"- (none)",
					"",
					"## Open Questions & Blockers",
					`- Semantic compaction model call failed (${failureReason ?? "unavailable"}); deterministic Core state was preserved cleanly.`,
				].join("\n");

			const summary = renderSssmCheckpoint({
				strategy: usedStrategy,
				modelLabel: usedModelLabel,
				family: usedFamily,
				reason: compaction.reason,
				semanticMarkdown: finalSemantic,
				deterministic,
			});

			const usageHit = replyUsage !== undefined ? computeTurnCacheHitRate(replyUsage) : null;
			const completedRecord: StoredCompactionDecision = {
				timestampMs: nowMs,
				reason: compaction.reason,
				compact: true,
				strategy: usedStrategy,
				reasonCode: gate.reasonCode,
				explanation: gate.explanation,
				modelLabel: usedModelLabel,
				modelFamily: usedFamily,
				contextTokens: gate.metrics.contextTokens,
				postCompactTokens: gate.metrics.postCompactTokens,
				tokenReduction: gate.metrics.tokenReduction,
				cacheWarm: gate.metrics.cacheWarm,
				cacheDiscountRatio: gate.metrics.cacheDiscountRatio,
				nextPricingCliffTokens: gate.metrics.nextPricingCliffTokens,
				netSavingsUsd: gate.metrics.netSavingsUsd,
				paybackTurns: Number.isFinite(gate.metrics.paybackTurns) ? gate.metrics.paybackTurns : null,
				compactionCacheReadTokens: replyUsage?.cacheRead ?? null,
				compactionCacheWriteTokens: replyUsage?.cacheWrite ?? null,
				compactionInputTokens: replyUsage?.input ?? null,
				compactionHitRate: usageHit?.hitRate ?? null,
			};

			await deps.recordCompactionResult?.(
				api.conversationId,
				{
					decision: completedRecord,
					completedCheckpoint: true,
					usedStrategy,
					modelKey: usedModelLabel,
					...(replyUsage === undefined ? {} : { usage: replyUsage }),
				},
				context,
			);
			// Reset steady-state turn counter so the first post-compaction re-anchor turn is treated as Turn 1.
			seenTurnCountByConv.set(String(api.conversationId), 0);

			return { summary };
		},
	});

	const afterResponseHook = hook(GenerationTask, {
		afterResponse: async (message, api) => {
			if (message.stopReason === "error" || message.stopReason === "aborted" || message.stopReason === "pending") {
				return;
			}
			const { totalPromptTokens, hitRate } = computeTurnCacheHitRate(message.usage);
			if (totalPromptTokens <= 0) return;

			const resolvedModel = api.models.getModel(message.provider, message.model);
			const cacheObservedOnTurn = message.usage.cacheRead > 0 || message.usage.cacheWrite > 0;
			const cacheApplicable =
				resolvedModel !== undefined
					? resolvePromptCacheTtlMs(resolvedModel, deps.getStreamCacheRetention?.() ?? "short", cacheObservedOnTurn) !==
						null
					: cacheObservedOnTurn;

			const convKey = String(api.conversationId);
			const nextTurn = (seenTurnCountByConv.get(convKey) ?? 0) + 1;
			seenTurnCountByConv.set(convKey, nextTurn);

			if (
				cacheApplicable &&
				nextTurn >= 2 &&
				totalPromptTokens >= KV_CACHE_MIN_ALERT_TOKENS &&
				hitRate < KV_CACHE_ALERT_THRESHOLD
			) {
				const modelLabel = `${message.provider}/${message.model}`;
				if (deps.warnOnLowCacheHitRate !== undefined) {
					deps.warnOnLowCacheHitRate({
						conversationId: api.conversationId,
						modelLabel,
						turnIndex: nextTurn,
						hitRate,
						totalPromptTokens,
						cacheReadTokens: message.usage.cacheRead,
						cacheWriteTokens: message.usage.cacheWrite,
						inputTokens: message.usage.input,
					});
				} else if (process.env.C1_CACHE_TELEMETRY_WARN !== "0" && process.env.NODE_ENV !== "production") {
					const prefix = deps.ownerLabel ? `[c1-cored:${deps.ownerLabel}]` : "[c1-cored]";
					process.stderr.write(
						`${prefix} KV cache hit-rate warning (conv=${convKey}, turn=${nextTurn}, model=${modelLabel}): ${(hitRate * 100).toFixed(1)}% < ${Math.round(KV_CACHE_ALERT_THRESHOLD * 100)}% (read=${message.usage.cacheRead}, write=${message.usage.cacheWrite}, input=${message.usage.input})\n`,
					);
				}
			}
		},
	});

	return defineExtension({
		name: "c1-compaction",
		hooks: [beforeCompactHook, afterResponseHook],
	});
}
