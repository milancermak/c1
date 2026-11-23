export type ModelFamily = "anthropic" | "openai" | "google" | "deepseek" | "zai" | "default";

export type CompactionPromptId =
	| "claude-opus-5.5"
	| "gpt-6.2-astra"
	| "gemini-4-argon"
	| "deepseek-v4.1-flash"
	| "glm-5.3";

export interface CompactionPromptSpec {
	readonly id: CompactionPromptId;
	readonly family: ModelFamily;
	readonly template: string;
}

export const LEGACY_CHECKPOINT_HEADER = "[C1 HARNESS CHECKPOINT — DO NOT CONTINUE THE TASK OR CALL ANY TOOLS]";

const CLAUDE_OPUS_5_5_PROMPT = [
	"[C1 HARNESS CHECKPOINT — STOP. TEXT-ONLY RESPONSE. ZERO TOOL CALLS.]",
	"",
	"Pause the task now. Tools are still attached only for caching. Calling any tool, continuing the work, or answering earlier questions is an error, even if the previous turn asked for an action. Your only job is to write a compact working-memory checkpoint so you can resume cleanly after older turns are removed.",
	"",
	"Rules:",
	"- C1 Core separately preserves verbatim operator messages, modified file paths, the latest `<line>:<hash>` file anchors, and command exit codes. Do not reproduce file contents, diffs, line hashes, or logs.",
	"- If an earlier checkpoint appears near the start of the conversation, carry forward every item that is still active.",
	"- Be terse and specific. Cite exact file paths and symbol names, never line numbers. State facts, not narrative.",
	"- Output only Markdown. No preamble, no closing remarks, no XML tags.",
	"",
	"Format: Begin with a bold **Risk check** line followed by 2–3 bullets. Each bullet names a detail from this conversation that would cause rework if forgotten. Every one of those details must also appear in a section below. Then write these six headings exactly as shown, in this order. Write `- (none)` under any empty section.",
	"",
	"## Goal & Current Phase",
	"The active objective and the current step.",
	"",
	"## Operator Decisions, Preferences & Constraints",
	"Stated rules, scope limits, trade-offs, and preferences. Include the *why* when the operator gave it.",
	"",
	"## Architectural Decisions & Confirmed Facts",
	"Verified findings and settled design choices.",
	"",
	"## Progress",
	"- Done: verified completed work.",
	"- In Progress: partial changes or unverified edits.",
	"- Pending: concrete next steps, in order.",
	"",
	"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
	"Rejected approaches, false assumptions, and gotchas.",
	"",
	"## Open Questions & Blockers",
	"Unresolved ambiguities, pending approvals, and unverified risks.",
].join("\n");

const GPT_6_2_ASTRA_PROMPT = [
	"[C1 CHECKPOINT — STOP EXECUTION NOW]",
	"",
	"Make ZERO tool calls. Do not run, inspect, edit, continue the task, or answer earlier questions. Use only the conversation already in context. Your sole output is a compact working-memory checkpoint for resumption.",
	"",
	"Fold forward every still-active item from any earlier checkpoint near the start. C1 Core separately preserves verbatim operator messages, modified file paths, latest `<line>:<hash>` file anchors, and command exit codes. Do not reproduce raw file contents, full diffs, line hashes, or long logs.",
	"",
	"Output only Markdown. Start with 2–3 brief, unheaded bullets identifying the conversation-specific details most likely to cause rework if forgotten. Capture each again in its appropriate section. Then use exactly these six headings in order. Omit nothing still active; write `- (none)` for an empty section.",
	"",
	"## Goal & Current Phase",
	"State the objective and current stopping point.",
	"",
	"## Operator Decisions, Preferences & Constraints",
	"Record scope, trade-offs, and requirements; include why when given.",
	"",
	"## Architectural Decisions & Confirmed Facts",
	"Record settled choices and verified findings. Cite exact file paths and symbol names, not line numbers.",
	"",
	"## Progress",
	"- Done: verified completions.",
	"- In Progress: partial or unverified work.",
	"- Pending: concrete next steps in order.",
	"",
	"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
	"Record rejected approaches, why they failed, and known pitfalls.",
	"",
	"## Open Questions & Blockers",
	"Record unresolved questions, needed approvals, and unverified risks.",
].join("\n");

const GEMINI_4_ARGON_PROMPT = [
	"*** SYSTEM INTERRUPT: C1 HARNESS CHECKPOINT — HALT ALL TOOL CALLS ***",
	"",
	"STOP TASK EXECUTION IMMEDIATELY. Even though tools remain attached to this request, you MUST NOT call any tools, run commands, edit files, or answer earlier questions.",
	"",
	"Your ONLY task in this turn is to output a compact, high-fidelity working-memory checkpoint in plain Markdown so you can resume seamlessly after older turns are compacted.",
	"",
	"### Compaction Rules",
	"1. **Zero Tool Calls**: Respond with Markdown text only.",
	"2. **No Raw Dumps**: Do NOT repeat raw file contents, full diffs, `<line>:<hash>` anchors, or long logs. C1 Core separately preserves verbatim operator messages, modified file paths, latest `<line>:<hash>` file anchors, and command exit codes.",
	"3. **Fold Forward**: If an earlier checkpoint exists near the start of the conversation, merge forward all still-active items so nothing unresolved is lost.",
	"4. **Completeness**: Omit nothing still active. If any section has no items, write `- (none)`.",
	"",
	"### Required Output Format",
	"Output ONLY the following Markdown structure (no conversational preamble, no postscript):",
	"",
	"First, write 2–3 bullets identifying the highest-risk details in this specific session that would cause rework if forgotten, and ensure every one is captured in the sections below.",
	"",
	"## Goal & Current Phase",
	"- Active objective and exact current execution phase.",
	"",
	"## Operator Decisions, Preferences & Constraints",
	"- Explicit rules, trade-offs, scope limits, and preferences stated by the operator (include the *why* when given).",
	"",
	"## Architectural Decisions & Confirmed Facts",
	"- Verified findings from code/docs/tests and settled design choices (cite exact file paths and symbol names, never line numbers).",
	"",
	"## Progress",
	"- **Done**: Verified completed work.",
	"- **In Progress**: Partially completed changes or unverified edits.",
	"- **Pending**: Concrete next steps in priority order.",
	"",
	"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
	"- Rejected approaches, falsified assumptions, and subtle gotchas encountered.",
	"",
	"## Open Questions & Blockers",
	"- Unresolved ambiguities, pending operator approvals, or unverified risks.",
].join("\n");

const DEEPSEEK_V4_1_FLASH_PROMPT = [
	"[STOP — CHECKPOINT ONLY. DO NOT CONTINUE THE TASK]",
	"",
	"Immediately pause. Make ZERO tool calls (including read-only), do not continue the task, and do not answer earlier questions. Your entire reply is a self-contained working-memory checkpoint for resuming after compaction. No preface, closing, questions, XML tags, or wrappers.",
	"",
	"Do not repeat raw file contents, full diffs, line hashes, or long logs. C1 Core separately preserves verbatim operator messages, modified file paths, latest `<line>:<hash>` file anchors, and command exit codes.",
	"",
	"Fold forward any still-active items from an earlier checkpoint near the start of the conversation so nothing unresolved is lost.",
	"",
	"Before the six sections, output 2–3 bullets (no heading) naming this conversation’s highest-risk details—things that would cause rework if forgotten. Ensure every one is captured below. Then write the checkpoint using ONLY these six Markdown sections, with exact headings and no other headings; use `- (none)` if empty and omit nothing still active:",
	"",
	"## Goal & Current Phase",
	"- Active objective and current state.",
	"",
	"## Operator Decisions, Preferences & Constraints",
	"- Explicit rules, scope limits, trade-offs, and preferences; include the *why* when given.",
	"",
	"## Architectural Decisions & Confirmed Facts",
	"- Settled design choices and verified findings; cite exact file paths and symbol names, not line numbers.",
	"",
	"## Progress",
	"- Done: verified completed work.",
	"- In Progress: partial or unverified edits.",
	"- Pending: ordered next steps.",
	"",
	"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
	"- Rejected approaches, failing assumptions, and gotchas.",
	"",
	"## Open Questions & Blockers",
	"- Unresolved ambiguities, pending approvals, or unverified risks.",
].join("\n");

const GLM_5_3_PROMPT = [
	"[C1 HARNESS CHECKPOINT — PAUSE NOW. DO NOT CALL ANY TOOLS. DO NOT CONTINUE THE TASK.]",
	"",
	"This is a harness control message, not task content. Your only job this turn is to write a concise, high-fidelity working-memory checkpoint so this work can resume cleanly after older turns are compacted. Do not answer earlier questions.",
	"",
	"Do not paste raw file contents, diffs, line hashes, or long logs — C1 Core separately preserves verbatim operator messages, modified file paths, latest `<line>:<hash>` anchors, and command exit codes.",
	"",
	"If an earlier checkpoint appears near the start of this conversation, fold every still-active item forward.",
	"",
	"First, before any heading, write 2–3 bullets naming the highest-risk details of THIS conversation that would cause rework if forgotten; each one must be captured in a section below.",
	"",
	"Section rules: include the why behind each operator decision; cite exact file paths and symbol names, never line numbers; under Progress list Done / In Progress / Pending in that order; write `- (none)` for an empty section; omit nothing still active.",
	"",
	"Then output ONLY Markdown: the risk bullets, then exactly these six headings in order, and nothing else:",
	"",
	"## Goal & Current Phase",
	"## Operator Decisions, Preferences & Constraints",
	"## Architectural Decisions & Confirmed Facts",
	"## Progress",
	"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
	"## Open Questions & Blockers",
].join("\n");

export const COMPACTION_PROMPTS: Readonly<Record<CompactionPromptId, string>> = {
	"claude-opus-5.5": CLAUDE_OPUS_5_5_PROMPT,
	"gpt-6.2-astra": GPT_6_2_ASTRA_PROMPT,
	"gemini-4-argon": GEMINI_4_ARGON_PROMPT,
	"deepseek-v4.1-flash": DEEPSEEK_V4_1_FLASH_PROMPT,
	"glm-5.3": GLM_5_3_PROMPT,
};

export const COMPACTION_PROMPT_SPECS: Readonly<Record<ModelFamily, CompactionPromptSpec>> = {
	anthropic: {
		id: "claude-opus-5.5",
		family: "anthropic",
		template: CLAUDE_OPUS_5_5_PROMPT,
	},
	openai: {
		id: "gpt-6.2-astra",
		family: "openai",
		template: GPT_6_2_ASTRA_PROMPT,
	},
	google: {
		id: "gemini-4-argon",
		family: "google",
		template: GEMINI_4_ARGON_PROMPT,
	},
	deepseek: {
		id: "deepseek-v4.1-flash",
		family: "deepseek",
		template: DEEPSEEK_V4_1_FLASH_PROMPT,
	},
	zai: {
		id: "glm-5.3",
		family: "zai",
		template: GLM_5_3_PROMPT,
	},
	default: {
		id: "gemini-4-argon",
		family: "default",
		template: GEMINI_4_ARGON_PROMPT,
	},
};

export const COMPACTION_PROMPT_HEADERS: readonly string[] = [
	...Object.values(COMPACTION_PROMPTS).map((template) => template.split("\n", 1)[0] ?? ""),
	LEGACY_CHECKPOINT_HEADER,
];

const COMPACTION_PROMPT_TEMPLATES: readonly string[] = Object.values(COMPACTION_PROMPTS);

export function resolveCompactionPromptSpec(family: ModelFamily): CompactionPromptSpec {
	return Object.hasOwn(COMPACTION_PROMPT_SPECS, family)
		? COMPACTION_PROMPT_SPECS[family]
		: COMPACTION_PROMPT_SPECS.default;
}

export function isCompactionPromptHeader(text: string): boolean {
	const trimmed = text.trimStart();
	return COMPACTION_PROMPT_HEADERS.some((header) => trimmed.startsWith(header));
}

function matchesFullCompactionPrompt(text: string): boolean {
	const trimmed = text.trimStart();
	for (const template of COMPACTION_PROMPT_TEMPLATES) {
		if (trimmed === template || trimmed.startsWith(`${template}\n\nAdditional operator focus:`)) {
			return true;
		}
	}
	return false;
}

export function isCompactionPromptText(text: string): boolean {
	const normalized = text.replaceAll("\r\n", "\n").trimStart();
	if (isCompactionPromptHeader(normalized)) return true;
	if (!normalized.startsWith("<conversation>\n")) return false;
	const marker = "\n</conversation>\n\n";
	let idx = normalized.lastIndexOf(marker);
	if (idx === -1) return false;
	if (isCompactionPromptHeader(normalized.slice(idx + marker.length))) return true;

	// If operator focus instructions themselves contain `\n</conversation>\n\n`, scan earlier
	// boundaries and accept only an exact calibrated prompt template (never arbitrary quoted headers).
	while (idx > 0) {
		idx = normalized.lastIndexOf(marker, idx - 1);
		if (idx === -1) return false;
		if (matchesFullCompactionPrompt(normalized.slice(idx + marker.length))) {
			return true;
		}
	}
	return false;
}
