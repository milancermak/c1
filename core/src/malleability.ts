import { randomUUID } from "node:crypto";
import type { Models } from "@earendil-works/pi-ai";
import {
	type ConversationId,
	defineDoc,
	defineExtension,
	defineSignal,
	defineTask,
	defineTool,
	type Extension,
	GenerationTask,
	hook,
	hookTask,
	type JsonObject,
	type Registry,
	ROOT_CONVERSATION_ID,
	section,
	type ToolPark,
	type ToolRegistration,
	type YieldDecision,
} from "@earendil-works/pi-durable";
import { arr, bool, num, obj, opt, str } from "@earendil-works/pi-schema";
import type { ExecClient } from "./exec-client.js";
import type { ProjectMemoryStore } from "./memory.js";
import { extractMessageText } from "./models.js";
import type {
	ChatSummaryView,
	CouncilEntryView,
	CouncilParticipantView,
	CouncilView,
	ModelSelection,
	OperatorPreferenceView,
	PendingQuestionView,
	ProjectModuleHookSpec,
	ProjectModuleToolSpec,
	ProjectModuleView,
	ScheduleView,
	TimelineEventView,
	VerificationView,
} from "./proto/types.js";
import { execJobOutputSchema, runDetachedExecJob } from "./remote-job.js";

const MAX_TIMELINE_EVENTS = 200;
const SAFE_MODULE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,47}$/;
const SAFE_TOOL_NAME_RE = /^[a-z][a-z0-9_]{1,47}$/;
const RESERVED_MODULE_TOOL_NAMES = new Set([
	"codemode",
	"exec_job",
	"fs_read",
	"fs_write",
	"fs_edit",
	"fs_list",
	"fs_search",
]);

export function isSafeModuleId(id: string): boolean {
	return SAFE_MODULE_ID_RE.test(id) && !id.includes("..");
}

export function isSafeToolName(name: string): boolean {
	return SAFE_TOOL_NAME_RE.test(name) && !RESERVED_MODULE_TOOL_NAMES.has(name) && !name.startsWith("c1_");
}

export function parseConversationId(raw: string | null | undefined): ConversationId {
	if (!raw || raw.trim().length === 0) return ROOT_CONVERSATION_ID;
	const n = Number(raw.trim());
	if (!Number.isInteger(n) || n < 0) return ROOT_CONVERSATION_ID;
	return n as ConversationId;
}

// ---------- Durable Project Documents (inside project.sqlite) ----------

export interface StoredChatMeta extends JsonObject {
	chatId: string;
	title: string;
	parentChatId: string | null;
	forkedAtEntryId: string | null;
	quote: string | null;
	mergedAtMs: number | null;
	createdAtMs: number;
}

export interface ChatsDocState extends JsonObject {
	items: Record<string, StoredChatMeta>;
}

export interface StoredModuleTool extends JsonObject {
	name: string;
	description: string;
	kind: "exec_template" | "memory_query" | "timeline_append";
	commandTemplate: string | null;
	memoryKind: string | null;
	eventKind: string | null;
}

export interface StoredModuleHook extends JsonObject {
	trigger: "afterRun" | "onYield";
	action: "record_timeline" | "verify_answer";
	eventKind: string | null;
	continueOnConcerns: boolean;
}

export interface StoredModuleSpec extends JsonObject {
	moduleId: string;
	name: string;
	version: number;
	enabled: boolean;
	promptSection: string | null;
	tools: StoredModuleTool[];
	hooks: StoredModuleHook[];
	updatedAtMs: number;
}

export interface ModulesDocState extends JsonObject {
	items: Record<string, StoredModuleSpec>;
}

export interface StoredTimelineEvent extends JsonObject {
	eventId: string;
	kind: string;
	source: string;
	title: string;
	detail: string | null;
	chatId: string | null;
	entryId: string | null;
	createdAtMs: number;
}

export interface TimelineDocState extends JsonObject {
	events: StoredTimelineEvent[];
}

export interface StoredSchedule extends JsonObject {
	scheduleId: string;
	title: string;
	taskId: string;
	action: "timeline_event" | "submit_prompt";
	payload: string;
	conversationId: string | null;
	nextRunAtMs: number;
	intervalMs: number | null;
	runCount: number;
	maxRuns: number | null;
	status: "active" | "completed" | "cancelled";
	lastRunAtMs: number | null;
	createdAtMs: number;
}

export interface SchedulesDocState extends JsonObject {
	items: Record<string, StoredSchedule>;
}

export interface StoredVerification extends JsonObject {
	verificationId: string;
	targetConversationId: string;
	targetEntryId: string | null;
	goal: string;
	verdict: "pass" | "concerns" | "incomplete";
	findings: string;
	modelLabel: string;
	trigger: "manual" | "on_yield";
	createdAtMs: number;
}

export interface VerificationsDocState extends JsonObject {
	items: Record<string, StoredVerification>;
}

export interface StoredCouncilParticipant extends JsonObject {
	id: string;
	role: string;
	modelLabel: string;
	provider: string | null;
	modelId: string | null;
}

export interface StoredCouncilEntry extends JsonObject {
	round: number;
	participantId: string;
	role: string;
	modelLabel: string;
	content: string;
	createdAtMs: number;
}

export interface StoredCouncil extends JsonObject {
	councilId: string;
	topic: string;
	status: "running" | "completed" | "failed";
	maxRounds: number;
	participants: StoredCouncilParticipant[];
	board: StoredCouncilEntry[];
	synthesis: string | null;
	createdAtMs: number;
	completedAtMs: number | null;
}

export interface CouncilsDocState extends JsonObject {
	items: Record<string, StoredCouncil>;
}

export interface ExecutorConfigDocState extends JsonObject {
	mode: "default" | "custom";
	hostId: string | null;
	endpoint: string | null;
	executorId: string | null;
	workspaceRoot: string | null;
	updatedAtMs: number;
}

export const C1ExecutorDoc = defineDoc<ExecutorConfigDocState>({
	kind: "c1.executor",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({
		mode: "default",
		hostId: null,
		endpoint: null,
		executorId: null,
		workspaceRoot: null,
		updatedAtMs: 0,
	}),
	checkpointWhen: () => false,
});

export const C1ChatsDoc = defineDoc<ChatsDocState>({
	kind: "c1.chats",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export const C1ModulesDoc = defineDoc<ModulesDocState>({
	kind: "c1.modules",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export const C1TimelineDoc = defineDoc<TimelineDocState>({
	kind: "c1.timeline",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ events: [] }),
	checkpointWhen: () => false,
});

export const C1SchedulesDoc = defineDoc<SchedulesDocState>({
	kind: "c1.schedules",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export const C1VerificationsDoc = defineDoc<VerificationsDocState>({
	kind: "c1.verifications",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export const QuestionAnswerSignal = defineSignal({
	name: "c1.question.answer",
	version: 1,
	schema: obj({
		questionId: str(),
		answer: str(),
	}),
});

export interface StoredQuestion extends JsonObject {
	questionId: string;
	callId: string;
	taskId: string;
	rawTaskId: number;
	prompt: string;
	options: string[];
	allowFreeText: boolean;
	status: "pending" | "answered";
	answer: string | null;
	createdAtMs: number;
}

export interface QuestionsDocState extends JsonObject {
	items: Record<string, StoredQuestion>;
}

export const C1QuestionsDoc = defineDoc<QuestionsDocState>({
	kind: "c1.questions",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export const C1CouncilsDoc = defineDoc<CouncilsDocState>({
	kind: "c1.councils",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export function pushTimelineEvent(doc: TimelineDocState, event: StoredTimelineEvent): void {
	doc.events.push(event);
	if (doc.events.length > MAX_TIMELINE_EVENTS) {
		doc.events.splice(0, doc.events.length - MAX_TIMELINE_EVENTS);
	}
}

export function questionToView(q: StoredQuestion): PendingQuestionView {
	return {
		questionId: q.questionId,
		callId: q.callId,
		taskId: q.taskId,
		prompt: q.prompt,
		options: q.options,
		allowFreeText: q.allowFreeText,
		status: q.status,
		...(q.answer === null ? {} : { answer: q.answer }),
		createdAtMs: q.createdAtMs,
	};
}

export function moduleToView(spec: StoredModuleSpec): ProjectModuleView {
	return {
		moduleId: spec.moduleId,
		name: spec.name,
		version: spec.version,
		enabled: spec.enabled,
		...(spec.promptSection === null ? {} : { promptSection: spec.promptSection }),
		tools: spec.tools.map((t) => ({
			name: t.name,
			description: t.description,
			kind: t.kind,
			...(t.commandTemplate === null ? {} : { commandTemplate: t.commandTemplate }),
			...(t.memoryKind === null ? {} : { memoryKind: t.memoryKind }),
			...(t.eventKind === null ? {} : { eventKind: t.eventKind }),
		})),
		hooks: spec.hooks.map((h) => ({
			trigger: h.trigger,
			action: h.action,
			...(h.eventKind === null ? {} : { eventKind: h.eventKind }),
			continueOnConcerns: h.continueOnConcerns,
		})),
		updatedAtMs: spec.updatedAtMs,
	};
}

export function chatToView(meta: StoredChatMeta): ChatSummaryView {
	return {
		chatId: meta.chatId,
		title: meta.title,
		...(meta.parentChatId === null ? {} : { parentChatId: meta.parentChatId }),
		...(meta.forkedAtEntryId === null ? {} : { forkedAtEntryId: meta.forkedAtEntryId }),
		...(meta.quote === null ? {} : { quote: meta.quote }),
		...(meta.mergedAtMs === null ? {} : { mergedAtMs: meta.mergedAtMs }),
		createdAtMs: meta.createdAtMs,
	};
}

export function timelineToView(event: StoredTimelineEvent): TimelineEventView {
	return {
		eventId: event.eventId,
		kind: event.kind,
		source: event.source,
		title: event.title,
		...(event.detail === null ? {} : { detail: event.detail }),
		...(event.chatId === null ? {} : { chatId: event.chatId }),
		...(event.entryId === null ? {} : { entryId: event.entryId }),
		createdAtMs: event.createdAtMs,
	};
}

export function scheduleToView(s: StoredSchedule): ScheduleView {
	return {
		scheduleId: s.scheduleId,
		title: s.title,
		taskId: s.taskId,
		action: s.action,
		payload: s.payload,
		...(s.conversationId === null ? {} : { conversationId: s.conversationId }),
		nextRunAtMs: s.nextRunAtMs,
		...(s.intervalMs === null ? {} : { intervalMs: s.intervalMs }),
		runCount: s.runCount,
		...(s.maxRuns === null ? {} : { maxRuns: s.maxRuns }),
		status: s.status,
		...(s.lastRunAtMs === null ? {} : { lastRunAtMs: s.lastRunAtMs }),
		createdAtMs: s.createdAtMs,
	};
}

export function verificationToView(v: StoredVerification): VerificationView {
	return {
		verificationId: v.verificationId,
		targetConversationId: v.targetConversationId,
		...(v.targetEntryId === null ? {} : { targetEntryId: v.targetEntryId }),
		goal: v.goal,
		verdict: v.verdict,
		findings: v.findings,
		modelLabel: v.modelLabel,
		trigger: v.trigger,
		createdAtMs: v.createdAtMs,
	};
}

export function councilToView(c: StoredCouncil): CouncilView {
	const participants: CouncilParticipantView[] = c.participants.map((p) => ({
		id: p.id,
		role: p.role,
		modelLabel: p.modelLabel,
	}));
	const board: CouncilEntryView[] = c.board.map((e) => ({
		round: e.round,
		participantId: e.participantId,
		role: e.role,
		modelLabel: e.modelLabel,
		content: e.content,
		createdAtMs: e.createdAtMs,
	}));
	return {
		councilId: c.councilId,
		topic: c.topic,
		status: c.status,
		maxRounds: c.maxRounds,
		participants,
		board,
		...(c.synthesis === null ? {} : { synthesis: c.synthesis }),
		createdAtMs: c.createdAtMs,
		...(c.completedAtMs === null ? {} : { completedAtMs: c.completedAtMs }),
	};
}

// ---------- Durable Tasks (Timeline Hook, Schedules, Verifier, Council) ----------

export interface TimelineRecordInput extends JsonObject {
	eventKind: string;
	source: string;
	title: string;
	detail: string | null;
	chatId: string | null;
	entryId: string | null;
}

export const C1TimelineRecordTask = defineTask<TimelineRecordInput, { phase: "write" }, { eventId: string }>({
	name: "c1.timeline.record",
	version: 1,
	initial: () => ({ phase: "write" }),
	phases: {
		write: async (task, runtime, context) => {
			const eventId = `evt-${randomUUID().slice(0, 8)}`;
			const now = runtime.now();
			await runtime.commit(async (tx) => {
				const doc = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
				pushTimelineEvent(doc, {
					eventId,
					kind: task.input.eventKind,
					source: task.input.source,
					title: task.input.title,
					detail: task.input.detail,
					chatId: task.input.chatId,
					entryId: task.input.entryId,
					createdAtMs: now,
				});
				return { status: "terminal", outcome: { status: "completed", result: { eventId } } };
			}, context);
		},
	},
	abort: async (_task, runtime, context) => {
		await runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted", reason: "aborted" } }), context);
	},
});

export interface ScheduleTaskInput extends JsonObject {
	scheduleId: string;
	title: string;
	runAtMs: number;
	intervalMs: number | null;
	maxRuns: number | null;
	action: "timeline_event" | "submit_prompt";
	payload: string;
	conversationId: string | null;
}

type ScheduleTaskCheckpoint =
	| { phase: "arm"; nextRunAtMs: number; runCount: number }
	| { phase: "fire"; nextRunAtMs: number; runCount: number };

export const C1ScheduleRunnerTask = defineTask<ScheduleTaskInput, ScheduleTaskCheckpoint, { runCount: number }>({
	name: "c1.schedule.runner",
	version: 1,
	initial: (input) => ({
		phase: "arm",
		nextRunAtMs: input.runAtMs,
		runCount: 0,
	}),
	phases: {
		arm: async (task, runtime, context) => {
			const schedDoc = await runtime.snapshot(C1SchedulesDoc, ROOT_CONVERSATION_ID, context);
			const current = schedDoc?.items[task.input.scheduleId];
			if (current === undefined || current.status !== "active") {
				await runtime.commit(
					() => ({
						status: "terminal",
						outcome: { status: "completed", result: { runCount: task.state.checkpoint.runCount } },
					}),
					context,
				);
				return;
			}
			const now = runtime.now();
			const targetMs = task.state.checkpoint.nextRunAtMs;
			if (targetMs > now) {
				await runtime.sleepUntil(
					targetMs,
					{ phase: "fire", nextRunAtMs: targetMs, runCount: task.state.checkpoint.runCount },
					context,
				);
				return;
			}
			await runtime.commit(
				() => ({
					status: "running",
					checkpoint: { phase: "fire", nextRunAtMs: targetMs, runCount: task.state.checkpoint.runCount },
				}),
				context,
			);
		},
		fire: async (task, runtime, context) => {
			const schedDoc = await runtime.snapshot(C1SchedulesDoc, ROOT_CONVERSATION_ID, context);
			const current = schedDoc?.items[task.input.scheduleId];
			if (current === undefined || current.status !== "active") {
				await runtime.commit(
					() => ({
						status: "terminal",
						outcome: { status: "completed", result: { runCount: task.state.checkpoint.runCount } },
					}),
					context,
				);
				return;
			}

			const firedAt = runtime.now();
			const nextCount = task.state.checkpoint.runCount + 1;
			const maxRuns = task.input.maxRuns ?? (task.input.intervalMs !== null ? 10 : 1);
			const shouldRepeat = task.input.intervalMs !== null && task.input.intervalMs > 0 && nextCount < maxRuns;
			const nextRunAtMs = shouldRepeat ? firedAt + (task.input.intervalMs ?? 0) : firedAt;

			if (task.input.action === "submit_prompt") {
				const targetConvId = parseConversationId(task.input.conversationId);
				const conv = await runtime.conversation(targetConvId, context);
				if (conv !== undefined) {
					await conv.submit(
						{
							type: "input",
							requestId: `sched:${task.input.scheduleId}:${nextCount}`,
							content: task.input.payload,
							whenBusy: "followUp",
						},
						context,
					);
				}
			}

			const eventId = `evt-${randomUUID().slice(0, 8)}`;
			await runtime.commit(async (tx) => {
				const doc = await tx.doc(C1SchedulesDoc, ROOT_CONVERSATION_ID);
				const entry = doc.items[task.input.scheduleId];
				if (entry !== undefined) {
					entry.runCount = nextCount;
					entry.lastRunAtMs = firedAt;
					entry.nextRunAtMs = nextRunAtMs;
					if (!shouldRepeat) {
						entry.status = "completed";
					}
				}
				const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
				pushTimelineEvent(timeline, {
					eventId,
					kind: "schedule",
					source: `schedule:${task.input.scheduleId}`,
					title: task.input.title,
					detail:
						task.input.action === "submit_prompt"
							? `Submitted scheduled prompt (run #${nextCount})`
							: `${task.input.payload} (run #${nextCount})`,
					chatId: task.input.conversationId,
					entryId: null,
					createdAtMs: firedAt,
				});
				if (shouldRepeat) {
					return {
						status: "sleeping",
						until: nextRunAtMs,
						checkpoint: { phase: "fire", nextRunAtMs, runCount: nextCount },
					};
				}
				return {
					status: "terminal",
					outcome: { status: "completed", result: { runCount: nextCount } },
				};
			}, context);
		},
	},
	abort: async (task, runtime, context) => {
		await runtime.commit(async (tx) => {
			const doc = await tx.doc(C1SchedulesDoc, ROOT_CONVERSATION_ID);
			const entry = doc.items[task.input.scheduleId];
			if (entry !== undefined && entry.status === "active") {
				entry.status = "cancelled";
			}
			return { status: "terminal", outcome: { status: "aborted", reason: "cancelled" } };
		}, context);
	},
});

export interface VerifyAnswerInput extends JsonObject {
	verificationId: string;
	targetConversationId: string;
	targetEntryId: string | null;
	goal: string;
	answerText: string | null;
	provider: string | null;
	modelId: string | null;
	trigger: "manual" | "on_yield";
	continueOnConcerns: boolean;
}

async function runReadOnlyModelText(
	models: Models,
	selection: ModelSelection | undefined,
	systemPrompt: string,
	userPrompt: string,
): Promise<{ readonly ok: boolean; readonly text: string; readonly modelLabel: string }> {
	const target =
		selection !== undefined
			? models.getModel(selection.provider, selection.modelId)
			: (models.getModels()[0] ?? undefined);
	if (target === undefined) {
		return { ok: false, text: "No model registered for read-only evaluation", modelLabel: "none" };
	}
	const modelLabel = `${target.provider}/${target.id}`;
	if (target.provider === "c1-faux") {
		return { ok: true, text: "", modelLabel };
	}
	const auth = await models.getAuth(target.provider);
	if (auth === undefined) {
		return {
			ok: false,
			text: `No host-local credentials configured for ${target.provider}`,
			modelLabel,
		};
	}
	const reply = await models.completeSimple(target, {
		systemPrompt,
		messages: [{ role: "user", content: userPrompt, timestamp: Date.now() }],
	});
	return { ok: true, text: extractMessageText(reply), modelLabel };
}

export const C1VerifyAnswerTask = defineTask<
	VerifyAnswerInput,
	{ phase: "verify" },
	YieldDecision & { verificationId: string; verdict: "pass" | "concerns" | "incomplete" }
>({
	name: "c1.verify.answer",
	version: 1,
	initial: () => ({ phase: "verify" }),
	phases: {
		verify: async (task, runtime, context) => {
			const targetConvId = parseConversationId(task.input.targetConversationId);
			let evidenceText = task.input.answerText ?? "";
			if (!evidenceText) {
				const ctx = await runtime.context(targetConvId, context);
				evidenceText = ctx.messages
					.slice(-6)
					.map((m) => `[${m.role}] ${extractMessageText(m)}`)
					.join("\n");
			}

			const selection =
				task.input.provider !== null && task.input.modelId !== null
					? { provider: task.input.provider, modelId: task.input.modelId }
					: undefined;

			let verdict: "pass" | "concerns" | "incomplete" = "pass";
			let findings = "";
			let modelLabel = selection ? `${selection.provider}/${selection.modelId}` : "c1-faux/faux-1";

			const evaluated = await runReadOnlyModelText(
				runtime.models,
				selection,
				"You are an independent, strictly read-only C1 verifier. Inspect the evidence against the goal. Never grant execution authority. Reply starting with 'VERDICT: PASS', 'VERDICT: CONCERNS', or 'VERDICT: INCOMPLETE' followed by concise evidence-backed findings.",
				`Goal: ${task.input.goal}\n\nEvidence:\n${evidenceText.slice(0, 6000)}`,
			);
			modelLabel = evaluated.modelLabel;

			if (modelLabel.startsWith("c1-faux/")) {
				if (evidenceText.trim().length === 0) {
					verdict = "incomplete";
					findings = "No transcript evidence found to verify against the stated goal.";
				} else if (evidenceText.includes("UNVERIFIED_CLAIM") || evidenceText.includes("TODO_FAIL")) {
					verdict = "concerns";
					findings = "Independent read-only check flagged unverified or incomplete claim marker in output.";
				} else {
					verdict = "pass";
					findings = `Independent read-only check verified ${evidenceText.length} chars of evidence against goal "${task.input.goal}" with zero tool execution.`;
				}
			} else if (!evaluated.ok) {
				verdict = "incomplete";
				findings = evaluated.text;
			} else {
				const upper = evaluated.text.trim().toUpperCase();
				if (upper.startsWith("VERDICT: CONCERNS")) verdict = "concerns";
				else if (upper.startsWith("VERDICT: INCOMPLETE")) verdict = "incomplete";
				else verdict = "pass";
				findings = evaluated.text.trim();
			}

			const now = runtime.now();
			const eventId = `evt-${randomUUID().slice(0, 8)}`;
			const shouldContinue =
				task.input.trigger === "on_yield" && task.input.continueOnConcerns && verdict === "concerns";

			await runtime.commit(async (tx) => {
				const verDoc = await tx.doc(C1VerificationsDoc, ROOT_CONVERSATION_ID);
				verDoc.items[task.input.verificationId] = {
					verificationId: task.input.verificationId,
					targetConversationId: task.input.targetConversationId,
					targetEntryId: task.input.targetEntryId,
					goal: task.input.goal,
					verdict,
					findings,
					modelLabel,
					trigger: task.input.trigger,
					createdAtMs: now,
				};
				const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
				pushTimelineEvent(timeline, {
					eventId,
					kind: "verification",
					source: `verifier:${modelLabel}`,
					title: `Verifier ${verdict.toUpperCase()}: ${task.input.goal.slice(0, 60)}`,
					detail: findings.slice(0, 240),
					chatId: task.input.targetConversationId,
					entryId: task.input.targetEntryId,
					createdAtMs: now,
				});
				return {
					status: "terminal",
					outcome: {
						status: "completed",
						result: {
							verificationId: task.input.verificationId,
							verdict,
							...(shouldContinue
								? {
										continue: `Independent read-only verifier reported concerns: ${findings}. Please address these concerns with evidence.`,
									}
								: {}),
						},
					},
				};
			}, context);
		},
	},
	abort: async (_task, runtime, context) => {
		await runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted", reason: "aborted" } }), context);
	},
});

export interface CouncilTaskInput extends JsonObject {
	councilId: string;
	topic: string;
	maxRounds: number;
	participants: StoredCouncilParticipant[];
}

type CouncilTaskCheckpoint = { phase: "round"; round: number; participantIdx: number } | { phase: "synthesize" };

export const C1CouncilRunnerTask = defineTask<
	CouncilTaskInput,
	CouncilTaskCheckpoint,
	{ councilId: string; synthesis: string }
>({
	name: "c1.council.runner",
	version: 1,
	initial: () => ({ phase: "round", round: 1, participantIdx: 0 }),
	phases: {
		round: async (task, runtime, context) => {
			const { round, participantIdx } = task.state.checkpoint;
			const participant = task.input.participants[participantIdx];
			if (participant === undefined) {
				await runtime.commit(() => ({ status: "running", checkpoint: { phase: "synthesize" } }), context);
				return;
			}
			const councilsDoc = await runtime.snapshot(C1CouncilsDoc, ROOT_CONVERSATION_ID, context);
			const boardSoFar = councilsDoc?.items[task.input.councilId]?.board ?? [];
			const priorNotes = boardSoFar
				.map((e) => `Round ${e.round} [${e.role} (${e.modelLabel})]: ${e.content}`)
				.join("\n");

			const selection =
				participant.provider !== null && participant.modelId !== null
					? { provider: participant.provider, modelId: participant.modelId }
					: undefined;
			const evaluated = await runReadOnlyModelText(
				runtime.models,
				selection,
				`You are participating in a C1 Model Council as "${participant.role}". Offer a concise, evidence-grounded proposal or critique. You have no tool execution authority.`,
				`Topic: ${task.input.topic}\nRound ${round} of ${task.input.maxRounds}\n\nPrior board:\n${priorNotes || "(first contribution)"}`,
			);

			let content: string;
			if (evaluated.modelLabel.startsWith("c1-faux/")) {
				content =
					round === 1
						? `[${participant.role}] Proposal for "${task.input.topic}": isolate risk boundaries and verify state transitions explicitly.`
						: `[${participant.role}] Round ${round} refinement after ${boardSoFar.length} board notes: align on verifiable acceptance checks without expanding authority.`;
			} else if (!evaluated.ok) {
				content = `[${participant.role}] Unavailable (${evaluated.text})`;
			} else {
				content = evaluated.text.trim();
			}

			const nextIdx = participantIdx + 1;
			const nextCheckpoint: CouncilTaskCheckpoint =
				nextIdx < task.input.participants.length
					? { phase: "round", round, participantIdx: nextIdx }
					: round < task.input.maxRounds
						? { phase: "round", round: round + 1, participantIdx: 0 }
						: { phase: "synthesize" };

			const now = runtime.now();
			await runtime.commit(async (tx) => {
				const doc = await tx.doc(C1CouncilsDoc, ROOT_CONVERSATION_ID);
				const rec = doc.items[task.input.councilId];
				if (rec !== undefined) {
					rec.board.push({
						round,
						participantId: participant.id,
						role: participant.role,
						modelLabel: evaluated.modelLabel,
						content,
						createdAtMs: now,
					});
				}
				return { status: "running", checkpoint: nextCheckpoint };
			}, context);
		},
		synthesize: async (task, runtime, context) => {
			const councilsDoc = await runtime.snapshot(C1CouncilsDoc, ROOT_CONVERSATION_ID, context);
			const board = councilsDoc?.items[task.input.councilId]?.board ?? [];
			const summaryLines = board.map((e) => `- R${e.round} ${e.role}: ${e.content.slice(0, 180)}`);
			const synthesis = `Council synthesis for "${task.input.topic}" (${board.length} contributions across ${task.input.maxRounds} round(s), advisory only — grants no execution approval):\n${summaryLines.join("\n")}`;

			const now = runtime.now();
			const eventId = `evt-${randomUUID().slice(0, 8)}`;
			await runtime.commit(async (tx) => {
				const doc = await tx.doc(C1CouncilsDoc, ROOT_CONVERSATION_ID);
				const rec = doc.items[task.input.councilId];
				if (rec !== undefined) {
					rec.status = "completed";
					rec.synthesis = synthesis;
					rec.completedAtMs = now;
				}
				const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
				pushTimelineEvent(timeline, {
					eventId,
					kind: "council",
					source: `council:${task.input.councilId}`,
					title: `Council completed: ${task.input.topic.slice(0, 60)}`,
					detail: `${board.length} board entries across ${task.input.maxRounds} round(s)`,
					chatId: null,
					entryId: null,
					createdAtMs: now,
				});
				return {
					status: "terminal",
					outcome: { status: "completed", result: { councilId: task.input.councilId, synthesis } },
				};
			}, context);
		},
	},
	abort: async (task, runtime, context) => {
		await runtime.commit(async (tx) => {
			const doc = await tx.doc(C1CouncilsDoc, ROOT_CONVERSATION_ID);
			const rec = doc.items[task.input.councilId];
			if (rec !== undefined && rec.status === "running") {
				rec.status = "failed";
				rec.completedAtMs = runtime.now();
			}
			return { status: "terminal", outcome: { status: "aborted", reason: "aborted" } };
		}, context);
	},
});

// ---------- Dynamic Project Module Compilation (Zero eval(), Below C1SecurityGate) ----------

function shellSingleQuote(value: string): string {
	return `'${value.replaceAll("'", "'\\''")}'`;
}

function renderExecTemplate(template: string, inputArg: string): string {
	const quoted = shellSingleQuote(inputArg);
	if (template.includes("{{input}}")) {
		return template.replaceAll("{{input}}", quoted);
	}
	return inputArg.length > 0 ? `${template} ${quoted}` : template;
}

export async function explainPassageWithModel(options: {
	readonly models: Models;
	readonly selection?: ModelSelection;
	readonly passage: string;
	readonly preferences: readonly OperatorPreferenceView[];
	readonly localTimeIso?: string;
	readonly timezone?: string;
}): Promise<{ readonly explanation: string; readonly modelLabel: string }> {
	const prefHints = options.preferences
		.filter((p) => p.category === "communication")
		.map((p) => `- ${p.label}: ${p.value}`)
		.join("\n");
	const timeHint = options.localTimeIso
		? `Operator local time: ${options.localTimeIso}${options.timezone ? ` (${options.timezone})` : ""}`
		: "";
	const evaluated = await runReadOnlyModelText(
		options.models,
		options.selection,
		[
			"You are C1's read-only explanation helper. Explain the selected passage in clear, plain language with a concrete example where useful while keeping full technical accuracy. You have zero tool execution authority.",
			prefHints.length > 0 ? `Operator communication preferences:\n${prefHints}` : "",
		]
			.filter((s) => s.length > 0)
			.join("\n\n"),
		[timeHint, `Explain this passage clearly:\n\n${options.passage}`].filter((s) => s.length > 0).join("\n\n"),
	);
	if (evaluated.modelLabel.startsWith("c1-faux/")) {
		const snippet = options.passage.trim().slice(0, 140);
		return {
			modelLabel: evaluated.modelLabel,
			explanation: `Plain-language explanation: "${snippet}" describes how this piece behaves and why it matters. Concrete example: treat each step as a small, verifiable boundary so nothing happens silently.`,
		};
	}
	if (!evaluated.ok) {
		return {
			modelLabel: evaluated.modelLabel,
			explanation: evaluated.text,
		};
	}
	return {
		modelLabel: evaluated.modelLabel,
		explanation: evaluated.text.trim(),
	};
}

export interface ModuleRuntimeDeps {
	readonly projectId: string;
	readonly memory: ProjectMemoryStore;
	readonly models: Models;
	readonly getExecClient: () => ExecClient;
	readonly getEpoch: () => number;
	readonly isCoreClosing?: () => boolean;
	readonly onModulesChanged: () => Promise<void>;
	readonly inspectProject: (projectId: string, query?: string) => Promise<string>;
	readonly getOperatorContext: () => {
		readonly localTimeIso?: string;
		readonly timezone?: string;
		readonly preferences: readonly OperatorPreferenceView[];
	};
}

function compileModuleTool(moduleId: string, spec: StoredModuleTool, deps: ModuleRuntimeDeps): ToolRegistration {
	if (spec.kind === "memory_query") {
		return defineTool({
			name: spec.name,
			description: spec.description,
			parameters: obj({ query: str({ description: "Search query" }) }),
			replay: "safe",
			execute: async (args) => {
				const hits = deps.memory.search(args.query, {
					...(spec.memoryKind === null ? {} : { kind: spec.memoryKind }),
					limit: 10,
				});
				const text =
					hits.length === 0
						? "No matching project memory entries."
						: hits.map((h) => `[${h.kind}] ${h.title}: ${h.body}`).join("\n");
				return { output: [{ type: "text", text }] };
			},
		});
	}

	if (spec.kind === "timeline_append") {
		return defineTool({
			name: spec.name,
			description: spec.description,
			parameters: obj({
				title: str({ description: "Event title" }),
				detail: opt(str({ description: "Event detail" })),
			}),
			replay: "unsafe",
			execute: async (args, api, context) => {
				const eventId = `evt-${randomUUID().slice(0, 8)}`;
				const now = api.now();
				await api.commit(async (tx) => {
					const doc = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(doc, {
						eventId,
						kind: spec.eventKind ?? "module",
						source: `module:${moduleId}`,
						title: args.title,
						detail: args.detail ?? null,
						chatId: String(api.conversationId),
						entryId: null,
						createdAtMs: now,
					});
				}, context);
				return { output: [{ type: "text", text: `Recorded timeline event ${eventId}: ${args.title}` }] };
			},
		});
	}

	// `exec_template`: runs safely through c1-execd (signed ticket + workspace containment)
	// with full C1JobsDoc durability + honest uncertainty + exitCode error semantics,
	// AND is ALWAYS wrapped by C1SecurityGate for operator approval.
	const template = spec.commandTemplate ?? "echo module_ok";
	return defineTool({
		name: spec.name,
		description: spec.description,
		parameters: obj({ input: opt(str({ description: "Optional input parameter (shell-escaped)" })) }),
		structuredOutputSchema: execJobOutputSchema,
		callers: ["model", "tools"],
		replay: "safe",
		execute: async (args, api, context) => {
			const command = renderExecTemplate(template, args.input ?? "");
			return runDetachedExecJob(
				{
					projectId: deps.projectId,
					getExecClient: deps.getExecClient,
					getEpoch: deps.getEpoch,
					isCoreClosing: () => deps.isCoreClosing?.() ?? false,
				},
				{
					command,
					idempotencyPrefix: `mod:${moduleId}`,
					trimOutput: true,
				},
				api,
				context,
			);
		},
	});
}

export function moduleExtensionName(moduleId: string): string {
	return `c1-mod:${moduleId}`;
}

export function compileProjectModuleExtension(spec: StoredModuleSpec, deps: ModuleRuntimeDeps): Extension {
	const sections =
		spec.promptSection !== null && spec.promptSection.trim().length > 0
			? [section(`c1_module_${spec.moduleId.replaceAll(/[^a-zA-Z0-9_]/g, "_")}`, () => spec.promptSection ?? undefined)]
			: [];

	const tools = [...spec.tools]
		.filter((t) => isSafeToolName(t.name))
		.sort((a, b) => a.name.localeCompare(b.name))
		.map((t) => compileModuleTool(spec.moduleId, t, deps));

	const hooks = spec.hooks.map((h) => {
		if (h.trigger === "afterRun" && h.action === "record_timeline") {
			return hook(GenerationTask, {
				afterRun: (run, api) => ({
					tasks: [
						hookTask(C1TimelineRecordTask, {
							eventKind: h.eventKind ?? "run_completed",
							source: `module:${spec.moduleId}`,
							title: `${spec.name}: run ${run.reason}`,
							detail: `answer=${String(run.answer)}`,
							chatId: String(api.conversationId),
							entryId: String(run.answer),
						}),
					],
				}),
			});
		}
		return hook(GenerationTask, {
			onYield: async (answer, api, context) => {
				const alreadyChecked = await api.memo<boolean>(`c1.verify.${spec.moduleId}`, context);
				if (alreadyChecked === true) {
					return undefined;
				}
				await api.memo<boolean>(`c1.verify.${spec.moduleId}`, true, context);
				return {
					tasks: [
						hookTask(C1VerifyAnswerTask, {
							verificationId: `ver-${randomUUID().slice(0, 8)}`,
							targetConversationId: String(api.conversationId),
							targetEntryId: null,
							goal: `Automatic ${spec.name} verification`,
							answerText: extractMessageText(answer),
							provider: null,
							modelId: null,
							trigger: "on_yield",
							continueOnConcerns: h.continueOnConcerns,
						}),
					],
				};
			},
		});
	});

	return defineExtension({
		name: moduleExtensionName(spec.moduleId),
		...(sections.length === 0 ? {} : { sections }),
		...(tools.length === 0 ? {} : { tools }),
		...(hooks.length === 0 ? {} : { hooks }),
	});
}

/**
 * Deterministic, version-matched C1 operating guide injected once into the
 * system prompt. Strictly free of ticking clocks or volatile state so provider
 * prompt caching stays warm across turns and Core relocations.
 */
export const C1_OPERATING_GUIDE = [
	"You are running inside C1 (Client · Core · Executor), a local-first durable AI OS.",
	"- Execution & safety: Workspace & shell tools (`fs_read`, `fs_edit`, `fs_write`, `fs_list`, `fs_search`, `exec_job`, `codemode`, module tools) execute in detached `c1-execd` and are gated below extensions by C1's mandatory approval boundary. Never claim an unverified side effect succeeded.",
	"- ACI workspace tools: Prefer `fs_list`, `fs_search` (`<path>:<line>:<2-char-hash>| <text>`), `fs_read` (`<line>:<2-char-hash>| <content>` with pagination), `fs_edit` (hashline range replacement with optimistic concurrency check or `oldText`/`newText` fuzzy fallback), and `fs_write` (atomic sibling temp + rename) over raw shell `cat`/`sed`/`grep`. Compose multi-step reads and edits in `codemode` when appropriate.",
	"- Project memory: Use `c1_memory_search` (read-only) to recall project facts, decisions, and glossary terms stored in SQLite FTS5; use `c1_memory_write` (approval-gated) to persist durable knowledge.",
	"- Clarifying questions: Use `c1_ask_questions` when a structured operator choice is needed; it parks durably across restarts and Core moves.",
	"- Cross-project visibility: Use `c1_inspect_project` (read-only, approval-gated) to inspect another project's status without acquiring write authority.",
	"- Operator context: Use `c1_operator_context` (read-only) when local time or learned communication preferences are relevant.",
	"- Project malleability: Root chats can propose live project modules via `c1_module_upsert` (approval-gated).",
].join("\n");

export function createC1OsExtension(deps: ModuleRuntimeDeps): Extension {
	const operatingGuideSection = section("c1_operating_guide", () => C1_OPERATING_GUIDE);

	const askQuestionsTool = defineTool({
		name: "c1_ask_questions",
		description:
			"Ask the operator a structured clarifying question with optional quick-pick choices. Parks durably across restarts and Core relocations until answered.",
		parameters: obj({
			prompt: str({ description: "Clear question for the operator" }),
			options: opt(arr(str({ description: "Suggested quick-pick answer option" }))),
			allowFreeText: opt(bool({ description: "Whether the operator may type a custom answer (default true)" })),
		}),
		replay: "safe",
		execute: async (args, api, context) => {
			const questionId = `q:${api.callId}`;
			const existingSignal = await api.readSignal(QuestionAnswerSignal, questionId, context);
			if (existingSignal !== undefined && "value" in existingSignal) {
				await api.commit(async (tx) => {
					const doc = await tx.doc(C1QuestionsDoc, api.conversationId);
					const rec = doc.items[questionId];
					if (rec !== undefined) {
						rec.status = "answered";
						rec.answer = existingSignal.value.answer;
					}
				}, context);
				return {
					output: [{ type: "text", text: `Operator answered "${args.prompt}": ${existingSignal.value.answer}` }],
				};
			}

			const now = api.now();
			const optionsList = (args.options ?? [])
				.map((o) => o.trim())
				.filter((o) => o.length > 0)
				.slice(0, 8);
			const allowFreeText = args.allowFreeText !== false;
			await api.commit(async (tx) => {
				const doc = await tx.doc(C1QuestionsDoc, api.conversationId);
				const prev = doc.items[questionId];
				if (prev !== undefined && prev.status === "answered") {
					return;
				}
				doc.items[questionId] = {
					questionId,
					callId: api.callId,
					taskId: String(api.taskId),
					rawTaskId: Number(api.taskId),
					prompt: args.prompt.trim(),
					options: optionsList,
					allowFreeText,
					status: "pending",
					answer: null,
					createdAtMs: prev?.createdAtMs ?? now,
				};
			}, context);

			const parked: ToolPark = {
				sleep: {
					checkpoint: {
						stage: "awaiting_question_answer",
						questionId,
					},
					signals: [QuestionAnswerSignal.key(questionId)],
				},
			};
			return parked;
		},
	});

	const inspectProjectTool = defineTool({
		name: "c1_inspect_project",
		description:
			"Read-only cross-project status and memory lookup (approval-gated). Never modifies the target project or exposes credentials.",
		parameters: obj({
			projectId: str({ description: "Target project ID from the Operator Directory" }),
			query: opt(str({ description: "Optional FTS5 memory search query on the target project" })),
		}),
		replay: "safe",
		execute: async (args) => {
			const summary = await deps.inspectProject(args.projectId.trim(), args.query?.trim());
			return { output: [{ type: "text", text: summary }] };
		},
	});

	const operatorContextTool = defineTool({
		name: "c1_operator_context",
		description: "Read-only lookup of the operator's latest local time/timezone and learned communication preferences.",
		parameters: obj({}),
		replay: "safe",
		execute: async () => {
			const ctx = deps.getOperatorContext();
			const lines: string[] = [];
			if (ctx.localTimeIso) {
				lines.push(`Local time: ${ctx.localTimeIso}${ctx.timezone ? ` (${ctx.timezone})` : ""}`);
			} else {
				lines.push("Local time: not reported on recent turn");
			}
			const commPrefs = ctx.preferences.filter((p) => p.category === "communication");
			if (commPrefs.length === 0) {
				lines.push("Learned communication preferences: none");
			} else {
				lines.push("Learned communication preferences:");
				for (const pref of commPrefs) {
					lines.push(`- [${pref.key}] ${pref.label}: ${pref.value}`);
				}
			}
			return { output: [{ type: "text", text: lines.join("\n") }] };
		},
	});

	const classifyTool = defineTool({
		name: "c1_classify",
		description:
			"Fast, stateless, read-only helper classifier (callable from model or Code Mode). Receives only explicit input text and allowed labels (no tools, credentials, or private chats) and returns a schema-validated label.",
		parameters: obj({
			text: str({ description: "Bounded input text to classify" }),
			labels: arr(str({ description: "Allowed output label" })),
			criteria: opt(str({ description: "Optional classification criteria" })),
		}),
		structuredOutputSchema: obj({
			label: str(),
			confidence: num(),
			rationale: str(),
		}),
		callers: ["model", "tools"],
		replay: "safe",
		execute: async (args) => {
			const labels = args.labels
				.map((l) => l.trim())
				.filter((l) => l.length > 0)
				.slice(0, 16);
			if (labels.length === 0) {
				return {
					isError: true,
					diagnostics: [{ severity: "error", code: "invalid_argument", message: "At least one label is required" }],
				};
			}
			const boundedText = args.text.trim().slice(0, 4000);
			const evaluated = await runReadOnlyModelText(
				deps.models,
				undefined,
				`You are a strict JSON classifier with zero tool authority. Respond ONLY with a single JSON object {"label":"<one of allowed labels>","confidence":0.0..1.0,"rationale":"<short reason>"}.`,
				`Allowed labels: ${JSON.stringify(labels)}\n${args.criteria ? `Criteria: ${args.criteria}\n` : ""}Input:\n${boundedText}`,
			);

			let chosen = labels[0] ?? "";
			let confidence = 0.5;
			let rationale = "Selected closest label.";

			if (evaluated.modelLabel.startsWith("c1-faux/") || !evaluated.ok) {
				const lowerText = boundedText.toLowerCase();
				let bestScore = -1;
				for (const candidate of labels) {
					const tokens = candidate
						.toLowerCase()
						.split(/[^a-z0-9]+/)
						.filter((t) => t.length >= 2);
					let score = lowerText.includes(candidate.toLowerCase()) ? 10 : 0;
					for (const tok of tokens) {
						if (lowerText.includes(tok)) score += 3;
					}
					if (score > bestScore) {
						bestScore = score;
						chosen = candidate;
					}
				}
				confidence = bestScore > 0 ? 0.92 : 0.55;
				rationale =
					bestScore > 0
						? `Matched "${chosen}" against bounded input text (stateless helper, zero tool authority).`
						: `Defaulted to "${chosen}" (no strong keyword match in bounded input).`;
			} else {
				try {
					const cleaned = evaluated.text
						.trim()
						.replace(/^```json\s*/i, "")
						.replace(/```$/, "")
						.trim();
					const parsed = JSON.parse(cleaned) as { label?: unknown; confidence?: unknown; rationale?: unknown };
					const rawLabel = typeof parsed.label === "string" ? parsed.label.trim() : "";
					const exact = labels.find((l) => l.toLowerCase() === rawLabel.toLowerCase());
					if (exact !== undefined) {
						chosen = exact;
						confidence =
							typeof parsed.confidence === "number" && Number.isFinite(parsed.confidence)
								? Math.max(0, Math.min(1, parsed.confidence))
								: 0.8;
						rationale =
							typeof parsed.rationale === "string" && parsed.rationale.trim() ? parsed.rationale.trim() : rationale;
					}
				} catch {
					// Fallback safely to validated label[0] if model produced non-JSON.
				}
			}

			return {
				output: [{ type: "text", text: `label=${chosen} (confidence=${confidence.toFixed(2)}): ${rationale}` }],
				structuredOutput: {
					label: chosen,
					confidence,
					rationale,
				},
			};
		},
	});

	const memorySearchTool = defineTool({
		name: "c1_memory_search",
		description: "Search this project's durable SQLite FTS5 memory graph (read-only).",
		parameters: obj({
			query: str({ description: "Full-text search query" }),
			kind: opt(str({ description: "Optional filter: fact, decision, glossary, note" })),
		}),
		replay: "safe",
		execute: async (args) => {
			const nodes = deps.memory.search(args.query, {
				...(args.kind === undefined ? {} : { kind: args.kind }),
				limit: 15,
			});
			const text =
				nodes.length === 0
					? "No project memory matches."
					: nodes.map((n) => `[${n.nodeId} | ${n.kind}] ${n.title}: ${n.body}`).join("\n");
			return { output: [{ type: "text", text }] };
		},
	});

	const memoryWriteTool = defineTool({
		name: "c1_memory_write",
		description: "Record a durable fact, decision, or glossary term in this project's SQLite FTS5 memory.",
		parameters: obj({
			kind: str({ description: "Node kind: fact, decision, glossary, or note" }),
			title: str({ description: "Concise title" }),
			body: str({ description: "Full durable details" }),
			tags: opt(arr(str())),
		}),
		replay: "unsafe",
		execute: async (args, api) => {
			const node = deps.memory.upsertNode({
				kind: args.kind,
				title: args.title,
				body: args.body,
				...(args.tags === undefined ? {} : { tags: args.tags }),
				sourceChatId: String(api.conversationId),
			});
			return { output: [{ type: "text", text: `Saved project memory ${node.nodeId} (${node.kind}): ${node.title}` }] };
		},
	});

	const moduleUpsertTool = defineTool({
		name: "c1_module_upsert",
		description: "Install or update a live project module (prompt section, tools, hooks) in this project.",
		parameters: obj({
			moduleId: str({ description: "Lowercase identifier, e.g. release-watcher" }),
			name: str({ description: "Human-readable module name" }),
			enabled: bool({ description: "Whether the module is enabled" }),
			promptSection: opt(str({ description: "Optional deterministic prompt guidance" })),
			recordTimelineAfterRun: opt(bool({ description: "Attach an afterRun timeline hook" })),
			verifyOnYield: opt(bool({ description: "Attach an onYield independent verifier hook" })),
			toolName: opt(str({ description: "Optional custom tool name" })),
			toolDescription: opt(str({ description: "Optional custom tool description" })),
			toolCommandTemplate: opt(str({ description: "Optional shell template for exec_template tool" })),
		}),
		replay: "unsafe",
		execute: async (args, api, context) => {
			if (!isSafeModuleId(args.moduleId)) {
				return {
					isError: true,
					diagnostics: [{ severity: "error", code: "invalid_module_id", message: `Invalid moduleId ${args.moduleId}` }],
				};
			}
			const tools: StoredModuleTool[] = [];
			if (args.toolName && args.toolCommandTemplate) {
				if (!isSafeToolName(args.toolName)) {
					return {
						isError: true,
						diagnostics: [
							{ severity: "error", code: "invalid_tool_name", message: `Invalid tool name ${args.toolName}` },
						],
					};
				}
				tools.push({
					name: args.toolName,
					description: args.toolDescription ?? `Module tool ${args.toolName}`,
					kind: "exec_template",
					commandTemplate: args.toolCommandTemplate,
					memoryKind: null,
					eventKind: null,
				});
			}
			const hooks: StoredModuleHook[] = [];
			if (args.recordTimelineAfterRun) {
				hooks.push({
					trigger: "afterRun",
					action: "record_timeline",
					eventKind: "run_completed",
					continueOnConcerns: false,
				});
			}
			if (args.verifyOnYield) {
				hooks.push({
					trigger: "onYield",
					action: "verify_answer",
					eventKind: null,
					continueOnConcerns: true,
				});
			}
			const now = api.now();
			let nextVersion = 1;
			await api.commit(async (tx) => {
				const doc = await tx.doc(C1ModulesDoc, ROOT_CONVERSATION_ID);
				const prev = doc.items[args.moduleId];
				nextVersion = (prev?.version ?? 0) + 1;
				doc.items[args.moduleId] = {
					moduleId: args.moduleId,
					name: args.name,
					version: nextVersion,
					enabled: args.enabled,
					promptSection: args.promptSection ?? null,
					tools,
					hooks,
					updatedAtMs: now,
				};
				const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
				pushTimelineEvent(timeline, {
					eventId: `evt-${randomUUID().slice(0, 8)}`,
					kind: "module",
					source: `module:${args.moduleId}`,
					title: `${prev ? "Updated" : "Installed"} module "${args.name}" v${nextVersion}`,
					detail: args.enabled ? "enabled (hot-loaded)" : "disabled",
					chatId: String(api.conversationId),
					entryId: null,
					createdAtMs: now,
				});
			}, context);
			await deps.onModulesChanged();
			return {
				output: [
					{ type: "text", text: `Module "${args.name}" (${args.moduleId}) v${nextVersion} hot-installed live.` },
				],
			};
		},
	});

	return defineExtension({
		name: "c1-os",
		sections: [operatingGuideSection],
		tools: [
			askQuestionsTool,
			classifyTool,
			inspectProjectTool,
			memorySearchTool,
			memoryWriteTool,
			moduleUpsertTool,
			operatorContextTool,
		],
		tasks: [C1TimelineRecordTask, C1ScheduleRunnerTask, C1VerifyAnswerTask, C1CouncilRunnerTask],
	});
}

/**
 * Reconciles `C1ModulesDoc` into the live `pi-durable` Registry via `install`/`uninstall`.
 * Active conversations keep running with zero Core restart; C1SecurityGate automatically
 * wraps every dynamically installed tool below extensions.
 */
export function syncModulesToRegistry(
	registry: Registry,
	modules: Readonly<Record<string, StoredModuleSpec>>,
	installedIds: Set<string>,
	deps: ModuleRuntimeDeps,
): void {
	const desiredEnabled = new Set<string>();
	const sortedSpecs = Object.values(modules).sort((a, b) =>
		a.moduleId < b.moduleId ? -1 : a.moduleId > b.moduleId ? 1 : 0,
	);
	for (const spec of sortedSpecs) {
		if (!spec.enabled) continue;
		desiredEnabled.add(spec.moduleId);
		const ext = compileProjectModuleExtension(spec, deps);
		registry.install(ext);
		installedIds.add(spec.moduleId);
	}
	for (const prevId of [...installedIds]) {
		if (!desiredEnabled.has(prevId)) {
			registry.uninstall({ name: moduleExtensionName(prevId) });
			installedIds.delete(prevId);
		}
	}
}

export function normalizeModuleTools(tools: readonly ProjectModuleToolSpec[] | undefined): StoredModuleTool[] {
	if (!tools) return [];
	const out: StoredModuleTool[] = [];
	for (const t of tools) {
		if (!isSafeToolName(t.name)) {
			throw new Error(`Invalid module tool name: ${t.name}`);
		}
		out.push({
			name: t.name,
			description: t.description.trim() || t.name,
			kind: t.kind,
			commandTemplate: t.commandTemplate ?? null,
			memoryKind: t.memoryKind ?? null,
			eventKind: t.eventKind ?? null,
		});
	}
	return out;
}

export function normalizeModuleHooks(hooks: readonly ProjectModuleHookSpec[] | undefined): StoredModuleHook[] {
	if (!hooks) return [];
	return hooks.map((h) => ({
		trigger: h.trigger,
		action: h.action,
		eventKind: h.eventKind ?? null,
		continueOnConcerns: h.continueOnConcerns === true,
	}));
}
