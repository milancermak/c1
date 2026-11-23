import { createHash } from "node:crypto";
import type { Context } from "@earendil-works/chord/context";
import type { JsonValue } from "@earendil-works/chord/json";
import {
	defineDoc,
	defineSignal,
	type Extension,
	type JsonObject,
	type RegistryReader,
	type RegistrySnapshot,
	ROOT_CONVERSATION_ID,
	type TaskId,
	type ToolExecutionApi,
	type ToolExecutionResult,
	type ToolPark,
	type ToolRegistration,
} from "@earendil-works/pi-durable";
import { lit, obj, str, union } from "@earendil-works/pi-schema";

export const ApprovalDecisionSignal = defineSignal({
	name: "c1.approval.decision",
	version: 1,
	schema: obj({
		decision: union([lit("approve"), lit("deny")]),
		scopeDigest: str(),
	}),
});

export type ApprovalGrantSource = "explicit" | "policy_rule";

export interface StoredApprovalEntry extends JsonObject {
	callId: string;
	taskId: string;
	rawTaskId: number;
	toolName: string;
	args: Record<string, JsonValue>;
	scopeDigest: string;
	epoch: number;
	status: "pending" | "approved" | "denied";
	grantSource: ApprovalGrantSource;
	allowSensitive: boolean;
}

export interface ApprovalsState extends JsonObject {
	items: Record<string, StoredApprovalEntry>;
}

export interface DraftState extends JsonObject {
	text: string;
	updatedAtMs: number;
}

export interface StoredJobRecord extends JsonObject {
	callId: string;
	idempotencyKey: string;
	jobId: string;
	executorId: string;
	executorGeneration: string;
	startedAtEpoch: number;
	cursor: number;
	state: "running" | "exited" | "lost_on_executor_restart";
	exitCode: number | null;
	truncated: boolean;
	approvedScopeDigest: string;
	accumulatedOutput: string;
}

export interface JobsState extends JsonObject {
	items: Record<string, StoredJobRecord>;
}

export const ApprovalsDoc = defineDoc<ApprovalsState>({
	kind: "c1.approvals",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export const C1DraftDoc = defineDoc<DraftState>({
	kind: "c1.draft",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ text: "", updatedAtMs: 0 }),
	checkpointWhen: () => false,
});

export const C1JobsDoc = defineDoc<JobsState>({
	kind: "c1.jobs",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

function canonicalizeJson(value: unknown): unknown {
	if (Array.isArray(value)) {
		return value.map(canonicalizeJson);
	}
	if (value !== null && typeof value === "object") {
		const sorted: Record<string, unknown> = {};
		for (const key of Object.keys(value as Record<string, unknown>).sort()) {
			const v = (value as Record<string, unknown>)[key];
			if (v !== undefined) sorted[key] = canonicalizeJson(v);
		}
		return sorted;
	}
	return value;
}

export function computeScopeDigest(params: {
	readonly projectId: string;
	readonly epoch: number;
	readonly executorId: string;
	readonly executorGeneration: string;
	readonly workspaceRoot: string;
	readonly taskId: string;
	readonly callId: string;
	readonly toolName: string;
	readonly args: unknown;
}): string {
	const canonical = JSON.stringify(
		canonicalizeJson({
			v: "c1.approval/1",
			projectId: params.projectId,
			epoch: params.epoch,
			executorId: params.executorId,
			executorGeneration: params.executorGeneration,
			workspaceRoot: params.workspaceRoot,
			taskId: params.taskId,
			callId: params.callId,
			toolName: params.toolName,
			args: params.args,
		}),
	);
	return createHash("sha256").update(canonical, "utf8").digest("hex");
}

export interface SecurityPolicyContext {
	readonly projectId: string;
	getEpoch(): number;
	getExecutorIdentity(): Promise<{
		readonly executorId: string;
		readonly executorGeneration: string;
		readonly workspaceRoot: string;
	}>;
}

/**
 * Tools exempt from approval prompts:
 * - `codemode` is a pure QuickJS sandbox whose nested calls still pass through this gateway.
 * - `c1_memory_search` is a strictly read-only FTS5 query scoped to this project's SQLite DB.
 * - `c1_ask_questions` parks directly on explicit operator input (no external side effects).
 * - `c1_operator_context` is a strictly read-only lookup of operator local time & communication prefs.
 * - `c1_classify` is a stateless, toolless, read-only schema-validated classifier helper (grants zero authority).
 * Every mutating, cross-project (`c1_inspect_project`), external, administrative, or hot-installed
 * module tool is ALWAYS gated below extensions.
 */
const APPROVAL_EXEMPT_TOOLS = new Set([
	"codemode",
	"c1_memory_search",
	"c1_ask_questions",
	"c1_operator_context",
	"c1_classify",
]);

/**
 * Tier-1 read-only workspace tools (`fs_read`, `fs_list`, `fs_search`) execute via signed capability
 * tickets inside `c1-execd`'s `openat` + `O_NOFOLLOW` containment boundary without parking the
 * operator, EXCEPT when targeting sensitive paths (`.env*`, `*.pem`, `*.key`, `*secret*`,
 * `*credentials*`, `.ssh`, private keys), which always park for explicit operator approval.
 */
const TIER1_READONLY_WORKSPACE_TOOLS = new Set(["fs_read", "fs_list", "fs_search"]);

const SECRET_CONFIG_EXTENSIONS: readonly string[] = [
	".json",
	".yaml",
	".yml",
	".toml",
	".ini",
	".conf",
	".txt",
	".xml",
	".properties",
];

/**
 * Built-in C1 secret/credential segment floor denylist — mirrors `crates/c1-execd/src/security.rs`
 * and `crates/c1-execd/src/sandbox.rs`.
 */
export function isSensitiveSegment(rawSeg: string): boolean {
	const seg = rawSeg.trim().toLowerCase();
	if (seg.length === 0 || seg === ".") return false;
	if (seg === ".env" || seg.startsWith(".env.") || seg === ".envrc" || seg.endsWith(".env")) {
		return true;
	}
	if (seg.endsWith(".pem") || seg.endsWith(".key") || seg.endsWith(".p12") || seg.endsWith(".pfx")) {
		return true;
	}
	if (seg === ".npmrc" || seg === ".netrc" || seg === ".pypirc") {
		return true;
	}
	if (seg === ".ssh" || seg === ".secrets" || seg.startsWith("id_rsa") || seg.startsWith("id_ed25519")) {
		return true;
	}
	if (seg === "credentials" || seg === "secrets") {
		return true;
	}
	if (
		(seg.includes("credentials") || seg.includes("secret")) &&
		SECRET_CONFIG_EXTENSIONS.some((ext) => seg.endsWith(ext))
	) {
		return true;
	}
	return false;
}

/**
 * Normalizes a requested path strictly relative to `workspaceRoot` (when provided)
 * so workspace ancestor directory names never cause false positives.
 * Returns `null` when an absolute path escapes `workspaceRoot` or contains `..` traversal.
 */
export function normalizeWorkspaceRelativeSegments(
	requested: string,
	workspaceRoot?: string,
): readonly string[] | null {
	let target = requested.replaceAll("\\", "/");
	if (target.startsWith("/")) {
		if (!workspaceRoot) {
			return null;
		}
		const normRoot = workspaceRoot.replaceAll("\\", "/").replace(/\/+$/, "");
		if (target === normRoot) {
			target = "";
		} else if (target.startsWith(`${normRoot}/`)) {
			target = target.slice(normRoot.length + 1);
		} else {
			return null;
		}
	}
	const segments: string[] = [];
	for (const part of target.split("/")) {
		if (part.length === 0 || part === ".") continue;
		if (part === "..") return null;
		segments.push(part);
	}
	return segments;
}

export function isSensitiveWorkspacePath(requested: string, workspaceRoot?: string): boolean {
	const segments = normalizeWorkspaceRelativeSegments(requested, workspaceRoot);
	if (segments !== null) {
		return segments.some(isSensitiveSegment);
	}
	// Fallback for uncontained/traversal paths when caller checks raw relative strings:
	return requested.split(/[/\\]/).some(isSensitiveSegment);
}

export function isSensitiveFilePattern(pattern: string): boolean {
	for (const rawSeg of pattern.split(/[/\\]/)) {
		const seg = rawSeg.trim().toLowerCase();
		if (seg.length === 0 || seg === "." || seg === "*") continue;
		if (isSensitiveSegment(seg)) return true;
		if (seg === ".env*" || seg.startsWith(".env*") || seg === ".env?") return true;
	}
	return false;
}

function requiresSensitivePathApproval(toolName: string, args: unknown, workspaceRoot?: string): boolean {
	if (!TIER1_READONLY_WORKSPACE_TOOLS.has(toolName)) return true;
	if (args === null || typeof args !== "object") return false;
	const rec = args as Record<string, unknown>;
	if (typeof rec.path === "string" && isSensitiveWorkspacePath(rec.path, workspaceRoot)) {
		return true;
	}
	if (typeof rec.filePattern === "string" && isSensitiveFilePattern(rec.filePattern)) {
		return true;
	}
	return false;
}

/** Administrative C1 tools permitted strictly on the root conversation (Architecture §7 Layer 1). */
const ROOT_ONLY_TOOLS = new Set(["c1_module_upsert"]);

function wrapToolWithGateway<Tool extends ToolRegistration>(tool: Tool, policy: SecurityPolicyContext): Tool {
	if (APPROVAL_EXEMPT_TOOLS.has(tool.name)) {
		return tool;
	}
	const originalExecute = tool.execute.bind(tool);
	const wrappedExecute = async (
		args: unknown,
		api: ToolExecutionApi,
		context: Context,
	): Promise<ToolExecutionResult | ToolPark> => {
		if (TIER1_READONLY_WORKSPACE_TOOLS.has(tool.name) && !requiresSensitivePathApproval(tool.name, args)) {
			return originalExecute(args, api, context);
		}
		if (ROOT_ONLY_TOOLS.has(tool.name) && api.conversationId !== ROOT_CONVERSATION_ID) {
			return {
				isError: true,
				diagnostics: [
					{
						severity: "error",
						code: "root_only_tool",
						message: `C1 administrative tool ${tool.name} is permitted only on the root conversation`,
					},
				],
			};
		}
		// If this call already started a detached job in an earlier epoch before a live move,
		// allow re-attaching without re-prompting for approval.
		const existingJobs = await api.snapshot(C1JobsDoc, api.conversationId, context);
		const tracked = existingJobs?.items[api.callId];
		if (tracked !== undefined && tracked.approvedScopeDigest.length > 0) {
			return originalExecute(args, api, context);
		}

		const epoch = policy.getEpoch();
		const execId = await policy.getExecutorIdentity();
		const scopeDigest = computeScopeDigest({
			projectId: policy.projectId,
			epoch,
			executorId: execId.executorId,
			executorGeneration: execId.executorGeneration,
			workspaceRoot: execId.workspaceRoot,
			taskId: String(api.taskId),
			callId: api.callId,
			toolName: tool.name,
			args,
		});

		// Check if a durable signal was already delivered for this exact scopeDigest.
		const signalState = await api.readSignal(ApprovalDecisionSignal, scopeDigest, context);
		if (signalState !== undefined && "value" in signalState) {
			if (signalState.value.scopeDigest !== scopeDigest) {
				return {
					isError: true,
					diagnostics: [
						{
							severity: "error",
							code: "approval_mismatch",
							message: `Approval signal digest mismatch for ${tool.name} (${api.callId})`,
						},
					],
				};
			}
			if (signalState.value.decision === "deny") {
				return {
					isError: true,
					diagnostics: [
						{
							severity: "error",
							code: "approval_denied",
							message: `Operator denied tool call ${tool.name} (${api.callId})`,
						},
					],
				};
			}
			return originalExecute(args, api, context);
		}

		// Record pending approval and durably park the tool task on `ApprovalDecisionSignal`
		// using pi-durable 1.6.0 ToolPark (zero held JS promises while waiting for the operator).
		const status = await api.commit(async (tx) => {
			const doc = await tx.doc(ApprovalsDoc, api.conversationId);
			const existing = doc.items[api.callId];
			if (existing !== undefined && existing.scopeDigest === scopeDigest && existing.epoch === epoch) {
				return existing.status;
			}
			doc.items[api.callId] = {
				callId: api.callId,
				taskId: String(api.taskId),
				rawTaskId: Number(api.taskId),
				toolName: tool.name,
				args: (args ?? {}) as Record<string, JsonValue>,
				scopeDigest,
				epoch,
				status: "pending",
				grantSource: "explicit",
				allowSensitive: requiresSensitivePathApproval(tool.name, args),
			};
			return "pending" as const;
		}, context);

		if (status === "pending") {
			return {
				sleep: {
					checkpoint: {
						stage: "awaiting_approval",
						scopeDigest,
						epoch,
					},
					signals: [ApprovalDecisionSignal.key(scopeDigest)],
				},
			};
		}

		if (status === "denied") {
			return {
				isError: true,
				diagnostics: [
					{
						severity: "error",
						code: "approval_denied",
						message: `Operator denied tool call ${tool.name} (${api.callId})`,
					},
				],
			};
		}

		return originalExecute(args, api, context);
	};

	return {
		...tool,
		execute: wrappedExecute,
	};
}

export function asTaskId(raw: number): TaskId {
	return raw as TaskId;
}

const CANONICAL_BUILTIN_EXTENSION_ORDER: readonly string[] = ["codemode", "c1.exec", "c1-os", "c1-compaction"];

function compareCodeUnits(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalExtensionRank(name: string): number {
	const idx = CANONICAL_BUILTIN_EXTENSION_ORDER.indexOf(name);
	if (idx !== -1) return idx;
	if (name.startsWith("c1-mod:")) return 2_000;
	return 1_000;
}

function compareExtensionsCanonically<Tool extends ToolRegistration>(a: Extension<Tool>, b: Extension<Tool>): number {
	const rankDiff = canonicalExtensionRank(a.name) - canonicalExtensionRank(b.name);
	if (rankDiff !== 0) return rankDiff;
	return compareCodeUnits(a.name, b.name);
}

function wrapExtension<Tool extends ToolRegistration>(
	extension: Extension<Tool>,
	policy: SecurityPolicyContext,
): Extension<Tool> {
	const sortedTools =
		extension.tools && extension.tools.length > 0
			? [...extension.tools]
					.sort((a, b) => compareCodeUnits(a.name, b.name))
					.map((tool) => wrapToolWithGateway(tool, policy))
			: extension.tools;
	const sortedSections =
		extension.sections && extension.sections.length > 1
			? [...extension.sections].sort((a, b) => compareCodeUnits(a.key, b.key))
			: extension.sections;
	if (sortedTools === extension.tools && sortedSections === extension.sections) return extension;
	return {
		...extension,
		...(sortedTools === undefined ? {} : { tools: sortedTools }),
		...(sortedSections === undefined ? {} : { sections: sortedSections }),
	};
}

/**
 * Mandatory Core-enforced RegistryReader wrapper.
 * Wraps EVERY side-effecting tool in every returned extension so no conversation's
 * `AgentDoc.extensions` configuration can ever omit or bypass C1 approval gating, and
 * enforces canonical lexicographical extension/section/tool ordering so provider KV
 * prefix caches stay byte-identical across hot-reloads, restarts, and Core moves.
 */
export function createC1SecurityGate<Tool extends ToolRegistration>(
	inner: RegistryReader<Tool>,
	policy: SecurityPolicyContext,
): RegistryReader<Tool> {
	return {
		snapshot(): RegistrySnapshot<Tool> {
			const base = inner.snapshot();
			const cache = new Map<string, Extension<Tool>>();
			const getWrapped = (ext: Extension<Tool>): Extension<Tool> => {
				const hit = cache.get(ext.name);
				if (hit !== undefined) return hit;
				const wrapped = wrapExtension(ext, policy);
				cache.set(ext.name, wrapped);
				return wrapped;
			};
			const orderedInstalled = (): readonly Extension<Tool>[] =>
				[...base.installed()].sort(compareExtensionsCanonically).map(getWrapped);
			return {
				installed: orderedInstalled,
				extension: (name: string) => {
					const found = base.extension(name);
					return found === undefined ? undefined : getWrapped(found);
				},
				tools: () =>
					orderedInstalled().flatMap((extension) => (extension.tools ?? []).map((tool) => ({ extension, tool }))),
				sections: () =>
					orderedInstalled().flatMap((extension) =>
						(extension.sections ?? []).map((section) => ({ extension, section })),
					),
				tasks: () => base.tasks(),
				task: (name: string) => base.task(name),
			};
		},
		subscribe(listener: () => void): () => void {
			return inner.subscribe(listener);
		},
	};
}
