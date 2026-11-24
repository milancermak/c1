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
import { parseSandboxTier, type SandboxTier } from "./exec-client.js";
import type { PolicyRuleView } from "./proto/types.js";

export const ApprovalDecisionSignal = defineSignal({
	name: "c1.approval.decision",
	version: 1,
	schema: obj({
		decision: union([lit("approve"), lit("deny"), lit("rebind")]),
		scopeDigest: str(),
	}),
});

export type ApprovalTier = 1 | 2 | 3;
export type PolicyScopeKind = "workspace_write_files" | "exec_workspace_write" | "mcp_server_write";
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
	tier: ApprovalTier;
	sandbox: SandboxTier | null;
	allowSensitive: boolean;
	riskReason: string;
	canGrantEpoch: boolean;
	policyScopeKind: PolicyScopeKind | null;
	grantSource: ApprovalGrantSource;
	policyRuleId: string | null;
	executorId: string;
	executorGeneration: string;
	workspaceRoot: string;
	mcpServerId: string | null;
	mcpToolName: string | null;
	mcpConfigDigest: string | null;
	mcpCatalogDigest: string | null;
}

export interface ApprovalsState extends JsonObject {
	items: Record<string, StoredApprovalEntry>;
}

export interface StoredPolicyRule extends JsonObject {
	ruleId: string;
	projectId: string;
	epoch: number;
	executorId: string;
	executorGeneration: string;
	workspaceRoot: string;
	scopeKind: PolicyScopeKind;
	mcpServerId: string | null;
	mcpConfigDigest: string | null;
	mcpCatalogDigest: string | null;
	createdAtMs: number;
	revokedAtMs: number | null;
}

export interface PolicyRulesState extends JsonObject {
	items: Record<string, StoredPolicyRule>;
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

/**
 * Durable project-scoped Tier-2 epoch policy rules stored strictly on `ROOT_CONVERSATION_ID`.
 * NEVER injected into `PromptSection`s so provider KV prefix caching stays byte-identical.
 */
export const C1PolicyRulesDoc = defineDoc<PolicyRulesState>({
	kind: "c1.policy_rules",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export function policyRuleToView(rule: StoredPolicyRule): PolicyRuleView {
	return {
		ruleId: rule.ruleId,
		scopeKind: rule.scopeKind,
		epoch: rule.epoch,
		executorId: rule.executorId,
		executorGeneration: rule.executorGeneration,
		workspaceRoot: rule.workspaceRoot,
		...(rule.mcpServerId === null || rule.mcpServerId === undefined ? {} : { mcpServerId: rule.mcpServerId }),
		...(rule.mcpCatalogDigest === null || rule.mcpCatalogDigest === undefined
			? {}
			: { mcpCatalogDigest: rule.mcpCatalogDigest }),
		createdAtMs: rule.createdAtMs,
	};
}

export function policyRuleMatchesContext(
	rule: StoredPolicyRule,
	ctx: {
		readonly projectId: string;
		readonly epoch: number;
		readonly executorId: string;
		readonly executorGeneration: string;
		readonly workspaceRoot: string;
		readonly scopeKind: PolicyScopeKind;
		readonly mcpServerId?: string;
		readonly mcpConfigDigest?: string;
		readonly mcpCatalogDigest?: string;
	},
): boolean {
	if (
		rule.revokedAtMs !== null ||
		rule.projectId !== ctx.projectId ||
		rule.epoch !== ctx.epoch ||
		rule.executorId !== ctx.executorId ||
		rule.executorGeneration !== ctx.executorGeneration ||
		rule.workspaceRoot !== ctx.workspaceRoot ||
		rule.scopeKind !== ctx.scopeKind
	) {
		return false;
	}
	if (ctx.scopeKind === "mcp_server_write") {
		return (
			ctx.mcpServerId !== undefined &&
			ctx.mcpConfigDigest !== undefined &&
			ctx.mcpCatalogDigest !== undefined &&
			rule.mcpServerId === ctx.mcpServerId &&
			rule.mcpConfigDigest === ctx.mcpConfigDigest &&
			rule.mcpCatalogDigest === ctx.mcpCatalogDigest
		);
	}
	return true;
}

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
	readonly allowSensitive: boolean;
	readonly mcpServerId?: string;
	readonly mcpConfigDigest?: string;
	readonly mcpCatalogDigest?: string;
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
			allowSensitive: params.allowSensitive,
			...(params.mcpServerId === undefined ? {} : { mcpServerId: params.mcpServerId }),
			...(params.mcpConfigDigest === undefined ? {} : { mcpConfigDigest: params.mcpConfigDigest }),
			...(params.mcpCatalogDigest === undefined ? {} : { mcpCatalogDigest: params.mcpCatalogDigest }),
		}),
	);
	return createHash("sha256").update(canonical, "utf8").digest("hex");
}

export type McpGateResolution =
	| {
			readonly ok: false;
			readonly code: string;
			readonly message: string;
	  }
	| {
			readonly ok: true;
			readonly effectiveArgs: Record<string, JsonValue>;
			readonly classification: ToolCallClassification;
			readonly executorIdentity: {
				readonly executorId: string;
				readonly executorGeneration: string;
				readonly workspaceRoot: string;
			};
			readonly mcpServerId: string;
			readonly mcpToolName: string;
			readonly mcpConfigDigest: string;
			readonly mcpCatalogDigest: string;
	  };

export interface SecurityPolicyContext {
	readonly projectId: string;
	getEpoch(): number;
	getExecutorIdentity(): Promise<{
		readonly executorId: string;
		readonly executorGeneration: string;
		readonly workspaceRoot: string;
	}>;
	resolveMcpInvoke?: (rawArgs: unknown) => Promise<McpGateResolution>;
	getModuleOrder?: (moduleId: string) => number;
}

/**
 * Tools exempt from approval prompts:
 * - `codemode` is a pure QuickJS sandbox whose nested calls still pass through this gateway.
 * - `tool_search` is a strictly read-only FTS5 lookup over this project's synced MCP + module catalog.
 * - `c1_memory_search` is a strictly read-only FTS5 query scoped to this project's SQLite DB.
 * - `c1_memory_write` persists durable facts/decisions/glossary notes into this project's own SQLite FTS5
 *   memory automatically (no host, workspace, or network side effects; operator-inspectable and deletable).
 * - `c1_ask_questions` parks directly on explicit operator input (no external side effects).
 * - `c1_classify` is a stateless, toolless, read-only schema-validated classifier helper (grants zero authority).
 * Every workspace-mutating, cross-project (`c1_inspect_project`), external (`mcp_invoke`), administrative,
 * or hot-installed module tool is ALWAYS gated below extensions.
 */
const APPROVAL_EXEMPT_BY_EXTENSION: ReadonlyMap<string, ReadonlySet<string>> = new Map([
	["codemode", new Set(["codemode"])],
	["c1.mcp", new Set(["tool_search"])],
	["c1-os", new Set(["c1_memory_search", "c1_memory_write", "c1_ask_questions", "c1_classify"])],
]);

function isApprovalExemptTool(extensionName: string, toolName: string): boolean {
	return APPROVAL_EXEMPT_BY_EXTENSION.get(extensionName)?.has(toolName) === true;
}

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

const TIER2_WORKSPACE_WRITE_TOOLS = new Set(["fs_edit", "fs_write"]);

const COMMAND_SECRET_REF_PATTERNS: readonly RegExp[] = [
	/(?:^|[\s"'`=:/\\<({;,|])(\.env(?:\.[^\s"'`]+|rc)?|[^\s"'`/\\<({;,|]+\.env)(?:$|[\s"'`:/\\;|&)}>])/i,
	/(?:^|[\s"'`=:/\\<({;,|])(\.npmrc|\.netrc|\.pypirc|\.ssh|\.secrets|id_rsa[^\s"'`/\\]*|id_ed25519[^\s"'`/\\]*)(?:$|[\s"'`:/\\;|&)}>])/i,
	/(?:^|[\s"'`=:/\\<({;,|])(credentials|secrets)(?:$|[\s"'`:/\\;|&)}>])/i,
	/\.(?:pem|key|p12|pfx)(?:$|[\s"'`:/\\;|&)}>])/i,
	/(?:~|\$\{?HOME\}?)\/\.(?:ssh|aws|gnupg|kube|config\/c1|local\/share\/c1)/i,
	/Library\/Keychains|Application Support\/c1|c1-keychain|C1_EXECD_SECRET|C1_WEB_PAIR_TOKEN/i,
	/(?:credentials|secret)[^\s"'`/\\]*\.(?:json|yaml|yml|toml|ini|conf|txt|xml|properties)(?:$|[\s"'`:/\\;|&)}>])/i,
];

const COMMAND_DESTRUCTIVE_PATTERNS: readonly RegExp[] = [
	/\brm\s+[^\n;|&]*-(?:[a-zA-Z]*r[a-zA-Z]*\b|-recursive\b)/i,
	/\bgit\s+(?:-[^\n;|&]*\s+)?push\s+[^\n;|&]*(?:--force|-f\b|--force-with-lease)/i,
	/\bgit\s+(?:-[^\n;|&]*\s+)?reset\s+--hard\b/i,
	/\bgit\s+(?:-[^\n;|&]*\s+)?clean\s+[^\n;|&]*-[a-zA-Z]*f/i,
	/\bgit\s+(?:-[^\n;|&]*\s+)?checkout\s+--\s+\./i,
	/\bgit\s+(?:-[^\n;|&]*\s+)?branch\s+-D\b/,
	/\b(?:mv|rm)\s+[^\n;|&]*\.git(?:$|[\s/;"'`|&)])/i,
	/\b(?:sudo|su)\b/,
	/\b(?:chmod\s+-[a-zA-Z]*R|chown|mkfs(?:\.[a-z0-9]+)?|dd\s+if=|shutdown|reboot|killall|pkill)\b/i,
	/\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh)\b/i,
	/\.git\/(?:hooks|config(?:\.worktree)?)\b/i,
	/:\(\)\s*\{/,
];

export function commandReferencesSecrets(command: string): boolean {
	return COMMAND_SECRET_REF_PATTERNS.some((re) => re.test(command));
}

export function commandHasDestructivePattern(command: string): boolean {
	return COMMAND_DESTRUCTIVE_PATTERNS.some((re) => re.test(command));
}

function isGitInternalSegments(segments: readonly string[]): boolean {
	return segments.some((seg) => seg.toLowerCase() === ".git");
}

export interface ToolCallClassification {
	readonly tier: ApprovalTier;
	readonly sandbox?: SandboxTier;
	readonly allowSensitive: boolean;
	readonly riskReason: string;
	readonly canGrantEpoch: boolean;
	readonly policyScopeKind?: PolicyScopeKind;
}

export function classifyToolCall(
	toolName: string,
	args: unknown,
	workspaceRoot?: string,
	extensionName?: string,
): ToolCallClassification {
	const rec = args !== null && typeof args === "object" ? (args as Record<string, unknown>) : {};
	const rawPath = typeof rec.path === "string" ? rec.path : undefined;
	// Built-in workspace tool privileges (Tier-1 read-only / Tier-2 epoch grants) belong EXCLUSIVELY
	// to `c1.exec`. Third-party or hot-installed project module tools (`c1-mod:*`) can never spoof
	// built-in tool names to bypass or downgrade Tier-3 gating.
	const isExecExtension = extensionName === undefined || extensionName === "c1.exec";

	if (isExecExtension && TIER1_READONLY_WORKSPACE_TOOLS.has(toolName)) {
		if (rawPath !== undefined) {
			const segments = normalizeWorkspaceRelativeSegments(rawPath, workspaceRoot);
			if (segments === null) {
				return {
					tier: 3,
					allowSensitive: false,
					riskReason: "Path escapes workspace containment",
					canGrantEpoch: false,
				};
			}
			if (segments.some(isSensitiveSegment)) {
				return {
					tier: 3,
					allowSensitive: true,
					riskReason: "Accesses sensitive secret/credential path",
					canGrantEpoch: false,
				};
			}
		} else if (toolName === "fs_read") {
			return {
				tier: 3,
				allowSensitive: false,
				riskReason: "Missing file path for fs_read",
				canGrantEpoch: false,
			};
		}
		if (typeof rec.filePattern === "string" && isSensitiveFilePattern(rec.filePattern)) {
			return {
				tier: 3,
				allowSensitive: true,
				riskReason: "Searches sensitive secret/credential file pattern",
				canGrantEpoch: false,
			};
		}
		return {
			tier: 1,
			allowSensitive: false,
			riskReason: "Read-only workspace inspection",
			canGrantEpoch: false,
		};
	}

	if (isExecExtension && TIER2_WORKSPACE_WRITE_TOOLS.has(toolName)) {
		if (rawPath === undefined) {
			return {
				tier: 3,
				allowSensitive: false,
				riskReason: "Missing target path for workspace file write",
				canGrantEpoch: false,
			};
		}
		const segments = normalizeWorkspaceRelativeSegments(rawPath, workspaceRoot);
		if (segments === null) {
			return {
				tier: 3,
				allowSensitive: false,
				riskReason: "Path escapes workspace containment",
				canGrantEpoch: false,
			};
		}
		if (isGitInternalSegments(segments)) {
			return {
				tier: 3,
				allowSensitive: false,
				riskReason: "Targets protected .git metadata",
				canGrantEpoch: false,
			};
		}
		if (segments.some(isSensitiveSegment)) {
			return {
				tier: 3,
				allowSensitive: true,
				riskReason: "Modifies sensitive secret/credential path",
				canGrantEpoch: false,
			};
		}
		return {
			tier: 2,
			allowSensitive: false,
			riskReason: "Modifies workspace files (outside secrets & .git)",
			canGrantEpoch: true,
			policyScopeKind: "workspace_write_files",
		};
	}

	if (isExecExtension && toolName === "exec_job") {
		const sandbox = parseSandboxTier(rec.sandbox);
		const allowSecrets = rec.allowSecrets === true;
		const command = typeof rec.command === "string" ? rec.command : "";
		const rawCwd = typeof rec.cwd === "string" ? rec.cwd : undefined;

		if (sandbox === null) {
			return {
				tier: 3,
				allowSensitive: false,
				riskReason: `Unknown sandbox tier "${String(rec.sandbox)}"`,
				canGrantEpoch: false,
			};
		}

		const cwdSegments = rawCwd !== undefined ? normalizeWorkspaceRelativeSegments(rawCwd, workspaceRoot) : undefined;
		if (cwdSegments === null) {
			return {
				tier: 3,
				sandbox,
				allowSensitive: false,
				riskReason: "Working directory escapes workspace containment",
				canGrantEpoch: false,
			};
		}

		if (allowSecrets) {
			const riskReason =
				sandbox === "unsandboxed"
					? "Unsandboxed command explicitly requesting workspace secret access (allowSecrets=true)"
					: sandbox === "workspace_write_net"
						? "Sandboxed command with outbound network AND workspace secret access (allowSecrets=true)"
						: "Explicitly requests workspace secret file access (allowSecrets=true)";
			return {
				tier: 3,
				sandbox,
				allowSensitive: true,
				riskReason,
				canGrantEpoch: false,
			};
		}

		if (sandbox === "unsandboxed") {
			return {
				tier: 3,
				sandbox,
				allowSensitive: false,
				riskReason: "Runs without OS sandbox isolation (unsandboxed)",
				canGrantEpoch: false,
			};
		}

		if (sandbox === "workspace_write_net") {
			return {
				tier: 3,
				sandbox,
				allowSensitive: false,
				riskReason: "Sandboxed command with outbound network access",
				canGrantEpoch: false,
			};
		}

		if (cwdSegments !== undefined && (isGitInternalSegments(cwdSegments) || cwdSegments.some(isSensitiveSegment))) {
			return {
				tier: 3,
				sandbox,
				allowSensitive: false,
				riskReason: "Working directory targets protected or sensitive path",
				canGrantEpoch: false,
			};
		}

		if (commandReferencesSecrets(command)) {
			return {
				tier: 3,
				sandbox,
				allowSensitive: false,
				riskReason: "Command references sensitive secret/credential paths",
				canGrantEpoch: false,
			};
		}

		if (commandHasDestructivePattern(command)) {
			return {
				tier: 3,
				sandbox,
				allowSensitive: false,
				riskReason: "Contains potentially destructive or high-risk command pattern",
				canGrantEpoch: false,
			};
		}

		return {
			tier: 2,
			sandbox,
			allowSensitive: false,
			riskReason:
				sandbox === "read_only"
					? "Sandboxed read-only command (no writes, no network, no secrets)"
					: "Sandboxed workspace-write command (no network, no secrets)",
			canGrantEpoch: true,
			policyScopeKind: "exec_workspace_write",
		};
	}

	return {
		tier: 3,
		allowSensitive: false,
		riskReason:
			toolName === "c1_module_upsert"
				? "Administrative project module modification"
				: toolName === "c1_inspect_project"
					? "Cross-project read-only inspection"
					: "Requires explicit per-call operator approval",
		canGrantEpoch: false,
	};
}

/** Administrative C1 tools permitted strictly on the root conversation (Architecture §7 Layer 1). */
const ROOT_ONLY_TOOLS = new Set(["c1_module_upsert"]);

function wrapToolWithGateway<Tool extends ToolRegistration>(
	tool: Tool,
	extensionName: string,
	policy: SecurityPolicyContext,
): Tool {
	if (isApprovalExemptTool(extensionName, tool.name)) {
		return tool;
	}
	const originalExecute = tool.execute.bind(tool);
	const wrappedExecute = async (
		args: unknown,
		api: ToolExecutionApi,
		context: Context,
	): Promise<ToolExecutionResult | ToolPark> => {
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

		// An explicit operator denial for this callId is terminal even if the executor
		// restarted (changing executorGeneration/scopeDigest) or a policy rule was added later.
		const existingApprovals = await api.snapshot(ApprovalsDoc, api.conversationId, context);
		const existingEntry = existingApprovals?.items[api.callId];
		if (existingEntry?.status === "denied") {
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

		const clearStalePendingApproval = async (): Promise<void> => {
			if (existingEntry?.status !== "pending") return;
			await api.commit(async (tx) => {
				const doc = await tx.doc(ApprovalsDoc, api.conversationId);
				if (doc.items[api.callId]?.status === "pending") {
					delete doc.items[api.callId];
				}
			}, context);
		};

		const epoch = policy.getEpoch();
		let effectiveArgs: unknown = args;
		let execId: {
			readonly executorId: string;
			readonly executorGeneration: string;
			readonly workspaceRoot: string;
		};
		let classification: ToolCallClassification;
		let mcpMeta:
			| {
					readonly mcpServerId: string;
					readonly mcpToolName: string;
					readonly mcpConfigDigest: string;
					readonly mcpCatalogDigest: string;
			  }
			| undefined;

		if (extensionName === "c1.mcp" && tool.name === "mcp_invoke") {
			if (policy.resolveMcpInvoke === undefined) {
				await clearStalePendingApproval();
				return {
					isError: true,
					diagnostics: [
						{
							severity: "error",
							code: "mcp_unavailable",
							message: "MCP security resolver is not configured on this Core",
						},
					],
				};
			}
			const resolved = await policy.resolveMcpInvoke(args);
			if (!resolved.ok) {
				await clearStalePendingApproval();
				return {
					isError: true,
					diagnostics: [{ severity: "error", code: resolved.code, message: resolved.message }],
				};
			}
			effectiveArgs = resolved.effectiveArgs;
			execId = resolved.executorIdentity;
			classification = resolved.classification;
			mcpMeta = {
				mcpServerId: resolved.mcpServerId,
				mcpToolName: resolved.mcpToolName,
				mcpConfigDigest: resolved.mcpConfigDigest,
				mcpCatalogDigest: resolved.mcpCatalogDigest,
			};
		} else {
			execId = await policy.getExecutorIdentity();
			classification = classifyToolCall(tool.name, args, execId.workspaceRoot, extensionName);
		}

		if (classification.tier === 1) {
			await clearStalePendingApproval();
			return originalExecute(effectiveArgs, api, context);
		}

		const scopeDigest = computeScopeDigest({
			projectId: policy.projectId,
			epoch,
			executorId: execId.executorId,
			executorGeneration: execId.executorGeneration,
			workspaceRoot: execId.workspaceRoot,
			taskId: String(api.taskId),
			callId: api.callId,
			toolName: tool.name,
			args: effectiveArgs,
			allowSensitive: classification.allowSensitive,
			...(mcpMeta === undefined
				? {}
				: {
						mcpServerId: mcpMeta.mcpServerId,
						mcpConfigDigest: mcpMeta.mcpConfigDigest,
						mcpCatalogDigest: mcpMeta.mcpCatalogDigest,
					}),
		});

		// Check if a durable signal was already delivered for this exact scopeDigest.
		// `"rebind"` signals are strictly wakeups for cross-epoch re-parking and NEVER authorize execution.
		const signalState = await api.readSignal(ApprovalDecisionSignal, scopeDigest, context);
		if (signalState !== undefined && "value" in signalState && signalState.value.decision !== "rebind") {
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
			if (signalState.value.decision === "approve") {
				return originalExecute(effectiveArgs, api, context);
			}
		}

		// Tier-2 session/epoch policy check: strictly bound to the live 5-tuple
		// (projectId, epoch, executorId, executorGeneration, workspaceRoot) + scopeKind
		// (and for MCP writes, also mcpServerId + mcpConfigDigest + mcpCatalogDigest),
		// and NEVER grants sensitive access (`allowSensitive` is always `false`).
		if (
			classification.tier === 2 &&
			classification.canGrantEpoch &&
			classification.policyScopeKind !== undefined &&
			!classification.allowSensitive
		) {
			const policyDoc = await api.snapshot(C1PolicyRulesDoc, ROOT_CONVERSATION_ID, context);
			const matchedRule = Object.values(policyDoc?.items ?? {}).find((rule) =>
				policyRuleMatchesContext(rule, {
					projectId: policy.projectId,
					epoch,
					executorId: execId.executorId,
					executorGeneration: execId.executorGeneration,
					workspaceRoot: execId.workspaceRoot,
					scopeKind: classification.policyScopeKind as PolicyScopeKind,
					...(mcpMeta === undefined
						? {}
						: {
								mcpServerId: mcpMeta.mcpServerId,
								mcpConfigDigest: mcpMeta.mcpConfigDigest,
								mcpCatalogDigest: mcpMeta.mcpCatalogDigest,
							}),
				}),
			);
			if (matchedRule !== undefined) {
				// Record an audit entry in ApprovalsDoc (`grantSource: "policy_rule"`, `allowSensitive: false`)
				// so `C1JobsDoc.approvedScopeDigest` is populated and mid-job live moves stay seamless.
				await api.commit(async (tx) => {
					const doc = await tx.doc(ApprovalsDoc, api.conversationId);
					doc.items[api.callId] = {
						callId: api.callId,
						taskId: String(api.taskId),
						rawTaskId: Number(api.taskId),
						toolName: tool.name,
						args: (effectiveArgs ?? {}) as Record<string, JsonValue>,
						scopeDigest,
						epoch,
						status: "approved",
						tier: classification.tier,
						sandbox: classification.sandbox ?? null,
						allowSensitive: false,
						riskReason: classification.riskReason,
						canGrantEpoch: true,
						policyScopeKind: classification.policyScopeKind ?? null,
						grantSource: "policy_rule",
						policyRuleId: matchedRule.ruleId,
						executorId: execId.executorId,
						executorGeneration: execId.executorGeneration,
						workspaceRoot: execId.workspaceRoot,
						mcpServerId: mcpMeta?.mcpServerId ?? null,
						mcpToolName: mcpMeta?.mcpToolName ?? null,
						mcpConfigDigest: mcpMeta?.mcpConfigDigest ?? null,
						mcpCatalogDigest: mcpMeta?.mcpCatalogDigest ?? null,
					};
				}, context);
				return originalExecute(effectiveArgs, api, context);
			}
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
				args: (effectiveArgs ?? {}) as Record<string, JsonValue>,
				scopeDigest,
				epoch,
				status: "pending",
				tier: classification.tier,
				sandbox: classification.sandbox ?? null,
				allowSensitive: classification.allowSensitive,
				riskReason: classification.riskReason,
				canGrantEpoch: classification.canGrantEpoch,
				policyScopeKind: classification.policyScopeKind ?? null,
				grantSource: "explicit",
				policyRuleId: null,
				executorId: execId.executorId,
				executorGeneration: execId.executorGeneration,
				workspaceRoot: execId.workspaceRoot,
				mcpServerId: mcpMeta?.mcpServerId ?? null,
				mcpToolName: mcpMeta?.mcpToolName ?? null,
				mcpConfigDigest: mcpMeta?.mcpConfigDigest ?? null,
				mcpCatalogDigest: mcpMeta?.mcpCatalogDigest ?? null,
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

		return originalExecute(effectiveArgs, api, context);
	};

	return {
		...tool,
		execute: wrappedExecute,
	};
}

export function asTaskId(raw: number): TaskId {
	return raw as TaskId;
}

const CANONICAL_BUILTIN_EXTENSION_ORDER: readonly string[] = [
	"codemode",
	"c1.exec",
	"c1.mcp",
	"c1-os",
	"c1-compaction",
];

function compareCodeUnits(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalExtensionRank(name: string): number {
	const idx = CANONICAL_BUILTIN_EXTENSION_ORDER.indexOf(name);
	if (idx !== -1) return idx;
	if (name.startsWith("c1-mod:")) return 2_000;
	return 1_000;
}

function compareExtensionsCanonically<Tool extends ToolRegistration>(
	a: Extension<Tool>,
	b: Extension<Tool>,
	policy: SecurityPolicyContext,
): number {
	const rankDiff = canonicalExtensionRank(a.name) - canonicalExtensionRank(b.name);
	if (rankDiff !== 0) return rankDiff;
	if (a.name.startsWith("c1-mod:") && b.name.startsWith("c1-mod:") && policy.getModuleOrder !== undefined) {
		const orderDiff =
			policy.getModuleOrder(a.name.slice("c1-mod:".length)) - policy.getModuleOrder(b.name.slice("c1-mod:".length));
		if (orderDiff !== 0) return orderDiff;
	}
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
					.map((tool) => wrapToolWithGateway(tool, extension.name, policy))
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
 * enforces canonical extension/section/tool ordering (append-only for `c1-mod:*`) so provider KV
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
				[...base.installed()].sort((a, b) => compareExtensionsCanonically(a, b, policy)).map(getWrapped);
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
