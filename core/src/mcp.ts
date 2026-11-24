import { createHash } from "node:crypto";
import type { JsonValue } from "@earendil-works/chord/json";
import { validateToolArguments } from "@earendil-works/pi-ai/utils/validation";
import { defineDoc, defineExtension, defineTool, type Extension, type JsonObject } from "@earendil-works/pi-durable";
import { arr, bool, int, map, obj, opt, str, unknown } from "@earendil-works/pi-schema";
import type { SandboxTier } from "./exec-client.js";
import type { StoredModuleSpec } from "./malleability.js";
import type { CatalogToolRecord, McpCatalogStore } from "./mcp-catalog.js";
import { isMcpAuthError, type McpClientManager, type McpConnectConfig } from "./mcp-client.js";
import type { McpSecretStore } from "./mcp-secrets.js";
import type { McpCatalogToolView, McpServerView } from "./proto/types.js";

export const MCP_HTTP_EXECUTOR_SENTINEL = "mcp-http";
export const MCP_INTEGRATIONS_HINT_CAP = 30;
const MCP_OUTPUT_MAX_BYTES = 32 * 1024;
const MCP_OUTPUT_MAX_LINES = 500;
const SAFE_MCP_SERVER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,47}$/;

export function isSafeMcpServerId(id: string): boolean {
	return SAFE_MCP_SERVER_ID_RE.test(id) && !id.includes("..");
}

export interface StoredMcpServerConfig extends JsonObject {
	serverId: string;
	name: string;
	enabled: boolean;
	transport: "streamable_http" | "stdio";
	url: string | null;
	headers: Record<string, string>;
	allowPrivateNetwork: boolean;
	command: string | null;
	args: string[];
	cwd: string | null;
	env: Record<string, string>;
	sandbox: SandboxTier;
	hasSecret: boolean;
	hasBearerToken: boolean;
	secretHeaderNames: string[];
	secretEnvKeys: string[];
	secretRevision: number;
	configDigest: string;
	catalogDigest: string | null;
	acknowledgedCatalogDigest: string | null;
	schemaChangedAtMs: number | null;
	schemaChangedSummary: string | null;
	toolCount: number;
	protocolVersion: string | null;
	lastSyncedAtMs: number | null;
	lastError: string | null;
	authRequired: boolean;
	createdAtMs: number;
	updatedAtMs: number;
}

export interface McpServersDocState extends JsonObject {
	items: Record<string, StoredMcpServerConfig>;
}

/**
 * Durable project-scoped MCP server registry stored on `ROOT_CONVERSATION_ID` inside `project.sqlite`.
 * Holds non-secret connection config and catalog digests ONLY; secrets live strictly in host-local
 * `McpSecretStore` (`c1-keychain --service <base>.mcp`).
 */
export const C1McpServersDoc = defineDoc<McpServersDocState>({
	kind: "c1.mcp_servers",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({ items: {} }),
	checkpointWhen: () => false,
});

export interface DeliveredModuleState extends JsonObject {
	version: number;
	name: string;
	promptHash: string;
}

export interface TurnTailState extends JsonObject {
	deliveredModules: Record<string, DeliveredModuleState>;
	integrationsHintDelivered: boolean;
	deliveredEnabledIntegrations: string[];
}

/**
 * Tracks append-only turn-tail injections per conversation so dynamic module guidance and the
 * enabled-integrations hint are delivered cleanly in user turns without ever mutating static
 * system `PromptSection`s (preserving provider KV prefix cache stability).
 */
export const C1TurnTailStateDoc = defineDoc<TurnTailState>({
	kind: "c1.turn_tail_state",
	version: 1,
	scope: "conversation",
	history: "latest",
	fork: "initial",
	initial: () => ({
		deliveredModules: {},
		integrationsHintDelivered: false,
		deliveredEnabledIntegrations: [],
	}),
	checkpointWhen: () => false,
});

export function computeMcpServerConfigDigest(spec: {
	readonly serverId: string;
	readonly transport: "streamable_http" | "stdio";
	readonly url: string | null;
	readonly headers: Readonly<Record<string, string>>;
	readonly allowPrivateNetwork: boolean;
	readonly command: string | null;
	readonly args: readonly string[];
	readonly cwd: string | null;
	readonly env: Readonly<Record<string, string>>;
	readonly sandbox: SandboxTier;
	readonly hasBearerToken: boolean;
	readonly secretHeaderNames: readonly string[];
	readonly secretEnvKeys: readonly string[];
	readonly secretRevision?: number;
}): string {
	const canonicalHeaders = Object.keys(spec.headers)
		.sort()
		.map((k) => [k, spec.headers[k] ?? ""]);
	const canonicalEnv = Object.keys(spec.env)
		.sort()
		.map((k) => [k, spec.env[k] ?? ""]);
	return createHash("sha256")
		.update(
			JSON.stringify({
				v: "c1.mcp.config/1",
				serverId: spec.serverId,
				transport: spec.transport,
				url: spec.url,
				headers: canonicalHeaders,
				allowPrivateNetwork: spec.allowPrivateNetwork,
				command: spec.command,
				args: [...spec.args],
				cwd: spec.cwd,
				env: canonicalEnv,
				sandbox: spec.sandbox,
				hasBearerToken: spec.hasBearerToken,
				secretHeaderNames: [...spec.secretHeaderNames].sort(),
				secretEnvKeys: [...spec.secretEnvKeys].sort(),
				secretRevision: spec.secretRevision ?? 0,
			}),
			"utf8",
		)
		.digest("hex");
}

export function mcpServerToConnectConfig(server: StoredMcpServerConfig): McpConnectConfig {
	return {
		serverId: server.serverId,
		name: server.name,
		transport: server.transport,
		url: server.url,
		headers: server.headers,
		allowPrivateNetwork: server.allowPrivateNetwork,
		command: server.command,
		args: server.args,
		cwd: server.cwd,
		env: server.env,
		sandbox: server.sandbox,
		configDigest: server.configDigest,
	};
}

export function hasUnacknowledgedSchemaChange(server: StoredMcpServerConfig): boolean {
	return (
		server.catalogDigest !== null &&
		(server.acknowledgedCatalogDigest === null || server.acknowledgedCatalogDigest !== server.catalogDigest)
	);
}

export function cloneStoredMcpServer(server: StoredMcpServerConfig): StoredMcpServerConfig {
	return {
		serverId: server.serverId,
		name: server.name,
		enabled: server.enabled,
		transport: server.transport,
		url: server.url,
		headers: { ...server.headers },
		allowPrivateNetwork: server.allowPrivateNetwork,
		command: server.command,
		args: [...server.args],
		cwd: server.cwd,
		env: { ...server.env },
		sandbox: server.sandbox,
		hasSecret: server.hasSecret,
		hasBearerToken: server.hasBearerToken,
		secretHeaderNames: [...server.secretHeaderNames],
		secretEnvKeys: [...server.secretEnvKeys],
		secretRevision: server.secretRevision ?? 0,
		configDigest: server.configDigest,
		catalogDigest: server.catalogDigest,
		acknowledgedCatalogDigest: server.acknowledgedCatalogDigest,
		schemaChangedAtMs: server.schemaChangedAtMs,
		schemaChangedSummary: server.schemaChangedSummary,
		toolCount: server.toolCount,
		protocolVersion: server.protocolVersion,
		lastSyncedAtMs: server.lastSyncedAtMs,
		lastError: server.lastError,
		authRequired: server.authRequired,
		createdAtMs: server.createdAtMs,
		updatedAtMs: server.updatedAtMs,
	};
}

export function mcpServerToView(server: StoredMcpServerConfig): McpServerView {
	return {
		serverId: server.serverId,
		name: server.name,
		enabled: server.enabled,
		transport: server.transport,
		...(server.url === null ? {} : { url: server.url }),
		headers: { ...server.headers },
		allowPrivateNetwork: server.allowPrivateNetwork,
		...(server.command === null ? {} : { command: server.command }),
		args: [...server.args],
		...(server.cwd === null ? {} : { cwd: server.cwd }),
		env: { ...server.env },
		sandbox: server.sandbox,
		hasSecret: server.hasSecret,
		hasBearerToken: server.hasBearerToken,
		secretHeaderNames: [...server.secretHeaderNames],
		secretEnvKeys: [...server.secretEnvKeys],
		authRequired: server.authRequired,
		configDigest: server.configDigest,
		...(server.catalogDigest === null ? {} : { catalogDigest: server.catalogDigest }),
		...(server.acknowledgedCatalogDigest === null
			? {}
			: { acknowledgedCatalogDigest: server.acknowledgedCatalogDigest }),
		schemaChangePending: hasUnacknowledgedSchemaChange(server),
		...(server.schemaChangedAtMs === null ? {} : { schemaChangedAtMs: server.schemaChangedAtMs }),
		...(server.schemaChangedSummary === null ? {} : { schemaChangedSummary: server.schemaChangedSummary }),
		toolCount: server.toolCount,
		...(server.protocolVersion === null ? {} : { protocolVersion: server.protocolVersion }),
		...(server.lastSyncedAtMs === null ? {} : { lastSyncedAtMs: server.lastSyncedAtMs }),
		...(server.lastError === null ? {} : { lastError: server.lastError }),
		createdAtMs: server.createdAtMs,
		updatedAtMs: server.updatedAtMs,
	};
}

export function catalogToolToView(tool: CatalogToolRecord): McpCatalogToolView {
	return {
		serverId: tool.serverId,
		serverName: tool.serverName,
		toolName: tool.toolName,
		...(tool.title.length === 0 ? {} : { title: tool.title }),
		description: tool.description,
		tsSignature: tool.tsSignature,
		schemaHash: tool.schemaHash,
		readOnlyHint: tool.readOnlyHint,
		destructiveHint: tool.destructiveHint,
		idempotentHint: tool.idempotentHint,
		openWorldHint: tool.openWorldHint,
		updatedAtMs: tool.updatedAtMs,
	};
}

function hashPromptSection(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex").slice(0, 16);
}

function escapeXmlAttr(value: string): string {
	return value.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function sanitizeModuleBody(text: string): string {
	return text.replace(/<(\/?)(c1-module-active|c1-module-inactive|c1-integrations-hint)\b/gi, "[tag:$1$2");
}

/**
 * Computes append-only user-turn tail XML blocks for:
 * 1) Active/updated/disabled dynamic project module `promptSection`s (zero static prefix mutation).
 * 2) Turn-1 / delta enabled-integrations hint capped at `MCP_INTEGRATIONS_HINT_CAP` (30).
 * Mutates `state` in place inside the caller's durable transaction.
 */
export function buildTurnTailInjection(params: {
	readonly state: TurnTailState;
	readonly modules: Readonly<Record<string, StoredModuleSpec>>;
	readonly mcpServers: Readonly<Record<string, StoredMcpServerConfig>>;
}): string {
	const blocks: string[] = [];

	// 1. Dynamic project module guidance deltas.
	const activeWithGuidance = Object.values(params.modules)
		.filter((m) => m.enabled && m.promptSection !== null && m.promptSection.trim().length > 0)
		.sort((a, b) => (a.moduleId < b.moduleId ? -1 : a.moduleId > b.moduleId ? 1 : 0));
	const activeIds = new Set(activeWithGuidance.map((m) => m.moduleId));

	for (const mod of activeWithGuidance) {
		const trimmed = mod.promptSection?.trim() ?? "";
		const promptHash = hashPromptSection(trimmed);
		const prev = params.state.deliveredModules[mod.moduleId];
		if (prev === undefined || prev.promptHash !== promptHash || prev.version !== mod.version) {
			blocks.push(
				`<c1-module-active id="${escapeXmlAttr(mod.moduleId)}" name="${escapeXmlAttr(mod.name)}" version="${mod.version}">\n${sanitizeModuleBody(trimmed)}\n</c1-module-active>`,
			);
			params.state.deliveredModules[mod.moduleId] = {
				version: mod.version,
				name: mod.name,
				promptHash,
			};
		}
	}

	const deactivatedIds = Object.keys(params.state.deliveredModules)
		.filter((id) => !activeIds.has(id))
		.sort();
	for (const id of deactivatedIds) {
		blocks.push(`<c1-module-inactive id="${escapeXmlAttr(id)}" />`);
		delete params.state.deliveredModules[id];
	}

	// 2. Turn-1 / delta enabled-integrations tail hint (capped at 30 named integrations).
	const enabledServers = Object.values(params.mcpServers)
		.filter((s) => s.enabled)
		.sort((a, b) => (a.serverId < b.serverId ? -1 : a.serverId > b.serverId ? 1 : 0));
	const enabledIds = enabledServers.map((s) => s.serverId);
	const prevIds = params.state.deliveredEnabledIntegrations;
	const changed = enabledIds.length !== prevIds.length || enabledIds.some((id, idx) => prevIds[idx] !== id);

	if (
		(!params.state.integrationsHintDelivered && enabledIds.length > 0) ||
		(params.state.integrationsHintDelivered && changed)
	) {
		if (enabledIds.length === 0) {
			blocks.push("<c1-integrations-hint>Connected integrations: none currently enabled.</c1-integrations-hint>");
		} else if (enabledIds.length <= MCP_INTEGRATIONS_HINT_CAP) {
			const labels = enabledServers.map((s) =>
				s.name && s.name !== s.serverId ? `${s.serverId} (${s.name})` : s.serverId,
			);
			blocks.push(
				`<c1-integrations-hint>Connected integrations (${enabledIds.length}): ${labels.join(", ")} — call tool_search before assuming a capability is unavailable.</c1-integrations-hint>`,
			);
		} else {
			blocks.push(
				`<c1-integrations-hint>Connected integrations: ${enabledIds.length} enabled — call tool_search to find tools for any service or action.</c1-integrations-hint>`,
			);
		}
		params.state.integrationsHintDelivered = true;
		params.state.deliveredEnabledIntegrations = enabledIds;
	}

	return blocks.join("\n");
}

function formatSafetyBadge(tool: Pick<CatalogToolRecord, "readOnlyHint" | "destructiveHint">): string {
	if (tool.destructiveHint) return "destructive (per-call approval)";
	if (tool.readOnlyHint) return "read-only";
	return "write (approval-gated)";
}

function boundMcpOutputText(raw: string): { readonly text: string; readonly truncated: boolean } {
	let truncated = false;
	const lines = raw.split("\n");
	let limited = raw;
	if (lines.length > MCP_OUTPUT_MAX_LINES) {
		limited = lines.slice(0, MCP_OUTPUT_MAX_LINES).join("\n");
		truncated = true;
	}
	const buf = Buffer.from(limited, "utf8");
	if (buf.length > MCP_OUTPUT_MAX_BYTES) {
		limited = buf.subarray(0, MCP_OUTPUT_MAX_BYTES).toString("utf8");
		// Avoid trailing broken multi-byte replacement character.
		while (limited.endsWith("\uFFFD")) {
			limited = limited.slice(0, -1);
		}
		truncated = true;
	}
	if (!truncated) return { text: limited, truncated: false };
	return {
		text: `${limited}\n[Output truncated to ${MCP_OUTPUT_MAX_BYTES} bytes / ${MCP_OUTPUT_MAX_LINES} lines]`,
		truncated: true,
	};
}

export interface PreparedMcpInvokeOk {
	readonly ok: true;
	readonly server: StoredMcpServerConfig;
	readonly tool: CatalogToolRecord;
	readonly validatedArgs: Record<string, unknown>;
	readonly schemaChangePending: boolean;
}

export interface PreparedMcpInvokeError {
	readonly ok: false;
	readonly code: string;
	readonly message: string;
}

export type PreparedMcpInvokeResult = PreparedMcpInvokeOk | PreparedMcpInvokeError;

/**
 * Pre-gate validation and tool resolution for `mcp_invoke`. Runs inside `C1SecurityGate` BEFORE
 * `computeScopeDigest` or operator parking so malformed calls or unknown tools fail fast with
 * self-correcting ACI suggestions and zero spurious approval prompts.
 */
export function validateAndPrepareMcpInvokeCall(params: {
	readonly rawArgs: unknown;
	readonly servers: Readonly<Record<string, StoredMcpServerConfig>>;
	readonly catalog: McpCatalogStore;
}): PreparedMcpInvokeResult {
	const rec =
		params.rawArgs !== null && typeof params.rawArgs === "object" ? (params.rawArgs as Record<string, unknown>) : {};
	const serverId = typeof rec.server === "string" ? rec.server.trim().toLowerCase() : "";
	const toolName = typeof rec.tool === "string" ? rec.tool.trim() : "";
	const enabledServers = Object.values(params.servers)
		.filter((s) => s.enabled)
		.sort((a, b) => (a.serverId < b.serverId ? -1 : a.serverId > b.serverId ? 1 : 0));
	const enabledIds = enabledServers.map((s) => s.serverId);

	if (serverId.length === 0 || toolName.length === 0) {
		return {
			ok: false,
			code: "invalid_argument",
			message:
				"mcp_invoke requires non-empty 'server' and 'tool' strings. Call tool_search to find exact server/tool names.",
		};
	}

	const server = params.servers[serverId];
	if (server === undefined || !server.enabled) {
		const suggestions = params.catalog.search(`${serverId} ${toolName}`, {
			enabledServerIds: enabledIds,
			limit: 3,
		});
		const hintLines = [
			server === undefined ? `Unknown MCP server "${serverId}".` : `MCP server "${serverId}" is currently disabled.`,
			enabledIds.length > 0
				? `Enabled MCP servers: ${enabledIds.join(", ")}.`
				: "No MCP servers are currently enabled in this project.",
		];
		if (suggestions.length > 0) {
			hintLines.push(
				"Closest matching catalog tools:",
				...suggestions.map((s) => `- server="${s.serverId}", tool="${s.toolName}": ${s.description || s.tsSignature}`),
			);
		}
		hintLines.push("Call tool_search to inspect available integrations and exact tool signatures.");
		return {
			ok: false,
			code: "unknown_mcp_server",
			message: hintLines.join("\n"),
		};
	}

	if (server.authRequired) {
		return {
			ok: false,
			code: "mcp_auth_required",
			message: `MCP server "${server.serverId}" requires host-local credentials before its tools can run. Ask the operator to configure credentials via mcp.set_secret.`,
		};
	}

	const tool = params.catalog.getTool(server.serverId, toolName);
	if (tool === undefined) {
		const serverSuggestions = params.catalog.search(toolName, {
			serverId: server.serverId,
			enabledServerIds: enabledIds,
			limit: 3,
		});
		const crossSuggestions =
			serverSuggestions.length > 0
				? serverSuggestions
				: params.catalog.search(toolName, { enabledServerIds: enabledIds, limit: 3 });
		const lines = [`Unknown tool "${toolName}" on MCP server "${server.serverId}".`];
		if (crossSuggestions.length > 0) {
			lines.push(
				"Did you mean one of these catalog tools?",
				...crossSuggestions.map((s) => `- server="${s.serverId}", tool="${s.toolName}": ${s.tsSignature}`),
			);
		} else {
			const available = params.catalog.listServerTools(server.serverId, 5);
			if (available.length > 0) {
				lines.push(`Sample tools on "${server.serverId}": ${available.map((t) => t.toolName).join(", ")}.`);
			} else {
				lines.push(`Server "${server.serverId}" has 0 synced tools; sync it with mcp.sync first.`);
			}
		}
		return {
			ok: false,
			code: "unknown_mcp_tool",
			message: lines.join("\n"),
		};
	}

	const innerArgsRaw = rec.arguments;
	if (
		innerArgsRaw !== undefined &&
		(innerArgsRaw === null || typeof innerArgsRaw !== "object" || Array.isArray(innerArgsRaw))
	) {
		return {
			ok: false,
			code: "invalid_mcp_arguments",
			message: `Invalid arguments for ${server.serverId}/${tool.toolName}: 'arguments' must be a JSON object.\nExpected signature:\n${tool.tsSignature}`,
		};
	}
	const innerArgs = (innerArgsRaw ?? {}) as Record<string, unknown>;

	let validatedArgs: Record<string, unknown>;
	try {
		const validated = validateToolArguments(
			{
				name: tool.toolName,
				description: tool.description,
				parameters: tool.inputSchema as never,
			},
			{
				type: "toolCall",
				id: "pre-gate",
				name: tool.toolName,
				arguments: innerArgs as JsonObject,
			},
		);
		validatedArgs =
			validated !== null && typeof validated === "object" && !Array.isArray(validated)
				? (validated as Record<string, unknown>)
				: {};
	} catch (err) {
		const detail = err instanceof Error ? err.message : String(err);
		return {
			ok: false,
			code: "invalid_mcp_arguments",
			message: `Argument validation failed for ${server.serverId}/${tool.toolName}: ${detail}\nExpected signature:\n${tool.tsSignature}`,
		};
	}

	return {
		ok: true,
		server,
		tool,
		validatedArgs,
		schemaChangePending: hasUnacknowledgedSchemaChange(server),
	};
}

export interface C1McpExtensionDeps {
	readonly projectId: string;
	readonly catalog: McpCatalogStore;
	readonly clients: McpClientManager;
	readonly secrets: McpSecretStore;
	readonly getServers: () => Promise<Readonly<Record<string, StoredMcpServerConfig>>>;
	readonly getModules: () => Promise<Readonly<Record<string, StoredModuleSpec>>>;
	readonly markServerAuthRequired?: (serverId: string, reason: string) => Promise<void>;
}

function searchModuleTools(
	modules: Readonly<Record<string, StoredModuleSpec>>,
	query: string,
	limit: number,
): readonly {
	readonly moduleId: string;
	readonly moduleName: string;
	readonly toolName: string;
	readonly description: string;
	readonly kind: string;
}[] {
	const trimmed = query.trim().toLowerCase();
	const tokens = trimmed
		.split(/[^\p{L}\p{N}]+/u)
		.map((t) => t.trim())
		.filter((t) => t.length > 0);

	const matches: {
		readonly score: number;
		readonly moduleId: string;
		readonly moduleName: string;
		readonly toolName: string;
		readonly description: string;
		readonly kind: string;
	}[] = [];

	for (const mod of Object.values(modules)) {
		if (!mod.enabled) continue;
		for (const tool of mod.tools) {
			if (trimmed.length === 0 || trimmed === "*") {
				matches.push({
					score: 1,
					moduleId: mod.moduleId,
					moduleName: mod.name,
					toolName: tool.name,
					description: tool.description,
					kind: tool.kind,
				});
				continue;
			}
			const haystack = `${mod.moduleId} ${mod.name} ${tool.name} ${tool.description}`.toLowerCase();
			let score = 0;
			for (const tok of tokens) {
				if (tool.name.toLowerCase().includes(tok)) score += 5;
				else if (haystack.includes(tok)) score += 2;
			}
			if (score > 0) {
				matches.push({
					score,
					moduleId: mod.moduleId,
					moduleName: mod.name,
					toolName: tool.name,
					description: tool.description,
					kind: tool.kind,
				});
			}
		}
	}

	return matches
		.sort((a, b) => b.score - a.score || (a.toolName < b.toolName ? -1 : a.toolName > b.toolName ? 1 : 0))
		.slice(0, limit);
}

const toolSearchOutputSchema = obj({
	query: str(),
	mode: str(),
	includeSchema: bool(),
	matches: arr(
		obj({
			server: str(),
			serverName: str(),
			tool: str(),
			description: str(),
			tsSignature: opt(str()),
			readOnlyHint: bool(),
			destructiveHint: bool(),
			idempotentHint: bool(),
		}),
	),
	moduleMatches: arr(
		obj({
			moduleId: str(),
			moduleName: str(),
			toolName: str(),
			description: str(),
			kind: str(),
		}),
	),
	servers: opt(
		arr(
			obj({
				server: str(),
				name: str(),
				transport: str(),
				toolCount: int(),
				authRequired: bool(),
				schemaChangePending: bool(),
			}),
		),
	),
	notFound: opt(arr(str())),
	enabledServerCount: int(),
});

const mcpInvokeOutputSchema = obj({
	server: str(),
	tool: str(),
	text: str(),
	truncated: bool(),
	structuredContent: opt(unknown()),
});

function formatCompactStubLine(hit: CatalogToolRecord, srv: StoredMcpServerConfig | undefined): string {
	const flags: string[] = [formatSafetyBadge(hit)];
	if (srv !== undefined && hasUnacknowledgedSchemaChange(srv)) {
		flags.push("schema_changed: approval required");
	}
	if (srv?.authRequired) {
		flags.push("auth_required");
	}
	const rawDesc = (hit.description || hit.title || "(no description)").replace(/\s+/g, " ").trim();
	const summary = rawDesc.length > 120 ? `${rawDesc.slice(0, 117)}...` : rawDesc;
	return `- ${hit.serverId}:${hit.toolName} (${flags.join("; ")}) — ${summary}`;
}

function formatFullSignatureBlock(hit: CatalogToolRecord, srv: StoredMcpServerConfig | undefined): string {
	const flags: string[] = [formatSafetyBadge(hit)];
	if (srv !== undefined && hasUnacknowledgedSchemaChange(srv)) {
		flags.push("schema_changed: approval required");
	}
	if (srv?.authRequired) {
		flags.push("auth_required");
	}
	return `[${hit.serverId} / ${hit.toolName}] (${flags.join("; ")})\n${hit.tsSignature}`;
}

function resolveSelectQuery(params: {
	readonly rawSpec: string;
	readonly filterServer: string | undefined;
	readonly enabledServerIds: readonly string[];
	readonly modules: Readonly<Record<string, StoredModuleSpec>>;
	readonly catalog: McpCatalogStore;
	readonly limit: number;
}): {
	readonly mcpHits: CatalogToolRecord[];
	readonly moduleHits: {
		readonly moduleId: string;
		readonly moduleName: string;
		readonly toolName: string;
		readonly description: string;
		readonly kind: string;
	}[];
	readonly notFound: string[];
} {
	const enabledSet = new Set(params.enabledServerIds);
	const items = params.rawSpec
		.split(",")
		.map((part) => part.trim())
		.filter((part) => part.length > 0);

	const mcpHits: CatalogToolRecord[] = [];
	const seenToolKeys = new Set<string>();
	const moduleHits: {
		readonly moduleId: string;
		readonly moduleName: string;
		readonly toolName: string;
		readonly description: string;
		readonly kind: string;
	}[] = [];
	const seenModuleKeys = new Set<string>();
	const notFound: string[] = [];

	const enabledModules = Object.values(params.modules)
		.filter((m) => m.enabled)
		.sort((a, b) => (a.moduleId < b.moduleId ? -1 : a.moduleId > b.moduleId ? 1 : 0));

	for (const item of items) {
		if (mcpHits.length + moduleHits.length >= params.limit) break;

		// Support explicit module:<moduleId>:<toolName>
		if (/^module:/i.test(item)) {
			if (params.filterServer !== undefined) {
				notFound.push(item);
				continue;
			}
			const rest = item.slice("module:".length);
			const sep = rest.indexOf(":");
			if (sep > 0) {
				const modId = rest.slice(0, sep).trim();
				const toolName = rest.slice(sep + 1).trim();
				const mod = enabledModules.find((m) => m.moduleId === modId);
				const modTool = mod?.tools.find((t) => t.name === toolName);
				if (mod !== undefined && modTool !== undefined) {
					const mk = `${mod.moduleId}::${modTool.name}`;
					if (!seenModuleKeys.has(mk)) {
						seenModuleKeys.add(mk);
						moduleHits.push({
							moduleId: mod.moduleId,
							moduleName: mod.name,
							toolName: modTool.name,
							description: modTool.description,
							kind: modTool.kind,
						});
					}
					continue;
				}
			}
			notFound.push(item);
			continue;
		}

		let targetServer: string | undefined;
		let targetTool: string | undefined;
		const doubleColon = item.indexOf("::");
		if (doubleColon > 0) {
			targetServer = item.slice(0, doubleColon).trim().toLowerCase();
			targetTool = item.slice(doubleColon + 2).trim();
		} else {
			const colon = item.indexOf(":");
			if (colon > 0) {
				targetServer = item.slice(0, colon).trim().toLowerCase();
				targetTool = item.slice(colon + 1).trim();
			} else if (params.filterServer !== undefined) {
				targetServer = params.filterServer;
				targetTool = item;
			} else {
				const slash = item.indexOf("/");
				if (slash > 0) {
					targetServer = item.slice(0, slash).trim().toLowerCase();
					targetTool = item.slice(slash + 1).trim();
				}
			}
		}

		if (targetServer !== undefined && targetTool !== undefined && targetTool.length > 0) {
			if (
				params.filterServer !== undefined &&
				targetServer !== params.filterServer &&
				enabledSet.has(params.filterServer)
			) {
				const direct = params.catalog.getTool(params.filterServer, item);
				if (direct !== undefined) {
					if (!seenToolKeys.has(direct.toolKey)) {
						seenToolKeys.add(direct.toolKey);
						mcpHits.push(direct);
					}
					continue;
				}
			}
			if (enabledSet.has(targetServer) && (params.filterServer === undefined || targetServer === params.filterServer)) {
				const record =
					params.catalog.getTool(targetServer, targetTool) ??
					(params.filterServer !== undefined && targetTool !== item
						? params.catalog.getTool(params.filterServer, item)
						: undefined);
				if (record !== undefined) {
					if (!seenToolKeys.has(record.toolKey)) {
						seenToolKeys.add(record.toolKey);
						mcpHits.push(record);
					}
					continue;
				}
				notFound.push(item);
				continue;
			}
			if (params.filterServer !== undefined) {
				notFound.push(item);
				continue;
			}
			// Prefix is not an enabled server; fall through to exact unqualified lookup
			// so tool names containing ":" or "/" (e.g. "git:status", "git/status") resolve cleanly.
		}

		// Unqualified tool name (e.g. Claude Code's "select:toolA,toolB" when server is omitted).
		let matched = false;
		if (params.filterServer === undefined) {
			for (const mod of enabledModules) {
				const modTool = mod.tools.find((t) => t.name === item);
				if (modTool !== undefined) {
					const mk = `${mod.moduleId}::${modTool.name}`;
					if (!seenModuleKeys.has(mk)) {
						seenModuleKeys.add(mk);
						moduleHits.push({
							moduleId: mod.moduleId,
							moduleName: mod.name,
							toolName: modTool.name,
							description: modTool.description,
							kind: modTool.kind,
						});
					}
					matched = true;
				}
			}
		}
		const exactMcpMatches = params.catalog.findToolsByName(
			item,
			params.filterServer !== undefined
				? enabledSet.has(params.filterServer)
					? [params.filterServer]
					: []
				: params.enabledServerIds,
			Math.max(1, params.limit - (mcpHits.length + moduleHits.length)),
		);
		for (const hit of exactMcpMatches) {
			if (mcpHits.length + moduleHits.length >= params.limit) break;
			if (!seenToolKeys.has(hit.toolKey)) {
				seenToolKeys.add(hit.toolKey);
				mcpHits.push(hit);
			}
			matched = true;
		}
		if (!matched) {
			notFound.push(item);
		}
	}

	return { mcpHits, moduleHits, notFound };
}

/**
 * Static `c1.mcp` built-in extension exposing exactly 2 tools (`tool_search` and `mcp_invoke`)
 * so the static tool schema baseline stays fixed at 15 tools regardless of how many MCP servers
 * or tools are connected (preserving provider KV prefix cache stability).
 */
export function createC1McpExtension(deps: C1McpExtensionDeps): Extension {
	const toolSearchTool = defineTool({
		name: "tool_search",
		description:
			"Discover tools from connected external services, integrations, and project extensions. ALWAYS call tool_search first before concluding you lack a capability, asking the user to perform an external action manually, or falling back to curl/shell workarounds.",
		parameters: obj({
			query: str({
				description:
					'Keyword or natural-language search, "" to list enabled servers, "*" to browse tools, or "select:server:tool1,server:tool2" for exact batch lookup.',
			}),
			server: opt(str({ description: "Optional MCP serverId to filter results to one integration" })),
			includeSchema: opt(
				bool({
					description:
						"Whether to include full TypeScript parameter signatures (default true). Set false to browse compact 1-line stubs on large integrations before pulling full schemas.",
				}),
			),
			limit: opt(
				int({ description: "Maximum number of matches to return (default 8, max 25)", minimum: 1, maximum: 25 }),
			),
		}),
		structuredOutputSchema: toolSearchOutputSchema,
		callers: ["model", "tools"],
		replay: "safe",
		execute: async (args) => {
			const servers = await deps.getServers();
			const modules = await deps.getModules();
			const enabledServers = Object.values(servers)
				.filter((s) => s.enabled)
				.sort((a, b) => (a.serverId < b.serverId ? -1 : a.serverId > b.serverId ? 1 : 0));
			const enabledServerIds = enabledServers.map((s) => s.serverId);
			const trimmedQuery = args.query.trim();
			const filterServer = args.server?.trim().toLowerCase() || undefined;
			const includeSchema = args.includeSchema !== false;
			const isSelect = /^select:/i.test(trimmedQuery);
			const limit = args.limit !== undefined ? Math.max(1, Math.min(args.limit, 25)) : isSelect ? 25 : 8;

			// Mode 1: query === "" with no server filter -> list enabled servers cleanly.
			if (trimmedQuery.length === 0 && filterServer === undefined) {
				const moduleHits = searchModuleTools(modules, "", Math.min(limit, 12));
				const serverEntries = enabledServers.map((s) => ({
					server: s.serverId,
					name: s.name,
					transport: s.transport,
					toolCount: s.toolCount,
					authRequired: s.authRequired,
					schemaChangePending: hasUnacknowledgedSchemaChange(s),
				}));
				const lines: string[] = [];
				if (enabledServers.length === 0) {
					lines.push("No external MCP integrations are currently enabled in this project.");
				} else {
					lines.push(
						`Enabled MCP servers (${enabledServers.length}):`,
						...enabledServers.map((s) => {
							const meta: string[] = [s.transport, `${s.toolCount} tool(s)`];
							if (s.authRequired) meta.push("auth_required");
							if (hasUnacknowledgedSchemaChange(s)) meta.push("schema_changed");
							const label = s.name && s.name !== s.serverId ? `${s.serverId} (${s.name})` : s.serverId;
							return `- ${label} [${meta.join(", ")}]`;
						}),
						'Tip: call tool_search({ query: "", server: "<serverId>", includeSchema: false }) to browse a server, search by keyword, or load exact schemas with query="select:server:tool1,server:tool2".',
					);
				}
				if (moduleHits.length > 0) {
					lines.push(
						"",
						`Active project module tool(s) (${moduleHits.length}):`,
						...moduleHits.map((m) => `- module:${m.moduleId}:${m.toolName} (${m.kind}) — ${m.description}`),
					);
				}
				const structuredOutput: JsonObject = {
					query: args.query,
					mode: "servers",
					includeSchema,
					matches: [],
					moduleMatches: [...moduleHits],
					servers: serverEntries,
					enabledServerCount: enabledServers.length,
				};
				return {
					output: [{ type: "text", text: lines.join("\n") }],
					structuredOutput,
				};
			}

			let mode: "select" | "browse" | "search";
			let mcpHits: CatalogToolRecord[];
			let moduleHits: readonly {
				readonly moduleId: string;
				readonly moduleName: string;
				readonly toolName: string;
				readonly description: string;
				readonly kind: string;
			}[];
			let notFound: string[] | undefined;

			if (isSelect) {
				mode = "select";
				const resolved = resolveSelectQuery({
					rawSpec: trimmedQuery.slice("select:".length),
					filterServer,
					enabledServerIds,
					modules,
					catalog: deps.catalog,
					limit,
				});
				mcpHits = resolved.mcpHits;
				moduleHits = resolved.moduleHits;
				notFound = resolved.notFound;
			} else if (trimmedQuery.length === 0 || trimmedQuery === "*") {
				mode = "browse";
				mcpHits = deps.catalog.search("*", {
					...(filterServer === undefined ? {} : { serverId: filterServer }),
					enabledServerIds,
					limit,
				});
				moduleHits = filterServer !== undefined ? [] : searchModuleTools(modules, "*", Math.min(limit, 6));
			} else {
				mode = "search";
				mcpHits = deps.catalog.search(trimmedQuery, {
					...(filterServer === undefined ? {} : { serverId: filterServer }),
					enabledServerIds,
					limit,
				});
				moduleHits = filterServer !== undefined ? [] : searchModuleTools(modules, trimmedQuery, Math.min(limit, 6));
			}

			if (mcpHits.length === 0 && moduleHits.length === 0) {
				const lines =
					mode === "select"
						? [`No enabled tools matched "${args.query}".`]
						: [`No catalog tools matched "${args.query}".`];
				if (filterServer !== undefined && !enabledServerIds.includes(filterServer)) {
					lines.push(`Server "${filterServer}" is not enabled (or does not exist).`);
				}
				if (notFound !== undefined && notFound.length > 0) {
					lines.push(`Not found or disabled: ${notFound.join(", ")}.`);
				}
				if (enabledServers.length === 0) {
					lines.push("No external MCP integrations are currently enabled in this project.");
				} else if (enabledServers.length <= MCP_INTEGRATIONS_HINT_CAP) {
					lines.push(
						`Enabled MCP servers (${enabledServers.length}): ${enabledServers
							.map((s) => `${s.serverId} (${s.toolCount} tools${s.authRequired ? ", auth_required" : ""})`)
							.join(", ")}.`,
					);
					lines.push('Try broader keywords, query="" to list servers, or query="*" to browse tools.');
				} else {
					lines.push(
						`${enabledServers.length} MCP servers are enabled. Try broader keywords or filter by a specific server.`,
					);
				}
				const structuredOutput: JsonObject = {
					query: args.query,
					mode,
					includeSchema,
					matches: [],
					moduleMatches: [],
					enabledServerCount: enabledServers.length,
				};
				if (notFound !== undefined && notFound.length > 0) {
					structuredOutput.notFound = notFound;
				}
				return {
					output: [{ type: "text", text: lines.join("\n") }],
					structuredOutput,
				};
			}

			const sections: string[] = [];
			if (mcpHits.length > 0) {
				const header = includeSchema
					? `Found ${mcpHits.length} MCP tool(s) (call via mcp_invoke({ server, tool, arguments })):`
					: `Found ${mcpHits.length} MCP tool(s) (compact stubs; call tool_search({ query: "select:server:tool1,server:tool2" }) for full schemas):`;
				sections.push(
					header,
					...mcpHits.map((hit) =>
						includeSchema
							? formatFullSignatureBlock(hit, servers[hit.serverId])
							: formatCompactStubLine(hit, servers[hit.serverId]),
					),
				);
			}
			if (moduleHits.length > 0) {
				sections.push(
					`Found ${moduleHits.length} active project module tool(s) (callable directly by tool name):`,
					...moduleHits.map((m) => `[module:${m.moduleId} / ${m.toolName}] (${m.kind}): ${m.description}`),
				);
			}
			if (notFound !== undefined && notFound.length > 0) {
				sections.push(`Not found (or server disabled): ${notFound.join(", ")}.`);
			}

			const structuredOutput: JsonObject = {
				query: args.query,
				mode,
				includeSchema,
				matches: mcpHits.map((hit): JsonObject => {
					const entry: JsonObject = {
						server: hit.serverId,
						serverName: hit.serverName,
						tool: hit.toolName,
						description: hit.description,
						readOnlyHint: hit.readOnlyHint,
						destructiveHint: hit.destructiveHint,
						idempotentHint: hit.idempotentHint,
					};
					if (includeSchema) {
						entry.tsSignature = hit.tsSignature;
					}
					return entry;
				}),
				moduleMatches: [...moduleHits],
				enabledServerCount: enabledServers.length,
			};
			if (notFound !== undefined && notFound.length > 0) {
				structuredOutput.notFound = notFound;
			}

			return {
				output: [{ type: "text", text: sections.join("\n\n") }],
				structuredOutput,
			};
		},
	});

	const mcpInvokeTool = defineTool({
		name: "mcp_invoke",
		description:
			"Invoke a tool exposed by a connected MCP server discovered via tool_search. Arguments are validated against the tool's JSON Schema before execution, and write/destructive operations are gated by C1's operator approval boundary.",
		parameters: obj({
			server: str({ description: "Connected MCP serverId from tool_search" }),
			tool: str({ description: "Exact MCP tool name from tool_search" }),
			arguments: opt(map(unknown(), { description: "Tool input arguments matching the tool's JSON Schema" })),
		}),
		structuredOutputSchema: mcpInvokeOutputSchema,
		callers: ["model", "tools"],
		replay: "unsafe",
		execute: async (args, _api, context) => {
			const servers = await deps.getServers();
			const prepared = validateAndPrepareMcpInvokeCall({
				rawArgs: args,
				servers,
				catalog: deps.catalog,
			});
			if (!prepared.ok) {
				return {
					isError: true,
					diagnostics: [{ severity: "error", code: prepared.code, message: prepared.message }],
				};
			}

			const { server, tool, validatedArgs } = prepared;
			const secretBundle = await deps.secrets.getSecret(deps.projectId, server.serverId);
			if (server.hasSecret && secretBundle === undefined) {
				await deps.markServerAuthRequired?.(
					server.serverId,
					"Host-local MCP credentials are missing on this Core host",
				);
				return {
					isError: true,
					diagnostics: [
						{
							severity: "error",
							code: "mcp_auth_required",
							message: `MCP server "${server.serverId}" has no host-local credentials on this Core. Ask the operator to set credentials via mcp.set_secret.`,
						},
					],
				};
			}

			try {
				const result = await deps.clients.callTool(
					mcpServerToConnectConfig(server),
					secretBundle,
					tool.toolName,
					validatedArgs,
					{
						...(context.abortSignal === undefined ? {} : { signal: context.abortSignal }),
					},
				);

				const textParts: string[] = [];
				for (const item of result.content ?? []) {
					if (item.type === "text" && typeof item.text === "string") {
						textParts.push(item.text);
					} else if (item.type === "resource") {
						const res = item.resource;
						if ("text" in res && typeof res.text === "string") {
							textParts.push(`[resource:${res.uri}]\n${res.text}`);
						} else {
							textParts.push(`[resource:${res.uri} (${res.mimeType ?? "binary"})]`);
						}
					} else if (item.type === "resource_link") {
						textParts.push(`[resource_link:${item.uri}${item.name ? ` (${item.name})` : ""}]`);
					} else if (item.type === "image") {
						textParts.push(`[image:${item.mimeType}]`);
					} else if (item.type === "audio") {
						textParts.push(`[audio:${item.mimeType}]`);
					}
				}
				if (textParts.length === 0 && result.structuredContent !== undefined) {
					textParts.push(JSON.stringify(result.structuredContent, null, 2));
				}
				const rawText = textParts.join("\n").trim() || "(empty MCP tool output)";
				const bounded = boundMcpOutputText(rawText);

				if (result.isError === true) {
					return {
						isError: true,
						output: [{ type: "text", text: bounded.text }],
						diagnostics: [
							{
								severity: "error",
								code: "mcp_tool_error",
								message: `MCP tool ${server.serverId}/${tool.toolName} returned an error: ${bounded.text.slice(0, 400)}`,
							},
						],
					};
				}

				return {
					output: [{ type: "text", text: bounded.text }],
					structuredOutput: {
						server: server.serverId,
						tool: tool.toolName,
						text: bounded.text,
						truncated: bounded.truncated,
						...(result.structuredContent === undefined
							? {}
							: { structuredContent: result.structuredContent as JsonValue }),
					},
				};
			} catch (err) {
				const msg = err instanceof Error ? err.message : String(err);
				if (isMcpAuthError(err)) {
					await deps.markServerAuthRequired?.(server.serverId, msg);
					return {
						isError: true,
						diagnostics: [
							{
								severity: "error",
								code: "mcp_auth_required",
								message: `Authentication failed for MCP server "${server.serverId}": ${msg}`,
							},
						],
					};
				}
				return {
					isError: true,
					diagnostics: [
						{
							severity: "error",
							code: "mcp_invoke_failed",
							message: `MCP tool ${server.serverId}/${tool.toolName} failed: ${msg}`,
						},
					],
				};
			}
		},
	});

	return defineExtension({
		name: "c1.mcp",
		tools: [toolSearchTool, mcpInvokeTool],
	});
}
