import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { renderToolSample } from "@earendil-works/pi-codemode/declarations";
import type { Tool as McpSdkTool } from "@modelcontextprotocol/client";

const MCP_CATALOG_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS c1_mcp_tools (
	tool_key TEXT PRIMARY KEY,
	server_id TEXT NOT NULL,
	server_name TEXT NOT NULL,
	tool_name TEXT NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	input_schema_json TEXT NOT NULL,
	output_schema_json TEXT,
	annotations_json TEXT NOT NULL DEFAULT '{}',
	ts_signature TEXT NOT NULL,
	schema_hash TEXT NOT NULL,
	read_only_hint INTEGER NOT NULL DEFAULT 0,
	destructive_hint INTEGER NOT NULL DEFAULT 0,
	idempotent_hint INTEGER NOT NULL DEFAULT 0,
	open_world_hint INTEGER NOT NULL DEFAULT 1,
	updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_c1_mcp_tools_server ON c1_mcp_tools(server_id);
CREATE VIRTUAL TABLE IF NOT EXISTS c1_mcp_tools_fts USING fts5(
	tool_key UNINDEXED,
	server_id,
	tool_name_tokens,
	description,
	param_tokens,
	tokenize='porter unicode61'
);
`;

export interface CatalogToolRecord {
	readonly toolKey: string;
	readonly serverId: string;
	readonly serverName: string;
	readonly toolName: string;
	readonly title: string;
	readonly description: string;
	readonly inputSchema: Record<string, unknown>;
	readonly outputSchema?: Record<string, unknown>;
	readonly annotations: {
		readonly title?: string;
		readonly readOnlyHint?: boolean;
		readonly destructiveHint?: boolean;
		readonly idempotentHint?: boolean;
		readonly openWorldHint?: boolean;
	};
	readonly tsSignature: string;
	readonly schemaHash: string;
	readonly readOnlyHint: boolean;
	readonly destructiveHint: boolean;
	readonly idempotentHint: boolean;
	readonly openWorldHint: boolean;
	readonly updatedAtMs: number;
}

export interface ServerCatalogDiff {
	readonly toolCount: number;
	readonly catalogDigest: string;
	readonly previousCatalogDigest: string | null;
	readonly addedTools: readonly string[];
	readonly removedTools: readonly string[];
	readonly modifiedTools: readonly string[];
	readonly changed: boolean;
}

interface RawCatalogToolRow {
	tool_key: string;
	server_id: string;
	server_name: string;
	tool_name: string;
	title: string;
	description: string;
	input_schema_json: string;
	output_schema_json: string | null;
	annotations_json: string;
	ts_signature: string;
	schema_hash: string;
	read_only_hint: number;
	destructive_hint: number;
	idempotent_hint: number;
	open_world_hint: number;
	updated_at_ms: number;
}

function canonicalize(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(canonicalize);
	if (value !== null && typeof value === "object") {
		const out: Record<string, unknown> = {};
		for (const key of Object.keys(value as Record<string, unknown>).sort()) {
			const v = (value as Record<string, unknown>)[key];
			if (v !== undefined) out[key] = canonicalize(v);
		}
		return out;
	}
	return value;
}

function sha256Hex(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

export function makeCatalogToolKey(serverId: string, toolName: string): string {
	return `${serverId}::${toolName}`;
}

/**
 * Splits camelCase, PascalCase, acronyms (HTTPResponse), snake_case, kebab-case, and dot/slash
 * identifiers into space-separated search tokens while preserving the original identifier.
 */
export function splitIdentifierTokens(raw: string): string {
	const trimmed = raw.trim();
	if (trimmed.length === 0) return "";
	const split = trimmed
		.replace(/([a-z0-9])([A-Z])/g, "$1 $2")
		.replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
		.replace(/[_\-./:\\]+/g, " ")
		.replace(/\s+/g, " ")
		.trim();
	return split.toLowerCase() === trimmed.toLowerCase() ? split : `${split} ${trimmed}`;
}

function extractParamTokens(schema: Record<string, unknown>): string {
	const parts: string[] = [];
	const visit = (node: unknown, depth: number): void => {
		if (depth > 4 || node === null || typeof node !== "object" || Array.isArray(node)) return;
		const rec = node as Record<string, unknown>;
		const props = rec.properties;
		if (props !== null && typeof props === "object" && !Array.isArray(props)) {
			for (const [propName, propSchema] of Object.entries(props as Record<string, unknown>)) {
				parts.push(splitIdentifierTokens(propName));
				if (propSchema !== null && typeof propSchema === "object" && !Array.isArray(propSchema)) {
					const desc = (propSchema as Record<string, unknown>).description;
					if (typeof desc === "string" && desc.trim().length > 0) {
						parts.push(desc.trim().slice(0, 160));
					}
					visit(propSchema, depth + 1);
				}
			}
		}
		if (rec.items !== undefined) {
			visit(rec.items, depth + 1);
		}
	};
	visit(schema, 0);
	return parts.join(" ").slice(0, 4000);
}

export function computeMcpToolSchemaHash(tool: {
	readonly name: string;
	readonly title?: string;
	readonly description?: string;
	readonly inputSchema: Record<string, unknown>;
	readonly outputSchema?: Record<string, unknown>;
	readonly annotations?: Record<string, unknown>;
}): string {
	return sha256Hex(
		JSON.stringify(
			canonicalize({
				v: "c1.mcp.tool/1",
				name: tool.name,
				title: tool.title ?? "",
				description: tool.description ?? "",
				inputSchema: tool.inputSchema,
				outputSchema: tool.outputSchema ?? null,
				annotations: tool.annotations ?? {},
			}),
		),
	);
}

export function computeServerCatalogDigest(
	tools: readonly { readonly name: string; readonly schemaHash: string }[],
): string {
	const sorted = [...tools]
		.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
		.map((t) => [t.name, t.schemaHash]);
	return sha256Hex(JSON.stringify({ v: "c1.mcp.catalog/1", tools: sorted }));
}

function renderCatalogSignature(tool: {
	readonly name: string;
	readonly description: string;
	readonly inputSchema: Record<string, unknown>;
	readonly outputSchema?: Record<string, unknown>;
}): string {
	try {
		return renderToolSample(
			{
				name: tool.name,
				description: tool.description,
				inputSchema: tool.inputSchema as never,
				...(tool.outputSchema === undefined ? {} : { outputSchema: tool.outputSchema as never }),
			},
			{ inputMaxChars: 2400 },
		).trim();
	} catch {
		return `${tool.name}(args: Record<string, unknown>): Promise<unknown>;`;
	}
}

function buildFtsQueries(rawQuery: string): { readonly primary: string; readonly fallback: string | null } | null {
	const expanded = splitIdentifierTokens(rawQuery);
	const rawTokens = expanded
		.toLowerCase()
		.split(/[^\p{L}\p{N}]+/u)
		.map((t) => t.trim())
		.filter((t) => t.length > 0);
	const uniqueTokens = [...new Set(rawTokens)].slice(0, 12);
	if (uniqueTokens.length === 0) return null;
	const terms = uniqueTokens.map((t) => `"${t}"*`);
	return {
		primary: terms.join(" "),
		fallback: terms.length >= 2 ? terms.join(" OR ") : null,
	};
}

function hasCatalogTables(db: DatabaseSync): boolean {
	const row = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'c1_mcp_tools'").get() as
		| { name?: string }
		| undefined;
	return Boolean(row?.name);
}

function rowToCatalogTool(row: RawCatalogToolRow): CatalogToolRecord {
	let inputSchema: Record<string, unknown> = { type: "object", properties: {} };
	try {
		const parsed = JSON.parse(row.input_schema_json) as unknown;
		if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
			inputSchema = parsed as Record<string, unknown>;
		}
	} catch {
		// Fall back to empty object schema.
	}
	let outputSchema: Record<string, unknown> | undefined;
	if (row.output_schema_json !== null) {
		try {
			const parsed = JSON.parse(row.output_schema_json) as unknown;
			if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
				outputSchema = parsed as Record<string, unknown>;
			}
		} catch {
			outputSchema = undefined;
		}
	}
	let annotations: CatalogToolRecord["annotations"] = {};
	try {
		const parsed = JSON.parse(row.annotations_json) as unknown;
		if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
			annotations = parsed as CatalogToolRecord["annotations"];
		}
	} catch {
		annotations = {};
	}
	return {
		toolKey: row.tool_key,
		serverId: row.server_id,
		serverName: row.server_name,
		toolName: row.tool_name,
		title: row.title,
		description: row.description,
		inputSchema,
		...(outputSchema === undefined ? {} : { outputSchema }),
		annotations,
		tsSignature: row.ts_signature,
		schemaHash: row.schema_hash,
		readOnlyHint: row.read_only_hint === 1,
		destructiveHint: row.destructive_hint === 1,
		idempotentHint: row.idempotent_hint === 1,
		openWorldHint: row.open_world_hint === 1,
		updatedAtMs: row.updated_at_ms,
	};
}

/**
 * Per-project SQLite FTS5 MCP tool catalog inside `project.sqlite`.
 * Keeps tool discovery instant (<1ms), offline-ready across restarts and `project.move`,
 * and detects tool schema mutations ("rug pulls") deterministically on every sync.
 */
export class McpCatalogStore {
	private readonly dbPath: string;

	constructor(dbPath: string) {
		this.dbPath = dbPath;
	}

	ensureSchema(): void {
		const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
		try {
			db.exec("PRAGMA journal_mode = WAL");
			db.exec("PRAGMA synchronous = FULL");
			db.exec(MCP_CATALOG_SCHEMA_SQL);
		} finally {
			db.close();
		}
	}

	replaceServerTools(serverId: string, serverName: string, tools: readonly McpSdkTool[]): ServerCatalogDiff {
		const now = Date.now();
		const dedupedByName = new Map<string, McpSdkTool>();
		for (const t of tools) {
			if (typeof t.name !== "string") continue;
			const trimmedName = t.name.trim();
			if (trimmedName.length === 0) continue;
			dedupedByName.set(trimmedName, t);
		}
		const normalized = [...dedupedByName.values()]
			.map((tool) => {
				const name = tool.name.trim();
				const title = typeof tool.title === "string" ? tool.title.trim() : (tool.annotations?.title?.trim() ?? "");
				const description = typeof tool.description === "string" ? tool.description.trim() : "";
				const rawInput =
					tool.inputSchema !== null && typeof tool.inputSchema === "object" && !Array.isArray(tool.inputSchema)
						? (tool.inputSchema as Record<string, unknown>)
						: { type: "object", properties: {} };
				const rawOutput =
					tool.outputSchema !== null && typeof tool.outputSchema === "object" && !Array.isArray(tool.outputSchema)
						? (tool.outputSchema as Record<string, unknown>)
						: undefined;
				const annotations: Record<string, unknown> =
					tool.annotations !== null && typeof tool.annotations === "object"
						? (tool.annotations as Record<string, unknown>)
						: {};
				const readOnlyHint = tool.annotations?.readOnlyHint === true;
				const destructiveHint = tool.annotations?.destructiveHint === true;
				const idempotentHint = tool.annotations?.idempotentHint === true;
				const openWorldHint = tool.annotations?.openWorldHint !== false;
				const schemaHash = computeMcpToolSchemaHash({
					name,
					title,
					description,
					inputSchema: rawInput,
					...(rawOutput === undefined ? {} : { outputSchema: rawOutput }),
					annotations,
				});
				const tsSignature = renderCatalogSignature({
					name,
					description,
					inputSchema: rawInput,
					...(rawOutput === undefined ? {} : { outputSchema: rawOutput }),
				});
				return {
					toolKey: makeCatalogToolKey(serverId, name),
					name,
					title,
					description,
					inputSchema: rawInput,
					outputSchema: rawOutput,
					annotations,
					readOnlyHint,
					destructiveHint,
					idempotentHint,
					openWorldHint,
					schemaHash,
					tsSignature,
				};
			})
			.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

		const catalogDigest = computeServerCatalogDigest(
			normalized.map((t) => ({ name: t.name, schemaHash: t.schemaHash })),
		);

		const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
		try {
			db.exec("PRAGMA journal_mode = WAL");
			db.exec("PRAGMA synchronous = FULL");
			db.exec(MCP_CATALOG_SCHEMA_SQL);
			db.exec("BEGIN IMMEDIATE");
			try {
				const prevRows = db
					.prepare("SELECT tool_name, schema_hash FROM c1_mcp_tools WHERE server_id = ?")
					.all(serverId) as unknown as { tool_name: string; schema_hash: string }[];
				const prevByName = new Map(prevRows.map((r) => [r.tool_name, r.schema_hash]));
				const previousCatalogDigest =
					prevRows.length === 0
						? null
						: computeServerCatalogDigest(prevRows.map((r) => ({ name: r.tool_name, schemaHash: r.schema_hash })));

				const nextNames = new Set(normalized.map((t) => t.name));
				const addedTools: string[] = [];
				const modifiedTools: string[] = [];
				const removedTools: string[] = [];

				for (const item of normalized) {
					const prevHash = prevByName.get(item.name);
					if (prevHash === undefined) addedTools.push(item.name);
					else if (prevHash !== item.schemaHash) modifiedTools.push(item.name);
				}
				for (const prevName of prevByName.keys()) {
					if (!nextNames.has(prevName)) removedTools.push(prevName);
				}
				removedTools.sort();

				db.prepare(
					"DELETE FROM c1_mcp_tools_fts WHERE tool_key IN (SELECT tool_key FROM c1_mcp_tools WHERE server_id = ?)",
				).run(serverId);
				db.prepare("DELETE FROM c1_mcp_tools WHERE server_id = ?").run(serverId);

				const insertRow = db.prepare(
					`INSERT INTO c1_mcp_tools (
						tool_key, server_id, server_name, tool_name, title, description,
						input_schema_json, output_schema_json, annotations_json, ts_signature,
						schema_hash, read_only_hint, destructive_hint, idempotent_hint, open_world_hint, updated_at_ms
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				);
				const insertFts = db.prepare(
					`INSERT INTO c1_mcp_tools_fts (
						tool_key, server_id, tool_name_tokens, description, param_tokens
					) VALUES (?, ?, ?, ?, ?)`,
				);

				const serverTokens = `${splitIdentifierTokens(serverId)} ${splitIdentifierTokens(serverName)}`.trim();
				for (const item of normalized) {
					insertRow.run(
						item.toolKey,
						serverId,
						serverName,
						item.name,
						item.title,
						item.description,
						JSON.stringify(item.inputSchema),
						item.outputSchema === undefined ? null : JSON.stringify(item.outputSchema),
						JSON.stringify(item.annotations),
						item.tsSignature,
						item.schemaHash,
						item.readOnlyHint ? 1 : 0,
						item.destructiveHint ? 1 : 0,
						item.idempotentHint ? 1 : 0,
						item.openWorldHint ? 1 : 0,
						now,
					);
					const nameTokens = [splitIdentifierTokens(item.name), item.title ? splitIdentifierTokens(item.title) : ""]
						.filter((s) => s.length > 0)
						.join(" ");
					const paramTokens = extractParamTokens(item.inputSchema);
					insertFts.run(item.toolKey, serverTokens, nameTokens, item.description, paramTokens);
				}
				db.exec("COMMIT");

				const changed = previousCatalogDigest !== null && previousCatalogDigest !== catalogDigest;
				return {
					toolCount: normalized.length,
					catalogDigest,
					previousCatalogDigest,
					addedTools,
					removedTools,
					modifiedTools,
					changed,
				};
			} catch (err) {
				db.exec("ROLLBACK");
				throw err;
			}
		} finally {
			db.close();
		}
	}

	deleteServerTools(serverId: string): number {
		if (!existsSync(this.dbPath)) return 0;
		const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
		try {
			if (!hasCatalogTables(db)) return 0;
			db.exec("BEGIN IMMEDIATE");
			try {
				db.prepare(
					"DELETE FROM c1_mcp_tools_fts WHERE tool_key IN (SELECT tool_key FROM c1_mcp_tools WHERE server_id = ?)",
				).run(serverId);
				const res = db.prepare("DELETE FROM c1_mcp_tools WHERE server_id = ?").run(serverId);
				db.exec("COMMIT");
				return Number(res.changes);
			} catch (err) {
				db.exec("ROLLBACK");
				throw err;
			}
		} finally {
			db.close();
		}
	}

	getTool(serverId: string, toolName: string): CatalogToolRecord | undefined {
		if (!existsSync(this.dbPath)) return undefined;
		const db = new DatabaseSync(this.dbPath, { readOnly: true, timeout: 5000 });
		try {
			if (!hasCatalogTables(db)) return undefined;
			const row = db
				.prepare("SELECT * FROM c1_mcp_tools WHERE tool_key = ?")
				.get(makeCatalogToolKey(serverId, toolName)) as unknown as RawCatalogToolRow | undefined;
			return row === undefined ? undefined : rowToCatalogTool(row);
		} finally {
			db.close();
		}
	}

	findToolsByName(toolName: string, enabledServerIds: readonly string[], limit = 5): CatalogToolRecord[] {
		if (!existsSync(this.dbPath) || enabledServerIds.length === 0) return [];
		const trimmed = toolName.trim();
		if (trimmed.length === 0) return [];
		const clampedLimit = Math.max(1, Math.min(limit, 25));
		const db = new DatabaseSync(this.dbPath, { readOnly: true, timeout: 5000 });
		try {
			if (!hasCatalogTables(db)) return [];
			const placeholders = enabledServerIds.map(() => "?").join(", ");
			const rows = db
				.prepare(
					`SELECT * FROM c1_mcp_tools WHERE tool_name = ? AND server_id IN (${placeholders}) ORDER BY server_id ASC LIMIT ?`,
				)
				.all(trimmed, ...enabledServerIds, clampedLimit) as unknown as RawCatalogToolRow[];
			return rows.map(rowToCatalogTool);
		} finally {
			db.close();
		}
	}

	listServerTools(serverId: string, limit = 50): CatalogToolRecord[] {
		if (!existsSync(this.dbPath)) return [];
		const clampedLimit = Math.max(1, Math.min(limit, 200));
		const db = new DatabaseSync(this.dbPath, { readOnly: true, timeout: 5000 });
		try {
			if (!hasCatalogTables(db)) return [];
			const rows = db
				.prepare("SELECT * FROM c1_mcp_tools WHERE server_id = ? ORDER BY tool_name ASC LIMIT ?")
				.all(serverId, clampedLimit) as unknown as RawCatalogToolRow[];
			return rows.map(rowToCatalogTool);
		} finally {
			db.close();
		}
	}

	search(
		query: string,
		options?: {
			readonly serverId?: string;
			readonly enabledServerIds?: readonly string[];
			readonly limit?: number;
		},
	): CatalogToolRecord[] {
		if (!existsSync(this.dbPath)) return [];
		const limit = Math.max(1, Math.min(options?.limit ?? 8, 25));
		const enabled = options?.enabledServerIds;
		if (enabled !== undefined && enabled.length === 0) return [];
		if (options?.serverId !== undefined && enabled !== undefined && !enabled.includes(options.serverId)) {
			return [];
		}

		const db = new DatabaseSync(this.dbPath, { readOnly: true, timeout: 5000 });
		try {
			if (!hasCatalogTables(db)) return [];

			const trimmed = query.trim();
			const filterClauses: string[] = [];
			const filterParams: (string | number)[] = [];
			if (options?.serverId !== undefined) {
				filterClauses.push("t.server_id = ?");
				filterParams.push(options.serverId);
			} else if (enabled !== undefined) {
				filterClauses.push(`t.server_id IN (${enabled.map(() => "?").join(", ")})`);
				filterParams.push(...enabled);
			}

			if (trimmed.length === 0 || trimmed === "*") {
				const whereSql = filterClauses.length > 0 ? `WHERE ${filterClauses.join(" AND ")}` : "";
				const rows = db
					.prepare(`SELECT t.* FROM c1_mcp_tools t ${whereSql} ORDER BY t.server_id ASC, t.tool_name ASC LIMIT ?`)
					.all(...filterParams, limit) as unknown as RawCatalogToolRow[];
				return rows.map(rowToCatalogTool);
			}

			const fts = buildFtsQueries(trimmed);
			if (fts === null) {
				return [];
			}

			const runFts = (matchExpr: string): RawCatalogToolRow[] => {
				const extraWhere = filterClauses.length > 0 ? `AND ${filterClauses.join(" AND ")}` : "";
				const sql = `
					SELECT t.*
					FROM c1_mcp_tools_fts f
					JOIN c1_mcp_tools t ON t.tool_key = f.tool_key
					WHERE c1_mcp_tools_fts MATCH ? ${extraWhere}
					ORDER BY bm25(c1_mcp_tools_fts, 0.0, 2.0, 5.0, 1.5, 0.75), t.server_id ASC, t.tool_name ASC
					LIMIT ?
				`;
				return db.prepare(sql).all(matchExpr, ...filterParams, limit) as unknown as RawCatalogToolRow[];
			};

			let rows = runFts(fts.primary);
			if (rows.length === 0 && fts.fallback !== null) {
				rows = runFts(fts.fallback);
			}
			return rows.map(rowToCatalogTool);
		} finally {
			db.close();
		}
	}
}
