import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import type { MemoryEdgeView, MemoryNodeView } from "./proto/types.js";

const MEMORY_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS c1_memory_nodes (
	node_id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	title TEXT NOT NULL,
	body TEXT NOT NULL,
	tags_json TEXT NOT NULL DEFAULT '[]',
	source_chat_id TEXT,
	source_entry_id TEXT,
	created_at_ms INTEGER NOT NULL,
	updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS c1_memory_edges (
	edge_id TEXT PRIMARY KEY,
	from_node_id TEXT NOT NULL,
	to_node_id TEXT NOT NULL,
	relation TEXT NOT NULL,
	created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_c1_memory_edges_from ON c1_memory_edges(from_node_id);
CREATE INDEX IF NOT EXISTS idx_c1_memory_edges_to ON c1_memory_edges(to_node_id);
CREATE VIRTUAL TABLE IF NOT EXISTS c1_memory_fts USING fts5(
	node_id UNINDEXED,
	title,
	body,
	tags,
	kind
);
`;

interface RawMemoryNodeRow {
	node_id: string;
	kind: string;
	title: string;
	body: string;
	tags_json: string;
	source_chat_id: string | null;
	source_entry_id: string | null;
	created_at_ms: number;
	updated_at_ms: number;
}

interface RawMemoryEdgeRow {
	edge_id: string;
	from_node_id: string;
	to_node_id: string;
	relation: string;
	created_at_ms: number;
}

function parseTags(raw: string): string[] {
	try {
		const parsed = JSON.parse(raw) as unknown;
		if (Array.isArray(parsed)) {
			return parsed.filter((v): v is string => typeof v === "string");
		}
	} catch {
		// Fall back to empty tags.
	}
	return [];
}

function sanitizeFtsQuery(input: string): string | null {
	const tokens = input
		.trim()
		.split(/\s+/)
		.map((t) => t.replaceAll('"', "").trim())
		.filter((t) => t.length > 0);
	if (tokens.length === 0) return null;
	return tokens.map((t) => `"${t}"*`).join(" ");
}

function rowToEdge(row: RawMemoryEdgeRow): MemoryEdgeView {
	return {
		edgeId: row.edge_id,
		fromNodeId: row.from_node_id,
		toNodeId: row.to_node_id,
		relation: row.relation,
		createdAtMs: row.created_at_ms,
	};
}

function rowToNode(row: RawMemoryNodeRow, edges: readonly MemoryEdgeView[]): MemoryNodeView {
	return {
		nodeId: row.node_id,
		kind: row.kind,
		title: row.title,
		body: row.body,
		tags: parseTags(row.tags_json),
		...(row.source_chat_id === null ? {} : { sourceChatId: row.source_chat_id }),
		...(row.source_entry_id === null ? {} : { sourceEntryId: row.source_entry_id }),
		createdAtMs: row.created_at_ms,
		updatedAtMs: row.updated_at_ms,
		edges,
	};
}

function hasMemoryTables(db: DatabaseSync): boolean {
	const row = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'c1_memory_nodes'").get() as
		| { name?: string }
		| undefined;
	return Boolean(row?.name);
}

function loadEdgesForNodes(db: DatabaseSync, nodeIds: readonly string[]): Map<string, MemoryEdgeView[]> {
	const map = new Map<string, MemoryEdgeView[]>();
	if (nodeIds.length === 0) return map;
	const placeholders = nodeIds.map(() => "?").join(", ");
	const rows = db
		.prepare(
			`SELECT edge_id, from_node_id, to_node_id, relation, created_at_ms
			 FROM c1_memory_edges
			 WHERE from_node_id IN (${placeholders}) OR to_node_id IN (${placeholders})
			 ORDER BY created_at_ms DESC`,
		)
		.all(...nodeIds, ...nodeIds) as unknown as RawMemoryEdgeRow[];
	for (const row of rows) {
		const edge = rowToEdge(row);
		const fromList = map.get(edge.fromNodeId);
		if (fromList) fromList.push(edge);
		else map.set(edge.fromNodeId, [edge]);
		if (edge.toNodeId !== edge.fromNodeId) {
			const toList = map.get(edge.toNodeId);
			if (toList) toList.push(edge);
			else map.set(edge.toNodeId, [edge]);
		}
	}
	return map;
}

/**
 * Per-project durable SQLite + FTS5 memory store inside `project.sqlite`.
 * Moves atomically with `project.sqlite` across hosts with zero external DB daemon.
 */
export class ProjectMemoryStore {
	private readonly dbPath: string;

	constructor(dbPath: string) {
		this.dbPath = dbPath;
	}

	ensureSchema(): void {
		const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
		try {
			db.exec("PRAGMA journal_mode = WAL");
			db.exec("PRAGMA synchronous = FULL");
			db.exec(MEMORY_SCHEMA_SQL);
		} finally {
			db.close();
		}
	}

	upsertNode(input: {
		readonly nodeId?: string;
		readonly kind: string;
		readonly title: string;
		readonly body: string;
		readonly tags?: readonly string[];
		readonly sourceChatId?: string;
		readonly sourceEntryId?: string;
	}): MemoryNodeView {
		const kind = input.kind.trim() || "fact";
		const title = input.title.trim();
		const body = input.body.trim();
		if (title.length === 0) {
			throw new Error("Memory title must not be empty");
		}
		if (body.length === 0) {
			throw new Error("Memory body must not be empty");
		}
		const nodeId = input.nodeId?.trim() || `mem-${randomUUID().slice(0, 8)}`;
		const tags = (input.tags ?? []).map((t) => t.trim()).filter((t) => t.length > 0);
		const tagsJson = JSON.stringify(tags);
		const tagsSpace = tags.join(" ");
		const now = Date.now();

		const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
		try {
			db.exec("PRAGMA journal_mode = WAL");
			db.exec("PRAGMA synchronous = FULL");
			db.exec(MEMORY_SCHEMA_SQL);
			db.exec("BEGIN IMMEDIATE");
			try {
				const existing = db.prepare("SELECT created_at_ms FROM c1_memory_nodes WHERE node_id = ?").get(nodeId) as
					| { created_at_ms?: number }
					| undefined;
				const createdAtMs = existing?.created_at_ms ?? now;

				db.prepare(
					`INSERT INTO c1_memory_nodes (node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
					 ON CONFLICT(node_id) DO UPDATE SET
					   kind = excluded.kind,
					   title = excluded.title,
					   body = excluded.body,
					   tags_json = excluded.tags_json,
					   source_chat_id = COALESCE(excluded.source_chat_id, c1_memory_nodes.source_chat_id),
					   source_entry_id = COALESCE(excluded.source_entry_id, c1_memory_nodes.source_entry_id),
					   updated_at_ms = excluded.updated_at_ms`,
				).run(
					nodeId,
					kind,
					title,
					body,
					tagsJson,
					input.sourceChatId ?? null,
					input.sourceEntryId ?? null,
					createdAtMs,
					now,
				);

				db.prepare("DELETE FROM c1_memory_fts WHERE node_id = ?").run(nodeId);
				db.prepare("INSERT INTO c1_memory_fts (node_id, title, body, tags, kind) VALUES (?, ?, ?, ?, ?)").run(
					nodeId,
					title,
					body,
					tagsSpace,
					kind,
				);
				db.exec("COMMIT");
			} catch (err) {
				db.exec("ROLLBACK");
				throw err;
			}

			const stored = db
				.prepare(
					"SELECT node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms FROM c1_memory_nodes WHERE node_id = ?",
				)
				.get(nodeId) as unknown as RawMemoryNodeRow;
			const edges = loadEdgesForNodes(db, [nodeId]).get(nodeId) ?? [];
			return rowToNode(stored, edges);
		} finally {
			db.close();
		}
	}

	linkNodes(input: {
		readonly fromNodeId: string;
		readonly toNodeId: string;
		readonly relation: string;
	}): MemoryEdgeView {
		const relation = input.relation.trim() || "relates_to";
		const edgeId = `edge-${randomUUID().slice(0, 8)}`;
		const now = Date.now();
		const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
		try {
			db.exec("PRAGMA journal_mode = WAL");
			db.exec("PRAGMA synchronous = FULL");
			db.exec(MEMORY_SCHEMA_SQL);
			const fromExists = db.prepare("SELECT node_id FROM c1_memory_nodes WHERE node_id = ?").get(input.fromNodeId) as
				| { node_id?: string }
				| undefined;
			const toExists = db.prepare("SELECT node_id FROM c1_memory_nodes WHERE node_id = ?").get(input.toNodeId) as
				| { node_id?: string }
				| undefined;
			if (!fromExists?.node_id || !toExists?.node_id) {
				throw new Error(`Cannot link missing memory node(s): ${input.fromNodeId} -> ${input.toNodeId}`);
			}
			db.prepare(
				"INSERT INTO c1_memory_edges (edge_id, from_node_id, to_node_id, relation, created_at_ms) VALUES (?, ?, ?, ?, ?)",
			).run(edgeId, input.fromNodeId, input.toNodeId, relation, now);
			return {
				edgeId,
				fromNodeId: input.fromNodeId,
				toNodeId: input.toNodeId,
				relation,
				createdAtMs: now,
			};
		} finally {
			db.close();
		}
	}

	deleteNode(nodeId: string): boolean {
		if (!existsSync(this.dbPath)) return false;
		const db = new DatabaseSync(this.dbPath, { timeout: 5000 });
		try {
			if (!hasMemoryTables(db)) return false;
			db.exec("BEGIN IMMEDIATE");
			let changes = 0;
			try {
				const res = db.prepare("DELETE FROM c1_memory_nodes WHERE node_id = ?").run(nodeId);
				changes = Number(res.changes);
				db.prepare("DELETE FROM c1_memory_fts WHERE node_id = ?").run(nodeId);
				db.prepare("DELETE FROM c1_memory_edges WHERE from_node_id = ? OR to_node_id = ?").run(nodeId, nodeId);
				db.exec("COMMIT");
			} catch (err) {
				db.exec("ROLLBACK");
				throw err;
			}
			return changes > 0;
		} finally {
			db.close();
		}
	}

	listNodes(options?: { readonly kind?: string; readonly limit?: number }): MemoryNodeView[] {
		if (!existsSync(this.dbPath)) return [];
		const limit = Math.max(1, Math.min(options?.limit ?? 40, 200));
		const db = new DatabaseSync(this.dbPath, { readOnly: true, timeout: 5000 });
		try {
			if (!hasMemoryTables(db)) return [];
			const rows = options?.kind
				? (db
						.prepare(
							"SELECT node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms FROM c1_memory_nodes WHERE kind = ? ORDER BY updated_at_ms DESC LIMIT ?",
						)
						.all(options.kind, limit) as unknown as RawMemoryNodeRow[])
				: (db
						.prepare(
							"SELECT node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms FROM c1_memory_nodes ORDER BY updated_at_ms DESC LIMIT ?",
						)
						.all(limit) as unknown as RawMemoryNodeRow[]);
			const edgesByNode = loadEdgesForNodes(
				db,
				rows.map((r) => r.node_id),
			);
			return rows.map((row) => rowToNode(row, edgesByNode.get(row.node_id) ?? []));
		} finally {
			db.close();
		}
	}

	search(query: string, options?: { readonly kind?: string; readonly limit?: number }): MemoryNodeView[] {
		const ftsQuery = sanitizeFtsQuery(query);
		if (ftsQuery === null) {
			return this.listNodes(options);
		}
		if (!existsSync(this.dbPath)) return [];
		const limit = Math.max(1, Math.min(options?.limit ?? 25, 100));
		const db = new DatabaseSync(this.dbPath, { readOnly: true, timeout: 5000 });
		try {
			if (!hasMemoryTables(db)) return [];
			const sql = options?.kind
				? `SELECT n.node_id, n.kind, n.title, n.body, n.tags_json, n.source_chat_id, n.source_entry_id, n.created_at_ms, n.updated_at_ms
				   FROM c1_memory_fts f
				   JOIN c1_memory_nodes n ON n.node_id = f.node_id
				   WHERE c1_memory_fts MATCH ? AND n.kind = ?
				   ORDER BY bm25(c1_memory_fts), n.updated_at_ms DESC
				   LIMIT ?`
				: `SELECT n.node_id, n.kind, n.title, n.body, n.tags_json, n.source_chat_id, n.source_entry_id, n.created_at_ms, n.updated_at_ms
				   FROM c1_memory_fts f
				   JOIN c1_memory_nodes n ON n.node_id = f.node_id
				   WHERE c1_memory_fts MATCH ?
				   ORDER BY bm25(c1_memory_fts), n.updated_at_ms DESC
				   LIMIT ?`;
			const rows = (options?.kind
				? db.prepare(sql).all(ftsQuery, options.kind, limit)
				: db.prepare(sql).all(ftsQuery, limit)) as unknown as RawMemoryNodeRow[];
			const edgesByNode = loadEdgesForNodes(
				db,
				rows.map((r) => r.node_id),
			);
			return rows.map((row) => rowToNode(row, edgesByNode.get(row.node_id) ?? []));
		} finally {
			db.close();
		}
	}
}
