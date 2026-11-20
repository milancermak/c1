import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { ModelSelection, ProjectSummary } from "./proto/types.js";

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS projects (
	project_id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	workspace_path TEXT NOT NULL,
	owner_id TEXT NOT NULL,
	owner_socket TEXT NOT NULL,
	epoch INTEGER NOT NULL,
	created_at_ms INTEGER NOT NULL,
	updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS preferences (
	key TEXT PRIMARY KEY,
	value_json TEXT NOT NULL,
	updated_at_ms INTEGER NOT NULL
);
`;

interface RawProjectRow {
	project_id: string;
	name: string;
	workspace_path: string;
	owner_id: string;
	owner_socket: string;
	epoch: number;
	created_at_ms: number;
	updated_at_ms: number;
}

function toSummary(row: RawProjectRow): ProjectSummary {
	return {
		projectId: row.project_id,
		name: row.name,
		workspacePath: row.workspace_path,
		ownerId: row.owner_id,
		ownerSocket: row.owner_socket,
		epoch: row.epoch,
		createdAtMs: row.created_at_ms,
		updatedAtMs: row.updated_at_ms,
	};
}

/**
 * Operator-wide profile metadata store (profile.sqlite in OS-native config dir).
 * Never holds API keys, OAuth tokens, or transcripts.
 */
export class ProfileStore {
	private readonly db: DatabaseSync;

	constructor(dbPath: string) {
		mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
		this.db = new DatabaseSync(dbPath, { timeout: 5000 });
		this.db.exec("PRAGMA journal_mode = WAL");
		this.db.exec("PRAGMA synchronous = FULL");
		this.db.exec(SCHEMA_SQL);
	}

	listProjects(): ProjectSummary[] {
		const rows = this.db
			.prepare(
				"SELECT project_id, name, workspace_path, owner_id, owner_socket, epoch, created_at_ms, updated_at_ms FROM projects ORDER BY updated_at_ms DESC",
			)
			.all() as unknown as RawProjectRow[];
		return rows.map(toSummary);
	}

	getProject(projectId: string): ProjectSummary | null {
		const row = this.db
			.prepare(
				"SELECT project_id, name, workspace_path, owner_id, owner_socket, epoch, created_at_ms, updated_at_ms FROM projects WHERE project_id = ?",
			)
			.get(projectId) as unknown as RawProjectRow | undefined;
		return row ? toSummary(row) : null;
	}

	upsertProject(project: {
		readonly projectId: string;
		readonly name: string;
		readonly workspacePath: string;
		readonly ownerId: string;
		readonly ownerSocket: string;
		readonly epoch: number;
	}): ProjectSummary {
		const now = Date.now();
		this.db
			.prepare(
				`INSERT INTO projects (project_id, name, workspace_path, owner_id, owner_socket, epoch, created_at_ms, updated_at_ms)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(project_id) DO UPDATE SET
				   name = excluded.name,
				   workspace_path = excluded.workspace_path,
				   owner_id = CASE WHEN excluded.epoch >= projects.epoch THEN excluded.owner_id ELSE projects.owner_id END,
				   owner_socket = CASE WHEN excluded.epoch >= projects.epoch THEN excluded.owner_socket ELSE projects.owner_socket END,
				   epoch = MAX(projects.epoch, excluded.epoch),
				   updated_at_ms = excluded.updated_at_ms`,
			)
			.run(
				project.projectId,
				project.name,
				project.workspacePath,
				project.ownerId,
				project.ownerSocket,
				project.epoch,
				now,
				now,
			);
		const stored = this.getProject(project.projectId);
		if (!stored) throw new Error(`Failed to load project ${project.projectId} after upsert`);
		return stored;
	}

	deleteProject(projectId: string): boolean {
		const res = this.db.prepare("DELETE FROM projects WHERE project_id = ?").run(projectId);
		return Number(res.changes) > 0;
	}

	getDefaultModel(): ModelSelection | null {
		const row = this.db.prepare("SELECT value_json FROM preferences WHERE key = 'default_model'").get() as
			| { value_json?: string }
			| undefined;
		if (!row?.value_json) return null;
		try {
			const parsed = JSON.parse(row.value_json) as Partial<ModelSelection>;
			if (typeof parsed.provider === "string" && typeof parsed.modelId === "string") {
				return { provider: parsed.provider, modelId: parsed.modelId };
			}
			return null;
		} catch {
			return null;
		}
	}

	setDefaultModel(selection: ModelSelection): void {
		const now = Date.now();
		this.db
			.prepare(
				"INSERT INTO preferences (key, value_json, updated_at_ms) VALUES ('default_model', ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at_ms = excluded.updated_at_ms",
			)
			.run(JSON.stringify(selection), now);
	}

	close(): void {
		try {
			this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
		} finally {
			this.db.close();
		}
	}
}
