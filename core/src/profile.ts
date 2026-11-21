import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
	HostEntry,
	ModelSelection,
	OperatorPreferenceView,
	PreferenceEntry,
	ProjectSummary,
} from "./proto/types.js";

const OP_PREF_PREFIX = "op_pref:";
const EXPLAIN_COUNT_KEY = "sys:explain_count";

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
CREATE TABLE IF NOT EXISTS hosts (
	host_id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	kind TEXT NOT NULL CHECK (kind IN ('core', 'executor')),
	endpoint TEXT NOT NULL,
	updated_at_ms INTEGER NOT NULL,
	writer_host_id TEXT NOT NULL,
	deleted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS preferences (
	key TEXT PRIMARY KEY,
	value_json TEXT NOT NULL,
	updated_at_ms INTEGER NOT NULL,
	writer_host_id TEXT NOT NULL DEFAULT '',
	deleted INTEGER NOT NULL DEFAULT 0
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

interface RawHostRow {
	host_id: string;
	name: string;
	kind: "core" | "executor";
	endpoint: string;
	updated_at_ms: number;
	writer_host_id: string;
	deleted: number;
}

interface RawPreferenceRow {
	key: string;
	value_json: string;
	updated_at_ms: number;
	writer_host_id: string;
	deleted: number;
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

function toHost(row: RawHostRow): HostEntry {
	return {
		hostId: row.host_id,
		name: row.name,
		kind: row.kind,
		endpoint: row.endpoint,
		updatedAtMs: row.updated_at_ms,
		writerHostId: row.writer_host_id,
		deleted: row.deleted !== 0,
	};
}

function toPreference(row: RawPreferenceRow): PreferenceEntry {
	return {
		key: row.key,
		valueJson: row.value_json,
		updatedAtMs: row.updated_at_ms,
		writerHostId: row.writer_host_id,
		deleted: row.deleted !== 0,
	};
}

function lwwWins(
	incomingUpdatedAtMs: number,
	incomingWriter: string,
	existingUpdatedAtMs: number,
	existingWriter: string,
): boolean {
	if (incomingUpdatedAtMs !== existingUpdatedAtMs) {
		return incomingUpdatedAtMs > existingUpdatedAtMs;
	}
	return incomingWriter > existingWriter;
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
		this.migrateLegacyColumns();
	}

	private migrateLegacyColumns(): void {
		const cols = this.db.prepare("PRAGMA table_info(preferences)").all() as unknown as Array<{ name: string }>;
		const names = new Set(cols.map((c) => c.name));
		if (!names.has("writer_host_id")) {
			this.db.exec("ALTER TABLE preferences ADD COLUMN writer_host_id TEXT NOT NULL DEFAULT ''");
		}
		if (!names.has("deleted")) {
			this.db.exec("ALTER TABLE preferences ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0");
		}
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
		readonly createdAtMs?: number;
		readonly updatedAtMs?: number;
	}): ProjectSummary {
		const now = Date.now();
		const createdAtMs = project.createdAtMs ?? now;
		const updatedAtMs = project.updatedAtMs ?? now;
		const existing = this.getProject(project.projectId);
		if (existing !== null) {
			// Strictly monotonic epoch wins for project directory ownership; stale epochs never revert ownership.
			const incomingWins =
				project.epoch > existing.epoch ||
				(project.epoch === existing.epoch &&
					(updatedAtMs > existing.updatedAtMs ||
						(updatedAtMs === existing.updatedAtMs && project.ownerId >= existing.ownerId)));
			if (!incomingWins) {
				return existing;
			}
		}
		this.db
			.prepare(
				`INSERT INTO projects (project_id, name, workspace_path, owner_id, owner_socket, epoch, created_at_ms, updated_at_ms)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(project_id) DO UPDATE SET
				   name = excluded.name,
				   workspace_path = excluded.workspace_path,
				   owner_id = excluded.owner_id,
				   owner_socket = excluded.owner_socket,
				   epoch = excluded.epoch,
				   updated_at_ms = excluded.updated_at_ms`,
			)
			.run(
				project.projectId,
				project.name,
				project.workspacePath,
				project.ownerId,
				project.ownerSocket,
				project.epoch,
				createdAtMs,
				updatedAtMs,
			);
		const stored = this.getProject(project.projectId);
		if (!stored) throw new Error(`Failed to load project ${project.projectId} after upsert`);
		return stored;
	}

	deleteProject(projectId: string): boolean {
		const res = this.db.prepare("DELETE FROM projects WHERE project_id = ?").run(projectId);
		return Number(res.changes) > 0;
	}

	listHosts(includeDeleted = false): HostEntry[] {
		const sql = includeDeleted
			? "SELECT host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted FROM hosts ORDER BY name ASC"
			: "SELECT host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted FROM hosts WHERE deleted = 0 ORDER BY name ASC";
		const rows = this.db.prepare(sql).all() as unknown as RawHostRow[];
		return rows.map(toHost);
	}

	getHost(hostId: string): HostEntry | null {
		const row = this.db
			.prepare(
				"SELECT host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted FROM hosts WHERE host_id = ?",
			)
			.get(hostId) as unknown as RawHostRow | undefined;
		return row ? toHost(row) : null;
	}

	upsertHost(host: {
		readonly hostId: string;
		readonly name: string;
		readonly kind: "core" | "executor";
		readonly endpoint: string;
		readonly writerHostId: string;
		readonly updatedAtMs?: number;
		readonly deleted?: boolean;
	}): HostEntry {
		const updatedAtMs = host.updatedAtMs ?? Date.now();
		const deleted = host.deleted === true;
		const existing = this.getHost(host.hostId);
		if (
			existing !== null &&
			!lwwWins(updatedAtMs, host.writerHostId, existing.updatedAtMs, existing.writerHostId) &&
			!(updatedAtMs === existing.updatedAtMs && host.writerHostId === existing.writerHostId)
		) {
			return existing;
		}
		this.db
			.prepare(
				`INSERT INTO hosts (host_id, name, kind, endpoint, updated_at_ms, writer_host_id, deleted)
				 VALUES (?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(host_id) DO UPDATE SET
				   name = excluded.name,
				   kind = excluded.kind,
				   endpoint = excluded.endpoint,
				   updated_at_ms = excluded.updated_at_ms,
				   writer_host_id = excluded.writer_host_id,
				   deleted = excluded.deleted`,
			)
			.run(host.hostId, host.name, host.kind, host.endpoint, updatedAtMs, host.writerHostId, deleted ? 1 : 0);
		const stored = this.getHost(host.hostId);
		if (!stored) throw new Error(`Failed to load host ${host.hostId} after upsert`);
		return stored;
	}

	deleteHost(hostId: string, writerHostId: string): boolean {
		const existing = this.getHost(hostId);
		if (existing === null || existing.deleted) return false;
		const updatedAtMs = Math.max(Date.now(), existing.updatedAtMs + 1);
		this.upsertHost({
			hostId: existing.hostId,
			name: existing.name,
			kind: existing.kind,
			endpoint: existing.endpoint,
			writerHostId,
			updatedAtMs,
			deleted: true,
		});
		return true;
	}

	listPreferences(includeDeleted = false): PreferenceEntry[] {
		const sql = includeDeleted
			? "SELECT key, value_json, updated_at_ms, writer_host_id, deleted FROM preferences ORDER BY key ASC"
			: "SELECT key, value_json, updated_at_ms, writer_host_id, deleted FROM preferences WHERE deleted = 0 ORDER BY key ASC";
		const rows = this.db.prepare(sql).all() as unknown as RawPreferenceRow[];
		return rows.map(toPreference);
	}

	private getPreference(key: string): PreferenceEntry | null {
		const row = this.db
			.prepare("SELECT key, value_json, updated_at_ms, writer_host_id, deleted FROM preferences WHERE key = ?")
			.get(key) as unknown as RawPreferenceRow | undefined;
		return row ? toPreference(row) : null;
	}

	upsertPreference(entry: {
		readonly key: string;
		readonly valueJson: string;
		readonly writerHostId: string;
		readonly updatedAtMs?: number;
		readonly deleted?: boolean;
	}): void {
		const updatedAtMs = entry.updatedAtMs ?? Date.now();
		const deleted = entry.deleted === true;
		const existing = this.getPreference(entry.key);
		if (
			existing !== null &&
			!lwwWins(updatedAtMs, entry.writerHostId, existing.updatedAtMs, existing.writerHostId) &&
			!(updatedAtMs === existing.updatedAtMs && entry.writerHostId === existing.writerHostId)
		) {
			return;
		}
		this.db
			.prepare(
				`INSERT INTO preferences (key, value_json, updated_at_ms, writer_host_id, deleted)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(key) DO UPDATE SET
				   value_json = excluded.value_json,
				   updated_at_ms = excluded.updated_at_ms,
				   writer_host_id = excluded.writer_host_id,
				   deleted = excluded.deleted`,
			)
			.run(entry.key, entry.valueJson, updatedAtMs, entry.writerHostId, deleted ? 1 : 0);
	}

	getDefaultModel(): ModelSelection | null {
		const row = this.getPreference("default_model");
		if (row === null || row.deleted) return null;
		try {
			const parsed = JSON.parse(row.valueJson) as Partial<ModelSelection>;
			if (typeof parsed.provider === "string" && typeof parsed.modelId === "string") {
				return { provider: parsed.provider, modelId: parsed.modelId };
			}
			return null;
		} catch {
			return null;
		}
	}

	setDefaultModel(selection: ModelSelection, writerHostId = "local"): void {
		const existing = this.getPreference("default_model");
		const updatedAtMs = Math.max(Date.now(), (existing?.updatedAtMs ?? 0) + 1);
		this.upsertPreference({
			key: "default_model",
			valueJson: JSON.stringify(selection),
			writerHostId,
			updatedAtMs,
			deleted: false,
		});
	}

	listOperatorPreferences(): OperatorPreferenceView[] {
		const out: OperatorPreferenceView[] = [];
		for (const row of this.listPreferences(false)) {
			if (!row.key.startsWith(OP_PREF_PREFIX)) continue;
			const shortKey = row.key.slice(OP_PREF_PREFIX.length);
			try {
				const parsed = JSON.parse(row.valueJson) as {
					label?: string;
					value?: string;
					category?: "communication" | "general";
				};
				if (typeof parsed.value !== "string") continue;
				out.push({
					key: shortKey,
					label: typeof parsed.label === "string" && parsed.label.trim().length > 0 ? parsed.label : shortKey,
					value: parsed.value,
					category: parsed.category === "general" ? "general" : "communication",
					updatedAtMs: row.updatedAtMs,
				});
			} catch {
				// Ignore malformed preference payload.
			}
		}
		return out.sort((a, b) => b.updatedAtMs - a.updatedAtMs);
	}

	upsertOperatorPreference(input: {
		readonly key: string;
		readonly label: string;
		readonly value: string;
		readonly category?: "communication" | "general";
		readonly writerHostId: string;
	}): OperatorPreferenceView {
		const fullKey = `${OP_PREF_PREFIX}${input.key}`;
		const existing = this.getPreference(fullKey);
		const updatedAtMs = Math.max(Date.now(), (existing?.updatedAtMs ?? 0) + 1);
		const category = input.category === "general" ? "general" : "communication";
		this.upsertPreference({
			key: fullKey,
			valueJson: JSON.stringify({
				label: input.label,
				value: input.value,
				category,
			}),
			writerHostId: input.writerHostId,
			updatedAtMs,
			deleted: false,
		});
		return {
			key: input.key,
			label: input.label,
			value: input.value,
			category,
			updatedAtMs,
		};
	}

	deleteOperatorPreference(key: string, writerHostId: string): boolean {
		const fullKey = `${OP_PREF_PREFIX}${key}`;
		const existing = this.getPreference(fullKey);
		if (existing === null || existing.deleted) return false;
		const updatedAtMs = Math.max(Date.now(), existing.updatedAtMs + 1);
		this.upsertPreference({
			key: fullKey,
			valueJson: existing.valueJson,
			writerHostId,
			updatedAtMs,
			deleted: true,
		});
		return true;
	}

	incrementExplainCount(writerHostId: string): number {
		const existing = this.getPreference(EXPLAIN_COUNT_KEY);
		let prev = 0;
		if (existing !== null && !existing.deleted) {
			try {
				const parsed = JSON.parse(existing.valueJson) as { count?: number };
				if (typeof parsed.count === "number" && Number.isFinite(parsed.count)) {
					prev = parsed.count;
				}
			} catch {
				prev = 0;
			}
		}
		const next = prev + 1;
		const updatedAtMs = Math.max(Date.now(), (existing?.updatedAtMs ?? 0) + 1);
		this.upsertPreference({
			key: EXPLAIN_COUNT_KEY,
			valueJson: JSON.stringify({ count: next }),
			writerHostId,
			updatedAtMs,
			deleted: false,
		});
		return next;
	}

	/**
	 * Deterministic conflict-free merge for peer-to-peer `profile.sync`:
	 * - Projects: strictly highest epoch wins (tie-broken by updatedAtMs, ownerId).
	 * - Hosts & preferences: LWW with tombstones by (updatedAtMs, writerHostId).
	 */
	mergeSync(remote: {
		readonly projects: readonly ProjectSummary[];
		readonly hosts: readonly HostEntry[];
		readonly preferences: readonly PreferenceEntry[];
	}): {
		readonly projects: ProjectSummary[];
		readonly hosts: HostEntry[];
		readonly preferences: PreferenceEntry[];
	} {
		this.db.exec("BEGIN IMMEDIATE");
		try {
			for (const proj of remote.projects) {
				this.upsertProject(proj);
			}
			for (const host of remote.hosts) {
				this.upsertHost({
					hostId: host.hostId,
					name: host.name,
					kind: host.kind,
					endpoint: host.endpoint,
					writerHostId: host.writerHostId,
					updatedAtMs: host.updatedAtMs,
					...(host.deleted === undefined ? {} : { deleted: host.deleted }),
				});
			}
			for (const pref of remote.preferences) {
				this.upsertPreference({
					key: pref.key,
					valueJson: pref.valueJson,
					writerHostId: pref.writerHostId,
					updatedAtMs: pref.updatedAtMs,
					...(pref.deleted === undefined ? {} : { deleted: pref.deleted }),
				});
			}
			this.db.exec("COMMIT");
		} catch (err) {
			this.db.exec("ROLLBACK");
			throw err;
		}
		return {
			projects: this.listProjects(),
			hosts: this.listHosts(true),
			preferences: this.listPreferences(true),
		};
	}

	close(): void {
		try {
			this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
		} finally {
			this.db.close();
		}
	}
}
