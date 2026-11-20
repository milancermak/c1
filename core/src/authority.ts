import { createHash } from "node:crypto";
import {
	closeSync,
	existsSync,
	mkdirSync,
	openSync,
	readFileSync,
	renameSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { SqliteDatabase, SqliteExecutor, SqliteValue } from "@earendil-works/chord/sqlite";
import { openNodeSqliteDatabase } from "@earendil-works/chord/sqlite/node";
import type { AuthorityRecord, AuthorityState, MovedTarget } from "./proto/types.js";

const CREATE_AUTHORITY_SQL = `
CREATE TABLE IF NOT EXISTS c1_authority (
	singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
	project_id TEXT NOT NULL,
	state TEXT NOT NULL CHECK (state IN ('active', 'freezing', 'fenced', 'staging')),
	epoch INTEGER NOT NULL,
	owner_id TEXT NOT NULL,
	moved_to_owner_id TEXT,
	moved_to_socket TEXT,
	moved_to_epoch INTEGER,
	updated_at_ms INTEGER NOT NULL
)`;

interface RawAuthorityRow {
	project_id: string;
	state: AuthorityState;
	epoch: number;
	owner_id: string;
	moved_to_owner_id: string | null;
	moved_to_socket: string | null;
	moved_to_epoch: number | null;
	updated_at_ms: number;
}

function rowToRecord(row: RawAuthorityRow): AuthorityRecord {
	const movedTo: MovedTarget | undefined =
		row.moved_to_owner_id !== null && row.moved_to_socket !== null && row.moved_to_epoch !== null
			? {
					ownerId: row.moved_to_owner_id,
					socket: row.moved_to_socket,
					epoch: row.moved_to_epoch,
				}
			: undefined;
	return {
		projectId: row.project_id,
		state: row.state,
		epoch: row.epoch,
		ownerId: row.owner_id,
		...(movedTo === undefined ? {} : { movedTo }),
		updatedAtMs: row.updated_at_ms,
	};
}

export function projectDbPath(dataDir: string, projectId: string): string {
	return join(dataDir, "projects", projectId, "project.sqlite");
}

export function projectLockPath(dataDir: string, projectId: string): string {
	return join(dataDir, "projects", projectId, "project.lock");
}

function isPidAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
}

export class ProjectLock {
	private readonly path: string;
	private held = false;

	constructor(path: string) {
		this.path = path;
	}

	acquire(ownerId: string): void {
		mkdirSync(dirname(this.path), { recursive: true });
		for (let attempt = 0; attempt < 2; attempt++) {
			try {
				const fd = openSync(this.path, "wx", 0o600);
				try {
					writeFileSync(fd, JSON.stringify({ pid: process.pid, ownerId, acquiredAtMs: Date.now() }));
				} finally {
					closeSync(fd);
				}
				this.held = true;
				return;
			} catch (err) {
				const code = (err as NodeJS.ErrnoException).code;
				if (code !== "EEXIST") throw err;
				// Reclaim only if the lock holder PID is genuinely dead (e.g. after kill -9).
				try {
					const existing = JSON.parse(readFileSync(this.path, "utf8")) as { pid?: number; ownerId?: string };
					if (typeof existing.pid === "number" && existing.pid !== process.pid && isPidAlive(existing.pid)) {
						throw new Error(
							`Project lock ${this.path} is held by live process ${existing.pid} (${existing.ownerId ?? "unknown"})`,
						);
					}
					unlinkSync(this.path);
				} catch (inspectErr) {
					if (inspectErr instanceof Error && inspectErr.message.includes("is held by live process")) {
						throw inspectErr;
					}
					try {
						unlinkSync(this.path);
					} catch {
						// Race with another cleaner; next iteration decides.
					}
				}
			}
		}
		throw new Error(`Failed to acquire exclusive project lock ${this.path}`);
	}

	release(): void {
		if (!this.held) return;
		this.held = false;
		try {
			unlinkSync(this.path);
		} catch {
			// Best-effort cleanup on shutdown.
		}
	}
}

export function sha256Buffer(data: Buffer): string {
	return createHash("sha256").update(data).digest("hex");
}

function wrapReadOnlyForMigrationCheck(inner: SqliteDatabase): SqliteDatabase {
	const wrapExecutor = (exec: SqliteExecutor): SqliteExecutor => ({
		exec: async (sql: string) => {
			if (sql.trimStart().startsWith("CREATE TABLE IF NOT EXISTS durable_schema")) return;
			return exec.exec(sql);
		},
		run: async (sql: string, ...params: SqliteValue[]) => {
			if (sql.trimStart().startsWith("INSERT OR IGNORE INTO durable_schema")) return;
			return exec.run(sql, ...params);
		},
		runCounted: (sql, ...params) => exec.runCounted(sql, ...params),
		get: (sql, ...params) => exec.get(sql, ...params),
		all: (sql, ...params) => exec.all(sql, ...params),
	});
	return {
		...wrapExecutor(inner),
		transaction: (cb) => inner.transaction((tx) => cb(wrapExecutor(tx))),
		close: () => inner.close(),
	};
}

/**
 * Opens project.sqlite via Chord's Node SQLite adapter and upgrades durability
 * to PRAGMA synchronous = FULL per C1 durability invariants.
 */
export async function openHardenedProjectDb(dbPath: string, mode: "read-write" | "read-only"): Promise<SqliteDatabase> {
	const db = await openNodeSqliteDatabase(dbPath, { mode });
	if (mode === "read-only") {
		// pi-durable 1.5.2 unconditionally runs idempotent durable_schema DDL on open;
		// keep the underlying SQLite connection strictly readOnly: true.
		return wrapReadOnlyForMigrationCheck(db);
	}
	await db.exec("PRAGMA journal_mode = WAL");
	await db.exec("PRAGMA synchronous = FULL");
	await db.exec(CREATE_AUTHORITY_SQL);
	return db;
}

export function readAuthoritySync(dbPath: string): AuthorityRecord | null {
	if (!existsSync(dbPath)) return null;
	const db = new DatabaseSync(dbPath, { readOnly: true, timeout: 5000 });
	try {
		const hasTable = db
			.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'c1_authority'")
			.get() as { name?: string } | undefined;
		if (!hasTable?.name) return null;
		const row = db
			.prepare(
				"SELECT project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms FROM c1_authority WHERE singleton = 1",
			)
			.get() as RawAuthorityRow | undefined;
		return row ? rowToRecord(row) : null;
	} finally {
		db.close();
	}
}

export function initOrReadAuthoritySync(
	dbPath: string,
	projectId: string,
	ownerId: string,
	initialEpoch = 1,
): AuthorityRecord {
	mkdirSync(dirname(dbPath), { recursive: true });
	const db = new DatabaseSync(dbPath, { timeout: 5000 });
	try {
		db.exec("PRAGMA journal_mode = WAL");
		db.exec("PRAGMA synchronous = FULL");
		db.exec(CREATE_AUTHORITY_SQL);
		const existing = db
			.prepare(
				"SELECT project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms FROM c1_authority WHERE singleton = 1",
			)
			.get() as RawAuthorityRow | undefined;
		if (existing) {
			return rowToRecord(existing);
		}
		const now = Date.now();
		db.prepare(
			"INSERT INTO c1_authority (singleton, project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms) VALUES (1, ?, 'active', ?, ?, NULL, NULL, NULL, ?)",
		).run(projectId, initialEpoch, ownerId, now);
		return {
			projectId,
			state: "active",
			epoch: initialEpoch,
			ownerId,
			updatedAtMs: now,
		};
	} finally {
		db.close();
	}
}

export function updateAuthoritySync(
	dbPath: string,
	state: AuthorityState,
	options?: { readonly epoch?: number; readonly ownerId?: string; readonly movedTo?: MovedTarget },
): AuthorityRecord {
	const db = new DatabaseSync(dbPath, { timeout: 5000 });
	try {
		db.exec("PRAGMA journal_mode = WAL");
		db.exec("PRAGMA synchronous = FULL");
		db.exec(CREATE_AUTHORITY_SQL);
		const current = db
			.prepare(
				"SELECT project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms FROM c1_authority WHERE singleton = 1",
			)
			.get() as RawAuthorityRow | undefined;
		if (!current) {
			throw new Error(`Missing c1_authority row in ${dbPath}`);
		}
		const nextEpoch = options?.epoch ?? current.epoch;
		const nextOwner = options?.ownerId ?? current.owner_id;
		const movedToOwner = options?.movedTo?.ownerId ?? current.moved_to_owner_id;
		const movedToSocket = options?.movedTo?.socket ?? current.moved_to_socket;
		const movedToEpoch = options?.movedTo?.epoch ?? current.moved_to_epoch;
		const now = Date.now();
		db.prepare(
			"UPDATE c1_authority SET state = ?, epoch = ?, owner_id = ?, moved_to_owner_id = ?, moved_to_socket = ?, moved_to_epoch = ?, updated_at_ms = ? WHERE singleton = 1",
		).run(state, nextEpoch, nextOwner, movedToOwner, movedToSocket, movedToEpoch, now);
		db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
		const updated = db
			.prepare(
				"SELECT project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms FROM c1_authority WHERE singleton = 1",
			)
			.get() as unknown as RawAuthorityRow;
		return rowToRecord(updated);
	} finally {
		db.close();
	}
}

export function checkpointAndReadSnapshotSync(dbPath: string): { readonly bytes: Buffer; readonly sha256: string } {
	const db = new DatabaseSync(dbPath, { timeout: 5000 });
	try {
		db.exec("PRAGMA synchronous = FULL");
		db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
	} finally {
		db.close();
	}
	const bytes = readFileSync(dbPath);
	return { bytes, sha256: sha256Buffer(bytes) };
}

/**
 * Produces an atomic, transactionally consistent single-file snapshot of a live
 * WAL-mode SQLite database (including FTS5 tables) via `VACUUM INTO ?` without
 * closing or fencing the active primary writer.
 */
export function readLiveSnapshotCopySync(dbPath: string): { readonly bytes: Buffer; readonly sha256: string } {
	const tempCopy = `${dbPath}.standby-snap-${process.pid}-${Date.now()}`;
	const db = new DatabaseSync(dbPath, { readOnly: true, timeout: 5000 });
	try {
		if (existsSync(tempCopy)) unlinkSync(tempCopy);
		db.prepare("VACUUM INTO ?").run(tempCopy);
	} finally {
		db.close();
	}
	try {
		const bytes = readFileSync(tempCopy);
		return { bytes, sha256: sha256Buffer(bytes) };
	} finally {
		if (existsSync(tempCopy)) {
			try {
				unlinkSync(tempCopy);
			} catch {
				// Best-effort temp snapshot cleanup.
			}
		}
	}
}

export function stageSnapshotSync(
	dbPath: string,
	projectId: string,
	newEpoch: number,
	targetOwnerId: string,
	bytes: Buffer,
	expectedSha256: string,
): AuthorityRecord {
	const actualSha = sha256Buffer(bytes);
	if (actualSha !== expectedSha256) {
		throw new Error(`Snapshot SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha}`);
	}
	mkdirSync(dirname(dbPath), { recursive: true });
	const stagePath = `${dbPath}.staging`;
	writeFileSync(stagePath, bytes, { mode: 0o600 });

	// Clear any stale WAL/SHM files before moving staged DB into place.
	for (const suffix of ["-wal", "-shm"]) {
		const sidecar = `${dbPath}${suffix}`;
		if (existsSync(sidecar)) unlinkSync(sidecar);
	}

	const db = new DatabaseSync(stagePath, { timeout: 5000 });
	try {
		db.exec("PRAGMA journal_mode = WAL");
		db.exec("PRAGMA synchronous = FULL");
		db.exec(CREATE_AUTHORITY_SQL);
		const now = Date.now();
		db.prepare(
			"INSERT INTO c1_authority (singleton, project_id, state, epoch, owner_id, moved_to_owner_id, moved_to_socket, moved_to_epoch, updated_at_ms) VALUES (1, ?, 'staging', ?, ?, NULL, NULL, NULL, ?) ON CONFLICT(singleton) DO UPDATE SET state = 'staging', epoch = excluded.epoch, owner_id = excluded.owner_id, moved_to_owner_id = NULL, moved_to_socket = NULL, moved_to_epoch = NULL, updated_at_ms = excluded.updated_at_ms",
		).run(projectId, newEpoch, targetOwnerId, now);
		db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
	} finally {
		db.close();
	}

	for (const suffix of ["-wal", "-shm"]) {
		const sidecar = `${stagePath}${suffix}`;
		if (existsSync(sidecar)) unlinkSync(sidecar);
	}
	renameSync(stagePath, dbPath);

	const staged = readAuthoritySync(dbPath);
	if (!staged) throw new Error("Failed to read staged authority record");
	return staged;
}
