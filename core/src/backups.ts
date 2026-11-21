import { createHash, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { readLiveSnapshotCopySync } from "./authority.js";
import type { ProjectBackupView } from "./proto/types.js";

const SAFE_ID = /^[A-Za-z0-9._-]+$/;

function projectBackupsDir(dataDir: string, projectId: string): string {
	if (!SAFE_ID.test(projectId)) {
		throw new Error(`Invalid projectId for backups: ${projectId}`);
	}
	return join(dataDir, "backups", projectId);
}

/**
 * Creates a consistent, verified local SQLite backup copy (0600 permissions)
 * alongside a SHA-256 manifest so operators can protect against disk/file loss.
 */
export function createProjectBackupSync(params: {
	readonly dataDir: string;
	readonly projectId: string;
	readonly dbPath: string;
	readonly epoch: number;
	readonly ownerId: string;
}): ProjectBackupView {
	const dir = projectBackupsDir(params.dataDir, params.projectId);
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	chmodSync(dir, 0o700);

	const createdAtMs = Date.now();
	const backupId = `bkp-${createdAtMs}-e${params.epoch}-${randomUUID().slice(0, 6)}`;
	const snap = readLiveSnapshotCopySync(params.dbPath);

	const sqlitePath = join(dir, `${backupId}.sqlite`);
	const tmpSqlite = `${sqlitePath}.tmp`;
	writeFileSync(tmpSqlite, snap.bytes, { mode: 0o600 });
	chmodSync(tmpSqlite, 0o600);
	renameSync(tmpSqlite, sqlitePath);

	const view: ProjectBackupView = {
		backupId,
		projectId: params.projectId,
		epoch: params.epoch,
		ownerId: params.ownerId,
		path: sqlitePath,
		sha256: snap.sha256,
		sizeBytes: snap.bytes.length,
		createdAtMs,
	};

	const metaPath = join(dir, `${backupId}.meta.json`);
	const tmpMeta = `${metaPath}.tmp`;
	writeFileSync(tmpMeta, `${JSON.stringify(view, null, 2)}\n`, { mode: 0o600 });
	chmodSync(tmpMeta, 0o600);
	renameSync(tmpMeta, metaPath);

	return view;
}

export function listProjectBackupsSync(dataDir: string, projectId: string): readonly ProjectBackupView[] {
	const dir = projectBackupsDir(dataDir, projectId);
	if (!existsSync(dir)) return [];
	const items: ProjectBackupView[] = [];
	for (const name of readdirSync(dir)) {
		if (!name.endsWith(".meta.json")) continue;
		try {
			const parsed = JSON.parse(readFileSync(join(dir, name), "utf8")) as ProjectBackupView;
			if (parsed.backupId && parsed.path && existsSync(parsed.path)) {
				items.push(parsed);
			}
		} catch {
			// Skip malformed sidecars without breaking backup listing.
		}
	}
	return items.sort((a, b) => b.createdAtMs - a.createdAtMs).slice(0, 20);
}

export function verifyProjectBackupSync(
	dataDir: string,
	projectId: string,
	backupId: string,
): {
	readonly backupId: string;
	readonly valid: boolean;
	readonly sha256Ok: boolean;
	readonly integrityOk: boolean;
	readonly detail: string;
} {
	if (!SAFE_ID.test(backupId)) {
		return {
			backupId,
			valid: false,
			sha256Ok: false,
			integrityOk: false,
			detail: `Invalid backupId: ${backupId}`,
		};
	}
	const dir = projectBackupsDir(dataDir, projectId);
	const metaPath = join(dir, `${backupId}.meta.json`);
	const sqlitePath = join(dir, `${backupId}.sqlite`);
	if (!existsSync(metaPath) || !existsSync(sqlitePath)) {
		return {
			backupId,
			valid: false,
			sha256Ok: false,
			integrityOk: false,
			detail: `Backup ${backupId} not found`,
		};
	}

	const meta = JSON.parse(readFileSync(metaPath, "utf8")) as ProjectBackupView;
	const bytes = readFileSync(sqlitePath);
	const actualSha = createHash("sha256").update(bytes).digest("hex");
	const sha256Ok = actualSha === meta.sha256;

	let integrityOk = false;
	let integrityMsg = "";
	let db: DatabaseSync | undefined;
	try {
		db = new DatabaseSync(sqlitePath, { readOnly: true });
		const row = db.prepare("PRAGMA integrity_check").get() as { integrity_check?: string } | undefined;
		integrityMsg = String(row?.integrity_check ?? "unknown");
		integrityOk = integrityMsg === "ok";
	} catch (err) {
		integrityMsg = err instanceof Error ? err.message : String(err);
		integrityOk = false;
	} finally {
		try {
			db?.close();
		} catch {
			// Ignore close errors after read-only check.
		}
	}

	const valid = sha256Ok && integrityOk;
	const detail = valid
		? `Verified SHA-256 (${actualSha.slice(0, 12)}…) and SQLite integrity_check=ok (${bytes.length} bytes)`
		: `SHA-256=${sha256Ok ? "ok" : "MISMATCH"}, SQLite=${integrityMsg}`;

	return {
		backupId,
		valid,
		sha256Ok,
		integrityOk,
		detail,
	};
}

export function readVerifiedBackupBytesSync(
	dataDir: string,
	projectId: string,
	backupId: string,
): { readonly bytes: Buffer; readonly sha256: string; readonly backupEpoch: number } {
	const check = verifyProjectBackupSync(dataDir, projectId, backupId);
	if (!check.valid) {
		throw new Error(`Refusing restore of unverified backup ${backupId}: ${check.detail}`);
	}
	const dir = projectBackupsDir(dataDir, projectId);
	const meta = JSON.parse(readFileSync(join(dir, `${backupId}.meta.json`), "utf8")) as ProjectBackupView;
	const bytes = readFileSync(join(dir, `${backupId}.sqlite`));
	return {
		bytes,
		sha256: meta.sha256,
		backupEpoch: meta.epoch,
	};
}
