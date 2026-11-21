#!/usr/bin/env node
/**
 * Parallel isolated C1 development instance manager (per Git worktree / task).
 * Keeps every dev instance's sockets, SQLite DBs, 0600 execd secret, logs, and
 * macOS Keychain service strictly isolated under `scratch/dev-instances/<id>/`
 * so development instances can run concurrently and never touch operator data.
 *
 * Usage:
 *   node scripts/c1-dev-instance.mjs start <id> [--faux] [--no-ui] [--workspace <dir>]
 *   node scripts/c1-dev-instance.mjs status <id>
 *   node scripts/c1-dev-instance.mjs stop <id>
 *   node scripts/c1-dev-instance.mjs clean <id>
 */

import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const INSTANCES_ROOT = join(REPO_ROOT, "scratch", "dev-instances");

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/;

function validateId(raw) {
	const id = (raw ?? "").trim().toLowerCase();
	if (!SAFE_ID_RE.test(id) || id.includes("..")) {
		throw new Error(`Invalid dev instance id "${raw ?? ""}" (use lowercase a-z, 0-9, -, _)`);
	}
	return id;
}

function instancePaths(id) {
	const root = join(INSTANCES_ROOT, id);
	const runDir = join(root, "run");
	const dataDir = join(root, "data");
	const configDir = join(root, "config");
	const logsDir = join(root, "logs");
	return {
		id,
		root,
		runDir,
		dataDir,
		configDir,
		logsDir,
		coreSock: join(runDir, "c1-cored.sock"),
		execdSock: join(runDir, "c1-execd.sock"),
		secretFile: join(configDir, "execd.secret"),
		metaFile: join(root, "instance.json"),
		keychainService: `com.c1.dev.${id}`,
		ownerId: `dev-${id}`,
	};
}

function sendRpc(socketPath, payload, timeoutMs = 4000) {
	return new Promise((resolvePromise, reject) => {
		const sock = createConnection(socketPath);
		let buf = "";
		let settled = false;
		const timer = setTimeout(() => finish(new Error("RPC timeout")), timeoutMs);
		const finish = (err, resp) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			if (!sock.destroyed) sock.destroy();
			if (err) reject(err);
			else resolvePromise(resp);
		};
		sock.on("connect", () => sock.write(`${JSON.stringify(payload)}\n`));
		sock.on("data", (chunk) => {
			buf += chunk.toString("utf8");
			const nl = buf.indexOf("\n");
			if (nl === -1) return;
			try {
				finish(null, JSON.parse(buf.slice(0, nl).trim()));
			} catch (err) {
				finish(err);
			}
		});
		sock.on("error", (err) => finish(err));
	});
}

async function waitForSocket(socketPath, timeoutMs = 8000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (existsSync(socketPath)) {
			try {
				await new Promise((res, rej) => {
					const s = createConnection(socketPath);
					s.once("connect", () => {
						s.destroy();
						res();
					});
					s.once("error", rej);
				});
				return;
			} catch {
				// Not accepting yet.
			}
		}
		await new Promise((r) => setTimeout(r, 50));
	}
	throw new Error(`Timed out waiting for socket ${socketPath}`);
}

function resolveBin(name) {
	const releasePath = join(REPO_ROOT, "target", "release", name);
	if (existsSync(releasePath)) return releasePath;
	const debugPath = join(REPO_ROOT, "target", "debug", name);
	if (existsSync(debugPath)) return debugPath;
	throw new Error(`Binary ${name} not found; run cargo build --workspace first`);
}

function readOrCreateSecret(secretFile) {
	if (existsSync(secretFile)) {
		const existing = readFileSync(secretFile, "utf8").trim();
		if (existing.length >= 32) {
			chmodSync(secretFile, 0o600);
			return existing;
		}
	}
	const secret = randomBytes(32).toString("hex");
	writeFileSync(secretFile, `${secret}\n`, { mode: 0o600 });
	chmodSync(secretFile, 0o600);
	return secret;
}

function isPidAlive(pid) {
	if (typeof pid !== "number" || pid <= 1) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
}

async function cmdStart(id, flags) {
	const p = instancePaths(id);
	for (const d of [p.root, p.runDir, p.dataDir, p.configDir, p.logsDir]) {
		mkdirSync(d, { recursive: true, mode: 0o700 });
		chmodSync(d, 0o700);
	}
	const workspace = flags.workspace ? resolve(flags.workspace) : join(p.root, "workspace");
	mkdirSync(workspace, { recursive: true });

	const secret = readOrCreateSecret(p.secretFile);
	const execdBin = resolveBin("c1-execd");
	const keychainBin = resolveBin("c1-keychain");
	const coreEntry = join(REPO_ROOT, "core", "dist", "index.js");
	const workerEntry = join(REPO_ROOT, "core", "dist", "codemode-worker.js");
	if (!existsSync(coreEntry)) {
		throw new Error("core/dist/index.js not found; run npm --prefix core run bundle:check first");
	}

	let execdPid = null;
	if (existsSync(p.metaFile)) {
		try {
			const prev = JSON.parse(readFileSync(p.metaFile, "utf8"));
			if (isPidAlive(prev.execdPid)) execdPid = prev.execdPid;
		} catch {}
	}
	if (execdPid === null) {
		const execdLog = openSync(join(p.logsDir, "c1-execd.log"), "a");
		const proc = spawn(
			execdBin,
			[
				"--socket",
				p.execdSock,
				"--state-dir",
				join(p.dataDir, "execd-state"),
				"--workspace",
				workspace,
				"--executor-id",
				`exec-${id}`,
			],
			{
				detached: true,
				stdio: ["ignore", execdLog, execdLog],
				env: { ...process.env, C1_EXECD_SECRET: secret },
			},
		);
		proc.unref();
		execdPid = proc.pid;
		await waitForSocket(p.execdSock);
	}

	let corePid = null;
	try {
		const hello = await sendRpc(p.coreSock, { type: "hello" }, 1500);
		if (hello.type === "hello.ok") corePid = hello.pid;
	} catch {}

	if (corePid === null) {
		const coreLog = openSync(join(p.logsDir, "c1-cored.log"), "a");
		const coreArgs = [
			coreEntry,
			"--socket",
			p.coreSock,
			"--data-dir",
			p.dataDir,
			"--config-dir",
			p.configDir,
			"--owner-id",
			p.ownerId,
			"--project-id",
			`dev-${id}`,
			"--project-name",
			`C1 Dev (${id})`,
			"--workspace",
			workspace,
			"--execd-socket",
			p.execdSock,
			"--worker",
			workerEntry,
			"--keychain-bin",
			keychainBin,
			"--keychain-service",
			p.keychainService,
			"--mode",
			"active",
		];
		if (flags.faux) coreArgs.push("--faux");
		const proc = spawn(process.execPath, coreArgs, {
			detached: true,
			stdio: ["ignore", coreLog, coreLog],
			env: { ...process.env, C1_EXECD_SECRET: secret },
		});
		proc.unref();
		corePid = proc.pid;
		await waitForSocket(p.coreSock);
	}

	const hello = await sendRpc(p.coreSock, { type: "hello" }, 3000);
	const meta = {
		id,
		ownerId: p.ownerId,
		keychainService: p.keychainService,
		workspace,
		coreSock: p.coreSock,
		execdSock: p.execdSock,
		execdPid,
		corePid: hello.pid ?? corePid,
		faux: flags.faux,
		startedAt: new Date().toISOString(),
	};
	writeFileSync(p.metaFile, `${JSON.stringify(meta, null, 2)}\n`, { mode: 0o600 });

	if (!flags.noUi) {
		const appBundle = join(
			REPO_ROOT,
			"client",
			"target",
			"clients",
			"315c87176fee632aadc1f8c9",
			"dev.c1.client",
			"macos",
			"C1.app",
		);
		if (existsSync(appBundle) && process.platform === "darwin") {
			const ui = spawn("/usr/bin/open", ["-n", appBundle], {
				detached: true,
				stdio: "ignore",
				env: {
					...process.env,
					C1_CORE_SOCKET: p.coreSock,
					C1_RUN_DIR: p.runDir,
					C1_DATA_DIR: p.dataDir,
					C1_CONFIG_DIR: p.configDir,
					C1_OWNER_ID: p.ownerId,
					C1_KEYCHAIN_SERVICE: p.keychainService,
					C1_NO_AUTOSTART: "1",
				},
			});
			ui.unref();
		}
	}

	console.log(JSON.stringify({ status: "started", ...meta }, null, 2));
}

async function cmdStatus(id) {
	const p = instancePaths(id);
	if (!existsSync(p.metaFile)) {
		console.log(JSON.stringify({ status: "stopped", id }));
		return;
	}
	const meta = JSON.parse(readFileSync(p.metaFile, "utf8"));
	let coreHealthy = false;
	try {
		const hello = await sendRpc(p.coreSock, { type: "hello" }, 2000);
		coreHealthy = hello.type === "hello.ok";
	} catch {}
	console.log(
		JSON.stringify(
			{
				status: coreHealthy ? "running" : "degraded",
				...meta,
				execdAlive: isPidAlive(meta.execdPid),
				coreAlive: isPidAlive(meta.corePid),
				coreHealthy,
			},
			null,
			2,
		),
	);
}

async function cmdStop(id) {
	const p = instancePaths(id);
	if (existsSync(p.coreSock)) {
		await sendRpc(p.coreSock, { type: "shutdown" }, 1500).catch(() => {});
	}
	if (existsSync(p.metaFile)) {
		try {
			const meta = JSON.parse(readFileSync(p.metaFile, "utf8"));
			for (const pid of [meta.corePid, meta.execdPid]) {
				if (isPidAlive(pid)) {
					try {
						process.kill(pid, "SIGTERM");
					} catch {}
				}
			}
		} catch {}
	}
	await new Promise((r) => setTimeout(r, 150));
	console.log(JSON.stringify({ status: "stopped", id }));
}

async function cmdClean(id) {
	await cmdStop(id);
	const p = instancePaths(id);
	rmSync(p.root, { recursive: true, force: true });
	console.log(JSON.stringify({ status: "cleaned", id }));
}

async function main() {
	const [, , command, rawId, ...rest] = process.argv;
	const id = validateId(rawId);
	const flags = {
		faux: rest.includes("--faux"),
		noUi: rest.includes("--no-ui"),
		workspace: (() => {
			const idx = rest.indexOf("--workspace");
			return idx !== -1 ? rest[idx + 1] : undefined;
		})(),
	};

	switch (command) {
		case "start":
			await cmdStart(id, flags);
			break;
		case "status":
			await cmdStatus(id);
			break;
		case "stop":
			await cmdStop(id);
			break;
		case "clean":
			await cmdClean(id);
			break;
		default:
			throw new Error("Usage: c1-dev-instance.mjs <start|status|stop|clean> <id> [--faux] [--no-ui]");
	}
}

main().catch((err) => {
	console.error(err instanceof Error ? err.message : String(err));
	process.exit(1);
});
