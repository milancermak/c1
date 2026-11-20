import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const KEYCHAIN_BIN = resolve(REPO_ROOT, "target/debug/c1-keychain");
const CORE_DIST = resolve(CORE_DIR, "dist/index.js");
const CORE_WORKER = resolve(CORE_DIR, "dist/codemode-worker.js");

const TMP_ROOT = resolve(REPO_ROOT, "scratch/m1-backend-test-run");
const WORKSPACE = join(TMP_ROOT, "workspace");
const EXECD_STATE = join(TMP_ROOT, "execd-state");
const CONFIG_DIR = join(TMP_ROOT, "config");
const DATA_DIR = join(TMP_ROOT, "data");
const EXECD_SOCK = join(TMP_ROOT, "execd.sock");
const CORE_LIVE_SOCK = join(TMP_ROOT, "core-live.sock");
const CORE_ABORT_SOCK = join(TMP_ROOT, "core-abort.sock");
const EXECD_SECRET = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const TEST_KEYCHAIN_SERVICE = `dev.c1.credentials.test.${randomUUID().slice(0, 8)}`;
const SENTINEL_SECRET = `sk-ant-c1-m1-sentinel-${randomUUID()}`;

const children = new Set();

function cleanupAll() {
	for (const child of children) {
		try {
			child.kill("SIGKILL");
		} catch {
			// Already exited.
		}
	}
	children.clear();
}

function spawnDaemon(label, cmd, args) {
	return new Promise((resolveReady, rejectReady) => {
		const proc = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
		children.add(proc);
		let stdoutBuf = "";
		let stderrBuf = "";
		let ready = false;

		const timer = setTimeout(() => {
			if (!ready) rejectReady(new Error(`${label} timed out waiting for ready line. stderr:\n${stderrBuf}`));
		}, 15_000);

		proc.stdout.on("data", (chunk) => {
			stdoutBuf += chunk.toString("utf8");
			const nl = stdoutBuf.indexOf("\n");
			if (!ready && nl !== -1) {
				try {
					const parsed = JSON.parse(stdoutBuf.slice(0, nl).trim());
					if (parsed.ready) {
						ready = true;
						clearTimeout(timer);
						resolveReady({ proc, info: parsed, getStderr: () => stderrBuf });
					}
				} catch {
					// Wait for JSON ready line.
				}
			}
		});
		proc.stderr.on("data", (chunk) => {
			stderrBuf += chunk.toString("utf8");
		});
		proc.on("exit", (code, signal) => {
			children.delete(proc);
			if (!ready) {
				clearTimeout(timer);
				rejectReady(new Error(`${label} exited early (code=${code}, signal=${signal}). stderr:\n${stderrBuf}`));
			}
		});
	});
}

function sendRpc(socketPath, payload) {
	return new Promise((resolveResp, rejectResp) => {
		const sock = createConnection(socketPath);
		let buf = "";
		let done = false;
		const finish = (err, resp) => {
			if (done) return;
			done = true;
			if (!sock.destroyed) sock.destroy();
			if (err) rejectResp(err);
			else resolveResp(resp);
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
		sock.on("close", () => {
			if (!done) finish(new Error(`Socket ${socketPath} closed without reply`));
		});
	});
}

async function waitUntil(desc, fn, timeoutMs = 15_000, intervalMs = 100) {
	const deadline = Date.now() + timeoutMs;
	let lastErr;
	while (Date.now() < deadline) {
		try {
			const val = await fn();
			if (val) return val;
		} catch (err) {
			lastErr = err;
		}
		await new Promise((r) => setTimeout(r, intervalMs));
	}
	throw new Error(`Timed out waiting for ${desc}${lastErr ? ` (${String(lastErr)})` : ""}`);
}

async function run() {
	console.log("=== M1 Backend Verification (Keychain BYOK, Profile DB, Abort) ===");
	rmSync(TMP_ROOT, { recursive: true, force: true });
	mkdirSync(WORKSPACE, { recursive: true });
	mkdirSync(EXECD_STATE, { recursive: true });
	mkdirSync(CONFIG_DIR, { recursive: true });
	mkdirSync(DATA_DIR, { recursive: true });

	const execd = await spawnDaemon("c1-execd", EXECD_BIN, [
		"--socket",
		EXECD_SOCK,
		"--workspace",
		WORKSPACE,
		"--state-dir",
		EXECD_STATE,
		"--executor-id",
		"exec-m1-1",
		"--secret",
		EXECD_SECRET,
	]);

	// ---------------------------------------------------------------------------
	// 1. Live BYOK Core + real macOS Keychain + profile.sqlite + zero secret leakage
	// ---------------------------------------------------------------------------
	console.log("\n[M1-1] Live pi-ai catalog + real macOS Keychain BYOK + zero secret leak...");
	let liveCore = await spawnDaemon("c1-cored-live", process.execPath, [
		CORE_DIST,
		"--socket",
		CORE_LIVE_SOCK,
		"--config-dir",
		CONFIG_DIR,
		"--data-dir",
		DATA_DIR,
		"--owner-id",
		"macbook-m1",
		"--project-id",
		"proj-main",
		"--project-name",
		"Main Workspace",
		"--workspace",
		WORKSPACE,
		"--execd-socket",
		EXECD_SOCK,
		"--execd-secret",
		EXECD_SECRET,
		"--keychain-bin",
		KEYCHAIN_BIN,
		"--keychain-service",
		TEST_KEYCHAIN_SERVICE,
		"--worker",
		CORE_WORKER,
	]);

	try {
		const hello = await sendRpc(CORE_LIVE_SOCK, { type: "hello" });
		assert.equal(hello.type, "hello.ok");
		assert.equal(hello.modelMode, "live");

		const modelsBefore = await sendRpc(CORE_LIVE_SOCK, { type: "models.list" });
		assert.equal(modelsBefore.type, "models.list.ok");
		assert.ok(modelsBefore.models.length > 10, "Expected real pi-ai model catalog");
		const anthropicModel = modelsBefore.models.find((m) => m.provider === "anthropic");
		assert.ok(anthropicModel, "Expected anthropic models in pi-ai catalog");
		assert.equal(anthropicModel.configured, false);

		// Store API key in real macOS Keychain.
		const setKey = await sendRpc(CORE_LIVE_SOCK, {
			type: "credentials.set_api_key",
			providerId: "anthropic",
			apiKey: SENTINEL_SECRET,
		});
		assert.equal(setKey.type, "ok");

		// credentials.list must show configured=true and NEVER echo the raw secret.
		const creds = await sendRpc(CORE_LIVE_SOCK, { type: "credentials.list" });
		assert.equal(creds.type, "credentials.list.ok");
		assert.equal(JSON.stringify(creds).includes(SENTINEL_SECRET), false, "Secret leaked in credentials.list!");
		const antCred = creds.providers.find((p) => p.providerId === "anthropic");
		assert.equal(antCred?.configured, true);
		assert.equal(antCred?.credentialType, "api_key");

		const modelsAfter = await sendRpc(CORE_LIVE_SOCK, { type: "models.list" });
		const antAfter = modelsAfter.models.find(
			(m) => m.provider === anthropicModel.provider && m.modelId === anthropicModel.modelId,
		);
		assert.equal(antAfter?.configured, true);

		// Select model and create a second project in profile.sqlite.
		const setModel = await sendRpc(CORE_LIVE_SOCK, {
			type: "agent.set_model",
			projectId: "proj-main",
			provider: anthropicModel.provider,
			modelId: anthropicModel.modelId,
		});
		assert.equal(setModel.type, "ok");

		const createdProj = await sendRpc(CORE_LIVE_SOCK, {
			type: "projects.create",
			name: "Design Exploration",
			workspacePath: WORKSPACE,
		});
		assert.equal(createdProj.type, "ok");

		const projectsList = await sendRpc(CORE_LIVE_SOCK, { type: "projects.list" });
		assert.equal(projectsList.type, "projects.list.ok");
		assert.equal(projectsList.projects.length, 2);

		// Verify persistence across Core restart.
		await sendRpc(CORE_LIVE_SOCK, { type: "shutdown" });
		await new Promise((r) => setTimeout(r, 200));

		// Audit raw SQLite files on disk: sentinel secret must NEVER appear in SQLite!
		const profileBytes = readFileSync(join(CONFIG_DIR, "profile.sqlite"));
		const projectBytes = readFileSync(join(DATA_DIR, "projects/proj-main/project.sqlite"));
		assert.equal(profileBytes.includes(SENTINEL_SECRET), false, "Secret leaked into profile.sqlite!");
		assert.equal(projectBytes.includes(SENTINEL_SECRET), false, "Secret leaked into project.sqlite!");

		liveCore = await spawnDaemon("c1-cored-live-restarted", process.execPath, [
			CORE_DIST,
			"--socket",
			CORE_LIVE_SOCK,
			"--config-dir",
			CONFIG_DIR,
			"--data-dir",
			DATA_DIR,
			"--owner-id",
			"macbook-m1",
			"--project-id",
			"proj-main",
			"--project-name",
			"Main Workspace",
			"--workspace",
			WORKSPACE,
			"--execd-socket",
			EXECD_SOCK,
			"--execd-secret",
			EXECD_SECRET,
			"--keychain-bin",
			KEYCHAIN_BIN,
			"--keychain-service",
			TEST_KEYCHAIN_SERVICE,
			"--worker",
			CORE_WORKER,
		]);

		const statusAfterRestart = await sendRpc(CORE_LIVE_SOCK, {
			type: "project.status",
			projectId: "proj-main",
		});
		assert.equal(statusAfterRestart.type, "project.status.ok");
		assert.equal(statusAfterRestart.model?.provider, anthropicModel.provider);
		assert.equal(statusAfterRestart.model?.modelId, anthropicModel.modelId);
		assert.equal(JSON.stringify(statusAfterRestart).includes(SENTINEL_SECRET), false, "Secret leaked in status!");

		// Destructive credential delete requires explicit confirmation.
		const unconfirmedDel = await sendRpc(CORE_LIVE_SOCK, {
			type: "credentials.delete",
			providerId: "anthropic",
			confirmed: false,
		});
		assert.equal(unconfirmedDel.type, "error");
		assert.equal(unconfirmedDel.code, "confirmation_required");

		const confirmedDel = await sendRpc(CORE_LIVE_SOCK, {
			type: "credentials.delete",
			providerId: "anthropic",
			confirmed: true,
		});
		assert.equal(confirmedDel.type, "ok");

		const credsAfterDel = await sendRpc(CORE_LIVE_SOCK, { type: "credentials.list" });
		assert.equal(credsAfterDel.providers.find((p) => p.providerId === "anthropic")?.configured, false);
		console.log("  PASS: real macOS Keychain BYOK, profile.sqlite persistence, confirmation guard, zero secret leak.");
	} finally {
		// Ensure test Keychain entry is always cleaned up even if an assertion fails mid-test.
		try {
			await sendRpc(CORE_LIVE_SOCK, { type: "credentials.delete", providerId: "anthropic", confirmed: true });
		} catch {
			// Best-effort cleanup.
		}
		liveCore.proc.kill("SIGTERM");
	}

	// ---------------------------------------------------------------------------
	// 2. Destructive work.abort confirmation + remote process-group cancellation
	// ---------------------------------------------------------------------------
	console.log("\n[M1-2] work.abort confirmation guard & remote c1-execd cancellation...");
	const abortCore = await spawnDaemon("c1-cored-abort", process.execPath, [
		CORE_DIST,
		"--socket",
		CORE_ABORT_SOCK,
		"--config-dir",
		CONFIG_DIR,
		"--data-dir",
		join(TMP_ROOT, "abort-data"),
		"--owner-id",
		"macbook-abort",
		"--project-id",
		"proj-abort",
		"--execd-socket",
		EXECD_SOCK,
		"--execd-secret",
		EXECD_SECRET,
		"--faux",
		"--worker",
		CORE_WORKER,
	]);

	const sub = await sendRpc(CORE_ABORT_SOCK, {
		type: "work.submit",
		projectId: "proj-abort",
		requestId: "req-abort-1",
		content: "DIRECT_EXEC:echo ABORT_TARGET_RUNNING; sleep 30",
	});
	assert.equal(sub.type, "ok");

	const pending = await waitUntil("pending approval for abort target", async () => {
		const st = await sendRpc(CORE_ABORT_SOCK, { type: "project.status", projectId: "proj-abort" });
		return st.approvals.find((a) => a.status === "pending");
	});
	await sendRpc(CORE_ABORT_SOCK, {
		type: "approval.decide",
		projectId: "proj-abort",
		callId: pending.callId,
		decision: "approve",
		scopeDigest: pending.scopeDigest,
	});

	await waitUntil("remote job running on execd", async () => {
		const st = await sendRpc(CORE_ABORT_SOCK, { type: "project.status", projectId: "proj-abort" });
		return st.jobs.some((j) => j.callId === pending.callId && j.state === "running" && j.cursor > 0);
	});

	// Unconfirmed abort MUST be refused.
	const unconfirmedAbort = await sendRpc(CORE_ABORT_SOCK, {
		type: "work.abort",
		projectId: "proj-abort",
		confirmed: false,
	});
	assert.equal(unconfirmedAbort.type, "error");
	assert.equal(unconfirmedAbort.code, "confirmation_required");

	// Confirmed abort cancels active work and remote process group.
	const confirmedAbort = await sendRpc(CORE_ABORT_SOCK, {
		type: "work.abort",
		projectId: "proj-abort",
		confirmed: true,
	});
	assert.equal(confirmedAbort.type, "ok");

	await waitUntil("abort core returns idle", async () => {
		const st = await sendRpc(CORE_ABORT_SOCK, { type: "project.status", projectId: "proj-abort" });
		return st.isIdle;
	});
	console.log("  PASS: work.abort requires confirmation and cleanly cancels remote c1-execd job.");

	abortCore.proc.kill("SIGTERM");
	execd.proc.kill("SIGTERM");
	console.log("\n=== ALL M1 BACKEND CHECKS PASSED ===");
}

run()
	.catch((err) => {
		console.error("\nM1 BACKEND TEST FAILED:", err);
		process.exitCode = 1;
	})
	.finally(() => {
		cleanupAll();
		rmSync(TMP_ROOT, { recursive: true, force: true });
	});
