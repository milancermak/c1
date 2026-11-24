import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const WORK_DIR = resolve(REPO_ROOT, "scratch/m6-test-run");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const CORE_BIN = resolve(CORE_DIR, "dist/index.js");
const WORKER_BIN = resolve(CORE_DIR, "dist/codemode-worker.js");
const DEV_SCRIPT = resolve(REPO_ROOT, "scripts/c1-dev-instance.mjs");
const SHARED_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function sleep(ms) {
	return new Promise((r) => setTimeout(r, ms));
}

function sendJsonLine(socketPath, payload) {
	return new Promise((resolvePromise, reject) => {
		const sock = createConnection(socketPath);
		let buf = "";
		let settled = false;
		const finish = (err, resp) => {
			if (settled) return;
			settled = true;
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
		sock.on("close", () => {
			if (!settled) finish(new Error(`Socket ${socketPath} closed without response`));
		});
	});
}

async function waitForFile(path, timeoutMs = 10_000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (existsSync(path)) return;
		await sleep(30);
	}
	throw new Error(`Timed out waiting for ${path}`);
}

async function waitFor(label, fn, timeoutMs = 15_000) {
	const deadline = Date.now() + timeoutMs;
	let lastErr;
	while (Date.now() < deadline) {
		try {
			const val = await fn();
			if (val) return val;
		} catch (err) {
			lastErr = err;
		}
		await sleep(80);
	}
	throw new Error(`Timed out waiting for ${label}${lastErr ? `: ${String(lastErr)}` : ""}`);
}

function spawnDaemon(cmd, args, label, extraEnv = {}) {
	const proc = spawn(cmd, args, {
		stdio: ["ignore", "pipe", "pipe"],
		env: { ...process.env, ...extraEnv },
	});
	proc.stderr.on("data", (d) => {
		const line = d.toString("utf8").trim();
		if (line) process.stderr.write(`[${label}] ${line}\n`);
	});
	return proc;
}

async function killProc(proc) {
	if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
	proc.kill("SIGKILL");
	await new Promise((r) => proc.once("exit", r));
}

async function main() {
	console.log(
		"=== M6 Verified Backup Restore, Module Sharing / c1:// Deep Links, c1_classify & Parallel Worktrees ===",
	);
	rmSync(WORK_DIR, { recursive: true, force: true });
	const ws = join(WORK_DIR, "ws");
	mkdirSync(ws, { recursive: true });

	const execSock = join(WORK_DIR, "exec.sock");
	const coreSock = join(WORK_DIR, "core.sock");

	const execd = spawnDaemon(
		EXECD_BIN,
		["--socket", execSock, "--state-dir", join(WORK_DIR, "exec-state"), "--workspace", ws, "--executor-id", "exec-m6"],
		"execd",
		{ C1_EXECD_SECRET: SHARED_SECRET },
	);
	let core;

	try {
		await waitForFile(execSock);
		core = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				coreSock,
				"--data-dir",
				join(WORK_DIR, "core-data"),
				"--owner-id",
				"mac-m6",
				"--project-id",
				"proj-m6",
				"--project-name",
				"C1 M6",
				"--workspace",
				ws,
				"--execd-socket",
				execSock,
				"--worker",
				WORKER_BIN,
				"--mode",
				"active",
				"--faux",
			],
			"core",
			{ C1_EXECD_SECRET: SHARED_SECRET },
		);
		await waitForFile(coreSock);

		// ---------- M6-1: Verified Backup Restore + Pre-Restore Safety Snapshot + Reversibility ----------
		console.log("\n[M6-1] Verified backup restore + automatic safety snapshot + monotonic epoch + reversibility...");
		await sendJsonLine(coreSock, {
			type: "memory.upsert",
			projectId: "proj-m6",
			kind: "fact",
			title: "Keep This Fact",
			body: "Present before backup 1",
		});
		const bkp1Resp = await sendJsonLine(coreSock, { type: "project.backup", projectId: "proj-m6" });
		assert.equal(bkp1Resp.type, "project.backup.ok");
		const bkp1 = bkp1Resp.backup;

		await sendJsonLine(coreSock, {
			type: "memory.upsert",
			projectId: "proj-m6",
			kind: "note",
			title: "Accidental Mistake",
			body: "Should disappear when restoring bkp1",
		});

		// Unconfirmed restore must be rejected!
		const unconfRestore = await sendJsonLine(coreSock, {
			type: "project.restore_backup",
			projectId: "proj-m6",
			backupId: bkp1.backupId,
			confirmed: false,
		});
		assert.equal(unconfRestore.type, "error");
		assert.equal(unconfRestore.code, "confirmation_required");

		// Confirmed restore advances epoch monotonically AND creates reversible safety snapshot!
		const restored = await sendJsonLine(coreSock, {
			type: "project.restore_backup",
			projectId: "proj-m6",
			backupId: bkp1.backupId,
			confirmed: true,
		});
		assert.equal(restored.type, "project.restore_backup.ok");
		assert.equal(restored.newEpoch, 2);
		assert.ok(restored.safetyBackupId.startsWith("bkp-"));

		const afterRestore = await sendJsonLine(coreSock, { type: "project.status", projectId: "proj-m6" });
		assert.equal(afterRestore.authority?.epoch, 2);
		assert.ok(afterRestore.memoryNodes.some((n) => n.title === "Keep This Fact"));
		assert.equal(
			afterRestore.memoryNodes.some((n) => n.title === "Accidental Mistake"),
			false,
			"Restored snapshot must roll back post-backup writes",
		);

		// Verify the safety backup itself can be restored to undo the restore!
		const safetyCheck = await sendJsonLine(coreSock, {
			type: "project.verify_backup",
			projectId: "proj-m6",
			backupId: restored.safetyBackupId,
		});
		assert.equal(safetyCheck.valid, true);

		const reversed = await sendJsonLine(coreSock, {
			type: "project.restore_backup",
			projectId: "proj-m6",
			backupId: restored.safetyBackupId,
			confirmed: true,
		});
		assert.equal(reversed.type, "project.restore_backup.ok");
		assert.equal(reversed.newEpoch, 3);
		const afterUndo = await sendJsonLine(coreSock, { type: "project.status", projectId: "proj-m6" });
		assert.ok(afterUndo.memoryNodes.some((n) => n.title === "Accidental Mistake"));

		// Tampered backup must be rejected before touching live project.sqlite!
		const rawBkp = Buffer.from(readFileSync(bkp1.path));
		rawBkp[rawBkp.length - 1] = rawBkp[rawBkp.length - 1] ^ 0xff;
		writeFileSync(bkp1.path, rawBkp);
		const badRestore = await sendJsonLine(coreSock, {
			type: "project.restore_backup",
			projectId: "proj-m6",
			backupId: bkp1.backupId,
			confirmed: true,
		});
		assert.equal(badRestore.type, "error");
		assert.equal(badRestore.code, "backup_invalid");
		console.log(
			"  OK: Verified restore, pre-restore safety snapshot, reversibility (e1->e2->e3), and tamper guard verified",
		);

		// ---------- M6-2: Module Bundle Export, c1:// Deep Link Preview, Secret Rejection & Import ----------
		console.log("\n[M6-2] Shareable module export + c1://module/install deep link preview & gated import...");
		await sendJsonLine(coreSock, {
			type: "modules.upsert",
			projectId: "proj-m6",
			moduleId: "release-tracker",
			name: "Release Tracker",
			enabled: true,
			promptSection: "Summarize verified build, test, and deployment checkpoints clearly.",
			tools: [
				{
					name: "release_git_log",
					description: "Read the 5 most recent commits in the workspace repository.",
					kind: "exec_template",
					commandTemplate: "git log -n 5 --oneline 2>/dev/null || echo 'Not a git repository'",
				},
			],
			hooks: [
				{
					trigger: "afterRun",
					action: "record_timeline",
					eventKind: "release",
				},
			],
		});
		const exported = await sendJsonLine(coreSock, {
			type: "modules.export",
			projectId: "proj-m6",
			moduleId: "release-tracker",
		});
		assert.equal(exported.type, "modules.export.ok");
		assert.ok(exported.deepLink.startsWith("c1://module/install?bundle="));
		assert.ok(exported.bundleJson.includes('"format": "c1.module/1"'));

		const preview = await sendJsonLine(coreSock, {
			type: "modules.preview_import",
			input: exported.deepLink,
		});
		assert.equal(preview.type, "modules.preview_import.ok");
		assert.equal(preview.preview.moduleId, "release-tracker");
		assert.equal(preview.preview.toolCount, 1);
		assert.equal(preview.preview.hookCount, 1);
		assert.ok(preview.preview.capabilities.some((c) => c.includes("approval-gated")));

		// Reject secret-bearing bundle AND non-install c1:// routes!
		const secretBundle = JSON.stringify({
			format: "c1.module/1",
			moduleId: "bad-mod",
			name: "Bad",
			promptSection: "Use sk-1234567890abcdefghijklmnop",
			tools: [],
			hooks: [],
		});
		const rejectedSecret = await sendJsonLine(coreSock, { type: "modules.preview_import", input: secretBundle });
		assert.equal(rejectedSecret.type, "error");
		assert.equal(rejectedSecret.code, "invalid_bundle");

		const rejectedRoute = await sendJsonLine(coreSock, {
			type: "modules.preview_import",
			input: "c1://exec/run?cmd=whoami",
		});
		assert.equal(rejectedRoute.type, "error");

		// Create a second project and import via c1:// deep link (requires confirmed: true!)
		await sendJsonLine(coreSock, {
			type: "projects.create",
			projectId: "proj-recipient",
			name: "Recipient Project",
			workspacePath: ws,
		});
		const unconfImport = await sendJsonLine(coreSock, {
			type: "modules.import",
			projectId: "proj-recipient",
			input: exported.deepLink,
			confirmed: false,
		});
		assert.equal(unconfImport.type, "error");
		assert.equal(unconfImport.code, "confirmation_required");

		const okImport = await sendJsonLine(coreSock, {
			type: "modules.import",
			projectId: "proj-recipient",
			input: exported.deepLink,
			confirmed: true,
		});
		assert.equal(okImport.type, "ok");

		// Prove imported module tool is STILL gated below C1SecurityGate!
		await sendJsonLine(coreSock, {
			type: "work.submit",
			projectId: "proj-recipient",
			requestId: "req-m6-imported-tool",
			content: "CALL_TOOL: release_git_log {}",
		});
		const gatedTool = await waitFor("imported release_git_log approval gate", async () => {
			const st = await sendJsonLine(coreSock, { type: "project.status", projectId: "proj-recipient" });
			return st.approvals.find((a) => a.status === "pending" && a.toolName === "release_git_log") ?? null;
		});
		assert.equal(gatedTool.toolName, "release_git_log");
		console.log("  OK: Module export, c1:// deep link preview, secret/route rejection, and gated import verified");

		// ---------- M6-3: Fast Stateless Helper Classifier (c1_classify) ----------
		console.log("\n[M6-3] Fast stateless read-only classifier helper (c1_classify)...");
		await sendJsonLine(coreSock, {
			type: "work.submit",
			projectId: "proj-m6",
			requestId: "req-m6-classify",
			content:
				'CALL_TOOL: c1_classify {"text":"Production API returned 503 outage errors","labels":["billing","outage","docs"]}',
		});
		const afterClassify = await waitFor("c1_classify returned outage with zero approval prompt", async () => {
			const st = await sendJsonLine(coreSock, { type: "project.status", projectId: "proj-m6" });
			return st.messages.some((m) => m.role === "assistant" && m.text.includes("label=outage")) ? st : null;
		});
		assert.equal(afterClassify.approvals.filter((a) => a.status === "pending").length, 0);
		console.log("  OK: c1_classify ran statelessly without approval prompt and returned schema-validated label=outage");

		// ---------- M6-4: Parallel Isolated Worktree Dev Instances ----------
		console.log("\n[M6-4] Parallel isolated worktree dev instances (scripts/c1-dev-instance.mjs)...");
		const idA = `wt-a-${process.pid % 10000}`;
		const idB = `wt-b-${process.pid % 10000}`;
		try {
			const outA = JSON.parse(
				execFileSync("node", [DEV_SCRIPT, "start", idA, "--faux", "--no-ui"], { encoding: "utf8" }),
			);
			const outB = JSON.parse(
				execFileSync("node", [DEV_SCRIPT, "start", idB, "--faux", "--no-ui"], { encoding: "utf8" }),
			);
			assert.equal(outA.status, "started");
			assert.equal(outB.status, "started");
			assert.notEqual(outA.coreSock, outB.coreSock);
			assert.notEqual(outA.keychainService, outB.keychainService);
			assert.equal(
				statSync(join(REPO_ROOT, "scratch", "dev-instances", idA, "config", "execd.secret")).mode & 0o777,
				0o600,
			);

			const stA = JSON.parse(execFileSync("node", [DEV_SCRIPT, "status", idA], { encoding: "utf8" }));
			const stB = JSON.parse(execFileSync("node", [DEV_SCRIPT, "status", idB], { encoding: "utf8" }));
			assert.equal(stA.status, "running");
			assert.equal(stB.status, "running");
			console.log(
				`  OK: Parallel isolated dev instances ${idA} and ${idB} ran concurrently with distinct sockets & 0600 secrets`,
			);
		} finally {
			execFileSync("node", [DEV_SCRIPT, "clean", idA], { stdio: "ignore" });
			execFileSync("node", [DEV_SCRIPT, "clean", idB], { stdio: "ignore" });
		}

		console.log("\nALL M6 BACKUP RESTORE, MODULE SHARING, CLASSIFIER & PARALLEL WORKTREE TESTS PASSED!");
	} finally {
		await Promise.all([killProc(core), killProc(execd)]);
		rmSync(WORK_DIR, { recursive: true, force: true });
	}
}

main().catch((err) => {
	console.error("M6 TEST FAILED:", err);
	process.exit(1);
});
