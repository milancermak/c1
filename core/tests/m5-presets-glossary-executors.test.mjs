import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const WORK_DIR = resolve(REPO_ROOT, "scratch/m5-test-run");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const CORE_BIN = resolve(CORE_DIR, "dist/index.js");
const WORKER_BIN = resolve(CORE_DIR, "dist/codemode-worker.js");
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
	console.log("=== M5 Presets, Automated Glossary, Separate Executors & Verified Backups Suite ===");
	rmSync(WORK_DIR, { recursive: true, force: true });
	const wsA = join(WORK_DIR, "ws-a");
	const wsB = join(WORK_DIR, "ws-b");
	mkdirSync(wsA, { recursive: true });
	mkdirSync(wsB, { recursive: true });

	const execASock = join(WORK_DIR, "exec-a.sock");
	const execBSock = join(WORK_DIR, "exec-b.sock");
	const core1Sock = join(WORK_DIR, "core1.sock");
	const core2Sock = join(WORK_DIR, "core2.sock");

	const execA = spawnDaemon(
		EXECD_BIN,
		[
			"--socket",
			execASock,
			"--state-dir",
			join(WORK_DIR, "exec-a-state"),
			"--workspace",
			wsA,
			"--executor-id",
			"exec-primary",
		],
		"execA",
		{ C1_EXECD_SECRET: SHARED_SECRET },
	);
	const execB = spawnDaemon(
		EXECD_BIN,
		[
			"--socket",
			execBSock,
			"--state-dir",
			join(WORK_DIR, "exec-b-state"),
			"--workspace",
			wsB,
			"--executor-id",
			"exec-secondary",
		],
		"execB",
		{ C1_EXECD_SECRET: SHARED_SECRET },
	);
	let core1;
	let core2;

	try {
		await Promise.all([waitForFile(execASock), waitForFile(execBSock)]);

		core1 = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				core1Sock,
				"--data-dir",
				join(WORK_DIR, "core1-data"),
				"--owner-id",
				"mac-m5",
				"--project-id",
				"proj-m5",
				"--project-name",
				"C1 M5",
				"--workspace",
				wsA,
				"--execd-socket",
				execASock,
				"--worker",
				WORKER_BIN,
				"--mode",
				"active",
				"--faux",
			],
			"core1",
			{ C1_EXECD_SECRET: SHARED_SECRET },
		);
		core2 = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				core2Sock,
				"--data-dir",
				join(WORK_DIR, "core2-data"),
				"--owner-id",
				"briq-m5",
				"--project-id",
				"proj-m5",
				"--workspace",
				wsA,
				"--execd-socket",
				execASock,
				"--worker",
				WORKER_BIN,
				"--mode",
				"standby",
				"--faux",
			],
			"core2",
			{ C1_EXECD_SECRET: SHARED_SECRET },
		);

		await Promise.all([waitForFile(core1Sock), waitForFile(core2Sock)]);

		// ---------- M5-1: Domain-agnostic empty core presets & custom project module C1SecurityGate enforcement ----------
		console.log("\n[M5-1] Domain-agnostic core presets (empty) + live custom module C1SecurityGate enforcement...");
		const presetsResp = await sendJsonLine(core1Sock, { type: "modules.presets" });
		assert.equal(presetsResp.type, "modules.presets.ok");
		assert.equal(presetsResp.presets.length, 0, "dev-specific built-in module presets must be stripped from core");

		const removedPreset = await sendJsonLine(core1Sock, {
			type: "modules.install_preset",
			projectId: "proj-m5",
			presetId: "glossary-keeper",
		});
		assert.equal(removedPreset.type, "error");
		assert.equal(removedPreset.code, "not_found");

		const installCustom = await sendJsonLine(core1Sock, {
			type: "modules.upsert",
			projectId: "proj-m5",
			moduleId: "glossary-keeper",
			name: "Glossary Keeper",
			enabled: true,
			promptSection: "Track domain terminology and invariants in project memory.",
			tools: [
				{
					name: "glossary_inspect_workspace",
					description: "List GLOSSARY.md and docs/ files in the workspace (read-only check).",
					kind: "exec_template",
					commandTemplate: "ls -la GLOSSARY.md docs 2>/dev/null || echo 'No GLOSSARY.md yet'",
				},
			],
			hooks: [
				{
					trigger: "afterRun",
					action: "record_timeline",
					eventKind: "glossary",
				},
			],
		});
		assert.equal(installCustom.type, "ok");

		// Prove preset tool is still strictly gated by C1SecurityGate!
		await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-m5",
			requestId: "req-m5-preset-tool",
			content: "CALL_TOOL: glossary_inspect_workspace {}",
		});
		const pendingTool = await waitFor("glossary_inspect_workspace approval gate", async () => {
			const st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-m5" });
			return st.approvals.find((a) => a.status === "pending" && a.toolName === "glossary_inspect_workspace") ?? null;
		});
		await sendJsonLine(core1Sock, {
			type: "approval.decide",
			projectId: "proj-m5",
			callId: pendingTool.callId,
			decision: "approve",
			scopeDigest: pendingTool.scopeDigest,
		});
		await waitFor("afterRun glossary timeline event recorded", async () => {
			const st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-m5" });
			return st.timeline.some((e) => e.kind === "glossary" && e.source === "module:glossary-keeper");
		});
		console.log("  OK: Curated presets install live, gate tools below C1SecurityGate, and fire afterRun hooks");

		// ---------- M5-2: Glossary scan, secret filtering, disputed detection, and contained GLOSSARY.md sync ----------
		console.log("\n[M5-2] Glossary scan + secret filtering + disputed detection + confirmed GLOSSARY.md write...");
		await sendJsonLine(core1Sock, {
			type: "memory.upsert",
			projectId: "proj-m5",
			kind: "glossary",
			title: "Client",
			body: "Native Exact UI acting as pure observer and commander.",
		});
		await sendJsonLine(core1Sock, {
			type: "memory.upsert",
			projectId: "proj-m5",
			kind: "glossary",
			title: "Core",
			body: "Durable single-writer project coordinator on Node 26.",
		});
		await sendJsonLine(core1Sock, {
			type: "memory.upsert",
			projectId: "proj-m5",
			kind: "decision",
			title: "Single-Writer Epoch",
			body: "Only one Core may hold write authority for a project at any epoch.",
			tags: ["invariant"],
		});

		// Add chat turn with a candidate term AND a secret-like line that MUST be excluded.
		await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-m5",
			requestId: "req-m5-glossary-chat",
			content:
				"PLAIN_REPLY: **Executor**: Detached Rust tool daemon running jobs.\n**SecretLeak**: sk-1234567890abcdefghijklmnop",
		});
		await waitFor("glossary turn completed", async () => {
			const st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-m5" });
			return st.messages.some((m) => m.role === "assistant" && m.text.includes("Detached Rust tool daemon"));
		});

		const scan1 = await sendJsonLine(core1Sock, { type: "glossary.scan", projectId: "proj-m5" });
		assert.equal(scan1.type, "glossary.scan.ok");
		assert.equal(scan1.existingFileFound, false);
		assert.equal(scan1.glossaryNodeCount, 2);
		assert.ok(scan1.candidates.some((c) => c.term === "Client" && c.status === "new"));
		assert.ok(
			scan1.candidates.some((c) => c.term === "Executor" && c.status === "new" && c.source === "chat:assistant"),
		);
		assert.equal(
			scan1.candidates.some((c) => c.term === "SecretLeak"),
			false,
			"Secret-like lines must never be surfaced into glossary candidates",
		);

		// Unconfirmed sync must be rejected!
		const unconfSync = await sendJsonLine(core1Sock, {
			type: "glossary.sync_file",
			projectId: "proj-m5",
			confirmed: false,
		});
		assert.equal(unconfSync.type, "error");
		assert.equal(unconfSync.code, "confirmation_required");

		// Path traversal must be blocked by c1-execd containment!
		const escapeSync = await sendJsonLine(core1Sock, {
			type: "glossary.sync_file",
			projectId: "proj-m5",
			path: "../escape-glossary.md",
			confirmed: true,
		});
		assert.equal(escapeSync.type, "error");

		// Confirmed sync writes GLOSSARY.md via c1-execd!
		const okSync = await sendJsonLine(core1Sock, {
			type: "glossary.sync_file",
			projectId: "proj-m5",
			confirmed: true,
		});
		assert.equal(okSync.type, "glossary.sync_file.ok");
		assert.equal(okSync.path, "GLOSSARY.md");
		assert.equal(okSync.termCount, 3);
		const writtenGlossary = readFileSync(join(wsA, "GLOSSARY.md"), "utf8");
		assert.ok(writtenGlossary.includes("- **Client**: Native Exact UI"));
		assert.ok(writtenGlossary.includes("## Domain Invariants"));
		assert.ok(writtenGlossary.includes("- **Single-Writer Epoch**: Only one Core"));
		assert.equal(writtenGlossary.includes("sk-123456"), false);

		// Introduce a conflicting definition in GLOSSARY.md and verify scan flags it as `disputed`!
		writeFileSync(
			join(wsA, "GLOSSARY.md"),
			"# C1 M5 Glossary\n\n## Terminology\n\n- **Core**: Conflicting definition that drifts from memory.\n",
			"utf8",
		);
		const scanDisputed = await sendJsonLine(core1Sock, { type: "glossary.scan", projectId: "proj-m5" });
		assert.equal(scanDisputed.type, "glossary.scan.ok");
		assert.equal(scanDisputed.existingFileFound, true);
		assert.ok(
			scanDisputed.candidates.some((c) => c.term === "Core" && c.status === "disputed"),
			`Expected Core to be flagged disputed: ${JSON.stringify(scanDisputed.candidates)}`,
		);
		console.log("  OK: Glossary scan, secret filtering, containment, GLOSSARY.md export, and drift detection verified");

		// ---------- M5-3: Separate Verified Executor Placement (Independent of Core Ownership) ----------
		console.log("\n[M5-3] hosts.verify + project.set_executor (separate from Core) + survives Core move...");
		const verifyOk = await sendJsonLine(core1Sock, {
			type: "hosts.verify",
			hostId: "exec-b",
			kind: "executor",
			endpoint: execBSock,
		});
		assert.equal(verifyOk.type, "hosts.verify.ok");
		assert.equal(verifyOk.result.ok, true);
		assert.equal(verifyOk.result.identity, "exec-secondary");
		assert.ok(verifyOk.result.workspaceRoot.endsWith("ws-b"));

		const verifyDead = await sendJsonLine(core1Sock, {
			type: "hosts.verify",
			hostId: "dead-exec",
			kind: "executor",
			endpoint: join(WORK_DIR, "missing.sock"),
		});
		assert.equal(verifyDead.type, "hosts.verify.ok");
		assert.equal(verifyDead.result.ok, false);

		const unconfExec = await sendJsonLine(core1Sock, {
			type: "project.set_executor",
			projectId: "proj-m5",
			hostId: "exec-b",
			endpoint: execBSock,
			confirmed: false,
		});
		assert.equal(unconfExec.type, "error");
		assert.equal(unconfExec.code, "confirmation_required");

		const badExec = await sendJsonLine(core1Sock, {
			type: "project.set_executor",
			projectId: "proj-m5",
			hostId: "dead-exec",
			endpoint: join(WORK_DIR, "missing.sock"),
			confirmed: true,
		});
		assert.equal(badExec.type, "error");
		assert.equal(badExec.code, "executor_unreachable");

		const setExec = await sendJsonLine(core1Sock, {
			type: "project.set_executor",
			projectId: "proj-m5",
			hostId: "exec-b",
			endpoint: execBSock,
			confirmed: true,
		});
		assert.equal(setExec.type, "ok");

		// Prove Core stayed on mac-m5 at epoch 1, while execution routes to exec-secondary (ws-b)!
		await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-m5",
			requestId: "req-m5-exec-b-pwd",
			content: "DIRECT_EXEC: pwd",
		});
		const pwdApproval = await waitFor("DIRECT_EXEC pwd approval", async () => {
			const st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-m5" });
			return st.approvals.find((a) => a.status === "pending" && a.toolName === "exec_job") ?? null;
		});
		await sendJsonLine(core1Sock, {
			type: "approval.decide",
			projectId: "proj-m5",
			callId: pwdApproval.callId,
			decision: "approve",
			scopeDigest: pwdApproval.scopeDigest,
		});
		const afterPwd = await waitFor("pwd ran inside ws-b on exec-secondary", async () => {
			const st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-m5" });
			return st.messages.some((m) => m.role === "assistant" && m.text.includes("ws-b")) ? st : null;
		});
		assert.equal(afterPwd.authority?.ownerId, "mac-m5");
		assert.equal(afterPwd.authority?.epoch, 1);
		assert.equal(afterPwd.executor?.mode, "custom");
		assert.equal(afterPwd.executor?.executorId, "exec-secondary");

		// Live move Core 1 -> Core 2 + SIGKILL Core 1 -> prove per-project Executor config survived in project.sqlite!
		const moved = await sendJsonLine(core1Sock, {
			type: "project.move",
			projectId: "proj-m5",
			targetOwnerId: "briq-m5",
			targetSocket: core2Sock,
		});
		assert.equal(moved.type, "ok");
		await killProc(core1);
		core1 = undefined;

		const movedStatus = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-m5" });
		assert.equal(movedStatus.type, "project.status.ok");
		assert.equal(movedStatus.authority?.epoch, 2);
		assert.equal(movedStatus.executor?.mode, "custom");
		assert.equal(movedStatus.executor?.executorId, "exec-secondary");
		console.log(
			"  OK: Separate per-project Executor verified, switched without Core move, and survived Core move + SIGKILL",
		);

		// ---------- M5-4: Local Versioned Backup + Cryptographic & SQLite Integrity Verification ----------
		console.log("\n[M5-4] Local verified SQLite backup + SHA-256 & PRAGMA integrity_check + tamper detection...");
		const backupResp = await sendJsonLine(core2Sock, { type: "project.backup", projectId: "proj-m5" });
		assert.equal(backupResp.type, "project.backup.ok");
		const backup = backupResp.backup;
		assert.equal(backup.epoch, 2);
		assert.equal(statSync(backup.path).mode & 0o777, 0o600);

		const verifyBackupOk = await sendJsonLine(core2Sock, {
			type: "project.verify_backup",
			projectId: "proj-m5",
			backupId: backup.backupId,
		});
		assert.equal(verifyBackupOk.type, "project.verify_backup.ok");
		assert.equal(verifyBackupOk.valid, true);
		assert.equal(verifyBackupOk.sha256Ok, true);
		assert.equal(verifyBackupOk.integrityOk, true);

		// Corrupt 1 byte on disk and verify tamper detection fails loudly!
		const rawBytes = Buffer.from(readFileSync(backup.path));
		rawBytes[rawBytes.length - 1] = rawBytes[rawBytes.length - 1] ^ 0xff;
		writeFileSync(backup.path, rawBytes);

		const verifyTampered = await sendJsonLine(core2Sock, {
			type: "project.verify_backup",
			projectId: "proj-m5",
			backupId: backup.backupId,
		});
		assert.equal(verifyTampered.type, "project.verify_backup.ok");
		assert.equal(verifyTampered.valid, false);
		assert.equal(verifyTampered.sha256Ok, false);
		console.log("  OK: Backup creation (0600), SHA-256 + SQLite integrity_check, and tamper detection verified");

		console.log("\nALL M5 PRESETS, GLOSSARY, EXECUTOR PLACEMENT & BACKUP TESTS PASSED!");
	} finally {
		await Promise.all([killProc(core1), killProc(core2), killProc(execA), killProc(execB)]);
		rmSync(WORK_DIR, { recursive: true, force: true });
	}
}

main().catch((err) => {
	console.error("M5 TEST FAILED:", err);
	process.exit(1);
});
