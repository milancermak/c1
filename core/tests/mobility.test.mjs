import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const CORE_DIST = resolve(CORE_DIR, "dist/index.js");
const CORE_WORKER = resolve(CORE_DIR, "dist/codemode-worker.js");

const TMP_ROOT = resolve(REPO_ROOT, "scratch/m0-test-run");
const WORKSPACE = join(TMP_ROOT, "workspace");
const EXECD_STATE = join(TMP_ROOT, "execd-state");
const CORE1_DATA = join(TMP_ROOT, "core1-data");
const CORE2_DATA = join(TMP_ROOT, "core2-data");

const EXECD_SOCK = join(TMP_ROOT, "execd.sock");
const CORE1_SOCK = join(TMP_ROOT, "core1.sock");
const CORE2_SOCK = join(TMP_ROOT, "core2.sock");
const EXECD_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const PROJECT_ID = "proj-alpha";

const children = new Set();

function cleanupAll() {
	for (const child of children) {
		try {
			child.kill("SIGKILL");
		} catch {
			// Already dead.
		}
	}
	children.clear();
}

process.on("SIGINT", () => {
	cleanupAll();
	process.exit(130);
});
process.on("SIGTERM", () => {
	cleanupAll();
	process.exit(143);
});

function spawnDaemon(label, cmd, args) {
	return new Promise((resolveReady, rejectReady) => {
		const proc = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
		children.add(proc);
		let stdoutBuf = "";
		let stderrBuf = "";
		let ready = false;

		const timer = setTimeout(() => {
			if (!ready) {
				rejectReady(new Error(`${label} timed out waiting for ready line. stderr:\n${stderrBuf}`));
			}
		}, 15_000);

		proc.stdout.on("data", (chunk) => {
			stdoutBuf += chunk.toString("utf8");
			const nl = stdoutBuf.indexOf("\n");
			if (!ready && nl !== -1) {
				const line = stdoutBuf.slice(0, nl).trim();
				try {
					const parsed = JSON.parse(line);
					if (parsed.ready) {
						ready = true;
						clearTimeout(timer);
						resolveReady({ proc, info: parsed, getStderr: () => stderrBuf });
					}
				} catch {
					// Wait for JSON line.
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

async function waitUntil(desc, fn, timeoutMs = 20_000, intervalMs = 100) {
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
	throw new Error(`Timed out waiting for ${desc}${lastErr ? ` (last error: ${String(lastErr)})` : ""}`);
}

function measureRssKb(pid) {
	const out = execFileSync("ps", ["-o", "rss=", "-p", String(pid)], { encoding: "utf8" }).trim();
	return Number.parseInt(out, 10);
}

function startExecd() {
	return spawnDaemon("c1-execd", EXECD_BIN, [
		"--socket",
		EXECD_SOCK,
		"--workspace",
		WORKSPACE,
		"--state-dir",
		EXECD_STATE,
		"--executor-id",
		"exec-local-1",
		"--secret",
		EXECD_SECRET,
	]);
}

function startCore(label, { socket, dataDir, ownerId, mode }) {
	return spawnDaemon(label, process.execPath, [
		CORE_DIST,
		"--socket",
		socket,
		"--data-dir",
		dataDir,
		"--owner-id",
		ownerId,
		"--project-id",
		PROJECT_ID,
		"--execd-socket",
		EXECD_SOCK,
		"--execd-secret",
		EXECD_SECRET,
		"--mode",
		mode,
		"--faux",
		"--worker",
		CORE_WORKER,
	]);
}

async function run() {
	console.log("=== M0 Path A Mobility & Fault-Injection Suite ===");
	rmSync(TMP_ROOT, { recursive: true, force: true });
	mkdirSync(WORKSPACE, { recursive: true });
	mkdirSync(EXECD_STATE, { recursive: true });
	mkdirSync(CORE1_DATA, { recursive: true });
	mkdirSync(CORE2_DATA, { recursive: true });

	writeFileSync(join(WORKSPACE, "hello.txt"), "C1_CONTAINMENT_OK", "utf8");
	symlinkSync("/etc/hosts", join(WORKSPACE, "escape-link"));

	let execd = await startExecd();
	let core1 = await startCore("core-1", {
		socket: CORE1_SOCK,
		dataDir: CORE1_DATA,
		ownerId: "macbook-core",
		mode: "active",
	});
	const core2 = await startCore("core-2", {
		socket: CORE2_SOCK,
		dataDir: CORE2_DATA,
		ownerId: "linux-core",
		mode: "standby",
	});

	console.log(`Started execd (pid=${execd.proc.pid}, gen=${execd.info.generation})`);
	console.log(`Started core-1 (pid=${core1.proc.pid}) and core-2 standby (pid=${core2.proc.pid})`);

	// ---------------------------------------------------------------------------
	// TEST 1: Containment + Security Gate bypass resistance + scopeDigest binding
	// ---------------------------------------------------------------------------
	console.log("\n[Test 1] Workspace containment & C1SecurityGate bypass resistance...");
	const okRead = await sendRpc(CORE1_SOCK, { type: "fs.read", projectId: PROJECT_ID, path: "hello.txt" });
	assert.equal(okRead.type, "ok");
	assert.equal(okRead.data.content, "C1_CONTAINMENT_OK");

	const travRead = await sendRpc(CORE1_SOCK, {
		type: "fs.read",
		projectId: PROJECT_ID,
		path: "../execd-state/jobs.json",
	});
	assert.equal(travRead.type, "error");
	assert.match(travRead.message, /path_forbidden/);

	const symRead = await sendRpc(CORE1_SOCK, { type: "fs.read", projectId: PROJECT_ID, path: "escape-link" });
	assert.equal(symRead.type, "error");
	assert.match(symRead.message, /path_forbidden/);

	// Explicitly narrow AgentDoc.extensions to exclude any hypothetical policy extension.
	const extRes = await sendRpc(CORE1_SOCK, {
		type: "agent.set_extensions",
		projectId: PROJECT_ID,
		extensions: ["codemode", "c1.exec"],
	});
	assert.equal(extRes.type, "ok");

	const deniedMarker = join(WORKSPACE, "must-not-exist.txt");
	const sub1 = await sendRpc(CORE1_SOCK, {
		type: "work.submit",
		projectId: PROJECT_ID,
		requestId: "req-bypass-1",
		content: `DIRECT_EXEC:echo RAN > ${JSON.stringify(deniedMarker)}`,
	});
	assert.equal(sub1.type, "ok");

	let pending1;
	try {
		pending1 = await waitUntil(
			"pending approval on direct exec_job",
			async () => {
				const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
				return st.approvals.find((a) => a.callId.startsWith("call-direct-") && a.status === "pending");
			},
			5_000,
		);
	} catch (err) {
		const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		console.error("DEBUG core1 status:", JSON.stringify(st, null, 2));
		console.error("DEBUG core1 stderr:", core1.getStderr());
		console.error("DEBUG execd stderr:", execd.getStderr());
		throw err;
	}
	assert.equal(pending1.toolName, "exec_job");
	assert.equal(pending1.epoch, 1);

	// Tampered scopeDigest MUST be rejected.
	const tampered = await sendRpc(CORE1_SOCK, {
		type: "approval.decide",
		projectId: PROJECT_ID,
		callId: pending1.callId,
		decision: "approve",
		scopeDigest: "0".repeat(64),
	});
	assert.equal(tampered.type, "error");
	assert.equal(tampered.code, "scope_digest_mismatch");

	// Valid scopeDigest denial must block tool execution cleanly.
	const denied = await sendRpc(CORE1_SOCK, {
		type: "approval.decide",
		projectId: PROJECT_ID,
		callId: pending1.callId,
		decision: "deny",
		scopeDigest: pending1.scopeDigest,
	});
	assert.equal(denied.type, "ok");

	await waitUntil("core-1 idle after denial", async () => {
		const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		return st.isIdle;
	});
	assert.equal(existsSync(deniedMarker), false, "Denied command must never execute");
	console.log("  PASS: containment, bypass-resistant C1SecurityGate, tampered digest rejection, denial block.");

	// ---------------------------------------------------------------------------
	// TEST 2: KILLER MOBILITY PROOF — Code Mode + detached job + Core 1 -> Core 2 + kill -9
	// ---------------------------------------------------------------------------
	console.log("\n[Test 2] Live Code Mode + detached job + Core 1 -> Core 2 move + kill -9...");
	const counterFile = join(WORKSPACE, "counter.txt");
	const mobilityCmd = `echo 1 >> ${JSON.stringify(counterFile)}; echo STEP_1_STARTED; sleep 3; echo STEP_2_DONE`;
	const promptText = `CODEMODE_EXEC:${mobilityCmd}`;

	// Persist draft first, then atomically submit + clear draft.
	const draftRes = await sendRpc(CORE1_SOCK, { type: "draft.set", projectId: PROJECT_ID, text: promptText });
	assert.equal(draftRes.type, "ok");

	const sub2 = await sendRpc(CORE1_SOCK, {
		type: "work.submit",
		projectId: PROJECT_ID,
		requestId: "req-mobility-1",
		content: promptText,
		expectedDraft: promptText,
	});
	assert.equal(sub2.type, "ok");

	// Wait for Code Mode to invoke nested exec_job and durably park (sleeping) at C1SecurityGate.
	const pendingCm = await waitUntil("sleeping approval for nested Code Mode exec_job", async () => {
		const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		assert.equal(st.draft, "", "Draft must be atomically cleared on work.submit");
		const entry = st.approvals.find((a) => a.callId.includes("/") && a.status === "pending");
		if (!entry) return null;
		return st.sleepingTasks?.includes(entry.taskId) ? entry : null;
	});
	console.log(
		`  Approval durably parked (sleeping) nested call ${pendingCm.callId} (task=${pendingCm.taskId}, epoch=${pendingCm.epoch})`,
	);

	const approvedCm = await sendRpc(CORE1_SOCK, {
		type: "approval.decide",
		projectId: PROJECT_ID,
		callId: pendingCm.callId,
		decision: "approve",
		scopeDigest: pendingCm.scopeDigest,
	});
	assert.equal(approvedCm.type, "ok");
	assert.equal(approvedCm.data.signal, "delivered");

	// Wait until remote job has started on execd AND emitted STEP_1_STARTED (cursor > 0), while STILL running!
	const runningJob = await waitUntil("running job with STEP_1_STARTED received on core-1", async () => {
		const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		return st.jobs.find((j) => j.callId === pendingCm.callId && j.state === "running" && j.cursor > 0);
	});
	console.log(
		`  Job ${runningJob.jobId} running on execd (cursor=${runningJob.cursor} bytes). Initiating 4-phase live move...`,
	);

	// 4-phase live move Core 1 (epoch 1) -> Core 2 (epoch 2).
	const moveRes = await sendRpc(CORE1_SOCK, {
		type: "project.move",
		projectId: PROJECT_ID,
		targetSocket: CORE2_SOCK,
		targetOwnerId: "linux-core",
	});
	assert.equal(moveRes.type, "ok", `project.move failed: ${JSON.stringify(moveRes)}`);
	assert.equal(moveRes.data.previousEpoch, 1);
	assert.equal(moveRes.data.newEpoch, 2);

	// IMMEDIATELY kill -9 Core 1 while the remote job is STILL running!
	core1.proc.kill("SIGKILL");
	await new Promise((r) => setTimeout(r, 150));
	console.log("  Sent SIGKILL (kill -9) to Core 1 while remote job is still in flight.");

	// Respawn Core 1 on its fenced data dir: must refuse writes with ProjectMoved and allow read-only inspection!
	core1 = await startCore("core-1-restarted", {
		socket: CORE1_SOCK,
		dataDir: CORE1_DATA,
		ownerId: "macbook-core",
		mode: "active",
	});
	const fencedStatus = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
	assert.equal(fencedStatus.type, "project.status.ok");
	assert.equal(fencedStatus.readOnly, true);
	assert.equal(fencedStatus.authority.state, "fenced");

	const fencedWrite = await sendRpc(CORE1_SOCK, {
		type: "work.submit",
		projectId: PROJECT_ID,
		requestId: "req-stale-write",
		content: "should fail",
	});
	assert.equal(fencedWrite.type, "project_moved");
	assert.equal(fencedWrite.movedTo.ownerId, "linux-core");
	assert.equal(fencedWrite.movedTo.epoch, 2);
	console.log("  Verified restarted Core 1 is fenced (read-only inspection works, writes return ProjectMoved).");

	// Wait for Core 2 (epoch 2) to finish replaying Code Mode, reattaching to execd, and finishing the turn!
	const core2Final = await waitUntil(
		"Core 2 completion after live move",
		async () => {
			const st = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: PROJECT_ID });
			if (st.type !== "project.status.ok" || !st.isIdle) return null;
			const hasSummary = st.messages.some(
				(m) => m.role === "assistant" && m.text.includes("FINAL_SUMMARY:") && m.text.includes("STEP_2_DONE"),
			);
			return hasSummary ? st : null;
		},
		25_000,
	);

	assert.equal(core2Final.authority.state, "active");
	assert.equal(core2Final.authority.epoch, 2);
	const summaryMsg = [...core2Final.messages].reverse().find((m) => m.role === "assistant");
	assert.ok(summaryMsg?.text.includes("CM_STATUS=exited;EXIT=0;"), `Unexpected summary: ${summaryMsg?.text}`);
	assert.ok(summaryMsg?.text.includes("STEP_1_STARTED"), `Missing STEP_1_STARTED in: ${summaryMsg?.text}`);
	assert.ok(summaryMsg?.text.includes("STEP_2_DONE"), `Missing STEP_2_DONE in: ${summaryMsg?.text}`);

	const counterLines = readFileSync(counterFile, "utf8").trim().split("\n").filter(Boolean);
	assert.equal(counterLines.length, 1, `Expected counter == 1 (zero replay), got ${counterLines.length}`);
	console.log(
		`  PASS: Core 2 completed seamlessly at epoch 2! counter=${counterLines.length} (zero replay), summary="${summaryMsg.text.replace(/\n/g, " | ")}"`,
	);

	// ---------------------------------------------------------------------------
	// TEST 3a: Duplicate requestId deduplication on Core 2
	// ---------------------------------------------------------------------------
	console.log("\n[Test 3a] Duplicate requestId deduplication on Core 2...");
	const dupSub = await sendRpc(CORE2_SOCK, {
		type: "work.submit",
		projectId: PROJECT_ID,
		requestId: "req-mobility-1",
		content: promptText,
	});
	assert.equal(dupSub.type, "ok");
	await new Promise((r) => setTimeout(r, 400));
	const counterAfterDup = readFileSync(counterFile, "utf8").trim().split("\n").filter(Boolean);
	assert.equal(counterAfterDup.length, 1, "Duplicate requestId must never replay work");
	console.log("  PASS: duplicate requestId returned existing submission with zero replay.");

	// ---------------------------------------------------------------------------
	// TEST 3b: Runaway output flood (20 MiB) — bounded RSS on c1-execd
	// ---------------------------------------------------------------------------
	console.log("\n[Test 3b] Runaway output flood (20 MiB stdout) & c1-execd RSS check...");
	const floodCmd = "dd if=/dev/zero bs=1048576 count=20 2>/dev/null | tr '\\0' 'A'";
	const floodSub = await sendRpc(CORE2_SOCK, {
		type: "work.submit",
		projectId: PROJECT_ID,
		requestId: "req-flood-1",
		content: `DIRECT_EXEC:${floodCmd}`,
	});
	assert.equal(floodSub.type, "ok");

	const pendingFlood = await waitUntil("pending approval for flood job", async () => {
		const st = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: PROJECT_ID });
		return st.approvals.find((a) => a.status === "pending" && a.epoch === 2);
	});
	const approveFlood = await sendRpc(CORE2_SOCK, {
		type: "approval.decide",
		projectId: PROJECT_ID,
		callId: pendingFlood.callId,
		decision: "approve",
		scopeDigest: pendingFlood.scopeDigest,
	});
	assert.equal(approveFlood.type, "ok");

	let peakRssKb = measureRssKb(execd.proc.pid);
	await waitUntil(
		"flood job completion",
		async () => {
			peakRssKb = Math.max(peakRssKb, measureRssKb(execd.proc.pid));
			const st = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: PROJECT_ID });
			return st.isIdle && st.jobs.some((j) => j.callId === pendingFlood.callId && j.state === "exited");
		},
		25_000,
	);
	const peakRssMb = peakRssKb / 1024;
	assert.ok(peakRssMb < 48, `Expected c1-execd RSS < 48 MiB during 20 MiB flood, measured ${peakRssMb.toFixed(1)} MiB`);
	console.log(`  PASS: 20 MiB flood completed cleanly with c1-execd peak RSS = ${peakRssMb.toFixed(1)} MiB.`);

	// ---------------------------------------------------------------------------
	// TEST 3c: Executor kill -9 + restart mid-job -> honest uncertainty (ZERO silent replay)
	// ---------------------------------------------------------------------------
	console.log("\n[Test 3c] Executor kill -9 & restart mid-job (honest uncertainty, zero replay)...");
	const crashCounter = join(WORKSPACE, "crash-counter.txt");
	const crashCmd = `echo 1 >> ${JSON.stringify(crashCounter)}; echo CRASH_JOB_RUNNING; sleep 15`;
	const crashSub = await sendRpc(CORE2_SOCK, {
		type: "work.submit",
		projectId: PROJECT_ID,
		requestId: "req-exec-crash-1",
		content: `DIRECT_EXEC:${crashCmd}`,
	});
	assert.equal(crashSub.type, "ok");

	const pendingCrash = await waitUntil("pending approval for crash job", async () => {
		const st = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: PROJECT_ID });
		return st.approvals.find((a) => a.status === "pending" && a.epoch === 2);
	});
	const approveCrash = await sendRpc(CORE2_SOCK, {
		type: "approval.decide",
		projectId: PROJECT_ID,
		callId: pendingCrash.callId,
		decision: "approve",
		scopeDigest: pendingCrash.scopeDigest,
	});
	assert.equal(approveCrash.type, "ok");

	await waitUntil("crash job running and counter incremented", async () => {
		if (!existsSync(crashCounter)) return false;
		const st = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: PROJECT_ID });
		return st.jobs.some((j) => j.callId === pendingCrash.callId && j.state === "running" && j.cursor > 0);
	});

	// Kill -9 executor and immediately restart on same state dir (new generation!).
	const oldGen = execd.info.generation;
	execd.proc.kill("SIGKILL");
	await new Promise((r) => setTimeout(r, 150));
	execd = await startExecd();
	assert.notEqual(execd.info.generation, oldGen, "Restarted executor must mint a fresh generation");
	console.log(`  Executor restarted with new generation ${execd.info.generation} (was ${oldGen}).`);

	const crashSettled = await waitUntil(
		"Core 2 surfaces lost_on_executor_restart",
		async () => {
			const st = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: PROJECT_ID });
			if (!st.isIdle) return null;
			const job = st.jobs.find((j) => j.callId === pendingCrash.callId);
			return job?.state === "lost_on_executor_restart" ? st : null;
		},
		20_000,
	);
	const crashCount = readFileSync(crashCounter, "utf8").trim().split("\n").filter(Boolean).length;
	assert.equal(crashCount, 1, `Crash job MUST NOT silently replay; counter=${crashCount}`);
	const lastCrashMsg = [...crashSettled.messages].reverse().find((m) => m.role === "assistant");
	assert.ok(
		lastCrashMsg?.text.includes("NOT replayed"),
		`Expected honest uncertainty message, got: ${lastCrashMsg?.text}`,
	);
	console.log(
		`  PASS: executor crash surfaced lost_on_executor_restart with crash-counter=${crashCount} (zero replay).`,
	);

	// ---------------------------------------------------------------------------
	// TEST 4: Mechanical Lint Negative Verification (Biome must reject forbidden imports)
	// ---------------------------------------------------------------------------
	console.log("\n[Test 4] Mechanical lint negative verification (Biome bans)...");
	const badChordFile = join(CORE_DIR, "src/__neg_chord_test.ts");
	const badProtoFile = join(CORE_DIR, "src/proto/__neg_pi_test.ts");
	try {
		writeFileSync(badChordFile, 'import * as http from "@earendil-works/chord/http";\nexport const x = http;\n');
		let chordRejected = false;
		try {
			execFileSync("npm", ["--prefix", CORE_DIR, "run", "lint"], { stdio: "pipe" });
		} catch (err) {
			const out = `${err.stdout?.toString() ?? ""}${err.stderr?.toString() ?? ""}`;
			chordRejected = out.includes("Forbidden Chord runtime subpath");
		}
		assert.equal(chordRejected, true, "Biome MUST reject forbidden @earendil-works/chord/http import");
		unlinkSync(badChordFile);

		writeFileSync(badProtoFile, 'import { Harness } from "@earendil-works/pi-durable";\nexport const y = Harness;\n');
		let protoRejected = false;
		try {
			execFileSync("npm", ["--prefix", CORE_DIR, "run", "lint"], { stdio: "pipe" });
		} catch (err) {
			const out = `${err.stdout?.toString() ?? ""}${err.stderr?.toString() ?? ""}`;
			protoRejected = out.includes("c1.proto/1 must stay completely free of Pi types");
		}
		assert.equal(protoRejected, true, "Biome MUST reject Pi imports inside src/proto/");
	} finally {
		if (existsSync(badChordFile)) unlinkSync(badChordFile);
		if (existsSync(badProtoFile)) unlinkSync(badProtoFile);
	}
	console.log("  PASS: Biome mechanically rejects forbidden Chord runtime imports and Pi imports in src/proto/.");

	console.log("\n=== ALL M0 PATH A VERIFICATION & FAULT-INJECTION CHECKS PASSED ===");
}

run()
	.catch((err) => {
		console.error("\nM0 TEST FAILED:", err);
		process.exitCode = 1;
	})
	.finally(() => {
		cleanupAll();
		rmSync(TMP_ROOT, { recursive: true, force: true });
	});
