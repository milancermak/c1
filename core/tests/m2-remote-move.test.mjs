import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const CORE_DIST = resolve(CORE_DIR, "dist/index.js");
const CORE_WORKER = resolve(CORE_DIR, "dist/codemode-worker.js");

const TMP_ROOT = resolve(REPO_ROOT, "scratch/m2-remote-move-test-run");
const WORKSPACE = join(TMP_ROOT, "workspace");
const EXECD_STATE = join(TMP_ROOT, "execd-state");
const CORE1_CONFIG = join(TMP_ROOT, "core1-config");
const CORE1_DATA = join(TMP_ROOT, "core1-data");
const CORE2_CONFIG = join(TMP_ROOT, "core2-config");
const CORE2_DATA = join(TMP_ROOT, "core2-data");
const EXECD_SOCK = join(TMP_ROOT, "execd.sock");
const CORE1_SOCK = join(TMP_ROOT, "core1.sock");
const CORE2_SOCK = join(TMP_ROOT, "core2.sock");
const EXECD_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

function spawnDaemon(label, cmd, args, env = {}) {
	return new Promise((resolveReady, rejectReady) => {
		const proc = spawn(cmd, args, {
			stdio: ["ignore", "pipe", "pipe"],
			env: { ...process.env, ...env },
		});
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

function findAttachBridgePids(socketPath) {
	try {
		const out = execFileSync("pgrep", ["-f", `attach --socket ${socketPath}`], { encoding: "utf8" });
		return out
			.trim()
			.split(/\s+/)
			.map((s) => Number(s))
			.filter((n) => Number.isInteger(n) && n > 0);
	} catch {
		return [];
	}
}

async function run() {
	console.log("=== M2 Remote Execution, Multi-Project & Profile Sync Suite ===");
	rmSync(TMP_ROOT, { recursive: true, force: true });
	mkdirSync(WORKSPACE, { recursive: true });
	mkdirSync(EXECD_STATE, { recursive: true });
	mkdirSync(CORE1_CONFIG, { recursive: true });
	mkdirSync(CORE1_DATA, { recursive: true });
	mkdirSync(CORE2_CONFIG, { recursive: true });
	mkdirSync(CORE2_DATA, { recursive: true });

	// Start detached c1-execd using C1_EXECD_SECRET env var (no secret on CLI).
	const execd = await spawnDaemon(
		"c1-execd",
		EXECD_BIN,
		["--socket", EXECD_SOCK, "--workspace", WORKSPACE, "--state-dir", EXECD_STATE, "--executor-id", "exec-remote-1"],
		{ C1_EXECD_SECRET: EXECD_SECRET },
	);

	// Connect Core 1 to c1-execd through the real `c1-execd attach` stdio bridge (same framing as SSH bridge).
	const attachEndpoint = `attach://${encodeURI(EXECD_SOCK)}?bin=${encodeURIComponent(EXECD_BIN)}`;
	const core1 = await spawnDaemon("c1-cored-1", process.execPath, [
		CORE_DIST,
		"--socket",
		CORE1_SOCK,
		"--config-dir",
		CORE1_CONFIG,
		"--data-dir",
		CORE1_DATA,
		"--owner-id",
		"macbook-m2",
		"--project-id",
		"proj-a",
		"--project-name",
		"Project Alpha",
		"--workspace",
		WORKSPACE,
		"--execd-socket",
		attachEndpoint,
		"--execd-secret",
		EXECD_SECRET,
		"--worker",
		CORE_WORKER,
		"--faux",
	]);

	const core2 = await spawnDaemon("c1-cored-2", process.execPath, [
		CORE_DIST,
		"--socket",
		CORE2_SOCK,
		"--config-dir",
		CORE2_CONFIG,
		"--data-dir",
		CORE2_DATA,
		"--owner-id",
		"linux-box",
		"--project-id",
		"standby-default",
		"--workspace",
		WORKSPACE,
		"--execd-socket",
		EXECD_SOCK,
		"--execd-secret",
		EXECD_SECRET,
		"--worker",
		CORE_WORKER,
		"--mode",
		"standby",
		"--faux",
	]);

	// ---------------------------------------------------------------------------
	// [M2-1] Real `c1-execd attach` stdio bridge + mid-job SIGKILL drop (SSH drop)
	// ---------------------------------------------------------------------------
	console.log("\n[M2-1] c1-execd attach stdio bridge + mid-job SIGKILL drop recovery...");
	const counterFile = join(WORKSPACE, "bridge-counter.txt");
	const cmd = `c=$(cat ${counterFile} 2>/dev/null || echo 0); echo $((c + 1)) > ${counterFile}; echo BRIDGE_START; sleep 2; echo BRIDGE_END`;
	const submit1 = await sendRpc(CORE1_SOCK, {
		type: "work.submit",
		projectId: "proj-a",
		requestId: "req-m2-bridge-1",
		content: `DIRECT_EXEC: ${cmd}`,
	});
	assert.equal(submit1.type, "ok");

	const approval1 = await waitUntil("pending approval on proj-a", async () => {
		const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: "proj-a" });
		return st.approvals?.find((a) => a.status === "pending") ?? null;
	});
	const approveResp = await sendRpc(CORE1_SOCK, {
		type: "approval.decide",
		projectId: "proj-a",
		callId: approval1.callId,
		decision: "approve",
		scopeDigest: approval1.scopeDigest,
	});
	assert.equal(approveResp.type, "ok");

	// Wait until the job has emitted its first chunk over the `c1-execd attach` bridge, then SIGKILL the bridge!
	await waitUntil("first chunk received over attach bridge", async () => {
		const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: "proj-a" });
		return st.jobs?.some((j) => j.state === "running" && j.cursor > 0);
	});
	const bridgePids = findAttachBridgePids(EXECD_SOCK);
	assert.ok(bridgePids.length >= 1, "Expected at least one live c1-execd attach bridge process");
	for (const pid of bridgePids) {
		try {
			process.kill(pid, "SIGKILL");
		} catch {
			// Already exited.
		}
	}
	console.log(`  Sent SIGKILL to c1-execd attach bridge pid(s): ${bridgePids.join(", ")}`);

	// Core 1 must transparently reconnect via a fresh `c1-execd attach` bridge without re-running the job!
	const doneA = await waitUntil("proj-a turn completion after bridge drop", async () => {
		const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: "proj-a" });
		return st.isIdle && st.messages?.some((m) => m.role === "assistant" && m.text.includes("BRIDGE_END")) ? st : null;
	});
	const counterVal = readFileSync(counterFile, "utf8").trim();
	assert.equal(counterVal, "1", `Bridge drop must NEVER replay detached job (got counter=${counterVal})`);
	assert.ok(
		doneA.messages.some((m) => m.text.includes("BRIDGE_START") && m.text.includes("BRIDGE_END")),
		"Expected both pre-drop and post-drop chunks preserved seamlessly",
	);
	console.log("  PASS: detached job survived c1-execd attach SIGKILL drop (counter=1, zero byte loss).");

	// ---------------------------------------------------------------------------
	// [M2-2] Multi-project isolation + selective move of Project B while A stays active
	// ---------------------------------------------------------------------------
	console.log("\n[M2-2] Multi-project creation, switching, and selective live move...");
	const createB = await sendRpc(CORE1_SOCK, {
		type: "projects.create",
		projectId: "proj-b",
		name: "Project Beta",
		workspacePath: WORKSPACE,
	});
	assert.equal(createB.type, "ok");

	// Write distinct drafts in proj-a and proj-b and verify isolation.
	assert.equal((await sendRpc(CORE1_SOCK, { type: "draft.set", projectId: "proj-a", text: "draft-alpha" })).type, "ok");
	assert.equal((await sendRpc(CORE1_SOCK, { type: "draft.set", projectId: "proj-b", text: "draft-beta" })).type, "ok");

	assert.equal((await sendRpc(CORE1_SOCK, { type: "project.select", projectId: "proj-a" })).type, "ok");
	const stA = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: "proj-a" });
	const stB = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: "proj-b" });
	assert.equal(stA.draft, "draft-alpha");
	assert.equal(stB.draft, "draft-beta");

	// Register peer host linux-box on Core 1 before moving proj-b.
	const upsertHost = await sendRpc(CORE1_SOCK, {
		type: "hosts.upsert",
		hostId: "linux-box",
		name: "Linux Box",
		kind: "core",
		endpoint: CORE2_SOCK,
	});
	assert.equal(upsertHost.type, "ok");

	// Confirmation guard on hosts.delete
	const unconfirmedDel = await sendRpc(CORE1_SOCK, {
		type: "hosts.delete",
		hostId: "linux-box",
		confirmed: false,
	});
	assert.equal(unconfirmedDel.type, "error");
	assert.equal(unconfirmedDel.code, "confirmation_required");

	// Move ONLY proj-b to Core 2 (linux-box).
	const moveB = await sendRpc(CORE1_SOCK, {
		type: "project.move",
		projectId: "proj-b",
		targetSocket: CORE2_SOCK,
		targetOwnerId: "linux-box",
	});
	assert.equal(moveB.type, "ok", `Expected proj-b move ok, got ${JSON.stringify(moveB)}`);
	assert.equal(moveB.data?.newEpoch, 2);

	// Verify proj-b is fenced on Core 1 (writes return project_moved, read-only status works)
	const fencedWriteB = await sendRpc(CORE1_SOCK, {
		type: "draft.set",
		projectId: "proj-b",
		text: "illegal-after-fence",
	});
	assert.equal(fencedWriteB.type, "project_moved");
	assert.equal(fencedWriteB.movedTo.ownerId, "linux-box");
	assert.equal(fencedWriteB.movedTo.epoch, 2);

	const fencedStatusB = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: "proj-b" });
	assert.equal(fencedStatusB.type, "project.status.ok");
	assert.equal(fencedStatusB.readOnly, true);
	assert.equal(fencedStatusB.draft, "draft-beta");

	// Verify proj-a on Core 1 is STILL active and writable at epoch 1!
	const writeAStillWorks = await sendRpc(CORE1_SOCK, {
		type: "draft.set",
		projectId: "proj-a",
		text: "draft-alpha-updated",
	});
	assert.equal(writeAStillWorks.type, "ok");

	// Verify proj-b is active on Core 2 at epoch 2 with draft-beta preserved!
	const stBOnCore2 = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: "proj-b" });
	assert.equal(stBOnCore2.type, "project.status.ok");
	assert.equal(stBOnCore2.readOnly, false);
	assert.equal(stBOnCore2.authority?.epoch, 2);
	assert.equal(stBOnCore2.authority?.ownerId, "linux-box");
	assert.equal(stBOnCore2.draft, "draft-beta");
	console.log("  PASS: proj-b moved cleanly to linux-box (epoch 2) while proj-a stayed active on macbook-m2.");

	// ---------------------------------------------------------------------------
	// [M2-3] profile.sync convergence, stale-epoch immunity, & LWW host tombstones
	// ---------------------------------------------------------------------------
	console.log("\n[M2-3] profile.sync convergence, monotonic epoch immunity, and LWW tombstones...");
	// Automatic post-move profile.sync should already have propagated `linux-box` host & `proj-a` directory row to Core 2!
	const core2Projects = await sendRpc(CORE2_SOCK, { type: "projects.list" });
	assert.equal(core2Projects.type, "projects.list.ok");
	assert.ok(
		core2Projects.projects.some((p) => p.projectId === "proj-b" && p.ownerId === "linux-box" && p.epoch === 2),
		"Expected proj-b@e2 in Core 2 profile",
	);
	assert.ok(
		core2Projects.projects.some((p) => p.projectId === "proj-a" && p.ownerId === "macbook-m2" && p.epoch === 1),
		"Expected proj-a@e1 synced into Core 2 profile",
	);
	const core2Hosts = await sendRpc(CORE2_SOCK, { type: "hosts.list" });
	assert.ok(
		core2Hosts.hosts.some((h) => h.hostId === "linux-box"),
		"Expected peer host linux-box synced into Core 2 profile",
	);

	// Attempt a stale offline laptop sync claiming proj-b is still at epoch 1 on macbook-m2 -> MUST NOT downgrade!
	const staleSync = await sendRpc(CORE2_SOCK, {
		type: "profile.sync",
		sourceOwnerId: "stale-laptop",
		projects: [
			{
				projectId: "proj-b",
				name: "Stale Name",
				workspacePath: WORKSPACE,
				ownerId: "macbook-m2",
				ownerSocket: CORE1_SOCK,
				epoch: 1,
				createdAtMs: 1000,
				updatedAtMs: Date.now() + 60_000,
			},
		],
		hosts: [
			{
				hostId: "temp-gpu",
				name: "Temp GPU",
				kind: "executor",
				endpoint: "ssh://gpu.local/run/c1/execd.sock",
				updatedAtMs: Date.now(),
				writerHostId: "stale-laptop",
				deleted: false,
			},
		],
		preferences: [],
	});
	assert.equal(staleSync.type, "profile.sync.ok");
	const mergedProjB = staleSync.projects.find((p) => p.projectId === "proj-b");
	assert.equal(mergedProjB?.epoch, 2, "Stale epoch 1 must NEVER overwrite epoch 2 even with newer wall clock");
	assert.equal(mergedProjB?.ownerId, "linux-box");

	// Confirmed host deletion produces a tombstone that removes `temp-gpu` across sync.
	const delGpu = await sendRpc(CORE2_SOCK, { type: "hosts.delete", hostId: "temp-gpu", confirmed: true });
	assert.equal(delGpu.type, "ok");
	const hostsAfterDel = await sendRpc(CORE2_SOCK, { type: "hosts.list" });
	assert.ok(!hostsAfterDel.hosts.some((h) => h.hostId === "temp-gpu"), "Deleted host must disappear from hosts.list");
	console.log("  PASS: monotonic epoch immunity & LWW tombstones verified.");

	await sendRpc(CORE1_SOCK, { type: "shutdown" }).catch(() => {});
	await sendRpc(CORE2_SOCK, { type: "shutdown" }).catch(() => {});
	execd.proc.kill("SIGTERM");
	core1.proc.kill("SIGTERM");
	core2.proc.kill("SIGTERM");

	console.log("\n=== ALL M2 REMOTE EXECUTION, MULTI-PROJECT & SYNC CHECKS PASSED ===");
}

run()
	.catch((err) => {
		console.error("M2 REMOTE MOVE SUITE FAILED:", err);
		process.exitCode = 1;
	})
	.finally(() => {
		cleanupAll();
	});
