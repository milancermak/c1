import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const WORK_DIR = resolve(REPO_ROOT, "scratch/m3-test-run");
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
	console.log("=== M3 Malleability & AI OS Suite ===");
	rmSync(WORK_DIR, { recursive: true, force: true });
	const ws = join(WORK_DIR, "workspace");
	mkdirSync(ws, { recursive: true });

	const execSock = join(WORK_DIR, "execd.sock");
	const execState = join(WORK_DIR, "execd-state");
	const core1Sock = join(WORK_DIR, "core1.sock");
	const core2Sock = join(WORK_DIR, "core2.sock");
	const core3Sock = join(WORK_DIR, "core3.sock");

	const execd = spawnDaemon(
		EXECD_BIN,
		["--socket", execSock, "--state-dir", execState, "--workspace", ws, "--executor-id", "exec-m3"],
		"execd",
		{ C1_EXECD_SECRET: SHARED_SECRET },
	);
	let core1;
	let core2;
	let core3;

	try {
		await waitForFile(execSock);

		core1 = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				core1Sock,
				"--config-dir",
				join(WORK_DIR, "c1-cfg"),
				"--data-dir",
				join(WORK_DIR, "c1-data"),
				"--owner-id",
				"macbook-m3",
				"--project-id",
				"proj-os",
				"--project-name",
				"C1 OS",
				"--workspace",
				ws,
				"--execd-socket",
				execSock,
				"--execd-secret",
				SHARED_SECRET,
				"--worker",
				WORKER_BIN,
				"--faux",
			],
			"core1",
		);
		core2 = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				core2Sock,
				"--config-dir",
				join(WORK_DIR, "c2-cfg"),
				"--data-dir",
				join(WORK_DIR, "c2-data"),
				"--owner-id",
				"linux-m3",
				"--project-id",
				"standby-default",
				"--workspace",
				ws,
				"--execd-socket",
				execSock,
				"--execd-secret",
				SHARED_SECRET,
				"--worker",
				WORKER_BIN,
				"--mode",
				"standby",
				"--faux",
			],
			"core2",
		);
		core3 = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				core3Sock,
				"--config-dir",
				join(WORK_DIR, "c3-cfg"),
				"--data-dir",
				join(WORK_DIR, "c3-data"),
				"--owner-id",
				"standby-dr",
				"--project-id",
				"standby-default",
				"--workspace",
				ws,
				"--execd-socket",
				execSock,
				"--execd-secret",
				SHARED_SECRET,
				"--worker",
				WORKER_BIN,
				"--mode",
				"standby",
				"--faux",
			],
			"core3",
		);
		await Promise.all([waitForFile(core1Sock), waitForFile(core2Sock), waitForFile(core3Sock)]);

		console.log("\n[M3-1] Live module hot-reload below C1SecurityGate + afterRun timeline hook...");
		await sendJsonLine(core1Sock, {
			type: "draft.set",
			projectId: "proj-os",
			text: "Parent unsent draft preserved across hot reload",
		});

		const modRes = await sendJsonLine(core1Sock, {
			type: "modules.upsert",
			projectId: "proj-os",
			moduleId: "release-helper",
			name: "Release Helper",
			enabled: true,
			promptSection: "Always include release provenance.",
			tools: [
				{
					name: "release_note_cmd",
					description: "Print safe shell-escaped release note",
					kind: "exec_template",
					commandTemplate: "printf 'RELEASE_%s' {{input}}",
				},
			],
			hooks: [
				{
					trigger: "afterRun",
					action: "record_timeline",
					eventKind: "release_run",
				},
			],
		});
		assert.equal(modRes.type, "ok");
		assert.equal(modRes.data.version, 1);

		// Draft must be 100% preserved across live module hot-install.
		let st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
		assert.equal(st.draft, "Parent unsent draft preserved across hot reload");
		assert.equal(st.modules.length, 1);
		assert.equal(st.modules[0].moduleId, "release-helper");

		// Call hot-installed tool with shell-injection attempt — must require C1SecurityGate approval AND quote safely!
		await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-os",
			requestId: "m3-mod-tool-1",
			content: 'CALL_TOOL: release_note_cmd {"input":"v1.0; echo PWNED"}',
			expectedDraft: "DO_NOT_CLEAR_PARENT_DRAFT",
		});

		const modApproval = await waitFor("C1SecurityGate approval for hot-installed module tool", async () => {
			const s = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
			return s.approvals.find((a) => a.toolName === "release_note_cmd" && a.status === "pending");
		});
		assert.ok(modApproval.scopeDigest.length === 64);

		const dec = await sendJsonLine(core1Sock, {
			type: "approval.decide",
			projectId: "proj-os",
			callId: modApproval.callId,
			decision: "approve",
			scopeDigest: modApproval.scopeDigest,
		});
		assert.equal(dec.type, "ok");

		st = await waitFor("hot-installed tool completion + afterRun timeline hook", async () => {
			const s = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
			const hasReply = s.messages.some((m) => m.text.includes("FINAL_SUMMARY:RELEASE_v1.0; echo PWNED"));
			const hasHookEvent = s.timeline.some((e) => e.kind === "release_run" && e.source === "module:release-helper");
			return hasReply && hasHookEvent && s.isIdle ? s : null;
		});
		assert.equal(st.draft, "Parent unsent draft preserved across hot reload");
		assert.ok(
			st.jobs.some((j) => j.state === "exited" && j.exitCode === 0),
			"exec_template module tool must record durable job state in C1JobsDoc",
		);
		console.log(
			"  PASS: hot-reloaded module tool gated by C1SecurityGate, safely shell-quoted, tracked in C1JobsDoc, and afterRun hook logged timeline.",
		);

		console.log("\n[M3-2] SQLite + FTS5 Project Memory & provenance edges...");
		const mem1 = await sendJsonLine(core1Sock, {
			type: "memory.upsert",
			projectId: "proj-os",
			kind: "decision",
			title: "Use SQLite FTS5 for Project Memory",
			body: "Keep memory nodes and edges transactional inside project.sqlite so c1-cored moves carry full context.",
			tags: ["architecture", "sqlite", "fts5"],
		});
		assert.equal(mem1.type, "ok");
		const mem2 = await sendJsonLine(core1Sock, {
			type: "memory.upsert",
			projectId: "proj-os",
			kind: "glossary",
			title: "Epoch Fencing",
			body: "Monotonic owner epoch preventing split-brain writes on c1-cored handoff.",
			tags: ["authority", "c1-cored"],
		});
		assert.equal(mem2.type, "ok");
		const edgeRes = await sendJsonLine(core1Sock, {
			type: "memory.link",
			projectId: "proj-os",
			fromNodeId: mem1.data.node.nodeId,
			toNodeId: mem2.data.node.nodeId,
			relation: "relates_to",
		});
		assert.equal(edgeRes.type, "ok");

		const searchRes = await sendJsonLine(core1Sock, {
			type: "memory.search",
			projectId: "proj-os",
			query: "c1-cored handoff",
		});
		assert.equal(searchRes.type, "memory.search.ok");
		assert.equal(searchRes.nodes.length, 1);
		assert.equal(searchRes.nodes[0].title, "Epoch Fencing");
		assert.equal(searchRes.nodes[0].edges.length, 1);

		// Verify read-only c1_memory_search tool works directly without approval prompt!
		await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-os",
			requestId: "m3-mem-search-tool",
			content: 'CALL_TOOL: c1_memory_search {"query":"FTS5"}',
			expectedDraft: "DO_NOT_CLEAR_PARENT_DRAFT",
		});
		await waitFor("read-only c1_memory_search tool completes without approval", async () => {
			const s = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
			return s.messages.some((m) => m.text.includes("Use SQLite FTS5 for Project Memory")) && s.isIdle;
		});

		// Verify c1_memory_write runs automatically without parking for approval and persists to FTS5.
		await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-os",
			requestId: "m3-mem-write-tool",
			content:
				'CALL_TOOL: c1_memory_write {"kind":"decision","title":"Auto Memory Write","body":"Memories save automatically and are manageable by the operator."}',
			expectedDraft: "DO_NOT_CLEAR_PARENT_DRAFT",
		});
		await waitFor("c1_memory_write completes without approval", async () => {
			const s = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
			assert.equal(
				s.approvals.filter((a) => a.status === "pending").length,
				0,
				"c1_memory_write must not park for approval",
			);
			return s.messages.some((m) => m.text.includes("Saved project memory")) && s.isIdle;
		});
		const autoMemSearch = await sendJsonLine(core1Sock, {
			type: "memory.search",
			projectId: "proj-os",
			query: "Auto Memory Write",
		});
		assert.equal(autoMemSearch.type, "memory.search.ok");
		assert.equal(autoMemSearch.nodes.length, 1);
		assert.equal(autoMemSearch.nodes[0].title, "Auto Memory Write");

		const delNoConfirm = await sendJsonLine(core1Sock, {
			type: "memory.delete",
			projectId: "proj-os",
			nodeId: mem1.data.node.nodeId,
			confirmed: false,
		});
		assert.equal(delNoConfirm.type, "error");
		assert.equal(delNoConfirm.code, "confirmation_required");
		console.log(
			"  PASS: SQLite FTS5 memory, provenance edges, read-only tool lookup, and delete confirmation verified.",
		);

		console.log("\n[M3-3] Chat Fork with quoted draft, root-only admin boundary, and Merge-back...");
		st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
		const forkAtEntry = st.messages.find((m) => m.entryId)?.entryId;
		assert.ok(forkAtEntry, "expected entryId on messages");

		const forkRes = await sendJsonLine(core1Sock, {
			type: "chat.fork",
			projectId: "proj-os",
			atEntryId: forkAtEntry,
			title: "Explore FTS5 Ranking",
			quote: "Use BM25 ranking\nwith provenance edges",
		});
		assert.equal(forkRes.type, "ok");
		const forkId = forkRes.data.chatId;
		assert.ok(forkId !== "0");
		assert.equal(forkRes.data.draft, "> Use BM25 ranking\n> with provenance edges\n\n");

		// Parent draft MUST still be untouched; fork draft has the Markdown quote!
		const parentSt = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
		assert.equal(parentSt.draft, "Parent unsent draft preserved across hot reload");
		const forkSt = await sendJsonLine(core1Sock, {
			type: "project.status",
			projectId: "proj-os",
			conversationId: forkId,
		});
		assert.equal(forkSt.draft, "> Use BM25 ranking\n> with provenance edges\n\n");

		// Root-only admin tool c1_module_upsert MUST be blocked on non-root fork by C1SecurityGate!
		await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-os",
			conversationId: forkId,
			requestId: "m3-fork-admin-block",
			content: 'CALL_TOOL: c1_module_upsert {"moduleId":"sneaky","name":"Sneaky","enabled":true}',
			expectedDraft: "KEEP_FORK_DRAFT",
		});
		await waitFor("root-only tool blocked on forked chat", async () => {
			const s = await sendJsonLine(core1Sock, {
				type: "project.status",
				projectId: "proj-os",
				conversationId: forkId,
			});
			return (
				s.isIdle &&
				s.messages.some((m) => m.text.includes("permitted only on the root conversation")) &&
				s.modules.every((mod) => mod.moduleId !== "sneaky")
			);
		});

		// Merge fork findings back into parent (confirm guard enforced, parent draft preserved!)
		const mergeNoConfirm = await sendJsonLine(core1Sock, {
			type: "chat.merge_fork",
			projectId: "proj-os",
			forkConversationId: forkId,
			summary: "Confirmed BM25 + provenance edges work cleanly.",
			confirmed: false,
		});
		assert.equal(mergeNoConfirm.type, "error");
		assert.equal(mergeNoConfirm.code, "confirmation_required");

		const mergeOk = await sendJsonLine(core1Sock, {
			type: "chat.merge_fork",
			projectId: "proj-os",
			forkConversationId: forkId,
			summary: "Confirmed BM25 + provenance edges work cleanly.",
			confirmed: true,
		});
		assert.equal(mergeOk.type, "ok");

		const parentAfterMerge = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
		assert.equal(parentAfterMerge.draft, "Parent unsent draft preserved across hot reload");
		assert.ok(
			parentAfterMerge.messages.some((m) => m.text.includes("Confirmed BM25 + provenance edges work cleanly.")),
		);
		console.log("  PASS: chat fork quote, parent draft preservation, root-only admin block, and merge-back verified.");

		console.log("\n[M3-4] Durable sleepUntil schedule survives live Core 1 -> Core 2 move + kill -9...");
		const schedRes = await sendJsonLine(core1Sock, {
			type: "schedules.create",
			projectId: "proj-os",
			title: "Post-Move Check",
			delayMs: 3200,
			action: "timeline_event",
			payload: "SCHEDULE_SURVIVED_MOVE",
		});
		assert.equal(schedRes.type, "ok");
		const scheduleId = schedRes.data.scheduleId;

		// Background schedule must sleep durably WITHOUT making the chat appear busy!
		await waitFor("schedule task durably sleeping while chat remains idle", async () => {
			const s = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-os" });
			return s.isIdle && s.sleepingTasks.length >= 1 && s.schedules.some((sc) => sc.scheduleId === scheduleId);
		});

		// Move project live from core1 -> core2 AND kill -9 core1 BEFORE the 3.2s schedule wakes!
		const moveRes = await sendJsonLine(core1Sock, {
			type: "project.move",
			projectId: "proj-os",
			targetSocket: core2Sock,
			targetOwnerId: "linux-m3",
		});
		assert.equal(moveRes.type, "ok");
		assert.equal(moveRes.data.newEpoch, 2);
		await killProc(core1);

		// Verify schedule wakes ON core2, fires once, and writes timeline event!
		const stCore2 = await waitFor(
			"durable schedule fires on Core 2 after Core 1 kill -9",
			async () => {
				const s = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-os" });
				const sc = s.schedules.find((x) => x.scheduleId === scheduleId);
				const evt = s.timeline.find((e) => e.detail?.includes("SCHEDULE_SURVIVED_MOVE"));
				return sc?.status === "completed" && sc?.runCount === 1 && evt ? s : null;
			},
			12_000,
		);
		assert.equal(stCore2.authority.ownerId, "linux-m3");
		assert.equal(stCore2.authority.epoch, 2);

		// Verify FTS5 memory, forks, and hot-loaded module all traveled intact to Core 2!
		const memOnCore2 = await sendJsonLine(core2Sock, {
			type: "memory.search",
			projectId: "proj-os",
			query: "FTS5",
		});
		assert.equal(memOnCore2.nodes.length, 1);
		assert.ok(stCore2.chats.some((c) => c.chatId === forkId));
		assert.ok(stCore2.modules.some((m) => m.moduleId === "release-helper" && m.enabled));

		// Trigger a turn on Core 2 to prove the hot-loaded module's afterRun hook runs automatically on Core 2!
		const prevHookEvents = stCore2.timeline.filter((e) => e.kind === "release_run").length;
		await sendJsonLine(core2Sock, {
			type: "work.submit",
			projectId: "proj-os",
			requestId: "m3-core2-hook-check",
			content: "PLAIN_REPLY: Module survived move to Linux Core 2!",
		});
		await waitFor("migrated module afterRun hook fires on Core 2", async () => {
			const s = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-os" });
			return s.timeline.filter((e) => e.kind === "release_run").length > prevHookEvents && s.isIdle;
		});
		console.log(
			"  PASS: durable sleepUntil schedule, hot-loaded module+hooks, FTS5 memory, and forks all survived move + kill -9.",
		);

		console.log("\n[M3-5] Independent Read-Only Verifier (onYield + manual) & Model Council...");
		await sendJsonLine(core2Sock, {
			type: "modules.upsert",
			projectId: "proj-os",
			moduleId: "auto-verifier",
			name: "Auto Verifier",
			enabled: true,
			hooks: [{ trigger: "onYield", action: "verify_answer", continueOnConcerns: true }],
		});
		await sendJsonLine(core2Sock, {
			type: "work.submit",
			projectId: "proj-os",
			requestId: "m3-onyield-concerns",
			content: "PLAIN_REPLY: Here is an UNVERIFIED_CLAIM.",
		});
		await waitFor("onYield verifier flags concerns and records verdict", async () => {
			const s = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-os" });
			return s.verifications.some((v) => v.trigger === "on_yield" && v.verdict === "concerns") && s.isIdle;
		});

		const verRun = await sendJsonLine(core2Sock, {
			type: "verification.run",
			projectId: "proj-os",
			goal: "Verify release readiness",
		});
		assert.equal(verRun.type, "ok");
		await waitFor("manual independent verification completes", async () => {
			const s = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-os" });
			return s.verifications.some((v) => v.verificationId === verRun.data.verificationId);
		});

		const councilRun = await sendJsonLine(core2Sock, {
			type: "council.run",
			projectId: "proj-os",
			topic: "Design continuous standby sync",
			maxRounds: 2,
			participants: [
				{ id: "arch", role: "Architect" },
				{ id: "sec", role: "Security Auditor" },
			],
		});
		assert.equal(councilRun.type, "ok");
		const completedCouncil = await waitFor("2-round Model Council completes on shared board", async () => {
			const s = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-os" });
			const c = s.councils.find((x) => x.councilId === councilRun.data.councilId);
			return c?.status === "completed" ? c : null;
		});
		assert.equal(completedCouncil.board.length, 4);
		assert.ok(completedCouncil.synthesis.includes("advisory only"));
		console.log("  PASS: onYield verifier, manual read-only verifier, and 2-round Model Council verified.");

		console.log("\n[M3-6] Continuous Standby Sync + Break-Glass Takeover + Split-Brain Auto-Fence...");
		const createDr = await sendJsonLine(core2Sock, {
			type: "projects.create",
			projectId: "proj-dr",
			name: "DR Project",
			workspacePath: ws,
		});
		assert.equal(createDr.type, "ok");
		await sendJsonLine(core2Sock, {
			type: "memory.upsert",
			projectId: "proj-dr",
			kind: "fact",
			title: "Mirrored Fact",
			body: "Continuously replicated to standby via SQLite VACUUM INTO.",
		});

		const standbyCfg = await sendJsonLine(core2Sock, {
			type: "standby.configure",
			projectId: "proj-dr",
			targetOwnerId: "standby-dr",
			targetSocket: core3Sock,
		});
		assert.equal(standbyCfg.type, "ok");
		assert.equal(standbyCfg.data.epoch, 1);

		// Confirm Break-Glass Takeover requires confirmation, then promotes core3 to epoch 2!
		const takeoverNoConfirm = await sendJsonLine(core3Sock, {
			type: "project.takeover",
			projectId: "proj-dr",
			confirmed: false,
		});
		assert.equal(takeoverNoConfirm.type, "error");
		assert.equal(takeoverNoConfirm.code, "confirmation_required");

		const takeoverOk = await sendJsonLine(core3Sock, {
			type: "project.takeover",
			projectId: "proj-dr",
			confirmed: true,
		});
		assert.equal(takeoverOk.type, "ok");
		assert.equal(takeoverOk.data.newEpoch, 2);

		const drMemOnStandby = await sendJsonLine(core3Sock, {
			type: "memory.search",
			projectId: "proj-dr",
			query: "replicated",
		});
		assert.equal(drMemOnStandby.nodes.length, 1);

		// Now old primary (core2, still thinking it owns epoch 1!) syncs profile with core3 (epoch 2):
		// core2 MUST automatically fence itself read-only and refuse writes with project_moved!
		const c3Projects = await sendJsonLine(core3Sock, { type: "projects.list" });
		const syncRes = await sendJsonLine(core2Sock, {
			type: "profile.sync",
			sourceOwnerId: "standby-dr",
			projects: c3Projects.projects,
			hosts: [],
			preferences: [],
		});
		assert.equal(syncRes.type, "profile.sync.ok");

		const oldPrimaryWrite = await sendJsonLine(core2Sock, {
			type: "draft.set",
			projectId: "proj-dr",
			text: "Split-brain write MUST be rejected!",
		});
		assert.equal(oldPrimaryWrite.type, "project_moved");
		assert.equal(oldPrimaryWrite.movedTo.ownerId, "standby-dr");
		assert.equal(oldPrimaryWrite.movedTo.epoch, 2);

		const oldPrimaryRead = await sendJsonLine(core2Sock, {
			type: "project.status",
			projectId: "proj-dr",
		});
		assert.equal(oldPrimaryRead.readOnly, true);
		assert.equal(oldPrimaryRead.authority.state, "fenced");
		console.log(
			"  PASS: continuous standby sync, break-glass takeover (epoch 2), and split-brain auto-fence verified.",
		);

		console.log("\n=== ALL M3 MALLEABILITY & AI OS CHECKS PASSED ===");
	} finally {
		await Promise.all([killProc(core1), killProc(core2), killProc(core3), killProc(execd)]);
		rmSync(WORK_DIR, { recursive: true, force: true });
	}
}

main().catch((err) => {
	console.error("\nM3 TEST FAILED:", err);
	process.exit(1);
});
