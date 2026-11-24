import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build as esbuild } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const WORK_DIR = resolve(REPO_ROOT, "scratch/m4-test-run");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const KEYCHAIN_BIN = resolve(REPO_ROOT, "target/debug/c1-keychain");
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

async function runOAuthAndZeroFallbackUnitSuite() {
	console.log("\n[M4-5b] OAuthFlowManager lifecycle + host-local Keychain + zero silent billing fallback...");
	const bundlePath = join(WORK_DIR, "m4-oauth-harness.mjs");
	await esbuild({
		stdin: {
			contents: [
				`export { createModels, ModelsError } from "@earendil-works/pi-ai";`,
				`export { buildC1Models } from "./src/models.ts";`,
				`export { OAuthFlowManager } from "./src/oauth.ts";`,
				`export { KeychainCredentialStore } from "./src/credentials.ts";`,
			].join("\n"),
			resolveDir: CORE_DIR,
			loader: "ts",
		},
		bundle: true,
		platform: "node",
		format: "esm",
		target: "node26",
		outfile: bundlePath,
	});

	const mod = await import(`${pathToFileURL(bundlePath).href}?t=${Date.now()}`);
	const service = `com.c1.test.m4.oauth.${process.pid}`;
	const creds = new mod.KeychainCredentialStore({
		binaryPath: KEYCHAIN_BIN,
		serviceName: service,
	});

	const savedEnvKey = process.env.ANTHROPIC_API_KEY;
	process.env.ANTHROPIC_API_KEY = "sk-ant-ambient-MUST-NEVER-BE-USED";

	try {
		// 1. Strict zero-silent-fallback: ambient env var MUST NOT resolve when Keychain is empty.
		const liveBuilt = mod.buildC1Models({ mode: "live", credentials: creds });
		const emptyAuth = await liveBuilt.models.getAuth("anthropic");
		assert.equal(emptyAuth, undefined, "Ambient ANTHROPIC_API_KEY must never silently resolve");

		// 2. Expired OAuth credential whose refresh fails MUST throw auth/oauth error, never fall back!
		await creds.modify("anthropic", async () => ({
			type: "oauth",
			access: "expired-access-token",
			refresh: "invalid-refresh-token-triggering-failure",
			expires: Date.now() - 60_000,
		}));
		let threwAuthError = false;
		try {
			await liveBuilt.models.getAuth("anthropic");
		} catch (err) {
			threwAuthError = true;
			assert.ok(
				err instanceof mod.ModelsError ||
					String(err).toLowerCase().includes("oauth") ||
					String(err).toLowerCase().includes("refresh"),
				`Expected OAuth refresh error, got: ${String(err)}`,
			);
		}
		assert.equal(threwAuthError, true, "Expired OAuth refresh failure must fail loudly with zero fallback");
		await creds.delete("anthropic");

		// 3. OAuthFlowManager full interactive lifecycle (auth_url + manual prompt + save to real Keychain + cancel).
		const testModels = mod.createModels({
			credentials: creds,
			authContext: { env: async () => undefined, fileExists: async () => false },
		});
		let refreshCalls = 0;
		testModels.setProvider({
			id: "mock-oauth",
			models: [
				{
					id: "mock-1",
					name: "Mock OAuth Model",
					api: "openai-responses",
					provider: "mock-oauth",
					baseUrl: "https://example.invalid",
					reasoning: false,
					input: ["text"],
					cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
					contextWindow: 128_000,
					maxTokens: 4096,
				},
			],
			stream: () => {
				throw new Error("not used");
			},
			auth: {
				methods: [{ type: "oauth", label: "Mock OAuth Sign-In" }],
				oauth: {
					login: async (interaction) => {
						interaction.notify({
							type: "auth_url",
							url: "https://auth.example.invalid/authorize?state=c1-test",
							instructions: "Paste the authorization code below",
						});
						const code = await interaction.prompt({
							type: "manual_code",
							message: "Paste OAuth code",
							signal: interaction.signal,
						});
						if (code !== "VALID-CODE-42") {
							throw new Error(`Unexpected code ${code}`);
						}
						return {
							type: "oauth",
							access: "mock-oauth-access-token",
							refresh: "mock-oauth-refresh-token",
							expires: Date.now() + 3600_000,
						};
					},
					refresh: async () => {
						refreshCalls += 1;
						throw new Error("refresh revoked");
					},
					toAuth: (cred) => ({
						apiKey: cred.access,
					}),
				},
			},
		});

		const mgr = new mod.OAuthFlowManager(testModels, "device-m4-test");
		const started = await mgr.start("mock-oauth");
		assert.equal(started.status, "pending");
		assert.equal(started.authUrl, "https://auth.example.invalid/authorize?state=c1-test");
		assert.equal(started.promptMessage, "Paste OAuth code");
		assert.equal(started.promptType, "manual_code");

		const completed = await mgr.submitPrompt(started.flowId, "VALID-CODE-42");
		assert.equal(completed.status, "completed");

		// Verify saved in real OS Keychain and resolves cleanly!
		const stored = await creds.read("mock-oauth");
		assert.ok(stored && stored.type === "oauth", "OAuth credential must be saved in host-local Keychain");
		const resolved = await testModels.getAuth("mock-oauth");
		assert.equal(resolved?.auth.apiKey, "mock-oauth-access-token");

		// Verify cancel lifecycle on a second flow cleans up promptly.
		const flow2 = await mgr.start("mock-oauth");
		assert.equal(flow2.status, "pending");
		const cancelled = mgr.cancel(flow2.flowId);
		assert.equal(cancelled?.status, "cancelled");

		// Verify expired custom OAuth credential refresh failure throws loudly.
		await creds.modify("mock-oauth", async () => ({
			type: "oauth",
			access: "expired-mock",
			refresh: "revoked-mock",
			expires: Date.now() - 10_000,
		}));
		let mockThrew = false;
		try {
			await testModels.getAuth("mock-oauth");
		} catch {
			mockThrew = true;
		}
		assert.equal(mockThrew, true);
		assert.equal(refreshCalls, 1);
		console.log("  OK: OAuth flow lifecycle, real OS Keychain storage, and strict zero-silent-fallback verified");
	} finally {
		if (savedEnvKey === undefined) delete process.env.ANTHROPIC_API_KEY;
		else process.env.ANTHROPIC_API_KEY = savedEnvKey;
		await creds.delete("anthropic").catch(() => {});
		await creds.delete("mock-oauth").catch(() => {});
	}
}

async function main() {
	console.log("=== M4 Daily-Driver, Recovery & OAuth Suite ===");
	rmSync(WORK_DIR, { recursive: true, force: true });
	const ws = join(WORK_DIR, "workspace");
	mkdirSync(ws, { recursive: true });

	const execSock = join(WORK_DIR, "execd.sock");
	const execState = join(WORK_DIR, "execd-state");
	const core1Sock = join(WORK_DIR, "core1.sock");
	const core2Sock = join(WORK_DIR, "core2.sock");
	const core3Sock = join(WORK_DIR, "core3.sock");
	const liveCoreSock = join(WORK_DIR, "core-live.sock");

	const execd = spawnDaemon(
		EXECD_BIN,
		["--socket", execSock, "--state-dir", execState, "--workspace", ws, "--executor-id", "exec-m4"],
		"execd",
		{ C1_EXECD_SECRET: SHARED_SECRET },
	);
	let core1;
	let core2;
	let core3;
	let liveCore;

	try {
		await waitForFile(execSock);

		core1 = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				core1Sock,
				"--data-dir",
				join(WORK_DIR, "core1-data"),
				"--owner-id",
				"mac-m4",
				"--project-id",
				"proj-a",
				"--project-name",
				"Alpha Project",
				"--workspace",
				ws,
				"--execd-socket",
				execSock,
				"--execd-secret",
				SHARED_SECRET,
				"--worker",
				WORKER_BIN,
				"--mode",
				"active",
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
				"--data-dir",
				join(WORK_DIR, "core2-data"),
				"--owner-id",
				"briq-m4",
				"--project-id",
				"proj-a",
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
				"--data-dir",
				join(WORK_DIR, "core3-data"),
				"--owner-id",
				"lab-m4",
				"--project-id",
				"proj-b",
				"--project-name",
				"Beta Service",
				"--workspace",
				ws,
				"--execd-socket",
				execSock,
				"--execd-secret",
				SHARED_SECRET,
				"--worker",
				WORKER_BIN,
				"--mode",
				"active",
				"--faux",
			],
			"core3",
		);

		await Promise.all([waitForFile(core1Sock), waitForFile(core2Sock), waitForFile(core3Sock)]);

		// ---------- M4-1: c1_ask_questions durable park -> live move -> kill -9 Core 1 -> resume on Core 2 ----------
		console.log("\n[M4-1] c1_ask_questions durable park + live Core move + SIGKILL source + answer on target...");
		const askSubmit = await sendJsonLine(core1Sock, {
			type: "work.submit",
			projectId: "proj-a",
			requestId: "req-m4-ask-1",
			content: 'CALL_TOOL: c1_ask_questions {"prompt":"Deploy target?","options":["briq","local"]}',
			localTimeIso: "2026-11-21T10:10:00+01:00",
			timezone: "Europe/Berlin",
		});
		assert.equal(askSubmit.type, "ok", `work.submit ask failed: ${JSON.stringify(askSubmit)}`);

		const statusWithQ = await waitFor("pending question on Core 1", async () => {
			const st = await sendJsonLine(core1Sock, { type: "project.status", projectId: "proj-a" });
			assert.equal(st.type, "project.status.ok");
			const pending = st.questions.filter((q) => q.status === "pending");
			return pending.length === 1 ? st : null;
		});
		assert.equal(
			statusWithQ.approvals.filter((a) => a.status === "pending").length,
			0,
			"c1_ask_questions must NOT trigger an approval prompt",
		);
		const question = statusWithQ.questions.find((q) => q.status === "pending");
		assert.ok(question);
		assert.equal(question.prompt, "Deploy target?");
		assert.deepEqual(question.options, ["briq", "local"]);

		// Live move proj-a from Core 1 -> Core 2 while question is durably parked!
		const moveResp = await sendJsonLine(core1Sock, {
			type: "project.move",
			projectId: "proj-a",
			targetOwnerId: "briq-m4",
			targetSocket: core2Sock,
		});
		assert.equal(moveResp.type, "ok", `project.move failed: ${JSON.stringify(moveResp)}`);
		assert.equal(moveResp.data.newEpoch, 2);

		// Hard-kill Core 1 to prove zero dependency on the source host!
		await killProc(core1);
		core1 = undefined;

		const movedStatus = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
		assert.equal(movedStatus.type, "project.status.ok");
		assert.equal(movedStatus.authority?.epoch, 2);
		assert.equal(movedStatus.questions.filter((q) => q.status === "pending").length, 1);

		const answerResp = await sendJsonLine(core2Sock, {
			type: "question.answer",
			projectId: "proj-a",
			questionId: question.questionId,
			answer: "briq",
		});
		assert.equal(answerResp.type, "ok", `question.answer failed: ${JSON.stringify(answerResp)}`);

		const afterAnswer = await waitFor("assistant resume after question answer on Core 2", async () => {
			const st = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
			assert.equal(st.type, "project.status.ok");
			const done = st.messages.some(
				(m) => m.role === "assistant" && m.text.includes('Operator answered "Deploy target?": briq'),
			);
			return done ? st : null;
		});
		assert.equal(afterAnswer.questions.find((q) => q.questionId === question.questionId)?.status, "answered");
		assert.equal(afterAnswer.questions.find((q) => q.questionId === question.questionId)?.answer, "briq");
		console.log("  OK: Parked question survived live Core move + SIGKILL and resumed on Core 2 at epoch 2");

		// ---------- M4-2: Approval-gated read-only cross-project inspection across live peers ----------
		console.log("\n[M4-2] c1_inspect_project approval-gated cross-project read-only lookup across Core 2 -> Core 3...");
		const memAdd = await sendJsonLine(core3Sock, {
			type: "memory.upsert",
			projectId: "proj-b",
			kind: "fact",
			title: "Briq Deployment Target",
			body: "Beta Service runs nightly verification builds on briq with SQLite WAL enabled.",
		});
		assert.equal(memAdd.type, "ok");

		// Sync directory between Core 2 and Core 3 so Core 2 knows proj-b lives on Core 3.
		const list3 = await sendJsonLine(core3Sock, { type: "projects.list" });
		assert.equal(list3.type, "projects.list.ok");
		const sync2 = await sendJsonLine(core2Sock, {
			type: "profile.sync",
			sourceOwnerId: "lab-m4",
			projects: list3.projects,
			hosts: [],
			preferences: [],
		});
		assert.equal(sync2.type, "profile.sync.ok");

		const inspectSub = await sendJsonLine(core2Sock, {
			type: "work.submit",
			projectId: "proj-a",
			requestId: "req-m4-inspect-1",
			content: 'CALL_TOOL: c1_inspect_project {"projectId":"proj-b","query":"Briq"}',
		});
		assert.equal(inspectSub.type, "ok");

		// MUST park on approval gate (never exempt across project boundary!)
		const pendingInspect = await waitFor("c1_inspect_project approval gate", async () => {
			const st = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
			assert.equal(st.type, "project.status.ok");
			return st.approvals.find((a) => a.status === "pending" && a.toolName === "c1_inspect_project") ?? null;
		});
		assert.equal(pendingInspect.toolName, "c1_inspect_project");

		const approveInspect = await sendJsonLine(core2Sock, {
			type: "approval.decide",
			projectId: "proj-a",
			callId: pendingInspect.callId,
			decision: "approve",
			scopeDigest: pendingInspect.scopeDigest,
		});
		assert.equal(approveInspect.type, "ok");

		const afterInspect = await waitFor("c1_inspect_project result in proj-a", async () => {
			const st = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
			assert.equal(st.type, "project.status.ok");
			const hit = st.messages.find(
				(m) =>
					m.role === "assistant" &&
					m.text.includes('Project "Beta Service" (proj-b)') &&
					m.text.includes("Briq Deployment Target"),
			);
			return hit ? st : null;
		});
		assert.ok(afterInspect);
		// Verify proj-b remains owned by lab-m4 at epoch 1 with zero writes!
		const bStatus = await sendJsonLine(core3Sock, { type: "project.status", projectId: "proj-b" });
		assert.equal(bStatus.type, "project.status.ok");
		assert.equal(bStatus.authority?.ownerId, "lab-m4");
		assert.equal(bStatus.authority?.epoch, 1);
		assert.equal(bStatus.messages.length, 0);
		console.log("  OK: Cross-project inspection required explicit approval and returned read-only remote memory");

		// ---------- M4-3: chat.explain + auto-learned communication preferences + c1_operator_context + profile.sync ----------
		console.log(
			"\n[M4-3] chat.explain (side-effect-free) + auto-learned preference + c1_operator_context + tombstone sync...",
		);
		await sendJsonLine(core2Sock, { type: "draft.set", projectId: "proj-a", text: "KEEP MY UNSENT DRAFT" });
		const preExplainStatus = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
		assert.equal(preExplainStatus.type, "project.status.ok");
		const preExplainMsgCount = preExplainStatus.messages.length;

		const exp1 = await sendJsonLine(core2Sock, {
			type: "chat.explain",
			projectId: "proj-a",
			passage: "Epoch-fenced SQLite transfer prevents split-brain",
			localTimeIso: "2026-11-21T10:15:00+01:00",
			timezone: "Europe/Berlin",
		});
		assert.equal(exp1.type, "chat.explain.ok");
		assert.ok(exp1.explanation.includes("Plain-language explanation:"));
		assert.equal(exp1.learnedPreference, undefined, "1st explain should not auto-learn preference yet");

		const exp2 = await sendJsonLine(core2Sock, {
			type: "chat.explain",
			projectId: "proj-a",
			passage: "Detached process groups outlive UI restarts",
			localTimeIso: "2026-11-21T10:16:00+01:00",
			timezone: "Europe/Berlin",
		});
		assert.equal(exp2.type, "chat.explain.ok");
		assert.equal(exp2.learnedPreference?.key, "clarity-examples");

		// Verify transcript and draft were completely untouched by chat.explain!
		const postExplainStatus = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
		assert.equal(postExplainStatus.type, "project.status.ok");
		assert.equal(postExplainStatus.messages.length, preExplainMsgCount);
		assert.equal(postExplainStatus.draft, "KEEP MY UNSENT DRAFT");

		// Verify c1_operator_context has been removed from C1's static toolset and learned preferences live in prefs.list.
		const prefsListAfterExplain = await sendJsonLine(core2Sock, { type: "prefs.list" });
		assert.equal(prefsListAfterExplain.type, "prefs.list.ok");
		assert.ok(
			prefsListAfterExplain.preferences.some((p) => p.key === "clarity-examples"),
			"learned communication preference should be stored in prefs.list",
		);
		const ctxSub = await sendJsonLine(core2Sock, {
			type: "work.submit",
			projectId: "proj-a",
			requestId: "req-m4-ctx-1",
			content: "CALL_TOOL: c1_operator_context {}",
		});
		assert.equal(ctxSub.type, "ok");
		await waitFor("removed c1_operator_context settles with zero approvals", async () => {
			const st = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
			assert.equal(st.type, "project.status.ok");
			return st.isIdle && st.messages.length > preExplainMsgCount ? st : null;
		});
		const afterRemovedCtx = await sendJsonLine(core2Sock, { type: "project.status", projectId: "proj-a" });
		assert.equal(afterRemovedCtx.type, "project.status.ok");
		assert.equal(
			afterRemovedCtx.approvals.filter((a) => a.toolName === "c1_operator_context").length,
			0,
			"removed c1_operator_context must never execute or create approval entries",
		);

		// Upsert custom preference, verify delete requires confirmed: true, then sync tombstone to Core 3!
		const prefAdd = await sendJsonLine(core2Sock, {
			type: "prefs.upsert",
			key: "concise-bullets",
			label: "Concise bullet lists",
			value: "Prefer concise bullet points for status summaries.",
			category: "communication",
		});
		assert.equal(prefAdd.type, "ok");

		const unconfirmedDel = await sendJsonLine(core2Sock, {
			type: "prefs.delete",
			key: "concise-bullets",
			confirmed: false,
		});
		assert.equal(unconfirmedDel.type, "error");
		assert.equal(unconfirmedDel.code, "confirmation_required");

		// Sync active prefs to Core 3 first, then delete on Core 2 and verify tombstone propagates!
		const syncUp = await sendJsonLine(core3Sock, {
			type: "profile.sync",
			sourceOwnerId: "briq-m4",
			projects: [],
			hosts: [],
			preferences: (
				await sendJsonLine(core2Sock, {
					type: "profile.sync",
					sourceOwnerId: "lab-m4",
					projects: [],
					hosts: [],
					preferences: [],
				})
			).preferences,
		});
		assert.equal(syncUp.type, "profile.sync.ok");
		const prefs3Before = await sendJsonLine(core3Sock, { type: "prefs.list" });
		assert.equal(prefs3Before.type, "prefs.list.ok");
		assert.ok(prefs3Before.preferences.some((p) => p.key === "concise-bullets"));
		assert.ok(prefs3Before.preferences.some((p) => p.key === "clarity-examples"));

		const confirmedDel = await sendJsonLine(core2Sock, {
			type: "prefs.delete",
			key: "concise-bullets",
			confirmed: true,
		});
		assert.equal(confirmedDel.type, "ok");

		const core2SyncDump = await sendJsonLine(core2Sock, {
			type: "profile.sync",
			sourceOwnerId: "lab-m4",
			projects: [],
			hosts: [],
			preferences: [],
		});
		await sendJsonLine(core3Sock, {
			type: "profile.sync",
			sourceOwnerId: "briq-m4",
			projects: [],
			hosts: [],
			preferences: core2SyncDump.preferences,
		});
		const prefs3After = await sendJsonLine(core3Sock, { type: "prefs.list" });
		assert.equal(prefs3After.type, "prefs.list.ok");
		assert.equal(
			prefs3After.preferences.some((p) => p.key === "concise-bullets"),
			false,
			"Deleted preference tombstone must sync across peers",
		);
		assert.equal(
			prefs3After.preferences.some((p) => p.key === "clarity-examples"),
			true,
		);
		console.log("  OK: chat.explain, auto-learned prefs, c1_operator_context, and LWW tombstone sync verified");

		// ---------- M4-4: recovery.summary cross-project & cross-chat attention aggregation ----------
		console.log(
			"\n[M4-4] recovery.summary aggregates unselected fork approval + remote peer question + unreachable peer...",
		);
		const forkResp = await sendJsonLine(core2Sock, {
			type: "chat.fork",
			projectId: "proj-a",
			title: "Recovery Fork",
		});
		assert.equal(forkResp.type, "ok");
		const forkChatId = forkResp.data.chatId;

		// Park an approval inside the fork chat of proj-a on Core 2.
		await sendJsonLine(core2Sock, {
			type: "work.submit",
			projectId: "proj-a",
			conversationId: forkChatId,
			requestId: "req-m4-fork-approval",
			content: "DIRECT_EXEC: echo recovery-fork-check",
		});
		await waitFor("pending approval in fork chat", async () => {
			const st = await sendJsonLine(core2Sock, {
				type: "project.status",
				projectId: "proj-a",
				conversationId: forkChatId,
			});
			return st.approvals.some((a) => a.status === "pending");
		});

		// Park a pending question on remote peer proj-b (Core 3).
		await sendJsonLine(core3Sock, {
			type: "work.submit",
			projectId: "proj-b",
			requestId: "req-m4-b-question",
			content: 'CALL_TOOL: c1_ask_questions {"prompt":"Enable nightly cron on briq?","options":["Yes","No"]}',
		});
		await waitFor("pending question on proj-b (Core 3)", async () => {
			const st = await sendJsonLine(core3Sock, { type: "project.status", projectId: "proj-b" });
			return st.questions.some((q) => q.status === "pending");
		});

		// Register an unreachable remote project via profile.sync to simulate an offline host.
		await sendJsonLine(core2Sock, {
			type: "profile.sync",
			sourceOwnerId: "offline-box",
			projects: [
				{
					projectId: "proj-offline",
					name: "Offline Host Project",
					workspacePath: ws,
					ownerId: "offline-box",
					ownerSocket: join(WORK_DIR, "nonexistent-offline.sock"),
					epoch: 1,
					authorityState: "active",
					updatedAtMs: Date.now(),
				},
			],
			hosts: [],
			preferences: [],
		});

		const recovery = await sendJsonLine(core2Sock, { type: "recovery.summary" });
		assert.equal(recovery.type, "recovery.summary.ok", `recovery.summary failed: ${JSON.stringify(recovery)}`);
		assert.ok(recovery.scannedProjects >= 3);
		assert.ok(
			recovery.items.some(
				(i) => i.projectId === "proj-a" && i.conversationId === forkChatId && i.kind === "pending_approval",
			),
			`Expected fork pending_approval in recovery.summary: ${JSON.stringify(recovery.items)}`,
		);
		assert.ok(
			recovery.items.some((i) => i.projectId === "proj-b" && i.kind === "pending_question"),
			`Expected remote proj-b pending_question in recovery.summary: ${JSON.stringify(recovery.items)}`,
		);
		assert.ok(
			recovery.items.some((i) => i.projectId === "proj-offline" && i.kind === "unreachable_core"),
			`Expected proj-offline unreachable_core in recovery.summary: ${JSON.stringify(recovery.items)}`,
		);
		console.log(
			`  OK: recovery.summary returned ${recovery.items.length} attention items across ${recovery.scannedProjects} projects`,
		);

		// ---------- M4-5a: Live-mode c1-cored OAuth capability advertising ----------
		console.log(
			"\n[M4-5a] Live-mode c1-cored advertises OAuth capabilities and rejects unsupported providers cleanly...",
		);
		liveCore = spawnDaemon(
			"node",
			[
				CORE_BIN,
				"--socket",
				liveCoreSock,
				"--data-dir",
				join(WORK_DIR, "live-core-data"),
				"--owner-id",
				"mac-live-m4",
				"--project-id",
				"proj-live",
				"--project-name",
				"Live OAuth Check",
				"--workspace",
				ws,
				"--execd-socket",
				execSock,
				"--execd-secret",
				SHARED_SECRET,
				"--worker",
				WORKER_BIN,
				"--mode",
				"active",
				"--keychain-bin",
				KEYCHAIN_BIN,
				"--keychain-service",
				`com.c1.test.m4.livecore.${process.pid}`,
			],
			"core-live",
		);
		await waitForFile(liveCoreSock);

		const credsResp = await sendJsonLine(liveCoreSock, { type: "credentials.list" });
		assert.equal(credsResp.type, "credentials.list.ok");
		const byProvider = new Map(credsResp.providers.map((p) => [p.providerId, p]));
		for (const oauthProv of ["anthropic", "openai-codex", "openrouter", "github-copilot"]) {
			assert.equal(byProvider.get(oauthProv)?.supportsOAuth, true, `${oauthProv} must advertise supportsOAuth=true`);
		}
		for (const apiKeyOnlyProv of ["google", "deepseek", "zai"]) {
			assert.equal(
				byProvider.get(apiKeyOnlyProv)?.supportsOAuth,
				false,
				`${apiKeyOnlyProv} must advertise supportsOAuth=false`,
			);
			assert.equal(
				byProvider.get(apiKeyOnlyProv)?.supportsApiKey,
				true,
				`${apiKeyOnlyProv} must advertise supportsApiKey=true`,
			);
		}

		const badOAuth = await sendJsonLine(liveCoreSock, { type: "auth.oauth_start", providerId: "google" });
		assert.equal(badOAuth.type, "error");
		assert.equal(badOAuth.code, "oauth_start_failed");
		console.log("  OK: Live-mode c1-cored advertises OAuth providers accurately");

		// ---------- M4-5b: OAuthFlowManager + Keychain + strict zero-silent-fallback ----------
		await runOAuthAndZeroFallbackUnitSuite();

		console.log("\nALL M4 DAILY-DRIVER, RECOVERY & OAUTH TESTS PASSED!");
	} finally {
		await Promise.all([killProc(core1), killProc(core2), killProc(core3), killProc(liveCore), killProc(execd)]);
		rmSync(WORK_DIR, { recursive: true, force: true });
	}
}

main().catch((err) => {
	console.error("M4 TEST FAILED:", err);
	process.exit(1);
});
