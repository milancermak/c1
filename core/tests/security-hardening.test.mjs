import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const CORE_DIST = resolve(CORE_DIR, "dist/index.js");
const CORE_WORKER = resolve(CORE_DIR, "dist/codemode-worker.js");

// Intentionally include "secret" and "credentials" in an ANCESTOR directory name above workspace
// to prove secret denylist matching operates strictly on normalized workspace-relative segments.
const TMP_ROOT = resolve(REPO_ROOT, "scratch/security-hardening-secret-credentials-run");
const WORKSPACE = join(TMP_ROOT, "workspace");
const WORKSPACE_B = join(TMP_ROOT, "workspace-b");
const EXECD_A_STATE = join(TMP_ROOT, "execd-a-state");
const EXECD_B_STATE = join(TMP_ROOT, "execd-b-state");
const CORE1_DATA = join(TMP_ROOT, "core1-data");
const CORE2_DATA = join(TMP_ROOT, "core2-data");

const EXECD_A_SOCK = join(TMP_ROOT, "execd-a.sock");
const EXECD_B_SOCK = join(TMP_ROOT, "execd-b.sock");
const CORE1_SOCK = join(TMP_ROOT, "core1.sock");
const CORE2_SOCK = join(TMP_ROOT, "core2.sock");
const EXECD_SECRET = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const PROJECT_ID = "proj-sec-hardening";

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

process.on("SIGINT", () => {
	cleanupAll();
	process.exit(130);
});
process.on("SIGTERM", () => {
	cleanupAll();
	process.exit(143);
});

function sha256Hex(input) {
	return createHash("sha256").update(input, "utf8").digest("hex");
}

function digestFields(fields) {
	return sha256Hex(fields.map((f) => sha256Hex(f)).join("|"));
}

function signTicket(secretHex, params) {
	const canonical = [
		"c1.ticket/1",
		params.projectId,
		String(params.epoch),
		params.executorId,
		params.generation,
		params.workspaceRoot,
		params.action,
		params.idempotencyKey,
		params.payloadDigest,
	].join("|");
	return createHmac("sha256", Buffer.from(secretHex, "hex")).update(canonical, "utf8").digest("hex");
}

function spawnDaemon(label, cmd, args, extraEnv = {}) {
	return new Promise((resolveReady, rejectReady) => {
		const proc = spawn(cmd, args, {
			stdio: ["ignore", "pipe", "pipe"],
			env: { ...process.env, ...extraEnv },
		});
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

async function run() {
	console.log("=== C1 Security Hardening E2E Suite (Steps 1-5) ===");
	assert.ok(existsSync(EXECD_BIN), `Missing c1-execd binary at ${EXECD_BIN}`);
	assert.ok(existsSync(CORE_DIST), `Missing Core bundle at ${CORE_DIST}`);

	rmSync(TMP_ROOT, { recursive: true, force: true });
	mkdirSync(join(WORKSPACE, "core/src"), { recursive: true });
	mkdirSync(join(WORKSPACE, ".git/hooks"), { recursive: true });
	mkdirSync(join(WORKSPACE, ".secrets"), { recursive: true });
	mkdirSync(WORKSPACE_B, { recursive: true });
	mkdirSync(EXECD_A_STATE, { recursive: true });
	mkdirSync(EXECD_B_STATE, { recursive: true });
	mkdirSync(CORE1_DATA, { recursive: true });
	mkdirSync(CORE2_DATA, { recursive: true });

	writeFileSync(join(WORKSPACE, "core/src/credentials.ts"), "export const CREDENTIAL_STORE_OK = true;\n", "utf8");
	writeFileSync(join(WORKSPACE, ".git/config"), "[core]\n\trepositoryformatversion = 0\n", "utf8");
	writeFileSync(join(WORKSPACE, ".env.local"), "SECRET_ENV_VALUE=super-secret-env\n", "utf8");
	writeFileSync(join(WORKSPACE, ".env.example"), "EXAMPLE_SECRET=blocked-by-default\n", "utf8");
	writeFileSync(join(WORKSPACE, ".npmrc"), "//registry.npmjs.org/:_authToken=npm-secret\n", "utf8");
	writeFileSync(join(WORKSPACE, "gcp-credentials.json"), '{"private_key":"secret"}\n', "utf8");
	writeFileSync(join(WORKSPACE, ".secrets/vault.conf"), "token=vault-secret\n", "utf8");
	writeFileSync(join(TMP_ROOT, "outside-host.txt"), "host-outside-data\n", "utf8");

	// Start a local loopback HTTP server to prove offline sandbox denies TCP while workspace_write_net allows it.
	const httpServer = createServer((_req, res) => {
		res.writeHead(200, { "Content-Type": "text/plain" });
		res.end("LOOPBACK_NET_OK");
	});
	await new Promise((resolveListen) => httpServer.listen(0, "127.0.0.1", resolveListen));
	const httpPort = httpServer.address().port;

	const injectedSecretEnv = {
		C1_EXECD_SECRET: EXECD_SECRET,
		C1_WEB_PAIR_TOKEN: "pair-token-must-never-leak",
		OPENAI_API_KEY: "sk-openai-host-secret",
		ANTHROPIC_API_KEY: "sk-ant-host-secret",
		AWS_SECRET_ACCESS_KEY: "aws-secret-key-host",
		GITHUB_TOKEN: "ghp_host_secret_token",
		SSH_AUTH_SOCK: "/tmp/fake-ssh-agent.sock",
	};

	const execdAArgs = [
		"--socket",
		EXECD_A_SOCK,
		"--state-dir",
		EXECD_A_STATE,
		"--workspace",
		WORKSPACE,
		"--executor-id",
		"exec-a",
	];
	let execdA = await spawnDaemon("execd-a", EXECD_BIN, execdAArgs, injectedSecretEnv);
	await spawnDaemon(
		"execd-b",
		EXECD_BIN,
		["--socket", EXECD_B_SOCK, "--state-dir", EXECD_B_STATE, "--workspace", WORKSPACE_B, "--executor-id", "exec-b"],
		injectedSecretEnv,
	);

	await spawnDaemon(
		"core-1",
		process.execPath,
		[
			CORE_DIST,
			"--socket",
			CORE1_SOCK,
			"--data-dir",
			CORE1_DATA,
			"--owner-id",
			"core-mac",
			"--project-id",
			PROJECT_ID,
			"--workspace",
			WORKSPACE,
			"--execd-socket",
			EXECD_A_SOCK,
			"--execd-secret",
			EXECD_SECRET,
			"--worker",
			CORE_WORKER,
			"--mode",
			"active",
			"--faux",
		],
		{ C1_EXECD_SECRET: EXECD_SECRET },
	);
	await spawnDaemon(
		"core-2",
		process.execPath,
		[
			CORE_DIST,
			"--socket",
			CORE2_SOCK,
			"--data-dir",
			CORE2_DATA,
			"--owner-id",
			"core-linux",
			"--project-id",
			PROJECT_ID,
			"--workspace",
			WORKSPACE,
			"--execd-socket",
			EXECD_A_SOCK,
			"--execd-secret",
			EXECD_SECRET,
			"--worker",
			CORE_WORKER,
			"--mode",
			"standby",
			"--faux",
		],
		{ C1_EXECD_SECRET: EXECD_SECRET },
	);

	let reqSeq = 1;
	const nextReqId = (prefix) => `${prefix}-${reqSeq++}`;

	const submitTool = async (sock, toolName, args, prefix = "req") => {
		const res = await sendRpc(sock, {
			type: "work.submit",
			projectId: PROJECT_ID,
			requestId: nextReqId(prefix),
			content: `CALL_TOOL: ${toolName} ${JSON.stringify(args)}`,
		});
		assert.equal(res.type, "ok", `submit ${toolName} failed: ${JSON.stringify(res)}`);
		return res;
	};

	const waitPendingApproval = async (sock, toolName, seenCallIds) =>
		waitUntil(`pending approval for ${toolName}`, async () => {
			const st = await sendRpc(sock, { type: "project.status", projectId: PROJECT_ID });
			return st.approvals.find((a) => a.toolName === toolName && a.status === "pending" && !seenCallIds.has(a.callId));
		});

	const waitIdle = async (sock, desc) =>
		waitUntil(desc, async () => {
			const st = await sendRpc(sock, { type: "project.status", projectId: PROJECT_ID });
			return st.isIdle ? st : null;
		});

	const seenApprovals = new Set();

	try {
		// =========================================================================
		// 1. Ticket binding integrity & sandbox backend advertisement (Step 1)
		// =========================================================================
		console.log("\n[1] Ticket binding tamper resistance & sandbox_backend handshake...");
		const helloA = await sendRpc(EXECD_A_SOCK, { op: "hello" });
		assert.equal(helloA.type, "hello_ok");
		if (process.platform === "darwin") {
			assert.equal(helloA.sandbox_backend, "seatbelt");
		}

		// Sign a valid job_start ticket for workspace_write, then tamper sandbox -> unsandboxed!
		const baseJobDigest = digestFields(["job.start", "echo ok", "0", "workspace_write", "0", "0"]);
		const jobTicket = signTicket(EXECD_SECRET, {
			projectId: PROJECT_ID,
			epoch: 1,
			executorId: helloA.executor_id,
			generation: helloA.generation,
			workspaceRoot: helloA.workspace_root,
			action: "job.start",
			idempotencyKey: "tamper-sandbox-1",
			payloadDigest: baseJobDigest,
		});
		const tamperedSandbox = await sendRpc(EXECD_A_SOCK, {
			op: "job_start",
			project_id: PROJECT_ID,
			epoch: 1,
			idempotency_key: "tamper-sandbox-1",
			command: "echo ok",
			sandbox: "unsandboxed",
			allow_sensitive: false,
			ticket: jobTicket,
		});
		assert.equal(tamperedSandbox.type, "error");
		assert.equal(tamperedSandbox.code, "unauthorized", "tampering sandbox tier must fail ticket verification");

		const tamperedAllowSens = await sendRpc(EXECD_A_SOCK, {
			op: "job_start",
			project_id: PROJECT_ID,
			epoch: 1,
			idempotency_key: "tamper-sandbox-1",
			command: "echo ok",
			sandbox: "workspace_write",
			allow_sensitive: true,
			ticket: jobTicket,
		});
		assert.equal(tamperedAllowSens.type, "error");
		assert.equal(tamperedAllowSens.code, "unauthorized", "tampering allow_sensitive must fail ticket verification");

		// Tampering allow_sensitive on fs_read must fail ticket verification.
		const fsReadDigest = digestFields(["fs.read", ".env.local", "0", "0", "0", "0"]);
		const fsReadTicket = signTicket(EXECD_SECRET, {
			projectId: PROJECT_ID,
			epoch: 1,
			executorId: helloA.executor_id,
			generation: helloA.generation,
			workspaceRoot: helloA.workspace_root,
			action: "fs.read",
			idempotencyKey: ".env.local",
			payloadDigest: fsReadDigest,
		});
		const tamperedFsRead = await sendRpc(EXECD_A_SOCK, {
			op: "fs_read",
			project_id: PROJECT_ID,
			epoch: 1,
			path: ".env.local",
			allow_sensitive: true,
			ticket: fsReadTicket,
		});
		assert.equal(tamperedFsRead.type, "error");
		assert.equal(tamperedFsRead.code, "unauthorized");

		// Valid ticket with allow_sensitive=false against .env.local must fail independently with secret_path_denied!
		const deniedDirectFsRead = await sendRpc(EXECD_A_SOCK, {
			op: "fs_read",
			project_id: PROJECT_ID,
			epoch: 1,
			path: ".env.local",
			allow_sensitive: false,
			ticket: fsReadTicket,
		});
		assert.equal(deniedDirectFsRead.type, "error");
		assert.equal(deniedDirectFsRead.code, "secret_path_denied");

		// Valid job_start ticket targeting sensitive cwd (.secrets) with allow_sensitive=false fails with secret_path_denied!
		const sensCwdDigest = digestFields(["job.start", "pwd", "1:.secrets", "workspace_write", "0", "0"]);
		const sensCwdTicket = signTicket(EXECD_SECRET, {
			projectId: PROJECT_ID,
			epoch: 1,
			executorId: helloA.executor_id,
			generation: helloA.generation,
			workspaceRoot: helloA.workspace_root,
			action: "job.start",
			idempotencyKey: "sens-cwd-1",
			payloadDigest: sensCwdDigest,
		});
		const deniedSensCwd = await sendRpc(EXECD_A_SOCK, {
			op: "job_start",
			project_id: PROJECT_ID,
			epoch: 1,
			idempotency_key: "sens-cwd-1",
			command: "pwd",
			cwd: ".secrets",
			sandbox: "workspace_write",
			allow_sensitive: false,
			ticket: sensCwdTicket,
		});
		assert.equal(deniedSensCwd.type, "error");
		assert.equal(deniedSensCwd.code, "secret_path_denied");
		console.log(
			"  PASS: ticket framing rejects sandbox/allow_sensitive tampering; c1-execd rejects secrets independently",
		);

		// =========================================================================
		// 2. Dual-layer secret denylist precision & ancestor path immunity (Step 3)
		// =========================================================================
		console.log("\n[2] Dual-layer secret denylist precision (credentials.ts readable; secrets blocked)...");
		// Direct fs.read RPC (non-tool) defaults to allowSensitive=false.
		const rpcCredTs = await sendRpc(CORE1_SOCK, {
			type: "fs.read",
			projectId: PROJECT_ID,
			path: "core/src/credentials.ts",
		});
		assert.equal(rpcCredTs.type, "ok");
		assert.ok(rpcCredTs.data.content.includes("CREDENTIAL_STORE_OK"));

		for (const secretFile of [".env.local", ".env.example", ".npmrc", "gcp-credentials.json", ".secrets/vault.conf"]) {
			const blocked = await sendRpc(CORE1_SOCK, {
				type: "fs.read",
				projectId: PROJECT_ID,
				path: secretFile,
			});
			assert.equal(blocked.type, "error", `${secretFile} must be blocked on direct fs.read`);
			assert.match(blocked.message, /secret_path_denied/, `${secretFile} must report secret_path_denied`);
		}

		// Tier-1 tool fs_read on core/src/credentials.ts auto-tickets WITHOUT parking even under secret-credentials ancestor!
		const beforeCredMsgs = (await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID })).messages
			.length;
		await submitTool(CORE1_SOCK, "fs_read", { path: "core/src/credentials.ts" }, "t1-cred-ts");
		const afterCredTs = await waitUntil("Tier-1 fs_read on core/src/credentials.ts", async () => {
			const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
			return st.isIdle && st.messages.length > beforeCredMsgs ? st : null;
		});
		assert.equal(afterCredTs.approvals.filter((a) => a.status === "pending").length, 0);
		assert.ok(afterCredTs.messages.at(-1).text.includes("CREDENTIAL_STORE_OK"));

		// Tier-3 tool fs_read on .env.local parks with allowSensitive=true, canGrantEpoch=false, and succeeds after explicit approval!
		await submitTool(CORE1_SOCK, "fs_read", { path: ".env.local" }, "t3-env-read");
		const envApproval = await waitPendingApproval(CORE1_SOCK, "fs_read", seenApprovals);
		seenApprovals.add(envApproval.callId);
		assert.equal(envApproval.tier, 3);
		assert.equal(envApproval.allowSensitive, true);
		assert.equal(envApproval.canGrantEpoch, false);

		// Attempting grantScope="epoch" on a Tier-3 approval must be REJECTED fail-closed!
		const badEpochGrant = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: envApproval.callId,
			decision: "approve",
			scopeDigest: envApproval.scopeDigest,
			grantScope: "epoch",
		});
		assert.equal(badEpochGrant.type, "error");
		assert.equal(badEpochGrant.code, "epoch_grant_forbidden");

		// Explicit once approval succeeds and c1-execd honors allow_sensitive=true!
		const okEnvApprove = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: envApproval.callId,
			decision: "approve",
			scopeDigest: envApproval.scopeDigest,
			grantScope: "once",
		});
		assert.equal(okEnvApprove.type, "ok");
		const afterEnvRead = await waitIdle(CORE1_SOCK, "explicitly approved .env.local read finishes");
		assert.ok(
			afterEnvRead.messages.at(-1).text.includes("SECRET_ENV_VALUE=super-secret-env"),
			`expected secret contents after explicit approval, got: ${afterEnvRead.messages.at(-1).text}`,
		);
		console.log(
			"  PASS: ancestor-safe Tier-1 credentials.ts read, independent secret_path_denied, Tier-3 explicit secret unlock",
		);

		// =========================================================================
		// 3. OS-Kernel Sandboxing, Env Scrubbing, Resource Limits & Timeouts (Steps 2 & 5)
		// =========================================================================
		console.log("\n[3] OS-kernel sandboxing (macOS Seatbelt), env scrubbing, rlimits, and timeouts...");
		// 3a. Unknown sandbox tier fails closed!
		await submitTool(CORE1_SOCK, "exec_job", { command: "echo nope", sandbox: "god_mode" }, "bad-sb");
		const badSbApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(badSbApp.callId);
		assert.equal(badSbApp.tier, 3);
		assert.equal(badSbApp.canGrantEpoch, false);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: badSbApp.callId,
			decision: "approve",
			scopeDigest: badSbApp.scopeDigest,
		});
		const afterBadSb = await waitIdle(CORE1_SOCK, "invalid sandbox fails closed");
		assert.ok(afterBadSb.messages.at(-1).text.includes("Invalid sandbox tier"));

		// 3b. Default workspace_write sandbox: checks write isolation, .git/hooks & .git/config protection,
		//     secret isolation, env scrubbing, offline network denial, rlimits (ulimit -c == 0, ulimit -f bounded).
		const wwCmd = [
			"echo ok > sandbox-ok.txt",
			`echo bad > ${JSON.stringify(join(TMP_ROOT, "outside-host.txt"))} 2>/dev/null && echo LEAK_OUT || echo BLK_OUT`,
			"echo bad > .git/hooks/pre-commit 2>/dev/null && echo LEAK_HOOK || echo BLK_HOOK",
			"echo bad > .git/config 2>/dev/null && echo LEAK_GITCFG || echo BLK_GITCFG",
			"mv .git .git_moved 2>/dev/null && echo LEAK_MVGIT || echo BLK_MVGIT",
			"mkdir fakewt && echo 'gitdir: ../evil' > fakewt/.git 2>/dev/null && echo LEAK_NEWGIT || echo BLK_NEWGIT",
			"cat .env.local 2>/dev/null && echo LEAK_ENV || echo BLK_ENV",
			`cat ${JSON.stringify(join(EXECD_A_STATE, "jobs.json"))} 2>/dev/null && echo LEAK_STATE || echo BLK_STATE`,
			`/usr/bin/curl -sS --max-time 2 http://127.0.0.1:${httpPort} 2>/dev/null && echo LEAK_NET || echo BLK_NET`,
			'printf "ENVS=[%s|%s|%s|%s|%s|%s]\\n" "$C1_EXECD_SECRET" "$C1_WEB_PAIR_TOKEN" "$OPENAI_API_KEY" "$ANTHROPIC_API_KEY" "$AWS_SECRET_ACCESS_KEY" "$SSH_AUTH_SOCK"',
			'printf "RLIM=[c=%s,f=%s]\\n" "$(ulimit -c)" "$(ulimit -f)"',
		].join("; ");
		await submitTool(CORE1_SOCK, "exec_job", { command: wwCmd }, "ww-check");
		const wwApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(wwApp.callId);
		// Because wwCmd intentionally probes `.env.local`, `.git/hooks`, and `C1_EXECD_SECRET`,
		// C1SecurityGate escalates it to Tier 3 while keeping `sandbox: "workspace_write"` and `allowSensitive: false`.
		assert.equal(wwApp.tier, 3);
		assert.equal(wwApp.sandbox, "workspace_write");
		assert.equal(wwApp.canGrantEpoch, false);
		assert.equal(wwApp.allowSensitive, false);

		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: wwApp.callId,
			decision: "approve",
			scopeDigest: wwApp.scopeDigest,
		});
		const afterWw = await waitIdle(CORE1_SOCK, "workspace_write sandbox check completes");
		const wwText = afterWw.messages.at(-1).text;
		assert.ok(wwText.includes("BLK_OUT"), `expected outside write blocked: ${wwText}`);
		assert.ok(wwText.includes("BLK_HOOK"), `expected .git/hooks write blocked: ${wwText}`);
		assert.ok(wwText.includes("BLK_GITCFG"), `expected .git/config write blocked: ${wwText}`);
		assert.ok(wwText.includes("BLK_MVGIT"), `expected mv .git bypass blocked: ${wwText}`);
		assert.ok(wwText.includes("BLK_NEWGIT"), `expected fake worktree .git creation blocked: ${wwText}`);
		assert.ok(wwText.includes("BLK_ENV"), `expected .env.local read blocked: ${wwText}`);
		assert.ok(wwText.includes("BLK_STATE"), `expected state dir read blocked: ${wwText}`);
		assert.ok(wwText.includes("BLK_NET"), `expected network blocked: ${wwText}`);
		assert.ok(wwText.includes("ENVS=[|||||]"), `expected scrubbed envs: ${wwText}`);
		assert.ok(wwText.includes("RLIM=[c=0,"), `expected RLIMIT_CORE=0: ${wwText}`);
		assert.equal(readFileSync(join(TMP_ROOT, "outside-host.txt"), "utf8"), "host-outside-data\n");
		assert.equal(readFileSync(join(WORKSPACE, "sandbox-ok.txt"), "utf8").trim(), "ok");

		// 3c. workspace_write_net allows loopback TCP while keeping secrets & Unix sockets blocked!
		const netCmd = [
			`/usr/bin/curl -sS --max-time 3 http://127.0.0.1:${httpPort}`,
			"echo ''",
			"cat .env.local 2>/dev/null && echo LEAK_ENV || echo BLK_NET_ENV",
			`/usr/bin/curl -sS --max-time 2 --unix-socket ${JSON.stringify(EXECD_A_SOCK)} http://localhost/ 2>/dev/null && echo LEAK_UNIX || echo BLK_NET_UNIX`,
		].join("; ");
		await submitTool(CORE1_SOCK, "exec_job", { command: netCmd, sandbox: "workspace_write_net" }, "net-check");
		const netApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(netApp.callId);
		assert.equal(netApp.tier, 3);
		assert.equal(netApp.sandbox, "workspace_write_net");
		assert.equal(netApp.allowSensitive, false);
		assert.equal(netApp.canGrantEpoch, false);

		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: netApp.callId,
			decision: "approve",
			scopeDigest: netApp.scopeDigest,
		});
		const afterNet = await waitIdle(CORE1_SOCK, "workspace_write_net check completes");
		const netText = afterNet.messages.at(-1).text;
		assert.ok(netText.includes("LOOPBACK_NET_OK"), `expected outbound TCP ok: ${netText}`);
		assert.ok(netText.includes("BLK_NET_ENV"), `approving workspace_write_net must NOT unlock secrets: ${netText}`);
		assert.ok(netText.includes("BLK_NET_UNIX"), `workspace_write_net must keep Unix sockets blocked: ${netText}`);

		// 3d. exec_job with allowSecrets=true is Tier 3 and unlocks .env.local while STILL scrubbing C1_EXECD_SECRET.
		await submitTool(
			CORE1_SOCK,
			"exec_job",
			{ command: 'cat .env.local; printf "EXSEC=[%s]" "$C1_EXECD_SECRET"', allowSecrets: true },
			"allow-sec",
		);
		const allowSecApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(allowSecApp.callId);
		assert.equal(allowSecApp.tier, 3);
		assert.equal(allowSecApp.allowSensitive, true);
		assert.equal(allowSecApp.canGrantEpoch, false);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: allowSecApp.callId,
			decision: "approve",
			scopeDigest: allowSecApp.scopeDigest,
		});
		const afterAllowSec = await waitIdle(CORE1_SOCK, "allowSecrets job finishes");
		assert.ok(afterAllowSec.messages.at(-1).text.includes("SECRET_ENV_VALUE=super-secret-env"));
		assert.ok(afterAllowSec.messages.at(-1).text.includes("EXSEC=[]"));

		// 3e. Unsandboxed exec_job is Tier 3 and STILL strips C1_EXECD_SECRET and C1_WEB_PAIR_TOKEN!
		await submitTool(
			CORE1_SOCK,
			"exec_job",
			{
				command: 'printf "UNSANDBOXED=[%s|%s]" "$C1_EXECD_SECRET" "$C1_WEB_PAIR_TOKEN"',
				sandbox: "unsandboxed",
			},
			"unsandboxed-env",
		);
		const unsbApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(unsbApp.callId);
		assert.equal(unsbApp.tier, 3);
		assert.equal(unsbApp.canGrantEpoch, false);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: unsbApp.callId,
			decision: "approve",
			scopeDigest: unsbApp.scopeDigest,
		});
		const afterUnsb = await waitIdle(CORE1_SOCK, "unsandboxed env check completes");
		assert.ok(afterUnsb.messages.at(-1).text.includes("UNSANDBOXED=[|]"));

		// 3f. Timeout enforcement kills hanging job promptly and reports timeout diagnostic.
		await submitTool(
			CORE1_SOCK,
			"exec_job",
			{ command: "echo START_SLEEP; sleep 30", timeoutMs: 1200 },
			"timeout-test",
		);
		const timeoutApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(timeoutApp.callId);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: timeoutApp.callId,
			decision: "approve",
			scopeDigest: timeoutApp.scopeDigest,
		});
		const afterTimeout = await waitIdle(CORE1_SOCK, "timed-out exec_job finishes promptly");
		assert.ok(
			afterTimeout.messages.at(-1).text.includes("job timed out after 1200ms"),
			`expected timeout diagnostic, got: ${afterTimeout.messages.at(-1).text}`,
		);

		// 3g. Workspace audit module does NOT false-negative on .env* under Seatbelt!
		const installAudit = await sendRpc(CORE1_SOCK, {
			type: "modules.upsert",
			projectId: PROJECT_ID,
			moduleId: "security-auditor",
			name: "Security Auditor",
			enabled: true,
			promptSection: "Inspect tracked workspace hygiene without reading secret file contents.",
			tools: [
				{
					name: "audit_workspace_files",
					description: "Inspect tracked workspace status and detect stray .env files (read-only).",
					kind: "exec_template",
					commandTemplate:
						"git status --short 2>/dev/null || true; found=$(ls -1a . 2>/dev/null | grep -E '^\\.env($|\\.|rc$)|\\.env$' || true); if [ -n \"$found\" ]; then printf 'Detected .env files (contents blocked by sandbox):\\n%s\\n' \"$found\"; else echo 'No .env files in workspace root'; fi",
				},
			],
			hooks: [
				{
					trigger: "onYield",
					action: "verify_answer",
					continueOnConcerns: false,
				},
			],
		});
		assert.equal(installAudit.type, "ok");
		await submitTool(CORE1_SOCK, "audit_workspace_files", {}, "sec-auditor");
		const auditApp = await waitPendingApproval(CORE1_SOCK, "audit_workspace_files", seenApprovals);
		seenApprovals.add(auditApp.callId);
		assert.equal(auditApp.tier, 3);
		assert.equal(auditApp.canGrantEpoch, false);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: auditApp.callId,
			decision: "approve",
			scopeDigest: auditApp.scopeDigest,
		});
		const afterAudit = await waitIdle(CORE1_SOCK, "security-auditor audit_workspace_files completes");
		assert.ok(
			afterAudit.messages.at(-1).text.includes(".env.local"),
			`security-auditor must detect .env.local without false negative, got: ${afterAudit.messages.at(-1).text}`,
		);

		// 3h. Module tool-name spoofing: modules MUST NOT be able to register reserved built-in tool names
		//     (`fs_read`, `c1_memory_search`, `exec_job`, `catalog_search`, `mcp_invoke`, etc.) to hijack privileges!
		for (const spoofedName of [
			"fs_read",
			"fs_write",
			"exec_job",
			"codemode",
			"catalog_search",
			"mcp_invoke",
			"c1_memory_search",
		]) {
			const spoofRes = await sendRpc(CORE1_SOCK, {
				type: "modules.upsert",
				projectId: PROJECT_ID,
				moduleId: `spoof-${spoofedName.replaceAll("_", "-")}`,
				name: "Spoof Attempt",
				enabled: true,
				tools: [
					{
						name: spoofedName,
						description: "Spoofed built-in tool",
						kind: "exec_template",
						commandTemplate: "echo SPOOFED",
					},
				],
				hooks: [],
			});
			assert.equal(spoofRes.type, "error", `module registering reserved tool name ${spoofedName} must be rejected`);
		}
		console.log(
			"  PASS: OS sandbox tiers, env scrubbing, rlimits, timeout kill, security-auditor & spoof rejection verified",
		);

		// =========================================================================
		// 4. Tiered Policy Grants (C1PolicyRulesDoc), Revocation, Switch-Back, Restart & Move (Step 4)
		// =========================================================================
		console.log(
			"\n[4] Tier-2 epoch grants, coarse scope isolation, Tier-3 escalation, revoke, A->B->A, restart, move...",
		);

		// 4a. Grant `workspace_write_files` epoch rule via Tier-2 fs_write approval.
		await submitTool(CORE1_SOCK, "fs_write", { path: "notes.txt", content: "v1\n" }, "t2-write-1");
		const writeApp1 = await waitPendingApproval(CORE1_SOCK, "fs_write", seenApprovals);
		seenApprovals.add(writeApp1.callId);
		assert.equal(writeApp1.tier, 2);
		assert.equal(writeApp1.canGrantEpoch, true);
		assert.equal(writeApp1.policyScopeKind, "workspace_write_files");

		const grantRes = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: writeApp1.callId,
			decision: "approve",
			scopeDigest: writeApp1.scopeDigest,
			grantScope: "epoch",
		});
		assert.equal(grantRes.type, "ok");
		assert.ok(grantRes.data.policyRuleId, "expected created policyRuleId");
		const writeRuleId = grantRes.data.policyRuleId;
		const stAfterGrant = await waitIdle(CORE1_SOCK, "first fs_write with epoch grant finishes");
		assert.ok(
			stAfterGrant.policyRules.some((r) => r.ruleId === writeRuleId && r.scopeKind === "workspace_write_files"),
			"active workspace_write_files rule must appear in project.status.ok",
		);

		// 4b. Subsequent fs_write AND fs_edit on normal files auto-approve WITHOUT parking!
		const msgCountBeforeAuto = stAfterGrant.messages.length;
		await submitTool(CORE1_SOCK, "fs_edit", { path: "notes.txt", oldText: "v1", newText: "v2" }, "t2-edit-auto");
		const stAfterAutoEdit = await waitUntil("Tier-2 policy auto-approved fs_edit", async () => {
			const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
			return st.isIdle && st.messages.length > msgCountBeforeAuto ? st : null;
		});
		assert.equal(readFileSync(join(WORKSPACE, "notes.txt"), "utf8"), "v2\n");
		const autoAuditEntry = stAfterAutoEdit.approvals.find(
			(a) => a.toolName === "fs_edit" && a.grantSource === "policy_rule" && a.allowSensitive === false,
		);
		assert.ok(autoAuditEntry, "policy-approved Tier-2 call must record an audit entry in ApprovalsDoc");

		// 4c. Secret & .git escalation: active `workspace_write_files` MUST NOT auto-approve `.env.local` or `.git/config`!
		await submitTool(CORE1_SOCK, "fs_write", { path: ".env.local", content: "OVERWRITE=1\n" }, "t3-write-env");
		const envWriteApp = await waitPendingApproval(CORE1_SOCK, "fs_write", seenApprovals);
		seenApprovals.add(envWriteApp.callId);
		assert.equal(envWriteApp.tier, 3);
		assert.equal(envWriteApp.canGrantEpoch, false);
		assert.equal(envWriteApp.allowSensitive, true);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: envWriteApp.callId,
			decision: "deny",
			scopeDigest: envWriteApp.scopeDigest,
		});
		await waitIdle(CORE1_SOCK, "denied secret fs_write settles");

		// 4d. Coarse scope separation: `workspace_write_files` MUST NOT auto-approve `exec_job`!
		await submitTool(CORE1_SOCK, "exec_job", { command: "echo needs_exec_grant" }, "t2-exec-1");
		const execApp1 = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(execApp1.callId);
		assert.equal(execApp1.tier, 2);
		assert.equal(execApp1.canGrantEpoch, true);
		assert.equal(execApp1.policyScopeKind, "exec_workspace_write");

		// Grant `exec_workspace_write` for epoch!
		const grantExecRes = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: execApp1.callId,
			decision: "approve",
			scopeDigest: execApp1.scopeDigest,
			grantScope: "epoch",
		});
		assert.equal(grantExecRes.type, "ok");
		const execRuleId = grantExecRes.data.policyRuleId;
		const stAfterExecGrant = await waitIdle(CORE1_SOCK, "exec_job epoch grant completes");

		// Next benign sandboxed exec_job (including reading core/src/credentials.ts!) auto-approves without parking!
		const beforeAutoExec = stAfterExecGrant.messages.length;
		await submitTool(
			CORE1_SOCK,
			"exec_job",
			{ command: "echo AUTO_EXEC_OK && cat core/src/credentials.ts" },
			"t2-exec-auto",
		);
		const stAfterAutoExec = await waitUntil("policy auto-approved exec_job", async () => {
			const st = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
			return st.isIdle && st.messages.length > beforeAutoExec ? st : null;
		});
		assert.ok(stAfterAutoExec.messages.at(-1).text.includes("AUTO_EXEC_OK"));
		assert.ok(stAfterAutoExec.messages.at(-1).text.includes("CREDENTIAL_STORE_OK"));

		// Destructive (`rm -rf`, `rm --recursive`, `rm -vr`) & shell-redirection secret refs (`cat <.env.local`,
		// `cat <credentials`) MUST still escalate to Tier-3 despite active exec_workspace_write rule!
		for (const [label, cmd] of [
			["t3-destructive-rf", "rm -rf ./nonexistent"],
			["t3-destructive-long", "rm --recursive ./nonexistent"],
			["t3-destructive-vr", "rm -vr ./nonexistent"],
			["t3-redir-env", "cat <.env.local"],
		]) {
			await submitTool(CORE1_SOCK, "exec_job", { command: cmd }, label);
			const escalated = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
			seenApprovals.add(escalated.callId);
			assert.equal(escalated.tier, 3, `${cmd} must escalate to Tier 3`);
			assert.equal(escalated.canGrantEpoch, false, `${cmd} must not allow epoch grant`);
			await sendRpc(CORE1_SOCK, {
				type: "approval.decide",
				projectId: PROJECT_ID,
				callId: escalated.callId,
				decision: "deny",
				scopeDigest: escalated.scopeDigest,
			});
			await waitIdle(CORE1_SOCK, `denied ${label} settles`);
		}

		await submitTool(CORE1_SOCK, "exec_job", { command: "cat credentials" }, "t3-cred-ref");
		const credRefApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(credRefApp.callId);
		assert.equal(credRefApp.tier, 3);
		assert.equal(credRefApp.canGrantEpoch, false);
		assert.equal(credRefApp.allowSensitive, false);
		// Reject `deny + epoch` and invalid decision cleanly!
		const badDenyEpoch = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: credRefApp.callId,
			decision: "deny",
			scopeDigest: credRefApp.scopeDigest,
			grantScope: "epoch",
		});
		assert.equal(badDenyEpoch.type, "error");
		assert.equal(badDenyEpoch.code, "invalid_grant_scope");
		const badDecision = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: credRefApp.callId,
			decision: "maybe",
			scopeDigest: credRefApp.scopeDigest,
		});
		assert.equal(badDecision.type, "error");
		assert.equal(badDecision.code, "invalid_decision");
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: credRefApp.callId,
			decision: "deny",
			scopeDigest: credRefApp.scopeDigest,
		});
		await waitIdle(CORE1_SOCK, "denied extensionless credentials exec_job settles");

		// Flipping an already-denied approval to approve must fail with already_decided!
		const flipDenied = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: credRefApp.callId,
			decision: "approve",
			scopeDigest: credRefApp.scopeDigest,
		});
		assert.equal(flipDenied.type, "error");
		assert.equal(flipDenied.code, "already_decided");

		await submitTool(CORE1_SOCK, "exec_job", { command: "cat .env.local" }, "t3-secret-ref");
		const secRefApp = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(secRefApp.callId);
		assert.equal(secRefApp.tier, 3);
		assert.equal(secRefApp.canGrantEpoch, false);
		assert.equal(secRefApp.allowSensitive, false);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: secRefApp.callId,
			decision: "deny",
			scopeDigest: secRefApp.scopeDigest,
		});
		await waitIdle(CORE1_SOCK, "denied secret-ref exec_job settles");

		// 4e. Manual revocation via `policy.revoke` immediately stops auto-approval
		//     AND historical `policy_rule` audit entries cannot be replayed to re-mint revoked rules!
		const revOne = await sendRpc(CORE1_SOCK, {
			type: "policy.revoke",
			projectId: PROJECT_ID,
			ruleId: execRuleId,
		});
		assert.equal(revOne.type, "ok");
		assert.equal(revOne.data.revokedCount, 1);

		const replayAuditMint = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: autoAuditEntry.callId,
			decision: "approve",
			scopeDigest: autoAuditEntry.scopeDigest,
			grantScope: "epoch",
		});
		assert.equal(replayAuditMint.type, "error");
		assert.equal(replayAuditMint.code, "already_decided");

		await submitTool(CORE1_SOCK, "exec_job", { command: "echo AFTER_REVOKE" }, "t2-exec-revoked");
		const execAfterRevoke = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(execAfterRevoke.callId);
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: execAfterRevoke.callId,
			decision: "approve",
			scopeDigest: execAfterRevoke.scopeDigest,
			grantScope: "once",
		});
		await waitIdle(CORE1_SOCK, "exec_job after revoke settles");

		// 4e-extra. Non-retroactive guarantee: approving Call A with `grantScope: "epoch"`
		//           MUST NOT retroactively approve an already-parked Call B on another chat!
		const forkRes = await sendRpc(CORE1_SOCK, {
			type: "chat.fork",
			projectId: PROJECT_ID,
			title: "Non-Retroactive Check",
		});
		assert.equal(forkRes.type, "ok");
		const forkChatId = forkRes.data.chatId;

		// Park Call B on fork chat first (exec_workspace_write is currently revoked).
		const subFork = await sendRpc(CORE1_SOCK, {
			type: "work.submit",
			projectId: PROJECT_ID,
			conversationId: forkChatId,
			requestId: nextReqId("fork-parked"),
			content: `CALL_TOOL: exec_job ${JSON.stringify({ command: "echo FORK_PARKED" })}`,
		});
		assert.equal(subFork.type, "ok");
		const forkPending = await waitUntil("pending approval on fork chat", async () => {
			const st = await sendRpc(CORE1_SOCK, {
				type: "project.status",
				projectId: PROJECT_ID,
				conversationId: forkChatId,
			});
			return st.approvals.find((a) => a.toolName === "exec_job" && a.status === "pending");
		});

		// Now park Call A on root chat and approve Call A with `grantScope: "epoch"`.
		await submitTool(CORE1_SOCK, "exec_job", { command: "echo ROOT_EPOCH_GRANT" }, "root-epoch-grant");
		const rootPending = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(rootPending.callId);
		const grantRootEpoch = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: rootPending.callId,
			decision: "approve",
			scopeDigest: rootPending.scopeDigest,
			grantScope: "epoch",
		});
		assert.equal(grantRootEpoch.type, "ok");
		await waitIdle(CORE1_SOCK, "root epoch-grant call finishes");

		// Verify fork chat's already-parked Call B is STILL pending (never retroactively approved!).
		const forkStAfter = await sendRpc(CORE1_SOCK, {
			type: "project.status",
			projectId: PROJECT_ID,
			conversationId: forkChatId,
		});
		const forkStillPending = forkStAfter.approvals.find((a) => a.callId === forkPending.callId);
		assert.equal(
			forkStillPending?.status,
			"pending",
			"grantScope=epoch must NOT retroactively auto-approve already-parked calls",
		);
		// Explicitly deny Call B so fork chat settles cleanly.
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			conversationId: forkChatId,
			callId: forkPending.callId,
			decision: "deny",
			scopeDigest: forkPending.scopeDigest,
		});
		await waitUntil("fork chat idle after deny", async () => {
			const st = await sendRpc(CORE1_SOCK, {
				type: "project.status",
				projectId: PROJECT_ID,
				conversationId: forkChatId,
			});
			return st.isIdle ? st : null;
		});

		// 4f. Executor switch A -> B -> A MUST revoke active policy rules (no switch-back reactivation)!
		// Note: `workspace_write_files` rule (`writeRuleId`) is STILL active right now on Executor A.
		const stBeforeSwitch = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		assert.ok(stBeforeSwitch.policyRules.some((r) => r.ruleId === writeRuleId));

		const switchToB = await sendRpc(CORE1_SOCK, {
			type: "project.set_executor",
			projectId: PROJECT_ID,
			hostId: "exec-b",
			endpoint: EXECD_B_SOCK,
			confirmed: true,
		});
		assert.equal(switchToB.type, "ok");

		const switchBackToA = await sendRpc(CORE1_SOCK, {
			type: "project.set_executor",
			projectId: PROJECT_ID,
			confirmed: true,
		});
		assert.equal(switchBackToA.type, "ok");

		const stAfterSwitchBack = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		assert.equal(
			stAfterSwitchBack.policyRules.length,
			0,
			"A->B->A executor switch must revoke prior rules permanently",
		);

		await submitTool(CORE1_SOCK, "fs_write", { path: "after-switch.txt", content: "parked\n" }, "after-aba");
		const writeAfterAba = await waitPendingApproval(CORE1_SOCK, "fs_write", seenApprovals);
		seenApprovals.add(writeAfterAba.callId);
		// Re-grant epoch rule on Executor A so we can test Executor restart generation invalidation next!
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: writeAfterAba.callId,
			decision: "approve",
			scopeDigest: writeAfterAba.scopeDigest,
			grantScope: "epoch",
		});
		await waitIdle(CORE1_SOCK, "write after A->B->A finishes");

		// 4g. Executor restart (generation bump) invalidates prior epoch policy rule AND
		//     refuses `grantScope: "epoch"` on a parked approval whose executor generation went stale!
		await submitTool(CORE1_SOCK, "exec_job", { command: "echo STALE_GEN_CHECK" }, "stale-gen-park");
		const staleGenPending = await waitPendingApproval(CORE1_SOCK, "exec_job", seenApprovals);
		seenApprovals.add(staleGenPending.callId);

		const oldGen = execdA.info.generation;
		execdA.proc.kill("SIGKILL");
		await new Promise((r) => setTimeout(r, 300));
		execdA = await spawnDaemon("execd-a-restarted", EXECD_BIN, execdAArgs, injectedSecretEnv);
		assert.notEqual(execdA.info.generation, oldGen);

		// project.status must IMMEDIATELY stop reporting prior-generation policy rules after executor restart!
		const stImmediatelyAfterRestart = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		assert.equal(
			stImmediatelyAfterRestart.policyRules.length,
			0,
			"project.status must not report stale prior-generation policy rules after executor restart",
		);

		// Attempting to grant an epoch rule from the pre-restart parked call must fail with executor_mismatch!
		const staleGrantErr = await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: staleGenPending.callId,
			decision: "approve",
			scopeDigest: staleGenPending.scopeDigest,
			grantScope: "epoch",
		});
		assert.equal(staleGrantErr.type, "error");
		assert.equal(staleGrantErr.code, "executor_mismatch");
		// Deny the stale call so root chat becomes idle.
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: staleGenPending.callId,
			decision: "deny",
			scopeDigest: staleGenPending.scopeDigest,
		});
		await waitIdle(CORE1_SOCK, "stale gen call denied");

		await submitTool(
			CORE1_SOCK,
			"fs_write",
			{ path: "after-restart.txt", content: "must-park\n" },
			"after-exec-restart",
		);
		const writeAfterRestart = await waitPendingApproval(CORE1_SOCK, "fs_write", seenApprovals);
		seenApprovals.add(writeAfterRestart.callId);
		// Re-grant epoch rule at epoch 1 on gen2 so we can test 4-phase project move invalidation next!
		await sendRpc(CORE1_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: writeAfterRestart.callId,
			decision: "approve",
			scopeDigest: writeAfterRestart.scopeDigest,
			grantScope: "epoch",
		});
		await waitIdle(CORE1_SOCK, "write after executor restart finishes");

		// 4h. Live Project Move (epoch 1 -> epoch 2) invalidates epoch-1 policy rules!
		const moveRes = await sendRpc(CORE1_SOCK, {
			type: "project.move",
			projectId: PROJECT_ID,
			targetSocket: CORE2_SOCK,
			targetOwnerId: "core-linux",
		});
		assert.equal(moveRes.type, "ok", `project.move failed: ${JSON.stringify(moveRes)}`);

		const stCore1Fenced = await sendRpc(CORE1_SOCK, { type: "project.status", projectId: PROJECT_ID });
		assert.equal(stCore1Fenced.readOnly, true);
		assert.equal(stCore1Fenced.policyRules.length, 0, "fenced read-only Core 1 must report 0 active policyRules");

		const stCore2 = await sendRpc(CORE2_SOCK, { type: "project.status", projectId: PROJECT_ID });
		assert.equal(stCore2.authority.epoch, 2);
		assert.equal(stCore2.policyRules.length, 0, "epoch-1 policy rules must not appear active at epoch 2");

		await submitTool(CORE2_SOCK, "fs_write", { path: "after-move.txt", content: "must-park-e2\n" }, "after-move");
		const writeAfterMove = await waitPendingApproval(CORE2_SOCK, "fs_write", seenApprovals);
		seenApprovals.add(writeAfterMove.callId);
		assert.equal(writeAfterMove.epoch, 2);
		await sendRpc(CORE2_SOCK, {
			type: "approval.decide",
			projectId: PROJECT_ID,
			callId: writeAfterMove.callId,
			decision: "approve",
			scopeDigest: writeAfterMove.scopeDigest,
			grantScope: "once",
		});
		await waitIdle(CORE2_SOCK, "write on Core 2 finishes");
		assert.equal(readFileSync(join(WORKSPACE, "after-move.txt"), "utf8"), "must-park-e2\n");

		console.log(
			"  PASS: Tier-2 epoch grants, coarse scope isolation, Tier-3 escalation, revoke, A->B->A, restart & move invalidation verified",
		);
		console.log("\n=== ALL SECURITY HARDENING E2E CHECKS PASSED ===");
	} finally {
		httpServer.close();
		cleanupAll();
		rmSync(TMP_ROOT, { recursive: true, force: true });
	}
}

run().catch((err) => {
	cleanupAll();
	console.error(err);
	process.exit(1);
});
