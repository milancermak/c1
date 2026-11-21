import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORE_DIR = resolve(__dirname, "..");
const REPO_ROOT = resolve(CORE_DIR, "..");
const WORK_DIR = resolve(REPO_ROOT, "scratch/web-gateway-test");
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

function spawnCore(args, env = {}) {
	return new Promise((resolvePromise, reject) => {
		const child = spawn(process.execPath, [CORE_BIN, ...args], {
			env: { ...process.env, ...env },
			stdio: ["ignore", "pipe", "pipe"],
		});
		let out = "";
		let err = "";
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			reject(new Error(`Timed out starting Core: ${err}`));
		}, 15_000);
		child.stdout.on("data", (d) => {
			out += d.toString("utf8");
			const nl = out.indexOf("\n");
			if (nl !== -1) {
				clearTimeout(timer);
				try {
					resolvePromise({ child, ready: JSON.parse(out.slice(0, nl).trim()) });
				} catch (parseErr) {
					reject(parseErr);
				}
			}
		});
		child.stderr.on("data", (d) => {
			err += d.toString("utf8");
		});
		child.once("exit", (code) => {
			clearTimeout(timer);
			reject(new Error(`Core exited early (${code}): ${err}`));
		});
	});
}

async function run() {
	assert.ok(existsSync(EXECD_BIN), `Missing c1-execd at ${EXECD_BIN}`);
	assert.ok(existsSync(CORE_BIN), `Missing Core bundle at ${CORE_BIN}`);

	rmSync(WORK_DIR, { recursive: true, force: true });
	const workspaceDir = join(WORK_DIR, "workspace");
	const distDir = join(WORK_DIR, "dist");
	const configDir = join(WORK_DIR, "config");
	const dataDir = join(WORK_DIR, "data");
	const runDir = join(WORK_DIR, "run");
	for (const d of [workspaceDir, distDir, configDir, dataDir, runDir]) {
		mkdirSync(d, { recursive: true, mode: 0o700 });
	}
	writeFileSync(join(distDir, "index.html"), "<!doctype html><title>C1 Web</title>");
	writeFileSync(join(distDir, "app.js"), "console.log('ok');");

	const execdSock = join(runDir, "execd.sock");
	const coreSock = join(runDir, "core.sock");

	const execd = spawn(
		EXECD_BIN,
		[
			"--socket",
			execdSock,
			"--state-dir",
			join(WORK_DIR, "execd-state"),
			"--workspace",
			workspaceDir,
			"--executor-id",
			"web-test-exec",
			"--secret",
			SHARED_SECRET,
		],
		{ stdio: ["ignore", "pipe", "pipe"] },
	);

	let coreChild = null;
	try {
		await waitForFile(execdSock);

		// 1. Fail-closed check: non-loopback --web-listen without --web-allow-remote-proxy must fail.
		let remoteRejected = false;
		try {
			await spawnCore([
				"--socket",
				join(runDir, "bad-core.sock"),
				"--config-dir",
				configDir,
				"--data-dir",
				dataDir,
				"--execd-socket",
				execdSock,
				"--execd-secret",
				SHARED_SECRET,
				"--worker",
				WORKER_BIN,
				"--faux",
				"--web-listen",
				"0.0.0.0:0",
			]);
		} catch (err) {
			remoteRejected = String(err).includes("Refusing non-loopback");
		}
		assert.ok(remoteRejected, "Non-loopback --web-listen must fail closed without explicit proxy opt-in");

		// 2. Start real Core with loopback --web-listen and static --web-dist.
		const started = await spawnCore([
			"--socket",
			coreSock,
			"--config-dir",
			configDir,
			"--data-dir",
			dataDir,
			"--owner-id",
			"web-test-core",
			"--project-id",
			"alpha",
			"--project-name",
			"Alpha Web",
			"--workspace",
			workspaceDir,
			"--execd-socket",
			execdSock,
			"--execd-secret",
			SHARED_SECRET,
			"--worker",
			WORKER_BIN,
			"--faux",
			"--web-listen",
			"127.0.0.1:0",
			"--web-dist",
			distDir,
		]);
		coreChild = started.child;
		const { webOrigin, webPairTokenPath } = started.ready;
		assert.ok(
			typeof webOrigin === "string" && webOrigin.startsWith("http://127.0.0.1:"),
			`Expected loopback webOrigin, got ${webOrigin}`,
		);
		assert.ok(existsSync(webPairTokenPath), "Expected 0600 web.pair-token file");
		assert.equal(statSync(webPairTokenPath).mode & 0o777, 0o600, "web.pair-token must be 0600");
		const pairToken = readFileSync(webPairTokenPath, "utf8").trim();
		assert.ok(pairToken.length >= 16);

		// 3. Static serving, security headers, traversal rejection, and dynamic origin bootstrap.
		const htmlRes = await fetch(`${webOrigin}/`);
		assert.equal(htmlRes.status, 200);
		assert.equal(htmlRes.headers.get("x-content-type-options"), "nosniff");
		assert.equal(htmlRes.headers.get("x-frame-options"), "DENY");
		assert.ok((await htmlRes.text()).includes("C1 Web"));

		const originRes = await fetch(`${webOrigin}/assets/c1-origin.json`);
		assert.equal(originRes.status, 200);
		assert.deepEqual(await originRes.json(), { origin: webOrigin });

		const travRes = await fetch(`${webOrigin}/..%2f..%2fpackage.json`);
		assert.equal(travRes.status, 404);

		// 4. Unauthenticated session & RPC checks.
		const unauthSession = await fetch(`${webOrigin}/api/session`);
		assert.equal(unauthSession.status, 200);
		assert.deepEqual(await unauthSession.json(), { authenticated: false, csrfToken: "" });

		const unauthRpc = await fetch(`${webOrigin}/api/rpc`, {
			method: "POST",
			headers: { origin: webOrigin, "content-type": "application/json" },
			body: JSON.stringify({ type: "hello" }),
		});
		assert.equal(unauthRpc.status, 401);

		const unauthEvents = await fetch(`${webOrigin}/api/events`);
		assert.equal(unauthEvents.status, 401);

		// 5. Pairing: wrong origin -> 403, wrong token -> 401, right token -> HttpOnly SameSite=Strict cookie.
		const badOriginPair = await fetch(`${webOrigin}/api/session/pair`, {
			method: "POST",
			headers: { origin: "https://evil.example", "content-type": "application/json" },
			body: JSON.stringify({ token: pairToken }),
		});
		assert.equal(badOriginPair.status, 403);

		const badTokenPair = await fetch(`${webOrigin}/api/session/pair`, {
			method: "POST",
			headers: { origin: webOrigin, "content-type": "application/json" },
			body: JSON.stringify({ token: "wrong-token-value-123456" }),
		});
		assert.equal(badTokenPair.status, 401);

		const goodPair = await fetch(`${webOrigin}/api/session/pair`, {
			method: "POST",
			headers: { origin: webOrigin, "content-type": "application/json" },
			body: JSON.stringify({ token: pairToken }),
		});
		assert.equal(goodPair.status, 200);
		const setCookie = goodPair.headers.get("set-cookie") ?? "";
		assert.ok(setCookie.includes("c1_session="), `Missing session cookie: ${setCookie}`);
		assert.ok(setCookie.includes("HttpOnly"), `Cookie must be HttpOnly: ${setCookie}`);
		assert.ok(setCookie.includes("SameSite=Strict"), `Cookie must be SameSite=Strict: ${setCookie}`);
		const sessionCookie = setCookie.split(";")[0];
		const pairBody = await goodPair.json();
		assert.equal(pairBody.ok, true);
		assert.ok(typeof pairBody.csrfToken === "string" && pairBody.csrfToken.length >= 20);
		const csrfToken = pairBody.csrfToken;

		// 6. CSRF & Origin enforcement on authenticated RPC.
		const missingCsrf = await fetch(`${webOrigin}/api/rpc`, {
			method: "POST",
			headers: { origin: webOrigin, cookie: sessionCookie, "content-type": "application/json" },
			body: JSON.stringify({ type: "hello" }),
		});
		assert.equal(missingCsrf.status, 403);

		const wrongOriginRpc = await fetch(`${webOrigin}/api/rpc`, {
			method: "POST",
			headers: {
				origin: "https://evil.example",
				cookie: sessionCookie,
				"x-c1-csrf": csrfToken,
				"content-type": "application/json",
			},
			body: JSON.stringify({ type: "hello" }),
		});
		assert.equal(wrongOriginRpc.status, 403);

		const blockedShutdown = await fetch(`${webOrigin}/api/rpc`, {
			method: "POST",
			headers: {
				origin: webOrigin,
				cookie: sessionCookie,
				"x-c1-csrf": csrfToken,
				"content-type": "application/json",
			},
			body: JSON.stringify({ type: "shutdown" }),
		});
		assert.equal(blockedShutdown.status, 403);

		// 7. Authenticated RPC + batch RPC with $active placeholder.
		const batchRes = await fetch(`${webOrigin}/api/rpc/batch`, {
			method: "POST",
			headers: {
				origin: webOrigin,
				cookie: sessionCookie,
				"x-c1-csrf": csrfToken,
				"content-type": "application/json",
			},
			body: JSON.stringify({
				requests: [{ type: "hello" }, { type: "projects.list" }, { type: "project.status", projectId: "$active" }],
			}),
		});
		assert.equal(batchRes.status, 200);
		const batchJson = await batchRes.json();
		assert.equal(batchJson.responses.length, 3);
		assert.equal(batchJson.responses[0].type, "hello.ok");
		assert.equal(batchJson.responses[0].ownerId, "web-test-core");
		assert.equal(batchJson.responses[1].type, "projects.list.ok");
		assert.equal(batchJson.responses[2].type, "project.status.ok");

		// 8. Live SSE cross-client push: Unix socket client (macOS) mutates draft -> Web SSE receives bump!
		const sseAbort = new AbortController();
		const sseRes = await fetch(`${webOrigin}/api/events`, {
			headers: { cookie: sessionCookie },
			signal: sseAbort.signal,
		});
		assert.equal(sseRes.status, 200);
		assert.ok((sseRes.headers.get("content-type") ?? "").includes("text/event-stream"));
		const reader = sseRes.body.getReader();
		const decoder = new TextDecoder();
		let sseText = "";
		const readUntilSeq = async (minSeq) => {
			const deadline = Date.now() + 5000;
			while (Date.now() < deadline) {
				const matches = [...sseText.matchAll(/data:\s*(\{[^\n]+\})/g)].map((m) => JSON.parse(m[1]).seq);
				if (matches.some((s) => s >= minSeq)) return matches.at(-1);
				const chunk = await Promise.race([reader.read(), sleep(300).then(() => ({ timeout: true }))]);
				if (chunk.timeout) continue;
				if (chunk.done) break;
				sseText += decoder.decode(chunk.value, { stream: true });
			}
			throw new Error(`Timed out waiting for SSE seq >= ${minSeq}; received: ${sseText}`);
		};

		const initialSeq = await readUntilSeq(1);
		const unixDraft = await sendJsonLine(coreSock, {
			type: "draft.set",
			projectId: "alpha",
			text: "Hello from macOS Client",
		});
		assert.equal(unixDraft.type, "ok");
		const pushedSeq = await readUntilSeq(initialSeq + 1);
		assert.ok(pushedSeq > initialSeq, "SSE must push invalidation when Unix client mutates Core");
		sseAbort.abort();

		// Verify Web Client sees the macOS draft mutation immediately via /api/rpc.
		const webStatusRes = await fetch(`${webOrigin}/api/rpc`, {
			method: "POST",
			headers: {
				origin: webOrigin,
				cookie: sessionCookie,
				"x-c1-csrf": csrfToken,
				"content-type": "application/json",
			},
			body: JSON.stringify({ type: "project.status", projectId: "alpha" }),
		});
		const webStatus = await webStatusRes.json();
		assert.equal(webStatus.draft, "Hello from macOS Client");

		// 9. Logout revokes session server-side.
		const logoutRes = await fetch(`${webOrigin}/api/session/logout`, {
			method: "POST",
			headers: {
				origin: webOrigin,
				cookie: sessionCookie,
				"x-c1-csrf": csrfToken,
			},
		});
		assert.equal(logoutRes.status, 200);
		const afterLogout = await fetch(`${webOrigin}/api/rpc`, {
			method: "POST",
			headers: {
				origin: webOrigin,
				cookie: sessionCookie,
				"x-c1-csrf": csrfToken,
				"content-type": "application/json",
			},
			body: JSON.stringify({ type: "hello" }),
		});
		assert.equal(afterLogout.status, 401);

		console.log("PASS: web-gateway.test.mjs (all 9 security, RPC, batch, SSE cross-client, and session tests)");
	} finally {
		if (coreChild) {
			coreChild.kill("SIGTERM");
			await sleep(150);
			if (coreChild.exitCode === null) coreChild.kill("SIGKILL");
		}
		execd.kill("SIGTERM");
		await sleep(100);
		if (execd.exitCode === null) execd.kill("SIGKILL");
		rmSync(WORK_DIR, { recursive: true, force: true });
	}
}

run().catch((err) => {
	console.error("FAIL: web-gateway.test.mjs:", err);
	process.exit(1);
});
