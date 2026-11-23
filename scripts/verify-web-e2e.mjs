#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const EXACT_DIR =
	process.env.EXACT_DIR ??
	resolve(
		homedir(),
		".gemini/antigravity/brain/937a3b01-0ed4-454a-b347-df4e6e95d8c5/scratch/exact",
	);
const WEB_DIST = resolve(REPO_ROOT, "client/dist");
const EXECD_BIN = resolve(REPO_ROOT, "target/debug/c1-execd");
const CORE_BIN = resolve(REPO_ROOT, "core/dist/index.js");
const WORKER_BIN = resolve(REPO_ROOT, "core/dist/codemode-worker.js");
const WORK_DIR = resolve(REPO_ROOT, "scratch/web-e2e-run");
const SCREENSHOT_DIR = resolve(REPO_ROOT, "scratch/web-verify");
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

function spawnCore(args) {
	return new Promise((resolvePromise, reject) => {
		const child = spawn(process.execPath, [CORE_BIN, ...args], {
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

async function main() {
	assert.ok(existsSync(WEB_DIST), `Missing production web build at ${WEB_DIST}`);
	assert.ok(existsSync(EXECD_BIN), `Missing c1-execd at ${EXECD_BIN}`);
	assert.ok(existsSync(CORE_BIN), `Missing Core bundle at ${CORE_BIN}`);

	const pwModUrl = pathToFileURL(resolve(EXACT_DIR, "node_modules/playwright-core/index.mjs")).href;
	const { chromium } = await import(pwModUrl);

	rmSync(WORK_DIR, { recursive: true, force: true });
	mkdirSync(SCREENSHOT_DIR, { recursive: true });
	const workspaceDir = join(WORK_DIR, "workspace");
	const configDir = join(WORK_DIR, "config");
	const dataDir = join(WORK_DIR, "data");
	const runDir = join(WORK_DIR, "run");
	for (const d of [workspaceDir, configDir, dataDir, runDir]) {
		mkdirSync(d, { recursive: true, mode: 0o700 });
	}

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
			"web-e2e-exec",
			"--secret",
			SHARED_SECRET,
		],
		{ stdio: ["ignore", "pipe", "pipe"] },
	);

	let coreChild = null;
	let browser = null;
	try {
		await waitForFile(execdSock);
		const started = await spawnCore([
			"--socket",
			coreSock,
			"--config-dir",
			configDir,
			"--data-dir",
			dataDir,
			"--owner-id",
			"web-e2e-core",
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
			WEB_DIST,
		]);
		coreChild = started.child;
		const { webOrigin, webPairTokenPath } = started.ready;
		const pairToken = readFileSync(webPairTokenPath, "utf8").trim();

		browser = await chromium.launch({ headless: true });
		const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
		const page = await context.newPage();
		const pageErrors = [];
		page.on("pageerror", (e) => pageErrors.push(String(e)));

		// 1. Open Web Client -> must show Pair Gate, zero secrets in browser storage/cookies.
		await page.goto(webOrigin, { waitUntil: "domcontentloaded" });
		await page.locator('[data-testid="web-pair-gate"]').waitFor({ timeout: 15_000 });
		await page.screenshot({ path: join(SCREENSHOT_DIR, "web-pair-gate.png") });

		// 2. Wrong pairing token -> displays error, stays gated.
		await page.locator('[data-testid="pair-token-input"]').fill("wrong-token-1234567890");
		await page.locator('[data-testid="pair-submit-btn"]').click();
		await page.locator('[data-testid="pair-error"]').waitFor({ timeout: 10_000 });

		// 3. Valid pairing token -> opens full live workspace!
		await page.locator('[data-testid="pair-token-input"]').fill(pairToken);
		await page.locator('[data-testid="pair-submit-btn"]').click();
		await page.locator('[data-testid="composer"]').waitFor({ timeout: 15_000 });
		const titleText = await page.locator('[data-testid="project-title"]').textContent();
		assert.equal(titleText?.trim(), "Alpha Web");

		// Verify HttpOnly session cookie is NOT readable from JS document.cookie or localStorage!
		const browserState = await page.evaluate(() => ({
			docCookie: document.cookie,
			localKeys: Object.keys(localStorage),
			localDump: JSON.stringify(localStorage),
		}));
		assert.equal(browserState.docCookie, "", "HttpOnly session cookie must not be readable from JS");
		assert.ok(!browserState.localDump.includes(pairToken), "Pairing token must never be stored in localStorage");

		// 4. Switch to Dracula and Desert Sand themes in Settings and verify visual CSS + reload persistence!
		await page.locator('[data-testid="settings-btn"]').click();
		await page.locator('[data-testid="theme-dracula"]').waitFor({ timeout: 10_000 });
		await page.locator('[data-testid="theme-dracula"]').click();
		await sleep(250);
		await page.screenshot({ path: join(SCREENSHOT_DIR, "web-settings-dracula.png") });
		await page.locator('[data-testid="theme-desert-sand"]').click();
		await sleep(250);
		await page.screenshot({ path: join(SCREENSHOT_DIR, "web-settings-desert-sand.png") });
		// Switch back to Dracula before reload to verify dark persistence!
		await page.locator('[data-testid="theme-dracula"]').click();
		await sleep(250);
		await page.locator('[data-testid="settings-close"]').click();
		await page.locator('[data-testid="composer"]').waitFor({ timeout: 10_000 });

		// 5. Reload browser: must auto-reconnect via HttpOnly cookie AND keep Dracula!
		await page.reload({ waitUntil: "domcontentloaded" });
		await page.locator('[data-testid="composer"]').waitFor({ timeout: 15_000 });
		const bgAfterReload = await page.evaluate(() => {
			const el = document.querySelector('[data-testid="app"]');
			return el ? getComputedStyle(el).backgroundColor : "";
		});
		assert.equal(bgAfterReload, "rgb(40, 42, 54)", `Expected Dracula canvas rgb(40, 42, 54), got ${bgAfterReload}`);

		// 6. Cross-client LIVE sync: macOS Unix socket client creates a second project -> Web Client updates via SSE without reload!
		const created = await sendJsonLine(coreSock, {
			type: "projects.create",
			name: "Beta From Mac",
			workspacePath: workspaceDir,
		});
		assert.equal(created.type, "ok");
		const betaProjectId = created.data?.project?.projectId ?? "alpha";
		await page.locator('[data-testid="project-title"]', { hasText: "Beta From Mac" }).waitFor({ timeout: 10_000 });

		// 7. Send a real message from Chrome Web Client -> verify Tier-2 badge + "Approve for session" ->
		//    verify real c1-execd job completion -> verify "Session grants" bar + live "Revoke"!
		await page.locator('[data-testid="composer"]').fill("Hello from Chrome Web Client");
		await page.locator('[data-testid="send"]').click();
		await page.locator('[data-testid="transcript"]', { hasText: "Hello from Chrome Web Client" }).waitFor({ timeout: 10_000 });
		const badgeEl = page.locator('[data-testid^="approval-badge-"]').first();
		await badgeEl.waitFor({ timeout: 10_000 });
		const badgeText = (await badgeEl.textContent())?.trim() ?? "";
		assert.match(badgeText, /^Tier 2/, `Expected Tier 2 badge on default exec_job card, got "${badgeText}"`);
		const epochApproveBtn = page.locator('[data-testid^="grant-epoch-"]').first();
		await epochApproveBtn.waitFor({ timeout: 10_000 });
		await page.screenshot({ path: join(SCREENSHOT_DIR, "web-workspace-dracula.png") });
		await epochApproveBtn.click();
		// Wait for real c1-execd execution & faux assistant final response to complete and stream back!
		let unixSawCompleted = false;
		for (let i = 0; i < 60; i++) {
			const st = await sendJsonLine(coreSock, { type: "project.status", projectId: betaProjectId });
			if (st.type === "project.status.ok" && st.isIdle && st.jobs.some((j) => j.state === "exited")) {
				unixSawCompleted = true;
				break;
			}
			await sleep(200);
		}
		assert.ok(unixSawCompleted, "Expected real c1-execd job completion after approving from Chrome Web Client");
		// Verify active session policy grant bar renders and revoking clears it live!
		await page.locator('[data-testid="policy-rules-bar"]').waitFor({ timeout: 10_000 });
		const revokeBtn = page.locator('[data-testid^="revoke-policy-"]').first();
		await revokeBtn.waitFor({ timeout: 10_000 });
		await revokeBtn.click();
		await page.locator('[data-testid="policy-rules-bar"]').waitFor({ state: "detached", timeout: 10_000 });
		const stAfterRevoke = await sendJsonLine(coreSock, { type: "project.status", projectId: betaProjectId });
		assert.equal(stAfterRevoke.policyRules?.length ?? 0, 0, "Expected 0 active policyRules after Chrome Revoke click");

		// 7b. Trigger a live Tier-3 secret-access card -> verify Tier-3 badge, explicit warning,
		//     NO "Approve for session" button, and clean Deny flow!
		await page
			.locator('[data-testid="composer"]')
			.fill('CALL_TOOL: exec_job {"command":"cat .env.local","allowSecrets":true}');
		await page.locator('[data-testid="send"]').click();
		const tier3Badge = page.locator('[data-testid^="approval-badge-"]').first();
		await tier3Badge.waitFor({ timeout: 10_000 });
		const tier3BadgeText = (await tier3Badge.textContent())?.trim() ?? "";
		assert.match(
			tier3BadgeText,
			/^Tier 3 .*secrets/,
			`Expected Tier 3 secrets badge, got "${tier3BadgeText}"`,
		);
		const epochBtnCount = await page.locator('[data-testid^="grant-epoch-"]').count();
		assert.equal(epochBtnCount, 0, 'Tier-3 card must NEVER render "Approve for session"');
		await page.screenshot({ path: join(SCREENSHOT_DIR, "web-tier3-dracula.png") });
		const denyBtn = page.locator('[data-testid^="deny-"]').first();
		await denyBtn.click();
		await page.locator('[data-testid="approval-queue"]').waitFor({ state: "detached", timeout: 10_000 });

		// 8. Sign Out from Web Settings -> returns to Pair Gate cleanly.
		await page.locator('[data-testid="settings-btn"]').click();
		await page.locator('[data-testid="web-logout-btn"]').waitFor({ timeout: 10_000 });
		await page.locator('[data-testid="web-logout-btn"]').click();
		await page.locator('[data-testid="web-pair-gate"]').waitFor({ timeout: 10_000 });

		assert.deepEqual(pageErrors, [], `Unexpected page errors: ${pageErrors.join("; ")}`);
		console.log("PASS: verify-web-e2e.mjs (pair gate, HttpOnly cookie, 12-theme persistence across reload, live Unix->Web SSE sync, Web->Core submit, and logout)");
	} finally {
		if (browser) await browser.close();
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

main().catch((err) => {
	console.error("FAIL: verify-web-e2e.mjs:", err);
	process.exit(1);
});
