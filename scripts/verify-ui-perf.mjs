#!/usr/bin/env bun
/**
 * Phase 2A/2B — Exact UI Heavy-Fixture Performance & Layout Verification (Web + macOS + Linux).
 *
 * Seeds an isolated 5x heavy project (250 chats, 50,000 total messages / 10,160 active,
 * 2,500 FTS5 memories + 5,000 edges, 1,000 timeline events) using `seed_scale_fixture`,
 * boots real release `c1-cored` + `c1-execd`, drives the real Exact Client on Web, macOS,
 * and/or Linux via Exact's `agent-session.mjs`, and reports p50 / p95 / p100 timings,
 * Exact frame/site perf metrics, and layout/check diagnostics.
 *
 * Usage:
 *   bun scripts/verify-ui-perf.mjs [--host web,macos|web,linux] [--mult 5] [--out perf.json]
 */

import { execFileSync, spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLIENT_DIR = resolve(REPO_ROOT, "client");
const WEB_DIST = resolve(CLIENT_DIR, "dist");
function resolveExactDir() {
	if (process.env.EXACT_DIR) return resolve(process.env.EXACT_DIR);
	const candidates = [
		resolve(homedir(), "projects/exact"),
		resolve(
			homedir(),
			".gemini/antigravity/brain/937a3b01-0ed4-454a-b347-df4e6e95d8c5/scratch/exact",
		),
	];
	for (const c of candidates) {
		if (existsSync(c)) return c;
	}
	return candidates[0];
}

const EXACT_DIR = resolveExactDir();

function defaultHosts() {
	if (process.platform === "darwin") return ["web", "macos"];
	if (process.platform === "linux") return ["web", "linux"];
	return ["web"];
}

function parseArgs(argv) {
	const opts = {
		hosts: defaultHosts(),
		mult: 5,
		out: process.env.C1_PERF_OUT ?? null,
	};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (a === "--host" && argv[i + 1]) {
			opts.hosts = argv[++i]
				.split(",")
				.map((s) => s.trim().toLowerCase())
				.filter(Boolean);
		} else if (a === "--mult" && argv[i + 1]) {
			opts.mult = Math.max(1, Number.parseInt(argv[++i], 10) || 5);
		} else if (a === "--out" && argv[i + 1]) {
			opts.out = argv[++i];
		}
	}
	return opts;
}

function resolveBin(relFromTargetRelease, relFromTargetDebug) {
	const envTarget = process.env.C1_TARGET_DIR || process.env.CARGO_TARGET_DIR;
	const targetRoot = envTarget ? resolve(envTarget) : resolve(REPO_ROOT, "target");
	const r = resolve(targetRoot, "release", relFromTargetRelease);
	if (existsSync(r)) return r;
	const d = resolve(targetRoot, "debug", relFromTargetDebug ?? relFromTargetRelease);
	if (existsSync(d)) return d;
	throw new Error(
		`Missing binary ${r} (build with cargo build --release)`,
	);
}

function sleep(ms) {
	return new Promise((r) => setTimeout(r, ms));
}

function statsMs(samples) {
	if (!samples.length) return { count: 0, minMs: 0, p50Ms: 0, p95Ms: 0, p100Ms: 0 };
	const sorted = [...samples].sort((a, b) => a - b);
	const n = sorted.length;
	const at = (p) => sorted[Math.min(n - 1, Math.max(0, Math.ceil(n * p) - 1))];
	return {
		count: n,
		minMs: Number(sorted[0].toFixed(2)),
		p50Ms: Number(at(0.5).toFixed(2)),
		p95Ms: Number(at(0.95).toFixed(2)),
		p100Ms: Number(sorted[n - 1].toFixed(2)),
	};
}

function fmtStats(label, st) {
	return `[ui-perf] ${label}: n=${st.count} min=${st.minMs}ms p50=${st.p50Ms}ms p95=${st.p95Ms}ms p100=${st.p100Ms}ms`;
}

async function waitForSocket(socketPath, timeoutMs = 10_000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (existsSync(socketPath)) {
			try {
				await new Promise((res, rej) => {
					const s = createConnection(socketPath);
					s.once("connect", () => {
						s.destroy();
						res();
					});
					s.once("error", rej);
				});
				return;
			} catch {}
		}
		await sleep(30);
	}
	throw new Error(`Timed out waiting for socket ${socketPath}`);
}

function spawnReadyJson(bin, args, label) {
	return new Promise((resolvePromise, reject) => {
		const child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
		let out = "";
		let err = "";
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			reject(new Error(`Timed out starting ${label}: ${err}`));
		}, 20_000);
		child.stdout.on("data", (d) => {
			out += d.toString("utf8");
			const nl = out.indexOf("\n");
			if (nl !== -1) {
				clearTimeout(timer);
				try {
					resolvePromise({ child, ready: JSON.parse(out.slice(0, nl).trim()) });
				} catch (parseErr) {
					reject(new Error(`Invalid ready JSON from ${label}: ${out} (${parseErr})`));
				}
			}
		});
		child.stderr.on("data", (d) => {
			err += d.toString("utf8");
		});
		child.on("exit", (code) => {
			clearTimeout(timer);
			reject(new Error(`${label} exited early (${code}): ${err}`));
		});
	});
}

async function waitForView(session, testId, timeoutMs = 15_000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		try {
			const res = await session.tree(testId, { shallow: true });
			if (res?.nodes?.some((n) => n.props?.testId === testId && !n.inactive)) {
				return res;
			}
		} catch {}
		await session.clock("+200 real").catch(() => sleep(150));
	}
	throw new Error(`Timed out waiting for view testId="${testId}"`);
}

async function waitForTreeText(session, testId, predicate, timeoutMs = 10_000) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		try {
			const res = await session.tree(testId, { shallow: true });
			const node = res?.nodes?.find((n) => n.props?.testId === testId && !n.inactive);
			const text = node?.props?.text ?? node?.text ?? "";
			if (predicate(text, node)) return text;
		} catch {}
		await session.clock("+100 real").catch(() => sleep(80));
	}
	throw new Error(`Timed out waiting for text predicate on testId="${testId}"`);
}

async function runWebHostPerf({ coreInfo, seedMeta, tmpRoot }) {
	console.log(
		`\n=== Exact UI Heavy-Fixture Perf: host=web (${seedMeta.mult}x: ${seedMeta.chats} chats, ${seedMeta.rootMessages} active msgs, ${seedMeta.memories} memories) ===`,
	);
	const pwModUrl = pathToFileURL(
		resolve(EXACT_DIR, "node_modules/playwright-core/index.mjs"),
	).href;
	const { chromium } = await import(pwModUrl);
	let browser;
	try {
		browser = await chromium.launch({ headless: true });
	} catch (launchErr) {
		const fallbackBins = [
			process.env.CHROME_PATH,
			"/usr/bin/chromium",
			"/usr/bin/chromium-browser",
			"/usr/bin/google-chrome",
		].filter((p) => p && existsSync(p));
		if (!fallbackBins.length) throw launchErr;
		browser = await chromium.launch({ headless: true, executablePath: fallbackBins[0] });
	}
	try {
		const context = await browser.newContext({ viewport: { width: 1280, height: 840 } });
		const page = await context.newPage();
		const cdp = await context.newCDPSession(page);
		await cdp.send("Performance.enable");
		const pageErrors = [];
		page.on("pageerror", (e) => pageErrors.push(String(e)));

		const tOpen = performance.now();
		await page.goto(coreInfo.webOrigin, { waitUntil: "domcontentloaded" });
		await page.locator('[data-testid="pair-token-input"]').waitFor({ timeout: 15_000 });
		await page.locator('[data-testid="pair-token-input"]').fill(coreInfo.pairToken);
		await page.locator('[data-testid="pair-submit-btn"]').click();

		await page.locator('[data-testid="transcript"]').waitFor({ timeout: 20_000 });
		await page.waitForFunction(
			() => {
				const t = document.querySelector('[data-testid="project-title"]')?.textContent ?? "";
				const msgs = document.querySelectorAll('[data-testid^="message-"]').length;
				return t.includes("Scale 5x") && msgs > 0;
			},
			null,
			{ timeout: 20_000 },
		);
		const coldRenderMs = Number((performance.now() - tOpen).toFixed(2));
		console.log(`[ui-perf] web.cold_render: ${coldRenderMs}ms`);

		// Inspect DOM node counts & layout boxes right after heavy mount.
		const domStats = await page.evaluate(() => {
			const totalNodes = document.querySelectorAll("*").length;
			const mountedChatRows = document.querySelectorAll('[data-testid^="chat-"]').length;
			const mountedMsgRows = document.querySelectorAll('[data-testid^="message-"]').length;
			const boxOf = (sel) => {
				const el = document.querySelector(sel);
				if (!el) return null;
				const r = el.getBoundingClientRect();
				return {
					x: Math.round(r.x),
					y: Math.round(r.y),
					w: Math.round(r.width),
					h: Math.round(r.height),
					scrollH: el.scrollHeight,
					clientH: el.clientHeight,
				};
			};
			return {
				totalNodes,
				mountedChatRows,
				mountedMsgRows,
				chatListBox: boxOf('[data-testid="chat-list"]'),
				transcriptBox: boxOf('[data-testid="transcript"]'),
				composerBox: boxOf('[data-testid="composer"]'),
				viewportH: window.innerHeight,
			};
		});
		console.log(
			`[ui-perf] web.dom: total_nodes=${domStats.totalNodes} mounted_chat_rows=${domStats.mountedChatRows} (of ${seedMeta.chats}) mounted_msg_rows=${domStats.mountedMsgRows} (of ${seedMeta.rootMessages})`,
		);
		console.log(
			`[ui-perf] web.boxes: chat-list=${JSON.stringify(domStats.chatListBox)} transcript=${JSON.stringify(domStats.transcriptBox)} composer=${JSON.stringify(domStats.composerBox)}`,
		);

		// Install rAF frame-delta recorder in page and drive real wheel scrolling on transcript!
		await page.evaluate(() => {
			window.__c1Frames = [];
			window.__c1Rec = true;
			let last = performance.now();
			const step = (now) => {
				window.__c1Frames.push(now - last);
				last = now;
				if (window.__c1Rec) requestAnimationFrame(step);
			};
			requestAnimationFrame(step);
		});

		const trBox = domStats.transcriptBox;
		if (trBox && trBox.w > 0 && trBox.h > 0) {
			await page.mouse.move(trBox.x + trBox.w / 2, trBox.y + trBox.h / 2);
			for (let i = 0; i < 20; i++) {
				await page.mouse.wheel(0, i < 12 ? -900 : 900);
				await sleep(32);
			}
		}
		await sleep(200);
		const scrollFrames = await page.evaluate(() => {
			window.__c1Rec = false;
			return window.__c1Frames.slice(1);
		});
		const scrollFrameStats = statsMs(scrollFrames);
		const lateScrollFrames = scrollFrames.filter((ms) => ms > 16.7).length;
		const veryLateScrollFrames = scrollFrames.filter((ms) => ms > 50.0).length;
		console.log(
			`${fmtStats("web.scroll_raf_frame", scrollFrameStats)} late(>16.7ms)=${lateScrollFrames}/${scrollFrames.length} jank(>50ms)=${veryLateScrollFrames}`,
		);

		// Assert virtualization & viewport containment on Web (catches non-virtualized chat-list regressions!).
		if (domStats.mountedChatRows >= 80) {
			throw new Error(
				`Web chat-list is NOT virtualized: mounted ${domStats.mountedChatRows} rows (of ${seedMeta.chats})`,
			);
		}
		if (domStats.mountedMsgRows >= 120) {
			throw new Error(
				`Web transcript is NOT virtualized: mounted ${domStats.mountedMsgRows} rows (of ${seedMeta.rootMessages})`,
			);
		}
		if (domStats.chatListBox && domStats.chatListBox.h > domStats.viewportH) {
			throw new Error(
				`Web chat-list overflows viewport (${domStats.chatListBox.h}px > ${domStats.viewportH}px)`,
			);
		}

		// Measure chat switching latency across the top visible chats (and verify scroll-to-bottom reaches root chat).
		const newest = seedMeta.newestChatIds ?? [];
		const switchSeq = [newest[0], newest[1], newest[2], newest[0], newest[1], newest[2]].filter(
			Boolean,
		);
		const switchSamples = [];
		for (const cid of switchSeq) {
			const loc = page.locator(`[data-testid="chat-${cid}"]`);
			await loc.waitFor({ timeout: 5_000 });
			const t0 = performance.now();
			await loc.click();
			await page.waitForFunction(
				(targetCid) => {
					const el = document.querySelector(`[data-testid="chat-${targetCid}"]`);
					return el && getComputedStyle(el).backgroundColor !== "rgba(0, 0, 0, 0)";
				},
				cid,
				{ timeout: 10_000 },
			);
			await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => r())));
			switchSamples.push(performance.now() - t0);
		}
		const switchStats = statsMs(switchSamples);
		console.log(fmtStats("web.chat_switch", switchStats));
		if (switchSamples.length < 4) {
			throw new Error(`Expected >= 4 web chat switches, got ${switchSamples.length}`);
		}
		if (scrollFrameStats.p100Ms > 50.0) {
			throw new Error(`Web scroll rAF p100 (${scrollFrameStats.p100Ms}ms) exceeded 50ms budget`);
		}

		// Measure opening Project OS drawer (2,500 FTS5 memories + 1,000 timeline events).
		let projectOsOpenMs = null;
		const osBtn = page.locator('[data-testid="project-os-btn"]');
		if ((await osBtn.count()) > 0) {
			const t0 = performance.now();
			await osBtn.click();
			await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r()))));
			projectOsOpenMs = Number((performance.now() - t0).toFixed(2));
			console.log(`[ui-perf] web.project_os_open: ${projectOsOpenMs}ms`);
		}

		// Capture CDP JSHeapUsedSize & Layout/RecalcStyle metrics.
		const cdpMetrics = await cdp.send("Performance.getMetrics");
		const metricMap = Object.fromEntries(cdpMetrics.metrics.map((m) => [m.name, m.value]));
		const jsHeapMb = Number(((metricMap.JSHeapUsedSize ?? 0) / (1024 * 1024)).toFixed(2));
		console.log(
			`[ui-perf] web.cdp: jsHeap=${jsHeapMb}MiB domNodes=${metricMap.Nodes ?? "?"} layoutDuration=${((metricMap.LayoutDuration ?? 0) * 1000).toFixed(1)}ms recalcStyle=${((metricMap.RecalcStyleDuration ?? 0) * 1000).toFixed(1)}ms pageErrors=${pageErrors.length}`,
		);
		if (pageErrors.length) {
			throw new Error(`Web page errors during 5x UI perf: ${pageErrors.join("; ")}`);
		}

		const shotPath = join(tmpRoot, "ui-perf-web.png");
		await page.screenshot({ path: shotPath }).catch(() => {});

		return {
			host: "web",
			coldRenderMs,
			mountedNodes: domStats.totalNodes,
			mountedChatRows: domStats.mountedChatRows,
			mountedMsgRows: domStats.mountedMsgRows,
			scrollRafFrames: scrollFrameStats,
			lateScrollFrames,
			veryLateScrollFrames,
			chatSwitch: switchStats,
			projectOsOpenMs,
			jsHeapMb,
			chatListBox: domStats.chatListBox,
			transcriptBox: domStats.transcriptBox,
			composerBox: domStats.composerBox,
			pageErrors,
		};
	} finally {
		await browser.close().catch(() => {});
	}
}

async function runHostPerf({ host, exactMod, checkMod, coreInfo, seedMeta, tmpRoot }) {
	if (host === "web") {
		return runWebHostPerf({ coreInfo, seedMeta, tmpRoot });
	}
	console.log(`\n=== Exact UI Heavy-Fixture Perf: host=${host} (${seedMeta.mult}x: ${seedMeta.chats} chats, ${seedMeta.rootMessages} active msgs, ${seedMeta.memories} memories) ===`);

	const openOpts = {
		host,
		app: CLIENT_DIR,
		size: "1280x840",
		storage: `ui-perf-${host}-${Date.now().toString(36)}`,
		scale: 1,
	};
	if (host === "web") {
		openOpts.url = coreInfo.webOrigin;
		openOpts.webDist = WEB_DIST;
	} else if (host === "macos" || host === "linux") {
		openOpts.env = {
			C1_CORE_SOCKET: coreInfo.coreSock,
			C1_EXECD_SOCKET: coreInfo.execdSock,
			C1_RUN_DIR: coreInfo.runDir,
			C1_DATA_DIR: coreInfo.dataDir,
			C1_CONFIG_DIR: coreInfo.configDir,
			C1_OWNER_ID: coreInfo.ownerId,
			C1_KEYCHAIN_SERVICE: `com.c1.uiperf.${Date.now().toString(36)}`,
			C1_NO_AUTOSTART: "1",
		};
	}

	const tOpen = performance.now();
	const session = await exactMod.open(openOpts);
	try {
		await session.clock("data").catch(() => {});

		if (host === "web") {
			// Pair Web Client against Core's web gateway token.
			await waitForView(session, "pair-token-input", 15_000);
			await session.type("pair-token-input", coreInfo.pairToken);
			await session.tap("pair-submit-btn");
		}

		// Wait for heavy 5x workspace to load and render transcript + sidebar.
		await waitForView(session, "transcript", 20_000);
		await waitForTreeText(
			session,
			"project-title",
			(t) => t.includes("Scale 5x"),
			20_000,
		);
		await session.clock("settle").catch(() => {});
		const coldRenderMs = Number((performance.now() - tOpen).toFixed(2));
		console.log(`[ui-perf] ${host}.cold_render: ${coldRenderMs}ms`);

		// Inspect tree counts (confirm virtualization vs non-virtualized chat list!).
		const fullTree = await session.tree();
		const mountedNodes = fullTree?.nodes?.length ?? 0;
		const mountedChatRows = (fullTree?.nodes ?? []).filter((n) =>
			String(n.props?.testId ?? "").startsWith("chat-"),
		).length;
		const mountedMsgRows = (fullTree?.nodes ?? []).filter((n) =>
			String(n.props?.testId ?? "").startsWith("message-"),
		).length;
		console.log(
			`[ui-perf] ${host}.dom_tree: total_nodes=${mountedNodes} mounted_chat_rows=${mountedChatRows} (of ${seedMeta.chats}) mounted_msg_rows=${mountedMsgRows} (of ${seedMeta.rootMessages})`,
		);

		// Assert virtualization on macOS (both chat-list and transcript must stay virtualized).
		if (mountedChatRows >= 80) {
			throw new Error(
				`${host} chat-list is NOT virtualized: mounted ${mountedChatRows} rows (of ${seedMeta.chats})`,
			);
		}
		if (mountedMsgRows >= 120) {
			throw new Error(
				`${host} transcript is NOT virtualized: mounted ${mountedMsgRows} rows (of ${seedMeta.rootMessages})`,
			);
		}

		// 1. Capture Exact perf sites right after heavy mount.
		const mountPerf = await session.perf().catch((e) => ({ error: e.message }));

		// 2. Transcript virtualized scroll jumps across the 10,160-message root chat.
		const sampleMsgNode = (fullTree?.nodes ?? []).find((n) =>
			String(n.props?.testId ?? "").startsWith("message-"),
		);
		const sampleMsgTestId = sampleMsgNode?.props?.testId ?? "";
		const scrollSamples = [];
		const sampleKeys = [
			"m-10",
			`m-${Math.floor(seedMeta.rootMessages * 0.25)}`,
			`m-${Math.floor(seedMeta.rootMessages * 0.5)}`,
			`m-${Math.floor(seedMeta.rootMessages * 0.75)}`,
			`m-${seedMeta.rootMessages - 2}`,
			"m-20",
			`m-${Math.floor(seedMeta.rootMessages * 0.6)}`,
			`m-${seedMeta.rootMessages - 1}`,
		];
		for (const key of sampleKeys) {
			const t0 = performance.now();
			try {
				await session.tap("transcript", { into: key });
				await session.clock("settle").catch(() => {});
				scrollSamples.push(performance.now() - t0);
			} catch {}
		}
		const scrollStats = statsMs(scrollSamples);
		console.log(
			`${fmtStats(`${host}.transcript_scroll_jump`, scrollStats)} (sample_testid=${sampleMsgTestId})`,
		);

		// 3. Chat switching across top visible chats in virtualized chat-list.
		const newest = seedMeta.newestChatIds ?? [];
		const switchSequence = [newest[0], newest[1], newest[2], newest[0], newest[1], newest[2]].filter(
			Boolean,
		);
		const chatSwitchSamples = [];
		for (const cid of switchSequence) {
			const t0 = performance.now();
			await session.tap(`chat-${cid}`);
			await session.clock("settle").catch(() => {});
			chatSwitchSamples.push(performance.now() - t0);
		}
		const switchStats = statsMs(chatSwitchSamples);
		console.log(fmtStats(`${host}.chat_switch`, switchStats));
		if (chatSwitchSamples.length < 4) {
			throw new Error(`Expected >= 4 ${host} chat switches, got ${chatSwitchSamples.length}`);
		}

		// 4. Open Project OS drawer (2,500 FTS5 memories + 1,000 timeline events).
		let projectOsOpenMs = null;
		const tOs = performance.now();
		await session.tap("project-os-btn");
		await session.clock("settle").catch(() => {});
		projectOsOpenMs = Number((performance.now() - tOs).toFixed(2));
		console.log(`[ui-perf] ${host}.project_os_open: ${projectOsOpenMs}ms`);

		// 5. Capture Exact live CADisplayLink frame stats + compact summary.
		const liveFrames = await session
			.perf(null, { live: 800, late: 16.7 })
			.catch((e) => ({ error: e.message }));
		const frameWindow = liveFrames?.window ?? null;
		const firstRec = liveFrames?.live?.observation?.records?.[0] ?? null;
		const compactLive = {
			samples: frameWindow?.samples ?? 0,
			periodMs: liveFrames?.period?.ms ?? null,
			p50Ms: frameWindow?.p50 ?? null,
			p95Ms: frameWindow?.p95 ?? null,
			p99Ms: frameWindow?.p99 ?? null,
			p100Ms: frameWindow?.max ?? null,
			dropped: frameWindow?.dropped ?? null,
			missed: liveFrames?.lifetime?.missed ?? null,
			overruns: liveFrames?.lifetime?.overruns ?? null,
			firstApplyMs: firstRec?.apply ?? null,
			firstBatches: firstRec?.batches ?? null,
		};
		console.log(`[ui-perf] ${host}.live_frames(800ms): ${JSON.stringify(compactLive)}`);

		const chatListLayout = await session.layout("chat-list").catch(() => null);
		const transcriptLayout = await session.layout("transcript").catch(() => null);
		if (chatListLayout?.node?.box || transcriptLayout?.node?.box) {
			console.log(
				`[ui-perf] ${host}.boxes: chat-list=${JSON.stringify(chatListLayout?.node?.box ?? null)} transcript=${JSON.stringify(transcriptLayout?.node?.box ?? null)}`,
			);
		}

		if (compactLive.p100Ms != null && compactLive.p100Ms > 16.7) {
			throw new Error(`${host} steady-state frame p100 (${compactLive.p100Ms}ms) exceeded 16.7ms`);
		}
		if ((compactLive.dropped ?? 0) > 0) {
			throw new Error(`${host} dropped ${compactLive.dropped} frames during 800ms live window`);
		}

		const shotPath = join(tmpRoot, `ui-perf-${host}.png`);
		await session.screenshot(shotPath).catch(() => {});

		return {
			host,
			coldRenderMs,
			mountedNodes,
			mountedChatRows,
			mountedMsgRows,
			transcriptScroll: scrollStats,
			chatSwitch: switchStats,
			projectOsOpenMs,
			liveFrames: compactLive,
			mountSitesCount: mountPerf?.sites?.length ?? null,
			chatListBox: chatListLayout?.node?.box ?? null,
			transcriptBox: transcriptLayout?.node?.box ?? null,
		};
	} finally {
		await session.close().catch(() => {});
	}
}

async function main() {
	const opts = parseArgs(process.argv.slice(2));
	if (!existsSync(EXACT_DIR)) {
		throw new Error(`Exact checkout not found at ${EXACT_DIR} (set EXACT_DIR)`);
	}
	const seederBin = resolveBin("examples/seed_scale_fixture");
	const execdBin = resolveBin("c1-execd");
	const coreBin = resolveBin("c1-cored");

	const shortId = Date.now().toString(36).slice(-6);
	const tmpRoot = `/tmp/c1-uiperf-${shortId}`;
	rmSync(tmpRoot, { recursive: true, force: true });
	const runDir = join(tmpRoot, "run");
	const configDir = join(tmpRoot, "cfg");
	const dataDir = join(tmpRoot, "data");
	const execdState = join(tmpRoot, "execd-state");
	const workspaceDir = join(tmpRoot, "ws");
	for (const d of [runDir, configDir, dataDir, execdState, workspaceDir]) {
		mkdirSync(d, { recursive: true });
	}

	const projectId = "scale-5x";
	const ownerId = "ui-perf-core";
	console.log(`[ui-perf] Seeding ${opts.mult}x heavy fixture into ${dataDir}...`);
	const seedRaw = execFileSync(
		seederBin,
		[
			"--data-dir",
			dataDir,
			"--project-id",
			projectId,
			"--owner-id",
			ownerId,
			"--mult",
			String(opts.mult),
		],
		{ encoding: "utf8", timeout: 60_000 },
	).trim();
	const seedMeta = JSON.parse(seedRaw);
	console.log(
		`[ui-perf] Seeded in ${seedMeta.seedMs}ms: chats=${seedMeta.chats}, totalMsgs=${seedMeta.totalMessages}, rootMsgs=${seedMeta.rootMessages}, memories=${seedMeta.memories}, db=${(seedMeta.dbBytes / (1024 * 1024)).toFixed(2)}MiB`,
	);

	const { publicKey, privateKey } = generateKeyPairSync("ed25519");
	const seedHex = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32).toString("hex");
	const pubkeyHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
	const execdSock = join(runDir, "execd.sock");
	const coreSock = join(runDir, "core.sock");

	let execdChild = null;
	let coreChild = null;
	try {
		const startedExecd = await spawnReadyJson(
			execdBin,
			[
				"--socket",
				execdSock,
				"--state-dir",
				execdState,
				"--workspace",
				workspaceDir,
				"--executor-id",
				"ui-perf-exec",
				"--core-pubkey",
				pubkeyHex,
			],
			"c1-execd",
		);
		execdChild = startedExecd.child;
		await waitForSocket(execdSock);

		const coreArgs = [
			"--socket",
			coreSock,
			"--config-dir",
			configDir,
			"--data-dir",
			dataDir,
			"--owner-id",
			ownerId,
			"--project-id",
			projectId,
			"--project-name",
			"Scale 5x Project",
			"--workspace",
			workspaceDir,
			"--execd-socket",
			execdSock,
			"--core-seed",
			seedHex,
			"--faux",
		];
		if (opts.hosts.includes("web")) {
			if (!existsSync(WEB_DIST)) {
				throw new Error(`Missing client/dist at ${WEB_DIST}; build web Exact client first`);
			}
			coreArgs.push("--web-listen", "127.0.0.1:0", "--web-dist", WEB_DIST);
		}
		const startedCore = await spawnReadyJson(coreBin, coreArgs, "c1-cored");
		coreChild = startedCore.child;
		await waitForSocket(coreSock);

		const pairToken = startedCore.ready.webPairTokenPath
			? readFileSync(startedCore.ready.webPairTokenPath, "utf8").trim()
			: "";

		const exactMod = await import(pathToFileURL(join(EXACT_DIR, "scripts", "agent-session.mjs")).href);
		const checkMod = await import(pathToFileURL(join(EXACT_DIR, "scripts", "agent-check.mjs")).href);

		const coreInfo = {
			coreSock,
			execdSock,
			runDir,
			dataDir,
			configDir,
			ownerId,
			webOrigin: startedCore.ready.webOrigin,
			pairToken,
		};

		const results = [];
		for (const host of opts.hosts) {
			const res = await runHostPerf({
				host,
				exactMod,
				checkMod,
				coreInfo,
				seedMeta,
				tmpRoot,
			});
			results.push(res);
		}

		const report = {
			timestamp: new Date().toISOString(),
			fixture: seedMeta,
			results,
		};
		if (opts.out) {
			writeFileSync(opts.out, `${JSON.stringify(report, null, 2)}\n`);
			console.log(`\n[ui-perf] Wrote JSON report to ${opts.out}`);
		}
	} finally {
		if (coreChild) coreChild.kill("SIGKILL");
		if (execdChild) execdChild.kill("SIGKILL");
		rmSync(tmpRoot, { recursive: true, force: true });
	}
}

main().catch((err) => {
	console.error("[ui-perf] FAILED:", err);
	process.exit(1);
});
