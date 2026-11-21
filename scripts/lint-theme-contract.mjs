#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CLIENT_DIR = resolve(REPO_ROOT, "client");

// Reject raw colors in Contract UI files; every color must come from app.forma semantic tokens.
const RAW_COLOR_PATTERNS = [
	{ name: "hex literal", re: /#[0-9a-fA-F]{3,8}\b/g },
	{ name: "light-dark()", re: /\blight-dark\s*\(/g },
	{ name: "rgb()/rgba()", re: /\brgba?\s*\(/g },
	{ name: "hsl()/hsla()", re: /\bhsla?\s*\(/g },
	{ name: "oklch()/oklab()/lab()", re: /\b(?:oklch|oklab|lab)\s*\(/g },
];

// Explicit allowlist comment for genuinely fixed non-theme artwork (e.g. photo frame/media letterbox).
const FIXED_ALLOW_MARKER = "theme-lint-allow-fixed";

function walkContracts(dir, out = []) {
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		if (entry.name.startsWith(".") || entry.name === "target" || entry.name === "dist") {
			continue;
		}
		const full = resolve(dir, entry.name);
		if (entry.isDirectory()) {
			walkContracts(full, out);
		} else if (entry.name.endsWith(".contract") && !entry.name.endsWith(".test.contract")) {
			out.push(full);
		}
	}
	return out;
}

function checkGeneratedThemes() {
	const res = spawnSync(process.execPath, [resolve(REPO_ROOT, "scripts/themes.mjs"), "--check"], {
		encoding: "utf8",
	});
	if (res.status !== 0) {
		console.error(res.stdout || res.stderr || "scripts/themes.mjs --check failed");
		process.exit(1);
	}
	if (res.stdout.trim()) console.log(res.stdout.trim());
}

function checkRawColors() {
	const files = walkContracts(CLIENT_DIR);
	const violations = [];

	for (const file of files) {
		const rel = relative(REPO_ROOT, file);
		const lines = readFileSync(file, "utf8").split("\n");
		for (let idx = 0; idx < lines.length; idx++) {
			const line = lines[idx];
			const trimmed = line.trim();
			if (trimmed.startsWith("//") || line.includes(FIXED_ALLOW_MARKER)) {
				continue;
			}
			const code = line.replace(/\/\/.*$/, "");
			for (const pat of RAW_COLOR_PATTERNS) {
				pat.re.lastIndex = 0;
				const match = pat.re.exec(code);
				if (match) {
					violations.push(`${rel}:${idx + 1}: forbidden raw ${pat.name} (${match[0]}) — use a semantic token from client/app.forma`);
				}
			}
		}
	}

	if (violations.length > 0) {
		console.error("Theme contract lint failed:\n" + violations.map((v) => `  ${v}`).join("\n"));
		process.exit(1);
	}
	console.log(`OK: ${files.length} Contract file(s) scanned — 0 raw color literals.`);
}

function resolveExactPath() {
	const candidates = [
		process.env.EXACT_DIR,
		resolve(
			homedir(),
			".gemini/antigravity/brain/937a3b01-0ed4-454a-b347-df4e6e95d8c5/scratch/exact",
		),
	].filter(Boolean);
	for (const dir of candidates) {
		if (existsSync(resolve(dir, "scripts/exact.mjs"))) {
			return dir;
		}
	}
	return null;
}

function resolveBunBin() {
	const pinned = resolve(homedir(), ".bun-1.4.2/bin/bun");
	if (existsSync(pinned)) return pinned;
	return "bun";
}

function checkFormaCompiler() {
	const exactDir = resolveExactPath();
	if (!exactDir) {
		console.log("INFO: EXACT_DIR not found; skipping `exact forma check`.");
		return;
	}
	const bunBin = resolveBunBin();
	const res = spawnSync(bunBin, [resolve(exactDir, "scripts/exact.mjs"), "forma", "check", resolve(CLIENT_DIR, "app.forma")], {
		encoding: "utf8",
	});
	if (res.status !== 0) {
		console.error("Exact forma check failed:\n" + (res.stdout || "") + (res.stderr || ""));
		process.exit(1);
	}
	if (res.stdout.trim()) console.log(res.stdout.trim());
}

checkGeneratedThemes();
checkRawColors();
checkFormaCompiler();
