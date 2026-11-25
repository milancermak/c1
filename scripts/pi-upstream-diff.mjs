#!/usr/bin/env node
/**
 * Tracks upstream @earendil-works/* package file SHA-256 digests against
 * crates/pi-UPSTREAM_MAP.toml so upgrading upstream pi versions highlights
 * only changed files and their exact Rust module targets.
 *
 * Usage:
 *   node scripts/pi-upstream-diff.mjs --write   # Generate / refresh crates/pi-UPSTREAM_MAP.toml
 *   node scripts/pi-upstream-diff.mjs --check   # Verify current node_modules against map
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const nmBase = join(rootDir, "core/node_modules/@earendil-works");
const mapPath = join(rootDir, "crates/pi-UPSTREAM_MAP.toml");

const PACKAGES = [
	"chord",
	"pi-telemetry",
	"pi-schema",
	"pi-codemode",
	"pi-ai",
	"pi-durable",
];

const ALLOWED_CHORD_FILES = new Map([
	["context/index.js", { target: "crates/pi-foundation/src/context.rs", phase: 1 }],
	["json.js", { target: "crates/pi-foundation/src/json.rs", phase: 1 }],
	["watch.js", { target: "crates/pi-foundation/src/watch.rs", phase: 1 }],
	["output.js", { target: "crates/pi-foundation/src/output.rs", phase: 1 }],
	["sqlite/index.js", { target: "crates/pi-foundation/src/sqlite.rs", phase: 1 }],
	["sqlite/migrations.js", { target: "crates/pi-foundation/src/sqlite.rs", phase: 1 }],
	["sqlite/schema.js", { target: "crates/pi-foundation/src/sqlite.rs", phase: 1 }],
	["sqlite/node.js", { target: "crates/pi-durable/src/storage/sqlite/mod.rs", phase: 5 }],
	["delta/index.js", { target: "crates/pi-foundation/src/delta/mod.rs", phase: 1 }],
	["delta/diff.js", { target: "crates/pi-foundation/src/delta/diff.rs", phase: 1 }],
	["delta/apply-immutable-trusted.js", { target: "crates/pi-foundation/src/delta/apply.rs", phase: 1 }],
	["delta/pending.js", { target: "crates/pi-foundation/src/delta/pending.rs", phase: 1 }],
]);

function classifyEntry(pkg, rel) {
	if (pkg === "chord") {
		if (rel === "delta/tracker.js") {
			return { status: "replaced", target: "crates/pi-durable/src/session/doc_guard.rs", note: "V8 Proxy overlay replaced by Rust DocGuard + diff_revisions" };
		}
		const allowed = ALLOWED_CHORD_FILES.get(rel);
		if (allowed) {
			return { status: allowed.phase === 1 ? "phase1" : `phase${allowed.phase}`, target: allowed.target };
		}
		return { status: "dropped", note: "Unused Chord runtime/UI/server module (Zero Chord Baggage invariant)" };
	}

	if (pkg === "pi-telemetry") {
		if (rel.startsWith("testing/")) {
			return { status: "phase1", target: "crates/pi-telemetry/tests/conformance.rs" };
		}
		const name = rel.replace(/\.js$/, "");
		const modName = name === "index" ? "lib.rs" : `${name}.rs`;
		return { status: "phase1", target: `crates/pi-telemetry/src/${modName}` };
	}

	if (pkg === "pi-schema") {
		if (rel.startsWith("formats/typebox/idna/")) {
			return { status: "dropped", note: "IDNA/Punycode table bloat omitted; lightweight format checks retained" };
		}
		if (rel === "compiler.js" || rel === "annotations.js" || rel === "typebox-static.js" || rel === "types.js") {
			return { status: "replaced", target: "crates/pi-schema/src/validator.rs", note: "Replaced JS closure JIT with direct AST/Value validator" };
		}
		if (rel.startsWith("formats/")) {
			return { status: "phase1", target: "crates/pi-schema/src/formats.rs" };
		}
		const map = {
			"index.js": "crates/pi-schema/src/lib.rs",
			"builders.js": "crates/pi-schema/src/builders.rs",
			"checks.js": "crates/pi-schema/src/checks.rs",
			"coerce.js": "crates/pi-schema/src/coerce.rs",
			"explain.js": "crates/pi-schema/src/explain.rs",
			"resolver.js": "crates/pi-schema/src/resolver.rs",
			"shared.js": "crates/pi-schema/src/lib.rs",
			"validator.js": "crates/pi-schema/src/validator.rs",
		};
		return { status: "phase1", target: map[rel] ?? `crates/pi-schema/src/${rel.replace(/\.js$/, ".rs")}` };
	}

	if (pkg === "pi-codemode") {
		if (rel === "cloudflare.js" || rel === "portable.js" || rel === "types.js") {
			return { status: "dropped", note: "Cloudflare Worker / JS-only shim" };
		}
		return { status: "phase4", target: `crates/pi-codemode/src/${rel.replace(/\.js$/, ".rs").replaceAll("-", "_")}` };
	}

	if (pkg === "pi-ai") {
		if (
			rel === "cli.js" ||
			rel === "compat.js" ||
			rel.startsWith("compat/") ||
			rel === "legacy-api-aliases.js" ||
			rel.endsWith(".lazy.js") ||
			rel.startsWith("api/cloudflare") ||
			rel === "api/pi-messages.js" ||
			rel === "api/llama-cpp-classify.js" ||
			rel === "api/mistral-conversations.js"
		) {
			return { status: "dropped", note: "Legacy/CLI/Cloudflare-binding/unused wire adapter" };
		}
		if (rel.startsWith("api/")) {
			return { status: "phase3", target: `crates/pi-ai/src/${rel.replace(/\.js$/, ".rs").replaceAll("-", "_")}` };
		}
		return { status: "phase2", target: `crates/pi-ai/src/${rel.replace(/\.(js|json)$/, ".rs").replaceAll("-", "_")}` };
	}

	if (pkg === "pi-durable") {
		if (
			rel.startsWith("tools/") ||
			rel.startsWith("env/") ||
			rel.startsWith("images/") ||
			rel.startsWith("storage/store/") ||
			rel === "storage/indexeddb.js" ||
			rel.startsWith("storage/jsonl/") ||
			rel.startsWith("testing/env-") ||
			rel === "testing/storage-benchmark.js"
		) {
			return { status: "dropped", note: "Replaced by c1-execd Rust ACI tools or unused non-SQLite storage backend" };
		}
		if (rel.startsWith("storage/") || rel.startsWith("session/") || rel.startsWith("testing/")) {
			return { status: "phase5", target: `crates/pi-durable/src/${rel.replace(/\.js$/, ".rs").replaceAll("-", "_")}` };
		}
		return { status: "phase6", target: `crates/pi-durable/src/${rel.replace(/\.js$/, ".rs").replaceAll("-", "_")}` };
	}

	return { status: "unknown" };
}

function sha256File(fullPath) {
	return createHash("sha256").update(readFileSync(fullPath)).digest("hex");
}

function walkDist(dir, rel = "", out = []) {
	for (const ent of readdirSync(dir, { withFileTypes: true })) {
		const r = rel ? `${rel}/${ent.name}` : ent.name;
		const full = join(dir, ent.name);
		if (ent.isDirectory()) {
			walkDist(full, r, out);
		} else if (ent.name.endsWith(".js") || ent.name.endsWith(".json")) {
			out.push([r, full]);
		}
	}
	return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

function buildRecords() {
	const records = [];
	for (const pkg of PACKAGES) {
		const pkgDir = join(nmBase, pkg);
		const pjson = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
		const distDir = join(pkgDir, "dist");
		for (const [rel, full] of walkDist(distDir)) {
			const c = classifyEntry(pkg, rel);
			// Skip tracking dropped Chord runtime files individually (300+ files) except delta/tracker.js;
			// check-bundle.mjs already forbids them.
			if (pkg === "chord" && c.status === "dropped") continue;
			records.push({
				package: `@earendil-works/${pkg}`,
				version: pjson.version,
				upstream: rel,
				sha256: sha256File(full),
				...c,
			});
		}
	}
	return records;
}

function serializeToml(records) {
	const lines = [
		"# Auto-generated by scripts/pi-upstream-diff.mjs — tracks upstream @earendil-works/* files",
		"# against their Rust equivalents in crates/pi-* so version bumps surface exact file diffs.",
		'upstream_release = "1.6.0"',
		"",
	];
	for (const r of records) {
		lines.push("[[files]]");
		lines.push(`package = ${JSON.stringify(r.package)}`);
		lines.push(`version = ${JSON.stringify(r.version)}`);
		lines.push(`upstream = ${JSON.stringify(r.upstream)}`);
		lines.push(`sha256 = ${JSON.stringify(r.sha256)}`);
		lines.push(`status = ${JSON.stringify(r.status)}`);
		if (r.target) lines.push(`target = ${JSON.stringify(r.target)}`);
		if (r.note) lines.push(`note = ${JSON.stringify(r.note)}`);
		lines.push("");
	}
	return lines.join("\n");
}

const mode = process.argv[2] ?? "--check";
const current = buildRecords();

if (mode === "--write") {
	writeFileSync(mapPath, serializeToml(current), "utf8");
	console.log(`Wrote ${current.length} tracked entries to crates/pi-UPSTREAM_MAP.toml`);
	process.exit(0);
}

if (!existsSync(mapPath)) {
	console.error("Missing crates/pi-UPSTREAM_MAP.toml; run with --write first.");
	process.exit(1);
}

const expectedToml = serializeToml(current);
const actualToml = readFileSync(mapPath, "utf8");
if (expectedToml === actualToml) {
	console.log(`UPSTREAM_MAP check PASS (${current.length} tracked files match @earendil-works/*@1.6.0).`);
} else {
	console.log("Upstream drift detected relative to crates/pi-UPSTREAM_MAP.toml!");
	process.exit(1);
}
