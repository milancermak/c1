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
const nmBase = process.env.PI_UPSTREAM_DIR ?? join(rootDir, "scratch/pi-upstream/node_modules/@earendil-works");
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
		if (
			rel === "cloudflare.js" ||
			rel === "portable.js" ||
			rel === "types.js" ||
			rel === "runtime/remote.js" ||
			rel === "runtime/worker.js"
		) {
			return { status: "dropped", note: "Cloudflare Worker / Node worker_threads JS-only shim" };
		}
		const codemodeMap = {
			"index.js": "crates/pi-codemode/src/lib.rs",
			"declarations.js": "crates/pi-codemode/src/declarations.rs",
			"identifier.js": "crates/pi-codemode/src/identifier.rs",
			"source.js": "crates/pi-codemode/src/source.rs",
			"wasm.js": "crates/pi-codemode/src/qjs.rs",
			"runtime/execution.js": "crates/pi-codemode/src/execution.rs",
			"runtime/host.js": "crates/pi-codemode/src/sandbox.rs",
			"runtime/inline.js": "crates/pi-codemode/src/sandbox.rs",
			"runtime/prelude-source.js": "crates/pi-codemode/assets/prelude.js",
			"runtime/protocol.js": "crates/pi-codemode/src/protocol.rs",
			"runtime/vm.js": "crates/pi-codemode/src/vm.rs",
		};
		return {
			status: "phase4",
			target: codemodeMap[rel] ?? `crates/pi-codemode/src/${rel.replace(/\.js$/, ".rs").replaceAll("-", "_")}`,
		};
	}

	if (pkg === "pi-ai") {
		const activeProviders = new Set([
			"anthropic",
			"baseten",
			"cerebras",
			"cloudflare-ai-gateway",
			"deepseek",
			"fireworks",
			"github-copilot",
			"google",
			"google-vertex",
			"groq",
			"huggingface",
			"kimi-coding",
			"meta",
			"minimax",
			"mistral",
			"moonshotai",
			"nvidia",
			"openai",
			"openai-codex",
			"opencode",
			"opencode-go",
			"openrouter",
			"together",
			"typesafe",
			"vercel-ai-gateway",
			"xai",
			"zai",
		]);
		if (
			rel === "cli.js" ||
			rel === "compat.js" ||
			rel.startsWith("compat/") ||
			rel === "legacy-api-aliases.js" ||
			rel.endsWith(".lazy.js") ||
			rel.startsWith("api/cloudflare") ||
			rel === "api/pi-messages.js" ||
			rel === "api/llama-cpp-classify.js" ||
			rel === "bun-oauth.js" ||
			rel === "lazy-oauth.js" ||
			rel === "lazy-bedrock-provider.js" ||
			rel === "bedrock-provider.js" ||
			rel === "env-api-keys.js" ||
			rel === "utils/node-http-proxy.js" ||
			rel === "utils/oauth-page.js"
		) {
			return { status: "dropped", note: "Legacy/CLI/Cloudflare-binding/ambient-env/unused wire adapter" };
		}
		if (rel.startsWith("providers/data/")) {
			const name = rel.slice("providers/data/".length).replace(/\.json$/, "");
			if (activeProviders.has(name)) {
				return { status: "phase2", target: `crates/pi-ai/data/${name}.json` };
			}
			return { status: "dropped", note: "Inactive niche provider omitted via crates/pi-ai/catalog-filter.toml" };
		}
		if (rel.startsWith("providers/")) {
			if (rel === "providers/faux.js") {
				return { status: "phase2", target: "crates/pi-ai/src/faux.rs" };
			}
			if (
				rel === "providers/model-schema.js" ||
				rel === "providers/compat-schema.js" ||
				rel === "providers/schema-builders.js"
			) {
				return { status: "phase2", target: "crates/pi-ai/src/types.rs" };
			}
			const base = rel.slice("providers/".length).replace(/(\.models)?\.js$/, "");
			if (base === "all" || activeProviders.has(base)) {
				return { status: "phase2", target: "crates/pi-ai/src/catalog.rs" };
			}
			return { status: "dropped", note: "Inactive niche provider omitted via crates/pi-ai/catalog-filter.toml" };
		}
		if (rel.startsWith("auth/oauth/")) {
			const oauthMap = {
				"auth/oauth/pkce.js": "crates/pi-ai/src/auth/oauth/pkce.rs",
				"auth/oauth/anthropic.js": "crates/pi-ai/src/auth/oauth/anthropic.rs",
				"auth/oauth/openai-codex.js": "crates/pi-ai/src/auth/oauth/openai_codex.rs",
				"auth/oauth/openai-chatgpt.js": "crates/pi-ai/src/auth/oauth/openai_codex.rs",
				"auth/oauth/github-copilot.js": "crates/pi-ai/src/auth/oauth/github_copilot.rs",
				"auth/oauth/google-gemini-cli.js": "crates/pi-ai/src/auth/oauth/google.rs",
				"auth/oauth/google-antigravity.js": "crates/pi-ai/src/auth/oauth/google.rs",
				"auth/oauth/device-code.js": "crates/pi-ai/src/auth/oauth/mod.rs",
				"auth/oauth/trusted-url.js": "crates/pi-ai/src/auth/oauth/mod.rs",
				"auth/oauth/index.js": "crates/pi-ai/src/auth/oauth/mod.rs",
				"auth/oauth/meta.js": "crates/pi-ai/src/auth/oauth/mod.rs",
			};
			if (oauthMap[rel]) {
				return { status: "phase2", target: oauthMap[rel] };
			}
			return { status: "dropped", note: "Unused vendor OAuth flow or local callback HTTP server" };
		}
		if (rel.startsWith("api/")) {
			if (
				rel.startsWith("api/azure-openai") ||
				rel === "api/bedrock-converse-stream.js" ||
				rel === "api/lazy.js"
			) {
				return { status: "dropped", note: "Inactive vendor SDK / lazy loader omitted in Rust wire layer" };
			}
			const apiMap = {
				"api/github-copilot-headers.js": "crates/pi-ai/src/api/copilot_headers.rs",
				"api/transform-messages.js": "crates/pi-ai/src/utils/transcript.rs",
				"api/typesafe-system-one.js": "crates/pi-ai/src/api/openai_decisions.rs",
			};
			return {
				status: "phase3",
				target: apiMap[rel] ?? `crates/pi-ai/src/${rel.replace(/\.js$/, ".rs").replaceAll("-", "_")}`,
			};
		}
		if (rel === "stream.js" || rel === "images.js" || rel === "images-api-registry.js" || rel === "image-models.js") {
			const phase3Top = {
				"stream.js": "crates/pi-ai/src/stream.rs",
				"images.js": "crates/pi-ai/src/images.rs",
				"images-api-registry.js": "crates/pi-ai/src/images.rs",
				"image-models.js": "crates/pi-ai/src/catalog.rs",
			};
			return { status: "phase3", target: phase3Top[rel] };
		}
		const aiMap = {
			"index.js": "crates/pi-ai/src/lib.rs",
			"types.js": "crates/pi-ai/src/types.rs",
			"cache-warming.js": "crates/pi-ai/src/cache_rules.rs",
			"model-catalog.js": "crates/pi-ai/src/catalog.rs",
			"models.generated.js": "crates/pi-ai/src/catalog.rs",
			"models.js": "crates/pi-ai/src/models.rs",
			"models-store.js": "crates/pi-ai/src/models_store.rs",
			"oauth.js": "crates/pi-ai/src/auth/oauth/mod.rs",
			"session-resources.js": "crates/pi-ai/src/models.rs",
			"telemetry.js": "crates/pi-ai/src/telemetry.rs",
			"auth/context.js": "crates/pi-ai/src/auth/resolve.rs",
			"auth/helpers.js": "crates/pi-ai/src/auth/resolve.rs",
			"auth/resolve.js": "crates/pi-ai/src/auth/resolve.rs",
			"auth/credential-store.js": "crates/pi-ai/src/auth/credential_store.rs",
			"auth/types.js": "crates/pi-ai/src/auth/types.rs",
			"utils/abort.js": "crates/pi-ai/src/api/shared.rs",
			"utils/abort-signals.js": "crates/pi-ai/src/api/shared.rs",
			"utils/diagnostics.js": "crates/pi-ai/src/types.rs",
			"utils/event-stream.js": "crates/pi-ai/src/event_stream.rs",
			"utils/hash.js": "crates/pi-ai/src/api/shared.rs",
			"utils/headers.js": "crates/pi-ai/src/api/shared.rs",
			"utils/model-operations.js": "crates/pi-ai/src/models.rs",
			"utils/openrouter-cost.js": "crates/pi-ai/src/api/openai_completions.rs",
			"utils/provider-env.js": "crates/pi-ai/src/auth/resolve.rs",
			"utils/provider-retry.js": "crates/pi-ai/src/utils/retry.rs",
			"utils/sleep.js": "crates/pi-ai/src/utils/retry.rs",
			"utils/string-enum.js": "crates/pi-ai/src/types.rs",
			"utils/uuid.js": "crates/pi-ai/src/utils/identity.rs",
			"utils/version.js": "crates/pi-ai/src/utils/identity.rs",
		};
		if (aiMap[rel]) {
			return { status: "phase2", target: aiMap[rel] };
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
			rel === "storage/sqlite/cloudflare.js" ||
			rel.startsWith("storage/jsonl/") ||
			rel.startsWith("testing/env-") ||
			rel === "testing/storage-benchmark.js"
		) {
			return { status: "dropped", note: "Replaced by c1-execd Rust ACI tools or unused non-SQLite/Cloudflare storage backend" };
		}
		if (rel.startsWith("testing/")) {
			return { status: "phase5", target: "crates/pi-durable/tests/storage_conformance.rs" };
		}
		const phase5Map = {
			"documents.js": "crates/pi-durable/src/documents.rs",
			"entries.js": "crates/pi-durable/src/entries.rs",
			"errors.js": "crates/pi-durable/src/errors.rs",
			"ids.js": "crates/pi-durable/src/ids.rs",
			"search.js": "crates/pi-durable/src/search.rs",
			"signals.js": "crates/pi-durable/src/signals.rs",
			"tasks.js": "crates/pi-durable/src/tasks.rs",
			"timers.js": "crates/pi-durable/src/timers.rs",
			"truncate.js": "crates/pi-durable/src/truncate.rs",
			"types.js": "crates/pi-durable/src/types.rs",
			"storage/sqlite/index.js": "crates/pi-durable/src/storage/sqlite/mod.rs",
			"storage/sqlite/database.js": "crates/pi-durable/src/storage/sqlite/storage.rs",
			"storage/sqlite/node.js": "crates/pi-durable/src/storage/sqlite/storage.rs",
		};
		if (phase5Map[rel]) {
			return { status: "phase5", target: phase5Map[rel] };
		}
		if (rel.startsWith("storage/") || rel.startsWith("session/")) {
			return { status: "phase5", target: `crates/pi-durable/src/${rel.replace(/\.js$/, ".rs").replaceAll("-", "_")}` };
		}
		const phase6Map = {
			"index.js": "crates/pi-durable/src/lib.rs",
			"codemode/index.js": "crates/pi-durable/src/codemode/mod.rs",
			"tool-search/index.js": "crates/pi-durable/src/tool_search/mod.rs",
		};
		if (phase6Map[rel]) {
			return { status: "phase6", target: phase6Map[rel] };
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

function assertTargetsExist(records) {
	const missing = records.filter((r) => r.target && !existsSync(join(rootDir, r.target)));
	if (missing.length > 0) {
		for (const m of missing) {
			console.error(`Missing mapped Rust target: ${m.package}/${m.upstream} -> ${m.target}`);
		}
		process.exit(1);
	}
}

const mode = process.argv[2] ?? "--check";

if (mode === "--check" && !existsSync(nmBase)) {
	if (!existsSync(mapPath)) {
		console.error("Missing crates/pi-UPSTREAM_MAP.toml; run with --write first.");
		process.exit(1);
	}
	const raw = readFileSync(mapPath, "utf8");
	const targets = [...raw.matchAll(/^target = "([^"]+)"$/gm)].map((m) => ({
		package: "mapped",
		upstream: "mapped",
		target: m[1],
	}));
	assertTargetsExist(targets);
	console.log(`UPSTREAM_MAP target check PASS (${targets.length} mapped Rust targets exist on disk).`);
	process.exit(0);
}

const current = buildRecords();

if (mode === "--write") {
	assertTargetsExist(current);
	writeFileSync(mapPath, serializeToml(current), "utf8");
	console.log(`Wrote ${current.length} tracked entries to crates/pi-UPSTREAM_MAP.toml (all targets verified).`);
	process.exit(0);
}

if (!existsSync(mapPath)) {
	console.error("Missing crates/pi-UPSTREAM_MAP.toml; run with --write first.");
	process.exit(1);
}

assertTargetsExist(current);
const expectedToml = serializeToml(current);
const actualToml = readFileSync(mapPath, "utf8");
if (expectedToml === actualToml) {
	console.log(`UPSTREAM_MAP check PASS (${current.length} tracked files match @earendil-works/*@1.6.0 and all Rust targets exist).`);
} else {
	console.log("Upstream drift detected relative to crates/pi-UPSTREAM_MAP.toml!");
	process.exit(1);
}
