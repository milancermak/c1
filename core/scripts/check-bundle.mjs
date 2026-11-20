import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const outDir = resolve(rootDir, "dist");
mkdirSync(outDir, { recursive: true });

// Allowed Chord utility subpaths — strictly the 7 pure utility modules used by pi-durable SQLite mode.
const ALLOWED_CHORD_PREFIXES = [
	"node_modules/@earendil-works/chord/dist/context/",
	"node_modules/@earendil-works/chord/dist/delta/",
	"node_modules/@earendil-works/chord/dist/json.js",
	"node_modules/@earendil-works/chord/dist/watch.js",
	"node_modules/@earendil-works/chord/dist/output.js",
	"node_modules/@earendil-works/chord/dist/sqlite/",
];

const FORBIDDEN_PATTERNS = [
	"node_modules/@earendil-works/pi-durable/dist/storage/store/",
	"node_modules/@earendil-works/chord/dist/node/http/",
	"node_modules/@earendil-works/chord/dist/node/workers/",
	"node_modules/@earendil-works/chord/dist/node/plugins/",
	"node_modules/@earendil-works/chord/dist/app/",
	"node_modules/@earendil-works/chord/dist/surfaces/",
	"node_modules/@earendil-works/chord/dist/web/",
	"node_modules/@earendil-works/chord/dist/react/",
	"node_modules/@earendil-works/chord/dist/tui/",
	"node_modules/@earendil-works/chord/dist/sync/",
	"node_modules/@earendil-works/chord/dist/index.js",
];

const result = await build({
	entryPoints: {
		index: resolve(rootDir, "src/index.ts"),
		"codemode-worker": resolve(rootDir, "src/codemode-worker.ts"),
	},
	outdir: outDir,
	bundle: true,
	platform: "node",
	format: "esm",
	target: "node26",
	metafile: true,
	// Keep quickjs-wasi external so loadQuickJSWasm() resolves its on-disk .wasm cleanly;
	// keep node:* built-ins external.
	external: ["node:*", "@earendil-works/quickjs-wasi", "quickjs-wasi"],
	banner: {
		js: 'import { createRequire as __c1CreateRequire } from "node:module"; const require = __c1CreateRequire(import.meta.url);',
	},
});

const inputs = Object.keys(result.metafile.inputs);
const chordInputs = inputs.filter((p) => p.includes("@earendil-works/chord/"));
const violations = [];

for (const input of inputs) {
	for (const forbidden of FORBIDDEN_PATTERNS) {
		if (input.includes(forbidden)) {
			violations.push(`FORBIDDEN module in bundle: ${input}`);
		}
	}
	if (input.includes("@earendil-works/chord/")) {
		const ok = ALLOWED_CHORD_PREFIXES.some((prefix) => input.includes(prefix));
		if (!ok) {
			violations.push(`UNEXPECTED @earendil-works/chord module in bundle: ${input}`);
		}
	}
}

const chordBytes = chordInputs.reduce((sum, p) => sum + (result.metafile.inputs[p]?.bytes ?? 0), 0);
const totalOutputs = Object.entries(result.metafile.outputs).map(([file, info]) => ({
	file,
	kb: Number((info.bytes / 1024).toFixed(1)),
}));

console.log(
	JSON.stringify(
		{
			bundleCheck: violations.length === 0 ? "PASS" : "FAIL",
			chordFilesIncluded: chordInputs.length,
			chordBytesIncluded: chordBytes,
			chordFiles: chordInputs.sort(),
			outputs: totalOutputs,
			violations,
		},
		null,
		2,
	),
);

if (violations.length > 0) {
	process.exit(1);
}
