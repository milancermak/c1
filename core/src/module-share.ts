import { isSafeModuleId, isSafeToolName, type StoredModuleSpec } from "./malleability.js";
import type { ModuleImportPreview, ProjectModuleHookSpec, ProjectModuleToolSpec } from "./proto/types.js";

const MAX_BUNDLE_BYTES = 16 * 1024;
const SECRET_LIKE_PATTERN =
	/(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN\s+[A-Z ]*PRIVATE KEY)/i;

export interface PortableModuleBundle {
	readonly format: "c1.module/1";
	readonly moduleId: string;
	readonly name: string;
	readonly promptSection?: string;
	readonly tools: readonly ProjectModuleToolSpec[];
	readonly hooks: readonly ProjectModuleHookSpec[];
}

export function exportModuleBundle(spec: StoredModuleSpec): {
	readonly bundleJson: string;
	readonly deepLink: string;
} {
	const bundle: PortableModuleBundle = {
		format: "c1.module/1",
		moduleId: spec.moduleId,
		name: spec.name,
		...(spec.promptSection !== null && spec.promptSection.trim().length > 0
			? { promptSection: spec.promptSection.trim() }
			: {}),
		tools: spec.tools.map((t) => ({
			name: t.name,
			description: t.description,
			kind: t.kind,
			...(t.commandTemplate === null ? {} : { commandTemplate: t.commandTemplate }),
			...(t.memoryKind === null ? {} : { memoryKind: t.memoryKind }),
			...(t.eventKind === null ? {} : { eventKind: t.eventKind }),
		})),
		hooks: spec.hooks.map((h) => ({
			trigger: h.trigger,
			action: h.action,
			...(h.eventKind === null ? {} : { eventKind: h.eventKind }),
			...(h.continueOnConcerns ? { continueOnConcerns: true } : {}),
		})),
	};

	const bundleJson = JSON.stringify(bundle, null, 2);
	if (SECRET_LIKE_PATTERN.test(bundleJson)) {
		throw new Error("Refusing to export module bundle containing secret-like material");
	}
	if (Buffer.byteLength(bundleJson, "utf8") > MAX_BUNDLE_BYTES) {
		throw new Error(`Module bundle exceeds ${MAX_BUNDLE_BYTES} byte portability limit`);
	}
	const compact = JSON.stringify(bundle);
	const encoded = Buffer.from(compact, "utf8").toString("base64url");
	return {
		bundleJson,
		deepLink: `c1://module/install?bundle=${encoded}`,
	};
}

function summarizeCapabilities(bundle: PortableModuleBundle): readonly string[] {
	const caps: string[] = [];
	if (bundle.promptSection && bundle.promptSection.trim().length > 0) {
		caps.push("Adds project prompt guidance section");
	}
	for (const tool of bundle.tools) {
		if (tool.kind === "exec_template") {
			caps.push(
				`Tool \`${tool.name}\`: Executor command template (approval-gated) — ${tool.commandTemplate ?? "default"}`,
			);
		} else if (tool.kind === "memory_query") {
			caps.push(`Tool \`${tool.name}\`: Read-only project FTS5 memory query`);
		} else {
			caps.push(`Tool \`${tool.name}\`: Appends project timeline events (approval-gated)`);
		}
	}
	for (const h of bundle.hooks) {
		if (h.trigger === "afterRun") {
			caps.push(`Hook \`afterRun\`: Records timeline event (${h.eventKind ?? "run_completed"})`);
		} else {
			caps.push(`Hook \`onYield\`: Runs independent read-only verifier`);
		}
	}
	if (caps.length === 0) {
		caps.push("Declarative module with no active tools or hooks");
	}
	return caps;
}

/**
 * Parses and validates either a raw `c1.module/1` JSON bundle or a
 * `c1://module/install?bundle=<base64url>` deep link. Strictly read-only:
 * grants zero permissions and executes zero commands.
 */
export function parseModuleBundleOrLink(rawInput: string): {
	readonly bundle: PortableModuleBundle;
	readonly preview: ModuleImportPreview;
} {
	const trimmed = rawInput.trim();
	if (trimmed.length === 0) {
		throw new Error("Module bundle JSON or c1:// deep link is required");
	}
	if (Buffer.byteLength(trimmed, "utf8") > MAX_BUNDLE_BYTES * 2) {
		throw new Error("Module bundle input exceeds size limit");
	}

	let jsonText = trimmed;
	if (trimmed.startsWith("c1://")) {
		let parsedUrl: URL;
		try {
			parsedUrl = new URL(trimmed);
		} catch {
			throw new Error("Malformed c1:// deep link");
		}
		const target = `${parsedUrl.hostname}${parsedUrl.pathname}`;
		if (target !== "module/install") {
			throw new Error(`Unsupported c1:// deep link route: ${target}`);
		}
		const encoded = parsedUrl.searchParams.get("bundle");
		if (!encoded || encoded.length === 0) {
			throw new Error("c1://module/install link is missing required bundle parameter");
		}
		try {
			jsonText = Buffer.from(encoded, "base64url").toString("utf8");
		} catch {
			throw new Error("Invalid base64url payload in c1:// deep link");
		}
	}

	if (Buffer.byteLength(jsonText, "utf8") > MAX_BUNDLE_BYTES) {
		throw new Error(`Decoded module bundle exceeds ${MAX_BUNDLE_BYTES} byte limit`);
	}
	if (SECRET_LIKE_PATTERN.test(jsonText)) {
		throw new Error("Refusing module bundle containing secret-like credentials");
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(jsonText);
	} catch {
		throw new Error("Module bundle is not valid JSON");
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		throw new Error("Module bundle must be a JSON object");
	}
	const obj = parsed as Record<string, unknown>;
	if (obj.format !== "c1.module/1") {
		throw new Error(`Unsupported module bundle format: ${String(obj.format)}`);
	}
	const moduleId = typeof obj.moduleId === "string" ? obj.moduleId.trim().toLowerCase() : "";
	const name = typeof obj.name === "string" ? obj.name.trim() : "";
	if (!isSafeModuleId(moduleId)) {
		throw new Error(`Invalid moduleId in bundle: ${moduleId}`);
	}
	if (name.length === 0 || name.length > 80) {
		throw new Error("Module name must be between 1 and 80 characters");
	}
	const promptSection =
		typeof obj.promptSection === "string" && obj.promptSection.trim().length > 0
			? obj.promptSection.trim().slice(0, 4000)
			: undefined;

	const rawTools = Array.isArray(obj.tools) ? obj.tools : [];
	if (rawTools.length > 8) {
		throw new Error("Module bundle may declare at most 8 tools");
	}
	const tools: ProjectModuleToolSpec[] = [];
	for (const rawTool of rawTools) {
		if (typeof rawTool !== "object" || rawTool === null || Array.isArray(rawTool)) {
			throw new Error("Invalid tool entry in module bundle");
		}
		const t = rawTool as Record<string, unknown>;
		const tName = typeof t.name === "string" ? t.name.trim() : "";
		if (!isSafeToolName(tName)) {
			throw new Error(`Invalid tool name in module bundle: ${tName}`);
		}
		const kind = t.kind;
		if (kind !== "exec_template" && kind !== "memory_query" && kind !== "timeline_append") {
			throw new Error(`Unsupported tool kind in module bundle: ${String(kind)}`);
		}
		const desc = typeof t.description === "string" && t.description.trim().length > 0 ? t.description.trim() : tName;
		const commandTemplate =
			typeof t.commandTemplate === "string" && t.commandTemplate.trim().length > 0
				? t.commandTemplate.trim()
				: undefined;
		const memoryKind =
			t.memoryKind === "fact" || t.memoryKind === "decision" || t.memoryKind === "glossary" || t.memoryKind === "note"
				? t.memoryKind
				: undefined;
		const eventKind = typeof t.eventKind === "string" && t.eventKind.trim().length > 0 ? t.eventKind.trim() : undefined;
		tools.push({
			name: tName,
			description: desc,
			kind,
			...(commandTemplate === undefined ? {} : { commandTemplate }),
			...(memoryKind === undefined ? {} : { memoryKind }),
			...(eventKind === undefined ? {} : { eventKind }),
		});
	}

	const rawHooks = Array.isArray(obj.hooks) ? obj.hooks : [];
	if (rawHooks.length > 4) {
		throw new Error("Module bundle may declare at most 4 hooks");
	}
	const hooks: ProjectModuleHookSpec[] = [];
	for (const rawHook of rawHooks) {
		if (typeof rawHook !== "object" || rawHook === null || Array.isArray(rawHook)) {
			throw new Error("Invalid hook entry in module bundle");
		}
		const h = rawHook as Record<string, unknown>;
		const trigger = h.trigger;
		const action = h.action;
		if (
			!(trigger === "afterRun" && action === "record_timeline") &&
			!(trigger === "onYield" && action === "verify_answer")
		) {
			throw new Error(`Unsupported hook combination: ${String(trigger)}/${String(action)}`);
		}
		const eventKind = typeof h.eventKind === "string" && h.eventKind.trim().length > 0 ? h.eventKind.trim() : undefined;
		hooks.push({
			trigger,
			action,
			...(eventKind === undefined ? {} : { eventKind }),
			...(h.continueOnConcerns === true ? { continueOnConcerns: true } : {}),
		});
	}

	const normalized: PortableModuleBundle = {
		format: "c1.module/1",
		moduleId,
		name,
		...(promptSection === undefined ? {} : { promptSection }),
		tools,
		hooks,
	};
	const bundleJson = JSON.stringify(normalized, null, 2);
	const deepLink = `c1://module/install?bundle=${Buffer.from(JSON.stringify(normalized), "utf8").toString("base64url")}`;
	const capabilities = summarizeCapabilities(normalized);

	return {
		bundle: normalized,
		preview: {
			moduleId,
			name,
			...(promptSection === undefined ? {} : { promptSection }),
			toolCount: tools.length,
			hookCount: hooks.length,
			capabilities,
			bundleJson,
			deepLink,
		},
	};
}
