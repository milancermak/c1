import type {
	GlossaryCandidateView,
	MemoryNodeView,
	ModulePresetView,
	ProjectModuleHookSpec,
	ProjectModuleToolSpec,
} from "./proto/types.js";

export interface PresetModuleDefinition {
	readonly preset: ModulePresetView;
	readonly moduleId: string;
	readonly promptSection: string;
	readonly tools: readonly ProjectModuleToolSpec[];
	readonly hooks: readonly ProjectModuleHookSpec[];
}

export const C1_MODULE_PRESETS: readonly PresetModuleDefinition[] = [
	{
		preset: {
			presetId: "glossary-keeper",
			name: "Glossary Keeper",
			description: "Tracks domain terminology and invariants across chats and syncs GLOSSARY.md.",
			kind: "glossary",
		},
		moduleId: "glossary-keeper",
		promptSection: [
			"Glossary Keeper is active for this project.",
			"- Notice new, evolving, or disputed domain terminology and invariants during work.",
			"- Persist agreed glossary terms via `c1_memory_write` with kind `glossary` and invariants with kind `decision` tagged `invariant`.",
			"- Surface ambiguous or conflicting definitions for operator resolution rather than picking silently; never store secrets or private excerpts in GLOSSARY.md.",
		].join("\n"),
		tools: [
			{
				name: "glossary_inspect_workspace",
				description: "List GLOSSARY.md and docs/ files in the workspace (read-only check).",
				kind: "exec_template",
				commandTemplate: "ls -la GLOSSARY.md docs 2>/dev/null || echo 'No GLOSSARY.md yet'",
			},
		],
		hooks: [
			{
				trigger: "afterRun",
				action: "record_timeline",
				eventKind: "glossary",
			},
		],
	},
	{
		preset: {
			presetId: "security-auditor",
			name: "Security Auditor",
			description: "Runs read-only onYield security verification and workspace hygiene checks.",
			kind: "security",
		},
		moduleId: "security-auditor",
		promptSection: [
			"Security Auditor is active for this project.",
			"- Check for accidental plaintext secrets, unsafe shell/path handling, and unnecessary privileges.",
			"- Prefer OS Keychain/Secret Service storage, least-privilege scoping, and verifiable evidence before claiming safety.",
		].join("\n"),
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
	},
	{
		preset: {
			presetId: "release-tracker",
			name: "Release Tracker",
			description: "Records completed runs on the project timeline and inspects recent Git history.",
			kind: "release",
		},
		moduleId: "release-tracker",
		promptSection: [
			"Release Tracker is active for this project.",
			"- Summarize verified build, test, and deployment checkpoints clearly with exact commit/artifact evidence.",
		].join("\n"),
		tools: [
			{
				name: "release_git_log",
				description: "Read the 5 most recent commits in the workspace repository.",
				kind: "exec_template",
				commandTemplate: "git log -n 5 --oneline 2>/dev/null || echo 'Not a git repository'",
			},
		],
		hooks: [
			{
				trigger: "afterRun",
				action: "record_timeline",
				eventKind: "release",
			},
		],
	},
];

export function findModulePreset(presetId: string): PresetModuleDefinition | undefined {
	const normalized = presetId.trim().toLowerCase();
	return C1_MODULE_PRESETS.find((p) => p.preset.presetId === normalized);
}

const SECRET_LIKE_PATTERN =
	/(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN\s+[A-Z ]*PRIVATE KEY|password\s*[:=]\s*\S+|api[_-]?key\s*[:=]\s*\S+)/i;

function looksSensitive(text: string): boolean {
	return SECRET_LIKE_PATTERN.test(text);
}

function normalizeTermKey(term: string): string {
	return term.trim().toLowerCase().replaceAll(/\s+/g, " ");
}

/**
 * Parses existing `GLOSSARY.md` sections (`## Term` or `- **Term**: definition`)
 * into a lowercase-keyed map of `{ term, definition }`.
 */
export function parseGlossaryMarkdown(
	markdown: string,
): Map<string, { readonly term: string; readonly definition: string }> {
	const map = new Map<string, { readonly term: string; readonly definition: string }>();
	const lines = markdown.split(/\r?\n/);
	let currentHeading: string | null = null;
	let currentBody: string[] = [];

	const flushHeading = (): void => {
		if (currentHeading === null) return;
		const def = currentBody.join(" ").trim();
		if (
			def.length > 0 &&
			!currentHeading.toLowerCase().includes("domain invariants") &&
			currentHeading.toLowerCase() !== "terminology"
		) {
			map.set(normalizeTermKey(currentHeading), { term: currentHeading, definition: def });
		}
		currentHeading = null;
		currentBody = [];
	};

	for (const rawLine of lines) {
		const line = rawLine.trim();
		const headingMatch = /^#{2,3}\s+(.+)$/.exec(line);
		if (headingMatch?.[1]) {
			flushHeading();
			const title = headingMatch[1].trim();
			if (title.toLowerCase() !== "terminology" && title.toLowerCase() !== "domain invariants") {
				currentHeading = title;
			}
			continue;
		}
		const bulletMatch = /^[-*]\s+\*\*([^*]{2,64})\*\*\s*[:—-]\s*(.+)$/.exec(line);
		if (bulletMatch?.[1] && bulletMatch[2]) {
			flushHeading();
			const term = bulletMatch[1].trim();
			const def = bulletMatch[2].trim();
			if (term.length > 0 && def.length > 0) {
				map.set(normalizeTermKey(term), { term, definition: def });
			}
			continue;
		}
		if (currentHeading !== null && line.length > 0 && !line.startsWith(">") && !line.startsWith("<!--")) {
			currentBody.push(line);
		}
	}
	flushHeading();
	return map;
}

export function scanGlossaryCandidates(params: {
	readonly messages: readonly { readonly role: string; readonly text: string }[];
	readonly memoryNodes: readonly MemoryNodeView[];
	readonly existingMarkdown: string | null;
}): {
	readonly candidates: readonly GlossaryCandidateView[];
	readonly existingFileFound: boolean;
	readonly glossaryNodeCount: number;
} {
	const existingMap = params.existingMarkdown === null ? new Map() : parseGlossaryMarkdown(params.existingMarkdown);
	const byKey = new Map<string, GlossaryCandidateView>();

	let glossaryNodeCount = 0;
	for (const node of params.memoryNodes) {
		if (node.kind !== "glossary") continue;
		glossaryNodeCount += 1;
		const term = node.title.trim();
		const def = node.body.trim();
		if (!term || !def || looksSensitive(term) || looksSensitive(def)) continue;
		const key = normalizeTermKey(term);
		const fileEntry = existingMap.get(key);
		let status: "new" | "existing" | "disputed" = "new";
		if (fileEntry !== undefined) {
			status =
				fileEntry.definition.toLowerCase() === def.toLowerCase() ||
				fileEntry.definition.toLowerCase().includes(def.toLowerCase().slice(0, 40))
					? "existing"
					: "disputed";
		}
		byKey.set(key, {
			term,
			definition: def,
			source: `memory:${node.nodeId}`,
			status,
		});
	}

	// Scan recent transcript lines for explicit term definitions (`**Term**: meaning` or `Term — meaning` / `Glossary: Term = meaning`).
	const recent = params.messages.slice(-40);
	for (const msg of recent) {
		const lines = msg.text.split(/\r?\n/);
		for (const rawLine of lines) {
			const line = rawLine.trim();
			if (line.length < 8 || line.length > 360 || looksSensitive(line)) continue;
			const patterns = [
				/^(?:[-*]\s+)?\*\*([A-Za-z][A-Za-z0-9 _./-]{1,48})\*\*\s*[:—-]\s*(.{8,240})$/,
				/^Glossary\s*:\s*([A-Za-z][A-Za-z0-9 _./-]{1,48})\s*(?:=|:|-)\s*(.{8,240})$/i,
				/^Term\s*:\s*([A-Za-z][A-Za-z0-9 _./-]{1,48})\s*(?:=|:|-)\s*(.{8,240})$/i,
			];
			for (const rx of patterns) {
				const m = rx.exec(line);
				if (!m?.[1] || !m[2]) continue;
				const term = m[1].trim();
				const def = m[2].trim();
				const key = normalizeTermKey(term);
				const prev = byKey.get(key);
				const fileEntry = existingMap.get(key);
				if (prev !== undefined) {
					if (
						prev.definition.toLowerCase() !== def.toLowerCase() &&
						!prev.definition.toLowerCase().includes(def.toLowerCase().slice(0, 32))
					) {
						byKey.set(key, {
							...prev,
							status: "disputed",
						});
					}
					break;
				}
				let status: "new" | "existing" | "disputed" = "new";
				if (fileEntry !== undefined) {
					status = fileEntry.definition.toLowerCase() === def.toLowerCase() ? "existing" : "disputed";
				}
				byKey.set(key, {
					term,
					definition: def,
					source: `chat:${msg.role}`,
					status,
				});
				break;
			}
		}
	}

	// Include any file-only entries so operators can see what is already in GLOSSARY.md.
	for (const [key, entry] of existingMap.entries()) {
		if (!byKey.has(key) && !looksSensitive(entry.definition)) {
			byKey.set(key, {
				term: entry.term,
				definition: entry.definition,
				source: "file:GLOSSARY.md",
				status: "existing",
			});
		}
	}

	const rank = { disputed: 0, new: 1, existing: 2 } as const;
	const candidates = [...byKey.values()].sort(
		(a, b) => rank[a.status] - rank[b.status] || a.term.localeCompare(b.term),
	);
	return {
		candidates,
		existingFileFound: params.existingMarkdown !== null,
		glossaryNodeCount,
	};
}

export function renderGlossaryMarkdown(params: {
	readonly projectName: string;
	readonly memoryNodes: readonly MemoryNodeView[];
}): { readonly markdown: string; readonly termCount: number } {
	const glossaryNodes = params.memoryNodes
		.filter((n) => n.kind === "glossary" && !looksSensitive(n.title) && !looksSensitive(n.body))
		.sort((a, b) => a.title.localeCompare(b.title));

	const invariantNodes = params.memoryNodes
		.filter(
			(n) =>
				n.kind === "decision" &&
				!looksSensitive(n.title) &&
				!looksSensitive(n.body) &&
				(n.tags.some((t) => t.toLowerCase() === "invariant") || n.title.toLowerCase().startsWith("invariant")),
		)
		.sort((a, b) => a.title.localeCompare(b.title));

	const lines: string[] = [
		`# ${params.projectName} Glossary`,
		"",
		"<!-- Maintained by C1 Glossary Keeper from agreed project memory nodes. -->",
		"",
		"## Terminology",
		"",
	];

	if (glossaryNodes.length === 0) {
		lines.push("_No agreed glossary terms recorded yet._", "");
	} else {
		for (const node of glossaryNodes) {
			const cleanBody = node.body.trim().replaceAll(/\s+/g, " ");
			lines.push(`- **${node.title.trim()}**: ${cleanBody}`);
		}
		lines.push("");
	}

	if (invariantNodes.length > 0) {
		lines.push("## Domain Invariants", "");
		for (const inv of invariantNodes) {
			const cleanBody = inv.body.trim().replaceAll(/\s+/g, " ");
			lines.push(`- **${inv.title.trim()}**: ${cleanBody}`);
		}
		lines.push("");
	}

	return {
		markdown: `${lines.join("\n").trimEnd()}\n`,
		termCount: glossaryNodes.length + invariantNodes.length,
	};
}
