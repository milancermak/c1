import {
	type AuthContext,
	type CredentialStore,
	createModels,
	fauxAssistantMessage,
	fauxProvider,
	fauxToolCall,
	InMemoryCredentialStore,
	type Message,
	type Models,
} from "@earendil-works/pi-ai";
import { anthropicProvider } from "@earendil-works/pi-ai/providers/anthropic";
import { deepseekProvider } from "@earendil-works/pi-ai/providers/deepseek";
import { githubCopilotProvider } from "@earendil-works/pi-ai/providers/github-copilot";
import { googleProvider } from "@earendil-works/pi-ai/providers/google";
import { openaiProvider } from "@earendil-works/pi-ai/providers/openai";
import { openaiCodexProvider } from "@earendil-works/pi-ai/providers/openai-codex";
import { openrouterProvider } from "@earendil-works/pi-ai/providers/openrouter";
import { zaiProvider } from "@earendil-works/pi-ai/providers/zai";
import type { JsonObject } from "@earendil-works/pi-durable";
import { isCompactionPromptText } from "./compaction-prompts.js";
import type { ModelSelection } from "./proto/types.js";

/**
 * C1 strictly forbids silent fallback to ambient environment variables or other
 * tools' credential files (`docs/SECURITY.md`). All live provider auth resolves
 * exclusively from C1's host-local `KeychainCredentialStore`.
 */
const STRICT_HOST_LOCAL_AUTH_CONTEXT: AuthContext = {
	env: async () => undefined,
	fileExists: async () => false,
};

export function stripC1TurnTailTags(text: string): string {
	return text
		.replace(/\n*<c1-module-active\b[^>]*>[\s\S]*?<\/c1-module-active>/gi, "")
		.replace(/\n*<c1-module-inactive\b[^>]*\/>/gi, "")
		.replace(/\n*<c1-integrations-hint\b[^>]*>[\s\S]*?<\/c1-integrations-hint>/gi, "")
		.trim();
}

export function extractMessageText(message: Message): string {
	if (typeof message.content === "string") return message.content;
	if (!Array.isArray(message.content)) return "";
	const parts: string[] = [];
	for (const block of message.content) {
		if (block.type === "text") parts.push(block.text);
		else if (block.type === "toolCall") parts.push(`[toolCall:${block.name}]`);
	}
	return parts.join("\n");
}

export interface BuiltModels {
	readonly models: Models;
	readonly credentials: CredentialStore;
	readonly defaultModel: ModelSelection;
	readonly mode: "live" | "faux";
}

export function buildC1Models(options: {
	readonly mode: "live" | "faux";
	readonly credentials?: CredentialStore;
	readonly fauxCommand?: string;
}): BuiltModels {
	const credentials = options.credentials ?? new InMemoryCredentialStore();

	if (options.mode === "faux") {
		const fauxCommand = options.fauxCommand ?? "echo hello";
		const faux = fauxProvider({
			provider: "c1-faux",
			models: [{ id: "faux-1", name: "C1 Faux 1" }],
			tokensPerSecond: 100_000,
		});
		const factory = (transcript: { readonly messages: readonly Message[] }) => {
			let lastMsg: Message | undefined;
			for (let i = transcript.messages.length - 1; i >= 0; i--) {
				const candidate = transcript.messages[i];
				if (candidate !== undefined && candidate.role !== "system") {
					lastMsg = candidate;
					break;
				}
			}
			if (lastMsg?.role === "toolResult") {
				const text = extractMessageText(lastMsg);
				return fauxAssistantMessage(`FINAL_SUMMARY:${text}`);
			}
			const turnIndex = transcript.messages.length;
			const rawUserText = lastMsg ? extractMessageText(lastMsg) : "";
			if (isCompactionPromptText(rawUserText)) {
				const modeTag = rawUserText.replaceAll("\r\n", "\n").trimStart().startsWith("<conversation>\n")
					? "school_a"
					: "school_b";
				const hasPriorCheckpoint = transcript.messages.some(
					(m) => m.role === "user" && extractMessageText(m).includes("<c1-sssm-checkpoint"),
				);
				return fauxAssistantMessage(
					[
						`- High-risk detail: preserve active file edits and operator constraints across compaction (${modeTag}).`,
						"",
						"## Goal & Current Phase",
						`- Active objective compacted cleanly via ${modeTag}${hasPriorCheckpoint ? " (folded prior checkpoint forward)" : ""}.`,
						"",
						"## Operator Decisions, Preferences & Constraints",
						"- Preserve operator rules and scope limits recorded in conversation history.",
						"",
						"## Architectural Decisions & Confirmed Facts",
						`- Verified ${transcript.messages.length} prefix messages in active context window.`,
						"",
						"## Progress",
						"- Done: Completed prior turns summarized into this checkpoint.",
						"- In Progress: Continuing active work after compaction.",
						"- Pending: Execute next operator instruction without re-reading preserved anchors.",
						"",
						"## Ruled-Out Hypotheses & Traps (Do Not Repeat)",
						"- (none)",
						"",
						"## Open Questions & Blockers",
						"- (none)",
					].join("\n"),
				);
			}
			const userText = stripC1TurnTailTags(rawUserText);
			if (userText.startsWith("Independent read-only verifier reported concerns:")) {
				return fauxAssistantMessage("Addressed independent verifier concerns with verified evidence.");
			}
			if (userText.startsWith("PLAIN_REPLY:")) {
				return fauxAssistantMessage(userText.slice("PLAIN_REPLY:".length).trim() || "OK");
			}
			if (userText.startsWith("CALL_TOOL:")) {
				const rest = userText.slice("CALL_TOOL:".length).trim();
				const spaceIdx = rest.indexOf(" ");
				const toolName = spaceIdx === -1 ? rest : rest.slice(0, spaceIdx);
				const rawArgs = spaceIdx === -1 ? "{}" : rest.slice(spaceIdx + 1).trim();
				let parsedArgs: JsonObject = {};
				try {
					parsedArgs = JSON.parse(rawArgs) as JsonObject;
				} catch {
					parsedArgs = {};
				}
				return fauxAssistantMessage([fauxToolCall(toolName, parsedArgs, { id: `call-tool-${turnIndex}` })], {
					stopReason: "toolUse",
				});
			}
			if (userText.startsWith("CODEMODE_SCRIPT:")) {
				const script = userText.slice("CODEMODE_SCRIPT:".length).trim();
				return fauxAssistantMessage(
					[fauxToolCall("codemode", { code: script }, { id: `call-cm-script-${turnIndex}` })],
					{
						stopReason: "toolUse",
					},
				);
			}
			if (userText.startsWith("DIRECT_EXEC:")) {
				const cmd = userText.slice("DIRECT_EXEC:".length).trim() || fauxCommand;
				return fauxAssistantMessage([fauxToolCall("exec_job", { command: cmd }, { id: `call-direct-${turnIndex}` })], {
					stopReason: "toolUse",
				});
			}
			const cmd = userText.startsWith("CODEMODE_EXEC:") ? userText.slice("CODEMODE_EXEC:".length).trim() : fauxCommand;
			const script = [
				`const res = await tools.exec_job({ command: ${JSON.stringify(cmd)} });`,
				`text("CM_STATUS=" + res.status + ";EXIT=" + res.exitCode + ";OUT=" + res.output.trim());`,
			].join("\n");
			return fauxAssistantMessage([fauxToolCall("codemode", { code: script }, { id: `call-cm-${turnIndex}` })], {
				stopReason: "toolUse",
			});
		};
		faux.setResponses(Array.from({ length: 128 }, () => factory));

		const models = createModels({ credentials });
		models.setProvider(faux.provider);
		return {
			models,
			credentials,
			defaultModel: { provider: "c1-faux", modelId: "faux-1" },
			mode: "faux",
		};
	}

	const models = createModels({ credentials, authContext: STRICT_HOST_LOCAL_AUTH_CONTEXT });
	models.setProvider(anthropicProvider());
	models.setProvider(openaiCodexProvider());
	models.setProvider(openaiProvider());
	models.setProvider(googleProvider());
	models.setProvider(deepseekProvider());
	models.setProvider(zaiProvider());
	models.setProvider(openrouterProvider());
	models.setProvider(githubCopilotProvider());

	const firstAnthropic = models.getModels("anthropic")[0];
	const firstAny = firstAnthropic ?? models.getModels()[0];
	const defaultModel: ModelSelection = firstAny
		? { provider: firstAny.provider, modelId: firstAny.id }
		: { provider: "anthropic", modelId: "claude-sonnet-4-5" };

	return {
		models,
		credentials,
		defaultModel,
		mode: "live",
	};
}
