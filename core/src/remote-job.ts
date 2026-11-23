import type { Context } from "@earendil-works/chord/context";
import {
	defineExtension,
	defineTool,
	type Extension,
	type ToolExecutionApi,
	type ToolExecutionResult,
} from "@earendil-works/pi-durable";
import { arr, bool, nullable, num, obj, opt, str } from "@earendil-works/pi-schema";
import {
	type ExecClient,
	type ExecHelloOk,
	type ExecJobRecord,
	parseSandboxTier,
	type SandboxTier,
} from "./exec-client.js";
import { ApprovalsDoc, C1JobsDoc } from "./security.js";

const MAX_IN_DOC_OUTPUT_BYTES = 256 * 1024;
const CURSOR_COMMIT_INTERVAL_MS = 250;
const CURSOR_COMMIT_BYTES = 256 * 1024;
const MIN_JOB_TIMEOUT_MS = 1_000;
const MAX_JOB_TIMEOUT_MS = 3_600_000;

const execJobParams = obj({
	command: str({ description: "Shell command to execute on the detached c1-execd daemon." }),
	cwd: opt(str({ description: "Optional workspace-relative working directory." })),
	sandbox: opt(
		str({
			description:
				"OS sandbox tier: 'read_only', 'workspace_write' (default), 'workspace_write_net', or 'unsandboxed'.",
		}),
	),
	timeoutMs: opt(
		num({
			description: "Optional command timeout in milliseconds (default 300000, range 1000..=3600000).",
		}),
	),
	allowSecrets: opt(
		bool({
			description:
				"Allow reading/writing sensitive workspace secret files (.env*, *.pem, *.key, etc.). Always requires explicit Tier-3 approval (default false).",
		}),
	),
});

export const execJobOutputSchema = obj({
	jobId: str(),
	status: str(),
	exitCode: nullable(num()),
	output: str(),
	truncated: bool(),
	timedOut: bool(),
});

const fsReadParams = obj({
	path: str({ description: "Workspace-relative file path to read." }),
	offset: opt(num({ description: "1-indexed starting line number (default 1)." })),
	limit: opt(num({ description: "Maximum number of lines to read (default 200, max 1000)." })),
});

const fsReadOutputSchema = obj({
	path: str(),
	content: str(),
	totalLines: num(),
	startLine: num(),
	endLine: num(),
	truncated: bool(),
});

const fsEditParams = obj({
	path: str({ description: "Workspace-relative file path to edit." }),
	startLine: opt(num({ description: "1-indexed start line for hashline range edit (preferred)." })),
	startHash: opt(str({ description: "2-char hex hash of startLine from fs_read (<line>:<hash>|)." })),
	endLine: opt(num({ description: "1-indexed inclusive end line for hashline range edit (defaults to startLine)." })),
	endHash: opt(
		str({ description: "2-char hex hash of endLine from fs_read (defaults to startHash when single-line)." }),
	),
	oldText: opt(str({ description: "Fallback exact/fuzzy search text when not using startLine/startHash." })),
	newText: str({ description: "Replacement text for the targeted line range or oldText." }),
	replaceAll: opt(bool({ description: "Replace all occurrences when using oldText mode (default false)." })),
});

const fsEditOutputSchema = obj({
	path: str(),
	modeUsed: str(),
	replacements: num(),
	bytesWritten: num(),
	diffPreview: str(),
});

const fsWriteParams = obj({
	path: str({ description: "Workspace-relative file path to create or atomically overwrite." }),
	content: str({ description: "Full UTF-8 file contents to write atomically." }),
});

const fsWriteOutputSchema = obj({
	path: str(),
	bytesWritten: num(),
});

const fsListParams = obj({
	path: opt(str({ description: "Optional workspace-relative directory path (default '.')." })),
	maxDepth: opt(num({ description: "Maximum recursion depth (default 3, max 8)." })),
	includeHidden: opt(bool({ description: "Include dotfiles/hidden entries (default false)." })),
	limit: opt(num({ description: "Maximum entries to return (default 200, max 1000)." })),
});

const fsListOutputSchema = obj({
	path: str(),
	entries: arr(
		obj({
			path: str(),
			kind: str(),
			sizeBytes: num(),
		}),
	),
	truncated: bool(),
});

const fsSearchParams = obj({
	query: str({ description: "Text query to search across workspace files." }),
	path: opt(str({ description: "Optional workspace-relative subdirectory to scope the search." })),
	caseSensitive: opt(bool({ description: "Case-sensitive search (default false)." })),
	filePattern: opt(str({ description: "Optional filename filter (e.g. '*.rs', '*.ts')." })),
	limit: opt(num({ description: "Maximum matches to return (default 100, max 500)." })),
});

const fsSearchOutputSchema = obj({
	query: str(),
	matches: arr(
		obj({
			path: str(),
			line: num(),
			hash: str(),
			text: str(),
		}),
	),
	truncated: bool(),
});

export interface ExecExtensionDeps {
	readonly projectId: string;
	getExecClient(): ExecClient;
	getEpoch(): number;
	isCoreClosing(): boolean;
}

async function hasExplicitSensitiveApproval(
	api: ToolExecutionApi,
	context: Context,
	live: { readonly epoch: number; readonly hello: ExecHelloOk },
): Promise<boolean> {
	const approvals = await api.snapshot(ApprovalsDoc, api.conversationId, context);
	const entry = approvals?.items[api.callId];
	return (
		entry !== undefined &&
		entry.status === "approved" &&
		entry.grantSource === "explicit" &&
		entry.allowSensitive === true &&
		entry.epoch === live.epoch &&
		entry.executorId === live.hello.executor_id &&
		entry.executorGeneration === live.hello.generation &&
		entry.workspaceRoot === live.hello.workspace_root
	);
}

export async function runDetachedExecJob(
	deps: ExecExtensionDeps,
	params: {
		readonly command: string;
		readonly cwd?: string;
		readonly sandbox?: string;
		readonly timeoutMs?: number;
		readonly allowSecrets?: boolean;
		readonly idempotencyPrefix?: string;
		readonly trimOutput?: boolean;
	},
	api: ToolExecutionApi,
	context: Context,
): Promise<ToolExecutionResult> {
	const sandbox: SandboxTier | null = parseSandboxTier(params.sandbox);
	if (sandbox === null) {
		const message = `Invalid sandbox tier "${String(params.sandbox)}"; expected read_only, workspace_write, workspace_write_net, or unsandboxed`;
		return {
			isError: true,
			output: [{ type: "text", text: message }],
			diagnostics: [{ severity: "error", code: "invalid_sandbox_tier", message }],
		};
	}
	if (
		params.timeoutMs !== undefined &&
		(!Number.isInteger(params.timeoutMs) ||
			params.timeoutMs < MIN_JOB_TIMEOUT_MS ||
			params.timeoutMs > MAX_JOB_TIMEOUT_MS)
	) {
		const message = `Invalid timeoutMs ${String(params.timeoutMs)}; expected integer in ${MIN_JOB_TIMEOUT_MS}..=${MAX_JOB_TIMEOUT_MS}`;
		return {
			isError: true,
			output: [{ type: "text", text: message }],
			diagnostics: [{ severity: "error", code: "invalid_timeout_ms", message }],
		};
	}

	const execClient = deps.getExecClient();
	const rawKey = params.idempotencyPrefix
		? `${params.idempotencyPrefix}:${api.conversationId}:${api.callId}`
		: `${api.conversationId}:${api.callId}`;
	const idempotencyKey = await api.memo("c1.exec.idempotencyKey", rawKey, context);
	const epoch = deps.getEpoch();
	const hello = await execClient.hello();

	const existingJobs = await api.snapshot(C1JobsDoc, api.conversationId, context);
	let tracked = existingJobs?.items[api.callId];

	if (tracked === undefined) {
		const approvals = await api.snapshot(ApprovalsDoc, api.conversationId, context);
		const approvalEntry = approvals?.items[api.callId];
		const approvalDigest = approvalEntry?.scopeDigest ?? "";
		let allowSensitive = false;
		if (params.allowSecrets === true) {
			if (
				approvalEntry === undefined ||
				approvalEntry.status !== "approved" ||
				approvalEntry.grantSource !== "explicit" ||
				approvalEntry.allowSensitive !== true ||
				approvalEntry.epoch !== epoch ||
				approvalEntry.executorId !== hello.executor_id ||
				approvalEntry.executorGeneration !== hello.generation ||
				approvalEntry.workspaceRoot !== hello.workspace_root
			) {
				const message =
					"Refusing exec_job with allowSecrets=true without an explicit sensitive-access approval for this call";
				return {
					isError: true,
					output: [{ type: "text", text: message }],
					diagnostics: [{ severity: "error", code: "sensitive_approval_required", message }],
				};
			}
			allowSensitive = true;
		}
		const { job } = await execClient.jobStart({
			projectId: deps.projectId,
			epoch,
			idempotencyKey,
			command: params.command,
			...(params.cwd === undefined ? {} : { cwd: params.cwd }),
			sandbox,
			...(params.timeoutMs === undefined ? {} : { timeoutMs: params.timeoutMs }),
			allowSensitive,
			hello,
		});
		tracked = await api.commit(async (tx) => {
			const doc = await tx.doc(C1JobsDoc, api.conversationId);
			const record = {
				callId: api.callId,
				idempotencyKey,
				jobId: job.job_id,
				executorId: hello.executor_id,
				executorGeneration: hello.generation,
				startedAtEpoch: epoch,
				cursor: 0,
				state: "running" as const,
				exitCode: null,
				truncated: false,
				approvedScopeDigest: approvalDigest,
				accumulatedOutput: "",
			};
			doc.items[api.callId] = record;
			return record;
		}, context);
	} else if (tracked.executorGeneration !== hello.generation) {
		// Honest uncertainty: executor restarted with a new generation. Never silently replay.
		let statusRecord: ExecJobRecord | undefined;
		try {
			statusRecord = await execClient.jobStatus(tracked.jobId);
		} catch {
			statusRecord = undefined;
		}
		if (statusRecord === undefined || statusRecord.state.kind !== "exited") {
			await api.commit(async (tx) => {
				const doc = await tx.doc(C1JobsDoc, api.conversationId);
				const item = doc.items[api.callId];
				if (item !== undefined) {
					item.state = "lost_on_executor_restart";
				}
			}, context);
			return {
				isError: true,
				output: [
					{
						type: "text",
						text: `Job ${tracked.jobId} was running when executor ${tracked.executorId} restarted (prior generation ${tracked.executorGeneration}, current ${hello.generation}). Outcome is uncertain; command was NOT replayed.`,
					},
				],
				structuredOutput: {
					jobId: tracked.jobId,
					status: "lost_on_executor_restart",
					exitCode: null,
					output: tracked.accumulatedOutput,
					truncated: false,
					timedOut: false,
				},
				diagnostics: [
					{
						severity: "error",
						code: "lost_on_executor_restart",
						message: "Executor restarted while job was running; outcome is uncertain and was not silently replayed.",
					},
				],
			};
		}
	}

	let cursor = tracked.cursor;
	let accumulated = tracked.accumulatedOutput;
	let lastCommittedCursor = cursor;
	let lastCommitAtMs = 0;
	if (accumulated.length > 0) {
		api.output(accumulated);
	}

	let finalJob: ExecJobRecord | undefined;
	for (let attempt = 0; attempt < 20; attempt++) {
		try {
			finalJob = await execClient.jobAttach({
				jobId: tracked.jobId,
				epoch: deps.getEpoch(),
				cursor,
				...(context.abortSignal === undefined ? {} : { signal: context.abortSignal }),
				onChunk: async (offset, data) => {
					const chunkBytes = Buffer.byteLength(data, "utf8");
					const nextCursor = offset + chunkBytes;
					if (nextCursor <= cursor) return;
					cursor = nextCursor;
					api.output(data);
					if (accumulated.length < MAX_IN_DOC_OUTPUT_BYTES) {
						accumulated += data.slice(0, MAX_IN_DOC_OUTPUT_BYTES - accumulated.length);
					}
					const now = Date.now();
					// Commit immediately on the first chunk (`lastCommitAtMs === 0`) so live status reflects
					// active progress, then throttle intermediate SQLite fsyncs to at most once every 250ms
					// or 256 KiB while c1-execd retains the full byte log on disk.
					if (
						lastCommitAtMs === 0 ||
						now - lastCommitAtMs >= CURSOR_COMMIT_INTERVAL_MS ||
						cursor - lastCommittedCursor >= CURSOR_COMMIT_BYTES
					) {
						lastCommittedCursor = cursor;
						lastCommitAtMs = now;
						await api.commit(async (tx) => {
							const doc = await tx.doc(C1JobsDoc, api.conversationId);
							const item = doc.items[api.callId];
							if (item !== undefined) {
								item.cursor = cursor;
								item.accumulatedOutput = accumulated;
							}
						}, context);
					}
				},
			});
			break;
		} catch (err) {
			if (context.abortSignal?.aborted) {
				// Operator explicitly aborted this conversation (not a Core shutdown/move): cancel remote process group.
				if (!deps.isCoreClosing()) {
					try {
						const currentHello = await execClient.hello();
						await execClient.jobCancel({
							projectId: deps.projectId,
							epoch: deps.getEpoch(),
							jobId: tracked.jobId,
							idempotencyKey,
							hello: currentHello,
						});
					} catch {
						// Best-effort cancellation on user abort.
					}
				}
				throw err;
			}
			// Executor connection dropped: wait briefly and inspect generation on reconnect.
			await new Promise((resolve) => setTimeout(resolve, 250));
			try {
				const reHello = await execClient.hello();
				if (reHello.generation !== tracked.executorGeneration) {
					const status = await execClient.jobStatus(tracked.jobId).catch(() => undefined);
					finalJob =
						status ??
						({
							job_id: tracked.jobId,
							project_id: deps.projectId,
							idempotency_key: idempotencyKey,
							owner_epoch: deps.getEpoch(),
							generation: reHello.generation,
							command: params.command,
							cwd: params.cwd ?? "",
							started_at_ms: Date.now(),
							bytes_written: cursor,
							truncated: false,
							cancel_requested: false,
							state: { kind: "lost_on_executor_restart", prior_generation: tracked.executorGeneration },
						} satisfies ExecJobRecord);
					break;
				}
			} catch {
				// Executor still restarting; continue backoff loop.
			}
			if (attempt === 19) {
				throw err;
			}
		}
	}
	if (finalJob === undefined) {
		throw new Error(`Failed to collect terminal state for job ${tracked.jobId}`);
	}

	if (finalJob.state.kind === "lost_on_executor_restart") {
		await api.commit(async (tx) => {
			const doc = await tx.doc(C1JobsDoc, api.conversationId);
			const item = doc.items[api.callId];
			if (item !== undefined) {
				item.state = "lost_on_executor_restart";
				item.cursor = cursor;
				item.accumulatedOutput = accumulated;
			}
		}, context);
		return {
			isError: true,
			output: [
				{
					type: "text",
					text: `Job ${finalJob.job_id} lost on executor restart; outcome is uncertain. Command was NOT replayed.`,
				},
			],
			structuredOutput: {
				jobId: finalJob.job_id,
				status: "lost_on_executor_restart",
				exitCode: null,
				output: accumulated,
				truncated: finalJob.truncated,
				timedOut: false,
			},
			diagnostics: [
				{
					severity: "error",
					code: "lost_on_executor_restart",
					message: "Executor restarted while job was running; outcome is uncertain and was not silently replayed.",
				},
			],
		};
	}

	const exitCode = finalJob.state.kind === "exited" ? finalJob.state.exit_code : null;
	const timedOut = finalJob.timed_out === true;
	await api.commit(async (tx) => {
		const doc = await tx.doc(C1JobsDoc, api.conversationId);
		const item = doc.items[api.callId];
		if (item !== undefined) {
			item.state = "exited";
			item.exitCode = exitCode;
			item.truncated = finalJob.truncated;
			item.cursor = cursor;
			item.accumulatedOutput = accumulated;
		}
	}, context);

	const normalizedOut = params.trimOutput ? accumulated.trim() : accumulated;
	let displayOut =
		normalizedOut.length > 0
			? normalizedOut
			: timedOut
				? "(Command timed out with no output)"
				: `(Command completed with no output; exit_code=${String(exitCode)})`;
	if (timedOut && !displayOut.includes("timed out")) {
		displayOut = `${displayOut}\n[c1-execd] job timed out`;
	}

	return {
		isError: exitCode !== 0 || timedOut,
		output: [{ type: "text", text: displayOut }],
		structuredOutput: {
			jobId: finalJob.job_id,
			status: timedOut ? "timed_out" : "exited",
			exitCode,
			output: accumulated,
			truncated: finalJob.truncated,
			timedOut,
		},
	};
}

export function createExecExtension(deps: ExecExtensionDeps): Extension {
	const execJobTool = defineTool({
		name: "exec_job",
		description:
			"Run a detached shell command on c1-execd with OS sandboxing and durable re-attachment across Core moves.",
		parameters: execJobParams,
		structuredOutputSchema: execJobOutputSchema,
		callers: ["model", "tools"],
		// Safe to re-enter after Core restart/move because dispatch is guarded by
		// durable idempotency key + C1JobsDoc + c1-execd deduplication.
		replay: "safe",
		execute: async (args, api, context) =>
			runDetachedExecJob(
				deps,
				{
					command: args.command,
					...(args.cwd === undefined ? {} : { cwd: args.cwd }),
					...(args.sandbox === undefined ? {} : { sandbox: args.sandbox }),
					...(args.timeoutMs === undefined ? {} : { timeoutMs: args.timeoutMs }),
					...(args.allowSecrets === undefined ? {} : { allowSecrets: args.allowSecrets }),
				},
				api,
				context,
			),
	});

	const fsReadTool = defineTool({
		name: "fs_read",
		description:
			"Read a workspace-contained file with `<line>:<2-char-hash>| <content>` hashline prefixes and pagination (Tier-1 auto-ticketed for non-sensitive files).",
		parameters: fsReadParams,
		structuredOutputSchema: fsReadOutputSchema,
		callers: ["model", "tools"],
		replay: "safe",
		execute: async (args, api, context) => {
			try {
				const execClient = deps.getExecClient();
				const epoch = deps.getEpoch();
				const hello = await execClient.hello();
				const allowSensitive = await hasExplicitSensitiveApproval(api, context, { epoch, hello });
				const res = await execClient.fsReadSlice({
					projectId: deps.projectId,
					epoch,
					path: args.path,
					offset: args.offset ?? 1,
					limit: args.limit ?? 200,
					hashline: true,
					allowSensitive,
					hello,
				});
				const header =
					res.totalLines === 0
						? `[${res.path} (empty file, 0 lines)]`
						: `[${res.path} lines ${res.startLine}-${res.endLine} of ${res.totalLines}${res.truncated ? " (truncated; pass offset to read more)" : ""}]`;
				const text = res.content.length > 0 ? `${header}\n${res.content}` : header;
				return {
					output: [{ type: "text", text }],
					structuredOutput: res,
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					isError: true,
					output: [{ type: "text", text: message }],
					diagnostics: [{ severity: "error", code: "fs_read_failed", message }],
				};
			}
		},
	});

	const fsEditTool = defineTool({
		name: "fs_edit",
		description:
			"Surgically edit a workspace-contained file using either `<line>:<2-char-hash>` hashline range replacement (`startLine` + `startHash`, optional `endLine` + `endHash`, `newText`) with optimistic concurrency verification, or `oldText`/`newText` exact + whitespace-normalized fuzzy fallback.",
		parameters: fsEditParams,
		structuredOutputSchema: fsEditOutputSchema,
		callers: ["model", "tools"],
		replay: "unsafe",
		execute: async (args, api, context) => {
			try {
				const execClient = deps.getExecClient();
				const epoch = deps.getEpoch();
				const hello = await execClient.hello();
				const allowSensitive = await hasExplicitSensitiveApproval(api, context, { epoch, hello });
				const res = await execClient.fsEdit({
					projectId: deps.projectId,
					epoch,
					path: args.path,
					...(args.startLine === undefined ? {} : { startLine: args.startLine }),
					...(args.startHash === undefined ? {} : { startHash: args.startHash }),
					...(args.endLine === undefined ? {} : { endLine: args.endLine }),
					...(args.endHash === undefined ? {} : { endHash: args.endHash }),
					...(args.oldText === undefined ? {} : { oldText: args.oldText }),
					newText: args.newText,
					...(args.replaceAll === undefined ? {} : { replaceAll: args.replaceAll }),
					allowSensitive,
					hello,
				});
				const summary = `Edited ${res.path} (mode=${res.modeUsed}, replacements=${res.replacements}, bytes=${res.bytesWritten}):\n${res.diffPreview}`;
				return {
					output: [{ type: "text", text: summary }],
					structuredOutput: res,
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					isError: true,
					output: [{ type: "text", text: message }],
					diagnostics: [{ severity: "error", code: "fs_edit_failed", message }],
				};
			}
		},
	});

	const fsWriteTool = defineTool({
		name: "fs_write",
		description: "Create or overwrite a workspace-contained file atomically via sibling temp file + fsync + renameat.",
		parameters: fsWriteParams,
		structuredOutputSchema: fsWriteOutputSchema,
		callers: ["model", "tools"],
		replay: "unsafe",
		execute: async (args, api, context) => {
			try {
				const execClient = deps.getExecClient();
				const epoch = deps.getEpoch();
				const hello = await execClient.hello();
				const allowSensitive = await hasExplicitSensitiveApproval(api, context, { epoch, hello });
				const res = await execClient.fsWrite({
					projectId: deps.projectId,
					epoch,
					path: args.path,
					content: args.content,
					allowSensitive,
					hello,
				});
				return {
					output: [{ type: "text", text: `Wrote ${res.path} (${res.bytesWritten} bytes)` }],
					structuredOutput: res,
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					isError: true,
					output: [{ type: "text", text: message }],
					diagnostics: [{ severity: "error", code: "fs_write_failed", message }],
				};
			}
		},
	});

	const fsListTool = defineTool({
		name: "fs_list",
		description:
			"List workspace-contained directory entries without traversing symlinks (Tier-1 auto-ticketed for non-sensitive paths).",
		parameters: fsListParams,
		structuredOutputSchema: fsListOutputSchema,
		callers: ["model", "tools"],
		replay: "safe",
		execute: async (args, api, context) => {
			try {
				const execClient = deps.getExecClient();
				const epoch = deps.getEpoch();
				const hello = await execClient.hello();
				const allowSensitive = await hasExplicitSensitiveApproval(api, context, { epoch, hello });
				const res = await execClient.fsList({
					projectId: deps.projectId,
					epoch,
					...(args.path === undefined ? {} : { path: args.path }),
					...(args.maxDepth === undefined ? {} : { maxDepth: args.maxDepth }),
					...(args.includeHidden === undefined ? {} : { includeHidden: args.includeHidden }),
					...(args.limit === undefined ? {} : { limit: args.limit }),
					allowSensitive,
					hello,
				});
				const mappedEntries = res.entries.map((e) => ({
					path: e.path,
					kind: e.kind,
					sizeBytes: e.size_bytes,
				}));
				const lines =
					mappedEntries.length === 0
						? [`[${res.path}: 0 entries]`]
						: [
								`[${res.path}: ${mappedEntries.length} entries${res.truncated ? " (truncated)" : ""}]`,
								...mappedEntries.map((e) => (e.kind === "dir" ? `${e.path}/` : `${e.path} (${e.sizeBytes}B)`)),
							];
				return {
					output: [{ type: "text", text: lines.join("\n") }],
					structuredOutput: {
						path: res.path,
						entries: mappedEntries,
						truncated: res.truncated,
					},
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					isError: true,
					output: [{ type: "text", text: message }],
					diagnostics: [{ severity: "error", code: "fs_list_failed", message }],
				};
			}
		},
	});

	const fsSearchTool = defineTool({
		name: "fs_search",
		description:
			"Search workspace-contained files and return `<path>:<line>:<2-char-hash>| <text>` matches ready for `fs_read` or `fs_edit` (Tier-1 auto-ticketed; automatically skips sensitive `.env*` / secret files).",
		parameters: fsSearchParams,
		structuredOutputSchema: fsSearchOutputSchema,
		callers: ["model", "tools"],
		replay: "safe",
		execute: async (args, api, context) => {
			try {
				const execClient = deps.getExecClient();
				const epoch = deps.getEpoch();
				const hello = await execClient.hello();
				const allowSensitive = await hasExplicitSensitiveApproval(api, context, { epoch, hello });
				const res = await execClient.fsSearch({
					projectId: deps.projectId,
					epoch,
					query: args.query,
					...(args.path === undefined ? {} : { path: args.path }),
					...(args.caseSensitive === undefined ? {} : { caseSensitive: args.caseSensitive }),
					...(args.filePattern === undefined ? {} : { filePattern: args.filePattern }),
					...(args.limit === undefined ? {} : { limit: args.limit }),
					allowSensitive,
					hello,
				});
				const mappedMatches = res.matches.map((m) => ({
					path: m.path,
					line: m.line,
					hash: m.hash,
					text: m.text,
				}));
				const lines =
					mappedMatches.length === 0
						? [`No matches for "${res.query}".`]
						: [
								`[${mappedMatches.length} match(es) for "${res.query}"${res.truncated ? " (truncated)" : ""}]`,
								...mappedMatches.map((m) => `${m.path}:${m.line}:${m.hash}| ${m.text}`),
							];
				return {
					output: [{ type: "text", text: lines.join("\n") }],
					structuredOutput: {
						query: res.query,
						matches: mappedMatches,
						truncated: res.truncated,
					},
				};
			} catch (err) {
				const message = err instanceof Error ? err.message : String(err);
				return {
					isError: true,
					output: [{ type: "text", text: message }],
					diagnostics: [{ severity: "error", code: "fs_search_failed", message }],
				};
			}
		},
	});

	return defineExtension({
		name: "c1.exec",
		tools: [execJobTool, fsEditTool, fsListTool, fsReadTool, fsSearchTool, fsWriteTool],
	});
}
