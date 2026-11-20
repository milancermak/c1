import { defineExtension, defineTool, type Extension } from "@earendil-works/pi-durable";
import { bool, nullable, num, obj, opt, str } from "@earendil-works/pi-schema";
import type { ExecClient, ExecJobRecord } from "./exec-client.js";
import { ApprovalsDoc, C1JobsDoc } from "./security.js";

const MAX_IN_DOC_OUTPUT_BYTES = 256 * 1024;

const execJobParams = obj({
	command: str({ description: "Shell command to execute on the detached c1-execd daemon." }),
	cwd: opt(str({ description: "Optional workspace-relative working directory." })),
});

const execJobOutputSchema = obj({
	jobId: str(),
	status: str(),
	exitCode: nullable(num()),
	output: str(),
	truncated: bool(),
});

export interface ExecExtensionDeps {
	readonly projectId: string;
	readonly execClient: ExecClient;
	getEpoch(): number;
	isCoreClosing(): boolean;
}

export function createExecExtension(deps: ExecExtensionDeps): Extension {
	const execJobTool = defineTool({
		name: "exec_job",
		description: "Run a detached shell command on c1-execd with durable re-attachment across Core moves.",
		parameters: execJobParams,
		structuredOutputSchema: execJobOutputSchema,
		callers: ["model", "tools"],
		// Safe to re-enter after Core restart/move because dispatch is guarded by
		// durable idempotency key + C1JobsDoc + c1-execd deduplication.
		replay: "safe",
		execute: async (args, api, context) => {
			const idempotencyKey = await api.memo("c1.exec.idempotencyKey", `${api.conversationId}:${api.callId}`, context);
			const epoch = deps.getEpoch();
			const hello = await deps.execClient.hello();

			const existingJobs = await api.snapshot(C1JobsDoc, api.conversationId, context);
			let tracked = existingJobs?.items[api.callId];

			if (tracked === undefined) {
				const approvals = await api.snapshot(ApprovalsDoc, api.conversationId, context);
				const approvalDigest = approvals?.items[api.callId]?.scopeDigest ?? "";
				const { job } = await deps.execClient.jobStart({
					projectId: deps.projectId,
					epoch,
					idempotencyKey,
					command: args.command,
					...(args.cwd === undefined ? {} : { cwd: args.cwd }),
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
					statusRecord = await deps.execClient.jobStatus(tracked.jobId);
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
						},
						diagnostics: [
							{
								severity: "error",
								code: "lost_on_executor_restart",
								message:
									"Executor restarted while job was running; outcome is uncertain and was not silently replayed.",
							},
						],
					};
				}
			}

			let cursor = tracked.cursor;
			let accumulated = tracked.accumulatedOutput;
			if (accumulated.length > 0) {
				api.output(accumulated);
			}

			let finalJob: ExecJobRecord | undefined;
			for (let attempt = 0; attempt < 20; attempt++) {
				try {
					finalJob = await deps.execClient.jobAttach({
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
							// Persist cursor immediately so a live Core move / kill -9 resumes cleanly without byte loss.
							await api.commit(async (tx) => {
								const doc = await tx.doc(C1JobsDoc, api.conversationId);
								const item = doc.items[api.callId];
								if (item !== undefined) {
									item.cursor = cursor;
									item.accumulatedOutput = accumulated;
								}
							}, context);
						},
					});
					break;
				} catch (err) {
					if (context.abortSignal?.aborted) {
						// Operator explicitly aborted this conversation (not a Core shutdown/move): cancel remote process group.
						if (!deps.isCoreClosing()) {
							try {
								const currentHello = await deps.execClient.hello();
								await deps.execClient.jobCancel({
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
						const reHello = await deps.execClient.hello();
						if (reHello.generation !== tracked.executorGeneration) {
							const status = await deps.execClient.jobStatus(tracked.jobId).catch(() => undefined);
							finalJob =
								status ??
								({
									job_id: tracked.jobId,
									project_id: deps.projectId,
									idempotency_key: idempotencyKey,
									owner_epoch: deps.getEpoch(),
									generation: reHello.generation,
									command: args.command,
									cwd: args.cwd ?? "",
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

			return {
				isError: exitCode !== 0,
				output: [{ type: "text", text: accumulated }],
				structuredOutput: {
					jobId: finalJob.job_id,
					status: "exited",
					exitCode,
					output: accumulated,
					truncated: finalJob.truncated,
				},
			};
		},
	});

	return defineExtension({
		name: "c1.exec",
		tools: [execJobTool],
	});
}
