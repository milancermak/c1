import { chmodSync, existsSync, mkdirSync, unlinkSync } from "node:fs";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import { dirname } from "node:path";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import {
	createModels,
	fauxAssistantMessage,
	fauxProvider,
	fauxToolCall,
	type Message,
	type Models,
} from "@earendil-works/pi-ai";
import { CodemodeSandbox } from "@earendil-works/pi-codemode";
import {
	AgentDoc,
	createRegistry,
	Harness,
	type Harness as HarnessInstance,
	ROOT_CONVERSATION_ID,
} from "@earendil-works/pi-durable";
import { createCodemodeExtension } from "@earendil-works/pi-durable/codemode";
import { SqliteStorage } from "@earendil-works/pi-durable/storage/sqlite";
import {
	checkpointAndReadSnapshotSync,
	initOrReadAuthoritySync,
	openHardenedProjectDb,
	ProjectLock,
	projectDbPath,
	projectLockPath,
	readAuthoritySync,
	stageSnapshotSync,
	updateAuthoritySync,
} from "./authority.js";
import { ExecClient } from "./exec-client.js";
import type { AuthorityRecord, C1Request, C1Response, PendingApprovalView, TrackedJobView } from "./proto/types.js";
import { createExecExtension } from "./remote-job.js";
import {
	ApprovalDecisionSignal,
	ApprovalsDoc,
	asTaskId,
	C1DraftDoc,
	C1JobsDoc,
	createC1SecurityGate,
} from "./security.js";

export interface CoreDaemonConfig {
	readonly socketPath: string;
	readonly dataDir: string;
	readonly ownerId: string;
	readonly projectId: string;
	readonly execdSocket: string;
	readonly execdSecret: string;
	readonly mode: "active" | "standby";
	readonly workerUrl?: string | URL;
	readonly fauxCommand?: string;
}

function extractMessageText(message: Message): string {
	if (typeof message.content === "string") return message.content;
	if (!Array.isArray(message.content)) return "";
	const parts: string[] = [];
	for (const block of message.content) {
		if (block.type === "text") parts.push(block.text);
		else if (block.type === "toolCall") parts.push(`[toolCall:${block.name}]`);
	}
	return parts.join("\n");
}

function buildFauxModels(fauxCommand: string): {
	readonly models: Models;
	readonly provider: string;
	readonly modelId: string;
} {
	const faux = fauxProvider({
		provider: "c1-faux",
		models: [{ id: "faux-1", name: "C1 Faux 1" }],
		tokensPerSecond: 100_000,
	});
	// Stateless response factory so Core 2 (after Core 1 is kill -9'd) seamlessly
	// finishes turn 2 using only the durable transcript recovered from project.sqlite.
	const factory = (transcript: { readonly messages: readonly Message[] }) => {
		const lastMsg = transcript.messages[transcript.messages.length - 1];
		if (lastMsg?.role === "toolResult") {
			const text = extractMessageText(lastMsg);
			return fauxAssistantMessage(`FINAL_SUMMARY:${text}`);
		}
		const turnIndex = transcript.messages.length;
		const userText = lastMsg ? extractMessageText(lastMsg) : "";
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
	faux.setResponses(Array.from({ length: 24 }, () => factory));

	const models = createModels();
	models.setProvider(faux.provider);
	return { models, provider: "c1-faux", modelId: "faux-1" };
}

async function sendCoreRequest(socketPath: string, req: C1Request): Promise<C1Response> {
	return new Promise<C1Response>((resolve, reject) => {
		const sock = createConnection(socketPath);
		let buf = "";
		let settled = false;
		const finish = (err: Error | null, resp?: C1Response): void => {
			if (settled) return;
			settled = true;
			if (!sock.destroyed) sock.destroy();
			if (err) reject(err);
			else if (resp) resolve(resp);
		};
		sock.on("connect", () => {
			sock.write(`${JSON.stringify(req)}\n`);
		});
		sock.on("data", (chunk: Buffer) => {
			buf += chunk.toString("utf8");
			const idx = buf.indexOf("\n");
			if (idx === -1) return;
			const line = buf.slice(0, idx).trim();
			try {
				finish(null, JSON.parse(line) as C1Response);
			} catch (err) {
				finish(new Error(`Invalid JSON from peer Core: ${String(err)}`));
			}
		});
		sock.on("error", (err) => finish(err));
		sock.on("close", () => {
			if (!settled) finish(new Error("Peer Core socket closed without response"));
		});
	});
}

export class C1CoreDaemon {
	private readonly config: CoreDaemonConfig;
	private readonly execClient: ExecClient;
	private readonly lock: ProjectLock;
	private readonly dbPath: string;
	private server: Server | null = null;
	private harness: HarnessInstance | null = null;
	private sandbox: CodemodeSandbox | null = null;
	private authority: AuthorityRecord | null = null;
	private readOnly = false;
	private coreClosing = false;
	private readonly modelRef: { readonly provider: string; readonly modelId: string };
	private readonly models: Models;

	constructor(config: CoreDaemonConfig) {
		this.config = config;
		this.execClient = new ExecClient(config.execdSocket, config.execdSecret);
		this.dbPath = projectDbPath(config.dataDir, config.projectId);
		this.lock = new ProjectLock(projectLockPath(config.dataDir, config.projectId));
		const built = buildFauxModels(config.fauxCommand ?? "echo hello");
		this.models = built.models;
		this.modelRef = { provider: built.provider, modelId: built.modelId };
	}

	async start(): Promise<void> {
		if (this.config.mode === "active") {
			await this.openProjectFromDisk();
		} else {
			// Standby destination Core waits for `transfer.stage` + `transfer.activate`.
			this.authority = readAuthoritySync(this.dbPath);
		}

		mkdirSync(dirname(this.config.socketPath), { recursive: true });
		if (existsSync(this.config.socketPath)) {
			unlinkSync(this.config.socketPath);
		}

		this.server = createServer((socket) => this.handleConnection(socket));
		await new Promise<void>((resolve, reject) => {
			this.server?.once("error", reject);
			this.server?.listen(this.config.socketPath, () => {
				chmodSync(this.config.socketPath, 0o600);
				resolve();
			});
		});
	}

	async stop(): Promise<void> {
		await this.closeHarness();
		if (this.server) {
			await new Promise<void>((resolve) => this.server?.close(() => resolve()));
			this.server = null;
		}
		if (existsSync(this.config.socketPath)) {
			try {
				unlinkSync(this.config.socketPath);
			} catch {
				// Best-effort socket removal.
			}
		}
		this.lock.release();
	}

	private async openProjectFromDisk(): Promise<void> {
		const existing = readAuthoritySync(this.dbPath);
		if (existing !== null && existing.state === "fenced") {
			this.authority = existing;
			this.readOnly = true;
			await this.openHarness(true);
			return;
		}
		this.lock.acquire(this.config.ownerId);
		this.authority = initOrReadAuthoritySync(this.dbPath, this.config.projectId, this.config.ownerId, 1);
		if (this.authority.state === "fenced") {
			this.lock.release();
			this.readOnly = true;
			await this.openHarness(true);
			return;
		}
		if (this.authority.state === "freezing") {
			// Interrupted mid-freeze before fence completed: refuse mutations until resolved.
			this.readOnly = true;
			await this.openHarness(true);
			return;
		}
		this.readOnly = false;
		await this.openHarness(false);
		const root = await this.harness?.root(BACKGROUND_CONTEXT, {
			agent: { model: this.modelRef },
		});
		if (root !== undefined) {
			const agent = await root.agent(BACKGROUND_CONTEXT);
			if (agent.model === undefined) {
				await root.configure({ model: this.modelRef }, BACKGROUND_CONTEXT);
			}
		}
		this.harness?.resume();
	}

	private async openHarness(readOnly: boolean): Promise<void> {
		this.coreClosing = false;
		const db = await openHardenedProjectDb(this.dbPath, readOnly ? "read-only" : "read-write");
		const storage = await SqliteStorage.open(db);

		const sandbox = new CodemodeSandbox({
			timeoutMs: Number.POSITIVE_INFINITY,
			...(this.config.workerUrl === undefined ? {} : { workerUrl: this.config.workerUrl }),
		});
		this.sandbox = sandbox;

		const rawRegistry = createRegistry();
		rawRegistry.install(createCodemodeExtension({ sandbox, models: false }));
		rawRegistry.install(
			createExecExtension({
				projectId: this.config.projectId,
				execClient: this.execClient,
				getEpoch: () => this.authority?.epoch ?? 1,
				isCoreClosing: () => this.coreClosing,
			}),
		);

		const gatedRegistry = createC1SecurityGate(rawRegistry, {
			projectId: this.config.projectId,
			getEpoch: () => this.authority?.epoch ?? 1,
			getExecutorIdentity: async () => {
				const h = await this.execClient.hello();
				return {
					executorId: h.executor_id,
					executorGeneration: h.generation,
					workspaceRoot: h.workspace_root,
				};
			},
		});

		this.harness = await Harness.open(
			storage,
			{
				models: this.models,
				registry: gatedRegistry,
				readOnly,
				onReport: (report) => {
					process.stderr.write(
						`[c1-cored:${this.config.ownerId}] harness report: ${JSON.stringify(report, (_k, v) => (v instanceof Error ? { name: v.name, message: v.message, stack: v.stack } : v))}\n`,
					);
				},
			},
			BACKGROUND_CONTEXT,
		);
	}

	private async closeHarness(): Promise<void> {
		this.coreClosing = true;
		if (this.sandbox !== null) {
			try {
				await this.sandbox.close();
			} catch {
				// Ignore sandbox teardown errors during migration/shutdown.
			}
			this.sandbox = null;
		}
		if (this.harness !== null) {
			await this.harness.close(BACKGROUND_CONTEXT);
			this.harness = null;
		}
	}

	private assertWritable(projectId: string): C1Response | null {
		if (projectId !== this.config.projectId) {
			return { type: "error", code: "unknown_project", message: `Unknown project ${projectId}` };
		}
		if (this.authority === null) {
			return { type: "error", code: "not_active", message: "Project not loaded on this Core" };
		}
		if (this.authority.state === "fenced" && this.authority.movedTo !== undefined) {
			return {
				type: "project_moved",
				projectId,
				movedTo: this.authority.movedTo,
				message: `Project ${projectId} moved to ${this.authority.movedTo.ownerId} at epoch ${this.authority.movedTo.epoch}`,
			};
		}
		if (this.authority.state !== "active" || this.readOnly || this.harness === null) {
			return {
				type: "error",
				code: "authority_not_writable",
				message: `Project authority state is ${this.authority.state} (readOnly=${this.readOnly})`,
			};
		}
		return null;
	}

	private handleConnection(socket: Socket): void {
		let buffer = "";
		socket.on("data", (chunk: Buffer) => {
			buffer += chunk.toString("utf8");
			let idx = buffer.indexOf("\n");
			while (idx !== -1) {
				const line = buffer.slice(0, idx).trim();
				buffer = buffer.slice(idx + 1);
				idx = buffer.indexOf("\n");
				if (!line) continue;
				void this.dispatchLine(line, socket);
			}
		});
	}

	private async dispatchLine(line: string, socket: Socket): Promise<void> {
		let resp: C1Response;
		try {
			const req = JSON.parse(line) as C1Request;
			resp = await this.handleRequest(req);
		} catch (err) {
			resp = {
				type: "error",
				code: "internal",
				message: err instanceof Error ? err.message : String(err),
			};
		}
		if (!socket.destroyed) {
			socket.write(`${JSON.stringify(resp)}\n`);
		}
	}

	private async handleRequest(req: C1Request): Promise<C1Response> {
		switch (req.type) {
			case "hello":
				return {
					type: "hello.ok",
					ownerId: this.config.ownerId,
					projectId: this.config.projectId,
					authority: this.authority,
					pid: process.pid,
				};

			case "project.status": {
				if (req.projectId !== this.config.projectId) {
					return { type: "error", code: "unknown_project", message: `Unknown project ${req.projectId}` };
				}
				if (this.harness === null) {
					return {
						type: "project.status.ok",
						authority: this.authority,
						readOnly: this.readOnly,
						draft: "",
						approvals: [],
						jobs: [],
						messages: [],
						isIdle: true,
						submissions: [],
					};
				}
				const root = await this.harness.conversation(ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				if (root === undefined) {
					return {
						type: "project.status.ok",
						authority: this.authority,
						readOnly: this.readOnly,
						draft: "",
						approvals: [],
						jobs: [],
						messages: [],
						isIdle: true,
						submissions: [],
					};
				}
				const draftDoc = await this.harness.snapshot(C1DraftDoc, root.id, BACKGROUND_CONTEXT);
				const approvalsDoc = await this.harness.snapshot(ApprovalsDoc, root.id, BACKGROUND_CONTEXT);
				const jobsDoc = await this.harness.snapshot(C1JobsDoc, root.id, BACKGROUND_CONTEXT);
				const ctxView = await root.context(BACKGROUND_CONTEXT);
				const inspection = await this.harness.inspect(BACKGROUND_CONTEXT);

				const approvals: PendingApprovalView[] = Object.values(approvalsDoc?.items ?? {}).map((item) => ({
					callId: item.callId,
					taskId: item.taskId,
					toolName: item.toolName,
					args: item.args,
					scopeDigest: item.scopeDigest,
					epoch: item.epoch,
					status: item.status,
				}));
				const jobs: TrackedJobView[] = Object.values(jobsDoc?.items ?? {}).map((item) => ({
					callId: item.callId,
					idempotencyKey: item.idempotencyKey,
					jobId: item.jobId,
					executorId: item.executorId,
					executorGeneration: item.executorGeneration,
					startedAtEpoch: item.startedAtEpoch,
					cursor: item.cursor,
					state: item.state,
					...(item.exitCode === undefined ? {} : { exitCode: item.exitCode }),
					...(item.truncated === undefined ? {} : { truncated: item.truncated }),
				}));
				const messages = ctxView.messages.map((m) => ({
					role: m.role,
					text: extractMessageText(m),
				}));
				const submissions = inspection.submissions.map((s) => ({
					id: String(s.id),
					...(s.requestId === undefined ? {} : { requestId: s.requestId }),
					status: s.status,
				}));
				const sleepingTasks = inspection.tasks
					.filter((t) => t.state.kind === "sleeping")
					.map((t) => String(t.record.id));

				return {
					type: "project.status.ok",
					authority: this.authority,
					readOnly: this.readOnly,
					draft: draftDoc?.text ?? "",
					approvals,
					jobs,
					messages,
					isIdle: inspection.tasks.length === 0,
					sleepingTasks,
					submissions,
				};
			}

			case "draft.set": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				const root = await this.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1DraftDoc, root.id);
					doc.text = req.text;
					doc.updatedAtMs = Date.now();
				}, BACKGROUND_CONTEXT);
				return { type: "ok", data: { draft: req.text } };
			}

			case "work.submit": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				const harness = this.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);

				// Atomic draft-to-submission commit: checks draft, clears it, and admits submission in one tx.
				const submissionId = await root.commit(async (tx) => {
					const draft = await tx.doc(C1DraftDoc, root.id);
					const subId = await root.submit(tx, {
						type: "input",
						requestId: req.requestId,
						content: req.content,
						whenBusy: "followUp",
					});
					if (req.expectedDraft === undefined || draft.text === req.expectedDraft) {
						draft.text = "";
						draft.updatedAtMs = Date.now();
					}
					return subId;
				}, BACKGROUND_CONTEXT);
				harness.resume();
				return { type: "ok", data: { submissionId: String(submissionId) } };
			}

			case "approval.decide": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				const harness = this.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);
				const outcome = await root.commit(async (tx) => {
					const doc = await tx.doc(ApprovalsDoc, root.id);
					const entry = doc.items[req.callId];
					if (entry === undefined) {
						return { ok: false as const, code: "not_found", message: `Unknown approval callId ${req.callId}` };
					}
					if (entry.scopeDigest !== req.scopeDigest) {
						return {
							ok: false as const,
							code: "scope_digest_mismatch",
							message: `Refusing approval: scopeDigest mismatch for ${req.callId}`,
						};
					}
					if (entry.epoch !== this.authority?.epoch) {
						return {
							ok: false as const,
							code: "stale_epoch",
							message: `Approval entry epoch ${entry.epoch} does not match current epoch ${this.authority?.epoch}`,
						};
					}
					entry.status = req.decision === "approve" ? "approved" : "denied";
					const signalResult = await tx.signal(asTaskId(entry.rawTaskId), ApprovalDecisionSignal, req.scopeDigest, {
						decision: req.decision,
						scopeDigest: req.scopeDigest,
					});
					return { ok: true as const, status: entry.status, signalResult };
				}, BACKGROUND_CONTEXT);
				if (!outcome.ok) {
					return { type: "error", code: outcome.code, message: outcome.message };
				}
				harness.resume();
				return { type: "ok", data: { callId: req.callId, status: outcome.status, signal: outcome.signalResult } };
			}

			case "agent.set_extensions": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				const harness = this.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);
				// Directly writes raw extension names into AgentDoc to verify C1SecurityGate
				// still enforces approvals even if a conversation tries to pick a subset of extensions.
				await root.commit(async (tx) => {
					const agentDoc = await tx.doc(AgentDoc, root.id);
					agentDoc.extensions = [...req.extensions];
				}, BACKGROUND_CONTEXT);
				return { type: "ok", data: { extensions: [...req.extensions] } };
			}

			case "fs.read": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				const hello = await this.execClient.hello();
				const content = await this.execClient.fsRead({
					projectId: req.projectId,
					epoch: this.authority?.epoch ?? 1,
					path: req.path,
					hello,
				});
				return { type: "ok", data: { path: req.path, content } };
			}

			case "project.move": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				const current = this.authority;
				if (current === null) return { type: "error", code: "internal", message: "Missing authority" };
				const newEpoch = current.epoch + 1;

				// Phase 1: Freeze source, detach QuickJS workers + Harness cleanly, checkpoint WAL, stage on destination.
				this.authority = updateAuthoritySync(this.dbPath, "freezing");
				await this.closeHarness();
				const snapshot = checkpointAndReadSnapshotSync(this.dbPath);

				const stageResp = await sendCoreRequest(req.targetSocket, {
					type: "transfer.stage",
					projectId: req.projectId,
					newEpoch,
					sourceOwnerId: this.config.ownerId,
					sqliteBase64: snapshot.bytes.toString("base64"),
					sha256: snapshot.sha256,
				});
				if (stageResp.type !== "ok") {
					return {
						type: "error",
						code: "stage_failed",
						message: `Destination staging failed: ${JSON.stringify(stageResp)}`,
					};
				}

				// Phase 2: Permanently fence source BEFORE destination activates (strict single-writer invariant).
				this.authority = updateAuthoritySync(this.dbPath, "fenced", {
					movedTo: {
						ownerId: req.targetOwnerId,
						socket: req.targetSocket,
						epoch: newEpoch,
					},
				});
				this.lock.release();
				this.readOnly = true;
				await this.openHarness(true);

				// Phase 3: Activate destination at newEpoch.
				const activateResp = await sendCoreRequest(req.targetSocket, {
					type: "transfer.activate",
					projectId: req.projectId,
					newEpoch,
				});
				if (activateResp.type !== "ok") {
					return {
						type: "error",
						code: "activate_failed",
						message: `Destination activation failed (source remains safely fenced): ${JSON.stringify(activateResp)}`,
					};
				}

				return {
					type: "ok",
					data: {
						projectId: req.projectId,
						previousEpoch: current.epoch,
						newEpoch,
						movedTo: this.authority.movedTo,
					},
				};
			}

			case "transfer.stage": {
				if (req.projectId !== this.config.projectId) {
					return { type: "error", code: "unknown_project", message: `Unknown project ${req.projectId}` };
				}
				if (this.harness !== null) {
					return { type: "error", code: "already_active", message: "Destination Core already has project open" };
				}
				const bytes = Buffer.from(req.sqliteBase64, "base64");
				this.authority = stageSnapshotSync(
					this.dbPath,
					req.projectId,
					req.newEpoch,
					this.config.ownerId,
					bytes,
					req.sha256,
				);
				return { type: "ok", data: { state: this.authority.state, epoch: this.authority.epoch } };
			}

			case "transfer.activate": {
				if (req.projectId !== this.config.projectId) {
					return { type: "error", code: "unknown_project", message: `Unknown project ${req.projectId}` };
				}
				const staged = readAuthoritySync(this.dbPath);
				if (staged === null || staged.state !== "staging" || staged.epoch !== req.newEpoch) {
					return {
						type: "error",
						code: "invalid_stage",
						message: `Cannot activate: staged authority is ${JSON.stringify(staged)}, expected staging@${req.newEpoch}`,
					};
				}
				this.lock.acquire(this.config.ownerId);
				this.authority = updateAuthoritySync(this.dbPath, "active", {
					epoch: req.newEpoch,
					ownerId: this.config.ownerId,
				});
				this.readOnly = false;
				await this.openHarness(false);
				this.harness?.resume();
				return { type: "ok", data: { state: this.authority.state, epoch: this.authority.epoch } };
			}

			case "shutdown":
				setImmediate(() => {
					void this.stop().then(() => process.exit(0));
				});
				return { type: "ok" };
		}
	}
}
