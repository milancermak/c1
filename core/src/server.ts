import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, unlinkSync } from "node:fs";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import { dirname, join } from "node:path";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import type { CredentialStore, Models } from "@earendil-works/pi-ai";
import { CodemodeSandbox } from "@earendil-works/pi-codemode";
import {
	AgentDoc,
	createRegistry,
	Harness,
	type Harness as HarnessInstance,
	LiveDoc,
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
import { KeychainCredentialStore } from "./credentials.js";
import { ExecClient } from "./exec-client.js";
import { buildC1Models, extractMessageText } from "./models.js";
import { ProfileStore } from "./profile.js";
import type {
	AuthorityRecord,
	C1Request,
	C1Response,
	CredentialStatusEntry,
	LiveToolView,
	ModelCatalogEntry,
	ModelSelection,
	PendingApprovalView,
	TrackedJobView,
} from "./proto/types.js";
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
	readonly configDir: string;
	readonly dataDir: string;
	readonly ownerId: string;
	readonly projectId: string;
	readonly projectName?: string;
	readonly workspacePath?: string;
	readonly execdSocket: string;
	readonly execdSecret: string;
	readonly mode: "active" | "standby";
	readonly modelMode: "live" | "faux";
	readonly keychainBin?: string;
	readonly keychainService?: string;
	readonly workerUrl?: string | URL;
	readonly fauxCommand?: string;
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
	private readonly profile: ProfileStore;
	private readonly lock: ProjectLock;
	private readonly dbPath: string;
	private server: Server | null = null;
	private harness: HarnessInstance | null = null;
	private sandbox: CodemodeSandbox | null = null;
	private authority: AuthorityRecord | null = null;
	private readOnly = false;
	private coreClosing = false;
	private readonly models: Models;
	private readonly credentials: CredentialStore;
	private defaultModel: ModelSelection;

	constructor(config: CoreDaemonConfig) {
		this.config = config;
		this.execClient = new ExecClient(config.execdSocket, config.execdSecret);
		this.profile = new ProfileStore(join(config.configDir, "profile.sqlite"));
		this.dbPath = projectDbPath(config.dataDir, config.projectId);
		this.lock = new ProjectLock(projectLockPath(config.dataDir, config.projectId));

		const credentialStore = config.keychainBin
			? new KeychainCredentialStore({
					binaryPath: config.keychainBin,
					...(config.keychainService === undefined ? {} : { serviceName: config.keychainService }),
				})
			: undefined;

		const built = buildC1Models({
			mode: config.modelMode,
			...(credentialStore === undefined ? {} : { credentials: credentialStore }),
			...(config.fauxCommand === undefined ? {} : { fauxCommand: config.fauxCommand }),
		});
		this.models = built.models;
		this.credentials = built.credentials;
		const savedDefault = this.profile.getDefaultModel();
		this.defaultModel = config.modelMode === "live" && savedDefault !== null ? savedDefault : built.defaultModel;
	}

	async start(): Promise<void> {
		if (this.config.mode === "active") {
			await this.openProjectFromDisk();
			this.profile.upsertProject({
				projectId: this.config.projectId,
				name: this.config.projectName ?? this.config.projectId,
				workspacePath: this.config.workspacePath ?? process.cwd(),
				ownerId: this.authority?.movedTo?.ownerId ?? this.config.ownerId,
				ownerSocket: this.authority?.movedTo?.socket ?? this.config.socketPath,
				epoch: this.authority?.movedTo?.epoch ?? this.authority?.epoch ?? 1,
			});
		} else {
			this.authority = readAuthoritySync(this.dbPath);
		}

		mkdirSync(dirname(this.config.socketPath), { recursive: true, mode: 0o700 });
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
		this.profile.close();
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
			this.readOnly = true;
			await this.openHarness(true);
			return;
		}
		this.readOnly = false;
		await this.openHarness(false);
		const root = await this.harness?.root(BACKGROUND_CONTEXT, {
			agent: { model: this.defaultModel },
		});
		if (root !== undefined) {
			const agent = await root.agent(BACKGROUND_CONTEXT);
			if (agent.model === undefined) {
				await root.configure({ model: this.defaultModel }, BACKGROUND_CONTEXT);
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
						`[c1-cored:${this.config.ownerId}] harness report: ${JSON.stringify(report, (_k, v) =>
							v instanceof Error ? { name: v.name, message: v.message, stack: v.stack } : v,
						)}\n`,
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
					modelMode: this.config.modelMode,
				};

			case "projects.list":
				return {
					type: "projects.list.ok",
					activeProjectId: this.config.projectId,
					projects: this.profile.listProjects(),
				};

			case "projects.create": {
				const name = req.name.trim();
				if (name.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Project name must not be empty" };
				}
				const projectId = req.projectId?.trim() || `proj-${randomUUID().slice(0, 8)}`;
				const dbPath = projectDbPath(this.config.dataDir, projectId);
				initOrReadAuthoritySync(dbPath, projectId, this.config.ownerId, 1);
				const summary = this.profile.upsertProject({
					projectId,
					name,
					workspacePath: req.workspacePath,
					ownerId: this.config.ownerId,
					ownerSocket: this.config.socketPath,
					epoch: 1,
				});
				return { type: "ok", data: { project: summary } };
			}

			case "credentials.list": {
				const stored = await this.credentials.list();
				const storedByProvider = new Map(stored.map((entry) => [entry.providerId, entry]));
				const providerIds = new Set<string>([
					...this.models.getProviders().map((p) => p.id),
					...stored.map((s) => s.providerId),
				]);
				const providers: CredentialStatusEntry[] = [...providerIds].sort().map((providerId) => {
					const found = storedByProvider.get(providerId);
					return {
						providerId,
						configured: found !== undefined,
						...(found === undefined ? {} : { credentialType: found.type }),
					};
				});
				return { type: "credentials.list.ok", providers };
			}

			case "credentials.set_api_key": {
				const providerId = req.providerId.trim();
				const apiKey = req.apiKey.trim();
				if (providerId.length === 0 || apiKey.length === 0) {
					return { type: "error", code: "invalid_argument", message: "providerId and apiKey are required" };
				}
				await this.credentials.modify(providerId, async () => ({
					type: "api_key",
					key: apiKey,
				}));
				return { type: "ok", data: { providerId, configured: true, credentialType: "api_key" } };
			}

			case "credentials.delete": {
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Removing a stored credential requires explicit confirmation",
					};
				}
				const providerId = req.providerId.trim();
				if (providerId.length === 0) {
					return { type: "error", code: "invalid_argument", message: "providerId is required" };
				}
				await this.credentials.delete(providerId);
				return { type: "ok", data: { providerId, configured: false } };
			}

			case "models.list": {
				const stored = await this.credentials.list();
				const configuredSet = new Set(stored.map((s) => s.providerId));
				const models: ModelCatalogEntry[] = this.models.getModels().map((m) => ({
					provider: m.provider,
					modelId: m.id,
					name: m.name,
					configured: this.config.modelMode === "faux" ? true : configuredSet.has(m.provider),
				}));
				return {
					type: "models.list.ok",
					defaultModel: this.defaultModel,
					models,
				};
			}

			case "agent.set_model": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				const model = this.models.getModel(req.provider, req.modelId);
				if (model === undefined) {
					return {
						type: "error",
						code: "unknown_model",
						message: `Unknown model ${req.provider}/${req.modelId}`,
					};
				}
				const selection: ModelSelection = { provider: req.provider, modelId: req.modelId };
				const root = await this.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) {
					return { type: "error", code: "internal", message: "Missing root conversation" };
				}
				await root.configure({ model: selection }, BACKGROUND_CONTEXT);
				this.defaultModel = selection;
				if (this.config.modelMode === "live") {
					this.profile.setDefaultModel(selection);
				}
				return { type: "ok", data: { model: selection } };
			}

			case "project.status": {
				if (req.projectId !== this.config.projectId) {
					return { type: "error", code: "unknown_project", message: `Unknown project ${req.projectId}` };
				}
				if (this.harness === null) {
					return {
						type: "project.status.ok",
						authority: this.authority,
						readOnly: this.readOnly,
						model: this.defaultModel,
						draft: "",
						approvals: [],
						jobs: [],
						messages: [],
						liveAssistantText: "",
						liveTools: [],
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
						model: this.defaultModel,
						draft: "",
						approvals: [],
						jobs: [],
						messages: [],
						liveAssistantText: "",
						liveTools: [],
						isIdle: true,
						submissions: [],
					};
				}
				const draftDoc = await this.harness.snapshot(C1DraftDoc, root.id, BACKGROUND_CONTEXT);
				const approvalsDoc = await this.harness.snapshot(ApprovalsDoc, root.id, BACKGROUND_CONTEXT);
				const jobsDoc = await this.harness.snapshot(C1JobsDoc, root.id, BACKGROUND_CONTEXT);
				const liveDoc = await this.harness.snapshot(LiveDoc, root.id, BACKGROUND_CONTEXT);
				const agent = await root.agent(BACKGROUND_CONTEXT);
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
				const liveAssistantText = liveDoc?.generation?.message
					? extractMessageText(liveDoc.generation.message as Parameters<typeof extractMessageText>[0])
					: "";
				const liveTools: LiveToolView[] = [
					...(liveDoc?.tools ?? []).map((t) => ({
						callId: t.callId,
						name: t.name,
						status: t.status,
						output: t.output ?? "",
					})),
					...(liveDoc?.nestedTools ?? []).map((t) => ({
						callId: t.callId,
						name: t.name,
						status: t.status,
						output: t.output ?? "",
					})),
				];
				const runFailure =
					liveDoc?.runFailure !== undefined
						? {
								reason: liveDoc.runFailure.reason,
								...(liveDoc.runFailure.detail === undefined ? {} : { detail: liveDoc.runFailure.detail }),
							}
						: undefined;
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
					...(agent.model === undefined ? {} : { model: agent.model }),
					draft: draftDoc?.text ?? "",
					approvals,
					jobs,
					messages,
					liveAssistantText,
					liveTools,
					...(runFailure === undefined ? {} : { runFailure }),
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

			case "work.abort": {
				const denied = this.assertWritable(req.projectId);
				if (denied !== null) return denied;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Stopping active work requires explicit confirmation",
					};
				}
				const harness = this.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);
				await root.abort(BACKGROUND_CONTEXT);
				return { type: "ok", data: { aborted: true } };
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

				this.authority = updateAuthoritySync(this.dbPath, "fenced", {
					movedTo: {
						ownerId: req.targetOwnerId,
						socket: req.targetSocket,
						epoch: newEpoch,
					},
				});
				this.profile.upsertProject({
					projectId: req.projectId,
					name: this.config.projectName ?? req.projectId,
					workspacePath: this.config.workspacePath ?? process.cwd(),
					ownerId: req.targetOwnerId,
					ownerSocket: req.targetSocket,
					epoch: newEpoch,
				});
				this.lock.release();
				this.readOnly = true;
				await this.openHarness(true);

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
				this.profile.upsertProject({
					projectId: req.projectId,
					name: this.config.projectName ?? req.projectId,
					workspacePath: this.config.workspacePath ?? process.cwd(),
					ownerId: this.config.ownerId,
					ownerSocket: this.config.socketPath,
					epoch: req.newEpoch,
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
