import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, unlinkSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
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
import { ExecClient, openExecTransport, parseSshRemoteSocket } from "./exec-client.js";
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

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function isSafeId(id: string): boolean {
	return SAFE_ID_RE.test(id) && !id.includes("..");
}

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
	readonly allowInsecureTextualKeyring?: boolean;
	readonly workerUrl?: string | URL;
	readonly fauxCommand?: string;
}

interface ProjectSlot {
	readonly projectId: string;
	readonly dbPath: string;
	readonly lock: ProjectLock;
	authority: AuthorityRecord | null;
	readOnly: boolean;
	coreClosing: boolean;
	harness: HarnessInstance | null;
	sandbox: CodemodeSandbox | null;
	stagedMeta?: { readonly name: string; readonly workspacePath: string };
}

async function sendCoreRequest(endpoint: string, req: C1Request): Promise<C1Response> {
	return new Promise<C1Response>((resolve, reject) => {
		const transport = openExecTransport(endpoint);
		let buf = "";
		let settled = false;
		const finish = (err: Error | null, resp?: C1Response): void => {
			if (settled) return;
			settled = true;
			transport.destroy();
			if (err) reject(err);
			else if (resp) resolve(resp);
		};
		transport.onData((chunk: Buffer) => {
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
		transport.onError((err) => finish(err));
		transport.onClose(() => {
			if (!settled) finish(new Error("Peer Core transport closed without response"));
		});
		transport.writeLine(JSON.stringify(req));
	});
}

export class C1CoreDaemon {
	private readonly config: CoreDaemonConfig;
	private readonly execClient: ExecClient;
	private readonly profile: ProfileStore;
	private readonly slots = new Map<string, ProjectSlot>();
	private activeProjectId: string;
	private server: Server | null = null;
	private readonly models: Models;
	private readonly credentials: CredentialStore;
	private defaultModel: ModelSelection;

	constructor(config: CoreDaemonConfig) {
		if (!isSafeId(config.projectId)) {
			throw new Error(`Invalid projectId: ${config.projectId}`);
		}
		this.config = config;
		this.activeProjectId = config.projectId;
		this.execClient = new ExecClient(config.execdSocket, config.execdSecret);
		this.profile = new ProfileStore(join(config.configDir, "profile.sqlite"));

		const credentialStore = config.keychainBin
			? new KeychainCredentialStore({
					binaryPath: config.keychainBin,
					...(config.keychainService === undefined ? {} : { serviceName: config.keychainService }),
					...(config.allowInsecureTextualKeyring ? { allowInsecureTextualKeyring: true } : {}),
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

	private getOrCreateSlot(projectId: string): ProjectSlot {
		const existing = this.slots.get(projectId);
		if (existing !== undefined) return existing;
		const dbPath = projectDbPath(this.config.dataDir, projectId);
		const slot: ProjectSlot = {
			projectId,
			dbPath,
			lock: new ProjectLock(projectLockPath(this.config.dataDir, projectId)),
			authority: readAuthoritySync(dbPath),
			readOnly: false,
			coreClosing: false,
			harness: null,
			sandbox: null,
		};
		this.slots.set(projectId, slot);
		return slot;
	}

	async start(): Promise<void> {
		const initialSlot = this.getOrCreateSlot(this.config.projectId);
		if (this.config.mode === "active") {
			await this.openSlotFromDisk(initialSlot, true);
			this.profile.upsertProject({
				projectId: this.config.projectId,
				name: this.config.projectName ?? this.config.projectId,
				workspacePath: this.config.workspacePath ?? process.cwd(),
				ownerId: initialSlot.authority?.movedTo?.ownerId ?? this.config.ownerId,
				ownerSocket: initialSlot.authority?.movedTo?.socket ?? this.config.socketPath,
				epoch: initialSlot.authority?.movedTo?.epoch ?? initialSlot.authority?.epoch ?? 1,
			});
		} else {
			initialSlot.authority = readAuthoritySync(initialSlot.dbPath);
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
		for (const slot of this.slots.values()) {
			await this.closeSlotHarness(slot);
			slot.lock.release();
		}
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
		this.profile.close();
	}

	private async openSlotFromDisk(slot: ProjectSlot, initIfMissing: boolean): Promise<boolean> {
		if (slot.harness !== null) return true;
		const existing = readAuthoritySync(slot.dbPath);
		if (existing === null && !initIfMissing) {
			return false;
		}
		if (existing !== null && existing.state === "fenced") {
			slot.authority = existing;
			slot.readOnly = true;
			await this.openSlotHarness(slot, true);
			return true;
		}
		if (existing !== null && existing.state === "staging") {
			slot.authority = existing;
			slot.readOnly = true;
			return true;
		}
		slot.lock.acquire(this.config.ownerId);
		slot.authority = initOrReadAuthoritySync(slot.dbPath, slot.projectId, this.config.ownerId, 1);
		if (slot.authority.state === "fenced") {
			slot.lock.release();
			slot.readOnly = true;
			await this.openSlotHarness(slot, true);
			return true;
		}
		if (slot.authority.state === "freezing") {
			slot.readOnly = true;
			await this.openSlotHarness(slot, true);
			return true;
		}
		slot.readOnly = false;
		const harness = await this.openSlotHarness(slot, false);
		const root = await harness.root(BACKGROUND_CONTEXT, {
			agent: { model: this.defaultModel },
		});
		const agent = await root.agent(BACKGROUND_CONTEXT);
		if (agent.model === undefined) {
			await root.configure({ model: this.defaultModel }, BACKGROUND_CONTEXT);
		}
		harness.resume();
		return true;
	}

	private async openSlotHarness(slot: ProjectSlot, readOnly: boolean): Promise<HarnessInstance> {
		slot.coreClosing = false;
		const db = await openHardenedProjectDb(slot.dbPath, readOnly ? "read-only" : "read-write");
		const storage = await SqliteStorage.open(db);

		const sandbox = new CodemodeSandbox({
			timeoutMs: Number.POSITIVE_INFINITY,
			...(this.config.workerUrl === undefined ? {} : { workerUrl: this.config.workerUrl }),
		});
		slot.sandbox = sandbox;

		const rawRegistry = createRegistry();
		rawRegistry.install(createCodemodeExtension({ sandbox, models: false }));
		rawRegistry.install(
			createExecExtension({
				projectId: slot.projectId,
				execClient: this.execClient,
				getEpoch: () => slot.authority?.epoch ?? 1,
				isCoreClosing: () => slot.coreClosing,
			}),
		);

		const gatedRegistry = createC1SecurityGate(rawRegistry, {
			projectId: slot.projectId,
			getEpoch: () => slot.authority?.epoch ?? 1,
			getExecutorIdentity: async () => {
				const h = await this.execClient.hello();
				return {
					executorId: h.executor_id,
					executorGeneration: h.generation,
					workspaceRoot: h.workspace_root,
				};
			},
		});

		const harness = await Harness.open(
			storage,
			{
				models: this.models,
				registry: gatedRegistry,
				readOnly,
				onReport: (report) => {
					process.stderr.write(
						`[c1-cored:${this.config.ownerId}:${slot.projectId}] harness report: ${JSON.stringify(report, (_k, v) =>
							v instanceof Error ? { name: v.name, message: v.message, stack: v.stack } : v,
						)}\n`,
					);
				},
			},
			BACKGROUND_CONTEXT,
		);
		slot.harness = harness;
		return harness;
	}

	private async closeSlotHarness(slot: ProjectSlot): Promise<void> {
		slot.coreClosing = true;
		if (slot.sandbox !== null) {
			try {
				await slot.sandbox.close();
			} catch {
				// Ignore sandbox teardown errors during migration/shutdown.
			}
			slot.sandbox = null;
		}
		if (slot.harness !== null) {
			await slot.harness.close(BACKGROUND_CONTEXT);
			slot.harness = null;
		}
	}

	private async resolveSlot(projectId: string): Promise<{ slot: ProjectSlot } | { error: C1Response }> {
		if (!isSafeId(projectId)) {
			return { error: { type: "error", code: "invalid_argument", message: `Invalid projectId ${projectId}` } };
		}
		const existingSlot = this.slots.get(projectId);
		if (existingSlot !== undefined) {
			if (existingSlot.harness === null && existsSync(existingSlot.dbPath)) {
				await this.openSlotFromDisk(existingSlot, false);
			}
			return { slot: existingSlot };
		}
		const dbPath = projectDbPath(this.config.dataDir, projectId);
		if (existsSync(dbPath)) {
			const slot = this.getOrCreateSlot(projectId);
			await this.openSlotFromDisk(slot, false);
			return { slot };
		}
		const fromProfile = this.profile.getProject(projectId);
		if (fromProfile !== null && fromProfile.ownerId !== this.config.ownerId) {
			return {
				error: {
					type: "project_moved",
					projectId,
					movedTo: {
						ownerId: fromProfile.ownerId,
						socket: fromProfile.ownerSocket,
						epoch: fromProfile.epoch,
					},
					message: `Project ${projectId} is owned by ${fromProfile.ownerId} at epoch ${fromProfile.epoch}`,
				},
			};
		}
		return { error: { type: "error", code: "unknown_project", message: `Unknown project ${projectId}` } };
	}

	private async resolveWritableSlot(projectId: string): Promise<{ slot: ProjectSlot } | { error: C1Response }> {
		const resolved = await this.resolveSlot(projectId);
		if ("error" in resolved) return resolved;
		const { slot } = resolved;
		if (slot.authority === null) {
			return { error: { type: "error", code: "not_active", message: "Project not loaded on this Core" } };
		}
		if (slot.authority.state === "fenced" && slot.authority.movedTo !== undefined) {
			return {
				error: {
					type: "project_moved",
					projectId,
					movedTo: slot.authority.movedTo,
					message: `Project ${projectId} moved to ${slot.authority.movedTo.ownerId} at epoch ${slot.authority.movedTo.epoch}`,
				},
			};
		}
		if (slot.authority.state !== "active" || slot.readOnly || slot.harness === null) {
			return {
				error: {
					type: "error",
					code: "authority_not_writable",
					message: `Project authority state is ${slot.authority.state} (readOnly=${slot.readOnly})`,
				},
			};
		}
		return { slot };
	}

	private async syncProfileWithPeer(peerSocket: string): Promise<void> {
		try {
			const resp = await sendCoreRequest(peerSocket, {
				type: "profile.sync",
				sourceOwnerId: this.config.ownerId,
				projects: this.profile.listProjects(),
				hosts: this.profile.listHosts(true),
				preferences: this.profile.listPreferences(true),
			});
			if (resp.type === "profile.sync.ok") {
				const remoteSocketPath = parseSshRemoteSocket(peerSocket);
				const projects =
					remoteSocketPath === null
						? resp.projects
						: resp.projects.map((proj) =>
								proj.ownerSocket === remoteSocketPath ? { ...proj, ownerSocket: peerSocket } : proj,
							);
				this.profile.mergeSync({
					projects,
					hosts: resp.hosts,
					preferences: resp.preferences,
				});
			}
		} catch {
			// Best-effort peer profile sync; handoff receipts remain authoritative.
		}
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
			case "hello": {
				const activeSlot = this.slots.get(this.activeProjectId);
				return {
					type: "hello.ok",
					ownerId: this.config.ownerId,
					projectId: this.activeProjectId,
					authority: activeSlot?.authority ?? null,
					pid: process.pid,
					modelMode: this.config.modelMode,
				};
			}

			case "projects.list":
				return {
					type: "projects.list.ok",
					activeProjectId: this.activeProjectId,
					projects: this.profile.listProjects(),
				};

			case "projects.create": {
				const name = req.name.trim();
				if (name.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Project name must not be empty" };
				}
				const projectId = req.projectId?.trim() || `proj-${randomUUID().slice(0, 8)}`;
				if (!isSafeId(projectId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid projectId ${projectId}` };
				}
				const slot = this.getOrCreateSlot(projectId);
				await this.openSlotFromDisk(slot, true);
				const summary = this.profile.upsertProject({
					projectId,
					name,
					workspacePath: req.workspacePath,
					ownerId: this.config.ownerId,
					ownerSocket: this.config.socketPath,
					epoch: slot.authority?.epoch ?? 1,
				});
				this.activeProjectId = projectId;
				return { type: "ok", data: { project: summary } };
			}

			case "project.select": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				this.activeProjectId = resolved.slot.projectId;
				return {
					type: "ok",
					data: {
						activeProjectId: this.activeProjectId,
						authority: resolved.slot.authority,
						readOnly: resolved.slot.readOnly,
					},
				};
			}

			case "hosts.list":
				return {
					type: "hosts.list.ok",
					hosts: this.profile.listHosts(false),
				};

			case "hosts.upsert": {
				const hostId = req.hostId.trim();
				const name = req.name.trim();
				const endpoint = req.endpoint.trim();
				if (!isSafeId(hostId) || name.length === 0 || endpoint.length === 0) {
					return {
						type: "error",
						code: "invalid_argument",
						message: "hostId, name, and endpoint are required",
					};
				}
				if (req.kind !== "core" && req.kind !== "executor") {
					return { type: "error", code: "invalid_argument", message: "kind must be core or executor" };
				}
				const saved = this.profile.upsertHost({
					hostId,
					name,
					kind: req.kind,
					endpoint,
					writerHostId: this.config.ownerId,
				});
				return { type: "ok", data: { host: saved } };
			}

			case "hosts.delete": {
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Removing a host requires explicit confirmation",
					};
				}
				const hostId = req.hostId.trim();
				if (!isSafeId(hostId)) {
					return { type: "error", code: "invalid_argument", message: "Invalid hostId" };
				}
				const deleted = this.profile.deleteHost(hostId, this.config.ownerId);
				return { type: "ok", data: { hostId, deleted } };
			}

			case "profile.sync": {
				const merged = this.profile.mergeSync({
					projects: req.projects,
					hosts: req.hosts,
					preferences: req.preferences,
				});
				return {
					type: "profile.sync.ok",
					ownerId: this.config.ownerId,
					projects: merged.projects,
					hosts: merged.hosts,
					preferences: merged.preferences,
				};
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
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const model = this.models.getModel(req.provider, req.modelId);
				if (model === undefined) {
					return {
						type: "error",
						code: "unknown_model",
						message: `Unknown model ${req.provider}/${req.modelId}`,
					};
				}
				const selection: ModelSelection = { provider: req.provider, modelId: req.modelId };
				const root = await resolved.slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) {
					return { type: "error", code: "internal", message: "Missing root conversation" };
				}
				await root.configure({ model: selection }, BACKGROUND_CONTEXT);
				this.defaultModel = selection;
				if (this.config.modelMode === "live") {
					this.profile.setDefaultModel(selection, this.config.ownerId);
				}
				return { type: "ok", data: { model: selection } };
			}

			case "project.status": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				if (slot.harness === null) {
					return {
						type: "project.status.ok",
						authority: slot.authority,
						readOnly: slot.readOnly,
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
				const root = await slot.harness.conversation(ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				if (root === undefined) {
					return {
						type: "project.status.ok",
						authority: slot.authority,
						readOnly: slot.readOnly,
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
				const draftDoc = await slot.harness.snapshot(C1DraftDoc, root.id, BACKGROUND_CONTEXT);
				const approvalsDoc = await slot.harness.snapshot(ApprovalsDoc, root.id, BACKGROUND_CONTEXT);
				const jobsDoc = await slot.harness.snapshot(C1JobsDoc, root.id, BACKGROUND_CONTEXT);
				const liveDoc = await slot.harness.snapshot(LiveDoc, root.id, BACKGROUND_CONTEXT);
				const agent = await root.agent(BACKGROUND_CONTEXT);
				const ctxView = await root.context(BACKGROUND_CONTEXT);
				const inspection = await slot.harness.inspect(BACKGROUND_CONTEXT);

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
					authority: slot.authority,
					readOnly: slot.readOnly,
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
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const root = await resolved.slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1DraftDoc, root.id);
					doc.text = req.text;
					doc.updatedAtMs = Date.now();
				}, BACKGROUND_CONTEXT);
				return { type: "ok", data: { draft: req.text } };
			}

			case "work.submit": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);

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
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Stopping active work requires explicit confirmation",
					};
				}
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);
				await root.abort(BACKGROUND_CONTEXT);
				return { type: "ok", data: { aborted: true } };
			}

			case "approval.decide": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const harness = slot.harness;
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
					if (entry.epoch !== slot.authority?.epoch) {
						return {
							ok: false as const,
							code: "stale_epoch",
							message: `Approval entry epoch ${entry.epoch} does not match current epoch ${slot.authority?.epoch}`,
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
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);
				await root.commit(async (tx) => {
					const agentDoc = await tx.doc(AgentDoc, root.id);
					agentDoc.extensions = [...req.extensions];
				}, BACKGROUND_CONTEXT);
				return { type: "ok", data: { extensions: [...req.extensions] } };
			}

			case "fs.read": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const hello = await this.execClient.hello();
				const content = await this.execClient.fsRead({
					projectId: req.projectId,
					epoch: resolved.slot.authority?.epoch ?? 1,
					path: req.path,
					hello,
				});
				return { type: "ok", data: { path: req.path, content } };
			}

			case "project.move": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const current = slot.authority;
				if (current === null) return { type: "error", code: "internal", message: "Missing authority" };
				const newEpoch = current.epoch + 1;
				const existingMeta = this.profile.getProject(req.projectId);
				const projectName = existingMeta?.name ?? this.config.projectName ?? req.projectId;
				const workspacePath = existingMeta?.workspacePath ?? this.config.workspacePath ?? process.cwd();

				slot.authority = updateAuthoritySync(slot.dbPath, "freezing");
				await this.closeSlotHarness(slot);
				const snapshot = checkpointAndReadSnapshotSync(slot.dbPath);

				const stageResp = await sendCoreRequest(req.targetSocket, {
					type: "transfer.stage",
					projectId: req.projectId,
					projectName,
					workspacePath,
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

				slot.authority = updateAuthoritySync(slot.dbPath, "fenced", {
					movedTo: {
						ownerId: req.targetOwnerId,
						socket: req.targetSocket,
						epoch: newEpoch,
					},
				});
				this.profile.upsertProject({
					projectId: req.projectId,
					name: projectName,
					workspacePath,
					ownerId: req.targetOwnerId,
					ownerSocket: req.targetSocket,
					epoch: newEpoch,
				});
				slot.lock.release();
				slot.readOnly = true;
				await this.openSlotHarness(slot, true);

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

				await this.syncProfileWithPeer(req.targetSocket);

				return {
					type: "ok",
					data: {
						projectId: req.projectId,
						previousEpoch: current.epoch,
						newEpoch,
						movedTo: slot.authority.movedTo,
					},
				};
			}

			case "transfer.stage": {
				if (!isSafeId(req.projectId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid projectId ${req.projectId}` };
				}
				const slot = this.getOrCreateSlot(req.projectId);
				if (slot.harness !== null && !slot.readOnly) {
					return { type: "error", code: "already_active", message: "Destination Core already has project open" };
				}
				if (slot.harness !== null) {
					await this.closeSlotHarness(slot);
				}
				const bytes = Buffer.from(req.sqliteBase64, "base64");
				slot.authority = stageSnapshotSync(
					slot.dbPath,
					req.projectId,
					req.newEpoch,
					this.config.ownerId,
					bytes,
					req.sha256,
				);
				slot.stagedMeta = {
					name: req.projectName ?? this.config.projectName ?? req.projectId,
					workspacePath: req.workspacePath ?? this.config.workspacePath ?? process.cwd(),
				};
				return { type: "ok", data: { state: slot.authority.state, epoch: slot.authority.epoch } };
			}

			case "transfer.activate": {
				if (!isSafeId(req.projectId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid projectId ${req.projectId}` };
				}
				const slot = this.getOrCreateSlot(req.projectId);
				const staged = readAuthoritySync(slot.dbPath);
				if (staged === null || staged.state !== "staging" || staged.epoch !== req.newEpoch) {
					return {
						type: "error",
						code: "invalid_stage",
						message: `Cannot activate: staged authority is ${JSON.stringify(staged)}, expected staging@${req.newEpoch}`,
					};
				}
				slot.lock.acquire(this.config.ownerId);
				slot.authority = updateAuthoritySync(slot.dbPath, "active", {
					epoch: req.newEpoch,
					ownerId: this.config.ownerId,
				});
				const meta = slot.stagedMeta;
				this.profile.upsertProject({
					projectId: req.projectId,
					name: meta?.name ?? this.config.projectName ?? req.projectId,
					workspacePath: meta?.workspacePath ?? this.config.workspacePath ?? process.cwd(),
					ownerId: this.config.ownerId,
					ownerSocket: this.config.socketPath,
					epoch: req.newEpoch,
				});
				slot.readOnly = false;
				this.activeProjectId = req.projectId;
				await this.openSlotHarness(slot, false);
				slot.harness?.resume();
				return { type: "ok", data: { state: slot.authority.state, epoch: slot.authority.epoch } };
			}

			case "shutdown":
				setImmediate(() => {
					void this.stop().then(() => process.exit(0));
				});
				return { type: "ok" };
		}
	}
}
