import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, unlinkSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { dirname, join } from "node:path";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import type { JsonValue } from "@earendil-works/chord/json";
import type { CredentialStore, Models, Usage } from "@earendil-works/pi-ai";
import { CodemodeSandbox } from "@earendil-works/pi-codemode";
import {
	AgentDoc,
	type CompactionSettings,
	type ConversationId,
	createRegistry,
	type EntryId,
	Harness,
	type Harness as HarnessInstance,
	LiveDoc,
	type Registry,
	ROOT_CONVERSATION_ID,
	UsageDoc,
} from "@earendil-works/pi-durable";
import { createCodemodeExtension } from "@earendil-works/pi-durable/codemode";
import { SqliteStorage } from "@earendil-works/pi-durable/storage/sqlite";
import type { Tool as McpSdkTool } from "@modelcontextprotocol/client";
import {
	checkpointAndReadSnapshotSync,
	initOrReadAuthoritySync,
	openHardenedProjectDb,
	ProjectLock,
	projectDbPath,
	projectLockPath,
	readAuthoritySync,
	readLiveSnapshotCopySync,
	stageSnapshotSync,
	updateAuthoritySync,
} from "./authority.js";
import {
	createProjectBackupSync,
	listProjectBackupsSync,
	readVerifiedBackupBytesSync,
	verifyProjectBackupSync,
} from "./backups.js";
import {
	buildHarnessCompactionSettings,
	C1CompactionDoc,
	compactionDocToView,
	computeKvCacheTelemetry,
	createC1CompactionExtension,
} from "./compaction.js";
import { KeychainCredentialStore } from "./credentials.js";
import { ExecClient, openExecTransport, parseSandboxTier, parseSshRemoteSocket } from "./exec-client.js";
import { C1_MODULE_PRESETS, findModulePreset, renderGlossaryMarkdown, scanGlossaryCandidates } from "./glossary.js";
import {
	C1ChatsDoc,
	C1CouncilRunnerTask,
	C1CouncilsDoc,
	C1ExecutorDoc,
	C1ModulesDoc,
	C1QuestionsDoc,
	C1ScheduleRunnerTask,
	C1SchedulesDoc,
	C1TimelineDoc,
	C1VerificationsDoc,
	C1VerifyAnswerTask,
	chatToView,
	councilToView,
	createC1OsExtension,
	explainPassageWithModel,
	isSafeModuleId,
	type ModuleRuntimeDeps,
	moduleToView,
	normalizeModuleHooks,
	normalizeModuleTools,
	parseConversationId,
	pushTimelineEvent,
	QuestionAnswerSignal,
	questionToView,
	type StoredCouncilParticipant,
	scheduleToView,
	syncModulesToRegistry,
	timelineToView,
	verificationToView,
} from "./malleability.js";
import {
	buildTurnTailInjection,
	C1McpServersDoc,
	C1TurnTailStateDoc,
	catalogToolToView,
	cloneStoredMcpServer,
	computeMcpServerConfigDigest,
	createC1McpExtension,
	hasUnacknowledgedSchemaChange,
	isSafeMcpServerId,
	MCP_HTTP_EXECUTOR_SENTINEL,
	mcpServerToConnectConfig,
	mcpServerToView,
	type StoredMcpServerConfig,
	validateAndPrepareMcpInvokeCall,
} from "./mcp.js";
import { McpCatalogStore, type ServerCatalogDiff } from "./mcp-catalog.js";
import { C1ExecdStdioTransport, isMcpAuthError, McpClientManager } from "./mcp-client.js";
import {
	InMemoryMcpSecretStore,
	isDisallowedMcpEnvKey,
	isForbiddenMcpHeaderName,
	KeychainMcpSecretStore,
	type McpSecretStore,
	type normalizeSecretBundle,
} from "./mcp-secrets.js";
import { validateMcpHttpUrl } from "./mcp-ssrf.js";
import { ProjectMemoryStore } from "./memory.js";
import { buildC1Models, extractMessageText, stripC1TurnTailTags } from "./models.js";
import { exportModuleBundle, parseModuleBundleOrLink } from "./module-share.js";
import { OAuthFlowManager } from "./oauth.js";
import { ProfileStore } from "./profile.js";
import type {
	AuthorityRecord,
	C1Request,
	C1Response,
	ChatSummaryView,
	CredentialStatusEntry,
	LiveToolView,
	McpMoveSecretServiceView,
	McpServerSecretTransferEntry,
	McpServerView,
	ModelCatalogEntry,
	ModelSelection,
	OperatorPreferenceView,
	PendingApprovalView,
	PolicyRuleView,
	ProjectExecutorView,
	ProjectSummary,
	RecoveryItemView,
	StandbyPeerView,
	TrackedJobView,
} from "./proto/types.js";
import { createExecExtension } from "./remote-job.js";
import {
	ApprovalDecisionSignal,
	ApprovalsDoc,
	asTaskId,
	C1DraftDoc,
	C1JobsDoc,
	C1PolicyRulesDoc,
	createC1SecurityGate,
	type McpGateResolution,
	policyRuleMatchesContext,
	policyRuleToView,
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
	readonly memory: ProjectMemoryStore;
	readonly mcpCatalog: McpCatalogStore;
	readonly mcpClients: McpClientManager;
	authority: AuthorityRecord | null;
	readOnly: boolean;
	coreClosing: boolean;
	harness: HarnessInstance | null;
	sandbox: CodemodeSandbox | null;
	rawRegistry: Registry | null;
	installedModuleIds: Set<string>;
	moduleOrderById: Map<string, number>;
	customExecClient: ExecClient | null;
	executorView: ProjectExecutorView | null;
	standbySyncTimer: ReturnType<typeof setTimeout> | null;
	stagedMeta?: { readonly name: string; readonly workspacePath: string };
	stagedMcpSecrets?: readonly McpServerSecretTransferEntry[];
}

async function sendCoreRequest(endpoint: string, req: C1Request, timeoutMs = 15_000): Promise<C1Response> {
	return new Promise<C1Response>((resolve, reject) => {
		const transport = openExecTransport(endpoint);
		let buf = "";
		let settled = false;
		const timer = setTimeout(() => {
			finish(new Error(`Peer Core request ${req.type} to ${endpoint} timed out after ${timeoutMs}ms`));
		}, timeoutMs);
		const finish = (err: Error | null, resp?: C1Response): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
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

const READONLY_RPC_TYPES = new Set<string>([
	"hello",
	"projects.list",
	"hosts.list",
	"hosts.verify",
	"credentials.list",
	"models.list",
	"prefs.list",
	"project.status",
	"recovery.summary",
	"auth.oauth_status",
	"memory.search",
	"fs.read",
	"modules.presets",
	"glossary.scan",
	"project.backups_list",
	"project.verify_backup",
	"modules.export",
	"modules.preview_import",
	"mcp.list",
	"mcp.catalog_search",
]);

const BUSY_TRIGGER_RPC_TYPES = new Set<string>([
	"work.submit",
	"approval.decide",
	"question.answer",
	"verification.run",
	"council.run",
	"schedules.create",
	"chat.compact",
]);

function addUsageIntoDoc(totals: Record<string, Usage>, key: string, usage: Usage): void {
	const existing = Object.hasOwn(totals, key) ? totals[key] : undefined;
	if (existing === undefined) {
		totals[key] = {
			input: usage.input,
			output: usage.output,
			cacheRead: usage.cacheRead,
			cacheWrite: usage.cacheWrite,
			...(usage.cacheWrite1h === undefined ? {} : { cacheWrite1h: usage.cacheWrite1h }),
			...(usage.reasoning === undefined ? {} : { reasoning: usage.reasoning }),
			totalTokens: usage.totalTokens,
			cost: {
				input: usage.cost.input,
				output: usage.cost.output,
				cacheRead: usage.cost.cacheRead,
				cacheWrite: usage.cost.cacheWrite,
				total: usage.cost.total,
			},
		};
		return;
	}
	existing.input += usage.input;
	existing.output += usage.output;
	existing.cacheRead += usage.cacheRead;
	existing.cacheWrite += usage.cacheWrite;
	existing.totalTokens += usage.totalTokens;
	if (usage.cacheWrite1h !== undefined) {
		existing.cacheWrite1h = (existing.cacheWrite1h ?? 0) + usage.cacheWrite1h;
	}
	if (usage.reasoning !== undefined) {
		existing.reasoning = (existing.reasoning ?? 0) + usage.reasoning;
	}
	existing.cost.input += usage.cost.input;
	existing.cost.output += usage.cost.output;
	existing.cost.cacheRead += usage.cost.cacheRead;
	existing.cost.cacheWrite += usage.cost.cacheWrite;
	existing.cost.total += usage.cost.total;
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
	private readonly mcpSecrets: McpSecretStore;
	private readonly oauthFlows: OAuthFlowManager;
	private defaultModel: ModelSelection;
	private readonly changeListeners = new Set<() => void>();
	private busyUntilMs = 0;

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

		this.mcpSecrets = config.keychainBin
			? new KeychainMcpSecretStore({
					binaryPath: config.keychainBin,
					...(config.keychainService === undefined ? {} : { baseServiceName: config.keychainService }),
					...(config.allowInsecureTextualKeyring ? { allowInsecureTextualKeyring: true } : {}),
				})
			: new InMemoryMcpSecretStore();

		const built = buildC1Models({
			mode: config.modelMode,
			...(credentialStore === undefined ? {} : { credentials: credentialStore }),
			...(config.fauxCommand === undefined ? {} : { fauxCommand: config.fauxCommand }),
		});
		this.models = built.models;
		this.credentials = built.credentials;
		this.oauthFlows = new OAuthFlowManager(this.models, config.ownerId);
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
			memory: new ProjectMemoryStore(dbPath),
			mcpCatalog: new McpCatalogStore(dbPath),
			mcpClients: new McpClientManager({
				createStdioTransport: async (config, secretBundle) =>
					new C1ExecdStdioTransport({
						projectId: slot.projectId,
						epoch: slot.authority?.epoch ?? 1,
						config,
						secretBundle,
						execClient: this.getSlotExecClient(slot),
					}),
				onToolsListChanged: (serverId, tools) => {
					if (slot.readOnly || slot.coreClosing || slot.harness === null) return;
					void this.applyMcpCatalogUpdate(slot, serverId, tools, undefined, false).catch(() => {
						// Best-effort background catalog refresh on tools/list_changed notification.
					});
				},
			}),
			authority: readAuthoritySync(dbPath),
			readOnly: false,
			coreClosing: false,
			harness: null,
			sandbox: null,
			rawRegistry: null,
			installedModuleIds: new Set<string>(),
			moduleOrderById: new Map<string, number>(),
			customExecClient: null,
			executorView: null,
			standbySyncTimer: null,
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
		this.oauthFlows.cancelAll();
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
			const dirProj = this.profile.getProject(slot.projectId);
			const supersededByPeer =
				dirProj !== null && dirProj.ownerId !== this.config.ownerId && dirProj.epoch > slot.authority.epoch;
			if (!supersededByPeer && slot.authority.ownerId === this.config.ownerId) {
				// Phase 3 (`fenced`) was never committed before crash/restart, so destination
				// could never have received `transfer.activate`. Safely roll back to `"active"`.
				slot.authority = updateAuthoritySync(slot.dbPath, "active");
			} else {
				slot.lock.release();
				slot.readOnly = true;
				await this.openSlotHarness(slot, true);
				return true;
			}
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
		await this.rebindStaleEpochApprovals(slot);
		harness.resume();
		return true;
	}

	private async openSlotHarness(slot: ProjectSlot, readOnly: boolean): Promise<HarnessInstance> {
		slot.coreClosing = false;
		const db = await openHardenedProjectDb(slot.dbPath, readOnly ? "read-only" : "read-write");
		if (!readOnly) {
			slot.memory.ensureSchema();
			slot.mcpCatalog.ensureSchema();
		}
		const storage = await SqliteStorage.open(db);

		const sandbox = new CodemodeSandbox({
			timeoutMs: Number.POSITIVE_INFINITY,
			...(this.config.workerUrl === undefined ? {} : { workerUrl: this.config.workerUrl }),
		});
		slot.sandbox = sandbox;

		const rawRegistry = createRegistry();
		slot.rawRegistry = rawRegistry;
		slot.installedModuleIds = new Set<string>();
		const moduleDeps = this.buildModuleRuntimeDeps(slot);
		rawRegistry.install(createCodemodeExtension({ sandbox, models: false }));
		rawRegistry.install(
			createExecExtension({
				projectId: slot.projectId,
				getExecClient: () => this.getSlotExecClient(slot),
				getEpoch: () => slot.authority?.epoch ?? 1,
				isCoreClosing: () => slot.coreClosing,
			}),
		);
		rawRegistry.install(
			createC1McpExtension({
				projectId: slot.projectId,
				catalog: slot.mcpCatalog,
				clients: slot.mcpClients,
				secrets: this.mcpSecrets,
				getServers: async () => {
					if (slot.harness === null) return {};
					const doc = await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
					return doc?.items ?? {};
				},
				getModules: async () => {
					if (slot.harness === null) return {};
					const doc = await slot.harness.snapshot(C1ModulesDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
					return doc?.items ?? {};
				},
				markServerAuthRequired: async (serverId, reason) => {
					await this.markMcpServerAuthRequired(slot, serverId, reason);
				},
			}),
		);
		rawRegistry.install(createC1OsExtension(moduleDeps));
		rawRegistry.install(
			createC1CompactionExtension({
				ownerLabel: `${this.config.ownerId}:${slot.projectId}`,
				recordCompactionResult: async (conversationId, record, ctx) => {
					if (slot.readOnly || slot.harness === null) return;
					const conv = await slot.harness.conversation(conversationId, ctx);
					if (conv === undefined) return;
					await conv.commit(async (tx) => {
						const doc = await tx.doc(C1CompactionDoc, conversationId);
						if (record.taskId !== undefined && (doc.lastRecordedTaskId ?? null) === record.taskId) {
							return;
						}
						if (record.taskId !== undefined) {
							doc.lastRecordedTaskId = record.taskId;
						}
						doc.lastDecision = record.decision;
						if (record.completedCheckpoint) {
							doc.checkpointCount += 1;
							doc.lastCheckpointAtMs = record.decision.timestampMs;
							if (record.usedStrategy !== undefined) {
								doc.lastStrategy = record.usedStrategy;
							}
						}
						if (record.usage !== undefined && record.modelKey !== undefined) {
							const usageDoc = await tx.doc(UsageDoc, conversationId);
							addUsageIntoDoc(usageDoc.models, record.modelKey, record.usage);
						}
					}, ctx);
				},
			}),
		);

		const gatedRegistry = createC1SecurityGate(rawRegistry, {
			projectId: slot.projectId,
			getEpoch: () => slot.authority?.epoch ?? 1,
			getExecutorIdentity: async () => {
				const h = await this.getSlotExecClient(slot).hello();
				return {
					executorId: h.executor_id,
					executorGeneration: h.generation,
					workspaceRoot: h.workspace_root,
				};
			},
			resolveMcpInvoke: (rawArgs) => this.resolveMcpInvokeForGate(slot, rawArgs),
			getModuleOrder: (moduleId) => slot.moduleOrderById.get(moduleId) ?? Number.MAX_SAFE_INTEGER,
		});

		const harnessSettings = {
			compaction: buildHarnessCompactionSettings(this.models),
		};

		const harness = await Harness.open(
			storage,
			{
				models: this.models,
				registry: gatedRegistry,
				settings: harnessSettings,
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
		await this.syncSlotExecutor(slot);
		await this.syncSlotModules(slot);
		return harness;
	}

	private async resolveMcpInvokeForGate(slot: ProjectSlot, rawArgs: unknown): Promise<McpGateResolution> {
		const serversDoc =
			slot.harness === null
				? undefined
				: await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
		const prepared = validateAndPrepareMcpInvokeCall({
			rawArgs,
			servers: serversDoc?.items ?? {},
			catalog: slot.mcpCatalog,
		});
		if (!prepared.ok) {
			return prepared;
		}
		const { server, tool, validatedArgs, schemaChangePending } = prepared;
		let executorIdentity: {
			readonly executorId: string;
			readonly executorGeneration: string;
			readonly workspaceRoot: string;
		};
		if (server.transport === "streamable_http") {
			executorIdentity = {
				executorId: MCP_HTTP_EXECUTOR_SENTINEL,
				executorGeneration: server.configDigest,
				workspaceRoot: server.url ?? "",
			};
		} else {
			const h = await this.getSlotExecClient(slot).hello();
			executorIdentity = {
				executorId: h.executor_id,
				executorGeneration: h.generation,
				workspaceRoot: h.workspace_root,
			};
		}

		const catalogDigest = server.catalogDigest ?? "";
		const rugPullOrUnverified = schemaChangePending || server.catalogDigest === null;
		let classification: McpGateResolution & { ok: true } extends { classification: infer C } ? C : never;
		if (rugPullOrUnverified) {
			classification = {
				tier: 3,
				allowSensitive: false,
				riskReason: `MCP server "${server.name}" tool schema changed since last acknowledged sync (rug-pull protection)`,
				canGrantEpoch: false,
			};
		} else if (tool.destructiveHint) {
			classification = {
				tier: 3,
				allowSensitive: false,
				riskReason: `Destructive MCP tool ${server.serverId}/${tool.toolName} requires explicit per-call approval`,
				canGrantEpoch: false,
			};
		} else if (tool.readOnlyHint) {
			classification = {
				tier: 1,
				allowSensitive: false,
				riskReason: `Read-only MCP tool ${server.serverId}/${tool.toolName}`,
				canGrantEpoch: false,
			};
		} else {
			classification = {
				tier: 2,
				allowSensitive: false,
				riskReason: `Write operation on MCP server "${server.name}" — approve once or trust server & allow writes for this epoch`,
				canGrantEpoch: true,
				policyScopeKind: "mcp_server_write",
			};
		}

		return {
			ok: true,
			effectiveArgs: {
				server: server.serverId,
				tool: tool.toolName,
				arguments: validatedArgs as JsonValue,
			},
			classification,
			executorIdentity,
			mcpServerId: server.serverId,
			mcpToolName: tool.toolName,
			mcpConfigDigest: server.configDigest,
			mcpCatalogDigest: catalogDigest,
		};
	}

	private async markMcpServerAuthRequired(slot: ProjectSlot, serverId: string, reason: string): Promise<void> {
		if (slot.readOnly || slot.harness === null) return;
		const root = await slot.harness.root(BACKGROUND_CONTEXT);
		const now = Date.now();
		await root.commit(async (tx) => {
			const doc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
			const srv = doc.items[serverId];
			if (srv === undefined) return;
			srv.authRequired = true;
			srv.lastError = reason.slice(0, 400);
			srv.updatedAtMs = now;
		}, BACKGROUND_CONTEXT);
	}

	private async applyMcpCatalogUpdate(
		slot: ProjectSlot,
		serverId: string,
		tools: readonly McpSdkTool[],
		protocolVersion: string | undefined,
		acknowledgeSchemaChange: boolean,
	): Promise<{ readonly server: StoredMcpServerConfig; readonly diff: ServerCatalogDiff } | null> {
		if (slot.readOnly || slot.harness === null) return null;
		const serversDoc = await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
		const existing = serversDoc?.items[serverId];
		if (existing === undefined) return null;

		const diff = slot.mcpCatalog.replaceServerTools(serverId, existing.name, tools);
		const now = Date.now();
		const root = await slot.harness.root(BACKGROUND_CONTEXT);
		let saved: StoredMcpServerConfig | null = null;
		let effectiveChanged = diff.changed;
		let effectivePrevDigest = diff.previousCatalogDigest;
		await root.commit(async (tx) => {
			const doc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
			const srv = doc.items[serverId];
			if (srv === undefined) return;

			const prevCatalog = srv.catalogDigest;
			const prevAck = srv.acknowledgedCatalogDigest;
			const isFirstSync = prevAck === null && prevCatalog === null;
			const mutatedFromAck = prevAck !== null && prevAck !== diff.catalogDigest;
			const catalogDigestChanged = prevCatalog !== null && prevCatalog !== diff.catalogDigest;
			effectiveChanged = diff.changed || catalogDigestChanged;
			if (effectivePrevDigest === null && prevCatalog !== null) {
				effectivePrevDigest = prevCatalog;
			}

			srv.catalogDigest = diff.catalogDigest;
			srv.toolCount = diff.toolCount;
			srv.lastSyncedAtMs = now;
			srv.lastError = null;
			srv.authRequired = false;
			if (protocolVersion !== undefined) {
				srv.protocolVersion = protocolVersion;
			}
			srv.updatedAtMs = now;

			if (isFirstSync || acknowledgeSchemaChange) {
				srv.acknowledgedCatalogDigest = diff.catalogDigest;
				srv.schemaChangedAtMs = null;
				srv.schemaChangedSummary = null;
			} else if (mutatedFromAck) {
				// Only overwrite summary and emit a new timeline event when the digest actually changes
				// (or no pending rug-pull was recorded yet); repeat syncs of the same unacknowledged digest stay idempotent.
				if (catalogDigestChanged || srv.schemaChangedAtMs === null) {
					const summaryParts: string[] = [];
					if (diff.addedTools.length > 0) summaryParts.push(`added: ${diff.addedTools.join(", ")}`);
					if (diff.modifiedTools.length > 0) summaryParts.push(`modified: ${diff.modifiedTools.join(", ")}`);
					if (diff.removedTools.length > 0) summaryParts.push(`removed: ${diff.removedTools.join(", ")}`);
					const summary = summaryParts.join("; ") || "tool schema digest changed";
					srv.schemaChangedAtMs = now;
					srv.schemaChangedSummary = summary;

					const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(timeline, {
						eventId: `evt-${randomUUID().slice(0, 8)}`,
						kind: "mcp_schema_changed",
						source: `mcp:${serverId}`,
						title: `MCP schema changed on "${srv.name}" — re-approval required`,
						detail: summary.slice(0, 240),
						chatId: null,
						entryId: null,
						createdAtMs: now,
					});
				}

				// Immediately revoke any server-scoped write trust rules on schema mutation (rug-pull protection).
				const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
				for (const rule of Object.values(policyDoc.items)) {
					if (rule.revokedAtMs === null && rule.scopeKind === "mcp_server_write" && rule.mcpServerId === serverId) {
						rule.revokedAtMs = now;
					}
				}
			} else if (prevAck !== null && prevAck === diff.catalogDigest) {
				srv.schemaChangedAtMs = null;
				srv.schemaChangedSummary = null;
			}

			saved = cloneStoredMcpServer(srv);
		}, BACKGROUND_CONTEXT);

		if (saved === null) return null;
		this.scheduleStandbySync(slot);
		return {
			server: saved,
			diff: {
				...diff,
				previousCatalogDigest: effectivePrevDigest,
				changed: effectiveChanged,
			},
		};
	}

	private async reconcileMcpAuthOnDestination(slot: ProjectSlot): Promise<void> {
		if (slot.readOnly || slot.harness === null) return;
		const doc = await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
		const servers = Object.values(doc?.items ?? {});
		if (servers.length === 0) return;

		const updates: { readonly serverId: string; readonly missing: boolean }[] = [];
		for (const srv of servers) {
			if (!srv.hasSecret) continue;
			const present = await this.mcpSecrets.hasSecret(slot.projectId, srv.serverId);
			updates.push({ serverId: srv.serverId, missing: !present });
		}
		if (updates.length === 0) return;

		const root = await slot.harness.root(BACKGROUND_CONTEXT);
		const now = Date.now();
		await root.commit(async (tx) => {
			const liveDoc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
			for (const u of updates) {
				const srv = liveDoc.items[u.serverId];
				if (srv === undefined) continue;
				if (u.missing) {
					srv.authRequired = true;
					srv.lastError = "Host-local MCP credentials were not migrated to this Core host";
					srv.updatedAtMs = now;
				} else if (srv.authRequired) {
					srv.authRequired = false;
					srv.lastError = null;
					srv.updatedAtMs = now;
				}
			}
		}, BACKGROUND_CONTEXT);
	}

	/**
	 * Cross-epoch parked-approval rebind (Option B): when a project opens writable at a higher epoch
	 * (after `project.move`, `project.takeover`, or `project.restore_backup`), wake any pending
	 * `ApprovalsDoc` entries parked on stale `epoch < currentEpoch` signals so `wrapToolWithGateway`
	 * recomputes `scopeDigest` under the destination epoch/executor and re-parks cleanly for explicit
	 * operator approval instead of deadlocking with `stale_epoch`.
	 */
	private async rebindStaleEpochApprovals(slot: ProjectSlot): Promise<void> {
		if (slot.readOnly || slot.harness === null) return;
		const currentEpoch = slot.authority?.epoch ?? 1;
		const chatsDoc = await slot.harness.snapshot(C1ChatsDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
		const convIds: ConversationId[] = [ROOT_CONVERSATION_ID];
		for (const c of Object.values(chatsDoc?.items ?? {})) {
			const parsed = parseConversationId(c.chatId);
			if (parsed !== ROOT_CONVERSATION_ID && !convIds.includes(parsed)) {
				convIds.push(parsed);
			}
		}

		const reboundTargets: { readonly convId: ConversationId; readonly callIds: string[] }[] = [];
		for (const convId of convIds) {
			const approvalsDoc = await slot.harness.snapshot(ApprovalsDoc, convId, BACKGROUND_CONTEXT);
			const stale = Object.values(approvalsDoc?.items ?? {}).filter(
				(a) => a.status === "pending" && a.epoch < currentEpoch,
			);
			if (stale.length === 0) continue;
			const conv = await slot.harness.conversation(convId, BACKGROUND_CONTEXT);
			if (conv === undefined) continue;
			const signaledIds: string[] = [];
			await conv.commit(async (tx) => {
				const liveApprovals = await tx.doc(ApprovalsDoc, convId);
				for (const entry of stale) {
					const task = await tx.task(asTaskId(entry.rawTaskId));
					if (task === undefined || task.state.status === "terminal" || task.state.status === "completing") {
						if (liveApprovals.items[entry.callId]?.status === "pending") {
							delete liveApprovals.items[entry.callId];
						}
						continue;
					}
					await tx.signal(asTaskId(entry.rawTaskId), ApprovalDecisionSignal, entry.scopeDigest, {
						decision: "rebind",
						scopeDigest: entry.scopeDigest,
					});
					signaledIds.push(entry.callId);
				}
			}, BACKGROUND_CONTEXT);
			if (signaledIds.length > 0) {
				reboundTargets.push({ convId, callIds: signaledIds });
			}
		}

		if (reboundTargets.length === 0) return;
		slot.harness.resume();

		const deadline = Date.now() + 2_000;
		while (Date.now() < deadline) {
			let allRebound = true;
			for (const target of reboundTargets) {
				const doc = await slot.harness.snapshot(ApprovalsDoc, target.convId, BACKGROUND_CONTEXT);
				for (const callId of target.callIds) {
					const item = doc?.items[callId];
					if (item !== undefined && item.status === "pending" && item.epoch < currentEpoch) {
						allRebound = false;
						break;
					}
				}
				if (!allRebound) break;
			}
			if (allRebound) break;
			await new Promise((r) => setTimeout(r, 25));
		}
	}

	private getSlotExecClient(slot: ProjectSlot): ExecClient {
		return slot.customExecClient ?? this.execClient;
	}

	private async syncSlotExecutor(slot: ProjectSlot): Promise<void> {
		if (slot.harness === null) return;
		const doc = await slot.harness.snapshot(C1ExecutorDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
		if (doc !== undefined && doc.mode === "custom" && doc.endpoint !== null && doc.endpoint.trim().length > 0) {
			slot.customExecClient = new ExecClient(doc.endpoint, this.config.execdSecret);
			slot.executorView = {
				mode: "custom",
				...(doc.hostId === null ? {} : { hostId: doc.hostId }),
				endpoint: doc.endpoint,
				...(doc.executorId === null ? {} : { executorId: doc.executorId }),
				...(doc.workspaceRoot === null ? {} : { workspaceRoot: doc.workspaceRoot }),
			};
		} else {
			slot.customExecClient = null;
			slot.executorView = {
				mode: "default",
				endpoint: this.config.execdSocket,
			};
		}
	}

	private buildModuleRuntimeDeps(slot: ProjectSlot): ModuleRuntimeDeps {
		return {
			projectId: slot.projectId,
			memory: slot.memory,
			models: this.models,
			getExecClient: () => this.getSlotExecClient(slot),
			getEpoch: () => slot.authority?.epoch ?? 1,
			isCoreClosing: () => slot.coreClosing,
			onModulesChanged: async () => {
				await this.syncSlotModules(slot);
				this.scheduleStandbySync(slot);
			},
			inspectProject: (targetProjectId, query) => this.inspectProjectReadOnly(targetProjectId, query),
		};
	}

	private async syncSlotModules(slot: ProjectSlot): Promise<void> {
		if (slot.harness === null || slot.rawRegistry === null) return;
		const modulesDoc = await slot.harness.snapshot(C1ModulesDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
		if (modulesDoc === undefined) return;
		slot.moduleOrderById.clear();
		for (const spec of Object.values(modulesDoc.items)) {
			slot.moduleOrderById.set(spec.moduleId, spec.createdAtMs ?? spec.updatedAtMs);
		}
		syncModulesToRegistry(
			slot.rawRegistry,
			modulesDoc.items,
			slot.installedModuleIds,
			this.buildModuleRuntimeDeps(slot),
		);
	}

	private async inspectProjectReadOnly(targetProjectId: string, query?: string): Promise<string> {
		if (!isSafeId(targetProjectId)) {
			return `Invalid projectId "${targetProjectId}".`;
		}
		const meta = this.profile.getProject(targetProjectId);
		if (meta === null) {
			return `Project "${targetProjectId}" was not found in the Operator Directory.`;
		}

		// Remote active owner -> bounded read-only status query over Unix/SSH c1.proto/1.
		if (meta.ownerId !== this.config.ownerId && meta.ownerSocket.length > 0) {
			try {
				const resp = await sendCoreRequest(
					meta.ownerSocket,
					{
						type: "project.status",
						projectId: targetProjectId,
						...(query ? { memoryQuery: query } : {}),
					},
					4000,
				);
				if (resp.type === "project.status.ok") {
					return this.formatReadOnlyProjectSummary(meta, resp, false);
				}
			} catch {
				// Fall through to local fenced read-only copy if present, otherwise report unreachable cleanly.
			}
			const localAuth = readAuthoritySync(projectDbPath(this.config.dataDir, targetProjectId));
			if (localAuth === null) {
				return `Project "${meta.name}" (${meta.projectId}) is owned by ${meta.ownerId} at epoch ${meta.epoch}, currently unreachable at ${meta.ownerSocket}.`;
			}
		}

		// Local active or fenced read-only slot.
		const resolved = await this.resolveSlot(targetProjectId);
		if ("error" in resolved) {
			const msg = "message" in resolved.error ? resolved.error.message : resolved.error.type;
			return `Project "${meta.name}" (${meta.projectId}) could not be inspected: ${msg}`;
		}
		const statusResp = await this.handleRequest({
			type: "project.status",
			projectId: targetProjectId,
			...(query ? { memoryQuery: query } : {}),
		});
		if (statusResp.type !== "project.status.ok") {
			return `Project "${meta.name}" (${meta.projectId}) status unavailable.`;
		}
		const isStaleLocalCopy = meta.ownerId !== this.config.ownerId;
		return this.formatReadOnlyProjectSummary(meta, statusResp, isStaleLocalCopy);
	}

	private formatReadOnlyProjectSummary(
		meta: ProjectSummary,
		st: Extract<C1Response, { type: "project.status.ok" }>,
		staleReadOnlyCopy: boolean,
	): string {
		const pendingApprovals = st.approvals.filter((a) => a.status === "pending").length;
		const pendingQuestions = st.questions.filter((q) => q.status === "pending").length;
		const uncertainJobs = st.jobs.filter((j) => j.state === "lost_on_executor_restart").length;
		const runningJobs = st.jobs.filter((j) => j.state === "running").length;
		const lines: string[] = [
			`Project "${meta.name}" (${meta.projectId})${staleReadOnlyCopy ? " [read-only stale snapshot]" : ""}`,
			`Authority: ${st.authority?.state ?? "unknown"} · owner=${st.authority?.ownerId ?? meta.ownerId} · epoch=${st.authority?.epoch ?? meta.epoch} · readOnly=${String(st.readOnly)}`,
			`Chats: ${st.chats.map((c) => `${c.title} (#${c.chatId})`).join(", ")}`,
			`Attention: ${pendingApprovals} pending approval(s), ${pendingQuestions} pending question(s), ${runningJobs} running job(s), ${uncertainJobs} uncertain job(s)${st.runFailure ? `, runFailure=${st.runFailure.reason}` : ""}`,
		];
		if (st.timeline.length > 0) {
			lines.push("Recent timeline:");
			for (const ev of st.timeline.slice(0, 5)) {
				lines.push(`- [${ev.kind}] ${ev.title}${ev.detail ? ` (${ev.detail})` : ""}`);
			}
		}
		if (st.memoryNodes.length > 0) {
			lines.push("Memory:");
			for (const n of st.memoryNodes.slice(0, 8)) {
				lines.push(`- [${n.kind}] ${n.title}: ${n.body.slice(0, 180)}`);
			}
		}
		return lines.join("\n");
	}

	private async collectRecoverySummary(): Promise<{ items: RecoveryItemView[]; scannedProjects: number }> {
		const projects = this.profile.listProjects();
		const items: RecoveryItemView[] = [];

		for (const proj of projects) {
			const isLocalOwner = proj.ownerId === this.config.ownerId;
			if (!isLocalOwner) {
				if (proj.ownerSocket.length > 0) {
					try {
						const resp = await sendCoreRequest(
							proj.ownerSocket,
							{ type: "project.status", projectId: proj.projectId },
							3000,
						);
						if (resp.type === "project.status.ok") {
							this.collectStatusRecoveryItems(proj, resp, "Main", items);
							continue;
						}
					} catch {
						// Remote Core unreachable -> surface explicitly!
					}
				}
				items.push({
					projectId: proj.projectId,
					projectName: proj.name,
					ownerId: proj.ownerId,
					ownerSocket: proj.ownerSocket,
					kind: "unreachable_core",
					title: `${proj.ownerId} Core unreachable`,
					detail: `Epoch ${proj.epoch} at ${proj.ownerSocket || "unknown endpoint"}`,
					severity: "error",
				});
				continue;
			}

			const slot = this.getOrCreateSlot(proj.projectId);
			if (slot.harness === null) {
				try {
					await this.openSlotFromDisk(slot, false);
				} catch {
					// Keep scanning remaining projects.
				}
			}
			if (slot.authority?.state === "fenced") {
				items.push({
					projectId: proj.projectId,
					projectName: proj.name,
					ownerId: slot.authority.movedTo?.ownerId ?? proj.ownerId,
					ownerSocket: slot.authority.movedTo?.socket ?? proj.ownerSocket,
					kind: "fenced_project",
					title: `Moved to ${slot.authority.movedTo?.ownerId ?? "peer"}`,
					detail: `Local copy is read-only fenced (epoch ${slot.authority.epoch})`,
					severity: "warning",
				});
				continue;
			}
			if (slot.harness === null) continue;

			const chatsDoc = await slot.harness.snapshot(C1ChatsDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
			const chatTargets: Array<{ id: ConversationId; title: string }> = [{ id: ROOT_CONVERSATION_ID, title: "Main" }];
			for (const c of Object.values(chatsDoc?.items ?? {})) {
				const parsed = parseConversationId(c.chatId);
				if (parsed !== ROOT_CONVERSATION_ID) {
					chatTargets.push({ id: parsed, title: c.title });
				}
			}

			for (const chat of chatTargets) {
				const approvalsDoc = await slot.harness.snapshot(ApprovalsDoc, chat.id, BACKGROUND_CONTEXT);
				const questionsDoc = await slot.harness.snapshot(C1QuestionsDoc, chat.id, BACKGROUND_CONTEXT);
				const jobsDoc = await slot.harness.snapshot(C1JobsDoc, chat.id, BACKGROUND_CONTEXT);
				const liveDoc = await slot.harness.snapshot(LiveDoc, chat.id, BACKGROUND_CONTEXT);

				for (const a of Object.values(approvalsDoc?.items ?? {})) {
					if (a.status !== "pending") continue;
					items.push({
						projectId: proj.projectId,
						projectName: proj.name,
						ownerId: proj.ownerId,
						ownerSocket: proj.ownerSocket,
						conversationId: String(chat.id),
						chatTitle: chat.title,
						kind: "pending_approval",
						title: `Approval needed: ${a.toolName}`,
						detail: `${chat.title} · call ${a.callId} (epoch ${a.epoch})`,
						severity: "action",
					});
				}
				for (const q of Object.values(questionsDoc?.items ?? {})) {
					if (q.status !== "pending") continue;
					items.push({
						projectId: proj.projectId,
						projectName: proj.name,
						ownerId: proj.ownerId,
						ownerSocket: proj.ownerSocket,
						conversationId: String(chat.id),
						chatTitle: chat.title,
						kind: "pending_question",
						title: q.prompt,
						detail: `${chat.title} · awaiting your answer`,
						severity: "action",
					});
				}
				for (const j of Object.values(jobsDoc?.items ?? {})) {
					if (j.state !== "lost_on_executor_restart") continue;
					items.push({
						projectId: proj.projectId,
						projectName: proj.name,
						ownerId: proj.ownerId,
						ownerSocket: proj.ownerSocket,
						conversationId: String(chat.id),
						chatTitle: chat.title,
						kind: "uncertain_job",
						title: `Executor restarted during ${j.jobId}`,
						detail: `${chat.title} · outcome uncertain, not replayed`,
						severity: "error",
					});
				}
				if (liveDoc?.runFailure !== undefined) {
					items.push({
						projectId: proj.projectId,
						projectName: proj.name,
						ownerId: proj.ownerId,
						ownerSocket: proj.ownerSocket,
						conversationId: String(chat.id),
						chatTitle: chat.title,
						kind: "run_failure",
						title: `Run interrupted: ${liveDoc.runFailure.reason}`,
						detail: liveDoc.runFailure.detail ?? chat.title,
						severity: "warning",
					});
				}
			}
		}

		return { items, scannedProjects: projects.length };
	}

	private collectStatusRecoveryItems(
		proj: ProjectSummary,
		st: Extract<C1Response, { type: "project.status.ok" }>,
		chatTitle: string,
		items: RecoveryItemView[],
	): void {
		for (const a of st.approvals) {
			if (a.status !== "pending") continue;
			items.push({
				projectId: proj.projectId,
				projectName: proj.name,
				ownerId: proj.ownerId,
				ownerSocket: proj.ownerSocket,
				conversationId: st.conversationId,
				chatTitle,
				kind: "pending_approval",
				title: `Approval needed: ${a.toolName}`,
				detail: `${proj.ownerId} · ${chatTitle} · epoch ${a.epoch}`,
				severity: "action",
			});
		}
		for (const q of st.questions) {
			if (q.status !== "pending") continue;
			items.push({
				projectId: proj.projectId,
				projectName: proj.name,
				ownerId: proj.ownerId,
				ownerSocket: proj.ownerSocket,
				conversationId: st.conversationId,
				chatTitle,
				kind: "pending_question",
				title: q.prompt,
				detail: `${proj.ownerId} · ${chatTitle}`,
				severity: "action",
			});
		}
		for (const j of st.jobs) {
			if (j.state !== "lost_on_executor_restart") continue;
			items.push({
				projectId: proj.projectId,
				projectName: proj.name,
				ownerId: proj.ownerId,
				ownerSocket: proj.ownerSocket,
				conversationId: st.conversationId,
				chatTitle,
				kind: "uncertain_job",
				title: `Executor restarted during ${j.jobId}`,
				detail: `${proj.ownerId} · outcome uncertain, not replayed`,
				severity: "error",
			});
		}
		if (st.runFailure !== undefined) {
			items.push({
				projectId: proj.projectId,
				projectName: proj.name,
				ownerId: proj.ownerId,
				ownerSocket: proj.ownerSocket,
				conversationId: st.conversationId,
				chatTitle,
				kind: "run_failure",
				title: `Run interrupted: ${st.runFailure.reason}`,
				detail: st.runFailure.detail ?? proj.ownerId,
				severity: "warning",
			});
		}
	}

	private async closeSlotHarness(slot: ProjectSlot): Promise<void> {
		if (slot.standbySyncTimer !== null) {
			clearTimeout(slot.standbySyncTimer);
			slot.standbySyncTimer = null;
		}
		slot.coreClosing = true;
		await slot.mcpClients.closeAll();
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
		slot.rawRegistry = null;
		slot.installedModuleIds.clear();
		slot.moduleOrderById.clear();
	}

	private getStandbyConfig(projectId: string): StandbyPeerView | undefined {
		const pref = this.profile.listPreferences(false).find((p) => p.key === `standby:${projectId}`);
		if (pref === undefined) return undefined;
		try {
			const parsed = JSON.parse(pref.valueJson) as Partial<StandbyPeerView>;
			if (typeof parsed.targetOwnerId === "string" && typeof parsed.targetSocket === "string") {
				return {
					targetOwnerId: parsed.targetOwnerId,
					targetSocket: parsed.targetSocket,
					...(typeof parsed.lastSyncedAtMs === "number" ? { lastSyncedAtMs: parsed.lastSyncedAtMs } : {}),
					...(typeof parsed.lastSyncedEpoch === "number" ? { lastSyncedEpoch: parsed.lastSyncedEpoch } : {}),
				};
			}
		} catch {
			// Ignore malformed standby preference.
		}
		return undefined;
	}

	private setStandbyConfig(projectId: string, config: StandbyPeerView): void {
		this.profile.upsertPreference({
			key: `standby:${projectId}`,
			valueJson: JSON.stringify(config),
			writerHostId: this.config.ownerId,
			updatedAtMs: Date.now(),
		});
	}

	private async pushStandbySync(
		slot: ProjectSlot,
		targetOwnerId: string,
		targetSocket: string,
	): Promise<{ readonly syncedAtMs: number; readonly epoch: number; readonly sha256: string }> {
		const auth = slot.authority;
		if (auth === null || auth.state !== "active" || slot.readOnly) {
			throw new Error("Standby sync requires an active writable primary slot");
		}
		const meta = this.profile.getProject(slot.projectId);
		const snap = readLiveSnapshotCopySync(slot.dbPath);
		const resp = await sendCoreRequest(targetSocket, {
			type: "transfer.standby_receive",
			projectId: slot.projectId,
			projectName: meta?.name ?? this.config.projectName ?? slot.projectId,
			workspacePath: meta?.workspacePath ?? this.config.workspacePath ?? process.cwd(),
			epoch: auth.epoch,
			sourceOwnerId: this.config.ownerId,
			sqliteBase64: snap.bytes.toString("base64"),
			sha256: snap.sha256,
		});
		if (resp.type !== "ok") {
			throw new Error(`Standby mirror rejected snapshot: ${JSON.stringify(resp)}`);
		}
		const syncedAtMs = Date.now();
		this.setStandbyConfig(slot.projectId, {
			targetOwnerId,
			targetSocket,
			lastSyncedAtMs: syncedAtMs,
			lastSyncedEpoch: auth.epoch,
		});
		return { syncedAtMs, epoch: auth.epoch, sha256: snap.sha256 };
	}

	private scheduleStandbySync(slot: ProjectSlot): void {
		const cfg = this.getStandbyConfig(slot.projectId);
		if (cfg === undefined || slot.readOnly || slot.authority?.state !== "active") return;
		if (slot.standbySyncTimer !== null) {
			clearTimeout(slot.standbySyncTimer);
		}
		slot.standbySyncTimer = setTimeout(() => {
			slot.standbySyncTimer = null;
			void this.pushStandbySync(slot, cfg.targetOwnerId, cfg.targetSocket).catch(() => {
				// Best-effort background standby mirror; explicit standby.sync surfaces errors.
			});
		}, 250);
		slot.standbySyncTimer.unref();
	}

	private async checkSplitBrainAndAutoFence(projects: readonly ProjectSummary[]): Promise<void> {
		for (const proj of projects) {
			if (proj.ownerId === this.config.ownerId) continue;
			const slot = this.slots.get(proj.projectId);
			if (slot === undefined || slot.authority === null) continue;
			if (slot.authority.state === "active" && proj.epoch > slot.authority.epoch) {
				await this.closeSlotHarness(slot);
				slot.authority = updateAuthoritySync(slot.dbPath, "fenced", {
					movedTo: {
						ownerId: proj.ownerId,
						socket: proj.ownerSocket,
						epoch: proj.epoch,
					},
				});
				slot.lock.release();
				slot.readOnly = true;
				await this.openSlotHarness(slot, true);
			}
		}
	}

	private async resolveConversation(slot: ProjectSlot, conversationId?: string) {
		if (slot.harness === null) return undefined;
		const id = parseConversationId(conversationId);
		return slot.harness.conversation(id, BACKGROUND_CONTEXT);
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
				const merged = this.profile.mergeSync({
					projects,
					hosts: resp.hosts,
					preferences: resp.preferences,
				});
				await this.checkSplitBrainAndAutoFence(merged.projects);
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

	getActiveProjectId(): string {
		return this.activeProjectId;
	}

	isAnySlotBusy(): boolean {
		return Date.now() < this.busyUntilMs;
	}

	onChange(listener: () => void): () => void {
		this.changeListeners.add(listener);
		return () => {
			this.changeListeners.delete(listener);
		};
	}

	private notifyChange(): void {
		for (const listener of this.changeListeners) {
			try {
				listener();
			} catch {
				// Listener errors never break Core RPC dispatch.
			}
		}
	}

	async handleRpc(req: C1Request): Promise<C1Response> {
		let resp: C1Response;
		try {
			resp = await this.handleRequest(req);
		} catch (err) {
			return {
				type: "error",
				code: "internal",
				message: err instanceof Error ? err.message : String(err),
			};
		}
		if (BUSY_TRIGGER_RPC_TYPES.has(req.type)) {
			this.busyUntilMs = Date.now() + 8_000;
		}
		if (resp.type === "project.status.ok") {
			this.busyUntilMs = resp.isIdle ? 0 : Date.now() + 5_000;
		}
		if (!READONLY_RPC_TYPES.has(req.type)) {
			this.notifyChange();
		}
		return resp;
	}

	private async dispatchLine(line: string, socket: Socket): Promise<void> {
		let resp: C1Response;
		try {
			const req = JSON.parse(line) as C1Request;
			resp = await this.handleRpc(req);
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
				await this.checkSplitBrainAndAutoFence(merged.projects);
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
					const prov = this.models.getProvider(providerId);
					const supportsApiKey = prov?.auth.apiKey !== undefined;
					const supportsOAuth = prov?.auth.oauth !== undefined;
					const oauthLabel = prov?.auth.oauth?.loginLabel ?? prov?.auth.oauth?.name;
					return {
						providerId,
						configured: found !== undefined,
						...(found === undefined ? {} : { credentialType: found.type }),
						supportsApiKey,
						supportsOAuth,
						...(oauthLabel === undefined ? {} : { oauthLabel }),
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
				const conv = await this.resolveConversation(resolved.slot, req.conversationId);
				if (conv === undefined) {
					return { type: "error", code: "not_found", message: "Conversation not found" };
				}
				await conv.configure({ model: selection }, BACKGROUND_CONTEXT);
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
				const emptyM3 = {
					conversationId: String(ROOT_CONVERSATION_ID),
					chats: [{ chatId: String(ROOT_CONVERSATION_ID), title: "Main", createdAtMs: 0 }] as ChatSummaryView[],
					modules: [],
					mcpServers: [] as McpServerView[],
					memoryNodes: req.memoryQuery ? slot.memory.search(req.memoryQuery) : slot.memory.listNodes(),
					timeline: [],
					schedules: [],
					verifications: [],
					councils: [],
					...(this.getStandbyConfig(slot.projectId) === undefined
						? {}
						: { standby: this.getStandbyConfig(slot.projectId) }),
				};
				if (slot.harness === null) {
					return {
						type: "project.status.ok",
						authority: slot.authority,
						readOnly: slot.readOnly,
						model: this.defaultModel,
						draft: "",
						approvals: [],
						policyRules: [],
						questions: [],
						jobs: [],
						messages: [],
						liveAssistantText: "",
						liveTools: [],
						isIdle: true,
						submissions: [],
						...emptyM3,
					};
				}
				const conv =
					(await this.resolveConversation(slot, req.conversationId)) ??
					(await slot.harness.conversation(ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT));
				if (conv === undefined) {
					return {
						type: "project.status.ok",
						authority: slot.authority,
						readOnly: slot.readOnly,
						model: this.defaultModel,
						draft: "",
						approvals: [],
						policyRules: [],
						questions: [],
						jobs: [],
						messages: [],
						liveAssistantText: "",
						liveTools: [],
						isIdle: true,
						submissions: [],
						...emptyM3,
					};
				}
				const draftDoc = await slot.harness.snapshot(C1DraftDoc, conv.id, BACKGROUND_CONTEXT);
				const approvalsDoc = await slot.harness.snapshot(ApprovalsDoc, conv.id, BACKGROUND_CONTEXT);
				const policyRulesDoc = await slot.harness.snapshot(C1PolicyRulesDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const questionsDoc = await slot.harness.snapshot(C1QuestionsDoc, conv.id, BACKGROUND_CONTEXT);
				const jobsDoc = await slot.harness.snapshot(C1JobsDoc, conv.id, BACKGROUND_CONTEXT);
				const liveDoc = await slot.harness.snapshot(LiveDoc, conv.id, BACKGROUND_CONTEXT);
				const chatsDoc = await slot.harness.snapshot(C1ChatsDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const modulesDoc = await slot.harness.snapshot(C1ModulesDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const mcpServersDoc = await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const timelineDoc = await slot.harness.snapshot(C1TimelineDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const schedulesDoc = await slot.harness.snapshot(C1SchedulesDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const verificationsDoc = await slot.harness.snapshot(
					C1VerificationsDoc,
					ROOT_CONVERSATION_ID,
					BACKGROUND_CONTEXT,
				);
				const councilsDoc = await slot.harness.snapshot(C1CouncilsDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const compactionDoc = await slot.harness.snapshot(C1CompactionDoc, conv.id, BACKGROUND_CONTEXT);

				const agent = await conv.agent(BACKGROUND_CONTEXT);
				const ctxView = await conv.context(BACKGROUND_CONTEXT);
				const inspection = await slot.harness.inspect(BACKGROUND_CONTEXT);
				const resolvedModel =
					agent.model === undefined ? undefined : this.models.getModel(agent.model.provider, agent.model.modelId);
				const cacheTelemetry = computeKvCacheTelemetry({
					messages: ctxView.messages,
					...(resolvedModel === undefined ? {} : { model: resolvedModel }),
					models: this.models,
					nowMs: Date.now(),
				});
				const compaction = compactionDocToView(compactionDoc);

				const currentEpoch = slot.authority?.epoch ?? 1;
				const activeExecutorId = slot.executorView?.executorId;
				const mcpServerMap = mcpServersDoc?.items ?? {};
				const candidateRules = slot.readOnly
					? []
					: Object.values(policyRulesDoc?.items ?? {}).filter((rule) => {
							if (rule.revokedAtMs !== null || rule.projectId !== slot.projectId || rule.epoch !== currentEpoch) {
								return false;
							}
							if (rule.scopeKind === "mcp_server_write") {
								const srv = rule.mcpServerId ? mcpServerMap[rule.mcpServerId] : undefined;
								if (
									srv === undefined ||
									!srv.enabled ||
									srv.configDigest !== rule.mcpConfigDigest ||
									srv.catalogDigest === null ||
									srv.catalogDigest !== rule.mcpCatalogDigest ||
									hasUnacknowledgedSchemaChange(srv)
								) {
									return false;
								}
								if (srv.transport === "streamable_http") {
									return (
										rule.executorId === MCP_HTTP_EXECUTOR_SENTINEL &&
										rule.executorGeneration === srv.configDigest &&
										rule.workspaceRoot === (srv.url ?? "")
									);
								}
								return activeExecutorId === undefined || rule.executorId === activeExecutorId;
							}
							return activeExecutorId === undefined || rule.executorId === activeExecutorId;
						});
				const needsExecHello = candidateRules.some(
					(rule) => !(rule.scopeKind === "mcp_server_write" && rule.executorId === MCP_HTTP_EXECUTOR_SENTINEL),
				);
				let livePolicyHello: Awaited<ReturnType<ExecClient["hello"]>> | null = null;
				if (needsExecHello) {
					try {
						livePolicyHello = await this.getSlotExecClient(slot).hello();
					} catch {
						livePolicyHello = null;
					}
				}
				const policyRules: PolicyRuleView[] = candidateRules
					.filter((rule) => {
						if (rule.scopeKind === "mcp_server_write" && rule.executorId === MCP_HTTP_EXECUTOR_SENTINEL) {
							return true;
						}
						return livePolicyHello === null
							? true
							: rule.executorId === livePolicyHello.executor_id &&
									rule.executorGeneration === livePolicyHello.generation &&
									rule.workspaceRoot === livePolicyHello.workspace_root;
					})
					.sort((a, b) => a.createdAtMs - b.createdAtMs)
					.map(policyRuleToView);

				const approvals: PendingApprovalView[] = Object.values(approvalsDoc?.items ?? {}).map((item) => ({
					callId: item.callId,
					taskId: item.taskId,
					toolName: item.toolName,
					args: item.args,
					scopeDigest: item.scopeDigest,
					epoch: item.epoch,
					status: item.status,
					...(item.tier === undefined ? {} : { tier: item.tier }),
					...(item.sandbox === undefined || item.sandbox === null ? {} : { sandbox: item.sandbox }),
					...(item.allowSensitive === undefined ? {} : { allowSensitive: item.allowSensitive }),
					...(item.riskReason === undefined ? {} : { riskReason: item.riskReason }),
					...(item.canGrantEpoch === undefined ? {} : { canGrantEpoch: item.canGrantEpoch }),
					...(item.grantSource === undefined ? {} : { grantSource: item.grantSource }),
					...(item.policyScopeKind === undefined || item.policyScopeKind === null
						? {}
						: { policyScopeKind: item.policyScopeKind }),
					...(item.mcpServerId === undefined || item.mcpServerId === null ? {} : { mcpServerId: item.mcpServerId }),
					...(item.mcpToolName === undefined || item.mcpToolName === null ? {} : { mcpToolName: item.mcpToolName }),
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
				const messages: Array<{ readonly entryId?: string; readonly role: string; readonly text: string }> = [];
				for (let i = 0; i < ctxView.entries.length; i++) {
					const entry = ctxView.entries[i];
					const contribs = ctxView.contributions[i] ?? [];
					for (const m of contribs) {
						messages.push({
							...(entry === undefined ? {} : { entryId: String(entry.id) }),
							role: m.role,
							text: extractMessageText(m),
						});
					}
				}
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
				const submissions = inspection.submissions
					.filter((s) => s.conversationId === conv.id)
					.map((s) => ({
						id: String(s.id),
						...(s.requestId === undefined ? {} : { requestId: s.requestId }),
						status: s.status,
					}));
				const sleepingTasks = inspection.tasks
					.filter((t) => t.state.kind === "sleeping")
					.map((t) => String(t.record.id));
				const isIdle = !inspection.tasks.some((t) => !t.record.background && t.record.conversationId === conv.id);

				const storedChats = Object.values(chatsDoc?.items ?? {})
					.map(chatToView)
					.sort((a, b) => a.createdAtMs - b.createdAtMs);
				const chats: ChatSummaryView[] = [
					{ chatId: String(ROOT_CONVERSATION_ID), title: "Main", createdAtMs: 0 },
					...storedChats.filter((c) => c.chatId !== String(ROOT_CONVERSATION_ID)),
				];
				const modules = Object.values(modulesDoc?.items ?? {})
					.map(moduleToView)
					.sort((a, b) => a.name.localeCompare(b.name));
				const mcpServers = Object.values(mcpServerMap)
					.map(mcpServerToView)
					.sort((a, b) => (a.serverId < b.serverId ? -1 : a.serverId > b.serverId ? 1 : 0));
				const memoryNodes = req.memoryQuery ? slot.memory.search(req.memoryQuery) : slot.memory.listNodes();
				const timeline = [...(timelineDoc?.events ?? [])].reverse().slice(0, 40).map(timelineToView);
				const schedules = Object.values(schedulesDoc?.items ?? {})
					.map(scheduleToView)
					.sort((a, b) => b.createdAtMs - a.createdAtMs);
				const verifications = Object.values(verificationsDoc?.items ?? {})
					.map(verificationToView)
					.sort((a, b) => b.createdAtMs - a.createdAtMs);
				const councils = Object.values(councilsDoc?.items ?? {})
					.map(councilToView)
					.sort((a, b) => b.createdAtMs - a.createdAtMs);
				const questions = Object.values(questionsDoc?.items ?? {})
					.map(questionToView)
					.sort((a, b) => a.createdAtMs - b.createdAtMs);
				const standby = this.getStandbyConfig(slot.projectId);
				const executor: ProjectExecutorView = slot.executorView ?? {
					mode: "default",
					endpoint: this.config.execdSocket,
				};
				const backups = listProjectBackupsSync(this.config.dataDir, slot.projectId);

				return {
					type: "project.status.ok",
					authority: slot.authority,
					readOnly: slot.readOnly,
					conversationId: String(conv.id),
					...(agent.model === undefined ? {} : { model: agent.model }),
					draft: draftDoc?.text ?? "",
					approvals,
					policyRules,
					questions,
					jobs,
					messages,
					liveAssistantText,
					liveTools,
					...(runFailure === undefined ? {} : { runFailure }),
					isIdle,
					sleepingTasks,
					submissions,
					chats,
					modules,
					mcpServers,
					memoryNodes,
					timeline,
					schedules,
					verifications,
					councils,
					...(standby === undefined ? {} : { standby }),
					executor,
					backups,
					cacheTelemetry,
					compaction,
				};
			}

			case "draft.set": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const conv = await this.resolveConversation(resolved.slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };
				await conv.commit(async (tx) => {
					const doc = await tx.doc(C1DraftDoc, conv.id);
					doc.text = req.text;
					doc.updatedAtMs = Date.now();
				}, BACKGROUND_CONTEXT);
				return { type: "ok", data: { draft: req.text, conversationId: String(conv.id) } };
			}

			case "work.submit": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const conv = await this.resolveConversation(resolved.slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };

				const modulesDoc = await harness.snapshot(C1ModulesDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const mcpDoc = await harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);

				const submissionId = await conv.commit(async (tx) => {
					const existingSub =
						req.requestId !== undefined ? await tx.submissionByRequest(conv.id, req.requestId) : undefined;
					let content = req.content;
					if (existingSub === undefined) {
						const tailState = await tx.doc(C1TurnTailStateDoc, conv.id);
						const tailXml = buildTurnTailInjection({
							state: tailState,
							modules: modulesDoc?.items ?? {},
							mcpServers: mcpDoc?.items ?? {},
						});
						if (tailXml.length > 0) {
							content = `${req.content}\n\n${tailXml}`;
						}
					}
					const subId = await conv.submit(tx, {
						type: "input",
						requestId: req.requestId,
						content,
						whenBusy: "followUp",
					});
					if (existingSub === undefined) {
						const draft = await tx.doc(C1DraftDoc, conv.id);
						if (req.expectedDraft === undefined || draft.text === req.expectedDraft) {
							draft.text = "";
							draft.updatedAtMs = Date.now();
						}
					}
					return subId;
				}, BACKGROUND_CONTEXT);
				harness.resume();
				this.scheduleStandbySync(resolved.slot);
				return { type: "ok", data: { submissionId: String(submissionId), conversationId: String(conv.id) } };
			}

			case "question.answer": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const conv = await this.resolveConversation(slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };
				const answer = req.answer.trim();
				if (answer.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Answer cannot be empty" };
				}
				const outcome = await conv.commit(async (tx) => {
					const doc = await tx.doc(C1QuestionsDoc, conv.id);
					const entry = doc.items[req.questionId];
					if (entry === undefined) {
						return { ok: false as const, code: "not_found", message: `Unknown questionId ${req.questionId}` };
					}
					if (entry.status !== "pending") {
						return {
							ok: false as const,
							code: "already_answered",
							message: `Question ${req.questionId} already answered`,
						};
					}
					entry.status = "answered";
					entry.answer = answer;
					await tx.signal(asTaskId(entry.rawTaskId), QuestionAnswerSignal, entry.questionId, {
						questionId: entry.questionId,
						answer,
					});
					return { ok: true as const };
				}, BACKGROUND_CONTEXT);
				if (!outcome.ok) {
					return { type: "error", code: outcome.code, message: outcome.message };
				}
				harness.resume();
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { questionId: req.questionId, answered: true } };
			}

			case "chat.explain": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const passage = req.passage.trim();
				if (passage.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Passage is required" };
				}
				const conv = resolved.slot.harness
					? await this.resolveConversation(resolved.slot, req.conversationId)
					: undefined;
				const agent = conv ? await conv.agent(BACKGROUND_CONTEXT) : undefined;
				const prefs = this.profile.listOperatorPreferences();
				const explained = await explainPassageWithModel({
					models: this.models,
					selection: agent?.model ?? this.defaultModel,
					passage,
					preferences: prefs,
					...(req.localTimeIso === undefined ? {} : { localTimeIso: req.localTimeIso }),
					...(req.timezone === undefined ? {} : { timezone: req.timezone }),
				});
				const count = this.profile.incrementExplainCount(this.config.ownerId);
				let learnedPreference: OperatorPreferenceView | undefined;
				if (count >= 2 && !prefs.some((p) => p.key === "clarity-examples")) {
					learnedPreference = this.profile.upsertOperatorPreference({
						key: "clarity-examples",
						label: "Plain-language explanations with examples",
						value:
							"Explain unfamiliar technical concepts clearly in plain language with concrete examples while preserving technical precision.",
						category: "communication",
						writerHostId: this.config.ownerId,
					});
				}
				return {
					type: "chat.explain.ok",
					passage,
					explanation: explained.explanation,
					modelLabel: explained.modelLabel,
					...(learnedPreference === undefined ? {} : { learnedPreference }),
				};
			}

			case "prefs.list":
				return {
					type: "prefs.list.ok",
					preferences: this.profile.listOperatorPreferences(),
				};

			case "prefs.upsert": {
				const key = req.key.trim();
				const label = req.label.trim();
				const value = req.value.trim();
				if (!isSafeId(key) || value.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Valid preference key and value are required" };
				}
				const saved = this.profile.upsertOperatorPreference({
					key,
					label: label.length > 0 ? label : key,
					value,
					...(req.category === undefined ? {} : { category: req.category }),
					writerHostId: this.config.ownerId,
				});
				return { type: "ok", data: { preference: saved } };
			}

			case "prefs.delete": {
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Removing a learned preference requires explicit confirmation",
					};
				}
				const deleted = this.profile.deleteOperatorPreference(req.key.trim(), this.config.ownerId);
				return { type: "ok", data: { key: req.key.trim(), deleted } };
			}

			case "recovery.summary": {
				const summary = await this.collectRecoverySummary();
				return {
					type: "recovery.summary.ok",
					items: summary.items,
					scannedProjects: summary.scannedProjects,
				};
			}

			case "auth.oauth_start": {
				try {
					const flow = await this.oauthFlows.start(req.providerId.trim());
					return { type: "auth.oauth.ok", flow };
				} catch (err) {
					return {
						type: "error",
						code: "oauth_start_failed",
						message: err instanceof Error ? err.message : String(err),
					};
				}
			}

			case "auth.oauth_status": {
				const flow = this.oauthFlows.getStatus(req.flowId.trim());
				if (flow === null) {
					return { type: "error", code: "not_found", message: `Unknown OAuth flow ${req.flowId}` };
				}
				return { type: "auth.oauth.ok", flow };
			}

			case "auth.oauth_submit": {
				try {
					const flow = await this.oauthFlows.submitPrompt(req.flowId.trim(), req.response.trim());
					return { type: "auth.oauth.ok", flow };
				} catch (err) {
					return {
						type: "error",
						code: "oauth_submit_failed",
						message: err instanceof Error ? err.message : String(err),
					};
				}
			}

			case "auth.oauth_cancel": {
				const flow = this.oauthFlows.cancel(req.flowId.trim());
				if (flow === null) {
					return { type: "error", code: "not_found", message: `Unknown OAuth flow ${req.flowId}` };
				}
				return { type: "auth.oauth.ok", flow };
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
				const conv = await this.resolveConversation(resolved.slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };
				await conv.abort(BACKGROUND_CONTEXT);
				return { type: "ok", data: { aborted: true, conversationId: String(conv.id) } };
			}

			case "approval.decide": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const conv = await this.resolveConversation(slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };

				if (req.decision !== "approve" && req.decision !== "deny") {
					return {
						type: "error",
						code: "invalid_decision",
						message: `Unsupported decision "${String(req.decision)}"; expected "approve" or "deny"`,
					};
				}
				const grantScope = req.grantScope ?? "once";
				if (grantScope !== "once" && grantScope !== "epoch") {
					return {
						type: "error",
						code: "invalid_grant_scope",
						message: `Unsupported grantScope "${String(req.grantScope)}"; expected "once" or "epoch"`,
					};
				}
				if (grantScope === "epoch" && req.decision !== "approve") {
					return {
						type: "error",
						code: "invalid_grant_scope",
						message: 'grantScope "epoch" is only allowed when decision is "approve"',
					};
				}

				let liveHello: Awaited<ReturnType<ExecClient["hello"]>> | null = null;
				if (grantScope === "epoch") {
					const preApprovals = await harness.snapshot(ApprovalsDoc, conv.id, BACKGROUND_CONTEXT);
					const preEntry = preApprovals?.items[req.callId];
					const isHttpMcpGrant =
						preEntry?.policyScopeKind === "mcp_server_write" && preEntry.executorId === MCP_HTTP_EXECUTOR_SENTINEL;
					if (!isHttpMcpGrant) {
						try {
							liveHello = await this.getSlotExecClient(slot).hello();
						} catch (err) {
							return {
								type: "error",
								code: "executor_unreachable",
								message: `Cannot grant epoch policy rule: executor handshake failed (${err instanceof Error ? err.message : String(err)})`,
							};
						}
					}
				}

				const now = Date.now();
				const outcome = await conv.commit(async (tx) => {
					const doc = await tx.doc(ApprovalsDoc, conv.id);
					const entry = doc.items[req.callId];
					if (entry === undefined) {
						return { ok: false as const, code: "not_found", message: `Unknown approval callId ${req.callId}` };
					}
					if (entry.status !== "pending") {
						return {
							ok: false as const,
							code: "already_decided",
							message: `Approval ${req.callId} is already ${entry.status}`,
						};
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
					if (req.decision === "approve" && entry.mcpServerId !== null && entry.mcpServerId !== undefined) {
						const mcpDoc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
						const srv = mcpDoc.items[entry.mcpServerId];
						if (
							srv === undefined ||
							!srv.enabled ||
							srv.configDigest !== entry.mcpConfigDigest ||
							srv.catalogDigest === null ||
							srv.catalogDigest !== entry.mcpCatalogDigest
						) {
							return {
								ok: false as const,
								code: "mcp_config_changed",
								message: "Refusing MCP approval: server config or tool catalog changed since approval was created",
							};
						}
					}

					let createdPolicyRuleId: string | undefined;
					if (grantScope === "epoch") {
						if (entry.canGrantEpoch !== true || entry.policyScopeKind === null || entry.allowSensitive === true) {
							return {
								ok: false as const,
								code: "epoch_grant_forbidden",
								message: `Tool call ${entry.toolName} (${req.callId}) is Tier 3 and cannot grant a session/epoch policy rule`,
							};
						}

						let ruleExecutorId: string;
						let ruleExecutorGeneration: string;
						let ruleWorkspaceRoot: string;
						let ruleMcpServerId: string | null = null;
						let ruleMcpConfigDigest: string | null = null;
						let ruleMcpCatalogDigest: string | null = null;
						let timelineTitle = `Granted session policy: ${entry.policyScopeKind}`;
						let timelineDetail = `epoch=${entry.epoch}`;

						if (entry.policyScopeKind === "mcp_server_write") {
							if (
								entry.mcpServerId === null ||
								entry.mcpServerId === undefined ||
								entry.mcpConfigDigest === null ||
								entry.mcpConfigDigest === undefined ||
								entry.mcpCatalogDigest === null ||
								entry.mcpCatalogDigest === undefined
							) {
								return {
									ok: false as const,
									code: "invalid_mcp_grant",
									message: "Refusing MCP server write grant: missing MCP digest binding on approval entry",
								};
							}
							const mcpDoc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
							const srv = mcpDoc.items[entry.mcpServerId];
							if (
								srv === undefined ||
								!srv.enabled ||
								srv.configDigest !== entry.mcpConfigDigest ||
								srv.catalogDigest === null ||
								srv.catalogDigest !== entry.mcpCatalogDigest ||
								hasUnacknowledgedSchemaChange(srv)
							) {
								return {
									ok: false as const,
									code: "mcp_config_changed",
									message:
										"Refusing MCP server trust grant: server config or tool catalog changed since approval was created",
								};
							}
							if (srv.transport === "streamable_http") {
								if (
									entry.executorId !== MCP_HTTP_EXECUTOR_SENTINEL ||
									entry.executorGeneration !== srv.configDigest ||
									entry.workspaceRoot !== (srv.url ?? "")
								) {
									return {
										ok: false as const,
										code: "mcp_config_changed",
										message: "Refusing HTTP MCP server trust grant: endpoint or config digest mismatch",
									};
								}
								ruleExecutorId = MCP_HTTP_EXECUTOR_SENTINEL;
								ruleExecutorGeneration = srv.configDigest;
								ruleWorkspaceRoot = srv.url ?? "";
							} else {
								if (
									liveHello === null ||
									liveHello.executor_id !== entry.executorId ||
									liveHello.generation !== entry.executorGeneration ||
									liveHello.workspace_root !== entry.workspaceRoot
								) {
									return {
										ok: false as const,
										code: "executor_mismatch",
										message:
											"Refusing stdio MCP server trust grant: active executor identity or generation changed since approval was created",
									};
								}
								ruleExecutorId = liveHello.executor_id;
								ruleExecutorGeneration = liveHello.generation;
								ruleWorkspaceRoot = liveHello.workspace_root;
							}
							ruleMcpServerId = entry.mcpServerId;
							ruleMcpConfigDigest = entry.mcpConfigDigest;
							ruleMcpCatalogDigest = entry.mcpCatalogDigest;
							timelineTitle = `Trusted MCP server "${srv.name}" for writes`;
							timelineDetail = `server=${srv.serverId} · epoch=${entry.epoch} · catalog=${entry.mcpCatalogDigest.slice(0, 12)}`;
						} else {
							if (
								liveHello === null ||
								liveHello.executor_id !== entry.executorId ||
								liveHello.generation !== entry.executorGeneration ||
								liveHello.workspace_root !== entry.workspaceRoot
							) {
								return {
									ok: false as const,
									code: "executor_mismatch",
									message:
										"Refusing epoch policy grant: active executor identity or generation changed since approval was created",
								};
							}
							ruleExecutorId = liveHello.executor_id;
							ruleExecutorGeneration = liveHello.generation;
							ruleWorkspaceRoot = liveHello.workspace_root;
							timelineDetail = `epoch=${entry.epoch} · executor=${liveHello.executor_id}`;
						}

						const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
						const existingRule = Object.values(policyDoc.items).find((rule) =>
							policyRuleMatchesContext(rule, {
								projectId: slot.projectId,
								epoch: entry.epoch,
								executorId: ruleExecutorId,
								executorGeneration: ruleExecutorGeneration,
								workspaceRoot: ruleWorkspaceRoot,
								scopeKind: entry.policyScopeKind as NonNullable<typeof entry.policyScopeKind>,
								...(ruleMcpServerId === null ? {} : { mcpServerId: ruleMcpServerId }),
								...(ruleMcpConfigDigest === null ? {} : { mcpConfigDigest: ruleMcpConfigDigest }),
								...(ruleMcpCatalogDigest === null ? {} : { mcpCatalogDigest: ruleMcpCatalogDigest }),
							}),
						);
						if (existingRule !== undefined) {
							createdPolicyRuleId = existingRule.ruleId;
						} else {
							const ruleId = `pol-${randomUUID().slice(0, 8)}`;
							policyDoc.items[ruleId] = {
								ruleId,
								projectId: slot.projectId,
								epoch: entry.epoch,
								executorId: ruleExecutorId,
								executorGeneration: ruleExecutorGeneration,
								workspaceRoot: ruleWorkspaceRoot,
								scopeKind: entry.policyScopeKind,
								mcpServerId: ruleMcpServerId,
								mcpConfigDigest: ruleMcpConfigDigest,
								mcpCatalogDigest: ruleMcpCatalogDigest,
								createdAtMs: now,
								revokedAtMs: null,
							};
							createdPolicyRuleId = ruleId;
							const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
							pushTimelineEvent(timeline, {
								eventId: `evt-${randomUUID().slice(0, 8)}`,
								kind: "security",
								source: "policy",
								title: timelineTitle,
								detail: timelineDetail,
								chatId: String(conv.id),
								entryId: null,
								createdAtMs: now,
							});
						}
					}

					entry.status = req.decision === "approve" ? "approved" : "denied";
					entry.grantSource = "explicit";
					// Signal ONLY this call's task — never retroactively auto-approve already-parked calls.
					const signalResult = await tx.signal(asTaskId(entry.rawTaskId), ApprovalDecisionSignal, req.scopeDigest, {
						decision: req.decision,
						scopeDigest: req.scopeDigest,
					});
					return { ok: true as const, status: entry.status, signalResult, createdPolicyRuleId };
				}, BACKGROUND_CONTEXT);
				if (!outcome.ok) {
					return { type: "error", code: outcome.code, message: outcome.message };
				}
				if (outcome.createdPolicyRuleId !== undefined) {
					this.scheduleStandbySync(slot);
				}
				harness.resume();
				return {
					type: "ok",
					data: {
						callId: req.callId,
						status: outcome.status,
						signal: outcome.signalResult,
						...(outcome.createdPolicyRuleId === undefined ? {} : { policyRuleId: outcome.createdPolicyRuleId }),
					},
				};
			}

			case "policy.revoke": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				const targetRuleId = req.ruleId?.trim() || undefined;
				const now = Date.now();
				const outcome = await root.commit(async (tx) => {
					const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
					let revokedCount = 0;
					if (targetRuleId !== undefined) {
						const rule = policyDoc.items[targetRuleId];
						if (rule === undefined) {
							return { ok: false as const, code: "not_found", message: `Unknown policy rule ${targetRuleId}` };
						}
						if (rule.revokedAtMs === null) {
							rule.revokedAtMs = now;
							revokedCount = 1;
						}
					} else {
						for (const rule of Object.values(policyDoc.items)) {
							if (rule.revokedAtMs === null) {
								rule.revokedAtMs = now;
								revokedCount += 1;
							}
						}
					}
					if (revokedCount > 0) {
						const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
						pushTimelineEvent(timeline, {
							eventId: `evt-${randomUUID().slice(0, 8)}`,
							kind: "security",
							source: "policy",
							title:
								targetRuleId !== undefined
									? `Revoked session policy ${targetRuleId}`
									: `Revoked ${revokedCount} active session policy rule(s)`,
							detail: null,
							chatId: null,
							entryId: null,
							createdAtMs: now,
						});
					}
					return { ok: true as const, revokedCount };
				}, BACKGROUND_CONTEXT);
				if (!outcome.ok) {
					return { type: "error", code: outcome.code, message: outcome.message };
				}
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { revokedCount: outcome.revokedCount } };
			}

			case "agent.set_extensions": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const conv = await this.resolveConversation(resolved.slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };
				await conv.commit(async (tx) => {
					const agentDoc = await tx.doc(AgentDoc, conv.id);
					agentDoc.extensions = [...req.extensions];
				}, BACKGROUND_CONTEXT);
				return { type: "ok", data: { extensions: [...req.extensions] } };
			}

			case "chat.fork": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const sourceConv = await this.resolveConversation(slot, req.sourceConversationId);
				if (sourceConv === undefined) {
					return { type: "error", code: "not_found", message: "Source conversation not found" };
				}
				const ctxView = await sourceConv.context(BACKGROUND_CONTEXT);
				const requestedEntry = req.atEntryId?.trim();
				const targetEntry = requestedEntry
					? ctxView.entries.find((e) => String(e.id) === requestedEntry)
					: ctxView.entries[ctxView.entries.length - 1];
				if (requestedEntry && targetEntry === undefined) {
					return { type: "error", code: "not_found", message: `Entry ${requestedEntry} not visible in conversation` };
				}
				const quote = req.quote?.trim() || undefined;
				const quotedDraft = quote
					? `${quote
							.split("\n")
							.map((line) => `> ${line}`)
							.join("\n")}\n\n`
					: "";
				const sourceAgent = await sourceConv.agent(BACKGROUND_CONTEXT);
				const forkInit = async (tx: Parameters<Parameters<typeof sourceConv.commit>[0]>[0], newId: ConversationId) => {
					if (quotedDraft.length > 0) {
						const draft = await tx.doc(C1DraftDoc, newId);
						draft.text = quotedDraft;
						draft.updatedAtMs = Date.now();
					}
				};
				const forkedConv =
					targetEntry !== undefined
						? await sourceConv.fork(
								targetEntry.id as EntryId,
								{
									ownership: { kind: "ownerless" },
									init: forkInit,
								},
								BACKGROUND_CONTEXT,
							)
						: await harness.createConversation(
								{
									ownership: { kind: "ownerless" },
									...(sourceAgent.model === undefined ? {} : { agent: { model: sourceAgent.model } }),
									init: forkInit,
								},
								BACKGROUND_CONTEXT,
							);
				const now = Date.now();
				const title = req.title?.trim() || `Fork ${String(forkedConv.id).slice(0, 8)}`;
				const root = await harness.root(BACKGROUND_CONTEXT);
				await root.commit(async (tx) => {
					const chatsDoc = await tx.doc(C1ChatsDoc, ROOT_CONVERSATION_ID);
					chatsDoc.items[String(forkedConv.id)] = {
						chatId: String(forkedConv.id),
						title,
						parentChatId: String(sourceConv.id),
						forkedAtEntryId: targetEntry === undefined ? null : String(targetEntry.id),
						quote: quote ?? null,
						mergedAtMs: null,
						createdAtMs: now,
					};
					const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(timeline, {
						eventId: `evt-${randomUUID().slice(0, 8)}`,
						kind: "fork",
						source: "chat",
						title: `Forked "${title}"`,
						detail: `Parent ${String(sourceConv.id)}`,
						chatId: String(forkedConv.id),
						entryId: targetEntry === undefined ? null : String(targetEntry.id),
						createdAtMs: now,
					});
				}, BACKGROUND_CONTEXT);
				this.scheduleStandbySync(slot);
				return {
					type: "ok",
					data: {
						chatId: String(forkedConv.id),
						title,
						parentChatId: String(sourceConv.id),
						...(targetEntry === undefined ? {} : { forkedAtEntryId: String(targetEntry.id) }),
						draft: quotedDraft,
					},
				};
			}

			case "chat.merge_fork": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Merging a fork summary into its parent requires explicit confirmation",
					};
				}
				const summary = req.summary.trim();
				if (summary.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Merge summary must not be empty" };
				}
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const chatsDoc = await harness.snapshot(C1ChatsDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const meta = chatsDoc?.items[req.forkConversationId];
				if (meta === undefined || meta.parentChatId === null) {
					return { type: "error", code: "not_found", message: `Unknown fork ${req.forkConversationId}` };
				}
				const parentChatId = meta.parentChatId;
				const parentConv = await this.resolveConversation(slot, parentChatId);
				if (parentConv === undefined) {
					return { type: "error", code: "not_found", message: `Parent chat ${parentChatId} not found` };
				}
				const mergedAtMs = Date.now();
				await parentConv.submit(
					{
						type: "write",
						entry: {
							kind: "c1.fork_merge",
							model: [
								{
									role: "user",
									content: `[Merged from fork "${meta.title}" (${meta.chatId})]:\n${summary}`,
									timestamp: mergedAtMs,
								},
							],
							data: {
								forkChatId: meta.chatId,
								forkTitle: meta.title,
								summary,
								mergedAtMs,
							},
						},
					},
					BACKGROUND_CONTEXT,
				);
				const root = await harness.root(BACKGROUND_CONTEXT);
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1ChatsDoc, ROOT_CONVERSATION_ID);
					const entry = doc.items[meta.chatId];
					if (entry !== undefined) {
						entry.mergedAtMs = mergedAtMs;
					}
					const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(timeline, {
						eventId: `evt-${randomUUID().slice(0, 8)}`,
						kind: "fork_merge",
						source: "chat",
						title: `Merged "${meta.title}" into parent`,
						detail: summary.slice(0, 200),
						chatId: parentChatId,
						entryId: null,
						createdAtMs: mergedAtMs,
					});
				}, BACKGROUND_CONTEXT);
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { forkChatId: meta.chatId, parentChatId, mergedAtMs } };
			}

			case "modules.upsert": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const moduleId = req.moduleId.trim().toLowerCase();
				const name = req.name.trim();
				if (!isSafeModuleId(moduleId) || name.length === 0) {
					return {
						type: "error",
						code: "invalid_argument",
						message: "Valid lowercase moduleId and non-empty name are required",
					};
				}
				const tools = normalizeModuleTools(req.tools);
				const hooks = normalizeModuleHooks(req.hooks);
				const { slot } = resolved;
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				const now = Date.now();
				let savedVersion = 1;
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1ModulesDoc, ROOT_CONVERSATION_ID);
					const prev = doc.items[moduleId];
					savedVersion = (prev?.version ?? 0) + 1;
					doc.items[moduleId] = {
						moduleId,
						name,
						version: savedVersion,
						enabled: req.enabled,
						promptSection:
							req.promptSection === undefined || req.promptSection.trim().length === 0
								? null
								: req.promptSection.trim(),
						tools,
						hooks,
						createdAtMs: prev?.createdAtMs ?? prev?.updatedAtMs ?? now,
						updatedAtMs: now,
					};
					const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(timeline, {
						eventId: `evt-${randomUUID().slice(0, 8)}`,
						kind: "module",
						source: `module:${moduleId}`,
						title: `${prev ? "Updated" : "Installed"} module "${name}" v${savedVersion}`,
						detail: req.enabled ? "enabled (hot-loaded)" : "disabled",
						chatId: null,
						entryId: null,
						createdAtMs: now,
					});
				}, BACKGROUND_CONTEXT);
				await this.syncSlotModules(slot);
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { moduleId, version: savedVersion, enabled: req.enabled } };
			}

			case "modules.delete": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Removing a project module requires explicit confirmation",
					};
				}
				const moduleId = req.moduleId.trim().toLowerCase();
				if (!isSafeModuleId(moduleId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid moduleId ${moduleId}` };
				}
				const { slot } = resolved;
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				const now = Date.now();
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1ModulesDoc, ROOT_CONVERSATION_ID);
					const existing = doc.items[moduleId];
					if (existing !== undefined) {
						delete doc.items[moduleId];
						const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
						pushTimelineEvent(timeline, {
							eventId: `evt-${randomUUID().slice(0, 8)}`,
							kind: "module",
							source: `module:${moduleId}`,
							title: `Removed module "${existing.name}"`,
							detail: null,
							chatId: null,
							entryId: null,
							createdAtMs: now,
						});
					}
				}, BACKGROUND_CONTEXT);
				await this.syncSlotModules(slot);
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { moduleId, deleted: true } };
			}

			case "memory.upsert": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const node = resolved.slot.memory.upsertNode({
					...(req.nodeId === undefined ? {} : { nodeId: req.nodeId }),
					kind: req.kind,
					title: req.title,
					body: req.body,
					...(req.tags === undefined ? {} : { tags: req.tags }),
					...(req.sourceChatId === undefined ? {} : { sourceChatId: req.sourceChatId }),
					...(req.sourceEntryId === undefined ? {} : { sourceEntryId: req.sourceEntryId }),
				});
				this.scheduleStandbySync(resolved.slot);
				return { type: "ok", data: { node } };
			}

			case "memory.link": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const edge = resolved.slot.memory.linkNodes({
					fromNodeId: req.fromNodeId,
					toNodeId: req.toNodeId,
					relation: req.relation,
				});
				this.scheduleStandbySync(resolved.slot);
				return { type: "ok", data: { edge } };
			}

			case "memory.search": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const nodes = resolved.slot.memory.search(req.query, {
					...(req.kind === undefined ? {} : { kind: req.kind }),
					...(req.limit === undefined ? {} : { limit: req.limit }),
				});
				return { type: "memory.search.ok", nodes };
			}

			case "memory.delete": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Deleting a memory entry requires explicit confirmation",
					};
				}
				const deleted = resolved.slot.memory.deleteNode(req.nodeId);
				this.scheduleStandbySync(resolved.slot);
				return { type: "ok", data: { nodeId: req.nodeId, deleted } };
			}

			case "timeline.append": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const title = req.title.trim();
				if (title.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Timeline event title is required" };
				}
				const root = await resolved.slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				const eventId = `evt-${randomUUID().slice(0, 8)}`;
				const now = Date.now();
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(doc, {
						eventId,
						kind: req.kind.trim() || "note",
						source: req.source?.trim() || "operator",
						title,
						detail: req.detail ?? null,
						chatId: null,
						entryId: null,
						createdAtMs: now,
					});
				}, BACKGROUND_CONTEXT);
				this.scheduleStandbySync(resolved.slot);
				return { type: "ok", data: { eventId } };
			}

			case "schedules.create": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const title = req.title.trim();
				const payload = req.payload.trim();
				if (title.length === 0 || payload.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Schedule title and payload are required" };
				}
				if (req.action !== "timeline_event" && req.action !== "submit_prompt") {
					return {
						type: "error",
						code: "invalid_argument",
						message: "Schedule action must be timeline_event or submit_prompt",
					};
				}
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const now = Date.now();
				const runAtMs = req.runAtMs ?? now + Math.max(50, req.delayMs ?? 1000);
				const scheduleId = `sched-${randomUUID().slice(0, 8)}`;
				const root = await harness.root(BACKGROUND_CONTEXT);
				const taskId = await root.commit(async (tx) => {
					const createdTaskId = await tx.createTask(
						C1ScheduleRunnerTask,
						{
							scheduleId,
							title,
							runAtMs,
							intervalMs: req.intervalMs ?? null,
							maxRuns: req.maxRuns ?? null,
							action: req.action,
							payload,
							conversationId: req.conversationId ?? null,
						},
						{
							ownership: { kind: "conversation" },
							conversationId: ROOT_CONVERSATION_ID,
							background: true,
						},
					);
					const doc = await tx.doc(C1SchedulesDoc, ROOT_CONVERSATION_ID);
					doc.items[scheduleId] = {
						scheduleId,
						title,
						taskId: String(createdTaskId),
						action: req.action,
						payload,
						conversationId: req.conversationId ?? null,
						nextRunAtMs: runAtMs,
						intervalMs: req.intervalMs ?? null,
						runCount: 0,
						maxRuns: req.maxRuns ?? null,
						status: "active",
						lastRunAtMs: null,
						createdAtMs: now,
					};
					return createdTaskId;
				}, BACKGROUND_CONTEXT);
				harness.resume();
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { scheduleId, taskId: String(taskId), nextRunAtMs: runAtMs } };
			}

			case "schedules.cancel": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Cancelling a schedule requires explicit confirmation",
					};
				}
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const root = await harness.root(BACKGROUND_CONTEXT);
				const taskIdStr = await root.commit(async (tx) => {
					const doc = await tx.doc(C1SchedulesDoc, ROOT_CONVERSATION_ID);
					const entry = doc.items[req.scheduleId];
					if (entry === undefined) return null;
					entry.status = "cancelled";
					return entry.taskId;
				}, BACKGROUND_CONTEXT);
				if (taskIdStr === null) {
					return { type: "error", code: "not_found", message: `Unknown schedule ${req.scheduleId}` };
				}
				await harness.abortTask(asTaskId(Number(taskIdStr)), BACKGROUND_CONTEXT);
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { scheduleId: req.scheduleId, cancelled: true } };
			}

			case "verification.run": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const goal = req.goal.trim();
				if (goal.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Verification goal is required" };
				}
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const targetConv = await this.resolveConversation(slot, req.conversationId);
				if (targetConv === undefined) {
					return { type: "error", code: "not_found", message: "Target conversation not found" };
				}
				const verificationId = `ver-${randomUUID().slice(0, 8)}`;
				const root = await harness.root(BACKGROUND_CONTEXT);
				const taskId = await root.commit(async (tx) => {
					return tx.createTask(
						C1VerifyAnswerTask,
						{
							verificationId,
							targetConversationId: String(targetConv.id),
							targetEntryId: null,
							goal,
							answerText: null,
							provider: req.model?.provider ?? null,
							modelId: req.model?.modelId ?? null,
							trigger: "manual",
							continueOnConcerns: false,
						},
						{
							ownership: { kind: "conversation" },
							conversationId: ROOT_CONVERSATION_ID,
							background: true,
						},
					);
				}, BACKGROUND_CONTEXT);
				harness.resume();
				return { type: "ok", data: { verificationId, taskId: String(taskId) } };
			}

			case "council.run": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const topic = req.topic.trim();
				if (topic.length === 0 || req.participants.length < 2) {
					return {
						type: "error",
						code: "invalid_argument",
						message: "Council requires a topic and at least 2 participants",
					};
				}
				const { slot } = resolved;
				const harness = slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const maxRounds = Math.max(1, Math.min(req.maxRounds ?? 2, 3));
				const participants: StoredCouncilParticipant[] = req.participants.slice(0, 4).map((p, idx) => {
					const sel = p.model ?? this.defaultModel;
					return {
						id: p.id.trim() || `p-${idx + 1}`,
						role: p.role.trim() || `Advisor ${idx + 1}`,
						modelLabel: `${sel.provider}/${sel.modelId}`,
						provider: sel.provider,
						modelId: sel.modelId,
					};
				});
				const councilId = `ccl-${randomUUID().slice(0, 8)}`;
				const now = Date.now();
				const root = await harness.root(BACKGROUND_CONTEXT);
				const taskId = await root.commit(async (tx) => {
					const doc = await tx.doc(C1CouncilsDoc, ROOT_CONVERSATION_ID);
					doc.items[councilId] = {
						councilId,
						topic,
						status: "running",
						maxRounds,
						participants,
						board: [],
						synthesis: null,
						createdAtMs: now,
						completedAtMs: null,
					};
					return tx.createTask(
						C1CouncilRunnerTask,
						{
							councilId,
							topic,
							maxRounds,
							participants,
						},
						{
							ownership: { kind: "conversation" },
							conversationId: ROOT_CONVERSATION_ID,
							background: true,
						},
					);
				}, BACKGROUND_CONTEXT);
				harness.resume();
				return { type: "ok", data: { councilId, taskId: String(taskId) } };
			}

			case "standby.configure": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const targetOwnerId = req.targetOwnerId.trim();
				const targetSocket = req.targetSocket.trim();
				if (!isSafeId(targetOwnerId) || targetSocket.length === 0) {
					return { type: "error", code: "invalid_argument", message: "Valid targetOwnerId and targetSocket required" };
				}
				this.setStandbyConfig(req.projectId, { targetOwnerId, targetSocket });
				const synced = await this.pushStandbySync(resolved.slot, targetOwnerId, targetSocket);
				return { type: "ok", data: { targetOwnerId, targetSocket, ...synced } };
			}

			case "standby.sync": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const existing = this.getStandbyConfig(req.projectId);
				const targetOwnerId = req.targetOwnerId?.trim() || existing?.targetOwnerId;
				const targetSocket = req.targetSocket?.trim() || existing?.targetSocket;
				if (!targetOwnerId || !targetSocket) {
					return { type: "error", code: "not_configured", message: "No standby peer configured for project" };
				}
				const synced = await this.pushStandbySync(resolved.slot, targetOwnerId, targetSocket);
				return { type: "ok", data: { targetOwnerId, targetSocket, ...synced } };
			}

			case "transfer.standby_receive": {
				if (!isSafeId(req.projectId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid projectId ${req.projectId}` };
				}
				const slot = this.getOrCreateSlot(req.projectId);
				if (slot.harness !== null && !slot.readOnly) {
					return { type: "error", code: "already_active", message: "Refusing standby overwrite on active primary" };
				}
				const current = readAuthoritySync(slot.dbPath);
				if (current !== null && current.epoch > req.epoch) {
					return {
						type: "error",
						code: "stale_epoch",
						message: `Refusing stale standby snapshot epoch ${req.epoch} < local epoch ${current.epoch}`,
					};
				}
				if (slot.harness !== null) {
					await this.closeSlotHarness(slot);
				}
				const bytes = Buffer.from(req.sqliteBase64, "base64");
				slot.authority = stageSnapshotSync(
					slot.dbPath,
					req.projectId,
					req.epoch,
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

			case "project.takeover": {
				if (!isSafeId(req.projectId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid projectId ${req.projectId}` };
				}
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Break-glass takeover requires explicit operator confirmation",
					};
				}
				const slot = this.getOrCreateSlot(req.projectId);
				const staged = readAuthoritySync(slot.dbPath);
				if (staged === null || staged.state !== "staging") {
					return {
						type: "error",
						code: "not_standby",
						message: `Cannot run break-glass takeover: project authority is ${JSON.stringify(staged)}`,
					};
				}
				if (slot.harness !== null) {
					await this.closeSlotHarness(slot);
				}
				const newEpoch = staged.epoch + 1;
				slot.lock.acquire(this.config.ownerId);
				slot.authority = updateAuthoritySync(slot.dbPath, "active", {
					epoch: newEpoch,
					ownerId: this.config.ownerId,
				});
				const meta = slot.stagedMeta ?? this.profile.getProject(req.projectId);
				this.profile.upsertProject({
					projectId: req.projectId,
					name: meta?.name ?? this.config.projectName ?? req.projectId,
					workspacePath: meta?.workspacePath ?? this.config.workspacePath ?? process.cwd(),
					ownerId: this.config.ownerId,
					ownerSocket: this.config.socketPath,
					epoch: newEpoch,
				});
				slot.readOnly = false;
				this.activeProjectId = req.projectId;
				const harness = await this.openSlotHarness(slot, false);
				const root = await harness.root(BACKGROUND_CONTEXT);
				await root.commit(async (tx) => {
					const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(timeline, {
						eventId: `evt-${randomUUID().slice(0, 8)}`,
						kind: "takeover",
						source: this.config.ownerId,
						title: `Break-glass takeover at epoch ${newEpoch}`,
						detail: `Promoted standby copy from epoch ${staged.epoch}`,
						chatId: null,
						entryId: null,
						createdAtMs: Date.now(),
					});
				}, BACKGROUND_CONTEXT);
				await this.reconcileMcpAuthOnDestination(slot);
				await this.rebindStaleEpochApprovals(slot);
				harness.resume();
				return {
					type: "ok",
					data: {
						projectId: req.projectId,
						previousEpoch: staged.epoch,
						newEpoch,
						ownerId: this.config.ownerId,
					},
				};
			}

			case "fs.read": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const execClient = this.getSlotExecClient(resolved.slot);
				const hello = await execClient.hello();
				const content = await execClient.fsRead({
					projectId: req.projectId,
					epoch: resolved.slot.authority?.epoch ?? 1,
					path: req.path,
					hello,
				});
				return { type: "ok", data: { path: req.path, content } };
			}

			case "modules.presets":
				return {
					type: "modules.presets.ok",
					presets: C1_MODULE_PRESETS.map((p) => p.preset),
				};

			case "modules.install_preset": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const presetDef = findModulePreset(req.presetId);
				if (presetDef === undefined) {
					return { type: "error", code: "not_found", message: `Unknown preset: ${req.presetId}` };
				}
				return this.handleRequest({
					type: "modules.upsert",
					projectId: req.projectId,
					moduleId: presetDef.moduleId,
					name: presetDef.preset.name,
					enabled: true,
					promptSection: presetDef.promptSection,
					tools: presetDef.tools,
					hooks: presetDef.hooks,
				});
			}

			case "glossary.scan": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const memoryNodes = slot.memory.listNodes();
				const messages: { role: string; text: string }[] = [];
				if (slot.harness !== null) {
					const root = await slot.harness.root(BACKGROUND_CONTEXT);
					const ctx = await root.context(BACKGROUND_CONTEXT);
					for (const m of ctx.messages) {
						if (m.role === "user" || m.role === "assistant") {
							messages.push({ role: m.role, text: stripC1TurnTailTags(extractMessageText(m)) });
						}
					}
				}
				let existingMarkdown: string | null = null;
				try {
					const execClient = this.getSlotExecClient(slot);
					const hello = await execClient.hello();
					existingMarkdown = await execClient.fsRead({
						projectId: slot.projectId,
						epoch: slot.authority?.epoch ?? 1,
						path: "GLOSSARY.md",
						hello,
					});
				} catch {
					existingMarkdown = null;
				}
				const scanned = scanGlossaryCandidates({
					messages,
					memoryNodes,
					existingMarkdown,
				});
				return {
					type: "glossary.scan.ok",
					candidates: scanned.candidates,
					existingFileFound: scanned.existingFileFound,
					glossaryNodeCount: scanned.glossaryNodeCount,
				};
			}

			case "glossary.sync_file": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Writing GLOSSARY.md in the workspace requires explicit confirmation",
					};
				}
				const { slot } = resolved;
				const targetPath = req.path?.trim() || "GLOSSARY.md";
				const meta = this.profile.getProject(slot.projectId);
				const rendered = renderGlossaryMarkdown({
					projectName: meta?.name ?? slot.projectId,
					memoryNodes: slot.memory.listNodes(),
				});
				const execClient = this.getSlotExecClient(slot);
				const hello = await execClient.hello();
				const written = await execClient.fsWrite({
					projectId: slot.projectId,
					epoch: slot.authority?.epoch ?? 1,
					path: targetPath,
					content: rendered.markdown,
					hello,
				});
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root !== undefined) {
					const now = Date.now();
					await root.commit(async (tx) => {
						const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
						pushTimelineEvent(timeline, {
							eventId: `evt-${randomUUID().slice(0, 8)}`,
							kind: "glossary",
							source: "glossary",
							title: `Synced ${written.path}`,
							detail: `${rendered.termCount} term(s), ${written.bytesWritten} bytes`,
							chatId: null,
							entryId: null,
							createdAtMs: now,
						});
					}, BACKGROUND_CONTEXT);
					this.scheduleStandbySync(slot);
				}
				return {
					type: "glossary.sync_file.ok",
					path: written.path,
					termCount: rendered.termCount,
					bytesWritten: written.bytesWritten,
				};
			}

			case "hosts.verify": {
				const endpoint = req.endpoint.trim();
				const hostId = req.hostId?.trim() || endpoint;
				const startedAt = Date.now();
				if (endpoint.length === 0) {
					return {
						type: "hosts.verify.ok",
						result: {
							hostId,
							kind: req.kind,
							endpoint,
							ok: false,
							latencyMs: 0,
							error: "Endpoint is required",
						},
					};
				}
				if (req.kind === "core") {
					try {
						const resp = await sendCoreRequest(endpoint, { type: "hello" }, 5000);
						const latencyMs = Math.max(0, Date.now() - startedAt);
						if (resp.type === "hello.ok") {
							return {
								type: "hosts.verify.ok",
								result: {
									hostId,
									kind: "core",
									endpoint,
									ok: true,
									latencyMs,
									identity: `${resp.ownerId} (${resp.modelMode})`,
								},
							};
						}
						return {
							type: "hosts.verify.ok",
							result: {
								hostId,
								kind: "core",
								endpoint,
								ok: false,
								latencyMs,
								error: `Unexpected Core reply: ${resp.type}`,
							},
						};
					} catch (err) {
						return {
							type: "hosts.verify.ok",
							result: {
								hostId,
								kind: "core",
								endpoint,
								ok: false,
								latencyMs: Math.max(0, Date.now() - startedAt),
								error: err instanceof Error ? err.message : String(err),
							},
						};
					}
				}
				try {
					const probe = new ExecClient(endpoint, this.config.execdSecret);
					const hello = await probe.hello();
					return {
						type: "hosts.verify.ok",
						result: {
							hostId,
							kind: "executor",
							endpoint,
							ok: true,
							latencyMs: Math.max(0, Date.now() - startedAt),
							identity: hello.executor_id,
							workspaceRoot: hello.workspace_root,
						},
					};
				} catch (err) {
					return {
						type: "hosts.verify.ok",
						result: {
							hostId,
							kind: "executor",
							endpoint,
							ok: false,
							latencyMs: Math.max(0, Date.now() - startedAt),
							error: err instanceof Error ? err.message : String(err),
						},
					};
				}
			}

			case "project.set_executor": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Changing a project's Executor requires explicit confirmation",
					};
				}
				const { slot } = resolved;
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) {
					return { type: "error", code: "internal", message: "Missing root conversation" };
				}
				const endpoint = req.endpoint?.trim() ?? "";
				const hostId = req.hostId?.trim() || null;
				const now = Date.now();
				if (endpoint.length === 0) {
					await root.commit(async (tx) => {
						const doc = await tx.doc(C1ExecutorDoc, ROOT_CONVERSATION_ID);
						doc.mode = "default";
						doc.hostId = null;
						doc.endpoint = null;
						doc.executorId = null;
						doc.workspaceRoot = null;
						doc.updatedAtMs = now;
						// Explicitly revoke active epoch policy rules on executor change (prevents A->B->A reactivation).
						const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
						for (const rule of Object.values(policyDoc.items)) {
							if (rule.revokedAtMs === null) {
								rule.revokedAtMs = now;
							}
						}
						const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
						pushTimelineEvent(timeline, {
							eventId: `evt-${randomUUID().slice(0, 8)}`,
							kind: "executor",
							source: "executor",
							title: "Executor reset to Core default",
							detail: this.config.execdSocket,
							chatId: null,
							entryId: null,
							createdAtMs: now,
						});
					}, BACKGROUND_CONTEXT);
					await this.syncSlotExecutor(slot);
					await slot.mcpClients.closeAll();
					this.scheduleStandbySync(slot);
					return { type: "ok", data: { executor: slot.executorView } };
				}

				// Verify target Executor live before switching!
				const candidate = new ExecClient(endpoint, this.config.execdSecret);
				let hello: Awaited<ReturnType<ExecClient["hello"]>>;
				try {
					hello = await candidate.hello();
				} catch (err) {
					return {
						type: "error",
						code: "executor_unreachable",
						message: `Cannot switch Executor: handshake failed (${err instanceof Error ? err.message : String(err)})`,
					};
				}
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1ExecutorDoc, ROOT_CONVERSATION_ID);
					doc.mode = "custom";
					doc.hostId = hostId;
					doc.endpoint = endpoint;
					doc.executorId = hello.executor_id;
					doc.workspaceRoot = hello.workspace_root;
					doc.updatedAtMs = now;
					// Explicitly revoke active epoch policy rules on executor change (prevents A->B->A reactivation).
					const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
					for (const rule of Object.values(policyDoc.items)) {
						if (rule.revokedAtMs === null) {
							rule.revokedAtMs = now;
						}
					}
					const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(timeline, {
						eventId: `evt-${randomUUID().slice(0, 8)}`,
						kind: "executor",
						source: "executor",
						title: `Executor switched to ${hello.executor_id}`,
						detail: `${hostId ?? endpoint} · ${hello.workspace_root}`,
						chatId: null,
						entryId: null,
						createdAtMs: now,
					});
				}, BACKGROUND_CONTEXT);
				await this.syncSlotExecutor(slot);
				await slot.mcpClients.closeAll();
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { executor: slot.executorView } };
			}

			case "project.backup": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const backup = createProjectBackupSync({
					dataDir: this.config.dataDir,
					projectId: slot.projectId,
					dbPath: slot.dbPath,
					epoch: slot.authority?.epoch ?? 1,
					ownerId: slot.authority?.ownerId ?? this.config.ownerId,
				});
				if (!slot.readOnly && slot.harness !== null) {
					const root = await slot.harness.root(BACKGROUND_CONTEXT);
					await root.commit(async (tx) => {
						const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
						pushTimelineEvent(timeline, {
							eventId: `evt-${randomUUID().slice(0, 8)}`,
							kind: "backup",
							source: "backup",
							title: `Created verified backup ${backup.backupId}`,
							detail: `${backup.sizeBytes} bytes · sha256=${backup.sha256.slice(0, 12)}…`,
							chatId: null,
							entryId: null,
							createdAtMs: backup.createdAtMs,
						});
					}, BACKGROUND_CONTEXT);
				}
				return { type: "project.backup.ok", backup };
			}

			case "project.backups_list": {
				if (!isSafeId(req.projectId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid projectId ${req.projectId}` };
				}
				return {
					type: "project.backups_list.ok",
					backups: listProjectBackupsSync(this.config.dataDir, req.projectId),
				};
			}

			case "project.verify_backup": {
				if (!isSafeId(req.projectId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid projectId ${req.projectId}` };
				}
				const check = verifyProjectBackupSync(this.config.dataDir, req.projectId, req.backupId);
				return {
					type: "project.verify_backup.ok",
					...check,
				};
			}

			case "project.restore_backup": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Restoring a project backup requires explicit confirmation",
					};
				}
				const { slot } = resolved;
				let verified: ReturnType<typeof readVerifiedBackupBytesSync>;
				try {
					verified = readVerifiedBackupBytesSync(this.config.dataDir, slot.projectId, req.backupId);
				} catch (err) {
					return {
						type: "error",
						code: "backup_invalid",
						message: err instanceof Error ? err.message : String(err),
					};
				}

				const liveEpoch = slot.authority?.epoch ?? 1;
				const newEpoch = Math.max(liveEpoch, verified.backupEpoch) + 1;

				// Always capture a pre-restore safety backup so the restore itself is reversible!
				const safetyBackup = createProjectBackupSync({
					dataDir: this.config.dataDir,
					projectId: slot.projectId,
					dbPath: slot.dbPath,
					epoch: liveEpoch,
					ownerId: this.config.ownerId,
				});

				await this.closeSlotHarness(slot);
				stageSnapshotSync(slot.dbPath, slot.projectId, newEpoch, this.config.ownerId, verified.bytes, verified.sha256);
				slot.authority = updateAuthoritySync(slot.dbPath, "active", {
					epoch: newEpoch,
					ownerId: this.config.ownerId,
				});
				slot.readOnly = false;
				const existingMeta = this.profile.getProject(slot.projectId);
				this.profile.upsertProject({
					projectId: slot.projectId,
					name: existingMeta?.name ?? this.config.projectName ?? slot.projectId,
					workspacePath: existingMeta?.workspacePath ?? this.config.workspacePath ?? process.cwd(),
					ownerId: this.config.ownerId,
					ownerSocket: this.config.socketPath,
					epoch: newEpoch,
				});
				await this.openSlotHarness(slot, false);
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root !== undefined) {
					const now = Date.now();
					await root.commit(async (tx) => {
						const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
						pushTimelineEvent(timeline, {
							eventId: `evt-${randomUUID().slice(0, 8)}`,
							kind: "backup",
							source: "backup",
							title: `Restored backup ${req.backupId} (e${newEpoch})`,
							detail: `Safety snapshot: ${safetyBackup.backupId}`,
							chatId: null,
							entryId: null,
							createdAtMs: now,
						});
					}, BACKGROUND_CONTEXT);
				}
				await this.rebindStaleEpochApprovals(slot);
				slot.harness?.resume();
				this.scheduleStandbySync(slot);
				return {
					type: "project.restore_backup.ok",
					backupId: req.backupId,
					safetyBackupId: safetyBackup.backupId,
					newEpoch,
				};
			}

			case "modules.export": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const doc = await harness.snapshot(C1ModulesDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const spec = doc?.items[req.moduleId.trim().toLowerCase()];
				if (spec === undefined) {
					return { type: "error", code: "not_found", message: `Unknown module ${req.moduleId}` };
				}
				try {
					const exported = exportModuleBundle(spec);
					return {
						type: "modules.export.ok",
						moduleId: spec.moduleId,
						bundleJson: exported.bundleJson,
						deepLink: exported.deepLink,
					};
				} catch (err) {
					return {
						type: "error",
						code: "export_rejected",
						message: err instanceof Error ? err.message : String(err),
					};
				}
			}

			case "modules.preview_import": {
				try {
					const parsed = parseModuleBundleOrLink(req.input);
					return {
						type: "modules.preview_import.ok",
						preview: parsed.preview,
					};
				} catch (err) {
					return {
						type: "error",
						code: "invalid_bundle",
						message: err instanceof Error ? err.message : String(err),
					};
				}
			}

			case "modules.import": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Installing a shared module or c1:// deep link requires explicit confirmation",
					};
				}
				let parsed: ReturnType<typeof parseModuleBundleOrLink>;
				try {
					parsed = parseModuleBundleOrLink(req.input);
				} catch (err) {
					return {
						type: "error",
						code: "invalid_bundle",
						message: err instanceof Error ? err.message : String(err),
					};
				}
				return this.handleRequest({
					type: "modules.upsert",
					projectId: req.projectId,
					moduleId: parsed.bundle.moduleId,
					name: parsed.bundle.name,
					enabled: true,
					...(parsed.bundle.promptSection === undefined ? {} : { promptSection: parsed.bundle.promptSection }),
					tools: parsed.bundle.tools,
					hooks: parsed.bundle.hooks,
				});
			}

			case "project.move": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const current = slot.authority;
				if (current === null) return { type: "error", code: "internal", message: "Missing authority" };
				const migrateMode = req.migrateMcpSecrets ?? "prompt";
				if (migrateMode !== "prompt" && migrateMode !== "include" && migrateMode !== "skip") {
					return {
						type: "error",
						code: "invalid_argument",
						message: `Unsupported migrateMcpSecrets mode "${String(req.migrateMcpSecrets)}"; expected "prompt", "include", or "skip"`,
					};
				}

				// Two-step opt-in project MCP secret migration: inspect non-secret metadata FIRST (zero OS keychain prompts).
				const mcpDoc =
					slot.harness === null
						? undefined
						: await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const secretServers = Object.values(mcpDoc?.items ?? {})
					.filter((s) => s.hasSecret)
					.sort((a, b) => (a.serverId < b.serverId ? -1 : a.serverId > b.serverId ? 1 : 0));

				let mcpSecretsToTransfer: McpServerSecretTransferEntry[] | undefined;
				if (secretServers.length > 0) {
					if (migrateMode === "prompt") {
						const services: McpMoveSecretServiceView[] = secretServers.map((s) => {
							const secretKinds: ("bearer_token" | "headers" | "env")[] = [];
							if (s.hasBearerToken) secretKinds.push("bearer_token");
							if (s.secretHeaderNames.length > 0) secretKinds.push("headers");
							if (s.secretEnvKeys.length > 0) secretKinds.push("env");
							return {
								serverId: s.serverId,
								name: s.name,
								transport: s.transport,
								secretKinds,
							};
						});
						const names = services.map((s) => `${s.name} (${s.serverId})`).join(", ");
						return {
							type: "project.move.secrets_required",
							projectId: req.projectId,
							targetOwnerId: req.targetOwnerId,
							targetSocket: req.targetSocket,
							services,
							message: `This project has host-local MCP secrets configured for: ${names}. Confirm migrateMcpSecrets="include" to read them from your OS keychain and transfer in-memory to ${req.targetOwnerId}, or migrateMcpSecrets="skip" to move without secrets.`,
						};
					}
					if (migrateMode === "include") {
						mcpSecretsToTransfer = [];
						for (const srv of secretServers) {
							const bundle = await this.mcpSecrets.getSecret(req.projectId, srv.serverId);
							if (bundle !== undefined) {
								mcpSecretsToTransfer.push({
									serverId: srv.serverId,
									...(bundle.bearerToken === undefined ? {} : { bearerToken: bundle.bearerToken }),
									...(bundle.headers === undefined ? {} : { headers: bundle.headers }),
									...(bundle.env === undefined ? {} : { env: bundle.env }),
								});
							}
						}
					}
				}

				const newEpoch = current.epoch + 1;
				const existingMeta = this.profile.getProject(req.projectId);
				const projectName = existingMeta?.name ?? this.config.projectName ?? req.projectId;
				const workspacePath = existingMeta?.workspacePath ?? this.config.workspacePath ?? process.cwd();

				slot.authority = updateAuthoritySync(slot.dbPath, "freezing");
				await this.closeSlotHarness(slot);

				const rollbackPreFenceFreeze = async (): Promise<void> => {
					slot.authority = updateAuthoritySync(slot.dbPath, "active");
					slot.readOnly = false;
					await this.openSlotHarness(slot, false);
					slot.harness?.resume();
				};

				let stageResp: C1Response;
				try {
					const snapshot = checkpointAndReadSnapshotSync(slot.dbPath);
					stageResp = await sendCoreRequest(req.targetSocket, {
						type: "transfer.stage",
						projectId: req.projectId,
						projectName,
						workspacePath,
						newEpoch,
						sourceOwnerId: this.config.ownerId,
						sqliteBase64: snapshot.bytes.toString("base64"),
						sha256: snapshot.sha256,
						...(mcpSecretsToTransfer !== undefined && mcpSecretsToTransfer.length > 0
							? { mcpSecrets: mcpSecretsToTransfer }
							: {}),
					});
				} catch (err) {
					await rollbackPreFenceFreeze();
					return {
						type: "error",
						code: "stage_failed",
						message: `Destination staging failed (source rolled back to active): ${err instanceof Error ? err.message : String(err)}`,
					};
				}
				if (stageResp.type !== "ok") {
					await rollbackPreFenceFreeze();
					return {
						type: "error",
						code: "stage_failed",
						message: `Destination staging failed (source rolled back to active): ${JSON.stringify(stageResp)}`,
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
						migratedMcpSecretsCount: mcpSecretsToTransfer?.length ?? 0,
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
				// Staged MCP secrets stay strictly in memory until `transfer.activate` writes them to host-local keychain.
				slot.stagedMcpSecrets = req.mcpSecrets;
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
				const stagedSecrets = slot.stagedMcpSecrets;
				slot.stagedMcpSecrets = undefined;
				if (stagedSecrets !== undefined && stagedSecrets.length > 0) {
					for (const entry of stagedSecrets) {
						if (!isSafeMcpServerId(entry.serverId)) continue;
						await this.mcpSecrets.setSecret(req.projectId, entry.serverId, {
							...(entry.bearerToken === undefined ? {} : { bearerToken: entry.bearerToken }),
							...(entry.headers === undefined ? {} : { headers: entry.headers }),
							...(entry.env === undefined ? {} : { env: entry.env }),
						});
					}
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
				await this.reconcileMcpAuthOnDestination(slot);
				await this.rebindStaleEpochApprovals(slot);
				slot.harness?.resume();
				return { type: "ok", data: { state: slot.authority.state, epoch: slot.authority.epoch } };
			}

			case "chat.compact": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const conv = await this.resolveConversation(resolved.slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };
				if (req.instructions !== undefined && typeof req.instructions !== "string") {
					return { type: "error", code: "invalid_argument", message: "instructions must be a string" };
				}
				const instructions =
					req.instructions !== undefined && req.instructions.trim().length > 0 ? req.instructions.trim() : undefined;
				const taskId = await conv.compact(instructions, BACKGROUND_CONTEXT);
				harness.resume();
				this.scheduleStandbySync(resolved.slot);
				return { type: "ok", data: { taskId: String(taskId), conversationId: String(conv.id) } };
			}

			case "compaction.configure": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const harness = resolved.slot.harness;
				if (harness === null) return { type: "error", code: "internal", message: "Harness not open" };
				const conv = await this.resolveConversation(resolved.slot, req.conversationId);
				if (conv === undefined) return { type: "error", code: "not_found", message: "Conversation not found" };

				if (req.enabled !== undefined && typeof req.enabled !== "boolean") {
					return { type: "error", code: "invalid_argument", message: "enabled must be a boolean" };
				}

				for (const [field, val] of [
					["reserveTokens", req.reserveTokens],
					["keepRecentTokens", req.keepRecentTokens],
					["backgroundTokens", req.backgroundTokens],
				] as const) {
					if (val !== undefined && !(Number.isSafeInteger(val) && val >= 0)) {
						return {
							type: "error",
							code: "invalid_argument",
							message: `${field} must be a non-negative integer`,
						};
					}
				}

				if (req.overrideModel !== undefined && req.overrideModel !== null) {
					if (
						typeof req.overrideModel !== "object" ||
						Array.isArray(req.overrideModel) ||
						typeof req.overrideModel.provider !== "string" ||
						req.overrideModel.provider.trim().length === 0 ||
						typeof req.overrideModel.modelId !== "string" ||
						req.overrideModel.modelId.trim().length === 0
					) {
						return {
							type: "error",
							code: "invalid_argument",
							message: "overrideModel must be null or { provider, modelId }",
						};
					}
					const found = this.models.getModel(req.overrideModel.provider, req.overrideModel.modelId);
					if (found === undefined) {
						return {
							type: "error",
							code: "unknown_model",
							message: `Unknown compaction override model ${req.overrideModel.provider}/${req.overrideModel.modelId}`,
						};
					}
				}

				const currentAgent = await conv.agent(BACKGROUND_CONTEXT);
				const hasPolicyUpdate =
					req.enabled !== undefined ||
					req.reserveTokens !== undefined ||
					req.keepRecentTokens !== undefined ||
					req.backgroundTokens !== undefined;
				if (hasPolicyUpdate) {
					const prev = currentAgent.compaction;
					const nextPolicy: CompactionSettings = {
						...(prev === undefined ? {} : prev),
						...(req.enabled === undefined ? {} : { enabled: req.enabled }),
						...(req.reserveTokens === undefined ? {} : { reserveTokens: req.reserveTokens }),
						...(req.keepRecentTokens === undefined ? {} : { keepRecentTokens: req.keepRecentTokens }),
						...(req.backgroundTokens === undefined ? {} : { backgroundTokens: req.backgroundTokens }),
						...(req.backgroundTokens !== undefined && currentAgent.model !== undefined
							? {
									modelOverrides: {
										...(prev?.modelOverrides ?? {}),
										[`${currentAgent.model.provider}/${currentAgent.model.modelId}`]: {
											...(prev?.modelOverrides?.[`${currentAgent.model.provider}/${currentAgent.model.modelId}`] ?? {}),
											backgroundTokens: req.backgroundTokens,
										},
									},
								}
							: {}),
					};
					await conv.configure({ compaction: nextPolicy }, BACKGROUND_CONTEXT);
				}

				if (req.overrideModel !== undefined) {
					await conv.commit(async (tx) => {
						const doc = await tx.doc(C1CompactionDoc, conv.id);
						if (req.overrideModel === null) {
							doc.overrideProvider = null;
							doc.overrideModelId = null;
						} else if (req.overrideModel !== undefined) {
							doc.overrideProvider = req.overrideModel.provider;
							doc.overrideModelId = req.overrideModel.modelId;
						}
					}, BACKGROUND_CONTEXT);
				}

				const updatedDoc = await harness.snapshot(C1CompactionDoc, conv.id, BACKGROUND_CONTEXT);
				this.scheduleStandbySync(resolved.slot);
				return {
					type: "ok",
					data: {
						conversationId: String(conv.id),
						compaction: compactionDocToView(updatedDoc),
					},
				};
			}

			case "mcp.list": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const doc =
					slot.harness === null
						? undefined
						: await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const servers = Object.values(doc?.items ?? {})
					.map(mcpServerToView)
					.sort((a, b) => (a.serverId < b.serverId ? -1 : a.serverId > b.serverId ? 1 : 0));
				return { type: "mcp.list.ok", servers };
			}

			case "mcp.upsert": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const serverId = req.serverId.trim().toLowerCase();
				const name = req.name.trim();
				if (!isSafeMcpServerId(serverId) || name.length === 0) {
					return {
						type: "error",
						code: "invalid_argument",
						message: "Valid lowercase serverId and non-empty name are required",
					};
				}
				if (req.transport !== "streamable_http" && req.transport !== "stdio") {
					return {
						type: "error",
						code: "invalid_argument",
						message: `Unsupported MCP transport "${String(req.transport)}"; expected "streamable_http" or "stdio"`,
					};
				}

				let normalizedUrl: string | null = null;
				const normalizedHeaders: Record<string, string> = {};
				const allowPrivateNetwork = req.allowPrivateNetwork === true;
				let normalizedCommand: string | null = null;
				let normalizedArgs: string[] = [];
				let normalizedCwd: string | null = null;
				const normalizedEnv: Record<string, string> = {};
				let normalizedSandbox = parseSandboxTier(req.sandbox ?? "read_only");

				if (req.transport === "streamable_http") {
					if (!req.url || req.url.trim().length === 0) {
						return {
							type: "error",
							code: "invalid_argument",
							message: "Streamable HTTP MCP server requires a valid http/https URL",
						};
					}
					try {
						normalizedUrl = validateMcpHttpUrl(req.url.trim()).toString();
					} catch (err) {
						return {
							type: "error",
							code: "invalid_argument",
							message: err instanceof Error ? err.message : String(err),
						};
					}
					for (const [rawKey, rawVal] of Object.entries(req.headers ?? {})) {
						const k = rawKey.trim();
						const v = rawVal.trim();
						if (k.length === 0) continue;
						const lower = k.toLowerCase();
						if (
							lower === "authorization" ||
							lower === "proxy-authorization" ||
							lower === "cookie" ||
							/(?:^|-)(?:token|secret|password|api-?key|auth-?key|credential)(?:$|-)/i.test(k)
						) {
							return {
								type: "error",
								code: "invalid_argument",
								message: `Refusing secret header "${k}" in plaintext MCP config; use mcp.set_secret instead`,
							};
						}
						if (isForbiddenMcpHeaderName(k) || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/.test(k) || /[\r\n\0]/.test(v)) {
							return {
								type: "error",
								code: "invalid_argument",
								message: `Invalid or forbidden MCP header "${k}"`,
							};
						}
						normalizedHeaders[k] = v;
					}
					normalizedSandbox = "read_only";
				} else {
					const cmd = req.command?.trim() ?? "";
					if (cmd.length === 0 || /[\r\n\0]/.test(cmd)) {
						return {
							type: "error",
							code: "invalid_argument",
							message: "stdio MCP server requires a non-empty command executable (without NUL/newlines)",
						};
					}
					if (normalizedSandbox === null || normalizedSandbox === "unsandboxed") {
						return {
							type: "error",
							code: "invalid_argument",
							message:
								'stdio MCP sandbox must be "read_only", "workspace_write", or "workspace_write_net" (never unsandboxed)',
						};
					}
					normalizedCommand = cmd;
					normalizedArgs = (req.args ?? []).map((a) => String(a));
					if (normalizedArgs.some((a) => a.includes("\0"))) {
						return {
							type: "error",
							code: "invalid_argument",
							message: "stdio MCP args must not contain NUL bytes",
						};
					}
					normalizedCwd = req.cwd?.trim() ? req.cwd.trim() : null;
					if (normalizedCwd !== null && /[\r\n\0]/.test(normalizedCwd)) {
						return {
							type: "error",
							code: "invalid_argument",
							message: "stdio MCP cwd contains invalid control characters",
						};
					}
					for (const [rawKey, rawVal] of Object.entries(req.env ?? {})) {
						const k = rawKey.trim();
						if (k.length === 0) continue;
						if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(k) || rawVal.includes("\0")) {
							return {
								type: "error",
								code: "invalid_argument",
								message: `Invalid MCP env var "${k}"`,
							};
						}
						if (isDisallowedMcpEnvKey(k)) {
							return {
								type: "error",
								code: "invalid_argument",
								message: `Refusing disallowed env var "${k}"`,
							};
						}
						if (
							/(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|CREDENTIAL|CREDENTIALS)(?:$|_)/i.test(
								k,
							)
						) {
							return {
								type: "error",
								code: "invalid_argument",
								message: `Refusing secret env var "${k}" in plaintext MCP config; use mcp.set_secret instead`,
							};
						}
						normalizedEnv[k] = rawVal;
					}
				}

				const { slot } = resolved;
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				const now = Date.now();
				let savedServer: StoredMcpServerConfig | null = null;
				let configChanged = false;
				let endpointOrBinaryChanged = false;
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
					const prev = doc.items[serverId];
					const hasSecret = prev?.hasSecret ?? false;
					const hasBearerToken = prev?.hasBearerToken ?? false;
					const secretHeaderNames = [...(prev?.secretHeaderNames ?? [])];
					const secretEnvKeys = [...(prev?.secretEnvKeys ?? [])];
					const secretRevision = prev?.secretRevision ?? 0;
					const configDigest = computeMcpServerConfigDigest({
						serverId,
						transport: req.transport,
						url: normalizedUrl,
						headers: normalizedHeaders,
						allowPrivateNetwork,
						command: normalizedCommand,
						args: normalizedArgs,
						cwd: normalizedCwd,
						env: normalizedEnv,
						sandbox: normalizedSandbox ?? "read_only",
						hasBearerToken,
						secretHeaderNames,
						secretEnvKeys,
						secretRevision,
					});
					configChanged = prev !== undefined && (prev.configDigest !== configDigest || prev.enabled !== req.enabled);
					endpointOrBinaryChanged =
						prev !== undefined &&
						(prev.transport !== req.transport ||
							prev.url !== normalizedUrl ||
							prev.command !== normalizedCommand ||
							prev.args.length !== normalizedArgs.length ||
							prev.args.some((a, i) => normalizedArgs[i] !== a));
					const sandboxOrCwdChanged =
						prev !== undefined &&
						!endpointOrBinaryChanged &&
						(prev.sandbox !== (normalizedSandbox ?? "read_only") || prev.cwd !== normalizedCwd);
					const next: StoredMcpServerConfig = {
						serverId,
						name,
						enabled: req.enabled,
						transport: req.transport,
						url: normalizedUrl,
						headers: normalizedHeaders,
						allowPrivateNetwork,
						command: normalizedCommand,
						args: normalizedArgs,
						cwd: normalizedCwd,
						env: normalizedEnv,
						sandbox: normalizedSandbox ?? "read_only",
						hasSecret,
						hasBearerToken,
						secretHeaderNames,
						secretEnvKeys,
						secretRevision,
						configDigest,
						catalogDigest: endpointOrBinaryChanged ? null : (prev?.catalogDigest ?? null),
						acknowledgedCatalogDigest:
							endpointOrBinaryChanged || sandboxOrCwdChanged ? null : (prev?.acknowledgedCatalogDigest ?? null),
						schemaChangedAtMs: endpointOrBinaryChanged
							? null
							: sandboxOrCwdChanged
								? now
								: (prev?.schemaChangedAtMs ?? null),
						schemaChangedSummary: endpointOrBinaryChanged
							? null
							: sandboxOrCwdChanged
								? "Server sandbox/cwd configuration changed; re-sync required"
								: (prev?.schemaChangedSummary ?? null),
						toolCount: endpointOrBinaryChanged ? 0 : (prev?.toolCount ?? 0),
						protocolVersion: endpointOrBinaryChanged ? null : (prev?.protocolVersion ?? null),
						lastSyncedAtMs: endpointOrBinaryChanged ? null : (prev?.lastSyncedAtMs ?? null),
						lastError: endpointOrBinaryChanged ? null : (prev?.lastError ?? null),
						authRequired: prev?.authRequired ?? false,
						createdAtMs: prev?.createdAtMs ?? now,
						updatedAtMs: now,
					};
					doc.items[serverId] = next;
					savedServer = cloneStoredMcpServer(next);

					if (configChanged) {
						const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
						for (const rule of Object.values(policyDoc.items)) {
							if (rule.revokedAtMs === null && rule.scopeKind === "mcp_server_write" && rule.mcpServerId === serverId) {
								rule.revokedAtMs = now;
							}
						}
					}

					const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
					pushTimelineEvent(timeline, {
						eventId: `evt-${randomUUID().slice(0, 8)}`,
						kind: "mcp",
						source: `mcp:${serverId}`,
						title: `${prev ? "Updated" : "Configured"} MCP server "${name}" (${req.transport})`,
						detail: req.enabled ? "enabled" : "disabled",
						chatId: null,
						entryId: null,
						createdAtMs: now,
					});
				}, BACKGROUND_CONTEXT);

				if (endpointOrBinaryChanged) {
					slot.mcpCatalog.deleteServerTools(serverId);
				}
				if (configChanged || !req.enabled) {
					await slot.mcpClients.closeServer(serverId);
				}
				this.scheduleStandbySync(slot);
				return {
					type: "ok",
					data: { server: savedServer === null ? null : mcpServerToView(savedServer) },
				};
			}

			case "mcp.delete": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Deleting an MCP server requires explicit confirmation",
					};
				}
				const serverId = req.serverId.trim().toLowerCase();
				if (!isSafeMcpServerId(serverId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid serverId ${serverId}` };
				}
				const { slot } = resolved;
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };

				await slot.mcpClients.closeServer(serverId);
				slot.mcpCatalog.deleteServerTools(serverId);
				await this.mcpSecrets.deleteSecret(slot.projectId, serverId);

				const now = Date.now();
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
					const existing = doc.items[serverId];
					if (existing !== undefined) {
						delete doc.items[serverId];
						const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
						for (const rule of Object.values(policyDoc.items)) {
							if (rule.revokedAtMs === null && rule.scopeKind === "mcp_server_write" && rule.mcpServerId === serverId) {
								rule.revokedAtMs = now;
							}
						}
						const timeline = await tx.doc(C1TimelineDoc, ROOT_CONVERSATION_ID);
						pushTimelineEvent(timeline, {
							eventId: `evt-${randomUUID().slice(0, 8)}`,
							kind: "mcp",
							source: `mcp:${serverId}`,
							title: `Removed MCP server "${existing.name}"`,
							detail: null,
							chatId: null,
							entryId: null,
							createdAtMs: now,
						});
					}
				}, BACKGROUND_CONTEXT);
				this.scheduleStandbySync(slot);
				return { type: "ok", data: { serverId, deleted: true } };
			}

			case "mcp.set_secret": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const serverId = req.serverId.trim().toLowerCase();
				if (!isSafeMcpServerId(serverId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid serverId ${serverId}` };
				}
				const { slot } = resolved;
				const serversDoc = await slot.harness?.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				if (serversDoc?.items[serverId] === undefined) {
					return { type: "error", code: "not_found", message: `Unknown MCP server ${serverId}` };
				}
				let metadata: ReturnType<typeof normalizeSecretBundle>["metadata"];
				try {
					metadata = await this.mcpSecrets.setSecret(slot.projectId, serverId, {
						...(req.bearerToken === undefined ? {} : { bearerToken: req.bearerToken }),
						...(req.headers === undefined ? {} : { headers: req.headers }),
						...(req.env === undefined ? {} : { env: req.env }),
					});
				} catch (err) {
					return {
						type: "error",
						code: "invalid_argument",
						message: err instanceof Error ? err.message : String(err),
					};
				}

				await slot.mcpClients.closeServer(serverId);
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };
				const now = Date.now();
				let updatedServer: StoredMcpServerConfig | null = null;
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
					const srv = doc.items[serverId];
					if (srv === undefined) return;
					srv.hasSecret = true;
					srv.hasBearerToken = metadata.hasBearerToken;
					srv.secretHeaderNames = [...metadata.secretHeaderNames];
					srv.secretEnvKeys = [...metadata.secretEnvKeys];
					srv.secretRevision = (srv.secretRevision ?? 0) + 1;
					srv.authRequired = false;
					srv.lastError = null;
					srv.configDigest = computeMcpServerConfigDigest({
						serverId: srv.serverId,
						transport: srv.transport,
						url: srv.url,
						headers: srv.headers,
						allowPrivateNetwork: srv.allowPrivateNetwork,
						command: srv.command,
						args: srv.args,
						cwd: srv.cwd,
						env: srv.env,
						sandbox: srv.sandbox,
						hasBearerToken: srv.hasBearerToken,
						secretHeaderNames: srv.secretHeaderNames,
						secretEnvKeys: srv.secretEnvKeys,
						secretRevision: srv.secretRevision,
					});
					srv.updatedAtMs = now;
					updatedServer = cloneStoredMcpServer(srv);

					// Rotating or changing MCP credentials invalidates prior server-scoped write trust rules.
					const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
					for (const rule of Object.values(policyDoc.items)) {
						if (rule.revokedAtMs === null && rule.scopeKind === "mcp_server_write" && rule.mcpServerId === serverId) {
							rule.revokedAtMs = now;
						}
					}
				}, BACKGROUND_CONTEXT);
				this.scheduleStandbySync(slot);
				return {
					type: "ok",
					data: { server: updatedServer === null ? null : mcpServerToView(updatedServer) },
				};
			}

			case "mcp.delete_secret": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				if (!req.confirmed) {
					return {
						type: "error",
						code: "confirmation_required",
						message: "Deleting host-local MCP secrets requires explicit confirmation",
					};
				}
				const serverId = req.serverId.trim().toLowerCase();
				if (!isSafeMcpServerId(serverId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid serverId ${serverId}` };
				}
				const { slot } = resolved;
				const root = await slot.harness?.root(BACKGROUND_CONTEXT);
				if (root === undefined) return { type: "error", code: "internal", message: "Missing root conversation" };

				await this.mcpSecrets.deleteSecret(slot.projectId, serverId);
				await slot.mcpClients.closeServer(serverId);
				const now = Date.now();
				let updatedServer: StoredMcpServerConfig | null = null;
				await root.commit(async (tx) => {
					const doc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
					const srv = doc.items[serverId];
					if (srv === undefined) return;
					srv.hasSecret = false;
					srv.hasBearerToken = false;
					srv.secretHeaderNames = [];
					srv.secretEnvKeys = [];
					srv.secretRevision = (srv.secretRevision ?? 0) + 1;
					srv.configDigest = computeMcpServerConfigDigest({
						serverId: srv.serverId,
						transport: srv.transport,
						url: srv.url,
						headers: srv.headers,
						allowPrivateNetwork: srv.allowPrivateNetwork,
						command: srv.command,
						args: srv.args,
						cwd: srv.cwd,
						env: srv.env,
						sandbox: srv.sandbox,
						hasBearerToken: false,
						secretHeaderNames: [],
						secretEnvKeys: [],
						secretRevision: srv.secretRevision,
					});
					srv.updatedAtMs = now;
					updatedServer = cloneStoredMcpServer(srv);

					const policyDoc = await tx.doc(C1PolicyRulesDoc, ROOT_CONVERSATION_ID);
					for (const rule of Object.values(policyDoc.items)) {
						if (rule.revokedAtMs === null && rule.scopeKind === "mcp_server_write" && rule.mcpServerId === serverId) {
							rule.revokedAtMs = now;
						}
					}
				}, BACKGROUND_CONTEXT);
				this.scheduleStandbySync(slot);
				return {
					type: "ok",
					data: {
						serverId,
						deleted: true,
						...(updatedServer === null ? {} : { server: mcpServerToView(updatedServer) }),
					},
				};
			}

			case "mcp.sync": {
				const resolved = await this.resolveWritableSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const serverId = req.serverId.trim().toLowerCase();
				if (!isSafeMcpServerId(serverId)) {
					return { type: "error", code: "invalid_argument", message: `Invalid serverId ${serverId}` };
				}
				const { slot } = resolved;
				const serversDoc = await slot.harness?.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const srv = serversDoc?.items[serverId];
				if (srv === undefined) {
					return { type: "error", code: "not_found", message: `Unknown MCP server ${serverId}` };
				}
				const secretBundle = await this.mcpSecrets.getSecret(slot.projectId, serverId);
				if (srv.hasSecret && secretBundle === undefined) {
					await this.markMcpServerAuthRequired(
						slot,
						serverId,
						"Host-local MCP credentials are missing on this Core host",
					);
					return {
						type: "error",
						code: "mcp_auth_required",
						message: `MCP server "${serverId}" requires host-local credentials on this Core host`,
					};
				}

				try {
					const listed = await slot.mcpClients.listTools(mcpServerToConnectConfig(srv), secretBundle);
					const applied = await this.applyMcpCatalogUpdate(
						slot,
						serverId,
						listed.tools,
						listed.protocolVersion,
						req.acknowledgeSchemaChange === true,
					);
					if (applied === null) {
						return { type: "error", code: "not_found", message: `MCP server ${serverId} disappeared during sync` };
					}
					return {
						type: "mcp.sync.ok",
						server: mcpServerToView(applied.server),
						sync: {
							toolCount: applied.diff.toolCount,
							catalogDigest: applied.diff.catalogDigest,
							...(applied.diff.previousCatalogDigest === null
								? {}
								: { previousCatalogDigest: applied.diff.previousCatalogDigest }),
							addedTools: applied.diff.addedTools,
							removedTools: applied.diff.removedTools,
							modifiedTools: applied.diff.modifiedTools,
							changed: applied.diff.changed,
							schemaChangePending: hasUnacknowledgedSchemaChange(applied.server),
						},
					};
				} catch (err) {
					const msg = err instanceof Error ? err.message : String(err);
					if (isMcpAuthError(err)) {
						await this.markMcpServerAuthRequired(slot, serverId, msg);
						return {
							type: "error",
							code: "mcp_auth_required",
							message: `Authentication failed while syncing MCP server "${serverId}": ${msg}`,
						};
					}
					const root = await slot.harness?.root(BACKGROUND_CONTEXT);
					if (root !== undefined) {
						await root.commit(async (tx) => {
							const doc = await tx.doc(C1McpServersDoc, ROOT_CONVERSATION_ID);
							const target = doc.items[serverId];
							if (target !== undefined) {
								target.lastError = msg.slice(0, 400);
								target.updatedAtMs = Date.now();
							}
						}, BACKGROUND_CONTEXT);
					}
					return {
						type: "error",
						code: "mcp_sync_failed",
						message: `Failed to sync MCP server "${serverId}": ${msg}`,
					};
				}
			}

			case "mcp.catalog_search": {
				const resolved = await this.resolveSlot(req.projectId);
				if ("error" in resolved) return resolved.error;
				const { slot } = resolved;
				const doc =
					slot.harness === null
						? undefined
						: await slot.harness.snapshot(C1McpServersDoc, ROOT_CONVERSATION_ID, BACKGROUND_CONTEXT);
				const enabledServerIds = Object.values(doc?.items ?? {})
					.filter((s) => s.enabled)
					.map((s) => s.serverId);
				const filterServer = req.serverId?.trim().toLowerCase() || undefined;
				const hits = slot.mcpCatalog.search(req.query, {
					...(filterServer === undefined ? {} : { serverId: filterServer }),
					enabledServerIds,
					...(req.limit === undefined ? {} : { limit: req.limit }),
				});
				return {
					type: "mcp.catalog_search.ok",
					tools: hits.map(catalogToolToView),
				};
			}

			case "shutdown":
				setImmediate(() => {
					void this.stop().then(() => process.exit(0));
				});
				return { type: "ok" };

			default:
				return {
					type: "error",
					code: "unknown_request",
					message: `Unknown request type: ${String((req as { type?: unknown }).type)}`,
				};
		}
	}
}
