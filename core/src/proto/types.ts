export type AuthorityState = "active" | "freezing" | "fenced" | "staging";

export interface MovedTarget {
	readonly ownerId: string;
	readonly socket: string;
	readonly epoch: number;
}

export interface AuthorityRecord {
	readonly projectId: string;
	readonly state: AuthorityState;
	readonly epoch: number;
	readonly ownerId: string;
	readonly movedTo?: MovedTarget;
	readonly updatedAtMs: number;
}

export interface ModelSelection {
	readonly provider: string;
	readonly modelId: string;
}

export interface ModelCatalogEntry {
	readonly provider: string;
	readonly modelId: string;
	readonly name: string;
	readonly configured: boolean;
}

export interface CredentialStatusEntry {
	readonly providerId: string;
	readonly configured: boolean;
	readonly credentialType?: "api_key" | "oauth";
	readonly supportsApiKey?: boolean;
	readonly supportsOAuth?: boolean;
	readonly oauthLabel?: string;
}

export interface PendingQuestionView {
	readonly questionId: string;
	readonly callId: string;
	readonly taskId: string;
	readonly prompt: string;
	readonly options: readonly string[];
	readonly allowFreeText: boolean;
	readonly status: "pending" | "answered";
	readonly answer?: string;
	readonly createdAtMs: number;
}

export interface OperatorPreferenceView {
	readonly key: string;
	readonly label: string;
	readonly value: string;
	readonly category: "communication" | "general";
	readonly updatedAtMs: number;
}

export interface RecoveryItemView {
	readonly projectId: string;
	readonly projectName: string;
	readonly ownerId: string;
	readonly ownerSocket: string;
	readonly conversationId?: string;
	readonly chatTitle?: string;
	readonly kind:
		| "pending_approval"
		| "pending_question"
		| "uncertain_job"
		| "run_failure"
		| "unreachable_core"
		| "fenced_project";
	readonly title: string;
	readonly detail: string;
	readonly severity: "action" | "warning" | "error";
}

export interface OAuthFlowView {
	readonly flowId: string;
	readonly providerId: string;
	readonly status: "pending" | "completed" | "failed" | "cancelled";
	readonly authUrl?: string;
	readonly instructions?: string;
	readonly deviceCode?: string;
	readonly verificationUri?: string;
	readonly promptMessage?: string;
	readonly promptType?: "text" | "secret" | "manual_code" | "select";
	readonly error?: string;
}

export interface ProjectSummary {
	readonly projectId: string;
	readonly name: string;
	readonly workspacePath: string;
	readonly ownerId: string;
	readonly ownerSocket: string;
	readonly epoch: number;
	readonly createdAtMs: number;
	readonly updatedAtMs: number;
}

export interface HostEntry {
	readonly hostId: string;
	readonly name: string;
	readonly kind: "core" | "executor";
	readonly endpoint: string;
	readonly updatedAtMs: number;
	readonly writerHostId: string;
	readonly deleted?: boolean;
}

export interface PreferenceEntry {
	readonly key: string;
	readonly valueJson: string;
	readonly updatedAtMs: number;
	readonly writerHostId: string;
	readonly deleted?: boolean;
}

export type ApprovalSandboxTier = "read_only" | "workspace_write" | "workspace_write_net" | "unsandboxed";
export type PolicyScopeKindView = "workspace_write_files" | "exec_workspace_write" | "mcp_server_write";

export interface PendingApprovalView {
	readonly callId: string;
	readonly taskId: string;
	readonly toolName: string;
	readonly args: Record<string, unknown>;
	readonly scopeDigest: string;
	readonly epoch: number;
	readonly status: "pending" | "approved" | "denied";
	readonly tier?: 1 | 2 | 3;
	readonly sandbox?: ApprovalSandboxTier;
	readonly allowSensitive?: boolean;
	readonly riskReason?: string;
	readonly canGrantEpoch?: boolean;
	readonly grantSource?: "explicit" | "policy_rule";
	readonly policyScopeKind?: PolicyScopeKindView;
	readonly mcpServerId?: string;
	readonly mcpToolName?: string;
}

export interface PolicyRuleView {
	readonly ruleId: string;
	readonly scopeKind: PolicyScopeKindView;
	readonly epoch: number;
	readonly executorId: string;
	readonly executorGeneration: string;
	readonly workspaceRoot: string;
	readonly mcpServerId?: string;
	readonly mcpCatalogDigest?: string;
	readonly createdAtMs: number;
}

export interface TrackedJobView {
	readonly callId: string;
	readonly idempotencyKey: string;
	readonly jobId: string;
	readonly executorId: string;
	readonly executorGeneration: string;
	readonly startedAtEpoch: number;
	readonly cursor: number;
	readonly state: "running" | "exited" | "lost_on_executor_restart";
	readonly exitCode?: number | null;
	readonly truncated?: boolean;
}

export interface LiveToolView {
	readonly callId: string;
	readonly name: string;
	readonly status: string;
	readonly output: string;
}

export interface RunFailureView {
	readonly reason: string;
	readonly detail?: string;
}

export interface ChatSummaryView {
	readonly chatId: string;
	readonly title: string;
	readonly parentChatId?: string;
	readonly forkedAtEntryId?: string;
	readonly quote?: string;
	readonly mergedAtMs?: number;
	readonly createdAtMs: number;
}

export interface ProjectModuleToolSpec {
	readonly name: string;
	readonly description: string;
	readonly kind: "exec_template" | "memory_query" | "timeline_append";
	readonly commandTemplate?: string;
	readonly memoryKind?: string;
	readonly eventKind?: string;
}

export interface ProjectModuleHookSpec {
	readonly trigger: "afterRun" | "onYield";
	readonly action: "record_timeline" | "verify_answer";
	readonly eventKind?: string;
	readonly continueOnConcerns?: boolean;
}

export interface ProjectModuleView {
	readonly moduleId: string;
	readonly name: string;
	readonly version: number;
	readonly enabled: boolean;
	readonly promptSection?: string;
	readonly tools: readonly ProjectModuleToolSpec[];
	readonly hooks: readonly ProjectModuleHookSpec[];
	readonly updatedAtMs: number;
}

export interface MemoryEdgeView {
	readonly edgeId: string;
	readonly fromNodeId: string;
	readonly toNodeId: string;
	readonly relation: string;
	readonly createdAtMs: number;
}

export interface MemoryNodeView {
	readonly nodeId: string;
	readonly kind: string;
	readonly title: string;
	readonly body: string;
	readonly tags: readonly string[];
	readonly sourceChatId?: string;
	readonly sourceEntryId?: string;
	readonly createdAtMs: number;
	readonly updatedAtMs: number;
	readonly edges?: readonly MemoryEdgeView[];
}

export interface TimelineEventView {
	readonly eventId: string;
	readonly kind: string;
	readonly source: string;
	readonly title: string;
	readonly detail?: string;
	readonly chatId?: string;
	readonly entryId?: string;
	readonly createdAtMs: number;
}

export interface ScheduleView {
	readonly scheduleId: string;
	readonly title: string;
	readonly taskId: string;
	readonly action: "timeline_event" | "submit_prompt";
	readonly payload: string;
	readonly conversationId?: string;
	readonly nextRunAtMs: number;
	readonly intervalMs?: number;
	readonly runCount: number;
	readonly maxRuns?: number;
	readonly status: "active" | "completed" | "cancelled";
	readonly lastRunAtMs?: number;
	readonly createdAtMs: number;
}

export interface VerificationView {
	readonly verificationId: string;
	readonly targetConversationId: string;
	readonly targetEntryId?: string;
	readonly goal: string;
	readonly verdict: "pass" | "concerns" | "incomplete";
	readonly findings: string;
	readonly modelLabel: string;
	readonly trigger: "manual" | "on_yield";
	readonly createdAtMs: number;
}

export interface CouncilParticipantInput {
	readonly id: string;
	readonly role: string;
	readonly model?: ModelSelection;
}

export interface CouncilParticipantView {
	readonly id: string;
	readonly role: string;
	readonly modelLabel: string;
}

export interface CouncilEntryView {
	readonly round: number;
	readonly participantId: string;
	readonly role: string;
	readonly modelLabel: string;
	readonly content: string;
	readonly createdAtMs: number;
}

export interface CouncilView {
	readonly councilId: string;
	readonly topic: string;
	readonly status: "running" | "completed" | "failed";
	readonly maxRounds: number;
	readonly participants: readonly CouncilParticipantView[];
	readonly board: readonly CouncilEntryView[];
	readonly synthesis?: string;
	readonly createdAtMs: number;
	readonly completedAtMs?: number;
}

export interface StandbyPeerView {
	readonly targetOwnerId: string;
	readonly targetSocket: string;
	readonly lastSyncedAtMs?: number;
	readonly lastSyncedEpoch?: number;
}

export interface ModulePresetView {
	readonly presetId: string;
	readonly name: string;
	readonly description: string;
	readonly kind: "glossary" | "security" | "release";
}

export interface GlossaryCandidateView {
	readonly term: string;
	readonly definition: string;
	readonly source: string;
	readonly status: "new" | "existing" | "disputed";
}

export interface HostVerifyResult {
	readonly hostId: string;
	readonly kind: "core" | "executor";
	readonly endpoint: string;
	readonly ok: boolean;
	readonly latencyMs: number;
	readonly identity?: string;
	readonly workspaceRoot?: string;
	readonly error?: string;
}

export interface ProjectExecutorView {
	readonly mode: "default" | "custom";
	readonly hostId?: string;
	readonly endpoint: string;
	readonly executorId?: string;
	readonly workspaceRoot?: string;
}

export interface ProjectBackupView {
	readonly backupId: string;
	readonly projectId: string;
	readonly epoch: number;
	readonly ownerId: string;
	readonly path: string;
	readonly sha256: string;
	readonly sizeBytes: number;
	readonly createdAtMs: number;
}

export interface ModuleImportPreview {
	readonly moduleId: string;
	readonly name: string;
	readonly promptSection?: string;
	readonly toolCount: number;
	readonly hookCount: number;
	readonly capabilities: readonly string[];
	readonly bundleJson: string;
	readonly deepLink: string;
}

export interface KvCacheTurnSampleView {
	readonly turnIndex: number;
	readonly modelLabel: string;
	readonly inputTokens: number;
	readonly cacheReadTokens: number;
	readonly cacheWriteTokens: number;
	readonly totalPromptTokens: number;
	readonly hitRate: number;
	readonly belowThreshold: boolean;
	readonly timestampMs: number;
}

export interface KvCacheTelemetryView {
	readonly turnCount: number;
	readonly steadyStateTurnCount: number;
	readonly totalInputTokens: number;
	readonly totalCacheReadTokens: number;
	readonly totalCacheWriteTokens: number;
	readonly overallHitRate: number;
	readonly steadyStateHitRate: number;
	readonly lastTurnHitRate?: number;
	readonly lowHitRateAlerts: number;
	readonly alertThreshold: number;
	readonly cacheWarm: boolean;
	readonly cacheTtlMs?: number;
	readonly lastResponseAtMs?: number;
	readonly recentTurns: readonly KvCacheTurnSampleView[];
}

export interface CompactionDecisionView {
	readonly timestampMs: number;
	readonly reason: "manual" | "threshold" | "overflow";
	readonly compact: boolean;
	readonly strategy: "school_b_warm_fork" | "school_a_cold_serialized" | "decline";
	readonly reasonCode: string;
	readonly explanation: string;
	readonly modelLabel: string;
	readonly modelFamily: "anthropic" | "openai" | "google" | "deepseek" | "zai" | "default";
	readonly contextTokens: number;
	readonly postCompactTokens: number;
	readonly tokenReduction: number;
	readonly cacheWarm: boolean;
	readonly cacheDiscountRatio: number;
	readonly nextPricingCliffTokens?: number;
	readonly netSavingsUsd: number;
	readonly paybackTurns?: number;
	readonly compactionCacheReadTokens?: number;
	readonly compactionCacheWriteTokens?: number;
	readonly compactionInputTokens?: number;
	readonly compactionHitRate?: number;
}

export interface CompactionStatusView {
	readonly checkpointKind: "c1.sssm.checkpoint/1";
	readonly checkpointCount: number;
	readonly lastCheckpointAtMs?: number;
	readonly lastStrategy?: "school_b_warm_fork" | "school_a_cold_serialized";
	readonly overrideModel?: ModelSelection;
	readonly lastDecision?: CompactionDecisionView;
}

export type McpTransportKind = "streamable_http" | "stdio";

export interface McpServerView {
	readonly serverId: string;
	readonly name: string;
	readonly enabled: boolean;
	readonly transport: McpTransportKind;
	readonly url?: string;
	readonly headers: Readonly<Record<string, string>>;
	readonly allowPrivateNetwork: boolean;
	readonly command?: string;
	readonly args: readonly string[];
	readonly cwd?: string;
	readonly env: Readonly<Record<string, string>>;
	readonly sandbox: ApprovalSandboxTier;
	readonly hasSecret: boolean;
	readonly hasBearerToken: boolean;
	readonly secretHeaderNames: readonly string[];
	readonly secretEnvKeys: readonly string[];
	readonly authRequired: boolean;
	readonly configDigest: string;
	readonly catalogDigest?: string;
	readonly acknowledgedCatalogDigest?: string;
	readonly schemaChangePending: boolean;
	readonly schemaChangedAtMs?: number;
	readonly schemaChangedSummary?: string;
	readonly toolCount: number;
	readonly protocolVersion?: string;
	readonly lastSyncedAtMs?: number;
	readonly lastError?: string;
	readonly createdAtMs: number;
	readonly updatedAtMs: number;
}

export interface McpSyncResultView {
	readonly toolCount: number;
	readonly catalogDigest: string;
	readonly previousCatalogDigest?: string;
	readonly addedTools: readonly string[];
	readonly removedTools: readonly string[];
	readonly modifiedTools: readonly string[];
	readonly changed: boolean;
	readonly schemaChangePending: boolean;
}

export interface McpCatalogToolView {
	readonly serverId: string;
	readonly serverName: string;
	readonly toolName: string;
	readonly title?: string;
	readonly description: string;
	readonly tsSignature: string;
	readonly schemaHash: string;
	readonly readOnlyHint: boolean;
	readonly destructiveHint: boolean;
	readonly idempotentHint: boolean;
	readonly openWorldHint: boolean;
	readonly updatedAtMs: number;
}

export interface McpMoveSecretServiceView {
	readonly serverId: string;
	readonly name: string;
	readonly transport: McpTransportKind;
	readonly secretKinds: readonly ("bearer_token" | "headers" | "env")[];
}

export interface McpServerSecretTransferEntry {
	readonly serverId: string;
	readonly bearerToken?: string;
	readonly headers?: Readonly<Record<string, string>>;
	readonly env?: Readonly<Record<string, string>>;
}

export type C1Request =
	| { readonly type: "hello" }
	| { readonly type: "projects.list" }
	| {
			readonly type: "projects.create";
			readonly projectId?: string;
			readonly name: string;
			readonly workspacePath: string;
	  }
	| { readonly type: "project.select"; readonly projectId: string }
	| { readonly type: "hosts.list" }
	| {
			readonly type: "hosts.upsert";
			readonly hostId: string;
			readonly name: string;
			readonly kind: "core" | "executor";
			readonly endpoint: string;
	  }
	| { readonly type: "hosts.delete"; readonly hostId: string; readonly confirmed: boolean }
	| {
			readonly type: "profile.sync";
			readonly sourceOwnerId: string;
			readonly projects: readonly ProjectSummary[];
			readonly hosts: readonly HostEntry[];
			readonly preferences: readonly PreferenceEntry[];
	  }
	| { readonly type: "credentials.list" }
	| { readonly type: "credentials.set_api_key"; readonly providerId: string; readonly apiKey: string }
	| { readonly type: "credentials.delete"; readonly providerId: string; readonly confirmed: boolean }
	| { readonly type: "models.list" }
	| {
			readonly type: "agent.set_model";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly provider: string;
			readonly modelId: string;
	  }
	| {
			readonly type: "project.status";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly memoryQuery?: string;
	  }
	| {
			readonly type: "draft.set";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly text: string;
	  }
	| {
			readonly type: "work.submit";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly requestId: string;
			readonly content: string;
			readonly expectedDraft?: string;
			readonly localTimeIso?: string;
			readonly timezone?: string;
	  }
	| {
			readonly type: "question.answer";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly questionId: string;
			readonly answer: string;
	  }
	| {
			readonly type: "chat.explain";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly passage: string;
			readonly localTimeIso?: string;
			readonly timezone?: string;
	  }
	| { readonly type: "prefs.list" }
	| {
			readonly type: "prefs.upsert";
			readonly key: string;
			readonly label: string;
			readonly value: string;
			readonly category?: "communication" | "general";
	  }
	| { readonly type: "prefs.delete"; readonly key: string; readonly confirmed: boolean }
	| { readonly type: "recovery.summary" }
	| { readonly type: "auth.oauth_start"; readonly providerId: string }
	| { readonly type: "auth.oauth_status"; readonly flowId: string }
	| { readonly type: "auth.oauth_submit"; readonly flowId: string; readonly response: string }
	| { readonly type: "auth.oauth_cancel"; readonly flowId: string }
	| {
			readonly type: "work.abort";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "approval.decide";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly callId: string;
			readonly decision: "approve" | "deny";
			readonly scopeDigest: string;
			readonly grantScope?: "once" | "epoch";
	  }
	| {
			readonly type: "policy.revoke";
			readonly projectId: string;
			readonly ruleId?: string;
	  }
	| {
			readonly type: "agent.set_extensions";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly extensions: readonly string[];
	  }
	| {
			readonly type: "chat.fork";
			readonly projectId: string;
			readonly sourceConversationId?: string;
			readonly atEntryId?: string;
			readonly title?: string;
			readonly quote?: string;
	  }
	| {
			readonly type: "chat.merge_fork";
			readonly projectId: string;
			readonly forkConversationId: string;
			readonly summary: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "modules.upsert";
			readonly projectId: string;
			readonly moduleId: string;
			readonly name: string;
			readonly enabled: boolean;
			readonly promptSection?: string;
			readonly tools?: readonly ProjectModuleToolSpec[];
			readonly hooks?: readonly ProjectModuleHookSpec[];
	  }
	| {
			readonly type: "modules.delete";
			readonly projectId: string;
			readonly moduleId: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "memory.upsert";
			readonly projectId: string;
			readonly nodeId?: string;
			readonly kind: string;
			readonly title: string;
			readonly body: string;
			readonly tags?: readonly string[];
			readonly sourceChatId?: string;
			readonly sourceEntryId?: string;
	  }
	| {
			readonly type: "memory.link";
			readonly projectId: string;
			readonly fromNodeId: string;
			readonly toNodeId: string;
			readonly relation: string;
	  }
	| {
			readonly type: "memory.search";
			readonly projectId: string;
			readonly query: string;
			readonly kind?: string;
			readonly limit?: number;
	  }
	| {
			readonly type: "memory.delete";
			readonly projectId: string;
			readonly nodeId: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "timeline.append";
			readonly projectId: string;
			readonly kind: string;
			readonly title: string;
			readonly detail?: string;
			readonly source?: string;
	  }
	| {
			readonly type: "schedules.create";
			readonly projectId: string;
			readonly title: string;
			readonly delayMs?: number;
			readonly runAtMs?: number;
			readonly intervalMs?: number;
			readonly maxRuns?: number;
			readonly action: "timeline_event" | "submit_prompt";
			readonly payload: string;
			readonly conversationId?: string;
	  }
	| {
			readonly type: "schedules.cancel";
			readonly projectId: string;
			readonly scheduleId: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "verification.run";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly goal: string;
			readonly model?: ModelSelection;
	  }
	| {
			readonly type: "council.run";
			readonly projectId: string;
			readonly topic: string;
			readonly participants: readonly CouncilParticipantInput[];
			readonly maxRounds?: number;
	  }
	| {
			readonly type: "standby.configure";
			readonly projectId: string;
			readonly targetOwnerId: string;
			readonly targetSocket: string;
	  }
	| {
			readonly type: "standby.sync";
			readonly projectId: string;
			readonly targetOwnerId?: string;
			readonly targetSocket?: string;
	  }
	| {
			readonly type: "transfer.standby_receive";
			readonly projectId: string;
			readonly projectName?: string;
			readonly workspacePath?: string;
			readonly epoch: number;
			readonly sourceOwnerId: string;
			readonly sqliteBase64: string;
			readonly sha256: string;
	  }
	| {
			readonly type: "project.takeover";
			readonly projectId: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "project.move";
			readonly projectId: string;
			readonly targetSocket: string;
			readonly targetOwnerId: string;
			readonly migrateMcpSecrets?: "prompt" | "include" | "skip";
	  }
	| {
			readonly type: "transfer.stage";
			readonly projectId: string;
			readonly projectName?: string;
			readonly workspacePath?: string;
			readonly newEpoch: number;
			readonly sourceOwnerId: string;
			readonly sqliteBase64: string;
			readonly sha256: string;
			readonly mcpSecrets?: readonly McpServerSecretTransferEntry[];
	  }
	| {
			readonly type: "transfer.activate";
			readonly projectId: string;
			readonly newEpoch: number;
	  }
	| {
			readonly type: "fs.read";
			readonly projectId: string;
			readonly path: string;
	  }
	| { readonly type: "modules.presets" }
	| {
			readonly type: "modules.install_preset";
			readonly projectId: string;
			readonly presetId: string;
	  }
	| { readonly type: "glossary.scan"; readonly projectId: string }
	| {
			readonly type: "glossary.sync_file";
			readonly projectId: string;
			readonly path?: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "hosts.verify";
			readonly hostId?: string;
			readonly kind: "core" | "executor";
			readonly endpoint: string;
	  }
	| {
			readonly type: "project.set_executor";
			readonly projectId: string;
			readonly hostId?: string;
			readonly endpoint?: string;
			readonly confirmed: boolean;
	  }
	| { readonly type: "project.backup"; readonly projectId: string }
	| { readonly type: "project.backups_list"; readonly projectId: string }
	| {
			readonly type: "project.verify_backup";
			readonly projectId: string;
			readonly backupId: string;
	  }
	| {
			readonly type: "project.restore_backup";
			readonly projectId: string;
			readonly backupId: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "modules.export";
			readonly projectId: string;
			readonly moduleId: string;
	  }
	| {
			readonly type: "modules.preview_import";
			readonly input: string;
	  }
	| {
			readonly type: "modules.import";
			readonly projectId: string;
			readonly input: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "chat.compact";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly instructions?: string;
	  }
	| {
			readonly type: "compaction.configure";
			readonly projectId: string;
			readonly conversationId?: string;
			readonly enabled?: boolean;
			readonly reserveTokens?: number;
			readonly keepRecentTokens?: number;
			readonly backgroundTokens?: number;
			readonly overrideModel?: ModelSelection | null;
	  }
	| {
			readonly type: "mcp.list";
			readonly projectId: string;
	  }
	| {
			readonly type: "mcp.upsert";
			readonly projectId: string;
			readonly serverId: string;
			readonly name: string;
			readonly enabled: boolean;
			readonly transport: McpTransportKind;
			readonly url?: string;
			readonly headers?: Readonly<Record<string, string>>;
			readonly allowPrivateNetwork?: boolean;
			readonly command?: string;
			readonly args?: readonly string[];
			readonly cwd?: string;
			readonly env?: Readonly<Record<string, string>>;
			readonly sandbox?: ApprovalSandboxTier;
	  }
	| {
			readonly type: "mcp.delete";
			readonly projectId: string;
			readonly serverId: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "mcp.sync";
			readonly projectId: string;
			readonly serverId: string;
			readonly acknowledgeSchemaChange?: boolean;
	  }
	| {
			readonly type: "mcp.set_secret";
			readonly projectId: string;
			readonly serverId: string;
			readonly bearerToken?: string;
			readonly headers?: Readonly<Record<string, string>>;
			readonly env?: Readonly<Record<string, string>>;
	  }
	| {
			readonly type: "mcp.delete_secret";
			readonly projectId: string;
			readonly serverId: string;
			readonly confirmed: boolean;
	  }
	| {
			readonly type: "mcp.catalog_search";
			readonly projectId: string;
			readonly query: string;
			readonly serverId?: string;
			readonly limit?: number;
	  }
	| { readonly type: "shutdown" };

export type C1Response =
	| {
			readonly type: "hello.ok";
			readonly ownerId: string;
			readonly projectId: string;
			readonly authority: AuthorityRecord | null;
			readonly pid: number;
			readonly modelMode: "live" | "faux";
	  }
	| {
			readonly type: "projects.list.ok";
			readonly activeProjectId: string;
			readonly projects: readonly ProjectSummary[];
	  }
	| {
			readonly type: "hosts.list.ok";
			readonly hosts: readonly HostEntry[];
	  }
	| {
			readonly type: "profile.sync.ok";
			readonly ownerId: string;
			readonly projects: readonly ProjectSummary[];
			readonly hosts: readonly HostEntry[];
			readonly preferences: readonly PreferenceEntry[];
	  }
	| {
			readonly type: "credentials.list.ok";
			readonly providers: readonly CredentialStatusEntry[];
	  }
	| {
			readonly type: "models.list.ok";
			readonly defaultModel: ModelSelection;
			readonly models: readonly ModelCatalogEntry[];
	  }
	| {
			readonly type: "memory.search.ok";
			readonly nodes: readonly MemoryNodeView[];
	  }
	| {
			readonly type: "chat.explain.ok";
			readonly passage: string;
			readonly explanation: string;
			readonly modelLabel: string;
			readonly learnedPreference?: OperatorPreferenceView;
	  }
	| {
			readonly type: "prefs.list.ok";
			readonly preferences: readonly OperatorPreferenceView[];
	  }
	| {
			readonly type: "recovery.summary.ok";
			readonly items: readonly RecoveryItemView[];
			readonly scannedProjects: number;
	  }
	| {
			readonly type: "auth.oauth.ok";
			readonly flow: OAuthFlowView;
	  }
	| {
			readonly type: "modules.presets.ok";
			readonly presets: readonly ModulePresetView[];
	  }
	| {
			readonly type: "glossary.scan.ok";
			readonly candidates: readonly GlossaryCandidateView[];
			readonly existingFileFound: boolean;
			readonly glossaryNodeCount: number;
	  }
	| {
			readonly type: "glossary.sync_file.ok";
			readonly path: string;
			readonly termCount: number;
			readonly bytesWritten: number;
	  }
	| {
			readonly type: "hosts.verify.ok";
			readonly result: HostVerifyResult;
	  }
	| {
			readonly type: "project.backup.ok";
			readonly backup: ProjectBackupView;
	  }
	| {
			readonly type: "project.backups_list.ok";
			readonly backups: readonly ProjectBackupView[];
	  }
	| {
			readonly type: "project.verify_backup.ok";
			readonly backupId: string;
			readonly valid: boolean;
			readonly sha256Ok: boolean;
			readonly integrityOk: boolean;
			readonly detail: string;
	  }
	| {
			readonly type: "project.restore_backup.ok";
			readonly backupId: string;
			readonly safetyBackupId: string;
			readonly newEpoch: number;
	  }
	| {
			readonly type: "modules.export.ok";
			readonly moduleId: string;
			readonly bundleJson: string;
			readonly deepLink: string;
	  }
	| {
			readonly type: "modules.preview_import.ok";
			readonly preview: ModuleImportPreview;
	  }
	| {
			readonly type: "mcp.list.ok";
			readonly servers: readonly McpServerView[];
	  }
	| {
			readonly type: "mcp.sync.ok";
			readonly server: McpServerView;
			readonly sync: McpSyncResultView;
	  }
	| {
			readonly type: "mcp.catalog_search.ok";
			readonly tools: readonly McpCatalogToolView[];
	  }
	| {
			readonly type: "project.move.secrets_required";
			readonly projectId: string;
			readonly targetOwnerId: string;
			readonly targetSocket: string;
			readonly services: readonly McpMoveSecretServiceView[];
			readonly message: string;
	  }
	| {
			readonly type: "project.status.ok";
			readonly authority: AuthorityRecord | null;
			readonly readOnly: boolean;
			readonly conversationId: string;
			readonly model?: ModelSelection;
			readonly draft: string;
			readonly approvals: readonly PendingApprovalView[];
			readonly policyRules?: readonly PolicyRuleView[];
			readonly questions: readonly PendingQuestionView[];
			readonly jobs: readonly TrackedJobView[];
			readonly messages: readonly { readonly entryId?: string; readonly role: string; readonly text: string }[];
			readonly liveAssistantText: string;
			readonly liveTools: readonly LiveToolView[];
			readonly runFailure?: RunFailureView;
			readonly isIdle: boolean;
			readonly sleepingTasks?: readonly string[];
			readonly submissions: readonly {
				readonly id: string;
				readonly requestId?: string;
				readonly status: string;
			}[];
			readonly chats: readonly ChatSummaryView[];
			readonly modules: readonly ProjectModuleView[];
			readonly mcpServers?: readonly McpServerView[];
			readonly memoryNodes: readonly MemoryNodeView[];
			readonly timeline: readonly TimelineEventView[];
			readonly schedules: readonly ScheduleView[];
			readonly verifications: readonly VerificationView[];
			readonly councils: readonly CouncilView[];
			readonly standby?: StandbyPeerView;
			readonly executor?: ProjectExecutorView;
			readonly backups?: readonly ProjectBackupView[];
			readonly cacheTelemetry?: KvCacheTelemetryView;
			readonly compaction?: CompactionStatusView;
	  }
	| { readonly type: "ok"; readonly data?: Record<string, unknown> }
	| {
			readonly type: "project_moved";
			readonly projectId: string;
			readonly movedTo: MovedTarget;
			readonly message: string;
	  }
	| { readonly type: "error"; readonly code: string; readonly message: string };
