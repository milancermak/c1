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

export interface PendingApprovalView {
	readonly callId: string;
	readonly taskId: string;
	readonly toolName: string;
	readonly args: Record<string, unknown>;
	readonly scopeDigest: string;
	readonly epoch: number;
	readonly status: "pending" | "approved" | "denied";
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
			readonly provider: string;
			readonly modelId: string;
	  }
	| { readonly type: "project.status"; readonly projectId: string }
	| { readonly type: "draft.set"; readonly projectId: string; readonly text: string }
	| {
			readonly type: "work.submit";
			readonly projectId: string;
			readonly requestId: string;
			readonly content: string;
			readonly expectedDraft?: string;
	  }
	| { readonly type: "work.abort"; readonly projectId: string; readonly confirmed: boolean }
	| {
			readonly type: "approval.decide";
			readonly projectId: string;
			readonly callId: string;
			readonly decision: "approve" | "deny";
			readonly scopeDigest: string;
	  }
	| {
			readonly type: "agent.set_extensions";
			readonly projectId: string;
			readonly extensions: readonly string[];
	  }
	| {
			readonly type: "project.move";
			readonly projectId: string;
			readonly targetSocket: string;
			readonly targetOwnerId: string;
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
			readonly type: "project.status.ok";
			readonly authority: AuthorityRecord | null;
			readonly readOnly: boolean;
			readonly model?: ModelSelection;
			readonly draft: string;
			readonly approvals: readonly PendingApprovalView[];
			readonly jobs: readonly TrackedJobView[];
			readonly messages: readonly { readonly role: string; readonly text: string }[];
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
	  }
	| { readonly type: "ok"; readonly data?: Record<string, unknown> }
	| {
			readonly type: "project_moved";
			readonly projectId: string;
			readonly movedTo: MovedTarget;
			readonly message: string;
	  }
	| { readonly type: "error"; readonly code: string; readonly message: string };
