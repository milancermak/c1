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

export type C1Request =
	| { readonly type: "hello" }
	| { readonly type: "project.status"; readonly projectId: string }
	| { readonly type: "draft.set"; readonly projectId: string; readonly text: string }
	| {
			readonly type: "work.submit";
			readonly projectId: string;
			readonly requestId: string;
			readonly content: string;
			readonly expectedDraft?: string;
	  }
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
	  }
	| {
			readonly type: "project.status.ok";
			readonly authority: AuthorityRecord | null;
			readonly readOnly: boolean;
			readonly draft: string;
			readonly approvals: readonly PendingApprovalView[];
			readonly jobs: readonly TrackedJobView[];
			readonly messages: readonly { readonly role: string; readonly text: string }[];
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
