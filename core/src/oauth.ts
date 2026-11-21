import { randomUUID } from "node:crypto";
import type { AuthEvent, AuthInteraction, AuthPrompt, Models } from "@earendil-works/pi-ai";
import type { OAuthFlowView } from "./proto/types.js";

interface ActiveOAuthFlow {
	readonly flowId: string;
	readonly providerId: string;
	readonly abort: AbortController;
	status: "pending" | "completed" | "failed" | "cancelled";
	authUrl?: string;
	instructions?: string;
	deviceCode?: string;
	verificationUri?: string;
	promptMessage?: string;
	promptType?: "text" | "secret" | "manual_code" | "select";
	error?: string;
	promptResolve?: (value: string) => void;
	promptReject?: (err: Error) => void;
	waiters: Array<() => void>;
}

/**
 * Manages interactive, non-blocking OAuth login sessions backed by `pi-ai`'s
 * `Models.login(...)`. Credentials are persisted directly into Core's host-local
 * `CredentialStore` (OS Keychain / verified encrypted Secret Service) and never
 * returned over RPC or written to SQLite.
 */
export class OAuthFlowManager {
	private readonly flows = new Map<string, ActiveOAuthFlow>();
	private readonly models: Models;
	private readonly deviceId: string;

	constructor(models: Models, deviceId: string) {
		this.models = models;
		this.deviceId = deviceId;
	}

	async start(providerId: string): Promise<OAuthFlowView> {
		const provider = this.models.getProvider(providerId);
		if (provider === undefined) {
			throw new Error(`Unknown provider: ${providerId}`);
		}
		if (provider.auth.oauth === undefined) {
			throw new Error(`Provider ${providerId} does not support OAuth sign-in`);
		}

		// Cancel any stale pending flow for the same provider so local callback ports stay clean.
		for (const existing of this.flows.values()) {
			if (existing.providerId === providerId && existing.status === "pending") {
				this.cancelFlow(existing);
			}
		}

		const flowId = `oauth-${randomUUID().slice(0, 12)}`;
		const abort = new AbortController();
		const flow: ActiveOAuthFlow = {
			flowId,
			providerId,
			abort,
			status: "pending",
			waiters: [],
		};
		this.flows.set(flowId, flow);

		const notifyWaiters = (): void => {
			const pending = flow.waiters.splice(0, flow.waiters.length);
			for (const wake of pending) wake();
		};

		const interaction: AuthInteraction = {
			signal: abort.signal,
			notify: (event: AuthEvent) => {
				if (event.type === "auth_url") {
					flow.authUrl = event.url;
					if (event.instructions) flow.instructions = event.instructions;
				} else if (event.type === "device_code") {
					flow.deviceCode = event.userCode;
					flow.verificationUri = event.verificationUri;
					flow.authUrl = event.verificationUri;
					flow.instructions = `Enter code ${event.userCode} at ${event.verificationUri}`;
				} else if (event.type === "info" || event.type === "progress") {
					flow.instructions = event.message;
				}
				notifyWaiters();
			},
			prompt: (prompt: AuthPrompt) => {
				return new Promise<string>((resolve, reject) => {
					if (abort.signal.aborted || prompt.signal?.aborted) {
						reject(new Error("OAuth flow cancelled"));
						return;
					}
					flow.promptMessage = prompt.message;
					flow.promptType = prompt.type;
					flow.promptResolve = (val: string) => {
						flow.promptMessage = undefined;
						flow.promptType = undefined;
						flow.promptResolve = undefined;
						flow.promptReject = undefined;
						resolve(val);
					};
					flow.promptReject = (err: Error) => {
						flow.promptMessage = undefined;
						flow.promptType = undefined;
						flow.promptResolve = undefined;
						flow.promptReject = undefined;
						reject(err);
					};
					const onAbort = (): void => {
						flow.promptReject?.(new Error("OAuth prompt cancelled"));
					};
					prompt.signal?.addEventListener("abort", onAbort, { once: true });
					abort.signal.addEventListener("abort", onAbort, { once: true });
					notifyWaiters();
				});
			},
		};

		void this.models
			.login(providerId, "oauth", interaction, {
				agentName: "C1",
				getDeviceId: () => this.deviceId,
			})
			.then(
				() => {
					if (flow.status === "pending") {
						flow.status = "completed";
					}
					notifyWaiters();
				},
				(err: unknown) => {
					if (flow.status === "pending") {
						flow.status = abort.signal.aborted ? "cancelled" : "failed";
						flow.error = err instanceof Error ? err.message : String(err);
					}
					notifyWaiters();
				},
			);

		// Wait briefly for the initial auth URL, device code, prompt, or immediate completion/error.
		if (
			flow.status === "pending" &&
			flow.authUrl === undefined &&
			flow.deviceCode === undefined &&
			flow.promptMessage === undefined
		) {
			await new Promise<void>((resolve) => {
				const timer = setTimeout(resolve, 600);
				flow.waiters.push(() => {
					clearTimeout(timer);
					resolve();
				});
			});
		}

		return this.toView(flow);
	}

	getStatus(flowId: string): OAuthFlowView | null {
		const flow = this.flows.get(flowId);
		return flow ? this.toView(flow) : null;
	}

	async submitPrompt(flowId: string, response: string): Promise<OAuthFlowView> {
		const flow = this.flows.get(flowId);
		if (flow === undefined) {
			throw new Error(`Unknown OAuth flow ${flowId}`);
		}
		if (flow.status !== "pending") {
			return this.toView(flow);
		}
		if (flow.promptResolve === undefined) {
			throw new Error(`OAuth flow ${flowId} is not awaiting manual input`);
		}
		const settleWait = new Promise<void>((resolve) => {
			const timer = setTimeout(resolve, 1500);
			flow.waiters.push(() => {
				clearTimeout(timer);
				resolve();
			});
		});
		flow.promptResolve(response);
		await settleWait;
		return this.toView(flow);
	}

	cancel(flowId: string): OAuthFlowView | null {
		const flow = this.flows.get(flowId);
		if (flow === undefined) return null;
		this.cancelFlow(flow);
		return this.toView(flow);
	}

	cancelAll(): void {
		for (const flow of this.flows.values()) {
			if (flow.status === "pending") {
				this.cancelFlow(flow);
			}
		}
	}

	private cancelFlow(flow: ActiveOAuthFlow): void {
		flow.status = "cancelled";
		flow.abort.abort(new Error("OAuth flow cancelled"));
		flow.promptReject?.(new Error("OAuth flow cancelled"));
		const pending = flow.waiters.splice(0, flow.waiters.length);
		for (const wake of pending) wake();
	}

	private toView(flow: ActiveOAuthFlow): OAuthFlowView {
		return {
			flowId: flow.flowId,
			providerId: flow.providerId,
			status: flow.status,
			...(flow.authUrl === undefined ? {} : { authUrl: flow.authUrl }),
			...(flow.instructions === undefined ? {} : { instructions: flow.instructions }),
			...(flow.deviceCode === undefined ? {} : { deviceCode: flow.deviceCode }),
			...(flow.verificationUri === undefined ? {} : { verificationUri: flow.verificationUri }),
			...(flow.promptMessage === undefined ? {} : { promptMessage: flow.promptMessage }),
			...(flow.promptType === undefined ? {} : { promptType: flow.promptType }),
			...(flow.error === undefined ? {} : { error: flow.error }),
		};
	}
}
