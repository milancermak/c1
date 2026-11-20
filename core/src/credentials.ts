import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import type { AuthOperationOptions, Credential, CredentialInfo, CredentialStore } from "@earendil-works/pi-ai";

interface KeychainResponse {
	readonly status: "ok" | "error";
	readonly credential_json?: string;
	readonly entries?: readonly { readonly providerId: string; readonly credentialType: Credential["type"] }[];
	readonly message?: string;
}

export interface KeychainStoreOptions {
	readonly binaryPath: string;
	readonly serviceName?: string;
	readonly allowInsecureTextualKeyring?: boolean;
}

/**
 * Host-local OS Keychain CredentialStore for pi-ai.
 * Secrets travel strictly over local process stdin/stdout pipes to `c1-keychain`
 * and never touch SQLite, CLI flags, environment variables, or logs.
 */
export class KeychainCredentialStore implements CredentialStore {
	private readonly binaryPath: string;
	private readonly serviceName: string | undefined;
	private readonly allowInsecureTextualKeyring: boolean;
	private readonly chains = new Map<string, Promise<unknown>>();
	private readonly cache = new Map<string, Credential | undefined>();

	constructor(options: KeychainStoreOptions) {
		this.binaryPath = options.binaryPath;
		this.serviceName = options.serviceName;
		this.allowInsecureTextualKeyring = options.allowInsecureTextualKeyring === true;
	}

	async read(providerId: string, options?: AuthOperationOptions): Promise<Credential | undefined> {
		if (this.cache.has(providerId)) {
			return this.cache.get(providerId);
		}
		const resp = await this.invoke({ op: "get", provider_id: providerId }, options?.signal);
		if (!resp.credential_json) {
			this.cache.set(providerId, undefined);
			return undefined;
		}
		const parsed = JSON.parse(resp.credential_json) as Credential;
		this.cache.set(providerId, parsed);
		return parsed;
	}

	async list(options?: AuthOperationOptions): Promise<readonly CredentialInfo[]> {
		const resp = await this.invoke({ op: "list" }, options?.signal);
		return (resp.entries ?? []).map((entry) => ({
			providerId: entry.providerId,
			type: entry.credentialType,
		}));
	}

	async modify(
		providerId: string,
		fn: (current: Credential | undefined) => Promise<Credential | undefined>,
		options?: AuthOperationOptions,
	): Promise<Credential | undefined> {
		return this.enqueue(providerId, async () => {
			this.cache.delete(providerId);
			const current = await this.read(providerId, options);
			const next = await fn(current);
			if (next === undefined) {
				return current;
			}
			await this.invoke(
				{
					op: "set",
					provider_id: providerId,
					credential_type: next.type,
					credential_json: JSON.stringify(next),
				},
				options?.signal,
			);
			this.cache.set(providerId, next);
			return next;
		});
	}

	async delete(providerId: string, options?: AuthOperationOptions): Promise<void> {
		await this.enqueue(providerId, async () => {
			await this.invoke({ op: "delete", provider_id: providerId }, options?.signal);
			this.cache.set(providerId, undefined);
		});
	}

	private enqueue<T>(providerId: string, task: () => Promise<T>): Promise<T> {
		const prior = this.chains.get(providerId) ?? Promise.resolve();
		const next = prior.then(task, task);
		const tracked = next.then(
			() => undefined,
			() => undefined,
		);
		this.chains.set(providerId, tracked);
		void tracked.finally(() => {
			if (this.chains.get(providerId) === tracked) {
				this.chains.delete(providerId);
			}
		});
		return next;
	}

	private invoke(request: Record<string, unknown>, signal?: AbortSignal): Promise<KeychainResponse> {
		return new Promise<KeychainResponse>((resolve, reject) => {
			if (signal?.aborted) {
				reject(signal.reason ?? new Error("Keychain operation aborted"));
				return;
			}
			const args: string[] = [];
			if (this.serviceName) {
				args.push("--service", this.serviceName);
			}
			if (this.allowInsecureTextualKeyring) {
				args.push("--allow-insecure-textual-keyring");
			}
			const env: NodeJS.ProcessEnv = { ...process.env };
			if (process.platform === "linux" && !env.DBUS_SESSION_BUS_ADDRESS && typeof process.getuid === "function") {
				const busPath = `/run/user/${process.getuid()}/bus`;
				if (existsSync(busPath)) {
					env.DBUS_SESSION_BUS_ADDRESS = `unix:path=${busPath}`;
				}
			}
			const proc = spawn(this.binaryPath, args, {
				stdio: ["pipe", "pipe", "pipe"],
				env,
			});
			let stdout = "";
			let stderr = "";
			let settled = false;

			const finish = (err: Error | null, resp?: KeychainResponse): void => {
				if (settled) return;
				settled = true;
				signal?.removeEventListener("abort", onAbort);
				if (err) reject(err);
				else if (resp) resolve(resp);
			};

			const onAbort = (): void => {
				proc.kill("SIGKILL");
				finish(new Error("Keychain operation aborted"));
			};
			signal?.addEventListener("abort", onAbort, { once: true });

			proc.stdout.on("data", (chunk: Buffer) => {
				stdout += chunk.toString("utf8");
			});
			proc.stderr.on("data", (chunk: Buffer) => {
				stderr += chunk.toString("utf8");
			});
			proc.on("error", (err) => finish(err));
			proc.on("exit", (code) => {
				const trimmed = stdout.trim();
				if (trimmed.length > 0) {
					try {
						const parsed = JSON.parse(trimmed) as KeychainResponse;
						if (parsed.status === "ok") {
							finish(null, parsed);
							return;
						}
						finish(new Error(parsed.message ?? `c1-keychain error (exit ${code ?? -1})`));
						return;
					} catch {
						// Fall through to generic exit error below.
					}
				}
				finish(new Error(`c1-keychain failed (exit ${code ?? -1}): ${stderr.trim() || "empty output"}`));
			});

			proc.stdin.end(`${JSON.stringify(request)}\n`);
		});
	}
}
