import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";

export interface McpServerSecretBundle {
	readonly bearerToken?: string;
	readonly headers?: Readonly<Record<string, string>>;
	readonly env?: Readonly<Record<string, string>>;
}

interface StoredSecretEnvelope {
	readonly v: 1;
	readonly projectId: string;
	readonly serverId: string;
	readonly bearerToken?: string;
	readonly headers?: Readonly<Record<string, string>>;
	readonly env?: Readonly<Record<string, string>>;
}

interface KeychainResponse {
	readonly status: "ok" | "error";
	readonly credential_json?: string;
	readonly entries?: readonly { readonly providerId: string; readonly credentialType: string }[];
	readonly message?: string;
}

export interface McpSecretMetadata {
	readonly hasBearerToken: boolean;
	readonly secretHeaderNames: readonly string[];
	readonly secretEnvKeys: readonly string[];
}

export interface McpSecretStore {
	getSecret(projectId: string, serverId: string): Promise<McpServerSecretBundle | undefined>;
	setSecret(projectId: string, serverId: string, bundle: McpServerSecretBundle): Promise<McpSecretMetadata>;
	deleteSecret(projectId: string, serverId: string): Promise<void>;
	hasSecret(projectId: string, serverId: string): Promise<boolean>;
}

const DEFAULT_BASE_SERVICE = "dev.c1.credentials";
const SAFE_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const SAFE_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
const FORBIDDEN_HTTP_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection"]);

export function isDisallowedMcpEnvKey(key: string): boolean {
	const upper = key.toUpperCase();
	return (
		upper === "C1_EXECD_SECRET" ||
		upper === "C1_WEB_PAIR_TOKEN" ||
		upper === "TMPDIR" ||
		upper === "BASH_ENV" ||
		upper === "ENV" ||
		upper === "IFS" ||
		upper === "ZDOTDIR" ||
		upper.startsWith("LD_") ||
		upper.startsWith("DYLD_")
	);
}

export function isForbiddenMcpHeaderName(headerName: string): boolean {
	return FORBIDDEN_HTTP_HEADERS.has(headerName.trim().toLowerCase());
}

export function makeMcpSecretAccountKey(projectId: string, serverId: string): string {
	const digest = createHash("sha256").update(`${projectId}\0${serverId}`, "utf8").digest("hex").slice(0, 24);
	return `mcp.${digest}`;
}

export function normalizeSecretBundle(bundle: McpServerSecretBundle): {
	readonly normalized: McpServerSecretBundle;
	readonly metadata: McpSecretMetadata;
} {
	const bearerToken =
		typeof bundle.bearerToken === "string" && bundle.bearerToken.trim().length > 0
			? bundle.bearerToken.trim()
			: undefined;

	const headers: Record<string, string> = {};
	for (const [rawKey, rawVal] of Object.entries(bundle.headers ?? {})) {
		const key = rawKey.trim();
		const val = rawVal.trim();
		if (key.length === 0 || val.length === 0) continue;
		if (!SAFE_HEADER_NAME_RE.test(key) || isForbiddenMcpHeaderName(key)) {
			throw new Error(`Invalid or forbidden MCP secret header name: ${key}`);
		}
		if (/[\r\n\0]/.test(val)) {
			throw new Error(`Invalid control characters in MCP secret header ${key}`);
		}
		headers[key] = val;
	}

	const env: Record<string, string> = {};
	for (const [rawKey, rawVal] of Object.entries(bundle.env ?? {})) {
		const key = rawKey.trim();
		if (key.length === 0 || rawVal.length === 0) continue;
		if (!SAFE_ENV_KEY_RE.test(key)) {
			throw new Error(`Invalid MCP secret env var name: ${key}`);
		}
		if (isDisallowedMcpEnvKey(key)) {
			throw new Error(`Refusing disallowed env var ${key} as MCP secret`);
		}
		if (rawVal.includes("\0")) {
			throw new Error(`Invalid NUL byte in MCP secret env var ${key}`);
		}
		env[key] = rawVal;
	}

	const secretHeaderNames = Object.keys(headers).sort();
	const secretEnvKeys = Object.keys(env).sort();
	if (bearerToken === undefined && secretHeaderNames.length === 0 && secretEnvKeys.length === 0) {
		throw new Error("At least one non-empty bearerToken, header, or env secret is required");
	}

	const normalized: McpServerSecretBundle = {
		...(bearerToken === undefined ? {} : { bearerToken }),
		...(secretHeaderNames.length === 0 ? {} : { headers }),
		...(secretEnvKeys.length === 0 ? {} : { env }),
	};
	return {
		normalized,
		metadata: {
			hasBearerToken: bearerToken !== undefined,
			secretHeaderNames,
			secretEnvKeys,
		},
	};
}

export function fingerprintSecretBundle(bundle: McpServerSecretBundle | undefined): string {
	if (bundle === undefined) return "none";
	const canonicalHeaders = Object.keys(bundle.headers ?? {})
		.sort()
		.map((k) => [k, bundle.headers?.[k] ?? ""]);
	const canonicalEnv = Object.keys(bundle.env ?? {})
		.sort()
		.map((k) => [k, bundle.env?.[k] ?? ""]);
	return createHash("sha256")
		.update(
			JSON.stringify({
				bearerToken: bundle.bearerToken ?? null,
				headers: canonicalHeaders,
				env: canonicalEnv,
			}),
			"utf8",
		)
		.digest("hex")
		.slice(0, 16);
}

export interface KeychainMcpSecretStoreOptions {
	readonly binaryPath: string;
	readonly baseServiceName?: string;
	readonly allowInsecureTextualKeyring?: boolean;
}

/**
 * Host-local OS Keychain store for project MCP credentials (`--service <baseService>.mcp`).
 * Serializes all writes through a single global FIFO mutex so `c1-keychain`'s shared
 * `__c1_provider_index__` read-modify-write never races across concurrent MCP servers.
 */
export class KeychainMcpSecretStore implements McpSecretStore {
	private readonly binaryPath: string;
	private readonly serviceName: string;
	private readonly allowInsecureTextualKeyring: boolean;
	private writeChain: Promise<unknown> = Promise.resolve();
	private writeVersion = 0;
	private readonly cache = new Map<string, McpServerSecretBundle | undefined>();
	private indexCache: Set<string> | null = null;

	constructor(options: KeychainMcpSecretStoreOptions) {
		this.binaryPath = options.binaryPath;
		const base = options.baseServiceName?.trim() || DEFAULT_BASE_SERVICE;
		this.serviceName = `${base}.mcp`;
		this.allowInsecureTextualKeyring = options.allowInsecureTextualKeyring === true;
	}

	private enqueueWrite<T>(task: () => Promise<T>): Promise<T> {
		const next = this.writeChain.then(task, task);
		this.writeChain = next.then(
			() => undefined,
			() => undefined,
		);
		return next;
	}

	async hasSecret(projectId: string, serverId: string): Promise<boolean> {
		await this.writeChain;
		const accountKey = makeMcpSecretAccountKey(projectId, serverId);
		if (this.cache.has(accountKey)) {
			return this.cache.get(accountKey) !== undefined;
		}
		if (this.indexCache === null) {
			const ver = this.writeVersion;
			const resp = await this.invoke({ op: "list" });
			const entries = new Set((resp.entries ?? []).map((e) => e.providerId));
			if (this.writeVersion === ver) {
				this.indexCache = entries;
			}
			return entries.has(accountKey);
		}
		return this.indexCache.has(accountKey);
	}

	async getSecret(projectId: string, serverId: string): Promise<McpServerSecretBundle | undefined> {
		await this.writeChain;
		const accountKey = makeMcpSecretAccountKey(projectId, serverId);
		if (this.cache.has(accountKey)) {
			return this.cache.get(accountKey);
		}
		const ver = this.writeVersion;
		const resp = await this.invoke({ op: "get", provider_id: accountKey });
		if (!resp.credential_json) {
			if (this.writeVersion === ver) {
				this.cache.set(accountKey, undefined);
			}
			return undefined;
		}
		const parsed = JSON.parse(resp.credential_json) as StoredSecretEnvelope;
		const bundle: McpServerSecretBundle = {
			...(parsed.bearerToken === undefined ? {} : { bearerToken: parsed.bearerToken }),
			...(parsed.headers === undefined ? {} : { headers: parsed.headers }),
			...(parsed.env === undefined ? {} : { env: parsed.env }),
		};
		if (this.writeVersion === ver) {
			this.cache.set(accountKey, bundle);
		}
		return bundle;
	}

	async setSecret(projectId: string, serverId: string, bundle: McpServerSecretBundle): Promise<McpSecretMetadata> {
		const { normalized, metadata } = normalizeSecretBundle(bundle);
		const accountKey = makeMcpSecretAccountKey(projectId, serverId);
		const envelope: StoredSecretEnvelope = {
			v: 1,
			projectId,
			serverId,
			...normalized,
		};
		await this.enqueueWrite(async () => {
			await this.invoke({
				op: "set",
				provider_id: accountKey,
				credential_type: "mcp_secret",
				credential_json: JSON.stringify(envelope),
			});
			this.writeVersion += 1;
			this.cache.set(accountKey, normalized);
			if (this.indexCache !== null) {
				this.indexCache.add(accountKey);
			}
		});
		return metadata;
	}

	async deleteSecret(projectId: string, serverId: string): Promise<void> {
		const accountKey = makeMcpSecretAccountKey(projectId, serverId);
		await this.enqueueWrite(async () => {
			await this.invoke({ op: "delete", provider_id: accountKey });
			this.writeVersion += 1;
			this.cache.set(accountKey, undefined);
			if (this.indexCache !== null) {
				this.indexCache.delete(accountKey);
			}
		});
	}

	private invoke(request: Record<string, unknown>): Promise<KeychainResponse> {
		return new Promise<KeychainResponse>((resolve, reject) => {
			const args = ["--service", this.serviceName];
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
				if (err) reject(err);
				else if (resp) resolve(resp);
			};

			proc.stdout.on("data", (chunk: Buffer) => {
				stdout += chunk.toString("utf8");
			});
			proc.stderr.on("data", (chunk: Buffer) => {
				stderr += chunk.toString("utf8");
			});
			proc.on("error", (err) => finish(err));
			proc.on("close", (code) => {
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

export class InMemoryMcpSecretStore implements McpSecretStore {
	private readonly store = new Map<string, McpServerSecretBundle>();
	private writeChain: Promise<unknown> = Promise.resolve();

	private enqueueWrite<T>(task: () => Promise<T>): Promise<T> {
		const next = this.writeChain.then(task, task);
		this.writeChain = next.then(
			() => undefined,
			() => undefined,
		);
		return next;
	}

	async hasSecret(projectId: string, serverId: string): Promise<boolean> {
		return this.store.has(makeMcpSecretAccountKey(projectId, serverId));
	}

	async getSecret(projectId: string, serverId: string): Promise<McpServerSecretBundle | undefined> {
		return this.store.get(makeMcpSecretAccountKey(projectId, serverId));
	}

	async setSecret(projectId: string, serverId: string, bundle: McpServerSecretBundle): Promise<McpSecretMetadata> {
		const { normalized, metadata } = normalizeSecretBundle(bundle);
		const key = makeMcpSecretAccountKey(projectId, serverId);
		await this.enqueueWrite(async () => {
			this.store.set(key, normalized);
		});
		return metadata;
	}

	async deleteSecret(projectId: string, serverId: string): Promise<void> {
		const key = makeMcpSecretAccountKey(projectId, serverId);
		await this.enqueueWrite(async () => {
			this.store.delete(key);
		});
	}
}
