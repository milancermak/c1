import {
	type CallToolResult,
	Client,
	type JSONRPCMessage,
	type Tool as McpSdkTool,
	SdkHttpError,
	StreamableHTTPClientTransport,
	type Transport,
	UnauthorizedError,
} from "@modelcontextprotocol/client";
import type { ExecClient, McpStdioSession, SandboxTier } from "./exec-client.js";
import { fingerprintSecretBundle, type McpServerSecretBundle } from "./mcp-secrets.js";
import { createSsrfSafeMcpFetch, validateMcpHttpUrl } from "./mcp-ssrf.js";

export interface C1ExecdStdioTransportOptions {
	readonly projectId: string;
	readonly epoch: number;
	readonly config: McpConnectConfig;
	readonly secretBundle: McpServerSecretBundle | undefined;
	readonly execClient: ExecClient;
}

/**
 * MCP `Transport` backed by a fail-closed, OS-sandboxed `c1-execd` `mcp_stdio_start` session.
 * Never spawns local processes inside Core; works identically over local Unix sockets and SSH remote Executors.
 */
export class C1ExecdStdioTransport implements Transport {
	private readonly options: C1ExecdStdioTransportOptions;
	private session: McpStdioSession | null = null;
	private started = false;
	private closed = false;

	onclose?: () => void;
	onerror?: (error: Error) => void;
	onmessage?: <T extends JSONRPCMessage>(message: T) => void;

	constructor(options: C1ExecdStdioTransportOptions) {
		this.options = options;
	}

	async start(): Promise<void> {
		if (this.started) {
			throw new Error("C1ExecdStdioTransport already started");
		}
		this.started = true;
		const { config, secretBundle, execClient, projectId, epoch } = this.options;
		if (!config.command) {
			throw new Error(`MCP stdio server ${config.serverId} is missing a command`);
		}
		const hello = await execClient.hello();
		const mergedEnv: Record<string, string> = {
			...config.env,
			...(secretBundle?.env ?? {}),
		};
		this.session = await execClient.openMcpStdioSession({
			projectId,
			epoch,
			serverId: config.serverId,
			command: config.command,
			args: config.args,
			...(config.cwd === null ? {} : { cwd: config.cwd }),
			sandbox: config.sandbox,
			envVars: mergedEnv,
			hello,
			onOutput: (line) => {
				const trimmed = line.trim();
				if (trimmed.length === 0) return;
				try {
					const parsed = JSON.parse(trimmed) as JSONRPCMessage;
					this.onmessage?.(parsed);
				} catch (err) {
					this.onerror?.(new Error(`Invalid JSON-RPC from stdio MCP ${config.serverId}: ${String(err)}`));
				}
			},
			onError: (err) => {
				this.onerror?.(err);
			},
			onClose: () => {
				if (!this.closed) {
					this.closed = true;
					this.session = null;
					this.onclose?.();
				}
			},
		});
	}

	async send(message: JSONRPCMessage): Promise<void> {
		if (this.closed || this.session === null) {
			throw new Error(`MCP stdio transport for ${this.options.config.serverId} is not connected`);
		}
		this.session.writeInput(JSON.stringify(message));
	}

	async close(): Promise<void> {
		if (this.closed) return;
		this.closed = true;
		const active = this.session;
		this.session = null;
		active?.close();
		this.onclose?.();
	}
}

export interface McpConnectConfig {
	readonly serverId: string;
	readonly name: string;
	readonly transport: "streamable_http" | "stdio";
	readonly url: string | null;
	readonly headers: Readonly<Record<string, string>>;
	readonly allowPrivateNetwork: boolean;
	readonly command: string | null;
	readonly args: readonly string[];
	readonly cwd: string | null;
	readonly env: Readonly<Record<string, string>>;
	readonly sandbox: SandboxTier;
	readonly configDigest: string;
}

export type StdioTransportFactory = (
	config: McpConnectConfig,
	secretBundle: McpServerSecretBundle | undefined,
) => Promise<Transport>;

export interface McpClientManagerOptions {
	readonly idleTimeoutMs?: number;
	readonly createStdioTransport?: StdioTransportFactory;
	readonly onToolsListChanged?: (serverId: string, tools: readonly McpSdkTool[]) => void;
}

interface PooledSession {
	readonly serverId: string;
	readonly sessionKey: string;
	readonly client: Client;
	readonly transport: Transport;
	readonly protocolVersion: string | undefined;
	closed: boolean;
	idleTimer: ReturnType<typeof setTimeout> | null;
}

const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60 * 1000;
const DEFAULT_REQUEST_TIMEOUT_MS = 60_000;

export function isMcpAuthError(err: unknown): boolean {
	if (UnauthorizedError.isInstance(err)) return true;
	if (SdkHttpError.isInstance(err)) {
		const status = (err.data as { status?: unknown } | undefined)?.status;
		if (status === 401 || status === 403) return true;
	}
	const msg = err instanceof Error ? err.message : String(err);
	return /\b401\b|unauthorized|authentication required/i.test(msg);
}

/**
 * Manages live MCP client sessions for one project (Streamable HTTP + pluggable sandboxed stdio).
 * Pools sessions by `(configDigest, secretFingerprint)` and tears them down cleanly on config
 * mutation, idle expiry, or project freeze/close.
 */
export class McpClientManager {
	private readonly idleTimeoutMs: number;
	private readonly createStdioTransport: StdioTransportFactory | undefined;
	private readonly onToolsListChanged: ((serverId: string, tools: readonly McpSdkTool[]) => void) | undefined;
	private readonly sessions = new Map<string, PooledSession>();
	private readonly connecting = new Map<string, Promise<PooledSession>>();
	private readonly serverGenerations = new Map<string, number>();
	private closeAllGeneration = 0;

	constructor(options: McpClientManagerOptions = {}) {
		this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
		this.createStdioTransport = options.createStdioTransport;
		this.onToolsListChanged = options.onToolsListChanged;
	}

	private bumpServerGeneration(serverId: string): void {
		this.serverGenerations.set(serverId, (this.serverGenerations.get(serverId) ?? 0) + 1);
	}

	private currentServerGeneration(serverId: string): number {
		return this.serverGenerations.get(serverId) ?? 0;
	}

	private buildSessionKey(config: McpConnectConfig, secretBundle: McpServerSecretBundle | undefined): string {
		return `${config.configDigest}:${fingerprintSecretBundle(secretBundle)}`;
	}

	private touchIdleTimer(session: PooledSession): void {
		if (session.idleTimer !== null) {
			clearTimeout(session.idleTimer);
		}
		session.idleTimer = setTimeout(() => {
			void this.closeSession(session);
		}, this.idleTimeoutMs);
		session.idleTimer.unref();
	}

	private async closeSession(session: PooledSession): Promise<void> {
		if (session.closed) return;
		session.closed = true;
		if (session.idleTimer !== null) {
			clearTimeout(session.idleTimer);
			session.idleTimer = null;
		}
		if (this.sessions.get(session.serverId) === session) {
			this.sessions.delete(session.serverId);
		}
		try {
			if (session.transport instanceof StreamableHTTPClientTransport && session.transport.sessionId) {
				await session.transport.terminateSession().catch(() => undefined);
			}
			await session.client.close();
		} catch {
			// Best-effort transport teardown.
		}
	}

	async closeServer(serverId: string): Promise<void> {
		this.bumpServerGeneration(serverId);
		const existing = this.sessions.get(serverId);
		if (existing !== undefined) {
			await this.closeSession(existing);
		}
	}

	async closeAll(): Promise<void> {
		this.closeAllGeneration += 1;
		const active = [...this.sessions.values()];
		await Promise.allSettled(active.map((s) => this.closeSession(s)));
		this.sessions.clear();
		this.connecting.clear();
	}

	private async createTransport(
		config: McpConnectConfig,
		secretBundle: McpServerSecretBundle | undefined,
	): Promise<Transport> {
		if (config.transport === "streamable_http") {
			if (!config.url) {
				throw new Error(`MCP server ${config.serverId} is missing a URL`);
			}
			const url = validateMcpHttpUrl(config.url);
			const mergedHeaders: Record<string, string> = {
				...config.headers,
				...(secretBundle?.headers ?? {}),
			};
			const safeFetch = createSsrfSafeMcpFetch({
				allowPrivateNetwork: config.allowPrivateNetwork,
			});
			return new StreamableHTTPClientTransport(url, {
				fetch: safeFetch,
				requestInit: {
					redirect: "error",
					headers: mergedHeaders,
				},
				...(secretBundle?.bearerToken
					? {
							authProvider: {
								token: async () => secretBundle.bearerToken,
							},
						}
					: {}),
			});
		}

		if (this.createStdioTransport === undefined) {
			throw new Error(`MCP stdio transport is not enabled for server ${config.serverId}`);
		}
		return this.createStdioTransport(config, secretBundle);
	}

	private createClient(serverId: string, mode: "auto" | "legacy"): Client {
		return new Client(
			{ name: "c1-core", version: "0.1.0" },
			{
				versionNegotiation:
					mode === "auto"
						? {
								mode: "auto",
								probe: { timeoutMs: 3_000, maxRetries: 0 },
							}
						: { mode: "legacy" },
				...(this.onToolsListChanged === undefined
					? {}
					: {
							listChanged: {
								tools: {
									onChanged: (error, tools) => {
										if (!error && Array.isArray(tools)) {
											this.onToolsListChanged?.(serverId, tools);
										}
									},
								},
							},
						}),
			},
		);
	}

	private async connectFresh(
		config: McpConnectConfig,
		secretBundle: McpServerSecretBundle | undefined,
		sessionKey: string,
	): Promise<PooledSession> {
		const tryConnect = async (mode: "auto" | "legacy"): Promise<PooledSession> => {
			const transport = await this.createTransport(config, secretBundle);
			const client = this.createClient(config.serverId, mode);
			try {
				await client.connect(transport, { timeout: DEFAULT_REQUEST_TIMEOUT_MS });
			} catch (err) {
				await client.close().catch(() => undefined);
				throw err;
			}
			const session: PooledSession = {
				serverId: config.serverId,
				sessionKey,
				client,
				transport,
				protocolVersion: client.getNegotiatedProtocolVersion(),
				closed: false,
				idleTimer: null,
			};
			const prevOnClose = transport.onclose;
			transport.onclose = () => {
				session.closed = true;
				if (session.idleTimer !== null) {
					clearTimeout(session.idleTimer);
					session.idleTimer = null;
				}
				if (this.sessions.get(config.serverId) === session) {
					this.sessions.delete(config.serverId);
				}
				prevOnClose?.();
			};
			this.touchIdleTimer(session);
			return session;
		};

		try {
			return await tryConnect("auto");
		} catch (err) {
			// Strict legacy stdio servers may exit when probed with unknown pre-initialize `server/discover`.
			const msg = err instanceof Error ? err.message : String(err);
			if (config.transport === "stdio" && !isMcpAuthError(err) && !/execd mcp_stdio_start failed/i.test(msg)) {
				return tryConnect("legacy");
			}
			throw err;
		}
	}

	private async getSession(
		config: McpConnectConfig,
		secretBundle: McpServerSecretBundle | undefined,
	): Promise<PooledSession> {
		const sessionKey = this.buildSessionKey(config, secretBundle);
		const existing = this.sessions.get(config.serverId);
		if (existing !== undefined && !existing.closed && existing.sessionKey === sessionKey) {
			this.touchIdleTimer(existing);
			return existing;
		}
		if (existing !== undefined) {
			await this.closeSession(existing);
		}

		const inflight = this.connecting.get(config.serverId);
		if (inflight !== undefined) {
			const awaited = await inflight;
			if (!awaited.closed && awaited.sessionKey === sessionKey) {
				return awaited;
			}
		}

		const startAllGen = this.closeAllGeneration;
		const startSrvGen = this.currentServerGeneration(config.serverId);
		const promise = this.connectFresh(config, secretBundle, sessionKey).finally(() => {
			if (this.connecting.get(config.serverId) === promise) {
				this.connecting.delete(config.serverId);
			}
		});
		this.connecting.set(config.serverId, promise);
		const session = await promise;
		if (this.closeAllGeneration !== startAllGen || this.currentServerGeneration(config.serverId) !== startSrvGen) {
			await this.closeSession(session);
			throw new Error(`MCP server "${config.serverId}" was closed or reconfigured during connect`);
		}
		const superseded = this.sessions.get(config.serverId);
		if (superseded !== undefined && superseded !== session) {
			await this.closeSession(superseded);
		}
		this.sessions.set(config.serverId, session);
		return session;
	}

	async listTools(
		config: McpConnectConfig,
		secretBundle: McpServerSecretBundle | undefined,
	): Promise<{ readonly tools: readonly McpSdkTool[]; readonly protocolVersion?: string }> {
		const session = await this.getSession(config, secretBundle);
		try {
			const res = await session.client.listTools(undefined, {
				cacheMode: "refresh",
				timeout: DEFAULT_REQUEST_TIMEOUT_MS,
			});
			this.touchIdleTimer(session);
			return {
				tools: res.tools,
				...(session.protocolVersion === undefined ? {} : { protocolVersion: session.protocolVersion }),
			};
		} catch (err) {
			await this.closeSession(session);
			throw err;
		}
	}

	async callTool(
		config: McpConnectConfig,
		secretBundle: McpServerSecretBundle | undefined,
		toolName: string,
		toolArgs: Record<string, unknown>,
		options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number },
	): Promise<CallToolResult> {
		const session = await this.getSession(config, secretBundle);
		try {
			const result = await session.client.callTool(
				{
					name: toolName,
					arguments: toolArgs,
				},
				{
					timeout: options?.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
					...(options?.signal === undefined ? {} : { signal: options.signal }),
				},
			);
			this.touchIdleTimer(session);
			return result;
		} catch (err) {
			// Invalidate session on transport failure so next call opens cleanly; never silently replay side effects.
			if (session.closed || isMcpAuthError(err)) {
				await this.closeSession(session);
			}
			throw err;
		}
	}
}
