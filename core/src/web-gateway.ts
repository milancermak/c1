import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, extname, join, resolve } from "node:path";
import type { C1Request, C1Response } from "./proto/types.js";

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_BATCH_REQUESTS = 32;
const MAX_PAIR_FAILURES_PER_MIN = 10;
const PAIR_WINDOW_MS = 60_000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface WebGatewayDaemon {
	handleRpc(req: C1Request): Promise<C1Response>;
	getActiveProjectId(): string;
	isAnySlotBusy(): boolean;
	onChange(listener: () => void): () => void;
}

export interface WebGatewayConfig {
	readonly listenHost: string;
	readonly listenPort: number;
	readonly configDir: string;
	readonly webDistDir?: string;
	readonly publicOrigin?: string;
	readonly allowRemoteProxy?: boolean;
	readonly pairToken?: string;
}

interface WebSession {
	readonly id: string;
	readonly csrfToken: string;
	readonly createdAtMs: number;
	lastSeenMs: number;
}

const MIME_TYPES: Record<string, string> = {
	".html": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".wasm": "application/wasm",
	".svg": "image/svg+xml",
	".png": "image/png",
	".jpg": "image/jpeg",
	".jpeg": "image/jpeg",
	".webp": "image/webp",
	".ico": "image/x-icon",
	".txt": "text/plain; charset=utf-8",
	".webmanifest": "application/manifest+json; charset=utf-8",
};

function isLoopbackHost(host: string): boolean {
	return host === "127.0.0.1" || host === "::1" || host === "localhost";
}

function sha256Buf(value: string): Buffer {
	return createHash("sha256").update(value, "utf8").digest();
}

function constantTimeEquals(a: string, b: string): boolean {
	return timingSafeEqual(sha256Buf(a), sha256Buf(b));
}

function parseCookies(header: string | undefined): Map<string, string> {
	const map = new Map<string, string>();
	if (!header) return map;
	for (const part of header.split(";")) {
		const eq = part.indexOf("=");
		if (eq === -1) continue;
		const key = part.slice(0, eq).trim();
		const val = part.slice(eq + 1).trim();
		if (key.length > 0) map.set(key, val);
	}
	return map;
}

function validatePublicOrigin(raw: string): string {
	let parsed: URL;
	try {
		parsed = new URL(raw);
	} catch {
		throw new Error(`Invalid --web-origin URL: ${raw}`);
	}
	if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
		throw new Error(`--web-origin must use https: or http:, got ${parsed.protocol}`);
	}
	if (parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname)) {
		throw new Error(`Refusing cleartext http:// --web-origin on non-loopback host ${parsed.hostname}`);
	}
	return parsed.origin;
}

function normalizeDistDir(dir: string | undefined): string | null {
	if (!dir || dir.trim().length === 0) return null;
	const resolved = resolve(dir);
	if (!existsSync(resolved)) {
		throw new Error(`--web-dist directory does not exist: ${resolved}`);
	}
	return realpathSync(resolved);
}

function resolveBatchProjectPlaceholder(req: C1Request, activeProjectId: string): C1Request {
	const rec = req as unknown as Record<string, unknown>;
	if (rec.projectId === "$active") {
		return { ...rec, projectId: activeProjectId } as unknown as C1Request;
	}
	return req;
}

export class C1WebGateway {
	private readonly daemon: WebGatewayDaemon;
	private readonly config: WebGatewayConfig;
	private readonly distRoot: string | null;
	private readonly pairToken: string;
	private readonly pairTokenPath: string;
	private readonly sessions = new Map<string, WebSession>();
	private readonly sseClients = new Set<ServerResponse>();
	private readonly pairFailures = new Map<string, number[]>();
	private server: Server | null = null;
	private unsubscribeDaemon: (() => void) | null = null;
	private keepaliveTimer: NodeJS.Timeout | null = null;
	private busyPollTimer: NodeJS.Timeout | null = null;
	private eventSeq = 1;
	private boundPort = 0;
	private resolvedOrigin = "";

	constructor(daemon: WebGatewayDaemon, config: WebGatewayConfig) {
		if (!isLoopbackHost(config.listenHost)) {
			if (!config.allowRemoteProxy) {
				throw new Error(
					`Refusing non-loopback --web-listen host ${config.listenHost} without --web-allow-remote-proxy and TLS-terminating --web-origin`,
				);
			}
			if (!config.publicOrigin?.startsWith("https://")) {
				throw new Error("Non-loopback --web-listen requires an https:// --web-origin");
			}
		}
		if (config.publicOrigin) {
			this.resolvedOrigin = validatePublicOrigin(config.publicOrigin);
		}
		this.daemon = daemon;
		this.config = config;
		this.distRoot = normalizeDistDir(config.webDistDir);
		this.pairTokenPath = join(config.configDir, "web.pair-token");
		this.pairToken = this.loadOrInitPairToken(config.pairToken);
	}

	private loadOrInitPairToken(explicit: string | undefined): string {
		if (explicit && explicit.trim().length >= 16) {
			return explicit.trim();
		}
		if (explicit && explicit.trim().length > 0) {
			throw new Error("Web pairing token must be at least 16 characters");
		}
		mkdirSync(dirname(this.pairTokenPath), { recursive: true, mode: 0o700 });
		if (existsSync(this.pairTokenPath)) {
			const existing = readFileSync(this.pairTokenPath, "utf8").trim();
			if (existing.length >= 16) {
				chmodSync(this.pairTokenPath, 0o600);
				return existing;
			}
		}
		const generated = randomBytes(24).toString("base64url");
		writeFileSync(this.pairTokenPath, `${generated}\n`, { mode: 0o600 });
		chmodSync(this.pairTokenPath, 0o600);
		return generated;
	}

	get origin(): string {
		return this.resolvedOrigin;
	}

	get port(): number {
		return this.boundPort;
	}

	get tokenPath(): string {
		return this.pairTokenPath;
	}

	private isHttpsOrigin(): boolean {
		return this.resolvedOrigin.startsWith("https://");
	}

	private cookieName(): string {
		return this.isHttpsOrigin() ? "__Host-c1_session" : "c1_session";
	}

	private allowedOrigins(): Set<string> {
		const out = new Set<string>();
		if (this.resolvedOrigin) out.add(this.resolvedOrigin);
		if (isLoopbackHost(this.config.listenHost) && this.boundPort > 0) {
			out.add(`http://127.0.0.1:${this.boundPort}`);
			out.add(`http://localhost:${this.boundPort}`);
		}
		return out;
	}

	private originForRequest(req: IncomingMessage): string {
		if (this.config.publicOrigin) {
			return this.resolvedOrigin;
		}
		const host = (req.headers.host ?? "").trim();
		if (/^(?:127\.0\.0\.1|localhost)(?::\d{1,5})?$/.test(host)) {
			return `http://${host}`;
		}
		return this.resolvedOrigin;
	}

	async start(): Promise<void> {
		this.server = createServer((req, res) => {
			void this.handleHttp(req, res);
		});
		await new Promise<void>((resolveStart, rejectStart) => {
			this.server?.once("error", rejectStart);
			this.server?.listen(this.config.listenPort, this.config.listenHost, () => {
				const addr = this.server?.address() as AddressInfo | null;
				this.boundPort = addr?.port ?? this.config.listenPort;
				if (!this.resolvedOrigin) {
					const host = this.config.listenHost === "::1" ? "[::1]" : this.config.listenHost;
					this.resolvedOrigin = `http://${host}:${this.boundPort}`;
				}
				resolveStart();
			});
		});

		this.unsubscribeDaemon = this.daemon.onChange(() => {
			this.broadcastEvent();
		});
		this.keepaliveTimer = setInterval(() => {
			for (const res of this.sseClients) {
				if (!res.writableEnded) {
					res.write(": keepalive\n\n");
				}
			}
		}, 20_000);
		this.keepaliveTimer.unref();

		this.busyPollTimer = setInterval(() => {
			if (this.sseClients.size > 0 && this.daemon.isAnySlotBusy()) {
				this.broadcastEvent();
			}
		}, 400);
		this.busyPollTimer.unref();
	}

	async stop(): Promise<void> {
		if (this.unsubscribeDaemon) {
			this.unsubscribeDaemon();
			this.unsubscribeDaemon = null;
		}
		if (this.keepaliveTimer) {
			clearInterval(this.keepaliveTimer);
			this.keepaliveTimer = null;
		}
		if (this.busyPollTimer) {
			clearInterval(this.busyPollTimer);
			this.busyPollTimer = null;
		}
		for (const res of this.sseClients) {
			if (!res.writableEnded) res.end();
		}
		this.sseClients.clear();
		this.sessions.clear();
		if (this.server) {
			await new Promise<void>((resolveClose) => this.server?.close(() => resolveClose()));
			this.server = null;
		}
	}

	private broadcastEvent(): void {
		if (this.sseClients.size === 0) return;
		this.eventSeq += 1;
		const frame = `data: ${JSON.stringify({ seq: this.eventSeq })}\n\n`;
		for (const res of this.sseClients) {
			if (res.writableEnded) {
				this.sseClients.delete(res);
				continue;
			}
			res.write(frame);
		}
	}

	private setSecurityHeaders(res: ServerResponse): void {
		res.setHeader("X-Content-Type-Options", "nosniff");
		res.setHeader("X-Frame-Options", "DENY");
		res.setHeader("Referrer-Policy", "no-referrer");
		res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
	}

	private sendJson(res: ServerResponse, status: number, payload: unknown, extraHeaders?: Record<string, string>): void {
		this.setSecurityHeaders(res);
		res.writeHead(status, {
			"Content-Type": "application/json; charset=utf-8",
			"Cache-Control": "no-store",
			...extraHeaders,
		});
		res.end(JSON.stringify(payload));
	}

	private readSession(req: IncomingMessage): WebSession | null {
		const cookies = parseCookies(req.headers.cookie);
		const raw = cookies.get(this.cookieName());
		if (!raw) return null;
		const now = Date.now();
		for (const [id, session] of this.sessions) {
			if (now - session.createdAtMs > SESSION_TTL_MS) {
				this.sessions.delete(id);
				continue;
			}
			if (constantTimeEquals(raw, id)) {
				session.lastSeenMs = now;
				return session;
			}
		}
		return null;
	}

	private checkSameOrigin(req: IncomingMessage): boolean {
		const origin = req.headers.origin;
		if (!origin) return false;
		return this.allowedOrigins().has(origin);
	}

	private checkCsrf(req: IncomingMessage, session: WebSession): boolean {
		const raw = req.headers["x-c1-csrf"];
		const header = Array.isArray(raw) ? raw[0] : raw;
		if (!header || header.trim().length === 0) return false;
		return constantTimeEquals(header.trim(), session.csrfToken);
	}

	private isPairRateLimited(remoteAddr: string): boolean {
		const now = Date.now();
		const list = (this.pairFailures.get(remoteAddr) ?? []).filter((ts) => now - ts < PAIR_WINDOW_MS);
		if (list.length === 0) {
			this.pairFailures.delete(remoteAddr);
			return false;
		}
		this.pairFailures.set(remoteAddr, list);
		return list.length >= MAX_PAIR_FAILURES_PER_MIN;
	}

	private recordPairFailure(remoteAddr: string): void {
		const now = Date.now();
		const list = (this.pairFailures.get(remoteAddr) ?? []).filter((ts) => now - ts < PAIR_WINDOW_MS);
		list.push(now);
		this.pairFailures.set(remoteAddr, list);
	}

	private async readJsonBody(req: IncomingMessage): Promise<unknown> {
		const chunks: Buffer[] = [];
		let total = 0;
		for await (const chunk of req) {
			const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
			total += buf.length;
			if (total > MAX_BODY_BYTES) {
				throw new Error("payload_too_large");
			}
			chunks.push(buf);
		}
		const text = Buffer.concat(chunks).toString("utf8");
		return JSON.parse(text);
	}

	private async handleHttp(req: IncomingMessage, res: ServerResponse): Promise<void> {
		const method = (req.method ?? "GET").toUpperCase();
		let pathname: string;
		try {
			pathname = new URL(req.url ?? "/", "http://localhost").pathname;
		} catch {
			this.sendJson(res, 400, { ok: false, error: "Invalid request URL" });
			return;
		}

		if (method === "GET" && pathname === "/assets/c1-origin.json") {
			this.sendJson(res, 200, { origin: this.originForRequest(req) });
			return;
		}

		if (method === "GET" && pathname === "/api/session") {
			const session = this.readSession(req);
			this.sendJson(res, 200, {
				authenticated: session !== null,
				csrfToken: session?.csrfToken ?? "",
			});
			return;
		}

		if (method === "POST" && pathname === "/api/session/pair") {
			if (!this.checkSameOrigin(req)) {
				this.sendJson(res, 403, { ok: false, error: "Origin mismatch" });
				return;
			}
			const remote = req.socket.remoteAddress ?? "unknown";
			if (this.isPairRateLimited(remote)) {
				this.sendJson(res, 429, { ok: false, error: "Too many failed pairing attempts; wait a minute" });
				return;
			}
			let body: unknown;
			try {
				body = await this.readJsonBody(req);
			} catch (err) {
				const code = err instanceof Error && err.message === "payload_too_large" ? 413 : 400;
				this.sendJson(res, code, { ok: false, error: "Invalid JSON body" });
				return;
			}
			const token =
				typeof body === "object" && body !== null && typeof (body as { token?: unknown }).token === "string"
					? (body as { token: string }).token.trim()
					: "";
			if (!token || !constantTimeEquals(token, this.pairToken)) {
				this.recordPairFailure(remote);
				this.sendJson(res, 401, { ok: false, error: "Invalid pairing token" });
				return;
			}
			const session: WebSession = {
				id: randomBytes(32).toString("base64url"),
				csrfToken: randomBytes(32).toString("base64url"),
				createdAtMs: Date.now(),
				lastSeenMs: Date.now(),
			};
			this.sessions.set(session.id, session);
			const secureAttr = this.isHttpsOrigin() ? "; Secure" : "";
			const cookie = `${this.cookieName()}=${session.id}; HttpOnly; SameSite=Strict; Path=/${secureAttr}`;
			this.sendJson(res, 200, { ok: true, csrfToken: session.csrfToken }, { "Set-Cookie": cookie });
			return;
		}

		if (method === "POST" && pathname === "/api/session/logout") {
			if (!this.checkSameOrigin(req)) {
				this.sendJson(res, 403, { ok: false, error: "Origin mismatch" });
				return;
			}
			const session = this.readSession(req);
			if (!session) {
				this.sendJson(res, 401, { ok: false, error: "Not authenticated" });
				return;
			}
			if (!this.checkCsrf(req, session)) {
				this.sendJson(res, 403, { ok: false, error: "Invalid CSRF token" });
				return;
			}
			this.sessions.delete(session.id);
			const secureAttr = this.isHttpsOrigin() ? "; Secure" : "";
			const expireCookie = `${this.cookieName()}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureAttr}`;
			this.sendJson(res, 200, { ok: true }, { "Set-Cookie": expireCookie });
			return;
		}

		if (method === "POST" && (pathname === "/api/rpc" || pathname === "/api/rpc/batch")) {
			if (!this.checkSameOrigin(req)) {
				this.sendJson(res, 403, { type: "error", code: "forbidden", message: "Origin mismatch" });
				return;
			}
			const session = this.readSession(req);
			if (!session) {
				this.sendJson(res, 401, { type: "error", code: "unauthenticated", message: "Authentication required" });
				return;
			}
			if (!this.checkCsrf(req, session)) {
				this.sendJson(res, 403, { type: "error", code: "forbidden", message: "Invalid CSRF token" });
				return;
			}
			let body: unknown;
			try {
				body = await this.readJsonBody(req);
			} catch (err) {
				const code = err instanceof Error && err.message === "payload_too_large" ? 413 : 400;
				this.sendJson(res, code, { type: "error", code: "invalid_body", message: "Invalid JSON body" });
				return;
			}

			if (pathname === "/api/rpc") {
				const rpcReq = body as C1Request;
				if (!rpcReq || typeof rpcReq !== "object" || typeof rpcReq.type !== "string") {
					this.sendJson(res, 400, { type: "error", code: "invalid_request", message: "Missing RPC request type" });
					return;
				}
				if (rpcReq.type === "shutdown") {
					this.sendJson(res, 403, {
						type: "error",
						code: "forbidden",
						message: "Core shutdown is not permitted over the Web Gateway",
					});
					return;
				}
				const resolved = resolveBatchProjectPlaceholder(rpcReq, this.daemon.getActiveProjectId());
				const resp = await this.daemon.handleRpc(resolved);
				this.sendJson(res, 200, resp);
				return;
			}

			const list =
				typeof body === "object" && body !== null && Array.isArray((body as { requests?: unknown }).requests)
					? ((body as { requests: C1Request[] }).requests as C1Request[])
					: null;
			if (!list || list.length === 0 || list.length > MAX_BATCH_REQUESTS) {
				this.sendJson(res, 400, {
					type: "error",
					code: "invalid_batch",
					message: `Batch must contain 1..${MAX_BATCH_REQUESTS} requests`,
				});
				return;
			}
			const responses: C1Response[] = [];
			for (const item of list) {
				if (!item || typeof item !== "object" || typeof item.type !== "string" || item.type === "shutdown") {
					responses.push({
						type: "error",
						code: "forbidden",
						message: "Disallowed or malformed request in batch",
					});
					continue;
				}
				const resolved = resolveBatchProjectPlaceholder(item, this.daemon.getActiveProjectId());
				responses.push(await this.daemon.handleRpc(resolved));
			}
			this.sendJson(res, 200, { responses });
			return;
		}

		if (method === "GET" && pathname === "/api/events") {
			const fetchSite = req.headers["sec-fetch-site"];
			if (fetchSite === "cross-site") {
				this.sendJson(res, 403, { ok: false, error: "Cross-site event stream forbidden" });
				return;
			}
			if (req.headers.origin && !this.allowedOrigins().has(req.headers.origin)) {
				this.sendJson(res, 403, { ok: false, error: "Origin mismatch" });
				return;
			}
			const session = this.readSession(req);
			if (!session) {
				this.sendJson(res, 401, { ok: false, error: "Authentication required" });
				return;
			}
			this.setSecurityHeaders(res);
			res.writeHead(200, {
				"Content-Type": "text/event-stream; charset=utf-8",
				"Cache-Control": "no-store",
				Connection: "keep-alive",
			});
			res.write(`data: ${JSON.stringify({ seq: this.eventSeq })}\n\n`);
			this.sseClients.add(res);
			req.on("close", () => {
				this.sseClients.delete(res);
			});
			return;
		}

		if (pathname.startsWith("/api/")) {
			this.sendJson(res, 404, { ok: false, error: "Unknown API route" });
			return;
		}

		if (method === "GET" || method === "HEAD") {
			this.serveStatic(pathname, method === "HEAD", res);
			return;
		}

		this.sendJson(res, 405, { ok: false, error: "Method not allowed" });
	}

	private serveStatic(pathname: string, headOnly: boolean, res: ServerResponse): void {
		if (!this.distRoot) {
			this.sendJson(res, 404, { ok: false, error: "No --web-dist directory configured" });
			return;
		}
		if (pathname.includes("\0")) {
			this.sendJson(res, 400, { ok: false, error: "Invalid path" });
			return;
		}
		let decoded: string;
		try {
			decoded = decodeURIComponent(pathname);
		} catch {
			this.sendJson(res, 400, { ok: false, error: "Invalid URL encoding" });
			return;
		}
		const rel = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
		const candidate = resolve(this.distRoot, rel);
		const target =
			this.resolveContainedFile(candidate) ??
			(extname(rel) === "" ? this.resolveContainedFile(resolve(this.distRoot, "index.html")) : null);
		if (!target) {
			this.sendJson(res, 404, { ok: false, error: "Not found" });
			return;
		}

		const mime = MIME_TYPES[extname(target).toLowerCase()] ?? "application/octet-stream";
		const bytes = readFileSync(target);
		this.setSecurityHeaders(res);
		const cacheControl = extname(target).toLowerCase() === ".html" ? "no-store" : "public, max-age=300";
		res.writeHead(200, {
			"Content-Type": mime,
			"Content-Length": String(bytes.length),
			"Cache-Control": cacheControl,
		});
		if (headOnly) {
			res.end();
		} else {
			res.end(bytes);
		}
	}

	private resolveContainedFile(candidate: string): string | null {
		if (!this.distRoot) return null;
		if (candidate !== this.distRoot && !candidate.startsWith(`${this.distRoot}/`)) {
			return null;
		}
		if (!existsSync(candidate)) return null;
		try {
			const real = realpathSync(candidate);
			if (real !== this.distRoot && !real.startsWith(`${this.distRoot}/`)) {
				return null;
			}
			const st = statSync(real);
			if (st.isDirectory()) {
				const idx = join(real, "index.html");
				return existsSync(idx) ? this.resolveContainedFile(idx) : null;
			}
			return st.isFile() ? real : null;
		} catch {
			return null;
		}
	}
}
