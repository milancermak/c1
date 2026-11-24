import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import type { FetchLike } from "@modelcontextprotocol/client";

export const MCP_MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const MCP_DEFAULT_CONNECT_TIMEOUT_MS = 15_000;

export interface ResolvedAddress {
	readonly address: string;
	readonly family: 4 | 6;
}

export type DnsResolver = (hostname: string) => Promise<readonly ResolvedAddress[]>;

export interface SsrfFetchOptions {
	readonly allowPrivateNetwork?: boolean;
	readonly maxResponseBytes?: number;
	readonly connectTimeoutMs?: number;
	readonly resolver?: DnsResolver;
	readonly rejectUnauthorized?: boolean;
}

function parseIpv4Octets(ip: string): readonly [number, number, number, number] | null {
	const parts = ip.split(".");
	if (parts.length !== 4) return null;
	const nums: number[] = [];
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return null;
		const n = Number(part);
		if (!Number.isInteger(n) || n < 0 || n > 255) return null;
		nums.push(n);
	}
	return [nums[0] as number, nums[1] as number, nums[2] as number, nums[3] as number];
}

function expandIpv6Groups(rawIp: string): readonly number[] | null {
	let ip = rawIp.toLowerCase();
	const zoneIdx = ip.indexOf("%");
	if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

	// Convert embedded dotted-quad IPv4 suffix (e.g. ::ffff:127.0.0.1) into two 16-bit groups.
	const lastColon = ip.lastIndexOf(":");
	if (lastColon !== -1 && ip.slice(lastColon + 1).includes(".")) {
		const v4 = parseIpv4Octets(ip.slice(lastColon + 1));
		if (v4 === null) return null;
		const hi = ((v4[0] << 8) | v4[1]).toString(16);
		const lo = ((v4[2] << 8) | v4[3]).toString(16);
		ip = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
	}

	const halves = ip.split("::");
	if (halves.length > 2) return null;
	const left = halves[0] ? halves[0].split(":").filter((s) => s.length > 0) : [];
	const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter((s) => s.length > 0) : [];
	const totalExplicit = left.length + right.length;
	if (halves.length === 1 && totalExplicit !== 8) return null;
	if (halves.length === 2 && totalExplicit > 7) return null;

	const parseGroup = (g: string): number | null => {
		if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
		return Number.parseInt(g, 16);
	};

	const groups: number[] = [];
	for (const g of left) {
		const parsed = parseGroup(g);
		if (parsed === null) return null;
		groups.push(parsed);
	}
	if (halves.length === 2) {
		const missing = 8 - totalExplicit;
		for (let i = 0; i < missing; i++) groups.push(0);
	}
	for (const g of right) {
		const parsed = parseGroup(g);
		if (parsed === null) return null;
		groups.push(parsed);
	}
	return groups.length === 8 ? groups : null;
}

export type IpClassification = "public" | "private" | "metadata" | "disallowed";

function classifyIpv4(octets: readonly [number, number, number, number]): IpClassification {
	const [a, b, c, d] = octets;
	// Cloud metadata endpoints (AWS/GCP/Azure 169.254.169.254, ECS 169.254.170.2, Alibaba 100.100.100.200).
	if (
		(a === 169 && b === 254 && ((c === 169 && d === 254) || (c === 170 && d === 2))) ||
		(a === 100 && b === 100 && c === 100 && d === 200)
	) {
		return "metadata";
	}
	// 0.0.0.0/8 (unspecified), 169.254.0.0/16 (link-local), 192.0.0.0/24 (IETF),
	// 192.0.2.0/24 / 198.51.100.0/24 / 203.0.113.0/24 (TEST-NET docs), 224.0.0.0/4+ (multicast/reserved/broadcast).
	if (
		a === 0 ||
		(a === 169 && b === 254) ||
		(a === 192 && b === 0 && (c === 0 || c === 2)) ||
		(a === 198 && b === 51 && c === 100) ||
		(a === 203 && b === 0 && c === 113) ||
		a >= 224
	) {
		return "disallowed";
	}
	// Loopback 127.0.0.0/8, RFC1918 10/8, 172.16/12, 192.168/16, CGNAT 100.64/10, benchmark 198.18/15.
	if (
		a === 127 ||
		a === 10 ||
		(a === 172 && b >= 16 && b <= 31) ||
		(a === 192 && b === 168) ||
		(a === 100 && b >= 64 && b <= 127) ||
		(a === 198 && (b === 18 || b === 19))
	) {
		return "private";
	}
	return "public";
}

function classifyEmbeddedIpv4Strict(hi: number, lo: number): IpClassification {
	const embedded = classifyIpv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
	return embedded === "metadata" ? "metadata" : "disallowed";
}

export function classifyIpAddress(address: string): IpClassification {
	const family = isIP(address);
	if (family === 4) {
		const octets = parseIpv4Octets(address);
		return octets === null ? "disallowed" : classifyIpv4(octets);
	}
	if (family === 6) {
		const groups = expandIpv6Groups(address);
		if (groups === null) return "disallowed";
		const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [number, number, number, number, number, number, number, number];
		// AWS IMDSv2 IPv6 endpoint fd00:ec2::254.
		if (g0 === 0xfd00 && g1 === 0x0ec2 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0x0254) {
			return "metadata";
		}
		// Unspecified ::
		if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0) {
			return "disallowed";
		}
		// Loopback ::1
		if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
			return "private";
		}
		// IPv4-mapped (::ffff:0:0/96) and well-known NAT64 (64:ff9b::/96) inherit IPv4 classification.
		if (
			(g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) ||
			(g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0)
		) {
			return classifyIpv4([(g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff]);
		}
		// Deprecated IPv4-compatible (::/96), SIIT IPv4-translated (::ffff:0:0:0/96), and RFC 8215 local-use NAT64 (64:ff9b:1::/48).
		if (
			(g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) ||
			(g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) ||
			(g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001)
		) {
			return classifyEmbeddedIpv4Strict(g6, g7);
		}
		// 6to4 (2002::/16) embeds an IPv4 address in g1..g2; block unconditionally (preserving metadata classification).
		if (g0 === 0x2002) {
			return classifyEmbeddedIpv4Strict(g1, g2);
		}
		// Teredo (2001::/32), benchmarking (2001:2::/48), documentation (2001:db8::/32), discard-only (100::/64).
		if (
			(g0 === 0x2001 && g1 === 0) ||
			(g0 === 0x2001 && g1 === 0x0002 && g2 === 0) ||
			(g0 === 0x2001 && g1 === 0x0db8) ||
			(g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0)
		) {
			return "disallowed";
		}
		// Link-local fe80::/10, deprecated site-local fec0::/10, or multicast ff00::/8
		if ((g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0 || (g0 & 0xff00) === 0xff00) {
			return "disallowed";
		}
		// Unique local fc00::/7
		if ((g0 & 0xfe00) === 0xfc00) {
			return "private";
		}
		return "public";
	}
	return "disallowed";
}

function isAddressAllowed(
	address: string,
	allowPrivateNetwork: boolean,
): { readonly ok: boolean; readonly reason?: string } {
	const cls = classifyIpAddress(address);
	if (cls === "public") return { ok: true };
	if (cls === "metadata") {
		return { ok: false, reason: `Blocked cloud metadata IP address ${address}` };
	}
	if (cls === "private") {
		return allowPrivateNetwork
			? { ok: true }
			: {
					ok: false,
					reason: `Blocked private/loopback IP address ${address} (enable allowPrivateNetwork to permit local/LAN MCP servers)`,
				};
	}
	return { ok: false, reason: `Blocked non-routable/reserved IP address ${address}` };
}

export async function resolveAndValidateMcpHost(
	hostname: string,
	options?: { readonly allowPrivateNetwork?: boolean; readonly resolver?: DnsResolver },
): Promise<ResolvedAddress> {
	const allowPrivate = options?.allowPrivateNetwork === true;
	const cleanHost = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
	const literalFamily = isIP(cleanHost);
	if (literalFamily === 4 || literalFamily === 6) {
		const check = isAddressAllowed(cleanHost, allowPrivate);
		if (!check.ok) {
			throw new Error(`SSRF policy rejected MCP target ${hostname}: ${check.reason}`);
		}
		return { address: cleanHost, family: literalFamily };
	}

	const records = options?.resolver
		? await options.resolver(cleanHost)
		: ((await dnsLookup(cleanHost, { all: true, verbatim: true })) as readonly ResolvedAddress[]);

	if (records.length === 0) {
		throw new Error(`DNS resolution returned no addresses for MCP host ${hostname}`);
	}

	// Reject if ANY resolved address violates policy (prevents dual-stack / round-robin SSRF bypasses).
	for (const rec of records) {
		const check = isAddressAllowed(rec.address, allowPrivate);
		if (!check.ok) {
			throw new Error(`SSRF policy rejected MCP target ${hostname}: ${check.reason}`);
		}
	}
	const first = records[0];
	if (first === undefined) {
		throw new Error(`DNS resolution returned no addresses for MCP host ${hostname}`);
	}
	return { address: first.address, family: first.family === 6 ? 6 : 4 };
}

export function validateMcpHttpUrl(rawUrl: string): URL {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new Error(`Invalid MCP server URL: ${rawUrl}`);
	}
	if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
		throw new Error(`MCP server URL must use https: or http:, got ${parsed.protocol}`);
	}
	if (parsed.username.length > 0 || parsed.password.length > 0) {
		throw new Error("MCP server URL must not embed credentials; store secrets via mcp.set_secret instead");
	}
	return parsed;
}

function toNodeHeaders(raw: RequestInit["headers"]): Record<string, string> {
	const out: Record<string, string> = {};
	if (!raw) return out;
	const h = new Headers(raw);
	h.forEach((value, key) => {
		out[key] = value;
	});
	return out;
}

function toWebHeaders(raw: IncomingHttpHeaders): Headers {
	const out = new Headers();
	for (const [key, value] of Object.entries(raw)) {
		if (value === undefined) continue;
		if (Array.isArray(value)) {
			for (const item of value) out.append(key, item);
		} else {
			out.set(key, value);
		}
	}
	return out;
}

async function normalizeBody(body: RequestInit["body"]): Promise<Buffer | null> {
	if (body === undefined || body === null) return null;
	if (typeof body === "string") return Buffer.from(body, "utf8");
	if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
	if (body instanceof ArrayBuffer) return Buffer.from(body);
	if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
	if (body instanceof URLSearchParams) return Buffer.from(body.toString(), "utf8");
	throw new Error("Unsupported MCP HTTP request body type");
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

/**
 * Zero-dependency DNS-pinned `node:http` / `node:https` fetch adapter for MCP Streamable HTTP.
 * Enforces SSRF IP validation prior to connect, pins the TCP socket to the validated IP while
 * preserving TLS SNI (`servername`) and `Host`, rejects all 3xx redirects, caps response bytes
 * at `maxResponseBytes` (default 4 MiB), and streams SSE bodies via Web `ReadableStream`.
 */
export function createSsrfSafeMcpFetch(options: SsrfFetchOptions = {}): FetchLike {
	const allowPrivateNetwork = options.allowPrivateNetwork === true;
	const maxResponseBytes = options.maxResponseBytes ?? MCP_MAX_RESPONSE_BYTES;
	const connectTimeoutMs = options.connectTimeoutMs ?? MCP_DEFAULT_CONNECT_TIMEOUT_MS;

	return async (input: string | URL, init?: RequestInit): Promise<Response> => {
		const url = validateMcpHttpUrl(typeof input === "string" ? input : input.toString());
		if (init?.signal?.aborted) {
			throw init.signal.reason instanceof Error ? init.signal.reason : new Error("MCP HTTP request aborted");
		}

		const pinned = await resolveAndValidateMcpHost(url.hostname, {
			allowPrivateNetwork,
			...(options.resolver === undefined ? {} : { resolver: options.resolver }),
		});

		const method = (init?.method ?? "GET").toUpperCase();
		const headers = toNodeHeaders(init?.headers);
		for (const key of Object.keys(headers)) {
			const lower = key.toLowerCase();
			if (lower === "host" || lower === "content-length" || lower === "transfer-encoding" || lower === "connection") {
				delete headers[key];
			}
		}
		const bodyBuf = await normalizeBody(init?.body);
		if (bodyBuf !== null) {
			headers["content-length"] = String(bodyBuf.byteLength);
		}
		headers.host = url.host;
		headers.connection = "close";

		const cleanHostname =
			url.hostname.startsWith("[") && url.hostname.endsWith("]") ? url.hostname.slice(1, -1) : url.hostname;
		const isHttps = url.protocol === "https:";
		const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
		const path = `${url.pathname}${url.search}`;

		const pinnedLookup = (
			_host: string,
			lookupOpts: { all?: boolean } | ((err: NodeJS.ErrnoException | null, address?: unknown, family?: number) => void),
			maybeCb?: (err: NodeJS.ErrnoException | null, address?: unknown, family?: number) => void,
		): void => {
			const cb = typeof lookupOpts === "function" ? lookupOpts : maybeCb;
			if (!cb) return;
			const wantsAll = typeof lookupOpts === "object" && lookupOpts !== null && lookupOpts.all === true;
			if (wantsAll) {
				cb(null, [{ address: pinned.address, family: pinned.family }]);
			} else {
				cb(null, pinned.address, pinned.family);
			}
		};

		return new Promise<Response>((resolve, reject) => {
			let settled = false;
			const signal = init?.signal ?? undefined;

			const cleanupSignal = (): void => {
				signal?.removeEventListener("abort", onAbort);
			};

			const fail = (err: Error): void => {
				if (settled) return;
				settled = true;
				cleanupSignal();
				reject(err);
			};

			const req = isHttps
				? httpsRequest({
						agent: false,
						hostname: cleanHostname,
						port,
						path,
						method,
						headers,
						lookup: pinnedLookup as never,
						...(isIP(cleanHostname) === 0 ? { servername: cleanHostname } : {}),
						...(options.rejectUnauthorized === undefined ? {} : { rejectUnauthorized: options.rejectUnauthorized }),
					})
				: httpRequest({
						agent: false,
						hostname: cleanHostname,
						port,
						path,
						method,
						headers,
						lookup: pinnedLookup as never,
					});

			const onAbort = (): void => {
				const reason = signal?.reason instanceof Error ? signal.reason : new Error("MCP HTTP request aborted");
				req.destroy(reason);
				fail(reason);
			};
			if (signal) {
				if (signal.aborted) {
					onAbort();
					return;
				}
				signal.addEventListener("abort", onAbort, { once: true });
			}

			req.setTimeout(connectTimeoutMs, () => {
				const err = new Error(`MCP HTTP request timed out after ${connectTimeoutMs}ms`);
				req.destroy(err);
				fail(err);
			});

			req.on("error", (err) => fail(err));

			req.on("response", (res) => {
				// Clear initial connect/header timeout once headers arrive so long-lived SSE streams work cleanly.
				req.setTimeout(0);
				const status = res.statusCode ?? 500;
				const statusText = res.statusMessage ?? "";

				if (status >= 300 && status < 400) {
					res.destroy();
					req.destroy();
					fail(new Error(`MCP HTTP redirect (${status}) rejected by SSRF policy`));
					return;
				}

				const contentLengthRaw = res.headers["content-length"];
				const declaredLen =
					typeof contentLengthRaw === "string" && /^\d+$/.test(contentLengthRaw) ? Number(contentLengthRaw) : null;
				if (declaredLen !== null && declaredLen > maxResponseBytes) {
					res.destroy();
					req.destroy();
					fail(
						new Error(`MCP HTTP response Content-Length (${declaredLen} bytes) exceeds ${maxResponseBytes}-byte cap`),
					);
					return;
				}

				const webHeaders = toWebHeaders(res.headers);
				if (NULL_BODY_STATUSES.has(status)) {
					res.resume();
					cleanupSignal();
					settled = true;
					resolve(new Response(null, { status, statusText, headers: webHeaders }));
					return;
				}

				let totalBytes = 0;
				let onStreamAbort: (() => void) | undefined;
				const detachStreamAbort = (): void => {
					if (onStreamAbort !== undefined) {
						signal?.removeEventListener("abort", onStreamAbort);
						onStreamAbort = undefined;
					}
				};
				const bodyStream = new ReadableStream<Uint8Array>({
					start(controller) {
						onStreamAbort = (): void => {
							const reason = signal?.reason instanceof Error ? signal.reason : new Error("MCP HTTP stream aborted");
							detachStreamAbort();
							res.destroy(reason);
							try {
								controller.error(reason);
							} catch {
								// Stream already closed.
							}
						};
						if (signal) {
							if (signal.aborted) {
								onStreamAbort();
								return;
							}
							signal.addEventListener("abort", onStreamAbort, { once: true });
						}

						res.on("data", (chunk: Buffer) => {
							totalBytes += chunk.byteLength;
							if (totalBytes > maxResponseBytes) {
								const err = new Error(`MCP HTTP response exceeded ${maxResponseBytes}-byte cap`);
								res.destroy(err);
								req.destroy(err);
								detachStreamAbort();
								try {
									controller.error(err);
								} catch {
									// Stream already errored.
								}
								return;
							}
							try {
								controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
							} catch {
								detachStreamAbort();
								res.destroy();
							}
						});
						res.on("end", () => {
							detachStreamAbort();
							try {
								controller.close();
							} catch {
								// Already closed.
							}
						});
						res.on("error", (err) => {
							detachStreamAbort();
							try {
								controller.error(err);
							} catch {
								// Already closed.
							}
						});
					},
					cancel() {
						detachStreamAbort();
						res.destroy();
						req.destroy();
					},
				});

				cleanupSignal();
				settled = true;
				resolve(new Response(bodyStream, { status, statusText, headers: webHeaders }));
			});

			if (bodyBuf !== null) {
				req.end(bodyBuf);
			} else {
				req.end();
			}
		});
	};
}
