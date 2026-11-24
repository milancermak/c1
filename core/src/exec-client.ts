import { type ChildProcess, spawn } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync } from "node:fs";
import { createConnection } from "node:net";
import { join } from "node:path";

export type SandboxTier = "read_only" | "workspace_write" | "workspace_write_net" | "unsandboxed";

export const VALID_SANDBOX_TIERS: ReadonlySet<string> = new Set<SandboxTier>([
	"read_only",
	"workspace_write",
	"workspace_write_net",
	"unsandboxed",
]);

export function parseSandboxTier(raw: unknown): SandboxTier | null {
	if (raw === undefined) return "workspace_write";
	if (typeof raw === "string" && VALID_SANDBOX_TIERS.has(raw)) {
		return raw as SandboxTier;
	}
	return null;
}

export interface ExecHelloOk {
	readonly type: "hello_ok";
	readonly protocol: string;
	readonly executor_id: string;
	readonly generation: string;
	readonly workspace_root: string;
	readonly sandbox_backend?: string;
}

export type ExecJobState =
	| { readonly kind: "running"; readonly pid: number }
	| {
			readonly kind: "exited";
			readonly exit_code: number | null;
			readonly signal: number | null;
			readonly finished_at_ms: number;
	  }
	| { readonly kind: "lost_on_executor_restart"; readonly prior_generation: string };

export interface ExecJobRecord {
	readonly job_id: string;
	readonly project_id: string;
	readonly idempotency_key: string;
	readonly owner_epoch: number;
	readonly generation: string;
	readonly command: string;
	readonly cwd: string;
	readonly sandbox?: SandboxTier;
	readonly started_at_ms: number;
	readonly bytes_written: number;
	readonly truncated: boolean;
	readonly cancel_requested: boolean;
	readonly timed_out?: boolean;
	readonly state: ExecJobState;
}

export interface ExecFsListEntry {
	readonly path: string;
	readonly kind: string;
	readonly size_bytes: number;
}

export interface ExecFsSearchMatch {
	readonly path: string;
	readonly line: number;
	readonly hash: string;
	readonly text: string;
}

export type ExecResponse =
	| ExecHelloOk
	| { readonly type: "job_started"; readonly job: ExecJobRecord; readonly deduplicated: boolean }
	| { readonly type: "job_chunk"; readonly job_id: string; readonly offset: number; readonly data: string }
	| { readonly type: "job_done"; readonly job: ExecJobRecord }
	| { readonly type: "job_status_ok"; readonly job: ExecJobRecord }
	| {
			readonly type: "job_cancel_ack";
			readonly job_id: string;
			readonly state: ExecJobState;
			readonly cancel_requested: boolean;
	  }
	| {
			readonly type: "fs_read_ok";
			readonly path: string;
			readonly content: string;
			readonly total_lines?: number;
			readonly start_line?: number;
			readonly end_line?: number;
			readonly truncated?: boolean;
	  }
	| { readonly type: "fs_write_ok"; readonly path: string; readonly bytes_written: number }
	| {
			readonly type: "fs_edit_ok";
			readonly path: string;
			readonly mode_used: string;
			readonly replacements: number;
			readonly bytes_written: number;
			readonly diff_preview: string;
	  }
	| {
			readonly type: "fs_list_ok";
			readonly path: string;
			readonly entries: readonly ExecFsListEntry[];
			readonly truncated: boolean;
	  }
	| {
			readonly type: "fs_search_ok";
			readonly query: string;
			readonly matches: readonly ExecFsSearchMatch[];
			readonly truncated: boolean;
	  }
	| { readonly type: "mcp_stdio_started"; readonly pid: number }
	| { readonly type: "mcp_stdio_output"; readonly data: string }
	| { readonly type: "mcp_stdio_stderr"; readonly data: string }
	| { readonly type: "mcp_stdio_exited"; readonly exit_code: number | null; readonly signal: number | null }
	| { readonly type: "error"; readonly code: string; readonly message: string };

export interface McpStdioSession {
	readonly pid: number;
	readonly writeInput: (data: string) => void;
	readonly close: () => void;
}

export interface ExecTransport {
	readonly writeLine: (line: string) => void;
	readonly onData: (handler: (chunk: Buffer) => void) => void;
	readonly onError: (handler: (err: Error) => void) => void;
	readonly onClose: (handler: () => void) => void;
	readonly destroy: () => void;
}

const SAFE_SSH_PART = /^[A-Za-z0-9._-]+$/;

function shellSingleQuote(value: string): string {
	return `'${value.replaceAll("'", "'\\''")}'`;
}

function resolveSshControlArgs(): readonly string[] {
	if (typeof process.getuid !== "function") return [];
	const uid = process.getuid();
	const xdg = process.env.XDG_RUNTIME_DIR;
	const candidate = xdg && xdg.length <= 45 ? join(xdg, "c1-ssh") : `/tmp/c1-ssh-${uid}`;
	try {
		mkdirSync(candidate, { recursive: true, mode: 0o700 });
		chmodSync(candidate, 0o700);
		const st = lstatSync(candidate);
		if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== uid || (st.mode & 0o777) !== 0o700) {
			return [];
		}
		return ["-o", "ControlMaster=auto", "-o", "ControlPersist=30", "-o", `ControlPath=${candidate}/%C`];
	} catch {
		return [];
	}
}

export function parseSshRemoteSocket(endpoint: string): string | null {
	if (!endpoint.startsWith("ssh://")) return null;
	try {
		const parsed = new URL(endpoint);
		const remoteSocket = decodeURIComponent(parsed.pathname);
		return remoteSocket.startsWith("/") ? remoteSocket : null;
	} catch {
		return null;
	}
}

function openStdioBridge(command: string, args: readonly string[]): ExecTransport {
	const child: ChildProcess = spawn(command, [...args], {
		stdio: ["pipe", "pipe", "pipe"],
	});
	const stdin = child.stdin;
	const stdout = child.stdout;
	const stderr = child.stderr;
	if (!stdin || !stdout || !stderr) {
		child.kill("SIGKILL");
		throw new Error(`Failed to open stdio bridge for ${command}`);
	}
	let stderrTail = "";
	stderr.on("data", (chunk: Buffer) => {
		stderrTail = (stderrTail + chunk.toString("utf8")).slice(-2048);
	});
	let closed = false;
	const closeHandlers: Array<() => void> = [];
	const errorHandlers: Array<(err: Error) => void> = [];
	const emitClose = (): void => {
		if (closed) return;
		closed = true;
		for (const fn of closeHandlers) fn();
	};
	child.on("error", (err) => {
		for (const fn of errorHandlers) fn(err);
	});
	child.on("close", (code, signal) => {
		if (code !== 0 && code !== null && stderrTail.trim().length > 0) {
			const err = new Error(`execd bridge exited (${code}, signal=${String(signal)}): ${stderrTail.trim()}`);
			for (const fn of errorHandlers) fn(err);
		}
		emitClose();
	});

	return {
		writeLine: (line: string) => {
			if (!stdin.destroyed) {
				stdin.write(`${line}\n`);
			}
		},
		onData: (handler) => {
			stdout.on("data", handler);
		},
		onError: (handler) => {
			errorHandlers.push(handler);
		},
		onClose: (handler) => {
			closeHandlers.push(handler);
		},
		destroy: () => {
			if (!stdin.destroyed) stdin.end();
			if (!closed && !child.killed) {
				const timer = setTimeout(() => {
					if (!closed && !child.killed) {
						try {
							child.kill("SIGTERM");
						} catch {
							// Already exited.
						}
					}
				}, 250);
				timer.unref();
			}
		},
	};
}

export function openExecTransport(endpoint: string): ExecTransport {
	if (endpoint.startsWith("ssh://")) {
		const parsed = new URL(endpoint);
		const host = parsed.hostname;
		const user = parsed.username;
		if (!host || host.startsWith("-") || !SAFE_SSH_PART.test(host)) {
			throw new Error(`Invalid SSH endpoint host: ${host}`);
		}
		if (user && (user.startsWith("-") || !SAFE_SSH_PART.test(user))) {
			throw new Error(`Invalid SSH endpoint user: ${user}`);
		}
		if (parsed.port) {
			const portNum = Number(parsed.port);
			if (!/^\d{1,5}$/.test(parsed.port) || portNum < 1 || portNum > 65535) {
				throw new Error(`Invalid SSH endpoint port: ${parsed.port}`);
			}
		}
		const remoteSocket = decodeURIComponent(parsed.pathname);
		if (!remoteSocket?.startsWith("/") || /[\0\r\n]/.test(remoteSocket)) {
			throw new Error(`SSH endpoint URL must include an absolute remote socket path: ${endpoint}`);
		}
		const remoteBin = parsed.searchParams.get("bin") ?? "c1-execd";
		if (!remoteBin || remoteBin.startsWith("-") || /[\s;&|`$<>\\'"\0\r\n]/.test(remoteBin)) {
			throw new Error(`Invalid remote c1-execd binary path: ${remoteBin}`);
		}
		const target = user ? `${user}@${host}` : host;
		const portArgs = parsed.port ? ["-p", parsed.port] : [];
		const remoteCmd = `${shellSingleQuote(remoteBin)} attach --socket ${shellSingleQuote(remoteSocket)}`;
		return openStdioBridge("ssh", [
			"-T",
			"-o",
			"BatchMode=yes",
			"-o",
			"ConnectTimeout=10",
			...resolveSshControlArgs(),
			...portArgs,
			"--",
			target,
			remoteCmd,
		]);
	}

	if (endpoint.startsWith("attach://")) {
		const parsed = new URL(endpoint);
		const socketPath = decodeURIComponent(parsed.pathname);
		const bin = parsed.searchParams.get("bin") ?? "c1-execd";
		if (!socketPath.startsWith("/")) {
			throw new Error(`attach:// endpoint requires an absolute socket path: ${endpoint}`);
		}
		return openStdioBridge(bin, ["attach", "--socket", socketPath]);
	}

	const unixPath = endpoint.startsWith("unix://") ? endpoint.slice("unix://".length) : endpoint;
	const sock = createConnection(unixPath);
	const queued: string[] = [];
	let connected = false;
	sock.on("connect", () => {
		connected = true;
		for (const line of queued) {
			if (!sock.destroyed) sock.write(`${line}\n`);
		}
		queued.length = 0;
	});
	return {
		writeLine: (line: string) => {
			if (connected) {
				if (!sock.destroyed) sock.write(`${line}\n`);
			} else {
				queued.push(line);
			}
		},
		onData: (handler) => {
			sock.on("data", handler);
		},
		onError: (handler) => {
			sock.on("error", handler);
		},
		onClose: (handler) => {
			sock.on("close", handler);
		},
		destroy: () => {
			if (!sock.destroyed) sock.destroy();
		},
	};
}

export function sha256Hex(input: string): string {
	return createHash("sha256").update(input, "utf8").digest("hex");
}

export function digestFields(fields: readonly string[]): string {
	return sha256Hex(fields.map((f) => sha256Hex(f)).join("|"));
}

function boolField(value: boolean): "1" | "0" {
	return value ? "1" : "0";
}

function optStrField(value: string | undefined): string {
	return value === undefined ? "0" : `1:${value}`;
}

function optNumField(value: number | undefined): string {
	return value === undefined ? "0" : `1:${value}`;
}

function optBoolField(value: boolean | undefined): "0" | "1:0" | "1:1" {
	if (value === undefined) return "0";
	return value ? "1:1" : "1:0";
}

export class ExecClient {
	private readonly endpoint: string;
	private readonly secretBytes: Buffer;

	constructor(endpoint: string, secretHex: string) {
		this.endpoint = endpoint;
		this.secretBytes = Buffer.from(secretHex, "hex");
	}

	signTicket(params: {
		readonly executorId: string;
		readonly generation: string;
		readonly workspaceRoot: string;
		readonly projectId: string;
		readonly epoch: number;
		readonly action: string;
		readonly idempotencyKey: string;
		readonly payloadDigest: string;
	}): string {
		const canonical = [
			"c1.ticket/1",
			params.projectId,
			String(params.epoch),
			params.executorId,
			params.generation,
			params.workspaceRoot,
			params.action,
			params.idempotencyKey,
			params.payloadDigest,
		].join("|");
		return createHmac("sha256", this.secretBytes).update(canonical, "utf8").digest("hex");
	}

	async hello(): Promise<ExecHelloOk> {
		const resp = await this.requestOnce({ op: "hello" });
		if (resp.type !== "hello_ok") {
			throw new Error(`Unexpected hello response: ${JSON.stringify(resp)}`);
		}
		return resp;
	}

	async jobStart(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly idempotencyKey: string;
		readonly command: string;
		readonly cwd?: string;
		readonly sandbox?: SandboxTier;
		readonly timeoutMs?: number;
		readonly allowSensitive?: boolean;
		readonly hello: ExecHelloOk;
	}): Promise<{ readonly job: ExecJobRecord; readonly deduplicated: boolean }> {
		const sandbox: SandboxTier = params.sandbox ?? "workspace_write";
		const allowSensitive = params.allowSensitive === true;
		const digest = digestFields([
			"job.start",
			params.command,
			optStrField(params.cwd),
			sandbox,
			optNumField(params.timeoutMs),
			boolField(allowSensitive),
		]);
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "job.start",
			idempotencyKey: params.idempotencyKey,
			payloadDigest: digest,
		});
		const resp = await this.requestOnce({
			op: "job_start",
			project_id: params.projectId,
			epoch: params.epoch,
			idempotency_key: params.idempotencyKey,
			command: params.command,
			...(params.cwd === undefined ? {} : { cwd: params.cwd }),
			sandbox,
			...(params.timeoutMs === undefined ? {} : { timeout_ms: params.timeoutMs }),
			allow_sensitive: allowSensitive,
			ticket,
		});
		if (resp.type === "error") {
			throw new Error(`execd job.start failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "job_started") {
			throw new Error(`Unexpected job.start response: ${JSON.stringify(resp)}`);
		}
		return { job: resp.job, deduplicated: resp.deduplicated };
	}

	async jobStatus(jobId: string): Promise<ExecJobRecord> {
		const resp = await this.requestOnce({ op: "job_status", job_id: jobId });
		if (resp.type === "error") {
			throw new Error(`execd job.status failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "job_status_ok") {
			throw new Error(`Unexpected job.status response: ${JSON.stringify(resp)}`);
		}
		return resp.job;
	}

	async jobCancel(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly jobId: string;
		readonly idempotencyKey: string;
		readonly hello: ExecHelloOk;
	}): Promise<{ readonly state: ExecJobState; readonly cancel_requested: boolean }> {
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "job.cancel",
			idempotencyKey: params.idempotencyKey,
			payloadDigest: digestFields(["job.cancel", params.jobId]),
		});
		const resp = await this.requestOnce({
			op: "job_cancel",
			job_id: params.jobId,
			epoch: params.epoch,
			ticket,
		});
		if (resp.type === "error") {
			throw new Error(`execd job.cancel failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "job_cancel_ack") {
			throw new Error(`Unexpected job.cancel response: ${JSON.stringify(resp)}`);
		}
		return { state: resp.state, cancel_requested: resp.cancel_requested };
	}

	async fsRead(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly path: string;
		readonly allowSensitive?: boolean;
		readonly hello: ExecHelloOk;
	}): Promise<string> {
		const res = await this.fsReadSlice(params);
		return res.content;
	}

	async fsReadSlice(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly path: string;
		readonly offset?: number;
		readonly limit?: number;
		readonly hashline?: boolean;
		readonly allowSensitive?: boolean;
		readonly hello: ExecHelloOk;
	}): Promise<{
		readonly path: string;
		readonly content: string;
		readonly totalLines: number;
		readonly startLine: number;
		readonly endLine: number;
		readonly truncated: boolean;
	}> {
		const allowSensitive = params.allowSensitive === true;
		const digest = digestFields([
			"fs.read",
			params.path,
			optNumField(params.offset),
			optNumField(params.limit),
			optBoolField(params.hashline),
			boolField(allowSensitive),
		]);
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "fs.read",
			idempotencyKey: params.path,
			payloadDigest: digest,
		});
		const resp = await this.requestOnce({
			op: "fs_read",
			project_id: params.projectId,
			epoch: params.epoch,
			ticket,
			path: params.path,
			...(params.offset === undefined ? {} : { offset: params.offset }),
			...(params.limit === undefined ? {} : { limit: params.limit }),
			...(params.hashline === undefined ? {} : { hashline: params.hashline }),
			allow_sensitive: allowSensitive,
		});
		if (resp.type === "error") {
			throw new Error(`execd fs.read failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "fs_read_ok") {
			throw new Error(`Unexpected fs.read response: ${JSON.stringify(resp)}`);
		}
		return {
			path: resp.path,
			content: resp.content,
			totalLines: resp.total_lines ?? 0,
			startLine: resp.start_line ?? 0,
			endLine: resp.end_line ?? 0,
			truncated: resp.truncated ?? false,
		};
	}

	async fsWrite(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly path: string;
		readonly content: string;
		readonly allowSensitive?: boolean;
		readonly hello: ExecHelloOk;
	}): Promise<{ readonly path: string; readonly bytesWritten: number }> {
		const allowSensitive = params.allowSensitive === true;
		const digest = digestFields(["fs.write", params.path, params.content, boolField(allowSensitive)]);
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "fs.write",
			idempotencyKey: params.path,
			payloadDigest: digest,
		});
		const resp = await this.requestOnce({
			op: "fs_write",
			project_id: params.projectId,
			epoch: params.epoch,
			ticket,
			path: params.path,
			content: params.content,
			allow_sensitive: allowSensitive,
		});
		if (resp.type === "error") {
			throw new Error(`execd fs.write failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "fs_write_ok") {
			throw new Error(`Unexpected fs.write response: ${JSON.stringify(resp)}`);
		}
		return { path: resp.path, bytesWritten: resp.bytes_written };
	}

	async fsEdit(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly path: string;
		readonly startLine?: number;
		readonly startHash?: string;
		readonly endLine?: number;
		readonly endHash?: string;
		readonly oldText?: string;
		readonly newText: string;
		readonly replaceAll?: boolean;
		readonly allowSensitive?: boolean;
		readonly hello: ExecHelloOk;
	}): Promise<{
		readonly path: string;
		readonly modeUsed: string;
		readonly replacements: number;
		readonly bytesWritten: number;
		readonly diffPreview: string;
	}> {
		const allowSensitive = params.allowSensitive === true;
		const digest = digestFields([
			"fs.edit",
			params.path,
			optNumField(params.startLine),
			optStrField(params.startHash),
			optNumField(params.endLine),
			optStrField(params.endHash),
			optStrField(params.oldText),
			params.newText,
			boolField(params.replaceAll ?? false),
			boolField(allowSensitive),
		]);
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "fs.edit",
			idempotencyKey: params.path,
			payloadDigest: digest,
		});
		const resp = await this.requestOnce({
			op: "fs_edit",
			project_id: params.projectId,
			epoch: params.epoch,
			ticket,
			path: params.path,
			...(params.startLine === undefined ? {} : { start_line: params.startLine }),
			...(params.startHash === undefined ? {} : { start_hash: params.startHash }),
			...(params.endLine === undefined ? {} : { end_line: params.endLine }),
			...(params.endHash === undefined ? {} : { end_hash: params.endHash }),
			...(params.oldText === undefined ? {} : { old_text: params.oldText }),
			new_text: params.newText,
			...(params.replaceAll === undefined ? {} : { replace_all: params.replaceAll }),
			allow_sensitive: allowSensitive,
		});
		if (resp.type === "error") {
			throw new Error(`execd fs.edit failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "fs_edit_ok") {
			throw new Error(`Unexpected fs.edit response: ${JSON.stringify(resp)}`);
		}
		return {
			path: resp.path,
			modeUsed: resp.mode_used,
			replacements: resp.replacements,
			bytesWritten: resp.bytes_written,
			diffPreview: resp.diff_preview,
		};
	}

	async fsList(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly path?: string;
		readonly maxDepth?: number;
		readonly includeHidden?: boolean;
		readonly limit?: number;
		readonly allowSensitive?: boolean;
		readonly hello: ExecHelloOk;
	}): Promise<{
		readonly path: string;
		readonly entries: readonly ExecFsListEntry[];
		readonly truncated: boolean;
	}> {
		const relKey = params.path ?? ".";
		const allowSensitive = params.allowSensitive === true;
		const digest = digestFields([
			"fs.list",
			relKey,
			optNumField(params.maxDepth),
			boolField(params.includeHidden ?? false),
			optNumField(params.limit),
			boolField(allowSensitive),
		]);
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "fs.list",
			idempotencyKey: relKey,
			payloadDigest: digest,
		});
		const resp = await this.requestOnce({
			op: "fs_list",
			project_id: params.projectId,
			epoch: params.epoch,
			ticket,
			...(params.path === undefined ? {} : { path: params.path }),
			...(params.maxDepth === undefined ? {} : { max_depth: params.maxDepth }),
			...(params.includeHidden === undefined ? {} : { include_hidden: params.includeHidden }),
			...(params.limit === undefined ? {} : { limit: params.limit }),
			allow_sensitive: allowSensitive,
		});
		if (resp.type === "error") {
			throw new Error(`execd fs.list failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "fs_list_ok") {
			throw new Error(`Unexpected fs.list response: ${JSON.stringify(resp)}`);
		}
		return {
			path: resp.path,
			entries: resp.entries,
			truncated: resp.truncated,
		};
	}

	async fsSearch(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly query: string;
		readonly path?: string;
		readonly caseSensitive?: boolean;
		readonly filePattern?: string;
		readonly limit?: number;
		readonly allowSensitive?: boolean;
		readonly hello: ExecHelloOk;
	}): Promise<{
		readonly query: string;
		readonly matches: readonly ExecFsSearchMatch[];
		readonly truncated: boolean;
	}> {
		const relKey = params.path ?? ".";
		const allowSensitive = params.allowSensitive === true;
		const digest = digestFields([
			"fs.search",
			relKey,
			params.query,
			boolField(params.caseSensitive ?? false),
			optStrField(params.filePattern),
			optNumField(params.limit),
			boolField(allowSensitive),
		]);
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "fs.search",
			idempotencyKey: relKey,
			payloadDigest: digest,
		});
		const resp = await this.requestOnce({
			op: "fs_search",
			project_id: params.projectId,
			epoch: params.epoch,
			ticket,
			query: params.query,
			...(params.path === undefined ? {} : { path: params.path }),
			...(params.caseSensitive === undefined ? {} : { case_sensitive: params.caseSensitive }),
			...(params.filePattern === undefined ? {} : { file_pattern: params.filePattern }),
			...(params.limit === undefined ? {} : { limit: params.limit }),
			allow_sensitive: allowSensitive,
		});
		if (resp.type === "error") {
			throw new Error(`execd fs.search failed (${resp.code}): ${resp.message}`);
		}
		if (resp.type !== "fs_search_ok") {
			throw new Error(`Unexpected fs.search response: ${JSON.stringify(resp)}`);
		}
		return {
			query: resp.query,
			matches: resp.matches,
			truncated: resp.truncated,
		};
	}

	getEndpoint(): string {
		return this.endpoint;
	}

	/**
	 * Streams stdout/stderr chunks starting at `cursor` until `job_done`.
	 * Aborting `signal` detaches the transport WITHOUT cancelling the remote job.
	 */
	async jobAttach(params: {
		readonly jobId: string;
		readonly epoch: number;
		readonly cursor: number;
		readonly signal?: AbortSignal;
		readonly onChunk?: (offset: number, data: string) => void | Promise<void>;
	}): Promise<ExecJobRecord> {
		return new Promise<ExecJobRecord>((resolve, reject) => {
			if (params.signal?.aborted) {
				reject(params.signal.reason ?? new Error("Aborted"));
				return;
			}
			const transport = openExecTransport(this.endpoint);
			let buffer = "";
			let settled = false;
			let chain = Promise.resolve();

			const cleanup = (): void => {
				params.signal?.removeEventListener("abort", onAbort);
				transport.destroy();
			};

			const finish = (err: Error | null, job?: ExecJobRecord): void => {
				if (settled) return;
				settled = true;
				cleanup();
				if (err) reject(err);
				else if (job) resolve(job);
			};

			const onAbort = (): void => {
				finish(new Error("Detached from execd attach stream"));
			};
			params.signal?.addEventListener("abort", onAbort, { once: true });

			transport.onData((chunk: Buffer) => {
				buffer += chunk.toString("utf8");
				let newlineIdx = buffer.indexOf("\n");
				while (newlineIdx !== -1) {
					const line = buffer.slice(0, newlineIdx).trim();
					buffer = buffer.slice(newlineIdx + 1);
					newlineIdx = buffer.indexOf("\n");
					if (!line) continue;
					let msg: ExecResponse;
					try {
						msg = JSON.parse(line) as ExecResponse;
					} catch (parseErr) {
						finish(new Error(`Invalid JSON from execd: ${String(parseErr)}`));
						return;
					}
					if (msg.type === "job_chunk") {
						const captured = msg;
						chain = chain.then(async () => {
							await params.onChunk?.(captured.offset, captured.data);
						});
					} else if (msg.type === "job_done") {
						const finalJob = msg.job;
						chain.then(
							() => finish(null, finalJob),
							(err: unknown) => finish(err instanceof Error ? err : new Error(String(err))),
						);
						return;
					} else if (msg.type === "error") {
						finish(new Error(`execd job_attach error (${msg.code}): ${msg.message}`));
						return;
					}
				}
			});

			transport.onError((err) => finish(err));
			transport.onClose(() => {
				if (!settled) {
					finish(new Error("execd transport closed before job_done"));
				}
			});

			transport.writeLine(
				JSON.stringify({
					op: "job_attach",
					job_id: params.jobId,
					epoch: params.epoch,
					cursor: params.cursor,
				}),
			);
		});
	}

	async openMcpStdioSession(params: {
		readonly projectId: string;
		readonly epoch: number;
		readonly serverId: string;
		readonly command: string;
		readonly args: readonly string[];
		readonly cwd?: string;
		readonly sandbox: SandboxTier;
		readonly envVars: Readonly<Record<string, string>>;
		readonly hello: ExecHelloOk;
		readonly onOutput: (data: string) => void;
		readonly onStderr?: (data: string) => void;
		readonly onError?: (err: Error) => void;
		readonly onClose?: (info?: { readonly exitCode: number | null; readonly signal: number | null }) => void;
	}): Promise<McpStdioSession> {
		const argsDigest = digestFields(params.args);
		const sortedEnvKeys = Object.keys(params.envVars).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
		const envDigest = digestFields(sortedEnvKeys.map((k) => `${k}=${params.envVars[k] ?? ""}`));
		const payloadDigest = digestFields([
			"mcp.stdio.start",
			params.serverId,
			params.command,
			argsDigest,
			optStrField(params.cwd),
			params.sandbox,
			envDigest,
		]);
		const ticket = this.signTicket({
			executorId: params.hello.executor_id,
			generation: params.hello.generation,
			workspaceRoot: params.hello.workspace_root,
			projectId: params.projectId,
			epoch: params.epoch,
			action: "mcp.stdio.start",
			idempotencyKey: params.serverId,
			payloadDigest,
		});

		return new Promise<McpStdioSession>((resolve, reject) => {
			const transport = openExecTransport(this.endpoint);
			let buffer = "";
			let started = false;
			let closed = false;
			let exitInfo: { readonly exitCode: number | null; readonly signal: number | null } | undefined;

			const emitClose = (): void => {
				if (closed) return;
				closed = true;
				params.onClose?.(exitInfo);
			};

			const closeSession = (): void => {
				if (closed) return;
				try {
					transport.writeLine(JSON.stringify({ op: "mcp_stdio_close" }));
				} catch {
					// Best-effort close frame before destroying socket.
				}
				transport.destroy();
				emitClose();
			};

			transport.onData((chunk: Buffer) => {
				buffer += chunk.toString("utf8");
				let newlineIdx = buffer.indexOf("\n");
				while (newlineIdx !== -1) {
					const line = buffer.slice(0, newlineIdx).trim();
					buffer = buffer.slice(newlineIdx + 1);
					newlineIdx = buffer.indexOf("\n");
					if (!line) continue;
					let msg: ExecResponse;
					try {
						msg = JSON.parse(line) as ExecResponse;
					} catch (parseErr) {
						const err = new Error(`Invalid JSON from execd mcp_stdio: ${String(parseErr)}`);
						if (!started) {
							started = true;
							transport.destroy();
							reject(err);
						} else {
							params.onError?.(err);
							closeSession();
						}
						return;
					}

					if (!started) {
						if (msg.type === "mcp_stdio_started") {
							started = true;
							resolve({
								pid: msg.pid,
								writeInput: (data: string) => {
									if (closed) throw new Error("MCP stdio session is closed");
									transport.writeLine(JSON.stringify({ op: "mcp_stdio_input", data }));
								},
								close: closeSession,
							});
							continue;
						}
						if (msg.type === "error") {
							started = true;
							transport.destroy();
							reject(new Error(`execd mcp_stdio_start failed (${msg.code}): ${msg.message}`));
							return;
						}
						started = true;
						transport.destroy();
						reject(new Error(`Unexpected execd mcp_stdio_start response: ${JSON.stringify(msg)}`));
						return;
					}

					if (msg.type === "mcp_stdio_output") {
						params.onOutput(msg.data);
					} else if (msg.type === "mcp_stdio_stderr") {
						params.onStderr?.(msg.data);
					} else if (msg.type === "mcp_stdio_exited") {
						exitInfo = { exitCode: msg.exit_code, signal: msg.signal };
						transport.destroy();
						emitClose();
						return;
					} else if (msg.type === "error") {
						params.onError?.(new Error(`execd mcp_stdio error (${msg.code}): ${msg.message}`));
						transport.destroy();
						emitClose();
						return;
					}
				}
			});

			transport.onError((err) => {
				if (!started) {
					started = true;
					transport.destroy();
					reject(err);
				} else {
					params.onError?.(err);
					emitClose();
				}
			});

			transport.onClose(() => {
				if (!started) {
					started = true;
					reject(new Error("execd transport closed before mcp_stdio_started"));
				} else {
					emitClose();
				}
			});

			const canonicalEnvVars: Record<string, string> = {};
			for (const k of sortedEnvKeys) {
				canonicalEnvVars[k] = params.envVars[k] ?? "";
			}
			transport.writeLine(
				JSON.stringify({
					op: "mcp_stdio_start",
					project_id: params.projectId,
					epoch: params.epoch,
					server_id: params.serverId,
					ticket,
					command: params.command,
					args: [...params.args],
					...(params.cwd === undefined ? {} : { cwd: params.cwd }),
					sandbox: params.sandbox,
					env_vars: canonicalEnvVars,
				}),
			);
		});
	}

	private requestOnce(payload: Record<string, unknown>): Promise<ExecResponse> {
		return new Promise<ExecResponse>((resolve, reject) => {
			const transport = openExecTransport(this.endpoint);
			let buffer = "";
			let settled = false;

			const finish = (err: Error | null, resp?: ExecResponse): void => {
				if (settled) return;
				settled = true;
				transport.destroy();
				if (err) reject(err);
				else if (resp) resolve(resp);
			};

			transport.onData((chunk: Buffer) => {
				buffer += chunk.toString("utf8");
				const idx = buffer.indexOf("\n");
				if (idx === -1) return;
				const line = buffer.slice(0, idx).trim();
				try {
					finish(null, JSON.parse(line) as ExecResponse);
				} catch (err) {
					finish(new Error(`Invalid JSON response from execd: ${String(err)}`));
				}
			});

			transport.onError((err) => finish(err));
			transport.onClose(() => {
				if (!settled) finish(new Error("execd transport closed without response"));
			});

			transport.writeLine(JSON.stringify(payload));
		});
	}
}
