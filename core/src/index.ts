import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { C1CoreDaemon } from "./server.js";

function parseArgs(argv: readonly string[]): {
	readonly socketPath: string;
	readonly dataDir: string;
	readonly ownerId: string;
	readonly projectId: string;
	readonly execdSocket: string;
	readonly execdSecret: string;
	readonly mode: "active" | "standby";
	readonly workerPath?: string;
} {
	const map = new Map<string, string>();
	for (let i = 0; i < argv.length; i += 2) {
		const key = argv[i];
		const value = argv[i + 1];
		if (!key?.startsWith("--") || value === undefined) {
			throw new Error(`Invalid CLI argument near ${key ?? "<end>"}`);
		}
		map.set(key.slice(2), value);
	}
	const req = (name: string): string => {
		const value = map.get(name);
		if (!value) throw new Error(`Missing required flag --${name}`);
		return value;
	};
	const modeRaw = map.get("mode") ?? "active";
	if (modeRaw !== "active" && modeRaw !== "standby") {
		throw new Error(`Invalid --mode ${modeRaw}; expected active or standby`);
	}
	const workerPath = map.get("worker");
	return {
		socketPath: req("socket"),
		dataDir: req("data-dir"),
		ownerId: req("owner-id"),
		projectId: req("project-id"),
		execdSocket: req("execd-socket"),
		execdSecret: req("execd-secret"),
		mode: modeRaw,
		...(workerPath === undefined ? {} : { workerPath }),
	};
}

async function main(): Promise<void> {
	const args = parseArgs(process.argv.slice(2));
	const workerUrl = args.workerPath ? pathToFileURL(resolve(args.workerPath)) : undefined;
	const daemon = new C1CoreDaemon({
		socketPath: args.socketPath,
		dataDir: args.dataDir,
		ownerId: args.ownerId,
		projectId: args.projectId,
		execdSocket: args.execdSocket,
		execdSecret: args.execdSecret,
		mode: args.mode,
		...(workerUrl === undefined ? {} : { workerUrl }),
	});
	await daemon.start();

	process.stdout.write(
		`${JSON.stringify({
			ready: true,
			ownerId: args.ownerId,
			projectId: args.projectId,
			socket: args.socketPath,
			mode: args.mode,
			pid: process.pid,
		})}\n`,
	);

	const onSignal = (): void => {
		void daemon.stop().finally(() => process.exit(0));
	};
	process.on("SIGINT", onSignal);
	process.on("SIGTERM", onSignal);
}

main().catch((err) => {
	process.stderr.write(`c1-cored fatal: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
	process.exit(1);
});
