import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { resolveC1Paths } from "./paths.js";
import { C1CoreDaemon } from "./server.js";

function parseArgs(argv: readonly string[]): {
	readonly socketPath: string;
	readonly configDir: string;
	readonly dataDir: string;
	readonly ownerId: string;
	readonly projectId: string;
	readonly projectName?: string;
	readonly workspacePath?: string;
	readonly execdSocket: string;
	readonly execdSecret: string;
	readonly mode: "active" | "standby";
	readonly modelMode: "live" | "faux";
	readonly keychainBin?: string;
	readonly keychainService?: string;
	readonly allowInsecureTextualKeyring?: boolean;
	readonly workerPath?: string;
} {
	const paths = resolveC1Paths();
	const map = new Map<string, string>();
	let faux = false;
	let allowInsecureTextualKeyring = false;

	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (arg === "--faux") {
			faux = true;
			continue;
		}
		if (arg === "--allow-insecure-textual-keyring") {
			allowInsecureTextualKeyring = true;
			continue;
		}
		const value = argv[i + 1];
		if (!arg?.startsWith("--") || value === undefined) {
			throw new Error(`Invalid CLI argument near ${arg ?? "<end>"}`);
		}
		map.set(arg.slice(2), value);
		i++;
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

	const dataDir = map.get("data-dir") ?? paths.dataDir;
	const configDir = map.get("config-dir") ?? join(dataDir, "config");
	const socketPath = map.get("socket") ?? join(paths.runDir, "c1-cored.sock");
	const ownerId = map.get("owner-id") ?? "local-core";
	const projectId = map.get("project-id") ?? "default";
	const projectName = map.get("project-name");
	const workspacePath = map.get("workspace");
	const workerPath = map.get("worker");
	const keychainBin = map.get("keychain-bin");
	const keychainService = map.get("keychain-service");

	const execdSecret = map.get("execd-secret") ?? process.env.C1_EXECD_SECRET;
	if (!execdSecret) {
		throw new Error("Missing required --execd-secret or C1_EXECD_SECRET");
	}

	return {
		socketPath,
		configDir,
		dataDir,
		ownerId,
		projectId,
		...(projectName === undefined ? {} : { projectName }),
		...(workspacePath === undefined ? {} : { workspacePath }),
		execdSocket: req("execd-socket"),
		execdSecret,
		mode: modeRaw,
		modelMode: faux ? "faux" : "live",
		...(keychainBin === undefined ? {} : { keychainBin }),
		...(keychainService === undefined ? {} : { keychainService }),
		...(allowInsecureTextualKeyring ? { allowInsecureTextualKeyring } : {}),
		...(workerPath === undefined ? {} : { workerPath }),
	};
}

async function main(): Promise<void> {
	const args = parseArgs(process.argv.slice(2));
	const workerUrl = args.workerPath ? pathToFileURL(resolve(args.workerPath)) : undefined;
	const daemon = new C1CoreDaemon({
		socketPath: args.socketPath,
		configDir: args.configDir,
		dataDir: args.dataDir,
		ownerId: args.ownerId,
		projectId: args.projectId,
		...(args.projectName === undefined ? {} : { projectName: args.projectName }),
		...(args.workspacePath === undefined ? {} : { workspacePath: args.workspacePath }),
		execdSocket: args.execdSocket,
		execdSecret: args.execdSecret,
		mode: args.mode,
		modelMode: args.modelMode,
		...(args.keychainBin === undefined ? {} : { keychainBin: args.keychainBin }),
		...(args.keychainService === undefined ? {} : { keychainService: args.keychainService }),
		...(args.allowInsecureTextualKeyring ? { allowInsecureTextualKeyring: true } : {}),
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
			modelMode: args.modelMode,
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
