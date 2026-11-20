import { homedir } from "node:os";
import { join } from "node:path";

export interface C1Paths {
	readonly configDir: string;
	readonly dataDir: string;
	readonly runDir: string;
	readonly profileDbPath: string;
}

/**
 * Resolves OS-native C1 directories (never ~/.c1):
 * - macOS: ~/Library/Application Support/c1/{config,data,run}
 * - Linux/other: ${XDG_CONFIG_HOME:-~/.config}/c1, ${XDG_DATA_HOME:-~/.local/share}/c1, ${XDG_RUNTIME_DIR:-/tmp}/c1
 */
export function resolveC1Paths(
	env: NodeJS.ProcessEnv = process.env,
	platform: NodeJS.Platform = process.platform,
): C1Paths {
	const home = homedir();
	let defaultConfig: string;
	let defaultData: string;
	let defaultRun: string;

	if (platform === "darwin") {
		const base = join(home, "Library", "Application Support", "c1");
		defaultConfig = join(base, "config");
		defaultData = join(base, "data");
		defaultRun = join(base, "run");
	} else {
		defaultConfig = join(env.XDG_CONFIG_HOME || join(home, ".config"), "c1");
		defaultData = join(env.XDG_DATA_HOME || join(home, ".local", "share"), "c1");
		defaultRun = join(env.XDG_RUNTIME_DIR || "/tmp", "c1");
	}

	const configDir = env.C1_CONFIG_DIR || defaultConfig;
	const dataDir = env.C1_DATA_DIR || defaultData;
	const runDir = env.C1_RUN_DIR || defaultRun;

	return {
		configDir,
		dataDir,
		runDir,
		profileDbPath: join(configDir, "profile.sqlite"),
	};
}
