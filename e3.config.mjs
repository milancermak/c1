import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = dirname(fileURLToPath(import.meta.url));
const DEV_INSTANCE = join(REPO_ROOT, "scripts", "c1-dev-instance.mjs");

function safeInstanceId(runId) {
	const cleaned = String(runId ?? "e3")
		.toLowerCase()
		.replace(/[^a-z0-9._-]+/g, "-")
		.replace(/^-+/, "")
		.slice(0, 24);
	return `e3-${cleaned || "run"}`.slice(0, 32);
}

export default {
	appDir: "./client",
	hosts: ["web"],
	planner: { model: "gemini:gemini-4-neon" },
	explorer: { model: "gemini:gemini-4-hydrogen" },
	outDir: "./scratch/e3-runs",
	budgets: {
		maxCharters: 4,
		maxActionsPerCharter: 25,
		charterTimeoutMs: 180_000,
	},
	appContext:
		"C1 is an Exact-based AI OS client with a project sidebar, chat transcript, composer, 12 semantic light/dark themes, Settings & Website Vault (Saved Website Logins + TOTP 2FA + provider auth-posture badges), Project OS (Modules, MCP OAuth 2.1 Detect Auth / Grant Scope step-up / auth-posture badges, Egress allowlists, Memory), split/mobile Browser Pane with live JPEG viewport & 1-tap Step-In handoff, approvals, and detached executor jobs. Verify layout/contrast in light & dark, persistence across reload, and honest error/recovery UX.",
	hostOptions: {
		web: {
			size: "1280x840",
		},
		macos: {
			size: "1280x840",
		},
		linux: {
			ssh: "briq",
			remoteRuntime: "bun",
			remoteExactDir: process.env.BRIQ_EXACT_DIR ?? "~/projects/exact",
			remoteAppDir: process.env.BRIQ_C1_APP_DIR ?? "~/projects/c1/client",
			size: "1280x840",
		},
	},
	async setup({ host, runId }) {
		if (host !== "macos") return null;
		const coredBin = existsSync(resolve(REPO_ROOT, "target/release/c1-cored"))
			? resolve(REPO_ROOT, "target/release/c1-cored")
			: resolve(REPO_ROOT, "target/debug/c1-cored");
		if (!existsSync(coredBin)) return null;

		const id = safeInstanceId(runId);
		const raw = execFileSync(process.execPath, [DEV_INSTANCE, "start", id, "--faux", "--no-ui"], {
			cwd: REPO_ROOT,
			encoding: "utf8",
			timeout: 20_000,
		});
		const meta = JSON.parse(raw);
		return {
			id,
			meta,
			env: {
				C1_CORE_SOCKET: meta.coreSock,
				C1_RUN_DIR: dirname(meta.coreSock),
				C1_DATA_DIR: resolve(REPO_ROOT, "scratch/dev-instances", id, "data"),
				C1_CONFIG_DIR: resolve(REPO_ROOT, "scratch/dev-instances", id, "config"),
				C1_OWNER_ID: meta.ownerId,
				C1_KEYCHAIN_SERVICE: meta.keychainService,
				C1_NO_AUTOSTART: "1",
			},
		};
	},
	async teardown(state) {
		if (!state?.id) return;
		execFileSync(process.execPath, [DEV_INSTANCE, "clean", state.id], {
			cwd: REPO_ROOT,
			stdio: "ignore",
			timeout: 15_000,
		});
	},
	faults: {
		async killCore({ setupState }) {
			const pid = setupState?.meta?.corePid;
			if (!pid) return { skipped: "no local c1-cored PID in this session" };
			process.kill(pid, "SIGKILL");
			return { killed: "c1-cored", pid };
		},
		async killExecd({ setupState }) {
			const pid = setupState?.meta?.execdPid;
			if (!pid) return { skipped: "no local c1-execd PID in this session" };
			process.kill(pid, "SIGKILL");
			return { killed: "c1-execd", pid };
		},
	},
};
