use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use c1_proto::exec::SandboxTier;
use tokio::process::Command;

use crate::security::is_sensitive_segment;

/// Always stripped across ALL tiers (including `unsandboxed`).
pub const ALWAYS_SCRUBBED_ENV_VARS: &[&str] = &["C1_EXECD_SECRET", "C1_WEB_PAIR_TOKEN"];

/// Additionally stripped on all sandboxed tiers (`sandbox != SandboxTier::Unsandboxed`).
pub const SANDBOX_SCRUBBED_ENV_VARS: &[&str] = &[
    "SSH_AUTH_SOCK",
    "DBUS_SESSION_BUS_ADDRESS",
    "GPG_AGENT_INFO",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "NPM_TOKEN",
];

const C1_DIR_ENV_VARS: &[&str] = &[
    "C1_CONFIG_DIR",
    "C1_DATA_DIR",
    "C1_RUNTIME_DIR",
    "C1_RUN_DIR",
    "C1_CACHE_DIR",
];

const SEATBELT_BIN: &str = "/usr/bin/sandbox-exec";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SandboxBackend {
    Seatbelt,
    Bwrap,
    None,
}

impl SandboxBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Seatbelt => "seatbelt",
            Self::Bwrap => "bwrap",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxContext {
    pub workspace_root: PathBuf,
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
}

pub struct PreparedJobCommand {
    pub command: Command,
    pub job_tmp_dir: Option<PathBuf>,
}

pub fn detect_sandbox_backend() -> SandboxBackend {
    #[cfg(target_os = "macos")]
    {
        if Path::new(SEATBELT_BIN).is_file() {
            SandboxBackend::Seatbelt
        } else {
            SandboxBackend::None
        }
    }
    #[cfg(target_os = "linux")]
    {
        if find_bwrap_binary().is_some() {
            SandboxBackend::Bwrap
        } else {
            SandboxBackend::None
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        SandboxBackend::None
    }
}

pub fn find_bwrap_binary() -> Option<PathBuf> {
    for candidate in ["/usr/bin/bwrap", "/bin/bwrap"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("bwrap");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn job_tmp_root_dir() -> PathBuf {
    std::env::temp_dir().join(format!("c1-jobtmp-{}", current_uid()))
}

fn is_same_or_ancestor(candidate: &Path, target: &Path) -> bool {
    target == candidate || target.starts_with(candidate)
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && !parent.as_os_str().is_empty()
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    path.to_path_buf()
}

fn parse_dbus_unix_socket_path(addr: &str) -> Option<PathBuf> {
    let rest = addr.trim().strip_prefix("unix:")?;
    for part in rest.split(',') {
        if let Some(raw_path) = part.strip_prefix("path=") {
            let trimmed = raw_path.trim();
            if trimmed.starts_with('/') {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    None
}

fn collect_home_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(raw_home) = std::env::var("HOME") {
        let trimmed = raw_home.trim();
        if !trimmed.is_empty() {
            let raw_path = PathBuf::from(trimmed);
            let canon = canonical_or_raw(&raw_path);
            roots.push(canon.clone());
            if raw_path != canon {
                roots.push(raw_path);
            }
        }
    }
    roots
}

fn collect_denied_subpaths(ctx: &SandboxContext, macos_layout: bool) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut subpaths: Vec<PathBuf> = Vec::new();
    let mut literals: Vec<PathBuf> = Vec::new();
    let mut seen_sub = HashSet::new();
    let mut seen_lit = HashSet::new();

    let mut push_sub = |p: PathBuf| {
        if !is_same_or_ancestor(&p, &ctx.workspace_root) && seen_sub.insert(p.clone()) {
            subpaths.push(p);
        }
    };
    let mut push_lit = |p: PathBuf| {
        if seen_lit.insert(p.clone()) {
            literals.push(p);
        }
    };

    for home in collect_home_roots() {
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/c1",
            ".local/share/c1",
        ] {
            push_sub(home.join(rel));
        }
        if macos_layout {
            push_sub(home.join("Library/Keychains"));
            push_sub(home.join("Library/Application Support/c1"));
        } else {
            push_sub(home.join(".local/share/keyrings"));
        }
    }

    for var in C1_DIR_ENV_VARS {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                let canon = canonical_or_raw(&p);
                push_sub(canon.clone());
                if p != canon {
                    push_sub(p);
                }
            }
        }
    }

    // Protect c1-execd state directory without breaking tests that nest workspace inside state_dir.
    let canon_state = canonical_or_raw(&ctx.state_dir);
    if !is_same_or_ancestor(&canon_state, &ctx.workspace_root)
        && !is_same_or_ancestor(&ctx.state_dir, &ctx.workspace_root)
    {
        push_sub(canon_state.clone());
        if canon_state != ctx.state_dir {
            push_sub(ctx.state_dir.clone());
        }
    } else {
        push_sub(canon_state.join("logs"));
        push_lit(canon_state.join("jobs.json"));
        push_lit(canon_state.join("jobs.json.tmp"));
    }

    let uid = current_uid();
    if macos_layout {
        push_sub(PathBuf::from(format!("/private/tmp/c1-ssh-{uid}")));
        push_sub(PathBuf::from(format!("/tmp/c1-ssh-{uid}")));
    } else {
        push_sub(PathBuf::from(format!("/tmp/c1-ssh-{uid}")));
        push_lit(PathBuf::from(format!("/run/user/{uid}/bus")));
        push_sub(PathBuf::from(format!("/run/user/{uid}/keyring")));
    }
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let xdg_path = canonical_or_raw(Path::new(trimmed));
            push_sub(xdg_path.join("c1-ssh"));
            if !macos_layout {
                push_lit(xdg_path.join("bus"));
                push_sub(xdg_path.join("keyring"));
            }
        }
    }
    if let Ok(ssh_sock) = std::env::var("SSH_AUTH_SOCK") {
        let trimmed = ssh_sock.trim();
        if trimmed.starts_with('/') {
            let p = PathBuf::from(trimmed);
            let canon = canonical_or_raw(&p);
            if !is_same_or_ancestor(&canon, &ctx.workspace_root) {
                push_lit(canon.clone());
                if canon != p {
                    push_lit(p);
                }
            }
        }
    }
    if !macos_layout
        && let Ok(dbus_addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        && let Some(dbus_sock) = parse_dbus_unix_socket_path(&dbus_addr)
    {
        let canon = canonical_or_raw(&dbus_sock);
        push_lit(canon.clone());
        if canon != dbus_sock {
            push_lit(dbus_sock);
        }
    }

    let job_tmp_root = job_tmp_root_dir();
    let canon_job_tmp_root = canonical_or_raw(&job_tmp_root);
    push_sub(canon_job_tmp_root.clone());
    if canon_job_tmp_root != job_tmp_root {
        push_sub(job_tmp_root);
    }

    let canon_sock = canonical_or_raw(&ctx.socket_path);
    push_lit(canon_sock.clone());
    if canon_sock != ctx.socket_path {
        push_lit(ctx.socket_path.clone());
    }
    (subpaths, literals)
}

fn validate_sbpl_path(path: &Path) -> Result<String, String> {
    let s = path.to_string_lossy();
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err("path contains disallowed control characters for sandbox profile".to_owned());
    }
    Ok(s.into_owned())
}

fn escape_sbpl_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

fn escape_posix_ere_for_sbpl(input: &str) -> String {
    let mut out = String::with_capacity(input.len().saturating_mul(2));
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

/// Builds a macOS Seatbelt (SBPL) profile enforcing least-privilege filesystem,
/// Mach IPC, network, and workspace secret isolation.
pub fn build_seatbelt_profile(
    ctx: &SandboxContext,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    job_tmp_dir: Option<&Path>,
) -> Result<String, String> {
    let ws_raw = validate_sbpl_path(&ctx.workspace_root)?;
    let ws_trimmed = ws_raw.trim_end_matches('/');
    let ws_lit = escape_sbpl_string(ws_trimmed);
    let ws_re = escape_posix_ere_for_sbpl(ws_trimmed);

    let mut lines: Vec<String> = vec![
        "(version 1)".to_owned(),
        "(deny default)".to_owned(),
        "(allow process-exec)".to_owned(),
        "(allow process-fork)".to_owned(),
        "(allow signal (target same-sandbox))".to_owned(),
        "(allow sysctl-read)".to_owned(),
        // Minimal Mach allowlist — never wildcard `(allow mach-lookup)` so
        // Keychain (`c1-keychain`), pasteboard (`pbpaste`), and `launchctl` remain blocked.
        "(allow mach-lookup".to_owned(),
        "  (global-name \"com.apple.system.opendirectoryd.libinfo\")".to_owned(),
        "  (global-name \"com.apple.system.logger\")".to_owned(),
        "  (global-name \"com.apple.bsd.dirhelper\")".to_owned(),
        "  (global-name \"com.apple.cfprefsd.daemon\")".to_owned(),
        "  (global-name \"com.apple.cfprefsd.agent\"))".to_owned(),
    ];

    if sandbox == SandboxTier::WorkspaceWriteNet {
        lines.push("(allow mach-lookup".to_owned());
        lines.push("  (global-name \"com.apple.SystemConfiguration.configd\")".to_owned());
        lines.push("  (global-name \"com.apple.SystemConfiguration.DNSConfiguration\")".to_owned());
        lines.push("  (global-name \"com.apple.TrustEvaluationAgent\")".to_owned());
        lines.push("  (global-name \"com.apple.trustd.agent\"))".to_owned());
        lines.push("(allow system-socket)".to_owned());
        lines.push("(allow network-outbound (remote ip))".to_owned());
        lines.push("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))".to_owned());
    }

    lines.push("(allow file-read*)".to_owned());
    lines.push("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\"))".to_owned());

    if matches!(
        sandbox,
        SandboxTier::WorkspaceWrite | SandboxTier::WorkspaceWriteNet
    ) {
        lines.push(format!("(allow file-write* (subpath \"{ws_lit}\"))"));
        // Protect `.git/hooks/*`, `.git/config*`, submodule/worktree hooks & config (case-insensitive for APFS),
        // and block creating, renaming, removing, or overwriting any `.git` entry (closes `mv .git` and fake
        // worktree `gitdir:` pointer bypasses while preserving normal `git add`/`git commit` inside `.git/`).
        lines.push(format!(
            "(deny file-write* (subpath \"{ws_lit}/.git/hooks\") (literal \"{ws_lit}/.git/config\") (literal \"{ws_lit}/.git/config.worktree\"))"
        ));
        lines.push(format!(
            "(deny file-write* (regex #\"^{ws_re}/(.*/)?\\.[gG][iI][tT]/([hH][oO][oO][kK][sS]|[mM][oO][dD][uU][lL][eE][sS]/(.*/)?[hH][oO][oO][kK][sS]|[wW][oO][rR][kK][tT][rR][eE][eE][sS]/[^/]+/[hH][oO][oO][kK][sS])(/.*)?$\"))"
        ));
        lines.push(format!(
            "(deny file-write* (regex #\"^{ws_re}/(.*/)?\\.[gG][iI][tT]/([cC][oO][nN][fF][iI][gG]|[mM][oO][dD][uU][lL][eE][sS]/(.*/)?[cC][oO][nN][fF][iI][gG]|[wW][oO][rR][kK][tT][rR][eE][eE][sS]/[^/]+/[cC][oO][nN][fF][iI][gG])(\\.[wW][oO][rR][kK][tT][rR][eE][eE])?$\"))"
        ));
        lines.push(format!(
            "(deny file-write* (literal \"{ws_lit}/.git\"))"
        ));
        lines.push(format!(
            "(deny file-write* (regex #\"^{ws_re}/(.*/)?\\.[gG][iI][tT]$\"))"
        ));
    }

    // Deny reads AND writes to sensitive host, C1, and peer-job TMPDIR paths (last-match-wins in Seatbelt).
    let (denied_subpaths, denied_literals) = collect_denied_subpaths(ctx, true);
    for sub in denied_subpaths {
        let s = escape_sbpl_string(validate_sbpl_path(&sub)?.trim_end_matches('/'));
        lines.push(format!("(deny file-read* file-write* (subpath \"{s}\"))"));
    }
    for lit in denied_literals {
        let s = escape_sbpl_string(&validate_sbpl_path(&lit)?);
        lines.push(format!("(deny file-read* file-write* (literal \"{s}\"))"));
    }

    // Re-allow ONLY this job/session's isolated TMPDIR after denying the shared per-UID jobtmp parent.
    // Shell jobs pass `None` on `ReadOnly`; stdio MCP sessions pass `Some(session_tmp)` so package
    // caches (`NPM_CONFIG_CACHE`, `UV_CACHE_DIR`, `XDG_CACHE_HOME`) work while keeping workspace read-only.
    if let Some(tmp) = job_tmp_dir {
        let tmp_str = escape_sbpl_string(validate_sbpl_path(tmp)?.trim_end_matches('/'));
        lines.push(format!(
            "(allow file-read* file-write* (subpath \"{tmp_str}\"))"
        ));
    }

    if !allow_sensitive {
        // POSIX ERE character classes only (Apple Seatbelt rejects PCRE `(?i)`).
        let secret_regexes = [
            // .env, .env.*, .envrc, *.env (keeps `.environment` readable)
            format!(
                "^{ws_re}/(.*/)?([^/]*\\.[eE][nN][vV]|\\.[eE][nN][vV]\\.[^/]*|\\.[eE][nN][vV][rR][cC])(/.*)?$"
            ),
            // *.pem, *.key, *.p12, *.pfx (including bare `.pem` / `.key`)
            format!(
                "^{ws_re}/(.*/)?[^/]*\\.([pP][eE][mM]|[kK][eE][yY]|[pP]12|[pP][fF][xX])(/.*)?$"
            ),
            // .npmrc, .netrc, .pypirc
            format!(
                "^{ws_re}/(.*/)?\\.([nN][pP][mM][rR][cC]|[nN][eE][tT][rR][cC]|[pP][yY][pP][iI][rR][cC])(/.*)?$"
            ),
            // .ssh, .secrets, id_rsa*, id_ed25519*
            format!(
                "^{ws_re}/(.*/)?(\\.[sS][sS][hH]|\\.[sS][eE][cC][rR][eE][tT][sS]|[iI][dD]_[rR][sS][aA][^/]*|[iI][dD]_[eE][dD]25519[^/]*)(/.*)?$"
            ),
            // extensionless credentials / secrets (file or directory)
            format!(
                "^{ws_re}/(.*/)?([cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]|[sS][eE][cC][rR][eE][tT][sS])(/.*)?$"
            ),
            // *credentials*.{json,yaml,yml,toml,ini,conf,txt,xml,properties} & *secret*.{...}
            format!(
                "^{ws_re}/(.*/)?[^/]*([cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]|[sS][eE][cC][rR][eE][tT])[^/]*\\.([jJ][sS][oO][nN]|[yY][aA][mM][lL]|[yY][mM][lL]|[tT][oO][mM][lL]|[iI][nN][iI]|[cC][oO][nN][fF]|[tT][xX][tT]|[xX][mM][lL]|[pP][rR][oO][pP][eE][rR][tT][iI][eE][sS])(/.*)?$"
            ),
        ];
        lines.push("(deny file-read* file-write*".to_owned());
        for rx in &secret_regexes {
            lines.push(format!("  (regex #\"{rx}\")"));
        }
        lines.push(")".to_owned());
    }

    Ok(lines.join("\n"))
}

fn push_git_dir_readonly_targets(git_dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 3 || out.len() >= 128 {
        return;
    }
    for rel in ["hooks", "config", "config.worktree"] {
        if out.len() >= 128 {
            return;
        }
        let target = git_dir.join(rel);
        if let Ok(meta) = std::fs::symlink_metadata(&target)
            && !meta.file_type().is_symlink()
        {
            out.push(target);
        }
    }
    for container_name in ["modules", "worktrees"] {
        let container = git_dir.join(container_name);
        let Ok(entries) = std::fs::read_dir(&container) else {
            continue;
        };
        let mut subdirs: Vec<(String, PathBuf)> = entries
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        subdirs.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, sub) in subdirs {
            if out.len() >= 128 {
                return;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&sub)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                push_git_dir_readonly_targets(&sub, depth + 1, out);
            }
        }
    }
}

fn collect_workspace_git_readonly_paths(workspace_root: &Path, max_depth: usize) -> Vec<PathBuf> {
    fn walk(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
        if depth > max_depth || out.len() >= 128 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for item in entries.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            children.push((name, item.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in children {
            if out.len() >= 128 {
                break;
            }
            if matches!(name.as_str(), "node_modules" | "target") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if name.eq_ignore_ascii_case(".git") {
                if meta.is_dir() {
                    push_git_dir_readonly_targets(&path, 0, out);
                } else if meta.is_file() {
                    // Git worktree `.git` pointer file.
                    out.push(path);
                }
                continue;
            }
            if meta.is_dir() {
                walk(&path, depth + 1, max_depth, out);
            }
        }
    }

    let mut out = Vec::new();
    walk(workspace_root, 0, max_depth, &mut out);
    out
}

fn collect_workspace_secret_entries(workspace_root: &Path, max_depth: usize) -> Vec<(PathBuf, bool)> {
    fn walk(
        workspace_root: &Path,
        dir: &Path,
        depth: usize,
        max_depth: usize,
        out: &mut Vec<(PathBuf, bool)>,
    ) {
        if depth > max_depth || out.len() >= 512 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for item in entries.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            children.push((name, item.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in children {
            if out.len() >= 512 {
                break;
            }
            if matches!(name.as_str(), ".git" | "node_modules" | "target") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if is_sensitive_segment(&name)
                    && let Ok(canon) = std::fs::canonicalize(&path)
                    && canon.starts_with(workspace_root)
                {
                    out.push((path, canon.is_dir()));
                }
                continue;
            }
            let is_dir = meta.is_dir();
            if is_sensitive_segment(&name) {
                out.push((path, is_dir));
                continue;
            }
            if is_dir {
                walk(workspace_root, &path, depth + 1, max_depth, out);
            }
        }
    }

    let mut out = Vec::new();
    walk(workspace_root, workspace_root, 0, max_depth, &mut out);
    out
}

fn push_bwrap_mask(args: &mut Vec<String>, seen_masks: &mut HashSet<PathBuf>, path: &Path) {
    let Ok(sym_meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    // Resolve symlinks to their real target type so a symlink-to-directory gets `--tmpfs`
    // (avoiding `bwrap` bind-mount failure on `/dev/null` -> directory) and skip dangling symlinks.
    let is_dir = if sym_meta.file_type().is_symlink() {
        let Ok(target_meta) = std::fs::metadata(path) else {
            return;
        };
        target_meta.is_dir()
    } else {
        sym_meta.is_dir()
    };
    let canon = canonical_or_raw(path);
    if !seen_masks.insert(canon.clone()) {
        return;
    }
    let s = canon.to_string_lossy().into_owned();
    if is_dir {
        args.extend(["--tmpfs".to_owned(), s]);
    } else {
        args.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), s]);
    }
}

const DISALLOWED_INJECTED_ENV_VARS: &[&str] = &[
    "C1_EXECD_SECRET",
    "C1_WEB_PAIR_TOKEN",
    "TMPDIR",
    "BASH_ENV",
    "ENV",
    "IFS",
    "ZDOTDIR",
];

fn is_valid_env_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 128 {
        return false;
    }
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn validate_injected_env_vars(env_vars: &BTreeMap<String, String>) -> Result<(), String> {
    for (k, v) in env_vars {
        if !is_valid_env_key(k) {
            return Err(format!("invalid env var name '{k}'"));
        }
        let is_loader_var = (k.len() >= 3 && k[..3].eq_ignore_ascii_case("LD_"))
            || (k.len() >= 5 && k[..5].eq_ignore_ascii_case("DYLD_"));
        if is_loader_var
            || DISALLOWED_INJECTED_ENV_VARS
                .iter()
                .any(|blocked| k.eq_ignore_ascii_case(blocked))
        {
            return Err(format!("refusing disallowed injected env var '{k}'"));
        }
        if v.contains('\0') {
            return Err(format!("env var '{k}' contains NUL byte"));
        }
    }
    Ok(())
}

fn build_bwrap_prefix(
    ctx: &SandboxContext,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    cwd: &Path,
    job_tmp_dir: Option<&Path>,
    allowed_env_keys: &HashSet<&str>,
) -> Vec<String> {
    let ws_str = ctx.workspace_root.to_string_lossy().into_owned();
    let cwd_str = cwd.to_string_lossy().into_owned();
    let mut args: Vec<String> = vec![
        "--ro-bind".to_owned(),
        "/".to_owned(),
        "/".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
    ];

    if sandbox != SandboxTier::WorkspaceWriteNet {
        args.push("--unshare-net".to_owned());
    }

    if matches!(
        sandbox,
        SandboxTier::WorkspaceWrite | SandboxTier::WorkspaceWriteNet
    ) {
        args.extend(["--bind".to_owned(), ws_str.clone(), ws_str]);
        for git_ro in collect_workspace_git_readonly_paths(&ctx.workspace_root, 4) {
            let p = git_ro.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_owned(), p.clone(), p]);
        }
    }

    // Always strip C1 daemon secrets; strip ambient sandbox-scrubbed keys EXCEPT keys explicitly
    // authorized in `allowed_env_keys` (which are injected via inherited `cmd.env()`, NEVER `--setenv`).
    for var in ALWAYS_SCRUBBED_ENV_VARS {
        args.extend(["--unsetenv".to_owned(), (*var).to_owned()]);
    }
    for var in SANDBOX_SCRUBBED_ENV_VARS {
        if !allowed_env_keys.contains(var) {
            args.extend(["--unsetenv".to_owned(), (*var).to_owned()]);
        }
    }

    let (denied_subpaths, denied_literals) = collect_denied_subpaths(ctx, false);
    let mut seen_masks = HashSet::new();
    for sub in denied_subpaths {
        push_bwrap_mask(&mut args, &mut seen_masks, &sub);
    }
    for lit in denied_literals {
        push_bwrap_mask(&mut args, &mut seen_masks, &lit);
    }

    // Bind ONLY this job/session's isolated TMPDIR AFTER masking the per-UID jobtmp parent with `--tmpfs`.
    if let Some(tmp) = job_tmp_dir {
        let tmp_str = tmp.to_string_lossy().into_owned();
        args.extend([
            "--bind".to_owned(),
            tmp_str.clone(),
            tmp_str.clone(),
            "--setenv".to_owned(),
            "TMPDIR".to_owned(),
            tmp_str,
        ]);
    } else {
        args.extend(["--unsetenv".to_owned(), "TMPDIR".to_owned()]);
    }

    if !allow_sensitive {
        for (secret_path, is_dir) in collect_workspace_secret_entries(&ctx.workspace_root, 6) {
            let s = secret_path.to_string_lossy().into_owned();
            if is_dir {
                args.extend(["--tmpfs".to_owned(), s]);
            } else {
                args.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), s]);
            }
        }
    }

    args.extend(["--chdir".to_owned(), cwd_str, "--".to_owned()]);
    args
}

/// Builds Linux `bwrap` (bubblewrap) arguments enforcing mount, network, and secret isolation.
/// Omits `--new-session` so `.process_group(0)` PGID cancellation works cleanly.
pub fn build_bwrap_args(
    ctx: &SandboxContext,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    cwd: &Path,
    job_tmp_dir: Option<&Path>,
    command: &str,
) -> Vec<String> {
    let empty_keys = HashSet::new();
    let mut args = build_bwrap_prefix(ctx, sandbox, allow_sensitive, cwd, job_tmp_dir, &empty_keys);
    args.extend(["/bin/sh".to_owned(), "-c".to_owned(), command.to_owned()]);
    args
}

/// Builds Linux `bwrap` arguments for direct-argv execution (no `/bin/sh -c`).
/// Never passes secret values on CLI argv (`--setenv`); callers inject secrets exclusively via inherited `cmd.env()`.
pub fn build_bwrap_argv_args(
    ctx: &SandboxContext,
    sandbox: SandboxTier,
    cwd: &Path,
    session_tmp_dir: &Path,
    program: &str,
    program_args: &[String],
    allowed_env_keys: &HashSet<&str>,
) -> Vec<String> {
    let mut args = build_bwrap_prefix(
        ctx,
        sandbox,
        false,
        cwd,
        Some(session_tmp_dir),
        allowed_env_keys,
    );
    args.push(program.to_owned());
    args.extend(program_args.iter().cloned());
    args
}

fn ensure_job_tmp_root() -> Result<PathBuf, String> {
    let root = job_tmp_root_dir();
    let uid = current_uid();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false).mode(0o700);
    match builder.create(&root) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(format!("failed to create job tmp parent dir: {err}"));
        }
    }
    let meta = std::fs::symlink_metadata(&root)
        .map_err(|err| format!("failed to stat job tmp parent dir: {err}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("refusing non-directory or symlink job tmp parent dir".to_owned());
    }
    if meta.uid() != uid {
        return Err("refusing job tmp parent dir not owned by current user".to_owned());
    }
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("failed to chmod job tmp parent dir: {err}"))?;
    std::fs::canonicalize(&root)
        .map_err(|err| format!("failed to canonicalize job tmp parent dir: {err}"))
}

fn create_isolated_job_tmp(job_id: &str) -> Result<PathBuf, String> {
    let root = ensure_job_tmp_root()?;
    let dir = root.join(job_id);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false).mode(0o700);
    builder
        .create(&dir)
        .map_err(|err| format!("failed to create isolated job tmp dir: {err}"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("failed to chmod isolated job tmp dir: {err}"))?;
    std::fs::canonicalize(&dir)
        .map_err(|err| format!("failed to canonicalize isolated job tmp dir: {err}"))
}

fn apply_env_scrubbing(cmd: &mut Command, sandbox: SandboxTier, job_tmp_dir: Option<&Path>) {
    for var in ALWAYS_SCRUBBED_ENV_VARS {
        cmd.env_remove(var);
    }
    if sandbox != SandboxTier::Unsandboxed {
        for var in SANDBOX_SCRUBBED_ENV_VARS {
            cmd.env_remove(var);
        }
        match job_tmp_dir {
            Some(tmp) => {
                cmd.env("TMPDIR", tmp);
            }
            None => {
                cmd.env_remove("TMPDIR");
            }
        }
    }
}

pub fn prepare_job_command(
    ctx: &SandboxContext,
    job_id: &str,
    command: &str,
    cwd: &Path,
    sandbox: SandboxTier,
    allow_sensitive: bool,
) -> Result<PreparedJobCommand, (String, String)> {
    prepare_job_command_with_backend(
        ctx,
        detect_sandbox_backend(),
        job_id,
        command,
        cwd,
        sandbox,
        allow_sensitive,
    )
}

pub fn prepare_job_command_with_backend(
    ctx: &SandboxContext,
    backend: SandboxBackend,
    job_id: &str,
    command: &str,
    cwd: &Path,
    sandbox: SandboxTier,
    allow_sensitive: bool,
) -> Result<PreparedJobCommand, (String, String)> {
    if sandbox == SandboxTier::Unsandboxed {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(command)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false)
            .process_group(0);
        apply_env_scrubbing(&mut cmd, sandbox, None);
        return Ok(PreparedJobCommand {
            command: cmd,
            job_tmp_dir: None,
        });
    }

    if backend == SandboxBackend::None {
        return Err((
            "sandbox_unavailable".to_owned(),
            format!(
                "Refusing sandboxed tier '{}' because no OS sandbox backend (Seatbelt/bwrap) is available on this host",
                sandbox.as_str()
            ),
        ));
    }

    let job_tmp_dir = if matches!(
        sandbox,
        SandboxTier::WorkspaceWrite | SandboxTier::WorkspaceWriteNet
    ) {
        Some(
            create_isolated_job_tmp(job_id)
                .map_err(|msg| ("start_failed".to_owned(), msg))?,
        )
    } else {
        None
    };

    let build_result: Result<Command, (String, String)> = match backend {
        SandboxBackend::Seatbelt => {
            let profile = build_seatbelt_profile(
                ctx,
                sandbox,
                allow_sensitive,
                job_tmp_dir.as_deref(),
            )
            .map_err(|msg| ("sandbox_unavailable".to_owned(), msg))?;
            let mut cmd = Command::new(SEATBELT_BIN);
            cmd.arg("-p")
                .arg(profile)
                .arg("/bin/sh")
                .arg("-c")
                .arg(command)
                .current_dir(cwd)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(false)
                .process_group(0);
            apply_env_scrubbing(&mut cmd, sandbox, job_tmp_dir.as_deref());
            Ok(cmd)
        }
        SandboxBackend::Bwrap => {
            let Some(bwrap_bin) = find_bwrap_binary() else {
                return Err((
                    "sandbox_unavailable".to_owned(),
                    "bwrap binary not found on host".to_owned(),
                ));
            };
            let args = build_bwrap_args(
                ctx,
                sandbox,
                allow_sensitive,
                cwd,
                job_tmp_dir.as_deref(),
                command,
            );
            let mut cmd = Command::new(bwrap_bin);
            cmd.args(args)
                .current_dir(cwd)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(false)
                .process_group(0);
            apply_env_scrubbing(&mut cmd, sandbox, job_tmp_dir.as_deref());
            Ok(cmd)
        }
        SandboxBackend::None => Err((
            "sandbox_unavailable".to_owned(),
            "no OS sandbox backend available".to_owned(),
        )),
    };

    match build_result {
        Ok(cmd) => Ok(PreparedJobCommand {
            command: cmd,
            job_tmp_dir,
        }),
        Err(err) => {
            if let Some(dir) = job_tmp_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
            Err(err)
        }
    }
}

/// Prepares a fail-closed, OS-sandboxed direct-argv child process (no `/bin/sh -c`) for `stdio` MCP servers.
/// Always uses `.stdin(Stdio::piped())`, `.process_group(0)`, isolated `0700` `TMPDIR` (with `NPM_CONFIG_CACHE`,
/// `UV_CACHE_DIR`, `XDG_CACHE_HOME`), `c1_sys` rlimits, and in-memory inherited `cmd.env()` secret injection.
pub fn prepare_argv_command(
    ctx: &SandboxContext,
    session_id: &str,
    program: &str,
    program_args: &[String],
    cwd: &Path,
    sandbox: SandboxTier,
    env_vars: &BTreeMap<String, String>,
) -> Result<PreparedJobCommand, (String, String)> {
    prepare_argv_command_with_backend(
        ctx,
        detect_sandbox_backend(),
        session_id,
        program,
        program_args,
        cwd,
        sandbox,
        env_vars,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_argv_command_with_backend(
    ctx: &SandboxContext,
    backend: SandboxBackend,
    session_id: &str,
    program: &str,
    program_args: &[String],
    cwd: &Path,
    sandbox: SandboxTier,
    env_vars: &BTreeMap<String, String>,
) -> Result<PreparedJobCommand, (String, String)> {
    if sandbox == SandboxTier::Unsandboxed {
        return Err((
            "unsandboxed_forbidden".to_owned(),
            "Refusing unsandboxed stdio MCP server; OS sandbox tier (read_only, workspace_write, or workspace_write_net) is required".to_owned(),
        ));
    }
    if backend == SandboxBackend::None {
        return Err((
            "sandbox_unavailable".to_owned(),
            format!(
                "Refusing sandboxed stdio MCP tier '{}' because no OS sandbox backend (Seatbelt/bwrap) is available on this host",
                sandbox.as_str()
            ),
        ));
    }
    let trimmed_program = program.trim();
    if trimmed_program.is_empty()
        || trimmed_program.contains('\0')
        || trimmed_program.contains('\n')
        || trimmed_program.contains('\r')
    {
        return Err((
            "invalid_argument".to_owned(),
            "stdio MCP command must be a non-empty executable without control characters".to_owned(),
        ));
    }
    if program_args.iter().any(|a| a.contains('\0')) {
        return Err((
            "invalid_argument".to_owned(),
            "stdio MCP arguments must not contain NUL bytes".to_owned(),
        ));
    }
    validate_injected_env_vars(env_vars).map_err(|msg| ("invalid_argument".to_owned(), msg))?;

    let session_tmp_dir = create_isolated_job_tmp(session_id)
        .map_err(|msg| ("start_failed".to_owned(), msg))?;
    let npm_cache = session_tmp_dir.join("npm-cache");
    let uv_cache = session_tmp_dir.join("uv-cache");
    let xdg_cache = session_tmp_dir.join("xdg-cache");
    for cache_dir in [&npm_cache, &uv_cache, &xdg_cache] {
        if let Err(err) = std::fs::create_dir_all(cache_dir) {
            let _ = std::fs::remove_dir_all(&session_tmp_dir);
            return Err((
                "start_failed".to_owned(),
                format!("failed to create session cache dir: {err}"),
            ));
        }
    }

    let allowed_env_keys: HashSet<&str> = env_vars.keys().map(String::as_str).collect();
    let build_result: Result<Command, (String, String)> = match backend {
        SandboxBackend::Seatbelt => {
            let profile = build_seatbelt_profile(ctx, sandbox, false, Some(&session_tmp_dir))
                .map_err(|msg| ("sandbox_unavailable".to_owned(), msg))?;
            let mut cmd = Command::new(SEATBELT_BIN);
            cmd.arg("-p")
                .arg(profile)
                .arg("--")
                .arg(trimmed_program)
                .args(program_args)
                .current_dir(cwd)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .process_group(0);
            Ok(cmd)
        }
        SandboxBackend::Bwrap => {
            let Some(bwrap_bin) = find_bwrap_binary() else {
                let _ = std::fs::remove_dir_all(&session_tmp_dir);
                return Err((
                    "sandbox_unavailable".to_owned(),
                    "bwrap binary not found on host".to_owned(),
                ));
            };
            let args = build_bwrap_argv_args(
                ctx,
                sandbox,
                cwd,
                &session_tmp_dir,
                trimmed_program,
                program_args,
                &allowed_env_keys,
            );
            let mut cmd = Command::new(bwrap_bin);
            cmd.args(args)
                .current_dir(cwd)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .process_group(0);
            Ok(cmd)
        }
        SandboxBackend::None => Err((
            "sandbox_unavailable".to_owned(),
            "no OS sandbox backend available".to_owned(),
        )),
    };

    match build_result {
        Ok(mut cmd) => {
            apply_env_scrubbing(&mut cmd, sandbox, Some(&session_tmp_dir));
            cmd.env("NPM_CONFIG_CACHE", &npm_cache)
                .env("UV_CACHE_DIR", &uv_cache)
                .env("XDG_CACHE_HOME", &xdg_cache);
            for (k, v) in env_vars {
                cmd.env(k, v);
            }
            let rlimits = match c1_sys::resolve_default_job_rlimits() {
                Ok(limits) => limits,
                Err(msg) => {
                    let _ = std::fs::remove_dir_all(&session_tmp_dir);
                    return Err(("start_failed".to_owned(), msg));
                }
            };
            c1_sys::apply_pre_exec_rlimits(cmd.as_std_mut(), rlimits);
            Ok(PreparedJobCommand {
                command: cmd,
                job_tmp_dir: Some(session_tmp_dir),
            })
        }
        Err(err) => {
            let _ = std::fs::remove_dir_all(&session_tmp_dir);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn fail_closed_when_sandbox_backend_unavailable() {
        let base = std::env::temp_dir().join(format!("c1-sb-unavail-{}", Uuid::new_v4()));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let ctx = SandboxContext {
            workspace_root: std::fs::canonicalize(&ws).unwrap(),
            state_dir: std::fs::canonicalize(&state).unwrap(),
            socket_path: state.join("execd.sock"),
        };

        let err = prepare_job_command_with_backend(
            &ctx,
            SandboxBackend::None,
            "j1",
            "echo hi",
            &ctx.workspace_root,
            SandboxTier::WorkspaceWrite,
            false,
        )
        .err()
        .expect("sandboxed job must fail closed when backend is None");
        assert_eq!(err.0, "sandbox_unavailable");

        let ok = prepare_job_command_with_backend(
            &ctx,
            SandboxBackend::None,
            "j2",
            "echo hi",
            &ctx.workspace_root,
            SandboxTier::Unsandboxed,
            false,
        );
        assert!(ok.is_ok(), "unsandboxed tier works even without OS sandbox");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn bwrap_args_enforce_isolation_and_preserve_pgid() {
        let base = std::env::temp_dir().join(format!("c1-bwrap-args-{}", Uuid::new_v4()));
        let ws = base.join("ws");
        let state_real = base.join("state-real");
        let state_link = base.join("state-link");
        let job_tmp_root = ensure_job_tmp_root().unwrap();
        let job_tmp = job_tmp_root.join(format!("bwrap-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(ws.join(".git/modules/submod/hooks")).unwrap();
        std::fs::create_dir_all(ws.join("sub/.git/hooks")).unwrap();
        std::fs::create_dir_all(ws.join("wt")).unwrap();
        std::fs::create_dir_all(&state_real).unwrap();
        std::os::unix::fs::symlink(&state_real, &state_link).unwrap();
        std::fs::create_dir_all(&job_tmp).unwrap();
        std::fs::write(ws.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(ws.join(".git/config.worktree"), "[core]\n").unwrap();
        std::fs::write(ws.join(".git/modules/submod/config"), "[core]\n").unwrap();
        std::fs::write(ws.join("sub/.git/config"), "[core]\n").unwrap();
        std::fs::write(ws.join("wt/.git"), "gitdir: ../.git/worktrees/wt\n").unwrap();
        std::fs::write(ws.join(".env.local"), "SECRET=1\n").unwrap();
        std::fs::write(ws.join("credentials.ts"), "export const ok = 1;\n").unwrap();
        let sock = state_real.join("execd.sock");
        std::fs::write(&sock, "").unwrap();

        let ctx = SandboxContext {
            workspace_root: std::fs::canonicalize(&ws).unwrap(),
            // Deliberately pass symlink-to-directory state_dir to verify push_bwrap_mask emits `--tmpfs`,
            // NOT `--ro-bind /dev/null <dir>` which crashes `bwrap`.
            state_dir: state_link,
            socket_path: std::fs::canonicalize(&sock).unwrap(),
        };

        let ww_args = build_bwrap_args(
            &ctx,
            SandboxTier::WorkspaceWrite,
            false,
            &ctx.workspace_root,
            Some(&job_tmp),
            "echo hi",
        );
        assert!(!ww_args.iter().any(|a| a == "--new-session"));
        assert!(ww_args.iter().any(|a| a == "--unshare-net"));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/ws/.git/hooks")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/ws/.git/config")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/ws/.git/config.worktree")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/ws/.git/modules/submod/hooks")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/ws/.git/modules/submod/config")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/sub/.git/hooks")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/sub/.git/config")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/wt/.git")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with(".env.local")));
        assert!(!ww_args.iter().any(|a| a.ends_with("credentials.ts")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with("execd.sock")));
        let canon_state = std::fs::canonicalize(&state_real).unwrap();
        assert!(ww_args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == canon_state.to_string_lossy()));
        assert!(!ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == canon_state.to_string_lossy()));

        // Verify per-UID jobtmp parent is masked with `--tmpfs` BEFORE binding this job's isolated TMPDIR.
        let tmp_root_idx = ww_args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == job_tmp_root.to_string_lossy())
            .expect("jobtmp root must be masked with --tmpfs");
        let job_tmp_idx = ww_args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == job_tmp.to_string_lossy())
            .expect("isolated job_tmp_dir must be bound");
        assert!(
            tmp_root_idx < job_tmp_idx,
            "jobtmp root --tmpfs ({tmp_root_idx}) must precede job --bind ({job_tmp_idx})"
        );

        // Verify dangling symlinks are skipped safely rather than producing broken bwrap mounts.
        let dangling = base.join("dangling-link");
        std::os::unix::fs::symlink(base.join("does-not-exist"), &dangling).unwrap();
        let mut test_args = Vec::new();
        let mut seen = HashSet::new();
        push_bwrap_mask(&mut test_args, &mut seen, &dangling);
        assert!(test_args.is_empty(), "dangling symlink must be skipped safely");

        assert_eq!(
            parse_dbus_unix_socket_path("unix:path=/run/user/1000/bus,guid=abcd"),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(parse_dbus_unix_socket_path("unix:abstract=/tmp/dbus-123"), None);

        let net_args = build_bwrap_args(
            &ctx,
            SandboxTier::WorkspaceWriteNet,
            true,
            &ctx.workspace_root,
            Some(&job_tmp),
            "echo net",
        );
        assert!(!net_args.iter().any(|a| a == "--unshare-net"));
        assert!(!net_args.iter().any(|a| a.ends_with(".env.local")));

        let ro_args = build_bwrap_args(
            &ctx,
            SandboxTier::ReadOnly,
            false,
            &ctx.workspace_root,
            None,
            "echo ro",
        );
        assert!(ro_args.iter().any(|a| a == "--unshare-net"));
        assert!(!ro_args.iter().any(|a| a == "--bind"));

        let _ = std::fs::remove_dir_all(&job_tmp);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_enforces_tiers_secrets_git_ipc_and_env_scrubbing() {
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let base = std::env::temp_dir().join(format!("c1-sb-{short_id}"));
        // Include regex metacharacters in workspace directory name to prove escaping works end-to-end.
        let ws = base.join("ws+1[2].dir");
        let state = base.join("state");
        let outside = base.join("outside.txt");
        std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(ws.join(".git/modules/m1/hooks")).unwrap();
        std::fs::create_dir_all(ws.join("subwt")).unwrap();
        std::fs::create_dir_all(ws.join("core/src")).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(&outside, "outside-secret\n").unwrap();
        std::fs::write(state.join("jobs.json"), "[]").unwrap();
        std::fs::write(ws.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(ws.join(".git/config.worktree"), "[core]\n").unwrap();
        std::fs::write(ws.join("subwt/.git"), "gitdir: ../.git/worktrees/subwt\n").unwrap();
        std::fs::write(ws.join(".env.local"), "TOP_SECRET=xyz\n").unwrap();
        std::fs::write(ws.join(".pem"), "BARE_PEM_SECRET\n").unwrap();
        std::fs::write(ws.join("config.credentials.json"), "{\"k\":\"v\"}\n").unwrap();
        std::fs::write(ws.join("core/src/credentials.ts"), "export const ok = true;\n").unwrap();
        // Create a peer job's isolated TMPDIR to verify cross-job TMPDIR isolation!
        let peer_tmp = create_isolated_job_tmp(&format!("peer-{short_id}")).unwrap();
        let peer_secret = peer_tmp.join("peer-secret.txt");
        std::fs::write(&peer_secret, "PEER_JOB_TMP_SECRET\n").unwrap();
        let sock = state.join("execd.sock");
        let unix_listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let unix_srv = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if let Ok((mut stream, _)) = unix_listener.accept().await {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nLEAK")
                    .await;
            }
        });

        let ctx = SandboxContext {
            workspace_root: std::fs::canonicalize(&ws).unwrap(),
            state_dir: std::fs::canonicalize(&state).unwrap(),
            socket_path: std::fs::canonicalize(&sock).unwrap(),
        };

        // 1. ReadOnly blocks writes inside workspace and /tmp, blocks reading peer job TMPDIR, allows /dev/null.
        let mut prep_ro = prepare_job_command(
            &ctx,
            &format!("ro-{short_id}"),
            &format!(
                "echo x > /dev/null && (echo bad > ro.txt 2>/dev/null && echo LEAK_WS || echo BLOCKED_WS); \
                 (cat '{}' 2>/dev/null && echo LEAK_PEERTMP || echo OK_BLOCK_RO_PEERTMP)",
                peer_secret.display(),
            ),
            &ctx.workspace_root,
            SandboxTier::ReadOnly,
            false,
        )
        .unwrap();
        let out_ro = prep_ro.command.output().await.unwrap();
        let stdout_ro = String::from_utf8_lossy(&out_ro.stdout);
        assert!(stdout_ro.contains("BLOCKED_WS"), "got: {stdout_ro}");
        assert!(stdout_ro.contains("OK_BLOCK_RO_PEERTMP"), "got: {stdout_ro}");
        assert!(!ctx.workspace_root.join("ro.txt").exists());

        // 2. WorkspaceWrite allows workspace + own $TMPDIR writes, blocks outside writes (including via symlink),
        //    blocks .git/hooks, .git/config*, submodule hooks, `mv .git`, fake worktree `.git` creation,
        //    blocks peer job TMPDIR, state_dir + socket + secrets (including bare `.pem` and hardlink/symlink),
        //    allows core/src/credentials.ts, blocks pbpaste/launchctl.
        let script = format!(
            "echo ok > allowed.txt && echo tmpok > \"$TMPDIR/t.txt\" && cat \"$TMPDIR/t.txt\"; \
             (echo bad > '{}' 2>/dev/null && echo LEAK_OUT || echo OK_BLOCK_OUT); \
             (ln -s '{}' out_escape_link 2>/dev/null && echo bad > out_escape_link 2>/dev/null && echo LEAK_OUTLINK || echo OK_BLOCK_OUTLINK); \
             (echo bad > .git/hooks/pre-commit 2>/dev/null && echo LEAK_HOOK || echo OK_BLOCK_HOOK); \
             (echo bad > .git/modules/m1/hooks/pre-commit 2>/dev/null && echo LEAK_SUBHOOK || echo OK_BLOCK_SUBHOOK); \
             (echo bad > .git/config 2>/dev/null && echo LEAK_GITCFG || echo OK_BLOCK_GITCFG); \
             (echo bad > .git/config.worktree 2>/dev/null && echo LEAK_GITWTCFG || echo OK_BLOCK_GITWTCFG); \
             (mv .git .git_moved 2>/dev/null && echo LEAK_MVGIT || echo OK_BLOCK_MVGIT); \
             (echo 'gitdir: evil' > subwt/.git 2>/dev/null && echo LEAK_WTGIT || echo OK_BLOCK_WTGIT); \
             (mkdir fakewt && echo 'gitdir: ../evil' > fakewt/.git 2>/dev/null && echo LEAK_NEWGIT || echo OK_BLOCK_NEWGIT); \
             (cat '{}' 2>/dev/null && echo LEAK_PEERTMP || echo OK_BLOCK_PEERTMP); \
             (cat '{}/jobs.json' 2>/dev/null && echo LEAK_STATE || echo OK_BLOCK_STATE); \
             (cat '{}' 2>/dev/null && echo LEAK_SOCK || echo OK_BLOCK_SOCK); \
             (cat .env.local 2>/dev/null && echo LEAK_ENV || echo OK_BLOCK_ENV); \
             (cat .pem 2>/dev/null && echo LEAK_DOTPEM || echo OK_BLOCK_DOTPEM); \
             (ln .env.local env_hardlink 2>/dev/null && echo LEAK_HLINK || echo OK_BLOCK_HLINK); \
             (ln -s .env.local env_symlink 2>/dev/null && cat env_symlink 2>/dev/null && echo LEAK_SLINK || echo OK_BLOCK_SLINK); \
             (cat config.credentials.json 2>/dev/null && echo LEAK_CREDJSON || echo OK_BLOCK_CREDJSON); \
             cat core/src/credentials.ts; \
             (pbpaste >/dev/null 2>&1 && echo LEAK_PB || echo OK_BLOCK_PB); \
             (launchctl list >/dev/null 2>&1 && echo LEAK_LC || echo OK_BLOCK_LC)",
            outside.display(),
            outside.display(),
            peer_secret.display(),
            ctx.state_dir.display(),
            ctx.socket_path.display(),
        );
        let mut prep_ww = prepare_job_command(
            &ctx,
            &format!("ww-{short_id}"),
            &script,
            &ctx.workspace_root,
            SandboxTier::WorkspaceWrite,
            false,
        )
        .unwrap();
        let tmp_dir = prep_ww.job_tmp_dir.clone().expect("workspace_write creates isolated job_tmp");
        assert!(tmp_dir.exists());
        let out_ww = prep_ww.command.output().await.unwrap();
        let stdout = String::from_utf8_lossy(&out_ww.stdout);
        assert!(stdout.contains("tmpok"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_OUT"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_OUTLINK"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_HOOK"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_SUBHOOK"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_GITCFG"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_GITWTCFG"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_MVGIT"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_WTGIT"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_NEWGIT"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_PEERTMP"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_STATE"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_SOCK"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_ENV"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_DOTPEM"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_HLINK"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_SLINK"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_CREDJSON"), "got: {stdout}");
        assert!(stdout.contains("export const ok = true;"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_PB"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_LC"), "got: {stdout}");
        assert!(ctx.workspace_root.join("allowed.txt").exists());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside-secret\n");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let _ = std::fs::remove_dir_all(&peer_tmp);

        // 3. WorkspaceWrite with allow_sensitive=true can read .env.local while STILL blocking state_dir.
        let mut prep_sens = prepare_job_command(
            &ctx,
            &format!("ww-sens-{short_id}"),
            &format!(
                "cat .env.local; (cat '{}/jobs.json' 2>/dev/null && echo LEAK_STATE || echo OK_BLOCK_STATE)",
                ctx.state_dir.display()
            ),
            &ctx.workspace_root,
            SandboxTier::WorkspaceWrite,
            true,
        )
        .unwrap();
        let tmp_sens = prep_sens.job_tmp_dir.clone();
        let out_sens = prep_sens.command.output().await.unwrap();
        let stdout_sens = String::from_utf8_lossy(&out_sens.stdout);
        assert!(stdout_sens.contains("TOP_SECRET=xyz"), "got: {stdout_sens}");
        assert!(stdout_sens.contains("OK_BLOCK_STATE"), "got: {stdout_sens}");
        if let Some(d) = tmp_sens {
            let _ = std::fs::remove_dir_all(d);
        }

        // 4. WorkspaceWriteNet allows outbound loopback TCP while keeping Unix domain sockets blocked.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG")
                    .await;
            }
        });
        let net_script = format!(
            "/usr/bin/curl -sS --max-time 3 http://127.0.0.1:{port}; echo; \
             /usr/bin/curl -sS --max-time 2 --unix-socket '{}' http://localhost/ 2>/dev/null && echo LEAK_UNIX || echo OK_BLOCK_UNIX",
            ctx.socket_path.display()
        );
        let mut prep_net = prepare_job_command(
            &ctx,
            &format!("ww-net-{short_id}"),
            &net_script,
            &ctx.workspace_root,
            SandboxTier::WorkspaceWriteNet,
            false,
        )
        .unwrap();
        let tmp_net = prep_net.job_tmp_dir.clone();
        let out_net = prep_net.command.output().await.unwrap();
        let _ = srv.await;
        let stdout_net = String::from_utf8_lossy(&out_net.stdout);
        assert!(stdout_net.contains("PONG"), "expected PONG, got: {stdout_net}");
        assert!(stdout_net.contains("OK_BLOCK_UNIX"), "got: {stdout_net}");
        if let Some(d) = tmp_net {
            let _ = std::fs::remove_dir_all(d);
        }
        unix_srv.abort();

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn env_scrubbing_strips_c1_secrets_always_and_cloud_keys_in_sandbox() {
        let mut sandboxed = Command::new("/bin/sh");
        sandboxed
            .arg("-c")
            .arg("printf '%s|%s|%s|%s|%s' \"$C1_EXECD_SECRET\" \"$C1_WEB_PAIR_TOKEN\" \"$OPENAI_API_KEY\" \"$AWS_SECRET_ACCESS_KEY\" \"$SSH_AUTH_SOCK\"")
            .env("C1_EXECD_SECRET", "exec-secret")
            .env("C1_WEB_PAIR_TOKEN", "pair-secret")
            .env("OPENAI_API_KEY", "sk-test")
            .env("AWS_SECRET_ACCESS_KEY", "aws-test")
            .env("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock");
        apply_env_scrubbing(&mut sandboxed, SandboxTier::WorkspaceWrite, None);
        let out_sb = sandboxed.output().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out_sb.stdout), "||||");

        let mut unsandboxed = Command::new("/bin/sh");
        unsandboxed
            .arg("-c")
            .arg("printf '%s|%s|%s' \"$C1_EXECD_SECRET\" \"$C1_WEB_PAIR_TOKEN\" \"$OPENAI_API_KEY\"")
            .env("C1_EXECD_SECRET", "exec-secret")
            .env("C1_WEB_PAIR_TOKEN", "pair-secret")
            .env("OPENAI_API_KEY", "sk-test");
        apply_env_scrubbing(&mut unsandboxed, SandboxTier::Unsandboxed, None);
        let out_un = unsandboxed.output().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out_un.stdout), "||sk-test");
    }

    #[test]
    fn prepare_argv_rejects_unsandboxed_disallowed_env_and_never_leaks_secrets_in_bwrap_argv() {
        let base = std::env::temp_dir().join(format!("c1-argv-sb-{}", Uuid::new_v4()));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let ctx = SandboxContext {
            workspace_root: std::fs::canonicalize(&ws).unwrap(),
            state_dir: std::fs::canonicalize(&state).unwrap(),
            socket_path: state.join("execd.sock"),
        };

        let mut env_vars = BTreeMap::new();
        env_vars.insert("GITHUB_TOKEN".to_owned(), "ghp_super_secret_token_999".to_owned());
        env_vars.insert("CUSTOM_MCP_KEY".to_owned(), "custom-secret-value-123".to_owned());

        // 1. Unsandboxed is strictly forbidden for stdio MCP.
        let err_unsb = prepare_argv_command_with_backend(
            &ctx,
            SandboxBackend::Seatbelt,
            "mcp-test-1",
            "/usr/bin/env",
            &[],
            &ctx.workspace_root,
            SandboxTier::Unsandboxed,
            &env_vars,
        )
        .err()
        .expect("unsandboxed stdio MCP must be rejected");
        assert_eq!(err_unsb.0, "unsandboxed_forbidden");

        // 2. SandboxBackend::None fails closed.
        let err_none = prepare_argv_command_with_backend(
            &ctx,
            SandboxBackend::None,
            "mcp-test-2",
            "/usr/bin/env",
            &[],
            &ctx.workspace_root,
            SandboxTier::ReadOnly,
            &env_vars,
        )
        .err()
        .expect("missing sandbox backend must fail closed");
        assert_eq!(err_none.0, "sandbox_unavailable");

        // 3. Disallowed env vars (C1_EXECD_SECRET, LD_*, DYLD_*, TMPDIR, BASH_ENV) are rejected.
        for bad_key in [
            "C1_EXECD_SECRET",
            "LD_PRELOAD",
            "LD_AUDIT",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FORCE_FLAT_NAMESPACE",
            "TMPDIR",
            "BASH_ENV",
        ] {
            let mut bad_env = BTreeMap::new();
            bad_env.insert(bad_key.to_owned(), "evil".to_owned());
            let err = validate_injected_env_vars(&bad_env)
                .expect_err("disallowed env var must be rejected");
            assert!(err.contains("disallowed"), "got: {err}");
        }

        // 4. bwrap argv NEVER uses /bin/sh -c, NEVER passes secret values via --setenv,
        //    omits --unsetenv ONLY for explicitly authorized keys (GITHUB_TOKEN),
        //    and STILL unsets non-authorized ambient secrets (OPENAI_API_KEY, C1_EXECD_SECRET).
        let session_tmp = create_isolated_job_tmp(&format!("bwrap-mcp-{}", Uuid::new_v4())).unwrap();
        let allowed_keys: HashSet<&str> = env_vars.keys().map(String::as_str).collect();
        let bwrap_args = build_bwrap_argv_args(
            &ctx,
            SandboxTier::ReadOnly,
            &ctx.workspace_root,
            &session_tmp,
            "node",
            &["server.mjs".to_owned()],
            &allowed_keys,
        );
        assert!(!bwrap_args.iter().any(|a| a == "/bin/sh"), "must never invoke /bin/sh");
        assert!(
            !bwrap_args.iter().any(|a| a.contains("ghp_super_secret_token_999") || a.contains("custom-secret-value-123")),
            "secret values must NEVER appear in bwrap CLI argv: {bwrap_args:?}"
        );
        assert!(
            !bwrap_args.windows(2).any(|w| w[0] == "--unsetenv" && w[1] == "GITHUB_TOKEN"),
            "explicitly authorized GITHUB_TOKEN must NOT be unset by bwrap"
        );
        assert!(
            bwrap_args.windows(2).any(|w| w[0] == "--unsetenv" && w[1] == "OPENAI_API_KEY"),
            "non-authorized ambient OPENAI_API_KEY must still be unset by bwrap"
        );
        assert!(
            bwrap_args.windows(2).any(|w| w[0] == "--unsetenv" && w[1] == "C1_EXECD_SECRET"),
            "C1_EXECD_SECRET must ALWAYS be unset by bwrap"
        );
        assert!(
            bwrap_args.windows(3).any(|w| w[0] == "--bind" && w[1] == session_tmp.to_string_lossy()),
            "ReadOnly stdio MCP must still bind its own isolated session TMPDIR"
        );
        assert_eq!(bwrap_args.last().map(String::as_str), Some("server.mjs"));

        let _ = std::fs::remove_dir_all(&session_tmp);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_argv_mcp_sandbox_injects_secret_env_and_isolates_workspace() {
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let base = std::env::temp_dir().join(format!("c1-mcp-sb-{short_id}"));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(ws.join(".env.local"), "WS_SECRET=blocked\n").unwrap();
        let ctx = SandboxContext {
            workspace_root: std::fs::canonicalize(&ws).unwrap(),
            state_dir: std::fs::canonicalize(&state).unwrap(),
            socket_path: state.join("execd.sock"),
        };

        let mut env_vars = BTreeMap::new();
        env_vars.insert("GITHUB_TOKEN".to_owned(), "ghp_injected_mcp_secret".to_owned());
        env_vars.insert("MCP_API_TOKEN".to_owned(), "tok_mcp_12345".to_owned());

        let mut prep = prepare_argv_command(
            &ctx,
            &format!("mcp-{short_id}"),
            "/usr/bin/env",
            &[],
            &ctx.workspace_root,
            SandboxTier::ReadOnly,
            &env_vars,
        )
        .unwrap();
        let tmp_dir = prep.job_tmp_dir.clone().expect("session tmp created");
        let out = prep.command.output().await.unwrap();
        assert!(out.status.success(), "env failed: {:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("GITHUB_TOKEN=ghp_injected_mcp_secret"), "got: {stdout}");
        assert!(stdout.contains("MCP_API_TOKEN=tok_mcp_12345"), "got: {stdout}");
        assert!(!stdout.contains("C1_EXECD_SECRET="), "got: {stdout}");
        assert!(
            stdout.contains(&format!("NPM_CONFIG_CACHE={}/npm-cache", tmp_dir.display())),
            "got: {stdout}"
        );
        assert!(
            stdout.contains(&format!("UV_CACHE_DIR={}/uv-cache", tmp_dir.display())),
            "got: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
        let _ = std::fs::remove_dir_all(&base);
    }
}
