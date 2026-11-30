use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use c1_proto::exec::{
    CapabilityDenied, CapabilityKind, ExecResponse, SandboxCapabilities, SandboxTier,
};
use tokio::process::Command;

use crate::proxy::{
    EgressProxyHandle, EgressProxyStartParams, ProxyNetworkOverrides, ViolationReporter,
    should_start_egress_proxy_for_backend, start_egress_proxy, validate_bound_secrets,
};
use crate::security::is_sensitive_segment;

/// Always stripped across ALL tiers (including `unsandboxed`) and unconditionally rejected in `env_allowlist` / `env_vars`.
pub const ALWAYS_SCRUBBED_ENV_VARS: &[&str] = &[
    "C1_EXECD_SECRET",
    "C1_EXECD_SEED",
    "C1_CORE_KEY",
    "C1_CORE_SEED",
    "C1_WEB_PAIR_TOKEN",
];

/// Defense-in-depth `--unsetenv` list for `bwrap` alongside `cmd.env_clear()`.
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

/// Safe non-secret host environment baseline allowed into sandboxed child processes after `cmd.env_clear()`.
pub const BASELINE_SAFE_ENV_VARS: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "COLORTERM",
    "USER",
    "LOGNAME",
];

/// Read-only developer toolchain caches under `<real_home>` mounted when present on the host.
pub const TOOLCHAIN_RO_HOME_SUBDIRS: &[&str] = &[
    ".cargo",
    ".rustup",
    ".cache/uv",
    ".nvm",
    ".bun",
];

const C1_DIR_ENV_VARS: &[&str] = &[
    "C1_CONFIG_DIR",
    "C1_DATA_DIR",
    "C1_RUNTIME_DIR",
    "C1_RUN_DIR",
    "C1_CACHE_DIR",
    "C1_KEYCHAIN_DIR",
];

const DISALLOWED_INJECTED_ENV_VARS: &[&str] = &[
    "C1_EXECD_SECRET",
    "C1_EXECD_SEED",
    "C1_CORE_KEY",
    "C1_CORE_SEED",
    "C1_WEB_PAIR_TOKEN",
    "C1_KEYCHAIN_DIR",
    "C1_ALLOW_HEADLESS_SEALED_VAULT",
    "TMPDIR",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "IFS",
    "ZDOTDIR",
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
    pub home_override: Option<PathBuf>,
    pub proxy_overrides: Option<Arc<ProxyNetworkOverrides>>,
    pub browser_manager: Option<c1_browser::BrowserManager>,
    lazy_browser_manager: Arc<std::sync::OnceLock<c1_browser::BrowserManager>>,
}

impl SandboxContext {
    pub fn new(workspace_root: PathBuf, state_dir: PathBuf, socket_path: PathBuf) -> Self {
        Self {
            workspace_root,
            state_dir,
            socket_path,
            home_override: None,
            proxy_overrides: None,
            browser_manager: None,
            lazy_browser_manager: Arc::new(std::sync::OnceLock::new()),
        }
    }

    pub fn resolve_browser_manager(&self) -> c1_browser::BrowserManager {
        if let Some(ref mgr) = self.browser_manager {
            return mgr.clone();
        }
        self.lazy_browser_manager
            .get_or_init(|| {
                c1_browser::BrowserManager::spawn(
                    self.state_dir.clone(),
                    self.state_dir.join("browser-cache"),
                )
            })
            .clone()
    }

    pub fn with_browser_manager(mut self, manager: c1_browser::BrowserManager) -> Self {
        self.browser_manager = Some(manager);
        self
    }

    pub fn with_proxy_overrides(mut self, overrides: ProxyNetworkOverrides) -> Self {
        self.proxy_overrides = Some(Arc::new(overrides));
        self
    }

    #[cfg(test)]
    pub fn with_home_override(mut self, home: PathBuf) -> Self {
        self.home_override = Some(home);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxError {
    pub code: String,
    pub message: String,
    pub capability_denied: Option<Box<CapabilityDenied>>,
}

impl SandboxError {
    pub fn plain(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            capability_denied: None,
        }
    }

    pub fn denied(
        code: impl Into<String>,
        message: impl Into<String>,
        kind: CapabilityKind,
        target: impl Into<String>,
        suggested_grant: Option<String>,
    ) -> Self {
        let msg = message.into();
        Self {
            code: code.into(),
            message: msg.clone(),
            capability_denied: Some(Box::new(CapabilityDenied {
                kind,
                target: target.into(),
                reason: msg,
                suggested_grant,
            })),
        }
    }

    pub fn into_error_response(self) -> ExecResponse {
        ExecResponse::Error {
            code: self.code,
            message: self.message,
            capability_denied: self.capability_denied.map(|b| *b),
        }
    }
}

pub struct PreparedJobCommand {
    pub command: Command,
    pub job_tmp_dir: Option<PathBuf>,
    pub proxy_handle: Option<EgressProxyHandle>,
}

pub struct SandboxSpec<'a> {
    pub ctx: &'a SandboxContext,
    pub tier: SandboxTier,
    pub allow_sensitive: bool,
    pub cwd: &'a Path,
    pub job_tmp_dir: Option<&'a Path>,
    pub synthetic_home_dir: Option<&'a Path>,
    pub extra_ro_mounts: &'a [PathBuf],
    pub extra_rw_mounts: &'a [PathBuf],
    pub allow_full_network: bool,
    pub proxy_port: Option<u16>,
    pub proxy_ca_path: Option<&'a Path>,
    pub ca_bundle_path: Option<&'a Path>,
    pub placeholder_tokens: &'a [String],
    pub env_allowlist: &'a [String],
    pub injected_env: &'a BTreeMap<String, String>,
}

pub enum SandboxTarget<'a> {
    Shell {
        command: &'a str,
    },
    Argv {
        program: &'a str,
        args: &'a [String],
    },
}

/// Pluggable OS/VM sandbox driver abstraction.
pub trait SandboxDriver: Send + Sync {
    #[allow(dead_code)]
    fn backend(&self) -> SandboxBackend;

    fn build_command(
        &self,
        spec: &SandboxSpec<'_>,
        target: SandboxTarget<'_>,
    ) -> Result<Command, SandboxError>;
}

pub struct SeatbeltDriver;

impl SandboxDriver for SeatbeltDriver {
    fn backend(&self) -> SandboxBackend {
        SandboxBackend::Seatbelt
    }

    fn build_command(
        &self,
        spec: &SandboxSpec<'_>,
        target: SandboxTarget<'_>,
    ) -> Result<Command, SandboxError> {
        let profile = build_seatbelt_profile_from_spec(spec)
            .map_err(|msg| SandboxError::plain("sandbox_unavailable", msg))?;
        let mut cmd = Command::new(SEATBELT_BIN);
        match target {
            SandboxTarget::Shell { command } => {
                cmd.arg("-p")
                    .arg(profile)
                    .arg("/bin/sh")
                    .arg("-c")
                    .arg(command)
                    .current_dir(spec.cwd)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(false)
                    .process_group(0);
            }
            SandboxTarget::Argv { program, args } => {
                cmd.arg("-p")
                    .arg(profile)
                    .arg("--")
                    .arg(program)
                    .args(args)
                    .current_dir(spec.cwd)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .process_group(0);
            }
        }
        apply_strict_sandbox_env(&mut cmd, spec);
        Ok(cmd)
    }
}

pub struct BwrapDriver {
    bwrap_bin: PathBuf,
}

impl BwrapDriver {
    pub fn detect() -> Option<Self> {
        find_bwrap_binary().map(|bwrap_bin| Self { bwrap_bin })
    }
}

impl SandboxDriver for BwrapDriver {
    fn backend(&self) -> SandboxBackend {
        SandboxBackend::Bwrap
    }

    fn build_command(
        &self,
        spec: &SandboxSpec<'_>,
        target: SandboxTarget<'_>,
    ) -> Result<Command, SandboxError> {
        let mut allowed_env_keys: HashSet<&str> =
            spec.injected_env.keys().map(String::as_str).collect();
        for k in spec.env_allowlist {
            allowed_env_keys.insert(k.as_str());
        }
        let mut args = build_bwrap_prefix_from_spec(spec, &allowed_env_keys);
        let is_argv = match target {
            SandboxTarget::Shell { command } => {
                args.extend(["/bin/sh".to_owned(), "-c".to_owned(), command.to_owned()]);
                false
            }
            SandboxTarget::Argv {
                program,
                args: prog_args,
            } => {
                args.push(program.to_owned());
                args.extend(prog_args.iter().cloned());
                true
            }
        };
        let mut cmd = Command::new(&self.bwrap_bin);
        cmd.args(args)
            .current_dir(spec.cwd)
            .stdin(if is_argv {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(is_argv)
            .process_group(0);
        apply_strict_sandbox_env(&mut cmd, spec);
        Ok(cmd)
    }
}

fn driver_for_backend(
    backend: SandboxBackend,
    tier: SandboxTier,
    context_label: &str,
) -> Result<Box<dyn SandboxDriver>, SandboxError> {
    match backend {
        SandboxBackend::Seatbelt => Ok(Box::new(SeatbeltDriver)),
        SandboxBackend::Bwrap => BwrapDriver::detect()
            .map(|d| Box::new(d) as Box<dyn SandboxDriver>)
            .ok_or_else(|| {
                SandboxError::denied(
                    "sandbox_unavailable",
                    "bwrap binary not found on host",
                    CapabilityKind::UnsandboxedExec,
                    tier.as_str(),
                    Some("unsandboxed".to_owned()),
                )
            }),
        SandboxBackend::None => Err(SandboxError::denied(
            "sandbox_unavailable",
            format!(
                "Refusing sandboxed {context_label} tier '{}' because no OS sandbox backend (Seatbelt/bwrap) is available on this host",
                tier.as_str()
            ),
            CapabilityKind::UnsandboxedExec,
            tier.as_str(),
            Some("unsandboxed".to_owned()),
        )),
    }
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

fn collect_home_roots(ctx: &SandboxContext) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(ref override_home) = ctx.home_override {
        let canon = canonical_or_raw(override_home);
        roots.push(canon.clone());
        if override_home != &canon {
            roots.push(override_home.clone());
        }
        return roots;
    }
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

fn collect_toolchain_ro_dirs(ctx: &SandboxContext) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for home in collect_home_roots(ctx) {
        for rel in TOOLCHAIN_RO_HOME_SUBDIRS {
            let candidate = home.join(rel);
            if let Ok(meta) = std::fs::symlink_metadata(&candidate)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                let canon = canonical_or_raw(&candidate);
                if seen.insert(canon.clone()) {
                    out.push(canon);
                }
            }
        }
    }
    out
}

/// Collects strict directory ancestors `anc` where `home <= anc < target` so Seatbelt can allow
/// `file-read-metadata` (`stat`/`lstat`) along the path resolution chain without allowing `readdir` or sibling file reads.
fn collect_ancestors_within(home: &Path, target: &Path) -> Vec<PathBuf> {
    if !target.starts_with(home) || target == home {
        return Vec::new();
    }
    let mut chain = Vec::new();
    let mut cursor = target.parent();
    while let Some(anc) = cursor {
        chain.push(anc.to_path_buf());
        if anc == home {
            break;
        }
        cursor = anc.parent();
    }
    chain.reverse();
    chain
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

    for home in collect_home_roots(ctx) {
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
        push_lit(canon_state.join("executor.seed"));
        push_lit(canon_state.join("executor.seed.tmp"));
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

fn validate_extra_mounts(
    ctx: &SandboxContext,
    raw_mounts: &[String],
    is_rw: bool,
    allow_sensitive: bool,
) -> Result<Vec<PathBuf>, SandboxError> {
    if raw_mounts.is_empty() {
        return Ok(Vec::new());
    }
    let (denied_subs, denied_lits) = collect_denied_subpaths(ctx, cfg!(target_os = "macos"));
    let mount_kind = if is_rw {
        CapabilityKind::FsWrite
    } else {
        CapabilityKind::FsRead
    };
    let mut resolved = Vec::with_capacity(raw_mounts.len());
    for raw in raw_mounts {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || trimmed.contains('\n')
            || trimmed.contains('\r')
        {
            return Err(SandboxError::denied(
                "path_forbidden",
                format!("invalid extra mount path '{raw}'"),
                mount_kind,
                raw,
                None,
            ));
        }
        let path = Path::new(trimmed);
        if !path.is_absolute() {
            return Err(SandboxError::denied(
                "path_forbidden",
                format!("extra mount path '{trimmed}' must be absolute"),
                mount_kind,
                trimmed,
                None,
            ));
        }
        let canon = std::fs::canonicalize(path).map_err(|err| {
            SandboxError::denied(
                "path_forbidden",
                format!("extra mount '{trimmed}' resolution failed: {err}"),
                mount_kind,
                trimmed,
                None,
            )
        })?;
        if denied_subs.iter().any(|d| is_same_or_ancestor(d, &canon))
            || denied_lits.iter().any(|l| l == &canon)
        {
            return Err(SandboxError::denied(
                "secret_path_denied",
                format!("extra mount '{trimmed}' targets a protected host or C1 state path"),
                CapabilityKind::SecretPath,
                trimmed,
                None,
            ));
        }
        if !allow_sensitive
            && let Some(leaf) = canon.file_name()
            && is_sensitive_segment(&leaf.to_string_lossy())
        {
            return Err(SandboxError::denied(
                "secret_path_denied",
                format!("extra mount '{trimmed}' targets sensitive path without allow_sensitive"),
                CapabilityKind::SecretPath,
                trimmed,
                Some("allow_sensitive".to_owned()),
            ));
        }
        resolved.push(canon);
    }
    Ok(resolved)
}

pub fn validate_sbpl_path(path: &Path) -> Result<String, String> {
    let s = path.to_string_lossy();
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err("path contains disallowed control characters for sandbox profile".to_owned());
    }
    Ok(s.into_owned())
}

pub fn escape_sbpl_string(input: &str) -> String {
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

fn push_seatbelt_secret_regex_denials(lines: &mut Vec<String>, root_re: &str) {
    // POSIX ERE character classes only (Apple Seatbelt rejects PCRE `(?i)`).
    let secret_regexes = [
        // .env, .env.*, .envrc, *.env (keeps `.environment` readable)
        format!(
            "^{root_re}/(.*/)?([^/]*\\.[eE][nN][vV]|\\.[eE][nN][vV]\\.[^/]*|\\.[eE][nN][vV][rR][cC])(/.*)?$"
        ),
        // *.pem, *.key, *.p12, *.pfx (including bare `.pem` / `.key`)
        format!(
            "^{root_re}/(.*/)?[^/]*\\.([pP][eE][mM]|[kK][eE][yY]|[pP]12|[pP][fF][xX])(/.*)?$"
        ),
        // .npmrc, .netrc, .pypirc
        format!(
            "^{root_re}/(.*/)?\\.([nN][pP][mM][rR][cC]|[nN][eE][tT][rR][cC]|[pP][yY][pP][iI][rR][cC])(/.*)?$"
        ),
        // .ssh, .secrets, id_rsa*, id_ed25519*
        format!(
            "^{root_re}/(.*/)?(\\.[sS][sS][hH]|\\.[sS][eE][cC][rR][eE][tT][sS]|[iI][dD]_[rR][sS][aA][^/]*|[iI][dD]_[eE][dD]25519[^/]*)(/.*)?$"
        ),
        // extensionless credentials / secrets (file or directory)
        format!(
            "^{root_re}/(.*/)?([cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]|[sS][eE][cC][rR][eE][tT][sS])(/.*)?$"
        ),
        // *credentials*.{json,yaml,yml,toml,ini,conf,txt,xml,properties} & *secret*.{...}
        format!(
            "^{root_re}/(.*/)?[^/]*([cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]|[sS][eE][cC][rR][eE][tT])[^/]*\\.([jJ][sS][oO][nN]|[yY][aA][mM][lL]|[yY][mM][lL]|[tT][oO][mM][lL]|[iI][nN][iI]|[cC][oO][nN][fF]|[tT][xX][tT]|[xX][mM][lL]|[pP][rR][oO][pP][eE][rR][tT][iI][eE][sS])(/.*)?$"
        ),
    ];
    lines.push("(deny file-read* file-write*".to_owned());
    for rx in &secret_regexes {
        lines.push(format!("  (regex #\"{rx}\")"));
    }
    lines.push(")".to_owned());
}

fn build_seatbelt_profile_from_spec(spec: &SandboxSpec<'_>) -> Result<String, String> {
    let ws_raw = validate_sbpl_path(&spec.ctx.workspace_root)?;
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

    if let Some(port) = spec.proxy_port {
        // Kernel-enforced proxy routing: permit outbound TCP ONLY to outer `c1-execd`'s
        // ephemeral loopback proxy port (`localhost:<port>`), keeping all direct external
        // IP/UDP sockets and other local ports kernel-denied (`EPERM`).
        lines.push("(allow mach-lookup".to_owned());
        lines.push("  (global-name \"com.apple.SystemConfiguration.configd\")".to_owned());
        lines.push("  (global-name \"com.apple.SystemConfiguration.DNSConfiguration\")".to_owned());
        lines.push("  (global-name \"com.apple.TrustEvaluationAgent\")".to_owned());
        lines.push("  (global-name \"com.apple.trustd.agent\"))".to_owned());
        lines.push(format!(
            "(allow network-outbound (remote tcp \"localhost:{port}\"))"
        ));
    } else if spec.tier == SandboxTier::WorkspaceWriteNet || spec.allow_full_network {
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

    let home_roots = collect_home_roots(spec.ctx);
    let toolchain_ro_dirs = if spec.synthetic_home_dir.is_some() {
        collect_toolchain_ro_dirs(spec.ctx)
    } else {
        Vec::new()
    };

    if spec.synthetic_home_dir.is_some() {
        for home in &home_roots {
            let h = escape_sbpl_string(validate_sbpl_path(home)?.trim_end_matches('/'));
            lines.push(format!("(deny file-read* file-write* (subpath \"{h}\"))"));
        }

        // Allow `stat`/`lstat` metadata ONLY on exact directory ancestors between `<real_home>` and
        // mounted paths (`workspace_root`, toolchain RO caches, extra mounts, `job_tmp_dir`), keeping
        // `readdir` (`ls <real_home>`) and all sibling directories (`Documents`, `.ssh`, `.aws`) denied.
        let mut allowed_targets: Vec<&Path> = vec![spec.ctx.workspace_root.as_path()];
        for tc in &toolchain_ro_dirs {
            allowed_targets.push(tc.as_path());
        }
        for ro in spec.extra_ro_mounts {
            allowed_targets.push(ro.as_path());
        }
        for rw in spec.extra_rw_mounts {
            allowed_targets.push(rw.as_path());
        }
        if let Some(tmp) = spec.job_tmp_dir {
            allowed_targets.push(tmp);
        }

        let mut seen_ancestors = HashSet::new();
        for home in &home_roots {
            for target in &allowed_targets {
                for anc in collect_ancestors_within(home, target) {
                    if seen_ancestors.insert(anc.clone()) {
                        let anc_str =
                            escape_sbpl_string(validate_sbpl_path(&anc)?.trim_end_matches('/'));
                        lines.push(format!("(allow file-read-metadata (literal \"{anc_str}\"))"));
                    }
                }
            }
        }

        for tc in &toolchain_ro_dirs {
            let tc_str = escape_sbpl_string(validate_sbpl_path(tc)?.trim_end_matches('/'));
            lines.push(format!("(allow file-read* (subpath \"{tc_str}\"))"));
        }
        for home in &home_roots {
            let cargo_cred = escape_sbpl_string(&validate_sbpl_path(&home.join(".cargo/credentials"))?);
            let cargo_cred_toml =
                escape_sbpl_string(&validate_sbpl_path(&home.join(".cargo/credentials.toml"))?);
            lines.push(format!(
                "(deny file-read* file-write* (literal \"{cargo_cred}\") (literal \"{cargo_cred_toml}\"))"
            ));
        }
    }

    for ro in spec.extra_ro_mounts {
        let s = escape_sbpl_string(validate_sbpl_path(ro)?.trim_end_matches('/'));
        if ro.is_dir() {
            lines.push(format!("(allow file-read* (subpath \"{s}\"))"));
        } else {
            lines.push(format!("(allow file-read* (literal \"{s}\"))"));
        }
    }
    for rw in spec.extra_rw_mounts {
        let s = escape_sbpl_string(validate_sbpl_path(rw)?.trim_end_matches('/'));
        if rw.is_dir() {
            lines.push(format!("(allow file-read* file-write* (subpath \"{s}\"))"));
        } else {
            lines.push(format!("(allow file-read* file-write* (literal \"{s}\"))"));
        }
    }

    // Re-allow workspace reads (essential when workspace_root is inside denied `<real_home>`).
    lines.push(format!("(allow file-read* (subpath \"{ws_lit}\"))"));

    if matches!(
        spec.tier,
        SandboxTier::WorkspaceWrite | SandboxTier::WorkspaceWriteNet
    ) {
        lines.push(format!("(allow file-write* (subpath \"{ws_lit}\"))"));
    }

    // Always protect `.git/hooks/*`, `.git/config*`, submodule/worktree hooks & config (case-insensitive for APFS),
    // and block creating, renaming, removing, or overwriting any `.git` entry.
    lines.push(format!(
        "(deny file-write* (subpath \"{ws_lit}/.git/hooks\") (literal \"{ws_lit}/.git/config\") (literal \"{ws_lit}/.git/config.worktree\"))"
    ));
    lines.push(format!(
        "(deny file-write* (regex #\"^{ws_re}/(.*/)?\\.[gG][iI][tT]/([hH][oO][oO][kK][sS]|[mM][oO][dD][uU][lL][eE][sS]/(.*/)?[hH][oO][oO][kK][sS]|[wW][oO][rR][kK][tT][rR][eE][eE][sS]/[^/]+/[hH][oO][oO][kK][sS])(/.*)?$\"))"
    ));
    lines.push(format!(
        "(deny file-write* (regex #\"^{ws_re}/(.*/)?\\.[gG][iI][tT]/([cC][oO][nN][fF][iI][gG]|[mM][oO][dD][uU][lL][eE][sS]/(.*/)?[cC][oO][nN][fF][iI][gG]|[wW][oO][rR][kK][tT][rR][eE][eE][sS]/[^/]+/[cC][oO][nN][fF][iI][gG])(\\.[wW][oO][rR][kK][tT][rR][eE][eE])?$\"))"
    ));
    lines.push(format!("(deny file-write* (literal \"{ws_lit}/.git\"))"));
    lines.push(format!(
        "(deny file-write* (regex #\"^{ws_re}/(.*/)?\\.[gG][iI][tT]$\"))"
    ));

    // Deny reads AND writes to sensitive host, C1, and peer-job TMPDIR paths.
    let (denied_subpaths, denied_literals) = collect_denied_subpaths(spec.ctx, true);
    for sub in denied_subpaths {
        let s = escape_sbpl_string(validate_sbpl_path(&sub)?.trim_end_matches('/'));
        lines.push(format!("(deny file-read* file-write* (subpath \"{s}\"))"));
    }
    for lit in denied_literals {
        let s = escape_sbpl_string(&validate_sbpl_path(&lit)?);
        lines.push(format!("(deny file-read* file-write* (literal \"{s}\"))"));
    }

    // Re-allow ONLY this job/session's isolated TMPDIR (which contains `<job_tmpdir>/home` and optional CA bundle).
    if let Some(tmp) = spec.job_tmp_dir {
        let tmp_str = escape_sbpl_string(validate_sbpl_path(tmp)?.trim_end_matches('/'));
        if spec.tier == SandboxTier::ReadOnly && spec.synthetic_home_dir.is_none() {
            lines.push(format!("(allow file-read* (subpath \"{tmp_str}\"))"));
        } else {
            lines.push(format!(
                "(allow file-read* file-write* (subpath \"{tmp_str}\"))"
            ));
        }
        if let Some(ca) = spec.proxy_ca_path {
            let ca_str = escape_sbpl_string(&validate_sbpl_path(ca)?);
            lines.push(format!("(deny file-write* (literal \"{ca_str}\"))"));
        }
        if let Some(bundle) = spec.ca_bundle_path {
            let b_str = escape_sbpl_string(&validate_sbpl_path(bundle)?);
            lines.push(format!("(deny file-write* (literal \"{b_str}\"))"));
        }
    }

    if !spec.allow_sensitive {
        push_seatbelt_secret_regex_denials(&mut lines, &ws_re);
        for extra in spec.extra_ro_mounts.iter().chain(spec.extra_rw_mounts.iter()) {
            if extra.is_dir() {
                let extra_raw = validate_sbpl_path(extra)?;
                let extra_re = escape_posix_ere_for_sbpl(extra_raw.trim_end_matches('/'));
                push_seatbelt_secret_regex_denials(&mut lines, &extra_re);
            }
        }
    }

    Ok(lines.join("\n"))
}

/// Builds a macOS Seatbelt (SBPL) profile enforcing least-privilege filesystem,
/// Mach IPC, network, synthetic `$HOME`, and workspace secret isolation.
#[allow(dead_code)]
pub fn build_seatbelt_profile(
    ctx: &SandboxContext,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    job_tmp_dir: Option<&Path>,
) -> Result<String, String> {
    let synth_home = job_tmp_dir.map(|d| d.join("home"));
    let empty_env = BTreeMap::new();
    let spec = SandboxSpec {
        ctx,
        tier: sandbox,
        allow_sensitive,
        cwd: &ctx.workspace_root,
        job_tmp_dir,
        synthetic_home_dir: synth_home.as_deref(),
        extra_ro_mounts: &[],
        extra_rw_mounts: &[],
        allow_full_network: false,
        proxy_port: None,
        proxy_ca_path: None,
        ca_bundle_path: None,
        placeholder_tokens: &[],
        env_allowlist: &[],
        injected_env: &empty_env,
    };
    build_seatbelt_profile_from_spec(&spec)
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

fn collect_workspace_secret_entries(
    workspace_root: &Path,
    max_depth: usize,
) -> Vec<(PathBuf, bool)> {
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

pub fn is_valid_env_key(key: &str) -> bool {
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

pub fn validate_env_key_allowed(key: &str) -> Result<(), String> {
    if !is_valid_env_key(key) {
        return Err(format!("invalid env var name '{key}'"));
    }
    let is_loader_or_func = (key.len() >= 3 && key[..3].eq_ignore_ascii_case("LD_"))
        || (key.len() >= 5 && key[..5].eq_ignore_ascii_case("DYLD_"))
        || (key.len() >= 10 && key[..10].eq_ignore_ascii_case("BASH_FUNC_"));
    if is_loader_or_func
        || DISALLOWED_INJECTED_ENV_VARS
            .iter()
            .any(|blocked| key.eq_ignore_ascii_case(blocked))
    {
        return Err(format!("refusing disallowed injected env var '{key}'"));
    }
    Ok(())
}

#[cfg(test)]
pub fn validate_injected_env_vars(env_vars: &BTreeMap<String, String>) -> Result<(), String> {
    for (k, v) in env_vars {
        validate_env_key_allowed(k)?;
        if v.contains('\0') {
            return Err(format!("env var '{k}' contains NUL byte"));
        }
    }
    Ok(())
}

fn validate_env_allowlist(env_allowlist: &[String]) -> Result<(), SandboxError> {
    for k in env_allowlist {
        if let Err(reason) = validate_env_key_allowed(k) {
            return Err(SandboxError::denied(
                "env_forbidden",
                reason,
                CapabilityKind::EnvVar,
                k,
                None,
            ));
        }
    }
    Ok(())
}

fn build_bwrap_prefix_from_spec(
    spec: &SandboxSpec<'_>,
    allowed_env_keys: &HashSet<&str>,
) -> Vec<String> {
    let ws_str = spec.ctx.workspace_root.to_string_lossy().into_owned();
    let cwd_str = spec.cwd.to_string_lossy().into_owned();
    let mut args: Vec<String> = vec![
        "--ro-bind".to_owned(),
        "/".to_owned(),
        "/".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
    ];

    if spec.tier != SandboxTier::WorkspaceWriteNet
        && !spec.allow_full_network
        && spec.proxy_port.is_none()
    {
        args.push("--unshare-net".to_owned());
    }

    let mut seen_masks = HashSet::new();

    // When synthetic `$HOME` is active, mask the operator's real `$HOME` completely with `--tmpfs`
    // and re-bind only read-only developer toolchain caches + `workspace_root`.
    if spec.synthetic_home_dir.is_some() {
        for home in collect_home_roots(spec.ctx) {
            if home.is_dir() && seen_masks.insert(home.clone()) {
                args.extend(["--tmpfs".to_owned(), home.to_string_lossy().into_owned()]);
            }
        }
        for tc in collect_toolchain_ro_dirs(spec.ctx) {
            let s = tc.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_owned(), s.clone(), s]);
        }
        for home in collect_home_roots(spec.ctx) {
            for cred_rel in [".cargo/credentials", ".cargo/credentials.toml"] {
                let cred_path = home.join(cred_rel);
                push_bwrap_mask(&mut args, &mut seen_masks, &cred_path);
            }
        }
        if spec.tier == SandboxTier::ReadOnly {
            args.extend(["--ro-bind".to_owned(), ws_str.clone(), ws_str.clone()]);
        }
    }

    if matches!(
        spec.tier,
        SandboxTier::WorkspaceWrite | SandboxTier::WorkspaceWriteNet
    ) {
        args.extend(["--bind".to_owned(), ws_str.clone(), ws_str]);
        for git_ro in collect_workspace_git_readonly_paths(&spec.ctx.workspace_root, 4) {
            let p = git_ro.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_owned(), p.clone(), p]);
        }
    }

    for ro in spec.extra_ro_mounts {
        let s = ro.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_owned(), s.clone(), s]);
    }
    for rw in spec.extra_rw_mounts {
        let s = rw.to_string_lossy().into_owned();
        args.extend(["--bind".to_owned(), s.clone(), s]);
        if rw.is_dir() {
            for git_ro in collect_workspace_git_readonly_paths(rw, 3) {
                let p = git_ro.to_string_lossy().into_owned();
                args.extend(["--ro-bind".to_owned(), p.clone(), p]);
            }
        }
    }

    // Defense-in-depth `--unsetenv` alongside `cmd.env_clear()`; never pass secrets via `--setenv`.
    for var in ALWAYS_SCRUBBED_ENV_VARS {
        args.extend(["--unsetenv".to_owned(), (*var).to_owned()]);
    }
    for var in SANDBOX_SCRUBBED_ENV_VARS {
        if !allowed_env_keys.contains(var) {
            args.extend(["--unsetenv".to_owned(), (*var).to_owned()]);
        }
    }

    let (denied_subpaths, denied_literals) = collect_denied_subpaths(spec.ctx, false);
    for sub in denied_subpaths {
        push_bwrap_mask(&mut args, &mut seen_masks, &sub);
    }
    for lit in denied_literals {
        push_bwrap_mask(&mut args, &mut seen_masks, &lit);
    }

    // Bind ONLY this job/session's isolated TMPDIR AFTER masking the per-UID jobtmp parent with `--tmpfs`.
    if let Some(tmp) = spec.job_tmp_dir {
        let tmp_str = tmp.to_string_lossy().into_owned();
        let bind_flag = if spec.tier == SandboxTier::ReadOnly && spec.synthetic_home_dir.is_none() {
            "--ro-bind"
        } else {
            "--bind"
        };
        args.extend([
            bind_flag.to_owned(),
            tmp_str.clone(),
            tmp_str.clone(),
            "--setenv".to_owned(),
            "TMPDIR".to_owned(),
            tmp_str,
        ]);
        if let Some(ca) = spec.proxy_ca_path {
            let ca_str = ca.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_owned(), ca_str.clone(), ca_str]);
        }
        if let Some(bundle) = spec.ca_bundle_path {
            let b_str = bundle.to_string_lossy().into_owned();
            args.extend(["--ro-bind".to_owned(), b_str.clone(), b_str]);
        }
        if let Some(shome) = spec.synthetic_home_dir {
            let shome_str = shome.to_string_lossy().into_owned();
            args.extend([
                "--setenv".to_owned(),
                "HOME".to_owned(),
                shome_str.clone(),
                "--setenv".to_owned(),
                "XDG_CACHE_HOME".to_owned(),
                format!("{shome_str}/.cache"),
                "--setenv".to_owned(),
                "XDG_CONFIG_HOME".to_owned(),
                format!("{shome_str}/.config"),
                "--setenv".to_owned(),
                "XDG_DATA_HOME".to_owned(),
                format!("{shome_str}/.local/share"),
            ]);
        }
    } else {
        args.extend(["--unsetenv".to_owned(), "TMPDIR".to_owned()]);
    }

    if !spec.allow_sensitive {
        for (secret_path, is_dir) in collect_workspace_secret_entries(&spec.ctx.workspace_root, 6) {
            let s = secret_path.to_string_lossy().into_owned();
            if is_dir {
                args.extend(["--tmpfs".to_owned(), s]);
            } else {
                args.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), s]);
            }
        }
        for extra in spec.extra_ro_mounts.iter().chain(spec.extra_rw_mounts.iter()) {
            if extra.is_dir() {
                for (secret_path, is_dir) in collect_workspace_secret_entries(extra, 4) {
                    let s = secret_path.to_string_lossy().into_owned();
                    if is_dir {
                        args.extend(["--tmpfs".to_owned(), s]);
                    } else {
                        args.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), s]);
                    }
                }
            }
        }
    }

    args.extend(["--chdir".to_owned(), cwd_str, "--".to_owned()]);
    args
}

/// Builds Linux `bwrap` (bubblewrap) arguments enforcing mount, network, synthetic `$HOME`, and secret isolation.
/// Omits `--new-session` so `.process_group(0)` PGID cancellation works cleanly.
#[allow(dead_code)]
pub fn build_bwrap_args(
    ctx: &SandboxContext,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    cwd: &Path,
    job_tmp_dir: Option<&Path>,
    command: &str,
) -> Vec<String> {
    let synth_home = job_tmp_dir.map(|d| d.join("home"));
    let empty_env = BTreeMap::new();
    let spec = SandboxSpec {
        ctx,
        tier: sandbox,
        allow_sensitive,
        cwd,
        job_tmp_dir,
        synthetic_home_dir: synth_home.as_deref(),
        extra_ro_mounts: &[],
        extra_rw_mounts: &[],
        allow_full_network: false,
        proxy_port: None,
        proxy_ca_path: None,
        ca_bundle_path: None,
        placeholder_tokens: &[],
        env_allowlist: &[],
        injected_env: &empty_env,
    };
    let empty_keys = HashSet::new();
    let mut args = build_bwrap_prefix_from_spec(&spec, &empty_keys);
    args.extend(["/bin/sh".to_owned(), "-c".to_owned(), command.to_owned()]);
    args
}

/// Builds Linux `bwrap` arguments for direct-argv execution (no `/bin/sh -c`).
/// Never passes secret values on CLI argv (`--setenv`); callers inject secrets exclusively via inherited `cmd.env()`.
#[allow(dead_code)]
pub fn build_bwrap_argv_args(
    ctx: &SandboxContext,
    sandbox: SandboxTier,
    cwd: &Path,
    session_tmp_dir: &Path,
    program: &str,
    program_args: &[String],
    allowed_env_keys: &HashSet<&str>,
) -> Vec<String> {
    let synth_home = session_tmp_dir.join("home");
    let empty_env = BTreeMap::new();
    let spec = SandboxSpec {
        ctx,
        tier: sandbox,
        allow_sensitive: false,
        cwd,
        job_tmp_dir: Some(session_tmp_dir),
        synthetic_home_dir: Some(&synth_home),
        extra_ro_mounts: &[],
        extra_rw_mounts: &[],
        allow_full_network: false,
        proxy_port: None,
        proxy_ca_path: None,
        ca_bundle_path: None,
        placeholder_tokens: &[],
        env_allowlist: &[],
        injected_env: &empty_env,
    };
    let mut args = build_bwrap_prefix_from_spec(&spec, allowed_env_keys);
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

fn create_synthetic_home(job_tmp_dir: &Path) -> Result<PathBuf, SandboxError> {
    let synth_home = job_tmp_dir.join("home");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    for sub in [
        synth_home.clone(),
        synth_home.join(".cache"),
        synth_home.join(".config"),
        synth_home.join(".local/share"),
    ] {
        builder.create(&sub).map_err(|err| {
            SandboxError::plain(
                "start_failed",
                format!("failed to create synthetic HOME directory {}: {err}", sub.display()),
            )
        })?;
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).map_err(|err| {
            SandboxError::plain(
                "start_failed",
                format!("failed to chmod synthetic HOME directory {}: {err}", sub.display()),
            )
        })?;
    }
    Ok(synth_home)
}

fn apply_unsandboxed_env_scrubbing(cmd: &mut Command) {
    for var in ALWAYS_SCRUBBED_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Applies strict environment allowlisting starting from `cmd.env_clear()` on all sandboxed tiers.
fn apply_strict_sandbox_env(cmd: &mut Command, spec: &SandboxSpec<'_>) {
    cmd.env_clear();

    let path_val = std::env::var_os("PATH")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::ffi::OsString::from("/usr/bin:/bin:/usr/sbin:/sbin"));
    cmd.env("PATH", path_val);

    for key in BASELINE_SAFE_ENV_VARS {
        if let Ok(val) = std::env::var(key)
            && !val.contains('\0')
        {
            cmd.env(key, val);
        }
    }

    if let Some(tmp) = spec.job_tmp_dir {
        cmd.env("TMPDIR", tmp);
    }

    let home_roots = collect_home_roots(spec.ctx);
    if let Some(shome) = spec.synthetic_home_dir {
        cmd.env("HOME", shome);
        cmd.env("XDG_CACHE_HOME", shome.join(".cache"));
        cmd.env("XDG_CONFIG_HOME", shome.join(".config"));
        cmd.env("XDG_DATA_HOME", shome.join(".local/share"));
        if let Some(real_home) = home_roots.first() {
            let cargo_dir = real_home.join(".cargo");
            if cargo_dir.is_dir() {
                cmd.env("CARGO_HOME", cargo_dir);
            }
            let rustup_dir = real_home.join(".rustup");
            if rustup_dir.is_dir() {
                cmd.env("RUSTUP_HOME", rustup_dir);
            }
        }
    } else if let Some(real_home) = home_roots.first() {
        cmd.env("HOME", real_home);
    }

    for key in spec.env_allowlist {
        if spec.synthetic_home_dir.is_some()
            && matches!(
                key.as_str(),
                "HOME" | "XDG_CACHE_HOME" | "XDG_CONFIG_HOME" | "XDG_DATA_HOME"
            )
        {
            continue;
        }
        if validate_env_key_allowed(key).is_ok()
            && let Ok(val) = std::env::var(key)
            && !val.contains('\0')
        {
            cmd.env(key, val);
        }
    }

    for tok in spec.placeholder_tokens {
        if tok.starts_with("C1_PROXY_TOKEN_") && is_valid_env_key(tok) && !tok.contains('\0') {
            cmd.env(tok, tok);
        }
    }

    for (k, v) in spec.injected_env {
        if validate_env_key_allowed(k).is_ok() && !v.contains('\0') {
            cmd.env(k, v);
        }
    }

    apply_proxy_sandbox_env(cmd, spec);

    // Final immutable floor scrub.
    for var in ALWAYS_SCRUBBED_ENV_VARS {
        cmd.env_remove(var);
    }
}

fn apply_proxy_sandbox_env(cmd: &mut Command, spec: &SandboxSpec<'_>) {
    if let Some(port) = spec.proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        cmd.env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env("NO_PROXY", "")
            .env("no_proxy", "");
    }
    if let Some(bundle) = spec.ca_bundle_path {
        cmd.env("SSL_CERT_FILE", bundle)
            .env("CURL_CA_BUNDLE", bundle)
            .env("REQUESTS_CA_BUNDLE", bundle)
            .env("CARGO_HTTP_CAINFO", bundle)
            .env("GIT_SSL_CAINFO", bundle);
    }
    if let Some(ca) = spec.proxy_ca_path {
        cmd.env("NODE_EXTRA_CA_CERTS", ca);
    }
}

pub fn prepare_job_command(
    ctx: &SandboxContext,
    job_id: &str,
    command: &str,
    cwd: &Path,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    capabilities: Option<&SandboxCapabilities>,
) -> Result<PreparedJobCommand, SandboxError> {
    prepare_job_command_with_reporter(
        ctx,
        job_id,
        command,
        cwd,
        sandbox,
        allow_sensitive,
        capabilities,
        ViolationReporter::None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_job_command_with_reporter(
    ctx: &SandboxContext,
    job_id: &str,
    command: &str,
    cwd: &Path,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    capabilities: Option<&SandboxCapabilities>,
    violations: ViolationReporter,
) -> Result<PreparedJobCommand, SandboxError> {
    prepare_job_command_with_backend_and_reporter(
        ctx,
        detect_sandbox_backend(),
        job_id,
        command,
        cwd,
        sandbox,
        allow_sensitive,
        capabilities,
        violations,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_job_command_with_backend(
    ctx: &SandboxContext,
    backend: SandboxBackend,
    job_id: &str,
    command: &str,
    cwd: &Path,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    capabilities: Option<&SandboxCapabilities>,
) -> Result<PreparedJobCommand, SandboxError> {
    prepare_job_command_with_backend_and_reporter(
        ctx,
        backend,
        job_id,
        command,
        cwd,
        sandbox,
        allow_sensitive,
        capabilities,
        ViolationReporter::None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_job_command_with_backend_and_reporter(
    ctx: &SandboxContext,
    backend: SandboxBackend,
    job_id: &str,
    command: &str,
    cwd: &Path,
    sandbox: SandboxTier,
    allow_sensitive: bool,
    capabilities: Option<&SandboxCapabilities>,
    violations: ViolationReporter,
) -> Result<PreparedJobCommand, SandboxError> {
    if let Some(caps) = capabilities {
        validate_env_allowlist(&caps.env_allowlist)?;
        validate_bound_secrets(&caps.bound_secrets)?;
    }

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
        apply_unsandboxed_env_scrubbing(&mut cmd);
        return Ok(PreparedJobCommand {
            command: cmd,
            job_tmp_dir: None,
            proxy_handle: None,
        });
    }

    let driver = driver_for_backend(backend, sandbox, "job")?;
    let use_proxy = should_start_egress_proxy_for_backend(backend, sandbox, capabilities);

    let (
        extra_ro_mounts,
        extra_rw_mounts,
        synthetic_home,
        allow_full_network,
        env_allowlist,
        placeholder_tokens,
    ) = match capabilities {
        Some(caps) => (
            validate_extra_mounts(ctx, &caps.extra_ro_mounts, false, allow_sensitive)?,
            validate_extra_mounts(ctx, &caps.extra_rw_mounts, true, allow_sensitive)?,
            caps.synthetic_home,
            !use_proxy && caps.allowed_network_hosts.iter().any(|h| h.trim() == "*"),
            caps.env_allowlist.as_slice(),
            caps.bound_secrets
                .iter()
                .filter(|b| !b.placeholder_token.is_empty())
                .map(|b| b.placeholder_token.clone())
                .collect::<Vec<String>>(),
        ),
        None => (Vec::new(), Vec::new(), true, false, &[][..], Vec::new()),
    };

    let needs_job_tmp = synthetic_home
        || use_proxy
        || matches!(
            sandbox,
            SandboxTier::WorkspaceWrite | SandboxTier::WorkspaceWriteNet
        );
    let job_tmp_dir = if needs_job_tmp {
        Some(
            create_isolated_job_tmp(job_id)
                .map_err(|msg| SandboxError::plain("start_failed", msg))?,
        )
    } else {
        None
    };

    let synthetic_home_dir = match (synthetic_home, job_tmp_dir.as_deref()) {
        (true, Some(tmp)) => match create_synthetic_home(tmp) {
            Ok(shome) => Some(shome),
            Err(err) => {
                let _ = std::fs::remove_dir_all(tmp);
                return Err(err);
            }
        },
        _ => None,
    };

    let proxy_handle = match (use_proxy, capabilities) {
        (true, Some(caps)) => match start_egress_proxy(EgressProxyStartParams {
            capabilities: caps,
            job_tmp_dir: job_tmp_dir.as_deref(),
            overrides: ctx.proxy_overrides.clone(),
            violations,
        }) {
            Ok(h) => Some(h),
            Err(err) => {
                if let Some(ref dir) = job_tmp_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(err);
            }
        },
        _ => None,
    };

    let empty_env = BTreeMap::new();
    let spec = SandboxSpec {
        ctx,
        tier: sandbox,
        allow_sensitive,
        cwd,
        job_tmp_dir: job_tmp_dir.as_deref(),
        synthetic_home_dir: synthetic_home_dir.as_deref(),
        extra_ro_mounts: &extra_ro_mounts,
        extra_rw_mounts: &extra_rw_mounts,
        allow_full_network,
        proxy_port: proxy_handle.as_ref().map(EgressProxyHandle::port),
        proxy_ca_path: proxy_handle.as_ref().and_then(EgressProxyHandle::proxy_ca_path),
        ca_bundle_path: proxy_handle.as_ref().and_then(EgressProxyHandle::ca_bundle_path),
        placeholder_tokens: &placeholder_tokens,
        env_allowlist,
        injected_env: &empty_env,
    };

    match driver.build_command(&spec, SandboxTarget::Shell { command }) {
        Ok(cmd) => Ok(PreparedJobCommand {
            command: cmd,
            job_tmp_dir,
            proxy_handle,
        }),
        Err(err) => {
            drop(proxy_handle);
            if let Some(dir) = job_tmp_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
            Err(err)
        }
    }
}

/// Prepares a fail-closed, OS-sandboxed direct-argv child process (no `/bin/sh -c`) for `stdio` MCP servers.
#[allow(clippy::too_many_arguments)]
pub fn prepare_argv_command(
    ctx: &SandboxContext,
    session_id: &str,
    program: &str,
    program_args: &[String],
    cwd: &Path,
    sandbox: SandboxTier,
    env_vars: &BTreeMap<String, String>,
    capabilities: Option<&SandboxCapabilities>,
) -> Result<PreparedJobCommand, SandboxError> {
    prepare_argv_command_with_reporter(
        ctx,
        session_id,
        program,
        program_args,
        cwd,
        sandbox,
        env_vars,
        capabilities,
        ViolationReporter::None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_argv_command_with_reporter(
    ctx: &SandboxContext,
    session_id: &str,
    program: &str,
    program_args: &[String],
    cwd: &Path,
    sandbox: SandboxTier,
    env_vars: &BTreeMap<String, String>,
    capabilities: Option<&SandboxCapabilities>,
    violations: ViolationReporter,
) -> Result<PreparedJobCommand, SandboxError> {
    prepare_argv_command_with_backend_and_reporter(
        ctx,
        detect_sandbox_backend(),
        session_id,
        program,
        program_args,
        cwd,
        sandbox,
        env_vars,
        capabilities,
        violations,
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
    capabilities: Option<&SandboxCapabilities>,
) -> Result<PreparedJobCommand, SandboxError> {
    prepare_argv_command_with_backend_and_reporter(
        ctx,
        backend,
        session_id,
        program,
        program_args,
        cwd,
        sandbox,
        env_vars,
        capabilities,
        ViolationReporter::None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_argv_command_with_backend_and_reporter(
    ctx: &SandboxContext,
    backend: SandboxBackend,
    session_id: &str,
    program: &str,
    program_args: &[String],
    cwd: &Path,
    sandbox: SandboxTier,
    env_vars: &BTreeMap<String, String>,
    capabilities: Option<&SandboxCapabilities>,
    violations: ViolationReporter,
) -> Result<PreparedJobCommand, SandboxError> {
    if sandbox == SandboxTier::Unsandboxed {
        return Err(SandboxError::denied(
            "unsandboxed_forbidden",
            "Refusing unsandboxed stdio MCP server; OS sandbox tier (read_only, workspace_write, or workspace_write_net) is required",
            CapabilityKind::UnsandboxedExec,
            program,
            None,
        ));
    }
    let driver = driver_for_backend(backend, sandbox, "stdio MCP")?;

    let trimmed_program = program.trim();
    if trimmed_program.is_empty()
        || trimmed_program.contains('\0')
        || trimmed_program.contains('\n')
        || trimmed_program.contains('\r')
    {
        return Err(SandboxError::plain(
            "invalid_argument",
            "stdio MCP command must be a non-empty executable without control characters",
        ));
    }
    if program_args.iter().any(|a| a.contains('\0')) {
        return Err(SandboxError::plain(
            "invalid_argument",
            "stdio MCP arguments must not contain NUL bytes",
        ));
    }
    for (k, v) in env_vars {
        if let Err(reason) = validate_env_key_allowed(k) {
            return Err(SandboxError::denied(
                "invalid_argument",
                reason,
                CapabilityKind::EnvVar,
                k,
                None,
            ));
        }
        if v.contains('\0') {
            return Err(SandboxError::denied(
                "invalid_argument",
                format!("env var '{k}' contains NUL byte"),
                CapabilityKind::EnvVar,
                k,
                None,
            ));
        }
    }
    if let Some(caps) = capabilities {
        validate_env_allowlist(&caps.env_allowlist)?;
        validate_bound_secrets(&caps.bound_secrets)?;
    }

    let use_proxy = should_start_egress_proxy_for_backend(backend, sandbox, capabilities);

    let (
        extra_ro_mounts,
        extra_rw_mounts,
        synthetic_home,
        allow_full_network,
        env_allowlist,
        placeholder_tokens,
    ) = match capabilities {
        Some(caps) => (
            validate_extra_mounts(ctx, &caps.extra_ro_mounts, false, false)?,
            validate_extra_mounts(ctx, &caps.extra_rw_mounts, true, false)?,
            caps.synthetic_home,
            !use_proxy && caps.allowed_network_hosts.iter().any(|h| h.trim() == "*"),
            caps.env_allowlist.as_slice(),
            caps.bound_secrets
                .iter()
                .filter(|b| !b.placeholder_token.is_empty())
                .map(|b| b.placeholder_token.clone())
                .collect::<Vec<String>>(),
        ),
        None => (Vec::new(), Vec::new(), true, false, &[][..], Vec::new()),
    };

    let session_tmp_dir = create_isolated_job_tmp(session_id)
        .map_err(|msg| SandboxError::plain("start_failed", msg))?;
    let synthetic_home_dir = if synthetic_home {
        match create_synthetic_home(&session_tmp_dir) {
            Ok(shome) => Some(shome),
            Err(err) => {
                let _ = std::fs::remove_dir_all(&session_tmp_dir);
                return Err(err);
            }
        }
    } else {
        None
    };

    let npm_cache = session_tmp_dir.join("npm-cache");
    let uv_cache = session_tmp_dir.join("uv-cache");
    let xdg_cache = synthetic_home_dir
        .as_ref()
        .map(|h| h.join(".cache"))
        .unwrap_or_else(|| session_tmp_dir.join("xdg-cache"));
    for cache_dir in [&npm_cache, &uv_cache, &xdg_cache] {
        if let Err(err) = std::fs::create_dir_all(cache_dir) {
            let _ = std::fs::remove_dir_all(&session_tmp_dir);
            return Err(SandboxError::plain(
                "start_failed",
                format!("failed to create session cache dir: {err}"),
            ));
        }
    }

    let proxy_handle = match (use_proxy, capabilities) {
        (true, Some(caps)) => match start_egress_proxy(EgressProxyStartParams {
            capabilities: caps,
            job_tmp_dir: Some(&session_tmp_dir),
            overrides: ctx.proxy_overrides.clone(),
            violations,
        }) {
            Ok(h) => Some(h),
            Err(err) => {
                let _ = std::fs::remove_dir_all(&session_tmp_dir);
                return Err(err);
            }
        },
        _ => None,
    };

    let spec = SandboxSpec {
        ctx,
        tier: sandbox,
        allow_sensitive: false,
        cwd,
        job_tmp_dir: Some(&session_tmp_dir),
        synthetic_home_dir: synthetic_home_dir.as_deref(),
        extra_ro_mounts: &extra_ro_mounts,
        extra_rw_mounts: &extra_rw_mounts,
        allow_full_network,
        proxy_port: proxy_handle.as_ref().map(EgressProxyHandle::port),
        proxy_ca_path: proxy_handle.as_ref().and_then(EgressProxyHandle::proxy_ca_path),
        ca_bundle_path: proxy_handle.as_ref().and_then(EgressProxyHandle::ca_bundle_path),
        placeholder_tokens: &placeholder_tokens,
        env_allowlist,
        injected_env: env_vars,
    };

    match driver.build_command(
        &spec,
        SandboxTarget::Argv {
            program: trimmed_program,
            args: program_args,
        },
    ) {
        Ok(mut cmd) => {
            cmd.env("NPM_CONFIG_CACHE", &npm_cache)
                .env("UV_CACHE_DIR", &uv_cache)
                .env("XDG_CACHE_HOME", &xdg_cache);
            for (k, v) in env_vars {
                cmd.env(k, v);
            }
            apply_proxy_sandbox_env(&mut cmd, &spec);
            for var in ALWAYS_SCRUBBED_ENV_VARS {
                cmd.env_remove(var);
            }
            let rlimits = match c1_sys::resolve_default_job_rlimits() {
                Ok(limits) => limits,
                Err(msg) => {
                    drop(proxy_handle);
                    let _ = std::fs::remove_dir_all(&session_tmp_dir);
                    return Err(SandboxError::plain("start_failed", msg));
                }
            };
            c1_sys::apply_pre_exec_rlimits(cmd.as_std_mut(), rlimits);
            Ok(PreparedJobCommand {
                command: cmd,
                job_tmp_dir: Some(session_tmp_dir),
                proxy_handle,
            })
        }
        Err(err) => {
            drop(proxy_handle);
            let _ = std::fs::remove_dir_all(&session_tmp_dir);
            Err(err)
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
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
        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        );

        let err = prepare_job_command_with_backend(
            &ctx,
            SandboxBackend::None,
            "j1",
            "echo hi",
            &ctx.workspace_root,
            SandboxTier::WorkspaceWrite,
            false,
            None,
        )
        .err()
        .expect("sandboxed job must fail closed when backend is None");
        assert_eq!(err.code, "sandbox_unavailable");
        assert_eq!(
            err.capability_denied.as_ref().map(|d| d.kind),
            Some(CapabilityKind::UnsandboxedExec)
        );

        let ok = prepare_job_command_with_backend(
            &ctx,
            SandboxBackend::None,
            "j2",
            "echo hi",
            &ctx.workspace_root,
            SandboxTier::Unsandboxed,
            false,
            None,
        );
        assert!(ok.is_ok(), "unsandboxed tier works even without OS sandbox");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn bwrap_args_enforce_synthetic_home_toolchain_extra_mounts_and_pgid() {
        let base = std::env::temp_dir().join(format!("c1-bwrap-args-{}", Uuid::new_v4()));
        let sim_home = base.join("sim_home");
        let ws = sim_home.join("projects/ws");
        let cargo_dir = sim_home.join(".cargo");
        let extra_ro = base.join("extra-ro");
        let extra_rw = base.join("extra-rw");
        let state_real = base.join("state-real");
        let state_link = base.join("state-link");
        let job_tmp_root = ensure_job_tmp_root().unwrap();
        let job_tmp = job_tmp_root.join(format!("bwrap-test-{}", Uuid::new_v4()));

        std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(ws.join(".git/modules/submod/hooks")).unwrap();
        std::fs::create_dir_all(ws.join("sub/.git/hooks")).unwrap();
        std::fs::create_dir_all(ws.join("wt")).unwrap();
        std::fs::create_dir_all(&cargo_dir).unwrap();
        std::fs::write(cargo_dir.join("credentials.toml"), "token = 'x'\n").unwrap();
        std::fs::create_dir_all(&extra_ro).unwrap();
        std::fs::write(extra_ro.join(".env"), "RO_SECRET=1\n").unwrap();
        std::fs::create_dir_all(&extra_rw).unwrap();
        std::fs::create_dir_all(&state_real).unwrap();
        std::os::unix::fs::symlink(&state_real, &state_link).unwrap();
        std::fs::create_dir_all(job_tmp.join("home/.cache")).unwrap();
        std::fs::write(ws.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(ws.join(".git/config.worktree"), "[core]\n").unwrap();
        std::fs::write(ws.join(".git/modules/submod/config"), "[core]\n").unwrap();
        std::fs::write(ws.join("sub/.git/config"), "[core]\n").unwrap();
        std::fs::write(ws.join("wt/.git"), "gitdir: ../.git/worktrees/wt\n").unwrap();
        std::fs::write(ws.join(".env.local"), "SECRET=1\n").unwrap();
        std::fs::write(ws.join("credentials.ts"), "export const ok = 1;\n").unwrap();
        let sock = state_real.join("execd.sock");
        std::fs::write(&sock, "").unwrap();

        let canon_home = std::fs::canonicalize(&sim_home).unwrap();
        let canon_extra_ro = std::fs::canonicalize(&extra_ro).unwrap();
        let canon_extra_rw = std::fs::canonicalize(&extra_rw).unwrap();
        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            state_link,
            std::fs::canonicalize(&sock).unwrap(),
        )
        .with_home_override(canon_home.clone());

        let synth_home = job_tmp.join("home");
        let empty_env = BTreeMap::new();
        let spec = SandboxSpec {
            ctx: &ctx,
            tier: SandboxTier::WorkspaceWrite,
            allow_sensitive: false,
            cwd: &ctx.workspace_root,
            job_tmp_dir: Some(&job_tmp),
            synthetic_home_dir: Some(&synth_home),
            extra_ro_mounts: std::slice::from_ref(&canon_extra_ro),
            extra_rw_mounts: std::slice::from_ref(&canon_extra_rw),
            allow_full_network: false,
            proxy_port: None,
            proxy_ca_path: None,
            ca_bundle_path: None,
            placeholder_tokens: &[],
            env_allowlist: &[],
            injected_env: &empty_env,
        };
        let ww_args = build_bwrap_prefix_from_spec(&spec, &HashSet::new());

        assert!(!ww_args.iter().any(|a| a == "--new-session"));
        assert!(ww_args.iter().any(|a| a == "--unshare-net"));

        // Verify real `$HOME` is masked with `--tmpfs` BEFORE toolchain RO and workspace mounts!
        let home_mask_idx = ww_args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == canon_home.to_string_lossy())
            .expect("real HOME must be masked with --tmpfs");
        let tc_idx = ww_args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1].ends_with("/.cargo"))
            .expect(".cargo must be ro-bound");
        let ws_bind_idx = ww_args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == ctx.workspace_root.to_string_lossy())
            .expect("workspace must be bound");
        assert!(home_mask_idx < tc_idx && home_mask_idx < ws_bind_idx);

        // Verify `.cargo/credentials.toml` is masked even when `.cargo` is ro-bound!
        assert!(ww_args.windows(3).any(|w| {
            w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with(".cargo/credentials.toml")
        }));
        // Verify synthetic HOME and XDG env vars are pointed inside `job_tmp/home`.
        assert!(ww_args.windows(3).any(|w| {
            w[0] == "--setenv" && w[1] == "HOME" && w[2] == synth_home.to_string_lossy()
        }));
        // Verify extra_ro_mounts, extra_rw_mounts, and secret masking inside extra_ro_mounts.
        assert!(ww_args.windows(3).any(|w| {
            w[0] == "--ro-bind" && w[1] == canon_extra_ro.to_string_lossy()
        }));
        assert!(ww_args.windows(3).any(|w| {
            w[0] == "--bind" && w[1] == canon_extra_rw.to_string_lossy()
        }));
        assert!(ww_args.windows(3).any(|w| {
            w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with("extra-ro/.env")
        }));

        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/ws/.git/hooks")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/ws/.git/config")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("/wt/.git")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with(".env.local")));
        assert!(!ww_args.iter().any(|a| a.ends_with("credentials.ts")));
        assert!(ww_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with("execd.sock")));
        let canon_state = std::fs::canonicalize(&state_real).unwrap();
        assert!(ww_args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == canon_state.to_string_lossy()));

        // Verify per-UID jobtmp parent is masked with `--tmpfs` BEFORE binding this job's isolated TMPDIR.
        let tmp_root_idx = ww_args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == job_tmp_root.to_string_lossy())
            .expect("jobtmp root must be masked with --tmpfs");
        let job_tmp_idx = ww_args
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == job_tmp.to_string_lossy())
            .expect("isolated job_tmp_dir must be bound");
        assert!(tmp_root_idx < job_tmp_idx);

        // Verify ReadOnly without job_tmp_dir has zero `--bind` flags.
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

        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            std::fs::canonicalize(&sock).unwrap(),
        );

        // 1. ReadOnly blocks writes inside workspace, blocks reading peer job TMPDIR, allows synthetic $HOME/.cache!
        let mut prep_ro = prepare_job_command(
            &ctx,
            &format!("ro-{short_id}"),
            &format!(
                "echo x > /dev/null && \
                 echo ok_ro_cache > \"$HOME/.cache/ro_test\" && cat \"$HOME/.cache/ro_test\"; \
                 (echo bad > ro.txt 2>/dev/null && echo LEAK_WS || echo BLOCKED_WS); \
                 (cat '{}' 2>/dev/null && echo LEAK_PEERTMP || echo OK_BLOCK_RO_PEERTMP)",
                peer_secret.display(),
            ),
            &ctx.workspace_root,
            SandboxTier::ReadOnly,
            false,
            None,
        )
        .unwrap();
        let tmp_ro = prep_ro.job_tmp_dir.clone();
        let out_ro = prep_ro.command.output().await.unwrap();
        let stdout_ro = String::from_utf8_lossy(&out_ro.stdout);
        assert!(stdout_ro.contains("ok_ro_cache"), "got: {stdout_ro}");
        assert!(stdout_ro.contains("BLOCKED_WS"), "got: {stdout_ro}");
        assert!(stdout_ro.contains("OK_BLOCK_RO_PEERTMP"), "got: {stdout_ro}");
        assert!(!ctx.workspace_root.join("ro.txt").exists());
        if let Some(d) = tmp_ro {
            let _ = std::fs::remove_dir_all(d);
        }

        // 2. WorkspaceWrite enforces workspace/git/secret/IPC isolation.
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
            None,
        )
        .unwrap();
        let tmp_dir = prep_ww.job_tmp_dir.clone().expect("workspace_write creates isolated job_tmp");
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
            None,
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
            None,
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

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_synthetic_home_isolates_nested_workspace_siblings_and_mounts_toolchains() {
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let base = std::env::temp_dir().join(format!("c1-synth-home-{short_id}"));
        let real_home = base.join("real_home");
        // Put workspace INSIDE `real_home` (`real_home/projects/ws`) to test the exact macOS `/Users/<op>/projects/...` topology!
        let ws = real_home.join("projects/ws");
        let ssh_dir = real_home.join(".ssh");
        let aws_dir = real_home.join(".aws");
        let docs_dir = real_home.join("Documents");
        let cargo_bin = real_home.join(".cargo/bin");
        let uv_cache = real_home.join(".cache/uv");
        let extra_ro = base.join("extra_ro_sdk");
        let extra_rw = base.join("extra_rw_out");
        let state = base.join("state");

        for dir in [
            &ws, &ssh_dir, &aws_dir, &docs_dir, &cargo_bin, &uv_cache, &extra_ro, &extra_rw, &state,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(ws.join("src.txt"), "WS_READ_OK\n").unwrap();
        std::fs::write(ws.join(".env"), "WS_ENV_SECRET\n").unwrap();
        std::fs::write(ssh_dir.join("id_ed25519"), "PRIVATE_SSH_KEY\n").unwrap();
        std::fs::write(aws_dir.join("credentials"), "AWS_CREDS\n").unwrap();
        std::fs::write(docs_dir.join("private.txt"), "PRIVATE_DOCUMENTS\n").unwrap();
        std::fs::write(cargo_bin.join("tool.txt"), "TOOLCHAIN_CARGO_OK\n").unwrap();
        std::fs::write(real_home.join(".cargo/credentials.toml"), "CRATES_IO_TOKEN\n").unwrap();
        std::fs::write(uv_cache.join("wheel.txt"), "TOOLCHAIN_UV_OK\n").unwrap();
        std::fs::write(extra_ro.join("sdk.h"), "EXTRA_RO_OK\n").unwrap();
        std::fs::write(extra_ro.join(".env"), "EXTRA_RO_SECRET\n").unwrap();

        let canon_real_home = std::fs::canonicalize(&real_home).unwrap();
        let canon_extra_ro = std::fs::canonicalize(&extra_ro).unwrap();
        let canon_extra_rw = std::fs::canonicalize(&extra_rw).unwrap();

        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        )
        .with_home_override(canon_real_home.clone());

        let caps = SandboxCapabilities {
            tier: SandboxTier::WorkspaceWrite,
            extra_ro_mounts: vec![canon_extra_ro.display().to_string()],
            extra_rw_mounts: vec![canon_extra_rw.display().to_string()],
            env_allowlist: Vec::new(),
            allowed_network_hosts: Vec::new(),
            bound_secrets: Vec::new(),
            synthetic_home: true,
            enforce_egress_proxy: false,
        };

        let script = format!(
            "pwd -P && \
             cat src.txt && \
             echo ws_wrote > ws_out.txt && cat ws_out.txt && \
             echo synth_cache_ok > \"$HOME/.cache/test\" && cat \"$HOME/.cache/test\" && \
             cat '{cargo_tool}' && \
             cat '{uv_wheel}' && \
             cat '{ro_sdk}' && \
             (echo rw_bad > '{ro_write}' 2>/dev/null && echo LEAK_EXTRA_RO_WRITE || echo OK_BLOCK_EXTRA_RO_WRITE) && \
             echo extra_rw_ok > '{rw_file}' && cat '{rw_file}' && \
             (ls '{home}' >/dev/null 2>&1 && echo LEAK_LS_HOME || echo OK_BLOCK_LS_HOME) && \
             (cat '{ssh_key}' 2>/dev/null && echo LEAK_SSH || echo OK_BLOCK_SSH) && \
             (cat '{aws_cred}' 2>/dev/null && echo LEAK_AWS || echo OK_BLOCK_AWS) && \
             (cat '{doc_priv}' 2>/dev/null && echo LEAK_DOCS || echo OK_BLOCK_DOCS) && \
             (cat '{cargo_cred}' 2>/dev/null && echo LEAK_CARGO_CRED || echo OK_BLOCK_CARGO_CRED) && \
             (cat .env 2>/dev/null && echo LEAK_WS_ENV || echo OK_BLOCK_WS_ENV) && \
             (cat '{ro_env}' 2>/dev/null && echo LEAK_RO_ENV || echo OK_BLOCK_RO_ENV)",
            cargo_tool = canon_real_home.join(".cargo/bin/tool.txt").display(),
            uv_wheel = canon_real_home.join(".cache/uv/wheel.txt").display(),
            ro_sdk = canon_extra_ro.join("sdk.h").display(),
            ro_write = canon_extra_ro.join("mutate.txt").display(),
            rw_file = canon_extra_rw.join("artifact.txt").display(),
            home = canon_real_home.display(),
            ssh_key = canon_real_home.join(".ssh/id_ed25519").display(),
            aws_cred = canon_real_home.join(".aws/credentials").display(),
            doc_priv = canon_real_home.join("Documents/private.txt").display(),
            cargo_cred = canon_real_home.join(".cargo/credentials.toml").display(),
            ro_env = canon_extra_ro.join(".env").display(),
        );

        let mut prep = prepare_job_command(
            &ctx,
            &format!("synth-{short_id}"),
            &script,
            &ctx.workspace_root,
            SandboxTier::WorkspaceWrite,
            false,
            Some(&caps),
        )
        .unwrap();
        let tmp_dir = prep.job_tmp_dir.clone().expect("job tmp created");
        let out = prep.command.output().await.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "status={:?} stdout={stdout} stderr={stderr}", out.status);
        assert!(stdout.contains("WS_READ_OK"), "got: {stdout}");
        assert!(stdout.contains("ws_wrote"), "got: {stdout}");
        assert!(stdout.contains("synth_cache_ok"), "got: {stdout}");
        assert!(stdout.contains("TOOLCHAIN_CARGO_OK"), "got: {stdout}");
        assert!(stdout.contains("TOOLCHAIN_UV_OK"), "got: {stdout}");
        assert!(stdout.contains("EXTRA_RO_OK"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_EXTRA_RO_WRITE"), "got: {stdout}");
        assert!(stdout.contains("extra_rw_ok"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_LS_HOME"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_SSH"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_AWS"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_DOCS"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_CARGO_CRED"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_WS_ENV"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_RO_ENV"), "got: {stdout}");
        assert!(tmp_dir.join("home/.cache/test").exists());

        let _ = std::fs::remove_dir_all(&tmp_dir);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_seatbelt_real_operator_home_blocks_real_home_while_allowing_nested_workspace() {
        let Ok(raw_real_home) = std::env::var("HOME") else {
            return;
        };
        let Ok(canon_real_home) = std::fs::canonicalize(&raw_real_home) else {
            return;
        };
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let Ok(canon_manifest) = std::fs::canonicalize(&manifest_dir) else {
            return;
        };
        if !canon_manifest.starts_with(&canon_real_home) {
            return;
        }
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let target_scratch = canon_manifest
            .join("../../target")
            .join(format!("c1-live-realhome-{short_id}"));
        let ws = target_scratch.join("ws");
        let state = target_scratch.join("state");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(ws.join("inside_real_home.txt"), "LIVE_WS_IN_REAL_HOME_OK\n").unwrap();

        // Notice: NO `with_home_override` — exercises actual `$HOME` (`/Users/...`) on this Mac!
        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        );
        assert!(ctx.workspace_root.starts_with(&canon_real_home));

        let script = format!(
            "pwd -P && \
             cat inside_real_home.txt && \
             echo live_write_ok > out.txt && cat out.txt && \
             echo live_synth_ok > \"$HOME/.cache/live\" && cat \"$HOME/.cache/live\" && \
             (ls '{real_home}' >/dev/null 2>&1 && echo LEAK_REAL_HOME_LS || echo OK_BLOCK_REAL_HOME_LS) && \
             (ls '{real_home}/.ssh' >/dev/null 2>&1 && echo LEAK_REAL_SSH || echo OK_BLOCK_REAL_SSH) && \
             (ls '{real_home}/Documents' >/dev/null 2>&1 && echo LEAK_REAL_DOCS || echo OK_BLOCK_REAL_DOCS)",
            real_home = canon_real_home.display(),
        );

        let mut prep = prepare_job_command(
            &ctx,
            &format!("live-home-{short_id}"),
            &script,
            &ctx.workspace_root,
            SandboxTier::WorkspaceWrite,
            false,
            None,
        )
        .unwrap();
        let tmp_dir = prep.job_tmp_dir.clone().expect("job tmp created");
        let out = prep.command.output().await.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "stdout={stdout}");
        assert!(stdout.contains("LIVE_WS_IN_REAL_HOME_OK"), "got: {stdout}");
        assert!(stdout.contains("live_write_ok"), "got: {stdout}");
        assert!(stdout.contains("live_synth_ok"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_REAL_HOME_LS"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_REAL_SSH"), "got: {stdout}");
        assert!(stdout.contains("OK_BLOCK_REAL_DOCS"), "got: {stdout}");

        let _ = std::fs::remove_dir_all(&tmp_dir);
        let _ = std::fs::remove_dir_all(&target_scratch);
    }

    #[tokio::test]
    async fn strict_env_allowlist_clears_ambient_secrets_and_enforces_immutable_scrub_floor() {
        let base = std::env::temp_dir().join(format!("c1-env-allow-{}", Uuid::new_v4()));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        );

        let mut sandboxed = Command::new("/bin/sh");
        sandboxed
            .arg("-c")
            .arg("printf '%s|%s|%s|%s|%s|%s' \"$C1_EXECD_SECRET\" \"$C1_CORE_SEED\" \"$C1_WEB_PAIR_TOKEN\" \"$OPENAI_API_KEY\" \"$UNLISTED_AMBIENT\" \"$HOME\"")
            .env("C1_EXECD_SECRET", "exec-secret")
            .env("C1_CORE_SEED", "core-seed")
            .env("C1_WEB_PAIR_TOKEN", "pair-secret")
            .env("OPENAI_API_KEY", "sk-test")
            .env("UNLISTED_AMBIENT", "should-be-cleared");
        let job_tmp = base.join("jobtmp");
        let synth_home = create_synthetic_home(&job_tmp).unwrap();
        let empty_env = BTreeMap::new();
        let spec = SandboxSpec {
            ctx: &ctx,
            tier: SandboxTier::WorkspaceWrite,
            allow_sensitive: false,
            cwd: &ctx.workspace_root,
            job_tmp_dir: Some(&job_tmp),
            synthetic_home_dir: Some(&synth_home),
            extra_ro_mounts: &[],
            extra_rw_mounts: &[],
            allow_full_network: false,
            proxy_port: None,
            proxy_ca_path: None,
            ca_bundle_path: None,
            placeholder_tokens: &[],
            env_allowlist: &[],
            injected_env: &empty_env,
        };
        apply_strict_sandbox_env(&mut sandboxed, &spec);
        let out_sb = sandboxed.output().await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out_sb.stdout),
            format!("|||||{}", synth_home.display())
        );

        let mut unsandboxed = Command::new("/bin/sh");
        unsandboxed
            .arg("-c")
            .arg("printf '%s|%s|%s|%s' \"$C1_EXECD_SECRET\" \"$C1_CORE_SEED\" \"$C1_WEB_PAIR_TOKEN\" \"$OPENAI_API_KEY\"")
            .env("C1_EXECD_SECRET", "exec-secret")
            .env("C1_CORE_SEED", "core-seed")
            .env("C1_WEB_PAIR_TOKEN", "pair-secret")
            .env("OPENAI_API_KEY", "sk-test");
        apply_unsandboxed_env_scrubbing(&mut unsandboxed);
        let out_un = unsandboxed.output().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out_un.stdout), "|||sk-test");

        // Disallowed env_allowlist entries fail closed with CapabilityKind::EnvVar!
        for bad_var in [
            "C1_EXECD_SECRET",
            "C1_CORE_KEY",
            "C1_CORE_SEED",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "ENV",
            "PROMPT_COMMAND",
        ] {
            let bad_caps = SandboxCapabilities {
                env_allowlist: vec![bad_var.to_owned()],
                ..SandboxCapabilities::default()
            };
            let err = prepare_job_command_with_backend(
                &ctx,
                SandboxBackend::Seatbelt,
                "bad-env-job",
                "echo hi",
                &ctx.workspace_root,
                SandboxTier::WorkspaceWrite,
                false,
                Some(&bad_caps),
            )
            .err()
            .expect("disallowed env_allowlist var must fail closed");
            assert_eq!(
                err.capability_denied.as_ref().map(|d| d.kind),
                Some(CapabilityKind::EnvVar)
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_argv_rejects_unsandboxed_disallowed_env_and_never_leaks_secrets_in_bwrap_argv() {
        let base = std::env::temp_dir().join(format!("c1-argv-sb-{}", Uuid::new_v4()));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        );

        let mut env_vars = BTreeMap::new();
        env_vars.insert("GITHUB_TOKEN".to_owned(), "ghp_super_secret_token_999".to_owned());
        env_vars.insert("CUSTOM_MCP_KEY".to_owned(), "custom-secret-value-123".to_owned());

        let err_unsb = prepare_argv_command_with_backend(
            &ctx,
            SandboxBackend::Seatbelt,
            "mcp-test-1",
            "/usr/bin/env",
            &[],
            &ctx.workspace_root,
            SandboxTier::Unsandboxed,
            &env_vars,
            None,
        )
        .err()
        .expect("unsandboxed stdio MCP must be rejected");
        assert_eq!(err_unsb.code, "unsandboxed_forbidden");
        assert_eq!(
            err_unsb.capability_denied.as_ref().map(|d| d.kind),
            Some(CapabilityKind::UnsandboxedExec)
        );

        let err_none = prepare_argv_command_with_backend(
            &ctx,
            SandboxBackend::None,
            "mcp-test-2",
            "/usr/bin/env",
            &[],
            &ctx.workspace_root,
            SandboxTier::ReadOnly,
            &env_vars,
            None,
        )
        .err()
        .expect("missing sandbox backend must fail closed");
        assert_eq!(err_none.code, "sandbox_unavailable");

        for bad_key in [
            "C1_EXECD_SECRET",
            "C1_CORE_SEED",
            "LD_PRELOAD",
            "LD_AUDIT",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FORCE_FLAT_NAMESPACE",
            "TMPDIR",
            "BASH_ENV",
            "PROMPT_COMMAND",
        ] {
            let mut bad_env = BTreeMap::new();
            bad_env.insert(bad_key.to_owned(), "evil".to_owned());
            let err = validate_injected_env_vars(&bad_env)
                .expect_err("disallowed env var must be rejected");
            assert!(err.contains("disallowed"), "got: {err}");
        }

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
        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        );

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
            None,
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
            stdout.contains(&format!("HOME={}/home", tmp_dir.display())),
            "got: {stdout}"
        );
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

    #[test]
    fn seatbelt_and_bwrap_proxy_routing_enforce_loopback_port_and_ca_env_injection() {
        let base = std::env::temp_dir().join(format!("c1-proxy-spec-{}", Uuid::new_v4()));
        let ws = base.join("ws");
        let state = base.join("state");
        let job_tmp = base.join("jobtmp");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let synth_home = create_synthetic_home(&job_tmp).unwrap();
        let proxy_ca = job_tmp.join("proxy-ca.pem");
        let ca_bundle = job_tmp.join("ca-bundle.pem");
        std::fs::write(&proxy_ca, "-----BEGIN CERTIFICATE-----\n").unwrap();
        std::fs::write(&ca_bundle, "-----BEGIN CERTIFICATE-----\n").unwrap();

        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        );

        let mut evil_injected = BTreeMap::new();
        evil_injected.insert("HTTPS_PROXY".to_owned(), "http://evil.invalid:9999".to_owned());
        evil_injected.insert("NO_PROXY".to_owned(), "*".to_owned());

        let placeholders = vec!["C1_PROXY_TOKEN_deadbeef1234".to_owned()];
        let spec = SandboxSpec {
            ctx: &ctx,
            tier: SandboxTier::WorkspaceWriteNet,
            allow_sensitive: false,
            cwd: &ctx.workspace_root,
            job_tmp_dir: Some(&job_tmp),
            synthetic_home_dir: Some(&synth_home),
            extra_ro_mounts: &[],
            extra_rw_mounts: &[],
            allow_full_network: false,
            proxy_port: Some(43210),
            proxy_ca_path: Some(&proxy_ca),
            ca_bundle_path: Some(&ca_bundle),
            placeholder_tokens: &placeholders,
            env_allowlist: &[],
            injected_env: &evil_injected,
        };

        // 1. Seatbelt restricts network strictly to `localhost:43210` (no `(remote ip)` even on WorkspaceWriteNet)
        //    and denies child writes to `proxy-ca.pem` / `ca-bundle.pem`.
        let sbpl = build_seatbelt_profile_from_spec(&spec).unwrap();
        assert!(
            sbpl.contains("(allow network-outbound (remote tcp \"localhost:43210\"))"),
            "got:\n{sbpl}"
        );
        assert!(
            !sbpl.contains("(remote ip)"),
            "proxy mode must NEVER allow direct `(remote ip)`:\n{sbpl}"
        );
        assert!(!sbpl.contains("(allow system-socket)"), "got:\n{sbpl}");
        assert!(sbpl.contains("(deny file-write* (literal \""));

        // 2. Bwrap omits `--unshare-net` so loopback `127.0.0.1:43210` is reachable and ro-binds CA files.
        let bwrap_args = build_bwrap_prefix_from_spec(&spec, &HashSet::new());
        assert!(
            !bwrap_args.iter().any(|a| a == "--unshare-net"),
            "proxy mode on bwrap must omit --unshare-net: {bwrap_args:?}"
        );
        assert!(
            bwrap_args
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == proxy_ca.to_string_lossy()),
            "proxy-ca.pem must be ro-bound in bwrap: {bwrap_args:?}"
        );
        assert!(
            bwrap_args
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == ca_bundle.to_string_lossy()),
            "ca-bundle.pem must be ro-bound in bwrap: {bwrap_args:?}"
        );

        // 3. Child environment receives locked proxy + CA env vars that cannot be overridden by injected_env.
        let mut cmd = Command::new("/bin/echo");
        apply_strict_sandbox_env(&mut cmd, &spec);
        let envs: BTreeMap<String, String> = cmd
            .as_std()
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        for key in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            assert_eq!(
                envs.get(key).map(String::as_str),
                Some("http://127.0.0.1:43210"),
                "mismatch for {key}"
            );
        }
        assert_eq!(envs.get("NO_PROXY").map(String::as_str), Some(""));
        assert_eq!(envs.get("no_proxy").map(String::as_str), Some(""));
        let expected_bundle = ca_bundle.display().to_string();
        for ca_key in [
            "SSL_CERT_FILE",
            "CURL_CA_BUNDLE",
            "REQUESTS_CA_BUNDLE",
            "CARGO_HTTP_CAINFO",
            "GIT_SSL_CAINFO",
        ] {
            assert_eq!(
                envs.get(ca_key).map(String::as_str),
                Some(expected_bundle.as_str()),
                "mismatch for {ca_key}"
            );
        }
        assert_eq!(
            envs.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some(proxy_ca.display().to_string().as_str())
        );
        assert_eq!(
            envs.get("C1_PROXY_TOKEN_deadbeef1234").map(String::as_str),
            Some("C1_PROXY_TOKEN_deadbeef1234")
        );

        // 4. Regression check: on Linux `bwrap`, offline tiers (`read_only`/`workspace_write`) with
        //    `enforce_egress_proxy: true` and empty `allowed_network_hosts`/`bound_secrets` MUST NOT
        //    start the loopback proxy and MUST keep `--unshare-net` enabled!
        let offline_enforce_caps = SandboxCapabilities {
            tier: SandboxTier::WorkspaceWrite,
            enforce_egress_proxy: true,
            ..SandboxCapabilities::default()
        };
        assert!(!should_start_egress_proxy_for_backend(
            SandboxBackend::Bwrap,
            SandboxTier::WorkspaceWrite,
            Some(&offline_enforce_caps)
        ));
        assert!(!should_start_egress_proxy_for_backend(
            SandboxBackend::Bwrap,
            SandboxTier::ReadOnly,
            Some(&offline_enforce_caps)
        ));
        let offline_bwrap_spec = SandboxSpec {
            ctx: &ctx,
            tier: SandboxTier::WorkspaceWrite,
            allow_sensitive: false,
            cwd: &ctx.workspace_root,
            job_tmp_dir: Some(&job_tmp),
            synthetic_home_dir: Some(&synth_home),
            extra_ro_mounts: &[],
            extra_rw_mounts: &[],
            allow_full_network: false,
            proxy_port: None,
            proxy_ca_path: None,
            ca_bundle_path: None,
            placeholder_tokens: &[],
            env_allowlist: &[],
            injected_env: &BTreeMap::new(),
        };
        let offline_bwrap_args = build_bwrap_prefix_from_spec(&offline_bwrap_spec, &HashSet::new());
        assert!(
            offline_bwrap_args.iter().any(|a| a == "--unshare-net"),
            "offline Linux bwrap MUST retain --unshare-net: {offline_bwrap_args:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn env_key_sbpl_path_and_extra_mount_validators_are_strict() {
        // is_valid_env_key exact length (0, 128, 129) and character class boundaries.
        assert!(!is_valid_env_key(""));
        assert!(is_valid_env_key(&"A".repeat(128)));
        assert!(!is_valid_env_key(&"A".repeat(129)));
        assert!(is_valid_env_key("_VALID_KEY_9"));
        assert!(!is_valid_env_key("9INVALID"));
        assert!(!is_valid_env_key("BAD-KEY"));
        assert!(validate_env_key_allowed("9INVALID").is_err());

        // validate_sbpl_path rejects \0, \n, \r individually.
        assert!(validate_sbpl_path(Path::new("/tmp/safe/path")).is_ok());
        assert!(validate_sbpl_path(Path::new("/tmp/bad\0path")).is_err());
        assert!(validate_sbpl_path(Path::new("/tmp/bad\npath")).is_err());
        assert!(validate_sbpl_path(Path::new("/tmp/bad\rpath")).is_err());

        // validate_extra_mounts rejects control chars, relative paths, C1 state dirs, and sensitive leaves unless allow_sensitive.
        let base = std::env::temp_dir().join(format!("c1-extra-mount-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let state = base.join("state");
        let ok_dir = base.join("extra-ok");
        let env_file = base.join(".env");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&ok_dir).unwrap();
        std::fs::write(&env_file, "SECRET=1").unwrap();

        let ctx = SandboxContext::new(
            std::fs::canonicalize(&ws).unwrap(),
            std::fs::canonicalize(&state).unwrap(),
            state.join("execd.sock"),
        );

        for bad in ["", "/tmp/a\0b", "/tmp/a\nb", "/tmp/a\rb"] {
            let err_ro = validate_extra_mounts(&ctx, &[bad.to_owned()], false, false).unwrap_err();
            assert_eq!(err_ro.capability_denied.unwrap().kind, CapabilityKind::FsRead);
            assert!(err_ro.message.contains("invalid extra mount path"), "msg: {}", err_ro.message);
            let err_rw = validate_extra_mounts(&ctx, &[bad.to_owned()], true, false).unwrap_err();
            assert_eq!(err_rw.capability_denied.unwrap().kind, CapabilityKind::FsWrite);
        }
        let rel_err = validate_extra_mounts(&ctx, &["relative/path".to_owned()], false, false).unwrap_err();
        assert!(rel_err.message.contains("must be absolute"));
        // Protected C1 state dir rejected even when allow_sensitive=true.
        let state_err =
            validate_extra_mounts(&ctx, &[state.display().to_string()], false, true).unwrap_err();
        assert_eq!(state_err.capability_denied.unwrap().kind, CapabilityKind::SecretPath);
        // Sensitive `.env` leaf rejected when allow_sensitive=false, permitted when allow_sensitive=true.
        let env_err =
            validate_extra_mounts(&ctx, &[env_file.display().to_string()], false, false)
                .unwrap_err();
        assert_eq!(env_err.capability_denied.unwrap().kind, CapabilityKind::SecretPath);
        assert!(
            validate_extra_mounts(&ctx, &[env_file.display().to_string()], false, true).is_ok()
        );
        // Normal extra mount succeeds.
        assert!(
            validate_extra_mounts(&ctx, &[ok_dir.display().to_string()], true, false).is_ok()
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
