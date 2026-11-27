//! Pure Ed25519 (`c1.ticket/1`) actor-managed client for `c1-execd`.
//!
//! Supports direct `UnixRpcConnector` sockets, local `attach:///path/to/sock?bin=...` stdio
//! bridges, and remote `ssh://[user@]host[:port]/path/to/sock?bin=...` bridges with `0700`
//! `ControlMaster=auto` socket directory validation, automatic `Hello` handshake caching and
//! transparent reconnect on transport drop, and structured `CapabilityDenied` propagation.

use std::fmt;
use std::future::Future;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;

use c1_proto::browser::{BrowserOpRequest, BrowserOpResponse};
use c1_proto::exec::{
    CapabilityDenied, ExecRequest, ExecResponse, FsListEntry, FsSearchMatch, JobRecord, JobState,
    SandboxCapabilities, SandboxTier,
};
use c1_proto::identity::{ComponentKeypair, ComponentPublicKey};
use c1_proto::ticket::{
    DEFAULT_EXEC_TICKET_TTL_MS, DEFAULT_FS_TICKET_TTL_MS, TicketClaims, TicketSigner, bool_field,
    digest_fields, opt_bool_field, opt_str_field, opt_u32_field, opt_u64_field,
};
use c1_proto::transport::{
    BoundedJsonReader, DEFAULT_MAX_FRAME_BYTES, JsonLineWriter, RpcConnection, RpcConnector,
    RpcFrameError, UnixRpcConnector,
};
use rpi_foundation::AbortSignal;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::shared::{
    BoxFuture, StdioMcpEvent, StdioMcpSessionHandle, StdioMcpSpawner, StdioMcpStartRequest,
};

pub fn parse_sandbox_tier(raw: Option<&str>) -> Option<SandboxTier> {
    match raw {
        None => Some(SandboxTier::WorkspaceWrite),
        Some("read_only") => Some(SandboxTier::ReadOnly),
        Some("workspace_write") => Some(SandboxTier::WorkspaceWrite),
        Some("workspace_write_net") => Some(SandboxTier::WorkspaceWriteNet),
        Some("unsandboxed") => Some(SandboxTier::Unsandboxed),
        Some(_) => None,
    }
}

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                char::from(bytes[idx + 1]).to_digit(16),
                char::from(bytes[idx + 2]).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_ssh_remote_socket(endpoint: &str) -> Option<String> {
    if !endpoint.starts_with("ssh://") {
        return None;
    }
    let parsed = Url::parse(endpoint).ok()?;
    let decoded = percent_decode_path(parsed.path());
    if decoded.starts_with('/') {
        Some(decoded)
    } else {
        None
    }
}

fn is_safe_ssh_part(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with('-')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_remote_bin(bin: &str) -> bool {
    !bin.is_empty()
        && !bin.starts_with('-')
        && !bin.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&'
                        | '|'
                        | '`'
                        | '$'
                        | '<'
                        | '>'
                        | '\\'
                        | '\''
                        | '"'
                        | '\0'
                        | '\r'
                        | '\n'
                )
        })
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn resolve_ssh_control_args() -> Vec<String> {
    let uid = rustix::process::geteuid().as_raw();
    let candidate = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(xdg) if !xdg.is_empty() && xdg.len() <= 45 => PathBuf::from(xdg).join("c1-ssh"),
        _ => PathBuf::from(format!("/tmp/c1-ssh-{uid}")),
    };
    if std::fs::create_dir_all(&candidate).is_err() {
        return Vec::new();
    }
    if std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o700)).is_err() {
        return Vec::new();
    }
    let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != uid
        || (meta.mode() & 0o777) != 0o700
    {
        return Vec::new();
    }
    vec![
        "-o".to_owned(),
        "ControlMaster=auto".to_owned(),
        "-o".to_owned(),
        "ControlPersist=30".to_owned(),
        "-o".to_owned(),
        format!("ControlPath={}/%C", candidate.display()),
    ]
}

/// Structured error surfaced by `ExecClient`, preserving optional `CapabilityDenied` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecClientError {
    pub code: String,
    pub message: String,
    pub capability_denied: Option<Box<CapabilityDenied>>,
}

impl ExecClientError {
    pub fn transport(message: impl Into<String>) -> Self {
        Self {
            code: "transport".to_owned(),
            message: message.into(),
            capability_denied: None,
        }
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        Self {
            code: "protocol".to_owned(),
            message: message.into(),
            capability_denied: None,
        }
    }

    pub fn from_exec_error(
        op: &str,
        code: String,
        message: String,
        capability_denied: Option<CapabilityDenied>,
    ) -> Self {
        Self {
            message: format!("execd {op} failed ({code}): {message}"),
            code,
            capability_denied: capability_denied.map(Box::new),
        }
    }

    pub fn capability_denied(&self) -> Option<&CapabilityDenied> {
        self.capability_denied.as_deref()
    }
}

impl fmt::Display for ExecClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExecClientError {}

/// Verified `HelloOk` executor session metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecHelloInfo {
    pub protocol: String,
    pub executor_id: String,
    pub generation: String,
    pub workspace_root: String,
    pub sandbox_backend: String,
    pub executor_pubkey: Option<ComponentPublicKey>,
    pub browser_available: bool,
}

pub type BoxAsyncRead = Pin<Box<dyn AsyncRead + Send>>;
pub type BoxAsyncWrite = Pin<Box<dyn AsyncWrite + Send>>;

/// Injectable transport opener for deterministic simulation testing (bypasses Unix/SSH sockets
/// while preserving 100% of `ExecClient`'s handshake, Ed25519 signing, reconnect, and retry logic).
pub type ExecStreamOpener = Arc<
    dyn Fn(&str) -> BoxFuture<Result<(BoxAsyncRead, BoxAsyncWrite), ExecClientError>> + Send + Sync,
>;

struct ExecTransportStream {
    reader: BoundedJsonReader<BoxAsyncRead>,
    writer: JsonLineWriter<BoxAsyncWrite>,
    _child: Option<Child>,
}

impl ExecTransportStream {
    async fn send(&mut self, req: &ExecRequest) -> Result<(), RpcFrameError> {
        self.writer.send_json(req).await
    }

    async fn recv(&mut self) -> Result<Option<ExecResponse>, RpcFrameError> {
        self.reader.recv_json().await
    }
}

fn spawn_stdio_bridge(
    program: &str,
    args: &[String],
) -> Result<ExecTransportStream, ExecClientError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| {
        ExecClientError::transport(format!(
            "failed to spawn execd stdio bridge ({program}): {e}"
        ))
    })?;
    let Some(stdin) = child.stdin.take() else {
        return Err(ExecClientError::transport(
            "failed to capture bridge stdin".to_owned(),
        ));
    };
    let Some(stdout) = child.stdout.take() else {
        return Err(ExecClientError::transport(
            "failed to capture bridge stdout".to_owned(),
        ));
    };
    let reader_box: BoxAsyncRead = Box::pin(stdout);
    let writer_box: BoxAsyncWrite = Box::pin(stdin);
    Ok(ExecTransportStream {
        reader: BoundedJsonReader::new(reader_box, DEFAULT_MAX_FRAME_BYTES),
        writer: JsonLineWriter::new(writer_box),
        _child: Some(child),
    })
}

async fn open_exec_stream(endpoint: &str) -> Result<ExecTransportStream, ExecClientError> {
    if endpoint.starts_with("ssh://") {
        let parsed = Url::parse(endpoint)
            .map_err(|e| ExecClientError::transport(format!("invalid SSH endpoint URL: {e}")))?;
        let host = parsed.host_str().unwrap_or("");
        if !is_safe_ssh_part(host) {
            return Err(ExecClientError::transport(format!(
                "Invalid SSH endpoint host: {host}"
            )));
        }
        let user = parsed.username();
        if !user.is_empty() && !is_safe_ssh_part(user) {
            return Err(ExecClientError::transport(format!(
                "Invalid SSH endpoint user: {user}"
            )));
        }
        let remote_socket = percent_decode_path(parsed.path());
        if !remote_socket.starts_with('/')
            || remote_socket.contains('\0')
            || remote_socket.contains('\r')
            || remote_socket.contains('\n')
        {
            return Err(ExecClientError::transport(format!(
                "SSH endpoint URL must include an absolute remote socket path: {endpoint}"
            )));
        }
        let bin = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "bin").then(|| v.into_owned()))
            .unwrap_or_else(|| "c1-execd".to_owned());
        if !is_safe_remote_bin(&bin) {
            return Err(ExecClientError::transport(format!(
                "Invalid remote c1-execd binary path: {bin}"
            )));
        }
        let target = if user.is_empty() {
            host.to_owned()
        } else {
            format!("{user}@{host}")
        };
        let remote_cmd = format!(
            "{} attach --socket {}",
            shell_single_quote(&bin),
            shell_single_quote(&remote_socket)
        );
        let mut args = vec![
            "-T".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ConnectTimeout=10".to_owned(),
        ];
        args.extend(resolve_ssh_control_args());
        if let Some(port) = parsed.port() {
            args.push("-p".to_owned());
            args.push(port.to_string());
        }
        args.push("--".to_owned());
        args.push(target);
        args.push(remote_cmd);
        return spawn_stdio_bridge("ssh", &args);
    }

    if endpoint.starts_with("attach://") {
        let parsed = Url::parse(endpoint).map_err(|e| {
            ExecClientError::transport(format!("invalid attach:// endpoint URL: {e}"))
        })?;
        let socket_path = percent_decode_path(parsed.path());
        if !socket_path.starts_with('/') {
            return Err(ExecClientError::transport(format!(
                "attach:// endpoint requires an absolute socket path: {endpoint}"
            )));
        }
        let bin = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "bin").then(|| v.into_owned()))
            .unwrap_or_else(|| "c1-execd".to_owned());
        let args = vec!["attach".to_owned(), "--socket".to_owned(), socket_path];
        return spawn_stdio_bridge(&bin, &args);
    }

    let unix_path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
    let connector = UnixRpcConnector::new(Path::new(unix_path));
    let conn = connector.connect().await.map_err(|e| {
        ExecClientError::transport(format!(
            "failed to connect to execd socket {unix_path}: {e}"
        ))
    })?;
    let (_peer, read_half, write_half) = conn.into_split();
    let reader_box: BoxAsyncRead = Box::pin(read_half);
    let writer_box: BoxAsyncWrite = Box::pin(write_half);
    Ok(ExecTransportStream {
        reader: BoundedJsonReader::new(reader_box, DEFAULT_MAX_FRAME_BYTES),
        writer: JsonLineWriter::new(writer_box),
        _child: None,
    })
}

async fn perform_hello_handshake(
    stream: &mut ExecTransportStream,
) -> Result<ExecHelloInfo, ExecClientError> {
    stream
        .send(&ExecRequest::Hello)
        .await
        .map_err(|e| ExecClientError::transport(format!("failed to send hello: {e}")))?;
    match stream.recv().await {
        Ok(Some(ExecResponse::HelloOk {
            protocol,
            executor_id,
            generation,
            workspace_root,
            sandbox_backend,
            executor_pubkey,
            browser_available,
        })) => {
            let parsed_pub = match executor_pubkey {
                Some(ref raw) if !raw.trim().is_empty() => {
                    Some(ComponentPublicKey::from_hex(raw).map_err(|e| {
                        ExecClientError::protocol(format!("invalid executor_pubkey: {e}"))
                    })?)
                }
                _ => None,
            };
            Ok(ExecHelloInfo {
                protocol,
                executor_id,
                generation,
                workspace_root,
                sandbox_backend,
                executor_pubkey: parsed_pub,
                browser_available,
            })
        }
        Ok(Some(ExecResponse::Error {
            code,
            message,
            capability_denied,
        })) => Err(ExecClientError::from_exec_error(
            "hello",
            code,
            message,
            capability_denied,
        )),
        Ok(Some(other)) => Err(ExecClientError::protocol(format!(
            "unexpected hello response: {other:?}"
        ))),
        Ok(None) => Err(ExecClientError::transport(
            "execd closed connection before hello_ok",
        )),
        Err(err) => Err(ExecClientError::transport(format!(
            "failed reading hello_ok: {err}"
        ))),
    }
}

type BuildSignedRequestFn = Box<
    dyn Fn(&ExecHelloInfo, &TicketSigner) -> Result<ExecRequest, ExecClientError> + Send + Sync,
>;

enum ExecActorCmd {
    Hello {
        force_reconnect: bool,
        reply: oneshot::Sender<Result<ExecHelloInfo, ExecClientError>>,
    },
    Unary {
        expected_hello: Option<Box<ExecHelloInfo>>,
        allow_reconnect_retry: bool,
        build_req: BuildSignedRequestFn,
        reply: oneshot::Sender<Result<(ExecHelloInfo, ExecResponse), ExecClientError>>,
    },
}

fn verify_expected_hello(
    expected: Option<&ExecHelloInfo>,
    live: &ExecHelloInfo,
) -> Result<(), ExecClientError> {
    if let Some(exp) = expected
        && (exp.executor_id != live.executor_id
            || exp.generation != live.generation
            || exp.workspace_root != live.workspace_root)
    {
        return Err(ExecClientError {
            code: "executor_mismatch".to_owned(),
            message: format!(
                "executor identity changed (expected {}@{}, got {}@{})",
                exp.executor_id, exp.generation, live.executor_id, live.generation
            ),
            capability_denied: None,
        });
    }
    Ok(())
}

async fn open_exec_stream_with_opener(
    endpoint: &str,
    opener: Option<&ExecStreamOpener>,
) -> Result<ExecTransportStream, ExecClientError> {
    if let Some(custom) = opener {
        let (reader_box, writer_box) = custom(endpoint).await?;
        return Ok(ExecTransportStream {
            reader: BoundedJsonReader::new(reader_box, DEFAULT_MAX_FRAME_BYTES),
            writer: JsonLineWriter::new(writer_box),
            _child: None,
        });
    }
    open_exec_stream(endpoint).await
}

async fn ensure_connected<'a>(
    endpoint: &str,
    opener: Option<&ExecStreamOpener>,
    slot: &'a mut Option<(ExecTransportStream, ExecHelloInfo)>,
) -> Result<&'a mut (ExecTransportStream, ExecHelloInfo), ExecClientError> {
    if slot.is_none() {
        let mut stream = open_exec_stream_with_opener(endpoint, opener).await?;
        let hello = perform_hello_handshake(&mut stream).await?;
        *slot = Some((stream, hello));
    }
    match slot.as_mut() {
        Some(pair) => Ok(pair),
        None => Err(ExecClientError::transport(
            "failed to establish execd connection",
        )),
    }
}

fn spawn_exec_actor(
    endpoint: String,
    signer: TicketSigner,
    opener: Option<ExecStreamOpener>,
) -> mpsc::UnboundedSender<ExecActorCmd> {
    let (tx, mut rx) = mpsc::unbounded_channel::<ExecActorCmd>();
    tokio::spawn(async move {
        let mut active: Option<(ExecTransportStream, ExecHelloInfo)> = None;

        while let Some(cmd) = rx.recv().await {
            match cmd {
                ExecActorCmd::Hello {
                    force_reconnect,
                    reply,
                } => {
                    if force_reconnect {
                        active = None;
                    }
                    // Always probe liveness on cached connection with a real `Hello` roundtrip
                    // so executor restarts (`generation` changes) are detected immediately!
                    let res = if let Some((ref mut stream, ref mut cached_hello)) = active {
                        match perform_hello_handshake(stream).await {
                            Ok(fresh) => {
                                *cached_hello = fresh.clone();
                                Ok(fresh)
                            }
                            Err(_) => {
                                active = None;
                                ensure_connected(&endpoint, opener.as_ref(), &mut active)
                                    .await
                                    .map(|(_, h)| h.clone())
                            }
                        }
                    } else {
                        ensure_connected(&endpoint, opener.as_ref(), &mut active)
                            .await
                            .map(|(_, h)| h.clone())
                    };
                    let _ = reply.send(res);
                }
                ExecActorCmd::Unary {
                    expected_hello,
                    allow_reconnect_retry,
                    build_req,
                    reply,
                } => {
                    let had_cached_conn = active.is_some();
                    let first_attempt = async {
                        let (stream, hello) =
                            ensure_connected(&endpoint, opener.as_ref(), &mut active)
                                .await
                                .map_err(|e| (false, e))?;
                        verify_expected_hello(expected_hello.as_deref(), hello)
                            .map_err(|e| (false, e))?;
                        let req = build_req(hello, &signer).map_err(|e| (false, e))?;
                        if let Err(err) = stream.send(&req).await {
                            return Err((true, ExecClientError::transport(err.to_string())));
                        }
                        match stream.recv().await {
                            Ok(Some(resp)) => Ok((hello.clone(), resp)),
                            Ok(None) => Err((
                                true,
                                ExecClientError::transport(
                                    "execd transport closed without response",
                                ),
                            )),
                            Err(RpcFrameError::Io(io_err)) => {
                                Err((true, ExecClientError::transport(io_err.to_string())))
                            }
                            Err(other) => {
                                Err((false, ExecClientError::protocol(other.to_string())))
                            }
                        }
                    }
                    .await;

                    let final_res = match first_attempt {
                        Ok(ok_pair) => Ok(ok_pair),
                        Err((transport_dropped, err)) => {
                            active = None;
                            if had_cached_conn && transport_dropped && allow_reconnect_retry {
                                async {
                                    let (stream, hello) =
                                        ensure_connected(&endpoint, opener.as_ref(), &mut active)
                                            .await?;
                                    verify_expected_hello(expected_hello.as_deref(), hello)?;
                                    let req = build_req(hello, &signer)?;
                                    stream
                                        .send(&req)
                                        .await
                                        .map_err(|e| ExecClientError::transport(e.to_string()))?;
                                    match stream.recv().await {
                                        Ok(Some(resp)) => Ok((hello.clone(), resp)),
                                        Ok(None) => Err(ExecClientError::transport(
                                            "execd transport closed without response on reconnect",
                                        )),
                                        Err(e) => Err(ExecClientError::transport(e.to_string())),
                                    }
                                }
                                .await
                                .inspect_err(|_| {
                                    active = None;
                                })
                            } else {
                                Err(err)
                            }
                        }
                    };

                    let _ = reply.send(final_res);
                }
            }
        }
    });
    tx
}

#[derive(Debug, Clone)]
pub struct JobStartParams {
    pub project_id: String,
    pub epoch: u64,
    pub idempotency_key: String,
    pub command: String,
    pub cwd: Option<String>,
    pub sandbox: SandboxTier,
    pub timeout_ms: Option<u64>,
    pub allow_sensitive: bool,
    pub capabilities: Option<SandboxCapabilities>,
    pub expected_hello: Option<ExecHelloInfo>,
}

#[derive(Debug, Clone)]
pub struct JobStartOutcome {
    pub job: JobRecord,
    pub deduplicated: bool,
    pub hello: ExecHelloInfo,
}

#[derive(Debug, Clone)]
pub struct JobCancelParams {
    pub project_id: String,
    pub epoch: u64,
    pub job_id: String,
    pub idempotency_key: String,
    pub expected_hello: Option<ExecHelloInfo>,
}

#[derive(Debug, Clone)]
pub struct JobCancelOutcome {
    pub state: JobState,
    pub cancel_requested: bool,
}

#[derive(Debug, Clone)]
pub struct JobAttachParams {
    pub job_id: String,
    pub epoch: u64,
    pub cursor: u64,
    pub signal: Option<AbortSignal>,
}

#[derive(Debug, Clone)]
pub struct FsReadParams {
    pub project_id: String,
    pub epoch: u64,
    pub path: String,
    pub offset: Option<u64>,
    pub limit: Option<u64>,
    pub hashline: Option<bool>,
    pub allow_sensitive: bool,
    pub expected_hello: Option<ExecHelloInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsReadSliceOutcome {
    pub path: String,
    pub content: String,
    pub total_lines: u64,
    pub start_line: u64,
    pub end_line: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct FsWriteParams {
    pub project_id: String,
    pub epoch: u64,
    pub path: String,
    pub content: String,
    pub allow_sensitive: bool,
    pub expected_hello: Option<ExecHelloInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsWriteOutcome {
    pub path: String,
    pub bytes_written: u64,
}

#[derive(Debug, Clone)]
pub struct FsEditRequestParams {
    pub project_id: String,
    pub epoch: u64,
    pub path: String,
    pub start_line: Option<u64>,
    pub start_hash: Option<String>,
    pub end_line: Option<u64>,
    pub end_hash: Option<String>,
    pub old_text: Option<String>,
    pub new_text: String,
    pub replace_all: Option<bool>,
    pub allow_sensitive: bool,
    pub expected_hello: Option<ExecHelloInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEditOutcome {
    pub path: String,
    pub mode_used: String,
    pub replacements: u64,
    pub bytes_written: u64,
    pub diff_preview: String,
}

#[derive(Debug, Clone)]
pub struct FsListParams {
    pub project_id: String,
    pub epoch: u64,
    pub path: Option<String>,
    pub max_depth: Option<u32>,
    pub include_hidden: Option<bool>,
    pub limit: Option<u32>,
    pub allow_sensitive: bool,
    pub expected_hello: Option<ExecHelloInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsListOutcome {
    pub path: String,
    pub entries: Vec<FsListEntry>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct FsSearchParams {
    pub project_id: String,
    pub epoch: u64,
    pub query: String,
    pub path: Option<String>,
    pub case_sensitive: Option<bool>,
    pub file_pattern: Option<String>,
    pub limit: Option<u32>,
    pub allow_sensitive: bool,
    pub expected_hello: Option<ExecHelloInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsSearchOutcome {
    pub query: String,
    pub matches: Vec<FsSearchMatch>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct BrowserOpParams {
    pub project_id: String,
    pub epoch: u64,
    pub idempotency_key: String,
    pub request: BrowserOpRequest,
    pub expected_hello: Option<ExecHelloInfo>,
}

/// Actor-managed Ed25519 `ExecClient` for local or remote `c1-execd` instances.
#[derive(Clone)]
pub struct ExecClient {
    endpoint: String,
    signer: TicketSigner,
    opener: Option<ExecStreamOpener>,
    tx: mpsc::UnboundedSender<ExecActorCmd>,
}

impl fmt::Debug for ExecClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecClient")
            .field("endpoint", &self.endpoint)
            .field("core_pubkey", &self.signer.public_key().to_hex())
            .finish()
    }
}

impl ExecClient {
    pub fn new(endpoint: impl Into<String>, keypair: ComponentKeypair) -> Self {
        let ep = endpoint.into();
        let signer = TicketSigner::new(keypair);
        let tx = spawn_exec_actor(ep.clone(), signer.clone(), None);
        Self {
            endpoint: ep,
            signer,
            opener: None,
            tx,
        }
    }

    pub fn from_signer(endpoint: impl Into<String>, signer: TicketSigner) -> Self {
        let ep = endpoint.into();
        let tx = spawn_exec_actor(ep.clone(), signer.clone(), None);
        Self {
            endpoint: ep,
            signer,
            opener: None,
            tx,
        }
    }

    pub fn with_stream_opener(
        endpoint: impl Into<String>,
        signer: TicketSigner,
        opener: ExecStreamOpener,
    ) -> Self {
        let ep = endpoint.into();
        let tx = spawn_exec_actor(ep.clone(), signer.clone(), Some(Arc::clone(&opener)));
        Self {
            endpoint: ep,
            signer,
            opener: Some(opener),
            tx,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn core_public_key(&self) -> ComponentPublicKey {
        self.signer.public_key()
    }

    pub fn sign_ticket(&self, claims: &TicketClaims<'_>) -> Result<String, ExecClientError> {
        self.signer
            .try_sign(claims)
            .map_err(ExecClientError::protocol)
    }

    pub async fn hello(&self) -> Result<ExecHelloInfo, ExecClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ExecActorCmd::Hello {
                force_reconnect: false,
                reply: tx,
            })
            .map_err(|_| ExecClientError::transport("ExecClient actor closed"))?;
        rx.await
            .map_err(|_| ExecClientError::transport("ExecClient actor dropped reply"))?
    }

    pub async fn reconnect(&self) -> Result<ExecHelloInfo, ExecClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ExecActorCmd::Hello {
                force_reconnect: true,
                reply: tx,
            })
            .map_err(|_| ExecClientError::transport("ExecClient actor closed"))?;
        rx.await
            .map_err(|_| ExecClientError::transport("ExecClient actor dropped reply"))?
    }

    async fn call_unary(
        &self,
        expected_hello: Option<ExecHelloInfo>,
        allow_reconnect_retry: bool,
        build_req: impl Fn(&ExecHelloInfo, &TicketSigner) -> Result<ExecRequest, ExecClientError>
        + Send
        + Sync
        + 'static,
    ) -> Result<(ExecHelloInfo, ExecResponse), ExecClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ExecActorCmd::Unary {
                expected_hello: expected_hello.map(Box::new),
                allow_reconnect_retry,
                build_req: Box::new(build_req),
                reply: tx,
            })
            .map_err(|_| ExecClientError::transport("ExecClient actor closed"))?;
        rx.await
            .map_err(|_| ExecClientError::transport("ExecClient actor dropped reply"))?
    }

    pub async fn job_start(
        &self,
        params: JobStartParams,
    ) -> Result<JobStartOutcome, ExecClientError> {
        let expected = params.expected_hello.clone();
        // `job_start` is deduplicated by `idempotency_key` inside `c1-execd`, so reconnecting an idle
        // dropped transport is safe!
        let (hello, resp) = self
            .call_unary(expected, true, move |live_hello, signer| {
                let cwd_field = opt_str_field(params.cwd.as_deref());
                let timeout_field = opt_u64_field(params.timeout_ms);
                let digest = digest_fields(&[
                    "job.start",
                    &params.command,
                    &cwd_field,
                    params.sandbox.as_str(),
                    &timeout_field,
                    bool_field(params.allow_sensitive),
                ]);
                let cap_digest = params
                    .capabilities
                    .as_ref()
                    .map(SandboxCapabilities::digest);
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &params.project_id,
                        epoch: params.epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "job.start",
                        idempotency_key: &params.idempotency_key,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_EXEC_TICKET_TTL_MS),
                        capabilities_digest: cap_digest.as_deref(),
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::JobStart {
                    project_id: params.project_id.clone(),
                    epoch: params.epoch,
                    idempotency_key: params.idempotency_key.clone(),
                    ticket,
                    command: params.command.clone(),
                    cwd: params.cwd.clone(),
                    sandbox: params.sandbox,
                    timeout_ms: params.timeout_ms,
                    allow_sensitive: params.allow_sensitive,
                    capabilities: params.capabilities.clone(),
                })
            })
            .await?;

        match resp {
            ExecResponse::JobStarted { job, deduplicated } => Ok(JobStartOutcome {
                job,
                deduplicated,
                hello,
            }),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "job.start",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected job.start response: {other:?}"
            ))),
        }
    }

    pub async fn job_status(&self, job_id: &str) -> Result<JobRecord, ExecClientError> {
        let jid = job_id.to_owned();
        let (_, resp) = self
            .call_unary(None, true, move |_, _| {
                Ok(ExecRequest::JobStatus {
                    job_id: jid.clone(),
                })
            })
            .await?;

        match resp {
            ExecResponse::JobStatusOk { job } => Ok(job),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "job.status",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected job.status response: {other:?}"
            ))),
        }
    }

    pub async fn job_cancel(
        &self,
        params: JobCancelParams,
    ) -> Result<JobCancelOutcome, ExecClientError> {
        let expected = params.expected_hello.clone();
        let (_, resp) = self
            .call_unary(expected, true, move |live_hello, signer| {
                let digest = digest_fields(&["job.cancel", &params.job_id]);
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &params.project_id,
                        epoch: params.epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "job.cancel",
                        idempotency_key: &params.idempotency_key,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_FS_TICKET_TTL_MS),
                        capabilities_digest: None,
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::JobCancel {
                    job_id: params.job_id.clone(),
                    epoch: params.epoch,
                    ticket,
                })
            })
            .await?;

        match resp {
            ExecResponse::JobCancelAck {
                state,
                cancel_requested,
                ..
            } => Ok(JobCancelOutcome {
                state,
                cancel_requested,
            }),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "job.cancel",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected job.cancel response: {other:?}"
            ))),
        }
    }

    /// Streams stdout/stderr chunks starting at `params.cursor` until `JobDone`.
    /// Aborting `params.signal` drops the attach transport WITHOUT cancelling the remote job.
    pub async fn job_attach<F, Fut>(
        &self,
        params: JobAttachParams,
        mut on_chunk: F,
    ) -> Result<JobRecord, ExecClientError>
    where
        F: FnMut(u64, String) -> Fut,
        Fut: Future<Output = ()>,
    {
        if let Some(ref sig) = params.signal
            && let Err(aborted) = sig.check()
        {
            return Err(ExecClientError {
                code: "aborted".to_owned(),
                message: aborted.reason,
                capability_denied: None,
            });
        }

        let mut stream =
            open_exec_stream_with_opener(&self.endpoint, self.opener.as_ref()).await?;
        stream
            .send(&ExecRequest::JobAttach {
                job_id: params.job_id.clone(),
                epoch: params.epoch,
                cursor: params.cursor,
            })
            .await
            .map_err(|e| ExecClientError::transport(format!("failed to send job_attach: {e}")))?;

        loop {
            let next_frame = if let Some(ref sig) = params.signal {
                tokio::select! {
                    biased;
                    aborted = sig.cancelled() => {
                        return Err(ExecClientError {
                            code: "aborted".to_owned(),
                            message: aborted.reason,
                            capability_denied: None,
                        });
                    }
                    frame = stream.recv() => frame,
                }
            } else {
                stream.recv().await
            };

            match next_frame {
                Ok(Some(ExecResponse::JobChunk { offset, data, .. })) => {
                    on_chunk(offset, data).await;
                }
                Ok(Some(ExecResponse::JobDone { job })) => {
                    return Ok(job);
                }
                Ok(Some(ExecResponse::Error {
                    code,
                    message,
                    capability_denied,
                })) => {
                    return Err(ExecClientError::from_exec_error(
                        "job.attach",
                        code,
                        message,
                        capability_denied,
                    ));
                }
                Ok(Some(other)) => {
                    return Err(ExecClientError::protocol(format!(
                        "unexpected job.attach frame: {other:?}"
                    )));
                }
                Ok(None) => {
                    return Err(ExecClientError::transport(
                        "execd transport closed before job_done",
                    ));
                }
                Err(err) => {
                    return Err(ExecClientError::transport(format!(
                        "execd job_attach read failed: {err}"
                    )));
                }
            }
        }
    }

    pub async fn fs_read(&self, mut params: FsReadParams) -> Result<String, ExecClientError> {
        params.offset = None;
        params.limit = None;
        params.hashline = None;
        let slice = self.fs_read_slice(params).await?;
        Ok(slice.content)
    }

    pub async fn fs_read_slice(
        &self,
        params: FsReadParams,
    ) -> Result<FsReadSliceOutcome, ExecClientError> {
        let expected = params.expected_hello.clone();
        let (_, resp) = self
            .call_unary(expected, true, move |live_hello, signer| {
                let offset_field = opt_u64_field(params.offset);
                let limit_field = opt_u64_field(params.limit);
                let digest = digest_fields(&[
                    "fs.read",
                    &params.path,
                    &offset_field,
                    &limit_field,
                    opt_bool_field(params.hashline),
                    bool_field(params.allow_sensitive),
                ]);
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &params.project_id,
                        epoch: params.epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "fs.read",
                        idempotency_key: &params.path,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_FS_TICKET_TTL_MS),
                        capabilities_digest: None,
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::FsRead {
                    project_id: params.project_id.clone(),
                    epoch: params.epoch,
                    ticket,
                    path: params.path.clone(),
                    offset: params.offset,
                    limit: params.limit,
                    hashline: params.hashline,
                    allow_sensitive: params.allow_sensitive,
                })
            })
            .await?;

        match resp {
            ExecResponse::FsReadOk {
                path,
                content,
                total_lines,
                start_line,
                end_line,
                truncated,
            } => Ok(FsReadSliceOutcome {
                path,
                content,
                total_lines,
                start_line,
                end_line,
                truncated,
            }),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "fs.read",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected fs.read response: {other:?}"
            ))),
        }
    }

    pub async fn fs_write(&self, params: FsWriteParams) -> Result<FsWriteOutcome, ExecClientError> {
        let expected = params.expected_hello.clone();
        let (_, resp) = self
            .call_unary(expected, false, move |live_hello, signer| {
                let digest = digest_fields(&[
                    "fs.write",
                    &params.path,
                    &params.content,
                    bool_field(params.allow_sensitive),
                ]);
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &params.project_id,
                        epoch: params.epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "fs.write",
                        idempotency_key: &params.path,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_FS_TICKET_TTL_MS),
                        capabilities_digest: None,
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::FsWrite {
                    project_id: params.project_id.clone(),
                    epoch: params.epoch,
                    ticket,
                    path: params.path.clone(),
                    content: params.content.clone(),
                    allow_sensitive: params.allow_sensitive,
                })
            })
            .await?;

        match resp {
            ExecResponse::FsWriteOk {
                path,
                bytes_written,
            } => Ok(FsWriteOutcome {
                path,
                bytes_written,
            }),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "fs.write",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected fs.write response: {other:?}"
            ))),
        }
    }

    pub async fn fs_edit(
        &self,
        params: FsEditRequestParams,
    ) -> Result<FsEditOutcome, ExecClientError> {
        let expected = params.expected_hello.clone();
        let (_, resp) = self
            .call_unary(expected, false, move |live_hello, signer| {
                let start_line_field = opt_u64_field(params.start_line);
                let start_hash_field = opt_str_field(params.start_hash.as_deref());
                let end_line_field = opt_u64_field(params.end_line);
                let end_hash_field = opt_str_field(params.end_hash.as_deref());
                let old_text_field = opt_str_field(params.old_text.as_deref());
                let digest = digest_fields(&[
                    "fs.edit",
                    &params.path,
                    &start_line_field,
                    &start_hash_field,
                    &end_line_field,
                    &end_hash_field,
                    &old_text_field,
                    &params.new_text,
                    bool_field(params.replace_all.unwrap_or(false)),
                    bool_field(params.allow_sensitive),
                ]);
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &params.project_id,
                        epoch: params.epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "fs.edit",
                        idempotency_key: &params.path,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_FS_TICKET_TTL_MS),
                        capabilities_digest: None,
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::FsEdit {
                    project_id: params.project_id.clone(),
                    epoch: params.epoch,
                    ticket,
                    path: params.path.clone(),
                    start_line: params.start_line,
                    start_hash: params.start_hash.clone(),
                    end_line: params.end_line,
                    end_hash: params.end_hash.clone(),
                    old_text: params.old_text.clone(),
                    new_text: params.new_text.clone(),
                    replace_all: params.replace_all,
                    allow_sensitive: params.allow_sensitive,
                })
            })
            .await?;

        match resp {
            ExecResponse::FsEditOk {
                path,
                mode_used,
                replacements,
                bytes_written,
                diff_preview,
            } => Ok(FsEditOutcome {
                path,
                mode_used,
                replacements,
                bytes_written,
                diff_preview,
            }),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "fs.edit",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected fs.edit response: {other:?}"
            ))),
        }
    }

    pub async fn fs_list(&self, params: FsListParams) -> Result<FsListOutcome, ExecClientError> {
        let expected = params.expected_hello.clone();
        let (_, resp) = self
            .call_unary(expected, true, move |live_hello, signer| {
                let rel_key = params.path.as_deref().unwrap_or(".");
                let max_depth_field = opt_u32_field(params.max_depth);
                let limit_field = opt_u32_field(params.limit);
                let digest = digest_fields(&[
                    "fs.list",
                    rel_key,
                    &max_depth_field,
                    bool_field(params.include_hidden.unwrap_or(false)),
                    &limit_field,
                    bool_field(params.allow_sensitive),
                ]);
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &params.project_id,
                        epoch: params.epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "fs.list",
                        idempotency_key: rel_key,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_FS_TICKET_TTL_MS),
                        capabilities_digest: None,
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::FsList {
                    project_id: params.project_id.clone(),
                    epoch: params.epoch,
                    ticket,
                    path: params.path.clone(),
                    max_depth: params.max_depth,
                    include_hidden: params.include_hidden,
                    limit: params.limit,
                    allow_sensitive: params.allow_sensitive,
                })
            })
            .await?;

        match resp {
            ExecResponse::FsListOk {
                path,
                entries,
                truncated,
            } => Ok(FsListOutcome {
                path,
                entries,
                truncated,
            }),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "fs.list",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected fs.list response: {other:?}"
            ))),
        }
    }

    pub async fn fs_search(
        &self,
        params: FsSearchParams,
    ) -> Result<FsSearchOutcome, ExecClientError> {
        let expected = params.expected_hello.clone();
        let (_, resp) = self
            .call_unary(expected, true, move |live_hello, signer| {
                let rel_key = params.path.as_deref().unwrap_or(".");
                let file_pattern_field = opt_str_field(params.file_pattern.as_deref());
                let limit_field = opt_u32_field(params.limit);
                let digest = digest_fields(&[
                    "fs.search",
                    rel_key,
                    &params.query,
                    bool_field(params.case_sensitive.unwrap_or(false)),
                    &file_pattern_field,
                    &limit_field,
                    bool_field(params.allow_sensitive),
                ]);
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &params.project_id,
                        epoch: params.epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "fs.search",
                        idempotency_key: rel_key,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_FS_TICKET_TTL_MS),
                        capabilities_digest: None,
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::FsSearch {
                    project_id: params.project_id.clone(),
                    epoch: params.epoch,
                    ticket,
                    query: params.query.clone(),
                    path: params.path.clone(),
                    case_sensitive: params.case_sensitive,
                    file_pattern: params.file_pattern.clone(),
                    limit: params.limit,
                    allow_sensitive: params.allow_sensitive,
                })
            })
            .await?;

        match resp {
            ExecResponse::FsSearchOk {
                query,
                matches,
                truncated,
            } => Ok(FsSearchOutcome {
                query,
                matches,
                truncated,
            }),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "fs.search",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected fs.search response: {other:?}"
            ))),
        }
    }

    pub async fn browser_op(
        &self,
        params: BrowserOpParams,
    ) -> Result<(ExecHelloInfo, BrowserOpResponse), ExecClientError> {
        let expected = params.expected_hello.clone();
        let allow_retry = matches!(
            params.request,
            BrowserOpRequest::Navigate { .. }
                | BrowserOpRequest::Snapshot { .. }
                | BrowserOpRequest::Screenshot { .. }
                | BrowserOpRequest::ListTabs { .. }
                | BrowserOpRequest::ScreencastPoll { .. }
                | BrowserOpRequest::ProbeWebMcp { .. }
        );
        let req_clone = params.request.clone();
        let project_id = params.project_id.clone();
        let epoch = params.epoch;
        let idempotency_key = params.idempotency_key.clone();

        let (hello, resp) = self
            .call_unary(expected, allow_retry, move |live_hello, signer| {
                let digest = req_clone.digest();
                let ticket = signer
                    .try_sign(&TicketClaims {
                        project_id: &project_id,
                        epoch,
                        executor_id: &live_hello.executor_id,
                        generation: &live_hello.generation,
                        workspace_root: &live_hello.workspace_root,
                        action: "browser.op",
                        idempotency_key: &idempotency_key,
                        payload_digest: &digest,
                        expires_at_ms: signer.expires_in_ms(DEFAULT_EXEC_TICKET_TTL_MS),
                        capabilities_digest: None,
                    })
                    .map_err(ExecClientError::protocol)?;

                Ok(ExecRequest::BrowserOp {
                    project_id: project_id.clone(),
                    epoch,
                    idempotency_key: idempotency_key.clone(),
                    ticket,
                    request: Box::new(req_clone.clone()),
                })
            })
            .await?;

        match resp {
            ExecResponse::BrowserOpOk { result } => Ok((hello, *result)),
            ExecResponse::Error {
                code,
                message,
                capability_denied,
            } => Err(ExecClientError::from_exec_error(
                "browser.op",
                code,
                message,
                capability_denied,
            )),
            other => Err(ExecClientError::protocol(format!(
                "unexpected browser.op response: {other:?}"
            ))),
        }
    }

    pub async fn start_stdio_mcp_session(
        &self,
        request: StdioMcpStartRequest,
    ) -> Result<StdioMcpSessionHandle, ExecClientError> {
        let mut stream =
            open_exec_stream_with_opener(&self.endpoint, self.opener.as_ref()).await?;
        let live_hello = perform_hello_handshake(&mut stream).await?;

        let args_refs: Vec<&str> = request.args.iter().map(String::as_str).collect();
        let args_digest = digest_fields(&args_refs);
        let env_pairs: Vec<String> = request
            .env_vars
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let env_refs: Vec<&str> = env_pairs.iter().map(String::as_str).collect();
        let env_digest = digest_fields(&env_refs);
        let cwd_field = opt_str_field(request.cwd.as_deref());
        let payload_digest = digest_fields(&[
            "mcp.stdio.start",
            &request.server_id,
            &request.command,
            &args_digest,
            &cwd_field,
            request.sandbox.as_str(),
            &env_digest,
        ]);
        let cap_digest = request
            .capabilities
            .as_ref()
            .map(SandboxCapabilities::digest);

        let ticket = self.sign_ticket(&TicketClaims {
            project_id: &request.project_id,
            epoch: request.epoch,
            executor_id: &live_hello.executor_id,
            generation: &live_hello.generation,
            workspace_root: &live_hello.workspace_root,
            action: "mcp.stdio.start",
            idempotency_key: &request.server_id,
            payload_digest: &payload_digest,
            expires_at_ms: self.signer.expires_in_ms(DEFAULT_EXEC_TICKET_TTL_MS),
            capabilities_digest: cap_digest.as_deref(),
        })?;

        stream
            .send(&ExecRequest::McpStdioStart {
                project_id: request.project_id,
                epoch: request.epoch,
                server_id: request.server_id,
                ticket,
                command: request.command,
                args: request.args,
                cwd: request.cwd,
                sandbox: request.sandbox,
                env_vars: request.env_vars,
                capabilities: request.capabilities,
            })
            .await
            .map_err(|e| {
                ExecClientError::transport(format!("failed to send mcp_stdio_start: {e}"))
            })?;

        let pid = match stream.recv().await {
            Ok(Some(ExecResponse::McpStdioStarted { pid })) => pid,
            Ok(Some(ExecResponse::Error {
                code,
                message,
                capability_denied,
            })) => {
                return Err(ExecClientError::from_exec_error(
                    "mcp.stdio.start",
                    code,
                    message,
                    capability_denied,
                ));
            }
            Ok(Some(other)) => {
                return Err(ExecClientError::protocol(format!(
                    "unexpected mcp_stdio_start response: {other:?}"
                )));
            }
            Ok(None) => {
                return Err(ExecClientError::transport(
                    "execd closed transport before mcp_stdio_started",
                ));
            }
            Err(err) => {
                return Err(ExecClientError::transport(format!(
                    "mcp_stdio_start read failed: {err}"
                )));
            }
        };

        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<String>();
        let (events_tx, events_rx) = mpsc::unbounded_channel::<StdioMcpEvent>();

        tokio::spawn(async move {
            let mut sent_exit = false;
            loop {
                tokio::select! {
                    biased;
                    maybe_in = input_rx.recv() => {
                        match maybe_in {
                            Some(data) => {
                                if stream.send(&ExecRequest::McpStdioInput { data }).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = stream.send(&ExecRequest::McpStdioClose).await;
                                break;
                            }
                        }
                    }
                    frame = stream.recv() => {
                        match frame {
                            Ok(Some(ExecResponse::McpStdioOutput { data })) => {
                                let _ = events_tx.send(StdioMcpEvent::StdoutLine(data));
                            }
                            Ok(Some(ExecResponse::McpStdioStderr { data })) => {
                                let _ = events_tx.send(StdioMcpEvent::StderrLine(data));
                            }
                            Ok(Some(ExecResponse::McpStdioCapabilityDenied { denied })) => {
                                let _ = events_tx.send(StdioMcpEvent::CapabilityDenied(denied));
                            }
                            Ok(Some(ExecResponse::McpStdioExited { exit_code, signal })) => {
                                sent_exit = true;
                                let _ = events_tx.send(StdioMcpEvent::Exited { exit_code, signal });
                                break;
                            }
                            Ok(Some(ExecResponse::Error { code, message, .. })) => {
                                let _ = events_tx.send(StdioMcpEvent::StderrLine(format!(
                                    "[c1-execd error {code}]: {message}"
                                )));
                                break;
                            }
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => {
                                break;
                            }
                        }
                    }
                }
            }
            if !sent_exit {
                let _ = events_tx.send(StdioMcpEvent::Exited {
                    exit_code: None,
                    signal: None,
                });
            }
        });

        Ok(StdioMcpSessionHandle {
            pid,
            executor_id: live_hello.executor_id,
            executor_generation: live_hello.generation,
            workspace_root: live_hello.workspace_root,
            input_tx,
            events_rx,
        })
    }
}

impl StdioMcpSpawner for ExecClient {
    fn start_stdio_mcp(
        &self,
        request: StdioMcpStartRequest,
    ) -> BoxFuture<'_, Result<StdioMcpSessionHandle, String>> {
        Box::pin(async move {
            self.start_stdio_mcp_session(request)
                .await
                .map_err(|e| e.to_string())
        })
    }
}
