mod jobs;
mod sandbox;
mod security;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use c1_proto::exec::{ExecRequest, ExecResponse, JobState, PROTOCOL_VERSION, SandboxTier};
use rustix::process::{Pid, Signal, kill_process_group};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::jobs::{RegistryActor, RegistryCmd, SharedVerifier, read_log_range};
use crate::sandbox::{SandboxContext, prepare_argv_command};
use crate::security::{
    FsEditParams, TicketVerifier, bool_field, digest_fields, edit_contained_file,
    format_hashline_slice, list_contained_dir, opt_bool_field, opt_str_field, opt_u32_field,
    opt_u64_field, read_contained_file, resolve_contained_dir, search_contained_files,
    write_contained_file,
};

const MAX_MCP_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_STDERR_LINE_BYTES: usize = 16 * 1024;
const MCP_STDIO_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

enum Mode {
    Serve(Config),
    Attach { socket: PathBuf },
}

struct Config {
    socket: PathBuf,
    state_dir: PathBuf,
    workspace: PathBuf,
    executor_id: String,
    secret: Vec<u8>,
}

fn parse_args() -> Result<Mode, String> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("attach") {
        let _ = args.next();
        let mut socket = None;
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {flag}"))?;
            match flag.as_str() {
                "--socket" => socket = Some(PathBuf::from(value)),
                other => return Err(format!("unknown attach argument {other}")),
            }
        }
        return Ok(Mode::Attach {
            socket: socket.ok_or_else(|| "attach requires --socket <path>".to_owned())?,
        });
    }

    let mut socket = None;
    let mut state_dir = None;
    let mut workspace = None;
    let mut executor_id = None;
    let mut secret_hex = std::env::var("C1_EXECD_SECRET").ok();

    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--socket" => socket = Some(PathBuf::from(value)),
            "--state-dir" => state_dir = Some(PathBuf::from(value)),
            "--workspace" => workspace = Some(PathBuf::from(value)),
            "--executor-id" => executor_id = Some(value),
            "--secret" => secret_hex = Some(value),
            other => return Err(format!("unknown argument {other}")),
        }
    }

    let secret = hex::decode(
        secret_hex.ok_or_else(|| "missing --secret (or C1_EXECD_SECRET)".to_owned())?,
    )
    .map_err(|_| "--secret must be valid hex".to_owned())?;

    Ok(Mode::Serve(Config {
        socket: socket.ok_or_else(|| "missing --socket".to_owned())?,
        state_dir: state_dir.ok_or_else(|| "missing --state-dir".to_owned())?,
        workspace: workspace.ok_or_else(|| "missing --workspace".to_owned())?,
        executor_id: executor_id.ok_or_else(|| "missing --executor-id".to_owned())?,
        secret,
    }))
}

async fn bridge_streams<RI, WO, RS, WS>(
    mut local_in: RI,
    mut local_out: WO,
    mut remote_in: RS,
    mut remote_out: WS,
) -> std::io::Result<()>
where
    RI: AsyncRead + Unpin,
    WO: AsyncWrite + Unpin,
    RS: AsyncRead + Unpin,
    WS: AsyncWrite + Unpin,
{
    let to_remote = async {
        let res = tokio::io::copy(&mut local_in, &mut remote_out).await;
        let _ = remote_out.shutdown().await;
        res
    };
    let to_local = async {
        let res = tokio::io::copy(&mut remote_in, &mut local_out).await;
        let _ = local_out.flush().await;
        res
    };
    let (r1, r2) = tokio::join!(to_remote, to_local);
    r1?;
    r2?;
    Ok(())
}

async fn send_response(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &ExecResponse,
) -> Result<(), String> {
    let mut line = serde_json::to_string(resp).map_err(|e| format!("encode error: {e}"))?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("write error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush error: {e}"))?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    Line(String),
    Eof,
    TooLarge,
}

/// Reads one newline-delimited UTF-8 line without buffering more than `max_bytes` in RAM.
/// Cancel-safe across `tokio::select!`; when an oversized line lacks `\n`, sets `*discarding = true`
/// so subsequent calls drain the remainder of that line until `\n` without duplicate `TooLarge` frames.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
    discarding: &mut bool,
) -> std::io::Result<BoundedLine> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            *discarding = false;
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            let text = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(BoundedLine::Line(text));
        }
        if *discarding {
            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                reader.consume(nl_pos + 1);
                *discarding = false;
            } else {
                let len = available.len();
                reader.consume(len);
            }
            continue;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len().saturating_add(nl_pos) > max_bytes {
                reader.consume(nl_pos + 1);
                buf.clear();
                return Ok(BoundedLine::TooLarge);
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                let _ = buf.pop();
            }
            let text = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(BoundedLine::Line(text));
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            buf.clear();
            *discarding = true;
            return Ok(BoundedLine::TooLarge);
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

async fn terminate_mcp_child_and_cleanup(
    mut child: tokio::process::Child,
    pid: u32,
    session_tmp_dir: Option<PathBuf>,
) -> (Option<i32>, Option<i32>) {
    let mut exit_status = child.try_wait().unwrap_or_default();

    if exit_status.is_none() {
        if let Ok(raw_pid) = i32::try_from(pid)
            && let Some(pgid) = Pid::from_raw(raw_pid)
        {
            let _ = kill_process_group(pgid, Signal::TERM);
        }
        match tokio::time::timeout(Duration::from_secs(1), child.wait()).await {
            Ok(Ok(status)) => {
                exit_status = Some(status);
            }
            _ => {
                if let Ok(raw_pid) = i32::try_from(pid)
                    && let Some(pgid) = Pid::from_raw(raw_pid)
                {
                    let _ = kill_process_group(pgid, Signal::KILL);
                }
                if let Ok(status) = tokio::time::timeout(Duration::from_secs(2), child.wait()).await
                    && let Ok(st) = status
                {
                    exit_status = Some(st);
                }
            }
        }
    }

    if let Some(dir) = session_tmp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }

    match exit_status {
        Some(status) => (status.code(), status.signal()),
        None => (None, None),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mcp_stdio_session(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    sandbox_ctx: &SandboxContext,
    verifier: &TicketVerifier,
    project_id: String,
    epoch: u64,
    server_id: String,
    ticket: String,
    command: String,
    args: Vec<String>,
    cwd: Option<String>,
    sandbox: SandboxTier,
    env_vars: BTreeMap<String, String>,
) {
    let args_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let args_digest = digest_fields(&args_refs);
    let env_pairs: Vec<String> = env_vars.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let env_refs: Vec<&str> = env_pairs.iter().map(String::as_str).collect();
    let env_digest = digest_fields(&env_refs);
    let cwd_field = opt_str_field(cwd.as_deref());
    let payload_digest = digest_fields(&[
        "mcp.stdio.start",
        &server_id,
        &command,
        &args_digest,
        &cwd_field,
        sandbox.as_str(),
        &env_digest,
    ]);
    if let Err(message) = verifier.verify(
        &ticket,
        &project_id,
        epoch,
        "mcp.stdio.start",
        &server_id,
        &payload_digest,
    ) {
        let _ = send_response(
            write_half,
            &ExecResponse::Error {
                code: "unauthorized".to_owned(),
                message,
            },
        )
        .await;
        return;
    }

    let resolved_cwd = match resolve_contained_dir(&sandbox_ctx.workspace_root, cwd.as_deref(), false) {
        Ok(dir) => dir,
        Err(err) => {
            let _ = send_response(
                write_half,
                &ExecResponse::Error {
                    code: err.code().to_owned(),
                    message: err.message(),
                },
            )
            .await;
            return;
        }
    };

    let session_id = format!("mcp-{}", Uuid::now_v7().simple());
    let mut prepared = match prepare_argv_command(
        sandbox_ctx,
        &session_id,
        &command,
        &args,
        &resolved_cwd,
        sandbox,
        &env_vars,
    ) {
        Ok(prep) => prep,
        Err((code, message)) => {
            let _ = send_response(write_half, &ExecResponse::Error { code, message }).await;
            return;
        }
    };

    let mut child = match prepared.command.spawn() {
        Ok(child) => child,
        Err(err) => {
            if let Some(dir) = prepared.job_tmp_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
            let _ = send_response(
                write_half,
                &ExecResponse::Error {
                    code: "start_failed".to_owned(),
                    message: format!("failed to spawn stdio MCP server: {err}"),
                },
            )
            .await;
            return;
        }
    };

    let Some(pid) = child.id() else {
        let _ = terminate_mcp_child_and_cleanup(child, 0, prepared.job_tmp_dir).await;
        let _ = send_response(
            write_half,
            &ExecResponse::Error {
                code: "start_failed".to_owned(),
                message: "spawned stdio MCP server had no pid".to_owned(),
            },
        )
        .await;
        return;
    };

    let (Some(mut child_stdin), Some(child_stdout), Some(child_stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = terminate_mcp_child_and_cleanup(child, pid, prepared.job_tmp_dir).await;
        let _ = send_response(
            write_half,
            &ExecResponse::Error {
                code: "start_failed".to_owned(),
                message: "failed to attach stdio pipes for MCP server".to_owned(),
            },
        )
        .await;
        return;
    };

    if send_response(write_half, &ExecResponse::McpStdioStarted { pid })
        .await
        .is_err()
    {
        drop(child_stdin);
        let _ = terminate_mcp_child_and_cleanup(child, pid, prepared.job_tmp_dir).await;
        return;
    }

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<String>(32);
    let stdin_writer = tokio::spawn(async move {
        while let Some(data) = stdin_rx.recv().await {
            if child_stdin.write_all(data.as_bytes()).await.is_err()
                || (!data.ends_with('\n') && child_stdin.write_all(b"\n").await.is_err())
                || child_stdin.flush().await.is_err()
            {
                break;
            }
        }
    });

    let mut stdout_reader = BufReader::new(child_stdout);
    let mut stderr_reader = BufReader::new(child_stderr);
    let mut client_buf: Vec<u8> = Vec::new();
    let mut stdout_buf: Vec<u8> = Vec::new();
    let mut stderr_buf: Vec<u8> = Vec::new();
    let mut client_discarding = false;
    let mut stdout_discarding = false;
    let mut stderr_discarding = false;
    let mut pending_stdin: Option<String> = None;
    let mut stderr_open = true;
    let idle_deadline = tokio::time::sleep(MCP_STDIO_IDLE_TIMEOUT);
    tokio::pin!(idle_deadline);

    let mut send_exit_frame = false;
    loop {
        tokio::select! {
            _ = &mut idle_deadline => {
                let _ = send_response(
                    write_half,
                    &ExecResponse::Error {
                        code: "idle_timeout".to_owned(),
                        message: "stdio MCP session exceeded idle timeout".to_owned(),
                    },
                ).await;
                break;
            }
            permit_res = stdin_tx.reserve(), if pending_stdin.is_some() => {
                match permit_res {
                    Ok(permit) => {
                        if let Some(data) = pending_stdin.take() {
                            permit.send(data);
                        }
                    }
                    Err(_) => {
                        send_exit_frame = true;
                        break;
                    }
                }
            }
            client_res = read_bounded_line(reader, &mut client_buf, MAX_MCP_FRAME_BYTES + 65_536, &mut client_discarding), if pending_stdin.is_none() => {
                match client_res {
                    Ok(BoundedLine::Line(raw_line)) => {
                        let trimmed = raw_line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<ExecRequest>(trimmed) {
                            Ok(ExecRequest::McpStdioInput { data }) => {
                                if data.len() > MAX_MCP_FRAME_BYTES {
                                    let _ = send_response(
                                        write_half,
                                        &ExecResponse::Error {
                                            code: "frame_too_large".to_owned(),
                                            message: format!(
                                                "MCP stdio input exceeds {} byte frame cap",
                                                MAX_MCP_FRAME_BYTES
                                            ),
                                        },
                                    ).await;
                                    break;
                                }
                                idle_deadline.as_mut().reset(tokio::time::Instant::now() + MCP_STDIO_IDLE_TIMEOUT);
                                match stdin_tx.try_send(data) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(queued)) => {
                                        pending_stdin = Some(queued);
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        send_exit_frame = true;
                                        break;
                                    }
                                }
                            }
                            Ok(ExecRequest::McpStdioClose) => {
                                break;
                            }
                            Ok(_) => {
                                let _ = send_response(
                                    write_half,
                                    &ExecResponse::Error {
                                        code: "invalid_request".to_owned(),
                                        message: "unexpected op during active mcp_stdio session".to_owned(),
                                    },
                                ).await;
                                break;
                            }
                            Err(err) => {
                                let _ = send_response(
                                    write_half,
                                    &ExecResponse::Error {
                                        code: "invalid_request".to_owned(),
                                        message: format!("malformed mcp_stdio frame: {err}"),
                                    },
                                ).await;
                                break;
                            }
                        }
                    }
                    Ok(BoundedLine::TooLarge) => {
                        let _ = send_response(
                            write_half,
                            &ExecResponse::Error {
                                code: "frame_too_large".to_owned(),
                                message: format!(
                                    "client frame exceeded {} byte cap",
                                    MAX_MCP_FRAME_BYTES
                                ),
                            },
                        ).await;
                        break;
                    }
                    Ok(BoundedLine::Eof) | Err(_) => {
                        break;
                    }
                }
            }
            stdout_res = read_bounded_line(&mut stdout_reader, &mut stdout_buf, MAX_MCP_FRAME_BYTES, &mut stdout_discarding) => {
                match stdout_res {
                    Ok(BoundedLine::Line(data)) => {
                        idle_deadline.as_mut().reset(tokio::time::Instant::now() + MCP_STDIO_IDLE_TIMEOUT);
                        if send_response(write_half, &ExecResponse::McpStdioOutput { data })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(BoundedLine::TooLarge) => {
                        let _ = send_response(
                            write_half,
                            &ExecResponse::Error {
                                code: "frame_too_large".to_owned(),
                                message: format!(
                                    "stdio MCP server output exceeded {} byte frame cap; terminating process group",
                                    MAX_MCP_FRAME_BYTES
                                ),
                            },
                        ).await;
                        break;
                    }
                    Ok(BoundedLine::Eof) | Err(_) => {
                        send_exit_frame = true;
                        break;
                    }
                }
            }
            stderr_res = read_bounded_line(&mut stderr_reader, &mut stderr_buf, MAX_MCP_STDERR_LINE_BYTES, &mut stderr_discarding), if stderr_open => {
                match stderr_res {
                    Ok(BoundedLine::Line(data)) => {
                        let _ = send_response(write_half, &ExecResponse::McpStdioStderr { data }).await;
                    }
                    Ok(BoundedLine::TooLarge) => {
                        let _ = send_response(
                            write_half,
                            &ExecResponse::McpStdioStderr {
                                data: "[stderr line truncated]".to_owned(),
                            },
                        ).await;
                    }
                    Ok(BoundedLine::Eof) | Err(_) => {
                        stderr_open = false;
                    }
                }
            }
        }
    }

    drop(stdin_tx);
    stdin_writer.abort();
    let _ = stdin_writer.await;
    let (exit_code, signal) =
        terminate_mcp_child_and_cleanup(child, pid, prepared.job_tmp_dir).await;
    if send_exit_frame {
        let _ = send_response(
            write_half,
            &ExecResponse::McpStdioExited { exit_code, signal },
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_client(
    stream: UnixStream,
    registry: mpsc::Sender<RegistryCmd>,
    verifier: SharedVerifier,
    sandbox_ctx: Arc<SandboxContext>,
    executor_id: Arc<str>,
    generation: Arc<str>,
    workspace_root: Arc<PathBuf>,
    sandbox_backend: Arc<str>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let read = match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if read == 0 {
            break;
        }
        let req: ExecRequest = match serde_json::from_str(line.trim()) {
            Ok(req) => req,
            Err(err) => {
                let _ = send_response(
                    &mut write_half,
                    &ExecResponse::Error {
                        code: "invalid_request".to_owned(),
                        message: format!("malformed JSON request: {err}"),
                    },
                )
                .await;
                continue;
            }
        };

        match req {
            ExecRequest::Hello => {
                let _ = send_response(
                    &mut write_half,
                    &ExecResponse::HelloOk {
                        protocol: PROTOCOL_VERSION.to_owned(),
                        executor_id: executor_id.to_string(),
                        generation: generation.to_string(),
                        workspace_root: workspace_root.display().to_string(),
                        sandbox_backend: sandbox_backend.to_string(),
                    },
                )
                .await;
            }
            ExecRequest::JobStart {
                project_id,
                epoch,
                idempotency_key,
                ticket,
                command,
                cwd,
                sandbox,
                timeout_ms,
                allow_sensitive,
            } => {
                let cwd_field = opt_str_field(cwd.as_deref());
                let timeout_field = opt_u64_field(timeout_ms);
                let digest = digest_fields(&[
                    "job.start",
                    &command,
                    &cwd_field,
                    sandbox.as_str(),
                    &timeout_field,
                    bool_field(allow_sensitive),
                ]);
                if let Err(message) = verifier.verify(
                    &ticket,
                    &project_id,
                    epoch,
                    "job.start",
                    &idempotency_key,
                    &digest,
                ) {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "unauthorized".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                let resolved_cwd = match resolve_contained_dir(
                    &workspace_root,
                    cwd.as_deref(),
                    allow_sensitive,
                ) {
                    Ok(dir) => dir,
                    Err(err) => {
                        let _ = send_response(
                            &mut write_half,
                            &ExecResponse::Error {
                                code: err.code().to_owned(),
                                message: err.message(),
                            },
                        )
                        .await;
                        continue;
                    }
                };
                let (tx, rx) = oneshot::channel();
                if registry
                    .send(RegistryCmd::StartJob {
                        project_id,
                        epoch,
                        idempotency_key,
                        command,
                        cwd: resolved_cwd,
                        sandbox,
                        timeout_ms,
                        allow_sensitive,
                        reply: tx,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                let resp = match rx.await {
                    Ok(Ok((job, deduplicated))) => ExecResponse::JobStarted { job, deduplicated },
                    Ok(Err((code, message))) => ExecResponse::Error { code, message },
                    Err(_) => ExecResponse::Error {
                        code: "internal".to_owned(),
                        message: "registry dropped reply".to_owned(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::JobStatus { job_id } => {
                let (tx, rx) = oneshot::channel();
                if registry
                    .send(RegistryCmd::GetStatus { job_id, reply: tx })
                    .await
                    .is_err()
                {
                    break;
                }
                let resp = match rx.await {
                    Ok(Ok(job)) => ExecResponse::JobStatusOk { job },
                    Ok(Err(message)) => ExecResponse::Error {
                        code: "not_found".to_owned(),
                        message,
                    },
                    Err(_) => ExecResponse::Error {
                        code: "internal".to_owned(),
                        message: "registry dropped reply".to_owned(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::JobCancel {
                job_id,
                epoch,
                ticket,
            } => {
                let (status_tx, status_rx) = oneshot::channel();
                if registry
                    .send(RegistryCmd::GetStatus {
                        job_id: job_id.clone(),
                        reply: status_tx,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                let Ok(Ok(job)) = status_rx.await else {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "not_found".to_owned(),
                            message: format!("unknown job_id {job_id}"),
                        },
                    )
                    .await;
                    continue;
                };
                let digest = digest_fields(&["job.cancel", &job_id]);
                if let Err(message) = verifier.verify(
                    &ticket,
                    &job.project_id,
                    epoch,
                    "job.cancel",
                    &job.idempotency_key,
                    &digest,
                ) {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "unauthorized".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                let (tx, rx) = oneshot::channel();
                if registry
                    .send(RegistryCmd::CancelJob {
                        job_id: job_id.clone(),
                        epoch,
                        reply: tx,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                let resp = match rx.await {
                    Ok(Ok((state, cancel_requested))) => ExecResponse::JobCancelAck {
                        job_id,
                        state,
                        cancel_requested,
                    },
                    Ok(Err(message)) => ExecResponse::Error {
                        code: "cancel_failed".to_owned(),
                        message,
                    },
                    Err(_) => ExecResponse::Error {
                        code: "internal".to_owned(),
                        message: "registry dropped reply".to_owned(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::JobAttach {
                job_id,
                epoch,
                mut cursor,
            } => {
                let (tx, rx) = oneshot::channel();
                if registry
                    .send(RegistryCmd::AttachJob {
                        job_id: job_id.clone(),
                        epoch,
                        reply: tx,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                let mut sub = match rx.await {
                    Ok(Ok(sub)) => sub,
                    Ok(Err(message)) => {
                        let _ = send_response(
                            &mut write_half,
                            &ExecResponse::Error {
                                code: "attach_failed".to_owned(),
                                message,
                            },
                        )
                        .await;
                        continue;
                    }
                    Err(_) => break,
                };

                // Stream all bytes from `cursor` to completion in bounded 64 KiB frames.
                loop {
                    let snapshot = sub.progress_rx.borrow_and_update().clone();
                    while cursor < snapshot.bytes_written {
                        let next_end = (cursor + 64 * 1024).min(snapshot.bytes_written);
                        match read_log_range(&sub.log_path, cursor, next_end).await {
                            Ok(bytes) => {
                                let text = String::from_utf8_lossy(&bytes).into_owned();
                                if send_response(
                                    &mut write_half,
                                    &ExecResponse::JobChunk {
                                        job_id: job_id.clone(),
                                        offset: cursor,
                                        data: text,
                                    },
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                                cursor = next_end;
                            }
                            Err(err) => {
                                eprintln!("c1-execd read_log_range error for {job_id} ({cursor}..{next_end}): {err}");
                                break;
                            }
                        }
                    }

                    if !matches!(snapshot.state, JobState::Running { .. }) {
                        let (stx, srx) = oneshot::channel();
                        if registry
                            .send(RegistryCmd::GetStatus {
                                job_id: job_id.clone(),
                                reply: stx,
                            })
                            .await
                            .is_ok()
                            && let Ok(Ok(final_job)) = srx.await
                        {
                            let _ = send_response(
                                &mut write_half,
                                &ExecResponse::JobDone { job: final_job },
                            )
                            .await;
                        }
                        break;
                    }

                    if sub.progress_rx.changed().await.is_err() {
                        break;
                    }
                }
            }
            ExecRequest::FsRead {
                project_id,
                epoch,
                ticket,
                path,
                offset,
                limit,
                hashline,
                allow_sensitive,
            } => {
                let offset_field = opt_u64_field(offset);
                let limit_field = opt_u64_field(limit);
                let digest = digest_fields(&[
                    "fs.read",
                    &path,
                    &offset_field,
                    &limit_field,
                    opt_bool_field(hashline),
                    bool_field(allow_sensitive),
                ]);
                if let Err(message) =
                    verifier.verify(&ticket, &project_id, epoch, "fs.read", &path, &digest)
                {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "unauthorized".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                let resp = match read_contained_file(&workspace_root, &path, allow_sensitive) {
                    Ok(raw_content) => {
                        let slice = format_hashline_slice(
                            &raw_content,
                            offset,
                            limit,
                            hashline.unwrap_or(false),
                        );
                        ExecResponse::FsReadOk {
                            path,
                            content: slice.content,
                            total_lines: slice.total_lines,
                            start_line: slice.start_line,
                            end_line: slice.end_line,
                            truncated: slice.truncated,
                        }
                    }
                    Err(err) => ExecResponse::Error {
                        code: err.code().to_owned(),
                        message: err.message(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::FsWrite {
                project_id,
                epoch,
                ticket,
                path,
                content,
                allow_sensitive,
            } => {
                let digest = digest_fields(&[
                    "fs.write",
                    &path,
                    &content,
                    bool_field(allow_sensitive),
                ]);
                if let Err(message) =
                    verifier.verify(&ticket, &project_id, epoch, "fs.write", &path, &digest)
                {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "unauthorized".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                let resp = match write_contained_file(
                    &workspace_root,
                    &path,
                    &content,
                    allow_sensitive,
                ) {
                    Ok(bytes_written) => ExecResponse::FsWriteOk {
                        path,
                        bytes_written,
                    },
                    Err(err) => ExecResponse::Error {
                        code: err.code().to_owned(),
                        message: err.message(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::FsEdit {
                project_id,
                epoch,
                ticket,
                path,
                start_line,
                start_hash,
                end_line,
                end_hash,
                old_text,
                new_text,
                replace_all,
                allow_sensitive,
            } => {
                let start_line_field = opt_u64_field(start_line);
                let start_hash_field = opt_str_field(start_hash.as_deref());
                let end_line_field = opt_u64_field(end_line);
                let end_hash_field = opt_str_field(end_hash.as_deref());
                let old_text_field = opt_str_field(old_text.as_deref());
                let digest = digest_fields(&[
                    "fs.edit",
                    &path,
                    &start_line_field,
                    &start_hash_field,
                    &end_line_field,
                    &end_hash_field,
                    &old_text_field,
                    &new_text,
                    bool_field(replace_all.unwrap_or(false)),
                    bool_field(allow_sensitive),
                ]);
                if let Err(message) =
                    verifier.verify(&ticket, &project_id, epoch, "fs.edit", &path, &digest)
                {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "unauthorized".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                let resp = match edit_contained_file(
                    &workspace_root,
                    &path,
                    &FsEditParams {
                        start_line,
                        start_hash: start_hash.as_deref(),
                        end_line,
                        end_hash: end_hash.as_deref(),
                        old_text: old_text.as_deref(),
                        new_text: &new_text,
                        replace_all: replace_all.unwrap_or(false),
                    },
                    allow_sensitive,
                ) {
                    Ok(outcome) => ExecResponse::FsEditOk {
                        path,
                        mode_used: outcome.mode_used,
                        replacements: outcome.replacements,
                        bytes_written: outcome.bytes_written,
                        diff_preview: outcome.diff_preview,
                    },
                    Err(err) => ExecResponse::Error {
                        code: err.code().to_owned(),
                        message: err.message(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::FsList {
                project_id,
                epoch,
                ticket,
                path,
                max_depth,
                include_hidden,
                limit,
                allow_sensitive,
            } => {
                let rel_key = path.as_deref().unwrap_or(".");
                let max_depth_field = opt_u32_field(max_depth);
                let limit_field = opt_u32_field(limit);
                let digest = digest_fields(&[
                    "fs.list",
                    rel_key,
                    &max_depth_field,
                    bool_field(include_hidden.unwrap_or(false)),
                    &limit_field,
                    bool_field(allow_sensitive),
                ]);
                if let Err(message) =
                    verifier.verify(&ticket, &project_id, epoch, "fs.list", rel_key, &digest)
                {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "unauthorized".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                let resp = match list_contained_dir(
                    &workspace_root,
                    path.as_deref(),
                    max_depth.unwrap_or(3),
                    include_hidden.unwrap_or(false),
                    limit.unwrap_or(200) as usize,
                    allow_sensitive,
                ) {
                    Ok((resolved_path, entries, truncated)) => ExecResponse::FsListOk {
                        path: resolved_path,
                        entries,
                        truncated,
                    },
                    Err(err) => ExecResponse::Error {
                        code: err.code().to_owned(),
                        message: err.message(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::FsSearch {
                project_id,
                epoch,
                ticket,
                query,
                path,
                case_sensitive,
                file_pattern,
                limit,
                allow_sensitive,
            } => {
                let rel_key = path.as_deref().unwrap_or(".");
                let file_pattern_field = opt_str_field(file_pattern.as_deref());
                let limit_field = opt_u32_field(limit);
                let digest = digest_fields(&[
                    "fs.search",
                    rel_key,
                    &query,
                    bool_field(case_sensitive.unwrap_or(false)),
                    &file_pattern_field,
                    &limit_field,
                    bool_field(allow_sensitive),
                ]);
                if let Err(message) =
                    verifier.verify(&ticket, &project_id, epoch, "fs.search", rel_key, &digest)
                {
                    let _ = send_response(
                        &mut write_half,
                        &ExecResponse::Error {
                            code: "unauthorized".to_owned(),
                            message,
                        },
                    )
                    .await;
                    continue;
                }
                let resp = match search_contained_files(
                    &workspace_root,
                    path.as_deref(),
                    &query,
                    case_sensitive.unwrap_or(false),
                    file_pattern.as_deref(),
                    limit.unwrap_or(100) as usize,
                    allow_sensitive,
                ) {
                    Ok((matches, truncated)) => ExecResponse::FsSearchOk {
                        query,
                        matches,
                        truncated,
                    },
                    Err(err) => ExecResponse::Error {
                        code: err.code().to_owned(),
                        message: err.message(),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
            ExecRequest::McpStdioStart {
                project_id,
                epoch,
                server_id,
                ticket,
                command,
                args,
                cwd,
                sandbox,
                env_vars,
            } => {
                handle_mcp_stdio_session(
                    &mut reader,
                    &mut write_half,
                    &sandbox_ctx,
                    &verifier,
                    project_id,
                    epoch,
                    server_id,
                    ticket,
                    command,
                    args,
                    cwd,
                    sandbox,
                    env_vars,
                )
                .await;
                break;
            }
            ExecRequest::McpStdioInput { .. } | ExecRequest::McpStdioClose => {
                let _ = send_response(
                    &mut write_half,
                    &ExecResponse::Error {
                        code: "no_active_session".to_owned(),
                        message: "mcp_stdio_input/close received without an active mcp_stdio_start session"
                            .to_owned(),
                    },
                )
                .await;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = match parse_args()? {
        Mode::Attach { socket } => {
            let stream = UnixStream::connect(&socket).await?;
            let (remote_in, remote_out) = stream.into_split();
            bridge_streams(tokio::io::stdin(), tokio::io::stdout(), remote_in, remote_out).await?;
            return Ok(());
        }
        Mode::Serve(cfg) => cfg,
    };
    let workspace_root = Arc::new(std::fs::canonicalize(&config.workspace)?);
    std::fs::create_dir_all(&config.state_dir)?;
    let canonical_state_dir = std::fs::canonicalize(&config.state_dir)?;
    let canonical_socket_path = {
        let parent = config
            .socket
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let canonical_parent = std::fs::canonicalize(parent)?;
        let file_name = config
            .socket
            .file_name()
            .ok_or_else(|| format!("socket path has no file name: {}", config.socket.display()))?;
        canonical_parent.join(file_name)
    };
    let generation: Arc<str> = Arc::from(Uuid::now_v7().to_string());
    let executor_id: Arc<str> = Arc::from(config.executor_id.clone());
    let sandbox_backend: Arc<str> = Arc::from(sandbox::detect_sandbox_backend().as_str());

    let (actor, registry_tx) = RegistryActor::open(
        canonical_state_dir.clone(),
        (*workspace_root).clone(),
        canonical_socket_path.clone(),
        generation.to_string(),
    )?;
    tokio::spawn(actor.run());

    let sandbox_ctx = Arc::new(SandboxContext {
        workspace_root: (*workspace_root).clone(),
        state_dir: canonical_state_dir,
        socket_path: canonical_socket_path.clone(),
    });

    if canonical_socket_path.exists() {
        let _ = std::fs::remove_file(&canonical_socket_path);
    }

    let listener = UnixListener::bind(&canonical_socket_path)?;
    std::fs::set_permissions(
        &canonical_socket_path,
        std::fs::Permissions::from_mode(0o600),
    )?;

    let verifier = Arc::new(TicketVerifier::new(
        config.secret,
        executor_id.to_string(),
        generation.to_string(),
        workspace_root.display().to_string(),
    ));

    // Print one ready line on stdout so test harnesses / supervisors know socket is bound.
    let ready = serde_json::json!({
        "ready": true,
        "executor_id": executor_id.as_ref(),
        "generation": generation.as_ref(),
        "socket": canonical_socket_path.display().to_string(),
        "workspace_root": workspace_root.display().to_string(),
        "sandbox_backend": sandbox_backend.as_ref(),
    });
    println!("{ready}");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    tokio::spawn(handle_client(
                        stream,
                        registry_tx.clone(),
                        Arc::clone(&verifier),
                        Arc::clone(&sandbox_ctx),
                        Arc::clone(&executor_id),
                        Arc::clone(&generation),
                        Arc::clone(&workspace_root),
                        Arc::clone(&sandbox_backend),
                    ));
                }
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }

    let _ = std::fs::remove_file(&canonical_socket_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BoundedLine, bridge_streams, read_bounded_line};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn attach_bridge_forwards_bidirectionally_and_exits_on_eof() {
        let (mut client_w, local_in) = tokio::io::duplex(256);
        let (local_out, mut client_r) = tokio::io::duplex(256);
        let (mut daemon_w, remote_in) = tokio::io::duplex(256);
        let (remote_out, mut daemon_r) = tokio::io::duplex(256);

        let bridge = tokio::spawn(bridge_streams(local_in, local_out, remote_in, remote_out));

        client_w.write_all(b"{\"type\":\"hello\"}\n").await.unwrap();
        client_w.shutdown().await.unwrap();

        let mut got_req = String::new();
        daemon_r.read_to_string(&mut got_req).await.unwrap();
        assert_eq!(got_req, "{\"type\":\"hello\"}\n");

        daemon_w.write_all(b"{\"type\":\"hello.ok\"}\n").await.unwrap();
        daemon_w.shutdown().await.unwrap();

        let mut got_resp = String::new();
        client_r.read_to_string(&mut got_resp).await.unwrap();
        assert_eq!(got_resp, "{\"type\":\"hello.ok\"}\n");

        bridge.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn read_bounded_line_is_cancel_safe_and_enforces_cap() {
        let (mut w, r) = tokio::io::duplex(256);
        let mut reader = BufReader::new(r);
        let mut buf = Vec::new();
        let mut discarding = false;

        w.write_all(b"{\"part1\":").await.unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let _ = tx.send(());

        // First poll consumes the partial chunk, then cancels via select! when rx resolves.
        let interrupted = tokio::select! {
            biased;
            res = read_bounded_line(&mut reader, &mut buf, 64, &mut discarding) => {
                assert!(res.is_err(), "should not finish without newline: {res:?}");
                false
            }
            _ = &mut rx => true,
        };
        assert!(interrupted);
        assert_eq!(buf, b"{\"part1\":");

        w.write_all(b"\"part2\"}\n").await.unwrap();
        let got = read_bounded_line(&mut reader, &mut buf, 64, &mut discarding).await.unwrap();
        assert_eq!(got, BoundedLine::Line("{\"part1\":\"part2\"}".to_owned()));

        // Oversized line drains silently until newline without duplicate TooLarge frames or tail leak.
        w.write_all(&[b'x'; 100]).await.unwrap();
        let got_oversized = read_bounded_line(&mut reader, &mut buf, 32, &mut discarding).await.unwrap();
        assert_eq!(got_oversized, BoundedLine::TooLarge);
        assert!(discarding);
        w.write_all(b"TAIL_LEAK\nafter_ok\n").await.unwrap();
        let got_next = read_bounded_line(&mut reader, &mut buf, 32, &mut discarding).await.unwrap();
        assert_eq!(got_next, BoundedLine::Line("after_ok".to_owned()));
        assert!(!discarding);
    }
}
