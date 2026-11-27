pub mod jobs;
pub mod proxy;
pub mod sandbox;
pub mod security;

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use c1_proto::exec::{
    ExecRequest, ExecResponse, JobState, PROTOCOL_VERSION, SandboxCapabilities, SandboxTier,
};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{
    BoundedJsonReader, BoundedLine, DEFAULT_MAX_FRAME_BYTES, JsonLineWriter, RpcConnection,
    RpcFrameError, read_bounded_line,
};
use rustix::process::{Pid, Signal, kill_process_group};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::jobs::{RegistryCmd, SharedVerifier, read_log_range};
use crate::proxy::ViolationReporter;
use crate::sandbox::{SandboxContext, prepare_argv_command_with_reporter};
use crate::security::{
    FsEditParams, TicketVerifier, bool_field, digest_fields, edit_contained_file,
    format_hashline_slice, list_contained_dir, opt_bool_field, opt_str_field, opt_u32_field,
    opt_u64_field, read_contained_file, resolve_contained_dir, search_contained_files,
    write_contained_file,
};

const MAX_MCP_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_STDERR_LINE_BYTES: usize = 16 * 1024;
const MCP_STDIO_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

pub fn load_or_create_executor_keypair(state_dir: &Path) -> Result<ComponentKeypair, String> {
    let seed_path = state_dir.join("executor.seed");
    match std::fs::symlink_metadata(&seed_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("refusing symlink or non-regular executor.seed".to_owned());
            }
            std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|err| format!("failed to chmod executor.seed: {err}"))?;
            let raw = Zeroizing::new(
                std::fs::read_to_string(&seed_path)
                    .map_err(|err| format!("failed to read executor.seed: {err}"))?,
            );
            ComponentKeypair::from_seed_hex(&raw)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let kp = ComponentKeypair::generate()?;
            let tmp_path = state_dir.join("executor.seed.tmp");
            if tmp_path.exists() {
                let _ = std::fs::remove_file(&tmp_path);
            }
            let hex_seed = Zeroizing::new(kp.seed_hex());
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("failed to create executor.seed.tmp: {e}"))?;
            file.write_all(hex_seed.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("failed to write executor.seed.tmp: {e}"))?;
            drop(file);
            std::fs::rename(&tmp_path, &seed_path)
                .map_err(|e| format!("failed to rename executor.seed: {e}"))?;
            Ok(kp)
        }
        Err(err) => Err(format!("failed to stat executor.seed: {err}")),
    }
}

pub fn plain_error(code: impl Into<String>, message: impl Into<String>) -> ExecResponse {
    ExecResponse::Error {
        code: code.into(),
        message: message.into(),
        capability_denied: None,
    }
}

async fn send_response<W: AsyncWrite + Unpin>(
    writer: &mut JsonLineWriter<W>,
    resp: &ExecResponse,
) -> Result<(), String> {
    writer.send_json(resp).await.map_err(|e| e.to_string())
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
async fn handle_mcp_stdio_session<R, W>(
    reader: &mut BoundedJsonReader<R>,
    write_half: &mut JsonLineWriter<W>,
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
    capabilities: Option<SandboxCapabilities>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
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
    let cap_digest = capabilities.as_ref().map(SandboxCapabilities::digest);
    if let Err(message) = verifier.verify_with_capabilities(
        &ticket,
        &project_id,
        epoch,
        "mcp.stdio.start",
        &server_id,
        &payload_digest,
        cap_digest.as_deref(),
    ) {
        let _ = send_response(write_half, &plain_error("unauthorized", message)).await;
        return;
    }

    if let Some(ref caps) = capabilities
        && caps.tier != sandbox
    {
        let _ = send_response(
            write_half,
            &plain_error(
                "invalid_request",
                "capabilities.tier must match request sandbox tier",
            ),
        )
        .await;
        return;
    }

    let resolved_cwd =
        match resolve_contained_dir(&sandbox_ctx.workspace_root, cwd.as_deref(), false) {
            Ok(dir) => dir,
            Err(err) => {
                let target = cwd.as_deref().unwrap_or(".");
                let _ = send_response(write_half, &err.into_error_response(target, false)).await;
                return;
            }
        };

    let session_id = format!("mcp-{}", Uuid::now_v7().simple());
    let (violation_tx, mut violation_rx) = mpsc::channel::<c1_proto::exec::CapabilityDenied>(32);
    let mut prepared = match prepare_argv_command_with_reporter(
        sandbox_ctx,
        &session_id,
        &command,
        &args,
        &resolved_cwd,
        sandbox,
        &env_vars,
        capabilities.as_ref(),
        ViolationReporter::Channel(violation_tx),
    ) {
        Ok(prep) => prep,
        Err(err) => {
            let _ = send_response(write_half, &err.into_error_response()).await;
            return;
        }
    };

    let mut child = match prepared.command.spawn() {
        Ok(child) => child,
        Err(err) => {
            if let Some(proxy) = prepared.proxy_handle {
                proxy.shutdown().await;
            }
            if let Some(dir) = prepared.job_tmp_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
            let _ = send_response(
                write_half,
                &plain_error(
                    "start_failed",
                    format!("failed to spawn stdio MCP server: {err}"),
                ),
            )
            .await;
            return;
        }
    };

    let Some(pid) = child.id() else {
        let _ = terminate_mcp_child_and_cleanup(child, 0, prepared.job_tmp_dir).await;
        if let Some(proxy) = prepared.proxy_handle {
            proxy.shutdown().await;
        }
        let _ = send_response(
            write_half,
            &plain_error("start_failed", "spawned stdio MCP server had no pid"),
        )
        .await;
        return;
    };

    let (Some(mut child_stdin), Some(child_stdout), Some(child_stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = terminate_mcp_child_and_cleanup(child, pid, prepared.job_tmp_dir).await;
        if let Some(proxy) = prepared.proxy_handle {
            proxy.shutdown().await;
        }
        let _ = send_response(
            write_half,
            &plain_error("start_failed", "failed to attach stdio pipes for MCP server"),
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
        if let Some(proxy) = prepared.proxy_handle {
            proxy.shutdown().await;
        }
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
    let mut stdout_buf: Vec<u8> = Vec::new();
    let mut stderr_buf: Vec<u8> = Vec::new();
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
                    &plain_error("idle_timeout", "stdio MCP session exceeded idle timeout"),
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
            client_res = reader.next_line_with_cap(MAX_MCP_FRAME_BYTES + 65_536), if pending_stdin.is_none() => {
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
                                        &plain_error(
                                            "frame_too_large",
                                            format!(
                                                "MCP stdio input exceeds {} byte frame cap",
                                                MAX_MCP_FRAME_BYTES
                                            ),
                                        ),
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
                                    &plain_error(
                                        "invalid_request",
                                        "unexpected op during active mcp_stdio session",
                                    ),
                                ).await;
                                break;
                            }
                            Err(err) => {
                                let _ = send_response(
                                    write_half,
                                    &plain_error(
                                        "invalid_request",
                                        format!("malformed mcp_stdio frame: {err}"),
                                    ),
                                ).await;
                                break;
                            }
                        }
                    }
                    Ok(BoundedLine::TooLarge) => {
                        let _ = send_response(
                            write_half,
                            &plain_error(
                                "frame_too_large",
                                format!("client frame exceeded {} byte cap", MAX_MCP_FRAME_BYTES),
                            ),
                        ).await;
                        break;
                    }
                    Ok(BoundedLine::Eof) | Err(_) => {
                        break;
                    }
                }
            }
            Some(denied) = violation_rx.recv() => {
                let _ = send_response(
                    write_half,
                    &ExecResponse::McpStdioCapabilityDenied { denied },
                )
                .await;
            }
            stdout_res = read_bounded_line(&mut stdout_reader, &mut stdout_buf, MAX_MCP_FRAME_BYTES, &mut stdout_discarding) => {
                while let Ok(denied) = violation_rx.try_recv() {
                    if send_response(
                        write_half,
                        &ExecResponse::McpStdioCapabilityDenied { denied },
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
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
                            &plain_error(
                                "frame_too_large",
                                format!(
                                    "stdio MCP server output exceeded {} byte frame cap; terminating process group",
                                    MAX_MCP_FRAME_BYTES
                                ),
                            ),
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
    if let Some(proxy) = prepared.proxy_handle {
        proxy.shutdown().await;
    }
    while let Ok(denied) = violation_rx.try_recv() {
        let _ = send_response(
            write_half,
            &ExecResponse::McpStdioCapabilityDenied { denied },
        )
        .await;
    }
    if send_exit_frame {
        let _ = send_response(
            write_half,
            &ExecResponse::McpStdioExited { exit_code, signal },
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_client<C: RpcConnection>(
    conn: C,
    registry: mpsc::Sender<RegistryCmd>,
    verifier: SharedVerifier,
    sandbox_ctx: Arc<SandboxContext>,
    executor_id: Arc<str>,
    generation: Arc<str>,
    workspace_root: Arc<PathBuf>,
    sandbox_backend: Arc<str>,
    executor_pubkey: Arc<str>,
) {
    let (_peer, mut reader, mut write_half) =
        conn.into_json_stream(DEFAULT_MAX_FRAME_BYTES).into_parts();
    let browser_mgr = sandbox_ctx.browser_manager.clone().unwrap_or_else(|| {
        c1_browser::BrowserManager::spawn(
            sandbox_ctx.state_dir.clone(),
            sandbox_ctx.state_dir.join("browser-cache"),
        )
    });

    loop {
        let req: ExecRequest = match reader.recv_json().await {
            Ok(Some(req)) => req,
            Ok(None) | Err(RpcFrameError::Io(_)) => break,
            Err(RpcFrameError::FrameTooLarge { max_bytes }) => {
                let _ = send_response(
                    &mut write_half,
                    &plain_error(
                        "frame_too_large",
                        format!("request frame exceeded {max_bytes} byte cap"),
                    ),
                )
                .await;
                break;
            }
            Err(RpcFrameError::Json(err)) => {
                let _ = send_response(
                    &mut write_half,
                    &plain_error("invalid_request", format!("malformed JSON request: {err}")),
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
                        executor_pubkey: Some(executor_pubkey.to_string()),
                        browser_available: browser_mgr.is_browser_available(),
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
                capabilities,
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
                let cap_digest = capabilities.as_ref().map(SandboxCapabilities::digest);
                if let Err(message) = verifier.verify_with_capabilities(
                    &ticket,
                    &project_id,
                    epoch,
                    "job.start",
                    &idempotency_key,
                    &digest,
                    cap_digest.as_deref(),
                ) {
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
                        .await;
                    continue;
                }
                if let Some(ref caps) = capabilities
                    && caps.tier != sandbox
                {
                    let _ = send_response(
                        &mut write_half,
                        &plain_error(
                            "invalid_request",
                            "capabilities.tier must match request sandbox tier",
                        ),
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
                        let target = cwd.as_deref().unwrap_or(".");
                        let _ =
                            send_response(&mut write_half, &err.into_error_response(target, false))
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
                        capabilities: capabilities.map(Box::new),
                        reply: tx,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                let resp = match rx.await {
                    Ok(Ok((job, deduplicated))) => ExecResponse::JobStarted { job, deduplicated },
                    Ok(Err(err)) => err.into_error_response(),
                    Err(_) => plain_error("internal", "registry dropped reply"),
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
                    Ok(Err(message)) => plain_error("not_found", message),
                    Err(_) => plain_error("internal", "registry dropped reply"),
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
                        &plain_error("not_found", format!("unknown job_id {job_id}")),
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
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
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
                    Ok(Err(message)) => plain_error("cancel_failed", message),
                    Err(_) => plain_error("internal", "registry dropped reply"),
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
                        let _ =
                            send_response(&mut write_half, &plain_error("attach_failed", message))
                                .await;
                        continue;
                    }
                    Err(_) => break,
                };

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
                                eprintln!(
                                    "c1-execd read_log_range error for {job_id} ({cursor}..{next_end}): {err}"
                                );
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
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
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
                    Err(err) => err.into_error_response(&path, false),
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
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
                        .await;
                    continue;
                }
                let resp =
                    match write_contained_file(&workspace_root, &path, &content, allow_sensitive) {
                        Ok(bytes_written) => ExecResponse::FsWriteOk {
                            path,
                            bytes_written,
                        },
                        Err(err) => err.into_error_response(&path, true),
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
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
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
                    Err(err) => err.into_error_response(&path, true),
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
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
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
                    Err(err) => err.into_error_response(rel_key, false),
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
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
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
                    Err(err) => {
                        err.into_error_response(file_pattern.as_deref().unwrap_or(rel_key), false)
                    }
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
                capabilities,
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
                    capabilities,
                )
                .await;
                break;
            }
            ExecRequest::McpStdioInput { .. } | ExecRequest::McpStdioClose => {
                let _ = send_response(
                    &mut write_half,
                    &plain_error(
                        "no_active_session",
                        "mcp_stdio_input/close received without an active mcp_stdio_start session",
                    ),
                )
                .await;
            }
            ExecRequest::BrowserOp {
                project_id,
                epoch,
                idempotency_key,
                ticket,
                request,
            } => {
                let digest = request.digest();
                if let Err(message) = verifier.verify(
                    &ticket,
                    &project_id,
                    epoch,
                    "browser.op",
                    &idempotency_key,
                    &digest,
                ) {
                    let _ = send_response(&mut write_half, &plain_error("unauthorized", message))
                        .await;
                    continue;
                }
                let resp = match browser_mgr.execute(*request).await {
                    Ok(result) => ExecResponse::BrowserOpOk {
                        result: Box::new(result),
                    },
                    Err(err) => ExecResponse::Error {
                        code: err.code,
                        message: err.message,
                        capability_denied: err.capability_denied.map(|b| *b),
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
        }
    }
}
