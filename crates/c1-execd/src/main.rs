mod jobs;
mod sandbox;
mod security;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use c1_proto::exec::{ExecRequest, ExecResponse, JobState, PROTOCOL_VERSION};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::jobs::{RegistryActor, RegistryCmd, SharedVerifier, read_log_range};
use crate::security::{
    FsEditParams, TicketVerifier, bool_field, digest_fields, edit_contained_file,
    format_hashline_slice, list_contained_dir, opt_bool_field, opt_str_field, opt_u32_field,
    opt_u64_field, read_contained_file, resolve_contained_dir, search_contained_files,
    write_contained_file,
};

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

async fn handle_client(
    stream: UnixStream,
    registry: mpsc::Sender<RegistryCmd>,
    verifier: SharedVerifier,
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
        canonical_state_dir,
        (*workspace_root).clone(),
        canonical_socket_path.clone(),
        generation.to_string(),
    )?;
    tokio::spawn(actor.run());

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
    use super::bridge_streams;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
}
