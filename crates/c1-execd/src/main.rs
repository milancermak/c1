mod jobs;
mod security;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use c1_proto::exec::{ExecRequest, ExecResponse, JobState, PROTOCOL_VERSION};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::jobs::{RegistryActor, RegistryCmd, SharedVerifier, read_log_range};
use crate::security::{TicketVerifier, read_contained_file, resolve_contained_dir, sha256_hex};

struct Config {
    socket: PathBuf,
    state_dir: PathBuf,
    workspace: PathBuf,
    executor_id: String,
    secret: Vec<u8>,
}

fn parse_args() -> Result<Config, String> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut state_dir = None;
    let mut workspace = None;
    let mut executor_id = None;
    let mut secret_hex = None;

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

    let secret = hex::decode(secret_hex.ok_or_else(|| "missing --secret".to_owned())?)
        .map_err(|_| "--secret must be valid hex".to_owned())?;

    Ok(Config {
        socket: socket.ok_or_else(|| "missing --socket".to_owned())?,
        state_dir: state_dir.ok_or_else(|| "missing --state-dir".to_owned())?,
        workspace: workspace.ok_or_else(|| "missing --workspace".to_owned())?,
        executor_id: executor_id.ok_or_else(|| "missing --executor-id".to_owned())?,
        secret,
    })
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
            } => {
                let digest = sha256_hex(&format!("{command}|{}", cwd.as_deref().unwrap_or("")));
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
                let resolved_cwd = match resolve_contained_dir(&workspace_root, cwd.as_deref()) {
                    Ok(dir) => dir,
                    Err(message) => {
                        let _ = send_response(
                            &mut write_half,
                            &ExecResponse::Error {
                                code: "path_forbidden".to_owned(),
                                message,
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
                        reply: tx,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                let resp = match rx.await {
                    Ok(Ok((job, deduplicated))) => ExecResponse::JobStarted { job, deduplicated },
                    Ok(Err(message)) => ExecResponse::Error {
                        code: "start_failed".to_owned(),
                        message,
                    },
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
                let digest = sha256_hex(&job_id);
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
            } => {
                let digest = sha256_hex(&path);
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
                let resp = match read_contained_file(&workspace_root, &path) {
                    Ok(content) => ExecResponse::FsReadOk { path, content },
                    Err(message) => ExecResponse::Error {
                        code: "path_forbidden".to_owned(),
                        message,
                    },
                };
                let _ = send_response(&mut write_half, &resp).await;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_args()?;
    let workspace_root = Arc::new(std::fs::canonicalize(&config.workspace)?);
    let generation: Arc<str> = Arc::from(Uuid::now_v7().to_string());
    let executor_id: Arc<str> = Arc::from(config.executor_id.clone());

    let (actor, registry_tx) = RegistryActor::open(config.state_dir, generation.to_string())?;
    tokio::spawn(actor.run());

    if let Some(parent) = config.socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if config.socket.exists() {
        let _ = std::fs::remove_file(&config.socket);
    }

    let listener = UnixListener::bind(&config.socket)?;
    std::fs::set_permissions(&config.socket, std::fs::Permissions::from_mode(0o600))?;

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
        "socket": config.socket.display().to_string(),
        "workspace_root": workspace_root.display().to_string(),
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
                    ));
                }
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }

    let _ = std::fs::remove_file(&config.socket);
    Ok(())
}
