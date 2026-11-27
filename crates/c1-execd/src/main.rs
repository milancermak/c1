use std::path::PathBuf;
use std::sync::Arc;

use c1_proto::identity::ComponentPublicKey;
use c1_proto::transport::{
    RpcConnection, RpcConnector, RpcListener, StdioRpcConnection, UnixRpcConnector,
    UnixRpcListener, bridge_streams,
};
use uuid::Uuid;

use c1_execd::jobs::RegistryActor;
use c1_execd::sandbox::{self, SandboxContext};
use c1_execd::security::TicketVerifier;
use c1_execd::{handle_client, load_or_create_executor_keypair};

enum Mode {
    Serve(Box<Config>),
    Attach { socket: PathBuf },
}

struct Config {
    socket: PathBuf,
    state_dir: PathBuf,
    workspace: PathBuf,
    executor_id: String,
    core_pubkey: ComponentPublicKey,
}

fn parse_args() -> Result<Mode, String> {
    parse_args_from(
        std::env::args().skip(1),
        std::env::var("C1_CORE_PUBKEY").ok(),
    )
}

fn parse_args_from<I: Iterator<Item = String>>(
    args: I,
    env_core_pubkey: Option<String>,
) -> Result<Mode, String> {
    let mut args = args.peekable();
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
    let mut core_pubkey_hex = env_core_pubkey;

    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--socket" => socket = Some(PathBuf::from(value)),
            "--state-dir" => state_dir = Some(PathBuf::from(value)),
            "--workspace" => workspace = Some(PathBuf::from(value)),
            "--executor-id" => executor_id = Some(value),
            "--core-pubkey" => core_pubkey_hex = Some(value),
            other => return Err(format!("unknown argument {other}")),
        }
    }

    let raw_pubkey =
        core_pubkey_hex.ok_or_else(|| "missing --core-pubkey (or C1_CORE_PUBKEY)".to_owned())?;
    let core_pubkey = ComponentPublicKey::from_hex(&raw_pubkey)
        .map_err(|err| format!("invalid --core-pubkey: {err}"))?;

    Ok(Mode::Serve(Box::new(Config {
        socket: socket.ok_or_else(|| "missing --socket".to_owned())?,
        state_dir: state_dir.ok_or_else(|| "missing --state-dir".to_owned())?,
        workspace: workspace.ok_or_else(|| "missing --workspace".to_owned())?,
        executor_id: executor_id.ok_or_else(|| "missing --executor-id".to_owned())?,
        core_pubkey,
    })))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let uid = rustix::process::getuid().as_raw();
    let config = match parse_args()? {
        Mode::Attach { socket } => {
            let remote = UnixRpcConnector::new(&socket)
                .with_expected_uid(uid)
                .connect()
                .await?;
            let (_peer, remote_in, remote_out) = remote.into_split();
            let (_stdio_peer, local_in, local_out) = StdioRpcConnection::stdio().into_split();
            bridge_streams(local_in, local_out, remote_in, remote_out).await?;
            return Ok(());
        }
        Mode::Serve(cfg) => *cfg,
    };
    let workspace_root = Arc::new(std::fs::canonicalize(&config.workspace)?);
    std::fs::create_dir_all(&config.state_dir)?;
    let canonical_state_dir = std::fs::canonicalize(&config.state_dir)?;
    let executor_kp = load_or_create_executor_keypair(&canonical_state_dir)?;
    let executor_pubkey: Arc<str> = Arc::from(executor_kp.public_key().to_hex());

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

    let browser_mgr = c1_browser::BrowserManager::spawn(
        canonical_state_dir.clone(),
        canonical_state_dir.join("browser-cache"),
    );

    let sandbox_ctx = Arc::new(
        SandboxContext::new(
            (*workspace_root).clone(),
            canonical_state_dir,
            canonical_socket_path.clone(),
        )
        .with_browser_manager(browser_mgr.clone()),
    );

    let mut listener = UnixRpcListener::bind_with_uid(&canonical_socket_path, uid)?;

    let verifier = Arc::new(TicketVerifier::new(
        config.core_pubkey,
        executor_id.to_string(),
        generation.to_string(),
        workspace_root.display().to_string(),
    ));

    let ready = serde_json::json!({
        "ready": true,
        "executor_id": executor_id.as_ref(),
        "executor_pubkey": executor_pubkey.as_ref(),
        "generation": generation.as_ref(),
        "socket": canonical_socket_path.display().to_string(),
        "workspace_root": workspace_root.display().to_string(),
        "sandbox_backend": sandbox_backend.as_ref(),
    });
    println!("{ready}");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok(conn) = accepted {
                    tokio::spawn(handle_client(
                        conn,
                        registry_tx.clone(),
                        Arc::clone(&verifier),
                        Arc::clone(&sandbox_ctx),
                        Arc::clone(&executor_id),
                        Arc::clone(&generation),
                        Arc::clone(&workspace_root),
                        Arc::clone(&sandbox_backend),
                        Arc::clone(&executor_pubkey),
                    ));
                }
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }

    browser_mgr.shutdown().await;
    let _ = std::fs::remove_file(&canonical_socket_path);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use c1_execd::security::{bool_field, digest_fields, opt_bool_field, opt_str_field, opt_u64_field};
    use c1_proto::exec::{
        CapabilityDenied, CapabilityKind, ExecRequest, ExecResponse, SandboxCapabilities,
        SandboxTier,
    };
    use c1_proto::identity::ComponentKeypair;
    use c1_proto::ticket::{TicketClaims, TicketSigner};
    use c1_proto::transport::{PeerIdentity, StreamRpcConnection};

    #[test]
    fn cli_requires_core_pubkey_and_rejects_legacy_symmetric_secret() {
        let core_kp = ComponentKeypair::from_seed([0x55; 32]);
        let pub_hex = core_kp.public_key().to_hex();

        let legacy = parse_args_from(
            [
                "--socket",
                "/tmp/a.sock",
                "--state-dir",
                "/tmp/st",
                "--workspace",
                "/tmp/ws",
                "--executor-id",
                "exec-1",
                "--secret",
                &pub_hex,
            ]
            .into_iter()
            .map(str::to_owned),
            None,
        );
        assert!(legacy.is_err());

        let parsed = parse_args_from(
            [
                "--socket",
                "/tmp/a.sock",
                "--state-dir",
                "/tmp/st",
                "--workspace",
                "/tmp/ws",
                "--executor-id",
                "exec-1",
            ]
            .into_iter()
            .map(str::to_owned),
            Some(pub_hex),
        )
        .unwrap();
        assert!(matches!(parsed, Mode::Serve(_)));
    }

    #[tokio::test]
    async fn e2e_rpc_enforces_ed25519_tickets_and_structured_capability_denied_errors() {
        let base = std::env::temp_dir().join(format!("c1-execd-rpc-{}", Uuid::now_v7()));
        let state_dir = base.join("state");
        let ws = base.join("ws");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("readme.txt"), "hello zero trust\n").unwrap();
        std::fs::write(ws.join(".env"), "API_SECRET=blocked\n").unwrap();

        let canon_ws = std::fs::canonicalize(&ws).unwrap();
        let canon_state = std::fs::canonicalize(&state_dir).unwrap();
        let sock_path = canon_state.join("execd.sock");

        let core_kp = ComponentKeypair::from_seed([0x11; 32]);
        let exec_kp = load_or_create_executor_keypair(&canon_state).unwrap();
        let exec_pubkey_hex = exec_kp.public_key().to_hex();

        let signer = TicketSigner::new(core_kp.clone());
        let forged_signer = TicketSigner::new(exec_kp);

        let generation = "gen-rpc-1".to_owned();
        let executor_id = "exec-local".to_owned();
        let ws_str = canon_ws.display().to_string();

        let (actor, registry_tx) = RegistryActor::open(
            canon_state.clone(),
            canon_ws.clone(),
            sock_path.clone(),
            generation.clone(),
        )
        .unwrap();
        tokio::spawn(actor.run());

        let verifier = Arc::new(TicketVerifier::new(
            core_kp.public_key(),
            executor_id.clone(),
            generation.clone(),
            ws_str.clone(),
        ));
        let sandbox_ctx = Arc::new(SandboxContext::new(
            canon_ws.clone(),
            canon_state.clone(),
            sock_path,
        ));

        let (client_in, server_out) = tokio::io::duplex(64 * 1024);
        let (server_in, client_out) = tokio::io::duplex(64 * 1024);
        let srv_conn = StreamRpcConnection::new(
            PeerIdentity::UnixPeer {
                uid: rustix::process::getuid().as_raw(),
                pid: None,
            },
            server_in,
            server_out,
        );
        let srv_task = tokio::spawn(handle_client(
            srv_conn,
            registry_tx,
            verifier,
            sandbox_ctx,
            Arc::from(executor_id.as_str()),
            Arc::from(generation.as_str()),
            Arc::new(canon_ws.clone()),
            Arc::from(sandbox::detect_sandbox_backend().as_str()),
            Arc::from(exec_pubkey_hex.as_str()),
        ));

        let mut client = StreamRpcConnection::new(PeerIdentity::StdioBridge, client_in, client_out)
            .into_json_stream(64 * 1024);

        client.send_json(&ExecRequest::Hello).await.unwrap();
        let hello: ExecResponse = client.recv_json().await.unwrap().unwrap();
        assert!(matches!(
            hello,
            ExecResponse::HelloOk {
                executor_pubkey: Some(ref pk),
                ..
            } if pk == &exec_pubkey_hex
        ));

        let read_digest = digest_fields(&[
            "fs.read",
            "readme.txt",
            &opt_u64_field(None),
            &opt_u64_field(None),
            opt_bool_field(None),
            bool_field(false),
        ]);
        let read_claims = TicketClaims {
            project_id: "p1",
            epoch: 1,
            executor_id: &executor_id,
            generation: &generation,
            workspace_root: &ws_str,
            action: "fs.read",
            idempotency_key: "readme.txt",
            payload_digest: &read_digest,
            expires_at_ms: signer.expires_in_ms(c1_proto::ticket::DEFAULT_FS_TICKET_TTL_MS),
            capabilities_digest: None,
        };
        // Expired ticket must be rejected by c1-execd even when validly signed by Core.
        let expired_read_claims = TicketClaims {
            expires_at_ms: signer
                .now_unix_ms()
                .saturating_sub(c1_proto::ticket::TICKET_CLOCK_SKEW_MS + 1_000),
            ..read_claims
        };
        client
            .send_json(&ExecRequest::FsRead {
                project_id: "p1".to_owned(),
                epoch: 1,
                ticket: signer.sign(&expired_read_claims),
                path: "readme.txt".to_owned(),
                offset: None,
                limit: None,
                hashline: None,
                allow_sensitive: false,
            })
            .await
            .unwrap();
        let expired_resp: ExecResponse = client.recv_json().await.unwrap().unwrap();
        assert!(matches!(
            expired_resp,
            ExecResponse::Error { ref code, ref message, .. }
                if code == "unauthorized" && message.contains("expired")
        ));
        client
            .send_json(&ExecRequest::FsRead {
                project_id: "p1".to_owned(),
                epoch: 1,
                ticket: forged_signer.sign(&read_claims),
                path: "readme.txt".to_owned(),
                offset: None,
                limit: None,
                hashline: None,
                allow_sensitive: false,
            })
            .await
            .unwrap();
        let forged_resp: ExecResponse = client.recv_json().await.unwrap().unwrap();
        assert!(matches!(
            forged_resp,
            ExecResponse::Error { ref code, .. } if code == "unauthorized"
        ));

        client
            .send_json(&ExecRequest::FsRead {
                project_id: "p1".to_owned(),
                epoch: 1,
                ticket: signer.sign(&read_claims),
                path: "readme.txt".to_owned(),
                offset: None,
                limit: None,
                hashline: None,
                allow_sensitive: false,
            })
            .await
            .unwrap();
        let ok_read: ExecResponse = client.recv_json().await.unwrap().unwrap();
        assert!(matches!(
            ok_read,
            ExecResponse::FsReadOk { ref content, .. } if content.contains("hello zero trust")
        ));

        let env_digest = digest_fields(&[
            "fs.read",
            ".env",
            &opt_u64_field(None),
            &opt_u64_field(None),
            opt_bool_field(None),
            bool_field(false),
        ]);
        let env_claims = TicketClaims {
            idempotency_key: ".env",
            payload_digest: &env_digest,
            ..read_claims
        };
        client
            .send_json(&ExecRequest::FsRead {
                project_id: "p1".to_owned(),
                epoch: 1,
                ticket: signer.sign(&env_claims),
                path: ".env".to_owned(),
                offset: None,
                limit: None,
                hashline: None,
                allow_sensitive: false,
            })
            .await
            .unwrap();
        let sec_resp: ExecResponse = client.recv_json().await.unwrap().unwrap();
        assert!(matches!(
            sec_resp,
            ExecResponse::Error {
                ref code,
                capability_denied: Some(CapabilityDenied {
                    kind: CapabilityKind::SecretPath,
                    ref target,
                    ..
                }),
                ..
            } if code == "secret_path_denied" && target == ".env"
        ));

        let write_digest =
            digest_fields(&["fs.write", "../outside.txt", "bad", bool_field(false)]);
        let write_claims = TicketClaims {
            action: "fs.write",
            idempotency_key: "../outside.txt",
            payload_digest: &write_digest,
            ..read_claims
        };
        client
            .send_json(&ExecRequest::FsWrite {
                project_id: "p1".to_owned(),
                epoch: 1,
                ticket: signer.sign(&write_claims),
                path: "../outside.txt".to_owned(),
                content: "bad".to_owned(),
                allow_sensitive: false,
            })
            .await
            .unwrap();
        let escape_resp: ExecResponse = client.recv_json().await.unwrap().unwrap();
        assert!(matches!(
            escape_resp,
            ExecResponse::Error {
                ref code,
                capability_denied: Some(CapabilityDenied {
                    kind: CapabilityKind::FsWrite,
                    ..
                }),
                ..
            } if code == "path_forbidden"
        ));

        let bad_caps = SandboxCapabilities {
            tier: SandboxTier::WorkspaceWrite,
            env_allowlist: vec!["LD_PRELOAD".to_owned()],
            ..SandboxCapabilities::default()
        };
        let cap_digest = bad_caps.digest();
        let job_digest = digest_fields(&[
            "job.start",
            "echo hi",
            &opt_str_field(None),
            "workspace_write",
            &opt_u64_field(None),
            bool_field(false),
        ]);
        let job_claims = TicketClaims {
            action: "job.start",
            idempotency_key: "job-bad-env",
            payload_digest: &job_digest,
            capabilities_digest: Some(&cap_digest),
            ..read_claims
        };
        client
            .send_json(&ExecRequest::JobStart {
                project_id: "p1".to_owned(),
                epoch: 1,
                idempotency_key: "job-bad-env".to_owned(),
                ticket: signer.sign(&job_claims),
                command: "echo hi".to_owned(),
                cwd: None,
                sandbox: SandboxTier::WorkspaceWrite,
                timeout_ms: None,
                allow_sensitive: false,
                capabilities: Some(bad_caps),
            })
            .await
            .unwrap();
        let env_err_resp: ExecResponse = client.recv_json().await.unwrap().unwrap();
        assert!(matches!(
            env_err_resp,
            ExecResponse::Error {
                capability_denied: Some(CapabilityDenied {
                    kind: CapabilityKind::EnvVar,
                    ref target,
                    ..
                }),
                ..
            } if target == "LD_PRELOAD"
        ));

        drop(client);
        srv_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }
}
