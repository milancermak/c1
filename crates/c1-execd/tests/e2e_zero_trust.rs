#![allow(clippy::expect_used, clippy::unwrap_used)]

use c1_proto::exec::{
    ExecRequest, ExecResponse, ProxySecretBinding, SandboxCapabilities, SandboxTier, SecretValue,
};
use c1_proto::identity::ComponentKeypair;
use c1_proto::ticket::{TicketClaims, TicketSigner, bool_field, digest_fields, opt_str_field, opt_u64_field};
use c1_proto::transport::{RpcConnection, RpcConnector, UnixRpcConnector};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use uuid::Uuid;

#[tokio::test]
async fn live_daemon_unix_transport_attach_bridge_and_secret_persistence_isolation() {
    let exe = env!("CARGO_BIN_EXE_c1-execd");
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let base = std::env::temp_dir().join(format!("c1-execd-e2e-{short_id}"));
    let state_dir = base.join("state");
    let ws = base.join("ws");
    let sock = base.join("e.sock");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let core_kp = ComponentKeypair::from_seed([0x77; 32]);
    let signer = TicketSigner::new(core_kp.clone());

    let mut daemon = Command::new(exe)
        .args([
            "--socket",
            &sock.display().to_string(),
            "--state-dir",
            &state_dir.display().to_string(),
            "--workspace",
            &ws.display().to_string(),
            "--executor-id",
            "exec-e2e",
            "--core-pubkey",
            &core_kp.public_key().to_hex(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut daemon_out = BufReader::new(daemon.stdout.take().unwrap());
    let mut ready_line = String::new();
    daemon_out.read_line(&mut ready_line).await.unwrap();
    let ready_json: serde_json::Value = serde_json::from_str(ready_line.trim()).unwrap();
    assert_eq!(ready_json["ready"], serde_json::Value::Bool(true));
    let generation = ready_json["generation"].as_str().unwrap().to_owned();
    let workspace_root = ready_json["workspace_root"].as_str().unwrap().to_owned();
    assert_eq!(ready_json["executor_pubkey"].as_str().unwrap().len(), 64);

    // 1. Exercise `c1-execd attach --socket <path>` stdio bridge against the live UnixRpcListener!
    let mut attach = Command::new(exe)
        .args(["attach", "--socket", &sock.display().to_string()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut attach_in = attach.stdin.take().unwrap();
    attach_in.write_all(b"{\"op\":\"hello\"}\n").await.unwrap();
    drop(attach_in);

    let attach_out = attach.wait_with_output().await.unwrap();
    assert!(attach_out.status.success());
    let hello_resp: ExecResponse = serde_json::from_slice(attach_out.stdout.trim_ascii()).unwrap();
    assert!(matches!(
        hello_resp,
        ExecResponse::HelloOk {
            ref executor_id,
            executor_pubkey: Some(_),
            ..
        } if executor_id == "exec-e2e"
    ));

    // 2. Run a sandboxed job with `SandboxCapabilities` + `ProxySecretBinding` over `UnixRpcConnector`,
    //    verify synthetic `$HOME` works end-to-end, and prove `secret_material` NEVER hits `jobs.json`!
    let mut conn = UnixRpcConnector::new(&sock)
        .connect()
        .await
        .unwrap()
        .into_json_stream(64 * 1024);

    let caps = SandboxCapabilities {
        tier: SandboxTier::WorkspaceWrite,
        bound_secrets: vec![ProxySecretBinding {
            placeholder_token: "C1_PROXY_TOKEN_GH".to_owned(),
            header_name: "Authorization".to_owned(),
            secret_material: SecretValue::new("ghp_NEVER_PERSIST_TO_DISK_987654"),
            allowed_hosts: vec!["api.github.com".to_owned()],
        }],
        synthetic_home: true,
        ..SandboxCapabilities::default()
    };
    let cap_digest = caps.digest();
    let cmd_str = "echo synth_e2e_ok > \"$HOME/.cache/e2e\" && cat \"$HOME/.cache/e2e\"";
    let job_digest = digest_fields(&[
        "job.start",
        cmd_str,
        &opt_str_field(None),
        "workspace_write",
        &opt_u64_field(None),
        bool_field(false),
    ]);
    let ticket = signer.sign(&TicketClaims {
        project_id: "proj-e2e",
        epoch: 1,
        executor_id: "exec-e2e",
        generation: &generation,
        workspace_root: &workspace_root,
        action: "job.start",
        idempotency_key: "e2e-k1",
        payload_digest: &job_digest,
        expires_at_ms: signer.expires_in_ms(c1_proto::ticket::DEFAULT_EXEC_TICKET_TTL_MS),
        capabilities_digest: Some(&cap_digest),
    });

    conn.send_json(&ExecRequest::JobStart {
        project_id: "proj-e2e".to_owned(),
        epoch: 1,
        idempotency_key: "e2e-k1".to_owned(),
        ticket,
        command: cmd_str.to_owned(),
        cwd: None,
        sandbox: SandboxTier::WorkspaceWrite,
        timeout_ms: None,
        allow_sensitive: false,
        capabilities: Some(caps),
    })
    .await
    .unwrap();

    let started: ExecResponse = conn.recv_json().await.unwrap().unwrap();
    let job_id = match started {
        ExecResponse::JobStarted { job, .. } => Some(job.job_id),
        _ => None,
    }
    .expect("expected JobStarted");

    conn.send_json(&ExecRequest::JobAttach {
        job_id,
        epoch: 1,
        cursor: 0,
    })
    .await
    .unwrap();

    let mut output_collected = String::new();
    while let Some(frame) = conn.recv_json::<ExecResponse>().await.unwrap() {
        match frame {
            ExecResponse::JobChunk { data, .. } => output_collected.push_str(&data),
            ExecResponse::JobDone { .. } => break,
            other => {
                assert!(
                    matches!(other, ExecResponse::JobChunk { .. }),
                    "unexpected attach frame: {other:?}"
                );
            }
        }
    }
    assert!(
        output_collected.contains("synth_e2e_ok"),
        "got: {output_collected}"
    );

    let jobs_json_raw = std::fs::read_to_string(state_dir.join("jobs.json")).unwrap();
    assert!(
        !jobs_json_raw.contains("ghp_NEVER_PERSIST_TO_DISK_987654"),
        "bound secret material must NEVER be persisted to jobs.json!"
    );

    let _ = daemon.kill().await;
    let _ = daemon.wait().await;
    let _ = std::fs::remove_dir_all(&base);
}
