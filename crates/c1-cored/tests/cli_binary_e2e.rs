#![allow(clippy::expect_used, clippy::unwrap_used)]

//! End-to-end verification of the compiled `c1-cored` + `c1-execd` binaries over Unix RPC,
//! HTTP/SSE Web Gateway (`--web-listen`), restart recovery, and graceful `Shutdown`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use c1_proto::core::{C1Request, C1Response};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{
    DEFAULT_MAX_FRAME_BYTES, RpcConnection, RpcConnector, UnixRpcConnector,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use uuid::Uuid;

struct ShortTempRoot {
    dir: PathBuf,
}

impl ShortTempRoot {
    fn new() -> Self {
        let short = &Uuid::now_v7().simple().to_string()[..8];
        let dir = PathBuf::from(format!("/tmp/c1-cli-e2e-{short}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir short temp root");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for ShortTempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn locate_execd_bin() -> PathBuf {
    let cored_bin = PathBuf::from(env!("CARGO_BIN_EXE_c1-cored"));
    cored_bin
        .parent()
        .expect("c1-cored parent dir")
        .join("c1-execd")
}

async fn send_core_rpc(socket: &Path, req: &C1Request) -> C1Response {
    let conn = UnixRpcConnector::new(socket)
        .connect()
        .await
        .expect("connect core socket");
    let mut stream = conn.into_json_stream(DEFAULT_MAX_FRAME_BYTES);
    stream.send_json(req).await.expect("send C1Request");
    stream
        .recv_json::<C1Response>()
        .await
        .expect("recv C1Response")
        .expect("non-EOF C1Response")
}

#[tokio::test]
async fn compiled_c1_cored_and_execd_binaries_serve_unix_rpc_web_gateway_and_restart_cleanly() {
    let tmp = ShortTempRoot::new();
    let run_dir = tmp.path().join("run");
    let config_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let execd_state = tmp.path().join("execd-state");
    let workspace = tmp.path().join("workspace");
    let web_dist = tmp.path().join("web-dist");
    for d in [
        &run_dir,
        &config_dir,
        &data_dir,
        &execd_state,
        &workspace,
        &web_dist,
    ] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    std::fs::write(web_dist.join("index.html"), "<!doctype html><title>C1</title>")
        .expect("write index.html");

    let keypair = ComponentKeypair::generate().expect("generate Ed25519 keypair");
    let seed_hex = keypair.seed_hex();
    let pubkey_hex = keypair.public_key().to_hex();

    let execd_sock = run_dir.join("execd.sock");
    let core_sock = run_dir.join("core.sock");

    let mut execd_child = Command::new(locate_execd_bin())
        .arg("--socket")
        .arg(&execd_sock)
        .arg("--state-dir")
        .arg(&execd_state)
        .arg("--workspace")
        .arg(&workspace)
        .arg("--executor-id")
        .arg("cli-e2e-exec")
        .arg("--core-pubkey")
        .arg(&pubkey_hex)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn c1-execd");

    let mut execd_out = BufReader::new(execd_child.stdout.take().expect("execd stdout")).lines();
    let execd_ready_line = tokio::time::timeout(Duration::from_secs(5), execd_out.next_line())
        .await
        .expect("execd ready timeout")
        .expect("execd ready io")
        .expect("execd ready line");
    let execd_ready: Value = serde_json::from_str(&execd_ready_line).expect("execd ready json");
    assert_eq!(execd_ready["ready"], true);

    let mut core_child = Command::new(env!("CARGO_BIN_EXE_c1-cored"))
        .arg("--socket")
        .arg(&core_sock)
        .arg("--config-dir")
        .arg(&config_dir)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--owner-id")
        .arg("cli-e2e-core")
        .arg("--project-id")
        .arg("proj-cli")
        .arg("--project-name")
        .arg("CLI E2E Project")
        .arg("--workspace")
        .arg(&workspace)
        .arg("--execd-socket")
        .arg(&execd_sock)
        .arg("--core-seed")
        .arg(&seed_hex)
        .arg("--faux")
        .arg("--web-listen")
        .arg("127.0.0.1:0")
        .arg("--web-dist")
        .arg(&web_dist)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn c1-cored");

    let mut core_out = BufReader::new(core_child.stdout.take().expect("core stdout")).lines();
    let core_ready_line = tokio::time::timeout(Duration::from_secs(10), core_out.next_line())
        .await
        .expect("core ready timeout")
        .expect("core ready io")
        .expect("core ready line");
    let core_ready: Value = serde_json::from_str(&core_ready_line).expect("core ready json");
    assert_eq!(core_ready["ready"], true);
    assert_eq!(core_ready["corePubkey"], pubkey_hex);
    let web_origin = core_ready["webOrigin"].as_str().expect("webOrigin").to_owned();
    let token_path = core_ready["webPairTokenPath"]
        .as_str()
        .expect("webPairTokenPath");
    let pair_token = std::fs::read_to_string(token_path)
        .expect("read pair token")
        .trim()
        .to_owned();

    // 1. Unix RPC Hello & Draft persistence
    let hello = send_core_rpc(&core_sock, &C1Request::Hello).await;
    assert!(matches!(hello, C1Response::HelloOk { .. }));
    let draft_resp = send_core_rpc(
        &core_sock,
        &C1Request::DraftSet {
            project_id: "proj-cli".to_owned(),
            conversation_id: None,
            text: "survives-binary-restart".to_owned(),
        },
    )
    .await;
    assert!(matches!(draft_resp, C1Response::Ok { .. }));

    // 2. Web Gateway pairing + authenticated /api/rpc over real HTTP
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest client");
    let pair_res = http
        .post(format!("{web_origin}/api/session/pair"))
        .header("Origin", &web_origin)
        .json(&json!({ "token": pair_token }))
        .send()
        .await
        .expect("POST /api/session/pair");
    assert_eq!(pair_res.status().as_u16(), 200);
    let cookie = pair_res
        .headers()
        .get("set-cookie")
        .expect("Set-Cookie")
        .to_str()
        .expect("cookie str")
        .split(';')
        .next()
        .expect("cookie kv")
        .to_owned();
    let pair_json: Value = pair_res.json().await.expect("pair json");
    let csrf = pair_json["csrfToken"].as_str().expect("csrfToken").to_owned();

    let web_status_res = http
        .post(format!("{web_origin}/api/rpc"))
        .header("Origin", &web_origin)
        .header("Cookie", &cookie)
        .header("x-c1-csrf", &csrf)
        .json(&json!({ "type": "project.status", "projectId": "$active" }))
        .send()
        .await
        .expect("POST /api/rpc");
    assert_eq!(web_status_res.status().as_u16(), 200);
    let web_status_json: Value = web_status_res.json().await.expect("status json");
    assert_eq!(web_status_json["type"], "project.status.ok");
    assert_eq!(web_status_json["draft"], "survives-binary-restart");

    // 3. Graceful Shutdown RPC -> binary exits 0 cleanly!
    let _ = send_core_rpc(&core_sock, &C1Request::Shutdown).await;
    let exit_status = tokio::time::timeout(Duration::from_secs(5), core_child.wait())
        .await
        .expect("core exit timeout")
        .expect("core wait");
    assert!(exit_status.success());

    // 4. Reopen a second `c1-cored` process on the same data_dir and verify state recovery!
    let mut core_reopened = Command::new(env!("CARGO_BIN_EXE_c1-cored"))
        .arg("--socket")
        .arg(&core_sock)
        .arg("--config-dir")
        .arg(&config_dir)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--owner-id")
        .arg("cli-e2e-core")
        .arg("--project-id")
        .arg("proj-cli")
        .arg("--workspace")
        .arg(&workspace)
        .arg("--execd-socket")
        .arg(&execd_sock)
        .arg("--core-seed")
        .arg(&seed_hex)
        .arg("--faux")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("respawn c1-cored");
    let mut reopened_out =
        BufReader::new(core_reopened.stdout.take().expect("reopened stdout")).lines();
    let _ = tokio::time::timeout(Duration::from_secs(10), reopened_out.next_line())
        .await
        .expect("reopen timeout")
        .expect("reopen io")
        .expect("reopen line");

    let recovered = send_core_rpc(
        &core_sock,
        &C1Request::ProjectStatus {
            project_id: "proj-cli".to_owned(),
            conversation_id: None,
            memory_query: None,
        },
    )
    .await;
    assert!(
        matches!(
            recovered,
            C1Response::ProjectStatusOk(ref payload) if payload.draft == "survives-binary-restart"
        ),
        "expected ProjectStatusOk with preserved draft, got {recovered:?}"
    );

    let _ = send_core_rpc(&core_sock, &C1Request::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), core_reopened.wait()).await;
    let _ = execd_child.kill().await;
}
