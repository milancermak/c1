#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::time::{Duration, Instant};

use c1_browser::installer::discover_browser_executable;
use c1_proto::browser::{BrowserOpRequest, BrowserOpResponse, BrowserReadMode};
use c1_proto::exec::{ExecRequest, ExecResponse};
use c1_proto::identity::ComponentKeypair;
use c1_proto::ticket::{DEFAULT_EXEC_TICKET_TTL_MS, TicketClaims, TicketSigner};
use c1_proto::transport::{RpcConnection, RpcConnector, UnixRpcConnector};
use c1_sys::is_pid_alive;
use rustix::process::{Pid, Signal, kill_process};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use uuid::Uuid;

fn find_profile_chrome_pids(profile_dir: &std::path::Path) -> Vec<u32> {
    let needle = format!("--user-data-dir={}", profile_dir.display());
    let Ok(out) = std::process::Command::new("ps")
        .args(["-ax", "-o", "pid=,command="])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut pids = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if !trimmed.contains(&needle) {
            continue;
        }
        if let Some(pid_tok) = trimmed.split_whitespace().next()
            && let Ok(pid) = pid_tok.parse::<u32>()
        {
            pids.push(pid);
        }
    }
    pids
}

#[tokio::test]
async fn sigkill_on_c1_execd_reaps_all_spawned_chromium_processes_immediately() {
    if discover_browser_executable(None).is_none() {
        eprintln!("skipping orphan-reaper test: no Chrome/Chromium binary installed on host");
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let http_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                let body = "<html><head><title>Reaper Test</title></head><body><h1>Alive</h1></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut s, resp.as_bytes()).await;
            });
        }
    });

    let exe = env!("CARGO_BIN_EXE_c1-execd");
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let base = std::env::temp_dir().join(format!("c1-reaper-{short_id}"));
    let state_dir = base.join("state");
    let ws = base.join("ws");
    let sock = base.join("e.sock");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let core_kp = ComponentKeypair::from_seed([0x42; 32]);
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
            "exec-reaper",
            "--core-pubkey",
            &core_kp.public_key().to_hex(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let daemon_pid = daemon.id().expect("c1-execd pid");
    let mut daemon_out = BufReader::new(daemon.stdout.take().unwrap());
    let mut ready_line = String::new();
    daemon_out.read_line(&mut ready_line).await.unwrap();
    let ready_json: serde_json::Value = serde_json::from_str(ready_line.trim()).unwrap();
    let generation = ready_json["generation"].as_str().unwrap().to_owned();
    let workspace_root = ready_json["workspace_root"].as_str().unwrap().to_owned();

    let mut conn = UnixRpcConnector::new(&sock)
        .connect()
        .await
        .unwrap()
        .into_json_stream(4 * 1024 * 1024);

    conn.send_json(&ExecRequest::Hello).await.unwrap();
    let hello: ExecResponse = conn.recv_json().await.unwrap().unwrap();
    assert!(matches!(
        hello,
        ExecResponse::HelloOk {
            browser_available: true,
            ..
        }
    ));

    let op = BrowserOpRequest::Navigate {
        profile_id: "reaper-prof".to_owned(),
        tab_id: None,
        url: format!("http://{addr}/"),
        mode: BrowserReadMode::Axtree,
        section: None,
        focus: None,
        since_last: false,
        allow_private_network: true,
        allowed_origins: Vec::new(),
        blocked_origins: Vec::new(),
        new_tab: false,
        operator_initiated: false,
    };
    let digest = op.digest();
    let ticket = signer.sign(&TicketClaims {
        project_id: "proj-reaper",
        epoch: 1,
        executor_id: "exec-reaper",
        generation: &generation,
        workspace_root: &workspace_root,
        action: "browser.op",
        idempotency_key: "nav-1",
        payload_digest: &digest,
        expires_at_ms: signer.expires_in_ms(DEFAULT_EXEC_TICKET_TTL_MS),
        capabilities_digest: None,
    });

    conn.send_json(&ExecRequest::BrowserOp {
        project_id: "proj-reaper".to_owned(),
        epoch: 1,
        idempotency_key: "nav-1".to_owned(),
        ticket,
        request: Box::new(op),
    })
    .await
    .unwrap();

    let resp: ExecResponse = conn.recv_json().await.unwrap().unwrap();
    match resp {
        ExecResponse::BrowserOpOk { result } => match *result {
            BrowserOpResponse::Page { title, .. } => assert_eq!(title, "Reaper Test"),
            other => panic!("unexpected browser op response: {other:?}"),
        },
        other => panic!("expected BrowserOpOk, got {other:?}"),
    }

    let canon_state = std::fs::canonicalize(&state_dir).unwrap();
    let profile_dir = canon_state.join("browser-profiles").join("reaper-prof");
    let chrome_pids = find_profile_chrome_pids(&profile_dir);
    assert!(
        !chrome_pids.is_empty(),
        "expected running Chromium process(es) for profile {}",
        profile_dir.display()
    );
    for &cpid in &chrome_pids {
        assert!(
            is_pid_alive(cpid),
            "chrome pid {cpid} should be alive before SIGKILL"
        );
    }

    // Hard-kill `c1-execd` with SIGKILL (`kill -9`) so zero Rust destructors run!
    let raw_daemon_pid = i32::try_from(daemon_pid).unwrap();
    kill_process(Pid::from_raw(raw_daemon_pid).unwrap(), Signal::KILL).unwrap();
    let _ = daemon.wait().await;
    drop(conn);

    // Wait up to 2.5s for the out-of-process lifeline watchdog to reap the entire Chromium PGID.
    let deadline = Instant::now() + Duration::from_millis(2500);
    loop {
        let surviving: Vec<u32> = chrome_pids
            .iter()
            .copied()
            .filter(|&pid| is_pid_alive(pid))
            .collect();
        let ps_surviving = find_profile_chrome_pids(&profile_dir);
        if surviving.is_empty() && ps_surviving.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Chromium orphan processes survived c1-execd SIGKILL! surviving={surviving:?}, ps={ps_surviving:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    http_task.abort();
    let _ = std::fs::remove_dir_all(&base);
}
