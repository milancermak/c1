#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use c1_cored::shared::{BoxFuture, WebGatewayDaemon};
use c1_cored::web_gateway::{
    C1WebGateway, MAX_BODY_BYTES, MAX_PAIR_FAILURES_PER_MIN, WebGatewayConfig, WebGatewayIntervals,
};
use c1_proto::core::{C1Request, C1Response, ProjectStatusPayload, ProjectSummary};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};

enum DaemonActorCmd {
    GetActiveProject {
        reply: oneshot::Sender<String>,
    },
    SetActiveProject {
        project_id: String,
        reply: oneshot::Sender<()>,
    },
    HandleRpc {
        req: Box<C1Request>,
        reply: oneshot::Sender<C1Response>,
    },
    TakeObservedProjectIds {
        reply: oneshot::Sender<Vec<String>>,
    },
}

/// Lock-free actor-backed mock [`WebGatewayDaemon`] (zero `Mutex` / `RwLock`).
struct MockWebGatewayDaemon {
    cmd_tx: mpsc::UnboundedSender<DaemonActorCmd>,
    changes_tx: watch::Sender<u64>,
    changes_rx: watch::Receiver<u64>,
    busy: AtomicBool,
}

impl MockWebGatewayDaemon {
    fn new(initial_project_id: &str) -> Arc<Self> {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<DaemonActorCmd>();
        let (changes_tx, changes_rx) = watch::channel(0u64);
        let mut active_project_id = initial_project_id.to_owned();
        let mut observed_project_ids: Vec<String> = Vec::new();
        let mut draft = String::new();

        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    DaemonActorCmd::GetActiveProject { reply } => {
                        let _ = reply.send(active_project_id.clone());
                    }
                    DaemonActorCmd::SetActiveProject { project_id, reply } => {
                        active_project_id = project_id;
                        let _ = reply.send(());
                    }
                    DaemonActorCmd::TakeObservedProjectIds { reply } => {
                        let taken = std::mem::take(&mut observed_project_ids);
                        let _ = reply.send(taken);
                    }
                    DaemonActorCmd::HandleRpc { req, reply } => {
                        let resp = match *req {
                            C1Request::Hello => C1Response::HelloOk {
                                owner_id: "mock-core-owner".to_owned(),
                                project_id: active_project_id.clone(),
                                authority: None,
                                pid: 4242,
                                model_mode: "faux".to_owned(),
                            },
                            C1Request::ProjectsList => C1Response::ProjectsListOk {
                                active_project_id: active_project_id.clone(),
                                projects: vec![ProjectSummary {
                                    project_id: active_project_id.clone(),
                                    name: "Alpha Project".to_owned(),
                                    workspace_path: "/tmp/alpha".to_owned(),
                                    owner_id: "mock-core-owner".to_owned(),
                                    owner_socket: "/tmp/core.sock".to_owned(),
                                    epoch: 1,
                                    created_at_ms: 1000,
                                    updated_at_ms: 1000,
                                }],
                            },
                            C1Request::ProjectSelect { project_id } => {
                                observed_project_ids.push(project_id.clone());
                                active_project_id = project_id;
                                C1Response::Ok { data: None }
                            }
                            C1Request::DraftSet {
                                project_id, text, ..
                            } => {
                                observed_project_ids.push(project_id);
                                draft = text;
                                C1Response::Ok { data: None }
                            }
                            C1Request::ProjectStatus { project_id, .. } => {
                                observed_project_ids.push(project_id);
                                C1Response::ProjectStatusOk(Box::new(ProjectStatusPayload {
                                    authority: None,
                                    read_only: false,
                                    conversation_id: "0".to_owned(),
                                    model: None,
                                    draft: draft.clone(),
                                    approvals: Vec::new(),
                                    policy_rules: Vec::new(),
                                    blocked_egress: Vec::new(),
                                    egress_packs: Vec::new(),
                                    questions: Vec::new(),
                                    jobs: Vec::new(),
                                    messages: Vec::new(),
                                    live_assistant_text: String::new(),
                                    live_tools: Vec::new(),
                                    run_failure: None,
                                    is_idle: true,
                                    sleeping_tasks: Vec::new(),
                                    submissions: Vec::new(),
                                    chats: Vec::new(),
                                    modules: Vec::new(),
                                    mcp_servers: Vec::new(),
                                    memory_nodes: Vec::new(),
                                    timeline: Vec::new(),
                                    schedules: Vec::new(),
                                    verifications: Vec::new(),
                                    councils: Vec::new(),
                                    standby: None,
                                    executor: None,
                                    backups: Vec::new(),
                                    cache_telemetry: None,
                                    compaction: None,
                                    browser_tabs: Vec::new(),
                                    browser_handoffs: Vec::new(),
                                    browser_saved_logins: Vec::new(),
                                    attached_browser_profiles: Vec::new(),
                                }))
                            }
                            other => C1Response::Error {
                                code: "unsupported_in_mock".to_owned(),
                                message: format!("Unhandled mock request: {other:?}"),
                            },
                        };
                        let _ = reply.send(resp);
                    }
                }
            }
        });

        Arc::new(Self {
            cmd_tx,
            changes_tx,
            changes_rx,
            busy: AtomicBool::new(false),
        })
    }

    fn bump_change(&self) {
        let next = self.changes_tx.borrow().saturating_add(1);
        let _ = self.changes_tx.send(next);
    }

    fn set_busy(&self, is_busy: bool) {
        self.busy.store(is_busy, Ordering::SeqCst);
    }

    async fn set_active_project(&self, project_id: &str) {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(DaemonActorCmd::SetActiveProject {
            project_id: project_id.to_owned(),
            reply: tx,
        });
        let _ = rx.await;
    }

    async fn take_observed_project_ids(&self) -> Vec<String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(DaemonActorCmd::TakeObservedProjectIds { reply: tx });
        rx.await.unwrap_or_default()
    }
}

impl WebGatewayDaemon for MockWebGatewayDaemon {
    fn handle_rpc(&self, req: C1Request) -> BoxFuture<'_, C1Response> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let _ = self.cmd_tx.send(DaemonActorCmd::HandleRpc {
                req: Box::new(req),
                reply: tx,
            });
            rx.await.unwrap_or_else(|_| C1Response::Error {
                code: "daemon_closed".to_owned(),
                message: "Mock daemon actor exited".to_owned(),
            })
        })
    }

    fn active_project_id(&self) -> BoxFuture<'_, String> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let _ = self
                .cmd_tx
                .send(DaemonActorCmd::GetActiveProject { reply: tx });
            rx.await.unwrap_or_default()
        })
    }

    fn is_any_slot_busy(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.busy.load(Ordering::SeqCst) })
    }

    fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes_rx.clone()
    }
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client")
}

fn assert_security_headers(headers: &reqwest::header::HeaderMap) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        headers
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("missing Content-Security-Policy header");
    assert!(csp.contains("default-src 'self'"), "unexpected CSP: {csp}");
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "unexpected CSP: {csp}"
    );
}

#[tokio::test]
async fn start_rejects_non_loopback_cleartext_and_short_pair_tokens() {
    let tmp = TempDir::new().unwrap();
    let daemon = MockWebGatewayDaemon::new("alpha");

    // 1. Non-loopback bind without --web-allow-remote-proxy -> rejected.
    let err_remote = C1WebGateway::start(
        daemon.clone(),
        WebGatewayConfig::new("0.0.0.0", 0, tmp.path().join("cfg1")),
    )
    .await
    .err()
    .expect("expected non-loopback rejection");
    assert!(
        err_remote.contains("Refusing non-loopback"),
        "got: {err_remote}"
    );

    // 2. Non-loopback bind WITH allow_remote_proxy, but missing or http:// public_origin -> rejected.
    let mut cfg_no_https = WebGatewayConfig::new("0.0.0.0", 0, tmp.path().join("cfg2"));
    cfg_no_https.allow_remote_proxy = true;
    assert!(C1WebGateway::start(daemon.clone(), cfg_no_https).await.is_err());

    let mut cfg_http_proxy = WebGatewayConfig::new("0.0.0.0", 0, tmp.path().join("cfg3"));
    cfg_http_proxy.allow_remote_proxy = true;
    cfg_http_proxy.public_origin = Some("http://127.0.0.1:4310".to_owned());
    let err_need_https = C1WebGateway::start(daemon.clone(), cfg_http_proxy)
        .await
        .err()
        .expect("expected https requirement");
    assert!(err_need_https.contains("https://"), "got: {err_need_https}");

    // 3. Cleartext http:// non-loopback --web-origin rejected even on loopback listen_host.
    let mut cfg_cleartext_origin = WebGatewayConfig::new("127.0.0.1", 0, tmp.path().join("cfg4"));
    cfg_cleartext_origin.public_origin = Some("http://c1.example.com:8080".to_owned());
    let err_cleartext = C1WebGateway::start(daemon.clone(), cfg_cleartext_origin)
        .await
        .err()
        .expect("expected cleartext origin rejection");
    assert!(
        err_cleartext.contains("Refusing cleartext http://"),
        "got: {err_cleartext}"
    );

    // 4. Short (<16 char) explicit pair token rejected.
    let mut cfg_short_tok = WebGatewayConfig::new("127.0.0.1", 0, tmp.path().join("cfg5"));
    cfg_short_tok.pair_token = Some("short-12345".to_owned());
    let err_short = C1WebGateway::start(daemon.clone(), cfg_short_tok)
        .await
        .err()
        .expect("expected short token rejection");
    assert!(
        err_short.contains("at least 16 characters"),
        "got: {err_short}"
    );

    // 5. Non-existent --web-dist directory rejected.
    let mut cfg_bad_dist = WebGatewayConfig::new("127.0.0.1", 0, tmp.path().join("cfg6"));
    cfg_bad_dist.web_dist_dir = Some(tmp.path().join("does-not-exist"));
    assert!(C1WebGateway::start(daemon, cfg_bad_dist).await.is_err());
}

#[tokio::test]
async fn unauthenticated_endpoints_and_sliding_window_pair_rate_limiter() {
    let tmp = TempDir::new().unwrap();
    let daemon = MockWebGatewayDaemon::new("alpha");
    let gw = C1WebGateway::start(
        daemon,
        WebGatewayConfig::new("127.0.0.1", 0, tmp.path().join("config")),
    )
    .await
    .unwrap();
    let origin = gw.origin().to_owned();
    let client = no_redirect_client();

    // Unauthenticated /api/session -> 200 { authenticated: false, csrfToken: "" }.
    let sess_res = client
        .get(format!("{origin}/api/session"))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_res.status(), StatusCode::OK);
    assert_security_headers(sess_res.headers());
    let sess_json: JsonValue = sess_res.json().await.unwrap();
    assert_eq!(sess_json, json!({ "authenticated": false, "csrfToken": "" }));

    // Unauthenticated /api/rpc -> 401.
    let rpc_res = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", &origin)
        .json(&json!({ "type": "hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_res.status(), StatusCode::UNAUTHORIZED);

    // Unauthenticated /api/events -> 401; cross-site Sec-Fetch-Site -> 403.
    let ev_res = client
        .get(format!("{origin}/api/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(ev_res.status(), StatusCode::UNAUTHORIZED);

    let cross_site_ev = client
        .get(format!("{origin}/api/events"))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site_ev.status(), StatusCode::FORBIDDEN);

    // 10 bad pairing attempts -> 401; 11th attempt -> 429 rate limit!
    for attempt in 1..=MAX_PAIR_FAILURES_PER_MIN {
        let bad = client
            .post(format!("{origin}/api/session/pair"))
            .header("origin", &origin)
            .json(&json!({ "token": format!("wrong-pair-token-attempt-{attempt}") }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should return 401"
        );
    }

    let eleventh = client
        .post(format!("{origin}/api/pair"))
        .header("origin", &origin)
        .json(&json!({ "token": "wrong-pair-token-attempt-11" }))
        .send()
        .await
        .unwrap();
    assert_eq!(eleventh.status(), StatusCode::TOO_MANY_REQUESTS);

    gw.stop().await;
}

#[tokio::test]
async fn pairing_cookie_csrf_origin_rpc_and_batch_active_placeholder() {
    let tmp = TempDir::new().unwrap();
    let config_dir = tmp.path().join("config");
    let daemon = MockWebGatewayDaemon::new("alpha");

    let gw = C1WebGateway::start(
        daemon.clone(),
        WebGatewayConfig::new("127.0.0.1", 0, &config_dir),
    )
    .await
    .unwrap();
    let origin = gw.origin().to_owned();
    assert!(origin.starts_with("http://127.0.0.1:"));
    assert!(gw.port() > 0);

    // Verify 0600 web.pair-token file permissions and 32-char base64url token.
    let tok_meta = std::fs::metadata(gw.token_path()).unwrap();
    assert_eq!(tok_meta.permissions().mode() & 0o777, 0o600);
    let pair_token = std::fs::read_to_string(gw.token_path())
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(pair_token.len(), 32);

    let client = no_redirect_client();

    // Dynamic origin bootstrap endpoint.
    let boot_res = client
        .get(format!("{origin}/assets/c1-origin.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(boot_res.status(), StatusCode::OK);
    assert_eq!(
        boot_res.json::<JsonValue>().await.unwrap(),
        json!({ "origin": origin })
    );

    // Evil Origin on /api/session/pair -> 403.
    let evil_pair = client
        .post(format!("{origin}/api/session/pair"))
        .header("origin", "https://evil.example")
        .json(&json!({ "token": pair_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_pair.status(), StatusCode::FORBIDDEN);

    // Missing Origin on /api/session/pair -> 403.
    let no_origin_pair = client
        .post(format!("{origin}/api/session/pair"))
        .json(&json!({ "token": pair_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_origin_pair.status(), StatusCode::FORBIDDEN);

    // Valid pair -> 200 OK, HttpOnly; SameSite=Strict; Path=/ cookie + csrfToken.
    let pair_res = client
        .post(format!("{origin}/api/session/pair"))
        .header("origin", &origin)
        .json(&json!({ "token": pair_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(pair_res.status(), StatusCode::OK);
    assert_security_headers(pair_res.headers());
    let set_cookie = pair_res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("missing Set-Cookie")
        .to_owned();
    assert!(set_cookie.starts_with("c1_session="), "got: {set_cookie}");
    assert!(set_cookie.contains("HttpOnly"), "got: {set_cookie}");
    assert!(set_cookie.contains("SameSite=Strict"), "got: {set_cookie}");
    assert!(set_cookie.contains("Path=/"), "got: {set_cookie}");
    assert!(!set_cookie.contains("Secure"), "loopback HTTP omits Secure");

    let session_cookie = set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();
    let pair_body: JsonValue = pair_res.json().await.unwrap();
    assert_eq!(pair_body["ok"], json!(true));
    let csrf_token = pair_body["csrfToken"]
        .as_str()
        .expect("csrfToken")
        .to_owned();
    assert!(csrf_token.len() >= 32);

    // Authenticated /api/session returns authenticated: true and matching csrfToken.
    let auth_sess = client
        .get(format!("{origin}/api/session"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(
        auth_sess.json::<JsonValue>().await.unwrap(),
        json!({ "authenticated": true, "csrfToken": csrf_token })
    );

    // Missing x-c1-csrf -> 403.
    let missing_csrf = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .json(&json!({ "type": "hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    // Wrong x-c1-csrf -> 403.
    let bad_csrf = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", "wrong-csrf-token-value")
        .json(&json!({ "type": "hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // Evil Origin on authenticated /api/rpc -> 403.
    let evil_rpc = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", "https://evil.example")
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .json(&json!({ "type": "hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_rpc.status(), StatusCode::FORBIDDEN);

    // Shutdown over Web Gateway -> 403 forbidden!
    let shutdown_rpc = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .json(&json!({ "type": "shutdown" }))
        .send()
        .await
        .unwrap();
    assert_eq!(shutdown_rpc.status(), StatusCode::FORBIDDEN);

    // Oversized > 2 MiB body -> 413 Payload Too Large.
    let huge_body = vec![b'a'; MAX_BODY_BYTES + 1024];
    let too_large = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .header("content-type", "application/json")
        .body(huge_body)
        .send()
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Valid /api/rpc Hello -> 200 OK.
    let hello_res = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .json(&json!({ "type": "hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(hello_res.status(), StatusCode::OK);
    let hello_json: JsonValue = hello_res.json().await.unwrap();
    assert_eq!(hello_json["type"], json!("hello.ok"));
    assert_eq!(hello_json["ownerId"], json!("mock-core-owner"));

    // Valid /api/rpc/batch & /api/batch with "$active" projectId resolution and mid-batch ProjectSelect!
    let batch_res = client
        .post(format!("{origin}/api/rpc/batch"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .json(&json!({
            "requests": [
                { "type": "hello" },
                { "type": "project.status", "projectId": "$active" },
                { "type": "project.select", "projectId": "beta" },
                { "type": "draft.set", "projectId": "$active", "text": "Updated on beta" },
                { "type": "shutdown" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(batch_res.status(), StatusCode::OK);
    let batch_json: JsonValue = batch_res.json().await.unwrap();
    let responses = batch_json["responses"].as_array().expect("responses array");
    assert_eq!(responses.len(), 5);
    assert_eq!(responses[0]["type"], json!("hello.ok"));
    assert_eq!(responses[1]["type"], json!("project.status.ok"));
    assert_eq!(responses[2]["type"], json!("ok"));
    assert_eq!(responses[3]["type"], json!("ok"));
    assert_eq!(responses[4]["type"], json!("error"));
    assert_eq!(responses[4]["code"], json!("forbidden"));

    // Verify "$active" resolved to "alpha" before ProjectSelect("beta") and "beta" after!
    let observed = daemon.take_observed_project_ids().await;
    assert_eq!(observed, vec!["alpha", "beta", "beta"]);

    // Also verify `/api/batch` alias and batch-size limit (>32 -> 400).
    let alias_batch = client
        .post(format!("{origin}/api/batch"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .json(&json!({
            "requests": [{ "type": "project.status", "projectId": "$active" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(alias_batch.status(), StatusCode::OK);
    let alias_json: JsonValue = alias_batch.json().await.unwrap();
    assert_eq!(
        alias_json["responses"][0]["draft"],
        json!("Updated on beta")
    );

    let oversized_batch: Vec<JsonValue> = (0..33).map(|_| json!({ "type": "hello" })).collect();
    let bad_batch = client
        .post(format!("{origin}/api/rpc/batch"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .json(&json!({ "requests": oversized_batch }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_batch.status(), StatusCode::BAD_REQUEST);

    gw.stop().await;

    // Verify https:// public_origin issues `__Host-c1_session` with `Secure` attribute and reuses persisted pair token.
    daemon.set_active_project("alpha").await;
    let mut https_cfg = WebGatewayConfig::new("127.0.0.1", 0, &config_dir);
    https_cfg.public_origin = Some("https://c1.example.com".to_owned());
    let https_gw = C1WebGateway::start(daemon, https_cfg).await.unwrap();
    assert_eq!(https_gw.origin(), "https://c1.example.com");

    let https_pair = client
        .post(format!("http://127.0.0.1:{}/api/session/pair", https_gw.port()))
        .header("origin", "https://c1.example.com")
        .json(&json!({ "token": pair_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(https_pair.status(), StatusCode::OK);
    let https_cookie = https_pair
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("https Set-Cookie");
    assert!(
        https_cookie.starts_with("__Host-c1_session="),
        "got: {https_cookie}"
    );
    assert!(https_cookie.contains("; Secure"), "got: {https_cookie}");
    assert!(https_cookie.contains("HttpOnly"), "got: {https_cookie}");
    assert!(
        https_cookie.contains("SameSite=Strict"),
        "got: {https_cookie}"
    );

    https_gw.stop().await;
}

fn extract_sse_seqs(buf: &str) -> Vec<u64> {
    let mut seqs = Vec::new();
    for line in buf.lines() {
        if let Some(rest) = line.strip_prefix("data:")
            && let Ok(val) = serde_json::from_str::<JsonValue>(rest.trim())
            && let Some(seq) = val.get("seq").and_then(JsonValue::as_u64)
        {
            seqs.push(seq);
        }
    }
    seqs
}

async fn read_sse_until<F>(
    resp: &mut reqwest::Response,
    acc: &mut String,
    pred: F,
) -> Result<(), String>
where
    F: Fn(&str) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while !pred(acc) {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(format!("Timed out reading SSE; accumulated: {acc:?}"));
        }
        let rem = deadline - now;
        let next_chunk = tokio::time::timeout(rem, resp.chunk())
            .await
            .map_err(|_| format!("Timed out waiting for SSE chunk; accumulated: {acc:?}"))?
            .map_err(|e| format!("SSE stream error: {e}"))?;
        let Some(bytes) = next_chunk else {
            return Err(format!("SSE stream closed early; accumulated: {acc:?}"));
        };
        acc.push_str(&String::from_utf8_lossy(&bytes));
    }
    Ok(())
}

#[tokio::test]
async fn live_sse_streaming_changes_busy_keepalive_and_logout_revocation() {
    let tmp = TempDir::new().unwrap();
    let daemon = MockWebGatewayDaemon::new("alpha");
    let mut cfg = WebGatewayConfig::new("127.0.0.1", 0, tmp.path().join("config"));
    cfg.pair_token = Some("explicit-test-pair-token-0123456789".to_owned());

    let gw = C1WebGateway::start_with_intervals(
        daemon.clone(),
        cfg,
        WebGatewayIntervals {
            keepalive_interval: Duration::from_millis(80),
            busy_poll_interval: Duration::from_millis(40),
        },
    )
    .await
    .unwrap();
    let origin = gw.origin().to_owned();
    let client = no_redirect_client();

    let pair_res = client
        .post(format!("{origin}/api/session/pair"))
        .header("origin", &origin)
        .json(&json!({ "token": "explicit-test-pair-token-0123456789" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pair_res.status(), StatusCode::OK);
    let session_cookie = pair_res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf_token = pair_res.json::<JsonValue>().await.unwrap()["csrfToken"]
        .as_str()
        .unwrap()
        .to_owned();

    // Connect SSE stream.
    let mut sse_res = client
        .get(format!("{origin}/api/events"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_res.status(), StatusCode::OK);
    assert_security_headers(sse_res.headers());
    let ct = sse_res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.starts_with("text/event-stream"), "got: {ct}");
    let cc = sse_res
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cc.contains("no-cache"), "got: {cc}");

    let mut sse_buf = String::new();
    // 1. Initial connected SSE frame + periodic `: keepalive` comment.
    read_sse_until(&mut sse_res, &mut sse_buf, |s| {
        !extract_sse_seqs(s).is_empty() && s.contains(": keepalive\n\n")
    })
    .await
    .unwrap();
    let seq_after_init = *extract_sse_seqs(&sse_buf).last().unwrap();
    assert!(seq_after_init >= 1);

    // 2. Bump `subscribe_changes` -> real-time SSE frame arrives.
    daemon.bump_change();
    read_sse_until(&mut sse_res, &mut sse_buf, |s| {
        extract_sse_seqs(s).iter().any(|&n| n > seq_after_init)
    })
    .await
    .unwrap();
    let seq_after_change = *extract_sse_seqs(&sse_buf).last().unwrap();
    assert!(seq_after_change > seq_after_init);

    // 3. Toggle `busy` true then false -> real-time SSE frames arrive on busy transitions!
    daemon.set_busy(true);
    read_sse_until(&mut sse_res, &mut sse_buf, |s| {
        extract_sse_seqs(s).iter().any(|&n| n > seq_after_change)
    })
    .await
    .unwrap();
    let seq_while_busy = *extract_sse_seqs(&sse_buf).last().unwrap();
    daemon.set_busy(false);
    read_sse_until(&mut sse_res, &mut sse_buf, |s| {
        extract_sse_seqs(s).iter().any(|&n| n > seq_while_busy)
    })
    .await
    .unwrap();

    // 4. POST /api/session/logout revokes session server-side, expires cookie, and closes SSE stream!
    let logout_res = client
        .post(format!("{origin}/api/session/logout"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .send()
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);
    let logout_cookie = logout_res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        logout_cookie.contains("Max-Age=0"),
        "expected expired cookie: {logout_cookie}"
    );

    // Open SSE stream terminates cleanly on logout.
    let mut closed = false;
    for _ in 0..8 {
        let next = tokio::time::timeout(Duration::from_secs(2), sse_res.chunk())
            .await
            .expect("SSE close timeout")
            .expect("SSE chunk result");
        if next.is_none() {
            closed = true;
            break;
        }
    }
    assert!(closed, "expected SSE stream to close upon session logout");

    // Subsequent /api/rpc and /api/session with old cookie are unauthenticated.
    let post_logout_rpc = client
        .post(format!("{origin}/api/rpc"))
        .header("origin", &origin)
        .header("cookie", &session_cookie)
        .header("x-c1-csrf", &csrf_token)
        .json(&json!({ "type": "hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_logout_rpc.status(), StatusCode::UNAUTHORIZED);

    let post_logout_sess = client
        .get(format!("{origin}/api/session"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_logout_sess.json::<JsonValue>().await.unwrap(),
        json!({ "authenticated": false, "csrfToken": "" })
    );

    gw.stop().await;
}

#[tokio::test]
async fn static_serving_spa_fallback_traversal_and_symlink_containment() {
    let tmp = TempDir::new().unwrap();
    let dist_dir = tmp.path().join("dist");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&dist_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    std::fs::write(
        dist_dir.join("index.html"),
        "<!doctype html><title>C1 Exact Web</title>",
    )
    .unwrap();
    let wasm_magic = b"\0asm\x01\x00\x00\x00";
    std::fs::write(dist_dir.join("app.wasm"), wasm_magic).unwrap();
    std::fs::write(dist_dir.join("app.js"), "export const ok = true;\n").unwrap();
    std::fs::write(dist_dir.join("styles.css"), "body { margin: 0; }\n").unwrap();
    std::fs::write(dist_dir.join("icon.svg"), "<svg></svg>").unwrap();

    // Outside secret files + escaping symlinks inside `dist_dir`.
    let outside_secret = outside_dir.join("secret.txt");
    let outside_no_ext = outside_dir.join("passwd_copy");
    std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE").unwrap();
    std::fs::write(&outside_no_ext, "root:x:0:0").unwrap();
    symlink(&outside_secret, dist_dir.join("escape.txt")).unwrap();
    symlink(&outside_no_ext, dist_dir.join("escape_no_ext")).unwrap();
    symlink(&outside_dir, dist_dir.join("escape_dir")).unwrap();

    let daemon = MockWebGatewayDaemon::new("alpha");
    let mut cfg = WebGatewayConfig::new("127.0.0.1", 0, tmp.path().join("config"));
    cfg.web_dist_dir = Some(dist_dir);

    let gw = C1WebGateway::start(daemon, cfg).await.unwrap();
    let origin = gw.origin().to_owned();
    let port = gw.port();
    let client = no_redirect_client();

    // 1. Root `/` serves `index.html` with `text/html` + `no-store` + strict security headers.
    let index_res = client.get(format!("{origin}/")).send().await.unwrap();
    assert_eq!(index_res.status(), StatusCode::OK);
    assert_security_headers(index_res.headers());
    assert_eq!(
        index_res
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        index_res
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(index_res.text().await.unwrap().contains("C1 Exact Web"));

    // 2. `/app.wasm` serves `application/wasm` with exact binary bytes + `HEAD` support.
    let wasm_res = client
        .get(format!("{origin}/app.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(wasm_res.status(), StatusCode::OK);
    assert_security_headers(wasm_res.headers());
    assert_eq!(
        wasm_res
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/wasm")
    );
    assert_eq!(wasm_res.bytes().await.unwrap().as_ref(), wasm_magic);

    let head_wasm = client
        .head(format!("{origin}/app.wasm"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_wasm.status(), StatusCode::OK);
    assert_eq!(
        head_wasm
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("8")
    );
    assert!(head_wasm.bytes().await.unwrap().is_empty());

    // Verify JS, CSS, SVG MIME types and SPA route fallback (`/projects/alpha`).
    for (path, expected_mime) in [
        ("/app.js", "text/javascript; charset=utf-8"),
        ("/styles.css", "text/css; charset=utf-8"),
        ("/icon.svg", "image/svg+xml"),
        ("/projects/alpha", "text/html; charset=utf-8"),
    ] {
        let res = client.get(format!("{origin}{path}")).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "path {path}");
        assert_eq!(
            res.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some(expected_mime),
            "path {path}"
        );
    }

    // 3. Percent-encoded traversal (`GET /..%2f..%2fetc%2fpasswd`) -> 404 (never SPA 200!).
    for encoded_trav in [
        "/..%2f..%2fetc%2fpasswd",
        "/..%2F..%2Foutside%2Fsecret.txt",
        "/sub/..%2f..%2foutside%2fsecret.txt",
    ] {
        let trav = client
            .get(format!("{origin}{encoded_trav}"))
            .send()
            .await
            .unwrap();
        assert!(
            matches!(trav.status(), StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
            "expected 403/404 for {encoded_trav}, got {}",
            trav.status()
        );
    }

    // 4. Raw un-normalized HTTP/1.1 `GET /../../etc/passwd` over TCP -> 403/404 (never SPA 200!).
    let mut raw_sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    raw_sock
        .write_all(
            format!(
                "GET /../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut raw_reply = Vec::new();
    raw_sock.read_to_end(&mut raw_reply).await.unwrap();
    let raw_reply_str = String::from_utf8_lossy(&raw_reply);
    let status_line = raw_reply_str.lines().next().unwrap_or("");
    assert!(
        status_line.contains(" 404 ") || status_line.contains(" 403 "),
        "expected 403/404 for raw /../../etc/passwd, got: {status_line}"
    );
    assert!(!raw_reply_str.contains("C1 Exact Web"));

    // 5. Escaping symlinks (with extension, without extension, and via symlinked directory) -> 403/404!
    for escaped_path in [
        "/escape.txt",
        "/escape_no_ext",
        "/escape_dir/secret.txt",
        "/escape_dir/passwd_copy",
    ] {
        let sym_res = client
            .get(format!("{origin}{escaped_path}"))
            .send()
            .await
            .unwrap();
        assert!(
            matches!(
                sym_res.status(),
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ),
            "expected 403/404 for escaping symlink {escaped_path}, got {}",
            sym_res.status()
        );
        let body_text = sym_res.text().await.unwrap();
        assert!(!body_text.contains("TOP_SECRET_OUTSIDE"));
        assert!(!body_text.contains("root:x:0:0"));
        assert!(!body_text.contains("C1 Exact Web"));
    }

    gw.stop().await;
}
