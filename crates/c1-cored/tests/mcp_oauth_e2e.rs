#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

//! End-to-end & adversarial verification suite for MCP OAuth 2.1 (MCP `2025-11-25`)
//! and the shared ephemeral loopback OAuth callback listener (`c1_proto::oauth_loopback`).
//!
//! Scenarios verified against real local mock OAuth 2.1 AS + MCP Streamable HTTP servers,
//! real `OAuthLoopbackListener`, real `C1CoreDaemon`, real SQLite, and real `McpSecretStore`:
//! 1. `401 WWW-Authenticate: Bearer resource_metadata=...` -> RFC 9728 PRM discovery ->
//!    RFC 8414 AS metadata discovery -> DCR -> PKCE `S256` + RFC 8707 `resource` ->
//!    real loopback callback redirect -> token exchange -> Keychain storage ->
//!    authenticated `mcp.sync` & `mcp_invoke`.
//! 2. Manual `client_id` (+ confidential Keychain `client_secret`) and CIMD URL modes +
//!    manual redirect-URL paste completion.
//! 3. Callback `state` CSRF mismatch rejection, RFC 9207 `iss` mismatch rejection, and
//!    missing PKCE `S256` rejection.
//! 4. Concurrent serialized token refresh with refresh-token rotation + `invalid_grant`
//!    cleanly transitioning to `auth_required` with zero silent fallback.
//! 5. `403 insufficient_scope` step-up detection and automatic scope inclusion on reconnect.
//! 6. SSRF rejection when malicious MCP server returns `resource_metadata` or `token_endpoint`
//!    pointing to IMDS (`169.254.169.254` / `fd00:ec2::254`), RFC1918 non-TLS `http://`,
//!    public non-TLS `http://`, legacy IPv4 (`0x7f000001`), or `302` redirects.
//! 7. `mcp_server_write` policy revocation on OAuth reconnect/disconnect + zero secret leakage
//!    into `project.sqlite` or `project.status`.
//! 8. Shared `OAuthLoopbackListener` end-to-end for LLM OAuth (`google-gemini-cli`) +
//!    manual paste fallback.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use c1_cored::authority::project_db_path;
use c1_cored::mcp_oauth::McpOAuthManager;
use c1_cored::mcp_secrets::{
    InMemoryMcpSecretStore, McpOAuthCredentials, McpSecretBundle, McpSecretStore,
};
use c1_cored::models::C1ModelMode;
use c1_cored::oauth::{OAuthFlowManager, OAuthManagerOptions};
use c1_cored::server::{C1CoreDaemon, CoreDaemonConfig, DaemonMode};
use c1_proto::core::{C1Request, C1Response, ProjectStatusPayload};
use c1_proto::identity::ComponentKeypair;
use c1_proto::oauth_loopback::{OAuthLoopbackListener, extract_query_param_from_url};
use c1_proto::transport::{DEFAULT_MAX_FRAME_BYTES, RpcConnection, RpcConnector, UnixRpcConnector};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rpi_ai::{
    CredentialStore, InMemoryCredentialStore, ModelsError, OAuthHttpClient, OAuthHttpRequest,
    OAuthHttpResponse,
};
use ring::digest::{SHA256, digest as sha256_digest};
use rpi_foundation::AbortSignal;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use url::Url;
use uuid::Uuid;

// ─── Shared Test Infrastructure ──────────────────────────────────────────────

struct ShortTmp {
    dir: PathBuf,
}

impl ShortTmp {
    fn new(tag: &str) -> Self {
        let short = &Uuid::now_v7().simple().to_string()[..8];
        let dir = PathBuf::from(format!("/tmp/c1-mo-{tag}-{short}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir short temp");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for ShortTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

async fn send_rpc(sock: &Path, req: &C1Request) -> C1Response {
    let conn = UnixRpcConnector::new(sock)
        .connect()
        .await
        .expect("connect core sock");
    let mut stream = conn.into_json_stream(DEFAULT_MAX_FRAME_BYTES);
    stream.send_json(req).await.expect("send rpc");
    stream
        .recv_json::<C1Response>()
        .await
        .expect("recv rpc")
        .expect("non-EOF C1Response")
}

async fn status_of(sock: &Path, project_id: &str) -> ProjectStatusPayload {
    match send_rpc(
        sock,
        &C1Request::ProjectStatus {
            project_id: project_id.to_owned(),
            conversation_id: None,
            memory_query: None,
        },
    )
    .await
    {
        C1Response::ProjectStatusOk(p) => *p,
        other => panic!("expected ProjectStatusOk, got {other:?}"),
    }
}

async fn wait_until<T, F, Fut>(label: &str, timeout: Duration, mut pred: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = pred().await {
            return val;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {label}");
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn start_test_core(
    tmp: &ShortTmp,
    project_id: &str,
    secrets: Arc<dyn McpSecretStore>,
) -> (C1CoreDaemon, PathBuf, PathBuf) {
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let sock = tmp.path().join("core.sock");
    let exec_sock = tmp.path().join("exec-unused.sock");
    let kp = ComponentKeypair::generate().unwrap();

    let cfg = CoreDaemonConfig {
        owner_id: "core-oauth-test".to_owned(),
        socket_path: sock.clone(),
        config_dir: cfg_dir,
        data_dir: data_dir.clone(),
        project_id: project_id.to_owned(),
        project_name: Some("OAuth Test Project".to_owned()),
        workspace_path: ws,
        execd_socket: exec_sock.display().to_string(),
        mode: DaemonMode::Active,
        model_mode: C1ModelMode::Faux,
        faux_command: None,
        core_keypair: Some(kp),
        mcp_secrets: Some(secrets),
        keychain_bin: None,
        keychain_service: None,
        allow_insecure_textual_keyring: false,
    };
    let daemon = C1CoreDaemon::start(cfg).await.expect("start core");
    let db_path = project_db_path(&data_dir, project_id);
    (daemon, sock, db_path)
}

// ─── Lock-Free Actor-Backed Mock OAuth 2.1 AS + MCP Streamable HTTP Server ───

#[derive(Clone)]
struct MockOAuthServerBehavior {
    /// Override `WWW-Authenticate` `resource_metadata` URL on 401.
    override_resource_metadata_url: Option<String>,
    /// Override `token_endpoint` in AS metadata JSON.
    override_token_endpoint: Option<String>,
    /// Override `authorization_endpoint` in AS metadata JSON.
    override_auth_endpoint: Option<String>,
    /// Delay `/oauth/token` responses (ms) to deterministically test concurrent cancel/disconnect races.
    token_delay_ms: u64,
    /// Redirect PRM endpoint with HTTP 302 to test SSRF redirect blocking.
    redirect_prm_to: Option<String>,
    /// Whether AS advertises `code_challenge_methods_supported: ["S256"]`.
    advertise_s256: bool,
    /// Whether AS advertises `client_id_metadata_document_supported: true`.
    advertise_cimd: bool,
    /// Whether AS advertises `authorization_response_iss_parameter_supported: true`.
    advertise_iss_param: bool,
    /// Require Basic auth for manual confidential client.
    expected_client_secret: Option<(String, String)>,
    /// Force `403 insufficient_scope` on `tools/call` or `tools/list` unless token has this scope.
    require_scope_for_write: Option<String>,
    /// Force `invalid_grant` on next `refresh_token` grant.
    fail_refresh_invalid_grant: bool,
}

impl Default for MockOAuthServerBehavior {
    fn default() -> Self {
        Self {
            override_resource_metadata_url: None,
            override_token_endpoint: None,
            override_auth_endpoint: None,
            token_delay_ms: 0,
            redirect_prm_to: None,
            advertise_s256: true,
            advertise_cimd: true,
            advertise_iss_param: true,
            expected_client_secret: None,
            require_scope_for_write: None,
            fail_refresh_invalid_grant: false,
        }
    }
}

struct IssuedAuthCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    resource: String,
    scope: String,
}

struct IssuedTokenRecord {
    scope: String,
    resource: String,
    client_id: String,
}

type TokenIssueResult = Result<(String, String, String, u64), (StatusCode, Value)>;

enum MockAsCmd {
    SetBehavior(MockOAuthServerBehavior),
    RegisterDcr {
        redirect_uris: Vec<String>,
        reply: oneshot::Sender<String>,
    },
    IssueAuthCode {
        client_id: String,
        redirect_uri: String,
        code_challenge: String,
        resource: String,
        scope: String,
        reply: oneshot::Sender<String>,
    },
    ExchangeCode {
        code: String,
        client_id: String,
        redirect_uri: String,
        code_verifier: String,
        resource: String,
        basic_auth: Option<(String, String)>,
        reply: oneshot::Sender<TokenIssueResult>,
    },
    RefreshToken {
        refresh_token: String,
        client_id: String,
        resource: String,
        reply: oneshot::Sender<TokenIssueResult>,
    },
    CheckAccessToken {
        token: String,
        protocol_version: Option<String>,
        reply: oneshot::Sender<Option<(IssuedTokenRecord, MockOAuthServerBehavior)>>,
    },
    GetBehavior {
        reply: oneshot::Sender<MockOAuthServerBehavior>,
    },
    GetStats {
        reply: oneshot::Sender<MockOAuthStats>,
    },
    SeedRefreshableToken {
        access_token: String,
        refresh_token: String,
        client_id: String,
        resource: String,
        scope: String,
        reply: oneshot::Sender<()>,
    },
}

#[derive(Debug, Clone, Default)]
struct MockOAuthStats {
    dcr_count: usize,
    token_exchange_count: usize,
    refresh_count: usize,
    mcp_calls_count: usize,
    last_protocol_version: Option<String>,
    last_refresh_resource: Option<String>,
    last_exchange_client_id: Option<String>,
}

struct MockOAuthMcpServer {
    base_url: String,
    mcp_url: String,
    issuer: String,
    cmd_tx: mpsc::UnboundedSender<MockAsCmd>,
    mcp_calls: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
}

impl MockOAuthMcpServer {
    async fn start(initial_behavior: MockOAuthServerBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let mcp_url = format!("{base_url}/mcp");
        let issuer = format!("{base_url}/auth");

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<MockAsCmd>();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let mcp_calls = Arc::new(AtomicUsize::new(0));

        // Single-owner actor holding all OAuth AS state (zero mutexes!).
        let mcp_calls_actor = Arc::clone(&mcp_calls);
        tokio::spawn(async move {
            let mut behavior = initial_behavior;
            let mut dcr_clients: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut codes: BTreeMap<String, IssuedAuthCode> = BTreeMap::new();
            let mut active_tokens: BTreeMap<String, IssuedTokenRecord> = BTreeMap::new();
            let mut active_refreshes: BTreeMap<String, IssuedTokenRecord> = BTreeMap::new();
            let mut stats = MockOAuthStats::default();
            let mut seq: u64 = 1;

            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    MockAsCmd::SetBehavior(b) => {
                        behavior = b;
                    }
                    MockAsCmd::GetBehavior { reply } => {
                        let _ = reply.send(behavior.clone());
                    }
                    MockAsCmd::GetStats { reply } => {
                        let mut out = stats.clone();
                        out.mcp_calls_count = mcp_calls_actor.load(Ordering::SeqCst);
                        let _ = reply.send(out);
                    }
                    MockAsCmd::RegisterDcr {
                        redirect_uris,
                        reply,
                    } => {
                        stats.dcr_count += 1;
                        let cid = format!("dcr-client-{}", stats.dcr_count);
                        dcr_clients.insert(cid.clone(), redirect_uris);
                        let _ = reply.send(cid);
                    }
                    MockAsCmd::IssueAuthCode {
                        client_id,
                        redirect_uri,
                        code_challenge,
                        resource,
                        scope,
                        reply,
                    } => {
                        let code = format!("code-{seq}");
                        seq += 1;
                        codes.insert(
                            code.clone(),
                            IssuedAuthCode {
                                client_id,
                                redirect_uri,
                                code_challenge,
                                resource,
                                scope,
                            },
                        );
                        let _ = reply.send(code);
                    }
                    MockAsCmd::ExchangeCode {
                        code,
                        client_id,
                        redirect_uri,
                        code_verifier,
                        resource,
                        basic_auth,
                        reply,
                    } => {
                        if let Some((ref exp_id, ref exp_sec)) = behavior.expected_client_secret
                            && client_id == *exp_id
                        {
                            let ok = basic_auth
                                .as_ref()
                                .is_some_and(|(u, p)| u == exp_id && p == exp_sec);
                            if !ok {
                                let _ = reply.send(Err((
                                    StatusCode::UNAUTHORIZED,
                                    json!({"error": "invalid_client", "error_description": "missing or wrong client_secret"}),
                                )));
                                continue;
                            }
                        }

                        let Some(issued) = codes.remove(&code) else {
                            let _ = reply.send(Err((
                                StatusCode::BAD_REQUEST,
                                json!({"error": "invalid_grant", "error_description": "unknown or replayed code"}),
                            )));
                            continue;
                        };

                        // Verify PKCE S256 strictly!
                        let computed_challenge = URL_SAFE_NO_PAD
                            .encode(sha256_digest(&SHA256, code_verifier.as_bytes()).as_ref());
                        if computed_challenge != issued.code_challenge {
                            let _ = reply.send(Err((
                                StatusCode::BAD_REQUEST,
                                json!({"error": "invalid_grant", "error_description": "PKCE S256 mismatch"}),
                            )));
                            continue;
                        }
                        if issued.client_id != client_id || issued.redirect_uri != redirect_uri {
                            let _ = reply.send(Err((
                                StatusCode::BAD_REQUEST,
                                json!({"error": "invalid_grant", "error_description": "client_id or redirect_uri mismatch"}),
                            )));
                            continue;
                        }
                        if issued.resource != resource {
                            let _ = reply.send(Err((
                                StatusCode::BAD_REQUEST,
                                json!({"error": "invalid_target", "error_description": "RFC 8707 resource mismatch"}),
                            )));
                            continue;
                        }

                        stats.token_exchange_count += 1;
                        stats.last_exchange_client_id = Some(client_id.clone());
                        let at = format!("mcp-access-secret-tok-{seq}");
                        let rt = format!("mcp-refresh-secret-tok-{seq}");
                        seq += 1;
                        let rec = IssuedTokenRecord {
                            scope: issued.scope.clone(),
                            resource: issued.resource.clone(),
                            client_id: client_id.clone(),
                        };
                        active_tokens.insert(at.clone(), IssuedTokenRecord {
                            scope: rec.scope.clone(),
                            resource: rec.resource.clone(),
                            client_id: rec.client_id.clone(),
                        });
                        active_refreshes.insert(rt.clone(), rec);
                        let _ = reply.send(Ok((at, rt, issued.scope, 3600)));
                    }
                    MockAsCmd::RefreshToken {
                        refresh_token,
                        client_id,
                        resource,
                        reply,
                    } => {
                        // Small artificial delay so concurrent callers actually collide in-flight!
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        stats.refresh_count += 1;
                        stats.last_refresh_resource = Some(resource.clone());

                        if behavior.fail_refresh_invalid_grant {
                            let _ = reply.send(Err((
                                StatusCode::BAD_REQUEST,
                                json!({"error": "invalid_grant", "error_description": "refresh token revoked"}),
                            )));
                            continue;
                        }
                        // Strict single-use refresh token rotation: replay -> invalid_grant!
                        let Some(prev) = active_refreshes.remove(&refresh_token) else {
                            let _ = reply.send(Err((
                                StatusCode::BAD_REQUEST,
                                json!({"error": "invalid_grant", "error_description": "refresh token replayed or unknown"}),
                            )));
                            continue;
                        };
                        if prev.client_id != client_id || prev.resource != resource {
                            let _ = reply.send(Err((
                                StatusCode::BAD_REQUEST,
                                json!({"error": "invalid_grant", "error_description": "refresh client/resource mismatch"}),
                            )));
                            continue;
                        }
                        let new_at = format!("mcp-access-rotated-{seq}");
                        let new_rt = format!("mcp-refresh-rotated-{seq}");
                        seq += 1;
                        active_tokens.insert(
                            new_at.clone(),
                            IssuedTokenRecord {
                                scope: prev.scope.clone(),
                                resource: prev.resource.clone(),
                                client_id: prev.client_id.clone(),
                            },
                        );
                        active_refreshes.insert(
                            new_rt.clone(),
                            IssuedTokenRecord {
                                scope: prev.scope.clone(),
                                resource: prev.resource,
                                client_id: prev.client_id,
                            },
                        );
                        let _ = reply.send(Ok((new_at, new_rt, prev.scope, 3600)));
                    }
                    MockAsCmd::SeedRefreshableToken {
                        access_token,
                        refresh_token,
                        client_id,
                        resource,
                        scope,
                        reply,
                    } => {
                        active_tokens.insert(
                            access_token,
                            IssuedTokenRecord {
                                scope: scope.clone(),
                                resource: resource.clone(),
                                client_id: client_id.clone(),
                            },
                        );
                        active_refreshes.insert(
                            refresh_token,
                            IssuedTokenRecord {
                                scope,
                                resource,
                                client_id,
                            },
                        );
                        let _ = reply.send(());
                    }
                    MockAsCmd::CheckAccessToken {
                        token,
                        protocol_version,
                        reply,
                    } => {
                        if protocol_version.is_some() {
                            stats.last_protocol_version = protocol_version;
                        }
                        let found = active_tokens.get(&token).map(|r| {
                            (
                                IssuedTokenRecord {
                                    scope: r.scope.clone(),
                                    resource: r.resource.clone(),
                                    client_id: r.client_id.clone(),
                                },
                                behavior.clone(),
                            )
                        });
                        let _ = reply.send(found);
                    }
                }
            }
        });

        let base_srv = base_url.clone();
        let mcp_srv = mcp_url.clone();
        let issuer_srv = issuer.clone();
        let tx_srv = cmd_tx.clone();
        let calls_srv = Arc::clone(&mcp_calls);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else {
                            break;
                        };
                        let io = TokioIo::new(stream);
                        let base_c = base_srv.clone();
                        let mcp_c = mcp_srv.clone();
                        let iss_c = issuer_srv.clone();
                        let tx_c = tx_srv.clone();
                        let calls_c = Arc::clone(&calls_srv);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let base_r = base_c.clone();
                                let mcp_r = mcp_c.clone();
                                let iss_r = iss_c.clone();
                                let tx_r = tx_c.clone();
                                let calls_r = Arc::clone(&calls_c);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_mock_http(req, &base_r, &mcp_r, &iss_r, &tx_r, &calls_r).await,
                                    )
                                }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        Self {
            base_url,
            mcp_url,
            issuer,
            cmd_tx,
            mcp_calls,
            stop_tx,
        }
    }

    fn set_behavior(&self, b: MockOAuthServerBehavior) {
        let _ = self.cmd_tx.send(MockAsCmd::SetBehavior(b));
    }

    async fn stats(&self) -> MockOAuthStats {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(MockAsCmd::GetStats { reply: tx });
        rx.await.unwrap()
    }

    async fn seed_refreshable(
        &self,
        access_token: &str,
        refresh_token: &str,
        client_id: &str,
        scope: &str,
    ) {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(MockAsCmd::SeedRefreshableToken {
            access_token: access_token.to_owned(),
            refresh_token: refresh_token.to_owned(),
            client_id: client_id.to_owned(),
            resource: self.mcp_url.clone(),
            scope: scope.to_owned(),
            reply: tx,
        });
        let _ = rx.await;
    }

    /// Simulates the user approving the consent screen at `auth_url` and returning the
    /// redirect URL (including `code`, `state`, and RFC 9207 `iss` if advertised).
    async fn simulate_user_approve(&self, auth_url: &str) -> String {
        let parsed = Url::parse(auth_url).expect("parse auth_url");
        let mut client_id = String::new();
        let mut redirect_uri = String::new();
        let mut code_challenge = String::new();
        let mut code_challenge_method = String::new();
        let mut state = String::new();
        let mut resource = String::new();
        let mut scope = String::new();
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "client_id" => client_id = v.into_owned(),
                "redirect_uri" => redirect_uri = v.into_owned(),
                "code_challenge" => code_challenge = v.into_owned(),
                "code_challenge_method" => code_challenge_method = v.into_owned(),
                "state" => state = v.into_owned(),
                "resource" => resource = v.into_owned(),
                "scope" => scope = v.into_owned(),
                _ => {}
            }
        }
        assert_eq!(code_challenge_method, "S256", "PKCE S256 is mandatory");
        assert!(!code_challenge.is_empty(), "code_challenge required");
        assert!(!state.is_empty(), "state required");
        assert_eq!(resource, self.mcp_url, "RFC 8707 resource must match MCP URL");

        let (btx, brx) = oneshot::channel();
        let _ = self.cmd_tx.send(MockAsCmd::GetBehavior { reply: btx });
        let behavior = brx.await.unwrap();

        let (ctx, crx) = oneshot::channel();
        let _ = self.cmd_tx.send(MockAsCmd::IssueAuthCode {
            client_id,
            redirect_uri: redirect_uri.clone(),
            code_challenge,
            resource,
            scope,
            reply: ctx,
        });
        let code = crx.await.unwrap();

        let mut cb = Url::parse(&redirect_uri).expect("parse redirect_uri");
        {
            let mut qp = cb.query_pairs_mut();
            qp.append_pair("code", &code).append_pair("state", &state);
            if behavior.advertise_iss_param {
                qp.append_pair("iss", &self.issuer);
            }
        }
        cb.to_string()
    }

    fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

fn json_resp(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn parse_basic_auth(req: &Request<Incoming>) -> Option<(String, String)> {
    let raw = req.headers().get("authorization")?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?;
    let decoded = BASE64_STANDARD.decode(b64).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (u, p) = text.split_once(':')?;
    let u_dec = url::form_urlencoded::parse(format!("x={u}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| u.to_owned());
    let p_dec = url::form_urlencoded::parse(format!("x={p}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| p.to_owned());
    Some((u_dec, p_dec))
}

async fn handle_mock_http(
    req: Request<Incoming>,
    base_url: &str,
    mcp_url: &str,
    issuer: &str,
    cmd_tx: &mpsc::UnboundedSender<MockAsCmd>,
    mcp_calls: &Arc<AtomicUsize>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();

    let (btx, brx) = oneshot::channel();
    let _ = cmd_tx.send(MockAsCmd::GetBehavior { reply: btx });
    let behavior = brx.await.unwrap();

    // 1. RFC 9728 Protected Resource Metadata endpoint
    if method == http::Method::GET
        && (path == "/.well-known/oauth-protected-resource/mcp"
            || path == "/.well-known/oauth-protected-resource")
    {
        if let Some(ref redir) = behavior.redirect_prm_to {
            return Response::builder()
                .status(StatusCode::FOUND)
                .header("location", redir.as_str())
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        return json_resp(
            StatusCode::OK,
            json!({
                "resource": mcp_url,
                "authorization_servers": [issuer],
                "scopes_supported": ["tools:read"],
                "bearer_methods_supported": ["header"],
            }),
        );
    }

    // 2. RFC 8414 Authorization Server Metadata endpoint (path-aware `/auth`)
    if method == http::Method::GET && path == "/.well-known/oauth-authorization-server/auth" {
        let auth_ep = behavior
            .override_auth_endpoint
            .clone()
            .unwrap_or_else(|| format!("{base_url}/oauth/authorize"));
        let token_ep = behavior
            .override_token_endpoint
            .clone()
            .unwrap_or_else(|| format!("{base_url}/oauth/token"));
        let pkce_methods = if behavior.advertise_s256 {
            json!(["S256"])
        } else {
            json!(["plain"])
        };
        return json_resp(
            StatusCode::OK,
            json!({
                "issuer": issuer,
                "authorization_endpoint": auth_ep,
                "token_endpoint": token_ep,
                "registration_endpoint": format!("{base_url}/oauth/register"),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": pkce_methods,
                "client_id_metadata_document_supported": behavior.advertise_cimd,
                "authorization_response_iss_parameter_supported": behavior.advertise_iss_param,
                "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
            }),
        );
    }

    // 3. RFC 7591 Dynamic Client Registration
    if method == http::Method::POST && path == "/oauth/register" {
        let body = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let parsed: Value = serde_json::from_slice(&body).unwrap_or_default();
        let redirect_uris: Vec<String> = parsed
            .get("redirect_uris")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let (tx, rx) = oneshot::channel();
        let _ = cmd_tx.send(MockAsCmd::RegisterDcr {
            redirect_uris: redirect_uris.clone(),
            reply: tx,
        });
        let client_id = rx.await.unwrap();
        return json_resp(
            StatusCode::CREATED,
            json!({
                "client_id": client_id,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
            }),
        );
    }

    // 4. OAuth 2.1 Token Endpoint (authorization_code + refresh_token)
    if method == http::Method::POST && path == "/oauth/token" {
        if behavior.token_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(behavior.token_delay_ms)).await;
        }
        let basic_auth = parse_basic_auth(&req);
        let body = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let mut form: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in url::form_urlencoded::parse(&body) {
            form.insert(k.into_owned(), v.into_owned());
        }
        let client_id = form
            .get("client_id")
            .cloned()
            .or_else(|| basic_auth.as_ref().map(|(u, _)| u.clone()))
            .unwrap_or_default();
        let grant_type = form.get("grant_type").cloned().unwrap_or_default();

        if grant_type == "authorization_code" {
            let (tx, rx) = oneshot::channel();
            let _ = cmd_tx.send(MockAsCmd::ExchangeCode {
                code: form.get("code").cloned().unwrap_or_default(),
                client_id,
                redirect_uri: form.get("redirect_uri").cloned().unwrap_or_default(),
                code_verifier: form.get("code_verifier").cloned().unwrap_or_default(),
                resource: form.get("resource").cloned().unwrap_or_default(),
                basic_auth,
                reply: tx,
            });
            return match rx.await.unwrap() {
                Ok((at, rt, scope, expires_in)) => json_resp(
                    StatusCode::OK,
                    json!({
                        "access_token": at,
                        "token_type": "Bearer",
                        "refresh_token": rt,
                        "expires_in": expires_in,
                        "scope": scope,
                    }),
                ),
                Err((st, body)) => json_resp(st, body),
            };
        }

        if grant_type == "refresh_token" {
            let (tx, rx) = oneshot::channel();
            let _ = cmd_tx.send(MockAsCmd::RefreshToken {
                refresh_token: form.get("refresh_token").cloned().unwrap_or_default(),
                client_id,
                resource: form.get("resource").cloned().unwrap_or_default(),
                reply: tx,
            });
            return match rx.await.unwrap() {
                Ok((at, rt, scope, expires_in)) => json_resp(
                    StatusCode::OK,
                    json!({
                        "access_token": at,
                        "token_type": "Bearer",
                        "refresh_token": rt,
                        "expires_in": expires_in,
                        "scope": scope,
                    }),
                ),
                Err((st, body)) => json_resp(st, body),
            };
        }

        return json_resp(
            StatusCode::BAD_REQUEST,
            json!({"error": "unsupported_grant_type"}),
        );
    }

    // 5. Protected MCP Streamable HTTP endpoint (`/mcp`)
    if method == http::Method::POST && path == "/mcp" {
        let rm_url = behavior
            .override_resource_metadata_url
            .clone()
            .unwrap_or_else(|| format!("{base_url}/.well-known/oauth-protected-resource/mcp"));
        let bearer = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::to_owned);

        let Some(token) = bearer else {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    "www-authenticate",
                    format!(r#"Bearer resource_metadata="{rm_url}", scope="tools:read""#),
                )
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"error":"unauthorized"}"#)))
                .unwrap();
        };

        let protocol_version = req
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let (ttx, trx) = oneshot::channel();
        let _ = cmd_tx.send(MockAsCmd::CheckAccessToken {
            token,
            protocol_version,
            reply: ttx,
        });
        let Some((tok_rec, live_behavior)) = trx.await.unwrap() else {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    "www-authenticate",
                    format!(r#"Bearer resource_metadata="{rm_url}", error="invalid_token""#),
                )
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"error":"invalid_token"}"#)))
                .unwrap();
        };

        let body = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let rpc: Value = serde_json::from_slice(&body).unwrap_or_default();
        let rpc_method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
        let rpc_id = rpc.get("id").cloned();

        match rpc_method {
            "initialize" => json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "mock-oauth-mcp", "version": "1.0" },
                    }
                }),
            ),
            "notifications/initialized" => Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(Full::new(Bytes::new()))
                .unwrap(),
            "tools/list" => json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "tools": [
                            {
                                "name": "read_status",
                                "description": "Read OAuth protected status",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": { "topic": { "type": "string" } },
                                    "required": ["topic"]
                                },
                                "annotations": { "readOnlyHint": true, "destructiveHint": false }
                            },
                            {
                                "name": "deploy_release",
                                "description": "Deploy release (requires write scope)",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": { "env": { "type": "string" } },
                                    "required": ["env"]
                                },
                                "annotations": { "readOnlyHint": false, "destructiveHint": false }
                            }
                        ]
                    }
                }),
            ),
            "tools/call" => {
                let tool_name = rpc
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if tool_name == "deploy_release"
                    && let Some(ref needed) = live_behavior.require_scope_for_write
                {
                    let granted_tokens: Vec<&str> = tok_rec.scope.split_whitespace().collect();
                    let all_present = needed
                        .split_whitespace()
                        .all(|req_sc| granted_tokens.contains(&req_sc));
                    if !all_present {
                        return Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(
                                "www-authenticate",
                                format!(
                                    r#"Bearer error="insufficient_scope", scope="{needed}", resource_metadata="{rm_url}", error_description="Write permission required""#
                                ),
                            )
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(r#"{"error":"insufficient_scope"}"#)))
                            .unwrap();
                    }
                }
                mcp_calls.fetch_add(1, Ordering::SeqCst);
                json_resp(
                    StatusCode::OK,
                    json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("ok:{tool_name}:scope={}", tok_rec.scope) }],
                            "isError": false
                        }
                    }),
                )
            }
            _ => json_resp(
                StatusCode::OK,
                json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": { "code": -32601, "message": format!("Unknown method {rpc_method}") }
                }),
            ),
        }
    } else {
        json_resp(StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    }
}

// ─── 1 + 5 + 7: Full E2E OAuth 2.1 DCR + Loopback + Step-Up + Policy Revocation ───

#[tokio::test]
async fn mcp_oauth_dcr_loopback_invoke_stepup_policy_revocation_and_zero_sqlite_leakage() {
    let tmp = ShortTmp::new("dcr");
    let secrets = Arc::new(InMemoryMcpSecretStore::new());
    let (core, sock, db_path) = start_test_core(
        &tmp,
        "proj-oauth",
        Arc::clone(&secrets) as Arc<dyn McpSecretStore>,
    )
    .await;

    let mock = MockOAuthMcpServer::start(MockOAuthServerBehavior {
        require_scope_for_write: Some("tools:write".to_owned()),
        ..MockOAuthServerBehavior::default()
    })
    .await;

    // Register streamable_http MCP server in authMode="oauth" (no manual client_id -> uses DCR).
    let upsert = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-oauth".to_owned(),
            server_id: "cloud-mcp".to_owned(),
            name: "Cloud MCP".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;
    assert!(matches!(upsert, C1Response::Ok { .. }), "upsert: {upsert:?}");

    // Sync before connecting OAuth MUST fail cleanly with mcp_auth_required.
    let pre_sync = send_rpc(
        &sock,
        &C1Request::McpSync {
            project_id: "proj-oauth".to_owned(),
            server_id: "cloud-mcp".to_owned(),
            acknowledge_schema_change: None,
        },
    )
    .await;
    assert!(
        matches!(pre_sync, C1Response::Error { ref code, .. } if code == "mcp_auth_required"),
        "expected mcp_auth_required before OAuth connect, got {pre_sync:?}"
    );

    // Bind real ephemeral loopback listener (127.0.0.1:0) and start MCP OAuth 2.1 flow.
    let listener = OAuthLoopbackListener::bind("/oauth/callback", None).unwrap();
    let redirect_uri = listener.redirect_uri();
    let start_resp = send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-oauth".to_owned(),
            server_id: "cloud-mcp".to_owned(),
            redirect_uri: Some(redirect_uri.clone()),
            extra_scopes: Vec::new(),
        },
    )
    .await;
    let flow = match start_resp {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("expected McpOAuthOk, got {other:?}"),
    };
    assert_eq!(flow.status, "pending");
    assert_eq!(flow.issuer.as_deref(), Some(mock.issuer.as_str()));
    assert_eq!(flow.resource.as_deref(), Some(mock.mcp_url.as_str()));
    assert_eq!(flow.scope.as_deref(), Some("tools:read"));
    let auth_url = flow.auth_url.clone().expect("auth_url");
    let expected_state = extract_query_param_from_url(&auth_url, "state").expect("state in url");

    // Start the real loopback HTTP listener and deliver the browser redirect to it over TCP.
    let loopback_handle = listener
        .start(expected_state, Duration::from_secs(10))
        .unwrap();
    let redirect_callback = mock.simulate_user_approve(&auth_url).await;

    let browser_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let cb_http_resp = browser_client.get(&redirect_callback).send().await.unwrap();
    assert_eq!(cb_http_resp.status(), StatusCode::OK);
    let cb_html = cb_http_resp.text().await.unwrap();
    assert!(cb_html.contains("Connected to C1"));
    assert!(!cb_html.contains("code-"));

    let captured = tokio::task::spawn_blocking(move || {
        loopback_handle.wait_timeout(Duration::from_secs(5))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(captured.iss.as_deref(), Some(mock.issuer.as_str()));

    // Submit captured callback URL to Core -> exchanges PKCE code + resource -> stores in Keychain.
    let submit_resp = send_rpc(
        &sock,
        &C1Request::McpOAuthSubmit {
            project_id: "proj-oauth".to_owned(),
            flow_id: flow.flow_id.clone(),
            callback_url: captured.callback_url,
        },
    )
    .await;
    let (done_flow, srv_after_connect) = match submit_resp {
        C1Response::McpOAuthOk {
            flow,
            server: Some(srv),
        } => (*flow, *srv),
        other => panic!("expected completed McpOAuthOk with server, got {other:?}"),
    };
    assert_eq!(done_flow.status, "completed");
    assert!(srv_after_connect.oauth_connected);
    assert!(!srv_after_connect.auth_required);
    assert_eq!(
        srv_after_connect.oauth_granted_scope.as_deref(),
        Some("tools:read")
    );
    let digest_after_first_connect = srv_after_connect.config_digest.clone();

    // Verify secrets live strictly in host-local Keychain store.
    let stored_bundle = secrets
        .get_secret("proj-oauth", "cloud-mcp")
        .await
        .unwrap()
        .expect("oauth bundle in keychain");
    let oauth_creds = stored_bundle.oauth.as_ref().expect("oauth creds");
    let at1 = oauth_creds.access_token.clone().expect("access_token");
    let rt1 = oauth_creds.refresh_token.clone().expect("refresh_token");
    assert!(at1.starts_with("mcp-access-secret-tok-"));
    assert!(rt1.starts_with("mcp-refresh-secret-tok-"));
    assert_eq!(oauth_creds.resource.as_deref(), Some(mock.mcp_url.as_str()));

    // Verify authenticated mcp.sync succeeds with negotiated 2025-11-25!
    let sync_ok = send_rpc(
        &sock,
        &C1Request::McpSync {
            project_id: "proj-oauth".to_owned(),
            server_id: "cloud-mcp".to_owned(),
            acknowledge_schema_change: None,
        },
    )
    .await;
    match sync_ok {
        C1Response::McpSyncOk { server, sync } => {
            assert_eq!(sync.tool_count, 2);
            assert_eq!(server.protocol_version.as_deref(), Some("2025-11-25"));
        }
        other => panic!("expected McpSyncOk, got {other:?}"),
    }
    assert_eq!(
        mock.stats().await.last_protocol_version.as_deref(),
        Some("2025-11-25"),
        "MCP-Protocol-Version header must be sent on post-initialize HTTP requests"
    );

    // Invoke read-only tool via real Core work.submit (auto-ticketed Tier 1!).
    let sub_read = send_rpc(
        &sock,
        &C1Request::WorkSubmit {
            project_id: "proj-oauth".to_owned(),
            conversation_id: None,
            request_id: "req-oauth-read-1".to_owned(),
            content: r#"CALL_TOOL: mcp_invoke {"server":"cloud-mcp","tool":"read_status","arguments":{"topic":"health"}}"#.to_owned(),
            attachments: Vec::new(),
            expected_draft: None,
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(sub_read, C1Response::Ok { .. }));
    wait_until("oauth read_status completed", Duration::from_secs(10), || async {
        let st = status_of(&sock, "proj-oauth").await;
        (st.is_idle && mock.mcp_calls.load(Ordering::SeqCst) >= 1).then_some(())
    })
    .await;

    // Invoke write tool `deploy_release` -> parks Tier 2 approval -> approve with epoch grant ->
    // hits `403 insufficient_scope` (because token only has `tools:read`, needs `tools:write`)!
    let sub_write = send_rpc(
        &sock,
        &C1Request::WorkSubmit {
            project_id: "proj-oauth".to_owned(),
            conversation_id: None,
            request_id: "req-oauth-write-stepup".to_owned(),
            content: r#"CALL_TOOL: mcp_invoke {"server":"cloud-mcp","tool":"deploy_release","arguments":{"env":"prod"}}"#.to_owned(),
            attachments: Vec::new(),
            expected_draft: None,
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(sub_write, C1Response::Ok { .. }));
    let pend = wait_until("parked mcp write approval", Duration::from_secs(10), || async {
        let st = status_of(&sock, "proj-oauth").await;
        let app = st
            .approvals
            .into_iter()
            .find(|a| a.tool_name == "mcp_invoke" && a.status == "pending")?;
        st.sleeping_tasks.contains(&app.task_id).then_some(app)
    })
    .await;
    let dec = send_rpc(
        &sock,
        &C1Request::ApprovalDecide {
            project_id: "proj-oauth".to_owned(),
            conversation_id: None,
            call_id: pend.call_id.clone(),
            decision: "approve".to_owned(),
            scope_digest: pend.scope_digest.clone(),
            grant_scope: Some("epoch".to_owned()),
        },
    )
    .await;
    assert!(matches!(dec, C1Response::Ok { .. }));

    // Wait for tool execution to surface 403 insufficient_scope -> sets authRequired & oauthRequiredScope!
    let st_stepup = wait_until(
        "403 insufficient_scope step-up persisted",
        Duration::from_secs(10),
        || async {
            let st = status_of(&sock, "proj-oauth").await;
            let srv = st.mcp_servers.iter().find(|s| s.server_id == "cloud-mcp")?;
            (st.is_idle
                && srv.auth_required
                && srv.oauth_required_scope.as_deref() == Some("tools:write"))
            .then_some(st)
        },
    )
    .await;
    assert!(
        st_stepup
            .policy_rules
            .iter()
            .any(|r| r.scope_kind == "mcp_server_write"),
        "epoch mcp_server_write rule should exist before OAuth reconnect"
    );

    // Reconnect OAuth (step-up): mcp.oauth_start MUST automatically include `tools:write`!
    let start_stepup = send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-oauth".to_owned(),
            server_id: "cloud-mcp".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await;
    let stepup_flow = match start_stepup {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("expected step-up McpOAuthOk, got {other:?}"),
    };
    let stepup_auth_url = stepup_flow.auth_url.clone().unwrap();
    assert!(
        stepup_flow
            .scope
            .as_deref()
            .is_some_and(|s| s.contains("tools:write")),
        "expected step-up scope to include tools:write, got {:?}",
        stepup_flow.scope
    );

    // Complete step-up via manual redirect-URL paste!
    let stepup_cb = mock.simulate_user_approve(&stepup_auth_url).await;
    let submit_stepup = send_rpc(
        &sock,
        &C1Request::McpOAuthSubmit {
            project_id: "proj-oauth".to_owned(),
            flow_id: stepup_flow.flow_id,
            callback_url: stepup_cb,
        },
    )
    .await;
    let srv_after_reauth = match submit_stepup {
        C1Response::McpOAuthOk {
            server: Some(srv), ..
        } => *srv,
        other => panic!("expected completed step-up McpOAuthOk, got {other:?}"),
    };
    assert!(srv_after_reauth.oauth_connected);
    assert!(!srv_after_reauth.auth_required);
    assert_eq!(srv_after_reauth.oauth_required_scope, None);
    assert_ne!(
        srv_after_reauth.config_digest, digest_after_first_connect,
        "OAuth reconnect MUST change config_digest"
    );

    // Verify `mcp_server_write` rule was IMMEDIATELY revoked by OAuth reconnect!
    let st_post_reauth = status_of(&sock, "proj-oauth").await;
    assert!(
        st_post_reauth.policy_rules.is_empty(),
        "OAuth reconnect MUST revoke stale mcp_server_write rules"
    );

    // Verify ZERO OAuth secrets leaked into project.status JSON or raw project.sqlite bytes!
    let status_json = serde_json::to_string(&st_post_reauth).unwrap();
    assert!(!status_json.contains(&at1));
    assert!(!status_json.contains(&rt1));
    assert!(!status_json.contains("mcp-access-secret-tok-"));
    assert!(!status_json.contains("mcp-refresh-secret-tok-"));

    let db_bytes = std::fs::read(&db_path).expect("read project.sqlite");
    let db_lossy = String::from_utf8_lossy(&db_bytes);
    assert!(!db_lossy.contains(&at1), "access_token leaked into SQLite!");
    assert!(!db_lossy.contains(&rt1), "refresh_token leaked into SQLite!");
    assert!(
        !db_lossy.contains("mcp-access-secret-tok-"),
        "OAuth access token pattern leaked into SQLite!"
    );

    // Disconnect OAuth -> clears Keychain tokens, marks authRequired=true, bumps configDigest.
    let disc = send_rpc(
        &sock,
        &C1Request::McpOAuthDisconnect {
            project_id: "proj-oauth".to_owned(),
            server_id: "cloud-mcp".to_owned(),
            confirmed: true,
        },
    )
    .await;
    assert!(matches!(disc, C1Response::Ok { .. }), "disconnect: {disc:?}");
    assert!(
        secrets
            .get_secret("proj-oauth", "cloud-mcp")
            .await
            .unwrap()
            .is_none(),
        "OAuth disconnect MUST delete Keychain secret bundle"
    );
    let st_post_disc = status_of(&sock, "proj-oauth").await;
    let srv_disc = st_post_disc
        .mcp_servers
        .iter()
        .find(|s| s.server_id == "cloud-mcp")
        .unwrap();
    assert!(!srv_disc.oauth_connected);
    assert!(srv_disc.auth_required);
    assert_ne!(srv_disc.config_digest, srv_after_reauth.config_digest);

    mock.stop();
    core.shutdown().await.unwrap();
}

// ─── 2 + 3: Manual Client ID + Secret, CIMD URL, CSRF State & RFC 9207 `iss` Rejection ───

#[tokio::test]
async fn mcp_oauth_manual_client_cimd_csrf_state_iss_and_pkce_s256_enforcement() {
    let tmp = ShortTmp::new("modes");
    let secrets = Arc::new(InMemoryMcpSecretStore::new());
    let (core, sock, db_path) = start_test_core(
        &tmp,
        "proj-modes",
        Arc::clone(&secrets) as Arc<dyn McpSecretStore>,
    )
    .await;

    let mock = MockOAuthMcpServer::start(MockOAuthServerBehavior {
        expected_client_secret: Some(("manual-cid-99".to_owned(), "super-confidential-secret".to_owned())),
        ..MockOAuthServerBehavior::default()
    })
    .await;

    // 2a. Manual client_id + Keychain client_secret via mcp.set_secret + manual paste completion.
    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-modes".to_owned(),
            server_id: "manual-srv".to_owned(),
            name: "Manual OAuth".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: Some("manual-cid-99".to_owned()),
            oauth_client_metadata_url: None,
            oauth_scopes: vec!["tools:read".to_owned()],
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;

    let sec_resp = send_rpc(
        &sock,
        &C1Request::McpSetSecret {
            project_id: "proj-modes".to_owned(),
            server_id: "manual-srv".to_owned(),
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth_client_secret: Some("super-confidential-secret".to_owned()),
        },
    )
    .await;
    assert!(matches!(sec_resp, C1Response::Ok { .. }), "set client_secret: {sec_resp:?}");

    // Verify CSRF state mismatch is REJECTED.
    let start_csrf = match send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-modes".to_owned(),
            server_id: "manual-srv".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await
    {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("unexpected {other:?}"),
    };
    let bad_state_resp = send_rpc(
        &sock,
        &C1Request::McpOAuthSubmit {
            project_id: "proj-modes".to_owned(),
            flow_id: start_csrf.flow_id,
            callback_url: format!(
                "http://127.0.0.1:8765/oauth/callback?code=fake&state=wrong-csrf-state&iss={}",
                mock.issuer
            ),
        },
    )
    .await;
    assert!(
        matches!(bad_state_resp, C1Response::Error { ref message, .. } if message.contains("state mismatch")),
        "expected CSRF state mismatch error, got {bad_state_resp:?}"
    );

    // Verify RFC 9207 `iss` mismatch is REJECTED.
    let start_iss = match send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-modes".to_owned(),
            server_id: "manual-srv".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await
    {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("unexpected {other:?}"),
    };
    let iss_state = extract_query_param_from_url(start_iss.auth_url.as_deref().unwrap(), "state")
        .unwrap();
    let bad_iss_resp = send_rpc(
        &sock,
        &C1Request::McpOAuthSubmit {
            project_id: "proj-modes".to_owned(),
            flow_id: start_iss.flow_id,
            callback_url: format!(
                "http://127.0.0.1:8765/oauth/callback?code=fake&state={iss_state}&iss=https://evil-as.example"
            ),
        },
    )
    .await;
    assert!(
        matches!(bad_iss_resp, C1Response::Error { ref message, .. } if message.contains("iss mismatch")),
        "expected RFC 9207 iss mismatch error, got {bad_iss_resp:?}"
    );

    // Now complete manual client_id + client_secret flow cleanly via manual paste!
    let start_manual = match send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-modes".to_owned(),
            server_id: "manual-srv".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await
    {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("unexpected {other:?}"),
    };
    let manual_cb = mock
        .simulate_user_approve(start_manual.auth_url.as_deref().unwrap())
        .await;
    let manual_done = send_rpc(
        &sock,
        &C1Request::McpOAuthSubmit {
            project_id: "proj-modes".to_owned(),
            flow_id: start_manual.flow_id,
            callback_url: manual_cb,
        },
    )
    .await;
    assert!(
        matches!(manual_done, C1Response::McpOAuthOk { ref flow, server: Some(ref s) } if flow.status == "completed" && s.oauth_connected),
        "manual confidential client flow failed: {manual_done:?}"
    );
    let stats_manual = mock.stats().await;
    assert_eq!(
        stats_manual.last_exchange_client_id.as_deref(),
        Some("manual-cid-99")
    );
    assert_eq!(stats_manual.dcr_count, 0, "manual client_id must skip DCR");

    // Verify client_secret NEVER leaked into SQLite!
    let db_text = String::from_utf8_lossy(&std::fs::read(&db_path).unwrap()).into_owned();
    assert!(!db_text.contains("super-confidential-secret"));

    // 2b. CIMD (`client_metadata_url`) mode!
    let cimd_url = format!("{}/oauth/client-metadata.json", mock.base_url);
    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-modes".to_owned(),
            server_id: "cimd-srv".to_owned(),
            name: "CIMD OAuth".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: None,
            oauth_client_metadata_url: Some(cimd_url.clone()),
            oauth_scopes: vec!["tools:read".to_owned()],
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;

    let start_cimd = match send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-modes".to_owned(),
            server_id: "cimd-srv".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await
    {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("expected CIMD McpOAuthOk, got {other:?}"),
    };
    let cimd_auth_url = start_cimd.auth_url.as_deref().unwrap();
    assert_eq!(
        extract_query_param_from_url(cimd_auth_url, "client_id").as_deref(),
        Some(cimd_url.as_str()),
        "CIMD client_id must equal client_metadata_url"
    );
    let cimd_cb = mock.simulate_user_approve(cimd_auth_url).await;
    let cimd_done = send_rpc(
        &sock,
        &C1Request::McpOAuthSubmit {
            project_id: "proj-modes".to_owned(),
            flow_id: start_cimd.flow_id,
            callback_url: cimd_cb,
        },
    )
    .await;
    assert!(matches!(
        cimd_done,
        C1Response::McpOAuthOk { ref flow, server: Some(ref s) } if flow.status == "completed" && s.oauth_connected
    ));

    // Verify AS without PKCE S256 is rejected per MCP 2025-11-25!
    mock.set_behavior(MockOAuthServerBehavior {
        advertise_s256: false,
        ..MockOAuthServerBehavior::default()
    });
    let no_pkce = send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-modes".to_owned(),
            server_id: "cimd-srv".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await;
    assert!(
        matches!(no_pkce, C1Response::Error { ref message, .. } if message.contains("S256")),
        "AS missing S256 must be rejected, got {no_pkce:?}"
    );

    mock.stop();
    core.shutdown().await.unwrap();
}

// ─── 4: Concurrent Serialized Refresh-Token Rotation + `invalid_grant` ───────

#[tokio::test]
async fn mcp_oauth_concurrent_serialized_refresh_rotation_and_invalid_grant_auth_required() {
    let tmp = ShortTmp::new("refresh");
    let secrets = Arc::new(InMemoryMcpSecretStore::new());
    let (core, sock, _) = start_test_core(
        &tmp,
        "proj-ref",
        Arc::clone(&secrets) as Arc<dyn McpSecretStore>,
    )
    .await;
    let mock = MockOAuthMcpServer::start(MockOAuthServerBehavior::default()).await;

    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-ref".to_owned(),
            server_id: "rot-srv".to_owned(),
            name: "Rotating MCP".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: Some("rot-client".to_owned()),
            oauth_client_metadata_url: None,
            oauth_scopes: vec!["tools:read".to_owned()],
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;

    // Seed an already-expired access token + single-use rotating refresh token `rt-initial-1`.
    mock.seed_refreshable("at-expired-1", "rt-initial-1", "rot-client", "tools:read")
        .await;
    secrets
        .set_secret(
            "proj-ref",
            "rot-srv",
            McpSecretBundle {
                bearer_token: Some("static-fallback-must-never-be-used".to_owned()),
                headers: BTreeMap::new(),
                env: BTreeMap::new(),
                allowed_hosts: vec!["127.0.0.1".to_owned()],
                oauth: Some(McpOAuthCredentials {
                    access_token: Some("at-expired-1".to_owned()),
                    refresh_token: Some("rt-initial-1".to_owned()),
                    expires_at_ms: Some(now_unix_ms().saturating_sub(10_000)),
                    token_type: Some("Bearer".to_owned()),
                    scope: Some("tools:read".to_owned()),
                    issuer: Some(mock.issuer.clone()),
                    token_endpoint: Some(format!("{}/oauth/token", mock.base_url)),
                    resource: Some(mock.mcp_url.clone()),
                    client_id: Some("rot-client".to_owned()),
                    client_secret: None,
                    token_endpoint_auth_method: Some("none".to_owned()),
                }),
            },
        )
        .await
        .unwrap();

    // Fire 8 concurrent refreshes on McpOAuthManager: MUST serialize into EXACTLY ONE refresh POST!
    let mgr = McpOAuthManager::new(Arc::clone(&secrets) as Arc<dyn McpSecretStore>);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let m = mgr.clone();
        handles.push(tokio::spawn(async move {
            m.ensure_valid_bundle("proj-ref", "rot-srv", true, None)
                .await
        }));
    }
    let mut new_tokens = Vec::new();
    for h in handles {
        let outcome = h.await.unwrap().expect("serialized refresh must succeed");
        let at = outcome
            .bundle
            .oauth
            .as_ref()
            .and_then(|o| o.access_token.clone())
            .unwrap();
        new_tokens.push(at);
    }
    let stats_after = mock.stats().await;
    assert_eq!(
        stats_after.refresh_count, 1,
        "8 concurrent callers must trigger EXACTLY 1 refresh_token request"
    );
    assert_eq!(
        stats_after.last_refresh_resource.as_deref(),
        Some(mock.mcp_url.as_str()),
        "refresh request MUST include RFC 8707 resource indicator"
    );
    assert!(
        new_tokens.iter().all(|t| t == &new_tokens[0] && t.starts_with("mcp-access-rotated-")),
        "all 8 callers must receive the same rotated access token"
    );

    // Rotated token works immediately with live mcp.sync!
    let sync_ok = send_rpc(
        &sock,
        &C1Request::McpSync {
            project_id: "proj-ref".to_owned(),
            server_id: "rot-srv".to_owned(),
            acknowledge_schema_change: None,
        },
    )
    .await;
    assert!(matches!(sync_ok, C1Response::McpSyncOk { .. }), "got {sync_ok:?}");

    // Now expire the token again and make the AS return `invalid_grant`!
    mock.set_behavior(MockOAuthServerBehavior {
        fail_refresh_invalid_grant: true,
        ..MockOAuthServerBehavior::default()
    });
    let mut stored = secrets
        .get_secret("proj-ref", "rot-srv")
        .await
        .unwrap()
        .unwrap();
    stored.oauth.as_mut().unwrap().expires_at_ms = Some(now_unix_ms().saturating_sub(5_000));
    secrets
        .set_secret("proj-ref", "rot-srv", stored)
        .await
        .unwrap();

    let failed_sync = send_rpc(
        &sock,
        &C1Request::McpSync {
            project_id: "proj-ref".to_owned(),
            server_id: "rot-srv".to_owned(),
            acknowledge_schema_change: None,
        },
    )
    .await;
    assert!(
        matches!(failed_sync, C1Response::Error { ref code, ref message } if code == "mcp_auth_required" && message.contains("invalid_grant")),
        "invalid_grant MUST fail honestly with mcp_auth_required (no silent fallback to static bearer), got {failed_sync:?}"
    );

    let st = status_of(&sock, "proj-ref").await;
    let srv = st.mcp_servers.iter().find(|s| s.server_id == "rot-srv").unwrap();
    assert!(srv.auth_required);
    assert!(
        !srv.oauth_connected,
        "invalid_grant must transition oauth_connected to false"
    );
    assert!(
        srv.oauth_expires_at_ms.is_none(),
        "invalid_grant must clear stale oauth_expires_at_ms"
    );

    mock.stop();
    core.shutdown().await.unwrap();
}

// ─── 6: Adversarial SSRF Rejection on Malicious MCP OAuth Metadata ───────────

#[tokio::test]
async fn mcp_oauth_blocks_ssrf_imds_rfc1918_non_tls_legacy_ipv4_and_redirects() {
    let tmp = ShortTmp::new("ssrf");
    let secrets = Arc::new(InMemoryMcpSecretStore::new());
    let (core, sock, _) = start_test_core(&tmp, "proj-ssrf", secrets).await;
    let mock = MockOAuthMcpServer::start(MockOAuthServerBehavior::default()).await;

    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-ssrf".to_owned(),
            server_id: "evil-mcp".to_owned(),
            name: "Evil MCP".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;

    // 6a. Malicious `WWW-Authenticate: Bearer resource_metadata="http://169.254.169.254/..."`
    mock.set_behavior(MockOAuthServerBehavior {
        override_resource_metadata_url: Some("http://169.254.169.254/latest/meta-data".to_owned()),
        ..MockOAuthServerBehavior::default()
    });
    let r1 = send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-ssrf".to_owned(),
            server_id: "evil-mcp".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await;
    assert!(
        matches!(r1, C1Response::Error { ref code, .. } if code == "ssrf_blocked"),
        "IMDS resource_metadata must be ssrf_blocked, got {r1:?}"
    );

    // 6b. Malicious `token_endpoint` pointing to RFC1918 http://, public http://, legacy IPv4 (incl. trailing dot & backslash), IMDSv2 IPv6, cloudapp metadata
    for bad_token_ep in [
        "http://192.168.1.50/token",
        "http://example.com/token",
        "http://0x7f000001/token",
        "http://0x7f000001./token",
        "http://0x7f000001\\token",
        "https://[fd00:ec2::254]/token",
        "https://vm.internal.cloudapp.net/token",
    ] {
        mock.set_behavior(MockOAuthServerBehavior {
            override_token_endpoint: Some(bad_token_ep.to_owned()),
            ..MockOAuthServerBehavior::default()
        });
        let r = send_rpc(
            &sock,
            &C1Request::McpOAuthStart {
                project_id: "proj-ssrf".to_owned(),
                server_id: "evil-mcp".to_owned(),
                redirect_uri: None,
                extra_scopes: Vec::new(),
            },
        )
        .await;
        assert!(
            matches!(r, C1Response::Error { ref code, .. } if code == "ssrf_blocked"),
            "malicious token_endpoint {bad_token_ep} must be ssrf_blocked, got {r:?}"
        );
    }

    // 6b2. Malicious `authorization_endpoint` embedding reserved PKCE/state query params is rejected.
    mock.set_behavior(MockOAuthServerBehavior {
        override_auth_endpoint: Some(format!(
            "{}/oauth/authorize?code_challenge_method=plain&state=attacker",
            mock.base_url
        )),
        ..MockOAuthServerBehavior::default()
    });
    let r_auth_inj = send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-ssrf".to_owned(),
            server_id: "evil-mcp".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await;
    assert!(
        matches!(r_auth_inj, C1Response::Error { ref message, .. } if message.contains("reserved OAuth query parameter")),
        "authorization_endpoint query injection must be rejected, got {r_auth_inj:?}"
    );

    // 6b3. Non-loopback plaintext http:// OAuth MCP server must be rejected at mcp.upsert even with allow_private_network=true!
    let r_lan_http = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-ssrf".to_owned(),
            server_id: "lan-oauth".to_owned(),
            name: "LAN HTTP OAuth".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some("http://192.168.1.50:8080/mcp".to_owned()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;
    assert!(
        matches!(r_lan_http, C1Response::Error { ref code, .. } if code == "ssrf_blocked"),
        "non-loopback plaintext http:// OAuth MCP server must be ssrf_blocked, got {r_lan_http:?}"
    );

    // 6c. 302 redirect on PRM discovery endpoint must be rejected (redirect: none).
    mock.set_behavior(MockOAuthServerBehavior {
        redirect_prm_to: Some("http://169.254.169.254/latest/meta-data".to_owned()),
        ..MockOAuthServerBehavior::default()
    });
    let r_redir = send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-ssrf".to_owned(),
            server_id: "evil-mcp".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await;
    assert!(
        matches!(r_redir, C1Response::Error { ref code, .. } if code == "ssrf_blocked"),
        "302 redirect on PRM must be ssrf_blocked, got {r_redir:?}"
    );

    mock.stop();
    core.shutdown().await.unwrap();
}

// ─── 8: Shared Loopback Listener + Manual Fallback for LLM OAuth ─────────────

struct MockGoogleOAuthHttp {
    seen_redirect_uri: Arc<tokio::sync::watch::Sender<String>>,
}

impl OAuthHttpClient for MockGoogleOAuthHttp {
    fn execute<'a>(
        &'a self,
        request: OAuthHttpRequest,
        _signal: Option<&'a AbortSignal>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<OAuthHttpResponse, ModelsError>> + Send + 'a>,
    > {
        let tx = Arc::clone(&self.seen_redirect_uri);
        Box::pin(async move {
            if let Some(ref body) = request.body {
                for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
                    if k == "redirect_uri" {
                        let _ = tx.send(v.into_owned());
                    }
                }
            }
            if request.url.contains("oauth2.googleapis.com/token") {
                Ok(OAuthHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: json!({
                        "access_token": "google-oauth-access-token",
                        "refresh_token": "google-oauth-refresh-token",
                        "expires_in": 3600,
                    })
                    .to_string(),
                })
            } else {
                // Userinfo / project discovery endpoints return harmless empty JSON.
                Ok(OAuthHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: json!({ "email": "dev@example.com", "cloudaicompanionProject": "proj-g1" })
                        .to_string(),
                })
            }
        })
    }
}

#[tokio::test]
async fn shared_loopback_listener_completes_llm_oauth_and_keeps_manual_paste_fallback() {
    let creds = Arc::new(InMemoryCredentialStore::new());
    let (ru_tx, ru_rx) = watch::channel(String::new());
    let mut opts = OAuthManagerOptions::new(Arc::clone(&creds) as Arc<dyn CredentialStore>, "dev");
    opts.http = Arc::new(MockGoogleOAuthHttp {
        seen_redirect_uri: Arc::new(ru_tx),
    });
    let mgr = OAuthFlowManager::with_options(opts);

    // 8a. Ephemeral loopback flow for `google-gemini-cli` using shared `OAuthLoopbackListener`.
    let listener = OAuthLoopbackListener::bind("/oauth2callback", None).unwrap();
    let dynamic_ru = listener.redirect_uri();
    let flow = mgr
        .start_with_redirect_uri("google-gemini-cli", Some(&dynamic_ru))
        .await
        .expect("start google oauth with loopback");
    assert_eq!(flow.redirect_uri.as_deref(), Some(dynamic_ru.as_str()));
    let auth_url = flow.auth_url.expect("auth_url");
    let state = extract_query_param_from_url(&auth_url, "state").expect("state");

    let handle = listener.start(state.clone(), Duration::from_secs(10)).unwrap();

    // Deliver simulated browser callback to the ephemeral loopback listener.
    let cb_target = format!("{dynamic_ru}?code=google-code-42&state={state}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client.get(&cb_target).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let captured =
        tokio::task::spawn_blocking(move || handle.wait_timeout(Duration::from_secs(5)))
            .await
            .unwrap()
            .unwrap();
    let done = mgr
        .submit_prompt(&flow.flow_id, &captured.callback_url)
        .await
        .expect("submit loopback callback");
    assert_eq!(done.status, "completed");
    assert_eq!(ru_rx.borrow().as_str(), dynamic_ru.as_str());
    assert!(creds.read("google-gemini-cli", None).await.unwrap().is_some());

    // 8b. Manual paste fallback (no loopback redirect_uri passed).
    let manual_flow = mgr
        .start("google-antigravity")
        .await
        .expect("start manual fallback");
    let manual_state =
        extract_query_param_from_url(manual_flow.auth_url.as_deref().unwrap(), "state").unwrap();
    let manual_done = mgr
        .submit_prompt(
            &manual_flow.flow_id,
            &format!("http://127.0.0.1:8085/oauth2callback?code=manual-code-99&state={manual_state}"),
        )
        .await
        .expect("submit manual callback");
    assert_eq!(manual_done.status, "completed");
    assert!(creds.read("google-antigravity", None).await.unwrap().is_some());
}

// ─── 9: Concurrency Fencing (Refresh vs Disconnect/Delete/Cancel) & Client Secret Isolation ───

#[tokio::test]
async fn mcp_oauth_fences_inflight_refresh_and_cancel_and_isolates_client_secret_on_url_change() {
    let tmp = ShortTmp::new("fence");
    let secrets = Arc::new(InMemoryMcpSecretStore::new());
    let (core, sock, _) = start_test_core(
        &tmp,
        "proj-fence",
        Arc::clone(&secrets) as Arc<dyn McpSecretStore>,
    )
    .await;
    let mock = MockOAuthMcpServer::start(MockOAuthServerBehavior {
        token_delay_ms: 250,
        ..MockOAuthServerBehavior::default()
    })
    .await;

    // Create OAuth server `race-srv`.
    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-fence".to_owned(),
            server_id: "race-srv".to_owned(),
            name: "Race MCP".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: vec!["tools:read".to_owned()],
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;

    // 9a. In-flight token refresh vs `mcp.oauth_disconnect`:
    // Disconnect MUST NOT let the completing refresh resurrect credentials in Keychain!
    mock.seed_refreshable("at-old-1", "rt-old-1", "dcr-race", "tools:read")
        .await;
    secrets
        .set_secret(
            "proj-fence",
            "race-srv",
            McpSecretBundle {
                bearer_token: None,
                headers: BTreeMap::new(),
                env: BTreeMap::new(),
                allowed_hosts: vec!["127.0.0.1".to_owned()],
                oauth: Some(McpOAuthCredentials {
                    access_token: Some("at-old-1".to_owned()),
                    refresh_token: Some("rt-old-1".to_owned()),
                    expires_at_ms: Some(now_unix_ms().saturating_sub(10_000)),
                    token_type: Some("Bearer".to_owned()),
                    scope: Some("tools:read".to_owned()),
                    issuer: Some(mock.issuer.clone()),
                    token_endpoint: Some(format!("{}/oauth/token", mock.base_url)),
                    resource: Some(mock.mcp_url.clone()),
                    client_id: Some("dcr-race".to_owned()),
                    client_secret: None,
                    token_endpoint_auth_method: Some("none".to_owned()),
                }),
            },
        )
        .await
        .unwrap();

    let sock_sync = sock.clone();
    let sync_task = tokio::spawn(async move {
        send_rpc(
            &sock_sync,
            &C1Request::McpSync {
                project_id: "proj-fence".to_owned(),
                server_id: "race-srv".to_owned(),
                acknowledge_schema_change: None,
            },
        )
        .await
    });
    // Wait until refresh POST is in-flight at the slow mock AS, then disconnect!
    tokio::time::sleep(Duration::from_millis(60)).await;
    let disc_resp = send_rpc(
        &sock,
        &C1Request::McpOAuthDisconnect {
            project_id: "proj-fence".to_owned(),
            server_id: "race-srv".to_owned(),
            confirmed: true,
        },
    )
    .await;
    assert!(matches!(disc_resp, C1Response::Ok { .. }), "got {disc_resp:?}");
    let sync_outcome = sync_task.await.unwrap();
    assert!(
        matches!(sync_outcome, C1Response::Error { ref code, .. } if code == "mcp_auth_required"),
        "fenced refresh during disconnect must return mcp_auth_required, got {sync_outcome:?}"
    );
    assert!(
        secrets
            .get_secret("proj-fence", "race-srv")
            .await
            .unwrap()
            .is_none(),
        "in-flight refresh MUST NOT resurrect disconnected Keychain credentials!"
    );

    // 9b. Cancelled-mid-submit MUST NOT persist tokens to Keychain or mark server connected!
    let flow = match send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-fence".to_owned(),
            server_id: "race-srv".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await
    {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("unexpected start: {other:?}"),
    };
    let cb = mock
        .simulate_user_approve(flow.auth_url.as_deref().unwrap())
        .await;

    let sock_submit = sock.clone();
    let fid = flow.flow_id.clone();
    let submit_task = tokio::spawn(async move {
        send_rpc(
            &sock_submit,
            &C1Request::McpOAuthSubmit {
                project_id: "proj-fence".to_owned(),
                flow_id: fid,
                callback_url: cb,
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    let cancel_resp = send_rpc(
        &sock,
        &C1Request::McpOAuthCancel {
            project_id: "proj-fence".to_owned(),
            flow_id: flow.flow_id.clone(),
        },
    )
    .await;
    assert!(
        matches!(cancel_resp, C1Response::McpOAuthOk { ref flow, .. } if flow.status == "cancelled"),
        "expected cancelled flow, got {cancel_resp:?}"
    );
    let submit_outcome = submit_task.await.unwrap();
    assert!(
        matches!(submit_outcome, C1Response::McpOAuthOk { ref flow, server: None } if flow.status == "cancelled"),
        "cancelled mid-submit must NOT complete or update server, got {submit_outcome:?}"
    );
    assert!(
        secrets
            .get_secret("proj-fence", "race-srv")
            .await
            .unwrap()
            .is_none(),
        "cancelled mid-submit MUST NOT write tokens to Keychain!"
    );
    let st_after_cancel = status_of(&sock, "proj-fence").await;
    let srv_after_cancel = st_after_cancel
        .mcp_servers
        .iter()
        .find(|s| s.server_id == "race-srv")
        .unwrap();
    assert!(!srv_after_cancel.oauth_connected);
    assert!(srv_after_cancel.auth_required);

    // 9c. Manual client_secret MUST be wiped when endpoint URL changes even if oauth_connected==false!
    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-fence".to_owned(),
            server_id: "sec-iso".to_owned(),
            name: "Secret Isolation".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: Some("good-app-id".to_owned()),
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;
    let _ = send_rpc(
        &sock,
        &C1Request::McpSetSecret {
            project_id: "proj-fence".to_owned(),
            server_id: "sec-iso".to_owned(),
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth_client_secret: Some("GOOD-ONLY-CLIENT-SECRET".to_owned()),
        },
    )
    .await;
    assert!(
        secrets
            .get_secret("proj-fence", "sec-iso")
            .await
            .unwrap()
            .and_then(|b| b.oauth.clone())
            .and_then(|o| o.client_secret.clone())
            .as_deref()
            == Some("GOOD-ONLY-CLIENT-SECRET")
    );
    // Changing URL on an unconnected OAuth server MUST wipe GOOD-ONLY-CLIENT-SECRET!
    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-fence".to_owned(),
            server_id: "sec-iso".to_owned(),
            name: "Secret Isolation".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(format!("{}/other-mcp", mock.base_url)),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: Some("good-app-id".to_owned()),
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;
    assert!(
        secrets
            .get_secret("proj-fence", "sec-iso")
            .await
            .unwrap()
            .is_none(),
        "changing MCP server URL MUST wipe prior OAuth client_secret even when oauth_connected was false!"
    );

    // 9d. Disconnect on a manual client_id + client_secret server clears tokens while preserving manual client_secret.
    let mock_conf = MockOAuthMcpServer::start(MockOAuthServerBehavior {
        expected_client_secret: Some(("manual-keep-id".to_owned(), "keep-this-secret".to_owned())),
        ..MockOAuthServerBehavior::default()
    })
    .await;
    let _ = send_rpc(
        &sock,
        &C1Request::McpUpsert {
            project_id: "proj-fence".to_owned(),
            server_id: "manual-keep".to_owned(),
            name: "Manual Keep".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mock_conf.mcp_url.clone()),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: Some("manual-keep-id".to_owned()),
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;
    let _ = send_rpc(
        &sock,
        &C1Request::McpSetSecret {
            project_id: "proj-fence".to_owned(),
            server_id: "manual-keep".to_owned(),
            bearer_token: None,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            oauth_client_secret: Some("keep-this-secret".to_owned()),
        },
    )
    .await;
    let mk_start = match send_rpc(
        &sock,
        &C1Request::McpOAuthStart {
            project_id: "proj-fence".to_owned(),
            server_id: "manual-keep".to_owned(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
    )
    .await
    {
        C1Response::McpOAuthOk { flow, .. } => *flow,
        other => panic!("unexpected {other:?}"),
    };
    let mk_cb = mock_conf
        .simulate_user_approve(mk_start.auth_url.as_deref().unwrap())
        .await;
    let mk_done = send_rpc(
        &sock,
        &C1Request::McpOAuthSubmit {
            project_id: "proj-fence".to_owned(),
            flow_id: mk_start.flow_id,
            callback_url: mk_cb,
        },
    )
    .await;
    assert!(matches!(
        mk_done,
        C1Response::McpOAuthOk { ref flow, server: Some(ref s) } if flow.status == "completed" && s.oauth_connected
    ));
    let mk_disc = send_rpc(
        &sock,
        &C1Request::McpOAuthDisconnect {
            project_id: "proj-fence".to_owned(),
            server_id: "manual-keep".to_owned(),
            confirmed: true,
        },
    )
    .await;
    assert!(matches!(mk_disc, C1Response::Ok { .. }));
    let after_disc_bundle = secrets
        .get_secret("proj-fence", "manual-keep")
        .await
        .unwrap()
        .expect("manual client_secret should be preserved on disconnect");
    let after_disc_oauth = after_disc_bundle.oauth.as_ref().unwrap();
    assert!(after_disc_oauth.access_token.is_none());
    assert!(after_disc_oauth.refresh_token.is_none());
    assert_eq!(
        after_disc_oauth.client_secret.as_deref(),
        Some("keep-this-secret")
    );

    mock_conf.stop();
    mock.stop();
    core.shutdown().await.unwrap();
}
