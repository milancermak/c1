//! Zero-trust HTTP/1.1 + SSE Web Gateway (`C1WebGateway`) for `c1-cored`.
//!
//! Serves static Exact web bundles (with canonicalized root containment and symlink-escape
//! rejection), pairing-token session establishment (`0600` `web.pair-token`, constant-time
//! SHA-256 verification, per-IP sliding-window rate limiting), strict `Origin` + `X-C1-CSRF`
//! validation, bounded JSON RPC + batch RPC (`$active` placeholder resolution, `Shutdown`
//! blocking), and real-time SSE invalidation streaming (`/api/events`).

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use c1_proto::core::{C1Request, C1Response};
use http::header::{
    CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST,
    ORIGIN, REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::{Value as JsonValue, json};
use ring::digest::{SHA256, digest as sha256_raw};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::shared::WebGatewayDaemon;

pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BATCH_REQUESTS: usize = 32;
pub const MAX_PAIR_FAILURES_PER_MIN: usize = 10;
pub const PAIR_WINDOW_MS: u64 = 60_000;
pub const SESSION_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const DEFAULT_KEEPALIVE_INTERVAL_MS: u64 = 20_000;
pub const DEFAULT_BUSY_POLL_INTERVAL_MS: u64 = 400;

const MIN_PAIR_TOKEN_LEN: usize = 16;
const MAX_TRACKED_RATE_LIMIT_IPS: usize = 4096;
const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Configuration for [`C1WebGateway`].
#[derive(Debug, Clone)]
pub struct WebGatewayConfig {
    pub listen_host: String,
    pub listen_port: u16,
    pub config_dir: PathBuf,
    pub web_dist_dir: Option<PathBuf>,
    pub public_origin: Option<String>,
    pub allow_remote_proxy: bool,
    pub pair_token: Option<String>,
}

impl WebGatewayConfig {
    pub fn new(
        listen_host: impl Into<String>,
        listen_port: u16,
        config_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            listen_host: listen_host.into(),
            listen_port,
            config_dir: config_dir.into(),
            web_dist_dir: None,
            public_origin: None,
            allow_remote_proxy: false,
            pair_token: None,
        }
    }
}

/// Custom timer intervals used by `C1WebGateway::start_with_intervals`.
#[derive(Debug, Clone, Copy)]
pub struct WebGatewayIntervals {
    pub keepalive_interval: Duration,
    pub busy_poll_interval: Duration,
}

impl Default for WebGatewayIntervals {
    fn default() -> Self {
        Self {
            keepalive_interval: Duration::from_millis(DEFAULT_KEEPALIVE_INTERVAL_MS),
            busy_poll_interval: Duration::from_millis(DEFAULT_BUSY_POLL_INTERVAL_MS),
        }
    }
}

enum GatewayBody {
    Full(Full<Bytes>),
    Sse(mpsc::UnboundedReceiver<Bytes>),
}

impl Body for GatewayBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(full) => Pin::new(full).poll_frame(cx),
            Self::Sse(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Sse(rx) => rx.is_closed() && rx.is_empty(),
        }
    }
}

#[derive(Clone)]
struct WebSession {
    id: Zeroizing<String>,
    csrf_token: Zeroizing<String>,
    created_at: Instant,
    last_seen: Instant,
}

#[derive(Clone)]
struct SessionSnapshot {
    csrf_token: String,
}

struct SseClientEntry {
    session_id: Zeroizing<String>,
    tx: mpsc::UnboundedSender<Bytes>,
}

enum PairAttemptOutcome {
    RateLimited,
    InvalidToken,
    Authenticated {
        session_id: Zeroizing<String>,
        csrf_token: String,
    },
}

enum LogoutOutcome {
    Unauthenticated,
    InvalidCsrf,
    LoggedOut,
}

enum GatewayActorCmd {
    AttachTasks {
        accept_handle: JoinHandle<()>,
        watcher_handle: JoinHandle<()>,
    },
    ReadSession {
        cookie_id: Option<String>,
        reply: oneshot::Sender<Option<SessionSnapshot>>,
    },
    VerifyRpcAuth {
        cookie_id: Option<String>,
        csrf_header: Option<String>,
        reply: oneshot::Sender<Result<(), RpcAuthFailure>>,
    },
    AttemptPair {
        remote_ip: IpAddr,
        candidate_token: Zeroizing<String>,
        reply: oneshot::Sender<PairAttemptOutcome>,
    },
    Logout {
        cookie_id: Option<String>,
        csrf_header: Option<String>,
        reply: oneshot::Sender<LogoutOutcome>,
    },
    SubscribeSse {
        cookie_id: Option<String>,
        reply: oneshot::Sender<Option<mpsc::UnboundedReceiver<Bytes>>>,
    },
    HasSseClients {
        reply: oneshot::Sender<bool>,
    },
    BroadcastChange,
    SendKeepalive,
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RpcAuthFailure {
    Unauthenticated,
    InvalidCsrf,
}

struct GatewayActorState {
    pair_token: Zeroizing<String>,
    sessions: BTreeMap<String, WebSession>,
    pair_failures: BTreeMap<IpAddr, Vec<Instant>>,
    sse_clients: Vec<SseClientEntry>,
    event_seq: u64,
    accept_handle: Option<JoinHandle<()>>,
    watcher_handle: Option<JoinHandle<()>>,
}

impl GatewayActorState {
    fn new(pair_token: Zeroizing<String>) -> Self {
        Self {
            pair_token,
            sessions: BTreeMap::new(),
            pair_failures: BTreeMap::new(),
            sse_clients: Vec::new(),
            event_seq: 1,
            accept_handle: None,
            watcher_handle: None,
        }
    }

    fn lookup_session(&mut self, cookie_id: Option<&str>) -> Option<WebSession> {
        let now = Instant::now();
        let ttl = Duration::from_millis(SESSION_TTL_MS);
        self.sessions.retain(|_, s| {
            now.saturating_duration_since(s.created_at) <= ttl
                && now.saturating_duration_since(s.last_seen) <= ttl
        });

        let raw = cookie_id?.trim();
        if raw.is_empty() {
            return None;
        }

        let mut matched_key: Option<String> = None;
        for (id, session) in &self.sessions {
            if constant_time_equals(raw, &session.id) {
                matched_key = Some(id.clone());
            }
        }
        let key = matched_key?;
        let session = self.sessions.get_mut(&key)?;
        session.last_seen = now;
        Some(session.clone())
    }

    fn prune_rate_limits(&mut self, now: Instant) {
        let window = Duration::from_millis(PAIR_WINDOW_MS);
        self.pair_failures.retain(|_, timestamps| {
            timestamps.retain(|ts| now.saturating_duration_since(*ts) < window);
            !timestamps.is_empty()
        });
    }

    fn is_rate_limited(&mut self, remote_ip: IpAddr, now: Instant) -> bool {
        self.prune_rate_limits(now);
        self.pair_failures
            .get(&remote_ip)
            .is_some_and(|list| list.len() >= MAX_PAIR_FAILURES_PER_MIN)
    }

    fn record_pair_failure(&mut self, remote_ip: IpAddr, now: Instant) {
        self.prune_rate_limits(now);
        if !self.pair_failures.contains_key(&remote_ip)
            && self.pair_failures.len() >= MAX_TRACKED_RATE_LIMIT_IPS
            && let Some(first_ip) = self.pair_failures.keys().next().copied()
        {
            self.pair_failures.remove(&first_ip);
        }
        self.pair_failures.entry(remote_ip).or_default().push(now);
    }

    fn handle_pair(
        &mut self,
        remote_ip: IpAddr,
        candidate_token: &str,
    ) -> PairAttemptOutcome {
        let now = Instant::now();
        if self.is_rate_limited(remote_ip, now) {
            return PairAttemptOutcome::RateLimited;
        }
        let trimmed = candidate_token.trim();
        if trimmed.is_empty() || !constant_time_equals(trimmed, &self.pair_token) {
            self.record_pair_failure(remote_ip, now);
            return PairAttemptOutcome::InvalidToken;
        }

        let session_id = Zeroizing::new(random_base64url(32));
        let csrf_plain = random_base64url(32);
        let session = WebSession {
            id: session_id.clone(),
            csrf_token: Zeroizing::new(csrf_plain.clone()),
            created_at: now,
            last_seen: now,
        };
        self.sessions.insert(session_id.to_string(), session);
        PairAttemptOutcome::Authenticated {
            session_id,
            csrf_token: csrf_plain,
        }
    }

    fn handle_logout(
        &mut self,
        cookie_id: Option<&str>,
        csrf_header: Option<&str>,
    ) -> LogoutOutcome {
        let Some(session) = self.lookup_session(cookie_id) else {
            return LogoutOutcome::Unauthenticated;
        };
        let Some(csrf) = csrf_header.map(str::trim).filter(|s| !s.is_empty()) else {
            return LogoutOutcome::InvalidCsrf;
        };
        if !constant_time_equals(csrf, &session.csrf_token) {
            return LogoutOutcome::InvalidCsrf;
        }
        self.sessions.remove(session.id.as_str());
        self.sse_clients
            .retain(|entry| !constant_time_equals(&entry.session_id, &session.id));
        LogoutOutcome::LoggedOut
    }

    fn handle_subscribe_sse(
        &mut self,
        cookie_id: Option<&str>,
    ) -> Option<mpsc::UnboundedReceiver<Bytes>> {
        let session = self.lookup_session(cookie_id)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let initial = format!(
            "data: {{\"seq\":{},\"type\":\"connected\"}}\n\n",
            self.event_seq
        );
        let _ = tx.send(Bytes::from(initial));
        self.sse_clients.push(SseClientEntry {
            session_id: session.id,
            tx,
        });
        Some(rx)
    }

    fn broadcast_change(&mut self) {
        self.sse_clients.retain(|c| !c.tx.is_closed());
        if self.sse_clients.is_empty() {
            return;
        }
        self.event_seq = self.event_seq.saturating_add(1);
        let payload = Bytes::from(format!(
            "data: {{\"seq\":{},\"type\":\"state_changed\"}}\n\n",
            self.event_seq
        ));
        self.sse_clients
            .retain(|c| c.tx.send(payload.clone()).is_ok());
    }

    fn send_keepalive(&mut self) {
        let keepalive = Bytes::from_static(b": keepalive\n\n");
        self.sse_clients
            .retain(|c| c.tx.send(keepalive.clone()).is_ok());
    }

    async fn shutdown_all(&mut self) {
        self.sse_clients.clear();
        self.sessions.clear();
        self.pair_failures.clear();
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.watcher_handle.take() {
            let _ = handle.await;
        }
    }
}

async fn run_gateway_actor(
    mut state: GatewayActorState,
    mut cmd_rx: mpsc::UnboundedReceiver<GatewayActorCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    state.shutdown_all().await;
                    break;
                };
                match cmd {
                    GatewayActorCmd::AttachTasks { accept_handle, watcher_handle } => {
                        state.accept_handle = Some(accept_handle);
                        state.watcher_handle = Some(watcher_handle);
                    }
                    GatewayActorCmd::ReadSession { cookie_id, reply } => {
                        let snap = state
                            .lookup_session(cookie_id.as_deref())
                            .map(|s| SessionSnapshot {
                                csrf_token: s.csrf_token.to_string(),
                            });
                        let _ = reply.send(snap);
                    }
                    GatewayActorCmd::VerifyRpcAuth { cookie_id, csrf_header, reply } => {
                        let res = match state.lookup_session(cookie_id.as_deref()) {
                            None => Err(RpcAuthFailure::Unauthenticated),
                            Some(session) => {
                                match csrf_header.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                    Some(csrf) if constant_time_equals(csrf, &session.csrf_token) => Ok(()),
                                    _ => Err(RpcAuthFailure::InvalidCsrf),
                                }
                            }
                        };
                        let _ = reply.send(res);
                    }
                    GatewayActorCmd::AttemptPair { remote_ip, candidate_token, reply } => {
                        let outcome = state.handle_pair(remote_ip, &candidate_token);
                        let _ = reply.send(outcome);
                    }
                    GatewayActorCmd::Logout { cookie_id, csrf_header, reply } => {
                        let outcome = state.handle_logout(cookie_id.as_deref(), csrf_header.as_deref());
                        let _ = reply.send(outcome);
                    }
                    GatewayActorCmd::SubscribeSse { cookie_id, reply } => {
                        let rx = state.handle_subscribe_sse(cookie_id.as_deref());
                        let _ = reply.send(rx);
                    }
                    GatewayActorCmd::HasSseClients { reply } => {
                        state.sse_clients.retain(|c| !c.tx.is_closed());
                        let _ = reply.send(!state.sse_clients.is_empty());
                    }
                    GatewayActorCmd::BroadcastChange => {
                        state.broadcast_change();
                    }
                    GatewayActorCmd::SendKeepalive => {
                        state.send_keepalive();
                    }
                    GatewayActorCmd::Shutdown { reply } => {
                        state.shutdown_all().await;
                        let _ = reply.send(());
                        break;
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    // Drain a pending Shutdown reply if one was queued concurrently.
                    while let Ok(cmd) = cmd_rx.try_recv() {
                        if let GatewayActorCmd::Shutdown { reply } = cmd {
                            state.shutdown_all().await;
                            let _ = reply.send(());
                            return;
                        }
                        if let GatewayActorCmd::AttachTasks { accept_handle, watcher_handle } = cmd {
                            state.accept_handle = Some(accept_handle);
                            state.watcher_handle = Some(watcher_handle);
                        }
                    }
                    state.shutdown_all().await;
                    break;
                }
            }
        }
    }
}

#[derive(Clone)]
struct SharedHttpContext {
    daemon: Arc<dyn WebGatewayDaemon>,
    actor_tx: mpsc::UnboundedSender<GatewayActorCmd>,
    dist_root: Option<PathBuf>,
    resolved_origin: String,
    has_explicit_public_origin: bool,
    is_https_origin: bool,
    allowed_origins: Arc<BTreeSet<String>>,
}

impl SharedHttpContext {
    fn cookie_name(&self) -> &'static str {
        if self.is_https_origin {
            "__Host-c1_session"
        } else {
            "c1_session"
        }
    }

    fn format_session_cookie(&self, session_id: &str) -> String {
        let secure_attr = if self.is_https_origin { "; Secure" } else { "" };
        format!(
            "{}={session_id}; HttpOnly; SameSite=Strict; Path=/{secure_attr}",
            self.cookie_name()
        )
    }

    fn format_expire_cookie(&self) -> String {
        let secure_attr = if self.is_https_origin { "; Secure" } else { "" };
        format!(
            "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}",
            self.cookie_name()
        )
    }

    fn extract_session_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let raw = headers.get(COOKIE)?.to_str().ok()?;
        parse_cookie_value(raw, self.cookie_name())
    }

    fn extract_csrf_header(&self, headers: &HeaderMap) -> Option<String> {
        headers
            .get("x-c1-csrf")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    fn check_same_origin(&self, headers: &HeaderMap) -> bool {
        let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        self.allowed_origins.contains(origin.trim())
    }

    fn origin_for_request(&self, headers: &HeaderMap) -> String {
        if self.has_explicit_public_origin {
            return self.resolved_origin.clone();
        }
        if let Some(host) = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            && is_loopback_host_header(host)
        {
            return format!("http://{host}");
        }
        self.resolved_origin.clone()
    }
}

/// Zero-trust HTTP/SSE Web Gateway bound to a [`WebGatewayDaemon`].
pub struct C1WebGateway {
    resolved_origin: String,
    bound_port: u16,
    pair_token_path: PathBuf,
    actor_tx: mpsc::UnboundedSender<GatewayActorCmd>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for C1WebGateway {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl C1WebGateway {
    /// Validates security configuration, loads or generates `<config_dir>/web.pair-token` (`0600`),
    /// binds the TCP listener, and spawns the lock-free HTTP/SSE gateway tasks.
    pub async fn start(
        daemon: Arc<dyn WebGatewayDaemon>,
        config: WebGatewayConfig,
    ) -> Result<Self, String> {
        Self::start_with_intervals(daemon, config, WebGatewayIntervals::default()).await
    }

    /// Starts [`C1WebGateway`] with custom SSE keepalive and busy-poll intervals.
    pub async fn start_with_intervals(
        daemon: Arc<dyn WebGatewayDaemon>,
        config: WebGatewayConfig,
        intervals: WebGatewayIntervals,
    ) -> Result<Self, String> {
        let listen_host_trimmed = config.listen_host.trim();
        if listen_host_trimmed.is_empty() {
            return Err("--web-listen host must not be empty".to_owned());
        }

        if !is_loopback_host(listen_host_trimmed) {
            if !config.allow_remote_proxy {
                return Err(format!(
                    "Refusing non-loopback --web-listen host {} without --web-allow-remote-proxy and TLS-terminating --web-origin",
                    listen_host_trimmed
                ));
            }
            let has_https_origin = config
                .public_origin
                .as_deref()
                .is_some_and(|o| o.trim().starts_with("https://"));
            if !has_https_origin {
                return Err(
                    "Non-loopback --web-listen requires an https:// --web-origin".to_owned(),
                );
            }
        }

        let explicit_origin = match config.public_origin.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(validate_public_origin(raw.trim())?),
            Some(_) => return Err("Invalid --web-origin URL: empty".to_owned()),
            None => None,
        };

        let dist_root = normalize_dist_dir(config.web_dist_dir.as_deref())?;
        let pair_token_path = config.config_dir.join("web.pair-token");
        let pair_token =
            load_or_init_pair_token(&config.config_dir, &pair_token_path, config.pair_token.as_deref())?;

        let bind_host = listen_host_trimmed
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(listen_host_trimmed);

        let listener = TcpListener::bind((bind_host, config.listen_port))
            .await
            .map_err(|e| {
                format!(
                    "Failed to bind Web Gateway on {}:{}: {e}",
                    bind_host, config.listen_port
                )
            })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("Failed to read Web Gateway bound address: {e}"))?;
        let bound_port = local_addr.port();

        let resolved_origin = match &explicit_origin {
            Some(origin) => origin.clone(),
            None => {
                let url_host = if bind_host.contains(':') {
                    format!("[{bind_host}]")
                } else {
                    bind_host.to_owned()
                };
                format!("http://{url_host}:{bound_port}")
            }
        };

        let mut allowed_origins = BTreeSet::new();
        allowed_origins.insert(resolved_origin.clone());
        if is_loopback_host(listen_host_trimmed) && bound_port > 0 {
            allowed_origins.insert(format!("http://127.0.0.1:{bound_port}"));
            allowed_origins.insert(format!("http://localhost:{bound_port}"));
            allowed_origins.insert(format!("http://[::1]:{bound_port}"));
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (actor_tx, actor_rx) = mpsc::unbounded_channel();

        let actor_state = GatewayActorState::new(pair_token);
        tokio::spawn(run_gateway_actor(actor_state, actor_rx, shutdown_rx.clone()));

        let http_ctx = SharedHttpContext {
            daemon: Arc::clone(&daemon),
            actor_tx: actor_tx.clone(),
            dist_root,
            is_https_origin: resolved_origin.starts_with("https://"),
            has_explicit_public_origin: explicit_origin.is_some(),
            resolved_origin: resolved_origin.clone(),
            allowed_origins: Arc::new(allowed_origins),
        };

        let accept_handle = tokio::spawn(run_accept_loop(listener, http_ctx, shutdown_rx.clone()));
        let watcher_handle = tokio::spawn(run_watcher_loop(
            daemon,
            actor_tx.clone(),
            intervals,
            shutdown_rx,
        ));
        let _ = actor_tx.send(GatewayActorCmd::AttachTasks {
            accept_handle,
            watcher_handle,
        });

        Ok(Self {
            resolved_origin,
            bound_port,
            pair_token_path,
            actor_tx,
            shutdown_tx,
        })
    }

    pub fn origin(&self) -> &str {
        &self.resolved_origin
    }

    pub fn port(&self) -> u16 {
        self.bound_port
    }

    pub fn token_path(&self) -> &Path {
        &self.pair_token_path
    }

    pub async fn stop(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let sent = self
            .actor_tx
            .send(GatewayActorCmd::Shutdown { reply: reply_tx })
            .is_ok();
        let _ = self.shutdown_tx.send(true);
        if sent {
            let _ = reply_rx.await;
        }
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    http_ctx: SharedHttpContext,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                let Ok((stream, peer_addr)) = accept_res else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let ctx = http_ctx.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let req_ctx = ctx.clone();
                        async move {
                            Ok::<_, Infallible>(handle_http_request(req_ctx, peer_addr, req).await)
                        }
                    });
                    let conn = http1::Builder::new().keep_alive(true).serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {}
                        _ = conn_shutdown.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_millis(250), &mut conn).await;
                        }
                    }
                });
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

async fn run_watcher_loop(
    daemon: Arc<dyn WebGatewayDaemon>,
    actor_tx: mpsc::UnboundedSender<GatewayActorCmd>,
    intervals: WebGatewayIntervals,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut changes_rx = daemon.subscribe_changes();
    let _ = *changes_rx.borrow_and_update();

    let keepalive_dur = intervals.keepalive_interval.max(Duration::from_millis(10));
    let busy_dur = intervals.busy_poll_interval.max(Duration::from_millis(10));

    let mut keepalive_ticker = tokio::time::interval(keepalive_dur);
    keepalive_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive_ticker.tick().await;

    let mut busy_ticker = tokio::time::interval(busy_dur);
    busy_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    busy_ticker.tick().await;

    let mut was_busy = false;

    loop {
        tokio::select! {
            changed = changes_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let _ = actor_tx.send(GatewayActorCmd::BroadcastChange);
            }
            _ = keepalive_ticker.tick() => {
                let _ = actor_tx.send(GatewayActorCmd::SendKeepalive);
            }
            _ = busy_ticker.tick() => {
                let (reply_tx, reply_rx) = oneshot::channel();
                if actor_tx.send(GatewayActorCmd::HasSseClients { reply: reply_tx }).is_err() {
                    break;
                }
                let has_clients = reply_rx.await.unwrap_or(false);
                if !has_clients {
                    was_busy = false;
                    continue;
                }
                let busy = daemon.is_any_slot_busy().await;
                if busy || was_busy {
                    let _ = actor_tx.send(GatewayActorCmd::BroadcastChange);
                }
                was_busy = busy;
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

enum ReadBodyError {
    TooLarge,
    InvalidJson,
}

async fn read_bounded_json_body(req: Request<Incoming>) -> Result<JsonValue, ReadBodyError> {
    if let Some(len_val) = req.headers().get(CONTENT_LENGTH)
        && let Ok(len_str) = len_val.to_str()
        && let Ok(parsed_len) = len_str.trim().parse::<usize>()
        && parsed_len > MAX_BODY_BYTES
    {
        return Err(ReadBodyError::TooLarge);
    }

    let mut body = req.into_body();
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| ReadBodyError::InvalidJson)?;
        if let Ok(chunk) = frame.into_data() {
            if buf.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
                return Err(ReadBodyError::TooLarge);
            }
            buf.extend_from_slice(&chunk);
        }
    }

    serde_json::from_slice(&buf).map_err(|_| ReadBodyError::InvalidJson)
}

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(DEFAULT_CSP),
    );
}

fn send_json_response<T: Serialize>(
    status: StatusCode,
    payload: &T,
    set_cookie: Option<&str>,
) -> Response<GatewayBody> {
    let bytes = serde_json::to_vec(payload)
        .unwrap_or_else(|_| br#"{"ok":false,"error":"Serialization error"}"#.to_vec());
    let mut resp = Response::new(GatewayBody::Full(Full::new(Bytes::from(bytes))));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    apply_security_headers(headers);
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(cookie) = set_cookie
        && let Ok(hv) = HeaderValue::from_str(cookie)
    {
        headers.insert(SET_COOKIE, hv);
    }
    resp
}

async fn handle_http_request(
    ctx: SharedHttpContext,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
) -> Response<GatewayBody> {
    let method = req.method().clone();
    let raw_path = req.uri().path().to_owned();

    if !raw_path.starts_with('/') {
        return send_json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": "Invalid request URL" }),
            None,
        );
    }

    if method == Method::GET && raw_path == "/assets/c1-origin.json" {
        let origin = ctx.origin_for_request(req.headers());
        return send_json_response(StatusCode::OK, &json!({ "origin": origin }), None);
    }

    if method == Method::GET && raw_path == "/api/session" {
        let cookie_id = ctx.extract_session_cookie(req.headers());
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = ctx.actor_tx.send(GatewayActorCmd::ReadSession {
            cookie_id,
            reply: reply_tx,
        });
        let session = reply_rx.await.ok().flatten();
        return send_json_response(
            StatusCode::OK,
            &json!({
                "authenticated": session.is_some(),
                "csrfToken": session.map_or_else(String::new, |s| s.csrf_token),
            }),
            None,
        );
    }

    if method == Method::POST && (raw_path == "/api/session/pair" || raw_path == "/api/pair") {
        return handle_pair_request(&ctx, peer_addr.ip(), req).await;
    }

    if method == Method::POST && (raw_path == "/api/session/logout" || raw_path == "/api/logout") {
        return handle_logout_request(&ctx, req.headers()).await;
    }

    if method == Method::POST
        && (raw_path == "/api/rpc" || raw_path == "/api/rpc/batch" || raw_path == "/api/batch")
    {
        let is_batch = raw_path != "/api/rpc";
        return handle_rpc_or_batch_request(&ctx, is_batch, req).await;
    }

    if method == Method::GET && raw_path == "/api/events" {
        return handle_sse_events_request(&ctx, req.headers()).await;
    }

    if raw_path.starts_with("/api/") || raw_path == "/api" {
        return send_json_response(
            StatusCode::NOT_FOUND,
            &json!({ "ok": false, "error": "Unknown API route" }),
            None,
        );
    }

    if method == Method::GET || method == Method::HEAD {
        return serve_static_asset(ctx.dist_root.as_deref(), &raw_path, method == Method::HEAD)
            .await;
    }

    send_json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        &json!({ "ok": false, "error": "Method not allowed" }),
        None,
    )
}

async fn handle_pair_request(
    ctx: &SharedHttpContext,
    remote_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<GatewayBody> {
    if !ctx.check_same_origin(req.headers()) {
        return send_json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": "Origin mismatch" }),
            None,
        );
    }

    let body = match read_bounded_json_body(req).await {
        Ok(val) => val,
        Err(ReadBodyError::TooLarge) => {
            return send_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &json!({ "ok": false, "error": "Invalid JSON body" }),
                None,
            );
        }
        Err(ReadBodyError::InvalidJson) => {
            return send_json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "error": "Invalid JSON body" }),
                None,
            );
        }
    };

    let candidate_token = Zeroizing::new(
        body.as_object()
            .and_then(|obj| obj.get("token"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim()
            .to_owned(),
    );

    let (reply_tx, reply_rx) = oneshot::channel();
    if ctx
        .actor_tx
        .send(GatewayActorCmd::AttemptPair {
            remote_ip,
            candidate_token,
            reply: reply_tx,
        })
        .is_err()
    {
        return send_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "ok": false, "error": "Gateway unavailable" }),
            None,
        );
    }

    match reply_rx.await {
        Ok(PairAttemptOutcome::RateLimited) => send_json_response(
            StatusCode::TOO_MANY_REQUESTS,
            &json!({ "ok": false, "error": "Too many failed pairing attempts; wait a minute" }),
            None,
        ),
        Ok(PairAttemptOutcome::InvalidToken) => send_json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "error": "Invalid pairing token" }),
            None,
        ),
        Ok(PairAttemptOutcome::Authenticated {
            session_id,
            csrf_token,
        }) => {
            let cookie = ctx.format_session_cookie(&session_id);
            send_json_response(
                StatusCode::OK,
                &json!({ "ok": true, "csrfToken": csrf_token }),
                Some(&cookie),
            )
        }
        Err(_) => send_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "ok": false, "error": "Gateway unavailable" }),
            None,
        ),
    }
}

async fn handle_logout_request(
    ctx: &SharedHttpContext,
    headers: &HeaderMap,
) -> Response<GatewayBody> {
    if !ctx.check_same_origin(headers) {
        return send_json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": "Origin mismatch" }),
            None,
        );
    }

    let cookie_id = ctx.extract_session_cookie(headers);
    let csrf_header = ctx.extract_csrf_header(headers);
    let (reply_tx, reply_rx) = oneshot::channel();
    let _ = ctx.actor_tx.send(GatewayActorCmd::Logout {
        cookie_id,
        csrf_header,
        reply: reply_tx,
    });

    match reply_rx.await {
        Ok(LogoutOutcome::Unauthenticated) | Err(_) => send_json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "error": "Not authenticated" }),
            None,
        ),
        Ok(LogoutOutcome::InvalidCsrf) => send_json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": "Invalid CSRF token" }),
            None,
        ),
        Ok(LogoutOutcome::LoggedOut) => {
            let expire_cookie = ctx.format_expire_cookie();
            send_json_response(StatusCode::OK, &json!({ "ok": true }), Some(&expire_cookie))
        }
    }
}

async fn handle_rpc_or_batch_request(
    ctx: &SharedHttpContext,
    is_batch: bool,
    req: Request<Incoming>,
) -> Response<GatewayBody> {
    if !ctx.check_same_origin(req.headers()) {
        return send_json_response(
            StatusCode::FORBIDDEN,
            &C1Response::Error {
                code: "forbidden".to_owned(),
                message: "Origin mismatch".to_owned(),
            },
            None,
        );
    }

    let cookie_id = ctx.extract_session_cookie(req.headers());
    let csrf_header = ctx.extract_csrf_header(req.headers());
    let (auth_tx, auth_rx) = oneshot::channel();
    let _ = ctx.actor_tx.send(GatewayActorCmd::VerifyRpcAuth {
        cookie_id,
        csrf_header,
        reply: auth_tx,
    });
    match auth_rx.await {
        Ok(Ok(())) => {}
        Ok(Err(RpcAuthFailure::InvalidCsrf)) => {
            return send_json_response(
                StatusCode::FORBIDDEN,
                &C1Response::Error {
                    code: "forbidden".to_owned(),
                    message: "Invalid CSRF token".to_owned(),
                },
                None,
            );
        }
        Ok(Err(RpcAuthFailure::Unauthenticated)) | Err(_) => {
            return send_json_response(
                StatusCode::UNAUTHORIZED,
                &C1Response::Error {
                    code: "unauthenticated".to_owned(),
                    message: "Authentication required".to_owned(),
                },
                None,
            );
        }
    }

    let body = match read_bounded_json_body(req).await {
        Ok(val) => val,
        Err(ReadBodyError::TooLarge) => {
            return send_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &C1Response::Error {
                    code: "invalid_body".to_owned(),
                    message: "Invalid JSON body".to_owned(),
                },
                None,
            );
        }
        Err(ReadBodyError::InvalidJson) => {
            return send_json_response(
                StatusCode::BAD_REQUEST,
                &C1Response::Error {
                    code: "invalid_body".to_owned(),
                    message: "Invalid JSON body".to_owned(),
                },
                None,
            );
        }
    };

    if !is_batch {
        return execute_single_rpc(ctx.daemon.as_ref(), body).await;
    }
    execute_batch_rpc(ctx.daemon.as_ref(), body).await
}

async fn resolve_active_project_placeholder(
    daemon: &dyn WebGatewayDaemon,
    mut value: JsonValue,
) -> JsonValue {
    let needs_active = value
        .as_object()
        .and_then(|obj| obj.get("projectId"))
        .and_then(JsonValue::as_str)
        == Some("$active");
    if needs_active {
        let active_id = daemon.active_project_id().await;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("projectId".to_owned(), JsonValue::String(active_id));
        }
    }
    value
}

async fn execute_single_rpc(
    daemon: &dyn WebGatewayDaemon,
    body: JsonValue,
) -> Response<GatewayBody> {
    let Some(req_type) = body
        .as_object()
        .and_then(|obj| obj.get("type"))
        .and_then(JsonValue::as_str)
    else {
        return send_json_response(
            StatusCode::BAD_REQUEST,
            &C1Response::Error {
                code: "invalid_request".to_owned(),
                message: "Missing RPC request type".to_owned(),
            },
            None,
        );
    };

    if req_type == "shutdown" {
        return send_json_response(
            StatusCode::FORBIDDEN,
            &C1Response::Error {
                code: "forbidden".to_owned(),
                message: "Core shutdown is not permitted over the Web Gateway".to_owned(),
            },
            None,
        );
    }

    let resolved_val = resolve_active_project_placeholder(daemon, body).await;
    let parsed_req: C1Request = match serde_json::from_value(resolved_val) {
        Ok(req) => req,
        Err(err) => {
            return send_json_response(
                StatusCode::BAD_REQUEST,
                &C1Response::Error {
                    code: "invalid_request".to_owned(),
                    message: format!("Invalid RPC request: {err}"),
                },
                None,
            );
        }
    };

    if matches!(parsed_req, C1Request::Shutdown) {
        return send_json_response(
            StatusCode::FORBIDDEN,
            &C1Response::Error {
                code: "forbidden".to_owned(),
                message: "Core shutdown is not permitted over the Web Gateway".to_owned(),
            },
            None,
        );
    }

    let resp = daemon.handle_rpc(parsed_req).await;
    send_json_response(StatusCode::OK, &resp, None)
}

async fn execute_batch_rpc(
    daemon: &dyn WebGatewayDaemon,
    body: JsonValue,
) -> Response<GatewayBody> {
    let Some(items) = body
        .as_object()
        .and_then(|obj| obj.get("requests"))
        .and_then(JsonValue::as_array)
        .cloned()
    else {
        return send_json_response(
            StatusCode::BAD_REQUEST,
            &C1Response::Error {
                code: "invalid_batch".to_owned(),
                message: format!("Batch must contain 1..{MAX_BATCH_REQUESTS} requests"),
            },
            None,
        );
    };

    if items.is_empty() || items.len() > MAX_BATCH_REQUESTS {
        return send_json_response(
            StatusCode::BAD_REQUEST,
            &C1Response::Error {
                code: "invalid_batch".to_owned(),
                message: format!("Batch must contain 1..{MAX_BATCH_REQUESTS} requests"),
            },
            None,
        );
    }

    let mut responses = Vec::with_capacity(items.len());
    for item in items {
        let valid_type = item
            .as_object()
            .and_then(|obj| obj.get("type"))
            .and_then(JsonValue::as_str)
            .filter(|t| *t != "shutdown")
            .is_some();
        if !valid_type {
            responses.push(C1Response::Error {
                code: "forbidden".to_owned(),
                message: "Disallowed or malformed request in batch".to_owned(),
            });
            continue;
        }
        let resolved_val = resolve_active_project_placeholder(daemon, item).await;
        match serde_json::from_value::<C1Request>(resolved_val) {
            Ok(C1Request::Shutdown) | Err(_) => {
                responses.push(C1Response::Error {
                    code: "forbidden".to_owned(),
                    message: "Disallowed or malformed request in batch".to_owned(),
                });
            }
            Ok(parsed_req) => {
                responses.push(daemon.handle_rpc(parsed_req).await);
            }
        }
    }

    send_json_response(StatusCode::OK, &json!({ "responses": responses }), None)
}

async fn handle_sse_events_request(
    ctx: &SharedHttpContext,
    headers: &HeaderMap,
) -> Response<GatewayBody> {
    if let Some(fetch_site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && fetch_site.trim().eq_ignore_ascii_case("cross-site")
    {
        return send_json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": "Cross-site event stream forbidden" }),
            None,
        );
    }

    if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok())
        && !ctx.allowed_origins.contains(origin.trim())
    {
        return send_json_response(
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": "Origin mismatch" }),
            None,
        );
    }

    let cookie_id = ctx.extract_session_cookie(headers);
    let (reply_tx, reply_rx) = oneshot::channel();
    let _ = ctx.actor_tx.send(GatewayActorCmd::SubscribeSse {
        cookie_id,
        reply: reply_tx,
    });

    let Some(sse_rx) = reply_rx.await.ok().flatten() else {
        return send_json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "ok": false, "error": "Authentication required" }),
            None,
        );
    };

    let mut resp = Response::new(GatewayBody::Sse(sse_rx));
    *resp.status_mut() = StatusCode::OK;
    let out_headers = resp.headers_mut();
    apply_security_headers(out_headers);
    out_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    out_headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    out_headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    resp
}

enum ContainedLookup {
    Found(PathBuf),
    Escaped,
    Missing,
}

fn resolve_contained_file(dist_root: &Path, candidate: &Path) -> ContainedLookup {
    if !candidate.starts_with(dist_root) {
        return ContainedLookup::Escaped;
    }
    let sym_meta = match std::fs::symlink_metadata(candidate) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return ContainedLookup::Missing;
        }
        Err(_) => return ContainedLookup::Escaped,
    };

    let real = match std::fs::canonicalize(candidate) {
        Ok(p) => p,
        Err(_) => {
            return if sym_meta.file_type().is_symlink() {
                ContainedLookup::Escaped
            } else {
                ContainedLookup::Missing
            };
        }
    };

    if !real.starts_with(dist_root) {
        return ContainedLookup::Escaped;
    }

    let meta = match std::fs::metadata(&real) {
        Ok(m) => m,
        Err(_) => return ContainedLookup::Missing,
    };

    if meta.is_dir() {
        let idx = real.join("index.html");
        return resolve_contained_file(dist_root, &idx);
    }

    if meta.is_file() {
        ContainedLookup::Found(real)
    } else {
        ContainedLookup::Missing
    }
}

async fn serve_static_asset(
    dist_root: Option<&Path>,
    raw_path: &str,
    head_only: bool,
) -> Response<GatewayBody> {
    let Some(root) = dist_root else {
        return send_json_response(
            StatusCode::NOT_FOUND,
            &json!({ "ok": false, "error": "No --web-dist directory configured" }),
            None,
        );
    };

    if raw_path.contains('\0') {
        return send_json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": "Invalid path" }),
            None,
        );
    }

    let Some(decoded) = percent_decode_utf8(raw_path) else {
        return send_json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": "Invalid URL encoding" }),
            None,
        );
    };

    if decoded.contains('\0') {
        return send_json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": "Invalid path" }),
            None,
        );
    }

    // Reject path traversal segments (`..` or `\`) in either raw or percent-decoded form
    // before considering SPA `index.html` fallback.
    if has_traversal_segment(raw_path) || has_traversal_segment(&decoded) {
        return send_json_response(
            StatusCode::NOT_FOUND,
            &json!({ "ok": false, "error": "Not found" }),
            None,
        );
    }

    let rel = if decoded == "/" {
        "index.html".to_owned()
    } else {
        decoded.trim_start_matches('/').to_owned()
    };

    // Check every ancestor component along `rel` for symlinks escaping `dist_root`.
    let mut cur = root.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        cur.push(seg);
        if let Ok(sym) = std::fs::symlink_metadata(&cur)
            && sym.file_type().is_symlink()
        {
            match std::fs::canonicalize(&cur) {
                Ok(real_prefix) if real_prefix.starts_with(root) => {}
                _ => {
                    return send_json_response(
                        StatusCode::FORBIDDEN,
                        &json!({ "ok": false, "error": "Forbidden" }),
                        None,
                    );
                }
            }
        }
    }

    let has_extension = Path::new(&rel).extension().is_some();
    let target = match resolve_contained_file(root, &cur) {
        ContainedLookup::Found(path) => path,
        ContainedLookup::Escaped => {
            return send_json_response(
                StatusCode::FORBIDDEN,
                &json!({ "ok": false, "error": "Forbidden" }),
                None,
            );
        }
        ContainedLookup::Missing => {
            if !has_extension
                && let ContainedLookup::Found(idx) =
                    resolve_contained_file(root, &root.join("index.html"))
            {
                idx
            } else {
                return send_json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "ok": false, "error": "Not found" }),
                    None,
                );
            }
        }
    };

    let Ok(bytes) = tokio::fs::read(&target).await else {
        return send_json_response(
            StatusCode::NOT_FOUND,
            &json!({ "ok": false, "error": "Not found" }),
            None,
        );
    };

    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let mime = mime_for_extension(&ext);
    let cache_control = if ext == "html" {
        "no-store"
    } else {
        "public, max-age=300"
    };

    let body_bytes = if head_only {
        Bytes::new()
    } else {
        Bytes::from(bytes.clone())
    };
    let mut resp = Response::new(GatewayBody::Full(Full::new(body_bytes)));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    apply_security_headers(headers);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
    if let Ok(cl) = HeaderValue::from_str(&bytes.len().to_string()) {
        headers.insert(CONTENT_LENGTH, cl);
    }
    resp
}

fn mime_for_extension(ext: &str) -> &'static str {
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

fn has_traversal_segment(path: &str) -> bool {
    path.contains('\\') || path.split('/').any(|seg| seg == "..")
}

fn percent_decode_utf8(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return None;
            }
            let hi = char::from(bytes[idx + 1]).to_digit(16)?;
            let lo = char::from(bytes[idx + 2]).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    trimmed == "127.0.0.1"
        || trimmed == "::1"
        || trimmed == "[::1]"
        || trimmed.eq_ignore_ascii_case("localhost")
}

fn is_loopback_host_header(host_header: &str) -> bool {
    if let Some(rest) = host_header.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok());
    }
    let (host, port_opt) = match host_header.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_header, None),
    };
    if host != "127.0.0.1" && !host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    port_opt.is_none_or(|p| !p.is_empty() && p.parse::<u16>().is_ok())
}

fn validate_public_origin(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw).map_err(|_| format!("Invalid --web-origin URL: {raw}"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!(
            "--web-origin must use https: or http:, got {scheme}:"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Refusing credentials in --web-origin URL".to_owned());
    }
    let Some(host_str) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err(format!("Invalid --web-origin URL: {raw}"));
    };
    if scheme == "http" && !is_loopback_host(host_str) {
        return Err(format!(
            "Refusing cleartext http:// --web-origin on non-loopback host {host_str}"
        ));
    }
    Ok(parsed.origin().ascii_serialization())
}

fn normalize_dist_dir(dir: Option<&Path>) -> Result<Option<PathBuf>, String> {
    let Some(raw) = dir else {
        return Ok(None);
    };
    if raw.as_os_str().is_empty() {
        return Ok(None);
    }
    let canonical = std::fs::canonicalize(raw)
        .map_err(|_| format!("--web-dist directory does not exist: {}", raw.display()))?;
    let meta = std::fs::metadata(&canonical)
        .map_err(|_| format!("--web-dist directory does not exist: {}", raw.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "--web-dist path is not a directory: {}",
            canonical.display()
        ));
    }
    Ok(Some(canonical))
}

fn load_or_init_pair_token(
    config_dir: &Path,
    pair_token_path: &Path,
    explicit: Option<&str>,
) -> Result<Zeroizing<String>, String> {
    if let Some(raw_explicit) = explicit {
        let trimmed = raw_explicit.trim();
        if trimmed.len() >= MIN_PAIR_TOKEN_LEN {
            return Ok(Zeroizing::new(trimmed.to_owned()));
        }
        return Err("Web pairing token must be at least 16 characters".to_owned());
    }

    std::fs::create_dir_all(config_dir)
        .map_err(|e| format!("Failed to create config_dir {}: {e}", config_dir.display()))?;
    let _ = std::fs::set_permissions(config_dir, std::fs::Permissions::from_mode(0o700));

    match std::fs::symlink_metadata(pair_token_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Refusing symlink or non-regular web.pair-token".to_owned());
            }
            let existing = Zeroizing::new(
                std::fs::read_to_string(pair_token_path)
                    .map_err(|e| format!("Failed to read web.pair-token: {e}"))?,
            );
            let trimmed = existing.trim();
            if trimmed.len() >= MIN_PAIR_TOKEN_LEN {
                std::fs::set_permissions(pair_token_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("Failed to chmod web.pair-token: {e}"))?;
                return Ok(Zeroizing::new(trimmed.to_owned()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("Failed to stat web.pair-token: {err}")),
    }

    let generated = Zeroizing::new(random_base64url(24));
    let tmp_path = config_dir.join(format!(
        "web.pair-token.tmp.{}.{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    if tmp_path.exists() {
        let _ = std::fs::remove_file(&tmp_path);
    }

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create web.pair-token.tmp: {e}"))?;
    let line = Zeroizing::new(format!("{}\n", generated.as_str()));
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            format!("Failed to write web.pair-token.tmp: {e}")
        })?;
    drop(file);
    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Failed to chmod web.pair-token.tmp: {e}"))?;
    std::fs::rename(&tmp_path, pair_token_path)
        .map_err(|e| format!("Failed to rename web.pair-token: {e}"))?;
    std::fs::set_permissions(pair_token_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Failed to chmod web.pair-token: {e}"))?;
    Ok(generated)
}

fn sha256_digest(value: &str) -> [u8; 32] {
    let digest = sha256_raw(&SHA256, value.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn constant_time_equals(a: &str, b: &str) -> bool {
    let da = sha256_digest(a);
    let db = sha256_digest(b);
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn parse_cookie_value(cookie_header: &str, target_name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key == target_name {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn fill_csprng_bytes(dest: &mut [u8]) {
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && f.read_exact(dest).is_ok()
    {
        return;
    }
    // Fallback to OS CSPRNG backing `Uuid::new_v4` if `/dev/urandom` was unreachable.
    for chunk in dest.chunks_mut(16) {
        let uuid_bytes = *Uuid::new_v4().as_bytes();
        let mixed = sha256_raw(&SHA256, &uuid_bytes);
        let len = chunk.len();
        chunk.copy_from_slice(&mixed.as_ref()[..len]);
    }
}

fn random_base64url(byte_len: usize) -> String {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    fill_csprng_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&*buf)
}
