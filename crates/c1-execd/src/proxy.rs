use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use c1_proto::core::{EgressIpClass, classify_egress_ip, is_forbidden_metadata_hostname};
use c1_proto::exec::{
    CapabilityDenied, CapabilityKind, ProxySecretBinding, SandboxCapabilities, SandboxTier,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
    date_time_ymd,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::jobs::RegistryCmd;
use crate::sandbox::SandboxError;

const MAX_PROXY_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_CACHED_LEAF_CERTS: usize = 512;
const MIN_PLACEHOLDER_TOKEN_LEN: usize = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const SYSTEM_CA_BUNDLE_CANDIDATES: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

const FORBIDDEN_SECRET_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
];

/// Optional deterministic network overrides used by integration tests to map synthetic test domains
/// to local loopback TLS test servers and trust test-only upstream Root CAs without touching host DNS/trust stores.
#[derive(Debug, Clone, Default)]
pub struct ProxyNetworkOverrides {
    pub host_overrides: BTreeMap<String, SocketAddr>,
    pub extra_upstream_roots_der: Vec<Vec<u8>>,
}

impl ProxyNetworkOverrides {
    pub fn with_host(mut self, host: impl Into<String>, addr: SocketAddr) -> Self {
        if let Some(norm) = normalize_host(&host.into()) {
            self.host_overrides.insert(norm, addr);
        }
        self
    }

    pub fn with_upstream_root_der(mut self, cert_der: Vec<u8>) -> Self {
        self.extra_upstream_roots_der.push(cert_der);
        self
    }
}

/// Lock-free sink for recording structured `CapabilityDenied` violations back to `RegistryActor`
/// (or a test channel) strictly before returning `403 Forbidden` to the sandboxed client.
#[derive(Clone, Default)]
pub enum ViolationReporter {
    #[default]
    None,
    Registry {
        job_id: String,
        tx: mpsc::Sender<RegistryCmd>,
    },
    Channel(mpsc::Sender<CapabilityDenied>),
}

impl ViolationReporter {
    async fn record(&self, denied: CapabilityDenied) {
        match self {
            Self::None => {}
            Self::Registry { job_id, tx } => {
                let _ = tx
                    .send(RegistryCmd::InternalCapabilityViolation {
                        job_id: job_id.clone(),
                        denied,
                    })
                    .await;
            }
            Self::Channel(tx) => {
                let _ = tx.send(denied).await;
            }
        }
    }
}

/// Determines whether outer `c1-execd` must start an `EgressProxyHandle` for a job or MCP session.
///
/// Policy:
/// - `Unsandboxed` never starts the proxy.
/// - Whenever `bound_secrets` is non-empty, ALWAYS start the proxy (even if `allowed_network_hosts`
///   contains `"*"`), so credentials are injected on matching hosts and blocked from exfiltration
///   to non-matching hosts or cleartext HTTP.
/// - When `bound_secrets` is empty and `allowed_network_hosts` contains `"*"`, uses direct full
///   network without proxy.
/// - Otherwise starts the proxy whenever `enforce_egress_proxy` is true (deny-by-default allowlist
///   capturing structured `CapabilityDenied` violations even when `allowed_network_hosts` is empty)
///   OR `allowed_network_hosts` is non-empty.
pub fn should_start_egress_proxy(
    sandbox: SandboxTier,
    capabilities: Option<&SandboxCapabilities>,
) -> bool {
    should_start_egress_proxy_for_backend(
        crate::sandbox::SandboxBackend::Seatbelt,
        sandbox,
        capabilities,
    )
}

/// Backend-aware proxy activation decision:
/// - `Unsandboxed` never starts the proxy.
/// - Whenever `bound_secrets` is non-empty, ALWAYS start the proxy (even if `allowed_network_hosts`
///   contains `"*"`), so credentials are injected on matching hosts and blocked from exfiltration
///   to non-matching hosts or cleartext HTTP.
/// - When `bound_secrets` is empty and `allowed_network_hosts` contains `"*"`, uses direct full
///   network without proxy.
/// - On Linux `bwrap`, starting the loopback proxy lifts `--unshare-net` (since bubblewrap has no
///   per-port loopback firewall). Never lift `--unshare-net` for offline tiers (`read_only` /
///   `workspace_write`) when both `allowed_network_hosts` and `bound_secrets` are empty.
pub fn should_start_egress_proxy_for_backend(
    backend: crate::sandbox::SandboxBackend,
    sandbox: SandboxTier,
    capabilities: Option<&SandboxCapabilities>,
) -> bool {
    if sandbox == SandboxTier::Unsandboxed {
        return false;
    }
    let Some(caps) = capabilities else {
        return false;
    };
    if !caps.bound_secrets.is_empty() {
        return true;
    }
    if caps.allowed_network_hosts.iter().any(|h| h.trim() == "*") {
        return false;
    }
    if !caps.allowed_network_hosts.is_empty() {
        return true;
    }
    if backend == crate::sandbox::SandboxBackend::Bwrap
        && sandbox != SandboxTier::WorkspaceWriteNet
    {
        return false;
    }
    caps.enforce_egress_proxy
}

/// Validates `bound_secrets` syntax and framing safety before starting a job/session.
pub fn validate_bound_secrets(bindings: &[ProxySecretBinding]) -> Result<(), SandboxError> {
    for binding in bindings {
        let hdr_trimmed = binding.header_name.trim();
        if hdr_trimmed.is_empty() {
            return Err(SandboxError::plain(
                "invalid_request",
                "bound_secrets header_name must not be empty",
            ));
        }
        if hdr_trimmed == "*" {
            if binding.placeholder_token.is_empty() {
                return Err(SandboxError::plain(
                    "invalid_request",
                    "bound_secrets header_name '*' requires a non-empty placeholder_token",
                ));
            }
        } else {
            let hdr_name = HeaderName::from_bytes(hdr_trimmed.as_bytes()).map_err(|_| {
                SandboxError::plain(
                    "invalid_request",
                    format!("invalid bound_secrets header_name '{hdr_trimmed}'"),
                )
            })?;
            if FORBIDDEN_SECRET_HEADERS
                .iter()
                .any(|blocked| hdr_name.as_str().eq_ignore_ascii_case(blocked))
            {
                return Err(SandboxError::plain(
                    "invalid_request",
                    format!(
                        "refusing framing/hop-by-hop header '{hdr_trimmed}' in bound_secrets"
                    ),
                ));
            }
        }

        if !binding.placeholder_token.is_empty() {
            if binding.placeholder_token.len() < MIN_PLACEHOLDER_TOKEN_LEN {
                return Err(SandboxError::plain(
                    "invalid_request",
                    format!(
                        "bound_secrets placeholder_token must be at least {MIN_PLACEHOLDER_TOKEN_LEN} bytes"
                    ),
                ));
            }
            if binding
                .placeholder_token
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err(SandboxError::plain(
                    "invalid_request",
                    "bound_secrets placeholder_token contains control bytes",
                ));
            }
        }

        if binding
            .secret_material
            .expose()
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(SandboxError::plain(
                "invalid_request",
                "bound_secrets secret_material contains disallowed control bytes",
            ));
        }
    }
    Ok(())
}

pub struct EgressProxyStartParams<'a> {
    pub capabilities: &'a SandboxCapabilities,
    pub job_tmp_dir: Option<&'a Path>,
    pub overrides: Option<Arc<ProxyNetworkOverrides>>,
    pub violations: ViolationReporter,
}

/// Handle to a running per-job / per-MCP-session loopback proxy (`127.0.0.1:<port>`).
/// Dropping or calling `.shutdown().await` immediately closes the listener and drops/zeroizes
/// all in-memory `SecretValue` and ephemeral CA signing keys.
pub struct EgressProxyHandle {
    listen_addr: SocketAddr,
    proxy_ca_path: Option<PathBuf>,
    ca_bundle_path: Option<PathBuf>,
    shutdown_tx: Option<watch::Sender<bool>>,
    accept_task: Option<JoinHandle<()>>,
    ca_actor_task: Option<JoinHandle<()>>,
}

impl EgressProxyHandle {
    pub fn port(&self) -> u16 {
        self.listen_addr.port()
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn proxy_ca_path(&self) -> Option<&Path> {
        self.proxy_ca_path.as_deref()
    }

    pub fn ca_bundle_path(&self) -> Option<&Path> {
        self.ca_bundle_path.as_deref()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.accept_task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(250), task).await;
        }
        if let Some(ca_task) = self.ca_actor_task.take() {
            ca_task.abort();
            let _ = ca_task.await;
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        if let Some(ca_task) = self.ca_actor_task.take() {
            ca_task.abort();
        }
    }
}

struct CertSignReq {
    host: String,
    reply: oneshot::Sender<Result<Arc<rustls::ServerConfig>, String>>,
}

struct SharedProxyState {
    allowed_network_hosts: Vec<String>,
    bound_secrets: Vec<ProxySecretBinding>,
    overrides: Option<Arc<ProxyNetworkOverrides>>,
    violations: ViolationReporter,
    mitm_ca_tx: Option<mpsc::Sender<CertSignReq>>,
    upstream_tls: Option<Arc<rustls::ClientConfig>>,
}

pub fn start_egress_proxy(
    params: EgressProxyStartParams<'_>,
) -> Result<EgressProxyHandle, SandboxError> {
    validate_bound_secrets(&params.capabilities.bound_secrets)?;

    let rt_handle = tokio::runtime::Handle::try_current().map_err(|_| {
        SandboxError::plain(
            "start_failed",
            "egress proxy requires an active Tokio runtime",
        )
    })?;

    let std_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|err| {
        SandboxError::plain("start_failed", format!("failed to bind egress proxy: {err}"))
    })?;
    std_listener.set_nonblocking(true).map_err(|err| {
        SandboxError::plain(
            "start_failed",
            format!("failed to set egress proxy nonblocking: {err}"),
        )
    })?;
    let listen_addr = std_listener.local_addr().map_err(|err| {
        SandboxError::plain(
            "start_failed",
            format!("failed to query egress proxy local_addr: {err}"),
        )
    })?;
    let _guard = rt_handle.enter();
    let listener = TcpListener::from_std(std_listener).map_err(|err| {
        SandboxError::plain(
            "start_failed",
            format!("failed to register egress proxy listener: {err}"),
        )
    })?;

    let has_secrets = !params.capabilities.bound_secrets.is_empty();
    let mut proxy_ca_path = None;
    let mut ca_bundle_path = None;
    let mut ca_actor_task = None;
    let mut mitm_ca_tx = None;
    let mut upstream_tls = None;

    if has_secrets {
        let tmp_dir = params.job_tmp_dir.ok_or_else(|| {
            SandboxError::plain(
                "start_failed",
                "bound_secrets proxy requires an isolated job_tmp_dir for ephemeral CA bundle",
            )
        })?;
        let (ca_cert, ca_key) = generate_ephemeral_ca()
            .map_err(|msg| SandboxError::plain("start_failed", msg))?;
        let ca_pem = ca_cert.pem();

        let (p_ca, p_bundle) = write_ephemeral_ca_files(tmp_dir, &ca_pem)
            .map_err(|msg| SandboxError::plain("start_failed", msg))?;
        proxy_ca_path = Some(p_ca);
        ca_bundle_path = Some(p_bundle);

        let extra_roots = params
            .overrides
            .as_ref()
            .map_or(&[][..], |o| o.extra_upstream_roots_der.as_slice());
        let client_cfg = build_upstream_tls_config(extra_roots)
            .map_err(|msg| SandboxError::plain("start_failed", msg))?;
        upstream_tls = Some(client_cfg);

        let (tx, rx) = mpsc::channel(64);
        mitm_ca_tx = Some(tx);
        ca_actor_task = Some(rt_handle.spawn(run_ephemeral_ca_actor(ca_cert, ca_key, rx)));
    }

    let normalized_allowed_hosts: Vec<String> = params
        .capabilities
        .allowed_network_hosts
        .iter()
        .filter_map(|p| normalize_pattern(p))
        .collect();

    let state = Arc::new(SharedProxyState {
        allowed_network_hosts: normalized_allowed_hosts,
        bound_secrets: params.capabilities.bound_secrets.clone(),
        overrides: params.overrides,
        violations: params.violations,
        mitm_ca_tx,
        upstream_tls,
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept_task = rt_handle.spawn(run_accept_loop(listener, state, shutdown_rx));

    Ok(EgressProxyHandle {
        listen_addr,
        proxy_ca_path,
        ca_bundle_path,
        shutdown_tx: Some(shutdown_tx),
        accept_task: Some(accept_task),
        ca_actor_task,
    })
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            break;
        }
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    state: Arc<SharedProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let conn_state = Arc::clone(&state);
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let svc_state = Arc::clone(&conn_state);
                    let svc_shutdown = conn_shutdown.clone();
                    let service = service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&svc_state);
                        let sd = svc_shutdown.clone();
                        async move {
                            Ok::<_, Infallible>(handle_outer_request(req, st, sd).await)
                        }
                    });
                    let conn_fut = hyper::server::conn::http1::Builder::new()
                        .preserve_header_case(true)
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades();
                    tokio::select! {
                        _ = conn_fut => {}
                        () = wait_for_shutdown(&mut conn_shutdown) => {}
                    }
                });
            }
        }
    }
}

fn text_response(status: StatusCode, body: impl Into<String>) -> Response<Full<Bytes>> {
    let msg = body.into();
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("connection", "close")
        .body(Full::new(Bytes::from(msg)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

async fn handle_outer_request(
    req: Request<Incoming>,
    state: Arc<SharedProxyState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    if req.method() == Method::CONNECT {
        return handle_connect_request(req, state, shutdown_rx).await;
    }
    handle_plain_http_request(req, state).await
}

async fn handle_connect_request(
    req: Request<Incoming>,
    state: Arc<SharedProxyState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    let Some((host, port)) = extract_connect_target(req.uri()) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid CONNECT authority\n");
    };

    // Check outer CONNECT headers (e.g. `curl --proxy-header`) for secret placeholder exfiltration first.
    if let Some(denied) =
        detect_placeholder_violation(&state.bound_secrets, &host, b"", req.headers(), b"", false)
    {
        let reason = denied.reason.clone();
        state.violations.record(denied).await;
        return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
    }

    // Always block cloud metadata hostnames and special/non-routable IP literals BEFORE allowlist
    // checks so they never produce a grantable `suggested_grant`.
    if let Some(ssrf_reason) = check_unconditionally_blocked_target(&host) {
        state
            .violations
            .record(CapabilityDenied {
                kind: CapabilityKind::NetworkHost,
                target: host,
                reason: ssrf_reason.clone(),
                suggested_grant: None,
            })
            .await;
        return text_response(StatusCode::FORBIDDEN, format!("{ssrf_reason}\n"));
    }

    if !host_matches_network_allowlist(&host, &state.allowed_network_hosts) {
        let reason = format!(
            "outbound HTTPS to '{host}' blocked: host is not in allowed_network_hosts"
        );
        state
            .violations
            .record(CapabilityDenied {
                kind: CapabilityKind::NetworkHost,
                target: host.clone(),
                reason: reason.clone(),
                suggested_grant: Some(host),
            })
            .await;
        return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
    }

    let resolved_addrs = match resolve_verified_upstream_addrs(
        &host,
        port,
        &state.allowed_network_hosts,
        state.overrides.as_deref(),
    )
    .await
    {
        Ok(addrs) => addrs,
        Err(UpstreamResolveError::SsrfBlocked(reason)) => {
            state
                .violations
                .record(CapabilityDenied {
                    kind: CapabilityKind::NetworkHost,
                    target: host,
                    reason: reason.clone(),
                    suggested_grant: None,
                })
                .await;
            return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
        }
        Err(UpstreamResolveError::DnsFailed(reason)) => {
            return text_response(StatusCode::BAD_GATEWAY, format!("{reason}\n"));
        }
    };

    // Mode 1: Domain-allowlisted opaque TLS tunnel (`bound_secrets` empty — zero MITM).
    if state.bound_secrets.is_empty() {
        let mut upstream_tcp = match connect_any(&resolved_addrs).await {
            Ok(stream) => stream,
            Err(err) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream connect to {host}:{port} failed: {err}\n"),
                );
            }
        };
        let on_upgrade = hyper::upgrade::on(req);
        let mut tunnel_shutdown = shutdown_rx;
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut client_io = TokioIo::new(upgraded);
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_tcp) => {}
                    () = wait_for_shutdown(&mut tunnel_shutdown) => {}
                }
            }
        });
        return Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    // Mode 2: Ephemeral-CA TLS termination for host-bound credential injection & exfiltration blocking.
    let Some(ref ca_tx) = state.mitm_ca_tx else {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ephemeral CA signer unavailable\n",
        );
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    if ca_tx
        .send(CertSignReq {
            host: host.clone(),
            reply: reply_tx,
        })
        .await
        .is_err()
    {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ephemeral CA signer stopped\n",
        );
    }
    let server_cfg = match reply_rx.await {
        Ok(Ok(cfg)) => cfg,
        Ok(Err(err)) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("leaf certificate signing failed for {host}: {err}\n"),
            );
        }
        Err(_) => {
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ephemeral CA signer dropped reply\n",
            );
        }
    };

    let on_upgrade = hyper::upgrade::on(req);
    let mut mitm_shutdown = shutdown_rx;
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let client_io = TokioIo::new(upgraded);
        let acceptor = TlsAcceptor::from(server_cfg);
        let Ok(Ok(tls_stream)) =
            tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(client_io)).await
        else {
            return;
        };
        serve_mitm_tls_tunnel(tls_stream, host, port, resolved_addrs, state, &mut mitm_shutdown)
            .await;
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

async fn serve_mitm_tls_tunnel<IO>(
    tls_stream: IO,
    connect_host: String,
    connect_port: u16,
    resolved_addrs: Vec<SocketAddr>,
    state: Arc<SharedProxyState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let addrs = Arc::new(resolved_addrs);
    let host_arc: Arc<str> = Arc::from(connect_host.as_str());
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        let h = Arc::clone(&host_arc);
        let a = Arc::clone(&addrs);
        async move {
            Ok::<_, Infallible>(handle_mitm_inner_request(req, &h, connect_port, &a, &st).await)
        }
    });
    let serve_fut = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(tls_stream), svc);
    tokio::select! {
        _ = serve_fut => {}
        () = wait_for_shutdown(shutdown_rx) => {}
    }
}

async fn handle_mitm_inner_request(
    req: Request<Incoming>,
    connect_host: &str,
    connect_port: u16,
    resolved_addrs: &[SocketAddr],
    state: &SharedProxyState,
) -> Response<Full<Bytes>> {
    // Prevent Host-header / absolute-URI domain fronting across a CONNECT tunnel.
    if let Some(uri_host) = req.uri().host() {
        let Some(norm_uri_host) = normalize_host(uri_host) else {
            return text_response(StatusCode::BAD_REQUEST, "invalid inner request URI host\n");
        };
        if norm_uri_host != connect_host {
            return text_response(
                StatusCode::BAD_REQUEST,
                "inner request URI host does not match CONNECT tunnel host\n",
            );
        }
    }
    let mut host_hdr_count = 0usize;
    for raw_host_hdr in req.headers().get_all(http::header::HOST) {
        host_hdr_count += 1;
        if host_hdr_count > 1 {
            return text_response(
                StatusCode::BAD_REQUEST,
                "multiple Host headers are not permitted\n",
            );
        }
        let Ok(host_str) = raw_host_hdr.to_str() else {
            return text_response(StatusCode::BAD_REQUEST, "invalid Host header encoding\n");
        };
        let Some((norm_hdr_host, _)) = parse_authority_host_port(host_str, connect_port) else {
            return text_response(StatusCode::BAD_REQUEST, "malformed Host header\n");
        };
        if norm_hdr_host != connect_host {
            return text_response(
                StatusCode::BAD_REQUEST,
                "inner Host header does not match CONNECT tunnel host\n",
            );
        }
    }

    let (parts, incoming_body) = req.into_parts();
    let collected = match Limited::new(incoming_body, MAX_PROXY_REQUEST_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c,
        Err(_) => {
            return text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds 16 MiB proxy limit\n",
            );
        }
    };
    let body_bytes = collected.to_bytes();
    let uri_rendered = parts.uri.to_string();

    if let Some(denied) = detect_placeholder_violation(
        &state.bound_secrets,
        connect_host,
        uri_rendered.as_bytes(),
        &parts.headers,
        &body_bytes,
        false,
    ) {
        let reason = denied.reason.clone();
        state.violations.record(denied).await;
        return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
    }

    let mut out_headers = sanitize_outbound_headers(&parts.headers);
    if !out_headers.contains_key(http::header::HOST)
        && let Ok(hv) = HeaderValue::from_str(&format_host_header(connect_host, connect_port, 443))
    {
        out_headers.insert(http::header::HOST, hv);
    }

    if let Err(msg) =
        inject_authorized_secrets(&mut out_headers, connect_host, &state.bound_secrets)
    {
        return text_response(StatusCode::BAD_REQUEST, format!("{msg}\n"));
    }

    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let Ok(out_uri) = Uri::try_from(path_and_query) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid request path\n");
    };

    let Some(ref client_tls_cfg) = state.upstream_tls else {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "missing upstream TLS config\n",
        );
    };

    forward_https_upstream(
        parts.method,
        out_uri,
        out_headers,
        body_bytes,
        connect_host,
        resolved_addrs,
        client_tls_cfg,
    )
    .await
}

async fn handle_plain_http_request(
    req: Request<Incoming>,
    state: Arc<SharedProxyState>,
) -> Response<Full<Bytes>> {
    if let Some(scheme) = req.uri().scheme_str()
        && !scheme.eq_ignore_ascii_case("http")
    {
        return text_response(
            StatusCode::BAD_REQUEST,
            "unsupported proxy request scheme\n",
        );
    }

    let Some((host, port)) = extract_plain_http_target(req.uri(), req.headers()) else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "missing target host on HTTP proxy request\n",
        );
    };

    let mut host_hdr_count = 0usize;
    for raw_host_hdr in req.headers().get_all(http::header::HOST) {
        host_hdr_count += 1;
        if host_hdr_count > 1 {
            return text_response(
                StatusCode::BAD_REQUEST,
                "multiple Host headers are not permitted\n",
            );
        }
        let Ok(host_str) = raw_host_hdr.to_str() else {
            return text_response(StatusCode::BAD_REQUEST, "invalid Host header encoding\n");
        };
        let Some((norm_hdr_host, _)) = parse_authority_host_port(host_str, port) else {
            return text_response(StatusCode::BAD_REQUEST, "malformed Host header\n");
        };
        if norm_hdr_host != host {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Host header does not match HTTP proxy target host\n",
            );
        }
    }

    let (parts, incoming_body) = req.into_parts();
    let collected = match Limited::new(incoming_body, MAX_PROXY_REQUEST_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c,
        Err(_) => {
            return text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds 16 MiB proxy limit\n",
            );
        }
    };
    let body_bytes = collected.to_bytes();
    let uri_rendered = parts.uri.to_string();

    // Cleartext `http://` guard: NEVER transmit any placeholder token or inject any bound secret over plain HTTP!
    if let Some(denied) = detect_placeholder_violation(
        &state.bound_secrets,
        &host,
        uri_rendered.as_bytes(),
        &parts.headers,
        &body_bytes,
        true,
    ) {
        let reason = denied.reason.clone();
        state.violations.record(denied).await;
        return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
    }
    for binding in &state.bound_secrets {
        if binding.placeholder_token.is_empty()
            && host_matches_secret_allowlist(&host, &binding.allowed_hosts)
        {
            let reason = format!(
                "refusing cleartext http:// request to secret-bound host '{host}'; HTTPS is required"
            );
            state
                .violations
                .record(CapabilityDenied {
                    kind: CapabilityKind::SecretHostMismatch,
                    target: host,
                    reason: reason.clone(),
                    suggested_grant: None,
                })
                .await;
            return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
        }
    }

    if let Some(ssrf_reason) = check_unconditionally_blocked_target(&host) {
        state
            .violations
            .record(CapabilityDenied {
                kind: CapabilityKind::NetworkHost,
                target: host,
                reason: ssrf_reason.clone(),
                suggested_grant: None,
            })
            .await;
        return text_response(StatusCode::FORBIDDEN, format!("{ssrf_reason}\n"));
    }

    if !host_matches_network_allowlist(&host, &state.allowed_network_hosts) {
        let reason = format!(
            "outbound HTTP to '{host}' blocked: host is not in allowed_network_hosts"
        );
        state
            .violations
            .record(CapabilityDenied {
                kind: CapabilityKind::NetworkHost,
                target: host.clone(),
                reason: reason.clone(),
                suggested_grant: Some(host),
            })
            .await;
        return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
    }

    let resolved_addrs = match resolve_verified_upstream_addrs(
        &host,
        port,
        &state.allowed_network_hosts,
        state.overrides.as_deref(),
    )
    .await
    {
        Ok(addrs) => addrs,
        Err(UpstreamResolveError::SsrfBlocked(reason)) => {
            state
                .violations
                .record(CapabilityDenied {
                    kind: CapabilityKind::NetworkHost,
                    target: host,
                    reason: reason.clone(),
                    suggested_grant: None,
                })
                .await;
            return text_response(StatusCode::FORBIDDEN, format!("{reason}\n"));
        }
        Err(UpstreamResolveError::DnsFailed(reason)) => {
            return text_response(StatusCode::BAD_GATEWAY, format!("{reason}\n"));
        }
    };

    let mut out_headers = sanitize_outbound_headers(&parts.headers);
    if let Ok(hv) = HeaderValue::from_str(&format_host_header(&host, port, 80)) {
        out_headers.insert(http::header::HOST, hv);
    }
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let Ok(out_uri) = Uri::try_from(path_and_query) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid request path\n");
    };

    forward_plain_http_upstream(parts.method, out_uri, out_headers, body_bytes, &resolved_addrs)
        .await
}

fn sanitize_outbound_headers(src: &HeaderMap) -> HeaderMap {
    let mut dst = HeaderMap::with_capacity(src.len());
    for (name, value) in src {
        let n = name.as_str();
        if n.eq_ignore_ascii_case("proxy-authorization")
            || n.eq_ignore_ascii_case("proxy-connection")
            || n.eq_ignore_ascii_case("proxy-authenticate")
            || n.eq_ignore_ascii_case("connection")
            || n.eq_ignore_ascii_case("keep-alive")
            || n.eq_ignore_ascii_case("te")
            || n.eq_ignore_ascii_case("trailer")
            || n.eq_ignore_ascii_case("transfer-encoding")
            || n.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        dst.append(name.clone(), value.clone());
    }
    dst
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn headers_contain_token(headers: &HeaderMap, token: &[u8]) -> bool {
    for (name, val) in headers {
        if contains_subslice(name.as_str().as_bytes(), token)
            || contains_subslice(val.as_bytes(), token)
        {
            return true;
        }
    }
    false
}

/// Scans URI, header names/values, and body bytes for any `placeholder_token`.
/// - When `is_cleartext_http == true`, ANY presence of a `placeholder_token` is blocked (`SecretHostMismatch`),
///   even if `host` is in `binding.allowed_hosts`.
/// - When `is_cleartext_http == false` (TLS tunnel), presence of `placeholder_token` is blocked whenever
///   `host` does NOT match `binding.allowed_hosts`.
fn detect_placeholder_violation(
    bindings: &[ProxySecretBinding],
    host: &str,
    uri_bytes: &[u8],
    headers: &HeaderMap,
    body_bytes: &[u8],
    is_cleartext_http: bool,
) -> Option<CapabilityDenied> {
    for binding in bindings {
        let tok = binding.placeholder_token.as_bytes();
        if tok.len() < MIN_PLACEHOLDER_TOKEN_LEN {
            continue;
        }
        let found = contains_subslice(uri_bytes, tok)
            || headers_contain_token(headers, tok)
            || contains_subslice(body_bytes, tok);
        if !found {
            continue;
        }
        if is_cleartext_http {
            return Some(CapabilityDenied {
                kind: CapabilityKind::SecretHostMismatch,
                target: host.to_owned(),
                reason: format!(
                    "blocked cleartext http:// transmission of secret placeholder '{}' to '{host}'",
                    binding.placeholder_token
                ),
                suggested_grant: None,
            });
        }
        if !host_matches_secret_allowlist(host, &binding.allowed_hosts) {
            return Some(CapabilityDenied {
                kind: CapabilityKind::SecretHostMismatch,
                target: host.to_owned(),
                reason: format!(
                    "blocked exfiltration of secret placeholder '{}' to unauthorized host '{host}'",
                    binding.placeholder_token
                ),
                suggested_grant: None,
            });
        }
    }
    None
}

fn replace_bytes_zeroizing(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        haystack.len().saturating_add(replacement.len()),
    ));
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn inject_authorized_secrets(
    headers: &mut HeaderMap,
    host: &str,
    bindings: &[ProxySecretBinding],
) -> Result<(), String> {
    for binding in bindings {
        if !host_matches_secret_allowlist(host, &binding.allowed_hosts) {
            continue;
        }
        let hdr_trimmed = binding.header_name.trim();
        if hdr_trimmed == "*" {
            let needle = binding.placeholder_token.as_bytes();
            if needle.len() < MIN_PLACEHOLDER_TOKEN_LEN {
                continue;
            }
            let matching_names: Vec<HeaderName> = headers
                .keys()
                .filter(|name| {
                    !FORBIDDEN_SECRET_HEADERS
                        .iter()
                        .any(|blocked| name.as_str().eq_ignore_ascii_case(blocked))
                        && headers
                            .get_all(*name)
                            .iter()
                            .any(|v| contains_subslice(v.as_bytes(), needle))
                })
                .cloned()
                .collect();
            for hdr_name in matching_names {
                let existing: Vec<HeaderValue> =
                    headers.get_all(&hdr_name).iter().cloned().collect();
                let mut updated_vals = Vec::with_capacity(existing.len());
                for val in existing {
                    if contains_subslice(val.as_bytes(), needle) {
                        let replaced = replace_bytes_zeroizing(
                            val.as_bytes(),
                            needle,
                            binding.secret_material.expose().as_bytes(),
                        );
                        let mut hv = HeaderValue::from_bytes(&replaced).map_err(|_| {
                            "injected secret produced invalid HTTP header value".to_owned()
                        })?;
                        hv.set_sensitive(true);
                        updated_vals.push(hv);
                    } else {
                        updated_vals.push(val);
                    }
                }
                headers.remove(&hdr_name);
                for hv in updated_vals {
                    headers.append(hdr_name.clone(), hv);
                }
            }
            continue;
        }

        let hdr_name = HeaderName::from_bytes(hdr_trimmed.as_bytes())
            .map_err(|_| format!("invalid secret header name '{}'", binding.header_name))?;

        if binding.placeholder_token.is_empty() {
            if !headers.contains_key(&hdr_name) {
                let mut hv = HeaderValue::from_str(binding.secret_material.expose())
                    .map_err(|_| "invalid secret header value".to_owned())?;
                hv.set_sensitive(true);
                headers.insert(hdr_name, hv);
            }
            continue;
        }

        let needle = binding.placeholder_token.as_bytes();
        let existing: Vec<HeaderValue> = headers.get_all(&hdr_name).iter().cloned().collect();
        if existing.is_empty() {
            continue;
        }
        let mut any_replaced = false;
        let mut updated_vals = Vec::with_capacity(existing.len());
        for val in existing {
            if contains_subslice(val.as_bytes(), needle) {
                any_replaced = true;
                let replaced = replace_bytes_zeroizing(
                    val.as_bytes(),
                    needle,
                    binding.secret_material.expose().as_bytes(),
                );
                let mut hv = HeaderValue::from_bytes(&replaced)
                    .map_err(|_| "injected secret produced invalid HTTP header value".to_owned())?;
                hv.set_sensitive(true);
                updated_vals.push(hv);
            } else {
                updated_vals.push(val);
            }
        }
        if any_replaced {
            headers.remove(&hdr_name);
            for hv in updated_vals {
                headers.append(hdr_name.clone(), hv);
            }
        }
    }
    Ok(())
}

async fn forward_https_upstream(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body_bytes: Bytes,
    connect_host: &str,
    resolved_addrs: &[SocketAddr],
    client_tls_cfg: &Arc<rustls::ClientConfig>,
) -> Response<Full<Bytes>> {
    let tcp = match connect_any(resolved_addrs).await {
        Ok(s) => s,
        Err(err) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("upstream TCP connect failed: {err}\n"),
            );
        }
    };
    let Ok(server_name) = ServerName::try_from(connect_host.to_owned()) else {
        return text_response(StatusCode::BAD_REQUEST, "invalid TLS SNI server name\n");
    };
    let connector = TlsConnector::from(Arc::clone(client_tls_cfg));
    let tls_stream =
        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp)).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream TLS handshake with '{connect_host}' failed: {err}\n"),
                );
            }
            Err(_) => {
                return text_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    format!("upstream TLS handshake with '{connect_host}' timed out\n"),
                );
            }
        };

    send_http1_request(TokioIo::new(tls_stream), method, uri, headers, body_bytes).await
}

async fn forward_plain_http_upstream(
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body_bytes: Bytes,
    resolved_addrs: &[SocketAddr],
) -> Response<Full<Bytes>> {
    let tcp = match connect_any(resolved_addrs).await {
        Ok(s) => s,
        Err(err) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("upstream TCP connect failed: {err}\n"),
            );
        }
    };
    send_http1_request(TokioIo::new(tcp), method, uri, headers, body_bytes).await
}

async fn send_http1_request<I>(
    io: I,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response<Full<Bytes>>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let Ok((mut sender, conn)) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake(io)
        .await
    else {
        return text_response(
            StatusCode::BAD_GATEWAY,
            "upstream HTTP/1.1 handshake failed\n",
        );
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut out_req = Request::builder().method(method).uri(uri);
    if let Some(hdrs) = out_req.headers_mut() {
        *hdrs = headers;
        hdrs.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    }
    let Ok(built_req) = out_req.body(Full::new(body_bytes)) else {
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to build upstream request\n",
        );
    };

    let upstream_resp = match sender.send_request(built_req).await {
        Ok(r) => r,
        Err(err) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                format!("upstream HTTP request failed: {err}\n"),
            );
        }
    };

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let collected = match Limited::new(resp_body, MAX_PROXY_RESPONSE_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c,
        Err(_) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                "upstream response exceeded 32 MiB proxy limit\n",
            );
        }
    };

    let mut out_resp = Response::from_parts(resp_parts, Full::new(collected.to_bytes()));
    out_resp.headers_mut().remove("transfer-encoding");
    out_resp
}

async fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream, String> {
    let mut last_err = String::from("no resolved upstream addresses");
    for &addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(err)) => {
                last_err = err.to_string();
            }
            Err(_) => {
                last_err = format!("connect to {addr} timed out");
            }
        }
    }
    Err(last_err)
}

// ─── Host Parsing, Allowlist Matching & SSRF Protection ─────────────────────

pub fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let unbracketed = if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
    } else {
        trimmed
    };
    let stripped = unbracketed.trim_end_matches('.');
    if stripped.is_empty() || stripped.len() > 253 {
        return None;
    }
    if stripped.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '/' | '\\' | '?' | '#' | '@' | '[' | ']' | '*' | '%')
    }) {
        return None;
    }
    let lowered = stripped.to_ascii_lowercase();
    if let Ok(ip) = lowered.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if lowered.contains(':') || lowered.starts_with('.') || lowered.contains("..") {
        return None;
    }
    if !lowered.split('.').all(|l| !l.is_empty() && l.len() <= 63) {
        return None;
    }
    Some(lowered)
}

fn normalize_pattern(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return Some("*".to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        let base = normalize_host(rest)?;
        if base.parse::<IpAddr>().is_ok() || !base.contains('.') {
            return None;
        }
        return Some(format!("*.{base}"));
    }
    normalize_host(trimmed)
}

fn parse_authority_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let (ip_part, rem) = after_open.split_once(']')?;
        let host = normalize_host(ip_part)?;
        if rem.is_empty() {
            return Some((host, default_port));
        }
        let port_str = rem.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host, port));
    }
    if let Some((left, right)) = trimmed.rsplit_once(':')
        && !left.contains(':')
    {
        let port: u16 = right.parse().ok()?;
        if port == 0 {
            return None;
        }
        let host = normalize_host(left)?;
        return Some((host, port));
    }
    let host = normalize_host(trimmed)?;
    Some((host, default_port))
}

fn extract_connect_target(uri: &Uri) -> Option<(String, u16)> {
    if let Some(auth) = uri.authority() {
        return parse_authority_host_port(auth.as_str(), 443);
    }
    parse_authority_host_port(&uri.to_string(), 443)
}

fn extract_plain_http_target(uri: &Uri, headers: &HeaderMap) -> Option<(String, u16)> {
    if let Some(auth) = uri.authority() {
        return parse_authority_host_port(auth.as_str(), 80);
    }
    let host_hdr = headers.get(http::header::HOST)?.to_str().ok()?;
    parse_authority_host_port(host_hdr, 80)
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

pub fn host_matches_network_allowlist(host: &str, normalized_patterns: &[String]) -> bool {
    let Some(norm_host) = normalize_host(host) else {
        return false;
    };
    for pat in normalized_patterns {
        if pat == "*" || pat == &norm_host {
            return true;
        }
        if let Some(suffix_dot) = pat.strip_prefix('*')
            && suffix_dot.starts_with('.')
            && suffix_dot.len() > 1
            && norm_host.len() > suffix_dot.len()
            && norm_host.ends_with(suffix_dot)
        {
            return true;
        }
    }
    false
}

/// Matches a normalized hostname against a `ProxySecretBinding`'s `allowed_hosts`.
/// Unlike `allowed_network_hosts`, secret bindings NEVER accept a bare `"*"` wildcard so
/// credentials can never be authorized for arbitrary hosts across the internet.
pub fn host_matches_secret_allowlist(host: &str, raw_patterns: &[String]) -> bool {
    let Some(norm_host) = normalize_host(host) else {
        return false;
    };
    for raw in raw_patterns {
        let Some(pat) = normalize_pattern(raw) else {
            continue;
        };
        if pat == "*" {
            continue;
        }
        if pat == norm_host {
            return true;
        }
        if let Some(suffix_dot) = pat.strip_prefix('*')
            && suffix_dot.starts_with('.')
            && suffix_dot.len() > 1
            && norm_host.len() > suffix_dot.len()
            && norm_host.ends_with(suffix_dot)
        {
            return true;
        }
    }
    false
}

enum UpstreamResolveError {
    SsrfBlocked(String),
    DnsFailed(String),
}

fn check_unconditionally_blocked_target(host: &str) -> Option<String> {
    if is_forbidden_metadata_hostname(host) {
        return Some(format!("blocked cloud metadata hostname '{host}'"));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && classify_egress_ip(ip) == EgressIpClass::AlwaysBlockedMetadataOrSpecial
    {
        return Some(format!("blocked metadata/non-routable IP '{ip}'"));
    }
    None
}

async fn resolve_verified_upstream_addrs(
    host: &str,
    port: u16,
    normalized_allowed_hosts: &[String],
    overrides: Option<&ProxyNetworkOverrides>,
) -> Result<Vec<SocketAddr>, UpstreamResolveError> {
    if let Some(reason) = check_unconditionally_blocked_target(host) {
        return Err(UpstreamResolveError::SsrfBlocked(reason));
    }

    if let Some(ov) = overrides
        && let Some(&mapped_addr) = ov.host_overrides.get(host)
    {
        return Ok(vec![mapped_addr]);
    }

    let explicit_local_grant = normalized_allowed_hosts.iter().any(|p| p == host)
        && (host == "localhost"
            || host
                .parse::<IpAddr>()
                .is_ok_and(|ip| classify_egress_ip(ip) == EgressIpClass::PrivateOrLoopback));

    if let Ok(ip) = host.parse::<IpAddr>() {
        return match classify_egress_ip(ip) {
            EgressIpClass::AlwaysBlockedMetadataOrSpecial => Err(UpstreamResolveError::SsrfBlocked(
                format!("blocked metadata/non-routable IP '{ip}'"),
            )),
            EgressIpClass::PrivateOrLoopback if !explicit_local_grant => {
                Err(UpstreamResolveError::SsrfBlocked(format!(
                    "blocked private/loopback IP '{ip}' without explicit IP grant"
                )))
            }
            EgressIpClass::PrivateOrLoopback | EgressIpClass::PublicGlobal => {
                Ok(vec![SocketAddr::new(ip, port)])
            }
        };
    }

    let resolved: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|err| {
            UpstreamResolveError::DnsFailed(format!("DNS resolution failed for '{host}': {err}"))
        })?
        .collect();
    if resolved.is_empty() {
        return Err(UpstreamResolveError::DnsFailed(format!(
            "DNS resolution returned zero addresses for '{host}'"
        )));
    }

    let mut verified = Vec::with_capacity(resolved.len());
    for addr in resolved {
        match classify_egress_ip(addr.ip()) {
            EgressIpClass::AlwaysBlockedMetadataOrSpecial => {
                return Err(UpstreamResolveError::SsrfBlocked(format!(
                    "blocked host '{host}' resolving to metadata/special IP {}",
                    addr.ip()
                )));
            }
            EgressIpClass::PrivateOrLoopback if !explicit_local_grant => {
                return Err(UpstreamResolveError::SsrfBlocked(format!(
                    "blocked host '{host}' resolving to private/loopback IP {}",
                    addr.ip()
                )));
            }
            EgressIpClass::PrivateOrLoopback | EgressIpClass::PublicGlobal => {
                verified.push(addr);
            }
        }
    }
    Ok(verified)
}

// ─── Ephemeral Per-Job CA & Lock-Free Leaf-Cert Actor ───────────────────────

/// Converts civil days since 1970-01-01 to `(year, month, day)` (Howard Hinnant's algorithm)
/// so X.509 validity windows match the host clock and stay well under Apple SecureTransport's
/// 398-day TLS leaf validity cap without adding external calendar dependencies.
fn unix_days_to_ymd(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let clamped_year = i32::try_from(year).unwrap_or(2026);
    (clamped_year, m as u8, d as u8)
}

fn current_unix_days() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(20_454, |d| i64::try_from(d.as_secs() / 86_400).unwrap_or(20_454))
}

fn generate_ephemeral_ca() -> Result<(Certificate, KeyPair), String> {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("failed to generate ephemeral CA ECDSA P-256 keypair: {e}"))?;
    let today = current_unix_days();
    let (nb_y, nb_m, nb_d) = unix_days_to_ymd(today - 2);
    let (na_y, na_m, na_d) = unix_days_to_ymd(today + 365);

    let mut params = CertificateParams::default();
    params.not_before = date_time_ymd(nb_y, nb_m, nb_d);
    params.not_after = date_time_ymd(na_y, na_m, na_d);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "C1 Executor Ephemeral Proxy");
    dn.push(DnType::CommonName, "C1 Per-Job Ephemeral Root CA");
    params.distinguished_name = dn;

    let ca_cert = params
        .self_signed(&ca_key)
        .map_err(|e| format!("failed to self-sign ephemeral CA certificate: {e}"))?;
    Ok((ca_cert, ca_key))
}

fn mint_leaf_server_config(
    host: &str,
    ca_cert: &Certificate,
    ca_key: &KeyPair,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("failed to generate leaf ECDSA keypair: {e}"))?;
    let today = current_unix_days();
    let (nb_y, nb_m, nb_d) = unix_days_to_ymd(today - 2);
    let (na_y, na_m, na_d) = unix_days_to_ymd(today + 30);

    let mut params = CertificateParams::default();
    params.not_before = date_time_ymd(nb_y, nb_m, nb_d);
    params.not_after = date_time_ymd(na_y, na_m, na_d);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;

    let san = match host.parse::<IpAddr>() {
        Ok(ip) => SanType::IpAddress(ip),
        Err(_) => {
            let ia5 = host
                .to_owned()
                .try_into()
                .map_err(|e| format!("invalid DNS SAN '{host}': {e}"))?;
            SanType::DnsName(ia5)
        }
    };
    params.subject_alt_names = vec![san];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, host);
    params.distinguished_name = dn;

    let leaf_cert = params
        .signed_by(&leaf_key, ca_cert, ca_key)
        .map_err(|e| format!("failed to sign leaf cert for '{host}': {e}"))?;

    let key_der_bytes = Zeroizing::new(leaf_key.serialize_der());
    let priv_key =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.as_slice())).clone_key();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls protocol version config failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            priv_key,
        )
        .map_err(|e| format!("tls server config build failed: {e}"))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

async fn run_ephemeral_ca_actor(
    ca_cert: Certificate,
    ca_key: KeyPair,
    mut rx: mpsc::Receiver<CertSignReq>,
) {
    let mut cache: HashMap<String, Arc<rustls::ServerConfig>> = HashMap::new();
    while let Some(req) = rx.recv().await {
        if let Some(existing) = cache.get(&req.host) {
            let _ = req.reply.send(Ok(Arc::clone(existing)));
            continue;
        }
        let minted = mint_leaf_server_config(&req.host, &ca_cert, &ca_key);
        if let Ok(ref cfg) = minted {
            if cache.len() >= MAX_CACHED_LEAF_CERTS {
                cache.clear();
            }
            cache.insert(req.host, Arc::clone(cfg));
        }
        let _ = req.reply.send(minted);
    }
}

fn write_ephemeral_ca_files(tmp_dir: &Path, ca_pem: &str) -> Result<(PathBuf, PathBuf), String> {
    let proxy_ca_path = tmp_dir.join("proxy-ca.pem");
    std::fs::write(&proxy_ca_path, ca_pem.as_bytes())
        .map_err(|e| format!("failed to write proxy-ca.pem: {e}"))?;
    std::fs::set_permissions(&proxy_ca_path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("failed to chmod proxy-ca.pem: {e}"))?;

    let mut bundle = String::new();
    for candidate in SYSTEM_CA_BUNDLE_CANDIDATES {
        if let Ok(sys_pem) = std::fs::read_to_string(candidate)
            && !sys_pem.trim().is_empty()
        {
            bundle.push_str(&sys_pem);
            if !bundle.ends_with('\n') {
                bundle.push('\n');
            }
            break;
        }
    }
    bundle.push_str(ca_pem);
    if !bundle.ends_with('\n') {
        bundle.push('\n');
    }

    let ca_bundle_path = tmp_dir.join("ca-bundle.pem");
    std::fs::write(&ca_bundle_path, bundle.as_bytes())
        .map_err(|e| format!("failed to write ca-bundle.pem: {e}"))?;
    std::fs::set_permissions(&ca_bundle_path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("failed to chmod ca-bundle.pem: {e}"))?;

    Ok((proxy_ca_path, ca_bundle_path))
}

fn build_upstream_tls_config(
    extra_roots_der: &[Vec<u8>],
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for der in extra_roots_der {
        root_store
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| format!("invalid extra upstream root cert DER: {e}"))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls client protocol versions failed: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use c1_proto::exec::SecretValue;

    #[test]
    fn activation_policy_and_host_matching_enforce_wildcard_and_secret_rules() {
        let empty_caps = SandboxCapabilities::default();
        assert!(!should_start_egress_proxy(
            SandboxTier::WorkspaceWrite,
            Some(&empty_caps)
        ));

        let wildcard_only = SandboxCapabilities {
            allowed_network_hosts: vec!["*".to_owned()],
            ..SandboxCapabilities::default()
        };
        assert!(!should_start_egress_proxy(
            SandboxTier::WorkspaceWrite,
            Some(&wildcard_only)
        ));

        // When `bound_secrets` is non-empty, proxy MUST run even when `"*"` is in `allowed_network_hosts`!
        let wildcard_with_secrets = SandboxCapabilities {
            allowed_network_hosts: vec!["*".to_owned()],
            bound_secrets: vec![ProxySecretBinding {
                placeholder_token: "C1_PROXY_TOKEN_12345678".to_owned(),
                header_name: "Authorization".to_owned(),
                secret_material: SecretValue::new("sk-secret"),
                allowed_hosts: vec!["api.vendor.test".to_owned()],
            }],
            ..SandboxCapabilities::default()
        };
        assert!(should_start_egress_proxy(
            SandboxTier::WorkspaceWrite,
            Some(&wildcard_with_secrets)
        ));

        let allowlist_only = SandboxCapabilities {
            allowed_network_hosts: vec!["crates.io".to_owned(), "*.crates.io".to_owned()],
            ..SandboxCapabilities::default()
        };
        assert!(should_start_egress_proxy(
            SandboxTier::WorkspaceWrite,
            Some(&allowlist_only)
        ));
        assert!(!should_start_egress_proxy(
            SandboxTier::Unsandboxed,
            Some(&allowlist_only)
        ));

        let norm: Vec<String> = allowlist_only
            .allowed_network_hosts
            .iter()
            .filter_map(|s| normalize_pattern(s))
            .collect();
        assert!(host_matches_network_allowlist("CRATES.IO.", &norm));
        assert!(host_matches_network_allowlist("static.crates.io", &norm));
        assert!(!host_matches_network_allowlist("evilcrates.io", &norm));

        // Secret bindings NEVER honor `*` wildcard.
        assert!(!host_matches_secret_allowlist(
            "api.vendor.test",
            &["*".to_owned()]
        ));
        assert!(host_matches_secret_allowlist(
            "api.vendor.test",
            &["*.vendor.test".to_owned()]
        ));
        assert!(!host_matches_secret_allowlist(
            "vendor.test",
            &["*.vendor.test".to_owned()]
        ));

        // Deny-by-default proxy mode starts on Seatbelt even with empty allowed_network_hosts,
        // while Linux bwrap preserves `--unshare-net` on offline tiers (`read_only`/`workspace_write`)
        // until an explicit host or bound secret is configured.
        let enforce_empty = SandboxCapabilities {
            enforce_egress_proxy: true,
            ..SandboxCapabilities::default()
        };
        assert!(should_start_egress_proxy(
            SandboxTier::WorkspaceWrite,
            Some(&enforce_empty)
        ));
        assert!(should_start_egress_proxy(
            SandboxTier::WorkspaceWriteNet,
            Some(&enforce_empty)
        ));
        assert!(!should_start_egress_proxy(
            SandboxTier::Unsandboxed,
            Some(&enforce_empty)
        ));
        assert!(!should_start_egress_proxy_for_backend(
            crate::sandbox::SandboxBackend::Bwrap,
            SandboxTier::ReadOnly,
            Some(&enforce_empty)
        ));
        assert!(!should_start_egress_proxy_for_backend(
            crate::sandbox::SandboxBackend::Bwrap,
            SandboxTier::WorkspaceWrite,
            Some(&enforce_empty)
        ));
        assert!(should_start_egress_proxy_for_backend(
            crate::sandbox::SandboxBackend::Bwrap,
            SandboxTier::WorkspaceWriteNet,
            Some(&enforce_empty)
        ));
        assert!(should_start_egress_proxy_for_backend(
            crate::sandbox::SandboxBackend::Bwrap,
            SandboxTier::WorkspaceWrite,
            Some(&allowlist_only)
        ));
        assert!(normalize_pattern("*.com").is_none());
        assert!(normalize_host(".example.com").is_none());
        assert!(normalize_host("a..b.com").is_none());
        assert_eq!(normalize_host("[0:0:0:0:0:0:0:1]").as_deref(), Some("::1"));

        // Wildcard header_name '*' requires non-empty placeholder_token and substitutes safely on allowed hosts.
        let bad_wildcard = ProxySecretBinding {
            placeholder_token: String::new(),
            header_name: "*".to_owned(),
            secret_material: SecretValue::new("sk-secret"),
            allowed_hosts: vec!["api.vendor.test".to_owned()],
        };
        assert!(validate_bound_secrets(&[bad_wildcard]).is_err());

        let good_wildcard = ProxySecretBinding {
            placeholder_token: "C1_PROXY_TOKEN_WILDCARD1".to_owned(),
            header_name: "*".to_owned(),
            secret_material: SecretValue::new("sk-real-vendor"),
            allowed_hosts: vec!["api.vendor.test".to_owned()],
        };
        assert!(validate_bound_secrets(std::slice::from_ref(&good_wildcard)).is_ok());
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("C1_PROXY_TOKEN_WILDCARD1"),
        );
        hdrs.insert(
            http::header::HOST,
            HeaderValue::from_static("api.vendor.test"),
        );
        inject_authorized_secrets(&mut hdrs, "api.vendor.test", &[good_wildcard]).unwrap();
        assert_eq!(
            hdrs.get("x-api-key").and_then(|v| v.to_str().ok()),
            Some("sk-real-vendor")
        );
        assert!(hdrs.get("x-api-key").is_some_and(HeaderValue::is_sensitive));
    }

    #[tokio::test]
    async fn ssrf_classifier_blocks_metadata_and_private_ips_unless_explicitly_granted() {
        for blocked in [
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "0.0.0.0",
            "255.255.255.255",
            "fd00:ec2::254",
            "fd00:0ec2::254",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:0:169.254.169.254",
            "64:ff9b::169.254.169.254",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert_eq!(
                classify_egress_ip(ip),
                EgressIpClass::AlwaysBlockedMetadataOrSpecial,
                "must unconditionally block {blocked}"
            );
        }

        // Metadata hostnames & IPs stay blocked even if explicitly listed in allowed_network_hosts!
        let meta_grants = vec![
            "metadata.google.internal".to_owned(),
            "169.254.169.254".to_owned(),
            "fd00:ec2::254".to_owned(),
        ];
        assert!(matches!(
            resolve_verified_upstream_addrs("metadata.google.internal", 80, &meta_grants, None)
                .await,
            Err(UpstreamResolveError::SsrfBlocked(_))
        ));
        assert!(matches!(
            resolve_verified_upstream_addrs("169.254.169.254", 80, &meta_grants, None).await,
            Err(UpstreamResolveError::SsrfBlocked(_))
        ));

        // Private / loopback IP blocked under wildcard `*`, allowed ONLY when explicitly granted.
        assert!(matches!(
            resolve_verified_upstream_addrs("127.0.0.1", 8080, &["*".to_owned()], None).await,
            Err(UpstreamResolveError::SsrfBlocked(_))
        ));
        assert!(
            resolve_verified_upstream_addrs("127.0.0.1", 8080, &["127.0.0.1".to_owned()], None)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn connect_metadata_emits_no_suggested_grant_and_sanitize_strips_framing_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Outbound header sanitizer strips `transfer-encoding` and `content-length` so chunked
        //    requests forwarded as `Full<Bytes>` never corrupt HTTP/1.1 framing.
        let mut raw_hdrs = HeaderMap::new();
        raw_hdrs.insert(
            HeaderName::from_static("transfer-encoding"),
            HeaderValue::from_static("chunked"),
        );
        raw_hdrs.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("999"),
        );
        raw_hdrs.insert(
            HeaderName::from_static("x-keep"),
            HeaderValue::from_static("ok"),
        );
        let cleaned = sanitize_outbound_headers(&raw_hdrs);
        assert!(!cleaned.contains_key("transfer-encoding"));
        assert!(!cleaned.contains_key("content-length"));
        assert_eq!(
            cleaned.get("x-keep").and_then(|v| v.to_str().ok()),
            Some("ok")
        );

        // 2. CONNECT to metadata/special targets with EMPTY allowlist MUST record `suggested_grant: None`.
        let (vtx, mut vrx) = mpsc::channel(8);
        let caps = SandboxCapabilities {
            tier: SandboxTier::WorkspaceWrite,
            enforce_egress_proxy: true,
            ..SandboxCapabilities::default()
        };
        let handle = start_egress_proxy(EgressProxyStartParams {
            capabilities: &caps,
            job_tmp_dir: None,
            overrides: None,
            violations: ViolationReporter::Channel(vtx),
        })
        .unwrap();

        for target in [
            "169.254.169.254:80",
            "[fd00:0ec2::254]:80",
            "metadata.google.internal:80",
            "100.100.100.200:80",
        ] {
            let mut stream = TcpStream::connect(handle.listen_addr()).await.unwrap();
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.starts_with("HTTP/1.1 403"), "target={target} got: {resp}");
            let denied = vrx.recv().await.expect("expected violation");
            assert_eq!(denied.kind, CapabilityKind::NetworkHost);
            assert_eq!(
                denied.suggested_grant, None,
                "metadata target {target} must NEVER emit suggested_grant"
            );
        }

        // 3. Plain HTTP request with duplicate Host headers is rejected with 400 Bad Request.
        let mut stream = TcpStream::connect(handle.listen_addr()).await.unwrap();
        stream
            .write_all(
                b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nHost: evil.test\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "duplicate Host header must return 400, got: {resp}"
        );

        handle.shutdown().await;
    }
}
