use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use rpi_foundation::{AbortSignal, Context, background_context};
use url::{Host, Url};

use crate::auth::{
    OAuthHttpClient, OAuthHttpRequest, OAuthHttpResponse, host_matches_allowlist,
};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

pub type HttpBodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpTransportError>> + Send>>;

/// Zero-trust outbound HTTP security policy enforced before any network I/O or header transmission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransportSecurityPolicy {
    /// Allow `http://` URLs. Defaults to `false` (`https://` required).
    pub allow_insecure_http: bool,
    /// Allow private/RFC1918, loopback, link-local, and metadata hosts. Defaults to `false`.
    pub allow_private_hosts: bool,
}

impl TransportSecurityPolicy {
    pub fn strict() -> Self {
        Self::default()
    }

    /// Opt-in policy for local development or loopback integration test servers.
    pub fn permissive_local() -> Self {
        Self {
            allow_insecure_http: true,
            allow_private_hosts: true,
        }
    }
}

/// Outbound HTTP request passed to `HttpTransport`.
#[derive(Clone)]
pub struct HttpRequest {
    pub method: http::Method,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
    pub allowed_hosts: Vec<String>,
    pub timeout_ms: Option<u64>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if is_sensitive_header(k) {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &redacted_headers)
            .field("body_len", &self.body.len())
            .field("allowed_hosts", &self.allowed_hosts)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "x-goog-api-key"
            | "cf-aig-authorization"
            | "cookie"
    )
}

impl HttpRequest {
    pub fn new(method: http::Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: BTreeMap::new(),
            body: Bytes::new(),
            allowed_hosts: Vec::new(),
            timeout_ms: None,
        }
    }

    pub fn post_json(
        url: impl Into<String>,
        payload: &serde_json::Value,
    ) -> Result<Self, serde_json::Error> {
        let bytes = serde_json::to_vec(payload)?;
        let mut req = Self::new(http::Method::POST, url);
        req.headers
            .insert("content-type".to_owned(), "application/json".to_owned());
        req.body = Bytes::from(bytes);
        Ok(req)
    }

    pub fn with_headers(mut self, headers: BTreeMap<String, String>) -> Self {
        self.headers = headers;
        self
    }

    pub fn with_allowed_hosts(mut self, allowed_hosts: Vec<String>) -> Self {
        self.allowed_hosts = allowed_hosts;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Streaming HTTP response returned by `HttpTransport`.
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: HttpBodyStream,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers_len", &self.headers.len())
            .finish()
    }
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub async fn bytes(mut self, ctx: &Context) -> Result<Bytes, HttpTransportError> {
        ctx.check_aborted()
            .map_err(|e| HttpTransportError::Aborted(e.reason))?;
        let mut out = Vec::new();
        loop {
            let next_chunk = if let Some(sig) = ctx.abort_signal() {
                tokio::select! {
                    biased;
                    aborted = sig.cancelled() => return Err(HttpTransportError::Aborted(aborted.reason)),
                    item = self.body.next() => item,
                }
            } else {
                self.body.next().await
            };
            match next_chunk {
                Some(Ok(chunk)) => out.extend_from_slice(&chunk),
                Some(Err(err)) => return Err(err),
                None => break,
            }
        }
        Ok(Bytes::from(out))
    }

    pub async fn text(self, ctx: &Context) -> Result<String, HttpTransportError> {
        let raw = self.bytes(ctx).await?;
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }
}

/// Typed zero-trust and network errors produced by `HttpTransport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpTransportError {
    InvalidUrl(String),
    InsecureScheme {
        url: String,
    },
    BlockedHost {
        host: String,
        reason: String,
    },
    HostNotAllowed {
        url: String,
        host: String,
        allowed_hosts: Vec<String>,
    },
    Aborted(String),
    Timeout(u64),
    Network(String),
}

impl fmt::Display for HttpTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "Invalid request URL: {msg}"),
            Self::InsecureScheme { url } => {
                write!(f, "Insecure HTTP scheme blocked by policy: {url}")
            }
            Self::BlockedHost { host, reason } => {
                write!(f, "Blocked outbound host {host}: {reason}")
            }
            Self::HostNotAllowed {
                host,
                allowed_hosts,
                ..
            } => write!(
                f,
                "Credential host mismatch: target host '{host}' is not in allowed_hosts [{}]",
                allowed_hosts.join(", ")
            ),
            Self::Aborted(reason) => write!(f, "Request was aborted: {reason}"),
            Self::Timeout(ms) => write!(f, "Request timed out after {ms}ms"),
            Self::Network(msg) => write!(f, "Network error: {msg}"),
        }
    }
}

impl std::error::Error for HttpTransportError {}

fn check_ipv4_safety(ip: Ipv4Addr) -> Option<&'static str> {
    let octets = ip.octets();
    if octets == [169, 254, 169, 254] || octets == [100, 100, 100, 200] {
        return Some("cloud metadata IP address");
    }
    if ip.is_loopback() {
        return Some("loopback IPv4 address");
    }
    if ip.is_private() {
        return Some("RFC1918 private IPv4 address");
    }
    if ip.is_link_local() {
        return Some("link-local IPv4 address");
    }
    if ip.is_multicast() {
        return Some("multicast IPv4 address");
    }
    if ip.is_broadcast() {
        return Some("broadcast IPv4 address");
    }
    if ip.is_unspecified() {
        return Some("unspecified IPv4 address");
    }
    // RFC 6598 shared address space 100.64.0.0/10.
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return Some("shared CGNAT IPv4 address");
    }
    // IETF protocol assignments 192.0.0.0/24 & reserved Class E 240.0.0.0/4.
    if (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) || octets[0] >= 240 {
        return Some("reserved IPv4 address");
    }
    None
}

fn check_ipv6_safety(ip: Ipv6Addr) -> Option<&'static str> {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return check_ipv4_safety(mapped_v4);
    }
    let segments = ip.segments();
    // AWS EC2 IPv6 IMDS: fd00:ec2::254
    if segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Some("cloud metadata IPv6 address");
    }
    if ip.is_loopback() {
        return Some("loopback IPv6 address");
    }
    if ip.is_unspecified() {
        return Some("unspecified IPv6 address");
    }
    if ip.is_multicast() {
        return Some("multicast IPv6 address");
    }
    // Unique local fc00::/7
    if (segments[0] & 0xfe00) == 0xfc00 {
        return Some("unique-local private IPv6 address");
    }
    // Link-local fe80::/10
    if (segments[0] & 0xffc0) == 0xfe80 {
        return Some("link-local IPv6 address");
    }
    None
}

fn check_domain_safety(domain: &str) -> Option<&'static str> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        clean.as_str(),
        "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data"
    ) {
        return Some("cloud metadata hostname");
    }
    if clean == "localhost" || clean.ends_with(".localhost") {
        return Some("loopback hostname");
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => check_ipv4_safety(v4),
            IpAddr::V6(v6) => check_ipv6_safety(v6),
        };
    }
    None
}

/// Enforces all Zero-Trust outbound checks (HTTPS requirement, SSRF/metadata/private IP blocklist,
/// and host-bound credential isolation) BEFORE any socket connection or header transmission.
pub fn validate_outbound_request(
    request: &HttpRequest,
    policy: &TransportSecurityPolicy,
) -> Result<Url, HttpTransportError> {
    let parsed = Url::parse(request.url.trim())
        .map_err(|e| HttpTransportError::InvalidUrl(format!("{}: {e}", request.url)))?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !policy.allow_insecure_http {
                return Err(HttpTransportError::InsecureScheme {
                    url: request.url.clone(),
                });
            }
        }
        other => {
            return Err(HttpTransportError::InvalidUrl(format!(
                "unsupported URL scheme '{other}'"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HttpTransportError::InvalidUrl(
            "URL userinfo credentials are forbidden".to_owned(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(HttpTransportError::InvalidUrl(
            "URL is missing a target host".to_owned(),
        ));
    };
    let host_display = parsed
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if !policy.allow_private_hosts {
        let block_reason = match host {
            Host::Ipv4(v4) => check_ipv4_safety(v4),
            Host::Ipv6(v6) => check_ipv6_safety(v6),
            Host::Domain(domain) => check_domain_safety(domain),
        };
        if let Some(reason) = block_reason {
            return Err(HttpTransportError::BlockedHost {
                host: host_display,
                reason: reason.to_owned(),
            });
        }
    }

    if !request.allowed_hosts.is_empty()
        && !host_matches_allowlist(parsed.as_str(), &request.allowed_hosts)
    {
        return Err(HttpTransportError::HostNotAllowed {
            url: request.url.clone(),
            host: host_display,
            allowed_hosts: request.allowed_hosts.clone(),
        });
    }

    Ok(parsed)
}

/// Transport-agnostic async HTTP interface used by all `rpi-ai` wire adapters.
pub trait HttpTransport: Send + Sync {
    fn security_policy(&self) -> &TransportSecurityPolicy;

    fn send<'a>(
        &'a self,
        request: HttpRequest,
        ctx: &'a Context,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpTransportError>> + Send + 'a>>;
}

/// Production Zero-Trust HTTP transport backed by `reqwest::Client` with `redirect::Policy::none()`
/// so credentials (`Authorization`, `x-api-key`, `x-goog-api-key`) are NEVER forwarded across HTTP redirects.
#[derive(Clone, Debug)]
pub struct ReqwestHttpTransport {
    client: reqwest::Client,
    policy: TransportSecurityPolicy,
}

impl Default for ReqwestHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestHttpTransport {
    pub fn new() -> Self {
        Self::with_policy(TransportSecurityPolicy::default())
    }

    pub fn with_policy(policy: TransportSecurityPolicy) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client, policy }
    }

    pub fn try_with_policy(
        policy: TransportSecurityPolicy,
    ) -> Result<Self, HttpTransportError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| HttpTransportError::Network(e.to_string()))?;
        Ok(Self { client, policy })
    }
}

impl HttpTransport for ReqwestHttpTransport {
    fn security_policy(&self) -> &TransportSecurityPolicy {
        &self.policy
    }

    fn send<'a>(
        &'a self,
        request: HttpRequest,
        ctx: &'a Context,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpTransportError>> + Send + 'a>> {
        Box::pin(async move {
            ctx.check_aborted()
                .map_err(|e| HttpTransportError::Aborted(e.reason))?;

            let validated_url = validate_outbound_request(&request, &self.policy)?;

            let mut builder = self.client.request(request.method.clone(), validated_url);
            for (name, value) in &request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            if !request.body.is_empty() {
                builder = builder.body(request.body.clone());
            }
            if let Some(timeout_ms) = request.timeout_ms
                && timeout_ms > 0
            {
                builder = builder.timeout(Duration::from_millis(timeout_ms));
            }

            let send_fut = builder.send();
            let raw_resp = if let Some(sig) = ctx.abort_signal() {
                tokio::select! {
                    biased;
                    aborted = sig.cancelled() => {
                        return Err(HttpTransportError::Aborted(aborted.reason));
                    }
                    res = send_fut => res,
                }
            } else {
                send_fut.await
            };

            let resp = raw_resp.map_err(|err| {
                if err.is_timeout() {
                    HttpTransportError::Timeout(request.timeout_ms.unwrap_or(0))
                } else {
                    HttpTransportError::Network(err.to_string())
                }
            })?;

            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (name, value) in resp.headers() {
                if let Ok(val_str) = value.to_str() {
                    headers.insert(name.as_str().to_ascii_lowercase(), val_str.to_owned());
                }
            }

            let byte_stream = resp.bytes_stream().map(|item| {
                item.map_err(|err| {
                    if err.is_timeout() {
                        HttpTransportError::Timeout(0)
                    } else {
                        HttpTransportError::Network(err.to_string())
                    }
                })
            });

            Ok(HttpResponse {
                status,
                headers,
                body: Box::pin(byte_stream),
            })
        })
    }
}

impl OAuthHttpClient for ReqwestHttpTransport {
    fn execute<'a>(
        &'a self,
        request: OAuthHttpRequest,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthHttpResponse, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            let ctx = match signal {
                Some(sig) => background_context().with_abort_signal(sig.clone()),
                None => background_context(),
            };
            let method = request
                .method
                .parse::<http::Method>()
                .map_err(|e| ModelsError::new(ModelsErrorCode::OAuth, format!("Invalid HTTP method: {e}")))?;
            let mut http_req = HttpRequest::new(method, request.url);
            http_req.headers = request.headers;
            if let Some(body) = request.body {
                http_req.body = Bytes::from(body.into_bytes());
            }

            let resp = self.send(http_req, &ctx).await.map_err(|err| match err {
                HttpTransportError::Aborted(reason) => {
                    ModelsError::new(ModelsErrorCode::Aborted, reason)
                }
                other => ModelsError::new(ModelsErrorCode::OAuth, other.to_string()),
            })?;

            let status = resp.status;
            let headers = resp.headers.clone();
            let body = resp.text(&ctx).await.map_err(|err| match err {
                HttpTransportError::Aborted(reason) => {
                    ModelsError::new(ModelsErrorCode::Aborted, reason)
                }
                other => ModelsError::new(ModelsErrorCode::OAuth, other.to_string()),
            })?;

            Ok(OAuthHttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}
