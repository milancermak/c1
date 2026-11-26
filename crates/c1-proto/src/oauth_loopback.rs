//! Shared single-use ephemeral loopback HTTP callback listener for OAuth 2.1
//! (MCP OAuth 2.1 and LLM provider OAuth flows).
//!
//! Binds strictly to `127.0.0.1` (ephemeral `:0` by default, or an optional fixed port),
//! validates the callback path and CSRF `state` in constant time before delivering
//! `(code, state, iss, error)`, serves completely static security-hardened HTML with
//! zero reflected input (preventing reflected XSS), and shuts down immediately after
//! one valid callback, cancellation, or timeout.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);

const STATIC_SUCCESS_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>C1 Authorization Complete</title><style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#111318;color:#eef1f6;display:grid;place-items:center;min-height:100vh;margin:0}main{max-width:26rem;padding:2rem;border:1px solid #2b303b;border-radius:12px;background:#181c24;text-align:center}h1{font-size:1.125rem;margin:0 0 .5rem}p{font-size:.9rem;color:#a5b0c2;margin:0}</style></head><body><main><h1>Connected to C1</h1><p>Authorization succeeded. You may close this tab and return to C1.</p></main></body></html>";

const STATIC_DENIED_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>C1 Authorization Cancelled</title><style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#111318;color:#eef1f6;display:grid;place-items:center;min-height:100vh;margin:0}main{max-width:26rem;padding:2rem;border:1px solid #2b303b;border-radius:12px;background:#181c24;text-align:center}h1{font-size:1.125rem;margin:0 0 .5rem}p{font-size:.9rem;color:#a5b0c2;margin:0}</style></head><body><main><h1>Authorization Cancelled</h1><p>Authorization was denied or cancelled. You may close this tab and return to C1.</p></main></body></html>";

const STATIC_INVALID_STATE_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Invalid Authorization State</title><style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#111318;color:#eef1f6;display:grid;place-items:center;min-height:100vh;margin:0}main{max-width:26rem;padding:2rem;border:1px solid #2b303b;border-radius:12px;background:#181c24;text-align:center}h1{font-size:1.125rem;margin:0 0 .5rem}p{font-size:.9rem;color:#a5b0c2;margin:0}</style></head><body><main><h1>Invalid Authorization Request</h1><p>The authorization state did not match an active C1 sign-in. Return to C1 and try again.</p></main></body></html>";

const STATIC_NOT_FOUND_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Not Found</title></head><body>Not found</body></html>";

const STATIC_METHOD_NOT_ALLOWED_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Method Not Allowed</title></head><body>Method not allowed</body></html>";

const STATIC_TOO_LARGE_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Request Header Fields Too Large</title></head><body>Request too large</body></html>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthLoopbackCallback {
    pub callback_url: String,
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OAuthLoopbackCancelHandle {
    cancelled: Arc<AtomicBool>,
    addr: SocketAddr,
}

impl OAuthLoopbackCancelHandle {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        // Best-effort wakeup so any pending poll exits promptly.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
    }
}

pub struct OAuthLoopbackHandle {
    cancel_handle: OAuthLoopbackCancelHandle,
    redirect_uri: String,
    rx: mpsc::Receiver<Result<OAuthLoopbackCallback, String>>,
}

impl OAuthLoopbackHandle {
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    pub fn cancel_handle(&self) -> OAuthLoopbackCancelHandle {
        self.cancel_handle.clone()
    }

    pub fn cancel(&self) {
        self.cancel_handle.cancel();
    }

    pub fn wait(self) -> Result<OAuthLoopbackCallback, String> {
        self.rx
            .recv()
            .unwrap_or_else(|_| Err("OAuth loopback listener terminated unexpectedly".to_owned()))
    }

    pub fn wait_timeout(self, timeout: Duration) -> Result<OAuthLoopbackCallback, String> {
        match self.rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.cancel();
                Err("Timed out waiting for OAuth browser callback".to_owned())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("OAuth loopback listener terminated unexpectedly".to_owned())
            }
        }
    }
}

/// Bound loopback HTTP listener ready to accept a single validated OAuth redirect callback.
pub struct OAuthLoopbackListener {
    listener: TcpListener,
    addr: SocketAddr,
    host_label: String,
    path: String,
}

impl OAuthLoopbackListener {
    /// Binds to `127.0.0.1:<port>` (`0` for an OS-assigned ephemeral port) using `127.0.0.1`
    /// in the generated `redirect_uri` (RFC 8252 §7.3 recommended loopback IP literal).
    pub fn bind(path: &str, preferred_port: Option<u16>) -> Result<Self, String> {
        Self::bind_with_host_label("127.0.0.1", path, preferred_port)
    }

    /// Binds strictly to `127.0.0.1:<port>` while emitting `http://localhost:<port><path>`
    /// for legacy OAuth providers whose registered redirect URI requires `localhost`.
    pub fn bind_localhost(path: &str, preferred_port: Option<u16>) -> Result<Self, String> {
        Self::bind_with_host_label("localhost", path, preferred_port)
    }

    fn bind_with_host_label(
        host_label: &str,
        path: &str,
        preferred_port: Option<u16>,
    ) -> Result<Self, String> {
        validate_callback_path(path)?;
        let port = preferred_port.unwrap_or(0);
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let listener = TcpListener::bind(bind_addr)
            .map_err(|err| format!("Failed binding loopback OAuth callback listener: {err}"))?;
        let addr = listener
            .local_addr()
            .map_err(|err| format!("Failed reading loopback OAuth listener address: {err}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|err| format!("Failed configuring loopback OAuth listener: {err}"))?;
        Ok(Self {
            listener,
            addr,
            host_label: host_label.to_owned(),
            path: path.to_owned(),
        })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn redirect_uri(&self) -> String {
        format!("http://{}:{}{}", self.host_label, self.addr.port(), self.path)
    }

    /// Starts the single-use background listener validating `expected_state` in constant time.
    pub fn start(
        self,
        expected_state: String,
        timeout: Duration,
    ) -> Result<OAuthLoopbackHandle, String> {
        if expected_state.trim().is_empty() {
            return Err("OAuth loopback listener requires a non-empty expected state".to_owned());
        }
        let redirect_uri = self.redirect_uri();
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_handle = OAuthLoopbackCancelHandle {
            cancelled: Arc::clone(&cancelled),
            addr: self.addr,
        };
        let (tx, rx) = mpsc::channel::<Result<OAuthLoopbackCallback, String>>();
        let expected_path = self.path;
        let host_label = self.host_label;
        let port = self.addr.port();
        let listener = self.listener;

        thread::Builder::new()
            .name("c1-oauth-loopback".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + timeout;
                loop {
                    if cancelled.load(Ordering::Acquire) {
                        let _ = tx.send(Err("OAuth loopback listener cancelled".to_owned()));
                        return;
                    }
                    if Instant::now() >= deadline {
                        let _ = tx.send(Err(
                            "Timed out waiting for OAuth browser callback".to_owned(),
                        ));
                        return;
                    }
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            if cancelled.load(Ordering::Acquire) {
                                let _ = tx.send(Err("OAuth loopback listener cancelled".to_owned()));
                                return;
                            }
                            if let Some(callback) = handle_connection(
                                stream,
                                &host_label,
                                port,
                                &expected_path,
                                &expected_state,
                                &cancelled,
                                deadline,
                            ) {
                                let _ = tx.send(Ok(callback));
                                return;
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(ACCEPT_POLL_INTERVAL);
                        }
                        Err(err) => {
                            let _ = tx.send(Err(format!(
                                "OAuth loopback listener accept error: {err}"
                            )));
                            return;
                        }
                    }
                }
            })
            .map_err(|err| format!("Failed spawning OAuth loopback listener thread: {err}"))?;

        Ok(OAuthLoopbackHandle {
            cancel_handle,
            redirect_uri,
            rx,
        })
    }
}

/// Validates that a redirect URI is a safe loopback `http://127.0.0.1:<port>/...` or
/// `http://localhost:<port>/...` URI without credentials, fragment, or control characters.
pub fn validate_loopback_redirect_uri(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Invalid loopback redirect_uri".to_owned());
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err("Loopback redirect_uri must use http://127.0.0.1 or http://localhost".to_owned());
    };
    if rest.contains('@') || rest.contains('#') || rest.contains('?') {
        return Err("Loopback redirect_uri must not include credentials, query, or fragment".to_owned());
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => {
            return Err("Loopback redirect_uri must include a callback path".to_owned());
        }
    };
    validate_callback_path(path)?;
    let (host, port_str) = authority.split_once(':').ok_or_else(|| {
        "Loopback redirect_uri must include an explicit port".to_owned()
    })?;
    if !matches!(host, "127.0.0.1" | "localhost") {
        return Err(format!(
            "Loopback redirect_uri host must be 127.0.0.1 or localhost, got {host:?}"
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("Invalid port in loopback redirect_uri: {port_str:?}"))?;
    if port == 0 {
        return Err("Loopback redirect_uri port must be non-zero".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Extracts the `state` query parameter from an OAuth authorization URL without external crates.
pub fn extract_query_param_from_url(url: &str, target_key: &str) -> Option<String> {
    let without_frag = url.split('#').next().unwrap_or(url);
    let (_, query) = without_frag.split_once('?')?;
    for (k, v) in parse_query_pairs(query) {
        if k == target_key && !v.is_empty() {
            return Some(v);
        }
    }
    None
}

/// Constant-time byte comparison for OAuth CSRF `state` validation.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_callback_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/')
        || path.len() > 128
        || path.contains("..")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return Err(format!("Invalid OAuth loopback callback path: {path:?}"));
    }
    Ok(())
}

enum ReadHeadOutcome {
    Complete(Vec<u8>),
    TooLarge,
    Incomplete,
}

fn is_valid_loopback_host_header(raw_host: &str, port: u16) -> bool {
    let trimmed = raw_host.trim().to_ascii_lowercase();
    trimmed == "127.0.0.1"
        || trimmed == "localhost"
        || trimmed == "[::1]"
        || trimmed == format!("127.0.0.1:{port}")
        || trimmed == format!("localhost:{port}")
        || trimmed == format!("[::1]:{port}")
}

fn handle_connection(
    mut stream: TcpStream,
    host_label: &str,
    port: u16,
    expected_path: &str,
    expected_state: &str,
    cancelled: &AtomicBool,
    overall_deadline: Instant,
) -> Option<OAuthLoopbackCallback> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT));

    let request_bytes = match read_http_head(&mut stream, cancelled, overall_deadline) {
        ReadHeadOutcome::Complete(bytes) => bytes,
        ReadHeadOutcome::TooLarge => {
            write_static_html(
                &mut stream,
                "431 Request Header Fields Too Large",
                STATIC_TOO_LARGE_HTML,
            );
            return None;
        }
        ReadHeadOutcome::Incomplete => return None,
    };

    let head = String::from_utf8_lossy(&request_bytes);
    let mut lines = head.split("\r\n");
    let first_line = lines.next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
        return None;
    }

    // Validate Host header to defeat DNS rebinding against the local loopback listener.
    let mut host_header: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
            return None;
        };
        if name.trim().eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
                return None;
            }
            host_header = Some(val.trim());
        }
    }
    if version == "HTTP/1.1" && host_header.is_none() {
        write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
        return None;
    }
    if let Some(h) = host_header
        && !is_valid_loopback_host_header(h, port)
    {
        write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
        return None;
    }

    if method != "GET" {
        write_static_html(
            &mut stream,
            "405 Method Not Allowed",
            STATIC_METHOD_NOT_ALLOWED_HTML,
        );
        return None;
    }
    if !target.starts_with('/')
        || target.contains('#')
        || target.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
        return None;
    }

    let (req_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if req_path != expected_path {
        write_static_html(&mut stream, "404 Not Found", STATIC_NOT_FOUND_HTML);
        return None;
    }

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut iss: Option<String> = None;
    let mut error: Option<String> = None;
    let mut error_description: Option<String> = None;

    for (k, v) in parse_query_pairs(raw_query) {
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "code" => {
                if code.is_some() {
                    write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
                    return None;
                }
                code = Some(v);
            }
            "state" => {
                if state.is_some() {
                    write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
                    return None;
                }
                state = Some(v);
            }
            "iss" => {
                if iss.is_some() {
                    write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
                    return None;
                }
                iss = Some(v);
            }
            "error" => {
                if error.is_some() {
                    write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
                    return None;
                }
                error = Some(v);
            }
            "error_description" => {
                if error_description.is_some() {
                    write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
                    return None;
                }
                error_description = Some(v);
            }
            _ => {}
        }
    }

    let state_matches = state
        .as_deref()
        .is_some_and(|s| constant_time_eq(s.as_bytes(), expected_state.as_bytes()));
    if !state_matches {
        write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
        return None;
    }

    if code.is_none() && error.is_none() {
        write_static_html(&mut stream, "400 Bad Request", STATIC_INVALID_STATE_HTML);
        return None;
    }

    if error.is_some() {
        write_static_html(&mut stream, "200 OK", STATIC_DENIED_HTML);
    } else {
        write_static_html(&mut stream, "200 OK", STATIC_SUCCESS_HTML);
    }

    let callback_url = if raw_query.is_empty() {
        format!("http://{host_label}:{port}{req_path}")
    } else {
        format!("http://{host_label}:{port}{req_path}?{raw_query}")
    };

    Some(OAuthLoopbackCallback {
        callback_url,
        code,
        state,
        iss,
        error,
        error_description,
    })
}

fn read_http_head(
    stream: &mut TcpStream,
    cancelled: &AtomicBool,
    overall_deadline: Instant,
) -> ReadHeadOutcome {
    let conn_deadline = (Instant::now() + CONNECTION_IO_TIMEOUT).min(overall_deadline);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if cancelled.load(Ordering::Acquire) {
            return ReadHeadOutcome::Incomplete;
        }
        let now = Instant::now();
        if now >= conn_deadline {
            return ReadHeadOutcome::Incomplete;
        }
        let step_timeout = (conn_deadline - now).min(Duration::from_millis(100));
        let _ = stream.set_read_timeout(Some(step_timeout));

        match stream.read(&mut chunk) {
            Ok(0) => return ReadHeadOutcome::Incomplete,
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_CALLBACK_REQUEST_BYTES {
                    // Check if `\r\n\r\n` appeared within the permitted header limit before rejecting.
                    let remaining = MAX_CALLBACK_REQUEST_BYTES.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.truncate(pos + 4);
                        return ReadHeadOutcome::Complete(buf);
                    }
                    return ReadHeadOutcome::TooLarge;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    buf.truncate(pos + 4);
                    return ReadHeadOutcome::Complete(buf);
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return ReadHeadOutcome::Incomplete,
        }
    }
}

fn write_static_html(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Pragma: no-cache\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        out.push((percent_decode_form(raw_k), percent_decode_form(raw_v)));
    }
    out
}

fn percent_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_http_get(port: u16, target: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn loopback_listener_validates_state_ignores_favicon_blocks_xss_and_is_single_use() {
        let listener = OAuthLoopbackListener::bind("/oauth/callback", None).unwrap();
        let port = listener.port();
        assert!(listener.redirect_uri().starts_with("http://127.0.0.1:"));
        assert!(listener.redirect_uri().ends_with("/oauth/callback"));

        let handle = listener
            .start("state-secret-123".to_owned(), Duration::from_secs(5))
            .unwrap();

        // 1. /favicon.ico returns 404 without terminating listener.
        let fav = raw_http_get(port, "/favicon.ico");
        assert!(fav.starts_with("HTTP/1.1 404 Not Found"), "got {fav}");

        // 2. Mismatched state with XSS payload returns 400 and NEVER reflects input.
        let xss = raw_http_get(
            port,
            "/oauth/callback?code=evil&state=%3Cscript%3Ealert(1)%3C/script%3E&error_description=%3Cimg%20onerror=alert(2)%3E",
        );
        assert!(xss.starts_with("HTTP/1.1 400 Bad Request"), "got {xss}");
        assert!(!xss.contains("<script>"), "must not reflect script tag");
        assert!(!xss.contains("onerror"), "must not reflect error_description");
        assert!(xss.contains("Content-Security-Policy: default-src 'none'"));

        // 3. Valid callback with code + state + iss succeeds and shuts down listener.
        let ok = raw_http_get(
            port,
            "/oauth/callback?code=auth-code-xyz&state=state-secret-123&iss=https%3A%2F%2Fauth.example.com%2Ftenant1",
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "got {ok}");
        assert!(!ok.contains("auth-code-xyz"), "must never echo auth code in HTML");
        assert!(!ok.contains("state-secret-123"), "must never echo state in HTML");

        let cb = handle.wait_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(cb.code.as_deref(), Some("auth-code-xyz"));
        assert_eq!(cb.state.as_deref(), Some("state-secret-123"));
        assert_eq!(cb.iss.as_deref(), Some("https://auth.example.com/tenant1"));
        assert!(cb.error.is_none());

        // 4. Listener is single-use: subsequent connects fail.
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    #[test]
    fn loopback_listener_cancel_terminates_cleanly() {
        let listener = OAuthLoopbackListener::bind("/oauth2callback", None).unwrap();
        let handle = listener
            .start("cancel-state".to_owned(), Duration::from_secs(30))
            .unwrap();
        let cancel = handle.cancel_handle();
        cancel.cancel();
        let res = handle.wait_timeout(Duration::from_secs(2));
        assert!(res.is_err());
    }

    #[test]
    fn loopback_redirect_uri_validation_rejects_non_loopback_and_malformed() {
        assert!(validate_loopback_redirect_uri("http://127.0.0.1:54321/oauth/callback").is_ok());
        assert!(validate_loopback_redirect_uri("http://localhost:1455/auth/callback").is_ok());
        assert!(validate_loopback_redirect_uri("https://evil.example/cb").is_err());
        assert!(validate_loopback_redirect_uri("http://169.254.169.254:80/latest").is_err());
        assert!(validate_loopback_redirect_uri("http://127.0.0.1:0/cb").is_err());
        assert!(validate_loopback_redirect_uri("http://127.0.0.1:8080/cb?x=1").is_err());
        assert!(validate_loopback_redirect_uri("http://user@127.0.0.1:8080/cb").is_err());
    }

    #[test]
    fn loopback_listener_blocks_dns_rebinding_host_param_pollution_oversized_and_slowloris() {
        let listener = OAuthLoopbackListener::bind("/oauth/callback", None).unwrap();
        let port = listener.port();
        let handle = listener
            .start("state-strict-999".to_owned(), Duration::from_secs(5))
            .unwrap();

        // 1. DNS rebinding Host header is rejected with 400.
        {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let req = format!(
                "GET /oauth/callback?code=c1&state=state-strict-999 HTTP/1.1\r\nHost: evil.attacker.example:{port}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "got {resp}");
        }

        // 2. Duplicate state/iss query params (HTTP parameter pollution) rejected with 400.
        let dup_state = raw_http_get(
            port,
            "/oauth/callback?code=c1&state=state-strict-999&state=evil",
        );
        assert!(
            dup_state.starts_with("HTTP/1.1 400 Bad Request"),
            "got {dup_state}"
        );
        let dup_iss = raw_http_get(
            port,
            "/oauth/callback?code=c1&state=state-strict-999&iss=https%3A%2F%2Fa.test&iss=https%3A%2F%2Fb.test",
        );
        assert!(
            dup_iss.starts_with("HTTP/1.1 400 Bad Request"),
            "got {dup_iss}"
        );

        // 3. Oversized >16 KiB header rejected with 431.
        {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let pad = "a".repeat(MAX_CALLBACK_REQUEST_BYTES + 256);
            let req = format!(
                "GET /oauth/callback?code=c1&state=state-strict-999 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: {pad}\r\n\r\n"
            );
            let _ = stream.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            assert!(
                resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
                "got {resp}"
            );
        }

        // 4. Legitimate callback still succeeds after rejecting all adversarial probes.
        let ok = raw_http_get(port, "/oauth/callback?code=clean-ok&state=state-strict-999");
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "got {ok}");
        assert!(ok.contains("frame-ancestors 'none'"));
        let cb = handle.wait_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(cb.code.as_deref(), Some("clean-ok"));

        // 5. Slowloris partial connection exits immediately on cancel().
        let listener2 = OAuthLoopbackListener::bind("/oauth/callback", None).unwrap();
        let port2 = listener2.port();
        let handle2 = listener2
            .start("slow-state".to_owned(), Duration::from_secs(30))
            .unwrap();
        let cancel2 = handle2.cancel_handle();
        let mut slow_client = TcpStream::connect(("127.0.0.1", port2)).unwrap();
        slow_client.write_all(b"GET /oauth/callback").unwrap();
        thread::sleep(Duration::from_millis(40));
        let started_cancel = Instant::now();
        cancel2.cancel();
        let res = handle2.wait_timeout(Duration::from_secs(1));
        assert!(res.is_err());
        assert!(
            started_cancel.elapsed() < Duration::from_millis(600),
            "slowloris connection must abort promptly on cancel"
        );
    }
}
