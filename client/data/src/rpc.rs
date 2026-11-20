use std::fs::{DirBuilder, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use c1_proto::core::{C1Request, C1Response};

pub fn resolve_core_endpoint() -> Option<String> {
    if let Ok(explicit) = std::env::var("C1_CORE_SOCKET") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if let Ok(run_dir) = std::env::var("C1_RUN_DIR") {
        let trimmed = run_dir.trim();
        if !trimmed.is_empty() {
            return Some(
                PathBuf::from(trimmed)
                    .join("c1-cored.sock")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    let home = std::env::var("HOME").ok()?;
    #[cfg(target_os = "macos")]
    {
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("c1")
                .join("run")
                .join("c1-cored.sock")
                .to_string_lossy()
                .into_owned(),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let base = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_owned());
        let _ = home;
        Some(
            PathBuf::from(base)
                .join("c1")
                .join("c1-cored.sock")
                .to_string_lossy()
                .into_owned(),
        )
    }
}

pub fn is_remote_endpoint(endpoint: &str) -> bool {
    endpoint.starts_with("ssh://") || endpoint.starts_with("attach://")
}

pub fn endpoint_looks_present(endpoint: &str) -> bool {
    if is_remote_endpoint(endpoint) {
        return true;
    }
    let path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
    !path.is_empty() && Path::new(path).exists()
}

#[derive(Debug, PartialEq, Eq)]
struct SshEndpoint {
    target: String,
    port: Option<String>,
    remote_socket: String,
    remote_bin: String,
}

fn is_safe_ssh_part(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_remote_bin(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '&' | '|' | '`' | '$' | '<' | '>' | '\\' | '\'' | '"' | '\0'
                )
        })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("truncated percent-escape in {input}"));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| format!("invalid hex in percent-escape: {input}"))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| format!("invalid hex in percent-escape: {input}"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("invalid UTF-8 in URL component: {input}"))
}

fn parse_ssh_endpoint(endpoint: &str) -> Result<SshEndpoint, String> {
    let rest = endpoint
        .strip_prefix("ssh://")
        .ok_or_else(|| format!("expected ssh:// endpoint, got {endpoint}"))?;
    let slash_idx = rest
        .find('/')
        .ok_or_else(|| format!("SSH endpoint must include an absolute socket path: {endpoint}"))?;
    let authority = &rest[..slash_idx];
    let path_and_query = &rest[slash_idx..];
    let (raw_path, raw_query) = match path_and_query.find('?') {
        Some(q) => (&path_and_query[..q], Some(&path_and_query[q + 1..])),
        None => (path_and_query, None),
    };

    let (user, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };

    if !is_safe_ssh_part(host) {
        return Err(format!("invalid SSH host: {host}"));
    }
    if let Some(u) = user {
        if !is_safe_ssh_part(u) {
            return Err(format!("invalid SSH user: {u}"));
        }
    }
    let validated_port = match port {
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid SSH port: {p}"));
            }
            let port_num: u16 = p
                .parse()
                .map_err(|_| format!("SSH port out of range: {p}"))?;
            if port_num == 0 {
                return Err(format!("invalid SSH port: {p}"));
            }
            Some(p.to_owned())
        }
        None => None,
    };

    let remote_socket = percent_decode(raw_path)?;
    if !remote_socket.starts_with('/')
        || remote_socket
            .chars()
            .any(|c| matches!(c, '\0' | '\r' | '\n'))
    {
        return Err(format!("invalid remote socket path: {remote_socket}"));
    }

    let mut remote_bin = "c1-execd".to_owned();
    if let Some(query) = raw_query {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "bin" {
                    remote_bin = percent_decode(v)?;
                }
            }
        }
    }
    if !is_safe_remote_bin(&remote_bin) {
        return Err(format!("invalid remote binary path: {remote_bin}"));
    }

    let target = match user {
        Some(u) => format!("{u}@{host}"),
        None => host.to_owned(),
    };
    Ok(SshEndpoint {
        target,
        port: validated_port,
        remote_socket,
        remote_bin,
    })
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn resolve_ssh_control_args() -> Vec<String> {
    let my_uid = match std::env::var("HOME")
        .ok()
        .and_then(|h| std::fs::metadata(h).ok())
        .map(|m| m.uid())
    {
        Some(uid) => uid,
        None => return Vec::new(),
    };

    let candidate = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(xdg) if !xdg.is_empty() && xdg.len() <= 45 => PathBuf::from(xdg).join("c1-ssh"),
        _ => PathBuf::from(format!("/tmp/c1-ssh-{my_uid}")),
    };

    if DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&candidate)
        .is_err()
    {
        return Vec::new();
    }
    let _ = std::fs::set_permissions(&candidate, Permissions::from_mode(0o700));
    let meta = match std::fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.uid() != my_uid
        || (meta.mode() & 0o777) != 0o700
    {
        return Vec::new();
    }

    vec![
        "-o".to_owned(),
        "ControlMaster=auto".to_owned(),
        "-o".to_owned(),
        "ControlPersist=30".to_owned(),
        "-o".to_owned(),
        format!("ControlPath={}/%C", candidate.display()),
    ]
}

fn send_ssh_request(endpoint: &str, request: &C1Request) -> Result<C1Response, String> {
    let parsed = parse_ssh_endpoint(endpoint)?;
    let mut line = serde_json::to_string(request)
        .map_err(|err| format!("failed to encode request: {err}"))?;
    line.push('\n');

    let remote_cmd = format!(
        "{} attach --socket {}",
        shell_single_quote(&parsed.remote_bin),
        shell_single_quote(&parsed.remote_socket)
    );

    let mut cmd = Command::new("ssh");
    cmd.args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]);
    cmd.args(resolve_ssh_control_args());
    if let Some(port) = &parsed.port {
        cmd.args(["-p", port]);
    }
    cmd.args(["--", &parsed.target, &remote_cmd]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to spawn ssh for Core: {err}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "missing ssh stdin pipe".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing ssh stdout pipe".to_owned())?;
    let mut stderr = child.stderr.take();

    if let Err(err) = stdin
        .write_all(line.as_bytes())
        .and_then(|()| stdin.flush())
    {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("failed to send request over ssh: {err}"));
    }

    let mut reader = BufReader::new(stdout);
    let mut reply = String::new();
    let read_res = reader.read_line(&mut reply);

    drop(stdin);
    drop(reader);

    match read_res {
        Ok(0) => {
            let mut err_buf = String::new();
            if let Some(ref mut err_stream) = stderr {
                let _ = err_stream.read_to_string(&mut err_buf);
            }
            let _ = child.wait();
            let detail = err_buf.trim();
            if detail.is_empty() {
                Err("SSH Core connection closed without response".to_owned())
            } else {
                Err(format!("SSH Core failed: {detail}"))
            }
        }
        Ok(_) => {
            drop(stderr);
            let _ = child.wait();
            serde_json::from_str(reply.trim())
                .map_err(|err| format!("invalid Core response JSON over ssh: {err}"))
        }
        Err(err) => {
            drop(stderr);
            let _ = child.kill();
            let _ = child.wait();
            Err(format!("failed to read SSH Core response: {err}"))
        }
    }
}

pub fn send_request(endpoint: &str, request: &C1Request) -> Result<C1Response, String> {
    if endpoint.starts_with("ssh://") {
        return send_ssh_request(endpoint, request);
    }
    let unix_path = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
    let mut stream = UnixStream::connect(unix_path)
        .map_err(|err| format!("failed to connect to Core: {err}"))?;
    let timeout = match request {
        C1Request::ProjectMove { .. } => Duration::from_secs(30),
        _ => Duration::from_secs(10),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut line = serde_json::to_string(request)
        .map_err(|err| format!("failed to encode request: {err}"))?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|err| format!("failed to send request: {err}"))?;
    stream
        .flush()
        .map_err(|err| format!("failed to flush request: {err}"))?;

    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    let n = reader
        .read_line(&mut reply)
        .map_err(|err| format!("failed to read response: {err}"))?;
    if n == 0 {
        return Err("Core closed connection without response".to_owned());
    }
    serde_json::from_str(reply.trim()).map_err(|err| format!("invalid Core response JSON: {err}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ssh_endpoints_with_optional_user_port_and_bin() {
        let simple = parse_ssh_endpoint("ssh://briq/tmp/c1-cored.sock").unwrap();
        assert_eq!(
            simple,
            SshEndpoint {
                target: "briq".to_owned(),
                port: None,
                remote_socket: "/tmp/c1-cored.sock".to_owned(),
                remote_bin: "c1-execd".to_owned(),
            }
        );

        let full = parse_ssh_endpoint(
            "ssh://dev_user@briq.local:2222/run/user/1000/c1-cored.sock?bin=%2Fhome%2Fdev%2Fc1-execd",
        )
        .unwrap();
        assert_eq!(
            full,
            SshEndpoint {
                target: "dev_user@briq.local".to_owned(),
                port: Some("2222".to_owned()),
                remote_socket: "/run/user/1000/c1-cored.sock".to_owned(),
                remote_bin: "/home/dev/c1-execd".to_owned(),
            }
        );
    }

    #[test]
    fn rejects_unsafe_ssh_endpoints() {
        assert!(parse_ssh_endpoint("ssh://-oProxyCommand=evil/tmp/a.sock").is_err());
        assert!(parse_ssh_endpoint("ssh://-baduser@briq/tmp/a.sock").is_err());
        assert!(parse_ssh_endpoint("ssh://briq:0/tmp/a.sock").is_err());
        assert!(parse_ssh_endpoint("ssh://briq:99999/tmp/a.sock").is_err());
        assert!(parse_ssh_endpoint("ssh://briq").is_err());
        assert!(parse_ssh_endpoint("ssh://briq/tmp/a.sock?bin=c1-execd;id").is_err());
        assert!(parse_ssh_endpoint("ssh://briq/tmp/a.sock?bin=-evil").is_err());
    }
}
