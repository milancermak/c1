use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use c1_proto::core::{C1Request, C1Response};

pub fn resolve_core_socket() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("C1_CORE_SOCKET") {
        if !explicit.trim().is_empty() {
            return Some(PathBuf::from(explicit));
        }
    }
    if let Ok(run_dir) = std::env::var("C1_RUN_DIR") {
        if !run_dir.trim().is_empty() {
            return Some(PathBuf::from(run_dir).join("c1-cored.sock"));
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
                .join("c1-cored.sock"),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let base = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_owned());
        let _ = home;
        Some(PathBuf::from(base).join("c1").join("c1-cored.sock"))
    }
}

pub fn send_request(socket: &Path, request: &C1Request) -> Result<C1Response, String> {
    let mut stream =
        UnixStream::connect(socket).map_err(|err| format!("failed to connect to Core: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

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
