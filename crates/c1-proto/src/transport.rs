use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::identity::ComponentPublicKey;

pub const DEFAULT_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Authenticated transport-layer peer identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerIdentity {
    UnixPeer { uid: u32, pid: Option<i32> },
    Ed25519Peer { pubkey: ComponentPublicKey },
    StdioBridge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedLine {
    Line(String),
    Eof,
    TooLarge,
}

#[derive(Debug)]
pub enum RpcFrameError {
    Io(io::Error),
    Json(serde_json::Error),
    FrameTooLarge { max_bytes: usize },
}

impl core::fmt::Display for RpcFrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "transport I/O error: {err}"),
            Self::Json(err) => write!(f, "JSON framing error: {err}"),
            Self::FrameTooLarge { max_bytes } => {
                write!(f, "frame exceeded {max_bytes} byte maximum")
            }
        }
    }
}

impl std::error::Error for RpcFrameError {}

impl From<io::Error> for RpcFrameError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for RpcFrameError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

/// Reads one newline-delimited UTF-8 line without buffering more than `max_bytes` in RAM.
/// Cancel-safe across `tokio::select!`; when an oversized line lacks `\n`, sets `*discarding = true`
/// so subsequent calls drain the remainder of that line until `\n` without duplicate `TooLarge` frames.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
    discarding: &mut bool,
) -> io::Result<BoundedLine> {
    use tokio::io::AsyncBufReadExt;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            *discarding = false;
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            let text = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(BoundedLine::Line(text));
        }
        if *discarding {
            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                reader.consume(nl_pos + 1);
                *discarding = false;
            } else {
                let len = available.len();
                reader.consume(len);
            }
            continue;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len().saturating_add(nl_pos) > max_bytes {
                reader.consume(nl_pos + 1);
                buf.clear();
                return Ok(BoundedLine::TooLarge);
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                let _ = buf.pop();
            }
            let text = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(BoundedLine::Line(text));
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            buf.clear();
            *discarding = true;
            return Ok(BoundedLine::TooLarge);
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Cancel-safe bounded JSON-line reader half.
pub struct BoundedJsonReader<R> {
    reader: BufReader<R>,
    buf: Vec<u8>,
    discarding: bool,
    max_frame_bytes: usize,
}

impl<R: AsyncRead + Unpin> BoundedJsonReader<R> {
    pub fn new(reader: R, max_frame_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            buf: Vec::new(),
            discarding: false,
            max_frame_bytes,
        }
    }

    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    pub fn set_max_frame_bytes(&mut self, max_frame_bytes: usize) {
        self.max_frame_bytes = max_frame_bytes;
    }

    pub async fn next_line(&mut self) -> io::Result<BoundedLine> {
        read_bounded_line(
            &mut self.reader,
            &mut self.buf,
            self.max_frame_bytes,
            &mut self.discarding,
        )
        .await
    }

    pub async fn next_line_with_cap(&mut self, max_bytes: usize) -> io::Result<BoundedLine> {
        read_bounded_line(
            &mut self.reader,
            &mut self.buf,
            max_bytes,
            &mut self.discarding,
        )
        .await
    }

    pub async fn recv_json<T: DeserializeOwned>(&mut self) -> Result<Option<T>, RpcFrameError> {
        loop {
            match self.next_line().await? {
                BoundedLine::Line(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    return Ok(Some(serde_json::from_str(trimmed)?));
                }
                BoundedLine::Eof => return Ok(None),
                BoundedLine::TooLarge => {
                    return Err(RpcFrameError::FrameTooLarge {
                        max_bytes: self.max_frame_bytes,
                    });
                }
            }
        }
    }
}

/// Newline-delimited JSON writer half.
pub struct JsonLineWriter<W> {
    writer: W,
}

impl<W: AsyncWrite + Unpin> JsonLineWriter<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }

    pub async fn send_line(&mut self, line: &str) -> io::Result<()> {
        self.writer.write_all(line.as_bytes()).await?;
        if !line.ends_with('\n') {
            self.writer.write_all(b"\n").await?;
        }
        self.writer.flush().await
    }

    pub async fn send_json<T: Serialize>(&mut self, msg: &T) -> Result<(), RpcFrameError> {
        let mut encoded = serde_json::to_string(msg)?;
        encoded.push('\n');
        self.writer.write_all(encoded.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.writer
    }
}

/// Bidirectional bounded JSON-line RPC stream carrying authenticated `PeerIdentity`.
pub struct BoundedJsonStream<R, W> {
    peer: PeerIdentity,
    reader: BoundedJsonReader<R>,
    writer: JsonLineWriter<W>,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> BoundedJsonStream<R, W> {
    pub fn new(peer: PeerIdentity, reader: R, writer: W, max_frame_bytes: usize) -> Self {
        Self {
            peer,
            reader: BoundedJsonReader::new(reader, max_frame_bytes),
            writer: JsonLineWriter::new(writer),
        }
    }

    pub fn peer_identity(&self) -> &PeerIdentity {
        &self.peer
    }

    pub fn split_mut(&mut self) -> (&mut BoundedJsonReader<R>, &mut JsonLineWriter<W>) {
        (&mut self.reader, &mut self.writer)
    }

    pub fn into_parts(self) -> (PeerIdentity, BoundedJsonReader<R>, JsonLineWriter<W>) {
        (self.peer, self.reader, self.writer)
    }

    pub async fn next_line(&mut self) -> io::Result<BoundedLine> {
        self.reader.next_line().await
    }

    pub async fn recv_json<T: DeserializeOwned>(&mut self) -> Result<Option<T>, RpcFrameError> {
        self.reader.recv_json().await
    }

    pub async fn send_json<T: Serialize>(&mut self, msg: &T) -> Result<(), RpcFrameError> {
        self.writer.send_json(msg).await
    }
}

/// Transport-agnostic bidirectional RPC connection (Unix socket, `stdio` bridge, or `iroh` QUIC).
pub trait RpcConnection: Send + Sized + 'static {
    type Reader: AsyncRead + Unpin + Send + 'static;
    type Writer: AsyncWrite + Unpin + Send + 'static;

    fn peer_identity(&self) -> &PeerIdentity;

    fn into_split(self) -> (PeerIdentity, Self::Reader, Self::Writer);

    fn into_json_stream(self, max_frame_bytes: usize) -> BoundedJsonStream<Self::Reader, Self::Writer> {
        let (peer, reader, writer) = self.into_split();
        BoundedJsonStream::new(peer, reader, writer, max_frame_bytes)
    }
}

pub trait RpcListener: Send + 'static {
    type Connection: RpcConnection;

    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Connection>> + Send;
}

pub trait RpcConnector: Send + Sync + 'static {
    type Connection: RpcConnection;

    fn connect(&self) -> impl Future<Output = io::Result<Self::Connection>> + Send;
}

/// Generic `(AsyncRead, AsyncWrite)` `RpcConnection` adapter (used for `stdio`, duplex test pipes, and `Ed25519Peer` streams).
pub struct StreamRpcConnection<R, W> {
    peer: PeerIdentity,
    reader: R,
    writer: W,
}

impl<R, W> StreamRpcConnection<R, W> {
    pub fn new(peer: PeerIdentity, reader: R, writer: W) -> Self {
        Self {
            peer,
            reader,
            writer,
        }
    }
}

impl<R, W> RpcConnection for StreamRpcConnection<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    type Reader = R;
    type Writer = W;

    fn peer_identity(&self) -> &PeerIdentity {
        &self.peer
    }

    fn into_split(self) -> (PeerIdentity, Self::Reader, Self::Writer) {
        (self.peer, self.reader, self.writer)
    }
}

pub type StdioRpcConnection = StreamRpcConnection<tokio::io::Stdin, tokio::io::Stdout>;

impl StdioRpcConnection {
    pub fn stdio() -> Self {
        Self::new(PeerIdentity::StdioBridge, tokio::io::stdin(), tokio::io::stdout())
    }
}

/// Bridges two bidirectional async byte streams until EOF, shutting down the remote write side cleanly.
pub async fn bridge_streams<RI, WO, RS, WS>(
    mut local_in: RI,
    mut local_out: WO,
    mut remote_in: RS,
    mut remote_out: WS,
) -> io::Result<()>
where
    RI: AsyncRead + Unpin,
    WO: AsyncWrite + Unpin,
    RS: AsyncRead + Unpin,
    WS: AsyncWrite + Unpin,
{
    let to_remote = async {
        let res = tokio::io::copy(&mut local_in, &mut remote_out).await;
        let _ = remote_out.shutdown().await;
        res
    };
    let to_local = async {
        let res = tokio::io::copy(&mut remote_in, &mut local_out).await;
        let _ = local_out.flush().await;
        res
    };
    let (r1, r2) = tokio::join!(to_remote, to_local);
    r1?;
    r2?;
    Ok(())
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    pub struct UnixRpcConnection {
        peer: PeerIdentity,
        stream: UnixStream,
    }

    impl UnixRpcConnection {
        pub fn from_stream_verified(
            stream: UnixStream,
            expected_uid: Option<u32>,
        ) -> io::Result<Self> {
            let cred = stream.peer_cred()?;
            let uid = cred.uid();
            if let Some(expected) = expected_uid
                && uid != expected
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "rejected cross-UID unix socket connection: peer uid {uid} != expected uid {expected}"
                    ),
                ));
            }
            let pid = cred.pid();
            Ok(Self {
                peer: PeerIdentity::UnixPeer { uid, pid },
                stream,
            })
        }
    }

    impl RpcConnection for UnixRpcConnection {
        type Reader = tokio::net::unix::OwnedReadHalf;
        type Writer = tokio::net::unix::OwnedWriteHalf;

        fn peer_identity(&self) -> &PeerIdentity {
            &self.peer
        }

        fn into_split(self) -> (PeerIdentity, Self::Reader, Self::Writer) {
            let (read_half, write_half) = self.stream.into_split();
            (self.peer, read_half, write_half)
        }
    }

    /// `0600` Unix-domain RPC listener enforcing fail-closed same-UID `peer_cred()` verification.
    pub struct UnixRpcListener {
        listener: UnixListener,
        path: PathBuf,
        expected_uid: u32,
    }

    impl UnixRpcListener {
        /// Binds `path` with `0600` permissions and pins `expected_uid` to the socket owner's UID.
        pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
            let path = path.as_ref().to_path_buf();
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            let listener = UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            let owner_uid = std::fs::symlink_metadata(&path)?.uid();
            Ok(Self {
                listener,
                path,
                expected_uid: owner_uid,
            })
        }

        /// Binds `path` with `0600` permissions and explicitly requires connecting peers to match `expected_uid`.
        pub fn bind_with_uid(path: impl AsRef<Path>, expected_uid: u32) -> io::Result<Self> {
            let path = path.as_ref().to_path_buf();
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            let listener = UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self {
                listener,
                path,
                expected_uid,
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn expected_uid(&self) -> u32 {
            self.expected_uid
        }
    }

    impl RpcListener for UnixRpcListener {
        type Connection = UnixRpcConnection;

        async fn accept(&mut self) -> io::Result<Self::Connection> {
            let (stream, _) = self.listener.accept().await?;
            UnixRpcConnection::from_stream_verified(stream, Some(self.expected_uid))
        }
    }

    #[derive(Debug, Clone)]
    pub struct UnixRpcConnector {
        path: PathBuf,
        expected_uid: Option<u32>,
    }

    impl UnixRpcConnector {
        pub fn new(path: impl AsRef<Path>) -> Self {
            Self {
                path: path.as_ref().to_path_buf(),
                expected_uid: None,
            }
        }

        pub fn with_expected_uid(mut self, uid: u32) -> Self {
            self.expected_uid = Some(uid);
            self
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl RpcConnector for UnixRpcConnector {
        type Connection = UnixRpcConnection;

        async fn connect(&self) -> io::Result<Self::Connection> {
            let stream = UnixStream::connect(&self.path).await?;
            UnixRpcConnection::from_stream_verified(stream, self.expected_uid)
        }
    }
}

#[cfg(unix)]
pub use unix_impl::{UnixRpcConnection, UnixRpcConnector, UnixRpcListener};

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::exec::{ExecRequest, ExecResponse, PROTOCOL_VERSION};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn read_bounded_line_is_cancel_safe_and_enforces_cap() {
        let (mut w, r) = tokio::io::duplex(256);
        let mut reader = BufReader::new(r);
        let mut buf = Vec::new();
        let mut discarding = false;

        w.write_all(b"{\"part1\":").await.unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let _ = tx.send(());

        let interrupted = tokio::select! {
            biased;
            res = read_bounded_line(&mut reader, &mut buf, 64, &mut discarding) => {
                assert!(res.is_err(), "should not finish without newline: {res:?}");
                false
            }
            _ = &mut rx => true,
        };
        assert!(interrupted);
        assert_eq!(buf, b"{\"part1\":");

        w.write_all(b"\"part2\"}\n").await.unwrap();
        let got = read_bounded_line(&mut reader, &mut buf, 64, &mut discarding)
            .await
            .unwrap();
        assert_eq!(got, BoundedLine::Line("{\"part1\":\"part2\"}".to_owned()));

        // Oversized line drains silently until newline without duplicate TooLarge frames or tail leak.
        w.write_all(&[b'x'; 100]).await.unwrap();
        let got_oversized = read_bounded_line(&mut reader, &mut buf, 32, &mut discarding)
            .await
            .unwrap();
        assert_eq!(got_oversized, BoundedLine::TooLarge);
        assert!(discarding);
        w.write_all(b"TAIL_LEAK\nafter_ok\n").await.unwrap();
        let got_next = read_bounded_line(&mut reader, &mut buf, 32, &mut discarding)
            .await
            .unwrap();
        assert_eq!(got_next, BoundedLine::Line("after_ok".to_owned()));
        assert!(!discarding);
    }

    #[tokio::test]
    async fn bridge_streams_forwards_bidirectionally() {
        let (mut client_w, local_in) = tokio::io::duplex(256);
        let (local_out, mut client_r) = tokio::io::duplex(256);
        let (mut daemon_w, remote_in) = tokio::io::duplex(256);
        let (remote_out, mut daemon_r) = tokio::io::duplex(256);

        let bridge = tokio::spawn(bridge_streams(local_in, local_out, remote_in, remote_out));

        client_w.write_all(b"{\"op\":\"hello\"}\n").await.unwrap();
        client_w.shutdown().await.unwrap();

        let mut got_req = String::new();
        daemon_r.read_to_string(&mut got_req).await.unwrap();
        assert_eq!(got_req, "{\"op\":\"hello\"}\n");

        daemon_w
            .write_all(b"{\"type\":\"hello_ok\"}\n")
            .await
            .unwrap();
        daemon_w.shutdown().await.unwrap();

        let mut got_resp = String::new();
        client_r.read_to_string(&mut got_resp).await.unwrap();
        assert_eq!(got_resp, "{\"type\":\"hello_ok\"}\n");

        bridge.await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_rpc_transport_verifies_same_uid_and_rejects_cross_uid_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let sock_dir = std::env::temp_dir().join(format!(
            "c1-rpc-test-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&sock_dir).unwrap();
        let sock_path = sock_dir.join("rpc.sock");

        // 1. Same-UID connection succeeds, sets 0600 permissions, and reports UnixPeer identity.
        let mut listener = UnixRpcListener::bind(&sock_path).unwrap();
        let mode = std::fs::symlink_metadata(&sock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let actual_uid = listener.expected_uid();

        let connector = UnixRpcConnector::new(&sock_path).with_expected_uid(actual_uid);
        let srv_task = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            assert!(matches!(
                conn.peer_identity(),
                PeerIdentity::UnixPeer { uid, .. } if *uid == actual_uid
            ));
            let mut stream = conn.into_json_stream(4096);
            let req: ExecRequest = stream.recv_json().await.unwrap().unwrap();
            assert!(matches!(req, ExecRequest::Hello));
            stream
                .send_json(&ExecResponse::HelloOk {
                    protocol: PROTOCOL_VERSION.to_owned(),
                    executor_id: "exec-1".to_owned(),
                    generation: "gen-1".to_owned(),
                    workspace_root: "/tmp/ws".to_owned(),
                    sandbox_backend: "seatbelt".to_owned(),
                    executor_pubkey: None,
                    browser_available: false,
                })
                .await
                .unwrap();
        });

        let client_conn = connector.connect().await.unwrap();
        let mut client_stream = client_conn.into_json_stream(4096);
        client_stream.send_json(&ExecRequest::Hello).await.unwrap();
        let resp: ExecResponse = client_stream.recv_json().await.unwrap().unwrap();
        assert!(matches!(resp, ExecResponse::HelloOk { .. }));
        srv_task.await.unwrap();

        // 2. Cross-UID peer check rejects mismatched UID fail-closed with PermissionDenied.
        let mismatched_sock = sock_dir.join("cross-uid.sock");
        let mut strict_listener =
            UnixRpcListener::bind_with_uid(&mismatched_sock, actual_uid.wrapping_add(1)).unwrap();
        let cross_connector = UnixRpcConnector::new(&mismatched_sock);
        let accept_task = tokio::spawn(async move { strict_listener.accept().await });
        let client_side = cross_connector.connect().await.unwrap();
        let accept_err = accept_task.await.unwrap().err().expect("must reject cross-UID");
        assert_eq!(accept_err.kind(), io::ErrorKind::PermissionDenied);

        // Dropped server stream yields immediate EOF to the rejected peer.
        let mut rejected_stream = client_side.into_json_stream(4096);
        let got: Option<ExecResponse> = rejected_stream.recv_json().await.unwrap();
        assert!(got.is_none());

        let _ = std::fs::remove_dir_all(&sock_dir);
    }
}
