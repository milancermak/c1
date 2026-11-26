//! Lock-free actor-managed simulated network (`SimNetwork`) built on `tokio::io::duplex`
//! and `c1_proto::transport::StreamRpcConnection`.
//!
//! Supports deterministic per-endpoint partitions, connection refusal, mid-stream EOF drops,
//! and simulated propagation latency — zero real OS sockets, zero `Mutex`/`RwLock`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use c1_cored::exec_client::{BoxAsyncRead, BoxAsyncWrite, ExecClientError, ExecStreamOpener};
use c1_proto::transport::{PeerIdentity, StreamRpcConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};

use crate::rng::SimRng;

pub type SimRpcConnection = StreamRpcConnection<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

#[derive(Debug, Clone, Default)]
pub struct FaultProfile {
    /// Probability (0..=100) that a new connection attempt fails immediately with `ConnectionRefused`.
    pub connect_drop_pct: u8,
    /// Probability (0..=100) that an active connection suffers an abrupt mid-stream EOF after
    /// forwarding a frame.
    pub midstream_eof_pct: u8,
    /// Simulated per-frame propagation delay bounds (uses Tokio virtual time under `start_paused`).
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
}

enum NetCmd {
    Bind {
        endpoint: String,
        incoming_tx: mpsc::UnboundedSender<SimRpcConnection>,
    },
    Unbind {
        endpoint: String,
    },
    SetPartition {
        endpoint: String,
        partitioned: bool,
    },
    SetFaults {
        endpoint: String,
        profile: FaultProfile,
    },
    DropActiveStreams {
        endpoint: String,
    },
    Connect {
        endpoint: String,
        reply: oneshot::Sender<io::Result<DuplexStream>>,
    },
}

struct BoundEndpoint {
    incoming_tx: mpsc::UnboundedSender<SimRpcConnection>,
    kill_tx: watch::Sender<u64>,
}

/// Handle to the simulated network coordinator actor.
#[derive(Clone)]
pub struct SimNetwork {
    tx: mpsc::UnboundedSender<NetCmd>,
}

impl SimNetwork {
    pub fn start(seed: u64) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<NetCmd>();
        tokio::spawn(async move {
            let mut rng = SimRng::new(seed);
            let mut endpoints: BTreeMap<String, BoundEndpoint> = BTreeMap::new();
            let mut partitioned: BTreeSet<String> = BTreeSet::new();
            let mut faults: BTreeMap<String, FaultProfile> = BTreeMap::new();

            while let Some(cmd) = rx.recv().await {
                match cmd {
                    NetCmd::Bind {
                        endpoint,
                        incoming_tx,
                    } => {
                        let (kill_tx, _) = watch::channel(0_u64);
                        endpoints.insert(endpoint, BoundEndpoint { incoming_tx, kill_tx });
                    }
                    NetCmd::Unbind { endpoint } => {
                        if let Some(bound) = endpoints.remove(&endpoint) {
                            let next = *bound.kill_tx.borrow() + 1;
                            let _ = bound.kill_tx.send(next);
                        }
                    }
                    NetCmd::SetPartition {
                        endpoint,
                        partitioned: is_part,
                    } => {
                        if is_part {
                            partitioned.insert(endpoint.clone());
                            if let Some(bound) = endpoints.get(&endpoint) {
                                let next = *bound.kill_tx.borrow() + 1;
                                let _ = bound.kill_tx.send(next);
                            }
                        } else {
                            partitioned.remove(&endpoint);
                        }
                    }
                    NetCmd::SetFaults { endpoint, profile } => {
                        faults.insert(endpoint, profile);
                    }
                    NetCmd::DropActiveStreams { endpoint } => {
                        if let Some(bound) = endpoints.get(&endpoint) {
                            let next = *bound.kill_tx.borrow() + 1;
                            let _ = bound.kill_tx.send(next);
                        }
                    }
                    NetCmd::Connect { endpoint, reply } => {
                        if partitioned.contains(&endpoint) {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("sim network partition on {endpoint}"),
                            )));
                            continue;
                        }
                        let Some(bound) = endpoints.get(&endpoint) else {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("sim endpoint {endpoint} is offline"),
                            )));
                            continue;
                        };
                        let profile = faults.get(&endpoint).cloned().unwrap_or_default();
                        if rng.chance(profile.connect_drop_pct) {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("sim nemesis dropped connect to {endpoint}"),
                            )));
                            continue;
                        }

                        // Wire client <-> fault-proxy <-> server using in-memory duplex pipes.
                        let (client_end, proxy_client) = tokio::io::duplex(64 * 1024);
                        let (proxy_server, server_end) = tokio::io::duplex(64 * 1024);
                        let (srv_r, srv_w) = tokio::io::split(server_end);
                        let server_conn =
                            StreamRpcConnection::new(PeerIdentity::StdioBridge, srv_r, srv_w);
                        if bound.incoming_tx.send(server_conn).is_err() {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                format!("sim listener for {endpoint} closed"),
                            )));
                            continue;
                        }

                        let kill_rx = bound.kill_tx.subscribe();
                        let proxy_rng = rng.fork();
                        tokio::spawn(run_fault_proxy(
                            proxy_client,
                            proxy_server,
                            profile,
                            proxy_rng,
                            kill_rx,
                        ));

                        let _ = reply.send(Ok(client_end));
                    }
                }
            }
        });
        Self { tx }
    }

    pub fn bind(&self, endpoint: impl Into<String>) -> mpsc::UnboundedReceiver<SimRpcConnection> {
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let _ = self.tx.send(NetCmd::Bind {
            endpoint: endpoint.into(),
            incoming_tx,
        });
        incoming_rx
    }

    pub fn unbind(&self, endpoint: impl Into<String>) {
        let _ = self.tx.send(NetCmd::Unbind {
            endpoint: endpoint.into(),
        });
    }

    pub fn set_partition(&self, endpoint: impl Into<String>, partitioned: bool) {
        let _ = self.tx.send(NetCmd::SetPartition {
            endpoint: endpoint.into(),
            partitioned,
        });
    }

    pub fn set_faults(&self, endpoint: impl Into<String>, profile: FaultProfile) {
        let _ = self.tx.send(NetCmd::SetFaults {
            endpoint: endpoint.into(),
            profile,
        });
    }

    pub fn drop_active_streams(&self, endpoint: impl Into<String>) {
        let _ = self.tx.send(NetCmd::DropActiveStreams {
            endpoint: endpoint.into(),
        });
    }

    pub async fn connect(&self, endpoint: &str) -> io::Result<DuplexStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(NetCmd::Connect {
                endpoint: endpoint.to_owned(),
                reply: reply_tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "sim network actor exited"))?;
        reply_rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "sim network dropped reply"))?
    }

    /// Produces an `ExecStreamOpener` that plugs directly into `c1_cored::exec_client::ExecClient`.
    pub fn exec_stream_opener(&self) -> ExecStreamOpener {
        let net = self.clone();
        Arc::new(move |endpoint: &str| {
            let net = net.clone();
            let ep = endpoint.to_owned();
            Box::pin(async move {
                let stream = net
                    .connect(&ep)
                    .await
                    .map_err(|e| ExecClientError::transport(e.to_string()))?;
                let (r, w) = tokio::io::split(stream);
                let reader: BoxAsyncRead = Box::pin(r);
                let writer: BoxAsyncWrite = Box::pin(w);
                Ok((reader, writer))
            })
        })
    }
}

async fn run_fault_proxy(
    client: DuplexStream,
    server: DuplexStream,
    profile: FaultProfile,
    mut rng: SimRng,
    mut kill_rx: watch::Receiver<u64>,
) {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    let mut c_buf = [0_u8; 8192];
    let mut s_buf = [0_u8; 8192];

    loop {
        tokio::select! {
            biased;
            changed = kill_rx.changed() => {
                let _ = changed;
                break;
            }
            n = cr.read(&mut c_buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(len) => {
                        if profile.max_delay_ms > 0 {
                            let ms = rng.gen_range_u64(profile.min_delay_ms, profile.max_delay_ms);
                            if ms > 0 {
                                tokio::time::sleep(Duration::from_millis(ms)).await;
                            }
                        }
                        if sw.write_all(&c_buf[..len]).await.is_err() || sw.flush().await.is_err() {
                            break;
                        }
                        if rng.chance(profile.midstream_eof_pct) {
                            break;
                        }
                    }
                }
            }
            n = sr.read(&mut s_buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(len) => {
                        if profile.max_delay_ms > 0 {
                            let ms = rng.gen_range_u64(profile.min_delay_ms, profile.max_delay_ms);
                            if ms > 0 {
                                tokio::time::sleep(Duration::from_millis(ms)).await;
                            }
                        }
                        if cw.write_all(&s_buf[..len]).await.is_err() || cw.flush().await.is_err() {
                            break;
                        }
                        if rng.chance(profile.midstream_eof_pct) {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = cw.shutdown().await;
    let _ = sw.shutdown().await;
}
