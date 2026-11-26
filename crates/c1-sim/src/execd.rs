//! In-process simulated `c1-execd` node running the REAL `RegistryActor`, REAL
//! `c1_execd::handle_client`, and REAL Ed25519 `TicketVerifier` over `SimNetwork`,
//! backed by a lock-free actor-based `SimJobSpawner` with deterministic crash/restart
//! (`executorGeneration` bump) support.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use c1_cored::exec_client::ExecClient;
use c1_execd::handle_client;
use c1_execd::jobs::{JobProcessSpawner, RegistryActor, RegistryCmd, SharedVerifier, SimulatedJobSpec};
use c1_execd::sandbox::{SandboxContext, SandboxError};
use c1_execd::security::TicketVerifier;
use c1_proto::clock::{AtomicClock, Clock};
use c1_proto::identity::{ComponentKeypair, ComponentPublicKey};
use c1_proto::ticket::TicketSigner;
use tokio::sync::{mpsc, oneshot, watch};

use crate::network::SimNetwork;

/// Deterministic behavior script for simulated child processes.
#[derive(Debug, Clone)]
pub enum SimJobScript {
    /// Emits `chunks` separated by `chunk_delay_ms`, then exits with `exit_code`.
    EmitAndExit {
        chunks: Vec<String>,
        chunk_delay_ms: u64,
        exit_code: i32,
    },
    /// Emits `initial_output` then stays running until cancelled or executor crashes/restarts.
    RunUntilCancelled { initial_output: String },
}

enum SpawnerCmd {
    Register {
        job_id: String,
        cancel_tx: oneshot::Sender<()>,
    },
    Cancel {
        job_id: String,
    },
    KillAll,
}

/// Lock-free actor-based simulated process spawner for `RegistryActor`.
#[derive(Clone)]
pub struct SimJobSpawner {
    next_pid: Arc<AtomicU32>,
    ctrl_tx: mpsc::UnboundedSender<SpawnerCmd>,
    default_script: SimJobScript,
}

impl SimJobSpawner {
    pub fn new(default_script: SimJobScript) -> Self {
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<SpawnerCmd>();
        tokio::spawn(async move {
            let mut active: BTreeMap<String, oneshot::Sender<()>> = BTreeMap::new();
            while let Some(cmd) = ctrl_rx.recv().await {
                match cmd {
                    SpawnerCmd::Register { job_id, cancel_tx } => {
                        active.insert(job_id, cancel_tx);
                    }
                    SpawnerCmd::Cancel { job_id } => {
                        if let Some(tx) = active.remove(&job_id) {
                            let _ = tx.send(());
                        }
                    }
                    SpawnerCmd::KillAll => {
                        active.clear();
                    }
                }
            }
        });
        Self {
            next_pid: Arc::new(AtomicU32::new(50_000)),
            ctrl_tx,
            default_script,
        }
    }

    pub fn kill_all_running(&self) {
        let _ = self.ctrl_tx.send(SpawnerCmd::KillAll);
    }

    fn script_for_command(&self, command: &str) -> SimJobScript {
        if command.contains("SIM_HANG") {
            SimJobScript::RunUntilCancelled {
                initial_output: format!("started:{command}\n"),
            }
        } else if command.contains("SIM_FAIL") {
            SimJobScript::EmitAndExit {
                chunks: vec![format!("err:{command}\n")],
                chunk_delay_ms: 1,
                exit_code: 42,
            }
        } else {
            self.default_script.clone()
        }
    }
}

impl JobProcessSpawner for SimJobSpawner {
    fn spawn_job(&self, spec: SimulatedJobSpec) -> Result<u32, SandboxError> {
        let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
        let script = self.script_for_command(&spec.command);
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let _ = self.ctrl_tx.send(SpawnerCmd::Register {
            job_id: spec.job_id.clone(),
            cancel_tx,
        });

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&spec.log_path)
            .map_err(|e| SandboxError::plain("start_failed", format!("open sim log: {e}")))?;

        tokio::spawn(async move {
            let mut total_bytes: u64 = 0;
            match script {
                SimJobScript::EmitAndExit {
                    chunks,
                    chunk_delay_ms,
                    exit_code,
                } => {
                    for chunk in chunks {
                        if chunk_delay_ms > 0 {
                            tokio::select! {
                                biased;
                                _ = &mut cancel_rx => {
                                    let _ = spec.notify_tx.send(RegistryCmd::InternalExited {
                                        job_id: spec.job_id,
                                        exit_code: None,
                                        signal: Some(15),
                                        timed_out: false,
                                    }).await;
                                    return;
                                }
                                () = tokio::time::sleep(Duration::from_millis(chunk_delay_ms)) => {}
                            }
                        }
                        if file.write_all(chunk.as_bytes()).is_ok() {
                            let _ = file.flush();
                            total_bytes = total_bytes
                                .saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
                            let _ = spec
                                .notify_tx
                                .send(RegistryCmd::InternalBytesWritten {
                                    job_id: spec.job_id.clone(),
                                    bytes_written: total_bytes,
                                    truncated: false,
                                })
                                .await;
                        }
                    }
                    let _ = spec
                        .notify_tx
                        .send(RegistryCmd::InternalExited {
                            job_id: spec.job_id,
                            exit_code: Some(exit_code),
                            signal: None,
                            timed_out: false,
                        })
                        .await;
                }
                SimJobScript::RunUntilCancelled { initial_output } => {
                    if !initial_output.is_empty() && file.write_all(initial_output.as_bytes()).is_ok()
                    {
                        let _ = file.flush();
                        total_bytes =
                            u64::try_from(initial_output.len()).unwrap_or(0);
                        let _ = spec
                            .notify_tx
                            .send(RegistryCmd::InternalBytesWritten {
                                job_id: spec.job_id.clone(),
                                bytes_written: total_bytes,
                                truncated: false,
                            })
                            .await;
                    }
                    // Wait until cancelled or dropped on simulated executor crash.
                    if cancel_rx.await.is_ok() {
                        let _ = spec
                            .notify_tx
                            .send(RegistryCmd::InternalExited {
                                job_id: spec.job_id,
                                exit_code: None,
                                signal: Some(15),
                                timed_out: false,
                            })
                            .await;
                    }
                }
            }
        });

        Ok(pid)
    }

    fn cancel_job(&self, job_id: &str, _pid: u32) {
        let _ = self.ctrl_tx.send(SpawnerCmd::Cancel {
            job_id: job_id.to_owned(),
        });
    }
}

/// In-process simulated `c1-execd` daemon serving over `SimNetwork`.
pub struct SimExecdNode {
    pub endpoint: String,
    pub executor_id: String,
    pub generation: String,
    pub state_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub core_pubkey: ComponentPublicKey,
    pub executor_pubkey: String,
    clock: Arc<AtomicClock>,
    net: SimNetwork,
    spawner: SimJobSpawner,
    shutdown_tx: watch::Sender<bool>,
    registry_tx: mpsc::Sender<RegistryCmd>,
    generation_seq: u64,
}

impl SimExecdNode {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        net: SimNetwork,
        clock: Arc<AtomicClock>,
        endpoint: impl Into<String>,
        executor_id: impl Into<String>,
        state_dir: PathBuf,
        workspace_root: PathBuf,
        core_pubkey: ComponentPublicKey,
        default_script: SimJobScript,
    ) -> Result<Self, String> {
        let endpoint = endpoint.into();
        let executor_id = executor_id.into();
        std::fs::create_dir_all(&state_dir)
            .map_err(|e| format!("create sim execd state_dir: {e}"))?;
        std::fs::create_dir_all(&workspace_root)
            .map_err(|e| format!("create sim execd workspace: {e}"))?;
        let canonical_ws =
            std::fs::canonicalize(&workspace_root).unwrap_or_else(|_| workspace_root.clone());
        let exec_kp = ComponentKeypair::from_seed([0x42_u8; 32]);
        let executor_pubkey = exec_kp.public_key().to_hex();

        let generation_seq = 1_u64;
        let generation = format!("sim-gen-{executor_id}-{generation_seq}");
        let spawner = SimJobSpawner::new(default_script);
        let (shutdown_tx, registry_tx) = spawn_execd_instance(
            &net,
            Arc::clone(&clock),
            &endpoint,
            &executor_id,
            &generation,
            &state_dir,
            &canonical_ws,
            core_pubkey,
            &executor_pubkey,
            spawner.clone(),
        )?;

        Ok(Self {
            endpoint,
            executor_id,
            generation,
            state_dir,
            workspace_root: canonical_ws,
            core_pubkey,
            executor_pubkey,
            clock,
            net,
            spawner,
            shutdown_tx,
            registry_tx,
            generation_seq,
        })
    }

    /// Simulates an abrupt executor crash + restart with a brand-new `generation`.
    /// Any previously running job persisted in `jobs.json` MUST transition to
    /// `JobState::LostOnExecutorRestart` upon reopen (never silently replayed!).
    pub fn crash_and_restart(&mut self) -> Result<String, String> {
        // 1. Abruptly drop all network connections, stop accept loop, and abandon running jobs.
        self.net.unbind(&self.endpoint);
        let _ = self.shutdown_tx.send(true);
        self.spawner.kill_all_running();

        // 2. Boot a fresh `RegistryActor` against the same `state_dir` with `generation + 1`.
        self.generation_seq = self.generation_seq.saturating_add(1);
        self.generation = format!("sim-gen-{}-{}", self.executor_id, self.generation_seq);
        let (shutdown_tx, registry_tx) = spawn_execd_instance(
            &self.net,
            Arc::clone(&self.clock),
            &self.endpoint,
            &self.executor_id,
            &self.generation,
            &self.state_dir,
            &self.workspace_root,
            self.core_pubkey,
            &self.executor_pubkey,
            self.spawner.clone(),
        )?;
        self.shutdown_tx = shutdown_tx;
        self.registry_tx = registry_tx;
        Ok(self.generation.clone())
    }

    pub fn registry_sender(&self) -> mpsc::Sender<RegistryCmd> {
        self.registry_tx.clone()
    }

    pub fn create_client(&self, keypair: ComponentKeypair) -> ExecClient {
        ExecClient::with_stream_opener(
            self.endpoint.clone(),
            TicketSigner::new(keypair),
            self.net.exec_stream_opener(),
        )
    }

    pub fn shutdown(&self) {
        self.net.unbind(&self.endpoint);
        let _ = self.shutdown_tx.send(true);
        self.spawner.kill_all_running();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_execd_instance(
    net: &SimNetwork,
    clock: Arc<AtomicClock>,
    endpoint: &str,
    executor_id: &str,
    generation: &str,
    state_dir: &Path,
    workspace_root: &Path,
    core_pubkey: ComponentPublicKey,
    executor_pubkey: &str,
    spawner: SimJobSpawner,
) -> Result<(watch::Sender<bool>, mpsc::Sender<RegistryCmd>), String> {
    let clock_dyn: Arc<dyn Clock> = clock;
    let spawner_dyn: Arc<dyn JobProcessSpawner> = Arc::new(spawner);
    let (actor, registry_tx) = RegistryActor::open_with_sim_hooks(
        state_dir.to_path_buf(),
        workspace_root.to_path_buf(),
        state_dir.join("sim.sock"),
        generation.to_owned(),
        clock_dyn,
        spawner_dyn,
    )?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut actor_shutdown_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = actor_shutdown_rx.changed() => {}
            () = actor.run() => {}
        }
    });

    let mut incoming_rx = net.bind(endpoint);
    let verifier: SharedVerifier = Arc::new(TicketVerifier::new(
        core_pubkey,
        executor_id.to_owned(),
        generation.to_owned(),
        workspace_root.display().to_string(),
    ));
    let sandbox_ctx = Arc::new(SandboxContext::new(
        workspace_root.to_path_buf(),
        state_dir.to_path_buf(),
        state_dir.join("sim.sock"),
    ));
    let exec_id_arc: Arc<str> = Arc::from(executor_id);
    let gen_arc: Arc<str> = Arc::from(generation);
    let ws_arc = Arc::new(workspace_root.to_path_buf());
    let backend_arc: Arc<str> = Arc::from("sim");
    let pubkey_arc: Arc<str> = Arc::from(executor_pubkey);
    let reg_for_accept = registry_tx.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                conn_opt = incoming_rx.recv() => {
                    let Some(conn) = conn_opt else { break; };
                    let reg = reg_for_accept.clone();
                    let ver = Arc::clone(&verifier);
                    let ctx = Arc::clone(&sandbox_ctx);
                    let eid = Arc::clone(&exec_id_arc);
                    let generation_clone = Arc::clone(&gen_arc);
                    let ws = Arc::clone(&ws_arc);
                    let backend = Arc::clone(&backend_arc);
                    let pk = Arc::clone(&pubkey_arc);
                    tokio::spawn(async move {
                        handle_client(conn, reg, ver, ctx, eid, generation_clone, ws, backend, pk).await;
                    });
                }
            }
        }
    });

    Ok((shutdown_tx, registry_tx))
}
