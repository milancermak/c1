use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

use c1_proto::clock::{Clock, system_clock};
use c1_proto::exec::{
    CapabilityDenied, JobRecord, JobState, SandboxCapabilities, SandboxTier,
};

use crate::proxy::{EgressProxyHandle, ProxyNetworkOverrides, ViolationReporter};
use crate::sandbox::{SandboxContext, SandboxError, prepare_job_command_with_reporter};

/// Hard disk spill cap per job so runaway output cannot fill disk or RAM.
const MAX_SPILL_BYTES: u64 = 64 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 16 * 1024;

pub const DEFAULT_JOB_TIMEOUT_MS: u64 = 300_000;
pub const MIN_JOB_TIMEOUT_MS: u64 = 1_000;
pub const MAX_JOB_TIMEOUT_MS: u64 = 3_600_000;

pub fn validate_timeout_ms(timeout_ms: Option<u64>) -> Result<u64, SandboxError> {
    let effective = timeout_ms.unwrap_or(DEFAULT_JOB_TIMEOUT_MS);
    if !(MIN_JOB_TIMEOUT_MS..=MAX_JOB_TIMEOUT_MS).contains(&effective) {
        return Err(SandboxError::plain(
            "invalid_request",
            format!(
                "timeout_ms {effective} out of allowed range {MIN_JOB_TIMEOUT_MS}..={MAX_JOB_TIMEOUT_MS}"
            ),
        ));
    }
    Ok(effective)
}

#[derive(Debug)]
pub struct JobSubscription {
    pub log_path: PathBuf,
    pub progress_rx: watch::Receiver<JobProgress>,
}

#[derive(Debug, Clone)]
pub struct JobProgress {
    pub bytes_written: u64,
    pub state: JobState,
}

pub enum RegistryCmd {
    StartJob {
        project_id: String,
        epoch: u64,
        idempotency_key: String,
        command: String,
        cwd: PathBuf,
        sandbox: SandboxTier,
        timeout_ms: Option<u64>,
        allow_sensitive: bool,
        capabilities: Option<Box<SandboxCapabilities>>,
        reply: oneshot::Sender<Result<(JobRecord, bool), SandboxError>>,
    },
    AttachJob {
        job_id: String,
        epoch: u64,
        reply: oneshot::Sender<Result<JobSubscription, String>>,
    },
    GetStatus {
        job_id: String,
        reply: oneshot::Sender<Result<JobRecord, String>>,
    },
    CancelJob {
        job_id: String,
        epoch: u64,
        reply: oneshot::Sender<Result<(JobState, bool), String>>,
    },
    InternalBytesWritten {
        job_id: String,
        bytes_written: u64,
        truncated: bool,
    },
    InternalCapabilityViolation {
        job_id: String,
        denied: CapabilityDenied,
    },
    InternalExited {
        job_id: String,
        exit_code: Option<i32>,
        signal: Option<i32>,
        timed_out: bool,
    },
}

/// Specification handed to an injectable `JobProcessSpawner` for deterministic simulation testing.
#[derive(Debug, Clone)]
pub struct SimulatedJobSpec {
    pub job_id: String,
    pub project_id: String,
    pub command: String,
    pub cwd: PathBuf,
    pub sandbox: SandboxTier,
    pub timeout_ms: u64,
    pub log_path: PathBuf,
    pub notify_tx: mpsc::Sender<RegistryCmd>,
}

/// Optional job-process spawner seam allowing `c1-sim` to run `RegistryActor` deterministically
/// without spawning OS child processes or signalling real process groups.
pub trait JobProcessSpawner: Send + Sync + 'static {
    fn spawn_job(&self, spec: SimulatedJobSpec) -> Result<u32, SandboxError>;
    fn cancel_job(&self, job_id: &str, pid: u32);
}

struct LiveJob {
    record: JobRecord,
    log_path: PathBuf,
    progress_tx: watch::Sender<JobProgress>,
}

pub struct RegistryActor {
    state_dir: PathBuf,
    logs_dir: PathBuf,
    sandbox_ctx: SandboxContext,
    generation: String,
    clock: Arc<dyn Clock>,
    spawner: Option<Arc<dyn JobProcessSpawner>>,
    jobs: HashMap<String, LiveJob>,
    idempotency: HashMap<(String, String), String>,
    cmd_tx: mpsc::Sender<RegistryCmd>,
    cmd_rx: mpsc::Receiver<RegistryCmd>,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

impl RegistryActor {
    pub fn open(
        state_dir: PathBuf,
        workspace_root: PathBuf,
        socket_path: PathBuf,
        generation: String,
    ) -> Result<(Self, mpsc::Sender<RegistryCmd>), String> {
        Self::open_with_proxy_overrides(state_dir, workspace_root, socket_path, generation, None)
    }

    pub fn open_with_proxy_overrides(
        state_dir: PathBuf,
        workspace_root: PathBuf,
        socket_path: PathBuf,
        generation: String,
        proxy_overrides: Option<ProxyNetworkOverrides>,
    ) -> Result<(Self, mpsc::Sender<RegistryCmd>), String> {
        Self::open_internal(
            state_dir,
            workspace_root,
            socket_path,
            generation,
            proxy_overrides,
            system_clock(),
            None,
        )
    }

    /// Opens `RegistryActor` with an injected deterministic `Clock` and `JobProcessSpawner`
    /// while preserving 100% of job persistence, epoch fencing, idempotency, and restart recovery.
    pub fn open_with_sim_hooks(
        state_dir: PathBuf,
        workspace_root: PathBuf,
        socket_path: PathBuf,
        generation: String,
        clock: Arc<dyn Clock>,
        spawner: Arc<dyn JobProcessSpawner>,
    ) -> Result<(Self, mpsc::Sender<RegistryCmd>), String> {
        Self::open_internal(
            state_dir,
            workspace_root,
            socket_path,
            generation,
            None,
            clock,
            Some(spawner),
        )
    }

    fn open_internal(
        state_dir: PathBuf,
        workspace_root: PathBuf,
        socket_path: PathBuf,
        generation: String,
        proxy_overrides: Option<ProxyNetworkOverrides>,
        clock: Arc<dyn Clock>,
        spawner: Option<Arc<dyn JobProcessSpawner>>,
    ) -> Result<(Self, mpsc::Sender<RegistryCmd>), String> {
        let logs_dir = state_dir.join("logs");
        std::fs::create_dir_all(&logs_dir)
            .map_err(|err| format!("failed to create logs dir: {err}"))?;
        let canonical_state_dir =
            std::fs::canonicalize(&state_dir).unwrap_or_else(|_| state_dir.clone());
        let canonical_workspace_root =
            std::fs::canonicalize(&workspace_root).unwrap_or(workspace_root);
        let mut sandbox_ctx = SandboxContext::new(
            canonical_workspace_root,
            canonical_state_dir.clone(),
            socket_path,
        );
        if let Some(overrides) = proxy_overrides {
            sandbox_ctx = sandbox_ctx.with_proxy_overrides(overrides);
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let mut jobs = HashMap::new();
        let mut idempotency = HashMap::new();

        let tmp_state_file = state_dir.join("jobs.json.tmp");
        if tmp_state_file.exists() {
            let _ = std::fs::remove_file(&tmp_state_file);
        }

        let state_file = state_dir.join("jobs.json");
        let mut dirty = false;
        if state_file.exists() {
            let raw = std::fs::read_to_string(&state_file)
                .map_err(|err| format!("failed to read jobs.json: {err}"))?;
            let stored: Vec<JobRecord> = serde_json::from_str(&raw)
                .map_err(|err| format!("corrupt jobs.json: {err}"))?;
            for mut record in stored {
                if matches!(record.state, JobState::Running { .. }) {
                    // Honest uncertainty: any process left running across an executor crash/restart
                    // belongs to an older generation and is NEVER silently replayed.
                    record.state = JobState::LostOnExecutorRestart {
                        prior_generation: record.generation.clone(),
                    };
                    dirty = true;
                }
                let log_path = logs_dir.join(format!("{}.log", record.job_id));
                let (progress_tx, _) = watch::channel(JobProgress {
                    bytes_written: record.bytes_written,
                    state: record.state.clone(),
                });
                idempotency.insert(
                    (record.project_id.clone(), record.idempotency_key.clone()),
                    record.job_id.clone(),
                );
                jobs.insert(
                    record.job_id.clone(),
                    LiveJob {
                        record,
                        log_path,
                        progress_tx,
                    },
                );
            }
        }

        let actor = Self {
            state_dir: canonical_state_dir,
            logs_dir,
            sandbox_ctx,
            generation,
            clock,
            spawner,
            jobs,
            idempotency,
            cmd_tx: cmd_tx.clone(),
            cmd_rx,
        };
        if dirty {
            actor.persist_sync()?;
        }
        Ok((actor, cmd_tx))
    }

    pub async fn run(mut self) {
        while let Some(cmd) = self.cmd_rx.recv().await {
            match cmd {
                RegistryCmd::StartJob {
                    project_id,
                    epoch,
                    idempotency_key,
                    command,
                    cwd,
                    sandbox,
                    timeout_ms,
                    allow_sensitive,
                    capabilities,
                    reply,
                } => {
                    let result = self
                        .handle_start(
                            project_id,
                            epoch,
                            idempotency_key,
                            command,
                            cwd,
                            sandbox,
                            timeout_ms,
                            allow_sensitive,
                            capabilities.as_deref(),
                        )
                        .await;
                    let _ = reply.send(result);
                }
                RegistryCmd::AttachJob {
                    job_id,
                    epoch,
                    reply,
                } => {
                    let result = self.handle_attach(&job_id, epoch);
                    let _ = reply.send(result);
                }
                RegistryCmd::GetStatus { job_id, reply } => {
                    let result = self
                        .jobs
                        .get(&job_id)
                        .map(|entry| entry.record.clone())
                        .ok_or_else(|| format!("unknown job_id {job_id}"));
                    let _ = reply.send(result);
                }
                RegistryCmd::CancelJob {
                    job_id,
                    epoch,
                    reply,
                } => {
                    let result = self.handle_cancel(&job_id, epoch);
                    let _ = reply.send(result);
                }
                RegistryCmd::InternalBytesWritten {
                    job_id,
                    bytes_written,
                    truncated,
                } => {
                    if let Some(entry) = self.jobs.get_mut(&job_id) {
                        entry.record.bytes_written = bytes_written;
                        entry.record.truncated = truncated;
                        // `send_replace` updates stored progress even when zero clients are attached yet.
                        entry.progress_tx.send_replace(JobProgress {
                            bytes_written,
                            state: entry.record.state.clone(),
                        });
                    }
                }
                RegistryCmd::InternalCapabilityViolation { job_id, denied } => {
                    if let Some(entry) = self.jobs.get_mut(&job_id) {
                        let exists = entry
                            .record
                            .capability_violations
                            .iter()
                            .any(|v| v.kind == denied.kind && v.target == denied.target);
                        if !exists && entry.record.capability_violations.len() < 64 {
                            entry.record.capability_violations.push(denied);
                            let _ = self.persist_sync();
                        }
                    }
                }
                RegistryCmd::InternalExited {
                    job_id,
                    exit_code,
                    signal,
                    timed_out,
                } => {
                    if let Some(entry) = self.jobs.get_mut(&job_id) {
                        entry.record.timed_out = timed_out;
                        entry.record.state = JobState::Exited {
                            exit_code,
                            signal,
                            finished_at_ms: self.clock.now_unix_ms(),
                        };
                        entry.progress_tx.send_replace(JobProgress {
                            bytes_written: entry.record.bytes_written,
                            state: entry.record.state.clone(),
                        });
                        let _ = self.persist_sync();
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_start(
        &mut self,
        project_id: String,
        epoch: u64,
        idempotency_key: String,
        command: String,
        cwd: PathBuf,
        sandbox: SandboxTier,
        timeout_ms: Option<u64>,
        allow_sensitive: bool,
        capabilities: Option<&SandboxCapabilities>,
    ) -> Result<(JobRecord, bool), SandboxError> {
        let key = (project_id.clone(), idempotency_key.clone());
        if let Some(existing_id) = self.idempotency.get(&key)
            && let Some(existing) = self.jobs.get(existing_id)
        {
            return Ok((existing.record.clone(), true));
        }

        let effective_timeout_ms = validate_timeout_ms(timeout_ms)?;
        let job_id = format!("job_{}", Uuid::now_v7());
        let log_path = self.logs_dir.join(format!("{job_id}.log"));

        if let Some(ref spawner) = self.spawner {
            let pid = spawner.spawn_job(SimulatedJobSpec {
                job_id: job_id.clone(),
                project_id: project_id.clone(),
                command: command.clone(),
                cwd: cwd.clone(),
                sandbox,
                timeout_ms: effective_timeout_ms,
                log_path: log_path.clone(),
                notify_tx: self.cmd_tx.clone(),
            })?;
            let record = JobRecord {
                job_id: job_id.clone(),
                project_id: project_id.clone(),
                idempotency_key: idempotency_key.clone(),
                generation: self.generation.clone(),
                owner_epoch: epoch,
                command,
                cwd: cwd.display().to_string(),
                sandbox,
                started_at_ms: self.clock.now_unix_ms(),
                bytes_written: 0,
                truncated: false,
                cancel_requested: false,
                timed_out: false,
                capability_violations: Vec::new(),
                state: JobState::Running { pid },
            };
            let (progress_tx, _) = watch::channel(JobProgress {
                bytes_written: 0,
                state: record.state.clone(),
            });
            self.idempotency.insert(key, job_id.clone());
            self.jobs.insert(
                job_id,
                LiveJob {
                    record: record.clone(),
                    log_path,
                    progress_tx,
                },
            );
            self.persist_sync()
                .map_err(|err| SandboxError::plain("start_failed", err))?;
            return Ok((record, false));
        }

        let rlimits = c1_sys::resolve_default_job_rlimits().map_err(|err| {
            SandboxError::plain("start_failed", format!("failed to resolve rlimits: {err}"))
        })?;

        let mut prepared = prepare_job_command_with_reporter(
            &self.sandbox_ctx,
            &job_id,
            &command,
            &cwd,
            sandbox,
            allow_sensitive,
            capabilities,
            ViolationReporter::Registry {
                job_id: job_id.clone(),
                tx: self.cmd_tx.clone(),
            },
        )?;
        c1_sys::apply_pre_exec_rlimits(prepared.command.as_std_mut(), rlimits);

        let log_file = match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .await
        {
            Ok(f) => f,
            Err(err) => {
                if let Some(proxy) = prepared.proxy_handle {
                    proxy.shutdown().await;
                }
                if let Some(dir) = prepared.job_tmp_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(SandboxError::plain(
                    "start_failed",
                    format!("failed to open job log file: {err}"),
                ));
            }
        };

        let mut child = match prepared.command.spawn() {
            Ok(child) => child,
            Err(err) => {
                if let Some(proxy) = prepared.proxy_handle {
                    proxy.shutdown().await;
                }
                if let Some(dir) = prepared.job_tmp_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(SandboxError::plain(
                    "start_failed",
                    format!("failed to spawn process: {err}"),
                ));
            }
        };
        let pid = match child.id() {
            Some(pid) => pid,
            None => {
                let _ = child.kill().await;
                if let Some(proxy) = prepared.proxy_handle {
                    proxy.shutdown().await;
                }
                if let Some(dir) = prepared.job_tmp_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(SandboxError::plain(
                    "start_failed",
                    "spawned process had no pid",
                ));
            }
        };
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let record = JobRecord {
            job_id: job_id.clone(),
            project_id: project_id.clone(),
            idempotency_key: idempotency_key.clone(),
            generation: self.generation.clone(),
            owner_epoch: epoch,
            command,
            cwd: cwd.display().to_string(),
            sandbox,
            started_at_ms: self.clock.now_unix_ms(),
            bytes_written: 0,
            truncated: false,
            cancel_requested: false,
            timed_out: false,
            capability_violations: Vec::new(),
            state: JobState::Running { pid },
        };

        let (progress_tx, _) = watch::channel(JobProgress {
            bytes_written: 0,
            state: record.state.clone(),
        });

        self.idempotency.insert(key, job_id.clone());
        self.jobs.insert(
            job_id.clone(),
            LiveJob {
                record: record.clone(),
                log_path,
                progress_tx,
            },
        );
        self.persist_sync()
            .map_err(|err| SandboxError::plain("start_failed", err))?;

        let notify_tx = self.cmd_tx.clone();
        tokio::spawn(pump_job(
            job_id,
            pid,
            effective_timeout_ms,
            prepared.job_tmp_dir,
            prepared.proxy_handle,
            child,
            stdout,
            stderr,
            log_file,
            notify_tx,
        ));

        Ok((record, false))
    }

    fn handle_attach(&mut self, job_id: &str, epoch: u64) -> Result<JobSubscription, String> {
        let (updated, subscription) = {
            let entry = self
                .jobs
                .get_mut(job_id)
                .ok_or_else(|| format!("unknown job_id {job_id}"))?;
            if epoch < entry.record.owner_epoch {
                return Err(format!(
                    "stale epoch {epoch} (current owner epoch is {})",
                    entry.record.owner_epoch
                ));
            }
            let updated = epoch > entry.record.owner_epoch;
            if updated {
                entry.record.owner_epoch = epoch;
            }
            (
                updated,
                JobSubscription {
                    log_path: entry.log_path.clone(),
                    progress_rx: entry.progress_tx.subscribe(),
                },
            )
        };
        if updated {
            let _ = self.persist_sync();
        }
        Ok(subscription)
    }

    fn handle_cancel(&mut self, job_id: &str, epoch: u64) -> Result<(JobState, bool), String> {
        let entry = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| format!("unknown job_id {job_id}"))?;
        if epoch < entry.record.owner_epoch {
            return Err(format!(
                "stale epoch {epoch} (current owner epoch is {})",
                entry.record.owner_epoch
            ));
        }
        entry.record.owner_epoch = epoch;
        entry.record.cancel_requested = true;
        let state = entry.record.state.clone();
        let mut progress_rx = entry.progress_tx.subscribe();
        let _ = self.persist_sync();

        if let JobState::Running { pid } = state {
            if let Some(ref spawner) = self.spawner {
                spawner.cancel_job(job_id, pid);
            } else if let Ok(raw_pid) = i32::try_from(pid)
                && let Some(pgid) = Pid::from_raw(raw_pid)
            {
                let _ = kill_process_group(pgid, Signal::TERM);
                tokio::spawn(async move {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    loop {
                        if !matches!(progress_rx.borrow().state, JobState::Running { .. }) {
                            break;
                        }
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(remaining, progress_rx.changed()).await {
                            Ok(Ok(())) => continue,
                            Ok(Err(_)) | Err(_) => break,
                        }
                    }
                    // Even if the direct child exited promptly on SIGTERM, ensure no grandchild
                    // trapping SIGTERM remains alive in the process group.
                    while test_kill_process_group(pgid).is_ok() {
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            let _ = kill_process_group(pgid, Signal::KILL);
                            break;
                        }
                        tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
                    }
                });
            }
        }
        Ok((state, true))
    }

    fn persist_sync(&self) -> Result<(), String> {
        let snapshot: Vec<&JobRecord> = self.jobs.values().map(|e| &e.record).collect();
        let json = serde_json::to_vec_pretty(&snapshot)
            .map_err(|err| format!("failed to serialize jobs.json: {err}"))?;
        let tmp_path = self.state_dir.join("jobs.json.tmp");
        let final_path = self.state_dir.join("jobs.json");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|err| format!("failed to create tmp jobs file: {err}"))?;
            std::io::Write::write_all(&mut f, &json)
                .map_err(|err| format!("failed to write tmp jobs file: {err}"))?;
            f.sync_all()
                .map_err(|err| format!("failed to fsync tmp jobs file: {err}"))?;
        }
        std::fs::rename(&tmp_path, &final_path)
            .map_err(|err| format!("failed to rename jobs.json: {err}"))?;
        if let Ok(dir) = std::fs::File::open(&self.state_dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

async fn terminate_pgid_and_reap(
    pid: u32,
    child: &mut tokio::process::Child,
) -> Option<std::process::ExitStatus> {
    if let Ok(raw_pid) = i32::try_from(pid)
        && let Some(pgid) = Pid::from_raw(raw_pid)
    {
        let grace_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let _ = kill_process_group(pgid, Signal::TERM);
        let status = match tokio::time::timeout_at(grace_deadline, child.wait()).await {
            Ok(Ok(status)) => Some(status),
            Ok(Err(_)) => None,
            Err(_) => {
                let _ = kill_process_group(pgid, Signal::KILL);
                child.wait().await.ok()
            }
        };
        // Even if the direct child exited promptly on SIGTERM, ensure no grandchild
        // trapping SIGTERM remains alive in the process group.
        while test_kill_process_group(pgid).is_ok() {
            let remaining = grace_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                let _ = kill_process_group(pgid, Signal::KILL);
                break;
            }
            tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
        }
        return status;
    }
    let _ = child.kill().await;
    child.wait().await.ok()
}

/// Streams stdout + stderr straight into a bounded disk spill file in fixed 16 KiB chunks,
/// holding O(1) memory regardless of how much output a command emits, and enforces wall-clock
/// job timeout across both streaming and post-EOF wait phases.
#[allow(clippy::too_many_arguments)]
async fn pump_job(
    job_id: String,
    pid: u32,
    timeout_ms: u64,
    job_tmp_dir: Option<PathBuf>,
    proxy_handle: Option<EgressProxyHandle>,
    mut child: tokio::process::Child,
    stdout: Option<tokio::process::ChildStdout>,
    stderr: Option<tokio::process::ChildStderr>,
    mut log_file: File,
    notify_tx: mpsc::Sender<RegistryCmd>,
) {
    let (chunk_tx, mut chunk_rx) = mpsc::channel::<Vec<u8>>(16);

    if let Some(mut out) = stdout {
        let tx = chunk_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; READ_CHUNK_BYTES];
            while let Ok(n) = out.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(mut err_stream) = stderr {
        let tx = chunk_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; READ_CHUNK_BYTES];
            while let Ok(n) = err_stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(chunk_tx);

    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);

    let mut written: u64 = 0;
    let mut truncated = false;
    let mut timed_out = false;

    loop {
        tokio::select! {
            biased;
            () = &mut sleep => {
                timed_out = true;
                break;
            }
            maybe_chunk = chunk_rx.recv() => {
                let Some(chunk) = maybe_chunk else {
                    break;
                };
                if written < MAX_SPILL_BYTES {
                    let remaining = usize::try_from(MAX_SPILL_BYTES - written).unwrap_or(usize::MAX);
                    let slice = if chunk.len() > remaining {
                        truncated = true;
                        &chunk[..remaining]
                    } else {
                        &chunk[..]
                    };
                    if !slice.is_empty() && log_file.write_all(slice).await.is_ok() {
                        let _ = log_file.flush().await;
                        written = written.saturating_add(u64::try_from(slice.len()).unwrap_or(0));
                    }
                } else {
                    truncated = true;
                }
                let _ = notify_tx
                    .send(RegistryCmd::InternalBytesWritten {
                        job_id: job_id.clone(),
                        bytes_written: written,
                        truncated,
                    })
                    .await;
            }
        }
    }

    drop(chunk_rx);
    let status = if timed_out {
        terminate_pgid_and_reap(pid, &mut child).await
    } else {
        tokio::select! {
            biased;
            () = &mut sleep => {
                timed_out = true;
                terminate_pgid_and_reap(pid, &mut child).await
            }
            res = child.wait() => res.ok(),
        }
    };

    if timed_out {
        let diag = format!(
            "\n[c1-execd] job timed out after {timeout_ms}ms; terminated process group\n"
        );
        if written < MAX_SPILL_BYTES {
            let remaining = usize::try_from(MAX_SPILL_BYTES - written).unwrap_or(usize::MAX);
            let bytes = diag.as_bytes();
            let slice = if bytes.len() > remaining {
                truncated = true;
                &bytes[..remaining]
            } else {
                bytes
            };
            if !slice.is_empty() && log_file.write_all(slice).await.is_ok() {
                let _ = log_file.flush().await;
                written = written.saturating_add(u64::try_from(slice.len()).unwrap_or(0));
            }
        }
        let _ = notify_tx
            .send(RegistryCmd::InternalBytesWritten {
                job_id: job_id.clone(),
                bytes_written: written,
                truncated,
            })
            .await;
    }

    let _ = log_file.sync_data().await;
    if let Some(proxy) = proxy_handle {
        proxy.shutdown().await;
    }
    if let Some(dir) = job_tmp_dir {
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
    let exit_code = status.and_then(|s| s.code());
    #[cfg(unix)]
    let signal = {
        use std::os::unix::process::ExitStatusExt;
        status.and_then(|s| s.signal())
    };
    #[cfg(not(unix))]
    let signal = None;

    let _ = notify_tx
        .send(RegistryCmd::InternalExited {
            job_id,
            exit_code,
            signal,
            timed_out,
        })
        .await;
}

pub async fn read_log_range(log_path: &Path, start: u64, end: u64) -> Result<Vec<u8>, String> {
    if end <= start {
        return Ok(Vec::new());
    }
    let mut file = File::open(log_path)
        .await
        .map_err(|err| format!("failed to open job log: {err}"))?;
    file.seek(SeekFrom::Start(start))
        .await
        .map_err(|err| format!("failed to seek job log: {err}"))?;
    let to_read = usize::try_from(end - start).unwrap_or(READ_CHUNK_BYTES);
    let mut buf = vec![0u8; to_read];
    file.read_exact(&mut buf)
        .await
        .map_err(|err| format!("failed to read job log: {err}"))?;
    Ok(buf)
}

pub type SharedVerifier = Arc<crate::security::TicketVerifier>;

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streams_first_chunk_before_sleep_finishes() {
        let dir = std::env::temp_dir().join(format!("c1-execd-stream-{}", Uuid::now_v7()));
        let state_dir = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let canonical_ws = std::fs::canonicalize(&ws).unwrap();
        let (actor, tx) = RegistryActor::open(
            state_dir.clone(),
            canonical_ws.clone(),
            state_dir.join("execd.sock"),
            "gen-1".to_owned(),
        )
        .unwrap();
        tokio::spawn(actor.run());

        let t0 = std::time::Instant::now();
        let (rtx, rrx) = oneshot::channel();
        tx.send(RegistryCmd::StartJob {
            project_id: "p1".to_owned(),
            epoch: 1,
            idempotency_key: "k1".to_owned(),
            command: "/bin/echo STEP_1_STARTED; sleep 2; /bin/echo STEP_2_DONE".to_owned(),
            cwd: canonical_ws,
            sandbox: SandboxTier::WorkspaceWrite,
            timeout_ms: None,
            allow_sensitive: false,
            capabilities: None,
            reply: rtx,
        })
        .await
        .unwrap();
        let (job, _) = rrx.await.unwrap().unwrap();

        // Wait briefly before attaching so the first chunk arrives while receiver_count() == 0.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let (atx, arx) = oneshot::channel();
        tx.send(RegistryCmd::AttachJob {
            job_id: job.job_id.clone(),
            epoch: 1,
            reply: atx,
        })
        .await
        .unwrap();
        let mut sub = arx.await.unwrap().unwrap();

        let mut first_ms = None;
        loop {
            let snap = sub.progress_rx.borrow_and_update().clone();
            if snap.bytes_written > 0 && first_ms.is_none() {
                first_ms = Some(t0.elapsed().as_millis());
                let bytes = read_log_range(&sub.log_path, 0, snap.bytes_written).await.unwrap();
                eprintln!(
                    "first bytes at {}ms: bytes_written={} data={:?}",
                    first_ms.unwrap(),
                    snap.bytes_written,
                    String::from_utf8_lossy(&bytes)
                );
            }
            if !matches!(snap.state, JobState::Running { .. }) {
                break;
            }
            if sub.progress_rx.changed().await.is_err() {
                break;
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(first_ms.unwrap_or(9999) < 1000, "first chunk arrived too late: {first_ms:?}ms");
    }

    #[tokio::test]
    async fn cancel_terminates_entire_process_group_including_grandchildren() {
        let dir = std::env::temp_dir().join(format!("c1-execd-pgid-{}", Uuid::now_v7()));
        let state_dir = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let canonical_ws = std::fs::canonicalize(&ws).unwrap();
        let child_pid_file = canonical_ws.join("grandchild.pid");
        let (actor, tx) = RegistryActor::open(
            state_dir.clone(),
            canonical_ws.clone(),
            state_dir.join("execd.sock"),
            "gen-pgid".to_owned(),
        )
        .unwrap();
        tokio::spawn(actor.run());

        // Spawn a shell that forks a background grandchild holding stdout open.
        let cmd = format!(
            "sleep 30 & echo $! > '{}' ; wait",
            child_pid_file.display()
        );
        let (rtx, rrx) = oneshot::channel();
        tx.send(RegistryCmd::StartJob {
            project_id: "p1".to_owned(),
            epoch: 1,
            idempotency_key: "pgid-k1".to_owned(),
            command: cmd,
            cwd: canonical_ws,
            sandbox: SandboxTier::WorkspaceWrite,
            timeout_ms: None,
            allow_sensitive: false,
            capabilities: None,
            reply: rtx,
        })
        .await
        .unwrap();
        let (job, _) = rrx.await.unwrap().unwrap();

        // Wait until grandchild PID file appears.
        let mut grandchild_pid: Option<i32> = None;
        for _ in 0..40 {
            if let Ok(raw) = std::fs::read_to_string(&child_pid_file)
                && let Ok(parsed) = raw.trim().parse::<i32>()
            {
                grandchild_pid = Some(parsed);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let gpid = grandchild_pid.expect("grandchild pid should be recorded");

        // Cancel the job and verify the job exits quickly and grandchild is dead.
        let (ctx, crx) = oneshot::channel();
        tx.send(RegistryCmd::CancelJob {
            job_id: job.job_id.clone(),
            epoch: 1,
            reply: ctx,
        })
        .await
        .unwrap();
        crx.await.unwrap().unwrap();

        let (atx, arx) = oneshot::channel();
        tx.send(RegistryCmd::AttachJob {
            job_id: job.job_id.clone(),
            epoch: 1,
            reply: atx,
        })
        .await
        .unwrap();
        let mut sub = arx.await.unwrap().unwrap();
        let exited = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if !matches!(sub.progress_rx.borrow_and_update().state, JobState::Running { .. }) {
                    return true;
                }
                if sub.progress_rx.changed().await.is_err() {
                    return true;
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(exited, "job should exit promptly after process-group cancel");

        // Verify grandchild is no longer alive (kill -0 returns Err(ESRCH)).
        tokio::time::sleep(Duration::from_millis(80)).await;
        let still_alive = rustix::process::test_kill_process(Pid::from_raw(gpid).unwrap()).is_ok();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!still_alive, "grandchild pid {gpid} leaked after job.cancel");
    }

    #[tokio::test]
    async fn cancel_sigkills_sigterm_ignoring_grandchild_after_direct_child_exits() {
        let dir = std::env::temp_dir().join(format!("c1-execd-cancel-gc-{}", Uuid::now_v7()));
        let state_dir = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let canonical_ws = std::fs::canonicalize(&ws).unwrap();
        let gpid_file = canonical_ws.join("cancel_gc.pid");
        let (actor, tx) = RegistryActor::open(
            state_dir.clone(),
            canonical_ws.clone(),
            state_dir.join("execd.sock"),
            "gen-cancel-gc".to_owned(),
        )
        .unwrap();
        tokio::spawn(actor.run());

        // Direct child closes stdout/stderr and dies on SIGTERM, while grandchild ignores SIGTERM.
        let cmd = format!(
            "exec >/dev/null 2>&1; (/bin/sh -c \"trap '' TERM; sleep 30\") & echo $! > '{}'; sleep 30",
            gpid_file.display()
        );
        let (rtx, rrx) = oneshot::channel();
        tx.send(RegistryCmd::StartJob {
            project_id: "p1".to_owned(),
            epoch: 1,
            idempotency_key: "cancel-gc-k1".to_owned(),
            command: cmd,
            cwd: canonical_ws,
            sandbox: SandboxTier::WorkspaceWrite,
            timeout_ms: None,
            allow_sensitive: false,
            capabilities: None,
            reply: rtx,
        })
        .await
        .unwrap();
        let (job, _) = rrx.await.unwrap().unwrap();

        let mut gpid: Option<i32> = None;
        for _ in 0..40 {
            if let Ok(raw) = std::fs::read_to_string(&gpid_file)
                && let Ok(parsed) = raw.trim().parse::<i32>()
            {
                gpid = Some(parsed);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let gpid = gpid.expect("grandchild pid should be recorded");

        let (ctx, crx) = oneshot::channel();
        tx.send(RegistryCmd::CancelJob {
            job_id: job.job_id.clone(),
            epoch: 1,
            reply: ctx,
        })
        .await
        .unwrap();
        crx.await.unwrap().unwrap();

        // Wait past the 2s SIGTERM -> SIGKILL grace period and assert grandchild is dead.
        let mut dead = false;
        for _ in 0..40 {
            if rustix::process::test_kill_process(Pid::from_raw(gpid).unwrap()).is_err() {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dead, "SIGTERM-ignoring grandchild pid {gpid} leaked after job.cancel");
    }

    #[tokio::test]
    async fn timeout_kills_pgid_logs_diagnostic_cleans_job_tmp_and_sets_timed_out() {
        let dir = std::env::temp_dir().join(format!("c1-execd-timeout-{}", Uuid::now_v7()));
        let state_dir = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let canonical_ws = std::fs::canonicalize(&ws).unwrap();
        let tmp_marker = canonical_ws.join("tmpdir.txt");
        let (actor, tx) = RegistryActor::open(
            state_dir.clone(),
            canonical_ws.clone(),
            state_dir.join("execd.sock"),
            "gen-timeout".to_owned(),
        )
        .unwrap();
        tokio::spawn(actor.run());

        // Reject out-of-range timeout_ms fail-closed.
        let (bad_tx, bad_rx) = oneshot::channel();
        tx.send(RegistryCmd::StartJob {
            project_id: "p1".to_owned(),
            epoch: 1,
            idempotency_key: "bad-timeout".to_owned(),
            command: "echo hi".to_owned(),
            cwd: canonical_ws.clone(),
            sandbox: SandboxTier::WorkspaceWrite,
            timeout_ms: Some(100),
            allow_sensitive: false,
            capabilities: None,
            reply: bad_tx,
        })
        .await
        .unwrap();
        let bad_err = bad_rx.await.unwrap().unwrap_err();
        assert_eq!(bad_err.code, "invalid_request");

        // Start a job that records its $TMPDIR and sleeps past 1000ms timeout (even with stdout closed!).
        let cmd = format!(
            "printf '%s' \"$TMPDIR\" > '{}'; echo BEFORE_TIMEOUT; sleep 30",
            tmp_marker.display()
        );
        let (rtx, rrx) = oneshot::channel();
        tx.send(RegistryCmd::StartJob {
            project_id: "p1".to_owned(),
            epoch: 1,
            idempotency_key: "timeout-k1".to_owned(),
            command: cmd,
            cwd: canonical_ws.clone(),
            sandbox: SandboxTier::WorkspaceWrite,
            timeout_ms: Some(1_000),
            allow_sensitive: false,
            capabilities: None,
            reply: rtx,
        })
        .await
        .unwrap();
        let (job, _) = rrx.await.unwrap().unwrap();

        let (atx, arx) = oneshot::channel();
        tx.send(RegistryCmd::AttachJob {
            job_id: job.job_id.clone(),
            epoch: 1,
            reply: atx,
        })
        .await
        .unwrap();
        let mut sub = arx.await.unwrap().unwrap();

        let finished = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                if !matches!(sub.progress_rx.borrow_and_update().state, JobState::Running { .. }) {
                    return true;
                }
                if sub.progress_rx.changed().await.is_err() {
                    return true;
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(finished, "timed-out job must terminate promptly");

        let (stx, srx) = oneshot::channel();
        tx.send(RegistryCmd::GetStatus {
            job_id: job.job_id.clone(),
            reply: stx,
        })
        .await
        .unwrap();
        let final_rec = srx.await.unwrap().unwrap();
        assert!(final_rec.timed_out, "timed_out must be true on JobRecord");

        let log_bytes = read_log_range(&sub.log_path, 0, final_rec.bytes_written)
            .await
            .unwrap();
        let log_text = String::from_utf8_lossy(&log_bytes);
        assert!(
            log_text.contains("job timed out after 1000ms"),
            "expected timeout diagnostic in log, got: {log_text}"
        );

        let recorded_tmp = std::fs::read_to_string(&tmp_marker).unwrap();
        assert!(!recorded_tmp.is_empty());
        assert!(
            !Path::new(&recorded_tmp).exists(),
            "per-job isolated TMPDIR {recorded_tmp} must be cleaned up after timeout"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn timeout_kills_post_eof_and_sigterm_ignoring_grandchild() {
        let dir = std::env::temp_dir().join(format!("c1-execd-eof-timeout-{}", Uuid::now_v7()));
        let state_dir = dir.join("state");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let canonical_ws = std::fs::canonicalize(&ws).unwrap();
        let gpid_file = canonical_ws.join("sigterm_gc.pid");
        let (actor, tx) = RegistryActor::open(
            state_dir.clone(),
            canonical_ws.clone(),
            state_dir.join("execd.sock"),
            "gen-eof-timeout".to_owned(),
        )
        .unwrap();
        tokio::spawn(actor.run());

        // Close stdout/stderr immediately so chunk_rx hits EOF BEFORE deadline,
        // and spawn a grandchild that ignores SIGTERM to exercise 2s SIGKILL escalation.
        let cmd = format!(
            "exec >/dev/null 2>&1; (/bin/sh -c \"trap '' TERM; sleep 30\") & echo $! > '{}'; sleep 30",
            gpid_file.display()
        );
        let (rtx, rrx) = oneshot::channel();
        tx.send(RegistryCmd::StartJob {
            project_id: "p1".to_owned(),
            epoch: 1,
            idempotency_key: "eof-timeout-k1".to_owned(),
            command: cmd,
            cwd: canonical_ws,
            sandbox: SandboxTier::WorkspaceWrite,
            timeout_ms: Some(1_000),
            allow_sensitive: false,
            capabilities: None,
            reply: rtx,
        })
        .await
        .unwrap();
        let (job, _) = rrx.await.unwrap().unwrap();

        let mut gpid: Option<i32> = None;
        for _ in 0..40 {
            if let Ok(raw) = std::fs::read_to_string(&gpid_file)
                && let Ok(parsed) = raw.trim().parse::<i32>()
            {
                gpid = Some(parsed);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let gpid = gpid.expect("grandchild pid should be recorded");

        let (atx, arx) = oneshot::channel();
        tx.send(RegistryCmd::AttachJob {
            job_id: job.job_id.clone(),
            epoch: 1,
            reply: atx,
        })
        .await
        .unwrap();
        let mut sub = arx.await.unwrap().unwrap();

        let finished = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if !matches!(sub.progress_rx.borrow_and_update().state, JobState::Running { .. }) {
                    return true;
                }
                if sub.progress_rx.changed().await.is_err() {
                    return true;
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(finished, "post-EOF hanging job must terminate via timeout + SIGKILL");

        let (stx, srx) = oneshot::channel();
        tx.send(RegistryCmd::GetStatus {
            job_id: job.job_id.clone(),
            reply: stx,
        })
        .await
        .unwrap();
        let final_rec = srx.await.unwrap().unwrap();
        assert!(final_rec.timed_out);

        tokio::time::sleep(Duration::from_millis(100)).await;
        let still_alive = rustix::process::test_kill_process(Pid::from_raw(gpid).unwrap()).is_ok();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !still_alive,
            "SIGTERM-ignoring grandchild pid {gpid} must be SIGKILLed on timeout"
        );
    }
}
