use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use rpi_ai::Models;
use rpi_foundation::{
    AbortController, Context, JsonValue, await_with_context, background_context,
};
use rpi_telemetry::{SpanAttributes, SpanLink, TelemetryHandle};
use tokio::sync::{mpsc, oneshot, watch};

use crate::errors::{DurableError, SessionError};
use crate::harness::compaction::CompactionStrategy;
use crate::harness::gateway::MandatoryToolGateway;
use crate::harness::registry_reader::RegistryReader;
use crate::harness::task_graph::{TaskGraph, WaitEvaluation};
use crate::harness::telemetry::{
    record_active_task_delta, record_phase_metrics, record_span_event, run_in_span,
};
use crate::harness::types::{
    HarnessSettings, ReportFn, SchedulerInspection, TaskExecutionContext, TaskStepResult,
};
use crate::harness::util::scan_all;
use crate::ids::{ConversationId, TaskId};
use crate::session::Session;
use crate::signals::{check_sleep, sleep_due, sleep_wake};
use crate::timers::{DisarmFn, HostTimers};
use crate::types::{
    CommitChange, CommitPublication, ScanOrder, StorageWrite, TaskAbortReason, TaskOutcome,
    TaskOutcomeError, TaskQuery, TaskRecord, TaskState, TaskStatus, WakeReason,
};

enum SchedulerCmd {
    Bootstrap {
        reply: oneshot::Sender<Result<(), DurableError>>,
    },
    CommitPublished(CommitPublication),
    Wake,
    SleepTimerFired {
        task_id: TaskId,
        timer_gen: u64,
    },
    HeartbeatTick,
    TaskFinished {
        task_id: TaskId,
        run_gen: u64,
        step_result: Result<TaskStepResult, DurableError>,
    },
    Resume,
    Pause,
    CancelTask {
        task_id: TaskId,
        reason: String,
        reply: oneshot::Sender<Result<bool, DurableError>>,
    },
    CancelConversation {
        conversation_id: ConversationId,
        reason: String,
        reply: oneshot::Sender<Result<usize, DurableError>>,
    },
    WaitForIdle {
        conversation_id: Option<ConversationId>,
        reply: oneshot::Sender<Result<(), DurableError>>,
    },
    RunUntilIdle {
        reply: oneshot::Sender<Result<(), DurableError>>,
    },
    Drain {
        reply: oneshot::Sender<Result<Vec<StorageWrite>, DurableError>>,
    },
}

struct RunningSlot {
    run_gen: u64,
    abort_controller: AbortController,
    record_before_run: TaskRecord,
}

struct ArmedSleepTimer {
    timer_gen: u64,
    disarm: DisarmFn,
}

struct IdleWaiter {
    conversation_id: Option<ConversationId>,
    reply: oneshot::Sender<Result<(), DurableError>>,
}

/// Lock-free actor-driven durable task scheduler (`TaskScheduler`).
#[derive(Clone)]
pub struct TaskScheduler {
    cmd_tx: mpsc::UnboundedSender<SchedulerCmd>,
    inspect_rx: watch::Receiver<SchedulerInspection>,
}

impl std::fmt::Debug for TaskScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskScheduler")
            .field("inspection", &*self.inspect_rx.borrow())
            .finish()
    }
}

pub struct TaskSchedulerConfig {
    pub session: Session,
    pub models: Models,
    pub registry: RegistryReader,
    pub gateway: Option<Arc<dyn MandatoryToolGateway>>,
    pub compaction: Arc<dyn CompactionStrategy>,
    pub settings: HarnessSettings,
    pub telemetry: TelemetryHandle,
    pub timers: HostTimers,
    pub report: ReportFn,
    pub start_paused: bool,
}

impl TaskScheduler {
    pub async fn start(config: TaskSchedulerConfig, context: &Context) -> Result<Self, DurableError> {
        let initial_inspection = SchedulerInspection {
            paused: config.start_paused,
            draining: false,
            running_tasks: Vec::new(),
            runnable_count: 0,
            sleeping_timers: 0,
        };
        let (inspect_tx, inspect_rx) = watch::channel(initial_inspection);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

        if !config.session.is_read_only() {
            let mut commit_rx = config.session.observe_commits()?;
            let forward_tx = cmd_tx.clone();
            tokio::spawn(async move {
                while let Some(pub_batch) = commit_rx.recv().await {
                    if forward_tx
                        .send(SchedulerCmd::CommitPublished(pub_batch))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }

        let actor = SchedulerActor::new(config, cmd_tx.clone(), inspect_tx);
        tokio::spawn(actor.run(cmd_rx));

        let scheduler = Self { cmd_tx, inspect_rx };
        scheduler.bootstrap(context).await?;
        Ok(scheduler)
    }

    async fn bootstrap(&self, context: &Context) -> Result<(), DurableError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCmd::Bootstrap { reply: tx })
            .map_err(|_| DurableError::closed("Scheduler closed"))?;
        await_with_context(
            async move {
                rx.await
                    .map_err(|_| DurableError::closed("Scheduler closed"))?
            },
            context,
        )
        .await
        .map_err(DurableError::from)?
    }

    pub fn inspection(&self) -> SchedulerInspection {
        self.inspect_rx.borrow().clone()
    }

    pub fn wake(&self) {
        let _ = self.cmd_tx.send(SchedulerCmd::Wake);
    }

    pub fn resume(&self) {
        let _ = self.cmd_tx.send(SchedulerCmd::Resume);
    }

    pub fn pause(&self) {
        let _ = self.cmd_tx.send(SchedulerCmd::Pause);
    }

    pub async fn cancel_task(
        &self,
        task_id: TaskId,
        reason: impl Into<String>,
        context: &Context,
    ) -> Result<bool, DurableError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCmd::CancelTask {
                task_id,
                reason: reason.into(),
                reply: tx,
            })
            .map_err(|_| DurableError::closed("Scheduler closed"))?;
        await_with_context(
            async move {
                rx.await
                    .map_err(|_| DurableError::closed("Scheduler closed"))?
            },
            context,
        )
        .await
        .map_err(DurableError::from)?
    }

    pub async fn cancel_conversation(
        &self,
        conversation_id: ConversationId,
        reason: impl Into<String>,
        context: &Context,
    ) -> Result<usize, DurableError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCmd::CancelConversation {
                conversation_id,
                reason: reason.into(),
                reply: tx,
            })
            .map_err(|_| DurableError::closed("Scheduler closed"))?;
        await_with_context(
            async move {
                rx.await
                    .map_err(|_| DurableError::closed("Scheduler closed"))?
            },
            context,
        )
        .await
        .map_err(DurableError::from)?
    }

    /// Waits until all foreground (`!background`) tasks in `conversation_id` (or globally if `None`) are `Terminal`.
    pub async fn wait_for_idle(
        &self,
        conversation_id: Option<ConversationId>,
        context: &Context,
    ) -> Result<(), DurableError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCmd::WaitForIdle {
                conversation_id,
                reply: tx,
            })
            .map_err(|_| DurableError::closed("Scheduler closed"))?;
        await_with_context(
            async move {
                rx.await
                    .map_err(|_| DurableError::closed("Scheduler closed"))?
            },
            context,
        )
        .await
        .map_err(DurableError::from)?
    }

    /// Resumes scheduling and runs until quiescence: zero running tasks, zero runnable tasks, and zero armed finite sleep timers.
    /// Tasks parked indefinitely on external signals (`until: None`, e.g., `ParksDoc` approval) settle `run_until_idle` cleanly.
    pub async fn run_until_idle(&self, context: &Context) -> Result<(), DurableError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(SchedulerCmd::RunUntilIdle { reply: tx })
            .map_err(|_| DurableError::closed("Scheduler closed"))?;
        await_with_context(
            async move {
                rx.await
                    .map_err(|_| DurableError::closed("Scheduler closed"))?
            },
            context,
        )
        .await
        .map_err(DurableError::from)?
    }

    /// Stops claiming tasks, aborts in-flight invocations, joins them, and returns recovery writes
    /// to reset interrupted `Running` tasks back to `Pending` before storage closes.
    pub async fn drain(&self, context: &Context) -> Result<Vec<StorageWrite>, DurableError> {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(SchedulerCmd::Drain { reply: tx }).is_err() {
            return Ok(Vec::new());
        }
        await_with_context(
            async move { rx.await.unwrap_or_else(|_| Ok(Vec::new())) },
            context,
        )
        .await
        .map_err(DurableError::from)?
    }
}

struct SchedulerActor {
    config: TaskSchedulerConfig,
    self_tx: mpsc::UnboundedSender<SchedulerCmd>,
    inspect_tx: watch::Sender<SchedulerInspection>,
    graph: TaskGraph,
    running: BTreeMap<TaskId, RunningSlot>,
    sleep_timers: BTreeMap<TaskId, ArmedSleepTimer>,
    heartbeat_disarm: Option<DisarmFn>,
    next_gen: u64,
    paused: bool,
    draining: bool,
    bootstrapped: bool,
    idle_waiters: Vec<IdleWaiter>,
    quiescence_waiters: Vec<oneshot::Sender<Result<(), DurableError>>>,
    drain_waiters: Vec<oneshot::Sender<Result<Vec<StorageWrite>, DurableError>>>,
    interrupted_writes: Vec<StorageWrite>,
}

impl SchedulerActor {
    fn new(
        config: TaskSchedulerConfig,
        self_tx: mpsc::UnboundedSender<SchedulerCmd>,
        inspect_tx: watch::Sender<SchedulerInspection>,
    ) -> Self {
        let paused = config.start_paused || config.session.is_read_only();
        Self {
            config,
            self_tx,
            inspect_tx,
            graph: TaskGraph::new(),
            running: BTreeMap::new(),
            sleep_timers: BTreeMap::new(),
            heartbeat_disarm: None,
            next_gen: 1,
            paused,
            draining: false,
            bootstrapped: false,
            idle_waiters: Vec::new(),
            quiescence_waiters: Vec::new(),
            drain_waiters: Vec::new(),
            interrupted_writes: Vec::new(),
        }
    }

    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<SchedulerCmd>) {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                SchedulerCmd::Bootstrap { reply } => {
                    let res = self.handle_bootstrap().await;
                    let _ = reply.send(res);
                    self.pump().await;
                }
                SchedulerCmd::CommitPublished(publication) => {
                    for change in publication.changes {
                        if let CommitChange::Task(task_rec) = change {
                            self.on_task_committed(task_rec);
                        }
                    }
                    if self.bootstrapped {
                        self.pump().await;
                    }
                }
                SchedulerCmd::Wake => {
                    if self.bootstrapped {
                        self.pump().await;
                    }
                }
                SchedulerCmd::SleepTimerFired { task_id, timer_gen } => {
                    if self
                        .sleep_timers
                        .get(&task_id)
                        .is_some_and(|t| t.timer_gen == timer_gen)
                    {
                        self.sleep_timers.remove(&task_id);
                    }
                    if self.bootstrapped {
                        self.pump().await;
                    }
                }
                SchedulerCmd::HeartbeatTick => {
                    self.heartbeat_disarm = None;
                    if !self.running.is_empty() && !self.draining {
                        self.arm_heartbeat();
                    }
                }
                SchedulerCmd::TaskFinished {
                    task_id,
                    run_gen,
                    step_result,
                } => {
                    self.handle_task_finished(task_id, run_gen, step_result)
                        .await;
                    if !self.draining {
                        self.pump().await;
                    } else {
                        self.check_drain_complete();
                    }
                }
                SchedulerCmd::Resume => {
                    if !self.config.session.is_read_only() && !self.draining {
                        self.paused = false;
                        if self.bootstrapped {
                            self.pump().await;
                        }
                    }
                }
                SchedulerCmd::Pause => {
                    self.paused = true;
                    self.publish_inspection();
                }
                SchedulerCmd::CancelTask {
                    task_id,
                    reason,
                    reply,
                } => {
                    let res = self.handle_cancel_tasks(vec![task_id], &reason).await;
                    let _ = reply.send(res.map(|n| n > 0));
                    self.pump().await;
                }
                SchedulerCmd::CancelConversation {
                    conversation_id,
                    reason,
                    reply,
                } => {
                    let root_ids: Vec<TaskId> = self
                        .graph
                        .conversation_tasks(conversation_id)
                        .into_iter()
                        .filter(|t| t.state.status() != TaskStatus::Terminal)
                        .map(|t| t.id)
                        .collect();
                    let res = self.handle_cancel_tasks(root_ids, &reason).await;
                    let _ = reply.send(res);
                    self.pump().await;
                }
                SchedulerCmd::WaitForIdle {
                    conversation_id,
                    reply,
                } => {
                    if !self.graph.has_active_foreground_tasks(conversation_id) {
                        let _ = reply.send(Ok(()));
                    } else {
                        self.idle_waiters.push(IdleWaiter {
                            conversation_id,
                            reply,
                        });
                    }
                }
                SchedulerCmd::RunUntilIdle { reply } => {
                    if !self.config.session.is_read_only() && !self.draining {
                        self.paused = false;
                    }
                    self.quiescence_waiters.push(reply);
                    if self.bootstrapped {
                        self.pump().await;
                    }
                }
                SchedulerCmd::Drain { reply } => {
                    self.begin_drain(reply);
                    if self.running.is_empty() {
                        self.check_drain_complete();
                        break;
                    }
                }
            }
            if self.draining && self.running.is_empty() && self.drain_waiters.is_empty() {
                break;
            }
        }
    }

    async fn handle_bootstrap(&mut self) -> Result<(), DurableError> {
        let ctx = background_context();
        let storage = self.config.session.storage();
        let all_tasks = scan_all(|limit, cursor| {
            let q = TaskQuery {
                order: Some(ScanOrder::Ascending),
                ..TaskQuery::default()
            };
            let storage = Arc::clone(storage);
            let ctx = ctx.clone();
            async move { storage.scan_tasks(&q, limit, cursor.as_ref(), &ctx).await }
        })
        .await
        .map_err(DurableError::from)?;

        self.graph.load_all(all_tasks.clone());

        if !self.config.session.is_read_only() {
            let mut recovery_updates: Vec<TaskRecord> = Vec::new();
            let now_ms = self.config.session.now_ms();

            for mut rec in all_tasks {
                match rec.state.clone() {
                    TaskState::Running { checkpoint, wake } => {
                        if rec.abort_requested {
                            rec.ended_at = Some(now_ms);
                            rec.state = TaskState::Terminal {
                                outcome: TaskOutcome::Aborted {
                                    reason: Some("Aborted before restart".to_owned()),
                                    result: None,
                                },
                            };
                            recovery_updates.push(rec);
                        } else if rec.abandon_on_restart == Some(true) {
                            rec.abort_reason = Some(TaskAbortReason::Restart);
                            rec.ended_at = Some(now_ms);
                            rec.state = TaskState::Terminal {
                                outcome: TaskOutcome::Aborted {
                                    reason: Some("Abandoned on restart".to_owned()),
                                    result: None,
                                },
                            };
                            recovery_updates.push(rec);
                        } else {
                            let restarts = rec.restarts.unwrap_or(0) + 1;
                            if restarts > self.config.settings.max_task_restarts {
                                rec.ended_at = Some(now_ms);
                                rec.state = TaskState::Terminal {
                                    outcome: TaskOutcome::Faulted {
                                        error: TaskOutcomeError::new(format!(
                                            "Task {} exceeded max restarts ({})",
                                            rec.id, self.config.settings.max_task_restarts
                                        )),
                                    },
                                };
                            } else {
                                rec.restarts = Some(restarts);
                                rec.state = TaskState::Pending { checkpoint, wake };
                            }
                            recovery_updates.push(rec);
                        }
                    }
                    TaskState::Completing { outcome } => {
                        rec.ended_at.get_or_insert(now_ms);
                        rec.state = TaskState::Terminal { outcome };
                        recovery_updates.push(rec);
                    }
                    _ => {}
                }
            }

            if !recovery_updates.is_empty() {
                let updates_for_commit = recovery_updates.clone();
                self.config
                    .session
                    .commit(
                        move |tx| {
                            let batch = updates_for_commit.clone();
                            async move {
                                for r in batch {
                                    tx.set_task(r).await?;
                                }
                                Ok(())
                            }
                        },
                        &ctx,
                    )
                    .await?;
                for updated in recovery_updates {
                    self.graph.upsert(updated);
                }
            }
        }

        // Arm timers for any sleeping tasks recovered from storage.
        let sleeping_ids: Vec<TaskId> = self
            .graph
            .all_tasks()
            .filter(|t| t.state.status() == TaskStatus::Sleeping)
            .map(|t| t.id)
            .collect();
        for id in sleeping_ids {
            if let Some(rec) = self.graph.get(id).cloned() {
                self.sync_sleep_timer(&rec);
            }
        }

        self.bootstrapped = true;
        self.publish_inspection();
        Ok(())
    }

    fn on_task_committed(&mut self, record: TaskRecord) {
        let id = record.id;
        if record.state.status() != TaskStatus::Sleeping
            && let Some(armed) = self.sleep_timers.remove(&id)
        {
            (armed.disarm)();
        }
        self.graph.upsert(record.clone());
        if record.state.status() == TaskStatus::Sleeping && !self.draining {
            self.sync_sleep_timer(&record);
        }
    }

    fn sync_sleep_timer(&mut self, record: &TaskRecord) {
        if let Some(prev) = self.sleep_timers.remove(&record.id) {
            (prev.disarm)();
        }
        let TaskState::Sleeping { until, signals, .. } = &record.state else {
            return;
        };
        let now_ms = self.config.session.now_ms();
        if sleep_due(*until, signals.as_deref(), record.memos.as_ref(), now_ms) {
            return;
        }
        let Some(deadline_ms) = *until else {
            // Signal-only sleep (e.g., `ParksDoc` approval): no finite timer!
            return;
        };
        let delay_ms = u64::try_from((deadline_ms - now_ms).max(1)).unwrap_or(1);
        let timer_gen = self.alloc_gen();
        let tx = self.self_tx.clone();
        let task_id = record.id;
        let cb: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
            let _ = tx.send(SchedulerCmd::SleepTimerFired { task_id, timer_gen });
        });
        let disarm = if record.background {
            self.config
                .timers
                .background(cb, delay_ms)
                .unwrap_or_else(|| Box::new(|| {}))
        } else {
            self.config.timers.foreground(cb, delay_ms)
        };
        self.sleep_timers
            .insert(record.id, ArmedSleepTimer { timer_gen, disarm });
    }

    fn arm_heartbeat(&mut self) {
        if self.heartbeat_disarm.is_some() || self.draining {
            return;
        }
        let tx = self.self_tx.clone();
        let delay = self.config.settings.heartbeat_interval_ms.max(10);
        let disarm = self.config.timers.background(
            Box::new(move || {
                let _ = tx.send(SchedulerCmd::HeartbeatTick);
            }),
            delay,
        );
        self.heartbeat_disarm = disarm;
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        g
    }

    async fn pump(&mut self) {
        if self.draining || self.config.session.is_read_only() {
            self.notify_waiters();
            self.publish_inspection();
            return;
        }

        if !self.paused {
            // 1. Wake any due `Sleeping` or satisfied `Waiting` tasks, and finalize aborted non-running tasks.
            let _ = self.reconcile_wakeups().await;

            // 2. Claim and launch `Pending` tasks up to `settings.concurrency`.
            while self.running.len() < self.config.settings.concurrency {
                let next_candidate = self
                    .graph
                    .all_tasks()
                    .find(|t| {
                        t.state.status() == TaskStatus::Pending && !self.running.contains_key(&t.id)
                    })
                    .cloned();
                let Some(candidate) = next_candidate else {
                    break;
                };
                if self.claim_and_spawn(candidate).await.is_err() {
                    break;
                }
            }
        }

        if !self.running.is_empty() {
            self.arm_heartbeat();
        }
        self.publish_inspection();
        self.notify_waiters();
    }

    async fn reconcile_wakeups(&mut self) -> Result<(), DurableError> {
        let now_ms = self.config.session.now_ms();
        let mut updates: Vec<TaskRecord> = Vec::new();

        let snapshot_tasks: Vec<TaskRecord> = self.graph.all_tasks().cloned().collect();
        for mut rec in snapshot_tasks {
            if self.running.contains_key(&rec.id) || rec.state.status() == TaskStatus::Terminal {
                continue;
            }
            if rec.abort_requested {
                rec.ended_at = Some(now_ms);
                rec.state = TaskState::Terminal {
                    outcome: TaskOutcome::Aborted {
                        reason: Some("Cancelled".to_owned()),
                        result: None,
                    },
                };
                updates.push(rec);
                continue;
            }

            match rec.state.clone() {
                TaskState::Sleeping {
                    checkpoint,
                    until,
                    signals,
                } => {
                    if let Some(woke) =
                        sleep_wake(until, signals.as_deref(), rec.memos.as_ref(), now_ms)
                    {
                        if let Some(armed) = self.sleep_timers.remove(&rec.id) {
                            (armed.disarm)();
                        }
                        if !woke.memos.is_empty() {
                            let mut memos = rec.memos.unwrap_or_default();
                            for (k, v) in woke.memos {
                                memos.insert(k, v);
                            }
                            rec.memos = Some(memos);
                        }
                        rec.state = TaskState::Pending {
                            checkpoint,
                            wake: Some(woke.wake),
                        };
                        updates.push(rec);
                    }
                }
                TaskState::Waiting { checkpoint, .. } => match self.graph.evaluate_wait(rec.id) {
                    WaitEvaluation::StillWaiting => {}
                    WaitEvaluation::Wake { ended } => {
                        rec.state = TaskState::Pending {
                            checkpoint,
                            wake: Some(WakeReason::Tasks { ended }),
                        };
                        updates.push(rec);
                    }
                    WaitEvaluation::CycleDetected => {
                        rec.ended_at = Some(now_ms);
                        rec.state = TaskState::Terminal {
                            outcome: TaskOutcome::Faulted {
                                error: TaskOutcomeError::new(format!(
                                    "Wait cycle detected for task {}",
                                    rec.id
                                )),
                            },
                        };
                        updates.push(rec);
                    }
                },
                TaskState::Completing { outcome } => {
                    rec.ended_at.get_or_insert(now_ms);
                    rec.state = TaskState::Terminal { outcome };
                    updates.push(rec);
                }
                _ => {}
            }
        }

        if !updates.is_empty() {
            let ctx = background_context();
            let batch = updates.clone();
            self.config
                .session
                .commit(
                    move |tx| {
                        let items = batch.clone();
                        async move {
                            for item in items {
                                tx.set_task(item).await?;
                            }
                            Ok(())
                        }
                    },
                    &ctx,
                )
                .await?;
            for u in updates {
                self.graph.upsert(u);
            }
        }
        Ok(())
    }

    async fn claim_and_spawn(&mut self, candidate: TaskRecord) -> Result<(), DurableError> {
        let Some(exec_task) = self.config.registry.task(&candidate.kind) else {
            let now_ms = self.config.session.now_ms();
            let mut faulted = candidate.clone();
            faulted.ended_at = Some(now_ms);
            faulted.state = TaskState::Terminal {
                outcome: TaskOutcome::Faulted {
                    error: TaskOutcomeError::new(format!(
                        "Unregistered task kind: {}",
                        candidate.kind
                    )),
                },
            };
            let ctx = background_context();
            let to_save = faulted.clone();
            self.config
                .session
                .commit(
                    move |tx| {
                        let rec = to_save.clone();
                        async move { tx.set_task(rec).await }
                    },
                    &ctx,
                )
                .await?;
            self.graph.upsert(faulted);
            return Ok(());
        };

        let TaskState::Pending {
            mut checkpoint,
            wake,
        } = candidate.state.clone()
        else {
            return Ok(());
        };

        // Migrate task checkpoint if stored version is older than registered version.
        let mut record_version = candidate.version;
        if candidate.version < exec_task.version
            && let Some(ref migrate) = exec_task.migrate
        {
            match migrate(&checkpoint, candidate.version) {
                Ok(migrated) => {
                    checkpoint = migrated;
                    record_version = exec_task.version;
                }
                Err(err) => {
                    let now_ms = self.config.session.now_ms();
                    let mut faulted = candidate;
                    faulted.ended_at = Some(now_ms);
                    faulted.state = TaskState::Terminal {
                        outcome: TaskOutcome::Faulted {
                            error: TaskOutcomeError::new(err),
                        },
                    };
                    let ctx = background_context();
                    let to_save = faulted.clone();
                    self.config
                        .session
                        .commit(
                            move |tx| {
                                let rec = to_save.clone();
                                async move { tx.set_task(rec).await }
                            },
                            &ctx,
                        )
                        .await?;
                    self.graph.upsert(faulted);
                    return Ok(());
                }
            }
        }

        let now_ms = self.config.session.now_ms();
        let mut claimed = candidate.clone();
        claimed.version = record_version;
        claimed.started_at.get_or_insert(now_ms);
        claimed.state = TaskState::Running {
            checkpoint: checkpoint.clone(),
            wake: wake.clone(),
        };

        let ctx = background_context();
        let to_claim = claimed.clone();
        self.config
            .session
            .commit(
                move |tx| {
                    let rec = to_claim.clone();
                    async move { tx.set_task(rec).await }
                },
                &ctx,
            )
            .await?;
        self.graph.upsert(claimed.clone());

        let run_gen = self.alloc_gen();
        let abort_controller = AbortController::new();
        let abort_signal = abort_controller.signal();

        let mut pending_recovery = claimed.clone();
        pending_recovery.state = TaskState::Pending { checkpoint, wake };
        self.running.insert(
            claimed.id,
            RunningSlot {
                run_gen,
                abort_controller,
                record_before_run: pending_recovery,
            },
        );

        let task_kind = claimed.kind.clone();
        let phase_name = claimed
            .state
            .checkpoint()
            .and_then(|c| c.get("phase"))
            .and_then(JsonValue::as_str)
            .unwrap_or("start")
            .to_owned();
        record_active_task_delta(&self.config.telemetry, &task_kind, 1.0);

        let parent_telemetry = if let Some(prop) = self.config.telemetry.propagation()
            && claimed.trace.is_some()
        {
            prop.extract(claimed.trace.as_ref())
        } else {
            self.config.telemetry.clone()
        };
        let mut span_links = Vec::new();
        if let Some(ref links) = claimed.links
            && let Some(prop) = self.config.telemetry.propagation()
        {
            for carrier in links {
                span_links.push(SpanLink::new(prop.extract(Some(carrier))));
            }
        }

        let wake_tx = self.self_tx.clone();
        let finish_tx = self.self_tx.clone();
        let exec_ctx_base = TaskExecutionContext {
            record: claimed.clone(),
            session: self.config.session.clone(),
            models: self.config.models.clone(),
            registry: self.config.registry.clone(),
            gateway: self.config.gateway.clone(),
            compaction: Arc::clone(&self.config.compaction),
            settings: self.config.settings.clone(),
            telemetry: self.config.telemetry.clone(),
            context: background_context().with_abort_signal(abort_signal),
            report: Arc::clone(&self.config.report),
            wake_scheduler: Arc::new(move || {
                let _ = wake_tx.send(SchedulerCmd::Wake);
            }),
        };

        let telemetry_for_metrics = self.config.telemetry.clone();
        let task_id = claimed.id;
        let conv_id = claimed.conversation_id;

        tokio::spawn(async move {
            let started = Instant::now();
            let mut attrs = SpanAttributes::new();
            attrs.insert("conversation.id".to_owned(), conv_id.into());
            attrs.insert("task.id".to_owned(), task_id.into());
            attrs.insert("task.kind".to_owned(), task_kind.clone().into());
            attrs.insert("task.phase".to_owned(), phase_name.clone().into());

            let base_ctx = exec_ctx_base.context.clone();
            let span_name = format!("pi.durable.task.{task_kind}");
            let step_result = run_in_span(
                &base_ctx,
                &parent_telemetry,
                span_name,
                attrs,
                span_links,
                move |span_ctx, _span| {
                    let mut run_ctx = exec_ctx_base;
                    run_ctx.context = span_ctx.clone();
                    async move {
                        let res = (exec_task.run)(run_ctx).await;
                        if let Ok(TaskStepResult::Checkpoint { ref checkpoint }) = res {
                            let mut cp_attrs = SpanAttributes::new();
                            if let Some(p) = checkpoint.get("phase").and_then(JsonValue::as_str) {
                                cp_attrs.insert("next.phase".to_owned(), p.into());
                            }
                            record_span_event(&span_ctx, "pi.durable.checkpoint", cp_attrs);
                        }
                        res
                    }
                },
            )
            .await;

            let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
            let outcome_label = match &step_result {
                Ok(TaskStepResult::Checkpoint { .. }) => "checkpoint",
                Ok(TaskStepResult::Sleep(_)) => "sleep",
                Ok(TaskStepResult::Wait(_)) => "wait",
                Ok(TaskStepResult::Retry { .. }) => "retry",
                Ok(TaskStepResult::Done { .. }) => "done",
                Ok(TaskStepResult::Fail { .. }) => "fail",
                Ok(TaskStepResult::Abort { .. }) => "abort",
                Err(_) => "error",
            };
            record_phase_metrics(
                &telemetry_for_metrics,
                &task_kind,
                &phase_name,
                outcome_label,
                duration_ms,
            );
            record_active_task_delta(&telemetry_for_metrics, &task_kind, -1.0);

            let _ = finish_tx.send(SchedulerCmd::TaskFinished {
                task_id,
                run_gen,
                step_result,
            });
        });

        Ok(())
    }

    async fn handle_task_finished(
        &mut self,
        task_id: TaskId,
        run_gen: u64,
        step_result: Result<TaskStepResult, DurableError>,
    ) {
        let Some(slot) = self.running.remove(&task_id) else {
            return;
        };
        if slot.run_gen != run_gen {
            return;
        }
        if self.draining {
            // Preserve non-terminal task state by queueing write-back to `Pending` before storage closes!
            if let Some(curr) = self.graph.get(task_id)
                && curr.state.status() == TaskStatus::Running
            {
                self.interrupted_writes
                    .push(StorageWrite::Task(slot.record_before_run));
            }
            return;
        }

        let ctx = background_context();
        let session = self.config.session.clone();
        let now_ms = session.now_ms();

        // Reload fresh `TaskRecord` inside commit so concurrent signal deliveries (into `memos`) are never lost!
        let commit_res = session
            .commit(
                |tx| {
                    let step = step_result.clone();
                    async move {
                        let Some(mut fresh) = tx.task(task_id).await? else {
                            return Ok(None);
                        };
                        if fresh.state.status() == TaskStatus::Terminal {
                            return Ok(Some(fresh));
                        }
                        if fresh.abort_requested
                            && !matches!(step, Ok(TaskStepResult::Abort { .. }))
                        {
                            fresh.ended_at = Some(now_ms);
                            fresh.state = TaskState::Terminal {
                                outcome: TaskOutcome::Aborted {
                                    reason: Some("Cancelled".to_owned()),
                                    result: None,
                                },
                            };
                            tx.set_task(fresh.clone()).await?;
                            return Ok(Some(fresh));
                        }

                        match step {
                            Ok(TaskStepResult::Checkpoint { checkpoint }) => {
                                fresh.state = TaskState::Pending {
                                    checkpoint,
                                    wake: None,
                                };
                            }
                            Ok(TaskStepResult::Sleep(opts)) => {
                                if let Err(err) = check_sleep(
                                    opts.until,
                                    opts.signals.as_deref(),
                                    fresh.memos.as_ref(),
                                    task_id,
                                ) {
                                    fresh.ended_at = Some(now_ms);
                                    fresh.state = TaskState::Terminal {
                                        outcome: TaskOutcome::Faulted {
                                            error: TaskOutcomeError::new(err),
                                        },
                                    };
                                } else if let Some(woke) = sleep_wake(
                                    opts.until,
                                    opts.signals.as_deref(),
                                    fresh.memos.as_ref(),
                                    now_ms,
                                ) {
                                    if !woke.memos.is_empty() {
                                        let mut memos = fresh.memos.unwrap_or_default();
                                        for (k, v) in woke.memos {
                                            memos.insert(k, v);
                                        }
                                        fresh.memos = Some(memos);
                                    }
                                    fresh.state = TaskState::Pending {
                                        checkpoint: opts.checkpoint,
                                        wake: Some(woke.wake),
                                    };
                                } else {
                                    fresh.state = TaskState::Sleeping {
                                        checkpoint: opts.checkpoint,
                                        until: opts.until,
                                        signals: opts.signals,
                                    };
                                }
                            }
                            Ok(TaskStepResult::Wait(opts)) => {
                                fresh.state = TaskState::Waiting {
                                    checkpoint: opts.checkpoint,
                                    on: opts.on,
                                    policy: opts.policy,
                                };
                            }
                            Ok(TaskStepResult::Retry {
                                checkpoint,
                                delay_ms,
                                ..
                            }) => {
                                let until =
                                    now_ms.saturating_add(i64::try_from(delay_ms).unwrap_or(1_000));
                                fresh.state = TaskState::Sleeping {
                                    checkpoint,
                                    until: Some(until),
                                    signals: None,
                                };
                            }
                            Ok(TaskStepResult::Done { result }) => {
                                fresh.ended_at = Some(now_ms);
                                fresh.state = TaskState::Terminal {
                                    outcome: TaskOutcome::Completed { result },
                                };
                            }
                            Ok(TaskStepResult::Fail { error, result }) => {
                                fresh.ended_at = Some(now_ms);
                                fresh.state = TaskState::Terminal {
                                    outcome: TaskOutcome::Failed { error, result },
                                };
                            }
                            Ok(TaskStepResult::Abort { reason, result }) => {
                                fresh.ended_at = Some(now_ms);
                                fresh.state = TaskState::Terminal {
                                    outcome: TaskOutcome::Aborted { reason, result },
                                };
                            }
                            Err(DurableError::Aborted(reason)) => {
                                fresh.ended_at = Some(now_ms);
                                fresh.state = TaskState::Terminal {
                                    outcome: TaskOutcome::Aborted {
                                        reason: Some(reason),
                                        result: None,
                                    },
                                };
                            }
                            Err(err) => {
                                fresh.ended_at = Some(now_ms);
                                fresh.state = TaskState::Terminal {
                                    outcome: TaskOutcome::Failed {
                                        error: TaskOutcomeError::new(err.to_string()),
                                        result: None,
                                    },
                                };
                            }
                        }

                        tx.set_task(fresh.clone()).await?;
                        Ok(Some(fresh))
                    }
                },
                &ctx,
            )
            .await;

        if let Ok(Some(committed)) = commit_res {
            let became_terminal = committed.state.status() == TaskStatus::Terminal;
            let failed_or_aborted = matches!(
                committed.state.outcome(),
                Some(
                    TaskOutcome::Failed { .. }
                        | TaskOutcome::Aborted { .. }
                        | TaskOutcome::Faulted { .. }
                        | TaskOutcome::Orphaned { .. }
                )
            );
            self.on_task_committed(committed);
            if became_terminal && failed_or_aborted {
                let descendants = self.graph.non_terminal_descendants(task_id);
                if !descendants.is_empty() {
                    let _ = self
                        .handle_cancel_tasks(descendants, "Owner task terminated")
                        .await;
                }
            }
        }
    }

    async fn handle_cancel_tasks(
        &mut self,
        roots: Vec<TaskId>,
        reason: &str,
    ) -> Result<usize, DurableError> {
        let mut target_set: BTreeSet<TaskId> = BTreeSet::new();
        for root in roots {
            target_set.insert(root);
            for desc in self.graph.non_terminal_descendants(root) {
                target_set.insert(desc);
            }
        }
        if target_set.is_empty() {
            return Ok(0);
        }

        // Abort any currently running slots immediately.
        for &tid in &target_set {
            if let Some(slot) = self.running.get(&tid) {
                slot.abort_controller.abort(reason.to_owned());
            }
            if let Some(armed) = self.sleep_timers.remove(&tid) {
                (armed.disarm)();
            }
        }

        let ids: Vec<TaskId> = target_set.into_iter().collect();
        let running_ids: BTreeSet<TaskId> = self.running.keys().copied().collect();
        let now_ms = self.config.session.now_ms();
        let reason_str = reason.to_owned();
        let ctx = background_context();

        let updated = self
            .config
            .session
            .commit(
                |tx| {
                    let ids = ids.clone();
                    let running_ids = running_ids.clone();
                    let reason_str = reason_str.clone();
                    async move {
                        let mut changed = Vec::new();
                        for tid in ids {
                            let Some(mut rec) = tx.task(tid).await? else {
                                continue;
                            };
                            if rec.state.status() == TaskStatus::Terminal {
                                continue;
                            }
                            rec.abort_requested = true;
                            if !running_ids.contains(&tid) {
                                rec.ended_at = Some(now_ms);
                                rec.state = TaskState::Terminal {
                                    outcome: TaskOutcome::Aborted {
                                        reason: Some(reason_str.clone()),
                                        result: None,
                                    },
                                };
                            }
                            tx.set_task(rec.clone()).await?;
                            changed.push(rec);
                        }
                        Ok::<Vec<TaskRecord>, SessionError>(changed)
                    }
                },
                &ctx,
            )
            .await?;

        let count = updated.len();
        for rec in updated {
            self.graph.upsert(rec);
        }
        Ok(count)
    }

    fn is_quiescent(&self) -> bool {
        if !self.running.is_empty() || !self.sleep_timers.is_empty() {
            return false;
        }
        if self.paused {
            return true;
        }
        let now_ms = self.config.session.now_ms();
        for t in self.graph.all_tasks() {
            match &t.state {
                TaskState::Pending { .. } | TaskState::Completing { .. } => return false,
                TaskState::Waiting { .. } => {
                    if !matches!(self.graph.evaluate_wait(t.id), WaitEvaluation::StillWaiting) {
                        return false;
                    }
                }
                TaskState::Sleeping { until, signals, .. } => {
                    if sleep_due(*until, signals.as_deref(), t.memos.as_ref(), now_ms) {
                        return false;
                    }
                }
                TaskState::Running { .. } | TaskState::Terminal { .. } => {}
            }
        }
        true
    }

    fn notify_waiters(&mut self) {
        let mut remaining_idle = Vec::new();
        for waiter in self.idle_waiters.drain(..) {
            if !self
                .graph
                .has_active_foreground_tasks(waiter.conversation_id)
            {
                let _ = waiter.reply.send(Ok(()));
            } else {
                remaining_idle.push(waiter);
            }
        }
        self.idle_waiters = remaining_idle;

        if self.is_quiescent() {
            for reply in self.quiescence_waiters.drain(..) {
                let _ = reply.send(Ok(()));
            }
        }
    }

    fn begin_drain(
        &mut self,
        reply: oneshot::Sender<Result<Vec<StorageWrite>, DurableError>>,
    ) {
        self.draining = true;
        self.paused = true;
        if let Some(disarm) = self.heartbeat_disarm.take() {
            disarm();
        }
        for (_, armed) in std::mem::take(&mut self.sleep_timers) {
            (armed.disarm)();
        }
        for slot in self.running.values() {
            slot.abort_controller.abort("Scheduler draining");
        }
        self.drain_waiters.push(reply);
        self.publish_inspection();
    }

    fn check_drain_complete(&mut self) {
        if !self.draining || !self.running.is_empty() {
            return;
        }
        let writes = std::mem::take(&mut self.interrupted_writes);
        for waiter in self.drain_waiters.drain(..) {
            let _ = waiter.send(Ok(writes.clone()));
        }
        for waiter in self.idle_waiters.drain(..) {
            let _ = waiter
                .reply
                .send(Err(DurableError::closed("Scheduler closed")));
        }
        for waiter in self.quiescence_waiters.drain(..) {
            let _ = waiter.send(Ok(()));
        }
        self.publish_inspection();
    }

    fn publish_inspection(&self) {
        let runnable_count = self
            .graph
            .all_tasks()
            .filter(|t| t.state.status() == TaskStatus::Pending)
            .count();
        let _ = self.inspect_tx.send(SchedulerInspection {
            paused: self.paused,
            draining: self.draining,
            running_tasks: self.running.keys().copied().collect(),
            runnable_count,
            sleeping_timers: self.sleep_timers.len(),
        });
    }
}
