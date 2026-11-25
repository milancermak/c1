use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::{mpsc, watch};

use crate::context::{AbortSignal, Context};
use crate::delta::{DeltaOp, PendingBatch, PendingOps};
use crate::json::JsonValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEndKind {
    Stopped,
    Aborted,
    Ended,
    Failed,
    ListenerError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEnd {
    pub kind: WatchEndKind,
    pub message: Option<String>,
}

impl WatchEnd {
    pub fn stopped() -> Self {
        Self {
            kind: WatchEndKind::Stopped,
            message: None,
        }
    }

    pub fn aborted() -> Self {
        Self {
            kind: WatchEndKind::Aborted,
            message: None,
        }
    }

    pub fn ended() -> Self {
        Self {
            kind: WatchEndKind::Ended,
            message: None,
        }
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            kind: WatchEndKind::Failed,
            message: Some(message.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonWatchCall {
    Value {
        value: JsonValue,
        ops: Vec<DeltaOp>,
        retired: bool,
    },
    Failed {
        error: String,
    },
}

pub type JsonWatchListener = Box<
    dyn FnMut(JsonWatchCall, Context) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>
        + Send,
>;

enum JsonWatchCmd {
    Advance {
        call: JsonWatchCall,
        context: Context,
    },
    EndAfterDelivery,
    Terminate(WatchEnd),
    Start {
        listener: JsonWatchListener,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
}

/// Asynchronous JSON document watch handle folding intermediate updates via `PendingOps`
/// without `Mutex` or `RwLock` (`@earendil-works/chord/watch`).
#[derive(Clone)]
pub struct JsonWatch {
    tx: mpsc::UnboundedSender<JsonWatchCmd>,
    value_rx: watch::Receiver<JsonValue>,
    closed_rx: watch::Receiver<Option<WatchEnd>>,
}

impl JsonWatch {
    pub fn new(initial: JsonValue, detach: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (value_tx, value_rx) = watch::channel(initial);
        let (closed_tx, closed_rx) = watch::channel(None);
        tokio::spawn(run_json_watch_actor(rx, value_tx, closed_tx, detach));
        Self {
            tx,
            value_rx,
            closed_rx,
        }
    }

    pub fn value(&self) -> JsonValue {
        self.value_rx.borrow().clone()
    }

    pub fn advance(&self, value: JsonValue, ops: Vec<DeltaOp>, retired: bool, context: Context) {
        let _ = self.tx.send(JsonWatchCmd::Advance {
            call: JsonWatchCall::Value {
                value,
                ops,
                retired,
            },
            context,
        });
    }

    pub fn fail(&self, error: impl Into<String>, context: Context) {
        let _ = self.tx.send(JsonWatchCmd::Advance {
            call: JsonWatchCall::Failed {
                error: error.into(),
            },
            context,
        });
    }

    pub fn end_after_delivery(&self) {
        let _ = self.tx.send(JsonWatchCmd::EndAfterDelivery);
    }

    pub fn end(&self, end: WatchEnd) {
        let _ = self.tx.send(JsonWatchCmd::Terminate(end));
    }

    pub fn abort(&self) {
        self.end(WatchEnd::aborted());
    }

    pub fn observe_abort(&self, signal: AbortSignal) {
        let handle = self.clone();
        tokio::spawn(async move {
            let _ = signal.cancelled().await;
            handle.abort();
        });
    }

    pub async fn start(&self, listener: JsonWatchListener) -> Result<(), String> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .tx
            .send(JsonWatchCmd::Start {
                listener,
                reply: reply_tx,
            })
            .is_err()
        {
            return Err("Watch is stopped".to_owned());
        }
        reply_rx
            .await
            .unwrap_or_else(|_| Err("Watch is stopped".to_owned()))
    }

    pub async fn stop(&self) -> WatchEnd {
        let _ = self
            .tx
            .send(JsonWatchCmd::Terminate(WatchEnd::stopped()));
        self.closed().await
    }

    pub async fn closed(&self) -> WatchEnd {
        let mut rx = self.closed_rx.clone();
        loop {
            if let Some(end) = rx.borrow_and_update().clone() {
                return end;
            }
            if rx.changed().await.is_err() {
                return WatchEnd::stopped();
            }
        }
    }
}

struct PendingJsonQueue {
    ops: PendingOps,
    lone: Option<JsonWatchCall>,
    newest_value: Option<JsonValue>,
    newest_context: Option<Context>,
    retired: bool,
    failure: Option<String>,
    replace_next: bool,
}

impl PendingJsonQueue {
    fn new() -> Self {
        Self {
            ops: PendingOps::new(),
            lone: None,
            newest_value: None,
            newest_context: None,
            retired: false,
            failure: None,
            replace_next: false,
        }
    }

    fn has_pending(&self) -> bool {
        self.newest_context.is_some()
    }

    fn push(&mut self, call: JsonWatchCall, context: Context) {
        match call {
            JsonWatchCall::Failed { error } => {
                let _ = self.ops.take();
                self.lone = None;
                self.newest_value = None;
                self.failure = Some(error);
                self.newest_context = Some(context);
                self.replace_next = true;
            }
            JsonWatchCall::Value {
                ref value,
                ref ops,
                retired,
            } => {
                if self.replace_next {
                    self.failure = None;
                } else {
                    if self.newest_context.is_none() {
                        self.lone = Some(call.clone());
                    } else {
                        self.lone = None;
                    }
                    self.ops.push(ops);
                }
                self.newest_value = Some(value.clone());
                self.newest_context = Some(context);
                if retired {
                    self.retired = true;
                }
            }
        }
    }

    fn take_next(&mut self) -> Option<(JsonWatchCall, Context)> {
        let ctx = self.newest_context.take()?;
        if self.replace_next {
            if let Some(error) = self.failure.take() {
                return Some((JsonWatchCall::Failed { error }, ctx));
            }
            let value = self.newest_value.take().unwrap_or(JsonValue::Null);
            let retired = self.retired;
            self.retired = false;
            self.replace_next = false;
            return Some((
                JsonWatchCall::Value {
                    ops: vec![DeltaOp::Replace(value.clone())],
                    value,
                    retired,
                },
                ctx,
            ));
        }

        let lone = self.lone.take();
        let value = self.newest_value.take().unwrap_or(JsonValue::Null);
        let batch = self.ops.take();
        let retired = self.retired;
        self.retired = false;

        if let Some(single) = lone {
            return Some((single, ctx));
        }
        let ops = match batch {
            PendingBatch::Ops(ops) => ops,
            PendingBatch::Replace => vec![DeltaOp::Replace(value.clone())],
        };
        Some((
            JsonWatchCall::Value {
                value,
                ops,
                retired,
            },
            ctx,
        ))
    }

    fn clear(&mut self) {
        let _ = self.ops.take();
        self.lone = None;
        self.newest_value = None;
        self.newest_context = None;
        self.retired = false;
        self.failure = None;
        self.replace_next = false;
    }
}

async fn run_json_watch_actor(
    mut rx: mpsc::UnboundedReceiver<JsonWatchCmd>,
    value_tx: watch::Sender<JsonValue>,
    closed_tx: watch::Sender<Option<WatchEnd>>,
    mut detach: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    let mut queue = PendingJsonQueue::new();
    let mut listener: Option<JsonWatchListener> = None;
    let mut ending = false;
    let mut terminated: Option<WatchEnd> = None;

    let mut terminate = |end: WatchEnd,
                         q: &mut PendingJsonQueue,
                         detach_slot: &mut Option<Arc<dyn Fn() + Send + Sync>>,
                         term_slot: &mut Option<WatchEnd>| {
        if term_slot.is_some() {
            return;
        }
        *term_slot = Some(end.clone());
        q.clear();
        if let Some(cb) = detach_slot.take() {
            cb();
        }
        let _ = closed_tx.send(Some(end));
    };

    while terminated.is_none() {
        if listener.is_some() {
            while terminated.is_none() {
                while let Ok(cmd) = rx.try_recv() {
                    handle_json_cmd(
                        cmd,
                        &mut queue,
                        &mut ending,
                        &mut listener,
                        &mut detach,
                        &mut terminated,
                        &mut terminate,
                    );
                }
                if terminated.is_some() {
                    break;
                }
                let Some((call, frame_ctx)) = queue.take_next() else {
                    if ending {
                        terminate(
                            WatchEnd::ended(),
                            &mut queue,
                            &mut detach,
                            &mut terminated,
                        );
                    }
                    break;
                };
                if let JsonWatchCall::Value { ref value, .. } = call {
                    let _ = value_tx.send(value.clone());
                }
                let Some(cb) = listener.as_mut() else {
                    break;
                };
                let res = cb(call, frame_ctx.without_abort_signal()).await;
                if let Err(err) = res {
                    terminate(
                        WatchEnd {
                            kind: WatchEndKind::ListenerError,
                            message: Some(err),
                        },
                        &mut queue,
                        &mut detach,
                        &mut terminated,
                    );
                    break;
                }
            }
        }
        if terminated.is_some() {
            break;
        }
        let Some(cmd) = rx.recv().await else {
            terminate(WatchEnd::ended(), &mut queue, &mut detach, &mut terminated);
            break;
        };
        handle_json_cmd(
            cmd,
            &mut queue,
            &mut ending,
            &mut listener,
            &mut detach,
            &mut terminated,
            &mut terminate,
        );
    }
}

fn handle_json_cmd(
    cmd: JsonWatchCmd,
    queue: &mut PendingJsonQueue,
    ending: &mut bool,
    listener: &mut Option<JsonWatchListener>,
    detach: &mut Option<Arc<dyn Fn() + Send + Sync>>,
    terminated: &mut Option<WatchEnd>,
    terminate: &mut impl FnMut(
        WatchEnd,
        &mut PendingJsonQueue,
        &mut Option<Arc<dyn Fn() + Send + Sync>>,
        &mut Option<WatchEnd>,
    ),
) {
    match cmd {
        JsonWatchCmd::Advance { call, context } => {
            if terminated.is_none() && !*ending {
                queue.push(call, context);
            }
        }
        JsonWatchCmd::EndAfterDelivery => {
            if terminated.is_none() && !*ending {
                *ending = true;
                if !queue.has_pending() {
                    terminate(WatchEnd::ended(), queue, detach, terminated);
                }
            }
        }
        JsonWatchCmd::Terminate(end) => {
            *listener = None;
            terminate(end, queue, detach, terminated);
        }
        JsonWatchCmd::Start {
            listener: new_listener,
            reply,
        } => {
            if listener.is_some() {
                let _ = reply.send(Err("Watch is already started".to_owned()));
            } else if terminated.is_some() {
                let _ = reply.send(Err("Watch is stopped".to_owned()));
            } else {
                *listener = Some(new_listener);
                let _ = reply.send(Ok(()));
            }
        }
    }
}

const MAX_PENDING_NATIVE_VALUES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeWatchCall<T> {
    Value(T),
    Failed(String),
}

pub type NativeWatchListener<T> = Box<
    dyn FnMut(
            NativeWatchCall<T>,
            Context,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>
        + Send,
>;

enum NativeWatchCmd<T> {
    Advance {
        value: T,
        context: Context,
    },
    Fail {
        error: String,
        context: Context,
    },
    EndAfterDelivery,
    Terminate(WatchEnd),
    Start {
        listener: NativeWatchListener<T>,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
}

/// Bounded 100-item native value watch handle (`@earendil-works/chord/watch`).
#[derive(Clone)]
pub struct NativeWatch<T: Clone + Send + Sync + 'static> {
    tx: mpsc::UnboundedSender<NativeWatchCmd<T>>,
    value_rx: watch::Receiver<T>,
    closed_rx: watch::Receiver<Option<WatchEnd>>,
}

impl<T: Clone + Send + Sync + 'static> NativeWatch<T> {
    pub fn new(initial: T, detach: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (value_tx, value_rx) = watch::channel(initial);
        let (closed_tx, closed_rx) = watch::channel(None);
        tokio::spawn(run_native_watch_actor(rx, value_tx, closed_tx, detach));
        Self {
            tx,
            value_rx,
            closed_rx,
        }
    }

    pub fn value(&self) -> T {
        self.value_rx.borrow().clone()
    }

    pub fn advance(&self, value: T, context: Context) {
        let _ = self.tx.send(NativeWatchCmd::Advance { value, context });
    }

    pub fn fail(&self, error: impl Into<String>, context: Context) {
        let _ = self.tx.send(NativeWatchCmd::Fail {
            error: error.into(),
            context,
        });
    }

    pub fn end_after_delivery(&self) {
        let _ = self.tx.send(NativeWatchCmd::EndAfterDelivery);
    }

    pub async fn start(&self, listener: NativeWatchListener<T>) -> Result<(), String> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .tx
            .send(NativeWatchCmd::Start {
                listener,
                reply: reply_tx,
            })
            .is_err()
        {
            return Err("Watch is stopped".to_owned());
        }
        reply_rx
            .await
            .unwrap_or_else(|_| Err("Watch is stopped".to_owned()))
    }

    pub async fn stop(&self) -> WatchEnd {
        let _ = self
            .tx
            .send(NativeWatchCmd::Terminate(WatchEnd::stopped()));
        self.closed().await
    }

    pub async fn closed(&self) -> WatchEnd {
        let mut rx = self.closed_rx.clone();
        loop {
            if let Some(end) = rx.borrow_and_update().clone() {
                return end;
            }
            if rx.changed().await.is_err() {
                return WatchEnd::stopped();
            }
        }
    }
}

async fn run_native_watch_actor<T: Clone + Send + Sync + 'static>(
    mut rx: mpsc::UnboundedReceiver<NativeWatchCmd<T>>,
    value_tx: watch::Sender<T>,
    closed_tx: watch::Sender<Option<WatchEnd>>,
    mut detach: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    let mut pending: VecDeque<(NativeWatchCall<T>, Context)> = VecDeque::new();
    let mut listener: Option<NativeWatchListener<T>> = None;
    let mut ending = false;
    let mut terminated: Option<WatchEnd> = None;

    let mut terminate = |end: WatchEnd,
                         q: &mut VecDeque<(NativeWatchCall<T>, Context)>,
                         detach_slot: &mut Option<Arc<dyn Fn() + Send + Sync>>,
                         term_slot: &mut Option<WatchEnd>| {
        if term_slot.is_some() {
            return;
        }
        *term_slot = Some(end.clone());
        q.clear();
        if let Some(cb) = detach_slot.take() {
            cb();
        }
        let _ = closed_tx.send(Some(end));
    };

    while terminated.is_none() {
        if listener.is_some() {
            while terminated.is_none() {
                while let Ok(cmd) = rx.try_recv() {
                    handle_native_cmd(
                        cmd,
                        &mut pending,
                        &mut ending,
                        &mut listener,
                        &mut detach,
                        &mut terminated,
                        &mut terminate,
                    );
                }
                if terminated.is_some() {
                    break;
                }
                let Some((call, frame_ctx)) = pending.pop_front() else {
                    if ending {
                        terminate(
                            WatchEnd::ended(),
                            &mut pending,
                            &mut detach,
                            &mut terminated,
                        );
                    }
                    break;
                };
                if let NativeWatchCall::Value(ref v) = call {
                    let _ = value_tx.send(v.clone());
                }
                let Some(cb) = listener.as_mut() else {
                    break;
                };
                if let Err(err) = cb(call, frame_ctx.without_abort_signal()).await {
                    terminate(
                        WatchEnd {
                            kind: WatchEndKind::ListenerError,
                            message: Some(err),
                        },
                        &mut pending,
                        &mut detach,
                        &mut terminated,
                    );
                    break;
                }
            }
        }
        if terminated.is_some() {
            break;
        }
        let Some(cmd) = rx.recv().await else {
            terminate(
                WatchEnd::ended(),
                &mut pending,
                &mut detach,
                &mut terminated,
            );
            break;
        };
        handle_native_cmd(
            cmd,
            &mut pending,
            &mut ending,
            &mut listener,
            &mut detach,
            &mut terminated,
            &mut terminate,
        );
    }
}

fn handle_native_cmd<T>(
    cmd: NativeWatchCmd<T>,
    pending: &mut VecDeque<(NativeWatchCall<T>, Context)>,
    ending: &mut bool,
    listener: &mut Option<NativeWatchListener<T>>,
    detach: &mut Option<Arc<dyn Fn() + Send + Sync>>,
    terminated: &mut Option<WatchEnd>,
    terminate: &mut impl FnMut(
        WatchEnd,
        &mut VecDeque<(NativeWatchCall<T>, Context)>,
        &mut Option<Arc<dyn Fn() + Send + Sync>>,
        &mut Option<WatchEnd>,
    ),
) {
    match cmd {
        NativeWatchCmd::Advance { value, context } => {
            if terminated.is_none() && !*ending {
                if matches!(pending.back(), Some((NativeWatchCall::Failed(_), _))) {
                    pending.clear();
                }
                if pending.len() < MAX_PENDING_NATIVE_VALUES {
                    pending.push_back((NativeWatchCall::Value(value), context));
                } else {
                    pending.clear();
                    pending.push_back((NativeWatchCall::Value(value), context));
                }
            }
        }
        NativeWatchCmd::Fail { error, context } => {
            if terminated.is_none() && !*ending {
                pending.clear();
                pending.push_back((NativeWatchCall::Failed(error), context));
            }
        }
        NativeWatchCmd::EndAfterDelivery => {
            if terminated.is_none() && !*ending {
                *ending = true;
                if pending.is_empty() {
                    terminate(WatchEnd::ended(), pending, detach, terminated);
                }
            }
        }
        NativeWatchCmd::Terminate(end) => {
            *listener = None;
            terminate(end, pending, detach, terminated);
        }
        NativeWatchCmd::Start {
            listener: new_listener,
            reply,
        } => {
            if listener.is_some() {
                let _ = reply.send(Err("Watch is already started".to_owned()));
            } else if terminated.is_some() {
                let _ = reply.send(Err("Watch is stopped".to_owned()));
            } else {
                *listener = Some(new_listener);
                let _ = reply.send(Ok(()));
            }
        }
    }
}
