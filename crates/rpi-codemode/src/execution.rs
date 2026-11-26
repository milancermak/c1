use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rpi_foundation::{AbortController, AbortSignal, Context, background_context};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Notify, mpsc};

use crate::identifier::{is_js_identifier, to_codemode_identifier};
use crate::protocol::{
    BridgeError, CallOutcome, CallTarget, CodemodeCall, CodemodeCallStatus, CodemodeError,
    CodemodeHostCall, CodemodeOutputItem, CodemodeResult, DeterministicConfig, ExecutionEvent,
    HostToWorkerMessage, VmGlobalSpec, VmOutput, VmStartData, VmToolSpec, WorkerToHostMessage,
    parse_bridge_json, parse_script_error, parse_store_writes,
};

pub const DEFAULT_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;

const RESERVED_GLOBALS: &[&str] = &[
    "tools",
    "ALL_TOOLS",
    "console",
    "text",
    "image",
    "exit",
    "globalThis",
    "store",
    "load",
];

#[derive(Debug, Clone)]
pub struct CodemodeToolContext {
    pub context: Context,
    pub signal: AbortSignal,
}

pub type ToolFuture = Pin<Box<dyn Future<Output = Result<Option<Value>, String>> + Send>>;

pub trait CodemodeToolExecutor: Send + Sync + 'static {
    fn execute(&self, args: Option<Value>, context: CodemodeToolContext) -> ToolFuture;
}

impl<F, Fut> CodemodeToolExecutor for F
where
    F: Fn(Option<Value>, CodemodeToolContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<Value>, String>> + Send + 'static,
{
    fn execute(&self, args: Option<Value>, context: CodemodeToolContext) -> ToolFuture {
        Box::pin((self)(args, context))
    }
}

#[derive(Clone)]
pub struct CodemodeTool {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Option<Value>,
    pub output_schema: Option<Value>,
    pub spread: bool,
    pub signature: Option<String>,
    executor: Arc<dyn CodemodeToolExecutor>,
}

impl fmt::Debug for CodemodeTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodemodeTool")
            .field("name", &self.name)
            .field("description", &self.description)
            .field("spread", &self.spread)
            .finish()
    }
}

impl CodemodeTool {
    pub fn new<F, Fut>(name: impl Into<String>, func: F) -> Self
    where
        F: Fn(Option<Value>, CodemodeToolContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        let wrapped = move |args: Option<Value>, ctx: CodemodeToolContext| {
            let fut = func(args, ctx);
            async move { fut.await.map(Some) }
        };
        Self {
            name: name.into(),
            description: None,
            input_schema: None,
            output_schema: None,
            spread: false,
            signature: None,
            executor: Arc::new(wrapped),
        }
    }

    pub fn new_optional<E: CodemodeToolExecutor>(name: impl Into<String>, executor: E) -> Self {
        Self {
            name: name.into(),
            description: None,
            input_schema: None,
            output_schema: None,
            spread: false,
            signature: None,
            executor: Arc::new(executor),
        }
    }

    pub fn sync_fn<F>(name: impl Into<String>, func: F) -> Self
    where
        F: Fn(Option<Value>) -> Result<Value, String> + Send + Sync + 'static,
    {
        Self::new(name, move |args, _ctx| {
            let res = func(args);
            async move { res }
        })
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn with_input_schema(mut self, schema: Value) -> Self {
        self.input_schema = Some(schema);
        self
    }

    pub fn with_output_schema(mut self, schema: Value) -> Self {
        self.output_schema = Some(schema);
        self
    }

    pub fn with_spread(mut self, spread: bool) -> Self {
        self.spread = spread;
        self
    }

    pub fn with_signature(mut self, signature: impl Into<String>) -> Self {
        self.signature = Some(signature.into());
        self
    }

    pub fn run(&self, args: Option<Value>, context: CodemodeToolContext) -> ToolFuture {
        self.executor.execute(args, context)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodemodeDeclaredTool {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub js_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl CodemodeDeclaredTool {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            js_name: None,
            description: None,
        }
    }

    pub fn with_js_name(mut self, js_name: impl Into<String>) -> Self {
        self.js_name = Some(js_name.into());
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodeDeclaredGlobal {
    pub name: String,
    #[serde(default)]
    pub spread: bool,
}

impl CodemodeDeclaredGlobal {
    pub fn new(name: impl Into<String>, spread: bool) -> Self {
        Self {
            name: name.into(),
            spread,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CodemodeExecuteOptions {
    pub context: Context,
    pub signal: Option<AbortSignal>,
    pub timeout_ms: Option<Option<u64>>,
    pub memory_limit_bytes: Option<Option<usize>>,
    pub store: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
pub struct CodemodeRunOptions {
    pub started_at: f64,
    pub seed: u32,
    pub tools: Vec<CodemodeDeclaredTool>,
    pub globals: Vec<CodemodeDeclaredGlobal>,
    pub store: BTreeMap<String, Value>,
    pub context: Context,
    pub signal: Option<AbortSignal>,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: Option<Option<usize>>,
}

impl CodemodeRunOptions {
    pub fn new(started_at: f64, seed: u32) -> Self {
        Self {
            started_at,
            seed,
            tools: Vec::new(),
            globals: Vec::new(),
            store: BTreeMap::new(),
            context: background_context(),
            signal: None,
            timeout_ms: None,
            memory_limit_bytes: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    Closed,
    InvalidConfig(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("Sandbox is closed"),
            Self::InvalidConfig(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SandboxError {}

pub(crate) fn check_global_names<'a>(
    names_iter: impl IntoIterator<Item = &'a str>,
) -> Result<(), SandboxError> {
    let mut names = BTreeSet::new();
    let mut namespaces = BTreeSet::new();
    for raw_name in names_iter {
        let parts: Vec<&str> = raw_name.split('.').collect();
        if parts.is_empty()
            || parts.len() > 2
            || !parts.iter().all(|part| is_js_identifier(part))
            || RESERVED_GLOBALS.contains(&parts[0])
        {
            return Err(SandboxError::InvalidConfig(format!(
                "Invalid global name \"{raw_name}\""
            )));
        }
        if !names.insert(raw_name.to_owned()) {
            return Err(SandboxError::InvalidConfig(format!(
                "Global \"{raw_name}\" is already registered"
            )));
        }
        if parts.len() == 2 {
            namespaces.insert(parts[0].to_owned());
        }
    }
    for ns in namespaces {
        if names.contains(&ns) {
            return Err(SandboxError::InvalidConfig(format!(
                "Global \"{ns}\" conflicts with the namespace \"{ns}\""
            )));
        }
    }
    Ok(())
}

pub(crate) fn serialize_store(store: &BTreeMap<String, Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in store {
        if let Ok(json) = serde_json::to_string(v) {
            out.insert(k.clone(), json);
        }
    }
    out
}

pub(crate) struct VmChannel {
    pub rx: mpsc::UnboundedReceiver<VmOutput>,
    pub deliver_fn: Box<dyn FnMut(HostToWorkerMessage) + Send>,
    pub interrupt_flag: Arc<AtomicBool>,
}

impl VmChannel {
    pub fn post(&mut self, msg: HostToWorkerMessage) {
        (self.deliver_fn)(msg);
    }

    pub fn stop(&self) {
        self.interrupt_flag.store(true, Ordering::Release);
    }
}

pub(crate) trait VmLauncher: Send + Sync + 'static {
    fn launch(
        &self,
        data: VmStartData,
        deadline: Option<Instant>,
    ) -> Result<VmChannel, String>;
}

struct DeliverCommand {
    message: HostToWorkerMessage,
    is_ok: bool,
}

/// Host-side handle to a running deterministic Code Mode execution.
pub struct Execution {
    event_rx: mpsc::UnboundedReceiver<ExecutionEvent>,
    deliver_tx: mpsc::UnboundedSender<DeliverCommand>,
    abort_controller: AbortController,
    finished: Arc<AtomicBool>,
    delivered_seqs: BTreeSet<u64>,
    waiting_calls: BTreeSet<u64>,
}

impl Execution {
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }

    pub async fn next_event(&mut self) -> Option<ExecutionEvent> {
        let ev = self.event_rx.recv().await?;
        match &ev {
            ExecutionEvent::Call(call) => {
                self.waiting_calls.insert(call.id);
            }
            ExecutionEvent::Settled(_) => {
                self.waiting_calls.clear();
            }
            _ => {}
        }
        Some(ev)
    }

    pub fn deliver(
        &mut self,
        seq: u64,
        now: f64,
        id: u64,
        outcome: CallOutcome,
    ) -> Result<(), BridgeError> {
        if self.is_finished() {
            return Ok(());
        }
        if !now.is_finite() {
            return Err(BridgeError::new(format!(
                "The clock value of result {seq} is not a finite number"
            )));
        }
        if seq < 1 || self.delivered_seqs.contains(&seq) {
            return Err(BridgeError::new(format!(
                "Result number {seq} is not a positive integer used once"
            )));
        }
        if !self.waiting_calls.contains(&id) {
            return Err(BridgeError::new(format!(
                "Call {id} is not waiting for a result"
            )));
        }

        let (ok, payload, properties) = match outcome {
            CallOutcome::Resolved(val) => {
                let json = match val {
                    None => None,
                    Some(v) => Some(
                        serde_json::to_string(&v)
                            .map_err(|e| BridgeError::new(format!("Cannot serialize result: {e}")))?,
                    ),
                };
                (true, json, None)
            }
            CallOutcome::Rejected {
                message,
                properties,
            } => {
                let props_json = match properties {
                    None => None,
                    Some(map) => Some(
                        serde_json::to_string(&map).map_err(|e| {
                            BridgeError::new(format!("Cannot serialize error properties: {e}"))
                        })?,
                    ),
                };
                (false, Some(message), props_json)
            }
        };

        self.delivered_seqs.insert(seq);
        self.waiting_calls.remove(&id);
        let _ = self.deliver_tx.send(DeliverCommand {
            message: HostToWorkerMessage {
                id,
                ok,
                payload,
                properties,
                seq: Some(seq),
                now: Some(now),
            },
            is_ok: ok,
        });
        Ok(())
    }

    /// Injects a raw unvalidated protocol frame for bridge-resilience testing or custom replay harnesses.
    pub fn deliver_raw(&self, id: u64, seq: Option<u64>, now: Option<f64>, ok: bool, payload: Option<String>) {
        let _ = self.deliver_tx.send(DeliverCommand {
            message: HostToWorkerMessage {
                id,
                ok,
                payload,
                properties: None,
                seq,
                now,
            },
            is_ok: ok,
        });
    }

    pub fn abort(&mut self, reason: impl Into<String>) {
        self.waiting_calls.clear();
        self.abort_controller.abort(reason);
    }

    pub async fn wait(mut self) -> CodemodeResult {
        while let Some(ev) = self.next_event().await {
            if let ExecutionEvent::Settled(res) = ev {
                return res;
            }
        }
        CodemodeResult::err(
            CodemodeError::sandbox("Execution channel closed without settling"),
            Vec::new(),
            Vec::new(),
            None,
        )
    }
}

struct ActiveGuard {
    count: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }
}

pub(crate) struct SandboxCore {
    tools: BTreeMap<String, CodemodeTool>,
    globals: BTreeMap<String, CodemodeTool>,
    timeout_ms: Option<u64>,
    memory_limit_bytes: Option<usize>,
    launcher: Arc<dyn VmLauncher>,
    closed: AtomicBool,
    close_controller: AbortController,
    active_count: Arc<AtomicUsize>,
    active_notify: Arc<Notify>,
}

impl SandboxCore {
    pub fn new(
        tools: Vec<CodemodeTool>,
        globals: Vec<CodemodeTool>,
        timeout_ms: Option<u64>,
        memory_limit_bytes: Option<usize>,
        launcher: Arc<dyn VmLauncher>,
    ) -> Result<Self, SandboxError> {
        check_global_names(globals.iter().map(|g| g.name.as_str()))?;
        let mut tools_map = BTreeMap::new();
        for tool in tools {
            if tools_map.contains_key(&tool.name) {
                return Err(SandboxError::InvalidConfig(format!(
                    "Tool \"{}\" is already registered",
                    tool.name
                )));
            }
            tools_map.insert(tool.name.clone(), tool);
        }
        let mut globals_map = BTreeMap::new();
        for global in globals {
            globals_map.insert(global.name.clone(), global);
        }
        Ok(Self {
            tools: tools_map,
            globals: globals_map,
            timeout_ms,
            memory_limit_bytes,
            launcher,
            closed: AtomicBool::new(false),
            close_controller: AbortController::new(),
            active_count: Arc::new(AtomicUsize::new(0)),
            active_notify: Arc::new(Notify::new()),
        })
    }

    pub fn register_tool(&mut self, tool: CodemodeTool) -> Result<(), SandboxError> {
        if self.tools.contains_key(&tool.name) {
            return Err(SandboxError::InvalidConfig(format!(
                "Tool \"{}\" is already registered",
                tool.name
            )));
        }
        self.tools.insert(tool.name.clone(), tool);
        Ok(())
    }

    pub fn unregister_tool(&mut self, name: &str) -> bool {
        self.tools.remove(name).is_some()
    }

    pub fn tools(&self) -> Vec<CodemodeTool> {
        self.tools.values().cloned().collect()
    }

    pub fn globals(&self) -> Vec<CodemodeTool> {
        self.globals.values().cloned().collect()
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_controller.abort("Sandbox closed");
        loop {
            if self.active_count.load(Ordering::Acquire) == 0 {
                break;
            }
            let notified = self.active_notify.notified();
            if self.active_count.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }
    }

    pub fn start(
        &self,
        code: &str,
        options: CodemodeRunOptions,
    ) -> Result<Execution, SandboxError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SandboxError::Closed);
        }
        if !options.started_at.is_finite() || options.started_at < 0.0 {
            return Err(SandboxError::InvalidConfig(
                "startedAt must be a non-negative number of milliseconds since the epoch"
                    .to_owned(),
            ));
        }
        let mut seen_names = BTreeSet::new();
        let mut seen_js_names = BTreeSet::new();
        let mut vm_tools = Vec::with_capacity(options.tools.len());
        for tool in &options.tools {
            if !seen_names.insert(tool.name.clone()) {
                return Err(SandboxError::InvalidConfig(
                    "Tool names must be unique".to_owned(),
                ));
            }
            let js_name = tool
                .js_name
                .clone()
                .unwrap_or_else(|| to_codemode_identifier(&tool.name));
            if !seen_js_names.insert(js_name.clone()) {
                return Err(SandboxError::InvalidConfig(
                    "Tool script names must be unique".to_owned(),
                ));
            }
            vm_tools.push(VmToolSpec {
                name: tool.name.clone(),
                js_name,
                description: tool.description.clone().unwrap_or_default(),
            });
        }
        check_global_names(options.globals.iter().map(|g| g.name.as_str()))?;
        let vm_globals = options
            .globals
            .iter()
            .map(|g| VmGlobalSpec {
                name: g.name.clone(),
                spread: g.spread,
            })
            .collect();

        let memory_limit_bytes = options.memory_limit_bytes.unwrap_or(self.memory_limit_bytes);
        let data = VmStartData {
            code: code.to_owned(),
            tools: vm_tools,
            globals: vm_globals,
            memory_limit_bytes,
            store: serialize_store(&options.store),
            deterministic: Some(DeterministicConfig {
                started_at: options.started_at,
                seed: options.seed,
            }),
        };

        Ok(self.spawn_execution_driver(
            data,
            options.timeout_ms,
            options.context,
            options.signal,
            None,
        ))
    }

    pub async fn execute(
        &self,
        code: &str,
        options: CodemodeExecuteOptions,
    ) -> Result<CodemodeResult, SandboxError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SandboxError::Closed);
        }
        let tools_snapshot = self.tools.clone();
        let globals_snapshot = self.globals.clone();

        let vm_tools = tools_snapshot
            .values()
            .map(|t| VmToolSpec {
                name: t.name.clone(),
                js_name: to_codemode_identifier(&t.name),
                description: t.description.clone().unwrap_or_default(),
            })
            .collect();
        let vm_globals = globals_snapshot
            .values()
            .map(|g| VmGlobalSpec {
                name: g.name.clone(),
                spread: g.spread,
            })
            .collect();

        let timeout_ms = options.timeout_ms.unwrap_or(self.timeout_ms);
        let memory_limit_bytes = options.memory_limit_bytes.unwrap_or(self.memory_limit_bytes);
        let data = VmStartData {
            code: code.to_owned(),
            tools: vm_tools,
            globals: vm_globals,
            memory_limit_bytes,
            store: serialize_store(&options.store),
            deterministic: None,
        };

        let exec = self.spawn_execution_driver(
            data,
            timeout_ms,
            options.context,
            options.signal,
            Some(AutoExecutors {
                tools: tools_snapshot,
                globals: globals_snapshot,
            }),
        );
        Ok(exec.wait().await)
    }

    fn spawn_execution_driver(
        &self,
        data: VmStartData,
        timeout_ms: Option<u64>,
        caller_context: Context,
        extra_signal: Option<AbortSignal>,
        auto_executors: Option<AutoExecutors>,
    ) -> Execution {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (deliver_tx, mut deliver_rx) = mpsc::unbounded_channel::<DeliverCommand>();
        let finished = Arc::new(AtomicBool::new(false));
        let exec_abort_controller = AbortController::new();
        let fallback_signal = exec_abort_controller.signal();

        let mut combined_ctx = caller_context.with_abort_signal(self.close_controller.signal());
        if let Some(sig) = extra_signal {
            combined_ctx = combined_ctx.with_abort_signal(sig);
        }
        combined_ctx = combined_ctx.with_abort_signal(fallback_signal.clone());

        self.active_count.fetch_add(1, Ordering::AcqRel);
        let guard = ActiveGuard {
            count: Arc::clone(&self.active_count),
            notify: Arc::clone(&self.active_notify),
        };

        let launcher = Arc::clone(&self.launcher);
        let finished_flag = Arc::clone(&finished);

        tokio::spawn(async move {
            let _guard = guard;

            if let Some(sig) = combined_ctx.abort_signal()
                && let Some(reason) = sig.reason()
            {
                finished_flag.store(true, Ordering::Release);
                let _ = event_tx.send(ExecutionEvent::Settled(CodemodeResult::err(
                    CodemodeError::aborted(reason),
                    Vec::new(),
                    Vec::new(),
                    None,
                )));
                return;
            }

            if timeout_ms == Some(0) {
                finished_flag.store(true, Ordering::Release);
                let _ = event_tx.send(ExecutionEvent::Settled(CodemodeResult::err(
                    CodemodeError::timeout("Execution timed out after 0 ms"),
                    Vec::new(),
                    Vec::new(),
                    None,
                )));
                return;
            }

            let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
            let mut channel = match launcher.launch(data, deadline) {
                Ok(ch) => ch,
                Err(err) => {
                    finished_flag.store(true, Ordering::Release);
                    let _ = event_tx.send(ExecutionEvent::Settled(CodemodeResult::err(
                        CodemodeError::sandbox(err),
                        Vec::new(),
                        Vec::new(),
                        None,
                    )));
                    return;
                }
            };

            let mut output: Vec<CodemodeOutputItem> = Vec::new();
            let mut calls: Vec<CodemodeCall> = Vec::new();
            let mut pending: BTreeMap<u64, PendingRecord> = BTreeMap::new();
            let (auto_done_tx, mut auto_done_rx) = mpsc::unbounded_channel::<AutoCallReply>();

            let abort_signal = combined_ctx
                .abort_signal()
                .cloned()
                .unwrap_or(fallback_signal);

            let sleep_deadline = deadline.map(tokio::time::Instant::from_std);

            let settle_and_send = |res: CodemodeResult,
                                   channel: &VmChannel,
                                   pending: &mut BTreeMap<u64, PendingRecord>,
                                   calls: &mut [CodemodeCall]| {
                finished_flag.store(true, Ordering::Release);
                channel.stop();
                let now = Instant::now();
                for rec in pending.values() {
                    if let Some(idx) = rec.call_index
                        && let Some(call_entry) = calls.get_mut(idx)
                    {
                        call_entry.duration_ms =
                            now.saturating_duration_since(rec.started_at).as_secs_f64() * 1000.0;
                    }
                    rec.controller.abort("Execution ended");
                }
                pending.clear();
                let mut final_res = res;
                final_res.calls = calls.to_vec();
                let _ = event_tx.send(ExecutionEvent::Settled(final_res));
            };

            loop {
                tokio::select! {
                    biased;

                    aborted = abort_signal.cancelled() => {
                        let res = CodemodeResult::err(
                            CodemodeError::aborted(aborted.reason),
                            output,
                            Vec::new(),
                            None,
                        );
                        settle_and_send(res, &channel, &mut pending, &mut calls);
                        return;
                    }

                    () = async {
                        match sleep_deadline {
                            Some(dl) => tokio::time::sleep_until(dl).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let ms = timeout_ms.unwrap_or(0);
                        let res = CodemodeResult::err(
                            CodemodeError::timeout(format!("Execution timed out after {ms} ms")),
                            output,
                            Vec::new(),
                            None,
                        );
                        settle_and_send(res, &channel, &mut pending, &mut calls);
                        return;
                    }

                    Some(cmd) = deliver_rx.recv() => {
                        if let Some(rec) = pending.remove(&cmd.message.id)
                            && let Some(idx) = rec.call_index
                            && let Some(call_entry) = calls.get_mut(idx)
                        {
                            call_entry.status = if cmd.is_ok {
                                CodemodeCallStatus::Ok
                            } else {
                                CodemodeCallStatus::Error
                            };
                            call_entry.duration_ms = Instant::now()
                                .saturating_duration_since(rec.started_at)
                                .as_secs_f64()
                                * 1000.0;
                        }
                        channel.post(cmd.message);
                    }

                    Some(reply) = auto_done_rx.recv() => {
                        let Some(rec) = pending.remove(&reply.id) else {
                            continue;
                        };
                        if let Some(idx) = rec.call_index
                            && let Some(call_entry) = calls.get_mut(idx)
                        {
                            call_entry.status = reply.status;
                            call_entry.duration_ms = reply.duration_ms;
                        }
                        channel.post(reply.message);
                    }

                    maybe_vm = channel.rx.recv() => {
                        let Some(vm_out) = maybe_vm else {
                            let res = CodemodeResult::err(
                                CodemodeError::sandbox("Worker exited before the script settled"),
                                output,
                                Vec::new(),
                                None,
                            );
                            settle_and_send(res, &channel, &mut pending, &mut calls);
                            return;
                        };

                        match vm_out {
                            VmOutput::BudgetExhausted { budget } => {
                                let res = CodemodeResult::err(
                                    CodemodeError::timeout(format!(
                                        "Execution exceeded its interrupt budget of {budget}"
                                    )),
                                    output,
                                    Vec::new(),
                                    None,
                                );
                                settle_and_send(res, &channel, &mut pending, &mut calls);
                                return;
                            }
                            VmOutput::Message(msg) => {
                                match handle_worker_message(
                                    msg,
                                    &mut output,
                                    &mut calls,
                                    &mut pending,
                                    &event_tx,
                                    auto_executors.as_ref(),
                                    &combined_ctx,
                                    &auto_done_tx,
                                ) {
                                    Ok(None) => {}
                                    Ok(Some(terminal_res)) => {
                                        settle_and_send(terminal_res, &channel, &mut pending, &mut calls);
                                        return;
                                    }
                                    Err(bridge_err) => {
                                        let res = CodemodeResult::err(
                                            CodemodeError::sandbox(format!(
                                                "Sandbox bridge broken: {}. The script may have modified built-ins such as a prototype's toJSON.",
                                                bridge_err.message
                                            )),
                                            output,
                                            Vec::new(),
                                            None,
                                        );
                                        settle_and_send(res, &channel, &mut pending, &mut calls);
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        Execution {
            event_rx,
            deliver_tx,
            abort_controller: exec_abort_controller,
            finished,
            delivered_seqs: BTreeSet::new(),
            waiting_calls: BTreeSet::new(),
        }
    }
}

struct AutoExecutors {
    tools: BTreeMap<String, CodemodeTool>,
    globals: BTreeMap<String, CodemodeTool>,
}

struct PendingRecord {
    call_index: Option<usize>,
    started_at: Instant,
    controller: AbortController,
}

struct AutoCallReply {
    id: u64,
    status: CodemodeCallStatus,
    duration_ms: f64,
    message: HostToWorkerMessage,
}

#[allow(clippy::too_many_arguments)]
fn handle_worker_message(
    msg: WorkerToHostMessage,
    output: &mut Vec<CodemodeOutputItem>,
    calls: &mut Vec<CodemodeCall>,
    pending: &mut BTreeMap<u64, PendingRecord>,
    event_tx: &mpsc::UnboundedSender<ExecutionEvent>,
    auto_executors: Option<&AutoExecutors>,
    base_ctx: &Context,
    auto_done_tx: &mpsc::UnboundedSender<AutoCallReply>,
) -> Result<Option<CodemodeResult>, BridgeError> {
    match msg {
        WorkerToHostMessage::Started { fingerprint } => {
            let _ = event_tx.send(ExecutionEvent::Started(fingerprint));
            Ok(None)
        }
        WorkerToHostMessage::Output { item } => {
            output.push(item.clone());
            let _ = event_tx.send(ExecutionEvent::Output(item));
            Ok(None)
        }
        WorkerToHostMessage::Idle { seq, issued } => {
            let _ = event_tx.send(ExecutionEvent::Idle { seq, issued });
            Ok(None)
        }
        WorkerToHostMessage::Call {
            id,
            target,
            name,
            args,
        } => {
            if pending.contains_key(&id) {
                return Err(BridgeError::new(format!("duplicate call id {id}")));
            }
            let parsed_args = match args {
                None => None,
                Some(raw) => Some(parse_bridge_json(&raw, "call arguments")?),
            };
            let call_index = if target == CallTarget::Tool {
                let idx = calls.len();
                calls.push(CodemodeCall {
                    name: name.clone(),
                    status: CodemodeCallStatus::Cancelled,
                    duration_ms: 0.0,
                });
                Some(idx)
            } else {
                None
            };
            let started_at = Instant::now();
            let controller = AbortController::new();
            let call_signal = controller.signal();
            pending.insert(
                id,
                PendingRecord {
                    call_index,
                    started_at,
                    controller,
                },
            );

            if let Some(execs) = auto_executors {
                let maybe_tool = match target {
                    CallTarget::Tool => execs.tools.get(&name).cloned(),
                    CallTarget::Global => execs.globals.get(&name).cloned(),
                };
                let child_ctx = base_ctx.with_abort_signal(call_signal.clone());
                let tx = auto_done_tx.clone();
                let label = if target == CallTarget::Tool {
                    "tool"
                } else {
                    "global"
                };
                tokio::spawn(async move {
                    let outcome = match maybe_tool {
                        None => Err(format!("Unknown {label} \"{name}\"")),
                        Some(tool) => {
                            tool.run(
                                parsed_args,
                                CodemodeToolContext {
                                    context: child_ctx,
                                    signal: call_signal,
                                },
                            )
                            .await
                        }
                    };
                    let duration_ms =
                        Instant::now().saturating_duration_since(started_at).as_secs_f64() * 1000.0;
                    let (ok, payload, status) = match outcome {
                        Ok(val) => match val {
                            None => (true, None, CodemodeCallStatus::Ok),
                            Some(v) => match serde_json::to_string(&v) {
                                Ok(s) => (true, Some(s), CodemodeCallStatus::Ok),
                                Err(e) => (false, Some(e.to_string()), CodemodeCallStatus::Error),
                            },
                        },
                        Err(err_msg) => (false, Some(err_msg), CodemodeCallStatus::Error),
                    };
                    let _ = tx.send(AutoCallReply {
                        id,
                        status,
                        duration_ms,
                        message: HostToWorkerMessage {
                            id,
                            ok,
                            payload,
                            properties: None,
                            seq: None,
                            now: None,
                        },
                    });
                });
            } else {
                let _ = event_tx.send(ExecutionEvent::Call(CodemodeHostCall {
                    id,
                    target,
                    name,
                    args: parsed_args,
                }));
            }
            Ok(None)
        }
        WorkerToHostMessage::DoneOk {
            value,
            writes,
            during,
        } => {
            let parsed_val = match value {
                None => None,
                Some(raw) => Some(parse_bridge_json(&raw, "return value")?),
            };
            let (store_writes, writes_log) = parse_store_writes(&writes)?;
            Ok(Some(CodemodeResult::ok(
                parsed_val,
                std::mem::take(output),
                Vec::new(),
                store_writes,
                writes_log,
                during,
            )))
        }
        WorkerToHostMessage::DoneErr { error, during } => {
            let parsed_err = parse_script_error(&error)?;
            Ok(Some(CodemodeResult::err(
                parsed_err,
                std::mem::take(output),
                Vec::new(),
                during,
            )))
        }
        WorkerToHostMessage::Crash { message } => Ok(Some(CodemodeResult::err(
            CodemodeError::sandbox(message),
            std::mem::take(output),
            Vec::new(),
            None,
        ))),
    }
}
