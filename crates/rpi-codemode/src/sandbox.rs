use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use tokio::sync::mpsc;

use crate::execution::{
    CodemodeExecuteOptions, CodemodeRunOptions, CodemodeTool, DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_TIMEOUT_MS, Execution, SandboxCore, SandboxError, VmChannel, VmLauncher,
};
use crate::protocol::{CodemodeResult, HostToWorkerMessage, VmStartData};
use crate::qjs::{INLINE_MAX_STACK_SIZE, MAX_STACK_SIZE};
use crate::vm::{VmLaunchOptions, VmSession};

pub const DEFAULT_INTERRUPT_BUDGET: u64 = 100_000;

#[derive(Debug, Clone)]
pub struct CodemodeSandboxOptions {
    pub tools: Vec<CodemodeTool>,
    pub globals: Vec<CodemodeTool>,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: Option<usize>,
    pub max_stack_size: usize,
}

impl Default for CodemodeSandboxOptions {
    fn default() -> Self {
        Self {
            tools: Vec::new(),
            globals: Vec::new(),
            timeout_ms: Some(DEFAULT_TIMEOUT_MS),
            memory_limit_bytes: Some(DEFAULT_MEMORY_LIMIT_BYTES),
            max_stack_size: MAX_STACK_SIZE,
        }
    }
}

impl CodemodeSandboxOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_tools(mut self, tools: Vec<CodemodeTool>) -> Self {
        self.tools = tools;
        self
    }

    pub fn with_globals(mut self, globals: Vec<CodemodeTool>) -> Self {
        self.globals = globals;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_memory_limit_bytes(mut self, memory_limit_bytes: Option<usize>) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }
}

#[derive(Debug, Clone)]
pub struct InlineCodemodeSandboxOptions {
    pub tools: Vec<CodemodeTool>,
    pub globals: Vec<CodemodeTool>,
    pub timeout_ms: Option<u64>,
    pub memory_limit_bytes: Option<usize>,
    pub interrupt_budget: u64,
    pub max_stack_size: usize,
}

impl Default for InlineCodemodeSandboxOptions {
    fn default() -> Self {
        Self {
            tools: Vec::new(),
            globals: Vec::new(),
            timeout_ms: Some(DEFAULT_TIMEOUT_MS),
            memory_limit_bytes: Some(DEFAULT_MEMORY_LIMIT_BYTES),
            interrupt_budget: DEFAULT_INTERRUPT_BUDGET,
            max_stack_size: INLINE_MAX_STACK_SIZE,
        }
    }
}

impl InlineCodemodeSandboxOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_interrupt_budget(mut self, budget: u64) -> Self {
        self.interrupt_budget = budget;
        self
    }

    pub fn with_memory_limit_bytes(mut self, memory_limit_bytes: Option<usize>) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

struct WorkerThreadLauncher {
    max_stack_size: usize,
}

impl VmLauncher for WorkerThreadLauncher {
    fn launch(&self, data: VmStartData, deadline: Option<Instant>) -> Result<VmChannel, String> {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (in_tx, in_rx) = std::sync::mpsc::channel::<HostToWorkerMessage>();
        let interrupt_flag = Arc::new(AtomicBool::new(false));
        let thread_interrupt = Arc::clone(&interrupt_flag);
        let max_stack_size = self.max_stack_size;

        std::thread::Builder::new()
            .name("rpi-codemode-vm".to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut session = match VmSession::start(VmLaunchOptions {
                    data,
                    max_stack_size,
                    interrupt_flag: thread_interrupt,
                    interrupt_budget: None,
                    deadline,
                    tx: out_tx.clone(),
                }) {
                    Ok(session) => session,
                    Err(err) => {
                        let _ = out_tx.send(crate::protocol::VmOutput::Message(
                            crate::protocol::WorkerToHostMessage::Crash { message: err },
                        ));
                        return;
                    }
                };

                while let Ok(msg) = in_rx.recv() {
                    session.deliver(msg);
                }
                session.dispose();
            })
            .map_err(|err| format!("Failed to spawn VM worker thread: {err}"))?;

        Ok(VmChannel {
            rx: out_rx,
            deliver_fn: Box::new(move |msg| {
                let _ = in_tx.send(msg);
            }),
            interrupt_flag,
        })
    }
}

struct InlineLauncher {
    interrupt_budget: u64,
    max_stack_size: usize,
}

impl VmLauncher for InlineLauncher {
    fn launch(&self, data: VmStartData, deadline: Option<Instant>) -> Result<VmChannel, String> {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<HostToWorkerMessage>();
        let interrupt_flag = Arc::new(AtomicBool::new(false));
        let task_interrupt = Arc::clone(&interrupt_flag);
        let interrupt_budget = self.interrupt_budget;
        let max_stack_size = self.max_stack_size;

        tokio::spawn(async move {
            let mut session = match VmSession::start(VmLaunchOptions {
                data,
                max_stack_size,
                interrupt_flag: task_interrupt,
                interrupt_budget: Some(interrupt_budget),
                deadline,
                tx: out_tx.clone(),
            }) {
                Ok(session) => session,
                Err(err) => {
                    let _ = out_tx.send(crate::protocol::VmOutput::Message(
                        crate::protocol::WorkerToHostMessage::Crash { message: err },
                    ));
                    return;
                }
            };

            while let Some(msg) = in_rx.recv().await {
                session.deliver(msg);
            }
            session.dispose();
        });

        Ok(VmChannel {
            rx: out_rx,
            deliver_fn: Box::new(move |msg| {
                let _ = in_tx.send(msg);
            }),
            interrupt_flag,
        })
    }
}

/// Runs each QuickJS-WASM execution in a dedicated OS worker thread so synchronous WASM compute
/// never blocks Tokio runtime worker threads.
pub struct CodemodeSandbox {
    core: SandboxCore,
}

impl CodemodeSandbox {
    pub fn new(options: CodemodeSandboxOptions) -> Result<Self, SandboxError> {
        let launcher = Arc::new(WorkerThreadLauncher {
            max_stack_size: options.max_stack_size,
        });
        let core = SandboxCore::new(
            options.tools,
            options.globals,
            options.timeout_ms,
            options.memory_limit_bytes,
            launcher,
        )?;
        Ok(Self { core })
    }

    pub fn register_tool(&mut self, tool: CodemodeTool) -> Result<(), SandboxError> {
        self.core.register_tool(tool)
    }

    pub fn unregister_tool(&mut self, name: &str) -> bool {
        self.core.unregister_tool(name)
    }

    pub fn tools(&self) -> Vec<CodemodeTool> {
        self.core.tools()
    }

    pub fn globals(&self) -> Vec<CodemodeTool> {
        self.core.globals()
    }

    pub async fn execute(
        &self,
        code: &str,
        options: CodemodeExecuteOptions,
    ) -> Result<CodemodeResult, SandboxError> {
        self.core.execute(code, options).await
    }

    pub fn start(
        &self,
        code: &str,
        options: CodemodeRunOptions,
    ) -> Result<Execution, SandboxError> {
        self.core.start(code, options)
    }

    pub async fn close(&self) {
        self.core.close().await;
    }
}

/// Runs each QuickJS-WASM execution inline on a Tokio task without spawning an OS thread,
/// bounded by `interrupt_budget` polls.
pub struct InlineCodemodeSandbox {
    core: SandboxCore,
}

impl InlineCodemodeSandbox {
    pub fn new(options: InlineCodemodeSandboxOptions) -> Result<Self, SandboxError> {
        let launcher = Arc::new(InlineLauncher {
            interrupt_budget: options.interrupt_budget,
            max_stack_size: options.max_stack_size,
        });
        let core = SandboxCore::new(
            options.tools,
            options.globals,
            options.timeout_ms,
            options.memory_limit_bytes,
            launcher,
        )?;
        Ok(Self { core })
    }

    pub fn register_tool(&mut self, tool: CodemodeTool) -> Result<(), SandboxError> {
        self.core.register_tool(tool)
    }

    pub fn unregister_tool(&mut self, name: &str) -> bool {
        self.core.unregister_tool(name)
    }

    pub fn tools(&self) -> Vec<CodemodeTool> {
        self.core.tools()
    }

    pub fn globals(&self) -> Vec<CodemodeTool> {
        self.core.globals()
    }

    pub async fn execute(
        &self,
        code: &str,
        options: CodemodeExecuteOptions,
    ) -> Result<CodemodeResult, SandboxError> {
        self.core.execute(code, options).await
    }

    pub fn start(
        &self,
        code: &str,
        options: CodemodeRunOptions,
    ) -> Result<Execution, SandboxError> {
        self.core.start(code, options)
    }

    pub async fn close(&self) {
        self.core.close().await;
    }
}
