use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use tokio::sync::mpsc::UnboundedSender;

use crate::protocol::{
    DETERMINISTIC_VERSION, HostToWorkerMessage, JOBS_PER_POLL, PRELUDE_SOURCE,
    QUICKJS_WASI_VERSION, VmOutput, VmStartData, WorkerToHostMessage, fnv1a_utf16_hex,
};
use crate::qjs::{INTRINSICS_DETERMINISTIC, QjsInitOptions, QjsRuntime};
use crate::wasi::WasiState;

pub(crate) struct VmLaunchOptions {
    pub data: VmStartData,
    pub max_stack_size: usize,
    pub interrupt_flag: Arc<AtomicBool>,
    pub interrupt_budget: Option<u64>,
    pub deadline: Option<Instant>,
    pub tx: UnboundedSender<VmOutput>,
}

pub(crate) struct VmSession {
    qjs: QjsRuntime,
    api_ptr: i32,
    settle_ptr: i32,
    stalled_ptr: i32,
    deterministic: bool,
    next_seq: u64,
    early: BTreeMap<u64, HostToWorkerMessage>,
    disposed: bool,
}

impl VmSession {
    pub fn start(options: VmLaunchOptions) -> Result<Self, String> {
        let deterministic = options.data.deterministic.is_some();
        let wasi = match options.data.deterministic {
            Some(det) => WasiState::deterministic(det.started_at, det.seed),
            None => WasiState::non_deterministic(),
        };
        let intrinsics = if deterministic {
            Some(INTRINSICS_DETERMINISTIC)
        } else {
            None
        };

        let mut qjs = QjsRuntime::new(QjsInitOptions {
            wasi,
            memory_limit_bytes: options.data.memory_limit_bytes,
            max_stack_size: options.max_stack_size,
            intrinsics,
            interrupt_flag: options.interrupt_flag,
            interrupt_budget: options.interrupt_budget,
            deadline: options.deadline,
            tx: options.tx,
        })?;

        qjs.finish_creating();

        let mut session = Self {
            qjs,
            api_ptr: 0,
            settle_ptr: 0,
            stalled_ptr: 0,
            deterministic,
            next_seq: 1,
            early: BTreeMap::new(),
            disposed: false,
        };

        if let Err(err) = session.bootstrap(&options.data, options.max_stack_size, options.interrupt_budget) {
            session.qjs.emit_message(WorkerToHostMessage::Crash { message: err });
        }

        Ok(session)
    }

    fn bootstrap(
        &mut self,
        data: &VmStartData,
        max_stack_size: usize,
        interrupt_budget: Option<u64>,
    ) -> Result<(), String> {
        let bridge_ptr = self.qjs.register_bridge_function()?;
        let prelude_fn_ptr = match self.qjs.eval_code(PRELUDE_SOURCE, "codemode-prelude.js")? {
            Ok(ptr) => ptr,
            Err(exc) => {
                self.qjs.free_value(bridge_ptr);
                return Err(format!("{}: {}", exc.name, exc.message));
            }
        };

        let tools_json = serde_json::to_string(&data.tools).map_err(|e| e.to_string())?;
        let globals_json = serde_json::to_string(&data.globals).map_err(|e| e.to_string())?;
        let store_json = serde_json::to_string(&data.store).map_err(|e| e.to_string())?;

        let tools_val = self.qjs.new_string(&tools_json);
        let globals_val = self.qjs.new_string(&globals_json);
        let store_val = self.qjs.new_string(&store_json);

        let (tools_ptr, globals_ptr, store_ptr) = match (tools_val, globals_val, store_val) {
            (Ok(t), Ok(g), Ok(s)) => (t, g, s),
            (t, g, s) => {
                if let Ok(p) = t {
                    self.qjs.free_value(p);
                }
                if let Ok(p) = g {
                    self.qjs.free_value(p);
                }
                if let Ok(p) = s {
                    self.qjs.free_value(p);
                }
                self.qjs.free_value(prelude_fn_ptr);
                self.qjs.free_value(bridge_ptr);
                return Err("Failed to allocate prelude arguments".to_owned());
            }
        };

        let undef = self.qjs.undefined_ptr();
        let api_res = self.qjs.call_function(
            prelude_fn_ptr,
            undef,
            &[bridge_ptr, tools_ptr, globals_ptr, store_ptr],
        );

        self.qjs.free_value(prelude_fn_ptr);
        self.qjs.free_value(bridge_ptr);
        self.qjs.free_value(tools_ptr);
        self.qjs.free_value(globals_ptr);
        self.qjs.free_value(store_ptr);

        let api_ptr = match api_res? {
            Ok(ptr) => ptr,
            Err(exc) => return Err(format!("{}: {}", exc.name, exc.message)),
        };

        self.api_ptr = api_ptr;
        self.settle_ptr = self.qjs.get_prop_string(api_ptr, "settle")?;
        let run_ptr = self.qjs.get_prop_string(api_ptr, "run")?;
        self.stalled_ptr = self.qjs.get_prop_string(api_ptr, "stalled")?;

        if self.deterministic {
            let qjs_ver = self.qjs.quickjs_version()?;
            let prelude_hash = fnv1a_utf16_hex(PRELUDE_SOURCE);
            let heap = match data.memory_limit_bytes {
                Some(limit) => limit.to_string(),
                None => "none".to_owned(),
            };
            let budget = match interrupt_budget {
                Some(b) => b.to_string(),
                None => "none".to_owned(),
            };
            let fingerprint = format!(
                "quickjs-wasi {QUICKJS_WASI_VERSION}, quickjs {qjs_ver}, prelude {prelude_hash}, deterministic {DETERMINISTIC_VERSION}, stack {max_stack_size}, heap {heap}, budget {budget}"
            );
            self.qjs
                .emit_message(WorkerToHostMessage::Started { fingerprint });
        }

        let wrapped = format!("(async (tools, console) => {{{}\n}})", data.code);
        let fn_ptr = match self.qjs.eval_code(&wrapped, "codemode.js")? {
            Ok(ptr) => ptr,
            Err(exc) => {
                self.qjs.free_value(run_ptr);
                self.qjs.emit_message(WorkerToHostMessage::DoneErr {
                    error: exc.to_bridge_json(),
                    during: None,
                });
                return Ok(());
            }
        };

        let run_call = self.qjs.call_function(run_ptr, self.api_ptr, &[fn_ptr]);
        self.qjs.free_value(fn_ptr);
        self.qjs.free_value(run_ptr);

        match run_call? {
            Ok(ret_ptr) => self.qjs.free_value(ret_ptr),
            Err(exc) => return Err(format!("{}: {}", exc.name, exc.message)),
        }

        self.drain()?;

        if self.deterministic {
            let issued = self.qjs.issued();
            self.qjs
                .emit_message(WorkerToHostMessage::Idle { seq: 0, issued });
        }

        Ok(())
    }

    pub fn deliver(&mut self, message: HostToWorkerMessage) {
        if self.disposed {
            return;
        }
        if let Err(err) = self.deliver_inner(message) {
            self.qjs
                .emit_message(WorkerToHostMessage::Crash { message: err });
        }
    }

    fn deliver_inner(&mut self, message: HostToWorkerMessage) -> Result<(), String> {
        if !self.deterministic {
            return self.apply(&message);
        }
        let Some(seq) = message.seq else {
            return Err(format!(
                "Error: Result {} has sequence number undefined, expected {} or later, once",
                message.id, self.next_seq
            ));
        };
        if seq < self.next_seq || self.early.contains_key(&seq) {
            return Err(format!(
                "Error: Result {} has sequence number {seq}, expected {} or later, once",
                message.id, self.next_seq
            ));
        }
        self.early.insert(seq, message);
        while let Some(next) = self.early.remove(&self.next_seq) {
            let seq_now = self.next_seq;
            if let Some(now) = next.now {
                self.qjs.advance_clock(now);
            }
            self.qjs.set_current_seq(seq_now);
            self.apply(&next)?;
            let issued = self.qjs.issued();
            self.qjs.emit_message(WorkerToHostMessage::Idle {
                seq: seq_now,
                issued,
            });
            self.next_seq = self.next_seq.saturating_add(1);
        }
        Ok(())
    }

    fn apply(&mut self, message: &HostToWorkerMessage) -> Result<(), String> {
        let id_val = self.qjs.new_number(message.id as f64)?;
        let ok_val = if message.ok {
            self.qjs.true_ptr()
        } else {
            self.qjs.false_ptr()
        };
        let payload_alloc = match &message.payload {
            Some(s) => match self.qjs.new_string(s) {
                Ok(ptr) => Some(ptr),
                Err(err) => {
                    self.qjs.free_value(id_val);
                    return Err(err);
                }
            },
            None => None,
        };
        let props_alloc = match &message.properties {
            Some(s) => match self.qjs.new_string(s) {
                Ok(ptr) => Some(ptr),
                Err(err) => {
                    self.qjs.free_value(id_val);
                    if let Some(p) = payload_alloc {
                        self.qjs.free_value(p);
                    }
                    return Err(err);
                }
            },
            None => None,
        };

        let undef = self.qjs.undefined_ptr();
        let payload_ptr = payload_alloc.unwrap_or(undef);
        let props_ptr = props_alloc.unwrap_or(undef);

        let settle_res = self.qjs.call_function(
            self.settle_ptr,
            self.api_ptr,
            &[id_val, ok_val, payload_ptr, props_ptr],
        );

        self.qjs.free_value(id_val);
        if let Some(p) = payload_alloc {
            self.qjs.free_value(p);
        }
        if let Some(p) = props_alloc {
            self.qjs.free_value(p);
        }

        match settle_res? {
            Ok(ret) => self.qjs.free_value(ret),
            Err(exc) => return Err(format!("{}: {}", exc.name, exc.message)),
        }

        self.drain()
    }

    fn drain(&mut self) -> Result<(), String> {
        let mut jobs: u64 = 0;
        while self.qjs.is_job_pending()? {
            let rc = self.qjs.execute_pending_job()?;
            if rc < 0 {
                self.qjs.discard_pending_exception();
                return Err("Error: Promise job failed".to_owned());
            }
            jobs = jobs.saturating_add(1);
            if jobs.is_multiple_of(JOBS_PER_POLL) && self.qjs.poll_interrupt() {
                return Err("Error: Execution interrupted".to_owned());
            }
        }
        match self.qjs.call_function(self.stalled_ptr, self.api_ptr, &[])? {
            Ok(ret) => {
                self.qjs.free_value(ret);
                Ok(())
            }
            Err(exc) => Err(format!("{}: {}", exc.name, exc.message)),
        }
    }

    pub fn dispose(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        self.qjs.free_value(self.settle_ptr);
        self.qjs.free_value(self.stalled_ptr);
        self.qjs.free_value(self.api_ptr);
        self.settle_ptr = 0;
        self.stalled_ptr = 0;
        self.api_ptr = 0;
    }
}

impl Drop for VmSession {
    fn drop(&mut self) {
        self.dispose();
    }
}
