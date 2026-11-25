use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use tokio::sync::mpsc::UnboundedSender;
use wasmi::{
    AsContext, AsContextMut, Caller, Config, Engine, Instance, Linker, Memory, Module, Store,
    StoreLimits, StoreLimitsBuilder, TypedFunc,
};

use crate::protocol::{
    CallTarget, CodemodeDuring, CodemodeOutputItem, VmOutput, WorkerToHostMessage,
};
use crate::wasi::{ERRNO_FAULT, WasiState};

pub const QUICKJS_WASM_BYTES: &[u8] = include_bytes!("../assets/quickjs.wasm");
pub const QUICKJS_WASI_LICENSE: &str = include_str!("../assets/QUICKJS_WASI_LICENSE");

pub const MAX_STACK_SIZE: usize = 512 * 1024;
pub const INLINE_MAX_STACK_SIZE: usize = 256 * 1024;

pub const INTRINSICS_ALL: u32 = 0xFFFF_FFFF;
pub const INTRINSICS_WEAK_REF: u32 = 1 << 9;
pub const INTRINSICS_DETERMINISTIC: u32 = INTRINSICS_ALL & !INTRINSICS_WEAK_REF;

const WASM_HEADROOM_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct QjsException {
    pub name: String,
    pub message: String,
    pub stack: Option<String>,
}

impl QjsException {
    pub fn to_bridge_json(&self) -> String {
        let head = if self.message.is_empty() {
            self.name.clone()
        } else {
            format!("{}: {}", self.name, self.message)
        };
        let trimmed_stack = self.stack.as_deref().map(str::trim_end).unwrap_or("");
        let full_stack = if trimmed_stack.is_empty() {
            head
        } else {
            format!("{head}\n{trimmed_stack}")
        };
        serde_json::json!({
            "name": self.name,
            "message": self.message,
            "stack": full_stack,
        })
        .to_string()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct QjsExports {
    pub memory: Memory,
    pub initialize: TypedFunc<(), ()>,
    pub qjs_get_quickjs_version: TypedFunc<(), i32>,
    pub qjs_init: TypedFunc<(), i32>,
    pub qjs_init2: TypedFunc<i32, i32>,
    pub qjs_set_interrupt_handler: TypedFunc<i32, ()>,
    pub qjs_set_memory_limit: TypedFunc<i32, ()>,
    pub qjs_set_max_stack_size: TypedFunc<i32, ()>,
    pub qjs_eval: TypedFunc<(i32, i32, i32, i32), i32>,
    pub qjs_new_string: TypedFunc<(i32, i32), i32>,
    pub qjs_new_number: TypedFunc<f64, i32>,
    pub qjs_get_undefined: TypedFunc<(), i32>,
    pub qjs_get_true: TypedFunc<(), i32>,
    pub qjs_get_false: TypedFunc<(), i32>,
    pub qjs_get_float64: TypedFunc<i32, f64>,
    pub qjs_get_string_len: TypedFunc<(i32, i32), i32>,
    pub qjs_free_cstring: TypedFunc<i32, ()>,
    pub qjs_is_exception: TypedFunc<i32, i32>,
    pub qjs_is_undefined: TypedFunc<i32, i32>,
    pub qjs_get_bool: TypedFunc<i32, i32>,
    pub qjs_dup_value: TypedFunc<i32, i32>,
    pub qjs_free_value: TypedFunc<i32, ()>,
    pub qjs_get_prop_string: TypedFunc<(i32, i32), i32>,
    pub qjs_set_prop_string: TypedFunc<(i32, i32, i32), i32>,
    pub qjs_call: TypedFunc<(i32, i32, i32, i32), i32>,
    pub qjs_new_host_function: TypedFunc<(i32, i32, i32), i32>,
    pub qjs_is_job_pending: TypedFunc<(), i32>,
    pub qjs_execute_pending_job: TypedFunc<(), i32>,
    pub qjs_get_exception: TypedFunc<(), i32>,
    pub qjs_throw: TypedFunc<i32, i32>,
    pub qjs_new_error: TypedFunc<(), i32>,
    pub wasm_malloc: TypedFunc<i32, i32>,
    pub wasm_free: TypedFunc<i32, ()>,
}

impl QjsExports {
    fn resolve(store: &Store<HostState>, instance: &Instance) -> Result<Self, String> {
        let memory = instance
            .get_memory(store, "memory")
            .ok_or_else(|| "missing wasm export `memory`".to_owned())?;
        Ok(Self {
            memory,
            initialize: get_fn(store, instance, "_initialize")?,
            qjs_get_quickjs_version: get_fn(store, instance, "qjs_get_quickjs_version")?,
            qjs_init: get_fn(store, instance, "qjs_init")?,
            qjs_init2: get_fn(store, instance, "qjs_init2")?,
            qjs_set_interrupt_handler: get_fn(store, instance, "qjs_set_interrupt_handler")?,
            qjs_set_memory_limit: get_fn(store, instance, "qjs_set_memory_limit")?,
            qjs_set_max_stack_size: get_fn(store, instance, "qjs_set_max_stack_size")?,
            qjs_eval: get_fn(store, instance, "qjs_eval")?,
            qjs_new_string: get_fn(store, instance, "qjs_new_string")?,
            qjs_new_number: get_fn(store, instance, "qjs_new_number")?,
            qjs_get_undefined: get_fn(store, instance, "qjs_get_undefined")?,
            qjs_get_true: get_fn(store, instance, "qjs_get_true")?,
            qjs_get_false: get_fn(store, instance, "qjs_get_false")?,
            qjs_get_float64: get_fn(store, instance, "qjs_get_float64")?,
            qjs_get_string_len: get_fn(store, instance, "qjs_get_string_len")?,
            qjs_free_cstring: get_fn(store, instance, "qjs_free_cstring")?,
            qjs_is_exception: get_fn(store, instance, "qjs_is_exception")?,
            qjs_is_undefined: get_fn(store, instance, "qjs_is_undefined")?,
            qjs_get_bool: get_fn(store, instance, "qjs_get_bool")?,
            qjs_dup_value: get_fn(store, instance, "qjs_dup_value")?,
            qjs_free_value: get_fn(store, instance, "qjs_free_value")?,
            qjs_get_prop_string: get_fn(store, instance, "qjs_get_prop_string")?,
            qjs_set_prop_string: get_fn(store, instance, "qjs_set_prop_string")?,
            qjs_call: get_fn(store, instance, "qjs_call")?,
            qjs_new_host_function: get_fn(store, instance, "qjs_new_host_function")?,
            qjs_is_job_pending: get_fn(store, instance, "qjs_is_job_pending")?,
            qjs_execute_pending_job: get_fn(store, instance, "qjs_execute_pending_job")?,
            qjs_get_exception: get_fn(store, instance, "qjs_get_exception")?,
            qjs_throw: get_fn(store, instance, "qjs_throw")?,
            qjs_new_error: get_fn(store, instance, "qjs_new_error")?,
            wasm_malloc: get_fn(store, instance, "wasm_malloc")?,
            wasm_free: get_fn(store, instance, "wasm_free")?,
        })
    }
}

fn get_fn<Params, Results>(
    store: &Store<HostState>,
    instance: &Instance,
    name: &str,
) -> Result<TypedFunc<Params, Results>, String>
where
    Params: wasmi::WasmParams,
    Results: wasmi::WasmResults,
{
    instance
        .get_typed_func::<Params, Results>(store, name)
        .map_err(|err| format!("failed to bind export `{name}`: {err}"))
}

pub(crate) struct HostState {
    pub wasi: WasiState,
    pub limits: StoreLimits,
    pub exports: Option<QjsExports>,
    pub undefined_ptr: i32,
    pub interrupt_flag: Arc<AtomicBool>,
    pub interrupt_budget: Option<u64>,
    pub deadline: Option<Instant>,
    pub polls: u64,
    pub budget_exhausted: bool,
    pub settled: bool,
    pub issued: u64,
    pub current_seq: u64,
    pub bridge_registered: bool,
    pub tx: UnboundedSender<VmOutput>,
}

impl HostState {
    pub fn poll_interrupt(&mut self) -> bool {
        if self.settled || self.budget_exhausted {
            return true;
        }
        if self.interrupt_flag.load(Ordering::Relaxed) {
            return true;
        }
        self.polls = self.polls.saturating_add(1);
        if let Some(deadline) = self.deadline
            && (self.polls & 63) == 0
            && Instant::now() >= deadline
        {
            self.interrupt_flag.store(true, Ordering::Release);
            return true;
        }
        if let Some(budget) = self.interrupt_budget
            && self.polls > budget
        {
            self.budget_exhausted = true;
            return true;
        }
        false
    }

    pub fn emit_message(&mut self, message: WorkerToHostMessage) {
        let terminal = message.is_terminal();
        if terminal && self.settled {
            return;
        }
        if terminal {
            self.settled = true;
        }
        if terminal
            && self.budget_exhausted
            && let Some(budget) = self.interrupt_budget
        {
            let _ = self.tx.send(VmOutput::BudgetExhausted { budget });
            return;
        }
        let _ = self.tx.send(VmOutput::Message(message));
    }
}

struct CompiledQuickJs {
    engine: Engine,
    module: Module,
    linker: Linker<HostState>,
}

static COMPILED_QUICKJS: OnceLock<Result<CompiledQuickJs, String>> = OnceLock::new();

fn get_compiled_quickjs() -> Result<&'static CompiledQuickJs, String> {
    let cached = COMPILED_QUICKJS.get_or_init(compile_quickjs);
    match cached {
        Ok(compiled) => Ok(compiled),
        Err(err) => Err(err.clone()),
    }
}

fn compile_quickjs() -> Result<CompiledQuickJs, String> {
    let mut config = Config::default();
    config.set_max_recursion_depth(16_384);
    config.set_max_stack_height(16 * 1024 * 1024);
    config.set_max_cached_stacks(8);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, QUICKJS_WASM_BYTES)
        .map_err(|err| format!("failed to compile embedded quickjs.wasm: {err}"))?;
    let mut linker = Linker::<HostState>::new(&engine);

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "clock_time_get",
            |mut caller: Caller<'_, HostState>,
             clock_id: i32,
             _precision: i64,
             result_ptr: i32|
             -> i32 {
                let Some(memory) = resolve_caller_memory(&caller) else {
                    return ERRNO_FAULT;
                };
                let (mem_bytes, state) = memory.data_and_store_mut(&mut caller);
                state.wasi.clock_time_get(mem_bytes, clock_id, result_ptr)
            },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "random_get",
            |mut caller: Caller<'_, HostState>, buf_ptr: i32, buf_len: i32| -> i32 {
                let Some(memory) = resolve_caller_memory(&caller) else {
                    return ERRNO_FAULT;
                };
                let (mem_bytes, state) = memory.data_and_store_mut(&mut caller);
                state.wasi.random_get(mem_bytes, buf_ptr, buf_len)
            },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_write",
            |mut caller: Caller<'_, HostState>,
             fd: i32,
             iovs_ptr: i32,
             iovs_len: i32,
             nwritten_ptr: i32|
             -> i32 {
                let Some(memory) = resolve_caller_memory(&caller) else {
                    return ERRNO_FAULT;
                };
                let mem_bytes = memory.data_mut(&mut caller);
                WasiState::fd_write(mem_bytes, fd, iovs_ptr, iovs_len, nwritten_ptr)
            },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_fdstat_get",
            |mut caller: Caller<'_, HostState>, fd: i32, stat_ptr: i32| -> i32 {
                let Some(memory) = resolve_caller_memory(&caller) else {
                    return ERRNO_FAULT;
                };
                let mem_bytes = memory.data_mut(&mut caller);
                WasiState::fd_fdstat_get(mem_bytes, fd, stat_ptr)
            },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_close",
            |_caller: Caller<'_, HostState>, fd: i32| -> i32 { WasiState::fd_close(fd) },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_seek",
            |_caller: Caller<'_, HostState>,
             fd: i32,
             offset: i64,
             whence: i32,
             result_ptr: i32|
             -> i32 { WasiState::fd_seek(fd, offset, whence, result_ptr) },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "env",
            "host_get_timezone_offset",
            |caller: Caller<'_, HostState>, _hi: i32, _lo: i32| -> i32 {
                caller.data().wasi.timezone_offset_secs
            },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "env",
            "host_interrupt",
            |mut caller: Caller<'_, HostState>| -> i32 {
                i32::from(caller.data_mut().poll_interrupt())
            },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "env",
            "host_promise_rejection",
            |mut caller: Caller<'_, HostState>,
             promise_ptr: i32,
             reason_ptr: i32,
             _is_handled: i32| {
                if let Some(exports) = caller.data().exports {
                    let _ = exports.qjs_free_value.call(&mut caller, promise_ptr);
                    let _ = exports.qjs_free_value.call(&mut caller, reason_ptr);
                }
            },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "env",
            "host_module_normalize",
            |_caller: Caller<'_, HostState>, _base_ptr: i32, _name_ptr: i32| -> i32 { 0 },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "env",
            "host_module_load",
            |_caller: Caller<'_, HostState>, _name_ptr: i32, _out_len_ptr: i32| -> i32 { 0 },
        )
        .map_err(|err| err.to_string())?;

    linker
        .func_wrap(
            "env",
            "host_call",
            |mut caller: Caller<'_, HostState>,
             name_ptr: i32,
             name_len: i32,
             _this_ptr: i32,
             argc: i32,
             argv_ptr: i32|
             -> i32 { handle_host_call(&mut caller, name_ptr, name_len, argc, argv_ptr) },
        )
        .map_err(|err| err.to_string())?;

    Ok(CompiledQuickJs {
        engine,
        module,
        linker,
    })
}

fn resolve_caller_memory(caller: &Caller<'_, HostState>) -> Option<Memory> {
    if let Some(exports) = caller.data().exports {
        return Some(exports.memory);
    }
    caller
        .get_export("memory")
        .and_then(wasmi::Extern::into_memory)
}

fn handle_host_call(
    caller: &mut Caller<'_, HostState>,
    name_ptr: i32,
    name_len: i32,
    argc: i32,
    argv_ptr: i32,
) -> i32 {
    let Some(exports) = caller.data().exports else {
        return 0;
    };
    let name = match read_utf8_slice(caller, exports.memory, name_ptr, name_len) {
        Ok(s) => s,
        Err(err) => {
            let _ = throw_host_error(caller, &exports, &err);
            return 0;
        }
    };
    if name != "bridge" || !caller.data().bridge_registered {
        let msg = format!("Host callback \"{name}\" is not registered");
        let _ = throw_host_error(caller, &exports, &msg);
        return 0;
    }

    let args = match read_argv_ptrs(caller, exports.memory, argc, argv_ptr) {
        Ok(list) => list,
        Err(err) => {
            let _ = throw_host_error(caller, &exports, &err);
            return 0;
        }
    };

    if let Err(err) = dispatch_bridge_call(caller, &exports, &args) {
        let _ = throw_host_error(caller, &exports, &err);
        return 0;
    }

    let undef = caller.data().undefined_ptr;
    exports.qjs_dup_value.call(caller, undef).unwrap_or(0)
}

fn read_argv_ptrs<C: AsContext>(
    ctx: &C,
    memory: Memory,
    argc: i32,
    argv_ptr: i32,
) -> Result<Vec<i32>, String> {
    if argc <= 0 || argv_ptr == 0 {
        return Ok(Vec::new());
    }
    let count = usize::try_from(argc as u32).map_err(|_| "invalid argc".to_owned())?;
    let base = usize::try_from(argv_ptr as u32).map_err(|_| "invalid argv_ptr".to_owned())?;
    let byte_len = count
        .checked_mul(4)
        .ok_or_else(|| "argv byte length overflow".to_owned())?;
    let data = memory.data(ctx);
    let slice = data
        .get(base..base.saturating_add(byte_len))
        .ok_or_else(|| "argv out of bounds".to_owned())?;
    let mut out = Vec::with_capacity(count);
    for &chunk in slice.as_chunks::<4>().0 {
        out.push(i32::from_le_bytes(chunk));
    }
    Ok(out)
}

fn dispatch_bridge_call(
    caller: &mut Caller<'_, HostState>,
    exports: &QjsExports,
    args: &[i32],
) -> Result<(), String> {
    let Some(&kind_ptr) = args.first() else {
        return Ok(());
    };
    let kind = ctx_js_to_string(caller, exports, kind_ptr)?;
    match kind.as_str() {
        "call" | "global" => {
            let id_ptr = args.get(1).copied().unwrap_or(caller.data().undefined_ptr);
            let name_ptr = args.get(2).copied().unwrap_or(caller.data().undefined_ptr);
            let id_num = exports
                .qjs_get_float64
                .call(&mut *caller, id_ptr)
                .map_err(|e| e.to_string())?;
            let target = if kind == "call" {
                CallTarget::Tool
            } else {
                CallTarget::Global
            };
            let name = ctx_js_to_string(caller, exports, name_ptr)?;
            let call_args = match args.get(3).copied() {
                None => None,
                Some(ptr) => {
                    if ctx_is_undefined(caller, exports, ptr)? {
                        None
                    } else {
                        Some(ctx_js_to_string(caller, exports, ptr)?)
                    }
                }
            };
            let state = caller.data_mut();
            state.issued = state.issued.saturating_add(1);
            state.emit_message(WorkerToHostMessage::Call {
                id: id_num as u64,
                target,
                name,
                args: call_args,
            });
        }
        "output" => {
            let kind_arg = args.get(1).copied().unwrap_or(caller.data().undefined_ptr);
            let data_arg = args.get(2).copied().unwrap_or(caller.data().undefined_ptr);
            let out_kind = ctx_js_to_string(caller, exports, kind_arg)?;
            let item = if out_kind == "image" {
                let mime_arg = args.get(3).copied().unwrap_or(caller.data().undefined_ptr);
                let data = ctx_js_to_string(caller, exports, data_arg)?;
                let mime_type = ctx_js_to_string(caller, exports, mime_arg)?;
                CodemodeOutputItem::Image { data, mime_type }
            } else {
                let text = ctx_js_to_string(caller, exports, data_arg)?;
                CodemodeOutputItem::Text {
                    text,
                    console: out_kind == "console",
                }
            };
            caller
                .data_mut()
                .emit_message(WorkerToHostMessage::Output { item });
        }
        "done" => {
            let during = caller.data().wasi.clock.as_ref().map(|_| CodemodeDuring {
                seq: caller.data().current_seq,
                issued: caller.data().issued,
            });
            let ok_ptr = args.get(1).copied().unwrap_or(caller.data().undefined_ptr);
            let ok = exports
                .qjs_get_bool
                .call(&mut *caller, ok_ptr)
                .map_err(|e| e.to_string())?
                != 0;
            if ok {
                let value = match args.get(2).copied() {
                    None => None,
                    Some(ptr) => {
                        if ctx_is_undefined(caller, exports, ptr)? {
                            None
                        } else {
                            Some(ctx_js_to_string(caller, exports, ptr)?)
                        }
                    }
                };
                let writes_ptr = args.get(3).copied().unwrap_or(caller.data().undefined_ptr);
                let writes = ctx_js_to_string(caller, exports, writes_ptr)?;
                caller.data_mut().emit_message(WorkerToHostMessage::DoneOk {
                    value,
                    writes,
                    during,
                });
            } else {
                let err_ptr = args.get(2).copied().unwrap_or(caller.data().undefined_ptr);
                let error = ctx_js_to_string(caller, exports, err_ptr)?;
                caller
                    .data_mut()
                    .emit_message(WorkerToHostMessage::DoneErr { error, during });
            }
        }
        _ => {}
    }
    Ok(())
}

fn ctx_is_undefined<C: AsContextMut<Data = HostState>>(
    ctx: &mut C,
    exports: &QjsExports,
    ptr: i32,
) -> Result<bool, String> {
    exports
        .qjs_is_undefined
        .call(ctx, ptr)
        .map(|v| v != 0)
        .map_err(|e| e.to_string())
}

fn ctx_write_cstring<C: AsContextMut<Data = HostState>>(
    ctx: &mut C,
    exports: &QjsExports,
    text: &str,
) -> Result<(i32, i32), String> {
    let bytes = text.as_bytes();
    let alloc_len = bytes
        .len()
        .checked_add(1)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or_else(|| "string too large for wasm32".to_owned())?;
    let byte_len = i32::try_from(bytes.len()).map_err(|_| "string too large".to_owned())?;
    let ptr = exports
        .wasm_malloc
        .call(&mut *ctx, alloc_len)
        .map_err(|e| e.to_string())?;
    if ptr == 0 {
        return Err("wasm_malloc failed".to_owned());
    }
    let offset = usize::try_from(ptr as u32).map_err(|_| "invalid malloc pointer".to_owned())?;
    let mem = exports.memory.data_mut(&mut *ctx);
    let Some(dest) = mem.get_mut(offset..offset.saturating_add(bytes.len() + 1)) else {
        let _ = exports.wasm_free.call(&mut *ctx, ptr);
        return Err("malloc slice out of bounds".to_owned());
    };
    dest[..bytes.len()].copy_from_slice(bytes);
    dest[bytes.len()] = 0;
    Ok((ptr, byte_len))
}

fn ctx_js_to_string<C: AsContextMut<Data = HostState>>(
    ctx: &mut C,
    exports: &QjsExports,
    val_ptr: i32,
) -> Result<String, String> {
    let len_ptr = exports
        .wasm_malloc
        .call(&mut *ctx, 4)
        .map_err(|e| e.to_string())?;
    if len_ptr == 0 {
        return Err("wasm_malloc failed".to_owned());
    }
    let cstr_ptr_res = exports
        .qjs_get_string_len
        .call(&mut *ctx, (val_ptr, len_ptr))
        .map_err(|e| e.to_string());
    let cstr_ptr = match cstr_ptr_res {
        Ok(p) => p,
        Err(err) => {
            let _ = exports.wasm_free.call(&mut *ctx, len_ptr);
            return Err(err);
        }
    };
    if cstr_ptr == 0 {
        let _ = exports.wasm_free.call(&mut *ctx, len_ptr);
        return Ok("<null>".to_owned());
    }

    let decoded = (|| -> Result<String, String> {
        let len_off = usize::try_from(len_ptr as u32).map_err(|_| "bad len_ptr".to_owned())?;
        let mem = exports.memory.data(&*ctx);
        let len_slice = mem
            .get(len_off..len_off.saturating_add(4))
            .ok_or_else(|| "len_ptr out of bounds".to_owned())?;
        let byte_len = u32::from_le_bytes([
            len_slice[0],
            len_slice[1],
            len_slice[2],
            len_slice[3],
        ]) as usize;
        let str_off = usize::try_from(cstr_ptr as u32).map_err(|_| "bad cstr_ptr".to_owned())?;
        let raw = mem
            .get(str_off..str_off.saturating_add(byte_len))
            .ok_or_else(|| "cstr out of bounds".to_owned())?;
        match std::str::from_utf8(raw) {
            Ok(valid) => Ok(valid.to_owned()),
            Err(_) => Ok(String::from_utf8_lossy(raw).into_owned()),
        }
    })();

    let _ = exports.qjs_free_cstring.call(&mut *ctx, cstr_ptr);
    let _ = exports.wasm_free.call(&mut *ctx, len_ptr);
    decoded
}

fn read_utf8_slice<C: AsContext>(
    ctx: &C,
    memory: Memory,
    ptr: i32,
    len: i32,
) -> Result<String, String> {
    if len < 0 {
        return Err("negative length".to_owned());
    }
    let off = usize::try_from(ptr as u32).map_err(|_| "bad pointer".to_owned())?;
    let byte_len = usize::try_from(len as u32).map_err(|_| "bad length".to_owned())?;
    let data = memory.data(ctx);
    let slice = data
        .get(off..off.saturating_add(byte_len))
        .ok_or_else(|| "slice out of bounds".to_owned())?;
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn throw_host_error<C: AsContextMut<Data = HostState>>(
    ctx: &mut C,
    exports: &QjsExports,
    message: &str,
) -> Result<(), String> {
    let err_ptr = exports
        .qjs_new_error
        .call(&mut *ctx, ())
        .map_err(|e| e.to_string())?;
    let (msg_cptr, msg_len) = ctx_write_cstring(ctx, exports, message)?;
    let msg_val = exports
        .qjs_new_string
        .call(&mut *ctx, (msg_cptr, msg_len))
        .map_err(|e| e.to_string());
    let _ = exports.wasm_free.call(&mut *ctx, msg_cptr);
    let msg_val = msg_val?;
    if let Ok((prop_cptr, _)) = ctx_write_cstring(ctx, exports, "message") {
        let _ = exports
            .qjs_set_prop_string
            .call(&mut *ctx, (err_ptr, prop_cptr, msg_val));
        let _ = exports.wasm_free.call(&mut *ctx, prop_cptr);
    }
    let _ = exports.qjs_free_value.call(&mut *ctx, msg_val);
    let _ = exports.qjs_throw.call(&mut *ctx, err_ptr);
    let _ = exports.qjs_free_value.call(&mut *ctx, err_ptr);
    Ok(())
}

pub(crate) struct QjsInitOptions {
    pub wasi: WasiState,
    pub memory_limit_bytes: Option<usize>,
    pub max_stack_size: usize,
    pub intrinsics: Option<u32>,
    pub interrupt_flag: Arc<AtomicBool>,
    pub interrupt_budget: Option<u64>,
    pub deadline: Option<Instant>,
    pub tx: UnboundedSender<VmOutput>,
}

pub(crate) struct QjsRuntime {
    store: Store<HostState>,
    exports: QjsExports,
    undefined_ptr: i32,
    true_ptr: i32,
    false_ptr: i32,
}

impl QjsRuntime {
    pub fn new(options: QjsInitOptions) -> Result<Self, String> {
        let compiled = get_compiled_quickjs()?;
        let mut limits_builder = StoreLimitsBuilder::new();
        if let Some(mem_limit) = options.memory_limit_bytes {
            limits_builder =
                limits_builder.memory_size(mem_limit.saturating_add(WASM_HEADROOM_BYTES));
        }
        let host_state = HostState {
            wasi: options.wasi,
            limits: limits_builder.build(),
            exports: None,
            undefined_ptr: 0,
            interrupt_flag: options.interrupt_flag,
            interrupt_budget: options.interrupt_budget,
            deadline: options.deadline,
            polls: 0,
            budget_exhausted: false,
            settled: false,
            issued: 0,
            current_seq: 0,
            bridge_registered: false,
            tx: options.tx,
        };
        let mut store = Store::new(&compiled.engine, host_state);
        store.limiter(|state| &mut state.limits);

        let instance = compiled
            .linker
            .instantiate_and_start(&mut store, &compiled.module)
            .map_err(|err| format!("failed to instantiate quickjs.wasm: {err}"))?;
        let exports = QjsExports::resolve(&store, &instance)?;
        store.data_mut().exports = Some(exports);

        exports
            .initialize
            .call(&mut store, ())
            .map_err(|err| format!("quickjs _initialize failed: {err}"))?;

        let init_rc = match options.intrinsics {
            Some(mask) => exports
                .qjs_init2
                .call(&mut store, mask as i32)
                .map_err(|err| format!("qjs_init2 failed: {err}"))?,
            None => exports
                .qjs_init
                .call(&mut store, ())
                .map_err(|err| format!("qjs_init failed: {err}"))?,
        };
        if init_rc != 0 {
            return Err("Failed to initialize QuickJS runtime".to_owned());
        }

        if let Some(limit) = options.memory_limit_bytes {
            let clamped = u32::try_from(limit).unwrap_or(u32::MAX) as i32;
            exports
                .qjs_set_memory_limit
                .call(&mut store, clamped)
                .map_err(|err| format!("qjs_set_memory_limit failed: {err}"))?;
        }

        let stack_i32 = i32::try_from(options.max_stack_size)
            .map_err(|_| format!("invalid max_stack_size {}", options.max_stack_size))?;
        exports
            .qjs_set_max_stack_size
            .call(&mut store, stack_i32)
            .map_err(|err| format!("qjs_set_max_stack_size failed: {err}"))?;

        exports
            .qjs_set_interrupt_handler
            .call(&mut store, 1)
            .map_err(|err| format!("qjs_set_interrupt_handler failed: {err}"))?;

        let undefined_ptr = exports
            .qjs_get_undefined
            .call(&mut store, ())
            .map_err(|e| e.to_string())?;
        let true_ptr = exports
            .qjs_get_true
            .call(&mut store, ())
            .map_err(|e| e.to_string())?;
        let false_ptr = exports
            .qjs_get_false
            .call(&mut store, ())
            .map_err(|e| e.to_string())?;

        store.data_mut().undefined_ptr = undefined_ptr;

        Ok(Self {
            store,
            exports,
            undefined_ptr,
            true_ptr,
            false_ptr,
        })
    }

    pub fn finish_creating(&mut self) {
        if let Some(clock) = &mut self.store.data_mut().wasi.clock {
            clock.creating = false;
        }
    }

    pub fn advance_clock(&mut self, now: f64) {
        if now.is_finite()
            && let Some(clock) = &mut self.store.data_mut().wasi.clock
            && now > clock.now
        {
            clock.now = now;
        }
    }

    pub fn set_current_seq(&mut self, seq: u64) {
        self.store.data_mut().current_seq = seq;
    }

    pub fn issued(&self) -> u64 {
        self.store.data().issued
    }

    pub fn poll_interrupt(&mut self) -> bool {
        self.store.data_mut().poll_interrupt()
    }

    pub fn emit_message(&mut self, msg: WorkerToHostMessage) {
        self.store.data_mut().emit_message(msg);
    }

    pub fn undefined_ptr(&self) -> i32 {
        self.undefined_ptr
    }

    pub fn true_ptr(&self) -> i32 {
        self.true_ptr
    }

    pub fn false_ptr(&self) -> i32 {
        self.false_ptr
    }

    pub fn quickjs_version(&mut self) -> Result<String, String> {
        let ptr = self
            .exports
            .qjs_get_quickjs_version
            .call(&mut self.store, ())
            .map_err(|e| e.to_string())?;
        let start = usize::try_from(ptr as u32).map_err(|_| "bad version ptr".to_owned())?;
        let mem = self.exports.memory.data(&self.store);
        let tail = mem
            .get(start..)
            .ok_or_else(|| "version ptr out of bounds".to_owned())?;
        let nul_pos = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| "unterminated version string".to_owned())?;
        Ok(String::from_utf8_lossy(&tail[..nul_pos]).into_owned())
    }

    pub fn register_bridge_function(&mut self) -> Result<i32, String> {
        self.store.data_mut().bridge_registered = true;
        let (name_ptr, name_len) = ctx_write_cstring(&mut self.store, &self.exports, "bridge")?;
        let fn_res = self
            .exports
            .qjs_new_host_function
            .call(&mut self.store, (name_ptr, name_len, 0))
            .map_err(|e| e.to_string());
        let _ = self.exports.wasm_free.call(&mut self.store, name_ptr);
        fn_res
    }

    pub fn new_string(&mut self, text: &str) -> Result<i32, String> {
        let (ptr, len) = ctx_write_cstring(&mut self.store, &self.exports, text)?;
        let res = self
            .exports
            .qjs_new_string
            .call(&mut self.store, (ptr, len))
            .map_err(|e| e.to_string());
        let _ = self.exports.wasm_free.call(&mut self.store, ptr);
        res
    }

    pub fn new_number(&mut self, value: f64) -> Result<i32, String> {
        self.exports
            .qjs_new_number
            .call(&mut self.store, value)
            .map_err(|e| e.to_string())
    }

    pub fn get_prop_string(&mut self, obj_ptr: i32, prop: &str) -> Result<i32, String> {
        let (name_ptr, _) = ctx_write_cstring(&mut self.store, &self.exports, prop)?;
        let res = self
            .exports
            .qjs_get_prop_string
            .call(&mut self.store, (obj_ptr, name_ptr))
            .map_err(|e| e.to_string());
        let _ = self.exports.wasm_free.call(&mut self.store, name_ptr);
        res
    }

    pub fn eval_code(
        &mut self,
        code: &str,
        filename: &str,
    ) -> Result<Result<i32, QjsException>, String> {
        let (code_ptr, code_len) = ctx_write_cstring(&mut self.store, &self.exports, code)?;
        let fn_alloc = ctx_write_cstring(&mut self.store, &self.exports, filename);
        let (fn_ptr, _) = match fn_alloc {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self.exports.wasm_free.call(&mut self.store, code_ptr);
                return Err(err);
            }
        };
        let eval_res = self
            .exports
            .qjs_eval
            .call(&mut self.store, (code_ptr, code_len, fn_ptr, 0))
            .map_err(|e| e.to_string());
        let _ = self.exports.wasm_free.call(&mut self.store, code_ptr);
        let _ = self.exports.wasm_free.call(&mut self.store, fn_ptr);
        let result_ptr = eval_res?;
        self.check_exception(result_ptr)
    }

    pub fn call_function(
        &mut self,
        func_ptr: i32,
        this_ptr: i32,
        args: &[i32],
    ) -> Result<Result<i32, QjsException>, String> {
        let argc = i32::try_from(args.len()).map_err(|_| "too many arguments".to_owned())?;
        let mut argv_ptr = 0i32;
        if !args.is_empty() {
            let byte_len = i32::try_from(args.len().saturating_mul(4))
                .map_err(|_| "argv overflow".to_owned())?;
            argv_ptr = self
                .exports
                .wasm_malloc
                .call(&mut self.store, byte_len)
                .map_err(|e| e.to_string())?;
            if argv_ptr == 0 {
                return Err("wasm_malloc failed".to_owned());
            }
            let off = usize::try_from(argv_ptr as u32).map_err(|_| "bad argv_ptr".to_owned())?;
            let mem = self.exports.memory.data_mut(&mut self.store);
            let Some(slot) = mem.get_mut(off..off.saturating_add(args.len() * 4)) else {
                let _ = self.exports.wasm_free.call(&mut self.store, argv_ptr);
                return Err("argv out of bounds".to_owned());
            };
            for (idx, &arg) in args.iter().enumerate() {
                slot[idx * 4..idx * 4 + 4].copy_from_slice(&arg.to_le_bytes());
            }
        }
        let call_res = self
            .exports
            .qjs_call
            .call(&mut self.store, (func_ptr, this_ptr, argc, argv_ptr))
            .map_err(|e| e.to_string());
        if argv_ptr != 0 {
            let _ = self.exports.wasm_free.call(&mut self.store, argv_ptr);
        }
        let result_ptr = call_res?;
        self.check_exception(result_ptr)
    }

    pub fn is_job_pending(&mut self) -> Result<bool, String> {
        self.exports
            .qjs_is_job_pending
            .call(&mut self.store, ())
            .map(|v| v != 0)
            .map_err(|e| e.to_string())
    }

    pub fn execute_pending_job(&mut self) -> Result<i32, String> {
        self.exports
            .qjs_execute_pending_job
            .call(&mut self.store, ())
            .map_err(|e| e.to_string())
    }

    pub fn discard_pending_exception(&mut self) {
        if let Ok(exc_ptr) = self.exports.qjs_get_exception.call(&mut self.store, ())
            && exc_ptr != 0
        {
            let _ = self.exports.qjs_free_value.call(&mut self.store, exc_ptr);
        }
    }

    pub fn free_value(&mut self, ptr: i32) {
        if ptr != 0
            && ptr != self.undefined_ptr
            && ptr != self.true_ptr
            && ptr != self.false_ptr
        {
            let _ = self.exports.qjs_free_value.call(&mut self.store, ptr);
        }
    }

    fn check_exception(&mut self, result_ptr: i32) -> Result<Result<i32, QjsException>, String> {
        let is_exc = self
            .exports
            .qjs_is_exception
            .call(&mut self.store, result_ptr)
            .map_err(|e| e.to_string())?;
        if is_exc == 0 {
            return Ok(Ok(result_ptr));
        }
        self.free_value(result_ptr);
        let exc_ptr = self
            .exports
            .qjs_get_exception
            .call(&mut self.store, ())
            .map_err(|e| e.to_string())?;
        let exc = self.read_exception_details(exc_ptr);
        self.free_value(exc_ptr);
        Ok(Err(exc?))
    }

    fn read_exception_details(&mut self, exc_ptr: i32) -> Result<QjsException, String> {
        let name_prop = self.get_prop_string(exc_ptr, "name")?;
        let msg_prop = self.get_prop_string(exc_ptr, "message")?;
        let stack_prop = self.get_prop_string(exc_ptr, "stack")?;

        let name = if ctx_is_undefined(&mut self.store, &self.exports, name_prop).unwrap_or(true) {
            "Error".to_owned()
        } else {
            ctx_js_to_string(&mut self.store, &self.exports, name_prop)
                .unwrap_or_else(|_| "Error".to_owned())
        };

        let message = if ctx_is_undefined(&mut self.store, &self.exports, msg_prop).unwrap_or(true)
        {
            ctx_js_to_string(&mut self.store, &self.exports, exc_ptr).unwrap_or_default()
        } else {
            ctx_js_to_string(&mut self.store, &self.exports, msg_prop).unwrap_or_default()
        };

        let stack = if ctx_is_undefined(&mut self.store, &self.exports, stack_prop).unwrap_or(true)
        {
            None
        } else {
            ctx_js_to_string(&mut self.store, &self.exports, stack_prop).ok()
        };

        self.free_value(name_prop);
        self.free_value(msg_prop);
        self.free_value(stack_prop);

        Ok(QjsException {
            name,
            message,
            stack,
        })
    }
}
