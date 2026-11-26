//! `rpi-codemode`: Deterministic QuickJS-WASI sandbox powered by `wasmi`.

pub mod declarations;
pub mod execution;
pub mod identifier;
pub mod protocol;
pub mod qjs;
pub mod sandbox;
pub mod source;
pub mod vm;
pub mod wasi;

pub use declarations::{
    DEFAULT_INPUT_SCHEMA_MAX_CHARS, GlobalDeclaration, RenderDeclarationsOptions,
    RenderToolOptions, SchemaToTypeOptions, ToolDeclaration, render_declarations,
    render_tool_declaration, render_tool_output_type, render_tool_sample, render_tool_signature,
    resolve_schema_ref, schema_to_type,
};
pub use execution::{
    CodemodeDeclaredGlobal, CodemodeDeclaredTool, CodemodeExecuteOptions, CodemodeRunOptions,
    CodemodeTool, CodemodeToolContext, CodemodeToolExecutor, DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_TIMEOUT_MS, Execution, SandboxError, ToolFuture,
};
pub use identifier::{is_js_identifier, to_codemode_identifier};
pub use protocol::{
    BridgeError, CallOutcome, CallTarget, CodemodeCall, CodemodeCallStatus, CodemodeDuring,
    CodemodeError, CodemodeErrorKind, CodemodeHostCall, CodemodeOutcome, CodemodeOutputItem,
    CodemodeResult, CodemodeStoreWrites, DETERMINISTIC_VERSION, ExecutionEvent, ExecutionOutcome,
    JOBS_PER_POLL, MAX_OUTPUT_CHARS, MAX_OUTPUT_ITEMS, MAX_STORE_TOTAL_CHARS,
    MAX_STORE_VALUE_CHARS, PRELUDE_HASH, PRELUDE_SOURCE, QUICKJS_WASI_VERSION, StoreWrite,
    fnv1a_utf16_hex, parse_bridge_json, parse_script_error, parse_store_writes,
};
pub use qjs::{
    INLINE_MAX_STACK_SIZE, INTRINSICS_ALL, INTRINSICS_DETERMINISTIC, INTRINSICS_WEAK_REF,
    MAX_STACK_SIZE, QUICKJS_WASI_LICENSE, QUICKJS_WASM_BYTES, QjsException,
};
pub use sandbox::{
    CodemodeSandbox, CodemodeSandboxOptions, DEFAULT_INTERRUPT_BUDGET, InlineCodemodeSandbox,
    InlineCodemodeSandboxOptions,
};
pub use source::{
    CODEMODE_OPTIONS_PREFIX, CODEMODE_SOURCE_GRAMMAR, CodemodeCallOptions, CodemodeSourceError,
    CodemodeSourceOptions, MAX_TIMEOUT_MS, ParsedCodemodeSource, parse_codemode_source,
};
pub use wasi::{DeterministicClock, Mulberry32, WasiState};
