#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rpi_codemode::{
    CODEMODE_OPTIONS_PREFIX, CODEMODE_SOURCE_GRAMMAR, CallOutcome, CallTarget,
    CodemodeDeclaredGlobal, CodemodeDeclaredTool, CodemodeErrorKind, CodemodeExecuteOptions,
    CodemodeOutputItem, CodemodeRunOptions, CodemodeSandbox, CodemodeSandboxOptions, CodemodeTool,
    ExecutionEvent, ExecutionOutcome, GlobalDeclaration, InlineCodemodeSandbox,
    InlineCodemodeSandboxOptions, PRELUDE_HASH, PRELUDE_SOURCE, RenderDeclarationsOptions,
    RenderToolOptions, SandboxError, SchemaToTypeOptions, StoreWrite, ToolDeclaration,
    fnv1a_utf16_hex, parse_bridge_json, parse_codemode_source, parse_script_error,
    parse_store_writes, render_declarations, render_tool_declaration, render_tool_sample,
    resolve_schema_ref, schema_to_type, to_codemode_identifier,
};
use rpi_foundation::background_context;
use serde_json::{Value, json};

fn resolve_upstream_index_js() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("PI_UPSTREAM_DIR") {
        return Path::new(&dir).join("pi-codemode/dist/index.js");
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scratch/pi-upstream/node_modules/@earendil-works/pi-codemode/dist/index.js")
}

#[tokio::test]
async fn prelude_hash_and_fingerprint_match_node_upstream() {
    assert_eq!(fnv1a_utf16_hex(PRELUDE_SOURCE), PRELUDE_HASH);
    assert_eq!(PRELUDE_HASH, "4dce1bde");

    let sandbox_64m = CodemodeSandbox::new(CodemodeSandboxOptions::default()).unwrap();
    let mut exec_64m = sandbox_64m
        .start(
            "return [Math.random(), Math.random(), Math.random(), Date.now(), new Date().toISOString(), performance.now(), typeof WeakRef, typeof FinalizationRegistry];",
            CodemodeRunOptions::new(1_700_000_000_000.0, 42),
        )
        .unwrap();

    let mut started_fp_64m = None;
    let mut settled_64m = None;
    while let Some(ev) = exec_64m.next_event().await {
        match ev {
            ExecutionEvent::Started(fp) => started_fp_64m = Some(fp),
            ExecutionEvent::Settled(res) => settled_64m = Some(res),
            _ => {}
        }
    }
    let fp_64m = started_fp_64m.unwrap();
    assert_eq!(
        fp_64m,
        "quickjs-wasi 3.6.2, quickjs 0.17.0, prelude 4dce1bde, deterministic 1, stack 524288, heap 67108864, budget none"
    );

    let res_64m = settled_64m.unwrap();
    assert!(res_64m.ok);
    let expected_val = json!([
        0.4533931009466008_f64,
        0.11400837718187384_f64,
        0.5437365654549804_f64,
        1_700_000_000_000_i64,
        "2023-11-14T22:13:20.000Z",
        0,
        "undefined",
        "undefined"
    ]);
    assert_eq!(res_64m.value, Some(expected_val.clone()));

    let sandbox_unbounded = CodemodeSandbox::new(
        CodemodeSandboxOptions::new().with_memory_limit_bytes(None),
    )
    .unwrap();
    let mut exec_unbounded = sandbox_unbounded
        .start("return 1;", CodemodeRunOptions::new(1_700_000_000_000.0, 42))
        .unwrap();
    let first_ev = exec_unbounded.next_event().await.unwrap();
    assert_eq!(
        first_ev,
        ExecutionEvent::Started(
            "quickjs-wasi 3.6.2, quickjs 0.17.0, prelude 4dce1bde, deterministic 1, stack 524288, heap none, budget none".to_owned()
        )
    );
    let _ = exec_unbounded.wait().await;

    let inline_sb = InlineCodemodeSandbox::new(InlineCodemodeSandboxOptions::default()).unwrap();
    let mut inline_exec = inline_sb
        .start("return 1;", CodemodeRunOptions::new(1_700_000_000_000.0, 42))
        .unwrap();
    let inline_started = inline_exec.next_event().await.unwrap();
    assert_eq!(
        inline_started,
        ExecutionEvent::Started(
            "quickjs-wasi 3.6.2, quickjs 0.17.0, prelude 4dce1bde, deterministic 1, stack 262144, heap 67108864, budget 100000".to_owned()
        )
    );
    let _ = inline_exec.wait().await;

    let upstream_index_js = resolve_upstream_index_js();
    if upstream_index_js.exists() {
        let upstream_str = upstream_index_js.to_string_lossy().into_owned();
        let script = format!(
            r#"
            (async () => {{
              const {{ CodemodeSandbox }} = await import({upstream_str:?});
              const sb = new CodemodeSandbox({{ memoryLimitBytes: 64 * 1024 * 1024 }});
              let fp = "";
              const run = sb.start(
                "return [Math.random(), Math.random(), Math.random(), Date.now(), new Date().toISOString(), performance.now(), typeof WeakRef, typeof FinalizationRegistry];",
                {{
                  startedAt: 1700000000000,
                  seed: 42,
                  onStarted: (f) => {{ fp = f; }},
                  onCall: () => {{}},
                }}
              );
              const res = await run.result;
              await sb.close();
              process.stdout.write(JSON.stringify({{ fp, value: res.value }}));
            }})();
            "#
        );
        let output = Command::new("node").arg("-e").arg(&script).output().unwrap();
        assert!(output.status.success());
        let node_json: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(node_json["fp"].as_str().unwrap(), fp_64m);
        assert_eq!(node_json["value"], expected_val);
    }

    sandbox_64m.close().await;
    sandbox_unbounded.close().await;
    inline_sb.close().await;
}

#[tokio::test]
async fn deterministic_out_of_order_replay_and_monotonic_clock() {
    let sandbox = CodemodeSandbox::new(CodemodeSandboxOptions::default()).unwrap();

    let script = r#"
        const initDoc = load("doc");
        text({ initDoc, t0: Date.now(), r0: Math.random() });
        const [a, b] = await Promise.all([
            tools.alpha({ x: 1 }),
            tools["my-beta"]({ y: 2 }),
        ]);
        console.log("after batch", Date.now(), Math.random());
        const c = await tools.alpha({ step: 2 });
        store("doc", { a, b, c, updated: Date.now() });
        store("obsolete", undefined);
        return { a, b, c, finalNow: Date.now(), r2: Math.random() };
    "#;

    let run_once = || async {
        let mut opts = CodemodeRunOptions::new(1_700_000_000_000.0, 123_456);
        opts.tools = vec![
            CodemodeDeclaredTool::new("alpha").with_description("Alpha tool"),
            CodemodeDeclaredTool::new("my-beta").with_description("Beta tool"),
        ];
        opts.globals = vec![CodemodeDeclaredGlobal::new("searchTools", true)];
        opts.store.insert("doc".to_owned(), json!({ "count": 1 }));
        opts.store
            .insert("obsolete".to_owned(), json!("old_value"));

        let mut exec = sandbox.start(script, opts).unwrap();
        let mut trace: Vec<String> = Vec::new();
        let mut batch_calls = Vec::new();

        while let Some(ev) = exec.next_event().await {
            match ev {
                ExecutionEvent::Started(fp) => {
                    trace.push(format!("started:{fp}"));
                }
                ExecutionEvent::Output(item) => {
                    trace.push(format!("output:{}", serde_json::to_string(&item).unwrap()));
                }
                ExecutionEvent::Call(call) => {
                    assert_eq!(call.target, CallTarget::Tool);
                    trace.push(format!(
                        "call:{}:{:?}:{}:{}",
                        call.id,
                        call.target,
                        call.name,
                        serde_json::to_string(&call.args).unwrap()
                    ));
                    if call.id <= 2 {
                        batch_calls.push(call.id);
                        if batch_calls.len() == 2 {
                            // Deliver seq=2 BEFORE seq=1 to verify out-of-order buffering!
                            exec.deliver(
                                2,
                                1_700_000_005_000.0,
                                batch_calls[1],
                                CallOutcome::resolved(json!({ "betaRes": 20 })),
                            )
                            .unwrap();
                            exec.deliver(
                                1,
                                1_700_000_002_000.0,
                                batch_calls[0],
                                CallOutcome::resolved(json!({ "alphaRes": 10 })),
                            )
                            .unwrap();
                        }
                    } else {
                        // Deliver seq=3 with an EARLIER timestamp (1_700_000_001_000) to verify monotonic clock!
                        exec.deliver(
                            3,
                            1_700_000_001_000.0,
                            call.id,
                            CallOutcome::resolved(json!({ "step2": true })),
                        )
                        .unwrap();
                    }
                }
                ExecutionEvent::Idle { seq, issued } => {
                    trace.push(format!("idle:{seq}:{issued}"));
                }
                ExecutionEvent::Settled(res) => {
                    return (trace, res);
                }
            }
        }
        unreachable_result()
    };

    let (trace_a, res_a) = run_once().await;
    let (trace_b, res_b) = run_once().await;

    assert_eq!(trace_a, trace_b);
    assert!(res_a.ok);
    assert_eq!(res_a.value, res_b.value);
    assert_eq!(res_a.output, res_b.output);
    assert_eq!(res_a.store_writes, res_b.store_writes);
    assert_eq!(res_a.writes, res_b.writes);
    assert_eq!(res_a.during, res_b.during);

    let val = res_a.value.as_ref().unwrap();
    assert_eq!(val["a"], json!({ "alphaRes": 10 }));
    assert_eq!(val["b"], json!({ "betaRes": 20 }));
    assert_eq!(val["c"], json!({ "step2": true }));
    // Monotonic clock remained at 1_700_000_005_000 despite seq=3 reporting 1_700_000_001_000
    assert_eq!(val["finalNow"], json!(1_700_000_005_000_i64));
    assert_eq!(val["r2"], json!(0.40646695071793015_f64));

    assert_eq!(
        res_a.output,
        vec![
            CodemodeOutputItem::Text {
                text: "{\"initDoc\":{\"count\":1},\"t0\":1700000000000,\"r0\":0.7698115077604557}"
                    .to_owned(),
                console: false,
            },
            CodemodeOutputItem::Text {
                text: "after batch 1700000005000 0.32092502596833294".to_owned(),
                console: true,
            },
        ]
    );

    assert_eq!(res_a.store_writes.delete, vec!["obsolete".to_owned()]);
    assert_eq!(
        res_a.store_writes.set.get("doc"),
        Some(&json!({
            "a": { "alphaRes": 10 },
            "b": { "betaRes": 20 },
            "c": { "step2": true },
            "updated": 1_700_000_005_000_i64
        }))
    );
    assert_eq!(
        res_a.writes,
        vec![
            StoreWrite::Set {
                key: "doc".to_owned(),
                value: json!({
                    "a": { "alphaRes": 10 },
                    "b": { "betaRes": 20 },
                    "c": { "step2": true },
                    "updated": 1_700_000_005_000_i64
                }),
            },
            StoreWrite::Delete {
                key: "obsolete".to_owned(),
            },
        ]
    );
    assert_eq!(res_a.during.unwrap().seq, 3);
    assert_eq!(res_a.during.unwrap().issued, 3);

    sandbox.close().await;
}

fn unreachable_result() -> (Vec<String>, rpi_codemode::CodemodeResult) {
    (
        Vec::new(),
        rpi_codemode::CodemodeResult::err(
            rpi_codemode::CodemodeError::sandbox("unreachable"),
            Vec::new(),
            Vec::new(),
            None,
        ),
    )
}

#[tokio::test]
async fn store_load_snapshot_isolation_and_bridge_validation() {
    let sandbox = CodemodeSandbox::new(CodemodeSandboxOptions::default()).unwrap();

    // 1. Snapshot isolation on load("doc") + prototype lockdown resilience
    let mut exec_opts = CodemodeExecuteOptions::default();
    exec_opts
        .store
        .insert("doc".to_owned(), json!({ "items": [1, 2], "nested": { "k": "v" } }));

    let res = sandbox
        .execute(
            r#"
            "use strict";
            const first = load("doc");
            first.items.push(999);
            first.nested.k = "mutated";
            const second = load("doc");

            // Attempt to poison Array.prototype.toJSON and Object.prototype.toString; lockdown freezes built-ins!
            let arrayLockdown = false;
            try {
                Array.prototype.toJSON = () => "corrupted";
            } catch {
                arrayLockdown = true;
            }
            let objectLockdown = false;
            try {
                Object.prototype.toString = () => "corrupted";
            } catch {
                objectLockdown = true;
            }

            store("saved", {
                intact: second,
                lockdownHeld: arrayLockdown && objectLockdown && Object.isFrozen(Array.prototype),
            });
            return second;
            "#,
            exec_opts,
        )
        .await
        .unwrap();

    assert!(res.ok);
    assert_eq!(
        res.value,
        Some(json!({ "items": [1, 2], "nested": { "k": "v" } }))
    );
    assert_eq!(
        res.store_writes.set.get("saved"),
        Some(&json!({
            "intact": { "items": [1, 2], "nested": { "k": "v" } },
            "lockdownHeld": true
        }))
    );

    // 2. Host deliver() protocol validation (unknown call ID, bad seq, NaN clock)
    let mut run_opts = CodemodeRunOptions::new(1_700_000_000_000.0, 7);
    run_opts.tools = vec![CodemodeDeclaredTool::new("ping")];
    let mut exec = sandbox
        .start("return await tools.ping({ ok: true });", run_opts)
        .unwrap();

    let mut call_id = None;
    while let Some(ev) = exec.next_event().await {
        if let ExecutionEvent::Call(call) = ev {
            call_id = Some(call.id);
            break;
        }
    }
    let cid = call_id.unwrap();

    // Unknown call ID
    assert!(
        exec.deliver(1, 1_700_000_000_100.0, 999, CallOutcome::resolved(json!(1)))
            .is_err()
    );
    // Invalid seq = 0
    assert!(
        exec.deliver(0, 1_700_000_000_100.0, cid, CallOutcome::resolved(json!(1)))
            .is_err()
    );
    // Non-finite clock
    assert!(
        exec.deliver(1, f64::NAN, cid, CallOutcome::resolved(json!(1)))
            .is_err()
    );
    assert!(
        exec.deliver(1, f64::INFINITY, cid, CallOutcome::resolved(json!(1)))
            .is_err()
    );

    // Valid delivery succeeds, then duplicate seq = 1 fails
    exec.deliver(
        1,
        1_700_000_000_100.0,
        cid,
        CallOutcome::resolved(json!("pong")),
    )
    .unwrap();
    assert!(
        exec.deliver(1, 1_700_000_000_200.0, cid, CallOutcome::resolved(json!("dup")))
            .is_err()
    );

    let done = exec.wait().await;
    assert!(done.ok);
    assert_eq!(done.value, Some(json!("pong")));

    // 3. BridgeError unit checks for malformed bridge payloads
    assert!(parse_bridge_json("{not json", "payload").is_err());
    assert!(parse_store_writes("{}").is_err());
    assert!(parse_store_writes("[123]").is_err());
    assert!(parse_store_writes("[[\"k\", 123]]").is_err());
    assert!(parse_store_writes("[[\"k\", \"{bad\"]]").is_err());
    assert!(parse_store_writes("[[\"a\", \"1\", \"extra\"]]").is_err());
    assert!(parse_script_error("[]").is_err());
    assert!(parse_script_error("{\"name\":\"Error\"}").is_err());
    assert!(parse_script_error("{\"message\":\"x\",\"name\":123}").is_err());

    // 4. Raw malformed seq injection crashes VM cleanly into Sandbox error
    let mut bad_opts = CodemodeRunOptions::new(1_700_000_000_000.0, 9);
    bad_opts.tools = vec![CodemodeDeclaredTool::new("ping")];
    let mut bad_exec = sandbox
        .start("return await tools.ping({});", bad_opts)
        .unwrap();
    while let Some(ev) = bad_exec.next_event().await {
        if let ExecutionEvent::Call(c) = ev {
            bad_exec.deliver_raw(c.id, Some(0), Some(1_700_000_000_000.0), true, Some("1".to_owned()));
            break;
        }
    }
    let crashed = bad_exec.wait().await;
    assert!(!crashed.ok);
    assert_eq!(crashed.error.unwrap().kind, CodemodeErrorKind::Sandbox);

    sandbox.close().await;
}

#[tokio::test]
async fn infinite_cpu_loop_and_microtask_flood_termination() {
    let sandbox = CodemodeSandbox::new(CodemodeSandboxOptions::default()).unwrap();

    // Verify a concurrent Tokio task keeps making progress while WASM spins in while (true) {}
    let ticker_ran = Arc::new(AtomicBool::new(false));
    let ticker_flag = Arc::clone(&ticker_ran);
    let ticker = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        ticker_flag.store(true, Ordering::Release);
    });

    // 1. Synchronous CPU infinite loop: `while (true) {}`
    let t0 = Instant::now();
    let loop_opts = CodemodeExecuteOptions {
        timeout_ms: Some(Some(60)),
        ..Default::default()
    };
    let cpu_res = sandbox.execute("while (true) {}", loop_opts).await.unwrap();
    let cpu_elapsed = t0.elapsed();
    ticker.await.unwrap();
    assert!(ticker_ran.load(Ordering::Acquire));
    assert!(!cpu_res.ok);
    assert_eq!(cpu_res.error.as_ref().unwrap().kind, CodemodeErrorKind::Timeout);
    assert!(cpu_elapsed < Duration::from_secs(2));

    // 2. Async microtask flood: `while (true) { await Promise.resolve(); }`
    let t1 = Instant::now();
    let micro_opts = CodemodeExecuteOptions {
        timeout_ms: Some(Some(60)),
        ..Default::default()
    };
    let micro_res = sandbox
        .execute("while (true) { await Promise.resolve(); }", micro_opts)
        .await
        .unwrap();
    let micro_elapsed = t1.elapsed();
    assert!(!micro_res.ok);
    assert_eq!(
        micro_res.error.as_ref().unwrap().kind,
        CodemodeErrorKind::Timeout
    );
    assert!(micro_elapsed < Duration::from_secs(2));

    // 3. Context cancellation interrupts tight CPU loop within milliseconds
    let (ctx, cancel) = background_context().with_cancel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel.abort("operator cancelled turn");
    });
    let abort_opts = CodemodeExecuteOptions {
        context: ctx,
        timeout_ms: Some(None),
        ..Default::default()
    };
    let t2 = Instant::now();
    let aborted_res = sandbox.execute("while (true) {}", abort_opts).await.unwrap();
    assert!(t2.elapsed() < Duration::from_secs(2));
    assert!(!aborted_res.ok);
    assert_eq!(
        aborted_res.outcome(),
        ExecutionOutcome::Aborted {
            reason: "operator cancelled turn".to_owned(),
            writes: Default::default(),
        }
    );

    // 4. InlineCodemodeSandbox interrupt budget enforcement
    let inline_sb = InlineCodemodeSandbox::new(
        InlineCodemodeSandboxOptions::new().with_interrupt_budget(500),
    )
    .unwrap();
    let inline_res = inline_sb
        .execute("while (true) {}", CodemodeExecuteOptions::default())
        .await
        .unwrap();
    assert!(!inline_res.ok);
    let inline_err = inline_res.error.unwrap();
    assert_eq!(inline_err.kind, CodemodeErrorKind::Timeout);
    assert_eq!(
        inline_err.message,
        "Execution exceeded its interrupt budget of 500"
    );

    sandbox.close().await;
    inline_sb.close().await;
}

#[tokio::test]
async fn memory_limit_and_stack_overflow_containment() {
    let sandbox = CodemodeSandbox::new(
        CodemodeSandboxOptions::new().with_memory_limit_bytes(Some(2 * 1024 * 1024)),
    )
    .unwrap();

    // 1. Heap OOM containment (2 MiB limit)
    let oom_res = sandbox
        .execute(
            "return new Array(20_000_000).fill(\"abcdef\");",
            CodemodeExecuteOptions::default(),
        )
        .await
        .unwrap();
    assert!(!oom_res.ok);
    let oom_err = oom_res.error.as_ref().unwrap();
    assert_eq!(oom_err.kind, CodemodeErrorKind::Script);
    assert_eq!(oom_err.name.as_deref(), Some("InternalError"));
    assert!(oom_err.message.contains("out of memory"));

    // 2. Stack overflow containment (deep recursion)
    let stack_res = sandbox
        .execute(
            "function f() { return 1 + f(); } return f();",
            CodemodeExecuteOptions::default(),
        )
        .await
        .unwrap();
    assert!(!stack_res.ok);
    let stack_err = stack_res.error.as_ref().unwrap();
    assert_eq!(stack_err.kind, CodemodeErrorKind::Script);
    assert_eq!(stack_err.name.as_deref(), Some("RangeError"));
    assert!(stack_err.message.contains("Maximum call stack size exceeded"));

    // 3. Stalled promise detection (`await new Promise(() => {})`)
    let stalled_res = sandbox
        .execute(
            "await new Promise(() => {});",
            CodemodeExecuteOptions::default(),
        )
        .await
        .unwrap();
    assert!(!stalled_res.ok);
    let stalled_err = stalled_res.error.as_ref().unwrap();
    assert_eq!(stalled_err.kind, CodemodeErrorKind::Script);
    assert!(stalled_err.message.contains("can never settle"));

    // 4. Subsequent healthy script runs cleanly on the same sandbox
    let ok_res = sandbox
        .execute("return 21 * 2;", CodemodeExecuteOptions::default())
        .await
        .unwrap();
    assert!(ok_res.ok);
    assert_eq!(ok_res.value, Some(json!(42)));

    sandbox.close().await;
}

#[tokio::test]
async fn execute_tools_globals_images_exit_and_close() {
    let slow_cancelled = Arc::new(AtomicBool::new(false));
    let slow_flag = Arc::clone(&slow_cancelled);

    let add_tool = CodemodeTool::sync_fn("math-add", |args| {
        let obj = args.unwrap_or_else(|| json!({}));
        let a = obj["a"].as_i64().unwrap_or(0);
        let b = obj["b"].as_i64().unwrap_or(0);
        Ok(json!(a + b))
    })
    .with_description("Adds two integers");

    let slow_tool = CodemodeTool::new("slow_job", move |_args, ctx| {
        let flag = Arc::clone(&slow_flag);
        async move {
            ctx.signal.cancelled().await;
            flag.store(true, Ordering::Release);
            Err("cancelled".to_owned())
        }
    });

    let ns_global = CodemodeTool::sync_fn("helpers.joinPair", |args| {
        let arr = args.and_then(|v| v.as_array().cloned()).unwrap_or_default();
        let left = arr.first().and_then(Value::as_str).unwrap_or("");
        let right = arr.get(1).and_then(Value::as_str).unwrap_or("");
        Ok(json!(format!("{left}:{right}")))
    })
    .with_spread(true);

    let sandbox = CodemodeSandbox::new(
        CodemodeSandboxOptions::new()
            .with_tools(vec![add_tool, slow_tool])
            .with_globals(vec![ns_global]),
    )
    .unwrap();

    // 1x1 valid PNG base64 prefix
    let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
    let code = format!(
        r#"
        // Start unawaited slow_job; exit() should cancel it cleanly!
        void tools.slow_job({{}});
        const sum = await tools.math_add({{ a: 19, b: 23 }});
        const joined = await helpers.joinPair("pi", String(sum));
        image("data:image/png;base64,{png_b64}");
        store("joined", joined);
        exit();
        text("unreachable after exit");
        "#
    );

    let res = sandbox
        .execute(&code, CodemodeExecuteOptions::default())
        .await
        .unwrap();
    assert!(res.ok);
    assert_eq!(res.value, None);
    assert_eq!(res.store_writes.set.get("joined"), Some(&json!("pi:42")));
    assert_eq!(
        res.output,
        vec![CodemodeOutputItem::Image {
            data: png_b64.to_owned(),
            mime_type: "image/png".to_owned(),
        }]
    );
    assert_eq!(res.calls.len(), 2);

    // Give spawned cancellation task a brief tick to observe signal
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(slow_cancelled.load(Ordering::Acquire));

    // Close sandbox and verify new executions return SandboxError::Closed
    sandbox.close().await;
    let after_close = sandbox
        .execute("return 1;", CodemodeExecuteOptions::default())
        .await;
    assert_eq!(after_close.unwrap_err(), SandboxError::Closed);
}

#[test]
fn declarations_identifier_and_source_parser_parity() {
    // 1. Identifier normalization
    assert_eq!(to_codemode_identifier("mcp__docs__search"), "mcp__docs__search");
    assert_eq!(to_codemode_identifier("my-tool"), "my_tool");
    assert_eq!(to_codemode_identifier("123abc"), "_23abc");
    assert_eq!(to_codemode_identifier(""), "_");
    assert_eq!(to_codemode_identifier("$ok_1"), "$ok_1");
    assert_eq!(to_codemode_identifier("ns.tool/🚀"), "ns_tool__");

    // 2. $ref resolution
    let root_schema = json!({
        "type": "object",
        "$defs": {
            "Item": { "type": "string" },
            "a/b~c": { "type": "integer" },
            "sp ace": { "type": "boolean" }
        },
        "badTarget": [1, 2, 3]
    });
    assert_eq!(resolve_schema_ref("#", &root_schema), Some(&root_schema));
    assert_eq!(
        resolve_schema_ref("#/$defs/Item", &root_schema),
        Some(&json!({ "type": "string" }))
    );
    assert_eq!(
        resolve_schema_ref("#/$defs/a~1b~0c", &root_schema),
        Some(&json!({ "type": "integer" }))
    );
    assert_eq!(
        resolve_schema_ref("#/$defs/sp%20ace", &root_schema),
        Some(&json!({ "type": "boolean" }))
    );
    assert_eq!(resolve_schema_ref("https://example.com/x", &root_schema), None);
    assert_eq!(resolve_schema_ref("#/%ZZ", &root_schema), None);
    assert_eq!(resolve_schema_ref("#/badTarget", &root_schema), None);

    // 3. Schema rendering & Node parity
    let complex_input = json!({
        "type": "object",
        "$defs": {
            "Tag": { "enum": ["fast", "safe"] },
            "Node": {
                "type": "object",
                "properties": {
                    "next": { "$ref": "#/$defs/Node" }
                }
            }
        },
        "required": ["query"],
        "additionalProperties": false,
        "properties": {
            "query": {
                "type": "string",
                "description": "Search query",
                "minLength": 1
            },
            "limit": {
                "anyOf": [
                    { "type": "integer", "minimum": 1, "maximum": 100 },
                    { "type": "null" }
                ],
                "default": 20
            },
            "tags": {
                "type": "array",
                "items": { "$ref": "#/$defs/Tag" },
                "uniqueItems": true
            },
            "tree": { "$ref": "#/$defs/Node" },
            "kebab-key": { "type": "boolean", "deprecated": true }
        }
    });

    let tool = ToolDeclaration::new("mcp.docs-search")
        .with_description("Search documentation.\nSupports filters.")
        .with_input_schema(complex_input.clone())
        .with_output_schema(json!({
            "type": "array",
            "prefixItems": [{ "type": "string" }, { "type": "number" }]
        }));

    let sample = render_tool_sample(&tool, &RenderToolOptions::default());
    let single_decl = render_tool_declaration(&tool, &RenderToolOptions::default());
    assert!(sample.contains(&single_decl));
    assert!(sample.contains("@integer @minimum 1 @maximum 100 @default 20"));
    assert!(sample.contains("@uniqueItems"));
    assert!(sample.contains("\"kebab-key\"?: boolean;"));
    assert!(sample.contains("Promise<[string, number]>"));

    // Recursive $ref (`Node -> Node`) resolves inner cycle to `unknown`
    assert!(sample.contains("tree?: { next?: unknown; };"));

    // max_chars fallback to untagged and then to unknown
    let full_type = schema_to_type(&complex_input, &SchemaToTypeOptions::default());
    let tiny_type = schema_to_type(
        &complex_input,
        &SchemaToTypeOptions { max_chars: Some(10) },
    );
    assert!(full_type.len() > 50);
    assert_eq!(tiny_type, "unknown");

    let decls = render_declarations(&RenderDeclarationsOptions {
        tools: vec![tool.clone()],
        globals: vec![
            GlobalDeclaration {
                name: "searchTools".to_owned(),
                description: Some("Find tools".to_owned()),
                input_schema: None,
                output_schema: None,
                signature: Some("(query: string): Promise<unknown[]>".to_owned()),
            },
            GlobalDeclaration {
                name: "models.classify".to_owned(),
                description: Some("Classify state".to_owned()),
                input_schema: Some(json!({ "type": "object", "additionalProperties": true })),
                output_schema: Some(json!({ "const": "ok" })),
                signature: None,
            },
        ],
    });

    let upstream_index_js = resolve_upstream_index_js();
    if upstream_index_js.exists() {
        let upstream_str = upstream_index_js.to_string_lossy().into_owned();
        let payload = json!({
            "tool": tool,
            "globals": [
                {
                    "name": "searchTools",
                    "description": "Find tools",
                    "signature": "(query: string): Promise<unknown[]>"
                },
                {
                    "name": "models.classify",
                    "description": "Classify state",
                    "inputSchema": { "type": "object", "additionalProperties": true },
                    "outputSchema": { "const": "ok" }
                }
            ]
        });
        let script = format!(
            r#"
            (async () => {{
              const {{ renderDeclarations, renderToolSample }} = await import({upstream_str:?});
              const data = JSON.parse(process.argv[1]);
              const sample = renderToolSample(data.tool);
              const decls = renderDeclarations({{ tools: [data.tool], globals: data.globals }});
              process.stdout.write(JSON.stringify({{ sample, decls }}));
            }})();
            "#
        );
        let output = Command::new("node")
            .arg("-e")
            .arg(&script)
            .arg(payload.to_string())
            .output()
            .unwrap();
        assert!(output.status.success());
        let node_out: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(sample, node_out["sample"].as_str().unwrap());
        assert_eq!(decls, node_out["decls"].as_str().unwrap());
    }

    // 4. @options source pragma parser
    assert!(CODEMODE_SOURCE_GRAMMAR.contains("OPTIONS_LINE"));
    assert_eq!(CODEMODE_OPTIONS_PREFIX, "// @options:");

    let plain = parse_codemode_source("const x = 1;\nreturn x;").unwrap();
    assert_eq!(plain.code, "const x = 1;\nreturn x;");
    assert_eq!(plain.options.max_output_tokens, None);
    assert_eq!(plain.options.timeout_ms, None);

    let with_opts = parse_codemode_source(
        "  // @options: {\"max_output_tokens\": 2000, \"timeout_ms\": 30000}\r\nconst x = 1;\nreturn x;",
    )
    .unwrap();
    // Preserves leading newline so line numbers in stack traces match original source!
    assert_eq!(with_opts.code, "\nconst x = 1;\nreturn x;");
    assert_eq!(with_opts.options.max_output_tokens, Some(2_000));
    assert_eq!(with_opts.options.timeout_ms, Some(30_000));

    // Error cases
    assert!(parse_codemode_source("   \n\t ").is_err());
    assert!(parse_codemode_source("// @options: {\"timeout_ms\": 1000}\n   ").is_err());
    assert!(parse_codemode_source("const a = 1;\n// @options: {\"timeout_ms\": 1000}").is_err());
    assert!(parse_codemode_source("// @options: \nreturn 1;").is_err());
    assert!(parse_codemode_source("// @options: []\nreturn 1;").is_err());
    assert!(parse_codemode_source("// @options: {\"unknown\": 1}\nreturn 1;").is_err());
    assert!(parse_codemode_source("// @options: {\"timeout_ms\": 0}\nreturn 1;").is_err());
    assert!(parse_codemode_source("// @options: {\"max_output_tokens\": -1}\nreturn 1;").is_err());
}
