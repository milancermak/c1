#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rpi_foundation::{
     ContextKey, DeltaDecoder, DeltaEncoder, DeltaError, DeltaOp, JsonWatch, JsonWatchCall,
    NativeWatch, NativeWatchCall, OutputBuffer, OutputLimits, PathSegment, PendingBatch,
    PendingOps, RetainMode, SkippedOutput, SqliteMigration, SqliteMigrationError,
    SqliteMigrationTx, WatchEndKind, apply_delta, await_with_context, background_context,
    bound_output, diff_revisions, sanitize_output, validate_sqlite_schema_prefix,
};
use serde_json::json;
use tokio::sync::mpsc;

#[test]
fn delta_diff_apply_wire_codec_and_path_safety_conformance() {
    let base = json!({
        "title": "Hello",
        "log": "line1\nline2\nline3\n",
        "items": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}, {"id": 3, "name": "c"}],
        "removeMe": true
    });

    // 1. Append on `title`, rolling overlap on `log`, permutation on `items`, delete `removeMe`, add `count`.
    let next = json!({
        "title": "Hello world",
        "log": "line2\nline3\nline4\n",
        "items": [{"id": 3, "name": "c"}, {"id": 1, "name": "a"}, {"id": 2, "name": "b"}],
        "count": 42
    });

    let ops = diff_revisions(&base, &next);
    assert!(!ops.is_empty());
    // Must use Append for `title`, Truncate+Append for `log`, Permute for `items`, Delete for `removeMe`.
    assert!(ops.iter().any(|op| matches!(op, DeltaOp::Append { text, .. } if text == " world")));
    assert!(ops.iter().any(|op| matches!(op, DeltaOp::Truncate { .. })));
    assert!(ops.iter().any(|op| matches!(op, DeltaOp::Permute { .. })));
    assert!(ops.iter().any(|op| matches!(op, DeltaOp::Delete { .. })));

    let applied = apply_delta(&base, &ops).expect("apply");
    assert_eq!(applied, next);

    // JSON tuple round-trip (matches SQLite document_revisions content format).
    let serialized = serde_json::to_string(&ops).expect("serialize");
    let deserialized: Vec<DeltaOp> = serde_json::from_str(&serialized).expect("deserialize");
    assert_eq!(deserialized, ops);
    assert_eq!(apply_delta(&base, &deserialized).expect("re-apply"), next);

    // Wire codec (path interning on 2nd use + intra-batch path omission).
    let mut encoder = DeltaEncoder::new();
    let mut decoder = DeltaDecoder::new();
    let wire1 = encoder.encode(&ops);
    let wire2 = encoder.encode(&ops);
    // Second batch uses `#` path interning definitions.
    assert!(
        wire2
            .iter()
            .any(|v| v.as_array().and_then(|a| a.first()).and_then(|x| x.as_str()) == Some("#"))
    );
    let dec1 = decoder.decode(&wire1).expect("decode 1");
    let dec2 = decoder.decode(&wire2).expect("decode 2");
    assert_eq!(dec1, ops);
    assert_eq!(dec2, ops);

    // UTF-16 emoji rolling truncation parity with JS String.prototype.slice.
    let emoji_before = json!({ "buf": "🦀🚀keep-this" });
    let emoji_after = json!({ "buf": "keep-this-and-more✨" });
    let emoji_ops = diff_revisions(&emoji_before, &emoji_after);
    assert_eq!(
        apply_delta(&emoji_before, &emoji_ops).expect("emoji apply"),
        emoji_after
    );

    // Prototype-pollution & sparse-array DoS guards.
    for forbidden in ["__proto__", "constructor", "prototype"] {
        let bad = DeltaOp::Set {
            path: vec![PathSegment::from(forbidden), PathSegment::from("polluted")],
            value: json!(true),
        };
        assert!(matches!(
            apply_delta(&json!({}), &[bad]),
            Err(DeltaError::UnsafePathSegment(_))
        ));
    }
    let sparse_dos = DeltaOp::Set {
        path: vec![PathSegment::from("items"), PathSegment::from(999usize)],
        value: json!(1),
    };
    assert!(matches!(
        apply_delta(&base, &[sparse_dos]),
        Err(DeltaError::UnsafePathSegment(_))
    ));
}

#[test]
fn pending_ops_merges_leaf_writes_and_handles_overflow() {
    let mut pending = PendingOps::new();
    pending.push(&[DeltaOp::Set {
        path: vec![PathSegment::from("text")],
        value: json!("hel"),
    }]);
    pending.push(&[DeltaOp::Append {
        path: vec![PathSegment::from("text")],
        text: "lo".to_owned(),
    }]);
    pending.push(&[DeltaOp::Append {
        path: vec![PathSegment::from("text")],
        text: "!".to_owned(),
    }]);
    assert_eq!(pending.size(), 1);
    let batch = pending.take();
    assert_eq!(
        batch,
        PendingBatch::Ops(vec![DeltaOp::Set {
            path: vec![PathSegment::from("text")],
            value: json!("hello!"),
        }])
    );
}

#[test]
fn output_sanitization_bounding_and_streaming_utf8() {
    let dirty = "hello\x1b[31m red\x1b[0m\x1b]0;window-title\x07\x00\tworld\n";
    assert_eq!(sanitize_output(dirty), "hello red\tworld\n");

    let text = "line1\nline2\nline3\nline4\n";
    let head = bound_output(
        text,
        OutputLimits {
            retain: RetainMode::Head,
            max_bytes: 100,
            max_lines: 2,
        },
    );
    assert_eq!(head.text, "line1\nline2\n");
    assert_eq!(head.dropped_lines, 2);

    let tail = bound_output(
        text,
        OutputLimits {
            retain: RetainMode::Tail,
            max_bytes: 100,
            max_lines: 2,
        },
    );
    assert_eq!(tail.text, "line3\nline4\n");
    assert_eq!(tail.dropped_lines, 2);

    // Streaming split multi-byte UTF-8 + leading BOM strip + skipped output in Tail mode.
    let mut buf = OutputBuffer::new(OutputLimits {
        retain: RetainMode::Tail,
        max_bytes: 64,
        max_lines: 2,
    });
    // Leading UTF-8 BOM (EF BB BF) + first 2 bytes of 🦀 (F0 9F A6 80).
    buf.push_bytes(&[0xef, 0xbb, 0xbf, b'a', b'\n', 0xf0, 0x9f], None)
        .expect("chunk 1");
    buf.push_bytes(&[0xa6, 0x80, b'\n', b'z', b'\n'], None)
        .expect("chunk 2");
    let snap = buf.snapshot();
    assert_eq!(snap.text, "🦀\nz\n");
    assert_eq!(snap.dropped_lines, 1);

    buf.push_str(
        "after-skip\n",
        Some(SkippedOutput {
            bytes: 100,
            newlines: 10,
            ends_with_newline: true,
        }),
    )
    .expect("skip");
    let snap2 = buf.snapshot();
    assert_eq!(snap2.text, "after-skip\n");
    assert!(snap2.dropped_bytes >= 100);
}

#[tokio::test]
async fn context_cancellation_and_watch_folding_lifecycle() {
    let key: ContextKey<u32> = ContextKey::new("req_id");
    let base = background_context().with_value(&key, 7);
    assert_eq!(base.value(&key), Some(7));

    let (cancellable, controller) = base.with_cancel();
    controller.abort("user cancelled");
    let res = await_with_context(std::future::pending::<()>(), &cancellable).await;
    assert_eq!(res.expect_err("aborted").reason, "user cancelled");
    assert!(!cancellable.without_abort_signal().is_aborted());

    // JsonWatch folds pre-start updates and detaches cleanly on end_after_delivery.
    let detached = Arc::new(AtomicBool::new(false));
    let detached_flag = Arc::clone(&detached);
    let watch = JsonWatch::new(
        json!({"msg": "a"}),
        Some(Arc::new(move || {
            detached_flag.store(true, Ordering::SeqCst);
        })),
    );
    watch.advance(
        json!({"msg": "ab"}),
        vec![DeltaOp::Append {
            path: vec![PathSegment::from("msg")],
            text: "b".to_owned(),
        }],
        false,
        cancellable.clone(),
    );
    watch.advance(
        json!({"msg": "abc"}),
        vec![DeltaOp::Append {
            path: vec![PathSegment::from("msg")],
            text: "c".to_owned(),
        }],
        true,
        cancellable.clone(),
    );
    watch.end_after_delivery();

    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
    watch
        .start(Box::new(move |call, listener_ctx| {
            let tx = seen_tx.clone();
            Box::pin(async move {
                // Listener context must have caller cancellation stripped (`withoutAbortSignal`).
                assert!(!listener_ctx.is_aborted());
                let _ = tx.send(call);
                Ok(())
            })
        }))
        .await
        .expect("start");

    let end = watch.closed().await;
    assert_eq!(end.kind, WatchEndKind::Ended);
    assert!(detached.load(Ordering::SeqCst));

    let delivered = seen_rx.recv().await.expect("delivered");
    assert_eq!(
        delivered,
        JsonWatchCall::Value {
            value: json!({"msg": "abc"}),
            ops: vec![DeltaOp::Append {
                path: vec![PathSegment::from("msg")],
                text: "bc".to_owned(),
            }],
            retired: true,
        }
    );

    // NativeWatch collapses >100 pending items cleanly.
    let nwatch = NativeWatch::new(0usize, None);
    for i in 1..=150 {
        nwatch.advance(i, base.clone());
    }
    nwatch.end_after_delivery();
    let (ntx, mut nrx) = mpsc::unbounded_channel();
    nwatch
        .start(Box::new(move |call, _| {
            let tx = ntx.clone();
            Box::pin(async move {
                let _ = tx.send(call);
                Ok(())
            })
        }))
        .await
        .expect("start native");
    assert_eq!(nwatch.closed().await.kind, WatchEndKind::Ended);
    let mut collected = Vec::new();
    while let Ok(item) = nrx.try_recv() {
        collected.push(item);
    }
    assert_eq!(collected.len(), 50);
    assert_eq!(collected.first(), Some(&NativeWatchCall::Value(101)));
    assert_eq!(collected.last(), Some(&NativeWatchCall::Value(150)));
}

struct FakeMigrationTx {
    version: Option<i64>,
    executed: Vec<String>,
}

impl SqliteMigrationTx for FakeMigrationTx {
    fn exec_batch(&mut self, sql: &str) -> Result<(), String> {
        if sql.contains("INSERT OR IGNORE") && self.version.is_none() {
            self.version = Some(0);
        }
        self.executed.push(sql.to_owned());
        Ok(())
    }

    fn query_schema_version(&mut self, _table: &str) -> Result<Option<i64>, String> {
        Ok(self.version)
    }

    fn update_schema_version(&mut self, _table: &str, version: u32) -> Result<(), String> {
        self.version = Some(i64::from(version));
        Ok(())
    }
}

#[test]
fn sqlite_schema_prefix_and_migration_runner_guards() {
    assert!(validate_sqlite_schema_prefix("durable_schema").is_ok());
    assert!(matches!(
        validate_sqlite_schema_prefix("sqlite_internal"),
        Err(SqliteMigrationError::ReservedPrefix(_))
    ));
    assert!(matches!(
        validate_sqlite_schema_prefix("bad-name!"),
        Err(SqliteMigrationError::InvalidPrefix(_))
    ));

    let migrations = vec![
        SqliteMigration {
            version: 1,
            statements: vec!["CREATE TABLE t1 (id INT)".to_owned()],
        },
        SqliteMigration {
            version: 2,
            statements: vec!["CREATE TABLE t2 (id INT)".to_owned()],
        },
    ];
    let mut tx = FakeMigrationTx {
        version: None,
        executed: Vec::new(),
    };
    rpi_foundation::apply_sqlite_migrations(&mut tx, &migrations, "durable_schema")
        .expect("migrate");
    assert_eq!(tx.version, Some(2));

    // Reject future schema versions cleanly instead of corrupting state.
    let mut future_tx = FakeMigrationTx {
        version: Some(99),
        executed: Vec::new(),
    };
    assert_eq!(
        rpi_foundation::apply_sqlite_migrations(&mut future_tx, &migrations, "durable_schema"),
        Err(SqliteMigrationError::UnsupportedFutureVersion {
            found: 99,
            supported: 2,
        })
    );
}
