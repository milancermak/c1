#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use rpi_telemetry::{
    AttributeValue, HistogramOptions, InMemoryTelemetry, InstrumentOptions, MetricKind,
    MetricQuery, RecordedTelemetrySpan, ScalarAttributeValue, SpanErrorDetail, SpanFailure,
    SpanLink, SpanOptions, SpanStatus, TelemetryCarrier, TelemetryHandle, TraceQuery,
    noop_telemetry, render_trace,
};
use tokio::sync::oneshot;

fn find_span<'a>(spans: &'a [RecordedTelemetrySpan], name: &str) -> &'a RecordedTelemetrySpan {
    spans
        .iter()
        .find(|s| s.name == name)
        .expect("expected recorded span")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CustomTestError {
    kind: &'static str,
    detail: Option<(&'static str, &'static str)>,
}

impl SpanFailure for CustomTestError {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        self.detail.map(|(name, message)| SpanErrorDetail {
            name: name.to_owned(),
            message: message.to_owned(),
        })
    }
}

#[tokio::test]
async fn carries_adapter_capabilities_through_contexts_and_spans() {
    let recorder = InMemoryTelemetry::new();
    let root = recorder.handle();
    let expected_id = root.adapter_id();
    assert!(root.metrics().is_some());
    assert!(root.propagation().is_some());

    let mut settled_span = None;
    root.start_span_infallible(SpanOptions::new("capabilities"), |span| {
        settled_span = Some(span.clone());
        async move {
            assert_eq!(span.as_context().adapter_id(), expected_id);
            assert!(span.metrics().is_some());
            assert!(span.propagation().is_some());

            span.start_span_infallible(SpanOptions::new("capabilities.child"), |child| async move {
                assert_eq!(child.as_context().adapter_id(), expected_id);
                assert!(child.metrics().is_some());
            })
            .await;

            let prop = span.propagation().expect("propagation");
            let carrier = prop.inject(&span.as_context());
            let parent = prop.extract(carrier.as_ref());
            assert_eq!(parent.adapter_id(), expected_id);
            parent
                .start_span_infallible(
                    SpanOptions::new("capabilities.extracted"),
                    |ext| async move {
                        assert_eq!(ext.as_context().adapter_id(), expected_id);
                    },
                )
                .await;
        }
    })
    .await;

    let settled = settled_span.expect("settled");
    settled
        .start_span_infallible(SpanOptions::new("capabilities.inert"), |inert| async move {
            assert_eq!(inert.as_context().adapter_id(), expected_id);
            assert!(inert.metrics().is_some());
            assert!(inert.propagation().is_some());
        })
        .await;
}

#[tokio::test]
async fn records_ordered_measurements_and_optional_histogram_exemplars() {
    let recorder = InMemoryTelemetry::new();
    let metrics = recorder.metrics();

    let mut out_attrs = BTreeMap::new();
    out_attrs.insert("direction".to_owned(), AttributeValue::from("out"));
    metrics
        .counter(
            "bytes",
            Some(InstrumentOptions {
                description: Some("Encoded bytes".to_owned()),
                unit: Some("By".to_owned()),
            }),
        )
        .add(12.0, out_attrs.clone(), None);

    let active = metrics.up_down_counter("active", None);
    active.add(1.0, BTreeMap::new(), None);
    active.add(-1.0, BTreeMap::new(), None);

    let histogram = metrics.histogram(
        "duration",
        Some(HistogramOptions {
            description: None,
            unit: Some("ms".to_owned()),
            boundaries: Some(vec![1.0, 10.0]),
        }),
    );

    recorder
        .handle()
        .start_span_infallible(SpanOptions::new("measured"), |span| {
            let histogram = histogram.clone();
            async move {
                let mut attrs = BTreeMap::new();
                attrs.insert("method".to_owned(), AttributeValue::from("read"));
                histogram.record(5.0, attrs, Some(&span.as_context()));
            }
        })
        .await;

    let measurements = recorder.get_metrics().await;
    let summary: Vec<(MetricKind, &str, f64)> = measurements
        .iter()
        .map(|m| (m.kind, m.name.as_str(), m.value))
        .collect();
    assert_eq!(
        summary,
        vec![
            (MetricKind::Counter, "bytes", 12.0),
            (MetricKind::UpDownCounter, "active", 1.0),
            (MetricKind::UpDownCounter, "active", -1.0),
            (MetricKind::Histogram, "duration", 5.0),
        ]
    );
    assert_eq!(measurements[0].attributes, out_attrs);
    assert_eq!(measurements[0].description.as_deref(), Some("Encoded bytes"));
    assert_eq!(measurements[0].unit.as_deref(), Some("By"));
    assert_eq!(measurements[3].boundaries.as_deref(), Some(&[1.0, 10.0][..]));

    let spans = recorder.get_spans().await;
    assert_eq!(
        measurements[3].context.as_ref(),
        Some(&find_span(&spans, "measured").context)
    );
}

#[tokio::test]
async fn records_initial_and_late_links_without_changing_parents_and_ignores_post_settlement() {
    let recorder = InMemoryTelemetry::new();
    let root = recorder.handle();

    let mut target_ctx: Option<TelemetryHandle> = None;
    let mut target_span_ref = None;
    root.start_span_infallible(SpanOptions::new("target"), |span| {
        target_ctx = Some(span.as_context());
        target_span_ref = Some(span);
        async {}
    })
    .await;

    let target = target_ctx.expect("target");
    let settled_target_span = target_span_ref.expect("target span");
    // Link added after settlement must be ignored.
    settled_target_span.add_link(SpanLink::new(target.clone()));

    let mut initial_attrs = BTreeMap::new();
    initial_attrs.insert("reason".to_owned(), AttributeValue::from(vec!["initial"]));
    let target_for_late = target.clone();
    root.start_span_infallible(
        SpanOptions::new("linked").with_links(vec![SpanLink::with_attributes(
            target.clone(),
            initial_attrs.clone(),
        )]),
        |span| async move {
            let mut late_attrs = BTreeMap::new();
            late_attrs.insert("reason".to_owned(), AttributeValue::from("late"));
            span.add_link(SpanLink::with_attributes(target_for_late, late_attrs));
            span.add_link(SpanLink::new(noop_telemetry()));
        },
    )
    .await;

    let spans = recorder.get_spans().await;
    assert!(find_span(&spans, "target").links.is_empty());

    let linked = find_span(&spans, "linked");
    assert_eq!(linked.parent_id, None);
    assert_eq!(linked.parent_context, None);
    assert_eq!(linked.links.len(), 2);
    assert_eq!(linked.links[0].context, find_span(&spans, "target").context);
    assert_eq!(linked.links[0].attributes, initial_attrs);
    assert_eq!(
        linked.links[1].attributes.get("reason"),
        Some(&AttributeValue::from("late"))
    );
}

#[tokio::test]
async fn propagation_roundtrips_json_handles_unknown_carriers_and_multi_hop() {
    let sender = InMemoryTelemetry::new();
    let receiver = InMemoryTelemetry::new();
    let worker = InMemoryTelemetry::new();

    let sender_prop = sender.propagation();
    assert_eq!(sender_prop.inject(&noop_telemetry()), None);

    // Absent and unknown carriers produce recorded roots.
    let mut unknown = TelemetryCarrier::new();
    unknown.insert("unknown".to_owned(), "format".to_owned());
    for (idx, candidate) in [None, Some(&TelemetryCarrier::new()), Some(&unknown)]
        .into_iter()
        .enumerate()
    {
        let extracted = sender_prop.extract(candidate);
        let val = extracted
            .start_span_infallible(SpanOptions::new(format!("fallback-{idx}")), |_| async { 42 })
            .await;
        assert_eq!(val, 42);
    }
    for span in sender.get_spans().await {
        assert_eq!(span.parent_context, None);
    }

    // Multi-hop propagation across three distinct InMemoryTelemetry instances.
    let mut sender_carrier: Option<TelemetryCarrier> = None;
    sender
        .handle()
        .start_span_infallible(SpanOptions::new("sender"), |span| {
            sender_carrier = sender_prop.inject(&span.as_context());
            async {}
        })
        .await;
    let sender_wire: TelemetryCarrier =
        serde_json::from_str(&serde_json::to_string(&sender_carrier.expect("carrier")).expect("json"))
            .expect("decode");

    let receiver_prop = receiver.propagation();
    let mut receiver_carrier: Option<TelemetryCarrier> = None;
    receiver_prop
        .extract(Some(&sender_wire))
        .start_span_infallible(SpanOptions::new("receiver"), |span| {
            receiver_carrier = receiver_prop.inject(&span.as_context());
            async {}
        })
        .await;
    let receiver_wire: TelemetryCarrier = serde_json::from_str(
        &serde_json::to_string(&receiver_carrier.expect("receiver carrier")).expect("json"),
    )
    .expect("decode");

    worker
        .propagation()
        .extract(Some(&receiver_wire))
        .start_span_infallible(SpanOptions::new("worker"), |_| async {})
        .await;

    let recv_spans = receiver.get_spans().await;
    assert_eq!(
        find_span(&recv_spans, "receiver").parent_context.as_ref(),
        Some(&sender_wire)
    );
    let worker_spans = worker.get_spans().await;
    assert_eq!(
        find_span(&worker_spans, "worker").parent_context.as_ref(),
        Some(&receiver_wire)
    );
}

#[tokio::test]
async fn callback_lifecycle_status_precedence_and_post_settlement_inertness() {
    let recorder = InMemoryTelemetry::new();
    let root = recorder.handle();

    // Admits synchronously before polling the returned future.
    let mut admitted = false;
    let fut = root.start_span::<i32, String, _, _>(SpanOptions::new("success"), |_| {
        admitted = true;
        async { Ok(42) }
    });
    assert!(admitted);
    assert_eq!(fut.await, Ok(42));

    // Preserves error values and records error status unless overridden explicitly.
    let err_val = CustomTestError {
        kind: "async",
        detail: Some(("CustomErr", "boom")),
    };
    let res = root
        .start_span::<(), CustomTestError, _, _>(SpanOptions::new("async-error"), |_| {
            let e = err_val.clone();
            async move { Err(e) }
        })
        .await;
    assert_eq!(res, Err(err_val));

    // Explicit status wins over subsequent error return.
    let explicit_err = CustomTestError {
        kind: "after-ok",
        detail: Some(("Thrown", "after explicit ok")),
    };
    let res2 = root
        .start_span::<(), CustomTestError, _, _>(
            SpanOptions::new("explicit-before-error"),
            |span| {
                span.set_status(SpanStatus::Ok);
                let e = explicit_err.clone();
                async move { Err(e) }
            },
        )
        .await;
    assert_eq!(res2, Err(explicit_err));

    // Merging attributes, events, and post-settlement inertness.
    let mut start_attrs = BTreeMap::new();
    start_attrs.insert("start".to_owned(), AttributeValue::from("value"));
    start_attrs.insert("overwrite".to_owned(), AttributeValue::from("start"));

    let mut captured = None;
    root.start_span_infallible(
        SpanOptions::new("recording").with_attributes(start_attrs),
        |span| {
            captured = Some(span.clone());
            async move {
                let mut mid = BTreeMap::new();
                mid.insert("count".to_owned(), AttributeValue::from(1));
                mid.insert("overwrite".to_owned(), AttributeValue::from("end"));
                span.set_attributes(mid);

                let mut ev_attrs = BTreeMap::new();
                ev_attrs.insert("index".to_owned(), AttributeValue::from(1));
                span.add_event("first", ev_attrs);
            }
        },
    )
    .await;

    let settled = captured.expect("captured");
    let mut late_attrs = BTreeMap::new();
    late_attrs.insert("start".to_owned(), AttributeValue::from("late"));
    settled.set_attributes(late_attrs);
    settled.add_event("late", BTreeMap::new());
    settled.set_status(SpanStatus::Error { error: None });
    let late_child = settled
        .start_span_infallible(SpanOptions::new("late-child"), |_| async { 7 })
        .await;
    assert_eq!(late_child, 7);

    let spans = recorder.get_spans().await;
    assert_eq!(find_span(&spans, "success").status, SpanStatus::Ok);
    assert_eq!(
        find_span(&spans, "async-error").status,
        SpanStatus::Error {
            error: Some(SpanErrorDetail {
                name: "CustomErr".to_owned(),
                message: "boom".to_owned(),
            }),
        }
    );
    assert_eq!(
        find_span(&spans, "explicit-before-error").status,
        SpanStatus::Ok
    );

    let rec = find_span(&spans, "recording");
    assert_eq!(
        rec.attributes.get("overwrite"),
        Some(&AttributeValue::from("end"))
    );
    assert_eq!(
        rec.attributes.get("start"),
        Some(&AttributeValue::from("value"))
    );
    assert_eq!(rec.events.len(), 1);
    assert_eq!(rec.events[0].name, "first");
    assert!(!spans.iter().any(|s| s.name == "late-child"));
}

#[tokio::test]
async fn records_concurrent_parentage_trace_queries_and_control_escaped_render() {
    let recorder = InMemoryTelemetry::new();
    let root = recorder.handle();

    let (gate_tx, gate_rx) = oneshot::channel::<()>();
    root.start_span_infallible(SpanOptions::new("parent\nroot"), |parent| async move {
        let p1 = parent.clone();
        let first = tokio::spawn(async move {
            p1.start_span_infallible(SpanOptions::new("first-child"), |_| async move {
                let _ = gate_rx.await;
            })
            .await;
        });

        let second = parent
            .start_span_infallible(SpanOptions::new("second-child"), |_| async { "done" })
            .await;
        assert_eq!(second, "done");
        let _ = gate_tx.send(());
        first.await.expect("join");
    })
    .await;

    let spans = recorder.get_spans().await;
    let parent = find_span(&spans, "parent\nroot");
    let first = find_span(&spans, "first-child");
    let second = find_span(&spans, "second-child");
    assert_eq!(parent.parent_id, None);
    assert_eq!(first.parent_id, Some(parent.id));
    assert_eq!(second.parent_id, Some(parent.id));
    assert!(second.end_sequence < first.end_sequence);
    assert!(first.end_sequence < parent.end_sequence);

    let page = recorder
        .find_traces(TraceQuery {
            name: Some("parent\nroot".to_owned()),
            ..TraceQuery::default()
        })
        .await;
    assert_eq!(page.traces.len(), 1);
    let rendered = render_trace(&page.traces[0].spans);
    assert!(rendered.contains("parent\\u000aroot"));
    assert!(rendered.contains("  first-child"));

    // Verify metric query filtering too.
    recorder.metrics().counter("hits", None).add(
        3.0,
        BTreeMap::from([("route".to_owned(), AttributeValue::from("/v1"))]),
        None,
    );
    let found_metrics = recorder
        .find_metrics(MetricQuery {
            name: "hits".to_owned(),
            start_min: None,
            start_max: None,
            attributes: Some(BTreeMap::from([(
                "route".to_owned(),
                ScalarAttributeValue::String("/v1".to_owned()),
            )])),
        })
        .await;
    assert_eq!(found_metrics.len(), 1);
    assert_eq!(found_metrics[0].sum, 3.0);
}
