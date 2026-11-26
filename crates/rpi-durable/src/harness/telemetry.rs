use std::collections::BTreeMap;
use std::future::Future;

use rpi_foundation::Context;
use rpi_telemetry::{
    HistogramOptions, InstrumentOptions, MetricKind, SpanAttributes, SpanFailure, SpanLink,
    SpanOptions, TelemetryHandle, TelemetryMetricAttributeDefinition, TelemetryMetricDefinition,
    TelemetrySchemaDefinition, TelemetrySpan, define_telemetry_schema,
};

use crate::session::session::{active_telemetry_span, with_active_span};

pub const METRIC_SUBMIT: &str = "pi.durable.submit";
pub const METRIC_PHASE: &str = "pi.durable.phase";
pub const METRIC_REPORTS: &str = "pi.durable.reports";
pub const METRIC_PHASE_DURATION: &str = "pi.durable.phase.duration";
pub const METRIC_TASKS_ACTIVE: &str = "pi.durable.tasks.active";

fn str_attr(description: &str) -> TelemetryMetricAttributeDefinition {
    TelemetryMetricAttributeDefinition {
        description: description.to_owned(),
        value_type: "string".to_owned(),
    }
}

/// Canonical `pi.durable.*` telemetry schema matching upstream `harness/telemetry.js`.
pub fn durable_telemetry_schema() -> TelemetrySchemaDefinition {
    let mut metrics = BTreeMap::new();
    metrics.insert(
        METRIC_SUBMIT.to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Counter,
            description: Some("Conversation submissions admitted or rejected".to_owned()),
            unit: None,
            boundaries: None,
            attributes: BTreeMap::from([
                ("type".to_owned(), str_attr("Submission type (input, write, continue)")),
                ("outcome".to_owned(), str_attr("Admission outcome")),
            ]),
        },
    );
    metrics.insert(
        METRIC_PHASE.to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Counter,
            description: Some("Task phase executions by task kind, phase, and outcome".to_owned()),
            unit: None,
            boundaries: None,
            attributes: BTreeMap::from([
                ("task.kind".to_owned(), str_attr("Durable task kind")),
                ("task.phase".to_owned(), str_attr("Task phase name")),
                ("outcome".to_owned(), str_attr("Phase transition outcome")),
            ]),
        },
    );
    metrics.insert(
        METRIC_REPORTS.to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Counter,
            description: Some("Diagnostic reports emitted by the harness".to_owned()),
            unit: None,
            boundaries: None,
            attributes: BTreeMap::from([("kind".to_owned(), str_attr("Report kind"))]),
        },
    );
    metrics.insert(
        METRIC_PHASE_DURATION.to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Histogram,
            description: Some("Duration of task phase executions in milliseconds".to_owned()),
            unit: Some("ms".to_owned()),
            boundaries: Some(vec![
                1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0,
                30000.0,
            ]),
            attributes: BTreeMap::from([
                ("task.kind".to_owned(), str_attr("Durable task kind")),
                ("task.phase".to_owned(), str_attr("Task phase name")),
                ("outcome".to_owned(), str_attr("Phase transition outcome")),
            ]),
        },
    );
    metrics.insert(
        METRIC_TASKS_ACTIVE.to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::UpDownCounter,
            description: Some("Currently running task invocations".to_owned()),
            unit: None,
            boundaries: None,
            attributes: BTreeMap::from([("task.kind".to_owned(), str_attr("Durable task kind"))]),
        },
    );
    define_telemetry_schema(TelemetrySchemaDefinition {
        version: 1,
        metrics,
    })
}

pub fn record_submit_metric(telemetry: &TelemetryHandle, sub_type: &str, outcome: &str) {
    if let Some(metrics) = telemetry.metrics() {
        let mut attrs = SpanAttributes::new();
        attrs.insert("type".to_owned(), sub_type.into());
        attrs.insert("outcome".to_owned(), outcome.into());
        metrics
            .counter(METRIC_SUBMIT, Some(InstrumentOptions::default()))
            .add(1.0, attrs, Some(telemetry));
    }
}

pub fn record_phase_metrics(
    telemetry: &TelemetryHandle,
    task_kind: &str,
    phase: &str,
    outcome: &str,
    duration_ms: f64,
) {
    if let Some(metrics) = telemetry.metrics() {
        let mut attrs = SpanAttributes::new();
        attrs.insert("task.kind".to_owned(), task_kind.into());
        attrs.insert("task.phase".to_owned(), phase.into());
        attrs.insert("outcome".to_owned(), outcome.into());
        metrics
            .counter(METRIC_PHASE, Some(InstrumentOptions::default()))
            .add(1.0, attrs.clone(), Some(telemetry));
        metrics
            .histogram(
                METRIC_PHASE_DURATION,
                Some(HistogramOptions {
                    description: None,
                    unit: Some("ms".to_owned()),
                    boundaries: None,
                }),
            )
            .record(duration_ms.max(0.0), attrs, Some(telemetry));
    }
}

pub fn record_report_metric(telemetry: &TelemetryHandle, kind: &str) {
    if let Some(metrics) = telemetry.metrics() {
        let mut attrs = SpanAttributes::new();
        attrs.insert("kind".to_owned(), kind.into());
        metrics
            .counter(METRIC_REPORTS, Some(InstrumentOptions::default()))
            .add(1.0, attrs, Some(telemetry));
    }
}

pub fn record_active_task_delta(telemetry: &TelemetryHandle, task_kind: &str, delta: f64) {
    if let Some(metrics) = telemetry.metrics() {
        let mut attrs = SpanAttributes::new();
        attrs.insert("task.kind".to_owned(), task_kind.into());
        metrics
            .up_down_counter(METRIC_TASKS_ACTIVE, Some(InstrumentOptions::default()))
            .add(delta, attrs, Some(telemetry));
    }
}

pub fn record_span_event(context: &Context, name: &str, attributes: SpanAttributes) {
    if let Some(span) = active_telemetry_span(context) {
        span.add_event(name, attributes);
    }
}

pub fn set_span_attributes(context: &Context, attributes: SpanAttributes) {
    if let Some(span) = active_telemetry_span(context) {
        span.set_attributes(attributes);
    }
}

pub async fn run_in_span<T, E, F, Fut>(
    base_context: &Context,
    parent_telemetry: &TelemetryHandle,
    name: impl Into<String>,
    attributes: SpanAttributes,
    links: Vec<SpanLink>,
    callback: F,
) -> Result<T, E>
where
    E: SpanFailure,
    F: FnOnce(Context, TelemetrySpan) -> Fut + Send,
    Fut: Future<Output = Result<T, E>> + Send,
    T: Send,
{
    let opts = SpanOptions::new(name)
        .with_attributes(attributes)
        .with_links(links);
    let base = base_context.clone();
    parent_telemetry
        .start_span(opts, move |span| {
            let child_ctx = with_active_span(&base, &span);
            callback(child_ctx, span)
        })
        .await
}
