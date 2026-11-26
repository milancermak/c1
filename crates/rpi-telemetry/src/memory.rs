use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::metrics::{
    HistogramOptions, InstrumentOptions, MetricKind, TelemetryCounter, TelemetryHistogram,
    TelemetryMetrics, TelemetryUpDownCounter,
};
use crate::{
    MetricQuery, SpanAttributes, SpanBackend, SpanErrorDetail, SpanLink, SpanOptions, SpanStatus,
    StoredMetric, StoredSpan, StoredSpanEvent, StoredSpanLink, StoredTrace, TelemetryBackend,
    TelemetryCarrier, TelemetryHandle, TelemetryPropagation, TracePage, TraceQuery,
};

const TOLERANCE_MS: f64 = 10.0;
const KEY_SCOPE: &str = "pi-memory-scope";
const KEY_SPAN: &str = "pi-memory-span";
const KEY_TRACE: &str = "pi-memory-trace";

struct MonotonicClock {
    origin: Instant,
    anchor_bits: AtomicU64,
}

static CLOCK: OnceLock<MonotonicClock> = OnceLock::new();

fn wall_now_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

fn round_microseconds(ms: f64) -> f64 {
    (ms * 1000.0).round() / 1000.0
}

/// Wall-clock milliseconds rounded to microsecond precision, anchored to a monotonic `Instant`
/// within 10ms tolerance (matching `@earendil-works/pi-telemetry`'s `telemetryNow()`).
pub fn telemetry_now() -> f64 {
    let clock_state = CLOCK.get_or_init(|| {
        let wall = wall_now_ms();
        MonotonicClock {
            origin: Instant::now(),
            anchor_bits: AtomicU64::new(wall.to_bits()),
        }
    });
    let mono_ms = clock_state.origin.elapsed().as_secs_f64() * 1000.0;
    let wall_ms = wall_now_ms();
    let mut anchor = f64::from_bits(clock_state.anchor_bits.load(Ordering::Relaxed));
    if (anchor + mono_ms - wall_ms).abs() > TOLERANCE_MS {
        anchor = wall_ms - mono_ms;
        clock_state
            .anchor_bits
            .store(anchor.to_bits(), Ordering::Relaxed);
    }
    round_microseconds(anchor + mono_ms)
}

fn carrier_id(carrier: &TelemetryCarrier) -> String {
    let scope = carrier.get(KEY_SCOPE).map_or("", String::as_str);
    let span = carrier.get(KEY_SPAN).map_or("", String::as_str);
    format!("{scope}:{span}")
}

fn is_valid_memory_carrier(carrier: &TelemetryCarrier) -> bool {
    carrier.contains_key(KEY_SCOPE)
        && carrier.contains_key(KEY_SPAN)
        && carrier.contains_key(KEY_TRACE)
}

fn extract_link(link: &SpanLink) -> Option<RecordedTelemetryLink> {
    let carrier = link.context.carrier()?;
    if !is_valid_memory_carrier(&carrier) {
        return None;
    }
    Some(RecordedTelemetryLink {
        context: carrier,
        attributes: link.attributes.clone(),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordedTelemetryLink {
    pub context: TelemetryCarrier,
    pub attributes: SpanAttributes,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordedTelemetryEvent {
    pub name: String,
    pub time_ms: f64,
    pub attributes: SpanAttributes,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordedTelemetrySpan {
    pub id: u64,
    pub parent_id: Option<u64>,
    pub context: TelemetryCarrier,
    pub parent_context: Option<TelemetryCarrier>,
    pub links: Vec<RecordedTelemetryLink>,
    pub name: String,
    pub started_ms: f64,
    pub ended_ms: Option<f64>,
    pub attributes: SpanAttributes,
    pub events: Vec<RecordedTelemetryEvent>,
    pub status: SpanStatus,
    pub settled: bool,
    pub end_sequence: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordedTelemetryMeasurement {
    pub interval_ms: i64,
    pub kind: MetricKind,
    pub name: String,
    pub description: Option<String>,
    pub unit: Option<String>,
    pub boundaries: Option<Vec<f64>>,
    pub value: f64,
    pub attributes: SpanAttributes,
    pub context: Option<TelemetryCarrier>,
}

struct MutableSpanState {
    span: RecordedTelemetrySpan,
    explicit_status: bool,
}

enum RecorderCmd {
    CreateSpan(RecordedTelemetrySpan),
    AddLink {
        span_id: u64,
        link: RecordedTelemetryLink,
    },
    AddEvent {
        span_id: u64,
        event: RecordedTelemetryEvent,
    },
    SetAttributes {
        span_id: u64,
        attributes: SpanAttributes,
    },
    SetStatus {
        span_id: u64,
        status: SpanStatus,
    },
    SettleSpan {
        span_id: u64,
        ended_ms: f64,
        end_sequence: u64,
        failure: Option<Option<SpanErrorDetail>>,
    },
    RecordMeasurement(RecordedTelemetryMeasurement),
    GetSpans(oneshot::Sender<Vec<RecordedTelemetrySpan>>),
    GetMetrics(oneshot::Sender<Vec<RecordedTelemetryMeasurement>>),
    StoredSpans(oneshot::Sender<Vec<StoredSpan>>),
    FindMetrics {
        query: MetricQuery,
        reply: oneshot::Sender<Vec<StoredMetric>>,
    },
}

fn run_recorder_actor(mut rx: mpsc::UnboundedReceiver<RecorderCmd>) {
    let mut spans: Vec<MutableSpanState> = Vec::new();
    let mut index_by_id: BTreeMap<u64, usize> = BTreeMap::new();
    let mut measurements: Vec<RecordedTelemetryMeasurement> = Vec::new();

    while let Some(cmd) = rx.blocking_recv() {
        apply_recorder_cmd(cmd, &mut spans, &mut index_by_id, &mut measurements);
    }
}

async fn run_recorder_actor_async(mut rx: mpsc::UnboundedReceiver<RecorderCmd>) {
    let mut spans: Vec<MutableSpanState> = Vec::new();
    let mut index_by_id: BTreeMap<u64, usize> = BTreeMap::new();
    let mut measurements: Vec<RecordedTelemetryMeasurement> = Vec::new();

    while let Some(cmd) = rx.recv().await {
        apply_recorder_cmd(cmd, &mut spans, &mut index_by_id, &mut measurements);
    }
}

fn apply_recorder_cmd(
    cmd: RecorderCmd,
    spans: &mut Vec<MutableSpanState>,
    index_by_id: &mut BTreeMap<u64, usize>,
    measurements: &mut Vec<RecordedTelemetryMeasurement>,
) {
    match cmd {
        RecorderCmd::CreateSpan(span) => {
            let id = span.id;
            let idx = spans.len();
            spans.push(MutableSpanState {
                span,
                explicit_status: false,
            });
            index_by_id.insert(id, idx);
        }
        RecorderCmd::AddLink { span_id, link } => {
            if let Some(&idx) = index_by_id.get(&span_id)
                && let Some(entry) = spans.get_mut(idx)
                && !entry.span.settled
            {
                entry.span.links.push(link);
            }
        }
        RecorderCmd::AddEvent { span_id, event } => {
            if let Some(&idx) = index_by_id.get(&span_id)
                && let Some(entry) = spans.get_mut(idx)
                && !entry.span.settled
            {
                entry.span.events.push(event);
            }
        }
        RecorderCmd::SetAttributes {
            span_id,
            attributes,
        } => {
            if let Some(&idx) = index_by_id.get(&span_id)
                && let Some(entry) = spans.get_mut(idx)
                && !entry.span.settled
            {
                for (k, v) in attributes {
                    entry.span.attributes.insert(k, v);
                }
            }
        }
        RecorderCmd::SetStatus { span_id, status } => {
            if let Some(&idx) = index_by_id.get(&span_id)
                && let Some(entry) = spans.get_mut(idx)
                && !entry.span.settled
            {
                entry.span.status = status;
                entry.explicit_status = true;
            }
        }
        RecorderCmd::SettleSpan {
            span_id,
            ended_ms,
            end_sequence,
            failure,
        } => {
            if let Some(&idx) = index_by_id.get(&span_id)
                && let Some(entry) = spans.get_mut(idx)
                && !entry.span.settled
            {
                if let Some(error_detail) = failure
                    && !entry.explicit_status
                {
                    entry.span.status = SpanStatus::Error {
                        error: error_detail,
                    };
                }
                entry.span.settled = true;
                entry.span.ended_ms = Some(ended_ms);
                entry.span.end_sequence = Some(end_sequence);
            }
        }
        RecorderCmd::RecordMeasurement(m) => {
            measurements.push(m);
        }
        RecorderCmd::GetSpans(reply) => {
            let snapshot = spans.iter().map(|s| s.span.clone()).collect();
            let _ = reply.send(snapshot);
        }
        RecorderCmd::GetMetrics(reply) => {
            let _ = reply.send(measurements.clone());
        }
        RecorderCmd::StoredSpans(reply) => {
            let mut settled: Vec<StoredSpan> = spans
                .iter()
                .filter(|s| s.span.settled)
                .map(|s| {
                    let sp = &s.span;
                    StoredSpan {
                        id: carrier_id(&sp.context),
                        trace_id: sp.context.get(KEY_TRACE).cloned().unwrap_or_default(),
                        parent_id: sp.parent_context.as_ref().map(carrier_id),
                        name: sp.name.clone(),
                        started_ms: sp.started_ms,
                        ended_ms: sp.ended_ms.unwrap_or(sp.started_ms),
                        attributes: sp.attributes.clone(),
                        events: sp
                            .events
                            .iter()
                            .map(|ev| StoredSpanEvent {
                                name: ev.name.clone(),
                                time_ms: ev.time_ms,
                                attributes: ev.attributes.clone(),
                            })
                            .collect(),
                        links: sp
                            .links
                            .iter()
                            .map(|lk| StoredSpanLink {
                                trace_id: lk.context.get(KEY_TRACE).cloned().unwrap_or_default(),
                                span_id: carrier_id(&lk.context),
                                attributes: lk.attributes.clone(),
                            })
                            .collect(),
                        status: sp.status.clone(),
                    }
                })
                .collect();
            settled.sort_by(|a, b| {
                a.started_ms
                    .total_cmp(&b.started_ms)
                    .then_with(|| a.id.cmp(&b.id))
            });
            let _ = reply.send(settled);
        }
        RecorderCmd::FindMetrics { query, reply } => {
            let rows = measurements
                .iter()
                .filter(|m| {
                    m.name == query.name
                        && query.start_min.is_none_or(|min| m.interval_ms >= min)
                        && query.start_max.is_none_or(|max| m.interval_ms <= max)
                        && query.attributes.as_ref().is_none_or(|attrs| {
                            attrs.iter().all(|(k, expected)| {
                                m.attributes
                                    .get(k)
                                    .is_some_and(|actual| actual.matches_scalar(expected))
                            })
                        })
                })
                .map(|m| StoredMetric {
                    interval_ms: m.interval_ms,
                    name: m.name.clone(),
                    kind: m.kind,
                    unit: m.unit.clone(),
                    attributes: m.attributes.clone(),
                    count: 1,
                    sum: m.value,
                    min: m.value,
                    max: m.value,
                })
                .collect();
            let _ = reply.send(rows);
        }
    }
}

struct SharedMemoryCore {
    scope: String,
    tx: mpsc::UnboundedSender<RecorderCmd>,
    next_span_id: AtomicU64,
    next_end_sequence: AtomicU64,
}

impl SharedMemoryCore {
    fn adapter_id(self: &Arc<Self>) -> usize {
        Arc::as_ptr(self) as usize
    }

    fn begin_child_span(
        self: &Arc<Self>,
        parent: Option<ParentRef>,
        options: SpanOptions,
        metrics: Arc<dyn TelemetryMetrics>,
        propagation: Arc<dyn TelemetryPropagation>,
    ) -> Arc<dyn SpanBackend> {
        if let Some(ref p) = parent
            && p.settled_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Arc::new(InertMemorySpanBackend {
                core: Arc::clone(self),
                metrics,
                propagation,
            });
        }

        let id = self.next_span_id.fetch_add(1, Ordering::Relaxed);
        let started_ms = telemetry_now();
        let started_instant = Instant::now();
        let trace_id = parent
            .as_ref()
            .and_then(|p| p.carrier.get(KEY_TRACE).cloned())
            .unwrap_or_else(|| format!("{}:{id}", self.scope));

        let mut carrier = BTreeMap::new();
        carrier.insert(KEY_SCOPE.to_owned(), self.scope.clone());
        carrier.insert(KEY_SPAN.to_owned(), id.to_string());
        carrier.insert(KEY_TRACE.to_owned(), trace_id);

        let links = options.links.iter().filter_map(extract_link).collect();
        let recorded = RecordedTelemetrySpan {
            id,
            parent_id: parent.as_ref().and_then(|p| p.local_id),
            context: carrier.clone(),
            parent_context: parent.map(|p| p.carrier),
            links,
            name: options.name,
            started_ms,
            ended_ms: None,
            attributes: options.attributes,
            events: Vec::new(),
            status: SpanStatus::Ok,
            settled: false,
            end_sequence: None,
        };
        let _ = self.tx.send(RecorderCmd::CreateSpan(recorded));

        Arc::new(ActiveMemorySpanBackend {
            core: Arc::clone(self),
            metrics,
            propagation,
            span_id: id,
            carrier,
            started_ms,
            started_instant,
            settled: Arc::new(AtomicBool::new(false)),
        })
    }
}

#[derive(Clone)]
struct ParentRef {
    carrier: TelemetryCarrier,
    local_id: Option<u64>,
    settled_flag: Option<Arc<AtomicBool>>,
}

struct InertMemorySpanBackend {
    core: Arc<SharedMemoryCore>,
    metrics: Arc<dyn TelemetryMetrics>,
    propagation: Arc<dyn TelemetryPropagation>,
}

impl TelemetryBackend for InertMemorySpanBackend {
    fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>> {
        Some(Arc::clone(&self.metrics))
    }

    fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>> {
        Some(Arc::clone(&self.propagation))
    }

    fn begin_span(&self, _options: SpanOptions) -> Arc<dyn SpanBackend> {
        Arc::new(Self {
            core: Arc::clone(&self.core),
            metrics: Arc::clone(&self.metrics),
            propagation: Arc::clone(&self.propagation),
        })
    }

    fn adapter_id(&self) -> usize {
        self.core.adapter_id()
    }
}

impl SpanBackend for InertMemorySpanBackend {
    fn as_telemetry(&self) -> TelemetryHandle {
        TelemetryHandle::from_backend(Arc::new(Self {
            core: Arc::clone(&self.core),
            metrics: Arc::clone(&self.metrics),
            propagation: Arc::clone(&self.propagation),
        }))
    }

    fn add_link(&self, _link: SpanLink) {}
    fn add_event(&self, _name: &str, _attributes: SpanAttributes) {}
    fn set_attributes(&self, _attributes: SpanAttributes) {}
    fn set_status(&self, _status: SpanStatus) {}
    fn settle(&self, _failure: Option<Option<SpanErrorDetail>>) {}
}

struct ActiveMemorySpanBackend {
    core: Arc<SharedMemoryCore>,
    metrics: Arc<dyn TelemetryMetrics>,
    propagation: Arc<dyn TelemetryPropagation>,
    span_id: u64,
    carrier: TelemetryCarrier,
    started_ms: f64,
    started_instant: Instant,
    settled: Arc<AtomicBool>,
}

impl TelemetryBackend for ActiveMemorySpanBackend {
    fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>> {
        Some(Arc::clone(&self.metrics))
    }

    fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>> {
        Some(Arc::clone(&self.propagation))
    }

    fn begin_span(&self, options: SpanOptions) -> Arc<dyn SpanBackend> {
        self.core.begin_child_span(
            Some(ParentRef {
                carrier: self.carrier.clone(),
                local_id: Some(self.span_id),
                settled_flag: Some(Arc::clone(&self.settled)),
            }),
            options,
            Arc::clone(&self.metrics),
            Arc::clone(&self.propagation),
        )
    }

    fn carrier(&self) -> Option<TelemetryCarrier> {
        Some(self.carrier.clone())
    }

    fn adapter_id(&self) -> usize {
        self.core.adapter_id()
    }
}

impl SpanBackend for ActiveMemorySpanBackend {
    fn as_telemetry(&self) -> TelemetryHandle {
        TelemetryHandle::from_backend(Arc::new(Self {
            core: Arc::clone(&self.core),
            metrics: Arc::clone(&self.metrics),
            propagation: Arc::clone(&self.propagation),
            span_id: self.span_id,
            carrier: self.carrier.clone(),
            started_ms: self.started_ms,
            started_instant: self.started_instant,
            settled: Arc::clone(&self.settled),
        }))
    }

    fn add_link(&self, link: SpanLink) {
        if self.settled.load(Ordering::Acquire) {
            return;
        }
        if let Some(recorded) = extract_link(&link) {
            let _ = self.core.tx.send(RecorderCmd::AddLink {
                span_id: self.span_id,
                link: recorded,
            });
        }
    }

    fn add_event(&self, name: &str, attributes: SpanAttributes) {
        if self.settled.load(Ordering::Acquire) {
            return;
        }
        let elapsed_ms = round_microseconds(self.started_instant.elapsed().as_secs_f64() * 1000.0);
        let _ = self.core.tx.send(RecorderCmd::AddEvent {
            span_id: self.span_id,
            event: RecordedTelemetryEvent {
                name: name.to_owned(),
                time_ms: elapsed_ms,
                attributes,
            },
        });
    }

    fn set_attributes(&self, attributes: SpanAttributes) {
        if self.settled.load(Ordering::Acquire) {
            return;
        }
        let _ = self.core.tx.send(RecorderCmd::SetAttributes {
            span_id: self.span_id,
            attributes,
        });
    }

    fn set_status(&self, status: SpanStatus) {
        if self.settled.load(Ordering::Acquire) {
            return;
        }
        let _ = self.core.tx.send(RecorderCmd::SetStatus {
            span_id: self.span_id,
            status,
        });
    }

    fn settle(&self, failure: Option<Option<SpanErrorDetail>>) {
        if self.settled.swap(true, Ordering::AcqRel) {
            return;
        }
        let ended_ms = round_microseconds(
            self.started_ms + self.started_instant.elapsed().as_secs_f64() * 1000.0,
        );
        let end_sequence = self.core.next_end_sequence.fetch_add(1, Ordering::Relaxed);
        let _ = self.core.tx.send(RecorderCmd::SettleSpan {
            span_id: self.span_id,
            ended_ms,
            end_sequence,
            failure,
        });
    }
}

struct ExtractedMemoryBackend {
    core: Arc<SharedMemoryCore>,
    metrics: Arc<dyn TelemetryMetrics>,
    propagation: Arc<dyn TelemetryPropagation>,
    carrier: TelemetryCarrier,
    local_id: Option<u64>,
}

impl TelemetryBackend for ExtractedMemoryBackend {
    fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>> {
        Some(Arc::clone(&self.metrics))
    }

    fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>> {
        Some(Arc::clone(&self.propagation))
    }

    fn begin_span(&self, options: SpanOptions) -> Arc<dyn SpanBackend> {
        self.core.begin_child_span(
            Some(ParentRef {
                carrier: self.carrier.clone(),
                local_id: self.local_id,
                settled_flag: None,
            }),
            options,
            Arc::clone(&self.metrics),
            Arc::clone(&self.propagation),
        )
    }

    fn carrier(&self) -> Option<TelemetryCarrier> {
        Some(self.carrier.clone())
    }

    fn adapter_id(&self) -> usize {
        self.core.adapter_id()
    }
}

struct MemoryInstrument {
    core: Arc<SharedMemoryCore>,
    kind: MetricKind,
    name: String,
    description: Option<String>,
    unit: Option<String>,
    boundaries: Option<Vec<f64>>,
}

impl MemoryInstrument {
    fn emit(&self, value: f64, attributes: SpanAttributes, context: Option<&TelemetryHandle>) {
        let now_ms = wall_now_ms() as i64;
        let interval_ms = now_ms.div_euclid(10_000) * 10_000;
        let carrier = context
            .and_then(TelemetryHandle::carrier)
            .filter(is_valid_memory_carrier);
        let _ = self
            .core
            .tx
            .send(RecorderCmd::RecordMeasurement(RecordedTelemetryMeasurement {
                interval_ms,
                kind: self.kind,
                name: self.name.clone(),
                description: self.description.clone(),
                unit: self.unit.clone(),
                boundaries: self.boundaries.clone(),
                value,
                attributes,
                context: carrier,
            }));
    }
}

impl TelemetryCounter for MemoryInstrument {
    fn add(&self, value: f64, attributes: SpanAttributes, context: Option<&TelemetryHandle>) {
        self.emit(value, attributes, context);
    }
}

impl TelemetryUpDownCounter for MemoryInstrument {
    fn add(&self, value: f64, attributes: SpanAttributes, context: Option<&TelemetryHandle>) {
        self.emit(value, attributes, context);
    }
}

impl TelemetryHistogram for MemoryInstrument {
    fn record(&self, value: f64, attributes: SpanAttributes, context: Option<&TelemetryHandle>) {
        self.emit(value, attributes, context);
    }
}

struct MemoryMetricsAdapter {
    core: Arc<SharedMemoryCore>,
}

impl TelemetryMetrics for MemoryMetricsAdapter {
    fn counter(&self, name: &str, options: Option<InstrumentOptions>) -> Arc<dyn TelemetryCounter> {
        Arc::new(MemoryInstrument {
            core: Arc::clone(&self.core),
            kind: MetricKind::Counter,
            name: name.to_owned(),
            description: options.as_ref().and_then(|o| o.description.clone()),
            unit: options.and_then(|o| o.unit),
            boundaries: None,
        })
    }

    fn up_down_counter(
        &self,
        name: &str,
        options: Option<InstrumentOptions>,
    ) -> Arc<dyn TelemetryUpDownCounter> {
        Arc::new(MemoryInstrument {
            core: Arc::clone(&self.core),
            kind: MetricKind::UpDownCounter,
            name: name.to_owned(),
            description: options.as_ref().and_then(|o| o.description.clone()),
            unit: options.and_then(|o| o.unit),
            boundaries: None,
        })
    }

    fn histogram(
        &self,
        name: &str,
        options: Option<HistogramOptions>,
    ) -> Arc<dyn TelemetryHistogram> {
        Arc::new(MemoryInstrument {
            core: Arc::clone(&self.core),
            kind: MetricKind::Histogram,
            name: name.to_owned(),
            description: options.as_ref().and_then(|o| o.description.clone()),
            unit: options.as_ref().and_then(|o| o.unit.clone()),
            boundaries: options.and_then(|o| o.boundaries),
        })
    }
}

struct MemoryPropagationAdapter {
    core: Arc<SharedMemoryCore>,
    metrics: Arc<dyn TelemetryMetrics>,
}

impl TelemetryPropagation for MemoryPropagationAdapter {
    fn inject(&self, context: &TelemetryHandle) -> Option<TelemetryCarrier> {
        context.carrier().filter(is_valid_memory_carrier)
    }

    fn extract(&self, carrier: Option<&TelemetryCarrier>) -> TelemetryHandle {
        let Some(map) = carrier else {
            return InMemoryTelemetry::from_parts(
                Arc::clone(&self.core),
                Arc::clone(&self.metrics),
            )
            .handle();
        };
        let (Some(scope), Some(span), Some(trace)) =
            (map.get(KEY_SCOPE), map.get(KEY_SPAN), map.get(KEY_TRACE))
        else {
            return InMemoryTelemetry::from_parts(
                Arc::clone(&self.core),
                Arc::clone(&self.metrics),
            )
            .handle();
        };
        let mut owned_carrier = BTreeMap::new();
        owned_carrier.insert(KEY_SCOPE.to_owned(), scope.clone());
        owned_carrier.insert(KEY_SPAN.to_owned(), span.clone());
        owned_carrier.insert(KEY_TRACE.to_owned(), trace.clone());

        let local_id = if scope == &self.core.scope {
            span.parse::<u64>().ok()
        } else {
            None
        };
        let propagation: Arc<dyn TelemetryPropagation> = Arc::new(Self {
            core: Arc::clone(&self.core),
            metrics: Arc::clone(&self.metrics),
        });
        TelemetryHandle::from_backend(Arc::new(ExtractedMemoryBackend {
            core: Arc::clone(&self.core),
            metrics: Arc::clone(&self.metrics),
            propagation,
            carrier: owned_carrier,
            local_id,
        }))
    }
}

#[derive(Clone)]
pub struct InMemoryTelemetry {
    core: Arc<SharedMemoryCore>,
    metrics: Arc<dyn TelemetryMetrics>,
    propagation: Arc<dyn TelemetryPropagation>,
}

impl Default for InMemoryTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryTelemetry {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(run_recorder_actor_async(rx));
        } else {
            std::thread::spawn(move || run_recorder_actor(rx));
        }
        let core = Arc::new(SharedMemoryCore {
            scope: Uuid::new_v4().to_string(),
            tx,
            next_span_id: AtomicU64::new(1),
            next_end_sequence: AtomicU64::new(1),
        });
        let metrics: Arc<dyn TelemetryMetrics> = Arc::new(MemoryMetricsAdapter {
            core: Arc::clone(&core),
        });
        Self::from_parts(core, metrics)
    }

    fn from_parts(core: Arc<SharedMemoryCore>, metrics: Arc<dyn TelemetryMetrics>) -> Self {
        let propagation: Arc<dyn TelemetryPropagation> = Arc::new(MemoryPropagationAdapter {
            core: Arc::clone(&core),
            metrics: Arc::clone(&metrics),
        });
        Self {
            core,
            metrics,
            propagation,
        }
    }

    pub fn handle(&self) -> TelemetryHandle {
        TelemetryHandle::from_backend(Arc::new(self.clone()))
    }

    pub fn metrics(&self) -> Arc<dyn TelemetryMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn propagation(&self) -> Arc<dyn TelemetryPropagation> {
        Arc::clone(&self.propagation)
    }

    pub async fn get_spans(&self) -> Vec<RecordedTelemetrySpan> {
        let (tx, rx) = oneshot::channel();
        if self.core.tx.send(RecorderCmd::GetSpans(tx)).is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn get_metrics(&self) -> Vec<RecordedTelemetryMeasurement> {
        let (tx, rx) = oneshot::channel();
        if self.core.tx.send(RecorderCmd::GetMetrics(tx)).is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn stored_spans(&self) -> Vec<StoredSpan> {
        let (tx, rx) = oneshot::channel();
        if self.core.tx.send(RecorderCmd::StoredSpans(tx)).is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn get_trace(&self, trace_id: &str) -> Option<StoredTrace> {
        let spans: Vec<StoredSpan> = self
            .stored_spans()
            .await
            .into_iter()
            .filter(|s| s.trace_id == trace_id)
            .collect();
        if spans.is_empty() {
            None
        } else {
            Some(StoredTrace {
                trace_id: trace_id.to_owned(),
                spans,
            })
        }
    }

    pub async fn find_traces(&self, query: TraceQuery) -> TracePage {
        let limit = query.limit.unwrap_or(20);
        let after: Option<(f64, String)> = query
            .cursor
            .as_deref()
            .and_then(|raw| serde_json::from_str(raw).ok());

        let mut grouped: BTreeMap<String, Vec<StoredSpan>> = BTreeMap::new();
        for span in self.stored_spans().await {
            grouped.entry(span.trace_id.clone()).or_default().push(span);
        }

        let mut matches: Vec<StoredTrace> = grouped
            .into_iter()
            .map(|(trace_id, spans)| StoredTrace { trace_id, spans })
            .filter(|trace| {
                let Some(first) = trace.spans.first() else {
                    return false;
                };
                query.name.as_ref().is_none_or(|n| &first.name == n)
                    && query.start_min.is_none_or(|min| first.started_ms >= min)
                    && query.start_max.is_none_or(|max| first.started_ms <= max)
                    && after.as_ref().is_none_or(|(cursor_ms, cursor_id)| {
                        first.started_ms < *cursor_ms
                            || (first.started_ms == *cursor_ms && &trace.trace_id > cursor_id)
                    })
                    && (!query.errors
                        || trace
                            .spans
                            .iter()
                            .any(|s| matches!(s.status, SpanStatus::Error { .. })))
                    && query.attributes.as_ref().is_none_or(|attrs| {
                        trace.spans.iter().any(|s| {
                            attrs.iter().all(|(k, expected)| {
                                s.attributes
                                    .get(k)
                                    .is_some_and(|actual| actual.matches_scalar(expected))
                            })
                        })
                    })
            })
            .collect();

        matches.sort_by(|a, b| {
            let a_start = a.spans.first().map_or(0.0, |s| s.started_ms);
            let b_start = b.spans.first().map_or(0.0, |s| s.started_ms);
            b_start
                .total_cmp(&a_start)
                .then_with(|| a.trace_id.cmp(&b.trace_id))
        });

        let has_more = matches.len() > limit;
        let traces: Vec<StoredTrace> = matches.into_iter().take(limit).collect();
        let cursor = if has_more {
            traces.last().and_then(|last| {
                let first_ms = last.spans.first()?.started_ms;
                serde_json::to_string(&(first_ms, &last.trace_id)).ok()
            })
        } else {
            None
        };

        TracePage { traces, cursor }
    }

    pub async fn find_metrics(&self, query: MetricQuery) -> Vec<StoredMetric> {
        let (tx, rx) = oneshot::channel();
        if self
            .core
            .tx
            .send(RecorderCmd::FindMetrics { query, reply: tx })
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }
}

impl TelemetryBackend for InMemoryTelemetry {
    fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>> {
        Some(Arc::clone(&self.metrics))
    }

    fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>> {
        Some(Arc::clone(&self.propagation))
    }

    fn begin_span(&self, options: SpanOptions) -> Arc<dyn SpanBackend> {
        self.core.begin_child_span(
            None,
            options,
            Arc::clone(&self.metrics),
            Arc::clone(&self.propagation),
        )
    }

    fn adapter_id(&self) -> usize {
        self.core.adapter_id()
    }
}
