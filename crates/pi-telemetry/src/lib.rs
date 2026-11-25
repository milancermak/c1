pub mod memory;
pub mod metrics;
pub mod noop;
pub mod render;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub use memory::{
    InMemoryTelemetry, RecordedTelemetryEvent, RecordedTelemetryLink,
    RecordedTelemetryMeasurement, RecordedTelemetrySpan, telemetry_now,
};
pub use metrics::{
    HistogramOptions, InstrumentOptions, MetricKind, TelemetryCounter, TelemetryHistogram,
    TelemetryMetricAttributeDefinition, TelemetryMetricDefinition, TelemetryMetrics,
    TelemetryUpDownCounter, TypedTelemetryMetrics, create_typed_metrics,
};
pub use noop::{
    NOOP_TELEMETRY_METRICS, NOOP_TELEMETRY_PROPAGATION, NoopTelemetry, noop_telemetry,
};
pub use render::render_trace;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttributeValue {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    StringList(Vec<String>),
    NumberList(Vec<f64>),
    BoolList(Vec<bool>),
}

impl From<&str> for AttributeValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for AttributeValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for AttributeValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<i32> for AttributeValue {
    fn from(value: i32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u64> for AttributeValue {
    fn from(value: u64) -> Self {
        match i64::try_from(value) {
            Ok(v) => Self::Int(v),
            Err(_) => Self::Float(value as f64),
        }
    }
}

impl From<usize> for AttributeValue {
    fn from(value: usize) -> Self {
        match i64::try_from(value) {
            Ok(v) => Self::Int(v),
            Err(_) => Self::Float(value as f64),
        }
    }
}

impl From<f64> for AttributeValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<bool> for AttributeValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<Vec<String>> for AttributeValue {
    fn from(value: Vec<String>) -> Self {
        Self::StringList(value)
    }
}

impl From<Vec<&str>> for AttributeValue {
    fn from(value: Vec<&str>) -> Self {
        Self::StringList(value.into_iter().map(str::to_owned).collect())
    }
}

impl From<Vec<f64>> for AttributeValue {
    fn from(value: Vec<f64>) -> Self {
        Self::NumberList(value)
    }
}

impl From<Vec<bool>> for AttributeValue {
    fn from(value: Vec<bool>) -> Self {
        Self::BoolList(value)
    }
}

impl AttributeValue {
    pub fn matches_scalar(&self, other: &ScalarAttributeValue) -> bool {
        match (self, other) {
            (Self::String(a), ScalarAttributeValue::String(b)) => a == b,
            (Self::Bool(a), ScalarAttributeValue::Bool(b)) => a == b,
            (Self::Int(a), ScalarAttributeValue::Int(b)) => a == b,
            (Self::Int(a), ScalarAttributeValue::Float(b)) => (*a as f64) == *b,
            (Self::Float(a), ScalarAttributeValue::Int(b)) => *a == (*b as f64),
            (Self::Float(a), ScalarAttributeValue::Float(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScalarAttributeValue {
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

pub type SpanAttributes = BTreeMap<String, AttributeValue>;
pub type TelemetryCarrier = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanErrorDetail {
    pub name: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum SpanStatus {
    Ok,
    Error {
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<SpanErrorDetail>,
    },
}

#[derive(Clone)]
pub struct SpanLink {
    pub context: TelemetryHandle,
    pub attributes: SpanAttributes,
}

impl SpanLink {
    pub fn new(context: TelemetryHandle) -> Self {
        Self {
            context,
            attributes: BTreeMap::new(),
        }
    }

    pub fn with_attributes(context: TelemetryHandle, attributes: SpanAttributes) -> Self {
        Self {
            context,
            attributes,
        }
    }
}

#[derive(Clone)]
pub struct SpanOptions {
    pub name: String,
    pub attributes: SpanAttributes,
    pub links: Vec<SpanLink>,
}

impl SpanOptions {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attributes: BTreeMap::new(),
            links: Vec::new(),
        }
    }

    pub fn with_attributes(mut self, attributes: SpanAttributes) -> Self {
        self.attributes = attributes;
        self
    }

    pub fn with_links(mut self, links: Vec<SpanLink>) -> Self {
        self.links = links;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredSpanEvent {
    pub name: String,
    #[serde(rename = "timeMs")]
    pub time_ms: f64,
    pub attributes: SpanAttributes,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredSpanLink {
    #[serde(rename = "traceId")]
    pub trace_id: String,
    #[serde(rename = "spanId")]
    pub span_id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: SpanAttributes,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredSpan {
    pub id: String,
    #[serde(rename = "traceId")]
    pub trace_id: String,
    #[serde(rename = "parentId", skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub name: String,
    #[serde(rename = "startedMs")]
    pub started_ms: f64,
    #[serde(rename = "endedMs")]
    pub ended_ms: f64,
    pub attributes: SpanAttributes,
    pub events: Vec<StoredSpanEvent>,
    pub links: Vec<StoredSpanLink>,
    pub status: SpanStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredTrace {
    #[serde(rename = "traceId")]
    pub trace_id: String,
    pub spans: Vec<StoredSpan>,
}

#[derive(Debug, Clone, Default)]
pub struct TraceQuery {
    pub name: Option<String>,
    pub attributes: Option<BTreeMap<String, ScalarAttributeValue>>,
    pub errors: bool,
    pub start_min: Option<f64>,
    pub start_max: Option<f64>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TracePage {
    pub traces: Vec<StoredTrace>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MetricQuery {
    pub name: String,
    pub start_min: Option<i64>,
    pub start_max: Option<i64>,
    pub attributes: Option<BTreeMap<String, ScalarAttributeValue>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredMetric {
    #[serde(rename = "intervalMs")]
    pub interval_ms: i64,
    pub name: String,
    pub kind: MetricKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub attributes: SpanAttributes,
    pub count: u64,
    pub sum: f64,
    pub min: f64,
    pub max: f64,
}

pub trait TelemetryPropagation: Send + Sync {
    fn inject(&self, context: &TelemetryHandle) -> Option<TelemetryCarrier>;
    fn extract(&self, carrier: Option<&TelemetryCarrier>) -> TelemetryHandle;
}

/// Object-safe backend for active span recording and child creation.
pub trait SpanBackend: Send + Sync {
    fn as_telemetry(&self) -> TelemetryHandle;
    fn add_link(&self, link: SpanLink);
    fn add_event(&self, name: &str, attributes: SpanAttributes);
    fn set_attributes(&self, attributes: SpanAttributes);
    fn set_status(&self, status: SpanStatus);
    fn settle(&self, failure: Option<Option<SpanErrorDetail>>);
}

/// Object-safe backend for telemetry contexts (`NoopTelemetry`, `InMemoryTelemetry`, OTel/Tracing).
pub trait TelemetryBackend: Send + Sync {
    fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>>;
    fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>>;
    fn begin_span(&self, options: SpanOptions) -> Arc<dyn SpanBackend>;
    fn carrier(&self) -> Option<TelemetryCarrier> {
        None
    }
    fn adapter_id(&self) -> usize {
        0
    }
}

/// Extracts optional structured error metadata when a span callback returns `Err(E)`.
pub trait SpanFailure {
    fn span_error_detail(&self) -> Option<SpanErrorDetail>;
}

impl SpanFailure for String {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        Some(SpanErrorDetail {
            name: "Error".to_owned(),
            message: self.clone(),
        })
    }
}

impl SpanFailure for &str {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        Some(SpanErrorDetail {
            name: "Error".to_owned(),
            message: (*self).to_owned(),
        })
    }
}

impl SpanFailure for std::io::Error {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        Some(SpanErrorDetail {
            name: "IoError".to_owned(),
            message: self.to_string(),
        })
    }
}

impl SpanFailure for std::convert::Infallible {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        match *self {}
    }
}

impl SpanFailure for () {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        None
    }
}

impl SpanFailure for SpanErrorDetail {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        Some(self.clone())
    }
}

impl<T: SpanFailure> SpanFailure for Option<T> {
    fn span_error_detail(&self) -> Option<SpanErrorDetail> {
        self.as_ref().and_then(SpanFailure::span_error_detail)
    }
}

/// Cheaply cloneable, dyn-safe telemetry context handle.
#[derive(Clone)]
pub struct TelemetryHandle {
    backend: Arc<dyn TelemetryBackend>,
}

impl std::fmt::Debug for TelemetryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryHandle")
            .field("carrier", &self.backend.carrier())
            .finish()
    }
}

impl TelemetryHandle {
    pub fn from_backend(backend: Arc<dyn TelemetryBackend>) -> Self {
        Self { backend }
    }

    pub fn noop() -> Self {
        noop_telemetry()
    }

    pub fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>> {
        self.backend.metrics()
    }

    pub fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>> {
        self.backend.propagation()
    }

    pub fn carrier(&self) -> Option<TelemetryCarrier> {
        self.backend.carrier()
    }

    pub fn adapter_id(&self) -> usize {
        self.backend.adapter_id()
    }

    /// Starts a span, synchronously admitting `callback` before returning the completion future.
    pub fn start_span<'a, T, E, F, Fut>(
        &self,
        options: SpanOptions,
        callback: F,
    ) -> Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>
    where
        T: 'a,
        E: SpanFailure + 'a,
        F: FnOnce(TelemetrySpan) -> Fut,
        Fut: Future<Output = Result<T, E>> + Send + 'a,
    {
        let span_backend = self.backend.begin_span(options);
        let guard = SpanSettlementGuard {
            backend: Some(Arc::clone(&span_backend)),
        };
        let span = TelemetrySpan {
            backend: span_backend,
        };
        let fut = callback(span);
        Box::pin(async move {
            let mut guard = guard;
            let result = fut.await;
            if let Some(backend) = guard.backend.take() {
                match &result {
                    Ok(_) => backend.settle(None),
                    Err(err) => backend.settle(Some(err.span_error_detail())),
                }
            }
            result
        })
    }

    /// Infallible convenience wrapper around `start_span`.
    pub fn start_span_infallible<'a, T, F, Fut>(
        &self,
        options: SpanOptions,
        callback: F,
    ) -> Pin<Box<dyn Future<Output = T> + Send + 'a>>
    where
        T: 'a,
        F: FnOnce(TelemetrySpan) -> Fut,
        Fut: Future<Output = T> + Send + 'a,
    {
        let fut = self.start_span::<T, std::convert::Infallible, _, _>(options, |span| {
            let inner = callback(span);
            async move { Ok(inner.await) }
        });
        Box::pin(async move {
            match fut.await {
                Ok(value) => value,
                Err(infallible) => match infallible {},
            }
        })
    }
}

struct SpanSettlementGuard {
    backend: Option<Arc<dyn SpanBackend>>,
}

impl Drop for SpanSettlementGuard {
    fn drop(&mut self) {
        if let Some(backend) = self.backend.take() {
            // Cancelled / dropped future settles the span cleanly so it never leaks unsettled.
            backend.settle(Some(Some(SpanErrorDetail {
                name: "Cancelled".to_owned(),
                message: "Span future dropped before completion".to_owned(),
            })));
        }
    }
}

#[derive(Clone)]
pub struct TelemetrySpan {
    backend: Arc<dyn SpanBackend>,
}

impl TelemetrySpan {
    pub fn as_context(&self) -> TelemetryHandle {
        self.backend.as_telemetry()
    }

    pub fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>> {
        self.as_context().metrics()
    }

    pub fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>> {
        self.as_context().propagation()
    }

    pub fn add_link(&self, link: SpanLink) {
        self.backend.add_link(link);
    }

    pub fn add_event(&self, name: &str, attributes: SpanAttributes) {
        self.backend.add_event(name, attributes);
    }

    pub fn set_attributes(&self, attributes: SpanAttributes) {
        self.backend.set_attributes(attributes);
    }

    pub fn set_status(&self, status: SpanStatus) {
        self.backend.set_status(status);
    }

    pub fn start_span<'a, T, E, F, Fut>(
        &self,
        options: SpanOptions,
        callback: F,
    ) -> Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>
    where
        T: 'a,
        E: SpanFailure + 'a,
        F: FnOnce(TelemetrySpan) -> Fut,
        Fut: Future<Output = Result<T, E>> + Send + 'a,
    {
        self.as_context().start_span(options, callback)
    }

    pub fn start_span_infallible<'a, T, F, Fut>(
        &self,
        options: SpanOptions,
        callback: F,
    ) -> Pin<Box<dyn Future<Output = T> + Send + 'a>>
    where
        T: 'a,
        F: FnOnce(TelemetrySpan) -> Fut,
        Fut: Future<Output = T> + Send + 'a,
    {
        self.as_context().start_span_infallible(options, callback)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySchemaDefinition {
    pub version: u32,
    #[serde(default)]
    pub metrics: BTreeMap<String, TelemetryMetricDefinition>,
}

pub const fn define_telemetry_schema<T>(schema: T) -> T {
    schema
}
