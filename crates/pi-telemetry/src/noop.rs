use std::sync::{Arc, LazyLock};

use crate::metrics::{
    HistogramOptions, InstrumentOptions, TelemetryCounter, TelemetryHistogram, TelemetryMetrics,
    TelemetryUpDownCounter,
};
use crate::{
    SpanAttributes, SpanBackend, SpanErrorDetail, SpanLink, SpanOptions, SpanStatus,
    TelemetryBackend, TelemetryCarrier, TelemetryHandle, TelemetryPropagation,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCounter;

impl TelemetryCounter for NoopCounter {
    fn add(&self, _value: f64, _attributes: SpanAttributes, _context: Option<&TelemetryHandle>) {}
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopUpDownCounter;

impl TelemetryUpDownCounter for NoopUpDownCounter {
    fn add(&self, _value: f64, _attributes: SpanAttributes, _context: Option<&TelemetryHandle>) {}
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopHistogram;

impl TelemetryHistogram for NoopHistogram {
    fn record(&self, _value: f64, _attributes: SpanAttributes, _context: Option<&TelemetryHandle>) {
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTelemetryMetrics;

impl TelemetryMetrics for NoopTelemetryMetrics {
    fn counter(
        &self,
        _name: &str,
        _options: Option<InstrumentOptions>,
    ) -> Arc<dyn TelemetryCounter> {
        Arc::new(NoopCounter)
    }

    fn up_down_counter(
        &self,
        _name: &str,
        _options: Option<InstrumentOptions>,
    ) -> Arc<dyn TelemetryUpDownCounter> {
        Arc::new(NoopUpDownCounter)
    }

    fn histogram(
        &self,
        _name: &str,
        _options: Option<HistogramOptions>,
    ) -> Arc<dyn TelemetryHistogram> {
        Arc::new(NoopHistogram)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTelemetryPropagation;

impl TelemetryPropagation for NoopTelemetryPropagation {
    fn inject(&self, _context: &TelemetryHandle) -> Option<TelemetryCarrier> {
        None
    }

    fn extract(&self, _carrier: Option<&TelemetryCarrier>) -> TelemetryHandle {
        noop_telemetry()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTelemetry;

struct NoopSpanBackend;

impl SpanBackend for NoopSpanBackend {
    fn as_telemetry(&self) -> TelemetryHandle {
        noop_telemetry()
    }
    fn add_link(&self, _link: SpanLink) {}
    fn add_event(&self, _name: &str, _attributes: SpanAttributes) {}
    fn set_attributes(&self, _attributes: SpanAttributes) {}
    fn set_status(&self, _status: SpanStatus) {}
    fn settle(&self, _failure: Option<Option<SpanErrorDetail>>) {}
}

impl TelemetryBackend for NoopTelemetry {
    fn metrics(&self) -> Option<Arc<dyn TelemetryMetrics>> {
        None
    }

    fn propagation(&self) -> Option<Arc<dyn TelemetryPropagation>> {
        None
    }

    fn begin_span(&self, _options: SpanOptions) -> Arc<dyn SpanBackend> {
        Arc::clone(&NOOP_SPAN_BACKEND)
    }
}

static NOOP_SPAN_BACKEND: LazyLock<Arc<dyn SpanBackend>> =
    LazyLock::new(|| Arc::new(NoopSpanBackend));
static NOOP_BACKEND: LazyLock<Arc<dyn TelemetryBackend>> =
    LazyLock::new(|| Arc::new(NoopTelemetry));

pub static NOOP_TELEMETRY_METRICS: LazyLock<Arc<dyn TelemetryMetrics>> =
    LazyLock::new(|| Arc::new(NoopTelemetryMetrics));
pub static NOOP_TELEMETRY_PROPAGATION: LazyLock<Arc<dyn TelemetryPropagation>> =
    LazyLock::new(|| Arc::new(NoopTelemetryPropagation));

pub fn noop_telemetry() -> TelemetryHandle {
    TelemetryHandle::from_backend(Arc::clone(&NOOP_BACKEND))
}
