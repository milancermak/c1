use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::{SpanAttributes, TelemetryHandle, TelemetrySchemaDefinition};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetricKind {
    #[serde(rename = "counter")]
    Counter,
    #[serde(rename = "upDownCounter")]
    UpDownCounter,
    #[serde(rename = "histogram")]
    Histogram,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InstrumentOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HistogramOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundaries: Option<Vec<f64>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryMetricAttributeDefinition {
    pub description: String,
    #[serde(rename = "type")]
    pub value_type: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryMetricDefinition {
    pub kind: MetricKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundaries: Option<Vec<f64>>,
    #[serde(default)]
    pub attributes: BTreeMap<String, TelemetryMetricAttributeDefinition>,
}

pub trait TelemetryCounter: Send + Sync {
    fn add(&self, value: f64, attributes: SpanAttributes, context: Option<&TelemetryHandle>);
}

pub trait TelemetryUpDownCounter: Send + Sync {
    fn add(&self, value: f64, attributes: SpanAttributes, context: Option<&TelemetryHandle>);
}

pub trait TelemetryHistogram: Send + Sync {
    fn record(&self, value: f64, attributes: SpanAttributes, context: Option<&TelemetryHandle>);
}

pub trait TelemetryMetrics: Send + Sync {
    fn counter(&self, name: &str, options: Option<InstrumentOptions>) -> Arc<dyn TelemetryCounter>;
    fn up_down_counter(
        &self,
        name: &str,
        options: Option<InstrumentOptions>,
    ) -> Arc<dyn TelemetryUpDownCounter>;
    fn histogram(
        &self,
        name: &str,
        options: Option<HistogramOptions>,
    ) -> Arc<dyn TelemetryHistogram>;
}

#[derive(Clone)]
pub struct TypedTelemetryMetrics {
    metrics: Arc<dyn TelemetryMetrics>,
    definitions: Arc<BTreeMap<String, TelemetryMetricDefinition>>,
}

impl TypedTelemetryMetrics {
    pub fn counter(&self, name: &str) -> Arc<dyn TelemetryCounter> {
        let opts = self.definitions.get(name).map(|def| InstrumentOptions {
            description: def.description.clone(),
            unit: def.unit.clone(),
        });
        self.metrics.counter(name, opts)
    }

    pub fn up_down_counter(&self, name: &str) -> Arc<dyn TelemetryUpDownCounter> {
        let opts = self.definitions.get(name).map(|def| InstrumentOptions {
            description: def.description.clone(),
            unit: def.unit.clone(),
        });
        self.metrics.up_down_counter(name, opts)
    }

    pub fn histogram(&self, name: &str) -> Arc<dyn TelemetryHistogram> {
        let opts = self.definitions.get(name).map(|def| HistogramOptions {
            description: def.description.clone(),
            unit: def.unit.clone(),
            boundaries: def.boundaries.clone(),
        });
        self.metrics.histogram(name, opts)
    }
}

pub fn create_typed_metrics(
    metrics: Arc<dyn TelemetryMetrics>,
    schemas: &[TelemetrySchemaDefinition],
) -> TypedTelemetryMetrics {
    let mut definitions = BTreeMap::new();
    for schema in schemas {
        for (name, def) in &schema.metrics {
            definitions.insert(name.clone(), def.clone());
        }
    }
    TypedTelemetryMetrics {
        metrics,
        definitions: Arc::new(definitions),
    }
}
