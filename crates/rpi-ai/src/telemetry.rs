use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use rpi_telemetry::{
    AttributeValue, MetricKind, NOOP_TELEMETRY_METRICS, SpanAttributes, SpanErrorDetail,
    SpanOptions, SpanStatus, TelemetryHandle, TelemetryMetricAttributeDefinition,
    TelemetryMetricDefinition, TelemetrySchemaDefinition, create_typed_metrics, noop_telemetry,
};
use tokio::sync::{mpsc, oneshot};

use crate::event_stream::AssistantMessageEvent;
use crate::types::{AssistantMessage, Model, StopReason, ThinkingLevel};
use crate::utils::text::owned_slice;

/// Returns the canonical `pi-ai` telemetry schema definition (`AI_TELEMETRY_SCHEMA` in upstream).
pub fn ai_telemetry_schema() -> TelemetrySchemaDefinition {
    let provider_attr = TelemetryMetricAttributeDefinition {
        value_type: "string".to_owned(),
        description: "Provider identifier.".to_owned(),
    };
    let model_attr = TelemetryMetricAttributeDefinition {
        value_type: "string".to_owned(),
        description: "Requested model identifier.".to_owned(),
    };
    let stop_attr = TelemetryMetricAttributeDefinition {
        value_type: "string".to_owned(),
        description: "Normalized stop reason.".to_owned(),
    };

    let mut metrics = BTreeMap::new();
    metrics.insert(
        "pi.ai.request.duration".to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Histogram,
            description: Some("Logical request or poll duration.".to_owned()),
            unit: Some("ms".to_owned()),
            boundaries: None,
            attributes: BTreeMap::from([
                ("provider".to_owned(), provider_attr.clone()),
                ("model".to_owned(), model_attr.clone()),
                ("stop".to_owned(), stop_attr),
            ]),
        },
    );
    metrics.insert(
        "pi.ai.first_chunk.duration".to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Histogram,
            description: Some("Time to the first normalized stream event.".to_owned()),
            unit: Some("ms".to_owned()),
            boundaries: None,
            attributes: BTreeMap::from([
                ("provider".to_owned(), provider_attr.clone()),
                ("model".to_owned(), model_attr.clone()),
            ]),
        },
    );
    metrics.insert(
        "pi.ai.tokens".to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Counter,
            description: Some(
                "Reported model token usage; pending and deferred polls are excluded.".to_owned(),
            ),
            unit: Some("token".to_owned()),
            boundaries: None,
            attributes: BTreeMap::from([
                ("provider".to_owned(), provider_attr.clone()),
                ("model".to_owned(), model_attr.clone()),
                (
                    "kind".to_owned(),
                    TelemetryMetricAttributeDefinition {
                        value_type: "string".to_owned(),
                        description: "Token usage category.".to_owned(),
                    },
                ),
            ]),
        },
    );
    metrics.insert(
        "pi.ai.cost".to_owned(),
        TelemetryMetricDefinition {
            kind: MetricKind::Counter,
            description: Some(
                "Reported model cost; pending and deferred polls are excluded.".to_owned(),
            ),
            unit: Some("USD".to_owned()),
            boundaries: None,
            attributes: BTreeMap::from([
                ("provider".to_owned(), provider_attr),
                ("model".to_owned(), model_attr),
            ]),
        },
    );

    TelemetrySchemaDefinition {
        version: 1,
        metrics,
    }
}

enum ObserverCmd {
    Event(Box<AssistantMessageEvent>),
    Finish {
        message: Option<Box<AssistantMessage>>,
        done_tx: Option<oneshot::Sender<()>>,
    },
}

/// Active telemetry observer for a single `pi.ai.request` or `pi.ai.poll` span.
pub struct ModelRequestObserver {
    tx: Option<mpsc::UnboundedSender<ObserverCmd>>,
}

impl ModelRequestObserver {
    pub fn on_event(&self, event: &AssistantMessageEvent) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(ObserverCmd::Event(Box::new(event.clone())));
        }
    }

    pub fn on_result(self, message: Option<&AssistantMessage>) {
        if let Some(tx) = self.tx {
            let _ = tx.send(ObserverCmd::Finish {
                message: message.cloned().map(Box::new),
                done_tx: None,
            });
        }
    }

    pub async fn finish(self, message: Option<&AssistantMessage>) {
        if let Some(tx) = self.tx {
            let (done_tx, done_rx) = oneshot::channel();
            if tx
                .send(ObserverCmd::Finish {
                    message: message.cloned().map(Box::new),
                    done_tx: Some(done_tx),
                })
                .is_ok()
            {
                let _ = done_rx.await;
            }
        }
    }
}

pub fn observe_model_request(
    model: &Model,
    telemetry: Option<&TelemetryHandle>,
    reasoning: Option<ThinkingLevel>,
    poll: bool,
) -> ModelRequestObserver {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return ModelRequestObserver { tx: None };
    };

    let handle = telemetry.cloned().unwrap_or_else(noop_telemetry);
    let schema = ai_telemetry_schema();
    let adapter = handle
        .metrics()
        .unwrap_or_else(|| Arc::clone(&NOOP_TELEMETRY_METRICS));
    let typed = create_typed_metrics(adapter, &[schema]);

    let request_duration = typed.histogram("pi.ai.request.duration");
    let first_chunk_duration = typed.histogram("pi.ai.first_chunk.duration");
    let tokens = typed.counter("pi.ai.tokens");
    let cost = typed.counter("pi.ai.cost");

    let mut start_attrs = SpanAttributes::from([
        (
            "provider".to_owned(),
            AttributeValue::from(model.provider.as_str()),
        ),
        ("api".to_owned(), AttributeValue::from(model.api.as_str())),
        ("model".to_owned(), AttributeValue::from(model.id.as_str())),
    ]);
    if let Some(r) = reasoning {
        start_attrs.insert("reasoning".to_owned(), AttributeValue::from(r.as_str()));
    }

    let span_name = if poll {
        "pi.ai.poll"
    } else {
        "pi.ai.request"
    };

    let provider = model.provider.clone();
    let model_id = model.id.clone();
    let started = Instant::now();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ObserverCmd>();

    rt.spawn(async move {
        let done_opt = handle
            .start_span_infallible(
                SpanOptions::new(span_name).with_attributes(start_attrs),
                move |span| async move {
                    let span_ctx = span.as_context();
                    let mut first_chunk = false;
                    let mut tool_chars: BTreeMap<usize, usize> = BTreeMap::new();

                    while let Some(cmd) = cmd_rx.recv().await {
                        match cmd {
                            ObserverCmd::Event(event) => {
                                if !first_chunk {
                                    first_chunk = true;
                                    span.add_event("pi.ai.first_chunk", SpanAttributes::new());
                                    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                                    first_chunk_duration.record(
                                        elapsed_ms,
                                        SpanAttributes::from([
                                            (
                                                "provider".to_owned(),
                                                AttributeValue::from(provider.as_str()),
                                            ),
                                            (
                                                "model".to_owned(),
                                                AttributeValue::from(model_id.as_str()),
                                            ),
                                        ]),
                                        Some(&span_ctx),
                                    );
                                }

                                match *event {
                                    AssistantMessageEvent::ToolCallDelta {
                                        content_index,
                                        delta,
                                        ..
                                    } => {
                                        let added = delta.encode_utf16().count();
                                        let entry = tool_chars.entry(content_index).or_insert(0);
                                        *entry = entry.saturating_add(added);
                                    }
                                    AssistantMessageEvent::TextEnd {
                                        content_index,
                                        content,
                                        ..
                                    } => {
                                        span.add_event(
                                            "pi.ai.block",
                                            SpanAttributes::from([
                                                ("type".to_owned(), AttributeValue::from("text")),
                                                (
                                                    "index".to_owned(),
                                                    AttributeValue::from(content_index),
                                                ),
                                                (
                                                    "chars".to_owned(),
                                                    AttributeValue::from(
                                                        content.encode_utf16().count(),
                                                    ),
                                                ),
                                            ]),
                                        );
                                    }
                                    AssistantMessageEvent::ThinkingEnd {
                                        content_index,
                                        content,
                                        ..
                                    } => {
                                        span.add_event(
                                            "pi.ai.block",
                                            SpanAttributes::from([
                                                (
                                                    "type".to_owned(),
                                                    AttributeValue::from("thinking"),
                                                ),
                                                (
                                                    "index".to_owned(),
                                                    AttributeValue::from(content_index),
                                                ),
                                                (
                                                    "chars".to_owned(),
                                                    AttributeValue::from(
                                                        content.encode_utf16().count(),
                                                    ),
                                                ),
                                            ]),
                                        );
                                    }
                                    AssistantMessageEvent::ToolCallEnd {
                                        content_index,
                                        tool_call,
                                        ..
                                    } => {
                                        let chars = tool_chars.remove(&content_index).unwrap_or(0);
                                        span.add_event(
                                            "pi.ai.block",
                                            SpanAttributes::from([
                                                (
                                                    "type".to_owned(),
                                                    AttributeValue::from("tool_call"),
                                                ),
                                                (
                                                    "index".to_owned(),
                                                    AttributeValue::from(content_index),
                                                ),
                                                ("chars".to_owned(), AttributeValue::from(chars)),
                                                (
                                                    "tool".to_owned(),
                                                    AttributeValue::from(tool_call.name.as_str()),
                                                ),
                                            ]),
                                        );
                                    }
                                    _ => {}
                                }
                            }
                            ObserverCmd::Finish { message, done_tx } => {
                                if let Some(msg) = message {
                                    let mut end_attrs = SpanAttributes::from([
                                        (
                                            "stop".to_owned(),
                                            AttributeValue::from(msg.stop_reason.as_str()),
                                        ),
                                        (
                                            "usage.input".to_owned(),
                                            AttributeValue::from(msg.usage.input),
                                        ),
                                        (
                                            "usage.output".to_owned(),
                                            AttributeValue::from(msg.usage.output),
                                        ),
                                        (
                                            "usage.cache_read".to_owned(),
                                            AttributeValue::from(msg.usage.cache_read),
                                        ),
                                        (
                                            "usage.cache_write".to_owned(),
                                            AttributeValue::from(msg.usage.cache_write),
                                        ),
                                        (
                                            "cost.total".to_owned(),
                                            AttributeValue::from(msg.usage.cost.total),
                                        ),
                                    ]);
                                    if let Some(ref resp_id) = msg.response_id {
                                        end_attrs.insert(
                                            "response.id".to_owned(),
                                            AttributeValue::from(resp_id.as_str()),
                                        );
                                    }
                                    span.set_attributes(end_attrs);

                                    if msg.stop_reason == StopReason::Error {
                                        let bounded = owned_slice(
                                            msg.error_message.as_deref().unwrap_or(""),
                                            0,
                                            500,
                                        );
                                        span.set_status(SpanStatus::Error {
                                            error: Some(SpanErrorDetail {
                                                name: "provider_error".to_owned(),
                                                message: bounded,
                                            }),
                                        });
                                    }

                                    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                                    request_duration.record(
                                        elapsed_ms,
                                        SpanAttributes::from([
                                            (
                                                "provider".to_owned(),
                                                AttributeValue::from(provider.as_str()),
                                            ),
                                            (
                                                "model".to_owned(),
                                                AttributeValue::from(model_id.as_str()),
                                            ),
                                            (
                                                "stop".to_owned(),
                                                AttributeValue::from(msg.stop_reason.as_str()),
                                            ),
                                        ]),
                                        Some(&span_ctx),
                                    );

                                    if !poll
                                        || !matches!(
                                            msg.stop_reason,
                                            StopReason::Pending | StopReason::Deferred
                                        )
                                    {
                                        for (kind, count) in [
                                            ("input", msg.usage.input),
                                            ("output", msg.usage.output),
                                            ("cache_read", msg.usage.cache_read),
                                            ("cache_write", msg.usage.cache_write),
                                        ] {
                                            tokens.add(
                                                count as f64,
                                                SpanAttributes::from([
                                                    (
                                                        "provider".to_owned(),
                                                        AttributeValue::from(provider.as_str()),
                                                    ),
                                                    (
                                                        "model".to_owned(),
                                                        AttributeValue::from(model_id.as_str()),
                                                    ),
                                                    ("kind".to_owned(), AttributeValue::from(kind)),
                                                ]),
                                                Some(&span_ctx),
                                            );
                                        }
                                        cost.add(
                                            msg.usage.cost.total,
                                            SpanAttributes::from([
                                                (
                                                    "provider".to_owned(),
                                                    AttributeValue::from(provider.as_str()),
                                                ),
                                                (
                                                    "model".to_owned(),
                                                    AttributeValue::from(model_id.as_str()),
                                                ),
                                            ]),
                                            Some(&span_ctx),
                                        );
                                    }
                                }
                                return done_tx;
                            }
                        }
                    }
                    None
                },
            )
            .await;

        if let Some(done_tx) = done_opt {
            let _ = done_tx.send(());
        }
    });

    ModelRequestObserver { tx: Some(cmd_tx) }
}
