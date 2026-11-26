use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use futures_util::Stream;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use crate::types::{AssistantMessage, StopReason, ToolCall, Usage};

/// Streaming event protocol for an assistant turn (`AssistantMessageEvent` in upstream `pi-ai`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AssistantMessageEvent {
    #[serde(rename = "start")]
    Start { partial: AssistantMessage },
    #[serde(rename = "text_start")]
    TextStart {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        partial: AssistantMessage,
    },
    #[serde(rename = "text_delta")]
    TextDelta {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        delta: String,
        partial: AssistantMessage,
    },
    #[serde(rename = "text_end")]
    TextEnd {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        content: String,
        partial: AssistantMessage,
    },
    #[serde(rename = "thinking_start")]
    ThinkingStart {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        partial: AssistantMessage,
    },
    #[serde(rename = "thinking_delta")]
    ThinkingDelta {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        delta: String,
        partial: AssistantMessage,
    },
    #[serde(rename = "thinking_end")]
    ThinkingEnd {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        content: String,
        partial: AssistantMessage,
    },
    #[serde(rename = "toolcall_start")]
    ToolCallStart {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        partial: AssistantMessage,
    },
    #[serde(rename = "toolcall_delta")]
    ToolCallDelta {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        delta: String,
        partial: AssistantMessage,
    },
    #[serde(rename = "toolcall_end")]
    ToolCallEnd {
        #[serde(rename = "contentIndex")]
        content_index: usize,
        #[serde(rename = "toolCall")]
        tool_call: ToolCall,
        partial: AssistantMessage,
    },
    #[serde(rename = "done")]
    Done {
        reason: StopReason,
        message: AssistantMessage,
    },
    #[serde(rename = "error")]
    Error {
        reason: StopReason,
        error: AssistantMessage,
    },
}

enum StreamItem {
    Event(Box<AssistantMessageEvent>),
    End,
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn apply_monotonic_duration(
    message: &mut AssistantMessage,
    started_at_ms: i64,
    started_instant: Instant,
) {
    if message.duration_ms.is_some() || message.timestamp < started_at_ms {
        return;
    }
    let elapsed_ms = u64::try_from(started_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
    message.duration_ms = Some(elapsed_ms);
}

/// Producer handle for `AssistantMessageEventStream` (lock-free over `mpsc` + `watch`).
#[derive(Clone)]
pub struct AssistantMessageEventStreamWriter {
    event_tx: mpsc::UnboundedSender<StreamItem>,
    result_tx: Arc<watch::Sender<Option<AssistantMessage>>>,
    done: Arc<AtomicBool>,
    started_at_ms: i64,
    started_instant: Instant,
}

impl AssistantMessageEventStreamWriter {
    pub fn push(&self, mut event: AssistantMessageEvent) {
        if self.done.load(Ordering::Acquire) {
            return;
        }
        match &mut event {
            AssistantMessageEvent::Done { message, .. } => {
                apply_monotonic_duration(message, self.started_at_ms, self.started_instant);
                if !self.done.swap(true, Ordering::AcqRel) {
                    let final_msg = message.clone();
                    let _ = self.event_tx.send(StreamItem::Event(Box::new(event)));
                    let _ = self.event_tx.send(StreamItem::End);
                    let _ = self.result_tx.send(Some(final_msg));
                }
            }
            AssistantMessageEvent::Error { error, .. } => {
                apply_monotonic_duration(error, self.started_at_ms, self.started_instant);
                if !self.done.swap(true, Ordering::AcqRel) {
                    let final_msg = error.clone();
                    let _ = self.event_tx.send(StreamItem::Event(Box::new(event)));
                    let _ = self.event_tx.send(StreamItem::End);
                    let _ = self.result_tx.send(Some(final_msg));
                }
            }
            _ => {
                let _ = self.event_tx.send(StreamItem::Event(Box::new(event)));
            }
        }
    }

    pub fn end(&self, result: Option<AssistantMessage>) {
        let already_done = self.done.swap(true, Ordering::AcqRel);
        if !already_done {
            if let Some(mut msg) = result {
                apply_monotonic_duration(&mut msg, self.started_at_ms, self.started_instant);
                let _ = self.result_tx.send(Some(msg));
            } else if self.result_tx.borrow().is_none() {
                let fallback = AssistantMessage {
                    content: Vec::new(),
                    api: "unknown".into(),
                    provider: "unknown".to_owned(),
                    model: "unknown".to_owned(),
                    response_model: None,
                    response_id: None,
                    provider_thinking_level: None,
                    thinking_level: None,
                    diagnostics: None,
                    usage: Usage::default(),
                    stop_reason: StopReason::Error,
                    deferred: None,
                    error_message: Some("Stream ended without a final assistant message".to_owned()),
                    raw_stop_reason: None,
                    end_turn: None,
                    timestamp: current_unix_ms(),
                    duration_ms: Some(
                        u64::try_from(self.started_instant.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                    ),
                };
                let _ = self.result_tx.send(Some(fallback));
            }
            let _ = self.event_tx.send(StreamItem::End);
        }
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }
}

/// Async channel-backed stream of `AssistantMessageEvent`s with `.next().await` and `.result().await`.
pub struct AssistantMessageEventStream {
    inline_writer: Option<AssistantMessageEventStreamWriter>,
    event_rx: mpsc::UnboundedReceiver<StreamItem>,
    result_rx: watch::Receiver<Option<AssistantMessage>>,
    ended: bool,
}

impl Default for AssistantMessageEventStream {
    fn default() -> Self {
        Self::new()
    }
}

impl AssistantMessageEventStream {
    /// Creates a self-contained stream supporting inline `.push(...)` / `.end(...)` as well as `.writer()`.
    pub fn new() -> Self {
        let (writer, mut stream) = Self::channel();
        stream.inline_writer = Some(writer);
        stream
    }

    /// Creates a split `(writer, stream)` pair for background async producers.
    pub fn channel() -> (AssistantMessageEventStreamWriter, Self) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (result_tx, result_rx) = watch::channel(None);
        let writer = AssistantMessageEventStreamWriter {
            event_tx,
            result_tx: Arc::new(result_tx),
            done: Arc::new(AtomicBool::new(false)),
            started_at_ms: current_unix_ms(),
            started_instant: Instant::now(),
        };
        let stream = Self {
            inline_writer: None,
            event_rx,
            result_rx,
            ended: false,
        };
        (writer, stream)
    }

    /// Detaches and returns a writer handle if this stream was constructed with `Self::new()`.
    pub fn take_writer(&mut self) -> Option<AssistantMessageEventStreamWriter> {
        self.inline_writer.take()
    }

    pub fn push(&self, event: AssistantMessageEvent) {
        if let Some(writer) = &self.inline_writer {
            writer.push(event);
        }
    }

    pub fn end(&self, result: Option<AssistantMessage>) {
        if let Some(writer) = &self.inline_writer {
            writer.end(result);
        }
    }

    pub async fn next(&mut self) -> Option<AssistantMessageEvent> {
        if self.ended {
            return None;
        }
        match self.event_rx.recv().await {
            Some(StreamItem::Event(event)) => {
                let event = *event;
                if matches!(
                    event,
                    AssistantMessageEvent::Done { .. } | AssistantMessageEvent::Error { .. }
                ) {
                    self.ended = true;
                }
                Some(event)
            }
            Some(StreamItem::End) | None => {
                self.ended = true;
                None
            }
        }
    }

    pub async fn result(&self) -> AssistantMessage {
        let mut rx = self.result_rx.clone();
        loop {
            if let Some(msg) = rx.borrow_and_update().clone() {
                return msg;
            }
            if rx.changed().await.is_err() {
                if let Some(msg) = rx.borrow().clone() {
                    return msg;
                }
                return AssistantMessage {
                    content: Vec::new(),
                    api: "unknown".into(),
                    provider: "unknown".to_owned(),
                    model: "unknown".to_owned(),
                    response_model: None,
                    response_id: None,
                    provider_thinking_level: None,
                    thinking_level: None,
                    diagnostics: None,
                    usage: Usage::default(),
                    stop_reason: StopReason::Error,
                    deferred: None,
                    error_message: Some("Stream producer dropped before settling".to_owned()),
                    raw_stop_reason: None,
                    end_turn: None,
                    timestamp: current_unix_ms(),
                    duration_ms: None,
                };
            }
        }
    }
}

impl Stream for AssistantMessageEventStream {
    type Item = AssistantMessageEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        if self.ended {
            return Poll::Ready(None);
        }
        match self.event_rx.poll_recv(cx) {
            Poll::Ready(Some(StreamItem::Event(event))) => {
                let event = *event;
                if matches!(
                    event,
                    AssistantMessageEvent::Done { .. } | AssistantMessageEvent::Error { .. }
                ) {
                    self.ended = true;
                }
                Poll::Ready(Some(event))
            }
            Poll::Ready(Some(StreamItem::End) | None) => {
                self.ended = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

pub fn create_assistant_message_event_stream() -> AssistantMessageEventStream {
    AssistantMessageEventStream::new()
}
