use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rpi_telemetry::{SpanFailure, SpanOptions, TelemetryHandle, TelemetrySpan, noop_telemetry};
use tokio::sync::watch;

static NEXT_CONTEXT_KEY_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextAborted {
    pub reason: String,
}

impl fmt::Display for ContextAborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)
    }
}

impl std::error::Error for ContextAborted {}

impl SpanFailure for ContextAborted {
    fn span_error_detail(&self) -> Option<rpi_telemetry::SpanErrorDetail> {
        Some(rpi_telemetry::SpanErrorDetail {
            name: "AbortError".to_owned(),
            message: self.reason.clone(),
        })
    }
}

#[derive(Clone)]
pub struct AbortController {
    tx: Arc<watch::Sender<Option<String>>>,
    signal: AbortSignal,
}

impl Default for AbortController {
    fn default() -> Self {
        Self::new()
    }
}

impl AbortController {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(None);
        let tx = Arc::new(tx);
        Self {
            tx,
            signal: AbortSignal {
                rx,
                parent: None,
            },
        }
    }

    pub fn signal(&self) -> AbortSignal {
        self.signal.clone()
    }

    pub fn abort(&self, reason: impl Into<String>) {
        let reason_str = reason.into();
        if self.tx.borrow().is_none() {
            let _ = self.tx.send(Some(reason_str));
        }
    }

    pub fn abort_default(&self) {
        self.abort("The operation was aborted");
    }
}

#[derive(Clone)]
pub struct AbortSignal {
    rx: watch::Receiver<Option<String>>,
    parent: Option<Arc<AbortSignal>>,
}

impl fmt::Debug for AbortSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AbortSignal")
            .field("aborted", &self.is_aborted())
            .field("reason", &self.reason())
            .finish()
    }
}

impl AbortSignal {
    pub fn combine(parent: Option<&Self>, child: Self) -> Self {
        match parent {
            None => child,
            Some(p) => Self {
                rx: child.rx,
                parent: Some(Arc::new(p.clone())),
            },
        }
    }

    pub fn is_aborted(&self) -> bool {
        self.rx.borrow().is_some()
            || self
                .parent
                .as_deref()
                .is_some_and(AbortSignal::is_aborted)
    }

    pub fn reason(&self) -> Option<String> {
        if let Some(reason) = self.rx.borrow().clone() {
            return Some(reason);
        }
        self.parent.as_deref().and_then(AbortSignal::reason)
    }

    pub fn check(&self) -> Result<(), ContextAborted> {
        if let Some(reason) = self.reason() {
            Err(ContextAborted { reason })
        } else {
            Ok(())
        }
    }

    pub async fn cancelled(&self) -> ContextAborted {
        if let Some(reason) = self.reason() {
            return ContextAborted { reason };
        }
        let mut leaves: Vec<watch::Receiver<Option<String>>> = Vec::new();
        let mut cursor = Some(self);
        while let Some(node) = cursor {
            leaves.push(node.rx.clone());
            cursor = node.parent.as_deref();
        }
        loop {
            for rx in &mut leaves {
                if let Some(reason) = rx.borrow_and_update().clone() {
                    return ContextAborted { reason };
                }
            }
            if leaves.len() == 1 {
                if let Some(rx) = leaves.first_mut()
                    && rx.changed().await.is_err()
                {
                    std::future::pending::<()>().await;
                }
            } else {
                // Wait on the child or poll across combined signals cleanly.
                let mut futs = Vec::with_capacity(leaves.len());
                for rx in &mut leaves {
                    futs.push(Box::pin(rx.changed()));
                }
                let (res, _, _) = futures_select_any(futs).await;
                if res.is_err() {
                    // Sender dropped without aborting; check remaining active signals or park.
                    if leaves.iter().all(|r| r.has_changed().is_err()) {
                        std::future::pending::<()>().await;
                    }
                }
            }
        }
    }
}

async fn futures_select_any<F, T>(mut futures: Vec<std::pin::Pin<Box<F>>>) -> (T, usize, ())
where
    F: Future<Output = T>,
{
    std::future::poll_fn(|cx| {
        for (idx, fut) in futures.iter_mut().enumerate() {
            if let std::task::Poll::Ready(val) = fut.as_mut().poll(cx) {
                return std::task::Poll::Ready((val, idx, ()));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

pub struct ContextKey<T> {
    id: u64,
    description: &'static str,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for ContextKey<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for ContextKey<T> {}

impl<T> fmt::Debug for ContextKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextKey")
            .field("id", &self.id)
            .field("description", &self.description)
            .finish()
    }
}

impl<T> ContextKey<T> {
    pub fn new(description: &'static str) -> Self {
        Self {
            id: NEXT_CONTEXT_KEY_ID.fetch_add(1, Ordering::Relaxed),
            description,
            _marker: PhantomData,
        }
    }

    pub fn description(&self) -> &'static str {
        self.description
    }
}

#[derive(Clone)]
pub struct Context {
    name: &'static str,
    abort_signal: Option<AbortSignal>,
    telemetry: TelemetryHandle,
    values: Arc<BTreeMap<u64, Arc<dyn Any + Send + Sync>>>,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("name", &self.name)
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

impl Default for Context {
    fn default() -> Self {
        background_context()
    }
}

pub fn background_context() -> Context {
    Context {
        name: "[Context BACKGROUND_CONTEXT]",
        abort_signal: None,
        telemetry: noop_telemetry(),
        values: Arc::new(BTreeMap::new()),
    }
}

pub fn todo_context() -> Context {
    Context {
        name: "[Context TODO_CONTEXT]",
        abort_signal: None,
        telemetry: noop_telemetry(),
        values: Arc::new(BTreeMap::new()),
    }
}

impl Context {
    pub fn abort_signal(&self) -> Option<&AbortSignal> {
        self.abort_signal.as_ref()
    }

    pub fn is_aborted(&self) -> bool {
        self.abort_signal
            .as_ref()
            .is_some_and(AbortSignal::is_aborted)
    }

    pub fn check_aborted(&self) -> Result<(), ContextAborted> {
        match &self.abort_signal {
            Some(sig) => sig.check(),
            None => Ok(()),
        }
    }

    pub fn telemetry(&self) -> &TelemetryHandle {
        &self.telemetry
    }

    pub fn with_value<T: Clone + Send + Sync + 'static>(
        &self,
        key: &ContextKey<T>,
        value: T,
    ) -> Self {
        let mut next_map = (*self.values).clone();
        next_map.insert(key.id, Arc::new(value));
        Self {
            name: self.name,
            abort_signal: self.abort_signal.clone(),
            telemetry: self.telemetry.clone(),
            values: Arc::new(next_map),
        }
    }

    pub fn value<T: Clone + Send + Sync + 'static>(&self, key: &ContextKey<T>) -> Option<T> {
        self.values
            .get(&key.id)
            .and_then(|any| any.downcast_ref::<T>())
            .cloned()
    }

    pub fn with_telemetry(&self, telemetry: TelemetryHandle) -> Self {
        Self {
            name: self.name,
            abort_signal: self.abort_signal.clone(),
            telemetry,
            values: Arc::clone(&self.values),
        }
    }

    pub fn with_abort_signal(&self, signal: AbortSignal) -> Self {
        let combined = AbortSignal::combine(self.abort_signal.as_ref(), signal);
        Self {
            name: self.name,
            abort_signal: Some(combined),
            telemetry: self.telemetry.clone(),
            values: Arc::clone(&self.values),
        }
    }

    /// Retains all values and telemetry while stripping caller cancellation (for mandatory cleanup).
    pub fn without_abort_signal(&self) -> Self {
        Self {
            name: self.name,
            abort_signal: None,
            telemetry: self.telemetry.clone(),
            values: Arc::clone(&self.values),
        }
    }

    pub fn with_cancel(&self) -> (Self, AbortController) {
        let controller = AbortController::new();
        let derived = self.with_abort_signal(controller.signal());
        (derived, controller)
    }

    pub fn trace_in<'a, T, E, F, Fut>(
        &self,
        options: SpanOptions,
        callback: F,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>
    where
        T: 'a,
        E: SpanFailure + 'a,
        F: FnOnce(Context, TelemetrySpan) -> Fut,
        Fut: Future<Output = Result<T, E>> + Send + 'a,
    {
        let base = self.clone();
        self.telemetry.start_span(options, move |span| {
            let child_ctx = base.with_telemetry(span.as_context());
            callback(child_ctx, span)
        })
    }
}

/// Observes `future` until it settles or `context` is cancelled.
pub async fn await_with_context<T, F>(future: F, context: &Context) -> Result<T, ContextAborted>
where
    F: Future<Output = T>,
{
    let Some(signal) = context.abort_signal() else {
        return Ok(future.await);
    };
    signal.check()?;
    tokio::select! {
        biased;
        aborted = signal.cancelled() => Err(aborted),
        output = future => Ok(output),
    }
}
