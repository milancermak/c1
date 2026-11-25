use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Longest single-step sleep slice matching upstream `MAX_TIMER_DELAY` (`2_147_483_647` ms).
pub const MAX_TIMER_DELAY_MS: u64 = 2_147_483_647;

pub type DisarmFn = Box<dyn FnOnce() + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerOptions {
    pub background: bool,
}

pub type SetTimerFn =
    Arc<dyn Fn(Box<dyn FnOnce() + Send + 'static>, u64, TimerOptions) -> Option<DisarmFn> + Send + Sync>;

/// Arms a native Tokio timer in bounded slices and returns an idempotent disarm closure.
pub fn native_timer(
    callback: Box<dyn FnOnce() + Send + 'static>,
    delay_ms: u64,
    _options: TimerOptions,
) -> Option<DisarmFn> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_clone = Arc::clone(&cancelled);
    let handle = tokio::spawn(async move {
        let mut remaining = delay_ms;
        while remaining > 0 {
            let step = remaining.min(MAX_TIMER_DELAY_MS);
            tokio::time::sleep(Duration::from_millis(step)).await;
            if cancelled_clone.load(Ordering::Acquire) {
                return;
            }
            remaining -= step;
        }
        if !cancelled_clone.load(Ordering::Acquire) {
            callback();
        }
    });
    Some(Box::new(move || {
        cancelled.store(true, Ordering::Release);
        handle.abort();
    }))
}

/// Host timer wrapper falling back to `native_timer` on declined foreground timers (`@earendil-works/pi-durable/timers`).
#[derive(Clone)]
pub struct HostTimers {
    arm: Option<SetTimerFn>,
    reported: Arc<AtomicBool>,
    report: Arc<dyn Fn(String) + Send + Sync>,
}

impl HostTimers {
    pub fn new(arm: Option<SetTimerFn>, report: Arc<dyn Fn(String) + Send + Sync>) -> Self {
        Self {
            arm,
            reported: Arc::new(AtomicBool::new(false)),
            report,
        }
    }

    pub fn foreground(
        &self,
        callback: Box<dyn FnOnce() + Send + 'static>,
        delay_ms: u64,
    ) -> DisarmFn {
        if let Some(arm) = &self.arm {
            let cancelled = Arc::new(AtomicBool::new(false));
            let cancelled_cb = Arc::clone(&cancelled);
            // Only invoke callback once if host accepts.
            if let Some(disarm) = arm(
                Box::new(move || {
                    if !cancelled_cb.load(Ordering::Acquire) {
                        callback();
                    }
                }),
                delay_ms,
                TimerOptions { background: false },
            ) {
                return disarm;
            }
            if !self.reported.swap(true, Ordering::AcqRel) {
                (self.report)(
                    "HarnessOptions.setTimer declined a timer that paces work; using native timer"
                        .to_owned(),
                );
            }
            return Box::new(|| {});
        }
        native_timer(callback, delay_ms, TimerOptions { background: false })
            .unwrap_or_else(|| Box::new(|| {}))
    }

    pub fn background(
        &self,
        callback: Box<dyn FnOnce() + Send + 'static>,
        delay_ms: u64,
    ) -> Option<DisarmFn> {
        match &self.arm {
            Some(arm) => arm(callback, delay_ms, TimerOptions { background: true }),
            None => native_timer(callback, delay_ms, TimerOptions { background: true }),
        }
    }
}
