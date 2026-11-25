use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};

use tokio::sync::watch;

const STRICT_TOOL_LIMIT_ERROR_MESSAGES: &[&str] = &[
    "The compiled grammar is too large",
    "Too many strict tools (",
    "Schemas contains too many parameters with union types (",
];

const MAX_SESSIONS_OVER_STRICT_TOOL_LIMITS: usize = 10_000;

/// Returns true when a provider error message indicates Claude's strict-tool grammar limits were exceeded.
pub fn is_strict_tool_limit_error_message(message: &str) -> bool {
    STRICT_TOOL_LIMIT_ERROR_MESSAGES
        .iter()
        .any(|pat| message.contains(pat))
}

struct StrictLimitsTracker {
    tx: watch::Sender<Arc<VecDeque<String>>>,
    rx: watch::Receiver<Arc<VecDeque<String>>>,
}

fn tracker() -> &'static StrictLimitsTracker {
    static TRACKER: OnceLock<StrictLimitsTracker> = OnceLock::new();
    TRACKER.get_or_init(|| {
        let (tx, rx) = watch::channel(Arc::new(VecDeque::new()));
        StrictLimitsTracker { tx, rx }
    })
}

/// Records that `session_id`'s strict tools exceeded Claude's limits (lock-free over `watch`).
pub fn mark_strict_tool_limits_exceeded(session_id: Option<&str>) {
    let Some(sid) = session_id.filter(|s| !s.is_empty()) else {
        return;
    };
    tracker().tx.send_modify(|arc_queue| {
        if arc_queue.iter().any(|s| s == sid) {
            return;
        }
        let queue = Arc::make_mut(arc_queue);
        queue.push_back(sid.to_owned());
        while queue.len() > MAX_SESSIONS_OVER_STRICT_TOOL_LIMITS {
            queue.pop_front();
        }
    });
}

/// Returns true when `session_id` previously hit Claude's strict-tool limits.
pub fn has_exceeded_strict_tool_limits(session_id: Option<&str>) -> bool {
    let Some(sid) = session_id.filter(|s| !s.is_empty()) else {
        return false;
    };
    tracker().rx.borrow().iter().any(|s| s == sid)
}

pub fn clear_strict_tool_limits(session_id: Option<&str>) {
    tracker().tx.send_modify(|arc_queue| {
        let queue = Arc::make_mut(arc_queue);
        match session_id {
            Some(sid) => queue.retain(|s| s != sid),
            None => queue.clear(),
        }
    });
}
