use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use crate::{SpanAttributes, SpanStatus, StoredSpan};

fn escape_control(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if code <= 0x1f || (0x7f..=0x9f).contains(&code) {
            let _ = write!(out, "\\u{code:04x}");
        } else {
            out.push(ch);
        }
    }
    out
}

fn round_microseconds(ms: f64) -> f64 {
    (ms * 1000.0).round() / 1000.0
}

fn format_number(ms: f64) -> String {
    let rounded = round_microseconds(ms);
    if rounded.fract() == 0.0 {
        format!("{}", rounded as i64)
    } else {
        format!("{rounded}")
    }
}

fn format_attributes(attributes: &SpanAttributes) -> String {
    let mut out = String::new();
    for (key, value) in attributes {
        let json = serde_json::to_string(value).unwrap_or_else(|_| "null".to_owned());
        let _ = write!(out, " {}={json}", escape_control(key));
    }
    out
}

/// Renders settled spans as an indented chronological forest (matching `@earendil-works/pi-telemetry/render`).
pub fn render_trace(spans: &[StoredSpan]) -> String {
    let mut by_id: BTreeMap<&str, &StoredSpan> = BTreeMap::new();
    for span in spans {
        by_id.insert(span.id.as_str(), span);
    }

    let known_ids: HashSet<&str> = by_id.keys().copied().collect();
    let mut ordered: Vec<&StoredSpan> = by_id.into_values().collect();
    ordered.sort_by(|a, b| a.started_ms.total_cmp(&b.started_ms));

    let mut roots: Vec<&StoredSpan> = Vec::new();
    let mut children: BTreeMap<&str, Vec<&StoredSpan>> = BTreeMap::new();
    for span in ordered {
        match span.parent_id.as_deref() {
            Some(pid) if known_ids.contains(pid) => {
                children.entry(pid).or_default().push(span);
            }
            _ => roots.push(span),
        }
    }

    let mut lines: Vec<String> = Vec::new();
    let mut stack: Vec<(&StoredSpan, usize)> =
        roots.into_iter().rev().map(|s| (s, 0usize)).collect();

    while let Some((span, depth)) = stack.pop() {
        let indent = "  ".repeat(depth);
        let mut error_suffix = String::new();
        if let SpanStatus::Error { error } = &span.status {
            error_suffix.push_str(" error");
            if let Some(detail) = error {
                let _ = write!(
                    error_suffix,
                    " {}: {}",
                    escape_control(&detail.name),
                    escape_control(&detail.message)
                );
            }
        }
        lines.push(format!(
            "{indent}{}{} ({}ms){error_suffix}",
            escape_control(&span.name),
            format_attributes(&span.attributes),
            format_number(span.ended_ms - span.started_ms)
        ));
        for event in &span.events {
            lines.push(format!(
                "{indent}  · {}{} (+{}ms)",
                escape_control(&event.name),
                format_attributes(&event.attributes),
                format_number(event.time_ms)
            ));
        }
        for link in &span.links {
            lines.push(format!(
                "{indent}  → link trace {} span {}{}",
                escape_control(&link.trace_id),
                escape_control(&link.span_id),
                format_attributes(&link.attributes)
            ));
        }
        if let Some(descendants) = children.get(span.id.as_str()) {
            for child in descendants.iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }

    lines.join("\n")
}
