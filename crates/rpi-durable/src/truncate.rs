pub use rpi_foundation::utf8_byte_length;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_LINES: usize = 2000;
pub const DEFAULT_MAX_BYTES: usize = 50 * 1024; // 50 KiB

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TruncatedBy {
    Lines,
    Bytes,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TruncateOptions {
    pub max_lines: Option<usize>,
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentTotals {
    pub lines: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TruncationResult {
    pub content: String,
    pub truncated: bool,
    pub truncated_by: Option<TruncatedBy>,
    pub total_lines: usize,
    pub total_bytes: usize,
    pub output_lines: usize,
    pub output_bytes: usize,
    pub last_line_partial: bool,
    pub first_line_exceeds_limit: bool,
    pub max_lines: usize,
    pub max_bytes: usize,
}

fn split_lines_for_counting(content: &str) -> Vec<&str> {
    if content.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = content.split('\n').collect();
    if content.ends_with('\n') {
        lines.pop();
    }
    lines
}

/// Formats bytes as a human-readable size (`B`, `KB`, `MB`), matching `@earendil-works/pi-durable/truncate`.
pub fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", (bytes as f64) / 1024.0)
    } else {
        format!("{:.1}MB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

/// Truncate content from the head (keeping complete lines within `max_lines` and `max_bytes`).
pub fn truncate_head(content: &str, options: TruncateOptions) -> TruncationResult {
    let lines = split_lines_for_counting(content);
    truncate_head_of(
        content,
        ContentTotals {
            lines: lines.len(),
            bytes: utf8_byte_length(content),
        },
        options,
    )
}

/// `truncate_head` of a text known by a prefix and its totals (`@earendil-works/pi-durable/truncate`).
pub fn truncate_head_of(
    prefix: &str,
    totals: ContentTotals,
    options: TruncateOptions,
) -> TruncationResult {
    let max_lines = options.max_lines.unwrap_or(DEFAULT_MAX_LINES);
    let max_bytes = options.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);
    let total_bytes = totals.bytes;
    let total_lines = totals.lines;
    let lines = split_lines_for_counting(prefix);

    if total_lines <= max_lines && total_bytes <= max_bytes {
        return TruncationResult {
            content: prefix.to_owned(),
            truncated: false,
            truncated_by: None,
            total_lines,
            total_bytes,
            output_lines: total_lines,
            output_bytes: total_bytes,
            last_line_partial: false,
            first_line_exceeds_limit: false,
            max_lines,
            max_bytes,
        };
    }

    let first_line_bytes = lines.first().map_or(0, |l| utf8_byte_length(l));
    if first_line_bytes > max_bytes || max_lines == 0 {
        return TruncationResult {
            content: String::new(),
            truncated: true,
            truncated_by: Some(if first_line_bytes > max_bytes {
                TruncatedBy::Bytes
            } else {
                TruncatedBy::Lines
            }),
            total_lines,
            total_bytes,
            output_lines: 0,
            output_bytes: 0,
            last_line_partial: false,
            first_line_exceeds_limit: first_line_bytes > max_bytes,
            max_lines,
            max_bytes,
        };
    }

    let mut output_lines_arr = Vec::new();
    let mut output_bytes_count = 0usize;
    let mut hit_bytes = false;

    for (idx, &line) in lines.iter().take(max_lines).enumerate() {
        let line_bytes = utf8_byte_length(line) + usize::from(idx > 0);
        if output_bytes_count + line_bytes > max_bytes {
            hit_bytes = true;
            break;
        }
        output_lines_arr.push(line);
        output_bytes_count += line_bytes;
    }

    let truncated_by = if hit_bytes {
        TruncatedBy::Bytes
    } else if output_lines_arr.len() < total_lines {
        TruncatedBy::Lines
    } else {
        TruncatedBy::Bytes
    };

    let output_content = output_lines_arr.join("\n");
    let final_output_bytes = utf8_byte_length(&output_content);

    TruncationResult {
        content: output_content,
        truncated: true,
        truncated_by: Some(truncated_by),
        total_lines,
        total_bytes,
        output_lines: output_lines_arr.len(),
        output_bytes: final_output_bytes,
        last_line_partial: false,
        first_line_exceeds_limit: false,
        max_lines,
        max_bytes,
    }
}
