#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainMode {
    Head,
    Tail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputLimits {
    pub retain: RetainMode,
    pub max_bytes: usize,
    pub max_lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedOutput {
    pub text: String,
    pub bytes: usize,
    pub dropped_bytes: usize,
    pub dropped_lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputSnapshot {
    pub text: String,
    pub dropped_bytes: usize,
    pub dropped_lines: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkippedOutput {
    pub bytes: usize,
    pub newlines: usize,
    pub ends_with_newline: bool,
}

/// Removes 7-bit ANSI/OSC/DCS/APC/PM/SOS/CSI escape sequences and display-breaking control chars
/// while keeping `\t` and `\n` (`@earendil-works/chord/output`).
pub fn sanitize_output(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut cleaned = String::with_capacity(text.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == 0x1b
            && let Some(after) = skip_escape_sequence(bytes, idx)
        {
            idx = after;
            continue;
        }
        let rest = &text[idx..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        idx += ch.len_utf8();
        let code = ch as u32;
        let is_invalid = (code <= 0x08)
            || (0x0b..=0x1f).contains(&code)
            || (0xfff9..=0xfffb).contains(&code);
        if !is_invalid {
            cleaned.push(ch);
        }
    }
    cleaned
}

fn skip_escape_sequence(bytes: &[u8], esc_at: usize) -> Option<usize> {
    let next = *bytes.get(esc_at + 1)?;
    // String escapes: OSC (`]`), DCS (`P`), SOS (`X`), PM (`^`), APC (`_`) up to BEL (0x07) or ST (`ESC \`).
    if matches!(next, b']' | b'P' | b'X' | b'^' | b'_') {
        let mut cursor = esc_at + 2;
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if b == 0x07 {
                return Some(cursor + 1);
            }
            if b == 0x1b {
                if bytes.get(cursor + 1) == Some(&b'\\') {
                    return Some(cursor + 2);
                }
                return None;
            }
            cursor += 1;
        }
        return None;
    }
    // CSI: `ESC [` + params (`0x30..=0x3f`)* + intermediates (`0x20..=0x2f`)* + final (`0x40..=0x7e`).
    if next == b'[' {
        let mut cursor = esc_at + 2;
        while cursor < bytes.len() && (0x30..=0x3f).contains(&bytes[cursor]) {
            cursor += 1;
        }
        while cursor < bytes.len() && (0x20..=0x2f).contains(&bytes[cursor]) {
            cursor += 1;
        }
        if let Some(&fin) = bytes.get(cursor)
            && (0x40..=0x7e).contains(&fin)
        {
            return Some(cursor + 1);
        }
        return None;
    }
    // Short escape: `ESC` + intermediates (`0x20..=0x2f`)* + final (`0x30..=0x7e`).
    let mut cursor = esc_at + 1;
    while cursor < bytes.len() && (0x20..=0x2f).contains(&bytes[cursor]) {
        cursor += 1;
    }
    if let Some(&fin) = bytes.get(cursor)
        && (0x30..=0x7e).contains(&fin)
    {
        return Some(cursor + 1);
    }
    None
}

pub fn character_end(bytes: &[u8], index: usize) -> usize {
    let mut end = index.min(bytes.len());
    while end > 0 && end < bytes.len() && (bytes[end] & 0xc0) == 0x80 {
        end -= 1;
    }
    end
}

fn character_start(bytes: &[u8], index: usize) -> usize {
    let mut start = index.min(bytes.len());
    while start < bytes.len() && (bytes[start] & 0xc0) == 0x80 {
        start += 1;
    }
    start
}

fn line_count(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count();
    newlines + usize::from(bytes.last() != Some(&b'\n'))
}

fn head_range(bytes: &[u8], limits: OutputLimits) -> (usize, usize) {
    if limits.max_lines == 0 || limits.max_bytes == 0 {
        return (0, 0);
    }
    let mut end = bytes.len();
    let mut lines = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            lines += 1;
            if lines == limits.max_lines {
                end = idx + 1;
                break;
            }
        }
    }
    if end > limits.max_bytes {
        let prefix = &bytes[..limits.max_bytes];
        end = match prefix.iter().rposition(|&b| b == b'\n') {
            Some(nl) => nl + 1,
            None => character_end(bytes, limits.max_bytes),
        };
    }
    (0, end)
}

fn tail_range(bytes: &[u8], limits: OutputLimits) -> (usize, usize) {
    if limits.max_lines == 0 || limits.max_bytes == 0 || bytes.is_empty() {
        return (bytes.len(), bytes.len());
    }
    let search_end = if bytes.last() == Some(&b'\n') {
        bytes.len().saturating_sub(1)
    } else {
        bytes.len()
    };
    let mut start = 0usize;
    let mut lines = 1usize;
    let mut cursor = search_end;
    while cursor > 0 {
        let Some(nl) = bytes[..cursor].iter().rposition(|&b| b == b'\n') else {
            break;
        };
        if lines == limits.max_lines {
            start = nl + 1;
            break;
        }
        lines += 1;
        cursor = nl;
    }
    if bytes.len() - start > limits.max_bytes {
        let from = bytes.len() - limits.max_bytes;
        let search_from = from.saturating_sub(1);
        let maybe_nl = bytes[search_from..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| search_from + rel);
        start = match maybe_nl {
            Some(nl) if nl + 1 < bytes.len() => nl + 1,
            _ => character_start(bytes, from),
        };
    }
    (start, bytes.len())
}

pub fn bound_output(text: &str, limits: OutputLimits) -> BoundedOutput {
    let bytes = text.as_bytes();
    let (from, to) = match limits.retain {
        RetainMode::Head => head_range(bytes, limits),
        RetainMode::Tail => tail_range(bytes, limits),
    };
    let kept = &text[from..to];
    BoundedOutput {
        text: kept.to_owned(),
        bytes: kept.len(),
        dropped_bytes: bytes.len() - kept.len(),
        dropped_lines: line_count(bytes).saturating_sub(line_count(kept.as_bytes())),
    }
}

pub fn utf8_byte_length(text: &str) -> usize {
    text.len()
}

fn count_newlines(text: &str) -> usize {
    text.bytes().filter(|&b| b == b'\n').count()
}

fn lines_from_newlines(newlines: usize, terminated: bool) -> usize {
    newlines + usize::from(!terminated)
}

fn tail_margin(text: &str, limits: OutputLimits) -> String {
    let bytes = text.as_bytes();
    let byte_start = if bytes.len() > limits.max_bytes {
        character_end(bytes, bytes.len() - limits.max_bytes - 1)
    } else {
        0
    };
    let mut line_start = 0usize;
    let mut newlines = 0usize;
    let mut cursor = bytes.len();
    while cursor > 0 {
        let Some(nl) = bytes[..cursor].iter().rposition(|&b| b == b'\n') else {
            break;
        };
        newlines += 1;
        if newlines > limits.max_lines {
            line_start = nl;
            break;
        }
        cursor = nl;
    }
    let start = byte_start.max(line_start);
    text[start..].to_owned()
}

#[derive(Debug, Clone)]
struct StoredChunk {
    text: String,
    bytes: usize,
    newlines: usize,
}

/// Bounded streaming output accumulator (`@earendil-works/chord/output`).
#[derive(Debug, Clone)]
pub struct OutputBuffer {
    limits: OutputLimits,
    incomplete_utf8: Vec<u8>,
    started: bool,
    chunks: Vec<StoredChunk>,
    stored_bytes: usize,
    stored_newlines: usize,
    full: bool,
    total_bytes: usize,
    total_newlines: usize,
    ends_with_newline: bool,
}

impl OutputBuffer {
    pub fn new(limits: OutputLimits) -> Self {
        Self {
            limits,
            incomplete_utf8: Vec::new(),
            started: false,
            chunks: Vec::new(),
            stored_bytes: 0,
            stored_newlines: 0,
            full: false,
            total_bytes: 0,
            total_newlines: 0,
            ends_with_newline: true,
        }
    }

    pub fn stored_bytes(&self) -> usize {
        self.stored_bytes
    }

    pub fn push_str(&mut self, chunk: &str, skipped: Option<SkippedOutput>) -> Result<bool, &'static str> {
        let pending = self.flush_incomplete_utf8();
        if !pending.is_empty() || !chunk.is_empty() || skipped.is_some() {
            self.started = true;
        }
        let Some(skip) = skipped else {
            let mut combined = pending;
            combined.push_str(chunk);
            return Ok(self.accept(combined));
        };
        if self.limits.retain != RetainMode::Tail {
            return Err("Skipped output requires tail retention");
        }
        self.accept(pending);
        self.apply_skip(skip);
        self.accept(chunk.to_owned());
        Ok(true)
    }

    pub fn push_bytes(&mut self, chunk: &[u8], skipped: Option<SkippedOutput>) -> Result<bool, &'static str> {
        if let Some(skip) = skipped {
            if self.limits.retain != RetainMode::Tail {
                return Err("Skipped output requires tail retention");
            }
            let pending = self.flush_incomplete_utf8();
            self.started = true;
            self.accept(pending);
            self.apply_skip(skip);
            let decoded = self.decode_streaming_bytes(chunk);
            self.accept(decoded);
            return Ok(true);
        }

        let was_first = !self.started && self.incomplete_utf8.is_empty();
        let mut text = self.decode_streaming_bytes(chunk);
        if !text.is_empty() {
            self.started = true;
        }
        if was_first && let Some(stripped) = text.strip_prefix('\u{feff}') {
            text = stripped.to_owned();
        }
        Ok(self.accept(text))
    }

    pub fn end(&mut self) {
        let pending = self.flush_incomplete_utf8();
        self.accept(pending);
    }

    pub fn snapshot(&mut self) -> OutputSnapshot {
        let stored = if self.chunks.len() == 1 {
            self.chunks[0].text.clone()
        } else {
            let mut joined = String::with_capacity(self.stored_bytes);
            for c in &self.chunks {
                joined.push_str(&c.text);
            }
            joined
        };
        let kept = bound_output(&stored, self.limits);
        let stored_lines =
            lines_from_newlines(self.stored_newlines, stored.is_empty() || stored.ends_with('\n'));
        let kept_lines = stored_lines.saturating_sub(kept.dropped_lines);

        if self.limits.retain == RetainMode::Tail || self.chunks.len() > 1 {
            let retained = if self.limits.retain == RetainMode::Tail {
                tail_margin(&stored, self.limits)
            } else {
                stored
            };
            if retained.is_empty() {
                self.chunks.clear();
                self.stored_bytes = 0;
                self.stored_newlines = 0;
            } else {
                let bytes = retained.len();
                let newlines = count_newlines(&retained);
                self.chunks.clear();
                self.chunks.push(StoredChunk {
                    text: retained,
                    bytes,
                    newlines,
                });
                self.stored_bytes = bytes;
                self.stored_newlines = newlines;
            }
        }

        OutputSnapshot {
            text: sanitize_output(&kept.text),
            dropped_bytes: self.total_bytes.saturating_sub(kept.bytes),
            dropped_lines: lines_from_newlines(self.total_newlines, self.ends_with_newline)
                .saturating_sub(kept_lines),
        }
    }

    fn apply_skip(&mut self, skipped: SkippedOutput) {
        if skipped.bytes == 0 {
            return;
        }
        self.total_bytes += skipped.bytes;
        self.total_newlines += skipped.newlines;
        self.ends_with_newline = skipped.ends_with_newline;
        self.chunks.clear();
        self.stored_bytes = 0;
        self.stored_newlines = 0;
    }

    fn flush_incomplete_utf8(&mut self) -> String {
        if self.incomplete_utf8.is_empty() {
            return String::new();
        }
        let raw = std::mem::take(&mut self.incomplete_utf8);
        String::from_utf8_lossy(&raw).into_owned()
    }

    fn decode_streaming_bytes(&mut self, chunk: &[u8]) -> String {
        let mut combined = std::mem::take(&mut self.incomplete_utf8);
        combined.extend_from_slice(chunk);
        let mut out = String::with_capacity(combined.len());
        let mut cursor = 0usize;
        while cursor < combined.len() {
            match std::str::from_utf8(&combined[cursor..]) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0
                        && let Ok(valid_prefix) =
                            std::str::from_utf8(&combined[cursor..cursor + valid_len])
                    {
                        out.push_str(valid_prefix);
                    }
                    cursor += valid_len;
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{fffd}');
                            cursor += invalid_len;
                        }
                        None => {
                            self.incomplete_utf8.extend_from_slice(&combined[cursor..]);
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    fn accept(&mut self, text: String) -> bool {
        if text.is_empty() {
            return false;
        }
        let bytes = text.len();
        let newlines = count_newlines(&text);
        self.total_bytes += bytes;
        self.total_newlines += newlines;
        self.ends_with_newline = text.ends_with('\n');
        if self.full {
            return true;
        }
        self.chunks.push(StoredChunk {
            text,
            bytes,
            newlines,
        });
        self.stored_bytes += bytes;
        self.stored_newlines += newlines;

        if self.limits.retain == RetainMode::Head {
            self.full =
                self.stored_bytes > self.limits.max_bytes || self.stored_newlines >= self.limits.max_lines;
            return true;
        }

        while self.chunks.len() > 1 {
            let first_bytes = self.chunks[0].bytes;
            let first_newlines = self.chunks[0].newlines;
            let bytes_after = self.stored_bytes - first_bytes;
            let newlines_after = self.stored_newlines - first_newlines;
            if bytes_after <= self.limits.max_bytes + 1
                && newlines_after <= self.limits.max_lines + 1
            {
                break;
            }
            self.chunks.remove(0);
            self.stored_bytes = bytes_after;
            self.stored_newlines = newlines_after;
        }
        true
    }
}
