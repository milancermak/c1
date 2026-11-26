use std::collections::VecDeque;
use std::time::Duration;

use futures_util::StreamExt;
use rpi_foundation::Context;

use crate::api::transport::{HttpBodyStream, HttpTransportError};

/// Single decoded Server-Sent Events frame (`text/event-stream`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub retry: Option<u64>,
    pub raw_lines: Vec<String>,
}

impl SseEvent {
    /// Returns true when the frame's `data` payload is the standard `[DONE]` sentinel.
    pub fn is_done(&self) -> bool {
        self.data.trim() == "[DONE]"
    }
}

#[derive(Default)]
struct FrameBuilder {
    event: Option<String>,
    data_lines: Vec<String>,
    last_id: Option<String>,
    retry: Option<u64>,
    raw_lines: Vec<String>,
    dirty: bool,
}

impl FrameBuilder {
    fn feed_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.flush();
        }
        self.raw_lines.push(line.to_owned());
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.event = Some(value.to_owned());
                self.dirty = true;
            }
            "data" => {
                self.data_lines.push(value.to_owned());
                self.dirty = true;
            }
            "id" => {
                if !value.contains('\0') {
                    self.last_id = Some(value.to_owned());
                    self.dirty = true;
                }
            }
            "retry" => {
                if !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = value.parse::<u64>()
                {
                    self.retry = Some(ms);
                    self.dirty = true;
                }
            }
            _ => {}
        }
        None
    }

    fn flush(&mut self) -> Option<SseEvent> {
        if !self.dirty || (self.event.is_none() && self.data_lines.is_empty()) {
            self.event = None;
            self.data_lines.clear();
            self.retry = None;
            self.raw_lines.clear();
            self.dirty = false;
            return None;
        }
        let ev = SseEvent {
            event: self.event.take(),
            data: self.data_lines.join("\n"),
            id: self.last_id.clone(),
            retry: self.retry.take(),
            raw_lines: std::mem::take(&mut self.raw_lines),
        };
        self.data_lines.clear();
        self.dirty = false;
        Some(ev)
    }
}

/// Incremental async Server-Sent Events parser handling arbitrary byte-chunk boundaries,
/// mid-sequence UTF-8 splits, `\r\n` / `\n` / `\r` line breaks, multi-line `data:` concatenation,
/// comment keepalives, and `rpi_foundation::Context` cancellation.
pub struct SseParser {
    body: HttpBodyStream,
    utf8_buf: Vec<u8>,
    text_buf: String,
    skip_next_lf: bool,
    saw_first_text: bool,
    eof: bool,
    frame: FrameBuilder,
    ready: VecDeque<SseEvent>,
    idle_timeout_ms: Option<u64>,
}

impl SseParser {
    pub fn new(body: HttpBodyStream) -> Self {
        Self {
            body,
            utf8_buf: Vec::new(),
            text_buf: String::new(),
            skip_next_lf: false,
            saw_first_text: false,
            eof: false,
            frame: FrameBuilder::default(),
            ready: VecDeque::new(),
            idle_timeout_ms: None,
        }
    }

    pub fn with_idle_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.idle_timeout_ms = timeout_ms.filter(|ms| *ms > 0);
        self
    }

    /// Reads the next decoded `SseEvent`, returning `Ok(None)` at clean stream EOF.
    pub async fn next_event(&mut self, ctx: &Context) -> Result<Option<SseEvent>, HttpTransportError> {
        loop {
            ctx.check_aborted()
                .map_err(|e| HttpTransportError::Aborted(e.reason))?;

            if let Some(ev) = self.ready.pop_front() {
                return Ok(Some(ev));
            }
            if self.eof {
                return Ok(None);
            }

            let next_chunk = self.poll_next_chunk(ctx).await?;
            match next_chunk {
                Some(bytes) => {
                    if !bytes.is_empty() {
                        self.push_bytes(&bytes, false);
                    }
                }
                None => {
                    self.eof = true;
                    self.push_bytes(&[], true);
                }
            }
        }
    }

    async fn poll_next_chunk(
        &mut self,
        ctx: &Context,
    ) -> Result<Option<bytes::Bytes>, HttpTransportError> {
        match (ctx.abort_signal(), self.idle_timeout_ms) {
            (Some(sig), Some(ms)) => {
                let timer = tokio::time::sleep(Duration::from_millis(ms));
                tokio::select! {
                    biased;
                    aborted = sig.cancelled() => Err(HttpTransportError::Aborted(aborted.reason)),
                    () = timer => Err(HttpTransportError::Timeout(ms)),
                    item = self.body.next() => item.transpose(),
                }
            }
            (Some(sig), None) => {
                tokio::select! {
                    biased;
                    aborted = sig.cancelled() => Err(HttpTransportError::Aborted(aborted.reason)),
                    item = self.body.next() => item.transpose(),
                }
            }
            (None, Some(ms)) => {
                let timer = tokio::time::sleep(Duration::from_millis(ms));
                tokio::select! {
                    biased;
                    () = timer => Err(HttpTransportError::Timeout(ms)),
                    item = self.body.next() => item.transpose(),
                }
            }
            (None, None) => self.body.next().await.transpose(),
        }
    }

    fn push_bytes(&mut self, chunk: &[u8], is_eof: bool) {
        self.utf8_buf.extend_from_slice(chunk);
        self.decode_utf8(is_eof);
        self.drain_lines(is_eof);
    }

    fn decode_utf8(&mut self, is_eof: bool) {
        loop {
            match std::str::from_utf8(&self.utf8_buf) {
                Ok(valid) => {
                    if !valid.is_empty() {
                        let owned = valid.to_owned();
                        self.utf8_buf.clear();
                        self.append_decoded_text(&owned);
                    }
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        if let Ok(prefix) = std::str::from_utf8(&self.utf8_buf[..valid_up_to]) {
                            let owned = prefix.to_owned();
                            self.append_decoded_text(&owned);
                        }
                        self.utf8_buf.drain(..valid_up_to);
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            self.append_decoded_text("\u{FFFD}");
                            self.utf8_buf.drain(..invalid_len);
                        }
                        None => {
                            if is_eof && !self.utf8_buf.is_empty() {
                                self.append_decoded_text("\u{FFFD}");
                                self.utf8_buf.clear();
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    fn append_decoded_text(&mut self, mut piece: &str) {
        if piece.is_empty() {
            return;
        }
        if self.skip_next_lf {
            self.skip_next_lf = false;
            if let Some(stripped) = piece.strip_prefix('\n') {
                piece = stripped;
            }
        }
        if !self.saw_first_text && !piece.is_empty() {
            self.saw_first_text = true;
            if let Some(stripped_bom) = piece.strip_prefix('\u{FEFF}') {
                piece = stripped_bom;
            }
        }
        self.text_buf.push_str(piece);
    }

    fn drain_lines(&mut self, is_eof: bool) {
        let mut consumed = 0usize;
        let bytes = self.text_buf.as_bytes();
        let len = bytes.len();
        let mut idx = 0usize;

        while idx < len {
            let b = bytes[idx];
            if b == b'\n' {
                let line = &self.text_buf[consumed..idx];
                if let Some(ev) = self.frame.feed_line(line) {
                    self.ready.push_back(ev);
                }
                idx += 1;
                consumed = idx;
            } else if b == b'\r' {
                let line = &self.text_buf[consumed..idx];
                if let Some(ev) = self.frame.feed_line(line) {
                    self.ready.push_back(ev);
                }
                if idx + 1 < len {
                    if bytes[idx + 1] == b'\n' {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                } else {
                    self.skip_next_lf = true;
                    idx += 1;
                }
                consumed = idx;
            } else {
                idx += 1;
            }
        }

        if consumed > 0 {
            self.text_buf.drain(..consumed);
        }

        if is_eof {
            if !self.text_buf.is_empty() {
                let trailing = std::mem::take(&mut self.text_buf);
                if let Some(ev) = self.frame.feed_line(&trailing) {
                    self.ready.push_back(ev);
                }
            }
            if let Some(ev) = self.frame.flush() {
                self.ready.push_back(ev);
            }
        }
    }
}
