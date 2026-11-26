use rpi_foundation::{JsonObject, JsonValue};

use crate::utils::json_parse::{ParsedToolCallArguments, parse_tool_call_arguments};

const MAX_REPORTED_DEPTH: usize = 32;
const CREDIT_PER_APPEND: usize = 256;
const CREDIT_PER_CHAR: usize = 8;
const MAX_PENDING_SCALAR_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamingPathSegment {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, PartialEq)]
pub enum StreamingJsonChange {
    Set {
        path: Vec<StreamingPathSegment>,
        value: JsonValue,
    },
    Append {
        path: Vec<StreamingPathSegment>,
        text: String,
    },
}

#[derive(Debug, Clone)]
enum ValueSlot {
    Root,
    Element(usize),
    Member(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringTarget {
    Key,
    Value,
}

#[derive(Debug, Clone)]
struct OpenString {
    target: StringTarget,
    slot: Option<ValueSlot>,
    text: String,
    escape: String,
    path: Option<Vec<StreamingPathSegment>>,
    last_change_idx: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramePhase {
    Key,
    Colon,
    Value,
    Comma,
}

#[derive(Debug, Clone)]
enum ContainerWork {
    Array(Vec<JsonValue>),
    Object(JsonObject),
}

impl ContainerWork {
    fn is_array(&self) -> bool {
        matches!(self, Self::Array(_))
    }

    fn to_json_value(&self) -> JsonValue {
        match self {
            Self::Array(items) => JsonValue::Array(items.clone()),
            Self::Object(map) => JsonValue::Object(map.clone()),
        }
    }
}

#[derive(Debug, Clone)]
struct OpenFrame {
    container: ContainerWork,
    slot: Option<ValueSlot>,
    path: Option<Vec<StreamingPathSegment>>,
    reports_inside: bool,
    size: usize,
    key: Option<String>,
    phase: FramePhase,
}

/// Incremental, linear-time tolerant JSON parser (`StreamingJsonParser` in upstream `pi-ai`).
#[derive(Debug, Clone, Default)]
pub struct StreamingJsonParser {
    root: Option<JsonValue>,
    done: bool,
    stack: Vec<OpenFrame>,
    open_string: Option<OpenString>,
    scalar: String,
    scalar_slot: Option<ValueSlot>,
    path_cost: usize,
    credit: usize,
    dirty: bool,
    snapshot: Option<JsonValue>,
    changes: Vec<StreamingJsonChange>,
}

impl StreamingJsonParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, piece: &str) -> Vec<StreamingJsonChange> {
        let chars: Vec<char> = piece.chars().collect();
        self.credit = self
            .credit
            .saturating_add(CREDIT_PER_APPEND)
            .saturating_add(CREDIT_PER_CHAR.saturating_mul(chars.len()));
        self.changes.clear();
        if let Some(open) = &mut self.open_string {
            open.last_change_idx = None;
        }

        let mut idx = 0usize;
        while idx < chars.len() && !self.done {
            if self.open_string.is_some() {
                idx = self.read_string(&chars, idx);
            } else if !self.scalar.is_empty() {
                idx = self.read_scalar(&chars, idx);
            } else {
                let ch = chars[idx];
                idx += 1;
                self.structural(ch);
            }
        }
        self.changes.clone()
    }

    pub fn snapshot(&mut self) -> Option<JsonValue> {
        if !self.dirty {
            return self.snapshot.clone();
        }
        let pending = self.pending_scalar();
        let cost = self.path_cost.saturating_add(usize::from(pending.is_some()));
        if cost > self.credit {
            return self.snapshot.clone();
        }
        self.credit = self.credit.saturating_sub(cost);
        self.dirty = false;
        self.snapshot = self.copy_open_path(pending);
        self.snapshot.clone()
    }

    fn read_string(&mut self, chars: &[char], start: usize) -> usize {
        let mut idx = start;
        while idx < chars.len() {
            let ch = chars[idx];
            let has_escape = self
                .open_string
                .as_ref()
                .is_some_and(|o| !o.escape.is_empty());
            if has_escape && self.continue_escape(ch) {
                idx += 1;
                continue;
            }
            if ch == '"' {
                if let Some(finished) = self.open_string.take() {
                    self.end_string(finished);
                }
                return idx + 1;
            }
            if ch == '\\' {
                if let Some(open) = &mut self.open_string {
                    open.escape.push('\\');
                }
                idx += 1;
                continue;
            }
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            self.append_to_open_string(s);
            idx += 1;
        }
        chars.len()
    }

    fn continue_escape(&mut self, ch: char) -> bool {
        let Some(escape_now) = self.open_string.as_ref().map(|o| o.escape.clone()) else {
            return false;
        };
        if escape_now == "\\" {
            let decoded = match ch {
                '"' => Some("\""),
                '\\' => Some("\\"),
                '/' => Some("/"),
                'b' => Some("\u{0008}"),
                'f' => Some("\u{000C}"),
                'n' => Some("\n"),
                'r' => Some("\r"),
                't' => Some("\t"),
                _ => None,
            };
            if let Some(dec) = decoded {
                if let Some(open) = &mut self.open_string {
                    open.escape.clear();
                }
                self.append_to_open_string(dec);
                return true;
            }
            if ch == 'u' {
                if let Some(open) = &mut self.open_string {
                    open.escape.push('u');
                }
                return true;
            }
            if let Some(open) = &mut self.open_string {
                open.escape.clear();
            }
            self.append_to_open_string("\\");
            return false;
        }

        if ch.is_ascii_hexdigit() {
            let mut next_esc = escape_now;
            next_esc.push(ch);
            if next_esc.len() < 6 {
                if let Some(open) = &mut self.open_string {
                    open.escape = next_esc;
                }
                return true;
            }
            let hex_digits = &next_esc[2..6];
            if let Some(open) = &mut self.open_string {
                open.escape.clear();
            }
            if let Ok(code_unit) = u16::from_str_radix(hex_digits, 16) {
                let decoded_str = char::from_u32(u32::from(code_unit))
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "\u{FFFD}".to_owned());
                self.append_to_open_string(&decoded_str);
            }
            return true;
        }

        if let Some(open) = &mut self.open_string {
            open.escape.clear();
        }
        self.append_to_open_string(&escape_now);
        false
    }

    fn append_to_open_string(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let (target, slot, full_text, path, last_idx) = {
            let Some(open) = &mut self.open_string else {
                return;
            };
            open.text.push_str(text);
            (
                open.target,
                open.slot.clone(),
                open.text.clone(),
                open.path.clone(),
                open.last_change_idx,
            )
        };
        if target != StringTarget::Value {
            return;
        }
        self.place(slot.as_ref(), JsonValue::String(full_text));
        let Some(p) = path else {
            return;
        };
        if let Some(idx) = last_idx
            && idx + 1 == self.changes.len()
            && let Some(last_change) = self.changes.get_mut(idx)
        {
            match last_change {
                StreamingJsonChange::Set {
                    value: JsonValue::String(s),
                    ..
                } => {
                    s.push_str(text);
                    return;
                }
                StreamingJsonChange::Append { text: acc, .. } => {
                    acc.push_str(text);
                    return;
                }
                _ => {}
            }
        }
        let new_idx = self.report(StreamingJsonChange::Append {
            path: p,
            text: text.to_owned(),
        });
        if let Some(open) = &mut self.open_string {
            open.last_change_idx = Some(new_idx);
        }
    }

    fn end_string(&mut self, finished: OpenString) {
        if finished.target == StringTarget::Key {
            if let Some(frame) = self.stack.last_mut() {
                frame.key = Some(finished.text);
                frame.phase = FramePhase::Colon;
            }
            return;
        }
        self.value_ended();
    }

    fn read_scalar(&mut self, chars: &[char], start: usize) -> usize {
        let mut end = start;
        while end < chars.len() && !is_delimiter(chars[end]) {
            self.scalar.push(chars[end]);
            end += 1;
        }
        if end > start && self.scalar_slot.is_some() {
            self.dirty = true;
        }
        if end < chars.len() {
            self.end_scalar();
        }
        end
    }

    fn structural(&mut self, ch: char) {
        match ch {
            ' ' | '\t' | '\n' | '\r' => {}
            '"' => self.start_string(),
            '{' => self.open_container(ContainerWork::Object(JsonObject::new())),
            '[' => self.open_container(ContainerWork::Array(Vec::new())),
            '}' | ']' => self.close_container(),
            ':' => {
                if let Some(frame) = self.stack.last_mut()
                    && !frame.container.is_array()
                    && frame.phase == FramePhase::Colon
                {
                    frame.phase = FramePhase::Value;
                }
            }
            ',' => {
                if let Some(frame) = self.stack.last_mut() {
                    frame.phase = if frame.container.is_array() {
                        FramePhase::Value
                    } else {
                        FramePhase::Key
                    };
                }
            }
            other => {
                self.scalar.clear();
                self.scalar.push(other);
                self.scalar_slot = self.value_slot();
                if self.scalar_slot.is_some() {
                    self.dirty = true;
                }
            }
        }
    }

    fn value_slot(&self) -> Option<ValueSlot> {
        let Some(frame) = self.stack.last() else {
            return self.root.is_none().then_some(ValueSlot::Root);
        };
        match &frame.container {
            ContainerWork::Array(items) => Some(ValueSlot::Element(items.len())),
            ContainerWork::Object(_) => {
                if matches!(frame.phase, FramePhase::Value | FramePhase::Colon)
                    && let Some(ref k) = frame.key
                {
                    Some(ValueSlot::Member(k.clone()))
                } else {
                    None
                }
            }
        }
    }

    fn start_string(&mut self) {
        if let Some(frame) = self.stack.last()
            && !frame.container.is_array()
            && matches!(frame.phase, FramePhase::Key | FramePhase::Comma)
        {
            self.open_string = Some(OpenString {
                target: StringTarget::Key,
                slot: None,
                text: String::new(),
                escape: String::new(),
                path: None,
                last_change_idx: None,
            });
            return;
        }
        let slot = self.value_slot();
        let path = self.reported_path(slot.as_ref());
        self.place(slot.as_ref(), JsonValue::String(String::new()));
        let last_change_idx = path.as_ref().map(|p| {
            self.report(StreamingJsonChange::Set {
                path: p.clone(),
                value: JsonValue::String(String::new()),
            })
        });
        self.open_string = Some(OpenString {
            target: StringTarget::Value,
            slot,
            text: String::new(),
            escape: String::new(),
            path,
            last_change_idx,
        });
    }

    fn reported_path(&self, slot: Option<&ValueSlot>) -> Option<Vec<StreamingPathSegment>> {
        let slot = slot?;
        match slot {
            ValueSlot::Root => Some(Vec::new()),
            ValueSlot::Element(idx) => {
                let frame = self.stack.last()?;
                if !frame.reports_inside {
                    return None;
                }
                let mut p = frame.path.as_ref()?.clone();
                p.push(StreamingPathSegment::Index(*idx));
                Some(p)
            }
            ValueSlot::Member(key) => {
                let frame = self.stack.last()?;
                if !frame.reports_inside {
                    return None;
                }
                let mut p = frame.path.as_ref()?.clone();
                p.push(StreamingPathSegment::Key(key.clone()));
                Some(p)
            }
        }
    }

    fn report(&mut self, change: StreamingJsonChange) -> usize {
        let idx = self.changes.len();
        self.changes.push(change);
        idx
    }

    fn end_scalar(&mut self) {
        let token = std::mem::take(&mut self.scalar);
        let slot = self.scalar_slot.take();
        if let Some(val) = parse_complete_scalar(&token) {
            self.place(slot.as_ref(), val.clone());
            if let Some(path) = self.reported_path(slot.as_ref()) {
                self.report(StreamingJsonChange::Set { path, value: val });
            }
        }
        self.value_ended();
    }

    fn pending_scalar(&self) -> Option<(ValueSlot, JsonValue)> {
        let slot = self.scalar_slot.clone()?;
        if self.scalar.is_empty() || self.scalar.len() > MAX_PENDING_SCALAR_LEN {
            return None;
        }
        let val = parse_pending_scalar(&self.scalar)?;
        Some((slot, val))
    }

    fn open_container(&mut self, container: ContainerWork) {
        let is_arr = container.is_array();
        let empty_json = if is_arr {
            JsonValue::Array(Vec::new())
        } else {
            JsonValue::Object(JsonObject::new())
        };
        let slot = self.value_slot();
        let path = self.reported_path(slot.as_ref());
        self.place(slot.as_ref(), empty_json.clone());
        let reports_inside = path
            .as_ref()
            .is_some_and(|p| p.len() < MAX_REPORTED_DEPTH);
        self.stack.push(OpenFrame {
            container,
            slot,
            path: path.clone(),
            reports_inside,
            size: 0,
            key: None,
            phase: if is_arr {
                FramePhase::Value
            } else {
                FramePhase::Key
            },
        });
        self.path_cost = self.path_cost.saturating_add(1);
        self.dirty = true;
        if let Some(p) = path {
            self.report(StreamingJsonChange::Set {
                path: p,
                value: empty_json,
            });
        }
    }

    fn close_container(&mut self) {
        let Some(frame) = self.stack.pop() else {
            return;
        };
        self.path_cost = self.path_cost.saturating_sub(frame.size.saturating_add(1));
        self.dirty = true;
        let final_val = frame.container.to_json_value();
        self.place(frame.slot.as_ref(), final_val.clone());
        if let Some(path) = frame.path
            && !frame.reports_inside
        {
            self.report(StreamingJsonChange::Set {
                path,
                value: final_val,
            });
        }
        self.value_ended();
    }

    fn value_ended(&mut self) {
        match self.stack.last_mut() {
            None => {
                if self.root.is_some() {
                    self.done = true;
                }
            }
            Some(frame) => {
                frame.phase = FramePhase::Comma;
            }
        }
    }

    fn place(&mut self, slot: Option<&ValueSlot>, value: JsonValue) {
        let Some(slot) = slot else {
            return;
        };
        self.dirty = true;
        match slot {
            ValueSlot::Root => {
                self.root = Some(value);
            }
            ValueSlot::Element(idx) => {
                if let Some(frame) = self.stack.last_mut()
                    && let ContainerWork::Array(ref mut items) = frame.container
                {
                    if *idx == items.len() {
                        items.push(value);
                        frame.size = frame.size.saturating_add(1);
                        self.path_cost = self.path_cost.saturating_add(1);
                    } else if let Some(existing) = items.get_mut(*idx) {
                        *existing = value;
                    }
                }
            }
            ValueSlot::Member(key) => {
                if let Some(frame) = self.stack.last_mut()
                    && let ContainerWork::Object(ref mut map) = frame.container
                {
                    if !map.contains_key(key) {
                        frame.size = frame.size.saturating_add(1);
                        self.path_cost = self.path_cost.saturating_add(1);
                    }
                    map.insert(key.clone(), value);
                }
            }
        }
    }

    fn copy_open_path(&self, pending: Option<(ValueSlot, JsonValue)>) -> Option<JsonValue> {
        if self.stack.is_empty() {
            if let Some((ValueSlot::Root, val)) = pending {
                return Some(val);
            }
            return self.root.clone();
        }
        let mut child: Option<JsonValue> = None;
        let mut child_slot: Option<ValueSlot> = None;

        for (depth, frame) in self.stack.iter().enumerate().rev() {
            let mut copy = frame.container.clone();
            if depth + 1 == self.stack.len()
                && let Some((ref p_slot, ref p_val)) = pending
            {
                set_in_container(&mut copy, p_slot, p_val.clone());
            }
            if let (Some(c_val), Some(c_slot)) = (child.take(), child_slot.take()) {
                set_in_container(&mut copy, &c_slot, c_val);
            }
            child = Some(copy.to_json_value());
            child_slot = frame.slot.clone();
        }

        if matches!(child_slot, Some(ValueSlot::Root)) {
            child
        } else {
            self.root.clone()
        }
    }
}

fn set_in_container(container: &mut ContainerWork, slot: &ValueSlot, value: JsonValue) {
    match (container, slot) {
        (ContainerWork::Array(items), ValueSlot::Element(idx)) => {
            if *idx == items.len() {
                items.push(value);
            } else if let Some(existing) = items.get_mut(*idx) {
                *existing = value;
            }
        }
        (ContainerWork::Object(map), ValueSlot::Member(key)) => {
            map.insert(key.clone(), value);
        }
        _ => {}
    }
}

fn is_delimiter(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\n' | '\r' | ',' | ':' | '{' | '}' | '[' | ']' | '"'
    )
}

fn is_strict_json_number(token: &str) -> bool {
    let bytes = token.as_bytes();
    let mut i = 0usize;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match bytes.get(i) {
        Some(&b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(&b'e' | &b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(&b'+' | &b'-')) {
            i += 1;
        }
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    i == bytes.len()
}

fn parse_number_token(token: &str) -> Option<JsonValue> {
    if !is_strict_json_number(token) {
        return None;
    }
    serde_json::from_str::<JsonValue>(token)
        .ok()
        .filter(JsonValue::is_number)
}

fn parse_complete_scalar(token: &str) -> Option<JsonValue> {
    match token {
        "true" => Some(JsonValue::Bool(true)),
        "false" => Some(JsonValue::Bool(false)),
        "null" => Some(JsonValue::Null),
        _ => parse_number_token(token),
    }
}

fn parse_pending_scalar(token: &str) -> Option<JsonValue> {
    if "true".starts_with(token) {
        return Some(JsonValue::Bool(true));
    }
    if "false".starts_with(token) {
        return Some(JsonValue::Bool(false));
    }
    if "null".starts_with(token) {
        return Some(JsonValue::Null);
    }
    if let Some(num) = parse_number_token(token) {
        return Some(num);
    }
    // Strip trailing incomplete exponent (`1.5e`, `1.5E+`, `1.5e-`).
    let trimmed_exp = token
        .strip_suffix(['+', '-'])
        .unwrap_or(token)
        .strip_suffix(['e', 'E']);
    if let Some(mantissa) = trimmed_exp {
        return parse_number_token(mantissa);
    }
    None
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplacedToolArguments {
    pub delta: Option<String>,
    pub arguments: JsonObject,
}

/// Streaming tool-call arguments accumulator (`ToolCallArgumentsStream` in upstream `pi-ai`).
#[derive(Debug, Clone, Default)]
pub struct ToolCallArgumentsStream {
    text: String,
    parser: StreamingJsonParser,
    arguments: JsonObject,
}

impl ToolCallArgumentsStream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn append(&mut self, delta: &str) -> JsonObject {
        self.text.push_str(delta);
        self.parser.append(delta);
        self.refresh_partial()
    }

    pub fn replace(&mut self, full_text: &str) -> ReplacedToolArguments {
        if let Some(delta) = full_text.strip_prefix(&self.text) {
            let delta_owned = delta.to_owned();
            let args = if delta_owned.is_empty() {
                self.refresh_partial()
            } else {
                self.append(&delta_owned)
            };
            return ReplacedToolArguments {
                delta: Some(delta_owned),
                arguments: args,
            };
        }
        self.text.clear();
        self.parser = StreamingJsonParser::new();
        let args = self.append(full_text);
        ReplacedToolArguments {
            delta: None,
            arguments: args,
        }
    }

    pub fn finish(&self) -> ParsedToolCallArguments {
        parse_tool_call_arguments(&self.text)
    }

    fn refresh_partial(&mut self) -> JsonObject {
        if let Some(JsonValue::Object(obj)) = self.parser.snapshot() {
            self.arguments = obj;
        } else if self.parser.snapshot().is_some() {
            self.arguments = JsonObject::new();
        }
        self.arguments.clone()
    }
}
