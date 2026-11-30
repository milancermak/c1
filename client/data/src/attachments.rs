use std::collections::VecDeque;

use c1_proto::core::WorkAttachment;
use exact_runner::{Answer, Outcome, Request, Value};
use serde::Deserialize;

use crate::shapes::{AttachmentKind, ContractValue, StagedAttachmentRow};
use crate::{err_ack, format_bytes, ok_ack};

pub(crate) const MAX_STAGED_ATTACHMENTS: usize = 5;
pub(crate) const MAX_TEXT_ATTACHMENT_BYTES: usize = 256 * 1024;
pub(crate) const MAX_IMAGE_ATTACHMENT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct StagedAttachment {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) kind: AttachmentKind,
    pub(crate) mime_type: String,
    pub(crate) size_bytes: u64,
    pub(crate) text: Option<String>,
    pub(crate) data_base64: Option<String>,
}

impl StagedAttachment {
    pub(crate) fn to_row(&self) -> StagedAttachmentRow {
        StagedAttachmentRow {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            mime_type: self.mime_type.clone(),
            size_label: format_bytes(self.size_bytes),
        }
    }

    pub(crate) fn to_work_attachment(&self) -> WorkAttachment {
        WorkAttachment {
            name: self.name.clone(),
            mime_type: self.mime_type.clone(),
            size_bytes: self.size_bytes,
            text: self.text.clone(),
            data_base64: self.data_base64.clone(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum DropStep {
    #[default]
    Idle,
    Stat,
    Read,
}

#[derive(Debug, Default)]
pub(crate) struct DropStageState {
    queue: VecDeque<String>,
    current_doc: Option<String>,
    current_name: String,
    step: DropStep,
    errors: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageStatPayload {
    #[serde(default)]
    size: u64,
    #[serde(default)]
    is_directory: bool,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageReadPayload {
    #[serde(default)]
    base64: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn storage_request(op: &str, path: &str) -> Request {
    let payload = serde_json::json!({
        "version": 1,
        "op": op,
        "args": { "path": path }
    });
    Request::storage(serde_json::to_vec(&payload).unwrap_or_default())
}

fn extract_doc_name(doc_path: &str) -> String {
    let raw = doc_path
        .rsplit('/')
        .next()
        .unwrap_or("attachment")
        .trim();
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '<' && *c != '>' && *c != '"')
        .take(120)
        .collect();
    if cleaned.is_empty() {
        "attachment".to_owned()
    } else {
        cleaned
    }
}

fn is_valid_doc_handle(path: &str) -> bool {
    if !path.starts_with("doc:/") {
        return false;
    }
    let rest = &path["doc:/".len()..];
    if rest.is_empty() {
        return false;
    }
    !rest.split('/').any(|seg| seg == "..")
}

fn image_mime_for_name(name: &str) -> Option<&'static str> {
    let ext = name.rsplit('.').next()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}

fn text_mime_for_name(name: &str) -> &'static str {
    let ext = match name.rsplit('.').next() {
        Some(e) => e.to_ascii_lowercase(),
        None => return "text/plain",
    };
    match ext.as_str() {
        "md" | "markdown" => "text/markdown",
        "json" => "application/json",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "xml" | "svg" => "application/xml",
        "yaml" | "yml" => "application/yaml",
        "toml" => "application/toml",
        _ => "text/plain",
    }
}

pub(crate) fn decode_base64_standard(input: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut buf = [0u8; 4];
    let mut buf_len = 0usize;
    let mut seen_pad = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if seen_pad {
            return Err("invalid base64 padding");
        }
        buf[buf_len] = b;
        buf_len += 1;
        if buf_len == 4 {
            let v0 = decode_b64_char(buf[0])?;
            let v1 = decode_b64_char(buf[1])?;
            out.push((v0 << 2) | (v1 >> 4));
            if buf[2] == b'=' {
                if buf[3] != b'=' {
                    return Err("invalid base64 padding");
                }
                seen_pad = true;
            } else {
                let v2 = decode_b64_char(buf[2])?;
                out.push((v1 << 4) | (v2 >> 2));
                if buf[3] == b'=' {
                    seen_pad = true;
                } else {
                    let v3 = decode_b64_char(buf[3])?;
                    out.push((v2 << 6) | v3);
                }
            }
            buf_len = 0;
        }
    }
    if buf_len != 0 {
        return Err("truncated base64 input");
    }
    Ok(out)
}

fn decode_b64_char(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err("invalid base64 character"),
    }
}

pub(crate) fn list_rows_value(staged: &[StagedAttachment]) -> Value {
    Value::list(staged.iter().map(|a| a.to_row().to_value()).collect())
}

pub(crate) fn start_stage_dropped_files(
    state: &mut DropStageState,
    staged: &[StagedAttachment],
    args: &[Value],
) -> Answer {
    *state = DropStageState::default();
    let files = match args.first() {
        Some(Value::List(items)) => items,
        _ => return Answer::Now(err_ack("No files provided")),
    };
    if files.is_empty() {
        return Answer::Now(ok_ack());
    }
    for item in files {
        if let Some(path) = item.as_str() {
            if is_valid_doc_handle(path) {
                state.queue.push_back(path.to_owned());
            } else {
                state
                    .errors
                    .push(format!("Refused invalid file handle: {path}"));
            }
        }
    }
    advance_stage(state, staged)
}

pub(crate) fn handle_stage_outcome(
    state: &mut DropStageState,
    staged: &mut Vec<StagedAttachment>,
    seq: &mut u64,
    outcome: Outcome,
) -> Answer {
    let bytes = match outcome {
        Outcome::Storage(b) => b,
        Outcome::Failed { message, .. } => {
            state
                .errors
                .push(format!("Could not read {}: {message}", state.current_name));
            state.step = DropStep::Idle;
            state.current_doc = None;
            return advance_stage(state, staged);
        }
        _ => {
            state
                .errors
                .push("Unexpected outcome while reading dropped file".to_owned());
            state.step = DropStep::Idle;
            state.current_doc = None;
            return advance_stage(state, staged);
        }
    };

    match state.step {
        DropStep::Stat => {
            let doc = match state.current_doc.clone() {
                Some(d) => d,
                None => return finish_stage(state),
            };
            let parsed: Result<StorageStatPayload, _> = serde_json::from_slice(&bytes);
            match parsed {
                Ok(stat) => {
                    if let Some(err) = stat.error {
                        state
                            .errors
                            .push(format!("Could not inspect {}: {err}", state.current_name));
                        state.step = DropStep::Idle;
                        state.current_doc = None;
                        advance_stage(state, staged)
                    } else if stat.is_directory {
                        state
                            .errors
                            .push(format!("Folders cannot be attached: {}", state.current_name));
                        state.step = DropStep::Idle;
                        state.current_doc = None;
                        advance_stage(state, staged)
                    } else {
                        let is_image = image_mime_for_name(&state.current_name).is_some();
                        let max_bytes = if is_image {
                            MAX_IMAGE_ATTACHMENT_BYTES as u64
                        } else {
                            MAX_TEXT_ATTACHMENT_BYTES as u64
                        };
                        if stat.size > max_bytes {
                            state.errors.push(format!(
                                "{} is too large ({} max)",
                                state.current_name,
                                format_bytes(max_bytes)
                            ));
                            state.step = DropStep::Idle;
                            state.current_doc = None;
                            advance_stage(state, staged)
                        } else if is_image && stat.size == 0 {
                            state
                                .errors
                                .push(format!("{} is empty", state.current_name));
                            state.step = DropStep::Idle;
                            state.current_doc = None;
                            advance_stage(state, staged)
                        } else {
                            state.step = DropStep::Read;
                            Answer::Later(storage_request("fs.readFile", &doc))
                        }
                    }
                }
                Err(_) => {
                    state
                        .errors
                        .push(format!("Invalid stat reply for {}", state.current_name));
                    state.step = DropStep::Idle;
                    state.current_doc = None;
                    advance_stage(state, staged)
                }
            }
        }
        DropStep::Read => {
            let name = state.current_name.clone();
            state.step = DropStep::Idle;
            state.current_doc = None;
            let parsed: Result<StorageReadPayload, _> = serde_json::from_slice(&bytes);
            match parsed {
                Ok(read) => {
                    if let Some(err) = read.error {
                        state.errors.push(format!("Could not read {name}: {err}"));
                    } else if let Some(b64) = read.base64 {
                        let clean_b64: String =
                            b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                        match decode_base64_standard(&clean_b64) {
                            Ok(raw) => {
                                if let Some(mime) = image_mime_for_name(&name) {
                                    if raw.is_empty() || raw.len() > MAX_IMAGE_ATTACHMENT_BYTES {
                                        state.errors.push(format!(
                                            "{name} exceeds {} image limit",
                                            format_bytes(MAX_IMAGE_ATTACHMENT_BYTES as u64)
                                        ));
                                    } else {
                                        *seq = seq.saturating_add(1);
                                        staged.push(StagedAttachment {
                                            id: format!("att-{}", *seq),
                                            name,
                                            kind: AttachmentKind::Image,
                                            mime_type: mime.to_owned(),
                                            size_bytes: raw.len() as u64,
                                            text: None,
                                            data_base64: Some(clean_b64),
                                        });
                                    }
                                } else if raw.len() > MAX_TEXT_ATTACHMENT_BYTES {
                                    state.errors.push(format!(
                                        "{name} exceeds {} text limit",
                                        format_bytes(MAX_TEXT_ATTACHMENT_BYTES as u64)
                                    ));
                                } else if raw.contains(&0) {
                                    state.errors.push(format!(
                                        "Unsupported binary file: {name} (images and UTF-8 text files are supported)"
                                    ));
                                } else {
                                    match String::from_utf8(raw) {
                                        Ok(text) => {
                                            let size_bytes = text.len() as u64;
                                            let mime = text_mime_for_name(&name).to_owned();
                                            *seq = seq.saturating_add(1);
                                            staged.push(StagedAttachment {
                                                id: format!("att-{}", *seq),
                                                name,
                                                kind: AttachmentKind::Text,
                                                mime_type: mime,
                                                size_bytes,
                                                text: Some(text),
                                                data_base64: None,
                                            });
                                        }
                                        Err(_) => {
                                            state.errors.push(format!(
                                                "Unsupported binary file: {name} (images and UTF-8 text files are supported)"
                                            ));
                                        }
                                    }
                                }
                            }
                            Err(reason) => {
                                state.errors.push(format!("Could not decode {name}: {reason}"));
                            }
                        }
                    } else {
                        state
                            .errors
                            .push(format!("Empty storage payload for {name}"));
                    }
                }
                Err(_) => {
                    state
                        .errors
                        .push(format!("Invalid read reply for {name}"));
                }
            }
            advance_stage(state, staged)
        }
        DropStep::Idle => finish_stage(state),
    }
}

fn advance_stage(state: &mut DropStageState, staged: &[StagedAttachment]) -> Answer {
    if let Some(doc) = state.queue.pop_front() {
        if staged.len() >= MAX_STAGED_ATTACHMENTS {
            state.errors.push(format!(
                "At most {MAX_STAGED_ATTACHMENTS} attachments can be staged per message"
            ));
            state.queue.clear();
            return finish_stage(state);
        }
        state.current_name = extract_doc_name(&doc);
        state.current_doc = Some(doc.clone());
        state.step = DropStep::Stat;
        return Answer::Later(storage_request("fs.stat", &doc));
    }
    finish_stage(state)
}

fn finish_stage(state: &mut DropStageState) -> Answer {
    let errs = std::mem::take(&mut state.errors);
    *state = DropStageState::default();
    if errs.is_empty() {
        Answer::Now(ok_ack())
    } else {
        Answer::Now(err_ack(errs.join("; ")))
    }
}
