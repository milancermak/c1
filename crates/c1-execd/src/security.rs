use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use c1_proto::exec::{FsListEntry, FsSearchMatch};
use hmac::{Hmac, Mac};
use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, mkdirat, openat, renameat, statat, unlinkat,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TicketVerifier {
    secret: Vec<u8>,
    executor_id: String,
    generation: String,
    workspace_root: String,
}

impl TicketVerifier {
    pub fn new(
        secret: Vec<u8>,
        executor_id: String,
        generation: String,
        workspace_root: String,
    ) -> Self {
        Self {
            secret,
            executor_id,
            generation,
            workspace_root,
        }
    }

    pub fn verify(
        &self,
        ticket_hex: &str,
        project_id: &str,
        epoch: u64,
        action: &str,
        idempotency_key: &str,
        payload_digest: &str,
    ) -> Result<(), String> {
        let provided = hex::decode(ticket_hex).map_err(|_| "malformed capability ticket".to_owned())?;
        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|_| "invalid verifier secret".to_owned())?;
        let canonical = format!(
            "c1.ticket/1|{}|{}|{}|{}|{}|{}|{}|{}",
            project_id,
            epoch,
            self.executor_id,
            self.generation,
            self.workspace_root,
            action,
            idempotency_key,
            payload_digest,
        );
        mac.update(canonical.as_bytes());
        mac.verify_slice(&provided)
            .map_err(|_| "capability ticket verification failed".to_owned())
    }
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Collision-free nested SHA-256 framing: hashes each field individually (64 hex chars,
/// never containing `|`), joins with `|`, then hashes the framed sequence.
pub fn digest_fields(fields: &[&str]) -> String {
    let mut framed = String::with_capacity(fields.len().saturating_mul(65));
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            framed.push('|');
        }
        framed.push_str(&sha256_hex(field));
    }
    sha256_hex(&framed)
}

pub fn bool_field(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

pub fn opt_str_field(value: Option<&str>) -> String {
    match value {
        Some(v) => format!("1:{v}"),
        None => "0".to_owned(),
    }
}

pub fn opt_u64_field(value: Option<u64>) -> String {
    match value {
        Some(v) => format!("1:{v}"),
        None => "0".to_owned(),
    }
}

pub fn opt_u32_field(value: Option<u32>) -> String {
    match value {
        Some(v) => format!("1:{v}"),
        None => "0".to_owned(),
    }
}

pub fn opt_bool_field(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "1:1",
        Some(false) => "1:0",
        None => "0",
    }
}

/// Computes a deterministic 2-character lowercase hex content hash for a single line
/// (ignoring any trailing `\r`).
pub fn line_hash_2char(line: &str) -> String {
    let clean = line.strip_suffix('\r').unwrap_or(line);
    let mut hasher = Sha256::new();
    hasher.update(clean.as_bytes());
    let digest = hasher.finalize();
    format!("{:02x}", digest[0])
}

fn split_content_lines(content: &str) -> Vec<&str> {
    if content.is_empty() {
        return Vec::new();
    }
    let trimmed = content
        .strip_suffix("\r\n")
        .or_else(|| content.strip_suffix('\n'))
        .unwrap_or(content);
    trimmed
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}

pub struct FormattedReadSlice {
    pub content: String,
    pub total_lines: u64,
    pub start_line: u64,
    pub end_line: u64,
    pub truncated: bool,
}

/// Paginates and optionally prefixes file lines with `<line>:<2-char-hash>| <content>`.
/// When `hashline == false && offset.is_none() && limit.is_none()`, returns raw `content`
/// unchanged for backward compatibility with direct file-content callers.
pub fn format_hashline_slice(
    content: &str,
    offset: Option<u64>,
    limit: Option<u64>,
    hashline: bool,
) -> FormattedReadSlice {
    let lines = split_content_lines(content);
    let total_lines = lines.len() as u64;
    if !hashline && offset.is_none() && limit.is_none() {
        return FormattedReadSlice {
            content: content.to_owned(),
            total_lines,
            start_line: if total_lines == 0 { 0 } else { 1 },
            end_line: total_lines,
            truncated: false,
        };
    }
    if lines.is_empty() {
        return FormattedReadSlice {
            content: String::new(),
            total_lines: 0,
            start_line: 0,
            end_line: 0,
            truncated: false,
        };
    }
    let start_idx = offset.unwrap_or(1).max(1).saturating_sub(1) as usize;
    if start_idx >= lines.len() {
        return FormattedReadSlice {
            content: String::new(),
            total_lines,
            start_line: 0,
            end_line: 0,
            truncated: false,
        };
    }
    let max_lines = limit.unwrap_or(200).clamp(1, 1000) as usize;
    let end_idx = (start_idx + max_lines).min(lines.len());
    let mut rendered = Vec::with_capacity(end_idx - start_idx);
    for (idx, line) in lines
        .iter()
        .enumerate()
        .take(end_idx)
        .skip(start_idx)
    {
        if hashline {
            rendered.push(format!("{}:{}| {}", idx + 1, line_hash_2char(line), line));
        } else {
            rendered.push((*line).to_owned());
        }
    }
    FormattedReadSlice {
        content: rendered.join("\n"),
        total_lines,
        start_line: (start_idx + 1) as u64,
        end_line: end_idx as u64,
        truncated: end_idx < lines.len(),
    }
}

const SECRET_CONFIG_EXTENSIONS: &[&str] = &[
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".conf",
    ".txt",
    ".xml",
    ".properties",
];

/// Checks whether a single normalized workspace-relative path segment matches the
/// built-in C1 secret/credential floor denylist.
pub fn is_sensitive_segment(raw_seg: &str) -> bool {
    let seg = raw_seg.trim().to_ascii_lowercase();
    if seg.is_empty() || seg == "." {
        return false;
    }
    // .env, .env.*, .envrc, *.env (including .env.example / .env.sample)
    if seg == ".env" || seg.starts_with(".env.") || seg == ".envrc" || seg.ends_with(".env") {
        return true;
    }
    // Key/certificate archives
    if seg.ends_with(".pem")
        || seg.ends_with(".key")
        || seg.ends_with(".p12")
        || seg.ends_with(".pfx")
    {
        return true;
    }
    // Package / netrc auth dotfiles
    if matches!(seg.as_str(), ".npmrc" | ".netrc" | ".pypirc") {
        return true;
    }
    // SSH & secret dirs / private keys
    if seg == ".ssh"
        || seg == ".secrets"
        || seg.starts_with("id_rsa")
        || seg.starts_with("id_ed25519")
    {
        return true;
    }
    // Extensionless `credentials` / `secrets` (file or directory)
    if seg == "credentials" || seg == "secrets" {
        return true;
    }
    // *credentials*.<config-ext> or *secret*.<config-ext> (source files like credentials.ts stay readable)
    if (seg.contains("credentials") || seg.contains("secret"))
        && SECRET_CONFIG_EXTENSIONS
            .iter()
            .any(|ext| seg.ends_with(ext))
    {
        return true;
    }
    false
}

/// Checks whether a workspace-relative path targets a sensitive secret/credential file.
pub fn is_sensitive_workspace_path(requested: &str) -> bool {
    requested.split(['/', '\\']).any(is_sensitive_segment)
}

/// Resolves `requested` inside `workspace_root` without allowing `..` traversal
/// or symlinks pointing outside the workspace root.
pub fn resolve_contained_dir(workspace_root: &Path, requested: Option<&str>) -> Result<PathBuf, String> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| format!("failed to canonicalize workspace root: {err}"))?;
    let Some(rel) = requested else {
        return Ok(canonical_root);
    };
    let req_path = Path::new(rel);
    let candidate = if req_path.is_absolute() {
        req_path.to_path_buf()
    } else {
        canonical_root.join(req_path)
    };
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|err| format!("path resolution failed: {err}"))?;
    if !canonical.starts_with(&canonical_root) {
        return Err("path escapes workspace root".to_owned());
    }
    Ok(canonical)
}

/// Reads a regular file inside `workspace_root` walking each segment via `openat`
/// with `O_NOFOLLOW` so symlinks cannot escape workspace containment.
pub fn read_contained_file(workspace_root: &Path, requested: &str) -> Result<String, String> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| format!("failed to canonicalize workspace root: {err}"))?;
    let req_path = Path::new(requested);
    let relative = if req_path.is_absolute() {
        req_path
            .strip_prefix(&canonical_root)
            .map_err(|_| "path escapes workspace root".to_owned())?
    } else {
        req_path
    };

    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path traversal outside workspace is forbidden".to_owned());
            }
        }
    }
    let Some((leaf, dirs)) = segments.split_last() else {
        return Err("cannot read workspace root directory as file".to_owned());
    };

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| format!("open workspace root failed: {err}"))?;

    for seg in dirs {
        dir_fd = openat(
            &dir_fd,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| format!("open directory segment failed (symlinks forbidden): {err}"))?;
    }

    let file_fd = openat(
        &dir_fd,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| format!("open file failed (symlinks forbidden): {err}"))?;

    let file = File::from(file_fd);
    let metadata = file
        .metadata()
        .map_err(|err| format!("stat failed: {err}"))?;
    if !metadata.is_file() {
        return Err("target is not a regular file".to_owned());
    }
    if metadata.len() > MAX_READ_BYTES {
        return Err(format!("file exceeds {MAX_READ_BYTES} byte read limit"));
    }
    let mut content = String::new();
    file.take(MAX_READ_BYTES)
        .read_to_string(&mut content)
        .map_err(|err| format!("utf-8 read failed: {err}"))?;
    Ok(content)
}

/// Writes a regular file inside `workspace_root` walking each segment via `openat`
/// with `O_NOFOLLOW` so symlinks and `..` cannot escape workspace containment.
/// Also refuses direct writes inside `.git`.
pub fn write_contained_file(
    workspace_root: &Path,
    requested: &str,
    content: &str,
) -> Result<u64, String> {
    if content.len() > MAX_WRITE_BYTES {
        return Err(format!("payload exceeds {MAX_WRITE_BYTES} byte write limit"));
    }
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| format!("failed to canonicalize workspace root: {err}"))?;
    let req_path = Path::new(requested);
    let relative = if req_path.is_absolute() {
        req_path
            .strip_prefix(&canonical_root)
            .map_err(|_| "path escapes workspace root".to_owned())?
    } else {
        req_path
    };

    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(seg) => {
                if seg == ".git" {
                    return Err("direct writes into .git are forbidden".to_owned());
                }
                segments.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path traversal outside workspace is forbidden".to_owned());
            }
        }
    }
    let Some((leaf, dirs)) = segments.split_last() else {
        return Err("cannot write workspace root directory as file".to_owned());
    };

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| format!("open workspace root failed: {err}"))?;

    for seg in dirs {
        match openat(
            &dir_fd,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next) => dir_fd = next,
            Err(rustix::io::Errno::NOENT) => {
                mkdirat(&dir_fd, *seg, Mode::from_bits_truncate(0o755))
                    .map_err(|err| format!("create directory segment failed: {err}"))?;
                dir_fd = openat(
                    &dir_fd,
                    *seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| format!("open created directory segment failed: {err}"))?;
            }
            Err(err) => {
                return Err(format!(
                    "open directory segment failed (symlinks forbidden): {err}"
                ));
            }
        }
    }

    // Verify that if `*leaf` already exists, it is a regular file (never a symlink or directory),
    // and preserve its mode bits across atomic replacement.
    let target_mode = match statat(&dir_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(
                    "open file for write failed (symlinks and non-regular files forbidden)"
                        .to_owned(),
                );
            }
            let perm = Mode::from_raw_mode(st.st_mode) & Mode::from_bits_truncate(0o777);
            if perm.is_empty() {
                Mode::from_bits_truncate(0o644)
            } else {
                perm
            }
        }
        Err(rustix::io::Errno::NOENT) => Mode::from_bits_truncate(0o644),
        Err(err) => {
            return Err(format!("stat target file failed: {err}"));
        }
    };

    let tmp_name = format!(
        ".c1-tmp-{}-{}",
        leaf.to_string_lossy(),
        Uuid::now_v7()
    );
    let tmp_fd = openat(
        &dir_fd,
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        target_mode,
    )
    .map_err(|err| format!("open sibling temp file for atomic write failed: {err}"))?;

    let mut tmp_file = File::from(tmp_fd);
    if let Err(err) = tmp_file
        .write_all(content.as_bytes())
        .and_then(|()| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(format!("write contained file failed: {err}"));
    }
    drop(tmp_file);

    if let Err(err) = renameat(&dir_fd, &tmp_name, &dir_fd, *leaf) {
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(format!("atomic rename contained file failed: {err}"));
    }
    let _ = File::from(dir_fd).sync_all();
    Ok(content.len() as u64)
}

pub struct FsEditOutcome {
    pub mode_used: String,
    pub replacements: u64,
    pub bytes_written: u64,
    pub diff_preview: String,
}

pub struct FsEditParams<'a> {
    pub start_line: Option<u64>,
    pub start_hash: Option<&'a str>,
    pub end_line: Option<u64>,
    pub end_hash: Option<&'a str>,
    pub old_text: Option<&'a str>,
    pub new_text: &'a str,
    pub replace_all: bool,
}

fn parse_hashline_prefix(line: &str) -> Option<&str> {
    let (left, right) = line.split_once('|')?;
    let (num_part, hash_part) = left.split_once(':')?;
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if hash_part.len() != 2 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(right.strip_prefix(' ').unwrap_or(right))
}

/// If every non-empty line in `text` begins with a `<line>:<2-hex-hash>| ` prefix echoed from
/// `fs_read`, strips those prefixes so they are never written into the file.
fn strip_accidental_hashline_prefixes(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let raw_lines: Vec<&str> = text.split('\n').collect();
    let non_empty: Vec<&str> = raw_lines
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if non_empty.is_empty()
        || !non_empty
            .iter()
            .all(|l| parse_hashline_prefix(l.strip_suffix('\r').unwrap_or(l)).is_some())
    {
        return text.to_owned();
    }
    let mut cleaned = Vec::with_capacity(raw_lines.len());
    for raw in raw_lines {
        let no_cr = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(stripped) = parse_hashline_prefix(no_cr) {
            cleaned.push(stripped);
        } else {
            cleaned.push(no_cr);
        }
    }
    cleaned.join("\n")
}

fn normalize_hash_arg(raw: &str) -> String {
    let trimmed = raw.trim();
    let before_pipe = trimmed.split('|').next().unwrap_or(trimmed).trim();
    let after_colon = before_pipe.rsplit(':').next().unwrap_or(before_pipe);
    after_colon.trim().to_ascii_lowercase()
}

fn normalize_line_endings(text: &str, line_ending: &str) -> String {
    let lf = text.replace("\r\n", "\n");
    if line_ending == "\r\n" {
        lf.replace('\n', "\r\n")
    } else {
        lf
    }
}

fn render_window_preview(lines: &[String], center_start: usize, center_end: usize) -> String {
    if lines.is_empty() {
        return "(file is now empty)".to_owned();
    }
    let from = center_start.saturating_sub(2);
    let to = (center_end + 3).min(lines.len());
    let mut out = Vec::with_capacity(to.saturating_sub(from));
    for (idx, line) in lines.iter().enumerate().take(to).skip(from) {
        out.push(format!("{}:{}| {}", idx + 1, line_hash_2char(line), line));
    }
    out.join("\n")
}

/// Hybrid workspace-contained file editor supporting:
/// 1. `hashline` range replacement (`start_line` + `start_hash` .. `end_line` + `end_hash`)
///    with optimistic concurrency hash verification.
/// 2. `old_text` -> `new_text` exact replacement with line-normalized fuzzy fallback.
pub fn edit_contained_file(
    workspace_root: &Path,
    requested: &str,
    params: &FsEditParams<'_>,
) -> Result<FsEditOutcome, String> {
    let original = read_contained_file(workspace_root, requested)?;
    let line_ending = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let had_trailing_newline = original.ends_with('\n');
    let cleaned_new = strip_accidental_hashline_prefixes(params.new_text);

    if let Some(start_line) = params.start_line
        && (params.start_hash.is_some() || params.old_text.is_none())
    {
        if start_line == 0 {
            return Err("start_line is 1-indexed and must be >= 1".to_owned());
        }
        let end_line = params.end_line.unwrap_or(start_line);
        if end_line < start_line {
            return Err(format!(
                "end_line ({end_line}) must be >= start_line ({start_line})"
            ));
        }
        let Some(raw_start_hash) = params.start_hash else {
            return Err("hashline edit requires start_hash from fs_read".to_owned());
        };
        let expected_start = normalize_hash_arg(raw_start_hash);
        if expected_start.is_empty() {
            return Err("hashline edit requires non-empty start_hash".to_owned());
        }
        let expected_end = match params.end_hash {
            Some(h) if !h.trim().is_empty() => normalize_hash_arg(h),
            _ if end_line == start_line => expected_start.clone(),
            _ => {
                return Err(
                    "multi-line hashline edit (end_line > start_line) requires end_hash".to_owned(),
                );
            }
        };

        let mut lines: Vec<String> = split_content_lines(&original)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if lines.is_empty()
            || (start_line as usize) > lines.len()
            || (end_line as usize) > lines.len()
        {
            let preview = render_window_preview(&lines, 0, lines.len().saturating_sub(1));
            return Err(format!(
                "line range {start_line}..={end_line} out of bounds for {requested} (total_lines={}). Current lines:\n{preview}",
                lines.len()
            ));
        }

        let start_idx = (start_line - 1) as usize;
        let end_idx = (end_line - 1) as usize;
        let actual_start = line_hash_2char(&lines[start_idx]);
        let actual_end = line_hash_2char(&lines[end_idx]);
        if expected_start != actual_start || expected_end != actual_end {
            let preview = render_window_preview(&lines, start_idx, end_idx);
            return Err(format!(
                "hashline mismatch on {requested} (expected {start_line}:{expected_start}..{end_line}:{expected_end}, actual {start_line}:{actual_start}..{end_line}:{actual_end}). File changed or stale line numbers; current lines:\n{preview}"
            ));
        }

        let replacement_lines: Vec<String> = split_content_lines(&cleaned_new)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let rep_len = replacement_lines.len();
        lines.splice(start_idx..=end_idx, replacement_lines);

        let mut updated = lines.join(line_ending);
        if (had_trailing_newline || original.is_empty()) && !updated.is_empty() {
            updated.push_str(line_ending);
        }
        let bytes_written = write_contained_file(workspace_root, requested, &updated)?;
        let diff_preview = render_window_preview(
            &lines,
            start_idx,
            start_idx.saturating_add(rep_len.saturating_sub(1)),
        );
        return Ok(FsEditOutcome {
            mode_used: "hashline".to_owned(),
            replacements: 1,
            bytes_written,
            diff_preview,
        });
    }

    let Some(raw_old_text) = params.old_text else {
        return Err("fs_edit requires either (start_line, start_hash) or old_text".to_owned());
    };
    if raw_old_text.is_empty() {
        return Err("old_text must not be empty".to_owned());
    }
    let cleaned_old =
        normalize_line_endings(&strip_accidental_hashline_prefixes(raw_old_text), line_ending);
    let normalized_new = normalize_line_endings(&cleaned_new, line_ending);

    // 1. Exact substring match (normalized to the file's line ending).
    let exact_matches: Vec<usize> = original
        .match_indices(&cleaned_old)
        .map(|(idx, _)| idx)
        .collect();
    if !exact_matches.is_empty() {
        if exact_matches.len() > 1 && !params.replace_all {
            return Err(format!(
                "old_text matched {} locations in {requested}; pass start_line/start_hash or replace_all=true",
                exact_matches.len()
            ));
        }
        let first_byte = exact_matches[0];
        let first_line_idx = original[..first_byte].matches('\n').count();
        let updated = if params.replace_all {
            original.replace(&cleaned_old, &normalized_new)
        } else {
            original.replacen(&cleaned_old, &normalized_new, 1)
        };
        let replacements = if params.replace_all {
            exact_matches.len() as u64
        } else {
            1
        };
        let bytes_written = write_contained_file(workspace_root, requested, &updated)?;
        let updated_lines: Vec<String> = split_content_lines(&updated)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let new_line_count = split_content_lines(&cleaned_new).len().max(1);
        let diff_preview = render_window_preview(
            &updated_lines,
            first_line_idx,
            first_line_idx + new_line_count - 1,
        );
        return Ok(FsEditOutcome {
            mode_used: "exact".to_owned(),
            replacements,
            bytes_written,
            diff_preview,
        });
    }

    // 2. Fuzzy line-normalized fallback (trimmed whitespace per line, non-overlapping windows).
    let mut orig_lines: Vec<String> = split_content_lines(&original)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let needle_lines = split_content_lines(&cleaned_old);
    if needle_lines.is_empty()
        || needle_lines.len() > orig_lines.len()
        || needle_lines.iter().all(|l| l.trim().is_empty())
    {
        return Err(format!("old_text not found in {requested}"));
    }

    let mut matched_starts = Vec::new();
    let window_len = needle_lines.len();
    let mut start = 0;
    while start + window_len <= orig_lines.len() {
        let all_match = orig_lines[start..start + window_len]
            .iter()
            .zip(needle_lines.iter())
            .all(|(a, b)| a.trim() == b.trim());
        if all_match {
            matched_starts.push(start);
            start += window_len;
        } else {
            start += 1;
        }
    }

    if matched_starts.is_empty() {
        return Err(format!(
            "old_text not found in {requested} (neither exact nor whitespace-normalized fuzzy match)"
        ));
    }
    if matched_starts.len() > 1 && !params.replace_all {
        return Err(format!(
            "old_text fuzzy-matched {} locations in {requested}; use hashline start_line/start_hash or replace_all=true",
            matched_starts.len()
        ));
    }

    let replacement_lines: Vec<String> = split_content_lines(&cleaned_new)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let first_start = matched_starts[0];
    let targets: Vec<usize> = if params.replace_all {
        matched_starts
    } else {
        vec![first_start]
    };
    let replacements = targets.len() as u64;
    // Apply non-overlapping matches in reverse order so earlier indices stay valid.
    for &start_idx in targets.iter().rev() {
        orig_lines.splice(start_idx..start_idx + window_len, replacement_lines.clone());
    }
    let mut updated = orig_lines.join(line_ending);
    if (had_trailing_newline || original.is_empty()) && !updated.is_empty() {
        updated.push_str(line_ending);
    }
    let bytes_written = write_contained_file(workspace_root, requested, &updated)?;
    let diff_preview = render_window_preview(
        &orig_lines,
        first_start,
        first_start.saturating_add(replacement_lines.len().saturating_sub(1)),
    );
    Ok(FsEditOutcome {
        mode_used: "fuzzy".to_owned(),
        replacements,
        bytes_written,
        diff_preview,
    })
}

fn open_contained_dir_fd(
    workspace_root: &Path,
    requested: Option<&str>,
) -> Result<(OwnedFd, String), String> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| format!("failed to canonicalize workspace root: {err}"))?;
    let raw = requested.unwrap_or(".").trim();
    let req_path = Path::new(if raw.is_empty() { "." } else { raw });
    let relative = if req_path.is_absolute() {
        req_path
            .strip_prefix(&canonical_root)
            .map_err(|_| "path escapes workspace root".to_owned())?
    } else {
        req_path
    };

    let mut segments = Vec::new();
    let mut rel_parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(seg) => {
                segments.push(seg);
                rel_parts.push(seg.to_string_lossy().into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path traversal outside workspace is forbidden".to_owned());
            }
        }
    }

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| format!("open workspace root failed: {err}"))?;

    for seg in segments {
        dir_fd = openat(
            &dir_fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| format!("open directory segment failed (symlinks forbidden): {err}"))?;
    }

    Ok((dir_fd, rel_parts.join("/")))
}

fn should_skip_dir(name: &str, include_hidden: bool) -> bool {
    if name == "." || name == ".." || name == ".git" || name == "node_modules" || name == "target" {
        return true;
    }
    if !include_hidden && name.starts_with('.') {
        return true;
    }
    false
}

/// Lists workspace-contained directory entries using `openat` + `OFlags::NOFOLLOW`
/// and `statat(..., AtFlags::SYMLINK_NOFOLLOW)` so symlinks are never traversed.
pub fn list_contained_dir(
    workspace_root: &Path,
    requested: Option<&str>,
    max_depth: u32,
    include_hidden: bool,
    limit: usize,
) -> Result<(String, Vec<FsListEntry>, bool), String> {
    let (root_fd, rel_prefix) = open_contained_dir_fd(workspace_root, requested)?;
    let bounded_depth = max_depth.clamp(1, 8);
    let bounded_limit = limit.clamp(1, 1000);
    let mut entries = Vec::new();
    let mut truncated = false;

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(
        dir_fd: OwnedFd,
        prefix: &str,
        depth: u32,
        max_depth: u32,
        include_hidden: bool,
        limit: usize,
        out: &mut Vec<FsListEntry>,
        truncated: &mut bool,
    ) -> Result<(), String> {
        let mut dir =
            Dir::read_from(&dir_fd).map_err(|err| format!("read_dir failed: {err}"))?;
        let mut child_names = Vec::new();
        for item in &mut dir {
            let Ok(entry) = item else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            child_names.push(name);
        }
        child_names.sort();

        for name in child_names {
            if out.len() >= limit {
                *truncated = true;
                return Ok(());
            }
            let Ok(st) = statat(&dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let ftype = FileType::from_raw_mode(st.st_mode);
            let rel_path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match ftype {
                FileType::RegularFile => {
                    out.push(FsListEntry {
                        path: rel_path,
                        kind: "file".to_owned(),
                        size_bytes: st.st_size.max(0) as u64,
                    });
                }
                FileType::Directory => {
                    if should_skip_dir(&name, include_hidden) {
                        continue;
                    }
                    out.push(FsListEntry {
                        path: rel_path.clone(),
                        kind: "dir".to_owned(),
                        size_bytes: 0,
                    });
                    if depth < max_depth
                        && let Ok(sub_fd) = openat(
                            &dir_fd,
                            name.as_str(),
                            OFlags::RDONLY
                                | OFlags::DIRECTORY
                                | OFlags::NOFOLLOW
                                | OFlags::CLOEXEC,
                            Mode::empty(),
                        )
                    {
                        walk_dir(
                            sub_fd,
                            &rel_path,
                            depth + 1,
                            max_depth,
                            include_hidden,
                            limit,
                            out,
                            truncated,
                        )?;
                    }
                }
                _ => {
                    // Skip symlinks, FIFOs, sockets, devices.
                }
            }
        }
        Ok(())
    }

    walk_dir(
        root_fd,
        &rel_prefix,
        1,
        bounded_depth,
        include_hidden,
        bounded_limit,
        &mut entries,
        &mut truncated,
    )?;

    let display_root = if rel_prefix.is_empty() {
        ".".to_owned()
    } else {
        rel_prefix
    };
    Ok((display_root, entries, truncated))
}

fn matches_file_pattern(file_name: &str, rel_path: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() || pat == "*" {
        return true;
    }
    if let Some(ext) = pat.strip_prefix("*.") {
        return file_name.ends_with(&format!(".{ext}"));
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return file_name.starts_with(prefix) || rel_path.starts_with(prefix);
    }
    file_name.contains(pat) || rel_path.contains(pat)
}

/// Searches contained workspace files for `query` using `openat` + `OFlags::NOFOLLOW`,
/// returning `<path>:<line>:<2-char-hash>| <text>` matches while skipping sensitive
/// files (`.env*`, `*.pem`, `*.key`, `*secret*`, `*credentials*`) and symlinks.
pub fn search_contained_files(
    workspace_root: &Path,
    requested: Option<&str>,
    query: &str,
    case_sensitive: bool,
    file_pattern: Option<&str>,
    limit: usize,
) -> Result<(Vec<FsSearchMatch>, bool), String> {
    if query.is_empty() {
        return Err("search query must not be empty".to_owned());
    }
    let (root_fd, rel_prefix) = open_contained_dir_fd(workspace_root, requested)?;
    let bounded_limit = limit.clamp(1, 500);
    let needle = if case_sensitive {
        query.to_owned()
    } else {
        query.to_ascii_lowercase()
    };
    let mut matches = Vec::new();
    let mut truncated = false;

    #[allow(clippy::too_many_arguments)]
    fn search_dir(
        dir_fd: OwnedFd,
        prefix: &str,
        depth: u32,
        needle: &str,
        case_sensitive: bool,
        file_pattern: Option<&str>,
        limit: usize,
        out: &mut Vec<FsSearchMatch>,
        truncated: &mut bool,
    ) -> Result<(), String> {
        let mut dir =
            Dir::read_from(&dir_fd).map_err(|err| format!("read_dir failed: {err}"))?;
        let mut child_names = Vec::new();
        for item in &mut dir {
            let Ok(entry) = item else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            child_names.push(name);
        }
        child_names.sort();

        for name in child_names {
            if out.len() >= limit {
                *truncated = true;
                return Ok(());
            }
            let Ok(st) = statat(&dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let ftype = FileType::from_raw_mode(st.st_mode);
            let rel_path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if is_sensitive_workspace_path(&rel_path) {
                continue;
            }
            match ftype {
                FileType::RegularFile => {
                    if let Some(pat) = file_pattern
                        && !matches_file_pattern(&name, &rel_path, pat)
                    {
                        continue;
                    }
                    let size = st.st_size.max(0) as u64;
                    if size == 0 || size > MAX_READ_BYTES {
                        continue;
                    }
                    let Ok(file_fd) = openat(
                        &dir_fd,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) else {
                        continue;
                    };
                    let file = File::from(file_fd);
                    let mut content = String::new();
                    if file
                        .take(MAX_READ_BYTES)
                        .read_to_string(&mut content)
                        .is_err()
                    {
                        // Skip non-UTF-8 / binary files.
                        continue;
                    }
                    for (idx, line) in split_content_lines(&content).into_iter().enumerate() {
                        let matched = if case_sensitive {
                            line.contains(needle)
                        } else {
                            line.to_ascii_lowercase().contains(needle)
                        };
                        if matched {
                            if out.len() >= limit {
                                *truncated = true;
                                return Ok(());
                            }
                            out.push(FsSearchMatch {
                                path: rel_path.clone(),
                                line: (idx + 1) as u64,
                                hash: line_hash_2char(line),
                                text: line.chars().take(300).collect(),
                            });
                        }
                    }
                }
                FileType::Directory => {
                    if should_skip_dir(&name, false) || depth >= 8 {
                        continue;
                    }
                    if let Ok(sub_fd) = openat(
                        &dir_fd,
                        name.as_str(),
                        OFlags::RDONLY
                            | OFlags::DIRECTORY
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        search_dir(
                            sub_fd,
                            &rel_path,
                            depth + 1,
                            needle,
                            case_sensitive,
                            file_pattern,
                            limit,
                            out,
                            truncated,
                        )?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    search_dir(
        root_fd,
        &rel_prefix,
        1,
        &needle,
        case_sensitive,
        file_pattern,
        bounded_limit,
        &mut matches,
        &mut truncated,
    )?;
    Ok((matches, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_parent_traversal_and_symlink_escape() {
        let base = std::env::temp_dir().join(format!("c1-sec-test-{}", uuid::Uuid::new_v4()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let outside = base.join("secret.txt");
        std::fs::write(&outside, "top-secret").unwrap();
        std::fs::write(ws.join("ok.txt"), "hello").unwrap();
        symlink(&outside, ws.join("escape-link")).unwrap();

        assert_eq!(read_contained_file(&ws, "ok.txt").unwrap(), "hello");
        assert!(read_contained_file(&ws, "../secret.txt").is_err());
        assert!(read_contained_file(&ws, "escape-link").is_err());
        assert!(resolve_contained_dir(&ws, Some("..")).is_err());

        assert_eq!(
            write_contained_file(&ws, "docs/GLOSSARY.md", "# Glossary\n").unwrap(),
            11
        );
        assert_eq!(
            read_contained_file(&ws, "docs/GLOSSARY.md").unwrap(),
            "# Glossary\n"
        );
        assert!(write_contained_file(&ws, "../escape.txt", "nope").is_err());
        assert!(write_contained_file(&ws, "escape-link", "nope").is_err());
        assert!(write_contained_file(&ws, ".git/config", "nope").is_err());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "top-secret");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hashline_read_edit_and_list_search_containment() {
        let base = std::env::temp_dir().join(format!("c1-aci-test-{}", uuid::Uuid::new_v4()));
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        let initial = "fn alpha() {\n    println!(\"old\");\n}\nfn beta() {}\n";
        write_contained_file(&ws, "src/lib.rs", initial).unwrap();
        write_contained_file(&ws, ".env.local", "SECRET_TOKEN=shh\n").unwrap();

        let raw_read = read_contained_file(&ws, "src/lib.rs").unwrap();
        let slice = format_hashline_slice(&raw_read, Some(1), Some(2), true);
        assert_eq!(slice.total_lines, 4);
        assert_eq!(slice.start_line, 1);
        assert_eq!(slice.end_line, 2);
        assert!(slice.truncated);

        let h2 = line_hash_2char("    println!(\"old\");");
        assert!(slice.content.contains(&format!("2:{h2}|     println!(\"old\");")));

        // 1. Stale hash must be rejected by optimistic concurrency check without modifying file.
        let bad_hash = if h2 == "00" { "ff" } else { "00" };
        let mismatch = edit_contained_file(
            &ws,
            "src/lib.rs",
            &FsEditParams {
                start_line: Some(2),
                start_hash: Some(bad_hash),
                end_line: Some(2),
                end_hash: Some(bad_hash),
                old_text: None,
                new_text: "    println!(\"wrong\");",
                replace_all: false,
            },
        );
        assert!(mismatch.is_err());
        assert_eq!(read_contained_file(&ws, "src/lib.rs").unwrap(), initial);

        // 2. Valid hashline edit (even if model echoes `<line>:<hash>| ` prefix in new_text) succeeds.
        let edited = edit_contained_file(
            &ws,
            "src/lib.rs",
            &FsEditParams {
                start_line: Some(2),
                start_hash: Some(&h2),
                end_line: Some(2),
                end_hash: Some(&h2),
                old_text: None,
                new_text: &format!("2:{h2}|     println!(\"new_hashline\");"),
                replace_all: false,
            },
        )
        .unwrap();
        assert_eq!(edited.mode_used, "hashline");
        assert_eq!(edited.replacements, 1);
        assert!(
            read_contained_file(&ws, "src/lib.rs")
                .unwrap()
                .contains("println!(\"new_hashline\");")
        );

        // 3. Fuzzy whitespace-normalized fallback edit when indentation differs across lines.
        let fuzzy = edit_contained_file(
            &ws,
            "src/lib.rs",
            &FsEditParams {
                start_line: None,
                start_hash: None,
                end_line: None,
                end_hash: None,
                old_text: Some("  println!(\"new_hashline\");\n  }"),
                new_text: "    println!(\"fuzzy_ok\");\n}",
                replace_all: false,
            },
        )
        .unwrap();
        assert_eq!(fuzzy.mode_used, "fuzzy");
        assert!(
            read_contained_file(&ws, "src/lib.rs")
                .unwrap()
                .contains("println!(\"fuzzy_ok\");")
        );

        // 4. List & Search (must skip .env.local during workspace search).
        let (_, entries, list_trunc) = list_contained_dir(&ws, None, 3, false, 100).unwrap();
        assert!(!list_trunc);
        assert!(entries.iter().any(|e| e.path == "src/lib.rs" && e.kind == "file"));
        assert!(!entries.iter().any(|e| e.path.contains(".env")));

        let (matches, search_trunc) =
            search_contained_files(&ws, None, "fuzzy_ok", false, Some("*.rs"), 50).unwrap();
        assert!(!search_trunc);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "src/lib.rs");
        assert_eq!(matches[0].line, 2);
        assert_eq!(matches[0].hash, line_hash_2char("    println!(\"fuzzy_ok\");"));

        let (secret_matches, _) =
            search_contained_files(&ws, None, "SECRET_TOKEN", false, None, 50).unwrap();
        assert!(
            secret_matches.is_empty(),
            "Workspace search must skip sensitive .env* files"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn edit_edge_cases_crlf_overlapping_fuzzy_and_list_truncation() {
        let base = std::env::temp_dir().join(format!("c1-edge-test-{}", uuid::Uuid::new_v4()));
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();

        // 1. CRLF file without trailing newline: multi-line hashline replacement expanding 2 lines -> 3 lines.
        let crlf_no_eof = "const a: u32 = 1;\r\nconst b: u32 = 2;\r\nconst c: u32 = 3;\r\nconst d: u32 = 4;";
        write_contained_file(&ws, "src/crlf.ts", crlf_no_eof).unwrap();
        let h2 = line_hash_2char("const b: u32 = 2;");
        let h3 = line_hash_2char("const c: u32 = 3;");
        // Pass full copied hashline with colons inside code to verify normalize_hash_arg handles `|` before `:`.
        let res_hashline = edit_contained_file(
            &ws,
            "src/crlf.ts",
            &FsEditParams {
                start_line: Some(2),
                start_hash: Some(&format!("2:{h2}| const b: u32 = 2;")),
                end_line: Some(3),
                end_hash: Some(&format!("3:{h3}| const c: u32 = 3;")),
                old_text: None,
                new_text: "const b1: u32 = 20;\nconst b2: u32 = 25;\nconst c1: u32 = 30;",
                replace_all: false,
            },
        )
        .unwrap();
        assert_eq!(res_hashline.mode_used, "hashline");
        assert_eq!(
            read_contained_file(&ws, "src/crlf.ts").unwrap(),
            "const a: u32 = 1;\r\nconst b1: u32 = 20;\r\nconst b2: u32 = 25;\r\nconst c1: u32 = 30;\r\nconst d: u32 = 4;"
        );

        // 2. Exact edit on CRLF file with LF old_text/new_text and echoed hashline prefixes in old_text.
        let hb1 = line_hash_2char("const b1: u32 = 20;");
        let hb2 = line_hash_2char("const b2: u32 = 25;");
        let res_exact_crlf = edit_contained_file(
            &ws,
            "src/crlf.ts",
            &FsEditParams {
                start_line: None,
                start_hash: None,
                end_line: None,
                end_hash: None,
                old_text: Some(&format!(
                    "2:{hb1}| const b1: u32 = 20;\n3:{hb2}| const b2: u32 = 25;"
                )),
                new_text: "const b_merged: u32 = 45;",
                replace_all: false,
            },
        )
        .unwrap();
        assert_eq!(res_exact_crlf.mode_used, "exact");
        assert_eq!(
            read_contained_file(&ws, "src/crlf.ts").unwrap(),
            "const a: u32 = 1;\r\nconst b_merged: u32 = 45;\r\nconst c1: u32 = 30;\r\nconst d: u32 = 4;"
        );

        // 3. Overlapping multi-line fuzzy match with replace_all=true and empty/shrinking replacement must never panic.
        write_contained_file(&ws, "src/repeat.txt", "  dup\n  dup\n  dup\n").unwrap();
        let res_fuzzy_overlap = edit_contained_file(
            &ws,
            "src/repeat.txt",
            &FsEditParams {
                start_line: None,
                start_hash: None,
                end_line: None,
                end_hash: None,
                old_text: Some("dup\ndup"),
                new_text: "",
                replace_all: true,
            },
        )
        .unwrap();
        assert_eq!(res_fuzzy_overlap.mode_used, "fuzzy");
        assert_eq!(res_fuzzy_overlap.replacements, 1);
        assert_eq!(read_contained_file(&ws, "src/repeat.txt").unwrap(), "  dup\n");

        // 4. Sensitive path check covers `.envrc` as well as `.env` and `.env.production`.
        assert!(is_sensitive_workspace_path(".envrc"));
        assert!(is_sensitive_workspace_path("config/.envrc"));
        assert!(is_sensitive_workspace_path(".env.production"));

        // 5. list_contained_dir reports truncated=true when limit is reached on a directory entry with children.
        write_contained_file(&ws, "README.md", "# Readme\n").unwrap();
        let (_, entries, truncated) = list_contained_dir(&ws, None, 3, false, 2).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            truncated,
            "list_contained_dir must report truncated=true when children inside src/ were omitted due to limit"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn digest_fields_is_collision_free_and_binds_optional_distinctions() {
        // Delimiter injection ("a|b", "c") vs ("a", "b|c") must produce distinct digests.
        assert_ne!(
            digest_fields(&["job.start", "a|b", "c"]),
            digest_fields(&["job.start", "a", "b|c"]),
        );
        // None vs Some("") must produce distinct encodings.
        assert_ne!(opt_str_field(None), opt_str_field(Some("")));
        assert_ne!(opt_bool_field(None), opt_bool_field(Some(false)));
        // Changing allow_sensitive or sandbox flips the digest.
        let d1 = digest_fields(&[
            "job.start",
            "echo hi",
            &opt_str_field(None),
            "workspace_write",
            &opt_u64_field(None),
            bool_field(false),
        ]);
        let d2 = digest_fields(&[
            "job.start",
            "echo hi",
            &opt_str_field(None),
            "workspace_write",
            &opt_u64_field(None),
            bool_field(true),
        ]);
        let d3 = digest_fields(&[
            "job.start",
            "echo hi",
            &opt_str_field(None),
            "unsandboxed",
            &opt_u64_field(None),
            bool_field(false),
        ]);
        assert_ne!(d1, d2);
        assert_ne!(d1, d3);
    }
}
