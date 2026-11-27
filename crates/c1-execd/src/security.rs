use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use c1_proto::exec::{CapabilityDenied, CapabilityKind, ExecResponse, FsListEntry, FsSearchMatch};
pub use c1_proto::ticket::{
    TicketVerifier, bool_field, digest_fields, opt_bool_field, opt_str_field, opt_u32_field,
    opt_u64_field,
};
use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fstat, mkdirat, openat, renameat, statat, unlinkat,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 2 * 1024 * 1024;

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

/// Checks whether a `fs_search` `file_pattern` glob explicitly targets sensitive secret files
/// (e.g. `.env*`, `*.env`, `*.pem`, `*.key`, `*secret*.json`, `id_rsa*`).
pub fn is_sensitive_file_pattern(pattern: &str) -> bool {
    for raw_seg in pattern.split(['/', '\\']) {
        let seg = raw_seg.trim().to_ascii_lowercase();
        if seg.is_empty() || seg == "." || seg == "*" {
            continue;
        }
        if is_sensitive_segment(&seg) {
            return true;
        }
        if seg == ".env*" || seg.starts_with(".env*") || seg == ".env?" {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    SecretPathDenied(String),
    PathForbidden(String),
    EditFailed(String),
    SearchFailed(String),
}

impl FsError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SecretPathDenied(_) => "secret_path_denied",
            Self::PathForbidden(_) => "path_forbidden",
            Self::EditFailed(_) => "edit_failed",
            Self::SearchFailed(_) => "search_failed",
        }
    }

    pub fn message(self) -> String {
        match self {
            Self::SecretPathDenied(m)
            | Self::PathForbidden(m)
            | Self::EditFailed(m)
            | Self::SearchFailed(m) => m,
        }
    }

    pub fn capability_denied(&self, target: &str, is_write: bool) -> Option<CapabilityDenied> {
        match self {
            Self::SecretPathDenied(reason) => Some(CapabilityDenied {
                kind: CapabilityKind::SecretPath,
                target: target.to_owned(),
                reason: reason.clone(),
                suggested_grant: Some("allow_sensitive".to_owned()),
            }),
            Self::PathForbidden(reason) => Some(CapabilityDenied {
                kind: if is_write {
                    CapabilityKind::FsWrite
                } else {
                    CapabilityKind::FsRead
                },
                target: target.to_owned(),
                reason: reason.clone(),
                suggested_grant: Some(format!(
                    "{}:{target}",
                    if is_write {
                        "extra_rw_mount"
                    } else {
                        "extra_ro_mount"
                    }
                )),
            }),
            Self::EditFailed(_) | Self::SearchFailed(_) => None,
        }
    }

    pub fn into_error_response(self, target: &str, is_write: bool) -> ExecResponse {
        let code = self.code().to_owned();
        let capability_denied = self.capability_denied(target, is_write);
        let message = self.message();
        ExecResponse::Error {
            code,
            message,
            capability_denied,
        }
    }
}

fn normalize_workspace_relative<'a>(
    canonical_root: &Path,
    requested: &'a str,
) -> Result<Vec<&'a std::ffi::OsStr>, FsError> {
    let req_path = Path::new(requested);
    let relative = if req_path.is_absolute() {
        req_path
            .strip_prefix(canonical_root)
            .map_err(|_| FsError::PathForbidden("path escapes workspace root".to_owned()))?
    } else {
        req_path
    };

    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FsError::PathForbidden(
                    "path traversal outside workspace is forbidden".to_owned(),
                ));
            }
        }
    }
    Ok(segments)
}

fn has_sensitive_segment(segments: &[&std::ffi::OsStr]) -> bool {
    segments
        .iter()
        .any(|seg| is_sensitive_segment(&seg.to_string_lossy()))
}

fn join_display_segments(segments: &[&std::ffi::OsStr]) -> String {
    segments
        .iter()
        .map(|s| s.to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Resolves `requested` inside `workspace_root` without allowing `..` traversal
/// or symlinks pointing outside the workspace root, and rejects sensitive workspace
/// directories unless `allow_sensitive == true`.
pub fn resolve_contained_dir(
    workspace_root: &Path,
    requested: Option<&str>,
    allow_sensitive: bool,
) -> Result<PathBuf, FsError> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| FsError::PathForbidden(format!("failed to canonicalize workspace root: {err}")))?;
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
        .map_err(|err| FsError::PathForbidden(format!("path resolution failed: {err}")))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(FsError::PathForbidden(
            "path escapes workspace root".to_owned(),
        ));
    }
    if !canonical.is_dir() {
        return Err(FsError::PathForbidden(
            "working directory is not a directory".to_owned(),
        ));
    }
    if !allow_sensitive
        && let Ok(rel_canon) = canonical.strip_prefix(&canonical_root)
    {
        let segs: Vec<&std::ffi::OsStr> = rel_canon
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        if has_sensitive_segment(&segs) {
            return Err(FsError::SecretPathDenied(format!(
                "working directory '{}' targets sensitive workspace path",
                join_display_segments(&segs)
            )));
        }
    }
    Ok(canonical)
}

/// Reads a regular file inside `workspace_root` walking each segment via `openat`
/// with `O_NOFOLLOW` so symlinks cannot escape workspace containment.
/// Independently denies sensitive secret/credential paths unless `allow_sensitive == true`.
pub fn read_contained_file(
    workspace_root: &Path,
    requested: &str,
    allow_sensitive: bool,
) -> Result<String, FsError> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| FsError::PathForbidden(format!("failed to canonicalize workspace root: {err}")))?;
    let segments = normalize_workspace_relative(&canonical_root, requested)?;
    if !allow_sensitive && has_sensitive_segment(&segments) {
        return Err(FsError::SecretPathDenied(format!(
            "access to sensitive workspace path '{}' requires explicit approval",
            join_display_segments(&segments)
        )));
    }
    let Some((leaf, dirs)) = segments.split_last() else {
        return Err(FsError::PathForbidden(
            "cannot read workspace root directory as file".to_owned(),
        ));
    };

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| FsError::PathForbidden(format!("open workspace root failed: {err}")))?;

    for seg in dirs {
        dir_fd = openat(
            &dir_fd,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            FsError::PathForbidden(format!(
                "open directory segment failed (symlinks forbidden): {err}"
            ))
        })?;
    }

    let file_fd = openat(
        &dir_fd,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        FsError::PathForbidden(format!("open file failed (symlinks forbidden): {err}"))
    })?;

    let file = File::from(file_fd);
    let metadata = file
        .metadata()
        .map_err(|err| FsError::PathForbidden(format!("stat failed: {err}")))?;
    if !metadata.is_file() {
        return Err(FsError::PathForbidden(
            "target is not a regular file".to_owned(),
        ));
    }
    if metadata.len() > MAX_READ_BYTES {
        return Err(FsError::PathForbidden(format!(
            "file exceeds {MAX_READ_BYTES} byte read limit"
        )));
    }
    let mut content = String::new();
    file.take(MAX_READ_BYTES)
        .read_to_string(&mut content)
        .map_err(|err| FsError::PathForbidden(format!("utf-8 read failed: {err}")))?;
    Ok(content)
}

/// Writes a regular file inside `workspace_root` walking each segment via `openat`
/// with `O_NOFOLLOW` so symlinks and `..` cannot escape workspace containment.
/// Also refuses direct writes inside `.git` and sensitive secret paths unless `allow_sensitive == true`.
pub fn write_contained_file(
    workspace_root: &Path,
    requested: &str,
    content: &str,
    allow_sensitive: bool,
) -> Result<u64, FsError> {
    if content.len() > MAX_WRITE_BYTES {
        return Err(FsError::PathForbidden(format!(
            "payload exceeds {MAX_WRITE_BYTES} byte write limit"
        )));
    }
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| FsError::PathForbidden(format!("failed to canonicalize workspace root: {err}")))?;
    let segments = normalize_workspace_relative(&canonical_root, requested)?;
    for seg in &segments {
        if seg.to_string_lossy().eq_ignore_ascii_case(".git") {
            return Err(FsError::PathForbidden(
                "direct writes into .git are forbidden".to_owned(),
            ));
        }
    }
    if !allow_sensitive && has_sensitive_segment(&segments) {
        return Err(FsError::SecretPathDenied(format!(
            "writing sensitive workspace path '{}' requires explicit approval",
            join_display_segments(&segments)
        )));
    }
    let Some((leaf, dirs)) = segments.split_last() else {
        return Err(FsError::PathForbidden(
            "cannot write workspace root directory as file".to_owned(),
        ));
    };

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| FsError::PathForbidden(format!("open workspace root failed: {err}")))?;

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
                    .map_err(|err| {
                        FsError::PathForbidden(format!("create directory segment failed: {err}"))
                    })?;
                dir_fd = openat(
                    &dir_fd,
                    *seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| {
                    FsError::PathForbidden(format!(
                        "open created directory segment failed: {err}"
                    ))
                })?;
            }
            Err(err) => {
                return Err(FsError::PathForbidden(format!(
                    "open directory segment failed (symlinks forbidden): {err}"
                )));
            }
        }
    }

    // Verify that if `*leaf` already exists, it is a regular file (never a symlink or directory),
    // and preserve its mode bits across atomic replacement.
    let target_mode = match statat(&dir_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(FsError::PathForbidden(
                    "open file for write failed (symlinks and non-regular files forbidden)"
                        .to_owned(),
                ));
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
            return Err(FsError::PathForbidden(format!(
                "stat target file failed: {err}"
            )));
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
    .map_err(|err| {
        FsError::PathForbidden(format!(
            "open sibling temp file for atomic write failed: {err}"
        ))
    })?;

    let mut tmp_file = File::from(tmp_fd);
    if let Err(err) = tmp_file
        .write_all(content.as_bytes())
        .and_then(|()| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(FsError::PathForbidden(format!(
            "write contained file failed: {err}"
        )));
    }
    drop(tmp_file);

    if let Err(err) = renameat(&dir_fd, &tmp_name, &dir_fd, *leaf) {
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(FsError::PathForbidden(format!(
            "atomic rename contained file failed: {err}"
        )));
    }
    let _ = File::from(dir_fd).sync_all();
    Ok(content.len() as u64)
}

#[derive(Debug)]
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
    allow_sensitive: bool,
) -> Result<FsEditOutcome, FsError> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| FsError::PathForbidden(format!("failed to canonicalize workspace root: {err}")))?;
    let segments = normalize_workspace_relative(&canonical_root, requested)?;
    if segments
        .iter()
        .any(|seg| seg.to_string_lossy().eq_ignore_ascii_case(".git"))
    {
        return Err(FsError::PathForbidden(
            "direct writes into .git are forbidden".to_owned(),
        ));
    }
    let original = read_contained_file(workspace_root, requested, allow_sensitive)?;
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
            return Err(FsError::EditFailed(
                "start_line is 1-indexed and must be >= 1".to_owned(),
            ));
        }
        let end_line = params.end_line.unwrap_or(start_line);
        if end_line < start_line {
            return Err(FsError::EditFailed(format!(
                "end_line ({end_line}) must be >= start_line ({start_line})"
            )));
        }
        let Some(raw_start_hash) = params.start_hash else {
            return Err(FsError::EditFailed(
                "hashline edit requires start_hash from fs_read".to_owned(),
            ));
        };
        let expected_start = normalize_hash_arg(raw_start_hash);
        if expected_start.is_empty() {
            return Err(FsError::EditFailed(
                "hashline edit requires non-empty start_hash".to_owned(),
            ));
        }
        let expected_end = match params.end_hash {
            Some(h) if !h.trim().is_empty() => normalize_hash_arg(h),
            _ if end_line == start_line => expected_start.clone(),
            _ => {
                return Err(FsError::EditFailed(
                    "multi-line hashline edit (end_line > start_line) requires end_hash".to_owned(),
                ));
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
            return Err(FsError::EditFailed(format!(
                "line range {start_line}..={end_line} out of bounds for {requested} (total_lines={}). Current lines:\n{preview}",
                lines.len()
            )));
        }

        let start_idx = (start_line - 1) as usize;
        let end_idx = (end_line - 1) as usize;
        let actual_start = line_hash_2char(&lines[start_idx]);
        let actual_end = line_hash_2char(&lines[end_idx]);
        if expected_start != actual_start || expected_end != actual_end {
            let preview = render_window_preview(&lines, start_idx, end_idx);
            return Err(FsError::EditFailed(format!(
                "hashline mismatch on {requested} (expected {start_line}:{expected_start}..{end_line}:{expected_end}, actual {start_line}:{actual_start}..{end_line}:{actual_end}). File changed or stale line numbers; current lines:\n{preview}"
            )));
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
        let bytes_written =
            write_contained_file(workspace_root, requested, &updated, allow_sensitive)?;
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
        return Err(FsError::EditFailed(
            "fs_edit requires either (start_line, start_hash) or old_text".to_owned(),
        ));
    };
    if raw_old_text.is_empty() {
        return Err(FsError::EditFailed(
            "old_text must not be empty".to_owned(),
        ));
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
            return Err(FsError::EditFailed(format!(
                "old_text matched {} locations in {requested}; pass start_line/start_hash or replace_all=true",
                exact_matches.len()
            )));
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
        let bytes_written =
            write_contained_file(workspace_root, requested, &updated, allow_sensitive)?;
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
        return Err(FsError::EditFailed(format!(
            "old_text not found in {requested}"
        )));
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
        return Err(FsError::EditFailed(format!(
            "old_text not found in {requested} (neither exact nor whitespace-normalized fuzzy match)"
        )));
    }
    if matched_starts.len() > 1 && !params.replace_all {
        return Err(FsError::EditFailed(format!(
            "old_text fuzzy-matched {} locations in {requested}; use hashline start_line/start_hash or replace_all=true",
            matched_starts.len()
        )));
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
    let bytes_written = write_contained_file(workspace_root, requested, &updated, allow_sensitive)?;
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
    allow_sensitive: bool,
) -> Result<(OwnedFd, String), FsError> {
    let canonical_root = std::fs::canonicalize(workspace_root)
        .map_err(|err| FsError::PathForbidden(format!("failed to canonicalize workspace root: {err}")))?;
    let raw = requested.unwrap_or(".").trim();
    let target = if raw.is_empty() { "." } else { raw };
    let segments = normalize_workspace_relative(&canonical_root, target)?;
    if !allow_sensitive && has_sensitive_segment(&segments) {
        return Err(FsError::SecretPathDenied(format!(
            "access to sensitive workspace directory '{}' requires explicit approval",
            join_display_segments(&segments)
        )));
    }

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| FsError::PathForbidden(format!("open workspace root failed: {err}")))?;

    let mut rel_parts = Vec::with_capacity(segments.len());
    for seg in segments {
        rel_parts.push(seg.to_string_lossy().into_owned());
        dir_fd = openat(
            &dir_fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            FsError::PathForbidden(format!(
                "open directory segment failed (symlinks forbidden): {err}"
            ))
        })?;
    }

    Ok((dir_fd, rel_parts.join("/")))
}

fn should_skip_dir(name: &str, include_hidden: bool) -> bool {
    if name == "."
        || name == ".."
        || name.eq_ignore_ascii_case(".git")
        || name == "node_modules"
        || name == "target"
    {
        return true;
    }
    if !include_hidden && name.starts_with('.') {
        return true;
    }
    false
}

/// Lists workspace-contained directory entries using `openat` + `OFlags::NOFOLLOW`
/// and `statat(..., AtFlags::SYMLINK_NOFOLLOW)` so symlinks are never traversed.
/// Skips sensitive entries unless `allow_sensitive == true`.
pub fn list_contained_dir(
    workspace_root: &Path,
    requested: Option<&str>,
    max_depth: u32,
    include_hidden: bool,
    limit: usize,
    allow_sensitive: bool,
) -> Result<(String, Vec<FsListEntry>, bool), FsError> {
    let (root_fd, rel_prefix) = open_contained_dir_fd(workspace_root, requested, allow_sensitive)?;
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
        allow_sensitive: bool,
        limit: usize,
        out: &mut Vec<FsListEntry>,
        truncated: &mut bool,
    ) -> Result<(), FsError> {
        let mut dir = Dir::read_from(&dir_fd)
            .map_err(|err| FsError::PathForbidden(format!("read_dir failed: {err}")))?;
        let mut child_names = Vec::new();
        for item in &mut dir {
            let Ok(entry) = item else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            if !include_hidden && !allow_sensitive && name.starts_with('.') {
                continue;
            }
            if !include_hidden && allow_sensitive && name.starts_with('.') && !is_sensitive_segment(&name) {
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
            if !allow_sensitive && is_sensitive_segment(&name) {
                continue;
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
                    if should_skip_dir(&name, include_hidden || allow_sensitive) {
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
                            allow_sensitive,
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
        allow_sensitive,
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

enum ContainedSearchTarget {
    Directory {
        fd: OwnedFd,
        rel_prefix: String,
    },
    RegularFile {
        fd: OwnedFd,
        file_name: String,
        rel_path: String,
        size: u64,
    },
}

fn open_contained_search_target(
    workspace_root: &Path,
    requested: Option<&str>,
    allow_sensitive: bool,
) -> Result<ContainedSearchTarget, FsError> {
    let canonical_root = std::fs::canonicalize(workspace_root).map_err(|err| {
        FsError::PathForbidden(format!("failed to canonicalize workspace root: {err}"))
    })?;
    let raw = requested.unwrap_or(".").trim();
    let target = if raw.is_empty() { "." } else { raw };
    let segments = normalize_workspace_relative(&canonical_root, target)?;
    if !allow_sensitive && has_sensitive_segment(&segments) {
        return Err(FsError::SecretPathDenied(format!(
            "access to sensitive workspace path '{}' requires explicit approval",
            join_display_segments(&segments)
        )));
    }

    let mut dir_fd = openat(
        rustix::fs::CWD,
        &canonical_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| FsError::PathForbidden(format!("open workspace root failed: {err}")))?;

    if segments.is_empty() {
        return Ok(ContainedSearchTarget::Directory {
            fd: dir_fd,
            rel_prefix: String::new(),
        });
    }

    let (parent_segs, last_seg) = (&segments[..segments.len() - 1], segments[segments.len() - 1]);
    let mut rel_parts = Vec::with_capacity(segments.len());
    for &seg in parent_segs {
        rel_parts.push(seg.to_string_lossy().into_owned());
        dir_fd = openat(
            &dir_fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            FsError::PathForbidden(format!(
                "open directory segment failed (symlinks forbidden): {err}"
            ))
        })?;
    }

    let last_name = last_seg.to_string_lossy().into_owned();
    rel_parts.push(last_name.clone());
    let rel_path = rel_parts.join("/");

    let st = statat(&dir_fd, last_seg, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
        FsError::PathForbidden(format!(
            "stat search target failed (symlinks forbidden): {err}"
        ))
    })?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => {
            let sub_fd = openat(
                &dir_fd,
                last_seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| {
                FsError::PathForbidden(format!(
                    "open directory segment failed (symlinks forbidden): {err}"
                ))
            })?;
            Ok(ContainedSearchTarget::Directory {
                fd: sub_fd,
                rel_prefix: rel_path,
            })
        }
        FileType::RegularFile => {
            let file_fd = openat(
                &dir_fd,
                last_seg,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| {
                FsError::PathForbidden(format!(
                    "open file target failed (symlinks forbidden): {err}"
                ))
            })?;
            let fd_st = fstat(&file_fd)
                .map_err(|err| FsError::SearchFailed(format!("fstat failed: {err}")))?;
            if FileType::from_raw_mode(fd_st.st_mode) != FileType::RegularFile {
                return Err(FsError::PathForbidden(
                    "search target is not a regular file or directory".to_owned(),
                ));
            }
            Ok(ContainedSearchTarget::RegularFile {
                fd: file_fd,
                file_name: last_name,
                rel_path,
                size: fd_st.st_size.max(0) as u64,
            })
        }
        _ => Err(FsError::PathForbidden(
            "search target must be a regular file or directory (symlinks forbidden)".to_owned(),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn search_file_fd(
    file_fd: OwnedFd,
    file_name: &str,
    rel_path: &str,
    size: u64,
    needle: &str,
    case_sensitive: bool,
    file_pattern: Option<&str>,
    limit: usize,
    out: &mut Vec<FsSearchMatch>,
    truncated: &mut bool,
) {
    if let Some(pat) = file_pattern
        && !matches_file_pattern(file_name, rel_path, pat)
    {
        return;
    }
    if size == 0 || size > MAX_READ_BYTES {
        return;
    }
    let file = File::from(file_fd);
    let mut content = String::new();
    if file
        .take(MAX_READ_BYTES)
        .read_to_string(&mut content)
        .is_err()
    {
        return;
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
                return;
            }
            out.push(FsSearchMatch {
                path: rel_path.to_owned(),
                line: (idx + 1) as u64,
                hash: line_hash_2char(line),
                text: line.chars().take(300).collect(),
            });
        }
    }
}

/// Searches contained workspace files (directory subtree or single regular file) for `query`
/// using `openat` + `OFlags::NOFOLLOW`, returning `<path>:<line>:<2-char-hash>| <text>` matches
/// while skipping sensitive files and symlinks unless `allow_sensitive == true`.
pub fn search_contained_files(
    workspace_root: &Path,
    requested: Option<&str>,
    query: &str,
    case_sensitive: bool,
    file_pattern: Option<&str>,
    limit: usize,
    allow_sensitive: bool,
) -> Result<(Vec<FsSearchMatch>, bool), FsError> {
    if query.is_empty() {
        return Err(FsError::SearchFailed(
            "search query must not be empty".to_owned(),
        ));
    }
    if !allow_sensitive
        && let Some(pat) = file_pattern
        && is_sensitive_file_pattern(pat)
    {
        return Err(FsError::SecretPathDenied(format!(
            "searching sensitive file pattern '{pat}' requires explicit approval"
        )));
    }
    let target = open_contained_search_target(workspace_root, requested, allow_sensitive)?;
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
        allow_sensitive: bool,
        limit: usize,
        out: &mut Vec<FsSearchMatch>,
        truncated: &mut bool,
    ) -> Result<(), FsError> {
        let mut dir = Dir::read_from(&dir_fd)
            .map_err(|err| FsError::SearchFailed(format!("read_dir failed: {err}")))?;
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
            if !allow_sensitive && is_sensitive_segment(&name) {
                continue;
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
                    let size = st.st_size.max(0) as u64;
                    let Ok(file_fd) = openat(
                        &dir_fd,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) else {
                        continue;
                    };
                    search_file_fd(
                        file_fd,
                        &name,
                        &rel_path,
                        size,
                        needle,
                        case_sensitive,
                        file_pattern,
                        limit,
                        out,
                        truncated,
                    );
                }
                FileType::Directory => {
                    if should_skip_dir(&name, allow_sensitive) || depth >= 8 {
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
                            allow_sensitive,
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

    match target {
        ContainedSearchTarget::Directory { fd, rel_prefix } => {
            search_dir(
                fd,
                &rel_prefix,
                1,
                &needle,
                case_sensitive,
                file_pattern,
                allow_sensitive,
                bounded_limit,
                &mut matches,
                &mut truncated,
            )?;
        }
        ContainedSearchTarget::RegularFile {
            fd,
            file_name,
            rel_path,
            size,
        } => {
            search_file_fd(
                fd,
                &file_name,
                &rel_path,
                size,
                &needle,
                case_sensitive,
                file_pattern,
                bounded_limit,
                &mut matches,
                &mut truncated,
            );
        }
    }
    Ok((matches, truncated))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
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

        assert_eq!(read_contained_file(&ws, "ok.txt", false).unwrap(), "hello");
        assert!(read_contained_file(&ws, "../secret.txt", false).is_err());
        assert!(read_contained_file(&ws, "escape-link", false).is_err());
        assert!(resolve_contained_dir(&ws, Some(".."), false).is_err());

        assert_eq!(
            write_contained_file(&ws, "docs/GLOSSARY.md", "# Glossary\n", false).unwrap(),
            11
        );
        assert_eq!(
            read_contained_file(&ws, "docs/GLOSSARY.md", false).unwrap(),
            "# Glossary\n"
        );
        assert!(write_contained_file(&ws, "../escape.txt", "nope", false).is_err());
        assert!(write_contained_file(&ws, "escape-link", "nope", false).is_err());
        assert!(write_contained_file(&ws, ".git/config", "nope", false).is_err());
        assert!(write_contained_file(&ws, ".GIT/config", "nope", false).is_err());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "top-secret");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hashline_read_edit_and_list_search_containment() {
        let base = std::env::temp_dir().join(format!("c1-aci-test-{}", uuid::Uuid::new_v4()));
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        let initial = "fn alpha() {\n    println!(\"old\");\n}\nfn beta() {}\n";
        write_contained_file(&ws, "src/lib.rs", initial, false).unwrap();
        std::fs::write(ws.join(".env.local"), "SECRET_TOKEN=shh\n").unwrap();

        let raw_read = read_contained_file(&ws, "src/lib.rs", false).unwrap();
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
            false,
        );
        assert!(mismatch.is_err());
        assert_eq!(read_contained_file(&ws, "src/lib.rs", false).unwrap(), initial);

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
            false,
        )
        .unwrap();
        assert_eq!(edited.mode_used, "hashline");
        assert_eq!(edited.replacements, 1);
        assert!(
            read_contained_file(&ws, "src/lib.rs", false)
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
            false,
        )
        .unwrap();
        assert_eq!(fuzzy.mode_used, "fuzzy");
        assert!(
            read_contained_file(&ws, "src/lib.rs", false)
                .unwrap()
                .contains("println!(\"fuzzy_ok\");")
        );

        // 4. List & Search (must skip .env.local when allow_sensitive=false).
        let (_, entries, list_trunc) = list_contained_dir(&ws, None, 3, false, 100, false).unwrap();
        assert!(!list_trunc);
        assert!(entries.iter().any(|e| e.path == "src/lib.rs" && e.kind == "file"));
        assert!(!entries.iter().any(|e| e.path.contains(".env")));

        let (_, hidden_entries, _) = list_contained_dir(&ws, None, 3, true, 100, false).unwrap();
        assert!(
            !hidden_entries.iter().any(|e| e.path.contains(".env")),
            "fs_list with include_hidden=true must still hide sensitive files unless allow_sensitive=true"
        );

        let (matches, search_trunc) =
            search_contained_files(&ws, None, "fuzzy_ok", false, Some("*.rs"), 50, false).unwrap();
        assert!(!search_trunc);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "src/lib.rs");
        assert_eq!(matches[0].line, 2);
        assert_eq!(matches[0].hash, line_hash_2char("    println!(\"fuzzy_ok\");"));

        let (secret_matches, _) =
            search_contained_files(&ws, None, "SECRET_TOKEN", false, None, 50, false).unwrap();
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
        write_contained_file(&ws, "src/crlf.ts", crlf_no_eof, false).unwrap();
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
            false,
        )
        .unwrap();
        assert_eq!(res_hashline.mode_used, "hashline");
        assert_eq!(
            read_contained_file(&ws, "src/crlf.ts", false).unwrap(),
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
            false,
        )
        .unwrap();
        assert_eq!(res_exact_crlf.mode_used, "exact");
        assert_eq!(
            read_contained_file(&ws, "src/crlf.ts", false).unwrap(),
            "const a: u32 = 1;\r\nconst b_merged: u32 = 45;\r\nconst c1: u32 = 30;\r\nconst d: u32 = 4;"
        );

        // 3. Overlapping multi-line fuzzy match with replace_all=true and empty/shrinking replacement must never panic.
        write_contained_file(&ws, "src/repeat.txt", "  dup\n  dup\n  dup\n", false).unwrap();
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
            false,
        )
        .unwrap();
        assert_eq!(res_fuzzy_overlap.mode_used, "fuzzy");
        assert_eq!(res_fuzzy_overlap.replacements, 1);
        assert_eq!(read_contained_file(&ws, "src/repeat.txt", false).unwrap(), "  dup\n");

        // 4. Sensitive path check covers `.envrc` as well as `.env` and `.env.production`.
        assert!(is_sensitive_workspace_path(".envrc"));
        assert!(is_sensitive_workspace_path("config/.envrc"));
        assert!(is_sensitive_workspace_path(".env.production"));

        // 5. list_contained_dir reports truncated=true when limit is reached on a directory entry with children.
        write_contained_file(&ws, "README.md", "# Readme\n", false).unwrap();
        let (_, entries, truncated) = list_contained_dir(&ws, None, 3, false, 2, false).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            truncated,
            "list_contained_dir must report truncated=true when children inside src/ were omitted due to limit"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dual_layer_secret_denylist_blocks_secrets_honors_allow_sensitive_and_ignores_workspace_ancestors() {
        // Put the workspace inside an ancestor directory containing "secret" and "credentials"
        // to prove ancestor path segments never false-positive.
        let base = std::env::temp_dir().join(format!(
            "c1-secret-credentials-ancestor-{}",
            uuid::Uuid::new_v4()
        ));
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("core/src")).unwrap();
        std::fs::create_dir_all(ws.join(".secrets")).unwrap();
        std::fs::write(ws.join("core/src/credentials.ts"), "export const ok = 1;\n").unwrap();
        std::fs::write(ws.join(".env.example"), "API_KEY=changeme\n").unwrap();
        std::fs::write(ws.join(".env.sample"), "API_KEY=sample\n").unwrap();
        std::fs::write(ws.join("prod.env"), "LIVE=1\n").unwrap();
        std::fs::write(ws.join(".npmrc"), "//registry.npmjs.org/:_authToken=x\n").unwrap();
        std::fs::write(ws.join("gcp-credentials.json"), "{\"type\":\"service_account\"}\n").unwrap();
        std::fs::write(ws.join(".secrets/db.conf"), "pw=123\n").unwrap();

        let canonical_ws = std::fs::canonicalize(&ws).unwrap();

        // Source files like core/src/credentials.ts stay readable (relative AND absolute under ws).
        assert!(read_contained_file(&ws, "core/src/credentials.ts", false).is_ok());
        assert!(
            read_contained_file(
                &ws,
                &canonical_ws.join("core/src/credentials.ts").to_string_lossy(),
                false
            )
            .is_ok()
        );

        // Sensitive files must fail with SecretPathDenied when allow_sensitive=false.
        for path in [
            ".env.example",
            ".env.sample",
            "prod.env",
            ".npmrc",
            "gcp-credentials.json",
            ".secrets/db.conf",
        ] {
            let r = read_contained_file(&ws, path, false).unwrap_err();
            assert_eq!(r.code(), "secret_path_denied", "read {path}");
            let w = write_contained_file(&ws, path, "x", false).unwrap_err();
            assert_eq!(w.code(), "secret_path_denied", "write {path}");
            let e = edit_contained_file(
                &ws,
                path,
                &FsEditParams {
                    start_line: None,
                    start_hash: None,
                    end_line: None,
                    end_hash: None,
                    old_text: Some("a"),
                    new_text: "b",
                    replace_all: false,
                },
                false,
            )
            .unwrap_err();
            assert_eq!(e.code(), "secret_path_denied", "edit {path}");
        }

        // fs_list / fs_search / cwd targeting sensitive dir or pattern fail with SecretPathDenied.
        assert_eq!(
            resolve_contained_dir(&ws, Some(".secrets"), false)
                .unwrap_err()
                .code(),
            "secret_path_denied"
        );
        assert!(resolve_contained_dir(&ws, None, false).is_ok());
        assert!(resolve_contained_dir(&ws, Some(".secrets"), true).is_ok());
        assert_eq!(
            list_contained_dir(&ws, Some(".secrets"), 2, true, 50, false)
                .unwrap_err()
                .code(),
            "secret_path_denied"
        );
        assert_eq!(
            search_contained_files(&ws, Some(".secrets"), "pw", false, None, 50, false)
                .unwrap_err()
                .code(),
            "secret_path_denied"
        );
        assert_eq!(
            search_contained_files(&ws, None, "API_KEY", false, Some(".env*"), 50, false)
                .unwrap_err()
                .code(),
            "secret_path_denied"
        );

        // When explicitly authorized (allow_sensitive=true), all 5 ops succeed!
        assert!(read_contained_file(&ws, ".env.example", true).unwrap().contains("changeme"));
        write_contained_file(&ws, ".env.example", "API_KEY=updated\n", true).unwrap();
        let edited = edit_contained_file(
            &ws,
            ".env.example",
            &FsEditParams {
                start_line: None,
                start_hash: None,
                end_line: None,
                end_hash: None,
                old_text: Some("updated"),
                new_text: "edited",
                replace_all: false,
            },
            true,
        )
        .unwrap();
        assert_eq!(edited.replacements, 1);
        let (_, sec_list, _) = list_contained_dir(&ws, Some(".secrets"), 2, true, 50, true).unwrap();
        assert!(sec_list.iter().any(|e| e.path == ".secrets/db.conf"));
        let (sec_hits, _) =
            search_contained_files(&ws, None, "edited", false, Some(".env*"), 50, true).unwrap();
        assert!(sec_hits.iter().any(|m| m.path == ".env.example"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn fs_search_accepts_single_regular_file_while_blocking_symlinks_and_secrets() {
        let base = std::env::temp_dir().join(format!("c1-fs-search-file-{}", Uuid::new_v4()));
        let ws = base.join("ws");
        std::fs::create_dir_all(ws.join("services")).unwrap();
        std::fs::write(
            ws.join("services/router.py"),
            "alpha = 1\ntenant = headers.get('X-Tenant-Id')\nTenant = 2\n",
        )
        .unwrap();
        std::fs::write(ws.join(".env"), "API_KEY=secret-value\n").unwrap();
        std::os::unix::fs::symlink(ws.join("services/router.py"), ws.join("router_link.py"))
            .unwrap();

        let (hits, truncated) = search_contained_files(
            &ws,
            Some("services/router.py"),
            "tenant",
            false,
            None,
            10,
            false,
        )
        .unwrap();
        assert!(!truncated);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, "services/router.py");
        assert_eq!(hits[0].line, 2);
        assert_eq!(hits[1].line, 3);

        // Case-sensitive and limit/truncation apply to single-file targets too.
        let (cs_hits, cs_trunc) = search_contained_files(
            &ws,
            Some("services/router.py"),
            "Tenant",
            true,
            None,
            1,
            false,
        )
        .unwrap();
        assert!(cs_trunc);
        assert_eq!(cs_hits.len(), 1);
        assert_eq!(cs_hits[0].line, 2);

        // Sensitive single file must fail closed when allow_sensitive == false.
        let secret_err =
            search_contained_files(&ws, Some(".env"), "API_KEY", false, None, 10, false)
                .unwrap_err();
        assert_eq!(secret_err.code(), "secret_path_denied");

        // Symlink targeting a regular file must be rejected.
        let sym_err = search_contained_files(
            &ws,
            Some("router_link.py"),
            "tenant",
            false,
            None,
            10,
            false,
        )
        .unwrap_err();
        assert_eq!(sym_err.code(), "path_forbidden");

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

    #[test]
    fn sensitive_segment_and_file_pattern_cover_every_extension_and_glob() {
        for seg in [
            ".env",
            ".env.local",
            ".envrc",
            "prod.env",
            "cert.pem",
            "priv.key",
            "bundle.p12",
            "cert.pfx",
            ".npmrc",
            ".netrc",
            ".pypirc",
            ".ssh",
            ".secrets",
            "id_rsa",
            "id_ed25519",
            "credentials",
            "secrets",
            "my-secret.toml",
            "aws_credentials.json",
        ] {
            assert!(is_sensitive_segment(seg), "expected sensitive: {seg}");
        }
        for seg in ["", ".", "src", "main.rs", "credentials.ts", "secret_helper.rs"] {
            assert!(!is_sensitive_segment(seg), "expected safe: {seg}");
        }

        for pat in ["**/.env*", ".env*", ".env*local", ".env?", "*.env", "keys/*.pem", "dir/.env.prod"] {
            assert!(is_sensitive_file_pattern(pat), "expected sensitive pattern: {pat}");
        }
        for pat in ["", ".", "*", "./src/*.rs", "src/**/*.toml"] {
            assert!(!is_sensitive_file_pattern(pat), "expected safe pattern: {pat}");
        }
    }
}
