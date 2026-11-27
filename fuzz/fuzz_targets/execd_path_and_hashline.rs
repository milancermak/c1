#![no_main]

use std::path::Path;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use c1_cored::security as core_sec;
use c1_execd::security as exec_sec;
use libfuzzer_sys::fuzz_target;
use tempfile::TempDir;

#[derive(Debug, Arbitrary)]
struct FsFuzzInput {
    segment: String,
    file_pattern: String,
    req_path: String,
    content: String,
    offset: Option<u8>,
    limit: Option<u8>,
    hashline: bool,
    start_line: Option<u8>,
    end_line: Option<u8>,
    start_hash: Option<String>,
    end_hash: Option<String>,
    old_text: Option<String>,
    new_text: String,
    replace_all: bool,
}

struct FuzzWorkspace {
    _dir: TempDir,
    ws: std::path::PathBuf,
}

fn workspace() -> &'static Path {
    static WS: OnceLock<FuzzWorkspace> = OnceLock::new();
    &WS.get_or_init(|| {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(ws.join(".git")).expect("create .git");
        std::fs::write(ws.join(".env"), "SECRET_KEY=top-secret\n").expect("write .env");
        std::fs::write(ws.join(".git/config"), "[core]\n\trepositoryformatversion = 0\n")
            .expect("write .git/config");
        std::fs::write(dir.path().join("outside.txt"), "outside-secret\n")
            .expect("write outside");
        std::fs::write(ws.join("target.txt"), "alpha\nbeta\ngamma\n").expect("write target");
        FuzzWorkspace { _dir: dir, ws }
    })
    .ws
}

fuzz_target!(|input: FsFuzzInput| {
    // 1. Differential security oracle: Core and Executor MUST agree on sensitive segments & patterns.
    assert_eq!(
        core_sec::is_sensitive_segment(&input.segment),
        exec_sec::is_sensitive_segment(&input.segment),
        "Core/Executor disagreement on is_sensitive_segment({:?})",
        input.segment
    );
    assert_eq!(
        core_sec::is_sensitive_file_pattern(&input.file_pattern),
        exec_sec::is_sensitive_file_pattern(&input.file_pattern),
        "Core/Executor disagreement on is_sensitive_file_pattern({:?})",
        input.file_pattern
    );

    let _ = core_sec::normalize_workspace_relative_segments(&input.req_path, Some("/ws"));
    let _ = core_sec::is_sensitive_workspace_path(&input.req_path, Some("/ws"));
    let _ = exec_sec::is_sensitive_workspace_path(&input.req_path);

    // 2. Hashline slicing must never panic on any UTF-8/CRLF/offset/limit combination.
    let _ = exec_sec::line_hash_2char(&input.segment);
    let slice = exec_sec::format_hashline_slice(
        &input.content,
        input.offset.map(u64::from),
        input.limit.map(u64::from),
        input.hashline,
    );
    if slice.total_lines == 0 {
        assert_eq!(slice.start_line, 0);
        assert_eq!(slice.end_line, 0);
    }

    // 3. Path containment & sensitive-file fail-closed checks on real workspace.
    let ws = workspace();
    if let Ok(read_back) = exec_sec::read_contained_file(ws, &input.req_path, false) {
        assert!(
            !read_back.contains("outside-secret"),
            "escaped workspace via path {:?}",
            input.req_path
        );
        assert!(
            !read_back.contains("top-secret"),
            "leaked .env with allow_sensitive=false via path {:?}",
            input.req_path
        );
    }

    // Direct writes into .git must ALWAYS fail even with allow_sensitive=true.
    let git_path = format!(".git/{}", input.segment.replace('/', ""));
    let _ = exec_sec::write_contained_file(ws, &git_path, "pwned", true).map(|_| {
        panic!("write into .git succeeded for path {:?}", git_path);
    });

    // 4. Hashline / fuzzy edit parser & applicator on controlled target file.
    if input.content.len() <= 4096 && input.new_text.len() <= 4096 {
        let _ = std::fs::write(ws.join("target.txt"), &input.content);
        let params = exec_sec::FsEditParams {
            start_line: input.start_line.map(u64::from),
            start_hash: input.start_hash.as_deref(),
            end_line: input.end_line.map(u64::from),
            end_hash: input.end_hash.as_deref(),
            old_text: input.old_text.as_deref(),
            new_text: &input.new_text,
            replace_all: input.replace_all,
        };
        let _ = exec_sec::edit_contained_file(ws, "target.txt", &params, false);
    }
});
