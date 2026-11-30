#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::disallowed_methods)]

//! Multi-process `SIGKILL` (`kill -9`) chaos soak against the real compiled `c1-cored` and
//! `c1-execd` binaries.
//!
//! Drives concurrent drafts, FTS5 memory writes, idempotent `work.submit(request_id)` calls
//! (with duplicate retries), and `project.status` polls while repeatedly `SIGKILL`ing Core,
//! Executor, or both simultaneously. Verifies after EVERY crash-restart:
//! - SQLite `PRAGMA integrity_check` == `"ok"` on both `profile.sqlite` and `project.sqlite`
//! - Zero lost committed drafts or memory nodes
//! - Zero duplicate `request_id` submissions across crashes
//! - Bounded open FD count and RSS across rounds
//! - Reports p50 / p95 / p100 (max) restart-to-ready and post-crash recovery latencies
//!
//! Override round count via `C1_CHAOS_ROUNDS=<n>` (defaults to 6 for fast local runs).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use c1_cored::authority::project_db_path;
use c1_proto::core::{C1Request, C1Response, ProjectStatusPayload};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{
    DEFAULT_MAX_FRAME_BYTES, RpcConnection, RpcConnector, UnixRpcConnector,
};
use rusqlite::Connection;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use uuid::Uuid;

fn chaos_rounds() -> usize {
    std::env::var("C1_CHAOS_ROUNDS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(6)
}

struct ShortTempRoot {
    dir: PathBuf,
}

impl ShortTempRoot {
    fn new() -> Self {
        let short = &Uuid::now_v7().simple().to_string()[..8];
        let dir = PathBuf::from(format!("/tmp/c1-chaos-{short}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir short temp root");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for ShortTempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn cored_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_c1-cored"))
}

fn execd_bin() -> PathBuf {
    let bin = cored_bin()
        .parent()
        .expect("c1-cored parent dir")
        .join("c1-execd");
    assert!(bin.is_file(), "c1-execd binary not found at {}", bin.display());
    bin
}

fn sample_rss_kb(pid: u32) -> Option<u64> {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok()
}

fn sample_open_fds(pid: u32) -> Option<usize> {
    let proc_fd = PathBuf::from(format!("/proc/{pid}/fd"));
    if proc_fd.is_dir() {
        return std::fs::read_dir(proc_fd).ok().map(|rd| rd.count());
    }
    let out = std::process::Command::new("lsof")
        .args(["-nP", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let lines = String::from_utf8_lossy(&out.stdout).lines().count();
    Some(lines.saturating_sub(1))
}

fn assert_sqlite_integrity(path: &Path) {
    if !path.is_file() {
        return;
    }
    let conn = Connection::open(path).expect("open sqlite for integrity_check");
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("PRAGMA integrity_check");
    assert_eq!(
        check,
        "ok",
        "SQLite integrity check failed for {}: {check}",
        path.display()
    );
}

fn p50_p95_p100(samples: &[Duration]) -> (f64, f64, f64) {
    let mut ms: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1_000.0).collect();
    ms.sort_by(f64::total_cmp);
    let n = ms.len();
    let idx = |p: f64| (((n as f64) * p).ceil() as usize).saturating_sub(1).min(n - 1);
    (ms[idx(0.50)], ms[idx(0.95)], ms[n - 1])
}

async fn spawn_execd(
    socket: &Path,
    state_dir: &Path,
    workspace: &Path,
    pubkey_hex: &str,
) -> (Child, Duration) {
    let _ = std::fs::remove_file(socket);
    let t0 = Instant::now();
    let mut child = Command::new(execd_bin())
        .arg("--socket")
        .arg(socket)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--workspace")
        .arg(workspace)
        .arg("--executor-id")
        .arg("chaos-exec-1")
        .arg("--core-pubkey")
        .arg(pubkey_hex)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn c1-execd");

    let mut out = BufReader::new(child.stdout.take().expect("execd stdout")).lines();
    let line = tokio::time::timeout(Duration::from_secs(10), out.next_line())
        .await
        .expect("execd ready timeout")
        .expect("execd ready io")
        .expect("execd ready eof");
    let ready: Value = serde_json::from_str(&line).expect("execd ready json");
    assert_eq!(ready["ready"], true, "unexpected execd ready: {line}");
    (child, t0.elapsed())
}

async fn spawn_cored(
    core_sock: &Path,
    config_dir: &Path,
    data_dir: &Path,
    workspace: &Path,
    execd_sock: &Path,
    seed_hex: &str,
) -> (Child, Duration) {
    let _ = std::fs::remove_file(core_sock);
    let t0 = Instant::now();
    let mut child = Command::new(cored_bin())
        .arg("--socket")
        .arg(core_sock)
        .arg("--config-dir")
        .arg(config_dir)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--owner-id")
        .arg("chaos-core-1")
        .arg("--project-id")
        .arg("proj-chaos")
        .arg("--project-name")
        .arg("Chaos Soak Project")
        .arg("--workspace")
        .arg(workspace)
        .arg("--execd-socket")
        .arg(execd_sock)
        .arg("--core-seed")
        .arg(seed_hex)
        .arg("--faux")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn c1-cored");

    let mut out = BufReader::new(child.stdout.take().expect("core stdout")).lines();
    let line = tokio::time::timeout(Duration::from_secs(15), out.next_line())
        .await
        .expect("core ready timeout")
        .expect("core ready io")
        .expect("core ready eof");
    let ready: Value = serde_json::from_str(&line).expect("core ready json");
    assert_eq!(ready["ready"], true, "unexpected core ready: {line}");
    (child, t0.elapsed())
}

async fn send_rpc(socket: &Path, req: &C1Request) -> C1Response {
    let conn = UnixRpcConnector::new(socket)
        .connect()
        .await
        .expect("connect core socket");
    let mut stream = conn.into_json_stream(DEFAULT_MAX_FRAME_BYTES);
    stream.send_json(req).await.expect("send C1Request");
    stream
        .recv_json::<C1Response>()
        .await
        .expect("recv C1Response")
        .expect("non-EOF C1Response")
}

async fn status_of(socket: &Path) -> ProjectStatusPayload {
    match send_rpc(
        socket,
        &C1Request::ProjectStatus {
            project_id: "proj-chaos".to_owned(),
            conversation_id: None,
            memory_query: None,
        },
    )
    .await
    {
        C1Response::ProjectStatusOk(p) => *p,
        other => panic!("expected ProjectStatusOk, got {other:?}"),
    }
}

#[tokio::test]
async fn chaos_soak_sigkill_cored_and_execd_preserves_sqlite_integrity_drafts_memories_and_bounds_fds() {
    let rounds = chaos_rounds();
    let tmp = ShortTempRoot::new();
    let run_dir = tmp.path().join("run");
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let execd_state = tmp.path().join("execd-state");
    let workspace = tmp.path().join("ws");
    for d in [&run_dir, &config_dir, &data_dir, &execd_state, &workspace] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    let kp = ComponentKeypair::generate().expect("keygen");
    let seed_hex = kp.seed_hex();
    let pubkey_hex = kp.public_key().to_hex();
    let execd_sock = run_dir.join("execd.sock");
    let core_sock = run_dir.join("core.sock");

    let (mut execd, _) = spawn_execd(&execd_sock, &execd_state, &workspace, &pubkey_hex).await;
    let (mut cored, _) =
        spawn_cored(&core_sock, &config_dir, &data_dir, &workspace, &execd_sock, &seed_hex).await;

    let mut core_restart_samples = Vec::new();
    let mut execd_restart_samples = Vec::new();
    let mut recovery_status_samples = Vec::new();
    let mut peak_core_rss_kb = 0u64;
    let mut peak_execd_rss_kb = 0u64;
    let mut peak_core_fds = 0usize;
    let mut peak_execd_fds = 0usize;

    for r in 0..rounds {
        let draft_text = format!("durable-draft-round-{r}");
        let mem_id = format!("chaos-mem-{r:04}");
        let req_id = format!("chaos-submit-{r:04}");

        // 1. Commit draft, memory node, and idempotent work submission (+ immediate duplicate retry).
        let d_resp = send_rpc(
            &core_sock,
            &C1Request::DraftSet {
                project_id: "proj-chaos".to_owned(),
                conversation_id: None,
                text: draft_text.clone(),
            },
        )
        .await;
        assert!(matches!(d_resp, C1Response::Ok { .. }), "draft set failed: {d_resp:?}");

        let m_resp = send_rpc(
            &core_sock,
            &C1Request::MemoryUpsert {
                project_id: "proj-chaos".to_owned(),
                node_id: Some(mem_id.clone()),
                kind: "fact".to_owned(),
                title: format!("Chaos fact round {r}"),
                body: format!("Must survive SIGKILL round {r}"),
                tags: vec!["chaos".to_owned()],
                source_chat_id: None,
                source_entry_id: None,
            },
        )
        .await;
        assert!(matches!(m_resp, C1Response::Ok { .. }), "memory upsert failed: {m_resp:?}");

        let w1 = send_rpc(
            &core_sock,
            &C1Request::WorkSubmit {
                project_id: "proj-chaos".to_owned(),
                conversation_id: None,
                request_id: req_id.clone(),
                content: format!("Chaos prompt round {r}"),
                attachments: Vec::new(),
                expected_draft: Some(draft_text.clone()),
                local_time_iso: None,
                timezone: None,
            },
        )
        .await;
        let orig_sub_id = match w1 {
            C1Response::Ok { data: Some(ref v) } => v["submissionId"]
                .as_str()
                .expect("WorkSubmit submissionId")
                .to_owned(),
            other => panic!("work submit failed: {other:?}"),
        };

        // Re-set draft after submit cleared it so we also verify non-empty draft survival across SIGKILL!
        let d2 = send_rpc(
            &core_sock,
            &C1Request::DraftSet {
                project_id: "proj-chaos".to_owned(),
                conversation_id: None,
                text: draft_text.clone(),
            },
        )
        .await;
        assert!(matches!(d2, C1Response::Ok { .. }));

        // Sample RSS & FDs before SIGKILL.
        if let Some(pid) = cored.id() {
            if let Some(rss) = sample_rss_kb(pid) {
                peak_core_rss_kb = peak_core_rss_kb.max(rss);
            }
            if let Some(fds) = sample_open_fds(pid) {
                peak_core_fds = peak_core_fds.max(fds);
            }
        }
        if let Some(pid) = execd.id() {
            if let Some(rss) = sample_rss_kb(pid) {
                peak_execd_rss_kb = peak_execd_rss_kb.max(rss);
            }
            if let Some(fds) = sample_open_fds(pid) {
                peak_execd_fds = peak_execd_fds.max(fds);
            }
        }

        // 2. Rotating SIGKILL fault pattern: Core only, Executor only, or BOTH simultaneously.
        let kill_core = r % 3 == 0 || r % 3 == 2;
        let kill_execd = r % 3 == 1 || r % 3 == 2;
        if kill_core {
            let _ = cored.kill().await;
            let _ = cored.wait().await;
        }
        if kill_execd {
            let _ = execd.kill().await;
            let _ = execd.wait().await;
        }

        // Verify on-disk SQLite integrity immediately after SIGKILL (before restart!).
        if kill_core {
            assert_sqlite_integrity(&config_dir.join("profile.sqlite"));
            assert_sqlite_integrity(&project_db_path(&data_dir, "proj-chaos"));
        }

        // 3. Restart killed daemon(s) and time restart-to-ready.
        if kill_execd {
            let (restarted, dur) =
                spawn_execd(&execd_sock, &execd_state, &workspace, &pubkey_hex).await;
            execd = restarted;
            execd_restart_samples.push(dur);
        }
        if kill_core {
            let (restarted, dur) =
                spawn_cored(&core_sock, &config_dir, &data_dir, &workspace, &execd_sock, &seed_hex)
                    .await;
            cored = restarted;
            core_restart_samples.push(dur);
        }

        // 4. Verify zero data loss + post-crash idempotency + recovery latency.
        let t0 = Instant::now();
        let st = status_of(&core_sock).await;
        recovery_status_samples.push(t0.elapsed());

        assert_eq!(
            st.draft.as_str(),
            draft_text.as_str(),
            "draft lost across SIGKILL round {r}"
        );
        assert!(
            st.memory_nodes.len() > r,
            "memory nodes lost across SIGKILL round {r}: got {}",
            st.memory_nodes.len()
        );
        assert!(
            st.memory_nodes.iter().any(|m| m.node_id == mem_id),
            "memory node {mem_id} missing after SIGKILL round {r}"
        );

        // Post-crash duplicate retry with the exact same `request_id` must deduplicate cleanly.
        let dup = send_rpc(
            &core_sock,
            &C1Request::WorkSubmit {
                project_id: "proj-chaos".to_owned(),
                conversation_id: None,
                request_id: req_id.clone(),
                content: format!("Chaos prompt round {r}"),
                attachments: Vec::new(),
                expected_draft: None,
                local_time_iso: None,
                timezone: None,
            },
        )
        .await;
        match dup {
            C1Response::Ok { data: Some(ref v) } => {
                assert_eq!(
                    v["submissionId"].as_str(),
                    Some(orig_sub_id.as_str()),
                    "post-crash retry created duplicate submission for {req_id}: {v}"
                );
            }
            other => panic!("post-crash retry failed for {req_id}: {other:?}"),
        }
    }

    let _ = cored.kill().await;
    let _ = cored.wait().await;
    let _ = execd.kill().await;
    let _ = execd.wait().await;

    // Final SQLite integrity verification after full soak.
    assert_sqlite_integrity(&config_dir.join("profile.sqlite"));
    assert_sqlite_integrity(&project_db_path(&data_dir, "proj-chaos"));

    let (cp50, cp95, cp100) = p50_p95_p100(&core_restart_samples);
    let (ep50, ep95, ep100) = p50_p95_p100(&execd_restart_samples);
    let (sp50, sp95, sp100) = p50_p95_p100(&recovery_status_samples);
    eprintln!(
        "[chaos] rounds={rounds} core_restart(p50={cp50:.1}ms p95={cp95:.1}ms p100={cp100:.1}ms) \
         execd_restart(p50={ep50:.1}ms p95={ep95:.1}ms p100={ep100:.1}ms) \
         post_crash_status(p50={sp50:.1}ms p95={sp95:.1}ms p100={sp100:.1}ms) \
         peak_rss(core={peak_core_rss_kb}KB execd={peak_execd_rss_kb}KB) \
         peak_fds(core={peak_core_fds} execd={peak_execd_fds})"
    );

    // Bounded FD & RSS guardrails.
    assert!(
        peak_core_fds < 256,
        "c1-cored FD count grew unbounded: {peak_core_fds}"
    );
    assert!(
        peak_execd_fds < 128,
        "c1-execd FD count grew unbounded: {peak_execd_fds}"
    );
    assert!(
        peak_core_rss_kb < 512 * 1024,
        "c1-cored RSS exceeded 512 MiB: {peak_core_rss_kb} KB"
    );
    assert!(
        peak_execd_rss_kb < 128 * 1024,
        "c1-execd RSS exceeded 128 MiB: {peak_execd_rss_kb} KB"
    );
}

async fn try_send_rpc(socket: &Path, req: &C1Request) -> Result<C1Response, String> {
    let fut = async {
        let conn = UnixRpcConnector::new(socket)
            .connect()
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let mut stream = conn.into_json_stream(DEFAULT_MAX_FRAME_BYTES);
        stream
            .send_json(req)
            .await
            .map_err(|e| format!("send: {e}"))?;
        stream
            .recv_json::<C1Response>()
            .await
            .map_err(|e| format!("recv: {e}"))?
            .ok_or_else(|| "eof".to_owned())
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| "rpc timeout".to_owned())?
}

fn write_unreliablefs_conf(mount: &Path, body: &str) {
    // unreliablefs live-reloads when unreliablefs.conf is written through the mountpoint
    // (direct write/truncate, not atomic rename).
    let conf_path = mount.join("unreliablefs.conf");
    std::fs::write(&conf_path, body).unwrap_or_else(|e| {
        panic!(
            "failed to update unreliablefs config at {}: {e}",
            conf_path.display()
        )
    });
}

fn unreliablefs_rounds() -> usize {
    std::env::var("C1_UNRELIABLEFS_ROUNDS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 2)
        .unwrap_or(6)
}

/// Phase 2B — OS-level syscall disk fault injection (`unreliablefs` FUSE mount) + `SIGKILL` soak.
///
/// Invoked by `scripts/verify-unreliablefs-soak.sh` on Linux with `C1_UNRELIABLEFS_MOUNT` pointing
/// to an active `unreliablefs` mountpoint. Places `c1-cored`'s `config_dir` (`profile.sqlite`),
/// `data_dir` (`project.sqlite` + WAL/SHM), and `c1-execd`'s `state_dir` inside the FUSE mount
/// while keeping Unix sockets on normal `/tmp`.
///
/// Each round:
/// 1. Commits clean baseline draft, FTS5 memory node, and idempotent `work.submit`.
/// 2. Enables live `[errinj_errno]` on `write|fsync|fdatasync|truncate|ftruncate|rename`
///    scoped to `^/(cfg|data|execd-state)/.*` (never matching `/unreliablefs.conf`).
/// 3. Drives mutations while OS-level I/O errors fire inside C SQLite and staging writes:
///    records any `Ok`-acknowledged writes and verifies deterministic rounds observe real errors.
/// 4. Sends `SIGKILL` to Core (and alternating Executor) while faults are still active.
/// 5. Clears faults, verifies `PRAGMA integrity_check == "ok"` before restart, restarts daemons,
///    and asserts zero lost baseline or `Ok`-acknowledged writes, zero duplicate `request_id`s,
///    and healthy post-recovery writes.
#[tokio::test]
#[ignore = "requires Linux unreliablefs FUSE mount via scripts/verify-unreliablefs-soak.sh"]
async fn unreliablefs_fault_injection_soak() {
    let mount = PathBuf::from(
        std::env::var("C1_UNRELIABLEFS_MOUNT")
            .expect("C1_UNRELIABLEFS_MOUNT must point to an active unreliablefs mountpoint"),
    );
    assert!(
        mount.is_dir(),
        "C1_UNRELIABLEFS_MOUNT is not a directory: {}",
        mount.display()
    );

    let rounds = unreliablefs_rounds();
    let tmp = ShortTempRoot::new();
    let run_dir = tmp.path().join("run");
    let workspace = tmp.path().join("ws");
    let config_dir = mount.join("cfg");
    let data_dir = mount.join("data");
    let execd_state = mount.join("execd-state");

    write_unreliablefs_conf(&mount, "");
    for d in [&run_dir, &workspace, &config_dir, &data_dir, &execd_state] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    let kp = ComponentKeypair::generate().expect("keygen");
    let seed_hex = kp.seed_hex();
    let pubkey_hex = kp.public_key().to_hex();
    let execd_sock = run_dir.join("execd.sock");
    let core_sock = run_dir.join("core.sock");

    let (mut execd, _) = spawn_execd(&execd_sock, &execd_state, &workspace, &pubkey_hex).await;
    let (mut cored, _) =
        spawn_cored(&core_sock, &config_dir, &data_dir, &workspace, &execd_sock, &seed_hex).await;

    let mut core_restart_samples = Vec::new();
    let mut execd_restart_samples = Vec::new();
    let mut recovery_status_samples = Vec::new();
    let mut peak_core_rss_kb = 0u64;
    let mut peak_execd_rss_kb = 0u64;
    let mut peak_core_fds = 0usize;
    let mut peak_execd_fds = 0usize;

    let mut must_exist_memories: Vec<String> = Vec::new();
    let mut must_dedup_submissions: Vec<(String, String)> = Vec::new();
    let mut injected_fault_errors = 0usize;
    let mut acked_under_fault = 0usize;

    for r in 0..rounds {
        write_unreliablefs_conf(&mount, "");

        let clean_draft = format!("ufs-clean-draft-{r}");
        let clean_mem = format!("ufs-clean-mem-{r:04}");
        let clean_req = format!("ufs-clean-req-{r:04}");

        // 1. Commit known-good baseline state with faults cleared.
        let d_resp = send_rpc(
            &core_sock,
            &C1Request::DraftSet {
                project_id: "proj-chaos".to_owned(),
                conversation_id: None,
                text: clean_draft.clone(),
            },
        )
        .await;
        assert!(matches!(d_resp, C1Response::Ok { .. }), "clean draft failed: {d_resp:?}");

        let m_resp = send_rpc(
            &core_sock,
            &C1Request::MemoryUpsert {
                project_id: "proj-chaos".to_owned(),
                node_id: Some(clean_mem.clone()),
                kind: "fact".to_owned(),
                title: format!("UFS clean fact {r}"),
                body: format!("Must survive unreliablefs fault + SIGKILL round {r}"),
                tags: vec!["unreliablefs".to_owned()],
                source_chat_id: None,
                source_entry_id: None,
            },
        )
        .await;
        assert!(matches!(m_resp, C1Response::Ok { .. }), "clean memory failed: {m_resp:?}");
        must_exist_memories.push(clean_mem.clone());

        let w_resp = send_rpc(
            &core_sock,
            &C1Request::WorkSubmit {
                project_id: "proj-chaos".to_owned(),
                conversation_id: None,
                request_id: clean_req.clone(),
                content: format!("UFS clean prompt round {r}"),
                attachments: Vec::new(),
                expected_draft: Some(clean_draft.clone()),
                local_time_iso: None,
                timezone: None,
            },
        )
        .await;
        let clean_sub_id = match w_resp {
            C1Response::Ok { data: Some(ref v) } => v["submissionId"]
                .as_str()
                .expect("clean submissionId")
                .to_owned(),
            other => panic!("clean work submit failed: {other:?}"),
        };
        must_dedup_submissions.push((clean_req.clone(), clean_sub_id));

        let d2 = send_rpc(
            &core_sock,
            &C1Request::DraftSet {
                project_id: "proj-chaos".to_owned(),
                conversation_id: None,
                text: clean_draft.clone(),
            },
        )
        .await;
        assert!(matches!(d2, C1Response::Ok { .. }));

        // 2. Enable OS-level write/fsync/rename/truncate fault injection on durable files under
        //    cfg/data/execd-state. Exclude volatile `*-shm` WAL-index files: Linux FUSE discards
        //    dirty mmap writeback pages on write errors, corrupting in-RAM shared memory rather
        //    than simulating durable storage faults.
        //    Even rounds use 100% deterministic fault injection; odd rounds use 15% per-syscall
        //    faults so some multi-write SQLite commits succeed (`acked_under_fault > 0`) while
        //    others fail mid-commit, exercising both hard-failure and mixed-ack crash recovery.
        let prob = if r % 2 == 0 { 100 } else { 15 };
        let conf = format!(
            "[errinj_errno]\nop_regexp = write|fsync|fdatasync|truncate|ftruncate|rename\npath_regexp = .*/(cfg|data|execd-state)/.*(\\.sqlite|\\.sqlite-wal|\\.sqlite-journal|\\.json|\\.tmp)$\nprobability = {prob}\n"
        );
        write_unreliablefs_conf(&mount, &conf);

        // 3. Drive mutations under active OS-level disk faults.
        let mut round_fault_errors = 0usize;
        let mut allowed_drafts = std::collections::HashSet::from([clean_draft.clone()]);
        for attempt in 0..3usize {
            let f_mem = format!("ufs-fault-mem-{r:04}-{attempt}");
            let m_try = try_send_rpc(
                &core_sock,
                &C1Request::MemoryUpsert {
                    project_id: "proj-chaos".to_owned(),
                    node_id: Some(f_mem.clone()),
                    kind: "fact".to_owned(),
                    title: format!("UFS fault-window fact {r}-{attempt}"),
                    body: format!("Attempt {attempt} under prob={prob}% FUSE faults"),
                    tags: vec!["unreliablefs-fault".to_owned()],
                    source_chat_id: None,
                    source_entry_id: None,
                },
            )
            .await;
            match m_try {
                Ok(C1Response::Ok { .. }) => {
                    acked_under_fault += 1;
                    must_exist_memories.push(f_mem);
                }
                Ok(C1Response::Error { .. }) | Err(_) => {
                    round_fault_errors += 1;
                }
                Ok(other) => panic!("unexpected response to faulted MemoryUpsert: {other:?}"),
            }

            let f_draft = format!("ufs-fault-draft-{r}-{attempt}");
            let d_try = try_send_rpc(
                &core_sock,
                &C1Request::DraftSet {
                    project_id: "proj-chaos".to_owned(),
                    conversation_id: None,
                    text: f_draft.clone(),
                },
            )
            .await;
            match d_try {
                Ok(C1Response::Ok { .. }) => {
                    acked_under_fault += 1;
                    allowed_drafts.clear();
                    allowed_drafts.insert(f_draft);
                }
                Ok(C1Response::Error { .. }) | Err(_) => {
                    round_fault_errors += 1;
                    allowed_drafts.insert(f_draft);
                }
                Ok(other) => panic!("unexpected response to faulted DraftSet: {other:?}"),
            }

            let f_req = format!("ufs-fault-req-{r:04}-{attempt}");
            let w_try = try_send_rpc(
                &core_sock,
                &C1Request::WorkSubmit {
                    project_id: "proj-chaos".to_owned(),
                    conversation_id: None,
                    request_id: f_req.clone(),
                    content: format!("UFS fault prompt {r}-{attempt}"),
                    attachments: Vec::new(),
                    expected_draft: None,
                    local_time_iso: None,
                    timezone: None,
                },
            )
            .await;
            match w_try {
                Ok(C1Response::Ok { data: Some(ref v) }) => {
                    acked_under_fault += 1;
                    if let Some(sub_id) = v["submissionId"].as_str() {
                        must_dedup_submissions.push((f_req, sub_id.to_owned()));
                    }
                    allowed_drafts.clear();
                    allowed_drafts.insert(String::new());
                }
                Ok(C1Response::Error { .. }) | Err(_) => {
                    round_fault_errors += 1;
                    allowed_drafts.insert(String::new());
                }
                Ok(other) => panic!("unexpected response to faulted WorkSubmit: {other:?}"),
            }
        }
        injected_fault_errors += round_fault_errors;
        if prob == 100 {
            assert!(
                round_fault_errors > 0,
                "round {r} with probability=100 observed 0 I/O errors — unreliablefs fault injection did not hit SQLite/disk"
            );
        }

        if let Some(pid) = cored.id() {
            if let Some(rss) = sample_rss_kb(pid) {
                peak_core_rss_kb = peak_core_rss_kb.max(rss);
            }
            if let Some(fds) = sample_open_fds(pid) {
                peak_core_fds = peak_core_fds.max(fds);
            }
        }
        if let Some(pid) = execd.id() {
            if let Some(rss) = sample_rss_kb(pid) {
                peak_execd_rss_kb = peak_execd_rss_kb.max(rss);
            }
            if let Some(fds) = sample_open_fds(pid) {
                peak_execd_fds = peak_execd_fds.max(fds);
            }
        }

        // 4. SIGKILL Core (and Executor on odd rounds) while faults are STILL active.
        let kill_execd = r % 2 == 1;
        let _ = cored.kill().await;
        let _ = cored.wait().await;
        if kill_execd {
            let _ = execd.kill().await;
            let _ = execd.wait().await;
        }

        // 5. Clear faults (simulating storage recovery on reboot) and verify SQLite integrity.
        write_unreliablefs_conf(&mount, "");
        assert_sqlite_integrity(&config_dir.join("profile.sqlite"));
        assert_sqlite_integrity(&project_db_path(&data_dir, "proj-chaos"));

        // 6. Restart daemons and verify clean recovery & zero lost committed state.
        if kill_execd {
            let (restarted, dur) =
                spawn_execd(&execd_sock, &execd_state, &workspace, &pubkey_hex).await;
            execd = restarted;
            execd_restart_samples.push(dur);
        }
        let (restarted, dur) =
            spawn_cored(&core_sock, &config_dir, &data_dir, &workspace, &execd_sock, &seed_hex)
                .await;
        cored = restarted;
        core_restart_samples.push(dur);

        let t0 = Instant::now();
        let st = status_of(&core_sock).await;
        recovery_status_samples.push(t0.elapsed());

        assert!(
            allowed_drafts.contains(st.draft.as_str()),
            "draft {:?} not in linearizable set {:?} after unreliablefs fault + SIGKILL round {r}",
            st.draft,
            allowed_drafts
        );
        for mem_id in &must_exist_memories {
            assert!(
                st.memory_nodes.iter().any(|m| &m.node_id == mem_id),
                "acknowledged memory node {mem_id} lost after unreliablefs fault + SIGKILL round {r}"
            );
        }

        // Verify idempotent deduplication for every acknowledged request_id (clean + fault-window).
        for (req_id, expected_sub_id) in &must_dedup_submissions {
            let dup = send_rpc(
                &core_sock,
                &C1Request::WorkSubmit {
                    project_id: "proj-chaos".to_owned(),
                    conversation_id: None,
                    request_id: req_id.clone(),
                    content: format!("retry-{req_id}"),
                    attachments: Vec::new(),
                    expected_draft: None,
                    local_time_iso: None,
                    timezone: None,
                },
            )
            .await;
            match dup {
                C1Response::Ok { data: Some(ref v) } => {
                    assert_eq!(
                        v["submissionId"].as_str(),
                        Some(expected_sub_id.as_str()),
                        "post-fault retry created duplicate submission for {req_id}: {v}"
                    );
                }
                other => panic!("post-fault retry failed for {req_id}: {other:?}"),
            }
        }
    }

    // Final cleanup and integrity check.
    write_unreliablefs_conf(&mount, "");
    let _ = cored.kill().await;
    let _ = cored.wait().await;
    let _ = execd.kill().await;
    let _ = execd.wait().await;

    assert_sqlite_integrity(&config_dir.join("profile.sqlite"));
    assert_sqlite_integrity(&project_db_path(&data_dir, "proj-chaos"));

    let (cp50, cp95, cp100) = p50_p95_p100(&core_restart_samples);
    let (ep50, ep95, ep100) = if execd_restart_samples.is_empty() {
        (0.0, 0.0, 0.0)
    } else {
        p50_p95_p100(&execd_restart_samples)
    };
    let (sp50, sp95, sp100) = p50_p95_p100(&recovery_status_samples);
    eprintln!(
        "[unreliablefs] rounds={rounds} fault_errors={injected_fault_errors} acked_under_fault={acked_under_fault} \
         core_restart(p50={cp50:.1}ms p95={cp95:.1}ms p100={cp100:.1}ms) \
         execd_restart(p50={ep50:.1}ms p95={ep95:.1}ms p100={ep100:.1}ms) \
         post_crash_status(p50={sp50:.1}ms p95={sp95:.1}ms p100={sp100:.1}ms) \
         peak_rss(core={peak_core_rss_kb}KB execd={peak_execd_rss_kb}KB) \
         peak_fds(core={peak_core_fds} execd={peak_execd_fds})"
    );

    assert!(
        injected_fault_errors >= rounds / 2,
        "expected >= {} injected fault errors across {rounds} rounds, got {injected_fault_errors}",
        rounds / 2
    );
    assert!(
        peak_core_fds < 256,
        "c1-cored FD count grew unbounded under unreliablefs: {peak_core_fds}"
    );
    assert!(
        peak_execd_fds < 128,
        "c1-execd FD count grew unbounded under unreliablefs: {peak_execd_fds}"
    );
    assert!(
        peak_core_rss_kb < 512 * 1024,
        "c1-cored RSS exceeded 512 MiB under unreliablefs: {peak_core_rss_kb} KB"
    );
    assert!(
        peak_execd_rss_kb < 128 * 1024,
        "c1-execd RSS exceeded 128 MiB under unreliablefs: {peak_execd_rss_kb} KB"
    );
}
