#![allow(clippy::expect_used, clippy::unwrap_used)]

//! End-to-end integration tests for `C1CoreDaemon` (`c1.proto/1` Unix socket RPC server),
//! 4-phase fenced project mobility, `c1-execd attach` bridge recovery, malleability,
//! backups/restore, compaction (`warm_prefix_fork` / `cold_serialized`), and Streamable HTTP MCP.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use c1_cored::models::C1ModelMode;
use c1_cored::server::{C1CoreDaemon, CoreDaemonConfig, DaemonMode, MoveStageInput};
use c1_proto::core::{
    AuthorityState, C1Request, C1Response, ProjectModuleHookSpec, ProjectModuleToolSpec,
    ProjectStatusPayload,
};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{DEFAULT_MAX_FRAME_BYTES, RpcConnection, RpcConnector, UnixRpcConnector};
use serde_json::{Value as JsonValue, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use uuid::Uuid;

fn find_execd_binary() -> PathBuf {
    if let Ok(env_bin) = std::env::var("C1_EXECD_BIN")
        && Path::new(&env_bin).is_file()
    {
        return PathBuf::from(env_bin);
    }
    let shared_debug = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/c1-execd");
    if shared_debug.is_file() {
        return shared_debug;
    }
    let cur = std::env::current_exe().expect("current_exe");
    let target_debug = cur
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("c1-execd"))
        .expect("target/debug/c1-execd path");
    assert!(
        target_debug.is_file(),
        "c1-execd binary not found at {} or {}",
        shared_debug.display(),
        target_debug.display()
    );
    target_debug
}

struct TempTestRoot {
    dir: PathBuf,
}

impl TempTestRoot {
    fn new(prefix: &str) -> Self {
        let short = &Uuid::now_v7().simple().to_string()[..8];
        let dir = PathBuf::from(format!("/tmp/c1-7d-{prefix}-{short}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempTestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct RunningExecd {
    child: Child,
    socket: PathBuf,
    bin: PathBuf,
}

impl RunningExecd {
    async fn start(
        root: &Path,
        workspace: &Path,
        executor_id: &str,
        core_pubkey_hex: &str,
    ) -> Self {
        let bin = find_execd_binary();
        let socket = root.join(format!("{executor_id}.sock"));
        let state_dir = root.join(format!("{executor_id}-state"));
        std::fs::create_dir_all(&state_dir).expect("create execd state_dir");
        std::fs::create_dir_all(workspace).expect("create workspace");

        let mut child = Command::new(&bin)
            .arg("--socket")
            .arg(&socket)
            .arg("--state-dir")
            .arg(&state_dir)
            .arg("--workspace")
            .arg(workspace)
            .arg("--executor-id")
            .arg(executor_id)
            .arg("--core-pubkey")
            .arg(core_pubkey_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn c1-execd");

        let stdout = child.stdout.take().expect("c1-execd stdout");
        let mut lines = BufReader::new(stdout).lines();
        let ready_line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
            .await
            .expect("timed out waiting for c1-execd ready line")
            .expect("read c1-execd ready line")
            .expect("c1-execd exited before ready line");

        let parsed: JsonValue = serde_json::from_str(&ready_line).expect("parse ready JSON");
        assert_eq!(parsed.get("ready"), Some(&JsonValue::Bool(true)));

        // Drain stdout in background so pipe never fills.
        tokio::spawn(async move {
            while let Ok(Some(_)) = lines.next_line().await {}
        });

        Self { child, socket, bin }
    }

    fn attach_url(&self) -> String {
        format!(
            "attach://{}?bin={}",
            self.socket.display(),
            self.bin.display()
        )
    }

    async fn stop(&mut self) {
        let _ = self.child.kill().await;
    }
}

async fn send_unix_rpc(socket_path: &Path, req: &C1Request) -> C1Response {
    let conn = UnixRpcConnector::new(socket_path)
        .connect()
        .await
        .expect("connect to Core Unix socket");
    let mut stream = conn.into_json_stream(DEFAULT_MAX_FRAME_BYTES);
    stream.send_json(req).await.expect("send C1Request");
    stream
        .recv_json::<C1Response>()
        .await
        .expect("recv C1Response")
        .expect("Core socket closed without response")
}

async fn query_status(socket_path: &Path, project_id: &str) -> ProjectStatusPayload {
    let resp = send_unix_rpc(
        socket_path,
        &C1Request::ProjectStatus {
            project_id: project_id.to_owned(),
            conversation_id: None,
            memory_query: None,
        },
    )
    .await;
    let maybe_payload = match resp {
        C1Response::ProjectStatusOk(payload) => Some(*payload),
        other => {
            assert!(
                matches!(other, C1Response::ProjectStatusOk(_)),
                "expected ProjectStatusOk, got {other:?}"
            );
            None
        }
    };
    maybe_payload.expect("ProjectStatusOk payload")
}

async fn wait_until<T, F, Fut>(
    desc: &str,
    timeout: Duration,
    mut check: F,
) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(found) = check().await {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ─── Test 1: Full `c1.proto/1` Unix Socket Lifecycle + Code Mode + Policy + Abort ───

#[tokio::test]
async fn unix_socket_lifecycle_codemode_epoch_policy_and_work_abort() {
    let tmp = TempTestRoot::new("lifecycle");
    let workspace = tmp.path().join("ws");
    let config_dir = tmp.path().join("core-cfg");
    let data_dir = tmp.path().join("core-data");
    let core_sock = tmp.path().join("core.sock");

    let kp = ComponentKeypair::generate().expect("generate keypair");
    let mut execd = RunningExecd::start(
        tmp.path(),
        &workspace,
        "exec-lifecycle",
        &kp.public_key().to_hex(),
    )
    .await;

    let project_id = "proj-lifecycle";
    let daemon = C1CoreDaemon::start(CoreDaemonConfig {
        socket_path: core_sock.clone(),
        config_dir,
        data_dir,
        owner_id: "local-core-1".to_owned(),
        project_id: project_id.to_owned(),
        project_name: Some("Lifecycle E2E".to_owned()),
        workspace_path: workspace.clone(),
        execd_socket: execd.socket.display().to_string(),
        core_keypair: Some(kp),
        mode: DaemonMode::Active,
        model_mode: C1ModelMode::Faux,
        faux_command: None,
        keychain_bin: None,
        keychain_service: None,
        allow_insecure_textual_keyring: false,
        mcp_secrets: None,
    })
    .await
    .expect("start C1CoreDaemon");

    // 1. Hello & initial ProjectStatus over Unix socket.
    let hello_resp = send_unix_rpc(&core_sock, &C1Request::Hello).await;
    assert!(matches!(
        hello_resp,
        C1Response::HelloOk {
            ref owner_id,
            ref project_id,
            model_mode: ref mm,
            authority: Some(ref auth),
            ..
        } if owner_id == "local-core-1"
            && project_id == "proj-lifecycle"
            && mm == "faux"
            && auth.state == AuthorityState::Active
            && auth.epoch == 1
    ));

    let init_status = query_status(&core_sock, project_id).await;
    assert!(init_status.is_idle);
    assert!(!init_status.read_only);

    // 2. Submit `CODEMODE_EXEC: echo hello-rust`, verify Tier-2 approval parking & tampered digest rejection.
    let sub1 = send_unix_rpc(
        &core_sock,
        &C1Request::WorkSubmit {
            project_id: project_id.to_owned(),
            conversation_id: None,
            request_id: "req-cm-hello".to_owned(),
            content: "CODEMODE_EXEC: echo hello-rust".to_owned(),
            attachments: Vec::new(),
            expected_draft: None,
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(sub1, C1Response::Ok { .. }));

    let pending = wait_until(
        "Tier-2 nested Code Mode exec_job approval",
        Duration::from_secs(10),
        || async {
            let st = query_status(&core_sock, project_id).await;
            let app = st
                .approvals
                .into_iter()
                .find(|a| a.tool_name == "exec_job" && a.status == "pending")?;
            st.sleeping_tasks.contains(&app.task_id).then_some(app)
        },
    )
    .await;
    assert_eq!(pending.tier, 2);
    assert!(pending.can_grant_epoch);
    assert_eq!(
        pending.policy_scope_kind.as_deref(),
        Some("exec_workspace_write")
    );

    let bad_decide = send_unix_rpc(
        &core_sock,
        &C1Request::ApprovalDecide {
            project_id: project_id.to_owned(),
            conversation_id: None,
            call_id: pending.call_id.clone(),
            decision: "approve".to_owned(),
            scope_digest: "0".repeat(64),
            grant_scope: None,
        },
    )
    .await;
    assert!(matches!(
        bad_decide,
        C1Response::Error { ref code, .. } if code == "scope_digest_mismatch"
    ));

    // 3. Approve with `grant_scope: Some("epoch")` and verify real `c1-execd` + QuickJS Code Mode output!
    let ok_decide = send_unix_rpc(
        &core_sock,
        &C1Request::ApprovalDecide {
            project_id: project_id.to_owned(),
            conversation_id: None,
            call_id: pending.call_id.clone(),
            decision: "approve".to_owned(),
            scope_digest: pending.scope_digest.clone(),
            grant_scope: Some("epoch".to_owned()),
        },
    )
    .await;
    assert!(matches!(ok_decide, C1Response::Ok { .. }));

    let after_cm = wait_until(
        "Code Mode + real c1-execd completion",
        Duration::from_secs(15),
        || async {
            let st = query_status(&core_sock, project_id).await;
            if !st.is_idle {
                return None;
            }
            let found = st.messages.iter().any(|m| {
                m.role == "assistant"
                    && m.text.contains("CM_STATUS=exited;EXIT=0;OUT=hello-rust")
            });
            found.then_some(st)
        },
    )
    .await;
    assert_eq!(after_cm.policy_rules.len(), 1);
    assert_eq!(after_cm.policy_rules[0].scope_kind, "exec_workspace_write");

    // 4. Subsequent `DIRECT_EXEC:` auto-approves under the active epoch policy rule with zero operator prompt!
    let sub2 = send_unix_rpc(
        &core_sock,
        &C1Request::WorkSubmit {
            project_id: project_id.to_owned(),
            conversation_id: None,
            request_id: "req-auto-epoch".to_owned(),
            content: "DIRECT_EXEC: echo epoch-auto-ok".to_owned(),
            attachments: Vec::new(),
            expected_draft: None,
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(sub2, C1Response::Ok { .. }));

    let after_auto = wait_until(
        "auto-approved DIRECT_EXEC completion",
        Duration::from_secs(15),
        || async {
            let st = query_status(&core_sock, project_id).await;
            if !st.is_idle {
                return None;
            }
            st.messages
                .iter()
                .any(|m| m.role == "assistant" && m.text.contains("epoch-auto-ok"))
                .then_some(st)
        },
    )
    .await;
    assert!(after_auto.approvals.is_empty());

    // 5. Revoke policy rule -> next `DIRECT_EXEC:` parks for approval again, and test `WorkAbort` confirmation guard + real `c1-execd` cancellation!
    let rule_id = after_cm.policy_rules[0].rule_id.clone();
    let rev_resp = send_unix_rpc(
        &core_sock,
        &C1Request::PolicyRevoke {
            project_id: project_id.to_owned(),
            rule_id: Some(rule_id),
        },
    )
    .await;
    assert!(matches!(rev_resp, C1Response::Ok { .. }));
    let post_rev = query_status(&core_sock, project_id).await;
    assert!(post_rev.policy_rules.is_empty());

    let abort_marker = workspace.join("should-not-finish.txt");
    let abort_cmd = format!(
        "echo ABORT_RUNNING; sleep 25; echo LATE > '{}'",
        abort_marker.display()
    );
    let sub3 = send_unix_rpc(
        &core_sock,
        &C1Request::WorkSubmit {
            project_id: project_id.to_owned(),
            conversation_id: None,
            request_id: "req-abort-target".to_owned(),
            content: format!("DIRECT_EXEC: {abort_cmd}"),
            attachments: Vec::new(),
            expected_draft: None,
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(sub3, C1Response::Ok { .. }));

    let pending_abort = wait_until(
        "pending approval after PolicyRevoke",
        Duration::from_secs(10),
        || async {
            let st = query_status(&core_sock, project_id).await;
            st.approvals
                .into_iter()
                .find(|a| a.status == "pending" && a.tool_name == "exec_job")
        },
    )
    .await;

    let app_abort = send_unix_rpc(
        &core_sock,
        &C1Request::ApprovalDecide {
            project_id: project_id.to_owned(),
            conversation_id: None,
            call_id: pending_abort.call_id.clone(),
            decision: "approve".to_owned(),
            scope_digest: pending_abort.scope_digest,
            grant_scope: Some("once".to_owned()),
        },
    )
    .await;
    assert!(matches!(app_abort, C1Response::Ok { .. }));

    wait_until(
        "running job streaming ABORT_RUNNING on c1-execd",
        Duration::from_secs(10),
        || async {
            let st = query_status(&core_sock, project_id).await;
            st.jobs
                .into_iter()
                .find(|j| j.call_id == pending_abort.call_id && j.state == "running" && j.cursor > 0)
        },
    )
    .await;

    // Unconfirmed `WorkAbort` MUST be rejected!
    let unconfirmed_abort = send_unix_rpc(
        &core_sock,
        &C1Request::WorkAbort {
            project_id: project_id.to_owned(),
            conversation_id: None,
            confirmed: false,
        },
    )
    .await;
    assert!(matches!(
        unconfirmed_abort,
        C1Response::Error { ref code, .. } if code == "confirmation_required"
    ));

    // Confirmed `WorkAbort` cancels both `Harness` tasks and the detached `c1-execd` job!
    let confirmed_abort = send_unix_rpc(
        &core_sock,
        &C1Request::WorkAbort {
            project_id: project_id.to_owned(),
            conversation_id: None,
            confirmed: true,
        },
    )
    .await;
    assert!(matches!(confirmed_abort, C1Response::Ok { .. }));

    let aborted_st = wait_until(
        "idle after confirmed WorkAbort",
        Duration::from_secs(10),
        || async {
            let st = query_status(&core_sock, project_id).await;
            st.is_idle.then_some(st)
        },
    )
    .await;
    assert!(
        aborted_st
            .jobs
            .iter()
            .any(|j| j.call_id == pending_abort.call_id && j.state == "cancelled")
    );
    assert!(!abort_marker.exists());

    daemon.shutdown().await.expect("shutdown daemon");
    execd.stop().await;
}

// ─── Test 2: 4-Phase Fenced Project Move + `c1-execd attach` Bridge Recovery ───

#[tokio::test]
async fn four_phase_fenced_move_and_attach_bridge_drop_recovery() {
    let tmp = TempTestRoot::new("mobility");
    let workspace = tmp.path().join("ws");
    let core1_cfg = tmp.path().join("c1-cfg");
    let core1_data = tmp.path().join("c1-data");
    let core1_sock = tmp.path().join("core1.sock");

    let core2_cfg = tmp.path().join("c2-cfg");
    let core2_data = tmp.path().join("c2-data");
    let core2_sock = tmp.path().join("core2.sock");

    let shared_kp = ComponentKeypair::generate().expect("generate shared keypair");
    let mut execd = RunningExecd::start(
        tmp.path(),
        &workspace,
        "exec-mobility",
        &shared_kp.public_key().to_hex(),
    )
    .await;
    let attach_endpoint = execd.attach_url();

    let project_id = "proj-mobility";
    let core1 = C1CoreDaemon::start(CoreDaemonConfig {
        socket_path: core1_sock.clone(),
        config_dir: core1_cfg,
        data_dir: core1_data,
        owner_id: "core-macbook".to_owned(),
        project_id: project_id.to_owned(),
        project_name: Some("Mobility Proof".to_owned()),
        workspace_path: workspace.clone(),
        execd_socket: attach_endpoint.clone(),
        core_keypair: Some(shared_kp.clone()),
        mode: DaemonMode::Active,
        model_mode: C1ModelMode::Faux,
        faux_command: None,
        keychain_bin: None,
        keychain_service: None,
        allow_insecure_textual_keyring: false,
        mcp_secrets: None,
    })
    .await
    .expect("start Core 1");

    let core2 = C1CoreDaemon::start(CoreDaemonConfig {
        socket_path: core2_sock.clone(),
        config_dir: core2_cfg,
        data_dir: core2_data,
        owner_id: "core-workstation".to_owned(),
        project_id: project_id.to_owned(),
        project_name: Some("Mobility Proof".to_owned()),
        workspace_path: workspace.clone(),
        execd_socket: attach_endpoint,
        core_keypair: Some(shared_kp),
        mode: DaemonMode::Standby,
        model_mode: C1ModelMode::Faux,
        faux_command: None,
        keychain_bin: None,
        keychain_service: None,
        allow_insecure_textual_keyring: false,
        mcp_secrets: None,
    })
    .await
    .expect("start Core 2 standby");

    // Start a multi-second `CODEMODE_EXEC` job writing `counter.txt` once (`counter=1`) and streaming chunks.
    let counter_file = workspace.join("counter.txt");
    let cmd = format!(
        "echo 1 >> '{}'; echo STEP_1_STARTED; sleep 2; echo STEP_2_FINISHED",
        counter_file.display()
    );
    let prompt = format!("CODEMODE_EXEC: {cmd}");

    let _ = send_unix_rpc(
        &core1_sock,
        &C1Request::DraftSet {
            project_id: project_id.to_owned(),
            conversation_id: None,
            text: prompt.clone(),
        },
    )
    .await;

    let sub = send_unix_rpc(
        &core1_sock,
        &C1Request::WorkSubmit {
            project_id: project_id.to_owned(),
            conversation_id: None,
            request_id: "req-move-job-1".to_owned(),
            content: prompt,
            attachments: Vec::new(),
            expected_draft: Some(format!("CODEMODE_EXEC: {cmd}")),
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(sub, C1Response::Ok { .. }));

    let pending = wait_until(
        "nested Code Mode approval on Core 1",
        Duration::from_secs(10),
        || async {
            let st = query_status(&core1_sock, project_id).await;
            st.approvals
                .into_iter()
                .find(|a| a.tool_name == "exec_job" && a.status == "pending")
        },
    )
    .await;

    let approved = send_unix_rpc(
        &core1_sock,
        &C1Request::ApprovalDecide {
            project_id: project_id.to_owned(),
            conversation_id: None,
            call_id: pending.call_id.clone(),
            decision: "approve".to_owned(),
            scope_digest: pending.scope_digest,
            grant_scope: None,
        },
    )
    .await;
    assert!(matches!(approved, C1Response::Ok { .. }));

    // Wait until `STEP_1_STARTED` has streamed over `attach://` (`cursor > 0`) while job is still running!
    let running_job = wait_until(
        "running detached job streaming chunks via attach://",
        Duration::from_secs(10),
        || async {
            let st = query_status(&core1_sock, project_id).await;
            st.jobs
                .into_iter()
                .find(|j| j.call_id == pending.call_id && j.state == "running" && j.cursor > 0)
        },
    )
    .await;
    assert!(!running_job.job_id.is_empty());

    // Save an unsent operator draft while the job is running to prove zero draft loss across relocation!
    let draft_resp = send_unix_rpc(
        &core1_sock,
        &C1Request::DraftSet {
            project_id: project_id.to_owned(),
            conversation_id: None,
            text: "unsent-draft-across-move".to_owned(),
        },
    )
    .await;
    assert!(matches!(draft_resp, C1Response::Ok { .. }));

    // Execute explicit 4-phase fenced relocation: MovePrepare -> MoveSnapshot -> MoveStage -> MoveActivate & MoveCommit!
    let prep = core1
        .move_prepare(project_id)
        .await
        .expect("Phase 1 move_prepare");
    assert_eq!(prep.source_epoch, 1);

    let snap = core1
        .move_snapshot(project_id, false)
        .await
        .expect("Phase 2 move_snapshot");
    assert!(!snap.bytes.is_empty());

    let staged_auth = core2
        .move_stage(MoveStageInput {
            project_id: project_id.to_owned(),
            name: snap.name,
            workspace_path: snap.workspace_path,
            new_epoch: 2,
            target_owner_id: "core-workstation".to_owned(),
            bytes: snap.bytes,
            sha256: snap.sha256,
            mcp_secrets: Vec::new(),
        })
        .await
        .expect("Phase 3 move_stage");
    assert_eq!(staged_auth.state, AuthorityState::Staging);
    assert_eq!(staged_auth.epoch, 2);

    let core2_sock_str = std::fs::canonicalize(&core2_sock)
        .unwrap_or_else(|_| core2_sock.clone())
        .display()
        .to_string();
    let fenced_auth = core1
        .move_commit(project_id, "core-workstation", &core2_sock_str, 2)
        .await
        .expect("Phase 4a move_commit on Core 1");
    assert_eq!(fenced_auth.state, AuthorityState::Fenced);

    let active_auth = core2
        .move_activate(project_id, 2)
        .await
        .expect("Phase 4b move_activate on Core 2");
    assert_eq!(active_auth.state, AuthorityState::Active);
    assert_eq!(active_auth.epoch, 2);

    // Core 1 MUST reject writes with `C1Response::ProjectMoved { moved_to @ epoch 2 }` while still serving read-only status!
    let stale_write = send_unix_rpc(
        &core1_sock,
        &C1Request::WorkSubmit {
            project_id: project_id.to_owned(),
            conversation_id: None,
            request_id: "req-stale-core1".to_owned(),
            content: "PLAIN_REPLY: should redirect".to_owned(),
            attachments: Vec::new(),
            expected_draft: None,
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(
        stale_write,
        C1Response::ProjectMoved {
            ref project_id,
            ref moved_to,
            ..
        } if project_id == "proj-mobility"
            && moved_to.owner_id == "core-workstation"
            && moved_to.epoch == 2
    ));

    let core1_ro_status = query_status(&core1_sock, project_id).await;
    assert!(core1_ro_status.read_only);
    assert_eq!(
        core1_ro_status.authority.as_ref().map(|a| &a.state),
        Some(&AuthorityState::Fenced)
    );

    // Core 2 re-attaches via `attach://` to the running `c1-execd` job and finishes cleanly at epoch 2!
    let core2_done = wait_until(
        "Core 2 re-attach completion after 4-phase move",
        Duration::from_secs(20),
        || async {
            let st = query_status(&core2_sock, project_id).await;
            if !st.is_idle {
                return None;
            }
            let has_summary = st.messages.iter().any(|m| {
                m.role == "assistant"
                    && m.text.contains("CM_STATUS=exited;EXIT=0;")
                    && m.text.contains("STEP_1_STARTED")
                    && m.text.contains("STEP_2_FINISHED")
            });
            has_summary.then_some(st)
        },
    )
    .await;

    assert_eq!(
        core2_done.authority.as_ref().map(|a| a.epoch),
        Some(2)
    );
    assert_eq!(core2_done.draft, "unsent-draft-across-move");

    let raw_counter = std::fs::read_to_string(&counter_file).expect("read counter.txt");
    let count_lines: Vec<&str> = raw_counter.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        count_lines.len(),
        1,
        "detached job MUST NOT re-execute on Core 2; counter lines = {count_lines:?}"
    );

    // Also verify wire-level `C1Request::ProjectMove` relocating back from Core 2 (epoch 2) -> Core 1 (epoch 3)!
    let core1_canon_sock = std::fs::canonicalize(&core1_sock)
        .unwrap_or_else(|_| core1_sock.clone())
        .display()
        .to_string();
    let move_back = send_unix_rpc(
        &core2_sock,
        &C1Request::ProjectMove {
            project_id: project_id.to_owned(),
            target_socket: core1_canon_sock,
            target_owner_id: "core-macbook".to_owned(),
            migrate_mcp_secrets: None,
        },
    )
    .await;
    assert!(
        matches!(move_back, C1Response::Ok { .. }),
        "expected ProjectMove Ok, got {move_back:?}"
    );

    let core1_epoch3 = query_status(&core1_sock, project_id).await;
    assert!(!core1_epoch3.read_only);
    assert_eq!(core1_epoch3.authority.as_ref().map(|a| a.epoch), Some(3));
    assert_eq!(core1_epoch3.draft, "unsent-draft-across-move");

    core1.shutdown().await.expect("shutdown Core 1");
    core2.shutdown().await.expect("shutdown Core 2");
    execd.stop().await;
}

// ─── Lock-Free Local Streamable HTTP Mock MCP Server (Zero Mutex/RwLock) ─────

async fn spawn_mock_streamable_http_mcp_server() -> (String, Arc<AtomicUsize>, watch::Sender<bool>)
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock MCP server");
    let addr = listener.local_addr().expect("mock MCP local_addr");
    let url = format!("http://{addr}/mcp");
    let call_counter = Arc::new(AtomicUsize::new(0));
    let counter_for_loop = Arc::clone(&call_counter);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let cnt = Arc::clone(&counter_for_loop);
                    tokio::spawn(async move {
                        let mut buf = vec![0_u8; 65_536];
                        let mut total = 0_usize;
                        let mut header_end = None;
                        let mut content_len = 0_usize;

                        loop {
                            let Ok(n) = stream.read(&mut buf[total..]).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            total += n;
                            if header_end.is_none()
                                && let Some(pos) = buf[..total]
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                            {
                                let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                for line in hdr_str.lines() {
                                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                                        content_len = rest.trim().parse::<usize>().unwrap_or(0);
                                    }
                                }
                                header_end = Some(pos + 4);
                            }
                            if let Some(h_end) = header_end
                                && total >= h_end + content_len
                            {
                                break;
                            }
                        }

                        let Some(h_end) = header_end else {
                            return;
                        };
                        let first_line = String::from_utf8_lossy(&buf[..h_end]);
                        if first_line.starts_with("DELETE ") {
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            return;
                        }

                        let body_slice = &buf[h_end..h_end + content_len];
                        let Ok(rpc): Result<JsonValue, _> = serde_json::from_slice(body_slice) else {
                            return;
                        };
                        let method = rpc.get("method").and_then(JsonValue::as_str).unwrap_or("");
                        let id = rpc.get("id").cloned();

                        if id.is_none() {
                            let _ = stream
                                .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            return;
                        }

                        let result_payload = match method {
                            "initialize" => json!({
                                "protocolVersion": "2025-03-26",
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "mock-http-mcp", "version": "1.0.0" }
                            }),
                            "tools/list" => json!({
                                "tools": [
                                    {
                                        "name": "lookup_ticket",
                                        "title": "Lookup Ticket",
                                        "description": "Read-only issue tracker ticket lookup by identifier",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "ticketId": { "type": "string", "description": "Ticket key such as C1-42" }
                                            },
                                            "required": ["ticketId"]
                                        },
                                        "annotations": {
                                            "readOnlyHint": true,
                                            "destructiveHint": false
                                        }
                                    }
                                ]
                            }),
                            "tools/call" => {
                                cnt.fetch_add(1, Ordering::SeqCst);
                                let tid = rpc
                                    .get("params")
                                    .and_then(|p| p.get("arguments"))
                                    .and_then(|a| a.get("ticketId"))
                                    .and_then(JsonValue::as_str)
                                    .unwrap_or("unknown");
                                json!({
                                    "content": [
                                        { "type": "text", "text": format!("TICKET_OK:{tid}") }
                                    ],
                                    "isError": false
                                })
                            }
                            _ => json!({}),
                        };

                        let resp_json = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": result_payload,
                        }))
                        .expect("encode mock MCP JSON-RPC");

                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-mock-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_json.len(),
                            resp_json
                        );
                        let _ = stream.write_all(http_resp.as_bytes()).await;
                    });
                }
            }
        }
    });

    (url, call_counter, stop_tx)
}

// ─── Test 3: Malleability, Backups/Restore, Compaction & Streamable HTTP MCP ───

#[tokio::test]
async fn malleability_backups_compaction_and_mcp_over_rpc() {
    let tmp = TempTestRoot::new("malleability");
    let workspace = tmp.path().join("ws");
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let core_sock = tmp.path().join("core.sock");

    let kp = ComponentKeypair::generate().expect("generate keypair");
    let mut execd = RunningExecd::start(
        tmp.path(),
        &workspace,
        "exec-malleability",
        &kp.public_key().to_hex(),
    )
    .await;

    let project_id = "proj-malleability";
    let daemon = C1CoreDaemon::start(CoreDaemonConfig {
        socket_path: core_sock.clone(),
        config_dir,
        data_dir,
        owner_id: "core-os-1".to_owned(),
        project_id: project_id.to_owned(),
        project_name: Some("Malleability Suite".to_owned()),
        workspace_path: workspace,
        execd_socket: execd.socket.display().to_string(),
        core_keypair: Some(kp),
        mode: DaemonMode::Active,
        model_mode: C1ModelMode::Faux,
        faux_command: None,
        keychain_bin: None,
        keychain_service: None,
        allow_insecure_textual_keyring: false,
        mcp_secrets: None,
    })
    .await
    .expect("start C1CoreDaemon");

    // 1. Seed multi-turn root conversation so both `ChatFork` and `ChatCompact` have rich context!
    for idx in 1..=6 {
        let payload = format!(
            "PLAIN_REPLY: Turn {idx} architectural note — {}",
            "durable-prefix-anchor ".repeat(40)
        );
        let sub = send_unix_rpc(
            &core_sock,
            &C1Request::WorkSubmit {
                project_id: project_id.to_owned(),
                conversation_id: None,
                request_id: format!("req-seed-{idx}"),
                content: payload,
                attachments: Vec::new(),
                expected_draft: None,
                local_time_iso: None,
                timezone: None,
            },
        )
        .await;
        assert!(matches!(sub, C1Response::Ok { .. }));
        wait_until("turn idle", Duration::from_secs(10), || async {
            let st = query_status(&core_sock, project_id).await;
            (st.is_idle && st.messages.len() >= idx * 2).then_some(())
        })
        .await;
    }

    // 2. `ChatFork` + side-thread turn + `ChatMergeFork`!
    let fork_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ChatFork {
            project_id: project_id.to_owned(),
            source_conversation_id: None,
            at_entry_id: None,
            title: Some("Explore caching invariant".to_owned()),
            quote: Some("durable-prefix-anchor".to_owned()),
        },
    )
    .await;
    let fork_chat_id = match fork_resp {
        C1Response::Ok { data: Some(val) } => val
            .get("chatId")
            .and_then(JsonValue::as_str)
            .expect("fork chatId")
            .to_owned(),
        other => {
            assert!(matches!(other, C1Response::Ok { .. }), "got {other:?}");
            String::new()
        }
    };

    let merge_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ChatMergeFork {
            project_id: project_id.to_owned(),
            fork_conversation_id: fork_chat_id.clone(),
            summary: "Confirmed append-only turn-tail tags preserve >90% KV cache hit rate."
                .to_owned(),
            confirmed: true,
        },
    )
    .await;
    assert!(matches!(merge_resp, C1Response::Ok { .. }));

    let st_after_merge = query_status(&core_sock, project_id).await;
    assert!(
        st_after_merge
            .chats
            .iter()
            .any(|c| c.chat_id == fork_chat_id && c.merged_at_ms.is_some())
    );
    assert!(
        st_after_merge
            .messages
            .iter()
            .any(|m| m.text.contains("Confirmed append-only turn-tail tags"))
    );

    // 3. `ModulesUpsert` + `ModulesExport` + `ModulesPreviewImport` + `ModulesImport`!
    let mod_upsert = send_unix_rpc(
        &core_sock,
        &C1Request::ModulesUpsert {
            project_id: project_id.to_owned(),
            module_id: "release-guard".to_owned(),
            name: "Release Guard".to_owned(),
            enabled: true,
            prompt_section: Some("Always verify release checksums before tagging.".to_owned()),
            tools: vec![ProjectModuleToolSpec {
                name: "recall_release_notes".to_owned(),
                description: "Search release notes in project memory".to_owned(),
                kind: "memory_query".to_owned(),
                command_template: None,
                memory_kind: Some("decision".to_owned()),
                event_kind: None,
            }],
            hooks: vec![ProjectModuleHookSpec {
                trigger: "afterRun".to_owned(),
                action: "record_timeline".to_owned(),
                event_kind: Some("release_turn".to_owned()),
                continue_on_concerns: None,
            }],
        },
    )
    .await;
    assert!(matches!(mod_upsert, C1Response::Ok { .. }));

    let exported = send_unix_rpc(
        &core_sock,
        &C1Request::ModulesExport {
            project_id: project_id.to_owned(),
            module_id: "release-guard".to_owned(),
        },
    )
    .await;
    let deep_link = match exported {
        C1Response::ModulesExportOk { deep_link, .. } => deep_link,
        other => {
            assert!(matches!(other, C1Response::ModulesExportOk { .. }), "got {other:?}");
            String::new()
        }
    };
    assert!(deep_link.starts_with("c1mod://"));

    let preview_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ModulesPreviewImport {
            input: deep_link.clone(),
        },
    )
    .await;
    assert!(matches!(
        preview_resp,
        C1Response::ModulesPreviewImportOk { ref preview }
            if preview.module_id == "release-guard" && preview.tool_count == 1
    ));

    let import_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ModulesImport {
            project_id: project_id.to_owned(),
            input: deep_link,
            confirmed: true,
        },
    )
    .await;
    assert!(matches!(import_resp, C1Response::Ok { .. }));

    // 4. `MemoryUpsert` + `MemoryLink` + `MemorySearch`!
    let mem1 = send_unix_rpc(
        &core_sock,
        &C1Request::MemoryUpsert {
            project_id: project_id.to_owned(),
            node_id: Some("mem-kv-inv".to_owned()),
            kind: "decision".to_owned(),
            title: "KV Prefix Cache Invariant".to_owned(),
            body: "Keep static tool schemas immutable across MCP syncs.".to_owned(),
            tags: vec!["invariant".to_owned(), "kv".to_owned()],
            source_chat_id: None,
            source_entry_id: None,
        },
    )
    .await;
    assert!(matches!(mem1, C1Response::Ok { .. }));

    let mem2 = send_unix_rpc(
        &core_sock,
        &C1Request::MemoryUpsert {
            project_id: project_id.to_owned(),
            node_id: Some("mem-mcp-cat".to_owned()),
            kind: "fact".to_owned(),
            title: "SQLite FTS5 MCP Catalog".to_owned(),
            body: "tool_search queries SQLite FTS5 without mutating PromptSection.".to_owned(),
            tags: vec!["mcp".to_owned()],
            source_chat_id: None,
            source_entry_id: None,
        },
    )
    .await;
    assert!(matches!(mem2, C1Response::Ok { .. }));

    let link_resp = send_unix_rpc(
        &core_sock,
        &C1Request::MemoryLink {
            project_id: project_id.to_owned(),
            from_node_id: "mem-mcp-cat".to_owned(),
            to_node_id: "mem-kv-inv".to_owned(),
            relation: "supports".to_owned(),
        },
    )
    .await;
    assert!(matches!(link_resp, C1Response::Ok { .. }));

    let mem_search = send_unix_rpc(
        &core_sock,
        &C1Request::MemorySearch {
            project_id: project_id.to_owned(),
            query: "SQLite FTS5 PromptSection".to_owned(),
            kind: None,
            limit: Some(10),
        },
    )
    .await;
    assert!(matches!(
        mem_search,
        C1Response::MemorySearchOk { ref nodes }
            if !nodes.is_empty() && nodes.iter().any(|n| !n.edges.is_empty())
    ));

    // 5. `ChatCompact` (`warm_prefix_fork` or `cold_serialized`)!
    let cfg_comp = send_unix_rpc(
        &core_sock,
        &C1Request::CompactionConfigure {
            project_id: project_id.to_owned(),
            conversation_id: None,
            enabled: Some(true),
            reserve_tokens: Some(2_048),
            keep_recent_tokens: Some(1_024),
            background_tokens: None,
            override_model: None,
        },
    )
    .await;
    assert!(matches!(cfg_comp, C1Response::Ok { .. }));

    let compact_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ChatCompact {
            project_id: project_id.to_owned(),
            conversation_id: None,
            instructions: Some("Preserve KV cache architectural decisions.".to_owned()),
        },
    )
    .await;
    assert!(
        matches!(compact_resp, C1Response::Ok { .. }),
        "expected ChatCompact Ok, got {compact_resp:?}"
    );

    let st_compacted = query_status(&core_sock, project_id).await;
    let comp_view = st_compacted.compaction.expect("compaction status view");
    assert_eq!(comp_view.checkpoint_count, 1);
    assert!(
        matches!(
            comp_view.last_strategy.as_deref(),
            Some("warm_prefix_fork" | "cold_serialized")
        ),
        "unexpected compaction strategy: {:?}",
        comp_view.last_strategy
    );

    // 6. Local Streamable HTTP MCP (`McpUpsert` + `McpSync` + `McpCatalogSearch` + live `mcp_invoke`)!
    let (mcp_url, mcp_calls, stop_mcp) = spawn_mock_streamable_http_mcp_server().await;

    let mcp_up = send_unix_rpc(
        &core_sock,
        &C1Request::McpUpsert {
            project_id: project_id.to_owned(),
            server_id: "tracker".to_owned(),
            name: "Local Issue Tracker".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some(mcp_url),
            headers: BTreeMap::new(),
            allow_private_network: Some(true),
            auth_mode: None,
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            allowed_hosts: Vec::new(),
            sandbox: None,
        },
    )
    .await;
    assert!(matches!(mcp_up, C1Response::Ok { .. }), "got {mcp_up:?}");

    let mcp_sync = send_unix_rpc(
        &core_sock,
        &C1Request::McpSync {
            project_id: project_id.to_owned(),
            server_id: "tracker".to_owned(),
            acknowledge_schema_change: None,
        },
    )
    .await;
    assert!(
        matches!(
            mcp_sync,
            C1Response::McpSyncOk { ref sync, .. }
                if sync.tool_count == 1 && !sync.schema_change_pending
        ),
        "got {mcp_sync:?}"
    );

    let cat_search = send_unix_rpc(
        &core_sock,
        &C1Request::McpCatalogSearch {
            project_id: project_id.to_owned(),
            query: "ticket".to_owned(),
            server_id: Some("tracker".to_owned()),
            limit: Some(5),
        },
    )
    .await;
    assert!(matches!(
        cat_search,
        C1Response::McpCatalogSearchOk { ref tools }
            if tools.len() == 1 && tools[0].tool_name == "lookup_ticket"
    ));

    // Invoke the read-only MCP tool (`readOnlyHint: true` -> Tier 1 auto-allowed!) through `CALL_TOOL:`.
    let invoke_sub = send_unix_rpc(
        &core_sock,
        &C1Request::WorkSubmit {
            project_id: project_id.to_owned(),
            conversation_id: None,
            request_id: "req-mcp-invoke-1".to_owned(),
            content: r#"CALL_TOOL: mcp_invoke {"server":"tracker","tool":"lookup_ticket","arguments":{"ticketId":"C1-77"}}"#.to_owned(),
            attachments: Vec::new(),
            expected_draft: None,
            local_time_iso: None,
            timezone: None,
        },
    )
    .await;
    assert!(matches!(invoke_sub, C1Response::Ok { .. }));

    wait_until("MCP tool call completion", Duration::from_secs(10), || async {
        let st = query_status(&core_sock, project_id).await;
        (st.is_idle
            && st
                .messages
                .iter()
                .any(|m| m.role == "assistant" && m.text.contains("TICKET_OK:C1-77")))
        .then_some(())
    })
    .await;
    assert_eq!(mcp_calls.load(Ordering::SeqCst), 1);

    // 7. `ProjectBackup` -> mutate draft -> `ProjectVerifyBackup` -> `ProjectRestoreBackup`!
    let _ = send_unix_rpc(
        &core_sock,
        &C1Request::DraftSet {
            project_id: project_id.to_owned(),
            conversation_id: None,
            text: "draft-before-backup".to_owned(),
        },
    )
    .await;

    let backup_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ProjectBackup {
            project_id: project_id.to_owned(),
        },
    )
    .await;
    let backup_id = match backup_resp {
        C1Response::ProjectBackupOk { backup } => backup.backup_id,
        other => {
            assert!(matches!(other, C1Response::ProjectBackupOk { .. }), "got {other:?}");
            String::new()
        }
    };

    let _ = send_unix_rpc(
        &core_sock,
        &C1Request::DraftSet {
            project_id: project_id.to_owned(),
            conversation_id: None,
            text: "mutated-draft-after-backup".to_owned(),
        },
    )
    .await;
    assert_eq!(
        query_status(&core_sock, project_id).await.draft,
        "mutated-draft-after-backup"
    );

    let verify_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ProjectVerifyBackup {
            project_id: project_id.to_owned(),
            backup_id: backup_id.clone(),
        },
    )
    .await;
    assert!(matches!(
        verify_resp,
        C1Response::ProjectVerifyBackupOk {
            valid: true,
            sha256_ok: true,
            integrity_ok: true,
            ..
        }
    ));

    let restore_resp = send_unix_rpc(
        &core_sock,
        &C1Request::ProjectRestoreBackup {
            project_id: project_id.to_owned(),
            backup_id: backup_id.clone(),
            confirmed: true,
        },
    )
    .await;
    assert!(matches!(
        restore_resp,
        C1Response::ProjectRestoreBackupOk {
            ref safety_backup_id,
            new_epoch,
            ..
        } if !safety_backup_id.is_empty() && new_epoch >= 2
    ));

    let restored_st = query_status(&core_sock, project_id).await;
    assert_eq!(restored_st.draft, "draft-before-backup");
    assert_eq!(restored_st.authority.as_ref().map(|a| a.epoch), Some(2));

    let _ = stop_mcp.send(true);
    daemon.shutdown().await.expect("shutdown daemon");
    execd.stop().await;
}
