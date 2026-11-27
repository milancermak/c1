#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::disallowed_methods)]

//! Upgrade & backward-compatibility ("time-travel") tests verifying that newer C1 builds
//! cleanly open, migrate, and interoperate with frozen v1 SQLite databases, `jobs.json`
//! state files, and `c1.proto/1` / `transfer.*` wire frames with zero data loss.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use c1_cored::authority::{
    checkpoint_and_read_snapshot_sync, project_db_path, read_authority_sync,
};
use c1_cored::mcp_secrets::InMemoryMcpSecretStore;
use c1_cored::models::C1ModelMode;
use c1_cored::profile::{ProfileStore, UpsertProjectInput};
use c1_cored::server::{C1CoreDaemon, CoreDaemonConfig, CoreSimHooks, DaemonMode};
use c1_execd::jobs::RegistryActor;
use c1_proto::core::{AuthorityState, C1Request, C1Response};
use c1_proto::exec::{JobRecord, JobState, SandboxTier};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{
    BoundedJsonReader, DEFAULT_MAX_FRAME_BYTES, JsonLineWriter, PeerIdentity, StreamRpcConnection,
};
use rusqlite::Connection;

const V1_PROFILE_SQL: &str = include_str!("fixtures/compat_v1/v1_profile_legacy.sql");
const V1_PROJECT_AUTH_SQL: &str = include_str!("fixtures/compat_v1/v1_project_authority.sql");
const V1_JOBS_JSON: &str = include_str!("fixtures/compat_v1/v1_jobs.json");
const V1_WIRE_REQUESTS: &str = include_str!("fixtures/compat_v1/v1_wire_requests.jsonl");
const V1_WIRE_RESPONSES: &str = include_str!("fixtures/compat_v1/v1_wire_responses.jsonl");

#[tokio::test(flavor = "current_thread")]
async fn compat_v1_legacy_profile_sqlite_migrates_and_syncs_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let legacy_path = tmp.path().join("profile-v1.sqlite");
    {
        let conn = Connection::open(&legacy_path).expect("create legacy sqlite");
        conn.execute_batch(V1_PROFILE_SQL)
            .expect("apply v1_profile_legacy.sql");
    }

    // Opening with modern ProfileStore must migrate missing `writer_host_id` & `deleted` columns
    // without losing any v1 projects, hosts, preferences, or explain counts.
    let store = ProfileStore::open(legacy_path).expect("open & migrate legacy profile");
    let proj = store
        .get_project("proj-legacy")
        .await
        .expect("get project")
        .expect("v1 project must survive migration");
    assert_eq!(proj.epoch, 3);
    assert_eq!(proj.owner_id, "mac-core-v1");
    assert_eq!(proj.created_at_ms, 1_700_000_000_000);

    let hosts = store.list_hosts(false).await.expect("list hosts");
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].host_id, "host-briq");

    let op_prefs = store
        .list_operator_preferences()
        .await
        .expect("list operator prefs");
    assert_eq!(op_prefs.len(), 1);
    assert_eq!(op_prefs[0].key, "concise");

    let default_model = store
        .get_default_model()
        .await
        .expect("get default model")
        .expect("v1 default_model must survive migration");
    assert_eq!(default_model.provider, "anthropic");

    let next_count = store
        .increment_explain_count("mac-core-v2")
        .await
        .expect("increment explain count");
    assert_eq!(next_count, 5);

    // Bidirectional sync between upgraded v1 ProfileStore and fresh v2 ProfileStore must converge.
    let peer_store = ProfileStore::open(tmp.path().join("profile-v2.sqlite")).expect("open v2");
    let _ = peer_store
        .upsert_project(UpsertProjectInput {
            project_id: "proj-legacy".to_owned(),
            name: "Legacy Project".to_owned(),
            workspace_path: "/workspace/legacy".to_owned(),
            owner_id: "linux-core-v2".to_owned(),
            owner_socket: "/tmp/linux-core-v2.sock".to_owned(),
            epoch: 4,
            created_at_ms: Some(1_700_000_999_000),
            updated_at_ms: Some(1_700_000_999_000),
        })
        .await
        .expect("upsert v2 project");

    let snap_v1 = store.export_sync_snapshot().await.expect("export v1");
    let snap_v2 = peer_store.export_sync_snapshot().await.expect("export v2");
    let merged_v2 = peer_store
        .import_sync_snapshot(snap_v1)
        .await
        .expect("sync v1->v2");
    let merged_v1 = store
        .import_sync_snapshot(snap_v2)
        .await
        .expect("sync v2->v1");
    assert_eq!(merged_v1.projects, merged_v2.projects);
    assert_eq!(merged_v1.projects[0].created_at_ms, 1_700_000_000_000);
    assert_eq!(merged_v1.projects[0].epoch, 4);

    store.close().await.expect("close v1");
    peer_store.close().await.expect("close v2");
}

#[tokio::test(flavor = "current_thread")]
async fn compat_v1_project_authority_upgrades_and_opens_on_live_core_daemon() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let ws_dir = tmp.path().join("ws");
    let db_path = project_db_path(&data_dir, "proj-legacy");
    std::fs::create_dir_all(db_path.parent().unwrap()).expect("mkdir project dir");
    {
        let conn = Connection::open(&db_path).expect("create v1 project db");
        conn.execute_batch(V1_PROJECT_AUTH_SQL)
            .expect("apply v1_project_authority.sql");
    }

    let before = read_authority_sync(&db_path)
        .expect("read v1 authority")
        .expect("authority row present");
    assert_eq!(before.epoch, 3);
    assert_eq!(before.state, AuthorityState::Active);

    // Boot a modern C1CoreDaemon directly against the frozen v1 project.sqlite.
    let daemon = Box::pin(C1CoreDaemon::start_with_sim_hooks(
        CoreDaemonConfig {
            socket_path: config_dir.join("unused.sock"),
            config_dir,
            data_dir: data_dir.clone(),
            owner_id: "mac-core-v1".to_owned(),
            project_id: "proj-legacy".to_owned(),
            project_name: Some("Legacy Project".to_owned()),
            workspace_path: ws_dir,
            execd_socket: "sim://unused-exec".to_owned(),
            core_keypair: Some(ComponentKeypair::from_seed([0x55; 32])),
            mode: DaemonMode::Active,
            model_mode: C1ModelMode::Faux,
            faux_command: None,
            keychain_bin: None,
            keychain_service: None,
            allow_insecure_textual_keyring: true,
            mcp_secrets: Some(Arc::new(InMemoryMcpSecretStore::new())),
        },
        CoreSimHooks {
            sim_endpoint: Some("sim://compat-core.sock".to_owned()),
            peer_stream_opener: None,
            exec_stream_opener: None,
        },
    ))
    .await
    .expect("boot modern C1CoreDaemon on v1 project db");

    // Verify status preserves v1 epoch 3 and accepts modern DraftSet writes.
    let status = Box::pin(daemon.dispatch_rpc(C1Request::ProjectStatus {
        project_id: "proj-legacy".to_owned(),
        conversation_id: None,
        memory_query: None,
    }))
    .await;
    match status {
        C1Response::ProjectStatusOk(payload) => {
            let auth = payload.authority.expect("authority payload");
            assert_eq!(auth.epoch, 3);
            assert_eq!(auth.state, AuthorityState::Active);
        }
        other => panic!("expected ProjectStatusOk on upgraded v1 db, got {other:?}"),
    }

    let draft_res = Box::pin(daemon.dispatch_rpc(C1Request::DraftSet {
        project_id: "proj-legacy".to_owned(),
        conversation_id: None,
        text: "saved after upgrade".to_owned(),
    }))
    .await;
    assert!(matches!(draft_res, C1Response::Ok { .. }));

    daemon.shutdown().await.expect("shutdown daemon");
}

#[test]
fn compat_v1_execd_jobs_json_deserializes_defaults_and_marks_running_lost() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("exec-state");
    let ws_dir = tmp.path().join("ws");
    std::fs::create_dir_all(&state_dir).expect("mkdir state");
    std::fs::create_dir_all(&ws_dir).expect("mkdir ws");
    std::fs::write(state_dir.join("jobs.json"), V1_JOBS_JSON).expect("write v1 jobs.json");

    let (actor, _tx) = RegistryActor::open(
        state_dir.clone(),
        ws_dir,
        state_dir.join("execd.sock"),
        "gen-v2".to_owned(),
    )
    .expect("modern RegistryActor must open frozen v1 jobs.json");
    drop(actor);

    let upgraded_raw =
        std::fs::read_to_string(state_dir.join("jobs.json")).expect("read upgraded jobs.json");
    let jobs: Vec<JobRecord> =
        serde_json::from_str(&upgraded_raw).expect("parse upgraded jobs.json");
    assert_eq!(jobs.len(), 2);

    let exited = jobs
        .iter()
        .find(|j| j.job_id == "job-v1-exited")
        .expect("exited job preserved");
    assert_eq!(exited.sandbox, SandboxTier::WorkspaceWrite);
    assert!(!exited.timed_out);
    assert!(exited.capability_violations.is_empty());
    assert!(matches!(
        exited.state,
        JobState::Exited {
            exit_code: Some(0),
            ..
        }
    ));

    let running = jobs
        .iter()
        .find(|j| j.job_id == "job-v1-running")
        .expect("running job preserved");
    assert_eq!(
        running.state,
        JobState::LostOnExecutorRestart {
            prior_generation: "gen-v1".to_owned()
        }
    );
}

#[test]
fn compat_v1_c1_proto_wire_requests_and_responses_roundtrip() {
    let mut req_count = 0usize;
    for line in V1_WIRE_REQUESTS.lines().filter(|l| !l.trim().is_empty()) {
        let parsed: C1Request = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("failed decoding frozen v1 C1Request `{line}`: {e}"));
        let reencoded = serde_json::to_string(&parsed).expect("re-encode C1Request");
        let _: C1Request = serde_json::from_str(&reencoded).expect("roundtrip C1Request");
        req_count += 1;
    }
    assert!(req_count >= 10);

    let mut resp_count = 0usize;
    for line in V1_WIRE_RESPONSES.lines().filter(|l| !l.trim().is_empty()) {
        let parsed: C1Response = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("failed decoding frozen v1 C1Response `{line}`: {e}"));
        let reencoded = serde_json::to_string(&parsed).expect("re-encode C1Response");
        let _: C1Response = serde_json::from_str(&reencoded).expect("roundtrip C1Response");
        resp_count += 1;
    }
    assert!(resp_count >= 5);
}

#[tokio::test(flavor = "current_thread")]
async fn compat_v1_transfer_wire_frames_accepted_by_live_core_daemon() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // Build a valid minimal v1 project snapshot to send over legacy transfer.stage wire frame
    // (explicitly omitting newer optional fields like `mcpSecrets`).
    let src_db = tmp.path().join("src.sqlite");
    {
        let conn = Connection::open(&src_db).expect("create src db");
        conn.execute_batch(V1_PROJECT_AUTH_SQL)
            .expect("apply v1 authority");
    }
    let snap = checkpoint_and_read_snapshot_sync(&src_db).expect("snapshot src db");

    let cfg_dir = tmp.path().join("dst-cfg");
    let data_dir = tmp.path().join("dst-data");
    let ws_dir = tmp.path().join("dst-ws");
    let dst = Box::pin(C1CoreDaemon::start_with_sim_hooks(
        CoreDaemonConfig {
            socket_path: cfg_dir.join("unused.sock"),
            config_dir: cfg_dir,
            data_dir: data_dir.clone(),
            owner_id: "core-v2".to_owned(),
            project_id: "proj-legacy".to_owned(),
            project_name: Some("Legacy Project".to_owned()),
            workspace_path: ws_dir,
            execd_socket: "sim://unused-exec".to_owned(),
            core_keypair: Some(ComponentKeypair::from_seed([0x66; 32])),
            mode: DaemonMode::Standby,
            model_mode: C1ModelMode::Faux,
            faux_command: None,
            keychain_bin: None,
            keychain_service: None,
            allow_insecure_textual_keyring: true,
            mcp_secrets: Some(Arc::new(InMemoryMcpSecretStore::new())),
        },
        CoreSimHooks {
            sim_endpoint: Some("sim://core-v2.sock".to_owned()),
            peer_stream_opener: None,
            exec_stream_opener: None,
        },
    ))
    .await
    .expect("start standby v2 Core");

    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    let (srv_r, srv_w) = tokio::io::split(server_end);
    let srv_daemon = dst.clone();
    let srv_task = tokio::spawn(async move {
        let conn = StreamRpcConnection::new(PeerIdentity::StdioBridge, srv_r, srv_w);
        srv_daemon.serve_connection(conn).await;
    });

    let (cli_r, cli_w) = tokio::io::split(client_end);
    let mut reader = BoundedJsonReader::new(cli_r, DEFAULT_MAX_FRAME_BYTES);
    let mut writer = JsonLineWriter::new(cli_w);

    // Send frozen v1-shape `transfer.stage` omitting `mcpSecrets`.
    let stage_frame = serde_json::json!({
        "type": "transfer.stage",
        "projectId": "proj-legacy",
        "name": "Legacy Project",
        "workspacePath": "/workspace/legacy",
        "newEpoch": 4,
        "targetOwnerId": "core-v2",
        "snapshotBase64": BASE64_STANDARD.encode(&snap.bytes),
        "sha256": snap.sha256,
    });
    writer
        .send_line(&stage_frame.to_string())
        .await
        .expect("send legacy transfer.stage");
    let stage_reply = reader
        .recv_json::<C1Response>()
        .await
        .expect("read stage reply")
        .expect("non-eof");
    assert!(
        matches!(stage_reply, C1Response::Ok { .. }),
        "v2 Core must accept legacy v1 transfer.stage without mcpSecrets: {stage_reply:?}"
    );

    // Send frozen v1-shape `transfer.activate`.
    let activate_frame = serde_json::json!({
        "type": "transfer.activate",
        "projectId": "proj-legacy",
        "expectedEpoch": 4,
    });
    writer
        .send_line(&activate_frame.to_string())
        .await
        .expect("send legacy transfer.activate");
    let activate_reply = reader
        .recv_json::<C1Response>()
        .await
        .expect("read activate reply")
        .expect("non-eof");
    assert!(
        matches!(activate_reply, C1Response::Ok { .. }),
        "v2 Core must accept legacy v1 transfer.activate: {activate_reply:?}"
    );

    let after = read_authority_sync(&project_db_path(&data_dir, "proj-legacy"))
        .expect("read authority")
        .expect("authority present");
    assert_eq!(after.state, AuthorityState::Active);
    assert_eq!(after.epoch, 4);
    assert_eq!(after.owner_id, "core-v2");

    drop(writer);
    drop(reader);
    let _ = srv_task.await;
    dst.shutdown().await.expect("shutdown dst");
}
