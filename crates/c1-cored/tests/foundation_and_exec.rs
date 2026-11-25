#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use c1_cored::authority::{
    ProjectLock, UpdateAuthorityOptions, checkpoint_and_read_snapshot_sync,
    init_or_read_authority_sync, open_hardened_project_storage, project_db_path, project_lock_path,
    read_authority_sync, read_live_snapshot_copy_sync, stage_snapshot_sync, update_authority_sync,
};
use c1_cored::backups::{
    CreateProjectBackupParams, create_project_backup_sync, list_project_backups_sync,
    read_verified_backup_bytes_sync, verify_project_backup_sync,
};
use c1_cored::credentials::{KeychainCredentialStore, KeychainStoreOptions};
use c1_cored::exec_client::{
    ExecClient, FsEditRequestParams, FsListParams, FsReadParams, FsSearchParams, FsWriteParams,
    JobAttachParams, JobStartParams,
};
use c1_cored::models::{BuildC1ModelsOptions, C1ModelMode, build_c1_models, extract_message_text};
use c1_cored::oauth::{OAuthFlowManager, OAuthManagerOptions};
use c1_cored::paths::{load_or_create_core_keypair, resolve_c1_paths_from};
use c1_cored::profile::{
    ProfileStore, UpsertHostInput, UpsertOperatorPreferenceInput, UpsertPreferenceInput,
    UpsertProjectInput,
};
use c1_cored::remote_job::{SimpleExecExtensionDeps, create_exec_extension};
use c1_cored::security::{
    ApprovalGrantSource, C1SecurityGate, DecideApprovalParams, DefaultEscalationPolicy,
    EscalationContext, EscalationPolicy, ExecClientSecurityPolicy, ExecutorIdentitySnapshot,
    GrantScope, PolicyScopeKind, approvals_doc, c1_policy_rules_doc, decide_parked_approval,
};
use c1_cored::shared::ExecTemplateRunner;
use c1_proto::core::{AuthorityState, ModelSelection, MovedTarget};
use c1_proto::exec::{CapabilityKind, JobState, SandboxTier};
use pi_ai::{
    Credential, CredentialKind, CredentialStore, InMemoryCredentialStore, ModelsError,
    OAuthHttpClient, OAuthHttpRequest, OAuthHttpResponse,
};
use pi_durable::{
    AgentChange, Extension, Harness, HarnessOptions, HarnessSettings, MemoryStorage, ModelRef,
    ROOT_CONVERSATION_ID, Storage, define_tool,
};
use pi_foundation::{AbortSignal, background_context};
use pi_schema::{obj, req, str_schema};
use serde::Deserialize;
use tempfile::TempDir;
use tokio::process::{Child, Command};
use tokio::sync::watch;

fn resolve_c1_execd_binary() -> PathBuf {
    let candidates = [
        PathBuf::from("/Users/m/projects/c1/target/debug/c1-execd"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/c1-execd"),
    ];
    for candidate in &candidates {
        if candidate.is_file() {
            return candidate.clone();
        }
    }
    let status = std::process::Command::new("cargo")
        .args(["build", "-p", "c1-execd"])
        .status()
        .expect("spawn cargo build -p c1-execd");
    assert!(status.success(), "cargo build -p c1-execd must succeed");
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .expect("c1-execd binary present after build")
}

struct SpawnedExecd {
    child: Child,
    socket_path: PathBuf,
}

impl SpawnedExecd {
    async fn start(
        bin: &Path,
        socket_path: PathBuf,
        state_dir: &Path,
        workspace: &Path,
        executor_id: &str,
        core_pubkey_hex: &str,
    ) -> Self {
        std::fs::create_dir_all(state_dir).unwrap();
        std::fs::create_dir_all(workspace).unwrap();
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let child = Command::new(bin)
            .arg("--socket")
            .arg(&socket_path)
            .arg("--state-dir")
            .arg(state_dir)
            .arg("--workspace")
            .arg(workspace)
            .arg("--executor-id")
            .arg(executor_id)
            .arg("--core-pubkey")
            .arg(core_pubkey_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn c1-execd");

        for _ in 0..80 {
            if socket_path.exists() && tokio::net::UnixStream::connect(&socket_path).await.is_ok() {
                return Self { child, socket_path };
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            socket_path.exists(),
            "c1-execd socket did not become ready at {}",
            socket_path.display()
        );
        Self { child, socket_path }
    }

    async fn stop(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[test]
fn paths_and_core_ed25519_keypair_persistence() {
    let home = Path::new("/Users/operator");
    let mac_paths = resolve_c1_paths_from(|_| None, true, home);
    assert_eq!(
        mac_paths.config_dir,
        PathBuf::from("/Users/operator/Library/Application Support/c1/config")
    );
    assert_eq!(
        mac_paths.data_dir,
        PathBuf::from("/Users/operator/Library/Application Support/c1/data")
    );
    assert_eq!(
        mac_paths.run_dir,
        PathBuf::from("/Users/operator/Library/Application Support/c1/run")
    );
    assert_eq!(
        mac_paths.profile_db_path,
        PathBuf::from("/Users/operator/Library/Application Support/c1/config/profile.sqlite")
    );
    assert_eq!(
        mac_paths.core_seed_path,
        PathBuf::from("/Users/operator/Library/Application Support/c1/config/core.seed")
    );

    let linux_paths = resolve_c1_paths_from(
        |k| match k {
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".to_owned()),
            "C1_DATA_DIR" => Some("/custom/c1-data".to_owned()),
            _ => None,
        },
        false,
        Path::new("/home/op"),
    );
    assert_eq!(linux_paths.config_dir, PathBuf::from("/home/op/.config/c1"));
    assert_eq!(linux_paths.data_dir, PathBuf::from("/custom/c1-data"));
    assert_eq!(linux_paths.run_dir, PathBuf::from("/run/user/1000/c1"));

    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("config");
    let kp1 = load_or_create_core_keypair(&cfg_dir).unwrap();
    let seed_meta = std::fs::symlink_metadata(cfg_dir.join("core.seed")).unwrap();
    assert_eq!(seed_meta.permissions().mode() & 0o777, 0o600);

    let pub_path = cfg_dir.join("core.pub");
    let pub_meta = std::fs::symlink_metadata(&pub_path).unwrap();
    assert_eq!(pub_meta.permissions().mode() & 0o777, 0o644);
    let pub_contents = std::fs::read_to_string(&pub_path).unwrap();
    assert_eq!(pub_contents.trim(), kp1.public_key().to_hex());

    let kp2 = load_or_create_core_keypair(&cfg_dir).unwrap();
    assert_eq!(kp1.public_key(), kp2.public_key());

    // Symlinked core.seed must be rejected fail-closed.
    let bad_dir = tmp.path().join("symlink-cfg");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::os::unix::fs::symlink(cfg_dir.join("core.seed"), bad_dir.join("core.seed")).unwrap();
    let err = load_or_create_core_keypair(&bad_dir).unwrap_err();
    assert!(err.contains("symlink"), "got: {err}");
}

#[tokio::test]
async fn profile_store_monotonic_epochs_lww_sync_lock_authority_and_backups() {
    let tmp = TempDir::new().unwrap();
    let profile_a = ProfileStore::open(tmp.path().join("host-a/profile.sqlite")).unwrap();
    let profile_b = ProfileStore::open(tmp.path().join("host-b/profile.sqlite")).unwrap();

    // 1. Strictly monotonic project epochs.
    let p_e2 = profile_a
        .upsert_project(UpsertProjectInput {
            project_id: "proj-1".to_owned(),
            name: "Alpha".to_owned(),
            workspace_path: "/ws/alpha".to_owned(),
            owner_id: "core-a".to_owned(),
            owner_socket: "/run/core-a.sock".to_owned(),
            epoch: 2,
            created_at_ms: Some(1_000),
            updated_at_ms: Some(2_000),
        })
        .await
        .unwrap();
    assert_eq!(p_e2.epoch, 2);

    // Stale epoch 1 must NOT overwrite epoch 2 even with a newer timestamp!
    let stale_attempt = profile_a
        .upsert_project(UpsertProjectInput {
            project_id: "proj-1".to_owned(),
            name: "Stale".to_owned(),
            workspace_path: "/ws/stale".to_owned(),
            owner_id: "core-old".to_owned(),
            owner_socket: "/run/old.sock".to_owned(),
            epoch: 1,
            created_at_ms: Some(1_000),
            updated_at_ms: Some(9_999),
        })
        .await
        .unwrap();
    assert_eq!(stale_attempt.epoch, 2);
    assert_eq!(stale_attempt.owner_id, "core-a");
    assert_eq!(stale_attempt.name, "Alpha");

    // 2. Host & preference LWW `(updated_at_ms, writer_host_id)` merge across peers.
    profile_a
        .upsert_host(UpsertHostInput {
            host_id: "exec-1".to_owned(),
            name: "Exec Old".to_owned(),
            kind: "executor".to_owned(),
            endpoint: "/tmp/old.sock".to_owned(),
            writer_host_id: "host-a".to_owned(),
            updated_at_ms: Some(5_000),
            deleted: false,
        })
        .await
        .unwrap();
    profile_b
        .upsert_host(UpsertHostInput {
            host_id: "exec-1".to_owned(),
            name: "Exec Tie Winner".to_owned(),
            kind: "executor".to_owned(),
            endpoint: "/tmp/winner.sock".to_owned(),
            writer_host_id: "host-z".to_owned(),
            updated_at_ms: Some(5_000),
            deleted: false,
        })
        .await
        .unwrap();

    profile_b
        .upsert_project(UpsertProjectInput {
            project_id: "proj-1".to_owned(),
            name: "Alpha Moved".to_owned(),
            workspace_path: "/ws/alpha".to_owned(),
            owner_id: "core-b".to_owned(),
            owner_socket: "/run/core-b.sock".to_owned(),
            epoch: 3,
            created_at_ms: Some(1_000),
            updated_at_ms: Some(2_500),
        })
        .await
        .unwrap();

    profile_b
        .set_default_model(
            ModelSelection {
                provider: "anthropic".to_owned(),
                model_id: "claude-opus-5-5".to_owned(),
            },
            "host-b",
        )
        .await
        .unwrap();
    profile_b
        .upsert_operator_preference(UpsertOperatorPreferenceInput {
            key: "tone".to_owned(),
            label: "Tone".to_owned(),
            value: "concise".to_owned(),
            category: Some("communication".to_owned()),
            writer_host_id: "host-b".to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(
        profile_b.increment_explain_count("host-b").await.unwrap(),
        1
    );
    assert_eq!(
        profile_b.increment_explain_count("host-b").await.unwrap(),
        2
    );

    let snap_b = profile_b.export_sync_snapshot().await.unwrap();
    let merged_a = profile_a.import_sync_snapshot(snap_b).await.unwrap();
    assert_eq!(merged_a.projects[0].epoch, 3);
    assert_eq!(merged_a.projects[0].owner_id, "core-b");
    assert_eq!(
        profile_a
            .get_host("exec-1")
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        "/tmp/winner.sock"
    );
    assert_eq!(
        profile_a.get_default_model().await.unwrap(),
        Some(ModelSelection {
            provider: "anthropic".to_owned(),
            model_id: "claude-opus-5-5".to_owned(),
        })
    );
    let op_prefs = profile_a.list_operator_preferences().await.unwrap();
    assert_eq!(op_prefs.len(), 1);
    assert_eq!(op_prefs[0].value, "concise");

    // Stale preference write is ignored by LWW.
    profile_a
        .upsert_preference(UpsertPreferenceInput {
            key: "op_pref:tone".to_owned(),
            value_json: r#"{"label":"Tone","value":"verbose"}"#.to_owned(),
            writer_host_id: "host-a".to_owned(),
            updated_at_ms: Some(1),
            deleted: false,
        })
        .await
        .unwrap();
    assert_eq!(
        profile_a.list_operator_preferences().await.unwrap()[0].value,
        "concise"
    );

    profile_a.close().await.unwrap();
    profile_b.close().await.unwrap();

    // 3. ProjectLock live-PID contention & stale-PID reclamation (`rustix::process::test_kill_process`).
    let data_dir = tmp.path().join("data");
    let lock_path = project_lock_path(&data_dir, "proj-1");
    std::fs::create_dir_all(lock_path.parent().unwrap()).unwrap();

    // Write a lock file referencing a guaranteed-dead PID (`i32::MAX - 1`).
    std::fs::write(
        &lock_path,
        r#"{"pid":2147483646,"ownerId":"crashed-core","acquiredAtMs":100}"#,
    )
    .unwrap();
    let mut lock1 = ProjectLock::new(&lock_path);
    lock1.acquire("core-live").unwrap();
    assert!(lock1.is_held());
    let lock_mode = std::fs::symlink_metadata(&lock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(lock_mode, 0o600);

    // Spawn a short-lived child process so we have a genuinely DIFFERENT live PID to test contention!
    let mut sleeper = std::process::Command::new("sleep")
        .arg("10")
        .spawn()
        .unwrap();
    let live_other_pid = sleeper.id();
    lock1.release();
    std::fs::write(
        &lock_path,
        format!(r#"{{"pid":{live_other_pid},"ownerId":"other-live-core","acquiredAtMs":200}}"#),
    )
    .unwrap();
    let mut contending_lock = ProjectLock::new(&lock_path);
    let contend_err = contending_lock.acquire("core-2").unwrap_err();
    assert!(
        contend_err.contains("is held by live process"),
        "got: {contend_err}"
    );

    // Kill the sleeper process and verify `ProjectLock` reclaims the now-dead PID!
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    contending_lock.acquire("core-2").unwrap();
    assert!(contending_lock.is_held());
    contending_lock.release();

    // 4. `c1_authority` & `backups` SHA-256 + SQLite integrity verification and tamper rejection.
    let db_path = project_db_path(&data_dir, "proj-1");
    let init_rec = init_or_read_authority_sync(&db_path, "proj-1", "core-a", 1).unwrap();
    assert_eq!(init_rec.state, AuthorityState::Active);
    assert_eq!(init_rec.epoch, 1);

    // Initialize durable tables too so `VACUUM INTO` copies realistic schema.
    let storage = open_hardened_project_storage(&db_path, false)
        .await
        .unwrap();
    storage.close(&background_context()).await.unwrap();

    let fenced = update_authority_sync(
        &db_path,
        AuthorityState::Fenced,
        Some(UpdateAuthorityOptions {
            epoch: Some(1),
            owner_id: Some("core-a".to_owned()),
            moved_to: Some(MovedTarget {
                owner_id: "core-b".to_owned(),
                socket: "/run/core-b.sock".to_owned(),
                epoch: 2,
            }),
        }),
    )
    .unwrap();
    assert_eq!(fenced.state, AuthorityState::Fenced);
    assert_eq!(fenced.moved_to.as_ref().unwrap().epoch, 2);

    let live_snap = read_live_snapshot_copy_sync(&db_path).unwrap();
    let ckpt_snap = checkpoint_and_read_snapshot_sync(&db_path).unwrap();
    assert!(!live_snap.bytes.is_empty());
    assert!(!ckpt_snap.bytes.is_empty());

    // Tampered expected SHA-256 must fail closed before touching target DB.
    let target_db = project_db_path(&data_dir, "proj-staged");
    assert!(
        stage_snapshot_sync(
            &target_db,
            "proj-staged",
            2,
            "core-b",
            &live_snap.bytes,
            "0000000000000000000000000000000000000000000000000000000000000000"
        )
        .is_err()
    );
    let staged = stage_snapshot_sync(
        &target_db,
        "proj-staged",
        2,
        "core-b",
        &live_snap.bytes,
        &live_snap.sha256,
    )
    .unwrap();
    assert_eq!(staged.state, AuthorityState::Staging);
    assert_eq!(staged.epoch, 2);
    assert_eq!(staged.owner_id, "core-b");
    assert!(staged.moved_to.is_none());
    assert_eq!(read_authority_sync(&target_db).unwrap(), Some(staged));

    let backup = create_project_backup_sync(&CreateProjectBackupParams {
        data_dir: data_dir.clone(),
        project_id: "proj-1".to_owned(),
        db_path: db_path.clone(),
        epoch: 2,
        owner_id: "core-b".to_owned(),
    })
    .unwrap();
    let listed = list_project_backups_sync(&data_dir, "proj-1").unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].backup_id, backup.backup_id);

    let verified = verify_project_backup_sync(&data_dir, "proj-1", &backup.backup_id);
    assert!(verified.valid, "detail: {}", verified.detail);
    assert!(verified.sha256_ok);
    assert!(verified.integrity_ok);

    let restored_bytes =
        read_verified_backup_bytes_sync(&data_dir, "proj-1", &backup.backup_id).unwrap();
    assert_eq!(restored_bytes.sha256, backup.sha256);
    assert_eq!(restored_bytes.backup_epoch, 2);

    // Corrupting the backup snapshot on disk must fail SHA-256 verification and refuse restore!
    let mut corrupted = std::fs::read(&backup.path).unwrap();
    corrupted.extend_from_slice(b"TAMPERED_BYTES");
    std::fs::write(&backup.path, &corrupted).unwrap();
    let tampered_check = verify_project_backup_sync(&data_dir, "proj-1", &backup.backup_id);
    assert!(!tampered_check.valid);
    assert!(!tampered_check.sha256_ok);
    assert!(read_verified_backup_bytes_sync(&data_dir, "proj-1", &backup.backup_id).is_err());
}

struct MockOAuthHttp;

impl OAuthHttpClient for MockOAuthHttp {
    fn execute<'a>(
        &'a self,
        request: OAuthHttpRequest,
        _signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthHttpResponse, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            let body = if request.url.contains("platform.claude.com/v1/oauth/token") {
                r#"{"access_token":"sk-ant-oat-test-123","refresh_token":"rt-ant-456","expires_in":3600}"#
                    .to_owned()
            } else if request.url.contains("/login/device/code") {
                r#"{"device_code":"dc-1","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","interval":0,"expires_in":60}"#
                    .to_owned()
            } else if request.url.contains("/login/oauth/access_token") {
                r#"{"access_token":"ghu_mock_token"}"#.to_owned()
            } else if request.url.contains("/copilot_internal/v2/token") {
                r#"{"token":"tid=1;proxy-ep=proxy.individual.githubcopilot.com","expires_at":4102444800}"#
                    .to_owned()
            } else {
                r#"{"error":"unexpected_url"}"#.to_owned()
            };
            Ok(OAuthHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body,
            })
        })
    }
}

#[tokio::test]
async fn keychain_store_oauth_flows_and_faux_harness_scripting() {
    let tmp = TempDir::new().unwrap();

    // 1. Mock `c1-keychain` Python/shell script verifying stdin-only secret IPC & host preservation.
    let store_dir = tmp.path().join("mock-keychain-db");
    std::fs::create_dir_all(&store_dir).unwrap();
    let script_path = tmp.path().join("mock-c1-keychain.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
DB="{}"
REQ="$(cat)"
python3 - "$DB" "$REQ" "$@" <<'PY'
import json, os, sys
db_dir = sys.argv[1]
req = json.loads(sys.argv[2])
cli_args = sys.argv[3:]
for a in cli_args:
    if "sk-secret" in a:
        print(json.dumps({{"status": "error", "message": "secret leaked in argv"}}))
        sys.exit(1)
idx_path = os.path.join(db_dir, "_index.json")
index = json.load(open(idx_path)) if os.path.exists(idx_path) else []
op = req["op"]
if op == "get":
    p = os.path.join(db_dir, req["provider_id"] + ".json")
    val = open(p).read() if os.path.exists(p) else None
    out = {{"status": "ok"}}
    if val is not None:
        out["credential_json"] = val
    print(json.dumps(out))
elif op == "set":
    pid = req["provider_id"]
    open(os.path.join(db_dir, pid + ".json"), "w").write(req["credential_json"])
    index = [e for e in index if e["providerId"] != pid]
    index.append({{"providerId": pid, "credentialType": req["credential_type"]}})
    json.dump(index, open(idx_path, "w"))
    print(json.dumps({{"status": "ok"}}))
elif op == "delete":
    pid = req["provider_id"]
    p = os.path.join(db_dir, pid + ".json")
    if os.path.exists(p):
        os.remove(p)
    index = [e for e in index if e["providerId"] != pid]
    json.dump(index, open(idx_path, "w"))
    print(json.dumps({{"status": "ok"}}))
elif op == "list":
    print(json.dumps({{"status": "ok", "entries": index}}))
PY
"#,
        store_dir.display()
    );
    std::fs::write(&script_path, script).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut kc_opts = KeychainStoreOptions::new(&script_path);
    kc_opts.service_name = Some("dev.c1.test".to_owned());
    let kc_store = KeychainCredentialStore::new(kc_opts);

    // Write API key with empty allowed_hosts -> store must populate provider default allowed_hosts!
    kc_store
        .write(
            "anthropic",
            Credential::ApiKey {
                key: "sk-secret-ant-999".into(),
                allowed_hosts: Vec::new(),
                metadata: BTreeMap::new(),
            },
            None,
        )
        .await
        .unwrap();

    let listed = kc_store.list(None).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].provider, "anthropic");
    assert_eq!(listed[0].kind, CredentialKind::ApiKey);
    assert_eq!(listed[0].allowed_hosts, vec!["api.anthropic.com"]);

    // Fresh store instance reads from disk via `c1-keychain` `get` and preserves allowed_hosts.
    let kc_store2 = KeychainCredentialStore::new(KeychainStoreOptions::new(&script_path));
    let loaded = kc_store2.read("anthropic", None).await.unwrap().unwrap();
    assert_eq!(loaded.allowed_hosts(), &["api.anthropic.com"]);
    kc_store2.delete("anthropic", None).await.unwrap();
    assert!(kc_store2.read("anthropic", None).await.unwrap().is_none());

    // 2. OAuthFlowManager PKCE (`anthropic`) & Device-Code (`github-copilot`).
    let cred_mem: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
    let mut oauth_opts = OAuthManagerOptions::new(Arc::clone(&cred_mem), "dev-1");
    oauth_opts.http = Arc::new(MockOAuthHttp);
    oauth_opts.device_poll_min_interval_ms = Some(10);
    let oauth_mgr = OAuthFlowManager::with_options(oauth_opts);

    let ant_flow = oauth_mgr.start("anthropic").await.unwrap();
    assert_eq!(ant_flow.status, "pending");
    assert!(
        ant_flow
            .auth_url
            .as_deref()
            .unwrap()
            .contains("claude.ai/oauth/authorize")
    );
    let state_param = url::Url::parse(ant_flow.auth_url.as_deref().unwrap())
        .unwrap()
        .query_pairs()
        .find_map(|(k, v)| (k == "state").then(|| v.into_owned()))
        .unwrap();
    let completed_ant = oauth_mgr
        .submit_prompt(&ant_flow.flow_id, &format!("authcode123#{state_param}"))
        .await
        .unwrap();
    assert_eq!(completed_ant.status, "completed");
    let stored_ant = cred_mem.read("anthropic", None).await.unwrap().unwrap();
    assert_eq!(stored_ant.kind(), CredentialKind::OAuth);

    let gh_flow = oauth_mgr.start("github-copilot").await.unwrap();
    assert_eq!(gh_flow.device_code.as_deref(), Some("ABCD-1234"));
    for _ in 0..100 {
        if oauth_mgr
            .get_status(&gh_flow.flow_id)
            .await
            .is_some_and(|f| f.status != "pending")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let gh_final = oauth_mgr.get_status(&gh_flow.flow_id).await.unwrap();
    assert_eq!(gh_final.status, "completed", "error: {:?}", gh_final.error);
    assert!(
        cred_mem
            .read("github-copilot", None)
            .await
            .unwrap()
            .is_some()
    );

    // 3. `build_c1_models("faux")` + `pi_durable::Harness` scripted `PLAIN_REPLY:` and `CALL_TOOL:`.
    let built = build_c1_models(BuildC1ModelsOptions::faux());
    assert_eq!(built.mode, C1ModelMode::Faux);
    assert_eq!(built.default_model.provider, "c1-faux");
    assert_eq!(built.default_model.model_id, "faux-1");

    #[derive(Deserialize)]
    struct EchoArgs {
        word: String,
    }
    let echo_tool = define_tool(
        "echo_upper",
        "Uppercases word",
        obj([("word", req(str_schema()))]),
        |args: EchoArgs, _ctx| async move {
            Ok(pi_durable::ToolExecutionResult::text(
                args.word.to_ascii_uppercase(),
            ))
        },
    );
    let test_ext = Extension {
        name: "test-ext".to_owned(),
        tools: vec![echo_tool],
        ..Extension::default()
    };

    let ctx = background_context();
    let harness = Harness::open(
        MemoryStorage::new(),
        HarnessOptions {
            models: Some(built.models),
            extensions: vec![test_ext],
            settings: HarnessSettings {
                default_model: Some(ModelRef::new("c1-faux", "faux-1")),
                auto_compact: false,
                ..HarnessSettings::default()
            },
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv = harness.root_conversation(&ctx).await.unwrap();
    let _ = conv
        .configure(
            AgentChange {
                extensions: Some(vec!["test-ext".to_owned()]),
                ..AgentChange::default()
            },
            &ctx,
        )
        .await
        .unwrap();

    conv.submit_text("PLAIN_REPLY: hello from faux", &ctx)
        .await
        .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();

    let snap1 = conv.view(&ctx).await.unwrap();
    let last_text1 = snap1
        .entries
        .iter()
        .rev()
        .find_map(|e| e.model.as_ref()?.first().map(extract_message_text))
        .unwrap();
    assert_eq!(last_text1, "hello from faux");

    conv.submit_text(r#"CALL_TOOL: echo_upper {"word":"rust-core"}"#, &ctx)
        .await
        .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();

    let snap2 = conv.view(&ctx).await.unwrap();
    let last_text2 = snap2
        .entries
        .iter()
        .rev()
        .find_map(|e| e.model.as_ref()?.first().map(extract_message_text))
        .unwrap();
    assert_eq!(last_text2, "FINAL_SUMMARY:RUST-CORE");

    // Verify compaction prompt scripting emits `warm_prefix_fork` and `cold_serialized`.
    conv.submit_text("[C1 CHECKPOINT — STOP EXECUTION NOW]\n\nSummarize.", &ctx)
        .await
        .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();
    let snap3 = conv.view(&ctx).await.unwrap();
    let warm_summary = snap3
        .entries
        .iter()
        .rev()
        .find_map(|e| e.model.as_ref()?.first().map(extract_message_text))
        .unwrap();
    assert!(
        warm_summary.contains("warm_prefix_fork"),
        "got: {warm_summary}"
    );

    conv.submit_text(
        "<conversation>\nuser: hi\n</conversation>\n\n[C1 CHECKPOINT — STOP EXECUTION NOW]",
        &ctx,
    )
    .await
    .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();
    let snap4 = conv.view(&ctx).await.unwrap();
    let cold_summary = snap4
        .entries
        .iter()
        .rev()
        .find_map(|e| e.model.as_ref()?.first().map(extract_message_text))
        .unwrap();
    assert!(
        cold_summary.contains("cold_serialized"),
        "got: {cold_summary}"
    );

    harness.close(&ctx).await.unwrap();
}

#[tokio::test]
async fn live_exec_client_c1_execd_ed25519_tickets_and_security_gate() {
    let execd_bin = resolve_c1_execd_binary();
    let tmp = TempDir::new().unwrap();
    let config_dir = tmp.path().join("core-cfg");
    let state_dir = tmp.path().join("execd-state");
    let workspace_dir = tmp.path().join("workspace");
    let sock_path = tmp.path().join("execd.sock");

    let core_kp = load_or_create_core_keypair(&config_dir).unwrap();
    let core_pub_hex = core_kp.public_key().to_hex();

    // Seed a sensitive `.env` file in the workspace to verify structured `SecretPath` denial & Tier-3 approval.
    std::fs::create_dir_all(&workspace_dir).unwrap();
    std::fs::write(workspace_dir.join(".env"), "TOP_SECRET_TOKEN=hunter2\n").unwrap();

    let daemon1 = SpawnedExecd::start(
        &execd_bin,
        sock_path.clone(),
        &state_dir,
        &workspace_dir,
        "exec-live-1",
        &core_pub_hex,
    )
    .await;

    // 1. Direct Unix socket `ExecClient` AND `c1-execd attach --socket` bridge `ExecClient`!
    let direct_client = ExecClient::new(sock_path.display().to_string(), core_kp.clone());
    let attach_endpoint = format!(
        "attach://{}?bin={}",
        sock_path.display(),
        url::form_urlencoded::byte_serialize(execd_bin.to_string_lossy().as_bytes())
            .collect::<String>()
    );
    let attach_client = ExecClient::new(attach_endpoint, core_kp.clone());

    let hello1 = direct_client.hello().await.unwrap();
    let attach_hello = attach_client.hello().await.unwrap();
    assert_eq!(hello1.executor_id, "exec-live-1");
    assert_eq!(hello1.generation, attach_hello.generation);
    assert!(hello1.executor_pubkey.is_some());

    // 2. Ed25519 `c1.ticket/1` `fs_write` (via attach bridge) -> `fs_read_slice` (hashlines) -> `fs_edit` -> `fs_list` -> `fs_search` -> `job_start`/`job_attach`!
    let write_res = attach_client
        .fs_write(FsWriteParams {
            project_id: "proj-live".to_owned(),
            epoch: 1,
            path: "src/greeting.txt".to_owned(),
            content: "alpha line\nbeta line\ngamma line\n".to_owned(),
            allow_sensitive: false,
            expected_hello: Some(attach_hello.clone()),
        })
        .await
        .unwrap();
    assert_eq!(write_res.path, "src/greeting.txt");

    let read_slice = direct_client
        .fs_read_slice(FsReadParams {
            project_id: "proj-live".to_owned(),
            epoch: 1,
            path: "src/greeting.txt".to_owned(),
            offset: Some(1),
            limit: Some(10),
            hashline: Some(true),
            allow_sensitive: false,
            expected_hello: None,
        })
        .await
        .unwrap();
    assert_eq!(read_slice.total_lines, 3);
    let lines: Vec<&str> = read_slice.content.lines().collect();
    assert_eq!(lines.len(), 3);
    // Extract `<2-char-hash>` from line 2 (`2:<hash>| beta line`).
    let line2_prefix = lines[1].split('|').next().unwrap();
    let line2_hash = line2_prefix.strip_prefix("2:").unwrap().to_owned();
    assert_eq!(line2_hash.len(), 2);

    let edit_res = attach_client
        .fs_edit(FsEditRequestParams {
            project_id: "proj-live".to_owned(),
            epoch: 1,
            path: "src/greeting.txt".to_owned(),
            start_line: Some(2),
            start_hash: Some(line2_hash),
            end_line: Some(2),
            end_hash: None,
            old_text: None,
            new_text: "beta UPDATED line".to_owned(),
            replace_all: None,
            allow_sensitive: false,
            expected_hello: None,
        })
        .await
        .unwrap();
    assert_eq!(edit_res.replacements, 1);

    let list_res = direct_client
        .fs_list(FsListParams {
            project_id: "proj-live".to_owned(),
            epoch: 1,
            path: Some("src".to_owned()),
            max_depth: Some(2),
            include_hidden: Some(false),
            limit: Some(50),
            allow_sensitive: false,
            expected_hello: None,
        })
        .await
        .unwrap();
    assert!(
        list_res
            .entries
            .iter()
            .any(|e| e.path == "src/greeting.txt")
    );

    let search_res = attach_client
        .fs_search(FsSearchParams {
            project_id: "proj-live".to_owned(),
            epoch: 1,
            query: "UPDATED".to_owned(),
            path: None,
            case_sensitive: Some(true),
            file_pattern: Some("*.txt".to_owned()),
            limit: Some(20),
            allow_sensitive: false,
            expected_hello: None,
        })
        .await
        .unwrap();
    assert_eq!(search_res.matches.len(), 1);
    assert_eq!(search_res.matches[0].line, 2);

    // Streaming `job_start` + `job_attach` over `attach_client` + `ExecTemplateRunner`.
    let started_job = attach_client
        .job_start(JobStartParams {
            project_id: "proj-live".to_owned(),
            epoch: 1,
            idempotency_key: "idem-stream-1".to_owned(),
            command: "printf 'chunk-one\\n'; printf 'chunk-two\\n'".to_owned(),
            cwd: None,
            sandbox: SandboxTier::ReadOnly,
            timeout_ms: Some(10_000),
            allow_sensitive: false,
            capabilities: None,
            expected_hello: None,
        })
        .await
        .unwrap();

    let (chunk_tx, chunk_rx) = watch::channel(String::new());
    let done_job = direct_client
        .job_attach(
            JobAttachParams {
                job_id: started_job.job.job_id.clone(),
                epoch: 1,
                cursor: 0,
                signal: None,
            },
            |_, data| {
                chunk_tx.send_modify(|buf| buf.push_str(&data));
                async {}
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        done_job.state,
        JobState::Exited {
            exit_code: Some(0),
            ..
        }
    ));
    assert_eq!(chunk_rx.borrow().as_str(), "chunk-one\nchunk-two\n");

    let (tpl_code, tpl_out) = direct_client
        .run_template_command(
            "proj-live",
            1,
            "idem-tpl-1",
            "echo template-ok",
            SandboxTier::ReadOnly,
            Some(10_000),
        )
        .await
        .unwrap();
    assert_eq!(tpl_code, Some(0));
    assert_eq!(tpl_out.trim(), "template-ok");

    // 3. `.env` `SecretPath` structured `CapabilityDenied` propagation + `EscalationPolicy`!
    let env_err = direct_client
        .fs_read_slice(FsReadParams {
            project_id: "proj-live".to_owned(),
            epoch: 1,
            path: ".env".to_owned(),
            offset: Some(1),
            limit: Some(10),
            hashline: Some(true),
            allow_sensitive: false,
            expected_hello: None,
        })
        .await
        .unwrap_err();
    let cap_denied = env_err
        .capability_denied()
        .expect("c1-execd must return structured CapabilityDenied for .env")
        .clone();
    assert_eq!(cap_denied.kind, CapabilityKind::SecretPath);
    assert_eq!(cap_denied.target, ".env");
    assert_eq!(
        cap_denied.suggested_grant.as_deref(),
        Some("allow_sensitive")
    );

    let esc = DefaultEscalationPolicy;
    let gw_violation = esc.to_gateway_violation(&cap_denied);
    assert_eq!(gw_violation.kind, "secret_path");
    let esc_view = esc.to_pending_approval_view(
        &EscalationContext {
            call_id: "call-env-1".to_owned(),
            task_id: "42".to_owned(),
            tool_name: "fs_read".to_owned(),
            args: serde_json::json!({"path": ".env"}),
            scope_digest: "abcd".to_owned(),
            epoch: 1,
            sandbox: None,
        },
        &cap_denied,
    );
    assert_eq!(esc_view.tier, 3);
    assert!(esc_view.allow_sensitive);
    assert_eq!(esc_view.capability_denied, Some(cap_denied));

    // 4. Full `Harness` + `C1SecurityGate` (`MandatoryToolGateway`) + `c1.exec` extension!
    let epoch = Arc::new(AtomicU64::new(1));
    let closing = Arc::new(AtomicBool::new(false));
    let exec_deps = Arc::new(SimpleExecExtensionDeps::new(
        "proj-live",
        direct_client.clone(),
        Arc::clone(&epoch),
        Arc::clone(&closing),
    ));
    let exec_ext = create_exec_extension(exec_deps);
    let sec_policy = Arc::new(ExecClientSecurityPolicy::new(
        "proj-live",
        Arc::clone(&epoch),
        direct_client.clone(),
    ));
    let gate = Arc::new(C1SecurityGate::new(sec_policy));

    let built_faux = build_c1_models(BuildC1ModelsOptions::faux());
    let ctx = background_context();
    let harness = Harness::open(
        MemoryStorage::new(),
        HarnessOptions {
            models: Some(built_faux.models),
            extensions: vec![exec_ext],
            gateway: Some(gate),
            settings: HarnessSettings {
                default_model: Some(ModelRef::new("c1-faux", "faux-1")),
                auto_compact: false,
                ..HarnessSettings::default()
            },
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv = harness.root_conversation(&ctx).await.unwrap();
    let _ = conv
        .configure(
            AgentChange {
                extensions: Some(vec!["c1.exec".to_owned()]),
                ..AgentChange::default()
            },
            &ctx,
        )
        .await
        .unwrap();

    // 4a. Tier-1 `fs_read` on non-sensitive `src/greeting.txt` auto-executes without parking!
    let tier1_out = conv
        .execute_tool_and_wait(
            "fs_read",
            serde_json::json!({"path": "src/greeting.txt"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!tier1_out.result.is_error);
    assert!(conv.pending_parks(&ctx).await.unwrap().is_empty());

    // 4b. Tier-2 `fs_write` (`notes/one.txt`) PARKS on `C1SecurityGate`!
    let (_task_w1, call_w1) = conv
        .execute_tool(
            "fs_write",
            serde_json::json!({"path": "notes/one.txt", "content": "first note\n"}),
            &ctx,
        )
        .await
        .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();

    let parks_w1 = conv.pending_parks(&ctx).await.unwrap();
    assert_eq!(parks_w1.len(), 1);
    assert_eq!(parks_w1[0].call_id, call_w1);
    assert!(!workspace_dir.join("notes/one.txt").exists());

    let approvals_snap = harness
        .session()
        .snapshot_conversation(approvals_doc(), conv.id(), &ctx)
        .await
        .unwrap()
        .unwrap();
    let entry_w1 = approvals_snap.items.get(&call_w1).unwrap().clone();
    assert_eq!(entry_w1.tier, 2);
    assert!(entry_w1.can_grant_epoch);
    assert_eq!(
        entry_w1.policy_scope_kind,
        Some(PolicyScopeKind::WorkspaceWriteFiles)
    );

    // Approve with `GrantScope::Epoch` -> writes `notes/one.txt` AND records epoch policy rule!
    let live_h1 = direct_client.hello().await.unwrap();
    let decide_out = decide_parked_approval(
        &harness,
        DecideApprovalParams {
            project_id: "proj-live".to_owned(),
            conversation_id: conv.id(),
            call_id: call_w1.clone(),
            approve: true,
            scope_digest: entry_w1.scope_digest.clone(),
            current_epoch: 1,
            grant_scope: GrantScope::Epoch,
            live_executor: Some(ExecutorIdentitySnapshot {
                executor_id: live_h1.executor_id,
                executor_generation: live_h1.generation.clone(),
                workspace_root: live_h1.workspace_root,
            }),
        },
        &ctx,
    )
    .await
    .unwrap();
    assert!(decide_out.created_policy_rule.is_some());
    conv.run_until_idle(&ctx).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(workspace_dir.join("notes/one.txt")).unwrap(),
        "first note\n"
    );

    let rules_snap = harness
        .session()
        .snapshot_conversation(c1_policy_rules_doc(), ROOT_CONVERSATION_ID, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rules_snap.items.len(), 1);

    // 4c. Second Tier-2 `fs_write` (`notes/two.txt`) AUTO-APPROVES via the active epoch policy rule!
    let w2_out = conv
        .execute_tool_and_wait(
            "fs_write",
            serde_json::json!({"path": "notes/two.txt", "content": "second auto-approved\n"}),
            &ctx,
        )
        .await
        .unwrap();
    assert!(!w2_out.result.is_error);
    assert_eq!(
        std::fs::read_to_string(workspace_dir.join("notes/two.txt")).unwrap(),
        "second auto-approved\n"
    );
    let approvals_after_w2 = harness
        .session()
        .snapshot_conversation(approvals_doc(), conv.id(), &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        approvals_after_w2
            .items
            .get(&w2_out.call_id)
            .unwrap()
            .grant_source,
        ApprovalGrantSource::PolicyRule
    );

    // 4d. Sensitive `.env` read (`Tier 3`, `allow_sensitive == true`) STILL PARKS despite Tier-2 policy rule!
    let (_task_env, call_env) = conv
        .execute_tool("fs_read", serde_json::json!({"path": ".env"}), &ctx)
        .await
        .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();
    let parks_env = conv.pending_parks(&ctx).await.unwrap();
    assert_eq!(parks_env.len(), 1);
    assert_eq!(parks_env[0].call_id, call_env);

    let entry_env = harness
        .session()
        .snapshot_conversation(approvals_doc(), conv.id(), &ctx)
        .await
        .unwrap()
        .unwrap()
        .items
        .get(&call_env)
        .unwrap()
        .clone();
    assert_eq!(entry_env.tier, 3);
    assert!(entry_env.allow_sensitive);
    assert!(!entry_env.can_grant_epoch);
    assert_eq!(
        entry_env.capability_denied.as_ref().map(|c| c.kind),
        Some(CapabilityKind::SecretPath)
    );

    // Explicit `GrantScope::Once` approval allows reading `.env` with `allow_sensitive = true`!
    decide_parked_approval(
        &harness,
        DecideApprovalParams {
            project_id: "proj-live".to_owned(),
            conversation_id: conv.id(),
            call_id: call_env.clone(),
            approve: true,
            scope_digest: entry_env.scope_digest,
            current_epoch: 1,
            grant_scope: GrantScope::Once,
            live_executor: None,
        },
        &ctx,
    )
    .await
    .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();

    // 4e. Restart `c1-execd` -> new `generation`! Verify `ExecClient` reconnects AND prior policy rule is invalidated!
    daemon1.stop().await;
    let daemon2 = SpawnedExecd::start(
        &execd_bin,
        sock_path.clone(),
        &state_dir,
        &workspace_dir,
        "exec-live-1",
        &core_pub_hex,
    )
    .await;

    let hello2 = direct_client.hello().await.unwrap();
    assert_ne!(hello2.generation, live_h1.generation);

    let (_task_w3, call_w3) = conv
        .execute_tool(
            "fs_write",
            serde_json::json!({"path": "notes/three.txt", "content": "after restart\n"}),
            &ctx,
        )
        .await
        .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();

    // Because `executor_generation` changed, the Tier-2 policy rule from `live_h1.generation` MUST NOT auto-approve!
    let parks_w3 = conv.pending_parks(&ctx).await.unwrap();
    assert_eq!(parks_w3.len(), 1);
    assert_eq!(parks_w3[0].call_id, call_w3);
    assert!(!workspace_dir.join("notes/three.txt").exists());

    // Approve on the new generation and verify execution succeeds on the reconnected `ExecClient`!
    let entry_w3 = harness
        .session()
        .snapshot_conversation(approvals_doc(), conv.id(), &ctx)
        .await
        .unwrap()
        .unwrap()
        .items
        .get(&call_w3)
        .unwrap()
        .clone();
    decide_parked_approval(
        &harness,
        DecideApprovalParams {
            project_id: "proj-live".to_owned(),
            conversation_id: conv.id(),
            call_id: call_w3,
            approve: true,
            scope_digest: entry_w3.scope_digest,
            current_epoch: 1,
            grant_scope: GrantScope::Once,
            live_executor: None,
        },
        &ctx,
    )
    .await
    .unwrap();
    conv.run_until_idle(&ctx).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(workspace_dir.join("notes/three.txt")).unwrap(),
        "after restart\n"
    );

    harness.close(&ctx).await.unwrap();
    daemon2.stop().await;
}
