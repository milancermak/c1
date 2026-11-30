#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::disallowed_methods)]

//! Seeded Deterministic Simulation Testing (DST) suites for C1.
//!
//! Replay any single seed deterministically:
//!   C1_SIM_SEED=12670209 cargo test -p c1-sim
//! Override seed count (e.g. nightly CI sweep):
//!   C1_SIM_SEEDS=2000 cargo test -p c1-sim --release

use std::sync::Arc;
use std::time::Duration;

use c1_cored::exec_client::{JobAttachParams, JobCancelParams, JobStartParams};
use c1_proto::clock::AtomicClock;
use c1_proto::exec::{JobState, SandboxTier};
use c1_proto::identity::ComponentKeypair;
use c1_sim::authority_sim::run_authority_simulation;
use c1_sim::configured_seeds;
use c1_sim::core_sim::run_core_daemon_simulation;
use c1_sim::durable_sim::run_durable_simulation;
use c1_sim::execd::{SimExecdNode, SimJobScript};
use c1_sim::fs_crash_sim::run_fs_crash_simulation;
use c1_sim::network::{FaultProfile, SimNetwork};
use c1_sim::oauth_sim::run_oauth_and_proxy_simulation;
use c1_sim::rng::SimRng;
use c1_sim::shrink::shrink_trace;

#[tokio::test(flavor = "current_thread")]
async fn dst_authority_mobility_profile_sync_and_client_routing() {
    // Default: 200 seeds (or override via C1_SIM_SEED / C1_SIM_SEEDS).
    let seeds = configured_seeds(200);
    let mut total_moves = 0usize;
    let mut total_takeovers = 0usize;
    let mut total_redirects = 0usize;

    let seed_count = seeds.len();
    for seed in seeds {
        let report = run_authority_simulation(seed, 45)
            .await
            .unwrap_or_else(|err| panic!("DST authority failure on seed {seed}: {err}"));
        total_moves += report.moves_completed;
        total_takeovers += report.takeovers_executed;
        total_redirects += report.client_redirects_followed;
    }

    if seed_count >= 10 {
        assert!(total_moves > 0, "simulation must exercise real 4-phase moves");
        assert!(
            total_takeovers > 0,
            "simulation must exercise break-glass takeovers + profile.sync healing"
        );
        assert!(
            total_redirects > 0,
            "simulation must exercise ClientEndpointRouter ProjectMoved redirects"
        );
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dst_execd_network_faults_epoch_fencing_and_generation_restart() {
    // Default: 150 seeds across local & remote simulated executors with real Ed25519 verification.
    let seeds = configured_seeds(150);

    for seed in seeds {
        let mut rng = SimRng::new(seed);
        let clock = Arc::new(AtomicClock::new(1_764_200_000_000));
        let net = SimNetwork::start(rng.next_u64());
        let tmp = tempfile::tempdir().expect("tempdir");

        let core_kp = ComponentKeypair::from_seed([0x11_u8; 32]);
        let rogue_kp = ComponentKeypair::from_seed([0x99_u8; 32]);

        let mut local_exec = SimExecdNode::start(
            net.clone(),
            Arc::clone(&clock),
            "sim://exec-local",
            "exec-local",
            tmp.path().join("local-state"),
            tmp.path().join("workspace"),
            core_kp.public_key(),
            SimJobScript::EmitAndExit {
                chunks: vec!["line1\n".to_owned(), "line2\n".to_owned()],
                chunk_delay_ms: 2,
                exit_code: 0,
            },
        )
        .expect("start local sim execd");

        let remote_exec = SimExecdNode::start(
            net.clone(),
            Arc::clone(&clock),
            "sim://exec-remote",
            "exec-remote",
            tmp.path().join("remote-state"),
            tmp.path().join("workspace"),
            core_kp.public_key(),
            SimJobScript::EmitAndExit {
                chunks: vec!["remote-ok\n".to_owned()],
                chunk_delay_ms: 5,
                exit_code: 0,
            },
        )
        .expect("start remote sim execd");

        // Remote executor has higher latency + injected transient transport drops.
        net.set_faults(
            "sim://exec-remote",
            FaultProfile {
                connect_drop_pct: 15,
                midstream_eof_pct: 10,
                min_delay_ms: 5,
                max_delay_ms: 40,
            },
        );

        let local_client = local_exec.create_client(core_kp.clone());
        let remote_client = remote_exec.create_client(core_kp.clone());
        let rogue_client = remote_exec.create_client(rogue_kp);

        // 1. Rogue/forged Ed25519 key MUST ALWAYS be rejected on job_start.
        net.set_faults("sim://exec-remote", FaultProfile::default());
        let rogue_res = rogue_client
            .job_start(JobStartParams {
                project_id: "proj-alpha".to_owned(),
                epoch: 1,
                idempotency_key: format!("rogue-{seed}"),
                command: "echo unauthorized".to_owned(),
                cwd: None,
                sandbox: SandboxTier::ReadOnly,
                timeout_ms: Some(10_000),
                allow_sensitive: false,
                capabilities: None,
                expected_hello: None,
            })
            .await;
        assert!(
            rogue_res.is_err(),
            "seed {seed}: rogue Ed25519 key must NEVER be authorized by c1-execd"
        );

        // 2. Start a job on remote executor, drop active streams, and retry with same idempotency_key.
        let idem_key = format!("idem-{seed}-1");
        let started = remote_client
            .job_start(JobStartParams {
                project_id: "proj-alpha".to_owned(),
                epoch: 2,
                idempotency_key: idem_key.clone(),
                command: "echo hello".to_owned(),
                cwd: None,
                sandbox: SandboxTier::WorkspaceWrite,
                timeout_ms: Some(15_000),
                allow_sensitive: false,
                capabilities: None,
                expected_hello: None,
            })
            .await
            .unwrap_or_else(|e| panic!("seed {seed}: job_start failed: {e}"));
        assert!(!started.deduplicated);

        // Nemesis drops active socket right after ack; retry MUST deduplicate to exact same job_id!
        net.drop_active_streams("sim://exec-remote");
        let retried = remote_client
            .job_start(JobStartParams {
                project_id: "proj-alpha".to_owned(),
                epoch: 2,
                idempotency_key: idem_key,
                command: "echo hello".to_owned(),
                cwd: None,
                sandbox: SandboxTier::WorkspaceWrite,
                timeout_ms: Some(15_000),
                allow_sensitive: false,
                capabilities: None,
                expected_hello: None,
            })
            .await
            .unwrap_or_else(|e| panic!("seed {seed}: retry job_start failed: {e}"));
        assert!(
            retried.deduplicated && retried.job.job_id == started.job.job_id,
            "seed {seed}: duplicate idempotency_key MUST deduplicate to original job_id"
        );

        // 3. Higher epoch (3) attaches cleanly -> stale epoch (1) MUST be fenced out on attach & cancel!
        let mut collected = String::new();
        let finished = remote_client
            .job_attach(
                JobAttachParams {
                    job_id: started.job.job_id.clone(),
                    epoch: 3,
                    cursor: 0,
                    signal: None,
                },
                |_cursor, chunk| {
                    collected.push_str(&chunk);
                    async {}
                },
            )
            .await
            .unwrap_or_else(|e| panic!("seed {seed}: epoch 3 job_attach failed: {e}"));
        assert!(matches!(
            finished.state,
            JobState::Exited {
                exit_code: Some(0),
                ..
            }
        ));
        assert!(collected.contains("remote-ok"));

        let stale_cancel = remote_client
            .job_cancel(JobCancelParams {
                project_id: "proj-alpha".to_owned(),
                epoch: 1,
                job_id: started.job.job_id.clone(),
                idempotency_key: format!("stale-cancel-{seed}"),
                expected_hello: None,
            })
            .await;
        assert!(
            stale_cancel.is_err(),
            "seed {seed}: stale epoch 1 must NEVER be allowed to cancel an epoch 3 job"
        );

        // 4. Start a long-running hanging job on local executor, then CRASH & RESTART executor
        //    (bumping generation). Core MUST observe honest `LostOnExecutorRestart` (zero silent replay!).
        let hang_job = local_client
            .job_start(JobStartParams {
                project_id: "proj-alpha".to_owned(),
                epoch: 3,
                idempotency_key: format!("hang-{seed}"),
                command: "SIM_HANG".to_owned(),
                cwd: None,
                sandbox: SandboxTier::WorkspaceWrite,
                timeout_ms: Some(60_000),
                allow_sensitive: false,
                capabilities: None,
                expected_hello: None,
            })
            .await
            .unwrap_or_else(|e| panic!("seed {seed}: hang job start failed: {e}"));
        let old_gen = local_exec.generation.clone();

        // Advance virtual clock slightly and crash/restart executor mid-job!
        tokio::time::sleep(Duration::from_millis(rng.gen_range_u64(5, 50))).await;
        let new_gen = local_exec.crash_and_restart().expect("restart local execd");
        assert_ne!(old_gen, new_gen);

        let after_hello = local_client
            .hello()
            .await
            .unwrap_or_else(|e| panic!("seed {seed}: hello after restart failed: {e}"));
        assert_eq!(after_hello.generation, new_gen);

        let status_after = local_client
            .job_status(&hang_job.job.job_id)
            .await
            .unwrap_or_else(|e| panic!("seed {seed}: job_status after restart failed: {e}"));
        assert_eq!(
            status_after.state,
            JobState::LostOnExecutorRestart {
                prior_generation: old_gen.clone()
            },
            "seed {seed}: running job across executor restart MUST become LostOnExecutorRestart, never silently replayed!"
        );

        // 5. Partition remote executor -> verify transport fails closed -> heal -> verify recovery!
        net.set_partition("sim://exec-remote", true);
        assert!(remote_client.hello().await.is_err());
        net.set_partition("sim://exec-remote", false);
        assert!(remote_client.hello().await.is_ok());

        local_exec.shutdown();
        remote_exec.shutdown();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dst_durable_drafts_admission_storage_faults_and_kv_prefix() {
    // Default: 200 seeds exercising real rpi-durable Session + GatedStorage + C1SecurityGate.
    let seeds = configured_seeds(200);
    let mut total_deduped = 0usize;
    let mut total_conflicts = 0usize;
    let mut total_io_faults = 0usize;

    let seed_count = seeds.len();
    for seed in seeds {
        let report = run_durable_simulation(seed, 50)
            .await
            .unwrap_or_else(|err| panic!("DST durable failure on seed {seed}: {err}"));
        total_deduped += report.duplicate_retries_deduped;
        total_conflicts += report.draft_cas_conflicts_rejected;
        total_io_faults += report.injected_commit_failures;
    }

    if seed_count >= 10 {
        assert!(total_deduped > 0, "must exercise requestId deduplication");
        assert!(total_conflicts > 0, "must exercise draft CAS conflicts");
        assert!(total_io_faults > 0, "must exercise GatedStorage commit faults");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dst_full_core_daemon_cluster_mobility_restarts_and_faults() {
    // Default: 25 seeds (each boots 3 real C1CoreDaemons + 1 SimExecdNode over SimNetwork).
    let seeds = configured_seeds(25);
    let mut total_moves = 0usize;
    let mut total_storms = 0usize;
    let mut total_secrets_migrated = 0usize;
    let mut total_standby_syncs = 0usize;
    let mut total_takeovers = 0usize;
    let mut total_restarts = 0usize;
    let mut total_drafts = 0usize;
    let mut total_work_submits = 0usize;
    let mut total_exec_verifies = 0usize;
    let mut total_redirects = 0usize;

    let seed_count = seeds.len();
    for seed in seeds {
        let report = Box::pin(run_core_daemon_simulation(seed, 24))
            .await
            .unwrap_or_else(|err| panic!("DST full C1CoreDaemon failure on seed {seed}: {err}"));
        total_moves += report.moves_succeeded;
        total_storms += report.concurrent_storms_executed;
        total_secrets_migrated += report.secrets_migrated_ok;
        total_standby_syncs += report.standby_syncs;
        total_takeovers += report.takeovers;
        total_restarts += report.restarts;
        total_drafts += report.drafts_saved;
        total_work_submits += report.work_submits_ok;
        total_exec_verifies += report.executor_verifies_ok;
        total_redirects += report.client_redirects;
    }

    if seed_count >= 10 {
        assert!(total_moves > 0, "must exercise real C1CoreDaemon 4-phase moves");
        assert!(
            total_storms > 0,
            "must exercise concurrent tokio::join! move-vs-write storms"
        );
        assert!(
            total_secrets_migrated > 0,
            "must exercise migrate_mcp_secrets=include across real moves"
        );
        assert!(total_standby_syncs > 0, "must exercise real C1CoreDaemon standby syncs");
        assert!(total_takeovers > 0, "must exercise real C1CoreDaemon break-glass takeovers");
        assert!(total_restarts > 0, "must exercise real C1CoreDaemon restarts");
        assert!(total_drafts > 0, "must exercise real C1CoreDaemon draft persistence");
        assert!(total_work_submits > 0, "must exercise real C1CoreDaemon work submissions");
        assert!(total_redirects > 0, "must exercise real C1CoreDaemon ProjectMoved redirects");
        assert!(
            total_exec_verifies > 0,
            "must exercise real C1CoreDaemon <-> SimExecdNode verification over SimNetwork"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dst_filesystem_and_sqlite_crash_fault_recovery() {
    // Default: 60 seeds exercising corrupt/truncated stages, stale locks, torn WAL tails,
    // leftover execd jobs.json.tmp, corrupt jobs.json fail-closed, and EACCES directory faults.
    let seeds = configured_seeds(60);
    let mut total_corrupt_rejected = 0usize;
    let mut total_locks_recovered = 0usize;
    let mut total_torn_wal = 0usize;
    let mut total_execd_tmp = 0usize;
    let mut total_ro_faults = 0usize;
    let mut total_records_pinned = 0usize;

    let seed_count = seeds.len();
    for seed in seeds {
        let report = run_fs_crash_simulation(seed)
            .await
            .unwrap_or_else(|err| panic!("DST fs/SQLite crash failure on seed {seed}: {err}"));
        total_corrupt_rejected += report.corrupt_stages_rejected;
        total_locks_recovered += report.stale_locks_recovered;
        total_torn_wal += report.torn_wal_recoveries;
        total_execd_tmp += report.execd_tmp_cleanups;
        total_ro_faults += report.readonly_dir_faults_handled;
        total_records_pinned += report.records_pinned_survivals;
    }

    if seed_count >= 10 {
        assert!(total_corrupt_rejected > 0, "must exercise corrupt snapshot rejection");
        assert!(total_locks_recovered > 0, "must exercise stale ProjectLock recovery");
        assert!(total_torn_wal > 0, "must exercise torn WAL recovery");
        assert!(total_execd_tmp > 0, "must exercise execd tmp cleanup & 0600 durability");
        assert!(total_ro_faults > 0, "must exercise EACCES read-only directory faults");
        assert!(
            total_records_pinned > 0,
            "must exercise c1_records FTS5 pinned survival & rolling retention across move"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dst_mcp_oauth_step_up_fencing_and_proxy_leases() {
    let seeds = configured_seeds(40);
    let mut total_ssrf = 0usize;
    let mut total_step_ups = 0usize;
    let mut total_valid_leases = 0usize;
    let mut total_expired_rejected = 0usize;
    let mut total_disconnect_fences = 0usize;

    for seed in seeds {
        let r1 = run_oauth_and_proxy_simulation(seed, 48)
            .await
            .unwrap_or_else(|err| panic!("DST OAuth failure on seed {seed}: {err}"));
        let r2 = run_oauth_and_proxy_simulation(seed, 48)
            .await
            .unwrap_or_else(|err| panic!("DST OAuth replay failure on seed {seed}: {err}"));
        assert_eq!(r1, r2, "OAuth DST must be 100% deterministic for seed {seed}");
        total_ssrf += r1.ssrf_discoveries_blocked;
        total_step_ups += r1.step_ups_verified;
        total_valid_leases += r1.valid_leases_bound;
        total_expired_rejected += r1.expired_leases_rejected;
        total_disconnect_fences += r1.disconnect_fences_verified;
    }

    assert!(total_ssrf > 0);
    assert!(total_step_ups > 0);
    assert!(total_valid_leases > 0);
    assert!(total_expired_rejected > 0);
    assert!(total_disconnect_fences > 0);
}

#[test]
fn dst_trace_shrinker_reduces_large_failing_trace_to_minimal_reproducer() {
    let mut rng = SimRng::new(0xDEAD_BEEF);
    let mut events: Vec<u32> = (0..200).map(|_| u32::try_from(rng.gen_range(50)).unwrap()).collect();
    // Plant a synthetic 3-event bug trigger buried inside 200 random events: 91 -> 92 -> 93 in order.
    events[17] = 91;
    events[88] = 92;
    events[173] = 93;

    let minimal = shrink_trace(&events, |seq| {
        let mut stage = 0;
        for &ev in seq {
            if stage == 0 && ev == 91 {
                stage = 1;
            } else if stage == 1 && ev == 92 {
                stage = 2;
            } else if stage == 2 && ev == 93 {
                return true;
            }
        }
        false
    });

    assert_eq!(minimal, vec![91, 92, 93]);
}

#[test]
fn regression_equal_epoch_break_glass_takeover_fences_deterministically() {
    use c1_cored::authority::transition_profile_sync_fence;
    use c1_proto::core::{AuthorityRecord, AuthorityState, ProjectSummary};

    // Two partitioned standbys independently took over at epoch 3.
    let linux_auth = AuthorityRecord {
        project_id: "proj-alpha".to_owned(),
        state: AuthorityState::Active,
        epoch: 3,
        owner_id: "linux-core".to_owned(),
        moved_to: None,
        updated_at_ms: 1000,
    };
    let standby_auth = AuthorityRecord {
        project_id: "proj-alpha".to_owned(),
        state: AuthorityState::Active,
        epoch: 3,
        owner_id: "standby-core".to_owned(),
        moved_to: None,
        updated_at_ms: 2000,
    };
    let linux_summary = ProjectSummary {
        project_id: "proj-alpha".to_owned(),
        name: "Alpha".to_owned(),
        workspace_path: "/workspace/alpha".to_owned(),
        owner_id: "linux-core".to_owned(),
        owner_socket: "sim://linux-core.sock".to_owned(),
        epoch: 3,
        created_at_ms: 500,
        updated_at_ms: 1000,
    };
    let standby_summary = ProjectSummary {
        project_id: "proj-alpha".to_owned(),
        name: "Alpha".to_owned(),
        workspace_path: "/workspace/alpha".to_owned(),
        owner_id: "standby-core".to_owned(),
        owner_socket: "sim://standby-core.sock".to_owned(),
        epoch: 3,
        created_at_ms: 500,
        updated_at_ms: 2000,
    };

    // Loser (linux-core, older updated_at_ms) MUST fence toward winner (standby-core).
    let fenced_linux = transition_profile_sync_fence(&linux_auth, "linux-core", &standby_summary)
        .expect("loser must auto-fence on equal-epoch tie");
    assert_eq!(fenced_linux.state, AuthorityState::Fenced);
    assert_eq!(
        fenced_linux.moved_to.as_ref().map(|m| m.owner_id.as_str()),
        Some("standby-core")
    );
    // Winner (standby-core) MUST remain Active.
    assert!(transition_profile_sync_fence(&standby_auth, "standby-core", &linux_summary).is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn regression_profile_store_merges_created_at_ms_with_min() {
    use c1_cored::profile::{ProfileStore, UpsertProjectInput};

    let tmp_a = tempfile::tempdir().expect("tempdir a");
    let tmp_b = tempfile::tempdir().expect("tempdir b");
    let store_a = ProfileStore::open(tmp_a.path().join("a.sqlite")).expect("open a");
    let store_b = ProfileStore::open(tmp_b.path().join("b.sqlite")).expect("open b");

    let _ = store_a
        .upsert_project(UpsertProjectInput {
            project_id: "proj-alpha".to_owned(),
            name: "Alpha".to_owned(),
            workspace_path: "/workspace/alpha".to_owned(),
            owner_id: "mac-core".to_owned(),
            owner_socket: "sim://mac-core.sock".to_owned(),
            epoch: 1,
            created_at_ms: Some(1000),
            updated_at_ms: Some(1000),
        })
        .await
        .expect("upsert a");

    let _ = store_b
        .upsert_project(UpsertProjectInput {
            project_id: "proj-alpha".to_owned(),
            name: "Alpha".to_owned(),
            workspace_path: "/workspace/alpha".to_owned(),
            owner_id: "linux-core".to_owned(),
            owner_socket: "sim://linux-core.sock".to_owned(),
            epoch: 2,
            created_at_ms: Some(2500),
            updated_at_ms: Some(2500),
        })
        .await
        .expect("upsert b");

    let snap_a = store_a.export_sync_snapshot().await.expect("export a");
    let snap_b = store_b.export_sync_snapshot().await.expect("export b");
    let merged_b = store_b.import_sync_snapshot(snap_a).await.expect("import a->b");
    let merged_a = store_a.import_sync_snapshot(snap_b).await.expect("import b->a");

    assert_eq!(merged_a.projects, merged_b.projects);
    assert_eq!(merged_a.projects[0].created_at_ms, 1000);
    assert_eq!(merged_a.projects[0].epoch, 2);
}

#[test]
fn regression_move_stage_refuses_to_overwrite_live_active_project() {
    use c1_cored::authority::transition_move_stage;
    use c1_proto::core::{AuthorityRecord, AuthorityState};

    let live_active = AuthorityRecord {
        project_id: "proj-alpha".to_owned(),
        state: AuthorityState::Active,
        epoch: 4,
        owner_id: "standby-core".to_owned(),
        moved_to: None,
        updated_at_ms: 5000,
    };
    // Even if a split-brain peer proposes a strictly higher new_epoch (5 > 4),
    // Phase-2 `transfer.stage` MUST NEVER clobber a live writable Active database.
    let err = transition_move_stage(Some(&live_active), "proj-alpha", 5, "standby-core")
        .expect_err("must refuse staging over writable Active project");
    assert!(
        err.contains("writable active"),
        "unexpected error message: {err}"
    );
}

#[test]
fn regression_standby_receive_cannot_downgrade_fenced_epoch_back_to_staging() {
    use c1_cored::authority::transition_standby_receive;
    use c1_proto::core::{AuthorityRecord, AuthorityState, MovedTarget};

    let fenced = AuthorityRecord {
        project_id: "proj-alpha".to_owned(),
        state: AuthorityState::Fenced,
        epoch: 2,
        owner_id: "standby-core".to_owned(),
        moved_to: Some(MovedTarget {
            owner_id: "linux-core".to_owned(),
            socket: "sim://linux-core.sock".to_owned(),
            epoch: 2,
        }),
        updated_at_ms: 3000,
    };
    // A standby sync at the same fenced epoch (2) MUST be rejected so it cannot erase `moved_to`
    // or allow a replayed `transfer.activate(2)` to resurrect a permanently fenced epoch.
    let err = transition_standby_receive(Some(&fenced), "proj-alpha", 2, "standby-core")
        .expect_err("must refuse standby_receive at already-fenced epoch");
    assert!(err.contains("fenced"), "unexpected error message: {err}");
}

/// DST self-test ("who watches the watchmen"):
/// Proves that replaying the same seed twice yields bit-identical simulation reports across both
/// authority/mobility and durable/KV-prefix simulators (no hidden wall-clock/OS-RNG nondeterminism).
#[tokio::test(flavor = "current_thread")]
async fn dst_self_test_same_seed_is_bit_identical() {
    for seed in [0xC151_0001_u64, 0xC151_0042_u64, 0xC151_0137_u64] {
        let auth_a = run_authority_simulation(seed, 45)
            .await
            .expect("first authority replay");
        let auth_b = run_authority_simulation(seed, 45)
            .await
            .expect("second authority replay");
        assert_eq!(
            auth_a, auth_b,
            "authority simulation must be 100% deterministic for seed {seed}"
        );

        let dur_a = run_durable_simulation(seed, 50)
            .await
            .expect("first durable replay");
        let dur_b = run_durable_simulation(seed, 50)
            .await
            .expect("second durable replay");
        assert_eq!(
            dur_a, dur_b,
            "durable simulation must be 100% deterministic for seed {seed}"
        );
    }
}

/// DST self-test (mutation / fault-detection check):
/// Verifies our RNG determinism, ClientEndpointRouter cycle/regression guards, and
/// GatedStorage fault injection actually catch injected violations rather than silently no-oping.
#[tokio::test(flavor = "current_thread")]
async fn dst_self_test_fault_injection_and_guards_catch_injected_bugs() {
    use std::collections::BTreeSet;
    use c1_proto::client_routing::{ClientEndpointRouter, RedirectDecision};
    use c1_proto::core::MovedTarget;
    use rpi_durable::{GatedStorage, MemoryStorage, SessionOptions, create_session};
    use rpi_foundation::background_context;

    // 1. SimRng reproducibility across identical seeds & divergence across adjacent seeds.
    let mut r1 = SimRng::new(0xCAFE_BABE);
    let mut r2 = SimRng::new(0xCAFE_BABE);
    let mut r3 = SimRng::new(0xCAFE_BABF);
    let s1: Vec<u64> = (0..16).map(|_| r1.next_u64()).collect();
    let s2: Vec<u64> = (0..16).map(|_| r2.next_u64()).collect();
    let s3: Vec<u64> = (0..16).map(|_| r3.next_u64()).collect();
    assert_eq!(s1, s2, "SimRng must be deterministic for identical seeds");
    assert_ne!(s1, s3, "SimRng must diverge for distinct seeds");

    // 2. ClientEndpointRouter MUST catch both stale-epoch regression and redirect cycles.
    let mut router = ClientEndpointRouter::new();
    let mut visited = BTreeSet::from(["sim://a".to_owned()]);
    let first = router.decide_redirect(
        "proj-alpha",
        "sim://a",
        &MovedTarget {
            owner_id: "b".to_owned(),
            socket: "sim://b".to_owned(),
            epoch: 5,
        },
        &mut visited,
        |_| true,
    );
    assert!(matches!(first, RedirectDecision::Follow { epoch: 5, .. }));

    // Injected bug: stale Core claims project moved to epoch 4 (< 5).
    let stale = router.decide_redirect(
        "proj-alpha",
        "sim://b",
        &MovedTarget {
            owner_id: "c".to_owned(),
            socket: "sim://c".to_owned(),
            epoch: 4,
        },
        &mut visited,
        |_| true,
    );
    assert_eq!(stale, RedirectDecision::Ignore { reason: "stale_epoch" });

    // Injected bug: redirect cycle back to already-visited sim://a at epoch 6.
    let cycle = router.decide_redirect(
        "proj-alpha",
        "sim://b",
        &MovedTarget {
            owner_id: "a".to_owned(),
            socket: "sim://a".to_owned(),
            epoch: 6,
        },
        &mut visited,
        |_| true,
    );
    assert_eq!(cycle, RedirectDecision::Ignore { reason: "redirect_cycle" });

    // 3. GatedStorage fencing fault MUST actually reject commits when fenced (and recover when unfenced).
    let gated = GatedStorage::new(MemoryStorage::new());
    let session = create_session(gated.clone(), SessionOptions::default());
    gated.fence();
    let commit_res = session
        .commit(
            |tx| async move {
                let _ = tx.create_root_conversation().await?;
                Ok(())
            },
            &background_context(),
        )
        .await;
    assert!(
        commit_res.is_err(),
        "fenced GatedStorage must reject commits rather than silently succeeding"
    );
    gated.unfence();
    session
        .commit(
            |tx| async move {
                let _ = tx.create_root_conversation().await?;
                Ok(())
            },
            &background_context(),
        )
        .await
        .expect("unfenced GatedStorage must allow commits again");
}
