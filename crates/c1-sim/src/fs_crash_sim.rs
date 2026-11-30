//! Seeded filesystem & SQLite crash-fault simulation for C1 (`#![forbid(unsafe_code)]`).
//!
//! Injects concrete crash artifacts across `c1-cored` (`stage_snapshot_sync`, `ProjectLock`,
//! `ProfileStore` WAL) and `c1-execd` (`jobs.json` / `jobs.json.tmp` persistence):
//! - Corrupt/truncated snapshots with valid SHA-256 (must never damage existing DB or WAL)
//! - Bit-flipped snapshots with SHA-256 mismatch
//! - Leftover `.staging` / `.staging-wal` / `.staging-shm` files from mid-stage `kill -9`
//! - 0-byte, truncated-JSON, and dead-PID stale `ProjectLock` files
//! - Torn trailing SQLite WAL frames (must roll back only uncommitted frame, keep prior commits)
//! - Leftover truncated `jobs.json.tmp` alongside valid `jobs.json` (must clean up & recover)
//! - Directly corrupted `jobs.json` (must fail closed, never silently drop job history)
//! - Unwritable (`0o500`) directory errors (`EACCES`) + clean recovery after permissions restore

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use c1_cored::authority::{
    ProjectLock, UpdateAuthorityOptions, checkpoint_and_read_snapshot_sync,
    init_or_read_authority_sync, project_db_path, project_lock_path, read_authority_sync,
    sha256_bytes, stage_snapshot_sync, update_authority_sync,
};
use c1_cored::profile::{ProfileStore, UpsertPreferenceInput, UpsertProjectInput};
use c1_cored::records::{
    ProjectRecordsStore, RecordQueryOptions, RecordRetentionPolicy, RecordUpsertInput,
};
use c1_execd::jobs::RegistryActor;
use c1_proto::core::{AuthorityState, MovedTarget};
use c1_proto::exec::{JobRecord, JobState, SandboxTier};

use crate::rng::SimRng;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsCrashSimReport {
    pub seed: u64,
    pub corrupt_stages_rejected: usize,
    pub stale_locks_recovered: usize,
    pub torn_wal_recoveries: usize,
    pub execd_tmp_cleanups: usize,
    pub execd_corrupt_fail_closed: usize,
    pub readonly_dir_faults_handled: usize,
    pub records_pinned_survivals: usize,
}

/// Runs a seeded filesystem & SQLite crash-fault simulation covering `c1-cored` authority
/// snapshots, `ProjectLock`, `ProfileStore` WAL recovery, and `c1-execd` job state durability.
pub async fn run_fs_crash_simulation(seed: u64) -> Result<FsCrashSimReport, String> {
    let mut rng = SimRng::new(seed);
    let tmp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).map_err(|e| format!("create data_dir: {e}"))?;

    let project_id = "proj-crash";
    let db_path = project_db_path(&data_dir, project_id);

    let mut corrupt_stages_rejected = 0usize;
    let mut stale_locks_recovered = 0usize;
    let mut torn_wal_recoveries = 0usize;
    let mut execd_tmp_cleanups = 0usize;
    let mut execd_corrupt_fail_closed = 0usize;
    let mut readonly_dir_faults_handled = 0usize;
    let mut records_pinned_survivals = 0usize;

    // 1. Seed a valid project DB at epoch 1 and produce a verified snapshot at epoch 1.
    let initial = init_or_read_authority_sync(&db_path, project_id, "mac-core", 1)?;
    if initial.epoch != 1 || initial.state != AuthorityState::Active {
        return Err(format!("seed {seed}: unexpected initial authority: {initial:?}"));
    }
    let valid_snap = checkpoint_and_read_snapshot_sync(&db_path)?;

    // Advance existing DB to Fenced@2 (creating fresh WAL frames before fault injection).
    let fenced = update_authority_sync(
        &db_path,
        AuthorityState::Fenced,
        Some(UpdateAuthorityOptions {
            epoch: Some(2),
            owner_id: Some("mac-core".to_owned()),
            moved_to: Some(MovedTarget {
                owner_id: "linux-core".to_owned(),
                socket: "sim://linux-core.sock".to_owned(),
                epoch: 3,
            }),
        }),
    )?;
    if fenced.epoch != 2 || fenced.state != AuthorityState::Fenced {
        return Err(format!("seed {seed}: failed setting Fenced@2: {fenced:?}"));
    }

    // 2. Corrupt/truncated snapshot with VALID matching SHA-256 MUST fail cleanly AND leave
    //    the existing `db_path` (Fenced@2) completely untouched and `.staging` cleaned up!
    let corrupt_len = rng.gen_range(512).max(16);
    let mut corrupt_bytes = vec![0_u8; corrupt_len];
    for b in &mut corrupt_bytes {
        *b = u8::try_from(rng.next_u64() & 0xFF).unwrap_or(0xA5);
    }
    let corrupt_sha = sha256_bytes(&corrupt_bytes);
    if stage_snapshot_sync(
        &db_path,
        project_id,
        3,
        "linux-core",
        &corrupt_bytes,
        &corrupt_sha,
    )
    .is_ok()
    {
        return Err(format!(
            "seed {seed}: stage_snapshot_sync accepted corrupt random bytes!"
        ));
    }
    corrupt_stages_rejected += 1;

    let stage_path = PathBuf::from(format!("{}.staging", db_path.display()));
    if stage_path.exists() {
        return Err(format!(
            "seed {seed}: failed stage_snapshot_sync left stale .staging file behind!"
        ));
    }
    let preserved = read_authority_sync(&db_path)?
        .ok_or_else(|| format!("seed {seed}: existing db lost authority after corrupt stage!"))?;
    if preserved.state != AuthorityState::Fenced || preserved.epoch != 2 {
        return Err(format!(
            "seed {seed}: corrupt stage damaged existing authority: {preserved:?}"
        ));
    }

    // 3. Bit-flipped valid snapshot (SHA-256 mismatch) MUST fail closed without touching db_path.
    let mut flipped = valid_snap.bytes.clone();
    let flip_idx = rng.gen_range(flipped.len());
    flipped[flip_idx] ^= 0xFF;
    if stage_snapshot_sync(
        &db_path,
        project_id,
        3,
        "linux-core",
        &flipped,
        &valid_snap.sha256,
    )
    .is_ok()
    {
        return Err(format!(
            "seed {seed}: stage_snapshot_sync accepted SHA-256 mismatched snapshot!"
        ));
    }
    corrupt_stages_rejected += 1;

    // 4. Plant leftover truncated `.staging` + `.staging-wal` + `.staging-shm` from a prior crash,
    //    then run a valid `stage_snapshot_sync` — MUST cleanly replace and stamp Staging@4!
    std::fs::write(&stage_path, b"truncated-stage-garbage")
        .map_err(|e| format!("plant stale staging: {e}"))?;
    std::fs::write(format!("{}-wal", stage_path.display()), b"stale-wal")
        .map_err(|e| format!("plant stale stage-wal: {e}"))?;
    std::fs::write(format!("{}-shm", stage_path.display()), b"stale-shm")
        .map_err(|e| format!("plant stale stage-shm: {e}"))?;

    let staged = stage_snapshot_sync(
        &db_path,
        project_id,
        4,
        "linux-core",
        &valid_snap.bytes,
        &valid_snap.sha256,
    )?;
    if staged.state != AuthorityState::Staging || staged.epoch != 4 {
        return Err(format!(
            "seed {seed}: valid stage after leftover crash junk produced {staged:?}"
        ));
    }

    // 5. ProjectLock crash-artifact recovery: 0-byte file, truncated JSON, and dead PID file.
    let lock_path = project_lock_path(&data_dir, project_id);
    let stale_payloads: [&[u8]; 3] = [
        b"",
        b"{\"pid\": 1234, \"ownerId\": \"mac-co",
        b"{\"pid\": 999999999, \"ownerId\": \"dead-core\"}",
    ];
    for payload in stale_payloads {
        std::fs::write(&lock_path, payload).map_err(|e| format!("plant stale lock: {e}"))?;
        let mut lock = ProjectLock::new(lock_path.clone());
        lock.acquire("mac-core")
            .map_err(|e| format!("seed {seed}: ProjectLock failed recovering stale lock: {e}"))?;
        if !lock.is_held() {
            return Err(format!("seed {seed}: ProjectLock not marked held"));
        }
        lock.release();
        stale_locks_recovered += 1;
    }

    // 6. Torn WAL frame recovery on `ProfileStore`: commit 2 records, append truncated junk frame
    //    to `profile.sqlite-wal` (simulating power loss mid-WAL-write), reopen `ProfileStore`,
    //    and verify all prior committed records survived intact!
    let prof_path = tmp.path().join("profile.sqlite");
    {
        let prof = ProfileStore::open(prof_path.clone())?;
        let _ = prof
            .upsert_project(UpsertProjectInput {
                project_id: project_id.to_owned(),
                name: "CrashTest".to_owned(),
                workspace_path: "/ws/crash".to_owned(),
                owner_id: "mac-core".to_owned(),
                owner_socket: "sim://mac-core.sock".to_owned(),
                epoch: 4,
                created_at_ms: Some(1_000),
                updated_at_ms: Some(2_000),
            })
            .await?;
        prof
            .upsert_preference(UpsertPreferenceInput {
                key: "theme".to_owned(),
                value_json: "\"dracula\"".to_owned(),
                writer_host_id: "mac-core".to_owned(),
                updated_at_ms: Some(2_000),
                deleted: false,
            })
            .await?;
        prof.close().await?;
    }
    let prof_wal = PathBuf::from(format!("{}-wal", prof_path.display()));
    let mut torn_tail = vec![0_u8; 32 + rng.gen_range(256)];
    for b in &mut torn_tail {
        *b = u8::try_from(rng.next_u64() & 0xFF).unwrap_or(0x5A);
    }
    // Append torn garbage onto a WAL file (or create a torn WAL if checkpoint truncated it).
    {
        let mut existing = std::fs::read(&prof_wal).unwrap_or_default();
        existing.extend_from_slice(&torn_tail);
        std::fs::write(&prof_wal, existing).map_err(|e| format!("write torn wal: {e}"))?;
    }
    {
        let recovered = ProfileStore::open(prof_path.clone())?;
        let proj = recovered
            .get_project(project_id)
            .await?
            .ok_or_else(|| format!("seed {seed}: ProfileStore lost committed project after torn WAL"))?;
        if proj.epoch != 4 || proj.owner_id != "mac-core" {
            return Err(format!(
                "seed {seed}: ProfileStore recovered wrong project after torn WAL: {proj:?}"
            ));
        }
        recovered.close().await?;
        torn_wal_recoveries += 1;
    }

    // 7. `c1-execd` crash recovery:
    //    (a) Valid `jobs.json` with a Running job + leftover truncated `jobs.json.tmp` ->
    //        MUST clean up `jobs.json.tmp`, transition Running -> LostOnExecutorRestart, and
    //        preserve idempotency state with 0600 permissions!
    let exec_state_dir = tmp.path().join("exec-state");
    let exec_ws = tmp.path().join("exec-ws");
    std::fs::create_dir_all(&exec_state_dir).map_err(|e| format!("mkdir exec-state: {e}"))?;
    std::fs::create_dir_all(&exec_ws).map_err(|e| format!("mkdir exec-ws: {e}"))?;

    let prior_job = JobRecord {
        job_id: format!("job-crash-{seed}"),
        project_id: project_id.to_owned(),
        idempotency_key: format!("idem-crash-{seed}"),
        generation: "gen-old".to_owned(),
        owner_epoch: 4,
        command: "sleep 60".to_owned(),
        cwd: exec_ws.display().to_string(),
        sandbox: SandboxTier::WorkspaceWrite,
        started_at_ms: 1_000,
        bytes_written: 0,
        truncated: false,
        cancel_requested: false,
        timed_out: false,
        capability_violations: Vec::new(),
        state: JobState::Running { pid: 42424 },
    };
    let jobs_json = serde_json::to_vec_pretty(&vec![prior_job])
        .map_err(|e| format!("serialize prior job: {e}"))?;
    std::fs::write(exec_state_dir.join("jobs.json"), &jobs_json)
        .map_err(|e| format!("write jobs.json: {e}"))?;
    std::fs::write(exec_state_dir.join("jobs.json.tmp"), b"[{\"jobId\":\"torn-")
        .map_err(|e| format!("write torn jobs.json.tmp: {e}"))?;

    let (actor, _tx) = RegistryActor::open(
        exec_state_dir.clone(),
        exec_ws.clone(),
        exec_state_dir.join("exec.sock"),
        "gen-new".to_owned(),
    )?;
    drop(actor);
    if exec_state_dir.join("jobs.json.tmp").exists() {
        return Err(format!(
            "seed {seed}: RegistryActor failed to clean up stale jobs.json.tmp on startup!"
        ));
    }
    let persisted_raw = std::fs::read_to_string(exec_state_dir.join("jobs.json"))
        .map_err(|e| format!("read recovered jobs.json: {e}"))?;
    let persisted: Vec<JobRecord> =
        serde_json::from_str(&persisted_raw).map_err(|e| format!("parse recovered jobs: {e}"))?;
    if persisted.len() != 1
        || persisted[0].state
            != (JobState::LostOnExecutorRestart {
                prior_generation: "gen-old".to_owned(),
            })
    {
        return Err(format!(
            "seed {seed}: expected LostOnExecutorRestart after crash recovery, got {persisted:?}"
        ));
    }
    let mode = std::fs::metadata(exec_state_dir.join("jobs.json"))
        .map_err(|e| format!("stat jobs.json: {e}"))?
        .permissions()
        .mode()
        & 0o777;
    if mode != 0o600 {
        return Err(format!(
            "seed {seed}: jobs.json permissions should be 0600, got {mode:o}"
        ));
    }
    execd_tmp_cleanups += 1;

    //    (b) Directly corrupted `jobs.json` MUST fail closed (never silently wipe job history).
    let corrupt_exec_dir = tmp.path().join("exec-corrupt");
    std::fs::create_dir_all(&corrupt_exec_dir).map_err(|e| format!("mkdir exec-corrupt: {e}"))?;
    std::fs::write(corrupt_exec_dir.join("jobs.json"), b"[{\"jobId\":\"corrupt")
        .map_err(|e| format!("write corrupt jobs.json: {e}"))?;
    if RegistryActor::open(
        corrupt_exec_dir,
        exec_ws,
        tmp.path().join("corrupt.sock"),
        "gen-corrupt".to_owned(),
    )
    .is_ok()
    {
        return Err(format!(
            "seed {seed}: RegistryActor silently ignored corrupt jobs.json instead of failing closed!"
        ));
    }
    execd_corrupt_fail_closed += 1;

    // 8. Unwritable (`0o500`) directory fault (`EACCES`) on `stage_snapshot_sync` & `ProjectLock` ->
    //    must fail closed without corrupting existing `db_path`, then recover once `0o700` restored!
    let ro_dir = tmp.path().join("ro-data");
    std::fs::create_dir_all(&ro_dir).map_err(|e| format!("mkdir ro-data: {e}"))?;
    let ro_db = project_db_path(&ro_dir, project_id);
    let _ = init_or_read_authority_sync(&ro_db, project_id, "mac-core", 1)?;
    let ro_parent = ro_db
        .parent()
        .ok_or_else(|| "ro_db missing parent".to_owned())?
        .to_path_buf();
    let ro_lock_path = project_lock_path(&ro_dir, project_id);
    let ro_lock_parent = ro_lock_path
        .parent()
        .ok_or_else(|| "ro_lock missing parent".to_owned())?
        .to_path_buf();
    std::fs::create_dir_all(&ro_lock_parent).map_err(|e| format!("mkdir ro-lock-parent: {e}"))?;
    std::fs::set_permissions(&ro_parent, Permissions::from_mode(0o500))
        .map_err(|e| format!("chmod 0500 ro-parent: {e}"))?;
    if ro_lock_parent != ro_parent {
        std::fs::set_permissions(&ro_lock_parent, Permissions::from_mode(0o500))
            .map_err(|e| format!("chmod 0500 ro-lock-parent: {e}"))?;
    }
    let stage_ro_res = stage_snapshot_sync(
        &ro_db,
        project_id,
        2,
        "linux-core",
        &valid_snap.bytes,
        &valid_snap.sha256,
    );
    let mut ro_lock = ProjectLock::new(ro_lock_path);
    let lock_ro_res = ro_lock.acquire("mac-core");
    // Always restore permissions before checking results so TempDir cleanup always succeeds.
    std::fs::set_permissions(&ro_parent, Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 ro-parent: {e}"))?;
    if ro_lock_parent != ro_parent {
        std::fs::set_permissions(&ro_lock_parent, Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 ro-lock-parent: {e}"))?;
    }

    if stage_ro_res.is_err() && lock_ro_res.is_err() {
        readonly_dir_faults_handled += 1;
    } else {
        return Err(format!(
            "seed {seed}: expected EACCES on 0500 dirs, got stage={stage_ro_res:?}, lock={lock_ro_res:?}"
        ));
    }
    // Verify existing DB remained completely intact and writable after directory recovered.
    let ro_after = read_authority_sync(&ro_db)?
        .ok_or_else(|| format!("seed {seed}: ro_db lost authority after EACCES fault"))?;
    if ro_after.epoch != 1 || ro_after.state != AuthorityState::Active {
        return Err(format!(
            "seed {seed}: ro_db corrupted after EACCES fault: {ro_after:?}"
        ));
    }
    let recovered_stage = stage_snapshot_sync(
        &ro_db,
        project_id,
        2,
        "linux-core",
        &valid_snap.bytes,
        &valid_snap.sha256,
    )?;
    if recovered_stage.epoch != 2 || recovered_stage.state != AuthorityState::Staging {
        return Err(format!(
            "seed {seed}: ro_db failed to recover after permissions restored: {recovered_stage:?}"
        ));
    }

    // 7. `c1_records` FTS5 durability, anti-bloat rejection, rolling retention prune, and
    //    4-phase snapshot move survival (pinned = 1 records MUST survive both pruning and moves!).
    let rec_dir = tmp.path().join("records-data");
    std::fs::create_dir_all(&rec_dir).map_err(|e| format!("mkdir records-data: {e}"))?;
    let rec_src_db = project_db_path(&rec_dir, "proj-records-src");
    let _ = init_or_read_authority_sync(&rec_src_db, "proj-records-src", "mac-core", 1)?;
    let rec_store = ProjectRecordsStore::from_shared_db(
        c1_cored::project_db::ProjectDb::open_lazy(&rec_src_db, false)?,
    );
    rec_store.ensure_schema().await?;

    // Anti-bloat invariant: inline data-URI binary payloads MUST be rejected fail-closed!
    let bloat_res = rec_store
        .upsert(RecordUpsertInput {
            module_id: "feed".to_owned(),
            collection: "items".to_owned(),
            external_id: "bloat-1".to_owned(),
            title: "Bloat".to_owned(),
            body: "data:image/png;base64,iVBORw0KGgo=".to_owned(),
            author: "bot".to_owned(),
            url: None,
            attributes: serde_json::json!({}),
            media: Vec::new(),
            pinned: Some(false),
            published_at_ms: None,
        })
        .await;
    if bloat_res.is_ok() {
        return Err(format!(
            "seed {seed}: c1_records accepted disallowed inline data:image/ payload!"
        ));
    }

    let pinned_token = format!("pinanchor{seed}");
    let mut inputs = Vec::new();
    let total_unpinned = 4 + rng.gen_range(4);
    for idx in 0..total_unpinned {
        inputs.push(RecordUpsertInput {
            module_id: "feed".to_owned(),
            collection: "items".to_owned(),
            external_id: format!("unpinned-{idx}"),
            title: format!("Ephemeral item {idx}"),
            body: format!("transient feed body {idx}"),
            author: "sim".to_owned(),
            url: None,
            attributes: serde_json::json!({ "idx": idx }),
            media: Vec::new(),
            pinned: Some(false),
            published_at_ms: Some(1_000 + u64::try_from(idx).unwrap_or(0)),
        });
    }
    inputs.push(RecordUpsertInput {
        module_id: "feed".to_owned(),
        collection: "items".to_owned(),
        external_id: "pinned-keep".to_owned(),
        title: format!("Pinned milestone {pinned_token}"),
        body: format!("Must survive aggressive retention prune and project move ({pinned_token})"),
        author: "operator".to_owned(),
        url: None,
        attributes: serde_json::json!({ "important": true }),
        media: Vec::new(),
        pinned: Some(true),
        published_at_ms: Some(500),
    });

    // Aggressive retention policy (`max_unpinned_per_feed = 2`): must prune excess unpinned items
    // while keeping `pinned-keep` intact!
    let _ = rec_store
        .upsert_batch(
            inputs,
            None,
            RecordRetentionPolicy {
                max_unpinned_per_feed: 2,
                max_age_ms: 10_000,
            },
            Some(5_000),
        )
        .await?;
    rec_store.close().await?;

    // Checkpoint & stage `rec_src_db` onto a destination DB (simulating 4-phase project move)
    // and verify FTS5 search still returns the pinned record and unpinned cap held!
    let rec_snap = checkpoint_and_read_snapshot_sync(&rec_src_db)?;
    let rec_dst_db = project_db_path(&rec_dir, "proj-records-dst");
    let _ = stage_snapshot_sync(
        &rec_dst_db,
        "proj-records-src",
        2,
        "linux-core",
        &rec_snap.bytes,
        &rec_snap.sha256,
    )?;
    let dst_rec_store = ProjectRecordsStore::from_shared_db(
        c1_cored::project_db::ProjectDb::open_lazy(&rec_dst_db, true)?,
    );
    let fts_hits = dst_rec_store
        .search(
            &pinned_token,
            RecordQueryOptions {
                module_id: Some("feed".to_owned()),
                collection: Some("items".to_owned()),
                pinned_only: true,
                limit: Some(10),
            },
        )
        .await?;
    let all_rows = dst_rec_store
        .list(RecordQueryOptions {
            module_id: Some("feed".to_owned()),
            collection: Some("items".to_owned()),
            pinned_only: false,
            limit: Some(50),
        })
        .await?;
    dst_rec_store.close().await?;

    let unpinned_remaining = all_rows.iter().filter(|r| !r.pinned).count();
    if fts_hits.len() != 1 || fts_hits[0].external_id != "pinned-keep" || unpinned_remaining > 2 {
        return Err(format!(
            "seed {seed}: c1_records FTS5/retention invariant failed after move (fts_hits={}, unpinned_remaining={unpinned_remaining})",
            fts_hits.len()
        ));
    }
    records_pinned_survivals += 1;

    Ok(FsCrashSimReport {
        seed,
        corrupt_stages_rejected,
        stale_locks_recovered,
        torn_wal_recoveries,
        execd_tmp_cleanups,
        execd_corrupt_fail_closed,
        readonly_dir_faults_handled,
        records_pinned_survivals,
    })
}
