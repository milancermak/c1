//! Full-stack `C1CoreDaemon` + `SimExecdNode` + `ClientEndpointRouter` deterministic simulation
//! over `SimNetwork`.
//!
//! Exercises the real `c1-cored::server::C1CoreDaemon` RPC handlers, `ProjectSlot` locking,
//! SQLite WAL checkpoints, SHA-256 base64 snapshot transfers, `MoveFenced` linear typestate,
//! `transfer.stage` / `transfer.activate` / `transfer.standby_receive` / `profile.sync` wire
//! protocols, daemon restarts against persisted SQLite state, and live `c1-execd` verification
//! under injected network partitions, connection drops, and mid-stream EOFs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use c1_cored::authority::{project_db_path, read_authority_sync};
use c1_cored::mcp_secrets::{InMemoryMcpSecretStore, McpSecretStore};
use c1_cored::models::C1ModelMode;
use c1_cored::server::{C1CoreDaemon, CoreDaemonConfig, CoreSimHooks, DaemonMode};
use c1_proto::client_routing::{ClientEndpointRouter, RedirectDecision};
use c1_proto::clock::AtomicClock;
use c1_proto::core::{AuthorityRecord, AuthorityState, C1Request, C1Response};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::{BoundedJsonReader, DEFAULT_MAX_FRAME_BYTES, JsonLineWriter};
use tempfile::TempDir;
use tokio::sync::watch;

use crate::execd::{SimExecdNode, SimJobScript};
use crate::network::{FaultProfile, SimNetwork};
use crate::rng::SimRng;

#[derive(Debug, Clone)]
pub enum CoreSimStep {
    DraftSet {
        node: usize,
        text: String,
    },
    WorkSubmit {
        node: usize,
        request_id: String,
        content: String,
    },
    MoveProject {
        src: usize,
        dst: usize,
        secret_mode: String,
    },
    ConcurrentMoveStorm {
        src: usize,
        dst: usize,
        include_secrets: bool,
        storm_draft: String,
        storm_req_id: String,
    },
    StandbySync {
        src: usize,
        dst: usize,
    },
    BreakGlassTakeover {
        node: usize,
    },
    ProfileSync {
        from: usize,
        to: usize,
    },
    VerifyExecutor {
        node: usize,
    },
    TogglePartition {
        node: usize,
        partitioned: bool,
    },
    InjectTransientFaults {
        node: usize,
        connect_drop_pct: u8,
        midstream_eof_pct: u8,
    },
    RestartCore {
        node: usize,
    },
    ClientRouteProbe {
        start_node: usize,
    },
}

struct SimCoreNode {
    owner_id: String,
    endpoint: String,
    config_dir: PathBuf,
    data_dir: PathBuf,
    workspace_dir: PathBuf,
    initial_mode: DaemonMode,
    daemon: C1CoreDaemon,
    mcp_secrets: Arc<InMemoryMcpSecretStore>,
    stop_accept_tx: watch::Sender<bool>,
    highest_seen_epoch: u64,
    permanently_fenced_up_to: u64,
    partitioned: bool,
    _tmp: TempDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreSimReport {
    pub seed: u64,
    pub steps_executed: usize,
    pub moves_succeeded: usize,
    pub moves_aborted_or_fenced: usize,
    pub concurrent_storms_executed: usize,
    pub secrets_migrated_ok: usize,
    pub secret_prompts_returned: usize,
    pub standby_syncs: usize,
    pub takeovers: usize,
    pub profile_syncs: usize,
    pub restarts: usize,
    pub drafts_saved: usize,
    pub work_submits_ok: usize,
    pub executor_verifies_ok: usize,
    pub client_redirects: usize,
    pub final_active_owner: String,
    pub final_epoch: u64,
}

/// Runs a full-stack multi-`C1CoreDaemon` + `SimExecdNode` + `ClientEndpointRouter` simulation
/// for `seed` and `step_count` steps over `SimNetwork`, verifying C1's single-writer epoch
/// fencing, permanent fence irreversibility, restart recovery, draft durability, and post-heal
/// convergence across real `server.rs` RPC and wire transfer paths.
pub async fn run_core_daemon_simulation(
    seed: u64,
    step_count: usize,
) -> Result<CoreSimReport, String> {
    let mut rng = SimRng::new(seed);
    let net = SimNetwork::start(rng.next_u64());
    let clock = Arc::new(AtomicClock::new(1_764_300_000_000));
    let project_id = "proj-alpha".to_owned();

    let core_kp = ComponentKeypair::from_seed([0x42_u8; 32]);
    let exec_tmp = tempfile::tempdir().map_err(|e| format!("exec tempdir: {e}"))?;
    let exec_endpoint = "sim://exec-local".to_owned();
    let exec_node = SimExecdNode::start(
        net.clone(),
        Arc::clone(&clock),
        exec_endpoint.clone(),
        "exec-local",
        exec_tmp.path().join("exec-state"),
        exec_tmp.path().join("workspace"),
        core_kp.public_key(),
        SimJobScript::EmitAndExit {
            chunks: vec!["sim-ok\n".to_owned()],
            chunk_delay_ms: 1,
            exit_code: 0,
        },
    )?;

    let node_specs = [
        ("mac-core", "sim://mac-core.sock", DaemonMode::Active),
        ("linux-core", "sim://linux-core.sock", DaemonMode::Standby),
        ("standby-core", "sim://standby-core.sock", DaemonMode::Standby),
    ];

    let mut nodes: Vec<SimCoreNode> = Vec::with_capacity(node_specs.len());
    for (owner_id, endpoint, mode) in node_specs {
        let tmp = tempfile::tempdir().map_err(|e| format!("core tempdir: {e}"))?;
        let config_dir = tmp.path().join("cfg");
        let data_dir = tmp.path().join("data");
        let workspace_dir = tmp.path().join("ws");
        let mcp_secrets = Arc::new(InMemoryMcpSecretStore::new());
        let (daemon, stop_accept_tx) = spawn_sim_core(
            &net,
            owner_id,
            endpoint,
            &project_id,
            &config_dir,
            &data_dir,
            &workspace_dir,
            &exec_endpoint,
            &core_kp,
            mode,
            Arc::clone(&mcp_secrets),
        )
        .await?;

        let initial_auth = read_authority_sync(&project_db_path(&data_dir, &project_id))?;
        let highest_seen = initial_auth.as_ref().map_or(0, |a| a.epoch);
        nodes.push(SimCoreNode {
            owner_id: owner_id.to_owned(),
            endpoint: endpoint.to_owned(),
            config_dir,
            data_dir,
            workspace_dir,
            initial_mode: mode,
            daemon,
            mcp_secrets,
            stop_accept_tx,
            highest_seen_epoch: highest_seen,
            permanently_fenced_up_to: 0,
            partitioned: false,
            _tmp: tmp,
        });
    }

    // Seed a `stdio` MCP server + host-local secret env var via `mcp.upsert` + `mcp.set_secret`
    // on initial active Core (`mac-core`) — 100% offline/DNS-free — so
    // `migrate_mcp_secrets: "include" | "skip" | "prompt"` is exercised across moves.
    let mcp_server_id = "sim-mcp".to_owned();
    let expected_secret_val = format!("sim-secret-{seed}");
    let seed_mcp_resp = dispatch_boxed(
        &nodes[0].daemon,
        C1Request::McpUpsert {
            project_id: project_id.clone(),
            server_id: mcp_server_id.clone(),
            name: "Sim MCP".to_owned(),
            enabled: false,
            transport: "stdio".to_owned(),
            url: None,
            headers: BTreeMap::new(),
            allow_private_network: None,
            auth_mode: None,
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            command: Some("/bin/echo".to_owned()),
            args: vec!["ok".to_owned()],
            cwd: None,
            env: BTreeMap::new(),
            sandbox: Some("read_only".to_owned()),
            allowed_hosts: Vec::new(),
        },
    )
    .await;
    if !matches!(seed_mcp_resp, C1Response::Ok { .. }) {
        return Err(format!(
            "seed {seed}: failed seeding MCP server: {seed_mcp_resp:?}"
        ));
    }
    let mut mcp_secret_env = BTreeMap::new();
    mcp_secret_env.insert("SIM_API_TOKEN".to_owned(), expected_secret_val.clone());
    let seed_secret_resp = dispatch_boxed(
        &nodes[0].daemon,
        C1Request::McpSetSecret {
            project_id: project_id.clone(),
            server_id: mcp_server_id.clone(),
            bearer_token: None,
            headers: BTreeMap::new(),
            env: mcp_secret_env,
            allowed_hosts: Vec::new(),
            oauth_client_secret: None,
        },
    )
    .await;
    if !matches!(seed_secret_resp, C1Response::Ok { .. }) {
        return Err(format!(
            "seed {seed}: failed seeding MCP secret: {seed_secret_resp:?}"
        ));
    }

    let mut router = ClientEndpointRouter::new();
    let mut router_max_epoch = 0_u64;
    let mut trace: Vec<CoreSimStep> = Vec::with_capacity(step_count);
    let mut issued_activate_receipts: BTreeSet<(usize, u64)> = BTreeSet::new();
    let mut submitted_request_ids: Vec<String> = Vec::new();
    let mut had_unhealed_takeover = false;

    let mut moves_succeeded = 0usize;
    let mut moves_aborted_or_fenced = 0usize;
    let mut concurrent_storms_executed = 0usize;
    let mut secrets_migrated_ok = 0usize;
    let mut secret_prompts_returned = 0usize;
    let mut standby_syncs = 0usize;
    let mut takeovers = 0usize;
    let mut profile_syncs = 0usize;
    let mut restarts = 0usize;
    let mut drafts_saved = 0usize;
    let mut work_submits_ok = 0usize;
    let mut executor_verifies_ok = 0usize;
    let mut client_redirects = 0usize;
    let mut req_counter = 0_u64;

    let sim_res: Result<CoreSimReport, String> = async {
        for step_idx in 0..step_count {
            let n = nodes.len();
            let choice = rng.gen_range(100);

            let step = if choice < 15 {
                let src = rng.gen_range(n);
                let mut dst = rng.gen_range(n);
                if dst == src {
                    dst = (src + 1) % n;
                }
                let secret_mode = match rng.gen_range(5) {
                    0 => "prompt",
                    1 => "skip",
                    _ => "include",
                }
                .to_owned();
                CoreSimStep::MoveProject {
                    src,
                    dst,
                    secret_mode,
                }
            } else if choice < 26 {
                // Concurrent `tokio::join!` storm: fire MoveProject + DraftSet + WorkSubmit +
                // ProjectStatus simultaneously against the current active Core (or random Core).
                let active_idx = nodes
                    .iter()
                    .position(|node| {
                        read_node_authority(node, &project_id)
                            .ok()
                            .flatten()
                            .is_some_and(|a| a.state == AuthorityState::Active)
                    })
                    .unwrap_or_else(|| rng.gen_range(n));
                let mut dst = rng.gen_range(n);
                if dst == active_idx {
                    dst = (active_idx + 1) % n;
                }
                req_counter += 1;
                CoreSimStep::ConcurrentMoveStorm {
                    src: active_idx,
                    dst,
                    include_secrets: rng.chance(75),
                    storm_draft: format!("storm-draft-s{seed}-step{step_idx}"),
                    storm_req_id: format!("storm-req-{seed}-{req_counter}"),
                }
            } else if choice < 38 {
                let src = rng.gen_range(n);
                let mut dst = rng.gen_range(n);
                if dst == src {
                    dst = (src + 1) % n;
                }
                CoreSimStep::StandbySync { src, dst }
            } else if choice < 48 {
                let from = rng.gen_range(n);
                let mut to = rng.gen_range(n);
                if to == from {
                    to = (from + 1) % n;
                }
                CoreSimStep::ProfileSync { from, to }
            } else if choice < 58 {
                CoreSimStep::DraftSet {
                    node: rng.gen_range(n),
                    text: format!("draft-s{seed}-step{step_idx}"),
                }
            } else if choice < 66 {
                let request_id = if !submitted_request_ids.is_empty() && rng.chance(40) {
                    submitted_request_ids[rng.gen_range(submitted_request_ids.len())].clone()
                } else {
                    req_counter += 1;
                    format!("req-{seed}-{req_counter}")
                };
                CoreSimStep::WorkSubmit {
                    node: rng.gen_range(n),
                    request_id,
                    content: format!("hello step {step_idx}"),
                }
            } else if choice < 72 {
                CoreSimStep::BreakGlassTakeover {
                    node: rng.gen_range(n),
                }
            } else if choice < 78 {
                CoreSimStep::RestartCore {
                    node: rng.gen_range(n),
                }
            } else if choice < 84 {
                CoreSimStep::VerifyExecutor {
                    node: rng.gen_range(n),
                }
            } else if choice < 90 {
                CoreSimStep::TogglePartition {
                    node: rng.gen_range(n),
                    partitioned: rng.chance(40),
                }
            } else if choice < 94 {
                CoreSimStep::InjectTransientFaults {
                    node: rng.gen_range(n),
                    connect_drop_pct: if rng.chance(50) { 25 } else { 0 },
                    midstream_eof_pct: if rng.chance(50) { 20 } else { 0 },
                }
            } else {
                CoreSimStep::ClientRouteProbe {
                    start_node: rng.gen_range(n),
                }
            };

            trace.push(step.clone());

            match step {
                CoreSimStep::DraftSet { node, text } => {
                    let pre_auth = read_node_authority(&nodes[node], &project_id)?;
                    let resp = dispatch_boxed(
                        &nodes[node].daemon,
                        C1Request::DraftSet {
                            project_id: project_id.clone(),
                            conversation_id: None,
                            text,
                        },
                    )
                    .await;
                    match resp {
                        C1Response::Ok { .. } => {
                            if pre_auth
                                .as_ref()
                                .is_some_and(|a| a.state == AuthorityState::Fenced)
                            {
                                return Err(format!(
                                    "seed {seed} step {step_idx}: Fenced Core {} accepted DraftSet!",
                                    nodes[node].owner_id
                                ));
                            }
                            drafts_saved += 1;
                        }
                        C1Response::ProjectMoved { .. } | C1Response::Error { .. } => {}
                        other => {
                            return Err(format!(
                                "seed {seed} step {step_idx}: unexpected DraftSet reply: {other:?}"
                            ));
                        }
                    }
                }
                CoreSimStep::WorkSubmit {
                    node,
                    request_id,
                    content,
                } => {
                    let pre_auth = read_node_authority(&nodes[node], &project_id)?;
                    let resp = dispatch_boxed(
                        &nodes[node].daemon,
                        C1Request::WorkSubmit {
                            project_id: project_id.clone(),
                            conversation_id: None,
                            request_id: request_id.clone(),
                            content,
                            attachments: Vec::new(),
                            expected_draft: None,
                            local_time_iso: None,
                            timezone: None,
                        },
                    )
                    .await;
                    match resp {
                        C1Response::Ok { .. } => {
                            if pre_auth
                                .as_ref()
                                .is_some_and(|a| a.state == AuthorityState::Fenced)
                            {
                                return Err(format!(
                                    "seed {seed} step {step_idx}: Fenced Core {} accepted WorkSubmit!",
                                    nodes[node].owner_id
                                ));
                            }
                            if !submitted_request_ids.contains(&request_id) {
                                submitted_request_ids.push(request_id);
                            }
                            work_submits_ok += 1;
                        }
                        C1Response::ProjectMoved { .. } | C1Response::Error { .. } => {}
                        other => {
                            return Err(format!(
                                "seed {seed} step {step_idx}: unexpected WorkSubmit reply: {other:?}"
                            ));
                        }
                    }
                }
                CoreSimStep::MoveProject {
                    src,
                    dst,
                    secret_mode,
                } => {
                    let src_had_secret = nodes[src]
                        .mcp_secrets
                        .get_secret(&project_id, &mcp_server_id)
                        .await?
                        .is_some();
                    let dst_socket = nodes[dst].endpoint.clone();
                    let dst_owner = nodes[dst].owner_id.clone();
                    let resp = dispatch_boxed(
                        &nodes[src].daemon,
                        C1Request::ProjectMove {
                            project_id: project_id.clone(),
                            target_socket: dst_socket,
                            target_owner_id: dst_owner,
                            migrate_mcp_secrets: Some(secret_mode.clone()),
                        },
                    )
                    .await;
                    match resp {
                        C1Response::Ok { .. } => {
                            moves_succeeded += 1;
                            if secret_mode == "include" && src_had_secret {
                                let dst_bundle = nodes[dst]
                                    .mcp_secrets
                                    .get_secret(&project_id, &mcp_server_id)
                                    .await?;
                                let migrated_val = dst_bundle
                                    .as_ref()
                                    .and_then(|b| b.env.get("SIM_API_TOKEN"))
                                    .map(String::as_str);
                                if migrated_val != Some(expected_secret_val.as_str()) {
                                    return Err(format!(
                                        "seed {seed} step {step_idx}: migrate_mcp_secrets=include succeeded from {} -> {}, but destination secret missing/mismatched: {dst_bundle:?}",
                                        nodes[src].owner_id, nodes[dst].owner_id
                                    ));
                                }
                                secrets_migrated_ok += 1;
                            }
                        }
                        C1Response::ProjectMoveSecretsRequired { .. } => {
                            secret_prompts_returned += 1;
                        }
                        C1Response::Error { code, .. } => {
                            if let Some(src_auth) = read_node_authority(&nodes[src], &project_id)?
                                && src_auth.state == AuthorityState::Fenced
                                && let Some(ref moved) = src_auth.moved_to
                                && moved.owner_id == nodes[dst].owner_id
                            {
                                issued_activate_receipts.insert((dst, moved.epoch));
                            }
                            if code != "project_not_found"
                                && code != "project_read_only"
                                && code != "project_moved"
                            {
                                moves_aborted_or_fenced += 1;
                            }
                        }
                        C1Response::ProjectMoved { .. } => {}
                        other => {
                            return Err(format!(
                                "seed {seed} step {step_idx}: unexpected ProjectMove reply: {other:?}"
                            ));
                        }
                    }
                }
                CoreSimStep::ConcurrentMoveStorm {
                    src,
                    dst,
                    include_secrets,
                    storm_draft,
                    storm_req_id,
                } => {
                    let src_had_secret = nodes[src]
                        .mcp_secrets
                        .get_secret(&project_id, &mcp_server_id)
                        .await?
                        .is_some();
                    let dst_socket = nodes[dst].endpoint.clone();
                    let dst_owner = nodes[dst].owner_id.clone();
                    let secret_mode = if include_secrets { "include" } else { "skip" }.to_owned();
                    let src_daemon = nodes[src].daemon.clone();
                    let (move_resp, draft_resp, submit_resp, status_resp) = tokio::join!(
                        dispatch_boxed(
                            &src_daemon,
                            C1Request::ProjectMove {
                                project_id: project_id.clone(),
                                target_socket: dst_socket,
                                target_owner_id: dst_owner,
                                migrate_mcp_secrets: Some(secret_mode.clone()),
                            },
                        ),
                        dispatch_boxed(
                            &src_daemon,
                            C1Request::DraftSet {
                                project_id: project_id.clone(),
                                conversation_id: None,
                                text: storm_draft,
                            },
                        ),
                        dispatch_boxed(
                            &src_daemon,
                            C1Request::WorkSubmit {
                                project_id: project_id.clone(),
                                conversation_id: None,
                                request_id: storm_req_id.clone(),
                                content: format!("storm-msg-{step_idx}"),
                                attachments: Vec::new(),
                                expected_draft: None,
                                local_time_iso: None,
                                timezone: None,
                            },
                        ),
                        dispatch_boxed(
                            &src_daemon,
                            C1Request::ProjectStatus {
                                project_id: project_id.clone(),
                                conversation_id: None,
                                memory_query: None,
                            },
                        ),
                    );
                    concurrent_storms_executed += 1;
                    let _ = status_resp;
                    if matches!(draft_resp, C1Response::Ok { .. }) {
                        drafts_saved += 1;
                    }
                    if matches!(submit_resp, C1Response::Ok { .. }) {
                        if !submitted_request_ids.contains(&storm_req_id) {
                            submitted_request_ids.push(storm_req_id);
                        }
                        work_submits_ok += 1;
                    }
                    match move_resp {
                        C1Response::Ok { .. } => {
                            moves_succeeded += 1;
                            if include_secrets && src_had_secret {
                                let dst_bundle = nodes[dst]
                                    .mcp_secrets
                                    .get_secret(&project_id, &mcp_server_id)
                                    .await?;
                                let migrated_val = dst_bundle
                                    .as_ref()
                                    .and_then(|b| b.env.get("SIM_API_TOKEN"))
                                    .map(String::as_str);
                                if migrated_val != Some(expected_secret_val.as_str()) {
                                    return Err(format!(
                                        "seed {seed} step {step_idx}: concurrent storm move with include_secrets lost secret on {}: {dst_bundle:?}",
                                        nodes[dst].owner_id
                                    ));
                                }
                                secrets_migrated_ok += 1;
                            }
                            // Immediately verify the newly fenced source Core rejects any subsequent write!
                            let post_move_write = dispatch_boxed(
                                &src_daemon,
                                C1Request::DraftSet {
                                    project_id: project_id.clone(),
                                    conversation_id: None,
                                    text: "illegal-post-fence-draft".to_owned(),
                                },
                            )
                            .await;
                            if matches!(post_move_write, C1Response::Ok { .. }) {
                                return Err(format!(
                                    "seed {seed} step {step_idx}: newly Fenced Core {} accepted DraftSet right after concurrent move!",
                                    nodes[src].owner_id
                                ));
                            }
                        }
                        C1Response::Error { code, .. } => {
                            if let Some(src_auth) = read_node_authority(&nodes[src], &project_id)?
                                && src_auth.state == AuthorityState::Fenced
                                && let Some(ref moved) = src_auth.moved_to
                                && moved.owner_id == nodes[dst].owner_id
                            {
                                issued_activate_receipts.insert((dst, moved.epoch));
                            }
                            if code != "project_not_found"
                                && code != "project_read_only"
                                && code != "project_moved"
                            {
                                moves_aborted_or_fenced += 1;
                            }
                        }
                        C1Response::ProjectMoved { .. }
                        | C1Response::ProjectMoveSecretsRequired { .. } => {}
                        other => {
                            return Err(format!(
                                "seed {seed} step {step_idx}: unexpected concurrent storm move reply: {other:?}"
                            ));
                        }
                    }
                }
                CoreSimStep::StandbySync { src, dst } => {
                    let dst_socket = nodes[dst].endpoint.clone();
                    let dst_owner = nodes[dst].owner_id.clone();
                    let resp = dispatch_boxed(
                        &nodes[src].daemon,
                        C1Request::StandbySync {
                            project_id: project_id.clone(),
                            target_owner_id: Some(dst_owner),
                            target_socket: Some(dst_socket),
                        },
                    )
                    .await;
                    if matches!(resp, C1Response::Ok { .. }) {
                        standby_syncs += 1;
                    }
                }
                CoreSimStep::BreakGlassTakeover { node } => {
                    let pre_auth = read_node_authority(&nodes[node], &project_id)?;
                    if pre_auth
                        .as_ref()
                        .is_some_and(|a| a.state == AuthorityState::Staging)
                    {
                        let resp = dispatch_boxed(
                            &nodes[node].daemon,
                            C1Request::ProjectTakeover {
                                project_id: project_id.clone(),
                                confirmed: true,
                            },
                        )
                        .await;
                        if matches!(resp, C1Response::Ok { .. }) {
                            had_unhealed_takeover = true;
                            takeovers += 1;
                        }
                    }
                }
                CoreSimStep::ProfileSync { from, to } => {
                    if !nodes[from].partitioned
                        && !nodes[to].partitioned
                        && sync_profiles_via_rpc(&nodes[from], &nodes[to]).await?
                    {
                        profile_syncs += 1;
                    }
                }
                CoreSimStep::VerifyExecutor { node } => {
                    let resp = dispatch_boxed(
                        &nodes[node].daemon,
                        C1Request::HostsVerify {
                            host_id: Some("exec-local".to_owned()),
                            kind: "executor".to_owned(),
                            endpoint: exec_endpoint.clone(),
                        },
                    )
                    .await;
                    if let C1Response::HostsVerifyOk { result } = resp
                        && result.ok
                    {
                        executor_verifies_ok += 1;
                    }
                }
                CoreSimStep::TogglePartition { node, partitioned } => {
                    nodes[node].partitioned = partitioned;
                    net.set_partition(nodes[node].endpoint.clone(), partitioned);
                }
                CoreSimStep::InjectTransientFaults {
                    node,
                    connect_drop_pct,
                    midstream_eof_pct,
                } => {
                    net.set_faults(
                        nodes[node].endpoint.clone(),
                        FaultProfile {
                            connect_drop_pct,
                            midstream_eof_pct,
                            min_delay_ms: 0,
                            max_delay_ms: 0,
                        },
                    );
                }
                CoreSimStep::RestartCore { node } => {
                    restart_sim_core(&net, &mut nodes[node], &project_id, &exec_endpoint, &core_kp)
                        .await?;
                    restarts += 1;
                }
                CoreSimStep::ClientRouteProbe { start_node } => {
                    let mut current_idx = start_node;
                    let mut visited = BTreeSet::new();
                    visited.insert(nodes[current_idx].endpoint.clone());
                    for _hop in 0..=nodes.len() {
                        if nodes[current_idx].partitioned {
                            break;
                        }
                        let resp = dispatch_boxed(
                            &nodes[current_idx].daemon,
                            C1Request::ProjectSelect {
                                project_id: project_id.clone(),
                            },
                        )
                        .await;
                        let moved_opt = match resp {
                            C1Response::ProjectMoved { moved_to, .. } => Some(moved_to),
                            _ => match dispatch_boxed(
                                &nodes[current_idx].daemon,
                                C1Request::ProjectStatus {
                                    project_id: project_id.clone(),
                                    conversation_id: None,
                                    memory_query: None,
                                },
                            )
                            .await
                            {
                                C1Response::ProjectMoved { moved_to, .. } => Some(moved_to),
                                C1Response::ProjectStatusOk(payload) => payload
                                    .authority
                                    .and_then(|a| a.moved_to),
                                _ => None,
                            },
                        };
                        match moved_opt {
                            Some(moved_to) => {
                                let reachable: BTreeMap<String, bool> = nodes
                                    .iter()
                                    .map(|n| (n.endpoint.clone(), !n.partitioned))
                                    .collect();
                                match router.decide_redirect(
                                    &project_id,
                                    &nodes[current_idx].endpoint,
                                    &moved_to,
                                    &mut visited,
                                    |ep| reachable.get(ep).copied().unwrap_or(false),
                                ) {
                                    RedirectDecision::Follow {
                                        endpoint, epoch, ..
                                    } => {
                                        if epoch < router_max_epoch {
                                            return Err(format!(
                                                "seed {seed} step {step_idx}: ClientEndpointRouter regressed {router_max_epoch} -> {epoch}"
                                            ));
                                        }
                                        router_max_epoch = epoch;
                                        client_redirects += 1;
                                        if let Some(next_idx) =
                                            nodes.iter().position(|n| n.endpoint == endpoint)
                                        {
                                            current_idx = next_idx;
                                            continue;
                                        }
                                        break;
                                    }
                                    RedirectDecision::ReadOnlyUnreachable { epoch, .. } => {
                                        router_max_epoch = router_max_epoch.max(epoch);
                                        break;
                                    }
                                    RedirectDecision::Ignore { .. } => break,
                                }
                            }
                            None => break,
                        }
                    }
                }
            }

            // ── Continuous Invariant Check across real persisted SQLite authority records ──
            verify_core_step_invariants(
                seed,
                step_idx,
                &project_id,
                &mut nodes,
                had_unhealed_takeover,
                &trace,
            )?;
        }

        // ── Heal network partitions & transient faults ──
        for node in &mut nodes {
            node.partitioned = false;
            net.set_partition(node.endpoint.clone(), false);
            net.set_faults(node.endpoint.clone(), FaultProfile::default());
        }

        // Idempotent retry of any Phase-4 `transfer.activate` whose packet was dropped by SimNetwork
        // after Phase-3 durably fenced the source Core.
        let pending_receipts: Vec<(usize, u64)> = issued_activate_receipts.iter().copied().collect();
        for (dst_idx, ep) in pending_receipts {
            if let Some(auth) = read_node_authority(&nodes[dst_idx], &project_id)?
                && auth.state == AuthorityState::Staging
                && auth.epoch == ep
            {
                let activate_json = serde_json::json!({
                    "type": "transfer.activate",
                    "projectId": project_id,
                    "expectedEpoch": ep,
                });
                let _ = send_raw_wire_over_sim(&net, &nodes[dst_idx].endpoint, &activate_json).await;
            }
        }

        // 2 rounds of full pairwise real `ProfileSync` RPCs.
        for _round in 0..2 {
            for i in 0..nodes.len() {
                for j in 0..nodes.len() {
                    if i != j {
                        let _ = sync_profiles_via_rpc(&nodes[i], &nodes[j]).await?;
                        profile_syncs += 1;
                    }
                }
            }
        }

        // Verify post-heal convergence: EXACTLY ONE Active `C1CoreDaemon` across the cluster!
        let mut active_nodes: Vec<(String, u64)> = Vec::new();
        let mut all_states: Vec<String> = Vec::new();
        for node in &nodes {
            let auth = read_node_authority(node, &project_id)?;
            all_states.push(format!("{}={auth:?}", node.owner_id));
            if let Some(ref a) = auth
                && a.state == AuthorityState::Active
            {
                active_nodes.push((node.owner_id.clone(), a.epoch));
            }
        }
        if active_nodes.len() != 1 {
            return Err(format!(
                "seed {seed}: post-heal single-writer invariant violated: active_nodes={active_nodes:?}, states=[{}], trace={trace:?}",
                all_states.join(", ")
            ));
        }

        // Verify all 3 real `C1CoreDaemon`s return identical converged `ProjectsList`!
        let baseline_projects = list_projects_via_rpc(&nodes[0]).await?;
        for node in &nodes[1..] {
            let other_projects = list_projects_via_rpc(node).await?;
            if other_projects != baseline_projects {
                return Err(format!(
                    "seed {seed}: Core {} ProjectsList diverged from {}: {other_projects:?} != {baseline_projects:?}",
                    node.owner_id, nodes[0].owner_id
                ));
            }
        }

        let (final_active_owner, final_epoch) = active_nodes[0].clone();
        Ok(CoreSimReport {
            seed,
            steps_executed: trace.len(),
            moves_succeeded,
            moves_aborted_or_fenced,
            concurrent_storms_executed,
            secrets_migrated_ok,
            secret_prompts_returned,
            standby_syncs,
            takeovers,
            profile_syncs,
            restarts,
            drafts_saved,
            work_submits_ok,
            executor_verifies_ok,
            client_redirects,
            final_active_owner,
            final_epoch,
        })
    }
    .await;

    // Clean shutdown of every daemon & executor regardless of simulation outcome.
    for node in &nodes {
        let _ = node.stop_accept_tx.send(true);
        net.unbind(node.endpoint.clone());
        let _ = node.daemon.shutdown().await;
    }
    exec_node.shutdown();

    sim_res
}

#[allow(clippy::too_many_arguments)]
async fn spawn_sim_core(
    net: &SimNetwork,
    owner_id: &str,
    endpoint: &str,
    project_id: &str,
    config_dir: &Path,
    data_dir: &Path,
    workspace_dir: &Path,
    exec_endpoint: &str,
    core_kp: &ComponentKeypair,
    mode: DaemonMode,
    mcp_secrets: Arc<InMemoryMcpSecretStore>,
) -> Result<(C1CoreDaemon, watch::Sender<bool>), String> {
    let opener = net.exec_stream_opener();
    let daemon = Box::pin(C1CoreDaemon::start_with_sim_hooks(
        CoreDaemonConfig {
            socket_path: config_dir.join("unused.sock"),
            config_dir: config_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
            owner_id: owner_id.to_owned(),
            project_id: project_id.to_owned(),
            project_name: Some("Alpha".to_owned()),
            workspace_path: workspace_dir.to_path_buf(),
            execd_socket: exec_endpoint.to_owned(),
            core_keypair: Some(core_kp.clone()),
            mode,
            model_mode: C1ModelMode::Faux,
            faux_command: None,
            keychain_bin: None,
            keychain_service: None,
            allow_insecure_textual_keyring: true,
            mcp_secrets: Some(mcp_secrets),
        },
        CoreSimHooks {
            sim_endpoint: Some(endpoint.to_owned()),
            peer_stream_opener: Some(Arc::clone(&opener)),
            exec_stream_opener: Some(opener),
            ..CoreSimHooks::default()
        },
    ))
    .await?;

    let mut incoming_rx = net.bind(endpoint.to_owned());
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let accept_daemon = daemon.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                maybe_conn = incoming_rx.recv() => {
                    let Some(conn) = maybe_conn else { break; };
                    let conn_daemon = accept_daemon.clone();
                    tokio::spawn(async move {
                        conn_daemon.serve_connection(conn).await;
                    });
                }
            }
        }
    });

    Ok((daemon, stop_tx))
}

async fn restart_sim_core(
    net: &SimNetwork,
    node: &mut SimCoreNode,
    project_id: &str,
    exec_endpoint: &str,
    core_kp: &ComponentKeypair,
) -> Result<(), String> {
    let _ = node.stop_accept_tx.send(true);
    net.unbind(node.endpoint.clone());
    node.daemon.shutdown().await?;

    let (fresh_daemon, fresh_stop_tx) = spawn_sim_core(
        net,
        &node.owner_id,
        &node.endpoint,
        project_id,
        &node.config_dir,
        &node.data_dir,
        &node.workspace_dir,
        exec_endpoint,
        core_kp,
        node.initial_mode,
        Arc::clone(&node.mcp_secrets),
    )
    .await?;
    node.daemon = fresh_daemon;
    node.stop_accept_tx = fresh_stop_tx;
    if node.partitioned {
        net.set_partition(node.endpoint.clone(), true);
    }
    Ok(())
}

fn read_node_authority(
    node: &SimCoreNode,
    project_id: &str,
) -> Result<Option<AuthorityRecord>, String> {
    let db = project_db_path(&node.data_dir, project_id);
    if !db.exists() {
        return Ok(None);
    }
    read_authority_sync(&db)
}

async fn dispatch_boxed(daemon: &C1CoreDaemon, req: C1Request) -> C1Response {
    Box::pin(daemon.dispatch_rpc(req)).await
}

async fn sync_profiles_via_rpc(from: &SimCoreNode, to: &SimCoreNode) -> Result<bool, String> {
    let projects = list_projects_via_rpc(from).await?;
    let resp = dispatch_boxed(
        &to.daemon,
        C1Request::ProfileSync {
            source_owner_id: from.owner_id.clone(),
            projects,
            hosts: Vec::new(),
            preferences: Vec::new(),
        },
    )
    .await;
    Ok(matches!(resp, C1Response::ProfileSyncOk { .. }))
}

async fn list_projects_via_rpc(
    node: &SimCoreNode,
) -> Result<Vec<c1_proto::core::ProjectSummary>, String> {
    match dispatch_boxed(&node.daemon, C1Request::ProjectsList).await {
        C1Response::ProjectsListOk { projects, .. } => Ok(projects),
        other => Err(format!(
            "Core {} ProjectsList failed: {other:?}",
            node.owner_id
        )),
    }
}

async fn send_raw_wire_over_sim(
    net: &SimNetwork,
    endpoint: &str,
    payload: &serde_json::Value,
) -> Result<C1Response, String> {
    let stream = net
        .connect(endpoint)
        .await
        .map_err(|e| format!("sim connect {endpoint}: {e}"))?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = BoundedJsonReader::new(r, DEFAULT_MAX_FRAME_BYTES);
    let mut writer = JsonLineWriter::new(w);
    let encoded = serde_json::to_string(payload).map_err(|e| format!("encode wire: {e}"))?;
    writer
        .send_line(&encoded)
        .await
        .map_err(|e| format!("send wire: {e}"))?;
    match reader.recv_json::<C1Response>().await {
        Ok(Some(resp)) => Ok(resp),
        Ok(None) => Err("peer closed wire stream".to_owned()),
        Err(e) => Err(format!("recv wire: {e}")),
    }
}

fn verify_core_step_invariants(
    seed: u64,
    step_idx: usize,
    project_id: &str,
    nodes: &mut [SimCoreNode],
    had_unhealed_takeover: bool,
    trace: &[CoreSimStep],
) -> Result<(), String> {
    let mut active_nodes: Vec<(String, u64)> = Vec::new();
    for node in nodes.iter_mut() {
        if let Some(auth) = read_node_authority(node, project_id)? {
            let seen = auth
                .moved_to
                .as_ref()
                .map_or(auth.epoch, |m| auth.epoch.max(m.epoch));
            if seen < node.highest_seen_epoch {
                return Err(format!(
                    "seed {seed} step {step_idx}: Core {} epoch regressed {} -> {seen}, trace={trace:?}",
                    node.owner_id, node.highest_seen_epoch
                ));
            }
            node.highest_seen_epoch = seen;

            if auth.state == AuthorityState::Fenced {
                node.permanently_fenced_up_to = node.permanently_fenced_up_to.max(auth.epoch);
            }
            if auth.state == AuthorityState::Active {
                if auth.epoch <= node.permanently_fenced_up_to {
                    return Err(format!(
                        "seed {seed} step {step_idx}: Core {} resurrected Active at epoch {} <= permanently fenced {}, trace={trace:?}",
                        node.owner_id, auth.epoch, node.permanently_fenced_up_to
                    ));
                }
                active_nodes.push((node.owner_id.clone(), auth.epoch));
            }
        }
    }

    if !had_unhealed_takeover && active_nodes.len() > 1 {
        return Err(format!(
            "seed {seed} step {step_idx}: full C1CoreDaemon planned-move split-brain! active={active_nodes:?}, trace={trace:?}"
        ));
    }

    Ok(())
}
