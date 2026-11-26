//! Multi-Core authority, 4-phase fenced project mobility, standby replication, break-glass
//! takeover, `ProfileStore` gossip reconciliation, and `ClientEndpointRouter` deterministic
//! simulation with continuous invariant checking.

use std::collections::{BTreeMap, BTreeSet};

use c1_cored::authority::{
    transition_move_activate, transition_move_commit_fence, transition_move_prepare,
    transition_move_rollback, transition_move_stage, transition_profile_sync_fence,
    transition_standby_receive, transition_takeover,
};
use c1_cored::profile::{ProfileStore, UpsertPreferenceInput, UpsertProjectInput};
use c1_proto::client_routing::{ClientEndpointRouter, RedirectDecision};
use c1_proto::clock::{AtomicClock, Clock};
use c1_proto::core::{AuthorityRecord, AuthorityState, MovedTarget, ProjectSummary};
use tempfile::TempDir;

use crate::rng::SimRng;

#[derive(Debug, Clone)]
pub enum AuthorityStep {
    MoveFull {
        src: usize,
        dst: usize,
        crash_after_phase: Option<u8>,
    },
    RetryActivate {
        dst: usize,
        expected_epoch: u64,
    },
    AttemptIllegalRollback {
        node: usize,
    },
    StandbySync {
        src: usize,
        dst: usize,
    },
    BreakGlassTakeover {
        node: usize,
    },
    ProfileGossip {
        from: usize,
        to: usize,
    },
    UpdatePreference {
        node: usize,
        key: String,
        value: String,
    },
    TogglePartition {
        node: usize,
        partitioned: bool,
    },
    ClientRouteProbe {
        client_idx: usize,
        start_node: usize,
    },
}

struct SimCoreNode {
    owner_id: String,
    socket: String,
    authority: Option<AuthorityRecord>,
    highest_seen_epoch: u64,
    permanently_fenced_up_to: u64,
    partitioned: bool,
    profile: ProfileStore,
    _tmp: TempDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritySimReport {
    pub seed: u64,
    pub steps_executed: usize,
    pub moves_completed: usize,
    pub takeovers_executed: usize,
    pub gossip_syncs: usize,
    pub client_redirects_followed: usize,
    pub final_active_owner: String,
    pub final_epoch: u64,
}

/// Runs a deterministic multi-Core + multi-Client simulation for `seed` and `step_count` steps,
/// verifying C1's Non-Negotiable Invariant #1 (single-writer epoch fencing), permanent fence
/// irreversibility, client router monotonicity/cycle-freedom, and post-heal convergence.
pub async fn run_authority_simulation(
    seed: u64,
    step_count: usize,
) -> Result<AuthoritySimReport, String> {
    let mut rng = SimRng::new(seed);
    let clock = AtomicClock::new(1_764_000_000_000);
    let project_id = "proj-alpha".to_owned();
    let node_specs = [
        ("mac-core", "sim://mac-core.sock"),
        ("linux-core", "sim://linux-core.sock"),
        ("standby-core", "sim://standby-core.sock"),
    ];

    let mut nodes = Vec::with_capacity(node_specs.len());
    for (idx, (owner_id, socket)) in node_specs.iter().enumerate() {
        let tmp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let profile = ProfileStore::open(tmp.path().join("profile.sqlite"))?;
        let authority = if idx == 0 {
            let now = clock.now_unix_ms();
            let _ = profile
                .upsert_project(UpsertProjectInput {
                    project_id: project_id.clone(),
                    name: "Alpha".to_owned(),
                    workspace_path: "/workspace/alpha".to_owned(),
                    owner_id: (*owner_id).to_owned(),
                    owner_socket: (*socket).to_owned(),
                    epoch: 1,
                    created_at_ms: Some(now),
                    updated_at_ms: Some(now),
                })
                .await?;
            Some(AuthorityRecord {
                project_id: project_id.clone(),
                state: AuthorityState::Active,
                epoch: 1,
                owner_id: (*owner_id).to_owned(),
                moved_to: None,
                updated_at_ms: now,
            })
        } else {
            None
        };
        nodes.push(SimCoreNode {
            owner_id: (*owner_id).to_owned(),
            socket: (*socket).to_owned(),
            authority,
            highest_seen_epoch: if idx == 0 { 1 } else { 0 },
            permanently_fenced_up_to: 0,
            partitioned: false,
            profile,
            _tmp: tmp,
        });
    }

    let mut clients = [ClientEndpointRouter::new(), ClientEndpointRouter::new()];
    let mut client_max_epoch = [0_u64; 2];
    let mut trace: Vec<AuthorityStep> = Vec::with_capacity(step_count);
    let mut issued_activate_receipts: BTreeSet<(usize, u64)> = BTreeSet::new();
    let mut had_unhealed_takeover = false;
    let mut moves_completed = 0usize;
    let mut takeovers_executed = 0usize;
    let mut gossip_syncs = 0usize;
    let mut client_redirects_followed = 0usize;

    for step_idx in 0..step_count {
        clock.advance_ms(rng.gen_range_u64(5, 500));
        let n = nodes.len();
        let choice = rng.gen_range(100);

        let step = if choice < 28 {
            let src = rng.gen_range(n);
            let mut dst = rng.gen_range(n);
            if dst == src {
                dst = (src + 1) % n;
            }
            let crash_after_phase = match rng.gen_range(5) {
                0 => Some(1),
                1 => Some(2),
                2 => Some(3),
                _ => None,
            };
            AuthorityStep::MoveFull {
                src,
                dst,
                crash_after_phase,
            }
        } else if choice < 42 {
            let src = rng.gen_range(n);
            let mut dst = rng.gen_range(n);
            if dst == src {
                dst = (src + 1) % n;
            }
            AuthorityStep::StandbySync { src, dst }
        } else if choice < 52 {
            AuthorityStep::AttemptIllegalRollback {
                node: rng.gen_range(n),
            }
        } else if choice < 60 {
            AuthorityStep::BreakGlassTakeover {
                node: rng.gen_range(n),
            }
        } else if choice < 76 {
            let from = rng.gen_range(n);
            let mut to = rng.gen_range(n);
            if to == from {
                to = (from + 1) % n;
            }
            AuthorityStep::ProfileGossip { from, to }
        } else if choice < 84 {
            let keys = ["theme", "density", "default_model"];
            let vals = ["\"dracula\"", "\"nord\"", "\"compact\"", "\"comfortable\""];
            AuthorityStep::UpdatePreference {
                node: rng.gen_range(n),
                key: (*rng.choose(&keys).unwrap_or(&"theme")).to_owned(),
                value: (*rng.choose(&vals).unwrap_or(&"\"dracula\"")).to_owned(),
            }
        } else if choice < 90 {
            AuthorityStep::TogglePartition {
                node: rng.gen_range(n),
                partitioned: rng.chance(35),
            }
        } else if choice < 95 {
            let dst = rng.gen_range(n);
            let expected_epoch = nodes[dst]
                .authority
                .as_ref()
                .map_or(1, |a| a.epoch);
            AuthorityStep::RetryActivate {
                dst,
                expected_epoch,
            }
        } else {
            AuthorityStep::ClientRouteProbe {
                client_idx: rng.gen_range(clients.len()),
                start_node: rng.gen_range(n),
            }
        };

        trace.push(step.clone());

        match step {
            AuthorityStep::MoveFull {
                src,
                dst,
                crash_after_phase,
            } => {
                if !nodes[src].partitioned
                    && !nodes[dst].partitioned
                    && let Some(src_cur) = nodes[src].authority.clone()
                    && let Ok(frozen) = transition_move_prepare(&src_cur, &nodes[src].owner_id)
                {
                    nodes[src].authority = Some(frozen.clone());
                    if crash_after_phase == Some(1) {
                        // Crash before Phase 3 fence -> rollback is legal and restores Active.
                        let rolled = transition_move_rollback(&frozen, &nodes[src].owner_id)?;
                        nodes[src].authority = Some(rolled);
                    } else {
                        let new_epoch = frozen.epoch.saturating_add(1);
                        let dst_cur = nodes[dst].authority.clone();
                        match transition_move_stage(
                            dst_cur.as_ref(),
                            &project_id,
                            new_epoch,
                            &nodes[dst].owner_id,
                        ) {
                            Ok(staged) => {
                                nodes[dst].authority = Some(staged.clone());
                                if crash_after_phase == Some(2) {
                                    // Crash after Stage but before Phase 3 fence -> source may safely roll back.
                                    let rolled =
                                        transition_move_rollback(&frozen, &nodes[src].owner_id)?;
                                    nodes[src].authority = Some(rolled);
                                } else {
                                    // Phase 3: Permanent Source Fence (irreversible!).
                                    let moved_to = MovedTarget {
                                        owner_id: nodes[dst].owner_id.clone(),
                                        socket: nodes[dst].socket.clone(),
                                        epoch: new_epoch,
                                    };
                                    let fenced = transition_move_commit_fence(
                                        &frozen,
                                        &nodes[src].owner_id,
                                        moved_to,
                                    )?;
                                    nodes[src].authority = Some(fenced.clone());
                                    nodes[src].permanently_fenced_up_to =
                                        nodes[src].permanently_fenced_up_to.max(frozen.epoch);
                                    // Phase 3 committed Fenced -> ReleasedReceipt (`TransferActivateWire`) is now validly issued.
                                    issued_activate_receipts.insert((dst, new_epoch));

                                    // Verify rollback AFTER fence is strictly rejected by production code.
                                    if transition_move_rollback(&fenced, &nodes[src].owner_id)
                                        .is_ok()
                                    {
                                        return Err(format!(
                                            "seed {seed} step {step_idx}: invariant violated — rollback succeeded on Fenced record!"
                                        ));
                                    }

                                    if crash_after_phase != Some(3) {
                                        // Phase 4: Destination Activation.
                                        let now = clock.now_unix_ms();
                                        let mut activated = transition_move_activate(
                                            nodes[dst].authority.as_ref(),
                                            new_epoch,
                                            &nodes[dst].owner_id,
                                        )?;
                                        activated.updated_at_ms = now;
                                        nodes[dst].authority = Some(activated);
                                        let _ = nodes[dst]
                                            .profile
                                            .upsert_project(UpsertProjectInput {
                                                project_id: project_id.clone(),
                                                name: "Alpha".to_owned(),
                                                workspace_path: "/workspace/alpha".to_owned(),
                                                owner_id: nodes[dst].owner_id.clone(),
                                                owner_socket: nodes[dst].socket.clone(),
                                                epoch: new_epoch,
                                                created_at_ms: Some(now),
                                                updated_at_ms: Some(now),
                                            })
                                            .await?;
                                        moves_completed += 1;
                                    }
                                    // If crash_after_phase == Some(3), destination remains Staging until
                                    // RetryActivate (idempotent resend of ReleasedReceipt) activates it!
                                }
                            }
                            Err(_) => {
                                // Destination rejected stale stage; roll back pre-fence source cleanly.
                                let rolled =
                                    transition_move_rollback(&frozen, &nodes[src].owner_id)?;
                                nodes[src].authority = Some(rolled);
                            }
                        }
                    }
                }
            }
            AuthorityStep::RetryActivate {
                dst,
                expected_epoch,
            } => {
                // Only valid if Phase 3 actually issued a `ReleasedReceipt` (`MoveFenced`) for (dst, expected_epoch).
                if issued_activate_receipts.contains(&(dst, expected_epoch))
                    && let Some(ref auth) = nodes[dst].authority
                    && auth.state == AuthorityState::Staging
                    && let Ok(mut activated) = transition_move_activate(
                        Some(auth),
                        expected_epoch,
                        &nodes[dst].owner_id,
                    )
                {
                    let now = clock.now_unix_ms();
                    let ep = activated.epoch;
                    activated.updated_at_ms = now;
                    nodes[dst].authority = Some(activated);
                    let _ = nodes[dst]
                        .profile
                        .upsert_project(UpsertProjectInput {
                            project_id: project_id.clone(),
                            name: "Alpha".to_owned(),
                            workspace_path: "/workspace/alpha".to_owned(),
                            owner_id: nodes[dst].owner_id.clone(),
                            owner_socket: nodes[dst].socket.clone(),
                            epoch: ep,
                            created_at_ms: Some(now),
                            updated_at_ms: Some(now),
                        })
                        .await?;
                    moves_completed += 1;
                }
            }
            AuthorityStep::AttemptIllegalRollback { node } => {
                if let Some(ref auth) = nodes[node].authority
                    && auth.state == AuthorityState::Fenced
                    && transition_move_rollback(auth, &nodes[node].owner_id).is_ok()
                {
                    return Err(format!(
                        "seed {seed} step {step_idx}: Fenced node {} illegally rolled back",
                        nodes[node].owner_id
                    ));
                }
            }
            AuthorityStep::StandbySync { src, dst } => {
                if !nodes[src].partitioned
                    && !nodes[dst].partitioned
                    && let Some(ref src_auth) = nodes[src].authority
                    && src_auth.state == AuthorityState::Active
                    && let Ok(staged) = transition_standby_receive(
                        nodes[dst].authority.as_ref(),
                        &project_id,
                        src_auth.epoch,
                        &nodes[dst].owner_id,
                    )
                {
                    nodes[dst].authority = Some(staged);
                }
            }
            AuthorityStep::BreakGlassTakeover { node } => {
                if let Some(ref auth) = nodes[node].authority
                    && auth.state == AuthorityState::Staging
                    && let Ok(mut taken) = transition_takeover(Some(auth), &nodes[node].owner_id)
                {
                    let now = clock.now_unix_ms();
                    let ep = taken.epoch;
                    taken.updated_at_ms = now;
                    nodes[node].authority = Some(taken);
                    let _ = nodes[node]
                        .profile
                        .upsert_project(UpsertProjectInput {
                            project_id: project_id.clone(),
                            name: "Alpha".to_owned(),
                            workspace_path: "/workspace/alpha".to_owned(),
                            owner_id: nodes[node].owner_id.clone(),
                            owner_socket: nodes[node].socket.clone(),
                            epoch: ep,
                            created_at_ms: Some(now),
                            updated_at_ms: Some(now),
                        })
                        .await?;
                    had_unhealed_takeover = true;
                    takeovers_executed += 1;
                }
            }
            AuthorityStep::ProfileGossip { from, to } => {
                if !nodes[from].partitioned && !nodes[to].partitioned {
                    gossip_pair(&mut nodes, from, to).await?;
                    gossip_syncs += 1;
                }
            }
            AuthorityStep::UpdatePreference { node, key, value } => {
                let now = clock.now_unix_ms();
                nodes[node]
                    .profile
                    .upsert_preference(UpsertPreferenceInput {
                        key,
                        value_json: value,
                        writer_host_id: nodes[node].owner_id.clone(),
                        updated_at_ms: Some(now),
                        deleted: false,
                    })
                    .await?;
            }
            AuthorityStep::TogglePartition { node, partitioned } => {
                nodes[node].partitioned = partitioned;
            }
            AuthorityStep::ClientRouteProbe {
                client_idx,
                start_node,
            } => {
                let mut current_idx = start_node;
                let mut visited = BTreeSet::new();
                visited.insert(nodes[current_idx].socket.clone());
                for _hop in 0..=nodes.len() {
                    if nodes[current_idx].partitioned {
                        break;
                    }
                    let Some(ref auth) = nodes[current_idx].authority else {
                        break;
                    };
                    if let Some(ref moved_to) = auth.moved_to {
                        let reachable_map: BTreeMap<String, bool> = nodes
                            .iter()
                            .map(|n| (n.socket.clone(), !n.partitioned))
                            .collect();
                        let decision = clients[client_idx].decide_redirect(
                            &project_id,
                            &nodes[current_idx].socket,
                            moved_to,
                            &mut visited,
                            |sock| reachable_map.get(sock).copied().unwrap_or(false),
                        );
                        match decision {
                            RedirectDecision::Follow {
                                endpoint, epoch, ..
                            } => {
                                if epoch < client_max_epoch[client_idx] {
                                    return Err(format!(
                                        "seed {seed} step {step_idx}: ClientEndpointRouter regressed epoch {} -> {epoch}",
                                        client_max_epoch[client_idx]
                                    ));
                                }
                                client_max_epoch[client_idx] = epoch;
                                client_redirects_followed += 1;
                                if let Some(next_idx) =
                                    nodes.iter().position(|n| n.socket == endpoint)
                                {
                                    current_idx = next_idx;
                                    continue;
                                }
                                break;
                            }
                            RedirectDecision::ReadOnlyUnreachable { epoch, .. } => {
                                client_max_epoch[client_idx] =
                                    client_max_epoch[client_idx].max(epoch);
                                break;
                            }
                            RedirectDecision::Ignore { .. } => break,
                        }
                    } else if auth.state == AuthorityState::Active {
                        let summary = ProjectSummary {
                            project_id: project_id.clone(),
                            name: "Alpha".to_owned(),
                            workspace_path: "/workspace/alpha".to_owned(),
                            owner_id: nodes[current_idx].owner_id.clone(),
                            owner_socket: nodes[current_idx].socket.clone(),
                            epoch: auth.epoch,
                            created_at_ms: auth.updated_at_ms,
                            updated_at_ms: auth.updated_at_ms,
                        };
                        let _ = clients[client_idx].observe_summary(&summary);
                        if let Some(route) = clients[client_idx].route_for(&project_id) {
                            if route.epoch < client_max_epoch[client_idx] {
                                return Err(format!(
                                    "seed {seed} step {step_idx}: Client router regressed on summary"
                                ));
                            }
                            client_max_epoch[client_idx] = route.epoch;
                        }
                        break;
                    } else {
                        break;
                    }
                }
            }
        }

        // ── Continuous Invariant Checks (run after EVERY step) ──
        verify_step_invariants(seed, step_idx, &mut nodes, had_unhealed_takeover)?;
    }

    // ── Heal all partitions & replay any pending Phase-3 ReleasedReceipts (idempotent Phase-4 recovery) ──
    for node in &mut nodes {
        node.partitioned = false;
    }
    let pending_receipts: Vec<(usize, u64)> = issued_activate_receipts.iter().copied().collect();
    for (dst_idx, ep) in pending_receipts {
        if nodes[dst_idx]
            .authority
            .as_ref()
            .is_some_and(|a| a.state == AuthorityState::Staging && a.epoch == ep)
            && let Ok(mut activated) = transition_move_activate(
                nodes[dst_idx].authority.as_ref(),
                ep,
                &nodes[dst_idx].owner_id,
            )
        {
            clock.advance_ms(1);
            let now = clock.now_unix_ms();
            activated.updated_at_ms = now;
            nodes[dst_idx].authority = Some(activated);
            let _ = nodes[dst_idx]
                .profile
                .upsert_project(UpsertProjectInput {
                    project_id: project_id.clone(),
                    name: "Alpha".to_owned(),
                    workspace_path: "/workspace/alpha".to_owned(),
                    owner_id: nodes[dst_idx].owner_id.clone(),
                    owner_socket: nodes[dst_idx].socket.clone(),
                    epoch: ep,
                    created_at_ms: Some(now),
                    updated_at_ms: Some(now),
                })
                .await?;
            moves_completed += 1;
        }
    }

    for _round in 0..2 {
        for i in 0..nodes.len() {
            for j in 0..nodes.len() {
                if i != j {
                    gossip_pair(&mut nodes, i, j).await?;
                    gossip_syncs += 1;
                }
            }
        }
    }

    // After healing + gossip, there MUST be AT MOST ONE Active writer across the entire cluster
    // (and exactly one at the highest epoch!).
    let active_nodes: Vec<(String, u64)> = nodes
        .iter()
        .filter_map(|n| {
            n.authority
                .as_ref()
                .filter(|a| a.state == AuthorityState::Active)
                .map(|a| (n.owner_id.clone(), a.epoch))
        })
        .collect();
    if active_nodes.len() != 1 {
        let states: Vec<String> = nodes
            .iter()
            .map(|n| format!("{}={:?}", n.owner_id, n.authority))
            .collect();
        return Err(format!(
            "seed {seed}: post-heal split-brain or zero-active invariant violated: active_nodes={active_nodes:?}, states=[{}], trace={trace:?}",
            states.join(", ")
        ));
    }

    // All nodes' ProfileStores must have converged to identical project directory + LWW preferences!
    let baseline = nodes[0].profile.export_sync_snapshot().await?;
    for node in &nodes[1..] {
        let other = node.profile.export_sync_snapshot().await?;
        if other.projects != baseline.projects {
            return Err(format!(
                "seed {seed}: ProfileStore projects failed to converge: {:?} != {:?}",
                other.projects, baseline.projects
            ));
        }
        if other.preferences != baseline.preferences {
            return Err(format!(
                "seed {seed}: ProfileStore LWW preferences failed to converge: {:?} != {:?}",
                other.preferences, baseline.preferences
            ));
        }
    }

    let (final_active_owner, final_epoch) = active_nodes[0].clone();
    Ok(AuthoritySimReport {
        seed,
        steps_executed: trace.len(),
        moves_completed,
        takeovers_executed,
        gossip_syncs,
        client_redirects_followed,
        final_active_owner,
        final_epoch,
    })
}

async fn gossip_pair(nodes: &mut [SimCoreNode], from: usize, to: usize) -> Result<(), String> {
    let snap = nodes[from].profile.export_sync_snapshot().await?;
    let to_owner = nodes[to].owner_id.clone();
    let local_auth = nodes[to].authority.clone();
    let pending = nodes[to]
        .profile
        .import_sync_snapshot_for_reconcile(snap)
        .await?;
    let mut fenced_replacement: Option<AuthorityRecord> = None;
    let _merged = pending
        .reconcile_with(|projects| {
            let local_auth = local_auth.clone();
            let to_owner = to_owner.clone();
            let out = &mut fenced_replacement;
            async move {
                if let Some(ref cur) = local_auth {
                    for summary in &projects {
                        if let Some(fenced) = transition_profile_sync_fence(cur, &to_owner, summary)
                        {
                            *out = Some(fenced);
                        }
                    }
                }
            }
        })
        .await;
    if let Some(fenced) = fenced_replacement {
        nodes[to].permanently_fenced_up_to = nodes[to].permanently_fenced_up_to.max(fenced.epoch);
        nodes[to].authority = Some(fenced);
    }
    Ok(())
}

fn verify_step_invariants(
    seed: u64,
    step_idx: usize,
    nodes: &mut [SimCoreNode],
    had_unhealed_takeover: bool,
) -> Result<(), String> {
    let mut active_epochs: Vec<(String, u64)> = Vec::new();
    for node in nodes.iter_mut() {
        if let Some(ref auth) = node.authority {
            let seen = auth
                .moved_to
                .as_ref()
                .map_or(auth.epoch, |m| auth.epoch.max(m.epoch));
            if seen < node.highest_seen_epoch {
                return Err(format!(
                    "seed {seed} step {step_idx}: node {} epoch regressed {} -> {seen}",
                    node.owner_id, node.highest_seen_epoch
                ));
            }
            node.highest_seen_epoch = seen;

            if auth.state == AuthorityState::Active {
                if auth.epoch <= node.permanently_fenced_up_to {
                    return Err(format!(
                        "seed {seed} step {step_idx}: node {} became Active at epoch {} <= permanently fenced epoch {}",
                        node.owner_id, auth.epoch, node.permanently_fenced_up_to
                    ));
                }
                active_epochs.push((node.owner_id.clone(), auth.epoch));
            }
        }
    }

    // Without an explicit disaster-recovery break-glass takeover during partition, there can
    // NEVER be two Active writers simultaneously (and never duplicate active epochs).
    // If two partitioned standbys independently run break-glass takeover at the same epoch,
    // `profile.sync` reconciliation MUST deterministically auto-fence the loser upon heal
    // (enforced by the post-heal `active_nodes.len() == 1` assertion).
    if !had_unhealed_takeover && active_epochs.len() > 1 {
        return Err(format!(
            "seed {seed} step {step_idx}: planned-move split-brain! multiple Active Cores: {active_epochs:?}"
        ));
    }

    Ok(())
}
