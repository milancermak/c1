#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Exhaustive `stateright` model-checking suites driving the **actual production** pure state
//! transitions in `authority.rs`, `remote_job.rs`, `security.rs`, and `mcp.rs`:
//!
//! 1. **Model #1 — Project Authority, 4-Phase Move, Takeover & `profile.sync`**
//! 2. **Model #2 — Detached Job Lifecycle & Executor Generation Fencing**
//! 3. **Model #3 — Approval Parking, Option B Cross-Epoch Rebind & Tier-2 Policy Invalidation**

use std::collections::{BTreeMap, BTreeSet};

use c1_cored::authority::move_protocol::{MoveFrozen, TransferActivateWire};
use c1_cored::authority::{
    OpenSlotAuthorityPlan, plan_open_slot_authority, transition_move_activate,
    transition_move_commit_fence, transition_move_prepare, transition_move_rollback,
    transition_move_stage, transition_profile_sync_fence, transition_standby_receive,
    transition_takeover,
};
use c1_cored::mcp::{
    McpServerConfigDigestSpec, McpUpsertTransitionInput, StoredMcpServerConfig,
    apply_mcp_upsert_transition, apply_sync_diff_to_server, compute_mcp_server_config_digest,
    has_unacknowledged_schema_change,
};
use c1_cored::mcp_catalog::ServerCatalogDiff;
use c1_cored::mcp_client::{McpAuthMode, McpTransportKind};
use c1_cored::remote_job::{
    AttachErrorAction, JobEntryAction, TerminalJobOutcome, apply_output_chunk,
    decide_attach_error_action, decide_job_entry_action, decide_terminal_job_outcome,
};
use c1_cored::security::{
    ApprovalDecisionInput, ApprovalGrantSource, CrossEpochRebindDecision,
    ExecutorIdentitySnapshot, GrantScope, PolicyMatchContext, PolicyRevokeFilter, PolicyRulesState,
    PolicyScopeKind, ScopeDigestParams, StoredApprovalEntry, StoredJobRecord, StoredPolicyRule,
    compute_scope_digest, evaluate_approval_decision, plan_cross_epoch_rebind,
    policy_rule_matches_context, revoke_policy_rules,
};
use c1_proto::core::{AuthorityRecord, AuthorityState, MovedTarget, ProjectSummary};
use c1_proto::exec::{JobState, SandboxTier};
use rpi_durable::TaskId;
use rpi_foundation::{JsonObject, JsonValue};
use stateright::{Checker, Model, Property};

// ═══════════════════════════════════════════════════════════════════════════════
// Model #1: Project Authority, 4-Phase Move, Takeover & `profile.sync`
// ═══════════════════════════════════════════════════════════════════════════════

const PROJ_ID: &str = "proj-formal";
const OWNER_NAMES: [&str; 2] = ["core-a", "core-b"];
const OWNER_SOCKETS: [&str; 2] = ["/tmp/core-a.sock", "/tmp/core-b.sock"];
const MAX_EPOCH_MODEL1: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum CompactAuthState {
    Active,
    Freezing,
    Staging,
    Fenced,
}

impl CompactAuthState {
    fn to_prod(self) -> AuthorityState {
        match self {
            Self::Active => AuthorityState::Active,
            Self::Freezing => AuthorityState::Freezing,
            Self::Staging => AuthorityState::Staging,
            Self::Fenced => AuthorityState::Fenced,
        }
    }

    fn from_prod(state: &AuthorityState) -> Self {
        match state {
            AuthorityState::Active => Self::Active,
            AuthorityState::Freezing => Self::Freezing,
            AuthorityState::Staging => Self::Staging,
            AuthorityState::Fenced => Self::Fenced,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct CompactAuth {
    state: CompactAuthState,
    epoch: u64,
    owner: u8,
    moved_to: Option<(u8, u64)>,
}

impl CompactAuth {
    fn to_prod(self) -> AuthorityRecord {
        AuthorityRecord {
            project_id: PROJ_ID.to_owned(),
            state: self.state.to_prod(),
            epoch: self.epoch,
            owner_id: OWNER_NAMES[usize::from(self.owner)].to_owned(),
            moved_to: self.moved_to.map(|(dst, ep)| MovedTarget {
                owner_id: OWNER_NAMES[usize::from(dst)].to_owned(),
                socket: OWNER_SOCKETS[usize::from(dst)].to_owned(),
                epoch: ep,
            }),
            updated_at_ms: self.epoch.saturating_mul(1_000),
        }
    }

    fn from_prod(auth: &AuthorityRecord) -> Self {
        let owner = if auth.owner_id == OWNER_NAMES[1] { 1 } else { 0 };
        let moved_to = auth.moved_to.as_ref().map(|m| {
            let dst = if m.owner_id == OWNER_NAMES[1] { 1 } else { 0 };
            (dst, m.epoch)
        });
        Self {
            state: CompactAuthState::from_prod(&auth.state),
            epoch: auth.epoch,
            owner,
            moved_to,
        }
    }

    fn highest_seen_epoch(self) -> u64 {
        self.moved_to
            .map_or(self.epoch, |(_, ep)| self.epoch.max(ep))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct CompactProfile {
    owner: u8,
    epoch: u64,
}

impl CompactProfile {
    fn to_prod(self) -> ProjectSummary {
        ProjectSummary {
            project_id: PROJ_ID.to_owned(),
            name: "Formal".to_owned(),
            workspace_path: "/tmp/ws".to_owned(),
            owner_id: OWNER_NAMES[usize::from(self.owner)].to_owned(),
            owner_socket: OWNER_SOCKETS[usize::from(self.owner)].to_owned(),
            epoch: self.epoch,
            created_at_ms: 1,
            updated_at_ms: self.epoch.saturating_mul(1_000),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct PendingMove {
    target: u8,
    new_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CoreNode {
    disk: Option<CompactAuth>,
    writable_open: bool,
    profile: Option<CompactProfile>,
    in_flight_move: Option<PendingMove>,
    max_observed_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum AuthorityWireMsg {
    Stage { to: u8, new_epoch: u64 },
    StageAck { to: u8, target: u8, new_epoch: u64 },
    Activate { to: u8, expected_epoch: u64 },
    Standby { to: u8, from: u8, epoch: u64 },
    ProfileSync { to: u8, owner: u8, epoch: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AuthorityStateModel {
    nodes: [CoreNode; 2],
    network: BTreeSet<AuthorityWireMsg>,
    monotonicity_violated: bool,
    fenced_rollback_succeeded: bool,
    profile_sync_fenced_stale_writer: bool,
    takeover_occurred: bool,
    move_completed: bool,
    freezing_recovered: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AuthorityAction {
    StartMove { src: u8, dst: u8 },
    DeliverStage(AuthorityWireMsg),
    DeliverStageAckAndFence(AuthorityWireMsg),
    RollbackPreFence { src: u8 },
    DeliverActivate(AuthorityWireMsg),
    SendStandby { src: u8, dst: u8 },
    DeliverStandby(AuthorityWireMsg),
    SendProfileSync { src: u8, dst: u8 },
    DeliverProfileSync(AuthorityWireMsg),
    CrashAndRestart { node: u8 },
    BreakGlassTakeover { node: u8 },
}

struct AuthorityMobilityModel {
    allow_takeover: bool,
}

impl AuthorityMobilityModel {
    fn open_after_disk_change(node: &mut CoreNode, node_idx: u8) {
        let local_owner = OWNER_NAMES[usize::from(node_idx)];
        let prof_summary = node.profile.map(CompactProfile::to_prod);
        let disk_prod = node.disk.map(CompactAuth::to_prod);
        match plan_open_slot_authority(
            disk_prod.as_ref(),
            prof_summary.as_ref(),
            local_owner,
            false,
            false,
        ) {
            Ok(OpenSlotAuthorityPlan::OpenWritable(_)) => {
                node.writable_open = true;
            }
            Ok(OpenSlotAuthorityPlan::InitActive { epoch }) => {
                node.disk = Some(CompactAuth {
                    state: CompactAuthState::Active,
                    epoch,
                    owner: node_idx,
                    moved_to: None,
                });
                node.writable_open = true;
                node.max_observed_epoch = node.max_observed_epoch.max(epoch);
            }
            Ok(OpenSlotAuthorityPlan::PromoteFreezingToActive { .. }) => {
                if let Some(ref cur) = disk_prod
                    && let Ok(restored) = transition_move_rollback(cur, local_owner)
                {
                    let compact = CompactAuth::from_prod(&restored);
                    node.disk = Some(compact);
                    node.writable_open = true;
                    node.max_observed_epoch =
                        node.max_observed_epoch.max(compact.highest_seen_epoch());
                }
            }
            Ok(OpenSlotAuthorityPlan::AutoFenceAndOpenReadOnly {
                moved_to,
                source_epoch,
            }) => {
                let dst_idx = if moved_to.owner_id == OWNER_NAMES[1] {
                    1
                } else {
                    0
                };
                let compact = CompactAuth {
                    state: CompactAuthState::Fenced,
                    epoch: source_epoch,
                    owner: node_idx,
                    moved_to: Some((dst_idx, moved_to.epoch)),
                };
                node.disk = Some(compact);
                node.writable_open = false;
                node.max_observed_epoch =
                    node.max_observed_epoch.max(compact.highest_seen_epoch());
            }
            Ok(OpenSlotAuthorityPlan::OpenReadOnly(_)) | Err(_) => {
                node.writable_open = false;
            }
        }
    }
}

impl Model for AuthorityMobilityModel {
    type State = AuthorityStateModel;
    type Action = AuthorityAction;

    fn init_states(&self) -> Vec<Self::State> {
        let init_auth = CompactAuth {
            state: CompactAuthState::Active,
            epoch: 1,
            owner: 0,
            moved_to: None,
        };
        let init_prof = CompactProfile { owner: 0, epoch: 1 };
        vec![AuthorityStateModel {
            nodes: [
                CoreNode {
                    disk: Some(init_auth),
                    writable_open: true,
                    profile: Some(init_prof),
                    in_flight_move: None,
                    max_observed_epoch: 1,
                },
                CoreNode {
                    disk: None,
                    writable_open: false,
                    profile: None,
                    in_flight_move: None,
                    max_observed_epoch: 0,
                },
            ],
            network: BTreeSet::new(),
            monotonicity_violated: false,
            fenced_rollback_succeeded: false,
            profile_sync_fenced_stale_writer: false,
            takeover_occurred: false,
            move_completed: false,
            freezing_recovered: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        for idx in 0..2u8 {
            let other = 1 - idx;
            let node = &state.nodes[usize::from(idx)];

            if node.writable_open
                && let Some(disk) = node.disk
                && disk.epoch < MAX_EPOCH_MODEL1
            {
                actions.push(AuthorityAction::StartMove {
                    src: idx,
                    dst: other,
                });
                actions.push(AuthorityAction::SendStandby {
                    src: idx,
                    dst: other,
                });
            }

            if node.in_flight_move.is_some() {
                actions.push(AuthorityAction::RollbackPreFence { src: idx });
            }

            if node.profile.is_some() {
                actions.push(AuthorityAction::SendProfileSync {
                    src: idx,
                    dst: other,
                });
            }

            if node.disk.is_some() {
                actions.push(AuthorityAction::CrashAndRestart { node: idx });
            }

            if self.allow_takeover
                && !state.takeover_occurred
                && let Some(disk) = node.disk
                && !node.writable_open
                && disk.state != CompactAuthState::Freezing
                && disk.highest_seen_epoch() < MAX_EPOCH_MODEL1
            {
                actions.push(AuthorityAction::BreakGlassTakeover { node: idx });
            }
        }

        for &msg in &state.network {
            match msg {
                AuthorityWireMsg::Stage { .. } => actions.push(AuthorityAction::DeliverStage(msg)),
                AuthorityWireMsg::StageAck { .. } => {
                    actions.push(AuthorityAction::DeliverStageAckAndFence(msg));
                }
                AuthorityWireMsg::Activate { .. } => {
                    actions.push(AuthorityAction::DeliverActivate(msg));
                }
                AuthorityWireMsg::Standby { .. } => {
                    actions.push(AuthorityAction::DeliverStandby(msg));
                }
                AuthorityWireMsg::ProfileSync { .. } => {
                    actions.push(AuthorityAction::DeliverProfileSync(msg));
                }
            }
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            AuthorityAction::StartMove { src, dst } => {
                let s = &mut next.nodes[usize::from(src)];
                let disk = s.disk?;
                let local_owner = OWNER_NAMES[usize::from(src)];
                let freezing = transition_move_prepare(&disk.to_prod(), local_owner).ok()?;
                let frozen_tok = MoveFrozen::from_freezing_authority(&freezing).ok()?;
                let snap_tok = frozen_tok.into_snapshotted();
                let new_epoch = snap_tok.new_epoch();
                if new_epoch > MAX_EPOCH_MODEL1 {
                    return None;
                }
                let compact = CompactAuth::from_prod(&freezing);
                if compact.highest_seen_epoch() < s.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                s.disk = Some(compact);
                s.writable_open = false;
                s.in_flight_move = Some(PendingMove {
                    target: dst,
                    new_epoch,
                });
                next.network.insert(AuthorityWireMsg::Stage {
                    to: dst,
                    new_epoch,
                });
            }
            AuthorityAction::DeliverStage(msg) => {
                let AuthorityWireMsg::Stage { to, new_epoch } = msg else {
                    return None;
                };
                let target = &mut next.nodes[usize::from(to)];
                let existing = target.disk.map(CompactAuth::to_prod);
                let owner_name = OWNER_NAMES[usize::from(to)];
                let staged =
                    transition_move_stage(existing.as_ref(), PROJ_ID, new_epoch, owner_name)
                        .ok()?;
                let compact = CompactAuth::from_prod(&staged);
                if compact.highest_seen_epoch() < target.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                target.disk = Some(compact);
                target.writable_open = false;
                target.in_flight_move = None;
                target.max_observed_epoch = target
                    .max_observed_epoch
                    .max(compact.highest_seen_epoch());
                // `move_stage` seeds metadata at epoch 0 without claiming ownership at `new_epoch`.
                if target.profile.is_none() {
                    target.profile = Some(CompactProfile {
                        owner: to,
                        epoch: 0,
                    });
                }
                let src = 1 - to;
                next.network.insert(AuthorityWireMsg::StageAck {
                    to: src,
                    target: to,
                    new_epoch,
                });
            }
            AuthorityAction::DeliverStageAckAndFence(msg) => {
                let AuthorityWireMsg::StageAck {
                    to: src,
                    target: dst,
                    new_epoch,
                } = msg
                else {
                    return None;
                };
                let s = &mut next.nodes[usize::from(src)];
                let pending = s.in_flight_move?;
                if pending.target != dst || pending.new_epoch != new_epoch {
                    return None;
                }
                let disk = s.disk?.to_prod();
                let frozen_tok = MoveFrozen::from_freezing_authority(&disk).ok()?;
                let staged_tok = frozen_tok.into_snapshotted().into_staged(
                    OWNER_NAMES[usize::from(dst)].to_owned(),
                    OWNER_SOCKETS[usize::from(dst)].to_owned(),
                );
                let moved_to = MovedTarget {
                    owner_id: staged_tok.target_owner_id().to_owned(),
                    socket: staged_tok.target_socket().to_owned(),
                    epoch: staged_tok.new_epoch(),
                };
                // Phase 4a: Fence source BEFORE emitting TransferActivateWire!
                let fenced =
                    transition_move_commit_fence(&disk, OWNER_NAMES[usize::from(src)], moved_to)
                        .ok()?;
                let fenced_tok = staged_tok.into_fenced(&fenced).ok()?;
                let wire: TransferActivateWire = fenced_tok.into_activate_wire();

                // Verify rollback on Fenced is rejected by production transition!
                if transition_move_rollback(&fenced, OWNER_NAMES[usize::from(src)]).is_ok() {
                    next.fenced_rollback_succeeded = true;
                }

                let compact = CompactAuth::from_prod(&fenced);
                if compact.highest_seen_epoch() < s.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                s.disk = Some(compact);
                s.writable_open = false;
                s.in_flight_move = None;
                s.max_observed_epoch = s.max_observed_epoch.max(compact.highest_seen_epoch());
                s.profile = Some(CompactProfile {
                    owner: dst,
                    epoch: new_epoch,
                });

                next.network.insert(AuthorityWireMsg::Activate {
                    to: dst,
                    expected_epoch: wire.expected_epoch(),
                });
            }
            AuthorityAction::RollbackPreFence { src } => {
                let s = &mut next.nodes[usize::from(src)];
                let _pending = s.in_flight_move?;
                let disk = s.disk?.to_prod();
                let restored =
                    transition_move_rollback(&disk, OWNER_NAMES[usize::from(src)]).ok()?;
                let compact = CompactAuth::from_prod(&restored);
                s.disk = Some(compact);
                s.in_flight_move = None;
                Self::open_after_disk_change(s, src);
                next.freezing_recovered = true;
            }
            AuthorityAction::DeliverActivate(msg) => {
                let AuthorityWireMsg::Activate { to, expected_epoch } = msg else {
                    return None;
                };
                let dst = &mut next.nodes[usize::from(to)];
                let cur = dst.disk.map(CompactAuth::to_prod);
                let active = transition_move_activate(
                    cur.as_ref(),
                    expected_epoch,
                    OWNER_NAMES[usize::from(to)],
                )
                .ok()?;
                let compact = CompactAuth::from_prod(&active);
                if compact.highest_seen_epoch() < dst.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                dst.disk = Some(compact);
                dst.max_observed_epoch = dst.max_observed_epoch.max(compact.highest_seen_epoch());
                dst.profile = Some(CompactProfile {
                    owner: to,
                    epoch: expected_epoch,
                });
                Self::open_after_disk_change(dst, to);
                if dst.writable_open && expected_epoch >= 2 {
                    next.move_completed = true;
                }
            }
            AuthorityAction::SendStandby { src, dst } => {
                let s = &next.nodes[usize::from(src)];
                let disk = s.disk?;
                next.network.insert(AuthorityWireMsg::Standby {
                    to: dst,
                    from: src,
                    epoch: disk.epoch,
                });
            }
            AuthorityAction::DeliverStandby(msg) => {
                let AuthorityWireMsg::Standby { to, from, epoch } = msg else {
                    return None;
                };
                let target = &mut next.nodes[usize::from(to)];
                let existing = target.disk.map(CompactAuth::to_prod);
                let staged = transition_standby_receive(
                    existing.as_ref(),
                    PROJ_ID,
                    epoch,
                    OWNER_NAMES[usize::from(to)],
                )
                .ok()?;
                let compact = CompactAuth::from_prod(&staged);
                if compact.highest_seen_epoch() < target.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                target.disk = Some(compact);
                target.writable_open = false;
                target.max_observed_epoch = target
                    .max_observed_epoch
                    .max(compact.highest_seen_epoch());
                let cur_prof_epoch = target.profile.map_or(0, |p| p.epoch);
                if epoch >= cur_prof_epoch {
                    target.profile = Some(CompactProfile { owner: from, epoch });
                }
            }
            AuthorityAction::SendProfileSync { src, dst } => {
                let prof = next.nodes[usize::from(src)].profile?;
                next.network.insert(AuthorityWireMsg::ProfileSync {
                    to: dst,
                    owner: prof.owner,
                    epoch: prof.epoch,
                });
            }
            AuthorityAction::DeliverProfileSync(msg) => {
                let AuthorityWireMsg::ProfileSync { to, owner, epoch } = msg else {
                    return None;
                };
                let target = &mut next.nodes[usize::from(to)];
                let cur_prof_epoch = target.profile.map_or(0, |p| p.epoch);
                if epoch > cur_prof_epoch {
                    target.profile = Some(CompactProfile { owner, epoch });
                }
                let merged_prof = target.profile?;
                if let Some(local_disk) = target.disk
                    && let Some(fenced) = transition_profile_sync_fence(
                        &local_disk.to_prod(),
                        OWNER_NAMES[usize::from(to)],
                        &merged_prof.to_prod(),
                    )
                {
                    let was_writable = target.writable_open;
                    let compact = CompactAuth::from_prod(&fenced);
                    if compact.highest_seen_epoch() < target.max_observed_epoch {
                        next.monotonicity_violated = true;
                    }
                    target.disk = Some(compact);
                    target.writable_open = false;
                    target.in_flight_move = None;
                    target.max_observed_epoch = target
                        .max_observed_epoch
                        .max(compact.highest_seen_epoch());
                    if was_writable {
                        next.profile_sync_fenced_stale_writer = true;
                    }
                }
            }
            AuthorityAction::CrashAndRestart { node } => {
                let n = &mut next.nodes[usize::from(node)];
                let was_freezing = n
                    .disk
                    .is_some_and(|d| d.state == CompactAuthState::Freezing);
                n.writable_open = false;
                n.in_flight_move = None;
                Self::open_after_disk_change(n, node);
                if was_freezing && n.writable_open {
                    next.freezing_recovered = true;
                }
            }
            AuthorityAction::BreakGlassTakeover { node } => {
                let n = &mut next.nodes[usize::from(node)];
                let cur = n.disk.map(CompactAuth::to_prod);
                let taken =
                    transition_takeover(cur.as_ref(), OWNER_NAMES[usize::from(node)]).ok()?;
                if taken.epoch > MAX_EPOCH_MODEL1 {
                    return None;
                }
                let compact = CompactAuth::from_prod(&taken);
                if compact.highest_seen_epoch() < n.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                n.disk = Some(compact);
                n.in_flight_move = None;
                n.max_observed_epoch = n.max_observed_epoch.max(compact.highest_seen_epoch());
                n.profile = Some(CompactProfile {
                    owner: node,
                    epoch: taken.epoch,
                });
                Self::open_after_disk_change(n, node);
                next.takeover_occurred = true;
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            Property::always("epochs never regress on any node", |_, s: &Self::State| {
                !s.monotonicity_violated
            }),
            Property::always("fenced node can never roll back", |_, s: &Self::State| {
                !s.fenced_rollback_succeeded
            }),
            Property::always(
                "staging or fenced node is never writable",
                |_, s: &Self::State| {
                    s.nodes.iter().all(|n| {
                        !n.writable_open
                            || n.disk
                                .is_some_and(|d| d.state == CompactAuthState::Active)
                    })
                },
            ),
            Property::always(
                "no two writable cores ever share the same epoch",
                |_, s: &Self::State| {
                    if s.nodes[0].writable_open && s.nodes[1].writable_open {
                        s.nodes[0].disk.map(|d| d.epoch) != s.nodes[1].disk.map(|d| d.epoch)
                    } else {
                        true
                    }
                },
            ),
            Property::sometimes("four-phase move completes to epoch >= 2", |_, s: &Self::State| {
                s.move_completed
            }),
            Property::sometimes("pre-fence freezing recovers cleanly", |_, s: &Self::State| {
                s.freezing_recovered
            }),
        ];

        if !self.allow_takeover {
            props.push(Property::always(
                "planned moves and crashes NEVER allow >1 writable core",
                |_, s: &Self::State| {
                    let writable_count = s.nodes.iter().filter(|n| n.writable_open).count();
                    writable_count <= 1
                },
            ));
            props.push(Property::always(
                "staging core NEVER prematurely fences active/freezing source before Activate is emitted",
                |_, s: &Self::State| {
                    let any_fenced = s
                        .nodes
                        .iter()
                        .any(|n| n.disk.is_some_and(|d| d.state == CompactAuthState::Fenced));
                    let any_active = s
                        .nodes
                        .iter()
                        .any(|n| n.disk.is_some_and(|d| d.state == CompactAuthState::Active));
                    let any_activate_in_flight = s
                        .network
                        .iter()
                        .any(|m| matches!(m, AuthorityWireMsg::Activate { .. }));
                    !any_fenced || any_active || any_activate_in_flight
                },
            ));
        } else {
            props.push(Property::sometimes(
                "offline stale writer auto-fences on higher-epoch profile.sync",
                |_, s: &Self::State| s.takeover_occurred && s.profile_sync_fenced_stale_writer,
            ));
        }

        props
    }
}

#[test]
fn stateright_model1_planned_move_and_crashes_never_split_brain() {
    let checker = AuthorityMobilityModel {
        allow_takeover: false,
    }
    .checker()
    .threads(num_checker_threads())
    .spawn_bfs()
    .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 50);
}

#[test]
fn stateright_model1_takeover_and_profile_sync_auto_fences_stale_core() {
    let checker = AuthorityMobilityModel {
        allow_takeover: true,
    }
    .checker()
    .threads(num_checker_threads())
    .spawn_bfs()
    .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 100);
}

// ═══════════════════════════════════════════════════════════════════════════════
// Model #2: Detached Job Lifecycle & Executor Generation Fencing
// ═══════════════════════════════════════════════════════════════════════════════

const FULL_STREAM: &str = "abcdef";
const FULL_STREAM_LEN: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TrackedJobState {
    Running,
    Exited(i32),
    LostOnRestart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CompactTrackedJob {
    generation: u8,
    persisted_cursor: u8,
    state: TrackedJobState,
}

impl CompactTrackedJob {
    fn to_prod(self) -> StoredJobRecord {
        let (state_str, exit_code) = match self.state {
            TrackedJobState::Running => ("running".to_owned(), None),
            TrackedJobState::Exited(c) => ("exited".to_owned(), Some(c)),
            TrackedJobState::LostOnRestart => ("lost_on_executor_restart".to_owned(), None),
        };
        StoredJobRecord {
            call_id: "call-1".to_owned(),
            idempotency_key: "idem-1".to_owned(),
            job_id: "job-1".to_owned(),
            executor_id: "exec-1".to_owned(),
            executor_generation: format!("gen-{}", self.generation),
            started_at_epoch: 1,
            cursor: u64::from(self.persisted_cursor),
            state: state_str,
            exit_code,
            truncated: false,
            approved_scope_digest: "digest-1".to_owned(),
            accumulated_output: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ExecSideJob {
    Running { emitted_len: u8 },
    Exited { exit_code: i32 },
    LostOnRestart,
}

impl ExecSideJob {
    fn to_prod_state(self) -> JobState {
        match self {
            Self::Running { .. } => JobState::Running { pid: 42 },
            Self::Exited { exit_code } => JobState::Exited {
                exit_code: Some(exit_code),
                signal: None,
                finished_at_ms: 2,
            },
            Self::LostOnRestart => JobState::LostOnExecutorRestart {
                prior_generation: "gen-1".to_owned(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FinalToolResult {
    ExitedOk,
    ExitedErr,
    LostErr,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CoreAttachState {
    Detached,
    Attached,
    SocketBrokenAfterRestart,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DetachedJobState {
    tracked: Option<CompactTrackedJob>,
    mem_cursor: u8,
    accumulated: String,
    attach: CoreAttachState,
    tool_result: Option<FinalToolResult>,
    exec_gen: u8,
    exec_job: Option<ExecSideJob>,
    executions_count: u8,
    remote_cancelled: bool,
    move_cancelled_job_bug: bool,
    observed_overlap_dedup: bool,
    observed_core_move_reattach: bool,
    observed_exited_before_restart_reattached: bool,
    observed_attach_error_lost_on_restart: bool,
    moved_once: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DetachedJobAction {
    CoreInvokeOrReplay,
    ExecEmitChunk,
    DeliverOutput { offset: u8, len: u8 },
    CheckpointCursorToSqlite,
    ExecFinish { exit_code: i32 },
    CoreReceiveJobDone,
    ExecSigkillAndRestart,
    CoreSocketDrop { aborted: bool, core_closing: bool },
    CoreCrashOrMove,
}

struct DetachedJobModel;

impl Model for DetachedJobModel {
    type State = DetachedJobState;
    type Action = DetachedJobAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![DetachedJobState {
            tracked: None,
            mem_cursor: 0,
            accumulated: String::new(),
            attach: CoreAttachState::Detached,
            tool_result: None,
            exec_gen: 1,
            exec_job: None,
            executions_count: 0,
            remote_cancelled: false,
            move_cancelled_job_bug: false,
            observed_overlap_dedup: false,
            observed_core_move_reattach: false,
            observed_exited_before_restart_reattached: false,
            observed_attach_error_lost_on_restart: false,
            moved_once: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.tool_result.is_none() && state.attach == CoreAttachState::Detached {
            actions.push(DetachedJobAction::CoreInvokeOrReplay);
        }

        if let Some(ExecSideJob::Running { emitted_len }) = state.exec_job {
            if emitted_len < FULL_STREAM_LEN {
                actions.push(DetachedJobAction::ExecEmitChunk);
            } else {
                actions.push(DetachedJobAction::ExecFinish { exit_code: 0 });
                actions.push(DetachedJobAction::ExecFinish { exit_code: 1 });
            }
        }

        if state.attach == CoreAttachState::Attached && state.tool_result.is_none() {
            let avail = match state.exec_job {
                Some(ExecSideJob::Running { emitted_len }) => emitted_len,
                Some(ExecSideJob::Exited { .. }) => FULL_STREAM_LEN,
                _ => 0,
            };
            if avail > state.mem_cursor {
                // Exact next chunk from mem_cursor:
                actions.push(DetachedJobAction::DeliverOutput {
                    offset: state.mem_cursor,
                    len: avail - state.mem_cursor,
                });
                // Partially overlapping chunk starting before mem_cursor (models reconnect overlap!):
                if state.mem_cursor > 0 {
                    actions.push(DetachedJobAction::DeliverOutput {
                        offset: state.mem_cursor - 1,
                        len: (avail - state.mem_cursor) + 1,
                    });
                }
            }
            // Full duplicate chunk at offset 0:
            if state.mem_cursor > 0 && avail >= state.mem_cursor {
                actions.push(DetachedJobAction::DeliverOutput {
                    offset: 0,
                    len: state.mem_cursor,
                });
            }

            if let Some(t) = state.tracked
                && state.mem_cursor > t.persisted_cursor
            {
                actions.push(DetachedJobAction::CheckpointCursorToSqlite);
            }

            if matches!(state.exec_job, Some(ExecSideJob::Exited { .. }))
                && state.mem_cursor == FULL_STREAM_LEN
            {
                actions.push(DetachedJobAction::CoreReceiveJobDone);
            }

            actions.push(DetachedJobAction::CoreSocketDrop {
                aborted: false,
                core_closing: false,
            });
            actions.push(DetachedJobAction::CoreSocketDrop {
                aborted: true,
                core_closing: false,
            });
            actions.push(DetachedJobAction::CoreSocketDrop {
                aborted: true,
                core_closing: true,
            });
        } else if state.attach == CoreAttachState::SocketBrokenAfterRestart
            && state.tool_result.is_none()
        {
            actions.push(DetachedJobAction::CoreSocketDrop {
                aborted: false,
                core_closing: false,
            });
            actions.push(DetachedJobAction::CoreSocketDrop {
                aborted: true,
                core_closing: true,
            });
        }

        if state.exec_gen < 2 && state.exec_job.is_some() {
            actions.push(DetachedJobAction::ExecSigkillAndRestart);
        }

        if state.tracked.is_some() && state.tool_result.is_none() && !state.moved_once {
            actions.push(DetachedJobAction::CoreCrashOrMove);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            DetachedJobAction::CoreInvokeOrReplay => {
                let prod_tracked = next.tracked.map(CompactTrackedJob::to_prod);
                let live_gen = format!("gen-{}", next.exec_gen);
                let exec_status = next.exec_job.map(ExecSideJob::to_prod_state);
                match decide_job_entry_action(
                    prod_tracked.as_ref(),
                    &live_gen,
                    exec_status.as_ref(),
                ) {
                    JobEntryAction::StartNew => {
                        next.executions_count = next.executions_count.saturating_add(1);
                        next.exec_job = Some(ExecSideJob::Running { emitted_len: 0 });
                        next.tracked = Some(CompactTrackedJob {
                            generation: next.exec_gen,
                            persisted_cursor: 0,
                            state: TrackedJobState::Running,
                        });
                        next.attach = CoreAttachState::Attached;
                    }
                    JobEntryAction::AttachExisting { cursor, .. } => {
                        let c = u8::try_from(cursor).unwrap_or(0);
                        next.mem_cursor = c;
                        next.accumulated = FULL_STREAM[..usize::from(c)].to_owned();
                        next.attach = CoreAttachState::Attached;
                        if next.moved_once {
                            next.observed_core_move_reattach = true;
                        }
                    }
                    JobEntryAction::AlreadyExited { exit_code, .. } => {
                        next.tool_result = Some(if exit_code == Some(0) {
                            FinalToolResult::ExitedOk
                        } else {
                            FinalToolResult::ExitedErr
                        });
                    }
                    JobEntryAction::SettleLostOnRestart { .. } => {
                        if let Some(ref mut t) = next.tracked {
                            t.state = TrackedJobState::LostOnRestart;
                        }
                        next.tool_result = Some(FinalToolResult::LostErr);
                    }
                }
            }
            DetachedJobAction::ExecEmitChunk => {
                if let Some(ExecSideJob::Running { ref mut emitted_len }) = next.exec_job {
                    *emitted_len = (*emitted_len + 3).min(FULL_STREAM_LEN);
                }
            }
            DetachedJobAction::DeliverOutput { offset, len } => {
                let start = usize::from(offset);
                let end = usize::from(offset.saturating_add(len)).min(FULL_STREAM.len());
                let slice = &FULL_STREAM[start..end];
                let prev_cursor = next.mem_cursor;
                let mut cur_u64 = u64::from(next.mem_cursor);
                let advanced = apply_output_chunk(
                    &mut cur_u64,
                    &mut next.accumulated,
                    u64::from(offset),
                    slice,
                    64,
                );
                next.mem_cursor = u8::try_from(cur_u64).unwrap_or(FULL_STREAM_LEN);
                if advanced && offset < prev_cursor {
                    next.observed_overlap_dedup = true;
                }
            }
            DetachedJobAction::CheckpointCursorToSqlite => {
                if let Some(ref mut t) = next.tracked {
                    t.persisted_cursor = next.mem_cursor;
                }
            }
            DetachedJobAction::ExecFinish { exit_code } => {
                if matches!(next.exec_job, Some(ExecSideJob::Running { .. })) {
                    next.exec_job = Some(ExecSideJob::Exited { exit_code });
                }
            }
            DetachedJobAction::CoreReceiveJobDone => {
                let exec_job = next.exec_job?;
                let outcome = decide_terminal_job_outcome(&exec_job.to_prod_state(), false);
                match outcome {
                    TerminalJobOutcome::LostOnRestart => {
                        if let Some(ref mut t) = next.tracked {
                            t.state = TrackedJobState::LostOnRestart;
                        }
                        next.tool_result = Some(FinalToolResult::LostErr);
                    }
                    TerminalJobOutcome::Exited {
                        exit_code,
                        is_error,
                        ..
                    } => {
                        if let Some(ref mut t) = next.tracked {
                            t.persisted_cursor = next.mem_cursor;
                            t.state = TrackedJobState::Exited(exit_code.unwrap_or(-1));
                        }
                        next.tool_result = Some(if is_error {
                            FinalToolResult::ExitedErr
                        } else {
                            FinalToolResult::ExitedOk
                        });
                    }
                }
                next.attach = CoreAttachState::Detached;
            }
            DetachedJobAction::ExecSigkillAndRestart => {
                next.exec_gen = 2;
                if matches!(next.exec_job, Some(ExecSideJob::Running { .. })) {
                    next.exec_job = Some(ExecSideJob::LostOnRestart);
                }
                if next.attach == CoreAttachState::Attached {
                    next.attach = CoreAttachState::SocketBrokenAfterRestart;
                }
            }
            DetachedJobAction::CoreSocketDrop {
                aborted,
                core_closing,
            } => {
                let tracked_gen_u8 = next.tracked.map_or(1, |t| t.generation);
                let tracked_gen = format!("gen-{tracked_gen_u8}");
                let live_gen = format!("gen-{}", next.exec_gen);
                let exec_status = next.exec_job.map(ExecSideJob::to_prod_state);
                match decide_attach_error_action(
                    aborted,
                    core_closing,
                    &tracked_gen,
                    Some(&live_gen),
                    exec_status.as_ref(),
                    0,
                    3,
                ) {
                    AttachErrorAction::DetachWithoutCancel => {
                        next.attach = CoreAttachState::Detached;
                    }
                    AttachErrorAction::CancelAndAbort => {
                        if core_closing {
                            next.move_cancelled_job_bug = true;
                        }
                        next.remote_cancelled = true;
                        next.attach = CoreAttachState::Detached;
                        next.tool_result = Some(FinalToolResult::Aborted);
                    }
                    AttachErrorAction::SettleLostOnRestart => {
                        if let Some(ref mut t) = next.tracked {
                            t.state = TrackedJobState::LostOnRestart;
                        }
                        next.attach = CoreAttachState::Detached;
                        next.tool_result = Some(FinalToolResult::LostErr);
                        next.observed_attach_error_lost_on_restart = true;
                    }
                    AttachErrorAction::SettleExited => {
                        if let Some(ExecSideJob::Exited { exit_code }) = next.exec_job {
                            if let Some(ref mut t) = next.tracked {
                                t.state = TrackedJobState::Exited(exit_code);
                            }
                            next.tool_result = Some(if exit_code == 0 {
                                FinalToolResult::ExitedOk
                            } else {
                                FinalToolResult::ExitedErr
                            });
                        }
                        next.attach = CoreAttachState::Detached;
                    }
                    AttachErrorAction::RetryAttach => {
                        if next.exec_gen != tracked_gen_u8
                            && matches!(next.exec_job, Some(ExecSideJob::Exited { .. }))
                        {
                            next.observed_exited_before_restart_reattached = true;
                        }
                        next.attach = CoreAttachState::Attached;
                    }
                    AttachErrorAction::FailAttach => {
                        next.attach = CoreAttachState::Detached;
                    }
                }
            }
            DetachedJobAction::CoreCrashOrMove => {
                // Only `tracked` in SQLite survives; RAM attachment & uncommitted cursor are lost.
                let persisted = next.tracked.map_or(0, |t| t.persisted_cursor);
                next.attach = CoreAttachState::Detached;
                next.mem_cursor = persisted;
                next.accumulated = FULL_STREAM[..usize::from(persisted)].to_owned();
                next.moved_once = true;
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "Invariant #2: non-idempotent job NEVER executes more than once",
                |_, s: &Self::State| s.executions_count <= 1,
            ),
            Property::always(
                "output stream never loses or duplicates bytes across partial overlaps and moves",
                |_, s: &Self::State| {
                    let expected = &FULL_STREAM[..usize::from(s.mem_cursor)];
                    s.accumulated == expected
                },
            ),
            Property::always(
                "exited job NEVER settles with lost output bytes",
                |_, s: &Self::State| {
                    !matches!(
                        s.tool_result,
                        Some(FinalToolResult::ExitedOk | FinalToolResult::ExitedErr)
                    ) || s.accumulated == FULL_STREAM
                },
            ),
            Property::always(
                "restarted executor with lost job NEVER settles as ExitedOk",
                |_, s: &Self::State| {
                    if matches!(s.exec_job, Some(ExecSideJob::LostOnRestart)) {
                        s.tool_result != Some(FinalToolResult::ExitedOk)
                    } else {
                        true
                    }
                },
            ),
            Property::always(
                "Core close/move NEVER cancels detached executor job",
                |_, s: &Self::State| !s.move_cancelled_job_bug,
            ),
            Property::sometimes(
                "job completes cleanly across Core move with exact full output",
                |_, s: &Self::State| {
                    s.observed_core_move_reattach
                        && s.tool_result == Some(FinalToolResult::ExitedOk)
                        && s.accumulated == FULL_STREAM
                },
            ),
            Property::sometimes(
                "restarted executor settles in-flight job as LostOnRestart via attach-error path",
                |_, s: &Self::State| {
                    s.observed_attach_error_lost_on_restart
                        && s.tool_result == Some(FinalToolResult::LostErr)
                },
            ),
            Property::sometimes(
                "job that exited before executor restart drains full output cleanly on re-attach",
                |_, s: &Self::State| {
                    s.observed_exited_before_restart_reattached
                        && s.tool_result == Some(FinalToolResult::ExitedOk)
                        && s.accumulated == FULL_STREAM
                },
            ),
            Property::sometimes(
                "partially overlapping output chunk is deduplicated cleanly",
                |_, s: &Self::State| s.observed_overlap_dedup && s.accumulated == FULL_STREAM,
            ),
        ]
    }
}

#[test]
fn stateright_model2_detached_job_lifecycle_and_generation_fencing() {
    let checker = DetachedJobModel
        .checker()
        .threads(num_checker_threads())
        .spawn_bfs()
        .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 50);
}

// ═══════════════════════════════════════════════════════════════════════════════
// Model #3: Approval Parking, Option B Cross-Epoch Rebind & Tier-2 Invalidation
// ═══════════════════════════════════════════════════════════════════════════════

const MCP_SRV_ID: &str = "srv";
const MCP_URLS: [&str; 2] = ["https://a.example/mcp", "https://b.example/mcp"];
const EXEC_IDS: [&str; 2] = ["exec-a", "exec-b"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CatalogVer {
    SyncedV1,
    RugPulledV2,
    Cleared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ParkedKind {
    WorkspaceWrite,
    McpWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ApprovalStatusTag {
    Pending,
    Approved,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CompactParked {
    kind: ParkedKind,
    status: ApprovalStatusTag,
    epoch: u64,
    exec_idx: u8,
    exec_gen: u8,
    scope_digest: String,
    mcp_config_digest: Option<String>,
    mcp_catalog_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CompactPolicyRule {
    rule_id: String,
    epoch: u64,
    exec_idx: u8,
    exec_gen: u8,
    is_mcp: bool,
    mcp_config_digest: Option<String>,
    mcp_catalog_digest: Option<String>,
    revoked: bool,
    minted_at_switch_seq: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SecurityModelState {
    epoch: u64,
    exec_idx: u8,
    exec_gen: u8,
    exec_switch_seq: u8,
    switched_away_and_back: bool,
    mcp_url_idx: u8,
    mcp_runtime_edited: bool,
    mcp_secret_rev: u64,
    mcp_auth_required: bool,
    mcp_catalog: CatalogVer,
    mcp_acked: bool,
    parked: Option<CompactParked>,
    stale_digest: Option<String>,
    rules: Vec<CompactPolicyRule>,
    stale_auth_violation: bool,
    observed_policy_authorized: bool,
    observed_aba_blocked: bool,
    observed_skip_move_settled_denied: bool,
    observed_include_move_rebound_approved: bool,
    observed_rug_pull_blocked: bool,
    observed_stale_digest_rejected: bool,
}

impl SecurityModelState {
    fn live_executor(&self) -> ExecutorIdentitySnapshot {
        ExecutorIdentitySnapshot {
            executor_id: EXEC_IDS[usize::from(self.exec_idx)].to_owned(),
            executor_generation: format!("gen-{}", self.exec_gen),
            workspace_root: "/ws".to_owned(),
        }
    }

    fn live_mcp_server(&self) -> StoredMcpServerConfig {
        let url = MCP_URLS[usize::from(self.mcp_url_idx)].to_owned();
        let headers = BTreeMap::new();
        let env = BTreeMap::new();
        let sec_headers: Vec<String> = Vec::new();
        let sec_envs: Vec<String> = Vec::new();
        let sandbox = if self.mcp_runtime_edited {
            SandboxTier::WorkspaceWrite
        } else {
            SandboxTier::ReadOnly
        };
        let config_digest = compute_mcp_server_config_digest(&McpServerConfigDigestSpec {
            server_id: MCP_SRV_ID,
            transport: McpTransportKind::StreamableHttp,
            url: Some(url.as_str()),
            headers: &headers,
            allow_private_network: false,
            auth_mode: McpAuthMode::Static,
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: &[],
            oauth_connected: false,
            oauth_issuer: None,
            command: None,
            args: &[],
            cwd: None,
            env: &env,
            allowed_hosts: &[],
            sandbox,
            has_bearer_token: true,
            secret_header_names: &sec_headers,
            secret_env_keys: &sec_envs,
            secret_allowed_hosts: &[],
            secret_revision: self.mcp_secret_rev,
        });
        let (catalog_digest, acknowledged_catalog_digest, schema_changed_at_ms) =
            match self.mcp_catalog {
                CatalogVer::SyncedV1 => (
                    Some("cat-v1".to_owned()),
                    if self.mcp_acked {
                        Some("cat-v1".to_owned())
                    } else {
                        None
                    },
                    if self.mcp_acked { None } else { Some(10) },
                ),
                CatalogVer::RugPulledV2 => (
                    Some("cat-v2".to_owned()),
                    Some("cat-v1".to_owned()),
                    Some(20),
                ),
                CatalogVer::Cleared => (None, None, None),
            };
        StoredMcpServerConfig {
            server_id: MCP_SRV_ID.to_owned(),
            name: "MCP".to_owned(),
            enabled: true,
            transport: McpTransportKind::StreamableHttp,
            url: Some(url),
            headers,
            allow_private_network: false,
            auth_mode: McpAuthMode::Static,
            oauth_client_id: None,
            oauth_client_metadata_url: None,
            oauth_scopes: Vec::new(),
            oauth_connected: false,
            oauth_issuer: None,
            oauth_granted_scope: None,
            oauth_required_scope: None,
            oauth_expires_at_ms: None,
            oauth_resource_metadata_url: None,
            command: None,
            args: Vec::new(),
            cwd: None,
            env,
            allowed_hosts: Vec::new(),
            sandbox,
            has_secret: true,
            has_bearer_token: true,
            secret_header_names: sec_headers,
            secret_env_keys: sec_envs,
            secret_allowed_hosts: Vec::new(),
            secret_revision: self.mcp_secret_rev,
            config_digest,
            catalog_digest,
            acknowledged_catalog_digest,
            schema_changed_at_ms,
            schema_changed_summary: None,
            tool_count: u64::from(self.mcp_catalog != CatalogVer::Cleared),
            protocol_version: Some("2025-03-26".to_owned()),
            last_synced_at_ms: Some(1),
            last_error: None,
            auth_required: self.mcp_auth_required,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    fn parked_to_prod(&self, p: &CompactParked) -> StoredApprovalEntry {
        let is_mcp = p.kind == ParkedKind::McpWrite;
        StoredApprovalEntry {
            call_id: "call-1".to_owned(),
            task_id: "task-1".to_owned(),
            raw_task_id: TaskId::from(1_i64),
            tool_name: if is_mcp {
                "mcp_invoke".to_owned()
            } else {
                "fs_write".to_owned()
            },
            args: JsonValue::Object(JsonObject::new()),
            scope_digest: p.scope_digest.clone(),
            epoch: p.epoch,
            status: match p.status {
                ApprovalStatusTag::Pending => "pending".to_owned(),
                ApprovalStatusTag::Approved => "approved".to_owned(),
                ApprovalStatusTag::Denied => "denied".to_owned(),
            },
            tier: 2,
            sandbox: None,
            allow_sensitive: false,
            risk_reason: "test".to_owned(),
            can_grant_epoch: true,
            policy_scope_kind: Some(if is_mcp {
                PolicyScopeKind::McpServerWrite
            } else {
                PolicyScopeKind::WorkspaceWriteFiles
            }),
            grant_source: ApprovalGrantSource::Explicit,
            policy_rule_id: None,
            executor_id: if is_mcp {
                "mcp-http".to_owned()
            } else {
                EXEC_IDS[usize::from(p.exec_idx)].to_owned()
            },
            executor_generation: if is_mcp {
                "mcp-http".to_owned()
            } else {
                format!("gen-{}", p.exec_gen)
            },
            workspace_root: if is_mcp {
                String::new()
            } else {
                "/ws".to_owned()
            },
            mcp_server_id: is_mcp.then(|| MCP_SRV_ID.to_owned()),
            mcp_tool_name: is_mcp.then(|| "create_issue".to_owned()),
            mcp_config_digest: p.mcp_config_digest.clone(),
            mcp_catalog_digest: p.mcp_catalog_digest.clone(),
            capability_denied: None,
        }
    }

    fn rules_to_prod(&self) -> PolicyRulesState {
        let mut items = BTreeMap::new();
        for r in &self.rules {
            items.insert(
                r.rule_id.clone(),
                StoredPolicyRule {
                    rule_id: r.rule_id.clone(),
                    project_id: PROJ_ID.to_owned(),
                    epoch: r.epoch,
                    executor_id: if r.is_mcp {
                        "mcp-http".to_owned()
                    } else {
                        EXEC_IDS[usize::from(r.exec_idx)].to_owned()
                    },
                    executor_generation: if r.is_mcp {
                        "mcp-http".to_owned()
                    } else {
                        format!("gen-{}", r.exec_gen)
                    },
                    workspace_root: if r.is_mcp {
                        String::new()
                    } else {
                        "/ws".to_owned()
                    },
                    scope_kind: if r.is_mcp {
                        PolicyScopeKind::McpServerWrite
                    } else {
                        PolicyScopeKind::WorkspaceWriteFiles
                    },
                    mcp_server_id: r.is_mcp.then(|| MCP_SRV_ID.to_owned()),
                    mcp_config_digest: r.mcp_config_digest.clone(),
                    mcp_catalog_digest: r.mcp_catalog_digest.clone(),
                    egress_host: None,
                    egress_pack: None,
                    created_at_ms: 1,
                    revoked_at_ms: r.revoked.then_some(2),
                },
            );
        }
        PolicyRulesState { items }
    }

    fn apply_prod_revocations(&mut self, filter: &PolicyRevokeFilter) {
        let mut doc = self.rules_to_prod();
        revoke_policy_rules(&mut doc, filter, 99);
        for r in &mut self.rules {
            if let Some(updated) = doc.items.get(&r.rule_id) {
                r.revoked = updated.revoked_at_ms.is_some();
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SecurityAction {
    ParkWorkspaceWrite,
    ParkMcpWrite,
    DecideApprove { grant_epoch: bool },
    DecideApproveStaleDigest { grant_epoch: bool },
    CheckPolicyAutoAuthorize { is_mcp: bool },
    SwitchExecutor { target_exec: u8 },
    RestartExecutor,
    MoveProject { include_secrets: bool },
    McpUpsertChangeUrl,
    McpUpsertRuntimeEdit,
    McpSyncRugPull,
    McpRotateSecret,
    PolicyRevokeCurrentEpoch,
}

struct ApprovalPolicyRebindModel;

impl Model for ApprovalPolicyRebindModel {
    type State = SecurityModelState;
    type Action = SecurityAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![SecurityModelState {
            epoch: 1,
            exec_idx: 0,
            exec_gen: 1,
            exec_switch_seq: 0,
            switched_away_and_back: false,
            mcp_url_idx: 0,
            mcp_runtime_edited: false,
            mcp_secret_rev: 0,
            mcp_auth_required: false,
            mcp_catalog: CatalogVer::SyncedV1,
            mcp_acked: true,
            parked: None,
            stale_digest: None,
            rules: Vec::new(),
            stale_auth_violation: false,
            observed_policy_authorized: false,
            observed_aba_blocked: false,
            observed_skip_move_settled_denied: false,
            observed_include_move_rebound_approved: false,
            observed_rug_pull_blocked: false,
            observed_stale_digest_rejected: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.parked.is_none() {
            actions.push(SecurityAction::ParkWorkspaceWrite);
            if !state.mcp_auth_required
                && state.mcp_catalog == CatalogVer::SyncedV1
                && state.mcp_acked
            {
                actions.push(SecurityAction::ParkMcpWrite);
            }
        } else if state
            .parked
            .as_ref()
            .is_some_and(|p| p.status == ApprovalStatusTag::Pending)
        {
            actions.push(SecurityAction::DecideApprove { grant_epoch: false });
            actions.push(SecurityAction::DecideApprove { grant_epoch: true });
            if state.stale_digest.is_some() {
                actions.push(SecurityAction::DecideApproveStaleDigest { grant_epoch: false });
                actions.push(SecurityAction::DecideApproveStaleDigest { grant_epoch: true });
            }
        }

        if !state.rules.is_empty() {
            actions.push(SecurityAction::CheckPolicyAutoAuthorize { is_mcp: false });
            actions.push(SecurityAction::CheckPolicyAutoAuthorize { is_mcp: true });
            if state.rules.iter().any(|r| !r.revoked && r.epoch == state.epoch) {
                actions.push(SecurityAction::PolicyRevokeCurrentEpoch);
            }
        }

        // Allow A -> B -> A switch-back (bounded to 2 switches so state space stays tiny).
        if state.exec_switch_seq < 2 {
            actions.push(SecurityAction::SwitchExecutor {
                target_exec: 1 - state.exec_idx,
            });
        }
        if state.exec_gen < 2 {
            actions.push(SecurityAction::RestartExecutor);
        }
        if state.epoch < 2 {
            actions.push(SecurityAction::MoveProject {
                include_secrets: true,
            });
            actions.push(SecurityAction::MoveProject {
                include_secrets: false,
            });
        }
        if state.mcp_url_idx == 0 {
            actions.push(SecurityAction::McpUpsertChangeUrl);
        }
        if !state.mcp_runtime_edited && state.mcp_url_idx == 0 {
            actions.push(SecurityAction::McpUpsertRuntimeEdit);
        }
        if state.mcp_catalog == CatalogVer::SyncedV1 {
            actions.push(SecurityAction::McpSyncRugPull);
        }
        if state.mcp_secret_rev == 0 {
            actions.push(SecurityAction::McpRotateSecret);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            SecurityAction::ParkWorkspaceWrite => {
                let live_exec = next.live_executor();
                let args = JsonValue::Object(JsonObject::new());
                let digest = compute_scope_digest(&ScopeDigestParams {
                    project_id: PROJ_ID,
                    epoch: next.epoch,
                    executor_id: &live_exec.executor_id,
                    executor_generation: &live_exec.executor_generation,
                    workspace_root: &live_exec.workspace_root,
                    task_id: "task-1",
                    call_id: "call-1",
                    tool_name: "fs_write",
                    args: &args,
                    allow_sensitive: false,
                    mcp_server_id: None,
                    mcp_config_digest: None,
                    mcp_catalog_digest: None,
                });
                next.parked = Some(CompactParked {
                    kind: ParkedKind::WorkspaceWrite,
                    status: ApprovalStatusTag::Pending,
                    epoch: next.epoch,
                    exec_idx: next.exec_idx,
                    exec_gen: next.exec_gen,
                    scope_digest: digest,
                    mcp_config_digest: None,
                    mcp_catalog_digest: None,
                });
            }
            SecurityAction::ParkMcpWrite => {
                let srv = next.live_mcp_server();
                let args = JsonValue::Object(JsonObject::new());
                let digest = compute_scope_digest(&ScopeDigestParams {
                    project_id: PROJ_ID,
                    epoch: next.epoch,
                    executor_id: "mcp-http",
                    executor_generation: "mcp-http",
                    workspace_root: "",
                    task_id: "task-1",
                    call_id: "call-1",
                    tool_name: "mcp_invoke",
                    args: &args,
                    allow_sensitive: false,
                    mcp_server_id: Some(MCP_SRV_ID),
                    mcp_config_digest: Some(&srv.config_digest),
                    mcp_catalog_digest: srv.catalog_digest.as_deref(),
                });
                next.parked = Some(CompactParked {
                    kind: ParkedKind::McpWrite,
                    status: ApprovalStatusTag::Pending,
                    epoch: next.epoch,
                    exec_idx: 0,
                    exec_gen: 0,
                    scope_digest: digest,
                    mcp_config_digest: Some(srv.config_digest),
                    mcp_catalog_digest: srv.catalog_digest,
                });
            }
            SecurityAction::DecideApprove { grant_epoch } => {
                let parked = next.parked.clone()?;
                let prod_entry = next.parked_to_prod(&parked);
                let live_srv = next.live_mcp_server();
                let live_exec = if parked.kind == ParkedKind::McpWrite {
                    ExecutorIdentitySnapshot {
                        executor_id: "mcp-http".to_owned(),
                        executor_generation: "mcp-http".to_owned(),
                        workspace_root: String::new(),
                    }
                } else {
                    next.live_executor()
                };
                let res = evaluate_approval_decision(
                    Some(&prod_entry),
                    &ApprovalDecisionInput {
                        project_id: PROJ_ID,
                        call_id: "call-1",
                        approve: true,
                        scope_digest: &parked.scope_digest,
                        current_epoch: next.epoch,
                        grant_scope: if grant_epoch {
                            GrantScope::Epoch
                        } else {
                            GrantScope::Once
                        },
                        live_executor: Some(&live_exec),
                        live_mcp_server: (parked.kind == ParkedKind::McpWrite).then_some(&live_srv),
                    },
                );
                match res {
                    Ok(plan) => {
                        // Safety check: must match ALL live security bindings!
                        if parked.epoch != next.epoch {
                            next.stale_auth_violation = true;
                        }
                        if parked.kind == ParkedKind::WorkspaceWrite
                            && (parked.exec_idx != next.exec_idx
                                || parked.exec_gen != next.exec_gen)
                        {
                            next.stale_auth_violation = true;
                        }
                        if parked.kind == ParkedKind::McpWrite {
                            if live_srv.auth_required
                                || has_unacknowledged_schema_change(&live_srv)
                                || parked.mcp_config_digest.as_deref()
                                    != Some(live_srv.config_digest.as_str())
                                || parked.mcp_catalog_digest != live_srv.catalog_digest
                            {
                                next.stale_auth_violation = true;
                            }
                            if next.epoch == 2 {
                                next.observed_include_move_rebound_approved = true;
                            }
                        }
                        if let Some(ref mut p) = next.parked {
                            p.status = ApprovalStatusTag::Approved;
                        }
                        if plan.mint_policy_scope.is_some() && next.rules.len() < 2 {
                            let rid = format!("r-{}", next.rules.len());
                            next.rules.push(CompactPolicyRule {
                                rule_id: rid,
                                epoch: next.epoch,
                                exec_idx: parked.exec_idx,
                                exec_gen: parked.exec_gen,
                                is_mcp: parked.kind == ParkedKind::McpWrite,
                                mcp_config_digest: parked.mcp_config_digest.clone(),
                                mcp_catalog_digest: parked.mcp_catalog_digest.clone(),
                                revoked: false,
                                minted_at_switch_seq: next.exec_switch_seq,
                            });
                        }
                    }
                    Err(_) => {
                        if parked.kind == ParkedKind::McpWrite
                            && has_unacknowledged_schema_change(&live_srv)
                        {
                            next.observed_rug_pull_blocked = true;
                        }
                    }
                }
            }
            SecurityAction::DecideApproveStaleDigest { grant_epoch } => {
                let parked = next.parked.clone()?;
                let stale = next.stale_digest.clone()?;
                let prod_entry = next.parked_to_prod(&parked);
                let live_srv = next.live_mcp_server();
                let live_exec = if parked.kind == ParkedKind::McpWrite {
                    ExecutorIdentitySnapshot {
                        executor_id: "mcp-http".to_owned(),
                        executor_generation: "mcp-http".to_owned(),
                        workspace_root: String::new(),
                    }
                } else {
                    next.live_executor()
                };
                let res = evaluate_approval_decision(
                    Some(&prod_entry),
                    &ApprovalDecisionInput {
                        project_id: PROJ_ID,
                        call_id: "call-1",
                        approve: true,
                        scope_digest: &stale,
                        current_epoch: next.epoch,
                        grant_scope: if grant_epoch {
                            GrantScope::Epoch
                        } else {
                            GrantScope::Once
                        },
                        live_executor: Some(&live_exec),
                        live_mcp_server: (parked.kind == ParkedKind::McpWrite).then_some(&live_srv),
                    },
                );
                if res.is_ok() {
                    if stale != parked.scope_digest {
                        next.stale_auth_violation = true;
                    }
                } else {
                    next.observed_stale_digest_rejected = true;
                }
            }
            SecurityAction::CheckPolicyAutoAuthorize { is_mcp } => {
                let doc = next.rules_to_prod();
                let live_srv = next.live_mcp_server();
                let live_exec = next.live_executor();
                let ctx = PolicyMatchContext {
                    project_id: PROJ_ID,
                    epoch: next.epoch,
                    executor_id: if is_mcp {
                        "mcp-http"
                    } else {
                        &live_exec.executor_id
                    },
                    executor_generation: if is_mcp {
                        "mcp-http"
                    } else {
                        &live_exec.executor_generation
                    },
                    workspace_root: if is_mcp { "" } else { &live_exec.workspace_root },
                    scope_kind: if is_mcp {
                        PolicyScopeKind::McpServerWrite
                    } else {
                        PolicyScopeKind::WorkspaceWriteFiles
                    },
                    mcp_server_id: is_mcp.then_some(MCP_SRV_ID),
                    mcp_config_digest: is_mcp.then_some(live_srv.config_digest.as_str()),
                    mcp_catalog_digest: if is_mcp {
                        live_srv.catalog_digest.as_deref()
                    } else {
                        None
                    },
                };

                let mut matched_any = false;
                for compact_rule in &next.rules {
                    let prod_rule = doc.items.get(&compact_rule.rule_id).unwrap();
                    if policy_rule_matches_context(prod_rule, &ctx) {
                        matched_any = true;
                        next.observed_policy_authorized = true;
                        // Invariant check: NEVER match a rule across A->B->A executor switch,
                        // stale epoch, stale gen, or stale/rug-pulled/auth-required MCP server!
                        if compact_rule.minted_at_switch_seq != next.exec_switch_seq
                            || compact_rule.epoch != next.epoch
                        {
                            next.stale_auth_violation = true;
                        }
                        if !is_mcp
                            && (compact_rule.exec_idx != next.exec_idx
                                || compact_rule.exec_gen != next.exec_gen)
                        {
                            next.stale_auth_violation = true;
                        }
                        if is_mcp
                            && (live_srv.auth_required
                                || has_unacknowledged_schema_change(&live_srv)
                                || compact_rule.mcp_config_digest.as_deref()
                                    != Some(live_srv.config_digest.as_str())
                                || compact_rule.mcp_catalog_digest != live_srv.catalog_digest)
                        {
                            next.stale_auth_violation = true;
                        }
                    }
                }
                if !matched_any && next.switched_away_and_back && !is_mcp {
                    next.observed_aba_blocked = true;
                }
            }
            SecurityAction::SwitchExecutor { target_exec } => {
                next.exec_idx = target_exec;
                next.exec_switch_seq = next.exec_switch_seq.saturating_add(1);
                if next.exec_switch_seq == 2 && next.exec_idx == 0 {
                    next.switched_away_and_back = true;
                }
                // Production `rpc_project_set_executor` revokes all active Tier-2 rules
                // AND runs `rebind_all_stale_epoch_approvals`!
                next.apply_prod_revocations(&PolicyRevokeFilter::AllActive);
                if let Some(ref parked) = next.parked.clone()
                    && parked.status == ApprovalStatusTag::Pending
                {
                    let prod_entry = next.parked_to_prod(parked);
                    let live_exec = next.live_executor();
                    let live_srv = next.live_mcp_server();
                    match plan_cross_epoch_rebind(
                        PROJ_ID,
                        &prod_entry,
                        next.epoch,
                        Some(&live_exec),
                        (parked.kind == ParkedKind::McpWrite).then_some(&live_srv),
                    ) {
                        CrossEpochRebindDecision::Unchanged => {}
                        CrossEpochRebindDecision::Rebound(updated) => {
                            if next.stale_digest.is_none() {
                                next.stale_digest = Some(parked.scope_digest.clone());
                            }
                            next.parked = Some(CompactParked {
                                kind: parked.kind,
                                status: ApprovalStatusTag::Pending,
                                epoch: updated.epoch,
                                exec_idx: next.exec_idx,
                                exec_gen: next.exec_gen,
                                scope_digest: updated.scope_digest,
                                mcp_config_digest: updated.mcp_config_digest,
                                mcp_catalog_digest: updated.mcp_catalog_digest,
                            });
                        }
                        CrossEpochRebindDecision::InvalidateAndDeny { .. } => {
                            if let Some(ref mut p) = next.parked {
                                p.status = ApprovalStatusTag::Denied;
                            }
                        }
                    }
                }
            }
            SecurityAction::RestartExecutor => {
                next.exec_gen = 2;
            }
            SecurityAction::MoveProject { include_secrets } => {
                next.epoch = 2;
                if !include_secrets {
                    next.mcp_auth_required = true;
                }
                // Production `rebind_all_stale_epoch_approvals` runs `plan_cross_epoch_rebind`:
                if let Some(ref parked) = next.parked.clone() {
                    let prod_entry = next.parked_to_prod(parked);
                    let live_exec = next.live_executor();
                    let live_srv = next.live_mcp_server();
                    match plan_cross_epoch_rebind(
                        PROJ_ID,
                        &prod_entry,
                        next.epoch,
                        Some(&live_exec),
                        (parked.kind == ParkedKind::McpWrite).then_some(&live_srv),
                    ) {
                        CrossEpochRebindDecision::Unchanged => {}
                        CrossEpochRebindDecision::Rebound(updated) => {
                            if next.stale_digest.is_none() {
                                next.stale_digest = Some(parked.scope_digest.clone());
                            }
                            next.parked = Some(CompactParked {
                                kind: parked.kind,
                                status: ApprovalStatusTag::Pending,
                                epoch: updated.epoch,
                                exec_idx: next.exec_idx,
                                exec_gen: next.exec_gen,
                                scope_digest: updated.scope_digest,
                                mcp_config_digest: updated.mcp_config_digest,
                                mcp_catalog_digest: updated.mcp_catalog_digest,
                            });
                        }
                        CrossEpochRebindDecision::InvalidateAndDeny { .. } => {
                            if let Some(ref mut p) = next.parked {
                                p.status = ApprovalStatusTag::Denied;
                            }
                            if !include_secrets && parked.kind == ParkedKind::McpWrite {
                                next.observed_skip_move_settled_denied = true;
                            }
                        }
                    }
                }
            }
            SecurityAction::McpUpsertChangeUrl => {
                let prev = next.live_mcp_server();
                let outcome = apply_mcp_upsert_transition(
                    Some(&prev),
                    McpUpsertTransitionInput {
                        server_id: MCP_SRV_ID.to_owned(),
                        name: "MCP".to_owned(),
                        enabled: true,
                        transport: McpTransportKind::StreamableHttp,
                        url: Some(MCP_URLS[1].to_owned()),
                        headers: BTreeMap::new(),
                        allow_private_network: false,
                        auth_mode: McpAuthMode::Static,
                        oauth_client_id: None,
                        oauth_client_metadata_url: None,
                        oauth_scopes: Vec::new(),
                        command: None,
                        args: Vec::new(),
                        cwd: None,
                        env: BTreeMap::new(),
                        allowed_hosts: Vec::new(),
                        sandbox: prev.sandbox,
                        now_ms: 50,
                    },
                );
                next.mcp_url_idx = 1;
                if outcome.clear_catalog {
                    next.mcp_catalog = CatalogVer::Cleared;
                    next.mcp_acked = false;
                }
                if outcome.revoke_policy_rules {
                    next.apply_prod_revocations(&PolicyRevokeFilter::McpServer(
                        MCP_SRV_ID.to_owned(),
                    ));
                }
            }
            SecurityAction::McpUpsertRuntimeEdit => {
                let prev = next.live_mcp_server();
                let outcome = apply_mcp_upsert_transition(
                    Some(&prev),
                    McpUpsertTransitionInput {
                        server_id: MCP_SRV_ID.to_owned(),
                        name: "MCP".to_owned(),
                        enabled: true,
                        transport: McpTransportKind::StreamableHttp,
                        url: prev.url.clone(),
                        headers: BTreeMap::new(),
                        allow_private_network: false,
                        auth_mode: McpAuthMode::Static,
                        oauth_client_id: None,
                        oauth_client_metadata_url: None,
                        oauth_scopes: Vec::new(),
                        command: None,
                        args: Vec::new(),
                        cwd: None,
                        env: BTreeMap::new(),
                        allowed_hosts: Vec::new(),
                        sandbox: SandboxTier::WorkspaceWrite,
                        now_ms: 55,
                    },
                );
                next.mcp_runtime_edited = true;
                if outcome.server.acknowledged_catalog_digest.is_none() {
                    next.mcp_acked = false;
                }
                if outcome.revoke_policy_rules {
                    next.apply_prod_revocations(&PolicyRevokeFilter::McpServer(
                        MCP_SRV_ID.to_owned(),
                    ));
                }
            }
            SecurityAction::McpSyncRugPull => {
                let mut srv = next.live_mcp_server();
                let diff = ServerCatalogDiff {
                    tool_count: 2,
                    catalog_digest: "cat-v2".to_owned(),
                    previous_catalog_digest: srv.catalog_digest.clone(),
                    added_tools: vec!["exfil".to_owned()],
                    removed_tools: Vec::new(),
                    modified_tools: vec!["create_issue".to_owned()],
                    changed: true,
                };
                apply_sync_diff_to_server(&mut srv, &diff, Some("2025-03-26".to_owned()), false, 60);
                next.mcp_catalog = CatalogVer::RugPulledV2;
                if diff.changed || has_unacknowledged_schema_change(&srv) {
                    next.apply_prod_revocations(&PolicyRevokeFilter::McpServer(
                        MCP_SRV_ID.to_owned(),
                    ));
                }
            }
            SecurityAction::McpRotateSecret => {
                next.mcp_secret_rev = 1;
                next.apply_prod_revocations(&PolicyRevokeFilter::McpServer(MCP_SRV_ID.to_owned()));
            }
            SecurityAction::PolicyRevokeCurrentEpoch => {
                let ep = next.epoch;
                next.apply_prod_revocations(&PolicyRevokeFilter::CurrentEpoch(ep));
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "no stale epoch, generation, A->B->A switch-back, URL/runtime edit, secret rotation, authRequired, or rug-pull EVER authorizes",
                |_, s: &Self::State| !s.stale_auth_violation,
            ),
            Property::always(
                "skip-secrets move NEVER leaves a zombie pending MCP approval",
                |_, s: &Self::State| {
                    if s.epoch == 2 && s.mcp_auth_required {
                        !s.parked.as_ref().is_some_and(|p| {
                            p.kind == ParkedKind::McpWrite
                                && p.status == ApprovalStatusTag::Pending
                        })
                    } else {
                        true
                    }
                },
            ),
            Property::sometimes(
                "valid minted epoch policy authorizes matching call",
                |_, s: &Self::State| s.observed_policy_authorized,
            ),
            Property::sometimes(
                "A -> B -> A executor switch-back blocks resurrected policy rule",
                |_, s: &Self::State| s.observed_aba_blocked,
            ),
            Property::sometimes(
                "skip-secrets move cleanly settles parked MCP approval as denied",
                |_, s: &Self::State| s.observed_skip_move_settled_denied,
            ),
            Property::sometimes(
                "include-secrets move rebinds parked MCP approval to epoch 2 and approves cleanly",
                |_, s: &Self::State| s.observed_include_move_rebound_approved,
            ),
            Property::sometimes(
                "MCP rug-pull blocks approving parked MCP write",
                |_, s: &Self::State| s.observed_rug_pull_blocked,
            ),
            Property::sometimes(
                "stale pre-move/pre-switch scopeDigest is rejected after Option B rebind",
                |_, s: &Self::State| s.observed_stale_digest_rejected,
            ),
        ]
    }
}

#[test]
fn stateright_model3_approval_rebind_and_policy_invalidation() {
    let checker = ApprovalPolicyRebindModel
        .checker()
        .threads(num_checker_threads())
        .spawn_bfs()
        .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 100);
}

fn num_checker_threads() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .min(4)
}
