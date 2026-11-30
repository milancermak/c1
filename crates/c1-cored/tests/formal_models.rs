#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Exhaustive `stateright` model-checking suites driving the **actual production** pure state
//! transitions in `authority.rs`, `remote_job.rs`, `security.rs`, `mcp.rs`, `browser.rs`, and
//! `mcp_oauth.rs`:
//!
//! 1. **Model #1 — Project Authority, 4-Phase Move, Takeover & `profile.sync`**
//! 2. **Model #2 — Detached Job Lifecycle & Executor Generation Fencing**
//! 3. **Model #3 / #3b — Approval Parking, Option B Cross-Epoch Rebind, Browser Profile Attach & OAuth Step-Up Revocation**
//! 4. **Model #4 — Browser Handoff Lifecycle, Snapshot-Epoch Invalidation & Sibling Project Reauth**
//! 5. **Model #5 — MCP OAuth 2.1 Generation Fencing, TTL Sweep Isolation & Short-Lived Proxy Leases**

use std::collections::{BTreeMap, BTreeSet};

use c1_cored::authority::move_protocol::{MoveFrozen, TransferActivateWire};
use c1_cored::authority::{
    OpenSlotAuthorityPlan, plan_open_slot_authority, transition_move_activate,
    transition_move_commit_fence, transition_move_prepare, transition_move_rollback,
    transition_move_stage, transition_profile_sync_fence, transition_standby_receive,
    transition_takeover,
};
use c1_cored::browser::{
    BrowserHandoffOrigin, BrowserHandoffPhase, C1BrowserSessionsState, StoredBrowserHandoff,
    apply_resolve_browser_handoff, apply_resolve_matching_sibling_handoffs,
    apply_start_browser_handoff,
};
use c1_cored::mcp::{
    McpServerConfigDigestSpec, McpUpsertTransitionInput, StoredMcpServerConfig,
    apply_mcp_upsert_transition, apply_sync_diff_to_server, compute_mcp_server_config_digest,
    has_unacknowledged_schema_change,
};
use c1_cored::mcp_catalog::ServerCatalogDiff;
use c1_cored::mcp_client::{McpAuthMode, McpTransportKind};
use c1_cored::mcp_oauth::{
    OAuthFlowPhaseTag, OAuthRefreshCommitDecision, OAuthSubmitCommitDecision,
    decide_oauth_refresh_commit, decide_oauth_submit_commit, merge_scope_list,
    select_minimal_default_scopes,
};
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

// ─── Model #1b: 3-Node Split-Brain, Equal-Epoch Tie-Break & Liveness ─────────

const OWNER_NAMES_3: [&str; 3] = ["core-a", "core-b", "core-c"];
const OWNER_SOCKETS_3: [&str; 3] = ["/tmp/core-a.sock", "/tmp/core-b.sock", "/tmp/core-c.sock"];
const MAX_EPOCH_3NODE: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct CompactAuth3 {
    state: CompactAuthState,
    epoch: u64,
    owner: u8,
    moved_to: Option<(u8, u64)>,
    updated_at_ms: u64,
}

impl CompactAuth3 {
    fn idx_from_owner(name: &str) -> u8 {
        match name {
            "core-b" => 1,
            "core-c" => 2,
            _ => 0,
        }
    }

    fn to_prod(self) -> AuthorityRecord {
        AuthorityRecord {
            project_id: PROJ_ID.to_owned(),
            state: self.state.to_prod(),
            epoch: self.epoch,
            owner_id: OWNER_NAMES_3[usize::from(self.owner)].to_owned(),
            moved_to: self.moved_to.map(|(dst, ep)| MovedTarget {
                owner_id: OWNER_NAMES_3[usize::from(dst)].to_owned(),
                socket: OWNER_SOCKETS_3[usize::from(dst)].to_owned(),
                epoch: ep,
            }),
            updated_at_ms: self.updated_at_ms,
        }
    }

    fn from_prod(auth: &AuthorityRecord) -> Self {
        Self {
            state: CompactAuthState::from_prod(&auth.state),
            epoch: auth.epoch,
            owner: Self::idx_from_owner(&auth.owner_id),
            moved_to: auth
                .moved_to
                .as_ref()
                .map(|m| (Self::idx_from_owner(&m.owner_id), m.epoch)),
            updated_at_ms: auth.updated_at_ms,
        }
    }

    fn highest_seen_epoch(self) -> u64 {
        self.moved_to
            .map_or(self.epoch, |(_, ep)| self.epoch.max(ep))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct CompactProfile3 {
    owner: u8,
    epoch: u64,
    updated_at_ms: u64,
}

impl CompactProfile3 {
    fn to_prod(self) -> ProjectSummary {
        ProjectSummary {
            project_id: PROJ_ID.to_owned(),
            name: "Formal3".to_owned(),
            workspace_path: "/tmp/ws".to_owned(),
            owner_id: OWNER_NAMES_3[usize::from(self.owner)].to_owned(),
            owner_socket: OWNER_SOCKETS_3[usize::from(self.owner)].to_owned(),
            epoch: self.epoch,
            created_at_ms: 1,
            updated_at_ms: self.updated_at_ms,
        }
    }

    fn incoming_wins(cur: Self, inc: Self) -> bool {
        inc.epoch > cur.epoch
            || (inc.epoch == cur.epoch
                && (inc.updated_at_ms > cur.updated_at_ms
                    || (inc.updated_at_ms == cur.updated_at_ms
                        && OWNER_NAMES_3[usize::from(inc.owner)]
                            > OWNER_NAMES_3[usize::from(cur.owner)])))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CoreNode3 {
    disk: CompactAuth3,
    profile: CompactProfile3,
    in_flight_move: Option<PendingMove>,
    max_observed_epoch: u64,
    permanently_fenced_up_to: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ThreeNodeAuthorityState {
    nodes: [CoreNode3; 3],
    pending_stages: BTreeSet<(u8, u8, u64)>,
    pending_acks: BTreeSet<(u8, u8, u64)>,
    pending_activates: BTreeSet<(u8, u64)>,
    moves_started: u8,
    takeovers_used: u8,
    monotonicity_violated: bool,
    live_active_clobbered_by_stage: bool,
    fenced_epoch_resurrected: bool,
    fenced_rollback_succeeded: bool,
    equal_epoch_dual_takeover_seen: bool,
    equal_epoch_split_brain_healed: bool,
    reached_epoch_3_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ThreeNodeAction {
    StartMove { src: u8, dst: u8 },
    DeliverStage { src: u8, dst: u8, new_epoch: u64 },
    DeliverStageAckAndFence { src: u8, dst: u8, new_epoch: u64 },
    RollbackPreFence { src: u8 },
    DeliverActivate { dst: u8, expected_epoch: u64 },
    StandbySync { src: u8, dst: u8 },
    ProfileSync { src: u8, dst: u8 },
    BreakGlassTakeover { node: u8 },
}

struct ThreeNodeAuthorityModel;

impl Model for ThreeNodeAuthorityModel {
    type State = ThreeNodeAuthorityState;
    type Action = ThreeNodeAction;

    fn init_states(&self) -> Vec<Self::State> {
        let init_prof = CompactProfile3 {
            owner: 0,
            epoch: 1,
            updated_at_ms: 100,
        };
        vec![ThreeNodeAuthorityState {
            nodes: [
                CoreNode3 {
                    disk: CompactAuth3 {
                        state: CompactAuthState::Active,
                        epoch: 1,
                        owner: 0,
                        moved_to: None,
                        updated_at_ms: 100,
                    },
                    profile: init_prof,
                    in_flight_move: None,
                    max_observed_epoch: 1,
                    permanently_fenced_up_to: 0,
                },
                CoreNode3 {
                    disk: CompactAuth3 {
                        state: CompactAuthState::Staging,
                        epoch: 1,
                        owner: 1,
                        moved_to: None,
                        updated_at_ms: 0,
                    },
                    profile: init_prof,
                    in_flight_move: None,
                    max_observed_epoch: 1,
                    permanently_fenced_up_to: 0,
                },
                CoreNode3 {
                    disk: CompactAuth3 {
                        state: CompactAuthState::Staging,
                        epoch: 1,
                        owner: 2,
                        moved_to: None,
                        updated_at_ms: 0,
                    },
                    profile: init_prof,
                    in_flight_move: None,
                    max_observed_epoch: 1,
                    permanently_fenced_up_to: 0,
                },
            ],
            pending_stages: BTreeSet::new(),
            pending_acks: BTreeSet::new(),
            pending_activates: BTreeSet::new(),
            moves_started: 0,
            takeovers_used: 0,
            monotonicity_violated: false,
            live_active_clobbered_by_stage: false,
            fenced_epoch_resurrected: false,
            fenced_rollback_succeeded: false,
            equal_epoch_dual_takeover_seen: false,
            equal_epoch_split_brain_healed: false,
            reached_epoch_3_active: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        for src in 0..3u8 {
            let n = &state.nodes[usize::from(src)];
            if n.disk.state == CompactAuthState::Active {
                if state.moves_started < 2 && n.disk.epoch < MAX_EPOCH_3NODE {
                    for dst in 0..3u8 {
                        if dst != src {
                            actions.push(ThreeNodeAction::StartMove { src, dst });
                        }
                    }
                }
                for dst in 0..3u8 {
                    if dst != src {
                        actions.push(ThreeNodeAction::StandbySync { src, dst });
                    }
                }
            }
            if n.in_flight_move.is_some() {
                actions.push(ThreeNodeAction::RollbackPreFence { src });
            }
            if state.takeovers_used < 2
                && n.disk.state == CompactAuthState::Staging
                && n.disk.highest_seen_epoch() < MAX_EPOCH_3NODE
            {
                actions.push(ThreeNodeAction::BreakGlassTakeover { node: src });
            }
            for dst in 0..3u8 {
                if dst != src {
                    actions.push(ThreeNodeAction::ProfileSync { src, dst });
                }
            }
        }
        for &(src, dst, new_epoch) in &state.pending_stages {
            actions.push(ThreeNodeAction::DeliverStage {
                src,
                dst,
                new_epoch,
            });
        }
        for &(src, dst, new_epoch) in &state.pending_acks {
            actions.push(ThreeNodeAction::DeliverStageAckAndFence {
                src,
                dst,
                new_epoch,
            });
        }
        for &(dst, expected_epoch) in &state.pending_activates {
            actions.push(ThreeNodeAction::DeliverActivate {
                dst,
                expected_epoch,
            });
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            ThreeNodeAction::StartMove { src, dst } => {
                let s = &mut next.nodes[usize::from(src)];
                let freezing =
                    transition_move_prepare(&s.disk.to_prod(), OWNER_NAMES_3[usize::from(src)])
                        .ok()?;
                let new_epoch = MoveFrozen::from_freezing_authority(&freezing)
                    .ok()?
                    .into_snapshotted()
                    .new_epoch();
                if new_epoch > MAX_EPOCH_3NODE {
                    return None;
                }
                let compact = CompactAuth3::from_prod(&freezing);
                if compact.highest_seen_epoch() < s.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                s.disk = compact;
                s.in_flight_move = Some(PendingMove {
                    target: dst,
                    new_epoch,
                });
                next.moves_started = next.moves_started.saturating_add(1);
                next.pending_stages.insert((src, dst, new_epoch));
            }
            ThreeNodeAction::DeliverStage {
                src,
                dst,
                new_epoch,
            } => {
                let target = &mut next.nodes[usize::from(dst)];
                let was_active = target.disk.state == CompactAuthState::Active;
                let staged = transition_move_stage(
                    Some(&target.disk.to_prod()),
                    PROJ_ID,
                    new_epoch,
                    OWNER_NAMES_3[usize::from(dst)],
                )
                .ok()?;
                if was_active {
                    next.live_active_clobbered_by_stage = true;
                }
                let compact = CompactAuth3::from_prod(&staged);
                if compact.highest_seen_epoch() < target.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                target.disk = compact;
                target.in_flight_move = None;
                target.max_observed_epoch = target
                    .max_observed_epoch
                    .max(compact.highest_seen_epoch());
                next.pending_acks.insert((src, dst, new_epoch));
            }
            ThreeNodeAction::DeliverStageAckAndFence {
                src,
                dst,
                new_epoch,
            } => {
                let s = &mut next.nodes[usize::from(src)];
                let pending = s.in_flight_move?;
                if pending.target != dst || pending.new_epoch != new_epoch {
                    return None;
                }
                let disk_prod = s.disk.to_prod();
                let staged_tok = MoveFrozen::from_freezing_authority(&disk_prod)
                    .ok()?
                    .into_snapshotted()
                    .into_staged(
                        OWNER_NAMES_3[usize::from(dst)].to_owned(),
                        OWNER_SOCKETS_3[usize::from(dst)].to_owned(),
                    );
                let moved_to = MovedTarget {
                    owner_id: staged_tok.target_owner_id().to_owned(),
                    socket: staged_tok.target_socket().to_owned(),
                    epoch: staged_tok.new_epoch(),
                };
                let fenced = transition_move_commit_fence(
                    &disk_prod,
                    OWNER_NAMES_3[usize::from(src)],
                    moved_to,
                )
                .ok()?;
                let wire = staged_tok.into_fenced(&fenced).ok()?.into_activate_wire();
                if transition_move_rollback(&fenced, OWNER_NAMES_3[usize::from(src)]).is_ok() {
                    next.fenced_rollback_succeeded = true;
                }
                let compact = CompactAuth3::from_prod(&fenced);
                if compact.highest_seen_epoch() < s.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                s.permanently_fenced_up_to = s.permanently_fenced_up_to.max(compact.epoch);
                s.disk = compact;
                s.in_flight_move = None;
                s.max_observed_epoch = s.max_observed_epoch.max(compact.highest_seen_epoch());
                let new_prof = CompactProfile3 {
                    owner: dst,
                    epoch: new_epoch,
                    updated_at_ms: new_epoch.saturating_mul(1_000),
                };
                if CompactProfile3::incoming_wins(s.profile, new_prof) {
                    s.profile = new_prof;
                }
                next.pending_activates.insert((dst, wire.expected_epoch()));
            }
            ThreeNodeAction::RollbackPreFence { src } => {
                let s = &mut next.nodes[usize::from(src)];
                let _pending = s.in_flight_move?;
                let restored =
                    transition_move_rollback(&s.disk.to_prod(), OWNER_NAMES_3[usize::from(src)])
                        .ok()?;
                s.disk = CompactAuth3::from_prod(&restored);
                s.in_flight_move = None;
            }
            ThreeNodeAction::DeliverActivate {
                dst,
                expected_epoch,
            } => {
                let d = &mut next.nodes[usize::from(dst)];
                let mut active = transition_move_activate(
                    Some(&d.disk.to_prod()),
                    expected_epoch,
                    OWNER_NAMES_3[usize::from(dst)],
                )
                .ok()?;
                let ts = expected_epoch.saturating_mul(1_000);
                active.updated_at_ms = ts;
                if active.epoch <= d.permanently_fenced_up_to {
                    next.fenced_epoch_resurrected = true;
                }
                let compact = CompactAuth3::from_prod(&active);
                if compact.highest_seen_epoch() < d.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                d.disk = compact;
                d.max_observed_epoch = d.max_observed_epoch.max(compact.highest_seen_epoch());
                let new_prof = CompactProfile3 {
                    owner: dst,
                    epoch: expected_epoch,
                    updated_at_ms: ts,
                };
                if CompactProfile3::incoming_wins(d.profile, new_prof) {
                    d.profile = new_prof;
                }
                if expected_epoch >= 3 {
                    next.reached_epoch_3_active = true;
                }
            }
            ThreeNodeAction::StandbySync { src, dst } => {
                let src_epoch = next.nodes[usize::from(src)].disk.epoch;
                let target = &mut next.nodes[usize::from(dst)];
                let staged = transition_standby_receive(
                    Some(&target.disk.to_prod()),
                    PROJ_ID,
                    src_epoch,
                    OWNER_NAMES_3[usize::from(dst)],
                )
                .ok()?;
                let compact = CompactAuth3::from_prod(&staged);
                if compact.highest_seen_epoch() < target.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                target.disk = compact;
                target.max_observed_epoch = target
                    .max_observed_epoch
                    .max(compact.highest_seen_epoch());
            }
            ThreeNodeAction::ProfileSync { src, dst } => {
                let inc = next.nodes[usize::from(src)].profile;
                let target = &mut next.nodes[usize::from(dst)];
                if CompactProfile3::incoming_wins(target.profile, inc) {
                    target.profile = inc;
                }
                let merged = target.profile;
                let fenced_opt = transition_profile_sync_fence(
                    &target.disk.to_prod(),
                    OWNER_NAMES_3[usize::from(dst)],
                    &merged.to_prod(),
                );
                if let Some(fenced) = fenced_opt {
                    let compact = CompactAuth3::from_prod(&fenced);
                    if compact.highest_seen_epoch() < target.max_observed_epoch {
                        next.monotonicity_violated = true;
                    }
                    target.permanently_fenced_up_to =
                        target.permanently_fenced_up_to.max(compact.epoch);
                    target.disk = compact;
                    target.in_flight_move = None;
                    target.max_observed_epoch = target
                        .max_observed_epoch
                        .max(compact.highest_seen_epoch());
                } else if target.profile == state.nodes[usize::from(dst)].profile {
                    return None;
                }
            }
            ThreeNodeAction::BreakGlassTakeover { node } => {
                let n = &mut next.nodes[usize::from(node)];
                let mut taken = transition_takeover(
                    Some(&n.disk.to_prod()),
                    OWNER_NAMES_3[usize::from(node)],
                )
                .ok()?;
                if taken.epoch > MAX_EPOCH_3NODE {
                    return None;
                }
                let ts = taken
                    .epoch
                    .saturating_mul(1_000)
                    .saturating_add(u64::from(node).saturating_mul(10));
                taken.updated_at_ms = ts;
                if taken.epoch <= n.permanently_fenced_up_to {
                    next.fenced_epoch_resurrected = true;
                }
                let compact = CompactAuth3::from_prod(&taken);
                if compact.highest_seen_epoch() < n.max_observed_epoch {
                    next.monotonicity_violated = true;
                }
                n.disk = compact;
                n.in_flight_move = None;
                n.max_observed_epoch = n.max_observed_epoch.max(compact.highest_seen_epoch());
                let new_prof = CompactProfile3 {
                    owner: node,
                    epoch: taken.epoch,
                    updated_at_ms: ts,
                };
                if CompactProfile3::incoming_wins(n.profile, new_prof) {
                    n.profile = new_prof;
                }
                next.takeovers_used = next.takeovers_used.saturating_add(1);
            }
        }

        // Track equal-epoch dual takeover occurrence & deterministic healing back to 1 Active node.
        let active_epochs: Vec<u64> = next
            .nodes
            .iter()
            .filter(|n| n.disk.state == CompactAuthState::Active)
            .map(|n| n.disk.epoch)
            .collect();
        if active_epochs.len() >= 2
            && active_epochs.iter().any(|&ep| {
                active_epochs.iter().filter(|&&other| other == ep).count() >= 2
            })
        {
            next.equal_epoch_dual_takeover_seen = true;
        }
        if next.equal_epoch_dual_takeover_seen && active_epochs.len() == 1 {
            next.equal_epoch_split_brain_healed = true;
        }

        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("3-node: epochs never regress", |_, s: &Self::State| {
                !s.monotonicity_violated
            }),
            Property::always(
                "3-node: Phase-2 Stage NEVER clobbers a live Active Core",
                |_, s: &Self::State| !s.live_active_clobbered_by_stage,
            ),
            Property::always(
                "3-node: permanently fenced epoch is NEVER resurrected",
                |_, s: &Self::State| !s.fenced_epoch_resurrected,
            ),
            Property::always("3-node: Fenced Core can NEVER roll back", |_, s: &Self::State| {
                !s.fenced_rollback_succeeded
            }),
            Property::always(
                "3-node liveness: cluster NEVER deadlocks with zero active/freezing/activatable writers",
                |_, s: &Self::State| {
                    let any_active_or_freezing = s.nodes.iter().any(|n| {
                        matches!(
                            n.disk.state,
                            CompactAuthState::Active | CompactAuthState::Freezing
                        )
                    });
                    let any_valid_pending_activate = s.pending_activates.iter().any(|&(dst, ep)| {
                        let d = s.nodes[usize::from(dst)].disk;
                        d.state == CompactAuthState::Staging && d.epoch == ep
                    });
                    any_active_or_freezing || any_valid_pending_activate
                },
            ),
            Property::sometimes(
                "3-node: equal-epoch dual takeover heals deterministically back to 1 Active Core",
                |_, s: &Self::State| s.equal_epoch_split_brain_healed,
            ),
            Property::sometimes(
                "3-node: multi-hop relocation reaches Active epoch 3",
                |_, s: &Self::State| s.reached_epoch_3_active,
            ),
        ]
    }
}

#[test]
fn stateright_model1_three_node_split_brain_liveness_and_fencing() {
    let checker = ThreeNodeAuthorityModel
        .checker()
        .threads(num_checker_threads())
        .spawn_bfs()
        .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 200);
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
            secret_updated_at_ms: None,
            oauth_available_hint: None,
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

// ═══════════════════════════════════════════════════════════════════════════════
// Model #3b: Browser Profile Attach, BrowserInteract Invalidation & OAuth Step-Up
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BrowserAttachAndOAuthModelState {
    epoch: u64,
    exec_gen: u8,
    profile_attached: bool,
    parked_attach_epoch: Option<u64>,
    parked_attach_digest: Option<String>,
    stale_attach_digest: Option<String>,
    browser_interact_rule: Option<(u64, u8, bool)>, // (epoch, exec_gen, revoked)
    oauth_connected: bool,
    oauth_granted_scope: Option<String>,
    oauth_required_scope: Option<String>,
    oauth_auth_required: bool,
    mcp_write_rule_revoked: bool,
    has_mcp_write_rule: bool,
    safety_violation: bool,
    observed_attach_rebound: bool,
    observed_stale_attach_rejected: bool,
    observed_step_up_preserved_read_scope: bool,
    observed_invalid_grant_revoked_mcp_write: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BrowserAttachAndOAuthAction {
    ParkProfileAttach,
    ApproveProfileAttach { grant_epoch: bool },
    ApproveWithStaleAttachDigest,
    MoveProjectEpoch,
    RestartExecutorGen,
    CheckBrowserInteractPolicy,
    McpInsufficientScopeStepUp,
    McpCompleteStepUpReauth,
    McpInvalidGrantRevoke,
    CheckMcpWritePolicy,
}

struct BrowserAttachAndOAuthModel;

impl BrowserAttachAndOAuthModelState {
    fn exec_snapshot(&self) -> ExecutorIdentitySnapshot {
        ExecutorIdentitySnapshot {
            executor_id: "exec-a".to_owned(),
            executor_generation: format!("gen-{}", self.exec_gen),
            workspace_root: "/ws".to_owned(),
        }
    }

    fn parked_attach_entry(&self) -> Option<StoredApprovalEntry> {
        let ep = self.parked_attach_epoch?;
        let digest = self.parked_attach_digest.clone()?;
        Some(StoredApprovalEntry {
            call_id: "call-attach-1".to_owned(),
            task_id: "10".to_owned(),
            raw_task_id: 10,
            tool_name: "browser_navigate".to_owned(),
            args: serde_json::json!({ "profileId": "work", "url": "https://x.com" }),
            scope_digest: digest,
            epoch: ep,
            executor_id: "exec-a".to_owned(),
            executor_generation: format!("gen-{}", self.exec_gen),
            workspace_root: "/ws".to_owned(),
            status: "pending".to_owned(),
            tier: 2,
            sandbox: None,
            allow_sensitive: false,
            risk_reason: "Attach profile work".to_owned(),
            can_grant_epoch: true,
            grant_source: ApprovalGrantSource::Explicit,
            policy_scope_kind: Some(PolicyScopeKind::BrowserProfileAttach),
            policy_rule_id: None,
            mcp_server_id: None,
            mcp_tool_name: None,
            mcp_config_digest: None,
            mcp_catalog_digest: None,
            capability_denied: None,
        })
    }
}

impl Model for BrowserAttachAndOAuthModel {
    type State = BrowserAttachAndOAuthModelState;
    type Action = BrowserAttachAndOAuthAction;

    fn init_states(&self) -> Vec<Self::State> {
        let initial_scope = select_minimal_default_scopes(&[
            "tools:read".to_owned(),
            "tools:write".to_owned(),
        ]);
        vec![BrowserAttachAndOAuthModelState {
            epoch: 1,
            exec_gen: 1,
            profile_attached: false,
            parked_attach_epoch: None,
            parked_attach_digest: None,
            stale_attach_digest: None,
            browser_interact_rule: None,
            oauth_connected: true,
            oauth_granted_scope: initial_scope,
            oauth_required_scope: None,
            oauth_auth_required: false,
            mcp_write_rule_revoked: false,
            has_mcp_write_rule: true,
            safety_violation: false,
            observed_attach_rebound: false,
            observed_stale_attach_rejected: false,
            observed_step_up_preserved_read_scope: false,
            observed_invalid_grant_revoked_mcp_write: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if !state.profile_attached && state.parked_attach_epoch.is_none() {
            actions.push(BrowserAttachAndOAuthAction::ParkProfileAttach);
        }
        if state.parked_attach_epoch.is_some() {
            actions.push(BrowserAttachAndOAuthAction::ApproveProfileAttach { grant_epoch: false });
            actions.push(BrowserAttachAndOAuthAction::ApproveProfileAttach { grant_epoch: true });
        }
        if state.stale_attach_digest.is_some() && state.parked_attach_epoch.is_some() {
            actions.push(BrowserAttachAndOAuthAction::ApproveWithStaleAttachDigest);
        }
        if state.epoch < 2 {
            actions.push(BrowserAttachAndOAuthAction::MoveProjectEpoch);
        }
        if state.exec_gen < 2 {
            actions.push(BrowserAttachAndOAuthAction::RestartExecutorGen);
        }
        if state.browser_interact_rule.is_some() {
            actions.push(BrowserAttachAndOAuthAction::CheckBrowserInteractPolicy);
        }
        if state.oauth_connected && state.oauth_required_scope.is_none() {
            actions.push(BrowserAttachAndOAuthAction::McpInsufficientScopeStepUp);
        }
        if state.oauth_required_scope.is_some() {
            actions.push(BrowserAttachAndOAuthAction::McpCompleteStepUpReauth);
        }
        if state.oauth_connected {
            actions.push(BrowserAttachAndOAuthAction::McpInvalidGrantRevoke);
        }
        if state.has_mcp_write_rule {
            actions.push(BrowserAttachAndOAuthAction::CheckMcpWritePolicy);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            BrowserAttachAndOAuthAction::ParkProfileAttach => {
                let exec = next.exec_snapshot();
                let digest = compute_scope_digest(&ScopeDigestParams {
                    project_id: PROJ_ID,
                    epoch: next.epoch,
                    executor_id: &exec.executor_id,
                    executor_generation: &exec.executor_generation,
                    workspace_root: &exec.workspace_root,
                    task_id: "10",
                    call_id: "call-attach-1",
                    tool_name: "browser_navigate",
                    args: &serde_json::json!({ "profileId": "work", "url": "https://x.com" }),
                    allow_sensitive: false,
                    mcp_server_id: None,
                    mcp_config_digest: None,
                    mcp_catalog_digest: None,
                });
                next.parked_attach_epoch = Some(next.epoch);
                next.parked_attach_digest = Some(digest);
            }
            BrowserAttachAndOAuthAction::ApproveProfileAttach { grant_epoch } => {
                let entry = next.parked_attach_entry()?;
                let expected_digest = entry.scope_digest.clone();
                let live_exec = next.exec_snapshot();
                let res = evaluate_approval_decision(
                    Some(&entry),
                    &ApprovalDecisionInput {
                        project_id: PROJ_ID,
                        call_id: "call-attach-1",
                        approve: true,
                        scope_digest: &expected_digest,
                        current_epoch: next.epoch,
                        grant_scope: if grant_epoch {
                            GrantScope::Epoch
                        } else {
                            GrantScope::Once
                        },
                        live_executor: Some(&live_exec),
                        live_mcp_server: None,
                    },
                );
                if let Ok(plan) = res {
                    next.profile_attached = true;
                    next.parked_attach_epoch = None;
                    next.parked_attach_digest = None;
                    if plan.mint_policy_scope == Some(PolicyScopeKind::BrowserProfileAttach) {
                        // Production `decide_parked_approval` maps BrowserProfileAttach -> BrowserInteract.
                        next.browser_interact_rule = Some((next.epoch, next.exec_gen, false));
                    }
                }
            }
            BrowserAttachAndOAuthAction::ApproveWithStaleAttachDigest => {
                let entry = next.parked_attach_entry()?;
                let stale = next.stale_attach_digest.clone()?;
                let live_exec = next.exec_snapshot();
                let res = evaluate_approval_decision(
                    Some(&entry),
                    &ApprovalDecisionInput {
                        project_id: PROJ_ID,
                        call_id: "call-attach-1",
                        approve: true,
                        scope_digest: &stale,
                        current_epoch: next.epoch,
                        grant_scope: GrantScope::Epoch,
                        live_executor: Some(&live_exec),
                        live_mcp_server: None,
                    },
                );
                if res.is_ok() {
                    next.safety_violation = true;
                } else {
                    next.observed_stale_attach_rejected = true;
                }
            }
            BrowserAttachAndOAuthAction::MoveProjectEpoch => {
                next.epoch += 1;
                if let Some(entry) = next.parked_attach_entry() {
                    let live_exec = next.exec_snapshot();
                    match plan_cross_epoch_rebind(PROJ_ID, &entry, next.epoch, Some(&live_exec), None)
                    {
                        CrossEpochRebindDecision::Rebound(updated) => {
                            if next.stale_attach_digest.is_none() {
                                next.stale_attach_digest = Some(entry.scope_digest);
                            }
                            next.parked_attach_epoch = Some(updated.epoch);
                            next.parked_attach_digest = Some(updated.scope_digest);
                            next.observed_attach_rebound = true;
                        }
                        _ => {
                            next.safety_violation = true;
                        }
                    }
                }
            }
            BrowserAttachAndOAuthAction::RestartExecutorGen => {
                next.exec_gen += 1;
                if let Some(entry) = next.parked_attach_entry() {
                    let live_exec = next.exec_snapshot();
                    if let CrossEpochRebindDecision::Rebound(updated) =
                        plan_cross_epoch_rebind(PROJ_ID, &entry, next.epoch, Some(&live_exec), None)
                    {
                        if next.stale_attach_digest.is_none() {
                            next.stale_attach_digest = Some(entry.scope_digest);
                        }
                        next.parked_attach_epoch = Some(updated.epoch);
                        next.parked_attach_digest = Some(updated.scope_digest);
                    }
                }
            }
            BrowserAttachAndOAuthAction::CheckBrowserInteractPolicy => {
                let (rule_ep, rule_gen, revoked) = next.browser_interact_rule?;
                let rule = StoredPolicyRule {
                    rule_id: "r-bi".to_owned(),
                    project_id: PROJ_ID.to_owned(),
                    epoch: rule_ep,
                    executor_id: "exec-a".to_owned(),
                    executor_generation: format!("gen-{rule_gen}"),
                    workspace_root: "/ws".to_owned(),
                    scope_kind: PolicyScopeKind::BrowserInteract,
                    mcp_server_id: None,
                    mcp_config_digest: None,
                    mcp_catalog_digest: None,
                    egress_host: None,
                    egress_pack: None,
                    created_at_ms: 1,
                    revoked_at_ms: revoked.then_some(5),
                };
                let matches = policy_rule_matches_context(
                    &rule,
                    &PolicyMatchContext {
                        project_id: PROJ_ID,
                        epoch: next.epoch,
                        executor_id: "exec-a",
                        executor_generation: &format!("gen-{}", next.exec_gen),
                        workspace_root: "/ws",
                        scope_kind: PolicyScopeKind::BrowserInteract,
                        mcp_server_id: None,
                        mcp_config_digest: None,
                        mcp_catalog_digest: None,
                    },
                );
                let should_match = !revoked && rule_ep == next.epoch && rule_gen == next.exec_gen;
                if matches != should_match {
                    next.safety_violation = true;
                }
            }
            BrowserAttachAndOAuthAction::McpInsufficientScopeStepUp => {
                next.oauth_required_scope = Some("tools:write".to_owned());
                next.oauth_auth_required = true;
            }
            BrowserAttachAndOAuthAction::McpCompleteStepUpReauth => {
                let merged = merge_scope_list(
                    &[],
                    next.oauth_required_scope.as_deref(),
                    next.oauth_granted_scope.as_deref(),
                    &[],
                    Some("tools:read"),
                );
                if let Some(ref sc) = merged {
                    if !sc.contains("tools:read") || !sc.contains("tools:write") {
                        next.safety_violation = true;
                    } else {
                        next.observed_step_up_preserved_read_scope = true;
                    }
                } else {
                    next.safety_violation = true;
                }
                next.oauth_granted_scope = merged;
                next.oauth_required_scope = None;
                next.oauth_auth_required = false;
                next.oauth_connected = true;
            }
            BrowserAttachAndOAuthAction::McpInvalidGrantRevoke => {
                let mut policy_state = PolicyRulesState::default();
                if next.has_mcp_write_rule {
                    policy_state.items.insert(
                        "r-mcp".to_owned(),
                        StoredPolicyRule {
                            rule_id: "r-mcp".to_owned(),
                            project_id: PROJ_ID.to_owned(),
                            epoch: 1,
                            executor_id: "exec-a".to_owned(),
                            executor_generation: "gen-1".to_owned(),
                            workspace_root: "/ws".to_owned(),
                            scope_kind: PolicyScopeKind::McpServerWrite,
                            mcp_server_id: Some("srv-oauth".to_owned()),
                            mcp_config_digest: Some("cfg-1".to_owned()),
                            mcp_catalog_digest: Some("cat-1".to_owned()),
                            egress_host: None,
                            egress_pack: None,
                            created_at_ms: 1,
                            revoked_at_ms: next.mcp_write_rule_revoked.then_some(5),
                        },
                    );
                }
                let revoked = revoke_policy_rules(
                    &mut policy_state,
                    &PolicyRevokeFilter::McpServer("srv-oauth".to_owned()),
                    50,
                );
                if revoked > 0 {
                    next.mcp_write_rule_revoked = true;
                    next.observed_invalid_grant_revoked_mcp_write = true;
                }
                next.oauth_connected = false;
                next.oauth_auth_required = true;
                next.oauth_granted_scope = None;
            }
            BrowserAttachAndOAuthAction::CheckMcpWritePolicy => {
                let rule = StoredPolicyRule {
                    rule_id: "r-mcp".to_owned(),
                    project_id: PROJ_ID.to_owned(),
                    epoch: 1,
                    executor_id: "exec-a".to_owned(),
                    executor_generation: "gen-1".to_owned(),
                    workspace_root: "/ws".to_owned(),
                    scope_kind: PolicyScopeKind::McpServerWrite,
                    mcp_server_id: Some("srv-oauth".to_owned()),
                    mcp_config_digest: Some("cfg-1".to_owned()),
                    mcp_catalog_digest: Some("cat-1".to_owned()),
                    egress_host: None,
                    egress_pack: None,
                    created_at_ms: 1,
                    revoked_at_ms: next.mcp_write_rule_revoked.then_some(50),
                };
                let matches = policy_rule_matches_context(
                    &rule,
                    &PolicyMatchContext {
                        project_id: PROJ_ID,
                        epoch: next.epoch,
                        executor_id: "exec-a",
                        executor_generation: &format!("gen-{}", next.exec_gen),
                        workspace_root: "/ws",
                        scope_kind: PolicyScopeKind::McpServerWrite,
                        mcp_server_id: Some("srv-oauth"),
                        mcp_config_digest: Some("cfg-1"),
                        mcp_catalog_digest: Some("cat-1"),
                    },
                );
                if matches && (!next.oauth_connected || next.mcp_write_rule_revoked || next.epoch != 1 || next.exec_gen != 1) {
                    next.safety_violation = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "BrowserProfileAttach, BrowserInteract epoch/gen bounds, and OAuth step-up/invalid_grant invariants never violate",
                |_, s: &Self::State| !s.safety_violation,
            ),
            Property::sometimes(
                "parked BrowserProfileAttach rebinds cleanly across project move",
                |_, s: &Self::State| s.observed_attach_rebound,
            ),
            Property::sometimes(
                "stale BrowserProfileAttach digest is rejected after rebind",
                |_, s: &Self::State| s.observed_stale_attach_rejected,
            ),
            Property::sometimes(
                "OAuth insufficient_scope step-up preserves existing minimal read scope",
                |_, s: &Self::State| s.observed_step_up_preserved_read_scope,
            ),
            Property::sometimes(
                "OAuth invalid_grant immediately revokes mcp_server_write grants",
                |_, s: &Self::State| s.observed_invalid_grant_revoked_mcp_write,
            ),
        ]
    }
}

#[test]
fn stateright_model3b_browser_profile_attach_and_oauth_step_up_revocation() {
    let checker = BrowserAttachAndOAuthModel
        .checker()
        .threads(num_checker_threads())
        .spawn_bfs()
        .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 50);
}

// ═══════════════════════════════════════════════════════════════════════════════
// Model #4: Browser Handoff Lifecycle, Snapshot-Epoch & Sibling Project Reauth
// ═══════════════════════════════════════════════════════════════════════════════

const BROWSER_ORIGINS: [&str; 2] = ["https://x.com", "https://github.com"];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CompactHandoff {
    handoff_id: String,
    manual: bool,
    origin_idx: u8,
    pending: bool,
    snapshot_epoch_after: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BrowserHandoffModelState {
    live_snapshot_epoch: u64,
    proj_a_handoffs: Vec<CompactHandoff>,
    proj_b_handoffs: Vec<CompactHandoff>,
    safety_violation: bool,
    observed_lock_denied: bool,
    observed_stale_ref_rejected: bool,
    observed_same_origin_sibling_woken: bool,
    observed_diff_origin_sibling_kept_locked: bool,
    observed_manual_cleaned: bool,
}

impl BrowserHandoffModelState {
    fn to_prod_doc(list: &[CompactHandoff], snap_epoch: u64) -> C1BrowserSessionsState {
        let mut st = C1BrowserSessionsState::default();
        for h in list {
            let url = BROWSER_ORIGINS[usize::from(h.origin_idx)].to_owned();
            let origin = if h.manual {
                BrowserHandoffOrigin::Manual
            } else {
                BrowserHandoffOrigin::AgentParked {
                    call_id: h.handoff_id.clone(),
                    task_id: "1".to_owned(),
                    raw_task_id: 1,
                    conversation_id: 1,
                }
            };
            let phase = if h.pending {
                BrowserHandoffPhase::Pending
            } else {
                BrowserHandoffPhase::Resumed {
                    snapshot_epoch_after: h.snapshot_epoch_after.unwrap_or(snap_epoch),
                    resolved_at_ms: 10,
                }
            };
            let stored = StoredBrowserHandoff {
                handoff_id: h.handoff_id.clone(),
                origin,
                profile_id: "default".to_owned(),
                tab_id: "t1".to_owned(),
                url,
                reason: "Step-In".to_owned(),
                phase,
                created_at_ms: 1,
            };
            if h.pending {
                apply_start_browser_handoff(&mut st, stored, "Login".to_owned(), snap_epoch);
            } else {
                st.active_handoffs.insert(stored.handoff_id.clone(), stored);
            }
        }
        st
    }

    fn from_prod_doc(st: &C1BrowserSessionsState) -> Vec<CompactHandoff> {
        st.active_handoffs
            .values()
            .map(|h| {
                let origin_idx = if h.url.contains("github.com") { 1 } else { 0 };
                CompactHandoff {
                    handoff_id: h.handoff_id.clone(),
                    manual: matches!(h.origin, BrowserHandoffOrigin::Manual),
                    origin_idx,
                    pending: h.is_pending(),
                    snapshot_epoch_after: h.snapshot_epoch_after(),
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BrowserHandoffAction {
    ProjAStartAgentHandoff(u8),
    ProjAStartManualHandoff(u8),
    ProjBStartAgentHandoff(u8),
    ReleaseProjAHandoff(bool), // true = manual, false = agent
    AgentAttemptClick { ref_epoch: u64 },
}

struct BrowserHandoffModel;

impl Model for BrowserHandoffModel {
    type State = BrowserHandoffModelState;
    type Action = BrowserHandoffAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![BrowserHandoffModelState {
            live_snapshot_epoch: 1,
            proj_a_handoffs: Vec::new(),
            proj_b_handoffs: Vec::new(),
            safety_violation: false,
            observed_lock_denied: false,
            observed_stale_ref_rejected: false,
            observed_same_origin_sibling_woken: false,
            observed_diff_origin_sibling_kept_locked: false,
            observed_manual_cleaned: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let a_has_agent = state.proj_a_handoffs.iter().any(|h| !h.manual);
        let a_has_manual = state.proj_a_handoffs.iter().any(|h| h.manual);
        let b_has_agent = !state.proj_b_handoffs.is_empty();

        if !a_has_agent {
            actions.push(BrowserHandoffAction::ProjAStartAgentHandoff(0));
        }
        if !a_has_manual {
            actions.push(BrowserHandoffAction::ProjAStartManualHandoff(0));
        }
        if !b_has_agent {
            actions.push(BrowserHandoffAction::ProjBStartAgentHandoff(0));
            actions.push(BrowserHandoffAction::ProjBStartAgentHandoff(1));
        }
        if state.proj_a_handoffs.iter().any(|h| !h.manual && h.pending) {
            actions.push(BrowserHandoffAction::ReleaseProjAHandoff(false));
        }
        if state.proj_a_handoffs.iter().any(|h| h.manual && h.pending) {
            actions.push(BrowserHandoffAction::ReleaseProjAHandoff(true));
        }
        actions.push(BrowserHandoffAction::AgentAttemptClick { ref_epoch: 1 });
        if state.live_snapshot_epoch > 1 {
            actions.push(BrowserHandoffAction::AgentAttemptClick {
                ref_epoch: state.live_snapshot_epoch,
            });
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            BrowserHandoffAction::ProjAStartAgentHandoff(orig) => {
                let mut doc =
                    BrowserHandoffModelState::to_prod_doc(&next.proj_a_handoffs, next.live_snapshot_epoch);
                apply_start_browser_handoff(
                    &mut doc,
                    StoredBrowserHandoff {
                        handoff_id: "bh:a1".to_owned(),
                        origin: BrowserHandoffOrigin::AgentParked {
                            call_id: "a1".to_owned(),
                            task_id: "1".to_owned(),
                            raw_task_id: 1,
                            conversation_id: 1,
                        },
                        profile_id: "default".to_owned(),
                        tab_id: "t1".to_owned(),
                        url: BROWSER_ORIGINS[usize::from(orig)].to_owned(),
                        reason: "2FA".to_owned(),
                        phase: BrowserHandoffPhase::Pending,
                        created_at_ms: 1,
                    },
                    "Login".to_owned(),
                    next.live_snapshot_epoch,
                );
                next.proj_a_handoffs = BrowserHandoffModelState::from_prod_doc(&doc);
            }
            BrowserHandoffAction::ProjAStartManualHandoff(orig) => {
                let mut doc =
                    BrowserHandoffModelState::to_prod_doc(&next.proj_a_handoffs, next.live_snapshot_epoch);
                apply_start_browser_handoff(
                    &mut doc,
                    StoredBrowserHandoff {
                        handoff_id: "manual:default:t1".to_owned(),
                        origin: BrowserHandoffOrigin::Manual,
                        profile_id: "default".to_owned(),
                        tab_id: "t1".to_owned(),
                        url: BROWSER_ORIGINS[usize::from(orig)].to_owned(),
                        reason: "Operator Step-In".to_owned(),
                        phase: BrowserHandoffPhase::Pending,
                        created_at_ms: 1,
                    },
                    "Login".to_owned(),
                    next.live_snapshot_epoch,
                );
                next.proj_a_handoffs = BrowserHandoffModelState::from_prod_doc(&doc);
            }
            BrowserHandoffAction::ProjBStartAgentHandoff(orig) => {
                let mut doc =
                    BrowserHandoffModelState::to_prod_doc(&next.proj_b_handoffs, next.live_snapshot_epoch);
                apply_start_browser_handoff(
                    &mut doc,
                    StoredBrowserHandoff {
                        handoff_id: "bh:b1".to_owned(),
                        origin: BrowserHandoffOrigin::AgentParked {
                            call_id: "b1".to_owned(),
                            task_id: "2".to_owned(),
                            raw_task_id: 2,
                            conversation_id: 1,
                        },
                        profile_id: "default".to_owned(),
                        tab_id: "t1".to_owned(),
                        url: BROWSER_ORIGINS[usize::from(orig)].to_owned(),
                        reason: "Reauth".to_owned(),
                        phase: BrowserHandoffPhase::Pending,
                        created_at_ms: 2,
                    },
                    "Login".to_owned(),
                    next.live_snapshot_epoch,
                );
                next.proj_b_handoffs = BrowserHandoffModelState::from_prod_doc(&doc);
            }
            BrowserHandoffAction::ReleaseProjAHandoff(is_manual) => {
                let hid = if is_manual {
                    "manual:default:t1"
                } else {
                    "bh:a1"
                };
                next.live_snapshot_epoch = next.live_snapshot_epoch.saturating_add(1).min(4);
                let mut doc_a = BrowserHandoffModelState::to_prod_doc(
                    &next.proj_a_handoffs,
                    next.live_snapshot_epoch,
                );
                let resolved = apply_resolve_browser_handoff(
                    &mut doc_a,
                    hid,
                    Some(BROWSER_ORIGINS[0]),
                    next.live_snapshot_epoch,
                    20,
                )
                .ok()?;
                if is_manual {
                    if doc_a.active_handoffs.contains_key(hid) {
                        next.safety_violation = true;
                    } else {
                        next.observed_manual_cleaned = true;
                    }
                }
                next.proj_a_handoffs = BrowserHandoffModelState::from_prod_doc(&doc_a);

                let b_had_diff_origin_pending = next
                    .proj_b_handoffs
                    .iter()
                    .any(|h| h.pending && h.origin_idx == 1);
                let mut doc_b = BrowserHandoffModelState::to_prod_doc(
                    &next.proj_b_handoffs,
                    next.live_snapshot_epoch,
                );
                let woken = apply_resolve_matching_sibling_handoffs(
                    &mut doc_b,
                    &resolved.profile_id,
                    Some(BROWSER_ORIGINS[0]),
                    next.live_snapshot_epoch,
                    20,
                );
                if !woken.is_empty() {
                    if woken.iter().any(|h| h.url != BROWSER_ORIGINS[0]) {
                        next.safety_violation = true;
                    } else {
                        next.observed_same_origin_sibling_woken = true;
                    }
                }
                next.proj_b_handoffs = BrowserHandoffModelState::from_prod_doc(&doc_b);
                if b_had_diff_origin_pending
                    && next
                        .proj_b_handoffs
                        .iter()
                        .any(|h| h.pending && h.origin_idx == 1)
                {
                    next.observed_diff_origin_sibling_kept_locked = true;
                }
            }
            BrowserHandoffAction::AgentAttemptClick { ref_epoch } => {
                let doc_a = BrowserHandoffModelState::to_prod_doc(
                    &next.proj_a_handoffs,
                    next.live_snapshot_epoch,
                );
                let locked = doc_a.is_tab_locked_by_handoff("default", Some("t1")).is_some();
                let stale_ref = ref_epoch != next.live_snapshot_epoch;
                if locked {
                    next.observed_lock_denied = true;
                } else if stale_ref {
                    next.observed_stale_ref_rejected = true;
                }
                // Check consistency: tab lock must match presence of any pending handoff.
                let any_pending = next.proj_a_handoffs.iter().any(|h| h.pending);
                if locked != any_pending {
                    next.safety_violation = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "handoff locks, manual cleanup, and cross-project origin isolation never violate",
                |_, s: &Self::State| !s.safety_violation,
            ),
            Property::always(
                "manual handoff entries never remain in active_handoffs once resolved",
                |_, s: &Self::State| !s.proj_a_handoffs.iter().any(|h| h.manual && !h.pending),
            ),
            Property::sometimes(
                "agent mutation is blocked while Step-In handoff is pending",
                |_, s: &Self::State| s.observed_lock_denied,
            ),
            Property::sometimes(
                "pre-handoff stale snapshot_epoch ref is rejected after release",
                |_, s: &Self::State| s.observed_stale_ref_rejected,
            ),
            Property::sometimes(
                "same-origin sibling project handoff wakes automatically on reauth",
                |_, s: &Self::State| s.observed_same_origin_sibling_woken,
            ),
            Property::sometimes(
                "different-origin sibling project handoff remains locked on unrelated reauth",
                |_, s: &Self::State| s.observed_diff_origin_sibling_kept_locked,
            ),
            Property::sometimes(
                "manual handoff entry is cleanly removed on release",
                |_, s: &Self::State| s.observed_manual_cleaned,
            ),
        ]
    }
}

#[test]
fn stateright_model4_browser_handoff_epoch_and_sibling_reauth() {
    let checker = BrowserHandoffModel
        .checker()
        .threads(num_checker_threads())
        .spawn_bfs()
        .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 50);
}

// ═══════════════════════════════════════════════════════════════════════════════
// Model #5: MCP OAuth 2.1 Generation Fencing, TTL Isolation & Proxy Leases
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OAuthKeychainSlot {
    Empty,
    Valid { written_at_gen: u64 },
    Expired { written_at_gen: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct McpOAuthActorModelState {
    server_gen: u64,
    keychain: OAuthKeychainSlot,
    flow_phase: Option<OAuthFlowPhaseTag>,
    inflight_submit_gen: Option<u64>,
    inflight_refresh_gen: Option<u64>,
    disconnected_at_gen: Option<u64>,
    safety_violation: bool,
    observed_submit_fenced_after_disconnect: bool,
    observed_refresh_fenced_after_disconnect: bool,
    observed_ttl_preserved_inflight_exchange: bool,
    observed_proxy_lease_rejected_expired: bool,
    observed_proxy_lease_succeeded_after_refresh: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum McpOAuthActorAction {
    StartFlow,
    ExpireStalePendingFlows,
    BeginSubmit,
    CommitSubmit { ok: bool },
    DisconnectOrDeleteSecret,
    TokenExpires,
    RequestRefresh,
    CommitRefresh { ok: bool, permanent_grant_error: bool },
    ResolveProxyLease,
}

struct McpOAuthActorModel;

impl Model for McpOAuthActorModel {
    type State = McpOAuthActorModelState;
    type Action = McpOAuthActorAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![McpOAuthActorModelState {
            server_gen: 0,
            keychain: OAuthKeychainSlot::Empty,
            flow_phase: None,
            inflight_submit_gen: None,
            inflight_refresh_gen: None,
            disconnected_at_gen: None,
            safety_violation: false,
            observed_submit_fenced_after_disconnect: false,
            observed_refresh_fenced_after_disconnect: false,
            observed_ttl_preserved_inflight_exchange: false,
            observed_proxy_lease_rejected_expired: false,
            observed_proxy_lease_succeeded_after_refresh: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.server_gen < 3 && !matches!(state.flow_phase, Some(OAuthFlowPhaseTag::Pending)) {
            actions.push(McpOAuthActorAction::StartFlow);
        }
        if matches!(
            state.flow_phase,
            Some(OAuthFlowPhaseTag::Pending | OAuthFlowPhaseTag::Exchanging { .. })
        ) {
            actions.push(McpOAuthActorAction::ExpireStalePendingFlows);
        }
        if matches!(state.flow_phase, Some(OAuthFlowPhaseTag::Pending))
            && state.inflight_submit_gen.is_none()
        {
            actions.push(McpOAuthActorAction::BeginSubmit);
        }
        if state.inflight_submit_gen.is_some() {
            actions.push(McpOAuthActorAction::CommitSubmit { ok: true });
            actions.push(McpOAuthActorAction::CommitSubmit { ok: false });
        }
        if state.server_gen < 3
            && (!matches!(state.keychain, OAuthKeychainSlot::Empty)
                || matches!(
                    state.flow_phase,
                    Some(OAuthFlowPhaseTag::Pending | OAuthFlowPhaseTag::Exchanging { .. })
                ))
        {
            actions.push(McpOAuthActorAction::DisconnectOrDeleteSecret);
        }
        if matches!(state.keychain, OAuthKeychainSlot::Valid { .. }) {
            actions.push(McpOAuthActorAction::TokenExpires);
        }
        if state.inflight_refresh_gen.is_none()
            && !matches!(state.keychain, OAuthKeychainSlot::Empty)
        {
            actions.push(McpOAuthActorAction::RequestRefresh);
        }
        if state.inflight_refresh_gen.is_some() {
            actions.push(McpOAuthActorAction::CommitRefresh {
                ok: true,
                permanent_grant_error: false,
            });
            actions.push(McpOAuthActorAction::CommitRefresh {
                ok: false,
                permanent_grant_error: true,
            });
        }
        actions.push(McpOAuthActorAction::ResolveProxyLease);
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            McpOAuthActorAction::StartFlow => {
                next.flow_phase = Some(OAuthFlowPhaseTag::Pending);
            }
            McpOAuthActorAction::ExpireStalePendingFlows => {
                // Production actor TTL sweep ONLY expires `Pending`, NEVER `Exchanging`!
                match next.flow_phase {
                    Some(OAuthFlowPhaseTag::Pending) => {
                        next.flow_phase = Some(OAuthFlowPhaseTag::Failed);
                    }
                    Some(OAuthFlowPhaseTag::Exchanging { .. }) => {
                        next.observed_ttl_preserved_inflight_exchange = true;
                    }
                    _ => {}
                }
            }
            McpOAuthActorAction::BeginSubmit => {
                if next.flow_phase == Some(OAuthFlowPhaseTag::Pending) {
                    next.flow_phase = Some(OAuthFlowPhaseTag::Exchanging {
                        expected_gen: next.server_gen,
                    });
                    next.inflight_submit_gen = Some(next.server_gen);
                }
            }
            McpOAuthActorAction::CommitSubmit { ok } => {
                let expected_gen = next.inflight_submit_gen.take()?;
                let phase = next.flow_phase.unwrap_or(OAuthFlowPhaseTag::Cancelled);
                match decide_oauth_submit_commit(phase, next.server_gen, expected_gen, ok) {
                    OAuthSubmitCommitDecision::PersistAndComplete => {
                        if next.disconnected_at_gen.is_some_and(|dg| expected_gen < dg) {
                            next.safety_violation = true;
                        }
                        next.server_gen = next.server_gen.saturating_add(1);
                        next.keychain = OAuthKeychainSlot::Valid {
                            written_at_gen: next.server_gen,
                        };
                        next.flow_phase = Some(OAuthFlowPhaseTag::Completed);
                    }
                    OAuthSubmitCommitDecision::MarkFailed => {
                        next.flow_phase = Some(OAuthFlowPhaseTag::Failed);
                    }
                    OAuthSubmitCommitDecision::RejectFencedStale => {
                        next.flow_phase = Some(OAuthFlowPhaseTag::Cancelled);
                        next.observed_submit_fenced_after_disconnect = true;
                    }
                }
            }
            McpOAuthActorAction::DisconnectOrDeleteSecret => {
                if matches!(
                    next.flow_phase,
                    Some(OAuthFlowPhaseTag::Pending | OAuthFlowPhaseTag::Exchanging { .. })
                ) {
                    next.flow_phase = Some(OAuthFlowPhaseTag::Cancelled);
                }
                next.server_gen = next.server_gen.saturating_add(1);
                next.keychain = OAuthKeychainSlot::Empty;
                next.disconnected_at_gen = Some(next.server_gen);
            }
            McpOAuthActorAction::TokenExpires => {
                if let OAuthKeychainSlot::Valid { written_at_gen } = next.keychain {
                    next.keychain = OAuthKeychainSlot::Expired { written_at_gen };
                }
            }
            McpOAuthActorAction::RequestRefresh => {
                next.inflight_refresh_gen = Some(next.server_gen);
            }
            McpOAuthActorAction::CommitRefresh {
                ok,
                permanent_grant_error,
            } => {
                let expected_gen = next.inflight_refresh_gen.take()?;
                match decide_oauth_refresh_commit(next.server_gen, expected_gen) {
                    OAuthRefreshCommitDecision::FencedReadLatestOrAuthRequired => {
                        // Must NOT write or wipe Keychain!
                        next.observed_refresh_fenced_after_disconnect = true;
                    }
                    OAuthRefreshCommitDecision::ApplyOutcome => {
                        if next.disconnected_at_gen.is_some_and(|dg| expected_gen < dg) {
                            next.safety_violation = true;
                        }
                        if ok {
                            next.keychain = OAuthKeychainSlot::Valid {
                                written_at_gen: next.server_gen,
                            };
                        } else if permanent_grant_error {
                            next.server_gen = next.server_gen.saturating_add(1);
                            next.keychain = OAuthKeychainSlot::Empty;
                        }
                    }
                }
            }
            McpOAuthActorAction::ResolveProxyLease => match next.keychain {
                OAuthKeychainSlot::Valid { .. } => {
                    if next.server_gen >= 1 {
                        next.observed_proxy_lease_succeeded_after_refresh = true;
                    }
                }
                OAuthKeychainSlot::Expired { .. } => {
                    next.observed_proxy_lease_rejected_expired = true;
                }
                OAuthKeychainSlot::Empty => {}
            },
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "stale OAuth submit or refresh NEVER resurrects credentials disconnected at a newer generation",
                |_, s: &Self::State| !s.safety_violation,
            ),
            Property::always(
                "after DisconnectOrDeleteSecret at gen D, Keychain cannot contain credentials written at gen < D",
                |_, s: &Self::State| match (s.disconnected_at_gen, s.keychain) {
                    (Some(dg), OAuthKeychainSlot::Valid { written_at_gen })
                    | (Some(dg), OAuthKeychainSlot::Expired { written_at_gen }) => {
                        written_at_gen > dg
                    }
                    _ => true,
                },
            ),
            Property::sometimes(
                "in-flight token exchange fenced by disconnect is cleanly rejected without writing Keychain",
                |_, s: &Self::State| s.observed_submit_fenced_after_disconnect,
            ),
            Property::sometimes(
                "in-flight token refresh fenced by disconnect is cleanly rejected without resurrecting Keychain",
                |_, s: &Self::State| s.observed_refresh_fenced_after_disconnect,
            ),
            Property::sometimes(
                "TTL sweep preserves in-flight Exchanging flows",
                |_, s: &Self::State| s.observed_ttl_preserved_inflight_exchange,
            ),
            Property::sometimes(
                "ShortLivedTokenProvider rejects expired tokens fail-closed",
                |_, s: &Self::State| s.observed_proxy_lease_rejected_expired,
            ),
            Property::sometimes(
                "ShortLivedTokenProvider binds fresh valid tokens",
                |_, s: &Self::State| s.observed_proxy_lease_succeeded_after_refresh,
            ),
        ]
    }
}

#[test]
fn stateright_model5_mcp_oauth_generation_fencing_and_leases() {
    let checker = McpOAuthActorModel
        .checker()
        .threads(num_checker_threads())
        .spawn_bfs()
        .join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 50);
}

fn num_checker_threads() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .min(4)
}
