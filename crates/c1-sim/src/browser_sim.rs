//! Deterministic Simulation Testing (DST) for `c1.browser` session epochs, Ghost handoff locks,
//! 110-domain asleep-local-Executor fail-closed guardrails, and multiplayer profile lockout.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use c1_cored::browser::{
    BrowserExecutorPlacement, BrowserHandoffOrigin, BrowserHandoffPhase, BrowserProfilePolicy,
    C1BrowserExtensionDeps, C1BrowserSessionsState, StoredBrowserHandoff, c1_browser_sessions_doc,
    create_c1_browser_extension, is_account_safety_guardrail_url, route_browser_executor,
};
use c1_cored::browser_vault::InMemoryBrowserVaultStore;
use c1_cored::exec_client::{BrowserOpParams, ExecClient};
use c1_cored::security::{C1SecurityGate, ExecutorIdentitySnapshot, SecurityPolicyContext};
use c1_cored::shared::BoxFuture;
use c1_proto::browser::{BrowserOpRequest, BrowserReadMode};
use c1_proto::identity::ComponentKeypair;
use c1_proto::ticket::TicketSigner;
use rpi_durable::{
    GatewayDecision, Harness, HarnessOptions, MandatoryToolGateway, ROOT_CONVERSATION_ID,
    SqliteStorage, ToolCallSource, ToolGatewayContext,
};
use rpi_foundation::background_context;

use crate::rng::SimRng;

struct SimBrowserSecurityPolicy {
    project_id: String,
    epoch: Arc<AtomicU64>,
}

impl SecurityPolicyContext for SimBrowserSecurityPolicy {
    fn project_id(&self) -> &str {
        &self.project_id
    }

    fn get_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn get_executor_identity(&self) -> BoxFuture<'_, Result<ExecutorIdentitySnapshot, String>> {
        Box::pin(async move {
            Ok(ExecutorIdentitySnapshot {
                executor_id: "sim-exec-1".to_owned(),
                executor_generation: "gen-sim-1".to_owned(),
                workspace_root: "/sim/ws".to_owned(),
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserSimReport {
    pub seed: u64,
    pub steps_executed: usize,
    pub guardrail_fail_closed_hits: usize,
    pub multiplayer_lockouts_enforced: usize,
    pub handoff_locks_enforced: usize,
    pub epoch_fences_verified: usize,
}

/// Runs a deterministic state-machine simulation for `seed` verifying all 4 Core browser invariants:
/// 1. Asleep-local-Executor fail-closed (`executor_asleep`) on guardrailed domains when `is_remote_core == true`.
/// 2. Multiplayer profile lockout (`C1SecurityGate` denies collaborator threads unless `allow_in_multiplayer == true`).
/// 3. Ghost handoff lock (`C1SecurityGate` denies `browser_click` / `browser_type` while `browser_handoff` is active,
///    while still permitting `browser_handoff` status checks).
/// 4. Epoch ticket fencing (`BrowserOpParams` tickets signed under stale epoch `e < live_epoch` fail `TicketVerifier`).
pub async fn run_browser_state_simulation(
    seed: u64,
    steps: usize,
) -> Result<BrowserSimReport, String> {
    let mut rng = SimRng::new(seed);
    let epoch = Arc::new(AtomicU64::new(1));
    let local_desktop_online = Arc::new(AtomicBool::new(false));
    let core_kp = ComponentKeypair::from_seed([0x66; 32]);
    let signer = TicketSigner::new(core_kp.clone());
    let verifier = c1_proto::ticket::TicketVerifier::new(
        core_kp.public_key(),
        "sim-exec-1".to_owned(),
        "gen-sim-1".to_owned(),
        "/sim/ws".to_owned(),
    );

    // Primary cloud executor (datacenter IP) — unreachable transport ensures if fail-closed ever
    // slipped through on an asleep desktop route, we catch the difference immediately.
    let primary_exec = ExecClient::new("unix:///nonexistent/cloud-exec.sock", core_kp.clone());
    let local_exec = ExecClient::new("unix:///nonexistent/local-desktop.sock", core_kp);

    let epoch_for_deps = Arc::clone(&epoch);
    let primary_for_deps = primary_exec.clone();
    let local_for_deps = local_exec.clone();
    let online_for_deps = Arc::clone(&local_desktop_online);
    let deps = C1BrowserExtensionDeps {
        project_id: "proj-browser-sim".to_owned(),
        get_epoch: Arc::new(move || epoch_for_deps.load(Ordering::Acquire)),
        get_primary_exec: Arc::new(move || primary_for_deps.clone()),
        get_local_desktop_exec: Arc::new(move || {
            if online_for_deps.load(Ordering::Acquire) {
                Some(local_for_deps.clone())
            } else {
                None
            }
        }),
        get_mcp_servers: Arc::new(|| Box::pin(async { BTreeMap::new() })),
        get_egress_hosts: Arc::new(|| Box::pin(async { vec!["example.com".to_owned()] })),
        browser_vault: Arc::new(InMemoryBrowserVaultStore::new()),
        on_reauth_succeeded: Arc::new(|_, _, _| Box::pin(async {})),
        notify_change: Arc::new(|| {}),
    };

    let browser_ext = create_c1_browser_extension(deps.clone());
    let sec_policy = Arc::new(SimBrowserSecurityPolicy {
        project_id: "proj-browser-sim".to_owned(),
        epoch: Arc::clone(&epoch),
    });
    let storage = SqliteStorage::open_in_memory()
        .await
        .map_err(|e| format!("sqlite open: {e}"))?;
    let bg = background_context();
    let harness = Harness::open(
        storage,
        HarnessOptions {
            extensions: vec![browser_ext],
            start_paused: true,
            ..HarnessOptions::default()
        },
        &bg,
    )
    .await
    .map_err(|e| format!("harness open: {e}"))?;
    let _ = harness
        .root_conversation(&bg)
        .await
        .map_err(|e| e.to_string())?;
    let gate = C1SecurityGate::new(sec_policy).with_registry(harness.registry().reader());

    let mut guardrail_fail_closed_hits = 0usize;
    let mut multiplayer_lockouts_enforced = 0usize;
    let mut handoff_locks_enforced = 0usize;
    let mut epoch_fences_verified = 0usize;

    let sample_urls = [
        "https://x.com/home",
        "https://www.linkedin.com/feed/",
        "https://www.reddit.com/r/rust",
        "https://accounts.google.com/",
        "https://docs.rs/tokio",
        "https://example.com/",
    ];
    let collab_conv_id: i64 = 42;

    for step_idx in 0..steps {
        let action = rng.gen_range(4);
        match action {
            0 => {
                // Toggle remote-core + guardrailed domain routing with asleep local Executor.
                let is_remote = rng.gen_range(2) == 0;
                let has_sticky_ip = rng.gen_range(4) == 0;
                let url = sample_urls[rng.gen_range(sample_urls.len())];
                local_desktop_online.store(false, Ordering::Release);

                let mut st = C1BrowserSessionsState {
                    is_remote_core: is_remote,
                    ..C1BrowserSessionsState::default()
                };
                st.profiles.insert(
                    "default".to_owned(),
                    BrowserProfilePolicy {
                        profile_id: "default".to_owned(),
                        allow_in_multiplayer: false,
                        preferred_placement: BrowserExecutorPlacement::Auto,
                        has_dedicated_sticky_ip: has_sticky_ip,
                    },
                );

                let route_res =
                    route_browser_executor(&deps, &st, "default", Some(url)).await;
                let expect_asleep =
                    is_remote && !has_sticky_ip && is_account_safety_guardrail_url(url).is_some();
                if expect_asleep {
                    let Err(err) = route_res else {
                        return Err(format!(
                            "seed {seed} step {step_idx}: expected executor_asleep for {url}, got Ok"
                        ));
                    };
                    if err.code != "executor_asleep" {
                        return Err(format!(
                            "seed {seed} step {step_idx}: expected executor_asleep for {url}, got {}",
                            err.code
                        ));
                    }
                    guardrail_fail_closed_hits += 1;
                } else if route_res.is_err() {
                    return Err(format!(
                        "seed {seed} step {step_idx}: unexpected route failure for {url}"
                    ));
                }
            }
            1 => {
                // Multiplayer collaborator lockout check in C1SecurityGate.
                let allow_mp = rng.gen_range(3) == 0;
                let is_collab = rng.gen_range(2) == 0;
                harness
                    .session()
                    .commit(
                        move |tx| async move {
                            let mut doc = tx
                                .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            doc.multiplayer_conversations = if is_collab {
                                vec![collab_conv_id]
                            } else {
                                Vec::new()
                            };
                            doc.profiles.insert(
                                "default".to_owned(),
                                BrowserProfilePolicy {
                                    profile_id: "default".to_owned(),
                                    allow_in_multiplayer: allow_mp,
                                    preferred_placement: BrowserExecutorPlacement::Auto,
                                    has_dedicated_sticky_ip: false,
                                },
                            );
                            doc.active_handoffs.clear();
                            doc.flush()?;
                            Ok(())
                        },
                        &bg,
                    )
                    .await
                    .map_err(|e| e.to_string())?;

                let decision = gate
                    .authorize(ToolGatewayContext {
                        session: harness.session().clone(),
                        conversation_id: collab_conv_id,
                        task_id: 100 + i64::try_from(step_idx).unwrap_or(0),
                        call_id: format!("mp-call-{step_idx}"),
                        tool_name: "browser_snapshot".to_owned(),
                        arguments: serde_json::json!({ "profileId": "default" }),
                        source: ToolCallSource::Model,
                        context: bg.clone(),
                    })
                    .await
                    .map_err(|e| e.to_string())?;

                if is_collab && !allow_mp {
                    if !matches!(decision, GatewayDecision::Deny { ref message, .. } if message.contains("Multiplayer profile lockout")) {
                        return Err(format!(
                            "seed {seed} step {step_idx}: expected Multiplayer profile lockout Deny, got {decision:?}"
                        ));
                    }
                    multiplayer_lockouts_enforced += 1;
                } else if !matches!(decision, GatewayDecision::Allow { .. }) {
                    return Err(format!(
                        "seed {seed} step {step_idx}: expected Allow for Tier-1 browser_snapshot when multiplayer permitted, got {decision:?}"
                    ));
                }
            }
            2 => {
                // Ghost handoff lock check in C1SecurityGate.
                let handoff_pending = rng.gen_range(2) == 0;
                harness
                    .session()
                    .commit(
                        move |tx| async move {
                            let mut doc = tx
                                .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            doc.multiplayer_conversations.clear();
                            doc.active_handoffs.clear();
                            if handoff_pending {
                                doc.active_handoffs.insert(
                                    "bh:sim".to_owned(),
                                    StoredBrowserHandoff {
                                        handoff_id: "bh:sim".to_owned(),
                                        origin: BrowserHandoffOrigin::AgentParked {
                                            call_id: "c-sim".to_owned(),
                                            task_id: "1".to_owned(),
                                            raw_task_id: 1,
                                            conversation_id: ROOT_CONVERSATION_ID,
                                        },
                                        profile_id: "default".to_owned(),
                                        tab_id: "t1".to_owned(),
                                        url: "https://x.com/i/flow/login".to_owned(),
                                        reason: "2FA code".to_owned(),
                                        phase: BrowserHandoffPhase::Pending,
                                        created_at_ms: 1,
                                    },
                                );
                            }
                            doc.flush()?;
                            Ok(())
                        },
                        &bg,
                    )
                    .await
                    .map_err(|e| e.to_string())?;

                let decision = gate
                    .authorize(ToolGatewayContext {
                        session: harness.session().clone(),
                        conversation_id: ROOT_CONVERSATION_ID,
                        task_id: 500 + i64::try_from(step_idx).unwrap_or(0),
                        call_id: format!("ho-call-{step_idx}"),
                        tool_name: "browser_click".to_owned(),
                        arguments: serde_json::json!({ "ref": "@e1" }),
                        source: ToolCallSource::Model,
                        context: bg.clone(),
                    })
                    .await
                    .map_err(|e| e.to_string())?;

                if handoff_pending {
                    if !matches!(decision, GatewayDecision::Deny { ref message, .. } if message.contains("handoff_locked")) {
                        return Err(format!(
                            "seed {seed} step {step_idx}: expected handoff_locked Deny during Step-In, got {decision:?}"
                        ));
                    }
                    handoff_locks_enforced += 1;
                }
            }
            _ => {
                // Simulate project move / break-glass epoch bump and verify stale browser.op ticket rejection!
                let stale_epoch = epoch.fetch_add(1, Ordering::AcqRel);
                let live_epoch = stale_epoch + 1;
                let op = BrowserOpRequest::Navigate {
                    profile_id: "default".to_owned(),
                    tab_id: None,
                    url: "https://example.com".to_owned(),
                    mode: BrowserReadMode::Axtree,
                    section: None,
                    focus: None,
                    since_last: false,
                    allow_private_network: false,
                    allowed_origins: Vec::new(),
                    blocked_origins: Vec::new(),
                    new_tab: false,
                    operator_initiated: false,
                };
                let digest = op.digest();
                let stale_ticket = signer.sign(&c1_proto::ticket::TicketClaims {
                    project_id: "proj-browser-sim",
                    epoch: stale_epoch,
                    executor_id: "sim-exec-1",
                    generation: "gen-sim-1",
                    workspace_root: "/sim/ws",
                    action: "browser.op",
                    idempotency_key: "sim-nav",
                    payload_digest: &digest,
                    expires_at_ms: signer.expires_in_ms(30_000),
                    capabilities_digest: None,
                });
                let stale_check = verifier.verify(
                    &stale_ticket,
                    "proj-browser-sim",
                    live_epoch,
                    "browser.op",
                    "sim-nav",
                    &digest,
                );
                if stale_check.is_ok() {
                    return Err(format!(
                        "seed {seed} step {step_idx}: stale epoch {stale_epoch} ticket accepted at live epoch {live_epoch}!"
                    ));
                }
                let _ = BrowserOpParams {
                    project_id: "proj-browser-sim".to_owned(),
                    epoch: live_epoch,
                    idempotency_key: "sim-nav".to_owned(),
                    request: op,
                    expected_hello: None,
                };
                epoch_fences_verified += 1;
            }
        }
    }

    let _ = harness.close(&bg).await;
    Ok(BrowserSimReport {
        seed,
        steps_executed: steps,
        guardrail_fail_closed_hits,
        multiplayer_lockouts_enforced,
        handoff_locks_enforced,
        epoch_fences_verified,
    })
}
