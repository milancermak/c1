//! Deterministic simulation of `rpi-durable` + `GatedStorage` fencing/fault injection +
//! atomic `draft.save` / `work.submit` (`requestId` idempotency) + `C1SecurityGate`
//! `scopeDigest` binding + KV prefix-cache stability (`render_prompt_state` + `plan_system_entry`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use c1_cored::security::{ScopeDigestParams, c1_draft_doc, compute_scope_digest};
use c1_proto::clock::{AtomicClock, Clock};
use rpi_durable::types::{EntryDraft, EntryQuery, SubmissionCreate, SubmissionState};
use rpi_durable::{
    AgentState, Extension, GatedStorage, HarnessSettings, MemoryStorage, ROOT_CONVERSATION_ID,
    SessionOptions, USER_ENTRY, create_registry, create_session, plan_system_entry,
    render_prompt_state, resolve_agent, static_section, static_section_with_priority,
};
use rpi_foundation::{JsonValue, background_context};

use crate::rng::SimRng;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableSimReport {
    pub seed: u64,
    pub operations: usize,
    pub unique_requests_admitted: usize,
    pub duplicate_retries_deduped: usize,
    pub draft_cas_conflicts_rejected: usize,
    pub injected_commit_failures: usize,
    pub prefix_checks_passed: usize,
}

/// Exercises real `rpi_durable::Session` + `GatedStorage` + `c1_draft_doc()` under randomized
/// concurrent draft edits, duplicate `work.submit(requestId)` retries, storage fence faults,
/// and prompt/scopeDigest stability checks.
pub async fn run_durable_simulation(
    seed: u64,
    op_count: usize,
) -> Result<DurableSimReport, String> {
    let mut rng = SimRng::new(seed);
    let clock = Arc::new(AtomicClock::new(1_764_100_000_000));
    let backing = MemoryStorage::new();
    let gated = GatedStorage::new(backing);
    let ctx = background_context();

    let clock_for_session = Arc::clone(&clock);
    let session = create_session(
        gated.clone(),
        SessionOptions {
            now: Some(Arc::new(move || {
                i64::try_from(clock_for_session.now_unix_ms()).unwrap_or(i64::MAX)
            })),
            ..SessionOptions::default()
        },
    );

    // Create the root conversation cleanly before simulation starts.
    session
        .commit(
            |tx| async move {
                let _ = tx.create_root_conversation().await?;
                Ok(())
            },
            &ctx,
        )
        .await
        .map_err(|e| format!("create_root_conversation: {e}"))?;

    // Baseline deterministic static prompt prefix (must stay byte-identical across turns/moves/clock jumps).
    let baseline_agent = build_resolved_agent(false);
    let baseline_prefix =
        render_prompt_state(&baseline_agent, ROOT_CONVERSATION_ID, &session, &ctx)
            .await
            .map_err(|e| format!("render baseline prompt: {e}"))?;
    let initial_sys_draft = plan_system_entry(&[], &baseline_prefix, 0)
        .ok_or_else(|| "expected initial system entry draft".to_owned())?;
    let initial_sys_messages = initial_sys_draft.model.unwrap_or_default();

    let mut expected_draft_text = String::new();
    let mut expected_draft_rev: u64 = 0;
    let mut admitted_request_ids: BTreeSet<String> = BTreeSet::new();
    let mut duplicate_retries_deduped = 0usize;
    let mut draft_cas_conflicts_rejected = 0usize;
    let mut injected_commit_failures = 0usize;
    let mut prefix_checks_passed = 0usize;
    let mut next_req_num = 1_u64;

    for step in 0..op_count {
        clock.advance_ms(rng.gen_range_u64(10, 5_000));
        let action = rng.gen_range(100);

        if action < 35 {
            // Draft save with optimistic CAS check on `updated_at_ms` (sometimes intentionally stale).
            let stale_attempt = rng.chance(25) && expected_draft_rev > 0;
            let base_rev = if stale_attempt {
                expected_draft_rev - 1
            } else {
                expected_draft_rev
            };
            let new_text = format!("draft-seed{seed}-step{step}");
            let now = clock.now_unix_ms().max(expected_draft_rev.saturating_add(1));

            let text_clone = new_text.clone();
            let outcome: Result<Result<u64, u64>, _> = session
                .commit(
                    move |tx| {
                        let text_clone = text_clone.clone();
                        async move {
                            let mut draft = tx
                                .conversation_doc(c1_draft_doc(), ROOT_CONVERSATION_ID)
                                .await?;
                            if draft.updated_at_ms != base_rev {
                                return Ok(Err(draft.updated_at_ms));
                            }
                            draft.text = text_clone;
                            draft.updated_at_ms = now;
                            Ok(Ok(now))
                        }
                    },
                    &ctx,
                )
                .await;

            match outcome {
                Ok(Ok(next_rev)) => {
                    if stale_attempt {
                        return Err(format!(
                            "seed {seed} step {step}: stale CAS draft write succeeded!"
                        ));
                    }
                    expected_draft_rev = next_rev;
                    expected_draft_text = new_text;
                }
                Ok(Err(_actual_rev)) => {
                    if !stale_attempt {
                        return Err(format!(
                            "seed {seed} step {step}: valid CAS draft write unexpectedly conflicted"
                        ));
                    }
                    draft_cas_conflicts_rejected += 1;
                }
                Err(err) => {
                    return Err(format!("seed {seed} step {step}: draft tx error: {err}"));
                }
            }
        } else if action < 70 {
            // Atomic work.submit with requestId idempotency + optional matching-revision draft clear.
            let is_retry = !admitted_request_ids.is_empty() && rng.chance(40);
            let req_id = if is_retry {
                let ids: Vec<&String> = admitted_request_ids.iter().collect();
                (*rng.choose(&ids).unwrap_or(&&"req-1".to_owned())).clone()
            } else {
                let id = format!("req-{seed}-{next_req_num}");
                next_req_num += 1;
                id
            };
            let clear_rev = if expected_draft_rev > 0 && rng.chance(60) {
                Some(expected_draft_rev)
            } else {
                None
            };
            let text_to_submit = if expected_draft_text.is_empty() {
                format!("msg-{req_id}")
            } else {
                expected_draft_text.clone()
            };
            let now = clock.now_unix_ms().max(expected_draft_rev.saturating_add(1));

            // Inject transient GatedStorage fence fault on ~15% of fresh submits to prove
            // no partial draft loss or ghost admission occurs when storage rejects a commit!
            let inject_fence_fault = !is_retry && rng.chance(15);
            if inject_fence_fault {
                gated.fence();
            }

            let req_id_clone = req_id.clone();
            let text_clone = text_to_submit.clone();
            let submit_res = session
                .commit(
                    move |tx| {
                        let req_id_clone = req_id_clone.clone();
                        let text_clone = text_clone.clone();
                        async move {
                            if tx
                                .submission_by_request(ROOT_CONVERSATION_ID, &req_id_clone)
                                .await?
                                .is_some()
                            {
                                return Ok((false, None));
                            }
                            let _sub = tx
                                .create_submission(SubmissionCreate {
                                    trace: None,
                                    conversation_id: ROOT_CONVERSATION_ID,
                                    request_id: Some(req_id_clone),
                                    notify: None,
                                    state: SubmissionState::InputQueued,
                                })
                                .await?;
                            let mut entry = EntryDraft::new(USER_ENTRY.kind);
                            entry.data = Some(JsonValue::String(text_clone));
                            let _ = tx.append_entry(ROOT_CONVERSATION_ID, entry).await?;

                            let mut cleared_to_rev = None;
                            if let Some(expected_rev) = clear_rev {
                                let mut draft = tx
                                    .conversation_doc(c1_draft_doc(), ROOT_CONVERSATION_ID)
                                    .await?;
                                if draft.updated_at_ms == expected_rev {
                                    draft.text.clear();
                                    draft.updated_at_ms = now;
                                    cleared_to_rev = Some(now);
                                }
                            }
                            Ok((true, cleared_to_rev))
                        }
                    },
                    &ctx,
                )
                .await;

            if inject_fence_fault {
                gated.unfence();
            }

            match submit_res {
                Ok((newly_admitted, cleared_to_rev)) => {
                    if inject_fence_fault {
                        return Err(format!(
                            "seed {seed} step {step}: fenced GatedStorage unexpectedly allowed commit!"
                        ));
                    }
                    if is_retry {
                        if newly_admitted {
                            return Err(format!(
                                "seed {seed} step {step}: duplicate requestId {req_id} was admitted TWICE!"
                            ));
                        }
                        duplicate_retries_deduped += 1;
                    } else {
                        if !newly_admitted {
                            return Err(format!(
                                "seed {seed} step {step}: fresh requestId {req_id} unexpectedly deduplicated"
                            ));
                        }
                        admitted_request_ids.insert(req_id);
                        if let Some(next_rev) = cleared_to_rev {
                            expected_draft_rev = next_rev;
                            expected_draft_text.clear();
                        }
                    }
                }
                Err(_) if inject_fence_fault => {
                    injected_commit_failures += 1;
                }
                Err(err) => {
                    return Err(format!("seed {seed} step {step}: unexpected submit error: {err}"));
                }
            }
        } else if action < 85 {
            // Verify KV prefix-cache stability across arbitrary clock jumps & reversed registration order.
            let reversed = rng.chance(50);
            let agent = build_resolved_agent(reversed);
            let rendered = render_prompt_state(&agent, ROOT_CONVERSATION_ID, &session, &ctx)
                .await
                .map_err(|e| format!("render prompt: {e}"))?;
            if rendered.full_text != baseline_prefix.full_text
                || rendered.ordered_keys != baseline_prefix.ordered_keys
            {
                return Err(format!(
                    "seed {seed} step {step}: KV prefix-cache drift! keys={:?} != {:?}",
                    rendered.ordered_keys, baseline_prefix.ordered_keys
                ));
            }
            // plan_system_entry MUST emit `None` (zero spurious pi.system diff churn) when unchanged!
            let next_ts = i64::try_from(clock.now_unix_ms()).unwrap_or(i64::MAX);
            if plan_system_entry(&initial_sys_messages, &rendered, next_ts).is_some() {
                return Err(format!(
                    "seed {seed} step {step}: spurious pi.system diff emitted on unchanged prefix!"
                ));
            }
            prefix_checks_passed += 1;
        } else {
            // Verify C1SecurityGate scopeDigest binds epoch, generation, and allow_sensitive strictly.
            let mut args_a = BTreeMap::new();
            args_a.insert("command".to_owned(), JsonValue::String("cargo test".to_owned()));
            args_a.insert("cwd".to_owned(), JsonValue::String(".".to_owned()));
            let args_val = JsonValue::Object(args_a.into_iter().collect());

            let d1 = compute_scope_digest(&ScopeDigestParams {
                project_id: "proj-alpha",
                epoch: 2,
                executor_id: "exec-local",
                executor_generation: "gen-1",
                workspace_root: "/ws/alpha",
                task_id: "task-10",
                call_id: "call-1",
                tool_name: "exec_job",
                args: &args_val,
                allow_sensitive: false,
                mcp_server_id: None,
                mcp_config_digest: None,
                mcp_catalog_digest: None,
            });
            let d_diff_epoch = compute_scope_digest(&ScopeDigestParams {
                project_id: "proj-alpha",
                epoch: 3,
                executor_id: "exec-local",
                executor_generation: "gen-1",
                workspace_root: "/ws/alpha",
                task_id: "task-10",
                call_id: "call-1",
                tool_name: "exec_job",
                args: &args_val,
                allow_sensitive: false,
                mcp_server_id: None,
                mcp_config_digest: None,
                mcp_catalog_digest: None,
            });
            let d_diff_gen = compute_scope_digest(&ScopeDigestParams {
                project_id: "proj-alpha",
                epoch: 2,
                executor_id: "exec-local",
                executor_generation: "gen-2",
                workspace_root: "/ws/alpha",
                task_id: "task-10",
                call_id: "call-1",
                tool_name: "exec_job",
                args: &args_val,
                allow_sensitive: false,
                mcp_server_id: None,
                mcp_config_digest: None,
                mcp_catalog_digest: None,
            });
            let d_diff_secret = compute_scope_digest(&ScopeDigestParams {
                project_id: "proj-alpha",
                epoch: 2,
                executor_id: "exec-local",
                executor_generation: "gen-1",
                workspace_root: "/ws/alpha",
                task_id: "task-10",
                call_id: "call-1",
                tool_name: "exec_job",
                args: &args_val,
                allow_sensitive: true,
                mcp_server_id: None,
                mcp_config_digest: None,
                mcp_catalog_digest: None,
            });
            if d1 == d_diff_epoch || d1 == d_diff_gen || d1 == d_diff_secret {
                return Err(format!(
                    "seed {seed} step {step}: scopeDigest failed to bind epoch/generation/allow_sensitive!"
                ));
            }
        }

        // ── Continuous Invariant Check: stored draft & entry count MUST exactly match oracle! ──
        let live_draft = session
            .snapshot_conversation(c1_draft_doc(), ROOT_CONVERSATION_ID, &ctx)
            .await
            .map_err(|e| format!("snapshot draft: {e}"))?
            .unwrap_or_default();
        if live_draft.updated_at_ms != expected_draft_rev || live_draft.text != expected_draft_text
        {
            return Err(format!(
                "seed {seed} step {step}: draft oracle mismatch! live=({}, {:?}) expected=({}, {:?})",
                live_draft.updated_at_ms, live_draft.text, expected_draft_rev, expected_draft_text
            ));
        }

        let user_entry_count: usize = session
            .commit(
                |tx| async move {
                    let page = tx
                        .scan_entries(EntryQuery::new(ROOT_CONVERSATION_ID), 1000, None)
                        .await?;
                    Ok(page
                        .items
                        .iter()
                        .filter(|e| e.kind == USER_ENTRY.kind)
                        .count())
                },
                &ctx,
            )
            .await
            .map_err(|e| format!("scan_entries: {e}"))?;
        if user_entry_count != admitted_request_ids.len() {
            return Err(format!(
                "seed {seed} step {step}: admitted user entry count {user_entry_count} != unique requestIds {}",
                admitted_request_ids.len()
            ));
        }
    }

    Ok(DurableSimReport {
        seed,
        operations: op_count,
        unique_requests_admitted: admitted_request_ids.len(),
        duplicate_retries_deduped,
        draft_cas_conflicts_rejected,
        injected_commit_failures,
        prefix_checks_passed,
    })
}

fn build_resolved_agent(reverse_registration: bool) -> rpi_durable::ResolvedAgent {
    let reg = create_registry();
    let ext_a = Extension {
        name: "c1-identity".to_owned(),
        sections: vec![static_section_with_priority(
            "c1.identity",
            10,
            "You are C1 Core.",
        )],
        tools: Vec::new(),
        docs: Vec::new(),
        before_tool: None,
        after_tool: None,
        tasks: Vec::new(),
    };
    let ext_b = Extension {
        name: "c1-security".to_owned(),
        sections: vec![
            static_section_with_priority(
                "c1.security",
                20,
                "All mutations flow through C1SecurityGate.",
            ),
            static_section("c1.workspace", "Use hashline fs_read and fs_edit primitives."),
        ],
        tools: Vec::new(),
        docs: Vec::new(),
        before_tool: None,
        after_tool: None,
        tasks: Vec::new(),
    };

    if reverse_registration {
        let _ = reg.register_extension(ext_b);
        let _ = reg.register_extension(ext_a);
    } else {
        let _ = reg.register_extension(ext_a);
        let _ = reg.register_extension(ext_b);
    }

    let reader = reg.reader();
    let settings = HarnessSettings {
        default_extensions: vec!["c1-identity".to_owned(), "c1-security".to_owned()],
        ..HarnessSettings::default()
    };
    resolve_agent(&AgentState::default(), &reader, &settings)
}
