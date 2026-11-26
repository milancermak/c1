#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rpi_ai::{
    Api, FauxMessageOptions, FauxModelDefinition, FauxProvider, FauxProviderOptions, Message,
    ModelCost, Models, ModelsOptions, Usage, UsageCost, faux_assistant_message, faux_text,
    faux_thinking, faux_tool_call, is_tool_choice_none_cache_safe,
};
use rpi_codemode::{InlineCodemodeSandbox, InlineCodemodeSandboxOptions};
use rpi_durable::{
    ASSISTANT_ENTRY, COMPACTION_ENTRY, CompactionCheckContext, CompactionOutcome,
    CompactionRunContext, CompactionStrategy, DurableCodemodeOptions, DurableError,
    GatewayCapabilityViolation, GatewayDecision, Harness, HarnessOptions, HarnessSettings,
    InMemoryDeferredToolRouter, MandatoryToolGateway, ModelRef, ParkResolution, ParkStatus,
    SYSTEM_ENTRY, SqliteStorage, TOOL_RESULT_ENTRY, ToolCallSource, ToolExecutionResult,
    ToolGatewayContext, ToolSearchOptions, USER_ENTRY, codemode_store_doc,
    create_codemode_extension, create_routed_tool_search_extension, define_tool,
    read_codemode_store, static_section_with_priority,
};
use rpi_foundation::{JsonObject, JsonValue, NativeWatch, NativeWatchCall, background_context};
use rpi_schema::{int_schema, obj_with, req, str_schema};
use rpi_telemetry::InMemoryTelemetry;
use tokio::sync::{mpsc, oneshot};

fn setup_faux_models() -> (FauxProvider, Models, ModelRef) {
    let def = FauxModelDefinition {
        id: "faux-chat".to_owned(),
        reasoning: true,
        cost: ModelCost {
            input: 1.0,
            output: 2.0,
            cache_read: 0.1,
            cache_write: 1.25,
            tiers: None,
        },
        ..FauxModelDefinition::default()
    };
    let faux = FauxProvider::new(FauxProviderOptions {
        api: Some(Api::Faux),
        provider: Some("faux".to_owned()),
        models: vec![def],
        tokens_per_chunk: 3,
        tokens_per_second: None,
    });
    let models = Models::new(ModelsOptions {
        load_builtin_catalog: false,
        ..ModelsOptions::default()
    });
    faux.register(&models);
    let model_ref = ModelRef::new("faux", "faux-chat");
    (faux, models, model_ref)
}

fn make_obj(pairs: impl IntoIterator<Item = (&'static str, JsonValue)>) -> JsonObject {
    let mut m = JsonObject::new();
    for (k, v) in pairs {
        m.insert(k.to_owned(), v);
    }
    m
}

/// Collects values from a `NativeWatch<T>` into an actor-owned `Vec<T>` without locks.
fn spawn_watch_collector<T: Clone + Send + Sync + 'static>(
    watch: &NativeWatch<T>,
) -> mpsc::UnboundedSender<oneshot::Sender<Vec<T>>> {
    let (item_tx, mut item_rx) = mpsc::unbounded_channel::<T>();
    let (query_tx, mut query_rx) = mpsc::unbounded_channel::<oneshot::Sender<Vec<T>>>();

    tokio::spawn(async move {
        let mut collected = Vec::new();
        loop {
            tokio::select! {
                Some(v) = item_rx.recv() => {
                    collected.push(v);
                }
                Some(reply) = query_rx.recv() => {
                    while let Ok(v) = item_rx.try_recv() {
                        collected.push(v);
                    }
                    let _ = reply.send(collected.clone());
                }
                else => break,
            }
        }
    });

    let watch_clone = watch.clone();
    tokio::spawn(async move {
        let _ = watch_clone
            .start(Box::new(move |call, _ctx| {
                let tx = item_tx.clone();
                Box::pin(async move {
                    if let NativeWatchCall::Value(v) = call {
                        let _ = tx.send(v);
                    }
                    Ok(())
                })
            }))
            .await;
    });

    query_tx
}

#[derive(serde::Deserialize)]
struct QuoteArgs {
    item: String,
    qty: i64,
}

#[tokio::test]
async fn multi_turn_agent_loop_live_streaming_canonical_prompt_and_telemetry() {
    let ctx = background_context();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("agent_loop.sqlite");

    let (faux, models, model_ref) = setup_faux_models();

    // Queue 2 assistant responses:
    // Turn 1: thinking + text + tool_call with string `"4"` that `rpi-schema` coerces to integer `4`!
    let mut msg1 = faux_assistant_message(
        vec![
            faux_thinking("Checking inventory pricing..."),
            faux_text("Let me calculate that quote."),
            faux_tool_call(
                "compute_quote",
                make_obj([
                    ("item", JsonValue::String("widget".to_owned())),
                    ("qty", JsonValue::String("4".to_owned())),
                ]),
                Some("call-quote-1".to_owned()),
            ),
        ],
        FauxMessageOptions::default(),
    );
    msg1.usage = Usage {
        input: 120,
        output: 40,
        cache_read: 80,
        cache_write: 40,
        cache_write_1h: None,
        reasoning: Some(15),
        total_tokens: 160,
        cost: UsageCost {
            input: 0.001,
            output: 0.002,
            cache_read: 0.0001,
            cache_write: 0.0005,
            total: 0.0036,
            total_from_provider: None,
        },
    };

    let mut msg2 = faux_assistant_message(
        "The total quote for 4 widgets is $100.",
        FauxMessageOptions::default(),
    );
    msg2.usage = Usage {
        input: 180,
        output: 25,
        cache_read: 120,
        cache_write: 0,
        cache_write_1h: None,
        reasoning: None,
        total_tokens: 205,
        cost: UsageCost {
            input: 0.0015,
            output: 0.001,
            cache_read: 0.0002,
            cache_write: 0.0,
            total: 0.0027,
            total_from_provider: None,
        },
    };
    faux.set_responses(vec![msg1, msg2]);

    let quote_schema = obj_with(
        [
            ("item", req(str_schema())),
            ("qty", req(int_schema())),
        ],
        Default::default(),
    );
    let quote_calls = Arc::new(AtomicUsize::new(0));
    let quote_calls_ref = Arc::clone(&quote_calls);
    let quote_tool = define_tool(
        "compute_quote",
        "Compute item quote in USD.",
        quote_schema.clone(),
        move |args: QuoteArgs, _ctx| {
            let counter = Arc::clone(&quote_calls_ref);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                let total = args.qty * 25;
                Ok(ToolExecutionResult::text(format!(
                    "{} x {} = ${total}",
                    args.qty, args.item
                ))
                .with_details(serde_json::json!({ "totalUsd": total })))
            }
        },
    );

    let alpha_tool = define_tool(
        "alpha_ping",
        "Health ping.",
        obj_with::<[(&str, rpi_schema::Prop); 0], &str>([], Default::default()),
        |_args: JsonValue, _ctx| async move { Ok(ToolExecutionResult::text("pong")) },
    );

    let mem_telemetry = InMemoryTelemetry::new();
    let telemetry_handle = mem_telemetry.handle();
    let ctx_with_tel = ctx.with_telemetry(telemetry_handle.clone());

    let storage = SqliteStorage::open(&db_path).await.unwrap();
    let settings = HarnessSettings {
        default_model: Some(model_ref.clone()),
        ..HarnessSettings::default()
    };

    // Register sections & tools in non-canonical order first (`priority: 10` before `priority: -5`,
    // `compute_quote` before `alpha_ping`) to test canonical ordering!
    let harness = Harness::open(
        storage,
        HarnessOptions {
            settings: settings.clone(),
            models: Some(models.clone()),
            tools: vec![quote_tool.clone(), alpha_tool.clone()],
            sections: vec![
                static_section_with_priority("rules", 10, "Always quote prices in USD."),
                static_section_with_priority("identity", -5, "You are a precise quoting agent."),
            ],
            telemetry: Some(telemetry_handle.clone()),
            ..HarnessOptions::default()
        },
        &ctx_with_tel,
    )
    .await
    .unwrap();

    let conv = harness.root_conversation(&ctx_with_tel).await.unwrap();
    let watch = conv.watch(&ctx_with_tel).await.unwrap();
    let collector = spawn_watch_collector(&watch);

    let sub = conv
        .submit_text("Quote 4 widgets please.", &ctx_with_tel)
        .await
        .unwrap();
    let settled_sub = sub.wait(&ctx_with_tel).await.unwrap();
    assert!(settled_sub.is_settled());
    conv.wait_for_idle(&ctx_with_tel).await.unwrap();

    assert_eq!(quote_calls.load(Ordering::SeqCst), 1);

    // Check live streaming snapshots observed during the run!
    let (snap_tx, snap_rx) = oneshot::channel();
    collector.send(snap_tx).unwrap();
    let observed_snapshots = snap_rx.await.unwrap();
    assert!(
        observed_snapshots
            .iter()
            .any(|s| s.live.generation.is_some()),
        "Expected at least one live streaming generation partial snapshot"
    );

    let view = conv.view(&ctx_with_tel).await.unwrap();
    assert!(!view.is_busy);
    let kinds: Vec<&str> = view.entries.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            USER_ENTRY.kind,
            SYSTEM_ENTRY.kind,
            ASSISTANT_ENTRY.kind,
            TOOL_RESULT_ENTRY.kind,
            ASSISTANT_ENTRY.kind,
        ]
    );

    // Verify canonical `(priority, key)` section order in `pi.system` (`identity` (-5) before `rules` (10))
    // and canonical lexicographical tool order (`alpha_ping` before `compute_quote`)!
    let first_sys = match view.messages.first() {
        Some(Message::System(sys)) => Some(sys),
        _ => None,
    }
    .unwrap();
    let sys_text = rpi_ai::utils::system_content_text(&first_sys.content, "\n\n");
    assert_eq!(
        sys_text,
        "You are a precise quoting agent.\n\nAlways quote prices in USD."
    );
    let declared_names: Vec<&str> = first_sys
        .tools_added
        .as_ref()
        .unwrap()
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(declared_names, vec!["alpha_ping", "compute_quote"]);

    // Verify `UsageDoc` accumulated token counts across both assistant turns.
    let model_usage = view.usage.models.get("faux/faux-chat").unwrap();
    assert!(model_usage.total_tokens > 0);

    // Verify `rpi-telemetry` recorded `pi.durable.task.pi.generation` and `pi.durable.task.pi.tool` spans & metrics!
    let spans = mem_telemetry.get_spans().await;
    let all_span_names: Vec<String> = spans.iter().map(|s| s.name.clone()).collect();
    assert!(
        all_span_names
            .iter()
            .any(|n| n == "pi.durable.task.pi.generation")
    );
    assert!(
        all_span_names
            .iter()
            .any(|n| n == "pi.durable.task.pi.tool")
    );
    let metrics = mem_telemetry.get_metrics().await;
    assert!(metrics.iter().any(|m| m.name == "pi.durable.submit"));
    assert!(metrics.iter().any(|m| m.name == "pi.durable.phase"));

    // Close and reopen `Harness` on the SAME SQLite file with reversed registration order:
    // verify ZERO spurious `pi.system` diff churn!
    harness.close(&ctx_with_tel).await.unwrap();

    faux.set_responses(vec![faux_assistant_message(
        "Follow-up confirmed.",
        FauxMessageOptions::default(),
    )]);
    let storage2 = SqliteStorage::open(&db_path).await.unwrap();
    let harness2 = Harness::open(
        storage2,
        HarnessOptions {
            settings,
            models: Some(models),
            tools: vec![alpha_tool, quote_tool],
            sections: vec![
                static_section_with_priority("identity", -5, "You are a precise quoting agent."),
                static_section_with_priority("rules", 10, "Always quote prices in USD."),
            ],
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv2 = harness2.root_conversation(&ctx).await.unwrap();
    let sub2 = conv2.submit_text("Thanks!", &ctx).await.unwrap();
    sub2.wait(&ctx).await.unwrap();
    conv2.wait_for_idle(&ctx).await.unwrap();

    let view2 = conv2.view(&ctx).await.unwrap();
    let sys_count = view2
        .entries
        .iter()
        .filter(|e| e.kind == SYSTEM_ENTRY.kind)
        .count();
    assert_eq!(
        sys_count, 1,
        "Reopening with reversed registration order must emit zero spurious pi.system entries"
    );

    harness2.close(&ctx).await.unwrap();
}

struct TestSecurityGateway;

impl MandatoryToolGateway for TestSecurityGateway {
    fn authorize<'a>(
        &'a self,
        ctx: ToolGatewayContext,
    ) -> rpi_durable::BoxFuture<'a, Result<GatewayDecision, DurableError>> {
        Box::pin(async move {
            match ctx.tool_name.as_str() {
                "deploy_service" => Ok(GatewayDecision::Park {
                    park_payload: serde_json::json!({
                        "reason": "Production deployment requires operator approval",
                        "source": ctx.source.as_str(),
                    }),
                }),
                "delete_cluster" => Ok(GatewayDecision::Deny {
                    message: "Deleting cluster is forbidden by policy".to_owned(),
                    capability_violation: Some(GatewayCapabilityViolation {
                        kind: "infra.delete".to_owned(),
                        target: "cluster/primary".to_owned(),
                        reason: "Destructive infrastructure action".to_owned(),
                        suggested_grant: Some("infra:admin:cluster/primary".to_owned()),
                    }),
                }),
                _ => Ok(GatewayDecision::Allow { modified_args: None }),
            }
        })
    }
}

#[derive(serde::Deserialize)]
struct DeployArgs {
    env: String,
}

#[tokio::test]
async fn mandatory_tool_gateway_park_sqlite_restart_resume_and_capability_deny() {
    let ctx = background_context();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("gateway_parks.sqlite");

    let (faux, models, model_ref) = setup_faux_models();
    faux.set_responses(vec![
        faux_assistant_message(
            vec![faux_tool_call(
                "deploy_service",
                make_obj([("env", JsonValue::String("prod".to_owned()))]),
                Some("call-deploy-1".to_owned()),
            )],
            FauxMessageOptions::default(),
        ),
        faux_assistant_message(
            "Deployment finished after approval.",
            FauxMessageOptions::default(),
        ),
    ]);

    let deploy_runs = Arc::new(AtomicUsize::new(0));
    let deploy_runs_1 = Arc::clone(&deploy_runs);
    let make_deploy_tool = |counter: Arc<AtomicUsize>| {
        define_tool(
            "deploy_service",
            "Deploy service to target environment.",
            obj_with([("env", req(str_schema()))], Default::default()),
            move |args: DeployArgs, _ctx| {
                let c = Arc::clone(&counter);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolExecutionResult::text(format!("Deployed to {}", args.env)))
                }
            },
        )
    };
    let make_delete_tool = || {
        define_tool(
            "delete_cluster",
            "Delete infrastructure cluster.",
            obj_with::<[(&str, rpi_schema::Prop); 0], &str>([], Default::default()),
            |_args: JsonValue, _ctx| async move { Ok(ToolExecutionResult::text("deleted")) },
        )
    };

    let settings = HarnessSettings {
        default_model: Some(model_ref),
        ..HarnessSettings::default()
    };

    // Open Harness #1 with ZERO AgentDoc extensions — `MandatoryToolGateway` runs unconditionally!
    let storage1 = SqliteStorage::open(&db_path).await.unwrap();
    let harness1 = Harness::open(
        storage1,
        HarnessOptions {
            settings: settings.clone(),
            models: Some(models.clone()),
            tools: vec![make_deploy_tool(deploy_runs_1), make_delete_tool()],
            gateway: Some(Arc::new(TestSecurityGateway)),
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv1 = harness1.root_conversation(&ctx).await.unwrap();

    // Verify `Deny` on direct `execute_tool_and_wait` surfaces `GatewayCapabilityViolation`!
    let denied_out = conv1
        .execute_tool_and_wait("delete_cluster", serde_json::json!({}), &ctx)
        .await
        .unwrap();
    assert!(denied_out.result.is_error);
    let violation = denied_out
        .result
        .details
        .as_ref()
        .and_then(|d| d.get("capabilityViolation"))
        .unwrap();
    assert_eq!(violation.get("kind").unwrap(), "infra.delete");
    assert_eq!(violation.get("target").unwrap(), "cluster/primary");
    assert_eq!(
        violation.get("suggestedGrant").unwrap(),
        "infra:admin:cluster/primary"
    );

    // Trigger model tool call that parks in `ParksDoc`!
    let _sub = conv1.submit_text("Deploy to prod", &ctx).await.unwrap();
    harness1.run_until_idle(&ctx).await.unwrap();

    assert_eq!(deploy_runs.load(Ordering::SeqCst), 0);
    let pending = conv1.pending_parks(&ctx).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].call_id, "call-deploy-1");
    assert_eq!(pending[0].tool_name, "deploy_service");
    assert_eq!(pending[0].source, ToolCallSource::Model);
    assert_eq!(pending[0].status, ParkStatus::Pending);

    // Close `Harness` & `SqliteStorage` completely while parked!
    harness1.close(&ctx).await.unwrap();

    // Reopen a fresh `Harness` on the exact same SQLite file!
    let storage2 = SqliteStorage::open(&db_path).await.unwrap();
    let harness2 = Harness::open(
        storage2,
        HarnessOptions {
            settings,
            models: Some(models),
            tools: vec![make_deploy_tool(Arc::clone(&deploy_runs)), make_delete_tool()],
            gateway: Some(Arc::new(TestSecurityGateway)),
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv2 = harness2.root_conversation(&ctx).await.unwrap();
    let pending_after_reopen = conv2.pending_parks(&ctx).await.unwrap();
    assert_eq!(pending_after_reopen.len(), 1);
    assert_eq!(pending_after_reopen[0].call_id, "call-deploy-1");

    // Operator approves the park with modified arguments!
    let resolved = conv2
        .resolve_park(
            "call-deploy-1",
            ParkResolution::Approve {
                modified_args: Some(serde_json::json!({ "env": "staging-canary" })),
            },
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(resolved.status, ParkStatus::Approved);

    conv2.wait_for_idle(&ctx).await.unwrap();
    assert_eq!(deploy_runs.load(Ordering::SeqCst), 1);

    let view = conv2.view(&ctx).await.unwrap();
    assert!(!view.is_busy);
    let tool_res_text = view
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "call-deploy-1" => {
                Some(format!("{:?}", tr.content))
            }
            _ => None,
        })
        .unwrap();
    assert!(tool_res_text.contains("Deployed to staging-canary"));

    let last_asst = match view.messages.last() {
        Some(Message::Assistant(a)) => Some(a),
        _ => None,
    }
    .unwrap();
    assert_eq!(
        rpi_ai::utils::assistant_content_text(&last_asst.content, "\n"),
        "Deployment finished after approval."
    );

    harness2.close(&ctx).await.unwrap();
}

struct CodemodeStepGateway;

impl MandatoryToolGateway for CodemodeStepGateway {
    fn authorize<'a>(
        &'a self,
        ctx: ToolGatewayContext,
    ) -> rpi_durable::BoxFuture<'a, Result<GatewayDecision, DurableError>> {
        Box::pin(async move {
            if ctx.tool_name == "secondStep" {
                assert_eq!(ctx.source, ToolCallSource::Codemode);
                return Ok(GatewayDecision::Park {
                    park_payload: serde_json::json!({
                        "step": 2,
                        "args": ctx.arguments,
                    }),
                });
            }
            Ok(GatewayDecision::Allow { modified_args: None })
        })
    }
}

#[derive(serde::Deserialize)]
struct FirstStepArgs {
    x: i64,
}

#[derive(serde::Deserialize)]
struct SecondStepArgs {
    y: i64,
}

#[tokio::test]
async fn durable_codemode_journal_mid_script_park_replay_and_store_persistence() {
    let ctx = background_context();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("codemode_replay.sqlite");

    let (faux, models, model_ref) = setup_faux_models();

    let script_turn_1 = r#"
        const a = await tools.firstStep({ x: 10 });
        const b = await tools.secondStep({ y: 20 });
        const sum = a.value + b.value;
        store("state", { sum });
        return { sum };
    "#;
    let script_turn_2 = r#"
        const saved = load("state");
        return { doubled: saved.sum * 2 };
    "#;

    faux.set_responses(vec![
        faux_assistant_message(
            vec![faux_tool_call(
                "codemode",
                make_obj([("code", JsonValue::String(script_turn_1.to_owned()))]),
                Some("cm-call-1".to_owned()),
            )],
            FauxMessageOptions::default(),
        ),
        faux_assistant_message("Turn 1 complete: sum is 30.", FauxMessageOptions::default()),
        faux_assistant_message(
            vec![faux_tool_call(
                "codemode",
                make_obj([("code", JsonValue::String(script_turn_2.to_owned()))]),
                Some("cm-call-2".to_owned()),
            )],
            FauxMessageOptions::default(),
        ),
        faux_assistant_message(
            "Turn 2 complete: doubled is 60.",
            FauxMessageOptions::default(),
        ),
    ]);

    let first_step_runs = Arc::new(AtomicUsize::new(0));
    let second_step_runs = Arc::new(AtomicUsize::new(0));

    let make_step_tools = |first_counter: Arc<AtomicUsize>, second_counter: Arc<AtomicUsize>| {
        let t1 = define_tool(
            "firstStep",
            "First step returning x.",
            obj_with([("x", req(int_schema()))], Default::default()),
            move |args: FirstStepArgs, _ctx| {
                let c = Arc::clone(&first_counter);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolExecutionResult::text("ok")
                        .with_details(serde_json::json!({ "value": args.x })))
                }
            },
        );
        let t2 = define_tool(
            "secondStep",
            "Second step returning y (gated by approval).",
            obj_with([("y", req(int_schema()))], Default::default()),
            move |args: SecondStepArgs, _ctx| {
                let c = Arc::clone(&second_counter);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(ToolExecutionResult::text("ok")
                        .with_details(serde_json::json!({ "value": args.y })))
                }
            },
        );
        vec![t1, t2]
    };

    let settings = HarnessSettings {
        default_model: Some(model_ref),
        ..HarnessSettings::default()
    };

    let storage1 = SqliteStorage::open(&db_path).await.unwrap();
    let sandbox1 = InlineCodemodeSandbox::new(InlineCodemodeSandboxOptions::default()).unwrap();
    let cm_ext1 = create_codemode_extension(DurableCodemodeOptions::new(sandbox1));
    let harness1 = Harness::open(
        storage1,
        HarnessOptions {
            settings: settings.clone(),
            models: Some(models.clone()),
            tools: make_step_tools(Arc::clone(&first_step_runs), Arc::clone(&second_step_runs)),
            extensions: vec![cm_ext1],
            gateway: Some(Arc::new(CodemodeStepGateway)),
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv1 = harness1.root_conversation(&ctx).await.unwrap();
    let _sub1 = conv1
        .submit_text("Run two-step codemode workflow", &ctx)
        .await
        .unwrap();

    // Run until `second_step` parks inside `codemode`!
    harness1.run_until_idle(&ctx).await.unwrap();

    assert_eq!(
        first_step_runs.load(Ordering::SeqCst),
        1,
        "first_step must have executed once before second_step parked"
    );
    assert_eq!(
        second_step_runs.load(Ordering::SeqCst),
        0,
        "second_step must not execute before park approval"
    );

    let parks1 = conv1.pending_parks(&ctx).await.unwrap();
    assert_eq!(parks1.len(), 1);
    assert_eq!(parks1[0].tool_name, "secondStep");
    assert_eq!(parks1[0].source, ToolCallSource::Codemode);
    let parked_call_id = parks1[0].call_id.clone();

    // Simulate process restart mid-script by closing `Harness` & `SqliteStorage` and reopening!
    harness1.close(&ctx).await.unwrap();

    let storage2 = SqliteStorage::open(&db_path).await.unwrap();
    let sandbox2 = InlineCodemodeSandbox::new(InlineCodemodeSandboxOptions::default()).unwrap();
    let cm_ext2 = create_codemode_extension(DurableCodemodeOptions::new(sandbox2));
    let harness2 = Harness::open(
        storage2,
        HarnessOptions {
            settings,
            models: Some(models),
            tools: make_step_tools(Arc::clone(&first_step_runs), Arc::clone(&second_step_runs)),
            extensions: vec![cm_ext2],
            gateway: Some(Arc::new(CodemodeStepGateway)),
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv2 = harness2.root_conversation(&ctx).await.unwrap();

    // Approve `second_step` and wait for `codemode` + `GenerationTask` to finish!
    conv2
        .resolve_park(
            &parked_call_id,
            ParkResolution::Approve {
                modified_args: None,
            },
            &ctx,
        )
        .await
        .unwrap();
    conv2.wait_for_idle(&ctx).await.unwrap();

    // CRITICAL INVARIANT: `first_step` ran EXACTLY ONCE on the host (replayed from `CodemodeJournalDoc`!)
    // and `second_step` ran EXACTLY ONCE after approval!
    assert_eq!(
        first_step_runs.load(Ordering::SeqCst),
        1,
        "first_step must be replayed from CodemodeJournalDoc without re-invoking host tool"
    );
    assert_eq!(
        second_step_runs.load(Ordering::SeqCst),
        1,
        "second_step must execute once after approval"
    );

    // Verify `CodemodeStoreDoc` durably persisted `state = { sum: 30 }`!
    let store_map = read_codemode_store(harness2.session(), conv2.id(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        store_map.get("state"),
        Some(&serde_json::json!({ "sum": 30 }))
    );

    // Run Turn 2 verifying `load("state")` reads `{ sum: 30 }` across turns!
    let sub2 = conv2
        .submit_text("Double the stored sum", &ctx)
        .await
        .unwrap();
    sub2.wait(&ctx).await.unwrap();
    conv2.wait_for_idle(&ctx).await.unwrap();

    let view2 = conv2.view(&ctx).await.unwrap();
    let cm2_res = view2
        .messages
        .iter()
        .find_map(|m| match m {
            Message::ToolResult(tr) if tr.tool_call_id == "cm-call-2" => tr.details.clone(),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        cm2_res.get("value"),
        Some(&serde_json::json!({ "doubled": 60 }))
    );

    harness2.close(&ctx).await.unwrap();
}

struct WarmPrefixForkCompaction {
    check_calls: Arc<AtomicUsize>,
    compact_calls: Arc<AtomicUsize>,
    trigger_after_entries: usize,
}

impl CompactionStrategy for WarmPrefixForkCompaction {
    fn should_compact(&self, ctx: &CompactionCheckContext) -> bool {
        self.check_calls.fetch_add(1, Ordering::SeqCst);
        ctx.entries.len() >= self.trigger_after_entries
    }

    fn compact<'a>(
        &'a self,
        ctx: CompactionRunContext,
    ) -> rpi_durable::BoxFuture<'a, Result<CompactionOutcome, DurableError>> {
        self.compact_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            // Verify Warm-Prefix Fork context exposes cached prefix (`system_message`, `tools`, `messages`) + `ApiCacheRules`!
            assert!(ctx.transcript.system_message.is_some());
            assert!(!ctx.transcript.tools.is_empty());
            assert!(!ctx.transcript.messages.is_empty());
            let _cache_safe = is_tool_choice_none_cache_safe(&ctx.model);

            // Keep the last 2 entries in the active window!
            let kept_id = ctx
                .entries
                .iter()
                .rev()
                .nth(1)
                .or_else(|| ctx.entries.last())
                .map(|e| e.id);

            Ok(CompactionOutcome::Compacted {
                summary: format!(
                    "Warm-prefix fork compacted {} entries cleanly.",
                    ctx.entries.len()
                ),
                first_kept_entry_id: kept_id,
                usage: Some(Usage {
                    input: 50,
                    output: 20,
                    cache_read: 45,
                    cache_write: 0,
                    cache_write_1h: None,
                    reasoning: None,
                    total_tokens: 70,
                    cost: UsageCost::default(),
                }),
                data: Some(serde_json::json!({ "strategy": "warm_prefix_fork" })),
            })
        })
    }
}

#[derive(serde::Deserialize)]
struct TicketArgs {
    ticket_id: String,
}

#[tokio::test]
async fn compaction_strategy_warm_prefix_fork_conversation_fork_and_deferred_tool_router() {
    let ctx = background_context();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("compaction_and_fork.sqlite");

    let (faux, models, model_ref) = setup_faux_models();

    // Deferred tool inside `InMemoryDeferredToolRouter`: discovered via `tool_search` and called via `mcp_invoke`
    // WITHOUT mutating top-level `pi.system` tool declarations!
    let lookup_ticket = define_tool(
        "lookup_ticket",
        "Fetch support ticket status and owner by ticket ID.",
        obj_with([("ticket_id", req(str_schema()))], Default::default()),
        |args: TicketArgs, _ctx| async move {
            Ok(ToolExecutionResult::text(format!(
                "Ticket {} is OPEN (owner: core-team)",
                args.ticket_id
            )))
        },
    );
    let router = Arc::new(InMemoryDeferredToolRouter::new(vec![lookup_ticket]));
    let search_ext = create_routed_tool_search_extension(router, ToolSearchOptions::default());

    faux.set_responses(vec![
        // Turn 1: model calls static `tool_search` -> static `mcp_invoke` -> final answer!
        faux_assistant_message(
            vec![faux_tool_call(
                "tool_search",
                make_obj([("query", JsonValue::String("support ticket".to_owned()))]),
                Some("ts-1".to_owned()),
            )],
            FauxMessageOptions::default(),
        ),
        faux_assistant_message(
            vec![faux_tool_call(
                "mcp_invoke",
                make_obj([
                    ("tool", JsonValue::String("lookup_ticket".to_owned())),
                    (
                        "arguments",
                        serde_json::json!({ "ticket_id": "TCK-42" }),
                    ),
                ]),
                Some("mcp-1".to_owned()),
            )],
            FauxMessageOptions::default(),
        ),
        faux_assistant_message("Ticket TCK-42 is OPEN.", FauxMessageOptions::default()),
        // Turn 2: triggers `WarmPrefixForkCompaction` automatically before generation!
        faux_assistant_message(
            "Compacted turn 2 response.",
            FauxMessageOptions::default(),
        ),
        // Forked child turn:
        faux_assistant_message(
            "Forked branch independent response.",
            FauxMessageOptions::default(),
        ),
    ]);

    let check_calls = Arc::new(AtomicUsize::new(0));
    let compact_calls = Arc::new(AtomicUsize::new(0));
    let strategy = WarmPrefixForkCompaction {
        check_calls: Arc::clone(&check_calls),
        compact_calls: Arc::clone(&compact_calls),
        trigger_after_entries: 7,
    };

    let settings = HarnessSettings {
        default_model: Some(model_ref),
        auto_compact: true,
        ..HarnessSettings::default()
    };

    let storage = SqliteStorage::open(&db_path).await.unwrap();
    let harness = Harness::open(
        storage,
        HarnessOptions {
            settings,
            models: Some(models),
            sections: vec![static_section_with_priority(
                "base",
                0,
                "You assist with ticket triage.",
            )],
            extensions: vec![search_ext],
            compaction: Some(Arc::new(strategy)),
            ..HarnessOptions::default()
        },
        &ctx,
    )
    .await
    .unwrap();

    let conv = harness.root_conversation(&ctx).await.unwrap();

    // Seed `CodemodeStoreDoc` before Turn 1 so we can also verify `AsOf` fork isolation!
    harness
        .session()
        .commit(
            |tx| {
                let cid = conv.id();
                async move {
                    let mut store = tx.conversation_doc(codemode_store_doc(), cid).await?;
                    store
                        .values
                        .insert("branch".to_owned(), JsonValue::String("main".to_owned()));
                    store.flush()?;
                    Ok(())
                }
            },
            &ctx,
        )
        .await
        .unwrap();

    // Run Turn 1 (`tool_search` -> `mcp_invoke` -> answer).
    let sub1 = conv
        .submit_text("Check support ticket TCK-42", &ctx)
        .await
        .unwrap();
    sub1.wait(&ctx).await.unwrap();
    conv.wait_for_idle(&ctx).await.unwrap();

    let view_after_t1 = conv.view(&ctx).await.unwrap();
    // Verify `DeferredToolRouter` caused ZERO `pi.system` tool-list mutations!
    let sys_entries_t1 = view_after_t1
        .entries
        .iter()
        .filter(|e| e.kind == SYSTEM_ENTRY.kind)
        .count();
    assert_eq!(
        sys_entries_t1, 1,
        "DeferredToolRouter (`tool_search` + `mcp_invoke`) must keep static tool list warm with 1 pi.system entry"
    );

    // Capture fork point at end of Turn 1.
    let fork_entry_id = view_after_t1.entries.last().unwrap().id;

    // Mutate `CodemodeStoreDoc` on main conversation AFTER `fork_entry_id`!
    harness
        .session()
        .commit(
            |tx| {
                let cid = conv.id();
                async move {
                    let mut store = tx.conversation_doc(codemode_store_doc(), cid).await?;
                    store.values.insert(
                        "branch".to_owned(),
                        JsonValue::String("main-mutated-after-fork-point".to_owned()),
                    );
                    store.flush()?;
                    Ok(())
                }
            },
            &ctx,
        )
        .await
        .unwrap();

    // Run Turn 2 on main conversation -> triggers `WarmPrefixForkCompaction`!
    let sub2 = conv
        .submit_text("Summarize next actions", &ctx)
        .await
        .unwrap();
    sub2.wait(&ctx).await.unwrap();
    conv.wait_for_idle(&ctx).await.unwrap();

    assert!(check_calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(compact_calls.load(Ordering::SeqCst), 1);

    let view_after_t2 = conv.view(&ctx).await.unwrap();
    assert!(
        view_after_t2
            .entries
            .iter()
            .any(|e| e.kind == COMPACTION_ENTRY.kind),
        "Expected pi.compaction head marker entry in active context"
    );
    assert!(
        view_after_t2.messages.iter().any(|m| match m {
            Message::User(u) => rpi_ai::utils::user_content_text(&u.content, "\n")
                .contains("Warm-prefix fork compacted"),
            _ => false,
        }),
        "Expected compaction summary message in active transcript"
    );

    // Fork a child conversation at `fork_entry_id` (end of Turn 1)!
    let child_conv = conv.fork(Some(fork_entry_id), &ctx).await.unwrap();
    assert_ne!(child_conv.id(), conv.id());

    // Verify `CodemodeStoreDoc` (`DocumentForkPolicy::AsOf`) on `child_conv` preserved `"main"` as of `fork_entry_id`!
    let child_store = read_codemode_store(harness.session(), child_conv.id(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        child_store.get("branch"),
        Some(&JsonValue::String("main".to_owned()))
    );

    // Submit an independent turn on `child_conv` and verify `conv` is unaffected!
    let main_len_before = conv.view(&ctx).await.unwrap().entries.len();
    let child_sub = child_conv
        .submit_text("Continue on forked branch", &ctx)
        .await
        .unwrap();
    child_sub.wait(&ctx).await.unwrap();
    child_conv.wait_for_idle(&ctx).await.unwrap();

    let child_view = child_conv.view(&ctx).await.unwrap();
    let main_view_after = conv.view(&ctx).await.unwrap();
    assert_eq!(main_view_after.entries.len(), main_len_before);
    assert!(
        child_view.messages.iter().any(|m| match m {
            Message::Assistant(a) => rpi_ai::utils::assistant_content_text(&a.content, "\n")
                .contains("Forked branch independent response."),
            _ => false,
        })
    );

    harness.close(&ctx).await.unwrap();
}
