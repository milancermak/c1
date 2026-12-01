#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::disallowed_methods)]

//! 5x synthetic scale fixtures, p100 (max) latency budgets, payload-size checks,
//! and FD leak verification across Core (`c1-cored`) and Executor (`c1-execd`).
//!
//! Default scale multiplier is 5x (override with `C1_SCALE_MULT=<n>`):
//! - 250 chats (root chat: 10,160 messages + 249 historical chats x 160 = 50,000 messages)
//! - 2,500 SQLite FTS5 memory nodes + 5,000 edges
//! - 1,000 timeline events
//! - 10,000-file Executor workspace with embedded `.env` / `.git` files

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use c1_cored::authority::project_db_path;
use c1_cored::compaction::{KvCacheTelemetryInput, compute_kv_cache_telemetry};
use c1_cored::malleability::{
    StoredChatMeta, StoredTimelineEvent, c1_chats_doc, c1_timeline_doc,
};
use c1_cored::mcp_secrets::InMemoryMcpSecretStore;
use c1_cored::memory::{MemoryQueryOptions, ProjectMemoryStore};
use c1_cored::models::C1ModelMode;
use c1_cored::server::{C1CoreDaemon, CoreDaemonConfig, CoreSimHooks, DaemonMode};
use c1_execd::security::{list_contained_dir, search_contained_files};
use c1_proto::core::{C1Request, C1Response};
use c1_proto::identity::ComponentKeypair;
use c1_proto::transport::DEFAULT_MAX_FRAME_BYTES;
use rpi_ai::{
    Api, AssistantContentBlock, AssistantMessage, CacheRetention, Message, Model, ModelCost,
    ModelPromptCache, StopReason, TextContent, Usage, UsageCost, UserContent, UserMessage,
};
use rpi_durable::{
    ASSISTANT_ENTRY, ConversationOwnership, EntryDraft, ROOT_CONVERSATION_ID, Session,
    SessionOptions, SqliteStorage, USER_ENTRY,
};
use rpi_foundation::background_context;
use rusqlite::{Connection, params};

fn scale_mult() -> usize {
    std::env::var("C1_SCALE_MULT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(5)
}

#[derive(Debug, Clone, Copy)]
struct LatencyStats {
    count: usize,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p100_ms: f64,
}

impl LatencyStats {
    fn from_samples(samples: &[Duration]) -> Self {
        assert!(!samples.is_empty(), "samples must be non-empty");
        let mut sorted: Vec<f64> = samples
            .iter()
            .map(|d| d.as_secs_f64() * 1_000.0)
            .collect();
        sorted.sort_by(f64::total_cmp);
        let n = sorted.len();
        let idx = |pct: f64| -> usize {
            let raw = ((n as f64) * pct).ceil() as usize;
            raw.saturating_sub(1).min(n - 1)
        };
        Self {
            count: n,
            min_ms: sorted[0],
            p50_ms: sorted[idx(0.50)],
            p95_ms: sorted[idx(0.95)],
            p100_ms: sorted[n - 1],
        }
    }

    fn report(&self, label: &str) {
        eprintln!(
            "[scale] {label}: n={} min={:.2}ms p50={:.2}ms p95={:.2}ms p100={:.2}ms",
            self.count, self.min_ms, self.p50_ms, self.p95_ms, self.p100_ms
        );
    }
}

fn budget_ms(release_ms: f64, debug_ms: f64) -> f64 {
    if cfg!(debug_assertions) {
        debug_ms
    } else {
        release_ms
    }
}

fn open_fd_count() -> Option<usize> {
    let dir = if Path::new("/dev/fd").is_dir() {
        "/dev/fd"
    } else if Path::new("/proc/self/fd").is_dir() {
        "/proc/self/fd"
    } else {
        return None;
    };
    std::fs::read_dir(dir).ok().map(|rd| rd.count())
}

fn make_user_draft(idx: usize) -> EntryDraft {
    EntryDraft::new(USER_ENTRY.kind).with_model(vec![Message::User(UserMessage {
        content: UserContent::Text(format!(
            "Operator request #{idx}: inspect authority epoch invariants and compaction telemetry."
        )),
        timestamp: 1_700_000_000_000 + (idx as i64) * 1_000,
    })])
}

fn make_assistant_msg(idx: usize) -> AssistantMessage {
    AssistantMessage {
        content: vec![AssistantContentBlock::Text(TextContent {
            text: format!(
                "Completed turn #{idx}: verified durable state, FTS5 memory links, and KV cache prefix."
            ),
            text_signature: None,
        })],
        api: Api::AnthropicMessages,
        provider: "anthropic".to_owned(),
        model: "claude-opus-4-7".to_owned(),
        response_model: None,
        response_id: None,
        provider_thinking_level: None,
        thinking_level: None,
        diagnostics: None,
        usage: Usage {
            input: 64,
            output: 48,
            cache_read: 4_096,
            cache_write: if idx == 0 { 4_096 } else { 0 },
            cache_write_1h: None,
            reasoning: None,
            total_tokens: 4_208,
            cost: UsageCost::default(),
        },
        stop_reason: StopReason::Stop,
        deferred: None,
        error_message: None,
        raw_stop_reason: None,
        end_turn: None,
        timestamp: 1_700_000_000_500 + (idx as i64) * 1_000,
        duration_ms: Some(120),
    }
}

fn make_assistant_draft(idx: usize) -> EntryDraft {
    EntryDraft::new(ASSISTANT_ENTRY.kind)
        .with_model(vec![Message::Assistant(make_assistant_msg(idx))])
}

/// Bulk-seeds `node_count` memory nodes + `edge_count` edges directly in one SQLite transaction
/// (firing the real `trg_c1_memory_nodes_ai` FTS5 triggers so `c1_memory_fts` is authentically populated).
async fn bulk_seed_memory(db_path: &Path, node_count: usize, edge_count: usize) {
    let store = ProjectMemoryStore::open(db_path).expect("init memory schema");
    store.close().await.expect("close memory schema init");

    let mut conn = Connection::open(db_path).expect("open sqlite for memory bulk seed");
    let tx = conn.transaction().expect("begin memory seed tx");
    {
        let mut ins_node = tx
            .prepare(
                "INSERT INTO c1_memory_nodes
                 (node_id, kind, title, body, tags_json, source_chat_id, source_entry_id, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .expect("prepare node insert");
        let kinds = ["fact", "decision", "glossary", "note"];
        for i in 0..node_count {
            let kind = kinds[i % kinds.len()];
            let topic = if i.is_multiple_of(25) {
                "compaction pricing cliff kv-cache invariant"
            } else if i.is_multiple_of(17) {
                "authority fencing epoch handoff durability"
            } else if i.is_multiple_of(13) {
                "seatbelt sandbox secret zero-exfiltration"
            } else {
                "workspace module telemetry verification pipeline"
            };
            let title = format!("Memory node #{i:04}: {topic}");
            let body = format!(
                "Detailed engineering record {i} covering {topic}. Includes deterministic anchor ref src/mod_{:02}.rs.",
                i % 100
            );
            let tags_json = format!(
                "[\"{kind}\",\"bucket-{:02}\"{}]",
                i % 20,
                if i.is_multiple_of(25) { ",\"kv-cache\"" } else { "" }
            );
            let ts = 1_700_000_000_000_i64 + (i as i64) * 100;
            ins_node
                .execute(params![
                    format!("mem-{i:05}"),
                    kind,
                    title,
                    body,
                    tags_json,
                    format!("{}", i % 250),
                    format!("{}", i + 1),
                    ts,
                    ts,
                ])
                .expect("insert memory node");
        }

        let mut ins_edge = tx
            .prepare(
                "INSERT INTO c1_memory_edges
                 (edge_id, from_node_id, to_node_id, relation, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .expect("prepare edge insert");
        let rels = ["depends_on", "refines", "supersedes", "verified_by"];
        for e in 0..edge_count {
            let from_idx = e % node_count;
            let to_idx = (e * 7 + 1) % node_count;
            let ts = 1_700_000_000_000_i64 + (e as i64) * 10;
            ins_edge
                .execute(params![
                    format!("edge-{e:05}"),
                    format!("mem-{from_idx:05}"),
                    format!("mem-{to_idx:05}"),
                    rels[e % rels.len()],
                    ts,
                ])
                .expect("insert memory edge");
        }
    }
    tx.commit().expect("commit memory bulk seed");
}

/// Seeds a heavy `rpi-durable` `project.sqlite` with `num_chats` conversations,
/// `total_messages` total entries (`root_messages` in root chat, remainder distributed across
/// the other `num_chats - 1` chats), and `timeline_events` events.
async fn seed_heavy_durable_project(
    db_path: &Path,
    num_chats: usize,
    root_messages: usize,
    per_other_chat_messages: usize,
    timeline_events: usize,
) {
    let bg = background_context();
    let storage = SqliteStorage::open(db_path)
        .await
        .expect("open SqliteStorage");
    let session = Session::new(storage, SessionOptions::default());

    // 1. Create root conversation and seed `root_messages` in 500-entry transactions.
    session
        .commit(
            |tx| async move {
                let _ = tx.create_root_conversation().await?;
                Ok(())
            },
            &bg,
        )
        .await
        .expect("create root conversation");

    let chunk = 500usize;
    let mut written = 0usize;
    while written < root_messages {
        let start = written;
        let end = (written + chunk).min(root_messages);
        session
            .commit(
                move |tx| async move {
                    for i in start..end {
                        let draft = if i % 2 == 0 {
                            make_user_draft(i)
                        } else {
                            make_assistant_draft(i)
                        };
                        let _ = tx.append_entry(ROOT_CONVERSATION_ID, draft).await?;
                    }
                    Ok(())
                },
                &bg,
            )
            .await
            .expect("seed root conversation chunk");
        written = end;
    }

    // 2. Create the remaining `num_chats - 1` chats & seed their messages in batches of 5 chats/tx.
    let mut chat_meta = BTreeMap::new();
    chat_meta.insert(
        ROOT_CONVERSATION_ID.to_string(),
        StoredChatMeta {
            chat_id: ROOT_CONVERSATION_ID.to_string(),
            title: "Main Architecture Thread".to_owned(),
            parent_chat_id: None,
            forked_at_entry_id: None,
            quote: None,
            merged_at_ms: None,
            created_at_ms: 1_700_000_000_000,
        },
    );

    let other_chats = num_chats.saturating_sub(1);
    let chats_per_tx = 5usize;
    let mut c_idx = 0usize;
    while c_idx < other_chats {
        let batch_start = c_idx;
        let batch_end = (c_idx + chats_per_tx).min(other_chats);
        let created: Vec<(String, usize)> = session
            .commit(
                move |tx| async move {
                    let mut ids = Vec::with_capacity(batch_end - batch_start);
                    for j in batch_start..batch_end {
                        let conv = tx
                            .create_conversation(ConversationOwnership::Ownerless)
                            .await?;
                        for m in 0..per_other_chat_messages {
                            let global_idx = root_messages + j * per_other_chat_messages + m;
                            let draft = if m % 2 == 0 {
                                make_user_draft(global_idx)
                            } else {
                                make_assistant_draft(global_idx)
                            };
                            let _ = tx.append_entry(conv.id, draft).await?;
                        }
                        ids.push((conv.id.to_string(), j));
                    }
                    Ok(ids)
                },
                &bg,
            )
            .await
            .expect("seed historical chats batch");
        for (cid, j) in created {
            chat_meta.insert(
                cid.clone(),
                StoredChatMeta {
                    chat_id: cid,
                    title: format!("Historical Chat #{:03}", j + 1),
                    parent_chat_id: None,
                    forked_at_entry_id: None,
                    quote: None,
                    merged_at_ms: None,
                    created_at_ms: 1_700_000_000_000 + ((j + 1) as u64) * 60_000,
                },
            );
        }
        c_idx = batch_end;
    }

    // 3. Persist `c1_chats_doc` (250 chats) and `c1_timeline_doc` (1,000 events).
    let timeline_vec: Vec<StoredTimelineEvent> = (0..timeline_events)
        .map(|t| StoredTimelineEvent {
            event_id: format!("ev-{t:05}"),
            kind: if t % 3 == 0 { "milestone" } else { "checkpoint" }.to_owned(),
            source: "scale_fixture".to_owned(),
            title: format!("Timeline event #{t:04}"),
            detail: Some(format!("Recorded durable milestone detail #{t}")),
            chat_id: Some(ROOT_CONVERSATION_ID.to_string()),
            entry_id: Some(format!("{}", t + 1)),
            created_at_ms: 1_700_000_000_000 + (t as u64) * 5_000,
        })
        .collect();

    session
        .commit(
            move |tx| {
                let chat_meta = chat_meta.clone();
                let timeline_vec = timeline_vec.clone();
                async move {
                    let mut chats_doc = tx
                        .conversation_doc(c1_chats_doc(), ROOT_CONVERSATION_ID)
                        .await?;
                    chats_doc.items = chat_meta;
                    chats_doc.flush()?;

                    let mut tl_doc = tx
                        .conversation_doc(c1_timeline_doc(), ROOT_CONVERSATION_ID)
                        .await?;
                    tl_doc.events = timeline_vec;
                    tl_doc.flush()?;
                    Ok(())
                }
            },
            &bg,
        )
        .await
        .expect("persist chats and timeline docs");

    session.close(&bg).await.expect("close seed session");
}

#[tokio::test]
async fn scale_5x_core_cold_start_project_status_and_kv_telemetry_p100() {
    let mult = scale_mult();
    let num_chats = 50 * mult; // 250
    let per_other = 160usize;
    let total_target = 10_000 * mult; // 50,000
    let root_messages = total_target - (num_chats - 1) * per_other; // 10,160 at 5x
    let mem_nodes = 500 * mult; // 2,500
    let mem_edges = 1_000 * mult; // 5,000
    let timeline_events = 200 * mult; // 1,000

    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let ws_dir = tmp.path().join("ws");
    std::fs::create_dir_all(&ws_dir).expect("mkdir ws");
    let project_id = "proj-scale-5x";
    let db_path = project_db_path(&data_dir, project_id);
    std::fs::create_dir_all(db_path.parent().unwrap()).expect("mkdir db parent");

    let seed_t0 = Instant::now();
    seed_heavy_durable_project(&db_path, num_chats, root_messages, per_other, timeline_events)
        .await;
    bulk_seed_memory(&db_path, mem_nodes, mem_edges).await;
    let db_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    eprintln!(
        "[scale] seeded {}x fixture in {:.2}s (chats={num_chats}, total_msgs={total_target}, root_msgs={root_messages}, memories={mem_nodes}, edges={mem_edges}, timeline={timeline_events}, db={:.2}MiB)",
        mult,
        seed_t0.elapsed().as_secs_f64(),
        (db_bytes as f64) / (1024.0 * 1024.0),
    );

    // 1. Measure cold start + first ProjectStatus.
    let cold_t0 = Instant::now();
    let daemon = Box::pin(C1CoreDaemon::start_with_sim_hooks(
        CoreDaemonConfig {
            socket_path: config_dir.join("unused.sock"),
            config_dir,
            data_dir: data_dir.clone(),
            owner_id: "scale-core-1".to_owned(),
            project_id: project_id.to_owned(),
            project_name: Some("Scale 5x Project".to_owned()),
            workspace_path: ws_dir,
            execd_socket: "sim://unused-exec".to_owned(),
            core_keypair: Some(ComponentKeypair::from_seed([0x77; 32])),
            mode: DaemonMode::Active,
            model_mode: C1ModelMode::Faux,
            faux_command: None,
            keychain_bin: None,
            keychain_service: None,
            allow_insecure_textual_keyring: true,
            mcp_secrets: Some(Arc::new(InMemoryMcpSecretStore::new())),
        },
        CoreSimHooks {
            sim_endpoint: Some("sim://scale-core.sock".to_owned()),
            ..CoreSimHooks::default()
        },
    ))
    .await
    .expect("cold-start C1CoreDaemon");
    let cold_start_dur = cold_t0.elapsed();

    let first_t0 = Instant::now();
    let first_resp = Box::pin(daemon.dispatch_rpc(C1Request::ProjectStatus {
        project_id: project_id.to_owned(),
        conversation_id: None,
        memory_query: None,
    }))
    .await;
    let first_status_dur = first_t0.elapsed();
    let wire_bytes = serde_json::to_vec(&first_resp)
        .expect("serialize ProjectStatusOk")
        .len();

    let payload = match first_resp {
        C1Response::ProjectStatusOk(p) => *p,
        other => panic!("expected ProjectStatusOk, got {other:?}"),
    };
    assert_eq!(payload.chats.len(), num_chats);
    assert_eq!(payload.messages.len(), root_messages);
    assert_eq!(payload.timeline.len(), timeline_events);
    assert!(
        !payload.memory_nodes.is_empty(),
        "expected memory nodes in status payload"
    );

    eprintln!(
        "[scale] cold_start={:.2}ms first_project_status={:.2}ms wire_json={:.2}MiB (limit={:.2}MiB) returned_memories={}",
        cold_start_dur.as_secs_f64() * 1_000.0,
        first_status_dur.as_secs_f64() * 1_000.0,
        (wire_bytes as f64) / (1024.0 * 1024.0),
        (DEFAULT_MAX_FRAME_BYTES as f64) / (1024.0 * 1024.0),
        payload.memory_nodes.len(),
    );
    assert!(
        wire_bytes < DEFAULT_MAX_FRAME_BYTES,
        "ProjectStatus wire JSON ({wire_bytes} bytes) exceeded DEFAULT_MAX_FRAME_BYTES ({DEFAULT_MAX_FRAME_BYTES})"
    );

    // 2. Measure 20 steady-state ProjectStatus polls (unfiltered + FTS5-filtered) and report p100.
    let mut status_samples = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let resp = Box::pin(daemon.dispatch_rpc(C1Request::ProjectStatus {
            project_id: project_id.to_owned(),
            conversation_id: None,
            memory_query: None,
        }))
        .await;
        status_samples.push(t0.elapsed());
        assert!(matches!(resp, C1Response::ProjectStatusOk(_)));
    }
    let status_stats = LatencyStats::from_samples(&status_samples);
    status_stats.report("project_status_unfiltered_5x");

    let mut filtered_samples = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let resp = Box::pin(daemon.dispatch_rpc(C1Request::ProjectStatus {
            project_id: project_id.to_owned(),
            conversation_id: None,
            memory_query: Some("compaction kv-cache".to_owned()),
        }))
        .await;
        filtered_samples.push(t0.elapsed());
        assert!(matches!(resp, C1Response::ProjectStatusOk(_)));
    }
    let filtered_stats = LatencyStats::from_samples(&filtered_samples);
    filtered_stats.report("project_status_fts5_filtered_5x");

    // 3. Measure compute_kv_cache_telemetry directly over 10,000 assistant turns (p100).
    let model = Model {
        id: "claude-opus-4-7".to_owned(),
        name: "Claude Opus 4.7".to_owned(),
        api: Api::AnthropicMessages,
        provider: "anthropic".to_owned(),
        base_url: "https://api.anthropic.com".to_owned(),
        reasoning: true,
        input: Vec::new(),
        input_limits: None,
        cost: ModelCost {
            input: 5.0,
            output: 25.0,
            cache_read: 0.5,
            cache_write: 6.25,
            tiers: None,
        },
        headers: None,
        thinking_level_map: None,
        prompt_cache: Some(ModelPromptCache {
            short: Some(300),
            long: Some(3_600),
        }),
        context_window: 400_000,
        max_tokens: 32_000,
        sampling_params: None,
        sampling_params_by_thinking_level: None,
        compat: None,
    };
    let kv_turns: Vec<Message> = (0..(2_000 * mult))
        .map(|i| Message::Assistant(make_assistant_msg(i)))
        .collect();
    let mut kv_samples = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let view = compute_kv_cache_telemetry(KvCacheTelemetryInput {
            messages: &kv_turns,
            model: Some(&model),
            models: None,
            cache_retention: Some(CacheRetention::Short),
            now_ms: 1_700_020_000_000,
        });
        kv_samples.push(t0.elapsed());
        assert_eq!(view.turn_count, (2_000 * mult) as u64);
    }
    let kv_stats = LatencyStats::from_samples(&kv_samples);
    kv_stats.report("kv_cache_telemetry_10k_turns");

    // p100 (max) latency budgets calibrated to 5x fixture baselines (strict in release, relaxed in debug).
    assert!(
        cold_start_dur.as_secs_f64() * 1_000.0 <= budget_ms(1_000.0, 5_000.0),
        "cold_start exceeded p100 budget: {:?}",
        cold_start_dur
    );
    assert!(
        status_stats.p100_ms <= budget_ms(100.0, 2_000.0),
        "project_status_unfiltered_5x p100 ({:.2}ms) exceeded budget",
        status_stats.p100_ms
    );
    assert!(
        filtered_stats.p100_ms <= budget_ms(100.0, 2_000.0),
        "project_status_fts5_filtered_5x p100 ({:.2}ms) exceeded budget",
        filtered_stats.p100_ms
    );
    assert!(
        kv_stats.p100_ms <= budget_ms(15.0, 300.0),
        "kv_cache_telemetry_10k_turns p100 ({:.2}ms) exceeded budget",
        kv_stats.p100_ms
    );

    daemon.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn scale_5x_fts5_memory_search_and_edge_lookup_p100() {
    let mult = scale_mult();
    let mem_nodes = 500 * mult; // 2,500
    let mem_edges = 1_000 * mult; // 5,000

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("memory_5x.sqlite");
    bulk_seed_memory(&db_path, mem_nodes, mem_edges).await;

    let store = ProjectMemoryStore::open(&db_path).expect("open ProjectMemoryStore");

    let queries = [
        ("compaction pricing cliff", MemoryQueryOptions::default()),
        (
            "authority fencing handoff",
            MemoryQueryOptions {
                kind: Some("decision".to_owned()),
                limit: Some(20),
                ..MemoryQueryOptions::default()
            },
        ),
        (
            "seatbelt sandbox",
            MemoryQueryOptions {
                tag: Some("bucket-00".to_owned()),
                limit: Some(25),
                ..MemoryQueryOptions::default()
            },
        ),
        (
            "kv-cache invariant",
            MemoryQueryOptions {
                tags: vec!["kv-cache".to_owned()],
                limit: Some(30),
                ..MemoryQueryOptions::default()
            },
        ),
        ("nonexistent_xyzzy_token_999", MemoryQueryOptions::default()),
    ];

    let mut search_samples = Vec::with_capacity(50);
    for iter in 0..50 {
        let (q, opts) = &queries[iter % queries.len()];
        let t0 = Instant::now();
        let hits = store.search(q, opts.clone()).await.expect("fts5 search");
        search_samples.push(t0.elapsed());
        if *q == "nonexistent_xyzzy_token_999" {
            assert!(hits.is_empty());
        } else {
            assert!(!hits.is_empty(), "expected FTS5 hits for query {q:?}");
        }
    }
    let search_stats = LatencyStats::from_samples(&search_samples);
    search_stats.report("fts5_memory_search_2500_nodes_5000_edges");

    let mut list_samples = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let rows = store
            .list(MemoryQueryOptions {
                limit: Some(100),
                ..MemoryQueryOptions::default()
            })
            .await
            .expect("memory list");
        list_samples.push(t0.elapsed());
        assert_eq!(rows.len(), 100);
    }
    let list_stats = LatencyStats::from_samples(&list_samples);
    list_stats.report("memory_list_top100_2500_nodes");

    assert!(
        search_stats.p100_ms <= budget_ms(10.0, 150.0),
        "FTS5 search p100 ({:.2}ms) exceeded budget",
        search_stats.p100_ms
    );
    assert!(
        list_stats.p100_ms <= budget_ms(20.0, 150.0),
        "memory list p100 ({:.2}ms) exceeded budget",
        list_stats.p100_ms
    );
}

#[test]
fn scale_5x_execd_workspace_list_and_search_10k_files_p100() {
    let mult = scale_mult();
    let num_dirs = 100usize;
    let files_per_dir = 20 * mult; // 100 files/dir => 10,000 files at 5x
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(ws.join(".git")).expect("mkdir .git");
    std::fs::write(ws.join(".git/config"), "NEEDLE_SECRET_GIT\n").expect("write .git/config");
    std::fs::write(ws.join(".env"), "NEEDLE_SECRET_ENV=1\n").expect("write .env");

    for d in 0..num_dirs {
        let sub = ws.join(format!("pkg_{d:02}"));
        std::fs::create_dir_all(&sub).expect("mkdir pkg");
        if d.is_multiple_of(2) {
            std::fs::write(sub.join(".env.local"), "NEEDLE_SECRET_SUBENV=1\n")
                .expect("write sub .env");
        }
        for f in 0..files_per_dir {
            let content = if (d * files_per_dir + f).is_multiple_of(40) {
                format!("// file {d}/{f}\npub const NEEDLE_MATCH_{d}_{f}: &str = \"ok\";\n")
            } else {
                format!("// file {d}/{f}\npub fn helper_{d}_{f}() -> u64 {{ {f} }}\n")
            };
            std::fs::write(sub.join(format!("mod_{f:03}.rs")), content).expect("write src");
        }
    }

    let mut list_samples = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let (_resolved, entries, truncated) =
            list_contained_dir(&ws, None, 4, true, 500, false).expect("list_contained_dir");
        list_samples.push(t0.elapsed());
        assert_eq!(entries.len(), 500);
        assert!(truncated);
        for e in &entries {
            assert!(!e.path.contains(".env"), "leaked .env in list: {}", e.path);
        }
    }
    let list_stats = LatencyStats::from_samples(&list_samples);
    list_stats.report("execd_list_10k_files_cap500");

    let mut search_samples = Vec::with_capacity(10);
    for _ in 0..10 {
        let t0 = Instant::now();
        let (matches, truncated) =
            search_contained_files(&ws, None, "NEEDLE_", true, None, 200, false)
                .expect("search_contained_files");
        search_samples.push(t0.elapsed());
        assert_eq!(matches.len(), 200);
        assert!(truncated);
        for m in &matches {
            assert!(
                !m.text.contains("NEEDLE_SECRET"),
                "leaked secret match: {:?}",
                m
            );
            assert!(!m.path.contains(".env") && !m.path.contains(".git"));
        }
    }
    let search_stats = LatencyStats::from_samples(&search_samples);
    search_stats.report("execd_search_10k_files_cap200");

    assert!(
        list_stats.p100_ms <= budget_ms(25.0, 1_000.0),
        "execd_list_10k_files p100 ({:.2}ms) exceeded budget",
        list_stats.p100_ms
    );
    assert!(
        search_stats.p100_ms <= budget_ms(600.0, 5_000.0),
        "execd_search_10k_files p100 ({:.2}ms) exceeded budget",
        search_stats.p100_ms
    );
}

#[tokio::test]
async fn scale_5x_open_close_fd_leak_check() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("fd_churn.sqlite");
    bulk_seed_memory(&db_path, 500, 1_000).await;

    // Warm up one cycle so thread-local / allocator FDs settle before baseline.
    {
        let warm = ProjectMemoryStore::open(&db_path).expect("warmup open");
        let _ = warm.search("compaction", MemoryQueryOptions::default()).await;
        warm.close().await.expect("close warmup store");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let baseline_fds = open_fd_count();

    let mut open_samples = Vec::with_capacity(25);
    for _ in 0..25 {
        let t0 = Instant::now();
        let store = ProjectMemoryStore::open(&db_path).expect("open store");
        let hits = store
            .search("compaction", MemoryQueryOptions::default())
            .await
            .expect("search");
        assert!(!hits.is_empty());
        store.close().await.expect("close store");
        open_samples.push(t0.elapsed());
    }
    // Give worker threads a moment to exit and close SQLite handles.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_fds = open_fd_count();

    let open_stats = LatencyStats::from_samples(&open_samples);
    open_stats.report("memory_store_open_search_close_25x");
    eprintln!("[scale] fd_churn: before={baseline_fds:?} after={after_fds:?}");

    if let (Some(before), Some(after)) = (baseline_fds, after_fds) {
        assert!(
            after <= before + 8,
            "FD leak detected across 25 open/close cycles: before={before} after={after}"
        );
    }
}

#[tokio::test]
async fn scale_50k_c1_records_fts5_latency_and_pinned_retention() {
    use c1_cored::records::{
        ProjectRecordsStore, RecordQueryOptions, RecordRetentionPolicy, RecordUpsertInput,
    };
    use serde_json::json;

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("records_50k.sqlite");
    let store = ProjectRecordsStore::open_lazy(&db_path, false).expect("open records store");
    store.ensure_schema().await.expect("ensure schema");

    // Seed 50,000 structured records across 10 feeds (5,000 per feed) + 25 pinned records!
    let high_cap_policy = RecordRetentionPolicy {
        max_unpinned_per_feed: 10_000,
        max_age_ms: 365 * 24 * 60 * 60 * 1_000,
    };

    for feed_idx in 0..10 {
        let collection = format!("feed_{feed_idx}");
        let mut batch = Vec::with_capacity(5_005);
        for i in 0..5_000 {
            let is_needle = feed_idx == 7 && (i == 42 || i == 4_242);
            batch.push(RecordUpsertInput {
                module_id: format!("mod_{}", feed_idx % 3),
                collection: collection.clone(),
                external_id: format!("item-{feed_idx}-{i}"),
                title: if is_needle {
                    format!("ZeroCopyPipeNeedle {i}")
                } else {
                    format!("Curated post {feed_idx}:{i}")
                },
                body: if is_needle {
                    "Sub-millisecond cross-source FTS5 curation in C1".to_owned()
                } else {
                    format!("Synthetic body payload {i} for feed {feed_idx} systems engineering")
                },
                author: format!("user_{}", i % 200),
                url: Some(format!("https://example.com/{feed_idx}/{i}")),
                attributes: json!({ "score": i % 100 }),
                media: Vec::new(),
                pinned: Some(false),
                published_at_ms: Some(1_700_000_000_000 + (i as u64)),
            });
        }
        if feed_idx < 5 {
            for p in 0..5 {
                batch.push(RecordUpsertInput {
                    module_id: format!("mod_{}", feed_idx % 3),
                    collection: collection.clone(),
                    external_id: format!("pinned-{feed_idx}-{p}"),
                    title: format!("Pinned Anchor {feed_idx}:{p}"),
                    body: "Permanent operator-starred reference item".to_owned(),
                    author: "operator".to_owned(),
                    url: None,
                    attributes: json!({ "starred": true }),
                    media: Vec::new(),
                    pinned: Some(true),
                    published_at_ms: Some(1_000),
                });
            }
        }
        store
            .upsert_batch(batch, None, high_cap_policy, Some(10_000))
            .await
            .expect("bulk upsert 5k records");
    }

    // Benchmark 30 cross-module FTS5 queries across all 50,025 rows!
    let mut query_samples = Vec::with_capacity(30);
    for _ in 0..30 {
        let t0 = Instant::now();
        let hits = store
            .search("ZeroCopyPipeNeedle", RecordQueryOptions::default())
            .await
            .expect("fts5 search");
        assert_eq!(hits.len(), 2);
        query_samples.push(t0.elapsed());
    }
    let stats = LatencyStats::from_samples(&query_samples);
    stats.report("c1_records_fts5_50k_cross_module");
    assert!(
        stats.p95_ms <= budget_ms(2.0, 25.0),
        "50k c1_records FTS5 p95 ({:.2}ms) exceeded budget",
        stats.p95_ms
    );

    // Prune `feed_0` down to 100 unpinned items and verify all 5 `pinned = 1` anchors survive!
    let pruned = store
        .prune(
            "mod_0",
            "feed_0",
            RecordRetentionPolicy {
                max_unpinned_per_feed: 100,
                max_age_ms: 1_000,
            },
            50_000,
        )
        .await
        .expect("prune feed_0");
    assert_eq!(pruned, 5_000);
    let surviving_pinned = store
        .list(RecordQueryOptions {
            module_id: Some("mod_0".to_owned()),
            collection: Some("feed_0".to_owned()),
            pinned_only: true,
            limit: Some(50),
        })
        .await
        .expect("list surviving pinned");
    assert_eq!(surviving_pinned.len(), 5);

    store.close().await.expect("close store");
}
