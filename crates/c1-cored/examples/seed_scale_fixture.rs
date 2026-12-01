#![allow(clippy::expect_used, clippy::unwrap_used, clippy::disallowed_methods)]

//! Seeds a deterministic 5x heavy project SQLite fixture for UI & end-to-end scale testing.
//!
//! Usage:
//!   cargo run --release -p c1-cored --example seed_scale_fixture -- \
//!     --data-dir <dir> --project-id <id> [--mult 5]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use c1_cored::authority::project_db_path;
use c1_cored::malleability::{
    StoredChatMeta, StoredTimelineEvent, c1_chats_doc, c1_timeline_doc,
};
use c1_cored::memory::ProjectMemoryStore;
use rpi_ai::{
    Api, AssistantContentBlock, AssistantMessage, Message, StopReason, TextContent, Usage,
    UsageCost, UserContent, UserMessage,
};
use rpi_durable::{
    ASSISTANT_ENTRY, ConversationOwnership, EntryDraft, ROOT_CONVERSATION_ID, Session,
    SessionOptions, SqliteStorage, USER_ENTRY,
};
use rpi_foundation::background_context;
use rusqlite::{Connection, params};

fn parse_args() -> (PathBuf, String, String, usize) {
    let args: Vec<String> = std::env::args().collect();
    let mut data_dir: Option<PathBuf> = None;
    let mut project_id = "scale-5x".to_owned();
    let mut owner_id = "ui-perf-core".to_owned();
    let mut mult = 5usize;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" if i + 1 < args.len() => {
                data_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--project-id" if i + 1 < args.len() => {
                project_id = args[i + 1].clone();
                i += 2;
            }
            "--owner-id" if i + 1 < args.len() => {
                owner_id = args[i + 1].clone();
                i += 2;
            }
            "--mult" if i + 1 < args.len() => {
                mult = args[i + 1].parse::<usize>().expect("valid --mult integer").max(1);
                i += 2;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    let data_dir = data_dir.expect("missing required --data-dir <dir>");
    (data_dir, project_id, owner_id, mult)
}

fn make_user_draft(idx: usize) -> EntryDraft {
    EntryDraft::new(USER_ENTRY.kind).with_model(vec![Message::User(UserMessage {
        content: UserContent::Text(format!(
            "Operator request #{idx}: inspect authority epoch invariants and compaction telemetry."
        )),
        timestamp: 1_700_000_000_000 + (idx as i64) * 1_000,
    })])
}

fn make_assistant_draft(idx: usize) -> EntryDraft {
    EntryDraft::new(ASSISTANT_ENTRY.kind).with_model(vec![Message::Assistant(AssistantMessage {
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
    })])
}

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
                if i.is_multiple_of(25) {
                    ",\"kv-cache\""
                } else {
                    ""
                }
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

#[tokio::main]
async fn main() {
    let (data_dir, project_id, owner_id, mult) = parse_args();
    let num_chats = 50 * mult;
    let per_other = 160usize;
    let total_target = 10_000 * mult;
    let root_messages = total_target - (num_chats - 1) * per_other;
    let mem_nodes = 500 * mult;
    let mem_edges = 1_000 * mult;
    let timeline_events = 200 * mult;

    let db_path = project_db_path(&data_dir, &project_id);
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir project db parent");
    }

    let t0 = Instant::now();
    let bg = background_context();
    let storage = SqliteStorage::open(&db_path)
        .await
        .expect("open SqliteStorage");
    let session = Session::new(storage, SessionOptions::default());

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
                        let draft = if i.is_multiple_of(2) {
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
    let mut created_chat_ids = vec![ROOT_CONVERSATION_ID.to_string()];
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
                        for m in 0..per_other {
                            let global_idx = root_messages + j * per_other + m;
                            let draft = if m.is_multiple_of(2) {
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
            created_chat_ids.push(cid.clone());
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

    let timeline_vec: Vec<StoredTimelineEvent> = (0..timeline_events)
        .map(|t| StoredTimelineEvent {
            event_id: format!("ev-{t:05}"),
            kind: if t.is_multiple_of(3) {
                "milestone"
            } else {
                "checkpoint"
            }
            .to_owned(),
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
    bulk_seed_memory(&db_path, mem_nodes, mem_edges).await;
    let _ = owner_id;

    let root_chat_id = created_chat_ids.first().cloned().unwrap_or_default();
    let newest_chat_ids: Vec<String> = created_chat_ids.iter().rev().take(5).cloned().collect();
    let db_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let summary = serde_json::json!({
        "ok": true,
        "dbPath": db_path.display().to_string(),
        "projectId": project_id,
        "mult": mult,
        "chats": num_chats,
        "totalMessages": total_target,
        "rootMessages": root_messages,
        "memories": mem_nodes,
        "edges": mem_edges,
        "timeline": timeline_events,
        "dbBytes": db_bytes,
        "seedMs": (t0.elapsed().as_secs_f64() * 1_000.0).round(),
        "rootChatId": root_chat_id,
        "newestChatIds": newest_chat_ids,
    });
    println!("{summary}");
}
