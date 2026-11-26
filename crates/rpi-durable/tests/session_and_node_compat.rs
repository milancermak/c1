#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

use rpi_ai::{Message, UserContent, UserMessage};
use rpi_foundation::{DeltaOp, JsonWatchCall, WatchEndKind, background_context};
use rpi_durable::{
    ConversationOwnership, DocDefinition, DocFamilyDefinition, DocumentAddress,
    DocumentForkPolicy, DocumentPoint, DocumentScope, DocumentSemantics,
    EntryDraft, EntryHeadDraft, EntryQuery, EntrySearchQuery, GatedStorage, MemoryStorage,
    ROOT_CONVERSATION_ID, ScanOrder, SearchableDocument, Session, SessionError, SessionOptions,
    SignalDefinition, SignalResult, SignalState, SqliteStorage, Storage, StorageError,
    SubmissionCreate, SubmissionNotify, SubmissionSettlement, SubmissionState, TaskOutcome,
    TaskState, TruncateOptions, TruncatedBy, commit_writes, conversation_lineage, define_doc,
    define_doc_family, define_signal, define_task, format_size, latest_semantics, rank_documents,
    read_signal, rewindable_semantics, sleep_wake, submission_settled_signal, tokenize,
    truncate_head,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedCounterDoc {
    counter: u64,
    workers: Vec<String>,
    banner: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerShardDoc {
    owner: String,
    ticks: u64,
}

async fn run_concurrent_group_commit_suite<S: Storage + Clone>(storage: S) {
    let ctx = background_context();
    let shared_token = define_doc(DocDefinition {
        kind: "test.shared-counter".to_owned(),
        version: 1,
        semantics: DocumentSemantics::Session,
        initial: Box::new(|| SharedCounterDoc {
            counter: 0,
            workers: Vec::new(),
            banner: "start:".to_owned(),
        }),
        migrate: None,
        checkpoint_when: Some(std::sync::Arc::new(|_val, _ops, info| {
            info.deltas_since_base >= 100
        })),
    })
    .unwrap();

    let shard_family = define_doc_family(DocFamilyDefinition {
        kind: "test.worker-shard".to_owned(),
        version: 1,
        semantics: latest_semantics(DocumentForkPolicy::Initial),
        initial: Box::new(|seed: &String| WorkerShardDoc {
            owner: seed.clone(),
            ticks: 0,
        }),
        migrate: None,
        checkpoint_when: None,
    })
    .unwrap();

    let worker_task_spec = define_task(
        "test.worker-task",
        1,
        |input: &u64| json!({ "phase": "queued", "worker": input }),
    );

    let session = Session::new(storage.clone(), SessionOptions::default());

    // Initialize root conversation + initial shared doc so baseline exists
    session
        .commit(
            |tx| {
                let shared_tok = shared_token.clone();
                async move {
                    tx.create_root_conversation().await?;
                    let mut guard = tx.session_doc(&shared_tok).await?;
                    guard.banner.push_str("ready");
                    Ok(())
                }
            },
            &ctx,
        )
        .await
        .unwrap();

    // Spawn 16 concurrent transactions:
    // - 10 overlapping transactions mutating `SharedCounterDoc` simultaneously
    // - 6 disjoint transactions mutating per-worker family shards + appending entries + creating tasks
    let mut handles = Vec::new();
    for i in 0..10u64 {
        let sess = session.clone();
        let tok = shared_token.clone();
        let c = ctx.clone();
        handles.push(tokio::spawn(async move {
            sess.commit(
                |tx| {
                    let tok = tok.clone();
                    async move {
                        let mut doc = tx.session_doc(&tok).await?;
                        doc.counter += 1;
                        doc.workers.push(format!("w-{i}"));
                        doc.banner.push_str(&format!("|{i}"));
                        Ok(())
                    }
                },
                &c,
            )
            .await
            .unwrap();
        }));
    }

    for j in 0..6u64 {
        let sess = session.clone();
        let fam = shard_family.clone();
        let tspec = worker_task_spec.clone();
        let c = ctx.clone();
        handles.push(tokio::spawn(async move {
            sess.commit(
                |tx| {
                    let fam = fam.clone();
                    let tspec = tspec.clone();
                    let seed = format!("owner-{j}");
                    async move {
                        let mut shard = tx
                            .conversation_doc_family(
                                &fam,
                                ROOT_CONVERSATION_ID,
                                format!("shard-{j}"),
                                &seed,
                            )
                            .await?;
                        shard.ticks += 10 + j;
                        drop(shard);

                        tx.append_entry(
                            ROOT_CONVERSATION_ID,
                            EntryDraft::new("pi.user")
                                .with_data(json!({ "shard": j, "note": "disjoint write" })),
                        )
                        .await?;
                        tx.create_task(
                            &tspec,
                            j,
                            rpi_durable::TaskOptions::conversation_owned(ROOT_CONVERSATION_ID),
                        )
                        .await?;
                        Ok(())
                    }
                },
                &c,
            )
            .await
            .unwrap();
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    // Verify zero lost updates across all 10 overlapping transactions!
    let final_shared = session
        .snapshot_session(&shared_token, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_shared.counter, 10);
    assert_eq!(final_shared.workers.len(), 10);
    for i in 0..10u64 {
        let tag = format!("w-{i}");
        assert!(
            final_shared.workers.contains(&tag),
            "missing worker update {tag}"
        );
    }

    // Verify all 6 disjoint family documents, entries, and tasks landed cleanly!
    for j in 0..6u64 {
        let shard = session
            .snapshot_conversation_family(
                &shard_family,
                ROOT_CONVERSATION_ID,
                format!("shard-{j}"),
                &ctx,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shard.owner, format!("owner-{j}"));
        assert_eq!(shard.ticks, 10 + j);
    }

    // Verify minimal delta generation: `SharedCounterDoc` stored 11 delta revisions on top of its base!
    let shared_rec = storage
        .find_document(
            &DocumentAddress {
                kind: "test.shared-counter".to_owned(),
                scope: DocumentScope::Session,
                key: None,
            },
            DocumentPoint::Current,
            &ctx,
        )
        .await
        .unwrap()
        .unwrap();
    let raw_stored = storage
        .document(shared_rec.id, DocumentPoint::Current, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        raw_stored.deltas_since_base, 10,
        "10 overlapping mutations must persist 10 minimal Chord delta batches (not full base snapshots)"
    );
    assert_eq!(
        serde_json::from_value::<SharedCounterDoc>(serde_json::Value::Object(raw_stored.value))
            .unwrap(),
        final_shared
    );

    // Verify CachedStorage coherence & Writer group-commit stats!
    let stats = session.stats();
    assert!(
        stats.writer.committed_batches >= 17,
        "expected at least 17 committed batches, got {:?}",
        stats
    );
    assert!(
        stats.writer.storage_commits < stats.writer.committed_batches,
        "expected group-commit coalescing (storage_commits {} < committed_batches {})",
        stats.writer.storage_commits,
        stats.writer.committed_batches
    );
    let cache_sizes = session.cached_storage_sizes().await.unwrap();
    assert!(cache_sizes.conversations >= 1);
    assert_eq!(cache_sizes.live_tasks, 6);

    session.close(&ctx).await.unwrap();
}

#[tokio::test]
async fn session_concurrent_group_commit_memory() {
    run_concurrent_group_commit_suite(MemoryStorage::new()).await;
}

#[tokio::test]
async fn session_concurrent_group_commit_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("concurrent.sqlite");
    let sqlite = SqliteStorage::open(&db_path).await.unwrap();
    run_concurrent_group_commit_suite(sqlite).await;

    // Reopen cold `SqliteStorage` and verify durability after close!
    let ctx = background_context();
    let reopened = SqliteStorage::open(&db_path).await.unwrap();
    let entries = reopened
        .scan_entries(&EntryQuery::new(ROOT_CONVERSATION_ID), 20, None, &ctx)
        .await
        .unwrap();
    assert_eq!(entries.items.len(), 6);
    reopened.close(&ctx).await.unwrap();
}

#[tokio::test]
async fn session_features_read_after_write_watches_forks_and_submission_settlement() {
    let ctx = background_context();
    let storage = MemoryStorage::new();
    let session = Session::new(storage.clone(), SessionOptions::default());

    let notes_doc = define_doc(DocDefinition {
        kind: "conv.notes".to_owned(),
        version: 1,
        semantics: rewindable_semantics(DocumentForkPolicy::AsOf),
        initial: Box::new(|| SharedCounterDoc {
            counter: 1,
            workers: vec!["root".to_owned()],
            banner: "v1".to_owned(),
        }),
        migrate: None,
        checkpoint_when: None,
    })
    .unwrap();

    let task_doc = define_doc(DocDefinition {
        kind: "task.scratch".to_owned(),
        version: 1,
        semantics: DocumentSemantics::Task,
        initial: Box::new(|| WorkerShardDoc {
            owner: "task".to_owned(),
            ticks: 1,
        }),
        migrate: None,
        checkpoint_when: None,
    })
    .unwrap();

    let task_spec = define_task("runner", 1, |(): &()| json!({ "phase": "run" }));
    let mut commit_rx = session.observe_commits().unwrap();

    // 1. ReadAfterWrite enforcement
    let raw_err = session
        .commit(
            |tx| async move {
                tx.create_root_conversation().await?;
                // Table read after table write must fail with ReadAfterWrite!
                let _ = tx.conversation(ROOT_CONVERSATION_ID).await?;
                Ok(())
            },
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(matches!(raw_err, SessionError::ReadAfterWrite(_)));

    // 2. Create root, notes doc, entry, task + task doc, and queued submission with `notify`
    let (e1_id, worker_task_id, sub_id) = session
        .commit(
            |tx| {
                let notes_doc = notes_doc.clone();
                let task_doc = task_doc.clone();
                let task_spec = task_spec.clone();
                async move {
                    tx.create_root_conversation().await?;
                    let mut notes = tx.conversation_doc(&notes_doc, ROOT_CONVERSATION_ID).await?;
                    notes.banner = "before-fork".to_owned();
                    let ops = notes.flush()?;
                    assert_eq!(
                        ops,
                        vec![DeltaOp::Set {
                            path: vec![rpi_foundation::PathSegment::from("banner")],
                            value: json!("before-fork")
                        }]
                    );

                    let e1 = tx
                        .append_entry(
                            ROOT_CONVERSATION_ID,
                            EntryDraft::new("pi.user")
                                .with_head(EntryHeadDraft::SelfEntry)
                                .with_data(json!({ "msg": "fork point" })),
                        )
                        .await?;

                    let tid = tx
                        .create_task(
                            &task_spec,
                            (),
                            rpi_durable::TaskOptions::conversation_owned(ROOT_CONVERSATION_ID),
                        )
                        .await?;
                    let mut tdoc = tx.task_doc(&task_doc, tid).await?;
                    tdoc.ticks = 7;
                    drop(tdoc);

                    let sub = tx
                        .create_submission(SubmissionCreate {
                            trace: None,
                            conversation_id: ROOT_CONVERSATION_ID,
                            request_id: Some("req-notify".to_owned()),
                            notify: Some(SubmissionNotify {
                                task_id: tid,
                                key: "sub-done".to_owned(),
                            }),
                            state: SubmissionState::InputQueued,
                        })
                        .await?;

                    Ok((e1.id, tid, sub.id))
                }
            },
            &ctx,
        )
        .await
        .unwrap();

    // Attach watch to task_doc before task becomes terminal!
    let task_watch = session
        .watch_task_doc(&task_doc, worker_task_id, &ctx)
        .await
        .unwrap()
        .unwrap();
    let (watch_events_tx, mut watch_events_rx) = tokio::sync::mpsc::unbounded_channel();
    task_watch
        .start(Box::new(move |call, _ctx| {
            let tx = watch_events_tx.clone();
            Box::pin(async move {
                let _ = tx.send(call);
                Ok(())
            })
        }))
        .await
        .unwrap();

    // Verify upstream invariant: mutating a fork source document in the fork transaction is rejected!
    let fork_source_err = session
        .commit(
            |tx| {
                let notes_doc = notes_doc.clone();
                async move {
                    let mut notes = tx.conversation_doc(&notes_doc, ROOT_CONVERSATION_ID).await?;
                    notes.counter = 99;
                    drop(notes);
                    tx.fork_conversation(
                        ROOT_CONVERSATION_ID,
                        e1_id,
                        ConversationOwnership::Ownerless,
                    )
                    .await?;
                    Ok(())
                }
            },
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(
        fork_source_err
            .to_string()
            .contains("Cannot change fork source document"),
        "expected fork source write rejection, got {fork_source_err}"
    );

    // Commit 1: Mutate notes AFTER fork point, append e2, and place & settle submission!
    session
        .commit(
            |tx| {
                let notes_doc = notes_doc.clone();
                async move {
                    let mut notes = tx.conversation_doc(&notes_doc, ROOT_CONVERSATION_ID).await?;
                    notes.counter = 99;
                    notes.banner = "after-fork-on-root".to_owned();
                    drop(notes);

                    let e2 = tx
                        .append_entry(ROOT_CONVERSATION_ID, EntryDraft::new("pi.assistant"))
                        .await?;
                    tx.place_submission(sub_id, e1_id).await?;
                    tx.settle_submission(sub_id, SubmissionSettlement::Done { answer: e2.id })
                        .await?;
                    Ok(())
                }
            },
            &ctx,
        )
        .await
        .unwrap();

    // Commit 2: Fork at historical `e1_id` AFTER root's notes already advanced to counter=99!
    let child_conv_id = session
        .commit(
            |tx| async move {
                let child = tx
                    .fork_conversation(
                        ROOT_CONVERSATION_ID,
                        e1_id,
                        ConversationOwnership::Ownerless,
                    )
                    .await?;
                Ok(child.id)
            },
            &ctx,
        )
        .await
        .unwrap();

    // Verify `SubmissionSettled` signal was automatically delivered to `worker_task_id`!
    let task_after_sub = storage.task(worker_task_id, &ctx).await.unwrap().unwrap();
    let settled_sig = read_signal(
        task_after_sub.memos.as_ref(),
        submission_settled_signal(),
        "sub-done",
    )
    .unwrap()
    .unwrap();
    match settled_sig {
        SignalState::Value(sub_rec) => assert_eq!(sub_rec.id, sub_id),
        SignalState::Expired => assert_eq!(sub_id, -1, "expected delivered SubmissionSettled"),
    }

    // Verify `snapshot_as_of` and forked `asOf` document copy preserved `"before-fork"`!
    let as_of = session
        .snapshot_as_of(&notes_doc, ROOT_CONVERSATION_ID, e1_id, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(as_of.banner, "before-fork");
    assert_eq!(as_of.counter, 1);

    let child_notes = session
        .snapshot_conversation(&notes_doc, child_conv_id, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(child_notes.banner, "before-fork");
    assert_eq!(child_notes.counter, 1);

    // Transition `worker_task_id` to `terminal` -> automatically retires `task.scratch` and ends `task_watch`!
    session
        .commit(
            |tx| async move {
                let mut cur = tx.task(worker_task_id).await?.unwrap();
                cur.memos = None;
                cur.state = TaskState::Terminal {
                    outcome: TaskOutcome::Completed {
                        result: json!("finished"),
                    },
                };
                tx.set_task(cur).await?;
                Ok(())
            },
            &ctx,
        )
        .await
        .unwrap();

    let retired_call = watch_events_rx.recv().await.unwrap();
    assert!(matches!(
        retired_call,
        JsonWatchCall::Value { retired: true, .. }
    ));
    let watch_end = task_watch.closed().await;
    assert_eq!(watch_end.kind, WatchEndKind::Ended);
    assert_eq!(
        session
            .snapshot_task(&task_doc, worker_task_id, &ctx)
            .await
            .unwrap(),
        None
    );

    // Verify commit publications arrived in sequence order
    let pub1 = commit_rx.recv().await.unwrap();
    let pub2 = commit_rx.recv().await.unwrap();
    assert!(pub2.seq > pub1.seq);

    // Read-only session rejects writes
    let ro_session = Session::new(
        storage.clone(),
        SessionOptions {
            read_only: true,
            ..Default::default()
        },
    );
    let ro_err = ro_session
        .commit(
            |tx| async move {
                tx.append_entry(ROOT_CONVERSATION_ID, EntryDraft::new("pi.user"))
                    .await?;
                Ok(())
            },
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(matches!(ro_err, SessionError::ReadOnly(_)));

    session.close(&ctx).await.unwrap();
}

#[tokio::test]
async fn gated_storage_fences_in_flight_and_subsequent_operations_cleanly() {
    let ctx = background_context();
    let sqlite = SqliteStorage::open_in_memory().await.unwrap();
    let gated = GatedStorage::new(sqlite);
    let mut fence_watch = gated.watch_fenced();

    assert!(!gated.is_fenced());
    commit_writes(
        &gated,
        vec![rpi_durable::StorageWrite::Conversation(
            rpi_durable::ConversationRecord::root(ROOT_CONVERSATION_ID),
        )],
        &ctx,
    )
    .await
    .unwrap();

    gated.fence();
    assert!(gated.is_fenced());
    fence_watch.changed().await.unwrap();
    assert!(*fence_watch.borrow());

    assert!(matches!(
        gated.mint_id().await,
        Err(StorageError::Fenced(_))
    ));
    assert!(matches!(
        gated.conversation(ROOT_CONVERSATION_ID, &ctx).await,
        Err(StorageError::Fenced(_))
    ));
    assert!(matches!(
        commit_writes(
            &gated,
            vec![rpi_durable::StorageWrite::Entry(
                rpi_durable::EntryRecord::basic(2, ROOT_CONVERSATION_ID, "pi.user")
            )],
            &ctx
        )
        .await,
        Err(StorageError::Fenced(_))
    ));

    // Unfencing restores access without data loss
    gated.unfence();
    assert!(!gated.is_fenced());
    assert!(
        gated
            .conversation(ROOT_CONVERSATION_ID, &ctx)
            .await
            .unwrap()
            .is_some()
    );

    // Close still works cleanly even when fenced!
    gated.fence();
    gated.close(&ctx).await.unwrap();
}

#[test]
fn search_and_truncate_helpers_match_upstream_semantics() {
    assert_eq!(
        tokenize("getHTTPResponseIssues_v2 in the Window"),
        vec!["get", "http", "response", "issue", "v2", "window"]
    );
    let docs = vec![
        SearchableDocument::new("window", "manage a window"),
        SearchableDocument::new(
            "mcp__peekaboo__screenshot",
            "take a screenshot of a window",
        )
        .with_namespace("desktop tools"),
        SearchableDocument::new("mcp__peekaboo__app", "inspect running application"),
    ];
    assert_eq!(
        rank_documents("screenshot window", &docs, 2),
        vec!["mcp__peekaboo__screenshot", "window"]
    );
    assert_eq!(
        rank_documents("peekaboo__app", &docs, 1),
        vec!["mcp__peekaboo__app"]
    );

    assert_eq!(format_size(512), "512B");
    assert_eq!(format_size(2048), "2.0KB");
    let text = "line1\nline2\nline3\nline4\n";
    let res = truncate_head(
        text,
        TruncateOptions {
            max_lines: Some(2),
            max_bytes: Some(1024),
        },
    );
    assert!(res.truncated);
    assert_eq!(res.truncated_by, Some(TruncatedBy::Lines));
    assert_eq!(res.content, "line1\nline2");
    assert_eq!(res.total_lines, 4);
    assert_eq!(res.output_lines, 2);
}

// ─── Live Bidirectional Node (`@earendil-works/pi-durable@1.6.0`) ↔ Rust `project.sqlite` Test ───

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompatConfigDoc {
    title: String,
    revisions: u64,
    items: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompatNotesDoc {
    summary: String,
    step: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompatFileDoc {
    path: String,
    lines: u64,
}

fn resolve_upstream_pkg_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("PI_UPSTREAM_PKG_DIR") {
        return std::path::PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scratch/pi-upstream")
}

fn run_node_script(script: &str, db_path: &Path) -> String {
    let upstream_dir = resolve_upstream_pkg_dir();
    let output = Command::new("node")
        .current_dir(&upstream_dir)
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .arg(db_path.as_os_str())
        .output()
        .expect("failed to execute node");
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "node subprocess failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        );
    }
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn live_bidirectional_node_and_rust_project_sqlite_parity() {
    if !resolve_upstream_pkg_dir()
        .join("node_modules/@earendil-works/pi-durable/dist/index.js")
        .exists()
    {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("project.sqlite");

    // ── Phase 1: Node `@earendil-works/pi-durable@1.6.0` initializes `project.sqlite` ──
    let node_phase1_script = r#"
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { bool, obj, str } from "@earendil-works/pi-schema";
import {
    AssistantEntry,
    ROOT_CONVERSATION_ID,
    UserEntry,
    createSession,
    defineDoc,
    defineDocFamily,
    defineSignal,
    defineTask,
} from "@earendil-works/pi-durable";
import { openNodeSqliteStorage } from "@earendil-works/pi-durable/storage/sqlite/node";

const dbPath = process.argv[1];
const storage = await openNodeSqliteStorage(dbPath);
const ctx = BACKGROUND_CONTEXT;

// Bootstrap ROOT_CONVERSATION_ID (1) just like Harness does
await storage.commit([[{ type: "conversation", value: { id: ROOT_CONVERSATION_ID } }]], () => {}, ctx);

const session = createSession(storage, { now: () => 1700000000000 });

const ConfigDoc = defineDoc({
    kind: "compat.config",
    scope: "session",
    version: 1,
    initial: () => ({ title: "node-v0", revisions: 0, items: ["alpha"] }),
    checkpointWhen: () => false,
});

const NotesDoc = defineDoc({
    kind: "compat.notes",
    scope: "conversation",
    history: "rewindable",
    fork: "asOf",
    version: 1,
    initial: () => ({ summary: "root-initial", step: 0 }),
    checkpointWhen: () => false,
});

const FilesFamily = defineDocFamily({
    kind: "compat.files",
    scope: "conversation",
    history: "latest",
    fork: "current",
    family: true,
    version: 1,
    initial: (seed) => ({ path: seed, lines: 42 }),
    checkpointWhen: () => false,
});

const ApprovalSig = defineSignal({
    name: "compat.approval",
    version: 1,
    schema: obj({ approved: bool(), actor: str() }),
});

const DemoTask = defineTask({
    name: "compat.worker",
    version: 1,
    initial: (input) => ({ phase: "work", tag: input.tag }),
    phases: { work: async () => {} },
    abort: async () => {},
});

// Commit 1: Create initial docs, user entry, task, and submission
const step1 = await session.commit(async (tx) => {
    const cfg = await tx.doc(ConfigDoc);
    cfg.title = "node-v1";
    cfg.revisions = 1;

    const notes = await tx.doc(NotesDoc, ROOT_CONVERSATION_ID);
    notes.summary = "at-fork-point";
    notes.step = 1;

    const readme = await tx.doc(FilesFamily, ROOT_CONVERSATION_ID, "README.md", "README.md");
    readme.lines = 100;

    const eUser = await tx.appendEntry(ROOT_CONVERSATION_ID, {
        kind: UserEntry.kind,
        head: "self",
        model: [{ role: "user", content: "implement durable sqlite engine", timestamp: 1700000000001 }],
        data: { searchable: "nebula hyperdrive specification" },
    });

    const taskA = await tx.createTask(DemoTask, { tag: "from-node-pending" }, {
        ownership: { kind: "conversation" },
        conversationId: ROOT_CONVERSATION_ID,
    });
    const taskSignalTarget = await tx.createTask(DemoTask, { tag: "awaiting-rust-signal" }, {
        ownership: { kind: "conversation" },
        conversationId: ROOT_CONVERSATION_ID,
    });

    const sub = await tx.createSubmission({
        conversationId: ROOT_CONVERSATION_ID,
        requestId: "node-req-1",
        type: "input",
        status: "placed",
        entry: eUser.id,
    });

    return { forkEntryId: eUser.id, taskA, taskSignalTarget, subId: sub.id };
}, ctx);

// Commit 2: Mutate ConfigDoc (generates Chord delta #1 in Node!) + deliver signal to taskA
await session.commit(async (tx) => {
    const delivered = await tx.signal(step1.taskA, ApprovalSig, "gate-1", {
        approved: true,
        actor: "node-operator",
    });
    if (delivered !== "delivered") throw new Error(`Expected delivered, got ${delivered}`);

    const cfg = await tx.doc(ConfigDoc);
    cfg.title = "node-v1-extended";
    cfg.revisions = 2;
    cfg.items.push("beta");
}, ctx);

// Commit 3: Mutate NotesDoc on root AFTER forkEntryId, append post-fork entry, settle submission, and fork!
const step3 = await session.commit(async (tx) => {
    const notes = await tx.doc(NotesDoc, ROOT_CONVERSATION_ID);
    notes.summary = "root-post-fork";
    notes.step = 2;

    const eAsst = await tx.appendEntry(ROOT_CONVERSATION_ID, {
        kind: AssistantEntry.kind,
        data: { searchable: "postfork exclusive supernova" },
    });
    tx.settleSubmission(step1.subId, { status: "done", answer: eAsst.id });

    const cfg = await tx.doc(ConfigDoc);
    cfg.revisions = 3;
    cfg.items.push("gamma");

    return { postForkEntryId: eAsst.id };
}, ctx);

// Commit 4: Fork conversation at `forkEntryId` and append child entry
const step4 = await session.commit(async (tx) => {
    const child = await tx.forkConversation(ROOT_CONVERSATION_ID, step1.forkEntryId, {
        ownership: { kind: "ownerless" },
    });
    const childEntry = await tx.appendEntry(child.id, {
        kind: UserEntry.kind,
        data: { searchable: "child branch warp core" },
    });
    return { childConvId: child.id, childEntryId: childEntry.id };
}, ctx);

// Park `taskSignalTarget` in `sleeping` status waiting on `compat.approval` / `"rust-gate"`
const targetRec = await storage.task(step1.taskSignalTarget, ctx);
await storage.commit([[{
    type: "task",
    value: {
        ...targetRec,
        state: {
            status: "sleeping",
            checkpoint: { phase: "work", tag: "awaiting-rust-signal" },
            until: 1900000000000,
            signals: [{ signal: "compat.approval", key: "rust-gate" }],
        },
    },
}]], () => {}, ctx);

await session.close(ctx);
process.stdout.write(JSON.stringify({ ...step1, ...step3, ...step4 }));
"#;

    let manifest_raw = run_node_script(node_phase1_script, &db_path);
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    let fork_entry_id = manifest["forkEntryId"].as_i64().unwrap();
    let post_fork_entry_id = manifest["postForkEntryId"].as_i64().unwrap();
    let child_conv_id = manifest["childConvId"].as_i64().unwrap();
    let child_entry_id = manifest["childEntryId"].as_i64().unwrap();
    let task_a_id = manifest["taskA"].as_i64().unwrap();
    let task_sig_target_id = manifest["taskSignalTarget"].as_i64().unwrap();
    let node_sub_id = manifest["subId"].as_i64().unwrap();

    // ── Phase 2: Open Node's `project.sqlite` in Rust `SqliteStorage` + `Session`, verify all state, and mutate! ──
    let ctx = background_context();
    let config_doc = define_doc(DocDefinition {
        kind: "compat.config".to_owned(),
        version: 1,
        semantics: DocumentSemantics::Session,
        initial: Box::new(|| CompatConfigDoc {
            title: String::new(),
            revisions: 0,
            items: Vec::new(),
        }),
        migrate: None,
        checkpoint_when: Some(std::sync::Arc::new(|_, _, _| false)),
    })
    .unwrap();

    let notes_doc = define_doc(DocDefinition {
        kind: "compat.notes".to_owned(),
        version: 1,
        semantics: rewindable_semantics(DocumentForkPolicy::AsOf),
        initial: Box::new(|| CompatNotesDoc {
            summary: String::new(),
            step: 0,
        }),
        migrate: None,
        checkpoint_when: Some(std::sync::Arc::new(|_, _, _| false)),
    })
    .unwrap();

    let files_family = define_doc_family(DocFamilyDefinition {
        kind: "compat.files".to_owned(),
        version: 1,
        semantics: latest_semantics(DocumentForkPolicy::Current),
        initial: Box::new(|seed: &String| CompatFileDoc {
            path: seed.clone(),
            lines: 0,
        }),
        migrate: None,
        checkpoint_when: Some(std::sync::Arc::new(|_, _, _| false)),
    })
    .unwrap();

    let approval_sig: rpi_durable::SignalToken<serde_json::Value> =
        define_signal(SignalDefinition {
            name: "compat.approval".to_owned(),
            version: 1,
            schema: rpi_schema::obj_open([
                ("approved", rpi_schema::req(rpi_schema::bool_schema())),
                ("actor", rpi_schema::req(rpi_schema::str_schema())),
            ]),
            migrate: None,
        })
        .unwrap();

    let rust_task_spec = define_task(
        "compat.worker",
        1,
        |tag: &String| json!({ "phase": "work", "tag": tag }),
    );

    let (grandchild_conv_id, rust_entry_id, rust_task_id, rust_sub_id) = {
        let sqlite = SqliteStorage::open(&db_path).await.unwrap();

        // Check raw delta count on `compat.config` written by Node (1 base + 2 deltas => deltas_since_base == 2!)
        let cfg_rec = sqlite
            .find_document(
                &DocumentAddress {
                    kind: "compat.config".to_owned(),
                    scope: DocumentScope::Session,
                    key: None,
                },
                DocumentPoint::Current,
                &ctx,
            )
            .await
            .unwrap()
            .unwrap();
        let cfg_stored = sqlite
            .document(cfg_rec.id, DocumentPoint::Current, &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cfg_stored.deltas_since_base, 2);

        let session = Session::new(sqlite.clone(), SessionOptions::default());

        // Verify ConfigDoc reconstructed across Node's base + 2 Chord deltas (including string append & array splice)!
        let cfg = session
            .snapshot_session(&config_doc, &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            cfg,
            CompatConfigDoc {
                title: "node-v1-extended".to_owned(),
                revisions: 3,
                items: vec!["alpha".to_owned(), "beta".to_owned(), "gamma".to_owned()],
            }
        );

        // Verify root NotesDoc, historical `snapshot_as_of`, and child fork's copied `asOf` NotesDoc & `current` FilesFamily!
        let root_notes = session
            .snapshot_conversation(&notes_doc, ROOT_CONVERSATION_ID, &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            root_notes,
            CompatNotesDoc {
                summary: "root-post-fork".to_owned(),
                step: 2,
            }
        );

        let as_of_notes = session
            .snapshot_as_of(&notes_doc, ROOT_CONVERSATION_ID, fork_entry_id, &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            as_of_notes,
            CompatNotesDoc {
                summary: "at-fork-point".to_owned(),
                step: 1,
            }
        );

        let child_notes = session
            .snapshot_conversation(&notes_doc, child_conv_id, &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(child_notes, as_of_notes);

        let child_readme = session
            .snapshot_conversation_family(&files_family, child_conv_id, "README.md", &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            child_readme,
            CompatFileDoc {
                path: "README.md".to_owned(),
                lines: 100,
            }
        );

        // Verify fork lineage, entries, head marker, tasks, signals, submissions, and search!
        let lineage = conversation_lineage(&sqlite, child_conv_id, &ctx)
            .await
            .unwrap();
        assert_eq!(lineage.len(), 2);
        assert_eq!(lineage[0].conversation.id, ROOT_CONVERSATION_ID);
        assert_eq!(lineage[0].max_entry_id, Some(fork_entry_id));
        assert_eq!(lineage[1].conversation.id, child_conv_id);

        let child_entries = sqlite
            .scan_entries(
                &EntryQuery {
                    conversation_id: child_conv_id,
                    min_entry_id: None,
                    max_entry_id: None,
                    order: Some(ScanOrder::Ascending),
                },
                10,
                None,
                &ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            child_entries.items.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![fork_entry_id, child_entry_id]
        );
        assert_eq!(
            sqlite
                .visible_entry(child_conv_id, post_fork_entry_id, &ctx)
                .await
                .unwrap(),
            None
        );

        // Search entries on child conversation finds root's pre-fork "nebula" & child's "warp", NOT root's post-fork "supernova"!
        let hits_nebula = sqlite
            .search_entries(&EntrySearchQuery::new(child_conv_id, "nebula"), 5, &ctx)
            .await
            .unwrap();
        assert_eq!(hits_nebula.len(), 1);
        assert_eq!(hits_nebula[0].entry.id, fork_entry_id);

        let hits_supernova_child = sqlite
            .search_entries(&EntrySearchQuery::new(child_conv_id, "supernova"), 5, &ctx)
            .await
            .unwrap();
        assert!(hits_supernova_child.is_empty());

        // Verify Node's signal memo on `task_a_id` and Node's settled submission!
        let task_a = sqlite.task(task_a_id, &ctx).await.unwrap().unwrap();
        assert_eq!(
            read_signal(task_a.memos.as_ref(), &approval_sig, "gate-1").unwrap(),
            Some(SignalState::Value(
                json!({ "approved": true, "actor": "node-operator" })
            ))
        );
        let node_sub = sqlite
            .submission_by_request(ROOT_CONVERSATION_ID, "node-req-1", &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(node_sub.id, node_sub_id);
        assert_eq!(
            node_sub.state,
            SubmissionState::InputDone {
                entry: fork_entry_id,
                answer: post_fork_entry_id,
            }
        );

        // Now commit Rust mutations (`DocGuard` deltas, new family doc, entries, task signal, new task & submission),
        // followed by a grandchild fork at `child_entry_id` AFTER `child_conv_id`'s NotesDoc mutated to step=10!
        let (rust_entry_id, rust_tid, rust_sub_id) = session
            .commit(
                |tx| {
                    let config_doc = config_doc.clone();
                    let notes_doc = notes_doc.clone();
                    let files_family = files_family.clone();
                    let approval_sig = approval_sig.clone();
                    let rust_task_spec = rust_task_spec.clone();
                    async move {
                        let sig_res = tx
                            .signal(
                                task_sig_target_id,
                                &approval_sig,
                                "rust-gate",
                                json!({ "approved": true, "actor": "rust-session" }),
                            )
                            .await?;
                        assert_eq!(sig_res, SignalResult::Delivered);

                        let mut cfg = tx.session_doc(&config_doc).await?;
                        cfg.title.push_str("+rust");
                        cfg.revisions += 1;
                        cfg.items.push("delta-from-rust".to_owned());
                        drop(cfg);

                        let mut c_notes = tx.conversation_doc(&notes_doc, child_conv_id).await?;
                        c_notes.summary = "mutated-in-rust".to_owned();
                        c_notes.step = 10;
                        drop(c_notes);

                        let cargo_seed = "Cargo.toml".to_owned();
                        let mut cargo_doc = tx
                            .conversation_doc_family(
                                &files_family,
                                child_conv_id,
                                "Cargo.toml",
                                &cargo_seed,
                            )
                            .await?;
                        cargo_doc.lines = 30;
                        drop(cargo_doc);

                        let rust_entry = tx
                            .append_entry(
                                child_conv_id,
                                EntryDraft::new("pi.user")
                                    .with_model(vec![Message::User(UserMessage {
                                        content: UserContent::from("hello from rust"),
                                        timestamp: 1_700_000_050_000,
                                    })])
                                    .with_data(json!({ "origin": "rust" })),
                            )
                            .await?;

                        let rust_tid = tx
                            .create_task(
                                &rust_task_spec,
                                "created-by-rust".to_owned(),
                                rpi_durable::TaskOptions::conversation_owned(child_conv_id),
                            )
                            .await?;

                        let rust_sub = tx
                            .create_submission(SubmissionCreate {
                                trace: None,
                                conversation_id: child_conv_id,
                                request_id: Some("rust-req-1".to_owned()),
                                notify: None,
                                state: SubmissionState::InputPlaced {
                                    entry: rust_entry.id,
                                },
                            })
                            .await?;

                        Ok((rust_entry.id, rust_tid, rust_sub.id))
                    }
                },
                &ctx,
            )
            .await
            .unwrap();

        let grandchild_id = session
            .commit(
                |tx| async move {
                    let grandchild = tx
                        .fork_conversation(
                            child_conv_id,
                            child_entry_id,
                            ConversationOwnership::Ownerless,
                        )
                        .await?;
                    Ok(grandchild.id)
                },
                &ctx,
            )
            .await
            .unwrap();
        let rust_ids = (grandchild_id, rust_entry_id, rust_tid, rust_sub_id);

        // Wake `task_sig_target_id` using `sleep_wake` and commit its `Running` transition!
        session
            .commit(
                |tx| async move {
                    let mut rec = tx.task(task_sig_target_id).await?.unwrap();
                    if let TaskState::Sleeping {
                        checkpoint,
                        until,
                        ref signals,
                    } = rec.state.clone()
                    {
                        let sw = sleep_wake(
                            until,
                            signals.as_deref(),
                            rec.memos.as_ref(),
                            1_700_000_100_000,
                        )
                        .unwrap();
                        let mut memos = rec.memos.unwrap_or_default();
                        memos.extend(sw.memos);
                        rec.memos = Some(memos);
                        rec.state = TaskState::Running {
                            checkpoint,
                            wake: Some(sw.wake),
                        };
                        tx.set_task(rec).await?;
                    }
                    Ok(())
                },
                &ctx,
            )
            .await
            .unwrap();

        session.close(&ctx).await.unwrap();
        rust_ids
    };

    // ── Phase 3: Reopen `project.sqlite` in a SECOND Node subprocess and assert 100% parity! ──
    let node_verify_script = format!(
        r#"
import assert from "node:assert/strict";
import {{ BACKGROUND_CONTEXT }} from "@earendil-works/chord/context";
import {{ bool, obj, str }} from "@earendil-works/pi-schema";
import {{
    ROOT_CONVERSATION_ID,
    createSession,
    defineDoc,
    defineDocFamily,
    defineSignal,
}} from "@earendil-works/pi-durable";
import {{ openNodeSqliteStorage }} from "@earendil-works/pi-durable/storage/sqlite/node";

const dbPath = process.argv[1];
const storage = await openNodeSqliteStorage(dbPath);
const session = createSession(storage);
const ctx = BACKGROUND_CONTEXT;

const ConfigDoc = defineDoc({{
    kind: "compat.config",
    scope: "session",
    version: 1,
    initial: () => ({{ title: "", revisions: 0, items: [] }}),
    checkpointWhen: () => false,
}});

const NotesDoc = defineDoc({{
    kind: "compat.notes",
    scope: "conversation",
    history: "rewindable",
    fork: "asOf",
    version: 1,
    initial: () => ({{ summary: "", step: 0 }}),
    checkpointWhen: () => false,
}});

const FilesFamily = defineDocFamily({{
    kind: "compat.files",
    scope: "conversation",
    history: "latest",
    fork: "current",
    family: true,
    version: 1,
    initial: (seed) => ({{ path: seed, lines: 0 }}),
    checkpointWhen: () => false,
}});

const ApprovalSig = defineSignal({{
    name: "compat.approval",
    version: 1,
    schema: obj({{ approved: bool(), actor: str() }}),
}});

// 1. Verify ConfigDoc (Node base + 2 Node deltas + 1 Rust DocGuard delta!)
const cfg = await session.snapshot(ConfigDoc, ctx);
assert.deepEqual(cfg, {{
    title: "node-v1-extended+rust",
    revisions: 4,
    items: ["alpha", "beta", "gamma", "delta-from-rust"],
}});

// 2. Verify child NotesDoc mutated in Rust & grandchild NotesDoc forked in Rust BEFORE child's Rust mutation!
const childNotes = await session.snapshot(NotesDoc, {child_conv_id}, ctx);
assert.deepEqual(childNotes, {{ summary: "mutated-in-rust", step: 10 }});

const grandchildNotes = await session.snapshot(NotesDoc, {grandchild_conv_id}, ctx);
assert.deepEqual(grandchildNotes, {{ summary: "at-fork-point", step: 1 }});

// 3. Verify Cargo.toml family doc created in Rust!
const cargoDoc = await session.snapshot(FilesFamily, {child_conv_id}, "Cargo.toml", ctx);
assert.deepEqual(cargoDoc, {{ path: "Cargo.toml", lines: 30 }});

// 4. Verify Rust-appended entry & model message in Node!
const rustEntry = await storage.entry({child_conv_id}, {rust_entry_id}, ctx);
assert.ok(rustEntry !== undefined);
assert.equal(rustEntry.entry.kind, "pi.user");
assert.deepEqual(rustEntry.entry.data, {{ origin: "rust" }});
assert.equal(rustEntry.entry.model[0].role, "user");
assert.equal(rustEntry.entry.model[0].content, "hello from rust");

// 5. Verify grandchild fork history in Node!
const gcEntries = await storage.scanEntries({{ conversationId: {grandchild_conv_id}, order: "ascending" }}, 10, undefined, ctx);
assert.deepEqual(gcEntries.items.map((e) => e.id), [{fork_entry_id}, {child_entry_id}]);

// 6. Verify Rust-woken task & Rust-delivered signal in Node!
const wokenTask = await storage.task({task_sig_target_id}, ctx);
assert.equal(wokenTask.state.status, "running");
assert.deepEqual(wokenTask.state.wake, {{
    reason: "signal",
    signal: "compat.approval",
    key: "rust-gate",
}});
assert.ok(typeof wokenTask.startedAt === "number");

// 7. Verify Rust-created task & submission in Node!
const rustTask = await storage.task({rust_task_id}, ctx);
assert.equal(rustTask.kind, "compat.worker");
assert.equal(rustTask.state.status, "pending");
assert.deepEqual(rustTask.state.checkpoint, {{ phase: "work", tag: "created-by-rust" }});

const rustSub = await storage.submissionByRequest({child_conv_id}, "rust-req-1", ctx);
assert.equal(rustSub.id, {rust_sub_id});
assert.equal(rustSub.status, "placed");
assert.equal(rustSub.entry, {rust_entry_id});

// 8. Verify Node can still mint fresh non-colliding IDs above Rust's IDs!
const afterRustId = await storage.mintId();
assert.ok(afterRustId > {rust_sub_id});

await session.close(ctx);
process.stdout.write("NODE_VERIFY_OK");
"#
    );

    let verify_out = run_node_script(&node_verify_script, &db_path);
    assert_eq!(verify_out, "NODE_VERIFY_OK");
}
