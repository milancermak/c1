#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rpi_ai::{Message, UserContent, UserMessage};
use rpi_foundation::{
    AbortController, Context, DeltaOp, JsonObject, JsonValue, PathSegment, background_context,
};
use rpi_durable::{
    BoxFuture, CommitReceive, CommitResult, ContextEdit, ConversationOwner, ConversationParent,
    ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentContent,
    DocumentCopySource, DocumentCreate, DocumentForkPolicy, DocumentHistory, DocumentPoint,
    DocumentQuery, DocumentRecord, DocumentScope, EntryQuery, EntryRecord, EntrySearchHit,
    EntrySearchQuery, JoinPolicy, MAX_SAFE_ID, MemoryStorage, Page, ROOT_CONVERSATION_ID,
    ScanOrder, Seq, SignalDefinition, SignalKey, SignalResult, SignalState, SqliteOpenOptions,
    SqliteStorage, Storage, StorageError, StorageWrite, StoredDocument, StoredEntry,
    SubmissionQuery, SubmissionRecord, SubmissionState, SubmissionStatus, TaskAbortReason,
    TaskOutcome, TaskOutcomeError, TaskQuery, TaskRecord, TaskState, TaskStatus, WakeReason,
    check_sleep, commit_writes, define_signal, deliver_signal, read_signal, sleep_due, sleep_wake,
};
use serde_json::json;

/// Port of upstream `checkReceipts(storage)` from `@earendil-works/pi-durable/testing/storage-conformance`:
/// verifies on every `Storage::commit` call that `receive(index, seq)` fires synchronously in strict
/// sequence order before `commit` resolves, and exactly `result.stored` times.
#[derive(Clone)]
struct ReceiptCheckedStorage<S> {
    inner: S,
}

impl<S: Storage> ReceiptCheckedStorage<S> {
    fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S: Storage> Storage for ReceiptCheckedStorage<S> {
    fn commit<'a>(
        &'a self,
        batches: &'a [Vec<StorageWrite>],
        receive: CommitReceive<'a>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<CommitResult, StorageError>> {
        Box::pin(async move {
            let settled = Arc::new(AtomicBool::new(false));
            let settled_cb = Arc::clone(&settled);
            let mut seqs: Vec<Seq> = Vec::new();
            let res = {
                let mut recording = |index: usize, seq: Seq| {
                    assert!(
                        !settled_cb.load(Ordering::Acquire),
                        "Storage::commit() received a batch after settling"
                    );
                    assert_eq!(index, seqs.len(), "receipt index out of order");
                    if let Some(&prev) = seqs.last() {
                        assert!(seq > prev, "commit seq {seq} must exceed previous {prev}");
                    }
                    seqs.push(seq);
                    receive(index, seq);
                };
                self.inner.commit(batches, &mut recording, context).await
            };
            settled.store(true, Ordering::Release);
            if let Ok(ref result) = res {
                assert_eq!(
                    seqs.len(),
                    result.stored,
                    "receipt count must equal CommitResult.stored"
                );
            }
            res
        })
    }

    fn mint_id(&self) -> BoxFuture<'_, Result<i64, StorageError>> {
        self.inner.mint_id()
    }

    fn conversation<'a>(
        &'a self,
        id: i64,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, StorageError>> {
        self.inner.conversation(id, context)
    }

    fn scan_conversations<'a>(
        &'a self,
        query: &'a ConversationQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<ConversationRecord>, StorageError>> {
        self.inner.scan_conversations(query, limit, cursor, context)
    }

    fn entry<'a>(
        &'a self,
        id: i64,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        self.inner.entry(id, context)
    }

    fn visible_entry<'a>(
        &'a self,
        conversation_id: i64,
        id: i64,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        self.inner.visible_entry(conversation_id, id, context)
    }

    fn find_latest_head_marker<'a>(
        &'a self,
        conversation_id: i64,
        at_or_before_entry_id: Option<i64>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<EntryRecord>, StorageError>> {
        self.inner
            .find_latest_head_marker(conversation_id, at_or_before_entry_id, context)
    }

    fn scan_entries<'a>(
        &'a self,
        query: &'a EntryQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<EntryRecord>, StorageError>> {
        self.inner.scan_entries(query, limit, cursor, context)
    }

    fn search_entries<'a>(
        &'a self,
        query: &'a EntrySearchQuery,
        limit: usize,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Vec<EntrySearchHit>, StorageError>> {
        self.inner.search_entries(query, limit, context)
    }

    fn task<'a>(
        &'a self,
        id: i64,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>, StorageError>> {
        self.inner.task(id, context)
    }

    fn scan_tasks<'a>(
        &'a self,
        query: &'a TaskQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<TaskRecord>, StorageError>> {
        self.inner.scan_tasks(query, limit, cursor, context)
    }

    fn submission<'a>(
        &'a self,
        id: i64,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        self.inner.submission(id, context)
    }

    fn scan_submissions<'a>(
        &'a self,
        query: &'a SubmissionQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<SubmissionRecord>, StorageError>> {
        self.inner.scan_submissions(query, limit, cursor, context)
    }

    fn submission_by_request<'a>(
        &'a self,
        conversation_id: i64,
        request_id: &'a str,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        self.inner
            .submission_by_request(conversation_id, request_id, context)
    }

    fn find_document<'a>(
        &'a self,
        address: &'a DocumentAddress,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<DocumentRecord>, StorageError>> {
        self.inner.find_document(address, at, context)
    }

    fn document<'a>(
        &'a self,
        id: i64,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredDocument>, StorageError>> {
        self.inner.document(id, at, context)
    }

    fn scan_documents<'a>(
        &'a self,
        query: &'a DocumentQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<DocumentRecord>, StorageError>> {
        self.inner.scan_documents(query, limit, cursor, context)
    }

    fn close<'a>(&'a self, context: &'a Context) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.close(context)
    }
}

fn json_obj(val: JsonValue) -> JsonObject {
    match val {
        JsonValue::Object(m) => m,
        _ => JsonObject::new(),
    }
}

fn path(segs: &[&str]) -> Vec<PathSegment> {
    segs.iter().map(|&s| PathSegment::from(s)).collect()
}

async fn create_root<S: Storage>(storage: &S) -> i64 {
    let ctx = background_context();
    commit_writes(
        storage,
        vec![StorageWrite::Conversation(ConversationRecord::root(
            ROOT_CONVERSATION_ID,
        ))],
        &ctx,
    )
    .await
    .unwrap();
    ROOT_CONVERSATION_ID
}

fn pending_task(id: i64, conversation_id: i64, phase: &str) -> TaskRecord {
    TaskRecord {
        trace: None,
        links: None,
        id,
        conversation_id,
        kind: "test.task".to_owned(),
        version: 1,
        input: json!({ "value": id }),
        owner: None,
        background: false,
        abort_requested: false,
        abort_reason: None,
        abandon_on_restart: None,
        started_at: None,
        ended_at: None,
        restarts: None,
        state: TaskState::Pending {
            checkpoint: json!({ "phase": phase }),
            wake: None,
        },
        memos: None,
    }
}

fn basic_entry(id: i64, conversation_id: i64, kind: &str) -> EntryRecord {
    EntryRecord::basic(id, conversation_id, kind)
}

// ─── Conformance Cases (72 Cases Executed Against Both MemoryStorage & SqliteStorage) ───

async fn c01_reserves_id_1_for_immutable_root_conversation<S: Storage>(storage: S) {
    let ctx = background_context();
    assert_eq!(storage.mint_id().await.unwrap(), 2);
    assert_eq!(create_root(&storage).await, ROOT_CONVERSATION_ID);
    assert_eq!(
        storage.conversation(ROOT_CONVERSATION_ID, &ctx).await.unwrap(),
        Some(ConversationRecord::root(ROOT_CONVERSATION_ID))
    );
    let err = commit_writes(
        &storage,
        vec![StorageWrite::Conversation(ConversationRecord::root(
            ROOT_CONVERSATION_ID,
        ))],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains(&format!("ID {ROOT_CONVERSATION_ID} already belongs to conversation"))
    );
}

async fn c02_receives_durable_commit_before_resolving_and_never_refused<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let entry_id = storage.mint_id().await.unwrap();
    let mut events = Vec::new();
    let mut seq_received: Option<Seq> = None;
    let mut started_read = None;

    let batches = [vec![StorageWrite::Entry(basic_entry(
        entry_id, root_id, "message",
    ))]];
    let result = storage
        .commit(
            &batches,
            &mut |_idx, seq| {
                seq_received = Some(seq);
                events.push(format!("receive {seq}"));
                started_read = Some(storage.entry(entry_id, &ctx));
            },
            &ctx,
        )
        .await
        .unwrap();
    events.push(format!("resolve {}", result.stored));
    let seq = seq_received.unwrap();
    assert_eq!(events, vec![format!("receive {seq}"), "resolve 1".to_owned()]);
    assert_eq!(started_read.unwrap().await.unwrap().unwrap().commit_seq, seq);

    events.clear();
    let refused_batches = [vec![StorageWrite::Conversation(ConversationRecord::root(
        root_id,
    ))]];
    let refused = storage
        .commit(
            &refused_batches,
            &mut |_idx, s| events.push(format!("receive {s}")),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(refused.stored, 0);
    assert_eq!(
        refused.refused.unwrap().to_string(),
        format!("Error: ID {root_id} already belongs to conversation")
    );
    assert!(events.is_empty());

    let next_id = storage.mint_id().await.unwrap();
    let next_seq = commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(next_id, root_id, "message"))],
        &ctx,
    )
    .await
    .unwrap();
    assert!(next_seq > seq);
}

async fn c03_commits_mixed_table_writes_atomically_and_rolls_back_on_failure<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let entry_id = storage.mint_id().await.unwrap();
    let task_id = storage.mint_id().await.unwrap();
    let sub_id = storage.mint_id().await.unwrap();
    let task = pending_task(task_id, root_id, "ready");
    let sub = SubmissionRecord {
        trace: None,
        id: sub_id,
        conversation_id: root_id,
        request_id: Some("request-1".to_owned()),
        notify: None,
        state: SubmissionState::InputPlaced { entry: entry_id },
    };
    let mut e = basic_entry(entry_id, root_id, "user");
    e.data = Some(json!({ "text": "hello" }));

    let initial_seq = commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(e.clone()),
            StorageWrite::Task(task.clone()),
            StorageWrite::Submission(sub.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage.entry(entry_id, &ctx).await.unwrap(),
        Some(StoredEntry {
            entry: e,
            commit_seq: initial_seq
        })
    );
    assert_eq!(storage.task(task_id, &ctx).await.unwrap(), Some(task.clone()));
    assert_eq!(
        storage.submission(sub_id, &ctx).await.unwrap(),
        Some(sub.clone())
    );

    let transient_entry_id = storage.mint_id().await.unwrap();
    let mut running = task.clone();
    running.state = TaskState::Running {
        checkpoint: json!({ "phase": "effect" }),
        wake: None,
    };
    let mut done_sub = sub.clone();
    done_sub.state = SubmissionState::InputDone {
        entry: entry_id,
        answer: transient_entry_id,
    };

    let err = commit_writes(
        &storage,
        vec![
            StorageWrite::Task(running),
            StorageWrite::Submission(done_sub),
            StorageWrite::Entry(basic_entry(transient_entry_id, root_id, "assistant")),
            StorageWrite::Conversation(ConversationRecord::root(root_id)),
        ],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("already belongs to conversation"));

    assert_eq!(storage.task(task_id, &ctx).await.unwrap(), Some(task));
    assert_eq!(storage.submission(sub_id, &ctx).await.unwrap(), Some(sub));
    assert_eq!(storage.entry(transient_entry_id, &ctx).await.unwrap(), None);

    let after_id = storage.mint_id().await.unwrap();
    let after_seq = commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(
            after_id,
            root_id,
            "after-rollback",
        ))],
        &ctx,
    )
    .await
    .unwrap();
    assert!(after_seq > initial_seq);
}

async fn c04_detaches_retained_writes_and_returned_records<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let entry_id = storage.mint_id().await.unwrap();
    let task_id = storage.mint_id().await.unwrap();
    let sub_id = storage.mint_id().await.unwrap();

    let mut e = basic_entry(entry_id, root_id, "note");
    e.data = Some(json!({ "nested": [1, 2] }));
    let mut t = pending_task(task_id, root_id, "ready");
    t.state = TaskState::Pending {
        checkpoint: json!({ "phase": "ready", "nested": { "count": 1 } }),
        wake: None,
    };
    let sub = SubmissionRecord {
        trace: None,
        id: sub_id,
        conversation_id: root_id,
        request_id: None,
        notify: None,
        state: SubmissionState::InputUnanswered {
            entry: None,
            reason: "failed".to_owned(),
            detail: Some(json!({ "codes": ["initial"] })),
        },
    };
    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(e),
            StorageWrite::Task(t),
            StorageWrite::Submission(sub),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let mut read_entry = storage.entry(entry_id, &ctx).await.unwrap().unwrap().entry;
    read_entry.data = Some(json!({ "nested": [9, 9, 9] }));
    let mut read_task = storage.task(task_id, &ctx).await.unwrap().unwrap();
    read_task.state = TaskState::Pending {
        checkpoint: json!({ "mutated": true }),
        wake: None,
    };

    assert_eq!(
        storage.entry(entry_id, &ctx).await.unwrap().unwrap().entry.data,
        Some(json!({ "nested": [1, 2] }))
    );
    assert_eq!(
        storage.task(task_id, &ctx).await.unwrap().unwrap().state,
        TaskState::Pending {
            checkpoint: json!({ "phase": "ready", "nested": { "count": 1 } }),
            wake: None,
        }
    );
    assert_eq!(
        storage
            .submission(sub_id, &ctx)
            .await
            .unwrap()
            .unwrap()
            .state
            .detail(),
        Some(&json!({ "codes": ["initial"] }))
    );
}

async fn c05_preserves_prototype_like_json_keys<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let entry_id = storage.mint_id().await.unwrap();
    let data: JsonValue = serde_json::from_str(
        r#"{"__proto__":{"polluted":false},"constructor":{"label":"stored"},"toString":"value"}"#,
    )
    .unwrap();
    let mut e = basic_entry(entry_id, root_id, "note");
    e.data = Some(data.clone());
    commit_writes(&storage, vec![StorageWrite::Entry(e)], &ctx)
        .await
        .unwrap();

    let stored = storage.entry(entry_id, &ctx).await.unwrap().unwrap();
    assert_eq!(stored.entry.data, Some(data));
}

async fn c06_indexes_entries_committed_out_of_id_order<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let mut marker = basic_entry(20, root_id, "marker");
    marker.head = Some(10);
    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(basic_entry(30, root_id, "message")),
            StorageWrite::Entry(basic_entry(10, root_id, "message")),
            StorageWrite::Entry(marker),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let scanned = storage
        .scan_entries(&EntryQuery::new(root_id), 10, None, &ctx)
        .await
        .unwrap();
    let ids: Vec<i64> = scanned.items.iter().map(|e| e.id).collect();
    assert_eq!(ids, vec![30, 20, 10]);
    assert_eq!(
        storage
            .find_latest_head_marker(root_id, None, &ctx)
            .await
            .unwrap()
            .map(|e| e.id),
        Some(20)
    );
}

async fn c07_continues_entry_cursor_below_last_item_after_newer_commit<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let oldest = storage.mint_id().await.unwrap();
    let middle = storage.mint_id().await.unwrap();
    let newest = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(basic_entry(oldest, root_id, "m")),
            StorageWrite::Entry(basic_entry(middle, root_id, "m")),
            StorageWrite::Entry(basic_entry(newest, root_id, "m")),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let first = storage
        .scan_entries(&EntryQuery::new(root_id), 2, None, &ctx)
        .await
        .unwrap();
    assert_eq!(
        first.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![newest, middle]
    );

    let appended = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(appended, root_id, "m"))],
        &ctx,
    )
    .await
    .unwrap();

    let second = storage
        .scan_entries(&EntryQuery::new(root_id), 2, first.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        second.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![oldest]
    );
    assert_eq!(second.next, None);
}

async fn c08_paginates_conversations_by_opaque_cursor_ascending<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let second_id = storage.mint_id().await.unwrap();
    let third_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![
            StorageWrite::Conversation(ConversationRecord::root(third_id)),
            StorageWrite::Conversation(ConversationRecord::root(second_id)),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let first = storage
        .scan_conversations(&ConversationQuery::default(), 2, None, &ctx)
        .await
        .unwrap();
    assert_eq!(
        first.items.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![root_id, second_id]
    );
    let round_tripped: Cursor =
        serde_json::from_str(&serde_json::to_string(&first.next.unwrap()).unwrap()).unwrap();
    let second = storage
        .scan_conversations(&ConversationQuery::default(), 2, Some(&round_tripped), &ctx)
        .await
        .unwrap();
    assert_eq!(
        second.items.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![third_id]
    );
    assert_eq!(second.next, None);
}

async fn c09_filters_and_pages_conversations_by_durable_owner_edges<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let other_owner_id = storage.mint_id().await.unwrap();
    let first_task_id = storage.mint_id().await.unwrap();
    let second_task_id = storage.mint_id().await.unwrap();
    let first_id = storage.mint_id().await.unwrap();
    let second_id = storage.mint_id().await.unwrap();
    let third_id = storage.mint_id().await.unwrap();

    commit_writes(
        &storage,
        vec![
            StorageWrite::Conversation(ConversationRecord::root(other_owner_id)),
            StorageWrite::Conversation(ConversationRecord {
                id: first_id,
                parent: None,
                owner: Some(ConversationOwner {
                    conversation_id: root_id,
                    task_id: first_task_id,
                }),
            }),
            StorageWrite::Conversation(ConversationRecord {
                id: second_id,
                parent: None,
                owner: Some(ConversationOwner {
                    conversation_id: root_id,
                    task_id: second_task_id,
                }),
            }),
            StorageWrite::Conversation(ConversationRecord {
                id: third_id,
                parent: None,
                owner: Some(ConversationOwner {
                    conversation_id: other_owner_id,
                    task_id: first_task_id,
                }),
            }),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let q_owner_conv = ConversationQuery {
        owner_conversation_id: Some(root_id),
        owner_task_id: None,
        order: None,
    };
    let p1 = storage
        .scan_conversations(&q_owner_conv, 1, None, &ctx)
        .await
        .unwrap();
    assert_eq!(p1.items.iter().map(|c| c.id).collect::<Vec<_>>(), vec![first_id]);
    let p2 = storage
        .scan_conversations(&q_owner_conv, 1, p1.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(p2.items.iter().map(|c| c.id).collect::<Vec<_>>(), vec![second_id]);
    assert_eq!(p2.next, None);

    let by_task = storage
        .scan_conversations(
            &ConversationQuery {
                owner_conversation_id: None,
                owner_task_id: Some(first_task_id),
                order: None,
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        by_task.items.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![first_id, third_id]
    );

    let by_both = storage
        .scan_conversations(
            &ConversationQuery {
                owner_conversation_id: Some(root_id),
                owner_task_id: Some(first_task_id),
                order: None,
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        by_both.items.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![first_id]
    );
}

async fn c10_scans_deep_fork_history_newest_and_oldest_first<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let root_first = storage.mint_id().await.unwrap();
    let root_fork_point = storage.mint_id().await.unwrap();
    let root_excluded_same = storage.mint_id().await.unwrap();

    let mut fork_marker = basic_entry(root_fork_point, root_id, "marker");
    fork_marker.head = Some(root_first);
    let root_seq = commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(basic_entry(root_first, root_id, "m")),
            StorageWrite::Entry(fork_marker),
            StorageWrite::Entry(basic_entry(root_excluded_same, root_id, "m")),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let child_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Conversation(ConversationRecord {
            id: child_id,
            parent: Some(ConversationParent {
                conversation_id: root_id,
                at: root_fork_point,
            }),
            owner: None,
        })],
        &ctx,
    )
    .await
    .unwrap();

    let child_fork_point = storage.mint_id().await.unwrap();
    let child_excluded = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(basic_entry(child_fork_point, child_id, "note")),
            StorageWrite::Entry(basic_entry(child_excluded, child_id, "m")),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let root_excluded_later = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(root_excluded_later, root_id, "m"))],
        &ctx,
    )
    .await
    .unwrap();

    let grandchild_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Conversation(ConversationRecord {
            id: grandchild_id,
            parent: Some(ConversationParent {
                conversation_id: child_id,
                at: child_fork_point,
            }),
            owner: None,
        })],
        &ctx,
    )
    .await
    .unwrap();

    let grandchild_head = storage.mint_id().await.unwrap();
    let grandchild_tail = storage.mint_id().await.unwrap();
    let mut gc_marker = basic_entry(grandchild_head, grandchild_id, "marker");
    gc_marker.head = Some(grandchild_head);
    let gc_seq = commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(gc_marker),
            StorageWrite::Entry(basic_entry(grandchild_tail, grandchild_id, "m")),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let child_excluded_later = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(
            child_excluded_later,
            child_id,
            "m",
        ))],
        &ctx,
    )
    .await
    .unwrap();

    // Newest-first paginated scan
    let p1 = storage
        .scan_entries(&EntryQuery::new(grandchild_id), 2, None, &ctx)
        .await
        .unwrap();
    assert_eq!(
        p1.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![grandchild_tail, grandchild_head]
    );
    let p2 = storage
        .scan_entries(&EntryQuery::new(grandchild_id), 2, p1.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        p2.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![child_fork_point, root_fork_point]
    );
    let p3 = storage
        .scan_entries(&EntryQuery::new(grandchild_id), 2, p2.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        p3.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![root_first]
    );
    assert_eq!(p3.next, None);

    // Oldest-first ascending scan
    let asc_q = EntryQuery {
        conversation_id: grandchild_id,
        min_entry_id: None,
        max_entry_id: None,
        order: Some(ScanOrder::Ascending),
    };
    let u1 = storage.scan_entries(&asc_q, 2, None, &ctx).await.unwrap();
    assert_eq!(
        u1.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![root_first, root_fork_point]
    );
    let u2 = storage
        .scan_entries(&asc_q, 2, u1.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        u2.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![child_fork_point, grandchild_head]
    );
    let u3 = storage
        .scan_entries(&EntryQuery::new(grandchild_id), 2, u2.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        u3.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![grandchild_tail]
    );
    assert_eq!(u3.next, None);

    // Order mismatch on cursor rejected
    let mismatch_err = storage
        .scan_entries(
            &EntryQuery {
                conversation_id: grandchild_id,
                min_entry_id: None,
                max_entry_id: None,
                order: Some(ScanOrder::Descending),
            },
            2,
            u1.next.as_ref(),
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(matches!(mismatch_err, StorageError::Request(_)));
    assert!(mismatch_err.to_string().contains("cursor"));

    // Head markers & visibility checks
    let cur_marker = storage
        .find_latest_head_marker(grandchild_id, None, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cur_marker.id, grandchild_head);
    assert_eq!(cur_marker.head, Some(grandchild_head));

    let hist_marker = storage
        .find_latest_head_marker(grandchild_id, Some(child_fork_point), &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hist_marker.id, root_fork_point);
    assert_eq!(hist_marker.head, Some(root_first));
    assert_eq!(
        storage
            .find_latest_head_marker(grandchild_id, Some(root_first), &ctx)
            .await
            .unwrap(),
        None
    );

    assert_eq!(
        storage
            .visible_entry(grandchild_id, root_first, &ctx)
            .await
            .unwrap()
            .map(|e| e.commit_seq),
        Some(root_seq)
    );
    assert_eq!(
        storage
            .visible_entry(grandchild_id, grandchild_tail, &ctx)
            .await
            .unwrap()
            .map(|e| e.commit_seq),
        Some(gc_seq)
    );
    assert_eq!(
        storage
            .visible_entry(grandchild_id, root_excluded_same, &ctx)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        storage
            .visible_entry(grandchild_id, root_excluded_later, &ctx)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        storage
            .visible_entry(grandchild_id, child_excluded, &ctx)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        storage
            .visible_entry(grandchild_id, child_excluded_later, &ctx)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        storage
            .visible_entry(root_id, grandchild_head, &ctx)
            .await
            .unwrap(),
        None
    );
    assert!(
        storage
            .visible_entry(999_999, root_first, &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("Unknown conversation")
    );
    assert!(
        storage
            .scan_entries(&EntryQuery::new(999_999), 10, None, &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("Unknown conversation")
    );
}

async fn c11_scans_tables_in_either_id_order_and_continues_cursor<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let mut conv_ids = vec![root_id];
    let mut task_ids = Vec::new();
    let mut sub_ids = Vec::new();
    for _ in 0..3 {
        let cid = storage.mint_id().await.unwrap();
        let tid = storage.mint_id().await.unwrap();
        let sid = storage.mint_id().await.unwrap();
        commit_writes(
            &storage,
            vec![
                StorageWrite::Conversation(ConversationRecord::root(cid)),
                StorageWrite::Task(pending_task(tid, root_id, "ready")),
                StorageWrite::Submission(SubmissionRecord {
                    trace: None,
                    id: sid,
                    conversation_id: root_id,
                    request_id: None,
                    notify: None,
                    state: SubmissionState::InputQueued,
                }),
            ],
            &ctx,
        )
        .await
        .unwrap();
        conv_ids.push(cid);
        task_ids.push(tid);
        sub_ids.push(sid);
    }

    // Conversations descending + cursor order mismatch check
    let mut rev_convs = conv_ids.clone();
    rev_convs.reverse();
    let desc_c1 = storage
        .scan_conversations(
            &ConversationQuery {
                order: Some(ScanOrder::Descending),
                ..Default::default()
            },
            2,
            None,
            &ctx,
        )
        .await
        .unwrap();
    let desc_c2 = storage
        .scan_conversations(&ConversationQuery::default(), 2, desc_c1.next.as_ref(), &ctx)
        .await
        .unwrap();
    let got_convs: Vec<i64> = desc_c1
        .items
        .iter()
        .chain(desc_c2.items.iter())
        .map(|c| c.id)
        .collect();
    assert_eq!(got_convs, rev_convs);
    assert!(
        storage
            .scan_conversations(
                &ConversationQuery {
                    order: Some(ScanOrder::Ascending),
                    ..Default::default()
                },
                2,
                desc_c1.next.as_ref(),
                &ctx
            )
            .await
            .is_err()
    );

    // Tasks descending
    let mut rev_tasks = task_ids.clone();
    rev_tasks.reverse();
    let desc_t1 = storage
        .scan_tasks(
            &TaskQuery {
                order: Some(ScanOrder::Descending),
                ..Default::default()
            },
            2,
            None,
            &ctx,
        )
        .await
        .unwrap();
    let desc_t2 = storage
        .scan_tasks(&TaskQuery::default(), 2, desc_t1.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        desc_t1
            .items
            .iter()
            .chain(desc_t2.items.iter())
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        rev_tasks
    );

    // Submissions descending
    let mut rev_subs = sub_ids.clone();
    rev_subs.reverse();
    let desc_s1 = storage
        .scan_submissions(
            &SubmissionQuery {
                order: Some(ScanOrder::Descending),
                ..Default::default()
            },
            2,
            None,
            &ctx,
        )
        .await
        .unwrap();
    let desc_s2 = storage
        .scan_submissions(&SubmissionQuery::default(), 2, desc_s1.next.as_ref(), &ctx)
        .await
        .unwrap();
    assert_eq!(
        desc_s1
            .items
            .iter()
            .chain(desc_s2.items.iter())
            .map(|s| s.id)
            .collect::<Vec<_>>(),
        rev_subs
    );
}

async fn c12_replaces_complete_task_records_and_pages_filtered_task_scans<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id1 = storage.mint_id().await.unwrap();
    let id2 = storage.mint_id().await.unwrap();
    let id3 = storage.mint_id().await.unwrap();

    let mut t1 = pending_task(id1, root_id, "ready");
    let mut memos = BTreeMap::new();
    memos.insert("winner".to_owned(), json!("first"));
    t1.memos = Some(memos);
    let mut t2 = pending_task(id2, root_id, "ready");
    t2.background = true;
    let mut t3 = pending_task(id3, root_id, "ready");
    t3.abort_requested = true;

    commit_writes(
        &storage,
        vec![
            StorageWrite::Task(t1.clone()),
            StorageWrite::Task(t2.clone()),
            StorageWrite::Task(t3.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let mut running = t1.clone();
    running.state = TaskState::Running {
        checkpoint: json!({ "phase": "effect", "attempt": 1 }),
        wake: None,
    };
    running.abort_requested = true;
    commit_writes(&storage, vec![StorageWrite::Task(running.clone())], &ctx)
        .await
        .unwrap();
    assert_eq!(storage.task(id1, &ctx).await.unwrap(), Some(running));

    let mut terminal = t1.clone();
    terminal.memos = None;
    terminal.abort_requested = true;
    terminal.state = TaskState::Terminal {
        outcome: TaskOutcome::Completed {
            result: json!({ "entryId": 99 }),
        },
    };
    commit_writes(&storage, vec![StorageWrite::Task(terminal.clone())], &ctx)
        .await
        .unwrap();
    assert_eq!(storage.task(id1, &ctx).await.unwrap(), Some(terminal.clone()));

    let p1 = storage
        .scan_tasks(
            &TaskQuery {
                status: Some(TaskStatus::Pending),
                ..Default::default()
            },
            1,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(p1.items.iter().map(|t| t.id).collect::<Vec<_>>(), vec![id2]);
    let p2 = storage
        .scan_tasks(
            &TaskQuery {
                status: Some(TaskStatus::Pending),
                ..Default::default()
            },
            1,
            p1.next.as_ref(),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(p2.items.iter().map(|t| t.id).collect::<Vec<_>>(), vec![id3]);

    let term_scan = storage
        .scan_tasks(
            &TaskQuery {
                status: Some(TaskStatus::Terminal),
                abort_requested: Some(true),
                ..Default::default()
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(term_scan.items, vec![terminal]);

    let bg_scan = storage
        .scan_tasks(
            &TaskQuery {
                background: Some(true),
                ..Default::default()
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(bg_scan.items.iter().map(|t| t.id).collect::<Vec<_>>(), vec![id2]);
}

async fn c13_stores_owners_and_scans_waiting_and_completing_tasks<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let owner_id = storage.mint_id().await.unwrap();
    let waiting_id = storage.mint_id().await.unwrap();
    let completing_id = storage.mint_id().await.unwrap();

    let owner = pending_task(owner_id, root_id, "ready");
    let mut waiting = pending_task(waiting_id, root_id, "next");
    waiting.owner = Some(owner_id);
    waiting.state = TaskState::Waiting {
        checkpoint: json!({ "phase": "next" }),
        on: vec![owner_id],
        policy: JoinPolicy::AllSettled,
    };
    let mut completing = pending_task(completing_id, root_id, "done");
    completing.owner = Some(owner_id);
    completing.state = TaskState::Completing {
        outcome: TaskOutcome::Failed {
            error: TaskOutcomeError::new("held"),
            result: None,
        },
    };

    commit_writes(
        &storage,
        vec![
            StorageWrite::Task(owner),
            StorageWrite::Task(waiting.clone()),
            StorageWrite::Task(completing.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Waiting),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items,
        vec![waiting]
    );
    assert_eq!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Completing),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items,
        vec![completing.clone()]
    );

    let mut terminal = completing;
    terminal.state = TaskState::Terminal {
        outcome: TaskOutcome::Failed {
            error: TaskOutcomeError::new("held"),
            result: None,
        },
    };
    commit_writes(&storage, vec![StorageWrite::Task(terminal.clone())], &ctx)
        .await
        .unwrap();
    assert!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Completing),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Terminal),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items,
        vec![terminal]
    );
}

async fn c14_stores_and_scans_sleeping_tasks_by_status<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let sleeping_id = storage.mint_id().await.unwrap();
    let mut sleeping = pending_task(sleeping_id, root_id, "next");
    sleeping.state = TaskState::Sleeping {
        checkpoint: json!({ "phase": "next" }),
        until: Some(61_000),
        signals: None,
    };
    commit_writes(&storage, vec![StorageWrite::Task(sleeping.clone())], &ctx)
        .await
        .unwrap();
    assert_eq!(
        storage.task(sleeping_id, &ctx).await.unwrap(),
        Some(sleeping.clone())
    );
    assert_eq!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Sleeping),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items,
        vec![sleeping.clone()]
    );

    let mut running = sleeping;
    running.state = TaskState::Running {
        checkpoint: json!({ "phase": "next" }),
        wake: Some(WakeReason::Time),
    };
    commit_writes(&storage, vec![StorageWrite::Task(running.clone())], &ctx)
        .await
        .unwrap();
    assert!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Sleeping),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Running),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items,
        vec![running]
    );
}

async fn c15_round_trips_sleeps_on_signals_any_waits_and_wakes<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(storage.mint_id().await.unwrap());
    }
    let sigs = vec![SignalKey::new("app.answer", "a")];
    let mut memos = BTreeMap::new();
    memos.insert(
        "pi.signal.app.answer/a".to_owned(),
        json!({ "version": 1, "value": { "text": "yes" } }),
    );

    let mut t0 = pending_task(ids[0], root_id, "next");
    t0.state = TaskState::Sleeping {
        checkpoint: json!({ "phase": "next" }),
        until: None,
        signals: Some(sigs.clone()),
    };
    let mut t1 = pending_task(ids[1], root_id, "next");
    t1.state = TaskState::Sleeping {
        checkpoint: json!({ "phase": "next" }),
        until: Some(61_000),
        signals: Some(sigs),
    };
    t1.memos = Some(memos);

    let mut t2 = pending_task(ids[2], root_id, "next");
    t2.state = TaskState::Waiting {
        checkpoint: json!({ "phase": "next" }),
        on: vec![ids[0], ids[1]],
        policy: JoinPolicy::Any,
    };

    let mut t3 = pending_task(ids[3], root_id, "next");
    t3.state = TaskState::Pending {
        checkpoint: json!({ "phase": "next" }),
        wake: Some(WakeReason::Tasks {
            ended: vec![ids[0]],
        }),
    };

    let mut t4 = pending_task(ids[4], root_id, "next");
    t4.state = TaskState::Running {
        checkpoint: json!({ "phase": "next" }),
        wake: Some(WakeReason::Signal {
            signal: "app.answer".to_owned(),
            key: "a".to_owned(),
        }),
    };

    let tasks = vec![t0, t1, t2, t3, t4];
    commit_writes(
        &storage,
        tasks.iter().cloned().map(StorageWrite::Task).collect(),
        &ctx,
    )
    .await
    .unwrap();

    for task in &tasks {
        assert_eq!(storage.task(task.id, &ctx).await.unwrap().as_ref(), Some(task));
    }
}

async fn c16_indexes_request_ids_per_conversation_and_replaces_submissions<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let second_conv_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Conversation(ConversationRecord::root(
            second_conv_id,
        ))],
        &ctx,
    )
    .await
    .unwrap();

    let id1 = storage.mint_id().await.unwrap();
    let id2 = storage.mint_id().await.unwrap();
    let id3 = storage.mint_id().await.unwrap();

    let s1 = SubmissionRecord {
        trace: None,
        id: id1,
        conversation_id: root_id,
        request_id: Some("same".to_owned()),
        notify: None,
        state: SubmissionState::InputQueued,
    };
    let s2 = SubmissionRecord {
        trace: None,
        id: id2,
        conversation_id: root_id,
        request_id: Some("other".to_owned()),
        notify: None,
        state: SubmissionState::InputQueued,
    };
    let s3 = SubmissionRecord {
        trace: None,
        id: id3,
        conversation_id: second_conv_id,
        request_id: Some("same".to_owned()),
        notify: None,
        state: SubmissionState::InputQueued,
    };

    commit_writes(
        &storage,
        vec![
            StorageWrite::Submission(s1.clone()),
            StorageWrite::Submission(s2.clone()),
            StorageWrite::Submission(s3.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage.submission_by_request(root_id, "same", &ctx).await.unwrap(),
        Some(s1)
    );
    assert_eq!(
        storage
            .submission_by_request(second_conv_id, "same", &ctx)
            .await
            .unwrap(),
        Some(s3)
    );

    let placed_entry = storage.mint_id().await.unwrap();
    let mut placed_s2 = s2;
    placed_s2.state = SubmissionState::InputPlaced {
        entry: placed_entry,
    };
    commit_writes(
        &storage,
        vec![StorageWrite::Submission(placed_s2.clone())],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .submission_by_request(root_id, "other", &ctx)
            .await
            .unwrap(),
        Some(placed_s2.clone())
    );
    assert_eq!(
        storage
            .scan_submissions(
                &SubmissionQuery {
                    status: Some(SubmissionStatus::Queued),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items
            .iter()
            .map(|s| s.id)
            .collect::<Vec<_>>(),
        vec![id1, id3]
    );
    assert_eq!(
        storage
            .scan_submissions(
                &SubmissionQuery {
                    status: Some(SubmissionStatus::Placed),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items,
        vec![placed_s2]
    );
}

async fn c17_stores_passive_write_submissions<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let done_id = storage.mint_id().await.unwrap();
    let failed_id = storage.mint_id().await.unwrap();

    let s_done = SubmissionRecord {
        trace: None,
        id: done_id,
        conversation_id: root_id,
        request_id: Some("passive-done".to_owned()),
        notify: None,
        state: SubmissionState::WriteQueued,
    };
    let s_fail = SubmissionRecord {
        trace: None,
        id: failed_id,
        conversation_id: root_id,
        request_id: Some("passive-failed".to_owned()),
        notify: None,
        state: SubmissionState::WriteQueued,
    };
    commit_writes(
        &storage,
        vec![
            StorageWrite::Submission(s_done.clone()),
            StorageWrite::Submission(s_fail.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let entry_id = storage.mint_id().await.unwrap();
    let mut settled_done = s_done;
    settled_done.state = SubmissionState::WriteDone { entry: entry_id };
    let mut settled_fail = s_fail;
    settled_fail.state = SubmissionState::WriteUnanswered {
        reason: "closed".to_owned(),
        detail: Some(json!({ "retryable": false })),
    };

    commit_writes(
        &storage,
        vec![
            StorageWrite::Submission(settled_done.clone()),
            StorageWrite::Submission(settled_fail.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .submission_by_request(root_id, "passive-done", &ctx)
            .await
            .unwrap(),
        Some(settled_done)
    );
    assert_eq!(
        storage
            .submission_by_request(root_id, "passive-failed", &ctx)
            .await
            .unwrap(),
        Some(settled_fail)
    );
}

async fn c18_stores_continue_submissions<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let done_id = storage.mint_id().await.unwrap();
    let failed_id = storage.mint_id().await.unwrap();

    let c_done = SubmissionRecord {
        trace: None,
        id: done_id,
        conversation_id: root_id,
        request_id: Some("continue-done".to_owned()),
        notify: None,
        state: SubmissionState::ContinuePlaced,
    };
    let c_fail = SubmissionRecord {
        trace: None,
        id: failed_id,
        conversation_id: root_id,
        request_id: Some("continue-failed".to_owned()),
        notify: None,
        state: SubmissionState::ContinuePlaced,
    };
    commit_writes(
        &storage,
        vec![
            StorageWrite::Submission(c_done.clone()),
            StorageWrite::Submission(c_fail.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let answer_id = storage.mint_id().await.unwrap();
    let mut fin_done = c_done;
    fin_done.state = SubmissionState::ContinueDone { answer: answer_id };
    let mut fin_fail = c_fail;
    fin_fail.state = SubmissionState::ContinueUnanswered {
        reason: "nothing_to_answer".to_owned(),
        detail: None,
    };
    commit_writes(
        &storage,
        vec![
            StorageWrite::Submission(fin_done.clone()),
            StorageWrite::Submission(fin_fail.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(storage.submission(done_id, &ctx).await.unwrap(), Some(fin_done));
    assert_eq!(
        storage.submission(failed_id, &ctx).await.unwrap(),
        Some(fin_fail)
    );
}

async fn c19_reconstructs_rewindable_documents_and_half_open_incarnations<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let first_id = storage.mint_id().await.unwrap();
    let first_rec = DocumentCreate::conversation(
        first_id,
        root_id,
        "conversation.notes",
        None,
        DocumentHistory::Rewindable,
        DocumentForkPolicy::AsOf,
    );

    let created_at = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: first_rec.clone(),
            version: 1,
            value: json_obj(json!({ "items": ["a"], "nested": { "count": 1 } })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let changed_at = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            first_id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![
                    DeltaOp::Splice {
                        path: path(&["items"]),
                        index: 1,
                        remove: 0,
                        items: vec![json!("b")],
                    },
                    DeltaOp::Set {
                        path: path(&["nested", "count"]),
                        value: json!(2),
                    },
                ],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    let d_created = storage
        .document(first_id, DocumentPoint::Seq(created_at), &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d_created.version, 1);
    assert_eq!(d_created.deltas_since_base, 0);
    assert_eq!(
        JsonValue::Object(d_created.value),
        json!({ "items": ["a"], "nested": { "count": 1 } })
    );

    let d_changed = storage
        .document(first_id, DocumentPoint::Seq(changed_at), &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d_changed.deltas_since_base, 1);
    assert_eq!(
        JsonValue::Object(d_changed.value),
        json!({ "items": ["a", "b"], "nested": { "count": 2 } })
    );

    let checkpoint_at = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            first_id,
            DocumentContent::Base {
                version: 2,
                value: json_obj(json!({ "items": ["checkpoint"], "nested": { "count": 3 } })),
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    let replaced_at = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            first_id,
            DocumentContent::Delta {
                version: 2,
                ops: vec![DeltaOp::Replace(json!({
                    "items": ["replacement"],
                    "nested": { "count": 4 }
                }))],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .document(first_id, DocumentPoint::Seq(checkpoint_at), &ctx)
            .await
            .unwrap()
            .unwrap()
            .deltas_since_base,
        0
    );
    assert_eq!(
        storage
            .document(first_id, DocumentPoint::Seq(replaced_at), &ctx)
            .await
            .unwrap()
            .unwrap()
            .deltas_since_base,
        1
    );

    let second_id = storage.mint_id().await.unwrap();
    let mut second_rec = first_rec.clone();
    second_rec.id = second_id;
    let retired_at = commit_writes(
        &storage,
        vec![
            StorageWrite::DocumentCreate {
                record: second_rec,
                version: 1,
                value: json_obj(json!({ "items": ["new"] })),
            },
            StorageWrite::doc_retire(first_id),
            StorageWrite::doc_change(
                first_id,
                DocumentContent::Delta {
                    version: 2,
                    ops: vec![DeltaOp::Set {
                        path: path(&["retiring"]),
                        value: json!(true),
                    }],
                },
            ),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let addr = first_rec.address();
    assert_eq!(
        storage
            .find_document(&addr, DocumentPoint::Seq(changed_at), &ctx)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(first_id)
    );
    assert_eq!(
        storage
            .find_document(&addr, DocumentPoint::Seq(retired_at), &ctx)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(second_id)
    );
    assert_eq!(
        storage
            .document(first_id, DocumentPoint::Seq(retired_at), &ctx)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        JsonValue::Object(
            storage
                .document(second_id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "items": ["new"] })
    );
}

async fn c20_streams_long_document_tails_across_root_replacement_deltas<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    let rec = DocumentCreate::conversation(
        id,
        root_id,
        "conversation.long-tail",
        None,
        DocumentHistory::Rewindable,
        DocumentForkPolicy::AsOf,
    );

    let rows_init: Vec<JsonValue> = (0..64)
        .map(|v| json!({ "value": v, "stable": format!("row-{v}") }))
        .collect();
    let initial = json!({ "revision": 0, "rows": rows_init });
    let created_at = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: rec,
            version: 1,
            value: json_obj(initial.clone()),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let mut before_repl = initial.clone();
    let mut before_repl_at = created_at;
    for rev in 1..=24i64 {
        let idx = ((rev as usize) * 17) % 64;
        before_repl["rows"][idx]["value"] = json!(-rev);
        before_repl["revision"] = json!(rev);
        before_repl_at = commit_writes(
            &storage,
            vec![StorageWrite::doc_change(
                id,
                DocumentContent::Delta {
                    version: 1,
                    ops: vec![
                        DeltaOp::Set {
                            path: vec![
                                PathSegment::from("rows"),
                                PathSegment::from(idx),
                                PathSegment::from("value"),
                            ],
                            value: json!(-rev),
                        },
                        DeltaOp::Set {
                            path: path(&["revision"]),
                            value: json!(rev),
                        },
                    ],
                },
            )],
            &ctx,
        )
        .await
        .unwrap();
    }

    let repl_rows: Vec<JsonValue> = (0..64)
        .map(|v| json!({ "value": 10_000 + v, "stable": format!("new-{v}") }))
        .collect();
    let replacement = json!({ "revision": 100, "rows": repl_rows });
    let repl_at = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Replace(replacement.clone())],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    let mut current = replacement.clone();
    for rev in 101..=124i64 {
        let idx = ((rev as usize) * 19) % 64;
        current["rows"][idx]["value"] = json!(-rev);
        current["revision"] = json!(rev);
        commit_writes(
            &storage,
            vec![StorageWrite::doc_change(
                id,
                DocumentContent::Delta {
                    version: 1,
                    ops: vec![
                        DeltaOp::Set {
                            path: vec![
                                PathSegment::from("rows"),
                                PathSegment::from(idx),
                                PathSegment::from("value"),
                            ],
                            value: json!(-rev),
                        },
                        DeltaOp::Set {
                            path: path(&["revision"]),
                            value: json!(rev),
                        },
                    ],
                },
            )],
            &ctx,
        )
        .await
        .unwrap();
    }

    assert_eq!(
        JsonValue::Object(
            storage
                .document(id, DocumentPoint::Seq(created_at), &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        initial
    );
    assert_eq!(
        JsonValue::Object(
            storage
                .document(id, DocumentPoint::Seq(before_repl_at), &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        before_repl
    );
    assert_eq!(
        JsonValue::Object(
            storage
                .document(id, DocumentPoint::Seq(repl_at), &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        replacement
    );
    assert_eq!(
        JsonValue::Object(
            storage
                .document(id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        current
    );
}

async fn c21_copies_stored_document_bases_independently_and_rejects_ambiguous<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let child_id = storage.mint_id().await.unwrap();
    let second_child_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![
            StorageWrite::Conversation(ConversationRecord::root(child_id)),
            StorageWrite::Conversation(ConversationRecord::root(second_child_id)),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let source_id = storage.mint_id().await.unwrap();
    let source_rec = DocumentCreate::conversation(
        source_id,
        root_id,
        "copy.source",
        None,
        DocumentHistory::Rewindable,
        DocumentForkPolicy::AsOf,
    );
    let created_at = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: source_rec.clone(),
            version: 2,
            value: json_obj(json!({ "count": 1, "rows": [{ "value": "base" }] })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            source_id,
            DocumentContent::Delta {
                version: 2,
                ops: vec![
                    DeltaOp::Set {
                        path: path(&["count"]),
                        value: json!(2),
                    },
                    DeltaOp::Splice {
                        path: path(&["rows"]),
                        index: 1,
                        remove: 0,
                        items: vec![json!({ "value": "current" })],
                    },
                ],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    let hist_copy_id = storage.mint_id().await.unwrap();
    let cur_copy_id = storage.mint_id().await.unwrap();
    let ret_copy_id = storage.mint_id().await.unwrap();

    let child_rec = |id: i64, cid: i64| {
        DocumentCreate::conversation(
            id,
            cid,
            "copy.source",
            None,
            DocumentHistory::Rewindable,
            DocumentForkPolicy::AsOf,
        )
    };

    commit_writes(
        &storage,
        vec![
            StorageWrite::DocumentCopy {
                record: child_rec(hist_copy_id, child_id),
                source: DocumentCopySource {
                    id: source_id,
                    at: DocumentPoint::Seq(created_at),
                },
            },
            StorageWrite::DocumentCopy {
                record: child_rec(cur_copy_id, second_child_id),
                source: DocumentCopySource {
                    id: source_id,
                    at: DocumentPoint::Current,
                },
            },
            StorageWrite::DocumentCopy {
                record: child_rec(ret_copy_id, root_id),
                source: DocumentCopySource {
                    id: source_id,
                    at: DocumentPoint::Current,
                },
            },
            StorageWrite::doc_retire(ret_copy_id),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        JsonValue::Object(
            storage
                .document(hist_copy_id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "count": 1, "rows": [{ "value": "base" }] })
    );
    assert_eq!(
        JsonValue::Object(
            storage
                .document(cur_copy_id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "count": 2, "rows": [{ "value": "base" }, { "value": "current" }] })
    );
    assert_eq!(
        storage
            .document(ret_copy_id, DocumentPoint::Current, &ctx)
            .await
            .unwrap(),
        None
    );

    // Mutate and retire source: copies stay detached!
    commit_writes(
        &storage,
        vec![
            StorageWrite::doc_change(
                source_id,
                DocumentContent::Base {
                    version: 2,
                    value: json_obj(json!({ "count": 99, "rows": [] })),
                },
            ),
            StorageWrite::doc_retire(source_id),
        ],
        &ctx,
    )
    .await
    .unwrap();
    assert_eq!(
        JsonValue::Object(
            storage
                .document(cur_copy_id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "count": 2, "rows": [{ "value": "base" }, { "value": "current" }] })
    );

    // Reject copy when source is modified/retired in same batch
    let conflict_id = storage.mint_id().await.unwrap();
    assert!(
        commit_writes(
            &storage,
            vec![
                StorageWrite::DocumentCopy {
                    record: child_rec(conflict_id, child_id),
                    source: DocumentCopySource {
                        id: cur_copy_id,
                        at: DocumentPoint::Current,
                    },
                },
                StorageWrite::doc_retire(cur_copy_id),
            ],
            &ctx,
        )
        .await
        .is_err()
    );
    assert_eq!(
        storage
            .document(conflict_id, DocumentPoint::Current, &ctx)
            .await
            .unwrap(),
        None
    );

    // Reject kind mismatch on copy
    let mismatch_id = storage.mint_id().await.unwrap();
    let mut bad_rec = child_rec(mismatch_id, child_id);
    bad_rec.kind = "copy.mismatch".to_owned();
    assert!(
        commit_writes(
            &storage,
            vec![StorageWrite::DocumentCopy {
                record: bad_rec,
                source: DocumentCopySource {
                    id: cur_copy_id,
                    at: DocumentPoint::Current,
                },
            }],
            &ctx,
        )
        .await
        .is_err()
    );
}

async fn c22_uses_bases_for_version_transitions_and_rejects_current_only_history<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    let rec = DocumentCreate::session(id, "session.settings", None);

    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: rec,
            version: 1,
            value: json_obj(json!({ "count": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["count"]),
                    value: json!(2),
                }],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();
    let migrated_at = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Base {
                version: 2,
                value: json_obj(json!({ "count": 3 })),
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    let cur = storage
        .document(id, DocumentPoint::Current, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cur.version, 2);
    assert_eq!(JsonValue::Object(cur.value), json!({ "count": 3 }));

    let hist_err = storage
        .document(id, DocumentPoint::Seq(migrated_at), &ctx)
        .await
        .unwrap_err();
    assert!(matches!(hist_err, StorageError::Request(_)));
    assert!(hist_err
        .to_string()
        .contains("does not retain historical content"));

    let delta_err = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["count"]),
                    value: json!(4),
                }],
            },
        )],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(delta_err
        .to_string()
        .contains("version transition requires a base"));

    commit_writes(&storage, vec![StorageWrite::doc_retire(id)], &ctx)
        .await
        .unwrap();
    assert_eq!(
        storage.document(id, DocumentPoint::Current, &ctx).await.unwrap(),
        None
    );
}

async fn c23_indexes_logical_addresses_and_exact_scope_scans_independently<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id1 = storage.mint_id().await.unwrap();
    let id2 = storage.mint_id().await.unwrap();
    let conv_doc_id = storage.mint_id().await.unwrap();
    let task_id = storage.mint_id().await.unwrap();
    let task_single_id = storage.mint_id().await.unwrap();
    let task_fam_id = storage.mint_id().await.unwrap();
    let task_other_id = storage.mint_id().await.unwrap();

    let created_at = commit_writes(
        &storage,
        vec![
            StorageWrite::Task(pending_task(task_id, root_id, "ready")),
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(id1, "cache", Some("__proto__".to_owned())),
                version: 1,
                value: json_obj(json!({ "owner": "first" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(id2, "cache", Some("constructor".to_owned())),
                version: 1,
                value: json_obj(json!({ "owner": "second" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::conversation(
                    conv_doc_id,
                    root_id,
                    "cache",
                    Some("__proto__".to_owned()),
                    DocumentHistory::Latest,
                    DocumentForkPolicy::Current,
                ),
                version: 1,
                value: json_obj(json!({ "owner": "conversation" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::task(task_single_id, task_id, "task.cache", None),
                version: 1,
                value: json_obj(json!({ "owner": "singleton" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::task(
                    task_fam_id,
                    task_id,
                    "task.cache",
                    Some("member".to_owned()),
                ),
                version: 1,
                value: json_obj(json!({ "owner": "family" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::task(task_other_id, task_id, "task.other", None),
                version: 1,
                value: json_obj(json!({ "owner": "other" })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .find_document(
                &DocumentAddress {
                    kind: "cache".to_owned(),
                    scope: DocumentScope::Session,
                    key: Some("__proto__".to_owned()),
                },
                DocumentPoint::Current,
                &ctx
            )
            .await
            .unwrap()
            .map(|d| d.id),
        Some(id1)
    );

    let p1 = storage
        .scan_documents(
            &DocumentQuery {
                scope: DocumentScope::Session,
                at: DocumentPoint::Current,
                kind: None,
            },
            1,
            None,
            &ctx,
        )
        .await
        .unwrap();
    let p2 = storage
        .scan_documents(
            &DocumentQuery {
                scope: DocumentScope::Session,
                at: DocumentPoint::Current,
                kind: None,
            },
            1,
            p1.next.as_ref(),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        p1.items
            .iter()
            .chain(p2.items.iter())
            .map(|d| d.id)
            .collect::<Vec<_>>(),
        vec![id1, id2]
    );

    let task_filtered = storage
        .scan_documents(
            &DocumentQuery {
                scope: DocumentScope::Task { task_id },
                at: DocumentPoint::Current,
                kind: Some("task.cache".to_owned()),
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        task_filtered.items.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![task_single_id, task_fam_id]
    );

    assert!(
        storage
            .document(task_single_id, DocumentPoint::Seq(created_at), &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("does not retain historical content")
    );
}

async fn c24_keeps_document_lifecycle_failures_atomic_and_empty_lifetime<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id1 = storage.mint_id().await.unwrap();
    let id2 = storage.mint_id().await.unwrap();
    let rec1 = DocumentCreate::session(id1, "singleton", None);
    let rec2 = DocumentCreate::session(id2, "singleton", None);

    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: rec1,
            version: 1,
            value: json_obj(json!({ "value": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let err = commit_writes(
        &storage,
        vec![
            StorageWrite::DocumentCreate {
                record: rec2,
                version: 1,
                value: json_obj(json!({ "value": 2 })),
            },
            StorageWrite::doc_change(
                id1,
                DocumentContent::Delta {
                    version: 1,
                    ops: Vec::new(),
                },
            ),
        ],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("already has a current incarnation"));
    assert_eq!(
        storage.document(id2, DocumentPoint::Current, &ctx).await.unwrap(),
        None
    );

    let empty_id = storage.mint_id().await.unwrap();
    let empty_rec = DocumentCreate::conversation(
        empty_id,
        root_id,
        "singleton",
        Some("empty".to_owned()),
        DocumentHistory::Rewindable,
        DocumentForkPolicy::Initial,
    );
    let empty_at = commit_writes(
        &storage,
        vec![
            StorageWrite::DocumentCreate {
                record: empty_rec.clone(),
                version: 1,
                value: JsonObject::new(),
            },
            StorageWrite::doc_retire(empty_id),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .document(empty_id, DocumentPoint::Current, &ctx)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        storage
            .document(empty_id, DocumentPoint::Seq(empty_at), &ctx)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        storage
            .find_document(&empty_rec.address(), DocumentPoint::Seq(empty_at), &ctx)
            .await
            .unwrap(),
        None
    );
}

async fn c25_refuses_create_and_change_of_one_document_in_either_order<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    for order in ["create first", "change first"] {
        let id = storage.mint_id().await.unwrap();
        let create = StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "twice", Some(order.to_owned())),
            version: 1,
            value: json_obj(json!({ "x": 1 })),
        };
        let change = StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["x"]),
                    value: json!(2),
                }],
            },
        );
        let writes = if order == "create first" {
            vec![create, change]
        } else {
            vec![change, create]
        };
        let err = commit_writes(&storage, writes, &ctx).await.unwrap_err();
        assert!(err.to_string().contains("more than one content command"));
        assert_eq!(
            storage.document(id, DocumentPoint::Current, &ctx).await.unwrap(),
            None
        );
    }
}

async fn c26_rolls_back_record_tables_and_indexes_when_document_command_fails<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let task_id = storage.mint_id().await.unwrap();
    let sub_id = storage.mint_id().await.unwrap();
    let doc_id = storage.mint_id().await.unwrap();

    let task = pending_task(task_id, root_id, "ready");
    let sub = SubmissionRecord {
        trace: None,
        id: sub_id,
        conversation_id: root_id,
        request_id: Some("atomic".to_owned()),
        notify: None,
        state: SubmissionState::InputQueued,
    };
    let rec = DocumentCreate::session(doc_id, "atomic", None);

    let baseline_seq = commit_writes(
        &storage,
        vec![
            StorageWrite::Task(task.clone()),
            StorageWrite::Submission(sub.clone()),
            StorageWrite::DocumentCreate {
                record: rec.clone(),
                version: 1,
                value: json_obj(json!({ "count": 1 })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    let entry_id = storage.mint_id().await.unwrap();
    let conflict_doc_id = storage.mint_id().await.unwrap();
    let mut running = task.clone();
    running.state = TaskState::Running {
        checkpoint: json!({ "phase": "effect" }),
        wake: None,
    };
    let mut failed_sub = sub.clone();
    failed_sub.state = SubmissionState::InputUnanswered {
        entry: None,
        reason: "failed".to_owned(),
        detail: None,
    };

    let err = commit_writes(
        &storage,
        vec![
            StorageWrite::Task(running),
            StorageWrite::Submission(failed_sub),
            StorageWrite::Entry(basic_entry(entry_id, root_id, "transient")),
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(conflict_doc_id, "atomic", None),
                version: 1,
                value: json_obj(json!({ "count": 2 })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("already has a current incarnation"));

    assert_eq!(storage.task(task_id, &ctx).await.unwrap(), Some(task.clone()));
    assert_eq!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Pending),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items,
        vec![task]
    );
    assert_eq!(
        storage
            .submission_by_request(root_id, "atomic", &ctx)
            .await
            .unwrap(),
        Some(sub)
    );
    assert_eq!(storage.entry(entry_id, &ctx).await.unwrap(), None);
    assert_eq!(
        storage
            .document(conflict_doc_id, DocumentPoint::Current, &ctx)
            .await
            .unwrap(),
        None
    );

    let after_seq = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            doc_id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["count"]),
                    value: json!(3),
                }],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();
    assert!(after_seq > baseline_seq);
}

async fn c27_keeps_indexed_special_string_identities_lossless<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let first = "nul\0quote\"slash\\emoji🦀";
    let second = "sql'; DROP TABLE tasks; --日本語";

    let t1_id = storage.mint_id().await.unwrap();
    let t2_id = storage.mint_id().await.unwrap();
    let s1_id = storage.mint_id().await.unwrap();
    let s2_id = storage.mint_id().await.unwrap();
    let dk1_id = storage.mint_id().await.unwrap();
    let dk2_id = storage.mint_id().await.unwrap();
    let df1_id = storage.mint_id().await.unwrap();
    let df2_id = storage.mint_id().await.unwrap();

    let mut t1 = pending_task(t1_id, root_id, "ready");
    t1.kind = first.to_owned();
    let mut t2 = pending_task(t2_id, root_id, "ready");
    t2.kind = second.to_owned();

    commit_writes(
        &storage,
        vec![
            StorageWrite::Task(t1),
            StorageWrite::Task(t2),
            StorageWrite::Submission(SubmissionRecord {
                trace: None,
                id: s1_id,
                conversation_id: root_id,
                request_id: Some(first.to_owned()),
                notify: None,
                state: SubmissionState::InputQueued,
            }),
            StorageWrite::Submission(SubmissionRecord {
                trace: None,
                id: s2_id,
                conversation_id: root_id,
                request_id: Some(second.to_owned()),
                notify: None,
                state: SubmissionState::InputQueued,
            }),
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(dk1_id, first, None),
                version: 1,
                value: json_obj(json!({ "id": "k1" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(dk2_id, second, None),
                version: 1,
                value: json_obj(json!({ "id": "k2" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(df1_id, "family", Some(first.to_owned())),
                version: 1,
                value: json_obj(json!({ "id": "f1" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(df2_id, "family", Some(second.to_owned())),
                version: 1,
                value: json_obj(json!({ "id": "f2" })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .scan_tasks(
                &TaskQuery {
                    kind: Some(first.to_owned()),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![t1_id]
    );
    assert_eq!(
        storage
            .submission_by_request(root_id, first, &ctx)
            .await
            .unwrap()
            .map(|s| s.id),
        Some(s1_id)
    );
    assert_eq!(
        storage
            .submission_by_request(root_id, second, &ctx)
            .await
            .unwrap()
            .map(|s| s.id),
        Some(s2_id)
    );
    assert_eq!(
        storage
            .find_document(
                &DocumentAddress {
                    kind: "family".to_owned(),
                    scope: DocumentScope::Session,
                    key: Some(first.to_owned()),
                },
                DocumentPoint::Current,
                &ctx
            )
            .await
            .unwrap()
            .map(|d| d.id),
        Some(df1_id)
    );
    assert_eq!(
        storage
            .find_document(
                &DocumentAddress {
                    kind: "family".to_owned(),
                    scope: DocumentScope::Session,
                    key: Some(second.to_owned()),
                },
                DocumentPoint::Current,
                &ctx
            )
            .await
            .unwrap()
            .map(|d| d.id),
        Some(df2_id)
    );
}

async fn c28_keeps_global_record_id_namespace_and_rejects_exhausted_minting<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(100, root_id, "m"))],
        &ctx,
    )
    .await
    .unwrap();
    assert_eq!(storage.mint_id().await.unwrap(), 101);

    let err = commit_writes(
        &storage,
        vec![StorageWrite::Task(pending_task(100, root_id, "ready"))],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("ID 100 already belongs to entry"));

    commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(MAX_SAFE_ID, root_id, "last"))],
        &ctx,
    )
    .await
    .unwrap();

    let ex1 = storage.mint_id().await.unwrap_err();
    let ex2 = storage.mint_id().await.unwrap_err();
    assert!(ex1.to_string().contains("ID space is exhausted"));
    assert!(ex2.to_string().contains("ID space is exhausted"));
}

async fn c29_commits_batches_in_order_each_with_its_seq<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let first_id = storage.mint_id().await.unwrap();
    let last_id = storage.mint_id().await.unwrap();
    let doc_id = storage.mint_id().await.unwrap();

    let batches = vec![
        vec![
            StorageWrite::Entry(basic_entry(first_id, root_id, "m")),
            StorageWrite::DocumentCreate {
                record: DocumentCreate::conversation(
                    doc_id,
                    root_id,
                    "batch.doc",
                    None,
                    DocumentHistory::Latest,
                    DocumentForkPolicy::Initial,
                ),
                version: 1,
                value: json_obj(json!({ "count": 1 })),
            },
        ],
        vec![StorageWrite::doc_change(
            doc_id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["count"]),
                    value: json!(2),
                }],
            },
        )],
        vec![StorageWrite::Entry(basic_entry(last_id, root_id, "m"))],
    ];

    let mut receipts = Vec::new();
    let res = storage
        .commit(
            &batches,
            &mut |idx, seq| receipts.push((idx, seq)),
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(res.stored, 3);
    assert_eq!(res.refused, None);
    assert_eq!(
        receipts.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert!(receipts[1].1 > receipts[0].1 && receipts[2].1 > receipts[1].1);
    assert_eq!(
        JsonValue::Object(
            storage
                .document(doc_id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "count": 2 })
    );
}

async fn c30_stores_batches_before_first_refused_and_none_after<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let first_id = storage.mint_id().await.unwrap();
    let task_id = storage.mint_id().await.unwrap();
    let after_id = storage.mint_id().await.unwrap();

    let batches = vec![
        vec![StorageWrite::Entry(basic_entry(first_id, root_id, "m"))],
        vec![
            StorageWrite::Task(pending_task(task_id, root_id, "ready")),
            StorageWrite::Entry(basic_entry(first_id, root_id, "m")),
        ],
        vec![StorageWrite::Entry(basic_entry(after_id, root_id, "m"))],
    ];
    let mut receipts = Vec::new();
    let res = storage
        .commit(&batches, &mut |idx, _| receipts.push(idx), &ctx)
        .await
        .unwrap();
    assert_eq!(res.stored, 1);
    assert!(
        res.refused
            .unwrap()
            .to_string()
            .contains(&format!("ID {first_id} already belongs to entry"))
    );
    assert_eq!(receipts, vec![0]);
    assert!(storage.entry(first_id, &ctx).await.unwrap().is_some());
    assert!(storage.entry(after_id, &ctx).await.unwrap().is_none());
    assert!(
        storage
            .scan_tasks(&TaskQuery::default(), 10, None, &ctx)
            .await
            .unwrap()
            .items
            .is_empty()
    );
}

async fn c31_refuses_later_batch_with_malformed_actions_keeping_earlier<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let doc_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(doc_id, "staged", None),
            version: 1,
            value: json_obj(json!({ "n": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let first_id = storage.mint_id().await.unwrap();
    let second_id = storage.mint_id().await.unwrap();
    let after_id = storage.mint_id().await.unwrap();
    let batches = vec![
        vec![StorageWrite::Entry(basic_entry(first_id, root_id, "m"))],
        vec![
            StorageWrite::Entry(basic_entry(second_id, root_id, "m")),
            StorageWrite::doc_retire(doc_id),
            StorageWrite::doc_retire(doc_id),
        ],
        vec![StorageWrite::Entry(basic_entry(after_id, root_id, "m"))],
    ];
    let mut receipts = Vec::new();
    let res = storage
        .commit(&batches, &mut |idx, _| receipts.push(idx), &ctx)
        .await
        .unwrap();
    assert_eq!(res.stored, 1);
    assert!(res.refused.is_some());
    assert_eq!(receipts, vec![0]);
    assert!(storage.entry(first_id, &ctx).await.unwrap().is_some());
    assert!(storage.entry(second_id, &ctx).await.unwrap().is_none());
    assert!(storage.entry(after_id, &ctx).await.unwrap().is_none());
    assert_eq!(
        JsonValue::Object(
            storage
                .document(doc_id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "n": 1 })
    );
}

async fn c32_resolves_batched_copy_against_earlier_batches<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let child_id = storage.mint_id().await.unwrap();
    let source_id = storage.mint_id().await.unwrap();
    let copy_id = storage.mint_id().await.unwrap();

    let mk_rec = |id: i64, cid: i64| {
        DocumentCreate::conversation(
            id,
            cid,
            "batch.copy",
            None,
            DocumentHistory::Rewindable,
            DocumentForkPolicy::AsOf,
        )
    };

    let mut seqs = Vec::new();
    let batches = vec![
        vec![StorageWrite::DocumentCreate {
            record: mk_rec(source_id, root_id),
            version: 1,
            value: json_obj(json!({ "count": 1 })),
        }],
        vec![StorageWrite::doc_change(
            source_id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["count"]),
                    value: json!(2),
                }],
            },
        )],
        vec![
            StorageWrite::Conversation(ConversationRecord::root(child_id)),
            StorageWrite::DocumentCopy {
                record: mk_rec(copy_id, child_id),
                source: DocumentCopySource {
                    id: source_id,
                    at: DocumentPoint::Current,
                },
            },
        ],
    ];
    let res = storage
        .commit(&batches, &mut |_, seq| seqs.push(seq), &ctx)
        .await
        .unwrap();
    assert_eq!(res.stored, 3);
    assert_eq!(
        JsonValue::Object(
            storage
                .document(copy_id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "count": 2 })
    );
    assert_eq!(
        JsonValue::Object(
            storage
                .document(source_id, DocumentPoint::Seq(seqs[0]), &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "count": 1 })
    );
}

async fn c33_rejects_every_operation_after_close<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    storage.close(&ctx).await.unwrap();
    assert!(matches!(
        storage.conversation(ROOT_CONVERSATION_ID, &ctx).await,
        Err(StorageError::Closed(_))
    ));
    assert!(matches!(
        commit_writes(
            &storage,
            vec![StorageWrite::Conversation(ConversationRecord::root(
                ROOT_CONVERSATION_ID
            ))],
            &ctx
        )
        .await,
        Err(StorageError::Closed(_))
    ));
    assert!(matches!(
        storage.mint_id().await,
        Err(StorageError::Closed(_))
    ));
}

// ─── Additional Granular Edge-Case Conformance Cases (c34..c72) ──────────────

async fn c34_cas_expected_seq_accepts_matching_and_refuses_stale_revision<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    let s1 = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "cas.doc", None),
            version: 1,
            value: json_obj(json!({ "v": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let s2 = commit_writes(
        &storage,
        vec![StorageWrite::doc_change_cas(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["v"]),
                    value: json!(2),
                }],
            },
            s1,
        )],
        &ctx,
    )
    .await
    .unwrap();

    let stale_err = commit_writes(
        &storage,
        vec![StorageWrite::doc_change_cas(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["v"]),
                    value: json!(99),
                }],
            },
            s1,
        )],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(matches!(stale_err, StorageError::Conflict(_)));
    assert!(stale_err.to_string().contains("CAS conflict"));

    let cur = storage
        .document(id, DocumentPoint::Current, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cur.latest_seq, s2);
    assert_eq!(JsonValue::Object(cur.value), json!({ "v": 2 }));
}

async fn c35_cas_retire_expected_seq_conflict_leaves_document_alive<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    let s1 = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "cas.retire", None),
            version: 1,
            value: json_obj(json!({ "v": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();
    let s2 = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["v"]),
                    value: json!(2),
                }],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    assert!(
        commit_writes(&storage, vec![StorageWrite::doc_retire_cas(id, s1)], &ctx)
            .await
            .is_err()
    );
    assert!(
        storage
            .document(id, DocumentPoint::Current, &ctx)
            .await
            .unwrap()
            .is_some()
    );
    commit_writes(&storage, vec![StorageWrite::doc_retire_cas(id, s2)], &ctx)
        .await
        .unwrap();
    assert_eq!(
        storage.document(id, DocumentPoint::Current, &ctx).await.unwrap(),
        None
    );
}

async fn c36_multi_batch_cas_commits_winner_and_refuses_second_conflicting_batch<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    let s1 = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "cas.multi", None),
            version: 1,
            value: json_obj(json!({ "count": 0 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let batches = vec![
        vec![StorageWrite::doc_change_cas(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["count"]),
                    value: json!(1),
                }],
            },
            s1,
        )],
        vec![StorageWrite::doc_change_cas(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![DeltaOp::Set {
                    path: path(&["count"]),
                    value: json!(2),
                }],
            },
            s1,
        )],
    ];
    let res = storage.commit(&batches, &mut |_, _| {}, &ctx).await.unwrap();
    assert_eq!(res.stored, 1);
    assert!(res.refused.is_some());
    assert_eq!(
        JsonValue::Object(
            storage
                .document(id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "count": 1 })
    );
}

async fn c37_replays_all_seven_chord_delta_ops_accurately<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::conversation(
                id,
                root_id,
                "delta.all",
                None,
                DocumentHistory::Rewindable,
                DocumentForkPolicy::AsOf,
            ),
            version: 1,
            value: json_obj(json!({
                "greeting": "hello world",
                "obsolete": true,
                "list": ["a", "b", "c"],
                "perm": [10, 20, 30],
                "count": 1
            })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![
                    DeltaOp::Set {
                        path: path(&["count"]),
                        value: json!(42),
                    },
                    DeltaOp::Delete {
                        path: path(&["obsolete"]),
                    },
                    DeltaOp::Truncate {
                        path: path(&["greeting"]),
                        drop_utf16_units: 6, // drop "hello "
                    },
                    DeltaOp::Append {
                        path: path(&["greeting"]),
                        text: "!".to_owned(),
                    },
                    DeltaOp::Splice {
                        path: path(&["list"]),
                        index: 1,
                        remove: 1,
                        items: vec![json!("B1"), json!("B2")],
                    },
                    DeltaOp::Permute {
                        path: path(&["perm"]),
                        order: vec![2, 0, 1],
                    },
                ],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    let doc = storage
        .document(id, DocumentPoint::Current, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        JsonValue::Object(doc.value),
        json!({
            "greeting": "world!",
            "list": ["a", "B1", "B2", "c"],
            "perm": [30, 10, 20],
            "count": 42
        })
    );
}

async fn c38_utf16_surrogate_pair_truncate_and_append_delta_roundtrip<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    // "🦀" is 2 UTF-16 code units!
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "utf16.doc", None),
            version: 1,
            value: json_obj(json!({ "text": "🦀rust" })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![
                    DeltaOp::Truncate {
                        path: path(&["text"]),
                        drop_utf16_units: 2,
                    },
                    DeltaOp::Append {
                        path: path(&["text"]),
                        text: "-durable".to_owned(),
                    },
                ],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        JsonValue::Object(
            storage
                .document(id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "text": "rust-durable" })
    );
}

async fn c39_distinguishes_singleton_from_empty_family_key<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let single_id = storage.mint_id().await.unwrap();
    let empty_key_id = storage.mint_id().await.unwrap();

    commit_writes(
        &storage,
        vec![
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(single_id, "same.kind", None),
                version: 1,
                value: json_obj(json!({ "which": "singleton" })),
            },
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(
                    empty_key_id,
                    "same.kind",
                    Some(String::new()),
                ),
                version: 1,
                value: json_obj(json!({ "which": "empty-family-key" })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .find_document(
                &DocumentAddress {
                    kind: "same.kind".to_owned(),
                    scope: DocumentScope::Session,
                    key: None,
                },
                DocumentPoint::Current,
                &ctx
            )
            .await
            .unwrap()
            .map(|r| r.id),
        Some(single_id)
    );
    assert_eq!(
        storage
            .find_document(
                &DocumentAddress {
                    kind: "same.kind".to_owned(),
                    scope: DocumentScope::Session,
                    key: Some(String::new()),
                },
                DocumentPoint::Current,
                &ctx
            )
            .await
            .unwrap()
            .map(|r| r.id),
        Some(empty_key_id)
    );
}

async fn c40_retire_then_create_at_same_address_in_one_batch<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let id1 = storage.mint_id().await.unwrap();
    let id2 = storage.mint_id().await.unwrap();

    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id1, "replace.addr", None),
            version: 1,
            value: json_obj(json!({ "gen": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    commit_writes(
        &storage,
        vec![
            StorageWrite::doc_retire(id1),
            StorageWrite::DocumentCreate {
                record: DocumentCreate::session(id2, "replace.addr", None),
                version: 1,
                value: json_obj(json!({ "gen": 2 })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .find_document(
                &DocumentAddress {
                    kind: "replace.addr".to_owned(),
                    scope: DocumentScope::Session,
                    key: None,
                },
                DocumentPoint::Current,
                &ctx
            )
            .await
            .unwrap()
            .map(|r| r.id),
        Some(id2)
    );
}

async fn c41_refuses_change_or_retire_of_unknown_document<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let err1 = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            999,
            DocumentContent::Base {
                version: 1,
                value: JsonObject::new(),
            },
        )],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err1.to_string().contains("Unknown document: 999"));

    let err2 = commit_writes(&storage, vec![StorageWrite::doc_retire(999)], &ctx)
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("Unknown document: 999"));
}

async fn c42_refuses_change_or_retire_of_already_retired_document<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "ret.doc", None),
            version: 1,
            value: json_obj(json!({ "a": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();
    commit_writes(&storage, vec![StorageWrite::doc_retire(id)], &ctx)
        .await
        .unwrap();

    let err1 = commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Base {
                version: 1,
                value: json_obj(json!({ "a": 2 })),
            },
        )],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err1.to_string().contains("is retired"));

    let err2 = commit_writes(&storage, vec![StorageWrite::doc_retire(id)], &ctx)
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("is retired"));
}

async fn c43_refuses_two_changes_of_same_document_in_single_batch<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "two.changes", None),
            version: 1,
            value: json_obj(json!({ "a": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let err = commit_writes(
        &storage,
        vec![
            StorageWrite::doc_change(
                id,
                DocumentContent::Delta {
                    version: 1,
                    ops: vec![DeltaOp::Set {
                        path: path(&["a"]),
                        value: json!(2),
                    }],
                },
            ),
            StorageWrite::doc_change(
                id,
                DocumentContent::Delta {
                    version: 1,
                    ops: vec![DeltaOp::Set {
                        path: path(&["a"]),
                        value: json!(3),
                    }],
                },
            ),
        ],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("more than one content command"));
}

async fn c44_refuses_duplicate_entry_or_conversation_or_document_id_in_same_batch<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let dup_id = storage.mint_id().await.unwrap();

    let e_err = commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(basic_entry(dup_id, root_id, "a")),
            StorageWrite::Entry(basic_entry(dup_id, root_id, "b")),
        ],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(e_err.to_string().contains("written more than once"));

    let c_err = commit_writes(
        &storage,
        vec![
            StorageWrite::Conversation(ConversationRecord::root(dup_id)),
            StorageWrite::Conversation(ConversationRecord::root(dup_id)),
        ],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(c_err.to_string().contains("written more than once"));

    let t_s_err = commit_writes(
        &storage,
        vec![
            StorageWrite::Task(pending_task(dup_id, root_id, "ready")),
            StorageWrite::Submission(SubmissionRecord {
                trace: None,
                id: dup_id,
                conversation_id: root_id,
                request_id: None,
                notify: None,
                state: SubmissionState::InputQueued,
            }),
        ],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(t_s_err.to_string().contains("written as two record types"));
}

async fn c45_coalesces_multiple_task_updates_across_group_commit_batches<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let tid = storage.mint_id().await.unwrap();
    let t_pending = pending_task(tid, root_id, "init");
    let mut t_running = t_pending.clone();
    t_running.state = TaskState::Running {
        checkpoint: json!({ "phase": "work" }),
        wake: None,
    };
    let mut t_term = t_pending.clone();
    t_term.state = TaskState::Terminal {
        outcome: TaskOutcome::Completed {
            result: json!("done"),
        },
    };

    let batches = vec![
        vec![StorageWrite::Task(t_pending)],
        vec![StorageWrite::Task(t_running)],
        vec![StorageWrite::Task(t_term.clone())],
    ];
    let res = storage.commit(&batches, &mut |_, _| {}, &ctx).await.unwrap();
    assert_eq!(res.stored, 3);
    assert_eq!(storage.task(tid, &ctx).await.unwrap(), Some(t_term));
    assert!(
        storage
            .scan_tasks(
                &TaskQuery {
                    status: Some(TaskStatus::Pending),
                    ..Default::default()
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items
            .is_empty()
    );
}

async fn c46_clears_submission_request_id_index_when_replaced_without_request_id<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let sid = storage.mint_id().await.unwrap();
    let sub_with_req = SubmissionRecord {
        trace: None,
        id: sid,
        conversation_id: root_id,
        request_id: Some("req-temp".to_owned()),
        notify: None,
        state: SubmissionState::InputQueued,
    };
    commit_writes(
        &storage,
        vec![StorageWrite::Submission(sub_with_req.clone())],
        &ctx,
    )
    .await
    .unwrap();
    assert!(
        storage
            .submission_by_request(root_id, "req-temp", &ctx)
            .await
            .unwrap()
            .is_some()
    );

    let mut sub_no_req = sub_with_req;
    sub_no_req.request_id = None;
    commit_writes(&storage, vec![StorageWrite::Submission(sub_no_req)], &ctx)
        .await
        .unwrap();
    assert_eq!(
        storage
            .submission_by_request(root_id, "req-temp", &ctx)
            .await
            .unwrap(),
        None
    );
}

async fn c47_round_trips_all_task_outcomes_and_telemetry_metadata<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let outcomes = vec![
        TaskOutcome::Completed {
            result: JsonValue::Null,
        },
        TaskOutcome::Failed {
            error: TaskOutcomeError {
                message: "boom".to_owned(),
                detail: Some(json!({ "code": 500 })),
            },
            result: Some(json!("partial")),
        },
        TaskOutcome::Aborted {
            reason: Some("user_cancelled".to_owned()),
            result: None,
        },
        TaskOutcome::Orphaned {
            reason: "missing_task".to_owned(),
        },
        TaskOutcome::Faulted {
            error: TaskOutcomeError::new("no_progress"),
        },
    ];

    let mut expected = Vec::new();
    for (idx, outcome) in outcomes.into_iter().enumerate() {
        let id = storage.mint_id().await.unwrap();
        let mut t = pending_task(id, root_id, "p");
        let mut carrier = BTreeMap::new();
        carrier.insert("traceparent".to_owned(), format!("00-trace-{idx}"));
        t.trace = Some(carrier.clone());
        t.links = Some(vec![carrier]);
        t.abort_reason = Some(TaskAbortReason::Restart);
        t.abandon_on_restart = Some(true);
        t.started_at = Some(1_000);
        t.ended_at = Some(2_000);
        t.restarts = Some(2);
        t.state = TaskState::Terminal { outcome };
        expected.push(t);
    }

    commit_writes(
        &storage,
        expected.iter().cloned().map(StorageWrite::Task).collect(),
        &ctx,
    )
    .await
    .unwrap();

    for exp in expected {
        assert_eq!(storage.task(exp.id, &ctx).await.unwrap(), Some(exp));
    }
}

async fn c48_round_trips_entry_model_messages_and_context_edits<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id1 = storage.mint_id().await.unwrap();
    let id2 = storage.mint_id().await.unwrap();

    let msg1 = Message::User(UserMessage {
        content: UserContent::from("first user turn"),
        timestamp: 1_700_000_000_000,
    });
    let msg_repl = Message::User(UserMessage {
        content: UserContent::from("compacted replacement"),
        timestamp: 1_700_000_000_500,
    });

    let e1 = EntryRecord {
        id: id1,
        conversation_id: root_id,
        kind: "pi.user".to_owned(),
        model: Some(vec![msg1]),
        data: Some(JsonValue::Null),
        head: None,
        edits: None,
        by_task_id: None,
    };
    let e2 = EntryRecord {
        id: id2,
        conversation_id: root_id,
        kind: "pi.compaction".to_owned(),
        model: None,
        data: Some(json!({ "tokensSaved": 1024 })),
        head: Some(id1),
        edits: Some(vec![
            ContextEdit::Omit { target: id1 },
            ContextEdit::Replace {
                target: id1,
                messages: vec![msg_repl],
            },
        ]),
        by_task_id: Some(77),
    };

    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(e1.clone()),
            StorageWrite::Entry(e2.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(storage.entry(id1, &ctx).await.unwrap().unwrap().entry, e1);
    assert_eq!(storage.entry(id2, &ctx).await.unwrap().unwrap().entry, e2);
}

async fn c49_fork_aware_search_entries_excludes_post_fork_parent_entries<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let e1_id = storage.mint_id().await.unwrap();
    let e2_id = storage.mint_id().await.unwrap();

    let mut e1 = basic_entry(e1_id, root_id, "pi.user");
    e1.data = Some(json!({ "text": "quantum entanglement protocol alpha" }));
    let mut e2 = basic_entry(e2_id, root_id, "pi.user");
    e2.data = Some(json!({ "text": "postfork secret banana" }));

    commit_writes(
        &storage,
        vec![StorageWrite::Entry(e1), StorageWrite::Entry(e2)],
        &ctx,
    )
    .await
    .unwrap();

    let child_id = storage.mint_id().await.unwrap();
    let e3_id = storage.mint_id().await.unwrap();
    let mut e3 = basic_entry(e3_id, child_id, "pi.assistant");
    e3.data = Some(json!({ "text": "quantum teleportation child branch" }));

    commit_writes(
        &storage,
        vec![
            StorageWrite::Conversation(ConversationRecord {
                id: child_id,
                parent: Some(ConversationParent {
                    conversation_id: root_id,
                    at: e1_id,
                }),
                owner: None,
            }),
            StorageWrite::Entry(e3),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let child_quantum = storage
        .search_entries(&EntrySearchQuery::new(child_id, "quantum"), 10, &ctx)
        .await
        .unwrap();
    assert_eq!(child_quantum.len(), 2);

    let child_banana = storage
        .search_entries(&EntrySearchQuery::new(child_id, "banana"), 10, &ctx)
        .await
        .unwrap();
    assert!(child_banana.is_empty());

    let root_banana = storage
        .search_entries(&EntrySearchQuery::new(root_id, "banana"), 10, &ctx)
        .await
        .unwrap();
    assert_eq!(root_banana.len(), 1);
    assert_eq!(root_banana[0].entry.id, e2_id);
}

async fn c50_delivers_consumes_and_expires_signals_across_durable_tasks<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let tok: rpi_durable::SignalToken<JsonValue> = define_signal(SignalDefinition {
        name: "approval.decision".to_owned(),
        version: 1,
        schema: rpi_schema::obj_open([("approved", rpi_schema::req(rpi_schema::bool_schema()))]),
        migrate: None,
    })
    .unwrap();

    let tid = storage.mint_id().await.unwrap();
    let mut sleeping = pending_task(tid, root_id, "parked");
    let sig_key = tok.key("req-1").unwrap();
    sleeping.state = TaskState::Sleeping {
        checkpoint: json!({ "phase": "parked" }),
        until: Some(5_000),
        signals: Some(vec![sig_key.clone()]),
    };
    check_sleep(
        Some(5_000),
        Some(std::slice::from_ref(&sig_key)),
        None,
        tid,
    )
    .unwrap();
    commit_writes(&storage, vec![StorageWrite::Task(sleeping)], &ctx)
        .await
        .unwrap();

    let fetched = storage.task(tid, &ctx).await.unwrap();
    let invalid = deliver_signal(fetched.as_ref(), &tok, "req-1", &json!({ "approved": "nope" }), 1_000);
    assert_eq!(invalid.result, SignalResult::Invalid);

    let delivered = deliver_signal(fetched.as_ref(), &tok, "req-1", &json!({ "approved": true }), 1_000);
    assert_eq!(delivered.result, SignalResult::Delivered);
    let updated_task = delivered.record.unwrap();
    commit_writes(&storage, vec![StorageWrite::Task(updated_task)], &ctx)
        .await
        .unwrap();

    let stored = storage.task(tid, &ctx).await.unwrap().unwrap();
    let dup = deliver_signal(Some(&stored), &tok, "req-1", &json!({ "approved": false }), 1_000);
    assert_eq!(dup.result, SignalResult::Duplicate);

    assert!(sleep_due(
        Some(5_000),
        Some(std::slice::from_ref(&sig_key)),
        stored.memos.as_ref(),
        1_000
    ));
    let woken = sleep_wake(
        Some(5_000),
        Some(std::slice::from_ref(&sig_key)),
        stored.memos.as_ref(),
        1_000,
    )
    .unwrap();
    assert_eq!(
        woken.wake,
        WakeReason::Signal {
            signal: "approval.decision".to_owned(),
            key: "req-1".to_owned(),
        }
    );
    let state_val = read_signal(stored.memos.as_ref(), &tok, "req-1")
        .unwrap()
        .unwrap();
    assert_eq!(state_val, SignalState::Value(json!({ "approved": true })));
}

async fn c51_rejects_malformed_cursors_with_request_error_without_closing_storage<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;

    let mut bad_after = Cursor::new();
    bad_after.insert("after".to_owned(), json!("not-an-int"));
    assert!(matches!(
        storage
            .scan_conversations(&ConversationQuery::default(), 10, Some(&bad_after), &ctx)
            .await,
        Err(StorageError::Request(_))
    ));
    assert!(matches!(
        storage
            .scan_documents(
                &DocumentQuery {
                    scope: DocumentScope::Session,
                    at: DocumentPoint::Current,
                    kind: None
                },
                10,
                Some(&bad_after),
                &ctx
            )
            .await,
        Err(StorageError::Request(_))
    ));

    let mut bad_order = Cursor::new();
    bad_order.insert("after".to_owned(), json!(1));
    bad_order.insert("order".to_owned(), json!("sideways"));
    assert!(matches!(
        storage
            .scan_entries(&EntryQuery::new(root_id), 10, Some(&bad_order), &ctx)
            .await,
        Err(StorageError::Request(_))
    ));

    // Storage remains healthy after request errors
    assert_eq!(
        storage.conversation(root_id, &ctx).await.unwrap(),
        Some(ConversationRecord::root(root_id))
    );
}

async fn c52_legacy_cursor_without_order_continues_in_default_scan_order<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let e1 = storage.mint_id().await.unwrap();
    let e2 = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(basic_entry(e1, root_id, "m")),
            StorageWrite::Entry(basic_entry(e2, root_id, "m")),
        ],
        &ctx,
    )
    .await
    .unwrap();

    // `scan_entries` defaults to descending, so `after: e2` without `order` yields `[e1]`.
    let mut legacy = Cursor::new();
    legacy.insert("after".to_owned(), json!(e2));
    let page = storage
        .scan_entries(&EntryQuery::new(root_id), 10, Some(&legacy), &ctx)
        .await
        .unwrap();
    assert_eq!(page.items.iter().map(|e| e.id).collect::<Vec<_>>(), vec![e1]);
}

async fn c53_aborted_context_rejects_read_with_aborted_without_poisoning_storage<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;

    let controller = AbortController::new();
    controller.abort("caller cancelled");
    let aborted_ctx = ctx.with_abort_signal(controller.signal());

    assert!(matches!(
        storage.conversation(root_id, &aborted_ctx).await,
        Err(StorageError::Aborted(_))
    ));
    assert_eq!(
        storage.conversation(root_id, &ctx).await.unwrap(),
        Some(ConversationRecord::root(root_id))
    );
}

async fn c54_stores_large_rows_over_8kib_and_batches_over_120_rows<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;

    // 20KB string exercises `insertBound` (> 8 KiB threshold) in SqliteStorage!
    let big_blob = "x".repeat(20 * 1024);
    let big_doc_id = storage.mint_id().await.unwrap();
    let mut writes = vec![StorageWrite::DocumentCreate {
        record: DocumentCreate::session(big_doc_id, "large.doc", None),
        version: 1,
        value: json_obj(json!({ "payload": big_blob })),
    }];

    // 130 entries in one batch exercises multi-row batching!
    for i in 0..130 {
        let eid = storage.mint_id().await.unwrap();
        let mut e = basic_entry(eid, root_id, "bulk");
        e.data = Some(json!({ "idx": i }));
        writes.push(StorageWrite::Entry(e));
    }

    commit_writes(&storage, writes, &ctx).await.unwrap();

    let loaded = storage
        .document(big_doc_id, DocumentPoint::Current, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.value.get("payload"), Some(&json!(big_blob)));

    let page = storage
        .scan_entries(&EntryQuery::new(root_id), 200, None, &ctx)
        .await
        .unwrap();
    assert_eq!(page.items.len(), 130);
}

async fn c55_handles_mix_of_small_and_large_rows_in_same_table_flush<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let small_id = storage.mint_id().await.unwrap();
    let large_id = storage.mint_id().await.unwrap();
    let large_2_id = storage.mint_id().await.unwrap();

    let mut e_small = basic_entry(small_id, root_id, "small");
    e_small.data = Some(json!("tiny"));
    let mut e_large1 = basic_entry(large_id, root_id, "large1");
    e_large1.data = Some(json!("L".repeat(12_000)));
    let mut e_large2 = basic_entry(large_2_id, root_id, "large2");
    e_large2.data = Some(json!("M".repeat(15_000)));

    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(e_small.clone()),
            StorageWrite::Entry(e_large1.clone()),
            StorageWrite::Entry(e_large2.clone()),
        ],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(storage.entry(small_id, &ctx).await.unwrap().unwrap().entry, e_small);
    assert_eq!(storage.entry(large_id, &ctx).await.unwrap().unwrap().entry, e_large1);
    assert_eq!(storage.entry(large_2_id, &ctx).await.unwrap().unwrap().entry, e_large2);
}

async fn c56_scan_entries_respects_inclusive_min_and_max_bounds<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(storage.mint_id().await.unwrap());
    }
    commit_writes(
        &storage,
        ids.iter()
            .map(|&id| StorageWrite::Entry(basic_entry(id, root_id, "m")))
            .collect(),
        &ctx,
    )
    .await
    .unwrap();

    let desc = storage
        .scan_entries(
            &EntryQuery {
                conversation_id: root_id,
                min_entry_id: Some(ids[1]),
                max_entry_id: Some(ids[3]),
                order: Some(ScanOrder::Descending),
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        desc.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![ids[3], ids[2], ids[1]]
    );

    let asc = storage
        .scan_entries(
            &EntryQuery {
                conversation_id: root_id,
                min_entry_id: Some(ids[1]),
                max_entry_id: Some(ids[3]),
                order: Some(ScanOrder::Ascending),
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        asc.items.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![ids[1], ids[2], ids[3]]
    );
}

async fn c57_scan_entries_inverted_bounds_returns_empty_page<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let eid = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(eid, root_id, "m"))],
        &ctx,
    )
    .await
    .unwrap();

    let empty = storage
        .scan_entries(
            &EntryQuery {
                conversation_id: root_id,
                min_entry_id: Some(100),
                max_entry_id: Some(50),
                order: None,
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert!(empty.items.is_empty());
    assert_eq!(empty.next, None);
}

async fn c58_find_latest_head_marker_unknown_conversation_is_request_error<S: Storage>(storage: S) {
    let ctx = background_context();
    let err = storage
        .find_latest_head_marker(42_424, None, &ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Request(_)));
    assert!(err.to_string().contains("Unknown conversation"));
}

async fn c59_document_missing_id_returns_none_at_current_and_seq<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    assert_eq!(
        storage.document(777, DocumentPoint::Current, &ctx).await.unwrap(),
        None
    );
    assert_eq!(
        storage.document(777, DocumentPoint::Seq(1), &ctx).await.unwrap(),
        None
    );
}

async fn c60_rewindable_document_before_created_at_returns_none<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let before_seq = commit_writes(
        &storage,
        vec![StorageWrite::Entry(basic_entry(
            storage.mint_id().await.unwrap(),
            root_id,
            "m",
        ))],
        &ctx,
    )
    .await
    .unwrap();
    let doc_id = storage.mint_id().await.unwrap();
    let created_seq = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::conversation(
                doc_id,
                root_id,
                "rew",
                None,
                DocumentHistory::Rewindable,
                DocumentForkPolicy::AsOf,
            ),
            version: 1,
            value: json_obj(json!({ "ok": true })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .document(doc_id, DocumentPoint::Seq(before_seq), &ctx)
            .await
            .unwrap(),
        None
    );
    assert!(
        storage
            .document(doc_id, DocumentPoint::Seq(created_seq), &ctx)
            .await
            .unwrap()
            .is_some()
    );
}

async fn c61_document_copy_rejects_session_scoped_or_task_scoped_source<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let sess_doc_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(sess_doc_id, "sess.only", None),
            version: 1,
            value: json_obj(json!({ "x": 1 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    let copy_id = storage.mint_id().await.unwrap();
    let err = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCopy {
            record: DocumentCreate::conversation(
                copy_id,
                root_id,
                "sess.only",
                None,
                DocumentHistory::Latest,
                DocumentForkPolicy::Current,
            ),
            source: DocumentCopySource {
                id: sess_doc_id,
                at: DocumentPoint::Current,
            },
        }],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("was rejected"));
}

async fn c62_document_copy_rejects_historical_point_on_latest_only_source<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let child_id = storage.mint_id().await.unwrap();
    let src_id = storage.mint_id().await.unwrap();
    let created_seq = commit_writes(
        &storage,
        vec![
            StorageWrite::Conversation(ConversationRecord::root(child_id)),
            StorageWrite::DocumentCreate {
                record: DocumentCreate::conversation(
                    src_id,
                    root_id,
                    "latest.src",
                    None,
                    DocumentHistory::Latest,
                    DocumentForkPolicy::Current,
                ),
                version: 1,
                value: json_obj(json!({ "x": 1 })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    let copy_id = storage.mint_id().await.unwrap();
    let err = commit_writes(
        &storage,
        vec![StorageWrite::DocumentCopy {
            record: DocumentCreate::conversation(
                copy_id,
                child_id,
                "latest.src",
                None,
                DocumentHistory::Latest,
                DocumentForkPolicy::Current,
            ),
            source: DocumentCopySource {
                id: src_id,
                at: DocumentPoint::Seq(created_seq),
            },
        }],
        &ctx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("does not retain historical content"));
}

async fn c63_scan_tasks_combines_conversation_kind_status_abort_and_background<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let other_conv = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Conversation(ConversationRecord::root(other_conv))],
        &ctx,
    )
    .await
    .unwrap();

    let target_id = storage.mint_id().await.unwrap();
    let noise1_id = storage.mint_id().await.unwrap();
    let noise2_id = storage.mint_id().await.unwrap();

    let mut target = pending_task(target_id, root_id, "run");
    target.kind = "special.job".to_owned();
    target.background = true;
    target.abort_requested = true;
    target.state = TaskState::Running {
        checkpoint: json!({ "phase": "run" }),
        wake: None,
    };

    let mut noise1 = target.clone();
    noise1.id = noise1_id;
    noise1.background = false;

    let mut noise2 = target.clone();
    noise2.id = noise2_id;
    noise2.conversation_id = other_conv;

    commit_writes(
        &storage,
        vec![
            StorageWrite::Task(target.clone()),
            StorageWrite::Task(noise1),
            StorageWrite::Task(noise2),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let found = storage
        .scan_tasks(
            &TaskQuery {
                conversation_id: Some(root_id),
                kind: Some("special.job".to_owned()),
                status: Some(TaskStatus::Running),
                abort_requested: Some(true),
                background: Some(true),
                order: None,
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(found.items, vec![target]);
}

async fn c64_idempotent_double_close_resolves_cleanly<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    storage.close(&ctx).await.unwrap();
    storage.close(&ctx).await.unwrap();
}

async fn c65_concurrent_reads_and_mints_interleaved_with_commits<S: Storage>(storage: S) {
    let storage = std::sync::Arc::new(storage);
    let ctx = background_context();
    let root_id = create_root(&storage).await;

    let mut handles = Vec::new();
    for i in 0..10 {
        let s = std::sync::Arc::clone(&storage);
        let c = ctx.clone();
        handles.push(tokio::spawn(async move {
            let eid = s.mint_id().await.unwrap();
            let mut e = basic_entry(eid, root_id, "concurrent");
            e.data = Some(json!({ "worker": i }));
            commit_writes(&s, vec![StorageWrite::Entry(e)], &c)
                .await
                .unwrap();
            let read_back = s.entry(eid, &c).await.unwrap();
            assert!(read_back.is_some());
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let all = storage
        .scan_entries(&EntryQuery::new(root_id), 50, None, &ctx)
        .await
        .unwrap();
    assert_eq!(all.items.len(), 10);
}

async fn c66_compacts_current_only_document_revisions_on_new_base_and_retire<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::conversation(
                id,
                root_id,
                "compact.me",
                None,
                DocumentHistory::Latest,
                DocumentForkPolicy::Initial,
            ),
            version: 1,
            value: json_obj(json!({ "step": 0 })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    for step in 1..=5 {
        commit_writes(
            &storage,
            vec![StorageWrite::doc_change(
                id,
                DocumentContent::Delta {
                    version: 1,
                    ops: vec![DeltaOp::Set {
                        path: path(&["step"]),
                        value: json!(step),
                    }],
                },
            )],
            &ctx,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        storage
            .document(id, DocumentPoint::Current, &ctx)
            .await
            .unwrap()
            .unwrap()
            .deltas_since_base,
        5
    );

    // Writing a new Base resets `deltas_since_base` to 0 and drops prior deltas on `latest` docs!
    commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Base {
                version: 1,
                value: json_obj(json!({ "step": 100 })),
            },
        )],
        &ctx,
    )
    .await
    .unwrap();
    let after_base = storage
        .document(id, DocumentPoint::Current, &ctx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_base.deltas_since_base, 0);
    assert_eq!(JsonValue::Object(after_base.value), json!({ "step": 100 }));
}

async fn c67_scan_documents_historical_point_across_multiple_incarnations<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let id1 = storage.mint_id().await.unwrap();
    let id2 = storage.mint_id().await.unwrap();
    let id3 = storage.mint_id().await.unwrap();

    let mk = |id: i64, key: &str| {
        DocumentCreate::conversation(
            id,
            root_id,
            "fam",
            Some(key.to_owned()),
            DocumentHistory::Rewindable,
            DocumentForkPolicy::AsOf,
        )
    };

    let seq1 = commit_writes(
        &storage,
        vec![
            StorageWrite::DocumentCreate {
                record: mk(id1, "k1"),
                version: 1,
                value: json_obj(json!({ "v": 1 })),
            },
            StorageWrite::DocumentCreate {
                record: mk(id2, "k2"),
                version: 1,
                value: json_obj(json!({ "v": 2 })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    let seq2 = commit_writes(
        &storage,
        vec![
            StorageWrite::doc_retire(id1),
            StorageWrite::DocumentCreate {
                record: mk(id3, "k1"),
                version: 1,
                value: json_obj(json!({ "v": 3 })),
            },
        ],
        &ctx,
    )
    .await
    .unwrap();

    let at_seq1 = storage
        .scan_documents(
            &DocumentQuery {
                scope: DocumentScope::Conversation {
                    conversation_id: root_id,
                },
                at: DocumentPoint::Seq(seq1),
                kind: Some("fam".to_owned()),
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        at_seq1.items.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![id1, id2]
    );

    let at_seq2 = storage
        .scan_documents(
            &DocumentQuery {
                scope: DocumentScope::Conversation {
                    conversation_id: root_id,
                },
                at: DocumentPoint::Seq(seq2),
                kind: Some("fam".to_owned()),
            },
            10,
            None,
            &ctx,
        )
        .await
        .unwrap();
    assert_eq!(
        at_seq2.items.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![id2, id3]
    );
}

async fn c68_preserves_explicit_json_null_vs_absent_fields<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let e_null_id = storage.mint_id().await.unwrap();
    let e_none_id = storage.mint_id().await.unwrap();

    let mut e_null = basic_entry(e_null_id, root_id, "note");
    e_null.data = Some(JsonValue::Null);
    let e_none = basic_entry(e_none_id, root_id, "note");

    commit_writes(
        &storage,
        vec![StorageWrite::Entry(e_null), StorageWrite::Entry(e_none)],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        storage
            .entry(e_null_id, &ctx)
            .await
            .unwrap()
            .unwrap()
            .entry
            .data,
        Some(JsonValue::Null)
    );
    assert_eq!(
        storage
            .entry(e_none_id, &ctx)
            .await
            .unwrap()
            .unwrap()
            .entry
            .data,
        None
    );
}

async fn c69_deep_object_array_delta_set_and_delete_by_index<S: Storage>(storage: S) {
    let ctx = background_context();
    create_root(&storage).await;
    let id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::DocumentCreate {
            record: DocumentCreate::session(id, "arr.ops", None),
            version: 1,
            value: json_obj(json!({ "matrix": [[1, 2, 3], [4, 5, 6]] })),
        }],
        &ctx,
    )
    .await
    .unwrap();

    commit_writes(
        &storage,
        vec![StorageWrite::doc_change(
            id,
            DocumentContent::Delta {
                version: 1,
                ops: vec![
                    DeltaOp::Set {
                        path: vec![
                            PathSegment::from("matrix"),
                            PathSegment::from(0usize),
                            PathSegment::from(3usize),
                        ],
                        value: json!(99),
                    },
                    DeltaOp::Delete {
                        path: vec![
                            PathSegment::from("matrix"),
                            PathSegment::from(1usize),
                            PathSegment::from(1usize),
                        ],
                    },
                ],
            },
        )],
        &ctx,
    )
    .await
    .unwrap();

    assert_eq!(
        JsonValue::Object(
            storage
                .document(id, DocumentPoint::Current, &ctx)
                .await
                .unwrap()
                .unwrap()
                .value
        ),
        json!({ "matrix": [[1, 2, 3, 99], [4, 6]] })
    );
}

async fn c70_head_marker_inheritance_caps_parent_head_after_fork_point<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let e1 = storage.mint_id().await.unwrap();
    let e2 = storage.mint_id().await.unwrap();
    let e3_post_fork_head = storage.mint_id().await.unwrap();

    let mut m1 = basic_entry(e1, root_id, "marker");
    m1.head = Some(e1);
    let mut m3 = basic_entry(e3_post_fork_head, root_id, "marker");
    m3.head = Some(e3_post_fork_head);

    commit_writes(
        &storage,
        vec![
            StorageWrite::Entry(m1),
            StorageWrite::Entry(basic_entry(e2, root_id, "m")),
            StorageWrite::Entry(m3),
        ],
        &ctx,
    )
    .await
    .unwrap();

    let child_id = storage.mint_id().await.unwrap();
    commit_writes(
        &storage,
        vec![StorageWrite::Conversation(ConversationRecord {
            id: child_id,
            parent: Some(ConversationParent {
                conversation_id: root_id,
                at: e2,
            }),
            owner: None,
        })],
        &ctx,
    )
    .await
    .unwrap();

    // Root sees `m3`, while child forked at `e2` must ignore `m3` and see `m1`!
    assert_eq!(
        storage
            .find_latest_head_marker(root_id, None, &ctx)
            .await
            .unwrap()
            .map(|e| e.id),
        Some(e3_post_fork_head)
    );
    assert_eq!(
        storage
            .find_latest_head_marker(child_id, None, &ctx)
            .await
            .unwrap()
            .map(|e| e.id),
        Some(e1)
    );
}

async fn c71_empty_table_scans_return_empty_pages_with_no_cursor<S: Storage>(storage: S) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;

    assert!(
        storage
            .scan_entries(&EntryQuery::new(root_id), 10, None, &ctx)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        storage
            .scan_tasks(&TaskQuery::default(), 10, None, &ctx)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        storage
            .scan_submissions(&SubmissionQuery::default(), 10, None, &ctx)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        storage
            .scan_documents(
                &DocumentQuery {
                    scope: DocumentScope::Session,
                    at: DocumentPoint::Current,
                    kind: None
                },
                10,
                None,
                &ctx
            )
            .await
            .unwrap()
            .items
            .is_empty()
    );
}

async fn c72_signal_sleep_deadline_expiration_marks_unreceived_keys_expired<S: Storage>(
    storage: S,
) {
    let ctx = background_context();
    let root_id = create_root(&storage).await;
    let tok: rpi_durable::SignalToken<JsonValue> = define_signal(SignalDefinition {
        name: "ext.webhook".to_owned(),
        version: 1,
        schema: rpi_schema::obj_open([("ok", rpi_schema::req(rpi_schema::bool_schema()))]),
        migrate: None,
    })
    .unwrap();
    let sig_key = tok.key("hook-9").unwrap();
    let tid = storage.mint_id().await.unwrap();
    let mut sleeping = pending_task(tid, root_id, "wait_hook");
    sleeping.state = TaskState::Sleeping {
        checkpoint: json!({ "phase": "wait_hook" }),
        until: Some(1_000),
        signals: Some(vec![sig_key.clone()]),
    };
    commit_writes(&storage, vec![StorageWrite::Task(sleeping)], &ctx)
        .await
        .unwrap();

    let stored = storage.task(tid, &ctx).await.unwrap().unwrap();
    // Late delivery past `until: 1_000` at `now = 2_000` returns `Closed` and marks expired!
    let late = deliver_signal(Some(&stored), &tok, "hook-9", &json!({ "ok": true }), 2_000);
    assert_eq!(late.result, SignalResult::Closed);
    let updated = late.record.unwrap();
    commit_writes(&storage, vec![StorageWrite::Task(updated)], &ctx)
        .await
        .unwrap();

    let after = storage.task(tid, &ctx).await.unwrap().unwrap();
    assert_eq!(
        read_signal(after.memos.as_ref(), &tok, "hook-9").unwrap(),
        Some(SignalState::Expired)
    );
    // Sleeping again on an expired signal key is rejected!
    assert!(
        check_sleep(
            Some(5_000),
            Some(std::slice::from_ref(&sig_key)),
            after.memos.as_ref(),
            tid
        )
        .is_err()
    );
}

macro_rules! instantiate_conformance_backend {
    ($mod_name:ident, $make_storage:expr) => {
        mod $mod_name {
            use super::*;

            macro_rules! case {
                ($fn_name:ident) => {
                    #[tokio::test]
                    async fn $fn_name() {
                        let raw = ($make_storage).await;
                        let checked = ReceiptCheckedStorage::new(raw);
                        super::$fn_name(checked).await;
                    }
                };
            }

            case!(c01_reserves_id_1_for_immutable_root_conversation);
            case!(c02_receives_durable_commit_before_resolving_and_never_refused);
            case!(c03_commits_mixed_table_writes_atomically_and_rolls_back_on_failure);
            case!(c04_detaches_retained_writes_and_returned_records);
            case!(c05_preserves_prototype_like_json_keys);
            case!(c06_indexes_entries_committed_out_of_id_order);
            case!(c07_continues_entry_cursor_below_last_item_after_newer_commit);
            case!(c08_paginates_conversations_by_opaque_cursor_ascending);
            case!(c09_filters_and_pages_conversations_by_durable_owner_edges);
            case!(c10_scans_deep_fork_history_newest_and_oldest_first);
            case!(c11_scans_tables_in_either_id_order_and_continues_cursor);
            case!(c12_replaces_complete_task_records_and_pages_filtered_task_scans);
            case!(c13_stores_owners_and_scans_waiting_and_completing_tasks);
            case!(c14_stores_and_scans_sleeping_tasks_by_status);
            case!(c15_round_trips_sleeps_on_signals_any_waits_and_wakes);
            case!(c16_indexes_request_ids_per_conversation_and_replaces_submissions);
            case!(c17_stores_passive_write_submissions);
            case!(c18_stores_continue_submissions);
            case!(c19_reconstructs_rewindable_documents_and_half_open_incarnations);
            case!(c20_streams_long_document_tails_across_root_replacement_deltas);
            case!(c21_copies_stored_document_bases_independently_and_rejects_ambiguous);
            case!(c22_uses_bases_for_version_transitions_and_rejects_current_only_history);
            case!(c23_indexes_logical_addresses_and_exact_scope_scans_independently);
            case!(c24_keeps_document_lifecycle_failures_atomic_and_empty_lifetime);
            case!(c25_refuses_create_and_change_of_one_document_in_either_order);
            case!(c26_rolls_back_record_tables_and_indexes_when_document_command_fails);
            case!(c27_keeps_indexed_special_string_identities_lossless);
            case!(c28_keeps_global_record_id_namespace_and_rejects_exhausted_minting);
            case!(c29_commits_batches_in_order_each_with_its_seq);
            case!(c30_stores_batches_before_first_refused_and_none_after);
            case!(c31_refuses_later_batch_with_malformed_actions_keeping_earlier);
            case!(c32_resolves_batched_copy_against_earlier_batches);
            case!(c33_rejects_every_operation_after_close);
            case!(c34_cas_expected_seq_accepts_matching_and_refuses_stale_revision);
            case!(c35_cas_retire_expected_seq_conflict_leaves_document_alive);
            case!(c36_multi_batch_cas_commits_winner_and_refuses_second_conflicting_batch);
            case!(c37_replays_all_seven_chord_delta_ops_accurately);
            case!(c38_utf16_surrogate_pair_truncate_and_append_delta_roundtrip);
            case!(c39_distinguishes_singleton_from_empty_family_key);
            case!(c40_retire_then_create_at_same_address_in_one_batch);
            case!(c41_refuses_change_or_retire_of_unknown_document);
            case!(c42_refuses_change_or_retire_of_already_retired_document);
            case!(c43_refuses_two_changes_of_same_document_in_single_batch);
            case!(c44_refuses_duplicate_entry_or_conversation_or_document_id_in_same_batch);
            case!(c45_coalesces_multiple_task_updates_across_group_commit_batches);
            case!(c46_clears_submission_request_id_index_when_replaced_without_request_id);
            case!(c47_round_trips_all_task_outcomes_and_telemetry_metadata);
            case!(c48_round_trips_entry_model_messages_and_context_edits);
            case!(c49_fork_aware_search_entries_excludes_post_fork_parent_entries);
            case!(c50_delivers_consumes_and_expires_signals_across_durable_tasks);
            case!(c51_rejects_malformed_cursors_with_request_error_without_closing_storage);
            case!(c52_legacy_cursor_without_order_continues_in_default_scan_order);
            case!(c53_aborted_context_rejects_read_with_aborted_without_poisoning_storage);
            case!(c54_stores_large_rows_over_8kib_and_batches_over_120_rows);
            case!(c55_handles_mix_of_small_and_large_rows_in_same_table_flush);
            case!(c56_scan_entries_respects_inclusive_min_and_max_bounds);
            case!(c57_scan_entries_inverted_bounds_returns_empty_page);
            case!(c58_find_latest_head_marker_unknown_conversation_is_request_error);
            case!(c59_document_missing_id_returns_none_at_current_and_seq);
            case!(c60_rewindable_document_before_created_at_returns_none);
            case!(c61_document_copy_rejects_session_scoped_or_task_scoped_source);
            case!(c62_document_copy_rejects_historical_point_on_latest_only_source);
            case!(c63_scan_tasks_combines_conversation_kind_status_abort_and_background);
            case!(c64_idempotent_double_close_resolves_cleanly);
            case!(c65_concurrent_reads_and_mints_interleaved_with_commits);
            case!(c66_compacts_current_only_document_revisions_on_new_base_and_retire);
            case!(c67_scan_documents_historical_point_across_multiple_incarnations);
            case!(c68_preserves_explicit_json_null_vs_absent_fields);
            case!(c69_deep_object_array_delta_set_and_delete_by_index);
            case!(c70_head_marker_inheritance_caps_parent_head_after_fork_point);
            case!(c71_empty_table_scans_return_empty_pages_with_no_cursor);
            case!(c72_signal_sleep_deadline_expiration_marks_unreceived_keys_expired);
        }
    };
}

instantiate_conformance_backend!(memory_backend, async { MemoryStorage::new() });
instantiate_conformance_backend!(sqlite_backend, async {
    SqliteStorage::open_in_memory().await.unwrap()
});

// ─── SQLite-Specific Persistence, Prefix, Read-Only & Schema Version Tests ───

#[tokio::test]
async fn sqlite_persists_state_ids_and_seqs_across_close_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("project.sqlite");
    let ctx = background_context();

    let (doc_id, first_entry_id, first_seq) = {
        let storage = SqliteStorage::open(&db_path).await.unwrap();
        create_root(&storage).await;
        let doc_id = storage.mint_id().await.unwrap();
        let entry_id = storage.mint_id().await.unwrap();
        // Mint a few extra IDs before committing to verify `next_id` persists above minted IDs!
        let _extra1 = storage.mint_id().await.unwrap();
        let extra2 = storage.mint_id().await.unwrap();

        let seq1 = commit_writes(
            &storage,
            vec![
                StorageWrite::DocumentCreate {
                    record: DocumentCreate::conversation(
                        doc_id,
                        ROOT_CONVERSATION_ID,
                        "persisted.doc",
                        None,
                        DocumentHistory::Rewindable,
                        DocumentForkPolicy::AsOf,
                    ),
                    version: 1,
                    value: json_obj(json!({ "text": "hello", "count": 1 })),
                },
                StorageWrite::Entry(basic_entry(entry_id, ROOT_CONVERSATION_ID, "pi.user")),
            ],
            &ctx,
        )
        .await
        .unwrap();

        let seq2 = commit_writes(
            &storage,
            vec![StorageWrite::doc_change(
                doc_id,
                DocumentContent::Delta {
                    version: 1,
                    ops: vec![
                        DeltaOp::Append {
                            path: path(&["text"]),
                            text: " world".to_owned(),
                        },
                        DeltaOp::Set {
                            path: path(&["count"]),
                            value: json!(2),
                        },
                    ],
                },
            )],
            &ctx,
        )
        .await
        .unwrap();
        assert!(seq2 > seq1);
        storage.close(&ctx).await.unwrap();
        assert_eq!(extra2, 5);
        (doc_id, entry_id, seq1)
    };

    // Reopen read-only first and verify reads succeed while writes reject!
    {
        let ro = SqliteStorage::open_with_options(
            db_path.to_str().unwrap(),
            SqliteOpenOptions {
                read_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let doc = ro
            .document(doc_id, DocumentPoint::Current, &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            JsonValue::Object(doc.value),
            json!({ "text": "hello world", "count": 2 })
        );
        assert_eq!(doc.deltas_since_base, 1);
        assert!(
            commit_writes(
                &ro,
                vec![StorageWrite::Entry(basic_entry(
                    999,
                    ROOT_CONVERSATION_ID,
                    "fail"
                ))],
                &ctx
            )
            .await
            .is_err()
        );
        ro.close(&ctx).await.unwrap();
    }

    // Reopen read-write and verify monotonic `mint_id` and `seq`!
    {
        let reopened = SqliteStorage::open(&db_path).await.unwrap();
        let new_id = reopened.mint_id().await.unwrap();
        assert!(new_id > 5, "reopened mint_id {new_id} must exceed previously minted IDs");

        let hist = reopened
            .document(doc_id, DocumentPoint::Seq(first_seq), &ctx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            JsonValue::Object(hist.value),
            json!({ "text": "hello", "count": 1 })
        );
        assert!(reopened.entry(first_entry_id, &ctx).await.unwrap().is_some());

        let seq3 = commit_writes(
            &reopened,
            vec![StorageWrite::Entry(basic_entry(
                new_id,
                ROOT_CONVERSATION_ID,
                "pi.assistant",
            ))],
            &ctx,
        )
        .await
        .unwrap();
        assert!(seq3 > first_seq + 1);
        reopened.close(&ctx).await.unwrap();
    }
}

#[tokio::test]
async fn sqlite_custom_prefix_isolation_and_reserved_prefix_rejection() {
    let ctx = background_context();
    assert!(
        SqliteStorage::open_with_options(
            ":memory:",
            SqliteOpenOptions {
                prefix: Some("sqlite_bad_".to_owned()),
                ..Default::default()
            }
        )
        .await
        .is_err()
    );
    assert!(
        SqliteStorage::open_with_options(
            ":memory:",
            SqliteOpenOptions {
                prefix: Some("bad-hyphen".to_owned()),
                ..Default::default()
            }
        )
        .await
        .is_err()
    );

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("prefixed.sqlite");
    let alpha = SqliteStorage::open_with_options(
        db_path.to_str().unwrap(),
        SqliteOpenOptions {
            prefix: Some("alpha_".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    create_root(&alpha).await;
    alpha.close(&ctx).await.unwrap();

    let beta = SqliteStorage::open_with_options(
        db_path.to_str().unwrap(),
        SqliteOpenOptions {
            prefix: Some("beta_".to_owned()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        beta.conversation(ROOT_CONVERSATION_ID, &ctx).await.unwrap(),
        None
    );
    create_root(&beta).await;
    beta.close(&ctx).await.unwrap();
}
