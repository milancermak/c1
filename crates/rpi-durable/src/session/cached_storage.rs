use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use rpi_foundation::Context;
use tokio::sync::{mpsc, oneshot};

use crate::errors::StorageError;
use crate::ids::{ConversationId, DocumentId, EntryId, SubmissionId, TaskId};
use crate::storage::{BoxFuture, CommitReceive, Storage};
use crate::types::{
    CommitResult, ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentPoint,
    DocumentQuery, DocumentRecord, EntryQuery, EntryRecord, EntrySearchHit, EntrySearchQuery, Page,
    StorageWrite, StoredDocument, StoredEntry, SubmissionQuery, SubmissionRecord, TaskQuery,
    TaskRecord, TaskState, TaskStatus,
};

struct LruMap<K, V> {
    capacity: usize,
    order: VecDeque<K>,
    map: HashMap<K, V>,
}

impl<K: Copy + Eq + std::hash::Hash, V: Clone> LruMap<K, V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity.min(256)),
            map: HashMap::new(),
        }
    }

    fn get(&mut self, key: K) -> Option<V> {
        let val = self.map.get(&key)?.clone();
        self.touch_order(key);
        Some(val)
    }

    fn set(&mut self, key: K, value: V) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(key) {
            e.insert(value);
            self.touch_order(key);
            return;
        }
        self.map.insert(key, value);
        self.order.push_back(key);
        while self.map.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn remove(&mut self, key: K) -> Option<V> {
        let removed = self.map.remove(&key);
        if removed.is_some() {
            self.order.retain(|&k| k != key);
        }
        removed
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn touch_order(&mut self, key: K) {
        if self.order.back() == Some(&key) {
            return;
        }
        self.order.retain(|&k| k != key);
        self.order.push_back(key);
    }
}

#[derive(Debug, Clone)]
struct AwaitedEntry {
    count: usize,
    record: Option<TaskRecord>,
}

#[derive(Debug, Clone)]
struct WaitEntry {
    on: Vec<TaskId>,
    left: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct ReadFlight {
    count: usize,
    version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedStorageSizes {
    pub conversations: usize,
    pub tasks: usize,
    pub live_tasks: usize,
    pub awaited: usize,
    pub waits: usize,
    pub submissions: usize,
    pub reads_in_flight: usize,
}

struct CacheActorState {
    conversations: LruMap<ConversationId, ConversationRecord>,
    live_tasks: HashMap<TaskId, TaskRecord>,
    awaited: HashMap<TaskId, AwaitedEntry>,
    waits: HashMap<TaskId, WaitEntry>,
    tasks: LruMap<TaskId, TaskRecord>,
    submissions: LruMap<SubmissionId, SubmissionRecord>,
    reads: HashMap<i64, ReadFlight>,
}

impl CacheActorState {
    fn new() -> Self {
        Self {
            conversations: LruMap::new(4096),
            live_tasks: HashMap::new(),
            awaited: HashMap::new(),
            waits: HashMap::new(),
            tasks: LruMap::new(256),
            submissions: LruMap::new(256),
            reads: HashMap::new(),
        }
    }

    fn wrote(&mut self, id: i64) {
        if let Some(flight) = self.reads.get_mut(&id) {
            flight.version += 1;
        }
    }

    fn begin_read(&mut self, id: i64) -> u64 {
        let flight = self.reads.entry(id).or_default();
        flight.count += 1;
        flight.version
    }

    fn finish_read(&mut self, id: i64, start_version: u64) -> bool {
        let Some(flight) = self.reads.get_mut(&id) else {
            return false;
        };
        let unchanged = flight.version == start_version;
        flight.count = flight.count.saturating_sub(1);
        if flight.count == 0 {
            self.reads.remove(&id);
        }
        unchanged
    }

    fn keep_task(&mut self, record: TaskRecord) {
        if record.state.status() == TaskStatus::Terminal {
            self.live_tasks.remove(&record.id);
            if let Some(awaited) = self.awaited.get_mut(&record.id) {
                awaited.record = Some(record);
            } else {
                self.tasks.set(record.id, record);
            }
            return;
        }
        self.tasks.remove(record.id);
        self.live_tasks.insert(record.id, record);
    }

    fn follow_wait(&mut self, record: &TaskRecord) {
        if let TaskState::Waiting { ref on, .. } = record.state {
            if let Some(prev_wait) = self.waits.remove(&record.id) {
                self.release_awaited(&prev_wait.on);
            }
            self.waits.insert(
                record.id,
                WaitEntry {
                    on: on.clone(),
                    left: false,
                },
            );
            for &target_id in on {
                if let Some(aw) = self.awaited.get_mut(&target_id) {
                    aw.count += 1;
                } else {
                    let ended = self.tasks.remove(target_id);
                    self.awaited.insert(
                        target_id,
                        AwaitedEntry {
                            count: 1,
                            record: ended,
                        },
                    );
                }
            }
            return;
        }

        let Some(wait) = self.waits.get_mut(&record.id) else {
            return;
        };
        if !wait.left && record.state.status() != TaskStatus::Terminal {
            wait.left = true;
            return;
        }
        if let Some(removed) = self.waits.remove(&record.id) {
            self.release_awaited(&removed.on);
        }
    }

    fn release_awaited(&mut self, on: &[TaskId]) {
        for &id in on {
            let remove_entry = if let Some(aw) = self.awaited.get_mut(&id) {
                aw.count = aw.count.saturating_sub(1);
                aw.count == 0
            } else {
                false
            };
            if remove_entry
                && let Some(aw) = self.awaited.remove(&id)
                && let Some(rec) = aw.record
            {
                self.tasks.set(id, rec);
            }
        }
    }

    fn published(&mut self, writes: &[StorageWrite]) {
        for write in writes {
            match write {
                StorageWrite::Conversation(val) => {
                    self.wrote(val.id);
                    self.conversations.set(val.id, val.clone());
                }
                StorageWrite::Task(val) => {
                    self.wrote(val.id);
                    self.follow_wait(val);
                    self.keep_task(val.clone());
                }
                StorageWrite::Submission(val) => {
                    self.wrote(val.id);
                    self.submissions.set(val.id, val.clone());
                }
                _ => {}
            }
        }
    }

    fn sizes(&self) -> CachedStorageSizes {
        CachedStorageSizes {
            conversations: self.conversations.len(),
            tasks: self.tasks.len(),
            live_tasks: self.live_tasks.len(),
            awaited: self.awaited.len(),
            waits: self.waits.len(),
            submissions: self.submissions.len(),
            reads_in_flight: self.reads.len(),
        }
    }
}

enum CacheCmd {
    Published {
        writes: Vec<StorageWrite>,
        ack: oneshot::Sender<()>,
    },
    GetConversation {
        id: ConversationId,
        reply: oneshot::Sender<Result<ConversationLookup, ()>>,
    },
    FinishConversationRead {
        id: ConversationId,
        start_version: u64,
        found: Option<ConversationRecord>,
    },
    GetTask {
        id: TaskId,
        reply: oneshot::Sender<TaskLookup>,
    },
    FinishTaskRead {
        id: TaskId,
        start_version: u64,
        found: Option<Box<TaskRecord>>,
    },
    GetSubmission {
        id: SubmissionId,
        reply: oneshot::Sender<Option<SubmissionRecord>>,
    },
    Sizes {
        reply: oneshot::Sender<CachedStorageSizes>,
    },
}

enum ConversationLookup {
    Hit(ConversationRecord),
    Miss { start_version: u64 },
}

enum TaskLookup {
    Hit(Box<TaskRecord>),
    Miss { start_version: u64 },
}

async fn run_cache_actor(mut rx: mpsc::UnboundedReceiver<CacheCmd>) {
    let mut state = CacheActorState::new();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            CacheCmd::Published { writes, ack } => {
                state.published(&writes);
                let _ = ack.send(());
            }
            CacheCmd::GetConversation { id, reply } => {
                if let Some(hit) = state.conversations.get(id) {
                    let _ = reply.send(Ok(ConversationLookup::Hit(hit)));
                } else {
                    let start_version = state.begin_read(id);
                    let _ = reply.send(Ok(ConversationLookup::Miss { start_version }));
                }
            }
            CacheCmd::FinishConversationRead {
                id,
                start_version,
                found,
            } => {
                let unchanged = state.finish_read(id, start_version);
                if unchanged
                    && let Some(rec) = found
                {
                    state.conversations.set(id, rec);
                }
            }
            CacheCmd::GetTask { id, reply } => {
                let cached = state
                    .live_tasks
                    .get(&id)
                    .cloned()
                    .or_else(|| state.awaited.get(&id).and_then(|a| a.record.clone()))
                    .or_else(|| state.tasks.get(id));
                if let Some(hit) = cached {
                    let _ = reply.send(TaskLookup::Hit(Box::new(hit)));
                } else {
                    let start_version = state.begin_read(id);
                    let _ = reply.send(TaskLookup::Miss { start_version });
                }
            }
            CacheCmd::FinishTaskRead {
                id,
                start_version,
                found,
            } => {
                let unchanged = state.finish_read(id, start_version);
                if unchanged
                    && let Some(rec) = found
                {
                    state.keep_task(*rec);
                }
            }
            CacheCmd::GetSubmission { id, reply } => {
                let _ = reply.send(state.submissions.get(id));
            }
            CacheCmd::Sizes { reply } => {
                let _ = reply.send(state.sizes());
            }
        }
    }
}

/// Actor-backed hot-record read cache over `Storage` (`@earendil-works/pi-durable/session/cached-storage`).
/// Lock-free actor; write-through coherent on commit publication.
#[derive(Clone)]
pub struct CachedStorage<S = Arc<dyn Storage>> {
    inner: S,
    tx: mpsc::UnboundedSender<CacheCmd>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for CachedStorage<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedStorage")
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S: Storage> CachedStorage<S> {
    pub fn new(inner: S) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run_cache_actor(rx));
        Self { inner, tx }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub async fn published(&self, writes: Vec<StorageWrite>) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self
            .tx
            .send(CacheCmd::Published {
                writes,
                ack: ack_tx,
            })
            .is_ok()
        {
            let _ = ack_rx.await;
        }
    }

    pub async fn sizes(&self) -> CachedStorageSizes {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(CacheCmd::Sizes { reply: reply_tx }).is_ok()
            && let Ok(sizes) = reply_rx.await
        {
            return sizes;
        }
        CachedStorageSizes {
            conversations: 0,
            tasks: 0,
            live_tasks: 0,
            awaited: 0,
            waits: 0,
            submissions: 0,
            reads_in_flight: 0,
        }
    }
}

impl<S: Storage> Storage for CachedStorage<S> {
    fn commit<'a>(
        &'a self,
        batches: &'a [Vec<StorageWrite>],
        receive: CommitReceive<'a>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<CommitResult, StorageError>> {
        self.inner.commit(batches, receive, context)
    }

    fn mint_id(&self) -> BoxFuture<'_, Result<i64, StorageError>> {
        self.inner.mint_id()
    }

    fn conversation<'a>(
        &'a self,
        id: ConversationId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let (reply_tx, reply_rx) = oneshot::channel();
            if self
                .tx
                .send(CacheCmd::GetConversation {
                    id,
                    reply: reply_tx,
                })
                .is_ok()
                && let Ok(Ok(lookup)) = reply_rx.await
            {
                match lookup {
                    ConversationLookup::Hit(rec) => return Ok(Some(rec)),
                    ConversationLookup::Miss { start_version } => {
                        let res = self.inner.conversation(id, context).await;
                        let found_clone = res.as_ref().ok().and_then(Clone::clone);
                        let _ = self.tx.send(CacheCmd::FinishConversationRead {
                            id,
                            start_version,
                            found: found_clone,
                        });
                        return res;
                    }
                }
            }
            self.inner.conversation(id, context).await
        })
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
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        self.inner.entry(id, context)
    }

    fn visible_entry<'a>(
        &'a self,
        conversation_id: ConversationId,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        self.inner.visible_entry(conversation_id, id, context)
    }

    fn find_latest_head_marker<'a>(
        &'a self,
        conversation_id: ConversationId,
        at_or_before_entry_id: Option<EntryId>,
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
        id: TaskId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let (reply_tx, reply_rx) = oneshot::channel();
            if self
                .tx
                .send(CacheCmd::GetTask {
                    id,
                    reply: reply_tx,
                })
                .is_ok()
                && let Ok(lookup) = reply_rx.await
            {
                match lookup {
                    TaskLookup::Hit(rec) => return Ok(Some(*rec)),
                    TaskLookup::Miss { start_version } => {
                        let res = self.inner.task(id, context).await;
                        let found_clone = res.as_ref().ok().and_then(Clone::clone).map(Box::new);
                        let _ = self.tx.send(CacheCmd::FinishTaskRead {
                            id,
                            start_version,
                            found: found_clone,
                        });
                        return res;
                    }
                }
            }
            self.inner.task(id, context).await
        })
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
        id: SubmissionId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        Box::pin(async move {
            context.check_aborted()?;
            let (reply_tx, reply_rx) = oneshot::channel();
            if self
                .tx
                .send(CacheCmd::GetSubmission {
                    id,
                    reply: reply_tx,
                })
                .is_ok()
                && let Ok(Some(cached)) = reply_rx.await
            {
                return Ok(Some(cached));
            }
            self.inner.submission(id, context).await
        })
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
        conversation_id: ConversationId,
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
        id: DocumentId,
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
