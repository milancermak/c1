use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rpi_foundation::{
    Context, ContextKey, DeltaOp, JsonObject, JsonValue, JsonWatch, WatchEnd, await_with_context,
};
use rpi_telemetry::TelemetrySpan;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::{mpsc, oneshot, watch};

use crate::documents::{
    DocFamilyToken, DocSpec, DocToken, address_id, check_record_scope, check_record_version,
    materialize_document,
};
use crate::errors::{ReadOnlySession, SessionError, SessionFailed, StorageError};
use crate::ids::{ConversationId, DocumentId, EntryId, Seq, TaskId};
use crate::session::cached_storage::{CachedStorage, CachedStorageSizes};
use crate::session::conversation_tails::ConversationTails;
use crate::session::transaction::{
    AdoptedDocAction, LoadedDocSnapshot, TransactionState, Tx, TxScope, build_commit_publication,
};
use crate::session::writer::{Writer, WriterPart, WriterStats};
use crate::storage::{BoxFuture, Storage};
use crate::timers::SetTimerFn;
use crate::types::{
    CommitOptions, CommitPublication, ConversationRecord, DocumentAddress, DocumentPoint,
    DocumentRecord, DocumentScope, EntryQuery, EntryRecord, ScanOrder, SessionEnd, StorageWrite,
};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;
pub type ConversationCreatedHook =
    Arc<dyn Fn(Tx, ConversationRecord) -> BoxFuture<'static, Result<(), SessionError>> + Send + Sync>;

#[derive(Clone, Default)]
pub struct SessionOptions {
    pub now: Option<ClockFn>,
    pub document_retention_ms: Option<u64>,
    pub persist_within_ms: Option<u64>,
    pub set_timer: Option<SetTimerFn>,
    pub read_only: bool,
    pub on_conversation_created: Option<ConversationCreatedHook>,
}

impl std::fmt::Debug for SessionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOptions")
            .field("document_retention_ms", &self.document_retention_ms)
            .field("persist_within_ms", &self.persist_within_ms)
            .field("read_only", &self.read_only)
            .finish()
    }
}

pub fn active_span_key() -> &'static ContextKey<TelemetrySpan> {
    static KEY: OnceLock<ContextKey<TelemetrySpan>> = OnceLock::new();
    KEY.get_or_init(|| ContextKey::new("pi.durable.active_span"))
}

pub fn with_active_span(context: &Context, span: &TelemetrySpan) -> Context {
    context
        .with_telemetry(span.as_context())
        .with_value(active_span_key(), span.clone())
}

pub fn active_telemetry_span(context: &Context) -> Option<TelemetrySpan> {
    context.value(active_span_key())
}

fn system_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Clone)]
struct CachedDoc {
    record: DocumentRecord,
    stored_version: u32,
    value_version: u32,
    deltas_since_base: usize,
    latest_seq: Seq,
    value: JsonObject,
}

struct WatchedAddress {
    incarnation_id: Option<DocumentId>,
    version: u32,
    last_value: JsonObject,
    watches: Vec<JsonWatch>,
}

enum SessionActorCmd {
    GetCachedDoc {
        address_id: String,
        target_version: u32,
        reply: oneshot::Sender<Option<LoadedDocSnapshot>>,
    },
    InstallLoadedDoc {
        address_id: String,
        snapshot: LoadedDocSnapshot,
        target_version: u32,
        reply: oneshot::Sender<LoadedDocSnapshot>,
    },
    FindCachedRecord {
        address_id: String,
        reply: oneshot::Sender<Option<(DocumentRecord, Seq)>>,
    },
    GetTailLatest {
        conversation_id: ConversationId,
        reply: oneshot::Sender<Option<Option<EntryId>>>,
    },
    RecordTailLatest {
        conversation_id: ConversationId,
        latest: Option<EntryId>,
    },
    GetTailMarker {
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
        reply: oneshot::Sender<Option<Option<EntryRecord>>>,
    },
    RecordTailMarker {
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
        marker: Option<EntryRecord>,
    },
    WatchAddress {
        address_id: String,
        record: DocumentRecord,
        version: u32,
        value: JsonObject,
        reply: oneshot::Sender<JsonWatch>,
    },
    ObserveCommits {
        tx: mpsc::UnboundedSender<CommitPublication>,
    },
    SubscribeClose {
        cb: Box<dyn FnOnce() + Send>,
    },
    PublishBatch {
        seq: Seq,
        writes: Vec<StorageWrite>,
        doc_actions: Vec<AdoptedDocAction>,
        context: Context,
        ack: oneshot::Sender<()>,
    },
    Fail {
        cause: String,
    },
    BeginClose {
        reply: oneshot::Sender<Option<String>>,
    },
    UnloadDocuments {
        ack: oneshot::Sender<()>,
    },
}

struct SessionActorState {
    docs: HashMap<String, CachedDoc>,
    watches: HashMap<String, WatchedAddress>,
    tails: Option<ConversationTails>,
    commit_observers: Vec<mpsc::UnboundedSender<CommitPublication>>,
    close_listeners: Vec<Box<dyn FnOnce() + Send>>,
    failure: Option<String>,
    closed: bool,
}

impl SessionActorState {
    fn new(read_only: bool) -> Self {
        Self {
            docs: HashMap::new(),
            watches: HashMap::new(),
            tails: if read_only {
                None
            } else {
                Some(ConversationTails::new())
            },
            commit_observers: Vec::new(),
            close_listeners: Vec::new(),
            failure: None,
            closed: false,
        }
    }

    fn apply_publish(
        &mut self,
        seq: Seq,
        writes: &[StorageWrite],
        doc_actions: &[AdoptedDocAction],
        context: &Context,
    ) {
        if let Some(ref mut tails) = self.tails {
            tails.apply(writes);
        }

        let active_span = active_telemetry_span(context);
        let mut terminal_tasks = Vec::new();
        for w in writes {
            match w {
                StorageWrite::Task(t) if t.state.status() == crate::types::TaskStatus::Terminal => {
                    terminal_tasks.push(t.id);
                }
                StorageWrite::Entry(entry) => {
                    if let Some(ref span) = active_span {
                        let mut attrs = rpi_telemetry::SpanAttributes::new();
                        attrs.insert("entry.id".to_owned(), entry.id.into());
                        attrs.insert("entry.kind".to_owned(), entry.kind.clone().into());
                        span.add_event("pi.durable.entry", attrs);
                    }
                }
                StorageWrite::Submission(sub) if sub.is_settled() => {
                    if let Some(ref span) = active_span {
                        let mut attrs = rpi_telemetry::SpanAttributes::new();
                        attrs.insert("submission.id".to_owned(), sub.id.into());
                        attrs.insert("status".to_owned(), sub.status().as_str().into());
                        if let Some(answer_id) = sub.state.answer() {
                            attrs.insert("answer.entry_id".to_owned(), answer_id.into());
                        }
                        span.add_event("pi.durable.submission", attrs);
                    }
                }
                _ => {}
            }
        }

        for action in doc_actions {
            match action {
                AdoptedDocAction::Created {
                    address_id,
                    record,
                    version,
                    value,
                    ..
                } => {
                    let mut stamped = record.clone();
                    stamped.created_at = seq;
                    self.docs.insert(
                        address_id.clone(),
                        CachedDoc {
                            record: stamped.clone(),
                            stored_version: *version,
                            value_version: *version,
                            deltas_since_base: 0,
                            latest_seq: seq,
                            value: value.clone(),
                        },
                    );
                    if let Some(watched) = self.watches.get_mut(address_id) {
                        watched.incarnation_id = Some(stamped.id);
                        watched.version = *version;
                        watched.last_value = value.clone();
                        let json_val = JsonValue::Object(value.clone());
                        let ops = vec![DeltaOp::Replace(json_val.clone())];
                        for w in &watched.watches {
                            w.advance(json_val.clone(), ops.clone(), false, context.clone());
                        }
                    }
                }
                AdoptedDocAction::Changed {
                    address_id,
                    record,
                    version,
                    value,
                    ops,
                    wrote_base,
                    ..
                } => {
                    let prev_deltas = self
                        .docs
                        .get(address_id)
                        .map_or(0, |d| d.deltas_since_base);
                    let deltas_since_base = if *wrote_base { 0 } else { prev_deltas + 1 };
                    self.docs.insert(
                        address_id.clone(),
                        CachedDoc {
                            record: record.clone(),
                            stored_version: *version,
                            value_version: *version,
                            deltas_since_base,
                            latest_seq: seq,
                            value: value.clone(),
                        },
                    );
                    if let Some(watched) = self.watches.get_mut(address_id) {
                        let json_val = JsonValue::Object(value.clone());
                        if watched.incarnation_id != Some(record.id) || watched.version != *version
                        {
                            watched.incarnation_id = Some(record.id);
                            watched.version = *version;
                            watched.last_value = value.clone();
                            let repl = vec![DeltaOp::Replace(json_val.clone())];
                            for w in &watched.watches {
                                w.advance(json_val.clone(), repl.clone(), false, context.clone());
                            }
                        } else if !ops.is_empty() {
                            watched.last_value = value.clone();
                            for w in &watched.watches {
                                w.advance(json_val.clone(), ops.clone(), false, context.clone());
                            }
                        }
                    }
                }
                AdoptedDocAction::Retired {
                    address_id, record, ..
                } => {
                    if self
                        .docs
                        .get(address_id)
                        .is_some_and(|d| d.record.id == record.id)
                    {
                        self.docs.remove(address_id);
                    }
                    if let Some(watched) = self.watches.get_mut(address_id)
                        && watched.incarnation_id == Some(record.id)
                    {
                        watched.incarnation_id = None;
                        let last = JsonValue::Object(watched.last_value.clone());
                        for w in &watched.watches {
                            w.advance(last.clone(), Vec::new(), true, context.clone());
                        }
                    }
                }
                AdoptedDocAction::Copied { .. } => {}
            }
        }

        // End watches on task-scoped documents whose owner task just became terminal.
        if !terminal_tasks.is_empty() {
            for action in doc_actions {
                if let AdoptedDocAction::Retired {
                    address_id, record, ..
                } = action
                    && let DocumentScope::Task { task_id } = record.scope
                    && terminal_tasks.contains(&task_id)
                    && let Some(watched) = self.watches.remove(address_id)
                {
                    for w in watched.watches {
                        w.end_after_delivery();
                    }
                }
            }
        }

        if !self.commit_observers.is_empty() {
            let pub_lite = build_commit_publication(seq, writes, doc_actions);
            let publication = CommitPublication {
                seq: pub_lite.seq,
                changes: pub_lite.changes,
            };
            self.commit_observers
                .retain(|tx| tx.send(publication.clone()).is_ok());
        }
    }

    fn notify_close_once(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let end = match &self.failure {
            Some(err) => WatchEnd::failed(err.clone()),
            None => WatchEnd::ended(),
        };
        for (_, watched) in self.watches.drain() {
            for w in watched.watches {
                w.end(end.clone());
            }
        }
        self.commit_observers.clear();
        self.docs.clear();
        for cb in self.close_listeners.drain(..) {
            cb();
        }
    }
}

async fn run_session_actor(mut rx: mpsc::UnboundedReceiver<SessionActorCmd>, read_only: bool) {
    let mut state = SessionActorState::new(read_only);
    while let Some(cmd) = rx.recv().await {
        match cmd {
            SessionActorCmd::GetCachedDoc {
                address_id,
                target_version,
                reply,
            } => {
                let found = state.docs.get(&address_id).and_then(|cached| {
                    if cached.value_version == target_version {
                        Some(LoadedDocSnapshot {
                            record: cached.record.clone(),
                            stored_version: cached.stored_version,
                            deltas_since_base: cached.deltas_since_base,
                            latest_seq: cached.latest_seq,
                            value: cached.value.clone(),
                        })
                    } else {
                        None
                    }
                });
                let _ = reply.send(found);
            }
            SessionActorCmd::InstallLoadedDoc {
                address_id,
                snapshot,
                target_version,
                reply,
            } => {
                // Only install if no newer published state already populated this address!
                if let Some(existing) = state.docs.get(&address_id)
                    && existing.value_version == target_version
                    && existing.latest_seq >= snapshot.latest_seq
                {
                    let _ = reply.send(LoadedDocSnapshot {
                        record: existing.record.clone(),
                        stored_version: existing.stored_version,
                        deltas_since_base: existing.deltas_since_base,
                        latest_seq: existing.latest_seq,
                        value: existing.value.clone(),
                    });
                    continue;
                }
                state.docs.insert(
                    address_id,
                    CachedDoc {
                        record: snapshot.record.clone(),
                        stored_version: snapshot.stored_version,
                        value_version: target_version,
                        deltas_since_base: snapshot.deltas_since_base,
                        latest_seq: snapshot.latest_seq,
                        value: snapshot.value.clone(),
                    },
                );
                let _ = reply.send(snapshot);
            }
            SessionActorCmd::FindCachedRecord { address_id, reply } => {
                let found = state
                    .docs
                    .get(&address_id)
                    .map(|c| (c.record.clone(), c.latest_seq));
                let _ = reply.send(found);
            }
            SessionActorCmd::GetTailLatest {
                conversation_id,
                reply,
            } => {
                let res = state
                    .tails
                    .as_mut()
                    .and_then(|t| t.get_latest(conversation_id));
                let _ = reply.send(res);
            }
            SessionActorCmd::RecordTailLatest {
                conversation_id,
                latest,
            } => {
                if let Some(ref mut t) = state.tails {
                    t.record_latest(conversation_id, latest);
                }
            }
            SessionActorCmd::GetTailMarker {
                conversation_id,
                at_or_before,
                reply,
            } => {
                let res = state
                    .tails
                    .as_mut()
                    .and_then(|t| t.get_marker(conversation_id, at_or_before));
                let _ = reply.send(res);
            }
            SessionActorCmd::RecordTailMarker {
                conversation_id,
                at_or_before,
                marker,
            } => {
                if let Some(ref mut t) = state.tails {
                    t.record_marker(conversation_id, at_or_before, marker);
                }
            }
            SessionActorCmd::WatchAddress {
                address_id,
                record,
                version,
                value,
                reply,
            } => {
                let watch = JsonWatch::new(JsonValue::Object(value.clone()), None);
                let entry = state
                    .watches
                    .entry(address_id)
                    .or_insert_with(|| WatchedAddress {
                        incarnation_id: Some(record.id),
                        version,
                        last_value: value,
                        watches: Vec::new(),
                    });
                entry.incarnation_id = Some(record.id);
                entry.version = version;
                entry.watches.push(watch.clone());
                let _ = reply.send(watch);
            }
            SessionActorCmd::ObserveCommits { tx } => {
                state.commit_observers.push(tx);
            }
            SessionActorCmd::SubscribeClose { cb } => {
                if state.closed {
                    cb();
                } else {
                    state.close_listeners.push(cb);
                }
            }
            SessionActorCmd::PublishBatch {
                seq,
                writes,
                doc_actions,
                context,
                ack,
            } => {
                state.apply_publish(seq, &writes, &doc_actions, &context);
                let _ = ack.send(());
            }
            SessionActorCmd::Fail { cause } => {
                if state.failure.is_none() {
                    state.failure = Some(cause);
                }
                state.notify_close_once();
            }
            SessionActorCmd::BeginClose { reply } => {
                state.notify_close_once();
                let _ = reply.send(state.failure.clone());
            }
            SessionActorCmd::UnloadDocuments { ack } => {
                state.docs.clear();
                let _ = ack.send(());
            }
        }
    }
}

pub(crate) struct SessionHost {
    pub id: u64,
    pub storage: Arc<dyn Storage>,
    pub cached_storage: Option<CachedStorage<Arc<dyn Storage>>>,
    actor_tx: mpsc::UnboundedSender<SessionActorCmd>,
    clock: ClockFn,
    failure_rx: watch::Receiver<Option<String>>,
    failure_tx: Arc<watch::Sender<Option<String>>>,
    closing: Arc<AtomicBool>,
    pub on_conversation_created: Option<ConversationCreatedHook>,
}

impl SessionHost {
    pub fn now_ms(&self) -> i64 {
        (self.clock)()
    }

    pub fn fail_session(&self, cause: String) {
        if self.failure_rx.borrow().is_none() {
            let _ = self.failure_tx.send(Some(cause.clone()));
            let _ = self.actor_tx.send(SessionActorCmd::Fail { cause });
        }
    }

    pub fn check_healthy(&self) -> Result<(), SessionError> {
        if let Some(cause) = self.failure_rx.borrow().clone() {
            return Err(SessionError::SessionFailed(SessionFailed::new(cause)));
        }
        Ok(())
    }

    pub fn check_usable(&self) -> Result<(), SessionError> {
        self.check_healthy()?;
        if self.closing.load(Ordering::Acquire) {
            return Err(SessionError::Closed("Session is closed".to_owned()));
        }
        Ok(())
    }

    pub async fn load_document(
        &self,
        spec: &DocSpec,
        address_id: &str,
        address: &DocumentAddress,
        context: &Context,
    ) -> Result<Option<LoadedDocSnapshot>, SessionError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .actor_tx
            .send(SessionActorCmd::GetCachedDoc {
                address_id: address_id.to_owned(),
                target_version: spec.version,
                reply: reply_tx,
            })
            .is_ok()
            && let Ok(Some(hit)) = reply_rx.await
        {
            check_record_scope(spec, &hit.record)?;
            check_record_version(spec, &hit.record, hit.stored_version)?;
            return Ok(Some(hit));
        }

        let Some(record) = self
            .storage
            .find_document(address, DocumentPoint::Current, context)
            .await
            .map_err(|e| self.map_read_error(e))?
        else {
            return Ok(None);
        };
        let stored = self
            .storage
            .document(record.id, DocumentPoint::Current, context)
            .await
            .map_err(|e| self.map_read_error(e))?
            .ok_or_else(|| {
                SessionError::Transaction(format!(
                    "Current document {} ({}) cannot be read",
                    record.id, record.kind
                ))
            })?;
        let materialized = materialize_document(spec, &stored)?;
        let snapshot = LoadedDocSnapshot {
            record: stored.record,
            stored_version: stored.version,
            deltas_since_base: stored.deltas_since_base,
            latest_seq: stored.latest_seq,
            value: materialized,
        };

        let (inst_tx, inst_rx) = oneshot::channel();
        if self
            .actor_tx
            .send(SessionActorCmd::InstallLoadedDoc {
                address_id: address_id.to_owned(),
                snapshot: snapshot.clone(),
                target_version: spec.version,
                reply: inst_tx,
            })
            .is_ok()
            && let Ok(installed) = inst_rx.await
        {
            return Ok(Some(installed));
        }
        Ok(Some(snapshot))
    }

    pub async fn find_current_document(
        &self,
        address_id: &str,
        address: &DocumentAddress,
        context: &Context,
    ) -> Result<Option<(DocumentRecord, Option<Seq>)>, SessionError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .actor_tx
            .send(SessionActorCmd::FindCachedRecord {
                address_id: address_id.to_owned(),
                reply: reply_tx,
            })
            .is_ok()
            && let Ok(Some((rec, seq))) = reply_rx.await
        {
            return Ok(Some((rec, Some(seq))));
        }

        let Some(record) = self
            .storage
            .find_document(address, DocumentPoint::Current, context)
            .await
            .map_err(|e| self.map_read_error(e))?
        else {
            return Ok(None);
        };
        Ok(Some((record, None)))
    }

    pub async fn latest_entry_id(
        &self,
        conversation_id: ConversationId,
        context: &Context,
    ) -> Result<Option<EntryId>, SessionError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .actor_tx
            .send(SessionActorCmd::GetTailLatest {
                conversation_id,
                reply: reply_tx,
            })
            .is_ok()
            && let Ok(Some(known)) = reply_rx.await
        {
            return Ok(known);
        }

        let page = self
            .storage
            .scan_entries(
                &EntryQuery {
                    conversation_id,
                    min_entry_id: None,
                    max_entry_id: None,
                    order: Some(ScanOrder::Descending),
                },
                1,
                None,
                context,
            )
            .await
            .map_err(|e| self.map_read_error(e))?;
        let found = page.items.first().map(|e| e.id);
        let _ = self.actor_tx.send(SessionActorCmd::RecordTailLatest {
            conversation_id,
            latest: found,
        });
        Ok(found)
    }

    pub async fn latest_head_marker(
        &self,
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
        context: &Context,
    ) -> Result<Option<EntryRecord>, SessionError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .actor_tx
            .send(SessionActorCmd::GetTailMarker {
                conversation_id,
                at_or_before,
                reply: reply_tx,
            })
            .is_ok()
            && let Ok(Some(known)) = reply_rx.await
        {
            return Ok(known);
        }

        let found = self
            .storage
            .find_latest_head_marker(conversation_id, at_or_before, context)
            .await
            .map_err(|e| self.map_read_error(e))?;
        let _ = self.actor_tx.send(SessionActorCmd::RecordTailMarker {
            conversation_id,
            at_or_before,
            marker: found.clone(),
        });
        Ok(found)
    }

    fn map_read_error(&self, err: StorageError) -> SessionError {
        if !err.is_request_or_aborted() && !matches!(err, StorageError::Fenced(_)) {
            self.fail_session(err.to_string());
        }
        SessionError::Storage(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStats {
    pub writer: WriterStats,
    pub cas_retries: u64,
}

/// Transactional `Session` kernel owning `CachedStorage`, document cache, `DocGuard` delta generation,
/// and group-commit `Writer` (`@earendil-works/pi-durable/session`). Lock-free actor state.
#[derive(Clone)]
pub struct Session {
    host: Arc<SessionHost>,
    writer: Writer,
    read_only: bool,
    cas_retries: Arc<AtomicU64>,
    closed_rx: watch::Receiver<Option<SessionEnd>>,
    closed_tx: Arc<watch::Sender<Option<SessionEnd>>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("read_only", &self.read_only)
            .field("stats", &self.stats())
            .finish()
    }
}

pub fn create_session<S: Storage>(storage: S, options: SessionOptions) -> Session {
    Session::new(storage, options)
}

impl Session {
    pub fn new<S: Storage>(storage: S, options: SessionOptions) -> Self {
        let raw_storage: Arc<dyn Storage> = Arc::new(storage);
        let cached_storage = if options.read_only {
            None
        } else {
            Some(CachedStorage::new(Arc::clone(&raw_storage)))
        };
        let effective_storage: Arc<dyn Storage> = match &cached_storage {
            Some(cached) => Arc::new(cached.clone()),
            None => Arc::clone(&raw_storage),
        };

        let (actor_tx, actor_rx) = mpsc::unbounded_channel();
        tokio::spawn(run_session_actor(actor_rx, options.read_only));

        let (failure_tx, failure_rx) = watch::channel(None);
        let failure_tx = Arc::new(failure_tx);
        let closing = Arc::new(AtomicBool::new(false));
        let clock: ClockFn = options.now.unwrap_or_else(|| Arc::new(system_now_ms));

        let host = Arc::new(SessionHost {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            storage: effective_storage,
            cached_storage,
            actor_tx,
            clock,
            failure_rx,
            failure_tx,
            closing,
            on_conversation_created: options.on_conversation_created,
        });

        let host_for_writer = Arc::clone(&host);
        let writer = Writer::new(
            Arc::clone(&raw_storage),
            Arc::new(move |err| {
                host_for_writer.fail_session(err.to_string());
            }),
        );

        let (closed_tx, closed_rx) = watch::channel(None);
        Self {
            host,
            writer,
            read_only: options.read_only,
            cas_retries: Arc::new(AtomicU64::new(0)),
            closed_rx,
            closed_tx: Arc::new(closed_tx),
        }
    }

    pub fn id(&self) -> u64 {
        self.host.id
    }

    pub fn owns_transaction(&self, tx: &Tx) -> bool {
        tx.session_id() == self.host.id
    }

    pub fn now_ms(&self) -> i64 {
        self.host.now_ms()
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn is_closing(&self) -> bool {
        self.host.closing.load(Ordering::Acquire)
    }

    pub fn failure_cause(&self) -> Option<String> {
        self.host.failure_rx.borrow().clone()
    }

    pub fn check_usable(&self) -> Result<(), SessionError> {
        self.host.check_usable()
    }

    pub fn fail(&self, cause: impl Into<String>) {
        self.host.fail_session(cause.into());
    }

    pub async fn latest_entry_id(
        &self,
        conversation_id: ConversationId,
        context: &Context,
    ) -> Result<Option<EntryId>, SessionError> {
        self.host.check_usable()?;
        self.host.latest_entry_id(conversation_id, context).await
    }

    pub async fn latest_head_marker(
        &self,
        conversation_id: ConversationId,
        at_or_before: Option<EntryId>,
        context: &Context,
    ) -> Result<Option<EntryRecord>, SessionError> {
        self.host.check_usable()?;
        self.host
            .latest_head_marker(conversation_id, at_or_before, context)
            .await
    }

    pub async fn drain_writer(&self) {
        self.writer.drain().await;
    }

    /// Writes final recovery records (e.g., resetting stopped `running` tasks to `pending`) during graceful close.
    pub async fn write_at_close(
        &self,
        writes: Vec<StorageWrite>,
        context: &Context,
    ) -> Result<(), SessionError> {
        if writes.is_empty() || self.read_only {
            return Ok(());
        }
        let writes_for_pub = writes.clone();
        let host_for_pub = Arc::clone(&self.host);
        let ctx_for_pub = context.without_abort_signal();
        let (dummy_tx, _) = oneshot::channel();
        self.writer
            .submit(WriterPart {
                writes,
                context: context.without_abort_signal(),
                publish: Box::new(move |seq| {
                    Box::pin(async move {
                        if let Some(ref cached) = host_for_pub.cached_storage {
                            cached.published(writes_for_pub.clone()).await;
                        }
                        let (ack_tx, ack_rx) = oneshot::channel();
                        let _ = host_for_pub.actor_tx.send(SessionActorCmd::PublishBatch {
                            seq,
                            writes: writes_for_pub,
                            doc_actions: Vec::new(),
                            context: ctx_for_pub,
                            ack: ack_tx,
                        });
                        let _ = ack_rx.await;
                        Ok(())
                    })
                }),
                reply: dummy_tx,
            })
            .await
            .map(|_| ())
            .map_err(SessionError::Storage)
    }

    pub fn storage(&self) -> &Arc<dyn Storage> {
        &self.host.storage
    }

    pub fn stats(&self) -> SessionStats {
        SessionStats {
            writer: self.writer.stats(),
            cas_retries: self.cas_retries.load(Ordering::Acquire),
        }
    }

    pub async fn cached_storage_sizes(&self) -> Option<CachedStorageSizes> {
        match &self.host.cached_storage {
            Some(c) => Some(c.sizes().await),
            None => None,
        }
    }

    /// Executes an atomic transaction with automatic optimistic CAS retry and group-commit batching.
    pub async fn commit<R, F, Fut>(&self, change: F, context: &Context) -> Result<R, SessionError>
    where
        F: FnMut(Tx) -> Fut,
        Fut: Future<Output = Result<R, SessionError>>,
    {
        self.commit_with(change, context, TxScope::default(), CommitOptions::default())
            .await
    }

    /// Executes an atomic transaction with explicit scope and commit options.
    pub async fn commit_with<R, F, Fut>(
        &self,
        mut change: F,
        context: &Context,
        scope: TxScope,
        options: CommitOptions,
    ) -> Result<R, SessionError>
    where
        F: FnMut(Tx) -> Fut,
        Fut: Future<Output = Result<R, SessionError>>,
    {
        for attempt in 0..=options.max_cas_retries {
            self.host.check_usable()?;
            context.check_aborted()?;

            let mut tx_state =
                TransactionState::new(Arc::clone(&self.host), context.clone(), scope.clone());
            let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
            let (flush_tx, mut flush_rx) = mpsc::unbounded_channel();
            let tx_handle = Tx::new(
                self.host.id,
                context.clone(),
                self.host.on_conversation_created.clone(),
                cmd_tx,
                flush_tx,
            );

            let callback_result = {
                let mut fut = std::pin::pin!(change(tx_handle));
                loop {
                    tokio::select! {
                        biased;
                        Some(cmd) = cmd_rx.recv() => {
                            tx_state.handle_cmd(cmd, &mut flush_rx).await;
                        }
                        res = &mut fut => {
                            break res;
                        }
                    }
                }
            };

            while let Ok(flush) = flush_rx.try_recv() {
                tx_state.apply_guard_flush(flush);
            }
            while let Ok(cmd) = cmd_rx.try_recv() {
                tx_state.handle_cmd(cmd, &mut flush_rx).await;
            }
            while let Ok(flush) = flush_rx.try_recv() {
                tx_state.apply_guard_flush(flush);
            }

            let value = callback_result?;
            self.host.check_healthy()?;

            let assembled = tx_state.assemble().await?;
            if assembled.writes.is_empty() {
                return Ok(value);
            }
            if self.read_only {
                return Err(SessionError::ReadOnly(ReadOnlySession::new(
                    "a commit with writes",
                )));
            }

            let writes_for_pub = assembled.writes.clone();
            let doc_actions_for_pub = assembled.doc_actions;
            let host_for_pub = Arc::clone(&self.host);
            let ctx_for_pub = context.clone();
            let (dummy_tx, _) = oneshot::channel();

            let submit_res = self
                .writer
                .submit(WriterPart {
                    writes: assembled.writes,
                    context: context.clone(),
                    publish: Box::new(move |seq| {
                        Box::pin(async move {
                            if let Some(ref cached) = host_for_pub.cached_storage {
                                cached.published(writes_for_pub.clone()).await;
                            }
                            let (ack_tx, ack_rx) = oneshot::channel();
                            let _ = host_for_pub.actor_tx.send(SessionActorCmd::PublishBatch {
                                seq,
                                writes: writes_for_pub,
                                doc_actions: doc_actions_for_pub,
                                context: ctx_for_pub,
                                ack: ack_tx,
                            });
                            let _ = ack_rx.await;
                            Ok(())
                        })
                    }),
                    reply: dummy_tx,
                })
                .await;

            match submit_res {
                Ok(_seq) => return Ok(value),
                Err(StorageError::Conflict(_)) if attempt < options.max_cas_retries => {
                    self.cas_retries.fetch_add(1, Ordering::AcqRel);
                    tokio::task::yield_now().await;
                    continue;
                }
                Err(err) => return Err(SessionError::Storage(err)),
            }
        }

        Err(SessionError::Storage(StorageError::Conflict(
            "Exceeded maximum optimistic CAS retries".to_owned(),
        )))
    }

    // ─── Snapshots (`snapshot` & `snapshot_as_of`) ────────────────────────

    pub async fn snapshot_session<T>(
        &self,
        token: &DocToken<T>,
        context: &Context,
    ) -> Result<Option<T>, SessionError>
    where
        T: DeserializeOwned,
    {
        self.read_snapshot(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Session,
                key: None,
            },
            context,
        )
        .await
    }

    pub async fn snapshot_conversation<T>(
        &self,
        token: &DocToken<T>,
        conversation_id: ConversationId,
        context: &Context,
    ) -> Result<Option<T>, SessionError>
    where
        T: DeserializeOwned,
    {
        self.read_snapshot(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Conversation { conversation_id },
                key: None,
            },
            context,
        )
        .await
    }

    pub async fn snapshot_task<T>(
        &self,
        token: &DocToken<T>,
        task_id: TaskId,
        context: &Context,
    ) -> Result<Option<T>, SessionError>
    where
        T: DeserializeOwned,
    {
        self.read_snapshot(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Task { task_id },
                key: None,
            },
            context,
        )
        .await
    }

    pub async fn snapshot_session_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        key: impl Into<String>,
        context: &Context,
    ) -> Result<Option<T>, SessionError>
    where
        T: DeserializeOwned,
    {
        self.read_snapshot(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Session,
                key: Some(key.into()),
            },
            context,
        )
        .await
    }

    pub async fn snapshot_conversation_family<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        conversation_id: ConversationId,
        key: impl Into<String>,
        context: &Context,
    ) -> Result<Option<T>, SessionError>
    where
        T: DeserializeOwned,
    {
        self.read_snapshot(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Conversation { conversation_id },
                key: Some(key.into()),
            },
            context,
        )
        .await
    }

    async fn read_snapshot<T: DeserializeOwned>(
        &self,
        spec: &DocSpec,
        address: DocumentAddress,
        context: &Context,
    ) -> Result<Option<T>, SessionError> {
        self.host.check_usable()?;
        context.check_aborted()?;
        let addr_id = address_id(&address);
        let Some(loaded) = self
            .host
            .load_document(spec, &addr_id, &address, context)
            .await?
        else {
            return Ok(None);
        };
        let decoded: T = serde_json::from_value(JsonValue::Object(loaded.value))
            .map_err(|e| SessionError::Transaction(e.to_string()))?;
        Ok(Some(decoded))
    }

    pub async fn snapshot_as_of<T>(
        &self,
        token: &DocToken<T>,
        conversation_id: ConversationId,
        at: EntryId,
        context: &Context,
    ) -> Result<Option<T>, SessionError>
    where
        T: DeserializeOwned,
    {
        self.read_snapshot_as_of(&token.spec, conversation_id, None, at, context)
            .await
    }

    pub async fn snapshot_family_as_of<T, S>(
        &self,
        token: &DocFamilyToken<T, S>,
        conversation_id: ConversationId,
        key: impl Into<String>,
        at: EntryId,
        context: &Context,
    ) -> Result<Option<T>, SessionError>
    where
        T: DeserializeOwned,
    {
        self.read_snapshot_as_of(
            &token.spec,
            conversation_id,
            Some(key.into()),
            at,
            context,
        )
        .await
    }

    async fn read_snapshot_as_of<T: DeserializeOwned>(
        &self,
        spec: &DocSpec,
        conversation_id: ConversationId,
        key: Option<String>,
        at: EntryId,
        context: &Context,
    ) -> Result<Option<T>, SessionError> {
        self.host.check_usable()?;
        context.check_aborted()?;
        let stored_entry = self
            .host
            .storage
            .visible_entry(conversation_id, at, context)
            .await
            .map_err(|e| self.host.map_read_error(e))?
            .ok_or_else(|| {
                SessionError::Transaction(format!(
                    "Entry {at} is not visible from conversation {conversation_id}"
                ))
            })?;
        let address = DocumentAddress {
            kind: spec.kind.clone(),
            scope: DocumentScope::Conversation {
                conversation_id: stored_entry.entry.conversation_id,
            },
            key,
        };
        let Some(record) = self
            .host
            .storage
            .find_document(&address, DocumentPoint::Seq(stored_entry.commit_seq), context)
            .await
            .map_err(|e| self.host.map_read_error(e))?
        else {
            return Ok(None);
        };
        let stored = self
            .host
            .storage
            .document(record.id, DocumentPoint::Seq(stored_entry.commit_seq), context)
            .await
            .map_err(|e| self.host.map_read_error(e))?
            .ok_or_else(|| {
                SessionError::Transaction(format!(
                    "Historical document {} ({}) cannot be read",
                    record.id, record.kind
                ))
            })?;
        let value = materialize_document(spec, &stored)?;
        let decoded: T = serde_json::from_value(JsonValue::Object(value))
            .map_err(|e| SessionError::Transaction(e.to_string()))?;
        Ok(Some(decoded))
    }

    // ─── Watches & Observers ──────────────────────────────────────────────

    pub async fn watch_session_doc<T: Serialize + DeserializeOwned>(
        &self,
        token: &DocToken<T>,
        context: &Context,
    ) -> Result<Option<JsonWatch>, SessionError> {
        self.attach_watch(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Session,
                key: None,
            },
            context,
        )
        .await
    }

    pub async fn watch_conversation_doc<T: Serialize + DeserializeOwned>(
        &self,
        token: &DocToken<T>,
        conversation_id: ConversationId,
        context: &Context,
    ) -> Result<Option<JsonWatch>, SessionError> {
        self.attach_watch(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Conversation { conversation_id },
                key: None,
            },
            context,
        )
        .await
    }

    pub async fn watch_task_doc<T: Serialize + DeserializeOwned>(
        &self,
        token: &DocToken<T>,
        task_id: TaskId,
        context: &Context,
    ) -> Result<Option<JsonWatch>, SessionError> {
        self.attach_watch(
            &token.spec,
            DocumentAddress {
                kind: token.spec.kind.clone(),
                scope: DocumentScope::Task { task_id },
                key: None,
            },
            context,
        )
        .await
    }

    async fn attach_watch(
        &self,
        spec: &DocSpec,
        address: DocumentAddress,
        context: &Context,
    ) -> Result<Option<JsonWatch>, SessionError> {
        self.host.check_usable()?;
        context.check_aborted()?;
        let addr_id = address_id(&address);
        let Some(loaded) = self
            .host
            .load_document(spec, &addr_id, &address, context)
            .await?
        else {
            return Ok(None);
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        self.host
            .actor_tx
            .send(SessionActorCmd::WatchAddress {
                address_id: addr_id,
                record: loaded.record,
                version: spec.version,
                value: loaded.value,
                reply: reply_tx,
            })
            .map_err(|_| SessionError::Closed("Session is closed".to_owned()))?;
        let watch = reply_rx
            .await
            .map_err(|_| SessionError::Closed("Session is closed".to_owned()))?;
        if let Some(sig) = context.abort_signal() {
            watch.observe_abort(sig.clone());
        }
        Ok(Some(watch))
    }

    /// Subscribes an unbounded receiver to every committed `CommitPublication`.
    pub fn observe_commits(&self) -> Result<mpsc::UnboundedReceiver<CommitPublication>, SessionError> {
        self.host.check_usable()?;
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = self
            .host
            .actor_tx
            .send(SessionActorCmd::ObserveCommits { tx });
        Ok(rx)
    }

    pub fn subscribe_close(&self, listener: impl FnOnce() + Send + 'static) -> Result<(), SessionError> {
        self.host.check_usable()?;
        let _ = self.host.actor_tx.send(SessionActorCmd::SubscribeClose {
            cb: Box::new(listener),
        });
        Ok(())
    }

    pub async fn unload_documents(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self
            .host
            .actor_tx
            .send(SessionActorCmd::UnloadDocuments { ack: ack_tx })
            .is_ok()
        {
            let _ = ack_rx.await;
        }
    }

    /// Seals admission, runs an optional `before_storage_close` async hook (used by `Harness` to join
    /// running invocations and write them back as `pending`), drains group commits, and closes `Storage`.
    pub async fn close_with<F, Fut>(
        &self,
        before_storage_close: F,
        context: &Context,
    ) -> Result<(), SessionError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        let close_fut = async {
            if !self.host.closing.swap(true, Ordering::AcqRel) {
                self.writer.drain().await;
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = self
                    .host
                    .actor_tx
                    .send(SessionActorCmd::BeginClose { reply: reply_tx });
                let existing_failure = reply_rx.await.ok().flatten();

                before_storage_close().await;
                self.writer.drain().await;

                let cleanup_ctx = context.without_abort_signal();
                let close_res = self.host.storage.close(&cleanup_ctx).await;
                let end = match (&existing_failure, &close_res) {
                    (Some(err), _) => SessionEnd::Failed(err.clone()),
                    (None, Err(err)) => SessionEnd::Failed(err.to_string()),
                    (None, Ok(())) => SessionEnd::Closed,
                };
                let _ = self.closed_tx.send(Some(end));
                return close_res.map_err(SessionError::Storage);
            }
            let _ = self.closed().await;
            Ok(())
        };
        await_with_context(close_fut, context)
            .await
            .map_err(SessionError::from)?
    }

    /// Seals admission, drains in-flight group commits, closes `Storage`, and settles `closed()`.
    pub async fn close(&self, context: &Context) -> Result<(), SessionError> {
        self.close_with(|| async {}, context).await
    }

    /// Awaits final settlement of the Session (`Closed` or `Failed`).
    pub async fn closed(&self) -> SessionEnd {
        let mut rx = self.closed_rx.clone();
        loop {
            if let Some(end) = rx.borrow_and_update().clone() {
                return end;
            }
            if rx.changed().await.is_err() {
                return SessionEnd::Closed;
            }
        }
    }
}
