use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rpi_foundation::Context;
use tokio::sync::{mpsc, oneshot};

use crate::errors::StorageError;
use crate::ids::{DocumentId, Seq};
use crate::storage::Storage;
use crate::types::StorageWrite;

pub type PublishCallback =
    Box<dyn FnOnce(Seq) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send>;

pub(crate) struct WriterPart {
    pub writes: Vec<StorageWrite>,
    pub context: Context,
    pub publish: PublishCallback,
    pub reply: oneshot::Sender<Result<Seq, StorageError>>,
}

enum WriterCmd {
    Submit(WriterPart),
    Drain(oneshot::Sender<()>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriterStats {
    /// Total `Storage::commit` calls issued by the group-commit writer.
    pub storage_commits: u64,
    /// Total durable transaction batches committed across those `Storage::commit` calls.
    pub committed_batches: u64,
    /// Total batches refused due to optimistic CAS / conflict checks (before retry).
    pub cas_conflicts: u64,
    /// Total times the writer split and re-queued unattempted tail batches after an earlier batch conflicted.
    pub split_requeues: u64,
}

#[derive(Clone)]
pub(crate) struct Writer {
    tx: mpsc::UnboundedSender<WriterCmd>,
    storage_commits: Arc<AtomicU64>,
    committed_batches: Arc<AtomicU64>,
    cas_conflicts: Arc<AtomicU64>,
    split_requeues: Arc<AtomicU64>,
}

impl Writer {
    pub fn new(
        storage: Arc<dyn Storage>,
        on_fatal_error: Arc<dyn Fn(StorageError) + Send + Sync>,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let storage_commits = Arc::new(AtomicU64::new(0));
        let committed_batches = Arc::new(AtomicU64::new(0));
        let cas_conflicts = Arc::new(AtomicU64::new(0));
        let split_requeues = Arc::new(AtomicU64::new(0));

        tokio::spawn(run_writer_actor(
            storage,
            rx,
            Arc::clone(&storage_commits),
            Arc::clone(&committed_batches),
            Arc::clone(&cas_conflicts),
            Arc::clone(&split_requeues),
            on_fatal_error,
        ));

        Self {
            tx,
            storage_commits,
            committed_batches,
            cas_conflicts,
            split_requeues,
        }
    }

    pub async fn submit(&self, part: WriterPart) -> Result<Seq, StorageError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let part = WriterPart {
            reply: reply_tx,
            ..part
        };
        self.tx
            .send(WriterCmd::Submit(part))
            .map_err(|_| StorageError::Closed("Session writer is closed".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Closed("Session writer is closed".to_owned()))?
    }

    pub async fn drain(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(WriterCmd::Drain(tx)).is_ok() {
            let _ = rx.await;
        }
    }

    pub fn stats(&self) -> WriterStats {
        WriterStats {
            storage_commits: self.storage_commits.load(Ordering::Acquire),
            committed_batches: self.committed_batches.load(Ordering::Acquire),
            cas_conflicts: self.cas_conflicts.load(Ordering::Acquire),
            split_requeues: self.split_requeues.load(Ordering::Acquire),
        }
    }
}

async fn run_writer_actor(
    storage: Arc<dyn Storage>,
    mut rx: mpsc::UnboundedReceiver<WriterCmd>,
    storage_commits: Arc<AtomicU64>,
    committed_batches: Arc<AtomicU64>,
    cas_conflicts: Arc<AtomicU64>,
    split_requeues: Arc<AtomicU64>,
    on_fatal_error: Arc<dyn Fn(StorageError) + Send + Sync>,
) {
    let mut backlog: VecDeque<WriterPart> = VecDeque::new();
    let mut drain_waiters: Vec<oneshot::Sender<()>> = Vec::new();
    let mut fatal_failure: Option<StorageError> = None;
    let mut latest_doc_seq: HashMap<DocumentId, Seq> = HashMap::new();

    loop {
        if backlog.is_empty() {
            for waiter in drain_waiters.drain(..) {
                let _ = waiter.send(());
            }
            let Some(cmd) = rx.recv().await else {
                break;
            };
            match cmd {
                WriterCmd::Submit(part) => backlog.push_back(part),
                WriterCmd::Drain(waiter) => {
                    let _ = waiter.send(());
                    continue;
                }
            }
        }

        // Yield once so concurrent tasks ready in this tick coalesce into a single `storage.commit(...)` batch.
        tokio::task::yield_now().await;
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                WriterCmd::Submit(part) => backlog.push_back(part),
                WriterCmd::Drain(waiter) => drain_waiters.push(waiter),
            }
        }

        if let Some(ref fatal) = fatal_failure {
            while let Some(part) = backlog.pop_front() {
                let _ = part.reply.send(Err(fatal.clone()));
            }
            continue;
        }

        let candidates: Vec<WriterPart> = backlog.drain(..).collect();
        let mut parts: Vec<WriterPart> = Vec::with_capacity(candidates.len());
        let mut deferred_same_doc: Vec<WriterPart> = Vec::new();
        let mut claimed_cas_docs: HashSet<DocumentId> = HashSet::new();

        for part in candidates {
            if let Some(conflict_msg) = stale_cas_conflict(&part.writes, &latest_doc_seq) {
                cas_conflicts.fetch_add(1, Ordering::AcqRel);
                let _ = part.reply.send(Err(StorageError::Conflict(conflict_msg)));
                continue;
            }
            let doc_ids = cas_doc_ids(&part.writes);
            if doc_ids.iter().any(|id| claimed_cas_docs.contains(id)) {
                deferred_same_doc.push(part);
            } else {
                for id in doc_ids {
                    claimed_cas_docs.insert(id);
                }
                parts.push(part);
            }
        }

        if parts.is_empty() {
            for dp in deferred_same_doc.into_iter().rev() {
                backlog.push_front(dp);
            }
            continue;
        }

        let batches: Vec<Vec<StorageWrite>> = parts.iter().map(|p| p.writes.clone()).collect();
        let commit_ctx = parts[0].context.without_abort_signal();
        let mut seqs: Vec<Option<Seq>> = vec![None; parts.len()];

        storage_commits.fetch_add(1, Ordering::AcqRel);
        let commit_res = storage
            .commit(
                &batches,
                &mut |idx, seq| {
                    if let Some(slot) = seqs.get_mut(idx) {
                        *slot = Some(seq);
                    }
                },
                &commit_ctx,
            )
            .await;

        match commit_res {
            Ok(result) => {
                let stored_count = result.stored.min(parts.len());
                committed_batches.fetch_add(stored_count as u64, Ordering::AcqRel);

                let tail = parts.split_off(stored_count);
                // Publish all durable batches in line order.
                for (idx, part) in parts.into_iter().enumerate() {
                    let Some(seq) = seqs.get(idx).copied().flatten() else {
                        let err = StorageError::Backend(
                            "Storage committed batch without sequence receipt".to_owned(),
                        );
                        on_fatal_error(err.clone());
                        fatal_failure = Some(err.clone());
                        let _ = part.reply.send(Err(err));
                        continue;
                    };
                    record_committed_doc_seqs(&part.writes, seq, &mut latest_doc_seq);
                    if let Err(adopt_err) = (part.publish)(seq).await {
                        let err = StorageError::Backend(format!(
                            "Session adoption failed: {adopt_err}"
                        ));
                        on_fatal_error(err.clone());
                        fatal_failure = Some(err.clone());
                        let _ = part.reply.send(Err(err));
                    } else {
                        let _ = part.reply.send(Ok(seq));
                    }
                }

                let mut requeue: Vec<WriterPart> = Vec::new();
                if !tail.is_empty() {
                    let mut tail_iter = tail.into_iter();
                    if let Some(refused_part) = tail_iter.next() {
                        cas_conflicts.fetch_add(1, Ordering::AcqRel);
                        let conflict_msg = result.refused.map_or_else(
                            || "Storage refused batch".to_owned(),
                            |c| c.message,
                        );
                        let _ = refused_part
                            .reply
                            .send(Err(StorageError::Conflict(conflict_msg)));
                    }
                    // Any batches AFTER the refused batch were not attempted by `Storage::commit`;
                    // split and re-queue non-stale ones at the front of `backlog`.
                    let remaining: Vec<WriterPart> = tail_iter.collect();
                    if !remaining.is_empty() {
                        split_requeues.fetch_add(1, Ordering::AcqRel);
                        requeue.extend(remaining);
                    }
                }
                requeue.extend(deferred_same_doc);

                let mut survivors = Vec::new();
                for candidate in requeue {
                    if let Some(conflict_msg) =
                        stale_cas_conflict(&candidate.writes, &latest_doc_seq)
                    {
                        cas_conflicts.fetch_add(1, Ordering::AcqRel);
                        let _ = candidate
                            .reply
                            .send(Err(StorageError::Conflict(conflict_msg)));
                    } else {
                        survivors.push(candidate);
                    }
                }
                for p in survivors.into_iter().rev() {
                    backlog.push_front(p);
                }
            }
            Err(err) => {
                // Publish any batches that received durability receipts prior to error.
                for (idx, part) in parts.into_iter().enumerate() {
                    if let Some(seq) = seqs.get(idx).copied().flatten() {
                        record_committed_doc_seqs(&part.writes, seq, &mut latest_doc_seq);
                        let _ = (part.publish)(seq).await;
                    }
                    let _ = part.reply.send(Err(err.clone()));
                }
                for dp in deferred_same_doc {
                    let _ = dp.reply.send(Err(err.clone()));
                }
                if !matches!(err, StorageError::Fenced(_)) {
                    on_fatal_error(err.clone());
                    fatal_failure = Some(err);
                }
            }
        }
    }
}

fn stale_cas_conflict(
    writes: &[StorageWrite],
    latest_doc_seq: &HashMap<DocumentId, Seq>,
) -> Option<String> {
    for write in writes {
        match write {
            StorageWrite::DocumentChange {
                id,
                expected_seq: Some(exp),
                ..
            }
            | StorageWrite::DocumentRetire {
                id,
                expected_seq: Some(exp),
            } => {
                if let Some(&known_seq) = latest_doc_seq.get(id)
                    && *exp < known_seq
                {
                    return Some(format!(
                        "Document {id} is at seq {known_seq}, expected {exp}"
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

fn cas_doc_ids(writes: &[StorageWrite]) -> Vec<DocumentId> {
    let mut ids = Vec::new();
    for write in writes {
        match write {
            StorageWrite::DocumentChange {
                id,
                expected_seq: Some(_),
                ..
            }
            | StorageWrite::DocumentRetire {
                id,
                expected_seq: Some(_),
            } => ids.push(*id),
            _ => {}
        }
    }
    ids
}

fn record_committed_doc_seqs(
    writes: &[StorageWrite],
    seq: Seq,
    latest_doc_seq: &mut HashMap<DocumentId, Seq>,
) {
    for write in writes {
        let doc_id = match write {
            StorageWrite::DocumentCreate { record, .. }
            | StorageWrite::DocumentCopy { record, .. } => Some(record.id),
            StorageWrite::DocumentChange { id, .. } | StorageWrite::DocumentRetire { id, .. } => {
                Some(*id)
            }
            _ => None,
        };
        if let Some(id) = doc_id {
            latest_doc_seq.insert(id, seq);
        }
    }
}
