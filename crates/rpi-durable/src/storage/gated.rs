use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rpi_foundation::Context;
use tokio::sync::watch;

use crate::errors::StorageError;
use crate::ids::{ConversationId, DocumentId, EntryId, SubmissionId, TaskId};
use crate::storage::{BoxFuture, CommitReceive, Storage};
use crate::types::{
    CommitResult, ConversationQuery, ConversationRecord, Cursor, DocumentAddress, DocumentPoint,
    DocumentQuery, DocumentRecord, EntryQuery, EntryRecord, EntrySearchHit, EntrySearchQuery, Page,
    StorageWrite, StoredDocument, StoredEntry, SubmissionQuery, SubmissionRecord, TaskQuery,
    TaskRecord,
};

/// Fenced `Storage` wrapper with atomic + watch gate for zero-downtime project mobility.
/// Once fenced (`fence()`), reads, ID minting, and commits reject cleanly with `StorageError::Fenced`.
#[derive(Clone)]
pub struct GatedStorage<S = Arc<dyn Storage>> {
    inner: S,
    fenced: Arc<AtomicBool>,
    fence_tx: Arc<watch::Sender<bool>>,
    fence_rx: watch::Receiver<bool>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for GatedStorage<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatedStorage")
            .field("fenced", &self.is_fenced())
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S> GatedStorage<S> {
    pub fn new(inner: S) -> Self {
        let (fence_tx, fence_rx) = watch::channel(false);
        Self {
            inner,
            fenced: Arc::new(AtomicBool::new(false)),
            fence_tx: Arc::new(fence_tx),
            fence_rx,
        }
    }

    pub fn fence(&self) {
        self.fenced.store(true, Ordering::SeqCst);
        let _ = self.fence_tx.send(true);
    }

    pub fn unfence(&self) {
        self.fenced.store(false, Ordering::SeqCst);
        let _ = self.fence_tx.send(false);
    }

    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::SeqCst)
    }

    pub fn watch_fenced(&self) -> watch::Receiver<bool> {
        self.fence_rx.clone()
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn check_gate(&self) -> Result<(), StorageError> {
        if self.is_fenced() {
            Err(StorageError::Fenced("Storage is fenced".to_owned()))
        } else {
            Ok(())
        }
    }
}

impl<S: Storage> Storage for GatedStorage<S> {
    fn commit<'a>(
        &'a self,
        batches: &'a [Vec<StorageWrite>],
        receive: CommitReceive<'a>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<CommitResult, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.commit(batches, receive, context)
    }

    fn mint_id(&self) -> BoxFuture<'_, Result<i64, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.mint_id()
    }

    fn conversation<'a>(
        &'a self,
        id: ConversationId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<ConversationRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.conversation(id, context)
    }

    fn scan_conversations<'a>(
        &'a self,
        query: &'a ConversationQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<ConversationRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.scan_conversations(query, limit, cursor, context)
    }

    fn entry<'a>(
        &'a self,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.entry(id, context)
    }

    fn visible_entry<'a>(
        &'a self,
        conversation_id: ConversationId,
        id: EntryId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredEntry>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.visible_entry(conversation_id, id, context)
    }

    fn find_latest_head_marker<'a>(
        &'a self,
        conversation_id: ConversationId,
        at_or_before_entry_id: Option<EntryId>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<EntryRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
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
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.scan_entries(query, limit, cursor, context)
    }

    fn search_entries<'a>(
        &'a self,
        query: &'a EntrySearchQuery,
        limit: usize,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Vec<EntrySearchHit>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.search_entries(query, limit, context)
    }

    fn task<'a>(
        &'a self,
        id: TaskId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<TaskRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.task(id, context)
    }

    fn scan_tasks<'a>(
        &'a self,
        query: &'a TaskQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<TaskRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.scan_tasks(query, limit, cursor, context)
    }

    fn submission<'a>(
        &'a self,
        id: SubmissionId,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.submission(id, context)
    }

    fn scan_submissions<'a>(
        &'a self,
        query: &'a SubmissionQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<SubmissionRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.scan_submissions(query, limit, cursor, context)
    }

    fn submission_by_request<'a>(
        &'a self,
        conversation_id: ConversationId,
        request_id: &'a str,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<SubmissionRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner
            .submission_by_request(conversation_id, request_id, context)
    }

    fn find_document<'a>(
        &'a self,
        address: &'a DocumentAddress,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<DocumentRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.find_document(address, at, context)
    }

    fn document<'a>(
        &'a self,
        id: DocumentId,
        at: DocumentPoint,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Option<StoredDocument>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.document(id, at, context)
    }

    fn scan_documents<'a>(
        &'a self,
        query: &'a DocumentQuery,
        limit: usize,
        cursor: Option<&'a Cursor>,
        context: &'a Context,
    ) -> BoxFuture<'a, Result<Page<DocumentRecord>, StorageError>> {
        if let Err(err) = self.check_gate() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.scan_documents(query, limit, cursor, context)
    }

    fn close<'a>(&'a self, context: &'a Context) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.close(context)
    }
}
