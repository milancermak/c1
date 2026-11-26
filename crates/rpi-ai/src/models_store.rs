use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use rpi_foundation::AbortSignal;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::types::AnyModel;
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

/// Persisted dynamic model catalog snapshot for a single provider (`ModelsStoreEntry` in upstream).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredProviderModels {
    pub models: Vec<AnyModel>,
    pub checked_at: i64,
}

/// Async storage interface for cached dynamic provider models (`ModelsStore` in upstream).
pub trait ModelsStore: Send + Sync {
    fn read<'a>(
        &'a self,
        provider_id: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<StoredProviderModels>, ModelsError>> + Send + 'a>>;

    fn write<'a>(
        &'a self,
        provider_id: &'a str,
        entry: StoredProviderModels,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>>;

    fn delete<'a>(
        &'a self,
        provider_id: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>>;
}

enum StoreCmd {
    Read {
        provider_id: String,
        reply: oneshot::Sender<Option<StoredProviderModels>>,
    },
    Write {
        provider_id: String,
        entry: StoredProviderModels,
        reply: oneshot::Sender<()>,
    },
    Delete {
        provider_id: String,
        reply: oneshot::Sender<()>,
    },
}

/// Lock-free single-owner actor implementation of `ModelsStore` (zero `Mutex`/`RwLock`).
#[derive(Clone)]
pub struct InMemoryModelsStore {
    tx: mpsc::UnboundedSender<StoreCmd>,
}

impl std::fmt::Debug for InMemoryModelsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryModelsStore").finish()
    }
}

impl Default for InMemoryModelsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryModelsStore {
    pub fn new() -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<StoreCmd>();
        tokio::spawn(async move {
            let mut entries: BTreeMap<String, StoredProviderModels> = BTreeMap::new();
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    StoreCmd::Read { provider_id, reply } => {
                        let _ = reply.send(entries.get(&provider_id).cloned());
                    }
                    StoreCmd::Write {
                        provider_id,
                        entry,
                        reply,
                    } => {
                        entries.insert(provider_id, entry);
                        let _ = reply.send(());
                    }
                    StoreCmd::Delete { provider_id, reply } => {
                        entries.remove(&provider_id);
                        let _ = reply.send(());
                    }
                }
            }
        });
        Self { tx }
    }
}

impl ModelsStore for InMemoryModelsStore {
    fn read<'a>(
        &'a self,
        provider_id: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<StoredProviderModels>, ModelsError>> + Send + 'a>>
    {
        Box::pin(async move {
            if let Some(sig) = signal {
                sig.check()
                    .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(StoreCmd::Read {
                    provider_id: provider_id.to_owned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::ModelSource, "ModelsStore actor closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::ModelSource, "ModelsStore reply dropped")
            })
        })
    }

    fn write<'a>(
        &'a self,
        provider_id: &'a str,
        entry: StoredProviderModels,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(sig) = signal {
                sig.check()
                    .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(StoreCmd::Write {
                    provider_id: provider_id.to_owned(),
                    entry,
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::ModelSource, "ModelsStore actor closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::ModelSource, "ModelsStore reply dropped")
            })
        })
    }

    fn delete<'a>(
        &'a self,
        provider_id: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(sig) = signal {
                sig.check()
                    .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(StoreCmd::Delete {
                    provider_id: provider_id.to_owned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::ModelSource, "ModelsStore actor closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::ModelSource, "ModelsStore reply dropped")
            })
        })
    }
}
