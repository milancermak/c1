use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use rpi_foundation::AbortSignal;
use tokio::sync::{mpsc, oneshot};

use crate::auth::types::{Credential, CredentialInfo};
use crate::utils::models_error::{ModelsError, ModelsErrorCode};

/// Host-local credential storage interface (`CredentialStore` in upstream `pi-ai`).
pub trait CredentialStore: Send + Sync {
    fn read<'a>(
        &'a self,
        provider: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Credential>, ModelsError>> + Send + 'a>>;

    fn write<'a>(
        &'a self,
        provider: &'a str,
        credential: Credential,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>>;

    fn delete<'a>(
        &'a self,
        provider: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>>;

    fn list<'a>(
        &'a self,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<CredentialInfo>, ModelsError>> + Send + 'a>>;
}

enum CredActorCmd {
    Read {
        provider: String,
        reply: oneshot::Sender<Option<Credential>>,
    },
    Write {
        provider: String,
        credential: Credential,
        reply: oneshot::Sender<()>,
    },
    Delete {
        provider: String,
        reply: oneshot::Sender<()>,
    },
    List {
        reply: oneshot::Sender<Vec<CredentialInfo>>,
    },
}

/// Actor-backed in-memory `CredentialStore` with zero `Mutex`/`RwLock`.
#[derive(Clone)]
pub struct InMemoryCredentialStore {
    tx: mpsc::UnboundedSender<CredActorCmd>,
}

impl std::fmt::Debug for InMemoryCredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryCredentialStore").finish()
    }
}

impl Default for InMemoryCredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCredentialStore {
    pub fn new() -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<CredActorCmd>();
        tokio::spawn(async move {
            let mut credentials: BTreeMap<String, Credential> = BTreeMap::new();
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    CredActorCmd::Read { provider, reply } => {
                        let _ = reply.send(credentials.get(&provider).cloned());
                    }
                    CredActorCmd::Write {
                        provider,
                        credential,
                        reply,
                    } => {
                        credentials.insert(provider, credential);
                        let _ = reply.send(());
                    }
                    CredActorCmd::Delete { provider, reply } => {
                        credentials.remove(&provider);
                        let _ = reply.send(());
                    }
                    CredActorCmd::List { reply } => {
                        let infos = credentials
                            .iter()
                            .map(|(prov, cred)| cred.to_info(prov))
                            .collect();
                        let _ = reply.send(infos);
                    }
                }
            }
        });
        Self { tx }
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn read<'a>(
        &'a self,
        provider: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Credential>, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(sig) = signal {
                sig.check()
                    .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(CredActorCmd::Read {
                    provider: provider.to_owned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore reply dropped")
            })
        })
    }

    fn write<'a>(
        &'a self,
        provider: &'a str,
        credential: Credential,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(sig) = signal {
                sig.check()
                    .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(CredActorCmd::Write {
                    provider: provider.to_owned(),
                    credential,
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore reply dropped")
            })
        })
    }

    fn delete<'a>(
        &'a self,
        provider: &'a str,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(sig) = signal {
                sig.check()
                    .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(CredActorCmd::Delete {
                    provider: provider.to_owned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore reply dropped")
            })
        })
    }

    fn list<'a>(
        &'a self,
        signal: Option<&'a AbortSignal>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<CredentialInfo>, ModelsError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(sig) = signal {
                sig.check()
                    .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(CredActorCmd::List { reply: reply_tx })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(ModelsErrorCode::Auth, "InMemoryCredentialStore reply dropped")
            })
        })
    }
}
