//! Host-local OS Keychain `CredentialStore` for `rpi-ai`.
//!
//! Secrets travel strictly over local process `stdin`/`stdout` pipes to `c1-keychain`
//! serialized by a single-owner Tokio actor (lock-free message passing), and never touch
//! SQLite, CLI arguments, environment variables, or logs.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;

use rpi_ai::{
    Credential, CredentialInfo, CredentialKind, CredentialStore, ModelsError, ModelsErrorCode,
    default_allowed_hosts_for_provider,
};
use rpi_foundation::AbortSignal;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone)]
pub struct KeychainStoreOptions {
    pub binary_path: PathBuf,
    pub service_name: Option<String>,
    pub allow_insecure_textual_keyring: bool,
}

impl KeychainStoreOptions {
    pub fn new(binary_path: impl AsRef<Path>) -> Self {
        Self {
            binary_path: binary_path.as_ref().to_path_buf(),
            service_name: None,
            allow_insecure_textual_keyring: false,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum KeychainRequest<'a> {
    Get {
        provider_id: &'a str,
    },
    Set {
        provider_id: &'a str,
        credential_type: &'a str,
        credential_json: &'a str,
    },
    Delete {
        provider_id: &'a str,
    },
    List,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeychainMetaEntry {
    provider_id: String,
    credential_type: String,
}

#[derive(Deserialize)]
struct KeychainResponse {
    status: String,
    #[serde(default)]
    credential_json: Option<String>,
    #[serde(default)]
    entries: Option<Vec<KeychainMetaEntry>>,
    #[serde(default)]
    message: Option<String>,
}

fn ensure_credential_allowed_hosts(provider: &str, mut cred: Credential) -> Credential {
    match &mut cred {
        Credential::ApiKey { allowed_hosts, .. } | Credential::OAuth { allowed_hosts, .. } => {
            if allowed_hosts.is_empty() {
                *allowed_hosts = default_allowed_hosts_for_provider(provider);
            }
        }
    }
    cred
}

fn credential_kind_wire(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::ApiKey => "api_key",
        CredentialKind::OAuth => "oauth",
    }
}

fn parse_credential_kind(raw: &str) -> CredentialKind {
    if raw == "oauth" {
        CredentialKind::OAuth
    } else {
        CredentialKind::ApiKey
    }
}

async fn invoke_keychain_binary(
    options: &KeychainStoreOptions,
    request: &KeychainRequest<'_>,
    signal: Option<AbortSignal>,
) -> Result<KeychainResponse, ModelsError> {
    if let Some(ref sig) = signal {
        sig.check()
            .map_err(|e| ModelsError::new(ModelsErrorCode::Aborted, e.reason))?;
    }

    let mut payload = Zeroizing::new(serde_json::to_string(request).map_err(|e| {
        ModelsError::new(
            ModelsErrorCode::Auth,
            format!("failed to encode keychain request: {e}"),
        )
    })?);
    payload.push('\n');

    let mut cmd = Command::new(&options.binary_path);
    if let Some(ref service) = options.service_name {
        cmd.arg("--service").arg(service);
    }
    if options.allow_insecure_textual_keyring {
        cmd.arg("--allow-insecure-textual-keyring");
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        let uid = rustix::process::geteuid().as_raw();
        let bus_path = format!("/run/user/{uid}/bus");
        if Path::new(&bus_path).exists() {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus_path}"));
        }
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        ModelsError::new(
            ModelsErrorCode::Auth,
            format!(
                "failed to spawn c1-keychain ({}): {e}",
                options.binary_path.display()
            ),
        )
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes()).await.map_err(|e| {
            ModelsError::new(
                ModelsErrorCode::Auth,
                format!("failed to write to c1-keychain stdin: {e}"),
            )
        })?;
        let _ = stdin.shutdown().await;
    }
    payload.zeroize();

    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();
    let read_pipes = async {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        if let Some(ref mut out) = child_stdout {
            let _ = out.read_to_end(&mut out_buf).await;
        }
        if let Some(ref mut err) = child_stderr {
            let _ = err.read_to_end(&mut err_buf).await;
        }
        (out_buf, err_buf)
    };

    let (status_res, (stdout_bytes, stderr_bytes)) = if let Some(sig) = signal {
        tokio::select! {
            biased;
            aborted = sig.cancelled() => {
                let _ = child.kill().await;
                return Err(ModelsError::new(ModelsErrorCode::Aborted, aborted.reason));
            }
            pair = async {
                let pipes = read_pipes.await;
                let st = child.wait().await;
                (st, pipes)
            } => pair,
        }
    } else {
        let pipes = read_pipes.await;
        let st = child.wait().await;
        (st, pipes)
    };

    let exit_status = status_res.map_err(|e| {
        ModelsError::new(
            ModelsErrorCode::Auth,
            format!("failed waiting on c1-keychain: {e}"),
        )
    })?;

    let mut stdout_raw = Zeroizing::new(String::from_utf8_lossy(&stdout_bytes).into_owned());
    let stderr_raw = String::from_utf8_lossy(&stderr_bytes);
    let trimmed = stdout_raw.trim();

    if !trimmed.is_empty()
        && let Ok(mut parsed) = serde_json::from_str::<KeychainResponse>(trimmed)
    {
        stdout_raw.zeroize();
        if parsed.status == "ok" {
            return Ok(parsed);
        }
        if let Some(ref mut cred_str) = parsed.credential_json {
            cred_str.zeroize();
        }
        let code = exit_status.code().unwrap_or(-1);
        let msg = parsed
            .message
            .unwrap_or_else(|| format!("c1-keychain error (exit {code})"));
        return Err(ModelsError::new(ModelsErrorCode::Auth, msg));
    }
    stdout_raw.zeroize();

    let code = exit_status.code().unwrap_or(-1);
    let err_detail = stderr_raw.trim();
    let suffix = if err_detail.is_empty() {
        "empty output"
    } else {
        err_detail
    };
    Err(ModelsError::new(
        ModelsErrorCode::Auth,
        format!("c1-keychain failed (exit {code}): {suffix}"),
    ))
}

enum KeychainActorCmd {
    Read {
        provider: String,
        signal: Option<AbortSignal>,
        reply: oneshot::Sender<Result<Option<Credential>, ModelsError>>,
    },
    Write {
        provider: String,
        credential: Credential,
        signal: Option<AbortSignal>,
        reply: oneshot::Sender<Result<(), ModelsError>>,
    },
    Delete {
        provider: String,
        signal: Option<AbortSignal>,
        reply: oneshot::Sender<Result<(), ModelsError>>,
    },
    List {
        signal: Option<AbortSignal>,
        reply: oneshot::Sender<Result<Vec<CredentialInfo>, ModelsError>>,
    },
}

/// Actor-serialized OS Keychain `CredentialStore` with in-memory read caching and host allowlist preservation.
#[derive(Clone)]
pub struct KeychainCredentialStore {
    options: Arc<KeychainStoreOptions>,
    tx: mpsc::UnboundedSender<KeychainActorCmd>,
}

impl std::fmt::Debug for KeychainCredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeychainCredentialStore")
            .field("binary_path", &self.options.binary_path)
            .field("service_name", &self.options.service_name)
            .finish()
    }
}

impl KeychainCredentialStore {
    pub fn new(options: KeychainStoreOptions) -> Self {
        let options_arc = Arc::new(options);
        let worker_opts = Arc::clone(&options_arc);
        let (tx, mut rx) = mpsc::unbounded_channel::<KeychainActorCmd>();

        tokio::spawn(async move {
            let mut cache: BTreeMap<String, Option<Credential>> = BTreeMap::new();

            while let Some(cmd) = rx.recv().await {
                match cmd {
                    KeychainActorCmd::Read {
                        provider,
                        signal,
                        reply,
                    } => {
                        if let Some(cached) = cache.get(&provider) {
                            let _ = reply.send(Ok(cached.clone()));
                            continue;
                        }
                        let req = KeychainRequest::Get {
                            provider_id: &provider,
                        };
                        let res = match invoke_keychain_binary(&worker_opts, &req, signal).await {
                            Ok(mut resp) => match resp.credential_json.take() {
                                None => {
                                    cache.insert(provider, None);
                                    Ok(None)
                                }
                                Some(mut raw_json) => {
                                    let parsed_res = Credential::from_storage_json(
                                        &provider, &raw_json,
                                    )
                                    .map_err(|e| {
                                        ModelsError::new(
                                            ModelsErrorCode::Auth,
                                            format!(
                                                "malformed stored credential for {provider}: {e}"
                                            ),
                                        )
                                    });
                                    raw_json.zeroize();
                                    match parsed_res {
                                        Ok(cred) => {
                                            cache.insert(provider, Some(cred.clone()));
                                            Ok(Some(cred))
                                        }
                                        Err(err) => Err(err),
                                    }
                                }
                            },
                            Err(err) => Err(err),
                        };
                        let _ = reply.send(res);
                    }
                    KeychainActorCmd::Write {
                        provider,
                        credential,
                        signal,
                        reply,
                    } => {
                        let normalized = ensure_credential_allowed_hosts(&provider, credential);
                        let cred_json = match normalized.to_storage_json() {
                            Ok(s) => Zeroizing::new(s),
                            Err(e) => {
                                let _ = reply.send(Err(ModelsError::new(
                                    ModelsErrorCode::Auth,
                                    format!("failed to serialize credential: {e}"),
                                )));
                                continue;
                            }
                        };
                        let req = KeychainRequest::Set {
                            provider_id: &provider,
                            credential_type: credential_kind_wire(normalized.kind()),
                            credential_json: &cred_json,
                        };
                        let res = invoke_keychain_binary(&worker_opts, &req, signal)
                            .await
                            .map(|_| {
                                cache.insert(provider, Some(normalized));
                            });
                        let _ = reply.send(res);
                    }
                    KeychainActorCmd::Delete {
                        provider,
                        signal,
                        reply,
                    } => {
                        let req = KeychainRequest::Delete {
                            provider_id: &provider,
                        };
                        let res = invoke_keychain_binary(&worker_opts, &req, signal)
                            .await
                            .map(|_| {
                                cache.insert(provider, None);
                            });
                        let _ = reply.send(res);
                    }
                    KeychainActorCmd::List { signal, reply } => {
                        let res =
                            invoke_keychain_binary(&worker_opts, &KeychainRequest::List, signal)
                                .await
                                .map(|resp| {
                                    resp.entries
                                        .unwrap_or_default()
                                        .into_iter()
                                        .map(|entry| {
                                            if let Some(Some(cached)) =
                                                cache.get(&entry.provider_id)
                                            {
                                                return cached.to_info(&entry.provider_id);
                                            }
                                            CredentialInfo {
                                                allowed_hosts: default_allowed_hosts_for_provider(
                                                    &entry.provider_id,
                                                ),
                                                provider: entry.provider_id,
                                                kind: parse_credential_kind(&entry.credential_type),
                                                expires: None,
                                                project_id: None,
                                                email: None,
                                                metadata: BTreeMap::new(),
                                            }
                                        })
                                        .collect()
                                });
                        let _ = reply.send(res);
                    }
                }
            }
        });

        Self {
            options: options_arc,
            tx,
        }
    }

    pub fn options(&self) -> &KeychainStoreOptions {
        &self.options
    }
}

impl CredentialStore for KeychainCredentialStore {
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
                .send(KeychainActorCmd::Read {
                    provider: provider.to_owned(),
                    signal: signal.cloned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "KeychainCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(
                    ModelsErrorCode::Auth,
                    "KeychainCredentialStore actor dropped reply",
                )
            })?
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
                .send(KeychainActorCmd::Write {
                    provider: provider.to_owned(),
                    credential,
                    signal: signal.cloned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "KeychainCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(
                    ModelsErrorCode::Auth,
                    "KeychainCredentialStore actor dropped reply",
                )
            })?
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
                .send(KeychainActorCmd::Delete {
                    provider: provider.to_owned(),
                    signal: signal.cloned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "KeychainCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(
                    ModelsErrorCode::Auth,
                    "KeychainCredentialStore actor dropped reply",
                )
            })?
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
                .send(KeychainActorCmd::List {
                    signal: signal.cloned(),
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ModelsError::new(ModelsErrorCode::Auth, "KeychainCredentialStore closed")
                })?;
            reply_rx.await.map_err(|_| {
                ModelsError::new(
                    ModelsErrorCode::Auth,
                    "KeychainCredentialStore actor dropped reply",
                )
            })?
        })
    }
}
