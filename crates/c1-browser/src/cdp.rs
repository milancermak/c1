use std::collections::BTreeMap;
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::time::Duration;

use serde_json::{Value as JsonValue, json};
use tokio::sync::{mpsc, oneshot};

/// Maximum single NUL-delimited CDP JSON frame accepted from Chromium (32 MiB covers full-page
/// PNG screenshots and large AXTrees while preventing runaway memory exhaustion).
pub const MAX_CDP_FRAME_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_CDP_CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub session_id: Option<String>,
    pub method: String,
    pub params: JsonValue,
}

enum ActorCmd {
    Call {
        session_id: Option<String>,
        method: String,
        params: JsonValue,
        reply: oneshot::Sender<Result<JsonValue, String>>,
    },
    Shutdown,
}

/// Lock-free Chrome DevTools Protocol client over NUL-delimited (`\0`) POSIX pipes (`fd 3` / `fd 4`).
#[derive(Clone)]
pub struct CdpClient {
    cmd_tx: mpsc::Sender<ActorCmd>,
}

impl CdpClient {
    /// Starts the dedicated pipe writer/reader threads and the single-owner Tokio routing actor.
    pub fn spawn(reader: PipeReader, writer: PipeWriter) -> (Self, mpsc::Receiver<CdpEvent>) {
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(128);
        let (frame_tx, mut frame_rx) = mpsc::channel::<Result<JsonValue, String>>(256);
        let (event_tx, event_rx) = mpsc::channel::<CdpEvent>(256);
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ActorCmd>(128);

        std::thread::spawn(move || {
            let mut out = writer;
            while let Some(mut frame) = write_rx.blocking_recv() {
                if !frame.ends_with(&[0u8]) {
                    frame.push(0u8);
                }
                if out.write_all(&frame).is_err() || out.flush().is_err() {
                    break;
                }
            }
        });

        std::thread::spawn(move || {
            let mut input = reader;
            let mut chunk = [0u8; 64 * 1024];
            let mut acc: Vec<u8> = Vec::with_capacity(16 * 1024);
            let mut discarding_oversized = false;

            loop {
                match input.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut slice = &chunk[..n];
                        while let Some(nul_pos) = slice.iter().position(|&b| b == 0) {
                            let part = &slice[..nul_pos];
                            if !discarding_oversized {
                                if acc.len().saturating_add(part.len()) > MAX_CDP_FRAME_BYTES {
                                    let _ = frame_tx.blocking_send(Err(format!(
                                        "CDP frame exceeded {MAX_CDP_FRAME_BYTES} byte cap"
                                    )));
                                } else {
                                    acc.extend_from_slice(part);
                                    if !acc.is_empty() {
                                        let parsed = serde_json::from_slice::<JsonValue>(&acc)
                                            .map_err(|e| format!("malformed CDP JSON: {e}"));
                                        if frame_tx.blocking_send(parsed).is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            acc.clear();
                            discarding_oversized = false;
                            slice = &slice[nul_pos + 1..];
                        }
                        if !slice.is_empty() && !discarding_oversized {
                            if acc.len().saturating_add(slice.len()) > MAX_CDP_FRAME_BYTES {
                                acc.clear();
                                discarding_oversized = true;
                                let _ = frame_tx.blocking_send(Err(format!(
                                    "CDP frame exceeded {MAX_CDP_FRAME_BYTES} byte cap"
                                )));
                            } else {
                                acc.extend_from_slice(slice);
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        let _ = frame_tx.blocking_send(Err(format!("CDP pipe read error: {err}")));
                        break;
                    }
                }
            }
        });

        tokio::spawn(async move {
            let mut next_id: u64 = 1;
            let mut pending: BTreeMap<u64, oneshot::Sender<Result<JsonValue, String>>> =
                BTreeMap::new();

            loop {
                tokio::select! {
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(ActorCmd::Call { session_id, method, params, reply }) => {
                                let id = next_id;
                                next_id = next_id.saturating_add(1);
                                let payload = match session_id {
                                    Some(sid) => json!({
                                        "id": id,
                                        "sessionId": sid,
                                        "method": method,
                                        "params": params,
                                    }),
                                    None => json!({
                                        "id": id,
                                        "method": method,
                                        "params": params,
                                    }),
                                };
                                match serde_json::to_vec(&payload) {
                                    Ok(mut bytes) => {
                                        bytes.push(0u8);
                                        pending.insert(id, reply);
                                        if write_tx.send(bytes).await.is_err() {
                                            if let Some(tx) = pending.remove(&id) {
                                                let _ = tx.send(Err("CDP pipe closed".to_owned()));
                                            }
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        let _ = reply.send(Err(format!("failed to serialize CDP call: {err}")));
                                    }
                                }
                            }
                            Some(ActorCmd::Shutdown) | None => {
                                break;
                            }
                        }
                    }
                    maybe_frame = frame_rx.recv() => {
                        match maybe_frame {
                            Some(Ok(val)) => {
                                if let Some(id) = val.get("id").and_then(JsonValue::as_u64) {
                                    if let Some(reply) = pending.remove(&id) {
                                        if let Some(err_obj) = val.get("error") {
                                            let msg = err_obj
                                                .get("message")
                                                .and_then(JsonValue::as_str)
                                                .unwrap_or("unknown CDP error");
                                            let data = err_obj
                                                .get("data")
                                                .and_then(JsonValue::as_str)
                                                .unwrap_or("");
                                            if data.is_empty() {
                                                let _ = reply.send(Err(format!("CDP error: {msg}")));
                                            } else {
                                                let _ = reply.send(Err(format!("CDP error: {msg} ({data})")));
                                            }
                                        } else {
                                            let result = val.get("result").cloned().unwrap_or_else(|| json!({}));
                                            let _ = reply.send(Ok(result));
                                        }
                                    }
                                } else if let Some(method) = val.get("method").and_then(JsonValue::as_str) {
                                    let session_id = val
                                        .get("sessionId")
                                        .and_then(JsonValue::as_str)
                                        .map(str::to_owned);
                                    let params = val.get("params").cloned().unwrap_or_else(|| json!({}));
                                    let _ = event_tx.try_send(CdpEvent {
                                        session_id,
                                        method: method.to_owned(),
                                        params,
                                    });
                                }
                            }
                            Some(Err(err)) => {
                                for (_, tx) in std::mem::take(&mut pending) {
                                    let _ = tx.send(Err(err.clone()));
                                }
                                break;
                            }
                            None => {
                                for (_, tx) in std::mem::take(&mut pending) {
                                    let _ = tx.send(Err("browser closed CDP pipe".to_owned()));
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        (Self { cmd_tx }, event_rx)
    }

    pub async fn call(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: JsonValue,
    ) -> Result<JsonValue, String> {
        self.call_with_timeout(session_id, method, params, DEFAULT_CDP_CALL_TIMEOUT)
            .await
    }

    pub async fn call_with_timeout(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: JsonValue,
        timeout: Duration,
    ) -> Result<JsonValue, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Call {
                session_id: session_id.map(str::to_owned),
                method: method.to_owned(),
                params,
                reply: tx,
            })
            .await
            .map_err(|_| "CDP actor terminated".to_owned())?;

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(format!("CDP call '{method}' cancelled (browser closed)")),
            Err(_) => Err(format!(
                "CDP call '{method}' timed out after {} ms",
                timeout.as_millis()
            )),
        }
    }

    /// Returns (creating on first use per document) a dedicated isolated V8 execution context ID
    /// for the tab's main frame without calling `Runtime.enable`.
    pub async fn isolated_world_context_id(&self, session_id: &str) -> Result<i64, String> {
        let tree = self
            .call(Some(session_id), "Page.getFrameTree", json!({}))
            .await?;
        let frame_id = tree
            .pointer("/frameTree/frame/id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "missing main frame id".to_owned())?;
        let world = self
            .call(
                Some(session_id),
                "Page.createIsolatedWorld",
                json!({
                    "frameId": frame_id,
                    "worldName": "c1-isolated",
                }),
            )
            .await?;
        world
            .get("executionContextId")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| "missing isolated executionContextId".to_owned())
    }

    /// Evaluates `expression` inside the tab's isolated world without enabling the `Runtime`
    /// domain, returning the raw `Runtime.evaluate` CDP result object.
    pub async fn eval_isolated_raw(
        &self,
        session_id: &str,
        expression: &str,
        await_promise: bool,
    ) -> Result<JsonValue, String> {
        let ctx_id = self.isolated_world_context_id(session_id).await?;
        self.call(
            Some(session_id),
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": ctx_id,
                "returnByValue": true,
                "awaitPromise": await_promise,
            }),
        )
        .await
    }

    /// Evaluates `expression` inside the tab's isolated world and extracts `/result/value`,
    /// failing if `exceptionDetails` is present.
    pub async fn eval_isolated(
        &self,
        session_id: &str,
        expression: &str,
        await_promise: bool,
    ) -> Result<JsonValue, String> {
        let eval = self
            .eval_isolated_raw(session_id, expression, await_promise)
            .await?;
        if let Some(exc) = eval.get("exceptionDetails") {
            return Err(format!("isolated eval exception: {exc}"));
        }
        Ok(eval
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({})))
    }

    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(ActorCmd::Shutdown).await;
    }
}
