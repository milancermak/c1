use std::ops::{Deref, DerefMut};

use rpi_foundation::{DeltaOp, JsonObject, JsonValue, diff_revisions};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::mpsc;

use crate::errors::SessionError;

#[derive(Debug)]
pub(crate) struct DocGuardFlush {
    pub slot_id: usize,
    pub result: Result<(JsonObject, Vec<DeltaOp>), String>,
}

/// Ergonomic Rust replacement for Chord's V8 Proxy: deserializes a document's JSON into `T`,
/// yields `&T` / `&mut T` inside a transaction, and on `flush()` or `Drop` serializes `T` back
/// to JSON and runs `rpi_foundation::diff_revisions` to stage exact minimal Chord deltas.
pub struct DocGuard<T: Serialize> {
    slot_id: usize,
    before: JsonValue,
    value: T,
    flush_tx: Option<mpsc::UnboundedSender<DocGuardFlush>>,
}

impl<T: Serialize + std::fmt::Debug> std::fmt::Debug for DocGuard<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocGuard")
            .field("slot_id", &self.slot_id)
            .field("value", &self.value)
            .finish()
    }
}

impl<T: Serialize + DeserializeOwned> DocGuard<T> {
    pub(crate) fn from_json_object(
        slot_id: usize,
        initial: JsonObject,
        flush_tx: mpsc::UnboundedSender<DocGuardFlush>,
    ) -> Result<Self, SessionError> {
        let before = JsonValue::Object(initial);
        let value: T = serde_json::from_value(before.clone())
            .map_err(|e| SessionError::Transaction(format!("Failed to deserialize document: {e}")))?;
        Ok(Self {
            slot_id,
            before,
            value,
            flush_tx: Some(flush_tx),
        })
    }
}

impl<T: Serialize> DocGuard<T> {
    /// Returns the JSON snapshot before this guard's mutations.
    pub fn baseline(&self) -> &JsonValue {
        &self.before
    }

    /// Computes `(after_object, minimal_delta_ops)` without consuming the guard.
    pub fn compute_delta(&self) -> Result<(JsonObject, Vec<DeltaOp>), String> {
        let after = serde_json::to_value(&self.value).map_err(|e| e.to_string())?;
        let ops = diff_revisions(&self.before, &after);
        let JsonValue::Object(after_obj) = after else {
            return Err("Document root must serialize to a JSON object".to_owned());
        };
        Ok((after_obj, ops))
    }

    /// Explicitly flushes this guard's mutations into the owning transaction and returns the staged delta ops.
    pub fn flush(mut self) -> Result<Vec<DeltaOp>, SessionError> {
        let Some(tx) = self.flush_tx.take() else {
            return Ok(Vec::new());
        };
        match self.compute_delta() {
            Ok((after_obj, ops)) => {
                let ops_ret = ops.clone();
                let _ = tx.send(DocGuardFlush {
                    slot_id: self.slot_id,
                    result: Ok((after_obj, ops)),
                });
                Ok(ops_ret)
            }
            Err(err) => {
                let _ = tx.send(DocGuardFlush {
                    slot_id: self.slot_id,
                    result: Err(err.clone()),
                });
                Err(SessionError::Transaction(err))
            }
        }
    }
}

impl<T: Serialize> Deref for DocGuard<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T: Serialize> DerefMut for DocGuard<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<T: Serialize> Drop for DocGuard<T> {
    fn drop(&mut self) {
        if let Some(tx) = self.flush_tx.take() {
            let result = self.compute_delta();
            let _ = tx.send(DocGuardFlush {
                slot_id: self.slot_id,
                result,
            });
        }
    }
}
