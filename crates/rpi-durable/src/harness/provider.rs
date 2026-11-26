use std::sync::{Arc, OnceLock};

use rpi_foundation::{JsonObject, JsonValue};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::documents::{DocSpec, DocToken, latest_semantics};
use crate::errors::SessionError;
use crate::ids::ConversationId;
use crate::session::Tx;
use crate::types::DocumentForkPolicy;

pub const PROVIDER_DOC_KIND: &str = "pi.provider";

/// Per-conversation provider session correlation state (`pi.provider` v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderState {
    pub session_id: String,
}

/// Returns the singleton `pi.provider` conversation document token.
pub fn provider_doc() -> &'static DocToken<ProviderState> {
    static DOC: OnceLock<DocToken<ProviderState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: PROVIDER_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert(
                    "sessionId".to_owned(),
                    JsonValue::String(Uuid::now_v7().to_string()),
                );
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| true),
        })
    })
}

/// Ensures `pi.provider` exists for `conversation_id` and returns its stable `sessionId`.
pub async fn ensure_provider_session_id(
    tx: &Tx,
    conversation_id: ConversationId,
) -> Result<String, SessionError> {
    let mut guard = tx.conversation_doc(provider_doc(), conversation_id).await?;
    if guard.session_id.is_empty() {
        guard.session_id = Uuid::now_v7().to_string();
    }
    let session_id = guard.session_id.clone();
    guard.flush()?;
    Ok(session_id)
}
