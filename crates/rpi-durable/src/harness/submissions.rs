use rpi_foundation::{Context, await_with_context};

use crate::errors::DurableError;
use crate::ids::SubmissionId;
use crate::session::Session;
use crate::types::{CommitChange, SubmissionRecord};

/// Handle to an admitted conversation submission (`input`, `continue`, or `write`).
#[derive(Clone)]
pub struct SubmissionHandle {
    record: SubmissionRecord,
    session: Session,
}

impl std::fmt::Debug for SubmissionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionHandle")
            .field("id", &self.record.id)
            .field("conversation_id", &self.record.conversation_id)
            .field("status", &self.record.status())
            .finish()
    }
}

impl SubmissionHandle {
    pub fn new(record: SubmissionRecord, session: Session) -> Self {
        Self { record, session }
    }

    pub fn id(&self) -> SubmissionId {
        self.record.id
    }

    pub fn initial_record(&self) -> &SubmissionRecord {
        &self.record
    }

    /// Reads the latest durable `SubmissionRecord` from storage.
    pub async fn refresh(&self, context: &Context) -> Result<SubmissionRecord, DurableError> {
        self.session
            .storage()
            .submission(self.record.id, context)
            .await
            .map_err(DurableError::from)?
            .ok_or_else(|| {
                DurableError::not_found(format!("Submission {} not found", self.record.id))
            })
    }

    /// Awaits final settlement (`Done` or `Unanswered`) of this submission without polling.
    pub async fn wait(&self, context: &Context) -> Result<SubmissionRecord, DurableError> {
        if self.record.is_settled() {
            return Ok(self.record.clone());
        }
        let mut rx = self.session.observe_commits()?;
        let current = self.refresh(context).await?;
        if current.is_settled() {
            return Ok(current);
        }

        let target_id = self.record.id;
        let session = self.session.clone();
        let wait_fut = async move {
            while let Some(publication) = rx.recv().await {
                for change in publication.changes {
                    if let CommitChange::Submission(sub) = change
                        && sub.id == target_id
                        && sub.is_settled()
                    {
                        return Ok(sub);
                    }
                }
            }
            if let Some(cause) = session.failure_cause() {
                return Err(DurableError::Failed(cause));
            }
            Err(DurableError::closed(
                "Session closed before submission settled",
            ))
        };

        await_with_context(wait_fut, context)
            .await
            .map_err(DurableError::from)?
    }
}
