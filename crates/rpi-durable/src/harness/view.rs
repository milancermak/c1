use rpi_ai::Message;
use rpi_foundation::{Context, NativeWatch, background_context};
use serde::{Deserialize, Serialize};

use crate::errors::DurableError;
use crate::harness::agent::agent_doc;
use crate::harness::context::read_context_session;
use crate::harness::live::{LiveState, live_doc};
use crate::harness::parks::{ParkedToolEntry, parks_doc};
use crate::harness::types::AgentState;
use crate::harness::usage::{UsageState, usage_doc};
use crate::ids::ConversationId;
use crate::session::Session;
use crate::types::{CommitChange, CommitPublication, TaskQuery, TaskStatus};

/// Unified read model of a conversation combining active transcript context, `LiveDoc`,
/// `UsageDoc`, `AgentDoc`, `ParksDoc`, and busy status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationSnapshot {
    pub conversation_id: ConversationId,
    pub entries: Vec<crate::types::EntryRecord>,
    pub messages: Vec<Message>,
    pub live: LiveState,
    pub usage: UsageState,
    pub agent: AgentState,
    pub parks: Vec<ParkedToolEntry>,
    pub is_busy: bool,
}

/// Builds a point-in-time `ConversationSnapshot` from `Session`.
pub async fn build_conversation_snapshot(
    session: &Session,
    conversation_id: ConversationId,
    context: &Context,
) -> Result<ConversationSnapshot, DurableError> {
    let ctx_view = read_context_session(session, conversation_id, context).await?;
    let live = session
        .snapshot_conversation(live_doc(), conversation_id, context)
        .await?
        .unwrap_or_default();
    let usage = session
        .snapshot_conversation(usage_doc(), conversation_id, context)
        .await?
        .unwrap_or_default();
    let agent = session
        .snapshot_conversation(agent_doc(), conversation_id, context)
        .await?
        .unwrap_or_default();
    let parks_state = session
        .snapshot_conversation(parks_doc(), conversation_id, context)
        .await?
        .unwrap_or_default();

    let parks: Vec<ParkedToolEntry> = parks_state.parks.into_values().collect();
    let is_busy = live.run.is_some() || has_non_terminal_foreground_task(session, conversation_id, context).await?;

    Ok(ConversationSnapshot {
        conversation_id,
        entries: ctx_view.entries,
        messages: ctx_view.messages,
        live,
        usage,
        agent,
        parks,
        is_busy,
    })
}

async fn has_non_terminal_foreground_task(
    session: &Session,
    conversation_id: ConversationId,
    context: &Context,
) -> Result<bool, DurableError> {
    let page = session
        .storage()
        .scan_tasks(
            &TaskQuery {
                conversation_id: Some(conversation_id),
                background: Some(false),
                ..TaskQuery::default()
            },
            64,
            None,
            context,
        )
        .await
        .map_err(DurableError::from)?;
    Ok(page
        .items
        .iter()
        .any(|t| t.state.status() != TaskStatus::Terminal))
}

fn publication_touches_conversation(
    publication: &CommitPublication,
    conversation_id: ConversationId,
) -> bool {
    publication.changes.iter().any(|change| match change {
        CommitChange::Conversation(c) => c.id == conversation_id,
        CommitChange::Entry(e) => e.conversation_id == conversation_id,
        CommitChange::Task(t) => t.conversation_id == conversation_id,
        CommitChange::Submission(s) => s.conversation_id == conversation_id,
        CommitChange::DocumentChange {
            conversation_id: cid,
            ..
        }
        | CommitChange::DocumentRetire {
            conversation_id: cid,
            ..
        } => *cid == Some(conversation_id),
        CommitChange::DocumentCopy {
            conversation_id: cid,
            ..
        } => *cid == conversation_id,
    })
}

/// Opens a live `NativeWatch<ConversationSnapshot>` streaming every committed change
/// (including streaming `LiveDoc` text/thinking/tool updates, entries, parks, and usage).
pub async fn watch_conversation(
    session: &Session,
    conversation_id: ConversationId,
    context: &Context,
) -> Result<NativeWatch<ConversationSnapshot>, DurableError> {
    let mut commit_rx = session.observe_commits()?;
    let initial = build_conversation_snapshot(session, conversation_id, context).await?;
    let watch = NativeWatch::new(initial, None);

    let watch_for_task = watch.clone();
    let session_for_task = session.clone();
    let abort_sig = context.abort_signal().cloned();

    tokio::spawn(async move {
        let bg = background_context();
        loop {
            tokio::select! {
                maybe_pub = commit_rx.recv() => {
                    let Some(publication) = maybe_pub else {
                        watch_for_task.end_after_delivery();
                        break;
                    };
                    if !publication_touches_conversation(&publication, conversation_id) {
                        continue;
                    }
                    match build_conversation_snapshot(&session_for_task, conversation_id, &bg).await {
                        Ok(snap) => {
                            watch_for_task.advance(snap, bg.clone());
                        }
                        Err(err) => {
                            watch_for_task.fail(err.to_string(), bg.clone());
                            break;
                        }
                    }
                }
                _ = async {
                    match &abort_sig {
                        Some(sig) => {
                            let _ = sig.cancelled().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let _ = watch_for_task.stop().await;
                    break;
                }
            }
        }
    });

    Ok(watch)
}
