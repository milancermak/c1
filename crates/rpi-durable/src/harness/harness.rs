use std::sync::Arc;

use rpi_ai::{Message, Models, ModelsOptions, UserMessage};
use rpi_foundation::{Context, JsonValue, JsonWatch, NativeWatch};
use rpi_telemetry::{SpanAttributes, TelemetryHandle};

use crate::entries::{RESET_ENTRY, USER_ENTRY};
use crate::errors::{ConversationBusy, ConversationIdle, DurableError, SessionError};
use crate::harness::agent::{agent_doc, configure_agent, init_conversation_agent};
use crate::harness::compaction::{
    CompactionStrategy, DefaultColdSerializedCompaction, compaction_task,
    run_compaction_with_strategy,
};
use crate::harness::gateway::{MandatoryToolGateway, ToolCallSource};
use crate::harness::generation::{GenerationTaskInput, generation_task, generation_task_spec};
use crate::harness::inbox::{InboxItem, InboxItemKind, enqueue_inbox_item, inbox_doc};
use crate::harness::live::live_doc;
use crate::harness::parks::{
    ParkResolution, ParkStatus, ParkedToolEntry, park_resolution_signal, parks_doc,
};
use crate::harness::provider::provider_doc;
use crate::harness::registry::{Registry, create_registry};
use crate::harness::scheduler::{TaskScheduler, TaskSchedulerConfig};
use crate::harness::submissions::SubmissionHandle;
use crate::harness::telemetry::{record_report_metric, record_span_event, record_submit_metric};
use crate::harness::tool::{ToolTaskInput, ToolTaskOutput, tool_task, tool_task_spec};
use crate::harness::types::{
    AgentChange, AgentState, ExecutableTask, Extension, HarnessSettings, PromptSection, Report,
    ReportFn, SubmitContinueOptions, SubmitInputOptions, SubmitWriteOptions, ToolRegistration,
    WhenBusy, WhenIdle,
};
use crate::harness::usage::usage_doc;
use crate::harness::view::{ConversationSnapshot, build_conversation_snapshot, watch_conversation};
use crate::ids::{ConversationId, EntryId, ROOT_CONVERSATION_ID, TaskId};
use crate::session::{Session, SessionOptions, create_session};
use crate::signals::SignalResult;
use crate::storage::Storage;
use crate::timers::HostTimers;
use crate::types::{
    CommitChange, ConversationOwnership, ConversationRecord, EntryDraft, EntryHeadDraft,
    EntryRecord, SubmissionCreate, SubmissionState, TaskOptions, TaskOutcome, TaskQuery,
    TaskStatus,
};

/// Options passed to `Harness::open`.
#[derive(Clone, Default)]
pub struct HarnessOptions {
    pub session_options: SessionOptions,
    pub settings: HarnessSettings,
    pub models: Option<Models>,
    pub extensions: Vec<Extension>,
    pub tools: Vec<ToolRegistration>,
    pub sections: Vec<PromptSection>,
    pub tasks: Vec<ExecutableTask>,
    pub gateway: Option<Arc<dyn MandatoryToolGateway>>,
    pub compaction: Option<Arc<dyn CompactionStrategy>>,
    pub telemetry: Option<TelemetryHandle>,
    pub on_report: Option<ReportFn>,
    pub start_paused: bool,
}

impl std::fmt::Debug for HarnessOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessOptions")
            .field("settings", &self.settings)
            .field("extensions_len", &self.extensions.len())
            .field("tools_len", &self.tools.len())
            .field("sections_len", &self.sections.len())
            .field("has_gateway", &self.gateway.is_some())
            .field("has_compaction", &self.compaction.is_some())
            .field("start_paused", &self.start_paused)
            .finish()
    }
}

/// Durable Agent `Harness` coordinating `Session`, `TaskScheduler`, `Models`, `Registry`,
/// `MandatoryToolGateway`, and `CompactionStrategy`.
#[derive(Clone)]
pub struct Harness {
    session: Session,
    models: Models,
    registry: Registry,
    scheduler: TaskScheduler,
    gateway: Option<Arc<dyn MandatoryToolGateway>>,
    compaction: Arc<dyn CompactionStrategy>,
    settings: HarnessSettings,
    telemetry: TelemetryHandle,
}

impl std::fmt::Debug for Harness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Harness")
            .field("session", &self.session)
            .field("scheduler", &self.scheduler)
            .finish()
    }
}

impl Harness {
    /// Opens a `Harness` on `storage`, recovering any interrupted tasks and starting `TaskScheduler`.
    pub async fn open<S: Storage>(
        storage: S,
        options: HarnessOptions,
        context: &Context,
    ) -> Result<Self, DurableError> {
        let registry = create_registry();

        // Register built-in documents & tasks.
        registry.register_doc(agent_doc().spec.clone())?;
        registry.register_doc(inbox_doc().spec.clone())?;
        registry.register_doc(live_doc().spec.clone())?;
        registry.register_doc(provider_doc().spec.clone())?;
        registry.register_doc(usage_doc().spec.clone())?;
        registry.register_doc(parks_doc().spec.clone())?;

        registry.register_task(generation_task())?;
        registry.register_task(tool_task())?;
        registry.register_task(compaction_task())?;

        for tool in options.tools {
            registry.register_tool(tool)?;
        }
        for section in options.sections {
            registry.register_section(section)?;
        }
        for task in options.tasks {
            registry.register_task(task)?;
        }
        let mut settings = options.settings;
        for ext in options.extensions {
            if !settings.default_extensions.contains(&ext.name) {
                settings.default_extensions.push(ext.name.clone());
            }
            registry.register_extension(ext)?;
        }
        settings.default_extensions.sort();
        settings.default_extensions.dedup();

        let telemetry = options.telemetry.unwrap_or_else(TelemetryHandle::noop);
        let user_report = options.on_report;
        let telemetry_for_report = telemetry.clone();
        let report_fn: ReportFn = Arc::new(move |rep: Report| {
            record_report_metric(&telemetry_for_report, &rep.kind);
            let mut attrs = SpanAttributes::new();
            attrs.insert("report.kind".to_owned(), rep.kind.clone().into());
            attrs.insert("report.message".to_owned(), rep.message.clone().into());
            record_span_event(&rpi_foundation::background_context(), "pi.durable.report", attrs);
            if let Some(ref cb) = user_report {
                cb(rep);
            }
        });

        let settings_for_hook = settings.clone();
        let prev_hook = options.session_options.on_conversation_created.clone();
        let mut session_options = options.session_options;
        let set_timer = session_options.set_timer.clone();
        session_options.on_conversation_created = Some(Arc::new(move |tx, conv: ConversationRecord| {
            let settings_clone = settings_for_hook.clone();
            let prev_hook = prev_hook.clone();
            Box::pin(async move {
                init_conversation_agent(&tx, conv.id, &settings_clone).await?;
                if let Some(prev) = prev_hook {
                    prev(tx, conv).await?;
                }
                Ok(())
            })
        }));

        let session = create_session(storage, session_options);
        let models = options
            .models
            .unwrap_or_else(|| Models::new(ModelsOptions::default()));
        let compaction: Arc<dyn CompactionStrategy> = options
            .compaction
            .unwrap_or_else(|| Arc::new(DefaultColdSerializedCompaction));

        let report_for_timers = Arc::clone(&report_fn);
        let timers = HostTimers::new(
            set_timer,
            Arc::new(move |msg| {
                report_for_timers(Report {
                    kind: "timer_declined".to_owned(),
                    message: msg,
                    conversation_id: None,
                    task_id: None,
                    detail: None,
                });
            }),
        );

        let scheduler = TaskScheduler::start(
            TaskSchedulerConfig {
                session: session.clone(),
                models: models.clone(),
                registry: registry.reader(),
                gateway: options.gateway.clone(),
                compaction: Arc::clone(&compaction),
                settings: settings.clone(),
                telemetry: telemetry.clone(),
                timers,
                report: report_fn,
                start_paused: options.start_paused,
            },
            context,
        )
        .await?;

        Ok(Self {
            session,
            models,
            registry,
            scheduler,
            gateway: options.gateway,
            compaction,
            settings,
            telemetry,
        })
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn models(&self) -> &Models {
        &self.models
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub fn scheduler(&self) -> &TaskScheduler {
        &self.scheduler
    }

    pub fn gateway(&self) -> Option<&Arc<dyn MandatoryToolGateway>> {
        self.gateway.as_ref()
    }

    pub fn telemetry(&self) -> &TelemetryHandle {
        &self.telemetry
    }

    /// Opens or initializes the root conversation (`ROOT_CONVERSATION_ID = 1`).
    pub async fn root_conversation(&self, context: &Context) -> Result<Conversation, DurableError> {
        if self
            .session
            .storage()
            .conversation(ROOT_CONVERSATION_ID, context)
            .await
            .map_err(DurableError::from)?
            .is_none()
        {
            self.session
                .commit(|tx| async move { tx.create_root_conversation().await }, context)
                .await?;
        }
        Ok(Conversation {
            id: ROOT_CONVERSATION_ID,
            harness: self.clone(),
        })
    }

    /// Creates a new ownerless conversation.
    pub async fn create_conversation(&self, context: &Context) -> Result<Conversation, DurableError> {
        let rec = self
            .session
            .commit(
                |tx| async move { tx.create_conversation(ConversationOwnership::Ownerless).await },
                context,
            )
            .await?;
        Ok(Conversation {
            id: rec.id,
            harness: self.clone(),
        })
    }

    /// Returns a handle to an existing conversation.
    pub async fn conversation(
        &self,
        id: ConversationId,
        context: &Context,
    ) -> Result<Conversation, DurableError> {
        let exists = self
            .session
            .storage()
            .conversation(id, context)
            .await
            .map_err(DurableError::from)?
            .is_some();
        if !exists {
            return Err(DurableError::not_found(format!(
                "Conversation {id} does not exist"
            )));
        }
        Ok(Conversation {
            id,
            harness: self.clone(),
        })
    }

    /// Resolves a durably parked tool call (`Approve` or `Deny`) and wakes the waiting `ToolTask`.
    pub async fn resolve_park(
        &self,
        conversation_id: ConversationId,
        call_id: &str,
        resolution: ParkResolution,
        context: &Context,
    ) -> Result<ParkedToolEntry, DurableError> {
        let call_id_owned = call_id.to_owned();
        let now_ms = self.session.now_ms();
        let res_for_commit = resolution;

        let updated_entry = self
            .session
            .commit(
                move |tx| {
                    let cid = call_id_owned.clone();
                    let res = res_for_commit.clone();
                    async move {
                        let mut guard = tx.conversation_doc(parks_doc(), conversation_id).await?;
                        let Some(existing) = guard.parks.get(&cid).cloned() else {
                            return Err(SessionError::Transaction(format!(
                                "Parked tool call \"{cid}\" not found in conversation {conversation_id}"
                            )));
                        };
                        if existing.status != ParkStatus::Pending {
                            return Ok(existing);
                        }
                        let target_task_id = existing.task_id;
                        // IMPORTANT: deliver signal BEFORE any table write! (`AcquireDoc` is not a table write.)
                        let sig_res = tx
                            .signal(target_task_id, park_resolution_signal(), &cid, res.clone())
                            .await?;
                        if matches!(sig_res, SignalResult::Invalid | SignalResult::NotFound) {
                            return Err(SessionError::Transaction(format!(
                                "Failed to deliver park resolution signal to task {target_task_id}: {sig_res:?}"
                            )));
                        }

                        let mut next_entry = existing;
                        next_entry.status = match &res {
                            ParkResolution::Approve { .. } => ParkStatus::Approved,
                            ParkResolution::Deny { .. } => ParkStatus::Denied,
                        };
                        next_entry.resolved_at = Some(now_ms);
                        next_entry.resolution = Some(res);
                        guard.parks.insert(cid, next_entry.clone());
                        guard.flush()?;
                        Ok(next_entry)
                    }
                },
                context,
            )
            .await?;

        self.scheduler.resume();
        self.scheduler.wake();
        Ok(updated_entry)
    }

    pub async fn run_until_idle(&self, context: &Context) -> Result<(), DurableError> {
        self.scheduler.run_until_idle(context).await
    }

    pub async fn wait_for_idle(&self, context: &Context) -> Result<(), DurableError> {
        self.scheduler.wait_for_idle(None, context).await
    }

    pub async fn drain(&self, context: &Context) -> Result<(), DurableError> {
        let writes = self.scheduler.drain(context).await?;
        if !writes.is_empty() {
            self.session.write_at_close(writes, context).await?;
            self.session.drain_writer().await;
        }
        Ok(())
    }

    /// Drains the `TaskScheduler`, persists interrupted `Running` tasks back to `Pending`
    /// (leaving parked `Sleeping` and `Waiting` tasks intact in SQLite!), and closes `Session` + `Storage`.
    pub async fn close(&self, context: &Context) -> Result<(), DurableError> {
        let scheduler = self.scheduler.clone();
        let session = self.session.clone();
        let drain_ctx = context.without_abort_signal();
        self.session
            .close_with(
                move || async move {
                    if let Ok(writes) = scheduler.drain(&drain_ctx).await
                        && !writes.is_empty()
                    {
                        let _ = session.write_at_close(writes, &drain_ctx).await;
                    }
                },
                context,
            )
            .await?;
        Ok(())
    }
}

/// Ergonomic handle to a single durable conversation inside a `Harness`.
#[derive(Clone)]
pub struct Conversation {
    id: ConversationId,
    harness: Harness,
}

impl std::fmt::Debug for Conversation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conversation")
            .field("id", &self.id)
            .finish()
    }
}

impl Conversation {
    pub fn id(&self) -> ConversationId {
        self.id
    }

    pub fn harness(&self) -> &Harness {
        &self.harness
    }

    pub async fn configure(
        &self,
        change: AgentChange,
        context: &Context,
    ) -> Result<AgentState, DurableError> {
        let cid = self.id;
        let state = self
            .harness
            .session
            .commit(
                move |tx| {
                    let patch = change.clone();
                    async move { configure_agent(&tx, cid, patch).await }
                },
                context,
            )
            .await?;
        Ok(state)
    }

    pub async fn submit_text(
        &self,
        text: impl Into<String>,
        context: &Context,
    ) -> Result<SubmissionHandle, DurableError> {
        self.submit(SubmitInputOptions::user_text(text), context)
            .await
    }

    /// Submits user input to the conversation, handling `WhenBusy` / `WhenIdle` admission atomically.
    pub async fn submit(
        &self,
        options: SubmitInputOptions,
        context: &Context,
    ) -> Result<SubmissionHandle, DurableError> {
        let cid = self.id;
        let now_ms = self.harness.session.now_ms();
        let trace_carrier = self
            .harness
            .telemetry
            .propagation()
            .and_then(|p| p.inject(context.telemetry()));

        enum AdmitResult {
            Admitted(crate::types::SubmissionRecord, bool),
            RejectedBusy,
            RejectedIdle,
        }

        let res = self
            .harness
            .session
            .commit(
                |tx| {
                    let opts = options.clone();
                    let carrier = trace_carrier.clone();
                    async move {
                        if let Some(ref req_id) = opts.request_id
                            && let Some(existing) = tx.submission_by_request(cid, req_id).await?
                        {
                            return Ok(AdmitResult::Admitted(existing, false));
                        }

                        let tasks_page = tx
                            .scan_tasks(
                                TaskQuery {
                                    conversation_id: Some(cid),
                                    background: Some(false),
                                    ..TaskQuery::default()
                                },
                                64,
                                None,
                            )
                            .await?;
                        let busy = tasks_page
                            .items
                            .iter()
                            .any(|t| t.state.status() != TaskStatus::Terminal);

                        if busy {
                            if opts.when_busy == WhenBusy::Reject {
                                return Ok(AdmitResult::RejectedBusy);
                            }
                            let sub = tx
                                .create_submission(SubmissionCreate {
                                    trace: carrier,
                                    conversation_id: cid,
                                    request_id: opts.request_id.clone(),
                                    notify: None,
                                    state: SubmissionState::InputQueued,
                                })
                                .await?;
                            enqueue_inbox_item(
                                &tx,
                                cid,
                                InboxItem {
                                    submission_id: sub.id,
                                    kind: InboxItemKind::Input,
                                    when_busy: opts.when_busy,
                                    content: Some(opts.content),
                                    draft_kind: None,
                                    draft_model: None,
                                    data: opts.data,
                                    model_override: opts.model_override,
                                    created_at: now_ms,
                                },
                            )
                            .await?;
                            return Ok(AdmitResult::Admitted(sub, false));
                        }

                        match opts.when_idle {
                            WhenIdle::Reject => Ok(AdmitResult::RejectedIdle),
                            WhenIdle::Queue => {
                                let sub = tx
                                    .create_submission(SubmissionCreate {
                                        trace: carrier,
                                        conversation_id: cid,
                                        request_id: opts.request_id,
                                        notify: None,
                                        state: SubmissionState::InputQueued,
                                    })
                                    .await?;
                                enqueue_inbox_item(
                                    &tx,
                                    cid,
                                    InboxItem {
                                        submission_id: sub.id,
                                        kind: InboxItemKind::Input,
                                        when_busy: opts.when_busy,
                                        content: Some(opts.content),
                                        draft_kind: None,
                                        draft_model: None,
                                        data: opts.data,
                                        model_override: opts.model_override,
                                        created_at: now_ms,
                                    },
                                )
                                .await?;
                                Ok(AdmitResult::Admitted(sub, false))
                            }
                            WhenIdle::Run => {
                                let mut draft = EntryDraft::new(USER_ENTRY.kind).with_model(vec![
                                    Message::User(UserMessage {
                                        content: opts.content,
                                        timestamp: now_ms,
                                    }),
                                ]);
                                if let Some(d) = opts.data {
                                    draft = draft.with_data(d);
                                }
                                let entry = tx.append_entry(cid, draft).await?;
                                let sub = tx
                                    .create_submission(SubmissionCreate {
                                        trace: carrier,
                                        conversation_id: cid,
                                        request_id: opts.request_id,
                                        notify: None,
                                        state: SubmissionState::InputPlaced { entry: entry.id },
                                    })
                                    .await?;
                                let gen_spec = generation_task_spec();
                                let mut task_opts = TaskOptions::conversation_owned(cid);
                                task_opts.submission_ids = Some(vec![sub.id]);
                                tx.create_task(
                                    &gen_spec,
                                    GenerationTaskInput {
                                        trigger: "input".to_owned(),
                                        submission_ids: vec![sub.id],
                                        model_override: opts.model_override,
                                    },
                                    task_opts,
                                )
                                .await?;
                                Ok(AdmitResult::Admitted(sub, true))
                            }
                        }
                    }
                },
                context,
            )
            .await?;

        match res {
            AdmitResult::RejectedBusy => {
                record_submit_metric(&self.harness.telemetry, "input", "rejected_busy");
                Err(DurableError::Busy(ConversationBusy {
                    conversation_id: cid,
                }))
            }
            AdmitResult::RejectedIdle => {
                record_submit_metric(&self.harness.telemetry, "input", "rejected_idle");
                Err(DurableError::Idle(ConversationIdle {
                    conversation_id: cid,
                }))
            }
            AdmitResult::Admitted(sub, wake) => {
                record_submit_metric(&self.harness.telemetry, "input", "admitted");
                if wake {
                    self.harness.scheduler.wake();
                }
                Ok(SubmissionHandle::new(sub, self.harness.session.clone()))
            }
        }
    }

    pub async fn continue_turn(
        &self,
        options: SubmitContinueOptions,
        context: &Context,
    ) -> Result<SubmissionHandle, DurableError> {
        let cid = self.id;
        let trace_carrier = self
            .harness
            .telemetry
            .propagation()
            .and_then(|p| p.inject(context.telemetry()));

        let maybe_sub = self
            .harness
            .session
            .commit(
                |tx| {
                    let opts = options.clone();
                    let carrier = trace_carrier.clone();
                    async move {
                        let tasks_page = tx
                            .scan_tasks(
                                TaskQuery {
                                    conversation_id: Some(cid),
                                    background: Some(false),
                                    ..TaskQuery::default()
                                },
                                64,
                                None,
                            )
                            .await?;
                        if tasks_page
                            .items
                            .iter()
                            .any(|t| t.state.status() != TaskStatus::Terminal)
                        {
                            return Ok(None);
                        }
                        let sub = tx
                            .create_submission(SubmissionCreate {
                                trace: carrier,
                                conversation_id: cid,
                                request_id: opts.request_id,
                                notify: None,
                                state: SubmissionState::ContinuePlaced,
                            })
                            .await?;
                        let gen_spec = generation_task_spec();
                        let mut task_opts = TaskOptions::conversation_owned(cid);
                        task_opts.submission_ids = Some(vec![sub.id]);
                        tx.create_task(
                            &gen_spec,
                            GenerationTaskInput {
                                trigger: "continue".to_owned(),
                                submission_ids: vec![sub.id],
                                model_override: opts.model_override,
                            },
                            task_opts,
                        )
                        .await?;
                        Ok(Some(sub))
                    }
                },
                context,
            )
            .await?;

        let Some(sub) = maybe_sub else {
            record_submit_metric(&self.harness.telemetry, "continue", "rejected_busy");
            return Err(DurableError::Busy(ConversationBusy {
                conversation_id: cid,
            }));
        };
        record_submit_metric(&self.harness.telemetry, "continue", "admitted");
        self.harness.scheduler.wake();
        Ok(SubmissionHandle::new(sub, self.harness.session.clone()))
    }

    pub async fn write_entry(
        &self,
        options: SubmitWriteOptions,
        context: &Context,
    ) -> Result<SubmissionHandle, DurableError> {
        let cid = self.id;
        let now_ms = self.harness.session.now_ms();
        let trace_carrier = self
            .harness
            .telemetry
            .propagation()
            .and_then(|p| p.inject(context.telemetry()));

        let maybe_sub = self
            .harness
            .session
            .commit(
                |tx| {
                    let opts = options.clone();
                    let carrier = trace_carrier.clone();
                    async move {
                        let tasks_page = tx
                            .scan_tasks(
                                TaskQuery {
                                    conversation_id: Some(cid),
                                    background: Some(false),
                                    ..TaskQuery::default()
                                },
                                64,
                                None,
                            )
                            .await?;
                        let busy = tasks_page
                            .items
                            .iter()
                            .any(|t| t.state.status() != TaskStatus::Terminal);
                        if busy {
                            if opts.when_busy == WhenBusy::Reject {
                                return Ok(None);
                            }
                            let sub = tx
                                .create_submission(SubmissionCreate {
                                    trace: carrier,
                                    conversation_id: cid,
                                    request_id: opts.request_id,
                                    notify: None,
                                    state: SubmissionState::WriteQueued,
                                })
                                .await?;
                            enqueue_inbox_item(
                                &tx,
                                cid,
                                InboxItem {
                                    submission_id: sub.id,
                                    kind: InboxItemKind::Write,
                                    when_busy: opts.when_busy,
                                    content: None,
                                    draft_kind: Some(opts.draft.kind),
                                    draft_model: opts.draft.model,
                                    data: opts.draft.data,
                                    model_override: None,
                                    created_at: now_ms,
                                },
                            )
                            .await?;
                            return Ok(Some(sub));
                        }
                        let entry = tx.append_entry(cid, opts.draft).await?;
                        let sub = tx
                            .create_submission(SubmissionCreate {
                                trace: carrier,
                                conversation_id: cid,
                                request_id: opts.request_id,
                                notify: None,
                                state: SubmissionState::WriteDone { entry: entry.id },
                            })
                            .await?;
                        Ok(Some(sub))
                    }
                },
                context,
            )
            .await?;

        let Some(sub) = maybe_sub else {
            return Err(DurableError::Busy(ConversationBusy {
                conversation_id: cid,
            }));
        };
        record_submit_metric(&self.harness.telemetry, "write", "admitted");
        Ok(SubmissionHandle::new(sub, self.harness.session.clone()))
    }

    /// Spawns a direct `ToolTask` (`ToolCallSource::Direct`), evaluated unconditionally by `MandatoryToolGateway`.
    pub async fn execute_tool(
        &self,
        tool_name: impl Into<String>,
        arguments: JsonValue,
        context: &Context,
    ) -> Result<(TaskId, String), DurableError> {
        let cid = self.id;
        let tname = tool_name.into();
        let call_id = format!("direct-{}", uuid::Uuid::now_v7());
        let call_id_ret = call_id.clone();
        let spec = tool_task_spec();

        let task_id = self
            .harness
            .session
            .commit(
                move |tx| {
                    let spec = spec.clone();
                    let tname = tname.clone();
                    let args = arguments.clone();
                    let call_id = call_id.clone();
                    async move {
                        let opts = TaskOptions::conversation_owned(cid);
                        tx.create_task(
                            &spec,
                            ToolTaskInput {
                                call_id,
                                tool_name: tname,
                                arguments: args,
                                arguments_error: None,
                                source: ToolCallSource::Direct,
                                nested: false,
                            },
                            opts,
                        )
                        .await
                    }
                },
                context,
            )
            .await?;

        self.harness.scheduler.wake();
        Ok((task_id, call_id_ret))
    }

    /// Executes a direct `ToolTask` and waits for it to reach `Terminal`.
    pub async fn execute_tool_and_wait(
        &self,
        tool_name: impl Into<String>,
        arguments: JsonValue,
        context: &Context,
    ) -> Result<ToolTaskOutput, DurableError> {
        let mut commit_rx = self.harness.session.observe_commits()?;
        let (task_id, _) = self.execute_tool(tool_name, arguments, context).await?;
        loop {
            context.check_aborted()?;
            if let Some(rec) = self
                .harness
                .session
                .storage()
                .task(task_id, context)
                .await
                .map_err(DurableError::from)?
                && rec.state.status() == TaskStatus::Terminal
            {
                return match rec.state.outcome() {
                    Some(TaskOutcome::Completed { result }) => {
                        serde_json::from_value(result.clone())
                            .map_err(|e| DurableError::custom(e.to_string()))
                    }
                    Some(TaskOutcome::Failed { error, .. } | TaskOutcome::Faulted { error }) => {
                        Err(DurableError::custom(error.message.clone()))
                    }
                    Some(TaskOutcome::Aborted { reason, .. }) => Err(DurableError::Aborted(
                        reason.clone().unwrap_or_else(|| "Aborted".to_owned()),
                    )),
                    Some(TaskOutcome::Orphaned { reason }) => {
                        Err(DurableError::custom(reason.clone()))
                    }
                    None => Err(DurableError::custom("Terminal task missing outcome")),
                };
            }
            let Some(pub_batch) = commit_rx.recv().await else {
                return Err(DurableError::closed("Session closed while awaiting tool"));
            };
            let _ = pub_batch
                .changes
                .iter()
                .any(|c| matches!(c, CommitChange::Task(t) if t.id == task_id));
        }
    }

    pub async fn parks(&self, context: &Context) -> Result<Vec<ParkedToolEntry>, DurableError> {
        let state = self
            .harness
            .session
            .snapshot_conversation(parks_doc(), self.id, context)
            .await?
            .unwrap_or_default();
        Ok(state.parks.into_values().collect())
    }

    pub async fn pending_parks(
        &self,
        context: &Context,
    ) -> Result<Vec<ParkedToolEntry>, DurableError> {
        let all = self.parks(context).await?;
        Ok(all
            .into_iter()
            .filter(|p| p.status == ParkStatus::Pending)
            .collect())
    }

    pub async fn resolve_park(
        &self,
        call_id: &str,
        resolution: ParkResolution,
        context: &Context,
    ) -> Result<ParkedToolEntry, DurableError> {
        self.harness
            .resolve_park(self.id, call_id, resolution, context)
            .await
    }

    pub async fn compact(
        &self,
        instructions: Option<String>,
        context: &Context,
    ) -> Result<Option<EntryRecord>, DurableError> {
        run_compaction_with_strategy(
            &self.harness.session,
            &self.harness.models,
            &self.harness.registry.reader(),
            self.harness.compaction.as_ref(),
            &self.harness.settings,
            self.id,
            "manual",
            instructions,
            context,
        )
        .await
    }

    pub async fn reset(&self, context: &Context) -> Result<EntryRecord, DurableError> {
        let cid = self.id;
        let entry = self
            .harness
            .session
            .commit(
                move |tx| async move {
                    tx.append_entry(
                        cid,
                        EntryDraft::new(RESET_ENTRY.kind).with_head(EntryHeadDraft::SelfEntry),
                    )
                    .await
                },
                context,
            )
            .await?;
        Ok(entry)
    }

    /// Forks this conversation at `at` (defaults to the conversation's latest entry ID).
    pub async fn fork(
        &self,
        at: Option<EntryId>,
        context: &Context,
    ) -> Result<Conversation, DurableError> {
        let cid = self.id;
        let target_at = match at {
            Some(entry_id) => entry_id,
            None => self
                .harness
                .session
                .latest_entry_id(cid, context)
                .await?
                .ok_or_else(|| {
                    DurableError::invalid_argument(format!(
                        "Cannot fork empty conversation {cid} without an entry"
                    ))
                })?,
        };
        let forked = self
            .harness
            .session
            .commit(
                move |tx| async move {
                    tx.fork_conversation(cid, target_at, ConversationOwnership::Ownerless)
                        .await
                },
                context,
            )
            .await?;
        Ok(Conversation {
            id: forked.id,
            harness: self.harness.clone(),
        })
    }

    pub async fn abort(
        &self,
        reason: impl Into<String>,
        context: &Context,
    ) -> Result<usize, DurableError> {
        self.harness
            .scheduler
            .cancel_conversation(self.id, reason, context)
            .await
    }

    pub async fn view(&self, context: &Context) -> Result<ConversationSnapshot, DurableError> {
        build_conversation_snapshot(&self.harness.session, self.id, context).await
    }

    pub async fn watch(
        &self,
        context: &Context,
    ) -> Result<NativeWatch<ConversationSnapshot>, DurableError> {
        watch_conversation(&self.harness.session, self.id, context).await
    }

    pub async fn watch_live(
        &self,
        context: &Context,
    ) -> Result<Option<JsonWatch>, DurableError> {
        let cid = self.id;
        // Ensure `pi.live` exists so callers can attach a watch before the first turn starts!
        self.harness
            .session
            .commit(
                move |tx| async move {
                    let guard = tx.conversation_doc(live_doc(), cid).await?;
                    guard.flush()?;
                    Ok(())
                },
                context,
            )
            .await?;
        self.harness
            .session
            .watch_conversation_doc(live_doc(), cid, context)
            .await
            .map_err(DurableError::from)
    }

    pub async fn run_until_idle(&self, context: &Context) -> Result<(), DurableError> {
        self.harness.run_until_idle(context).await
    }

    pub async fn wait_for_idle(&self, context: &Context) -> Result<(), DurableError> {
        self.harness
            .scheduler
            .wait_for_idle(Some(self.id), context)
            .await
    }
}
