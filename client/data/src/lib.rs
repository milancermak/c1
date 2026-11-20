#![forbid(unsafe_code)]
#![deny(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

mod rpc;

use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c1_proto::core::{AuthorityState, C1Request, C1Response, MovedTarget};
use exact_runner::{Answer, DataError, DataSource, Native, Store, Value};

#[allow(dead_code, clippy::all)]
mod shapes {
    include!(concat!(env!("OUT_DIR"), "/shapes.rs"));
}

use shapes::{
    Ack, ApprovalItem, ContractValue, HostRow, JobItem, LiveToolItem, MessageItem, ModelRow,
    ProjectRow, ProviderRow, WorkspaceSnapshot,
};

const TOPIC_WORKSPACE: &str = "workspace";

struct PollTarget {
    endpoint: String,
    project_id: Option<String>,
}

#[derive(Default)]
pub struct C1Client {
    native: Native,
    poller_tx: Option<mpsc::Sender<PollTarget>>,
    active_endpoint: Option<String>,
    selected_project_id: Option<String>,
    request_seq: u64,
}

enum FetchResult {
    Snapshot(Box<WorkspaceSnapshot>),
    Redirect {
        endpoint: String,
        project_id: String,
    },
}

fn empty_snapshot() -> WorkspaceSnapshot {
    WorkspaceSnapshot {
        connected: false,
        project_id: String::new(),
        project_name: "C1".to_owned(),
        owner_id: String::new(),
        authority_state: "disconnected".to_owned(),
        epoch: 0.0,
        moved_to_label: String::new(),
        moved_to_owner: String::new(),
        moved_to_socket: String::new(),
        read_only: true,
        model_label: String::new(),
        draft: String::new(),
        busy: false,
        live_assistant_text: String::new(),
        run_failure: String::new(),
        projects: Vec::new(),
        messages: Vec::new(),
        approvals: Vec::new(),
        live_tools: Vec::new(),
        jobs: Vec::new(),
        hosts: Vec::new(),
        providers: Vec::new(),
        models: Vec::new(),
    }
}

fn format_authority_state(state: &AuthorityState) -> String {
    match state {
        AuthorityState::Active => "active".to_owned(),
        AuthorityState::Freezing => "freezing".to_owned(),
        AuthorityState::Fenced => "fenced".to_owned(),
        AuthorityState::Staging => "staging".to_owned(),
    }
}

fn summarize_args(args: &serde_json::Value) -> String {
    if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
        return cmd.to_owned();
    }
    serde_json::to_string(args).unwrap_or_default()
}

fn is_core_reachable(endpoint: &str) -> bool {
    rpc::endpoint_looks_present(endpoint)
        && matches!(
            rpc::send_request(endpoint, &C1Request::Hello),
            Ok(C1Response::HelloOk { .. })
        )
}

fn fetch_workspace_once(endpoint: &str, requested_project: Option<&str>) -> FetchResult {
    let Ok(C1Response::HelloOk {
        owner_id,
        project_id: hello_project_id,
        authority,
        ..
    }) = rpc::send_request(endpoint, &C1Request::Hello)
    else {
        return FetchResult::Snapshot(Box::new(empty_snapshot()));
    };

    let (active_project_id, raw_projects) =
        match rpc::send_request(endpoint, &C1Request::ProjectsList) {
            Ok(C1Response::ProjectsListOk {
                active_project_id,
                projects,
            }) => (active_project_id, projects),
            _ => (hello_project_id.clone(), Vec::new()),
        };

    let target_project_id = requested_project
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| active_project_id.clone());

    let projects: Vec<ProjectRow> = raw_projects
        .iter()
        .map(|p| ProjectRow {
            id: p.project_id.clone(),
            name: p.name.clone(),
            workspace_path: p.workspace_path.clone(),
            owner_id: p.owner_id.clone(),
            owner_socket: p.owner_socket.clone(),
            epoch: p.epoch as f64,
            active: p.project_id == target_project_id,
        })
        .collect();

    let project_name = projects
        .iter()
        .find(|p| p.active)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| target_project_id.clone());

    let hosts: Vec<HostRow> = match rpc::send_request(endpoint, &C1Request::HostsList) {
        Ok(C1Response::HostsListOk { hosts }) => hosts
            .into_iter()
            .filter(|h| !h.deleted)
            .map(|h| HostRow {
                host_id: h.host_id,
                name: h.name,
                kind: h.kind,
                endpoint: h.endpoint,
            })
            .collect(),
        _ => Vec::new(),
    };

    let providers: Vec<ProviderRow> =
        match rpc::send_request(endpoint, &C1Request::CredentialsList) {
            Ok(C1Response::CredentialsListOk { providers }) => providers
                .into_iter()
                .map(|p| ProviderRow {
                    provider_id: p.provider_id,
                    configured: p.configured,
                    credential_type: p.credential_type.unwrap_or_default(),
                })
                .collect(),
            _ => Vec::new(),
        };

    let status_resp = rpc::send_request(
        endpoint,
        &C1Request::ProjectStatus {
            project_id: target_project_id.clone(),
        },
    );

    if let Ok(C1Response::ProjectMoved { moved_to, .. }) = status_resp {
        if moved_to.socket != endpoint && is_core_reachable(&moved_to.socket) {
            return FetchResult::Redirect {
                endpoint: moved_to.socket,
                project_id: target_project_id,
            };
        }
        return FetchResult::Snapshot(Box::new(unreachable_moved_snapshot(
            target_project_id,
            project_name,
            owner_id,
            moved_to,
            projects,
            hosts,
            providers,
        )));
    }

    let status_payload = match status_resp {
        Ok(C1Response::ProjectStatusOk(payload)) => Some(*payload),
        _ => None,
    };

    let (
        active_model,
        draft,
        busy,
        read_only,
        live_assistant_text,
        run_failure,
        messages,
        approvals,
        live_tools,
        jobs,
        effective_authority,
    ) = match status_payload {
        Some(st) => {
            let messages = st
                .messages
                .into_iter()
                .enumerate()
                .filter(|(_, m)| {
                    let trimmed = m.text.trim();
                    (m.role == "user" || m.role == "assistant")
                        && !trimmed.is_empty()
                        && !(trimmed.starts_with("[toolCall:") && trimmed.ends_with(']'))
                })
                .map(|(idx, m)| MessageItem {
                    id: format!("m-{idx}"),
                    mine: m.role == "user",
                    role: m.role,
                    text: m.text,
                })
                .collect();
            let approvals = st
                .approvals
                .into_iter()
                .filter(|a| a.status == "pending")
                .map(|a| ApprovalItem {
                    call_id: a.call_id,
                    tool_name: a.tool_name,
                    summary: summarize_args(&a.args),
                    scope_digest: a.scope_digest,
                    epoch: a.epoch as f64,
                })
                .collect();
            let live_tools = st
                .live_tools
                .into_iter()
                .map(|t| LiveToolItem {
                    call_id: t.call_id,
                    name: t.name,
                    status: t.status,
                    output: t.output,
                })
                .collect();
            let jobs = st
                .jobs
                .into_iter()
                .map(|j| {
                    let uncertain = j.state == "lost_on_executor_restart";
                    let detail = if uncertain {
                        "Executor restarted — outcome uncertain, not replayed".to_owned()
                    } else if j.state == "running" {
                        format!("running · {} bytes", j.cursor)
                    } else {
                        match j.exit_code {
                            Some(code) => format!("exited ({code})"),
                            None => j.state.clone(),
                        }
                    };
                    JobItem {
                        call_id: j.call_id,
                        job_id: j.job_id,
                        executor_id: j.executor_id,
                        state: j.state,
                        detail,
                        uncertain,
                    }
                })
                .collect();
            let run_failure = st
                .run_failure
                .map(|f| match f.detail {
                    Some(detail) if !detail.is_empty() => format!("{}: {detail}", f.reason),
                    _ => f.reason,
                })
                .unwrap_or_default();
            (
                st.model,
                st.draft,
                !st.is_idle,
                st.read_only,
                st.live_assistant_text,
                run_failure,
                messages,
                approvals,
                live_tools,
                jobs,
                st.authority.or(authority),
            )
        }
        None => (
            None,
            String::new(),
            false,
            true,
            String::new(),
            String::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            authority,
        ),
    };

    let selected_pair = active_model
        .as_ref()
        .map(|m| (m.provider.as_str(), m.model_id.as_str()));
    let model_label = active_model
        .as_ref()
        .map(|m| format!("{}/{}", m.provider, m.model_id))
        .unwrap_or_default();

    let models: Vec<ModelRow> = match rpc::send_request(endpoint, &C1Request::ModelsList) {
        Ok(C1Response::ModelsListOk { models, .. }) => models
            .into_iter()
            .take(40)
            .map(|m| {
                let selected =
                    selected_pair == Some((m.provider.as_str(), m.model_id.as_str()));
                ModelRow {
                    provider: m.provider,
                    model_id: m.model_id,
                    name: m.name,
                    configured: m.configured,
                    selected,
                }
            })
            .collect(),
        _ => Vec::new(),
    };

    let (authority_state, epoch, moved_to_label, moved_to_owner, moved_to_socket) =
        match effective_authority {
            Some(auth) => {
                let (label, owner, sock) = match auth.moved_to {
                    Some(t) => (
                        format!("{} (e{})", t.owner_id, t.epoch),
                        t.owner_id,
                        t.socket,
                    ),
                    None => (String::new(), String::new(), String::new()),
                };
                (
                    format_authority_state(&auth.state),
                    auth.epoch as f64,
                    label,
                    owner,
                    sock,
                )
            }
            None => (
                "standby".to_owned(),
                0.0,
                String::new(),
                String::new(),
                String::new(),
            ),
        };

    FetchResult::Snapshot(Box::new(WorkspaceSnapshot {
        connected: true,
        project_id: target_project_id,
        project_name,
        owner_id,
        authority_state,
        epoch,
        moved_to_label,
        moved_to_owner,
        moved_to_socket,
        read_only,
        model_label,
        draft,
        busy,
        live_assistant_text,
        run_failure,
        projects,
        messages,
        approvals,
        live_tools,
        jobs,
        hosts,
        providers,
        models,
    }))
}

fn unreachable_moved_snapshot(
    project_id: String,
    project_name: String,
    owner_id: String,
    moved_to: MovedTarget,
    projects: Vec<ProjectRow>,
    hosts: Vec<HostRow>,
    providers: Vec<ProviderRow>,
) -> WorkspaceSnapshot {
    let mut snap = empty_snapshot();
    snap.connected = true;
    snap.project_id = project_id;
    snap.project_name = project_name;
    snap.owner_id = owner_id;
    snap.authority_state = "unreachable".to_owned();
    snap.epoch = moved_to.epoch as f64;
    snap.moved_to_label = format!("{} (e{})", moved_to.owner_id, moved_to.epoch);
    snap.moved_to_owner = moved_to.owner_id;
    snap.moved_to_socket = moved_to.socket;
    snap.read_only = true;
    snap.projects = projects;
    snap.hosts = hosts;
    snap.providers = providers;
    snap
}

fn ok_ack() -> Value {
    Ack {
        ok: true,
        error: String::new(),
    }
    .to_value()
}

fn err_ack(message: impl Into<String>) -> Value {
    Ack {
        ok: false,
        error: message.into(),
    }
    .to_value()
}

fn arg_str<'a>(args: &'a [Value], index: usize, source: &str) -> Result<&'a str, DataError> {
    args.get(index)
        .and_then(Value::as_str)
        .ok_or_else(|| DataError::BadArguments(format!("{source}: expected string at arg {index}")))
}

impl C1Client {
    fn current_endpoint(&mut self) -> Option<String> {
        if self.active_endpoint.is_none() {
            self.active_endpoint = rpc::resolve_core_endpoint();
        }
        self.active_endpoint.clone()
    }

    fn push_poll_target(&self) {
        if let Some(tx) = &self.poller_tx {
            if let Some(endpoint) = &self.active_endpoint {
                let _ = tx.send(PollTarget {
                    endpoint: endpoint.clone(),
                    project_id: self.selected_project_id.clone(),
                });
            }
        }
    }

    fn ensure_poller(&mut self) {
        if self.poller_tx.is_some() {
            self.push_poll_target();
            return;
        }
        let Some(initial_endpoint) = self.current_endpoint() else {
            return;
        };
        let (tx, rx) = mpsc::channel::<PollTarget>();
        let initial_project = self.selected_project_id.clone();
        self.poller_tx = Some(tx);
        let native = self.native.clone();

        std::thread::spawn(move || {
            let mut target = PollTarget {
                endpoint: initial_endpoint,
                project_id: initial_project,
            };
            let mut last_signature = String::new();
            loop {
                while let Ok(updated) = rx.try_recv() {
                    if updated.endpoint != target.endpoint
                        || updated.project_id != target.project_id
                    {
                        last_signature.clear();
                        target = updated;
                    }
                }
                let mut busy = false;
                if let Ok(C1Response::HelloOk {
                    project_id: hello_proj,
                    ..
                }) = rpc::send_request(&target.endpoint, &C1Request::Hello)
                {
                    let proj = target.project_id.clone().unwrap_or(hello_proj);
                    if let Ok(status) = rpc::send_request(
                        &target.endpoint,
                        &C1Request::ProjectStatus { project_id: proj },
                    ) {
                        if let C1Response::ProjectStatusOk(ref payload) = status {
                            busy = !payload.is_idle;
                        }
                        if let Ok(sig) = serde_json::to_string(&status) {
                            if sig != last_signature {
                                last_signature = sig;
                                native.changed(TOPIC_WORKSPACE);
                            }
                        }
                    }
                }
                let delay_ms = if rpc::is_remote_endpoint(&target.endpoint) {
                    if busy { 350 } else { 1200 }
                } else if busy {
                    200
                } else {
                    800
                };
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        });
    }

    fn mint_request_id(&mut self) -> String {
        self.request_seq = self.request_seq.saturating_add(1);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        format!("c1-mac-{now_ms}-{}", self.request_seq)
    }

    fn fetch_workspace_following_redirects(&mut self) -> WorkspaceSnapshot {
        let Some(endpoint) = self.current_endpoint() else {
            return empty_snapshot();
        };
        if !rpc::endpoint_looks_present(&endpoint) {
            return empty_snapshot();
        }
        match fetch_workspace_once(&endpoint, self.selected_project_id.as_deref()) {
            FetchResult::Snapshot(snap) => {
                if snap.connected && !snap.project_id.is_empty() {
                    self.selected_project_id = Some(snap.project_id.clone());
                }
                *snap
            }
            FetchResult::Redirect {
                endpoint: new_endpoint,
                project_id,
            } => {
                self.active_endpoint = Some(new_endpoint.clone());
                self.selected_project_id = Some(project_id.clone());
                self.push_poll_target();
                match fetch_workspace_once(&new_endpoint, Some(&project_id)) {
                    FetchResult::Snapshot(snap) => *snap,
                    FetchResult::Redirect { .. } => empty_snapshot(),
                }
            }
        }
    }

    fn dispatch_mutation(&mut self, source: &str, args: &[Value]) -> Result<Value, DataError> {
        let Some(endpoint) = self.current_endpoint() else {
            return Ok(err_ack("Core endpoint is not configured"));
        };
        self.dispatch_mutation_to(&endpoint, source, args)
    }

    fn dispatch_mutation_to(
        &mut self,
        endpoint: &str,
        source: &str,
        args: &[Value],
    ) -> Result<Value, DataError> {
        match source {
            "selectProject" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let owner_socket = arg_str(args, 1, source)?;
                let target_endpoint = if !owner_socket.is_empty()
                    && owner_socket != endpoint
                    && is_core_reachable(owner_socket)
                {
                    owner_socket.to_owned()
                } else {
                    endpoint.to_owned()
                };
                match rpc::send_request(
                    &target_endpoint,
                    &C1Request::ProjectSelect {
                        project_id: project_id.clone(),
                    },
                ) {
                    Ok(C1Response::Ok { .. }) => {
                        self.active_endpoint = Some(target_endpoint);
                        self.selected_project_id = Some(project_id);
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(ok_ack());
                    }
                    Ok(C1Response::ProjectMoved {
                        moved_to, message, ..
                    }) => {
                        if is_core_reachable(&moved_to.socket) {
                            let _ = rpc::send_request(
                                &moved_to.socket,
                                &C1Request::ProjectSelect {
                                    project_id: project_id.clone(),
                                },
                            );
                            self.active_endpoint = Some(moved_to.socket);
                            self.selected_project_id = Some(project_id);
                            self.push_poll_target();
                            self.native.changed(TOPIC_WORKSPACE);
                            return Ok(ok_ack());
                        }
                        self.selected_project_id = Some(project_id);
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(err_ack(message));
                    }
                    Ok(C1Response::Error { message, .. }) => return Ok(err_ack(message)),
                    Ok(_) => {
                        self.selected_project_id = Some(project_id);
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        return Ok(ok_ack());
                    }
                    Err(err) => return Ok(err_ack(err)),
                }
            }
            "switchCore" => {
                let target_endpoint = arg_str(args, 0, source)?;
                let project_id = arg_str(args, 1, source)?.to_owned();
                if !is_core_reachable(target_endpoint) {
                    return Ok(err_ack(format!(
                        "Destination Core at {target_endpoint} is unreachable"
                    )));
                }
                let _ = rpc::send_request(
                    target_endpoint,
                    &C1Request::ProjectSelect {
                        project_id: project_id.clone(),
                    },
                );
                self.active_endpoint = Some(target_endpoint.to_owned());
                self.selected_project_id = Some(project_id);
                self.push_poll_target();
                self.native.changed(TOPIC_WORKSPACE);
                return Ok(ok_ack());
            }
            "moveProject" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let target_owner_id = arg_str(args, 1, source)?.to_owned();
                let target_socket = arg_str(args, 2, source)?.to_owned();
                let req = C1Request::ProjectMove {
                    project_id: project_id.clone(),
                    target_socket: target_socket.clone(),
                    target_owner_id,
                };
                return match rpc::send_request(endpoint, &req) {
                    Ok(C1Response::Ok { .. }) => {
                        if is_core_reachable(&target_socket) {
                            self.active_endpoint = Some(target_socket);
                        }
                        self.selected_project_id = Some(project_id);
                        self.push_poll_target();
                        self.native.changed(TOPIC_WORKSPACE);
                        Ok(ok_ack())
                    }
                    Ok(C1Response::ProjectMoved { message, .. }) => Ok(err_ack(message)),
                    Ok(C1Response::Error { message, .. }) => Ok(err_ack(message)),
                    Ok(_) => Ok(ok_ack()),
                    Err(err) => Ok(err_ack(err)),
                };
            }
            _ => {}
        }

        let req = match source {
            "saveDraft" => C1Request::DraftSet {
                project_id: arg_str(args, 0, source)?.to_owned(),
                text: arg_str(args, 1, source)?.to_owned(),
            },
            "submitMessage" => {
                let project_id = arg_str(args, 0, source)?.to_owned();
                let content = arg_str(args, 1, source)?.to_owned();
                let expected = arg_str(args, 2, source)?.to_owned();
                let request_id = self.mint_request_id();
                C1Request::WorkSubmit {
                    project_id,
                    request_id,
                    content,
                    expected_draft: Some(expected),
                }
            }
            "decideApproval" => C1Request::ApprovalDecide {
                project_id: arg_str(args, 0, source)?.to_owned(),
                call_id: arg_str(args, 1, source)?.to_owned(),
                decision: arg_str(args, 2, source)?.to_owned(),
                scope_digest: arg_str(args, 3, source)?.to_owned(),
            },
            "abortWork" => C1Request::WorkAbort {
                project_id: arg_str(args, 0, source)?.to_owned(),
                confirmed: true,
            },
            "setApiKey" => C1Request::CredentialsSetApiKey {
                provider_id: arg_str(args, 0, source)?.to_owned(),
                api_key: arg_str(args, 1, source)?.to_owned(),
            },
            "deleteApiKey" => C1Request::CredentialsDelete {
                provider_id: arg_str(args, 0, source)?.to_owned(),
                confirmed: true,
            },
            "selectModel" => C1Request::AgentSetModel {
                project_id: arg_str(args, 0, source)?.to_owned(),
                provider: arg_str(args, 1, source)?.to_owned(),
                model_id: arg_str(args, 2, source)?.to_owned(),
            },
            "createProject" => C1Request::ProjectsCreate {
                project_id: None,
                name: arg_str(args, 0, source)?.to_owned(),
                workspace_path: arg_str(args, 1, source)?.to_owned(),
            },
            "upsertHost" => C1Request::HostsUpsert {
                host_id: arg_str(args, 0, source)?.to_owned(),
                name: arg_str(args, 1, source)?.to_owned(),
                kind: arg_str(args, 2, source)?.to_owned(),
                endpoint: arg_str(args, 3, source)?.to_owned(),
            },
            "deleteHost" => C1Request::HostsDelete {
                host_id: arg_str(args, 0, source)?.to_owned(),
                confirmed: true,
            },
            _ => return Err(DataError::UnknownSource(source.into())),
        };

        let result = match rpc::send_request(endpoint, &req) {
            Ok(C1Response::Ok { data }) => {
                if source == "createProject" {
                    if let Some(new_id) = data
                        .as_ref()
                        .and_then(|d| d.get("project"))
                        .and_then(|p| p.get("projectId"))
                        .and_then(|v| v.as_str())
                    {
                        self.selected_project_id = Some(new_id.to_owned());
                        self.push_poll_target();
                    }
                }
                self.native.changed(TOPIC_WORKSPACE);
                ok_ack()
            }
            Ok(C1Response::ProjectMoved { message, .. }) => err_ack(message),
            Ok(C1Response::Error { message, .. }) => err_ack(message),
            Ok(_) => ok_ack(),
            Err(err) => err_ack(err),
        };
        Ok(result)
    }
}

impl DataSource for C1Client {
    fn query(&mut self, source: &str, _args: &[Value]) -> Result<Value, DataError> {
        match source {
            "loadWorkspace" => Ok(empty_snapshot().to_value()),
            _ => Err(DataError::Unavailable(format!(
                "{source} is unavailable during build-time bake"
            ))),
        }
    }

    fn answer(
        &mut self,
        store: &mut Store,
        source: &str,
        args: &[Value],
    ) -> Result<Answer, DataError> {
        if source == "loadWorkspace" {
            store.observe_topic(TOPIC_WORKSPACE);
            self.ensure_poller();
            let snapshot = self.fetch_workspace_following_redirects();
            return Ok(Answer::Now(snapshot.to_value()));
        }
        self.dispatch_mutation(source, args).map(Answer::Now)
    }

    fn native(&self) -> Option<Native> {
        Some(self.native.clone())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    #[test]
    fn bake_query_matches_contract_workspace_shape() {
        let mut client = C1Client::default();
        let val = client.query("loadWorkspace", &[]).unwrap();
        let decoded = WorkspaceSnapshot::from_value(&val).unwrap();
        assert!(!decoded.connected);
        assert_eq!(decoded.project_name, "C1");
        assert!(decoded.read_only);
    }

    #[test]
    fn snapshot_and_m2_mutations_roundtrip_over_unix_socket() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_str = format!("/tmp/c1-client-m2-test-{now}.sock");
        let _ = std::fs::remove_file(&sock_str);
        let listener = UnixListener::bind(&sock_str).unwrap();

        let server = std::thread::spawn(move || {
            let mut seen_types = Vec::new();
            for stream in listener.incoming().take(12) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                let req_type = req["type"].as_str().unwrap().to_owned();
                seen_types.push(req_type.clone());

                let reply = match req_type.as_str() {
                    "hello" => r#"{"type":"hello.ok","ownerId":"core-mac","projectId":"proj-1","authority":{"projectId":"proj-1","state":"active","epoch":2,"ownerId":"core-mac","updatedAtMs":1000},"pid":42,"modelMode":"live"}"#,
                    "projects.list" => r#"{"type":"projects.list.ok","activeProjectId":"proj-1","projects":[{"projectId":"proj-1","name":"C1 Core","workspacePath":"/tmp/ws","ownerId":"core-mac","ownerSocket":"/tmp/c1.sock","epoch":2,"createdAtMs":900,"updatedAtMs":1000}]}"#,
                    "hosts.list" => r#"{"type":"hosts.list.ok","hosts":[{"hostId":"linux-box","name":"Linux Box","kind":"core","endpoint":"/tmp/linux.sock","updatedAtMs":1000,"writerHostId":"core-mac","deleted":false}]}"#,
                    "credentials.list" => r#"{"type":"credentials.list.ok","providers":[{"providerId":"anthropic","configured":true,"credentialType":"api_key"}]}"#,
                    "project.status" => r#"{"type":"project.status.ok","authority":{"projectId":"proj-1","state":"active","epoch":2,"ownerId":"core-mac","updatedAtMs":1000},"readOnly":false,"model":{"provider":"anthropic","modelId":"claude-sonnet-4-6"},"draft":"hello draft","approvals":[{"callId":"c-1","taskId":"t-1","toolName":"exec_job","args":{"command":"ls -la"},"scopeDigest":"abc123","epoch":2,"status":"pending"}],"jobs":[{"callId":"c-0","idempotencyKey":"k-0","jobId":"j-0","executorId":"exec-1","executorGeneration":"g-1","startedAtEpoch":2,"cursor":64,"state":"lost_on_executor_restart"}],"messages":[{"role":"user","text":"hi"},{"role":"assistant","text":"hello"}],"liveAssistantText":"streaming...","liveTools":[{"callId":"c-1","name":"exec_job","status":"sleeping","output":""}],"isIdle":false,"sleepingTasks":["t-1"],"submissions":[]}"#,
                    "models.list" => r#"{"type":"models.list.ok","defaultModel":{"provider":"anthropic","modelId":"claude-sonnet-4-6"},"models":[{"provider":"anthropic","modelId":"claude-sonnet-4-6","name":"Claude Sonnet 4.6","configured":true}]}"#,
                    "hosts.upsert" => r#"{"type":"ok","data":{"host":{"hostId":"linux-2"}}}"#,
                    "hosts.delete" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"deleted":true}}"#
                    }
                    "work.abort" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"aborted":true}}"#
                    }
                    "credentials.delete" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"providerId":"anthropic","configured":false}}"#
                    }
                    "project.select" => r#"{"type":"ok","data":{"activeProjectId":"proj-1"}}"#,
                    "project.move" => {
                        assert_eq!(req["targetOwnerId"].as_str(), Some("linux-box"));
                        r#"{"type":"ok","data":{"newEpoch":3}}"#
                    }
                    _ => r#"{"type":"error","code":"unexpected","message":"unexpected"}"#,
                };
                stream.write_all(reply.as_bytes()).unwrap();
                stream.write_all(b"\n").unwrap();
            }
            seen_types
        });

        let FetchResult::Snapshot(snapshot) = fetch_workspace_once(&sock_str, None) else {
            return;
        };
        let roundtrip = WorkspaceSnapshot::from_value(&snapshot.to_value()).unwrap();
        assert!(roundtrip.connected);
        assert_eq!(roundtrip.project_name, "C1 Core");
        assert_eq!(roundtrip.hosts.len(), 1);
        assert_eq!(roundtrip.hosts[0].host_id, "linux-box");
        assert_eq!(roundtrip.jobs.len(), 1);
        assert!(roundtrip.jobs[0].uncertain);

        let mut client = C1Client::default();
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "upsertHost",
                        &[
                            Value::from("linux-2"),
                            Value::from("Linux 2"),
                            Value::from("core"),
                            Value::from("/tmp/l2.sock"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(&sock_str, "deleteHost", &[Value::from("linux-2")])
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(&sock_str, "abortWork", &[Value::from("proj-1")])
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(&sock_str, "deleteApiKey", &[Value::from("anthropic")])
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "selectProject",
                        &[Value::from("proj-1"), Value::from("")],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );
        assert!(
            Ack::from_value(
                &client
                    .dispatch_mutation_to(
                        &sock_str,
                        "moveProject",
                        &[
                            Value::from("proj-1"),
                            Value::from("linux-box"),
                            Value::from("/tmp/nonexistent-dest.sock"),
                        ],
                    )
                    .unwrap(),
            )
            .unwrap()
            .ok
        );

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 12);
        let _ = std::fs::remove_file(&sock_str);
    }
}
