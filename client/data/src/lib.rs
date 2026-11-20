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

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c1_proto::core::{AuthorityState, C1Request, C1Response};
use exact_runner::{Answer, DataError, DataSource, Native, Store, Value};

#[allow(dead_code, clippy::all)]
mod shapes {
    include!(concat!(env!("OUT_DIR"), "/shapes.rs"));
}

use shapes::{
    Ack, ApprovalItem, ContractValue, LiveToolItem, MessageItem, ModelRow, ProjectRow, ProviderRow,
    WorkspaceSnapshot,
};

const TOPIC_WORKSPACE: &str = "workspace";

#[derive(Default)]
pub struct C1Client {
    native: Native,
    poller_started: bool,
    request_seq: u64,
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

fn fetch_workspace_snapshot(socket: &Path) -> WorkspaceSnapshot {
    let Ok(C1Response::HelloOk {
        owner_id,
        project_id,
        authority,
        ..
    }) = rpc::send_request(socket, &C1Request::Hello)
    else {
        return empty_snapshot();
    };

    let (active_project_id, raw_projects) =
        match rpc::send_request(socket, &C1Request::ProjectsList) {
            Ok(C1Response::ProjectsListOk {
                active_project_id,
                projects,
            }) => (active_project_id, projects),
            _ => (project_id.clone(), Vec::new()),
        };

    let projects: Vec<ProjectRow> = raw_projects
        .iter()
        .map(|p| ProjectRow {
            id: p.project_id.clone(),
            name: p.name.clone(),
            workspace_path: p.workspace_path.clone(),
            owner_id: p.owner_id.clone(),
            epoch: p.epoch as f64,
            active: p.project_id == active_project_id,
        })
        .collect();

    let project_name = projects
        .iter()
        .find(|p| p.active)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| project_id.clone());

    let providers: Vec<ProviderRow> = match rpc::send_request(socket, &C1Request::CredentialsList) {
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

    let status_payload = match rpc::send_request(
        socket,
        &C1Request::ProjectStatus {
            project_id: project_id.clone(),
        },
    ) {
        Ok(C1Response::ProjectStatusOk(payload)) => Some(*payload),
        _ => None,
    };

    let (active_model, draft, busy, read_only, live_assistant_text, run_failure, messages, approvals, live_tools, effective_authority) =
        match status_payload {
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

    let models: Vec<ModelRow> = match rpc::send_request(socket, &C1Request::ModelsList) {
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

    let (authority_state, epoch, moved_to_label) = match effective_authority {
        Some(auth) => {
            let moved = auth
                .moved_to
                .map(|t| format!("{} (e{})", t.owner_id, t.epoch))
                .unwrap_or_default();
            (format_authority_state(&auth.state), auth.epoch as f64, moved)
        }
        None => ("standby".to_owned(), 0.0, String::new()),
    };

    WorkspaceSnapshot {
        connected: true,
        project_id,
        project_name,
        owner_id,
        authority_state,
        epoch,
        moved_to_label,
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
        providers,
        models,
    }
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
    fn ensure_poller(&mut self) {
        if self.poller_started {
            return;
        }
        self.poller_started = true;
        let native = self.native.clone();
        let Some(socket) = rpc::resolve_core_socket() else {
            return;
        };
        std::thread::spawn(move || {
            let mut last_signature = String::new();
            loop {
                let mut busy = false;
                if let Ok(C1Response::HelloOk { project_id, .. }) =
                    rpc::send_request(&socket, &C1Request::Hello)
                {
                    if let Ok(status) = rpc::send_request(
                        &socket,
                        &C1Request::ProjectStatus {
                            project_id: project_id.clone(),
                        },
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
                std::thread::sleep(Duration::from_millis(if busy { 200 } else { 1000 }));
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

    fn dispatch_mutation(&mut self, source: &str, args: &[Value]) -> Result<Value, DataError> {
        let Some(socket) = rpc::resolve_core_socket() else {
            return Ok(err_ack("Core socket is not configured"));
        };
        self.dispatch_mutation_to(&socket, source, args)
    }

    fn dispatch_mutation_to(
        &mut self,
        socket: &Path,
        source: &str,
        args: &[Value],
    ) -> Result<Value, DataError> {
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
            _ => return Err(DataError::UnknownSource(source.into())),
        };

        let result = match rpc::send_request(socket, &req) {
            Ok(C1Response::Ok { .. }) => {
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
            let snapshot = match rpc::resolve_core_socket() {
                Some(socket) if socket.exists() => fetch_workspace_snapshot(&socket),
                _ => empty_snapshot(),
            };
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
    use std::path::PathBuf;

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
    fn snapshot_and_mutations_roundtrip_over_unix_socket() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_path = PathBuf::from(format!("/tmp/c1-client-data-test-{now}.sock"));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = std::thread::spawn(move || {
            let mut seen_types = Vec::new();
            for stream in listener.incoming().take(10) {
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
                    "credentials.list" => r#"{"type":"credentials.list.ok","providers":[{"providerId":"anthropic","configured":true,"credentialType":"api_key"},{"providerId":"openai","configured":false}]}"#,
                    "project.status" => r#"{"type":"project.status.ok","authority":{"projectId":"proj-1","state":"active","epoch":2,"ownerId":"core-mac","updatedAtMs":1000},"readOnly":false,"model":{"provider":"anthropic","modelId":"claude-sonnet-4-6"},"draft":"hello draft","approvals":[{"callId":"c-1","taskId":"t-1","toolName":"exec_command","args":{"command":"ls -la"},"scopeDigest":"abc123","epoch":2,"status":"pending"}],"jobs":[],"messages":[{"role":"user","text":"hi"},{"role":"assistant","text":"hello"}],"liveAssistantText":"streaming...","liveTools":[{"callId":"c-1","name":"exec_command","status":"running","output":"ok"}],"isIdle":false,"sleepingTasks":["t-1"],"submissions":[]}"#,
                    "models.list" => r#"{"type":"models.list.ok","defaultModel":{"provider":"anthropic","modelId":"claude-sonnet-4-6"},"models":[{"provider":"anthropic","modelId":"claude-sonnet-4-6","name":"Claude Sonnet 4.6","configured":true}]}"#,
                    "draft.set" => r#"{"type":"ok","data":{"draft":"updated"}}"#,
                    "work.submit" => {
                        assert!(req["requestId"].as_str().unwrap().starts_with("c1-mac-"));
                        r#"{"type":"ok","data":{"submissionId":"sub-1"}}"#
                    }
                    "work.abort" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"aborted":true}}"#
                    }
                    "credentials.delete" => {
                        assert_eq!(req["confirmed"].as_bool(), Some(true));
                        r#"{"type":"ok","data":{"providerId":"anthropic","configured":false}}"#
                    }
                    "approval.decide" => {
                        r#"{"type":"project_moved","projectId":"proj-1","movedTo":{"ownerId":"core-linux","socket":"/tmp/linux.sock","epoch":3},"message":"Project proj-1 moved to core-linux at epoch 3"}"#
                    }
                    _ => r#"{"type":"error","code":"unexpected","message":"unexpected"}"#,
                };
                stream.write_all(reply.as_bytes()).unwrap();
                stream.write_all(b"\n").unwrap();
            }
            seen_types
        });

        let snapshot = fetch_workspace_snapshot(&sock_path);
        let roundtrip = WorkspaceSnapshot::from_value(&snapshot.to_value()).unwrap();
        assert!(roundtrip.connected);
        assert_eq!(roundtrip.project_name, "C1 Core");
        assert_eq!(roundtrip.epoch, 2.0);
        assert_eq!(roundtrip.model_label, "anthropic/claude-sonnet-4-6");
        assert_eq!(roundtrip.draft, "hello draft");
        assert!(roundtrip.busy);
        assert_eq!(roundtrip.messages.len(), 2);
        assert_eq!(roundtrip.approvals.len(), 1);
        assert_eq!(roundtrip.approvals[0].summary, "ls -la");
        assert_eq!(roundtrip.live_tools.len(), 1);
        assert_eq!(roundtrip.live_assistant_text, "streaming...");
        assert_eq!(roundtrip.providers.len(), 2);
        assert!(roundtrip.models[0].selected);

        let mut client = C1Client::default();
        let ack_draft = Ack::from_value(
            &client
                .dispatch_mutation_to(&sock_path, "saveDraft", &[Value::from("proj-1"), Value::from("updated")])
                .unwrap(),
        )
        .unwrap();
        assert!(ack_draft.ok);

        let ack_submit = Ack::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_path,
                    "submitMessage",
                    &[Value::from("proj-1"), Value::from("go"), Value::from("go")],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(ack_submit.ok);

        let ack_abort = Ack::from_value(
            &client
                .dispatch_mutation_to(&sock_path, "abortWork", &[Value::from("proj-1")])
                .unwrap(),
        )
        .unwrap();
        assert!(ack_abort.ok);

        let ack_del = Ack::from_value(
            &client
                .dispatch_mutation_to(&sock_path, "deleteApiKey", &[Value::from("anthropic")])
                .unwrap(),
        )
        .unwrap();
        assert!(ack_del.ok);

        let ack_moved = Ack::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_path,
                    "decideApproval",
                    &[
                        Value::from("proj-1"),
                        Value::from("c-1"),
                        Value::from("approve"),
                        Value::from("abc123"),
                    ],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(!ack_moved.ok);
        assert!(ack_moved.error.contains("core-linux"));

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 10);
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn live_core_smoke_when_env_provided() {
        let Ok(sock) = std::env::var("C1_TEST_LIVE_SOCKET") else {
            return;
        };
        let sock_path = PathBuf::from(sock);
        let snap = fetch_workspace_snapshot(&sock_path);
        let decoded = WorkspaceSnapshot::from_value(&snap.to_value()).unwrap();
        assert!(decoded.connected);
        assert!(!decoded.project_id.is_empty());
        assert!(!decoded.models.is_empty());

        let mut client = C1Client::default();
        let ack = Ack::from_value(
            &client
                .dispatch_mutation_to(
                    &sock_path,
                    "saveDraft",
                    &[
                        Value::from(decoded.project_id.as_str()),
                        Value::from("rust-client-wire-verified"),
                    ],
                )
                .unwrap(),
        )
        .unwrap();
        assert!(ack.ok, "saveDraft failed: {}", ack.error);

        let snap2 = fetch_workspace_snapshot(&sock_path);
        assert_eq!(snap2.draft, "rust-client-wire-verified");
    }
}
