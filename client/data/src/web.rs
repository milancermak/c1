#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use c1_proto::core::{C1Request, C1Response};
use exact_runner::{Answer, DataError, Outcome, Request, Value};
use serde::{Deserialize, Serialize};

use crate::{
    arg_bool, arg_str, assemble_workspace_from_responses, err_ack, err_verify, error_for_source,
    ok_ack, parse_mcp_catalog_query_key,
    shapes::{self, ContractValue},
    C1Client, WorkspaceBundleResponses,
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkspaceStep {
    #[default]
    Idle,
    FetchOrigin,
    FetchSession,
    FetchBatch,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventsStep {
    #[default]
    Idle,
    FetchOrigin,
    Streaming,
}

#[derive(Debug, Default, Clone)]
pub(crate) enum ToggleStep {
    #[default]
    Idle,
    FetchStatus {
        project_id: String,
        module_id: String,
        enabled: bool,
    },
    SubmitUpsert,
}

#[derive(Debug, Default, Clone)]
pub(crate) enum McpToggleStep {
    #[default]
    Idle,
    FetchList {
        project_id: String,
        server_id: String,
        enabled: bool,
    },
    SubmitUpsert,
}

#[derive(Debug, Default)]
pub(crate) struct WebState {
    pub(crate) origin: Option<String>,
    pub(crate) csrf_token: Option<String>,
    pub(crate) workspace_step: WorkspaceStep,
    pub(crate) events_step: EventsStep,
    pub(crate) toggle_step: ToggleStep,
    pub(crate) mcp_toggle_step: McpToggleStep,
    pub(crate) last_event_seq: u64,
}

#[derive(Deserialize)]
struct OriginPayload {
    origin: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionPayload {
    authenticated: bool,
    #[serde(default)]
    csrf_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairReplyPayload {
    ok: bool,
    #[serde(default)]
    error: String,
    #[serde(default)]
    csrf_token: String,
}

#[derive(Serialize)]
struct BatchPayload<'a> {
    requests: &'a [C1Request],
}

#[derive(Deserialize)]
struct BatchReplyPayload {
    responses: Vec<C1Response>,
}

#[derive(Deserialize)]
struct EventPayload {
    seq: u64,
}

pub(crate) fn web_grants() -> &'static str {
    "net.fetch https:\nnet.fetch http:\nfs.read doc:/"
}

pub(crate) fn live_event_value(seq: u64) -> Value {
    shapes::LiveEvent { seq: seq as f64 }.to_value()
}

pub(crate) fn needs_auth_snapshot(client: &C1Client) -> shapes::WorkspaceSnapshot {
    let mut snap = crate::empty_snapshot();
    snap.is_web = true;
    snap.can_capture_screen = false;
    snap.needs_auth = true;
    snap.authority_state = shapes::AuthorityStateKind::Unauthenticated;
    snap.glossary_candidates = client.glossary_candidates.clone();
    snap.mcp_catalog_tools = client.mcp_catalog_tools.clone();
    snap.move_secret_services = client.move_secret_services.clone();
    snap
}

pub(crate) fn offline_web_snapshot(client: &C1Client) -> shapes::WorkspaceSnapshot {
    let mut snap = crate::empty_snapshot();
    snap.is_web = true;
    snap.can_capture_screen = false;
    snap.needs_auth = false;
    snap.glossary_candidates = client.glossary_candidates.clone();
    snap.mcp_catalog_tools = client.mcp_catalog_tools.clone();
    snap.move_secret_services = client.move_secret_services.clone();
    snap
}

fn post_json_with_csrf(url: &str, csrf: &str, json: &str) -> Request {
    Request::post_json(url, json)
        .header("cache-control", "no-store")
        .header("x-c1-csrf", csrf)
}

fn build_workspace_batch_request(client: &C1Client, origin: &str, csrf: &str) -> Result<Request, DataError> {
    let target_project = client
        .selected_project_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "$active".to_owned());
    let requests = [
        C1Request::Hello,
        C1Request::ProjectsList,
        C1Request::HostsList,
        C1Request::CredentialsList,
        C1Request::PrefsList,
        C1Request::RecoverySummary,
        C1Request::ProjectStatus {
            project_id: target_project,
            conversation_id: client
                .selected_conversation_id
                .clone()
                .filter(|s| !s.is_empty()),
            memory_query: {
                let q = client.memory_query.trim();
                if q.is_empty() {
                    None
                } else {
                    Some(q.to_owned())
                }
            },
        },
        C1Request::ModelsList,
        C1Request::ModulesPresets,
    ];
    let body = serde_json::to_string(&BatchPayload {
        requests: &requests,
    })
    .map_err(|e| DataError::Unavailable(format!("Serialize batch failed: {e}")))?;
    Ok(post_json_with_csrf(&format!("{origin}/api/rpc/batch"), csrf, &body))
}

fn parse_origin_outcome(outcome: &Outcome) -> Option<String> {
    match outcome {
        Outcome::Response(resp) if resp.status == 200 => {
            serde_json::from_slice::<OriginPayload>(&resp.body)
                .ok()
                .map(|p| p.origin.trim().trim_end_matches('/').to_owned())
        }
        _ => None,
    }
}

pub(crate) fn answer_web(
    client: &mut C1Client,
    source: &str,
    args: &[Value],
) -> Result<Answer, DataError> {
    if source == "watchEvents" {
        return match client.web.origin.as_deref() {
            None => {
                client.web.events_step = EventsStep::FetchOrigin;
                Ok(Answer::Later(Request::get("/assets/c1-origin.json")))
            }
            Some("") => Ok(Answer::Now(live_event_value(0))),
            Some(origin) => {
                client.web.events_step = EventsStep::Streaming;
                let req = Request::get(&format!("{origin}/api/events"))
                    .header("cache-control", "no-store");
                Ok(Answer::stream(req))
            }
        };
    }

    if source == "loadWorkspace" {
        return match client.web.origin.clone() {
            None => {
                client.web.workspace_step = WorkspaceStep::FetchOrigin;
                Ok(Answer::Later(Request::get("/assets/c1-origin.json")))
            }
            Some(ref origin) if origin.is_empty() => {
                Ok(Answer::Now(offline_web_snapshot(client).to_value()))
            }
            Some(origin) => match client.web.csrf_token.clone() {
                None => {
                    client.web.workspace_step = WorkspaceStep::FetchSession;
                    Ok(Answer::Later(
                        Request::get(&format!("{origin}/api/session"))
                            .header("cache-control", "no-store"),
                    ))
                }
                Some(csrf) => {
                    client.web.workspace_step = WorkspaceStep::FetchBatch;
                    Ok(Answer::Later(build_workspace_batch_request(
                        client, &origin, &csrf,
                    )?))
                }
            },
        };
    }

    if source == "pairWeb" {
        let token = arg_str(args, 0, source)?.trim();
        let Some(origin) = client.web.origin.as_deref().filter(|o| !o.is_empty()) else {
            return Ok(Answer::Now(err_ack("No Core gateway origin detected")));
        };
        let body = serde_json::to_string(&serde_json::json!({ "token": token }))
            .map_err(|e| DataError::Unavailable(format!("Serialize pair failed: {e}")))?;
        let req = Request::post_json(&format!("{origin}/api/session/pair"), &body)
            .header("cache-control", "no-store");
        return Ok(Answer::Later(req));
    }

    if source == "logoutWeb" {
        let Some(origin) = client.web.origin.as_deref().filter(|o| !o.is_empty()) else {
            return Ok(Answer::Now(ok_ack()));
        };
        let Some(csrf) = client.web.csrf_token.as_deref() else {
            return Ok(Answer::Now(ok_ack()));
        };
        let req = post_json_with_csrf(&format!("{origin}/api/session/logout"), csrf, "{}");
        return Ok(Answer::Later(req));
    }

    if source == "selectChat" {
        let chat_id = arg_str(args, 0, source)?.trim();
        client.selected_conversation_id = if chat_id.is_empty() {
            None
        } else {
            Some(chat_id.to_owned())
        };
        return Ok(Answer::Now(ok_ack()));
    }

    if source == "searchMemory" {
        client.memory_query = arg_str(args, 0, source)?.to_owned();
        return Ok(Answer::Now(ok_ack()));
    }

    if source == "captureFeedbackScreenshot" || source == "removeFeedbackScreenshot" {
        return Ok(Answer::Now(err_ack(
            "Screen capture is available in the native macOS Client",
        )));
    }

    if source == "submitFeedback" {
        return Ok(Answer::Now(err_verify(
            "Local feedback bundle saving is available in the native macOS Client",
        )));
    }

    if source == "openOAuthUrl" {
        return Ok(Answer::Now(ok_ack()));
    }

    let Some(origin) = client.web.origin.clone().filter(|o| !o.is_empty()) else {
        return Ok(Answer::Now(error_for_source(
            source,
            "Not connected to a C1 Core gateway",
        )));
    };
    let Some(csrf) = client.web.csrf_token.clone() else {
        return Ok(Answer::Now(error_for_source(
            source,
            "Pair with C1 Core first",
        )));
    };

    if source == "toggleModule" {
        let project_id = arg_str(args, 0, source)?.to_owned();
        let module_id = arg_str(args, 1, source)?.to_owned();
        let enabled = arg_bool(args, 2, source)?;
        client.web.toggle_step = ToggleStep::FetchStatus {
            project_id: project_id.clone(),
            module_id,
            enabled,
        };
        let req = C1Request::ProjectStatus {
            project_id,
            conversation_id: None,
            memory_query: None,
        };
        let json = serde_json::to_string(&req)
            .map_err(|e| DataError::Unavailable(format!("Serialize RPC failed: {e}")))?;
        return Ok(Answer::Later(post_json_with_csrf(
            &format!("{origin}/api/rpc"),
            &csrf,
            &json,
        )));
    }

    if source == "toggleMcpServer" {
        let project_id = arg_str(args, 0, source)?.to_owned();
        let server_id = arg_str(args, 1, source)?.trim().to_lowercase();
        let enabled = arg_bool(args, 2, source)?;
        client.web.mcp_toggle_step = McpToggleStep::FetchList {
            project_id: project_id.clone(),
            server_id,
            enabled,
        };
        let req = C1Request::McpList { project_id };
        let json = serde_json::to_string(&req)
            .map_err(|e| DataError::Unavailable(format!("Serialize RPC failed: {e}")))?;
        return Ok(Answer::Later(post_json_with_csrf(
            &format!("{origin}/api/rpc"),
            &csrf,
            &json,
        )));
    }

    if source == "upsertMcpServer" {
        let req = match C1Client::build_mcp_upsert_request(args)? {
            Ok(r) => r,
            Err(msg) => return Ok(Answer::Now(err_ack(msg))),
        };
        let json = serde_json::to_string(&req)
            .map_err(|e| DataError::Unavailable(format!("Serialize RPC failed: {e}")))?;
        return Ok(Answer::Later(post_json_with_csrf(
            &format!("{origin}/api/rpc"),
            &csrf,
            &json,
        )));
    }

    if source == "setMcpSecret" {
        let req = match C1Client::build_mcp_set_secret_request(args)? {
            Ok(r) => r,
            Err(msg) => return Ok(Answer::Now(err_ack(msg))),
        };
        let json = serde_json::to_string(&req)
            .map_err(|e| DataError::Unavailable(format!("Serialize RPC failed: {e}")))?;
        return Ok(Answer::Later(post_json_with_csrf(
            &format!("{origin}/api/rpc"),
            &csrf,
            &json,
        )));
    }

    let rpc_req = match source {
        "selectProject" => {
            let project_id = arg_str(args, 0, source)?.to_owned();
            C1Request::ProjectSelect { project_id }
        }
        "switchCore" => {
            let project_id = arg_str(args, 1, source)?.to_owned();
            C1Request::ProjectSelect { project_id }
        }
        "moveProject" => C1Client::build_move_project_request(args)?,
        "syncMcpServer" => C1Request::McpSync {
            project_id: arg_str(args, 0, source)?.to_owned(),
            server_id: arg_str(args, 1, source)?.trim().to_lowercase(),
            acknowledge_schema_change: Some(arg_bool(args, 2, source)?),
        },
        "searchMcpCatalog" => {
            let key = parse_mcp_catalog_query_key(args)?;
            client.mcp_catalog_last_query = Some(key.clone());
            C1Request::McpCatalogSearch {
                project_id: key.0,
                query: key.1,
                server_id: if key.2.is_empty() { None } else { Some(key.2) },
                limit: Some(25),
            }
        }
        "openRecoveryItem" => C1Request::ProjectSelect {
            project_id: arg_str(args, 0, source)?.to_owned(),
        },
        "explainPassage" => C1Request::ChatExplain {
            project_id: arg_str(args, 0, source)?.to_owned(),
            conversation_id: client.selected_conversation_id.clone(),
            passage: arg_str(args, 1, source)?.to_owned(),
            local_time_iso: None,
            timezone: None,
        },
        "startOAuth" => C1Request::AuthOAuthStart {
            provider_id: arg_str(args, 0, source)?.to_owned(),
            redirect_uri: None,
        },
        "pollOAuth" => C1Request::AuthOAuthStatus {
            flow_id: arg_str(args, 0, source)?.to_owned(),
        },
        "submitOAuthCode" => C1Request::AuthOAuthSubmit {
            flow_id: arg_str(args, 0, source)?.to_owned(),
            response: arg_str(args, 1, source)?.to_owned(),
        },
        "cancelOAuth" => C1Request::AuthOAuthCancel {
            flow_id: arg_str(args, 0, source)?.to_owned(),
        },
        "discoverMcpAuth" => C1Request::McpDiscoverAuth {
            url: arg_str(args, 0, source)?.trim().to_owned(),
            allow_private_network: Some(arg_bool(args, 1, source)?),
        },
        "startMcpOAuth" => C1Request::McpOAuthStart {
            project_id: arg_str(args, 0, source)?.to_owned(),
            server_id: arg_str(args, 1, source)?.trim().to_lowercase(),
            redirect_uri: None,
            extra_scopes: Vec::new(),
        },
        "pollMcpOAuth" => C1Request::McpOAuthStatus {
            project_id: arg_str(args, 0, source)?.to_owned(),
            flow_id: arg_str(args, 1, source)?.to_owned(),
        },
        "submitMcpOAuth" => C1Request::McpOAuthSubmit {
            project_id: arg_str(args, 0, source)?.to_owned(),
            flow_id: arg_str(args, 1, source)?.to_owned(),
            callback_url: arg_str(args, 2, source)?.to_owned(),
        },
        "cancelMcpOAuth" => C1Request::McpOAuthCancel {
            project_id: arg_str(args, 0, source)?.to_owned(),
            flow_id: arg_str(args, 1, source)?.to_owned(),
        },
        "disconnectMcpOAuth" => C1Request::McpOAuthDisconnect {
            project_id: arg_str(args, 0, source)?.to_owned(),
            server_id: arg_str(args, 1, source)?.trim().to_lowercase(),
            confirmed: true,
        },
        "scanGlossary" => C1Request::GlossaryScan {
            project_id: arg_str(args, 0, source)?.to_owned(),
        },
        "syncGlossaryFile" => C1Request::GlossarySyncFile {
            project_id: arg_str(args, 0, source)?.to_owned(),
            path: None,
            confirmed: true,
        },
        "verifyHost" => C1Request::HostsVerify {
            host_id: Some(arg_str(args, 0, source)?.to_owned()),
            kind: arg_str(args, 1, source)?.to_owned(),
            endpoint: arg_str(args, 2, source)?.to_owned(),
        },
        "createProjectBackup" => C1Request::ProjectBackup {
            project_id: arg_str(args, 0, source)?.to_owned(),
        },
        "verifyProjectBackup" => C1Request::ProjectVerifyBackup {
            project_id: arg_str(args, 0, source)?.to_owned(),
            backup_id: arg_str(args, 1, source)?.to_owned(),
        },
        "restoreProjectBackup" => C1Request::ProjectRestoreBackup {
            project_id: arg_str(args, 0, source)?.to_owned(),
            backup_id: arg_str(args, 1, source)?.to_owned(),
            confirmed: true,
        },
        "exportModule" => C1Request::ModulesExport {
            project_id: arg_str(args, 0, source)?.to_owned(),
            module_id: arg_str(args, 1, source)?.to_owned(),
        },
        "previewModuleImport" => C1Request::ModulesPreviewImport {
            input: arg_str(args, 0, source)?.to_owned(),
        },
        _ => client.build_standard_rpc_request(source, args, None, None)?,
    };

    let json = serde_json::to_string(&rpc_req)
        .map_err(|e| DataError::Unavailable(format!("Serialize RPC failed: {e}")))?;
    Ok(Answer::Later(post_json_with_csrf(
        &format!("{origin}/api/rpc"),
        &csrf,
        &json,
    )))
}

pub(crate) fn parse_web(
    client: &mut C1Client,
    source: &str,
    args: &[Value],
    outcome: Outcome,
) -> Result<Answer, DataError> {
    if source == "watchEvents" {
        match client.web.events_step {
            EventsStep::FetchOrigin => {
                let origin = parse_origin_outcome(&outcome).unwrap_or_default();
                if client.web.origin.is_none() {
                    client.web.origin = Some(origin.clone());
                }
                if origin.is_empty() {
                    client.web.events_step = EventsStep::Idle;
                    return Ok(Answer::Now(live_event_value(0)));
                }
                client.web.events_step = EventsStep::Streaming;
                let req = Request::get(&format!("{origin}/api/events"))
                    .header("cache-control", "no-store");
                return Ok(Answer::stream(req));
            }
            EventsStep::Streaming | EventsStep::Idle => {
                if let Outcome::Message(msg) = outcome {
                    if let Ok(ev) = serde_json::from_str::<EventPayload>(&msg.data) {
                        client.web.last_event_seq = ev.seq;
                    } else {
                        client.web.last_event_seq = client.web.last_event_seq.saturating_add(1);
                    }
                    return Ok(Answer::Now(live_event_value(client.web.last_event_seq)));
                }
                client.web.events_step = EventsStep::Idle;
                return Ok(Answer::Now(live_event_value(client.web.last_event_seq)));
            }
        }
    }

    if source == "loadWorkspace" {
        match client.web.workspace_step {
            WorkspaceStep::FetchOrigin => {
                let origin = parse_origin_outcome(&outcome).unwrap_or_default();
                client.web.origin = Some(origin.clone());
                if origin.is_empty() {
                    client.web.workspace_step = WorkspaceStep::Idle;
                    return Ok(Answer::Now(offline_web_snapshot(client).to_value()));
                }
                client.web.workspace_step = WorkspaceStep::FetchSession;
                return Ok(Answer::Later(
                    Request::get(&format!("{origin}/api/session"))
                        .header("cache-control", "no-store"),
                ));
            }
            WorkspaceStep::FetchSession => {
                let Outcome::Response(resp) = outcome else {
                    client.web.workspace_step = WorkspaceStep::Idle;
                    return Ok(Answer::Now(offline_web_snapshot(client).to_value()));
                };
                if resp.status != 200 {
                    client.web.csrf_token = None;
                    client.web.workspace_step = WorkspaceStep::Idle;
                    return Ok(Answer::Now(needs_auth_snapshot(client).to_value()));
                }
                let Ok(session) = serde_json::from_slice::<SessionPayload>(&resp.body) else {
                    client.web.csrf_token = None;
                    client.web.workspace_step = WorkspaceStep::Idle;
                    return Ok(Answer::Now(needs_auth_snapshot(client).to_value()));
                };
                if !session.authenticated || session.csrf_token.is_empty() {
                    client.web.csrf_token = None;
                    client.web.workspace_step = WorkspaceStep::Idle;
                    return Ok(Answer::Now(needs_auth_snapshot(client).to_value()));
                }
                client.web.csrf_token = Some(session.csrf_token.clone());
                let origin = client.web.origin.clone().unwrap_or_default();
                client.web.workspace_step = WorkspaceStep::FetchBatch;
                return Ok(Answer::Later(build_workspace_batch_request(
                    client,
                    &origin,
                    &session.csrf_token,
                )?));
            }
            WorkspaceStep::FetchBatch | WorkspaceStep::Idle => {
                client.web.workspace_step = WorkspaceStep::Idle;
                let Outcome::Response(resp) = outcome else {
                    return Ok(Answer::Now(offline_web_snapshot(client).to_value()));
                };
                if resp.status == 401 || resp.status == 403 {
                    client.web.csrf_token = None;
                    return Ok(Answer::Now(needs_auth_snapshot(client).to_value()));
                }
                let Ok(batch) = serde_json::from_slice::<BatchReplyPayload>(&resp.body) else {
                    return Ok(Answer::Now(offline_web_snapshot(client).to_value()));
                };
                let mut iter = batch.responses.into_iter();
                let bundle = WorkspaceBundleResponses {
                    hello: iter.next(),
                    projects: iter.next(),
                    hosts: iter.next(),
                    credentials: iter.next(),
                    preferences: iter.next(),
                    recovery: iter.next(),
                    status: iter.next(),
                    models: iter.next(),
                    presets: iter.next(),
                };
                let mut snap = assemble_workspace_from_responses(
                    bundle,
                    client.selected_project_id.as_deref(),
                );
                snap.is_web = true;
                snap.can_capture_screen = false;
                snap.needs_auth = false;
                snap.glossary_candidates = client.glossary_candidates.clone();
                snap.mcp_catalog_tools = client.mcp_catalog_tools.clone();
                snap.move_secret_services = client.move_secret_services.clone();
                return Ok(Answer::Now(snap.to_value()));
            }
        }
    }

    if source == "pairWeb" {
        let Outcome::Response(resp) = outcome else {
            return Ok(Answer::Now(err_ack("Network error while pairing with Core")));
        };
        let parsed = serde_json::from_slice::<PairReplyPayload>(&resp.body).ok();
        if resp.status == 200 {
            if let Some(ref p) = parsed {
                if p.ok && !p.csrf_token.is_empty() {
                    client.web.csrf_token = Some(p.csrf_token.clone());
                    return Ok(Answer::Now(ok_ack()));
                }
            }
        }
        let msg = parsed
            .map(|p| p.error)
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| format!("Pairing failed (HTTP {})", resp.status));
        return Ok(Answer::Now(err_ack(msg)));
    }

    if source == "logoutWeb" {
        client.web.csrf_token = None;
        client.selected_project_id = None;
        client.selected_conversation_id = None;
        client.clear_project_local_caches();
        return Ok(Answer::Now(ok_ack()));
    }

    if source == "toggleMcpServer" {
        let step = std::mem::take(&mut client.web.mcp_toggle_step);
        match step {
            McpToggleStep::FetchList {
                project_id,
                server_id,
                enabled,
            } => {
                let rpc_resp = decode_rpc_outcome(outcome);
                let existing = match rpc_resp {
                    Ok(C1Response::McpListOk { servers }) => servers
                        .into_iter()
                        .find(|s| s.server_id == server_id),
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => {
                        return Ok(Answer::Now(err_ack(message)));
                    }
                    Err(e) => return Ok(Answer::Now(err_ack(e))),
                    _ => None,
                };
                let Some(s) = existing else {
                    return Ok(Answer::Now(err_ack(format!(
                        "MCP server {server_id} not found"
                    ))));
                };
                let Some(origin) = client.web.origin.as_deref().filter(|o| !o.is_empty()) else {
                    return Ok(Answer::Now(err_ack("No Core origin")));
                };
                let Some(csrf) = client.web.csrf_token.as_deref() else {
                    return Ok(Answer::Now(err_ack("Session expired")));
                };
                let req = C1Request::McpUpsert {
                    project_id,
                    server_id: s.server_id,
                    name: s.name,
                    enabled,
                    transport: s.transport,
                    url: s.url,
                    headers: s.headers,
                    allow_private_network: Some(s.allow_private_network),
                    auth_mode: Some(s.auth_mode),
                    oauth_client_id: s.oauth_client_id,
                    oauth_client_metadata_url: s.oauth_client_metadata_url,
                    oauth_scopes: s.oauth_scopes,
                    command: s.command,
                    args: s.args,
                    cwd: s.cwd,
                    env: s.env,
                    allowed_hosts: s.allowed_hosts,
                    sandbox: Some(s.sandbox),
                };
                let json = serde_json::to_string(&req)
                    .map_err(|e| DataError::Unavailable(format!("Serialize RPC failed: {e}")))?;
                client.web.mcp_toggle_step = McpToggleStep::SubmitUpsert;
                return Ok(Answer::Later(post_json_with_csrf(
                    &format!("{origin}/api/rpc"),
                    csrf,
                    &json,
                )));
            }
            McpToggleStep::SubmitUpsert | McpToggleStep::Idle => {
                let rpc_resp = decode_rpc_outcome(outcome);
                return Ok(Answer::Now(match rpc_resp {
                    Ok(C1Response::Error { message, .. })
                    | Ok(C1Response::ProjectMoved { message, .. }) => err_ack(message),
                    Ok(_) => ok_ack(),
                    Err(err) => err_ack(err),
                }));
            }
        }
    }

    if source == "toggleModule" {
        let step = std::mem::take(&mut client.web.toggle_step);
        match step {
            ToggleStep::FetchStatus {
                project_id,
                module_id,
                enabled,
            } => {
                let rpc_resp = decode_rpc_outcome(outcome);
                let existing = match rpc_resp {
                    Ok(C1Response::ProjectStatusOk(p)) => p
                        .modules
                        .into_iter()
                        .find(|m| m.module_id == module_id),
                    Ok(C1Response::Error { message, .. }) => return Ok(Answer::Now(err_ack(message))),
                    Err(e) => return Ok(Answer::Now(err_ack(e))),
                    _ => None,
                };
                let Some(m) = existing else {
                    return Ok(Answer::Now(err_ack(format!("Module {module_id} not found"))));
                };
                let Some(origin) = client.web.origin.as_deref().filter(|o| !o.is_empty()) else {
                    return Ok(Answer::Now(err_ack("No Core origin")));
                };
                let Some(csrf) = client.web.csrf_token.as_deref() else {
                    return Ok(Answer::Now(err_ack("Session expired")));
                };
                let req = C1Request::ModulesUpsert {
                    project_id,
                    module_id: m.module_id,
                    name: m.name,
                    enabled,
                    prompt_section: m.prompt_section,
                    tools: m.tools,
                    hooks: m.hooks,
                };
                let json = serde_json::to_string(&req)
                    .map_err(|e| DataError::Unavailable(format!("Serialize RPC failed: {e}")))?;
                client.web.toggle_step = ToggleStep::SubmitUpsert;
                return Ok(Answer::Later(post_json_with_csrf(
                    &format!("{origin}/api/rpc"),
                    csrf,
                    &json,
                )));
            }
            ToggleStep::SubmitUpsert | ToggleStep::Idle => {
                let rpc_resp = decode_rpc_outcome(outcome);
                return Ok(Answer::Now(match rpc_resp {
                    Ok(C1Response::Error { message, .. }) => err_ack(message),
                    Ok(_) => ok_ack(),
                    Err(err) => err_ack(err),
                }));
            }
        }
    }

    let rpc_resp = decode_rpc_outcome(outcome);
    if matches!(&rpc_resp, Err(msg) if msg.contains("HTTP 401")) {
        client.web.csrf_token = None;
    }

    match source {
        "selectProject" => {
            let project_id = arg_str(args, 0, source)?.to_owned();
            return Ok(Answer::Now(match rpc_resp {
                Ok(C1Response::Ok { .. }) => {
                    client.selected_project_id = Some(project_id);
                    client.selected_conversation_id = None;
                    client.memory_query.clear();
                    client.clear_project_local_caches();
                    ok_ack()
                }
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_ack(message),
                Ok(_) => ok_ack(),
                Err(err) => err_ack(err),
            }));
        }
        "switchCore" => {
            let project_id = arg_str(args, 1, source)?.to_owned();
            return Ok(Answer::Now(match rpc_resp {
                Ok(C1Response::Error { message, .. }) => err_ack(message),
                Ok(_) => {
                    client.selected_project_id = Some(project_id);
                    client.selected_conversation_id = None;
                    client.clear_project_local_caches();
                    ok_ack()
                }
                Err(err) => err_ack(err),
            }));
        }
        "moveProject" => {
            let (val, moved_ok) = client.apply_move_project_response(&rpc_resp);
            if moved_ok {
                client.clear_project_local_caches();
            }
            return Ok(Answer::Now(val));
        }
        "searchMcpCatalog" => {
            let key = parse_mcp_catalog_query_key(args)?;
            return Ok(Answer::Now(
                client.apply_mcp_catalog_search_response(&key, &rpc_resp),
            ));
        }
        "openRecoveryItem" => {
            let project_id = arg_str(args, 0, source)?.to_owned();
            let conv = arg_str(args, 2, source)?.trim().to_owned();
            return Ok(Answer::Now(match rpc_resp {
                Ok(C1Response::Error { message, .. })
                | Ok(C1Response::ProjectMoved { message, .. }) => err_ack(message),
                Ok(_) => {
                    client.selected_project_id = Some(project_id);
                    client.selected_conversation_id = if conv.is_empty() { None } else { Some(conv) };
                    client.memory_query.clear();
                    client.clear_project_local_caches();
                    ok_ack()
                }
                Err(err) => err_ack(err),
            }));
        }
        _ => {}
    }

    if let Some(special) = client.map_special_rpc_response(source, &rpc_resp) {
        return Ok(Answer::Now(special));
    }

    Ok(Answer::Now(client.apply_standard_rpc_response(source, rpc_resp)))
}

fn decode_rpc_outcome(outcome: Outcome) -> Result<C1Response, String> {
    match outcome {
        Outcome::Response(resp) => {
            if resp.status == 401 {
                return Err("HTTP 401: Session expired — pair again".to_owned());
            }
            if resp.status >= 400 {
                if let Ok(C1Response::Error { message, .. }) =
                    serde_json::from_slice::<C1Response>(&resp.body)
                {
                    return Err(message);
                }
                return Err(format!("HTTP {} from Core gateway", resp.status));
            }
            serde_json::from_slice::<C1Response>(&resp.body)
                .map_err(|e| format!("Invalid Core JSON reply: {e}"))
        }
        Outcome::Failed { message, .. } => Err(message),
        _ => Err("Unexpected host outcome".to_owned()),
    }
}
