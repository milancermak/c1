use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_VERSION: &str = "c1.proto/1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityState {
    Active,
    Freezing,
    Fenced,
    Staging,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MovedTarget {
    pub owner_id: String,
    pub socket: String,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityRecord {
    pub project_id: String,
    pub state: AuthorityState,
    pub epoch: u64,
    pub owner_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_to: Option<MovedTarget>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelSelection {
    pub provider: String,
    pub model_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogEntry {
    pub provider: String,
    pub model_id: String,
    pub name: String,
    pub configured: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialStatusEntry {
    pub provider_id: String,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSummary {
    pub project_id: String,
    pub name: String,
    pub workspace_path: String,
    pub owner_id: String,
    pub owner_socket: String,
    pub epoch: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostEntry {
    pub host_id: String,
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub updated_at_ms: u64,
    pub writer_host_id: String,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreferenceEntry {
    pub key: String,
    pub value_json: String,
    pub updated_at_ms: u64,
    pub writer_host_id: String,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovalView {
    pub call_id: String,
    pub task_id: String,
    pub tool_name: String,
    pub args: Value,
    pub scope_digest: String,
    pub epoch: u64,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrackedJobView {
    pub call_id: String,
    pub idempotency_key: String,
    pub job_id: String,
    pub executor_id: String,
    pub executor_generation: String,
    pub started_at_epoch: u64,
    pub cursor: u64,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveToolView {
    pub call_id: String,
    pub name: String,
    pub status: String,
    pub output: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunFailureView {
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    pub role: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmissionView {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum C1Request {
    #[serde(rename = "hello")]
    Hello,
    #[serde(rename = "projects.list")]
    ProjectsList,
    #[serde(rename = "projects.create", rename_all = "camelCase")]
    ProjectsCreate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_id: Option<String>,
        name: String,
        workspace_path: String,
    },
    #[serde(rename = "project.select", rename_all = "camelCase")]
    ProjectSelect { project_id: String },
    #[serde(rename = "hosts.list")]
    HostsList,
    #[serde(rename = "hosts.upsert", rename_all = "camelCase")]
    HostsUpsert {
        host_id: String,
        name: String,
        kind: String,
        endpoint: String,
    },
    #[serde(rename = "hosts.delete", rename_all = "camelCase")]
    HostsDelete { host_id: String, confirmed: bool },
    #[serde(rename = "profile.sync", rename_all = "camelCase")]
    ProfileSync {
        source_owner_id: String,
        projects: Vec<ProjectSummary>,
        hosts: Vec<HostEntry>,
        preferences: Vec<PreferenceEntry>,
    },
    #[serde(rename = "credentials.list")]
    CredentialsList,
    #[serde(rename = "credentials.set_api_key", rename_all = "camelCase")]
    CredentialsSetApiKey {
        provider_id: String,
        api_key: String,
    },
    #[serde(rename = "credentials.delete", rename_all = "camelCase")]
    CredentialsDelete {
        provider_id: String,
        confirmed: bool,
    },
    #[serde(rename = "models.list")]
    ModelsList,
    #[serde(rename = "agent.set_model", rename_all = "camelCase")]
    AgentSetModel {
        project_id: String,
        provider: String,
        model_id: String,
    },
    #[serde(rename = "project.status", rename_all = "camelCase")]
    ProjectStatus { project_id: String },
    #[serde(rename = "draft.set", rename_all = "camelCase")]
    DraftSet { project_id: String, text: String },
    #[serde(rename = "work.submit", rename_all = "camelCase")]
    WorkSubmit {
        project_id: String,
        request_id: String,
        content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_draft: Option<String>,
    },
    #[serde(rename = "work.abort", rename_all = "camelCase")]
    WorkAbort { project_id: String, confirmed: bool },
    #[serde(rename = "approval.decide", rename_all = "camelCase")]
    ApprovalDecide {
        project_id: String,
        call_id: String,
        decision: String,
        scope_digest: String,
    },
    #[serde(rename = "agent.set_extensions", rename_all = "camelCase")]
    AgentSetExtensions {
        project_id: String,
        extensions: Vec<String>,
    },
    #[serde(rename = "project.move", rename_all = "camelCase")]
    ProjectMove {
        project_id: String,
        target_socket: String,
        target_owner_id: String,
    },
    #[serde(rename = "fs.read", rename_all = "camelCase")]
    FsRead { project_id: String, path: String },
    #[serde(rename = "shutdown")]
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectStatusPayload {
    pub authority: Option<AuthorityRecord>,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
    pub draft: String,
    pub approvals: Vec<PendingApprovalView>,
    pub jobs: Vec<TrackedJobView>,
    pub messages: Vec<MessageView>,
    #[serde(default)]
    pub live_assistant_text: String,
    #[serde(default)]
    pub live_tools: Vec<LiveToolView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_failure: Option<RunFailureView>,
    pub is_idle: bool,
    #[serde(default)]
    pub sleeping_tasks: Vec<String>,
    pub submissions: Vec<SubmissionView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum C1Response {
    #[serde(rename = "hello.ok", rename_all = "camelCase")]
    HelloOk {
        owner_id: String,
        project_id: String,
        authority: Option<AuthorityRecord>,
        pid: u32,
        #[serde(default)]
        model_mode: String,
    },
    #[serde(rename = "projects.list.ok", rename_all = "camelCase")]
    ProjectsListOk {
        active_project_id: String,
        projects: Vec<ProjectSummary>,
    },
    #[serde(rename = "hosts.list.ok", rename_all = "camelCase")]
    HostsListOk { hosts: Vec<HostEntry> },
    #[serde(rename = "profile.sync.ok", rename_all = "camelCase")]
    ProfileSyncOk {
        owner_id: String,
        projects: Vec<ProjectSummary>,
        hosts: Vec<HostEntry>,
        preferences: Vec<PreferenceEntry>,
    },
    #[serde(rename = "credentials.list.ok", rename_all = "camelCase")]
    CredentialsListOk {
        providers: Vec<CredentialStatusEntry>,
    },
    #[serde(rename = "models.list.ok", rename_all = "camelCase")]
    ModelsListOk {
        default_model: ModelSelection,
        models: Vec<ModelCatalogEntry>,
    },
    #[serde(rename = "project.status.ok")]
    ProjectStatusOk(Box<ProjectStatusPayload>),
    #[serde(rename = "ok")]
    Ok {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data: Option<Value>,
    },
    #[serde(rename = "project_moved", rename_all = "camelCase")]
    ProjectMoved {
        project_id: String,
        moved_to: MovedTarget,
        message: String,
    },
    #[serde(rename = "error")]
    Error { code: String, message: String },
}
