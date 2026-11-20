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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum C1Response {
    #[serde(rename = "hello.ok", rename_all = "camelCase")]
    HelloOk {
        owner_id: String,
        project_id: String,
        authority: Option<AuthorityRecord>,
        pid: u32,
    },
    #[serde(rename = "project.status.ok", rename_all = "camelCase")]
    ProjectStatusOk {
        authority: Option<AuthorityRecord>,
        read_only: bool,
        draft: String,
        approvals: Vec<PendingApprovalView>,
        jobs: Vec<TrackedJobView>,
        messages: Vec<MessageView>,
        is_idle: bool,
        #[serde(default)]
        sleeping_tasks: Vec<String>,
        submissions: Vec<SubmissionView>,
    },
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
