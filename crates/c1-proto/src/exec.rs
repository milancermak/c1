use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: &str = "c1.exec/1";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxTier {
    ReadOnly,
    #[default]
    WorkspaceWrite,
    WorkspaceWriteNet,
    Unsandboxed,
}

impl SandboxTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::WorkspaceWrite => "workspace_write",
            Self::WorkspaceWriteNet => "workspace_write_net",
            Self::Unsandboxed => "unsandboxed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ExecRequest {
    Hello,
    JobStart {
        project_id: String,
        epoch: u64,
        idempotency_key: String,
        ticket: String,
        command: String,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        sandbox: SandboxTier,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        allow_sensitive: bool,
    },
    JobAttach {
        job_id: String,
        epoch: u64,
        cursor: u64,
    },
    JobStatus {
        job_id: String,
    },
    JobCancel {
        job_id: String,
        epoch: u64,
        ticket: String,
    },
    FsRead {
        project_id: String,
        epoch: u64,
        ticket: String,
        path: String,
        #[serde(default)]
        offset: Option<u64>,
        #[serde(default)]
        limit: Option<u64>,
        #[serde(default)]
        hashline: Option<bool>,
        #[serde(default)]
        allow_sensitive: bool,
    },
    FsWrite {
        project_id: String,
        epoch: u64,
        ticket: String,
        path: String,
        content: String,
        #[serde(default)]
        allow_sensitive: bool,
    },
    FsEdit {
        project_id: String,
        epoch: u64,
        ticket: String,
        path: String,
        #[serde(default)]
        start_line: Option<u64>,
        #[serde(default)]
        start_hash: Option<String>,
        #[serde(default)]
        end_line: Option<u64>,
        #[serde(default)]
        end_hash: Option<String>,
        #[serde(default)]
        old_text: Option<String>,
        new_text: String,
        #[serde(default)]
        replace_all: Option<bool>,
        #[serde(default)]
        allow_sensitive: bool,
    },
    FsList {
        project_id: String,
        epoch: u64,
        ticket: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        max_depth: Option<u32>,
        #[serde(default)]
        include_hidden: Option<bool>,
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        allow_sensitive: bool,
    },
    FsSearch {
        project_id: String,
        epoch: u64,
        ticket: String,
        query: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        case_sensitive: Option<bool>,
        #[serde(default)]
        file_pattern: Option<String>,
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        allow_sensitive: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListEntry {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsSearchMatch {
    pub path: String,
    pub line: u64,
    pub hash: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobState {
    Running {
        pid: u32,
    },
    Exited {
        exit_code: Option<i32>,
        signal: Option<i32>,
        finished_at_ms: u64,
    },
    LostOnExecutorRestart {
        prior_generation: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job_id: String,
    pub project_id: String,
    pub idempotency_key: String,
    pub generation: String,
    pub owner_epoch: u64,
    pub command: String,
    pub cwd: String,
    #[serde(default)]
    pub sandbox: SandboxTier,
    pub started_at_ms: u64,
    pub bytes_written: u64,
    pub truncated: bool,
    pub cancel_requested: bool,
    #[serde(default)]
    pub timed_out: bool,
    pub state: JobState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExecResponse {
    HelloOk {
        protocol: String,
        executor_id: String,
        generation: String,
        workspace_root: String,
        #[serde(default)]
        sandbox_backend: String,
    },
    JobStarted {
        job: JobRecord,
        deduplicated: bool,
    },
    JobStatusOk {
        job: JobRecord,
    },
    JobChunk {
        job_id: String,
        offset: u64,
        data: String,
    },
    JobDone {
        job: JobRecord,
    },
    JobCancelAck {
        job_id: String,
        state: JobState,
        cancel_requested: bool,
    },
    FsReadOk {
        path: String,
        content: String,
        #[serde(default)]
        total_lines: u64,
        #[serde(default)]
        start_line: u64,
        #[serde(default)]
        end_line: u64,
        #[serde(default)]
        truncated: bool,
    },
    FsWriteOk {
        path: String,
        bytes_written: u64,
    },
    FsEditOk {
        path: String,
        mode_used: String,
        replacements: u64,
        bytes_written: u64,
        diff_preview: String,
    },
    FsListOk {
        path: String,
        entries: Vec<FsListEntry>,
        truncated: bool,
    },
    FsSearchOk {
        query: String,
        matches: Vec<FsSearchMatch>,
        truncated: bool,
    },
    Error {
        code: String,
        message: String,
    },
}
