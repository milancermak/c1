use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: &str = "c1.exec/1";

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
    },
    FsWrite {
        project_id: String,
        epoch: u64,
        ticket: String,
        path: String,
        content: String,
    },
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
    pub started_at_ms: u64,
    pub bytes_written: u64,
    pub truncated: bool,
    pub cancel_requested: bool,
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
    },
    FsWriteOk {
        path: String,
        bytes_written: u64,
    },
    Error {
        code: String,
        message: String,
    },
}
