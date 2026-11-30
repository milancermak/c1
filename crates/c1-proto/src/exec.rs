use core::fmt;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::browser::{BrowserOpRequest, BrowserOpResponse};
#[cfg(not(target_arch = "wasm32"))]
use crate::ticket::{bool_field, digest_fields, sha256_hex};

pub const PROTOCOL_VERSION: &str = "c1.exec/1";

fn default_true() -> bool {
    true
}

/// Zeroize-on-drop secret string transmitted exclusively in-memory over authenticated IPC
/// (never logged in `Debug` and never persisted to disk).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl Serialize for SecretValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(raw))
    }
}

/// Host-bound proxy secret injection binding delivered in-memory to outer `c1-execd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySecretBinding {
    pub placeholder_token: String,
    pub header_name: String,
    pub secret_material: SecretValue,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ProxySecretBinding {
    pub fn digest(&self) -> String {
        let secret_hash = sha256_hex(self.secret_material.expose());
        let host_refs: Vec<&str> = self.allowed_hosts.iter().map(String::as_str).collect();
        let hosts_digest = digest_fields(&host_refs);
        digest_fields(&[
            "proxy_secret_binding/1",
            &self.placeholder_token,
            &self.header_name,
            &secret_hash,
            &hosts_digest,
        ])
    }
}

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

/// Fine-grained additive sandbox capabilities cryptographically bound into `c1.ticket/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    #[serde(default)]
    pub tier: SandboxTier,
    #[serde(default)]
    pub extra_ro_mounts: Vec<String>,
    #[serde(default)]
    pub extra_rw_mounts: Vec<String>,
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub allowed_network_hosts: Vec<String>,
    #[serde(default)]
    pub bound_secrets: Vec<ProxySecretBinding>,
    #[serde(default = "default_true")]
    pub synthetic_home: bool,
    #[serde(default)]
    pub enforce_egress_proxy: bool,
}

impl Default for SandboxCapabilities {
    fn default() -> Self {
        Self {
            tier: SandboxTier::default(),
            extra_ro_mounts: Vec::new(),
            extra_rw_mounts: Vec::new(),
            env_allowlist: Vec::new(),
            allowed_network_hosts: Vec::new(),
            bound_secrets: Vec::new(),
            synthetic_home: true,
            enforce_egress_proxy: false,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl SandboxCapabilities {
    pub fn digest(&self) -> String {
        let ro_refs: Vec<&str> = self.extra_ro_mounts.iter().map(String::as_str).collect();
        let rw_refs: Vec<&str> = self.extra_rw_mounts.iter().map(String::as_str).collect();
        let env_refs: Vec<&str> = self.env_allowlist.iter().map(String::as_str).collect();
        let net_refs: Vec<&str> = self
            .allowed_network_hosts
            .iter()
            .map(String::as_str)
            .collect();
        let secret_digests: Vec<String> = self
            .bound_secrets
            .iter()
            .map(ProxySecretBinding::digest)
            .collect();
        let secret_refs: Vec<&str> = secret_digests.iter().map(String::as_str).collect();

        let ro_digest = digest_fields(&ro_refs);
        let rw_digest = digest_fields(&rw_refs);
        let env_digest = digest_fields(&env_refs);
        let net_digest = digest_fields(&net_refs);
        let secrets_digest = digest_fields(&secret_refs);

        if self.enforce_egress_proxy {
            digest_fields(&[
                "sandbox_capabilities/1",
                self.tier.as_str(),
                &ro_digest,
                &rw_digest,
                &env_digest,
                &net_digest,
                &secrets_digest,
                bool_field(self.synthetic_home),
                "enforce_egress_proxy=1",
            ])
        } else {
            digest_fields(&[
                "sandbox_capabilities/1",
                self.tier.as_str(),
                &ro_digest,
                &rw_digest,
                &env_digest,
                &net_digest,
                &secrets_digest,
                bool_field(self.synthetic_home),
            ])
        }
    }

    pub fn capabilities_digest(&self) -> String {
        self.digest()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    FsRead,
    FsWrite,
    SecretPath,
    NetworkHost,
    SecretHostMismatch,
    EnvVar,
    UnsandboxedExec,
}

impl CapabilityKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FsRead => "fs_read",
            Self::FsWrite => "fs_write",
            Self::SecretPath => "secret_path",
            Self::NetworkHost => "network_host",
            Self::SecretHostMismatch => "secret_host_mismatch",
            Self::EnvVar => "env_var",
            Self::UnsandboxedExec => "unsandboxed_exec",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDenied {
    pub kind: CapabilityKind,
    pub target: String,
    pub reason: String,
    #[serde(
        default,
        alias = "suggestedGrant",
        skip_serializing_if = "Option::is_none"
    )]
    pub suggested_grant: Option<String>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<SandboxCapabilities>,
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
    McpStdioStart {
        project_id: String,
        epoch: u64,
        server_id: String,
        ticket: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        sandbox: SandboxTier,
        #[serde(default)]
        env_vars: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<SandboxCapabilities>,
    },
    McpStdioInput {
        data: String,
    },
    McpStdioClose,
    BrowserOp {
        project_id: String,
        epoch: u64,
        idempotency_key: String,
        ticket: String,
        request: Box<BrowserOpRequest>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capability_violations: Vec<CapabilityDenied>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executor_pubkey: Option<String>,
        #[serde(default)]
        browser_available: bool,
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
    McpStdioStarted {
        pid: u32,
    },
    McpStdioOutput {
        data: String,
    },
    McpStdioStderr {
        data: String,
    },
    McpStdioCapabilityDenied {
        denied: CapabilityDenied,
    },
    McpStdioExited {
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
    BrowserOpOk {
        result: Box<BrowserOpResponse>,
    },
    Error {
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_denied: Option<CapabilityDenied>,
    },
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn mcp_stdio_exec_protocol_roundtrips() {
        let mut env_vars = BTreeMap::new();
        env_vars.insert("TEST_API_KEY".to_owned(), "secret-val".to_owned());
        let start = ExecRequest::McpStdioStart {
            project_id: "proj-1".to_owned(),
            epoch: 2,
            server_id: "local-mcp".to_owned(),
            ticket: "deadbeef".to_owned(),
            command: "node".to_owned(),
            args: vec!["server.mjs".to_owned()],
            cwd: Some(".".to_owned()),
            sandbox: SandboxTier::ReadOnly,
            env_vars,
            capabilities: None,
        };
        let raw = serde_json::to_string(&start).unwrap();
        assert!(raw.contains(r#""op":"mcp_stdio_start""#), "got {raw}");
        let back: ExecRequest = serde_json::from_str(&raw).unwrap();
        assert!(matches!(
            back,
            ExecRequest::McpStdioStart {
                ref server_id,
                sandbox: SandboxTier::ReadOnly,
                capabilities: None,
                ..
            } if server_id == "local-mcp"
        ));

        let out = ExecResponse::McpStdioOutput {
            data: r#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_owned(),
        };
        let out_raw = serde_json::to_string(&out).unwrap();
        assert!(out_raw.contains(r#""type":"mcp_stdio_output""#), "got {out_raw}");
        let out_back: ExecResponse = serde_json::from_str(&out_raw).unwrap();
        assert!(matches!(out_back, ExecResponse::McpStdioOutput { .. }));
    }

    #[test]
    fn sandbox_capabilities_digest_secret_redaction_and_capability_denied_roundtrip() {
        let secret = SecretValue::new("sk-live-top-secret-999");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "\"[REDACTED]\"");
        assert!(!dbg.contains("sk-live"));

        let caps_a = SandboxCapabilities {
            tier: SandboxTier::WorkspaceWrite,
            extra_ro_mounts: vec!["/opt/sdk".to_owned()],
            extra_rw_mounts: vec!["/tmp/build-cache".to_owned()],
            env_allowlist: vec!["RUST_LOG".to_owned()],
            allowed_network_hosts: vec!["crates.io".to_owned(), "static.crates.io".to_owned()],
            bound_secrets: vec![ProxySecretBinding {
                placeholder_token: "C1_PROXY_TOKEN_1".to_owned(),
                header_name: "Authorization".to_owned(),
                secret_material: secret,
                allowed_hosts: vec!["api.github.com".to_owned()],
            }],
            synthetic_home: true,
            enforce_egress_proxy: false,
        };
        let binding_dbg = format!("{caps_a:?}");
        assert!(!binding_dbg.contains("sk-live-top-secret-999"));

        // Changing any field (synthetic_home, enforce_egress_proxy, extra mount, allowed_hosts, secret_material) changes digest.
        let mut caps_no_synth = caps_a.clone();
        caps_no_synth.synthetic_home = false;
        assert_ne!(caps_a.digest(), caps_no_synth.digest());

        let mut caps_enforce = caps_a.clone();
        caps_enforce.enforce_egress_proxy = true;
        assert_ne!(caps_a.digest(), caps_enforce.digest());

        let mut caps_diff_secret = caps_a.clone();
        caps_diff_secret.bound_secrets[0].secret_material = SecretValue::new("sk-live-different");
        assert_ne!(caps_a.digest(), caps_diff_secret.digest());

        let mut caps_diff_host = caps_a.clone();
        caps_diff_host.bound_secrets[0]
            .allowed_hosts
            .push("uploads.github.com".to_owned());
        assert_ne!(caps_a.digest(), caps_diff_host.digest());

        let err_resp = ExecResponse::Error {
            code: "secret_path_denied".to_owned(),
            message: "sensitive workspace file .env denied".to_owned(),
            capability_denied: Some(CapabilityDenied {
                kind: CapabilityKind::SecretPath,
                target: ".env".to_owned(),
                reason: "sensitive workspace file .env denied".to_owned(),
                suggested_grant: Some("allow_sensitive".to_owned()),
            }),
        };
        let encoded = serde_json::to_string(&err_resp).unwrap();
        assert!(encoded.contains(r#""kind":"secret_path""#), "got {encoded}");
        let decoded: ExecResponse = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            ExecResponse::Error {
                capability_denied: Some(CapabilityDenied {
                    kind: CapabilityKind::SecretPath,
                    ..
                }),
                ..
            }
        ));

        let clean_job = JobRecord {
            job_id: "job_1".to_owned(),
            project_id: "proj-1".to_owned(),
            idempotency_key: "idem-1".to_owned(),
            generation: "gen-1".to_owned(),
            owner_epoch: 1,
            command: "curl https://allowed.test".to_owned(),
            cwd: "/ws".to_owned(),
            sandbox: SandboxTier::WorkspaceWrite,
            started_at_ms: 100,
            bytes_written: 0,
            truncated: false,
            cancel_requested: false,
            timed_out: false,
            capability_violations: Vec::new(),
            state: JobState::Running { pid: 42 },
        };
        let clean_json = serde_json::to_string(&clean_job).unwrap();
        assert!(
            !clean_json.contains("capability_violations"),
            "empty capability_violations must be omitted: {clean_json}"
        );
        let back_clean: JobRecord = serde_json::from_str(&clean_json).unwrap();
        assert!(back_clean.capability_violations.is_empty());

        let mut blocked_job = back_clean;
        blocked_job.capability_violations.push(CapabilityDenied {
            kind: CapabilityKind::SecretHostMismatch,
            target: "evil.example.test".to_owned(),
            reason: "blocked exfiltration of secret placeholder".to_owned(),
            suggested_grant: None,
        });
        let blocked_json = serde_json::to_string(&blocked_job).unwrap();
        assert!(blocked_json.contains(r#""kind":"secret_host_mismatch""#));
        let back_blocked: JobRecord = serde_json::from_str(&blocked_json).unwrap();
        assert_eq!(back_blocked.capability_violations.len(), 1);
        assert_eq!(
            back_blocked.capability_violations[0].kind,
            CapabilityKind::SecretHostMismatch
        );
    }
}
