//! `c1.mcp` static extension (`tool_search` + `mcp_invoke`), durable server/turn-tail docs,
//! pre-gate JSON Schema validation, view mappers, and KV-safe user-turn tail injection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use c1_proto::core::{
    McpCatalogToolView, McpMoveSecretServiceView, McpServerView, McpSyncResultView,
};
use c1_proto::exec::SandboxTier;
use rpi_ai::utils::validate_and_coerce;
use rpi_durable::{
    DocSpec, DocToken, DocumentForkPolicy, Extension, ToolDiagnostic, ToolExecuteContext,
    ToolExecutionResult, ToolReplayPolicy, define_extension, define_tool, latest_semantics,
};
use ring::digest::{SHA256, digest as sha256_digest};
use rpi_foundation::{JsonObject, JsonValue};
use rpi_schema::{
    NumberOptions, bool_desc, int_with, map_schema, obj, opt, req, str_desc, unknown_schema,
};
use serde::{Deserialize, Serialize};

use crate::mcp_catalog::{
    CatalogSearchOptions, CatalogToolRecord, McpCatalogStore, ServerCatalogDiff,
};
use crate::mcp_client::{
    McpAuthMode, McpClientError, McpClientManager, McpConnectConfig, McpContentItem,
    McpTransportKind, format_mcp_capability_denied_line, is_mcp_auth_error,
};
use crate::mcp_oauth::{McpOAuthManager, McpOAuthRefreshError};
use crate::mcp_secrets::McpSecretStore;
use crate::shared::BoxFuture;

pub const MCP_EXTENSION_NAME: &str = "c1.mcp";
pub const MCP_HTTP_EXECUTOR_SENTINEL: &str = "mcp-http";
pub const MCP_INTEGRATIONS_HINT_CAP: usize = 30;
pub const MCP_OUTPUT_MAX_BYTES: usize = 32 * 1024;
pub const MCP_OUTPUT_MAX_LINES: usize = 500;
pub const C1_MCP_SERVERS_DOC_KIND: &str = "c1.mcp_servers";
pub const C1_TURN_TAIL_STATE_DOC_KIND: &str = "c1.turn_tail_state";

pub fn is_safe_mcp_server_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 48 || id.contains("..") {
        return false;
    }
    let mut bytes = id.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredMcpServerConfig {
    pub server_id: String,
    pub name: String,
    pub enabled: bool,
    pub transport: McpTransportKind,
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_private_network: bool,
    #[serde(default)]
    pub auth_mode: McpAuthMode,
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub oauth_client_metadata_url: Option<String>,
    #[serde(default)]
    pub oauth_scopes: Vec<String>,
    #[serde(default)]
    pub oauth_connected: bool,
    #[serde(default)]
    pub oauth_issuer: Option<String>,
    #[serde(default)]
    pub oauth_granted_scope: Option<String>,
    #[serde(default)]
    pub oauth_required_scope: Option<String>,
    #[serde(default)]
    pub oauth_expires_at_ms: Option<u64>,
    #[serde(default)]
    pub oauth_resource_metadata_url: Option<String>,
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub sandbox: SandboxTier,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub has_secret: bool,
    #[serde(default)]
    pub has_bearer_token: bool,
    #[serde(default)]
    pub secret_header_names: Vec<String>,
    #[serde(default)]
    pub secret_env_keys: Vec<String>,
    #[serde(default)]
    pub secret_allowed_hosts: Vec<String>,
    #[serde(default)]
    pub secret_revision: u64,
    #[serde(default)]
    pub secret_updated_at_ms: Option<u64>,
    #[serde(default)]
    pub oauth_available_hint: Option<bool>,
    pub config_digest: String,
    pub catalog_digest: Option<String>,
    pub acknowledged_catalog_digest: Option<String>,
    pub schema_changed_at_ms: Option<u64>,
    pub schema_changed_summary: Option<String>,
    #[serde(default)]
    pub tool_count: u64,
    pub protocol_version: Option<String>,
    pub last_synced_at_ms: Option<u64>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub auth_required: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServersDocState {
    #[serde(default)]
    pub items: BTreeMap<String, StoredMcpServerConfig>,
}

pub fn c1_mcp_servers_doc() -> &'static DocToken<McpServersDocState> {
    static DOC: OnceLock<DocToken<McpServersDocState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: C1_MCP_SERVERS_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("items".to_owned(), JsonValue::Object(JsonObject::new()));
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

pub struct C1McpServersDoc;

impl C1McpServersDoc {
    pub const KIND: &'static str = C1_MCP_SERVERS_DOC_KIND;

    pub fn token() -> &'static DocToken<McpServersDocState> {
        c1_mcp_servers_doc()
    }

    pub fn spec() -> DocSpec {
        c1_mcp_servers_doc().spec.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveredModuleState {
    pub version: u64,
    pub name: String,
    pub prompt_hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnTailState {
    #[serde(default)]
    pub delivered_modules: BTreeMap<String, DeliveredModuleState>,
    #[serde(default)]
    pub integrations_hint_delivered: bool,
    #[serde(default)]
    pub delivered_enabled_integrations: Vec<String>,
}

pub fn c1_turn_tail_state_doc() -> &'static DocToken<TurnTailState> {
    static DOC: OnceLock<DocToken<TurnTailState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: C1_TURN_TAIL_STATE_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert(
                    "deliveredModules".to_owned(),
                    JsonValue::Object(JsonObject::new()),
                );
                root.insert(
                    "integrationsHintDelivered".to_owned(),
                    JsonValue::Bool(false),
                );
                root.insert(
                    "deliveredEnabledIntegrations".to_owned(),
                    JsonValue::Array(Vec::new()),
                );
                Ok(root)
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

pub struct C1TurnTailStateDoc;

impl C1TurnTailStateDoc {
    pub const KIND: &'static str = C1_TURN_TAIL_STATE_DOC_KIND;

    pub fn token() -> &'static DocToken<TurnTailState> {
        c1_turn_tail_state_doc()
    }

    pub fn spec() -> DocSpec {
        c1_turn_tail_state_doc().spec.clone()
    }
}

/// Lightweight module tool summary passed into `c1.mcp` without coupling to `crate::malleability`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnTailModuleToolInput {
    pub name: String,
    pub description: String,
    pub kind: String,
}

/// Lightweight dynamic module descriptor passed to `build_turn_tail_injection` and `tool_search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnTailModuleInput {
    pub module_id: String,
    pub name: String,
    pub version: u64,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_section: Option<String>,
    #[serde(default)]
    pub tools: Vec<TurnTailModuleToolInput>,
}

#[derive(Debug, Clone)]
pub struct McpServerConfigDigestSpec<'a> {
    pub server_id: &'a str,
    pub transport: McpTransportKind,
    pub url: Option<&'a str>,
    pub headers: &'a BTreeMap<String, String>,
    pub allow_private_network: bool,
    pub auth_mode: McpAuthMode,
    pub oauth_client_id: Option<&'a str>,
    pub oauth_client_metadata_url: Option<&'a str>,
    pub oauth_scopes: &'a [String],
    pub oauth_connected: bool,
    pub oauth_issuer: Option<&'a str>,
    pub command: Option<&'a str>,
    pub args: &'a [String],
    pub cwd: Option<&'a str>,
    pub env: &'a BTreeMap<String, String>,
    pub sandbox: SandboxTier,
    pub allowed_hosts: &'a [String],
    pub has_bearer_token: bool,
    pub secret_header_names: &'a [String],
    pub secret_env_keys: &'a [String],
    pub secret_allowed_hosts: &'a [String],
    pub secret_revision: u64,
}

pub fn compute_mcp_server_config_digest(spec: &McpServerConfigDigestSpec<'_>) -> String {
    let canonical_headers: Vec<(&str, &str)> = spec
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let canonical_env: Vec<(&str, &str)> = spec
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let mut secret_headers = spec.secret_header_names.to_vec();
    secret_headers.sort();
    let mut secret_envs = spec.secret_env_keys.to_vec();
    secret_envs.sort();
    let mut allowed_hosts = spec.allowed_hosts.to_vec();
    allowed_hosts.sort();
    let mut secret_allowed_hosts = spec.secret_allowed_hosts.to_vec();
    secret_allowed_hosts.sort();
    let mut oauth_scopes = spec.oauth_scopes.to_vec();
    oauth_scopes.sort();

    let payload = rpi_durable::canonicalize_json_value(&serde_json::json!({
        "v": "c1.mcp.config/1",
        "serverId": spec.server_id,
        "transport": spec.transport.as_str(),
        "url": spec.url,
        "headers": canonical_headers,
        "allowPrivateNetwork": spec.allow_private_network,
        "authMode": spec.auth_mode.as_str(),
        "oauthClientId": spec.oauth_client_id,
        "oauthClientMetadataUrl": spec.oauth_client_metadata_url,
        "oauthScopes": oauth_scopes,
        "oauthConnected": spec.oauth_connected,
        "oauthIssuer": spec.oauth_issuer,
        "command": spec.command,
        "args": spec.args,
        "cwd": spec.cwd,
        "env": canonical_env,
        "sandbox": spec.sandbox.as_str(),
        "allowedHosts": allowed_hosts,
        "hasBearerToken": spec.has_bearer_token,
        "secretHeaderNames": secret_headers,
        "secretEnvKeys": secret_envs,
        "secretAllowedHosts": secret_allowed_hosts,
        "secretRevision": spec.secret_revision,
    }));
    let encoded = serde_json::to_string(&payload).unwrap_or_default();
    hex::encode(sha256_digest(&SHA256, encoded.as_bytes()).as_ref())
}

pub fn recompute_server_config_digest(server: &StoredMcpServerConfig) -> String {
    compute_mcp_server_config_digest(&McpServerConfigDigestSpec {
        server_id: &server.server_id,
        transport: server.transport,
        url: server.url.as_deref(),
        headers: &server.headers,
        allow_private_network: server.allow_private_network,
        auth_mode: server.auth_mode,
        oauth_client_id: server.oauth_client_id.as_deref(),
        oauth_client_metadata_url: server.oauth_client_metadata_url.as_deref(),
        oauth_scopes: &server.oauth_scopes,
        oauth_connected: server.oauth_connected,
        oauth_issuer: server.oauth_issuer.as_deref(),
        command: server.command.as_deref(),
        args: &server.args,
        cwd: server.cwd.as_deref(),
        env: &server.env,
        sandbox: server.sandbox,
        allowed_hosts: &server.allowed_hosts,
        has_bearer_token: server.has_bearer_token,
        secret_header_names: &server.secret_header_names,
        secret_env_keys: &server.secret_env_keys,
        secret_allowed_hosts: &server.secret_allowed_hosts,
        secret_revision: server.secret_revision,
    })
}

pub fn mcp_server_to_connect_config(
    project_id: &str,
    epoch: u64,
    server: &StoredMcpServerConfig,
) -> McpConnectConfig {
    mcp_server_to_connect_config_with_egress(project_id, epoch, server, Vec::new())
}

pub fn mcp_server_to_connect_config_with_egress(
    project_id: &str,
    epoch: u64,
    server: &StoredMcpServerConfig,
    egress_allowed_hosts: Vec<String>,
) -> McpConnectConfig {
    McpConnectConfig {
        project_id: project_id.to_owned(),
        epoch,
        server_id: server.server_id.clone(),
        name: server.name.clone(),
        transport: server.transport,
        auth_mode: server.auth_mode,
        url: server.url.clone(),
        headers: server.headers.clone(),
        allow_private_network: server.allow_private_network,
        command: server.command.clone(),
        args: server.args.clone(),
        cwd: server.cwd.clone(),
        env: server.env.clone(),
        sandbox: server.sandbox,
        allowed_hosts: server.allowed_hosts.clone(),
        egress_allowed_hosts,
        config_digest: server.config_digest.clone(),
        secret_revision: server.secret_revision,
    }
}

pub fn has_unacknowledged_schema_change(server: &StoredMcpServerConfig) -> bool {
    server
        .catalog_digest
        .as_ref()
        .is_some_and(|cat| server.acknowledged_catalog_digest.as_ref() != Some(cat))
}

/// Normalized input fields for `apply_mcp_upsert_transition`.
#[derive(Debug, Clone)]
pub struct McpUpsertTransitionInput {
    pub server_id: String,
    pub name: String,
    pub enabled: bool,
    pub transport: McpTransportKind,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub allow_private_network: bool,
    pub auth_mode: McpAuthMode,
    pub oauth_client_id: Option<String>,
    pub oauth_client_metadata_url: Option<String>,
    pub oauth_scopes: Vec<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub sandbox: SandboxTier,
    pub allowed_hosts: Vec<String>,
    pub now_ms: u64,
}

/// Side-effect flags emitted by `apply_mcp_upsert_transition` so `server.rs` and `stateright`
/// Model #3 enforce identical session closing, catalog wiping, and policy revocation rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpUpsertTransitionOutcome {
    pub server: StoredMcpServerConfig,
    pub close_session: bool,
    pub clear_catalog: bool,
    pub revoke_policy_rules: bool,
    pub clear_oauth_tokens: bool,
}

/// Pure transition for `mcp.upsert`:
/// - Changing transport, URL, command, or args closes the active MCP session/subprocess,
///   wipes stale `mcp_catalog` rows & catalog digests, and revokes matching `mcp_server_write` rules.
/// - Changing headers, env, cwd, sandbox, OAuth settings, or private-network settings closes the active session,
///   clears `acknowledged_catalog_digest` (forcing re-acknowledgment), and revokes matching write rules.
/// - Disabling an enabled server closes the active session and revokes matching write rules.
pub fn apply_mcp_upsert_transition(
    prev: Option<&StoredMcpServerConfig>,
    input: McpUpsertTransitionInput,
) -> McpUpsertTransitionOutcome {
    let has_secret = prev.is_some_and(|p| p.has_secret);
    let has_bearer = prev.is_some_and(|p| p.has_bearer_token);
    let sec_headers = prev
        .map(|p| p.secret_header_names.clone())
        .unwrap_or_default();
    let sec_envs = prev.map(|p| p.secret_env_keys.clone()).unwrap_or_default();
    let sec_allowed_hosts = prev
        .map(|p| p.secret_allowed_hosts.clone())
        .unwrap_or_default();
    let sec_rev = prev.map_or(0, |p| p.secret_revision);

    let endpoint_or_binary_changed = prev.is_some_and(|p| {
        p.transport != input.transport
            || p.url != input.url
            || p.command != input.command
            || p.args != input.args
    });
    let oauth_identity_changed = prev.is_some_and(|p| {
        p.auth_mode != input.auth_mode
            || p.oauth_client_id != input.oauth_client_id
            || p.oauth_client_metadata_url != input.oauth_client_metadata_url
    });
    let oauth_config_changed =
        oauth_identity_changed || prev.is_some_and(|p| p.oauth_scopes != input.oauth_scopes);
    let runtime_config_changed = endpoint_or_binary_changed
        || oauth_config_changed
        || prev.is_some_and(|p| {
            p.headers != input.headers
                || p.allow_private_network != input.allow_private_network
                || p.cwd != input.cwd
                || p.env != input.env
                || p.sandbox != input.sandbox
                || p.allowed_hosts != input.allowed_hosts
        });

    let reset_oauth = endpoint_or_binary_changed || oauth_identity_changed;
    let clear_oauth_tokens =
        reset_oauth && prev.is_some_and(|p| p.oauth_connected || p.auth_mode == McpAuthMode::OAuth);
    let next_sec_rev = if clear_oauth_tokens {
        sec_rev.saturating_add(1)
    } else {
        sec_rev
    };
    let (
        oauth_connected,
        oauth_issuer,
        oauth_granted_scope,
        oauth_required_scope,
        oauth_expires_at_ms,
        oauth_resource_metadata_url,
    ) = if reset_oauth || input.auth_mode != McpAuthMode::OAuth {
        (false, None, None, None, None, None)
    } else {
        (
            prev.is_some_and(|p| p.oauth_connected),
            prev.and_then(|p| p.oauth_issuer.clone()),
            prev.and_then(|p| p.oauth_granted_scope.clone()),
            prev.and_then(|p| p.oauth_required_scope.clone()),
            prev.and_then(|p| p.oauth_expires_at_ms),
            prev.and_then(|p| p.oauth_resource_metadata_url.clone()),
        )
    };
    let next_has_secret = if clear_oauth_tokens {
        has_bearer || !sec_headers.is_empty() || !sec_envs.is_empty()
    } else {
        has_secret
    };
    let next_auth_required = if input.auth_mode == McpAuthMode::OAuth && !oauth_connected {
        true
    } else if reset_oauth {
        false
    } else {
        prev.is_some_and(|p| p.auth_required)
    };

    let config_digest = compute_mcp_server_config_digest(&McpServerConfigDigestSpec {
        server_id: &input.server_id,
        transport: input.transport,
        url: input.url.as_deref(),
        headers: &input.headers,
        allow_private_network: input.allow_private_network,
        auth_mode: input.auth_mode,
        oauth_client_id: input.oauth_client_id.as_deref(),
        oauth_client_metadata_url: input.oauth_client_metadata_url.as_deref(),
        oauth_scopes: &input.oauth_scopes,
        oauth_connected,
        oauth_issuer: oauth_issuer.as_deref(),
        command: input.command.as_deref(),
        args: &input.args,
        cwd: input.cwd.as_deref(),
        env: &input.env,
        sandbox: input.sandbox,
        allowed_hosts: &input.allowed_hosts,
        has_bearer_token: has_bearer,
        secret_header_names: &sec_headers,
        secret_env_keys: &sec_envs,
        secret_allowed_hosts: &sec_allowed_hosts,
        secret_revision: next_sec_rev,
    });

    let (
        catalog_digest,
        acknowledged_catalog_digest,
        schema_changed_at_ms,
        schema_changed_summary,
        tool_count,
        protocol_version,
        last_synced_at_ms,
        last_error,
    ) = if endpoint_or_binary_changed {
        (None, None, None, None, 0, None, None, None)
    } else if runtime_config_changed {
        let prev_cat = prev.and_then(|p| p.catalog_digest.clone());
        let (changed_at, changed_summary) = if prev_cat.is_some() {
            (
                Some(input.now_ms),
                Some(
                    "MCP runtime configuration changed; re-sync or acknowledge before trusting writes."
                        .to_owned(),
                ),
            )
        } else {
            (None, None)
        };
        (
            prev_cat,
            None,
            changed_at,
            changed_summary,
            prev.map_or(0, |p| p.tool_count),
            prev.and_then(|p| p.protocol_version.clone()),
            prev.and_then(|p| p.last_synced_at_ms),
            prev.and_then(|p| p.last_error.clone()),
        )
    } else {
        (
            prev.and_then(|p| p.catalog_digest.clone()),
            prev.and_then(|p| p.acknowledged_catalog_digest.clone()),
            prev.and_then(|p| p.schema_changed_at_ms),
            prev.and_then(|p| p.schema_changed_summary.clone()),
            prev.map_or(0, |p| p.tool_count),
            prev.and_then(|p| p.protocol_version.clone()),
            prev.and_then(|p| p.last_synced_at_ms),
            prev.and_then(|p| p.last_error.clone()),
        )
    };

    let server = StoredMcpServerConfig {
        server_id: input.server_id,
        name: input.name,
        enabled: input.enabled,
        transport: input.transport,
        url: input.url,
        headers: input.headers,
        allow_private_network: input.allow_private_network,
        auth_mode: input.auth_mode,
        oauth_client_id: input.oauth_client_id,
        oauth_client_metadata_url: input.oauth_client_metadata_url,
        oauth_scopes: input.oauth_scopes,
        oauth_connected,
        oauth_issuer,
        oauth_granted_scope,
        oauth_required_scope,
        oauth_expires_at_ms,
        oauth_resource_metadata_url,
        command: input.command,
        args: input.args,
        cwd: input.cwd,
        env: input.env,
        sandbox: input.sandbox,
        allowed_hosts: input.allowed_hosts,
        has_secret: next_has_secret,
        has_bearer_token: has_bearer,
        secret_header_names: sec_headers,
        secret_env_keys: sec_envs,
        secret_allowed_hosts: sec_allowed_hosts,
        secret_revision: next_sec_rev,
        secret_updated_at_ms: prev.and_then(|p| p.secret_updated_at_ms),
        oauth_available_hint: if input.auth_mode == McpAuthMode::OAuth || reset_oauth {
            None
        } else {
            prev.and_then(|p| p.oauth_available_hint)
        },
        config_digest,
        catalog_digest,
        acknowledged_catalog_digest,
        schema_changed_at_ms,
        schema_changed_summary,
        tool_count,
        protocol_version,
        last_synced_at_ms,
        last_error,
        auth_required: next_auth_required,
        created_at_ms: prev.map_or(input.now_ms, |p| p.created_at_ms),
        updated_at_ms: input.now_ms,
    };

    let disabled_now = !server.enabled;
    McpUpsertTransitionOutcome {
        server,
        close_session: disabled_now || runtime_config_changed,
        clear_catalog: endpoint_or_binary_changed,
        revoke_policy_rules: disabled_now || runtime_config_changed,
        clear_oauth_tokens,
    }
}

/// Applies a `ServerCatalogDiff` onto `StoredMcpServerConfig`, automatically acknowledging the
/// initial sync while flagging subsequent rug-pull / schema mutations until explicitly acknowledged.
pub fn apply_sync_diff_to_server(
    server: &mut StoredMcpServerConfig,
    diff: &ServerCatalogDiff,
    protocol_version: Option<String>,
    acknowledge_schema_change: bool,
    now_ms: u64,
) -> McpSyncResultView {
    let was_initial_sync =
        server.catalog_digest.is_none() && server.acknowledged_catalog_digest.is_none();

    server.catalog_digest = Some(diff.catalog_digest.clone());
    server.tool_count = u64::try_from(diff.tool_count).unwrap_or(u64::MAX);
    if protocol_version.is_some() {
        server.protocol_version = protocol_version;
    }
    server.last_synced_at_ms = Some(now_ms);
    server.last_error = None;
    server.auth_required = false;
    server.updated_at_ms = now_ms;

    if was_initial_sync || acknowledge_schema_change {
        server.acknowledged_catalog_digest = Some(diff.catalog_digest.clone());
        server.schema_changed_at_ms = None;
        server.schema_changed_summary = None;
    } else if diff.changed || has_unacknowledged_schema_change(server) {
        server.schema_changed_at_ms = Some(now_ms);
        server.schema_changed_summary = Some(format!(
            "Catalog changed (+{} added, ~{} modified, -{} removed)",
            diff.added_tools.len(),
            diff.modified_tools.len(),
            diff.removed_tools.len()
        ));
    }

    McpSyncResultView {
        tool_count: server.tool_count,
        catalog_digest: diff.catalog_digest.clone(),
        previous_catalog_digest: diff.previous_catalog_digest.clone(),
        added_tools: diff.added_tools.clone(),
        removed_tools: diff.removed_tools.clone(),
        modified_tools: diff.modified_tools.clone(),
        changed: diff.changed,
        schema_change_pending: has_unacknowledged_schema_change(server),
    }
}

pub fn mcp_server_to_view(server: &StoredMcpServerConfig) -> McpServerView {
    let auth_posture = if server.auth_mode == McpAuthMode::OAuth && server.oauth_connected {
        c1_proto::core::AuthPosture::OAuth
    } else if server.has_secret {
        c1_proto::core::AuthPosture::StaticSecret
    } else {
        c1_proto::core::AuthPosture::None
    };
    McpServerView {
        server_id: server.server_id.clone(),
        name: server.name.clone(),
        enabled: server.enabled,
        transport: server.transport.as_str().to_owned(),
        url: server.url.clone(),
        headers: server.headers.clone(),
        allow_private_network: server.allow_private_network,
        auth_mode: server.auth_mode.as_str().to_owned(),
        auth_posture,
        secret_updated_at_ms: server.secret_updated_at_ms,
        oauth_available_hint: server.oauth_available_hint,
        oauth_client_id: server.oauth_client_id.clone(),
        oauth_client_metadata_url: server.oauth_client_metadata_url.clone(),
        oauth_scopes: server.oauth_scopes.clone(),
        oauth_connected: server.oauth_connected,
        oauth_issuer: server.oauth_issuer.clone(),
        oauth_granted_scope: server.oauth_granted_scope.clone(),
        oauth_required_scope: server.oauth_required_scope.clone(),
        oauth_expires_at_ms: server.oauth_expires_at_ms,
        command: server.command.clone(),
        args: server.args.clone(),
        cwd: server.cwd.clone(),
        env: server.env.clone(),
        sandbox: server.sandbox.as_str().to_owned(),
        allowed_hosts: server.allowed_hosts.clone(),
        has_secret: server.has_secret,
        has_bearer_token: server.has_bearer_token,
        secret_header_names: server.secret_header_names.clone(),
        secret_env_keys: server.secret_env_keys.clone(),
        secret_allowed_hosts: server.secret_allowed_hosts.clone(),
        auth_required: server.auth_required,
        config_digest: server.config_digest.clone(),
        catalog_digest: server.catalog_digest.clone(),
        acknowledged_catalog_digest: server.acknowledged_catalog_digest.clone(),
        schema_change_pending: has_unacknowledged_schema_change(server),
        schema_changed_at_ms: server.schema_changed_at_ms,
        schema_changed_summary: server.schema_changed_summary.clone(),
        tool_count: server.tool_count,
        protocol_version: server.protocol_version.clone(),
        last_synced_at_ms: server.last_synced_at_ms,
        last_error: server.last_error.clone(),
        created_at_ms: server.created_at_ms,
        updated_at_ms: server.updated_at_ms,
    }
}

pub fn catalog_tool_to_view(tool: &CatalogToolRecord) -> McpCatalogToolView {
    McpCatalogToolView {
        server_id: tool.server_id.clone(),
        server_name: tool.server_name.clone(),
        tool_name: tool.tool_name.clone(),
        title: if tool.title.is_empty() {
            None
        } else {
            Some(tool.title.clone())
        },
        description: tool.description.clone(),
        ts_signature: tool.ts_signature.clone(),
        schema_hash: tool.schema_hash.clone(),
        read_only_hint: tool.read_only_hint,
        destructive_hint: tool.destructive_hint,
        idempotent_hint: tool.idempotent_hint,
        open_world_hint: tool.open_world_hint,
        updated_at_ms: tool.updated_at_ms,
    }
}

pub fn mcp_server_to_move_secret_view(
    server: &StoredMcpServerConfig,
) -> Option<McpMoveSecretServiceView> {
    // OAuth 2.1 tokens stay strictly host-local (never cloned across hosts);
    // only static bearer/header/env secrets participate in explicit move transfer.
    let mut secret_kinds = Vec::new();
    if server.has_bearer_token {
        secret_kinds.push("bearer_token".to_owned());
    }
    if !server.secret_header_names.is_empty() {
        secret_kinds.push("headers".to_owned());
    }
    if !server.secret_env_keys.is_empty() {
        secret_kinds.push("env".to_owned());
    }
    if secret_kinds.is_empty() {
        return None;
    }
    Some(McpMoveSecretServiceView {
        server_id: server.server_id.clone(),
        name: server.name.clone(),
        transport: server.transport.as_str().to_owned(),
        secret_kinds,
    })
}

// ─── KV-Safe Turn-Tail Injection ─────────────────────────────────────────────

fn hash_prompt_section(text: &str) -> String {
    let full = hex::encode(sha256_digest(&SHA256, text.as_bytes()).as_ref());
    full[..16].to_owned()
}

fn escape_xml_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn sanitize_module_body(text: &str) -> String {
    let mut out = text.to_owned();
    for tag in [
        "c1-module-active",
        "c1-module-inactive",
        "c1-integrations-hint",
    ] {
        out = out.replace(&format!("<{tag}"), &format!("[tag:{tag}"));
        out = out.replace(&format!("</{tag}"), &format!("[tag:/{tag}"));
        let upper = tag.to_ascii_uppercase();
        out = out.replace(&format!("<{upper}"), &format!("[tag:{upper}"));
        out = out.replace(&format!("</{upper}"), &format!("[tag:/{upper}"));
    }
    out
}

/// Computes append-only user-turn tail XML blocks for:
/// 1) Active/updated/disabled dynamic project module `prompt_section`s (zero static prefix mutation).
/// 2) Turn-1 / delta enabled-integrations hint capped at `MCP_INTEGRATIONS_HINT_CAP` (30).
///
/// Mutates `state` in place so unchanged modules/integrations emit an empty string on subsequent turns.
pub fn build_turn_tail_injection(
    state: &mut TurnTailState,
    modules: &BTreeMap<String, TurnTailModuleInput>,
    mcp_servers: &BTreeMap<String, StoredMcpServerConfig>,
) -> String {
    let mut blocks = Vec::new();

    let mut active_with_guidance: Vec<&TurnTailModuleInput> = modules
        .values()
        .filter(|m| {
            m.enabled
                && m.prompt_section
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
        })
        .collect();
    active_with_guidance.sort_by(|a, b| a.module_id.cmp(&b.module_id));

    let active_ids: BTreeSet<&str> = active_with_guidance
        .iter()
        .map(|m| m.module_id.as_str())
        .collect();

    for m in active_with_guidance {
        let trimmed = m.prompt_section.as_deref().map(str::trim).unwrap_or("");
        let prompt_hash = hash_prompt_section(trimmed);
        let needs_emit = match state.delivered_modules.get(&m.module_id) {
            None => true,
            Some(prev) => prev.prompt_hash != prompt_hash || prev.version != m.version,
        };
        if needs_emit {
            blocks.push(format!(
                "<c1-module-active id=\"{}\" name=\"{}\" version=\"{}\">\n{}\n</c1-module-active>",
                escape_xml_attr(&m.module_id),
                escape_xml_attr(&m.name),
                m.version,
                sanitize_module_body(trimmed),
            ));
            state.delivered_modules.insert(
                m.module_id.clone(),
                DeliveredModuleState {
                    version: m.version,
                    name: m.name.clone(),
                    prompt_hash,
                },
            );
        }
    }

    let deactivated_ids: Vec<String> = state
        .delivered_modules
        .keys()
        .filter(|id| !active_ids.contains(id.as_str()))
        .cloned()
        .collect();
    for id in deactivated_ids {
        blocks.push(format!(
            "<c1-module-inactive id=\"{}\" />",
            escape_xml_attr(&id)
        ));
        state.delivered_modules.remove(&id);
    }

    let mut enabled_servers: Vec<&StoredMcpServerConfig> =
        mcp_servers.values().filter(|s| s.enabled).collect();
    enabled_servers.sort_by(|a, b| a.server_id.cmp(&b.server_id));
    let enabled_ids: Vec<String> = enabled_servers
        .iter()
        .map(|s| s.server_id.clone())
        .collect();
    let changed = enabled_ids != state.delivered_enabled_integrations;

    if (!state.integrations_hint_delivered && !enabled_ids.is_empty())
        || (state.integrations_hint_delivered && changed)
    {
        if enabled_ids.is_empty() {
            blocks.push(
                "<c1-integrations-hint>Connected integrations: none currently enabled.</c1-integrations-hint>"
                    .to_owned(),
            );
        } else if enabled_ids.len() <= MCP_INTEGRATIONS_HINT_CAP {
            let labels: Vec<String> = enabled_servers
                .iter()
                .map(|s| {
                    if !s.name.is_empty() && s.name != s.server_id {
                        format!("{} ({})", s.server_id, s.name)
                    } else {
                        s.server_id.clone()
                    }
                })
                .collect();
            blocks.push(format!(
                "<c1-integrations-hint>Connected integrations ({}): {} — call tool_search before assuming a capability is unavailable.</c1-integrations-hint>",
                enabled_ids.len(),
                labels.join(", ")
            ));
        } else {
            blocks.push(format!(
                "<c1-integrations-hint>Connected integrations: {} enabled — call tool_search to find tools for any service or action.</c1-integrations-hint>",
                enabled_ids.len()
            ));
        }
        state.integrations_hint_delivered = true;
        state.delivered_enabled_integrations = enabled_ids;
    }

    blocks.join("\n")
}

// ─── Output Bounding & Pre-Gate Validation ───────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedMcpOutput {
    pub text: String,
    pub truncated: bool,
}

pub fn bound_mcp_output_text(raw: &str) -> BoundedMcpOutput {
    let mut truncated = false;
    let mut limited: String = {
        let mut lines_iter = raw.split('\n');
        let taken: Vec<&str> = lines_iter.by_ref().take(MCP_OUTPUT_MAX_LINES).collect();
        if lines_iter.next().is_some() {
            truncated = true;
        }
        taken.join("\n")
    };

    if limited.len() > MCP_OUTPUT_MAX_BYTES {
        let boundary = limited.floor_char_boundary(MCP_OUTPUT_MAX_BYTES);
        limited.truncate(boundary);
        truncated = true;
    }

    if !truncated {
        BoundedMcpOutput {
            text: limited,
            truncated: false,
        }
    } else {
        BoundedMcpOutput {
            text: format!(
                "{limited}\n[Output truncated to {MCP_OUTPUT_MAX_BYTES} bytes / {MCP_OUTPUT_MAX_LINES} lines]"
            ),
            truncated: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpInvokeAccessTier {
    /// Synced read-only tool (`read_only_hint && !destructive_hint`) with no schema drift (Tier 1).
    ReadOnlyAuto,
    /// Non-destructive write tool with no schema drift (Tier 2 `mcp_server_write` epoch-grant eligible).
    ServerWrite,
    /// Destructive tool (`destructive_hint`) or server has unacknowledged schema change (Tier 3 per-call).
    ExplicitPerCall,
}

#[derive(Debug, Clone)]
pub struct PreparedMcpInvokeOk {
    pub server: StoredMcpServerConfig,
    pub tool: CatalogToolRecord,
    pub validated_args: JsonObject,
    pub schema_change_pending: bool,
    pub access_tier: McpInvokeAccessTier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMcpInvokeError {
    pub code: String,
    pub message: String,
}

/// Pre-gate validation and tool resolution for `mcp_invoke`.
/// Validates inner `arguments` against the synced tool's JSON Schema via `rpi_schema` (`validate_and_coerce`)
/// and classifies read-only vs write vs destructive/schema-changed approval requirements.
pub async fn validate_and_prepare_mcp_invoke_call(
    raw_args: &JsonValue,
    servers: &BTreeMap<String, StoredMcpServerConfig>,
    catalog: &McpCatalogStore,
) -> Result<PreparedMcpInvokeOk, PreparedMcpInvokeError> {
    let rec = raw_args.as_object();
    let server_id = rec
        .and_then(|o| o.get("server"))
        .and_then(JsonValue::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let tool_name = rec
        .and_then(|o| o.get("tool"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();

    let mut enabled_ids: Vec<String> = servers
        .values()
        .filter(|s| s.enabled)
        .map(|s| s.server_id.clone())
        .collect();
    enabled_ids.sort();

    if server_id.is_empty() || tool_name.is_empty() {
        return Err(PreparedMcpInvokeError {
            code: "invalid_argument".to_owned(),
            message: "mcp_invoke requires non-empty 'server' and 'tool' strings. Call tool_search to find exact server/tool names.".to_owned(),
        });
    }

    let Some(server) = servers.get(&server_id).filter(|s| s.enabled) else {
        let suggestions = catalog
            .search(
                &format!("{server_id} {tool_name}"),
                CatalogSearchOptions {
                    server_id: None,
                    enabled_server_ids: Some(enabled_ids.clone()),
                    limit: Some(3),
                },
            )
            .await
            .unwrap_or_default();

        let mut hint_lines = vec![
            if servers.contains_key(&server_id) {
                format!("MCP server \"{server_id}\" is currently disabled.")
            } else {
                format!("Unknown MCP server \"{server_id}\".")
            },
            if enabled_ids.is_empty() {
                "No MCP servers are currently enabled in this project.".to_owned()
            } else {
                format!("Enabled MCP servers: {}.", enabled_ids.join(", "))
            },
        ];
        if !suggestions.is_empty() {
            hint_lines.push("Closest matching catalog tools:".to_owned());
            for s in suggestions {
                let summary = if s.description.is_empty() {
                    &s.ts_signature
                } else {
                    &s.description
                };
                hint_lines.push(format!(
                    "- server=\"{}\", tool=\"{}\": {summary}",
                    s.server_id, s.tool_name
                ));
            }
        }
        hint_lines.push(
            "Call tool_search to inspect available integrations and exact tool signatures."
                .to_owned(),
        );
        return Err(PreparedMcpInvokeError {
            code: "unknown_mcp_server".to_owned(),
            message: hint_lines.join("\n"),
        });
    };

    if server.auth_required {
        return Err(PreparedMcpInvokeError {
            code: "mcp_auth_required".to_owned(),
            message: format!(
                "MCP server \"{}\" requires host-local credentials before its tools can run. Ask the operator to configure credentials via mcp.set_secret.",
                server.server_id
            ),
        });
    }

    let maybe_tool = catalog
        .get_tool(&server.server_id, &tool_name)
        .await
        .map_err(|err| PreparedMcpInvokeError {
            code: "catalog_error".to_owned(),
            message: err,
        })?;

    let Some(tool) = maybe_tool else {
        let server_suggestions = catalog
            .search(
                &tool_name,
                CatalogSearchOptions {
                    server_id: Some(server.server_id.clone()),
                    enabled_server_ids: Some(enabled_ids.clone()),
                    limit: Some(3),
                },
            )
            .await
            .unwrap_or_default();
        let cross_suggestions = if server_suggestions.is_empty() {
            catalog
                .search(
                    &tool_name,
                    CatalogSearchOptions {
                        server_id: None,
                        enabled_server_ids: Some(enabled_ids),
                        limit: Some(3),
                    },
                )
                .await
                .unwrap_or_default()
        } else {
            server_suggestions
        };

        let mut lines = vec![format!(
            "Unknown tool \"{tool_name}\" on MCP server \"{}\".",
            server.server_id
        )];
        if !cross_suggestions.is_empty() {
            lines.push("Did you mean one of these catalog tools?".to_owned());
            for s in cross_suggestions {
                lines.push(format!(
                    "- server=\"{}\", tool=\"{}\": {}",
                    s.server_id, s.tool_name, s.ts_signature
                ));
            }
        } else {
            let available = catalog
                .list_server_tools(&server.server_id, 5)
                .await
                .unwrap_or_default();
            if available.is_empty() {
                lines.push(format!(
                    "Server \"{}\" has 0 synced tools; sync it with mcp.sync first.",
                    server.server_id
                ));
            } else {
                let sample_names: Vec<&str> =
                    available.iter().map(|t| t.tool_name.as_str()).collect();
                lines.push(format!(
                    "Sample tools on \"{}\": {}.",
                    server.server_id,
                    sample_names.join(", ")
                ));
            }
        }
        return Err(PreparedMcpInvokeError {
            code: "unknown_mcp_tool".to_owned(),
            message: lines.join("\n"),
        });
    };

    let inner_args_val = match rec.and_then(|o| o.get("arguments")) {
        None | Some(JsonValue::Null) => JsonValue::Object(JsonObject::new()),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Err(PreparedMcpInvokeError {
                code: "invalid_mcp_arguments".to_owned(),
                message: format!(
                    "Invalid arguments for {}/{}: 'arguments' must be a JSON object.\nExpected signature:\n{}",
                    server.server_id, tool.tool_name, tool.ts_signature
                ),
            });
        }
    };

    let coerced = validate_and_coerce(&tool.tool_name, &tool.input_schema, &inner_args_val, None)
        .map_err(|detail| PreparedMcpInvokeError {
        code: "invalid_mcp_arguments".to_owned(),
        message: format!(
            "Argument validation failed for {}/{}: {detail}\nExpected signature:\n{}",
            server.server_id, tool.tool_name, tool.ts_signature
        ),
    })?;

    let validated_args = match coerced {
        JsonValue::Object(map) => map,
        _ => JsonObject::new(),
    };

    let schema_change_pending = has_unacknowledged_schema_change(server);
    let access_tier = if schema_change_pending || tool.destructive_hint {
        McpInvokeAccessTier::ExplicitPerCall
    } else if tool.read_only_hint {
        McpInvokeAccessTier::ReadOnlyAuto
    } else {
        McpInvokeAccessTier::ServerWrite
    };

    Ok(PreparedMcpInvokeOk {
        server: server.clone(),
        tool,
        validated_args,
        schema_change_pending,
        access_tier,
    })
}

// ─── Static `c1.mcp` Extension (`tool_search` + `mcp_invoke`) ────────────────

pub type GetMcpServersFn =
    Arc<dyn Fn() -> BoxFuture<'static, BTreeMap<String, StoredMcpServerConfig>> + Send + Sync>;
pub type GetTurnTailModulesFn =
    Arc<dyn Fn() -> BoxFuture<'static, BTreeMap<String, TurnTailModuleInput>> + Send + Sync>;
pub type MarkServerAuthRequiredFn =
    Arc<dyn Fn(String, String) -> BoxFuture<'static, ()> + Send + Sync>;
pub type MarkServerOAuthStepUpFn = Arc<
    dyn Fn(String, Option<String>, Option<String>, String) -> BoxFuture<'static, ()> + Send + Sync,
>;
pub type OnOAuthTokenRefreshedFn =
    Arc<dyn Fn(String, Option<u64>, Option<String>) -> BoxFuture<'static, ()> + Send + Sync>;
pub type GetEgressHostsFn = Arc<dyn Fn() -> BoxFuture<'static, Vec<String>> + Send + Sync>;

#[derive(Clone)]
pub struct C1McpExtensionDeps {
    pub project_id: String,
    pub get_epoch: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    pub catalog: McpCatalogStore,
    pub clients: McpClientManager,
    pub secrets: Arc<dyn McpSecretStore>,
    pub oauth_manager: Option<McpOAuthManager>,
    pub get_servers: GetMcpServersFn,
    pub get_modules: GetTurnTailModulesFn,
    pub mark_server_auth_required: Option<MarkServerAuthRequiredFn>,
    pub mark_server_oauth_step_up: Option<MarkServerOAuthStepUpFn>,
    pub on_oauth_token_refreshed: Option<OnOAuthTokenRefreshedFn>,
    pub get_egress_hosts: Option<GetEgressHostsFn>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ModuleToolMatch {
    module_id: String,
    module_name: String,
    tool_name: String,
    description: String,
    kind: String,
}

fn search_module_tools(
    modules: &BTreeMap<String, TurnTailModuleInput>,
    query: &str,
    limit: usize,
) -> Vec<ModuleToolMatch> {
    let trimmed = query.trim().to_lowercase();
    let tokens: Vec<String> = trimmed
        .split(|c: char| !c.is_alphanumeric())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let mut scored: Vec<(u32, ModuleToolMatch)> = Vec::new();
    for m in modules.values() {
        if !m.enabled {
            continue;
        }
        for t in &m.tools {
            if trimmed.is_empty() || trimmed == "*" {
                scored.push((
                    1,
                    ModuleToolMatch {
                        module_id: m.module_id.clone(),
                        module_name: m.name.clone(),
                        tool_name: t.name.clone(),
                        description: t.description.clone(),
                        kind: t.kind.clone(),
                    },
                ));
                continue;
            }
            let haystack =
                format!("{} {} {} {}", m.module_id, m.name, t.name, t.description).to_lowercase();
            let lower_name = t.name.to_lowercase();
            let mut score = 0u32;
            for tok in &tokens {
                if lower_name.contains(tok) {
                    score += 5;
                } else if haystack.contains(tok) {
                    score += 2;
                }
            }
            if score > 0 {
                scored.push((
                    score,
                    ModuleToolMatch {
                        module_id: m.module_id.clone(),
                        module_name: m.name.clone(),
                        tool_name: t.name.clone(),
                        description: t.description.clone(),
                        kind: t.kind.clone(),
                    },
                ));
            }
        }
    }

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.tool_name.cmp(&b.1.tool_name))
    });
    scored.into_iter().take(limit).map(|(_, m)| m).collect()
}

fn format_safety_badge(read_only_hint: bool, destructive_hint: bool) -> &'static str {
    if destructive_hint {
        "destructive (per-call approval)"
    } else if read_only_hint {
        "read-only"
    } else {
        "write (approval-gated)"
    }
}

fn format_compact_stub_line(
    hit: &CatalogToolRecord,
    srv: Option<&StoredMcpServerConfig>,
) -> String {
    let mut flags = vec![format_safety_badge(
        hit.read_only_hint,
        hit.destructive_hint,
    )];
    if srv.is_some_and(has_unacknowledged_schema_change) {
        flags.push("schema_changed: approval required");
    }
    if srv.is_some_and(|s| s.auth_required) {
        flags.push("auth_required");
    }
    let raw_desc = if !hit.description.is_empty() {
        hit.description.as_str()
    } else if !hit.title.is_empty() {
        hit.title.as_str()
    } else {
        "(no description)"
    };
    let clean_desc = raw_desc.split_whitespace().collect::<Vec<_>>().join(" ");
    let summary = if clean_desc.chars().count() > 120 {
        let prefix: String = clean_desc.chars().take(117).collect();
        format!("{prefix}...")
    } else {
        clean_desc
    };
    format!(
        "- {}:{} ({}) — {summary}",
        hit.server_id,
        hit.tool_name,
        flags.join("; ")
    )
}

fn format_full_signature_block(
    hit: &CatalogToolRecord,
    srv: Option<&StoredMcpServerConfig>,
) -> String {
    let mut flags = vec![format_safety_badge(
        hit.read_only_hint,
        hit.destructive_hint,
    )];
    if srv.is_some_and(has_unacknowledged_schema_change) {
        flags.push("schema_changed: approval required");
    }
    if srv.is_some_and(|s| s.auth_required) {
        flags.push("auth_required");
    }
    format!(
        "[{} / {}] ({})\n{}",
        hit.server_id,
        hit.tool_name,
        flags.join("; "),
        hit.ts_signature
    )
}

struct SelectResolution {
    mcp_hits: Vec<CatalogToolRecord>,
    module_hits: Vec<ModuleToolMatch>,
    not_found: Vec<String>,
}

async fn resolve_select_query(
    raw_spec: &str,
    filter_server: Option<&str>,
    enabled_server_ids: &[String],
    modules: &BTreeMap<String, TurnTailModuleInput>,
    catalog: &McpCatalogStore,
    limit: usize,
) -> SelectResolution {
    let enabled_set: BTreeSet<&str> = enabled_server_ids.iter().map(String::as_str).collect();
    let items: Vec<&str> = raw_spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let mut mcp_hits = Vec::new();
    let mut seen_tool_keys = BTreeSet::new();
    let mut module_hits = Vec::new();
    let mut seen_module_keys = BTreeSet::new();
    let mut not_found = Vec::new();

    let mut enabled_modules: Vec<&TurnTailModuleInput> =
        modules.values().filter(|m| m.enabled).collect();
    enabled_modules.sort_by(|a, b| a.module_id.cmp(&b.module_id));

    for item in items {
        if mcp_hits.len() + module_hits.len() >= limit {
            break;
        }

        if item.len() > "module:".len() && item[..7].eq_ignore_ascii_case("module:") {
            if filter_server.is_some() {
                not_found.push(item.to_owned());
                continue;
            }
            let rest = &item[7..];
            if let Some(sep) = rest.find(':')
                && sep > 0
            {
                let mod_id = rest[..sep].trim();
                let tool_name = rest[sep + 1..].trim();
                if let Some(m) = enabled_modules.iter().find(|m| m.module_id == mod_id)
                    && let Some(mt) = m.tools.iter().find(|t| t.name == tool_name)
                {
                    let mk = format!("{}::{}", m.module_id, mt.name);
                    if seen_module_keys.insert(mk) {
                        module_hits.push(ModuleToolMatch {
                            module_id: m.module_id.clone(),
                            module_name: m.name.clone(),
                            tool_name: mt.name.clone(),
                            description: mt.description.clone(),
                            kind: mt.kind.clone(),
                        });
                    }
                    continue;
                }
            }
            not_found.push(item.to_owned());
            continue;
        }

        let parsed_pair: Option<(String, String)> = if let Some(idx) = item.find("::") {
            if idx > 0 {
                Some((
                    item[..idx].trim().to_ascii_lowercase(),
                    item[idx + 2..].trim().to_owned(),
                ))
            } else {
                None
            }
        } else if let Some(idx) = item.find(':') {
            if idx > 0 {
                Some((
                    item[..idx].trim().to_ascii_lowercase(),
                    item[idx + 1..].trim().to_owned(),
                ))
            } else {
                None
            }
        } else if let Some(srv) = filter_server {
            Some((srv.to_owned(), item.to_owned()))
        } else if let Some(idx) = item.find('/') {
            if idx > 0 {
                Some((
                    item[..idx].trim().to_ascii_lowercase(),
                    item[idx + 1..].trim().to_owned(),
                ))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((target_server, target_tool)) = parsed_pair
            && !target_tool.is_empty()
        {
            if let Some(filter_srv) = filter_server
                && target_server != filter_srv
                && enabled_set.contains(filter_srv)
                && let Ok(Some(direct)) = catalog.get_tool(filter_srv, item).await
            {
                if seen_tool_keys.insert(direct.tool_key.clone()) {
                    mcp_hits.push(direct);
                }
                continue;
            }

            if enabled_set.contains(target_server.as_str())
                && (filter_server.is_none() || filter_server == Some(target_server.as_str()))
            {
                let mut found = catalog
                    .get_tool(&target_server, &target_tool)
                    .await
                    .ok()
                    .flatten();
                if found.is_none()
                    && let Some(filter_srv) = filter_server
                    && target_tool != item
                {
                    found = catalog.get_tool(filter_srv, item).await.ok().flatten();
                }
                if let Some(record) = found {
                    if seen_tool_keys.insert(record.tool_key.clone()) {
                        mcp_hits.push(record);
                    }
                } else {
                    not_found.push(item.to_owned());
                }
                continue;
            }
            if filter_server.is_some() {
                not_found.push(item.to_owned());
                continue;
            }
        }

        let mut matched = false;
        if filter_server.is_none() {
            for m in &enabled_modules {
                if let Some(mt) = m.tools.iter().find(|t| t.name == item) {
                    let mk = format!("{}::{}", m.module_id, mt.name);
                    if seen_module_keys.insert(mk) {
                        module_hits.push(ModuleToolMatch {
                            module_id: m.module_id.clone(),
                            module_name: m.name.clone(),
                            tool_name: mt.name.clone(),
                            description: mt.description.clone(),
                            kind: mt.kind.clone(),
                        });
                    }
                    matched = true;
                }
            }
        }

        let allowed_servers: Vec<String> = match filter_server {
            Some(srv) if enabled_set.contains(srv) => vec![srv.to_owned()],
            Some(_) => Vec::new(),
            None => enabled_server_ids.to_vec(),
        };
        let remaining = limit
            .saturating_sub(mcp_hits.len() + module_hits.len())
            .max(1);
        let exact_matches = catalog
            .find_tools_by_name(item, &allowed_servers, remaining)
            .await
            .unwrap_or_default();
        for hit in exact_matches {
            if mcp_hits.len() + module_hits.len() >= limit {
                break;
            }
            if seen_tool_keys.insert(hit.tool_key.clone()) {
                mcp_hits.push(hit);
            }
            matched = true;
        }
        if !matched {
            not_found.push(item.to_owned());
        }
    }

    SelectResolution {
        mcp_hits,
        module_hits,
        not_found,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolSearchCallArgs {
    query: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    include_schema: Option<bool>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpInvokeCallArgs {
    server: String,
    tool: String,
    #[serde(default)]
    arguments: Option<JsonValue>,
}

fn error_result_with_diagnostic(code: &str, message: String) -> ToolExecutionResult {
    let mut res = ToolExecutionResult::error_text(message.clone());
    res.diagnostics = Some(vec![ToolDiagnostic {
        level: "error".to_owned(),
        message,
        data: Some(serde_json::json!({ "code": code })),
    }]);
    res
}

/// Static `c1.mcp` built-in extension exposing ONLY `tool_search` and `mcp_invoke`
/// with zero `PromptSection`s so the static tool schema prefix never mutates across MCP syncs.
pub fn create_c1_mcp_extension(deps: C1McpExtensionDeps) -> Extension {
    let tool_search_schema = obj([
        (
            "query",
            req(str_desc(
                "Keyword or natural-language search, \"\" to list enabled servers, \"*\" to browse tools, or \"select:server:tool1,server:tool2\" for exact batch lookup.",
            )),
        ),
        (
            "server",
            opt(str_desc(
                "Optional MCP serverId to filter results to one integration",
            )),
        ),
        (
            "includeSchema",
            opt(bool_desc(
                "Whether to include full TypeScript parameter signatures (default true). Set false to browse compact 1-line stubs before pulling full schemas.",
            )),
        ),
        (
            "limit",
            opt(int_with(NumberOptions {
                description: Some(
                    "Maximum number of matches to return (default 8, max 25)".to_owned(),
                ),
                minimum: Some(1.0),
                maximum: Some(25.0),
                ..NumberOptions::default()
            })),
        ),
    ]);

    let deps_for_search = deps.clone();
    let mut tool_search = define_tool(
        "tool_search",
        "Discover tools from connected external services, integrations, and project extensions. ALWAYS call tool_search first before concluding you lack a capability, asking the user to perform an external action manually, or falling back to curl/shell workarounds.",
        tool_search_schema,
        move |args: ToolSearchCallArgs, _ctx: ToolExecuteContext| {
            let deps = deps_for_search.clone();
            async move {
                let servers = (deps.get_servers)().await;
                let modules = (deps.get_modules)().await;

                let mut enabled_servers: Vec<&StoredMcpServerConfig> =
                    servers.values().filter(|s| s.enabled).collect();
                enabled_servers.sort_by(|a, b| a.server_id.cmp(&b.server_id));
                let enabled_server_ids: Vec<String> = enabled_servers
                    .iter()
                    .map(|s| s.server_id.clone())
                    .collect();

                let trimmed_query = args.query.trim();
                let filter_server = args
                    .server
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let include_schema = args.include_schema.unwrap_or(true);
                let is_select =
                    trimmed_query.len() >= 7 && trimmed_query[..7].eq_ignore_ascii_case("select:");
                let limit = match args.limit {
                    Some(n) => n.clamp(1, 25),
                    None if is_select => 25,
                    None => 8,
                };

                // Mode 1: query == "" with no server filter -> list enabled servers cleanly.
                if trimmed_query.is_empty() && filter_server.is_none() {
                    let module_hits = search_module_tools(&modules, "", limit.min(12));
                    let server_entries: Vec<JsonValue> = enabled_servers
                        .iter()
                        .map(|s| {
                            serde_json::json!({
                                "server": s.server_id,
                                "name": s.name,
                                "transport": s.transport.as_str(),
                                "toolCount": s.tool_count,
                                "authRequired": s.auth_required,
                                "schemaChangePending": has_unacknowledged_schema_change(s),
                            })
                        })
                        .collect();

                    let mut lines = Vec::new();
                    if enabled_servers.is_empty() {
                        lines.push(
                            "No external MCP integrations are currently enabled in this project."
                                .to_owned(),
                        );
                    } else {
                        lines.push(format!("Enabled MCP servers ({}):", enabled_servers.len()));
                        for s in &enabled_servers {
                            let mut meta = vec![
                                s.transport.as_str().to_owned(),
                                format!("{} tool(s)", s.tool_count),
                            ];
                            if s.auth_required {
                                meta.push("auth_required".to_owned());
                            }
                            if has_unacknowledged_schema_change(s) {
                                meta.push("schema_changed".to_owned());
                            }
                            let label = if !s.name.is_empty() && s.name != s.server_id {
                                format!("{} ({})", s.server_id, s.name)
                            } else {
                                s.server_id.clone()
                            };
                            lines.push(format!("- {label} [{}]", meta.join(", ")));
                        }
                        lines.push(
                            "Tip: call tool_search({ query: \"\", server: \"<serverId>\", includeSchema: false }) to browse a server, search by keyword, or load exact schemas with query=\"select:server:tool1,server:tool2\"."
                                .to_owned(),
                        );
                    }
                    if !module_hits.is_empty() {
                        lines.push(String::new());
                        lines.push(format!(
                            "Active project module tool(s) ({}):",
                            module_hits.len()
                        ));
                        for m in &module_hits {
                            lines.push(format!(
                                "- module:{}:{} ({}) — {}",
                                m.module_id, m.tool_name, m.kind, m.description
                            ));
                        }
                    }

                    let details = serde_json::json!({
                        "query": args.query,
                        "mode": "servers",
                        "includeSchema": include_schema,
                        "matches": [],
                        "moduleMatches": module_hits,
                        "servers": server_entries,
                        "enabledServerCount": enabled_servers.len(),
                    });
                    return Ok(ToolExecutionResult::text(lines.join("\n")).with_details(details));
                }

                let (mode, mcp_hits, module_hits, not_found) = if is_select {
                    let resolved = resolve_select_query(
                        &trimmed_query[7..],
                        filter_server.as_deref(),
                        &enabled_server_ids,
                        &modules,
                        &deps.catalog,
                        limit,
                    )
                    .await;
                    (
                        "select",
                        resolved.mcp_hits,
                        resolved.module_hits,
                        Some(resolved.not_found),
                    )
                } else if trimmed_query.is_empty() || trimmed_query == "*" {
                    let hits = deps
                        .catalog
                        .search(
                            "*",
                            CatalogSearchOptions {
                                server_id: filter_server.clone(),
                                enabled_server_ids: Some(enabled_server_ids.clone()),
                                limit: Some(limit),
                            },
                        )
                        .await
                        .unwrap_or_default();
                    let mod_hits = if filter_server.is_some() {
                        Vec::new()
                    } else {
                        search_module_tools(&modules, "*", limit.min(6))
                    };
                    ("browse", hits, mod_hits, None)
                } else {
                    let hits = deps
                        .catalog
                        .search(
                            trimmed_query,
                            CatalogSearchOptions {
                                server_id: filter_server.clone(),
                                enabled_server_ids: Some(enabled_server_ids.clone()),
                                limit: Some(limit),
                            },
                        )
                        .await
                        .unwrap_or_default();
                    let mod_hits = if filter_server.is_some() {
                        Vec::new()
                    } else {
                        search_module_tools(&modules, trimmed_query, limit.min(6))
                    };
                    ("search", hits, mod_hits, None)
                };

                if mcp_hits.is_empty() && module_hits.is_empty() {
                    let mut lines = vec![if mode == "select" {
                        format!("No enabled tools matched \"{}\".", args.query)
                    } else {
                        format!("No catalog tools matched \"{}\".", args.query)
                    }];
                    if let Some(ref srv) = filter_server
                        && !enabled_server_ids.iter().any(|e| e == srv)
                    {
                        lines.push(format!(
                            "Server \"{srv}\" is not enabled (or does not exist)."
                        ));
                    }
                    if let Some(ref nf) = not_found
                        && !nf.is_empty()
                    {
                        lines.push(format!("Not found or disabled: {}.", nf.join(", ")));
                    }
                    if enabled_servers.is_empty() {
                        lines.push(
                            "No external MCP integrations are currently enabled in this project."
                                .to_owned(),
                        );
                    } else if enabled_servers.len() <= MCP_INTEGRATIONS_HINT_CAP {
                        let summary: Vec<String> = enabled_servers
                            .iter()
                            .map(|s| {
                                format!(
                                    "{} ({} tools{})",
                                    s.server_id,
                                    s.tool_count,
                                    if s.auth_required {
                                        ", auth_required"
                                    } else {
                                        ""
                                    }
                                )
                            })
                            .collect();
                        lines.push(format!(
                            "Enabled MCP servers ({}): {}.",
                            enabled_servers.len(),
                            summary.join(", ")
                        ));
                        lines.push(
                            "Try broader keywords, query=\"\" to list servers, or query=\"*\" to browse tools."
                                .to_owned(),
                        );
                    } else {
                        lines.push(format!(
                            "{} MCP servers are enabled. Try broader keywords or filter by a specific server.",
                            enabled_servers.len()
                        ));
                    }

                    let mut details_obj = serde_json::json!({
                        "query": args.query,
                        "mode": mode,
                        "includeSchema": include_schema,
                        "matches": [],
                        "moduleMatches": [],
                        "enabledServerCount": enabled_servers.len(),
                    });
                    if let Some(nf) = not_found
                        && !nf.is_empty()
                        && let Some(map) = details_obj.as_object_mut()
                    {
                        map.insert("notFound".to_owned(), serde_json::json!(nf));
                    }
                    return Ok(
                        ToolExecutionResult::text(lines.join("\n")).with_details(details_obj)
                    );
                }

                let mut sections = Vec::new();
                if !mcp_hits.is_empty() {
                    let header = if include_schema {
                        format!(
                            "Found {} MCP tool(s) (call via mcp_invoke({{ server, tool, arguments }})):",
                            mcp_hits.len()
                        )
                    } else {
                        format!(
                            "Found {} MCP tool(s) (compact stubs; call tool_search({{ query: \"select:server:tool1,server:tool2\" }}) for full schemas):",
                            mcp_hits.len()
                        )
                    };
                    sections.push(header);
                    for hit in &mcp_hits {
                        let srv = servers.get(&hit.server_id);
                        sections.push(if include_schema {
                            format_full_signature_block(hit, srv)
                        } else {
                            format_compact_stub_line(hit, srv)
                        });
                    }
                }
                if !module_hits.is_empty() {
                    sections.push(format!(
                        "Found {} active project module tool(s) (callable directly by tool name):",
                        module_hits.len()
                    ));
                    for m in &module_hits {
                        sections.push(format!(
                            "[module:{} / {}] ({}): {}",
                            m.module_id, m.tool_name, m.kind, m.description
                        ));
                    }
                }
                if let Some(ref nf) = not_found
                    && !nf.is_empty()
                {
                    sections.push(format!(
                        "Not found (or server disabled): {}.",
                        nf.join(", ")
                    ));
                }

                let match_entries: Vec<JsonValue> = mcp_hits
                    .iter()
                    .map(|hit| {
                        let mut map = JsonObject::new();
                        map.insert(
                            "server".to_owned(),
                            JsonValue::String(hit.server_id.clone()),
                        );
                        map.insert(
                            "serverName".to_owned(),
                            JsonValue::String(hit.server_name.clone()),
                        );
                        map.insert("tool".to_owned(), JsonValue::String(hit.tool_name.clone()));
                        map.insert(
                            "description".to_owned(),
                            JsonValue::String(hit.description.clone()),
                        );
                        map.insert(
                            "readOnlyHint".to_owned(),
                            JsonValue::Bool(hit.read_only_hint),
                        );
                        map.insert(
                            "destructiveHint".to_owned(),
                            JsonValue::Bool(hit.destructive_hint),
                        );
                        map.insert(
                            "idempotentHint".to_owned(),
                            JsonValue::Bool(hit.idempotent_hint),
                        );
                        if include_schema {
                            map.insert(
                                "tsSignature".to_owned(),
                                JsonValue::String(hit.ts_signature.clone()),
                            );
                        }
                        JsonValue::Object(map)
                    })
                    .collect();

                let mut details_obj = serde_json::json!({
                    "query": args.query,
                    "mode": mode,
                    "includeSchema": include_schema,
                    "matches": match_entries,
                    "moduleMatches": module_hits,
                    "enabledServerCount": enabled_servers.len(),
                });
                if let Some(nf) = not_found
                    && !nf.is_empty()
                    && let Some(map) = details_obj.as_object_mut()
                {
                    map.insert("notFound".to_owned(), serde_json::json!(nf));
                }

                Ok(ToolExecutionResult::text(sections.join("\n\n")).with_details(details_obj))
            }
        },
    );
    tool_search.replay = ToolReplayPolicy::Safe;

    let mcp_invoke_schema = obj([
        (
            "server",
            req(str_desc("Connected MCP serverId from tool_search")),
        ),
        (
            "tool",
            req(str_desc("Exact MCP tool name from tool_search")),
        ),
        ("arguments", opt(map_schema(unknown_schema()))),
    ]);

    let deps_for_invoke = deps;
    let mut mcp_invoke = define_tool(
        "mcp_invoke",
        "Invoke a tool exposed by a connected MCP server discovered via tool_search. Arguments are validated against the tool's JSON Schema before execution, and write/destructive operations are gated by C1's operator approval boundary.",
        mcp_invoke_schema,
        move |args: McpInvokeCallArgs, _ctx: ToolExecuteContext| {
            let deps = deps_for_invoke.clone();
            async move {
                let servers = (deps.get_servers)().await;
                let mut raw_obj = JsonObject::new();
                raw_obj.insert("server".to_owned(), JsonValue::String(args.server));
                raw_obj.insert("tool".to_owned(), JsonValue::String(args.tool));
                if let Some(inner) = args.arguments {
                    raw_obj.insert("arguments".to_owned(), inner);
                }
                let raw_val = JsonValue::Object(raw_obj);

                let prepared =
                    match validate_and_prepare_mcp_invoke_call(&raw_val, &servers, &deps.catalog)
                        .await
                    {
                        Ok(ok) => ok,
                        Err(err) => {
                            return Ok(error_result_with_diagnostic(&err.code, err.message));
                        }
                    };

                let mut secret_bundle = if prepared.server.auth_mode == McpAuthMode::OAuth {
                    if let Some(ref oauth_mgr) = deps.oauth_manager {
                        match oauth_mgr
                            .ensure_valid_bundle(
                                &deps.project_id,
                                &prepared.server.server_id,
                                prepared.server.allow_private_network,
                                None,
                            )
                            .await
                        {
                            Ok(outcome) => {
                                if outcome.refreshed
                                    && let Some(ref on_refreshed) = deps.on_oauth_token_refreshed
                                {
                                    on_refreshed(
                                        prepared.server.server_id.clone(),
                                        outcome.expires_at_ms,
                                        outcome.scope.clone(),
                                    )
                                    .await;
                                }
                                Some(outcome.bundle)
                            }
                            Err(McpOAuthRefreshError::AuthRequired(msg)) => {
                                if let Some(ref mark_fn) = deps.mark_server_auth_required {
                                    mark_fn(prepared.server.server_id.clone(), msg.clone()).await;
                                }
                                return Ok(error_result_with_diagnostic("mcp_auth_required", msg));
                            }
                            Err(McpOAuthRefreshError::Transient(msg)) => {
                                return Ok(error_result_with_diagnostic(
                                    "mcp_oauth_refresh_failed",
                                    msg,
                                ));
                            }
                        }
                    } else {
                        match deps
                            .secrets
                            .get_secret(&deps.project_id, &prepared.server.server_id)
                            .await
                        {
                            Ok(b) => b,
                            Err(err) => {
                                return Ok(error_result_with_diagnostic(
                                    "mcp_secret_error",
                                    format!(
                                        "Failed reading host-local secret for MCP server \"{}\": {err}",
                                        prepared.server.server_id
                                    ),
                                ));
                            }
                        }
                    }
                } else {
                    match deps
                        .secrets
                        .get_secret(&deps.project_id, &prepared.server.server_id)
                        .await
                    {
                        Ok(b) => b,
                        Err(err) => {
                            return Ok(error_result_with_diagnostic(
                                "mcp_secret_error",
                                format!(
                                    "Failed reading host-local secret for MCP server \"{}\": {err}",
                                    prepared.server.server_id
                                ),
                            ));
                        }
                    }
                };

                if prepared.server.auth_mode == McpAuthMode::OAuth
                    && !secret_bundle
                        .as_ref()
                        .and_then(|b| b.oauth.as_ref())
                        .is_some_and(|o| o.has_access_token())
                {
                    let msg = format!(
                        "MCP server \"{}\" requires OAuth 2.1 authorization on this Core host",
                        prepared.server.server_id
                    );
                    if let Some(ref mark_fn) = deps.mark_server_auth_required {
                        mark_fn(prepared.server.server_id.clone(), msg.clone()).await;
                    }
                    return Ok(error_result_with_diagnostic("mcp_auth_required", msg));
                }

                if prepared.server.has_secret && secret_bundle.is_none() {
                    if let Some(ref mark_fn) = deps.mark_server_auth_required {
                        mark_fn(
                            prepared.server.server_id.clone(),
                            "Host-local MCP credentials are missing on this Core host".to_owned(),
                        )
                        .await;
                    }
                    return Ok(error_result_with_diagnostic(
                        "mcp_auth_required",
                        format!(
                            "MCP server \"{}\" has no host-local credentials on this Core. Ask the operator to set credentials via mcp.set_secret.",
                            prepared.server.server_id
                        ),
                    ));
                }

                let epoch = deps.get_epoch.as_ref().map(|f| f()).unwrap_or(1);
                let egress_hosts = match deps.get_egress_hosts {
                    Some(ref fetch) => fetch().await,
                    None => Vec::new(),
                };
                let connect_cfg = mcp_server_to_connect_config_with_egress(
                    &deps.project_id,
                    epoch,
                    &prepared.server,
                    egress_hosts,
                );

                let args_val = JsonValue::Object(prepared.validated_args.clone());
                let mut call_outcome = deps
                    .clients
                    .call_tool(
                        connect_cfg.clone(),
                        secret_bundle.clone(),
                        &prepared.tool.tool_name,
                        args_val.clone(),
                        None,
                    )
                    .await;

                // On HTTP 401 for OAuth servers, attempt one serialized refresh and retry once.
                if let Err(ref first_err) = call_outcome
                    && first_err.is_http_401()
                    && prepared.server.auth_mode == McpAuthMode::OAuth
                    && let Some(ref oauth_mgr) = deps.oauth_manager
                {
                    let failed_token = secret_bundle
                        .as_ref()
                        .and_then(|b| b.oauth.as_ref())
                        .and_then(|o| o.access_token.clone());
                    match oauth_mgr
                        .ensure_valid_bundle(
                            &deps.project_id,
                            &prepared.server.server_id,
                            prepared.server.allow_private_network,
                            failed_token,
                        )
                        .await
                    {
                        Ok(refreshed) => {
                            if refreshed.refreshed
                                && let Some(ref on_refreshed) = deps.on_oauth_token_refreshed
                            {
                                on_refreshed(
                                    prepared.server.server_id.clone(),
                                    refreshed.expires_at_ms,
                                    refreshed.scope.clone(),
                                )
                                .await;
                            }
                            secret_bundle = Some(refreshed.bundle);
                            call_outcome = deps
                                .clients
                                .call_tool(
                                    connect_cfg,
                                    secret_bundle,
                                    &prepared.tool.tool_name,
                                    args_val,
                                    None,
                                )
                                .await;
                        }
                        Err(McpOAuthRefreshError::AuthRequired(msg)) => {
                            let rm_url = first_err
                                .www_authenticate()
                                .and_then(|c| c.resource_metadata.clone());
                            if let Some(ref mark_fn) = deps.mark_server_auth_required {
                                mark_fn(prepared.server.server_id.clone(), msg.clone()).await;
                            }
                            if rm_url.is_some()
                                && let Some(ref step_up_fn) = deps.mark_server_oauth_step_up
                            {
                                step_up_fn(
                                    prepared.server.server_id.clone(),
                                    None,
                                    rm_url,
                                    msg.clone(),
                                )
                                .await;
                            }
                            return Ok(error_result_with_diagnostic("mcp_auth_required", msg));
                        }
                        Err(McpOAuthRefreshError::Transient(_)) => {}
                    }
                }

                match call_outcome {
                    Ok(call_res) => {
                        let mut text_parts = Vec::new();
                        for item in &call_res.content {
                            match item {
                                McpContentItem::Text { text } => {
                                    text_parts.push(text.clone());
                                }
                                McpContentItem::Resource { resource } => {
                                    if let Some(ref text) = resource.text {
                                        text_parts
                                            .push(format!("[resource:{}]\n{text}", resource.uri));
                                    } else {
                                        let mime =
                                            resource.mime_type.as_deref().unwrap_or("binary");
                                        text_parts
                                            .push(format!("[resource:{} ({mime})]", resource.uri));
                                    }
                                }
                                McpContentItem::ResourceLink { uri, name, .. } => {
                                    if let Some(n) = name.as_deref().filter(|s| !s.is_empty()) {
                                        text_parts.push(format!("[resource_link:{uri} ({n})]"));
                                    } else {
                                        text_parts.push(format!("[resource_link:{uri}]"));
                                    }
                                }
                                McpContentItem::Image { mime_type, .. } => {
                                    text_parts.push(format!("[image:{mime_type}]"));
                                }
                                McpContentItem::Audio { mime_type, .. } => {
                                    text_parts.push(format!("[audio:{mime_type}]"));
                                }
                                McpContentItem::Unknown => {}
                            }
                        }
                        if text_parts.is_empty()
                            && let Some(ref sc) = call_res.structured_content
                            && let Ok(pretty) = serde_json::to_string_pretty(sc)
                        {
                            text_parts.push(pretty);
                        }
                        let joined = text_parts.join("\n");
                        let raw_text = if joined.trim().is_empty() {
                            "(empty MCP tool output)"
                        } else {
                            joined.trim()
                        };
                        let bounded = bound_mcp_output_text(raw_text);

                        let mut display_text = bounded.text;
                        let mut violation_diags: Vec<ToolDiagnostic> = Vec::new();
                        if !call_res.capability_violations.is_empty() {
                            let level = if call_res.is_error { "error" } else { "warning" };
                            for v in &call_res.capability_violations {
                                let line = format_mcp_capability_denied_line(v);
                                if !display_text.contains(&line) {
                                    if !display_text.is_empty() {
                                        display_text.push('\n');
                                    }
                                    display_text.push_str(&line);
                                }
                                violation_diags.push(ToolDiagnostic {
                                    level: level.to_owned(),
                                    message: format!(
                                        "[capability_denied:{}] {} — {}",
                                        v.kind.as_str(),
                                        v.target,
                                        v.reason
                                    ),
                                    data: serde_json::to_value(v).ok(),
                                });
                            }
                        }

                        if call_res.is_error {
                            let snippet: String = display_text.chars().take(400).collect();
                            let mut err_res = ToolExecutionResult::error_text(display_text);
                            if !call_res.capability_violations.is_empty() {
                                err_res.details = Some(serde_json::json!({
                                    "server": prepared.server.server_id,
                                    "tool": prepared.tool.tool_name,
                                    "capabilityViolations": call_res.capability_violations,
                                }));
                            }
                            let mut diags = vec![ToolDiagnostic {
                                level: "error".to_owned(),
                                message: format!(
                                    "MCP tool {}/{} returned an error: {snippet}",
                                    prepared.server.server_id, prepared.tool.tool_name
                                ),
                                data: Some(serde_json::json!({
                                    "code": if call_res.capability_violations.is_empty() {
                                        "mcp_tool_error"
                                    } else {
                                        "capability_denied"
                                    }
                                })),
                            }];
                            diags.extend(violation_diags);
                            err_res.diagnostics = Some(diags);
                            return Ok(err_res);
                        }

                        let mut details_map = JsonObject::new();
                        details_map.insert(
                            "server".to_owned(),
                            JsonValue::String(prepared.server.server_id),
                        );
                        details_map.insert(
                            "tool".to_owned(),
                            JsonValue::String(prepared.tool.tool_name),
                        );
                        details_map
                            .insert("text".to_owned(), JsonValue::String(display_text.clone()));
                        details_map
                            .insert("truncated".to_owned(), JsonValue::Bool(bounded.truncated));
                        if !call_res.capability_violations.is_empty()
                            && let Ok(val) = serde_json::to_value(&call_res.capability_violations)
                        {
                            details_map.insert("capabilityViolations".to_owned(), val);
                        }
                        if let Some(sc) = call_res.structured_content {
                            details_map.insert("structuredContent".to_owned(), sc);
                        }

                        let mut ok_res = ToolExecutionResult::text(display_text)
                            .with_details(JsonValue::Object(details_map));
                        if !violation_diags.is_empty() {
                            ok_res.diagnostics = Some(violation_diags);
                        }
                        Ok(ok_res)
                    }
                    Err(McpClientError::CapabilityDenied { violations, detail }) => {
                        let summary_lines: Vec<String> = violations
                            .iter()
                            .map(format_mcp_capability_denied_line)
                            .collect();
                        let mut message = summary_lines.join("\n");
                        if !detail.is_empty() && !message.contains(&detail) {
                            if !message.is_empty() {
                                message.push('\n');
                            }
                            message.push_str(&detail);
                        }
                        let diags: Vec<ToolDiagnostic> = violations
                            .iter()
                            .map(|v| ToolDiagnostic {
                                level: "error".to_owned(),
                                message: format!(
                                    "[capability_denied:{}] {} — {}",
                                    v.kind.as_str(),
                                    v.target,
                                    v.reason
                                ),
                                data: serde_json::to_value(v).ok(),
                            })
                            .collect();
                        let mut err_res = ToolExecutionResult::error_text(message);
                        err_res.details = Some(serde_json::json!({
                            "server": prepared.server.server_id,
                            "tool": prepared.tool.tool_name,
                            "capabilityViolations": violations,
                        }));
                        err_res.diagnostics = Some(diags);
                        Ok(err_res)
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        if let Some(req_scope) = err.insufficient_scope() {
                            let scope_owned = req_scope.map(ToOwned::to_owned);
                            let rm_url = err
                                .www_authenticate()
                                .and_then(|c| c.resource_metadata.clone());
                            let detail = match scope_owned.as_deref() {
                                Some(sc) => format!(
                                    "Additional OAuth scope required ({sc}); reconnect OAuth to grant step-up scope"
                                ),
                                None => {
                                    "Additional OAuth scope required (insufficient_scope); reconnect OAuth"
                                        .to_owned()
                                }
                            };
                            if let Some(ref step_up_fn) = deps.mark_server_oauth_step_up {
                                step_up_fn(
                                    prepared.server.server_id.clone(),
                                    scope_owned,
                                    rm_url,
                                    detail.clone(),
                                )
                                .await;
                            } else if let Some(ref mark_fn) = deps.mark_server_auth_required {
                                mark_fn(prepared.server.server_id.clone(), detail.clone()).await;
                            }
                            return Ok(error_result_with_diagnostic(
                                "mcp_insufficient_scope",
                                format!(
                                    "MCP server \"{}\" requires elevated OAuth scope: {detail}",
                                    prepared.server.server_id
                                ),
                            ));
                        }
                        if is_mcp_auth_error(&err) {
                            let rm_url = err
                                .www_authenticate()
                                .and_then(|c| c.resource_metadata.clone());
                            if let Some(ref step_up_fn) = deps.mark_server_oauth_step_up {
                                step_up_fn(
                                    prepared.server.server_id.clone(),
                                    None,
                                    rm_url,
                                    msg.clone(),
                                )
                                .await;
                            } else if let Some(ref mark_fn) = deps.mark_server_auth_required {
                                mark_fn(prepared.server.server_id.clone(), msg.clone()).await;
                            }
                            return Ok(error_result_with_diagnostic(
                                "mcp_auth_required",
                                format!(
                                    "Authentication failed for MCP server \"{}\": {msg}",
                                    prepared.server.server_id
                                ),
                            ));
                        }
                        Ok(error_result_with_diagnostic(
                            "mcp_invoke_failed",
                            format!(
                                "MCP tool {}/{} failed: {msg}",
                                prepared.server.server_id, prepared.tool.tool_name
                            ),
                        ))
                    }
                }
            }
        },
    );
    mcp_invoke.replay = ToolReplayPolicy::Unsafe;

    let mut ext = define_extension(MCP_EXTENSION_NAME);
    ext.docs = vec![C1McpServersDoc::spec(), C1TurnTailStateDoc::spec()];
    ext.tools = vec![tool_search, mcp_invoke];
    ext
}
