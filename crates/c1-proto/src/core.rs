use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub use crate::exec::{CapabilityDenied, CapabilityKind};

pub const PROTOCOL_VERSION: &str = "c1.proto/1";

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthPosture {
    #[default]
    None,
    StaticSecret,
    #[serde(rename = "oauth")]
    OAuth,
}

impl AuthPosture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::StaticSecret => "static_secret",
            Self::OAuth => "oauth",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialStatusEntry {
    pub provider_id: String,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_type: Option<String>,
    #[serde(default)]
    pub auth_posture: AuthPosture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_updated_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_available_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_api_key: Option<bool>,
    #[serde(
        default,
        rename = "supportsOAuth",
        skip_serializing_if = "Option::is_none"
    )]
    pub supports_oauth: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingQuestionView {
    pub question_id: String,
    pub call_id: String,
    pub task_id: String,
    pub prompt: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub allow_free_text: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorPreferenceView {
    pub key: String,
    pub label: String,
    pub value: String,
    pub category: String,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryItemView {
    pub project_id: String,
    pub project_name: String,
    pub owner_id: String,
    pub owner_socket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_title: Option<String>,
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthFlowView {
    pub flow_id: String,
    pub provider_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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
    #[serde(default)]
    pub tier: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(default)]
    pub allow_sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_reason: Option<String>,
    #[serde(default)]
    pub can_grant_epoch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_scope_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_denied: Option<CapabilityDenied>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRuleView {
    pub rule_id: String,
    pub scope_kind: String,
    pub epoch: u64,
    pub executor_id: String,
    pub executor_generation: String,
    pub workspace_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_catalog_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_pack: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_hosts: Vec<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgressPackView {
    pub pack_id: String,
    pub name: String,
    #[serde(default)]
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedEgressView {
    pub violation_id: String,
    pub kind: CapabilityKind,
    pub target: String,
    pub reason: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_grant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_pack: Option<String>,
    #[serde(default)]
    pub can_allow: bool,
    pub epoch: u64,
    pub created_at_ms: u64,
}

pub struct CuratedEgressPackDef {
    pub pack_id: &'static str,
    pub name: &'static str,
    pub hosts: &'static [&'static str],
}

pub const CURATED_EGRESS_PACKS: &[CuratedEgressPackDef] = &[
    CuratedEgressPackDef {
        pack_id: "rust",
        name: "Rust / Cargo",
        hosts: &[
            "crates.io",
            "static.crates.io",
            "index.crates.io",
            "static.rust-lang.org",
            "releases.rs",
        ],
    },
    CuratedEgressPackDef {
        pack_id: "node",
        name: "Node / npm",
        hosts: &["registry.npmjs.org", "registry.yarnpkg.com"],
    },
    CuratedEgressPackDef {
        pack_id: "python",
        name: "Python / PyPI",
        hosts: &["pypi.org", "files.pythonhosted.org"],
    },
    CuratedEgressPackDef {
        pack_id: "github",
        name: "GitHub",
        hosts: &[
            "github.com",
            "api.github.com",
            "raw.githubusercontent.com",
            "objects.githubusercontent.com",
            "codeload.github.com",
        ],
    },
    CuratedEgressPackDef {
        pack_id: "go",
        name: "Go Modules",
        hosts: &[
            "proxy.golang.org",
            "sum.golang.org",
            "storage.googleapis.com",
        ],
    },
];

pub fn curated_egress_pack_views() -> Vec<EgressPackView> {
    CURATED_EGRESS_PACKS
        .iter()
        .map(|p| EgressPackView {
            pack_id: p.pack_id.to_owned(),
            name: p.name.to_owned(),
            hosts: p.hosts.iter().map(|h| (*h).to_owned()).collect(),
        })
        .collect()
}

pub fn find_curated_egress_pack(pack_id: &str) -> Option<&'static CuratedEgressPackDef> {
    let norm = pack_id.trim().to_ascii_lowercase();
    CURATED_EGRESS_PACKS.iter().find(|p| p.pack_id == norm)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressIpClass {
    PublicGlobal,
    PrivateOrLoopback,
    AlwaysBlockedMetadataOrSpecial,
}

fn classify_egress_ipv4(v4: std::net::Ipv4Addr) -> EgressIpClass {
    let [a, b, c, d] = v4.octets();
    // Cloud metadata (AWS/GCP/Azure 169.254.0.0/16, Alibaba 100.100.100.200),
    // unspecified (0.0.0.0/8), IETF/TEST-NET (192.0.0.0/24, 192.0.2.0/24, 198.51.100.0/24,
    // 203.0.113.0/24), benchmarking (198.18.0.0/15), multicast/reserved/broadcast (224.0.0.0/4+).
    if a == 0
        || (a == 169 && b == 254)
        || (a == 100 && b == 100 && c == 100 && d == 200)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 224
    {
        return EgressIpClass::AlwaysBlockedMetadataOrSpecial;
    }
    // Loopback (127.0.0.0/8), RFC1918 (10/8, 172.16/12, 192.168/16), CGNAT (100.64.0.0/10).
    if v4.is_loopback()
        || v4.is_private()
        || (a == 100 && (b & 0b1100_0000) == 64)
    {
        return EgressIpClass::PrivateOrLoopback;
    }
    EgressIpClass::PublicGlobal
}

pub fn classify_egress_ip(ip: std::net::IpAddr) -> EgressIpClass {
    match ip {
        std::net::IpAddr::V4(v4) => classify_egress_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return classify_egress_ipv4(mapped_v4);
            }
            let seg = v6.segments();
            // AWS EC2 IPv6 IMDS (`fd00:ec2::254`), unspecified (`::`), multicast (`ff00::/8`),
            // link-local (`fe80::/10`), deprecated site-local (`fec0::/10`),
            // NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), SIIT (`::ffff:0:0:0/96`),
            // 6to4 (`2002::/16`), Teredo (`2001::/32`), benchmarking (`2001:2::/48`),
            // documentation (`2001:db8::/32`), discard-only (`100::/64`),
            // deprecated IPv4-compatible (`::/96` other than `::` / `::1`).
            let is_aws_imds = seg[0] == 0xfd00
                && seg[1] == 0x0ec2
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
                && seg[6] == 0
                && seg[7] == 0x0254;
            let is_ipv4_compat = !v6.is_loopback()
                && !v6.is_unspecified()
                && seg[0..6] == [0, 0, 0, 0, 0, 0];
            let is_siit = seg[0..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0;
            if is_aws_imds
                || is_ipv4_compat
                || is_siit
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] & 0xffc0) == 0xfec0
                || (seg[0] == 0x0064 && seg[1] == 0xff9b)
                || seg[0] == 0x2002
                || (seg[0] == 0x2001 && seg[1] == 0x0000)
                || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0)
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
            {
                return EgressIpClass::AlwaysBlockedMetadataOrSpecial;
            }
            if v6.is_loopback() || (seg[0] & 0xfe00) == 0xfc00 {
                return EgressIpClass::PrivateOrLoopback;
            }
            EgressIpClass::PublicGlobal
        }
    }
}

pub fn parse_legacy_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    let mut parts = [0u64; 4];
    let mut count = 0usize;
    for raw_part in host.split('.') {
        if raw_part.is_empty() || count >= 4 {
            return None;
        }
        let val = if let Some(hex) = raw_part
            .strip_prefix("0x")
            .or_else(|| raw_part.strip_prefix("0X"))
        {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if raw_part.len() > 1 && raw_part.starts_with('0') {
            if !raw_part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                return None;
            }
            u64::from_str_radix(raw_part, 8).ok()?
        } else {
            if !raw_part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            raw_part.parse::<u64>().ok()?
        };
        parts[count] = val;
        count += 1;
    }
    match count {
        1 => u32::try_from(parts[0]).ok().map(std::net::Ipv4Addr::from),
        2 => {
            if parts[0] > 255 || parts[1] > 0x00ff_ffff {
                return None;
            }
            Some(std::net::Ipv4Addr::from(
                ((parts[0] as u32) << 24) | (parts[1] as u32),
            ))
        }
        3 => {
            if parts[0] > 255 || parts[1] > 255 || parts[2] > 0xffff {
                return None;
            }
            Some(std::net::Ipv4Addr::from(
                ((parts[0] as u32) << 24) | ((parts[1] as u32) << 16) | (parts[2] as u32),
            ))
        }
        4 => {
            if parts.iter().any(|&p| p > 255) {
                return None;
            }
            Some(std::net::Ipv4Addr::new(
                parts[0] as u8,
                parts[1] as u8,
                parts[2] as u8,
                parts[3] as u8,
            ))
        }
        _ => None,
    }
}

pub fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    // WHATWG URL / RFC 3696: reject hostnames whose final label is numeric or `0x`-hex
    // (blocks malformed IPv4 lookalikes like `999.999.999.999` or `0251.0376.0251.999`).
    let ends_in_number = last_label.bytes().all(|b| b.is_ascii_digit())
        || last_label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    !ends_in_number
}

pub fn is_forbidden_metadata_hostname(host: &str) -> bool {
    let clean = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "internal.cloudapp.net"
    ) || clean.ends_with(".metadata.google.internal")
        || clean.ends_with(".metadata.goog")
        || clean.ends_with(".instance-data.ec2.internal")
        || clean.ends_with(".internal.cloudapp.net")
}

pub fn normalize_egress_host_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Egress host pattern must not be empty".to_owned());
    }
    if trimmed == "*" {
        return Err(
            "Bare '*' wildcard is forbidden in egress allowlists; grant specific domains or a pack"
                .to_owned(),
        );
    }
    let (prefix, host_part) = if let Some(rest) = trimmed.strip_prefix("*.") {
        ("*.", rest)
    } else {
        ("", trimmed)
    };
    let unbracketed = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_part)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if unbracketed.is_empty() || unbracketed.len() > 253 {
        return Err(format!("Invalid egress host pattern: {raw:?}"));
    }
    if unbracketed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '/' | '\\' | '?' | '#' | '@' | '[' | ']' | '*' | '%')
    }) {
        return Err(format!("Invalid characters in egress host pattern: {raw:?}"));
    }
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        if !prefix.is_empty() {
            return Err(format!("Wildcard IP patterns are not allowed: {raw:?}"));
        }
        if classify_egress_ip(ip) == EgressIpClass::AlwaysBlockedMetadataOrSpecial {
            return Err(format!(
                "Metadata or non-routable IP '{ip}' is unconditionally blocked"
            ));
        }
        return Ok(ip.to_string());
    }
    if parse_legacy_ipv4(&unbracketed).is_some() {
        return Err(format!(
            "Non-canonical IPv4 literal '{raw}' is not allowed; use standard dotted-quad IPv4"
        ));
    }
    if unbracketed.contains(':') {
        return Err(format!(
            "Egress host pattern must not include a port or scheme: {raw:?}"
        ));
    }
    if !is_valid_dns_hostname(&unbracketed) {
        return Err(format!("Invalid DNS hostname in egress pattern: {raw:?}"));
    }
    if !prefix.is_empty() && !unbracketed.contains('.') {
        return Err(format!(
            "Single-label wildcard pattern '{raw}' is too broad; specify at least two labels (e.g. '*.example.com')"
        ));
    }
    if is_forbidden_metadata_hostname(&unbracketed) {
        return Err(format!(
            "Cloud metadata host '{unbracketed}' is unconditionally blocked"
        ));
    }
    Ok(format!("{prefix}{unbracketed}"))
}

pub fn egress_host_matches_pattern(host: &str, pattern: &str) -> bool {
    let Ok(norm_host) = normalize_egress_host_pattern(host) else {
        return false;
    };
    if norm_host.starts_with("*.") {
        return false;
    }
    let Ok(norm_pat) = normalize_egress_host_pattern(pattern) else {
        return false;
    };
    if norm_pat == norm_host {
        return true;
    }
    if let Some(suffix) = norm_pat.strip_prefix("*.") {
        let dot_suffix = format!(".{suffix}");
        return norm_host.len() > dot_suffix.len() && norm_host.ends_with(&dot_suffix);
    }
    false
}

pub fn suggest_egress_pack_for_host(host: &str) -> Option<&'static CuratedEgressPackDef> {
    CURATED_EGRESS_PACKS
        .iter()
        .find(|p| p.hosts.iter().any(|h| egress_host_matches_pattern(host, h)))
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_denied: Option<CapabilityDenied>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSummaryView {
    pub chat_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_at_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectModuleToolSpec {
    pub name: String,
    pub description: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectModuleHookSpec {
    pub trigger: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continue_on_concerns: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectModuleView {
    pub module_id: String,
    pub name: String,
    pub version: u64,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_section: Option<String>,
    #[serde(default)]
    pub tools: Vec<ProjectModuleToolSpec>,
    #[serde(default)]
    pub hooks: Vec<ProjectModuleHookSpec>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryEdgeView {
    pub edge_id: String,
    pub from_node_id: String,
    pub to_node_id: String,
    pub relation: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryNodeView {
    pub node_id: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_entry_id: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub edges: Vec<MemoryEdgeView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEventView {
    pub event_id: String,
    pub kind: String,
    pub source: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleView {
    pub schedule_id: String,
    pub title: String,
    pub task_id: String,
    pub action: String,
    pub payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    pub next_run_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
    pub run_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runs: Option<u64>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationView {
    pub verification_id: String,
    pub target_conversation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entry_id: Option<String>,
    pub goal: String,
    pub verdict: String,
    pub findings: String,
    pub model_label: String,
    pub trigger: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilParticipantInput {
    pub id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilParticipantView {
    pub id: String,
    pub role: String,
    pub model_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilEntryView {
    pub round: u64,
    pub participant_id: String,
    pub role: String,
    pub model_label: String,
    pub content: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilView {
    pub council_id: String,
    pub topic: String,
    pub status: String,
    pub max_rounds: u64,
    #[serde(default)]
    pub participants: Vec<CouncilParticipantView>,
    #[serde(default)]
    pub board: Vec<CouncilEntryView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthesis: Option<String>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StandbyPeerView {
    pub target_owner_id: String,
    pub target_socket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModulePresetView {
    pub preset_id: String,
    pub name: String,
    pub description: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlossaryCandidateView {
    pub term: String,
    pub definition: String,
    pub source: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostVerifyResult {
    pub host_id: String,
    pub kind: String,
    pub endpoint: String,
    pub ok: bool,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectExecutorView {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectBackupView {
    pub backup_id: String,
    pub project_id: String,
    pub epoch: u64,
    pub owner_id: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleImportPreview {
    pub module_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_section: Option<String>,
    pub tool_count: u64,
    pub hook_count: u64,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub bundle_json: String,
    pub deep_link: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KvCacheTurnSampleView {
    pub turn_index: u64,
    pub model_label: String,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub total_prompt_tokens: u64,
    pub hit_rate: f64,
    pub below_threshold: bool,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KvCacheTelemetryView {
    pub turn_count: u64,
    pub steady_state_turn_count: u64,
    pub total_input_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub total_cache_write_tokens: u64,
    pub overall_hit_rate: f64,
    pub steady_state_hit_rate: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_turn_hit_rate: Option<f64>,
    pub low_hit_rate_alerts: u64,
    pub alert_threshold: f64,
    pub cache_warm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_response_at_ms: Option<u64>,
    #[serde(default)]
    pub recent_turns: Vec<KvCacheTurnSampleView>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactionDecisionView {
    pub timestamp_ms: u64,
    pub reason: String,
    pub compact: bool,
    pub strategy: String,
    pub reason_code: String,
    pub explanation: String,
    pub model_label: String,
    pub model_family: String,
    pub context_tokens: u64,
    pub post_compact_tokens: u64,
    pub token_reduction: u64,
    pub cache_warm: bool,
    pub cache_discount_ratio: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_pricing_cliff_tokens: Option<u64>,
    pub net_savings_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payback_turns: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_cache_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_hit_rate: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactionStatusView {
    pub checkpoint_kind: String,
    pub checkpoint_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_model: Option<ModelSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_decision: Option<CompactionDecisionView>,
}

fn default_mcp_auth_mode() -> String {
    "static".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAuthDiscoveryView {
    pub oauth_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_scope: Option<String>,
    #[serde(default)]
    pub supports_dcr: bool,
    #[serde(default)]
    pub supports_cimd: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_endpoint_auth_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerView {
    pub server_id: String,
    pub name: String,
    pub enabled: bool,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_private_network: bool,
    #[serde(default = "default_mcp_auth_mode")]
    pub auth_mode: String,
    #[serde(default)]
    pub auth_posture: AuthPosture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_updated_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_available_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_metadata_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oauth_scopes: Vec<String>,
    #[serde(default)]
    pub oauth_connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_granted_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_required_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub sandbox: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub has_secret: bool,
    #[serde(default)]
    pub has_bearer_token: bool,
    #[serde(default)]
    pub secret_header_names: Vec<String>,
    #[serde(default)]
    pub secret_env_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_allowed_hosts: Vec<String>,
    #[serde(default)]
    pub auth_required: bool,
    pub config_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged_catalog_digest: Option<String>,
    #[serde(default)]
    pub schema_change_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_changed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_changed_summary: Option<String>,
    #[serde(default)]
    pub tool_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpOAuthFlowView {
    pub flow_id: String,
    pub project_id: String,
    pub server_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSyncResultView {
    pub tool_count: u64,
    pub catalog_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_catalog_digest: Option<String>,
    #[serde(default)]
    pub added_tools: Vec<String>,
    #[serde(default)]
    pub removed_tools: Vec<String>,
    #[serde(default)]
    pub modified_tools: Vec<String>,
    #[serde(default)]
    pub changed: bool,
    #[serde(default)]
    pub schema_change_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCatalogToolView {
    pub server_id: String,
    pub server_name: String,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub description: String,
    pub ts_signature: String,
    pub schema_hash: String,
    #[serde(default)]
    pub read_only_hint: bool,
    #[serde(default)]
    pub destructive_hint: bool,
    #[serde(default)]
    pub idempotent_hint: bool,
    #[serde(default)]
    pub open_world_hint: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpMoveSecretServiceView {
    pub server_id: String,
    pub name: String,
    pub transport: String,
    #[serde(default)]
    pub secret_kinds: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkAttachment {
    pub name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        provider: String,
        model_id: String,
    },
    #[serde(rename = "project.status", rename_all = "camelCase")]
    ProjectStatus {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memory_query: Option<String>,
    },
    #[serde(rename = "draft.set", rename_all = "camelCase")]
    DraftSet {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        text: String,
    },
    #[serde(rename = "work.submit", rename_all = "camelCase")]
    WorkSubmit {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        request_id: String,
        content: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<WorkAttachment>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_draft: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_time_iso: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timezone: Option<String>,
    },
    #[serde(rename = "question.answer", rename_all = "camelCase")]
    QuestionAnswer {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        question_id: String,
        answer: String,
    },
    #[serde(rename = "chat.explain", rename_all = "camelCase")]
    ChatExplain {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        passage: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_time_iso: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timezone: Option<String>,
    },
    #[serde(rename = "prefs.list")]
    PrefsList,
    #[serde(rename = "prefs.upsert", rename_all = "camelCase")]
    PrefsUpsert {
        key: String,
        label: String,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<String>,
    },
    #[serde(rename = "prefs.delete", rename_all = "camelCase")]
    PrefsDelete { key: String, confirmed: bool },
    #[serde(rename = "recovery.summary")]
    RecoverySummary,
    #[serde(rename = "auth.oauth_start", rename_all = "camelCase")]
    AuthOAuthStart {
        provider_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redirect_uri: Option<String>,
    },
    #[serde(rename = "auth.oauth_status", rename_all = "camelCase")]
    AuthOAuthStatus { flow_id: String },
    #[serde(rename = "auth.oauth_submit", rename_all = "camelCase")]
    AuthOAuthSubmit { flow_id: String, response: String },
    #[serde(rename = "auth.oauth_cancel", rename_all = "camelCase")]
    AuthOAuthCancel { flow_id: String },
    #[serde(rename = "work.abort", rename_all = "camelCase")]
    WorkAbort {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        confirmed: bool,
    },
    #[serde(rename = "approval.decide", rename_all = "camelCase")]
    ApprovalDecide {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        call_id: String,
        decision: String,
        scope_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_scope: Option<String>,
    },
    #[serde(rename = "policy.revoke", rename_all = "camelCase")]
    PolicyRevoke {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
    },
    #[serde(rename = "egress.grant", rename_all = "camelCase")]
    EgressGrant {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pack_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        violation_id: Option<String>,
    },
    #[serde(rename = "egress.dismiss", rename_all = "camelCase")]
    EgressDismiss {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        violation_id: Option<String>,
    },
    #[serde(rename = "agent.set_extensions", rename_all = "camelCase")]
    AgentSetExtensions {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        extensions: Vec<String>,
    },
    #[serde(rename = "chat.fork", rename_all = "camelCase")]
    ChatFork {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_conversation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at_entry_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quote: Option<String>,
    },
    #[serde(rename = "chat.merge_fork", rename_all = "camelCase")]
    ChatMergeFork {
        project_id: String,
        fork_conversation_id: String,
        summary: String,
        confirmed: bool,
    },
    #[serde(rename = "modules.upsert", rename_all = "camelCase")]
    ModulesUpsert {
        project_id: String,
        module_id: String,
        name: String,
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_section: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tools: Vec<ProjectModuleToolSpec>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        hooks: Vec<ProjectModuleHookSpec>,
    },
    #[serde(rename = "modules.delete", rename_all = "camelCase")]
    ModulesDelete {
        project_id: String,
        module_id: String,
        confirmed: bool,
    },
    #[serde(rename = "memory.upsert", rename_all = "camelCase")]
    MemoryUpsert {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_id: Option<String>,
        kind: String,
        title: String,
        body: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tags: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_chat_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_entry_id: Option<String>,
    },
    #[serde(rename = "memory.link", rename_all = "camelCase")]
    MemoryLink {
        project_id: String,
        from_node_id: String,
        to_node_id: String,
        relation: String,
    },
    #[serde(rename = "memory.search", rename_all = "camelCase")]
    MemorySearch {
        project_id: String,
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    #[serde(rename = "memory.delete", rename_all = "camelCase")]
    MemoryDelete {
        project_id: String,
        node_id: String,
        confirmed: bool,
    },
    #[serde(rename = "timeline.append", rename_all = "camelCase")]
    TimelineAppend {
        project_id: String,
        kind: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    #[serde(rename = "schedules.create", rename_all = "camelCase")]
    SchedulesCreate {
        project_id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delay_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interval_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_runs: Option<u64>,
        action: String,
        payload: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
    },
    #[serde(rename = "schedules.cancel", rename_all = "camelCase")]
    SchedulesCancel {
        project_id: String,
        schedule_id: String,
        confirmed: bool,
    },
    #[serde(rename = "verification.run", rename_all = "camelCase")]
    VerificationRun {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        goal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<ModelSelection>,
    },
    #[serde(rename = "council.run", rename_all = "camelCase")]
    CouncilRun {
        project_id: String,
        topic: String,
        participants: Vec<CouncilParticipantInput>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rounds: Option<u32>,
    },
    #[serde(rename = "standby.configure", rename_all = "camelCase")]
    StandbyConfigure {
        project_id: String,
        target_owner_id: String,
        target_socket: String,
    },
    #[serde(rename = "standby.sync", rename_all = "camelCase")]
    StandbySync {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_owner_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_socket: Option<String>,
    },
    #[serde(rename = "project.takeover", rename_all = "camelCase")]
    ProjectTakeover { project_id: String, confirmed: bool },
    #[serde(rename = "project.move", rename_all = "camelCase")]
    ProjectMove {
        project_id: String,
        target_socket: String,
        target_owner_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        migrate_mcp_secrets: Option<String>,
    },
    #[serde(rename = "fs.read", rename_all = "camelCase")]
    FsRead { project_id: String, path: String },
    #[serde(rename = "modules.presets")]
    ModulesPresets,
    #[serde(rename = "modules.install_preset", rename_all = "camelCase")]
    ModulesInstallPreset {
        project_id: String,
        preset_id: String,
    },
    #[serde(rename = "glossary.scan", rename_all = "camelCase")]
    GlossaryScan { project_id: String },
    #[serde(rename = "glossary.sync_file", rename_all = "camelCase")]
    GlossarySyncFile {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        confirmed: bool,
    },
    #[serde(rename = "hosts.verify", rename_all = "camelCase")]
    HostsVerify {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_id: Option<String>,
        kind: String,
        endpoint: String,
    },
    #[serde(rename = "project.set_executor", rename_all = "camelCase")]
    ProjectSetExecutor {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint: Option<String>,
        confirmed: bool,
    },
    #[serde(rename = "project.backup", rename_all = "camelCase")]
    ProjectBackup { project_id: String },
    #[serde(rename = "project.backups_list", rename_all = "camelCase")]
    ProjectBackupsList { project_id: String },
    #[serde(rename = "project.verify_backup", rename_all = "camelCase")]
    ProjectVerifyBackup {
        project_id: String,
        backup_id: String,
    },
    #[serde(rename = "project.restore_backup", rename_all = "camelCase")]
    ProjectRestoreBackup {
        project_id: String,
        backup_id: String,
        confirmed: bool,
    },
    #[serde(rename = "modules.export", rename_all = "camelCase")]
    ModulesExport {
        project_id: String,
        module_id: String,
    },
    #[serde(rename = "modules.preview_import", rename_all = "camelCase")]
    ModulesPreviewImport { input: String },
    #[serde(rename = "modules.import", rename_all = "camelCase")]
    ModulesImport {
        project_id: String,
        input: String,
        confirmed: bool,
    },
    #[serde(rename = "chat.compact", rename_all = "camelCase")]
    ChatCompact {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instructions: Option<String>,
    },
    #[serde(rename = "compaction.configure", rename_all = "camelCase")]
    CompactionConfigure {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reserve_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_recent_tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        background_tokens: Option<u64>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_double_option"
        )]
        override_model: Option<Option<ModelSelection>>,
    },
    #[serde(rename = "mcp.list", rename_all = "camelCase")]
    McpList { project_id: String },
    #[serde(rename = "mcp.upsert", rename_all = "camelCase")]
    McpUpsert {
        project_id: String,
        server_id: String,
        name: String,
        enabled: bool,
        transport: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_private_network: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oauth_client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oauth_client_metadata_url: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        oauth_scopes: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_hosts: Vec<String>,
    },
    #[serde(rename = "mcp.delete", rename_all = "camelCase")]
    McpDelete {
        project_id: String,
        server_id: String,
        confirmed: bool,
    },
    #[serde(rename = "mcp.sync", rename_all = "camelCase")]
    McpSync {
        project_id: String,
        server_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acknowledge_schema_change: Option<bool>,
    },
    #[serde(rename = "mcp.set_secret", rename_all = "camelCase")]
    McpSetSecret {
        project_id: String,
        server_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bearer_token: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_hosts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oauth_client_secret: Option<String>,
    },
    #[serde(rename = "mcp.delete_secret", rename_all = "camelCase")]
    McpDeleteSecret {
        project_id: String,
        server_id: String,
        confirmed: bool,
    },
    #[serde(rename = "mcp.discover_auth", rename_all = "camelCase")]
    McpDiscoverAuth {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_private_network: Option<bool>,
    },
    #[serde(rename = "mcp.oauth_start", rename_all = "camelCase")]
    McpOAuthStart {
        project_id: String,
        server_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redirect_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        extra_scopes: Vec<String>,
    },
    #[serde(rename = "mcp.oauth_status", rename_all = "camelCase")]
    McpOAuthStatus {
        project_id: String,
        flow_id: String,
    },
    #[serde(rename = "mcp.oauth_submit", rename_all = "camelCase")]
    McpOAuthSubmit {
        project_id: String,
        flow_id: String,
        callback_url: String,
    },
    #[serde(rename = "mcp.oauth_cancel", rename_all = "camelCase")]
    McpOAuthCancel {
        project_id: String,
        flow_id: String,
    },
    #[serde(rename = "mcp.oauth_disconnect", rename_all = "camelCase")]
    McpOAuthDisconnect {
        project_id: String,
        server_id: String,
        confirmed: bool,
    },
    #[serde(rename = "mcp.catalog_search", rename_all = "camelCase")]
    McpCatalogSearch {
        project_id: String,
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    #[serde(rename = "browser.navigate", rename_all = "camelCase")]
    BrowserNavigate {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        url: String,
        #[serde(default)]
        new_tab: bool,
        #[serde(default)]
        allow_private_network: bool,
    },
    #[serde(rename = "browser.select_tab", rename_all = "camelCase")]
    BrowserSelectTab {
        project_id: String,
        profile_id: String,
        tab_id: String,
    },
    #[serde(rename = "browser.close_tab", rename_all = "camelCase")]
    BrowserCloseTab {
        project_id: String,
        profile_id: String,
        tab_id: String,
    },
    #[serde(rename = "browser.set_handoff", rename_all = "camelCase")]
    BrowserSetHandoff {
        project_id: String,
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handoff_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    #[serde(rename = "browser.poll_frame", rename_all = "camelCase")]
    BrowserPollFrame {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
    },
    #[serde(rename = "browser.dispatch_input", rename_all = "camelCase")]
    BrowserDispatchInput {
        project_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        input: crate::browser::BrowserTrustedInput,
    },
    #[serde(rename = "browser.logins_list", rename_all = "camelCase")]
    BrowserLoginsList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile_id: Option<String>,
    },
    #[serde(rename = "browser.login_delete", rename_all = "camelCase")]
    BrowserLoginDelete {
        profile_id: String,
        origin: String,
        #[serde(default)]
        disable_auto_save: bool,
    },
    #[serde(rename = "browser.login_set_totp", rename_all = "camelCase")]
    BrowserLoginSetTotp {
        profile_id: String,
        origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp_secret: Option<String>,
    },
    #[serde(rename = "browser.attach_profile", rename_all = "camelCase")]
    BrowserAttachProfile {
        project_id: String,
        profile_id: String,
        attached: bool,
    },
    #[serde(rename = "shutdown")]
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserHandoffView {
    pub handoff_id: String,
    pub profile_id: String,
    pub tab_id: String,
    pub url: String,
    pub reason: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectStatusPayload {
    pub authority: Option<AuthorityRecord>,
    pub read_only: bool,
    #[serde(default)]
    pub conversation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
    pub draft: String,
    pub approvals: Vec<PendingApprovalView>,
    #[serde(default)]
    pub policy_rules: Vec<PolicyRuleView>,
    #[serde(default)]
    pub blocked_egress: Vec<BlockedEgressView>,
    #[serde(default)]
    pub egress_packs: Vec<EgressPackView>,
    #[serde(default)]
    pub questions: Vec<PendingQuestionView>,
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
    #[serde(default)]
    pub chats: Vec<ChatSummaryView>,
    #[serde(default)]
    pub modules: Vec<ProjectModuleView>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerView>,
    #[serde(default)]
    pub memory_nodes: Vec<MemoryNodeView>,
    #[serde(default)]
    pub timeline: Vec<TimelineEventView>,
    #[serde(default)]
    pub schedules: Vec<ScheduleView>,
    #[serde(default)]
    pub verifications: Vec<VerificationView>,
    #[serde(default)]
    pub councils: Vec<CouncilView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby: Option<StandbyPeerView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor: Option<ProjectExecutorView>,
    #[serde(default)]
    pub backups: Vec<ProjectBackupView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_telemetry: Option<KvCacheTelemetryView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionStatusView>,
    #[serde(default)]
    pub browser_tabs: Vec<crate::browser::BrowserTabView>,
    #[serde(default)]
    pub browser_handoffs: Vec<BrowserHandoffView>,
    #[serde(default)]
    pub browser_saved_logins: Vec<crate::browser::BrowserSavedLoginView>,
    #[serde(default)]
    pub attached_browser_profiles: Vec<String>,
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
    #[serde(rename = "memory.search.ok", rename_all = "camelCase")]
    MemorySearchOk { nodes: Vec<MemoryNodeView> },
    #[serde(rename = "chat.explain.ok", rename_all = "camelCase")]
    ChatExplainOk {
        passage: String,
        explanation: String,
        model_label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        learned_preference: Option<OperatorPreferenceView>,
    },
    #[serde(rename = "prefs.list.ok", rename_all = "camelCase")]
    PrefsListOk {
        preferences: Vec<OperatorPreferenceView>,
    },
    #[serde(rename = "recovery.summary.ok", rename_all = "camelCase")]
    RecoverySummaryOk {
        items: Vec<RecoveryItemView>,
        scanned_projects: u64,
    },
    #[serde(rename = "auth.oauth.ok", rename_all = "camelCase")]
    AuthOAuthOk { flow: OAuthFlowView },
    #[serde(rename = "modules.presets.ok", rename_all = "camelCase")]
    ModulesPresetsOk { presets: Vec<ModulePresetView> },
    #[serde(rename = "glossary.scan.ok", rename_all = "camelCase")]
    GlossaryScanOk {
        candidates: Vec<GlossaryCandidateView>,
        existing_file_found: bool,
        glossary_node_count: u64,
    },
    #[serde(rename = "glossary.sync_file.ok", rename_all = "camelCase")]
    GlossarySyncFileOk {
        path: String,
        term_count: u64,
        bytes_written: u64,
    },
    #[serde(rename = "hosts.verify.ok", rename_all = "camelCase")]
    HostsVerifyOk { result: HostVerifyResult },
    #[serde(rename = "project.backup.ok", rename_all = "camelCase")]
    ProjectBackupOk { backup: ProjectBackupView },
    #[serde(rename = "project.backups_list.ok", rename_all = "camelCase")]
    ProjectBackupsListOk { backups: Vec<ProjectBackupView> },
    #[serde(rename = "project.verify_backup.ok", rename_all = "camelCase")]
    ProjectVerifyBackupOk {
        backup_id: String,
        valid: bool,
        sha256_ok: bool,
        integrity_ok: bool,
        detail: String,
    },
    #[serde(rename = "project.restore_backup.ok", rename_all = "camelCase")]
    ProjectRestoreBackupOk {
        backup_id: String,
        safety_backup_id: String,
        new_epoch: u64,
    },
    #[serde(rename = "modules.export.ok", rename_all = "camelCase")]
    ModulesExportOk {
        module_id: String,
        bundle_json: String,
        deep_link: String,
    },
    #[serde(rename = "modules.preview_import.ok", rename_all = "camelCase")]
    ModulesPreviewImportOk { preview: ModuleImportPreview },
    #[serde(rename = "mcp.list.ok", rename_all = "camelCase")]
    McpListOk { servers: Vec<McpServerView> },
    #[serde(rename = "mcp.sync.ok", rename_all = "camelCase")]
    McpSyncOk {
        server: Box<McpServerView>,
        sync: McpSyncResultView,
    },
    #[serde(rename = "mcp.catalog_search.ok", rename_all = "camelCase")]
    McpCatalogSearchOk { tools: Vec<McpCatalogToolView> },
    #[serde(rename = "mcp.discover_auth.ok", rename_all = "camelCase")]
    McpDiscoverAuthOk { discovery: McpAuthDiscoveryView },
    #[serde(rename = "mcp.oauth.ok", rename_all = "camelCase")]
    McpOAuthOk {
        flow: Box<McpOAuthFlowView>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<Box<McpServerView>>,
    },
    #[serde(rename = "project.move.secrets_required", rename_all = "camelCase")]
    ProjectMoveSecretsRequired {
        project_id: String,
        target_owner_id: String,
        target_socket: String,
        #[serde(default)]
        services: Vec<McpMoveSecretServiceView>,
        message: String,
    },
    #[serde(rename = "project.status.ok")]
    ProjectStatusOk(Box<ProjectStatusPayload>),
    #[serde(rename = "browser.frame.ok", rename_all = "camelCase")]
    BrowserFrameOk {
        profile_id: String,
        tab_id: String,
        url: String,
        title: String,
        handoff_active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handoff_reason: Option<String>,
        snapshot_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame_data_url: Option<String>,
        frame_width: u32,
        frame_height: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved_login_origin: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_warning: Option<String>,
    },
    #[serde(rename = "browser.logins_list.ok", rename_all = "camelCase")]
    BrowserLoginsListOk {
        logins: Vec<crate::browser::BrowserSavedLoginView>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compaction_configure_preserves_omitted_vs_null_vs_set_override_model() {
        let omitted: C1Request =
            serde_json::from_str(r#"{"type":"compaction.configure","projectId":"p1"}"#).unwrap();
        assert!(matches!(
            omitted,
            C1Request::CompactionConfigure {
                override_model: None,
                ..
            }
        ));

        let clear = C1Request::CompactionConfigure {
            project_id: "p1".to_owned(),
            conversation_id: None,
            enabled: None,
            reserve_tokens: None,
            keep_recent_tokens: None,
            background_tokens: None,
            override_model: Some(None),
        };
        let clear_json = serde_json::to_string(&clear).unwrap();
        assert!(clear_json.contains(r#""overrideModel":null"#), "got {clear_json}");
        let clear_back: C1Request = serde_json::from_str(&clear_json).unwrap();
        assert!(matches!(
            clear_back,
            C1Request::CompactionConfigure {
                override_model: Some(None),
                ..
            }
        ));

        let set_json = r#"{"type":"compaction.configure","projectId":"p1","overrideModel":{"provider":"openai","modelId":"gpt-6.2-sol"}}"#;
        let set_req: C1Request = serde_json::from_str(set_json).unwrap();
        let expected = Some(Some(ModelSelection {
            provider: "openai".to_owned(),
            model_id: "gpt-6.2-sol".to_owned(),
        }));
        assert!(matches!(
            set_req,
            C1Request::CompactionConfigure { override_model, .. } if override_model == expected
        ));
    }

    #[test]
    fn project_status_deserializes_cache_telemetry_and_compaction() {
        let json = r#"{
            "type": "project.status.ok",
            "authority": null,
            "readOnly": false,
            "conversationId": "root",
            "draft": "",
            "approvals": [],
            "jobs": [],
            "messages": [],
            "isIdle": true,
            "submissions": [],
            "cacheTelemetry": {
                "turnCount": 2,
                "steadyStateTurnCount": 1,
                "totalInputTokens": 100,
                "totalCacheReadTokens": 900,
                "totalCacheWriteTokens": 1000,
                "overallHitRate": 0.45,
                "steadyStateHitRate": 0.9,
                "lastTurnHitRate": 0.9,
                "lowHitRateAlerts": 0,
                "alertThreshold": 0.85,
                "cacheWarm": true,
                "cacheTtlMs": 300000,
                "lastResponseAtMs": 1700000000000,
                "recentTurns": [{
                    "turnIndex": 2,
                    "modelLabel": "anthropic/claude-opus-5-5",
                    "inputTokens": 100,
                    "cacheReadTokens": 900,
                    "cacheWriteTokens": 0,
                    "totalPromptTokens": 1000,
                    "hitRate": 0.9,
                    "belowThreshold": false,
                    "timestampMs": 1700000000000
                }]
            },
            "compaction": {
                "checkpointKind": "c1.sssm.checkpoint/1",
                "checkpointCount": 1,
                "lastCheckpointAtMs": 1700000000100,
                "lastStrategy": "warm_prefix_fork",
                "lastDecision": {
                    "timestampMs": 1700000000100,
                    "reason": "manual",
                    "compact": true,
                    "strategy": "warm_prefix_fork",
                    "reasonCode": "manual_override",
                    "explanation": "warm fork",
                    "modelLabel": "anthropic/claude-opus-5-5",
                    "modelFamily": "anthropic",
                    "contextTokens": 80000,
                    "postCompactTokens": 12000,
                    "tokenReduction": 68000,
                    "cacheWarm": true,
                    "cacheDiscountRatio": 0.05,
                    "netSavingsUsd": 0.12,
                    "compactionCacheReadTokens": 65000,
                    "compactionHitRate": 0.92
                }
            }
        }"#;
        let resp: C1Response = serde_json::from_str(json).unwrap();
        let payload = match resp {
            C1Response::ProjectStatusOk(payload) => Some(payload),
            _ => None,
        }
        .expect("ProjectStatusOk");
        let telem = payload.cache_telemetry.expect("cacheTelemetry");
        assert_eq!(telem.turn_count, 2);
        assert!(telem.cache_warm);
        assert_eq!(telem.recent_turns.len(), 1);
        let comp = payload.compaction.expect("compaction");
        assert_eq!(comp.checkpoint_kind, "c1.sssm.checkpoint/1");
        assert_eq!(comp.checkpoint_count, 1);
        assert_eq!(
            comp.last_decision.expect("lastDecision").compaction_cache_read_tokens,
            Some(65000)
        );
    }

    #[test]
    fn approval_decide_grant_scope_policy_revoke_and_enriched_status_roundtrip() {
        let req_epoch = C1Request::ApprovalDecide {
            project_id: "p1".to_owned(),
            conversation_id: Some("0".to_owned()),
            call_id: "c1".to_owned(),
            decision: "approve".to_owned(),
            scope_digest: "deadbeef".to_owned(),
            grant_scope: Some("epoch".to_owned()),
        };
        let s = serde_json::to_string(&req_epoch).unwrap();
        assert!(s.contains(r#""grantScope":"epoch""#), "got {s}");
        let back: C1Request = serde_json::from_str(&s).unwrap();
        assert!(matches!(
            back,
            C1Request::ApprovalDecide { grant_scope: Some(ref g), .. } if g == "epoch"
        ));

        let rev = C1Request::PolicyRevoke {
            project_id: "p1".to_owned(),
            rule_id: Some("pol-1234".to_owned()),
        };
        let rs = serde_json::to_string(&rev).unwrap();
        assert!(rs.contains(r#""type":"policy.revoke""#), "got {rs}");
        assert!(rs.contains(r#""ruleId":"pol-1234""#), "got {rs}");
        let rback: C1Request = serde_json::from_str(&rs).unwrap();
        assert!(matches!(
            rback,
            C1Request::PolicyRevoke { rule_id: Some(ref id), .. } if id == "pol-1234"
        ));

        let status_json = r#"{
            "type": "project.status.ok",
            "authority": null,
            "readOnly": false,
            "conversationId": "0",
            "draft": "",
            "approvals": [{
                "callId": "c2",
                "taskId": "9",
                "toolName": "exec_job",
                "args": {"command":"ls"},
                "scopeDigest": "abcd",
                "epoch": 1,
                "status": "pending",
                "tier": 2,
                "sandbox": "workspace_write",
                "allowSensitive": false,
                "riskReason": "Sandboxed workspace-write command",
                "canGrantEpoch": true,
                "policyScopeKind": "exec_workspace_write"
            }],
            "policyRules": [{
                "ruleId": "pol-abcd",
                "scopeKind": "workspace_write_files",
                "epoch": 1,
                "executorId": "exec-local",
                "executorGeneration": "gen-1",
                "workspaceRoot": "/tmp/ws",
                "createdAtMs": 1000
            }],
            "jobs": [],
            "messages": [],
            "isIdle": false,
            "submissions": []
        }"#;
        let resp: C1Response = serde_json::from_str(status_json).unwrap();
        let payload = match resp {
            C1Response::ProjectStatusOk(p) => Some(p),
            _ => None,
        }
        .expect("ProjectStatusOk");
        assert_eq!(payload.approvals.len(), 1);
        assert_eq!(payload.approvals[0].tier, 2);
        assert_eq!(payload.approvals[0].sandbox.as_deref(), Some("workspace_write"));
        assert!(payload.approvals[0].can_grant_epoch);
        assert_eq!(payload.policy_rules.len(), 1);
        assert_eq!(payload.policy_rules[0].scope_kind, "workspace_write_files");
    }

    #[test]
    fn mcp_rpcs_and_move_secrets_required_roundtrip() {
        let upsert = C1Request::McpUpsert {
            project_id: "p1".to_owned(),
            server_id: "linear".to_owned(),
            name: "Linear".to_owned(),
            enabled: true,
            transport: "streamable_http".to_owned(),
            url: Some("https://mcp.linear.app/mcp".to_owned()),
            headers: BTreeMap::new(),
            allow_private_network: Some(false),
            auth_mode: Some("oauth".to_owned()),
            oauth_client_id: Some("client-123".to_owned()),
            oauth_client_metadata_url: None,
            oauth_scopes: vec!["read".to_owned(), "write".to_owned()],
            command: None,
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            sandbox: None,
            allowed_hosts: Vec::new(),
        };
        let raw = serde_json::to_string(&upsert).unwrap();
        assert!(raw.contains(r#""type":"mcp.upsert""#), "got {raw}");
        assert!(raw.contains(r#""serverId":"linear""#), "got {raw}");
        assert!(raw.contains(r#""authMode":"oauth""#), "got {raw}");
        let back: C1Request = serde_json::from_str(&raw).unwrap();
        assert!(matches!(
            back,
            C1Request::McpUpsert {
                ref server_id,
                enabled: true,
                ref auth_mode,
                ..
            } if server_id == "linear" && auth_mode.as_deref() == Some("oauth")
        ));

        let oauth_start = C1Request::McpOAuthStart {
            project_id: "p1".to_owned(),
            server_id: "linear".to_owned(),
            redirect_uri: Some("http://127.0.0.1:54321/oauth/callback".to_owned()),
            extra_scopes: vec!["issues:write".to_owned()],
        };
        let oauth_raw = serde_json::to_string(&oauth_start).unwrap();
        assert!(oauth_raw.contains(r#""type":"mcp.oauth_start""#));
        let oauth_back: C1Request = serde_json::from_str(&oauth_raw).unwrap();
        assert!(matches!(
            oauth_back,
            C1Request::McpOAuthStart { ref server_id, redirect_uri: Some(ref ru), .. }
                if server_id == "linear" && ru == "http://127.0.0.1:54321/oauth/callback"
        ));

        let llm_start: C1Request =
            serde_json::from_str(r#"{"type":"auth.oauth_start","providerId":"google-gemini-cli"}"#)
                .unwrap();
        assert!(matches!(
            llm_start,
            C1Request::AuthOAuthStart { ref provider_id, redirect_uri: None }
                if provider_id == "google-gemini-cli"
        ));

        let prompt_json = r#"{
            "type": "project.move.secrets_required",
            "projectId": "p1",
            "targetOwnerId": "core-2",
            "targetSocket": "/tmp/core-2.sock",
            "services": [{
                "serverId": "linear",
                "name": "Linear",
                "transport": "streamable_http",
                "secretKinds": ["bearer_token"]
            }],
            "message": "Confirm MCP secret migration"
        }"#;
        let resp: C1Response = serde_json::from_str(prompt_json).unwrap();
        assert!(matches!(
            resp,
            C1Response::ProjectMoveSecretsRequired { ref services, .. }
                if services.len() == 1 && services[0].server_id == "linear"
        ));
    }

    #[test]
    fn egress_packs_host_validation_and_rpcs_roundtrip() {
        assert_eq!(
            normalize_egress_host_pattern("  CRATES.IO. ").unwrap(),
            "crates.io"
        );
        assert_eq!(
            normalize_egress_host_pattern("*.Vendor.Test").unwrap(),
            "*.vendor.test"
        );
        assert!(normalize_egress_host_pattern("*").is_err());
        assert!(normalize_egress_host_pattern("*.com").is_err());
        assert!(normalize_egress_host_pattern("*.internal").is_err());
        assert!(normalize_egress_host_pattern(".example.com").is_err());
        assert!(normalize_egress_host_pattern("*..example.com").is_err());
        assert!(normalize_egress_host_pattern("a..b.com").is_err());
        assert!(normalize_egress_host_pattern("https://crates.io").is_err());
        assert!(normalize_egress_host_pattern("crates.io:443").is_err());
        assert!(normalize_egress_host_pattern("169.254.169.254").is_err());
        assert!(normalize_egress_host_pattern("100.100.100.200").is_err());
        assert!(normalize_egress_host_pattern("0.0.0.0").is_err());
        assert!(normalize_egress_host_pattern("fd00:ec2::254").is_err());
        assert!(normalize_egress_host_pattern("fd00:0ec2::254").is_err());
        assert!(normalize_egress_host_pattern("[fd00:ec2:0:0:0:0:0:254]").is_err());
        assert!(normalize_egress_host_pattern("::ffff:169.254.169.254").is_err());
        assert!(normalize_egress_host_pattern("::ffff:a9fe:a9fe").is_err());
        assert!(normalize_egress_host_pattern("fe80::1").is_err());
        assert!(normalize_egress_host_pattern("::").is_err());
        assert!(normalize_egress_host_pattern("64:ff9b::169.254.169.254").is_err());
        assert!(normalize_egress_host_pattern("::ffff:0:169.254.169.254").is_err());
        assert!(normalize_egress_host_pattern("metadata.google.internal").is_err());
        assert!(normalize_egress_host_pattern("metadata.goog").is_err());
        assert!(normalize_egress_host_pattern("internal.cloudapp.net").is_err());
        assert!(normalize_egress_host_pattern("*.internal.cloudapp.net").is_err());
        assert!(normalize_egress_host_pattern("sub.instance-data.ec2.internal").is_err());
        assert!(normalize_egress_host_pattern("*.127.0.0.1").is_err());
        // Legacy / non-canonical IPv4 spellings (octal, hex, shorthand, decimal integer) & non-LDH
        assert_eq!(
            parse_legacy_ipv4("0251.0376.0251.0376"),
            Some(std::net::Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(
            parse_legacy_ipv4("169.254.43518"),
            Some(std::net::Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(
            parse_legacy_ipv4("2852039166"),
            Some(std::net::Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(
            parse_legacy_ipv4("0xa9fea9fe"),
            Some(std::net::Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(
            parse_legacy_ipv4("127.1"),
            Some(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
        for bad in [
            "0251.0376.0251.0376",
            "169.254.43518",
            "2852039166",
            "0xa9fea9fe",
            "0xa9.0xfe.0xa9.0xfe",
            "127.1",
            "0177.0.0.1",
            "999.999.999.999",
            "123.456",
            "-bad.example.com",
            "bad-.example.com",
            "evil<script>.com",
            "foo;bar.com",
            "foo_bar.example.com",
            "ex\u{0430}mple.com",
        ] {
            assert!(
                normalize_egress_host_pattern(bad).is_err(),
                "must reject non-canonical/non-LDH egress pattern {bad:?}"
            );
        }
        assert_eq!(
            normalize_egress_host_pattern("localhost").unwrap(),
            "localhost"
        );
        assert_eq!(
            normalize_egress_host_pattern("123.example.com").unwrap(),
            "123.example.com"
        );
        assert_eq!(
            normalize_egress_host_pattern("[0:0:0:0:0:0:0:1]").unwrap(),
            "::1"
        );
        assert!(egress_host_matches_pattern("[0:0:0:0:0:0:0:1]", "::1"));

        assert!(egress_host_matches_pattern("api.vendor.test", "*.vendor.test"));
        assert!(!egress_host_matches_pattern("vendor.test", "*.vendor.test"));
        assert_eq!(
            suggest_egress_pack_for_host("static.crates.io").map(|p| p.pack_id),
            Some("rust")
        );
        assert_eq!(
            suggest_egress_pack_for_host("registry.npmjs.org").map(|p| p.pack_id),
            Some("node")
        );
        assert_eq!(
            suggest_egress_pack_for_host("files.pythonhosted.org").map(|p| p.pack_id),
            Some("python")
        );

        let grant = C1Request::EgressGrant {
            project_id: "p1".to_owned(),
            host: Some("crates.io".to_owned()),
            pack_id: None,
            violation_id: Some("network_host:crates.io".to_owned()),
        };
        let encoded = serde_json::to_string(&grant).unwrap();
        assert!(encoded.contains(r#""type":"egress.grant""#), "got {encoded}");
        let back: C1Request = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            back,
            C1Request::EgressGrant {
                host: Some(ref h),
                ..
            } if h == "crates.io"
        ));

        let dismiss = C1Request::EgressDismiss {
            project_id: "p1".to_owned(),
            violation_id: Some("network_host:crates.io".to_owned()),
        };
        let d_raw = serde_json::to_string(&dismiss).unwrap();
        assert!(d_raw.contains(r#""type":"egress.dismiss""#), "got {d_raw}");
        let d_back: C1Request = serde_json::from_str(&d_raw).unwrap();
        assert!(matches!(d_back, C1Request::EgressDismiss { .. }));
    }
}
