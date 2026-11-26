use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

pub const PI_AI_VERSION: &str = env!("CARGO_PKG_VERSION");

const NVIDIA_NIM_HOST: &str = "integrate.api.nvidia.com";
const OPENCODE_HOST: &str = "opencode.ai";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAttribution {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
}

pub fn pi_attribution() -> ClientAttribution {
    ClientAttribution {
        name: "pi".to_owned(),
        url: "https://pi.dev".to_owned(),
        categories: vec!["cli-agent".to_owned()],
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserAgentMode {
    Detailed,
    Short,
    Custom { custom: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<UserAgentMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<ClientAttribution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

pub fn merge_client_identity(
    base: Option<&ClientIdentity>,
    override_id: Option<&ClientIdentity>,
) -> Option<ClientIdentity> {
    if base.is_none() && override_id.is_none() {
        return None;
    }
    let mut merged = ClientIdentity::default();
    for src in [base, override_id].into_iter().flatten() {
        if let Some(ref ua) = src.user_agent {
            merged.user_agent = Some(ua.clone());
        }
        if let Some(ref attr) = src.attribution {
            merged.attribution = Some(attr.clone());
        }
        if let Some(ref ver) = src.version {
            merged.version = Some(ver.clone());
        }
    }
    Some(merged)
}

pub fn get_client_version(identity: Option<&ClientIdentity>) -> &str {
    identity
        .and_then(|i| i.version.as_deref())
        .unwrap_or(PI_AI_VERSION)
}

pub fn format_user_agent(identity: Option<&ClientIdentity>) -> String {
    match identity.and_then(|i| i.user_agent.as_ref()) {
        Some(UserAgentMode::Custom { custom }) => custom.clone(),
        Some(UserAgentMode::Short) => "pi".to_owned(),
        Some(UserAgentMode::Detailed) | None => format!(
            "pi/{} ({}; rust; {})",
            get_client_version(identity),
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    }
}

fn matches_host(base_url: &str, expected: &str) -> bool {
    Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(expected)))
        .unwrap_or(false)
}

fn is_openrouter(provider: &str, base_url: &str) -> bool {
    provider == "openrouter" || base_url.contains("openrouter.ai")
}

fn is_nvidia_nim(provider: &str, base_url: &str) -> bool {
    provider == "nvidia" || matches_host(base_url, NVIDIA_NIM_HOST)
}

fn is_opencode(provider: &str, base_url: &str) -> bool {
    provider == "opencode" || provider == "opencode-go" || matches_host(base_url, OPENCODE_HOST)
}

pub fn get_attribution_headers(
    provider: &str,
    base_url: &str,
    identity: Option<&ClientIdentity>,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    let Some(attr) = identity.and_then(|i| i.attribution.as_ref()) else {
        return headers;
    };
    if is_openrouter(provider, base_url) {
        headers.insert("HTTP-Referer".to_owned(), attr.url.clone());
        headers.insert("X-OpenRouter-Title".to_owned(), attr.name.clone());
        if !attr.categories.is_empty() {
            headers.insert(
                "X-OpenRouter-Categories".to_owned(),
                attr.categories.join(","),
            );
        }
        return headers;
    }
    if is_nvidia_nim(provider, base_url) {
        let mut chars = attr.name.chars();
        let cap = match chars.next() {
            Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
            None => String::new(),
        };
        headers.insert("X-BILLING-INVOKE-ORIGIN".to_owned(), cap);
        return headers;
    }
    if is_opencode(provider, base_url) {
        headers.insert("x-opencode-client".to_owned(), attr.name.clone());
    }
    headers
}

pub fn get_opencode_session_headers(
    provider: &str,
    base_url: &str,
    session_id: Option<&str>,
) -> Option<BTreeMap<String, String>> {
    let sid = session_id.filter(|s| !s.is_empty())?;
    if !is_opencode(provider, base_url) {
        return None;
    }
    let mut map = BTreeMap::new();
    map.insert("x-opencode-session".to_owned(), sid.to_owned());
    Some(map)
}

pub fn get_identity_headers(
    provider: &str,
    base_url: &str,
    identity: Option<&ClientIdentity>,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert("User-Agent".to_owned(), format_user_agent(identity));
    headers.extend(get_attribution_headers(provider, base_url, identity));
    headers
}
