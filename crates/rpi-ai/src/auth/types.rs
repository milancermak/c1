use std::collections::BTreeMap;
use std::fmt;

use rpi_foundation::JsonValue;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroize-on-drop secret string that redacts `Debug` and `Display` and deliberately
/// omits `serde::Serialize` so secrets cannot leak into logs, traces, or documents.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CredentialKind {
    #[serde(rename = "api_key")]
    ApiKey,
    #[serde(rename = "oauth")]
    OAuth,
}

/// Host-bound provider credential (`ApiKey` or `OAuth`).
/// Does NOT implement `Serialize` directly; use `to_storage_json` / `from_storage_json`
/// exclusively at encrypted credential-store boundaries.
#[derive(Debug, Clone, PartialEq)]
pub enum Credential {
    ApiKey {
        key: SecretString,
        allowed_hosts: Vec<String>,
        metadata: BTreeMap<String, String>,
    },
    OAuth {
        access: SecretString,
        refresh: SecretString,
        expires: i64,
        project_id: Option<String>,
        email: Option<String>,
        allowed_hosts: Vec<String>,
        extra: BTreeMap<String, JsonValue>,
    },
}

/// Dedicated DTO used strictly for explicit credential storage persistence.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
enum StoredCredentialDto {
    #[serde(rename = "api_key")]
    ApiKey {
        key: String,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default)]
        metadata: BTreeMap<String, String>,
    },
    #[serde(rename = "oauth")]
    OAuth {
        access: String,
        refresh: String,
        expires: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default)]
        extra: BTreeMap<String, JsonValue>,
    },
}

impl StoredCredentialDto {
    fn zeroize_secrets(&mut self) {
        match self {
            Self::ApiKey { key, .. } => key.zeroize(),
            Self::OAuth {
                access, refresh, ..
            } => {
                access.zeroize();
                refresh.zeroize();
            }
        }
    }
}

impl Credential {
    pub fn api_key(provider: &str, key: impl Into<SecretString>) -> Self {
        Self::ApiKey {
            key: key.into(),
            allowed_hosts: default_allowed_hosts_for_provider(provider),
            metadata: BTreeMap::new(),
        }
    }

    pub fn api_key_with_hosts(
        key: impl Into<SecretString>,
        allowed_hosts: Vec<String>,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        Self::ApiKey {
            key: key.into(),
            allowed_hosts,
            metadata,
        }
    }

    pub fn oauth(
        provider: &str,
        access: impl Into<SecretString>,
        refresh: impl Into<SecretString>,
        expires: i64,
    ) -> Self {
        Self::OAuth {
            access: access.into(),
            refresh: refresh.into(),
            expires,
            project_id: None,
            email: None,
            allowed_hosts: default_allowed_hosts_for_provider(provider),
            extra: BTreeMap::new(),
        }
    }

    pub fn kind(&self) -> CredentialKind {
        match self {
            Self::ApiKey { .. } => CredentialKind::ApiKey,
            Self::OAuth { .. } => CredentialKind::OAuth,
        }
    }

    pub fn allowed_hosts(&self) -> &[String] {
        match self {
            Self::ApiKey { allowed_hosts, .. } | Self::OAuth { allowed_hosts, .. } => allowed_hosts,
        }
    }

    pub fn is_host_allowed(&self, host_or_url: &str) -> bool {
        host_matches_allowlist(host_or_url, self.allowed_hosts())
    }

    pub fn to_info(&self, provider: &str) -> CredentialInfo {
        match self {
            Self::ApiKey {
                allowed_hosts,
                metadata,
                ..
            } => CredentialInfo {
                provider: provider.to_owned(),
                kind: CredentialKind::ApiKey,
                allowed_hosts: allowed_hosts.clone(),
                expires: None,
                project_id: None,
                email: None,
                metadata: metadata.clone(),
            },
            Self::OAuth {
                expires,
                project_id,
                email,
                allowed_hosts,
                ..
            } => CredentialInfo {
                provider: provider.to_owned(),
                kind: CredentialKind::OAuth,
                allowed_hosts: allowed_hosts.clone(),
                expires: Some(*expires),
                project_id: project_id.clone(),
                email: email.clone(),
                metadata: BTreeMap::new(),
            },
        }
    }

    /// Explicitly serializes this credential for an encrypted `CredentialStore` backend.
    pub fn to_storage_json(&self) -> Result<String, serde_json::Error> {
        let mut dto = match self {
            Self::ApiKey {
                key,
                allowed_hosts,
                metadata,
            } => StoredCredentialDto::ApiKey {
                key: key.expose_secret().to_owned(),
                allowed_hosts: allowed_hosts.clone(),
                metadata: metadata.clone(),
            },
            Self::OAuth {
                access,
                refresh,
                expires,
                project_id,
                email,
                allowed_hosts,
                extra,
            } => StoredCredentialDto::OAuth {
                access: access.expose_secret().to_owned(),
                refresh: refresh.expose_secret().to_owned(),
                expires: *expires,
                project_id: project_id.clone(),
                email: email.clone(),
                allowed_hosts: allowed_hosts.clone(),
                extra: extra.clone(),
            },
        };
        let serialized = serde_json::to_string(&dto);
        dto.zeroize_secrets();
        serialized
    }

    /// Reconstructs a `Credential` from encrypted `CredentialStore` JSON, populating provider
    /// default `allowed_hosts` if none were stored.
    pub fn from_storage_json(provider: &str, raw: &str) -> Result<Self, serde_json::Error> {
        let mut dto: StoredCredentialDto = serde_json::from_str(raw)?;
        let cred = match &dto {
            StoredCredentialDto::ApiKey {
                key,
                allowed_hosts,
                metadata,
            } => Self::ApiKey {
                key: SecretString::new(key.clone()),
                allowed_hosts: if allowed_hosts.is_empty() {
                    default_allowed_hosts_for_provider(provider)
                } else {
                    allowed_hosts.clone()
                },
                metadata: metadata.clone(),
            },
            StoredCredentialDto::OAuth {
                access,
                refresh,
                expires,
                project_id,
                email,
                allowed_hosts,
                extra,
            } => Self::OAuth {
                access: SecretString::new(access.clone()),
                refresh: SecretString::new(refresh.clone()),
                expires: *expires,
                project_id: project_id.clone(),
                email: email.clone(),
                allowed_hosts: if allowed_hosts.is_empty() {
                    default_allowed_hosts_for_provider(provider)
                } else {
                    allowed_hosts.clone()
                },
                extra: extra.clone(),
            },
        };
        dto.zeroize_secrets();
        Ok(cred)
    }
}

/// Non-secret credential metadata safe for UI status views and account enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialInfo {
    pub provider: String,
    pub kind: CredentialKind,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Resolved request-time authentication material.
#[derive(Debug, Clone)]
pub struct ResolvedAuth {
    pub api_key: Option<SecretString>,
    pub headers: BTreeMap<String, String>,
    pub base_url: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub source: String,
    pub credential: Option<Credential>,
}

/// Built-in default host bindings per provider for zero-trust egress/credential enforcement.
/// Unknown providers fail closed with an empty allowlist unless explicitly configured.
pub fn default_allowed_hosts_for_provider(provider: &str) -> Vec<String> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "anthropic" => vec!["api.anthropic.com".to_owned()],
        "openai" => vec!["api.openai.com".to_owned()],
        "openai-codex" => vec!["chatgpt.com".to_owned(), "api.openai.com".to_owned()],
        "google" => vec!["generativelanguage.googleapis.com".to_owned()],
        "google-gemini-cli" | "google-antigravity" => vec![
            "cloudcode-pa.googleapis.com".to_owned(),
            "generativelanguage.googleapis.com".to_owned(),
        ],
        "google-vertex" => vec![
            "aiplatform.googleapis.com".to_owned(),
            "*.googleapis.com".to_owned(),
        ],
        "deepseek" => vec!["api.deepseek.com".to_owned()],
        "zai" | "zai-coding-cn" => {
            vec!["api.z.ai".to_owned(), "open.bigmodel.cn".to_owned()]
        }
        "openrouter" => vec![
            "openrouter.ai".to_owned(),
            "us.openrouter.ai".to_owned(),
        ],
        "github-copilot" => vec![
            "api.individual.githubcopilot.com".to_owned(),
            "api.business.githubcopilot.com".to_owned(),
            "api.enterprise.githubcopilot.com".to_owned(),
            "api.githubcopilot.com".to_owned(),
        ],
        "xai" => vec!["api.x.ai".to_owned()],
        "baseten" => vec!["inference.baseten.co".to_owned()],
        "cerebras" => vec!["api.cerebras.ai".to_owned()],
        "cloudflare-ai-gateway" => vec!["gateway.ai.cloudflare.com".to_owned()],
        "fireworks" => vec!["api.fireworks.ai".to_owned()],
        "groq" => vec!["api.groq.com".to_owned()],
        "huggingface" => vec!["router.huggingface.co".to_owned()],
        "kimi-coding" => vec!["api.kimi.com".to_owned()],
        "meta" => vec!["api.meta.ai".to_owned()],
        "minimax" => vec!["api.minimax.io".to_owned()],
        "moonshotai" => vec!["api.moonshot.ai".to_owned()],
        "nvidia" => vec!["integrate.api.nvidia.com".to_owned()],
        "opencode" | "opencode-go" => vec!["opencode.ai".to_owned()],
        "together" => vec!["api.together.ai".to_owned()],
        "typesafe" => vec!["api.typesafe.ai".to_owned()],
        "vercel-ai-gateway" => vec!["ai-gateway.vercel.sh".to_owned()],
        "azure" => vec![
            "*.openai.azure.com".to_owned(),
            "*.services.ai.azure.com".to_owned(),
        ],
        "mistral" => vec!["api.mistral.ai".to_owned()],
        "amazon-bedrock" => vec!["*.amazonaws.com".to_owned()],
        _ => Vec::new(),
    }
}

fn extract_normalized_host(host_or_url: &str) -> Option<String> {
    let trimmed = host_or_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).ok()?;
        return parsed
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase());
    }
    let host_only = trimmed.split('/').next().unwrap_or(trimmed);
    let without_port = match host_only.rsplit_once(':') {
        Some((h, port)) if !h.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host_only,
    };
    let clean = without_port.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Verifies whether `host_or_url` matches at least one entry in `allowed_hosts`.
/// Supports exact hostnames (`api.anthropic.com`) and subdomain wildcards (`*.googleapis.com`).
/// Fails closed (`false`) when `allowed_hosts` is empty.
pub fn host_matches_allowlist(host_or_url: &str, allowed_hosts: &[String]) -> bool {
    let Some(target_host) = extract_normalized_host(host_or_url) else {
        return false;
    };
    for pattern in allowed_hosts {
        let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if !suffix.is_empty()
                && target_host.len() > suffix.len() + 1
                && target_host.ends_with(suffix)
                && target_host.as_bytes().get(target_host.len() - suffix.len() - 1) == Some(&b'.')
            {
                return true;
            }
        } else if target_host == pat {
            return true;
        }
    }
    false
}
