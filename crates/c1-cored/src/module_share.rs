//! Portable project module sharing (`c1.module/1` JSON bundles and `c1mod://` deep links with
//! SHA-256 tamper verification, secret-material rejection, and strict input sanitization).

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use c1_proto::core::{ModuleImportPreview, ProjectModuleHookSpec, ProjectModuleToolSpec};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::malleability::{StoredModuleSpec, is_safe_module_id, is_safe_tool_name};

pub const MODULE_BUNDLE_FORMAT: &str = "c1.module/1";
const MAX_BUNDLE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalModulePayload {
    format: String,
    module_id: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prompt_section: Option<String>,
    tools: Vec<ProjectModuleToolSpec>,
    hooks: Vec<ProjectModuleHookSpec>,
}

/// Verified portable module bundle (`c1.module/1`) including its canonical SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortableModuleBundle {
    pub format: String,
    pub module_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_section: Option<String>,
    pub tools: Vec<ProjectModuleToolSpec>,
    pub hooks: Vec<ProjectModuleHookSpec>,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedModuleBundle {
    pub bundle_json: String,
    pub deep_link: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModuleImport {
    pub bundle: PortableModuleBundle,
    pub preview: ModuleImportPreview,
}

fn contains_secret_like_material(text: &str) -> bool {
    static SECRET_RE: OnceLock<Option<Regex>> = OnceLock::new();
    SECRET_RE
        .get_or_init(|| {
            Regex::new(
                r"(?i)(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN\s+[A-Z ]*PRIVATE KEY)",
            )
            .ok()
        })
        .as_ref()
        .is_some_and(|re| re.is_match(text))
}

fn compute_payload_sha256(payload: &CanonicalModulePayload) -> Result<String, String> {
    let canonical_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical_bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn format_c1mod_deep_link(bundle: &PortableModuleBundle) -> Result<String, String> {
    let compact = serde_json::to_vec(bundle).map_err(|e| e.to_string())?;
    let encoded = URL_SAFE_NO_PAD.encode(&compact);
    Ok(format!(
        "c1mod://install?bundle={encoded}&sha256={}",
        bundle.sha256
    ))
}

fn summarize_capabilities(bundle: &PortableModuleBundle) -> Vec<String> {
    let mut caps = Vec::new();
    if bundle
        .prompt_section
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        caps.push("Adds project prompt guidance section".to_owned());
    }
    for tool in &bundle.tools {
        match tool.kind.as_str() {
            "exec_template" => {
                let tpl = tool.command_template.as_deref().unwrap_or("default");
                caps.push(format!(
                    "Tool `{}`: Executor command template (approval-gated) — {tpl}",
                    tool.name
                ));
            }
            "memory_query" => {
                caps.push(format!(
                    "Tool `{}`: Read-only project FTS5 memory query",
                    tool.name
                ));
            }
            _ => {
                caps.push(format!(
                    "Tool `{}`: Appends project timeline events (approval-gated)",
                    tool.name
                ));
            }
        }
    }
    for hook in &bundle.hooks {
        if hook.trigger == "afterRun" {
            let ev = hook.event_kind.as_deref().unwrap_or("run_completed");
            caps.push(format!("Hook `afterRun`: Records timeline event ({ev})"));
        } else {
            caps.push("Hook `onYield`: Runs independent read-only verifier".to_owned());
        }
    }
    if caps.is_empty() {
        caps.push("Declarative module with no active tools or hooks".to_owned());
    }
    caps
}

/// Exports a `StoredModuleSpec` into a formatted `c1.module/1` JSON bundle and a `c1mod://`
/// base64url deep link protected by a canonical SHA-256 digest.
pub fn export_module_bundle(spec: &StoredModuleSpec) -> Result<ExportedModuleBundle, String> {
    let module_id = spec.module_id.trim().to_ascii_lowercase();
    if !is_safe_module_id(&module_id) {
        return Err(format!("Invalid moduleId in spec: {}", spec.module_id));
    }
    let name = spec.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 80 {
        return Err("Module name must be between 1 and 80 characters".to_owned());
    }
    let prompt_section = spec
        .prompt_section
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let tools: Vec<ProjectModuleToolSpec> = spec
        .tools
        .iter()
        .map(|t| ProjectModuleToolSpec {
            name: t.name.clone(),
            description: t.description.clone(),
            kind: t.kind.clone(),
            command_template: t.command_template.clone(),
            memory_kind: t.memory_kind.clone(),
            event_kind: t.event_kind.clone(),
        })
        .collect();

    let hooks: Vec<ProjectModuleHookSpec> = spec
        .hooks
        .iter()
        .map(|h| ProjectModuleHookSpec {
            trigger: h.trigger.clone(),
            action: h.action.clone(),
            event_kind: h.event_kind.clone(),
            continue_on_concerns: h.continue_on_concerns.then_some(true),
        })
        .collect();

    let payload = CanonicalModulePayload {
        format: MODULE_BUNDLE_FORMAT.to_owned(),
        module_id: module_id.clone(),
        name: name.clone(),
        prompt_section: prompt_section.clone(),
        tools: tools.clone(),
        hooks: hooks.clone(),
    };
    let sha256 = compute_payload_sha256(&payload)?;
    let bundle = PortableModuleBundle {
        format: MODULE_BUNDLE_FORMAT.to_owned(),
        module_id,
        name,
        prompt_section,
        tools,
        hooks,
        sha256: sha256.clone(),
    };

    let bundle_json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    if contains_secret_like_material(&bundle_json) {
        return Err("Refusing to export module bundle containing secret-like material".to_owned());
    }
    if bundle_json.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "Module bundle exceeds {MAX_BUNDLE_BYTES} byte portability limit"
        ));
    }
    let deep_link = format_c1mod_deep_link(&bundle)?;
    Ok(ExportedModuleBundle {
        bundle_json,
        deep_link,
        sha256,
    })
}

fn decode_base64url_str(encoded: &str) -> Result<String, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| URL_SAFE.decode(encoded))
        .map_err(|_| "Invalid base64url payload in module deep link".to_owned())?;
    String::from_utf8(bytes).map_err(|_| "Module deep link payload is not valid UTF-8".to_owned())
}

fn extract_link_payload_and_digest(trimmed: &str) -> Result<(String, Option<String>), String> {
    let parsed_url =
        Url::parse(trimmed).map_err(|_| "Malformed module deep link URL".to_owned())?;
    let scheme = parsed_url.scheme();
    let host = parsed_url.host_str().unwrap_or_default();
    let path = parsed_url.path();
    let route = format!("{host}{path}");

    match scheme {
        "c1mod" => {
            let mut bundle_param: Option<String> = None;
            let mut sha_param: Option<String> = None;
            for (k, v) in parsed_url.query_pairs() {
                if k == "bundle" && !v.is_empty() {
                    bundle_param = Some(v.into_owned());
                } else if k == "sha256" && !v.is_empty() {
                    sha_param = Some(v.into_owned());
                }
            }
            if let Some(encoded) = bundle_param {
                if !matches!(
                    route.as_str(),
                    "install" | "module/install" | "v1" | "v1/install"
                ) {
                    return Err(format!("Unsupported c1mod:// deep link route: {route}"));
                }
                let decoded = decode_base64url_str(&encoded)?;
                return Ok((decoded, sha_param));
            }
            // Also support compact `c1mod://v1/<base64url>?sha256=<hex>` path form.
            if let Some(encoded_seg) = path.strip_prefix('/').filter(|s| !s.is_empty())
                && (host == "v1" || host == "bundle")
            {
                let decoded = decode_base64url_str(encoded_seg)?;
                return Ok((decoded, sha_param));
            }
            Err("c1mod:// link is missing required bundle payload".to_owned())
        }
        "c1" => {
            if route != "module/install" {
                return Err(format!("Unsupported c1:// deep link route: {route}"));
            }
            let mut bundle_param: Option<String> = None;
            let mut sha_param: Option<String> = None;
            for (k, v) in parsed_url.query_pairs() {
                if k == "bundle" && !v.is_empty() {
                    bundle_param = Some(v.into_owned());
                } else if k == "sha256" && !v.is_empty() {
                    sha_param = Some(v.into_owned());
                }
            }
            let encoded = bundle_param
                .ok_or_else(|| "c1://module/install link is missing required bundle parameter".to_owned())?;
            let decoded = decode_base64url_str(&encoded)?;
            Ok((decoded, sha_param))
        }
        other => Err(format!("Unsupported module link scheme: {other}")),
    }
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses, sanitizes, and verifies either a raw `c1.module/1` JSON bundle or a `c1mod://`
/// (or `c1://module/install`) deep link. Rejects tampered digests, unsafe IDs/tools/hooks,
/// oversized payloads, and secret-like strings.
pub fn parse_module_bundle_or_link(raw_input: &str) -> Result<ParsedModuleImport, String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err("Module bundle JSON or c1mod:// deep link is required".to_owned());
    }
    if trimmed.len() > MAX_BUNDLE_BYTES * 2 {
        return Err("Module bundle input exceeds size limit".to_owned());
    }

    let is_c1mod_link = trimmed.starts_with("c1mod://");
    let (json_text, link_sha256) =
        if is_c1mod_link || trimmed.starts_with("c1://") {
            extract_link_payload_and_digest(trimmed)?
        } else {
            (trimmed.to_owned(), None)
        };

    if json_text.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "Decoded module bundle exceeds {MAX_BUNDLE_BYTES} byte limit"
        ));
    }
    if contains_secret_like_material(&json_text) {
        return Err("Refusing module bundle containing secret-like credentials".to_owned());
    }

    let parsed_val: serde_json::Value =
        serde_json::from_str(&json_text).map_err(|_| "Module bundle is not valid JSON".to_owned())?;
    let obj = parsed_val
        .as_object()
        .ok_or_else(|| "Module bundle must be a JSON object".to_owned())?;

    let format_str = obj
        .get("format")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if format_str != MODULE_BUNDLE_FORMAT {
        return Err(format!("Unsupported module bundle format: {format_str}"));
    }

    let declared_sha = obj
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if let Some(ref l_sha) = link_sha256 {
        let norm_link = l_sha.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&norm_link) {
            return Err("Malformed SHA-256 digest in module deep link".to_owned());
        }
        if let Some(ref b_sha) = declared_sha
            && *b_sha != norm_link
        {
            return Err("Module deep-link SHA-256 digest does not match bundle digest".to_owned());
        }
    }

    let expected_sha = link_sha256
        .map(|s| s.trim().to_ascii_lowercase())
        .or(declared_sha);
    if is_c1mod_link && expected_sha.is_none() {
        return Err("c1mod:// module bundle is missing required SHA-256 digest".to_owned());
    }
    if let Some(ref sha) = expected_sha {
        if !is_valid_sha256_hex(sha) {
            return Err("Invalid SHA-256 digest in module bundle".to_owned());
        }
        // Verify digest against the exact raw deserialized payload BEFORE clamping/sanitizing
        // so any byte-level tampering of fields inside the bundle is caught immediately.
        let raw_payload: CanonicalModulePayload = serde_json::from_value(parsed_val.clone())
            .map_err(|_| "Malformed canonical fields in module bundle".to_owned())?;
        let actual_raw_sha = compute_payload_sha256(&raw_payload)?;
        if &actual_raw_sha != sha {
            return Err(format!(
                "Module bundle SHA-256 digest mismatch (expected {sha}, computed {actual_raw_sha})"
            ));
        }
    }

    let raw_module_id = obj
        .get("moduleId")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let module_id = raw_module_id.trim().to_ascii_lowercase();
    if !is_safe_module_id(&module_id) {
        return Err(format!("Invalid moduleId in bundle: {raw_module_id}"));
    }

    let name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    let name_chars = name.chars().count();
    if name_chars == 0 || name_chars > 80 {
        return Err("Module name must be between 1 and 80 characters".to_owned());
    }

    let prompt_section = obj
        .get("promptSection")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(4_000).collect::<String>());

    let raw_tools = match obj.get("tools") {
        Some(serde_json::Value::Array(arr)) => arr.as_slice(),
        None => &[],
        Some(_) => return Err("Module bundle tools field must be an array".to_owned()),
    };
    if raw_tools.len() > 8 {
        return Err("Module bundle may declare at most 8 tools".to_owned());
    }

    let mut tools = Vec::with_capacity(raw_tools.len());
    for raw_tool in raw_tools {
        let t = raw_tool
            .as_object()
            .ok_or_else(|| "Invalid tool entry in module bundle".to_owned())?;
        let t_name = t
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if !is_safe_tool_name(t_name) {
            return Err(format!("Invalid tool name in module bundle: {t_name}"));
        }
        let kind = t
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if !matches!(kind, "exec_template" | "memory_query" | "timeline_append") {
            return Err(format!("Unsupported tool kind in module bundle: {kind}"));
        }
        let description = t
            .get("description")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(t_name)
            .to_owned();
        let command_template = t
            .get("commandTemplate")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let memory_kind = t
            .get("memoryKind")
            .and_then(serde_json::Value::as_str)
            .filter(|k| matches!(*k, "fact" | "decision" | "glossary" | "note"))
            .map(str::to_owned);
        let event_kind = t
            .get("eventKind")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        tools.push(ProjectModuleToolSpec {
            name: t_name.to_owned(),
            description,
            kind: kind.to_owned(),
            command_template,
            memory_kind,
            event_kind,
        });
    }

    let raw_hooks = match obj.get("hooks") {
        Some(serde_json::Value::Array(arr)) => arr.as_slice(),
        None => &[],
        Some(_) => return Err("Module bundle hooks field must be an array".to_owned()),
    };
    if raw_hooks.len() > 4 {
        return Err("Module bundle may declare at most 4 hooks".to_owned());
    }

    let mut hooks = Vec::with_capacity(raw_hooks.len());
    for raw_hook in raw_hooks {
        let h = raw_hook
            .as_object()
            .ok_or_else(|| "Invalid hook entry in module bundle".to_owned())?;
        let trigger = h
            .get("trigger")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let action = h
            .get("action")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if !(trigger == "afterRun" && action == "record_timeline")
            && !(trigger == "onYield" && action == "verify_answer")
        {
            return Err(format!("Unsupported hook combination: {trigger}/{action}"));
        }
        let event_kind = h
            .get("eventKind")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let continue_on_concerns = h
            .get("continueOnConcerns")
            .and_then(serde_json::Value::as_bool)
            .filter(|&b| b);
        hooks.push(ProjectModuleHookSpec {
            trigger: trigger.to_owned(),
            action: action.to_owned(),
            event_kind,
            continue_on_concerns,
        });
    }

    let sanitized_payload = CanonicalModulePayload {
        format: MODULE_BUNDLE_FORMAT.to_owned(),
        module_id: module_id.clone(),
        name: name.clone(),
        prompt_section: prompt_section.clone(),
        tools: tools.clone(),
        hooks: hooks.clone(),
    };
    let computed_sha = compute_payload_sha256(&sanitized_payload)?;
    if let Some(ref exp) = expected_sha
        && exp != &computed_sha
    {
        return Err("Module bundle SHA-256 digest failed post-sanitization check".to_owned());
    }

    let normalized = PortableModuleBundle {
        format: MODULE_BUNDLE_FORMAT.to_owned(),
        module_id: module_id.clone(),
        name: name.clone(),
        prompt_section: prompt_section.clone(),
        tools: tools.clone(),
        hooks: hooks.clone(),
        sha256: computed_sha,
    };
    let bundle_json = serde_json::to_string_pretty(&normalized).map_err(|e| e.to_string())?;
    let deep_link = format_c1mod_deep_link(&normalized)?;
    let capabilities = summarize_capabilities(&normalized);

    Ok(ParsedModuleImport {
        bundle: normalized,
        preview: ModuleImportPreview {
            module_id,
            name,
            prompt_section,
            tool_count: tools.len() as u64,
            hook_count: hooks.len() as u64,
            capabilities,
            bundle_json,
            deep_link,
        },
    })
}
