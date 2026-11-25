//! Project Glossary Keeper (`GLOSSARY.md` parsing, candidate scanning, and Markdown rendering)
//! and domain-agnostic built-in module preset catalog.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use c1_proto::core::{
    GlossaryCandidateView, MemoryNodeView, ModulePresetView, ProjectModuleHookSpec,
    ProjectModuleToolSpec,
};
use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetModuleDefinition {
    pub preset: ModulePresetView,
    pub module_id: String,
    pub prompt_section: String,
    pub tools: Vec<ProjectModuleToolSpec>,
    pub hooks: Vec<ProjectModuleHookSpec>,
}

/// C1 Core ships domain-agnostic with zero hardcoded developer-specific presets;
/// projects install domain-tailored modules via `modules.upsert` or `modules.import`.
pub const C1_MODULE_PRESETS: &[PresetModuleDefinition] = &[];

pub fn find_module_preset(preset_id: &str) -> Option<PresetModuleDefinition> {
    let normalized = preset_id.trim().to_ascii_lowercase();
    C1_MODULE_PRESETS
        .iter()
        .find(|p| p.preset.preset_id == normalized)
        .cloned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlossaryEntry {
    pub term: String,
    pub definition: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlossaryChatMessage {
    pub role: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct GlossaryScanInput<'a> {
    pub messages: &'a [GlossaryChatMessage],
    pub memory_nodes: &'a [MemoryNodeView],
    pub existing_markdown: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlossaryScanResult {
    pub candidates: Vec<GlossaryCandidateView>,
    pub existing_file_found: bool,
    pub glossary_node_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlossaryRenderResult {
    pub markdown: String,
    pub term_count: u64,
}

fn looks_sensitive(text: &str) -> bool {
    static SECRET_RE: OnceLock<Option<Regex>> = OnceLock::new();
    SECRET_RE
        .get_or_init(|| {
            Regex::new(
                r"(?i)(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|BEGIN\s+[A-Z ]*PRIVATE KEY|password\s*[:=]\s*\S+|api[_-]?key\s*[:=]\s*\S+)",
            )
            .ok()
        })
        .as_ref()
        .is_some_and(|re| re.is_match(text))
}

fn normalize_term_key(term: &str) -> String {
    term.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn char_prefix_lower(s: &str, max_chars: usize) -> String {
    s.to_lowercase().chars().take(max_chars).collect()
}

/// Parses existing `GLOSSARY.md` sections (`## Term` or `- **Term**: definition`) into a
/// normalized-key map.
pub fn parse_glossary_markdown(markdown: &str) -> BTreeMap<String, GlossaryEntry> {
    static HEADING_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static BULLET_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let heading_re = HEADING_RE.get_or_init(|| Regex::new(r"^#{2,3}\s+(.+)$").ok());
    let bullet_re =
        BULLET_RE.get_or_init(|| Regex::new(r"^[-*]\s+\*\*([^*]{2,64})\*\*\s*[:—-]\s*(.+)$").ok());

    let mut map = BTreeMap::new();
    let mut current_heading: Option<String> = None;
    let mut current_body: Vec<String> = Vec::new();

    let flush_heading = |heading: &mut Option<String>,
                         body: &mut Vec<String>,
                         out: &mut BTreeMap<String, GlossaryEntry>| {
        if let Some(title) = heading.take() {
            let def = body.join(" ").trim().to_owned();
            let lower = title.to_ascii_lowercase();
            if !def.is_empty() && !lower.contains("domain invariants") && lower != "terminology" {
                out.insert(
                    normalize_term_key(&title),
                    GlossaryEntry {
                        term: title,
                        definition: def,
                    },
                );
            }
        }
        body.clear();
    };

    for raw_line in markdown.lines() {
        let line = raw_line.trim();
        if let Some(re) = heading_re.as_ref()
            && let Some(caps) = re.captures(line)
            && let Some(m) = caps.get(1)
        {
            flush_heading(&mut current_heading, &mut current_body, &mut map);
            let title = m.as_str().trim();
            let lower = title.to_ascii_lowercase();
            if lower != "terminology" && lower != "domain invariants" {
                current_heading = Some(title.to_owned());
            }
            continue;
        }
        if let Some(re) = bullet_re.as_ref()
            && let Some(caps) = re.captures(line)
            && let (Some(t_match), Some(d_match)) = (caps.get(1), caps.get(2))
        {
            flush_heading(&mut current_heading, &mut current_body, &mut map);
            let term = t_match.as_str().trim();
            let def = d_match.as_str().trim();
            if !term.is_empty() && !def.is_empty() {
                map.insert(
                    normalize_term_key(term),
                    GlossaryEntry {
                        term: term.to_owned(),
                        definition: def.to_owned(),
                    },
                );
            }
            continue;
        }
        if current_heading.is_some()
            && !line.is_empty()
            && !line.starts_with('>')
            && !line.starts_with("<!--")
        {
            current_body.push(line.to_owned());
        }
    }
    flush_heading(&mut current_heading, &mut current_body, &mut map);
    map
}

fn status_rank(status: &str) -> u8 {
    match status {
        "disputed" => 0,
        "new" => 1,
        _ => 2,
    }
}

/// Scans agreed `glossary` memory nodes, recent conversation messages, and optional `GLOSSARY.md`
/// content to produce sorted `GlossaryCandidateView` entries (`disputed`, `new`, `existing`).
pub fn scan_glossary_candidates(params: GlossaryScanInput<'_>) -> GlossaryScanResult {
    static CHAT_BOLD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CHAT_GLOSSARY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CHAT_TERM_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let existing_map = params
        .existing_markdown
        .map(parse_glossary_markdown)
        .unwrap_or_default();
    let mut by_key: BTreeMap<String, GlossaryCandidateView> = BTreeMap::new();

    let mut glossary_node_count = 0_u64;
    for node in params.memory_nodes {
        if node.kind != "glossary" {
            continue;
        }
        glossary_node_count += 1;
        let term = node.title.trim();
        let def = node.body.trim();
        if term.is_empty() || def.is_empty() || looks_sensitive(term) || looks_sensitive(def) {
            continue;
        }
        let key = normalize_term_key(term);
        let status = match existing_map.get(&key) {
            Some(file_entry) => {
                let file_lower = file_entry.definition.to_lowercase();
                let def_lower = def.to_lowercase();
                let prefix40 = char_prefix_lower(def, 40);
                if file_lower == def_lower || (!prefix40.is_empty() && file_lower.contains(&prefix40))
                {
                    "existing"
                } else {
                    "disputed"
                }
            }
            None => "new",
        };
        by_key.insert(
            key,
            GlossaryCandidateView {
                term: term.to_owned(),
                definition: def.to_owned(),
                source: format!("memory:{}", node.node_id),
                status: status.to_owned(),
            },
        );
    }

    let patterns = [
        CHAT_BOLD_RE.get_or_init(|| {
            Regex::new(r"^(?:[-*]\s+)?\*\*([A-Za-z][A-Za-z0-9 _./-]{1,48})\*\*\s*[:—-]\s*(.{8,240})$")
                .ok()
        }),
        CHAT_GLOSSARY_RE.get_or_init(|| {
            Regex::new(
                r"(?i)^Glossary\s*:\s*([A-Za-z][A-Za-z0-9 _./-]{1,48})\s*(?:=|:|-)\s*(.{8,240})$",
            )
            .ok()
        }),
        CHAT_TERM_RE.get_or_init(|| {
            Regex::new(
                r"(?i)^Term\s*:\s*([A-Za-z][A-Za-z0-9 _./-]{1,48})\s*(?:=|:|-)\s*(.{8,240})$",
            )
            .ok()
        }),
    ];

    let recent_start = params.messages.len().saturating_sub(40);
    for msg in &params.messages[recent_start..] {
        for raw_line in msg.text.lines() {
            let line = raw_line.trim();
            if line.len() < 8 || line.len() > 360 || looks_sensitive(line) {
                continue;
            }
            for rx_opt in patterns {
                let Some(rx) = rx_opt.as_ref() else {
                    continue;
                };
                let Some(caps) = rx.captures(line) else {
                    continue;
                };
                let (Some(m1), Some(m2)) = (caps.get(1), caps.get(2)) else {
                    continue;
                };
                let term = m1.as_str().trim();
                let def = m2.as_str().trim();
                let key = normalize_term_key(term);
                if let Some(prev) = by_key.get_mut(&key) {
                    let prev_lower = prev.definition.to_lowercase();
                    let def_lower = def.to_lowercase();
                    let prefix32 = char_prefix_lower(def, 32);
                    if prev_lower != def_lower
                        && (prefix32.is_empty() || !prev_lower.contains(&prefix32))
                    {
                        prev.status = "disputed".to_owned();
                    }
                    break;
                }
                let status = match existing_map.get(&key) {
                    Some(file_entry) => {
                        if file_entry.definition.eq_ignore_ascii_case(def) {
                            "existing"
                        } else {
                            "disputed"
                        }
                    }
                    None => "new",
                };
                by_key.insert(
                    key,
                    GlossaryCandidateView {
                        term: term.to_owned(),
                        definition: def.to_owned(),
                        source: format!("chat:{}", msg.role),
                        status: status.to_owned(),
                    },
                );
                break;
            }
        }
    }

    for (key, entry) in &existing_map {
        if !by_key.contains_key(key) && !looks_sensitive(&entry.definition) {
            by_key.insert(
                key.clone(),
                GlossaryCandidateView {
                    term: entry.term.clone(),
                    definition: entry.definition.clone(),
                    source: "file:GLOSSARY.md".to_owned(),
                    status: "existing".to_owned(),
                },
            );
        }
    }

    let mut candidates: Vec<GlossaryCandidateView> = by_key.into_values().collect();
    candidates.sort_by(|a, b| {
        status_rank(&a.status)
            .cmp(&status_rank(&b.status))
            .then_with(|| a.term.cmp(&b.term))
    });

    GlossaryScanResult {
        candidates,
        existing_file_found: params.existing_markdown.is_some(),
        glossary_node_count,
    }
}

/// Renders a clean `GLOSSARY.md` document from agreed `glossary` and `invariant` memory nodes.
pub fn render_glossary_markdown(
    project_name: &str,
    memory_nodes: &[MemoryNodeView],
) -> GlossaryRenderResult {
    let mut glossary_nodes: Vec<&MemoryNodeView> = memory_nodes
        .iter()
        .filter(|n| {
            n.kind == "glossary" && !looks_sensitive(&n.title) && !looks_sensitive(&n.body)
        })
        .collect();
    glossary_nodes.sort_by(|a, b| a.title.cmp(&b.title));

    let mut invariant_nodes: Vec<&MemoryNodeView> = memory_nodes
        .iter()
        .filter(|n| {
            n.kind == "decision"
                && !looks_sensitive(&n.title)
                && !looks_sensitive(&n.body)
                && (n.tags.iter().any(|t| t.eq_ignore_ascii_case("invariant"))
                    || n.title.to_ascii_lowercase().starts_with("invariant"))
        })
        .collect();
    invariant_nodes.sort_by(|a, b| a.title.cmp(&b.title));

    let mut lines = vec![
        format!("# {project_name} Glossary"),
        String::new(),
        "<!-- Maintained by C1 Glossary Keeper from agreed project memory nodes. -->".to_owned(),
        String::new(),
        "## Terminology".to_owned(),
        String::new(),
    ];

    if glossary_nodes.is_empty() {
        lines.push("_No agreed glossary terms recorded yet._".to_owned());
        lines.push(String::new());
    } else {
        for node in &glossary_nodes {
            lines.push(format!(
                "- **{}**: {}",
                node.title.trim(),
                collapse_whitespace(&node.body)
            ));
        }
        lines.push(String::new());
    }

    if !invariant_nodes.is_empty() {
        lines.push("## Domain Invariants".to_owned());
        lines.push(String::new());
        for inv in &invariant_nodes {
            lines.push(format!(
                "- **{}**: {}",
                inv.title.trim(),
                collapse_whitespace(&inv.body)
            ));
        }
        lines.push(String::new());
    }

    let term_count = (glossary_nodes.len() + invariant_nodes.len()) as u64;
    let joined = lines.join("\n");
    GlossaryRenderResult {
        markdown: format!("{}\n", joined.trim_end()),
        term_count,
    }
}
