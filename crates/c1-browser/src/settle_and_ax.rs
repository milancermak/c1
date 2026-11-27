use std::collections::BTreeMap;

use c1_proto::browser::BrowserReadMode;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::profiles::redact_url_query_secrets;

const MAX_NAME_CHARS: usize = 140;
const MAX_VALUE_CHARS: usize = 100;
const MAX_AXTREE_LINES: usize = 600;
const MAX_MARKDOWN_CHARS: usize = 32_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRefTarget {
    pub ref_id: String,
    pub role: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_node_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub css_selector: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CompressedSnapshot {
    pub outline: String,
    pub refs: BTreeMap<String, SnapshotRefTarget>,
}

/// JavaScript helper evaluated in the page to collect structured Markdown, headings (`toc`),
/// sections, interactive fallback targets (including React/JS click listeners while strictly
/// excluding `display: none`, `visibility: hidden`, `[aria-hidden="true"]`, and zero-box traps),
/// and WebMCP tool declarations (`navigator.modelContext`).
pub const PAGE_INSPECT_SCRIPT: &str = r#"(() => {
  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    if (el.closest('[aria-hidden="true"], [hidden], template')) return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0.5 && r.height > 0.5;
  };

  const cssPath = (el) => {
    if (el.id && document.querySelectorAll('#' + CSS.escape(el.id)).length === 1) {
      return '#' + CSS.escape(el.id);
    }
    const testId = el.getAttribute('data-testid') || el.getAttribute('data-test');
    if (testId) {
      const sel = `[data-testid="${CSS.escape(testId)}"]`;
      if (document.querySelectorAll(sel).length === 1) return sel;
    }
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.documentElement && parts.length < 6) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) {
        part += '#' + CSS.escape(cur.id);
        parts.unshift(part);
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const sameTag = Array.from(parent.children).filter(c => c.tagName === cur.tagName);
        if (sameTag.length > 1) {
          part += `:nth-of-type(${sameTag.indexOf(cur) + 1})`;
        }
      }
      parts.unshift(part);
      cur = parent;
    }
    return parts.join(' > ');
  };

  const headings = [];
  const blocks = [];
  const walk = (node) => {
    if (!node) return;
    if (node.nodeType === 1) {
      const tag = node.tagName.toLowerCase();
      if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'svg') return;
      const st = window.getComputedStyle(node);
      if (st && (st.display === 'none' || st.visibility === 'hidden')) return;
      if (/^h[1-6]$/.test(tag)) {
        const level = parseInt(tag[1], 10);
        const text = (node.innerText || node.textContent || '').replace(/\s+/g, ' ').trim();
        if (text) {
          headings.push({ level, text });
          blocks.push({ kind: 'heading', level, text });
        }
        return;
      }
      if (tag === 'p' || tag === 'li' || tag === 'blockquote' || tag === 'pre' || tag === 'tr') {
        const text = (node.innerText || node.textContent || '').replace(/\s+/g, ' ').trim();
        if (text) {
          blocks.push({ kind: tag, level: 0, text });
        }
        return;
      }
    }
    for (const child of node.childNodes || []) {
      walk(child);
    }
  };
  if (document.body) walk(document.body);

  const interactives = [];
  const candidates = document.querySelectorAll(
    'a[href], button, input:not([type="hidden"]), textarea, select, summary, [role="button"], [role="link"], [role="tab"], [role="checkbox"], [role="menuitem"], [onclick]'
  );
  for (const el of candidates) {
    if (interactives.length >= 250) break;
    if (!isVisible(el)) continue;
    const tag = el.tagName.toLowerCase();
    const typeAttr = (el.getAttribute('type') || '').toLowerCase();
    const role = (el.getAttribute('role') || (
      tag === 'a' ? 'link' :
      tag === 'button' || typeAttr === 'submit' || typeAttr === 'button' ? 'button' :
      tag === 'select' ? 'combobox' :
      typeAttr === 'checkbox' ? 'checkbox' :
      typeAttr === 'radio' ? 'radio' : 'textbox'
    )).toLowerCase();
    const rawName = (
      el.getAttribute('aria-label') ||
      (el.labels && el.labels[0] ? el.labels[0].innerText : '') ||
      el.getAttribute('placeholder') ||
      el.innerText ||
      el.getAttribute('title') ||
      el.getAttribute('name') ||
      ''
    ).replace(/\s+/g, ' ').trim();
    const isSecretInput = typeAttr === 'password' || (el.getAttribute('autocomplete') || '').includes('one-time-code');
    const val = isSecretInput ? '[REDACTED]' : (typeof el.value === 'string' ? el.value : '');
    const href = tag === 'a' ? (el.href || '') : '';
    interactives.push({
      role,
      name: rawName.slice(0, 160),
      value: val.slice(0, 120),
      href: href.slice(0, 240),
      disabled: !!el.disabled,
      selector: cssPath(el),
    });
  }

  const webmcp = [];
  try {
    const mc = navigator.modelContext;
    if (mc && Array.isArray(mc.tools)) {
      for (const t of mc.tools.slice(0, 32)) {
        if (t && typeof t.name === 'string') {
          webmcp.push({
            name: t.name,
            description: typeof t.description === 'string' ? t.description.slice(0, 240) : '',
            inputSchema: t.inputSchema && typeof t.inputSchema === 'object' ? t.inputSchema : undefined,
          });
        }
      }
    }
  } catch (_) {}

  const bodyText = document.body ? (document.body.innerText || '').replace(/\s+\n/g, '\n').trim() : '';
  return {
    url: location.href,
    title: document.title || '',
    readyState: document.readyState || '',
    headings,
    blocks,
    interactives,
    webmcp,
    bodyText: bodyText.slice(0, 40000),
  };
})()"#;

fn truncate_clean(input: &str, max_chars: usize) -> String {
    let collapsed = input.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut out: String = collapsed.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

fn is_actionable_ax_role(role: &str) -> bool {
    matches!(
        role,
        "button"
            | "link"
            | "textbox"
            | "searchbox"
            | "combobox"
            | "checkbox"
            | "radio"
            | "switch"
            | "tab"
            | "menuitem"
            | "menuitemcheckbox"
            | "menuitemradio"
            | "option"
            | "slider"
            | "spinbutton"
    )
}

fn is_structural_noise_role(role: &str) -> bool {
    matches!(
        role,
        "none"
            | "presentation"
            | "generic"
            | "InlineTextBox"
            | "inlinetextbox"
            | "LineBreak"
            | "linebreak"
            | "LayoutTable"
            | "LayoutTableRow"
            | "LayoutTableCell"
    )
}

/// Compresses a raw CDP `Accessibility.getFullAXTree` `nodes` array plus visible DOM interactive
/// fallbacks into a token-lean `@e1` outline (`3x-20x` smaller than raw snapshots).
pub fn compress_ax_and_dom_snapshot(
    ax_nodes: &[JsonValue],
    dom_inspect: &JsonValue,
) -> CompressedSnapshot {
    let mut lines: Vec<String> = Vec::new();
    let mut refs: BTreeMap<String, SnapshotRefTarget> = BTreeMap::new();
    let mut next_ref: usize = 1;
    let mut seen_labels: Vec<(String, String)> = Vec::new();

    for node in ax_nodes {
        if lines.len() >= MAX_AXTREE_LINES {
            break;
        }
        if node
            .get("ignored")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let role = node
            .get("role")
            .and_then(|r| r.get("value"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        if role.is_empty() || is_structural_noise_role(role) {
            continue;
        }
        let role_lower = role.to_ascii_lowercase();
        let name = node
            .get("name")
            .and_then(|n| n.get("value"))
            .and_then(JsonValue::as_str)
            .map(|s| truncate_clean(s, MAX_NAME_CHARS))
            .unwrap_or_default();
        let value = node
            .get("value")
            .and_then(|v| v.get("value"))
            .and_then(JsonValue::as_str)
            .map(|s| truncate_clean(s, MAX_VALUE_CHARS))
            .unwrap_or_default();
        let backend_node_id = node.get("backendDOMNodeId").and_then(JsonValue::as_u64);

        if is_actionable_ax_role(&role_lower) {
            if name.is_empty() && value.is_empty() && backend_node_id.is_none() {
                continue;
            }
            let ref_id = format!("e{next_ref}");
            next_ref += 1;
            seen_labels.push((role_lower.clone(), name.clone()));
            refs.insert(
                ref_id.clone(),
                SnapshotRefTarget {
                    ref_id: ref_id.clone(),
                    role: role_lower.clone(),
                    name: name.clone(),
                    backend_node_id,
                    css_selector: None,
                },
            );
            let mut line = format!("@{ref_id} [{role_lower}]");
            if !name.is_empty() {
                line.push_str(&format!(" \"{name}\""));
            }
            if !value.is_empty() && value != name {
                line.push_str(&format!(" value=\"{value}\""));
            }
            lines.push(line);
        } else if matches!(
            role_lower.as_str(),
            "heading" | "statictext" | "paragraph" | "listitem" | "cell" | "columnheader"
        ) && !name.is_empty()
        {
            if role_lower == "heading" {
                lines.push(format!("# {name}"));
            } else if lines.last().is_none_or(|prev| !prev.contains(&name)) {
                lines.push(format!("- {name}"));
            }
        }
    }

    // Merge visible DOM interactives (e.g., `<div onclick>` or elements when headless AXTree is sparse).
    if let Some(dom_items) = dom_inspect
        .get("interactives")
        .and_then(JsonValue::as_array)
    {
        for item in dom_items {
            if lines.len() >= MAX_AXTREE_LINES {
                break;
            }
            let role = item
                .get("role")
                .and_then(JsonValue::as_str)
                .unwrap_or("button")
                .to_ascii_lowercase();
            let name = item
                .get("name")
                .and_then(JsonValue::as_str)
                .map(|s| truncate_clean(s, MAX_NAME_CHARS))
                .unwrap_or_default();
            let selector = item
                .get("selector")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned();
            if selector.is_empty() {
                continue;
            }
            if !name.is_empty() && seen_labels.iter().any(|(r, n)| r == &role && n == &name) {
                // Attach fallback CSS selector to the existing AX ref if it had none!
                for entry in refs.values_mut() {
                    if entry.css_selector.is_none() && entry.role == role && entry.name == name {
                        entry.css_selector = Some(selector.clone());
                        break;
                    }
                }
                continue;
            }
            let ref_id = format!("e{next_ref}");
            next_ref += 1;
            seen_labels.push((role.clone(), name.clone()));
            let value = item
                .get("value")
                .and_then(JsonValue::as_str)
                .map(|s| truncate_clean(s, MAX_VALUE_CHARS))
                .unwrap_or_default();
            let href = item
                .get("href")
                .and_then(JsonValue::as_str)
                .map(redact_url_query_secrets)
                .unwrap_or_default();

            refs.insert(
                ref_id.clone(),
                SnapshotRefTarget {
                    ref_id: ref_id.clone(),
                    role: role.clone(),
                    name: name.clone(),
                    backend_node_id: None,
                    css_selector: Some(selector),
                },
            );
            let mut line = format!("@{ref_id} [{role}]");
            if !name.is_empty() {
                line.push_str(&format!(" \"{name}\""));
            }
            if !value.is_empty() && value != name {
                line.push_str(&format!(" value=\"{value}\""));
            }
            if !href.is_empty() && role == "link" {
                line.push_str(&format!(" -> {}", truncate_clean(&href, 96)));
            }
            lines.push(line);
        }
    }

    if lines.is_empty()
        && let Some(body) = dom_inspect
            .get("bodyText")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
    {
        for raw_line in body.lines().take(80) {
            let trimmed = raw_line.trim();
            if !trimmed.is_empty() {
                lines.push(truncate_clean(trimmed, MAX_NAME_CHARS));
            }
        }
    }

    CompressedSnapshot {
        outline: lines.join("\n"),
        refs,
    }
}

/// Formats bounded non-AXTree reading views (`markdown`, `toc`, `section`, `focus`).
pub fn render_reading_mode(
    mode: BrowserReadMode,
    dom_inspect: &JsonValue,
    section_query: Option<&str>,
    focus_query: Option<&str>,
) -> String {
    let blocks = dom_inspect
        .get("blocks")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();

    match mode {
        BrowserReadMode::Toc => {
            let mut out = Vec::new();
            if let Some(headings) = dom_inspect.get("headings").and_then(JsonValue::as_array) {
                for h in headings {
                    let level = h.get("level").and_then(JsonValue::as_u64).unwrap_or(1);
                    let text = h.get("text").and_then(JsonValue::as_str).unwrap_or("");
                    if !text.is_empty() {
                        let hashes = "#".repeat(usize::try_from(level.clamp(1, 6)).unwrap_or(1));
                        out.push(format!("{hashes} {text}"));
                    }
                }
            }
            if out.is_empty() {
                "(no headings found)".to_owned()
            } else {
                out.join("\n")
            }
        }
        BrowserReadMode::Section => {
            let needle = section_query.unwrap_or("").trim().to_ascii_lowercase();
            if needle.is_empty() {
                return render_reading_mode(BrowserReadMode::Markdown, dom_inspect, None, None);
            }
            let mut active_level: Option<u64> = None;
            let mut out = Vec::new();
            for b in &blocks {
                let kind = b.get("kind").and_then(JsonValue::as_str).unwrap_or("");
                let level = b.get("level").and_then(JsonValue::as_u64).unwrap_or(0);
                let text = b.get("text").and_then(JsonValue::as_str).unwrap_or("");
                if kind == "heading" {
                    if let Some(cur_lvl) = active_level {
                        if level <= cur_lvl {
                            break;
                        }
                    } else if text.to_ascii_lowercase().contains(&needle) {
                        active_level = Some(level);
                    }
                }
                if active_level.is_some() && !text.is_empty() {
                    if kind == "heading" {
                        let hashes = "#".repeat(usize::try_from(level.clamp(1, 6)).unwrap_or(1));
                        out.push(format!("{hashes} {text}"));
                    } else {
                        out.push(text.to_owned());
                    }
                }
            }
            if out.is_empty() {
                format!("(section matching '{}' not found)", section_query.unwrap_or(""))
            } else {
                out.join("\n\n")
            }
        }
        BrowserReadMode::Focus => {
            let terms: Vec<String> = focus_query
                .unwrap_or("")
                .split_whitespace()
                .map(|t| t.to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if terms.is_empty() {
                return render_reading_mode(BrowserReadMode::Markdown, dom_inspect, None, None);
            }
            let mut current_heading = String::new();
            let mut scored: Vec<(usize, String)> = Vec::new();
            for b in &blocks {
                let kind = b.get("kind").and_then(JsonValue::as_str).unwrap_or("");
                let text = b.get("text").and_then(JsonValue::as_str).unwrap_or("");
                if kind == "heading" {
                    current_heading = text.to_owned();
                    continue;
                }
                let lower = text.to_ascii_lowercase();
                let hits = terms.iter().filter(|t| lower.contains(t.as_str())).count();
                if hits > 0 {
                    let formatted = if current_heading.is_empty() {
                        text.to_owned()
                    } else {
                        format!("[{current_heading}] {text}")
                    };
                    scored.push((hits, formatted));
                }
            }
            scored.sort_by_key(|a| std::cmp::Reverse(a.0));
            if scored.is_empty() {
                format!("(no passages matched focus '{}')", focus_query.unwrap_or(""))
            } else {
                scored
                    .into_iter()
                    .take(15)
                    .map(|(_, s)| s)
                    .collect::<Vec<_>>()
                    .join("\n\n")
            }
        }
        BrowserReadMode::Markdown | BrowserReadMode::Axtree => {
            let mut out = String::new();
            for b in &blocks {
                let kind = b.get("kind").and_then(JsonValue::as_str).unwrap_or("");
                let level = b.get("level").and_then(JsonValue::as_u64).unwrap_or(1);
                let text = b.get("text").and_then(JsonValue::as_str).unwrap_or("");
                if text.is_empty() {
                    continue;
                }
                let entry = if kind == "heading" {
                    let hashes = "#".repeat(usize::try_from(level.clamp(1, 6)).unwrap_or(1));
                    format!("{hashes} {text}\n\n")
                } else if kind == "li" {
                    format!("- {text}\n")
                } else {
                    format!("{text}\n\n")
                };
                if out.len().saturating_add(entry.len()) > MAX_MARKDOWN_CHARS {
                    out.push_str("\n…[truncated]");
                    break;
                }
                out.push_str(&entry);
            }
            if out.trim().is_empty() {
                dom_inspect
                    .get("bodyText")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(MAX_MARKDOWN_CHARS)
                    .collect()
            } else {
                out.trim().to_owned()
            }
        }
    }
}

/// Computes a compact line-level delta (`+` added lines / `-` removed lines) against a prior read.
/// Returns `(diff_text, true)` when identical so scheduled monitors pay near-zero tokens.
pub fn compute_since_last_diff(previous: Option<&str>, current: &str) -> (String, bool) {
    let Some(prev) = previous else {
        return (current.to_owned(), false);
    };
    if prev == current {
        return ("unchanged".to_owned(), true);
    }
    let prev_lines: Vec<&str> = prev.lines().collect();
    let cur_lines: Vec<&str> = current.lines().collect();
    let mut delta = Vec::new();
    for line in &cur_lines {
        if !prev_lines.contains(line) {
            delta.push(format!("+ {line}"));
        }
    }
    for line in &prev_lines {
        if !cur_lines.contains(line) {
            delta.push(format!("- {line}"));
        }
    }
    if delta.is_empty() {
        ("unchanged".to_owned(), true)
    } else {
        (delta.into_iter().take(200).collect::<Vec<_>>().join("\n"), false)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn axtree_compression_folds_noise_assigns_refs_and_excludes_ignored() {
        let ax_nodes = vec![
            json!({ "role": { "value": "generic" }, "name": { "value": "wrapper" } }),
            json!({ "ignored": true, "role": { "value": "button" }, "name": { "value": "SECRET HIDDEN" }, "backendDOMNodeId": 99 }),
            json!({ "role": { "value": "heading" }, "name": { "value": "Welcome" } }),
            json!({ "role": { "value": "button" }, "name": { "value": "Sign in" }, "backendDOMNodeId": 12 }),
            json!({ "role": { "value": "textbox" }, "name": { "value": "Email" }, "value": { "value": "a@b.co" }, "backendDOMNodeId": 15 }),
        ];
        let dom = json!({
            "interactives": [
                { "role": "button", "name": "Sign in", "selector": "#signin-btn", "value": "", "href": "" },
                { "role": "button", "name": "React Div Action", "selector": "div.card > div:nth-of-type(2)", "value": "", "href": "" }
            ]
        });

        let snap = compress_ax_and_dom_snapshot(&ax_nodes, &dom);
        assert!(!snap.outline.contains("SECRET HIDDEN"));
        assert!(snap.outline.contains("# Welcome"));
        assert!(snap.outline.contains("@e1 [button] \"Sign in\""));
        assert!(snap.outline.contains("@e2 [textbox] \"Email\" value=\"a@b.co\""));
        assert!(snap.outline.contains("@e3 [button] \"React Div Action\""));
        assert_eq!(
            snap.refs.get("e1").unwrap().css_selector.as_deref(),
            Some("#signin-btn")
        );
    }

    #[test]
    fn reading_modes_and_since_last_diff_are_compact() {
        let dom = json!({
            "headings": [
                { "level": 1, "text": "Overview" },
                { "level": 2, "text": "Pricing Tiers" },
                { "level": 2, "text": "FAQ" }
            ],
            "blocks": [
                { "kind": "heading", "level": 1, "text": "Overview" },
                { "kind": "p", "level": 0, "text": "Intro paragraph." },
                { "kind": "heading", "level": 2, "text": "Pricing Tiers" },
                { "kind": "p", "level": 0, "text": "Pro costs 29 USD per month." },
                { "kind": "heading", "level": 2, "text": "FAQ" },
                { "kind": "p", "level": 0, "text": "Cancel anytime." }
            ]
        });

        let toc = render_reading_mode(BrowserReadMode::Toc, &dom, None, None);
        assert_eq!(toc, "# Overview\n## Pricing Tiers\n## FAQ");

        let sec = render_reading_mode(BrowserReadMode::Section, &dom, Some("pricing"), None);
        assert!(sec.contains("Pro costs 29 USD"));
        assert!(!sec.contains("Cancel anytime"));

        let foc = render_reading_mode(BrowserReadMode::Focus, &dom, None, Some("cancel"));
        assert!(foc.contains("[FAQ] Cancel anytime."));

        let (same_out, same_flag) = compute_since_last_diff(Some("a\nb"), "a\nb");
        assert!(same_flag);
        assert_eq!(same_out, "unchanged");

        let (diff_out, diff_flag) = compute_since_last_diff(Some("a\nb"), "a\nc");
        assert!(!diff_flag);
        assert!(diff_out.contains("+ c"));
        assert!(diff_out.contains("- b"));
    }
}
