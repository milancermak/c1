use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Searchable document descriptor for Okapi BM25 ranking (`@earendil-works/pi-durable/search`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchableDocument {
    pub name: String,
    pub text: String,
    pub namespace_text: Option<String>,
}

impl SearchableDocument {
    pub fn new(name: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            text: text.into(),
            namespace_text: None,
        }
    }

    pub fn with_namespace(mut self, ns: impl Into<String>) -> Self {
        self.namespace_text = Some(ns.into());
        self
    }
}

const K1: f64 = 1.2;
const B: f64 = 0.75;
const NAME_WEIGHT: f64 = 3.0;
const NAMESPACE_WEIGHT: f64 = 0.5;

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "is", "it", "of", "on",
    "or", "that", "the", "this", "to", "with",
];

fn is_stop_word(word: &str) -> bool {
    STOP_WORDS.binary_search(&word).is_ok()
}

struct IndexedDoc<'a> {
    name: &'a str,
    name_terms: HashSet<String>,
    local_name_terms: Vec<String>,
    text_counts: HashMap<String, usize>,
    text_length: usize,
    namespace_terms: HashSet<String>,
}

fn index_document(doc: &SearchableDocument) -> IndexedDoc<'_> {
    let mut text_counts: HashMap<String, usize> = HashMap::new();
    let mut text_length = 0usize;
    for term in tokenize(&doc.text) {
        *text_counts.entry(term).or_insert(0) += 1;
        text_length += 1;
    }
    let last_segment = doc.name.rsplit("__").next().unwrap_or(&doc.name);
    let mut local_seen = HashSet::new();
    let mut local_name_terms = Vec::new();
    for term in tokenize(last_segment) {
        if local_seen.insert(term.clone()) {
            local_name_terms.push(term);
        }
    }
    IndexedDoc {
        name: &doc.name,
        name_terms: tokenize(&doc.name).into_iter().collect(),
        local_name_terms,
        text_counts,
        text_length,
        namespace_terms: tokenize(doc.namespace_text.as_deref().unwrap_or(""))
            .into_iter()
            .collect(),
    }
}

/// Okapi BM25 (`k1 = 1.2`, `b = 0.75`) over `text`, with `name` and `namespace_text` as separate fields.
/// Matches `@earendil-works/pi-durable/search` `rankDocuments` 1:1.
pub fn rank_documents(
    query: &str,
    documents: &[SearchableDocument],
    limit: usize,
) -> Vec<String> {
    if documents.is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut query_terms_vec = Vec::new();
    let mut query_terms = HashSet::new();
    for term in tokenize(query) {
        if query_terms.insert(term.clone()) {
            query_terms_vec.push(term);
        }
    }
    if query_terms.is_empty() {
        return Vec::new();
    }

    let indexed: Vec<IndexedDoc<'_>> = documents.iter().map(index_document).collect();
    let total_len: usize = indexed.iter().map(|d| d.text_length).sum();
    let avg_length = if total_len == 0 {
        1.0
    } else {
        (total_len as f64) / (indexed.len() as f64)
    };

    let n_docs = indexed.len() as f64;
    let mut idf: HashMap<&str, f64> = HashMap::with_capacity(query_terms_vec.len());
    let mut full_name_bonus = 0.0;
    for term in &query_terms_vec {
        let freq = indexed
            .iter()
            .filter(|doc| {
                doc.name_terms.contains(term)
                    || doc.text_counts.contains_key(term)
                    || doc.namespace_terms.contains(term)
            })
            .count() as f64;
        let term_idf = (1.0 + (n_docs - freq + 0.5) / (freq + 0.5)).ln();
        idf.insert(term.as_str(), term_idf);
        full_name_bonus += term_idf;
    }

    let exact_query = normalize_name(query);
    struct Match<'a> {
        name: &'a str,
        score: f64,
        covered: usize,
        exact: bool,
        order: usize,
    }

    let mut matches: Vec<Match<'_>> = Vec::new();
    for (order, doc) in indexed.iter().enumerate() {
        let norm = K1 * (1.0 - B + (B * (doc.text_length as f64)) / avg_length);
        let mut score = 0.0;
        let mut covered = 0usize;
        for term in &query_terms_vec {
            let count = doc.text_counts.get(term).copied().unwrap_or(0) as f64;
            let weight = (if doc.name_terms.contains(term) {
                NAME_WEIGHT
            } else {
                0.0
            }) + (if doc.namespace_terms.contains(term) {
                NAMESPACE_WEIGHT
            } else {
                0.0
            }) + (count * (K1 + 1.0)) / (count + norm);
            if weight > 0.0 {
                covered += 1;
            }
            let term_idf = idf.get(term.as_str()).copied().unwrap_or(0.0);
            score += term_idf * weight;
        }
        if score == 0.0 {
            continue;
        }
        if !doc.local_name_terms.is_empty()
            && doc.local_name_terms.iter().all(|t| query_terms.contains(t))
        {
            score += full_name_bonus;
        }
        matches.push(Match {
            name: doc.name,
            score,
            covered,
            exact: is_exact_name_query(&exact_query, doc.name),
            order,
        });
    }

    matches.sort_by(|left, right| {
        right
            .exact
            .cmp(&left.exact)
            .then_with(|| right.covered.cmp(&left.covered))
            .then_with(|| right.score.partial_cmp(&left.score).unwrap_or(Ordering::Equal))
            .then_with(|| left.order.cmp(&right.order))
    });

    matches
        .into_iter()
        .take(limit)
        .map(|m| m.name.to_owned())
        .collect()
}

/// Unicode word segmentation with camelCase identifier boundaries, English stop words, and singular stemming.
pub fn tokenize(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let split_camel = split_identifier_boundaries(text);
    let lowered = split_camel.to_lowercase();

    let mut words = Vec::new();
    let mut current = String::new();
    for ch in lowered.chars() {
        if is_cjk_char(ch) {
            if !current.is_empty() {
                push_token(&mut words, std::mem::take(&mut current));
            }
            words.push(ch.to_string());
        } else if ch.is_alphabetic() || ch.is_numeric() || is_combining_mark(ch) {
            current.push(ch);
        } else if !current.is_empty() {
            push_token(&mut words, std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        push_token(&mut words, current);
    }
    words
}

fn push_token(out: &mut Vec<String>, word: String) {
    if word.is_empty() || is_stop_word(&word) {
        return;
    }
    if word
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        out.push(stem(&word));
    } else {
        out.push(word);
    }
}

fn split_identifier_boundaries(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    for (idx, &ch) in chars.iter().enumerate() {
        if idx > 0 {
            let prev = chars[idx - 1];
            // ([a-z0-9])([A-Z])
            let lower_to_upper =
                (prev.is_ascii_lowercase() || prev.is_ascii_digit()) && ch.is_ascii_uppercase();
            // ([A-Z]+)([A-Z][a-z]) -> split before the last uppercase followed by lowercase
            let acronym_to_word = prev.is_ascii_uppercase()
                && ch.is_ascii_uppercase()
                && chars
                    .get(idx + 1)
                    .is_some_and(char::is_ascii_lowercase);
            if lower_to_upper || acronym_to_word {
                out.push(' ');
            }
        }
        out.push(ch);
    }
    out
}

fn is_combining_mark(ch: char) -> bool {
    let u = ch as u32;
    (0x0300..=0x036F).contains(&u)
        || (0x1AB0..=0x1AFF).contains(&u)
        || (0x1DC0..=0x1DFF).contains(&u)
        || (0x20D0..=0x20FF).contains(&u)
        || (0xFE20..=0xFE2F).contains(&u)
}

fn is_cjk_char(ch: char) -> bool {
    let u = ch as u32;
    (0x4E00..=0x9FFF).contains(&u)
        || (0x3400..=0x4DBF).contains(&u)
        || (0x3040..=0x30FF).contains(&u)
        || (0xAC00..=0xD7AF).contains(&u)
}

fn stem(term: &str) -> String {
    if term.len() > 4 && term.ends_with("ies") {
        return format!("{}y", &term[..term.len() - 3]);
    }
    if term.len() > 4
        && (term.ends_with("ches")
            || term.ends_with("shes")
            || term.ends_with("sses")
            || term.ends_with("xes")
            || term.ends_with("zes"))
    {
        return term[..term.len() - 2].to_owned();
    }
    if term.len() > 3 && term.ends_with('s') && !term.ends_with("ss") {
        return term[..term.len() - 1].to_owned();
    }
    term.to_owned()
}

fn normalize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' || lower == '$' {
            out.push(lower);
        } else {
            out.push('_');
        }
    }
    out
}

fn is_exact_name_query(exact_query: &str, name: &str) -> bool {
    let normalized = normalize_name(name);
    normalized == exact_query
        || (normalized.len() > exact_query.len() + 2
            && normalized.ends_with(exact_query)
            && normalized[..normalized.len() - exact_query.len()].ends_with("__"))
}
