use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::JsonSchema;

pub const DEFAULT_BASE: &str = "https://json-schema.invalid/root.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchemaDraft {
    #[default]
    Draft202012,
    Draft7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnresolvedRefPolicy {
    #[default]
    Error,
    /// Unresolved `$ref` compiles to `false` (rejecting only values that hit that `$ref`).
    Reject,
}

#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub node: JsonSchema,
    pub base: String,
    pub unresolved: bool,
}

#[derive(Debug, Clone)]
pub struct Resolver {
    pub draft: SchemaDraft,
    pub reject_unresolved: bool,
    pub root: JsonSchema,
    resources: BTreeMap<String, JsonSchema>,
    anchors: BTreeMap<String, (JsonSchema, String)>,
    base_by_ptr: BTreeMap<usize, String>,
    unresolved: BTreeSet<String>,
}

const SCHEMA_KEYWORDS: &[&str] = &[
    "additionalProperties",
    "propertyNames",
    "contains",
    "not",
    "if",
    "then",
    "else",
    "unevaluatedProperties",
    "unevaluatedItems",
    "additionalItems",
    "contentSchema",
    "items",
];

const MAP_KEYWORDS: &[&str] = &[
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
    "dependencies",
];

const ARRAY_KEYWORDS: &[&str] = &["allOf", "anyOf", "oneOf", "prefixItems", "items"];

pub fn is_schema_object(value: &Value) -> bool {
    value.is_object()
}

pub fn document_of(uri: &str) -> &str {
    match uri.find('#') {
        Some(idx) => &uri[..idx],
        None => uri,
    }
}

pub fn resolve_uri(reference: &str, base: &str) -> String {
    if reference.is_empty() {
        return document_of(base).to_owned();
    }
    if reference.starts_with('#') {
        return format!("{}{reference}", document_of(base));
    }
    if reference.contains("://") || reference.starts_with("urn:") {
        return reference.to_owned();
    }
    let base_doc = document_of(base);
    if let Some(slash) = base_doc.rfind('/') {
        return format!("{}/{}", &base_doc[..slash], reference);
    }
    reference.to_owned()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex_str, 16)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Resolver {
    pub fn new(
        root: JsonSchema,
        draft: SchemaDraft,
        unresolved_policy: UnresolvedRefPolicy,
        external_schemas: &BTreeMap<String, JsonSchema>,
    ) -> Self {
        let mut resolver = Self {
            draft,
            reject_unresolved: unresolved_policy == UnresolvedRefPolicy::Reject,
            root: root.clone(),
            resources: BTreeMap::new(),
            anchors: BTreeMap::new(),
            base_by_ptr: BTreeMap::new(),
            unresolved: BTreeSet::new(),
        };
        resolver.resources.insert(DEFAULT_BASE.to_owned(), root.clone());
        resolver.index_node(&resolver.root.clone(), DEFAULT_BASE);
        for (uri, schema) in external_schemas {
            let doc = document_of(&resolve_uri(uri, DEFAULT_BASE)).to_owned();
            resolver.resources.insert(doc.clone(), schema.clone());
            resolver.index_node(schema, &doc);
        }
        resolver
    }

    pub fn base_for(&self, node: &Value, parent_base: &str) -> String {
        let ptr = std::ptr::from_ref(node) as usize;
        if let Some(indexed) = self.base_by_ptr.get(&ptr) {
            return indexed.clone();
        }
        let Some(obj) = node.as_object() else {
            return parent_base.to_owned();
        };
        let Some(id) = obj.get("$id").and_then(Value::as_str) else {
            return parent_base.to_owned();
        };
        if self.draft == SchemaDraft::Draft7 && (obj.contains_key("$ref") || id.starts_with('#')) {
            return parent_base.to_owned();
        }
        document_of(&resolve_uri(id, parent_base)).to_owned()
    }

    pub fn resolve(&mut self, reference: &str, base: &str) -> Result<ResolvedTarget, String> {
        match self.find(reference, base) {
            Ok(found) => Ok(found),
            Err(err) => {
                if self.reject_unresolved {
                    let full = resolve_uri(reference, base);
                    self.unresolved.insert(full);
                    Ok(ResolvedTarget {
                        node: Value::Bool(false),
                        base: base.to_owned(),
                        unresolved: true,
                    })
                } else {
                    Err(err)
                }
            }
        }
    }

    fn find(&self, reference: &str, base: &str) -> Result<ResolvedTarget, String> {
        let uri = resolve_uri(reference, base);
        let doc = document_of(&uri).to_owned();
        let fragment = if uri.len() > doc.len() {
            percent_decode(&uri[doc.len() + 1..])
        } else {
            String::new()
        };
        let Some(root) = self.resources.get(&doc) else {
            return Err(format!("Unresolved $ref {reference} (no schema for {doc})"));
        };
        if fragment.is_empty() {
            return Ok(ResolvedTarget {
                node: root.clone(),
                base: doc,
                unresolved: false,
            });
        }
        if fragment.starts_with('/') {
            return self.resolve_pointer(root, &doc, &fragment);
        }
        let anchor_key = format!("{doc}#{fragment}");
        if let Some((target, target_base)) = self.anchors.get(&anchor_key) {
            return Ok(ResolvedTarget {
                node: target.clone(),
                base: target_base.clone(),
                unresolved: false,
            });
        }
        Err(format!(
            "Unresolved $ref {reference} (no anchor {fragment} in {doc})"
        ))
    }

    fn resolve_pointer(
        &self,
        root: &Value,
        base: &str,
        fragment: &str,
    ) -> Result<ResolvedTarget, String> {
        let mut node = root;
        let mut current_base = base.to_owned();
        for raw in fragment.split('/').skip(1) {
            let key = raw.replace("~1", "/").replace("~0", "~");
            node = match node {
                Value::Object(map) => map
                    .get(&key)
                    .ok_or_else(|| format!("Unresolved $ref #{fragment} in {base}"))?,
                Value::Array(arr) => {
                    let idx = key
                        .parse::<usize>()
                        .map_err(|_| format!("Unresolved $ref #{fragment} in {base}"))?;
                    arr.get(idx)
                        .ok_or_else(|| format!("Unresolved $ref #{fragment} in {base}"))?
                }
                _ => return Err(format!("Unresolved $ref #{fragment} in {base}")),
            };
            current_base = self.base_for(node, &current_base);
        }
        Ok(ResolvedTarget {
            node: node.clone(),
            base: current_base,
            unresolved: false,
        })
    }

    fn index_node(&mut self, node: &Value, base: &str) {
        let Some(obj) = node.as_object() else {
            return;
        };
        let ptr = std::ptr::from_ref(node) as usize;
        let mut next_base = base.to_owned();
        let ref_only = self.draft == SchemaDraft::Draft7 && obj.contains_key("$ref");

        if !ref_only && let Some(id) = obj.get("$id").and_then(Value::as_str) {
            if self.draft == SchemaDraft::Draft7 && id.starts_with('#') {
                self.anchors.insert(
                    format!("{}{id}", document_of(&next_base)),
                    (node.clone(), next_base.clone()),
                );
            } else {
                let uri = resolve_uri(id, &next_base);
                next_base = document_of(&uri).to_owned();
                self.resources.insert(next_base.clone(), node.clone());
                if uri.len() > next_base.len() + 1 {
                    self.anchors
                        .insert(uri, (node.clone(), next_base.clone()));
                }
            }
        }
        self.base_by_ptr.insert(ptr, next_base.clone());
        if ref_only {
            return;
        }
        if self.draft != SchemaDraft::Draft7 {
            if let Some(anchor) = obj.get("$anchor").and_then(Value::as_str) {
                self.anchors.insert(
                    format!("{next_base}#{anchor}"),
                    (node.clone(), next_base.clone()),
                );
            }
            if let Some(dyn_anchor) = obj.get("$dynamicAnchor").and_then(Value::as_str) {
                self.anchors.insert(
                    format!("{next_base}#{dyn_anchor}"),
                    (node.clone(), next_base.clone()),
                );
            }
        }

        for &kw in SCHEMA_KEYWORDS {
            if let Some(sub) = obj.get(kw) {
                self.index_node(sub, &next_base);
            }
        }
        for &kw in MAP_KEYWORDS {
            if let Some(Value::Object(map)) = obj.get(kw) {
                for sub in map.values() {
                    self.index_node(sub, &next_base);
                }
            }
        }
        for &kw in ARRAY_KEYWORDS {
            if let Some(Value::Array(list)) = obj.get(kw) {
                for sub in list {
                    self.index_node(sub, &next_base);
                }
            }
        }
    }
}
