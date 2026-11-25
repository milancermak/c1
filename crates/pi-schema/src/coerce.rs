use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::checks::{EvalContext, deep_equal, matches_type_name};
use crate::formats::FormatFn;
use crate::resolver::{DEFAULT_BASE, Resolver, is_schema_object};

/// Three-pass LLM tool-argument / form coercer ported from `@earendil-works/pi-schema/coerce`:
/// 1. Drop `null` on optional object properties whose schema rejects `null`.
/// 2. TypeBox structure-driven conversion (`"42"` -> `42`, `"true"` -> `true`, single value -> `[value]`, union first-fit).
/// 3. Ajv-style primitive fallback for multi-type schemas (`["integer", "null"]`).
pub fn coerce_value(
    schema: &Value,
    resolver: &mut Resolver,
    formats: Option<&BTreeMap<String, FormatFn>>,
    value: &Value,
) -> Value {
    let mut coercer = CoercerState {
        resolver,
        formats,
        entered: Vec::new(),
    };
    let pass1 = coercer.drop_optional_nulls(value, schema, DEFAULT_BASE);
    let pass2 = coercer.convert(schema, DEFAULT_BASE, &pass1);
    coercer.coerce_types(&pass2, schema, DEFAULT_BASE)
}

struct CoercerState<'a> {
    resolver: &'a mut Resolver,
    formats: Option<&'a BTreeMap<String, FormatFn>>,
    entered: Vec<(String, Value)>,
}

impl<'a> CoercerState<'a> {
    fn passes(&mut self, node: &Value, base: &str, candidate: &Value) -> bool {
        let b = self.resolver.base_for(node, base);
        EvalContext::new(self.resolver, self.formats).check_node(node, &b, candidate)
    }

    fn drop_optional_nulls(&mut self, value: &Value, schema: &Value, base: &str) -> Value {
        let Some(obj) = schema.as_object() else {
            return value.clone();
        };
        let b = self.resolver.base_for(schema, base);
        if let Value::Array(items) = value {
            return Value::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(idx, item)| match item_schema_at(obj, idx) {
                        Some(sub) => self.drop_optional_nulls(item, sub, &b),
                        None => item.clone(),
                    })
                    .collect(),
            );
        }
        let Value::Object(val_map) = value else {
            return value.clone();
        };
        let props = obj.get("properties").and_then(Value::as_object);
        let pat_props = obj.get("patternProperties").and_then(Value::as_object);
        let additional = obj.get("additionalProperties").filter(|s| is_schema_object(s));
        if props.is_none() && pat_props.is_none() && additional.is_none() {
            return value.clone();
        }

        let required: BTreeSet<&str> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let mut out = val_map.clone();
        if let Some(pmap) = props {
            for (k, prop_schema) in pmap {
                let Some(prop_val) = val_map.get(k) else {
                    continue;
                };
                let is_ref = prop_schema
                    .as_object()
                    .is_some_and(|po| po.contains_key("$ref"));
                if prop_val.is_null()
                    && !required.contains(k.as_str())
                    && !is_ref
                    && !self.passes(prop_schema, &b, &Value::Null)
                {
                    out.remove(k);
                    continue;
                }
                let cleaned = self.drop_optional_nulls(prop_val, prop_schema, &b);
                out.insert(k.clone(), cleaned);
            }
        }

        if pat_props.is_some() || additional.is_some() {
            let keys: Vec<String> = out.keys().cloned().collect();
            for k in keys {
                let mut matched = props.is_some_and(|p| p.contains_key(&k));
                if let Some(pats) = pat_props {
                    for (pat_str, sub) in pats {
                        if let Ok(re) = regex::Regex::new(pat_str)
                            && re.is_match(&k)
                        {
                            matched = true;
                            if let Some(cur) = out.get(&k).cloned() {
                                let next = self.drop_optional_nulls(&cur, sub, &b);
                                out.insert(k.clone(), next);
                            }
                        }
                    }
                }
                if !matched
                    && let Some(add_schema) = additional
                    && let Some(cur) = out.get(&k).cloned()
                {
                    let next = self.drop_optional_nulls(&cur, add_schema, &b);
                    out.insert(k, next);
                }
            }
        }
        Value::Object(out)
    }

    fn convert(&mut self, node: &Value, base: &str, value: &Value) -> Value {
        let Some(obj) = node.as_object() else {
            return value.clone();
        };
        let b = self.resolver.base_for(node, base);
        if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
            let Ok(target) = self.resolver.resolve(ref_str, &b) else {
                return value.clone();
            };
            if !is_schema_object(&target.node) {
                return value.clone();
            }
            let guard_key = (format!("ref:{}|{}", target.base, ref_str), value.clone());
            if self.entered.contains(&guard_key) {
                return value.clone();
            }
            self.entered.push(guard_key);
            let converted = self.convert(&target.node, &target.base, value);
            self.entered.pop();
            return converted;
        }
        self.convert_node(node, obj, &b, value)
    }

    fn convert_node(
        &mut self,
        node: &Value,
        obj: &Map<String, Value>,
        base: &str,
        value: &Value,
    ) -> Value {
        if let Some(const_val) = obj.get("const") {
            return convert_literal(const_val, value);
        }
        if let Some(Value::Array(enum_vals)) = obj.get("enum") {
            if enum_vals.iter().any(|m| deep_equal(m, value)) {
                return value.clone();
            }
            for member in enum_vals {
                let cand = convert_literal(member, value);
                if !deep_equal(&cand, value) && self.passes(node, base, &cand) {
                    return cand;
                }
            }
            return value.clone();
        }
        if let Some(Value::Array(any_of)) = obj.get("anyOf") {
            return self.convert_union(node, obj, any_of, base, value);
        }
        if let Some(Value::Array(one_of)) = obj.get("oneOf") {
            return self.convert_union(node, obj, one_of, base, value);
        }
        if let Some(Value::Array(all_of)) = obj.get("allOf") {
            let mut next = value.clone();
            for member in all_of {
                next = self.convert(member, base, &next);
            }
            return self.convert_members(obj, base, &next);
        }

        match obj.get("type").and_then(Value::as_str) {
            Some("string") => try_string(value).unwrap_or_else(|| value.clone()),
            Some("number") => try_number(value)
                .and_then(|n| serde_json::Number::from_f64(n).map(Value::Number))
                .unwrap_or_else(|| value.clone()),
            Some("integer") => try_number(value)
                .map(|n| json!(n.trunc() as i64))
                .unwrap_or_else(|| value.clone()),
            Some("boolean") => try_boolean(value)
                .map(Value::Bool)
                .unwrap_or_else(|| value.clone()),
            Some("null") => try_null(value).unwrap_or_else(|| value.clone()),
            Some("array") => self.convert_array(obj, base, value),
            Some("object") => self.convert_object(obj, base, value),
            None => {
                if obj.contains_key("properties") || obj.contains_key("patternProperties") {
                    self.convert_object(obj, base, value)
                } else if obj.contains_key("items") || obj.contains_key("prefixItems") {
                    self.convert_array(obj, base, value)
                } else {
                    value.clone()
                }
            }
            Some(_) => value.clone(),
        }
    }

    fn convert_union(
        &mut self,
        node: &Value,
        obj: &Map<String, Value>,
        branches: &[Value],
        base: &str,
        value: &Value,
    ) -> Value {
        for b in branches {
            if self.passes(b, base, value) {
                return self.convert_members(obj, base, value);
            }
        }
        for b in branches {
            let converted_branch = self.convert(b, base, value);
            let candidate = self.convert_members(obj, base, &converted_branch);
            if self.passes(node, base, &candidate) {
                return candidate;
            }
        }
        self.convert_members(obj, base, value)
    }

    fn convert_members(&mut self, obj: &Map<String, Value>, base: &str, value: &Value) -> Value {
        if obj.contains_key("properties")
            || obj.contains_key("patternProperties")
            || obj.contains_key("additionalProperties")
        {
            self.convert_object(obj, base, value)
        } else {
            value.clone()
        }
    }

    fn convert_array(&mut self, obj: &Map<String, Value>, base: &str, value: &Value) -> Value {
        let tuple_prefix = obj
            .get("items")
            .and_then(Value::as_array)
            .or_else(|| obj.get("prefixItems").and_then(Value::as_array));

        if let Some(prefix) = tuple_prefix {
            let Value::Array(arr) = value else {
                return value.clone();
            };
            let rest = if obj.get("items").is_some_and(Value::is_array) {
                None
            } else {
                obj.get("items")
            };
            return Value::Array(
                arr.iter()
                    .enumerate()
                    .map(|(i, item)| {
                        let sub = if i < prefix.len() {
                            Some(&prefix[i])
                        } else {
                            rest
                        };
                        match sub {
                            Some(s) => self.convert(s, base, item),
                            None => item.clone(),
                        }
                    })
                    .collect(),
            );
        }

        if let Value::Array(arr) = value {
            let Some(item_schema) = obj.get("items") else {
                return value.clone();
            };
            return Value::Array(
                arr.iter()
                    .map(|item| self.convert(item_schema, base, item))
                    .collect(),
            );
        }

        // Wrap single value into a 1-element array (cycle-guarded).
        let Some(item_schema) = obj.get("items") else {
            return Value::Array(vec![value.clone()]);
        };
        if !is_schema_object(item_schema) {
            return Value::Array(vec![value.clone()]);
        }
        let guard_key = (
            format!("wrap:{}", std::ptr::from_ref(item_schema) as usize),
            value.clone(),
        );
        if self.entered.contains(&guard_key) {
            return Value::Array(vec![value.clone()]);
        }
        self.entered.push(guard_key);
        let converted_item = self.convert(item_schema, base, value);
        self.entered.pop();
        Value::Array(vec![converted_item])
    }

    fn convert_object(&mut self, obj: &Map<String, Value>, base: &str, value: &Value) -> Value {
        let Value::Object(val_map) = value else {
            return value.clone();
        };
        let props = obj.get("properties").and_then(Value::as_object);
        let pats = obj.get("patternProperties").and_then(Value::as_object);
        let additional = obj.get("additionalProperties").filter(|s| is_schema_object(s));

        let mut out = val_map.clone();
        for (k, orig_val) in val_map {
            let mut next = orig_val.clone();
            let mut matched = false;
            if let Some(pmap) = props
                && let Some(sub) = pmap.get(k)
            {
                matched = true;
                next = self.convert(sub, base, &next);
            }
            if let Some(pat_map) = pats {
                for (pat_str, sub) in pat_map {
                    if let Ok(re) = regex::Regex::new(pat_str)
                        && re.is_match(k)
                    {
                        matched = true;
                        next = self.convert(sub, base, &next);
                    }
                }
            }
            if !matched && let Some(add_schema) = additional {
                next = self.convert(add_schema, base, &next);
            }
            out.insert(k.clone(), next);
        }
        Value::Object(out)
    }

    fn coerce_types(&mut self, value: &Value, schema: &Value, base: &str) -> Value {
        let Some(obj) = schema.as_object() else {
            return value.clone();
        };
        let b = self.resolver.base_for(schema, base);
        let mut next = value.clone();

        if let Some(Value::Array(all_of)) = obj.get("allOf") {
            for member in all_of {
                next = self.coerce_types(&next, member, &b);
            }
        }
        if let Some(Value::Array(any_of)) = obj.get("anyOf") {
            next = self.coerce_union(&next, any_of, &b);
        }
        if let Some(Value::Array(one_of)) = obj.get("oneOf") {
            next = self.coerce_union(&next, one_of, &b);
        }

        let types: Vec<&str> = match obj.get("type") {
            Some(Value::String(t)) => vec![t.as_str()],
            Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let matches_union_member =
            types.len() > 1 && types.iter().any(|t| matches_type_name(&next, t));
        if !types.is_empty() && !matches_union_member {
            for t in &types {
                let cand = coerce_primitive(&next, t);
                if cand != next {
                    next = cand;
                    break;
                }
            }
        }

        if types.contains(&"object")
            && let Value::Object(val_map) = &next
        {
            let props = obj.get("properties").and_then(Value::as_object);
            let pats = obj.get("patternProperties").and_then(Value::as_object);
            let additional = obj.get("additionalProperties").filter(|s| is_schema_object(s));
            let mut out = val_map.clone();
            for (k, prop_val) in val_map {
                let mut cur = prop_val.clone();
                let mut matched = false;
                if let Some(pmap) = props
                    && let Some(sub) = pmap.get(k)
                {
                    matched = true;
                    cur = self.coerce_types(&cur, sub, &b);
                }
                if let Some(pat_map) = pats {
                    for (pat_str, sub) in pat_map {
                        if let Ok(re) = regex::Regex::new(pat_str)
                            && re.is_match(k)
                        {
                            matched = true;
                            cur = self.coerce_types(&cur, sub, &b);
                        }
                    }
                }
                if !matched && let Some(add_schema) = additional {
                    cur = self.coerce_types(&cur, add_schema, &b);
                }
                out.insert(k.clone(), cur);
            }
            next = Value::Object(out);
        }

        if types.contains(&"array")
            && let Value::Array(items) = &next
        {
            next = Value::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| match item_schema_at(obj, i) {
                        Some(sub) if is_schema_object(sub) => self.coerce_types(item, sub, &b),
                        _ => item.clone(),
                    })
                    .collect(),
            );
        }

        next
    }

    fn coerce_union(&mut self, value: &Value, branches: &[Value], base: &str) -> Value {
        for b in branches {
            if self.passes(b, base, value) {
                return value.clone();
            }
        }
        for b in branches {
            let coerced = self.coerce_types(value, b, base);
            if self.passes(b, base, &coerced) {
                return coerced;
            }
        }
        value.clone()
    }
}

fn item_schema_at(obj: &Map<String, Value>, index: usize) -> Option<&Value> {
    if let Some(Value::Array(tuple_items)) = obj.get("items") {
        return tuple_items.get(index);
    }
    if let Some(Value::Array(prefix)) = obj.get("prefixItems")
        && index < prefix.len()
    {
        return prefix.get(index);
    }
    obj.get("items")
}

fn convert_literal(literal: &Value, value: &Value) -> Value {
    if deep_equal(literal, value) {
        return value.clone();
    }
    let converted = match literal {
        Value::String(_) => try_string(value),
        Value::Number(_) => try_number(value)
            .and_then(|n| serde_json::Number::from_f64(n).map(Value::Number)),
        Value::Bool(_) => try_boolean(value).map(Value::Bool),
        Value::Null => try_null(value),
        _ => None,
    };
    match converted {
        Some(cand) if deep_equal(&cand, literal) => cand,
        _ => value.clone(),
    }
}

fn try_string(value: &Value) -> Option<Value> {
    match value {
        Value::String(s) => Some(Value::String(s.clone())),
        Value::Bool(b) => Some(Value::String(b.to_string())),
        Value::Number(n) => Some(Value::String(n.to_string())),
        Value::Null => Some(Value::String("null".to_owned())),
        _ => None,
    }
}

fn try_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Null => Some(0.0),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Some(0.0);
            }
            if let Ok(parsed) = trimmed.parse::<f64>()
                && parsed.is_finite()
            {
                return Some(parsed);
            }
            if trimmed.eq_ignore_ascii_case("false") {
                return Some(0.0);
            }
            if trimmed.eq_ignore_ascii_case("true") {
                return Some(1.0);
            }
            None
        }
        _ => None,
    }
}

fn try_boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::Null => Some(false),
        Value::Number(n) => match n.as_f64() {
            Some(0.0) => Some(false),
            Some(1.0) => Some(true),
            _ => None,
        },
        Value::String(s) => {
            if s.eq_ignore_ascii_case("false") || s == "0" {
                Some(false)
            } else if s.eq_ignore_ascii_case("true") || s == "1" {
                Some(true)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn try_null(value: &Value) -> Option<Value> {
    match value {
        Value::Null => Some(Value::Null),
        Value::Bool(false) => Some(Value::Null),
        Value::Number(n) if n.as_f64() == Some(0.0) => Some(Value::Null),
        Value::String(s)
            if s.is_empty()
                || s == "0"
                || s.eq_ignore_ascii_case("null")
                || s.eq_ignore_ascii_case("undefined") =>
        {
            Some(Value::Null)
        }
        _ => None,
    }
}

fn coerce_primitive(value: &Value, target_type: &str) -> Value {
    match target_type {
        "number" => match value {
            Value::Null => json!(0),
            Value::Bool(b) => json!(if *b { 1 } else { 0 }),
            Value::String(s) if !s.trim().is_empty() => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .and_then(serde_json::Number::from_f64)
                .map_or_else(|| value.clone(), Value::Number),
            _ => value.clone(),
        },
        "integer" => match value {
            Value::Null => json!(0),
            Value::Bool(b) => json!(if *b { 1 } else { 0 }),
            Value::String(s) if !s.trim().is_empty() => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite() && f.fract() == 0.0)
                .map_or_else(|| value.clone(), |f| json!(f as i64)),
            _ => value.clone(),
        },
        "boolean" => match value {
            Value::Null => Value::Bool(false),
            Value::String(s) if s == "true" => Value::Bool(true),
            Value::String(s) if s == "false" => Value::Bool(false),
            Value::Number(n) if n.as_f64() == Some(1.0) => Value::Bool(true),
            Value::Number(n) if n.as_f64() == Some(0.0) => Value::Bool(false),
            _ => value.clone(),
        },
        "string" => match value {
            Value::Null => Value::String(String::new()),
            Value::Bool(b) => Value::String(b.to_string()),
            Value::Number(n) => Value::String(n.to_string()),
            _ => value.clone(),
        },
        "null" => match value {
            Value::String(s) if s.is_empty() => Value::Null,
            Value::Number(n) if n.as_f64() == Some(0.0) => Value::Null,
            Value::Bool(false) => Value::Null,
            _ => value.clone(),
        },
        _ => value.clone(),
    }
}
