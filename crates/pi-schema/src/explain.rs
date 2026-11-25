use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::checks::{
    EvalContext, code_points, deep_equal, is_json_integer, is_multiple_of, matches_type_name,
};
use crate::formats::FormatFn;
use crate::resolver::{DEFAULT_BASE, Resolver, SchemaDraft};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    pub path: String,
    pub keyword: String,
    pub message: String,
}

fn pointer(path: &str, key: &str) -> String {
    let escaped = key.replace('~', "~0").replace('/', "~1");
    format!("{path}/{escaped}")
}

fn value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::String(_) => "string",
        Value::Number(_) => {
            if is_json_integer(v) {
                "integer"
            } else {
                "number"
            }
        }
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn list_values(values: &[Value]) -> String {
    const MAX_LISTED: usize = 20;
    if values.len() <= MAX_LISTED {
        return serde_json::to_string(values).unwrap_or_else(|_| "[]".to_owned());
    }
    let slice = serde_json::to_string(&values[..MAX_LISTED]).unwrap_or_else(|_| "[]".to_owned());
    let trimmed = slice.strip_suffix(']').unwrap_or(&slice);
    format!("{trimmed}, ... and {} more]", values.len() - MAX_LISTED)
}

pub fn explain_errors(
    schema: &Value,
    resolver: &mut Resolver,
    formats: Option<&BTreeMap<String, FormatFn>>,
    value: &Value,
) -> Vec<ValidationError> {
    let mut errors = Vec::new();
    let mut visited_refs = Vec::new();
    walk_explain(
        schema,
        DEFAULT_BASE,
        value,
        "",
        resolver,
        formats,
        &mut visited_refs,
        &mut errors,
    );
    if errors.is_empty() {
        errors.push(ValidationError {
            path: String::new(),
            keyword: "schema".to_owned(),
            message: "invalid".to_owned(),
        });
    }
    errors
}

#[allow(clippy::too_many_arguments)]
fn walk_explain(
    node: &Value,
    base: &str,
    value: &Value,
    path: &str,
    resolver: &mut Resolver,
    formats: Option<&BTreeMap<String, FormatFn>>,
    visited_refs: &mut Vec<(String, usize)>,
    out: &mut Vec<ValidationError>,
) {
    match node {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "false".to_owned(),
                message: "no value is allowed here".to_owned(),
            });
            return;
        }
        Value::Object(_) => {}
        _ => return,
    }

    let current_base = resolver.base_for(node, base);
    if EvalContext::new(resolver, formats).check_node(node, &current_base, value) {
        return;
    }

    let Some(obj) = node.as_object() else {
        return;
    };

    if resolver.draft == SchemaDraft::Draft7
        && let Some(ref_str) = obj.get("$ref").and_then(Value::as_str)
    {
        walk_ref(
            ref_str,
            &current_base,
            value,
            path,
            resolver,
            formats,
            visited_refs,
            out,
        );
        return;
    }

    if let Some(type_kw) = obj.get("type") {
        let types: Vec<&str> = match type_kw {
            Value::String(s) => vec![s.as_str()],
            Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !types.iter().any(|t| matches_type_name(value, t)) {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "type".to_owned(),
                message: format!(
                    "expected {}, got {}",
                    types.join(" or "),
                    value_type_name(value)
                ),
            });
            return;
        }
    }

    if let Some(Value::Array(enum_vals)) = obj.get("enum")
        && !enum_vals.iter().any(|c| deep_equal(value, c))
    {
        out.push(ValidationError {
            path: path.to_owned(),
            keyword: "enum".to_owned(),
            message: format!("expected one of {}", list_values(enum_vals)),
        });
    }
    if let Some(const_val) = obj.get("const")
        && !deep_equal(value, const_val)
    {
        let rendered = serde_json::to_string(const_val).unwrap_or_else(|_| "null".to_owned());
        out.push(ValidationError {
            path: path.to_owned(),
            keyword: "const".to_owned(),
            message: format!("expected {rendered}"),
        });
    }

    if let Value::String(s) = value {
        let cp = code_points(s);
        if let Some(min) = obj.get("minLength").and_then(Value::as_u64)
            && (cp as u64) < min
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "minLength".to_owned(),
                message: format!("expected at least {min} characters"),
            });
        }
        if let Some(max) = obj.get("maxLength").and_then(Value::as_u64)
            && (cp as u64) > max
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "maxLength".to_owned(),
                message: format!("expected at most {max} characters"),
            });
        }
        if let Some(pat) = obj.get("pattern").and_then(Value::as_str)
            && !regex::Regex::new(pat).is_ok_and(|re| re.is_match(s))
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "pattern".to_owned(),
                message: format!("expected to match {pat}"),
            });
        }
        if let Some(fmt_map) = formats
            && let Some(fmt_name) = obj.get("format").and_then(Value::as_str)
            && let Some(checker) = fmt_map.get(fmt_name)
            && !checker(s)
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "format".to_owned(),
                message: format!("expected format {fmt_name}"),
            });
        }
    }

    if let Value::Number(num) = value
        && let Some(v) = num.as_f64()
    {
        if let Some(min) = obj.get("minimum").and_then(Value::as_f64)
            && v < min
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "minimum".to_owned(),
                message: format!("expected >= {min}"),
            });
        }
        if let Some(max) = obj.get("maximum").and_then(Value::as_f64)
            && v > max
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "maximum".to_owned(),
                message: format!("expected <= {max}"),
            });
        }
        if let Some(xmin) = obj.get("exclusiveMinimum").and_then(Value::as_f64)
            && v <= xmin
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "exclusiveMinimum".to_owned(),
                message: format!("expected > {xmin}"),
            });
        }
        if let Some(xmax) = obj.get("exclusiveMaximum").and_then(Value::as_f64)
            && v >= xmax
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "exclusiveMaximum".to_owned(),
                message: format!("expected < {xmax}"),
            });
        }
        if let Some(mult) = obj.get("multipleOf").and_then(Value::as_f64)
            && !is_multiple_of(v, mult)
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "multipleOf".to_owned(),
                message: format!("expected a multiple of {mult}"),
            });
        }
    }

    if let Value::Object(val_map) = value {
        if let Some(Value::Array(req_keys)) = obj.get("required") {
            for rk in req_keys.iter().filter_map(Value::as_str) {
                if !val_map.contains_key(rk) {
                    out.push(ValidationError {
                        path: pointer(path, rk),
                        keyword: "required".to_owned(),
                        message: "missing".to_owned(),
                    });
                }
            }
        }
        let props_schema = obj.get("properties").and_then(Value::as_object);
        if let Some(pmap) = props_schema {
            for (k, sub) in pmap {
                if let Some(prop_val) = val_map.get(k) {
                    walk_explain(
                        sub,
                        &current_base,
                        prop_val,
                        &pointer(path, k),
                        resolver,
                        formats,
                        visited_refs,
                        out,
                    );
                }
            }
        }
        let pats = obj.get("patternProperties").and_then(Value::as_object);
        for (k, prop_val) in val_map {
            let mut matched = props_schema.is_some_and(|p| p.contains_key(k));
            if let Some(pat_map) = pats {
                for (pat_str, sub) in pat_map {
                    if let Ok(re) = regex::Regex::new(pat_str)
                        && re.is_match(k)
                    {
                        matched = true;
                        walk_explain(
                            sub,
                            &current_base,
                            prop_val,
                            &pointer(path, k),
                            resolver,
                            formats,
                            visited_refs,
                            out,
                        );
                    }
                }
            }
            if !matched && let Some(add) = obj.get("additionalProperties") {
                if add == &Value::Bool(false) {
                    out.push(ValidationError {
                        path: pointer(path, k),
                        keyword: "additionalProperties".to_owned(),
                        message: "unknown field".to_owned(),
                    });
                } else {
                    walk_explain(
                        add,
                        &current_base,
                        prop_val,
                        &pointer(path, k),
                        resolver,
                        formats,
                        visited_refs,
                        out,
                    );
                }
            }
        }
        if let Some(min_p) = obj.get("minProperties").and_then(Value::as_u64)
            && (val_map.len() as u64) < min_p
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "minProperties".to_owned(),
                message: format!("expected at least {min_p} properties"),
            });
        }
        if let Some(max_p) = obj.get("maxProperties").and_then(Value::as_u64)
            && (val_map.len() as u64) > max_p
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "maxProperties".to_owned(),
                message: format!("expected at most {max_p} properties"),
            });
        }
    }

    if let Value::Array(val_arr) = value {
        let (prefix_schemas, rest_schema): (Option<&Vec<Value>>, Option<&Value>) =
            if let Some(Value::Array(draft7_tuple)) = obj.get("items") {
                (Some(draft7_tuple), obj.get("additionalItems"))
            } else {
                let p = if resolver.draft != SchemaDraft::Draft7 {
                    obj.get("prefixItems").and_then(Value::as_array)
                } else {
                    None
                };
                (p, obj.get("items"))
            };
        let prefix_len = prefix_schemas.map_or(0, Vec::len);
        for (idx, item) in val_arr.iter().enumerate() {
            let item_schema = if idx < prefix_len {
                prefix_schemas.and_then(|p| p.get(idx))
            } else {
                rest_schema
            };
            if let Some(sub) = item_schema {
                walk_explain(
                    sub,
                    &current_base,
                    item,
                    &format!("{path}/{idx}"),
                    resolver,
                    formats,
                    visited_refs,
                    out,
                );
            }
        }
        if let Some(min_i) = obj.get("minItems").and_then(Value::as_u64)
            && (val_arr.len() as u64) < min_i
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "minItems".to_owned(),
                message: format!("expected at least {min_i} items"),
            });
        }
        if let Some(max_i) = obj.get("maxItems").and_then(Value::as_u64)
            && (val_arr.len() as u64) > max_i
        {
            out.push(ValidationError {
                path: path.to_owned(),
                keyword: "maxItems".to_owned(),
                message: format!("expected at most {max_i} items"),
            });
        }
        if obj.get("uniqueItems") == Some(&Value::Bool(true)) {
            let mut dup = false;
            for i in 1..val_arr.len() {
                for j in 0..i {
                    if deep_equal(&val_arr[i], &val_arr[j]) {
                        dup = true;
                        break;
                    }
                }
            }
            if dup {
                out.push(ValidationError {
                    path: path.to_owned(),
                    keyword: "uniqueItems".to_owned(),
                    message: "expected unique items".to_owned(),
                });
            }
        }
    }

    if let Some(Value::Array(all_of)) = obj.get("allOf") {
        for sub in all_of {
            walk_explain(
                sub,
                &current_base,
                value,
                path,
                resolver,
                formats,
                visited_refs,
                out,
            );
        }
    }
    if let Some(Value::Array(any_of)) = obj.get("anyOf") {
        walk_union(
            any_of,
            &current_base,
            value,
            path,
            false,
            resolver,
            formats,
            visited_refs,
            out,
        );
    }
    if let Some(Value::Array(one_of)) = obj.get("oneOf") {
        walk_union(
            one_of,
            &current_base,
            value,
            path,
            true,
            resolver,
            formats,
            visited_refs,
            out,
        );
    }
    if let Some(not_schema) = obj.get("not")
        && EvalContext::new(resolver, formats).check_node(not_schema, &current_base, value)
    {
        out.push(ValidationError {
            path: path.to_owned(),
            keyword: "not".to_owned(),
            message: "must not match the schema in not".to_owned(),
        });
    }
    if let Some(if_schema) = obj.get("if") {
        let cond_ok =
            EvalContext::new(resolver, formats).check_node(if_schema, &current_base, value);
        if let Some(branch) = if cond_ok {
            obj.get("then")
        } else {
            obj.get("else")
        } {
            walk_explain(
                branch,
                &current_base,
                value,
                path,
                resolver,
                formats,
                visited_refs,
                out,
            );
        }
    }
    if resolver.draft != SchemaDraft::Draft7
        && let Some(ref_str) = obj.get("$ref").and_then(Value::as_str)
    {
        walk_ref(
            ref_str,
            &current_base,
            value,
            path,
            resolver,
            formats,
            visited_refs,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_ref(
    ref_str: &str,
    base: &str,
    value: &Value,
    path: &str,
    resolver: &mut Resolver,
    formats: Option<&BTreeMap<String, FormatFn>>,
    visited_refs: &mut Vec<(String, usize)>,
    out: &mut Vec<ValidationError>,
) {
    let Ok(target) = resolver.resolve(ref_str, base) else {
        out.push(ValidationError {
            path: path.to_owned(),
            keyword: "$ref".to_owned(),
            message: format!("unresolved reference {ref_str}"),
        });
        return;
    };
    if target.unresolved {
        out.push(ValidationError {
            path: path.to_owned(),
            keyword: "$ref".to_owned(),
            message: format!("unresolved reference {ref_str}"),
        });
        return;
    }
    let key = (
        format!("{}|{}", target.base, ref_str),
        std::ptr::from_ref(value) as usize,
    );
    if visited_refs.contains(&key) {
        return;
    }
    visited_refs.push(key);
    walk_explain(
        &target.node,
        &target.base,
        value,
        path,
        resolver,
        formats,
        visited_refs,
        out,
    );
    visited_refs.pop();
}

#[allow(clippy::too_many_arguments)]
fn walk_union(
    branches: &[Value],
    base: &str,
    value: &Value,
    path: &str,
    exactly_one: bool,
    resolver: &mut Resolver,
    formats: Option<&BTreeMap<String, FormatFn>>,
    visited_refs: &mut Vec<(String, usize)>,
    out: &mut Vec<ValidationError>,
) {
    let mut matches = 0usize;
    for branch in branches {
        if EvalContext::new(resolver, formats).check_node(branch, base, value) {
            matches += 1;
        }
    }
    if matches == 1 || (!exactly_one && matches > 0) {
        return;
    }
    let keyword = if exactly_one { "oneOf" } else { "anyOf" };
    if matches > 1 {
        out.push(ValidationError {
            path: path.to_owned(),
            keyword: keyword.to_owned(),
            message: "matches more than one alternative".to_owned(),
        });
        return;
    }

    // Tagged-union discriminator lookup (`{ kind: lit("text") }`).
    if let Value::Object(val_map) = value
        && let Some((tag_key, tag_values)) = detect_union_tag(branches, base, resolver)
    {
        if let Some(actual_tag) = val_map.get(&tag_key)
            && let Some(idx) = tag_values.iter().position(|tv| deep_equal(tv, actual_tag))
        {
            walk_explain(
                &branches[idx],
                base,
                value,
                path,
                resolver,
                formats,
                visited_refs,
                out,
            );
            return;
        }
        out.push(ValidationError {
            path: pointer(path, &tag_key),
            keyword: keyword.to_owned(),
            message: format!("expected one of {}", list_values(&tag_values)),
        });
        return;
    }

    let mut best: Option<(Vec<ValidationError>, usize)> = None;
    for branch in branches {
        let mut branch_errors = Vec::new();
        walk_explain(
            branch,
            base,
            value,
            path,
            resolver,
            formats,
            visited_refs,
            &mut branch_errors,
        );
        if branch_errors.is_empty() {
            continue;
        }
        let declared = count_declared_keys(branch, base, value, resolver);
        let is_better = match &best {
            None => true,
            Some((prev_errs, prev_decl)) => {
                declared > *prev_decl
                    || (declared == *prev_decl
                        && branch_errors[0].path.len() > prev_errs[0].path.len())
            }
        };
        if is_better {
            best = Some((branch_errors, declared));
        }
    }

    if let Some((errs, _)) = best {
        out.extend(errs);
    } else {
        out.push(ValidationError {
            path: path.to_owned(),
            keyword: keyword.to_owned(),
            message: "matches no alternative".to_owned(),
        });
    }
}

fn deref_once(branch: &Value, base: &str, resolver: &mut Resolver) -> Value {
    if let Some(ref_str) = branch.as_object().and_then(|o| o.get("$ref")).and_then(Value::as_str) {
        let b = resolver.base_for(branch, base);
        if let Ok(resolved) = resolver.resolve(ref_str, &b) {
            return resolved.node;
        }
    }
    branch.clone()
}

fn detect_union_tag(
    branches: &[Value],
    base: &str,
    resolver: &mut Resolver,
) -> Option<(String, Vec<Value>)> {
    if branches.is_empty() {
        return None;
    }
    let resolved: Vec<Value> = branches
        .iter()
        .map(|b| deref_once(b, base, resolver))
        .collect();
    let first_props = resolved.first()?.as_object()?.get("properties")?.as_object()?;

    for candidate_key in first_props.keys() {
        let mut values = Vec::with_capacity(resolved.len());
        let mut valid = true;
        for b in &resolved {
            let Some(const_val) = b
                .as_object()
                .and_then(|o| o.get("properties"))
                .and_then(Value::as_object)
                .and_then(|p| p.get(candidate_key))
                .and_then(Value::as_object)
                .and_then(|prop| prop.get("const"))
            else {
                valid = false;
                break;
            };
            let is_primitive = !matches!(const_val, Value::Array(_) | Value::Object(_));
            if !is_primitive || values.iter().any(|existing| deep_equal(existing, const_val)) {
                valid = false;
                break;
            }
            values.push(const_val.clone());
        }
        if valid {
            return Some((candidate_key.clone(), values));
        }
    }
    None
}

fn count_declared_keys(branch: &Value, base: &str, value: &Value, resolver: &mut Resolver) -> usize {
    let Value::Object(val_map) = value else {
        return 0;
    };
    let resolved = deref_once(branch, base, resolver);
    let Some(props) = resolved
        .as_object()
        .and_then(|o| o.get("properties"))
        .and_then(Value::as_object)
    else {
        return 0;
    };
    val_map.keys().filter(|k| props.contains_key(*k)).count()
}
