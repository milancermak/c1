use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::formats::FormatFn;
use crate::resolver::{Resolver, SchemaDraft};

/// JSON deep equality (matching `@earendil-works/pi-schema`'s `equal` / `deepEqual`).
/// Note: in JSON, `3` and `3.0` represent the same mathematical value.
pub fn deep_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => numbers_equal(x, y),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|(left, right)| deep_equal(left, right))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, vx)| y.get(k).is_some_and(|vy| deep_equal(vx, vy)))
        }
        _ => false,
    }
}

pub fn numbers_equal(a: &serde_json::Number, b: &serde_json::Number) -> bool {
    if a == b {
        return true;
    }
    match (a.as_f64(), b.as_f64()) {
        (Some(fx), Some(fy)) => fx == fy,
        _ => false,
    }
}

pub fn is_json_integer(value: &Value) -> bool {
    let Value::Number(n) = value else {
        return false;
    };
    if n.is_i64() || n.is_u64() {
        return true;
    }
    n.as_f64()
        .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
}

pub fn is_json_number(value: &Value) -> bool {
    let Value::Number(n) = value else {
        return false;
    };
    n.is_i64() || n.is_u64() || n.as_f64().is_some_and(f64::is_finite)
}

pub fn matches_type_name(value: &Value, type_name: &str) -> bool {
    match type_name {
        "string" => value.is_string(),
        "number" => is_json_number(value),
        "integer" => is_json_integer(value),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        _ => false,
    }
}

pub fn code_points(s: &str) -> usize {
    s.chars().count()
}

fn parse_decimal(x: f64) -> Option<(u64, i32)> {
    // Scientific notation guarantees at most 17 significant digits for IEEE-754 f64.
    let formatted = format!("{:e}", x.abs());
    let (mantissa, exp_str) = formatted.split_once('e')?;
    let mut exp = exp_str.parse::<i32>().ok()?;
    let mut coeff: u64 = 0;
    let mut frac_len: i32 = 0;
    let mut seen_dot = false;
    for b in mantissa.bytes() {
        if b == b'.' {
            seen_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        coeff = coeff.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        if seen_dot {
            frac_len = frac_len.checked_add(1)?;
        }
    }
    exp = exp.checked_sub(frac_len)?;
    while coeff > 0 && coeff.is_multiple_of(10) {
        coeff /= 10;
        exp = exp.checked_add(1)?;
    }
    Some((coeff, exp))
}

fn mod_pow_u128(mut base: u128, mut exp: u32, modulus: u128) -> u128 {
    let mut acc = 1u128 % modulus;
    base %= modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % modulus;
        }
        exp >>= 1;
        if exp > 0 {
            base = (base * base) % modulus;
        }
    }
    acc
}

/// Exact decimal `multipleOf` check (`0.0075` is a multiple of `0.0001`).
pub fn is_multiple_of(value: f64, divisor: f64) -> bool {
    if divisor <= 0.0 || !value.is_finite() || !divisor.is_finite() {
        return false;
    }
    if value == 0.0 {
        return true;
    }
    let q = value / divisor;
    if q.is_finite() && q.fract() == 0.0 {
        return true;
    }
    let (Some((vc, ve)), Some((dc, de))) = (parse_decimal(value), parse_decimal(divisor)) else {
        return (value % divisor) == 0.0;
    };
    if dc == 0 {
        return false;
    }
    if vc == 0 {
        return true;
    }
    // After stripping trailing zeros, vc % 10 != 0, so dc * 10^(de - ve) cannot divide vc when ve < de.
    if ve < de {
        return false;
    }
    let Ok(diff) = u32::try_from(ve - de) else {
        return false;
    };
    let dc_u128 = u128::from(dc);
    let pow10 = mod_pow_u128(10, diff, dc_u128);
    ((u128::from(vc) % dc_u128) * pow10).is_multiple_of(dc_u128)
}

#[derive(Default)]
struct EvalAnnotations {
    props: BTreeSet<String>,
    all_props: bool,
    items_prefix: usize,
    all_items: bool,
    item_indexes: BTreeSet<usize>,
}

impl EvalAnnotations {
    fn merge(&mut self, other: Self) {
        self.props.extend(other.props);
        self.all_props |= other.all_props;
        if other.items_prefix > self.items_prefix {
            self.items_prefix = other.items_prefix;
        }
        self.all_items |= other.all_items;
        self.item_indexes.extend(other.item_indexes);
    }
}

pub struct EvalContext<'a> {
    pub resolver: &'a mut Resolver,
    pub formats: Option<&'a BTreeMap<String, FormatFn>>,
    active_refs: Vec<(String, usize)>,
}

impl<'a> EvalContext<'a> {
    pub fn new(resolver: &'a mut Resolver, formats: Option<&'a BTreeMap<String, FormatFn>>) -> Self {
        Self {
            resolver,
            formats,
            active_refs: Vec::new(),
        }
    }

    pub fn check_node(&mut self, schema: &Value, base: &str, value: &Value) -> bool {
        let mut ann = EvalAnnotations::default();
        self.eval_node(schema, base, value, &mut ann)
    }

    fn eval_node(
        &mut self,
        schema: &Value,
        base: &str,
        value: &Value,
        ann: &mut EvalAnnotations,
    ) -> bool {
        match schema {
            Value::Bool(b) => return *b,
            Value::Object(_) => {}
            _ => return true,
        }
        let Some(obj) = schema.as_object() else {
            return true;
        };
        let current_base = self.resolver.base_for(schema, base);

        if self.resolver.draft == SchemaDraft::Draft7
            && let Some(ref_str) = obj.get("$ref").and_then(Value::as_str)
        {
            return self.eval_ref(ref_str, &current_base, value, ann);
        }

        // 1. `type`
        if let Some(type_kw) = obj.get("type") {
            let type_ok = match type_kw {
                Value::String(t) => matches_type_name(value, t),
                Value::Array(list) => list
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|t| matches_type_name(value, t)),
                _ => false,
            };
            if !type_ok {
                return false;
            }
        }

        // 2. `const` & `enum`
        if let Some(const_val) = obj.get("const")
            && !deep_equal(value, const_val)
        {
            return false;
        }
        if let Some(Value::Array(enum_vals)) = obj.get("enum")
            && !enum_vals.iter().any(|cand| deep_equal(value, cand))
        {
            return false;
        }

        // 3. String keywords
        if let Value::String(s) = value {
            let cp = code_points(s);
            if let Some(min) = obj.get("minLength").and_then(Value::as_u64)
                && (cp as u64) < min
            {
                return false;
            }
            if let Some(max) = obj.get("maxLength").and_then(Value::as_u64)
                && (cp as u64) > max
            {
                return false;
            }
            if let Some(pat) = obj.get("pattern").and_then(Value::as_str) {
                let Ok(re) = regex::Regex::new(pat) else {
                    return false;
                };
                if !re.is_match(s) {
                    return false;
                }
            }
            if let Some(fmt_map) = self.formats
                && let Some(fmt_name) = obj.get("format").and_then(Value::as_str)
                && let Some(checker) = fmt_map.get(fmt_name)
                && !checker(s)
            {
                return false;
            }
        }

        // 4. Number keywords
        if let Value::Number(num) = value
            && let Some(v) = num.as_f64()
        {
            if let Some(min) = obj.get("minimum").and_then(Value::as_f64)
                && v < min
            {
                return false;
            }
            if let Some(max) = obj.get("maximum").and_then(Value::as_f64)
                && v > max
            {
                return false;
            }
            if let Some(xmin) = obj.get("exclusiveMinimum").and_then(Value::as_f64)
                && v <= xmin
            {
                return false;
            }
            if let Some(xmax) = obj.get("exclusiveMaximum").and_then(Value::as_f64)
                && v >= xmax
            {
                return false;
            }
            if let Some(mult) = obj.get("multipleOf").and_then(Value::as_f64)
                && !is_multiple_of(v, mult)
            {
                return false;
            }
        }

        // Keep local annotations isolated for unevaluated* evaluation on this node.
        let mut local_ann = EvalAnnotations::default();

        // 5. Object keywords
        if let Value::Object(val_map) = value {
            if let Some(Value::Array(req_keys)) = obj.get("required") {
                for rk in req_keys.iter().filter_map(Value::as_str) {
                    if !val_map.contains_key(rk) {
                        return false;
                    }
                }
            }
            if let Some(min_p) = obj.get("minProperties").and_then(Value::as_u64)
                && (val_map.len() as u64) < min_p
            {
                return false;
            }
            if let Some(max_p) = obj.get("maxProperties").and_then(Value::as_u64)
                && (val_map.len() as u64) > max_p
            {
                return false;
            }
            if let Some(prop_names_schema) = obj.get("propertyNames") {
                for key in val_map.keys() {
                    if !self.check_node(
                        prop_names_schema,
                        &current_base,
                        &Value::String(key.clone()),
                    ) {
                        return false;
                    }
                }
            }

            let props_schema = obj.get("properties").and_then(Value::as_object);
            let pattern_props = obj.get("patternProperties").and_then(Value::as_object);
            let additional = obj.get("additionalProperties");

            if let Some(pmap) = props_schema {
                for (k, subschema) in pmap {
                    if let Some(prop_val) = val_map.get(k) {
                        if !self.check_node(subschema, &current_base, prop_val) {
                            return false;
                        }
                        local_ann.props.insert(k.clone());
                    }
                }
            }

            for (k, prop_val) in val_map {
                let mut matched = props_schema.is_some_and(|p| p.contains_key(k));
                if let Some(pats) = pattern_props {
                    for (pat_str, subschema) in pats {
                        if let Ok(re) = regex::Regex::new(pat_str)
                            && re.is_match(k)
                        {
                            if !self.check_node(subschema, &current_base, prop_val) {
                                return false;
                            }
                            matched = true;
                            local_ann.props.insert(k.clone());
                        }
                    }
                }
                if !matched && let Some(add_schema) = additional {
                    if !self.check_node(add_schema, &current_base, prop_val) {
                        return false;
                    }
                    local_ann.props.insert(k.clone());
                }
            }

            if self.resolver.draft != SchemaDraft::Draft7 {
                if let Some(Value::Object(dep_req)) = obj.get("dependentRequired") {
                    for (k, deps) in dep_req {
                        if val_map.contains_key(k)
                            && let Value::Array(list) = deps
                            && !list
                                .iter()
                                .filter_map(Value::as_str)
                                .all(|r| val_map.contains_key(r))
                        {
                            return false;
                        }
                    }
                }
                if let Some(Value::Object(dep_schemas)) = obj.get("dependentSchemas") {
                    for (k, dep_schema) in dep_schemas {
                        if val_map.contains_key(k)
                            && !self.eval_node(dep_schema, &current_base, value, &mut local_ann)
                        {
                            return false;
                        }
                    }
                }
            }
            if let Some(Value::Object(deps)) = obj.get("dependencies") {
                for (k, dep) in deps {
                    if !val_map.contains_key(k) {
                        continue;
                    }
                    match dep {
                        Value::Array(list) => {
                            if !list
                                .iter()
                                .filter_map(Value::as_str)
                                .all(|r| val_map.contains_key(r))
                            {
                                return false;
                            }
                        }
                        other => {
                            if !self.eval_node(other, &current_base, value, &mut local_ann) {
                                return false;
                            }
                        }
                    }
                }
            }
        }

        // 6. Array keywords
        if let Value::Array(val_arr) = value {
            if let Some(min_i) = obj.get("minItems").and_then(Value::as_u64)
                && (val_arr.len() as u64) < min_i
            {
                return false;
            }
            if let Some(max_i) = obj.get("maxItems").and_then(Value::as_u64)
                && (val_arr.len() as u64) > max_i
            {
                return false;
            }
            if obj.get("uniqueItems") == Some(&Value::Bool(true)) {
                for i in 1..val_arr.len() {
                    for j in 0..i {
                        if deep_equal(&val_arr[i], &val_arr[j]) {
                            return false;
                        }
                    }
                }
            }

            let (prefix_schemas, rest_schema): (Option<&Vec<Value>>, Option<&Value>) =
                if let Some(Value::Array(draft7_tuple)) = obj.get("items") {
                    (Some(draft7_tuple), obj.get("additionalItems"))
                } else {
                    let p = if self.resolver.draft != SchemaDraft::Draft7 {
                        obj.get("prefixItems").and_then(Value::as_array)
                    } else {
                        None
                    };
                    (p, obj.get("items"))
                };

            let prefix_len = prefix_schemas.map_or(0, Vec::len);
            if let Some(prefixes) = prefix_schemas {
                let bound = val_arr.len().min(prefixes.len());
                for i in 0..bound {
                    if !self.check_node(&prefixes[i], &current_base, &val_arr[i]) {
                        return false;
                    }
                }
                if bound > local_ann.items_prefix {
                    local_ann.items_prefix = bound;
                }
            }
            if let Some(rest) = rest_schema {
                for item in val_arr.iter().skip(prefix_len) {
                    if !self.check_node(rest, &current_base, item) {
                        return false;
                    }
                }
                if val_arr.len() > prefix_len {
                    local_ann.all_items = true;
                }
            }

            if let Some(contains_schema) = obj.get("contains") {
                let min_c = if self.resolver.draft == SchemaDraft::Draft7 {
                    1usize
                } else {
                    obj.get("minContains")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(1)
                };
                let max_c = if self.resolver.draft == SchemaDraft::Draft7 {
                    usize::MAX
                } else {
                    obj.get("maxContains")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(usize::MAX)
                };
                let mut count = 0usize;
                for (idx, item) in val_arr.iter().enumerate() {
                    if self.check_node(contains_schema, &current_base, item) {
                        count += 1;
                        local_ann.item_indexes.insert(idx);
                    }
                }
                if count < min_c || count > max_c {
                    return false;
                }
            }
        }

        // 7. Composition & `$ref`
        if let Some(Value::Array(all_of)) = obj.get("allOf") {
            for sub in all_of {
                if !self.eval_node(sub, &current_base, value, &mut local_ann) {
                    return false;
                }
            }
        }
        if let Some(Value::Array(any_of)) = obj.get("anyOf") {
            let mut matched = 0usize;
            for sub in any_of {
                let mut branch_ann = EvalAnnotations::default();
                if self.eval_node(sub, &current_base, value, &mut branch_ann) {
                    matched += 1;
                    local_ann.merge(branch_ann);
                }
            }
            if matched == 0 {
                return false;
            }
        }
        if let Some(Value::Array(one_of)) = obj.get("oneOf") {
            let mut matched = 0usize;
            for sub in one_of {
                let mut branch_ann = EvalAnnotations::default();
                if self.eval_node(sub, &current_base, value, &mut branch_ann) {
                    matched += 1;
                    local_ann.merge(branch_ann);
                }
            }
            if matched != 1 {
                return false;
            }
        }
        if let Some(not_schema) = obj.get("not")
            && self.check_node(not_schema, &current_base, value)
        {
            return false;
        }
        if let Some(if_schema) = obj.get("if") {
            let mut cond_ann = EvalAnnotations::default();
            if self.eval_node(if_schema, &current_base, value, &mut cond_ann) {
                local_ann.merge(cond_ann);
                if let Some(then_schema) = obj.get("then")
                    && !self.eval_node(then_schema, &current_base, value, &mut local_ann)
                {
                    return false;
                }
            } else if let Some(else_schema) = obj.get("else")
                && !self.eval_node(else_schema, &current_base, value, &mut local_ann)
            {
                return false;
            }
        }

        if self.resolver.draft != SchemaDraft::Draft7
            && let Some(ref_str) = obj.get("$ref").and_then(Value::as_str)
            && !self.eval_ref(ref_str, &current_base, value, &mut local_ann)
        {
            return false;
        }

        // 8. `unevaluatedProperties` & `unevaluatedItems`
        if self.resolver.draft != SchemaDraft::Draft7 {
            if let (Value::Object(val_map), Some(uneval_props)) =
                (value, obj.get("unevaluatedProperties"))
                && !local_ann.all_props
            {
                for (k, prop_val) in val_map {
                    if !local_ann.props.contains(k)
                        && !self.check_node(uneval_props, &current_base, prop_val)
                    {
                        return false;
                    }
                }
                local_ann.all_props = true;
            }
            if let (Value::Array(val_arr), Some(uneval_items)) =
                (value, obj.get("unevaluatedItems"))
                && !local_ann.all_items
            {
                for (idx, item) in val_arr.iter().enumerate().skip(local_ann.items_prefix) {
                    if !local_ann.item_indexes.contains(&idx)
                        && !self.check_node(uneval_items, &current_base, item)
                    {
                        return false;
                    }
                }
                local_ann.all_items = true;
            }
        }

        ann.merge(local_ann);
        true
    }

    fn eval_ref(
        &mut self,
        ref_str: &str,
        base: &str,
        value: &Value,
        ann: &mut EvalAnnotations,
    ) -> bool {
        let Ok(resolved) = self.resolver.resolve(ref_str, base) else {
            return false;
        };
        let key = (
            format!("{}|{}", resolved.base, ref_str),
            std::ptr::from_ref(value) as usize,
        );
        if self.active_refs.contains(&key) {
            return true;
        }
        self.active_refs.push(key);
        let ok = self.eval_node(&resolved.node, &resolved.base, value, ann);
        self.active_refs.pop();
        ok
    }
}
