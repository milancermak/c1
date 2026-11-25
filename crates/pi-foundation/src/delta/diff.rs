use crate::delta::{
    DeltaOp, DeltaPath, PathSegment, is_reserved_segment, overlap, slice_after_utf16, utf16_len,
};
use crate::json::JsonValue;

pub const MAX_DELTA_OPERATIONS: usize = 4_096;
const DEFAULT_OVERLAP_SCAN_UTF16: usize = 65_536;
const MAX_SEMANTIC_CELLS: usize = 65_536;

struct DiffAccumulator {
    ops: Vec<DeltaOp>,
    overflowed: bool,
}

impl DiffAccumulator {
    fn new() -> Self {
        Self {
            ops: Vec::new(),
            overflowed: false,
        }
    }

    fn emit(&mut self, op: DeltaOp) {
        if self.overflowed {
            return;
        }
        if self.ops.len() >= MAX_DELTA_OPERATIONS {
            self.overflowed = true;
            return;
        }
        self.ops.push(op);
    }

    fn emit_set(&mut self, path: DeltaPath, value: JsonValue) {
        if path.is_empty() {
            self.emit(DeltaOp::Replace(value));
        } else {
            self.emit(DeltaOp::Set { path, value });
        }
    }
}

fn emit_string(before: &str, after: &str, path: &DeltaPath, acc: &mut DiffAccumulator) {
    if before == after {
        return;
    }
    if let Some(suffix) = after.strip_prefix(before) {
        acc.emit(DeltaOp::Append {
            path: path.clone(),
            text: suffix.to_owned(),
        });
        return;
    }
    let shared_u16 = overlap(before, after, DEFAULT_OVERLAP_SCAN_UTF16);
    if shared_u16 == 0 {
        acc.emit(DeltaOp::Set {
            path: path.clone(),
            value: JsonValue::String(after.to_owned()),
        });
        return;
    }
    let before_u16 = utf16_len(before);
    let after_u16 = utf16_len(after);
    acc.emit(DeltaOp::Truncate {
        path: path.clone(),
        drop_utf16_units: before_u16.saturating_sub(shared_u16),
    });
    if after_u16 > shared_u16 {
        acc.emit(DeltaOp::Append {
            path: path.clone(),
            text: slice_after_utf16(after, shared_u16),
        });
    }
}

fn find_permutation(before: &[JsonValue], after: &[JsonValue]) -> Option<Vec<usize>> {
    if before.len() != after.len() {
        return None;
    }
    let mut used = vec![false; before.len()];
    let mut result = Vec::with_capacity(after.len());
    for target in after {
        let pos = before
            .iter()
            .enumerate()
            .position(|(idx, candidate)| !used[idx] && candidate == target)?;
        used[pos] = true;
        result.push(pos);
    }
    Some(result)
}

fn lcs_matches(
    before: &[JsonValue],
    after: &[JsonValue],
    max_cells: usize,
) -> Option<Vec<(usize, usize)>> {
    if before.is_empty() || after.is_empty() {
        return Some(Vec::new());
    }
    if before.len().saturating_mul(after.len()) > max_cells {
        return None;
    }
    let width = after.len() + 1;
    let mut lengths = vec![0u32; (before.len() + 1) * width];
    for left in (0..before.len()).rev() {
        for right in (0..after.len()).rev() {
            let at = left * width + right;
            lengths[at] = if before[left] == after[right] {
                lengths[(left + 1) * width + right + 1] + 1
            } else {
                lengths[(left + 1) * width + right].max(lengths[left * width + right + 1])
            };
        }
    }
    let mut matches = Vec::new();
    let mut left = 0usize;
    let mut right = 0usize;
    while left < before.len() && right < after.len() {
        if before[left] == after[right]
            && lengths[left * width + right] == lengths[(left + 1) * width + right + 1] + 1
        {
            matches.push((left, right));
            left += 1;
            right += 1;
        } else if lengths[(left + 1) * width + right] >= lengths[left * width + right + 1] {
            left += 1;
        } else {
            right += 1;
        }
    }
    Some(matches)
}

#[allow(clippy::too_many_arguments)]
fn process_array_matches(
    before: &[JsonValue],
    after: &[JsonValue],
    path: &DeltaPath,
    acc: &mut DiffAccumulator,
    before_start: usize,
    before_end: usize,
    after_start: usize,
    after_end: usize,
    output_start: usize,
    matches: &[(usize, usize)],
) {
    let mut b_at = before_start;
    let mut a_at = after_start;
    let mut out_at = output_start;
    for &(b_match, a_match) in matches {
        if acc.overflowed {
            return;
        }
        diff_array_region(
            before, after, path, acc, b_at, b_match, a_at, a_match, out_at,
        );
        out_at += a_match - a_at;
        if before[b_match] != after[a_match] {
            let mut item_path = path.clone();
            item_path.push(PathSegment::Index(out_at));
            diff_value(&before[b_match], &after[a_match], &item_path, acc);
        }
        out_at += 1;
        b_at = b_match + 1;
        a_at = a_match + 1;
    }
    if !acc.overflowed {
        diff_array_region(
            before, after, path, acc, b_at, before_end, a_at, after_end, out_at,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_array_region(
    before: &[JsonValue],
    after: &[JsonValue],
    path: &DeltaPath,
    acc: &mut DiffAccumulator,
    mut before_start: usize,
    mut before_end: usize,
    mut after_start: usize,
    mut after_end: usize,
    mut output_start: usize,
) {
    if acc.overflowed {
        return;
    }
    while before_start < before_end
        && after_start < after_end
        && before[before_start] == after[after_start]
    {
        before_start += 1;
        after_start += 1;
        output_start += 1;
    }
    while before_start < before_end
        && after_start < after_end
        && before[before_end - 1] == after[after_end - 1]
    {
        before_end -= 1;
        after_end -= 1;
    }
    let before_count = before_end - before_start;
    let after_count = after_end - after_start;
    if before_count == 0 && after_count == 0 {
        return;
    }
    if before_count == 0 || after_count == 0 {
        acc.emit(DeltaOp::Splice {
            path: path.clone(),
            index: output_start,
            remove: before_count,
            items: after[after_start..after_end].to_vec(),
        });
        return;
    }
    if before_count == after_count {
        let mut positional = Vec::new();
        for offset in 0..before_count {
            if before[before_start + offset] == after[after_start + offset] {
                positional.push((before_start + offset, after_start + offset));
            }
        }
        if !positional.is_empty() {
            process_array_matches(
                before,
                after,
                path,
                acc,
                before_start,
                before_end,
                after_start,
                after_end,
                output_start,
                &positional,
            );
            return;
        }
    }
    if let Some(lcs) = lcs_matches(
        &before[before_start..before_end],
        &after[after_start..after_end],
        MAX_SEMANTIC_CELLS,
    ) && !lcs.is_empty()
    {
        let absolute: Vec<(usize, usize)> = lcs
            .into_iter()
            .map(|(b, a)| (before_start + b, after_start + a))
            .collect();
        process_array_matches(
            before,
            after,
            path,
            acc,
            before_start,
            before_end,
            after_start,
            after_end,
            output_start,
            &absolute,
        );
        return;
    }
    if before_count == 1 && after_count == 1 {
        let mut item_path = path.clone();
        item_path.push(PathSegment::Index(output_start));
        diff_value(&before[before_start], &after[after_start], &item_path, acc);
        return;
    }
    acc.emit(DeltaOp::Splice {
        path: path.clone(),
        index: output_start,
        remove: before_count,
        items: after[after_start..after_end].to_vec(),
    });
}

fn diff_array(
    before: &[JsonValue],
    after: &[JsonValue],
    path: &DeltaPath,
    acc: &mut DiffAccumulator,
) {
    if before == after {
        return;
    }
    if before.len() == after.len()
        && before.len() > 1
        && before.first() != after.first()
        && before.last() != after.last()
        && let Some(order) = find_permutation(before, after)
    {
        acc.emit(DeltaOp::Permute {
            path: path.clone(),
            order,
        });
        return;
    }
    diff_array_region(
        before,
        after,
        path,
        acc,
        0,
        before.len(),
        0,
        after.len(),
        0,
    );
}

fn diff_object(
    before: &serde_json::Map<String, JsonValue>,
    after: &serde_json::Map<String, JsonValue>,
    path: &DeltaPath,
    acc: &mut DiffAccumulator,
) {
    if before == after {
        return;
    }
    if before.keys().any(|k| is_reserved_segment(k))
        || after.keys().any(|k| is_reserved_segment(k))
    {
        acc.emit_set(path.clone(), JsonValue::Object(after.clone()));
        return;
    }
    for (key, after_val) in after {
        if acc.overflowed {
            return;
        }
        let mut child_path = path.clone();
        child_path.push(PathSegment::Key(key.clone()));
        if let Some(before_val) = before.get(key) {
            diff_value(before_val, after_val, &child_path, acc);
        } else {
            acc.emit_set(child_path, after_val.clone());
        }
    }
    for key in before.keys() {
        if acc.overflowed {
            return;
        }
        if !after.contains_key(key) {
            let mut child_path = path.clone();
            child_path.push(PathSegment::Key(key.clone()));
            acc.emit(DeltaOp::Delete { path: child_path });
        }
    }
}

fn diff_value(
    before: &JsonValue,
    after: &JsonValue,
    path: &DeltaPath,
    acc: &mut DiffAccumulator,
) {
    if acc.overflowed || before == after {
        return;
    }
    match (before, after) {
        (JsonValue::String(a), JsonValue::String(b)) if !path.is_empty() => {
            emit_string(a, b, path, acc);
        }
        (JsonValue::Array(a), JsonValue::Array(b)) => {
            diff_array(a, b, path, acc);
        }
        (JsonValue::Object(a), JsonValue::Object(b)) => {
            diff_object(a, b, path, acc);
        }
        _ => {
            acc.emit_set(path.clone(), after.clone());
        }
    }
}

fn json_cost(value: &JsonValue) -> usize {
    match value {
        JsonValue::Null => 4,
        JsonValue::Bool(b) => {
            if *b {
                4
            } else {
                5
            }
        }
        JsonValue::String(s) => s.len() + 2,
        JsonValue::Number(n) => n.to_string().len(),
        JsonValue::Array(items) => {
            let mut cost = 2usize;
            for (idx, item) in items.iter().enumerate() {
                cost += json_cost(item) + usize::from(idx > 0);
            }
            cost
        }
        JsonValue::Object(map) => {
            let mut cost = 2usize;
            for (idx, (k, v)) in map.iter().enumerate() {
                cost += k.len() + 3 + json_cost(v) + usize::from(idx > 0);
            }
            cost
        }
    }
}

fn path_cost(path: &DeltaPath) -> usize {
    let mut cost = 2usize;
    for (idx, seg) in path.iter().enumerate() {
        let seg_len = match seg {
            PathSegment::Key(k) => k.len() + 2,
            PathSegment::Index(i) => i.to_string().len(),
        };
        cost += seg_len + usize::from(idx > 0);
    }
    cost
}

fn op_cost(op: &DeltaOp) -> usize {
    match op {
        DeltaOp::Replace(v) => 6 + json_cost(v),
        DeltaOp::Set { path, value } => 7 + path_cost(path) + json_cost(value),
        DeltaOp::Delete { path } => 6 + path_cost(path),
        DeltaOp::Append { path, text } => 7 + path_cost(path) + text.len() + 2,
        DeltaOp::Truncate {
            path,
            drop_utf16_units,
        } => 7 + path_cost(path) + drop_utf16_units.to_string().len(),
        DeltaOp::Splice {
            path,
            index,
            remove,
            items,
        } => {
            let items_cost: usize = items
                .iter()
                .enumerate()
                .map(|(i, item)| json_cost(item) + usize::from(i > 0))
                .sum::<usize>()
                + 2;
            10 + path_cost(path)
                + index.to_string().len()
                + remove.to_string().len()
                + items_cost
        }
        DeltaOp::Permute { path, order } => {
            let order_cost: usize = order
                .iter()
                .enumerate()
                .map(|(i, n)| n.to_string().len() + usize::from(i > 0))
                .sum::<usize>()
                + 2;
            7 + path_cost(path) + order_cost
        }
    }
}

/// Computes a compact delta batch from `before` to `after` (`@earendil-works/chord/delta`).
pub fn diff_revisions(before: &JsonValue, after: &JsonValue) -> Vec<DeltaOp> {
    let mut acc = DiffAccumulator::new();
    diff_value(before, after, &Vec::new(), &mut acc);
    if acc.overflowed {
        return vec![DeltaOp::Replace(after.clone())];
    }
    if acc.ops.is_empty() || matches!(acc.ops.first(), Some(DeltaOp::Replace(_))) {
        return acc.ops;
    }
    let mut delta_cost = 2usize;
    for op in &acc.ops {
        delta_cost += op_cost(op) + 1;
    }
    if delta_cost < 65_536 {
        return acc.ops;
    }
    let snapshot_cost = json_cost(after) + 6;
    if delta_cost >= snapshot_cost {
        vec![DeltaOp::Replace(after.clone())]
    } else {
        acc.ops
    }
}
