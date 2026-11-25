use crate::delta::{DeltaError, DeltaOp, DeltaPath, PathSegment, slice_after_utf16};
use crate::json::JsonValue;

fn resolve_mut<'a>(
    root: &'a mut JsonValue,
    full_path: &DeltaPath,
    prefix: &[PathSegment],
) -> Result<&'a mut JsonValue, DeltaError> {
    let mut node = root;
    for seg in prefix {
        match (node, seg) {
            (JsonValue::Object(map), PathSegment::Key(key)) => {
                node = map
                    .get_mut(key)
                    .ok_or_else(|| DeltaError::UnresolvablePath(full_path.clone()))?;
            }
            (JsonValue::Array(arr), PathSegment::Index(idx)) => {
                node = arr
                    .get_mut(*idx)
                    .ok_or_else(|| DeltaError::UnresolvablePath(full_path.clone()))?;
            }
            (JsonValue::Array(_), PathSegment::Key(key)) => {
                return Err(DeltaError::UnsafePathSegment(key.clone()));
            }
            (JsonValue::Object(map), PathSegment::Index(idx)) => {
                let key = idx.to_string();
                node = map
                    .get_mut(&key)
                    .ok_or_else(|| DeltaError::UnresolvablePath(full_path.clone()))?;
            }
            _ => return Err(DeltaError::UnresolvablePath(full_path.clone())),
        }
    }
    Ok(node)
}

/// Applies decoded delta operations in place to `target` (`@earendil-works/chord/delta`).
pub fn apply_delta_in_place(target: &mut JsonValue, ops: &[DeltaOp]) -> Result<(), DeltaError> {
    for op in ops {
        op.validate()?;
        match op {
            DeltaOp::Replace(val) => {
                *target = val.clone();
            }
            DeltaOp::Splice {
                path,
                index,
                remove,
                items,
            } => {
                let container = resolve_mut(target, path, path)?;
                let JsonValue::Array(arr) = container else {
                    return Err(DeltaError::UnresolvablePath(path.clone()));
                };
                let start = (*index).min(arr.len());
                let end = start.saturating_add(*remove).min(arr.len());
                arr.splice(start..end, items.iter().cloned());
            }
            DeltaOp::Permute { path, order } => {
                let container = resolve_mut(target, path, path)?;
                let JsonValue::Array(arr) = container else {
                    return Err(DeltaError::UnresolvablePath(path.clone()));
                };
                if arr.len() != order.len() {
                    return Err(DeltaError::UnresolvablePath(path.clone()));
                }
                let previous = arr.clone();
                for (dst, &src) in order.iter().enumerate() {
                    arr[dst] = previous[src].clone();
                }
            }
            DeltaOp::Set { path, value } => {
                let (last, parent_path) = path
                    .split_last()
                    .ok_or_else(|| DeltaError::InvalidOp("s path empty".to_owned()))?;
                let parent = resolve_mut(target, path, parent_path)?;
                match (parent, last) {
                    (JsonValue::Object(map), PathSegment::Key(key)) => {
                        map.insert(key.clone(), value.clone());
                    }
                    (JsonValue::Object(map), PathSegment::Index(idx)) => {
                        map.insert(idx.to_string(), value.clone());
                    }
                    (JsonValue::Array(arr), PathSegment::Index(idx)) => {
                        if *idx > arr.len() {
                            return Err(DeltaError::UnsafePathSegment(idx.to_string()));
                        }
                        if *idx == arr.len() {
                            arr.push(value.clone());
                        } else {
                            arr[*idx] = value.clone();
                        }
                    }
                    (JsonValue::Array(_), PathSegment::Key(key)) => {
                        return Err(DeltaError::UnsafePathSegment(key.clone()));
                    }
                    _ => return Err(DeltaError::UnresolvablePath(path.clone())),
                }
            }
            DeltaOp::Delete { path } => {
                let (last, parent_path) = path
                    .split_last()
                    .ok_or_else(|| DeltaError::InvalidOp("d path empty".to_owned()))?;
                let parent = resolve_mut(target, path, parent_path)?;
                match (parent, last) {
                    (JsonValue::Object(map), PathSegment::Key(key)) => {
                        map.remove(key);
                    }
                    (JsonValue::Object(map), PathSegment::Index(idx)) => {
                        map.remove(&idx.to_string());
                    }
                    (JsonValue::Array(arr), PathSegment::Index(idx)) => {
                        if *idx >= arr.len() {
                            return Err(DeltaError::UnresolvablePath(path.clone()));
                        }
                        arr.remove(*idx);
                    }
                    (JsonValue::Array(_), PathSegment::Key(key)) => {
                        return Err(DeltaError::UnsafePathSegment(key.clone()));
                    }
                    _ => return Err(DeltaError::UnresolvablePath(path.clone())),
                }
            }
            DeltaOp::Append { path, text } => {
                let leaf = resolve_mut(target, path, path)?;
                let JsonValue::String(current) = leaf else {
                    return Err(DeltaError::UnresolvablePath(path.clone()));
                };
                current.push_str(text);
            }
            DeltaOp::Truncate {
                path,
                drop_utf16_units,
            } => {
                let leaf = resolve_mut(target, path, path)?;
                let JsonValue::String(current) = leaf else {
                    return Err(DeltaError::UnresolvablePath(path.clone()));
                };
                *current = slice_after_utf16(current, *drop_utf16_units);
            }
        }
    }
    Ok(())
}

pub fn apply_delta(target: &JsonValue, ops: &[DeltaOp]) -> Result<JsonValue, DeltaError> {
    let mut next = target.clone();
    apply_delta_in_place(&mut next, ops)?;
    Ok(next)
}

pub fn apply_delta_batches(
    target: &JsonValue,
    batches: &[Vec<DeltaOp>],
) -> Result<JsonValue, DeltaError> {
    let mut next = target.clone();
    for batch in batches {
        apply_delta_in_place(&mut next, batch)?;
    }
    Ok(next)
}
