use std::collections::HashMap;

use crate::delta::{DeltaOp, DeltaPath, is_base_batch};
use crate::json::JsonValue;

pub const MAX_PENDING_OPS: usize = 10_000;

#[derive(Debug, Clone, PartialEq)]
pub enum PendingBatch {
    Ops(Vec<DeltaOp>),
    Replace,
}

#[derive(Debug, Clone, Default)]
pub struct PendingOps {
    state: PendingState,
}

#[derive(Debug, Clone, Default)]
enum PendingState {
    #[default]
    Empty,
    Batch(Vec<DeltaOp>),
    Folding {
        ops: Vec<DeltaOp>,
        leaves: HashMap<DeltaPath, usize>,
    },
    Replace,
}

fn is_primitive(value: &JsonValue) -> bool {
    !matches!(value, JsonValue::Array(_) | JsonValue::Object(_))
}

fn merge_leaf_ops(prev: &DeltaOp, next: &DeltaOp) -> Option<DeltaOp> {
    if matches!(next, DeltaOp::Set { .. }) {
        return Some(next.clone());
    }
    let DeltaOp::Append {
        text: next_suffix, ..
    } = next
    else {
        return None;
    };
    match prev {
        DeltaOp::Append { path, text } => Some(DeltaOp::Append {
            path: path.clone(),
            text: format!("{text}{next_suffix}"),
        }),
        DeltaOp::Set {
            path,
            value: JsonValue::String(base),
        } => Some(DeltaOp::Set {
            path: path.clone(),
            value: JsonValue::String(format!("{base}{next_suffix}")),
        }),
        _ => None,
    }
}

impl PendingOps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn size(&self) -> usize {
        match &self.state {
            PendingState::Empty => 0,
            PendingState::Replace => 1,
            PendingState::Batch(ops) | PendingState::Folding { ops, .. } => ops.len(),
        }
    }

    pub fn push(&mut self, incoming: &[DeltaOp]) {
        if incoming.is_empty() {
            return;
        }
        if is_base_batch(incoming) {
            self.state = PendingState::Batch(incoming.to_vec());
            return;
        }
        let prev = std::mem::take(&mut self.state);
        match prev {
            PendingState::Empty => {
                self.state = PendingState::Batch(incoming.to_vec());
            }
            PendingState::Batch(first_batch) => {
                let mut ops = Vec::new();
                let mut leaves = HashMap::new();
                if Self::fold_into(&first_batch, &mut ops, &mut leaves)
                    && Self::fold_into(incoming, &mut ops, &mut leaves)
                {
                    self.state = PendingState::Folding { ops, leaves };
                } else {
                    self.state = PendingState::Replace;
                }
            }
            PendingState::Folding {
                mut ops,
                mut leaves,
            } => {
                if Self::fold_into(incoming, &mut ops, &mut leaves) {
                    self.state = PendingState::Folding { ops, leaves };
                } else {
                    self.state = PendingState::Replace;
                }
            }
            PendingState::Replace => {
                self.state = PendingState::Replace;
            }
        }
    }

    pub fn take(&mut self) -> PendingBatch {
        match std::mem::take(&mut self.state) {
            PendingState::Empty => PendingBatch::Ops(Vec::new()),
            PendingState::Batch(ops) | PendingState::Folding { ops, .. } => PendingBatch::Ops(ops),
            PendingState::Replace => PendingBatch::Replace,
        }
    }

    fn fold_into(
        batch: &[DeltaOp],
        ops: &mut Vec<DeltaOp>,
        leaves: &mut HashMap<DeltaPath, usize>,
    ) -> bool {
        for op in batch {
            match op {
                DeltaOp::Replace(_) => {
                    ops.clear();
                    leaves.clear();
                }
                DeltaOp::Append { path, .. } => {
                    if Self::try_merge(path, op, ops, leaves) {
                        continue;
                    }
                }
                DeltaOp::Set { path, value } if is_primitive(value) => {
                    if Self::try_merge(path, op, ops, leaves) {
                        continue;
                    }
                }
                _ => {
                    leaves.clear();
                }
            }
            ops.push(op.clone());
            if ops.len() > MAX_PENDING_OPS {
                return false;
            }
        }
        true
    }

    fn try_merge(
        path: &DeltaPath,
        op: &DeltaOp,
        ops: &mut [DeltaOp],
        leaves: &mut HashMap<DeltaPath, usize>,
    ) -> bool {
        if let Some(&at) = leaves.get(path)
            && let Some(merged) = merge_leaf_ops(&ops[at], op)
        {
            ops[at] = merged;
            return true;
        }
        leaves.insert(path.clone(), ops.len());
        false
    }
}
