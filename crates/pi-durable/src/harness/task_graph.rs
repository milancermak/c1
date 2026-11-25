use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ids::{ConversationId, TaskId};
use crate::types::{JoinPolicy, TaskOutcome, TaskRecord, TaskState, TaskStatus};

/// Pure in-memory task ownership & dependency graph maintained inside the `TaskScheduler` actor.
#[derive(Debug, Clone, Default)]
pub struct TaskGraph {
    tasks: BTreeMap<TaskId, TaskRecord>,
    children_by_owner: BTreeMap<TaskId, BTreeSet<TaskId>>,
    by_conversation: BTreeMap<ConversationId, BTreeSet<TaskId>>,
    waiters_by_target: BTreeMap<TaskId, BTreeSet<TaskId>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitEvaluation {
    StillWaiting,
    Wake { ended: Vec<TaskId> },
    CycleDetected,
}

impl TaskGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_all(&mut self, records: impl IntoIterator<Item = TaskRecord>) {
        self.tasks.clear();
        self.children_by_owner.clear();
        self.by_conversation.clear();
        self.waiters_by_target.clear();
        for rec in records {
            self.upsert(rec);
        }
    }

    pub fn upsert(&mut self, record: TaskRecord) {
        let id = record.id;
        if let Some(prev) = self.tasks.remove(&id) {
            if let Some(owner) = prev.owner
                && let Some(set) = self.children_by_owner.get_mut(&owner)
            {
                set.remove(&id);
            }
            if let TaskState::Waiting { on, .. } = &prev.state {
                for target in on {
                    if let Some(waiters) = self.waiters_by_target.get_mut(target) {
                        waiters.remove(&id);
                    }
                }
            }
        }

        if let Some(owner) = record.owner {
            self.children_by_owner
                .entry(owner)
                .or_default()
                .insert(id);
        }
        self.by_conversation
            .entry(record.conversation_id)
            .or_default()
            .insert(id);
        if let TaskState::Waiting { on, .. } = &record.state {
            for target in on {
                self.waiters_by_target
                    .entry(*target)
                    .or_default()
                    .insert(id);
            }
        }
        self.tasks.insert(id, record);
    }

    pub fn get(&self, id: TaskId) -> Option<&TaskRecord> {
        self.tasks.get(&id)
    }

    pub fn all_tasks(&self) -> impl Iterator<Item = &TaskRecord> {
        self.tasks.values()
    }

    pub fn conversation_tasks(&self, conversation_id: ConversationId) -> Vec<&TaskRecord> {
        let Some(ids) = self.by_conversation.get(&conversation_id) else {
            return Vec::new();
        };
        ids.iter().filter_map(|id| self.tasks.get(id)).collect()
    }

    pub fn has_active_foreground_tasks(&self, conversation_id: Option<ConversationId>) -> bool {
        match conversation_id {
            Some(cid) => self.conversation_tasks(cid).into_iter().any(|t| {
                !t.background && t.state.status() != TaskStatus::Terminal
            }),
            None => self
                .tasks
                .values()
                .any(|t| !t.background && t.state.status() != TaskStatus::Terminal),
        }
    }

    /// Collects all non-terminal descendant task IDs owned transitively by `root_id` (excluding `root_id` itself).
    pub fn non_terminal_descendants(&self, root_id: TaskId) -> Vec<TaskId> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(root_id);
        if let Some(children) = self.children_by_owner.get(&root_id) {
            for &child in children {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(rec) = self.tasks.get(&curr)
                && rec.state.status() != TaskStatus::Terminal
            {
                out.push(curr);
            }
            if let Some(children) = self.children_by_owner.get(&curr) {
                for &child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }
        out
    }

    /// Returns tasks waiting on `finished_id`.
    pub fn waiters_on(&self, finished_id: TaskId) -> Vec<TaskId> {
        self.waiters_by_target
            .get(&finished_id)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Detects whether making `waiter_id` wait on `targets` creates a wait cycle.
    pub fn has_wait_cycle(&self, waiter_id: TaskId, targets: &[TaskId]) -> bool {
        let mut visited = BTreeSet::new();
        let mut queue: VecDeque<TaskId> = targets.iter().copied().collect();
        while let Some(curr) = queue.pop_front() {
            if curr == waiter_id {
                return true;
            }
            if !visited.insert(curr) {
                continue;
            }
            if let Some(rec) = self.tasks.get(&curr)
                && let TaskState::Waiting { on, .. } = &rec.state
            {
                for &next in on {
                    queue.push_back(next);
                }
            }
        }
        false
    }

    /// Evaluates whether a `Waiting` task's join condition (`FailFast`, `AllSettled`, `Any`) is satisfied.
    pub fn evaluate_wait(&self, task_id: TaskId) -> WaitEvaluation {
        let Some(record) = self.tasks.get(&task_id) else {
            return WaitEvaluation::StillWaiting;
        };
        let TaskState::Waiting { on, policy, .. } = &record.state else {
            return WaitEvaluation::StillWaiting;
        };
        if on.is_empty() {
            return WaitEvaluation::Wake { ended: Vec::new() };
        }
        if self.has_wait_cycle(task_id, on) {
            return WaitEvaluation::CycleDetected;
        }

        let mut terminal_ids = Vec::new();
        let mut failed_ids = Vec::new();
        let mut all_terminal = true;

        for &target_id in on {
            match self.tasks.get(&target_id) {
                Some(target) if target.state.status() == TaskStatus::Terminal => {
                    terminal_ids.push(target_id);
                    if !matches!(
                        target.state.outcome(),
                        Some(TaskOutcome::Completed { .. })
                    ) {
                        failed_ids.push(target_id);
                    }
                }
                None => {
                    terminal_ids.push(target_id);
                    failed_ids.push(target_id);
                }
                _ => {
                    all_terminal = false;
                }
            }
        }

        match policy {
            JoinPolicy::AllSettled => {
                if all_terminal {
                    WaitEvaluation::Wake {
                        ended: terminal_ids,
                    }
                } else {
                    WaitEvaluation::StillWaiting
                }
            }
            JoinPolicy::FailFast => {
                if !failed_ids.is_empty() {
                    WaitEvaluation::Wake { ended: failed_ids }
                } else if all_terminal {
                    WaitEvaluation::Wake {
                        ended: terminal_ids,
                    }
                } else {
                    WaitEvaluation::StillWaiting
                }
            }
            JoinPolicy::Any => {
                if !terminal_ids.is_empty() {
                    WaitEvaluation::Wake {
                        ended: terminal_ids,
                    }
                } else {
                    WaitEvaluation::StillWaiting
                }
            }
        }
    }
}
