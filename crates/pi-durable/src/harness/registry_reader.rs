use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::watch;

use crate::documents::DocSpec;
use crate::harness::types::{ExecutableTask, Extension, PromptSection, ToolRegistration};

#[derive(Clone, Default)]
pub struct RegistrySnapshot {
    pub tasks: BTreeMap<String, ExecutableTask>,
    pub extensions: BTreeMap<String, Extension>,
    pub base_tools: BTreeMap<String, ToolRegistration>,
    pub base_sections: BTreeMap<String, PromptSection>,
    pub docs: BTreeMap<String, DocSpec>,
}

/// Cheaply cloneable, lock-free read view into a `Registry`.
#[derive(Clone)]
pub struct RegistryReader {
    rx: watch::Receiver<Arc<RegistrySnapshot>>,
}

impl std::fmt::Debug for RegistryReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.rx.borrow();
        f.debug_struct("RegistryReader")
            .field("tasks_len", &snap.tasks.len())
            .field("extensions_len", &snap.extensions.len())
            .field("base_tools_len", &snap.base_tools.len())
            .finish()
    }
}

impl RegistryReader {
    pub(crate) fn new(rx: watch::Receiver<Arc<RegistrySnapshot>>) -> Self {
        Self { rx }
    }

    pub fn snapshot(&self) -> Arc<RegistrySnapshot> {
        self.rx.borrow().clone()
    }

    pub fn task(&self, kind: &str) -> Option<ExecutableTask> {
        self.rx.borrow().tasks.get(kind).cloned()
    }

    pub fn extension(&self, name: &str) -> Option<Extension> {
        self.rx.borrow().extensions.get(name).cloned()
    }

    pub fn base_tool(&self, name: &str) -> Option<ToolRegistration> {
        self.rx.borrow().base_tools.get(name).cloned()
    }

    pub fn doc(&self, kind: &str) -> Option<DocSpec> {
        self.rx.borrow().docs.get(kind).cloned()
    }
}
