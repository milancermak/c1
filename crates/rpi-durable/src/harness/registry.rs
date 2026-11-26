use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::watch;

use crate::documents::DocSpec;
use crate::errors::DurableError;
use crate::harness::registry_reader::{RegistryReader, RegistrySnapshot};
use crate::harness::types::{ExecutableTask, Extension, PromptSection, ToolRegistration};

/// Lock-free mutable registry backed by `tokio::sync::watch` copy-on-write snapshots.
#[derive(Clone)]
pub struct Registry {
    tx: Arc<watch::Sender<Arc<RegistrySnapshot>>>,
    rx: watch::Receiver<Arc<RegistrySnapshot>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.rx.borrow();
        f.debug_struct("Registry")
            .field("tasks", &snap.tasks.keys().collect::<Vec<_>>())
            .field("extensions", &snap.extensions.keys().collect::<Vec<_>>())
            .field("base_tools", &snap.base_tools.keys().collect::<Vec<_>>())
            .finish()
    }
}

pub fn create_registry() -> Registry {
    Registry::new()
}

impl Registry {
    pub fn new() -> Self {
        let initial = Arc::new(RegistrySnapshot {
            tasks: BTreeMap::new(),
            extensions: BTreeMap::new(),
            base_tools: BTreeMap::new(),
            base_sections: BTreeMap::new(),
            docs: BTreeMap::new(),
        });
        let (tx, rx) = watch::channel(initial);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    pub fn reader(&self) -> RegistryReader {
        RegistryReader::new(self.rx.clone())
    }

    fn update<F>(&self, f: F) -> Result<(), DurableError>
    where
        F: FnOnce(&mut RegistrySnapshot) -> Result<(), DurableError>,
    {
        let mut next = (**self.rx.borrow()).clone();
        f(&mut next)?;
        let _ = self.tx.send(Arc::new(next));
        Ok(())
    }

    pub fn register_task(&self, task: ExecutableTask) -> Result<(), DurableError> {
        if task.name.is_empty() {
            return Err(DurableError::invalid_argument(
                "Task name must be non-empty",
            ));
        }
        self.update(|snap| {
            snap.tasks.insert(task.name.clone(), task);
            Ok(())
        })
    }

    pub fn register_tool(&self, tool: ToolRegistration) -> Result<(), DurableError> {
        if tool.name.is_empty() {
            return Err(DurableError::invalid_argument(
                "Tool name must be non-empty",
            ));
        }
        self.update(|snap| {
            snap.base_tools.insert(tool.name.clone(), tool);
            Ok(())
        })
    }

    pub fn register_section(&self, section: PromptSection) -> Result<(), DurableError> {
        if section.key.is_empty() {
            return Err(DurableError::invalid_argument(
                "PromptSection key must be non-empty",
            ));
        }
        self.update(|snap| {
            snap.base_sections.insert(section.key.clone(), section);
            Ok(())
        })
    }

    pub fn register_doc(&self, doc: DocSpec) -> Result<(), DurableError> {
        self.update(|snap| {
            snap.docs.insert(doc.kind.clone(), doc);
            Ok(())
        })
    }

    pub fn register_extension(&self, extension: Extension) -> Result<(), DurableError> {
        if extension.name.is_empty() {
            return Err(DurableError::invalid_argument(
                "Extension name must be non-empty",
            ));
        }
        self.update(|snap| {
            for task in &extension.tasks {
                snap.tasks.insert(task.name.clone(), task.clone());
            }
            for doc in &extension.docs {
                snap.docs.insert(doc.kind.clone(), doc.clone());
            }
            snap.extensions.insert(extension.name.clone(), extension);
            Ok(())
        })
    }
}
