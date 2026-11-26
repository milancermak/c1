use std::marker::PhantomData;
use std::sync::Arc;

use rpi_foundation::JsonValue;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub type TaskInitialFn<I> = Arc<dyn Fn(&I) -> Result<JsonValue, String> + Send + Sync>;

/// Declarative task spec used by `Tx::create_task` to initialize durable task records.
#[derive(Clone)]
pub struct TaskSpec<I = JsonValue, S = JsonValue, R = JsonValue> {
    pub name: String,
    pub version: u32,
    pub initial: TaskInitialFn<I>,
    _marker: PhantomData<fn(I) -> (S, R)>,
}

impl<I, S, R> std::fmt::Debug for TaskSpec<I, S, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskSpec")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish()
    }
}

impl<I, S, R> TaskSpec<I, S, R> {
    pub fn new(name: impl Into<String>, version: u32, initial: TaskInitialFn<I>) -> Self {
        Self {
            name: name.into(),
            version,
            initial,
            _marker: PhantomData,
        }
    }

    pub fn with_result<R2>(self) -> TaskSpec<I, S, R2> {
        TaskSpec {
            name: self.name,
            version: self.version,
            initial: self.initial,
            _marker: PhantomData,
        }
    }
}

pub fn define_task<I, S, F>(name: impl Into<String>, version: u32, initial: F) -> TaskSpec<I, S, JsonValue>
where
    I: Serialize + Send + Sync + 'static,
    S: Serialize + DeserializeOwned + Send + Sync + 'static,
    F: Fn(&I) -> S + Send + Sync + 'static,
{
    TaskSpec {
        name: name.into(),
        version,
        initial: Arc::new(move |input| {
            let checkpoint = initial(input);
            serde_json::to_value(checkpoint).map_err(|e| e.to_string())
        }),
        _marker: PhantomData,
    }
}
