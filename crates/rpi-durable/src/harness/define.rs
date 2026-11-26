use std::future::Future;
use std::sync::Arc;

use rpi_foundation::JsonValue;
use rpi_schema::JsonSchema;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::errors::DurableError;
use crate::harness::types::{
    ExecutableTask, Extension, PromptSection, PromptSectionContext, ToolExecuteContext,
    ToolExecutionOutcome, ToolRegistration, ToolReplayPolicy,
};

/// Defines a `ToolRegistration` from a typed JSON schema and async handler.
pub fn define_tool<A, R, F, Fut>(
    name: impl Into<String>,
    description: impl Into<String>,
    parameters: JsonSchema,
    execute: F,
) -> ToolRegistration
where
    A: DeserializeOwned + Send + 'static,
    R: Into<ToolExecutionOutcome> + Send + 'static,
    F: Fn(A, ToolExecuteContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R, DurableError>> + Send + 'static,
{
    let exec = Arc::new(execute);
    ToolRegistration {
        name: name.into(),
        description: description.into(),
        parameters,
        constrained_sampling: None,
        replay: ToolReplayPolicy::Unsafe,
        default_active: true,
        callers: None,
        execute: Arc::new(move |raw_args: JsonValue, ctx: ToolExecuteContext| {
            let exec = Arc::clone(&exec);
            Box::pin(async move {
                let typed_args: A = serde_json::from_value(raw_args)
                    .map_err(|e| DurableError::invalid_argument(format!("Invalid tool arguments: {e}")))?;
                let out = exec(typed_args, ctx).await?;
                Ok(out.into())
            })
        }),
    }
}

/// Defines a static system prompt section at priority `0`.
pub fn static_section(key: impl Into<String>, text: impl Into<String>) -> PromptSection {
    static_section_with_priority(key, 0, text)
}

/// Defines a static system prompt section with explicit canonical priority.
pub fn static_section_with_priority(
    key: impl Into<String>,
    priority: i32,
    text: impl Into<String>,
) -> PromptSection {
    let content = text.into();
    PromptSection {
        key: key.into(),
        priority,
        render: Arc::new(move |_ctx| {
            let val = content.clone();
            Box::pin(async move { Ok(Some(val)) })
        }),
    }
}

/// Defines a dynamic async system prompt section with explicit canonical priority.
pub fn section_with_priority<F, Fut>(
    key: impl Into<String>,
    priority: i32,
    render: F,
) -> PromptSection
where
    F: Fn(PromptSectionContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<String>, DurableError>> + Send + 'static,
{
    let render_fn = Arc::new(render);
    PromptSection {
        key: key.into(),
        priority,
        render: Arc::new(move |ctx| {
            let render_fn = Arc::clone(&render_fn);
            Box::pin(async move { render_fn(ctx).await })
        }),
    }
}

/// Defines a typed `ExecutableTask` from an initial checkpoint constructor and phase runner.
pub fn define_executable_task<I, S, InitFn, RunFn, Fut>(
    name: impl Into<String>,
    version: u32,
    initial: InitFn,
    run: RunFn,
) -> ExecutableTask
where
    I: DeserializeOwned + Send + Sync + 'static,
    S: Serialize + Send + Sync + 'static,
    InitFn: Fn(&I) -> S + Send + Sync + 'static,
    RunFn: Fn(crate::harness::types::TaskExecutionContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<crate::harness::types::TaskStepResult, DurableError>> + Send + 'static,
{
    let run_arc = Arc::new(run);
    ExecutableTask {
        name: name.into(),
        version,
        initial: Arc::new(move |raw| {
            let input: I = serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
            let state = initial(&input);
            serde_json::to_value(state).map_err(|e| e.to_string())
        }),
        migrate: None,
        run: Arc::new(move |ctx| {
            let run_arc = Arc::clone(&run_arc);
            Box::pin(async move { run_arc(ctx).await })
        }),
    }
}

/// Creates a named `Extension`.
pub fn define_extension(name: impl Into<String>) -> Extension {
    Extension {
        name: name.into(),
        ..Extension::default()
    }
}
