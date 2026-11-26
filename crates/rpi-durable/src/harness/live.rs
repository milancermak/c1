use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use rpi_ai::{AssistantMessage, ToolResultContentBlock};
use rpi_foundation::{JsonObject, JsonValue};
use serde::{Deserialize, Serialize};

use crate::documents::{DocSpec, DocToken, latest_semantics};
use crate::harness::types::ToolDiagnostic;
use crate::ids::TaskId;
use crate::types::DocumentForkPolicy;

pub const LIVE_DOC_KIND: &str = "pi.live";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveRun {
    pub task_id: TaskId,
    pub trigger: String,
    #[serde(default)]
    pub turns: u32,
    pub started_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveGeneration {
    pub task_id: TaskId,
    pub provider: String,
    pub model_id: String,
    pub partial: AssistantMessage,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LiveToolStatus {
    Running,
    Parked,
    Completed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveToolState {
    pub call_id: String,
    pub task_id: TaskId,
    pub tool_name: String,
    pub status: LiveToolStatus,
    pub arguments: JsonValue,
    #[serde(default)]
    pub content: Vec<ToolResultContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<JsonValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ToolDiagnostic>,
    #[serde(default)]
    pub is_error: bool,
    pub started_at: i64,
    pub updated_at: i64,
}

/// Root JSON value of `pi.live` v3.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<LiveRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<LiveGeneration>,
    #[serde(default)]
    pub tools: BTreeMap<String, LiveToolState>,
    #[serde(default)]
    pub nested_tools: BTreeMap<String, LiveToolState>,
}

fn any_running_tool(map_val: Option<&JsonValue>) -> bool {
    let Some(JsonValue::Object(obj)) = map_val else {
        return false;
    };
    obj.values().any(|entry| {
        entry
            .get("status")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| s == "running")
    })
}

/// Returns the singleton `pi.live` v3 conversation document token (with v1/v2 migration).
pub fn live_doc() -> &'static DocToken<LiveState> {
    static DOC: OnceLock<DocToken<LiveState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: LIVE_DOC_KIND.to_owned(),
            version: 3,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                let mut root = JsonObject::new();
                root.insert("tools".to_owned(), JsonValue::Object(JsonObject::new()));
                root.insert(
                    "nestedTools".to_owned(),
                    JsonValue::Object(JsonObject::new()),
                );
                Ok(root)
            }),
            migrate: Some(Arc::new(|old, from_version| {
                let mut next = old.clone();
                if from_version < 3
                    && let Some(JsonValue::Object(run_obj)) = next.get_mut("run")
                {
                    if !run_obj.contains_key("trigger") {
                        let trigger = run_obj
                            .remove("reason")
                            .unwrap_or_else(|| JsonValue::String("input".to_owned()));
                        run_obj.insert("trigger".to_owned(), trigger);
                    }
                    run_obj
                        .entry("turns".to_owned())
                        .or_insert_with(|| JsonValue::from(0));
                }
                next.entry("tools".to_owned())
                    .or_insert_with(|| JsonValue::Object(JsonObject::new()));
                next.entry("nestedTools".to_owned())
                    .or_insert_with(|| JsonValue::Object(JsonObject::new()));
                Ok(next)
            })),
            checkpoint_when: Arc::new(|val, _ops, _info| {
                let gen_idle = val.get("generation").is_none_or(JsonValue::is_null);
                gen_idle
                    && !any_running_tool(val.get("tools"))
                    && !any_running_tool(val.get("nestedTools"))
            }),
        })
    })
}
