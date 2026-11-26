//! C1 `Models` builder supporting both zero-trust `"live"` wire providers and deterministic `"faux"` test scripting.
//!
//! C1 strictly forbids silent fallback to ambient environment variables or other tools' credential
//! files (`docs/SECURITY.md`). All `"live"` provider authentication resolves exclusively from C1's
//! host-local `CredentialStore`.

use std::sync::Arc;

use c1_proto::core::ModelSelection;
use rpi_ai::{
    Api, AuthContext, CredentialStore, FauxMessageOptions, FauxModelDefinition, FauxProvider,
    FauxProviderOptions, FauxRecordedRequest, FauxResponseStep, HttpTransport,
    InMemoryCredentialStore, Message, Models, ModelsOptions, OAuthHttpClient, ReqwestHttpTransport,
    StopReason, faux_assistant_message, faux_tool_call,
};
use rpi_foundation::{JsonObject, JsonValue};

use crate::oauth::register_builtin_oauth_refreshers;
pub use crate::shared::{extract_message_text, strip_c1_turn_tail_tags};

const COMPACTION_PROMPT_HEADERS: &[&str] = &[
    "[C1 HARNESS CHECKPOINT — STOP. TEXT-ONLY RESPONSE. ZERO TOOL CALLS.]",
    "[C1 CHECKPOINT — STOP EXECUTION NOW]",
    "*** SYSTEM INTERRUPT: C1 HARNESS CHECKPOINT — HALT ALL TOOL CALLS ***",
    "[STOP — CHECKPOINT ONLY. DO NOT CONTINUE THE TASK]",
    "[C1 HARNESS CHECKPOINT — PAUSE NOW. DO NOT CALL ANY TOOLS. DO NOT CONTINUE THE TASK.]",
    "[C1 HARNESS CHECKPOINT — DO NOT CONTINUE THE TASK OR CALL ANY TOOLS]",
];

fn is_compaction_prompt_header(text: &str) -> bool {
    let trimmed = text.trim_start();
    COMPACTION_PROMPT_HEADERS
        .iter()
        .any(|header| trimmed.starts_with(header))
}

fn is_compaction_prompt_text(text: &str) -> bool {
    let normalized = text.replace("\r\n", "\n");
    let trimmed = normalized.trim_start();
    if is_compaction_prompt_header(trimmed) {
        return true;
    }
    if !trimmed.starts_with("<conversation>\n") {
        return false;
    }
    let marker = "\n</conversation>\n\n";
    let Some(idx) = trimmed.rfind(marker) else {
        return false;
    };
    is_compaction_prompt_header(&trimmed[idx + marker.len()..])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C1ModelMode {
    Live,
    Faux,
}

impl C1ModelMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Faux => "faux",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "live" => Ok(Self::Live),
            "faux" => Ok(Self::Faux),
            other => Err(format!(
                "invalid model mode {other:?}; expected 'live' or 'faux'"
            )),
        }
    }
}

#[derive(Clone)]
pub struct BuildC1ModelsOptions {
    pub mode: C1ModelMode,
    pub credentials: Option<Arc<dyn CredentialStore>>,
    pub faux_command: Option<String>,
    pub transport: Option<Arc<dyn HttpTransport>>,
    pub oauth_http: Option<Arc<dyn OAuthHttpClient>>,
}

impl BuildC1ModelsOptions {
    pub fn live(credentials: Arc<dyn CredentialStore>) -> Self {
        Self {
            mode: C1ModelMode::Live,
            credentials: Some(credentials),
            faux_command: None,
            transport: None,
            oauth_http: None,
        }
    }

    pub fn faux() -> Self {
        Self {
            mode: C1ModelMode::Faux,
            credentials: None,
            faux_command: None,
            transport: None,
            oauth_http: None,
        }
    }
}

#[derive(Clone)]
pub struct BuiltModels {
    pub models: Models,
    pub credentials: Arc<dyn CredentialStore>,
    pub default_model: ModelSelection,
    pub mode: C1ModelMode,
}

fn build_faux_response_for_request(
    req: &FauxRecordedRequest,
    faux_command: &str,
) -> rpi_ai::AssistantMessage {
    let messages = &req.context.messages;
    let last_msg = messages
        .iter()
        .rev()
        .find(|m| !matches!(m, Message::System(_)));

    if let Some(msg @ Message::ToolResult(_)) = last_msg {
        let text = extract_message_text(msg);
        return faux_assistant_message(
            format!("FINAL_SUMMARY:{text}"),
            FauxMessageOptions::default(),
        );
    }

    let turn_index = messages.len();
    let raw_user_text = last_msg.map(extract_message_text).unwrap_or_default();

    if is_compaction_prompt_text(&raw_user_text) {
        let mode_tag = if raw_user_text
            .replace("\r\n", "\n")
            .trim_start()
            .starts_with("<conversation>\n")
        {
            "cold_serialized"
        } else {
            "warm_prefix_fork"
        };
        let has_prior_checkpoint = messages.iter().any(|m| {
            matches!(m, Message::User(_)) && extract_message_text(m).contains("<c1-sssm-checkpoint")
        });
        let folded_note = if has_prior_checkpoint {
            " (folded prior checkpoint forward)"
        } else {
            ""
        };
        let summary = [
            format!(
                "- High-risk detail: preserve active file edits and operator constraints across compaction ({mode_tag})."
            ),
            String::new(),
            "## Goal & Current Phase".to_owned(),
            format!("- Active objective compacted cleanly via {mode_tag}{folded_note}."),
            String::new(),
            "## Operator Decisions, Preferences & Constraints".to_owned(),
            "- Preserve operator rules and scope limits recorded in conversation history."
                .to_owned(),
            String::new(),
            "## Architectural Decisions & Confirmed Facts".to_owned(),
            format!(
                "- Verified {} prefix messages in active context window.",
                messages.len()
            ),
            String::new(),
            "## Progress".to_owned(),
            "- Done: Completed prior turns summarized into this checkpoint.".to_owned(),
            "- In Progress: Continuing active work after compaction.".to_owned(),
            "- Pending: Execute next operator instruction without re-reading preserved anchors."
                .to_owned(),
            String::new(),
            "## Ruled-Out Hypotheses & Traps (Do Not Repeat)".to_owned(),
            "- (none)".to_owned(),
            String::new(),
            "## Open Questions & Blockers".to_owned(),
            "- (none)".to_owned(),
        ]
        .join("\n");
        return faux_assistant_message(summary, FauxMessageOptions::default());
    }

    let user_text = strip_c1_turn_tail_tags(&raw_user_text);
    if user_text.starts_with("Independent read-only verifier reported concerns:") {
        return faux_assistant_message(
            "Addressed independent verifier concerns with verified evidence.",
            FauxMessageOptions::default(),
        );
    }

    if let Some(rest) = user_text.strip_prefix("PLAIN_REPLY:") {
        let trimmed = rest.trim();
        let reply = if trimmed.is_empty() { "OK" } else { trimmed };
        return faux_assistant_message(reply, FauxMessageOptions::default());
    }

    if let Some(rest_raw) = user_text.strip_prefix("CALL_TOOL:") {
        let rest = rest_raw.trim();
        let (tool_name, raw_args) = match rest.find(' ') {
            Some(idx) => (&rest[..idx], rest[idx + 1..].trim()),
            None => (rest, "{}"),
        };
        let parsed_args: JsonObject = match serde_json::from_str::<JsonValue>(raw_args) {
            Ok(JsonValue::Object(map)) => map,
            _ => JsonObject::new(),
        };
        return faux_assistant_message(
            vec![faux_tool_call(
                tool_name,
                parsed_args,
                Some(format!("call-tool-{turn_index}")),
            )],
            FauxMessageOptions {
                stop_reason: Some(StopReason::ToolUse),
                ..FauxMessageOptions::default()
            },
        );
    }

    if let Some(rest_script) = user_text.strip_prefix("CODEMODE_SCRIPT:") {
        let mut args = JsonObject::new();
        args.insert(
            "code".to_owned(),
            JsonValue::String(rest_script.trim().to_owned()),
        );
        return faux_assistant_message(
            vec![faux_tool_call(
                "codemode",
                args,
                Some(format!("call-cm-script-{turn_index}")),
            )],
            FauxMessageOptions {
                stop_reason: Some(StopReason::ToolUse),
                ..FauxMessageOptions::default()
            },
        );
    }

    if let Some(rest_cmd) = user_text.strip_prefix("DIRECT_EXEC:") {
        let trimmed = rest_cmd.trim();
        let cmd = if trimmed.is_empty() {
            faux_command
        } else {
            trimmed
        };
        let mut args = JsonObject::new();
        args.insert("command".to_owned(), JsonValue::String(cmd.to_owned()));
        return faux_assistant_message(
            vec![faux_tool_call(
                "exec_job",
                args,
                Some(format!("call-direct-{turn_index}")),
            )],
            FauxMessageOptions {
                stop_reason: Some(StopReason::ToolUse),
                ..FauxMessageOptions::default()
            },
        );
    }

    let cmd = match user_text.strip_prefix("CODEMODE_EXEC:") {
        Some(rest) => rest.trim(),
        None => faux_command,
    };
    let cmd_json = serde_json::to_string(cmd).unwrap_or_else(|_| "\"echo hello\"".to_owned());
    let script = format!(
        "const res = await tools.exec_job({{ command: {cmd_json} }});\ntext(\"CM_STATUS=\" + res.status + \";EXIT=\" + res.exitCode + \";OUT=\" + res.output.trim());"
    );
    let mut args = JsonObject::new();
    args.insert("code".to_owned(), JsonValue::String(script));
    faux_assistant_message(
        vec![faux_tool_call(
            "codemode",
            args,
            Some(format!("call-cm-{turn_index}")),
        )],
        FauxMessageOptions {
            stop_reason: Some(StopReason::ToolUse),
            ..FauxMessageOptions::default()
        },
    )
}

pub fn build_c1_models(options: BuildC1ModelsOptions) -> BuiltModels {
    let credentials: Arc<dyn CredentialStore> = options
        .credentials
        .unwrap_or_else(|| Arc::new(InMemoryCredentialStore::new()));
    let auth_context = AuthContext::strict(Arc::clone(&credentials));

    if options.mode == C1ModelMode::Faux {
        let faux_command = options
            .faux_command
            .unwrap_or_else(|| "echo hello".to_owned());
        let faux = FauxProvider::new(FauxProviderOptions {
            api: Some(Api::Faux),
            provider: Some("c1-faux".to_owned()),
            models: vec![FauxModelDefinition {
                id: "faux-1".to_owned(),
                name: Some("C1 Faux 1".to_owned()),
                ..FauxModelDefinition::default()
            }],
            tokens_per_chunk: 64,
            tokens_per_second: Some(100_000.0),
        });

        let step_fn: Arc<dyn Fn(&FauxRecordedRequest) -> rpi_ai::AssistantMessage + Send + Sync> =
            Arc::new(move |req| build_faux_response_for_request(req, &faux_command));
        let steps: Vec<FauxResponseStep> = (0..512)
            .map(|_| FauxResponseStep::Dynamic(Arc::clone(&step_fn)))
            .collect();
        faux.set_responses(steps);

        let models = Models::new(ModelsOptions {
            auth_context: Some(auth_context),
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        });
        faux.register(&models);

        return BuiltModels {
            models,
            credentials,
            default_model: ModelSelection {
                provider: "c1-faux".to_owned(),
                model_id: "faux-1".to_owned(),
            },
            mode: C1ModelMode::Faux,
        };
    }

    let reqwest_transport = ReqwestHttpTransport::new();
    let oauth_http: Arc<dyn OAuthHttpClient> = options
        .oauth_http
        .unwrap_or_else(|| Arc::new(reqwest_transport.clone()));
    register_builtin_oauth_refreshers(&auth_context, oauth_http, None, None);

    let transport: Arc<dyn HttpTransport> = options
        .transport
        .unwrap_or_else(|| Arc::new(reqwest_transport));

    let models = Models::with_builtin_providers(
        ModelsOptions {
            auth_context: Some(auth_context.clone()),
            load_builtin_catalog: true,
            ..ModelsOptions::default()
        },
        transport,
        Some(auth_context),
    );

    let default_model = models
        .get_models(Some("anthropic"))
        .into_iter()
        .next()
        .or_else(|| models.get_models(None).into_iter().next())
        .map(|m| ModelSelection {
            provider: m.provider,
            model_id: m.id,
        })
        .unwrap_or_else(|| ModelSelection {
            provider: "anthropic".to_owned(),
            model_id: "claude-sonnet-4-5".to_owned(),
        });

    BuiltModels {
        models,
        credentials,
        default_model,
        mode: C1ModelMode::Live,
    }
}
