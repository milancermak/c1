use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rpi_foundation::JsonValue;
use serde_json::json;

use crate::api::classifier_shared::{
    ClassifierEndpoint, parse_classifier_usage, post_classifier_request, required_number,
};
use crate::api::shared::{ObservedStreamWriter, current_unix_ms, initial_assistant_message};
use crate::api::system_one_shared::{
    chat_model_to_classifier_model, emit_classifier_result_on_stream,
    extract_classifier_context_from_transcript, stream_options_to_classifier_options,
};
use crate::api::transport::HttpTransport;
use crate::auth::AuthContext;
use crate::event_stream::AssistantMessageEventStream;
use crate::types::{
    Api, ApiProvider, ClassifierAnswer, ClassifierApiProvider, ClassifierBoolCriteria,
    ClassifierContext, ClassifierModel, ClassifierOptions, ClassifierQuestion,
    ClassifierResultMessage, Model, StopReason, StreamOptions, TranscriptContext,
};

const LABEL: &str = "OpenAI Decisions";
const DEFAULT_OPENAI_DECISIONS_BASE_URL: &str = "https://api.openai.com/v1";
const MAX_IMAGES: usize = 128;
const NO_RETRY_STATUSES: &[u16] = &[504];

fn predicate_instructions(instructions: &str, criteria: &ClassifierBoolCriteria) -> String {
    let mut meanings = Vec::new();
    if !criteria.when_true.is_empty() {
        meanings.push(format!("True means: {}", criteria.when_true));
    }
    if !criteria.when_false.is_empty() {
        meanings.push(format!("False means: {}", criteria.when_false));
    }
    if meanings.is_empty() {
        instructions.to_owned()
    } else {
        format!("{instructions}\n\n{}", meanings.join("\n"))
    }
}

fn wire_question(name: &str, question: &ClassifierQuestion) -> JsonValue {
    match question {
        ClassifierQuestion::Choice {
            instructions,
            criteria,
        } => {
            let choices: Vec<JsonValue> = criteria
                .iter()
                .map(|(value, desc)| {
                    if desc.is_empty() {
                        json!({ "value": value })
                    } else {
                        json!({ "value": value, "description": desc })
                    }
                })
                .collect();
            json!({
                "type": "choice",
                "name": name,
                "instructions": instructions,
                "choices": choices,
            })
        }
        ClassifierQuestion::Score {
            instructions,
            criteria,
        } => {
            let levels: Vec<JsonValue> = criteria
                .iter()
                .map(|label| json!({ "label": label }))
                .collect();
            json!({
                "type": "score",
                "name": name,
                "instructions": instructions,
                "levels": levels,
            })
        }
        ClassifierQuestion::Bool {
            instructions,
            criteria,
        } => json!({
            "type": "predicate",
            "name": name,
            "instructions": predicate_instructions(instructions, criteria),
        }),
    }
}

fn wire_input(context: &ClassifierContext) -> Result<JsonValue, String> {
    let state_str = serde_json::to_string(&context.state).unwrap_or_else(|_| "{}".to_owned());
    let images = context.images.as_deref().unwrap_or(&[]);
    if images.is_empty() {
        return Ok(JsonValue::String(state_str));
    }
    if images.len() > MAX_IMAGES {
        return Err(format!(
            "{LABEL} accepts at most {MAX_IMAGES} images, got {}",
            images.len()
        ));
    }
    let mut content = vec![json!({ "type": "input_text", "text": state_str })];
    for img in images {
        content.push(json!({
            "type": "input_image",
            "image_url": format!("data:{};base64,{}", img.mime_type, img.data),
        }));
    }
    Ok(json!([
        {
            "role": "user",
            "content": content,
        }
    ]))
}

fn choice_probabilities(
    value: Option<&JsonValue>,
    id: &str,
) -> Result<BTreeMap<String, f64>, String> {
    let Some(arr) = value.and_then(JsonValue::as_array) else {
        return Err(format!("{LABEL} returned invalid probabilities for {id}"));
    };
    let mut out = BTreeMap::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            return Err(format!("{LABEL} returned invalid probabilities for {id}"));
        };
        let Some(val_name) = obj.get("value").and_then(JsonValue::as_str) else {
            return Err(format!("{LABEL} returned invalid probabilities for {id}"));
        };
        let prob = required_number(
            LABEL,
            obj.get("probability"),
            &format!("probability for {id}.{val_name}"),
        )?;
        out.insert(val_name.to_owned(), prob);
    }
    Ok(out)
}

fn parse_answer(
    id: &str,
    question: &ClassifierQuestion,
    answer: &serde_json::Map<String, JsonValue>,
) -> Result<ClassifierAnswer, String> {
    let ans_type = answer.get("type").and_then(JsonValue::as_str).unwrap_or("");
    if ans_type == "refusal" {
        return Err(format!("{LABEL} refused to answer {id}"));
    }
    match question {
        ClassifierQuestion::Choice { .. } => {
            let Some(choice_str) = answer
                .get("choice")
                .and_then(JsonValue::as_str)
                .filter(|_| ans_type == "choice")
            else {
                return Err(format!("{LABEL} did not return a choice answer for {id}"));
            };
            Ok(ClassifierAnswer::Choice {
                choice: choice_str.to_owned(),
                probabilities: choice_probabilities(answer.get("probabilities"), id)?,
                confidence: required_number(
                    LABEL,
                    answer.get("confidence"),
                    &format!("confidence for {id}"),
                )?,
            })
        }
        ClassifierQuestion::Score { .. } => {
            if ans_type != "score" {
                return Err(format!("{LABEL} did not return a score answer for {id}"));
            }
            Ok(ClassifierAnswer::Score {
                score: required_number(LABEL, answer.get("score"), &format!("score for {id}"))?,
                confidence: required_number(
                    LABEL,
                    answer.get("confidence"),
                    &format!("confidence for {id}"),
                )?,
            })
        }
        ClassifierQuestion::Bool { .. } => {
            if ans_type != "predicate" {
                return Err(format!(
                    "{LABEL} did not return a predicate answer for {id}"
                ));
            }
            Ok(ClassifierAnswer::Bool {
                probability: required_number(
                    LABEL,
                    answer.get("probability"),
                    &format!("probability for {id}"),
                )?,
            })
        }
    }
}

fn parse_answers(
    value: Option<&JsonValue>,
    context: &ClassifierContext,
) -> Result<BTreeMap<String, ClassifierAnswer>, String> {
    let Some(arr) = value.and_then(JsonValue::as_array) else {
        return Err(format!("{LABEL} returned an unexpected response"));
    };
    let mut by_name: BTreeMap<&str, &serde_json::Map<String, JsonValue>> = BTreeMap::new();
    for item in arr {
        if let Some(obj) = item.as_object()
            && let Some(name) = obj.get("name").and_then(JsonValue::as_str)
        {
            by_name.insert(name, obj);
        }
    }
    let mut out = BTreeMap::new();
    for (id, question) in &context.questions {
        let Some(ans_obj) = by_name.get(id.as_str()) else {
            return Err(format!("{LABEL} did not return an answer for {id}"));
        };
        out.insert(id.clone(), parse_answer(id, question, ans_obj)?);
    }
    Ok(out)
}

fn resolve_decisions_url(base_url: &str) -> String {
    let base = if base_url.trim().is_empty() {
        DEFAULT_OPENAI_DECISIONS_BASE_URL
    } else {
        base_url.trim()
    };
    let clean = base.trim_end_matches('/');
    if clean.ends_with("/decisions") {
        clean.to_owned()
    } else if clean == "https://api.openai.com" {
        "https://api.openai.com/v1/decisions".to_owned()
    } else {
        format!("{clean}/decisions")
    }
}

/// OpenAI Decisions classifier & stream wire adapter (`Api::OpenAiDecisions` — `"openai-decisions"`).
#[derive(Clone)]
pub struct OpenAiDecisionsProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl OpenAiDecisionsProvider {
    pub fn new(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport,
            auth_context: None,
        }
    }

    pub fn with_auth_context(mut self, auth_context: AuthContext) -> Self {
        self.auth_context = Some(auth_context);
        self
    }

    pub async fn classify_request(
        &self,
        model: &ClassifierModel,
        context: &ClassifierContext,
        options: &ClassifierOptions,
    ) -> ClassifierResultMessage {
        let mut output = ClassifierResultMessage {
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            answers: BTreeMap::new(),
            usage: None,
            stop_reason: StopReason::Stop,
            error_message: None,
            timestamp: current_unix_ms(),
        };

        if model.api != Api::OpenAiDecisions {
            output.stop_reason = StopReason::Error;
            output.error_message =
                Some(format!("{LABEL} error: Unsupported classifier API: {}", model.api));
            return output;
        }

        let input_val = match wire_input(context) {
            Ok(v) => v,
            Err(msg) => {
                output.stop_reason = StopReason::Error;
                output.error_message = Some(format!("{LABEL} error: {msg}"));
                return output;
            }
        };

        let questions_arr: Vec<JsonValue> = context
            .questions
            .iter()
            .map(|(id, q)| wire_question(id, q))
            .collect();

        let payload = json!({
            "model": model.id,
            "input": input_val,
            "questions": questions_arr,
        });
        let url = resolve_decisions_url(&model.base_url);

        let body = match post_classifier_request(
            ClassifierEndpoint {
                label: LABEL,
                url,
                no_retry_statuses: NO_RETRY_STATUSES,
            },
            model,
            &payload,
            options,
            self.transport.as_ref(),
            self.auth_context.as_ref(),
        )
        .await
        {
            Ok(b) => b,
            Err(err) => {
                output.stop_reason = if err.aborted {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                if err.status == Some(504) {
                    output.error_message = Some(format!(
                        "{LABEL} error (504): the request timed out at the gateway. Very large inputs (above roughly 600K tokens) currently exceed its time limit."
                    ));
                } else {
                    output.error_message = Some(err.format(Some(&format!("{LABEL} error"))));
                }
                return output;
            }
        };

        output.usage = parse_classifier_usage(body.get("usage"), model);
        match parse_answers(body.get("answers"), context) {
            Ok(ans) => {
                output.answers = ans;
                output
            }
            Err(msg) => {
                output.answers.clear();
                output.stop_reason = StopReason::Error;
                output.error_message = Some(format!("{LABEL} error: {msg}"));
                output
            }
        }
    }
}

impl ClassifierApiProvider for OpenAiDecisionsProvider {
    fn api(&self) -> Api {
        Api::OpenAiDecisions
    }

    fn classify<'a>(
        &'a self,
        model: &'a ClassifierModel,
        context: &'a ClassifierContext,
        options: &'a ClassifierOptions,
    ) -> Pin<Box<dyn Future<Output = ClassifierResultMessage> + Send + 'a>> {
        Box::pin(async move { self.classify_request(model, context, options).await })
    }
}

impl ApiProvider for OpenAiDecisionsProvider {
    fn api(&self) -> Api {
        Api::OpenAiDecisions
    }

    fn stream(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &StreamOptions,
    ) -> AssistantMessageEventStream {
        let (writer, outer_stream) = ObservedStreamWriter::channel(model, options, None);
        let provider = self.clone();
        let model_clone = model.clone();
        let ctx_clone = context.clone();
        let opts_clone = options.clone();

        tokio::spawn(async move {
            let cls_ctx = match extract_classifier_context_from_transcript(&ctx_clone, &opts_clone)
            {
                Ok(c) => c,
                Err(msg) => {
                    let mut out = initial_assistant_message(&model_clone, Some(Api::OpenAiDecisions));
                    out.stop_reason = StopReason::Error;
                    out.error_message = Some(msg);
                    writer.finish_error(out).await;
                    return;
                }
            };
            let cls_model = chat_model_to_classifier_model(&model_clone);
            let cls_opts = stream_options_to_classifier_options(&opts_clone);
            let res = provider
                .classify_request(&cls_model, &cls_ctx, &cls_opts)
                .await;
            emit_classifier_result_on_stream(&model_clone, res, writer).await;
        });

        outer_stream
    }
}
