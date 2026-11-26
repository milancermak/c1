use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rpi_foundation::JsonValue;
use serde_json::json;

use crate::api::classifier_shared::{
    ClassifierEndpoint, parse_classifier_usage, post_classifier_request, required_number,
};
use crate::api::shared::{
    ObservedStreamWriter, current_unix_ms, initial_assistant_message,
};
use crate::api::transport::HttpTransport;
use crate::auth::AuthContext;
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::types::{
    Api, ApiProvider, AssistantContentBlock, ClassifierAnswer, ClassifierApiProvider,
    ClassifierContext, ClassifierModel, ClassifierOptions, ClassifierQuestion,
    ClassifierResultMessage, ImageContent, Message, Model, ModelInputModality, StopReason,
    StreamOptions, TextContent, TranscriptContext, UserContent, UserContentBlock,
};

const MAX_DATA_URL_IMAGES: usize = 4;

pub struct SystemOneTransportConfig {
    pub api: Api,
    pub label: &'static str,
}

fn parse_probabilities(
    label: &str,
    value: Option<&JsonValue>,
    id: &str,
) -> Result<BTreeMap<String, f64>, String> {
    let Some(obj) = value.and_then(JsonValue::as_object) else {
        return Err(format!("{label} returned invalid probabilities for {id}"));
    };
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let p = required_number(label, Some(v), &format!("probability for {id}.{k}"))?;
        map.insert(k.clone(), p);
    }
    Ok(map)
}

fn parse_system_one_answers(
    label: &str,
    value: Option<&JsonValue>,
    context: &ClassifierContext,
) -> Result<BTreeMap<String, ClassifierAnswer>, String> {
    let Some(obj) = value.and_then(JsonValue::as_object) else {
        return Err(format!("{label} returned an unexpected response"));
    };
    let mut answers = BTreeMap::new();
    for (id, question) in &context.questions {
        let Some(ans_obj) = obj.get(id).and_then(JsonValue::as_object) else {
            return Err(format!("{label} did not return an answer for {id}"));
        };
        let ans_type = ans_obj.get("type").and_then(JsonValue::as_str).unwrap_or("");
        match question {
            ClassifierQuestion::Choice { .. } => {
                let Some(choice_str) = ans_obj
                    .get("choice")
                    .and_then(JsonValue::as_str)
                    .filter(|_| ans_type == "choice")
                else {
                    return Err(format!("{label} did not return a choice answer for {id}"));
                };
                answers.insert(
                    id.clone(),
                    ClassifierAnswer::Choice {
                        choice: choice_str.to_owned(),
                        probabilities: parse_probabilities(label, ans_obj.get("probabilities"), id)?,
                        confidence: required_number(
                            label,
                            ans_obj.get("confidence"),
                            &format!("confidence for {id}"),
                        )?,
                    },
                );
            }
            ClassifierQuestion::Score { .. } => {
                if ans_type != "score" {
                    return Err(format!("{label} did not return a score answer for {id}"));
                }
                answers.insert(
                    id.clone(),
                    ClassifierAnswer::Score {
                        score: required_number(label, ans_obj.get("score"), &format!("score for {id}"))?,
                        confidence: required_number(
                            label,
                            ans_obj.get("confidence"),
                            &format!("confidence for {id}"),
                        )?,
                    },
                );
            }
            ClassifierQuestion::Bool { .. } => {
                if ans_type != "noul" {
                    return Err(format!("{label} did not return a bool answer for {id}"));
                }
                answers.insert(
                    id.clone(),
                    ClassifierAnswer::Bool {
                        probability: required_number(
                            label,
                            ans_obj.get("noul"),
                            &format!("probability for {id}"),
                        )?,
                    },
                );
            }
        }
    }
    Ok(answers)
}

fn add_system_one_images(
    label: &str,
    model: &ClassifierModel,
    image_input_mode: &str,
    images: &[ImageContent],
    request: &mut serde_json::Map<String, JsonValue>,
) -> Result<(), String> {
    if image_input_mode == "images" {
        if images.len() > MAX_DATA_URL_IMAGES {
            return Err(format!(
                "{label} accepts at most {MAX_DATA_URL_IMAGES} images for {}, got {}",
                model.id,
                images.len()
            ));
        }
        let mut urls = Vec::with_capacity(images.len());
        for img in images {
            if !matches!(
                img.mime_type.as_str(),
                "image/png" | "image/jpeg" | "image/webp"
            ) {
                return Err(format!(
                    "{label} accepts PNG, JPEG, and WebP images for {}, got {}",
                    model.id, img.mime_type
                ));
            }
            urls.push(JsonValue::String(format!(
                "data:{};base64,{}",
                img.mime_type, img.data
            )));
        }
        request.insert("images".to_owned(), JsonValue::Array(urls));
        return Ok(());
    }

    if image_input_mode == "state-image-urls" {
        let mut state_arr: Vec<JsonValue> = images
            .iter()
            .map(|img| {
                json!({
                    "type": "image_url",
                    "image_url": { "url": format!("data:{};base64,{}", img.mime_type, img.data) },
                })
            })
            .collect();
        if let Some(prev_state) = request.remove("state") {
            state_arr.push(prev_state);
        }
        request.insert("state".to_owned(), JsonValue::Array(state_arr));
        return Ok(());
    }

    let mut assets = serde_json::Map::new();
    let mut refs = Vec::with_capacity(images.len() + 1);
    for (idx, img) in images.iter().enumerate() {
        let fmt = match img.mime_type.as_str() {
            "image/png" => "png",
            "image/jpeg" => "jpeg",
            other => {
                return Err(format!(
                    "{label} accepts PNG and JPEG images for {}, got {other}",
                    model.id
                ));
            }
        };
        let key = format!("<image-{}>", idx + 1);
        refs.push(JsonValue::String(key.clone()));
        assets.insert(
            key,
            json!({
                "type": "image",
                "format": fmt,
                "data_base64": img.data,
            }),
        );
    }
    if let Some(prev_state) = request.remove("state") {
        refs.push(prev_state);
    }
    request.insert("assets".to_owned(), JsonValue::Object(assets));
    request.insert("state".to_owned(), JsonValue::Array(refs));
    Ok(())
}

fn wire_system_one_request(model: &ClassifierModel, context: &ClassifierContext) -> serde_json::Map<String, JsonValue> {
    let mut questions = serde_json::Map::new();
    for (id, q) in &context.questions {
        let val = match q {
            ClassifierQuestion::Choice {
                instructions,
                criteria,
            } => json!({
                "type": "choice",
                "instructions": instructions,
                "criteria": criteria,
            }),
            ClassifierQuestion::Score {
                instructions,
                criteria,
            } => json!({
                "type": "score",
                "instructions": instructions,
                "criteria": criteria,
            }),
            ClassifierQuestion::Bool {
                instructions,
                criteria,
            } => json!({
                "type": "noul",
                "instructions": instructions,
                "criteria": {
                    "true": criteria.when_true,
                    "false": criteria.when_false,
                },
            }),
        };
        questions.insert(id.clone(), val);
    }
    let state_map: serde_json::Map<String, JsonValue> = context
        .state
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let mut req = serde_json::Map::new();
    req.insert("model".to_owned(), JsonValue::String(model.id.clone()));
    req.insert("state".to_owned(), JsonValue::Object(state_map));
    req.insert("questions".to_owned(), JsonValue::Object(questions));
    req
}

pub async fn classify_system_one(
    cfg: &SystemOneTransportConfig,
    model: &ClassifierModel,
    context: &ClassifierContext,
    options: &ClassifierOptions,
    transport: &dyn HttpTransport,
    auth_context: Option<&AuthContext>,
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

    if model.api != cfg.api {
        output.stop_reason = StopReason::Error;
        output.error_message = Some(format!("Unsupported classifier API: {}", model.api));
        return output;
    }

    let mut req_map = wire_system_one_request(model, context);
    let mut req_opts = options.clone();

    if let Some(ref images) = context.images
        && !images.is_empty()
    {
        if !model.input.contains(&ModelInputModality::Image) {
            output.stop_reason = StopReason::Error;
            output.error_message = Some(format!(
                "{} does not support image input for {}",
                cfg.label, model.id
            ));
            return output;
        }
        let is_or = model.provider == "openrouter" || model.base_url.contains("openrouter.ai");
        let default_mode = if is_or { "state-image-urls" } else { "assets" };
        let default_opt_in = !is_or;

        let mode = model
            .compat
            .as_ref()
            .and_then(|c| c.image_input.as_deref())
            .unwrap_or(default_mode);
        let send_opt_in = model
            .compat
            .as_ref()
            .and_then(|c| c.send_image_opt_in_header)
            .unwrap_or(default_opt_in);

        if let Err(msg) = add_system_one_images(cfg.label, model, mode, images, &mut req_map) {
            output.stop_reason = StopReason::Error;
            output.error_message = Some(format!("{} error: {msg}", cfg.label));
            return output;
        }
        if send_opt_in {
            let mut hdrs = req_opts.headers.unwrap_or_default();
            hdrs.entry("TypeSafe-Danger-Zone-Images".to_owned())
                .or_insert_with(|| Some("true".to_owned()));
            req_opts.headers = Some(hdrs);
        }
    }

    let url = format!("{}/systemone", model.base_url.trim_end_matches('/'));
    let payload = JsonValue::Object(req_map);

    let body = match post_classifier_request(
        ClassifierEndpoint {
            label: cfg.label,
            url,
            no_retry_statuses: &[],
        },
        model,
        &payload,
        &req_opts,
        transport,
        auth_context,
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
            output.error_message = Some(err.format(Some(&format!("{} error", cfg.label))));
            return output;
        }
    };

    output.usage = parse_classifier_usage(body.get("usage"), model);
    match parse_system_one_answers(cfg.label, body.get("answers"), context) {
        Ok(ans) => {
            output.answers = ans;
            output
        }
        Err(msg) => {
            output.stop_reason = StopReason::Error;
            output.error_message = Some(format!("{} error: {msg}", cfg.label));
            output
        }
    }
}

pub fn extract_classifier_context_from_transcript(
    context: &TranscriptContext,
    options: &StreamOptions,
) -> Result<ClassifierContext, String> {
    if let Some(meta) = &options.metadata {
        if let Some(raw_ctx) = meta.get("classifier") {
            return serde_json::from_value::<ClassifierContext>(raw_ctx.clone())
                .map_err(|e| format!("Invalid metadata.classifier: {e}"));
        }
        if let Some(raw_q) = meta.get("questions") {
            let questions: BTreeMap<String, ClassifierQuestion> =
                serde_json::from_value(raw_q.clone())
                    .map_err(|e| format!("Invalid metadata.questions: {e}"))?;
            let state = meta
                .get("state")
                .and_then(JsonValue::as_object)
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default();
            return Ok(ClassifierContext {
                state,
                images: None,
                questions,
            });
        }
    }

    let mut images = Vec::new();
    let mut last_user_text = String::new();
    for msg in &context.messages {
        if let Message::User(u) = msg {
            match &u.content {
                UserContent::Text(s) => last_user_text.clone_from(s),
                UserContent::Blocks(blocks) => {
                    let mut parts = Vec::new();
                    for b in blocks {
                        match b {
                            UserContentBlock::Text(t) => parts.push(t.text.as_str()),
                            UserContentBlock::Image(img) => images.push(img.clone()),
                        }
                    }
                    last_user_text = parts.join("\n");
                }
            }
        }
    }

    if !last_user_text.trim().is_empty()
        && let Ok(mut parsed) = serde_json::from_str::<ClassifierContext>(&last_user_text)
    {
        if parsed.images.is_none() && !images.is_empty() {
            parsed.images = Some(images);
        }
        return Ok(parsed);
    }

    Err("Classifier stream requires ClassifierContext JSON in user message or options.metadata.classifier".to_owned())
}

pub fn chat_model_to_classifier_model(model: &Model) -> ClassifierModel {
    ClassifierModel {
        id: model.id.clone(),
        name: model.name.clone(),
        api: model.api.clone(),
        provider: model.provider.clone(),
        base_url: model.base_url.clone(),
        input: model.input.clone(),
        input_limits: model.input_limits.clone(),
        cost: model.cost.clone(),
        context_window: model.context_window,
        headers: model.headers.clone(),
        compat: model.compat.clone(),
    }
}

pub fn stream_options_to_classifier_options(options: &StreamOptions) -> ClassifierOptions {
    ClassifierOptions {
        signal: options.signal.clone(),
        telemetry: None,
        api_key: options.api_key.clone(),
        allowed_hosts: options.allowed_hosts.clone(),
        env: options.env.clone(),
        headers: options.headers.clone(),
        identity: options.identity.clone(),
        timeout_ms: options.timeout_ms,
        max_retries: options.max_retries,
        max_retry_delay_ms: options.max_retry_delay_ms,
        temperature: options.temperature,
    }
}

pub async fn emit_classifier_result_on_stream(
    model: &Model,
    result: ClassifierResultMessage,
    writer: ObservedStreamWriter,
) {
    let mut output = initial_assistant_message(model, Some(result.api.clone()));
    if let Some(u) = result.usage {
        output.usage = u;
    }
    if result.stop_reason != StopReason::Stop {
        output.stop_reason = result.stop_reason;
        output.error_message = result.error_message;
        writer.finish_error(output).await;
        return;
    }

    output.stop_reason = StopReason::Stop;
    writer.push(AssistantMessageEvent::Start {
        partial: output.clone(),
    });
    let serialized = serde_json::to_string(&result.answers).unwrap_or_else(|_| "{}".to_owned());
    output
        .content
        .push(AssistantContentBlock::Text(TextContent::new("")));
    writer.push(AssistantMessageEvent::TextStart {
        content_index: 0,
        partial: output.clone(),
    });
    if let Some(AssistantContentBlock::Text(t)) = output.content.get_mut(0) {
        t.text.clone_from(&serialized);
    }
    writer.push(AssistantMessageEvent::TextDelta {
        content_index: 0,
        delta: serialized.clone(),
        partial: output.clone(),
    });
    writer.push(AssistantMessageEvent::TextEnd {
        content_index: 0,
        content: serialized,
        partial: output.clone(),
    });
    writer.finish_done(output).await;
}

/// TypeSafe System One classifier wire adapter (`Api::TypesafeSystemOne` — `"typesafe-system-one"`).
#[derive(Clone)]
pub struct TypesafeSystemOneProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl TypesafeSystemOneProvider {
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
}

impl ClassifierApiProvider for TypesafeSystemOneProvider {
    fn api(&self) -> Api {
        Api::TypesafeSystemOne
    }

    fn classify<'a>(
        &'a self,
        model: &'a ClassifierModel,
        context: &'a ClassifierContext,
        options: &'a ClassifierOptions,
    ) -> Pin<Box<dyn Future<Output = ClassifierResultMessage> + Send + 'a>> {
        Box::pin(async move {
            let cfg = SystemOneTransportConfig {
                api: Api::TypesafeSystemOne,
                label: "System One API",
            };
            classify_system_one(
                &cfg,
                model,
                context,
                options,
                self.transport.as_ref(),
                self.auth_context.as_ref(),
            )
            .await
        })
    }
}

impl ApiProvider for TypesafeSystemOneProvider {
    fn api(&self) -> Api {
        Api::TypesafeSystemOne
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
                    let mut out = initial_assistant_message(&model_clone, None);
                    out.stop_reason = StopReason::Error;
                    out.error_message = Some(msg);
                    writer.finish_error(out).await;
                    return;
                }
            };
            let cls_model = chat_model_to_classifier_model(&model_clone);
            let cls_opts = stream_options_to_classifier_options(&opts_clone);
            let res = provider.classify(&cls_model, &cls_ctx, &cls_opts).await;
            emit_classifier_result_on_stream(&model_clone, res, writer).await;
        });

        outer_stream
    }
}
