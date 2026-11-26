use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::json;

use crate::api::google_shared::{
    apply_google_simple_thinking, build_google_generate_content_body, process_google_sse_stream,
};
use crate::api::shared::{
    ObservedStreamWriter, context_from_signal, get_provider_env, has_non_empty_header,
    has_option_header, initial_assistant_message, merge_header_layers,
    resolve_stream_request_auth, send_provider_request, set_header_case_insensitive,
};
use crate::api::simple_options::build_base_options;
use crate::api::transport::{HttpRequest, HttpTransport};
use crate::auth::AuthContext;
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::types::{
    Api, ApiProvider, Model, SimpleStreamOptions, StopReason, StreamOptions, ThinkingLevel,
    TranscriptContext,
};
use crate::utils::identity::get_identity_headers;

const DEFAULT_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
const DEFAULT_CLOUD_CODE_BASE_URL: &str = "https://cloudcode-pa.googleapis.com/v1internal";

fn gemini_model_path(model_id: &str) -> String {
    if model_id.starts_with("models/") || model_id.starts_with("tunedModels/") {
        model_id.to_owned()
    } else {
        format!("models/{model_id}")
    }
}

fn resolve_gemini_url(base_url: &str, model_id: &str) -> String {
    let base = if base_url.trim().is_empty() {
        DEFAULT_GEMINI_BASE_URL
    } else {
        base_url.trim()
    };
    let clean = base.trim_end_matches('/');
    if clean == "https://generativelanguage.googleapis.com" {
        format!(
            "https://generativelanguage.googleapis.com/v1beta/{}:streamGenerateContent?alt=sse",
            gemini_model_path(model_id)
        )
    } else {
        format!(
            "{clean}/{}:streamGenerateContent?alt=sse",
            gemini_model_path(model_id)
        )
    }
}

fn resolve_cloud_code_url_and_mode(base_url: &str, model_id: &str) -> (String, bool) {
    let base = if base_url.trim().is_empty() {
        DEFAULT_CLOUD_CODE_BASE_URL
    } else {
        base_url.trim()
    };
    let clean = base.trim_end_matches('/');
    if clean.contains("cloudcode-pa.googleapis.com") {
        let with_ver = if clean.ends_with("cloudcode-pa.googleapis.com") {
            format!("{clean}/v1internal")
        } else {
            clean.to_owned()
        };
        (format!("{with_ver}:streamGenerateContent?alt=sse"), true)
    } else {
        (resolve_gemini_url(clean, model_id), false)
    }
}

fn build_google_headers(
    model: &Model,
    options: &StreamOptions,
    is_oauth: bool,
    force_bearer: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut base = get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref());
    set_header_case_insensitive(&mut base, "accept", "text/event-stream");

    if let Some(key) = options.api_key.as_deref().filter(|k| !k.is_empty()) {
        if force_bearer || is_oauth || key.starts_with("ya29.") {
            set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {key}"));
        } else {
            set_header_case_insensitive(&mut base, "x-goog-api-key", key);
        }
    }

    let empty = BTreeMap::new();
    let model_hdrs = model.headers.as_ref().unwrap_or(&empty);
    let merged = merge_header_layers(&[&base, model_hdrs], options.headers.as_ref());

    if !has_non_empty_header(&merged, "x-goog-api-key")
        && !has_non_empty_header(&merged, "authorization")
    {
        return Err(format!("No API key for provider: {}", model.provider));
    }
    Ok(merged)
}

/// Google Generative AI (`:streamGenerateContent?alt=sse`) wire adapter (`Api::GoogleGenerativeAi` — `"google-generative-ai"`).
#[derive(Clone)]
pub struct GoogleGenerativeAiProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl GoogleGenerativeAiProvider {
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

    fn spawn_stream(
        &self,
        model: Model,
        context: TranscriptContext,
        options: StreamOptions,
        reasoning_hint: Option<ThinkingLevel>,
    ) -> AssistantMessageEventStream {
        let (writer, outer_stream) = ObservedStreamWriter::channel(&model, &options, reasoning_hint);
        let transport = Arc::clone(&self.transport);
        let auth_ctx = self.auth_context.clone();

        tokio::spawn(async move {
            let mut output = initial_assistant_message(&model, Some(Api::GoogleGenerativeAi));
            let ctx = context_from_signal(options.signal.as_ref());

            let resolved = match resolve_stream_request_auth(&model, &options, auth_ctx.as_ref()).await {
                Ok(r) => r,
                Err(fail) => {
                    output.stop_reason = fail.stop_reason;
                    output.error_message = Some(fail.message);
                    writer.finish_error(output).await;
                    return;
                }
            };
            let req_model = resolved.model;
            let req_opts = resolved.options;

            let headers = match build_google_headers(
                &req_model,
                &req_opts,
                resolved.is_oauth_credential,
                false,
            ) {
                Ok(h) => h,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let body = match build_google_generate_content_body(&req_model, &context, &req_opts, false)
            {
                Ok(b) => b,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let url = resolve_gemini_url(&req_model.base_url, &req_model.id);
            let http_req = match HttpRequest::post_json(url, &body) {
                Ok(r) => r
                    .with_headers(headers)
                    .with_allowed_hosts(req_opts.allowed_hosts.clone().unwrap_or_default())
                    .with_timeout_ms(req_opts.timeout_ms),
                Err(e) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(e.to_string());
                    writer.finish_error(output).await;
                    return;
                }
            };

            let response = match send_provider_request(
                transport.as_ref(),
                &http_req,
                &ctx,
                req_opts.max_retries,
                req_opts.max_retry_delay_ms,
                &[],
            )
            .await
            {
                Ok(r) => r,
                Err(err) => {
                    output.stop_reason = if err.aborted || ctx.is_aborted() {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(err.format(None));
                    writer.finish_error(output).await;
                    return;
                }
            };

            writer.push(AssistantMessageEvent::Start {
                partial: output.clone(),
            });

            match process_google_sse_stream(
                response,
                &ctx,
                req_opts.timeout_ms,
                &req_model,
                &mut output,
                &writer,
                "Google",
            )
            .await
            {
                Ok(()) => writer.finish_done(output).await,
                Err(msg) => {
                    output.stop_reason = if ctx.is_aborted() {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                }
            }
        });

        outer_stream
    }
}

impl ApiProvider for GoogleGenerativeAiProvider {
    fn api(&self) -> Api {
        Api::GoogleGenerativeAi
    }

    fn stream(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &StreamOptions,
    ) -> AssistantMessageEventStream {
        self.spawn_stream(model.clone(), context.clone(), options.clone(), None)
    }

    fn stream_simple(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &SimpleStreamOptions,
    ) -> AssistantMessageEventStream {
        let has_auth_or_store = self.auth_context.is_some()
            || options.stream.api_key.as_deref().is_some_and(|k| !k.is_empty())
            || has_option_header(options.stream.headers.as_ref(), "x-goog-api-key")
            || has_option_header(options.stream.headers.as_ref(), "authorization");

        if !has_auth_or_store {
            let (writer, outer) =
                ObservedStreamWriter::channel(model, &options.stream, options.reasoning);
            let mut err_msg = initial_assistant_message(model, Some(Api::GoogleGenerativeAi));
            err_msg.stop_reason = StopReason::Error;
            err_msg.error_message = Some(format!("No API key for provider: {}", model.provider));
            tokio::spawn(async move {
                writer.finish_error(err_msg).await;
            });
            return outer;
        }

        let mut base = build_base_options(model, context, options, options.stream.api_key.as_deref());
        if let Err(msg) = apply_google_simple_thinking(model, &mut base, options, true) {
            let (writer, outer) =
                ObservedStreamWriter::channel(model, &options.stream, options.reasoning);
            let mut err_msg = initial_assistant_message(model, Some(Api::GoogleGenerativeAi));
            err_msg.stop_reason = StopReason::Error;
            err_msg.error_message = Some(msg);
            tokio::spawn(async move {
                writer.finish_error(err_msg).await;
            });
            return outer;
        }
        self.spawn_stream(model.clone(), context.clone(), base, options.reasoning)
    }
}

/// Google Gemini CLI / Cloud Code Assist OAuth wire adapter (`Api::GoogleGeminiCli` — `"google-gemini-cli"`).
#[derive(Clone)]
pub struct GoogleGeminiCliProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl GoogleGeminiCliProvider {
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

    fn spawn_stream(
        &self,
        model: Model,
        context: TranscriptContext,
        options: StreamOptions,
        reasoning_hint: Option<ThinkingLevel>,
    ) -> AssistantMessageEventStream {
        let (writer, outer_stream) = ObservedStreamWriter::channel(&model, &options, reasoning_hint);
        let transport = Arc::clone(&self.transport);
        let auth_ctx = self.auth_context.clone();

        tokio::spawn(async move {
            let mut output = initial_assistant_message(&model, Some(Api::GoogleGeminiCli));
            let ctx = context_from_signal(options.signal.as_ref());

            let resolved = match resolve_stream_request_auth(&model, &options, auth_ctx.as_ref()).await {
                Ok(r) => r,
                Err(fail) => {
                    output.stop_reason = fail.stop_reason;
                    output.error_message = Some(fail.message);
                    writer.finish_error(output).await;
                    return;
                }
            };
            let req_model = resolved.model;
            let req_opts = resolved.options;

            let headers = match build_google_headers(&req_model, &req_opts, true, true) {
                Ok(h) => h,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let (url, is_cloud_code) =
                resolve_cloud_code_url_and_mode(&req_model.base_url, &req_model.id);
            let use_legacy_params = is_cloud_code && req_model.id.starts_with("claude-");
            let inner_body = match build_google_generate_content_body(
                &req_model,
                &context,
                &req_opts,
                use_legacy_params,
            ) {
                Ok(b) => b,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let payload = if is_cloud_code {
                let project = req_opts
                    .project
                    .as_deref()
                    .or_else(|| get_provider_env(req_opts.env.as_ref(), "GOOGLE_CLOUD_PROJECT"))
                    .or_else(|| get_provider_env(req_opts.env.as_ref(), "GCLOUD_PROJECT"));
                match project {
                    Some(proj) => json!({
                        "model": req_model.id,
                        "project": proj,
                        "request": inner_body,
                    }),
                    None => json!({
                        "model": req_model.id,
                        "request": inner_body,
                    }),
                }
            } else {
                inner_body
            };

            let http_req = match HttpRequest::post_json(url, &payload) {
                Ok(r) => r
                    .with_headers(headers)
                    .with_allowed_hosts(req_opts.allowed_hosts.clone().unwrap_or_default())
                    .with_timeout_ms(req_opts.timeout_ms),
                Err(e) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(e.to_string());
                    writer.finish_error(output).await;
                    return;
                }
            };

            let response = match send_provider_request(
                transport.as_ref(),
                &http_req,
                &ctx,
                req_opts.max_retries,
                req_opts.max_retry_delay_ms,
                &[],
            )
            .await
            {
                Ok(r) => r,
                Err(err) => {
                    output.stop_reason = if err.aborted || ctx.is_aborted() {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(err.format(None));
                    writer.finish_error(output).await;
                    return;
                }
            };

            writer.push(AssistantMessageEvent::Start {
                partial: output.clone(),
            });

            match process_google_sse_stream(
                response,
                &ctx,
                req_opts.timeout_ms,
                &req_model,
                &mut output,
                &writer,
                "Google Gemini CLI",
            )
            .await
            {
                Ok(()) => writer.finish_done(output).await,
                Err(msg) => {
                    output.stop_reason = if ctx.is_aborted() {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                }
            }
        });

        outer_stream
    }
}

impl ApiProvider for GoogleGeminiCliProvider {
    fn api(&self) -> Api {
        Api::GoogleGeminiCli
    }

    fn stream(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &StreamOptions,
    ) -> AssistantMessageEventStream {
        self.spawn_stream(model.clone(), context.clone(), options.clone(), None)
    }

    fn stream_simple(
        &self,
        model: &Model,
        context: &TranscriptContext,
        options: &SimpleStreamOptions,
    ) -> AssistantMessageEventStream {
        let mut base = build_base_options(model, context, options, options.stream.api_key.as_deref());
        if let Err(msg) = apply_google_simple_thinking(model, &mut base, options, true) {
            let (writer, outer) =
                ObservedStreamWriter::channel(model, &options.stream, options.reasoning);
            let mut err_msg = initial_assistant_message(model, Some(Api::GoogleGeminiCli));
            err_msg.stop_reason = StopReason::Error;
            err_msg.error_message = Some(msg);
            tokio::spawn(async move {
                writer.finish_error(err_msg).await;
            });
            return outer;
        }
        self.spawn_stream(model.clone(), context.clone(), base, options.reasoning)
    }
}
