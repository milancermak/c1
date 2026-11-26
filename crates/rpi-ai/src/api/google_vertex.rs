use std::collections::BTreeMap;
use std::sync::Arc;

use url::Url;

use crate::api::google_shared::{
    apply_google_simple_thinking, build_google_generate_content_body, process_google_sse_stream,
};
use crate::api::shared::{
    ObservedStreamWriter, context_from_signal, get_provider_env, has_non_empty_header,
    initial_assistant_message, merge_header_layers, resolve_stream_request_auth,
    send_provider_request, set_header_case_insensitive,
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

const GCP_VERTEX_CREDENTIALS_MARKER: &str = "gcp-vertex-credentials";

fn is_placeholder_api_key(key: &str) -> bool {
    key.starts_with('<') && key.ends_with('>') && key.len() > 2
}

fn resolve_vertex_api_key(options: &StreamOptions) -> Option<&str> {
    let raw = options.api_key.as_deref()?.trim();
    if raw.is_empty() || raw == GCP_VERTEX_CREDENTIALS_MARKER || is_placeholder_api_key(raw) {
        None
    } else {
        Some(raw)
    }
}

fn resolve_project(options: &StreamOptions) -> Option<String> {
    options
        .project
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| get_provider_env(options.env.as_ref(), "GOOGLE_CLOUD_PROJECT"))
        .or_else(|| get_provider_env(options.env.as_ref(), "GCLOUD_PROJECT"))
        .map(str::to_owned)
}

fn resolve_location(options: &StreamOptions) -> Option<String> {
    options
        .location
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| get_provider_env(options.env.as_ref(), "GOOGLE_CLOUD_LOCATION"))
        .map(str::to_owned)
}

fn vertex_model_path(model_id: &str) -> String {
    if model_id.starts_with("publishers/")
        || model_id.starts_with("projects/")
        || model_id.starts_with("models/")
    {
        model_id.to_owned()
    } else if let Some((publisher, name)) = model_id.split_once('/') {
        format!("publishers/{publisher}/models/{name}")
    } else {
        format!("publishers/google/models/{model_id}")
    }
}

fn base_url_includes_api_version(base_url: &str) -> bool {
    let check_seg = |seg: &str| {
        let Some(rest) = seg.strip_prefix('v') else {
            return false;
        };
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            return false;
        }
        let tail = &rest[digits.len()..];
        tail.is_empty()
            || tail
                .strip_prefix("beta")
                .is_some_and(|b| b.chars().all(|c| c.is_ascii_digit()))
    };
    if let Ok(u) = Url::parse(base_url) {
        return u.path().split('/').any(check_seg);
    }
    base_url.split('/').any(check_seg)
}

fn resolve_vertex_url(model: &Model, options: &StreamOptions, has_api_key: bool) -> Result<String, String> {
    let model_path = vertex_model_path(&model.id);
    let project = resolve_project(options);
    let location = resolve_location(options);

    let trimmed_base = model.base_url.trim().trim_end_matches('/');
    let custom_base = (!trimmed_base.is_empty() && !trimmed_base.contains("{location}"))
        .then_some(trimmed_base);

    if let Some(custom) = custom_base {
        let with_ver = if base_url_includes_api_version(custom) {
            custom.to_owned()
        } else {
            format!("{custom}/v1")
        };
        if !with_ver.contains("/projects/")
            && let (Some(proj), Some(loc)) = (&project, &location)
        {
            return Ok(format!(
                "{with_ver}/projects/{proj}/locations/{loc}/{model_path}:streamGenerateContent?alt=sse"
            ));
        }
        return Ok(format!("{with_ver}/{model_path}:streamGenerateContent?alt=sse"));
    }

    if let (Some(proj), Some(loc)) = (project, location) {
        let host = if loc == "global" {
            "https://aiplatform.googleapis.com".to_owned()
        } else if trimmed_base.contains("{location}") {
            trimmed_base.replace("{location}", &loc)
        } else {
            format!("https://{loc}-aiplatform.googleapis.com")
        };
        return Ok(format!(
            "{host}/v1/projects/{proj}/locations/{loc}/{model_path}:streamGenerateContent?alt=sse"
        ));
    }

    if has_api_key {
        return Ok(format!(
            "https://aiplatform.googleapis.com/v1/{model_path}:streamGenerateContent?alt=sse"
        ));
    }

    if resolve_project(options).is_none() {
        Err("Vertex AI requires a project ID. Set GOOGLE_CLOUD_PROJECT/GCLOUD_PROJECT or pass project in options.".to_owned())
    } else {
        Err("Vertex AI requires a location. Set GOOGLE_CLOUD_LOCATION or pass location in options.".to_owned())
    }
}

fn build_vertex_headers(
    model: &Model,
    options: &StreamOptions,
    api_key: Option<&str>,
    is_oauth: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut base = get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref());
    set_header_case_insensitive(&mut base, "accept", "text/event-stream");

    if let Some(key) = api_key {
        let has_regional_project =
            resolve_project(options).is_some() && resolve_location(options).is_some();
        if is_oauth || key.starts_with("ya29.") || has_regional_project {
            set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {key}"));
        } else {
            set_header_case_insensitive(&mut base, "x-goog-api-key", key);
        }
    }

    let empty = BTreeMap::new();
    let model_hdrs = model.headers.as_ref().unwrap_or(&empty);
    let merged = merge_header_layers(&[&base, model_hdrs], options.headers.as_ref());

    if !has_non_empty_header(&merged, "authorization")
        && !has_non_empty_header(&merged, "x-goog-api-key")
    {
        return Err(format!("No API key or OAuth token for provider: {}", model.provider));
    }
    Ok(merged)
}

/// Google Vertex AI (`:streamGenerateContent?alt=sse`) wire adapter (`Api::GoogleVertex` — `"google-vertex"`).
#[derive(Clone)]
pub struct GoogleVertexProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl GoogleVertexProvider {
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
            let mut output = initial_assistant_message(&model, Some(Api::GoogleVertex));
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

            let api_key = resolve_vertex_api_key(&req_opts);
            let is_api_key_express = api_key.is_some_and(|k| !resolved.is_oauth_credential && !k.starts_with("ya29."));

            let url = match resolve_vertex_url(&req_model, &req_opts, is_api_key_express) {
                Ok(u) => u,
                Err(msg) => {
                    output.stop_reason = StopReason::Error;
                    output.error_message = Some(msg);
                    writer.finish_error(output).await;
                    return;
                }
            };

            let headers = match build_vertex_headers(
                &req_model,
                &req_opts,
                api_key,
                resolved.is_oauth_credential,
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
                "Google Vertex",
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

impl ApiProvider for GoogleVertexProvider {
    fn api(&self) -> Api {
        Api::GoogleVertex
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
        if let Err(msg) = apply_google_simple_thinking(model, &mut base, options, false) {
            let (writer, outer) =
                ObservedStreamWriter::channel(model, &options.stream, options.reasoning);
            let mut err_msg = initial_assistant_message(model, Some(Api::GoogleVertex));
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
