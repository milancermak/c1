use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rpi_foundation::JsonValue;
use serde_json::json;

use crate::api::shared::{
    ObservedStreamWriter, ProviderHttpError, context_from_signal, current_unix_ms,
    has_non_empty_header, initial_assistant_message, merge_header_layers, send_provider_request,
    set_header_case_insensitive,
};
use crate::api::transport::{HttpRequest, HttpTransport};
use crate::auth::AuthContext;
use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventStream};
use crate::types::{
    Api, ApiProvider, AssistantContentBlock, AssistantImages, ImageApiProvider, ImageContent,
    ImageModel, ImagesContext, ImagesOptions, Message, Model, ModelOutputModality, StopReason,
    StreamOptions, TextContent, TranscriptContext, Usage, UsageCost, UserContent,
    UserContentBlock,
};
use crate::utils::identity::get_identity_headers;
use crate::utils::models_error::ModelsErrorCode;
use crate::utils::sanitize_unicode::sanitize_surrogates;

const DEFAULT_OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api/v1";

fn resolve_openrouter_images_url(base_url: &str) -> String {
    let base = if base_url.trim().is_empty() {
        DEFAULT_OPENROUTER_BASE_URL
    } else {
        base_url.trim()
    };
    let clean = base.trim_end_matches('/');
    if clean.ends_with("/chat/completions") {
        clean.to_owned()
    } else if clean == "https://openrouter.ai/api" {
        "https://openrouter.ai/api/v1/chat/completions".to_owned()
    } else {
        format!("{clean}/chat/completions")
    }
}

fn build_params(model: &ImageModel, context: &ImagesContext) -> JsonValue {
    let content: Vec<JsonValue> = context
        .input
        .iter()
        .map(|item| match item {
            UserContentBlock::Text(t) => json!({
                "type": "text",
                "text": sanitize_surrogates(&t.text),
            }),
            UserContentBlock::Image(img) => json!({
                "type": "image_url",
                "image_url": {
                    "url": format!("data:{};base64,{}", img.mime_type, img.data),
                }
            }),
        })
        .collect();

    let modalities = if model.output.contains(&ModelOutputModality::Text) {
        json!(["image", "text"])
    } else {
        json!(["image"])
    };

    json!({
        "model": model.id,
        "messages": [
            {
                "role": "user",
                "content": content,
            }
        ],
        "stream": false,
        "modalities": modalities,
    })
}

fn parse_image_usage(raw_usage: &JsonValue, model: &ImageModel) -> Usage {
    let obj = raw_usage.as_object();
    let prompt_tokens = obj
        .and_then(|o| o.get("prompt_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let reported_cached = obj
        .and_then(|o| o.get("prompt_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let cache_write = obj
        .and_then(|o| o.get("prompt_tokens_details"))
        .and_then(|d| d.get("cache_write_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let cache_read = if cache_write > 0 {
        reported_cached.saturating_sub(cache_write)
    } else {
        reported_cached
    };
    let input = prompt_tokens
        .saturating_sub(cache_read)
        .saturating_sub(cache_write);
    let output = obj
        .and_then(|o| o.get("completion_tokens"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);

    let in_cost = (model.cost.input / 1_000_000.0) * (input as f64);
    let out_cost = (model.cost.output / 1_000_000.0) * (output as f64);
    let cr_cost = (model.cost.cache_read / 1_000_000.0) * (cache_read as f64);
    let cw_cost = (model.cost.cache_write / 1_000_000.0) * (cache_write as f64);

    Usage {
        input,
        output,
        cache_read,
        cache_write,
        cache_write_1h: None,
        reasoning: None,
        total_tokens: input
            .saturating_add(output)
            .saturating_add(cache_read)
            .saturating_add(cache_write),
        cost: UsageCost {
            input: in_cost,
            output: out_cost,
            cache_read: cr_cost,
            cache_write: cw_cost,
            total: in_cost + out_cost + cr_cost + cw_cost,
            total_from_provider: Some(false),
        },
    }
}

fn parse_data_image_url(raw_url: &str) -> Option<ImageContent> {
    let after_scheme = raw_url.strip_prefix("data:")?;
    let (mime_type, data) = after_scheme.split_once(";base64,")?;
    if mime_type.is_empty() || data.is_empty() {
        return None;
    }
    Some(ImageContent {
        mime_type: mime_type.to_owned(),
        data: data.to_owned(),
    })
}

/// OpenRouter image generation wire adapter (`Api::OpenRouterImages` — `"openrouter-images"`).
#[derive(Clone)]
pub struct OpenRouterImagesProvider {
    transport: Arc<dyn HttpTransport>,
    auth_context: Option<AuthContext>,
}

impl OpenRouterImagesProvider {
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

    pub async fn generate_images_request(
        &self,
        model: &ImageModel,
        context: &ImagesContext,
        options: &ImagesOptions,
    ) -> AssistantImages {
        let mut output = AssistantImages {
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            output: Vec::new(),
            response_id: None,
            usage: None,
            stop_reason: StopReason::Stop,
            error_message: None,
            timestamp: current_unix_ms(),
        };

        let ctx = context_from_signal(options.signal.as_ref());
        if let Err(aborted) = ctx.check_aborted() {
            output.stop_reason = StopReason::Aborted;
            output.error_message = Some(aborted.reason);
            return output;
        }

        let mut req_model = model.clone();
        let mut api_key = options.api_key.clone();
        let mut allowed_hosts = options.allowed_hosts.clone();
        let mut resolved_headers = BTreeMap::new();

        if api_key.as_deref().is_none_or(str::is_empty)
            && let Some(auth_ctx) = &self.auth_context
        {
            match auth_ctx
                .resolve_auth(&model.provider, None, options.signal.as_ref())
                .await
            {
                Ok(Some(res)) => {
                    api_key = res.api_key.map(|s| s.expose_secret().to_owned());
                    if let Some(b) = res.base_url {
                        req_model.base_url = b;
                    }
                    if allowed_hosts.is_none() && !res.allowed_hosts.is_empty() {
                        allowed_hosts = Some(res.allowed_hosts);
                    }
                    resolved_headers = res.headers;
                }
                Ok(None) => {}
                Err(err) => {
                    output.stop_reason = if err.code == ModelsErrorCode::Aborted || ctx.is_aborted()
                    {
                        StopReason::Aborted
                    } else {
                        StopReason::Error
                    };
                    output.error_message = Some(err.to_string());
                    return output;
                }
            }
        }

        let mut base = get_identity_headers(
            &req_model.provider,
            &req_model.base_url,
            options.identity.as_ref(),
        );
        for (k, v) in &resolved_headers {
            set_header_case_insensitive(&mut base, k, v);
        }
        if let Some(ref key) = api_key
            && !key.is_empty()
        {
            set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {key}"));
        }

        let empty = BTreeMap::new();
        let model_hdrs = req_model.headers.as_ref().unwrap_or(&empty);
        let headers = merge_header_layers(&[&base, model_hdrs], options.headers.as_ref());

        if !has_non_empty_header(&headers, "authorization") {
            output.stop_reason = StopReason::Error;
            output.error_message = Some(format!("No API key for provider: {}", req_model.provider));
            return output;
        }

        let payload = build_params(&req_model, context);
        let url = resolve_openrouter_images_url(&req_model.base_url);
        let http_req = match HttpRequest::post_json(url, &payload) {
            Ok(r) => r
                .with_headers(headers)
                .with_allowed_hosts(allowed_hosts.unwrap_or_default())
                .with_timeout_ms(options.timeout_ms),
            Err(e) => {
                output.stop_reason = StopReason::Error;
                output.error_message = Some(e.to_string());
                return output;
            }
        };

        let resp = match send_provider_request(
            self.transport.as_ref(),
            &http_req,
            &ctx,
            options.max_retries,
            options.max_retry_delay_ms,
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
                return output;
            }
        };

        let raw_text = match resp.text(&ctx).await {
            Ok(t) => t,
            Err(e) => {
                let pe = ProviderHttpError::from_transport(e);
                output.stop_reason = if pe.aborted || ctx.is_aborted() {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                output.error_message = Some(pe.format(None));
                return output;
            }
        };

        let parsed: JsonValue = match serde_json::from_str(&raw_text) {
            Ok(v) => v,
            Err(e) => {
                output.stop_reason = StopReason::Error;
                output.error_message = Some(format!("Invalid OpenRouter Images JSON: {e}"));
                return output;
            }
        };

        if let Some(id) = parsed.get("id").and_then(JsonValue::as_str) {
            output.response_id = Some(id.to_owned());
        }
        if let Some(u) = parsed.get("usage").filter(|v| !v.is_null()) {
            output.usage = Some(parse_image_usage(u, &req_model));
        }

        if let Some(msg) = parsed
            .get("choices")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("message"))
            .and_then(JsonValue::as_object)
        {
            if let Some(content) = msg
                .get("content")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
            {
                output
                    .output
                    .push(UserContentBlock::Text(TextContent::new(content)));
            }
            if let Some(images) = msg.get("images").and_then(JsonValue::as_array) {
                for img_entry in images {
                    let url_opt = img_entry
                        .get("image_url")
                        .and_then(JsonValue::as_str)
                        .or_else(|| {
                            img_entry
                                .get("image_url")
                                .and_then(|u| u.get("url"))
                                .and_then(JsonValue::as_str)
                        });
                    if let Some(raw_url) = url_opt
                        && let Some(decoded) = parse_data_image_url(raw_url)
                    {
                        output.output.push(UserContentBlock::Image(decoded));
                    }
                }
            }
        }

        output
    }
}

impl ImageApiProvider for OpenRouterImagesProvider {
    fn api(&self) -> Api {
        Api::OpenRouterImages
    }

    fn generate_images<'a>(
        &'a self,
        model: &'a ImageModel,
        context: &'a ImagesContext,
        options: &'a ImagesOptions,
    ) -> Pin<Box<dyn Future<Output = AssistantImages> + Send + 'a>> {
        Box::pin(async move { self.generate_images_request(model, context, options).await })
    }
}

impl ApiProvider for OpenRouterImagesProvider {
    fn api(&self) -> Api {
        Api::OpenRouterImages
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
            let mut input_blocks = Vec::new();
            for msg in &ctx_clone.messages {
                if let Message::User(u) = msg {
                    match &u.content {
                        UserContent::Text(s) => {
                            input_blocks.push(UserContentBlock::Text(TextContent::new(s.clone())));
                        }
                        UserContent::Blocks(blocks) => input_blocks.extend(blocks.iter().cloned()),
                    }
                }
            }

            let img_model = ImageModel {
                id: model_clone.id.clone(),
                name: model_clone.name.clone(),
                api: model_clone.api.clone(),
                provider: model_clone.provider.clone(),
                base_url: model_clone.base_url.clone(),
                input: model_clone.input.clone(),
                output: vec![ModelOutputModality::Image, ModelOutputModality::Text],
                input_limits: model_clone.input_limits.clone(),
                cost: model_clone.cost.clone(),
                headers: model_clone.headers.clone(),
            };
            let img_opts = ImagesOptions {
                signal: opts_clone.signal.clone(),
                telemetry: None,
                api_key: opts_clone.api_key.clone(),
                allowed_hosts: opts_clone.allowed_hosts.clone(),
                env: opts_clone.env.clone(),
                headers: opts_clone.headers.clone(),
                identity: opts_clone.identity.clone(),
                timeout_ms: opts_clone.timeout_ms,
                max_retries: opts_clone.max_retries,
                max_retry_delay_ms: opts_clone.max_retry_delay_ms,
                metadata: opts_clone.metadata.clone(),
            };

            let res = provider
                .generate_images_request(&img_model, &ImagesContext { input: input_blocks }, &img_opts)
                .await;

            let mut output = initial_assistant_message(&model_clone, Some(Api::OpenRouterImages));
            output.response_id = res.response_id;
            if let Some(u) = res.usage {
                output.usage = u;
            }
            if res.stop_reason != StopReason::Stop {
                output.stop_reason = res.stop_reason;
                output.error_message = res.error_message;
                writer.finish_error(output).await;
                return;
            }

            output.stop_reason = StopReason::Stop;
            writer.push(AssistantMessageEvent::Start {
                partial: output.clone(),
            });

            for item in res.output {
                let rendered = match item {
                    UserContentBlock::Text(t) => t.text,
                    UserContentBlock::Image(img) => {
                        format!("data:{};base64,{}", img.mime_type, img.data)
                    }
                };
                output
                    .content
                    .push(AssistantContentBlock::Text(TextContent::new("")));
                let idx = output.content.len() - 1;
                writer.push(AssistantMessageEvent::TextStart {
                    content_index: idx,
                    partial: output.clone(),
                });
                if let Some(AssistantContentBlock::Text(t)) = output.content.get_mut(idx) {
                    t.text.clone_from(&rendered);
                }
                writer.push(AssistantMessageEvent::TextDelta {
                    content_index: idx,
                    delta: rendered.clone(),
                    partial: output.clone(),
                });
                writer.push(AssistantMessageEvent::TextEnd {
                    content_index: idx,
                    content: rendered,
                    partial: output.clone(),
                });
            }

            writer.finish_done(output).await;
        });

        outer_stream
    }
}
