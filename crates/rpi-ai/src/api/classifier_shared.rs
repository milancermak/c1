use std::collections::BTreeMap;

use rpi_foundation::JsonValue;

use crate::api::shared::{
    ProviderHttpError, context_from_signal, merge_header_layers, send_provider_request,
    set_header_case_insensitive,
};
use crate::api::sse::SseParser;
use crate::api::transport::{HttpRequest, HttpTransport};
use crate::auth::AuthContext;
use crate::models::calculate_cost;
use crate::types::{ClassifierModel, ClassifierOptions, Model, ModelCost, Usage};
use crate::utils::identity::get_identity_headers;
use crate::utils::models_error::ModelsErrorCode;

pub fn required_number(label: &str, value: Option<&JsonValue>, field: &str) -> Result<f64, String> {
    let Some(num) = value.and_then(JsonValue::as_f64).filter(|n| n.is_finite()) else {
        return Err(format!("{label} returned an invalid {field}"));
    };
    Ok(num)
}

fn token_count(value: Option<&JsonValue>) -> u64 {
    value
        .and_then(JsonValue::as_u64)
        .unwrap_or_else(|| {
            value
                .and_then(JsonValue::as_f64)
                .filter(|n| n.is_finite() && *n > 0.0)
                .map_or(0, |n| n as u64)
        })
}

/// Computes `Usage` from `{ input_tokens, output_tokens }` using catalog rates.
pub fn parse_classifier_usage(value: Option<&JsonValue>, model: &ClassifierModel) -> Option<Usage> {
    let obj = value.and_then(JsonValue::as_object)?;
    if !obj.contains_key("input_tokens") && !obj.contains_key("output_tokens") {
        return None;
    }
    let input = token_count(obj.get("input_tokens"));
    let output = token_count(obj.get("output_tokens"));
    let mut usage = Usage {
        input,
        output,
        cache_read: 0,
        cache_write: 0,
        cache_write_1h: None,
        reasoning: None,
        total_tokens: input.saturating_add(output),
        cost: Default::default(),
    };
    let pricing_model = classifier_to_pricing_model(model);
    calculate_cost(&pricing_model, &mut usage);
    Some(usage)
}

pub fn classifier_to_pricing_model(model: &ClassifierModel) -> Model {
    Model {
        id: model.id.clone(),
        name: model.name.clone(),
        api: model.api.clone(),
        provider: model.provider.clone(),
        base_url: model.base_url.clone(),
        reasoning: false,
        input: model.input.clone(),
        input_limits: model.input_limits.clone(),
        cost: ModelCost {
            input: model.cost.input,
            output: model.cost.output,
            cache_read: model.cost.cache_read,
            cache_write: model.cost.cache_write,
            tiers: model.cost.tiers.clone(),
        },
        headers: model.headers.clone(),
        thinking_level_map: None,
        prompt_cache: None,
        context_window: model.context_window,
        max_tokens: 0,
        sampling_params: None,
        sampling_params_by_thinking_level: None,
        compat: model.compat.clone(),
    }
}

pub struct ClassifierEndpoint<'a> {
    pub label: &'a str,
    pub url: String,
    pub no_retry_statuses: &'a [u16],
}

/// Posts a JSON classifier request with Bearer auth, optional `AuthContext` credential resolution,
/// Zero-Trust host enforcement, and bounded retries (honoring `endpoint.no_retry_statuses`).
/// Supports both `application/json` and `text/event-stream` (SSE) responses.
pub async fn post_classifier_request(
    endpoint: ClassifierEndpoint<'_>,
    model: &ClassifierModel,
    payload: &JsonValue,
    options: &ClassifierOptions,
    transport: &dyn HttpTransport,
    auth_context: Option<&AuthContext>,
) -> Result<JsonValue, ProviderHttpError> {
    let label = endpoint.label;
    let url = endpoint.url;
    let no_retry_statuses = endpoint.no_retry_statuses;
    let ctx = context_from_signal(options.signal.as_ref());
    if let Err(aborted) = ctx.check_aborted() {
        return Err(ProviderHttpError {
            status: None,
            headers: BTreeMap::new(),
            body: None,
            message: aborted.reason,
            aborted: true,
        });
    }

    let mut api_key = options.api_key.clone();
    let mut allowed_hosts = options.allowed_hosts.clone();
    let mut resolved_headers = BTreeMap::new();

    if api_key.as_deref().is_none_or(str::is_empty)
        && let Some(auth_ctx) = auth_context
    {
        match auth_ctx
            .resolve_auth(&model.provider, None, options.signal.as_ref())
            .await
        {
            Ok(Some(res)) => {
                api_key = res.api_key.map(|s| s.expose_secret().to_owned());
                if allowed_hosts.is_none() && !res.allowed_hosts.is_empty() {
                    allowed_hosts = Some(res.allowed_hosts);
                }
                resolved_headers = res.headers;
            }
            Ok(None) => {}
            Err(err) => {
                return Err(ProviderHttpError {
                    status: None,
                    headers: BTreeMap::new(),
                    body: None,
                    message: err.to_string(),
                    aborted: err.code == ModelsErrorCode::Aborted || ctx.is_aborted(),
                });
            }
        }
    }

    let mut base = get_identity_headers(&model.provider, &model.base_url, options.identity.as_ref());
    for (k, v) in &resolved_headers {
        set_header_case_insensitive(&mut base, k, v);
    }
    if let Some(ref key) = api_key
        && !key.is_empty()
    {
        set_header_case_insensitive(&mut base, "authorization", &format!("Bearer {key}"));
    }
    set_header_case_insensitive(&mut base, "content-type", "application/json");

    let empty = BTreeMap::new();
    let model_hdrs = model.headers.as_ref().unwrap_or(&empty);
    let headers = merge_header_layers(&[&base, model_hdrs], options.headers.as_ref());

    let has_auth = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && !v.trim().is_empty());
    if !has_auth {
        return Err(ProviderHttpError {
            status: None,
            headers: BTreeMap::new(),
            body: None,
            message: format!("No API key for provider: {}", model.provider),
            aborted: false,
        });
    }

    let req = HttpRequest::post_json(url, payload)
        .map_err(|e| ProviderHttpError {
            status: None,
            headers: BTreeMap::new(),
            body: None,
            message: e.to_string(),
            aborted: false,
        })?
        .with_headers(headers)
        .with_allowed_hosts(allowed_hosts.unwrap_or_default())
        .with_timeout_ms(options.timeout_ms);

    let max_retries = Some(options.max_retries.unwrap_or(2));
    let resp = send_provider_request(
        transport,
        &req,
        &ctx,
        max_retries,
        options.max_retry_delay_ms,
        no_retry_statuses,
    )
    .await
    .map_err(|mut err| {
        if let Some(st) = err.status {
            err.message = format!("{label} returned {st}");
        }
        err
    })?;

    let is_sse = resp
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("text/event-stream"));

    if is_sse {
        let mut sse = SseParser::new(resp.body).with_idle_timeout_ms(options.timeout_ms);
        let mut last_json: Option<JsonValue> = None;
        while let Some(frame) = sse
            .next_event(&ctx)
            .await
            .map_err(ProviderHttpError::from_transport)?
        {
            if frame.is_done() || frame.data.trim().is_empty() {
                continue;
            }
            if frame.event.as_deref() == Some("error") {
                return Err(ProviderHttpError {
                    status: None,
                    headers: BTreeMap::new(),
                    body: Some(frame.data.clone()),
                    message: frame.data,
                    aborted: false,
                });
            }
            let parsed = serde_json::from_str::<JsonValue>(&frame.data).map_err(|e| {
                ProviderHttpError {
                    status: None,
                    headers: BTreeMap::new(),
                    body: Some(frame.data),
                    message: format!("Invalid {label} SSE JSON: {e}"),
                    aborted: false,
                }
            })?;
            if let Some(inner) = parsed.get("decision").or_else(|| parsed.get("response"))
                && inner.is_object()
            {
                last_json = Some(inner.clone());
            } else {
                last_json = Some(parsed);
            }
        }
        return last_json.ok_or_else(|| ProviderHttpError {
            status: None,
            headers: BTreeMap::new(),
            body: None,
            message: format!("{label} SSE stream ended without a payload"),
            aborted: false,
        });
    }

    let raw_text = resp
        .text(&ctx)
        .await
        .map_err(ProviderHttpError::from_transport)?;
    serde_json::from_str::<JsonValue>(&raw_text).map_err(|e| ProviderHttpError {
        status: None,
        headers: BTreeMap::new(),
        body: Some(raw_text),
        message: format!("{label} returned invalid JSON: {e}"),
        aborted: false,
    })
}
