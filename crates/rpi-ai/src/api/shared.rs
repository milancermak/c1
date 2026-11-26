use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rpi_foundation::{AbortSignal, Context, JsonValue, background_context};

use crate::api::transport::{
    HttpRequest, HttpResponse, HttpTransport, HttpTransportError, validate_outbound_request,
};
use crate::auth::{AuthContext, Credential};
use crate::event_stream::{
    AssistantMessageEvent, AssistantMessageEventStream, AssistantMessageEventStreamWriter,
};
use crate::telemetry::{ModelRequestObserver, observe_model_request};
use crate::types::{
    AssistantMessage, AssistantMessageDiagnostic, CacheRetention, DiagnosticErrorInfo, Model,
    StopReason, StreamOptions, ThinkingLevel, Usage,
};
use crate::utils::error_body::{format_provider_error, normalize_provider_error};
use crate::utils::models_error::ModelsErrorCode;
use crate::utils::retry::{DEFAULT_MAX_AGENT_RETRY_DELAY_MS, parse_retry_after_ms};

pub fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Builds a `rpi_foundation::Context` carrying `signal` if present.
pub fn context_from_signal(signal: Option<&AbortSignal>) -> Context {
    match signal {
        Some(sig) => background_context().with_abort_signal(sig.clone()),
        None => background_context(),
    }
}

/// Deterministic base-36 short hash matching upstream `utils/hash.js` `shortHash`.
pub fn short_hash(text: &str) -> String {
    let mut h1: u32 = 0xdead_beef;
    let mut h2: u32 = 0x41c6_ce57;
    for unit in text.encode_utf16() {
        let ch = u32::from(unit);
        h1 = (h1 ^ ch).wrapping_mul(2_654_435_761);
        h2 = (h2 ^ ch).wrapping_mul(1_597_334_677);
    }
    h1 = (h1 ^ (h1 >> 16)).wrapping_mul(2_246_822_507)
        ^ (h2 ^ (h2 >> 13)).wrapping_mul(3_266_489_909);
    h2 = (h2 ^ (h2 >> 16)).wrapping_mul(2_246_822_507)
        ^ (h1 ^ (h1 >> 13)).wrapping_mul(3_266_489_909);
    format!("{}{}", to_radix_36(h2), to_radix_36(h1))
}

fn to_radix_36(mut value: u32) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if value == 0 {
        return "0".to_owned();
    }
    let mut buf = Vec::with_capacity(8);
    while value > 0 {
        let rem = (value % 36) as usize;
        buf.push(DIGITS[rem] as char);
        value /= 36;
    }
    buf.iter().rev().collect()
}

/// Resolves cache retention preference (`options.cache_retention` -> `env["PI_CACHE_RETENTION"]` -> `Short`).
pub fn resolve_cache_retention(
    cache_retention: Option<CacheRetention>,
    env: Option<&BTreeMap<String, String>>,
) -> CacheRetention {
    if let Some(explicit) = cache_retention {
        return explicit;
    }
    if env
        .and_then(|m| m.get("PI_CACHE_RETENTION"))
        .is_some_and(|v| v == "long")
    {
        return CacheRetention::Long;
    }
    CacheRetention::Short
}

pub fn get_provider_env<'a>(
    env: Option<&'a BTreeMap<String, String>>,
    key: &str,
) -> Option<&'a str> {
    env.and_then(|m| m.get(key))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

/// Case-insensitive header merge where `None` in `overrides` deletes matching headers (`ProviderHeaders`).
pub fn merge_header_layers(
    base_layers: &[&BTreeMap<String, String>],
    overrides: Option<&BTreeMap<String, Option<String>>>,
) -> BTreeMap<String, String> {
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    for layer in base_layers {
        for (k, v) in *layer {
            set_header_case_insensitive(&mut merged, k, v);
        }
    }
    if let Some(ovr) = overrides {
        for (k, val_opt) in ovr {
            match val_opt {
                Some(v) => set_header_case_insensitive(&mut merged, k, v),
                None => remove_header_case_insensitive(&mut merged, k),
            }
        }
    }
    merged
}

pub fn set_header_case_insensitive(
    headers: &mut BTreeMap<String, String>,
    name: &str,
    value: &str,
) {
    remove_header_case_insensitive(headers, name);
    headers.insert(name.to_owned(), value.to_owned());
}

pub fn remove_header_case_insensitive(headers: &mut BTreeMap<String, String>, name: &str) {
    let existing: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    for k in existing {
        headers.remove(&k);
    }
}

pub fn get_header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn has_non_empty_header(headers: &BTreeMap<String, String>, name: &str) -> bool {
    get_header_case_insensitive(headers, name).is_some_and(|v| !v.trim().is_empty())
}

pub fn has_option_header(
    headers: Option<&BTreeMap<String, Option<String>>>,
    name: &str,
) -> bool {
    headers.is_some_and(|map| {
        map.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case(name) && v.as_deref().is_some_and(|s| !s.trim().is_empty())
        })
    })
}

/// Resolved request-time model + options after `AuthContext` credential + `allowed_hosts` resolution.
#[derive(Clone)]
pub struct ResolvedRequestContext {
    pub model: Model,
    pub options: StreamOptions,
    pub is_oauth_credential: bool,
}

/// Resolves credentials and `allowed_hosts` from `AuthContext` when `options.api_key` is not
/// explicitly provided, preserving explicit caller overrides.
pub async fn resolve_stream_request_auth(
    model: &Model,
    options: &StreamOptions,
    auth_context: Option<&AuthContext>,
) -> Result<ResolvedRequestContext, AdapterSetupFailure> {
    if let Some(sig) = &options.signal
        && let Err(aborted) = sig.check()
    {
        return Err(AdapterSetupFailure {
            stop_reason: StopReason::Aborted,
            message: aborted.reason,
        });
    }

    let mut next_model = model.clone();
    let mut next_opts = options.clone();
    let mut is_oauth_credential = false;

    let has_explicit_key = next_opts.api_key.as_deref().is_some_and(|k| !k.is_empty());
    if !has_explicit_key
        && let Some(auth_ctx) = auth_context
    {
        match auth_ctx
            .resolve_auth(&model.provider, None, options.signal.as_ref())
            .await
        {
            Ok(Some(resolved)) => {
                if next_opts.api_key.is_none() {
                    next_opts.api_key = resolved
                        .api_key
                        .as_ref()
                        .map(|s| s.expose_secret().to_owned());
                }
                if let Some(base_url) = resolved.base_url {
                    next_model.base_url = base_url;
                }
                if next_opts.allowed_hosts.is_none() && !resolved.allowed_hosts.is_empty() {
                    next_opts.allowed_hosts = Some(resolved.allowed_hosts);
                }
                if !resolved.headers.is_empty() {
                    let mut hdrs = next_opts.headers.unwrap_or_default();
                    for (k, v) in resolved.headers {
                        hdrs.entry(k).or_insert(Some(v));
                    }
                    next_opts.headers = Some(hdrs);
                }
                if let Some(Credential::OAuth { project_id, .. }) = resolved.credential {
                    is_oauth_credential = true;
                    if next_opts.project.is_none() {
                        next_opts.project = project_id;
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                let stop_reason = if err.code == ModelsErrorCode::Aborted
                    || options.signal.as_ref().is_some_and(AbortSignal::is_aborted)
                {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                return Err(AdapterSetupFailure {
                    stop_reason,
                    message: err.to_string(),
                });
            }
        }
    }

    Ok(ResolvedRequestContext {
        model: next_model,
        options: next_opts,
        is_oauth_credential,
    })
}

#[derive(Debug, Clone)]
pub struct AdapterSetupFailure {
    pub stop_reason: StopReason,
    pub message: String,
}

/// Structured HTTP or transport failure before streaming events are consumed.
#[derive(Debug, Clone)]
pub struct ProviderHttpError {
    pub status: Option<u16>,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub message: String,
    pub aborted: bool,
}

impl ProviderHttpError {
    pub fn from_transport(err: HttpTransportError) -> Self {
        match err {
            HttpTransportError::Aborted(reason) => Self {
                status: None,
                headers: BTreeMap::new(),
                body: None,
                message: reason,
                aborted: true,
            },
            other => Self {
                status: None,
                headers: BTreeMap::new(),
                body: None,
                message: other.to_string(),
                aborted: false,
            },
        }
    }

    pub fn format(&self, prefix: Option<&str>) -> String {
        let norm = normalize_provider_error(self.status, self.body.as_deref(), &self.message);
        format_provider_error(&norm, prefix)
    }
}

fn is_retryable_http_error(err: &ProviderHttpError, no_retry_statuses: &[u16]) -> bool {
    if err.aborted {
        return false;
    }
    if let Some(should_retry) = get_header_case_insensitive(&err.headers, "x-should-retry") {
        if should_retry.eq_ignore_ascii_case("true") {
            return true;
        }
        if should_retry.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    let Some(status) = err.status else {
        // Security/policy rejections (HostNotAllowed, BlockedHost, InsecureScheme, InvalidUrl) must never retry.
        if err.message.contains("Credential host mismatch")
            || err.message.contains("Blocked outbound host")
            || err.message.contains("Insecure HTTP scheme")
            || err.message.contains("Invalid request URL")
        {
            return false;
        }
        return true;
    };
    if no_retry_statuses.contains(&status) {
        return false;
    }
    status == 408 || status == 409 || status == 429 || status >= 500
}

fn compute_provider_retry_delay_ms(
    err: &ProviderHttpError,
    retry_index: u32,
    max_retry_delay_ms: Option<u64>,
) -> Result<u64, String> {
    let max_delay = max_retry_delay_ms.unwrap_or(DEFAULT_MAX_AGENT_RETRY_DELAY_MS);
    if let Some(server_delay) = parse_retry_after_ms(&err.headers) {
        if max_delay > 0 && server_delay > max_delay {
            return Err(format!(
                "Server requested {}s retry delay (max: {}s). {}",
                server_delay.div_ceil(1000),
                max_delay.div_ceil(1000),
                err.format(None)
            ));
        }
        return Ok(server_delay);
    }
    let shift = retry_index.min(10);
    let factor = 1u64.checked_shl(shift).unwrap_or(16);
    let exp_ms = 500u64.saturating_mul(factor).min(8000);
    Ok(if max_delay > 0 {
        exp_ms.min(max_delay)
    } else {
        exp_ms
    })
}

async fn abortable_sleep(ms: u64, ctx: &Context) -> Result<(), ProviderHttpError> {
    if let Err(aborted) = ctx.check_aborted() {
        return Err(ProviderHttpError {
            status: None,
            headers: BTreeMap::new(),
            body: None,
            message: aborted.reason,
            aborted: true,
        });
    }
    let dur = Duration::from_millis(ms);
    if let Some(sig) = ctx.abort_signal() {
        tokio::select! {
            biased;
            aborted = sig.cancelled() => Err(ProviderHttpError {
                status: None,
                headers: BTreeMap::new(),
                body: None,
                message: aborted.reason,
                aborted: true,
            }),
            () = tokio::time::sleep(dur) => Ok(()),
        }
    } else {
        tokio::time::sleep(dur).await;
        Ok(())
    }
}

/// Sends an HTTP request through `transport`, enforcing Zero-Trust policy before send, reading
/// non-2xx error bodies, and applying bounded `retryProviderRequest` retries on transient statuses.
pub async fn send_provider_request(
    transport: &dyn HttpTransport,
    request: &HttpRequest,
    ctx: &Context,
    max_retries: Option<u32>,
    max_retry_delay_ms: Option<u64>,
    no_retry_statuses: &[u16],
) -> Result<HttpResponse, ProviderHttpError> {
    // Enforce Zero-Trust outbound guard BEFORE any send attempt regardless of transport implementation.
    validate_outbound_request(request, transport.security_policy())
        .map_err(ProviderHttpError::from_transport)?;

    let total_retries = max_retries.unwrap_or(0);
    let mut retries_remaining = total_retries;

    loop {
        if let Err(aborted) = ctx.check_aborted() {
            return Err(ProviderHttpError {
                status: None,
                headers: BTreeMap::new(),
                body: None,
                message: aborted.reason,
                aborted: true,
            });
        }

        let send_res = transport.send(request.clone(), ctx).await;
        let err = match send_res {
            Ok(resp) if resp.is_success() => return Ok(resp),
            Ok(err_resp) => {
                let status = err_resp.status;
                let headers = err_resp.headers.clone();
                let body_text = err_resp.text(ctx).await.map_err(ProviderHttpError::from_transport)?;
                ProviderHttpError {
                    status: Some(status),
                    headers,
                    body: Some(body_text),
                    message: format!("HTTP {status}"),
                    aborted: false,
                }
            }
            Err(transport_err) => ProviderHttpError::from_transport(transport_err),
        };

        if ctx.is_aborted() {
            return Err(ProviderHttpError {
                status: None,
                headers: BTreeMap::new(),
                body: None,
                message: ctx
                    .abort_signal()
                    .and_then(AbortSignal::reason)
                    .unwrap_or_else(|| "Request was aborted".to_owned()),
                aborted: true,
            });
        }

        if retries_remaining == 0 || !is_retryable_http_error(&err, no_retry_statuses) {
            return Err(err);
        }

        let retry_index = total_retries.saturating_sub(retries_remaining);
        retries_remaining -= 1;
        let delay_ms = match compute_provider_retry_delay_ms(&err, retry_index, max_retry_delay_ms)
        {
            Ok(ms) => ms,
            Err(limit_msg) => {
                return Err(ProviderHttpError {
                    status: err.status,
                    headers: err.headers,
                    body: None,
                    message: limit_msg,
                    aborted: false,
                });
            }
        };
        abortable_sleep(delay_ms, ctx).await?;
    }
}

pub fn initial_assistant_message(model: &Model, api_override: Option<crate::types::Api>) -> AssistantMessage {
    AssistantMessage {
        content: Vec::new(),
        api: api_override.unwrap_or_else(|| model.api.clone()),
        provider: model.provider.clone(),
        model: model.id.clone(),
        response_model: None,
        response_id: None,
        provider_thinking_level: None,
        thinking_level: None,
        diagnostics: None,
        usage: Usage::default(),
        stop_reason: StopReason::Pending,
        deferred: None,
        error_message: None,
        raw_stop_reason: None,
        end_turn: None,
        timestamp: current_unix_ms(),
        duration_ms: None,
    }
}

/// Stream writer that automatically records telemetry via `observe_model_request` when
/// `options.telemetry` is present on direct adapter invocations.
pub struct ObservedStreamWriter {
    writer: AssistantMessageEventStreamWriter,
    observer: Option<ModelRequestObserver>,
}

impl ObservedStreamWriter {
    pub fn channel(
        model: &Model,
        options: &StreamOptions,
        reasoning: Option<ThinkingLevel>,
    ) -> (Self, AssistantMessageEventStream) {
        let (writer, stream) = AssistantMessageEventStream::channel();
        let observer = options
            .telemetry
            .as_ref()
            .map(|tel| observe_model_request(model, Some(tel), reasoning, false));
        (Self { writer, observer }, stream)
    }

    pub fn push(&self, event: AssistantMessageEvent) {
        if let Some(obs) = &self.observer {
            obs.on_event(&event);
        }
        self.writer.push(event);
    }

    pub async fn finish_done(self, mut output: AssistantMessage) {
        let reason = output.stop_reason;
        let ev = AssistantMessageEvent::Done {
            reason,
            message: output.clone(),
        };
        if let Some(obs) = &self.observer {
            obs.on_event(&ev);
        }
        self.writer.push(ev);
        if let Some(obs) = self.observer {
            obs.finish(Some(&output)).await;
        }
        output.duration_ms = output.duration_ms.or(Some(0));
        self.writer.end(Some(output));
    }

    pub async fn finish_error(self, mut output: AssistantMessage) {
        if !matches!(output.stop_reason, StopReason::Aborted | StopReason::Error) {
            output.stop_reason = StopReason::Error;
        }
        let reason = output.stop_reason;
        let ev = AssistantMessageEvent::Error {
            reason,
            error: output.clone(),
        };
        if let Some(obs) = &self.observer {
            obs.on_event(&ev);
        }
        self.writer.push(ev);
        if let Some(obs) = self.observer {
            obs.finish(Some(&output)).await;
        }
        self.writer.end(Some(output));
    }
}

pub fn append_diagnostic(
    output: &mut AssistantMessage,
    kind: impl Into<String>,
    message: impl Into<String>,
    details: Option<JsonValue>,
) {
    let diag = AssistantMessageDiagnostic {
        kind: kind.into(),
        timestamp: current_unix_ms(),
        error: DiagnosticErrorInfo {
            name: None,
            message: message.into(),
            stack: None,
            code: None,
        },
        details,
    };
    output.diagnostics.get_or_insert_with(Vec::new).push(diag);
}

pub fn is_openrouter_model(model: &Model) -> bool {
    model.provider == "openrouter" || model.base_url.contains("openrouter.ai")
}

/// Replaces catalog cost with OpenRouter's billed cost when valid accounting is present on `raw_usage`.
pub fn apply_openrouter_reported_cost(usage: &mut Usage, raw_usage: &JsonValue) {
    let Some(obj) = raw_usage.as_object() else {
        return;
    };
    let Some(cost) = obj
        .get("cost")
        .and_then(JsonValue::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
    else {
        return;
    };

    match obj.get("is_byok").and_then(JsonValue::as_bool) {
        Some(false) => {
            usage.cost.total = cost;
            usage.cost.total_from_provider = Some(true);
        }
        Some(true) => {
            let Some(details) = obj.get("cost_details").and_then(JsonValue::as_object) else {
                return;
            };
            let upstream = match details.get("upstream_inference_cost") {
                Some(JsonValue::Null) => {
                    let prompt = details
                        .get("upstream_inference_prompt_cost")
                        .and_then(JsonValue::as_f64)
                        .filter(|v| v.is_finite() && *v >= 0.0);
                    let comp = details
                        .get("upstream_inference_completions_cost")
                        .and_then(JsonValue::as_f64)
                        .filter(|v| v.is_finite() && *v >= 0.0);
                    match (prompt, comp) {
                        (Some(p), Some(c)) => Some(p + c),
                        _ => None,
                    }
                }
                Some(v) => v.as_f64().filter(|n| n.is_finite() && *n >= 0.0),
                None => None,
            };
            if let Some(up) = upstream {
                usage.cost.total = cost + up;
                usage.cost.total_from_provider = Some(true);
            }
        }
        None => {}
    }
}
