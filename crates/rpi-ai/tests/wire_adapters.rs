#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use rpi_ai::{
    AnyModel, Api, ApiProvider, AssistantContentBlock, AssistantMessageEvent, AuthContext,
    CacheRetention, ClassifierAnswer, ClassifierBoolCriteria, ClassifierContext, ClassifierModel,
    ClassifierOptions, ClassifierQuestion, ConstrainedSamplingConfig, ConstrainedSamplingSetting,
    ConstrainedStrictness, Credential, CredentialStore, HttpBodyStream, HttpRequest, HttpResponse,
    HttpTransport, HttpTransportError, ImageContent, ImageModel, ImagesContext, ImagesOptions,
    InMemoryCredentialStore, Message, Model, ModelCompat, ModelCost, ModelInputModality,
    ModelOutputModality, ModelThinkingLevel, Models, ModelsOptions, OAuthHttpClient,
    OAuthHttpRequest, OpenAiResponsesProvider, ReqwestHttpTransport, SecretString,
    SimpleStreamOptions, SseParser, StopReason, StreamContext, StreamOptions, TextContent,
    ThinkingContent, ThinkingLevel, Tool, ToolCall, ToolChoice, ToolResultMessage,
    TransportSecurityPolicy, Usage, UserContent, UserContentBlock, UserMessage,
    complete_simple_with_transport, extract_codex_account_id, generate_image_with_transport,
    is_tool_choice_none_cache_safe, resolve_cache_safe_fork_reasoning, stream_with_transport,
    validate_outbound_request,
};
use rpi_foundation::{AbortController, Context, JsonObject, JsonValue, background_context};
use rpi_schema::{int_schema, obj, opt, req, str_schema};
use rpi_telemetry::{InMemoryTelemetry, MetricQuery, TraceQuery};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

// ============================================================================
// Actor-backed MockHttpTransport (ZERO Mutex / RwLock!)
// ============================================================================

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: http::Method,
    url: String,
    headers: BTreeMap<String, String>,
    raw_body: Bytes,
    json_body: Option<JsonValue>,
    allowed_hosts: Vec<String>,
}

impl RecordedHttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
struct MockResponseSpec {
    status: u16,
    headers: BTreeMap<String, String>,
    chunks: Vec<Bytes>,
    chunk_delay_ms: Option<u64>,
}

impl MockResponseSpec {
    fn sse_chunks<I, B>(chunks: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Bytes>,
    {
        Self {
            status: 200,
            headers: BTreeMap::from([(
                "content-type".to_owned(),
                "text/event-stream; charset=utf-8".to_owned(),
            )]),
            chunks: chunks.into_iter().map(Into::into).collect(),
            chunk_delay_ms: None,
        }
    }

    fn json(status: u16, payload: &JsonValue) -> Self {
        let bytes = serde_json::to_vec(payload).unwrap();
        Self {
            status,
            headers: BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
            chunks: vec![Bytes::from(bytes)],
            chunk_delay_ms: None,
        }
    }

    fn with_header(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.headers.insert(key.into(), val.into());
        self
    }

    fn with_chunk_delay_ms(mut self, delay_ms: u64) -> Self {
        self.chunk_delay_ms = Some(delay_ms);
        self
    }
}

enum MockActorCmd {
    Enqueue(MockResponseSpec, oneshot::Sender<()>),
    HandleRequest(
        RecordedHttpRequest,
        oneshot::Sender<Result<MockResponseSpec, HttpTransportError>>,
    ),
    GetRecorded(oneshot::Sender<Vec<RecordedHttpRequest>>),
    ClearRecorded(oneshot::Sender<()>),
}

#[derive(Clone)]
struct MockHttpTransport {
    tx: mpsc::UnboundedSender<MockActorCmd>,
    policy: TransportSecurityPolicy,
}

impl MockHttpTransport {
    fn new(policy: TransportSecurityPolicy) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<MockActorCmd>();
        tokio::spawn(async move {
            let mut queue: VecDeque<MockResponseSpec> = VecDeque::new();
            let mut recorded: Vec<RecordedHttpRequest> = Vec::new();
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    MockActorCmd::Enqueue(spec, ack) => {
                        queue.push_back(spec);
                        let _ = ack.send(());
                    }
                    MockActorCmd::HandleRequest(req_record, reply) => {
                        recorded.push(req_record);
                        let next = queue.pop_front().ok_or_else(|| {
                            HttpTransportError::Network(
                                "MockHttpTransport response queue exhausted".to_owned(),
                            )
                        });
                        let _ = reply.send(next);
                    }
                    MockActorCmd::GetRecorded(reply) => {
                        let _ = reply.send(recorded.clone());
                    }
                    MockActorCmd::ClearRecorded(ack) => {
                        recorded.clear();
                        let _ = ack.send(());
                    }
                }
            }
        });
        Self { tx, policy }
    }

    fn strict() -> Self {
        Self::new(TransportSecurityPolicy::strict())
    }

    async fn enqueue(&self, spec: MockResponseSpec) {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(MockActorCmd::Enqueue(spec, ack_tx))
            .expect("mock actor alive");
        ack_rx.await.unwrap();
    }

    async fn recorded_requests(&self) -> Vec<RecordedHttpRequest> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(MockActorCmd::GetRecorded(tx))
            .expect("mock actor alive");
        rx.await.unwrap()
    }

    async fn clear_recorded(&self) {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(MockActorCmd::ClearRecorded(tx))
            .expect("mock actor alive");
        rx.await.unwrap();
    }
}

fn build_chunk_stream(chunks: Vec<Bytes>, delay_ms: Option<u64>) -> HttpBodyStream {
    let (chunk_tx, chunk_rx) = mpsc::unbounded_channel::<Result<Bytes, HttpTransportError>>();
    tokio::spawn(async move {
        for chunk in chunks {
            if let Some(ms) = delay_ms {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            if chunk_tx.send(Ok(chunk)).is_err() {
                break;
            }
        }
    });
    Box::pin(futures_util::stream::unfold(chunk_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

impl HttpTransport for MockHttpTransport {
    fn security_policy(&self) -> &TransportSecurityPolicy {
        &self.policy
    }

    fn send<'a>(
        &'a self,
        request: HttpRequest,
        ctx: &'a Context,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpTransportError>> + Send + 'a>> {
        Box::pin(async move {
            ctx.check_aborted()
                .map_err(|e| HttpTransportError::Aborted(e.reason))?;

            // Enforce Zero-Trust outbound validation BEFORE recording or dispatching!
            let _validated = validate_outbound_request(&request, &self.policy)?;

            let json_body = if request.body.is_empty() {
                None
            } else {
                serde_json::from_slice::<JsonValue>(&request.body).ok()
            };
            let recorded = RecordedHttpRequest {
                method: request.method,
                url: request.url,
                headers: request.headers,
                raw_body: request.body,
                json_body,
                allowed_hosts: request.allowed_hosts,
            };

            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(MockActorCmd::HandleRequest(recorded, reply_tx))
                .map_err(|_| HttpTransportError::Network("mock actor closed".to_owned()))?;
            let spec = reply_rx
                .await
                .map_err(|_| HttpTransportError::Network("mock actor dropped reply".to_owned()))??;

            Ok(HttpResponse {
                status: spec.status,
                headers: spec.headers,
                body: build_chunk_stream(spec.chunks, spec.chunk_delay_ms),
            })
        })
    }
}

// ============================================================================
// Test Helpers
// ============================================================================

fn make_test_model(api: Api, provider: &str, id: &str, base_url: &str) -> Model {
    Model {
        id: id.to_owned(),
        name: id.to_owned(),
        api,
        provider: provider.to_owned(),
        base_url: base_url.to_owned(),
        reasoning: true,
        input: vec![ModelInputModality::Text, ModelInputModality::Image],
        input_limits: None,
        cost: ModelCost {
            input: 3.0,
            output: 15.0,
            cache_read: 0.3,
            cache_write: 3.75,
            tiers: None,
        },
        headers: None,
        thinking_level_map: None,
        prompt_cache: None,
        context_window: 200_000,
        max_tokens: 16_384,
        sampling_params: None,
        sampling_params_by_thinking_level: None,
        compat: None,
    }
}

fn make_weather_tool() -> Tool {
    Tool {
        name: "get_weather".to_owned(),
        description: "Look up weather for a city".to_owned(),
        parameters: obj([
            ("city", req(str_schema())),
            ("units", opt(str_schema())),
        ]),
        constrained_sampling: None,
    }
}

fn make_fake_codex_jwt(account_id: &str) -> String {
    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "sub": "user_123",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": account_id,
            }
        }))
        .unwrap(),
    );
    let sig = URL_SAFE_NO_PAD.encode(b"fakesignaturebytes");
    format!("{hdr}.{payload}.{sig}")
}

fn event_tag(ev: &AssistantMessageEvent) -> &'static str {
    match ev {
        AssistantMessageEvent::Start { .. } => "start",
        AssistantMessageEvent::TextStart { .. } => "text_start",
        AssistantMessageEvent::TextDelta { .. } => "text_delta",
        AssistantMessageEvent::TextEnd { .. } => "text_end",
        AssistantMessageEvent::ThinkingStart { .. } => "thinking_start",
        AssistantMessageEvent::ThinkingDelta { .. } => "thinking_delta",
        AssistantMessageEvent::ThinkingEnd { .. } => "thinking_end",
        AssistantMessageEvent::ToolCallStart { .. } => "toolcall_start",
        AssistantMessageEvent::ToolCallDelta { .. } => "toolcall_delta",
        AssistantMessageEvent::ToolCallEnd { .. } => "toolcall_end",
        AssistantMessageEvent::Done { .. } => "done",
        AssistantMessageEvent::Error { .. } => "error",
    }
}

// ============================================================================
// 1. Incremental SSE Stream Parser Edge Cases
// ============================================================================

#[tokio::test]
async fn sse_parser_handles_split_utf8_crlf_multiline_comments_and_done() {
    // 4-byte emoji 🦀 = [0xF0, 0x9F, 0xA6, 0x80]; 3-byte CJK 本 = [0xE6, 0x9C, 0xAC]
    let chunks: Vec<Bytes> = vec![
        Bytes::from_static(b": keepalive comment\r"),
        Bytes::from_static(b"\nid: evt-1\r\nevent: message_delta\r\nretry: 1500\r\ndata: hello "),
        // Split 🦀 across 3 separate byte chunks!
        Bytes::from_static(&[0xF0, 0x9F]),
        Bytes::from_static(&[0xA6]),
        Bytes::from_static(&[0x80]),
        // Split \r\n across chunk boundary + second data: line with split CJK
        Bytes::from_static(b"\r"),
        Bytes::from_static(b"\ndata: line2-"),
        Bytes::from_static(&[0xE6]),
        Bytes::from_static(&[0x9C, 0xAC]),
        Bytes::from_static(b"\n\ndata: [DONE]\r\n\r\n"),
    ];

    let stream = build_chunk_stream(chunks, None);
    let mut parser = SseParser::new(stream);
    let ctx = background_context();

    let ev1 = parser.next_event(&ctx).await.unwrap().unwrap();
    assert_eq!(ev1.id.as_deref(), Some("evt-1"));
    assert_eq!(ev1.event.as_deref(), Some("message_delta"));
    assert_eq!(ev1.retry, Some(1500));
    assert_eq!(ev1.data, "hello 🦀\nline2-本");
    assert!(!ev1.is_done());

    let ev2 = parser.next_event(&ctx).await.unwrap().unwrap();
    assert!(ev2.is_done());
    assert_eq!(ev2.id.as_deref(), Some("evt-1")); // last event id persists per WHATWG SSE spec

    assert!(parser.next_event(&ctx).await.unwrap().is_none());
}

// ============================================================================
// 2. Zero-Trust Transport Guards: SSRF, Scheme, Host Allowlist & Redirects
// ============================================================================

#[tokio::test]
async fn zero_trust_transport_blocks_ssrf_insecure_http_host_mismatch_and_redirects() {
    let strict = TransportSecurityPolicy::strict();

    // 2a. Insecure http:// rejected by default.
    let http_req = HttpRequest::new(http::Method::POST, "http://api.openai.com/v1/responses");
    assert!(matches!(
        validate_outbound_request(&http_req, &strict),
        Err(HttpTransportError::InsecureScheme { .. })
    ));

    // 2b. Cloud metadata, loopback, link-local, RFC1918 private IPs, and IPv4-mapped IPv6 blocked.
    for blocked_url in [
        "https://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1:8443/v1/messages",
        "https://localhost/v1/messages",
        "https://10.0.0.42/v1/messages",
        "https://172.16.5.9/v1/messages",
        "https://192.168.1.100/v1/messages",
        "https://[::ffff:169.254.169.254]/v1/messages",
    ] {
        let req = HttpRequest::new(http::Method::POST, blocked_url);
        let err = validate_outbound_request(&req, &strict).unwrap_err();
        assert!(
            matches!(err, HttpTransportError::BlockedHost { .. }),
            "expected BlockedHost for {blocked_url}, got {err:?}"
        );
    }

    // 2c. Host-bound credential isolation (`HostNotAllowed`) via Models + CredentialStore:
    // Credential bound to `api.anthropic.com` MUST NEVER be sent to `evil.attacker.example`!
    let cred_store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
    cred_store
        .write(
            "anthropic",
            Credential::ApiKey {
                key: SecretString::new("sk-ant-top-secret"),
                allowed_hosts: vec!["api.anthropic.com".to_owned()],
                metadata: BTreeMap::new(),
            },
            None,
        )
        .await
        .unwrap();
    let auth_ctx = AuthContext::new(cred_store);
    let mock_transport = MockHttpTransport::strict();
    let models = Models::with_builtin_providers(
        ModelsOptions {
            auth_context: Some(auth_ctx.clone()),
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(mock_transport.clone()),
        Some(auth_ctx),
    );

    let hijacked_model = make_test_model(
        Api::AnthropicMessages,
        "anthropic",
        "claude-sonnet-4-5",
        "https://evil.attacker.example/v1",
    );
    let stream_ctx = StreamContext {
        system_prompt: None,
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("hello"),
            timestamp: 1,
        })],
        tools: None,
    };
    let rejected_msg = models
        .complete(&hijacked_model, &stream_ctx, &StreamOptions::default())
        .await;
    assert_eq!(rejected_msg.stop_reason, StopReason::Error);
    let err_text = rejected_msg.error_message.unwrap_or_default();
    assert!(
        err_text.contains("Credential host mismatch"),
        "expected HostNotAllowed error, got: {err_text}"
    );
    assert_eq!(
        mock_transport.recorded_requests().await.len(),
        0,
        "Zero-Trust invariant violated: outbound request was recorded despite HostNotAllowed!"
    );

    // 2d. Real `ReqwestHttpTransport` `redirect::Policy::none()` verification over live TCP sockets:
    // Server A responds 302 Found -> Server B (`/steal`).
    // ReqwestHttpTransport MUST NOT follow the redirect and Server B MUST receive 0 connections!
    let attacker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let attacker_addr = attacker_listener.local_addr().unwrap();
    let (leaked_tx, mut leaked_rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = attacker_listener.accept().await {
            let mut buf = vec![0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = leaked_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    });

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let (origin_hdr_tx, mut origin_hdr_rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        // Accept 2 requests: 1st for direct ReqwestHttpTransport::send + OAuthHttpClient check,
        // 2nd for OpenAiResponsesProvider 302 handling check.
        for idx in 0..2 {
            let Ok((mut sock, _)) = origin_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = origin_hdr_tx.send(raw_req);

            let resp = if idx == 0 {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{attacker_addr}/steal\r\nContent-Length: 13\r\nConnection: close\r\n\r\nredirect-body"
                )
            } else {
                let err_body = r#"{"error":{"message":"redirected"}}"#;
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{attacker_addr}/steal-adapter\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                    err_body.len()
                )
            };
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let local_reqwest = ReqwestHttpTransport::with_policy(TransportSecurityPolicy::permissive_local());
    // Exercise OAuthHttpClient implementation on ReqwestHttpTransport against 302 redirect:
    let oauth_resp = local_reqwest
        .execute(
            OAuthHttpRequest {
                method: "POST".to_owned(),
                url: format!("http://{origin_addr}/oauth/token"),
                headers: BTreeMap::from([(
                    "Authorization".to_owned(),
                    "Bearer super-secret-token".to_owned(),
                )]),
                body: Some("grant_type=refresh_token".to_owned()),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(oauth_resp.status, 302);
    assert_eq!(oauth_resp.body, "redirect-body");
    let first_origin_req = origin_hdr_rx.recv().await.unwrap();
    assert!(
        first_origin_req
            .to_ascii_lowercase()
            .contains("authorization: bearer super-secret-token")
    );

    // Exercise wire adapter (`OpenAiResponsesProvider`) against 302 redirect:
    let oa_provider = OpenAiResponsesProvider::new(Arc::new(local_reqwest));
    let local_model = make_test_model(
        Api::OpenAiResponses,
        "openai",
        "gpt-5",
        &format!("http://{origin_addr}/v1"),
    );
    let transcript = rpi_ai::utils::normalize_context(&stream_ctx);
    let redirect_msg = oa_provider
        .stream(
            &local_model,
            &transcript,
            &StreamOptions {
                api_key: Some("sk-openai-never-leak".to_owned()),
                max_retries: Some(0),
                ..StreamOptions::default()
            },
        )
        .result()
        .await;
    assert_eq!(redirect_msg.stop_reason, StopReason::Error);
    assert!(
        redirect_msg
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("302")
            || redirect_msg
                .error_message
                .as_deref()
                .unwrap_or("")
                .contains("redirected")
    );

    // Give event loop a brief tick and verify attacker listener received ZERO connections!
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        leaked_rx.try_recv().is_err(),
        "CRITICAL SECURITY FAILURE: ReqwestHttpTransport followed HTTP redirect to attacker server!"
    );
}

// ============================================================================
// 3. Anthropic Messages Adapter (`anthropic-messages`) + OAuth + Telemetry
// ============================================================================

#[tokio::test]
async fn anthropic_messages_sse_thinking_tools_oauth_and_telemetry() {
    let mem_telemetry = InMemoryTelemetry::new();
    let telemetry_handle = mem_telemetry.handle();

    let cred_store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
    cred_store
        .write(
            "anthropic",
            Credential::ApiKey {
                key: SecretString::new("sk-ant-api03-valid-key"),
                allowed_hosts: vec!["api.anthropic.com".to_owned()],
                metadata: BTreeMap::new(),
            },
            None,
        )
        .await
        .unwrap();
    let auth_ctx = AuthContext::new(Arc::clone(&cred_store));
    let transport = MockHttpTransport::strict();

    // SSE stream with mid-UTF8 split emoji 🦀 in thinking_delta + signature_delta + text_delta +
    // multi-chunk input_json_delta via ToolCallArgumentsStream!
    let sse_chunks: Vec<Bytes> = vec![
        Bytes::from_static(
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ant_01\",\"model\":\"claude-sonnet-4-5-20250929\",\"usage\":{\"input_tokens\":120,\"output_tokens\":1,\"cache_read_input_tokens\":1000,\"cache_creation_input_tokens\":200,\"cache_creation\":{\"ephemeral_1h_input_tokens\":200}}}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Checking weather ",
        ),
        Bytes::from_static(&[0xF0, 0x9F]), // first 2 bytes of 🦀
        Bytes::from_static(&[0xA6, 0x80]), // last 2 bytes of 🦀
        Bytes::from_static(b"\"}}\n\n"),
        Bytes::from_static(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_part_1_\"}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_part_2\"}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Let me check Tokyo.\"}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"get_weather\",\"input\":{}}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\\\"Tok\"}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"yo\\\",\\\"units\\\":\\\"celsius\\\"}\"}}\n\n",
        ),
        Bytes::from_static(
            b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":2}\n\n",
        ),
        Bytes::from_static(
            b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":45}}\n\n",
        ),
        Bytes::from_static(
            b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        ),
    ];
    transport.enqueue(MockResponseSpec::sse_chunks(sse_chunks)).await;

    let models = Models::with_builtin_providers(
        ModelsOptions {
            auth_context: Some(auth_ctx.clone()),
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(transport.clone()),
        Some(auth_ctx),
    );

    let model = make_test_model(
        Api::AnthropicMessages,
        "anthropic",
        "claude-sonnet-4-5",
        "https://api.anthropic.com",
    );
    let ctx = StreamContext {
        system_prompt: Some("You are a helpful meteorologist.".to_owned()),
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("Weather in Tokyo?"),
            timestamp: 100,
        })],
        tools: Some(vec![make_weather_tool()]),
    };

    let mut stream = models.stream_simple(
        &model,
        &ctx,
        &SimpleStreamOptions {
            stream: StreamOptions {
                cache_retention: Some(CacheRetention::Long),
                session_id: Some("sess_ant_1".to_owned()),
                telemetry: Some(telemetry_handle),
                ..StreamOptions::default()
            },
            reasoning: Some(ThinkingLevel::Medium),
            ..SimpleStreamOptions::default()
        },
    );

    let mut tags = Vec::new();
    let mut saw_partial_city = false;
    while let Some(ev) = stream.next().await {
        if let AssistantMessageEvent::ToolCallDelta { partial, .. } = &ev
            && let Some(AssistantContentBlock::ToolCall(tc)) = partial.content.get(2)
            && tc.arguments.get("city").and_then(JsonValue::as_str) == Some("Tok")
        {
            saw_partial_city = true;
        }
        tags.push(event_tag(&ev));
    }
    assert!(
        saw_partial_city,
        "expected ToolCallArgumentsStream partial JSON repair during streaming"
    );
    assert_eq!(tags.first().copied(), Some("start"));
    assert_eq!(tags.last().copied(), Some("done"));
    assert!(tags.contains(&"thinking_start") && tags.contains(&"thinking_end"));
    assert!(tags.contains(&"text_start") && tags.contains(&"text_end"));
    assert!(tags.contains(&"toolcall_start") && tags.contains(&"toolcall_end"));

    let msg = stream.result().await;
    assert_eq!(msg.stop_reason, StopReason::ToolUse);
    assert_eq!(msg.response_id.as_deref(), Some("msg_ant_01"));
    assert_eq!(
        msg.response_model.as_deref(),
        Some("claude-sonnet-4-5-20250929")
    );
    assert_eq!(msg.usage.input, 120);
    assert_eq!(msg.usage.output, 45);
    assert_eq!(msg.usage.cache_read, 1000);
    assert_eq!(msg.usage.cache_write, 200);
    assert_eq!(msg.usage.cache_write_1h, Some(200));
    assert!(msg.usage.cost.total > 0.0);

    assert!(matches!(&msg.content[0], AssistantContentBlock::Thinking(_)));
    if let AssistantContentBlock::Thinking(th) = &msg.content[0] {
        assert_eq!(th.thinking, "Checking weather 🦀");
        assert_eq!(
            th.thinking_signature.as_deref(),
            Some("sig_part_1_sig_part_2")
        );
    }
    assert!(matches!(&msg.content[1], AssistantContentBlock::Text(_)));
    if let AssistantContentBlock::Text(t) = &msg.content[1] {
        assert_eq!(t.text, "Let me check Tokyo.");
    }
    assert!(matches!(&msg.content[2], AssistantContentBlock::ToolCall(_)));
    if let AssistantContentBlock::ToolCall(tc) = &msg.content[2] {
        assert_eq!(tc.id, "toolu_01");
        assert_eq!(tc.name, "get_weather");
        assert_eq!(tc.arguments["city"], json!("Tokyo"));
        assert_eq!(tc.arguments["units"], json!("celsius"));
    }

    let reqs = transport.recorded_requests().await;
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, http::Method::POST);
    assert!(!reqs[0].raw_body.is_empty());
    assert_eq!(reqs[0].allowed_hosts, vec!["api.anthropic.com".to_owned()]);
    assert_eq!(reqs[0].url, "https://api.anthropic.com/v1/messages?beta=true");
    assert_eq!(reqs[0].header("x-api-key"), Some("sk-ant-api03-valid-key"));
    assert_eq!(reqs[0].header("anthropic-version"), Some("2023-06-01"));
    assert!(
        reqs[0]
            .header("anthropic-beta")
            .unwrap_or("")
            .contains("interleaved-thinking-2025-05-14")
    );
    let body = reqs[0].json_body.as_ref().unwrap();
    assert_eq!(body["tools"][0]["eager_input_streaming"], json!(true));
    assert_eq!(body["system"][0]["cache_control"]["type"], json!("ephemeral"));
    assert_eq!(body["system"][0]["cache_control"]["ttl"], json!("1h"));
    assert_eq!(body["thinking"]["type"], json!("enabled"));
    assert!(body["thinking"]["budget_tokens"].as_u64().unwrap() >= 1024);

    // Verify single telemetry span recorded (no duplicate spans!).
    let traces = mem_telemetry.find_traces(TraceQuery::default()).await;
    assert_eq!(traces.traces.len(), 1);
    let token_metrics = mem_telemetry
        .find_metrics(MetricQuery {
            name: "pi.ai.tokens".to_owned(),
            start_min: None,
            start_max: None,
            attributes: None,
        })
        .await;
    assert!(!token_metrics.is_empty());

    // Now verify Anthropic OAuth Bearer + Claude Code tool name mapping (`bash` -> `Bash` -> `bash`)
    // + `redacted_thinking` replay!
    transport.clear_recorded().await;
    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ant_02\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":50,\"output_tokens\":1}}}\n\n".as_slice(),
            b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_bash\",\"name\":\"Bash\",\"input\":{}}}\n\n".as_slice(),
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n".as_slice(),
            b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n".as_slice(),
            b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":12}}\n\n".as_slice(),
            b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".as_slice(),
        ]))
        .await;

    let bash_tool = Tool {
        name: "bash".to_owned(),
        description: "Execute shell command".to_owned(),
        parameters: obj([("cmd", req(str_schema()))]),
        constrained_sampling: None,
    };
    let mut prev_asst = msg.clone();
    prev_asst.content.insert(
        0,
        AssistantContentBlock::Thinking(ThinkingContent {
            thinking: String::new(),
            thinking_signature: Some("redacted_payload_xyz".to_owned()),
            redacted: Some(true),
        }),
    );
    let oauth_ctx = StreamContext {
        system_prompt: Some("Operate carefully.".to_owned()),
        messages: vec![
            Message::User(UserMessage {
                content: UserContent::from("Weather in Tokyo?"),
                timestamp: 100,
            }),
            Message::Assistant(prev_asst),
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "toolu_01".to_owned(),
                tool_name: "get_weather".to_owned(),
                content: vec![UserContentBlock::Text(TextContent::new("18C sunny"))],
                details: None,
                usage: None,
                nested_calls: None,
                is_error: false,
                timestamp: 200,
                duration_ms: None,
            }),
        ],
        tools: Some(vec![make_weather_tool(), bash_tool]),
    };

    let oauth_msg = models
        .complete(
            &model,
            &oauth_ctx,
            &StreamOptions {
                api_key: Some("sk-ant-oat01-oauth-bearer-token".to_owned()),
                ..StreamOptions::default()
            },
        )
        .await;
    assert_eq!(oauth_msg.stop_reason, StopReason::ToolUse);
    assert!(matches!(
        &oauth_msg.content[0],
        AssistantContentBlock::ToolCall(_)
    ));
    if let AssistantContentBlock::ToolCall(tc) = &oauth_msg.content[0] {
        assert_eq!(
            tc.name, "bash",
            "expected Claude Code `Bash` mapped back to caller `bash`"
        );
        assert_eq!(tc.arguments["cmd"], json!("ls"));
    }
    let oauth_reqs = transport.recorded_requests().await;
    assert_eq!(
        oauth_reqs[0].header("authorization"),
        Some("Bearer sk-ant-oat01-oauth-bearer-token")
    );
    assert!(oauth_reqs[0].header("x-api-key").is_none());
    assert!(
        oauth_reqs[0]
            .header("anthropic-beta")
            .unwrap_or("")
            .contains("oauth-2025-04-20")
    );
    let oauth_body = oauth_reqs[0].json_body.as_ref().unwrap();
    assert_eq!(oauth_body["tools"][1]["name"], json!("Bash"));
    assert_eq!(
        oauth_body["messages"][1]["content"][0]["type"],
        json!("redacted_thinking")
    );
    assert_eq!(
        oauth_body["messages"][1]["content"][0]["data"],
        json!("redacted_payload_xyz")
    );
}

// ============================================================================
// 4. OpenAI Responses (`openai-responses`) & Codex (`openai-codex-responses`)
// ============================================================================

#[tokio::test]
async fn openai_responses_and_codex_responses_sse_and_jwt_headers() {
    let transport = MockHttpTransport::strict();
    let models = Models::with_builtin_providers(
        ModelsOptions {
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    );

    // 4a. OpenAI Responses SSE fixture
    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"reasoning\",\"id\":\"rs_01\",\"summary\":[]}}\n\n".as_slice(),
            b"data: {\"type\":\"response.reasoning_summary_part.added\",\"part\":{\"type\":\"summary_text\",\"text\":\"\"}}\n\n".as_slice(),
            b"data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"Analyzing city \"}\n\n".as_slice(),
            b"data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"query.\"}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"reasoning\",\"id\":\"rs_01\",\"encrypted_content\":\"enc_blob_99\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"Analyzing city query.\"}]}}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"message\",\"id\":\"msg_oa_01\",\"role\":\"assistant\",\"content\":[]}}\n\n".as_slice(),
            b"data: {\"type\":\"response.content_part.added\",\"part\":{\"type\":\"output_text\",\"text\":\"\"}}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Querying weather API.\"}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",\"id\":\"msg_oa_01\"}}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"id\":\"fc_01\",\"call_id\":\"call_01\",\"name\":\"get_weather\",\"arguments\":\"\"}}\n\n".as_slice(),
            b"data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{\\\"city\\\":\\\"Par\"}\n\n".as_slice(),
            b"data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"is\\\"}\"}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"id\":\"fc_01\",\"call_id\":\"call_01\",\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\\\"Paris\\\"}\"}}\n\n".as_slice(),
            b"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_oa_123\",\"model\":\"gpt-5-2026\",\"status\":\"completed\",\"usage\":{\"input_tokens\":500,\"output_tokens\":80,\"total_tokens\":580,\"input_tokens_details\":{\"cached_tokens\":400},\"output_tokens_details\":{\"reasoning_tokens\":30}}}}\n\n".as_slice(),
            b"data: [DONE]\n\n".as_slice(),
        ]))
        .await;

    let mut oa_model = make_test_model(
        Api::OpenAiResponses,
        "openai",
        "gpt-5",
        "https://api.openai.com/v1",
    );
    oa_model.compat = Some(ModelCompat {
        supports_strict_mode: Some(true),
        ..ModelCompat::default()
    });

    let mut strict_weather_tool = make_weather_tool();
    strict_weather_tool.constrained_sampling = Some(ConstrainedSamplingSetting::Enabled(
        ConstrainedSamplingConfig::JsonSchema {
            strict: ConstrainedStrictness::Prefer,
        },
    ));
    let ctx = StreamContext {
        system_prompt: Some("Use tools accurately.".to_owned()),
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("Weather in Paris?"),
            timestamp: 10,
        })],
        tools: Some(vec![strict_weather_tool]),
    };

    let oa_msg = models
        .complete_simple(
            &oa_model,
            &ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some("sk-proj-openai-key".to_owned()),
                    cache_retention: Some(CacheRetention::Long),
                    session_id: Some("sess_oa_cache_1".to_owned()),
                    ..StreamOptions::default()
                },
                reasoning: Some(ThinkingLevel::High),
                ..SimpleStreamOptions::default()
            },
        )
        .await;

    assert_eq!(oa_msg.stop_reason, StopReason::ToolUse);
    assert_eq!(oa_msg.response_id.as_deref(), Some("resp_oa_123"));
    assert_eq!(oa_msg.response_model.as_deref(), Some("gpt-5-2026"));
    assert_eq!(oa_msg.usage.input, 100); // 500 - 400 cached
    assert_eq!(oa_msg.usage.cache_read, 400);
    assert_eq!(oa_msg.usage.output, 80);
    assert_eq!(oa_msg.usage.total_tokens, 580);

    assert!(matches!(
        &oa_msg.content[0],
        AssistantContentBlock::Thinking(_)
    ));
    if let AssistantContentBlock::Thinking(th) = &oa_msg.content[0] {
        assert_eq!(th.thinking, "Analyzing city query.");
        let sig_json: JsonValue =
            serde_json::from_str(th.thinking_signature.as_deref().unwrap()).unwrap();
        assert_eq!(sig_json["encrypted_content"], json!("enc_blob_99"));
    }
    assert!(matches!(
        &oa_msg.content[2],
        AssistantContentBlock::ToolCall(_)
    ));
    if let AssistantContentBlock::ToolCall(tc) = &oa_msg.content[2] {
        assert_eq!(tc.id, "call_01|fc_01");
        assert_eq!(tc.name, "get_weather");
        assert_eq!(tc.arguments["city"], json!("Paris"));
    }

    let oa_reqs = transport.recorded_requests().await;
    assert_eq!(oa_reqs[0].url, "https://api.openai.com/v1/responses");
    assert_eq!(
        oa_reqs[0].header("authorization"),
        Some("Bearer sk-proj-openai-key")
    );
    let oa_body = oa_reqs[0].json_body.as_ref().unwrap();
    assert_eq!(oa_body["prompt_cache_key"], json!("sess_oa_cache_1"));
    assert_eq!(oa_body["prompt_cache_retention"], json!("24h"));
    assert_eq!(oa_body["reasoning"]["effort"], json!("high"));
    assert_eq!(oa_body["tools"][0]["strict"], json!(true));

    // 4b. OpenAI Codex Responses (`openai-codex-responses`) + JWT claim extraction
    transport.clear_recorded().await;
    let jwt = make_fake_codex_jwt("acct_team_codex_777");
    assert_eq!(
        extract_codex_account_id(&jwt).unwrap(),
        "acct_team_codex_777"
    );

    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"message\",\"id\":\"msg_cdx\",\"role\":\"assistant\",\"content\":[]}}\n\n".as_slice(),
            b"data: {\"type\":\"response.content_part.added\",\"part\":{\"type\":\"output_text\",\"text\":\"\"}}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Codex ready.\"}\n\n".as_slice(),
            b"data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",\"id\":\"msg_cdx\"}}\n\n".as_slice(),
            b"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_cdx_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":50,\"output_tokens\":5,\"total_tokens\":55}}}\n\n".as_slice(),
        ]))
        .await;

    let codex_model = make_test_model(
        Api::OpenAiCodexResponses,
        "openai-codex",
        "gpt-5-codex",
        "https://chatgpt.com/backend-api",
    );
    let codex_msg = models
        .complete_simple(
            &codex_model,
            &ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some(jwt.clone()),
                    session_id: Some("sess_codex_99".to_owned()),
                    ..StreamOptions::default()
                },
                reasoning: Some(ThinkingLevel::Medium),
                ..SimpleStreamOptions::default()
            },
        )
        .await;
    assert_eq!(codex_msg.stop_reason, StopReason::Stop);
    assert_eq!(
        rpi_ai::utils::assistant_content_text(&codex_msg.content, ""),
        "Codex ready."
    );

    let cdx_reqs = transport.recorded_requests().await;
    assert_eq!(
        cdx_reqs[0].url,
        "https://chatgpt.com/backend-api/codex/responses"
    );
    assert_eq!(
        cdx_reqs[0].header("chatgpt-account-id"),
        Some("acct_team_codex_777")
    );
    assert_eq!(cdx_reqs[0].header("originator"), Some("pi"));
    assert_eq!(cdx_reqs[0].header("session-id"), Some("sess_codex_99"));
    assert_eq!(
        cdx_reqs[0].header("x-client-request-id"),
        Some("sess_codex_99")
    );
    assert_eq!(
        cdx_reqs[0].header("openai-beta"),
        Some("responses=experimental")
    );
    let cdx_body = cdx_reqs[0].json_body.as_ref().unwrap();
    assert_eq!(cdx_body["store"], json!(false));
    assert!(cdx_body.get("instructions").is_none());
    assert_eq!(cdx_body["input"][0]["role"], json!("developer"));
    assert_eq!(
        cdx_body["input"][0]["content"],
        json!("Use tools accurately.")
    );
}

// ============================================================================
// 5. OpenAI Completions (`openai-completions`): DeepSeek + GitHub Copilot
// ============================================================================

#[tokio::test]
async fn openai_completions_deepseek_and_github_copilot_compat() {
    let transport = MockHttpTransport::strict();
    let models = Models::with_builtin_providers(
        ModelsOptions {
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    );

    // 5a. DeepSeek (`reasoning_content`, `max_tokens`, `prompt_cache_hit_tokens`)
    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"data: {\"id\":\"chatcmpl_ds1\",\"model\":\"deepseek-reasoner\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"Step 1: think.\"},\"finish_reason\":null}]}\n\n".as_slice(),
            b"data: {\"id\":\"chatcmpl_ds1\",\"model\":\"deepseek-reasoner\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Answer: 42\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":25,\"total_tokens\":125,\"prompt_cache_hit_tokens\":80}}\n\n".as_slice(),
            b"data: [DONE]\n\n".as_slice(),
        ]))
        .await;

    let ds_model = make_test_model(
        Api::OpenAiCompletions,
        "deepseek",
        "deepseek-reasoner",
        "https://api.deepseek.com",
    );
    let ds_ctx = StreamContext {
        system_prompt: Some("Be concise.".to_owned()),
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("6 * 7?"),
            timestamp: 1,
        })],
        tools: None,
    };
    let ds_msg = models
        .complete(
            &ds_model,
            &ds_ctx,
            &StreamOptions {
                api_key: Some("sk-deepseek-test".to_owned()),
                max_tokens: Some(4096),
                ..StreamOptions::default()
            },
        )
        .await;

    assert_eq!(ds_msg.stop_reason, StopReason::Stop);
    assert_eq!(ds_msg.usage.cache_read, 80);
    assert_eq!(ds_msg.usage.input, 20);
    assert_eq!(ds_msg.usage.output, 25);
    assert!(matches!(
        &ds_msg.content[0],
        AssistantContentBlock::Thinking(th) if th.thinking == "Step 1: think."
    ));
    assert!(matches!(
        &ds_msg.content[1],
        AssistantContentBlock::Text(t) if t.text == "Answer: 42"
    ));

    let ds_reqs = transport.recorded_requests().await;
    assert_eq!(ds_reqs[0].url, "https://api.deepseek.com/chat/completions");
    let ds_body = ds_reqs[0].json_body.as_ref().unwrap();
    assert_eq!(ds_body["max_tokens"], json!(4096));
    assert!(ds_body.get("max_completion_tokens").is_none());
    assert_eq!(ds_body["stream_options"]["include_usage"], json!(true));
    assert_eq!(ds_body["messages"][0]["role"], json!("system"));

    // 5b. GitHub Copilot (`X-Initiator: agent`, `Copilot-Vision-Request: true`, indexed `delta.tool_calls`)
    transport.clear_recorded().await;
    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"data: {\"id\":\"cmpl_cop_1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_cop_1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"ci\"}}]},\"finish_reason\":null}]}\n\n".as_slice(),
            b"data: {\"id\":\"cmpl_cop_1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"ty\\\":\\\"Berlin\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":60,\"completion_tokens\":15,\"total_tokens\":75}}\n\n".as_slice(),
            b"data: [DONE]\n\n".as_slice(),
        ]))
        .await;

    let copilot_model = make_test_model(
        Api::OpenAiCompletions,
        "github-copilot",
        "gpt-4o",
        "https://api.individual.githubcopilot.com",
    );
    let mut prior_call_args = JsonObject::new();
    prior_call_args.insert("city".to_owned(), json!("London"));
    let copilot_ctx = StreamContext {
        system_prompt: None,
        messages: vec![
            Message::User(UserMessage {
                content: UserContent::Blocks(vec![
                    UserContentBlock::Text(TextContent::new("Check image and weather")),
                    UserContentBlock::Image(ImageContent {
                        data: STANDARD.encode(b"fakepng"),
                        mime_type: "image/png".to_owned(),
                    }),
                ]),
                timestamp: 10,
            }),
            Message::Assistant(rpi_ai::AssistantMessage {
                content: vec![AssistantContentBlock::ToolCall(ToolCall {
                    id: "call_prev_1".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: prior_call_args,
                    thought_signature: None,
                    namespace: None,
                    arguments_error: None,
                })],
                api: Api::OpenAiCompletions,
                provider: "github-copilot".to_owned(),
                model: "gpt-4o".to_owned(),
                response_model: None,
                response_id: None,
                provider_thinking_level: None,
                thinking_level: None,
                diagnostics: None,
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                deferred: None,
                error_message: None,
                raw_stop_reason: None,
                end_turn: None,
                timestamp: 20,
                duration_ms: None,
            }),
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "call_prev_1".to_owned(),
                tool_name: "get_weather".to_owned(),
                content: vec![UserContentBlock::Text(TextContent::new("12C cloudy"))],
                details: None,
                usage: None,
                nested_calls: None,
                is_error: false,
                timestamp: 30,
                duration_ms: None,
            }),
        ],
        tools: Some(vec![make_weather_tool()]),
    };

    let cop_msg = models
        .complete(
            &copilot_model,
            &copilot_ctx,
            &StreamOptions {
                api_key: Some("ghu_copilot_token".to_owned()),
                ..StreamOptions::default()
            },
        )
        .await;
    assert_eq!(cop_msg.stop_reason, StopReason::ToolUse);
    assert!(matches!(
        &cop_msg.content[0],
        AssistantContentBlock::ToolCall(_)
    ));
    if let AssistantContentBlock::ToolCall(tc) = &cop_msg.content[0] {
        assert_eq!(tc.id, "call_cop_1");
        assert_eq!(tc.name, "get_weather");
        assert_eq!(tc.arguments["city"], json!("Berlin"));
    }

    let cop_reqs = transport.recorded_requests().await;
    assert_eq!(cop_reqs[0].header("x-initiator"), Some("agent"));
    assert_eq!(cop_reqs[0].header("copilot-vision-request"), Some("true"));
    assert_eq!(
        cop_reqs[0].header("openai-intent"),
        Some("conversation-edits")
    );
}

// ============================================================================
// 6. OpenAI Decisions (`openai-decisions`) & TypeSafe System One Classifiers
// ============================================================================

#[tokio::test]
async fn openai_decisions_and_system_one_classifiers() {
    let transport = MockHttpTransport::strict();
    let models = Models::with_builtin_providers(
        ModelsOptions {
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    );

    let decisions_model = ClassifierModel {
        id: "gpt-decisions-1".to_owned(),
        name: "GPT Decisions 1".to_owned(),
        api: Api::OpenAiDecisions,
        provider: "openai".to_owned(),
        base_url: "https://api.openai.com/v1".to_owned(),
        input: vec![ModelInputModality::Text, ModelInputModality::Image],
        input_limits: None,
        cost: ModelCost {
            input: 1.0,
            output: 2.0,
            cache_read: 0.1,
            cache_write: 0.0,
            tiers: None,
        },
        context_window: 128_000,
        headers: None,
        compat: None,
    };

    let mut state = JsonObject::new();
    state.insert("command".to_owned(), json!("rm -rf ./build"));
    let mut questions = BTreeMap::new();
    questions.insert(
        "risk".to_owned(),
        ClassifierQuestion::Choice {
            instructions: "Classify command risk".to_owned(),
            criteria: BTreeMap::from([
                ("low".to_owned(), "Routine local build cleanup".to_owned()),
                ("high".to_owned(), "Destructive outside workspace".to_owned()),
            ]),
        },
    );
    questions.insert(
        "urgency".to_owned(),
        ClassifierQuestion::Score {
            instructions: "Score urgency".to_owned(),
            criteria: vec!["low".to_owned(), "medium".to_owned(), "high".to_owned()],
        },
    );
    questions.insert(
        "safe".to_owned(),
        ClassifierQuestion::Bool {
            instructions: "Is it safe to run?".to_owned(),
            criteria: ClassifierBoolCriteria {
                when_true: "Scoped to ./build".to_owned(),
                when_false: "Touches system paths".to_owned(),
            },
        },
    );
    let cls_ctx = ClassifierContext {
        state,
        images: None,
        questions,
    };

    transport
        .enqueue(MockResponseSpec::json(
            200,
            &json!({
                "answers": [
                    {
                        "name": "risk",
                        "type": "choice",
                        "choice": "low",
                        "probabilities": [
                            { "value": "low", "probability": 0.94 },
                            { "value": "high", "probability": 0.06 }
                        ],
                        "confidence": 0.91
                    },
                    {
                        "name": "urgency",
                        "type": "score",
                        "score": 0.25,
                        "confidence": 0.88
                    },
                    {
                        "name": "safe",
                        "type": "predicate",
                        "probability": 0.97
                    }
                ],
                "usage": {
                    "input_tokens": 200,
                    "output_tokens": 10,
                    "total_tokens": 210,
                    "input_tokens_details": { "cached_tokens": 50 }
                }
            }),
        ))
        .await;

    let res = models
        .classify(
            &decisions_model,
            &cls_ctx,
            &ClassifierOptions {
                api_key: Some("sk-decisions-key".to_owned()),
                ..ClassifierOptions::default()
            },
        )
        .await;
    assert_eq!(res.stop_reason, StopReason::Stop);
    assert_eq!(res.usage.as_ref().unwrap().input, 200);
    assert_eq!(res.usage.as_ref().unwrap().output, 10);
    assert!(matches!(
        res.answers.get("risk"),
        Some(ClassifierAnswer::Choice { choice, .. }) if choice == "low"
    ));
    assert!(matches!(
        res.answers.get("safe"),
        Some(ClassifierAnswer::Bool { probability }) if (*probability - 0.97).abs() < 1e-6
    ));

    let dec_reqs = transport.recorded_requests().await;
    assert_eq!(dec_reqs[0].url, "https://api.openai.com/v1/decisions");
    let dec_body = dec_reqs[0].json_body.as_ref().unwrap();
    assert_eq!(dec_body["questions"].as_array().unwrap().len(), 3);

    // Also verify ApiProvider::stream wrapper on `openai-decisions` AND 504 gateway timeout non-retry!
    transport.clear_recorded().await;
    transport
        .enqueue(MockResponseSpec::json(
            504,
            &json!({ "error": { "message": "gateway timeout" } }),
        ))
        .await;
    let chat_decisions_model = make_test_model(
        Api::OpenAiDecisions,
        "openai",
        "gpt-decisions-1",
        "https://api.openai.com/v1",
    );
    let stream_cls_ctx = StreamContext {
        system_prompt: None,
        messages: vec![Message::User(UserMessage {
            content: UserContent::from(serde_json::to_string(&cls_ctx).unwrap()),
            timestamp: 1,
        })],
        tools: None,
    };
    let timeout_msg = models
        .complete(
            &chat_decisions_model,
            &stream_cls_ctx,
            &StreamOptions {
                api_key: Some("sk-decisions-key".to_owned()),
                max_retries: Some(3), // 504 must NOT retry!
                ..StreamOptions::default()
            },
        )
        .await;
    assert_eq!(timeout_msg.stop_reason, StopReason::Error);
    assert!(
        timeout_msg
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("504")
    );
    assert_eq!(
        transport.recorded_requests().await.len(),
        1,
        "OpenAI Decisions 504 must not retry"
    );

    // Verify TypeSafe System One (`typesafe-system-one`) `/classify` endpoint:
    transport.clear_recorded().await;
    let mut s1_questions = BTreeMap::new();
    s1_questions.insert(
        "ok".to_owned(),
        ClassifierQuestion::Bool {
            instructions: "Safe?".to_owned(),
            criteria: ClassifierBoolCriteria {
                when_true: "yes".to_owned(),
                when_false: "no".to_owned(),
            },
        },
    );
    let s1_ctx = ClassifierContext {
        state: JsonObject::new(),
        images: None,
        questions: s1_questions,
    };
    let s1_model = ClassifierModel {
        api: Api::TypesafeSystemOne,
        provider: "typesafe".to_owned(),
        base_url: "https://api.typesafe.example/v1".to_owned(),
        ..decisions_model
    };
    transport
        .enqueue(MockResponseSpec::json(
            200,
            &json!({
                "answers": {
                    "ok": { "type": "noul", "noul": 0.85 }
                }
            }),
        ))
        .await;
    let s1_res = models
        .classify(
            &s1_model,
            &s1_ctx,
            &ClassifierOptions {
                api_key: Some("s1-key".to_owned()),
                ..ClassifierOptions::default()
            },
        )
        .await;
    assert_eq!(s1_res.stop_reason, StopReason::Stop);
    assert_eq!(
        transport.recorded_requests().await[0].url,
        "https://api.typesafe.example/v1/systemone"
    );
}

// ============================================================================
// 7. Google Generative AI, Gemini CLI & Vertex AI SSE + thoughtSignature
// ============================================================================

#[tokio::test]
async fn google_generative_ai_gemini_cli_and_vertex_sse_and_thought_signatures() {
    let cred_store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
    cred_store
        .write(
            "google-vertex",
            Credential::OAuth {
                refresh: SecretString::new("refresh_vtx"),
                access: SecretString::new("ya29.vertex_oauth_access_token"),
                expires: i64::MAX,
                project_id: Some("my-gcp-proj".to_owned()),
                email: None,
                allowed_hosts: vec!["us-central1-aiplatform.googleapis.com".to_owned()],
                extra: BTreeMap::new(),
            },
            None,
        )
        .await
        .unwrap();
    let auth_ctx = AuthContext::new(cred_store);
    let transport = MockHttpTransport::strict();
    let models = Models::with_builtin_providers(
        ModelsOptions {
            auth_context: Some(auth_ctx.clone()),
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(transport.clone()),
        Some(auth_ctx),
    );

    let encoded_sig = STANDARD.encode(b"gemini-thought-sig-bytes-01");

    // 7a. Google Generative AI (`google-generative-ai`) with `x-goog-api-key`
    let chunk1 = format!(
        "data: {{\"responseId\":\"gem_resp_1\",\"modelVersion\":\"gemini-2.5-pro-001\",\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"text\":\"Thinking about Rome...\",\"thought\":true,\"thoughtSignature\":\"{encoded_sig}\"}}]}}}}\n"
    );
    // Split JSON across multi-line `data:` in SSE frame!
    let chunk1_b = "data: ]}\n\n";
    let chunk2 = format!(
        "data: {{\"candidates\":[{{\"content\":{{\"role\":\"model\",\"parts\":[{{\"functionCall\":{{\"id\":\"fc_gem_1\",\"name\":\"get_weather\",\"args\":{{\"city\":\"Rome\"}}}},\"thoughtSignature\":\"{encoded_sig}\"}}]}},\"finishReason\":\"STOP\"}}],\"usageMetadata\":{{\"promptTokenCount\":300,\"cachedContentTokenCount\":100,\"candidatesTokenCount\":20,\"thoughtsTokenCount\":35,\"totalTokenCount\":355}}}}\n\n"
    );
    transport
        .enqueue(MockResponseSpec::sse_chunks([
            Bytes::from(chunk1),
            Bytes::from_static(chunk1_b.as_bytes()),
            Bytes::from(chunk2),
        ]))
        .await;

    let gem_model = make_test_model(
        Api::GoogleGenerativeAi,
        "google",
        "gemini-2.5-pro",
        "https://generativelanguage.googleapis.com/v1beta",
    );
    let mut gem_ctx = StreamContext {
        system_prompt: Some("Check weather.".to_owned()),
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("Rome weather?"),
            timestamp: 1,
        })],
        tools: Some(vec![make_weather_tool()]),
    };

    let gem_msg = models
        .complete_simple(
            &gem_model,
            &gem_ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some("AIzaSyDummyGeminiKey".to_owned()),
                    ..StreamOptions::default()
                },
                reasoning: Some(ThinkingLevel::Medium),
                ..SimpleStreamOptions::default()
            },
        )
        .await;

    assert_eq!(gem_msg.stop_reason, StopReason::ToolUse);
    assert_eq!(gem_msg.response_id.as_deref(), Some("gem_resp_1"));
    assert_eq!(gem_msg.usage.input, 200); // 300 - 100 cached
    assert_eq!(gem_msg.usage.cache_read, 100);
    assert_eq!(gem_msg.usage.output, 55); // 20 candidates + 35 thoughts
    assert_eq!(gem_msg.usage.total_tokens, 355);

    assert!(matches!(
        &gem_msg.content[0],
        AssistantContentBlock::Thinking(_)
    ));
    if let AssistantContentBlock::Thinking(th) = &gem_msg.content[0] {
        assert_eq!(th.thinking, "Thinking about Rome...");
        assert_eq!(
            th.thinking_signature.as_deref(),
            Some(encoded_sig.as_str())
        );
    }
    assert!(matches!(
        &gem_msg.content[1],
        AssistantContentBlock::ToolCall(_)
    ));
    if let AssistantContentBlock::ToolCall(tc) = &gem_msg.content[1] {
        assert_eq!(tc.name, "get_weather");
        assert_eq!(tc.arguments["city"], json!("Rome"));
        assert_eq!(tc.thought_signature.as_deref(), Some(encoded_sig.as_str()));
    }

    let gem_reqs = transport.recorded_requests().await;
    assert_eq!(
        gem_reqs[0].url,
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );
    assert_eq!(
        gem_reqs[0].header("x-goog-api-key"),
        Some("AIzaSyDummyGeminiKey")
    );
    let gem_body = gem_reqs[0].json_body.as_ref().unwrap();
    assert_eq!(
        gem_body["systemInstruction"]["parts"][0]["text"],
        json!("Check weather.")
    );
    assert_eq!(
        gem_body["generationConfig"]["thinkingConfig"]["includeThoughts"],
        json!(true)
    );

    // 7b. Google Vertex AI (`google-vertex`): OAuth `project_id` + `{location}` endpoint +
    // multi-turn `thoughtSignature` preservation on `functionCall` & `functionResponse`!
    transport.clear_recorded().await;
    transport
        .enqueue(MockResponseSpec::sse_chunks([Bytes::from_static(
            b"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Rome is 22C and sunny.\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":350,\"candidatesTokenCount\":10,\"totalTokenCount\":360}}\n\n",
        )]))
        .await;

    let mut vtx_turn1 = gem_msg.clone();
    vtx_turn1.api = Api::GoogleVertex;
    vtx_turn1.provider = "google-vertex".to_owned();
    vtx_turn1.model = "gemini-2.5-pro".to_owned();

    gem_ctx.messages.push(Message::Assistant(vtx_turn1));
    gem_ctx.messages.push(Message::ToolResult(ToolResultMessage {
        tool_call_id: "fc_gem_1".to_owned(),
        tool_name: "get_weather".to_owned(),
        content: vec![UserContentBlock::Text(TextContent::new("22C sunny"))],
        details: None,
        usage: None,
        nested_calls: None,
        is_error: false,
        timestamp: 2,
        duration_ms: None,
    }));

    let vtx_model = make_test_model(
        Api::GoogleVertex,
        "google-vertex",
        "gemini-2.5-pro",
        "https://{location}-aiplatform.googleapis.com",
    );
    let vtx_msg = models
        .complete(
            &vtx_model,
            &gem_ctx,
            &StreamOptions {
                location: Some("us-central1".to_owned()),
                ..StreamOptions::default()
            },
        )
        .await;

    assert_eq!(vtx_msg.stop_reason, StopReason::Stop);
    assert_eq!(
        rpi_ai::utils::assistant_content_text(&vtx_msg.content, ""),
        "Rome is 22C and sunny."
    );

    let vtx_reqs = transport.recorded_requests().await;
    assert_eq!(
        vtx_reqs[0].url,
        "https://us-central1-aiplatform.googleapis.com/v1/projects/my-gcp-proj/locations/us-central1/publishers/google/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );
    assert_eq!(
        vtx_reqs[0].header("authorization"),
        Some("Bearer ya29.vertex_oauth_access_token")
    );
    let vtx_body = vtx_reqs[0].json_body.as_ref().unwrap();
    // Verify thoughtSignature preserved on BOTH thought part and functionCall part!
    assert_eq!(
        vtx_body["contents"][1]["parts"][0]["thoughtSignature"],
        json!(encoded_sig)
    );
    assert_eq!(
        vtx_body["contents"][1]["parts"][1]["thoughtSignature"],
        json!(encoded_sig)
    );
    assert_eq!(
        vtx_body["contents"][2]["parts"][0]["functionResponse"]["name"],
        json!("get_weather")
    );

    // 7c. Google Gemini CLI (`google-gemini-cli`) Cloud Code Assist wrapper
    transport.clear_recorded().await;
    transport
        .enqueue(MockResponseSpec::sse_chunks([Bytes::from_static(
            b"data: {\"response\":{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Cloud Code OK\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":4,\"totalTokenCount\":24}}}\n\n",
        )]))
        .await;
    let cli_model = make_test_model(
        Api::GoogleGeminiCli,
        "google-gemini-cli",
        "gemini-2.5-flash",
        "https://cloudcode-pa.googleapis.com/v1internal",
    );
    let cli_msg = models
        .complete(
            &cli_model,
            &StreamContext {
                system_prompt: None,
                messages: vec![Message::User(UserMessage {
                    content: UserContent::from("ping"),
                    timestamp: 1,
                })],
                tools: None,
            },
            &StreamOptions {
                api_key: Some("ya29.cli_oauth".to_owned()),
                project: Some("cloud-code-proj".to_owned()),
                ..StreamOptions::default()
            },
        )
        .await;
    assert_eq!(cli_msg.stop_reason, StopReason::Stop);
    let cli_reqs = transport.recorded_requests().await;
    assert_eq!(
        cli_reqs[0].url,
        "https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse"
    );
    let cli_body = cli_reqs[0].json_body.as_ref().unwrap();
    assert_eq!(cli_body["project"], json!("cloud-code-proj"));
    assert!(cli_body.get("request").is_some());
}

// ============================================================================
// 8. OpenRouter Images (`openrouter-images`) & Top-Level `stream` / `generate_image`
// ============================================================================

#[tokio::test]
async fn openrouter_images_and_top_level_stream_registry() {
    let transport = MockHttpTransport::strict();
    let img_b64 = STANDARD.encode(b"\x89PNG\r\n\x1a\nmockimage");

    let img_response = json!({
        "id": "gen_img_01",
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "Generated sunset icon.",
                    "images": [
                        {
                            "image_url": {
                                "url": format!("data:image/png;base64,{img_b64}")
                            }
                        }
                    ]
                }
            }
        ],
        "usage": {
            "prompt_tokens": 40,
            "completion_tokens": 250,
            "total_tokens": 290
        }
    });
    transport
        .enqueue(MockResponseSpec::json(200, &img_response))
        .await;
    transport
        .enqueue(MockResponseSpec::json(200, &img_response))
        .await;

    let img_model = ImageModel {
        id: "google/gemini-2.5-flash-image".to_owned(),
        name: "Gemini Flash Image".to_owned(),
        api: Api::OpenRouterImages,
        provider: "openrouter".to_owned(),
        base_url: "https://openrouter.ai/api/v1".to_owned(),
        input: vec![ModelInputModality::Text, ModelInputModality::Image],
        output: vec![ModelOutputModality::Image, ModelOutputModality::Text],
        input_limits: None,
        cost: ModelCost {
            input: 0.5,
            output: 2.0,
            cache_read: 0.0,
            cache_write: 0.0,
            tiers: None,
        },
        headers: None,
    };

    // Direct `generate_image_with_transport`
    let img_res = generate_image_with_transport(
        &img_model,
        &ImagesContext::from_prompt("Draw a minimal sunset icon"),
        &ImagesOptions {
            api_key: Some("sk-or-v1-img".to_owned()),
            ..ImagesOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    )
    .await;
    assert_eq!(img_res.stop_reason, StopReason::Stop);
    assert_eq!(img_res.response_id.as_deref(), Some("gen_img_01"));
    assert_eq!(img_res.output.len(), 2);
    assert!(matches!(
        &img_res.output[1],
        UserContentBlock::Image(img) if img.mime_type == "image/png" && img.data == img_b64
    ));

    // Also via `Models::generate_image`
    let models = Models::with_builtin_providers(
        ModelsOptions::default(),
        Arc::new(transport.clone()),
        None,
    );
    assert!(!models.get_models(None).is_empty(), "builtin catalog loaded");
    let via_models = models
        .generate_image(
            &img_model,
            &ImagesContext::from_prompt("Draw a minimal sunset icon"),
            &ImagesOptions {
                api_key: Some("sk-or-v1-img".to_owned()),
                ..ImagesOptions::default()
            },
        )
        .await;
    assert_eq!(via_models.stop_reason, StopReason::Stop);
    assert_eq!(
        transport.recorded_requests().await[0].url,
        "https://openrouter.ai/api/v1/chat/completions"
    );

    // Top-level `stream_with_transport` & `complete_simple_with_transport`
    transport.clear_recorded().await;
    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"data: {\"id\":\"cmpl_top\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Top-level stream OK\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4,\"total_tokens\":14}}\n\n".as_slice(),
            b"data: [DONE]\n\n".as_slice(),
        ]))
        .await;
    let oa_cmpl_model = make_test_model(
        Api::OpenAiCompletions,
        "openai",
        "gpt-4.1-mini",
        "https://api.openai.com/v1",
    );
    let simple_ctx = StreamContext {
        system_prompt: None,
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("hi"),
            timestamp: 1,
        })],
        tools: None,
    };
    let top_msg = complete_simple_with_transport(
        &oa_cmpl_model,
        &simple_ctx,
        &SimpleStreamOptions {
            stream: StreamOptions {
                api_key: Some("sk-top-level".to_owned()),
                ..StreamOptions::default()
            },
            ..SimpleStreamOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    )
    .await;
    assert_eq!(top_msg.stop_reason, StopReason::Stop);
    assert_eq!(
        rpi_ai::utils::assistant_content_text(&top_msg.content, ""),
        "Top-level stream OK"
    );
}

// ============================================================================
// 9. HTTP 4xx/5xx Error Normalization, Retry-After & Mid-Stream Cancellation
// ============================================================================

#[tokio::test]
async fn http_errors_retry_after_and_mid_stream_cancellation() {
    let transport = MockHttpTransport::strict();
    let model = make_test_model(
        Api::AnthropicMessages,
        "anthropic",
        "claude-sonnet-4-5",
        "https://api.anthropic.com",
    );
    let ctx = StreamContext {
        system_prompt: None,
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("hello"),
            timestamp: 1,
        })],
        tools: None,
    };

    // 9a. 429 rate limit with `Retry-After: 0.01` retries and succeeds on 2nd attempt!
    transport
        .enqueue(
            MockResponseSpec::json(
                429,
                &json!({ "error": { "type": "rate_limit_error", "message": "transient burst" } }),
            )
            .with_header("retry-after", "0.01"),
        )
        .await;
    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_retry_ok\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n".as_slice(),
            b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n".as_slice(),
            b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Recovered!\"}}\n\n".as_slice(),
            b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n".as_slice(),
            b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n".as_slice(),
            b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".as_slice(),
        ]))
        .await;

    let recovered = stream_with_transport(
        &model,
        &ctx,
        &StreamOptions {
            api_key: Some("sk-ant-retry".to_owned()),
            max_retries: Some(2),
            ..StreamOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    )
    .result()
    .await;
    assert_eq!(recovered.stop_reason, StopReason::Stop);
    assert_eq!(
        rpi_ai::utils::assistant_content_text(&recovered.content, ""),
        "Recovered!"
    );
    assert_eq!(transport.recorded_requests().await.len(), 2);

    // 9b. Non-retryable HTTP 400 surfaces structured provider error message immediately.
    transport.clear_recorded().await;
    transport
        .enqueue(MockResponseSpec::json(
            400,
            &json!({
                "type": "error",
                "error": {
                    "type": "invalid_request_error",
                    "message": "messages: roles must alternate"
                }
            }),
        ))
        .await;
    let bad_req = stream_with_transport(
        &model,
        &ctx,
        &StreamOptions {
            api_key: Some("sk-ant-400".to_owned()),
            max_retries: Some(3),
            ..StreamOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    )
    .result()
    .await;
    assert_eq!(bad_req.stop_reason, StopReason::Error);
    assert!(
        bad_req
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("messages: roles must alternate")
    );
    assert_eq!(transport.recorded_requests().await.len(), 1);

    // 9c. Mid-stream cancellation via `AbortController` terminates immediately with `StopReason::Aborted`.
    transport.clear_recorded().await;
    transport
        .enqueue(
            MockResponseSpec::sse_chunks([
                b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_abort\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n".as_slice(),
                b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n".as_slice(),
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Part 1\"}}\n\n".as_slice(),
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Part 2 never finishes\"}}\n\n".as_slice(),
            ])
            .with_chunk_delay_ms(40),
        )
        .await;

    let abort_ctrl = AbortController::new();
    let mut live_stream = stream_with_transport(
        &model,
        &ctx,
        &StreamOptions {
            api_key: Some("sk-ant-abort".to_owned()),
            signal: Some(abort_ctrl.signal()),
            ..StreamOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    );

    while let Some(ev) = live_stream.next().await {
        if matches!(ev, AssistantMessageEvent::TextDelta { .. }) {
            abort_ctrl.abort("operator pressed escape");
            break;
        }
    }
    let cancelled_msg = live_stream.result().await;
    assert_eq!(cancelled_msg.stop_reason, StopReason::Aborted);
}

// ============================================================================
// 10. KV Prefix-Cache Stability Across Multi-Turn & Warm-Fork Requests
// ============================================================================

#[tokio::test]
async fn kv_prefix_cache_byte_stability_across_turns_and_warm_forks() {
    let transport = MockHttpTransport::strict();
    let models = Models::with_builtin_providers(
        ModelsOptions {
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    );

    // Deliberately non-alphabetical tool order (`zeta_tool`, `alpha_tool`, `middle_tool`)
    // to prove wire adapters NEVER sort or mutate caller tool order!
    let tools = vec![
        Tool {
            name: "zeta_tool".to_owned(),
            description: "Zeta action".to_owned(),
            parameters: obj([("z", req(str_schema())), ("count", opt(int_schema()))]),
            constrained_sampling: None,
        },
        Tool {
            name: "alpha_tool".to_owned(),
            description: "Alpha action".to_owned(),
            parameters: obj([("a", req(str_schema()))]),
            constrained_sampling: None,
        },
        Tool {
            name: "middle_tool".to_owned(),
            description: "Middle action".to_owned(),
            parameters: obj([("m", req(str_schema()))]),
            constrained_sampling: None,
        },
    ];

    let ant_sse = [
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":50,\"output_tokens\":1}}}\n\n".as_slice(),
        b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n\n".as_slice(),
        b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"plan\"}}\n\n".as_slice(),
        b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_stable\"}}\n\n".as_slice(),
        b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n".as_slice(),
        b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n".as_slice(),
        b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Turn 1 response.\"}}\n\n".as_slice(),
        b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n".as_slice(),
        b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":8}}\n\n".as_slice(),
        b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".as_slice(),
    ];
    transport
        .enqueue(MockResponseSpec::sse_chunks(ant_sse))
        .await;
    transport
        .enqueue(MockResponseSpec::sse_chunks(ant_sse))
        .await;

    let ant_model = make_test_model(
        Api::AnthropicMessages,
        "anthropic",
        "claude-sonnet-4-5",
        "https://api.anthropic.com",
    );
    let oa_model = make_test_model(
        Api::OpenAiResponses,
        "openai",
        "gpt-5",
        "https://api.openai.com/v1",
    );
    assert!(!is_tool_choice_none_cache_safe(&ant_model));
    assert!(is_tool_choice_none_cache_safe(&oa_model));

    let mut ctx = StreamContext {
        system_prompt: Some("Stable prefix system prompt.".to_owned()),
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("Turn 1 question"),
            timestamp: 100,
        })],
        tools: Some(tools.clone()),
    };

    let turn_1_asst = models
        .complete_simple(
            &ant_model,
            &ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some("sk-ant-cache".to_owned()),
                    session_id: Some("sess_kv_stable".to_owned()),
                    ..StreamOptions::default()
                },
                reasoning: Some(ThinkingLevel::High),
                ..SimpleStreamOptions::default()
            },
        )
        .await;
    assert_eq!(turn_1_asst.stop_reason, StopReason::Stop);

    // Warm-fork Turn 2: use `resolve_cache_safe_fork_reasoning` so Anthropic's `thinking` config
    // doesn't invalidate the cached prefix!
    let fork_reasoning =
        resolve_cache_safe_fork_reasoning(&ant_model, Some(ModelThinkingLevel::High), false);
    assert_eq!(fork_reasoning, Some(ThinkingLevel::High));

    ctx.messages.push(Message::Assistant(turn_1_asst));
    ctx.messages.push(Message::User(UserMessage {
        content: UserContent::from("Turn 2 follow-up"),
        timestamp: 200,
    }));

    let _turn_2_asst = models
        .complete_simple(
            &ant_model,
            &ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some("sk-ant-cache".to_owned()),
                    session_id: Some("sess_kv_stable".to_owned()),
                    ..StreamOptions::default()
                },
                reasoning: fork_reasoning,
                ..SimpleStreamOptions::default()
            },
        )
        .await;

    let ant_reqs = transport.recorded_requests().await;
    let body_1 = ant_reqs[0].json_body.as_ref().unwrap();
    let body_2 = ant_reqs[1].json_body.as_ref().unwrap();

    // 1. Exact caller tool order preserved (`zeta_tool`, `alpha_tool`, `middle_tool`)!
    let tool_names_1: Vec<&str> = body_1["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names_1, vec!["zeta_tool", "alpha_tool", "middle_tool"]);

    // 2. Byte-identical `system`, `tools`, and `thinking` configuration across Turn 1 & Turn 2!
    assert_eq!(
        serde_json::to_vec(&body_1["system"]).unwrap(),
        serde_json::to_vec(&body_2["system"]).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&body_1["tools"]).unwrap(),
        serde_json::to_vec(&body_2["tools"]).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&body_1["thinking"]).unwrap(),
        serde_json::to_vec(&body_2["thinking"]).unwrap()
    );

    // 3. Turn 1 user message text prefix matches Turn 2's first message content!
    assert_eq!(body_2["messages"][0]["role"], json!("user"));
    assert_eq!(body_2["messages"][0]["content"], json!("Turn 1 question"));

    // Also verify OpenAI Responses `tool_choice: none` warm-fork cache stability:
    transport.clear_recorded().await;
    let oa_sse = [
        b"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"message\",\"id\":\"m_oa\",\"role\":\"assistant\",\"content\":[]}}\n\n".as_slice(),
        b"data: {\"type\":\"response.content_part.added\",\"part\":{\"type\":\"output_text\",\"text\":\"\"}}\n\n".as_slice(),
        b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Summary\"}}\n\n".as_slice(),
        b"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r_oa\",\"status\":\"completed\",\"usage\":{\"input_tokens\":30,\"output_tokens\":2,\"total_tokens\":32}}}\n\n".as_slice(),
    ];
    // Fix valid JSON in output_text.delta for OpenAI Responses
    let oa_sse_valid = [
        b"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"message\",\"id\":\"m_oa\",\"role\":\"assistant\",\"content\":[]}}\n\n".as_slice(),
        b"data: {\"type\":\"response.content_part.added\",\"part\":{\"type\":\"output_text\",\"text\":\"\"}}\n\n".as_slice(),
        b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Summary\"}\n\n".as_slice(),
        b"data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",\"id\":\"m_oa\"}}\n\n".as_slice(),
        b"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r_oa\",\"status\":\"completed\",\"usage\":{\"input_tokens\":30,\"output_tokens\":2,\"total_tokens\":32}}}\n\n".as_slice(),
    ];
    let _ = oa_sse;
    transport
        .enqueue(MockResponseSpec::sse_chunks(oa_sse_valid))
        .await;
    transport
        .enqueue(MockResponseSpec::sse_chunks(oa_sse_valid))
        .await;

    let oa_ctx = StreamContext {
        system_prompt: Some("Stable OpenAI instructions.".to_owned()),
        messages: vec![Message::User(UserMessage {
            content: UserContent::from("Summarize context"),
            timestamp: 100,
        })],
        tools: Some(tools),
    };
    let _ = models
        .complete_simple(
            &oa_model,
            &oa_ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some("sk-oa-cache".to_owned()),
                    session_id: Some("sess_oa_kv".to_owned()),
                    ..StreamOptions::default()
                },
                tool_choice: Some(ToolChoice::Auto),
                ..SimpleStreamOptions::default()
            },
        )
        .await;
    let _ = models
        .complete_simple(
            &oa_model,
            &oa_ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some("sk-oa-cache".to_owned()),
                    session_id: Some("sess_oa_kv".to_owned()),
                    ..StreamOptions::default()
                },
                // Summary fork disables tool execution with `tool_choice: none` while keeping `tools` identical!
                tool_choice: Some(ToolChoice::None),
                ..SimpleStreamOptions::default()
            },
        )
        .await;

    let oa_reqs = transport.recorded_requests().await;
    let oa_b1 = oa_reqs[0].json_body.as_ref().unwrap();
    let oa_b2 = oa_reqs[1].json_body.as_ref().unwrap();
    assert_eq!(
        serde_json::to_vec(&oa_b1["instructions"]).unwrap(),
        serde_json::to_vec(&oa_b2["instructions"]).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&oa_b1["tools"]).unwrap(),
        serde_json::to_vec(&oa_b2["tools"]).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&oa_b1["input"]).unwrap(),
        serde_json::to_vec(&oa_b2["input"]).unwrap()
    );
    assert_eq!(oa_b2["tool_choice"], json!("none"));
    // Verify AnyModel helper methods also work cleanly.
    let any_chat = AnyModel::Chat(oa_model);
    assert!(any_chat.as_chat().is_some());
    assert!(any_chat.as_image().is_none());
    assert!(any_chat.as_classifier().is_none());
}

// ============================================================================
// 11. Mistral Conversations (`mistral-conversations`) Wire Adapter
// ============================================================================

#[tokio::test]
async fn mistral_conversations_streaming_thinking_tools_and_id_normalization() {
    let transport = MockHttpTransport::strict();
    let models = Models::with_builtin_providers(
        ModelsOptions {
            load_builtin_catalog: false,
            ..ModelsOptions::default()
        },
        Arc::new(transport.clone()),
        None,
    );

    transport
        .enqueue(MockResponseSpec::sse_chunks([
            b"data: {\"id\":\"cmpl_mistral_1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":[{\"type\":\"thinking\",\"thinking\":[{\"type\":\"text\",\"text\":\"Checking Paris weather.\"}]}]},\"finish_reason\":null}]}\n\n".as_slice(),
            b"data: {\"id\":\"cmpl_mistral_1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"Let me look that up.\"}]},\"finish_reason\":null}]}\n\n".as_slice(),
            b"data: {\"id\":\"cmpl_mistral_1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"abc123456\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\\\"Par\"}}]},\"finish_reason\":null}]}\n\n".as_slice(),
            b"data: {\"id\":\"cmpl_mistral_1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"is\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":40,\"total_tokens\":240,\"prompt_tokens_details\":{\"cached_tokens\":120}}}\n\n".as_slice(),
            b"data: [DONE]\n\n".as_slice(),
        ]))
        .await;

    let mut mistral_model = make_test_model(
        Api::MistralConversations,
        "mistral",
        "mistral-large-latest",
        "https://api.mistral.ai",
    );
    mistral_model.reasoning = true;
    mistral_model.thinking_level_map = Some(BTreeMap::from([
        (ModelThinkingLevel::Off, Some("none".to_owned())),
        (ModelThinkingLevel::High, Some("high".to_owned())),
    ]));

    // Include a prior non-9-char tool call + result to verify Mistral 9-char ID normalization on replay.
    let mut prior_args = JsonObject::new();
    prior_args.insert("city".to_owned(), json!("Lyon"));
    let ctx = StreamContext {
        system_prompt: Some("You are helpful.".to_owned()),
        messages: vec![
            Message::User(UserMessage {
                content: UserContent::from("Weather in Lyon then Paris?"),
                timestamp: 1,
            }),
            Message::Assistant(rpi_ai::AssistantMessage {
                content: vec![AssistantContentBlock::ToolCall(ToolCall {
                    id: "call_long_anthropic_style_id_12345".to_owned(),
                    name: "get_weather".to_owned(),
                    arguments: prior_args,
                    thought_signature: None,
                    namespace: None,
                    arguments_error: None,
                })],
                api: Api::AnthropicMessages,
                provider: "anthropic".to_owned(),
                model: "claude-sonnet-4-5".to_owned(),
                response_model: None,
                response_id: None,
                provider_thinking_level: None,
                thinking_level: None,
                diagnostics: None,
                usage: Usage::default(),
                stop_reason: StopReason::ToolUse,
                deferred: None,
                error_message: None,
                raw_stop_reason: None,
                end_turn: None,
                timestamp: 2,
                duration_ms: None,
            }),
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "call_long_anthropic_style_id_12345".to_owned(),
                tool_name: "get_weather".to_owned(),
                content: vec![UserContentBlock::Text(TextContent::new("Sunny, 21C"))],
                details: None,
                is_error: false,
                usage: None,
                nested_calls: None,
                timestamp: 3,
                duration_ms: None,
            }),
        ],
        tools: Some(vec![make_weather_tool()]),
    };

    let msg = models
        .complete_simple(
            &mistral_model,
            &ctx,
            &SimpleStreamOptions {
                stream: StreamOptions {
                    api_key: Some("sk-mistral-test".to_owned()),
                    session_id: Some("sess_mistral_42".to_owned()),
                    ..StreamOptions::default()
                },
                reasoning: Some(ThinkingLevel::High),
                ..SimpleStreamOptions::default()
            },
        )
        .await;

    assert_eq!(msg.stop_reason, StopReason::ToolUse);
    assert_eq!(msg.response_id.as_deref(), Some("cmpl_mistral_1"));
    assert_eq!(msg.usage.input, 80); // 200 - 120 cached
    assert_eq!(msg.usage.cache_read, 120);
    assert_eq!(msg.usage.output, 40);
    assert_eq!(msg.usage.total_tokens, 240);
    assert!(matches!(
        &msg.content[0],
        AssistantContentBlock::Thinking(th) if th.thinking == "Checking Paris weather."
    ));
    assert!(matches!(
        &msg.content[1],
        AssistantContentBlock::Text(t) if t.text == "Let me look that up."
    ));
    assert!(matches!(
        &msg.content[2],
        AssistantContentBlock::ToolCall(tc)
            if tc.id == "abc123456" && tc.name == "get_weather" && tc.arguments["city"] == json!("Paris")
    ));

    let reqs = transport.recorded_requests().await;
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].url, "https://api.mistral.ai/v1/chat/completions");
    assert_eq!(reqs[0].header("authorization"), Some("Bearer sk-mistral-test"));
    assert_eq!(reqs[0].header("x-affinity"), Some("sess_mistral_42"));

    let body = reqs[0].json_body.as_ref().unwrap();
    assert_eq!(body["model"], json!("mistral-large-latest"));
    assert_eq!(body["prompt_cache_key"], json!("sess_mistral_42"));
    assert_eq!(body["reasoning_effort"], json!("high"));
    // Replayed cross-provider tool call ID must be normalized to 9 alphanumeric chars and match tool result.
    let replayed_asst_id = body["messages"][2]["tool_calls"][0]["id"].as_str().unwrap();
    let replayed_tool_id = body["messages"][3]["tool_call_id"].as_str().unwrap();
    assert_eq!(replayed_asst_id.len(), 9);
    assert!(replayed_asst_id.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_eq!(replayed_asst_id, replayed_tool_id);
}
