pub mod error_body;
pub mod estimate;
pub mod identity;
pub mod json_parse;
pub mod models_error;
pub mod overflow;
pub mod retry;
pub mod sanitize_unicode;
pub mod streaming_json;
pub mod text;
pub mod transcript;
pub mod validation;

pub use crate::event_stream::{
    AssistantMessageEvent, AssistantMessageEventStream, AssistantMessageEventStreamWriter,
    create_assistant_message_event_stream,
};
pub use crate::telemetry::{ModelRequestObserver, ai_telemetry_schema, observe_model_request};
pub use error_body::{
    MAX_PROVIDER_ERROR_BODY_CHARS, NormalizedProviderError, format_provider_error,
    normalize_provider_error, truncate_error_text,
};
pub use estimate::{
    CHARS_PER_TOKEN, ContextTokenEstimate, ESTIMATED_IMAGE_CHARS, calculate_context_tokens,
    estimate_context_tokens, estimate_message_tokens, estimate_text_tokens,
};
pub use identity::{
    ClientAttribution, ClientIdentity, PI_AI_VERSION, UserAgentMode, format_user_agent,
    get_attribution_headers, get_client_version, get_identity_headers,
    get_opencode_session_headers, merge_client_identity, pi_attribution,
};
pub use json_parse::{
    ParsedToolCallArguments, parse_json_with_repair, parse_streaming_json,
    parse_tool_call_arguments, repair_json,
};
pub use models_error::{ModelsError, ModelsErrorCode};
pub use overflow::{is_context_overflow, is_recoverable_length};
pub use retry::{
    DEFAULT_MAX_AGENT_RETRY_DELAY_MS, RetryPolicy, compute_retry_delay_ms,
    is_retryable_assistant_error, parse_retry_after_ms, retry_assistant_call,
};
pub use sanitize_unicode::{sanitize_surrogates, sanitize_utf16_surrogates};
pub use streaming_json::{
    ReplacedToolArguments, StreamingJsonChange, StreamingJsonParser, StreamingPathSegment,
    ToolCallArgumentsStream,
};
pub use text::{
    assistant_content_text, get_system_message_text, owned_slice, render_system_message_update,
    system_content_text, user_content_text,
};
pub use transcript::{
    SplitErrorToolImages, ToolStateChanges, TranscriptToolResolution, TranscriptToolSupport,
    collapse_system_messages, create_initial_system_message, declarations_equal,
    get_current_system_message, get_current_system_prompt, get_current_tools, get_declared_tools,
    get_initial_system_message, get_tool_state_changes, has_non_additive_tool_changes,
    has_tool_redefinitions, lead_with_system, normalize_context, resolve_transcript,
    resolve_transcript_tools, sanitize_tool_call_id, split_error_tool_result_images,
    to_tool_declaration, transform_messages, without_initial_system_message,
};
pub use validation::{validate_and_coerce, validate_tool_arguments, validate_tool_call};
