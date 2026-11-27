#![no_main]

use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use c1_cored::mcp_secrets::{
    McpOAuthCredentials, McpSecretBundle, fingerprint_secret_bundle, is_disallowed_mcp_env_key,
    is_forbidden_mcp_header_name, is_safe_mcp_env_key, is_valid_mcp_header_name,
    normalize_secret_bundle, verify_secret_host_allowed,
};
use c1_execd::proxy::{
    detect_placeholder_violation, is_hop_by_hop_header, sanitize_response_headers,
    validate_bound_secrets,
};
use c1_proto::exec::{ProxySecretBinding, SecretValue};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct SecretProxyFuzzInput {
    bearer: Option<String>,
    headers: Vec<(String, String)>,
    env: Vec<(String, String)>,
    allowed_hosts: Vec<String>,
    oauth_access: Option<String>,
    oauth_refresh: Option<String>,
    target_host: String,
    placeholder: String,
    secret_val: String,
    header_name: String,
    uri_bytes: Vec<u8>,
    body_bytes: Vec<u8>,
    is_head: bool,
    status_code: u16,
    is_cleartext_http: bool,
}

fuzz_target!(|input: SecretProxyFuzzInput| {
    // 1. Core MCP secret bundle normalization invariants.
    let mut oauth = McpOAuthCredentials::default();
    oauth.access_token = input.oauth_access.clone();
    oauth.refresh_token = input.oauth_refresh.clone();
    let bundle = McpSecretBundle {
        bearer_token: input.bearer.clone(),
        headers: input.headers.iter().take(8).cloned().collect::<BTreeMap<_, _>>(),
        env: input.env.iter().take(8).cloned().collect::<BTreeMap<_, _>>(),
        allowed_hosts: input.allowed_hosts.iter().take(6).cloned().collect(),
        oauth: if input.oauth_access.is_some() || input.oauth_refresh.is_some() {
            Some(oauth)
        } else {
            None
        },
    };
    let _ = fingerprint_secret_bundle(Some(&bundle));
    let _ = verify_secret_host_allowed(&bundle, &input.target_host);

    if let Ok((norm, _meta)) = normalize_secret_bundle(&bundle) {
        if let Some(ref tok) = norm.bearer_token {
            assert!(!tok.chars().any(|c| matches!(c, '\r' | '\n' | '\0')));
        }
        for (k, v) in &norm.headers {
            assert!(is_valid_mcp_header_name(k), "invalid header survived: {k:?}");
            assert!(!is_forbidden_mcp_header_name(k), "forbidden header survived: {k:?}");
            assert!(!v.chars().any(|c| matches!(c, '\r' | '\n' | '\0')));
        }
        for (k, v) in &norm.env {
            assert!(is_safe_mcp_env_key(k), "unsafe env key survived: {k:?}");
            assert!(!is_disallowed_mcp_env_key(k), "disallowed env key survived: {k:?}");
            assert!(!v.contains('\0'), "NUL survived in env value");
            if !norm.allowed_hosts.is_empty() {
                assert!(
                    !v.chars().any(|c| matches!(c, '\r' | '\n')),
                    "CR/LF survived in proxy-bound env value"
                );
            }
        }
    }

    // 2. Executor proxy bound-secret validation & placeholder violation detection.
    let binding = ProxySecretBinding {
        placeholder_token: input.placeholder.clone(),
        header_name: input.header_name.clone(),
        secret_material: SecretValue::new(input.secret_val.clone()),
        allowed_hosts: input.allowed_hosts.iter().take(4).cloned().collect(),
    };
    let bindings = [binding];
    let _ = validate_bound_secrets(&bindings);

    let mut hdr_map = HeaderMap::new();
    for (k, v) in input.headers.iter().take(8) {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            hdr_map.append(hn, hv);
        }
    }

    let _ = detect_placeholder_violation(
        &bindings,
        &input.target_host,
        &input.uri_bytes,
        &hdr_map,
        &input.body_bytes,
        input.is_cleartext_http,
    );

    // Cleartext HTTP MUST always block when a valid-length placeholder appears in URI or body.
    if input.placeholder.len() >= 16 {
        let tok_bytes = input.placeholder.as_bytes();
        let blocked_uri = detect_placeholder_violation(
            &bindings,
            &input.target_host,
            tok_bytes,
            &HeaderMap::new(),
            b"",
            true,
        );
        assert!(
            blocked_uri.is_some(),
            "cleartext HTTP failed to block placeholder in URI"
        );
    }

    // 3. Response header sanitizer must ALWAYS strip every standard hop-by-hop header.
    let status = StatusCode::from_u16(input.status_code).unwrap_or(StatusCode::OK);
    let mut san = hdr_map;
    sanitize_response_headers(&mut san, input.is_head, status);
    for hop in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    ] {
        assert!(
            !san.contains_key(hop),
            "hop-by-hop header {hop} survived sanitization"
        );
        assert!(is_hop_by_hop_header(hop, &[]));
    }
    if !input.is_head && !matches!(status.as_u16(), 100..=199 | 204 | 304) {
        assert!(
            !san.contains_key("content-length"),
            "content-length survived sanitization on status {status}"
        );
    }
});
