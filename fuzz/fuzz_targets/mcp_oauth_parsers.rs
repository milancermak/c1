#![no_main]

use arbitrary::Arbitrary;
use c1_cored::mcp_oauth::{parse_www_authenticate_headers, validate_prm_resource_matches};
use c1_proto::oauth_loopback::{extract_query_param_from_url, validate_loopback_redirect_uri};
use libfuzzer_sys::fuzz_target;
use url::{Host, Url};

#[derive(Debug, Arbitrary)]
struct OAuthFuzzInput {
    headers: Vec<String>,
    server_url: String,
    prm_resource: String,
    redirect_uri: String,
    query_url: String,
    query_key: String,
}

fuzz_target!(|input: OAuthFuzzInput| {
    // 1. RFC 6750 / RFC 9728 WWW-Authenticate header parser.
    let slices: Vec<&str> = input.headers.iter().take(8).map(String::as_str).collect();
    if let Some(challenge) = parse_www_authenticate_headers(slices) {
        assert!(!challenge.is_empty(), "empty challenge returned as Some");
    }

    // 2. RFC 8707 Protected Resource Metadata matching.
    let _ = validate_prm_resource_matches(&input.server_url, &input.prm_resource);

    // 3. Loopback redirect URI validator: MUST strictly enforce http:// + loopback host, no userinfo/fragment.
    if let Ok(validated) = validate_loopback_redirect_uri(&input.redirect_uri) {
        let parsed = Url::parse(&validated).expect("validated redirect URI must parse");
        assert_eq!(parsed.scheme(), "http", "non-http loopback redirect: {validated}");
        assert!(parsed.username().is_empty(), "userinfo in redirect URI: {validated}");
        assert!(parsed.password().is_none(), "password in redirect URI: {validated}");
        assert!(parsed.fragment().is_none(), "fragment in redirect URI: {validated}");
        let is_loopback = match parsed.host() {
            Some(Host::Ipv4(v4)) => v4.is_loopback(),
            Some(Host::Ipv6(v6)) => v6.is_loopback(),
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        assert!(
            is_loopback,
            "non-loopback redirect URI accepted: {validated}"
        );
    }

    // 4. Query parameter extractor.
    let _ = extract_query_param_from_url(&input.query_url, &input.query_key);
});
