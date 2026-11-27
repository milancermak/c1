#![no_main]

use std::net::IpAddr;

use arbitrary::Arbitrary;
use c1_cored::mcp_ssrf::{
    validate_cimd_url, validate_mcp_oauth_url_syntax, validate_mcp_url_syntax,
};
use c1_execd::proxy::{
    host_matches_network_allowlist, host_matches_secret_allowlist, normalize_host,
};
use c1_proto::core::{
    EgressIpClass, classify_egress_ip, egress_host_matches_pattern,
    is_forbidden_metadata_hostname, normalize_egress_host_pattern, parse_legacy_ipv4,
};
use libfuzzer_sys::fuzz_target;
use url::Host;

#[derive(Debug, Arbitrary)]
struct SsrfFuzzInput {
    raw_url: String,
    host: String,
    pattern: String,
}

fuzz_target!(|input: SsrfFuzzInput| {
    // 1. MCP URL validator invariants (`allow_private_network = false`).
    if let Ok(parsed) = validate_mcp_url_syntax(&input.raw_url, false) {
        assert!(
            matches!(parsed.scheme(), "http" | "https"),
            "unexpected scheme accepted: {}",
            parsed.scheme()
        );
        assert!(parsed.username().is_empty(), "userinfo username accepted");
        assert!(parsed.password().is_none(), "userinfo password accepted");
        assert!(parsed.fragment().is_none(), "fragment accepted");
        if let Some(h) = parsed.host_str() {
            assert!(
                !is_forbidden_metadata_hostname(h),
                "metadata host accepted: {h}"
            );
        }
        match parsed.host() {
            Some(Host::Ipv4(v4)) => {
                assert_eq!(
                    classify_egress_ip(IpAddr::V4(v4)),
                    EgressIpClass::PublicGlobal,
                    "non-public IPv4 accepted with allow_private_network=false: {v4}"
                );
            }
            Some(Host::Ipv6(v6)) => {
                assert_eq!(
                    classify_egress_ip(IpAddr::V6(v6)),
                    EgressIpClass::PublicGlobal,
                    "non-public IPv6 accepted with allow_private_network=false: {v6}"
                );
            }
            Some(Host::Domain(_)) => {}
            None => panic!("accepted URL without host: {}", input.raw_url),
        }
    }
    let _ = validate_mcp_url_syntax(&input.raw_url, true);

    // 2. OAuth URL validator: with allow_private_network=false, plaintext http:// is ALWAYS forbidden.
    if let Ok(parsed) = validate_mcp_oauth_url_syntax(&input.raw_url, false) {
        assert_eq!(
            parsed.scheme(),
            "https",
            "non-https OAuth URL accepted without private network: {parsed}"
        );
    }
    let _ = validate_mcp_oauth_url_syntax(&input.raw_url, true);

    // 3. CIMD URL validator: must be https:// with non-root path when allow_private_network=false.
    if let Ok(norm) = validate_cimd_url(&input.raw_url, false) {
        let parsed = url::Url::parse(&norm).expect("validated CIMD URL must parse");
        assert_eq!(parsed.scheme(), "https");
        assert_ne!(parsed.path(), "/", "root path accepted for CIMD: {norm}");
    }
    let _ = validate_cimd_url(&input.raw_url, true);

    // 4. Legacy IPv4 & host/allowlist normalizers.
    let _ = parse_legacy_ipv4(&input.host);
    let _ = normalize_egress_host_pattern(&input.pattern);
    let _ = egress_host_matches_pattern(&input.host, &input.pattern);

    if let Some(norm_host) = normalize_host(&input.host) {
        assert!(!norm_host.is_empty());
        assert!(norm_host.len() <= 253);
        assert!(
            !norm_host.chars().any(|c| c.is_control() || c.is_whitespace()),
            "normalized host contained control/whitespace: {norm_host:?}"
        );
    }

    // Secret allowlist must NEVER accept bare `*`.
    assert!(
        !host_matches_secret_allowlist(&input.host, &["*".to_owned()]),
        "secret allowlist matched bare wildcard for host {:?}",
        input.host
    );

    // Wildcard `*.<domain>` must NEVER match bare `<domain>`.
    let patterns = vec![input.pattern.clone()];
    let _ = host_matches_network_allowlist(&input.host, &patterns);
    let _ = host_matches_secret_allowlist(&input.host, &patterns);
    if let Some(apex) = input.pattern.trim().strip_prefix("*.") {
        if !apex.is_empty() {
            assert!(
                !host_matches_secret_allowlist(apex, &patterns),
                "wildcard {:?} matched bare apex {:?}",
                input.pattern,
                apex
            );
        }
    }
});
