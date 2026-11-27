use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use c1_proto::browser::BrowserChallengeInfo;
use c1_proto::core::{
    EgressIpClass, classify_egress_ip, egress_host_matches_pattern, is_forbidden_metadata_hostname,
    parse_legacy_ipv4,
};
use tokio::net::lookup_host;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavigationPolicyError {
    InvalidUrl(String),
    ForbiddenScheme(String),
    SiteBlocked(String),
    SsrfBlocked(String),
}

impl NavigationPolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "invalid_url",
            Self::ForbiddenScheme(_) => "forbidden_scheme",
            Self::SiteBlocked(_) => "site_blocked",
            Self::SsrfBlocked(_) => "ssrf_blocked",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::InvalidUrl(m)
            | Self::ForbiddenScheme(m)
            | Self::SiteBlocked(m)
            | Self::SsrfBlocked(m) => m,
        }
    }
}

fn origin_or_host_matches(url: &Url, host_lower: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" {
        return true;
    }
    if pat.contains("://") {
        let Ok(pat_url) = Url::parse(&pat) else {
            return false;
        };
        if pat_url.scheme() != url.scheme() {
            return false;
        }
        let Some(pat_host) = pat_url.host_str() else {
            return false;
        };
        if !egress_host_matches_pattern(host_lower, pat_host) {
            return false;
        }
        if let Some(pat_port) = pat_url.port() {
            return url.port_or_known_default() == Some(pat_port);
        }
        true
    } else {
        egress_host_matches_pattern(host_lower, &pat)
    }
}

/// Normalizes a user/agent supplied URL (leaving explicit schemes intact; rejecting bare search
/// queries or unsafe schemes) and validates it against site allow/block policies and DNS-resolved
/// SSRF IP rules.
pub async fn validate_navigation_url(
    raw_url: &str,
    allow_private_network: bool,
    allowed_origins: &[String],
    blocked_origins: &[String],
) -> Result<String, NavigationPolicyError> {
    let trimmed = raw_url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok("about:blank".to_owned());
    }
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) || trimmed.contains('\\') {
        return Err(NavigationPolicyError::InvalidUrl(format!(
            "invalid navigation URL '{trimmed}'"
        )));
    }

    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let raw_host_part = authority.rsplit('@').next().unwrap_or(authority);
        let unbracketed_raw = if raw_host_part.starts_with('[') {
            raw_host_part
                .split_once(']')
                .map_or(raw_host_part, |(inside, _)| &inside[1..])
        } else {
            raw_host_part
                .rsplit_once(':')
                .map_or(raw_host_part, |(h, _)| h)
        };
        let raw_lower = unbracketed_raw.trim_end_matches('.').to_ascii_lowercase();
        if !raw_lower.is_empty()
            && raw_lower.parse::<IpAddr>().is_err()
            && parse_legacy_ipv4(&raw_lower).is_some()
        {
            return Err(NavigationPolicyError::SsrfBlocked(format!(
                "non-canonical IPv4 literal '{raw_lower}' is forbidden"
            )));
        }
    }

    let parsed = Url::parse(trimmed).map_err(|err| {
        NavigationPolicyError::InvalidUrl(format!(
            "invalid URL '{trimmed}' ({err}); include an explicit https:// or http:// scheme"
        ))
    })?;

    match parsed.scheme() {
        "https" | "http" => {}
        other => {
            return Err(NavigationPolicyError::ForbiddenScheme(format!(
                "scheme '{other}://' is forbidden in c1-browser (only https://, http://, and about:blank are allowed)"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NavigationPolicyError::InvalidUrl(
            "URLs containing userinfo ('user:pass@') are forbidden".to_owned(),
        ));
    }

    let Some(raw_host) = parsed.host_str() else {
        return Err(NavigationPolicyError::InvalidUrl(
            "URL missing hostname".to_owned(),
        ));
    };
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let host_lower = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();

    if host_lower.is_empty() {
        return Err(NavigationPolicyError::InvalidUrl(
            "URL hostname cannot be empty".to_owned(),
        ));
    }

    if is_forbidden_metadata_hostname(&host_lower) {
        return Err(NavigationPolicyError::SsrfBlocked(format!(
            "blocked cloud metadata hostname '{host_lower}'"
        )));
    }

    // Check explicit blocked_origins FIRST (deny always wins over allow).
    for pattern in blocked_origins {
        if origin_or_host_matches(&parsed, &host_lower, pattern) {
            return Err(NavigationPolicyError::SiteBlocked(format!(
                "navigation to '{host_lower}' is blocked by site policy ('{pattern}')"
            )));
        }
    }

    if !allowed_origins.is_empty()
        && !allowed_origins
            .iter()
            .any(|pattern| origin_or_host_matches(&parsed, &host_lower, pattern))
    {
        return Err(NavigationPolicyError::SiteBlocked(format!(
            "navigation to '{host_lower}' is outside allowed_origins"
        )));
    }

    // Reject non-canonical octal/hex/integer IPv4 literals unless they parse cleanly as standard IP.
    if host_lower.parse::<IpAddr>().is_err() && parse_legacy_ipv4(&host_lower).is_some() {
        return Err(NavigationPolicyError::SsrfBlocked(format!(
            "non-canonical IPv4 literal '{host_lower}' is forbidden"
        )));
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        check_ip_allowed(ip, &host_lower, allow_private_network)?;
    } else {
        let resolved: Vec<SocketAddr> = lookup_host((host_lower.as_str(), port))
            .await
            .map_err(|err| {
                NavigationPolicyError::SsrfBlocked(format!(
                    "DNS resolution failed for '{host_lower}': {err}"
                ))
            })?
            .collect();
        if resolved.is_empty() {
            return Err(NavigationPolicyError::SsrfBlocked(format!(
                "DNS resolution returned zero addresses for '{host_lower}'"
            )));
        }
        for addr in resolved {
            check_ip_allowed(addr.ip(), &host_lower, allow_private_network)?;
        }
    }

    Ok(parsed.into())
}

pub fn check_ip_allowed(
    ip: IpAddr,
    host_label: &str,
    allow_private_network: bool,
) -> Result<(), NavigationPolicyError> {
    match classify_egress_ip(ip) {
        EgressIpClass::PublicGlobal => Ok(()),
        EgressIpClass::AlwaysBlockedMetadataOrSpecial => {
            Err(NavigationPolicyError::SsrfBlocked(format!(
                "blocked cloud metadata / link-local / non-routable IP {ip} for '{host_label}'"
            )))
        }
        EgressIpClass::PrivateOrLoopback => {
            if allow_private_network {
                Ok(())
            } else {
                Err(NavigationPolicyError::SsrfBlocked(format!(
                    "blocked private/loopback IP {ip} for '{host_label}' (enable allow_private_network for local dev servers)"
                )))
            }
        }
    }
}

/// Programmatically detects anti-bot / cloud-IP challenge walls from HTTP status, response headers,
/// page title, and body excerpt so Core/Client can offer local-Executor placement or human handoff.
pub fn detect_bot_challenge(
    status_code: Option<u16>,
    headers: &BTreeMap<String, String>,
    title: &str,
    body_excerpt: &str,
) -> Option<BrowserChallengeInfo> {
    let lower_headers: BTreeMap<String, String> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_ascii_lowercase()))
        .collect();
    let title_lower = title.trim().to_ascii_lowercase();
    let body_lower = body_excerpt.to_ascii_lowercase();

    if lower_headers
        .get("cf-mitigated")
        .is_some_and(|v| v.contains("challenge"))
        || ((status_code == Some(403) || status_code == Some(503))
            && (title_lower == "just a moment..."
                || body_lower.contains("challenges.cloudflare.com/turnstile")))
    {
        return Some(BrowserChallengeInfo {
            vendor: "cloudflare".to_owned(),
            status_code,
            reason: "Cloudflare challenge wall detected".to_owned(),
        });
    }

    if lower_headers.contains_key("x-datadome")
        || lower_headers.contains_key("x-datadome-cid")
        || body_lower.contains("geo.captcha-delivery.com")
    {
        return Some(BrowserChallengeInfo {
            vendor: "datadome".to_owned(),
            status_code,
            reason: "DataDome anti-bot wall detected".to_owned(),
        });
    }

    if lower_headers.contains_key("x-px-blocked")
        || body_lower.contains("perimeterx")
        || body_lower.contains("px-captcha")
    {
        return Some(BrowserChallengeInfo {
            vendor: "perimeterx".to_owned(),
            status_code,
            reason: "PerimeterX / HUMAN challenge detected".to_owned(),
        });
    }

    if lower_headers.contains_key("x-kpsdk-ct") {
        return Some(BrowserChallengeInfo {
            vendor: "kasada".to_owned(),
            status_code,
            reason: "Kasada bot protection challenge detected".to_owned(),
        });
    }

    if body_lower.contains("arkoselabs.com") || body_lower.contains("funcaptcha") {
        return Some(BrowserChallengeInfo {
            vendor: "arkose".to_owned(),
            status_code,
            reason: "Arkose Labs interactive challenge detected".to_owned(),
        });
    }

    if status_code == Some(403)
        && lower_headers
            .get("server")
            .is_some_and(|s| s.contains("akamaighost") || s.contains("akamai"))
    {
        return Some(BrowserChallengeInfo {
            vendor: "akamai".to_owned(),
            status_code,
            reason: "Akamai Bot Manager 403 block detected".to_owned(),
        });
    }

    None
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ssrf_and_scheme_and_origin_policies_fail_closed() {
        assert_eq!(
            validate_navigation_url("about:blank", false, &[], &[])
                .await
                .unwrap(),
            "about:blank"
        );

        // Forbidden schemes & userinfo.
        for bad in [
            "file:///etc/passwd",
            "chrome://settings",
            "javascript:alert(1)",
            "data:text/html,hi",
        ] {
            let err = validate_navigation_url(bad, true, &[], &[])
                .await
                .unwrap_err();
            assert_eq!(err.code(), "forbidden_scheme", "case {bad}");
        }
        assert_eq!(
            validate_navigation_url("https://user:pass@1.1.1.1/", true, &[], &[])
                .await
                .unwrap_err()
                .code(),
            "invalid_url"
        );

        // Cloud metadata is blocked unconditionally even when allow_private_network == true!
        for meta in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/",
            "http://metadata.google.internal/",
        ] {
            let err = validate_navigation_url(meta, true, &[], &[])
                .await
                .unwrap_err();
            assert_eq!(err.code(), "ssrf_blocked", "metadata must block: {meta}");
        }

        // Loopback & RFC1918 blocked by default, allowed when allow_private_network == true.
        assert_eq!(
            validate_navigation_url("http://127.0.0.1:3000/", false, &[], &[])
                .await
                .unwrap_err()
                .code(),
            "ssrf_blocked"
        );
        assert!(
            validate_navigation_url("http://127.0.0.1:3000/", true, &[], &[])
                .await
                .is_ok()
        );

        // Legacy octal/integer IPv4 spoofing blocked.
        assert_eq!(
            validate_navigation_url("http://2130706433/", true, &[], &[])
                .await
                .unwrap_err()
                .code(),
            "ssrf_blocked"
        );

        // Site allow/block rules (deny wins over allow).
        let allowed = vec!["127.0.0.1".to_owned()];
        let blocked = vec!["http://127.0.0.1:9999".to_owned()];
        assert!(
            validate_navigation_url("http://127.0.0.1:3000/ok", true, &allowed, &blocked)
                .await
                .is_ok()
        );
        assert_eq!(
            validate_navigation_url("http://127.0.0.1:9999/secret", true, &allowed, &blocked)
                .await
                .unwrap_err()
                .code(),
            "site_blocked"
        );
    }

    #[test]
    fn bot_challenge_detector_identifies_cloudflare_datadome_and_arkose() {
        let mut cf_headers = BTreeMap::new();
        cf_headers.insert("cf-mitigated".to_owned(), "challenge".to_owned());
        let cf = detect_bot_challenge(Some(403), &cf_headers, "Just a moment...", "").unwrap();
        assert_eq!(cf.vendor, "cloudflare");

        let mut dd_headers = BTreeMap::new();
        dd_headers.insert("X-DataDome".to_owned(), "protected".to_owned());
        let dd = detect_bot_challenge(Some(403), &dd_headers, "Blocked", "").unwrap();
        assert_eq!(dd.vendor, "datadome");

        let ark = detect_bot_challenge(
            Some(200),
            &BTreeMap::new(),
            "Authenticate",
            "<iframe src='https://client-api.arkoselabs.com/v2/'></iframe>",
        )
        .unwrap();
        assert_eq!(ark.vendor, "arkose");

        assert!(detect_bot_challenge(Some(200), &BTreeMap::new(), "Example Domain", "hello").is_none());
    }
}
