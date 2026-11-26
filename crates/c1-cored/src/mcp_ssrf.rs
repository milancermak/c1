//! SSRF validation and DNS-pinned HTTP client builder for Streamable HTTP MCP servers.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use c1_proto::core::{is_forbidden_metadata_hostname, parse_legacy_ipv4};
use url::{Host, Url};

pub const MCP_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const MCP_DEFAULT_CONNECT_TIMEOUT_MS: u64 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClassification {
    Public,
    Private,
    Metadata,
    Disallowed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMcpUrl {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub is_domain: bool,
    pub resolved_addrs: Vec<SocketAddr>,
}

fn classify_ipv4(octets: [u8; 4]) -> IpClassification {
    let [a, b, c, d] = octets;
    // Cloud metadata endpoints (AWS/GCP/Azure 169.254.169.254, ECS 169.254.170.2, Alibaba 100.100.100.200).
    if (a == 169 && b == 254 && ((c == 169 && d == 254) || (c == 170 && d == 2)))
        || (a == 100 && b == 100 && c == 100 && d == 200)
    {
        return IpClassification::Metadata;
    }
    // 0.0.0.0/8 (unspecified), 169.254.0.0/16 (link-local), 192.0.0.0/24 (IETF),
    // 192.0.2.0/24 / 198.51.100.0/24 / 203.0.113.0/24 (TEST-NET), 224.0.0.0/4+ (multicast/reserved/broadcast).
    if a == 0
        || (a == 169 && b == 254)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
    {
        return IpClassification::Disallowed;
    }
    // Loopback 127.0.0.0/8, RFC1918 10/8, 172.16/12, 192.168/16, CGNAT 100.64/10, benchmark 198.18/15.
    if a == 127
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
    {
        return IpClassification::Private;
    }
    IpClassification::Public
}

fn embedded_ipv4_octets(hi: u16, lo: u16) -> [u8; 4] {
    [
        ((hi >> 8) & 0xff) as u8,
        (hi & 0xff) as u8,
        ((lo >> 8) & 0xff) as u8,
        (lo & 0xff) as u8,
    ]
}

fn classify_embedded_ipv4_strict(hi: u16, lo: u16) -> IpClassification {
    let embedded = classify_ipv4(embedded_ipv4_octets(hi, lo));
    if embedded == IpClassification::Metadata {
        IpClassification::Metadata
    } else {
        IpClassification::Disallowed
    }
}

fn classify_ipv6(v6: Ipv6Addr) -> IpClassification {
    let [g0, g1, g2, g3, g4, g5, g6, g7] = v6.segments();

    // AWS IMDSv2 IPv6 endpoint fd00:ec2::254.
    if g0 == 0xfd00
        && g1 == 0x0ec2
        && g2 == 0
        && g3 == 0
        && g4 == 0
        && g5 == 0
        && g6 == 0
        && g7 == 0x0254
    {
        return IpClassification::Metadata;
    }
    // Unspecified ::
    if g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0 && g5 == 0 && g6 == 0 && g7 == 0 {
        return IpClassification::Disallowed;
    }
    // Loopback ::1
    if g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0 && g5 == 0 && g6 == 0 && g7 == 1 {
        return IpClassification::Private;
    }
    // IPv4-mapped (::ffff:0:0/96) and well-known NAT64 (64:ff9b::/96):
    // preserve Metadata/Disallowed strictly and treat any remaining transition-mapped IP as Private
    // so ::ffff:... is never allowed when allow_private_network == false.
    if (g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0 && g5 == 0xffff)
        || (g0 == 0x0064 && g1 == 0xff9b && g2 == 0 && g3 == 0 && g4 == 0 && g5 == 0)
    {
        return match classify_ipv4(embedded_ipv4_octets(g6, g7)) {
            IpClassification::Metadata => IpClassification::Metadata,
            IpClassification::Disallowed => IpClassification::Disallowed,
            IpClassification::Private | IpClassification::Public => IpClassification::Private,
        };
    }
    // Deprecated IPv4-compatible (::/96), SIIT IPv4-translated (::ffff:0:0:0/96), and RFC 8215 local-use NAT64 (64:ff9b:1::/48).
    if (g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0 && g5 == 0)
        || (g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0 && g4 == 0xffff && g5 == 0)
        || (g0 == 0x0064 && g1 == 0xff9b && g2 == 0x0001)
    {
        return classify_embedded_ipv4_strict(g6, g7);
    }
    // 6to4 (2002::/16) embeds an IPv4 address in g1..g2; block unconditionally (preserving metadata classification).
    if g0 == 0x2002 {
        return classify_embedded_ipv4_strict(g1, g2);
    }
    // Teredo (2001::/32), benchmarking (2001:2::/48), documentation (2001:db8::/32), discard-only (100::/64).
    if (g0 == 0x2001 && g1 == 0)
        || (g0 == 0x2001 && g1 == 0x0002 && g2 == 0)
        || (g0 == 0x2001 && g1 == 0x0db8)
        || (g0 == 0x0100 && g1 == 0 && g2 == 0 && g3 == 0)
    {
        return IpClassification::Disallowed;
    }
    // Link-local fe80::/10, deprecated site-local fec0::/10, or multicast ff00::/8.
    if (g0 & 0xffc0) == 0xfe80 || (g0 & 0xffc0) == 0xfec0 || (g0 & 0xff00) == 0xff00 {
        return IpClassification::Disallowed;
    }
    // Unique local fc00::/7.
    if (g0 & 0xfe00) == 0xfc00 {
        return IpClassification::Private;
    }
    IpClassification::Public
}

pub fn classify_ip(ip: IpAddr) -> IpClassification {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4.octets()),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

pub fn classify_ip_address(raw: &str) -> IpClassification {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = match unbracketed.find('%') {
        Some(idx) => &unbracketed[..idx],
        None => unbracketed,
    };
    if let Ok(v4) = Ipv4Addr::from_str(without_zone) {
        return classify_ipv4(v4.octets());
    }
    if let Ok(v6) = Ipv6Addr::from_str(without_zone) {
        return classify_ipv6(v6);
    }
    IpClassification::Disallowed
}

pub fn is_metadata_hostname(raw_host: &str) -> bool {
    if is_forbidden_metadata_hostname(raw_host) {
        return true;
    }
    let clean = raw_host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "169.254.169.254" | "169.254.170.2" | "100.100.100.200" | "fd00:ec2::254"
    )
}

fn validate_resolved_ip_for_scheme(
    ip: IpAddr,
    scheme: &str,
    allow_private_network: bool,
    display_target: &str,
) -> Result<(), String> {
    match classify_ip(ip) {
        IpClassification::Metadata => Err(format!(
            "SSRF policy rejected MCP target {display_target}: Blocked cloud metadata IP address {ip}"
        )),
        IpClassification::Disallowed => Err(format!(
            "SSRF policy rejected MCP target {display_target}: Blocked non-routable/reserved IP address {ip}"
        )),
        IpClassification::Private => {
            if allow_private_network {
                Ok(())
            } else {
                Err(format!(
                    "SSRF policy rejected MCP target {display_target}: Blocked private/loopback IP address {ip} (enable allow_private_network to permit local/LAN MCP servers)"
                ))
            }
        }
        IpClassification::Public => {
            if scheme == "http" {
                Err(format!(
                    "SSRF policy rejected MCP target {display_target}: plaintext http:// is forbidden on external/public host {ip}; use https://"
                ))
            } else {
                Ok(())
            }
        }
    }
}

fn extract_raw_authority(raw_url: &str) -> Option<&str> {
    let trimmed = raw_url.trim();
    let after_scheme = trimmed.split_once("://")?.1;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    Some(authority)
}

fn extract_raw_authority_host(raw_url: &str) -> Option<&str> {
    let authority = extract_raw_authority(raw_url)?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.starts_with('[') {
        host_port.find(']').map(|end| &host_port[..=end])
    } else {
        Some(host_port.split_once(':').map_or(host_port, |(h, _)| h))
    }
}

/// Synchronously validates MCP URL syntax, scheme, userinfo, fragment, metadata hostnames,
/// legacy IPv4 spellings, and literal IP targets prior to DNS resolution.
pub fn validate_mcp_url_syntax(raw_url: &str, allow_private_network: bool) -> Result<Url, String> {
    let trimmed = raw_url.trim();
    if let Some(raw_authority) = extract_raw_authority(trimmed)
        && raw_authority.contains('\\')
    {
        return Err(format!(
            "SSRF policy rejected MCP target {raw_authority}: Backslash in URL authority is forbidden"
        ));
    }
    let raw_host = extract_raw_authority_host(trimmed);
    if let Some(rh) = raw_host {
        let stripped = rh.strip_suffix('.').unwrap_or(rh);
        if rh.parse::<Ipv4Addr>().is_err() && parse_legacy_ipv4(stripped).is_some() {
            return Err(format!(
                "SSRF policy rejected MCP target {rh}: Non-canonical/legacy IPv4 literal is forbidden"
            ));
        }
    }
    let parsed = Url::parse(trimmed).map_err(|_| format!("Invalid MCP server URL: {raw_url}"))?;

    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!(
            "MCP server URL must use https: or http:, got {scheme}:"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "MCP server URL must not embed credentials; store secrets via mcp.set_secret instead"
                .to_owned(),
        );
    }
    if parsed.fragment().is_some() {
        return Err("MCP server URL must not include a URL fragment".to_owned());
    }

    let Some(host) = parsed.host() else {
        return Err(format!("MCP server URL is missing a host: {raw_url}"));
    };
    let host_display = parsed.host_str().unwrap_or_default();
    if is_metadata_hostname(host_display) {
        return Err(format!(
            "SSRF policy rejected MCP target {host_display}: Blocked cloud metadata host"
        ));
    }

    if scheme == "http" && !allow_private_network {
        return Err(format!(
            "MCP server URL {raw_url} must use https:// (plaintext http:// is only permitted for local/private endpoints when allow_private_network is enabled)"
        ));
    }

    match host {
        Host::Ipv4(v4) => {
            if let Some(rh) = raw_host
                && rh != v4.to_string()
            {
                return Err(format!(
                    "SSRF policy rejected MCP target {rh}: Non-canonical/legacy IPv4 literal is forbidden"
                ));
            }
            validate_resolved_ip_for_scheme(
                IpAddr::V4(v4),
                scheme,
                allow_private_network,
                host_display,
            )?;
        }
        Host::Ipv6(v6) => {
            validate_resolved_ip_for_scheme(
                IpAddr::V6(v6),
                scheme,
                allow_private_network,
                host_display,
            )?;
        }
        Host::Domain(domain) => {
            if domain.trim().is_empty() {
                return Err(format!("MCP server URL has an empty domain: {raw_url}"));
            }
            // Catch non-standard IPv6/IPv4 spellings that url::Url left as Domain if any.
            if domain.contains(':') {
                return Err(format!("Invalid MCP server hostname: {domain}"));
            }
        }
    }

    if parsed.port_or_known_default().is_none() {
        return Err(format!("Invalid port in MCP server URL: {raw_url}"));
    }

    Ok(parsed)
}

/// Validates an MCP HTTP(S) URL, resolves DNS via `resolver`, verifies EVERY resolved `SocketAddr`
/// against SSRF policy, and returns the pinned `SocketAddr` list for `reqwest` connection pinning.
pub async fn validate_mcp_http_url_with_resolver<F, Fut>(
    raw_url: &str,
    allow_private_network: bool,
    resolver: F,
) -> Result<ValidatedMcpUrl, String>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = Result<Vec<SocketAddr>, String>>,
{
    let parsed = validate_mcp_url_syntax(raw_url, allow_private_network)?;
    let scheme = parsed.scheme().to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| format!("MCP server URL is missing a valid port: {raw_url}"))?;

    let Some(host_parsed) = parsed.host() else {
        return Err(format!("MCP server URL is missing a host: {raw_url}"));
    };

    match host_parsed {
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            let host_str = v4.to_string();
            validate_resolved_ip_for_scheme(ip, &scheme, allow_private_network, &host_str)?;
            Ok(ValidatedMcpUrl {
                url: parsed,
                host: host_str,
                port,
                is_domain: false,
                resolved_addrs: vec![SocketAddr::new(ip, port)],
            })
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            let host_str = v6.to_string();
            validate_resolved_ip_for_scheme(ip, &scheme, allow_private_network, &host_str)?;
            Ok(ValidatedMcpUrl {
                url: parsed,
                host: host_str,
                port,
                is_domain: false,
                resolved_addrs: vec![SocketAddr::new(ip, port)],
            })
        }
        Host::Domain(domain_ref) => {
            let domain = domain_ref.to_owned();
            let raw_addrs = resolver(domain.clone(), port).await?;
            if raw_addrs.is_empty() {
                return Err(format!(
                    "DNS resolution returned no addresses for MCP host {domain}"
                ));
            }
            let mut verified = Vec::with_capacity(raw_addrs.len());
            for addr in raw_addrs {
                validate_resolved_ip_for_scheme(
                    addr.ip(),
                    &scheme,
                    allow_private_network,
                    &domain,
                )?;
                let normalized = SocketAddr::new(addr.ip(), port);
                if !verified.contains(&normalized) {
                    verified.push(normalized);
                }
            }
            Ok(ValidatedMcpUrl {
                url: parsed,
                host: domain,
                port,
                is_domain: true,
                resolved_addrs: verified,
            })
        }
    }
}

/// Validates an MCP HTTP(S) URL and resolves DNS via `tokio::net::lookup_host`, returning
/// verified `SocketAddr`s ready for `reqwest::Client::builder().resolve_to_addrs(...)`.
pub async fn validate_mcp_http_url(
    raw_url: &str,
    allow_private_network: bool,
) -> Result<ValidatedMcpUrl, String> {
    validate_mcp_http_url_with_resolver(raw_url, allow_private_network, |domain, port| async move {
        let iter = tokio::net::lookup_host((domain.as_str(), port))
            .await
            .map_err(|err| format!("DNS resolution failed for MCP host {domain}: {err}"))?;
        Ok(iter.collect())
    })
    .await
}

/// Synchronously validates an MCP OAuth 2.1 endpoint URL (`authorization_endpoint`,
/// `token_endpoint`, `registration_endpoint`, `resource_metadata`, AS metadata):
/// enforces `https://` for all non-loopback hosts (plaintext `http://` is permitted ONLY
/// for loopback hosts when `allow_private_network` is enabled) and blocks metadata,
/// legacy IPv4, IPv6-transition, and private targets.
pub fn validate_mcp_oauth_url_syntax(
    raw_url: &str,
    allow_private_network: bool,
) -> Result<Url, String> {
    let parsed = validate_mcp_url_syntax(raw_url, allow_private_network).map_err(|err| {
        if err.contains("SSRF policy") {
            err
        } else {
            format!("SSRF policy rejected OAuth target {raw_url}: {err}")
        }
    })?;
    if parsed.scheme() == "http" {
        let is_loopback_syntax = match parsed.host() {
            Some(Host::Ipv4(v4)) => v4.is_loopback(),
            Some(Host::Ipv6(v6)) => v6.is_loopback(),
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        if !is_loopback_syntax {
            return Err(format!(
                "SSRF policy rejected OAuth target {raw_url}: plaintext http:// is forbidden on non-loopback OAuth hosts; use https://"
            ));
        }
    }
    Ok(parsed)
}

/// Validates an MCP OAuth 2.1 HTTP(S) URL with DNS resolution & pinning, enforcing:
/// - `https://` for ALL non-loopback resolved IPs (even when `allow_private_network` is enabled)
/// - strict blocking of metadata, disallowed, IPv6-transition, legacy IPv4, and private IPs
///   (private/loopback permitted only when `allow_private_network` is enabled).
pub async fn validate_mcp_oauth_http_url_with_resolver<F, Fut>(
    raw_url: &str,
    allow_private_network: bool,
    resolver: F,
) -> Result<ValidatedMcpUrl, String>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = Result<Vec<SocketAddr>, String>>,
{
    let _ = validate_mcp_oauth_url_syntax(raw_url, allow_private_network)?;
    let validated =
        validate_mcp_http_url_with_resolver(raw_url, allow_private_network, resolver).await?;
    if validated.url.scheme() == "http" {
        for addr in &validated.resolved_addrs {
            if !addr.ip().is_loopback() {
                return Err(format!(
                    "SSRF policy rejected OAuth target {raw_url}: plaintext http:// resolved to non-loopback IP {}; use https://",
                    addr.ip()
                ));
            }
        }
    }
    Ok(validated)
}

/// Validates an MCP OAuth 2.1 HTTP(S) URL via system DNS lookup and returns pinned `SocketAddr`s.
pub async fn validate_mcp_oauth_http_url(
    raw_url: &str,
    allow_private_network: bool,
) -> Result<ValidatedMcpUrl, String> {
    validate_mcp_oauth_http_url_with_resolver(
        raw_url,
        allow_private_network,
        |domain, port| async move {
            let iter = tokio::net::lookup_host((domain.as_str(), port))
                .await
                .map_err(|err| format!("DNS resolution failed for OAuth host {domain}: {err}"))?;
            Ok(iter.collect())
        },
    )
    .await
}

/// Validates an OAuth Client ID Metadata Document (CIMD) URL per MCP 2025-11-25 / CIMD draft:
/// must use `https://` (or loopback `http://` only when `allow_private_network` is enabled),
/// have a non-empty path other than `/`, no dot-segments (`.`/`..`), no fragment, and no userinfo.
pub fn validate_cimd_url(raw_url: &str, allow_private_network: bool) -> Result<String, String> {
    let parsed = validate_mcp_oauth_url_syntax(raw_url, allow_private_network)?;
    let path = parsed.path();
    if path.is_empty() || path == "/" {
        return Err(format!(
            "CIMD client_metadata_url must include a non-root path (e.g. https://example.com/oauth/client.json): {raw_url}"
        ));
    }
    let raw_trimmed = raw_url.trim();
    let raw_path = raw_trimmed
        .split_once("://")
        .map(|(_, r)| r)
        .and_then(|r| r.find('/').map(|idx| &r[idx..]))
        .map(|p| p.split(['?', '#']).next().unwrap_or(p))
        .unwrap_or(path);
    if raw_path
        .split('/')
        .any(|seg| matches!(seg, "." | ".."))
    {
        return Err(format!(
            "CIMD client_metadata_url must not contain '.' or '..' path segments: {raw_url}"
        ));
    }
    Ok(parsed.to_string())
}

/// Builds a non-redirecting, proxy-free, DNS-pinned `reqwest::Client` bound strictly to the
/// verified `SocketAddr` list in `validated` (defeating TOCTOU DNS rebinding while preserving TLS SNI).
pub fn build_pinned_mcp_http_client(
    validated: &ValidatedMcpUrl,
    connect_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .no_proxy();
    if validated.is_domain {
        builder = builder.resolve_to_addrs(&validated.host, &validated.resolved_addrs);
    }
    builder
        .build()
        .map_err(|err| format!("Failed to build pinned MCP HTTP client: {err}"))
}
