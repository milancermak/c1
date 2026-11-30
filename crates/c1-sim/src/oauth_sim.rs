//! Deterministic Simulation Testing (DST) for MCP OAuth 2.1 auto-discovery SSRF fail-closed,
//! minimal scope selection & `insufficient_scope` step-up (including post-`invalid_grant`),
//! generation-fenced disconnect/delete, and `ShortLivedTokenProvider` proxy token leases.

use std::sync::Arc;

use c1_cored::mcp_oauth::{
    McpOAuthManager, ShortLivedTokenProvider, discover_mcp_auth_for_url, merge_scope_list,
    select_minimal_default_scopes,
};
use c1_cored::mcp_secrets::{
    InMemoryMcpSecretStore, McpOAuthCredentials, McpSecretBundle, McpSecretStore,
};

use crate::rng::SimRng;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthSimReport {
    pub seed: u64,
    pub steps_executed: usize,
    pub ssrf_discoveries_blocked: usize,
    pub step_ups_verified: usize,
    pub valid_leases_bound: usize,
    pub expired_leases_rejected: usize,
    pub disconnect_fences_verified: usize,
}

const FAR_FUTURE_EXP_MS: u64 = 4_102_444_800_000; // 2100-01-01T00:00:00Z

/// Runs a deterministic state-machine simulation for `seed` exercising the production
/// `McpOAuthManager`, `ShortLivedTokenProvider`, `discover_mcp_auth_for_url`,
/// `select_minimal_default_scopes`, and `merge_scope_list`.
pub async fn run_oauth_and_proxy_simulation(
    seed: u64,
    steps: usize,
) -> Result<OAuthSimReport, String> {
    let mut rng = SimRng::new(seed);
    let store = Arc::new(InMemoryMcpSecretStore::new());
    let mgr = McpOAuthManager::new(store.clone());

    let servers = ["srv-alpha", "srv-beta", "srv-gamma"];
    let ssrf_urls = [
        "http://127.0.0.1:9999/mcp",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/mcp",
        "http://[::1]:8080/mcp",
        "http://remote.example.com/mcp",
    ];
    let scope_sets: &[&[&str]] = &[
        &["tools:read", "tools:write", "issues.read", "issues.write"],
        &["read:repos", "write:repos", "admin:org"],
        &["readonly", "write"],
    ];

    let mut ssrf_discoveries_blocked = 0usize;
    let mut step_ups_verified = 0usize;
    let mut valid_leases_bound = 0usize;
    let mut expired_leases_rejected = 0usize;
    let mut disconnect_fences_verified = 0usize;

    let mut token_state: [u8; 3] = [0, 0, 0]; // 0 = empty, 1 = valid, 2 = expired

    for step_idx in 0..steps {
        let action = rng.gen_range(6);
        let srv_idx = rng.gen_range(servers.len());
        let sid = servers[srv_idx];

        match action {
            0 => {
                // SSRF fail-closed discovery probe (`allow_private_network = false`).
                let url = ssrf_urls[rng.gen_range(ssrf_urls.len())];
                let res = discover_mcp_auth_for_url(url, false).await;
                if res.is_ok() {
                    return Err(format!(
                        "seed {seed} step {step_idx}: discover_mcp_auth_for_url({url}) unexpectedly succeeded"
                    ));
                }
                ssrf_discoveries_blocked += 1;
            }
            1 => {
                // Minimal read-only scope selection + step-up (both with & without cleared granted_scope).
                let set = scope_sets[rng.gen_range(scope_sets.len())];
                let advertised: Vec<String> = set.iter().map(|s| (*s).to_owned()).collect();
                let minimal = select_minimal_default_scopes(&advertised).ok_or_else(|| {
                    format!("seed {seed} step {step_idx}: minimal scope unexpectedly None")
                })?;
                if minimal.contains("write") || minimal.contains("admin") {
                    return Err(format!(
                        "seed {seed} step {step_idx}: minimal scope '{minimal}' leaked write/admin scope"
                    ));
                }
                // Normal step-up preserves granted read scopes:
                let stepped = merge_scope_list(
                    &[],
                    Some("tools:write"),
                    Some(&minimal),
                    &[],
                    Some(&minimal),
                )
                .ok_or_else(|| format!("seed {seed} step {step_idx}: stepped scope None"))?;
                for tok in minimal.split_whitespace() {
                    if !stepped.split_whitespace().any(|t| t == tok) {
                        return Err(format!(
                            "seed {seed} step {step_idx}: step-up dropped granted scope '{tok}' (got '{stepped}')"
                        ));
                    }
                }
                if !stepped.split_whitespace().any(|t| t == "tools:write") {
                    return Err(format!(
                        "seed {seed} step {step_idx}: step-up dropped required scope 'tools:write'"
                    ));
                }
                // Post-invalid_grant step-up (granted_scope = None) must still preserve discovered read baseline!
                let stepped_after_revoke =
                    merge_scope_list(&[], Some("tools:write"), None, &[], Some(&minimal))
                        .ok_or_else(|| {
                            format!("seed {seed} step {step_idx}: post-revoke stepped scope None")
                        })?;
                for tok in minimal.split_whitespace() {
                    if !stepped_after_revoke.split_whitespace().any(|t| t == tok) {
                        return Err(format!(
                            "seed {seed} step {step_idx}: post-revoke step-up dropped baseline '{tok}' (got '{stepped_after_revoke}')"
                        ));
                    }
                }
                step_ups_verified += 1;
            }
            2 => {
                // Provision a fresh short-lived OAuth token bundle in Keychain store.
                let use_explicit_hosts = rng.gen_range(2) == 0;
                let mut oauth = McpOAuthCredentials::default();
                oauth.access_token = Some(format!("fresh-tok-{seed}-{step_idx}"));
                oauth.expires_at_ms = Some(FAR_FUTURE_EXP_MS);
                oauth.token_type = Some("Bearer".to_owned());
                oauth.scope = Some("tools:read".to_owned());
                oauth.issuer = Some("https://auth.example.com".to_owned());
                oauth.token_endpoint = Some("https://auth.example.com/token".to_owned());
                oauth.resource = Some(format!("https://{sid}.example.com/mcp"));
                oauth.client_id = Some("cid-sim".to_owned());
                oauth.token_endpoint_auth_method = Some("none".to_owned());
                let mut bundle = McpSecretBundle::default();
                bundle.oauth = Some(oauth);
                if use_explicit_hosts {
                    bundle.allowed_hosts = vec![format!("api.{sid}.example.com")];
                }
                store
                    .set_secret("proj-oauth-sim", sid, bundle)
                    .await
                    .map_err(|e| format!("seed {seed} step {step_idx}: set_secret failed: {e}"))?;
                token_state[srv_idx] = 1;
            }
            3 => {
                // Provision an EXPIRED OAuth token without refresh_token -> MUST fail closed!
                let mut oauth = McpOAuthCredentials::default();
                oauth.access_token = Some(format!("expired-tok-{seed}-{step_idx}"));
                oauth.expires_at_ms = Some(1_000);
                oauth.token_type = Some("Bearer".to_owned());
                oauth.resource = Some(format!("https://{sid}.example.com/mcp"));
                let mut bundle = McpSecretBundle::default();
                bundle.oauth = Some(oauth);
                store
                    .set_secret("proj-oauth-sim", sid, bundle)
                    .await
                    .map_err(|e| format!("seed {seed} step {step_idx}: set_secret expired: {e}"))?;
                token_state[srv_idx] = 2;
            }
            4 => {
                // Disconnect / delete secret via McpOAuthManager (bumps generation fence).
                if rng.gen_range(2) == 0 {
                    mgr.clear_oauth_credentials("proj-oauth-sim", sid, false)
                        .await
                        .map_err(|e| format!("seed {seed} step {step_idx}: clear_oauth_credentials: {e}"))?;
                } else {
                    mgr.delete_all_credentials("proj-oauth-sim", sid)
                        .await
                        .map_err(|e| format!("seed {seed} step {step_idx}: delete_all_credentials: {e}"))?;
                }
                token_state[srv_idx] = 0;
                // Continuous invariant: immediately after disconnect/delete, proxy lease MUST NOT return a token!
                let after = mgr.resolve_proxy_token("proj-oauth-sim", sid, false).await;
                if matches!(after, Ok(Some(_))) {
                    return Err(format!(
                        "seed {seed} step {step_idx}: disconnected server '{sid}' resurrected OAuth proxy lease!"
                    ));
                }
                disconnect_fences_verified += 1;
            }
            _ => {
                // Resolve short-lived proxy lease and assert exact match against model truth.
                let res = mgr.resolve_proxy_token("proj-oauth-sim", sid, false).await;
                match token_state[srv_idx] {
                    0 => {
                        if matches!(res, Ok(Some(_))) {
                            return Err(format!(
                                "seed {seed} step {step_idx}: empty server '{sid}' returned Some(lease)"
                            ));
                        }
                    }
                    1 => {
                        let Ok(Some(lease)) = res else {
                            return Err(format!(
                                "seed {seed} step {step_idx}: valid server '{sid}' failed resolving proxy lease: {res:?}"
                            ));
                        };
                        if lease.header_name != "Authorization"
                            || !lease.header_value.expose().starts_with("Bearer fresh-tok-")
                            || lease.allowed_hosts.is_empty()
                        {
                            return Err(format!(
                                "seed {seed} step {step_idx}: malformed proxy lease for '{sid}': hosts={:?}",
                                lease.allowed_hosts
                            ));
                        }
                        valid_leases_bound += 1;
                    }
                    _ => {
                        if res.is_ok() {
                            return Err(format!(
                                "seed {seed} step {step_idx}: expired OAuth token on '{sid}' was NOT rejected fail-closed!"
                            ));
                        }
                        expired_leases_rejected += 1;
                    }
                }
            }
        }
    }

    Ok(OAuthSimReport {
        seed,
        steps_executed: steps,
        ssrf_discoveries_blocked,
        step_ups_verified,
        valid_leases_bound,
        expired_leases_rejected,
        disconnect_fences_verified,
    })
}
