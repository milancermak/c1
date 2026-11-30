//! Static `c1.browser` extension:
//! - 6 RL-aligned `@playwright/mcp`-compatible default tools (`browser_click`, `browser_handoff`,
//!   `browser_navigate`, `browser_snapshot`, `browser_take_screenshot`, `browser_type`)
//! - Secondary tools (`browser_tabs`, `browser_fetch`, `browser_batch`, `browser_probe_webmcp`)
//!   indexed into `McpCatalogStore` for `tool_search` AND exposed in QuickJS `codemode` via
//!   Playwright-shaped `page.*` globals (`page.goto`, `page.snapshot`, `page.click`, `page.fill`,
//!   `page.screenshot`, `page.fetchJson`, `page.batch`, `page.tabs`)
//! - Rule Zero (MCP-First Router) checking connected & curated MCP servers before browser scraping
//! - 110-domain Account-Safety Guardrail catalog + asleep-local-Executor fail-closed routing
//! - `C1BrowserSessionsDoc` (`c1.browser.sessions`) + `c1.browser.handoff.resumed` durable park/signal

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use c1_proto::browser::{
    AutofillCredentialPayload, BrowserBatchStep, BrowserClip, BrowserMouseButton, BrowserOpRequest,
    BrowserOpResponse, BrowserReadMode, BrowserTabView, BrowserTypeField,
};
use rpi_ai::{ImageContent, TextContent, ToolResultContentBlock};
use rpi_durable::{
    CodemodeGlobal, ConversationId, DocSpec, DocToken, DocumentForkPolicy, DurableError,
    ExecutableTask, Extension, Harness, NestedToolCallInput, ROOT_CONVERSATION_ID, SessionError,
    SignalDefinition, SignalResult, SignalState, SignalToken, TaskExecutionContext, TaskId,
    TaskOptions, TaskSleepOptions, TaskSpec, TaskState, TaskStepResult, ToolCaller,
    ToolExecuteContext, ToolExecutionOutcome, ToolExecutionResult, ToolRegistration,
    ToolReplayPolicy, define_executable_task, define_signal, define_tool, latest_semantics,
    read_signal,
};
use rpi_foundation::{Context, JsonObject, JsonValue};
use rpi_schema::{
    ObjectOptions, bool_desc, int_schema, lit, obj_open, obj_with, opt, req, str_desc, str_schema,
    union_of,
};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::browser_vault::{
    BrowserVaultStore, canonical_vault_origin, compute_current_totp,
};
use crate::exec_client::{BrowserOpParams, ExecClient, ExecClientError};
use crate::mcp::StoredMcpServerConfig;
use crate::mcp_catalog::{McpRawTool, McpToolAnnotations};
use crate::shared::BoxFuture;

pub const C1_BROWSER_EXTENSION_NAME: &str = "c1.browser";
pub const C1_BROWSER_SESSIONS_DOC_KIND: &str = "c1.browser.sessions";
pub const BROWSER_HANDOFF_RESUMED_SIGNAL_NAME: &str = "c1.browser.handoff.resumed";
pub const C1_BROWSER_HANDOFF_WAIT_TASK_NAME: &str = "c1.browser.handoff_wait";

/// 110 curated consumer, social, commerce, travel, finance, and identity domains known to
/// penalize, challenge, or lock authenticated user accounts accessed from cloud/datacenter IPs.
pub const ACCOUNT_SAFETY_GUARDRAIL_DOMAINS: &[&str] = &[
    // Social, Microblogging, Messaging & Creator Platforms (32)
    "x.com",
    "twitter.com",
    "linkedin.com",
    "reddit.com",
    "instagram.com",
    "facebook.com",
    "messenger.com",
    "threads.net",
    "tiktok.com",
    "whatsapp.com",
    "web.whatsapp.com",
    "discord.com",
    "telegram.org",
    "web.telegram.org",
    "pinterest.com",
    "snapchat.com",
    "tumblr.com",
    "quora.com",
    "medium.com",
    "substack.com",
    "patreon.com",
    "twitch.tv",
    "kick.com",
    "youtube.com",
    "studio.youtube.com",
    "bsky.app",
    "mastodon.social",
    "nextdoor.com",
    "strava.com",
    "goodreads.com",
    "letterboxd.com",
    "untappd.com",
    // Identity, Mail & Consumer Suites (12)
    "accounts.google.com",
    "mail.google.com",
    "appleid.apple.com",
    "icloud.com",
    "login.live.com",
    "outlook.live.com",
    "login.yahoo.com",
    "mail.yahoo.com",
    "proton.me",
    "mail.proton.me",
    "fastmail.com",
    "zoho.com",
    // Commerce, Marketplaces & Retail (26)
    "amazon.com",
    "amazon.co.uk",
    "amazon.de",
    "amazon.co.jp",
    "amazon.ca",
    "ebay.com",
    "etsy.com",
    "walmart.com",
    "target.com",
    "bestbuy.com",
    "costco.com",
    "homedepot.com",
    "lowes.com",
    "wayfair.com",
    "ikea.com",
    "nike.com",
    "adidas.com",
    "stockx.com",
    "goat.com",
    "depop.com",
    "poshmark.com",
    "vinted.com",
    "mercari.com",
    "craigslist.org",
    "aliexpress.com",
    "temu.com",
    // Travel, Mobility, Dining, Ticketing & Real Estate (24)
    "airbnb.com",
    "booking.com",
    "expedia.com",
    "vrbo.com",
    "united.com",
    "delta.com",
    "aa.com",
    "southwest.com",
    "ryanair.com",
    "uber.com",
    "lyft.com",
    "doordash.com",
    "ubereats.com",
    "instacart.com",
    "ticketmaster.com",
    "axs.com",
    "stubhub.com",
    "seatgeek.com",
    "resy.com",
    "opentable.com",
    "yelp.com",
    "zillow.com",
    "redfin.com",
    "apartments.com",
    // Finance, Banking, Crypto, Jobs & Freelance (18)
    "paypal.com",
    "venmo.com",
    "wise.com",
    "revolut.com",
    "robinhood.com",
    "coinbase.com",
    "binance.com",
    "kraken.com",
    "chase.com",
    "bankofamerica.com",
    "americanexpress.com",
    "wellsfargo.com",
    "capitalone.com",
    "upwork.com",
    "fiverr.com",
    "indeed.com",
    "glassdoor.com",
    "wellfound.com",
];

/// Curated Rule Zero (MCP-First) mapping for API-rich or `<canvas>`-rendered SaaS products
/// where C1 should prefer a connected/available MCP integration over fragile DOM scraping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpFirstRecommendation {
    pub connector_id: String,
    pub product_name: String,
    pub connected_server_id: Option<String>,
    pub canvas_heavy: bool,
    pub guidance: String,
}

struct CuratedMcpRoute {
    host_suffix: &'static str,
    path_prefix: Option<&'static str>,
    connector_id: &'static str,
    product_name: &'static str,
    canvas_heavy: bool,
}

const CURATED_MCP_FIRST_ROUTES: &[CuratedMcpRoute] = &[
    CuratedMcpRoute {
        host_suffix: "docs.google.com",
        path_prefix: Some("/spreadsheets"),
        connector_id: "gsheets",
        product_name: "Google Sheets",
        canvas_heavy: true,
    },
    CuratedMcpRoute {
        host_suffix: "docs.google.com",
        path_prefix: Some("/document"),
        connector_id: "gdocs",
        product_name: "Google Docs",
        canvas_heavy: true,
    },
    CuratedMcpRoute {
        host_suffix: "figma.com",
        path_prefix: None,
        connector_id: "figma",
        product_name: "Figma",
        canvas_heavy: true,
    },
    CuratedMcpRoute {
        host_suffix: "linear.app",
        path_prefix: None,
        connector_id: "linear",
        product_name: "Linear",
        canvas_heavy: false,
    },
    CuratedMcpRoute {
        host_suffix: "notion.so",
        path_prefix: None,
        connector_id: "notion",
        product_name: "Notion",
        canvas_heavy: false,
    },
    CuratedMcpRoute {
        host_suffix: "github.com",
        path_prefix: None,
        connector_id: "github",
        product_name: "GitHub",
        canvas_heavy: false,
    },
    CuratedMcpRoute {
        host_suffix: "stripe.com",
        path_prefix: None,
        connector_id: "stripe",
        product_name: "Stripe",
        canvas_heavy: false,
    },
    CuratedMcpRoute {
        host_suffix: "shopify.com",
        path_prefix: None,
        connector_id: "shopify",
        product_name: "Shopify",
        canvas_heavy: false,
    },
    CuratedMcpRoute {
        host_suffix: "hubspot.com",
        path_prefix: None,
        connector_id: "hubspot",
        product_name: "HubSpot",
        canvas_heavy: false,
    },
    CuratedMcpRoute {
        host_suffix: "slack.com",
        path_prefix: None,
        connector_id: "slack",
        product_name: "Slack",
        canvas_heavy: false,
    },
    CuratedMcpRoute {
        host_suffix: "supabase.com",
        path_prefix: None,
        connector_id: "supabase",
        product_name: "Supabase",
        canvas_heavy: false,
    },
];

pub fn domain_matches_suffix(host: &str, suffix: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let s = suffix.trim_end_matches('.').to_ascii_lowercase();
    h == s || h.ends_with(&format!(".{s}"))
}

pub fn is_account_safety_guardrail_url(raw_url: &str) -> Option<&'static str> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    let host = parsed.host_str()?;
    ACCOUNT_SAFETY_GUARDRAIL_DOMAINS
        .iter()
        .copied()
        .find(|&dom| domain_matches_suffix(host, dom))
}

pub fn evaluate_mcp_first_route(
    raw_url: &str,
    servers: &BTreeMap<String, StoredMcpServerConfig>,
) -> Option<McpFirstRecommendation> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let path = parsed.path();

    let route = CURATED_MCP_FIRST_ROUTES.iter().find(|r| {
        domain_matches_suffix(&host, r.host_suffix)
            && r.path_prefix.is_none_or(|pref| path.starts_with(pref))
    })?;

    let connected = servers
        .values()
        .find(|srv| {
            srv.enabled
                && (srv.server_id.to_ascii_lowercase().contains(route.connector_id)
                    || srv.name.to_ascii_lowercase().contains(route.connector_id)
                    || srv
                        .name
                        .to_ascii_lowercase()
                        .contains(&route.product_name.to_ascii_lowercase()))
        })
        .map(|s| s.server_id.clone());

    let guidance = match (&connected, route.canvas_heavy) {
        (Some(sid), true) => format!(
            "Rule Zero (mcp_preferred): {} renders on <canvas> where DOM selectors are unreliable, and MCP server '{sid}' is ALREADY connected. Prefer `tool_search` + `mcp_invoke` on '{sid}' over browser scraping.",
            route.product_name
        ),
        (Some(sid), false) => format!(
            "Rule Zero (mcp_preferred): Connected MCP server '{sid}' covers {}. Prefer `tool_search` + `mcp_invoke` on '{sid}' for structured API reads/writes.",
            route.product_name
        ),
        (None, true) => format!(
            "Rule Zero (mcp_preferred): {} uses <canvas> rendering; consider connecting the `{}` MCP integration rather than automating its UI.",
            route.product_name, route.connector_id
        ),
        (None, false) => format!(
            "Rule Zero (mcp_preferred): `{}` has an official MCP connector available if structured API access to {} is needed.",
            route.connector_id, route.product_name
        ),
    };

    Some(McpFirstRecommendation {
        connector_id: route.connector_id.to_owned(),
        product_name: route.product_name.to_owned(),
        connected_server_id: connected,
        canvas_heavy: route.canvas_heavy,
        guidance,
    })
}

// ─── Durable `C1BrowserSessionsDoc` & Handoff Signal ─────────────────────────

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserExecutorPlacement {
    #[default]
    Auto,
    LocalDesktop,
    CurrentExecutor,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserProfilePolicy {
    pub profile_id: String,
    #[serde(default)]
    pub allow_in_multiplayer: bool,
    #[serde(default)]
    pub preferred_placement: BrowserExecutorPlacement,
    #[serde(default)]
    pub has_dedicated_sticky_ip: bool,
}

pub const MAX_RETAINED_RESOLVED_HANDOFFS: usize = 64;

/// Explicit origin of a browser Step-In handoff — eliminates `raw_task_id == 0` and empty
/// `call_id` / `task_id` magic sentinels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "originKind", rename_all = "snake_case")]
pub enum BrowserHandoffOrigin {
    Manual,
    AgentParked {
        call_id: String,
        task_id: String,
        raw_task_id: TaskId,
        conversation_id: i64,
    },
}

/// Explicit lifecycle phase of a browser Step-In handoff — `snapshot_epoch_after` and
/// `resolved_at_ms` exist if and only if the handoff is `Resumed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum BrowserHandoffPhase {
    Pending,
    Resumed {
        snapshot_epoch_after: u64,
        resolved_at_ms: u64,
    },
}

impl BrowserHandoffPhase {
    pub fn as_status_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Resumed { .. } => "resumed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredBrowserHandoffWire", into = "StoredBrowserHandoffWire")]
pub struct StoredBrowserHandoff {
    pub handoff_id: String,
    pub origin: BrowserHandoffOrigin,
    pub profile_id: String,
    pub tab_id: String,
    pub url: String,
    pub reason: String,
    pub phase: BrowserHandoffPhase,
    pub created_at_ms: u64,
}

impl StoredBrowserHandoff {
    pub fn is_pending(&self) -> bool {
        matches!(self.phase, BrowserHandoffPhase::Pending)
    }

    pub fn is_resumed(&self) -> bool {
        matches!(self.phase, BrowserHandoffPhase::Resumed { .. })
    }

    pub fn status_str(&self) -> &'static str {
        self.phase.as_status_str()
    }

    pub fn snapshot_epoch_after(&self) -> Option<u64> {
        match self.phase {
            BrowserHandoffPhase::Pending => None,
            BrowserHandoffPhase::Resumed {
                snapshot_epoch_after,
                ..
            } => Some(snapshot_epoch_after),
        }
    }

    pub fn parked_task_id(&self) -> Option<TaskId> {
        match self.origin {
            BrowserHandoffOrigin::Manual => None,
            BrowserHandoffOrigin::AgentParked { raw_task_id, .. } if raw_task_id > 0 => {
                Some(raw_task_id)
            }
            BrowserHandoffOrigin::AgentParked { .. } => None,
        }
    }

    pub fn conversation_id(&self) -> i64 {
        match self.origin {
            BrowserHandoffOrigin::Manual => ROOT_CONVERSATION_ID,
            BrowserHandoffOrigin::AgentParked {
                conversation_id, ..
            } => conversation_id,
        }
    }
}

/// Wire/persistence representation supporting both structured and legacy flat JSON formats.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredBrowserHandoffWire {
    handoff_id: String,
    #[serde(default)]
    call_id: String,
    #[serde(default)]
    task_id: String,
    #[serde(default)]
    raw_task_id: TaskId,
    #[serde(default)]
    conversation_id: i64,
    profile_id: String,
    tab_id: String,
    url: String,
    reason: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot_epoch_after: Option<u64>,
    created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolved_at_ms: Option<u64>,
}

impl From<StoredBrowserHandoffWire> for StoredBrowserHandoff {
    fn from(w: StoredBrowserHandoffWire) -> Self {
        let origin = if w.raw_task_id > 0 || !w.call_id.is_empty() {
            BrowserHandoffOrigin::AgentParked {
                call_id: w.call_id,
                task_id: w.task_id,
                raw_task_id: w.raw_task_id,
                conversation_id: w.conversation_id,
            }
        } else {
            BrowserHandoffOrigin::Manual
        };
        let phase = if w.status == "resumed" {
            BrowserHandoffPhase::Resumed {
                snapshot_epoch_after: w.snapshot_epoch_after.unwrap_or(1),
                resolved_at_ms: w.resolved_at_ms.unwrap_or(w.created_at_ms),
            }
        } else {
            BrowserHandoffPhase::Pending
        };
        Self {
            handoff_id: w.handoff_id,
            origin,
            profile_id: w.profile_id,
            tab_id: w.tab_id,
            url: w.url,
            reason: w.reason,
            phase,
            created_at_ms: w.created_at_ms,
        }
    }
}

impl From<StoredBrowserHandoff> for StoredBrowserHandoffWire {
    fn from(h: StoredBrowserHandoff) -> Self {
        let (call_id, task_id, raw_task_id, conversation_id) = match h.origin {
            BrowserHandoffOrigin::Manual => {
                (String::new(), String::new(), 0, ROOT_CONVERSATION_ID)
            }
            BrowserHandoffOrigin::AgentParked {
                call_id,
                task_id,
                raw_task_id,
                conversation_id,
            } => (call_id, task_id, raw_task_id, conversation_id),
        };
        let (status, snapshot_epoch_after, resolved_at_ms) = match h.phase {
            BrowserHandoffPhase::Pending => ("pending".to_owned(), None, None),
            BrowserHandoffPhase::Resumed {
                snapshot_epoch_after,
                resolved_at_ms,
            } => (
                "resumed".to_owned(),
                Some(snapshot_epoch_after),
                Some(resolved_at_ms),
            ),
        };
        Self {
            handoff_id: h.handoff_id,
            call_id,
            task_id,
            raw_task_id,
            conversation_id,
            profile_id: h.profile_id,
            tab_id: h.tab_id,
            url: h.url,
            reason: h.reason,
            status,
            snapshot_epoch_after,
            created_at_ms: h.created_at_ms,
            resolved_at_ms,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct C1BrowserSessionsState {
    #[serde(default)]
    pub profiles: BTreeMap<String, BrowserProfilePolicy>,
    #[serde(default)]
    pub attached_profiles: BTreeSet<String>,
    #[serde(default)]
    pub tabs: BTreeMap<String, BrowserTabView>,
    #[serde(default)]
    pub active_handoffs: BTreeMap<String, StoredBrowserHandoff>,
    /// Set true on multi-tenant / datacenter C1 Cloud Core nodes so 110-domain guardrails
    /// route to the user's authorized desktop Executor (or fail closed with `executor_asleep`).
    #[serde(default)]
    pub is_remote_core: bool,
    /// Conversations currently flagged as multiplayer collaborator threads.
    #[serde(default)]
    pub multiplayer_conversations: Vec<i64>,
}

pub fn c1_browser_sessions_doc() -> &'static DocToken<C1BrowserSessionsState> {
    static DOC: OnceLock<DocToken<C1BrowserSessionsState>> = OnceLock::new();
    DOC.get_or_init(|| {
        DocToken::from_spec(DocSpec {
            kind: C1_BROWSER_SESSIONS_DOC_KIND.to_owned(),
            version: 1,
            semantics: latest_semantics(DocumentForkPolicy::Initial),
            is_family: false,
            initial: Arc::new(|_seed| {
                match serde_json::to_value(C1BrowserSessionsState::default())
                    .map_err(|e| e.to_string())?
                {
                    JsonValue::Object(map) => Ok(map),
                    _ => Ok(JsonObject::new()),
                }
            }),
            migrate: None,
            checkpoint_when: Arc::new(|_val, _ops, _info| false),
        })
    })
}

impl C1BrowserSessionsState {
    pub fn is_tab_locked_by_handoff(
        &self,
        profile_id: &str,
        tab_id: Option<&str>,
    ) -> Option<&StoredBrowserHandoff> {
        self.active_handoffs.values().find(|h| {
            h.is_pending()
                && h.profile_id == profile_id
                && tab_id.is_none_or(|tid| h.tab_id == tid)
        })
    }

    pub fn is_profile_blocked_in_multiplayer(&self, conversation_id: i64, profile_id: &str) -> bool {
        if !self.multiplayer_conversations.contains(&conversation_id) {
            return false;
        }
        !self
            .profiles
            .get(profile_id)
            .is_some_and(|p| p.allow_in_multiplayer)
    }
}

fn prune_resolved_handoffs(doc: &mut C1BrowserSessionsState) {
    let mut resolved: Vec<(u64, String)> = doc
        .active_handoffs
        .iter()
        .filter_map(|(k, h)| match h.phase {
            BrowserHandoffPhase::Resumed { resolved_at_ms, .. } => Some((resolved_at_ms, k.clone())),
            BrowserHandoffPhase::Pending => None,
        })
        .collect();
    if resolved.len() <= MAX_RETAINED_RESOLVED_HANDOFFS {
        return;
    }
    resolved.sort();
    let evict = resolved.len() - MAX_RETAINED_RESOLVED_HANDOFFS;
    for (_, key) in resolved.into_iter().take(evict) {
        doc.active_handoffs.remove(&key);
    }
}

/// Pure handoff-start state transition shared by `browser.rs`, `server.rs`, and Stateright Model #4.
pub fn apply_start_browser_handoff(
    doc: &mut C1BrowserSessionsState,
    handoff: StoredBrowserHandoff,
    tab_title: String,
    snapshot_epoch: u64,
) {
    let tab_key = format!("{}:{}", handoff.profile_id, handoff.tab_id);
    doc.tabs.insert(
        tab_key,
        BrowserTabView {
            tab_id: handoff.tab_id.clone(),
            profile_id: handoff.profile_id.clone(),
            url: handoff.url.clone(),
            title: tab_title,
            active: true,
            handoff_active: true,
            handoff_reason: Some(handoff.reason.clone()),
            snapshot_epoch,
        },
    );
    doc.active_handoffs
        .insert(handoff.handoff_id.clone(), handoff);
}

/// Pure handoff-release state transition shared by `resolve_browser_handoff` and Stateright Model #4.
pub fn apply_resolve_browser_handoff(
    doc: &mut C1BrowserSessionsState,
    handoff_id: &str,
    live_url: Option<&str>,
    next_snapshot_epoch: u64,
    now_ms: u64,
) -> Result<StoredBrowserHandoff, String> {
    let Some(mut rec) = doc.active_handoffs.get(handoff_id).cloned() else {
        return Err(format!("Unknown handoff_id {handoff_id}"));
    };
    if let Some(u) = live_url
        && !u.is_empty()
    {
        rec.url = u.to_owned();
    }
    rec.phase = BrowserHandoffPhase::Resumed {
        snapshot_epoch_after: next_snapshot_epoch,
        resolved_at_ms: now_ms,
    };
    let tab_key = format!("{}:{}", rec.profile_id, rec.tab_id);
    let still_locked = doc.active_handoffs.iter().any(|(id, h)| {
        id != handoff_id
            && h.is_pending()
            && h.profile_id == rec.profile_id
            && h.tab_id == rec.tab_id
    });
    if let Some(tab_meta) = doc.tabs.get_mut(&tab_key) {
        tab_meta.handoff_active = still_locked;
        if !still_locked {
            tab_meta.handoff_reason = None;
        }
        tab_meta.snapshot_epoch = next_snapshot_epoch;
        if let Some(u) = live_url
            && !u.is_empty()
        {
            tab_meta.url = u.to_owned();
        }
    }
    doc.attached_profiles.insert(rec.profile_id.clone());
    match rec.origin {
        BrowserHandoffOrigin::Manual => {
            doc.active_handoffs.remove(handoff_id);
        }
        BrowserHandoffOrigin::AgentParked { .. } => {
            doc.active_handoffs
                .insert(handoff_id.to_owned(), rec.clone());
            prune_resolved_handoffs(doc);
        }
    }
    Ok(rec)
}

/// Pure sibling-project reauth wake-up transition shared by `resolve_matching_handoffs_on_slot`
/// and Stateright Model #4.
pub fn apply_resolve_matching_sibling_handoffs(
    doc: &mut C1BrowserSessionsState,
    profile_id: &str,
    canonical_origin: Option<&str>,
    next_snapshot_epoch: u64,
    now_ms: u64,
) -> Vec<StoredBrowserHandoff> {
    let matching_ids: Vec<String> = doc
        .active_handoffs
        .values()
        .filter(|h| {
            if !h.is_pending() || h.profile_id != profile_id {
                return false;
            }
            match canonical_origin {
                None => true,
                Some(expected) => match canonical_vault_origin(&h.url) {
                    Ok(actual) => actual == expected,
                    Err(_) => h.url.is_empty() || h.url == "about:blank",
                },
            }
        })
        .map(|h| h.handoff_id.clone())
        .collect();

    let mut resolved = Vec::with_capacity(matching_ids.len());
    for hid in matching_ids {
        if let Ok(rec) =
            apply_resolve_browser_handoff(doc, &hid, None, next_snapshot_epoch, now_ms)
        {
            resolved.push(rec);
        }
    }
    resolved
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserHandoffResumedSignal {
    pub handoff_id: String,
    pub note: String,
    pub snapshot_epoch: u64,
}

pub fn browser_handoff_resumed_signal()
-> Result<&'static SignalToken<BrowserHandoffResumedSignal>, String> {
    static SIG: OnceLock<Result<SignalToken<BrowserHandoffResumedSignal>, String>> =
        OnceLock::new();
    SIG.get_or_init(|| {
        let schema = obj_open([
            ("handoffId", req(str_schema())),
            ("note", req(str_schema())),
            ("snapshotEpoch", req(int_schema())),
        ]);
        define_signal(SignalDefinition {
            name: BROWSER_HANDOFF_RESUMED_SIGNAL_NAME.to_owned(),
            version: 1,
            schema,
            migrate: None,
        })
    })
    .as_ref()
    .map_err(Clone::clone)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HandoffWaitInput {
    handoff_id: String,
}

fn c1_browser_handoff_wait_spec() -> TaskSpec<HandoffWaitInput, JsonValue, JsonValue> {
    TaskSpec::new(
        C1_BROWSER_HANDOFF_WAIT_TASK_NAME,
        1,
        Arc::new(|_inp| Ok(serde_json::json!({ "phase": "await_handoff_resume" }))),
    )
}

pub fn c1_browser_handoff_wait_task() -> ExecutableTask {
    define_executable_task(
        C1_BROWSER_HANDOFF_WAIT_TASK_NAME,
        1,
        |_inp: &HandoffWaitInput| serde_json::json!({ "phase": "await_handoff_resume" }),
        |ctx: TaskExecutionContext| async move {
            let input: HandoffWaitInput = serde_json::from_value(ctx.record.input.clone())
                .map_err(|e| DurableError::invalid_argument(e.to_string()))?;

            let sig_tok = browser_handoff_resumed_signal().map_err(DurableError::custom)?;
            match read_signal(ctx.record.memos.as_ref(), sig_tok, &input.handoff_id) {
                Ok(Some(SignalState::Value(sig_val))) => Ok(TaskStepResult::Done {
                    result: serde_json::json!({
                        "handoffId": input.handoff_id,
                        "note": sig_val.note,
                        "snapshotEpoch": sig_val.snapshot_epoch,
                    }),
                }),
                Ok(Some(SignalState::Expired)) => Ok(TaskStepResult::Abort {
                    reason: Some("Browser handoff expired".to_owned()),
                    result: None,
                }),
                Ok(None) => {
                    let sig_key = sig_tok
                        .key(&input.handoff_id)
                        .map_err(DurableError::invalid_argument)?;
                    Ok(TaskStepResult::Sleep(TaskSleepOptions {
                        checkpoint: serde_json::json!({ "phase": "await_handoff_resume" }),
                        until: None,
                        signals: Some(vec![sig_key]),
                    }))
                }
                Err(err) => Err(DurableError::custom(err)),
            }
        },
    )
}

/// Releases an active `Step In` / `browser_handoff` session when the operator clicks
/// **Hand back to C1**, invalidating stale `@eN` refs in `c1-execd` and waking any parked agent task.
pub async fn resolve_browser_handoff(
    harness: &Harness,
    exec_client: &ExecClient,
    project_id: &str,
    epoch: u64,
    handoff_id: &str,
    note: &str,
    context: &Context,
) -> Result<(StoredBrowserHandoff, Option<c1_proto::browser::CapturedBrowserLogin>), String> {
    let sessions = harness
        .session()
        .snapshot_conversation(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID, context)
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let existing = sessions
        .active_handoffs
        .get(handoff_id)
        .cloned()
        .ok_or_else(|| format!("unknown handoff_id '{handoff_id}'"))?;

    let (_, resp) = exec_client
        .browser_op(BrowserOpParams {
            project_id: project_id.to_owned(),
            epoch,
            idempotency_key: format!("handoff-release-{handoff_id}"),
            request: BrowserOpRequest::SetHandoff {
                profile_id: existing.profile_id.clone(),
                tab_id: Some(existing.tab_id.clone()),
                active: false,
                reason: None,
            },
            expected_hello: None,
        })
        .await
        .map_err(|e| e.to_string())?;

    let (next_snapshot_epoch, live_url, captured_login) = match resp {
        BrowserOpResponse::HandoffState {
            snapshot_epoch,
            url,
            captured_login,
            ..
        } => (snapshot_epoch, Some(url), captured_login),
        _ => (1, None, None),
    };

    let hid = handoff_id.to_owned();
    let note_clean = if note.trim().is_empty() {
        "Operator completed Step-In interaction and handed control back.".to_owned()
    } else {
        note.trim().to_owned()
    };
    let now_ms = now_unix_ms();

    let updated = harness
        .session()
        .commit(
            move |tx| {
                let hid = hid.clone();
                let note_clean = note_clean.clone();
                let live_url = live_url.clone();
                async move {
                    if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                        tx.create_root_conversation().await?;
                    }
                    let mut doc = tx
                        .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                        .await?;
                    let rec = apply_resolve_browser_handoff(
                        &mut doc,
                        &hid,
                        live_url.as_deref(),
                        next_snapshot_epoch,
                        now_ms,
                    )
                    .map_err(SessionError::Transaction)?;
                    if let Some(raw_task_id) = rec.parked_task_id() {
                        let sig_tok = browser_handoff_resumed_signal()
                            .map_err(SessionError::Transaction)?;
                        let sig_res = tx
                            .signal(
                                raw_task_id,
                                sig_tok,
                                &hid,
                                BrowserHandoffResumedSignal {
                                    handoff_id: hid.clone(),
                                    note: note_clean,
                                    snapshot_epoch: next_snapshot_epoch,
                                },
                            )
                            .await?;
                        if matches!(sig_res, SignalResult::Invalid) {
                            return Err(SessionError::Transaction(
                                "Invalid browser handoff resume signal".to_owned(),
                            ));
                        }
                    }
                    doc.flush()?;
                    Ok(rec)
                }
            },
            context,
        )
        .await
        .map_err(|e| e.to_string())?;

    harness.scheduler().resume();
    harness.scheduler().wake();
    Ok((updated, captured_login))
}

/// Resolves any pending `browser_handoff` entries on a sibling project's `Harness` that are
/// waiting on the same `(profile_id, canonical_origin)` (or same `profile_id` when `origin` is
/// empty/blank) so completing a login once wakes all projects sharing that profile!
pub async fn resolve_matching_handoffs_on_slot(
    harness: &Harness,
    profile_id: &str,
    canonical_origin: Option<&str>,
    next_snapshot_epoch: u64,
    context: &Context,
) -> Result<usize, String> {
    let now_ms = now_unix_ms();
    let prof_owned = profile_id.to_owned();
    let orig_owned = canonical_origin.map(ToOwned::to_owned);
    let count = harness
        .session()
        .commit(
            move |tx| {
                let prof_owned = prof_owned.clone();
                let orig_owned = orig_owned.clone();
                async move {
                    if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                        return Ok(0usize);
                    }
                    let mut doc = tx
                        .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                        .await?;
                    let resolved = apply_resolve_matching_sibling_handoffs(
                        &mut doc,
                        &prof_owned,
                        orig_owned.as_deref(),
                        next_snapshot_epoch,
                        now_ms,
                    );
                    if resolved.is_empty() {
                        return Ok(0usize);
                    }
                    for rec in &resolved {
                        if let Some(raw_task_id) = rec.parked_task_id()
                            && let Ok(sig_tok) = browser_handoff_resumed_signal()
                        {
                            let _ = tx
                                .signal(
                                    raw_task_id,
                                    sig_tok,
                                    &rec.handoff_id,
                                    BrowserHandoffResumedSignal {
                                        handoff_id: rec.handoff_id.clone(),
                                        note: "Operator completed re-authentication on shared browser profile.".to_owned(),
                                        snapshot_epoch: next_snapshot_epoch,
                                    },
                                )
                                .await;
                        }
                    }
                    doc.flush()?;
                    Ok(resolved.len())
                }
            },
            context,
        )
        .await
        .map_err(|e| e.to_string())?;
    if count == 0 {
        return Ok(0);
    }

    harness.scheduler().resume();
    harness.scheduler().wake();
    Ok(count)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// ─── Browser Extension Runtime Dependencies & Routing ────────────────────────

pub type GetMcpServersFn =
    Arc<dyn Fn() -> BoxFuture<'static, BTreeMap<String, StoredMcpServerConfig>> + Send + Sync>;
pub type GetAllowedEgressFn = Arc<dyn Fn() -> BoxFuture<'static, Vec<String>> + Send + Sync>;
pub type GetOptionalExecClientFn = Arc<dyn Fn() -> Option<ExecClient> + Send + Sync>;
pub type OnBrowserReauthFn =
    Arc<dyn Fn(String, Option<String>, u64) -> BoxFuture<'static, ()> + Send + Sync>;

#[derive(Clone)]
pub struct C1BrowserExtensionDeps {
    pub project_id: String,
    pub get_epoch: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub get_primary_exec: Arc<dyn Fn() -> ExecClient + Send + Sync>,
    /// Optional desktop/home-IP Executor route when Core runs remotely (`is_remote_core == true`).
    pub get_local_desktop_exec: GetOptionalExecClientFn,
    pub get_mcp_servers: GetMcpServersFn,
    pub get_egress_hosts: GetAllowedEgressFn,
    pub browser_vault: Arc<dyn BrowserVaultStore>,
    pub on_reauth_succeeded: OnBrowserReauthFn,
    pub notify_change: Arc<dyn Fn() + Send + Sync>,
}

/// Selects the target `ExecClient` for `profile_id` and `target_url`, enforcing the 110-domain
/// Account-Safety Guardrail when Core runs remotely (`is_remote_core == true`):
/// - If `is_remote_core` and the target domain is guardrailed (and the profile has no dedicated
///   sticky ISP IP), route to the operator's authorized local desktop Executor;
/// - If that local desktop Executor is offline or unconfigured, **fail closed with `executor_asleep`**
///   rather than risking the operator's account from a datacenter IP!
pub async fn route_browser_executor(
    deps: &C1BrowserExtensionDeps,
    sessions_state: &C1BrowserSessionsState,
    profile_id: &str,
    target_url: Option<&str>,
) -> Result<ExecClient, ExecClientError> {
    let profile_policy = sessions_state
        .profiles
        .get(profile_id)
        .cloned()
        .unwrap_or_default();

    let needs_local_ip = match profile_policy.preferred_placement {
        BrowserExecutorPlacement::LocalDesktop => true,
        BrowserExecutorPlacement::CurrentExecutor => false,
        BrowserExecutorPlacement::Auto => {
            sessions_state.is_remote_core
                && !profile_policy.has_dedicated_sticky_ip
                && target_url
                    .and_then(is_account_safety_guardrail_url)
                    .is_some()
        }
    };

    if needs_local_ip {
        let guardrail_dom = target_url
            .and_then(is_account_safety_guardrail_url)
            .unwrap_or("guardrailed-site");
        let Some(local_exec) = (deps.get_local_desktop_exec)() else {
            return Err(ExecClientError {
                code: "executor_asleep".to_owned(),
                message: format!(
                    "Account-safety guardrail: '{guardrail_dom}' penalizes cloud/datacenter IPs, and your local desktop Executor is asleep or offline. Failing closed rather than risking your '{profile_id}' profile."
                ),
                capability_denied: None,
            });
        };
        match tokio::time::timeout(std::time::Duration::from_secs(2), local_exec.hello()).await {
            Ok(Ok(_)) => return Ok(local_exec),
            _ => {
                return Err(ExecClientError {
                    code: "executor_asleep".to_owned(),
                    message: format!(
                        "Account-safety guardrail: '{guardrail_dom}' requires your local desktop Executor, which is currently asleep or unreachable."
                    ),
                    capability_denied: None,
                });
            }
        }
    }

    Ok((deps.get_primary_exec)())
}

async fn sync_tab_from_response(
    ctx: &ToolExecuteContext,
    resp: &BrowserOpResponse,
    notify: &Arc<dyn Fn() + Send + Sync>,
) {
    let maybe_tab: Option<BrowserTabView> = match resp {
        BrowserOpResponse::Page {
            profile_id,
            tab_id,
            url,
            title,
            snapshot_epoch,
            handoff_active,
            handoff_reason,
            ..
        } => Some(BrowserTabView {
            tab_id: tab_id.clone(),
            profile_id: profile_id.clone(),
            url: url.clone(),
            title: title.clone(),
            active: true,
            handoff_active: *handoff_active,
            handoff_reason: handoff_reason.clone(),
            snapshot_epoch: *snapshot_epoch,
        }),
        BrowserOpResponse::Screenshot {
            profile_id,
            tab_id,
            url,
            title,
            snapshot_epoch,
            handoff_active,
            ..
        } => Some(BrowserTabView {
            tab_id: tab_id.clone(),
            profile_id: profile_id.clone(),
            url: url.clone(),
            title: title.clone(),
            active: true,
            handoff_active: *handoff_active,
            handoff_reason: None,
            snapshot_epoch: *snapshot_epoch,
        }),
        _ => None,
    };

    if let Some(tab) = maybe_tab {
        if ctx.session.is_read_only() {
            return;
        }
        let _ = ctx
            .session
            .commit(
                move |tx| {
                    let tab = tab.clone();
                    async move {
                        if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                            tx.create_root_conversation().await?;
                        }
                        let mut doc = tx
                            .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                            .await?;
                        doc.attached_profiles.insert(tab.profile_id.clone());
                        for existing in doc.tabs.values_mut() {
                            if existing.profile_id == tab.profile_id {
                                existing.active = false;
                            }
                        }
                        doc.tabs
                            .insert(format!("{}:{}", tab.profile_id, tab.tab_id), tab);
                        doc.flush()?;
                        Ok(())
                    }
                },
                &ctx.context,
            )
            .await;
        notify();
    }
}

fn parse_read_mode(raw: Option<&str>) -> BrowserReadMode {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("markdown") => BrowserReadMode::Markdown,
        Some("toc") => BrowserReadMode::Toc,
        Some("section") => BrowserReadMode::Section,
        Some("focus") => BrowserReadMode::Focus,
        _ => BrowserReadMode::Axtree,
    }
}

fn parse_mouse_button(raw: Option<&str>) -> BrowserMouseButton {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("right") => BrowserMouseButton::Right,
        Some("middle") => BrowserMouseButton::Middle,
        _ => BrowserMouseButton::Left,
    }
}

fn format_page_tool_result(
    resp: BrowserOpResponse,
    mcp_hint: Option<McpFirstRecommendation>,
) -> ToolExecutionResult {
    match resp {
        BrowserOpResponse::Page {
            profile_id,
            tab_id,
            url,
            title,
            status_code,
            snapshot_epoch,
            handoff_active,
            challenge,
            webmcp_tools,
            content,
            unchanged_since_last,
            ..
        } => {
            let mut header = format!(
                "[profile={profile_id} tab={tab_id} epoch={snapshot_epoch} status={}] {title} ({url})",
                status_code.map_or_else(|| "ok".to_owned(), |c| c.to_string())
            );
            if let Some(ref hint) = mcp_hint {
                header.push_str(&format!("\n[{}]", hint.guidance));
            }
            if let Some(ref ch) = challenge {
                header.push_str(&format!(
                    "\n[bot_challenge vendor={} reason=\"{}\" — call browser_handoff or run on local desktop Executor]",
                    ch.vendor, ch.reason
                ));
            }
            if !webmcp_tools.is_empty() {
                let names: Vec<&str> = webmcp_tools.iter().map(|t| t.name.as_str()).collect();
                header.push_str(&format!(
                    "\n[webmcp_available: {}]",
                    names.join(", ")
                ));
            }
            let body = format!("{header}\n{content}");
            let mut res = ToolExecutionResult::text(body);
            res.details = Some(serde_json::json!({
                "profileId": profile_id,
                "tabId": tab_id,
                "url": url,
                "title": title,
                "statusCode": status_code,
                "snapshotEpoch": snapshot_epoch,
                "handoffActive": handoff_active,
                "unchangedSinceLast": unchanged_since_last,
                "challenge": challenge,
                "mcpPreferred": mcp_hint,
                "webmcpTools": webmcp_tools,
            }));
            res
        }
        other => ToolExecutionResult::text(
            serde_json::to_string_pretty(&other).unwrap_or_else(|_| "ok".to_owned()),
        ),
    }
}

fn format_browser_err(err: ExecClientError) -> ToolExecutionResult {
    let mut res = ToolExecutionResult::error_text(format!("[{}] {}", err.code, err.message));
    res.details = Some(serde_json::json!({
        "code": err.code,
        "message": err.message,
        "capabilityDenied": err.capability_denied,
    }));
    res
}

// ─── Tool Argument Structs ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NavigateArgs {
    url: String,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    tab_id: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    section: Option<String>,
    #[serde(default)]
    focus: Option<String>,
    #[serde(default)]
    since_last: Option<bool>,
    #[serde(default)]
    allow_private_network: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotArgs {
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    tab_id: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    section: Option<String>,
    #[serde(default)]
    focus: Option<String>,
    #[serde(default)]
    since_last: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClickArgs {
    #[serde(alias = "element", alias = "target")]
    r#ref: String,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    tab_id: Option<String>,
    #[serde(default)]
    button: Option<String>,
    #[serde(default)]
    double_click: Option<bool>,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    snapshot_epoch: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TypeArgs {
    #[serde(default, alias = "target")]
    r#ref: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    fields: Option<Vec<BrowserTypeField>>,
    #[serde(default)]
    submit: Option<bool>,
    #[serde(default)]
    clear_first: Option<bool>,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    tab_id: Option<String>,
    #[serde(default)]
    snapshot_epoch: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScreenshotArgs {
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    tab_id: Option<String>,
    #[serde(default)]
    full_page: Option<bool>,
    #[serde(default)]
    clip: Option<BrowserClip>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HandoffArgs {
    reason: String,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    tab_id: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FillCredentialArgs {
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    tab_id: Option<String>,
    #[serde(default)]
    submit: Option<bool>,
}

/// Builds the static `c1.browser` extension with the 6 RL-aligned `@playwright/mcp`-named
/// default tools (`callers: [Model, Tool]`) + durable `C1BrowserSessionsDoc` & handoff wait task.
pub fn create_c1_browser_extension(deps: C1BrowserExtensionDeps) -> Extension {
    let both_callers = Some(vec![ToolCaller::Model, ToolCaller::Tools]);

    // 1. `browser_navigate`
    let deps_nav = deps.clone();
    let mut browser_navigate = define_tool(
        "browser_navigate",
        "Open a URL in C1's browser, wait for SPA hydration, and return a compressed `@e1` accessibility snapshot (or `markdown`/`toc`/`section`/`focus`).",
        obj_with(
            [
                ("url", req(str_desc("Target https:// or http:// URL"))),
                ("profileId", opt(str_desc("Browser profile (default 'default')"))),
                ("tabId", opt(str_desc("Existing tabId or omit for active/new tab"))),
                (
                    "mode",
                    opt(union_of(vec![
                        lit("axtree"),
                        lit("markdown"),
                        lit("toc"),
                        lit("section"),
                        lit("focus"),
                    ])),
                ),
                ("section", opt(str_desc("Heading filter when mode='section'"))),
                ("focus", opt(str_desc("Keyword filter when mode='focus'"))),
                ("sinceLast", opt(bool_desc("Return only lines changed since prior read"))),
                ("allowPrivateNetwork", opt(bool_desc("Allow localhost/LAN dev servers"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: NavigateArgs, ctx: ToolExecuteContext| {
            let deps = deps_nav.clone();
            async move {
                let profile_id = args
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();

                let exec = match route_browser_executor(
                    &deps,
                    &sessions,
                    &profile_id,
                    Some(&args.url),
                )
                .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                    }
                };

                let servers = (deps.get_mcp_servers)().await;
                let mcp_hint = evaluate_mcp_first_route(&args.url, &servers);
                let allowed_origins = (deps.get_egress_hosts)().await;

                let req = BrowserOpRequest::Navigate {
                    profile_id,
                    tab_id: args.tab_id,
                    url: args.url,
                    mode: parse_read_mode(args.mode.as_deref()),
                    section: args.section,
                    focus: args.focus,
                    since_last: args.since_last.unwrap_or(false),
                    allow_private_network: args.allow_private_network.unwrap_or(false),
                    allowed_origins,
                    blocked_origins: Vec::new(),
                    new_tab: false,
                    operator_initiated: false,
                };
                match exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: ctx.call_id.clone(),
                        request: req,
                        expected_hello: None,
                    })
                    .await
                {
                    Ok((_, resp)) => {
                        sync_tab_from_response(&ctx, &resp, &deps.notify_change).await;
                        Ok(ToolExecutionOutcome::Completed(format_page_tool_result(
                            resp, mcp_hint,
                        )))
                    }
                    Err(err) => Ok(ToolExecutionOutcome::Completed(format_browser_err(err))),
                }
            }
        },
    );
    browser_navigate.replay = ToolReplayPolicy::Safe;
    browser_navigate.callers.clone_from(&both_callers);

    // 2. `browser_snapshot`
    let deps_snap = deps.clone();
    let mut browser_snapshot = define_tool(
        "browser_snapshot",
        "Read the current settled page's `@e1` accessibility snapshot or `markdown`/`toc`/`section`/`focus` view without navigating.",
        obj_with(
            [
                ("profileId", opt(str_desc("Browser profile (default 'default')"))),
                ("tabId", opt(str_desc("Target tabId (default active tab)"))),
                (
                    "mode",
                    opt(union_of(vec![
                        lit("axtree"),
                        lit("markdown"),
                        lit("toc"),
                        lit("section"),
                        lit("focus"),
                    ])),
                ),
                ("section", opt(str_desc("Heading filter when mode='section'"))),
                ("focus", opt(str_desc("Keyword filter when mode='focus'"))),
                ("sinceLast", opt(bool_desc("Return only lines changed since prior read"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: SnapshotArgs, ctx: ToolExecuteContext| {
            let deps = deps_snap.clone();
            async move {
                let profile_id = args
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();
                let exec = match route_browser_executor(&deps, &sessions, &profile_id, None).await {
                    Ok(c) => c,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                    }
                };
                let req = BrowserOpRequest::Snapshot {
                    profile_id,
                    tab_id: args.tab_id,
                    mode: parse_read_mode(args.mode.as_deref()),
                    section: args.section,
                    focus: args.focus,
                    since_last: args.since_last.unwrap_or(false),
                };
                match exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: ctx.call_id.clone(),
                        request: req,
                        expected_hello: None,
                    })
                    .await
                {
                    Ok((_, resp)) => {
                        sync_tab_from_response(&ctx, &resp, &deps.notify_change).await;
                        Ok(ToolExecutionOutcome::Completed(format_page_tool_result(
                            resp, None,
                        )))
                    }
                    Err(err) => Ok(ToolExecutionOutcome::Completed(format_browser_err(err))),
                }
            }
        },
    );
    browser_snapshot.replay = ToolReplayPolicy::Safe;
    browser_snapshot.callers.clone_from(&both_callers);

    // 3. `browser_click`
    let deps_click = deps.clone();
    let mut browser_click = define_tool(
        "browser_click",
        "Click an interactive element by `@eN` snapshot ref or CSS selector (verifying visibility and overlay hit-testing).",
        obj_with(
            [
                ("ref", req(str_desc("Snapshot ref (e.g. '@e3') or CSS selector"))),
                ("profileId", opt(str_desc("Browser profile (default 'default')"))),
                ("tabId", opt(str_desc("Target tabId"))),
                (
                    "button",
                    opt(union_of(vec![lit("left"), lit("right"), lit("middle")])),
                ),
                ("doubleClick", opt(bool_desc("Double-click element"))),
                ("force", opt(bool_desc("Bypass covering overlay hit-test"))),
                ("snapshotEpoch", opt(int_schema())),
            ],
            ObjectOptions::default(),
        ),
        move |args: ClickArgs, ctx: ToolExecuteContext| {
            let deps = deps_click.clone();
            async move {
                let profile_id = args
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();
                let exec = match route_browser_executor(&deps, &sessions, &profile_id, None).await {
                    Ok(c) => c,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                    }
                };
                let req = BrowserOpRequest::Click {
                    profile_id,
                    tab_id: args.tab_id,
                    target: args.r#ref,
                    button: parse_mouse_button(args.button.as_deref()),
                    double_click: args.double_click.unwrap_or(false),
                    force: args.force.unwrap_or(false),
                    snapshot_epoch: args.snapshot_epoch,
                };
                match exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: ctx.call_id.clone(),
                        request: req,
                        expected_hello: None,
                    })
                    .await
                {
                    Ok((_, resp)) => {
                        sync_tab_from_response(&ctx, &resp, &deps.notify_change).await;
                        Ok(ToolExecutionOutcome::Completed(format_page_tool_result(
                            resp, None,
                        )))
                    }
                    Err(err) => Ok(ToolExecutionOutcome::Completed(format_browser_err(err))),
                }
            }
        },
    );
    browser_click.replay = ToolReplayPolicy::Unsafe;
    browser_click.callers.clone_from(&both_callers);

    // 4. `browser_type`
    let deps_type = deps.clone();
    let mut browser_type = define_tool(
        "browser_type",
        "Fill one or more form fields by `@eN` ref or CSS selector, optionally submitting with Enter.",
        obj_with(
            [
                ("ref", opt(str_desc("Target `@eN` ref or CSS selector"))),
                ("text", opt(str_desc("Text to type into `ref`"))),
                ("clearFirst", opt(bool_desc("Clear existing field value first (default true)"))),
                ("submit", opt(bool_desc("Press Enter after typing (Tier-3 approval gated)"))),
                ("profileId", opt(str_desc("Browser profile (default 'default')"))),
                ("tabId", opt(str_desc("Target tabId"))),
                ("snapshotEpoch", opt(int_schema())),
            ],
            ObjectOptions::default(),
        ),
        move |args: TypeArgs, ctx: ToolExecuteContext| {
            let deps = deps_type.clone();
            async move {
                let profile_id = args
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let mut fields = args.fields.unwrap_or_default();
                if let Some(target) = args.r#ref
                    && let Some(text) = args.text
                {
                    fields.insert(
                        0,
                        BrowserTypeField {
                            target,
                            value: text,
                            clear_first: args.clear_first.unwrap_or(true),
                        },
                    );
                }
                if fields.is_empty() {
                    return Ok(ToolExecutionOutcome::Completed(
                        ToolExecutionResult::error_text(
                            "browser_type requires `ref` + `text` (or `fields`)",
                        ),
                    ));
                }
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();
                let exec = match route_browser_executor(&deps, &sessions, &profile_id, None).await {
                    Ok(c) => c,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                    }
                };
                let req = BrowserOpRequest::Type {
                    profile_id,
                    tab_id: args.tab_id,
                    fields,
                    submit: args.submit.unwrap_or(false),
                    snapshot_epoch: args.snapshot_epoch,
                };
                match exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: ctx.call_id.clone(),
                        request: req,
                        expected_hello: None,
                    })
                    .await
                {
                    Ok((_, resp)) => {
                        sync_tab_from_response(&ctx, &resp, &deps.notify_change).await;
                        Ok(ToolExecutionOutcome::Completed(format_page_tool_result(
                            resp, None,
                        )))
                    }
                    Err(err) => Ok(ToolExecutionOutcome::Completed(format_browser_err(err))),
                }
            }
        },
    );
    browser_type.replay = ToolReplayPolicy::Unsafe;
    browser_type.callers.clone_from(&both_callers);

    // 5. `browser_take_screenshot` (returns native multimodal `ImageContent` PNG!)
    let deps_shot = deps.clone();
    let mut browser_take_screenshot = define_tool(
        "browser_take_screenshot",
        "Capture a PNG screenshot of the active browser viewport (or full page) as multimodal image content.",
        obj_with(
            [
                ("profileId", opt(str_desc("Browser profile (default 'default')"))),
                ("tabId", opt(str_desc("Target tabId"))),
                ("fullPage", opt(bool_desc("Capture full scrollable document"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: ScreenshotArgs, ctx: ToolExecuteContext| {
            let deps = deps_shot.clone();
            async move {
                let profile_id = args
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();
                let exec = match route_browser_executor(&deps, &sessions, &profile_id, None).await {
                    Ok(c) => c,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                    }
                };
                let req = BrowserOpRequest::Screenshot {
                    profile_id,
                    tab_id: args.tab_id,
                    full_page: args.full_page.unwrap_or(false),
                    clip: args.clip,
                };
                match exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: ctx.call_id.clone(),
                        request: req,
                        expected_hello: None,
                    })
                    .await
                {
                    Ok((_, resp)) => {
                        sync_tab_from_response(&ctx, &resp, &deps.notify_change).await;
                        match resp {
                            BrowserOpResponse::Screenshot {
                                profile_id,
                                tab_id,
                                url,
                                title,
                                mime_type,
                                data_base64,
                                width,
                                height,
                                snapshot_epoch,
                                ..
                            } => {
                                let res = ToolExecutionResult {
                                    content: vec![
                                        ToolResultContentBlock::Text(TextContent::new(format!(
                                            "Screenshot [{profile_id}/{tab_id} {width}x{height} epoch={snapshot_epoch}] {title} ({url})"
                                        ))),
                                        ToolResultContentBlock::Image(ImageContent {
                                            data: data_base64,
                                            mime_type,
                                        }),
                                    ],
                                    details: Some(serde_json::json!({
                                        "profileId": profile_id,
                                        "tabId": tab_id,
                                        "url": url,
                                        "title": title,
                                        "width": width,
                                        "height": height,
                                        "snapshotEpoch": snapshot_epoch,
                                    })),
                                    is_error: false,
                                    usage: None,
                                    control: None,
                                    diagnostics: None,
                                };
                                Ok(ToolExecutionOutcome::Completed(res))
                            }
                            other => Ok(ToolExecutionOutcome::Completed(format_page_tool_result(
                                other, None,
                            ))),
                        }
                    }
                    Err(err) => Ok(ToolExecutionOutcome::Completed(format_browser_err(err))),
                }
            }
        },
    );
    browser_take_screenshot.replay = ToolReplayPolicy::Safe;
    browser_take_screenshot.callers.clone_from(&both_callers);

    // 6. `browser_handoff` (Ghost Handoff: locks tab in `c1-execd` + parks durably until Hand Back!)
    let deps_handoff = deps.clone();
    let mut browser_handoff = define_tool(
        "browser_handoff",
        "Park durably and invite the operator to `Step In` on the live browser tab (e.g. for 1-time login, 2FA, passkey, or CAPTCHA). Resumes automatically when the operator clicks Hand Back.",
        obj_with(
            [
                ("reason", req(str_desc("Short explanation shown in the Inbox & Browser Pane"))),
                ("profileId", opt(str_desc("Browser profile (default 'default')"))),
                ("tabId", opt(str_desc("Target tabId"))),
                ("url", opt(str_desc("Optional URL to open before handing off"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: HandoffArgs, ctx: ToolExecuteContext| {
            let deps = deps_handoff.clone();
            async move {
                let handoff_id = format!("bh:{}", ctx.call_id);
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();

                if let Some(existing) = sessions.active_handoffs.get(&handoff_id) {
                    if let BrowserHandoffPhase::Resumed {
                        snapshot_epoch_after,
                        ..
                    } = existing.phase
                    {
                        return Ok(ToolExecutionOutcome::Completed(ToolExecutionResult::text(
                            format!(
                                "Operator completed browser Step-In for '{}' (snapshot_epoch={snapshot_epoch_after}); call browser_snapshot to inspect the updated page.",
                                existing.url,
                            ),
                        )));
                    }
                    if let Some(raw_task_id) = existing.parked_task_id()
                        && let Some(wait_rec) = ctx
                            .session
                            .storage()
                            .task(raw_task_id, &ctx.context)
                            .await
                            .map_err(DurableError::from)?
                    {
                        if let Ok(sig_tok) = browser_handoff_resumed_signal()
                            && let Ok(Some(SignalState::Value(sig_val))) = read_signal(
                                wait_rec.memos.as_ref(),
                                sig_tok,
                                &handoff_id,
                            )
                        {
                            return Ok(ToolExecutionOutcome::Completed(ToolExecutionResult::text(
                                format!(
                                    "{} (snapshot_epoch={}; call browser_snapshot before acting)",
                                    sig_val.note, sig_val.snapshot_epoch
                                ),
                            )));
                        }
                        if !matches!(wait_rec.state, TaskState::Terminal { .. }) {
                            return Ok(ToolExecutionOutcome::WaitOnChildren(vec![raw_task_id]));
                        }
                    }
                }

                let profile_id = args
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_owned();
                let exec = match route_browser_executor(
                    &deps,
                    &sessions,
                    &profile_id,
                    args.url.as_deref(),
                )
                .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                    }
                };

                let mut resolved_tab_id = args.tab_id.clone();
                if let Some(ref initial_url) = args.url {
                    let allowed_origins = (deps.get_egress_hosts)().await;
                    if let Ok((_, BrowserOpResponse::Page { tab_id, .. })) = exec
                        .browser_op(BrowserOpParams {
                            project_id: deps.project_id.clone(),
                            epoch: (deps.get_epoch)(),
                            idempotency_key: format!("{}:nav", ctx.call_id),
                            request: BrowserOpRequest::Navigate {
                                profile_id: profile_id.clone(),
                                tab_id: resolved_tab_id.clone(),
                                url: initial_url.clone(),
                                mode: BrowserReadMode::Axtree,
                                section: None,
                                focus: None,
                                since_last: false,
                                allow_private_network: false,
                                allowed_origins,
                                blocked_origins: Vec::new(),
                                new_tab: false,
                                operator_initiated: false,
                            },
                            expected_hello: None,
                        })
                        .await
                    {
                        resolved_tab_id = Some(tab_id);
                    }
                }

                let handoff_resp = match exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: format!("{}:lock", ctx.call_id),
                        request: BrowserOpRequest::SetHandoff {
                            profile_id: profile_id.clone(),
                            tab_id: resolved_tab_id,
                            active: true,
                            reason: Some(args.reason.clone()),
                        },
                        expected_hello: None,
                    })
                    .await
                {
                    Ok((_, r)) => r,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                    }
                };

                let (tab_id, url, title, snapshot_epoch) = match handoff_resp {
                    BrowserOpResponse::HandoffState {
                        tab_id,
                        url,
                        title,
                        snapshot_epoch,
                        ..
                    } => (tab_id, url, title, snapshot_epoch),
                    _ => (
                        "t1".to_owned(),
                        args.url.unwrap_or_else(|| "about:blank".to_owned()),
                        String::new(),
                        1,
                    ),
                };

                let wait_spec = c1_browser_handoff_wait_spec();
                let parent_tid = ctx.task_id;
                let conv_id: ConversationId = ctx.conversation_id;
                let call_id = ctx.call_id.clone();
                let reason_clean = args.reason.trim().to_owned();
                let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);

                let wait_tid = ctx
                    .session
                    .commit(
                        move |tx| {
                            let wait_spec = wait_spec.clone();
                            let hid = handoff_id.clone();
                            let call_id = call_id.clone();
                            let profile_id = profile_id.clone();
                            let tab_id = tab_id.clone();
                            let url = url.clone();
                            let title = title.clone();
                            let reason_clean = reason_clean.clone();
                            async move {
                                if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                                    tx.create_root_conversation().await?;
                                }
                                let mut opts = TaskOptions::task_owned(parent_tid);
                                opts.conversation_id = Some(conv_id);
                                opts.abandon_on_restart = false;
                                let w_tid = tx
                                    .create_task(
                                        &wait_spec,
                                        HandoffWaitInput {
                                            handoff_id: hid.clone(),
                                        },
                                        opts,
                                    )
                                    .await?;

                                let mut doc = tx
                                    .conversation_doc(c1_browser_sessions_doc(), ROOT_CONVERSATION_ID)
                                    .await?;
                                apply_start_browser_handoff(
                                    &mut doc,
                                    StoredBrowserHandoff {
                                        handoff_id: hid,
                                        origin: BrowserHandoffOrigin::AgentParked {
                                            call_id,
                                            task_id: w_tid.to_string(),
                                            raw_task_id: w_tid,
                                            conversation_id: conv_id,
                                        },
                                        profile_id,
                                        tab_id,
                                        url,
                                        reason: reason_clean,
                                        phase: BrowserHandoffPhase::Pending,
                                        created_at_ms: now_ms,
                                    },
                                    title,
                                    snapshot_epoch,
                                );
                                doc.flush()?;
                                Ok::<TaskId, SessionError>(w_tid)
                            }
                        },
                        &ctx.context,
                    )
                    .await?;

                (deps.notify_change)();
                Ok(ToolExecutionOutcome::WaitOnChildren(vec![wait_tid]))
            }
        },
    );
    browser_handoff.replay = ToolReplayPolicy::Safe;
    browser_handoff.callers.clone_from(&both_callers);

    // 7. `browser_fill_credential` (Origin-pinned blind autofill from C1 Website Vault; 2FA defaults to Step-In unless TOTP configured!)
    let deps_fill = deps;
    let mut browser_fill_credential = define_tool(
        "browser_fill_credential",
        "Autofill a saved website login from C1's built-in Website Vault (`c1-keychain`) onto the active tab after verifying its live HTTPS frame origin. Plaintext credentials never enter context; if the site challenges 2FA and no TOTP key is configured, automatically invites the operator to Step In.",
        obj_with(
            [
                ("origin", opt(str_desc("Expected https:// origin (defaults to active tab origin)"))),
                ("profileId", opt(str_desc("Browser profile (default 'default')"))),
                ("tabId", opt(str_desc("Target tabId"))),
                ("submit", opt(bool_desc("Submit login form after filling (default true)"))),
            ],
            ObjectOptions::default(),
        ),
        move |args: FillCredentialArgs, ctx: ToolExecuteContext| {
            let deps = deps_fill.clone();
            async move {
                let handoff_id = format!("bh:{}", ctx.call_id);
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();

                // Replay path if `browser_fill_credential` previously parked for 2FA Step-In!
                if let Some(existing) = sessions.active_handoffs.get(&handoff_id) {
                    if let BrowserHandoffPhase::Resumed {
                        snapshot_epoch_after,
                        ..
                    } = existing.phase
                    {
                        return Ok(ToolExecutionOutcome::Completed(ToolExecutionResult::text(
                            format!(
                                "Autofilled saved login and operator completed 2FA Step-In for '{}' (snapshot_epoch={snapshot_epoch_after}); call browser_snapshot to inspect the authenticated page.",
                                existing.url,
                            ),
                        )));
                    }
                    if let Some(raw_task_id) = existing.parked_task_id()
                        && let Some(wait_rec) = ctx
                            .session
                            .storage()
                            .task(raw_task_id, &ctx.context)
                            .await
                            .map_err(DurableError::from)?
                    {
                        if let Ok(sig_tok) = browser_handoff_resumed_signal()
                            && let Ok(Some(SignalState::Value(sig_val))) = read_signal(
                                wait_rec.memos.as_ref(),
                                sig_tok,
                                &handoff_id,
                            )
                        {
                            return Ok(ToolExecutionOutcome::Completed(ToolExecutionResult::text(
                                format!(
                                    "Autofilled saved login and operator completed 2FA Step-In for '{}' (snapshot_epoch={}); call browser_snapshot to inspect the authenticated page.",
                                    existing.url, sig_val.snapshot_epoch
                                ),
                            )));
                        }
                        if !matches!(wait_rec.state, TaskState::Terminal { .. }) {
                            return Ok(ToolExecutionOutcome::WaitOnChildren(vec![raw_task_id]));
                        }
                    }
                }

                let profile_id = args
                    .profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_owned();

                let raw_origin_candidate = match args.origin.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(explicit) => Some(explicit.to_owned()),
                    None => {
                        let tab_match = match args.tab_id.as_deref().filter(|s| !s.trim().is_empty()) {
                            Some(tid) => sessions.tabs.get(&format!("{profile_id}:{tid}")),
                            None => sessions
                                .tabs
                                .values()
                                .find(|t| t.profile_id == profile_id && t.active)
                                .or_else(|| sessions.tabs.values().find(|t| t.profile_id == profile_id)),
                        };
                        tab_match.map(|t| t.url.clone())
                    }
                };

                let exec = match route_browser_executor(
                    &deps,
                    &sessions,
                    &profile_id,
                    raw_origin_candidate.as_deref(),
                )
                .await
                {
                    Ok(c) => c,
                    Err(err) => return Ok(ToolExecutionOutcome::Completed(format_browser_err(err))),
                };

                let resolved_url = match raw_origin_candidate {
                    Some(u) if !u.is_empty() && u != "about:blank" => u,
                    _ => {
                        let (_, tabs_resp) = match exec
                            .browser_op(BrowserOpParams {
                                project_id: deps.project_id.clone(),
                                epoch: (deps.get_epoch)(),
                                idempotency_key: format!("fill-tabs-{}", ctx.call_id),
                                request: BrowserOpRequest::ListTabs {
                                    profile_id: profile_id.clone(),
                                },
                                expected_hello: None,
                            })
                            .await
                        {
                            Ok(r) => r,
                            Err(err) => {
                                return Ok(ToolExecutionOutcome::Completed(format_browser_err(err)));
                            }
                        };
                        match tabs_resp {
                            BrowserOpResponse::Tabs { tabs, .. } => tabs
                                .iter()
                                .find(|t| t.active)
                                .or_else(|| tabs.first())
                                .map(|t| t.url.clone())
                                .unwrap_or_default(),
                            _ => String::new(),
                        }
                    }
                };

                let expected_origin = match canonical_vault_origin(&resolved_url) {
                    Ok(o) => o,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(
                            ToolExecutionResult::error_text(format!(
                                "[origin_mismatch] Cannot autofill credential on '{resolved_url}': {err}"
                            )),
                        ));
                    }
                };

                let maybe_cred = match deps
                    .browser_vault
                    .get_credential(&profile_id, &expected_origin)
                    .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        return Ok(ToolExecutionOutcome::Completed(
                            ToolExecutionResult::error_text(format!("[vault_error] {err}")),
                        ));
                    }
                };
                let Some(cred) = maybe_cred else {
                    return Ok(ToolExecutionOutcome::Completed(
                        ToolExecutionResult::error_text(format!(
                            "[credential_not_found] No saved website login found in C1 Keychain for '{expected_origin}' on profile '{profile_id}'. Call `browser_handoff` so the operator can Step In once (C1 auto-saves the login on completion)."
                        )),
                    ));
                };

                let totp_code = match cred.totp_secret.as_deref() {
                    Some(raw_totp) => match compute_current_totp(raw_totp) {
                        Ok(code) => Some(code.as_str().to_owned()),
                        Err(err) => {
                            return Ok(ToolExecutionOutcome::Completed(
                                ToolExecutionResult::error_text(format!(
                                    "[totp_error] Saved TOTP key for '{expected_origin}' is invalid: {err}"
                                )),
                            ));
                        }
                    },
                    None => None,
                };

                let payload = AutofillCredentialPayload {
                    expected_origin: expected_origin.clone(),
                    username: cred.username.clone(),
                    password: cred.password.clone(),
                    totp_code,
                };
                let submit = args.submit.unwrap_or(true);

                let allow_private_network = expected_origin.starts_with("http://127.0.0.1")
                    || expected_origin.starts_with("http://localhost")
                    || expected_origin.starts_with("http://[::1]");
                let allowed_origins = (deps.get_egress_hosts)().await;
                let (_, resp) = match exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: format!("fill-cred-{}", ctx.call_id),
                        request: BrowserOpRequest::AutofillCredential {
                            profile_id: profile_id.clone(),
                            tab_id: args.tab_id.clone(),
                            credential: payload,
                            submit,
                            allow_private_network,
                            allowed_origins,
                            blocked_origins: Vec::new(),
                        },
                        expected_hello: None,
                    })
                    .await
                {
                    Ok(r) => r,
                    Err(err) => return Ok(ToolExecutionOutcome::Completed(format_browser_err(err))),
                };

                let BrowserOpResponse::AutofillOutcome {
                    profile_id: out_prof,
                    tab_id: out_tab,
                    url: out_url,
                    title: out_title,
                    snapshot_epoch,
                    filled_username,
                    filled_password,
                    filled_totp,
                    requires_two_factor,
                    content,
                } = resp
                else {
                    return Ok(ToolExecutionOutcome::Completed(format_page_tool_result(
                        resp, None,
                    )));
                };

                // If 2FA was challenged and no TOTP key is stored, automatically transition into
                // `Step In` handoff so the operator can enter the 6-digit code in 1 tap!
                if requires_two_factor {
                    let reason = format!("Enter 2FA verification code for {expected_origin}");
                    let _ = exec
                        .browser_op(BrowserOpParams {
                            project_id: deps.project_id.clone(),
                            epoch: (deps.get_epoch)(),
                            idempotency_key: format!("fill-2fa-handoff-{}", ctx.call_id),
                            request: BrowserOpRequest::SetHandoff {
                                profile_id: out_prof.clone(),
                                tab_id: Some(out_tab.clone()),
                                active: true,
                                reason: Some(reason.clone()),
                            },
                            expected_hello: None,
                        })
                        .await;

                    let wait_spec = c1_browser_handoff_wait_spec();
                    let parent_tid = ctx.task_id;
                    let conv_id: ConversationId = ctx.conversation_id;
                    let call_id = ctx.call_id.clone();
                    let now_ms = u64::try_from(ctx.session.now_ms().max(0)).unwrap_or(0);
                    let wait_tid = ctx
                        .session
                        .commit(
                            move |tx| {
                                let wait_spec = wait_spec.clone();
                                let hid = handoff_id.clone();
                                let call_id = call_id.clone();
                                let out_prof = out_prof.clone();
                                let out_tab = out_tab.clone();
                                let out_url = out_url.clone();
                                let out_title = out_title.clone();
                                let reason = reason.clone();
                                async move {
                                    if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                                        tx.create_root_conversation().await?;
                                    }
                                    let mut opts = TaskOptions::task_owned(parent_tid);
                                    opts.conversation_id = Some(conv_id);
                                    opts.abandon_on_restart = false;
                                    let w_tid = tx
                                        .create_task(
                                            &wait_spec,
                                            HandoffWaitInput {
                                                handoff_id: hid.clone(),
                                            },
                                            opts,
                                        )
                                        .await?;
                                    let mut doc = tx
                                        .conversation_doc(
                                            c1_browser_sessions_doc(),
                                            ROOT_CONVERSATION_ID,
                                        )
                                        .await?;
                                    apply_start_browser_handoff(
                                        &mut doc,
                                        StoredBrowserHandoff {
                                            handoff_id: hid,
                                            origin: BrowserHandoffOrigin::AgentParked {
                                                call_id,
                                                task_id: w_tid.to_string(),
                                                raw_task_id: w_tid,
                                                conversation_id: conv_id,
                                            },
                                            profile_id: out_prof,
                                            tab_id: out_tab,
                                            url: out_url,
                                            reason,
                                            phase: BrowserHandoffPhase::Pending,
                                            created_at_ms: now_ms,
                                        },
                                        out_title,
                                        snapshot_epoch,
                                    );
                                    doc.flush()?;
                                    Ok::<TaskId, SessionError>(w_tid)
                                }
                            },
                            &ctx.context,
                        )
                        .await?;
                    (deps.notify_change)();
                    return Ok(ToolExecutionOutcome::WaitOnChildren(vec![wait_tid]));
                }

                // Persist updated tab metadata & wake any sibling projects parked on `(out_prof, expected_origin)`!
                if !ctx.session.is_read_only() {
                    let p_c = out_prof.clone();
                    let t_c = out_tab.clone();
                    let u_c = out_url.clone();
                    let title_c = out_title.clone();
                    let _ = ctx
                        .session
                        .commit(
                            move |tx| {
                                let p_c = p_c.clone();
                                let t_c = t_c.clone();
                                let u_c = u_c.clone();
                                let title_c = title_c.clone();
                                async move {
                                    if tx.conversation(ROOT_CONVERSATION_ID).await?.is_none() {
                                        tx.create_root_conversation().await?;
                                    }
                                    let mut doc = tx
                                        .conversation_doc(
                                            c1_browser_sessions_doc(),
                                            ROOT_CONVERSATION_ID,
                                        )
                                        .await?;
                                    doc.attached_profiles.insert(p_c.clone());
                                    doc.tabs.insert(
                                        format!("{p_c}:{t_c}"),
                                        BrowserTabView {
                                            tab_id: t_c,
                                            profile_id: p_c,
                                            url: u_c,
                                            title: title_c,
                                            active: true,
                                            handoff_active: false,
                                            handoff_reason: None,
                                            snapshot_epoch,
                                        },
                                    );
                                    doc.flush()?;
                                    Ok(())
                                }
                            },
                            &ctx.context,
                        )
                        .await;
                }
                (deps.on_reauth_succeeded)(
                    out_prof.clone(),
                    Some(expected_origin.clone()),
                    snapshot_epoch,
                )
                .await;
                (deps.notify_change)();

                let mut res = ToolExecutionResult::text(format!(
                    "[profile={out_prof} tab={out_tab} epoch={snapshot_epoch} autofill=ok username={filled_username} password={filled_password} totp={filled_totp}] {out_title} ({out_url})\n{content}"
                ));
                res.details = Some(serde_json::json!({
                    "profileId": out_prof,
                    "tabId": out_tab,
                    "url": out_url,
                    "title": out_title,
                    "snapshotEpoch": snapshot_epoch,
                    "filledUsername": filled_username,
                    "filledPassword": filled_password,
                    "filledTotp": filled_totp,
                }));
                Ok(ToolExecutionOutcome::Completed(res))
            }
        },
    );
    browser_fill_credential.replay = ToolReplayPolicy::Safe;
    browser_fill_credential.callers = both_callers;

    let mut tools: Vec<ToolRegistration> = vec![
        browser_click,
        browser_fill_credential,
        browser_handoff,
        browser_navigate,
        browser_snapshot,
        browser_take_screenshot,
        browser_type,
    ];
    tools.sort_by(|a, b| a.name.cmp(&b.name));

    Extension {
        name: C1_BROWSER_EXTENSION_NAME.to_owned(),
        tools,
        sections: Vec::new(),
        tasks: vec![c1_browser_handoff_wait_task()],
        docs: vec![c1_browser_sessions_doc().spec.clone()],
        before_tool: None,
        after_tool: None,
    }
}

/// Secondary browser tools indexed into `McpCatalogStore` (`server_id = "c1.browser"`) so
/// `tool_search` discovers them without bloating the static prompt tool schema!
pub fn secondary_browser_catalog_tools() -> Vec<McpRawTool> {
    vec![
        McpRawTool {
            name: "browser_tabs".to_owned(),
            title: Some("List/Select/Close Browser Tabs".to_owned()),
            description: Some(
                "List, switch, or close tabs in a named C1 browser profile (also available via `page.tabs()` in codemode)."
                    .to_owned(),
            ),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "profileId": { "type": "string" },
                    "action": { "type": "string", "enum": ["list", "select", "close"] },
                    "tabId": { "type": "string" }
                }
            }),
            output_schema: None,
            annotations: Some(McpToolAnnotations {
                title: None,
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            }),
        },
        McpRawTool {
            name: "browser_fetch".to_owned(),
            title: Some("Same-Cookie JSON Fetch & Projection".to_owned()),
            description: Some(
                "Execute a same-origin authenticated JSON fetch inside the browser profile's cookie context with field projection (via `page.fetchJson(...)` in codemode)."
                    .to_owned(),
            ),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "fields": { "type": "array", "items": { "type": "string" } },
                    "profileId": { "type": "string" },
                    "tabId": { "type": "string" }
                },
                "required": ["url"]
            }),
            output_schema: None,
            annotations: Some(McpToolAnnotations {
                title: None,
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(true),
            }),
        },
        McpRawTool {
            name: "browser_batch".to_owned(),
            title: Some("Deterministic Browser Step Batch".to_owned()),
            description: Some(
                "Run a sequence of navigate/click/type/wait_for/snapshot steps in a single Executor round-trip (via `page.batch(...)` in codemode)."
                    .to_owned(),
            ),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "steps": { "type": "array" },
                    "profileId": { "type": "string" },
                    "tabId": { "type": "string" }
                },
                "required": ["steps"]
            }),
            output_schema: None,
            annotations: None,
        },
        McpRawTool {
            name: "browser_probe_webmcp".to_owned(),
            title: Some("Probe W3C navigator.modelContext WebMCP Tools".to_owned()),
            description: Some(
                "Inspect structured WebMCP tools registered by the active web page on `navigator.modelContext`."
                    .to_owned(),
            ),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "profileId": { "type": "string" },
                    "tabId": { "type": "string" }
                }
            }),
            output_schema: None,
            annotations: Some(McpToolAnnotations {
                title: None,
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            }),
        },
    ]
}

fn nested_to_json(tool_name: &str, res: rpi_durable::NestedToolExecutionResult) -> Result<Option<JsonValue>, DurableError> {
    let text = res
        .content
        .iter()
        .filter_map(|b| match b {
            ToolResultContentBlock::Text(t) => Some(t.text.as_str()),
            ToolResultContentBlock::Image(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    if res.is_error {
        return Err(DurableError::custom(if text.is_empty() {
            format!("{tool_name} failed")
        } else {
            text
        }));
    }
    if let Some(mut details) = res.details {
        if let Some(obj) = details.as_object_mut() {
            obj.insert("text".to_owned(), JsonValue::String(text));
        }
        return Ok(Some(details));
    }
    Ok(Some(JsonValue::String(text)))
}

/// Playwright-shaped `page.*` globals injected into QuickJS `codemode` (`page.goto`,
/// `page.snapshot`, `page.click`, `page.fill`, `page.screenshot`, `page.fetchJson`,
/// `page.batch`, `page.tabs`).
///
/// Interactive `page.*` calls delegate through `ctx.call_tool(...)` so every call is gated by
/// `C1SecurityGate` and recorded in `pi.codemode.journal` with zero `c1` coupling in `crates/rpi-*`!
pub fn create_browser_codemode_globals(deps: C1BrowserExtensionDeps) -> Vec<CodemodeGlobal> {
    let page_goto = CodemodeGlobal {
        name: "page.goto".to_owned(),
        description: Some(
            "Navigate browser to `url` and return settled snapshot + metadata (`{ url, mode?, profileId?, tabId?, section?, focus?, sinceLast?, allowPrivateNetwork? }`)."
                .to_owned(),
        ),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "mode": { "type": "string" },
                "profileId": { "type": "string" },
                "tabId": { "type": "string" }
            },
            "required": ["url"]
        })),
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(|raw_args, ctx| {
            Box::pin(async move {
                let args = match raw_args {
                    Some(JsonValue::String(url)) => serde_json::json!({ "url": url }),
                    Some(other) => other,
                    None => JsonValue::Object(JsonObject::new()),
                };
                let res = ctx
                    .call_nested_tool(NestedToolCallInput {
                        name: "browser_navigate".to_owned(),
                        arguments: args,
                        call_id: None,
                        source: None,
                    })
                    .await?;
                nested_to_json("page.goto", res)
            })
        }),
    };

    let page_snapshot = CodemodeGlobal {
        name: "page.snapshot".to_owned(),
        description: Some(
            "Read current settled page snapshot (`{ mode?, section?, focus?, sinceLast?, profileId?, tabId? }`)."
                .to_owned(),
        ),
        input_schema: None,
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(|raw_args, ctx| {
            Box::pin(async move {
                let args = raw_args.unwrap_or_else(|| JsonValue::Object(JsonObject::new()));
                let res = ctx
                    .call_nested_tool(NestedToolCallInput {
                        name: "browser_snapshot".to_owned(),
                        arguments: args,
                        call_id: None,
                        source: None,
                    })
                    .await?;
                nested_to_json("page.snapshot", res)
            })
        }),
    };

    let page_click = CodemodeGlobal {
        name: "page.click".to_owned(),
        description: Some(
            "Click element by `@eN` ref or CSS selector (`{ ref, profileId?, tabId?, button?, doubleClick? }` or string)."
                .to_owned(),
        ),
        input_schema: None,
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(|raw_args, ctx| {
            Box::pin(async move {
                let args = match raw_args {
                    Some(JsonValue::String(r)) => serde_json::json!({ "ref": r }),
                    Some(other) => other,
                    None => JsonValue::Object(JsonObject::new()),
                };
                let res = ctx
                    .call_nested_tool(NestedToolCallInput {
                        name: "browser_click".to_owned(),
                        arguments: args,
                        call_id: None,
                        source: None,
                    })
                    .await?;
                nested_to_json("page.click", res)
            })
        }),
    };

    let page_fill = CodemodeGlobal {
        name: "page.fill".to_owned(),
        description: Some(
            "Fill form field(s) (`{ ref, text, clearFirst?, submit?, profileId?, tabId? }`)."
                .to_owned(),
        ),
        input_schema: None,
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(|raw_args, ctx| {
            Box::pin(async move {
                let args = raw_args.unwrap_or_else(|| JsonValue::Object(JsonObject::new()));
                let res = ctx
                    .call_nested_tool(NestedToolCallInput {
                        name: "browser_type".to_owned(),
                        arguments: args,
                        call_id: None,
                        source: None,
                    })
                    .await?;
                nested_to_json("page.fill", res)
            })
        }),
    };

    let deps_fetch = deps.clone();
    let page_fetch_json = CodemodeGlobal {
        name: "page.fetchJson".to_owned(),
        description: Some(
            "Authenticated same-cookie JSON fetch with field projection (`{ url, fields?, method?, profileId?, tabId?, allowPrivateNetwork? }`)."
                .to_owned(),
        ),
        input_schema: None,
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(move |raw_args, ctx| {
            let deps = deps_fetch.clone();
            Box::pin(async move {
                let obj = raw_args.unwrap_or_else(|| JsonValue::Object(JsonObject::new()));
                let url = obj
                    .get("url")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| DurableError::invalid_argument("page.fetchJson requires `url`"))?
                    .to_owned();
                let profile_id = obj
                    .get("profileId")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("default")
                    .to_owned();
                let tab_id = obj
                    .get("tabId")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                let method = obj
                    .get("method")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                let allow_private = obj
                    .get("allowPrivateNetwork")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let fields: Vec<String> = obj
                    .get("fields")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();

                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();
                if !sessions.attached_profiles.contains(&profile_id) {
                    ctx.call_nested_tool(NestedToolCallInput {
                        name: "browser_snapshot".to_owned(),
                        arguments: serde_json::json!({ "profileId": profile_id }),
                        call_id: None,
                        source: None,
                    })
                    .await?;
                }
                if sessions.is_profile_blocked_in_multiplayer(ctx.conversation_id, &profile_id) {
                    return Err(DurableError::custom(format!(
                        "Multiplayer profile lockout: browser profile '{profile_id}' is not enabled for collaborator threads"
                    )));
                }
                if sessions
                    .is_tab_locked_by_handoff(&profile_id, tab_id.as_deref())
                    .is_some()
                {
                    return Err(DurableError::custom(
                        "Tab is currently locked by operator Step-In handoff",
                    ));
                }

                let exec = route_browser_executor(&deps, &sessions, &profile_id, Some(&url))
                    .await
                    .map_err(|e| DurableError::custom(format!("[{}] {}", e.code, e.message)))?;
                let allowed_origins = (deps.get_egress_hosts)().await;
                let (_, resp) = exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: format!("fetch-{}", Uuid::now_v7().simple()),
                        request: BrowserOpRequest::FetchJson {
                            profile_id,
                            tab_id,
                            url,
                            method,
                            fields,
                            allow_private_network: allow_private,
                            allowed_origins,
                            blocked_origins: Vec::new(),
                        },
                        expected_hello: None,
                    })
                    .await
                    .map_err(|e| DurableError::custom(format!("[{}] {}", e.code, e.message)))?;

                match resp {
                    BrowserOpResponse::JsonData {
                        status_code, value, ..
                    } => Ok(Some(serde_json::json!({
                        "statusCode": status_code,
                        "value": value,
                    }))),
                    other => Ok(Some(serde_json::to_value(other).unwrap_or(JsonValue::Null))),
                }
            })
        }),
    };

    let deps_tabs = deps.clone();
    let page_tabs = CodemodeGlobal {
        name: "page.tabs".to_owned(),
        description: Some("List open browser tabs in `profileId` (default 'default').".to_owned()),
        input_schema: None,
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(move |raw_args, ctx| {
            let deps = deps_tabs.clone();
            Box::pin(async move {
                let profile_id = raw_args
                    .as_ref()
                    .and_then(|v| v.get("profileId"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("default")
                    .to_owned();
                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();
                if !sessions.attached_profiles.contains(&profile_id) {
                    ctx.call_nested_tool(NestedToolCallInput {
                        name: "browser_snapshot".to_owned(),
                        arguments: serde_json::json!({ "profileId": profile_id }),
                        call_id: None,
                        source: None,
                    })
                    .await?;
                }
                if sessions.is_profile_blocked_in_multiplayer(ctx.conversation_id, &profile_id) {
                    return Err(DurableError::custom(format!(
                        "Multiplayer profile lockout: browser profile '{profile_id}' is not enabled for collaborator threads"
                    )));
                }
                let exec = route_browser_executor(&deps, &sessions, &profile_id, None)
                    .await
                    .map_err(|e| DurableError::custom(format!("[{}] {}", e.code, e.message)))?;
                let (_, resp) = exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: format!("tabs-{}", Uuid::now_v7().simple()),
                        request: BrowserOpRequest::ListTabs { profile_id },
                        expected_hello: None,
                    })
                    .await
                    .map_err(|e| DurableError::custom(format!("[{}] {}", e.code, e.message)))?;
                Ok(Some(serde_json::to_value(resp).unwrap_or(JsonValue::Null)))
            })
        }),
    };

    let deps_batch = deps;
    let page_batch = CodemodeGlobal {
        name: "page.batch".to_owned(),
        description: Some(
            "Execute a read-only/interactive step batch (`{ steps, profileId?, tabId?, allowPrivateNetwork? }`)."
                .to_owned(),
        ),
        input_schema: None,
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(move |raw_args, ctx| {
            let deps = deps_batch.clone();
            Box::pin(async move {
                let obj = raw_args.unwrap_or_else(|| JsonValue::Object(JsonObject::new()));
                let steps: Vec<BrowserBatchStep> = serde_json::from_value(
                    obj.get("steps")
                        .cloned()
                        .unwrap_or_else(|| JsonValue::Array(Vec::new())),
                )
                .map_err(|e| DurableError::invalid_argument(format!("invalid batch steps: {e}")))?;
                // Refuse submit-capable Type steps inside un-gated page.batch; force `page.fill` so Tier-3 gate runs!
                if steps
                    .iter()
                    .any(|s| matches!(s, BrowserBatchStep::Type { submit: true, .. }))
                {
                    return Err(DurableError::custom(
                        "Mutating submit=true steps must use `page.fill({ ..., submit: true })` so Tier-3 operator approval runs",
                    ));
                }
                let profile_id = obj
                    .get("profileId")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("default")
                    .to_owned();
                let tab_id = obj
                    .get("tabId")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                let allow_private = obj
                    .get("allowPrivateNetwork")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);

                let sessions = ctx
                    .session
                    .snapshot_conversation(
                        c1_browser_sessions_doc(),
                        ROOT_CONVERSATION_ID,
                        &ctx.context,
                    )
                    .await?
                    .unwrap_or_default();
                if !sessions.attached_profiles.contains(&profile_id) {
                    ctx.call_nested_tool(NestedToolCallInput {
                        name: "browser_snapshot".to_owned(),
                        arguments: serde_json::json!({ "profileId": profile_id }),
                        call_id: None,
                        source: None,
                    })
                    .await?;
                }
                if sessions.is_profile_blocked_in_multiplayer(ctx.conversation_id, &profile_id) {
                    return Err(DurableError::custom(format!(
                        "Multiplayer profile lockout: browser profile '{profile_id}' is not enabled for collaborator threads"
                    )));
                }
                if sessions
                    .is_tab_locked_by_handoff(&profile_id, tab_id.as_deref())
                    .is_some()
                {
                    return Err(DurableError::custom(
                        "Tab is currently locked by operator Step-In handoff",
                    ));
                }

                let first_nav_url = steps.iter().find_map(|s| match s {
                    BrowserBatchStep::Navigate { url } => Some(url.as_str()),
                    _ => None,
                });
                let exec = route_browser_executor(&deps, &sessions, &profile_id, first_nav_url)
                    .await
                    .map_err(|e| DurableError::custom(format!("[{}] {}", e.code, e.message)))?;
                let allowed_origins = (deps.get_egress_hosts)().await;
                let (_, resp) = exec
                    .browser_op(BrowserOpParams {
                        project_id: deps.project_id.clone(),
                        epoch: (deps.get_epoch)(),
                        idempotency_key: format!("batch-{}", Uuid::now_v7().simple()),
                        request: BrowserOpRequest::Batch {
                            profile_id,
                            tab_id,
                            steps,
                            allow_private_network: allow_private,
                            allowed_origins,
                            blocked_origins: Vec::new(),
                        },
                        expected_hello: None,
                    })
                    .await
                    .map_err(|e| DurableError::custom(format!("[{}] {}", e.code, e.message)))?;
                Ok(Some(serde_json::to_value(resp).unwrap_or(JsonValue::Null)))
            })
        }),
    };

    let page_fill_credential = CodemodeGlobal {
        name: "page.fillCredential".to_owned(),
        description: Some(
            "Autofill saved website login from C1 Website Vault (`{ origin?, profileId?, tabId?, submit? }`)."
                .to_owned(),
        ),
        input_schema: None,
        output_schema: None,
        signature: None,
        spread: false,
        execute: Arc::new(|raw_args, ctx| {
            Box::pin(async move {
                let args = raw_args.unwrap_or_else(|| JsonValue::Object(JsonObject::new()));
                let res = ctx
                    .call_nested_tool(NestedToolCallInput {
                        name: "browser_fill_credential".to_owned(),
                        arguments: args,
                        call_id: None,
                        source: None,
                    })
                    .await?;
                nested_to_json("page.fillCredential", res)
            })
        }),
    };

    vec![
        page_batch,
        page_click,
        page_fetch_json,
        page_fill,
        page_fill_credential,
        page_goto,
        page_snapshot,
        page_tabs,
    ]
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::mcp_client::{McpAuthMode, McpTransportKind};

    #[test]
    fn guardrail_catalog_covers_at_least_98_unique_domains_and_matches_subdomains() {
        let unique: std::collections::BTreeSet<&str> =
            ACCOUNT_SAFETY_GUARDRAIL_DOMAINS.iter().copied().collect();
        assert!(
            unique.len() >= 98,
            "expected >=98 guardrail domains, got {}",
            unique.len()
        );
        assert_eq!(
            is_account_safety_guardrail_url("https://x.com/home"),
            Some("x.com")
        );
        assert_eq!(
            is_account_safety_guardrail_url("https://www.linkedin.com/in/example"),
            Some("linkedin.com")
        );
        assert_eq!(
            is_account_safety_guardrail_url("https://old.reddit.com/r/rust"),
            Some("reddit.com")
        );
        assert!(is_account_safety_guardrail_url("https://docs.rs/tokio").is_none());
    }

    #[test]
    fn rule_zero_mcp_first_router_identifies_canvas_and_connected_servers() {
        let mut servers = BTreeMap::new();
        servers.insert(
            "gsheets-prod".to_owned(),
            StoredMcpServerConfig {
                server_id: "gsheets-prod".to_owned(),
                name: "Google Sheets Workspace".to_owned(),
                enabled: true,
                transport: McpTransportKind::StreamableHttp,
                url: Some("https://mcp.example.com/gsheets".to_owned()),
                headers: BTreeMap::new(),
                allow_private_network: false,
                auth_mode: McpAuthMode::Static,
                oauth_client_id: None,
                oauth_client_metadata_url: None,
                oauth_scopes: Vec::new(),
                oauth_connected: false,
                oauth_issuer: None,
                oauth_granted_scope: None,
                oauth_required_scope: None,
                oauth_expires_at_ms: None,
                oauth_resource_metadata_url: None,
                command: None,
                args: Vec::new(),
                cwd: None,
                env: BTreeMap::new(),
                sandbox: c1_proto::exec::SandboxTier::ReadOnly,
                allowed_hosts: Vec::new(),
                has_secret: false,
                has_bearer_token: false,
                secret_header_names: Vec::new(),
                secret_env_keys: Vec::new(),
                secret_allowed_hosts: Vec::new(),
                secret_revision: 0,
                secret_updated_at_ms: None,
                oauth_available_hint: None,
                config_digest: "d1".to_owned(),
                catalog_digest: None,
                acknowledged_catalog_digest: None,
                schema_changed_at_ms: None,
                schema_changed_summary: None,
                auth_required: false,
                last_error: None,
                tool_count: 4,
                protocol_version: None,
                last_synced_at_ms: None,
                created_at_ms: 1,
                updated_at_ms: 1,
            },
        );

        let rec = evaluate_mcp_first_route(
            "https://docs.google.com/spreadsheets/d/12345/edit",
            &servers,
        )
        .expect("should match gsheets");
        assert_eq!(rec.connector_id, "gsheets");
        assert!(rec.canvas_heavy);
        assert_eq!(rec.connected_server_id.as_deref(), Some("gsheets-prod"));

        let figma = evaluate_mcp_first_route("https://www.figma.com/design/abc", &servers)
            .expect("should match figma");
        assert_eq!(figma.connector_id, "figma");
        assert!(figma.canvas_heavy);
        assert!(figma.connected_server_id.is_none());
    }
}
