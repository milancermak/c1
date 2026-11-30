#![forbid(unsafe_code)]

//! `c1-browser`: Pure-Rust Chromium controller inside `c1-execd` over `--remote-debugging-pipe`
//! with `SIGKILL`-proof PGID watchdog cleanup, `0700` named profiles, DNS-pinned SSRF & 3xx
//! redirect guards, `flashbrowse`-grade AXTree token compression, actionability hit-testing,
//! Ghost handoff locking, and in-place `Page.startScreencast` + trusted input relay.

pub mod cdp;
pub mod installer;
pub mod profiles;
pub mod settle_and_ax;
pub mod ssrf;
pub mod vault;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use c1_proto::browser::{
    BrowserBatchStep, BrowserChallengeInfo, BrowserClip, BrowserMouseButton, BrowserOpRequest,
    BrowserOpResponse, BrowserReadMode, BrowserTabView, BrowserTrustedInput, BrowserTypeField,
    WebMcpToolSummary,
};
use c1_proto::exec::{CapabilityDenied, CapabilityKind};
use c1_sys::{AttachedBrowserProcess, spawn_with_cdp_pipes};
use serde_json::{Value as JsonValue, json};
use tokio::sync::{mpsc, oneshot};

use crate::cdp::{CdpClient, CdpEvent};
use crate::installer::{
    build_chrome_launch_args, build_clean_user_agent_override, discover_browser_executable,
};
use crate::profiles::{
    canonical_origin, ensure_profile_user_data_dir, load_profile_meta, now_unix_ms,
    record_profile_sign_out, redact_url_query_secrets, validate_profile_id,
};
use crate::settle_and_ax::{
    CompressedSnapshot, PAGE_INSPECT_SCRIPT, SnapshotRefTarget, compress_ax_and_dom_snapshot,
    compute_since_last_diff, render_reading_mode,
};
use crate::ssrf::{NavigationPolicyError, detect_bot_challenge, validate_navigation_url};
use crate::vault::{
    TabVaultCaptureState, check_and_promote_login_success, execute_origin_pinned_autofill,
    sample_operator_inputs_before_submit,
};

const SETTLE_TIMEOUT_MS: u64 = 12_000;
const SETTLE_POLL_MS: u64 = 80;

#[derive(Debug, Clone)]
pub struct BrowserFailure {
    pub code: String,
    pub message: String,
    pub capability_denied: Option<Box<CapabilityDenied>>,
}

impl BrowserFailure {
    pub fn plain(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            capability_denied: None,
        }
    }

    pub fn from_nav_policy(err: NavigationPolicyError, target: &str) -> Self {
        let code = err.code().to_owned();
        let message = err.message().to_owned();
        let denied = match err {
            NavigationPolicyError::SsrfBlocked(_) | NavigationPolicyError::SiteBlocked(_) => {
                Some(Box::new(CapabilityDenied {
                    kind: CapabilityKind::NetworkHost,
                    target: target.to_owned(),
                    reason: message.clone(),
                    suggested_grant: None,
                }))
            }
            _ => None,
        };
        Self {
            code,
            message,
            capability_denied: denied,
        }
    }
}

/// Explicit tab control mode making illegal combinations unrepresentable:
/// - `AgentControlled` owns `@eN` refs and optional media/font blocking.
/// - `HumanStepIn` cannot hold stale agent `@eN` refs or blocked images and owns the screencast flag.
enum TabControlMode {
    AgentControlled {
        refs: BTreeMap<String, SnapshotRefTarget>,
        images_blocked: bool,
    },
    HumanStepIn {
        reason: Option<String>,
        screencast_running: bool,
    },
}

struct TabState {
    tab_id: String,
    target_id: String,
    session_id: String,
    url: String,
    title: String,
    last_status_code: Option<u16>,
    last_headers: BTreeMap<String, String>,
    snapshot_epoch: u64,
    last_reads: BTreeMap<String, String>,
    control: TabControlMode,
    latest_screencast_jpeg: Option<(String, u32, u32)>,
    vault_capture: TabVaultCaptureState,
}

impl TabState {
    fn is_handoff_active(&self) -> bool {
        matches!(self.control, TabControlMode::HumanStepIn { .. })
    }

    fn handoff_reason(&self) -> Option<&str> {
        match &self.control {
            TabControlMode::HumanStepIn { reason, .. } => reason.as_deref(),
            TabControlMode::AgentControlled { .. } => None,
        }
    }

    fn is_images_blocked(&self) -> bool {
        matches!(
            self.control,
            TabControlMode::AgentControlled {
                images_blocked: true,
                ..
            }
        )
    }

    fn clear_images_blocked(&mut self) {
        if let TabControlMode::AgentControlled {
            ref mut images_blocked,
            ..
        } = self.control
        {
            *images_blocked = false;
        }
    }

    fn clear_refs(&mut self) {
        if let TabControlMode::AgentControlled { ref mut refs, .. } = self.control {
            refs.clear();
        }
    }

    fn set_refs(&mut self, next_refs: BTreeMap<String, SnapshotRefTarget>) {
        if let TabControlMode::AgentControlled { ref mut refs, .. } = self.control {
            *refs = next_refs;
        }
    }

    fn get_ref(&self, key: &str) -> Option<&SnapshotRefTarget> {
        match &self.control {
            TabControlMode::AgentControlled { refs, .. } => refs.get(key),
            TabControlMode::HumanStepIn { .. } => None,
        }
    }
}

struct ProfileInstance {
    profile_id: String,
    cdp: CdpClient,
    process: AttachedBrowserProcess,
    ua_override_params: Option<JsonValue>,
    tabs: BTreeMap<String, TabState>,
    active_tab_id: Option<String>,
    next_tab_seq: u64,
    session_started_ms: u64,
}

impl ProfileInstance {
    fn terminate(&mut self) {
        let _ = self.process.child.kill();
        let _ = self.process.child.wait();
    }
}

enum ManagerCmd {
    Execute {
        op: Box<BrowserOpRequest>,
        reply: oneshot::Sender<Result<BrowserOpResponse, BrowserFailure>>,
    },
    ActivePids {
        reply: oneshot::Sender<Vec<u32>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Cloneable lock-free handle to `c1-execd`'s single-owner browser manager actor.
#[derive(Clone)]
pub struct BrowserManager {
    tx: mpsc::Sender<ManagerCmd>,
    browser_available: bool,
}

impl std::fmt::Debug for BrowserManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserManager")
            .field("browser_available", &self.browser_available)
            .finish_non_exhaustive()
    }
}

impl BrowserManager {
    pub fn spawn(state_dir: PathBuf, cache_dir: PathBuf) -> Self {
        let executable = discover_browser_executable(Some(&cache_dir));
        let browser_available = executable.is_some();
        let (tx, mut rx) = mpsc::channel::<ManagerCmd>(64);
        let (ev_forward_tx, mut ev_forward_rx) = mpsc::channel::<(String, CdpEvent)>(256);

        tokio::spawn(async move {
            let mut instances: BTreeMap<String, ProfileInstance> = BTreeMap::new();

            loop {
                tokio::select! {
                    Some((prof_id, ev)) = ev_forward_rx.recv() => {
                        if let Some(inst) = instances.get_mut(&prof_id) {
                            handle_cdp_event(inst, ev).await;
                        }
                    }
                    maybe_cmd = rx.recv() => {
                        match maybe_cmd {
                            Some(ManagerCmd::Execute { op, reply }) => {
                                // Drain any queued CDP events before servicing the command so status/frames are fresh.
                                while let Ok((prof_id, ev)) = ev_forward_rx.try_recv() {
                                    if let Some(inst) = instances.get_mut(&prof_id) {
                                        handle_cdp_event(inst, ev).await;
                                    }
                                }
                                let res = execute_op(
                                    &state_dir,
                                    &cache_dir,
                                    &mut instances,
                                    &ev_forward_tx,
                                    &mut ev_forward_rx,
                                    *op,
                                )
                                .await;
                                let _ = reply.send(res);
                            }
                            Some(ManagerCmd::ActivePids { reply }) => {
                                let pids = instances.values().map(|i| i.process.pid).collect();
                                let _ = reply.send(pids);
                            }
                            Some(ManagerCmd::Shutdown { reply }) => {
                                for (_, mut inst) in std::mem::take(&mut instances) {
                                    inst.cdp.shutdown().await;
                                    inst.terminate();
                                }
                                let _ = reply.send(());
                                break;
                            }
                            None => {
                                for (_, mut inst) in std::mem::take(&mut instances) {
                                    inst.cdp.shutdown().await;
                                    inst.terminate();
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        Self {
            tx,
            browser_available,
        }
    }

    pub fn is_browser_available(&self) -> bool {
        self.browser_available || discover_browser_executable(None).is_some()
    }

    pub async fn execute(&self, op: BrowserOpRequest) -> Result<BrowserOpResponse, BrowserFailure> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ManagerCmd::Execute {
                op: Box::new(op),
                reply: tx,
            })
            .await
            .map_err(|_| {
                BrowserFailure::plain("internal", "browser manager actor is no longer running")
            })?;
        rx.await.map_err(|_| {
            BrowserFailure::plain("internal", "browser manager dropped response channel")
        })?
    }

    pub async fn active_pids(&self) -> Vec<u32> {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(ManagerCmd::ActivePids { reply: tx }).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(ManagerCmd::Shutdown { reply: tx }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

async fn handle_cdp_event(inst: &mut ProfileInstance, ev: CdpEvent) {
    let Some(ref sid) = ev.session_id else {
        if ev.method == "Target.targetDestroyed"
            && let Some(tid) = ev.params.get("targetId").and_then(JsonValue::as_str)
        {
            let dead_key = inst
                .tabs
                .iter()
                .find(|(_, t)| t.target_id == tid)
                .map(|(k, _)| k.clone());
            if let Some(key) = dead_key {
                inst.tabs.remove(&key);
                if inst.active_tab_id.as_deref() == Some(key.as_str()) {
                    inst.active_tab_id = inst.tabs.keys().next().cloned();
                }
            }
        }
        return;
    };

    let Some(tab) = inst.tabs.values_mut().find(|t| &t.session_id == sid) else {
        return;
    };

    match ev.method.as_str() {
        "Page.frameNavigated" => {
            if ev
                .params
                .get("frame")
                .and_then(|f| f.get("parentId"))
                .is_none()
                && let Some(u) = ev
                    .params
                    .get("frame")
                    .and_then(|f| f.get("url"))
                    .and_then(JsonValue::as_str)
            {
                let clean = redact_url_query_secrets(u);
                if tab.url != clean {
                    tab.url = clean;
                    tab.clear_refs();
                }
            }
        }
        "Network.responseReceived" => {
            if ev.params.get("type").and_then(JsonValue::as_str) == Some("Document")
                && let Some(resp) = ev.params.get("response")
            {
                if let Some(code) = resp.get("status").and_then(JsonValue::as_u64) {
                    tab.last_status_code = u16::try_from(code).ok();
                }
                if let Some(hdrs) = resp.get("headers").and_then(JsonValue::as_object) {
                    tab.last_headers.clear();
                    for (k, v) in hdrs {
                        if let Some(s) = v.as_str() {
                            tab.last_headers.insert(k.clone(), s.to_owned());
                        }
                    }
                }
            }
        }
        "Page.javascriptDialogOpening" => {
            // Auto-dismiss unexpected blocking modal alerts/confirms so headless tabs never deadlock.
            let cdp = inst.cdp.clone();
            let session_id = tab.session_id.clone();
            tokio::spawn(async move {
                let _ = cdp
                    .call(
                        Some(&session_id),
                        "Page.handleJavaScriptDialog",
                        json!({ "accept": false }),
                    )
                    .await;
            });
        }
        "Page.screencastFrame" => {
            let ack_id = ev.params.get("sessionId").and_then(JsonValue::as_u64);
            if let Some(data) = ev.params.get("data").and_then(JsonValue::as_str) {
                let w = ev
                    .params
                    .get("metadata")
                    .and_then(|m| m.get("deviceWidth"))
                    .and_then(JsonValue::as_f64)
                    .map_or(1280, |v| v.max(1.0) as u32);
                let h = ev
                    .params
                    .get("metadata")
                    .and_then(|m| m.get("deviceHeight"))
                    .and_then(JsonValue::as_f64)
                    .map_or(800, |v| v.max(1.0) as u32);
                tab.latest_screencast_jpeg = Some((data.to_owned(), w, h));
            }
            if let Some(frame_sid) = ack_id {
                let cdp = inst.cdp.clone();
                let session_id = tab.session_id.clone();
                tokio::spawn(async move {
                    let _ = cdp
                        .call(
                            Some(&session_id),
                            "Page.screencastFrameAck",
                            json!({ "sessionId": frame_sid }),
                        )
                        .await;
                });
            }
        }
        _ => {}
    }
}

async fn ensure_profile_instance<'a>(
    state_dir: &Path,
    cache_dir: &Path,
    instances: &'a mut BTreeMap<String, ProfileInstance>,
    ev_forward_tx: &mpsc::Sender<(String, CdpEvent)>,
    profile_id: &str,
) -> Result<&'a mut ProfileInstance, BrowserFailure> {
    validate_profile_id(profile_id).map_err(|m| BrowserFailure::plain("invalid_profile", m))?;

    if let Some(existing) = instances.get_mut(profile_id) {
        if existing.process.child.try_wait().ok().flatten().is_none() {
            enforce_sign_out_always_wins(state_dir, existing).await;
            return instances
                .get_mut(profile_id)
                .ok_or_else(|| BrowserFailure::plain("internal", "profile lookup vanished"));
        }
        instances.remove(profile_id);
    }

    let Some(exe) = discover_browser_executable(Some(cache_dir)) else {
        return Err(BrowserFailure::plain(
            "browser_unavailable",
            "no Chrome / Chrome for Testing / Chromium binary found on Executor host",
        ));
    };

    let user_data_dir = ensure_profile_user_data_dir(state_dir, profile_id)
        .map_err(|m| BrowserFailure::plain("profile_error", m))?;
    // Clear stale SingletonLock files left behind if a previous host rebooted hard.
    for lock_name in ["SingletonLock", "SingletonCookie", "SingletonSocket"] {
        let _ = std::fs::remove_file(user_data_dir.join(lock_name));
    }

    let args = build_chrome_launch_args(&user_data_dir, None);
    let mut cmd = Command::new(&exe);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    let (process, cdp_reader, cdp_writer) = spawn_with_cdp_pipes(cmd)
        .map_err(|m| BrowserFailure::plain("browser_launch_failed", m))?
        .split_pipes();
    let (cdp, mut ev_rx) = CdpClient::spawn(cdp_reader, cdp_writer);
    let prof_owned = profile_id.to_owned();
    let fwd = ev_forward_tx.clone();
    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if fwd.send((prof_owned.clone(), ev)).await.is_err() {
                break;
            }
        }
    });

    let ua_override_params = inst_user_agent_override(&cdp).await;

    let mut inst = ProfileInstance {
        profile_id: profile_id.to_owned(),
        cdp,
        process,
        ua_override_params,
        tabs: BTreeMap::new(),
        active_tab_id: None,
        next_tab_seq: 1,
        session_started_ms: now_unix_ms(),
    };

    if let Err(err) = create_or_attach_initial_tab(&mut inst).await {
        inst.cdp.shutdown().await;
        inst.terminate();
        return Err(BrowserFailure::plain("browser_init_failed", err));
    }

    enforce_sign_out_always_wins(state_dir, &mut inst).await;
    instances.insert(profile_id.to_owned(), inst);
    instances
        .get_mut(profile_id)
        .ok_or_else(|| BrowserFailure::plain("internal", "profile insertion missing"))
}

async fn enforce_sign_out_always_wins(state_dir: &Path, inst: &mut ProfileInstance) {
    let Ok(meta) = load_profile_meta(state_dir, &inst.profile_id) else {
        return;
    };
    for (origin, signed_out_at) in &meta.signed_out_origins {
        if *signed_out_at >= inst.session_started_ms {
            let _ = clear_origin_cookies_and_storage(&inst.cdp, origin).await;
        }
    }
    inst.session_started_ms = now_unix_ms();
}

async fn clear_origin_cookies_and_storage(cdp: &CdpClient, origin: &str) -> Result<u32, String> {
    let norm = canonical_origin(origin)?;
    let host = url::Url::parse(&norm)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let mut cleared = 0u32;

    if let Ok(res) = cdp.call(None, "Storage.getCookies", json!({})).await
        && let Some(cookies) = res.get("cookies").and_then(JsonValue::as_array)
    {
        for c in cookies {
            let c_dom = c
                .get("domain")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim_start_matches('.')
                .to_ascii_lowercase();
            let c_name = c.get("name").and_then(JsonValue::as_str).unwrap_or("");
            if !c_name.is_empty()
                && (c_dom == host || host.ends_with(&format!(".{c_dom}")) || c_dom.ends_with(&format!(".{host}")))
            {
                let mut params = json!({ "name": c_name, "domain": c.get("domain").and_then(JsonValue::as_str).unwrap_or(&host) });
                if let Some(path) = c.get("path").and_then(JsonValue::as_str) {
                    params["path"] = json!(path);
                }
                if cdp.call(None, "Network.deleteCookies", params).await.is_ok() {
                    cleared = cleared.saturating_add(1);
                }
            }
        }
    }

    let _ = cdp
        .call(
            None,
            "Storage.clearDataForOrigin",
            json!({ "origin": norm, "storageTypes": "all" }),
        )
        .await;
    Ok(cleared)
}

async fn create_or_attach_initial_tab(inst: &mut ProfileInstance) -> Result<String, String> {
    let targets = inst
        .cdp
        .call(None, "Target.getTargets", json!({}))
        .await?;
    let existing_page = targets
        .get("targetInfos")
        .and_then(JsonValue::as_array)
        .and_then(|arr| {
            arr.iter().find(|t| {
                t.get("type").and_then(JsonValue::as_str) == Some("page")
            })
        })
        .and_then(|t| t.get("targetId").and_then(JsonValue::as_str))
        .map(str::to_owned);

    let target_id = match existing_page {
        Some(tid) => tid,
        None => {
            let created = inst
                .cdp
                .call(
                    None,
                    "Target.createTarget",
                    json!({ "url": "about:blank" }),
                )
                .await?;
            created
                .get("targetId")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "Target.createTarget returned no targetId".to_owned())?
                .to_owned()
        }
    };

    attach_and_enable_tab(inst, target_id).await
}

async fn open_new_tab(inst: &mut ProfileInstance) -> Result<String, BrowserFailure> {
    let created = inst
        .cdp
        .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
    let target_id = created
        .get("targetId")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| BrowserFailure::plain("cdp_error", "missing targetId"))?
        .to_owned();
    attach_and_enable_tab(inst, target_id)
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))
}

async fn inst_user_agent_override(cdp: &CdpClient) -> Option<JsonValue> {
    let ver = cdp.call(None, "Browser.getVersion", json!({})).await.ok()?;
    let raw_ua = ver.get("userAgent").and_then(JsonValue::as_str).unwrap_or("");
    let raw_product = ver.get("product").and_then(JsonValue::as_str).unwrap_or("");
    build_clean_user_agent_override(raw_ua, raw_product)
}

async fn navigate_history_delta(cdp: &CdpClient, session_id: &str, delta: isize) {
    let Ok(hist) = cdp
        .call(Some(session_id), "Page.getNavigationHistory", json!({}))
        .await
    else {
        return;
    };
    let Some(cur) = hist.get("currentIndex").and_then(JsonValue::as_i64) else {
        return;
    };
    let Some(entries) = hist.get("entries").and_then(JsonValue::as_array) else {
        return;
    };
    let target_idx = cur.saturating_add(delta as i64);
    if target_idx < 0 {
        return;
    }
    if let Some(entry_id) = usize::try_from(target_idx)
        .ok()
        .and_then(|idx| entries.get(idx))
        .and_then(|e| e.get("id"))
        .and_then(JsonValue::as_i64)
    {
        let _ = cdp
            .call(
                Some(session_id),
                "Page.navigateToHistoryEntry",
                json!({ "entryId": entry_id }),
            )
            .await;
    }
}

async fn attach_and_enable_tab(
    inst: &mut ProfileInstance,
    target_id: String,
) -> Result<String, String> {
    let attached = inst
        .cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        )
        .await?;
    let session_id = attached
        .get("sessionId")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "Target.attachToTarget returned no sessionId".to_owned())?
        .to_owned();

    // Intentionally omit `Runtime.enable` so pages never observe active V8 inspector/console hooks;
    // all helper scripts execute via `Page.createIsolatedWorld` (`CdpClient::eval_isolated`).
    let _ = inst.cdp.call(Some(&session_id), "Page.enable", json!({})).await?;
    let _ = inst.cdp.call(Some(&session_id), "DOM.enable", json!({})).await?;
    let _ = inst.cdp.call(Some(&session_id), "Network.enable", json!({})).await?;
    let _ = inst
        .cdp
        .call(Some(&session_id), "Accessibility.enable", json!({}))
        .await?;

    if let Some(ref ua_params) = inst.ua_override_params {
        let _ = inst
            .cdp
            .call(
                Some(&session_id),
                "Emulation.setUserAgentOverride",
                ua_params.clone(),
            )
            .await;
    }

    // Block heavy images & fonts during default agent text reads while keeping CSS unblocked
    // (so `display:none` / `visibility:hidden` prompt-injection traps stay hidden!).
    let _ = set_tab_resource_blocking(&inst.cdp, &session_id, true).await;

    let tab_id = format!("t{}", inst.next_tab_seq);
    inst.next_tab_seq = inst.next_tab_seq.saturating_add(1);
    inst.active_tab_id = Some(tab_id.clone());
    inst.tabs.insert(
        tab_id.clone(),
        TabState {
            tab_id: tab_id.clone(),
            target_id,
            session_id,
            url: "about:blank".to_owned(),
            title: String::new(),
            last_status_code: None,
            last_headers: BTreeMap::new(),
            snapshot_epoch: 1,
            last_reads: BTreeMap::new(),
            control: TabControlMode::AgentControlled {
                refs: BTreeMap::new(),
                images_blocked: true,
            },
            latest_screencast_jpeg: None,
            vault_capture: TabVaultCaptureState::default(),
        },
    );
    Ok(tab_id)
}

async fn set_tab_resource_blocking(
    cdp: &CdpClient,
    session_id: &str,
    block_media_and_fonts: bool,
) -> Result<(), String> {
    let urls = if block_media_and_fonts {
        vec![
            "*.woff", "*.woff2", "*.ttf", "*.otf", "*.mp4", "*.webm", "*.avi",
            "*google-analytics.com*", "*doubleclick.net*", "*googletagmanager.com*",
        ]
    } else {
        vec![
            "*google-analytics.com*",
            "*doubleclick.net*",
            "*googletagmanager.com*",
        ]
    };
    let _ = cdp
        .call(
            Some(session_id),
            "Network.setBlockedURLs",
            json!({ "urls": urls }),
        )
        .await;
    Ok(())
}

fn resolve_tab_id(
    inst: &ProfileInstance,
    requested: Option<&str>,
) -> Result<String, BrowserFailure> {
    if let Some(tid) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if inst.tabs.contains_key(tid) {
            return Ok(tid.to_owned());
        }
        return Err(BrowserFailure::plain(
            "tab_not_found",
            format!("tab '{tid}' does not exist in profile '{}'", inst.profile_id),
        ));
    }
    if let Some(ref active) = inst.active_tab_id
        && inst.tabs.contains_key(active)
    {
        return Ok(active.clone());
    }
    inst.tabs
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| BrowserFailure::plain("tab_not_found", "no open tabs in browser profile"))
}

fn check_agent_not_locked_by_handoff(tab: &TabState) -> Result<(), BrowserFailure> {
    if tab.is_handoff_active() {
        let reason = tab
            .handoff_reason()
            .unwrap_or("operator is interacting with this tab");
        return Err(BrowserFailure::plain(
            "handoff_locked",
            format!(
                "tab '{}' is currently under human Step-In control ({reason}); wait for handoff resume before calling browser tools",
                tab.tab_id
            ),
        ));
    }
    Ok(())
}

fn check_snapshot_epoch(tab: &TabState, caller_epoch: Option<u64>) -> Result<(), BrowserFailure> {
    if let Some(expected) = caller_epoch
        && expected != tab.snapshot_epoch
    {
        return Err(BrowserFailure::plain(
            "stale_ref",
            format!(
                "stale snapshot_epoch {expected} (current is {}); call browser_snapshot to refresh element refs",
                tab.snapshot_epoch
            ),
        ));
    }
    Ok(())
}

/// Waits for SPA hydration & DOM stability (5-check settle loop) and collects both the raw CDP
/// AXTree and isolated DOM inspection metadata.
async fn settle_and_inspect_tab(
    cdp: &CdpClient,
    session_id: &str,
) -> Result<(Vec<JsonValue>, JsonValue), BrowserFailure> {
    let start = tokio::time::Instant::now();
    let deadline = start + Duration::from_millis(SETTLE_TIMEOUT_MS);
    let mut prev_sig: Option<(String, u64, u64)> = None;
    let mut stable_ticks: u8 = 0;

    while tokio::time::Instant::now() < deadline {
        let probe = cdp
            .eval_isolated(
                session_id,
                "({ rs: document.readyState || '', nodes: document.querySelectorAll('*').length, len: document.body ? (document.body.innerText || '').length : 0 })",
                false,
            )
            .await
            .ok();

        if let Some(val) = probe.as_ref() {
            let rs = val.get("rs").and_then(JsonValue::as_str).unwrap_or("").to_owned();
            let nodes = val.get("nodes").and_then(JsonValue::as_u64).unwrap_or(0);
            let len = val.get("len").and_then(JsonValue::as_u64).unwrap_or(0);
            let sig = (rs.clone(), nodes, len);
            if (rs == "complete" || rs == "interactive") && prev_sig.as_ref() == Some(&sig) {
                stable_ticks = stable_ticks.saturating_add(1);
                if (rs == "complete" && stable_ticks >= 2) || stable_ticks >= 4 {
                    break;
                }
            } else {
                stable_ticks = 0;
            }
            prev_sig = Some(sig);
        }
        tokio::time::sleep(Duration::from_millis(SETTLE_POLL_MS)).await;
    }

    let dom_inspect = cdp
        .eval_isolated(session_id, PAGE_INSPECT_SCRIPT, false)
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;

    let ax_resp = cdp
        .call(Some(session_id), "Accessibility.getFullAXTree", json!({}))
        .await
        .unwrap_or_else(|_| json!({ "nodes": [] }));
    let ax_nodes = ax_resp
        .get("nodes")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();

    Ok((ax_nodes, dom_inspect))
}

#[allow(clippy::too_many_arguments)]
async fn capture_page_response(
    inst: &mut ProfileInstance,
    tab_id: &str,
    mode: BrowserReadMode,
    section: Option<&str>,
    focus: Option<&str>,
    since_last: bool,
    allow_private_network: bool,
    allowed_origins: &[String],
    blocked_origins: &[String],
    enforce_redirect_policy: bool,
) -> Result<BrowserOpResponse, BrowserFailure> {
    let session_id = inst
        .tabs
        .get(tab_id)
        .map(|t| t.session_id.clone())
        .ok_or_else(|| BrowserFailure::plain("tab_not_found", "tab missing"))?;

    let (ax_nodes, dom_inspect) = settle_and_inspect_tab(&inst.cdp, &session_id).await?;
    let live_url = dom_inspect
        .get("url")
        .and_then(JsonValue::as_str)
        .unwrap_or("about:blank")
        .to_owned();

    // Post-redirect SSRF & site-block verification: if a 301/302/JS redirect landed on a blocked
    // host or private IP, immediately blank the tab and fail closed!
    if enforce_redirect_policy
        && let Err(policy_err) = validate_navigation_url(
            &live_url,
            allow_private_network,
            allowed_origins,
            blocked_origins,
        )
        .await
    {
        let _ = inst
            .cdp
            .call(
                Some(&session_id),
                "Page.navigate",
                json!({ "url": "about:blank" }),
            )
            .await;
        if let Some(tab) = inst.tabs.get_mut(tab_id) {
            tab.url = "about:blank".to_owned();
            tab.clear_refs();
        }
        return Err(BrowserFailure::from_nav_policy(policy_err, &live_url));
    }

    let title = dom_inspect
        .get("title")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned();
    let body_text = dom_inspect
        .get("bodyText")
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    let compressed: CompressedSnapshot = compress_ax_and_dom_snapshot(&ax_nodes, &dom_inspect);
    let raw_content = match mode {
        BrowserReadMode::Axtree => compressed.outline.clone(),
        other => render_reading_mode(other, &dom_inspect, section, focus),
    };

    let webmcp_tools: Vec<WebMcpToolSummary> = dom_inspect
        .get("webmcp")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let name = item.get("name")?.as_str()?.to_owned();
                    let description = item
                        .get("description")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let input_schema = item.get("inputSchema").cloned();
                    Some(WebMcpToolSummary {
                        name,
                        description,
                        input_schema,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let tab = inst
        .tabs
        .get_mut(tab_id)
        .ok_or_else(|| BrowserFailure::plain("tab_not_found", "tab missing"))?;
    tab.url = redact_url_query_secrets(&live_url);
    tab.title = title.clone();
    tab.snapshot_epoch = tab.snapshot_epoch.saturating_add(1);
    tab.set_refs(compressed.refs);
    tab.latest_screencast_jpeg = None;

    let challenge: Option<BrowserChallengeInfo> =
        detect_bot_challenge(tab.last_status_code, &tab.last_headers, &title, body_text);

    let read_key = format!(
        "{}|{}|{}|{}",
        tab.url,
        mode.as_str(),
        section.unwrap_or(""),
        focus.unwrap_or("")
    );
    let (content, unchanged_since_last) = if since_last {
        compute_since_last_diff(tab.last_reads.get(&read_key).map(String::as_str), &raw_content)
    } else {
        (raw_content.clone(), false)
    };
    tab.last_reads.insert(read_key, raw_content);

    Ok(BrowserOpResponse::Page {
        profile_id: inst.profile_id.clone(),
        tab_id: tab.tab_id.clone(),
        url: tab.url.clone(),
        title: tab.title.clone(),
        status_code: tab.last_status_code,
        snapshot_epoch: tab.snapshot_epoch,
        handoff_active: tab.is_handoff_active(),
        handoff_reason: tab.handoff_reason().map(ToOwned::to_owned),
        content,
        unchanged_since_last,
        challenge,
        webmcp_tools,
    })
}

/// Resolves `@eN` (or `eN`) from the active snapshot ref map or a CSS/text/role selector to
/// exact center `(x, y)` viewport coordinates, enforcing strict actionability (attached, visible,
/// enabled, and hit-tested against covering modals/banners unless `force == true`).
async fn resolve_actionable_point(
    cdp: &CdpClient,
    tab: &TabState,
    target: &str,
    force: bool,
    require_editable: bool,
) -> Result<(f64, f64), BrowserFailure> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(BrowserFailure::plain("invalid_target", "target cannot be empty"));
    }

    let ref_lookup = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let looks_like_ref = trimmed.starts_with('@')
        || (ref_lookup.starts_with('e')
            && ref_lookup.len() > 1
            && ref_lookup[1..].bytes().all(|b| b.is_ascii_digit()));

    let (backend_node_id, selector_expr) = if looks_like_ref {
        let Some(entry) = tab.get_ref(ref_lookup) else {
            return Err(BrowserFailure::plain(
                "stale_ref",
                format!(
                    "element ref '@{ref_lookup}' is not in the current snapshot (epoch {}); call browser_snapshot first",
                    tab.snapshot_epoch
                ),
            ));
        };
        (entry.backend_node_id, entry.css_selector.clone())
    } else {
        (None, Some(trimmed.to_owned()))
    };

    let isolated_ctx_id = cdp
        .isolated_world_context_id(&tab.session_id)
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;

    let object_id: Option<String> = if let Some(bnid) = backend_node_id {
        cdp.call(
            Some(&tab.session_id),
            "DOM.resolveNode",
            json!({
                "backendNodeId": bnid,
                "executionContextId": isolated_ctx_id,
            }),
        )
        .await
        .ok()
        .and_then(|r| {
            r.get("object")
                .and_then(|o| o.get("objectId"))
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        })
    } else {
        None
    };

    let check_fn = r#"function(selectorFallback, forceFlag, needEditable) {
        let el = (this && this.nodeType === 1) ? this : null;
        if (!el && selectorFallback) {
            if (selectorFallback.startsWith('text=')) {
                const want = selectorFallback.slice(5).trim().toLowerCase();
                const all = document.querySelectorAll('button, a, input, label, [role="button"], [role="link"], span, div');
                for (const cand of all) {
                    const txt = (cand.innerText || cand.value || cand.getAttribute('aria-label') || '').trim().toLowerCase();
                    if (txt === want || txt.includes(want)) { el = cand; break; }
                }
            } else {
                try { el = document.querySelector(selectorFallback); } catch (e) {
                    return { ok: false, code: 'invalid_selector', message: String(e) };
                }
            }
        }
        if (!el || !el.isConnected) {
            return { ok: false, code: 'target_not_found', message: `target '${selectorFallback || 'ref'}' is not attached to the DOM` };
        }
        el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
        const st = window.getComputedStyle(el);
        if (!st || st.display === 'none' || st.visibility === 'hidden') {
            return { ok: false, code: 'target_hidden', message: 'target element is hidden (display:none or visibility:hidden)' };
        }
        if (el.disabled) {
            return { ok: false, code: 'target_disabled', message: 'target element is disabled' };
        }
        const r = el.getBoundingClientRect();
        if (r.width <= 0.5 || r.height <= 0.5) {
            return { ok: false, code: 'target_hidden', message: 'target element has zero bounding box' };
        }
        const cx = Math.max(1, Math.min(window.innerWidth - 1, r.left + r.width / 2));
        const cy = Math.max(1, Math.min(window.innerHeight - 1, r.top + r.height / 2));
        if (!forceFlag) {
            const hit = document.elementFromPoint(cx, cy);
            if (hit && hit !== el && !el.contains(hit) && !hit.contains(el)) {
                const desc = hit.tagName.toLowerCase() +
                    (hit.id ? '#' + hit.id : '') +
                    (hit.className && typeof hit.className === 'string' ? '.' + hit.className.trim().split(/\s+/).slice(0, 2).join('.') : '');
                return {
                    ok: false,
                    code: 'action_blocked_by_overlay',
                    message: `target is covered at (${Math.round(cx)}, ${Math.round(cy)}) by <${desc}>; dismiss the covering element or take a fresh snapshot`
                };
            }
        }
        if (needEditable) {
            el.focus();
        }
        return { ok: true, x: cx, y: cy };
    }"#;

    let eval_res = if let Some(oid) = object_id {
        cdp.call(
            Some(&tab.session_id),
            "Runtime.callFunctionOn",
            json!({
                "objectId": oid,
                "functionDeclaration": check_fn,
                "arguments": [
                    { "value": selector_expr },
                    { "value": force },
                    { "value": require_editable },
                ],
                "returnByValue": true,
            }),
        )
        .await
    } else {
        let sel_json = serde_json::to_string(&selector_expr).unwrap_or_else(|_| "null".to_owned());
        let expr = format!("({check_fn}).call(null, {sel_json}, {force}, {require_editable})");
        cdp.call(
            Some(&tab.session_id),
            "Runtime.evaluate",
            json!({
                "expression": expr,
                "contextId": isolated_ctx_id,
                "returnByValue": true,
            }),
        )
        .await
    }
    .map_err(|m| BrowserFailure::plain("cdp_error", m))?;

    let val = eval_res
        .get("result")
        .and_then(|r| r.get("value"))
        .ok_or_else(|| BrowserFailure::plain("cdp_error", "missing actionability result"))?;

    if val.get("ok").and_then(JsonValue::as_bool) != Some(true) {
        let code = val
            .get("code")
            .and_then(JsonValue::as_str)
            .unwrap_or("action_failed");
        let msg = val
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or("element is not actionable");
        return Err(BrowserFailure::plain(code, msg));
    }

    let x = val.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let y = val.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
    Ok((x, y))
}

async fn perform_click(
    cdp: &CdpClient,
    tab: &TabState,
    target: &str,
    button: BrowserMouseButton,
    double_click: bool,
    force: bool,
) -> Result<(), BrowserFailure> {
    let (x, y) = resolve_actionable_point(cdp, tab, target, force, false).await?;
    let btn = button.cdp_name();
    let clicks = if double_click { 2 } else { 1 };
    for count in 1..=clicks {
        cdp.call(
            Some(&tab.session_id),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseMoved", "x": x, "y": y }),
        )
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        cdp.call(
            Some(&tab.session_id),
            "Input.dispatchMouseEvent",
            json!({ "type": "mousePressed", "x": x, "y": y, "button": btn, "clickCount": count }),
        )
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        cdp.call(
            Some(&tab.session_id),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseReleased", "x": x, "y": y, "button": btn, "clickCount": count }),
        )
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
    }
    Ok(())
}

async fn perform_type_field(
    cdp: &CdpClient,
    tab: &TabState,
    field: &BrowserTypeField,
) -> Result<(), BrowserFailure> {
    let (x, y) = resolve_actionable_point(cdp, tab, &field.target, false, true).await?;
    cdp.call(
        Some(&tab.session_id),
        "Input.dispatchMouseEvent",
        json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1 }),
    )
    .await
    .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
    cdp.call(
        Some(&tab.session_id),
        "Input.dispatchMouseEvent",
        json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1 }),
    )
    .await
    .map_err(|m| BrowserFailure::plain("cdp_error", m))?;

    if field.clear_first {
        let _ = cdp
            .eval_isolated(
                &tab.session_id,
                "(() => { const el = document.activeElement; if (el && ('value' in el)) { const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value')?.set; if (setter) setter.call(el, ''); else el.value = ''; el.dispatchEvent(new Event('input', { bubbles: true })); } })()",
                false,
            )
            .await;
    }

    if !field.value.is_empty() {
        cdp.call(
            Some(&tab.session_id),
            "Input.insertText",
            json!({ "text": field.value }),
        )
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        let _ = cdp
            .eval_isolated(
                &tab.session_id,
                "(() => { const el = document.activeElement; if (el) { el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); } })()",
                false,
            )
            .await;
    }
    Ok(())
}

async fn send_enter_key(cdp: &CdpClient, session_id: &str) -> Result<(), BrowserFailure> {
    cdp.call(
        Some(session_id),
        "Input.dispatchKeyEvent",
        json!({
            "type": "keyDown",
            "key": "Enter",
            "code": "Enter",
            "windowsVirtualKeyCode": 13,
            "nativeVirtualKeyCode": 13,
            "text": "\r",
        }),
    )
    .await
    .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
    cdp.call(
        Some(session_id),
        "Input.dispatchKeyEvent",
        json!({
            "type": "keyUp",
            "key": "Enter",
            "code": "Enter",
            "windowsVirtualKeyCode": 13,
            "nativeVirtualKeyCode": 13,
        }),
    )
    .await
    .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
    Ok(())
}

async fn execute_op(
    state_dir: &Path,
    cache_dir: &Path,
    instances: &mut BTreeMap<String, ProfileInstance>,
    ev_forward_tx: &mpsc::Sender<(String, CdpEvent)>,
    ev_forward_rx: &mut mpsc::Receiver<(String, CdpEvent)>,
    op: BrowserOpRequest,
) -> Result<BrowserOpResponse, BrowserFailure> {
    if let BrowserOpRequest::SignOutOrigin { profile_id, origin } = op {
        let now_ms = now_unix_ms();
        let norm_origin = record_profile_sign_out(state_dir, &profile_id, &origin, now_ms)
            .map_err(|m| BrowserFailure::plain("invalid_origin", m))?;
        let cleared = if let Some(inst) = instances.get_mut(&profile_id) {
            inst.session_started_ms = now_ms;
            clear_origin_cookies_and_storage(&inst.cdp, &norm_origin)
                .await
                .unwrap_or(0)
        } else {
            0
        };
        return Ok(BrowserOpResponse::SignedOut {
            profile_id,
            origin: norm_origin,
            cleared_cookies: cleared,
        });
    }

    if let BrowserOpRequest::CheckProfileState { profile_id } = op {
        validate_profile_id(&profile_id)
            .map_err(|m| BrowserFailure::plain("invalid_profile", m))?;
        let user_data = state_dir
            .join("browser-profiles")
            .join(&profile_id)
            .join("user-data");
        let has_disk_cookies = user_data.join("Default").join("Cookies").exists()
            || user_data.join("Default").join("Network").join("Cookies").exists();
        let has_live_nonblank = instances.get(&profile_id).is_some_and(|inst| {
            inst.tabs
                .values()
                .any(|t| !t.url.is_empty() && t.url != "about:blank")
        });
        return Ok(BrowserOpResponse::ProfileState {
            profile_id,
            has_existing_data: has_disk_cookies || has_live_nonblank,
        });
    }

    let profile_id = op.profile_id().to_owned();
    let inst =
        ensure_profile_instance(state_dir, cache_dir, instances, ev_forward_tx, &profile_id)
            .await?;

    match op {
        BrowserOpRequest::Navigate {
            tab_id,
            url,
            mode,
            section,
            focus,
            since_last,
            allow_private_network,
            allowed_origins,
            blocked_origins,
            new_tab,
            operator_initiated,
            ..
        } => {
            let trimmed_nav = url.trim();
            let history_action = if operator_initiated {
                match trimmed_nav {
                    "__back" | "__forward" | "__reload" => Some(trimmed_nav),
                    _ => None,
                }
            } else {
                None
            };
            let validated_url = if history_action.is_some() {
                String::new()
            } else {
                validate_navigation_url(
                    &url,
                    allow_private_network,
                    &allowed_origins,
                    &blocked_origins,
                )
                .await
                .map_err(|e| BrowserFailure::from_nav_policy(e, &url))?
            };

            let tid = if new_tab {
                open_new_tab(inst).await?
            } else {
                match tab_id {
                    Some(ref explicit) => resolve_tab_id(inst, Some(explicit))?,
                    None => match inst.active_tab_id.clone() {
                        Some(active) if inst.tabs.contains_key(&active) => active,
                        _ => open_new_tab(inst).await?,
                    },
                }
            };
            inst.active_tab_id = Some(tid.clone());
            let session_id = {
                let tab = inst
                    .tabs
                    .get_mut(&tid)
                    .ok_or_else(|| BrowserFailure::plain("tab_not_found", "tab missing"))?;
                if !operator_initiated {
                    check_agent_not_locked_by_handoff(tab)?;
                }
                tab.last_status_code = None;
                tab.last_headers.clear();
                tab.latest_screencast_jpeg = None;
                tab.session_id.clone()
            };

            match history_action {
                Some("__reload") => {
                    let _ = inst
                        .cdp
                        .call(Some(&session_id), "Page.reload", json!({}))
                        .await;
                }
                Some("__back") => {
                    navigate_history_delta(&inst.cdp, &session_id, -1).await;
                }
                Some("__forward") => {
                    navigate_history_delta(&inst.cdp, &session_id, 1).await;
                }
                _ => {
                    inst.cdp
                        .call(
                            Some(&session_id),
                            "Page.navigate",
                            json!({ "url": validated_url }),
                        )
                        .await
                        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
                }
            }

            tokio::task::yield_now().await;
            while let Ok((prof_id, ev)) = ev_forward_rx.try_recv() {
                if prof_id == inst.profile_id {
                    handle_cdp_event(inst, ev).await;
                }
            }

            capture_page_response(
                inst,
                &tid,
                mode,
                section.as_deref(),
                focus.as_deref(),
                since_last,
                allow_private_network,
                &allowed_origins,
                &blocked_origins,
                true,
            )
            .await
        }
        BrowserOpRequest::Snapshot {
            tab_id,
            mode,
            section,
            focus,
            since_last,
            ..
        } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            if let Some(tab) = inst.tabs.get(&tid) {
                check_agent_not_locked_by_handoff(tab)?;
            }
            capture_page_response(
                inst,
                &tid,
                mode,
                section.as_deref(),
                focus.as_deref(),
                since_last,
                true,
                &[],
                &[],
                false,
            )
            .await
        }
        BrowserOpRequest::Click {
            tab_id,
            target,
            button,
            double_click,
            force,
            snapshot_epoch,
            ..
        } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            {
                let tab = inst
                    .tabs
                    .get(&tid)
                    .ok_or_else(|| BrowserFailure::plain("tab_not_found", "tab missing"))?;
                check_agent_not_locked_by_handoff(tab)?;
                check_snapshot_epoch(tab, snapshot_epoch)?;
                perform_click(&inst.cdp, tab, &target, button, double_click, force).await?;
            }
            capture_page_response(
                inst,
                &tid,
                BrowserReadMode::Axtree,
                None,
                None,
                false,
                true,
                &[],
                &[],
                false,
            )
            .await
        }
        BrowserOpRequest::Type {
            tab_id,
            fields,
            submit,
            snapshot_epoch,
            ..
        } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let session_id = {
                let tab = inst
                    .tabs
                    .get(&tid)
                    .ok_or_else(|| BrowserFailure::plain("tab_not_found", "tab missing"))?;
                check_agent_not_locked_by_handoff(tab)?;
                check_snapshot_epoch(tab, snapshot_epoch)?;
                for f in &fields {
                    perform_type_field(&inst.cdp, tab, f).await?;
                }
                tab.session_id.clone()
            };
            if submit {
                send_enter_key(&inst.cdp, &session_id).await?;
            }
            capture_page_response(
                inst,
                &tid,
                BrowserReadMode::Axtree,
                None,
                None,
                false,
                true,
                &[],
                &[],
                false,
            )
            .await
        }
        BrowserOpRequest::Screenshot {
            tab_id,
            full_page,
            clip,
            ..
        } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let (session_id, url, title, snapshot_epoch, handoff_active, was_blocked) = {
                let tab = inst
                    .tabs
                    .get(&tid)
                    .ok_or_else(|| BrowserFailure::plain("tab_not_found", "tab missing"))?;
                check_agent_not_locked_by_handoff(tab)?;
                (
                    tab.session_id.clone(),
                    tab.url.clone(),
                    tab.title.clone(),
                    tab.snapshot_epoch,
                    tab.is_handoff_active(),
                    tab.is_images_blocked(),
                )
            };

            if was_blocked {
                let _ = set_tab_resource_blocking(&inst.cdp, &session_id, false).await;
            }
            let mut params = json!({
                "format": "png",
                "captureBeyondViewport": full_page,
            });
            if let Some(BrowserClip {
                x,
                y,
                width,
                height,
            }) = clip
            {
                params["clip"] = json!({
                    "x": x,
                    "y": y,
                    "width": width.max(1),
                    "height": height.max(1),
                    "scale": 1.0,
                });
            }
            let shot = inst
                .cdp
                .call(Some(&session_id), "Page.captureScreenshot", params)
                .await
                .map_err(|m| BrowserFailure::plain("cdp_error", m));
            if was_blocked {
                let _ = set_tab_resource_blocking(&inst.cdp, &session_id, true).await;
            }
            let shot = shot?;
            let data_base64 = shot
                .get("data")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| BrowserFailure::plain("cdp_error", "missing screenshot data"))?
                .to_owned();
            let (width, height) = match clip {
                Some(c) => (c.width.max(1), c.height.max(1)),
                None => (1280, 800),
            };
            Ok(BrowserOpResponse::Screenshot {
                profile_id: inst.profile_id.clone(),
                tab_id: tid,
                url,
                title,
                mime_type: "image/png".to_owned(),
                data_base64,
                width,
                height,
                snapshot_epoch,
                handoff_active,
            })
        }
        BrowserOpRequest::FetchJson {
            tab_id,
            url,
            method,
            fields,
            allow_private_network,
            allowed_origins,
            blocked_origins,
            ..
        } => {
            let validated_url = validate_navigation_url(
                &url,
                allow_private_network,
                &allowed_origins,
                &blocked_origins,
            )
            .await
            .map_err(|e| BrowserFailure::from_nav_policy(e, &url))?;
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let session_id = {
                let tab = inst
                    .tabs
                    .get(&tid)
                    .ok_or_else(|| BrowserFailure::plain("tab_not_found", "tab missing"))?;
                check_agent_not_locked_by_handoff(tab)?;
                tab.session_id.clone()
            };
            let http_method = method
                .as_deref()
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            let url_lit = serde_json::to_string(&validated_url).unwrap_or_default();
            let method_lit = serde_json::to_string(&http_method).unwrap_or_default();
            let fields_lit = serde_json::to_string(&fields).unwrap_or_else(|_| "[]".to_owned());
            let expr = format!(
                r#"(async () => {{
                    const r = await fetch({url_lit}, {{ method: {method_lit}, credentials: 'include' }});
                    const data = await r.json();
                    const keep = {fields_lit};
                    const project = (obj) => {{
                        if (!keep || keep.length === 0 || !obj || typeof obj !== 'object') return obj;
                        if (Array.isArray(obj)) return obj.map(project);
                        const out = {{}};
                        for (const k of keep) {{
                            if (k in obj) {{
                                const v = obj[k];
                                out[k] = Array.isArray(v) ? v.map(project) : v;
                            }}
                        }}
                        return out;
                    }};
                    return {{ status: r.status, value: project(data) }};
                }})()"#
            );
            let eval = inst
                .cdp
                .eval_isolated_raw(&session_id, &expr, true)
                .await
                .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
            if let Some(exc) = eval.get("exceptionDetails") {
                return Err(BrowserFailure::plain(
                    "fetch_failed",
                    format!("in-page fetch failed: {exc}"),
                ));
            }
            let payload = eval
                .get("result")
                .and_then(|r| r.get("value"))
                .cloned()
                .unwrap_or_else(|| json!({ "status": 0, "value": null }));
            let status_code = payload
                .get("status")
                .and_then(JsonValue::as_u64)
                .and_then(|s| u16::try_from(s).ok())
                .unwrap_or(200);
            let value = payload.get("value").cloned().unwrap_or(JsonValue::Null);
            Ok(BrowserOpResponse::JsonData {
                profile_id: inst.profile_id.clone(),
                tab_id: tid,
                url: redact_url_query_secrets(&validated_url),
                status_code,
                value,
            })
        }
        BrowserOpRequest::Batch {
            tab_id,
            steps,
            allow_private_network,
            allowed_origins,
            blocked_origins,
            ..
        } => {
            let tid = match tab_id {
                Some(ref explicit) => resolve_tab_id(inst, Some(explicit))?,
                None => match inst.active_tab_id.clone() {
                    Some(active) if inst.tabs.contains_key(&active) => active,
                    _ => open_new_tab(inst).await?,
                },
            };
            if let Some(tab) = inst.tabs.get(&tid) {
                check_agent_not_locked_by_handoff(tab)?;
            }
            let mut final_mode = BrowserReadMode::Axtree;
            for step in steps {
                match step {
                    BrowserBatchStep::Navigate { url } => {
                        let validated = validate_navigation_url(
                            &url,
                            allow_private_network,
                            &allowed_origins,
                            &blocked_origins,
                        )
                        .await
                        .map_err(|e| BrowserFailure::from_nav_policy(e, &url))?;
                        let sid = inst
                            .tabs
                            .get(&tid)
                            .map(|t| t.session_id.clone())
                            .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;
                        inst.cdp
                            .call(Some(&sid), "Page.navigate", json!({ "url": validated }))
                            .await
                            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
                        let _ = capture_page_response(
                            inst,
                            &tid,
                            BrowserReadMode::Axtree,
                            None,
                            None,
                            false,
                            allow_private_network,
                            &allowed_origins,
                            &blocked_origins,
                            true,
                        )
                        .await?;
                    }
                    BrowserBatchStep::Click {
                        target,
                        button,
                        double_click,
                        force,
                    } => {
                        let tab = inst
                            .tabs
                            .get(&tid)
                            .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;
                        perform_click(&inst.cdp, tab, &target, button, double_click, force).await?;
                        let _ = capture_page_response(
                            inst,
                            &tid,
                            BrowserReadMode::Axtree,
                            None,
                            None,
                            false,
                            allow_private_network,
                            &allowed_origins,
                            &blocked_origins,
                            true,
                        )
                        .await?;
                    }
                    BrowserBatchStep::Type {
                        target,
                        value,
                        clear_first,
                        submit,
                    } => {
                        let sid = {
                            let tab = inst.tabs.get(&tid).ok_or_else(|| {
                                BrowserFailure::plain("tab_not_found", "missing tab")
                            })?;
                            perform_type_field(
                                &inst.cdp,
                                tab,
                                &BrowserTypeField {
                                    target,
                                    value,
                                    clear_first,
                                },
                            )
                            .await?;
                            tab.session_id.clone()
                        };
                        if submit {
                            send_enter_key(&inst.cdp, &sid).await?;
                        }
                        let _ = capture_page_response(
                            inst,
                            &tid,
                            BrowserReadMode::Axtree,
                            None,
                            None,
                            false,
                            allow_private_network,
                            &allowed_origins,
                            &blocked_origins,
                            true,
                        )
                        .await?;
                    }
                    BrowserBatchStep::WaitFor {
                        selector,
                        text,
                        timeout_ms,
                    } => {
                        let sid = inst
                            .tabs
                            .get(&tid)
                            .map(|t| t.session_id.clone())
                            .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;
                        wait_for_condition(
                            &inst.cdp,
                            &sid,
                            selector.as_deref(),
                            text.as_deref(),
                            timeout_ms.unwrap_or(5_000).min(30_000),
                        )
                        .await?;
                    }
                    BrowserBatchStep::Snapshot { mode } => {
                        final_mode = mode;
                    }
                }
            }
            capture_page_response(
                inst,
                &tid,
                final_mode,
                None,
                None,
                false,
                allow_private_network,
                &allowed_origins,
                &blocked_origins,
                true,
            )
            .await
        }
        BrowserOpRequest::ListTabs { .. } => {
            let active = inst.active_tab_id.clone();
            let tabs = inst
                .tabs
                .values()
                .map(|t| BrowserTabView {
                    tab_id: t.tab_id.clone(),
                    profile_id: inst.profile_id.clone(),
                    url: t.url.clone(),
                    title: t.title.clone(),
                    active: active.as_deref() == Some(t.tab_id.as_str()),
                    handoff_active: t.is_handoff_active(),
                    handoff_reason: t.handoff_reason().map(ToOwned::to_owned),
                    snapshot_epoch: t.snapshot_epoch,
                })
                .collect();
            Ok(BrowserOpResponse::Tabs {
                profile_id: inst.profile_id.clone(),
                active_tab_id: active,
                tabs,
            })
        }
        BrowserOpRequest::SelectTab { tab_id, .. } => {
            let tid = resolve_tab_id(inst, Some(&tab_id))?;
            inst.active_tab_id = Some(tid);
            let active = inst.active_tab_id.clone();
            let tabs = inst
                .tabs
                .values()
                .map(|t| BrowserTabView {
                    tab_id: t.tab_id.clone(),
                    profile_id: inst.profile_id.clone(),
                    url: t.url.clone(),
                    title: t.title.clone(),
                    active: active.as_deref() == Some(t.tab_id.as_str()),
                    handoff_active: t.is_handoff_active(),
                    handoff_reason: t.handoff_reason().map(ToOwned::to_owned),
                    snapshot_epoch: t.snapshot_epoch,
                })
                .collect();
            Ok(BrowserOpResponse::Tabs {
                profile_id: inst.profile_id.clone(),
                active_tab_id: active,
                tabs,
            })
        }
        BrowserOpRequest::CloseTab { tab_id, .. } => {
            let tid = resolve_tab_id(inst, Some(&tab_id))?;
            if inst.tabs.len() <= 1 {
                return Err(BrowserFailure::plain(
                    "cannot_close_last_tab",
                    "cannot close the last open tab in a browser profile",
                ));
            }
            if let Some(removed) = inst.tabs.remove(&tid) {
                let _ = inst
                    .cdp
                    .call(
                        None,
                        "Target.closeTarget",
                        json!({ "targetId": removed.target_id }),
                    )
                    .await;
            }
            if inst.active_tab_id.as_deref() == Some(tid.as_str()) {
                inst.active_tab_id = inst.tabs.keys().next().cloned();
            }
            let active = inst.active_tab_id.clone();
            let tabs = inst
                .tabs
                .values()
                .map(|t| BrowserTabView {
                    tab_id: t.tab_id.clone(),
                    profile_id: inst.profile_id.clone(),
                    url: t.url.clone(),
                    title: t.title.clone(),
                    active: active.as_deref() == Some(t.tab_id.as_str()),
                    handoff_active: t.is_handoff_active(),
                    handoff_reason: t.handoff_reason().map(ToOwned::to_owned),
                    snapshot_epoch: t.snapshot_epoch,
                })
                .collect();
            Ok(BrowserOpResponse::Tabs {
                profile_id: inst.profile_id.clone(),
                active_tab_id: active,
                tabs,
            })
        }
        BrowserOpRequest::ProbeWebMcp { tab_id, .. } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let (session_id, url) = {
                let tab = inst
                    .tabs
                    .get(&tid)
                    .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;
                check_agent_not_locked_by_handoff(tab)?;
                (tab.session_id.clone(), tab.url.clone())
            };
            let (_, dom_inspect) = settle_and_inspect_tab(&inst.cdp, &session_id).await?;
            let tools = dom_inspect
                .get("webmcp")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let name = item.get("name")?.as_str()?.to_owned();
                            let description = item
                                .get("description")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_owned();
                            let input_schema = item.get("inputSchema").cloned();
                            Some(WebMcpToolSummary {
                                name,
                                description,
                                input_schema,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(BrowserOpResponse::WebMcp {
                profile_id: inst.profile_id.clone(),
                tab_id: tid,
                url,
                tools,
            })
        }
        BrowserOpRequest::SetHandoff {
            tab_id,
            active,
            reason,
            ..
        } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let cdp = inst.cdp.clone();
            let prof_id = inst.profile_id.clone();
            let tab = inst
                .tabs
                .get_mut(&tid)
                .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;

            if active {
                if tab.is_images_blocked() {
                    let _ = set_tab_resource_blocking(&cdp, &tab.session_id, false).await;
                }
                let already_screencasting = matches!(
                    tab.control,
                    TabControlMode::HumanStepIn {
                        screencast_running: true,
                        ..
                    }
                );
                if !already_screencasting {
                    let _ = cdp
                        .call(
                            Some(&tab.session_id),
                            "Page.startScreencast",
                            json!({
                                "format": "jpeg",
                                "quality": 75,
                                "maxWidth": 1280,
                                "maxHeight": 800,
                                "everyNthFrame": 1,
                            }),
                        )
                        .await;
                }
                tab.control = TabControlMode::HumanStepIn {
                    reason,
                    screencast_running: true,
                };
            } else {
                check_and_promote_login_success(
                    &cdp,
                    &tab.session_id,
                    &prof_id,
                    &mut tab.vault_capture,
                )
                .await;
                tab.vault_capture.clear_unpromoted();

                let was_screencasting = matches!(
                    tab.control,
                    TabControlMode::HumanStepIn {
                        screencast_running: true,
                        ..
                    }
                );
                // Ghost handoff resume invariant (`oxibrowser` pattern): invalidate all pre-handoff
                // `@eN` refs and bump `snapshot_epoch` so the agent MUST take a fresh observation!
                tab.control = TabControlMode::AgentControlled {
                    refs: BTreeMap::new(),
                    images_blocked: false,
                };
                tab.snapshot_epoch = tab.snapshot_epoch.saturating_add(1);
                if was_screencasting {
                    let _ = cdp
                        .call(Some(&tab.session_id), "Page.stopScreencast", json!({}))
                        .await;
                }
            }

            let captured_login = tab.vault_capture.take_ready();
            let frame = capture_or_cached_jpeg(&cdp, tab, Some(1280), Some(800)).await;
            Ok(BrowserOpResponse::HandoffState {
                profile_id: prof_id,
                tab_id: tab.tab_id.clone(),
                url: tab.url.clone(),
                title: tab.title.clone(),
                handoff_active: tab.is_handoff_active(),
                handoff_reason: tab.handoff_reason().map(ToOwned::to_owned),
                snapshot_epoch: tab.snapshot_epoch,
                frame_jpeg_base64: frame.as_ref().map(|(d, _, _)| d.clone()),
                frame_width: frame.as_ref().map_or(1280, |(_, w, _)| *w),
                frame_height: frame.as_ref().map_or(800, |(_, _, h)| *h),
                captured_login,
            })
        }
        BrowserOpRequest::ScreencastPoll {
            tab_id,
            max_width,
            max_height,
            ..
        } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let cdp = inst.cdp.clone();
            let prof_id = inst.profile_id.clone();
            let tab = inst
                .tabs
                .get_mut(&tid)
                .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;
            if tab.is_images_blocked() {
                let _ = set_tab_resource_blocking(&cdp, &tab.session_id, false).await;
                tab.clear_images_blocked();
            }
            if tab.vault_capture.has_pending_password() {
                check_and_promote_login_success(
                    &cdp,
                    &tab.session_id,
                    &prof_id,
                    &mut tab.vault_capture,
                )
                .await;
            }
            let captured_login = tab.vault_capture.take_ready();
            let frame = capture_or_cached_jpeg(&cdp, tab, max_width, max_height).await;
            Ok(BrowserOpResponse::HandoffState {
                profile_id: prof_id,
                tab_id: tab.tab_id.clone(),
                url: tab.url.clone(),
                title: tab.title.clone(),
                handoff_active: tab.is_handoff_active(),
                handoff_reason: tab.handoff_reason().map(ToOwned::to_owned),
                snapshot_epoch: tab.snapshot_epoch,
                frame_jpeg_base64: frame.as_ref().map(|(d, _, _)| d.clone()),
                frame_width: frame.as_ref().map_or(1280, |(_, w, _)| *w),
                frame_height: frame.as_ref().map_or(800, |(_, _, h)| *h),
                captured_login,
            })
        }
        BrowserOpRequest::DispatchInput { tab_id, input, .. } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let cdp = inst.cdp.clone();
            let prof_id = inst.profile_id.clone();
            let tab = inst
                .tabs
                .get_mut(&tid)
                .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;

            let is_submit_like = matches!(
                input,
                BrowserTrustedInput::MouseClick { .. } | BrowserTrustedInput::KeyPress { .. }
            );
            let is_text_insert = matches!(input, BrowserTrustedInput::InsertText { .. });

            if is_submit_like {
                sample_operator_inputs_before_submit(
                    &cdp,
                    &tab.session_id,
                    &mut tab.vault_capture,
                )
                .await;
            }

            dispatch_trusted_human_input(&cdp, &tab.session_id, input).await?;

            if is_text_insert {
                sample_operator_inputs_before_submit(
                    &cdp,
                    &tab.session_id,
                    &mut tab.vault_capture,
                )
                .await;
            } else if is_submit_like {
                tokio::time::sleep(Duration::from_millis(120)).await;
                if tab.vault_capture.has_pending_password() {
                    check_and_promote_login_success(
                        &cdp,
                        &tab.session_id,
                        &prof_id,
                        &mut tab.vault_capture,
                    )
                    .await;
                }
            }

            // Refresh live URL/title after human click/key input and return updated JPEG frame.
            if let Ok(val) = cdp
                .eval_isolated(
                    &tab.session_id,
                    "({ url: location.href, title: document.title || '' })",
                    false,
                )
                .await
            {
                if let Some(u) = val.get("url").and_then(JsonValue::as_str) {
                    tab.url = redact_url_query_secrets(u);
                }
                if let Some(t) = val.get("title").and_then(JsonValue::as_str) {
                    tab.title = t.to_owned();
                }
            }
            let captured_login = tab.vault_capture.take_ready();
            tab.latest_screencast_jpeg = None;
            let frame = capture_or_cached_jpeg(&cdp, tab, Some(1280), Some(800)).await;
            Ok(BrowserOpResponse::HandoffState {
                profile_id: prof_id,
                tab_id: tab.tab_id.clone(),
                url: tab.url.clone(),
                title: tab.title.clone(),
                handoff_active: tab.is_handoff_active(),
                handoff_reason: tab.handoff_reason().map(ToOwned::to_owned),
                snapshot_epoch: tab.snapshot_epoch,
                frame_jpeg_base64: frame.as_ref().map(|(d, _, _)| d.clone()),
                frame_width: frame.as_ref().map_or(1280, |(_, w, _)| *w),
                frame_height: frame.as_ref().map_or(800, |(_, _, h)| *h),
                captured_login,
            })
        }
        BrowserOpRequest::AutofillCredential {
            tab_id,
            credential,
            submit,
            allow_private_network,
            allowed_origins,
            blocked_origins,
            ..
        } => {
            let tid = resolve_tab_id(inst, tab_id.as_deref())?;
            let session_id = {
                let tab = inst
                    .tabs
                    .get(&tid)
                    .ok_or_else(|| BrowserFailure::plain("tab_not_found", "missing tab"))?;
                check_agent_not_locked_by_handoff(tab)?;
                tab.session_id.clone()
            };
            let summary =
                execute_origin_pinned_autofill(&inst.cdp, &session_id, credential, submit).await?;
            let settled = capture_page_response(
                inst,
                &tid,
                BrowserReadMode::Axtree,
                None,
                None,
                false,
                allow_private_network,
                &allowed_origins,
                &blocked_origins,
                true,
            )
            .await?;
            match settled {
                BrowserOpResponse::Page {
                    profile_id,
                    tab_id,
                    url,
                    title,
                    snapshot_epoch,
                    content,
                    ..
                } => Ok(BrowserOpResponse::AutofillOutcome {
                    profile_id,
                    tab_id,
                    url,
                    title,
                    snapshot_epoch,
                    filled_username: summary.filled_username,
                    filled_password: summary.filled_password,
                    filled_totp: summary.filled_totp,
                    requires_two_factor: summary.requires_two_factor,
                    content,
                }),
                other => Ok(other),
            }
        }
        BrowserOpRequest::SignOutOrigin { .. } | BrowserOpRequest::CheckProfileState { .. } => {
            Err(BrowserFailure::plain(
                "internal",
                "profile-level browser op dispatched to tab handler unexpectedly",
            ))
        }
    }
}

async fn capture_or_cached_jpeg(
    cdp: &CdpClient,
    tab: &mut TabState,
    _max_width: Option<u32>,
    _max_height: Option<u32>,
) -> Option<(String, u32, u32)> {
    if let Some(ref cached) = tab.latest_screencast_jpeg {
        return Some(cached.clone());
    }
    let shot = cdp
        .call(
            Some(&tab.session_id),
            "Page.captureScreenshot",
            json!({ "format": "jpeg", "quality": 75 }),
        )
        .await
        .ok()?;
    let data = shot.get("data")?.as_str()?.to_owned();
    let tuple = (data, 1280, 800);
    tab.latest_screencast_jpeg = Some(tuple.clone());
    Some(tuple)
}

async fn dispatch_trusted_human_input(
    cdp: &CdpClient,
    session_id: &str,
    input: BrowserTrustedInput,
) -> Result<(), BrowserFailure> {
    match input {
        BrowserTrustedInput::MouseMove { x, y } => {
            cdp.call(
                Some(session_id),
                "Input.dispatchMouseEvent",
                json!({ "type": "mouseMoved", "x": x, "y": y }),
            )
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        }
        BrowserTrustedInput::MouseClick {
            x,
            y,
            button,
            click_count,
        } => {
            let btn = button.cdp_name();
            let count = click_count.max(1);
            cdp.call(
                Some(session_id),
                "Input.dispatchMouseEvent",
                json!({ "type": "mousePressed", "x": x, "y": y, "button": btn, "clickCount": count }),
            )
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
            cdp.call(
                Some(session_id),
                "Input.dispatchMouseEvent",
                json!({ "type": "mouseReleased", "x": x, "y": y, "button": btn, "clickCount": count }),
            )
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        }
        BrowserTrustedInput::MouseWheel {
            x,
            y,
            delta_x,
            delta_y,
        } => {
            cdp.call(
                Some(session_id),
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mouseWheel",
                    "x": x,
                    "y": y,
                    "deltaX": delta_x,
                    "deltaY": delta_y,
                }),
            )
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        }
        BrowserTrustedInput::KeyPress {
            key,
            text,
            modifiers,
        } => {
            let (vk, code_str): (u32, &str) = match key.as_str() {
                "Enter" => (13, "Enter"),
                "Tab" => (9, "Tab"),
                "Backspace" => (8, "Backspace"),
                "Escape" => (27, "Escape"),
                "ArrowUp" => (38, "ArrowUp"),
                "ArrowDown" => (40, "ArrowDown"),
                "ArrowLeft" => (37, "ArrowLeft"),
                "ArrowRight" => (39, "ArrowRight"),
                _ => (0, ""),
            };
            let mut down = json!({
                "type": "keyDown",
                "key": key,
                "modifiers": modifiers,
            });
            if vk > 0 {
                down["windowsVirtualKeyCode"] = json!(vk);
                down["nativeVirtualKeyCode"] = json!(vk);
            }
            if !code_str.is_empty() {
                down["code"] = json!(code_str);
            }
            if let Some(ref t) = text {
                down["text"] = json!(t);
            } else if key == "Enter" {
                down["text"] = json!("\r");
                down["unmodifiedText"] = json!("\r");
            } else if key.chars().count() == 1 {
                down["text"] = json!(key);
            }
            cdp.call(Some(session_id), "Input.dispatchKeyEvent", down)
                .await
                .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
            cdp.call(
                Some(session_id),
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyUp",
                    "key": key,
                    "modifiers": modifiers,
                }),
            )
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        }
        BrowserTrustedInput::InsertText { text } => {
            cdp.call(
                Some(session_id),
                "Input.insertText",
                json!({ "text": text }),
            )
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        }
    }
    Ok(())
}

async fn wait_for_condition(
    cdp: &CdpClient,
    session_id: &str,
    selector: Option<&str>,
    text: Option<&str>,
    timeout_ms: u64,
) -> Result<(), BrowserFailure> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let sel_json = serde_json::to_string(&selector).unwrap_or_else(|_| "null".to_owned());
    let txt_json = serde_json::to_string(&text).unwrap_or_else(|_| "null".to_owned());
    let expr = format!(
        r#"(() => {{
            const sel = {sel_json};
            const txt = {txt_json};
            if (sel && !document.querySelector(sel)) return false;
            if (txt && !(document.body && (document.body.innerText || '').includes(txt))) return false;
            return true;
        }})()"#
    );
    while tokio::time::Instant::now() < deadline {
        if let Ok(val) = cdp.eval_isolated(session_id, &expr, false).await
            && val.as_bool() == Some(true)
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    Err(BrowserFailure::plain(
        "wait_timeout",
        format!("timed out after {timeout_ms} ms waiting for page condition"),
    ))
}
