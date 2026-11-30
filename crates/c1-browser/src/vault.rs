//! Real-page `Step In` credential capture (`ZeroizeOnDrop` in `c1-execd` RAM) and
//! frame-origin-verified blind autofill (`AutofillCredential`) for `c1-browser`.

use std::time::Duration;

use c1_proto::browser::{AutofillCredentialPayload, CapturedBrowserLogin};
use serde_json::{Value as JsonValue, json};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::BrowserFailure;
use crate::cdp::CdpClient;
use crate::profiles::now_unix_ms;

const USERNAME_BUFFER_TTL_MS: u64 = 5 * 60 * 1_000;

/// Ephemeral candidate buffered strictly in `c1-execd` RAM while an operator types into a real
/// webpage during `Step In`. Promoted to [`CapturedBrowserLogin`] only after login succeeds.
pub struct PendingLoginCandidate {
    pub origin: String,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub captured_at_ms: u64,
}

impl Drop for PendingLoginCandidate {
    fn drop(&mut self) {
        self.origin.zeroize();
    }
}

/// Explicit RAM-only login capture state machine inside `c1-execd` (never written to disk).
/// Makes invalid concurrent combinations (e.g. an unpromoted candidate coexisting with a stale
/// ready login from another origin) unrepresentable.
#[derive(Default)]
pub enum VaultCapturePhase {
    #[default]
    Idle,
    UsernameBuffered {
        origin: String,
        username: Zeroizing<String>,
        captured_at_ms: u64,
    },
    PasswordCandidate(PendingLoginCandidate),
    CapturedReady(CapturedBrowserLogin),
}

impl VaultCapturePhase {
    pub fn has_pending_password(&self) -> bool {
        matches!(self, Self::PasswordCandidate(_))
    }

    pub fn record_probe(
        &mut self,
        origin: String,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
        now_ms: u64,
    ) {
        if matches!(self, Self::CapturedReady(_)) {
            return;
        }
        // Expire stale buffered state before recording a new probe.
        match self {
            Self::UsernameBuffered { captured_at_ms, .. }
                if now_ms.saturating_sub(*captured_at_ms) > USERNAME_BUFFER_TTL_MS =>
            {
                *self = Self::Idle;
            }
            Self::PasswordCandidate(cand)
                if now_ms.saturating_sub(cand.captured_at_ms) > USERNAME_BUFFER_TTL_MS =>
            {
                *self = Self::Idle;
            }
            _ => {}
        }

        if !password.is_empty() {
            let effective_user = if !username.is_empty() {
                username
            } else {
                match self {
                    Self::UsernameBuffered {
                        origin: prev_origin,
                        username: prev_user,
                        ..
                    } if *prev_origin == origin => prev_user.clone(),
                    Self::PasswordCandidate(prev) if prev.origin == origin => prev.username.clone(),
                    _ => Zeroizing::new(String::new()),
                }
            };
            *self = Self::PasswordCandidate(PendingLoginCandidate {
                origin,
                username: effective_user,
                password,
                captured_at_ms: now_ms,
            });
        } else if !username.is_empty() {
            *self = Self::UsernameBuffered {
                origin,
                username,
                captured_at_ms: now_ms,
            };
        }
    }

    pub fn promote_if_succeeded(
        &mut self,
        profile_id: &str,
        pw_present: bool,
        has_auth_error: bool,
        now_ms: u64,
    ) {
        let is_expired = matches!(
            self,
            Self::PasswordCandidate(cand)
                if now_ms.saturating_sub(cand.captured_at_ms) > USERNAME_BUFFER_TTL_MS
        );
        if is_expired {
            *self = Self::Idle;
            return;
        }
        if !pw_present && !has_auth_error && matches!(self, Self::PasswordCandidate(_)) {
            let prev = std::mem::replace(self, Self::Idle);
            if let Self::PasswordCandidate(taken) = prev {
                *self = Self::CapturedReady(CapturedBrowserLogin {
                    profile_id: profile_id.to_owned(),
                    origin: taken.origin.clone(),
                    username: taken.username.as_str().to_owned(),
                    password: taken.password.as_str().to_owned(),
                });
            }
        }
    }

    pub fn clear_unpromoted(&mut self) {
        if !matches!(self, Self::CapturedReady(_)) {
            *self = Self::Idle;
        }
    }

    pub fn take_ready(&mut self) -> Option<CapturedBrowserLogin> {
        if matches!(self, Self::CapturedReady(_))
            && let Self::CapturedReady(login) = std::mem::replace(self, Self::Idle)
        {
            return Some(login);
        }
        None
    }
}

pub type TabVaultCaptureState = VaultCapturePhase;

/// Canonicalizes an origin eligible for Website Vault capture or autofill:
/// `https://host[:port]`, or loopback `http://127.0.0.1[:port]` / `http://localhost[:port]` /
/// `http://[::1][:port]`. Rejects cleartext non-loopback `http://`, userinfo, and opaque origins.
pub fn canonical_eligible_vault_origin(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("empty URL".to_owned());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL contains userinfo".to_owned());
    }
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL missing host".to_owned())?
        .to_ascii_lowercase();
    let is_loopback_http = scheme == "http"
        && (host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1");
    if scheme != "https" && !is_loopback_http {
        return Err(format!("non-HTTPS origin '{scheme}://{host}' is not eligible"));
    }
    match parsed.port() {
        Some(port) => Ok(format!("{scheme}://{host}:{port}")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

const PROBE_OPERATOR_LOGIN_SCRIPT: &str = r#"(() => {
  const vis = (el) => {
    if (!el || el.disabled) return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const inputs = Array.from(document.querySelectorAll('input'));
  const pwInputs = inputs.filter(i => (i.type || '').toLowerCase() === 'password' && vis(i));
  const signupLike = pwInputs.length >= 2 || pwInputs.some(i => (i.getAttribute('autocomplete') || '').toLowerCase() === 'new-password' && pwInputs.length > 1);
  let password = '';
  if (!signupLike && pwInputs.length === 1) {
    password = pwInputs[0].value || '';
  }
  const userRe = /user|email|login|account|handle|identifier|phone/i;
  let username = '';
  for (const inp of inputs) {
    const t = (inp.type || 'text').toLowerCase();
    if (t === 'password' || t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio') continue;
    if (!vis(inp)) continue;
    const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
    const meta = [inp.name, inp.id, inp.placeholder, inp.getAttribute('aria-label')].filter(Boolean).join(' ');
    if (t === 'email' || ac.includes('username') || ac.includes('email') || userRe.test(meta)) {
      if (inp.value && inp.value.trim().length > 0) {
        username = inp.value.trim();
        break;
      }
    }
  }
  if (!username && pwInputs.length === 1) {
    const form = pwInputs[0].form;
    const scope = form ? Array.from(form.querySelectorAll('input')) : inputs;
    for (const inp of scope) {
      const t = (inp.type || 'text').toLowerCase();
      if ((t === 'text' || t === 'email' || t === 'tel') && vis(inp) && inp.value && inp.value.trim().length > 0) {
        username = inp.value.trim();
        break;
      }
    }
  }
  const errRe = /invalid|incorrect|wrong\s+password|authentication\s+failed|try\s+again|unrecognized/i;
  let hasAuthError = false;
  const alerts = Array.from(document.querySelectorAll('[role="alert"], [aria-live="assertive"], .error, .alert-danger, [data-testid*="error"]'));
  for (const a of alerts) {
    if (vis(a) && errRe.test(a.textContent || '')) {
      hasAuthError = true;
      break;
    }
  }
  return {
    origin: window.location.origin || '',
    href: window.location.href || '',
    passwordPresent: pwInputs.length > 0,
    username,
    password,
    hasAuthError
  };
})()"#;

async fn eval_in_isolated_world(
    cdp: &CdpClient,
    session_id: &str,
    expression: &str,
) -> Result<JsonValue, String> {
    let tree = cdp.call(Some(session_id), "Page.getFrameTree", json!({})).await?;
    let frame_id = tree
        .pointer("/frameTree/frame/id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing main frame id".to_owned())?;
    let world = cdp
        .call(
            Some(session_id),
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": "c1-vault-isolated",
            }),
        )
        .await?;
    let ctx_id = world
        .get("executionContextId")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| "missing isolated executionContextId".to_owned())?;
    let eval = cdp
        .call(
            Some(session_id),
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": ctx_id,
                "returnByValue": true,
                "awaitPromise": true,
            }),
        )
        .await?;
    if let Some(exc) = eval.get("exceptionDetails") {
        return Err(format!("isolated eval exception: {exc}"));
    }
    Ok(eval
        .pointer("/result/value")
        .cloned()
        .unwrap_or_else(|| json!({})))
}

/// Samples current form inputs in an isolated world BEFORE an operator click/Enter/submit so typed
/// credentials on 1-step or 2-step login pages are buffered in `ZeroizeOnDrop` RAM.
pub async fn sample_operator_inputs_before_submit(
    cdp: &CdpClient,
    session_id: &str,
    state: &mut TabVaultCaptureState,
) {
    let Ok(mut val) = eval_in_isolated_world(cdp, session_id, PROBE_OPERATOR_LOGIN_SCRIPT).await
    else {
        return;
    };
    let raw_origin = val
        .get("origin")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_owned();
    let Ok(origin) = canonical_eligible_vault_origin(&raw_origin) else {
        zeroize_probe_json(&mut val);
        return;
    };
    let now_ms = now_unix_ms();
    let uname = Zeroizing::new(
        val.get("username")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_owned(),
    );
    let pw = Zeroizing::new(
        val.get("password")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_owned(),
    );
    zeroize_probe_json(&mut val);

    state.record_probe(origin, uname, pw, now_ms);
}

/// Checks whether a buffered `PendingLoginCandidate` has succeeded (the `<input type="password">`
/// disappeared without an auth-error alert, e.g. navigated to `/home` or advanced to 2FA).
pub async fn check_and_promote_login_success(
    cdp: &CdpClient,
    session_id: &str,
    profile_id: &str,
    state: &mut TabVaultCaptureState,
) {
    if !state.has_pending_password() {
        return;
    }
    let now_ms = now_unix_ms();
    let Ok(mut val) = eval_in_isolated_world(cdp, session_id, PROBE_OPERATOR_LOGIN_SCRIPT).await
    else {
        return;
    };
    let pw_present = val
        .get("passwordPresent")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let has_auth_error = val
        .get("hasAuthError")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    zeroize_probe_json(&mut val);

    state.promote_if_succeeded(profile_id, pw_present, has_auth_error, now_ms);
}

fn zeroize_probe_json(val: &mut JsonValue) {
    if let Some(obj) = val.as_object_mut() {
        for key in ["username", "password"] {
            if let Some(JsonValue::String(s)) = obj.get_mut(key) {
                s.zeroize();
            }
        }
    }
}

fn build_origin_verified_fill_script(
    expected_origin: &str,
    mode: &str,
    value_to_fill: &str,
    submit: bool,
) -> Result<Zeroizing<String>, String> {
    let exp_json = serde_json::to_string(expected_origin).map_err(|e| e.to_string())?;
    let mode_json = serde_json::to_string(mode).map_err(|e| e.to_string())?;
    let val_json = Zeroizing::new(serde_json::to_string(value_to_fill).map_err(|e| e.to_string())?);
    let submit_lit = if submit { "true" } else { "false" };

    let val_str = val_json.as_str();

    Ok(Zeroizing::new(format!(
        r#"(() => {{
  const expectedOrigin = {exp_json};
  const mode = {mode_json};
  const secretVal = {val_str};
  const doSubmit = {submit_lit};

  if ((window.location.origin || '') !== expectedOrigin) {{
    return {{ status: 'origin_mismatch', actualOrigin: window.location.origin || '', href: window.location.href || '' }};
  }}
  const vis = (el) => {{
    if (!el || el.disabled || el.readOnly) return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }};
  const setNativeValue = (el, v) => {{
    const win = el.ownerDocument && el.ownerDocument.defaultView;
    if (!win || (win.location && win.location.origin !== expectedOrigin)) {{
      throw new Error('frame_origin_mismatch');
    }}
    el.focus();
    const proto = win.HTMLInputElement && win.HTMLInputElement.prototype;
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, 'value') : null;
    if (desc && desc.set) {{
      desc.set.call(el, v);
    }} else {{
      el.value = v;
    }}
    el.dispatchEvent(new win.Event('input', {{ bubbles: true }}));
    el.dispatchEvent(new win.Event('change', {{ bubbles: true }}));
  }};
  const triggerSubmit = (el) => {{
    const win = el.ownerDocument.defaultView;
    if (el.form) {{
      const formSubBtn = Array.from(el.form.querySelectorAll('button:not([type="button"]):not([type="reset"]), input[type="submit"]')).find(vis);
      if (formSubBtn) {{
        formSubBtn.click();
        return;
      }}
      if (typeof el.form.requestSubmit === 'function') {{
        el.form.requestSubmit();
        return;
      }}
      el.form.submit();
      return;
    }}
    const evDown = new win.KeyboardEvent('keydown', {{ key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true }});
    el.dispatchEvent(evDown);
    const btnRe = /sign\s*in|log\s*in|next|continue|verify|submit/i;
    const btns = Array.from(document.querySelectorAll('button, input[type="submit"], [role="button"]')).filter(vis);
    for (const b of btns) {{
      const txt = [b.textContent, b.value, b.getAttribute('aria-label')].filter(Boolean).join(' ');
      if (btnRe.test(txt)) {{
        b.click();
        return;
      }}
    }}
  }};

  const inputs = Array.from(document.querySelectorAll('input')).filter(vis);
  let target = null;
  if (mode === 'username') {{
    const userRe = /user|email|login|account|handle|identifier|phone/i;
    for (const inp of inputs) {{
      const t = (inp.type || 'text').toLowerCase();
      if (t === 'password' || t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio') continue;
      const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
      const meta = [inp.name, inp.id, inp.placeholder, inp.getAttribute('aria-label')].filter(Boolean).join(' ');
      if (t === 'email' || ac.includes('username') || ac.includes('email') || userRe.test(meta)) {{
        target = inp;
        break;
      }}
    }}
    if (!target) {{
      const pw = inputs.find(i => (i.type || '').toLowerCase() === 'password');
      if (pw) {{
        const scope = pw.form ? Array.from(pw.form.querySelectorAll('input')).filter(vis) : inputs;
        target = scope.find(i => ['text', 'email', 'tel'].includes((i.type || 'text').toLowerCase())) || null;
      }}
    }}
  }} else if (mode === 'password') {{
    target = inputs.find(i => (i.type || '').toLowerCase() === 'password') || null;
  }} else if (mode === 'totp') {{
    const otpRe = /otp|totp|2fa|two.?factor|code|token|verify|pin/i;
    for (const inp of inputs) {{
      const t = (inp.type || 'text').toLowerCase();
      if (t === 'password' || t === 'hidden' || t === 'submit' || t === 'button') continue;
      const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
      const meta = [inp.name, inp.id, inp.placeholder, inp.getAttribute('aria-label')].filter(Boolean).join(' ');
      if (ac === 'one-time-code' || otpRe.test(meta) || inp.maxLength === 6) {{
        target = inp;
        break;
      }}
    }}
  }}

  if (!target) {{
    const hasCrossOriginIframe = Array.from(document.querySelectorAll('iframe')).some(f => {{
      try {{
        const src = f.getAttribute('src') || '';
        if (!src) return false;
        const u = new URL(src, window.location.href);
        return u.origin !== expectedOrigin;
      }} catch (_) {{
        return true;
      }}
    }});
    return {{
      status: hasCrossOriginIframe ? 'cross_origin_iframe_blocked' : 'field_not_found',
      passwordVisible: inputs.some(i => (i.type || '').toLowerCase() === 'password')
    }};
  }}

  try {{
    setNativeValue(target, secretVal);
  }} catch (err) {{
    return {{ status: 'origin_mismatch', actualOrigin: String(err) }};
  }}
  if (doSubmit) {{
    triggerSubmit(target);
  }}
  return {{
    status: 'filled',
    passwordVisible: inputs.some(i => (i.type || '').toLowerCase() === 'password')
  }};
}})()"#
    )))
}

const DETECT_TWO_FACTOR_SCRIPT: &str = r#"(() => {
  const vis = (el) => {
    if (!el || el.disabled) return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const inputs = Array.from(document.querySelectorAll('input')).filter(vis);
  const pwVisible = inputs.some(i => (i.type || '').toLowerCase() === 'password');
  if (pwVisible) return { otpVisible: false };
  const otpRe = /otp|totp|2fa|two.?factor|verification\s*code|authenticator|security\s*code/i;
  for (const inp of inputs) {
    const t = (inp.type || 'text').toLowerCase();
    if (t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio') continue;
    const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
    const meta = [inp.name, inp.id, inp.placeholder, inp.getAttribute('aria-label')].filter(Boolean).join(' ');
    if (ac === 'one-time-code' || otpRe.test(meta) || (inp.maxLength === 6 && (t === 'text' || t === 'tel' || t === 'number'))) {
      return { otpVisible: true };
    }
  }
  return { otpVisible: false };
})()"#;

pub struct AutofillExecutionSummary {
    pub filled_username: bool,
    pub filled_password: bool,
    pub filled_totp: bool,
    pub requires_two_factor: bool,
}

/// Executes origin-pinned blind autofill inside `c1-execd`.
/// Verifies the live committed frame origin matches `credential.expected_origin` immediately
/// before every field fill (username, 2-step password, and optional TOTP), failing closed with
/// `origin_mismatch` before typing a single character on redirects, HTTP downgrades, subdomain
/// spoofs, or cross-origin login `<iframe>`s.
pub async fn execute_origin_pinned_autofill(
    cdp: &CdpClient,
    session_id: &str,
    credential: AutofillCredentialPayload,
    submit: bool,
) -> Result<AutofillExecutionSummary, BrowserFailure> {
    let expected_origin = canonical_eligible_vault_origin(&credential.expected_origin)
        .map_err(|e| BrowserFailure::plain("origin_mismatch", format!("Invalid expectedOrigin: {e}")))?;

    // Pre-check main frame committed URL from CDP `Page.getFrameTree` BEFORE running any script!
    verify_main_frame_committed_origin(cdp, session_id, &expected_origin).await?;

    let mut filled_username = false;
    let mut filled_password = false;
    let mut filled_totp = false;

    // 1. Fill username if non-empty.
    if !credential.username.trim().is_empty() {
        let probe = eval_in_isolated_world(cdp, session_id, PROBE_OPERATOR_LOGIN_SCRIPT)
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        let pw_already_visible = probe
            .get("passwordPresent")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let submit_after_user = submit && !pw_already_visible;
        let script = build_origin_verified_fill_script(
            &expected_origin,
            "username",
            credential.username.trim(),
            submit_after_user,
        )
        .map_err(|m| BrowserFailure::plain("internal", m))?;
        let res = eval_in_isolated_world(cdp, session_id, &script)
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        match res.get("status").and_then(JsonValue::as_str) {
            Some("origin_mismatch") | Some("cross_origin_iframe_blocked") => {
                return Err(BrowserFailure::plain(
                    "origin_mismatch",
                    format!(
                        "Blocked credential autofill: live frame origin did not match expected origin '{expected_origin}'"
                    ),
                ));
            }
            Some("filled") => {
                filled_username = true;
                if submit_after_user {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            _ => {}
        }
    }

    // 2. Re-verify committed main-frame origin (defeating mid-flow open redirect between Screen 1 and Screen 2!)
    //    and fill password!
    verify_main_frame_committed_origin(cdp, session_id, &expected_origin).await?;
    let pw_script = build_origin_verified_fill_script(
        &expected_origin,
        "password",
        &credential.password,
        submit,
    )
    .map_err(|m| BrowserFailure::plain("internal", m))?;
    let pw_res = eval_in_isolated_world(cdp, session_id, &pw_script)
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
    match pw_res.get("status").and_then(JsonValue::as_str) {
        Some("origin_mismatch") | Some("cross_origin_iframe_blocked") => {
            return Err(BrowserFailure::plain(
                "origin_mismatch",
                format!(
                    "Blocked password autofill: live frame or iframe origin did not match expected origin '{expected_origin}'"
                ),
            ));
        }
        Some("filled") => {
            filled_password = true;
            if submit {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        _ => {}
    }

    // 3. Check if the page landed on a 2FA / OTP prompt!
    let otp_probe = eval_in_isolated_world(cdp, session_id, DETECT_TWO_FACTOR_SCRIPT)
        .await
        .unwrap_or_else(|_| json!({ "otpVisible": false }));
    let mut requires_two_factor = otp_probe
        .get("otpVisible")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    if requires_two_factor
        && let Some(ref code) = credential.totp_code
        && !code.trim().is_empty()
    {
        // Re-verify committed origin BEFORE typing 6-digit TOTP!
        verify_main_frame_committed_origin(cdp, session_id, &expected_origin).await?;
        let totp_script =
            build_origin_verified_fill_script(&expected_origin, "totp", code.trim(), submit)
                .map_err(|m| BrowserFailure::plain("internal", m))?;
        let totp_res = eval_in_isolated_world(cdp, session_id, &totp_script)
            .await
            .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
        match totp_res.get("status").and_then(JsonValue::as_str) {
            Some("origin_mismatch") | Some("cross_origin_iframe_blocked") => {
                return Err(BrowserFailure::plain(
                    "origin_mismatch",
                    format!(
                        "Blocked TOTP autofill: live frame origin did not match expected origin '{expected_origin}'"
                    ),
                ));
            }
            Some("filled") => {
                filled_totp = true;
                if submit {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                let post_otp = eval_in_isolated_world(cdp, session_id, DETECT_TWO_FACTOR_SCRIPT)
                    .await
                    .unwrap_or_else(|_| json!({ "otpVisible": false }));
                requires_two_factor = post_otp
                    .get("otpVisible")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
            }
            _ => {}
        }
    }

    if !filled_username && !filled_password && !filled_totp {
        return Err(BrowserFailure::plain(
            "login_fields_not_found",
            format!("No visible login or 2FA input fields found on '{expected_origin}'"),
        ));
    }

    Ok(AutofillExecutionSummary {
        filled_username,
        filled_password,
        filled_totp,
        requires_two_factor,
    })
}

async fn verify_main_frame_committed_origin(
    cdp: &CdpClient,
    session_id: &str,
    expected_origin: &str,
) -> Result<(), BrowserFailure> {
    let tree = cdp
        .call(Some(session_id), "Page.getFrameTree", json!({}))
        .await
        .map_err(|m| BrowserFailure::plain("cdp_error", m))?;
    let frame_url = tree
        .pointer("/frameTree/frame/url")
        .and_then(JsonValue::as_str)
        .unwrap_or_default();
    let actual_origin = canonical_eligible_vault_origin(frame_url).map_err(|reason| {
        BrowserFailure::plain(
            "origin_mismatch",
            format!(
                "Blocked credential autofill: active tab URL '{frame_url}' is ineligible ({reason}); expected '{expected_origin}'"
            ),
        )
    })?;
    if actual_origin != expected_origin {
        return Err(BrowserFailure::plain(
            "origin_mismatch",
            format!(
                "Blocked credential autofill: active tab origin '{actual_origin}' does not match expected origin '{expected_origin}'"
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn canonical_eligible_origin_blocks_http_downgrade_subdomain_spoof_and_userinfo() {
        let expected = canonical_eligible_vault_origin("https://x.com/i/flow/login").unwrap();
        assert_eq!(expected, "https://x.com");

        // Subdomain spoof:
        let spoof = canonical_eligible_vault_origin("https://x.com.evil.example/login").unwrap();
        assert_ne!(spoof, expected);

        // HTTP downgrade:
        assert!(canonical_eligible_vault_origin("http://x.com/login").is_err());

        // Userinfo spoof (`https://x.com@evil.example`):
        assert!(canonical_eligible_vault_origin("https://x.com:443@evil.example/login").is_err());

        // Loopback dev fixture allowed only when matching exact port:
        let loop1 = canonical_eligible_vault_origin("http://127.0.0.1:4100/login").unwrap();
        let loop2 = canonical_eligible_vault_origin("http://127.0.0.1:4101/login").unwrap();
        assert_ne!(loop1, loop2);
    }
}
