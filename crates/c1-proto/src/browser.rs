use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::ticket::{digest_fields, sha256_hex};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserReadMode {
    #[default]
    Axtree,
    Markdown,
    Toc,
    Section,
    Focus,
}

impl BrowserReadMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Axtree => "axtree",
            Self::Markdown => "markdown",
            Self::Toc => "toc",
            Self::Section => "section",
            Self::Focus => "focus",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserMouseButton {
    #[default]
    Left,
    Right,
    Middle,
}

impl BrowserMouseButton {
    pub fn cdp_name(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::Middle => "middle",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserClip {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserTypeField {
    pub target: String,
    pub value: String,
    #[serde(default = "default_true")]
    pub clear_first: bool,
}

fn default_true() -> bool {
    true
}

fn default_profile_id() -> String {
    "default".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserTrustedInput {
    MouseMove {
        x: u32,
        y: u32,
    },
    MouseClick {
        x: u32,
        y: u32,
        #[serde(default)]
        button: BrowserMouseButton,
        #[serde(default = "default_one_u8")]
        click_count: u8,
    },
    MouseWheel {
        x: u32,
        y: u32,
        delta_x: i32,
        delta_y: i32,
    },
    KeyPress {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default)]
        modifiers: u8,
    },
    InsertText {
        text: String,
    },
}

fn default_one_u8() -> u8 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum BrowserBatchStep {
    Navigate {
        url: String,
    },
    Click {
        target: String,
        #[serde(default)]
        button: BrowserMouseButton,
        #[serde(default)]
        double_click: bool,
        #[serde(default)]
        force: bool,
    },
    Type {
        target: String,
        value: String,
        #[serde(default = "default_true")]
        clear_first: bool,
        #[serde(default)]
        submit: bool,
    },
    WaitFor {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Snapshot {
        #[serde(default)]
        mode: BrowserReadMode,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserChallengeInfo {
    pub vendor: String,
    pub status_code: Option<u16>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebMcpToolSummary {
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserTabView {
    pub tab_id: String,
    pub profile_id: String,
    pub url: String,
    pub title: String,
    pub active: bool,
    pub handoff_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_reason: Option<String>,
    pub snapshot_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserOpRequest {
    Navigate {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        url: String,
        #[serde(default)]
        mode: BrowserReadMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        section: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        focus: Option<String>,
        #[serde(default)]
        since_last: bool,
        #[serde(default)]
        allow_private_network: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_origins: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        blocked_origins: Vec<String>,
        #[serde(default)]
        new_tab: bool,
        #[serde(default)]
        operator_initiated: bool,
    },
    Snapshot {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        #[serde(default)]
        mode: BrowserReadMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        section: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        focus: Option<String>,
        #[serde(default)]
        since_last: bool,
    },
    Click {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        target: String,
        #[serde(default)]
        button: BrowserMouseButton,
        #[serde(default)]
        double_click: bool,
        #[serde(default)]
        force: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot_epoch: Option<u64>,
    },
    Type {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        fields: Vec<BrowserTypeField>,
        #[serde(default)]
        submit: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot_epoch: Option<u64>,
    },
    Screenshot {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        #[serde(default)]
        full_page: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clip: Option<BrowserClip>,
    },
    FetchJson {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fields: Vec<String>,
        #[serde(default)]
        allow_private_network: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_origins: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        blocked_origins: Vec<String>,
    },
    Batch {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        steps: Vec<BrowserBatchStep>,
        #[serde(default)]
        allow_private_network: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_origins: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        blocked_origins: Vec<String>,
    },
    ListTabs {
        #[serde(default = "default_profile_id")]
        profile_id: String,
    },
    SelectTab {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        tab_id: String,
    },
    CloseTab {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        tab_id: String,
    },
    ProbeWebMcp {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
    },
    SetHandoff {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    ScreencastPoll {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_width: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_height: Option<u32>,
    },
    DispatchInput {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<String>,
        input: BrowserTrustedInput,
    },
    SignOutOrigin {
        #[serde(default = "default_profile_id")]
        profile_id: String,
        origin: String,
    },
}

impl BrowserOpRequest {
    pub fn profile_id(&self) -> &str {
        match self {
            Self::Navigate { profile_id, .. }
            | Self::Snapshot { profile_id, .. }
            | Self::Click { profile_id, .. }
            | Self::Type { profile_id, .. }
            | Self::Screenshot { profile_id, .. }
            | Self::FetchJson { profile_id, .. }
            | Self::Batch { profile_id, .. }
            | Self::ListTabs { profile_id }
            | Self::SelectTab { profile_id, .. }
            | Self::CloseTab { profile_id, .. }
            | Self::ProbeWebMcp { profile_id, .. }
            | Self::SetHandoff { profile_id, .. }
            | Self::ScreencastPoll { profile_id, .. }
            | Self::DispatchInput { profile_id, .. }
            | Self::SignOutOrigin { profile_id, .. } => profile_id,
        }
    }

    /// Computes a deterministic SHA-256 payload digest binding all fields of this browser operation
    /// into an Ed25519 `c1.ticket/1` capability ticket.
    pub fn digest(&self) -> String {
        let serialized = serde_json::to_string(self).unwrap_or_default();
        digest_fields(&["browser.op/1", &sha256_hex(&serialized)])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserOpResponse {
    Page {
        profile_id: String,
        tab_id: String,
        url: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
        snapshot_epoch: u64,
        handoff_active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handoff_reason: Option<String>,
        content: String,
        #[serde(default)]
        unchanged_since_last: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge: Option<BrowserChallengeInfo>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        webmcp_tools: Vec<WebMcpToolSummary>,
    },
    Screenshot {
        profile_id: String,
        tab_id: String,
        url: String,
        title: String,
        mime_type: String,
        data_base64: String,
        width: u32,
        height: u32,
        snapshot_epoch: u64,
        handoff_active: bool,
    },
    JsonData {
        profile_id: String,
        tab_id: String,
        url: String,
        status_code: u16,
        value: JsonValue,
    },
    Tabs {
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_tab_id: Option<String>,
        tabs: Vec<BrowserTabView>,
    },
    WebMcp {
        profile_id: String,
        tab_id: String,
        url: String,
        tools: Vec<WebMcpToolSummary>,
    },
    HandoffState {
        profile_id: String,
        tab_id: String,
        url: String,
        title: String,
        handoff_active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handoff_reason: Option<String>,
        snapshot_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame_jpeg_base64: Option<String>,
        frame_width: u32,
        frame_height: u32,
    },
    SignedOut {
        profile_id: String,
        origin: String,
        cleared_cookies: u32,
    },
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn browser_op_request_roundtrip_and_digest_sensitivity() {
        let req1 = BrowserOpRequest::Navigate {
            profile_id: "default".to_owned(),
            tab_id: None,
            url: "https://example.com".to_owned(),
            mode: BrowserReadMode::Axtree,
            section: None,
            focus: None,
            since_last: false,
            allow_private_network: false,
            allowed_origins: vec!["https://example.com".to_owned()],
            blocked_origins: Vec::new(),
            new_tab: false,
            operator_initiated: false,
        };
        let json = serde_json::to_string(&req1).unwrap();
        let back: BrowserOpRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req1, back);
        assert_eq!(req1.digest(), back.digest());

        let mut req2 = req1.clone();
        if let BrowserOpRequest::Navigate { ref mut url, .. } = req2 {
            *url = "https://evil.example".to_owned();
        }
        assert_ne!(req1.digest(), req2.digest());
    }
}
