use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

/// RFC 7636 S256 PKCE verifier and challenge pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Deterministically derives an S256 PKCE challenge from `verifier` (`BASE64URL(SHA256(ASCII(verifier)))`).
pub fn pkce_from_verifier(verifier: &str) -> PkcePair {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let digest = hasher.finalize();
    PkcePair {
        verifier: verifier.to_owned(),
        challenge: base64url_encode(&digest),
    }
}

/// Generates 32 CSPRNG bytes via OS randomness (`Uuid::new_v4` non-fixed bit slices) and derives S256 PKCE.
pub fn generate_pkce() -> PkcePair {
    let u1 = Uuid::new_v4().into_bytes();
    let u2 = Uuid::new_v4().into_bytes();
    let u3 = Uuid::new_v4().into_bytes();

    // Extract bytes avoiding RFC 4122 version (byte 6) and variant (byte 8) nibbles.
    let mut entropy = [0u8; 32];
    entropy[0..6].copy_from_slice(&u1[0..6]);
    entropy[6..13].copy_from_slice(&u1[9..16]);
    entropy[13..19].copy_from_slice(&u2[0..6]);
    entropy[19..26].copy_from_slice(&u2[9..16]);
    entropy[26..32].copy_from_slice(&u3[0..6]);

    let verifier = base64url_encode(&entropy);
    pkce_from_verifier(&verifier)
}

/// Parsed authorization input extracted from a callback URL, `code#state`, query string, or raw code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAuthorizationInput {
    pub code: Option<String>,
    pub state: Option<String>,
}

/// Parses user-pasted OAuth input across full redirect URLs, `code#state`, query strings, and bare codes.
pub fn parse_authorization_input(input: &str) -> ParsedAuthorizationInput {
    let value = input.trim();
    if value.is_empty() {
        return ParsedAuthorizationInput::default();
    }

    if let Ok(url) = Url::parse(value) {
        let mut code = None;
        let mut state = None;
        for (k, v) in url.query_pairs() {
            if k == "code" && !v.is_empty() {
                code = Some(v.into_owned());
            } else if k == "state" && !v.is_empty() {
                state = Some(v.into_owned());
            }
        }
        if code.is_some() || state.is_some() {
            return ParsedAuthorizationInput { code, state };
        }
    }

    if let Some((raw_code, raw_state)) = value.split_once('#') {
        let code = (!raw_code.is_empty()).then(|| raw_code.to_owned());
        let state = (!raw_state.is_empty()).then(|| raw_state.to_owned());
        return ParsedAuthorizationInput { code, state };
    }

    if value.contains("code=") {
        let query = value.trim_start_matches('?');
        let mut code = None;
        let mut state = None;
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k == "code" && !v.is_empty() {
                code = Some(v.into_owned());
            } else if k == "state" && !v.is_empty() {
                state = Some(v.into_owned());
            }
        }
        return ParsedAuthorizationInput { code, state };
    }

    ParsedAuthorizationInput {
        code: Some(value.to_owned()),
        state: None,
    }
}
