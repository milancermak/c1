use std::io::{self, Read};

use serde::{Deserialize, Serialize};

const DEFAULT_SERVICE: &str = "dev.c1.credentials";
const INDEX_ACCOUNT: &str = "__c1_provider_index__";
const B64_PREFIX: &str = "c1-b64:";
const GNOME_KEYRING_BINARY_MAGIC: &[u8] = b"GnomeKeyring\n\r\0\n";

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Get {
        provider_id: String,
    },
    Set {
        provider_id: String,
        credential_type: String,
        credential_json: String,
    },
    Delete {
        provider_id: String,
    },
    List,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialMeta {
    provider_id: String,
    credential_type: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Response {
    Ok {
        #[serde(skip_serializing_if = "Option::is_none")]
        credential_json: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        entries: Option<Vec<CredentialMeta>>,
    },
    Error {
        message: String,
    },
}

struct CliConfig {
    service: String,
    allow_insecure_textual_keyring: bool,
}

fn validate_provider_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 || id == INDEX_ACCOUNT {
        return Err("invalid provider_id".to_owned());
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("provider_id contains disallowed characters".to_owned());
    }
    Ok(())
}

#[allow(dead_code)]
fn is_encrypted_gnome_keyring_header(bytes: &[u8]) -> bool {
    bytes.starts_with(GNOME_KEYRING_BINARY_MAGIC)
}

#[allow(dead_code)]
fn encode_secret_b64(plain: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = plain.as_bytes();
    let mut out = String::with_capacity(B64_PREFIX.len() + bytes.len().div_ceil(3) * 4);
    out.push_str(B64_PREFIX);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

#[allow(dead_code)]
fn decode_secret_b64(encoded: &str) -> Result<String, String> {
    let Some(raw) = encoded.strip_prefix(B64_PREFIX) else {
        return Ok(encoded.to_owned());
    };
    let mut bytes = Vec::with_capacity(raw.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in raw.bytes() {
        if ch == b'=' {
            break;
        }
        let val: u32 = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'a'..=b'z' => u32::from(ch - b'a') + 26,
            b'0'..=b'9' => u32::from(ch - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return Err("invalid base64 character in stored credential".to_owned()),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xff) as u8);
        }
    }
    String::from_utf8(bytes).map_err(|err| format!("decoded credential is not valid UTF-8: {err}"))
}

#[cfg(target_os = "macos")]
mod store {
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    pub fn get(
        service: &str,
        account: &str,
        _allow_insecure_textual: bool,
    ) -> Result<Option<String>, String> {
        match get_generic_password(service, account) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|err| format!("keychain entry is not valid UTF-8: {err}")),
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(err) => Err(format!("keychain get failed: {err}")),
        }
    }

    pub fn set(
        service: &str,
        account: &str,
        value: &str,
        allow_insecure_textual: bool,
    ) -> Result<(), String> {
        set_generic_password(service, account, value.as_bytes())
            .map_err(|err| format!("keychain set failed: {err}"))?;
        // Verify readback so truncated/rejected keychain writes never go unnoticed.
        let readback = get(service, account, allow_insecure_textual)?;
        if readback.as_deref() != Some(value) {
            return Err("keychain readback verification mismatch".to_owned());
        }
        Ok(())
    }

    pub fn delete(
        service: &str,
        account: &str,
        _allow_insecure_textual: bool,
    ) -> Result<(), String> {
        match delete_generic_password(service, account) {
            Ok(()) => Ok(()),
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(err) => Err(format!("keychain delete failed: {err}")),
        }
    }
}

#[cfg(target_os = "linux")]
mod store {
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::Read;
    use std::path::PathBuf;

    use crate::{decode_secret_b64, encode_secret_b64, is_encrypted_gnome_keyring_header};

    fn keyrings_dir() -> Option<PathBuf> {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return Some(PathBuf::from(xdg).join("keyrings"));
        }
        std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .map(|home| PathBuf::from(home).join(".local").join("share").join("keyrings"))
    }

    fn resolve_default_keyring_file() -> Option<PathBuf> {
        let dir = keyrings_dir()?;
        if !dir.is_dir() {
            return None;
        }
        let default_pointer = dir.join("default");
        let name = std::fs::read_to_string(&default_pointer)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(name) = name {
            let candidate = dir.join(format!("{name}.keyring"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        for fallback in ["Default_keyring.keyring", "login.keyring"] {
            let candidate = dir.join(fallback);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn verify_collection_encrypted(allow_insecure_textual: bool) -> Result<(), String> {
        let Some(keyring_path) = resolve_default_keyring_file() else {
            return Ok(());
        };
        let mut file = File::open(&keyring_path)
            .map_err(|err| format!("failed to inspect Linux keyring header: {err}"))?;
        let mut header = [0u8; 32];
        let n = file
            .read(&mut header)
            .map_err(|err| format!("failed to read Linux keyring header: {err}"))?;
        if is_encrypted_gnome_keyring_header(&header[..n]) {
            return Ok(());
        }
        if allow_insecure_textual {
            return Ok(());
        }
        Err(format!(
            "refusing unencrypted textual Linux keyring ({}); configure a password-encrypted Secret Service collection or pass --allow-insecure-textual-keyring only for isolated verification",
            keyring_path.display()
        ))
    }

    fn run_async<F, T>(fut: F) -> Result<T, String>
    where
        F: std::future::Future<Output = Result<T, String>>,
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("failed to start tokio runtime: {err}"))?;
        rt.block_on(fut)
    }

    async fn open_collection() -> Result<oo7::dbus::Collection, String> {
        let service = oo7::dbus::Service::new()
            .await
            .map_err(|err| format!("failed to connect to org.freedesktop.secrets D-Bus service: {err}"))?;
        let collection = service
            .default_collection()
            .await
            .map_err(|err| format!("failed to open default Secret Service collection: {err}"))?;
        if collection
            .is_locked()
            .await
            .map_err(|err| format!("failed to inspect collection lock state: {err}"))?
        {
            collection
                .unlock(None)
                .await
                .map_err(|err| format!("Secret Service collection is locked and could not be unlocked: {err}"))?;
        }
        Ok(collection)
    }

    fn item_attrs(service: &str, account: &str) -> HashMap<&'static str, String> {
        let mut attrs = HashMap::new();
        attrs.insert("application", "c1".to_owned());
        attrs.insert("c1_service", service.to_owned());
        attrs.insert("c1_account", account.to_owned());
        attrs
    }

    pub fn get(
        service: &str,
        account: &str,
        allow_insecure_textual: bool,
    ) -> Result<Option<String>, String> {
        verify_collection_encrypted(allow_insecure_textual)?;
        run_async(async {
            let collection = open_collection().await?;
            let attrs = item_attrs(service, account);
            let items = collection
                .search_items(&attrs)
                .await
                .map_err(|err| format!("Secret Service search_items failed: {err}"))?;
            let Some(item) = items.into_iter().next() else {
                return Ok(None);
            };
            let secret = item
                .secret()
                .await
                .map_err(|err| format!("Secret Service secret read failed: {err}"))?;
            let raw = String::from_utf8(secret.as_bytes().to_vec())
                .map_err(|err| format!("Secret Service entry is not valid UTF-8: {err}"))?;
            decode_secret_b64(&raw).map(Some)
        })
    }

    pub fn set(
        service: &str,
        account: &str,
        value: &str,
        allow_insecure_textual: bool,
    ) -> Result<(), String> {
        verify_collection_encrypted(allow_insecure_textual)?;
        // Base64-wrap payload so GNOME Keyring 51.1 textual g_key_file escaping cannot corrupt JSON.
        let encoded = encode_secret_b64(value);
        run_async(async {
            let collection = open_collection().await?;
            let attrs = item_attrs(service, account);
            let label = format!("C1 credential ({service}/{account})");
            collection
                .create_item(&label, &attrs, encoded.as_bytes(), true, None)
                .await
                .map_err(|err| format!("Secret Service create_item failed: {err}"))?;
            Ok::<(), String>(())
        })?;
        let readback = get(service, account, allow_insecure_textual)?;
        if readback.as_deref() != Some(value) {
            return Err("Secret Service readback verification mismatch".to_owned());
        }
        Ok(())
    }

    pub fn delete(
        service: &str,
        account: &str,
        allow_insecure_textual: bool,
    ) -> Result<(), String> {
        verify_collection_encrypted(allow_insecure_textual)?;
        run_async(async {
            let collection = open_collection().await?;
            let attrs = item_attrs(service, account);
            let items = collection
                .search_items(&attrs)
                .await
                .map_err(|err| format!("Secret Service search_items failed: {err}"))?;
            for item in items {
                item.delete(None)
                    .await
                    .map_err(|err| format!("Secret Service item delete failed: {err}"))?;
            }
            Ok(())
        })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod store {
    pub fn get(
        _service: &str,
        _account: &str,
        _allow_insecure_textual: bool,
    ) -> Result<Option<String>, String> {
        Err("c1-keychain is supported on macOS Keychain and Linux Secret Service".to_owned())
    }

    pub fn set(
        _service: &str,
        _account: &str,
        _value: &str,
        _allow_insecure_textual: bool,
    ) -> Result<(), String> {
        Err("c1-keychain is supported on macOS Keychain and Linux Secret Service".to_owned())
    }

    pub fn delete(
        _service: &str,
        _account: &str,
        _allow_insecure_textual: bool,
    ) -> Result<(), String> {
        Err("c1-keychain is supported on macOS Keychain and Linux Secret Service".to_owned())
    }
}

fn read_index(cfg: &CliConfig) -> Result<Vec<CredentialMeta>, String> {
    match store::get(
        &cfg.service,
        INDEX_ACCOUNT,
        cfg.allow_insecure_textual_keyring,
    )? {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|err| format!("corrupt credential metadata index: {err}")),
    }
}

fn write_index(cfg: &CliConfig, entries: &[CredentialMeta]) -> Result<(), String> {
    if entries.is_empty() {
        return store::delete(
            &cfg.service,
            INDEX_ACCOUNT,
            cfg.allow_insecure_textual_keyring,
        );
    }
    let json = serde_json::to_string(entries)
        .map_err(|err| format!("failed to serialize metadata index: {err}"))?;
    store::set(
        &cfg.service,
        INDEX_ACCOUNT,
        &json,
        cfg.allow_insecure_textual_keyring,
    )
}

fn parse_cli_args() -> Result<CliConfig, String> {
    let mut args = std::env::args().skip(1);
    let mut service = DEFAULT_SERVICE.to_owned();
    let mut allow_insecure_textual_keyring = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--service" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing value for --service".to_owned())?;
                if value.is_empty() || value.len() > 128 {
                    return Err("invalid --service name".to_owned());
                }
                service = value;
            }
            "--allow-insecure-textual-keyring" => {
                allow_insecure_textual_keyring = true;
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(CliConfig {
        service,
        allow_insecure_textual_keyring,
    })
}

fn handle(cfg: &CliConfig, req: Request) -> Result<Response, String> {
    match req {
        Request::Get { provider_id } => {
            validate_provider_id(&provider_id)?;
            let value = store::get(
                &cfg.service,
                &provider_id,
                cfg.allow_insecure_textual_keyring,
            )?;
            Ok(Response::Ok {
                credential_json: value,
                entries: None,
            })
        }
        Request::Set {
            provider_id,
            credential_type,
            credential_json,
        } => {
            validate_provider_id(&provider_id)?;
            store::set(
                &cfg.service,
                &provider_id,
                &credential_json,
                cfg.allow_insecure_textual_keyring,
            )?;
            let mut entries = read_index(cfg)?;
            if let Some(existing) = entries.iter_mut().find(|e| e.provider_id == provider_id) {
                existing.credential_type = credential_type;
            } else {
                entries.push(CredentialMeta {
                    provider_id,
                    credential_type,
                });
            }
            write_index(cfg, &entries)?;
            Ok(Response::Ok {
                credential_json: None,
                entries: None,
            })
        }
        Request::Delete { provider_id } => {
            validate_provider_id(&provider_id)?;
            store::delete(
                &cfg.service,
                &provider_id,
                cfg.allow_insecure_textual_keyring,
            )?;
            let mut entries = read_index(cfg)?;
            entries.retain(|e| e.provider_id != provider_id);
            if entries.is_empty() {
                store::delete(
                    &cfg.service,
                    INDEX_ACCOUNT,
                    cfg.allow_insecure_textual_keyring,
                )?;
            } else {
                write_index(cfg, &entries)?;
            }
            Ok(Response::Ok {
                credential_json: None,
                entries: None,
            })
        }
        Request::List => {
            let entries = read_index(cfg)?;
            Ok(Response::Ok {
                credential_json: None,
                entries: Some(entries),
            })
        }
    }
}

fn main() {
    let response = (|| -> Result<Response, String> {
        let cfg = parse_cli_args()?;
        let mut input = String::new();
        io::stdin()
            .read_to_string(&mut input)
            .map_err(|err| format!("failed to read stdin: {err}"))?;
        let req: Request = serde_json::from_str(input.trim())
            .map_err(|err| format!("invalid JSON request: {err}"))?;
        handle(&cfg, req)
    })();

    let out = match response {
        Ok(resp) => resp,
        Err(message) => Response::Error { message },
    };
    if let Ok(line) = serde_json::to_string(&out) {
        println!("{line}");
    }
    if matches!(out, Response::Error { .. }) {
        std::process::exit(1);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_provider_ids() {
        assert!(validate_provider_id("").is_err());
        assert!(validate_provider_id(INDEX_ACCOUNT).is_err());
        assert!(validate_provider_id("../bad").is_err());
        assert!(validate_provider_id("anthropic").is_ok());
        assert!(validate_provider_id("openai-codex").is_ok());
    }

    #[test]
    fn detects_encrypted_binary_vs_textual_gnome_keyring() {
        assert!(is_encrypted_gnome_keyring_header(
            b"GnomeKeyring\n\r\0\n\x00\x00\x00\x00"
        ));
        assert!(!is_encrypted_gnome_keyring_header(
            b"[keyring]\ndisplay-name=Default keyring\n"
        ));
        assert!(!is_encrypted_gnome_keyring_header(b""));
    }

    #[test]
    fn base64_codec_preserves_escaped_json_and_large_payloads() {
        let escaped = format!(
            r#"{{"type":"api_key","key":"sk-\"quoted\"\\slash\nline-🚀-{}""}}"#,
            "x".repeat(12_500)
        );
        let encoded = encode_secret_b64(&escaped);
        assert!(encoded.starts_with(B64_PREFIX));
        assert!(!encoded.contains('\\'));
        assert!(!encoded.contains('\n'));
        let decoded = decode_secret_b64(&encoded).unwrap();
        assert_eq!(decoded, escaped);
        // Backwards compatibility with raw unprefixed entries:
        assert_eq!(decode_secret_b64("{\"raw\":true}").unwrap(), "{\"raw\":true}");
    }
}
