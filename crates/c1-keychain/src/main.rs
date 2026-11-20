use std::io::{self, Read};

use serde::{Deserialize, Serialize};

const DEFAULT_SERVICE: &str = "dev.c1.credentials";
const INDEX_ACCOUNT: &str = "__c1_provider_index__";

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

#[cfg(target_os = "macos")]
mod store {
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    pub fn get(service: &str, account: &str) -> Result<Option<String>, String> {
        match get_generic_password(service, account) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|err| format!("keychain entry is not valid UTF-8: {err}")),
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(err) => Err(format!("keychain get failed: {err}")),
        }
    }

    pub fn set(service: &str, account: &str, value: &str) -> Result<(), String> {
        set_generic_password(service, account, value.as_bytes())
            .map_err(|err| format!("keychain set failed: {err}"))?;
        // Verify readback so truncated/rejected keychain writes never go unnoticed.
        let readback = get(service, account)?;
        if readback.as_deref() != Some(value) {
            return Err("keychain readback verification mismatch".to_owned());
        }
        Ok(())
    }

    pub fn delete(service: &str, account: &str) -> Result<(), String> {
        match delete_generic_password(service, account) {
            Ok(()) => Ok(()),
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(err) => Err(format!("keychain delete failed: {err}")),
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod store {
    pub fn get(_service: &str, _account: &str) -> Result<Option<String>, String> {
        Err("c1-keychain currently supports macOS Keychain only; Linux libsecret arrives in M4".to_owned())
    }

    pub fn set(_service: &str, _account: &str, _value: &str) -> Result<(), String> {
        Err("c1-keychain currently supports macOS Keychain only; Linux libsecret arrives in M4".to_owned())
    }

    pub fn delete(_service: &str, _account: &str) -> Result<(), String> {
        Err("c1-keychain currently supports macOS Keychain only; Linux libsecret arrives in M4".to_owned())
    }
}

fn read_index(service: &str) -> Result<Vec<CredentialMeta>, String> {
    match store::get(service, INDEX_ACCOUNT)? {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|err| format!("corrupt credential metadata index: {err}")),
    }
}

fn write_index(service: &str, entries: &[CredentialMeta]) -> Result<(), String> {
    if entries.is_empty() {
        return store::delete(service, INDEX_ACCOUNT);
    }
    let json = serde_json::to_string(entries)
        .map_err(|err| format!("failed to serialize metadata index: {err}"))?;
    store::set(service, INDEX_ACCOUNT, &json)
}

fn parse_service_arg() -> Result<String, String> {
    let mut args = std::env::args().skip(1);
    let mut service = DEFAULT_SERVICE.to_owned();
    while let Some(flag) = args.next() {
        if flag == "--service" {
            let value = args
                .next()
                .ok_or_else(|| "missing value for --service".to_owned())?;
            if value.is_empty() || value.len() > 128 {
                return Err("invalid --service name".to_owned());
            }
            service = value;
        } else {
            return Err(format!("unknown flag {flag}"));
        }
    }
    Ok(service)
}

fn handle(service: &str, req: Request) -> Result<Response, String> {
    match req {
        Request::Get { provider_id } => {
            validate_provider_id(&provider_id)?;
            let value = store::get(service, &provider_id)?;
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
            store::set(service, &provider_id, &credential_json)?;
            let mut entries = read_index(service)?;
            if let Some(existing) = entries.iter_mut().find(|e| e.provider_id == provider_id) {
                existing.credential_type = credential_type;
            } else {
                entries.push(CredentialMeta {
                    provider_id,
                    credential_type,
                });
            }
            write_index(service, &entries)?;
            Ok(Response::Ok {
                credential_json: None,
                entries: None,
            })
        }
        Request::Delete { provider_id } => {
            validate_provider_id(&provider_id)?;
            store::delete(service, &provider_id)?;
            let mut entries = read_index(service)?;
            entries.retain(|e| e.provider_id != provider_id);
            write_index(service, &entries)?;
            Ok(Response::Ok {
                credential_json: None,
                entries: None,
            })
        }
        Request::List => {
            let entries = read_index(service)?;
            Ok(Response::Ok {
                credential_json: None,
                entries: Some(entries),
            })
        }
    }
}

fn main() {
    let response = (|| -> Result<Response, String> {
        let service = parse_service_arg()?;
        let mut input = String::new();
        io::stdin()
            .read_to_string(&mut input)
            .map_err(|err| format!("failed to read stdin: {err}"))?;
        let req: Request = serde_json::from_str(input.trim())
            .map_err(|err| format!("invalid JSON request: {err}"))?;
        handle(&service, req)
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

#[cfg(all(test, target_os = "macos"))]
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
}
