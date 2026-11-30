use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_SERVICE: &str = "dev.c1.credentials";
const INDEX_ACCOUNT: &str = "__c1_provider_index__";
const B64_PREFIX: &str = "c1-b64:";
const GNOME_KEYRING_BINARY_MAGIC: &[u8] = b"GnomeKeyring\n\r\0\n";

#[derive(Deserialize)]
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

#[derive(Serialize)]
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
    allow_headless_sealed_vault: bool,
    vault_dir: Option<PathBuf>,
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

mod sealed_store {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use ring::digest::{Context as Sha256Context, SHA256};
    use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
    use ring::rand::{SecureRandom, SystemRandom};
    use zeroize::Zeroizing;

    const SEALED_MAGIC: &[u8; 5] = b"C1KV\x01";
    const NONCE_LEN: usize = 12;
    const MASTER_KEY_LEN: usize = 32;
    const MASTER_KEY_FILE: &str = "master.key";
    const HKDF_SALT: &[u8] = b"c1.sealed-keychain.v1";

    struct Aes256KeyLen;
    impl KeyType for Aes256KeyLen {
        fn len(&self) -> usize {
            32
        }
    }

    #[allow(dead_code)]
    pub fn default_vault_dir() -> Result<PathBuf, String> {
        if let Ok(explicit) = std::env::var("C1_KEYCHAIN_DIR")
            && !explicit.trim().is_empty()
        {
            return Ok(PathBuf::from(explicit.trim()));
        }
        #[cfg(target_os = "windows")]
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return Ok(PathBuf::from(appdata).join("c1").join("sealed-keychain"));
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return Ok(PathBuf::from(xdg).join("c1").join("sealed-keychain"));
        }
        let home = std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| "cannot resolve HOME or C1_KEYCHAIN_DIR for sealed keychain".to_owned())?;
        Ok(PathBuf::from(home)
            .join(".config")
            .join("c1")
            .join("sealed-keychain"))
    }

    fn verify_not_symlink_and_owner(path: &Path, expect_dir: bool) -> Result<(), String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink in sealed keychain path {}", path.display()));
        }
        if expect_dir && !meta.is_dir() {
            return Err(format!("sealed keychain path {} is not a directory", path.display()));
        }
        if !expect_dir && !meta.is_file() {
            return Err(format!("sealed keychain path {} is not a regular file", path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let expected_uid = rustix::process::geteuid().as_raw();
            if meta.uid() != expected_uid {
                return Err(format!(
                    "refusing sealed keychain path {} owned by uid {} (expected {})",
                    path.display(),
                    meta.uid(),
                    expected_uid
                ));
            }
        }
        Ok(())
    }

    fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
        match fs::symlink_metadata(dir) {
            Ok(_) => verify_not_symlink_and_owner(dir, true)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(dir)
                    .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
            }
            Err(e) => return Err(format!("failed to stat {}: {e}", dir.display())),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed to chmod 0700 {}: {e}", dir.display()))?;
        }
        verify_not_symlink_and_owner(dir, true)
    }

    fn write_atomic_0600(dir: &Path, final_name: &str, contents: &[u8], create_only: bool) -> Result<bool, String> {
        let rng = SystemRandom::new();
        let mut suffix = [0u8; 8];
        rng.fill(&mut suffix)
            .map_err(|_| "SystemRandom failed generating temp suffix".to_owned())?;
        let tmp_path = dir.join(format!(".tmp.{final_name}.{}", hex::encode(suffix)));
        let final_path = dir.join(final_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed creating temp file {}: {e}", tmp_path.display()))?;
        if let Err(e) = f.write_all(contents).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed writing temp file {}: {e}", tmp_path.display()));
        }
        drop(f);

        if create_only {
            match fs::hard_link(&tmp_path, &final_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(true);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(false);
                }
                Err(_) => {
                    if final_path.exists() {
                        let _ = fs::remove_file(&tmp_path);
                        return Ok(false);
                    }
                }
            }
        }

        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed atomic rename {} -> {}: {e}",
                tmp_path.display(),
                final_path.display()
            ));
        }
        Ok(true)
    }

    fn load_or_create_master_key(dir: &Path) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, String> {
        ensure_dir_0700(dir)?;
        let key_path = dir.join(MASTER_KEY_FILE);
        if key_path.exists() {
            verify_not_symlink_and_owner(&key_path, false)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::symlink_metadata(&key_path)
                    .map_err(|e| format!("stat {}: {e}", key_path.display()))?
                    .permissions()
                    .mode()
                    & 0o777;
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "refusing overly permissive sealed keychain master key {} (mode {:o})",
                        key_path.display(),
                        mode
                    ));
                }
            }
            let raw = Zeroizing::new(
                fs::read(&key_path)
                    .map_err(|e| format!("failed reading {}: {e}", key_path.display()))?,
            );
            if raw.len() != MASTER_KEY_LEN {
                return Err(format!(
                    "corrupt sealed keychain master key {} (expected 32 bytes, got {})",
                    key_path.display(),
                    raw.len()
                ));
            }
            let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
            key.copy_from_slice(&raw);
            return Ok(key);
        }

        let rng = SystemRandom::new();
        let mut generated = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        rng.fill(generated.as_mut())
            .map_err(|_| "SystemRandom failed generating master key".to_owned())?;
        let won_race = write_atomic_0600(dir, MASTER_KEY_FILE, generated.as_ref(), true)?;
        if won_race {
            Ok(generated)
        } else {
            load_or_create_master_key(dir)
        }
    }

    fn derive_service_key(
        master_key: &[u8; MASTER_KEY_LEN],
        service: &str,
    ) -> Result<LessSafeKey, String> {
        let salt = Salt::new(HKDF_SHA256, HKDF_SALT);
        let prk = salt.extract(master_key);
        let info = [service.as_bytes()];
        let okm = prk
            .expand(&info, Aes256KeyLen)
            .map_err(|_| "HKDF expand failed".to_owned())?;
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        okm.fill(key_bytes.as_mut())
            .map_err(|_| "HKDF fill failed".to_owned())?;
        let unbound = UnboundKey::new(&AES_256_GCM, key_bytes.as_ref())
            .map_err(|_| "AES-256-GCM key init failed".to_owned())?;
        Ok(LessSafeKey::new(unbound))
    }

    fn entry_filename(service: &str, account: &str) -> String {
        let mut hasher = Sha256Context::new(&SHA256);
        hasher.update(service.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(account.as_bytes());
        format!("{}.enc", hex::encode(hasher.finish().as_ref()))
    }

    fn entry_aad(service: &str, account: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(service.len() + 1 + account.len());
        aad.extend_from_slice(service.as_bytes());
        aad.push(0);
        aad.extend_from_slice(account.as_bytes());
        aad
    }

    pub fn get(dir: &Path, service: &str, account: &str) -> Result<Option<String>, String> {
        if !dir.exists() {
            return Ok(None);
        }
        ensure_dir_0700(dir)?;
        let fname = entry_filename(service, account);
        let path = dir.join(&fname);
        if !path.exists() {
            return Ok(None);
        }
        verify_not_symlink_and_owner(&path, false)?;
        let raw = fs::read(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        if raw.len() < SEALED_MAGIC.len() + NONCE_LEN + 16 || &raw[..SEALED_MAGIC.len()] != SEALED_MAGIC {
            return Err("corrupt or unrecognized sealed keychain entry header".to_owned());
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&raw[SEALED_MAGIC.len()..SEALED_MAGIC.len() + NONCE_LEN]);
        let mut buf = Zeroizing::new(raw[SEALED_MAGIC.len() + NONCE_LEN..].to_vec());

        let master = load_or_create_master_key(dir)?;
        let key = derive_service_key(&master, service)?;
        let aad = entry_aad(service, account);
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(&aad), &mut buf)
            .map_err(|_| "sealed keychain entry authentication failed (tampered or wrong key)".to_owned())?;
        String::from_utf8(plain.to_vec())
            .map(Some)
            .map_err(|e| format!("decrypted keychain entry is not valid UTF-8: {e}"))
    }

    pub fn set(dir: &Path, service: &str, account: &str, value: &str) -> Result<(), String> {
        let master = load_or_create_master_key(dir)?;
        let key = derive_service_key(&master, service)?;
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| "SystemRandom failed generating AES-GCM nonce".to_owned())?;
        let aad = entry_aad(service, account);
        let mut in_out = Zeroizing::new(value.as_bytes().to_vec());
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad),
            std::ops::DerefMut::deref_mut(&mut in_out),
        )
        .map_err(|_| "AES-256-GCM seal failed".to_owned())?;

        let mut blob = Vec::with_capacity(SEALED_MAGIC.len() + NONCE_LEN + in_out.len());
        blob.extend_from_slice(SEALED_MAGIC);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&in_out);

        let fname = entry_filename(service, account);
        write_atomic_0600(dir, &fname, &blob, false)?;

        let readback = get(dir, service, account)?;
        if readback.as_deref() != Some(value) {
            return Err("sealed keychain readback verification mismatch".to_owned());
        }
        Ok(())
    }

    pub fn delete(dir: &Path, service: &str, account: &str) -> Result<(), String> {
        if !dir.exists() {
            return Ok(());
        }
        ensure_dir_0700(dir)?;
        let path = dir.join(entry_filename(service, account));
        if path.exists() {
            verify_not_symlink_and_owner(&path, false)?;
            fs::remove_file(&path)
                .map_err(|e| format!("failed removing {}: {e}", path.display()))?;
        }
        Ok(())
    }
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
        _allow_headless_sealed: bool,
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
        allow_headless_sealed: bool,
    ) -> Result<(), String> {
        set_generic_password(service, account, value.as_bytes())
            .map_err(|err| format!("keychain set failed: {err}"))?;
        let readback = get(service, account, allow_insecure_textual, allow_headless_sealed)?;
        if readback.as_deref() != Some(value) {
            return Err("keychain readback verification mismatch".to_owned());
        }
        Ok(())
    }

    pub fn delete(
        service: &str,
        account: &str,
        _allow_insecure_textual: bool,
        _allow_headless_sealed: bool,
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

    use crate::{decode_secret_b64, encode_secret_b64, is_encrypted_gnome_keyring_header, sealed_store};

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

    enum LinuxBackend {
        SecretService(oo7::dbus::Collection),
        HeadlessSealed(PathBuf),
    }

    async fn resolve_backend(
        allow_insecure_textual: bool,
        allow_headless_sealed: bool,
    ) -> Result<LinuxBackend, String> {
        match oo7::dbus::Service::new().await {
            Ok(service) => {
                // D-Bus Secret Service IS active: enforce encrypted keyring verification (never downgrade to sealed file!).
                verify_collection_encrypted(allow_insecure_textual)?;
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
                Ok(LinuxBackend::SecretService(collection))
            }
            Err(dbus_err) => {
                if !allow_headless_sealed {
                    return Err(format!(
                        "Linux Secret Service (D-Bus) is unavailable ({dbus_err}); refusing silent fallback to file-backed sealed keychain. Configure an encrypted Secret Service keyring or explicitly opt in with --vault-dir / C1_KEYCHAIN_DIR / --allow-headless-sealed-vault"
                    ));
                }
                let dir = sealed_store::default_vault_dir()?;
                Ok(LinuxBackend::HeadlessSealed(dir))
            }
        }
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
        allow_headless_sealed: bool,
    ) -> Result<Option<String>, String> {
        run_async(async {
            match resolve_backend(allow_insecure_textual, allow_headless_sealed).await? {
                LinuxBackend::HeadlessSealed(dir) => sealed_store::get(&dir, service, account),
                LinuxBackend::SecretService(collection) => {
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
                }
            }
        })
    }

    pub fn set(
        service: &str,
        account: &str,
        value: &str,
        allow_insecure_textual: bool,
        allow_headless_sealed: bool,
    ) -> Result<(), String> {
        let used_sealed = run_async(async {
            match resolve_backend(allow_insecure_textual, allow_headless_sealed).await? {
                LinuxBackend::HeadlessSealed(dir) => {
                    sealed_store::set(&dir, service, account, value)?;
                    Ok::<bool, String>(true)
                }
                LinuxBackend::SecretService(collection) => {
                    let encoded = encode_secret_b64(value);
                    let attrs = item_attrs(service, account);
                    let label = format!("C1 credential ({service}/{account})");
                    collection
                        .create_item(&label, &attrs, encoded.as_bytes(), true, None)
                        .await
                        .map_err(|err| format!("Secret Service create_item failed: {err}"))?;
                    Ok(false)
                }
            }
        })?;
        if !used_sealed {
            let readback = get(
                service,
                account,
                allow_insecure_textual,
                allow_headless_sealed,
            )?;
            if readback.as_deref() != Some(value) {
                return Err("Secret Service readback verification mismatch".to_owned());
            }
        }
        Ok(())
    }

    pub fn delete(
        service: &str,
        account: &str,
        allow_insecure_textual: bool,
        allow_headless_sealed: bool,
    ) -> Result<(), String> {
        run_async(async {
            match resolve_backend(allow_insecure_textual, allow_headless_sealed).await? {
                LinuxBackend::HeadlessSealed(dir) => sealed_store::delete(&dir, service, account),
                LinuxBackend::SecretService(collection) => {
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
                }
            }
        })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod store {
    use crate::sealed_store;

    pub fn get(
        service: &str,
        account: &str,
        _allow_insecure_textual: bool,
        _allow_headless_sealed: bool,
    ) -> Result<Option<String>, String> {
        let dir = sealed_store::default_vault_dir()?;
        sealed_store::get(&dir, service, account)
    }

    pub fn set(
        service: &str,
        account: &str,
        value: &str,
        _allow_insecure_textual: bool,
        _allow_headless_sealed: bool,
    ) -> Result<(), String> {
        let dir = sealed_store::default_vault_dir()?;
        sealed_store::set(&dir, service, account, value)
    }

    pub fn delete(
        service: &str,
        account: &str,
        _allow_insecure_textual: bool,
        _allow_headless_sealed: bool,
    ) -> Result<(), String> {
        let dir = sealed_store::default_vault_dir()?;
        sealed_store::delete(&dir, service, account)
    }
}

fn explicit_vault_dir(cfg: &CliConfig) -> Option<PathBuf> {
    if let Some(ref d) = cfg.vault_dir {
        return Some(d.clone());
    }
    std::env::var("C1_KEYCHAIN_DIR")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn backend_get(cfg: &CliConfig, account: &str) -> Result<Option<String>, String> {
    if let Some(ref dir) = explicit_vault_dir(cfg) {
        return sealed_store::get(dir, &cfg.service, account);
    }
    store::get(
        &cfg.service,
        account,
        cfg.allow_insecure_textual_keyring,
        cfg.allow_headless_sealed_vault,
    )
}

fn backend_set(cfg: &CliConfig, account: &str, value: &str) -> Result<(), String> {
    if let Some(ref dir) = explicit_vault_dir(cfg) {
        return sealed_store::set(dir, &cfg.service, account, value);
    }
    store::set(
        &cfg.service,
        account,
        value,
        cfg.allow_insecure_textual_keyring,
        cfg.allow_headless_sealed_vault,
    )
}

fn backend_delete(cfg: &CliConfig, account: &str) -> Result<(), String> {
    if let Some(ref dir) = explicit_vault_dir(cfg) {
        return sealed_store::delete(dir, &cfg.service, account);
    }
    store::delete(
        &cfg.service,
        account,
        cfg.allow_insecure_textual_keyring,
        cfg.allow_headless_sealed_vault,
    )
}

fn read_index(cfg: &CliConfig) -> Result<Vec<CredentialMeta>, String> {
    match backend_get(cfg, INDEX_ACCOUNT)? {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|err| format!("corrupt credential metadata index: {err}")),
    }
}

fn write_index(cfg: &CliConfig, entries: &[CredentialMeta]) -> Result<(), String> {
    if entries.is_empty() {
        return backend_delete(cfg, INDEX_ACCOUNT);
    }
    let json = serde_json::to_string(entries)
        .map_err(|err| format!("failed to serialize metadata index: {err}"))?;
    backend_set(cfg, INDEX_ACCOUNT, &json)
}

fn parse_cli_args() -> Result<CliConfig, String> {
    let mut args = std::env::args().skip(1);
    let mut service = DEFAULT_SERVICE.to_owned();
    let mut allow_insecure_textual_keyring = false;
    let mut allow_headless_sealed_vault = std::env::var("C1_ALLOW_HEADLESS_SEALED_VAULT")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
    let mut vault_dir: Option<PathBuf> = None;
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
            "--vault-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing value for --vault-dir".to_owned())?;
                if value.trim().is_empty() {
                    return Err("invalid --vault-dir path".to_owned());
                }
                vault_dir = Some(PathBuf::from(value));
            }
            "--allow-insecure-textual-keyring" => {
                allow_insecure_textual_keyring = true;
            }
            "--allow-headless-sealed-vault" => {
                allow_headless_sealed_vault = true;
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(CliConfig {
        service,
        allow_insecure_textual_keyring,
        allow_headless_sealed_vault,
        vault_dir,
    })
}

fn handle(cfg: &CliConfig, req: Request) -> Result<Response, String> {
    match req {
        Request::Get { provider_id } => {
            validate_provider_id(&provider_id)?;
            let value = backend_get(cfg, &provider_id)?;
            Ok(Response::Ok {
                credential_json: value,
                entries: None,
            })
        }
        Request::Set {
            provider_id,
            credential_type,
            mut credential_json,
        } => {
            validate_provider_id(&provider_id)?;
            let res = backend_set(cfg, &provider_id, &credential_json);
            credential_json.zeroize();
            res?;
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
            backend_delete(cfg, &provider_id)?;
            let mut entries = read_index(cfg)?;
            entries.retain(|e| e.provider_id != provider_id);
            if entries.is_empty() {
                backend_delete(cfg, INDEX_ACCOUNT)?;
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

fn is_unused_path(_p: &Path) -> bool {
    false
}

fn main() {
    let _ = is_unused_path(Path::new(""));
    let response = (|| -> Result<Response, String> {
        let cfg = parse_cli_args()?;
        let mut input = Zeroizing::new(String::new());
        io::stdin()
            .read_to_string(&mut input)
            .map_err(|err| format!("failed to read stdin: {err}"))?;
        let req: Request = serde_json::from_str(input.trim())
            .map_err(|err| format!("invalid JSON request: {err}"))?;
        handle(&cfg, req)
    })();

    let mut out = match response {
        Ok(resp) => resp,
        Err(message) => Response::Error { message },
    };
    if let Ok(mut line) = serde_json::to_string(&out) {
        println!("{line}");
        line.zeroize();
    }
    let is_err = matches!(out, Response::Error { .. });
    if let Response::Ok {
        credential_json: Some(ref mut s),
        ..
    } = out
    {
        s.zeroize();
    }
    if is_err {
        std::process::exit(1);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_provider_ids() {
        assert!(validate_provider_id("").is_err());
        assert!(validate_provider_id(INDEX_ACCOUNT).is_err());
        assert!(validate_provider_id("../bad").is_err());
        assert!(validate_provider_id("anthropic").is_ok());
        assert!(validate_provider_id("openai-codex").is_ok());
        assert!(validate_provider_id("default.0123456789abcdef").is_ok());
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
        assert_eq!(decode_secret_b64("{\"raw\":true}").unwrap(), "{\"raw\":true}");
    }

    #[test]
    fn sealed_aes_gcm_store_roundtrips_binds_aad_detects_tamper_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("sealed");
        let cfg_browser = CliConfig {
            service: "dev.c1.credentials.browser".to_owned(),
            allow_insecure_textual_keyring: false,
            allow_headless_sealed_vault: false,
            vault_dir: Some(vault_dir.clone()),
        };
        let cfg_other = CliConfig {
            service: "dev.c1.credentials".to_owned(),
            allow_insecure_textual_keyring: false,
            allow_headless_sealed_vault: false,
            vault_dir: Some(vault_dir.clone()),
        };

        let secret_payload = r#"{"origin":"https://x.com","username":"alice","password":"s3cr3t!value"}"#;
        handle(
            &cfg_browser,
            Request::Set {
                provider_id: "default.aabbccddeeff0011".to_owned(),
                credential_type: "website_login".to_owned(),
                credential_json: secret_payload.to_owned(),
            },
        )
        .unwrap();

        // Cross-service isolation via HKDF + AAD:
        let cross = handle(
            &cfg_other,
            Request::Get {
                provider_id: "default.aabbccddeeff0011".to_owned(),
            },
        )
        .unwrap();
        assert!(matches!(
            cross,
            Response::Ok {
                credential_json: None,
                ..
            }
        ));

        // Exact readback:
        let got = handle(
            &cfg_browser,
            Request::Get {
                provider_id: "default.aabbccddeeff0011".to_owned(),
            },
        )
        .unwrap();
        match got {
            Response::Ok {
                credential_json: Some(val),
                ..
            } => assert_eq!(val, secret_payload),
            _ => panic!("expected Some credential_json"),
        }

        // Verify disk files never contain plaintext secret and enforce 0700/0600 on Unix:
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::symlink_metadata(&vault_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            for entry in std::fs::read_dir(&vault_dir).unwrap() {
                let p = entry.unwrap().path();
                let fmode = std::fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(fmode, 0o600);
                let bytes = std::fs::read(&p).unwrap();
                let lossy = String::from_utf8_lossy(&bytes);
                assert!(
                    !lossy.contains("s3cr3t!value"),
                    "plaintext leaked into {}",
                    p.display()
                );
            }
        }

        // Tamper ciphertext byte -> fails closed with authentication error!
        let enc_files: Vec<PathBuf> = std::fs::read_dir(&vault_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("enc"))
            .collect();
        assert!(!enc_files.is_empty());
        for p in &enc_files {
            let mut bytes = std::fs::read(p).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            std::fs::write(p, &bytes).unwrap();
        }
        assert!(
            handle(
                &cfg_browser,
                Request::Get {
                    provider_id: "default.aabbccddeeff0011".to_owned(),
                },
            )
            .is_err()
        );

        // Symlink vault_dir is rejected:
        #[cfg(unix)]
        {
            let link_path = tmp.path().join("symlink-vault");
            std::os::unix::fs::symlink(&vault_dir, &link_path).unwrap();
            assert!(sealed_store::set(&link_path, "dev.c1.credentials.browser", "a", "{}").is_err());
        }
    }
}
