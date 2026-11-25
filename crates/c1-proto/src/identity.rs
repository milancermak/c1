use core::fmt;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SECRET_SEED_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 64;

/// 32-byte Ed25519 public identity key compatible with `iroh` `PublicKey` / `NodeId`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ComponentPublicKey {
    verifying_key: VerifyingKey,
}

impl ComponentPublicKey {
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_BYTES]) -> Result<Self, String> {
        let verifying_key = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| "invalid Ed25519 public key point".to_owned())?;
        if verifying_key.is_weak() {
            return Err("weak small-order Ed25519 public key rejected".to_owned());
        }
        Ok(Self { verifying_key })
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, String> {
        let bytes: [u8; PUBLIC_KEY_BYTES] = slice
            .try_into()
            .map_err(|_| format!("expected {PUBLIC_KEY_BYTES}-byte Ed25519 public key"))?;
        Self::from_bytes(bytes)
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, String> {
        let trimmed = hex_str.trim();
        if trimmed.len() != PUBLIC_KEY_BYTES * 2 {
            return Err(format!(
                "Ed25519 public key must be {} hex characters",
                PUBLIC_KEY_BYTES * 2
            ));
        }
        let decoded =
            hex::decode(trimmed).map_err(|_| "Ed25519 public key must be valid hex".to_owned())?;
        Self::from_slice(&decoded)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.verifying_key.as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        self.verifying_key.as_bytes()
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.verifying_key.to_bytes()
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Strictly verifies a 64-byte Ed25519 signature (128 hex chars) over `msg`,
    /// rejecting non-canonical scalars, non-canonical `R` encodings, and weak keys.
    pub fn verify(&self, msg: &[u8], sig_hex: &str) -> Result<(), String> {
        let trimmed = sig_hex.trim();
        if trimmed.len() != SIGNATURE_BYTES * 2 {
            return Err("malformed Ed25519 signature length".to_owned());
        }
        let raw = hex::decode(trimmed).map_err(|_| "malformed Ed25519 signature hex".to_owned())?;
        let sig = Signature::from_slice(&raw)
            .map_err(|_| "invalid Ed25519 signature encoding".to_owned())?;
        self.verifying_key
            .verify_strict(msg, &sig)
            .map_err(|_| "Ed25519 signature verification failed".to_owned())
    }
}

impl Ord for ComponentPublicKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl PartialOrd for ComponentPublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl core::hash::Hash for ComponentPublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl fmt::Display for ComponentPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for ComponentPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ComponentPublicKey")
            .field(&self.to_hex())
            .finish()
    }
}

impl Serialize for ComponentPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ComponentPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

/// Ed25519 signing identity wrapping a zeroize-on-drop 32-byte secret seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ComponentKeypair {
    seed: [u8; SECRET_SEED_BYTES],
    #[zeroize(skip)]
    pubkey: ComponentPublicKey,
}

impl ComponentKeypair {
    pub fn from_seed(seed: [u8; SECRET_SEED_BYTES]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let pubkey = ComponentPublicKey {
            verifying_key: signing_key.verifying_key(),
        };
        Self { seed, pubkey }
    }

    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, String> {
        let trimmed = seed_hex.trim();
        if trimmed.len() != SECRET_SEED_BYTES * 2 {
            return Err(format!(
                "Ed25519 secret seed must be {} hex characters",
                SECRET_SEED_BYTES * 2
            ));
        }
        let decoded = Zeroizing::new(
            hex::decode(trimmed).map_err(|_| "Ed25519 secret seed must be valid hex".to_owned())?,
        );
        let mut seed = [0u8; SECRET_SEED_BYTES];
        seed.copy_from_slice(&decoded);
        let kp = Self::from_seed(seed);
        seed.zeroize();
        Ok(kp)
    }

    #[cfg(unix)]
    pub fn generate() -> Result<Self, String> {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom")
            .map_err(|err| format!("failed to open /dev/urandom: {err}"))?;
        let mut seed = [0u8; SECRET_SEED_BYTES];
        if let Err(err) = file.read_exact(&mut seed) {
            seed.zeroize();
            return Err(format!("failed to read /dev/urandom: {err}"));
        }
        let kp = Self::from_seed(seed);
        seed.zeroize();
        Ok(kp)
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.seed)
    }

    pub fn public_key(&self) -> ComponentPublicKey {
        self.pubkey
    }

    pub fn sign_hex(&self, msg: &[u8]) -> String {
        let signing_key = SigningKey::from_bytes(&self.seed);
        let sig: Signature = signing_key.sign(msg);
        hex::encode(sig.to_bytes())
    }
}

impl fmt::Debug for ComponentKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentKeypair")
            .field("pubkey", &self.pubkey.to_hex())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn keypair_sign_verify_and_redacted_debug() {
        let seed_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let kp = ComponentKeypair::from_seed_hex(seed_hex).unwrap();
        assert_eq!(kp.seed_hex(), seed_hex);

        let dbg = format!("{kp:?}");
        assert!(dbg.contains("[REDACTED]"), "got {dbg}");
        assert!(!dbg.contains(seed_hex), "secret seed leaked in Debug: {dbg}");
        assert!(dbg.contains(&kp.public_key().to_hex()), "got {dbg}");

        let msg = b"c1.ticket/1|proj-1|1|exec-1|gen-1|/ws|fs.read|README.md|abcd";
        let sig = kp.sign_hex(msg);
        assert_eq!(sig.len(), 128);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));

        let pubkey = kp.public_key();
        pubkey.verify(msg, &sig).unwrap();
        assert!(pubkey.verify(b"tampered", &sig).is_err());

        let other_kp = ComponentKeypair::from_seed([0x42; 32]);
        assert!(other_kp.public_key().verify(msg, &sig).is_err());

        // Serde roundtrip on ComponentPublicKey
        let json = serde_json::to_string(&pubkey).unwrap();
        assert_eq!(json, format!("\"{}\"", pubkey.to_hex()));
        let back: ComponentPublicKey = serde_json::from_str(&json).unwrap();
        assert_eq!(back, pubkey);

        // All-zero identity point is a weak torsion point and must be rejected.
        assert!(ComponentPublicKey::from_bytes([0u8; 32]).is_err());
    }
}
