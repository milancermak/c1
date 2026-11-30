use core::fmt;
use std::sync::Arc;

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SECRET_SEED_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 64;

/// Field modulus p = 2^255 - 19 in little-endian bytes.
const ED25519_P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Canonical encodings of the 8 Ed25519 small-order torsion points (order 1, 2, 4, 8),
/// plus the 2 non-canonical sign-bit encodings for x = 0 (y = 1 and y = p - 1 with sign bit 1).
const WEAK_SMALL_ORDER_POINTS: [[u8; 32]; 10] = [
    // Order 1 (identity, y = 1, sign = 0) and non-canonical (y = 1, sign = 1)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // Order 2 (y = p - 1, sign = 0) and non-canonical (y = p - 1, sign = 1)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
    // Order 4 (y = 0, sign = 0 / 1)
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // Order 8
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
];

fn is_canonical_y(bytes: &[u8; 32]) -> bool {
    let mut i = 32;
    while i > 0 {
        i -= 1;
        let b = if i == 31 { bytes[i] & 0x7f } else { bytes[i] };
        if b < ED25519_P_LE[i] {
            return true;
        }
        if b > ED25519_P_LE[i] {
            return false;
        }
    }
    false
}

fn is_weak_point(bytes: &[u8; 32]) -> bool {
    WEAK_SMALL_ORDER_POINTS.contains(bytes)
}

/// 32-byte Ed25519 public identity key compatible with `iroh` `PublicKey` / `NodeId`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComponentPublicKey {
    bytes: [u8; PUBLIC_KEY_BYTES],
}

impl ComponentPublicKey {
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_BYTES]) -> Result<Self, String> {
        if !is_canonical_y(&bytes) {
            return Err("non-canonical Ed25519 public key encoding rejected".to_owned());
        }
        if is_weak_point(&bytes) {
            return Err("weak small-order Ed25519 public key rejected".to_owned());
        }
        Ok(Self { bytes })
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
        hex::encode(self.bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.bytes
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.bytes
    }

    /// Strictly verifies a 64-byte Ed25519 signature (128 hex chars) over `msg`,
    /// rejecting non-canonical scalars, non-canonical `R` encodings, and weak keys.
    pub fn verify(&self, msg: &[u8], sig_hex: &str) -> Result<(), String> {
        if !is_canonical_y(&self.bytes) || is_weak_point(&self.bytes) {
            return Err("weak or non-canonical Ed25519 public key rejected".to_owned());
        }
        let trimmed = sig_hex.trim();
        if trimmed.len() != SIGNATURE_BYTES * 2 {
            return Err("malformed Ed25519 signature length".to_owned());
        }
        let raw = hex::decode(trimmed).map_err(|_| "malformed Ed25519 signature hex".to_owned())?;
        let sig_bytes: [u8; SIGNATURE_BYTES] = raw
            .try_into()
            .map_err(|_| "invalid Ed25519 signature encoding".to_owned())?;
        let r_bytes: [u8; 32] = sig_bytes[..32]
            .try_into()
            .map_err(|_| "invalid Ed25519 signature encoding".to_owned())?;
        if !is_canonical_y(&r_bytes) || is_weak_point(&r_bytes) {
            return Err("Ed25519 signature verification failed".to_owned());
        }
        UnparsedPublicKey::new(&ED25519, &self.bytes)
            .verify(msg, &sig_bytes)
            .map_err(|_| "Ed25519 signature verification failed".to_owned())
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
    inner: Arc<Ed25519KeyPair>,
    #[zeroize(skip)]
    pubkey: ComponentPublicKey,
}

impl ComponentKeypair {
    pub fn from_seed(seed: [u8; SECRET_SEED_BYTES]) -> Self {
        #[allow(clippy::expect_used)]
        let inner = Ed25519KeyPair::from_seed_unchecked(&seed)
            .expect("ring Ed25519KeyPair::from_seed_unchecked is infallible for a 32-byte seed");
        let mut pub_bytes = [0u8; PUBLIC_KEY_BYTES];
        pub_bytes.copy_from_slice(inner.public_key().as_ref());
        let pubkey = ComponentPublicKey { bytes: pub_bytes };
        Self {
            seed,
            inner: Arc::new(inner),
            pubkey,
        }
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

    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; SECRET_SEED_BYTES];
        if rng.fill(&mut seed).is_err() {
            seed.zeroize();
            return Err("failed to read OS CSPRNG for Ed25519 seed".to_owned());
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
        let sig = self.inner.sign(msg);
        hex::encode(sig.as_ref())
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

    #[test]
    fn rfc8032_vectors_and_strict_rejection_of_weak_keys_and_malleable_sigs() {
        // RFC 8032 Section 7.1 Test Vectors 1, 2, 3.
        let vectors: [(&str, &str, &[u8], &str); 3] = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                b"\x72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                b"\xaf\x82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];

        for (seed_hex, expected_pub_hex, msg, expected_sig_hex) in vectors {
            let kp = ComponentKeypair::from_seed_hex(seed_hex).unwrap();
            assert_eq!(kp.public_key().to_hex(), expected_pub_hex);
            let sig_hex = kp.sign_hex(msg);
            assert_eq!(sig_hex, expected_sig_hex);
            kp.public_key().verify(msg, &sig_hex).unwrap();
            let parsed = ComponentPublicKey::from_hex(expected_pub_hex).unwrap();
            assert_eq!(parsed, kp.public_key());
            parsed.verify(msg, expected_sig_hex).unwrap();
        }

        // All 8 Ed25519 small-order torsion points must be rejected.
        let eight_torsion_hex = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        ];
        for weak_hex in eight_torsion_hex {
            assert!(
                ComponentPublicKey::from_hex(weak_hex).is_err(),
                "weak torsion point {weak_hex} must be rejected"
            );
        }

        // Non-canonical y >= p (p = 2^255 - 19 = edff..7f) must be rejected.
        for non_canon_hex in [
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ] {
            assert!(
                ComponentPublicKey::from_hex(non_canon_hex).is_err(),
                "non-canonical y >= p ({non_canon_hex}) must be rejected"
            );
        }

        // Malleable signature scalar (s + L) and small-order R must be rejected.
        let kp = ComponentKeypair::from_seed_hex(vectors[0].0).unwrap();
        let valid_sig = hex::decode(vectors[0].3).unwrap();
        let l_le: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut malleable = valid_sig.clone();
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(malleable[32 + i]) + u16::from(l_le[i]) + carry;
            malleable[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert!(kp.public_key().verify(b"", &hex::encode(&malleable)).is_err());

        // Small-order R (identity point) with s = 0 must be rejected.
        let mut weak_r_sig = [0u8; 64];
        weak_r_sig[0] = 1;
        assert!(kp.public_key().verify(b"", &hex::encode(weak_r_sig)).is_err());
    }
}
