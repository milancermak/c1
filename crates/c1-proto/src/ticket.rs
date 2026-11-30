use core::fmt;
use std::sync::Arc;

use ring::digest::{SHA256, digest as sha256_digest};

use crate::clock::{Clock, system_clock};
use crate::identity::{ComponentKeypair, ComponentPublicKey};

pub const TICKET_DOMAIN: &str = "c1.ticket/1";
pub const DEFAULT_FS_TICKET_TTL_MS: u64 = 60_000;
pub const DEFAULT_EXEC_TICKET_TTL_MS: u64 = 300_000;
pub const MAX_TICKET_TTL_MS: u64 = 15 * 60 * 1_000;
pub const TICKET_CLOCK_SKEW_MS: u64 = 30_000;

pub fn sha256_hex(input: &str) -> String {
    hex::encode(sha256_digest(&SHA256, input.as_bytes()).as_ref())
}

/// Collision-free nested SHA-256 framing: hashes each field individually (64 hex chars,
/// never containing `|`), joins with `|`, then hashes the framed sequence.
pub fn digest_fields(fields: &[&str]) -> String {
    let mut framed = String::with_capacity(fields.len().saturating_mul(65));
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            framed.push('|');
        }
        framed.push_str(&sha256_hex(field));
    }
    sha256_hex(&framed)
}

pub fn bool_field(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

pub fn opt_str_field(value: Option<&str>) -> String {
    match value {
        Some(v) => format!("1:{v}"),
        None => "0".to_owned(),
    }
}

pub fn opt_u64_field(value: Option<u64>) -> String {
    match value {
        Some(v) => format!("1:{v}"),
        None => "0".to_owned(),
    }
}

pub fn opt_u32_field(value: Option<u32>) -> String {
    match value {
        Some(v) => format!("1:{v}"),
        None => "0".to_owned(),
    }
}

pub fn opt_bool_field(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "1:1",
        Some(false) => "1:0",
        None => "0",
    }
}

fn is_valid_token_no_pipe(s: &str) -> bool {
    !s.is_empty() && !s.contains('|') && !s.contains('\0') && !s.contains('\n') && !s.contains('\r')
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_ed25519_sig_hex(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses a self-carrying `c1.ticket/1` wire token (`"<expires_at_ms>.<ed25519_sig_hex>"`).
/// Rejects legacy or malformed tickets lacking an explicit expiration timestamp.
pub fn parse_ticket_token(token: &str) -> Result<(u64, &str), String> {
    let Some((exp_str, sig_hex)) = token.split_once('.') else {
        return Err("capability ticket missing required expiration".to_owned());
    };
    if exp_str.is_empty() || !exp_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("capability ticket has invalid expiration timestamp".to_owned());
    }
    let expires_at_ms = exp_str
        .parse::<u64>()
        .map_err(|_| "capability ticket has invalid expiration timestamp".to_owned())?;
    if expires_at_ms == 0 {
        return Err("capability ticket expiration must be non-zero".to_owned());
    }
    if !is_ed25519_sig_hex(sig_hex) {
        return Err("capability ticket has malformed signature".to_owned());
    }
    Ok((expires_at_ms, sig_hex))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketClaims<'a> {
    pub project_id: &'a str,
    pub epoch: u64,
    pub executor_id: &'a str,
    pub generation: &'a str,
    pub workspace_root: &'a str,
    pub action: &'a str,
    pub idempotency_key: &'a str,
    pub payload_digest: &'a str,
    pub expires_at_ms: u64,
    pub capabilities_digest: Option<&'a str>,
}

impl<'a> TicketClaims<'a> {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_token_no_pipe(self.project_id) {
            return Err("invalid ticket project_id".to_owned());
        }
        if !is_valid_token_no_pipe(self.executor_id) {
            return Err("invalid ticket executor_id".to_owned());
        }
        if !is_valid_token_no_pipe(self.generation) {
            return Err("invalid ticket generation".to_owned());
        }
        if self.workspace_root.is_empty() || self.workspace_root.contains('\0') {
            return Err("invalid ticket workspace_root".to_owned());
        }
        if !is_valid_token_no_pipe(self.action) {
            return Err("invalid ticket action".to_owned());
        }
        if self.idempotency_key.is_empty() || self.idempotency_key.contains('\0') {
            return Err("invalid ticket idempotency_key".to_owned());
        }
        if !is_sha256_hex(self.payload_digest) {
            return Err("ticket payload_digest must be a 64-char hex SHA-256 digest".to_owned());
        }
        if self.expires_at_ms == 0 {
            return Err("ticket expires_at_ms must be non-zero".to_owned());
        }
        if let Some(cap_digest) = self.capabilities_digest.filter(|s| !s.is_empty())
            && !is_sha256_hex(cap_digest)
        {
            return Err(
                "ticket capabilities_digest must be a 64-char hex SHA-256 digest".to_owned(),
            );
        }
        Ok(())
    }

    /// Formats the canonical `c1.ticket/1` signing payload.
    ///
    /// Always binds an explicit expiration (`|exp:{expires_at_ms}`) after the 64-char hex
    /// `payload_digest`, and optionally appends `|cap:{cap_digest}`.
    pub fn canonical_string(&self) -> String {
        match self.capabilities_digest.filter(|s| !s.is_empty()) {
            None => format!(
                "{TICKET_DOMAIN}|{}|{}|{}|{}|{}|{}|{}|{}|exp:{}",
                self.project_id,
                self.epoch,
                self.executor_id,
                self.generation,
                self.workspace_root,
                self.action,
                self.idempotency_key,
                self.payload_digest,
                self.expires_at_ms,
            ),
            Some(cap_digest) => format!(
                "{TICKET_DOMAIN}|{}|{}|{}|{}|{}|{}|{}|{}|exp:{}|cap:{}",
                self.project_id,
                self.epoch,
                self.executor_id,
                self.generation,
                self.workspace_root,
                self.action,
                self.idempotency_key,
                self.payload_digest,
                self.expires_at_ms,
                cap_digest,
            ),
        }
    }
}

/// Core-side Ed25519 ticket signer (`c1.ticket/1`).
#[derive(Clone)]
pub struct TicketSigner {
    keypair: ComponentKeypair,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for TicketSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketSigner")
            .field("public_key", &self.keypair.public_key().to_hex())
            .finish()
    }
}

impl TicketSigner {
    pub fn new(keypair: ComponentKeypair) -> Self {
        Self {
            keypair,
            clock: system_clock(),
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::new(ComponentKeypair::from_seed(seed))
    }

    pub fn public_key(&self) -> ComponentPublicKey {
        self.keypair.public_key()
    }

    pub fn now_unix_ms(&self) -> u64 {
        self.clock.now_unix_ms()
    }

    pub fn expires_in_ms(&self, ttl_ms: u64) -> u64 {
        self.clock.now_unix_ms().saturating_add(ttl_ms)
    }

    pub fn sign(&self, claims: &TicketClaims<'_>) -> String {
        let canonical = claims.canonical_string();
        let sig_hex = self.keypair.sign_hex(canonical.as_bytes());
        format!("{}.{sig_hex}", claims.expires_at_ms)
    }

    pub fn try_sign(&self, claims: &TicketClaims<'_>) -> Result<String, String> {
        claims.validate()?;
        Ok(self.sign(claims))
    }
}

/// Executor-side Ed25519 ticket verifier holding ONLY Core's public key.
/// A compromised Executor never possesses a signing key and cannot forge tickets.
#[derive(Clone)]
pub struct TicketVerifier {
    core_pubkey: ComponentPublicKey,
    executor_id: String,
    generation: String,
    workspace_root: String,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for TicketVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketVerifier")
            .field("core_pubkey", &self.core_pubkey.to_hex())
            .field("executor_id", &self.executor_id)
            .field("generation", &self.generation)
            .field("workspace_root", &self.workspace_root)
            .finish()
    }
}

impl TicketVerifier {
    pub fn new(
        core_pubkey: ComponentPublicKey,
        executor_id: String,
        generation: String,
        workspace_root: String,
    ) -> Self {
        Self {
            core_pubkey,
            executor_id,
            generation,
            workspace_root,
            clock: system_clock(),
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn core_pubkey(&self) -> &ComponentPublicKey {
        &self.core_pubkey
    }

    pub fn executor_id(&self) -> &str {
        &self.executor_id
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    pub fn verify(
        &self,
        ticket: &str,
        project_id: &str,
        epoch: u64,
        action: &str,
        idempotency_key: &str,
        payload_digest: &str,
    ) -> Result<(), String> {
        self.verify_with_capabilities(
            ticket,
            project_id,
            epoch,
            action,
            idempotency_key,
            payload_digest,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_capabilities(
        &self,
        ticket: &str,
        project_id: &str,
        epoch: u64,
        action: &str,
        idempotency_key: &str,
        payload_digest: &str,
        capabilities_digest: Option<&str>,
    ) -> Result<(), String> {
        let (expires_at_ms, _) = parse_ticket_token(ticket)?;
        let claims = TicketClaims {
            project_id,
            epoch,
            executor_id: &self.executor_id,
            generation: &self.generation,
            workspace_root: &self.workspace_root,
            action,
            idempotency_key,
            payload_digest,
            expires_at_ms,
            capabilities_digest,
        };
        self.verify_claims(ticket, &claims)
    }

    pub fn verify_claims(&self, ticket: &str, claims: &TicketClaims<'_>) -> Result<(), String> {
        if claims.executor_id != self.executor_id
            || claims.generation != self.generation
            || claims.workspace_root != self.workspace_root
        {
            return Err("capability ticket target mismatch".to_owned());
        }
        let (token_exp, sig_hex) = parse_ticket_token(ticket)?;
        if token_exp != claims.expires_at_ms {
            return Err("capability ticket expiration mismatch".to_owned());
        }
        claims.validate()?;
        let canonical = claims.canonical_string();
        self.core_pubkey
            .verify(canonical.as_bytes(), sig_hex)
            .map_err(|_| "capability ticket verification failed".to_owned())?;

        let now_ms = self.clock.now_unix_ms();
        if now_ms > claims.expires_at_ms.saturating_add(TICKET_CLOCK_SKEW_MS) {
            return Err("capability ticket expired".to_owned());
        }
        let max_allowed_exp = now_ms
            .saturating_add(MAX_TICKET_TTL_MS)
            .saturating_add(TICKET_CLOCK_SKEW_MS);
        if claims.expires_at_ms > max_allowed_exp {
            return Err("capability ticket expiration exceeds maximum allowed TTL".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::clock::AtomicClock;

    #[test]
    fn ed25519_ticket_sign_verify_and_forgery_rejection() {
        let clock = Arc::new(AtomicClock::new(1_795_700_000_000));
        let core_kp = ComponentKeypair::from_seed([0x11; 32]);
        let exec_kp = ComponentKeypair::from_seed([0x22; 32]);
        let signer = TicketSigner::new(core_kp.clone()).with_clock(clock.clone());
        let verifier = TicketVerifier::new(
            core_kp.public_key(),
            "exec-local".to_owned(),
            "gen-1".to_owned(),
            "/srv/c1/workspace".to_owned(),
        )
        .with_clock(clock.clone());

        let payload_digest = digest_fields(&[
            "job.start",
            "cargo test",
            &opt_str_field(None),
            "workspace_write",
            &opt_u64_field(Some(30_000)),
            bool_field(false),
        ]);
        let exp = signer.expires_in_ms(DEFAULT_EXEC_TICKET_TTL_MS);
        let claims = TicketClaims {
            project_id: "proj-1",
            epoch: 3,
            executor_id: "exec-local",
            generation: "gen-1",
            workspace_root: "/srv/c1/workspace",
            action: "job.start",
            idempotency_key: "call-1",
            payload_digest: &payload_digest,
            expires_at_ms: exp,
            capabilities_digest: None,
        };
        assert_eq!(
            claims.canonical_string(),
            format!(
                "c1.ticket/1|proj-1|3|exec-local|gen-1|/srv/c1/workspace|job.start|call-1|{payload_digest}|exp:{exp}"
            )
        );

        let ticket = signer.try_sign(&claims).unwrap();
        verifier
            .verify(&ticket, "proj-1", 3, "job.start", "call-1", &payload_digest)
            .unwrap();

        // Bare hex signature without `<exp>.` prefix must fail closed.
        let (_, bare_sig) = parse_ticket_token(&ticket).unwrap();
        assert!(
            verifier
                .verify(bare_sig, "proj-1", 3, "job.start", "call-1", &payload_digest)
                .is_err()
        );

        // Tampering with `<exp>` prefix invalidates the Ed25519 signature.
        let tampered_exp = format!("{}.{bare_sig}", exp + 1_000);
        assert!(
            verifier
                .verify(&tampered_exp, "proj-1", 3, "job.start", "call-1", &payload_digest)
                .is_err()
        );

        // Stale epoch, wrong executor generation, or tampered payload must fail closed.
        assert!(
            verifier
                .verify(&ticket, "proj-1", 4, "job.start", "call-1", &payload_digest)
                .is_err()
        );
        let wrong_gen_verifier = TicketVerifier::new(
            core_kp.public_key(),
            "exec-local".to_owned(),
            "gen-2".to_owned(),
            "/srv/c1/workspace".to_owned(),
        )
        .with_clock(clock.clone());
        assert!(
            wrong_gen_verifier
                .verify(&ticket, "proj-1", 3, "job.start", "call-1", &payload_digest)
                .is_err()
        );

        // Executor signing key attempting to forge a ticket must be rejected.
        let forged_signer = TicketSigner::new(exec_kp).with_clock(clock.clone());
        let forged_ticket = forged_signer.sign(&claims);
        assert!(
            verifier
                .verify(
                    &forged_ticket,
                    "proj-1",
                    3,
                    "job.start",
                    "call-1",
                    &payload_digest
                )
                .is_err()
        );

        // Capabilities digest binding: ticket with capabilities cannot verify without capabilities or vice versa.
        let cap_digest = sha256_hex("caps-v1");
        let cap_claims = TicketClaims {
            capabilities_digest: Some(&cap_digest),
            ..claims
        };
        let cap_ticket = signer.try_sign(&cap_claims).unwrap();
        verifier
            .verify_with_capabilities(
                &cap_ticket,
                "proj-1",
                3,
                "job.start",
                "call-1",
                &payload_digest,
                Some(&cap_digest),
            )
            .unwrap();
        assert!(
            verifier
                .verify(&cap_ticket, "proj-1", 3, "job.start", "call-1", &payload_digest)
                .is_err()
        );
        assert!(
            verifier
                .verify_with_capabilities(
                    &ticket,
                    "proj-1",
                    3,
                    "job.start",
                    "call-1",
                    &payload_digest,
                    Some(&cap_digest),
                )
                .is_err()
        );

        // Delimiter injection attempt via idempotency_key containing `|<digest>` must not collide with cap_digest.
        let injected_idem = format!("call-1|{payload_digest}");
        let injected_claims = TicketClaims {
            idempotency_key: &injected_idem,
            payload_digest: &cap_digest,
            capabilities_digest: None,
            ..claims
        };
        assert_ne!(injected_claims.canonical_string(), cap_claims.canonical_string());
    }

    #[test]
    fn ticket_expiration_clock_skew_and_max_ttl_are_enforced() {
        let clock = Arc::new(AtomicClock::new(1_795_700_000_000));
        let core_kp = ComponentKeypair::from_seed([0x55; 32]);
        let signer = TicketSigner::new(core_kp.clone()).with_clock(clock.clone());
        let verifier = TicketVerifier::new(
            core_kp.public_key(),
            "exec-1".to_owned(),
            "gen-1".to_owned(),
            "/ws".to_owned(),
        )
        .with_clock(clock.clone());

        let payload_digest = sha256_hex("fs.read");
        let exp = signer.expires_in_ms(DEFAULT_FS_TICKET_TTL_MS);
        let claims = TicketClaims {
            project_id: "proj-1",
            epoch: 1,
            executor_id: "exec-1",
            generation: "gen-1",
            workspace_root: "/ws",
            action: "fs.read",
            idempotency_key: "README.md",
            payload_digest: &payload_digest,
            expires_at_ms: exp,
            capabilities_digest: None,
        };
        let ticket = signer.try_sign(&claims).unwrap();

        // Still valid up to `exp + TICKET_CLOCK_SKEW_MS`.
        clock.set_ms(exp + TICKET_CLOCK_SKEW_MS);
        verifier
            .verify(&ticket, "proj-1", 1, "fs.read", "README.md", &payload_digest)
            .unwrap();

        // 1ms past skew boundary -> rejected as expired.
        clock.set_ms(exp + TICKET_CLOCK_SKEW_MS + 1);
        let err = verifier
            .verify(&ticket, "proj-1", 1, "fs.read", "README.md", &payload_digest)
            .unwrap_err();
        assert!(err.contains("expired"), "expected expired error, got: {err}");

        // Overly far-future TTL (> MAX_TICKET_TTL_MS + skew) -> rejected even with valid signature.
        clock.set_ms(1_795_700_000_000);
        let far_future = TicketClaims {
            expires_at_ms: clock.now_unix_ms() + MAX_TICKET_TTL_MS + TICKET_CLOCK_SKEW_MS + 1,
            ..claims
        };
        let far_ticket = signer.try_sign(&far_future).unwrap();
        let ttl_err = verifier
            .verify(&far_ticket, "proj-1", 1, "fs.read", "README.md", &payload_digest)
            .unwrap_err();
        assert!(
            ttl_err.contains("maximum allowed TTL"),
            "expected max TTL error, got: {ttl_err}"
        );
    }

    #[test]
    fn ticket_field_encoders_validation_and_verifier_accessors_are_strict() {
        // Field framing & option encoders.
        assert_eq!(bool_field(true), "1");
        assert_eq!(bool_field(false), "0");
        assert_eq!(opt_str_field(None), "0");
        assert_eq!(opt_str_field(Some("abc")), "1:abc");
        assert_eq!(opt_u64_field(None), "0");
        assert_eq!(opt_u64_field(Some(42)), "1:42");
        assert_eq!(opt_u32_field(None), "0");
        assert_eq!(opt_u32_field(Some(7)), "1:7");
        assert_eq!(opt_bool_field(None), "0");
        assert_eq!(opt_bool_field(Some(true)), "1:1");
        assert_eq!(opt_bool_field(Some(false)), "1:0");

        // digest_fields must separate fields with `|` only when idx > 0.
        let single_expected = sha256_hex(&sha256_hex("alpha"));
        assert_eq!(digest_fields(&["alpha"]), single_expected);
        let pair_expected = sha256_hex(&format!("{}|{}", sha256_hex("alpha"), sha256_hex("beta")));
        assert_eq!(digest_fields(&["alpha", "beta"]), pair_expected);
        assert_ne!(digest_fields(&["a", "bc"]), digest_fields(&["ab", "c"]));

        let clock = Arc::new(AtomicClock::new(1_795_700_000_000));
        let valid_digest = sha256_hex("payload");
        let base = TicketClaims {
            project_id: "proj-1",
            epoch: 1,
            executor_id: "exec-1",
            generation: "gen-1",
            workspace_root: "/ws",
            action: "job.start",
            idempotency_key: "idem-1",
            payload_digest: &valid_digest,
            expires_at_ms: clock.now_unix_ms() + DEFAULT_EXEC_TICKET_TTL_MS,
            capabilities_digest: None,
        };
        assert!(base.validate().is_ok());
        assert!(TicketClaims { expires_at_ms: 0, ..base }.validate().is_err());

        // Every forbidden character in token fields must fail validation.
        for bad in ["", "a|b", "a\0b", "a\nb", "a\rb"] {
            assert!(TicketClaims { project_id: bad, ..base }.validate().is_err());
            assert!(TicketClaims { executor_id: bad, ..base }.validate().is_err());
            assert!(TicketClaims { generation: bad, ..base }.validate().is_err());
            assert!(TicketClaims { action: bad, ..base }.validate().is_err());
        }
        for bad in ["", "/ws\0evil"] {
            assert!(TicketClaims { workspace_root: bad, ..base }.validate().is_err());
            assert!(TicketClaims { idempotency_key: bad, ..base }.validate().is_err());
        }
        // Payload and capabilities digests must be exact 64-char ASCII hex.
        assert!(TicketClaims { payload_digest: "deadbeef", ..base }.validate().is_err());
        let non_hex_64 = "z".repeat(64);
        assert!(TicketClaims { payload_digest: &non_hex_64, ..base }.validate().is_err());
        assert!(
            TicketClaims {
                capabilities_digest: Some("short"),
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            TicketClaims {
                capabilities_digest: Some(&non_hex_64),
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            TicketClaims {
                capabilities_digest: Some(""),
                ..base
            }
            .validate()
            .is_ok()
        );

        // parse_ticket_token rejects malformed tokens.
        assert!(parse_ticket_token("not-a-ticket").is_err());
        assert!(parse_ticket_token(&format!("0.{}", "a".repeat(128))).is_err());
        assert!(parse_ticket_token("12345.short").is_err());
        assert!(parse_ticket_token(&format!("abc.{}", "a".repeat(128))).is_err());

        // Verifier accessors & per-field target mismatch rejection in verify_claims.
        let kp = ComponentKeypair::from_seed([0x33; 32]);
        let signer = TicketSigner::from_seed([0x33; 32]).with_clock(clock.clone());
        assert_eq!(signer.public_key(), kp.public_key());
        let verifier = TicketVerifier::new(
            kp.public_key(),
            "exec-1".to_owned(),
            "gen-1".to_owned(),
            "/ws".to_owned(),
        )
        .with_clock(clock);
        assert_eq!(verifier.core_pubkey(), &kp.public_key());
        assert_eq!(verifier.executor_id(), "exec-1");
        assert_eq!(verifier.generation(), "gen-1");
        assert_eq!(verifier.workspace_root(), "/ws");

        let bad_exec_claims = TicketClaims {
            executor_id: "exec-other",
            ..base
        };
        let bad_exec_sig = signer.sign(&bad_exec_claims);
        assert!(verifier.verify_claims(&bad_exec_sig, &bad_exec_claims).is_err());

        let bad_gen_claims = TicketClaims {
            generation: "gen-other",
            ..base
        };
        let bad_gen_sig = signer.sign(&bad_gen_claims);
        assert!(verifier.verify_claims(&bad_gen_sig, &bad_gen_claims).is_err());

        let bad_ws_claims = TicketClaims {
            workspace_root: "/other",
            ..base
        };
        let bad_ws_sig = signer.sign(&bad_ws_claims);
        assert!(verifier.verify_claims(&bad_ws_sig, &bad_ws_claims).is_err());

        // Signed invalid claims (e.g. pipe in project_id) must still be rejected by verify_claims.
        let invalid_claims = TicketClaims {
            project_id: "bad|proj",
            ..base
        };
        let invalid_sig = signer.sign(&invalid_claims);
        assert!(verifier.verify_claims(&invalid_sig, &invalid_claims).is_err());
    }

    #[test]
    fn sha256_known_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
