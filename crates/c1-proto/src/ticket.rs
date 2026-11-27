use sha2::{Digest, Sha256};

use crate::identity::{ComponentKeypair, ComponentPublicKey};

pub const TICKET_DOMAIN: &str = "c1.ticket/1";

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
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
        if let Some(cap_digest) = self.capabilities_digest.filter(|s| !s.is_empty())
            && !is_sha256_hex(cap_digest)
        {
            return Err("ticket capabilities_digest must be a 64-char hex SHA-256 digest".to_owned());
        }
        Ok(())
    }

    /// Formats the canonical `c1.ticket/1` signing payload.
    ///
    /// When `capabilities_digest` is `None` (or empty), produces:
    /// `"c1.ticket/1|{project_id}|{epoch}|{executor_id}|{generation}|{workspace_root}|{action}|{idempotency_key}|{payload_digest}"`.
    /// When `Some(cap_digest)`, appends `"|cap:{cap_digest}"`. Because `payload_digest` is a 64-char hex digest
    /// (never starting with `cap:` or containing `|`), `None` and `Some` encodings are strictly disjoint even
    /// if `workspace_root` or `idempotency_key` contains `|`.
    pub fn canonical_string(&self) -> String {
        match self.capabilities_digest.filter(|s| !s.is_empty()) {
            None => format!(
                "{TICKET_DOMAIN}|{}|{}|{}|{}|{}|{}|{}|{}",
                self.project_id,
                self.epoch,
                self.executor_id,
                self.generation,
                self.workspace_root,
                self.action,
                self.idempotency_key,
                self.payload_digest,
            ),
            Some(cap_digest) => format!(
                "{TICKET_DOMAIN}|{}|{}|{}|{}|{}|{}|{}|{}|cap:{}",
                self.project_id,
                self.epoch,
                self.executor_id,
                self.generation,
                self.workspace_root,
                self.action,
                self.idempotency_key,
                self.payload_digest,
                cap_digest,
            ),
        }
    }
}

/// Core-side Ed25519 ticket signer (`c1.ticket/1`).
#[derive(Debug, Clone)]
pub struct TicketSigner {
    keypair: ComponentKeypair,
}

impl TicketSigner {
    pub fn new(keypair: ComponentKeypair) -> Self {
        Self { keypair }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::new(ComponentKeypair::from_seed(seed))
    }

    pub fn public_key(&self) -> ComponentPublicKey {
        self.keypair.public_key()
    }

    pub fn sign(&self, claims: &TicketClaims<'_>) -> String {
        let canonical = claims.canonical_string();
        self.keypair.sign_hex(canonical.as_bytes())
    }

    pub fn try_sign(&self, claims: &TicketClaims<'_>) -> Result<String, String> {
        claims.validate()?;
        Ok(self.sign(claims))
    }
}

/// Executor-side Ed25519 ticket verifier holding ONLY Core's public key.
/// A compromised Executor never possesses a signing key and cannot forge tickets.
#[derive(Debug, Clone)]
pub struct TicketVerifier {
    core_pubkey: ComponentPublicKey,
    executor_id: String,
    generation: String,
    workspace_root: String,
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
        }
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
        ticket_hex: &str,
        project_id: &str,
        epoch: u64,
        action: &str,
        idempotency_key: &str,
        payload_digest: &str,
    ) -> Result<(), String> {
        self.verify_with_capabilities(
            ticket_hex,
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
        ticket_hex: &str,
        project_id: &str,
        epoch: u64,
        action: &str,
        idempotency_key: &str,
        payload_digest: &str,
        capabilities_digest: Option<&str>,
    ) -> Result<(), String> {
        let claims = TicketClaims {
            project_id,
            epoch,
            executor_id: &self.executor_id,
            generation: &self.generation,
            workspace_root: &self.workspace_root,
            action,
            idempotency_key,
            payload_digest,
            capabilities_digest,
        };
        self.verify_claims(ticket_hex, &claims)
    }

    pub fn verify_claims(
        &self,
        ticket_hex: &str,
        claims: &TicketClaims<'_>,
    ) -> Result<(), String> {
        if claims.executor_id != self.executor_id
            || claims.generation != self.generation
            || claims.workspace_root != self.workspace_root
        {
            return Err("capability ticket target mismatch".to_owned());
        }
        claims.validate()?;
        let canonical = claims.canonical_string();
        self.core_pubkey
            .verify(canonical.as_bytes(), ticket_hex)
            .map_err(|_| "capability ticket verification failed".to_owned())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_ticket_sign_verify_and_forgery_rejection() {
        let core_kp = ComponentKeypair::from_seed([0x11; 32]);
        let exec_kp = ComponentKeypair::from_seed([0x22; 32]);
        let signer = TicketSigner::new(core_kp.clone());
        let verifier = TicketVerifier::new(
            core_kp.public_key(),
            "exec-local".to_owned(),
            "gen-1".to_owned(),
            "/srv/c1/workspace".to_owned(),
        );

        let payload_digest = digest_fields(&[
            "job.start",
            "cargo test",
            &opt_str_field(None),
            "workspace_write",
            &opt_u64_field(Some(30_000)),
            bool_field(false),
        ]);
        let claims = TicketClaims {
            project_id: "proj-1",
            epoch: 3,
            executor_id: "exec-local",
            generation: "gen-1",
            workspace_root: "/srv/c1/workspace",
            action: "job.start",
            idempotency_key: "call-1",
            payload_digest: &payload_digest,
            capabilities_digest: None,
        };
        assert_eq!(
            claims.canonical_string(),
            format!(
                "c1.ticket/1|proj-1|3|exec-local|gen-1|/srv/c1/workspace|job.start|call-1|{payload_digest}"
            )
        );

        let ticket = signer.try_sign(&claims).unwrap();
        verifier
            .verify(&ticket, "proj-1", 3, "job.start", "call-1", &payload_digest)
            .unwrap();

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
        );
        assert!(
            wrong_gen_verifier
                .verify(&ticket, "proj-1", 3, "job.start", "call-1", &payload_digest)
                .is_err()
        );

        // Executor signing key attempting to forge a ticket must be rejected.
        let forged_signer = TicketSigner::new(exec_kp);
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
            capabilities_digest: None,
        };
        assert!(base.validate().is_ok());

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

        // Verifier accessors & per-field target mismatch rejection in verify_claims.
        let kp = ComponentKeypair::from_seed([0x33; 32]);
        let signer = TicketSigner::from_seed([0x33; 32]);
        assert_eq!(signer.public_key(), kp.public_key());
        let verifier = TicketVerifier::new(
            kp.public_key(),
            "exec-1".to_owned(),
            "gen-1".to_owned(),
            "/ws".to_owned(),
        );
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
}
