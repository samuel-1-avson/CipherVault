use serde::{Deserialize, Serialize};

use crate::signature_blob;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OperatorInfo {
    pub operator_id: String,
    pub operator_signing_pk_hex: String,
    pub supported_version: u32,
    pub retention_terms: String,
    #[serde(default)]
    pub identity_signature_hex: String,
    #[serde(default)]
    pub identity_expires_at_utc: u64,
    /// Binary crate version. Informational only — deliberately NOT covered
    /// by `identity_signing_bytes` so descriptors stay verifiable across
    /// releases. Lets clients/dashboards detect fleet version drift.
    #[serde(default)]
    pub binary_version: String,
    /// Build commit SHA (baked at compile time via CIPHERVAULT_BUILD_SHA,
    /// `"unknown"` for ad-hoc builds). Same verifiability rule as above.
    #[serde(default)]
    pub build_sha: String,
    /// CVSP Ed25519+ML-DSA-65 public key used for hybrid receipts. Empty on
    /// operators that predate the cutover.
    #[serde(default)]
    pub operator_hybrid_signing_pk_hex: String,
    /// Ed25519 signature over the hybrid-key advertisement, made by
    /// `operator_signing_pk_hex`. Kept out of `identity_signing_bytes` so
    /// pre-cutover identity signatures still verify.
    #[serde(default)]
    pub operator_hybrid_key_signature_hex: String,
    /// Receipt signature suite this operator issues: `legacy` (bare Ed25519)
    /// or `hybrid` (`cvpq1:`). Informational, like `binary_version`, and not
    /// covered by any identity signature.
    #[serde(default)]
    pub receipt_suite: String,
}

impl OperatorInfo {
    pub fn identity_signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            &self.operator_id,
            &self.operator_signing_pk_hex,
            self.supported_version,
            &self.retention_terms,
            self.identity_expires_at_utc,
        ))
        .expect("serializable operator identity fields")
    }

    pub fn verify_identity_signature(&self) -> bool {
        let Ok(pk_bytes) = hex::decode(&self.operator_signing_pk_hex) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&self.identity_signature_hex) else {
            return false;
        };
        if pk_bytes.len() != 32 || sig_bytes.len() != 64 {
            return false;
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&pk_bytes);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sig_bytes);
        ciphervault_crypto::signatures::verify_with_domain(
            &pk,
            b"operator_identity",
            &self.identity_signing_bytes(),
            &sig,
        )
        .is_ok()
    }

    /// Bytes the operator's Ed25519 identity key signs to bind its CVSP key.
    pub fn hybrid_key_signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            &self.operator_id,
            &self.operator_signing_pk_hex,
            &self.operator_hybrid_signing_pk_hex,
        ))
        .expect("serializable hybrid key advertisement")
    }

    /// Verifies that the CVSP key was advertised by the operator identity.
    pub fn verify_hybrid_key_signature(&self) -> bool {
        if self.operator_hybrid_signing_pk_hex.is_empty() {
            return false;
        }
        let Ok(pk_bytes) = hex::decode(&self.operator_signing_pk_hex) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&self.operator_hybrid_key_signature_hex) else {
            return false;
        };
        let Ok(hybrid_bytes) = hex::decode(&self.operator_hybrid_signing_pk_hex) else {
            return false;
        };
        if pk_bytes.len() != 32
            || sig_bytes.len() != 64
            || ciphervault_crypto::pq::HybridVerificationKey::from_bytes(&hybrid_bytes).is_err()
            || hybrid_bytes[5..37] != pk_bytes[..]
        {
            return false;
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&pk_bytes);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sig_bytes);
        ciphervault_crypto::signatures::verify_with_domain(
            &pk,
            b"operator_hybrid_key",
            &self.hybrid_key_signing_bytes(),
            &sig,
        )
        .is_ok()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ChallengeRequest {
    pub vault_id_hex: String,
    pub public_key_hex: String,
    /// Optional control-plane account binding. Legacy clients may omit this
    /// while operators migrate their enrolled identity registry.
    #[serde(default)]
    pub account_id: Option<String>,
    /// Optional device-registry binding for the account session.
    #[serde(default)]
    pub device_id_hex: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub nonce_hex: String,
    pub expires_at_utc: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionRequest {
    pub challenge_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionResponse {
    pub token: String,
    pub expires_at_utc: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LeaseRequest {
    pub closure_digest_hex: String,
    pub byte_count: u64,
    pub term_days: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LeaseRenewRequest {
    pub additional_days: u32,
    pub byte_count: u64,
}

/// `POST /v1/vouchers` body. Mirrors the operator handler shape; issuance
/// is operator-local administration (service-token auth, HTTP only).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VoucherIssueRequest {
    pub holder_pk_hex: String,
    pub quota_bytes: u64,
    pub ttl_secs: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LeaseReceipt {
    pub lease_id: String,
    pub operator_id: String,
    pub closure_digest_hex: String,
    pub term_days: u32,
    pub bytes: u64,
    pub issued_at_utc: u64,
    pub expires_at_utc: u64,
    pub signature_hex: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LeaseListResponse {
    pub leases: Vec<LeaseReceipt>,
    pub total: usize,
}

impl LeaseReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        // All retention and accounting fields belong to the signed promise.
        serde_json::to_vec(&(
            &self.lease_id,
            &self.operator_id,
            &self.closure_digest_hex,
            self.term_days,
            self.bytes,
            self.issued_at_utc,
            self.expires_at_utc,
        ))
        .expect("serializable receipt fields")
    }

    /// Cryptographically verifies that this lease receipt was signed by the specified operator public key.
    pub fn verify(&self, operator_pk: &[u8; 32]) -> Result<(), crate::error::StorageError> {
        self.verify_with_key_hex(&hex::encode(operator_pk))
    }

    /// Verifies with a hex operator key: 32-byte Ed25519 or a CVSP hybrid key,
    /// selected by the signature blob tag. A key/suite mismatch fails closed.
    pub fn verify_with_key_hex(
        &self,
        operator_pk_hex: &str,
    ) -> Result<(), crate::error::StorageError> {
        signature_blob::verify_with_key_hex(
            &self.signature_hex,
            operator_pk_hex,
            b"operator_lease",
            &self.signing_bytes(),
        )
    }

    /// Validates a receipt against the operator's legacy Ed25519 identity and
    /// its advertised CVSP key. The signature tag chooses the key; a hybrid
    /// signature without a hybrid key, or a legacy signature without an
    /// Ed25519 key, fails closed.
    pub fn verify_with_operator_keys(
        &self,
        ed25519_pk_hex: &str,
        hybrid_pk_hex: &str,
    ) -> Result<(), crate::error::StorageError> {
        let key = if self
            .signature_hex
            .starts_with(signature_blob::HYBRID_PREFIX)
        {
            hybrid_pk_hex
        } else {
            ed25519_pk_hex
        };
        self.verify_with_key_hex(key)
    }

    /// Signs this receipt with the operator's legacy Ed25519 identity key.
    /// The blob stays bare hex, byte-compatible with clients that predate
    /// CV-PQ-1; `sign_hybrid` writes `cvpq1:` instead.
    pub fn sign_legacy(&mut self, signing_key: &ed25519_dalek::SigningKey) {
        let signature = ciphervault_crypto::signatures::sign_with_domain(
            signing_key,
            b"operator_lease",
            &self.signing_bytes(),
        );
        self.signature_hex = signature_blob::encode_ed25519(&signature);
    }

    /// Re-signs this receipt with a CVSP Ed25519+ML-DSA-65 operator key.
    pub fn sign_hybrid(
        &mut self,
        operator_key: &ciphervault_crypto::pq::HybridSigningKey,
    ) -> Result<(), crate::error::StorageError> {
        let signature = operator_key
            .sign(b"operator_lease", &self.signing_bytes())
            .map_err(|_| crate::error::StorageError::ServerError {
                status: 400,
                message: "lease hybrid signing failed".into(),
            })?;
        self.signature_hex = signature_blob::encode_hybrid(&signature);
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppendRecordResponse {
    pub sequence: u64,
    pub status: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoveryRecordsResponse {
    pub records_hex: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
    /// Opaque append-only byte offset. Absent means this response is complete.
    #[serde(default)]
    pub next_cursor: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PosChallengeRequest {
    pub nonce_hex: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProofOfStorageReceipt {
    pub operator_id: String,
    pub cid_hex: String,
    pub nonce_hex: String,
    pub proof_hex: String,
    pub signature_hex: String,
    pub size_bytes: u64,
}

/// Pending out-of-band approval challenge as served by operator
/// `GET /v1/auth/challenges/pending` (R14). Local wire mirror: the storage
/// crate must not grow a ciphervault-recovery dependency (lock edge).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingApprovalChallenge {
    pub challenge_id: String,
    pub vault_id_hex: String,
    /// Unit-variant enum on the wire (`"EmergencyRecovery"`, ...).
    pub action: String,
    pub requester_device_id_hex: String,
    pub nonce_hex: String,
    pub created_at_utc: u64,
    pub expires_at_utc: u64,
    pub details: String,
}

impl ProofOfStorageReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.operator_id.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.cid_hex.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.nonce_hex.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.proof_hex.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(&self.size_bytes.to_le_bytes());
        bytes
    }

    pub fn verify(
        &self,
        operator_pk: &[u8; 32],
        expected_proof: &[u8; 32],
    ) -> Result<(), crate::error::StorageError> {
        self.verify_with_key_hex(&hex::encode(operator_pk), expected_proof)
    }

    /// Verifies with a hex operator key: 32-byte Ed25519 or a CVSP hybrid key,
    /// selected by the signature blob tag. A key/suite mismatch fails closed.
    pub fn verify_with_key_hex(
        &self,
        operator_pk_hex: &str,
        expected_proof: &[u8; 32],
    ) -> Result<(), crate::error::StorageError> {
        let expected_proof_hex = hex::encode(expected_proof);
        if self.proof_hex.to_lowercase() != expected_proof_hex.to_lowercase() {
            return Err(crate::error::StorageError::ServerError {
                status: 400,
                message: format!(
                    "Proof-of-Storage proof mismatch: expected {}, received {}",
                    expected_proof_hex, self.proof_hex
                ),
            });
        }
        signature_blob::verify_with_key_hex(
            &self.signature_hex,
            operator_pk_hex,
            b"operator_pos",
            &self.signing_bytes(),
        )
    }

    /// Validates a PoS receipt against the operator's legacy Ed25519 identity
    /// and its advertised CVSP key. The signature tag chooses the key; no
    /// cross-suite fallback is attempted.
    pub fn verify_with_operator_keys(
        &self,
        ed25519_pk_hex: &str,
        hybrid_pk_hex: &str,
        expected_proof: &[u8; 32],
    ) -> Result<(), crate::error::StorageError> {
        let key = if self
            .signature_hex
            .starts_with(signature_blob::HYBRID_PREFIX)
        {
            hybrid_pk_hex
        } else {
            ed25519_pk_hex
        };
        self.verify_with_key_hex(key, expected_proof)
    }

    /// Signs this receipt with the operator's legacy Ed25519 identity key.
    /// The blob stays bare hex, byte-compatible with clients that predate
    /// CV-PQ-1; `sign_hybrid` writes `cvpq1:` instead.
    pub fn sign_legacy(&mut self, signing_key: &ed25519_dalek::SigningKey) {
        let signature = ciphervault_crypto::signatures::sign_with_domain(
            signing_key,
            b"operator_pos",
            &self.signing_bytes(),
        );
        self.signature_hex = signature_blob::encode_ed25519(&signature);
    }

    /// Re-signs this receipt with a CVSP Ed25519+ML-DSA-65 operator key.
    pub fn sign_hybrid(
        &mut self,
        operator_key: &ciphervault_crypto::pq::HybridSigningKey,
    ) -> Result<(), crate::error::StorageError> {
        let signature = operator_key
            .sign(b"operator_pos", &self.signing_bytes())
            .map_err(|_| crate::error::StorageError::ServerError {
                status: 400,
                message: "PoS hybrid signing failed".into(),
            })?;
        self.signature_hex = signature_blob::encode_hybrid(&signature);
        Ok(())
    }
}

/// Signed peer announcement descriptor for dynamic P2P operator gossip.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PeerDescriptor {
    pub operator_id: String,
    pub endpoint: String,
    pub signing_pk_hex: String,
    pub timestamp_utc: u64,
    pub signature_hex: String,
}

impl PeerDescriptor {
    pub fn new(
        operator_id: String,
        endpoint: String,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Self {
        let mut desc = Self {
            operator_id,
            endpoint,
            signing_pk_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            timestamp_utc: chrono::Utc::now().timestamp() as u64,
            signature_hex: String::new(),
        };
        desc.sign(signing_key);
        desc
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.operator_id.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.endpoint.trim_end_matches('/').as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.signing_pk_hex.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(&self.timestamp_utc.to_le_bytes());
        bytes
    }

    pub fn sign(&mut self, signing_key: &ed25519_dalek::SigningKey) {
        let msg = self.signing_bytes();
        let sig = ciphervault_crypto::signatures::sign_with_domain(
            signing_key,
            b"operator_peer_gossip",
            &msg,
        );
        self.signature_hex = hex::encode(sig);
    }

    pub fn verify(&self) -> Result<(), crate::error::StorageError> {
        let pk_bytes = hex::decode(&self.signing_pk_hex).map_err(|e| {
            crate::error::StorageError::ServerError {
                status: 400,
                message: format!("Invalid peer signing_pk_hex: {}", e),
            }
        })?;
        if pk_bytes.len() != 32 {
            return Err(crate::error::StorageError::ServerError {
                status: 400,
                message: "Peer signing_pk must be 32 bytes".into(),
            });
        }
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&pk_bytes);

        let sig_bytes = hex::decode(&self.signature_hex).map_err(|e| {
            crate::error::StorageError::ServerError {
                status: 400,
                message: format!("Invalid peer signature_hex: {}", e),
            }
        })?;
        if sig_bytes.len() != 64 {
            return Err(crate::error::StorageError::ServerError {
                status: 400,
                message: "Peer signature must be 64 bytes".into(),
            });
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);

        let msg = self.signing_bytes();
        ciphervault_crypto::signatures::verify_with_domain(
            &pk_arr,
            b"operator_peer_gossip",
            &msg,
            &sig_arr,
        )
        .map_err(|e| crate::error::StorageError::ServerError {
            status: 400,
            message: format!("Cryptographic peer announcement signature invalid: {}", e),
        })
    }
}

/// Standard JSON error envelope for operator HTTP failures.
/// Produced by the `json_error_envelope` middleware from every
/// text/plain error response; `HttpTransport::check_ok` parses it
/// back into `StorageError::ServerError { status, message }`.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ApiErrorBody {
    pub code: u16,
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphervault_crypto::generate_signing_key;

    #[test]
    fn test_pos_receipt_verification_and_tamper_matrix() {
        let signing_key = generate_signing_key();
        let operator_pk = signing_key.verifying_key().to_bytes();
        let cid = [0x42u8; 32];
        let nonce = [0x77u8; 32];
        let data = b"confidential-chunk-payload-data";
        let proof = crate::compute_pos_proof(&cid, &nonce, data);

        let mut receipt = ProofOfStorageReceipt {
            operator_id: "operator_alpha".to_string(),
            cid_hex: hex::encode(cid),
            nonce_hex: hex::encode(nonce),
            proof_hex: hex::encode(proof),
            signature_hex: String::new(),
            size_bytes: data.len() as u64,
        };

        let msg = receipt.signing_bytes();
        let sig =
            ciphervault_crypto::signatures::sign_with_domain(&signing_key, b"operator_pos", &msg);
        receipt.signature_hex = hex::encode(sig);

        // 1. Valid receipt passes verification
        assert!(receipt.verify(&operator_pk, &proof).is_ok());

        // 2. Mismatched expected proof fails
        let wrong_proof = [0x99u8; 32];
        assert!(receipt.verify(&operator_pk, &wrong_proof).is_err());

        // 3. Tampered proof_hex in receipt fails
        let mut tampered_receipt = receipt.clone();
        tampered_receipt.proof_hex = hex::encode(wrong_proof);
        assert!(tampered_receipt.verify(&operator_pk, &proof).is_err());

        // 4. Wrong operator key fails
        let other_key = generate_signing_key();
        let other_pk = other_key.verifying_key().to_bytes();
        assert!(receipt.verify(&other_pk, &proof).is_err());
    }

    #[test]
    fn test_peer_descriptor_signing_and_verification() {
        let key = generate_signing_key();
        let pk = key.verifying_key().to_bytes();

        let mut peer = PeerDescriptor {
            operator_id: "op-alpha".into(),
            endpoint: "http://127.0.0.1:8201".into(),
            signing_pk_hex: hex::encode(pk),
            timestamp_utc: 1700000000,
            signature_hex: String::new(),
        };

        peer.sign(&key);
        assert!(!peer.signature_hex.is_empty());
        assert!(peer.verify().is_ok());

        // Tampered endpoint fails verification
        let mut tampered = peer.clone();
        tampered.endpoint = "http://127.0.0.1:9999".into();
        assert!(tampered.verify().is_err());

        // Tampered key fails verification
        let other_key = generate_signing_key();
        let other_pk = other_key.verifying_key().to_bytes();
        let mut tampered_key = peer.clone();
        tampered_key.signing_pk_hex = hex::encode(other_pk);
        assert!(tampered_key.verify().is_err());
    }

    #[test]
    fn test_operator_identity_signature_verification() {
        let key = generate_signing_key();
        let mut info = OperatorInfo {
            operator_id: "op-alpha".into(),
            operator_signing_pk_hex: hex::encode(key.verifying_key().as_bytes()),
            supported_version: 1,
            retention_terms: "90-day".into(),
            identity_signature_hex: String::new(),
            identity_expires_at_utc: 1_800_000_000,
            binary_version: String::new(),
            build_sha: String::new(),
            operator_hybrid_signing_pk_hex: String::new(),
            operator_hybrid_key_signature_hex: String::new(),
            receipt_suite: String::new(),
        };
        let sig = ciphervault_crypto::signatures::sign_with_domain(
            &key,
            b"operator_identity",
            &info.identity_signing_bytes(),
        );
        info.identity_signature_hex = hex::encode(sig);
        assert!(info.verify_identity_signature());
        info.retention_terms = "tampered".into();
        assert!(!info.verify_identity_signature());
    }

    #[test]
    fn hybrid_lease_and_pos_receipts_verify_with_cvsp_key() {
        let key = ciphervault_crypto::pq::HybridSigningKey::from_seeds([0x61; 32], [0x62; 32]);
        let pk_hex = hex::encode(key.to_verifying_bytes());

        let mut lease = LeaseReceipt {
            lease_id: "lease-1".into(),
            operator_id: "op-alpha".into(),
            closure_digest_hex: "aa".repeat(32),
            term_days: 30,
            bytes: 1024,
            issued_at_utc: 1,
            expires_at_utc: 2,
            signature_hex: String::new(),
        };
        lease.sign_hybrid(&key).unwrap();
        assert!(lease
            .signature_hex
            .starts_with(crate::signature_blob::HYBRID_PREFIX));
        assert!(lease.verify_with_key_hex(&pk_hex).is_ok());
        let mut tampered = lease.clone();
        tampered.bytes += 1;
        assert!(tampered.verify_with_key_hex(&pk_hex).is_err());
        let ed = generate_signing_key();
        assert!(lease
            .verify_with_key_hex(&hex::encode(ed.verifying_key().to_bytes()))
            .is_err());

        let ed_hex = hex::encode(ed.verifying_key().to_bytes());
        assert!(lease.verify_with_operator_keys(&ed_hex, &pk_hex).is_ok());
        assert!(lease.verify_with_key_hex(&pk_hex).is_ok());
        assert!(lease.verify_with_operator_keys(&ed_hex, "").is_err());

        let mut legacy_lease = LeaseReceipt {
            lease_id: "lease-legacy".into(),
            operator_id: "op-alpha".into(),
            closure_digest_hex: "bb".repeat(32),
            term_days: 30,
            bytes: 2048,
            issued_at_utc: 3,
            expires_at_utc: 4,
            signature_hex: String::new(),
        };
        let legacy_msg = legacy_lease.signing_bytes();
        let legacy_sig =
            ciphervault_crypto::signatures::sign_with_domain(&ed, b"operator_lease", &legacy_msg);
        legacy_lease.signature_hex = hex::encode(legacy_sig);
        assert!(legacy_lease
            .verify_with_operator_keys(&ed_hex, &pk_hex)
            .is_ok());
        assert!(legacy_lease.verify_with_operator_keys("", &pk_hex).is_err());

        let cid = [0x42u8; 32];
        let nonce = [0x77u8; 32];
        let data = b"pos";
        let proof = crate::compute_pos_proof(&cid, &nonce, data);
        let mut receipt = ProofOfStorageReceipt {
            operator_id: "op-alpha".into(),
            cid_hex: hex::encode(cid),
            nonce_hex: hex::encode(nonce),
            proof_hex: hex::encode(proof),
            signature_hex: String::new(),
            size_bytes: data.len() as u64,
        };
        receipt.sign_hybrid(&key).unwrap();
        assert!(receipt.verify_with_key_hex(&pk_hex, &proof).is_ok());
        assert!(receipt
            .verify_with_operator_keys(&ed_hex, &pk_hex, &proof)
            .is_ok());
        assert!(receipt
            .verify_with_operator_keys(&ed_hex, "", &proof)
            .is_err());
        let mut tampered = receipt.clone();
        tampered.size_bytes += 1;
        assert!(tampered.verify_with_key_hex(&pk_hex, &proof).is_err());
    }
}
