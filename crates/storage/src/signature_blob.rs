//! Algorithm-tagged signature blobs for operator-issued records.
//!
//! Legacy Ed25519 signatures are bare 128-character hex (or an optional
//! `cv1:` prefix). Hybrid Ed25519+ML-DSA-65 signatures use `cvpq1:` followed
//! by the hex CVSG blob and are verified against a CVSP public key. Old
//! records stay readable; new verifiers dispatch on the tag rather than
//! assuming a 64-byte Ed25519 signature.

use ciphervault_crypto::pq::HybridVerificationKey;

use crate::error::StorageError;

pub(crate) const ED25519_PREFIX: &str = "cv1:";
pub(crate) const HYBRID_PREFIX: &str = "cvpq1:";

fn invalid(message: impl Into<String>) -> StorageError {
    StorageError::ServerError {
        status: 400,
        message: message.into(),
    }
}

/// Encodes a legacy Ed25519 signature. Bare hex keeps old clients and old
/// records byte-compatible; `cv1:` is accepted on input when a future
/// producer wants an explicit tag.
pub(crate) fn encode_ed25519(signature: &[u8; 64]) -> String {
    hex::encode(signature)
}

/// Encodes a CVSG Ed25519+ML-DSA-65 signature.
pub(crate) fn encode_hybrid(signature: &[u8]) -> String {
    format!("{HYBRID_PREFIX}{}", hex::encode(signature))
}

/// Verifies a tagged or legacy signature blob against a hex public key.
///
/// `cvpq1:` requires a CVSP key and a CVSG signature; bare hex and `cv1:`
/// require a 32-byte Ed25519 key and a 64-byte signature. A key/suite mismatch
/// fails closed rather than falling back to the other algorithm.
pub(crate) fn verify_with_key_hex(
    blob: &str,
    key_hex: &str,
    domain: &[u8],
    message: &[u8],
) -> Result<(), StorageError> {
    if blob != blob.to_lowercase() {
        return Err(invalid("signature blob must be lowercase hex"));
    }
    if key_hex != key_hex.to_lowercase() {
        return Err(invalid("signing key must be lowercase hex"));
    }
    if let Some(rest) = blob.strip_prefix(HYBRID_PREFIX) {
        let signature = hex::decode(rest)
            .map_err(|e| invalid(format!("Invalid hex in hybrid signature: {e}")))?;
        let key_bytes = hex::decode(key_hex)
            .map_err(|e| invalid(format!("Invalid hex in hybrid signing key: {e}")))?;
        let key = HybridVerificationKey::from_bytes(&key_bytes)
            .map_err(|_| invalid("Hybrid signature requires a CVSP public key"))?;
        return key
            .verify(domain, message, &signature)
            .map_err(|_| invalid("Hybrid signature verification failed"));
    }

    let signature_hex = blob.strip_prefix(ED25519_PREFIX).unwrap_or(blob);
    let signature: [u8; 64] = hex::decode(signature_hex)
        .map_err(|e| invalid(format!("Invalid hex in signature: {e}")))?
        .try_into()
        .map_err(|_| invalid("Invalid signature length (expected 64 bytes)"))?;
    let key: [u8; 32] = hex::decode(key_hex)
        .map_err(|e| invalid(format!("Invalid hex in signing key: {e}")))?
        .try_into()
        .map_err(|_| invalid("Invalid signing key length (expected 32 bytes)"))?;
    ciphervault_crypto::signatures::verify_with_domain(&key, domain, message, &signature)
        .map_err(|_| invalid("Signature verification failed"))
}
