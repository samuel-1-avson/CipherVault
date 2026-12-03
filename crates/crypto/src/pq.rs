//! Hybrid post-quantum primitives for suite CV-PQ-1 (ADR-015).
//!
//! Key establishment is X25519 + ML-KEM-768 (FIPS 203); signatures are
//! Ed25519 + ML-DSA-65 (FIPS 204). Both halves must succeed. A break of
//! either primitive alone does not break the hybrid construction.
//!
//! Every container is fixed-layout, magic-tagged and versioned. Unknown
//! magic, version, suite, or length fails closed. This module deliberately
//! does not expose a "try either algorithm" path: v1 records use the legacy
//! functions in `sealed_box` / `signatures`, not these types.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa65, Seed as MlDsaSeed,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::kem::{Decapsulate, Key as KemKey, KeyExport as KemKeyExport};
use ml_kem::ml_kem_768::Ciphertext as MlKemCiphertext;
use ml_kem::{
    DecapsulationKey as MlKemDecapsulationKey, EncapsulationKey as MlKemEncapsulationKey, MlKem768,
    Seed as MlKemSeed, B32 as KemB32,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::aead::{KEY_SIZE, NONCE_SIZE};
use crate::error::CryptoError;

/// Version byte shared by every CV-PQ-1 container.
pub const PQ_WIRE_VERSION: u8 = 2;
/// Suite identifier reserved for X25519+ML-KEM-768 / Ed25519+ML-DSA-65.
pub const PQ_SUITE_HYBRID: u8 = 1;

pub const KEM_PUBLIC_KEY_MAGIC: &[u8; 4] = b"CVKP";
pub const SIG_PUBLIC_KEY_MAGIC: &[u8; 4] = b"CVSP";
pub const SIG_BLOB_MAGIC: &[u8; 4] = b"CVSG";

pub const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub const MLKEM768_SEED_LEN: usize = 64;
pub const MLDSA65_VERIFYING_KEY_LEN: usize = 1952;
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
pub const MLDSA65_SEED_LEN: usize = 32;

/// `"CVKP" || version || X25519 pk (32) || ML-KEM-768 ek (1184)`.
pub const KEM_PUBLIC_KEY_LEN: usize = 4 + 1 + 32 + MLKEM768_ENCAPSULATION_KEY_LEN;
/// `"CVSP" || version || Ed25519 pk (32) || ML-DSA-65 vk (1952)`.
pub const SIG_PUBLIC_KEY_LEN: usize = 4 + 1 + 32 + MLDSA65_VERIFYING_KEY_LEN;
/// `"CVSG" || version || Ed25519 sig (64) || ML-DSA-65 sig (3309)`.
pub const SIG_BLOB_LEN: usize = 4 + 1 + 64 + MLDSA65_SIGNATURE_LEN;

/// Header before the AEAD payload: version, suite, ephemeral X25519 pk, ML-KEM ciphertext.
pub const HYBRID_BOX_HEADER_LEN: usize = 2 + 32 + MLKEM768_CIPHERTEXT_LEN;
/// Minimum hybrid sealed-box length (header plus Poly1305 tag).
pub const HYBRID_BOX_OVERHEAD: usize = HYBRID_BOX_HEADER_LEN + 16;

const KEM_TRANSCRIPT_DOMAIN: &[u8] = b"CipherVault-HybridKEM-v1";
const KEM_DERIVE_INFO: &[u8] = b"CipherVault-HybridKEM-v1/key";
const KEM_AAD: &[u8] = b"CipherVault-HybridBox-v1";
const KEM_FINGERPRINT_INFO: &[u8] = b"CipherVault-HybridKEM-v1/fingerprint";
const SIG_PAYLOAD_DOMAIN: &[u8] = b"CipherVault-HybridSig-v1:";
const SIG_MLDSA_CONTEXT: &[u8] = b"CipherVault-HybridSig-v1";
const DEVICE_MLDSA_SEED_INFO: &[u8] = b"CipherVault-Device-MLDSA65-v1";

fn encoding_error(context: &str) -> CryptoError {
    CryptoError::PostQuantum(context.to_string())
}

fn validate_context(context: &[u8]) -> Result<(), CryptoError> {
    if context.is_empty() || context.contains(&b':') {
        return Err(CryptoError::SignatureVerificationFailed);
    }
    Ok(())
}

fn hybrid_transcript(
    ephemeral_pk: &[u8; 32],
    recipient_x25519: &[u8; 32],
    recipient_mlkem: &[u8],
    mlkem_ciphertext: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(KEM_TRANSCRIPT_DOMAIN);
    hasher.update(ephemeral_pk);
    hasher.update(recipient_x25519);
    hasher.update(Sha256::digest(recipient_mlkem));
    hasher.update(mlkem_ciphertext);
    hasher.finalize().into()
}

fn derive_kem_material(
    transcript: &[u8; 32],
    ikm: &[u8],
) -> Result<(Zeroizing<[u8; KEY_SIZE]>, [u8; NONCE_SIZE]), CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), ikm);
    let mut expanded = Zeroizing::new([0u8; KEY_SIZE + NONCE_SIZE]);
    hkdf.expand(KEM_DERIVE_INFO, expanded.as_mut())
        .map_err(|_| encoding_error("HKDF expand failed for hybrid KEM material"))?;
    let mut wrapping = Zeroizing::new([0u8; KEY_SIZE]);
    wrapping.copy_from_slice(&expanded[..KEY_SIZE]);
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&expanded[KEY_SIZE..]);
    Ok((wrapping, nonce))
}

/// Encoded hybrid KEM public key.
#[derive(Clone)]
pub struct HybridKemPublicKey {
    x25519: [u8; 32],
    mlkem: MlKemEncapsulationKey<MlKem768>,
    mlkem_bytes: Vec<u8>,
}

impl std::fmt::Debug for HybridKemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKemPublicKey")
            .field("x25519", &hex::encode(self.x25519))
            .field("mlkem_len", &self.mlkem_bytes.len())
            .finish()
    }
}

impl HybridKemPublicKey {
    /// Parses `"CVKP" || version || X25519 pk || ML-KEM-768 ek`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEM_PUBLIC_KEY_LEN {
            return Err(encoding_error("hybrid KEM public key has the wrong length"));
        }
        if &bytes[..4] != KEM_PUBLIC_KEY_MAGIC || bytes[4] != PQ_WIRE_VERSION {
            return Err(encoding_error(
                "hybrid KEM public key magic/version mismatch",
            ));
        }
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&bytes[5..37]);
        let mlkem_bytes = &bytes[37..];
        let encoded = KemKey::<MlKemEncapsulationKey<MlKem768>>::try_from(mlkem_bytes)
            .map_err(|_| encoding_error("ML-KEM-768 encapsulation key has the wrong length"))?;
        let mlkem = MlKemEncapsulationKey::<MlKem768>::new(&encoded)
            .map_err(|_| encoding_error("ML-KEM-768 encapsulation key rejected"))?;
        Ok(Self {
            x25519,
            mlkem,
            mlkem_bytes: mlkem_bytes.to_vec(),
        })
    }

    /// Serializes this key in the fixed CV-PQ-1 form.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEM_PUBLIC_KEY_LEN);
        out.extend_from_slice(KEM_PUBLIC_KEY_MAGIC);
        out.push(PQ_WIRE_VERSION);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.mlkem_bytes);
        out
    }

    /// 32-byte fingerprint binding both halves.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(KEM_FINGERPRINT_INFO);
        hasher.update(self.x25519);
        hasher.update(&self.mlkem_bytes);
        hasher.finalize().into()
    }

    pub fn x25519_bytes(&self) -> &[u8; 32] {
        &self.x25519
    }
}

/// Hybrid decapsulation key: an X25519 static secret and an ML-KEM-768 seed.
pub struct HybridKemSecretKey {
    x25519: X25519StaticSecret,
    mlkem: MlKemDecapsulationKey<MlKem768>,
}

impl std::fmt::Debug for HybridKemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridKemSecretKey([REDACTED])")
    }
}

impl HybridKemSecretKey {
    /// Builds the key from a 32-byte X25519 seed and a 64-byte ML-KEM seed.
    pub fn from_seeds(x25519_seed: [u8; 32], mlkem_seed: [u8; MLKEM768_SEED_LEN]) -> Self {
        Self {
            x25519: X25519StaticSecret::from(x25519_seed),
            mlkem: MlKemDecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(mlkem_seed)),
        }
    }

    /// Builds the public half plus its fixed encoding.
    pub fn public_key(&self) -> HybridKemPublicKey {
        let x25519 = X25519PublicKey::from(&self.x25519);
        let mlkem = self.mlkem.encapsulation_key();
        let mlkem_bytes = mlkem.to_bytes();
        HybridKemPublicKey {
            x25519: x25519.to_bytes(),
            mlkem: mlkem.clone(),
            mlkem_bytes: mlkem_bytes.to_vec(),
        }
    }

    pub fn to_public_bytes(&self) -> Vec<u8> {
        self.public_key().to_bytes()
    }
}

/// One-shot hybrid encryption to a CV-PQ-1 recipient key.
///
/// Output: `version || suite || ephemeral X25519 pk || ML-KEM ct || AEAD ct`.
pub fn seal_hybrid(
    recipient: &HybridKemPublicKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut ephemeral_seed = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(ephemeral_seed.as_mut());
    let ephemeral_holder = X25519StaticSecret::from(*ephemeral_seed);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_holder);

    let recipient_x = X25519PublicKey::from(recipient.x25519);
    let shared_point = ephemeral_holder.diffie_hellman(&recipient_x);
    if !shared_point.was_contributory() {
        return Err(CryptoError::NonContributoryKeyAgreement);
    }

    let mut encapsulation_seed = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(encapsulation_seed.as_mut());
    let (mlkem_ciphertext, mlkem_shared) = recipient
        .mlkem
        .encapsulate_deterministic(&KemB32::from(*encapsulation_seed));
    let mlkem_shared = Zeroizing::new(mlkem_shared);
    let mlkem_ciphertext_bytes: &[u8] = &mlkem_ciphertext;

    let transcript = hybrid_transcript(
        &ephemeral_public.to_bytes(),
        &recipient.x25519,
        &recipient.mlkem_bytes,
        mlkem_ciphertext_bytes,
    );

    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(shared_point.as_bytes());
    ikm.extend_from_slice(&mlkem_shared);
    let (wrapping, nonce) = derive_kem_material(&transcript, ikm.as_slice())?;

    let cipher = XChaCha20Poly1305::new_from_slice(wrapping.as_ref()).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: KEY_SIZE,
        }
    })?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: KEM_AAD,
            },
        )
        .map_err(|_| CryptoError::AuthTagVerificationFailed)?;

    let mut out = Vec::with_capacity(HYBRID_BOX_HEADER_LEN + ciphertext.len());
    out.push(PQ_WIRE_VERSION);
    out.push(PQ_SUITE_HYBRID);
    out.extend_from_slice(&ephemeral_public.to_bytes());
    out.extend_from_slice(mlkem_ciphertext_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens a CV-PQ-1 hybrid box. Every parse or authentication failure is
/// reported as `AuthTagVerificationFailed` to avoid an oracle.
pub fn open_hybrid(
    recipient: &HybridKemSecretKey,
    sealed_box: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if sealed_box.len() < HYBRID_BOX_OVERHEAD {
        return Err(CryptoError::SealedBoxPayloadTooShort {
            min_len: HYBRID_BOX_OVERHEAD,
        });
    }
    if sealed_box[0] != PQ_WIRE_VERSION || sealed_box[1] != PQ_SUITE_HYBRID {
        return Err(CryptoError::AuthTagVerificationFailed);
    }

    let mut ephemeral_bytes = [0u8; 32];
    ephemeral_bytes.copy_from_slice(&sealed_box[2..34]);
    let ephemeral_public = X25519PublicKey::from(ephemeral_bytes);

    let ciphertext_start = 2 + 32;
    let ciphertext_end = ciphertext_start + MLKEM768_CIPHERTEXT_LEN;
    let mlkem_ciphertext = MlKemCiphertext::try_from(&sealed_box[ciphertext_start..ciphertext_end])
        .map_err(|_| CryptoError::AuthTagVerificationFailed)?;
    let aead_payload = &sealed_box[ciphertext_end..];

    let shared_point = recipient.x25519.diffie_hellman(&ephemeral_public);
    if !shared_point.was_contributory() {
        return Err(CryptoError::NonContributoryKeyAgreement);
    }
    let mlkem_shared = Zeroizing::new(recipient.mlkem.decapsulate(&mlkem_ciphertext));

    let recipient_public = recipient.public_key();
    let transcript = hybrid_transcript(
        &ephemeral_public.to_bytes(),
        &recipient_public.x25519,
        &recipient_public.mlkem_bytes,
        &sealed_box[ciphertext_start..ciphertext_end],
    );

    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(shared_point.as_bytes());
    ikm.extend_from_slice(&mlkem_shared);
    let (wrapping, nonce) = derive_kem_material(&transcript, ikm.as_slice())?;

    let cipher = XChaCha20Poly1305::new_from_slice(wrapping.as_ref()).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: KEY_SIZE,
            actual: KEY_SIZE,
        }
    })?;
    cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: aead_payload,
                aad: KEM_AAD,
            },
        )
        .map_err(|_| CryptoError::AuthTagVerificationFailed)
}

/// Hybrid Ed25519 + ML-DSA-65 signing key.
pub struct HybridSigningKey {
    ed25519: Ed25519SigningKey,
    ml_dsa: MlDsaSigningKey<MlDsa65>,
}

impl std::fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridSigningKey([REDACTED])")
    }
}

impl HybridSigningKey {
    /// Builds from an existing Ed25519 key and derives the ML-DSA seed from it.
    ///
    /// Phase-2 vaults use an independent random seed. This constructor exists
    /// only to backfill a Phase-1 vault whose certificate already commits to
    /// the derived ML-DSA half; new vaults must use [`Self::from_seeds`].
    pub fn from_ed25519(ed25519: Ed25519SigningKey) -> Self {
        let seed = Zeroizing::new(derive_device_ml_dsa_seed(&ed25519.to_bytes()));
        let ml_dsa = MlDsaSigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(*seed));
        Self { ed25519, ml_dsa }
    }

    /// Builds from explicit Ed25519 and ML-DSA seeds.
    pub fn from_seeds(ed25519_seed: [u8; 32], ml_dsa_seed: [u8; MLDSA65_SEED_LEN]) -> Self {
        Self {
            ed25519: Ed25519SigningKey::from_bytes(&ed25519_seed),
            ml_dsa: MlDsaSigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(ml_dsa_seed)),
        }
    }

    /// Borrows the Ed25519 half (for legacy records that still use it).
    pub fn ed25519(&self) -> &Ed25519SigningKey {
        &self.ed25519
    }

    pub fn verifying_key(&self) -> HybridVerificationKey {
        HybridVerificationKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa: self.ml_dsa.verifying_key(),
        }
    }

    pub fn to_verifying_bytes(&self) -> Vec<u8> {
        self.verifying_key().to_bytes()
    }

    /// Signs `message` under `context` with both halves.
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        validate_context(context)?;
        let mut payload =
            Vec::with_capacity(SIG_PAYLOAD_DOMAIN.len() + context.len() + 1 + message.len());
        payload.extend_from_slice(SIG_PAYLOAD_DOMAIN);
        payload.extend_from_slice(context);
        payload.push(b':');
        payload.extend_from_slice(message);

        let ed25519_signature = self.ed25519.sign(&payload).to_bytes();
        let ml_dsa_signature = self
            .ml_dsa
            .expanded_key()
            .sign_deterministic(&payload, SIG_MLDSA_CONTEXT)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?
            .encode();

        let mut out = Vec::with_capacity(SIG_BLOB_LEN);
        out.extend_from_slice(SIG_BLOB_MAGIC);
        out.push(PQ_WIRE_VERSION);
        out.extend_from_slice(&ed25519_signature);
        out.extend_from_slice(&ml_dsa_signature);
        Ok(out)
    }
}

/// Hybrid Ed25519 + ML-DSA-65 verification key.
#[derive(Clone)]
pub struct HybridVerificationKey {
    ed25519: Ed25519VerifyingKey,
    ml_dsa: MlDsaVerifyingKey<MlDsa65>,
}

impl std::fmt::Debug for HybridVerificationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridVerificationKey")
            .field("ed25519", &hex::encode(self.ed25519.as_bytes()))
            .field("ml_dsa_len", &MLDSA65_VERIFYING_KEY_LEN)
            .finish()
    }
}

impl HybridVerificationKey {
    /// Parses `"CVSP" || version || Ed25519 pk || ML-DSA-65 vk`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SIG_PUBLIC_KEY_LEN {
            return Err(encoding_error(
                "hybrid signature public key has the wrong length",
            ));
        }
        if &bytes[..4] != SIG_PUBLIC_KEY_MAGIC || bytes[4] != PQ_WIRE_VERSION {
            return Err(encoding_error(
                "hybrid signature public key magic/version mismatch",
            ));
        }
        let mut ed25519_bytes = [0u8; 32];
        ed25519_bytes.copy_from_slice(&bytes[5..37]);
        let ed25519 = Ed25519VerifyingKey::from_bytes(&ed25519_bytes)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        if ed25519.is_weak() {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(&bytes[37..])
            .map_err(|_| encoding_error("ML-DSA-65 verifying key has the wrong length"))?;
        let ml_dsa = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded);
        Ok(Self { ed25519, ml_dsa })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIG_PUBLIC_KEY_LEN);
        out.extend_from_slice(SIG_PUBLIC_KEY_MAGIC);
        out.push(PQ_WIRE_VERSION);
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(self.ml_dsa.encode().as_slice());
        out
    }

    /// Verifies a hybrid signature. Both halves must verify.
    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature_blob: &[u8],
    ) -> Result<(), CryptoError> {
        validate_context(context)?;
        if signature_blob.len() != SIG_BLOB_LEN {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        if &signature_blob[..4] != SIG_BLOB_MAGIC || signature_blob[4] != PQ_WIRE_VERSION {
            return Err(CryptoError::SignatureVerificationFailed);
        }

        let mut payload =
            Vec::with_capacity(SIG_PAYLOAD_DOMAIN.len() + context.len() + 1 + message.len());
        payload.extend_from_slice(SIG_PAYLOAD_DOMAIN);
        payload.extend_from_slice(context);
        payload.push(b':');
        payload.extend_from_slice(message);

        let mut ed25519_bytes = [0u8; 64];
        ed25519_bytes.copy_from_slice(&signature_blob[5..69]);
        let ed25519_signature = Ed25519Signature::from_bytes(&ed25519_bytes);
        self.ed25519
            .verify_strict(&payload, &ed25519_signature)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;

        let encoded = EncodedSignature::<MlDsa65>::try_from(&signature_blob[69..])
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        let ml_dsa_signature = MlDsaSignature::<MlDsa65>::decode(&encoded)
            .ok_or(CryptoError::SignatureVerificationFailed)?;
        if !self
            .ml_dsa
            .verify_with_context(&payload, SIG_MLDSA_CONTEXT, &ml_dsa_signature)
        {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        Ok(())
    }
}

/// Extracts the Ed25519 half from a v1 raw key or a CV-PQ-1 `CVSP` blob.
///
/// Legacy records (snapshot v1/v2, head v1/v2, envelope v1) are signed by the
/// device's Ed25519 key even when its certificate carries a hybrid key.
pub fn verification_ed25519_half(encoded: &[u8]) -> Result<[u8; 32], CryptoError> {
    if encoded.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(encoded);
        return Ok(out);
    }
    if encoded.len() == SIG_PUBLIC_KEY_LEN && &encoded[..4] == SIG_PUBLIC_KEY_MAGIC {
        let mut out = [0u8; 32];
        out.copy_from_slice(&encoded[5..37]);
        return Ok(out);
    }
    Err(encoding_error(
        "device signing key is neither 32 raw bytes nor a CVSP hybrid blob",
    ))
}

/// Deterministically expands a 32-byte root value into the ML-DSA-65 seed.
pub fn derive_ml_dsa_seed(root: &[u8; 32]) -> [u8; MLDSA65_SEED_LEN] {
    let hkdf = Hkdf::<Sha256>::new(None, root);
    let mut seed = [0u8; MLDSA65_SEED_LEN];
    hkdf.expand(b"CipherVault-PQ-Recovery-v1/mldsa65-seed", &mut seed)
        .expect("HKDF-SHA256 expand of a 32-byte ML-DSA seed is within limits");
    seed
}

/// Derives the transitional device ML-DSA seed from an Ed25519 secret.
///
/// Phase-2 vaults store an independent random seed. This derivation exists
/// only to backfill vaults created by the Phase-1 build, whose certificate
/// already commits to this seed; it must not be used for new vaults.
pub fn derive_device_ml_dsa_seed(ed25519_seed: &[u8; 32]) -> [u8; MLDSA65_SEED_LEN] {
    let hkdf = Hkdf::<Sha256>::new(None, ed25519_seed);
    let mut seed = [0u8; MLDSA65_SEED_LEN];
    hkdf.expand(DEVICE_MLDSA_SEED_INFO, &mut seed)
        .expect("HKDF-SHA256 expand of a 32-byte device ML-DSA seed is within limits");
    seed
}

/// Deterministically expands a 32-byte root value into the ML-KEM-768 seed.
pub fn derive_ml_kem_seed(root: &[u8; 32]) -> [u8; MLKEM768_SEED_LEN] {
    let hkdf = Hkdf::<Sha256>::new(None, root);
    let mut seed = [0u8; MLKEM768_SEED_LEN];
    hkdf.expand(b"CipherVault-PQ-Recovery-v1/mlkem768-seed", &mut seed)
        .expect("HKDF-SHA256 expand of a 64-byte ML-KEM seed is within limits");
    seed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kem_pair() -> (HybridKemSecretKey, HybridKemPublicKey) {
        let mut x = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut x);
        let mut seed = [0u8; MLKEM768_SEED_LEN];
        rand::thread_rng().fill_bytes(&mut seed);
        let kem_holder = HybridKemSecretKey::from_seeds(x, seed);
        let public = kem_holder.public_key();
        (kem_holder, public)
    }

    fn sig_pair() -> HybridSigningKey {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        HybridSigningKey::from_seeds(seed, [0x5au8; MLDSA65_SEED_LEN])
    }

    #[test]
    fn hybrid_kem_roundtrip_binds_both_halves() {
        let (kem_holder, public) = kem_pair();
        let encoded = public.to_bytes();
        let decoded = HybridKemPublicKey::from_bytes(&encoded).unwrap();
        assert_eq!(encoded, kem_holder.to_public_bytes());

        let sealed = seal_hybrid(&decoded, b"epoch key material").unwrap();
        let opened = open_hybrid(&kem_holder, &sealed).unwrap();
        assert_eq!(opened, b"epoch key material");
        assert_eq!(
            sealed.len(),
            HYBRID_BOX_OVERHEAD + b"epoch key material".len()
        );

        // A different holder cannot open.
        let (other_holder, _) = kem_pair();
        assert!(open_hybrid(&other_holder, &sealed).is_err());

        // Tampering in every region fails.
        for index in [0usize, 1, 2, 40, 100, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[index] ^= 0x01;
            assert!(open_hybrid(&kem_holder, &tampered).is_err(), "byte {index}");
        }
    }

    #[test]
    fn hybrid_kem_rejects_malformed_keys_and_boxes() {
        let (_kem_holder, public) = kem_pair();
        let encoded = public.to_bytes();
        assert_eq!(encoded.len(), KEM_PUBLIC_KEY_LEN);

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xff;
        assert!(HybridKemPublicKey::from_bytes(&bad_magic).is_err());

        let mut bad_version = encoded.clone();
        bad_version[4] = 1;
        assert!(HybridKemPublicKey::from_bytes(&bad_version).is_err());

        assert!(HybridKemPublicKey::from_bytes(&encoded[..KEM_PUBLIC_KEY_LEN - 1]).is_err());
        assert!(open_hybrid(&kem_pair().0, &[0u8; 8]).is_err());
    }

    #[test]
    fn hybrid_signature_roundtrip_and_downgrade_rejected() {
        let signing = sig_pair();
        let verifying = signing.verifying_key();
        let encoded = verifying.to_bytes();
        let decoded = HybridVerificationKey::from_bytes(&encoded).unwrap();

        let signature = signing.sign(b"genesis_record", b"payload").unwrap();
        assert_eq!(signature.len(), SIG_BLOB_LEN);
        assert!(decoded
            .verify(b"genesis_record", b"payload", &signature)
            .is_ok());

        // Wrong domain, wrong message, and tampering fail.
        assert!(decoded
            .verify(b"device_certificate", b"payload", &signature)
            .is_err());
        assert!(decoded
            .verify(b"genesis_record", b"other", &signature)
            .is_err());
        let mut tampered = signature.clone();
        tampered[100] ^= 0x01;
        assert!(decoded
            .verify(b"genesis_record", b"payload", &tampered)
            .is_err());

        // An Ed25519-only 64-byte signature must not be accepted by a v2 key.
        assert!(decoded
            .verify(b"genesis_record", b"payload", &signature[5..69])
            .is_err());

        // The ML-DSA half alone must not be accepted either.
        assert!(decoded
            .verify(b"genesis_record", b"payload", &signature[69..])
            .is_err());
    }

    #[test]
    fn recovery_derivations_are_deterministic_and_domain_separated() {
        let root = [0x42u8; 32];
        assert_eq!(derive_ml_dsa_seed(&root), derive_ml_dsa_seed(&root));
        assert_eq!(derive_ml_kem_seed(&root), derive_ml_kem_seed(&root));
        assert_ne!(
            derive_ml_dsa_seed(&root)[..],
            derive_ml_kem_seed(&root)[..32]
        );
        assert_ne!(derive_ml_dsa_seed(&root), derive_ml_dsa_seed(&[0x43u8; 32]));
    }

    #[test]
    fn low_order_x25519_recipient_is_rejected() {
        let mut public_bytes = [0u8; KEM_PUBLIC_KEY_LEN];
        public_bytes[..4].copy_from_slice(KEM_PUBLIC_KEY_MAGIC);
        public_bytes[4] = PQ_WIRE_VERSION;
        // x25519 = all zero (low order); ML-KEM bytes are structurally valid.
        let (_kem_holder, valid) = kem_pair();
        public_bytes[37..].copy_from_slice(&valid.to_bytes()[37..]);
        let public = HybridKemPublicKey::from_bytes(&public_bytes).unwrap();
        assert!(matches!(
            seal_hybrid(&public, b"x"),
            Err(CryptoError::NonContributoryKeyAgreement)
        ));
    }

    #[test]
    fn context_must_be_prefix_free() {
        let signing = sig_pair();
        assert!(signing.sign(b"", b"m").is_err());
        assert!(signing.sign(b"a:b", b"m").is_err());
    }
}
