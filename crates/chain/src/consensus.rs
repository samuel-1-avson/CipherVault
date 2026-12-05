use std::collections::HashSet;
use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use ciphervault_crypto::pq::{HybridSigningKey, HybridVerificationKey};
use sha2::{Digest, Sha256};

use crate::error::ChainError;
use crate::types::{
    verify_signed_median, BlockCertificateV5, BlockHeader, BlockHeaderV5, BlockSignature,
    CommitmentTx, HybridBlockSignature, ValidatorKey, BLOCK_V5_SIGNING_CONTEXT, BLOCK_VERSION_V5,
    SIGNED_TIME_VERSION, VALIDATOR_KEY_CVSP,
};

/// Set of registered fleet operators authorized to produce and endorse blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: Vec<[u8; 32]>,
}

impl ValidatorSet {
    /// Creates a new validator set from a list of Ed25519 public keys.
    pub fn new(validators: Vec<[u8; 32]>) -> Result<Self, ChainError> {
        if validators.is_empty() {
            return Err(ChainError::InvalidGenesis(
                "Validator set cannot be empty".to_string(),
            ));
        }

        // Ensure no duplicates
        let mut seen = HashSet::new();
        for v in &validators {
            if !seen.insert(*v) {
                return Err(ChainError::InvalidGenesis(format!(
                    "Duplicate validator public key: {}",
                    hex::encode(v)
                )));
            }
        }

        Ok(Self { validators })
    }

    /// Number of active validators in the set.
    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }

    /// Read-only slice of authorized validator public keys.
    pub fn validators(&self) -> &[[u8; 32]] {
        &self.validators
    }

    /// Checks if a public key belongs to this validator set.
    pub fn contains(&self, pubkey: &[u8; 32]) -> bool {
        self.validators.contains(pubkey)
    }

    /// Minimum number of valid signatures required to finalize a block (BFT quorum: ⌊2N/3⌋ + 1).
    pub fn quorum_threshold(&self) -> usize {
        let n = self.validators.len();
        if n <= 2 {
            n
        } else {
            (2 * n) / 3 + 1
        }
    }

    /// Verifies that the block header has gathered sufficient cryptographic quorum signatures from authorized validators.
    pub fn verify_header_signatures(&self, header: &BlockHeader) -> Result<(), ChainError> {
        // 1. Proposer must belong to the active validator set
        if !self.contains(&header.proposer) {
            return Err(ChainError::InvalidProposer(format!(
                "Proposer {} is not in active validator set",
                hex::encode(header.proposer)
            )));
        }

        // 2. Quorum count check
        let required_quorum = self.quorum_threshold();
        let actual_count = header.signatures.len();
        if actual_count < required_quorum {
            return Err(ChainError::InsufficientQuorum {
                required: required_quorum,
                actual: actual_count,
            });
        }

        // 3. Duplicate and authorization checks. Each signature verifies over
        // its own payload: version 4+ binds the signer's observed time.
        let mut seen = HashSet::new();
        let mut observed = Vec::with_capacity(header.signatures.len());

        for sig in &header.signatures {
            if !self.contains(&sig.validator) {
                return Err(ChainError::UnauthorizedValidator(hex::encode(
                    sig.validator,
                )));
            }

            if !seen.insert(sig.validator) {
                return Err(ChainError::DuplicateValidatorSignature(hex::encode(
                    sig.validator,
                )));
            }

            let verifying_key = VerifyingKey::from_bytes(&sig.validator).map_err(|e| {
                ChainError::InvalidSignature(format!("Invalid validator public key: {}", e))
            })?;
            let signature = Signature::from_bytes(&sig.signature);
            let payload = header.payload_for_signature(sig)?;

            verifying_key
                .verify_strict(&payload, &signature)
                .map_err(|e| {
                    ChainError::InvalidSignature(format!(
                        "Validator {} signature verification failed: {}",
                        hex::encode(sig.validator),
                        e
                    ))
                })?;
            if let Some(t) = sig.observed_ms {
                observed.push(t);
            }
        }

        // 4. Version 4+: the committed time is the median of the signed
        // samples, so no assembler or later holder can rewrite it.
        if header.version >= SIGNED_TIME_VERSION {
            verify_signed_median(header.timestamp_ms, &mut observed)?;
        }

        Ok(())
    }

    /// Verifies a pre-quorum proposal: the proposer must belong to the set and
    /// at least one header signature must be a valid endorsement from them.
    /// Unlike [`Self::verify_header_signatures`], no quorum count is required.
    pub fn verify_proposer_signature(&self, header: &BlockHeader) -> Result<(), ChainError> {
        if !self.contains(&header.proposer) {
            return Err(ChainError::InvalidProposer(format!(
                "Proposer {} is not in active validator set",
                hex::encode(header.proposer)
            )));
        }
        let verifying_key = VerifyingKey::from_bytes(&header.proposer).map_err(|e| {
            ChainError::InvalidSignature(format!("Invalid proposer public key: {e}"))
        })?;
        let mut saw_proposer_sig = false;
        for sig in &header.signatures {
            if sig.validator != header.proposer {
                continue;
            }
            saw_proposer_sig = true;
            // Version 4+: before votes arrive, the proposal's timestamp is
            // the proposer's own signed sample.
            if header.version >= SIGNED_TIME_VERSION && sig.observed_ms != Some(header.timestamp_ms)
            {
                continue;
            }
            let Ok(payload) = header.payload_for_signature(sig) else {
                continue;
            };
            let signature = Signature::from_bytes(&sig.signature);
            if verifying_key.verify_strict(&payload, &signature).is_ok() {
                return Ok(());
            }
        }
        if saw_proposer_sig {
            return Err(ChainError::InvalidSignature(format!(
                "Proposer {} endorsement failed verification",
                hex::encode(header.proposer)
            )));
        }
        Err(ChainError::InvalidProposer(format!(
            "Proposal carries no endorsement from proposer {}",
            hex::encode(header.proposer)
        )))
    }
}

/// A version-5 validator set: algorithm-tagged CVSP keys, with identities
/// derived by [`ValidatorKey::id`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSetV5 {
    keys: Vec<ValidatorKey>,
    ids: Vec<[u8; 32]>,
}

impl ValidatorSetV5 {
    /// Creates a v5 validator set. Only CVSP keys are accepted for now; a
    /// mixed Ed25519/CVSP set needs an explicit transition rule.
    pub fn new(mut keys: Vec<ValidatorKey>) -> Result<Self, ChainError> {
        if keys.is_empty() {
            return Err(ChainError::InvalidGenesis(
                "Validator set cannot be empty".to_string(),
            ));
        }
        // Canonical order makes the set hash independent of the caller's
        // iteration order.
        keys.sort_by(|a, b| {
            a.algorithm
                .cmp(&b.algorithm)
                .then_with(|| a.key.cmp(&b.key))
        });
        let mut ids = Vec::with_capacity(keys.len());
        for key in &keys {
            if key.algorithm != VALIDATOR_KEY_CVSP {
                return Err(ChainError::InvalidGenesis(format!(
                    "unsupported validator key algorithm {:#04x}",
                    key.algorithm
                )));
            }
            HybridVerificationKey::from_bytes(&key.key).map_err(|e| {
                ChainError::InvalidGenesis(format!("invalid CVSP validator key: {e}"))
            })?;
            let id = key.id();
            if ids.contains(&id) {
                return Err(ChainError::InvalidGenesis(format!(
                    "duplicate validator id: {}",
                    hex::encode(id)
                )));
            }
            ids.push(id);
        }
        Ok(Self { keys, ids })
    }

    /// Number of active validators.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The algorithm-tagged keys, in canonical order.
    pub fn keys(&self) -> &[ValidatorKey] {
        &self.keys
    }

    /// Validator identities, in the same order as [`Self::keys`].
    pub fn ids(&self) -> &[[u8; 32]] {
        &self.ids
    }

    /// Whether `id` belongs to this set.
    pub fn contains_id(&self, id: &[u8; 32]) -> bool {
        self.ids.contains(id)
    }

    /// The key for `id`, if present.
    pub fn key_for_id(&self, id: &[u8; 32]) -> Option<&ValidatorKey> {
        self.keys.iter().find(|key| &key.id() == id)
    }

    /// `floor(2N/3) + 1`, matching the legacy set.
    pub fn quorum_threshold(&self) -> usize {
        let n = self.keys.len();
        if n <= 2 {
            n
        } else {
            (2 * n) / 3 + 1
        }
    }

    /// Commitment to the algorithm-tagged set, bound into every v5 header.
    pub fn set_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"CipherVault-ValidatorSet-v5");
        hasher.update((self.keys.len() as u32).to_le_bytes());
        for key in &self.keys {
            hasher.update([key.algorithm]);
            hasher.update((key.key.len() as u32).to_le_bytes());
            hasher.update(&key.key);
        }
        let digest = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&digest);
        hash
    }

    /// Verifies a fully assembled v5 header: set commitment, proposer,
    /// quorum, duplicate IDs, both signature halves, every signature at the
    /// block time (ADR-021) and a mandatory proposer endorsement.
    pub fn verify_header_signatures(&self, header: &BlockHeaderV5) -> Result<(), ChainError> {
        self.verify_signature_set(header, &header.hybrid_signatures)?;
        self.verify_proposer_signature(header)
    }

    /// Verifies a standalone quorum certificate against a header. The
    /// certificate is canonicalized by validator ID and must include the
    /// proposer's endorsement.
    pub fn verify_certificate(
        &self,
        header: &BlockHeaderV5,
        certificate: &BlockCertificateV5,
    ) -> Result<(), ChainError> {
        if !certificate.is_canonical() {
            return Err(ChainError::InvalidSignature(
                "quorum certificate signatures are not in validator order".to_string(),
            ));
        }
        self.verify_signature_set(header, &certificate.signatures)?;
        self.verify_proposer_signature_in(header, &certificate.signatures)
    }

    fn verify_signature_set(
        &self,
        header: &BlockHeaderV5,
        signatures: &[HybridBlockSignature],
    ) -> Result<(), ChainError> {
        if header.version != BLOCK_VERSION_V5 {
            return Err(ChainError::InvalidVersion {
                found: header.version,
                min: BLOCK_VERSION_V5,
                max: BLOCK_VERSION_V5,
            });
        }
        if header.validator_set_hash != self.set_hash() {
            return Err(ChainError::InvalidSignature(
                "validator set hash does not match the active set".to_string(),
            ));
        }
        if !self.contains_id(&header.proposer) {
            return Err(ChainError::InvalidProposer(format!(
                "proposer {} is not in the active validator set",
                hex::encode(header.proposer)
            )));
        }

        let required = self.quorum_threshold();
        if signatures.len() < required {
            return Err(ChainError::InsufficientQuorum {
                required,
                actual: signatures.len(),
            });
        }

        let mut seen = HashSet::new();
        for sig in signatures {
            if !self.contains_id(&sig.validator) {
                return Err(ChainError::UnauthorizedValidator(hex::encode(
                    sig.validator,
                )));
            }
            if !seen.insert(sig.validator) {
                return Err(ChainError::DuplicateValidatorSignature(hex::encode(
                    sig.validator,
                )));
            }
            check_signed_at_block_time(header, sig)?;
            let key = self
                .key_for_id(&sig.validator)
                .ok_or_else(|| ChainError::UnauthorizedValidator(hex::encode(sig.validator)))?;
            let verifying_key = HybridVerificationKey::from_bytes(&key.key).map_err(|e| {
                ChainError::InvalidSignature(format!("invalid CVSP validator key: {e}"))
            })?;
            let payload = header.payload_for_signature(sig)?;
            verifying_key
                .verify(BLOCK_V5_SIGNING_CONTEXT, &payload, &sig.signature)
                .map_err(|e| {
                    ChainError::InvalidSignature(format!(
                        "validator {} CVSP signature verification failed: {e}",
                        hex::encode(sig.validator)
                    ))
                })?;
        }
        Ok(())
    }

    /// Verifies a pre-quorum v5 proposal: the proposer must be in the set and
    /// have endorsed the header at the header's own time (ADR-021).
    pub fn verify_proposer_signature(&self, header: &BlockHeaderV5) -> Result<(), ChainError> {
        self.verify_proposer_signature_in(header, &header.hybrid_signatures)
    }

    fn verify_proposer_signature_in(
        &self,
        header: &BlockHeaderV5,
        signatures: &[HybridBlockSignature],
    ) -> Result<(), ChainError> {
        if !self.contains_id(&header.proposer) {
            return Err(ChainError::InvalidProposer(format!(
                "proposer {} is not in the active validator set",
                hex::encode(header.proposer)
            )));
        }
        let key = self
            .key_for_id(&header.proposer)
            .ok_or_else(|| ChainError::UnauthorizedValidator(hex::encode(header.proposer)))?;
        let verifying_key = HybridVerificationKey::from_bytes(&key.key)
            .map_err(|e| ChainError::InvalidSignature(format!("invalid CVSP proposer key: {e}")))?;
        let mut saw = false;
        let mut off_time = None;
        for sig in signatures {
            if sig.validator != header.proposer {
                continue;
            }
            saw = true;
            if let Err(e) = check_signed_at_block_time(header, sig) {
                off_time = Some(e);
                continue;
            }
            let Ok(payload) = header.payload_for_signature(sig) else {
                continue;
            };
            if verifying_key
                .verify(BLOCK_V5_SIGNING_CONTEXT, &payload, &sig.signature)
                .is_ok()
            {
                return Ok(());
            }
        }
        if let Some(e) = off_time {
            return Err(e);
        }
        if saw {
            return Err(ChainError::InvalidSignature(format!(
                "proposer {} endorsement failed verification",
                hex::encode(header.proposer)
            )));
        }
        Err(ChainError::InvalidProposer(format!(
            "proposal carries no endorsement from proposer {}",
            hex::encode(header.proposer)
        )))
    }
}

/// ADR-021: a v5 signature counts only at the block's own time, so any
/// quorum of valid signatures certifies the same header and block hash.
fn check_signed_at_block_time(
    header: &BlockHeaderV5,
    sig: &HybridBlockSignature,
) -> Result<(), ChainError> {
    match sig.observed_ms {
        None => Err(ChainError::InvalidSignature(format!(
            "version 5 signature from {} carries no observed time",
            hex::encode(sig.validator)
        ))),
        Some(signed) if signed != header.timestamp_ms => Err(ChainError::SignatureNotAtBlockTime {
            validator: hex::encode(sig.validator),
            signed,
            block: header.timestamp_ms,
        }),
        Some(_) => Ok(()),
    }
}

/// Cryptographic signing authority for version-5 blocks.
pub struct HybridConsensusSigner {
    signing_key: HybridSigningKey,
    public_key: Vec<u8>,
    id: [u8; 32],
}

impl HybridConsensusSigner {
    /// Generates a fresh independent Ed25519+ML-DSA-65 validator identity.
    pub fn generate() -> Self {
        Self::from_seeds(rand::random::<[u8; 32]>(), rand::random::<[u8; 32]>())
    }

    /// Builds from explicit Ed25519 and ML-DSA seeds.
    pub fn from_seeds(ed25519_seed: [u8; 32], ml_dsa_seed: [u8; 32]) -> Self {
        let signing_key = HybridSigningKey::from_seeds(ed25519_seed, ml_dsa_seed);
        let public_key = signing_key.to_verifying_bytes();
        let id = ValidatorKey {
            algorithm: VALIDATOR_KEY_CVSP,
            key: public_key.clone(),
        }
        .id();
        Self {
            signing_key,
            public_key,
            id,
        }
    }

    /// The encoded CVSP public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The validator identity (`SHA-256(tag || key)`).
    pub fn validator_id(&self) -> [u8; 32] {
        self.id
    }

    /// Signs an opaque gossip body with the CVSP key.
    pub fn sign_raw(&self, payload: &[u8]) -> Result<Vec<u8>, ChainError> {
        self.signing_key
            .sign(crate::sync_v5::SYNC_V5_CONTEXT, payload)
            .map_err(|e| ChainError::InvalidSignature(e.to_string()))
    }

    /// The algorithm-tagged key to put in a validator set.
    pub fn validator_key(&self) -> ValidatorKey {
        ValidatorKey {
            algorithm: VALIDATOR_KEY_CVSP,
            key: self.public_key.clone(),
        }
    }

    /// Signs a v5 header at the header's own timestamp.
    pub fn sign_header(&self, header: &BlockHeaderV5) -> Result<HybridBlockSignature, ChainError> {
        self.sign_header_at(header, header.timestamp_ms)
    }

    /// Signs a v5 header with this validator's observed time.
    pub fn sign_header_at(
        &self,
        header: &BlockHeaderV5,
        observed_ms: u64,
    ) -> Result<HybridBlockSignature, ChainError> {
        let signature = self
            .signing_key
            .sign(BLOCK_V5_SIGNING_CONTEXT, &header.vote_bytes(observed_ms))
            .map_err(|e| ChainError::InvalidSignature(e.to_string()))?;
        Ok(HybridBlockSignature {
            validator: self.id,
            signature,
            observed_ms: Some(observed_ms),
        })
    }
}

/// Cryptographic signing authority held by an Operator node.
pub struct ConsensusSigner {
    signing_key: SigningKey,
    public_key: [u8; 32],
}

impl ConsensusSigner {
    /// Generates a new random Ed25519 consensus signing identity.
    pub fn generate() -> Self {
        let signing_key = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let public_key = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            public_key,
        }
    }

    /// Loads a consensus signer from a 32-byte Ed25519 private seed.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            public_key,
        }
    }

    /// Loads a persistent consensus signer from a 32-byte seed file, generating
    /// and storing a fresh key (owner-only permissions on Unix) when absent.
    /// Corrupt (wrong-length) key files are rejected, never overwritten.
    pub fn load_or_create(path: &Path) -> Result<Self, ChainError> {
        if path.exists() {
            let seed = fs::read(path).map_err(|e| ChainError::Io(e.to_string()))?;
            if seed.len() != 32 {
                return Err(ChainError::InvalidGenesis(format!(
                    "Corrupt consensus key file {}: expected 32 bytes, found {}",
                    path.display(),
                    seed.len()
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&seed);
            return Ok(Self::from_bytes(&arr));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| ChainError::Io(e.to_string()))?;
        }
        let signer = Self::generate();
        Self::write_seed_file(path, &signer.signing_key.to_bytes())?;
        Ok(signer)
    }

    fn write_seed_file(path: &Path, seed: &[u8; 32]) -> Result<(), ChainError> {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| ChainError::Io(e.to_string()))?;
            file.write_all(seed)
                .map_err(|e| ChainError::Io(e.to_string()))?;
        }
        #[cfg(not(unix))]
        {
            // Windows: write then apply the owner-only DACL; fails
            // closed so a consensus seed never sits at default ACLs.
            fs::write(path, seed).map_err(|e| ChainError::Io(e.to_string()))?;
            ciphervault_file_lock::lock_secret_file(path)
                .map_err(|e| ChainError::Io(e.to_string()))?;
        }
        Ok(())
    }

    /// Returns the public key of the signer.
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// The 32-byte Ed25519 seed, for constructing a v5 signer whose ML-DSA
    /// half uses an independent persisted seed.
    pub fn seed_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Signs opaque bytes (gossip envelopes, challenges) with the device key.
    pub fn sign_raw(&self, payload: &[u8]) -> [u8; 64] {
        self.signing_key.sign(payload).to_bytes()
    }

    /// Endorses and cryptographically signs a block header. For version 4+
    /// headers the signer's observed time is the header's own timestamp
    /// (proposers, genesis members); voters reporting their own clock use
    /// [`Self::sign_header_at`].
    pub fn sign_header(&self, header: &BlockHeader) -> BlockSignature {
        self.sign_header_at(header, header.timestamp_ms)
    }

    /// Endorses a block header with this signer's observed time. Version 4+
    /// signs `observed_ms` into the endorsement; older versions ignore it
    /// and sign the shared header payload.
    pub fn sign_header_at(&self, header: &BlockHeader, observed_ms: u64) -> BlockSignature {
        if header.version >= SIGNED_TIME_VERSION {
            let signature = self.signing_key.sign(&header.vote_bytes_v4(observed_ms));
            BlockSignature {
                validator: self.public_key,
                signature: signature.to_bytes(),
                observed_ms: Some(observed_ms),
            }
        } else {
            let signature = self.signing_key.sign(&header.signing_payload());
            BlockSignature {
                validator: self.public_key,
                signature: signature.to_bytes(),
                observed_ms: None,
            }
        }
    }

    /// Signs a commitment transaction with the client's private key.
    pub fn sign_tx(&self, tx: &mut CommitmentTx, chain_id: &str) {
        tx.client_pubkey = self.public_key;
        let payload = tx.signing_bytes(chain_id);
        let signature = self.signing_key.sign(&payload);
        tx.signature = signature.to_bytes();
    }

    /// Signs a v5 commitment transaction with the client's private key.
    pub fn sign_tx_v5(&self, tx: &mut CommitmentTx, chain_id: &str) {
        tx.client_pubkey = self.public_key;
        let payload = tx.signing_bytes_v5(chain_id);
        let signature = self.signing_key.sign(&payload);
        tx.signature = signature.to_bytes();
    }
}

/// Verifies an opaque device-key signature (gossip envelope admission).
pub fn verify_raw_signature(
    pubkey: &[u8; 32],
    payload: &[u8],
    signature: &[u8; 64],
) -> Result<(), ChainError> {
    let verifying_key = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| ChainError::InvalidSignature(format!("Invalid validator key: {e}")))?;
    let signature = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(payload, &signature)
        .map_err(|e| ChainError::InvalidSignature(format!("Envelope signature failure: {e}")))
}
