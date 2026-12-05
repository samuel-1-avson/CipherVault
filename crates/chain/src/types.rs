use ciphervault_crypto::pq::HybridVerificationKey;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ChainError;
use crate::merkle::{hash_leaf, InclusionProof};

/// Protocol version of the CipherChain ledger.
pub const PROTOCOL_VERSION: u16 = 4;

/// Block version carrying algorithm-tagged validator keys and CVSP
/// signatures. It is not activated by `PROTOCOL_VERSION` until the ledger
/// upgrade path is wired; v1-v4 remain the default.
pub const BLOCK_VERSION_V5: u16 = 5;

/// Domain separator for the v5 block vote payload.
pub const BLOCK_V5_SIGNING_DOMAIN: &[u8] = b"CIPHERVAULT_BLOCK_V5:";

/// Context string for CVSP validator signatures over a v5 header.
pub const BLOCK_V5_SIGNING_CONTEXT: &[u8] = b"ciphervault-chain-block-v5";

/// First block version whose validator signatures each cover the signer's
/// observed time (`BlockSignature::observed_ms`). For v4 the committed
/// `timestamp_ms` must equal the median of those signed samples, so any
/// verifier can recompute it. Versions 2 and 3 committed a median that no
/// signature covered (review CC-02). Version 5 instead requires every
/// signature to be at the block time itself (ADR-021).
pub const SIGNED_TIME_VERSION: u16 = 4;

/// Canonical Sovereign Chain numeric identifier.
pub const SOVEREIGN_CHAIN_ID_NUM: u64 = 777777;

/// Canonical Sovereign Chain string identifier.
pub const SOVEREIGN_CHAIN_ID_STR: &str = "ciphervault-sovereign-1";

/// Domain separator prefix for block signing bytes.
pub const BLOCK_SIGNING_DOMAIN: &[u8] = b"CIPHERVAULT_BLOCK_V1:";

/// Domain separator prefix for transaction signing bytes.
pub const TX_SIGNING_DOMAIN: &[u8] = b"CIPHERVAULT_TX_V1:";

/// Domain separator prefix for v5 transaction signing bytes. v5 transactions
/// must not verify under the v4 domain (and vice versa).
pub const TX_SIGNING_DOMAIN_V5: &[u8] = b"CIPHERVAULT_TX_V5:";

/// Maximum skew between a proposal's suggested timestamp and a voter's
/// local clock for the voter to endorse it. Bounds how far a Byzantine
/// proposer can drag the pre-quorum suggestion. For v2-v4 the committed
/// median is robust to f < quorum/3 liars on its own; for v5 the proposer's
/// time is committed as is, so this voter bound is the whole time check
/// (ADR-021 §3-4).
pub const MAX_PROPOSAL_CLOCK_SKEW_MS: u64 = 60_000;

/// Median of observed validator times (upper median, sorts in place).
/// With 2f+1 samples and at most f Byzantine voters, the result falls
/// inside the honest range — this is what v2+ blocks commit as
/// `header.timestamp_ms`. Only from v4 ([`SIGNED_TIME_VERSION`]) is each
/// sample signed, so only v1 (proposer-signed) and v4+ block times are
/// authenticated evidence; v2/v3 times are not. Panics on an empty slice (quorum assembly
/// always holds at least one sample: the proposer's suggestion).
pub fn median_timestamp_ms(times: &mut [u64]) -> u64 {
    times.sort_unstable();
    times[times.len() / 2]
}

/// Whether a voter should endorse a proposal's suggested timestamp given
/// its local clock: strict skew bound, no grace. Voters enforce this
/// before sealing a vote; the hub does not re-check (it has no clock
/// abstraction; for v2-v4 the quorum median is self-protecting). v5
/// operators apply their own late/ahead policy (ADR-021 §3-4).
pub fn proposal_time_acceptable(proposal_ms: u64, local_ms: u64) -> bool {
    proposal_ms.abs_diff(local_ms) <= MAX_PROPOSAL_CLOCK_SKEW_MS
}

/// Clamps a voter's observed time so the quorum median can never violate
/// chain monotonicity: no honest vote may predate the parent plus one
/// millisecond. Voters apply this when sealing a vote.
pub fn vote_observed_ms(local_now_ms: u64, parent_timestamp_ms: u64) -> u64 {
    local_now_ms.max(parent_timestamp_ms.saturating_add(1))
}

pub mod serde_hex_64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(&s).map_err(serde::de::Error::custom)?;
        if decoded.len() != 64 {
            return Err(serde::de::Error::custom("expected 64 bytes for signature"));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&decoded);
        Ok(arr)
    }
}

/// Prefix for the compact v5 binary-field JSON encoding.
///
/// Legacy v5 JSON encoded byte vectors as arrays of numbers (roughly three
/// bytes of JSON per byte, and much more with whitespace). The prefix makes
/// the encoding self-describing and lets a decoder reject a legacy array
/// instead of silently accepting a different wire form.
pub const V5_B64_PREFIX: &str = "cv5b64:";

/// Serde adapter for v5 key/signature byte vectors.
///
/// The encoding is canonical padded base64 with [`V5_B64_PREFIX`]. It is used
/// only by v5 types; v1-v4 JSON stays byte-for-byte unchanged.
pub mod serde_b64 {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = STANDARD.encode(bytes);
        serializer.serialize_str(&format!("{}{}", super::V5_B64_PREFIX, encoded))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        let payload = encoded.strip_prefix(super::V5_B64_PREFIX).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "expected {}<base64> for a v5 binary field",
                super::V5_B64_PREFIX
            ))
        })?;
        STANDARD.decode(payload).map_err(serde::de::Error::custom)
    }
}

/// Ed25519 validator signature endorsing a block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSignature {
    pub validator: [u8; 32],
    #[serde(with = "serde_hex_64")]
    pub signature: [u8; 64],
    /// Version 4+: the signer's observed wall-clock time, covered by
    /// `signature` (see [`BlockHeader::vote_bytes_v4`]). `None` for
    /// version 1-3 blocks, and omitted from their JSON so older block files
    /// and gossip envelopes serialize byte-for-byte as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_ms: Option<u64>,
}

/// Version 4+ time rule: the committed timestamp must equal the median of
/// the observed times carried by already-verified signatures. Callers pass
/// only samples from signatures they verified, so extra or forged entries
/// cannot move the median.
pub fn verify_signed_median(timestamp_ms: u64, observed: &mut [u64]) -> Result<(), ChainError> {
    if observed.is_empty() {
        return Err(ChainError::InvalidSignature(
            "no signed observed times to derive the block timestamp from".to_string(),
        ));
    }
    let median = median_timestamp_ms(observed);
    if median != timestamp_ms {
        return Err(ChainError::TimestampNotMedian {
            declared: timestamp_ms,
            median,
        });
    }
    Ok(())
}

/// Algorithm tag for a CVSP Ed25519+ML-DSA-65 validator key.
pub const VALIDATOR_KEY_CVSP: u8 = 0x02;

/// An algorithm-tagged validator key used by block version 5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorKey {
    /// `0x02` for CVSP Ed25519+ML-DSA-65.
    pub algorithm: u8,
    /// Encoded public key. CVSP keys are 1,989 bytes.
    #[serde(default, with = "serde_b64")]
    pub key: Vec<u8>,
}

impl ValidatorKey {
    /// A CVSP validator key, validated on construction.
    pub fn cvsp(key: Vec<u8>) -> Result<Self, ChainError> {
        if HybridVerificationKey::from_bytes(&key).is_err() {
            return Err(ChainError::InvalidGenesis(
                "invalid CVSP validator public key".to_string(),
            ));
        }
        Ok(Self {
            algorithm: VALIDATOR_KEY_CVSP,
            key,
        })
    }

    /// The validator identity: `SHA-256(algorithm tag || encoded key)`.
    pub fn id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([self.algorithm]);
        hasher.update(&self.key);
        let digest = hasher.finalize();
        let mut id = [0u8; 32];
        id.copy_from_slice(&digest);
        id
    }
}

/// A CVSP validator signature over a version-5 block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridBlockSignature {
    /// `ValidatorKey::id()` of the signer.
    pub validator: [u8; 32],
    /// CVSP signature blob (3,378 bytes for CV-PQ-1).
    #[serde(default, with = "serde_b64")]
    pub signature: Vec<u8>,
    /// The time the signer signed. v5 signatures must carry it, and since
    /// ADR-021 it must equal the header's `timestamp_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_ms: Option<u64>,
}

/// Version-5 block header: algorithm-tagged validator set and CVSP
/// signatures. It is a distinct type so v1-v4 headers, hashes and JSON stay
/// byte-for-byte unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeaderV5 {
    pub version: u16,
    pub chain_id: String,
    pub height: u64,
    pub prev_block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub tx_root: [u8; 32],
    pub timestamp_ms: u64,
    /// The proposer's `ValidatorKey::id()`.
    pub proposer: [u8; 32],
    /// Commitment to the active validator set.
    pub validator_set_hash: [u8; 32],
    /// Activation-only commitment to the imported v4 nonce table. `None`
    /// on genesis and ordinary post-activation blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_nonce_root: Option<[u8; 32]>,
    /// Rotation taking effect for the next height.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_validator_keys: Option<Vec<ValidatorKey>>,
    pub hybrid_signatures: Vec<HybridBlockSignature>,
}

/// Quorum evidence for a v5 block. The canonical block hash does not include
/// this vector; signatures are sorted by validator ID so the same set of
/// votes always produces the same certificate bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BlockCertificateV5 {
    pub signatures: Vec<HybridBlockSignature>,
}

impl BlockCertificateV5 {
    /// Builds a certificate in canonical validator-ID order.
    pub fn from_signatures(mut signatures: Vec<HybridBlockSignature>) -> Self {
        signatures.sort_by_key(|sig| sig.validator);
        Self { signatures }
    }

    /// Whether the signature vector is already in canonical order.
    pub fn is_canonical(&self) -> bool {
        self.signatures
            .windows(2)
            .all(|pair| pair[0].validator < pair[1].validator)
    }

    /// Signers in canonical order.
    pub fn validators(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.signatures.iter().map(|sig| sig.validator)
    }
}

impl BlockHeaderV5 {
    /// Canonical v5 vote payload: every header field except `timestamp_ms`,
    /// then the signed time. Under ADR-021 a counting signature's time is
    /// the header time, so the payload covers it either way.
    pub fn vote_bytes(&self, observed_ms: u64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256 + self.chain_id.len());
        buf.extend_from_slice(BLOCK_V5_SIGNING_DOMAIN);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&[0x00]);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.prev_block_hash);
        buf.extend_from_slice(&self.state_root);
        buf.extend_from_slice(&self.tx_root);
        buf.extend_from_slice(&self.proposer);
        buf.extend_from_slice(&self.validator_set_hash);
        match &self.activation_nonce_root {
            None => buf.push(0x00),
            Some(root) => {
                buf.push(0x01);
                buf.extend_from_slice(root);
            }
        }
        match &self.next_validator_keys {
            None => buf.push(0x00),
            Some(keys) => {
                buf.push(0x01);
                buf.extend_from_slice(&(keys.len() as u32).to_le_bytes());
                for key in keys {
                    buf.push(key.algorithm);
                    buf.extend_from_slice(&(key.key.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&key.key);
                }
            }
        }
        buf.extend_from_slice(b"OBSERVED_MS:");
        buf.extend_from_slice(&observed_ms.to_le_bytes());
        buf
    }

    /// The exact bytes a v5 signature must cover.
    pub fn payload_for_signature(&self, sig: &HybridBlockSignature) -> Result<Vec<u8>, ChainError> {
        let observed = sig.observed_ms.ok_or_else(|| {
            ChainError::InvalidSignature(format!(
                "version 5 signature from {} carries no observed time",
                hex::encode(sig.validator)
            ))
        })?;
        Ok(self.vote_bytes(observed))
    }

    /// Block identifier: the signed header fields and finalized timestamp.
    /// The quorum signature subset is deliberately excluded; it is carried
    /// separately in [`BlockCertificateV5`] and verified independently.
    pub fn block_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.vote_bytes(0));
        hasher.update(self.timestamp_ms.to_le_bytes());
        let digest = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&digest);
        hash
    }

    /// Deterministic, validator-sorted certificate for this header.
    pub fn certificate(&self) -> BlockCertificateV5 {
        BlockCertificateV5::from_signatures(self.hybrid_signatures.clone())
    }

    /// Version 5 always signs every timestamp sample.
    pub fn timestamp_is_signed(&self) -> bool {
        true
    }
}

/// A full version-5 block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherChainBlockV5 {
    pub header: BlockHeaderV5,
    pub transactions: Vec<CommitmentTx>,
}

/// Sovereign block header containing consensus state and Merkle roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u16,
    pub chain_id: String,
    pub height: u64,
    pub prev_block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub tx_root: [u8; 32],
    pub timestamp_ms: u64,
    pub proposer: [u8; 32],
    /// Validator-set rotation taking effect for the NEXT height (version 3+).
    /// `None` = no change. The rotation is quorum-certified by the CURRENT
    /// set's endorsements on this block, so replaying nodes converge on the
    /// same active set with no out-of-band coordination. `#[serde(default)]`
    /// keeps pre-rotation block files loading as `None`.
    #[serde(default)]
    pub next_validators: Option<Vec<[u8; 32]>>,
    pub signatures: Vec<BlockSignature>,
}

impl BlockHeader {
    /// Canonical signing payload for validator threshold signatures
    /// (excludes the signatures themselves) under the version-1 rule:
    /// packs `timestamp_ms` (proposer-stamped time). Kept verbatim so
    /// pre-median history keeps verifying; new code signs and verifies
    /// through [`Self::signing_payload`], which branches on
    /// `header.version`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128 + self.chain_id.len());
        buf.extend_from_slice(BLOCK_SIGNING_DOMAIN);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&[0x00]); // null separator
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.prev_block_hash);
        buf.extend_from_slice(&self.state_root);
        buf.extend_from_slice(&self.tx_root);
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&self.proposer);
        buf
    }

    /// Computes the unique cryptographic identifier (SHA-256 hash) of the block.
    ///
    /// Version 1 hashes the v1 signing payload plus signatures (timestamp
    /// committed inside the signed bytes). Version 2+ hashes the
    /// timestamp-free vote payload, then the finalized median timestamp,
    /// then the signatures, so the hash commits to the median time while the
    /// signatures stay valid across the median substitution. The hash alone
    /// does not authenticate that time: v2/v3 timestamps are unsigned, and
    /// only v4+ signs every median sample (see [`SIGNED_TIME_VERSION`]).
    pub fn block_hash(&self) -> [u8; 32] {
        let signing = self.signing_payload();
        let mut hasher = Sha256::new();
        hasher.update(&signing);
        if self.version >= 2 {
            hasher.update(self.timestamp_ms.to_le_bytes());
        }
        hasher.update((self.signatures.len() as u32).to_le_bytes());
        for sig in &self.signatures {
            hasher.update(sig.validator);
            hasher.update(sig.signature);
            if self.version >= SIGNED_TIME_VERSION {
                match sig.observed_ms {
                    Some(observed) => {
                        hasher.update([0x01]);
                        hasher.update(observed.to_le_bytes());
                    }
                    None => hasher.update([0x00]),
                }
            }
        }
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Version-2 signing payload: everything `signing_bytes` packs EXCEPT
    /// `timestamp_ms`. Validators endorse proposal content; each voter's
    /// observed time travels alongside in `VoteMsg` and the committed
    /// timestamp is the quorum median.
    pub fn vote_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128 + self.chain_id.len());
        buf.extend_from_slice(BLOCK_SIGNING_DOMAIN);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(self.chain_id.as_bytes());
        buf.extend_from_slice(&[0x00]); // null separator
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.prev_block_hash);
        buf.extend_from_slice(&self.state_root);
        buf.extend_from_slice(&self.tx_root);
        buf.extend_from_slice(&self.proposer);
        buf
    }

    /// Shared header content payload: version 3+ uses
    /// [`Self::vote_bytes_v3`], version 2 uses [`Self::vote_bytes`],
    /// version 1 uses [`Self::signing_bytes`]. Version 4+ signatures cover
    /// this plus the signer's observed time; verify them through
    /// [`Self::payload_for_signature`].
    pub fn signing_payload(&self) -> Vec<u8> {
        if self.version >= 3 {
            self.vote_bytes_v3()
        } else if self.version >= 2 {
            self.vote_bytes()
        } else {
            self.signing_bytes()
        }
    }

    /// Version-3 signing payload: [`Self::vote_bytes`] plus the rotation
    /// certificate (`0x00` = no rotation, else `0x01`, count, keys). Only
    /// v3 blocks hash this layout; older blocks keep verifying under
    /// their own rules.
    pub fn vote_bytes_v3(&self) -> Vec<u8> {
        let mut buf = self.vote_bytes();
        match &self.next_validators {
            None => buf.push(0x00),
            Some(keys) => {
                buf.push(0x01);
                buf.extend_from_slice(&(keys.len() as u32).to_le_bytes());
                for key in keys {
                    buf.extend_from_slice(key);
                }
            }
        }
        buf
    }

    /// Version-4 per-signer payload: [`Self::vote_bytes_v3`] plus the
    /// signer's observed time. Each validator signs its own sample, so the
    /// committed median is verifiable by anyone holding the certificate.
    /// The header version is inside `vote_bytes`, so a v3 signature can
    /// never be replayed as a v4 one.
    pub fn vote_bytes_v4(&self, observed_ms: u64) -> Vec<u8> {
        let mut buf = self.vote_bytes_v3();
        buf.extend_from_slice(b"OBSERVED_MS:");
        buf.extend_from_slice(&observed_ms.to_le_bytes());
        buf
    }

    /// The exact bytes `sig` must verify over. Version 4+ requires the
    /// signature to carry its observed time; older versions use the shared
    /// [`Self::signing_payload`].
    pub fn payload_for_signature(&self, sig: &BlockSignature) -> Result<Vec<u8>, ChainError> {
        if self.version >= SIGNED_TIME_VERSION {
            let observed = sig.observed_ms.ok_or_else(|| {
                ChainError::InvalidSignature(format!(
                    "version {} signature from {} carries no observed time",
                    self.version,
                    hex::encode(sig.validator)
                ))
            })?;
            Ok(self.vote_bytes_v4(observed))
        } else {
            Ok(self.signing_payload())
        }
    }

    /// Whether this header's timestamp is covered by validator signatures:
    /// version 1 signs it directly, version 4+ signs every median sample,
    /// versions 2 and 3 sign neither.
    pub fn timestamp_is_signed(&self) -> bool {
        self.version < 2 || self.version >= SIGNED_TIME_VERSION
    }
}

/// Salted cryptographic commitment transaction submitted by a vault client or operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentTx {
    /// 0/1 (or absent in pre-v1.0.31 JSON) = legacy: salt, head CID and
    /// vault id are on-chain in plaintext. 2 = private: `vault_id`
    /// carries a per-anchor pseudonym and `salt`/`head_cid` are zeroed;
    /// the preimage stays in local checkpoint evidence only.
    #[serde(default)]
    pub version: u8,
    pub vault_id: [u8; 32],
    pub salt: [u8; 32],
    pub head_cid: [u8; 32],
    pub commitment: [u8; 32],
    pub client_pubkey: [u8; 32],
    #[serde(with = "serde_hex_64")]
    pub signature: [u8; 64],
    pub nonce: u64,
    pub timestamp_ms: u64,
}

impl CommitmentTx {
    /// Computes the canonical salted commitment: SHA-256("CIPHERVAULT-ANCHOR-V1" || salt || head_cid).
    pub fn calculate_commitment(salt: &[u8; 32], head_cid: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"CIPHERVAULT-ANCHOR-V1");
        hasher.update(salt);
        hasher.update(head_cid);
        let result = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }

    /// Per-anchor vault pseudonym for private (v2) transactions:
    /// SHA-256("CIPHERVAULT-VAULT-PSEUDONYM-V1" || vault_id || salt).
    /// Unlinkable across anchors because the salt is per-head.
    pub fn vault_pseudonym(vault_id: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"CIPHERVAULT-VAULT-PSEUDONYM-V1");
        hasher.update(vault_id);
        hasher.update(salt);
        let result = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }

    /// Builds a private (v2) transaction: only the commitment, a
    /// per-anchor pseudonym, the client key, nonce and timestamp go
    /// on-chain. Salt and head CID stay in local checkpoint evidence;
    /// inclusion is proven against the commitment (see light client).
    pub fn new_private(
        vault_id: &[u8; 32],
        salt: &[u8; 32],
        head_cid: &[u8; 32],
        client_pubkey: [u8; 32],
        nonce: u64,
        timestamp_ms: u64,
    ) -> Self {
        Self {
            version: 2,
            vault_id: Self::vault_pseudonym(vault_id, salt),
            salt: [0u8; 32],
            head_cid: [0u8; 32],
            commitment: Self::calculate_commitment(salt, head_cid),
            client_pubkey,
            signature: [0u8; 64],
            nonce,
            timestamp_ms,
        }
    }

    /// Canonical serialization payload for v4 client signature verification.
    pub fn signing_bytes(&self, chain_id: &str) -> Vec<u8> {
        self.signing_bytes_with_domain(TX_SIGNING_DOMAIN, chain_id)
    }

    /// Canonical serialization payload for v5 client signature verification.
    /// The distinct domain prevents v4 transactions from replaying into v5.
    pub fn signing_bytes_v5(&self, chain_id: &str) -> Vec<u8> {
        self.signing_bytes_with_domain(TX_SIGNING_DOMAIN_V5, chain_id)
    }

    fn signing_bytes_with_domain(&self, domain: &[u8], chain_id: &str) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128 + chain_id.len());
        buf.extend_from_slice(domain);
        buf.extend_from_slice(chain_id.as_bytes());
        if self.version >= 2 {
            // Private form: salt/head are zeroed and must not be signed
            // as if they were the preimage; bind the version explicitly.
            buf.extend_from_slice(&[0x02]);
            buf.extend_from_slice(&self.vault_id);
            buf.extend_from_slice(&self.commitment);
            buf.extend_from_slice(&self.client_pubkey);
            buf.extend_from_slice(&self.nonce.to_le_bytes());
            buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
            return buf;
        }
        buf.extend_from_slice(&[0x00]);
        buf.extend_from_slice(&self.vault_id);
        buf.extend_from_slice(&self.salt);
        buf.extend_from_slice(&self.head_cid);
        buf.extend_from_slice(&self.commitment);
        buf.extend_from_slice(&self.client_pubkey);
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf
    }

    /// Computes the unique transaction leaf hash for the block's Merkle tree.
    pub fn tx_leaf_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        if self.version >= 2 {
            hasher.update([0x02]);
        }
        hasher.update(self.vault_id);
        hasher.update(self.commitment);
        hasher.update(self.client_pubkey);
        hasher.update(self.signature);
        hasher.update(self.nonce.to_le_bytes());
        let digest = hasher.finalize();
        hash_leaf(&digest)
    }

    /// Validates the internal commitment derivation and v4 Ed25519 client
    /// signature.
    pub fn verify_signature(&self, chain_id: &str) -> Result<(), ChainError> {
        self.verify_signature_with_domain(chain_id, TX_SIGNING_DOMAIN)
    }

    /// Validates the internal commitment derivation and v5 Ed25519 client
    /// signature. v4 signatures do not verify under this domain.
    pub fn verify_signature_v5(&self, chain_id: &str) -> Result<(), ChainError> {
        self.verify_signature_with_domain(chain_id, TX_SIGNING_DOMAIN_V5)
    }

    fn verify_signature_with_domain(
        &self,
        chain_id: &str,
        domain: &[u8],
    ) -> Result<(), ChainError> {
        if self.version > 2 {
            return Err(ChainError::InvalidSignature(format!(
                "unsupported commitment transaction version {}",
                self.version
            )));
        }
        // Private (v2) transactions keep the preimage off-chain and neither
        // sign nor hash `salt`/`head_cid`: anything but their canonical zero
        // value would be unauthenticated data riding on a valid transaction.
        if self.version == 2 && (self.salt != [0u8; 32] || self.head_cid != [0u8; 32]) {
            return Err(ChainError::InvalidSignature(
                "private transaction carries non-zero salt/head_cid fields".to_string(),
            ));
        }
        // Private (v2) transactions carry no preimage on-chain, so the
        // commitment cannot (and must not) be recomputed here; the
        // signature over the v2 signing bytes is the authenticity check.
        if self.version < 2 {
            let expected_commitment = Self::calculate_commitment(&self.salt, &self.head_cid);
            if expected_commitment != self.commitment {
                return Err(ChainError::CommitmentMismatch {
                    computed: hex::encode(expected_commitment),
                    declared: hex::encode(self.commitment),
                });
            }
        }

        let verifying_key = VerifyingKey::from_bytes(&self.client_pubkey)
            .map_err(|e| ChainError::InvalidSignature(format!("Invalid public key: {}", e)))?;
        let sig = Signature::from_bytes(&self.signature);

        let signing_payload = self.signing_bytes_with_domain(domain, chain_id);
        verifying_key
            .verify_strict(&signing_payload, &sig)
            .map_err(|e| ChainError::InvalidSignature(format!("Ed25519 signature failure: {}", e)))
    }

    /// Enforces strictly-increasing per-client nonces against the last committed
    /// nonce for this transaction's client key (replay protection).
    pub fn check_nonce(&self, last_committed_nonce: u64) -> Result<(), ChainError> {
        if self.nonce <= last_committed_nonce {
            return Err(ChainError::StaleNonce {
                pubkey: hex::encode(self.client_pubkey),
                nonce: self.nonce,
                last: last_committed_nonce,
            });
        }
        Ok(())
    }
}

/// Full sovereign block with header and transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherChainBlock {
    pub header: BlockHeader,
    pub transactions: Vec<CommitmentTx>,
}

/// Current [`AnchorProofResponse`] format: proofs carry the committed
/// transaction. Format 0 (field absent) is the original shape without it;
/// it still parses, but the light client refuses it with
/// [`ChainError::UnsupportedProofFormat`] instead of failing to deserialize.
pub const PROOF_FORMAT_VERSION: u16 = 1;

/// Light-client proof response verifying commitment inclusion in CipherChain.
///
/// `tx` is the committed transaction itself: the light client recomputes its
/// Merkle leaf, so the audit path is bound to the commitment being verified
/// (review CC-01). `timestamp_ms`, `head_cid` and `salt` are informational
/// copies; verifiers use the header's timestamp and their own preimage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorProofResponse {
    /// Proof format ([`PROOF_FORMAT_VERSION`]); 0 for legacy proofs.
    #[serde(default)]
    pub format_version: u16,
    pub chain_id: String,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub timestamp_ms: u64,
    pub commitment: [u8; 32],
    pub head_cid: [u8; 32],
    pub salt: [u8; 32],
    pub tx_index: usize,
    /// The committed transaction; absent in legacy (format 0) proofs.
    #[serde(default)]
    pub tx: Option<CommitmentTx>,
    pub tx_proof: InclusionProof,
    pub header: BlockHeader,
    pub validator_signatures_count: usize,
}

/// Version-5 anchor proof: the committed transaction and a CVSP-signed v5
/// header. Kept separate from [`AnchorProofResponse`] so v4 proof verifiers
/// never parse a v5 header as the wrong type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorProofResponseV5 {
    #[serde(default)]
    pub format_version: u16,
    pub chain_id: String,
    pub height: u64,
    pub block_hash: [u8; 32],
    pub timestamp_ms: u64,
    pub commitment: [u8; 32],
    pub head_cid: [u8; 32],
    pub salt: [u8; 32],
    pub tx_index: usize,
    #[serde(default)]
    pub tx: Option<CommitmentTx>,
    pub tx_proof: InclusionProof,
    pub header: BlockHeaderV5,
    pub validator_signatures_count: usize,
}
