use serde::{Deserialize, Serialize};

use crate::canonical::{compute_digest, to_canonical_cbor};
use crate::error::FormatError;
use ciphervault_crypto::pq::{
    HybridSigningKey, HybridVerificationKey, SIG_PUBLIC_KEY_LEN, SIG_PUBLIC_KEY_MAGIC,
};
use ciphervault_crypto::signatures::{sign_with_domain, verify_with_domain};
use ciphervault_crypto::{HardwareSecurityModule, HsmSlot};
use ed25519_dalek::SigningKey;

pub const PROTOCOL_VERSION: u32 = 1;
/// PQ suite version for genesis, device certificates and epoch envelopes.
/// Snapshot/Head record PQ signing is staged separately; see ADR-015.
pub const PROTOCOL_VERSION_PQ: u32 = 2;
/// Independently versioned chunk-wire encryption/addressing protocol.
pub const CHUNK_WIRE_VERSION_V2: u32 = 2;
/// Head record version encoding explicit `authority_generation`.
pub const HEAD_RECORD_VERSION_V2: u32 = 2;
/// PQ-signed head record version (hybrid device signature).
pub const HEAD_RECORD_VERSION_PQ: u32 = 3;

/// Whether a record version belongs to the supported v1 or CV-PQ-1 suite.
pub fn protocol_version_supported(version: u32) -> bool {
    version == PROTOCOL_VERSION || version == PROTOCOL_VERSION_PQ
}

/// Cryptographic suite selected by the vault's genesis record.
///
/// A vault is `Pq1` iff its genesis record is version 2. The suite is inferred
/// from the encoded signing key (32 raw Ed25519 bytes vs a `CVSP` hybrid blob),
/// never from the record version alone: a record cannot choose its own suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// Legacy Ed25519 / X25519 records (genesis v1).
    Legacy,
    /// CV-PQ-1 hybrid Ed25519+ML-DSA-65 / X25519+ML-KEM-768 (genesis v2).
    Pq1,
}

impl Suite {
    pub fn from_genesis(genesis: &GenesisRecord) -> Result<Self, FormatError> {
        match genesis.version {
            PROTOCOL_VERSION => Ok(Self::Legacy),
            PROTOCOL_VERSION_PQ => Ok(Self::Pq1),
            other => Err(FormatError::MalformedRecord(format!(
                "Unsupported genesis version {other}"
            ))),
        }
    }

    /// Infers the suite from an encoded recovery or device signing key.
    ///
    /// Legacy keys are exactly 32 raw Ed25519 bytes; CV-PQ-1 keys are the
    /// fixed `CVSP` hybrid encoding. Anything else fails closed.
    pub fn from_recovery_key(encoded: &[u8]) -> Result<Self, FormatError> {
        if encoded.len() == 32 {
            return Ok(Self::Legacy);
        }
        if encoded.len() == SIG_PUBLIC_KEY_LEN && encoded.starts_with(SIG_PUBLIC_KEY_MAGIC) {
            return Ok(Self::Pq1);
        }
        Err(FormatError::MalformedRecord(
            "signing key is neither 32 raw bytes nor a CVSP hybrid blob".into(),
        ))
    }

    pub fn is_pq(self) -> bool {
        matches!(self, Self::Pq1)
    }

    /// Version used by genesis, certificate, envelope and snapshot records.
    pub fn record_version(self) -> u32 {
        match self {
            Self::Legacy => PROTOCOL_VERSION,
            Self::Pq1 => PROTOCOL_VERSION_PQ,
        }
    }

    pub fn accepts_genesis(self, version: u32) -> bool {
        version == self.record_version()
    }

    pub fn accepts_certificate(self, version: u32) -> bool {
        version == self.record_version()
    }

    pub fn accepts_snapshot(self, version: u32) -> bool {
        version == self.record_version()
    }

    pub fn accepts_envelope(self, version: u32) -> bool {
        version == self.record_version()
    }

    /// Compaction commitments use the same suite version as genesis records.
    pub fn accepts_compacted(self, version: u32) -> bool {
        version == self.record_version()
    }

    /// Expiry commitments and receipts use the suite's record version.
    pub fn accepts_expiry(self, version: u32) -> bool {
        version == self.record_version()
    }

    /// Legacy ciphertext inventories are signed by the recovery authority in
    /// the suite that owns the migrated vault.
    pub fn accepts_inventory(self, version: u32) -> bool {
        version == self.record_version()
    }

    /// Head records are independently versioned: a legacy vault uses v1 or v2,
    /// a CV-PQ-1 vault uses v3.
    pub fn accepts_head(self, version: u32) -> bool {
        match self {
            Self::Legacy => matches!(version, PROTOCOL_VERSION | HEAD_RECORD_VERSION_V2),
            Self::Pq1 => version == HEAD_RECORD_VERSION_PQ,
        }
    }
}

fn verify_record_signature(
    suite: Suite,
    authority_key: &[u8],
    context: &[u8],
    unsigned: &[u8],
    signature: &[u8],
) -> Result<(), FormatError> {
    match suite {
        Suite::Pq1 => {
            let key = HybridVerificationKey::from_bytes(authority_key)?;
            key.verify(context, unsigned, signature)
                .map_err(FormatError::CryptoError)
        }
        Suite::Legacy => {
            let authority: [u8; 32] = authority_key.try_into().map_err(|_| {
                FormatError::MalformedRecord("v1 authority key must be 32 bytes".into())
            })?;
            let sig: [u8; 64] = signature.try_into().map_err(|_| {
                FormatError::MalformedRecord("v1 signature must be 64 bytes".into())
            })?;
            verify_with_domain(&authority, context, unsigned, &sig)
                .map_err(FormatError::CryptoError)
        }
    }
}

/// Genesis record establishing a new vault.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GenesisRecord {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub recovery_signing_pk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub recovery_encryption_pk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub policy_digest: Vec<u8>,
    pub created_at_utc: u64,
    #[serde(with = "serde_bytes")]
    pub creation_nonce: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl GenesisRecord {
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    pub fn sign(&mut self, recovery_sk: &SigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper cannot produce a PQ genesis record".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        let sig = sign_with_domain(recovery_sk, b"genesis_record", &unsigned);
        self.signature = sig.to_vec();
        Ok(())
    }

    /// Signs a v2 genesis record with the hybrid recovery authority.
    pub fn sign_pq(&mut self, recovery_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires genesis v2".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        self.signature = recovery_key.sign(b"genesis_record", &unsigned)?;
        Ok(())
    }

    pub fn verify(&self) -> Result<(), FormatError> {
        let suite = Suite::from_recovery_key(&self.recovery_signing_pk)?;
        if !suite.accepts_genesis(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "genesis version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            &self.recovery_signing_pk,
            b"genesis_record",
            &unsigned,
            &self.signature,
        )
    }
}

/// Recovery-key-signed commitment that the listed records are the only ones
/// retained for this locator after compaction.
///
/// An operator rewrites its append-only log to exactly the listed records (in
/// their original order) plus this commitment. Recovery still finds the
/// retained genesis, certificates, heads and envelopes; older records are
/// intentionally dropped.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CompactedRecoveryLog {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    /// SHA-256 CIDs of the retained records, in log order.
    pub retained_record_cids: Vec<Vec<u8>>,
    pub created_at_utc: u64,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl CompactedRecoveryLog {
    const CONTEXT: &'static [u8] = b"compacted_recovery_log";

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    fn validate_body(&self) -> Result<(), FormatError> {
        if self.vault_id.len() != 32
            || self.retained_record_cids.is_empty()
            || self.retained_record_cids.iter().any(|cid| cid.len() != 32)
        {
            return Err(FormatError::MalformedRecord(
                "Invalid compaction commitment body".into(),
            ));
        }
        Ok(())
    }

    pub fn sign(&mut self, recovery_sk: &SigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper requires a v1 compaction commitment".into(),
            ));
        }
        self.validate_body()?;
        let unsigned = self.unsigned_bytes()?;
        self.signature = sign_with_domain(recovery_sk, Self::CONTEXT, &unsigned).to_vec();
        Ok(())
    }

    pub fn sign_pq(&mut self, recovery_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires a v2 compaction commitment".into(),
            ));
        }
        self.validate_body()?;
        let unsigned = self.unsigned_bytes()?;
        self.signature = recovery_key.sign(Self::CONTEXT, &unsigned)?;
        Ok(())
    }

    pub fn verify(&self, recovery_pk: &[u8]) -> Result<(), FormatError> {
        self.validate_body()?;
        let suite = Suite::from_recovery_key(recovery_pk)?;
        if !suite.accepts_compacted(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "compaction commitment version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            recovery_pk,
            Self::CONTEXT,
            &unsigned,
            &self.signature,
        )
    }
}

/// Recovery-authority-signed instruction to retire snapshots, their epoch
/// envelopes and their object ciphertext from every operator replica.
///
/// The commitment is self-authenticating: an operator verifies it against the
/// recovery authority registered in its log. `object_cids` is the complete
/// delete list; the client must already have removed objects shared with
/// retained snapshots.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ExpiryCommitment {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub locator: Vec<u8>,
    /// Snapshot record CIDs retired by this commitment (audit and active-head guard).
    pub snapshot_ids: Vec<Vec<u8>>,
    /// Epoch numbers retired by this commitment (audit; envelopes are named by CID).
    pub epochs: Vec<u64>,
    /// Recovery-log records (epoch envelopes) to remove, by record CID.
    pub envelope_cids: Vec<Vec<u8>>,
    /// Object-store CIDs to delete and tombstone.
    pub object_cids: Vec<Vec<u8>>,
    pub created_at_utc: u64,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl ExpiryCommitment {
    const CONTEXT: &'static [u8] = b"expiry_commitment";

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    fn validate_body(&self) -> Result<(), FormatError> {
        if self.vault_id.len() != 32 || self.locator.len() != 32 {
            return Err(FormatError::MalformedRecord(
                "Invalid expiry commitment identity".into(),
            ));
        }
        if self.snapshot_ids.is_empty()
            || self.snapshot_ids.iter().any(|cid| cid.len() != 32)
            || self
                .envelope_cids
                .iter()
                .chain(self.object_cids.iter())
                .any(|cid| cid.len() != 32)
        {
            return Err(FormatError::MalformedRecord(
                "Invalid expiry commitment CID".into(),
            ));
        }
        if self.envelope_cids.is_empty() && self.object_cids.is_empty() {
            return Err(FormatError::MalformedRecord(
                "Expiry commitment names no envelopes or objects".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for cid in self
            .snapshot_ids
            .iter()
            .chain(self.envelope_cids.iter())
            .chain(self.object_cids.iter())
        {
            if !seen.insert(cid.as_slice()) {
                return Err(FormatError::MalformedRecord(
                    "Expiry commitment repeats a CID".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn sign(&mut self, recovery_sk: &SigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper requires a v1 expiry commitment".into(),
            ));
        }
        self.validate_body()?;
        let unsigned = self.unsigned_bytes()?;
        self.signature = sign_with_domain(recovery_sk, Self::CONTEXT, &unsigned).to_vec();
        Ok(())
    }

    pub fn sign_pq(&mut self, recovery_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires a v2 expiry commitment".into(),
            ));
        }
        self.validate_body()?;
        let unsigned = self.unsigned_bytes()?;
        self.signature = recovery_key.sign(Self::CONTEXT, &unsigned)?;
        Ok(())
    }

    pub fn verify(&self, recovery_pk: &[u8]) -> Result<(), FormatError> {
        self.validate_body()?;
        let suite = Suite::from_recovery_key(recovery_pk)?;
        if !suite.accepts_expiry(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "expiry commitment version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            recovery_pk,
            Self::CONTEXT,
            &unsigned,
            &self.signature,
        )
    }
}

/// Recovery-authority-signed inventory of the legacy ciphertext that a
/// pre-migration vault exposed. `migrate pq` writes it before swapping the
/// database so a later expiry can name and retire the old HNDL-exposed
/// objects, manifests and epoch envelopes.
///
/// This is metadata, not secret material. Every CID is the canonical
/// 32-byte object/log identifier; the signature binds the whole inventory to
/// the recovery authority.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LegacyCiphertextInventory {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub locator: Vec<u8>,
    /// Bare legacy database backup filename, e.g. `vault.db.pre-pq.2026...`.
    pub source_backup: String,
    /// Legacy snapshot record CIDs.
    pub snapshot_ids: Vec<Vec<u8>>,
    /// Legacy epoch numbers.
    pub epochs: Vec<u64>,
    /// Recovery-log envelope record CIDs.
    pub envelope_cids: Vec<Vec<u8>>,
    /// Chunk/object CIDs referenced by the legacy manifests.
    pub object_cids: Vec<Vec<u8>>,
    /// Encrypted manifest CIDs from the legacy snapshot records.
    pub manifest_cids: Vec<Vec<u8>>,
    pub created_at_utc: u64,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl LegacyCiphertextInventory {
    const CONTEXT: &'static [u8] = b"legacy_ciphertext_inventory";

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    fn validate_body(&self) -> Result<(), FormatError> {
        if self.vault_id.len() != 32 || self.locator.len() != 32 {
            return Err(FormatError::MalformedRecord(
                "Invalid legacy inventory identity".into(),
            ));
        }
        if self.source_backup.is_empty()
            || self.source_backup.contains('/')
            || self.source_backup.contains('\\')
            || self.source_backup.contains("..")
        {
            return Err(FormatError::MalformedRecord(
                "Invalid legacy inventory backup name".into(),
            ));
        }
        if self.snapshot_ids.is_empty() {
            return Err(FormatError::MalformedRecord(
                "Legacy inventory names no snapshot records".into(),
            ));
        }
        if self
            .snapshot_ids
            .iter()
            .chain(self.envelope_cids.iter())
            .chain(self.object_cids.iter())
            .chain(self.manifest_cids.iter())
            .any(|cid| cid.len() != 32)
        {
            return Err(FormatError::MalformedRecord(
                "Invalid legacy inventory CID".into(),
            ));
        }
        let mut seen_epochs = std::collections::HashSet::new();
        if self.epochs.iter().any(|epoch| !seen_epochs.insert(*epoch)) {
            return Err(FormatError::MalformedRecord(
                "Legacy inventory repeats an epoch".into(),
            ));
        }
        Ok(())
    }

    pub fn sign_pq(&mut self, recovery_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires a v2 legacy inventory".into(),
            ));
        }
        self.validate_body()?;
        let unsigned = self.unsigned_bytes()?;
        self.signature = recovery_key.sign(Self::CONTEXT, &unsigned)?;
        Ok(())
    }

    pub fn verify(&self, recovery_pk: &[u8]) -> Result<(), FormatError> {
        self.validate_body()?;
        let suite = Suite::from_recovery_key(recovery_pk)?;
        if !suite.accepts_inventory(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "legacy inventory version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            recovery_pk,
            Self::CONTEXT,
            &unsigned,
            &self.signature,
        )
    }
}

/// Operator-signed receipt for one applied `ExpiryCommitment`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ExpiryReceipt {
    pub version: u32,
    /// Explicit signature suite. Absent on legacy receipts issued before the
    /// suite tag existed; new receipts set `PROTOCOL_VERSION_PQ` for CV-PQ-1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<u32>,
    pub operator_id: String,
    #[serde(with = "serde_bytes")]
    pub locator: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub commitment_cid: Vec<u8>,
    pub deleted_envelopes: Vec<Vec<u8>>,
    pub deleted_objects: Vec<Vec<u8>>,
    pub already_absent: Vec<Vec<u8>>,
    pub created_at_utc: u64,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl ExpiryReceipt {
    const CONTEXT: &'static [u8] = b"expiry_receipt";

    fn expected_suite(&self) -> Result<Suite, FormatError> {
        match (self.version, self.suite) {
            (PROTOCOL_VERSION, None | Some(PROTOCOL_VERSION)) => Ok(Suite::Legacy),
            (PROTOCOL_VERSION_PQ, Some(PROTOCOL_VERSION_PQ)) => Ok(Suite::Pq1),
            _ => Err(FormatError::MalformedRecord(format!(
                "expiry receipt version {} / suite {:?} is not a supported pair",
                self.version, self.suite
            ))),
        }
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, FormatError> {
        if self.locator.len() != 32 || self.commitment_cid.len() != 32 {
            return Err(FormatError::MalformedRecord(
                "Invalid expiry receipt identity".into(),
            ));
        }
        if self
            .deleted_envelopes
            .iter()
            .chain(self.deleted_objects.iter())
            .chain(self.already_absent.iter())
            .any(|cid| cid.len() != 32)
        {
            return Err(FormatError::MalformedRecord(
                "Invalid expiry receipt CID".into(),
            ));
        }
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    /// Signs a legacy Ed25519 receipt. PQ receipts must use [`Self::sign_pq`].
    pub fn sign(&mut self, operator_sk: &SigningKey) -> Result<(), FormatError> {
        if self.expected_suite()? != Suite::Legacy {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper requires a legacy expiry receipt".into(),
            ));
        }
        let unsigned = self.signing_bytes()?;
        self.signature = sign_with_domain(operator_sk, Self::CONTEXT, &unsigned).to_vec();
        Ok(())
    }

    /// Signs a CV-PQ-1 receipt with the operator's hybrid key.
    pub fn sign_pq(&mut self, operator_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires a v2 expiry receipt".into(),
            ));
        }
        if self.suite.is_some() && self.suite != Some(PROTOCOL_VERSION_PQ) {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper found a non-PQ receipt suite".into(),
            ));
        }
        self.suite = Some(PROTOCOL_VERSION_PQ);
        let unsigned = self.signing_bytes()?;
        self.signature = operator_key.sign(Self::CONTEXT, &unsigned)?;
        Ok(())
    }

    /// Verifies a legacy Ed25519 receipt. PQ receipts must use
    /// [`Self::verify_hybrid`].
    pub fn verify(&self, operator_pk: &[u8; 32]) -> Result<(), FormatError> {
        if self.expected_suite()? != Suite::Legacy {
            return Err(FormatError::MalformedRecord(
                "legacy verifier requires a legacy expiry receipt".into(),
            ));
        }
        let unsigned = self.signing_bytes()?;
        let signature = <[u8; 64]>::try_from(self.signature.as_slice()).map_err(|_| {
            FormatError::MalformedRecord("Invalid expiry receipt signature length".into())
        })?;
        verify_with_domain(operator_pk, Self::CONTEXT, &unsigned, &signature)
            .map_err(|_| FormatError::MalformedRecord("Invalid expiry receipt signature".into()))
    }

    /// Verifies a CV-PQ-1 receipt against the operator's advertised CVSP key.
    pub fn verify_hybrid(&self, operator_pk: &[u8]) -> Result<(), FormatError> {
        if self.expected_suite()? != Suite::Pq1 {
            return Err(FormatError::MalformedRecord(
                "hybrid verifier requires a PQ expiry receipt".into(),
            ));
        }
        let unsigned = self.signing_bytes()?;
        let key = HybridVerificationKey::from_bytes(operator_pk)?;
        key.verify(Self::CONTEXT, &unsigned, &self.signature)
            .map_err(FormatError::CryptoError)
    }

    /// Proves that a receipt covers exactly the targets named by `commitment`.
    /// Every requested envelope/object must be deleted or already absent, and
    /// the receipt may not name anything outside the commitment.
    pub fn verify_coverage(&self, commitment: &ExpiryCommitment) -> Result<(), FormatError> {
        if self.version != commitment.version {
            return Err(FormatError::MalformedRecord(
                "expiry receipt version does not match the commitment".into(),
            ));
        }
        commitment.validate_body()?;
        self.expected_suite()?;

        fn cid_set(
            items: &[Vec<u8>],
            label: &str,
        ) -> Result<std::collections::HashSet<[u8; 32]>, FormatError> {
            let mut set = std::collections::HashSet::new();
            for cid in items {
                let cid: [u8; 32] = cid.as_slice().try_into().map_err(|_| {
                    FormatError::MalformedRecord(format!(
                        "expiry receipt has a malformed {label} CID"
                    ))
                })?;
                if !set.insert(cid) {
                    return Err(FormatError::MalformedRecord(format!(
                        "expiry receipt repeats a {label} CID"
                    )));
                }
            }
            Ok(set)
        }

        let envelopes = cid_set(&commitment.envelope_cids, "requested envelope")?;
        let objects = cid_set(&commitment.object_cids, "requested object")?;
        let deleted_envelopes = cid_set(&self.deleted_envelopes, "deleted envelope")?;
        let deleted_objects = cid_set(&self.deleted_objects, "deleted object")?;
        let absent = cid_set(&self.already_absent, "already-absent")?;

        if deleted_envelopes.iter().any(|cid| !envelopes.contains(cid))
            || deleted_objects.iter().any(|cid| !objects.contains(cid))
            || absent
                .iter()
                .any(|cid| !envelopes.contains(cid) && !objects.contains(cid))
        {
            return Err(FormatError::MalformedRecord(
                "expiry receipt covers CIDs outside the commitment".into(),
            ));
        }
        if deleted_envelopes.iter().any(|cid| absent.contains(cid))
            || deleted_objects.iter().any(|cid| absent.contains(cid))
        {
            return Err(FormatError::MalformedRecord(
                "expiry receipt reports a CID as both deleted and absent".into(),
            ));
        }

        for cid in &envelopes {
            if !deleted_envelopes.contains(cid) && !absent.contains(cid) {
                return Err(FormatError::MalformedRecord(
                    "expiry receipt does not cover a requested envelope".into(),
                ));
            }
        }
        for cid in &objects {
            if !deleted_objects.contains(cid) && !absent.contains(cid) {
                return Err(FormatError::MalformedRecord(
                    "expiry receipt does not cover a requested object".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Device authorization certificate signed by the recovery authority.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DeviceCertificate {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub certificate_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub device_signing_pk: Vec<u8>,
    pub permissions: u32,
    pub authority_generation: u64,
    pub issued_at_utc: u64,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    pub fn sign(&mut self, recovery_sk: &SigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper cannot produce a PQ device certificate".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        let sig = sign_with_domain(recovery_sk, b"device_certificate", &unsigned);
        self.signature = sig.to_vec();
        Ok(())
    }

    /// Signs a v2 device certificate with the hybrid recovery authority.
    pub fn sign_pq(&mut self, recovery_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires a v2 device certificate".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        self.signature = recovery_key.sign(b"device_certificate", &unsigned)?;
        Ok(())
    }

    pub fn verify(&self, recovery_pk_bytes: &[u8]) -> Result<(), FormatError> {
        let suite = Suite::from_recovery_key(recovery_pk_bytes)?;
        if !suite.accepts_certificate(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "device certificate version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            recovery_pk_bytes,
            b"device_certificate",
            &unsigned,
            &self.signature,
        )
    }
}

/// Epoch envelope wrapping a VaultEpochKey to the recovery public key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EpochEnvelope {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    pub epoch: u64,
    #[serde(with = "serde_bytes")]
    pub recipient_fingerprint: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sealed_epoch_key: Vec<u8>,
    pub created_at_utc: u64,
    #[serde(with = "serde_bytes")]
    pub signer_device_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl EpochEnvelope {
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    pub fn sign(&mut self, device_sk: &SigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper cannot produce a PQ epoch envelope".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        let sig = sign_with_domain(device_sk, b"epoch_envelope", &unsigned);
        self.signature = sig.to_vec();
        Ok(())
    }

    /// Signs a v2 epoch envelope with the hybrid device authority.
    pub fn sign_pq(&mut self, device_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires an envelope v2".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        self.signature = device_key.sign(b"epoch_envelope", &unsigned)?;
        Ok(())
    }

    pub fn sign_with_hsm(
        &mut self,
        hsm: &dyn HardwareSecurityModule,
        slot: HsmSlot,
    ) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "hardware signing produces v1 envelopes only".into(),
            ));
        }
        self.signature = hsm
            .sign_message(slot, b"epoch_envelope", &self.unsigned_bytes()?)
            .map_err(FormatError::CryptoError)?
            .to_vec();
        Ok(())
    }

    pub fn verify(&self, device_pk_bytes: &[u8]) -> Result<(), FormatError> {
        let suite = Suite::from_recovery_key(device_pk_bytes)?;
        if !suite.accepts_envelope(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "epoch envelope version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            device_pk_bytes,
            b"epoch_envelope",
            &unsigned,
            &self.signature,
        )
    }
}

/// Chunk wire object stored on operators.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ChunkWireObject {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub file_version_id: Vec<u8>,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub declared_padded_length: u32,
    pub key_epoch: u64,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>, // nonce (24) + ciphertext + tag (16)
}

impl ChunkWireObject {
    /// Computes the AAD that must bind this chunk.
    ///
    /// The two variable-length fields (`vault_id`, `file_version_id`)
    /// are concatenated without length prefixes, which is unambiguous
    /// only because both are exactly 32 bytes in every valid object.
    /// Decryption enforces that (`vault_id` equality with the 32-byte
    /// vault id and `file_version_id.len() == 32`) before calling this;
    /// the debug assertions pin the invariant for producers.
    pub fn compute_aad(&self) -> Vec<u8> {
        debug_assert_eq!(self.vault_id.len(), 32, "chunk vault_id must be 32 bytes");
        debug_assert_eq!(
            self.file_version_id.len(),
            32,
            "chunk file_version_id must be 32 bytes"
        );
        let mut aad = Vec::new();
        aad.extend_from_slice(&self.version.to_le_bytes());
        aad.extend_from_slice(&self.vault_id);
        aad.extend_from_slice(&self.file_version_id);
        aad.extend_from_slice(&self.chunk_index.to_le_bytes());
        aad.extend_from_slice(&self.total_chunks.to_le_bytes());
        aad.extend_from_slice(&self.declared_padded_length.to_le_bytes());
        aad.extend_from_slice(&self.key_epoch.to_le_bytes());
        aad
    }

    /// Computes the content identifier (SHA-256 digest of wire representation).
    pub fn compute_cid(&self) -> Result<[u8; 32], FormatError> {
        let bytes = to_canonical_cbor(self)?;
        Ok(compute_digest(&bytes))
    }
}

/// Confidential file entry inside the encrypted manifest.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct ManifestFileEntry {
    #[serde(with = "serde_bytes")]
    pub file_id: Vec<u8>,
    pub relative_path: String,
    #[serde(with = "serde_bytes")]
    pub file_version_id: Vec<u8>,
    pub raw_length: u64,
    pub padded_length: u64,
    #[serde(with = "serde_bytes")]
    pub plaintext_sha256: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub file_version_key: Vec<u8>,
    pub chunk_cids: Vec<Vec<u8>>,
    pub is_deleted: bool,
}

impl Drop for ManifestFileEntry {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.file_version_key.zeroize();
    }
}

impl std::fmt::Debug for ManifestFileEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestFileEntry")
            .field("relative_path", &self.relative_path)
            .field("raw_length", &self.raw_length)
            .field("padded_length", &self.padded_length)
            .field("file_version_key", &"[REDACTED]")
            .field("chunk_cids", &self.chunk_cids)
            .field("is_deleted", &self.is_deleted)
            .finish()
    }
}

/// Snapshot manifest listing all files and chunk keys.
/// Encrypted under epoch-derived manifest key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SnapshotManifest {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    pub epoch: u64,
    #[serde(with = "serde_bytes")]
    pub snapshot_id: Vec<u8>,
    pub files: Vec<ManifestFileEntry>,
}

/// Snapshot record signing a snapshot state and pointing to the encrypted manifest CID.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SnapshotRecord {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub snapshot_id: Vec<u8>,
    pub parent_snapshot_ids: Vec<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    pub device_id: Vec<u8>,
    pub device_counter: u64,
    pub authority_generation: u64,
    pub epoch: u64,
    #[serde(with = "serde_bytes")]
    pub encrypted_manifest_cid: Vec<u8>,
    pub encrypted_manifest_len: u64,
    pub advisory_timestamp_utc: u64,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl SnapshotRecord {
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    pub fn sign(&mut self, device_sk: &SigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper cannot produce a PQ snapshot record".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        let sig = sign_with_domain(device_sk, b"snapshot_record", &unsigned);
        self.signature = sig.to_vec();
        Ok(())
    }

    /// Signs a v2 snapshot record with the hybrid device authority.
    pub fn sign_pq(&mut self, device_key: &HybridSigningKey) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires a v2 snapshot record".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        self.signature = device_key.sign(b"snapshot_record", &unsigned)?;
        Ok(())
    }

    pub fn sign_with_hsm(
        &mut self,
        hsm: &dyn HardwareSecurityModule,
        slot: HsmSlot,
    ) -> Result<(), FormatError> {
        if self.version != PROTOCOL_VERSION {
            return Err(FormatError::MalformedRecord(
                "hardware signing produces v1 snapshot records only".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        let sig = hsm
            .sign_message(slot, b"snapshot_record", &unsigned)
            .map_err(FormatError::CryptoError)?;
        self.signature = sig.to_vec();
        Ok(())
    }

    pub fn verify(&self, device_pk_bytes: &[u8]) -> Result<(), FormatError> {
        let suite = Suite::from_recovery_key(device_pk_bytes)?;
        if !suite.accepts_snapshot(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "snapshot record version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            device_pk_bytes,
            b"snapshot_record",
            &unsigned,
            &self.signature,
        )
    }

    pub fn compute_record_cid(&self) -> Result<[u8; 32], FormatError> {
        let bytes = to_canonical_cbor(self)?;
        Ok(compute_digest(&bytes))
    }
}

/// Recovery closure representing all objects needed for a full restore.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RecoveryClosure {
    #[serde(with = "serde_bytes")]
    pub snapshot_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub snapshot_record_cid: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub manifest_cid: Vec<u8>,
    pub envelope_ids: Vec<Vec<u8>>,
    pub chunk_cids: Vec<Vec<u8>>,
    pub total_bytes: u64,
}

impl RecoveryClosure {
    pub fn compute_base_closure_digest(&self) -> Result<[u8; 32], FormatError> {
        let bytes = to_canonical_cbor(self)?;
        Ok(compute_digest(&bytes))
    }
}

/// Persisted inventory of the exact objects and discovery records needed to recover a snapshot.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoverySet {
    pub closure: RecoveryClosure,
    pub locator: [u8; 32],
    pub records: Vec<Vec<u8>>,
}

/// Head record representing the latest signed snapshot branch pointer.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct HeadRecord {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub vault_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub snapshot_id: Vec<u8>,
    pub parent_snapshot_ids: Vec<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    pub closure_digest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub device_id: Vec<u8>,
    pub device_counter: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_generation: Option<u64>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl HeadRecord {
    pub fn validate_version_and_generation(&self) -> Result<(), FormatError> {
        match (self.version, self.authority_generation) {
            (PROTOCOL_VERSION, None) | (HEAD_RECORD_VERSION_V2, Some(_)) => Ok(()),
            (HEAD_RECORD_VERSION_PQ, Some(_)) => Ok(()),
            (PROTOCOL_VERSION, Some(_)) => Err(FormatError::MalformedRecord(
                "HeadRecord v1 cannot encode authority_generation".into(),
            )),
            (HEAD_RECORD_VERSION_V2 | HEAD_RECORD_VERSION_PQ, None) => {
                Err(FormatError::MalformedRecord(
                    "HeadRecord v2/v3 requires authority_generation".into(),
                ))
            }
            (other, _) => Err(FormatError::MalformedRecord(format!(
                "Unsupported HeadRecord version {other}"
            ))),
        }
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut unsigned = self.clone();
        unsigned.signature = Vec::new();
        to_canonical_cbor(&unsigned)
    }

    pub fn sign(&mut self, device_sk: &SigningKey) -> Result<(), FormatError> {
        self.validate_version_and_generation()?;
        if self.version == HEAD_RECORD_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "v1 signing helper cannot produce a PQ head record".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        let sig = sign_with_domain(device_sk, b"head_record", &unsigned);
        self.signature = sig.to_vec();
        Ok(())
    }

    /// Signs a PQ head record with the hybrid device authority.
    pub fn sign_pq(&mut self, device_key: &HybridSigningKey) -> Result<(), FormatError> {
        self.validate_version_and_generation()?;
        if self.version != HEAD_RECORD_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hybrid signing helper requires a v3 head record".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        self.signature = device_key.sign(b"head_record", &unsigned)?;
        Ok(())
    }

    pub fn sign_with_hsm(
        &mut self,
        hsm: &dyn HardwareSecurityModule,
        slot: HsmSlot,
    ) -> Result<(), FormatError> {
        self.validate_version_and_generation()?;
        if self.version == HEAD_RECORD_VERSION_PQ {
            return Err(FormatError::MalformedRecord(
                "hardware signing produces v1/v2 head records only".into(),
            ));
        }
        let unsigned = self.unsigned_bytes()?;
        let sig = hsm
            .sign_message(slot, b"head_record", &unsigned)
            .map_err(FormatError::CryptoError)?;
        self.signature = sig.to_vec();
        Ok(())
    }

    pub fn verify(&self, device_pk_bytes: &[u8]) -> Result<(), FormatError> {
        self.validate_version_and_generation()?;
        let suite = Suite::from_recovery_key(device_pk_bytes)?;
        if !suite.accepts_head(self.version) {
            return Err(FormatError::MalformedRecord(format!(
                "head record version {} does not match the {suite:?} suite",
                self.version
            )));
        }
        let unsigned = self.unsigned_bytes()?;
        verify_record_signature(
            suite,
            device_pk_bytes,
            b"head_record",
            &unsigned,
            &self.signature,
        )
    }
}

/// Evidence of an on-chain checkpoint commitment published to Arbitrum.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CheckpointEvidence {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub commitment: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub salt: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub head_record_cid: Vec<u8>,
    pub chain_id: u64,
    #[serde(with = "serde_bytes")]
    pub contract_address: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub tx_hash: Vec<u8>,
    pub block_number: u64,
    pub timestamp_utc: u64,
}

impl CheckpointEvidence {
    pub fn compute_commitment(salt: &[u8; 32], head_record_cid: &[u8; 32]) -> [u8; 32] {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"CIPHERVAULT-ANCHOR-V1");
        hasher.update(salt);
        hasher.update(head_record_cid);
        hasher.finalize().into()
    }

    pub fn new(
        salt: [u8; 32],
        head_record_cid: [u8; 32],
        chain_id: u64,
        contract_address: [u8; 20],
        tx_hash: [u8; 32],
        block_number: u64,
        timestamp_utc: u64,
    ) -> Self {
        let commitment = Self::compute_commitment(&salt, &head_record_cid);
        Self {
            version: PROTOCOL_VERSION,
            commitment: commitment.to_vec(),
            salt: salt.to_vec(),
            head_record_cid: head_record_cid.to_vec(),
            chain_id,
            contract_address: contract_address.to_vec(),
            tx_hash: tx_hash.to_vec(),
            block_number,
            timestamp_utc,
        }
    }

    pub fn verify_commitment(&self) -> bool {
        if self.salt.len() != 32 || self.head_record_cid.len() != 32 || self.commitment.len() != 32
        {
            return false;
        }
        let mut salt_arr = [0u8; 32];
        let mut head_arr = [0u8; 32];
        salt_arr.copy_from_slice(&self.salt);
        head_arr.copy_from_slice(&self.head_record_cid);
        let expected = Self::compute_commitment(&salt_arr, &head_arr);
        self.commitment == expected.as_slice()
    }
}

/// Placement update record documenting object audit and repair operations.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PlacementUpdate {
    pub version: u32,
    #[serde(with = "serde_bytes")]
    pub closure_digest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub object_cid: Vec<u8>,
    pub source_operator: String,
    pub target_operator: String,
    pub updated_at_utc: u64,
    pub verified_readback: bool,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}
