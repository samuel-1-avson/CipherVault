//! Light-client verification for v5 headers.

use crate::consensus::ValidatorSetV5;
use crate::error::ChainError;
use crate::light_client::SovereignVerificationResult;
use crate::types::{AnchorProofResponseV5, BlockHeaderV5, CommitmentTx, PROOF_FORMAT_VERSION};

/// A v5 light client pinned to one chain and one CVSP validator set.
#[derive(Debug, Clone)]
pub struct SovereignLightClientV5 {
    chain_id: String,
    trusted: ValidatorSetV5,
}

impl SovereignLightClientV5 {
    /// Creates a client from the trusted v5 set.
    pub fn new(chain_id: &str, trusted: ValidatorSetV5) -> Self {
        Self {
            chain_id: chain_id.to_string(),
            trusted,
        }
    }

    /// The currently trusted set.
    pub fn trusted_set(&self) -> &ValidatorSetV5 {
        &self.trusted
    }

    /// Verifies a fully signed v5 header and returns the number of CVSP
    /// signatures that were checked. `ValidatorSetV5` rejects set-hash
    /// mismatches, unauthorized or duplicate signers, and signatures not at
    /// the block time (ADR-021).
    pub fn verify_header(&self, header: &BlockHeaderV5) -> Result<usize, ChainError> {
        if header.chain_id != self.chain_id {
            return Err(ChainError::InvalidGenesis(format!(
                "Chain ID mismatch: expected '{}', header carries '{}'",
                self.chain_id, header.chain_id
            )));
        }
        self.trusted.verify_header_signatures(header)?;
        self.trusted.verify_proposer_signature(header)?;
        Ok(header.hybrid_signatures.len())
    }

    /// Certifies `header` under the current set, then swaps to its
    /// quorum-certified `next_validator_keys`.
    pub fn advance_to_rotation(&mut self, header: &BlockHeaderV5) -> Result<(), ChainError> {
        let keys = header.next_validator_keys.clone().ok_or_else(|| {
            ChainError::InvalidRotation("header carries no v5 rotation".to_string())
        })?;
        let next =
            ValidatorSetV5::new(keys).map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        self.verify_header(header).map_err(|e| {
            ChainError::InvalidRotation(format!(
                "rotation at height {} is not certified by the current set: {e}",
                header.height
            ))
        })?;
        self.trusted = next;
        Ok(())
    }

    /// Verifies a v5 anchor proof: the commitment is recomputed from the
    /// caller's preimage, the carried transaction must hash to the proof's
    /// leaf at the stated index and resolve to the header's `tx_root`, and
    /// the v5 header must carry a CVSP quorum.
    pub fn verify_anchor(
        &self,
        expected_head_cid: &[u8; 32],
        expected_salt: &[u8; 32],
        proof: &AnchorProofResponseV5,
    ) -> Result<SovereignVerificationResult, ChainError> {
        if proof.format_version != PROOF_FORMAT_VERSION {
            return Err(ChainError::UnsupportedProofFormat {
                found: proof.format_version,
                expected: PROOF_FORMAT_VERSION,
            });
        }
        let Some(tx) = proof.tx.as_ref() else {
            return Err(ChainError::UnsupportedProofFormat {
                found: 0,
                expected: PROOF_FORMAT_VERSION,
            });
        };
        if proof.chain_id != self.chain_id {
            return Err(ChainError::InvalidGenesis(format!(
                "Chain ID mismatch: expected '{}', got '{}'",
                self.chain_id, proof.chain_id
            )));
        }
        let expected_commitment =
            CommitmentTx::calculate_commitment(expected_salt, expected_head_cid);
        if proof.commitment != expected_commitment {
            return Err(ChainError::CommitmentMismatch {
                computed: hex::encode(expected_commitment),
                declared: hex::encode(proof.commitment),
            });
        }
        if tx.commitment != expected_commitment {
            return Err(ChainError::CommitmentMismatch {
                computed: hex::encode(expected_commitment),
                declared: hex::encode(tx.commitment),
            });
        }
        if tx.version < 2 && (tx.salt != *expected_salt || tx.head_cid != *expected_head_cid) {
            return Err(ChainError::CommitmentMismatch {
                computed: hex::encode(expected_commitment),
                declared: hex::encode(CommitmentTx::calculate_commitment(&tx.salt, &tx.head_cid)),
            });
        }
        tx.verify_signature_v5(&self.chain_id)?;

        let computed_block_hash = proof.header.block_hash();
        if computed_block_hash != proof.block_hash {
            return Err(ChainError::InvalidPrevHash {
                expected: hex::encode(computed_block_hash),
                found: hex::encode(proof.block_hash),
            });
        }
        if proof.header.height != proof.height {
            return Err(ChainError::InvalidHeight {
                expected: proof.height,
                found: proof.header.height,
            });
        }
        if proof.timestamp_ms != proof.header.timestamp_ms {
            return Err(ChainError::InvalidInclusionProof(format!(
                "proof timestamp {} does not match the block header's {}",
                proof.timestamp_ms, proof.header.timestamp_ms
            )));
        }
        let leaf = tx.tx_leaf_hash();
        if proof.tx_proof.leaf_hash != leaf {
            return Err(ChainError::InvalidInclusionProof(
                "audit path leaf is not the carried transaction".to_string(),
            ));
        }
        if proof.tx_proof.leaf_index != proof.tx_index {
            return Err(ChainError::InvalidInclusionProof(format!(
                "audit path index {} does not match tx index {}",
                proof.tx_proof.leaf_index, proof.tx_index
            )));
        }
        if !proof.tx_proof.verify_bound(&proof.header.tx_root) {
            return Err(ChainError::InvalidInclusionProof(
                "Merkle audit path does not resolve to header tx_root at the stated position"
                    .to_string(),
            ));
        }

        let signatures_verified = self.verify_header(&proof.header)?;
        let quorum_required = self.trusted.quorum_threshold().max(1);
        Ok(SovereignVerificationResult {
            verified: true,
            chain_id: self.chain_id.clone(),
            height: proof.height,
            block_hash_hex: hex::encode(proof.block_hash),
            timestamp_ms: proof.header.timestamp_ms,
            timestamp_signed: true,
            commitment_hex: hex::encode(expected_commitment),
            head_cid_hex: hex::encode(expected_head_cid),
            proposer_hex: hex::encode(proof.header.proposer),
            signatures_verified,
            quorum_required,
            message: format!(
                "Anchor verified on v5 CipherChain (block #{}, {}/{} CVSP signatures)",
                proof.height, signatures_verified, quorum_required
            ),
        })
    }
}
