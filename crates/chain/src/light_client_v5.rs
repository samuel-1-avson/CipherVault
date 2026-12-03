//! Light-client verification for v5 headers.

use crate::consensus::ValidatorSetV5;
use crate::error::ChainError;
use crate::types::BlockHeaderV5;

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
    /// mismatches, unauthorized or duplicate signers, and non-median time.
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
        let next = ValidatorSetV5::new(keys)
            .map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        self.verify_header(header).map_err(|e| {
            ChainError::InvalidRotation(format!(
                "rotation at height {} is not certified by the current set: {e}",
                header.height
            ))
        })?;
        self.trusted = next;
        Ok(())
    }
}
