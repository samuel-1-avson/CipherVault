//! Version-5 chain gossip envelope: proposal, vote and certified-block
//! messages carrying CVSP validator identities and signatures.

use serde::{Deserialize, Serialize};

use crate::consensus::ValidatorSetV5;
use crate::error::ChainError;
use crate::types::{BlockHeaderV5, CipherChainBlockV5, HybridBlockSignature};
use ciphervault_crypto::pq::HybridVerificationKey;

/// Domain separator for v5 gossip envelope signatures.
pub const SYNC_V5_CONTEXT: &[u8] = b"ciphervault-chain-sync-v5";

/// Gossip topic for v5 envelopes.
pub const CHAIN_SYNC_V5_TOPIC: &str = "ciphervault/chain/5";

/// A v5 consensus message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainSyncMsgV5 {
    Proposal(ProposalMsgV5),
    Vote(VoteMsgV5),
    CertifiedBlock(CipherChainBlockV5),
}

impl ChainSyncMsgV5 {
    /// Chain ID carried by the message.
    pub fn chain_id(&self) -> &str {
        match self {
            ChainSyncMsgV5::Proposal(p) => &p.block.header.chain_id,
            ChainSyncMsgV5::Vote(v) => &v.chain_id,
            ChainSyncMsgV5::CertifiedBlock(b) => &b.header.chain_id,
        }
    }
}

/// A full v5 block proposal with the proposer's endorsement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalMsgV5 {
    pub block: CipherChainBlockV5,
}

/// A v5 header endorsement by one validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteMsgV5 {
    pub chain_id: String,
    pub header: BlockHeaderV5,
    pub observed_ms: u64,
    pub endorsement: HybridBlockSignature,
}

/// Signed v5 gossip envelope. The envelope signature covers the serialized
/// message under a domain separator and is verified against the validator's
/// CVSP key from the trusted set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainSyncEnvelopeV5 {
    /// `ValidatorKey::id()` of the sender.
    pub validator: [u8; 32],
    pub msg: ChainSyncMsgV5,
    /// CVSP signature over the domain-prefixed JSON body.
    pub signature: Vec<u8>,
}

impl ChainSyncEnvelopeV5 {
    /// Seals a v5 message with the sender's CVSP key.
    pub fn seal(
        signer: &crate::consensus::HybridConsensusSigner,
        msg: ChainSyncMsgV5,
    ) -> Result<Self, ChainError> {
        let signature = signer.sign_raw(&Self::body_bytes(&msg))?;
        Ok(Self {
            validator: signer.validator_id(),
            msg,
            signature,
        })
    }

    fn body_bytes(msg: &ChainSyncMsgV5) -> Vec<u8> {
        serde_json::to_vec(msg).expect("sync message serializes")
    }

    /// Verifies set membership and the CVSP envelope signature.
    pub fn open<'a>(
        &'a self,
        validator_set: &ValidatorSetV5,
    ) -> Result<&'a ChainSyncMsgV5, ChainError> {
        let key = validator_set
            .key_for_id(&self.validator)
            .ok_or_else(|| ChainError::UnauthorizedValidator(hex::encode(self.validator)))?;
        let verifying_key = HybridVerificationKey::from_bytes(&key.key)
            .map_err(|e| ChainError::InvalidSignature(e.to_string()))?;
        verifying_key
            .verify(SYNC_V5_CONTEXT, &Self::body_bytes(&self.msg), &self.signature)
            .map_err(|e| ChainError::InvalidSignature(e.to_string()))?;
        Ok(&self.msg)
    }
}
