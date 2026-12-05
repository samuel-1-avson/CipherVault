//! # CipherVault Sovereign Blockchain (`ciphervault-chain`)
//!
//! Autonomous zero-gas Proof-of-Authority (PoA) consensus ledger and Merkle state
//! commitment engine for CipherVault.
//!
//! Eliminates reliance on external L1/L2 blockchains (such as Arbitrum or Ethereum),
//! third-party RPC providers (Alchemy, Infura), and gas tokens. State commitments
//! (`commitment = SHA-256(salt || head_cid)`) are anchored directly to sovereign blocks
//! endorsed by Byzantine quorum signatures of active Operator nodes.

pub mod consensus;
pub mod error;
pub mod ledger;
pub mod ledger_v5;
pub mod light_client;
pub mod light_client_v5;
pub mod merkle;
pub mod sync;
pub mod sync_v5;
pub mod types;

pub use consensus::{ConsensusSigner, HybridConsensusSigner, ValidatorSet, ValidatorSetV5};
pub use error::ChainError;
pub use ledger::{CommitmentRecord, SovereignLedger, GENESIS_VALIDATORS_FILE};
pub use ledger_v5::{
    ActivationBaseV5, ActivationProposalV5, InitialStateV5, SovereignLedgerV5,
    V5_GENESIS_VALIDATORS_FILE, V5_INITIAL_STATE_FILE,
};
pub use light_client::{SovereignLightClient, SovereignVerificationResult};
pub use light_client_v5::SovereignLightClientV5;
pub use merkle::{hash_leaf, hash_nodes, InclusionProof, MerkleTree, EMPTY_TREE_ROOT};
pub use sync::{
    ChainSyncEnvelope, ChainSyncHub, ChainSyncMsg, Equivocation, IngestOutcome, ProposalMsg,
    VoteCollector, VoteMsg, VoteOutcome, CHAIN_SYNC_TOPIC, SYNC_ENVELOPE_DOMAIN,
};
pub use sync_v5::{
    ChainSyncEnvelopeV5, ChainSyncHubV5, ChainSyncMsgV5, ProposalMsgV5, VoteCollectorV5, VoteMsgV5,
    CHAIN_SYNC_V5_TOPIC, SYNC_V5_CONTEXT,
};
pub use types::{
    median_timestamp_ms, proposal_time_acceptable, verify_signed_median, vote_observed_ms,
    AnchorProofResponse, AnchorProofResponseV5, BlockCertificateV5, BlockHeader, BlockHeaderV5,
    BlockSignature, CipherChainBlock, CipherChainBlockV5, CommitmentTx, HybridBlockSignature,
    ValidatorKey, BLOCK_SIGNING_DOMAIN, BLOCK_V5_SIGNING_CONTEXT, BLOCK_V5_SIGNING_DOMAIN,
    BLOCK_VERSION_V5, MAX_PROPOSAL_CLOCK_SKEW_MS, PROOF_FORMAT_VERSION, PROTOCOL_VERSION,
    SIGNED_TIME_VERSION, SOVEREIGN_CHAIN_ID_NUM, SOVEREIGN_CHAIN_ID_STR, TX_SIGNING_DOMAIN,
    TX_SIGNING_DOMAIN_V5, VALIDATOR_KEY_CVSP,
};
