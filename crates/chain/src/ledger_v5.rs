//! Sovereign chain v5: CVSP validator keys and hybrid block signatures.
//!
//! This is a parallel ledger type so v1-v4 blocks, hashes, persistence and
//! verifiers remain untouched until an explicit v5 activation.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::consensus::{HybridConsensusSigner, ValidatorSetV5};
use crate::error::ChainError;
use crate::ledger::{sync_parent_dir, write_atomic, CommitmentRecord};
use crate::merkle::{hash_leaf, MerkleTree, EMPTY_TREE_ROOT};
use crate::types::{
    AnchorProofResponseV5, BlockHeaderV5, CipherChainBlockV5, CommitmentTx, ValidatorKey,
    BLOCK_VERSION_V5, PROOF_FORMAT_VERSION,
};

/// Genesis validator-set file for a v5 chain directory.
pub const V5_GENESIS_VALIDATORS_FILE: &str = "genesis_validators_v5.json";

/// Commitment-leaf state at the activation boundary. Empty for a height-0
/// genesis; seeded from the v4 chain for an activation block.
pub const V5_INITIAL_STATE_FILE: &str = "initial_state_v5.json";

/// On-disk activation boundary state: commitment leaves plus the imported
/// v4 nonce table. The nonce table is part of the activation state so a v4
/// transaction cannot be replayed after the v5 cutover.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct InitialStateV5 {
    #[serde(default)]
    commitments: Vec<[u8; 32]>,
    #[serde(default)]
    commitment_keys: Vec<[u8; 32]>,
    #[serde(default)]
    nonces: Vec<([u8; 32], u64)>,
}

/// Domain-separated commitment to the imported transaction nonce table.
fn nonce_table_root(nonces: &HashMap<[u8; 32], u64>) -> [u8; 32] {
    let mut entries: Vec<([u8; 32], u64)> = nonces.iter().map(|(key, nonce)| (*key, *nonce)).collect();
    entries.sort_by_key(|(key, _)| *key);
    let mut hasher = Sha256::new();
    hasher.update(b"CIPHERVAULT_V5_ACTIVATION_NONCES:");
    hasher.update((entries.len() as u64).to_le_bytes());
    for (key, nonce) in entries {
        hasher.update(key);
        hasher.update(nonce.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut root = [0u8; 32];
    root.copy_from_slice(&digest);
    root
}

/// In-memory and optionally disk-backed v5 chain.
#[derive(Clone, Debug)]
pub struct SovereignLedgerV5 {
    chain_id: String,
    validator_set: ValidatorSetV5,
    blocks: Vec<CipherChainBlockV5>,
    cumulative_commitments: Vec<[u8; 32]>,
    commitments_index: HashMap<[u8; 32], CommitmentRecord>,
    cid_to_commitment: HashMap<[u8; 32], [u8; 32]>,
    known_commitments: HashSet<[u8; 32]>,
    nonces: HashMap<[u8; 32], u64>,
    state_merkle_tree: MerkleTree,
    storage_path: Option<PathBuf>,
}

impl SovereignLedgerV5 {
    /// Creates a v5 genesis block signed by `genesis_signers`.
    pub fn create_genesis(
        chain_id: &str,
        validator_set: ValidatorSetV5,
        genesis_signers: &[&HybridConsensusSigner],
        timestamp_ms: u64,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        if genesis_signers.is_empty() {
            return Err(ChainError::InvalidGenesis(
                "At least one genesis signer is required".to_string(),
            ));
        }
        let proposer = genesis_signers[0].validator_id();
        if !validator_set.contains_id(&proposer) {
            return Err(ChainError::InvalidProposer(hex::encode(proposer)));
        }

        let mut header = BlockHeaderV5 {
            version: BLOCK_VERSION_V5,
            chain_id: chain_id.to_string(),
            height: 0,
            prev_block_hash: [0u8; 32],
            state_root: EMPTY_TREE_ROOT,
            tx_root: EMPTY_TREE_ROOT,
            timestamp_ms,
            proposer,
            validator_set_hash: validator_set.set_hash(),
            activation_nonce_root: None,
            next_validator_keys: None,
            hybrid_signatures: Vec::new(),
        };
        for signer in genesis_signers {
            if validator_set.contains_id(&signer.validator_id()) {
                header.hybrid_signatures.push(signer.sign_header(&header)?);
            }
        }
        header
            .hybrid_signatures
            .sort_by_key(|signature| signature.validator);
        validator_set.verify_header_signatures(&header)?;
        validator_set.verify_proposer_signature(&header)?;

        let genesis = CipherChainBlockV5 {
            header,
            transactions: Vec::new(),
        };
        let ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set,
            blocks: vec![genesis.clone()],
            cumulative_commitments: Vec::new(),
            commitments_index: HashMap::new(),
            cid_to_commitment: HashMap::new(),
            known_commitments: HashSet::new(),
            nonces: HashMap::new(),
            state_merkle_tree: MerkleTree::new(Vec::new()),
            storage_path,
        };
        if let Some(path) = ledger.storage_path.as_ref() {
            ledger.persist_block(&genesis, path)?;
            ledger.persist_genesis_validators(path)?;
            ledger.persist_initial_state(path)?;
        }
        Ok(ledger)
    }

    /// Assembles a v5 genesis from an unsigned proposal header plus collected
    /// CVSP signatures, mirroring the v4 ceremony path.
    pub fn assemble_genesis(
        chain_id: &str,
        validator_set: ValidatorSetV5,
        mut header: BlockHeaderV5,
        signatures: Vec<crate::types::HybridBlockSignature>,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        if header.height != 0 {
            return Err(ChainError::InvalidGenesis(format!(
                "v5 genesis must be height 0, got {}",
                header.height
            )));
        }
        if header.version != BLOCK_VERSION_V5 {
            return Err(ChainError::InvalidVersion {
                found: header.version,
                min: BLOCK_VERSION_V5,
                max: BLOCK_VERSION_V5,
            });
        }
        if header.chain_id != chain_id {
            return Err(ChainError::InvalidGenesis(format!(
                "v5 genesis chain ID '{}' does not match the requested chain '{chain_id}'",
                header.chain_id
            )));
        }
        if header.prev_block_hash != [0u8; 32] {
            return Err(ChainError::InvalidGenesis(
                "v5 genesis must have a zero previous block hash".to_string(),
            ));
        }
        if header.tx_root != EMPTY_TREE_ROOT {
            return Err(ChainError::InvalidGenesis(
                "v5 genesis must have an empty transaction root".to_string(),
            ));
        }
        if header.state_root != EMPTY_TREE_ROOT {
            return Err(ChainError::InvalidGenesis(
                "v5 genesis must have an empty state root".to_string(),
            ));
        }
        if header.next_validator_keys.is_some() {
            return Err(ChainError::InvalidGenesis(
                "v5 genesis must not carry a validator rotation".to_string(),
            ));
        }
        if header.activation_nonce_root.is_some() {
            return Err(ChainError::InvalidGenesis(
                "v5 genesis must not carry an activation nonce root".to_string(),
            ));
        }
        if header.validator_set_hash != validator_set.set_hash() {
            return Err(ChainError::InvalidSignature(
                "genesis validator set hash does not match the set".to_string(),
            ));
        }
        header.hybrid_signatures = signatures;
        header
            .hybrid_signatures
            .sort_by_key(|signature| signature.validator);
        validator_set.verify_header_signatures(&header)?;
        validator_set.verify_proposer_signature(&header)?;

        let genesis = CipherChainBlockV5 {
            header,
            transactions: Vec::new(),
        };
        let ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set,
            blocks: vec![genesis.clone()],
            cumulative_commitments: Vec::new(),
            commitments_index: HashMap::new(),
            cid_to_commitment: HashMap::new(),
            known_commitments: HashSet::new(),
            nonces: HashMap::new(),
            state_merkle_tree: MerkleTree::new(Vec::new()),
            storage_path,
        };
        if let Some(path) = ledger.storage_path.as_ref() {
            ledger.persist_block(&genesis, path)?;
            ledger.persist_genesis_validators(path)?;
            ledger.persist_initial_state(path)?;
        }
        Ok(ledger)
    }

    /// Creates the first v5 block on an existing v4 chain.
    ///
    /// The activation block links to the v4 parent by hash and height, reuses
    /// its state root, and seeds the v5 ledger with the v4 commitment history
    /// so later v5 blocks extend the same state tree. The new CVSP set signs
    /// the activation block; v1-v4 blocks remain untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn create_activation(
        chain_id: &str,
        validator_set: ValidatorSetV5,
        signers: &[&HybridConsensusSigner],
        timestamp_ms: u64,
        parent_height: u64,
        parent_hash: [u8; 32],
        parent_state_root: [u8; 32],
        initial_commitments: Vec<[u8; 32]>,
        initial_commitment_keys: Vec<[u8; 32]>,
        initial_nonces: HashMap<[u8; 32], u64>,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        if signers.is_empty() {
            return Err(ChainError::InvalidGenesis(
                "At least one activation signer is required".to_string(),
            ));
        }
        let state_tree = MerkleTree::new(initial_commitments.clone());
        if state_tree.root() != parent_state_root {
            return Err(ChainError::InvalidStateRoot {
                expected: hex::encode(state_tree.root()),
                found: hex::encode(parent_state_root),
            });
        }
        if parent_hash == [0u8; 32] {
            return Err(ChainError::InvalidGenesis(
                "v5 activation requires a non-zero parent hash".to_string(),
            ));
        }
        let proposer = signers[0].validator_id();
        if !validator_set.contains_id(&proposer) {
            return Err(ChainError::InvalidProposer(hex::encode(proposer)));
        }
        let nonce_root = nonce_table_root(&initial_nonces);
        let mut header = BlockHeaderV5 {
            version: BLOCK_VERSION_V5,
            chain_id: chain_id.to_string(),
            height: parent_height + 1,
            prev_block_hash: parent_hash,
            state_root: parent_state_root,
            tx_root: EMPTY_TREE_ROOT,
            timestamp_ms,
            proposer,
            validator_set_hash: validator_set.set_hash(),
            activation_nonce_root: Some(nonce_root),
            next_validator_keys: None,
            hybrid_signatures: Vec::new(),
        };
        for signer in signers {
            if validator_set.contains_id(&signer.validator_id()) {
                header.hybrid_signatures.push(signer.sign_header(&header)?);
            }
        }
        header
            .hybrid_signatures
            .sort_by_key(|signature| signature.validator);
        validator_set.verify_header_signatures(&header)?;
        validator_set.verify_proposer_signature(&header)?;

        let activation = CipherChainBlockV5 {
            header,
            transactions: Vec::new(),
        };
        let ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set,
            blocks: vec![activation.clone()],
            cumulative_commitments: initial_commitments.clone(),
            commitments_index: HashMap::new(),
            cid_to_commitment: HashMap::new(),
            known_commitments: initial_commitment_keys.into_iter().collect(),
            nonces: initial_nonces,
            state_merkle_tree: state_tree,
            storage_path,
        };
        if let Some(path) = ledger.storage_path.as_ref() {
            ledger.persist_block(&activation, path)?;
            ledger.persist_genesis_validators(path)?;
            ledger.persist_initial_state(path)?;
        }
        Ok(ledger)
    }

    /// Opens a v5 chain from its directory. Replays every block and verifies
    /// each quorum before returning.
    pub fn load(chain_id: &str, dir: PathBuf) -> Result<Self, ChainError> {
        let keys: Vec<ValidatorKey> = serde_json::from_str(
            &fs::read_to_string(dir.join(V5_GENESIS_VALIDATORS_FILE))
                .map_err(|e| ChainError::Io(e.to_string()))?,
        )
        .map_err(|e| ChainError::Serialization(e.to_string()))?;
        let validator_set = ValidatorSetV5::new(keys)?;
        let (initial_commitments, initial_commitment_keys, initial_nonces): (
            Vec<[u8; 32]>,
            Vec<[u8; 32]>,
            HashMap<[u8; 32], u64>,
        ) = match fs::read_to_string(dir.join(V5_INITIAL_STATE_FILE)) {
            Ok(raw) => {
                let state: InitialStateV5 = serde_json::from_str(&raw)
                    .map_err(|e| ChainError::Serialization(e.to_string()))?;
                (
                    state.commitments,
                    state.commitment_keys,
                    state.nonces.into_iter().collect(),
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                (Vec::new(), Vec::new(), HashMap::new())
            }
            Err(e) => return Err(ChainError::Io(e.to_string())),
        };

        let mut blocks = Vec::new();
        let blocks_dir = dir.join("blocks");
        if let Ok(entries) = fs::read_dir(&blocks_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let json = fs::read_to_string(&path).map_err(|e| ChainError::Io(e.to_string()))?;
                let block: CipherChainBlockV5 = serde_json::from_str(&json)
                    .map_err(|e| ChainError::Serialization(e.to_string()))?;
                blocks.push(block);
            }
        }
        blocks.sort_by_key(|block| block.header.height);
        if blocks.is_empty() {
            return Err(ChainError::BlockNotFound(0));
        }
        let mut ledger = Self::replay_history(
            chain_id,
            validator_set,
            blocks,
            initial_commitments,
            initial_commitment_keys,
            initial_nonces,
        )?;
        ledger.storage_path = Some(dir);
        Ok(ledger)
    }

    /// Rebuilds from a complete v5 history without touching disk.
    pub fn rebuild_from_blocks(
        chain_id: &str,
        validator_set: ValidatorSetV5,
        blocks: Vec<CipherChainBlockV5>,
        initial_commitments: Vec<[u8; 32]>,
        initial_commitment_keys: Vec<[u8; 32]>,
        initial_nonces: HashMap<[u8; 32], u64>,
    ) -> Result<Self, ChainError> {
        Self::replay_history(
            chain_id,
            validator_set,
            blocks,
            initial_commitments,
            initial_commitment_keys,
            initial_nonces,
        )
    }

    fn replay_history(
        chain_id: &str,
        validator_set: ValidatorSetV5,
        blocks: Vec<CipherChainBlockV5>,
        initial_commitments: Vec<[u8; 32]>,
        initial_commitment_keys: Vec<[u8; 32]>,
        initial_nonces: HashMap<[u8; 32], u64>,
    ) -> Result<Self, ChainError> {
        let genesis = blocks.first().ok_or(ChainError::BlockNotFound(0))?;
        if genesis.header.chain_id != chain_id {
            return Err(ChainError::InvalidGenesis(format!(
                "v5 first block chain ID '{}' does not match the requested chain '{chain_id}'",
                genesis.header.chain_id
            )));
        }
        if !genesis.transactions.is_empty() {
            return Err(ChainError::InvalidGenesis(
                "the first v5 block must carry no transactions".to_string(),
            ));
        }
        if genesis.header.tx_root != EMPTY_TREE_ROOT {
            return Err(ChainError::InvalidGenesis(
                "the first v5 block must have an empty transaction root".to_string(),
            ));
        }
        if genesis.header.next_validator_keys.is_some() {
            return Err(ChainError::InvalidGenesis(
                "the first v5 block must not carry a validator rotation".to_string(),
            ));
        }
        if genesis.header.height == 0 {
            if genesis.header.prev_block_hash != [0u8; 32] {
                return Err(ChainError::InvalidGenesis(
                    "v5 genesis must have a zero previous block hash".to_string(),
                ));
            }
            if !initial_nonces.is_empty() {
                return Err(ChainError::InvalidGenesis(
                    "v5 genesis must not import a nonce table".to_string(),
                ));
            }
            if genesis.header.activation_nonce_root.is_some() {
                return Err(ChainError::InvalidGenesis(
                    "v5 genesis must not carry an activation nonce root".to_string(),
                ));
            }
        } else {
            if genesis.header.prev_block_hash == [0u8; 32] {
                return Err(ChainError::InvalidGenesis(
                    "a v5 activation block must link to a non-zero parent".to_string(),
                ));
            }
            let expected_nonce_root = nonce_table_root(&initial_nonces);
            if genesis.header.activation_nonce_root != Some(expected_nonce_root) {
                return Err(ChainError::InvalidGenesis(
                    "v5 activation nonce root does not match the imported nonce table".to_string(),
                ));
            }
        }
        let state_merkle_tree = MerkleTree::new(initial_commitments.clone());
        if state_merkle_tree.root() != genesis.header.state_root {
            return Err(ChainError::InvalidStateRoot {
                expected: hex::encode(state_merkle_tree.root()),
                found: hex::encode(genesis.header.state_root),
            });
        }
        validator_set.verify_header_signatures(&genesis.header)?;
        let mut ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set,
            blocks: vec![genesis.clone()],
            cumulative_commitments: initial_commitments,
            commitments_index: HashMap::new(),
            cid_to_commitment: HashMap::new(),
            known_commitments: initial_commitment_keys.into_iter().collect(),
            nonces: initial_nonces,
            state_merkle_tree,
            storage_path: None,
        };
        for block in blocks.into_iter().skip(1) {
            ledger.commit_block_internal(block, false)?;
        }
        Ok(ledger)
    }

    /// Proposes a v5 block. The proposer's signature is included and covers
    /// the suggested timestamp; voters add their own at commit time.
    pub fn propose_block(
        &self,
        proposer: &HybridConsensusSigner,
        txs: Vec<CommitmentTx>,
        timestamp_ms: u64,
        next_validator_keys: Option<Vec<ValidatorKey>>,
    ) -> Result<CipherChainBlockV5, ChainError> {
        let proposer_id = proposer.validator_id();
        if !self.validator_set.contains_id(&proposer_id) {
            return Err(ChainError::UnauthorizedValidator(hex::encode(
                proposer_id,
            )));
        }
        if let Some(ref keys) = next_validator_keys {
            ValidatorSetV5::new(keys.clone())
                .map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        }
        let latest = self.latest_block();
        if timestamp_ms <= latest.header.timestamp_ms {
            return Err(ChainError::InvalidTimestamp {
                block: timestamp_ms,
                prev: latest.header.timestamp_ms,
            });
        }
        self.validate_transactions(&txs)?;
        let tx_root = MerkleTree::new(txs.iter().map(|tx| tx.tx_leaf_hash()).collect()).root();
        let appended: Vec<[u8; 32]> = txs.iter().map(|tx| hash_leaf(&tx.commitment)).collect();
        let state_root = self.state_merkle_tree.root_with_appended(&appended);

        let mut header = BlockHeaderV5 {
            version: BLOCK_VERSION_V5,
            chain_id: self.chain_id.clone(),
            height: latest.header.height + 1,
            prev_block_hash: latest.header.block_hash(),
            state_root,
            tx_root,
            timestamp_ms,
            proposer: proposer_id,
            validator_set_hash: self.validator_set.set_hash(),
            activation_nonce_root: None,
            next_validator_keys,
            hybrid_signatures: Vec::new(),
        };
        header.hybrid_signatures.push(proposer.sign_header(&header)?);
        Ok(CipherChainBlockV5 {
            header,
            transactions: txs,
        })
    }

    /// Validates a v5 block without checking quorum signatures or mutating
    /// state. Rotation is structurally checked here; quorum authorization
    /// comes from the endorsements checked at commit time.
    pub fn check_block(&self, block: &CipherChainBlockV5) -> Result<(), ChainError> {
        if block.header.chain_id != self.chain_id {
            return Err(ChainError::InvalidGenesis(format!(
                "v5 block chain ID '{}' does not match the ledger chain '{}'",
                block.header.chain_id, self.chain_id
            )));
        }
        if block.header.activation_nonce_root.is_some() {
            return Err(ChainError::InvalidGenesis(
                "only the activation block may carry an activation nonce root".to_string(),
            ));
        }
        let latest = self.latest_block();
        let expected_height = latest.header.height + 1;
        if block.header.height != expected_height {
            return Err(ChainError::InvalidHeight {
                expected: expected_height,
                found: block.header.height,
            });
        }
        if block.header.prev_block_hash != latest.header.block_hash() {
            return Err(ChainError::InvalidPrevHash {
                expected: hex::encode(latest.header.block_hash()),
                found: hex::encode(block.header.prev_block_hash),
            });
        }
        if block.header.timestamp_ms <= latest.header.timestamp_ms {
            return Err(ChainError::InvalidTimestamp {
                block: block.header.timestamp_ms,
                prev: latest.header.timestamp_ms,
            });
        }
        if block.header.version != BLOCK_VERSION_V5 {
            return Err(ChainError::InvalidVersion {
                found: block.header.version,
                min: BLOCK_VERSION_V5,
                max: BLOCK_VERSION_V5,
            });
        }
        if block.header.validator_set_hash != self.validator_set.set_hash() {
            return Err(ChainError::InvalidSignature(
                "block validator set hash does not match the active set".to_string(),
            ));
        }
        if !self.validator_set.contains_id(&block.header.proposer) {
            return Err(ChainError::InvalidProposer(hex::encode(
                block.header.proposer,
            )));
        }
        if let Some(ref keys) = block.header.next_validator_keys {
            ValidatorSetV5::new(keys.clone())
                .map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        }
        self.validate_transactions(&block.transactions)?;
        let tx_root = MerkleTree::new(
            block
                .transactions
                .iter()
                .map(|tx| tx.tx_leaf_hash())
                .collect(),
        )
        .root();
        if tx_root != block.header.tx_root {
            return Err(ChainError::InvalidMerkleRoot {
                expected: hex::encode(tx_root),
                found: hex::encode(block.header.tx_root),
            });
        }
        let appended: Vec<[u8; 32]> = block
            .transactions
            .iter()
            .map(|tx| hash_leaf(&tx.commitment))
            .collect();
        let state_root = self.state_merkle_tree.root_with_appended(&appended);
        if state_root != block.header.state_root {
            return Err(ChainError::InvalidStateRoot {
                expected: hex::encode(state_root),
                found: hex::encode(block.header.state_root),
            });
        }
        Ok(())
    }

    /// Commits a fully signed v5 block and applies its rotation.
    pub fn commit_block(&mut self, block: CipherChainBlockV5) -> Result<(), ChainError> {
        self.commit_block_internal(block, true)
    }

    fn commit_block_internal(
        &mut self,
        block: CipherChainBlockV5,
        persist: bool,
    ) -> Result<(), ChainError> {
        self.check_block(&block)?;
        self.validator_set.verify_header_signatures(&block.header)?;
        if persist {
            if let Some(path) = self.storage_path.clone() {
                self.persist_block(&block, &path)?;
            }
        }

        let block_hash = block.header.block_hash();
        let mut prospective_commitments = self.cumulative_commitments.clone();
        for (idx, tx) in block.transactions.iter().enumerate() {
            prospective_commitments.push(hash_leaf(&tx.commitment));
            self.known_commitments.insert(tx.commitment);
            self.commitments_index.insert(
                tx.commitment,
                CommitmentRecord {
                    height: block.header.height,
                    block_hash,
                    tx_index: idx,
                    timestamp_ms: block.header.timestamp_ms,
                    vault_id: tx.vault_id,
                    salt: tx.salt,
                    head_cid: tx.head_cid,
                },
            );
            if tx.version < 2 {
                self.cid_to_commitment.insert(tx.head_cid, tx.commitment);
            }
            self.nonces.insert(tx.client_pubkey, tx.nonce);
        }
        self.cumulative_commitments = prospective_commitments.clone();
        self.state_merkle_tree = MerkleTree::new(prospective_commitments);
        let rotation = block.header.next_validator_keys.clone();
        self.blocks.push(block);

        if let Some(keys) = rotation {
            self.validator_set = ValidatorSetV5::new(keys)
                .map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        }
        Ok(())
    }

    fn validate_transactions(&self, txs: &[CommitmentTx]) -> Result<(), ChainError> {
        let mut leaves = HashSet::with_capacity(txs.len());
        let mut commitments = HashSet::with_capacity(txs.len());
        let mut in_block: HashMap<[u8; 32], u64> = HashMap::new();
        for tx in txs {
            tx.verify_signature_v5(&self.chain_id)?;
            if self.known_commitments.contains(&tx.commitment) {
                return Err(ChainError::DuplicateCommitment(hex::encode(tx.commitment)));
            }
            if !commitments.insert(tx.commitment) {
                return Err(ChainError::DuplicateCommitment(hex::encode(tx.commitment)));
            }
            if !leaves.insert(tx.tx_leaf_hash()) {
                return Err(ChainError::DuplicateTransaction(hex::encode(tx.commitment)));
            }
            tx.check_nonce(*self.nonces.get(&tx.client_pubkey).unwrap_or(&0))?;
            if let Some(&previous) = in_block.get(&tx.client_pubkey) {
                if tx.nonce <= previous {
                    return Err(ChainError::InBlockNonceReplay {
                        pubkey: hex::encode(tx.client_pubkey),
                        nonce: tx.nonce,
                        previous,
                    });
                }
            }
            in_block.insert(tx.client_pubkey, tx.nonce);
        }
        Ok(())
    }

    fn persist_block(
        &self,
        block: &CipherChainBlockV5,
        base_dir: &Path,
    ) -> Result<(), ChainError> {
        let blocks_dir = base_dir.join("blocks");
        fs::create_dir_all(&blocks_dir).map_err(|e| ChainError::Io(e.to_string()))?;
        let path = blocks_dir.join(format!("{:012}.json", block.header.height));
        let json = serde_json::to_string_pretty(block)
            .map_err(|e| ChainError::Serialization(e.to_string()))?;
        write_atomic(&path, json.as_bytes())?;
        sync_parent_dir(&path);
        Ok(())
    }

    fn persist_genesis_validators(&self, dir: &Path) -> Result<(), ChainError> {
        let json = serde_json::to_string_pretty(self.validator_set.keys())
            .map_err(|e| ChainError::Serialization(e.to_string()))?;
        write_atomic(&dir.join(V5_GENESIS_VALIDATORS_FILE), json.as_bytes())
    }

    fn persist_initial_state(&self, dir: &Path) -> Result<(), ChainError> {
        let mut nonces: Vec<([u8; 32], u64)> = self
            .nonces
            .iter()
            .map(|(client, nonce)| (*client, *nonce))
            .collect();
        nonces.sort_by_key(|(client, _)| *client);
        let mut commitment_keys: Vec<[u8; 32]> = self.known_commitments.iter().copied().collect();
        commitment_keys.sort();
        let state = InitialStateV5 {
            commitments: self.cumulative_commitments.clone(),
            commitment_keys,
            nonces,
        };
        let json = serde_json::to_string_pretty(&state)
            .map_err(|e| ChainError::Serialization(e.to_string()))?;
        write_atomic(&dir.join(V5_INITIAL_STATE_FILE), json.as_bytes())
    }

    /// Chain ID.
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// Current height (genesis is 0).
    pub fn height(&self) -> u64 {
        self.blocks.last().map(|block| block.header.height).unwrap_or(0)
    }

    /// Latest committed block.
    pub fn latest_block(&self) -> &CipherChainBlockV5 {
        self.blocks.last().expect("genesis is always present")
    }

    /// All held blocks in height order.
    pub fn blocks(&self) -> &[CipherChainBlockV5] {
        &self.blocks
    }

    /// Block at `height`, if held.
    pub fn block_at_height(&self, height: u64) -> Option<&CipherChainBlockV5> {
        self.blocks.iter().find(|block| block.header.height == height)
    }

    /// Active v5 validator set.
    pub fn validator_set(&self) -> &ValidatorSetV5 {
        &self.validator_set
    }

    /// Latest cumulative state root.
    pub fn state_root(&self) -> [u8; 32] {
        self.state_merkle_tree.root()
    }

    /// Last committed nonce for a client key.
    pub fn last_nonce(&self, client_pubkey: &[u8; 32]) -> u64 {
        *self.nonces.get(client_pubkey).unwrap_or(&0)
    }

    /// Next usable nonce for a client key.
    pub fn next_nonce(&self, client_pubkey: &[u8; 32]) -> u64 {
        self.last_nonce(client_pubkey).saturating_add(1)
    }

    /// Commitment lookup record.
    pub fn commitment_record(&self, commitment: &[u8; 32]) -> Option<&CommitmentRecord> {
        self.commitments_index.get(commitment)
    }

    /// Builds a v5 anchor proof for a committed vault commitment.
    pub fn anchor_proof(
        &self,
        commitment: &[u8; 32],
    ) -> Result<AnchorProofResponseV5, ChainError> {
        let record = self
            .commitments_index
            .get(commitment)
            .ok_or_else(|| ChainError::CommitmentNotFound(hex::encode(commitment)))?;
        let block = self
            .blocks
            .iter()
            .find(|block| block.header.height == record.height)
            .ok_or(ChainError::BlockNotFound(record.height))?;
        let tx_tree = MerkleTree::new(
            block
                .transactions
                .iter()
                .map(|tx| tx.tx_leaf_hash())
                .collect(),
        );
        let tx_proof = tx_tree
            .generate_proof(record.tx_index)
            .ok_or_else(|| ChainError::InvalidInclusionProof("proof generation failed".into()))?;
        let tx = block
            .transactions
            .get(record.tx_index)
            .cloned()
            .ok_or_else(|| ChainError::InvalidInclusionProof("indexed tx missing".into()))?;
        Ok(AnchorProofResponseV5 {
            format_version: PROOF_FORMAT_VERSION,
            chain_id: self.chain_id.clone(),
            height: record.height,
            block_hash: record.block_hash,
            timestamp_ms: record.timestamp_ms,
            commitment: *commitment,
            head_cid: record.head_cid,
            salt: record.salt,
            tx_index: record.tx_index,
            tx: Some(tx),
            tx_proof,
            header: block.header.clone(),
            validator_signatures_count: block.header.hybrid_signatures.len(),
        })
    }

    /// Commitment for a legacy (v0/v1) head CID.
    pub fn commitment_for_head_cid(&self, head_cid: &[u8; 32]) -> Option<&[u8; 32]> {
        self.cid_to_commitment.get(head_cid)
    }
}
