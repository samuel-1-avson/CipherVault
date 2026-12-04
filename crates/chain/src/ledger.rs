use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::consensus::{ConsensusSigner, ValidatorSet};
use crate::error::ChainError;
use crate::merkle::{hash_leaf, MerkleTree, EMPTY_TREE_ROOT};
use crate::types::{
    AnchorProofResponse, BlockHeader, CipherChainBlock, CommitmentTx, PROTOCOL_VERSION,
};

/// File (under the chain dir) recording the validator set that certified
/// genesis. Replay derives every later set from in-band rotations, so this
/// one file lets `open` and backfill verify block 0 even after rotations.
/// Human-managed `validators.json` (operator config) is separate.
pub const GENESIS_VALIDATORS_FILE: &str = "genesis_validators.json";

/// Tip snapshot of an adopted, not-yet-backfilled replica. Removed only after
/// a complete genesis-anchored history is on disk.
const TIP_SNAPSHOT_FILE: &str = "tip.json";

/// Writes `bytes` to `path` crash-safely (review CC-11): a sibling temp file
/// is written and fsynced, then renamed over the target, so a crash leaves
/// either the old file or the new one, never a truncated one. `open` ignores
/// the `.tmp` leftovers of an interrupted write (they lack the `.json`
/// extension).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ChainError> {
    use std::io::Write;
    let io = |e: std::io::Error| ChainError::Io(format!("{}: {e}", path.display()));
    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| ChainError::Io(format!("{} has no file name", path.display())))?
        .to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    {
        let mut file = fs::File::create(&tmp).map_err(io)?;
        file.write_all(bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
    }
    fs::rename(&tmp, path).map_err(io)?;
    sync_parent_dir(path);
    Ok(())
}

/// Makes a rename or removal in `path`'s directory durable (Unix). Windows
/// has no directory fsync; NTFS journals the rename itself.
#[cfg(unix)]
pub(crate) fn sync_parent_dir(path: &Path) {
    if let Some(dir) = path.parent().and_then(|p| fs::File::open(p).ok()) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
pub(crate) fn sync_parent_dir(_path: &Path) {}

fn read_block(path: &Path) -> Result<CipherChainBlock, ChainError> {
    let json =
        fs::read_to_string(path).map_err(|e| ChainError::Io(format!("{}: {e}", path.display())))?;
    serde_json::from_str(&json)
        .map_err(|e| ChainError::Serialization(format!("{}: {e}", path.display())))
}

/// Stored index record for an anchored vault commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentRecord {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub tx_index: usize,
    pub timestamp_ms: u64,
    pub vault_id: [u8; 32],
    pub salt: [u8; 32],
    pub head_cid: [u8; 32],
}

/// Sovereign append-only distributed ledger and Merkle state machine.
#[derive(Debug, Clone)]
pub struct SovereignLedger {
    chain_id: String,
    validator_set: ValidatorSet,
    blocks: Vec<CipherChainBlock>,
    cumulative_commitments: Vec<[u8; 32]>,
    commitments_index: HashMap<[u8; 32], CommitmentRecord>,
    cid_to_commitment: HashMap<[u8; 32], [u8; 32]>,
    /// Last committed transaction nonce per client public key (replay protection).
    nonces: HashMap<[u8; 32], u64>,
    state_merkle_tree: MerkleTree,
    storage_path: Option<PathBuf>,
}

impl SovereignLedger {
    /// Creates and initializes a new sovereign ledger with a cryptographic genesis block.
    pub fn create_genesis(
        chain_id: &str,
        validator_set: ValidatorSet,
        genesis_signers: &[&ConsensusSigner],
        timestamp_ms: u64,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        if genesis_signers.is_empty() {
            return Err(ChainError::InvalidGenesis(
                "At least one genesis signer is required".to_string(),
            ));
        }

        let proposer = genesis_signers[0].public_key();
        let mut header = BlockHeader {
            version: PROTOCOL_VERSION,
            chain_id: chain_id.to_string(),
            height: 0,
            prev_block_hash: [0u8; 32],
            state_root: EMPTY_TREE_ROOT,
            tx_root: EMPTY_TREE_ROOT,
            timestamp_ms,
            proposer,
            next_validators: None,
            signatures: Vec::new(),
        };

        // Gather signatures from initial validators
        for signer in genesis_signers {
            if validator_set.contains(&signer.public_key()) {
                header.signatures.push(signer.sign_header(&header));
            }
        }

        Self::finalize_genesis(chain_id, validator_set, header, storage_path)
    }

    /// Assembles a ceremony genesis from an unsigned proposal header plus
    /// collected member signatures (file-based multi-party ceremony: members
    /// exchange the deterministic proposal, sign out-of-band, and the
    /// founder combines). The header must be height 0 with no transactions;
    /// quorum is enforced by signature verification. Persists like
    /// [`Self::create_genesis`] when `storage_path` is set.
    pub fn assemble_genesis(
        chain_id: &str,
        validator_set: ValidatorSet,
        mut header: BlockHeader,
        signatures: Vec<crate::types::BlockSignature>,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        if header.height != 0 {
            return Err(ChainError::InvalidGenesis(format!(
                "ceremony genesis must be height 0, got {}",
                header.height
            )));
        }
        header.signatures = signatures;
        Self::finalize_genesis(chain_id, validator_set, header, storage_path)
    }

    /// Shared genesis tail: sorts endorsements canonically, enforces quorum,
    /// and builds the height-0 ledger (persisting when backed).
    fn finalize_genesis(
        chain_id: &str,
        validator_set: ValidatorSet,
        mut header: BlockHeader,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        if header.version == 0 || header.version > PROTOCOL_VERSION {
            return Err(ChainError::InvalidVersion {
                found: header.version,
                min: 1,
                max: PROTOCOL_VERSION,
            });
        }
        header.signatures.sort_by_key(|sig| sig.validator);
        validator_set.verify_header_signatures(&header)?;

        let genesis_block = CipherChainBlock {
            header,
            transactions: Vec::new(),
        };

        let ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set,
            blocks: vec![genesis_block.clone()],
            cumulative_commitments: Vec::new(),
            commitments_index: HashMap::new(),
            cid_to_commitment: HashMap::new(),
            nonces: HashMap::new(),
            state_merkle_tree: MerkleTree::new(Vec::new()),
            storage_path,
        };

        if let Some(ref path) = ledger.storage_path {
            ledger.persist_block(&genesis_block, path)?;
            // Written after persist_block so the chain dir exists; the set
            // is identical to the constructor argument (no rotation at 0).
            Self::write_genesis_validators(path, ledger.validator_set())?;
        }

        Ok(ledger)
    }

    /// Loads an existing ledger from a disk directory, re-verifying full cryptographic state.
    pub fn open<P: AsRef<Path>>(
        chain_id: &str,
        validator_set: ValidatorSet,
        storage_dir: P,
    ) -> Result<Self, ChainError> {
        let dir = storage_dir.as_ref();
        if !dir.exists() {
            fs::create_dir_all(dir).map_err(|e| ChainError::Io(e.to_string()))?;
        }

        let blocks_dir = dir.join("blocks");
        if !blocks_dir.exists() {
            return Err(ChainError::Io(format!(
                "Blocks directory not found at {}",
                blocks_dir.display()
            )));
        }

        let mut entries: Vec<PathBuf> = fs::read_dir(&blocks_dir)
            .map_err(|e| ChainError::Io(e.to_string()))?
            .filter_map(|res| res.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
            .collect();

        entries.sort();

        // Tip-snapshot replica: an adopted certified tip whose backfill has
        // not completed (the snapshot is removed only after a complete
        // history is on disk). History files below the tip are leftovers of
        // an interrupted backfill: unverified, ignored here, and refetched by
        // the next backfill, so a crash mid-backfill never bricks the replica
        // (review CC-11).
        let tip_path = dir.join(TIP_SNAPSHOT_FILE);
        if tip_path.exists() {
            let tip = read_block(&tip_path)?;
            let tip_height = tip.header.height;
            let tip_hash = tip.header.block_hash();
            let mut ledger = Self::certified_tip_ledger(
                chain_id,
                validator_set,
                tip,
                Some(dir.to_path_buf()),
                false,
            )?;
            for path in &entries {
                let block = read_block(path)?;
                match block.header.height.cmp(&tip_height) {
                    std::cmp::Ordering::Less => continue,
                    std::cmp::Ordering::Equal => {
                        if block.header.block_hash() != tip_hash {
                            return Err(ChainError::Serialization(
                                "blocks dir conflicts with tip snapshot".to_string(),
                            ));
                        }
                    }
                    std::cmp::Ordering::Greater => ledger.commit_block_internal(block, false)?,
                }
            }
            return Ok(ledger);
        }

        if entries.is_empty() {
            return Err(ChainError::BlockNotFound(0));
        }
        let first_block = read_block(&entries[0])?;
        if first_block.header.height != 0 {
            return Err(ChainError::InvalidHeight {
                expected: 0,
                found: first_block.header.height,
            });
        }

        // The genesis set is the replay trust anchor: the on-disk record
        // when present, else the caller-supplied set (pre-rotation chain
        // dirs written before the genesis record existed).
        let genesis_set = match Self::read_genesis_validators(dir)? {
            Some(set) => set,
            None => validator_set,
        };
        genesis_set.verify_header_signatures(&first_block.header)?;
        let mut ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set: genesis_set,
            blocks: vec![first_block],
            cumulative_commitments: Vec::new(),
            commitments_index: HashMap::new(),
            cid_to_commitment: HashMap::new(),
            nonces: HashMap::new(),
            state_merkle_tree: MerkleTree::new(Vec::new()),
            storage_path: Some(dir.to_path_buf()),
        };
        for path in entries.iter().skip(1) {
            ledger.commit_block_internal(read_block(path)?, false)?;
        }
        Ok(ledger)
    }

    /// Adopts a fully-certified block as an unanchored tip (federated
    /// catch-up). Verifies quorum signatures and tx signatures only: roots
    /// and history are NOT verified, so the replica must backfill to
    /// genesis (see [`Self::rebuild_from_blocks`]) before it may validate
    /// new proposals. The tip snapshot is persisted (never as a fake
    /// genesis) so restarts resume instead of re-adopting.
    pub fn from_certified_tip(
        chain_id: &str,
        validator_set: ValidatorSet,
        tip: CipherChainBlock,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        Self::certified_tip_ledger(chain_id, validator_set, tip, storage_path, true)
    }

    /// [`Self::from_certified_tip`] with persistence optional: `open` rebuilds
    /// the tip replica from its snapshot without rewriting it.
    fn certified_tip_ledger(
        chain_id: &str,
        validator_set: ValidatorSet,
        tip: CipherChainBlock,
        storage_path: Option<PathBuf>,
        persist: bool,
    ) -> Result<Self, ChainError> {
        if tip.header.chain_id != chain_id {
            return Err(ChainError::InvalidGenesis(format!(
                "tip chain {} != {}",
                tip.header.chain_id, chain_id
            )));
        }
        validator_set.verify_header_signatures(&tip.header)?;
        for tx in &tip.transactions {
            tx.verify_signature(chain_id)?;
        }
        // The tip's own rotation, if any, is certified by the same quorum and
        // takes effect after it, exactly as `commit_block_internal` applies
        // it; the replica's active set must reflect it.
        let active_set = match &tip.header.next_validators {
            Some(keys) => {
                if tip.header.version < 3 {
                    return Err(ChainError::InvalidRotation(format!(
                        "rotation payload in version {} tip (requires v3+)",
                        tip.header.version
                    )));
                }
                ValidatorSet::new(keys.clone())
                    .map_err(|e| ChainError::InvalidRotation(e.to_string()))?
            }
            None => validator_set,
        };
        let block_hash = tip.header.block_hash();
        let mut commitments_index = HashMap::new();
        let mut cid_to_commitment = HashMap::new();
        let mut nonces = HashMap::new();
        for (idx, tx) in tip.transactions.iter().enumerate() {
            let record = CommitmentRecord {
                height: tip.header.height,
                block_hash,
                tx_index: idx,
                timestamp_ms: tip.header.timestamp_ms,
                vault_id: tx.vault_id,
                salt: tx.salt,
                head_cid: tx.head_cid,
            };
            commitments_index.insert(tx.commitment, record);
            if tx.version < 2 {
                cid_to_commitment.insert(tx.head_cid, tx.commitment);
            }
            nonces.insert(tx.client_pubkey, tx.nonce);
        }
        let ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set: active_set,
            blocks: vec![tip.clone()],
            cumulative_commitments: Vec::new(),
            commitments_index,
            cid_to_commitment,
            nonces,
            state_merkle_tree: MerkleTree::new(Vec::new()),
            storage_path,
        };
        if let (true, Some(path)) = (persist, ledger.storage_path.as_ref()) {
            let blocks_dir = path.join("blocks");
            if !blocks_dir.exists() {
                fs::create_dir_all(&blocks_dir).map_err(|e| ChainError::Io(e.to_string()))?;
            }
            // Snapshot first: a crash before the block file lands still
            // reopens as this tip replica.
            let tip_json = serde_json::to_string_pretty(&tip)
                .map_err(|e| ChainError::Serialization(e.to_string()))?;
            write_atomic(&path.join(TIP_SNAPSHOT_FILE), tip_json.as_bytes())?;
            ledger.persist_block(&tip, path)?;
        }
        Ok(ledger)
    }

    /// Rebuilds a complete replica from genesis-anchored blocks (backfill).
    /// Validates the full sequence (quorum, linkage, nonces, roots) in memory
    /// first; only a fully valid history is persisted (see
    /// [`Self::persist_history`]). Genesis must carry no transactions
    /// (enforced by `create_genesis`).
    pub fn rebuild_from_blocks(
        chain_id: &str,
        validator_set: ValidatorSet,
        blocks: Vec<CipherChainBlock>,
        storage_path: Option<PathBuf>,
    ) -> Result<Self, ChainError> {
        let mut ledger = Self::replay_history(chain_id, validator_set.clone(), blocks)?;
        if let Some(dir) = storage_path {
            ledger.persist_history(dir, &validator_set)?;
        }
        Ok(ledger)
    }

    /// Persists a replayed, genesis-anchored history crash-safely: every
    /// block, then the genesis set, and only then removes the tip snapshot.
    /// A crash at any point leaves a directory that `open` accepts (as the
    /// tip replica until the snapshot is gone, then as the full history).
    pub fn persist_history(
        &mut self,
        dir: PathBuf,
        genesis_set: &ValidatorSet,
    ) -> Result<(), ChainError> {
        if self.earliest_height() != 0 {
            return Err(ChainError::InvalidHeight {
                expected: 0,
                found: self.earliest_height(),
            });
        }
        for block in &self.blocks {
            self.persist_block(block, &dir)?;
        }
        Self::write_genesis_validators(&dir, genesis_set)?;
        let tip_path = dir.join(TIP_SNAPSHOT_FILE);
        if tip_path.exists() {
            fs::remove_file(&tip_path).map_err(|e| ChainError::Io(e.to_string()))?;
            sync_parent_dir(&tip_path);
        }
        self.storage_path = Some(dir);
        Ok(())
    }

    /// The validator set active after `height` (every rotation in blocks at
    /// or below it applied), replayed from `genesis_set`. Requires
    /// genesis-anchored history.
    pub fn validator_set_after(
        &self,
        height: u64,
        genesis_set: &ValidatorSet,
    ) -> Result<ValidatorSet, ChainError> {
        if self.earliest_height() != 0 {
            return Err(ChainError::InvalidHeight {
                expected: 0,
                found: self.earliest_height(),
            });
        }
        let mut set = genesis_set.clone();
        for block in self.blocks.iter().take_while(|b| b.header.height <= height) {
            if let Some(keys) = &block.header.next_validators {
                set = ValidatorSet::new(keys.clone())
                    .map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
            }
        }
        Ok(set)
    }

    /// In-memory replay of a genesis-anchored history (no disk access).
    fn replay_history(
        chain_id: &str,
        validator_set: ValidatorSet,
        blocks: Vec<CipherChainBlock>,
    ) -> Result<Self, ChainError> {
        let mut sorted = blocks;
        sorted.sort_by_key(|b| b.header.height);
        let genesis = sorted.first().ok_or(ChainError::BlockNotFound(0))?;
        if genesis.header.height != 0 {
            return Err(ChainError::InvalidHeight {
                expected: 0,
                found: genesis.header.height,
            });
        }
        if !genesis.transactions.is_empty() {
            return Err(ChainError::InvalidGenesis(
                "backfill genesis must carry no transactions".to_string(),
            ));
        }
        validator_set.verify_header_signatures(&genesis.header)?;
        let mut ledger = Self {
            chain_id: chain_id.to_string(),
            validator_set,
            blocks: vec![genesis.clone()],
            cumulative_commitments: Vec::new(),
            commitments_index: HashMap::new(),
            cid_to_commitment: HashMap::new(),
            nonces: HashMap::new(),
            state_merkle_tree: MerkleTree::new(Vec::new()),
            storage_path: None,
        };
        for block in sorted.into_iter().skip(1) {
            ledger.commit_block_internal(block, false)?;
        }
        Ok(ledger)
    }

    /// Active chain ID string.
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// Current height of the ledger (genesis is 0).
    pub fn height(&self) -> u64 {
        self.blocks.last().map(|b| b.header.height).unwrap_or(0)
    }

    /// Latest committed block.
    pub fn latest_block(&self) -> &CipherChainBlock {
        self.blocks.last().expect("Genesis block always present")
    }

    /// All held blocks in height order (from genesis for complete replicas,
    /// from the adopted tip for unbackfilled ones).
    pub fn blocks(&self) -> &[CipherChainBlock] {
        &self.blocks
    }

    /// Committed block at `height`, if the ledger has reached it.
    pub fn block_at_height(&self, height: u64) -> Option<&CipherChainBlock> {
        self.blocks.iter().find(|b| b.header.height == height)
    }

    /// Lowest committed height (0 for genesis-anchored replicas, higher for
    /// adopted tips not yet backfilled).
    pub fn earliest_height(&self) -> u64 {
        self.blocks.first().map(|b| b.header.height).unwrap_or(0)
    }

    /// Disk backing directory, if any.
    pub fn storage_path(&self) -> Option<PathBuf> {
        self.storage_path.clone()
    }

    /// Latest cumulative state Merkle root.
    pub fn state_root(&self) -> [u8; 32] {
        self.state_merkle_tree.root()
    }

    /// Committed commitment-leaf history, in order. Used to seed a v5 chain
    /// at an activation boundary without recomputing the v4 state root.
    pub fn cumulative_commitments(&self) -> &[[u8; 32]] {
        &self.cumulative_commitments
    }

    /// Validator set authorized on this ledger.
    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
    }

    /// Last committed transaction nonce for a client public key (0 when unseen).
    pub fn last_nonce(&self, client_pubkey: &[u8; 32]) -> u64 {
        *self.nonces.get(client_pubkey).unwrap_or(&0)
    }

    /// Full committed nonce table, used to seed a v5 activation without
    /// dropping replay protection.
    pub fn nonce_table(&self) -> &HashMap<[u8; 32], u64> {
        &self.nonces
    }

    /// Raw commitment values already committed by this ledger. v5 activation
    /// imports these so a transaction whose commitment predates activation
    /// cannot replay even with a fresh nonce.
    pub fn commitment_keys(&self) -> Vec<[u8; 32]> {
        self.commitments_index.keys().copied().collect()
    }

    /// Next usable transaction nonce for a client public key.
    pub fn next_nonce(&self, client_pubkey: &[u8; 32]) -> u64 {
        self.last_nonce(client_pubkey).saturating_add(1)
    }

    /// Proposes a new block packaging pending transactions.
    ///
    /// `next_validators` carries an optional validator-set rotation that
    /// takes effect for the NEXT height when this block commits. The
    /// rotation is quorum-certified by the current set's endorsements, so
    /// `Some` must be a well-formed set (non-empty, deduplicated) or
    /// `check_block` rejects the proposal.
    ///
    /// Block version and rolling upgrades: a single-validator chain always
    /// uses this build's [`PROTOCOL_VERSION`], since no other node has to
    /// verify it. A multi-validator chain keeps its parent's version, so
    /// validators still on an older build keep accepting blocks during a
    /// rolling upgrade. Once every validator runs a build that verifies the
    /// newer version, [`Self::propose_block_upgrading`] activates it, and the
    /// downgrade rule in `check_block` keeps the chain there.
    pub fn propose_block(
        &self,
        proposer: &ConsensusSigner,
        txs: Vec<CommitmentTx>,
        timestamp_ms: u64,
        next_validators: Option<Vec<[u8; 32]>>,
    ) -> Result<CipherChainBlock, ChainError> {
        let version = if self.validator_set.len() == 1 {
            PROTOCOL_VERSION
        } else {
            self.latest_block()
                .header
                .version
                .clamp(1, PROTOCOL_VERSION)
        };
        self.propose_block_at(version, proposer, txs, timestamp_ms, next_validators)
    }

    /// Proposes at this build's [`PROTOCOL_VERSION`] whatever the parent's
    /// version: the explicit activation step for a multi-validator chain
    /// once the whole fleet runs a build that verifies it.
    pub fn propose_block_upgrading(
        &self,
        proposer: &ConsensusSigner,
        txs: Vec<CommitmentTx>,
        timestamp_ms: u64,
        next_validators: Option<Vec<[u8; 32]>>,
    ) -> Result<CipherChainBlock, ChainError> {
        self.propose_block_at(
            PROTOCOL_VERSION,
            proposer,
            txs,
            timestamp_ms,
            next_validators,
        )
    }

    fn propose_block_at(
        &self,
        version: u16,
        proposer: &ConsensusSigner,
        txs: Vec<CommitmentTx>,
        timestamp_ms: u64,
        next_validators: Option<Vec<[u8; 32]>>,
    ) -> Result<CipherChainBlock, ChainError> {
        let proposer_pubkey = proposer.public_key();
        if !self.validator_set.contains(&proposer_pubkey) {
            return Err(ChainError::UnauthorizedValidator(hex::encode(
                proposer_pubkey,
            )));
        }

        // Fail fast on malformed rotations (commit-time check_block
        // re-validates for gossip paths that bypass propose).
        if let Some(ref keys) = next_validators {
            ValidatorSet::new(keys.clone())
                .map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        }

        let latest = self.latest_block();
        if timestamp_ms <= latest.header.timestamp_ms {
            return Err(ChainError::InvalidTimestamp {
                block: timestamp_ms,
                prev: latest.header.timestamp_ms,
            });
        }

        // Validate all transactions: signatures, no duplicates, and
        // strictly-increasing nonces (committed state and within the block).
        self.validate_transactions(&txs)?;

        // Compute tx_root
        let tx_leaf_hashes: Vec<[u8; 32]> = txs.iter().map(|tx| tx.tx_leaf_hash()).collect();
        let tx_tree = MerkleTree::new(tx_leaf_hashes);
        let tx_root = tx_tree.root();

        // Compute prospective cumulative state_root
        let mut prospective_commitments = self.cumulative_commitments.clone();
        for tx in &txs {
            prospective_commitments.push(hash_leaf(&tx.commitment));
        }
        let prospective_state_tree = MerkleTree::new(prospective_commitments);
        let state_root = prospective_state_tree.root();

        let mut header = BlockHeader {
            version,
            chain_id: self.chain_id.clone(),
            height: latest.header.height + 1,
            prev_block_hash: latest.header.block_hash(),
            state_root,
            tx_root,
            timestamp_ms,
            proposer: proposer_pubkey,
            next_validators,
            signatures: Vec::new(),
        };

        // Proposer endorses the block as first signer
        header.signatures.push(proposer.sign_header(&header));

        Ok(CipherChainBlock {
            header,
            transactions: txs,
        })
    }

    /// Commits and applies a proposed block after gathering quorum signatures.
    pub fn commit_block(&mut self, block: CipherChainBlock) -> Result<(), ChainError> {
        self.commit_block_internal(block, true)
    }

    /// Validates a block's structure, linkage, transactions, and state roots
    /// WITHOUT checking quorum signatures or mutating state. Used to vet
    /// remote proposals (which carry no quorum yet) before voting, and as
    /// the pre-commit gate inside [`Self::commit_block_internal`].
    pub fn check_block(&self, block: &CipherChainBlock) -> Result<(), ChainError> {
        let latest = self.latest_block();

        // 1. Verify height sequence
        let expected_height = latest.header.height + 1;
        if block.header.height != expected_height {
            return Err(ChainError::InvalidHeight {
                expected: expected_height,
                found: block.header.height,
            });
        }

        // 2. Verify previous block hash
        let expected_prev_hash = latest.header.block_hash();
        if block.header.prev_block_hash != expected_prev_hash {
            return Err(ChainError::InvalidPrevHash {
                expected: hex::encode(expected_prev_hash),
                found: hex::encode(block.header.prev_block_hash),
            });
        }

        // 3. Verify monotonic timestamp
        if block.header.timestamp_ms <= latest.header.timestamp_ms {
            return Err(ChainError::InvalidTimestamp {
                block: block.header.timestamp_ms,
                prev: latest.header.timestamp_ms,
            });
        }

        // 4. Verify transactions (signatures, no duplicates, nonces) and
        // compute tx_root
        self.validate_transactions(&block.transactions)?;
        let tx_leaf_hashes: Vec<[u8; 32]> = block
            .transactions
            .iter()
            .map(|tx| tx.tx_leaf_hash())
            .collect();
        let tx_tree = MerkleTree::new(tx_leaf_hashes);
        if tx_tree.root() != block.header.tx_root {
            return Err(ChainError::InvalidMerkleRoot {
                expected: hex::encode(tx_tree.root()),
                found: hex::encode(block.header.tx_root),
            });
        }

        // 5. Verify prospective cumulative state_root. Suffix-only
        // recomputation from the committed tree (see
        // MerkleTree::root_with_appended): vetting a proposal no
        // longer clones and rehashes the whole commitment history.
        let appended: Vec<[u8; 32]> = block
            .transactions
            .iter()
            .map(|tx| hash_leaf(&tx.commitment))
            .collect();
        let prospective_root = self.state_merkle_tree.root_with_appended(&appended);
        if prospective_root != block.header.state_root {
            return Err(ChainError::InvalidStateRoot {
                expected: hex::encode(prospective_root),
                found: hex::encode(block.header.state_root),
            });
        }

        // 6. Validate a rotation payload structurally (quorum authorization
        // comes from the endorsements, verified at commit time). Rotation
        // requires a well-formed set; version 1/2 blocks never carry one.
        if let Some(keys) = &block.header.next_validators {
            if block.header.version < 3 {
                return Err(ChainError::InvalidRotation(format!(
                    "rotation payload in version {} block (requires v3+)",
                    block.header.version
                )));
            }
            ValidatorSet::new(keys.clone())
                .map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        }

        // 7. Version: never below the parent's, so a chain that reached
        // signed block time (v4) cannot be extended with unsigned-time v2/v3
        // blocks, and never above what this build can verify.
        if block.header.version < latest.header.version || block.header.version > PROTOCOL_VERSION {
            return Err(ChainError::InvalidVersion {
                found: block.header.version,
                min: latest.header.version,
                max: PROTOCOL_VERSION,
            });
        }

        Ok(())
    }

    fn commit_block_internal(
        &mut self,
        block: CipherChainBlock,
        persist: bool,
    ) -> Result<(), ChainError> {
        self.check_block(&block)?;

        // 6. Verify validator quorum signatures
        self.validator_set.verify_header_signatures(&block.header)?;

        // 7. Persist block + nonce table if disk backing is enabled
        if persist {
            if let Some(ref path) = self.storage_path.clone() {
                self.persist_block(&block, path)?;
            }
        }

        // 8. Commit state transitions to memory indexes. The prospective
        // roots were validated by check_block; recompute them here for apply
        // (check_block is pure and returns nothing to keep proposal vetting
        // side-effect free).
        let mut prospective_commitments = self.cumulative_commitments.clone();
        for tx in &block.transactions {
            prospective_commitments.push(hash_leaf(&tx.commitment));
        }
        let block_hash = block.header.block_hash();
        for (idx, tx) in block.transactions.iter().enumerate() {
            let record = CommitmentRecord {
                height: block.header.height,
                block_hash,
                tx_index: idx,
                timestamp_ms: block.header.timestamp_ms,
                vault_id: tx.vault_id,
                salt: tx.salt,
                head_cid: tx.head_cid,
            };
            self.commitments_index.insert(tx.commitment, record);
            if tx.version < 2 {
                self.cid_to_commitment.insert(tx.head_cid, tx.commitment);
            }
            self.nonces.insert(tx.client_pubkey, tx.nonce);
        }

        self.cumulative_commitments = prospective_commitments.clone();
        self.state_merkle_tree = MerkleTree::new(prospective_commitments);
        let rotation = block.header.next_validators.clone();
        self.blocks.push(block);

        // 9. Apply a committed rotation: the active set for the NEXT height
        // is the quorum-certified new set. The payload was structurally
        // validated by check_block; rotation to the identical set is a
        // harmless no-op.
        if let Some(keys) = rotation {
            self.validator_set =
                ValidatorSet::new(keys).map_err(|e| ChainError::InvalidRotation(e.to_string()))?;
        }
        Ok(())
    }

    /// Validates a block's transactions against committed state and against
    /// each other (review CC-08): signatures, no repeated transaction, and
    /// per-client nonces strictly increasing across the committed table and
    /// the earlier transactions of the same block. The Merkle tree pairs an
    /// odd node with itself, so a block with a duplicated tail can carry the
    /// genuine block's roots, header and hash; every such block repeats a
    /// transaction, so it is rejected here.
    fn validate_transactions(&self, txs: &[CommitmentTx]) -> Result<(), ChainError> {
        let mut leaves = HashSet::with_capacity(txs.len());
        let mut in_block: HashMap<[u8; 32], u64> = HashMap::new();
        for tx in txs {
            tx.verify_signature(&self.chain_id)?;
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

    fn persist_block(&self, block: &CipherChainBlock, base_dir: &Path) -> Result<(), ChainError> {
        let blocks_dir = base_dir.join("blocks");
        if !blocks_dir.exists() {
            fs::create_dir_all(&blocks_dir).map_err(|e| ChainError::Io(e.to_string()))?;
        }
        let file_path = blocks_dir.join(format!("{:012}.json", block.header.height));
        let serialized = serde_json::to_string_pretty(block)
            .map_err(|e| ChainError::Serialization(e.to_string()))?;
        write_atomic(&file_path, serialized.as_bytes())
    }

    /// Persists the genesis validator set beside the blocks (same hex-array
    /// JSON shape as operator `validators.json`).
    fn write_genesis_validators(dir: &Path, set: &ValidatorSet) -> Result<(), ChainError> {
        let raw: Vec<String> = set.validators().iter().map(hex::encode).collect();
        let json = serde_json::to_string_pretty(&raw)
            .map_err(|e| ChainError::Serialization(e.to_string()))?;
        write_atomic(&dir.join(GENESIS_VALIDATORS_FILE), json.as_bytes())
    }

    /// Loads the genesis validator record. `Ok(None)` when the chain dir
    /// predates rotation support (callers fall back to their configured set,
    /// which equals the genesis set on never-rotated chains).
    pub fn read_genesis_validators(dir: &Path) -> Result<Option<ValidatorSet>, ChainError> {
        let path = dir.join(GENESIS_VALIDATORS_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let json = fs::read_to_string(&path).map_err(|e| ChainError::Io(e.to_string()))?;
        let raw: Vec<String> =
            serde_json::from_str(&json).map_err(|e| ChainError::Serialization(e.to_string()))?;
        let mut keys = Vec::with_capacity(raw.len());
        for (i, h) in raw.iter().enumerate() {
            let bytes = hex::decode(h.trim().trim_start_matches("0x"))
                .map_err(|e| ChainError::Serialization(format!("genesis set entry {i}: {e}")))?;
            if bytes.len() != 32 {
                return Err(ChainError::Serialization(format!(
                    "genesis set entry {i} must be 32 bytes"
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            keys.push(arr);
        }
        ValidatorSet::new(keys)
            .map(Some)
            .map_err(|e| ChainError::InvalidRotation(e.to_string()))
    }

    /// Queries cryptographic inclusion proof for an anchored commitment.
    pub fn get_proof_for_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<AnchorProofResponse, ChainError> {
        let record = self
            .commitments_index
            .get(commitment)
            .ok_or_else(|| ChainError::CommitmentNotFound(hex::encode(commitment)))?;

        let block = self
            .blocks
            .iter()
            .find(|b| b.header.height == record.height)
            .ok_or(ChainError::BlockNotFound(record.height))?;

        let tx_leaf_hashes: Vec<[u8; 32]> = block
            .transactions
            .iter()
            .map(|tx| tx.tx_leaf_hash())
            .collect();
        let tx_tree = MerkleTree::new(tx_leaf_hashes);

        let tx_proof = tx_tree
            .generate_proof(record.tx_index)
            .ok_or_else(|| ChainError::InvalidInclusionProof("Proof generation failed".into()))?;
        let tx = block
            .transactions
            .get(record.tx_index)
            .cloned()
            .ok_or_else(|| ChainError::InvalidInclusionProof("Indexed tx missing".into()))?;

        Ok(AnchorProofResponse {
            format_version: crate::types::PROOF_FORMAT_VERSION,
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
            validator_signatures_count: block.header.signatures.len(),
        })
    }

    /// Queries cryptographic inclusion proof by vault snapshot head CID.
    pub fn get_proof_for_head_cid(
        &self,
        head_cid: &[u8; 32],
    ) -> Result<AnchorProofResponse, ChainError> {
        let commitment = self
            .cid_to_commitment
            .get(head_cid)
            .ok_or_else(|| ChainError::CommitmentNotFound(hex::encode(head_cid)))?;
        self.get_proof_for_commitment(commitment)
    }
}
