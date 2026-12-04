//! Read-only projection of the local ledger for Explorer surfaces.

use anyhow::{bail, Context, Result};
use ciphervault_chain::{ChainError, CipherChainBlock, SovereignLedger, SOVEREIGN_CHAIN_ID_STR};

#[derive(Clone, serde::Serialize)]
pub(crate) struct ExplorerBlock {
    pub height: u64,
    pub hash: String,
    pub timestamp_ms: u64,
    pub timestamp_signed: bool,
    pub signatures: usize,
    pub commitments: usize,
}

impl From<&CipherChainBlock> for ExplorerBlock {
    fn from(block: &CipherChainBlock) -> Self {
        Self {
            height: block.header.height,
            hash: hex::encode(block.header.block_hash()),
            timestamp_ms: block.header.timestamp_ms,
            timestamp_signed: block.header.timestamp_is_signed(),
            signatures: block.header.signatures.len(),
            commitments: block.transactions.len(),
        }
    }
}

#[derive(serde::Serialize)]
pub(crate) struct ExplorerBlockDetail {
    pub block: ExplorerBlock,
    pub parent_hash: String,
    pub transaction_root: String,
    pub signers: Vec<String>,
    pub commitments: Vec<String>,
    pub inclusion: Option<ExplorerInclusion>,
}

#[derive(serde::Serialize)]
pub(crate) struct ExplorerInclusion {
    pub commitment: String,
    pub index: usize,
    pub proof_steps: usize,
}

#[derive(serde::Serialize)]
pub(crate) struct ChainExplorer {
    pub state: &'static str,
    pub chain_id: &'static str,
    pub solo: bool,
    pub blocks: Vec<ExplorerBlock>,
    pub detail: Option<ExplorerBlockDetail>,
}

enum BlockQuery {
    Height(u64),
    Digest([u8; 32]),
}

fn parse_query(raw: &str) -> Result<BlockQuery> {
    let raw = raw.trim();
    let digest = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if digest.len() == 64 {
        let mut bytes = [0; 32];
        hex::decode_to_slice(digest, &mut bytes).context("Invalid block hash or commitment")?;
        return Ok(BlockQuery::Digest(bytes));
    }
    let height = raw.trim_start_matches('#');
    if !height.is_empty() && height.bytes().all(|value| value.is_ascii_digit()) {
        return Ok(BlockQuery::Height(
            height.parse().context("Invalid block height")?,
        ));
    }
    bail!("Enter a block height, 64-character block hash, or opaque commitment");
}

pub(crate) fn read_chain_explorer(query: Option<&str>) -> Result<ChainExplorer> {
    read_chain_explorer_at(&crate::util::get_vault_directory().join("chain"), query)
}

pub(crate) fn read_chain_explorer_at(
    chain_dir: &std::path::Path,
    query: Option<&str>,
) -> Result<ChainExplorer> {
    let query = query.map(parse_query).transpose()?;
    let mut view = ChainExplorer {
        state: "empty",
        chain_id: SOVEREIGN_CHAIN_ID_STR,
        solo: false,
        blocks: Vec::new(),
        detail: None,
    };
    if !chain_dir.join("blocks").is_dir() {
        return Ok(view);
    }
    let genesis = match SovereignLedger::read_genesis_validators(chain_dir)? {
        Some(set) => set,
        None => super::anchor::read_configured_validator_set(chain_dir)?
            .context("The local ledger has no saved validator set")?,
    };
    let ledger = SovereignLedger::open(SOVEREIGN_CHAIN_ID_STR, genesis.clone(), chain_dir)
        .context("The local CipherChain ledger could not be verified")?;
    view.state = "ready";
    view.solo = genesis.len() == 1
        && ledger.validator_set().len() == 1
        && ledger.blocks().iter().all(|block| {
            block
                .header
                .next_validators
                .as_ref()
                .is_none_or(|keys| keys.len() == 1)
        });
    view.blocks = ledger
        .blocks()
        .iter()
        .rev()
        .take(20)
        .map(ExplorerBlock::from)
        .collect();
    if let Some(query) = query {
        let mut inclusion = None;
        let block = match query {
            BlockQuery::Height(height) => ledger.block_at_height(height),
            BlockQuery::Digest(digest) => {
                let block = ledger
                    .blocks()
                    .iter()
                    .find(|block| block.header.block_hash() == digest);
                if block.is_some() {
                    block
                } else {
                    match ledger.get_proof_for_commitment(&digest) {
                        Ok(proof) => {
                            let tx = proof.tx.as_ref().context("Missing committed transaction")?;
                            anyhow::ensure!(
                                tx.commitment == digest
                                    && proof.tx_index == proof.tx_proof.leaf_index
                                    && tx.tx_leaf_hash() == proof.tx_proof.leaf_hash
                                    && proof.tx_proof.verify_bound(&proof.header.tx_root),
                                "The local commitment proof did not verify"
                            );
                            inclusion = Some(ExplorerInclusion {
                                commitment: hex::encode(digest),
                                index: proof.tx_index,
                                proof_steps: proof.tx_proof.steps.len(),
                            });
                            ledger.block_at_height(proof.height)
                        }
                        Err(ChainError::CommitmentNotFound(_)) => None,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        };
        if let Some(block) = block {
            view.detail = Some(ExplorerBlockDetail {
                block: ExplorerBlock::from(block),
                parent_hash: hex::encode(block.header.prev_block_hash),
                transaction_root: hex::encode(block.header.tx_root),
                signers: block
                    .header
                    .signatures
                    .iter()
                    .take(64)
                    .map(|sig| hex::encode(sig.validator))
                    .collect(),
                commitments: block
                    .transactions
                    .iter()
                    .take(64)
                    .map(|tx| hex::encode(tx.commitment))
                    .collect(),
                inclusion,
            });
        } else {
            view.state = "not_found";
        }
    }
    Ok(view)
}

/// v5 block projection for the Explorer surface.
#[derive(Clone, serde::Serialize)]
pub(crate) struct V5ExplorerBlock {
    pub height: u64,
    pub hash: String,
    pub timestamp_ms: u64,
    pub timestamp_signed: bool,
    pub signatures: usize,
    pub commitments: usize,
}

impl From<&ciphervault_chain::CipherChainBlockV5> for V5ExplorerBlock {
    fn from(block: &ciphervault_chain::CipherChainBlockV5) -> Self {
        Self {
            height: block.header.height,
            hash: hex::encode(block.header.block_hash()),
            timestamp_ms: block.header.timestamp_ms,
            timestamp_signed: true,
            signatures: block.header.hybrid_signatures.len(),
            commitments: block.transactions.len(),
        }
    }
}

#[derive(serde::Serialize)]
pub(crate) struct V5ExplorerBlockDetail {
    pub block: V5ExplorerBlock,
    pub parent_hash: String,
    pub transaction_root: String,
    pub signers: Vec<String>,
    pub commitments: Vec<String>,
    pub inclusion: Option<ExplorerInclusion>,
}

#[derive(serde::Serialize)]
pub(crate) struct V5ChainExplorer {
    pub state: &'static str,
    pub chain_id: &'static str,
    pub solo: bool,
    pub blocks: Vec<V5ExplorerBlock>,
    pub detail: Option<V5ExplorerBlockDetail>,
}

pub(crate) fn read_chain_explorer_v5(query: Option<&str>) -> Result<V5ChainExplorer> {
    read_chain_explorer_v5_at(&crate::util::get_vault_directory().join("chain"), query)
}

pub(crate) fn read_chain_explorer_v5_at(
    chain_dir: &std::path::Path,
    query: Option<&str>,
) -> Result<V5ChainExplorer> {
    use ciphervault_chain::{CipherChainBlockV5, SovereignLedgerV5};
    let query = query.map(parse_query).transpose()?;
    let mut view = V5ChainExplorer {
        state: "empty",
        chain_id: SOVEREIGN_CHAIN_ID_STR,
        solo: false,
        blocks: Vec::new(),
        detail: None,
    };
    if !chain_dir.join("blocks").is_dir() {
        return Ok(view);
    }
    let ledger = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, chain_dir.to_path_buf())
        .context("The local CipherChain v5 ledger could not be verified")?;
    view.state = "ready";
    view.solo = ledger.validator_set().len() == 1;
    view.blocks = ledger
        .blocks()
        .iter()
        .rev()
        .take(20)
        .map(V5ExplorerBlock::from)
        .collect();
    if let Some(query) = query {
        let mut inclusion = None;
        let block: Option<&CipherChainBlockV5> = match query {
            BlockQuery::Height(height) => ledger.block_at_height(height),
            BlockQuery::Digest(digest) => {
                let by_hash = ledger
                    .blocks()
                    .iter()
                    .find(|block| block.header.block_hash() == digest);
                if by_hash.is_some() {
                    by_hash
                } else {
                    match ledger.anchor_proof(&digest) {
                        Ok(proof) => {
                            let tx = proof.tx.as_ref().context("Missing committed transaction")?;
                            anyhow::ensure!(
                                tx.commitment == digest
                                    && proof.tx_index == proof.tx_proof.leaf_index
                                    && tx.tx_leaf_hash() == proof.tx_proof.leaf_hash
                                    && proof.tx_proof.verify_bound(&proof.header.tx_root),
                                "The local v5 commitment proof did not verify"
                            );
                            inclusion = Some(ExplorerInclusion {
                                commitment: hex::encode(digest),
                                index: proof.tx_index,
                                proof_steps: proof.tx_proof.steps.len(),
                            });
                            ledger.block_at_height(proof.height)
                        }
                        Err(ChainError::CommitmentNotFound(_)) => None,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        };
        if let Some(block) = block {
            view.detail = Some(V5ExplorerBlockDetail {
                block: V5ExplorerBlock::from(block),
                parent_hash: hex::encode(block.header.prev_block_hash),
                transaction_root: hex::encode(block.header.tx_root),
                signers: block
                    .header
                    .hybrid_signatures
                    .iter()
                    .take(64)
                    .map(|sig| hex::encode(sig.validator))
                    .collect(),
                commitments: block
                    .transactions
                    .iter()
                    .take(64)
                    .map(|tx| hex::encode(tx.commitment))
                    .collect(),
                inclusion,
            });
        } else {
            view.state = "not_found";
        }
    }
    Ok(view)
}

#[cfg(test)]
mod v5_tests {
    use super::*;
    use ciphervault_chain::{
        CommitmentTx, ConsensusSigner, HybridConsensusSigner, SovereignLedgerV5, ValidatorSetV5,
    };

    #[test]
    fn v5_explorer_reads_height_and_commitment() {
        let dir = std::env::temp_dir().join(format!("cv-v5-explorer-{}", rand::random::<u128>()));
        let signer = HybridConsensusSigner::from_seeds([4u8; 32], [0x44; 32]);
        let tx_signer = ConsensusSigner::generate();
        let set = ValidatorSetV5::new(vec![signer.validator_key()]).unwrap();
        let mut ledger = SovereignLedgerV5::create_genesis(
            "ciphervault-sovereign-1",
            set,
            &[&signer],
            1_000,
            Some(dir.clone()),
        )
        .unwrap();
        let salt = [0x11; 32];
        let head = [0x22; 32];
        let commitment = CommitmentTx::calculate_commitment(&salt, &head);
        let mut tx = CommitmentTx {
            version: 0,
            vault_id: [0x33; 32],
            salt,
            head_cid: head,
            commitment,
            client_pubkey: tx_signer.public_key(),
            signature: [0u8; 64],
            nonce: 1,
            timestamp_ms: 1_001,
        };
        tx_signer.sign_tx_v5(&mut tx, "ciphervault-sovereign-1");
        let block = ledger
            .propose_block(&signer, vec![tx], 1_001, None)
            .unwrap();
        ledger.commit_block(block).unwrap();

        let by_height = read_chain_explorer_v5_at(&dir, Some("1")).unwrap();
        assert_eq!(by_height.state, "ready");
        assert_eq!(by_height.detail.as_ref().unwrap().block.height, 1);
        let by_commitment =
            read_chain_explorer_v5_at(&dir, Some(&hex::encode(commitment))).unwrap();
        assert!(by_commitment.detail.as_ref().unwrap().inclusion.is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
