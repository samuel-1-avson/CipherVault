//! Sovereign v5 ledger lifecycle: genesis, commit, rotation, reload.

use ciphervault_chain::{
    hash_leaf, ChainError, CipherChainBlockV5, CommitmentTx, ConsensusSigner,
    HybridConsensusSigner, InitialStateV5, MerkleTree, SovereignLedger, SovereignLedgerV5,
    SovereignLightClientV5, ValidatorSet, ValidatorSetV5, EMPTY_TREE_ROOT,
    V5_GENESIS_VALIDATORS_FILE, V5_INITIAL_STATE_FILE,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

fn make_signers(start: u8, count: u8) -> Vec<HybridConsensusSigner> {
    (0..count)
        .map(|i| {
            let n = start + i;
            HybridConsensusSigner::from_seeds([n; 32], [0x80 + n; 32])
        })
        .collect()
}

fn set(signers: &[HybridConsensusSigner]) -> ValidatorSetV5 {
    ValidatorSetV5::new(
        signers
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap()
}

fn genesis(
    signers: &[HybridConsensusSigner],
    path: Option<std::path::PathBuf>,
) -> SovereignLedgerV5 {
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    SovereignLedgerV5::create_genesis(
        "ciphervault-sovereign-v5-test",
        set(signers),
        &refs,
        1_000,
        path,
    )
    .unwrap()
}

fn sign_at(block: &mut CipherChainBlockV5, signers: &[HybridConsensusSigner], timestamp: u64) {
    for signer in signers {
        block
            .header
            .hybrid_signatures
            .push(signer.sign_header_at(&block.header, timestamp).unwrap());
    }
}

#[test]
fn v5_genesis_commit_and_quorum() {
    let signers = make_signers(1, 4);
    let mut ledger = genesis(&signers, None);
    assert_eq!(ledger.height(), 0);
    assert_eq!(ledger.validator_set().len(), 4);

    let mut block = ledger
        .propose_block(&signers[0], vec![], 1_001, None)
        .unwrap();
    // The proposer already signed; a quorum of 3 needs two more.
    sign_at(&mut block, &signers[1..3], 1_001);
    ledger.commit_block(block).unwrap();
    assert_eq!(ledger.height(), 1);
    assert_eq!(ledger.latest_block().header.hybrid_signatures.len(), 3);

    let mut block = ledger
        .propose_block(&signers[1], vec![], 1_002, None)
        .unwrap();
    sign_at(&mut block, &signers[2..3], 1_002);
    assert!(matches!(
        ledger.commit_block(block),
        Err(ChainError::InsufficientQuorum { .. })
    ));
}

#[test]
fn v5_rotation_takes_effect_for_the_next_height() {
    let old = make_signers(1, 4);
    let new = make_signers(20, 3);
    let mut ledger = genesis(&old, None);

    let mut block = ledger
        .propose_block(
            &old[0],
            vec![],
            1_001,
            Some(new.iter().map(|s| s.validator_key()).collect()),
        )
        .unwrap();
    sign_at(&mut block, &old[1..3], 1_001);
    ledger.commit_block(block).unwrap();
    assert_eq!(ledger.validator_set().len(), 3);
    assert_eq!(ledger.validator_set().set_hash(), set(&new).set_hash());

    // The next block must come from the new set.
    let mut block = ledger.propose_block(&new[0], vec![], 1_002, None).unwrap();
    sign_at(&mut block, &new[1..3], 1_002);
    ledger.commit_block(block).unwrap();
    assert_eq!(ledger.height(), 2);
}

#[test]
fn v5_persistence_reloads_and_reverifies() {
    let root = std::env::temp_dir().join(format!("cv-ledger-v5-{}", rand::random::<u128>()));
    let signers = make_signers(1, 4);
    let mut ledger = genesis(&signers, Some(root.clone()));

    let mut block = ledger
        .propose_block(&signers[0], vec![], 1_001, None)
        .unwrap();
    sign_at(&mut block, &signers[1..3], 1_001);
    let committed_hash = block.header.block_hash();
    ledger.commit_block(block).unwrap();
    let set_hash = ledger.validator_set().set_hash();
    drop(ledger);

    let loaded = SovereignLedgerV5::load("ciphervault-sovereign-v5-test", root.clone()).unwrap();
    assert_eq!(loaded.height(), 1);
    assert_eq!(loaded.latest_block().header.block_hash(), committed_hash);
    assert_eq!(loaded.validator_set().set_hash(), set_hash);
    assert_eq!(loaded.latest_block().header.hybrid_signatures.len(), 3);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn v4_to_v5_activation_links_parent_and_reloads() {
    let ed: Vec<_> = (1..=3)
        .map(|i| ConsensusSigner::from_bytes(&[i; 32]))
        .collect();
    let ed_set = ValidatorSet::new(ed.iter().map(ConsensusSigner::public_key).collect()).unwrap();
    let ed_refs: Vec<&ConsensusSigner> = ed.iter().collect();
    let v4 = SovereignLedger::create_genesis(
        "ciphervault-sovereign-v5-test",
        ed_set,
        &ed_refs,
        1_000,
        None,
    )
    .unwrap();

    let v5_signers = make_signers(30, 4);
    let root = std::env::temp_dir().join(format!("cv-activate-v5-{}", rand::random::<u128>()));
    let refs: Vec<&HybridConsensusSigner> = v5_signers.iter().collect();
    let mut v5 = SovereignLedgerV5::create_activation(
        "ciphervault-sovereign-v5-test",
        set(&v5_signers),
        &refs,
        1_001,
        v4.height(),
        v4.latest_block().header.block_hash(),
        v4.state_root(),
        v4.cumulative_commitments().to_vec(),
        Vec::new(),
        v4.nonce_table().clone(),
        Some(root.clone()),
    )
    .unwrap();
    assert_eq!(v5.height(), 1);
    assert_eq!(
        v5.latest_block().header.prev_block_hash,
        v4.latest_block().header.block_hash()
    );

    let mut block = v5
        .propose_block(&v5_signers[0], vec![], 1_002, None)
        .unwrap();
    sign_at(&mut block, &v5_signers[1..3], 1_002);
    let hash = block.header.block_hash();
    v5.commit_block(block).unwrap();
    drop(v5);

    let loaded = SovereignLedgerV5::load("ciphervault-sovereign-v5-test", root.clone()).unwrap();
    assert_eq!(loaded.height(), 2);
    assert_eq!(loaded.latest_block().header.block_hash(), hash);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn v5_anchor_proof_verifies_with_cvsp_header() {
    let signers = make_signers(1, 4);
    let mut ledger = genesis(&signers, None);
    let client = ConsensusSigner::generate();
    let salt = [0xaa; 32];
    let head = [0x55; 32];
    let commitment = CommitmentTx::calculate_commitment(&salt, &head);
    let mut tx = CommitmentTx {
        version: 0,
        vault_id: [0x11; 32],
        salt,
        head_cid: head,
        commitment,
        client_pubkey: [0u8; 32],
        signature: [0u8; 64],
        nonce: 1,
        timestamp_ms: 1_001,
    };
    client.sign_tx_v5(&mut tx, "ciphervault-sovereign-v5-test");

    let mut block = ledger
        .propose_block(&signers[0], vec![tx], 1_001, None)
        .unwrap();
    sign_at(&mut block, &signers[1..3], 1_001);
    ledger.commit_block(block).unwrap();

    let proof = ledger.anchor_proof(&commitment).unwrap();
    let light = SovereignLightClientV5::new("ciphervault-sovereign-v5-test", set(&signers));
    let result = light.verify_anchor(&head, &salt, &proof).unwrap();
    assert!(result.verified);
    assert_eq!(result.height, 1);
    assert_eq!(result.signatures_verified, 3);
    assert!(result.timestamp_signed);
}

#[test]
fn v5_light_client_verifies_and_advances_rotation() {
    let old = make_signers(1, 4);
    let new = make_signers(20, 3);
    let mut ledger = genesis(&old, None);
    let mut client = SovereignLightClientV5::new("ciphervault-sovereign-v5-test", set(&old));

    assert_eq!(
        client.verify_header(&ledger.latest_block().header).unwrap(),
        4
    );

    let mut rotation = ledger
        .propose_block(
            &old[0],
            vec![],
            1_001,
            Some(new.iter().map(|s| s.validator_key()).collect()),
        )
        .unwrap();
    sign_at(&mut rotation, &old[1..3], 1_001);
    client.advance_to_rotation(&rotation.header).unwrap();
    assert_eq!(client.trusted_set().set_hash(), set(&new).set_hash());

    ledger.commit_block(rotation).unwrap();
    assert_eq!(ledger.validator_set().set_hash(), set(&new).set_hash());
}

#[test]
fn v5_rejects_cross_set_and_tampered_blocks() {
    let signers = make_signers(1, 4);
    let other = make_signers(10, 1);
    let ledger = genesis(&signers, None);
    let mut block = ledger
        .propose_block(&signers[0], vec![], 1_001, None)
        .unwrap();

    let mut wrong_set = block.clone();
    wrong_set.header.validator_set_hash = set(&other).set_hash();
    assert!(matches!(
        ledger.check_block(&wrong_set),
        Err(ChainError::InvalidSignature(_))
    ));

    block.header.timestamp_ms = 999;
    assert!(matches!(
        ledger.check_block(&block),
        Err(ChainError::InvalidTimestamp { .. })
    ));
}

#[test]
fn v5_check_block_rejects_a_foreign_chain_id() {
    let signers = make_signers(1, 4);
    let ledger = genesis(&signers, None);
    let mut block = ledger
        .propose_block(&signers[0], vec![], 1_001, None)
        .unwrap();
    block.header.chain_id = "foreign-chain".to_string();

    assert!(matches!(
        ledger.check_block(&block),
        Err(ChainError::InvalidGenesis(_))
    ));
}

#[test]
fn v5_load_rejects_a_foreign_chain_id() {
    let signers = make_signers(1, 4);
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    let root =
        std::env::temp_dir().join(format!("cv-ledger-v5-foreign-{}", rand::random::<u128>()));
    SovereignLedgerV5::create_genesis(
        "foreign-chain",
        set(&signers),
        &refs,
        1_000,
        Some(root.clone()),
    )
    .unwrap();

    assert!(matches!(
        SovereignLedgerV5::load("ciphervault-sovereign-v5-test", root.clone()),
        Err(ChainError::InvalidGenesis(_))
    ));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn v5_assemble_genesis_rejects_noncanonical_fields() {
    let signers = make_signers(1, 4);
    let ledger = genesis(&signers, None);
    let original = ledger.latest_block().header.clone();
    let signatures = original.hybrid_signatures.clone();
    let chain_id = "ciphervault-sovereign-v5-test";

    let mut wrong_chain = original.clone();
    wrong_chain.chain_id = "foreign-chain".to_string();
    assert!(matches!(
        SovereignLedgerV5::assemble_genesis(
            chain_id,
            set(&signers),
            wrong_chain,
            signatures.clone(),
            None
        ),
        Err(ChainError::InvalidGenesis(_))
    ));

    let mut nonzero_prev = original.clone();
    nonzero_prev.prev_block_hash = [0x11; 32];
    assert!(matches!(
        SovereignLedgerV5::assemble_genesis(
            chain_id,
            set(&signers),
            nonzero_prev,
            signatures.clone(),
            None
        ),
        Err(ChainError::InvalidGenesis(_))
    ));

    let mut nonempty_tx_root = original.clone();
    nonempty_tx_root.tx_root = [0x22; 32];
    assert!(matches!(
        SovereignLedgerV5::assemble_genesis(
            chain_id,
            set(&signers),
            nonempty_tx_root,
            signatures.clone(),
            None
        ),
        Err(ChainError::InvalidGenesis(_))
    ));

    let mut nonempty_state_root = original.clone();
    nonempty_state_root.state_root = [0x33; 32];
    assert!(matches!(
        SovereignLedgerV5::assemble_genesis(
            chain_id,
            set(&signers),
            nonempty_state_root,
            signatures.clone(),
            None
        ),
        Err(ChainError::InvalidGenesis(_))
    ));

    let mut rotation = original;
    rotation.next_validator_keys = Some(vec![signers[0].validator_key()]);
    assert!(matches!(
        SovereignLedgerV5::assemble_genesis(chain_id, set(&signers), rotation, signatures, None),
        Err(ChainError::InvalidGenesis(_))
    ));
}

#[test]
fn v5_transaction_domain_rejects_cross_suite_signatures() {
    let chain_id = "ciphervault-sovereign-v5-test";
    let signer = ConsensusSigner::generate();
    let salt = [0x11u8; 32];
    let head = [0x22u8; 32];
    let commitment = CommitmentTx::calculate_commitment(&salt, &head);
    let mut tx = CommitmentTx {
        version: 0,
        vault_id: [0x33u8; 32],
        salt,
        head_cid: head,
        commitment,
        client_pubkey: [0u8; 32],
        signature: [0u8; 64],
        nonce: 1,
        timestamp_ms: 1_001,
    };

    signer.sign_tx(&mut tx, chain_id);
    assert!(tx.verify_signature(chain_id).is_ok());
    assert!(tx.verify_signature_v5(chain_id).is_err());

    signer.sign_tx_v5(&mut tx, chain_id);
    assert!(tx.verify_signature_v5(chain_id).is_ok());
    assert!(tx.verify_signature(chain_id).is_err());
}

#[test]
fn v5_activation_imports_nonces_and_rejects_v4_replay() {
    let chain_id = "ciphervault-sovereign-v5-test";
    let signers = make_signers(40, 4);
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    let root = std::env::temp_dir().join(format!("cv-v5-nonces-{}", rand::random::<u128>()));
    let client = ConsensusSigner::generate();
    let client_pk = client.public_key();
    let mut imported_nonces = HashMap::new();
    imported_nonces.insert(client_pk, 7u64);
    let known_commitment = [0x99u8; 32];

    let ledger = SovereignLedgerV5::create_activation(
        chain_id,
        set(&signers),
        &refs,
        1_001,
        0,
        [0x44u8; 32],
        EMPTY_TREE_ROOT,
        Vec::new(),
        vec![known_commitment],
        imported_nonces,
        Some(root.clone()),
    )
    .unwrap();
    assert_eq!(ledger.last_nonce(&client_pk), 7);

    let salt = [0x55u8; 32];
    let head = [0x66u8; 32];
    let mut replay = CommitmentTx {
        version: 0,
        vault_id: [0x77u8; 32],
        salt,
        head_cid: head,
        commitment: CommitmentTx::calculate_commitment(&salt, &head),
        client_pubkey: [0u8; 32],
        signature: [0u8; 64],
        nonce: 7,
        timestamp_ms: 1_002,
    };
    client.sign_tx_v5(&mut replay, chain_id);
    assert!(matches!(
        ledger.propose_block(&signers[0], vec![replay], 1_002, None),
        Err(ChainError::StaleNonce { .. })
    ));

    let mut duplicate = CommitmentTx {
        version: 2,
        vault_id: [0xaa; 32],
        salt: [0u8; 32],
        head_cid: [0u8; 32],
        commitment: known_commitment,
        client_pubkey: [0u8; 32],
        signature: [0u8; 64],
        nonce: 8,
        timestamp_ms: 1_003,
    };
    client.sign_tx_v5(&mut duplicate, chain_id);
    assert!(matches!(
        ledger.propose_block(&signers[0], vec![duplicate], 1_003, None),
        Err(ChainError::DuplicateCommitment(_))
    ));

    drop(ledger);
    let loaded = SovereignLedgerV5::load(chain_id, root.clone()).unwrap();
    assert_eq!(loaded.last_nonce(&client_pk), 7);
    std::fs::remove_dir_all(root).unwrap();
}

const BOOT_CHAIN: &str = "ciphervault-sovereign-v5-test";

/// Activation-boundary state as a v4 chain hands it over: three commitment
/// leaves with their raw keys and a two-client nonce table, in the
/// canonical (sorted) on-disk order.
fn activation_origin() -> (InitialStateV5, HashMap<[u8; 32], u64>) {
    let commitment_keys: Vec<[u8; 32]> = (1..=3u8).map(|k| [k; 32]).collect();
    let commitments = commitment_keys
        .iter()
        .map(|key| hash_leaf(&key[..]))
        .collect();
    let nonces: HashMap<[u8; 32], u64> = [([0x21u8; 32], 5u64), ([0x22u8; 32], 9u64)]
        .into_iter()
        .collect();
    let mut table: Vec<([u8; 32], u64)> = nonces.iter().map(|(k, n)| (*k, *n)).collect();
    table.sort();
    let state = InitialStateV5 {
        commitments,
        commitment_keys,
        nonces: table,
    };
    (state, nonces)
}

/// An in-memory activation-rooted history: the activation block at height
/// 8 under `signers[0..4]`, then block 9, which rotates `signers[3]` out
/// for `signers[4]`, then block 10, which verifies only under the rotated
/// set.
fn activation_history(
    signers: &[HybridConsensusSigner],
) -> (InitialStateV5, Vec<CipherChainBlockV5>, SovereignLedgerV5) {
    let (state, nonces) = activation_origin();
    let founders: Vec<&HybridConsensusSigner> = signers[..4].iter().collect();
    let mut ledger = SovereignLedgerV5::create_activation(
        BOOT_CHAIN,
        set(&signers[..4]),
        &founders,
        1_000,
        7,
        [0x44; 32],
        MerkleTree::new(state.commitments.clone()).root(),
        state.commitments.clone(),
        state.commitment_keys.clone(),
        nonces,
        None,
    )
    .unwrap();
    let rotated = [&signers[0], &signers[1], &signers[2], &signers[4]]
        .iter()
        .map(|signer| signer.validator_key())
        .collect();
    let mut block = ledger
        .propose_block(&signers[0], vec![], 2_000, Some(rotated))
        .unwrap();
    sign_at(&mut block, &signers[1..3], 2_000);
    ledger.commit_block(block).unwrap();
    let mut block = ledger
        .propose_block(&signers[0], vec![], 3_000, None)
        .unwrap();
    sign_at(&mut block, &signers[1..2], 3_000);
    sign_at(&mut block, &signers[4..5], 3_000);
    ledger.commit_block(block).unwrap();
    assert_eq!(ledger.height(), 10);
    (state, ledger.blocks().to_vec(), ledger)
}

fn fresh_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("cv-v5-boot-{tag}-{}", rand::random::<u128>()))
}

fn assert_nothing_written(dir: &Path) {
    assert!(
        !dir.join("blocks").exists(),
        "{} gained blocks",
        dir.display()
    );
    assert!(!dir.join(V5_INITIAL_STATE_FILE).exists());
    assert!(!dir.join(V5_GENESIS_VALIDATORS_FILE).exists());
}

/// CHAIN-05 part 2: an operator with no v5 history builds its replica from
/// a peer's origin (activation-boundary state plus the first blocks),
/// verified against the set the operator pinned out of band.
#[test]
fn v5_bootstrap_verifies_an_activation_origin_and_reloads() {
    let signers = make_signers(50, 5);
    let (state, blocks, source) = activation_history(&signers);
    let dir = fresh_dir("activation");
    let ledger = SovereignLedgerV5::bootstrap(
        BOOT_CHAIN,
        set(&signers[..4]),
        state.clone(),
        blocks,
        dir.clone(),
    )
    .unwrap();
    assert_eq!(ledger.height(), 10);
    assert_eq!(
        ledger.latest_block().header.block_hash(),
        source.latest_block().header.block_hash()
    );
    assert_eq!(
        ledger.validator_set().set_hash(),
        source.validator_set().set_hash()
    );
    assert_eq!(ledger.state_root(), source.state_root());
    assert_eq!(ledger.last_nonce(&[0x22; 32]), 9);
    drop(ledger);

    // The directory holds the pinned set and the received boundary state,
    // so a restart replays from the activation block.
    let reloaded = SovereignLedgerV5::load(BOOT_CHAIN, dir.clone()).unwrap();
    assert_eq!(reloaded.height(), 10);
    assert_eq!(reloaded.blocks()[0].header.height, 8);
    assert_eq!(
        reloaded.latest_block().header.block_hash(),
        source.latest_block().header.block_hash()
    );
    assert_eq!(
        reloaded.validator_set().set_hash(),
        source.validator_set().set_hash()
    );
    assert_eq!(reloaded.last_nonce(&[0x22; 32]), 9);
    assert_eq!(SovereignLedgerV5::read_initial_state(&dir).unwrap(), state);
    std::fs::remove_dir_all(dir).unwrap();

    // A height-0 genesis origin carries the empty boundary state.
    let founders = make_signers(60, 4);
    let mut source = genesis(&founders, None);
    let mut block = source
        .propose_block(&founders[0], vec![], 1_001, None)
        .unwrap();
    sign_at(&mut block, &founders[1..3], 1_001);
    source.commit_block(block).unwrap();
    let dir = fresh_dir("genesis");
    let ledger = SovereignLedgerV5::bootstrap(
        BOOT_CHAIN,
        set(&founders),
        InitialStateV5::default(),
        source.blocks().to_vec(),
        dir.clone(),
    )
    .unwrap();
    assert_eq!(ledger.height(), 1);
    drop(ledger);
    let reloaded = SovereignLedgerV5::load(BOOT_CHAIN, dir.clone()).unwrap();
    assert_eq!(
        reloaded.latest_block().header.block_hash(),
        source.latest_block().header.block_hash()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Every part of a served origin is checked before anything touches disk:
/// the boundary state against the activation block's roots, the first
/// block against the pinned set, and each later block against the set
/// derived from the blocks before it.
#[test]
fn v5_bootstrap_rejects_a_forged_origin_and_writes_nothing() {
    let signers = make_signers(70, 5);
    let (state, blocks, _) = activation_history(&signers);
    let pinned = set(&signers[..4]);
    let attempt = |tag: &str,
                   pinned: ValidatorSetV5,
                   state: InitialStateV5,
                   blocks: Vec<CipherChainBlockV5>|
     -> ChainError {
        let dir = fresh_dir(tag);
        let err = SovereignLedgerV5::bootstrap(BOOT_CHAIN, pinned, state, blocks, dir.clone())
            .expect_err(tag);
        assert_nothing_written(&dir);
        err
    };

    // A commitment list that does not produce the activation state root.
    let mut forged = state.clone();
    forged.commitments.push(hash_leaf(&[0xee; 32]));
    assert!(matches!(
        attempt("commitments", pinned.clone(), forged, blocks.clone()),
        ChainError::InvalidStateRoot { .. }
    ));

    // A nonce rolled back below the imported value would reopen v4 replay.
    let mut forged = state.clone();
    forged.nonces[1].1 = 1;
    assert!(matches!(
        attempt("nonce", pinned.clone(), forged, blocks.clone()),
        ChainError::InvalidGenesis(_)
    ));

    // So would dropping a client from the table.
    let mut forged = state.clone();
    forged.nonces.pop();
    assert!(matches!(
        attempt("nonce-drop", pinned.clone(), forged, blocks.clone()),
        ChainError::InvalidGenesis(_)
    ));

    // A client listed twice is not a canonical table, even when the
    // collapsed table would match the nonce root.
    let mut forged = state.clone();
    let listed = forged.nonces[1];
    forged.nonces.push(listed);
    assert!(matches!(
        attempt("nonce-dup", pinned.clone(), forged, blocks.clone()),
        ChainError::InvalidGenesis(_)
    ));

    // No header binds the raw commitment keys, so each must be the key of
    // a boundary leaf and every leaf must have its key. An extra key would
    // stall this node on an honest block (false DuplicateCommitment); a
    // dropped one would let it vote for a v4 commitment replay.
    let mut forged = state.clone();
    forged.commitment_keys.push([0xee; 32]);
    assert!(matches!(
        attempt("key-extra", pinned.clone(), forged, blocks.clone()),
        ChainError::InvalidGenesis(_)
    ));

    let mut forged = state.clone();
    forged.commitment_keys.pop();
    assert!(matches!(
        attempt("key-drop", pinned.clone(), forged, blocks.clone()),
        ChainError::InvalidGenesis(_)
    ));

    // A history certified by a set other than the pinned one.
    let outsiders = make_signers(90, 4);
    assert!(matches!(
        attempt("pinned", set(&outsiders), state.clone(), blocks.clone()),
        ChainError::InvalidSignature(_)
    ));

    // A later block carrying only its proposer's endorsement.
    let mut forged = blocks.clone();
    let proposer = forged[1].header.proposer;
    forged[1]
        .header
        .hybrid_signatures
        .retain(|sig| sig.validator == proposer);
    assert!(matches!(
        attempt("quorum", pinned.clone(), state.clone(), forged),
        ChainError::InsufficientQuorum { .. }
    ));

    // A gap after the activation block.
    let mut forged = blocks.clone();
    forged.remove(1);
    assert!(matches!(
        attempt("gap", pinned.clone(), state.clone(), forged),
        ChainError::InvalidHeight { .. }
    ));

    // No blocks at all.
    assert!(matches!(
        attempt("empty", pinned, state, Vec::new()),
        ChainError::BlockNotFound(_)
    ));
}

/// The chain directory is shared with the v4 ledger. A directory that
/// already holds blocks (v4 history, or a v5 replica that failed to load)
/// is never overwritten by a bootstrap.
#[test]
fn v5_bootstrap_refuses_a_directory_that_holds_blocks() {
    let ed: Vec<_> = (1..=3)
        .map(|i| ConsensusSigner::from_bytes(&[i; 32]))
        .collect();
    let ed_set = ValidatorSet::new(ed.iter().map(ConsensusSigner::public_key).collect()).unwrap();
    let ed_refs: Vec<&ConsensusSigner> = ed.iter().collect();
    let dir = fresh_dir("v4");
    SovereignLedger::create_genesis(BOOT_CHAIN, ed_set, &ed_refs, 1_000, Some(dir.clone()))
        .unwrap();
    let v4_block = dir.join("blocks").join(format!("{:012}.json", 0));
    let before = std::fs::read(&v4_block).unwrap();

    let signers = make_signers(80, 5);
    let (state, blocks, _) = activation_history(&signers);
    let err =
        SovereignLedgerV5::bootstrap(BOOT_CHAIN, set(&signers[..4]), state, blocks, dir.clone())
            .expect_err("a directory with blocks must be refused");
    assert!(matches!(err, ChainError::InvalidGenesis(_)));
    assert_eq!(std::fs::read(&v4_block).unwrap(), before);
    assert!(!dir.join(V5_INITIAL_STATE_FILE).exists());
    assert!(!dir.join(V5_GENESIS_VALIDATORS_FILE).exists());
    std::fs::remove_dir_all(dir).unwrap();
}
