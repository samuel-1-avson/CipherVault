//! Sovereign v5 ledger lifecycle: genesis, commit, rotation, reload.

use ciphervault_chain::{
    ChainError, CipherChainBlockV5, CommitmentTx, ConsensusSigner, HybridConsensusSigner,
    SovereignLedger, SovereignLedgerV5, SovereignLightClientV5, ValidatorSet, ValidatorSetV5,
    EMPTY_TREE_ROOT,
};
use std::collections::HashMap;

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
