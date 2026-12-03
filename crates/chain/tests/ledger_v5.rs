//! Sovereign v5 ledger lifecycle: genesis, commit, rotation, reload.

use ciphervault_chain::{
    ChainError, CipherChainBlockV5, HybridConsensusSigner, SovereignLedgerV5,
    SovereignLightClientV5, ValidatorSetV5,
};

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

fn genesis(signers: &[HybridConsensusSigner], path: Option<std::path::PathBuf>) -> SovereignLedgerV5 {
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

fn sign_at(
    block: &mut CipherChainBlockV5,
    signers: &[HybridConsensusSigner],
    timestamp: u64,
) {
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

    let mut block = ledger.propose_block(&signers[0], vec![], 1_001, None).unwrap();
    // The proposer already signed; a quorum of 3 needs two more.
    sign_at(&mut block, &signers[1..3], 1_001);
    ledger.commit_block(block).unwrap();
    assert_eq!(ledger.height(), 1);
    assert_eq!(ledger.latest_block().header.hybrid_signatures.len(), 3);

    let mut block = ledger.propose_block(&signers[1], vec![], 1_002, None).unwrap();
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
        .propose_block(&old[0], vec![], 1_001, Some(new.iter().map(|s| s.validator_key()).collect()))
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

    let mut block = ledger.propose_block(&signers[0], vec![], 1_001, None).unwrap();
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
fn v5_light_client_verifies_and_advances_rotation() {
    let old = make_signers(1, 4);
    let new = make_signers(20, 3);
    let mut ledger = genesis(&old, None);
    let mut client = SovereignLightClientV5::new("ciphervault-sovereign-v5-test", set(&old));

    assert_eq!(
        client
            .verify_header(&ledger.latest_block().header)
            .unwrap(),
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
    let mut block = ledger.propose_block(&signers[0], vec![], 1_001, None).unwrap();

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
