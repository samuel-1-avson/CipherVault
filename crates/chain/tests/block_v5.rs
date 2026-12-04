//! CipherChain block v5: algorithm-tagged CVSP validators.

use ciphervault_chain::{
    BlockCertificateV5, BlockHeaderV5, ChainError, HybridBlockSignature, HybridConsensusSigner,
    ValidatorKey, ValidatorSetV5, BLOCK_VERSION_V5,
};

fn signer(i: u8) -> HybridConsensusSigner {
    HybridConsensusSigner::from_seeds([i; 32], [0x80 + i; 32])
}

fn validator_set(signers: &[HybridConsensusSigner]) -> ValidatorSetV5 {
    ValidatorSetV5::new(
        signers
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap()
}

fn header(set: &ValidatorSetV5, proposer: &HybridConsensusSigner) -> BlockHeaderV5 {
    BlockHeaderV5 {
        version: BLOCK_VERSION_V5,
        chain_id: "ciphervault-sovereign-1".into(),
        height: 1,
        prev_block_hash: [0x11; 32],
        state_root: [0x22; 32],
        tx_root: [0x33; 32],
        timestamp_ms: 102,
        proposer: proposer.validator_id(),
        validator_set_hash: set.set_hash(),
        activation_nonce_root: None,
        next_validator_keys: None,
        hybrid_signatures: Vec::new(),
    }
}

fn signed_header(set: &ValidatorSetV5, signers: &[HybridConsensusSigner]) -> BlockHeaderV5 {
    let mut header = header(set, &signers[0]);
    for (i, signer) in signers.iter().enumerate() {
        let observed = if i == 0 {
            header.timestamp_ms
        } else {
            100 + i as u64
        };
        header
            .hybrid_signatures
            .push(signer.sign_header_at(&header, observed).unwrap());
    }
    header
}

#[test]
fn hybrid_quorum_verifies_and_binds_the_set() {
    let signers: Vec<_> = (1..=4).map(signer).collect();
    let set = validator_set(&signers);
    assert_eq!(set.len(), 4);
    assert_eq!(set.quorum_threshold(), 3);

    let header = signed_header(&set, &signers);
    assert_eq!(header.hybrid_signatures.len(), 4);
    set.verify_header_signatures(&header).unwrap();
    set.verify_proposer_signature(&header).unwrap();

    // Every signature is an independent CVSP key, not a 32-byte Ed key.
    assert_eq!(header.hybrid_signatures[0].signature.len(), 3378);
    assert_eq!(signers[0].validator_key().key.len(), 1989);
}

#[test]
fn set_hash_proposer_and_timestamp_are_enforced() {
    let signers: Vec<_> = (1..=4).map(signer).collect();
    let set = validator_set(&signers);
    let mut header = signed_header(&set, &signers);

    let mut wrong_set = header.clone();
    wrong_set.validator_set_hash[0] ^= 0xff;
    assert!(matches!(
        set.verify_header_signatures(&wrong_set),
        Err(ChainError::InvalidSignature(_))
    ));

    let mut wrong_proposer = header.clone();
    wrong_proposer.proposer = [0xaa; 32];
    assert!(matches!(
        set.verify_header_signatures(&wrong_proposer),
        Err(ChainError::InvalidProposer(_))
    ));

    header.timestamp_ms = 101;
    assert!(matches!(
        set.verify_header_signatures(&header),
        Err(ChainError::TimestampNotMedian { .. })
    ));
}

#[test]
fn duplicate_and_missing_signatures_fail_closed() {
    let signers: Vec<_> = (1..=4).map(signer).collect();
    let set = validator_set(&signers);
    let header = signed_header(&set, &signers);

    let mut duplicate = header.clone();
    duplicate.hybrid_signatures[1] = duplicate.hybrid_signatures[0].clone();
    assert!(matches!(
        set.verify_header_signatures(&duplicate),
        Err(ChainError::DuplicateValidatorSignature(_))
    ));

    let mut missing_time = header.clone();
    missing_time.hybrid_signatures[1].observed_ms = None;
    assert!(matches!(
        set.verify_header_signatures(&missing_time),
        Err(ChainError::InvalidSignature(_))
    ));

    let mut too_few = header;
    too_few.hybrid_signatures.truncate(2);
    assert!(matches!(
        set.verify_header_signatures(&too_few),
        Err(ChainError::InsufficientQuorum { .. })
    ));
}

#[test]
fn tampered_signature_and_foreign_signer_are_rejected() {
    let signers: Vec<_> = (1..=4).map(signer).collect();
    let set = validator_set(&signers);
    let mut header = signed_header(&set, &signers);

    header.hybrid_signatures[0].signature[10] ^= 0xff;
    assert!(matches!(
        set.verify_header_signatures(&header),
        Err(ChainError::InvalidSignature(_))
    ));

    let foreign = signer(0x55);
    let mut foreign_sig = header.hybrid_signatures[0].clone();
    foreign_sig.validator = foreign.validator_id();
    let mut foreign_header = signed_header(&set, &signers);
    foreign_header.hybrid_signatures[0] = foreign_sig;
    assert!(matches!(
        set.verify_header_signatures(&foreign_header),
        Err(ChainError::UnauthorizedValidator(_))
    ));
}

#[test]
fn validator_keys_are_deduplicated_and_set_hash_is_stable() {
    let set = validator_set(&[signer(1), signer(2)]);
    let same = validator_set(&[signer(2), signer(1)]);
    assert_eq!(set.set_hash(), same.set_hash());
    assert_ne!(
        set.set_hash(),
        ValidatorSetV5::new(vec![signer(2).validator_key()])
            .unwrap()
            .set_hash()
    );

    let key: ValidatorKey = signer(1).validator_key();
    assert_eq!(key.id(), signer(1).validator_id());
    assert_eq!(key.algorithm, 0x02);

    let mut ed_key = key.clone();
    ed_key.algorithm = 0x01;
    assert!(ValidatorSetV5::new(vec![ed_key]).is_err());

    let mut bad = key.clone();
    bad.key[10] ^= 0xff;
    assert!(ValidatorSetV5::new(vec![bad]).is_err());
}

#[test]
fn block_hash_binds_time_but_not_the_signature_subset() {
    let signers: Vec<_> = (1..=4).map(signer).collect();
    let set = validator_set(&signers);
    let header = signed_header(&set, &signers);
    let hash = header.block_hash();

    let mut other = header.clone();
    other.timestamp_ms += 1;
    assert_ne!(hash, other.block_hash());

    other = header.clone();
    other.hybrid_signatures[0].observed_ms = Some(999);
    assert_eq!(hash, other.block_hash());

    other = header.clone();
    other.hybrid_signatures.reverse();
    assert_eq!(hash, other.block_hash());

    assert!(BlockCertificateV5::from_signatures(other.hybrid_signatures).is_canonical());
}

#[test]
fn proposer_endorsement_is_mandatory_but_need_not_equal_the_median() {
    let signers: Vec<_> = (1..=4).map(signer).collect();
    let set = validator_set(&signers);
    let mut header = header(&set, &signers[0]);

    // Proposer observes 100 ms, the rest observe 102 ms; finalized timestamp
    // is 102 ms. The proposer endorsement is over its own sample.
    header.timestamp_ms = 102;
    header
        .hybrid_signatures
        .push(signers[0].sign_header_at(&header, 100).unwrap());
    for signer in &signers[1..] {
        header
            .hybrid_signatures
            .push(signer.sign_header_at(&header, 102).unwrap());
    }
    set.verify_header_signatures(&header).unwrap();
    set.verify_certificate(&header, &header.certificate())
        .unwrap();
    let mut unsorted = header.certificate();
    unsorted.signatures.reverse();
    assert!(set.verify_certificate(&header, &unsorted).is_err());

    let mut no_proposer = header.clone();
    no_proposer
        .hybrid_signatures
        .retain(|sig| sig.validator != no_proposer.proposer);
    assert!(set.verify_header_signatures(&no_proposer).is_err());

    let mut bad = header.clone();
    bad.hybrid_signatures
        .iter_mut()
        .find(|sig| sig.validator == bad.proposer)
        .unwrap()
        .observed_ms = Some(101);
    assert!(set.verify_proposer_signature(&bad).is_err());
}

#[test]
fn hybrid_signature_serialization_round_trips() {
    let signers: Vec<_> = (1..=4).map(signer).collect();
    let set = validator_set(&signers);
    let header = signed_header(&set, &signers);
    let json = serde_json::to_vec(&header).unwrap();
    let parsed: BlockHeaderV5 = serde_json::from_slice(&json).unwrap();
    assert_eq!(parsed, header);
    set.verify_header_signatures(&parsed).unwrap();

    let sig: HybridBlockSignature = header.hybrid_signatures[0].clone();
    let raw = serde_json::to_string(&sig).unwrap();
    assert!(!raw.contains("REDACTED"));
}
