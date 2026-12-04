//! Version-5 chain gossip envelopes.

use ciphervault_chain::{
    ChainError, ChainSyncEnvelopeV5, ChainSyncMsgV5, HybridConsensusSigner, ProposalMsgV5,
    SovereignLedgerV5, ValidatorSetV5, VoteMsgV5,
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

#[test]
fn v5_proposal_and_vote_envelopes_round_trip() {
    let signers = make_signers(1, 4);
    let set = set(&signers);
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    let ledger = SovereignLedgerV5::create_genesis(
        "ciphervault-sovereign-v5-sync",
        set.clone(),
        &refs,
        1_000,
        None,
    )
    .unwrap();
    let block = ledger
        .propose_block(&signers[0], vec![], 1_001, None)
        .unwrap();

    let proposal = ChainSyncEnvelopeV5::seal(
        &signers[0],
        ChainSyncMsgV5::Proposal(ProposalMsgV5 {
            block: block.clone(),
        }),
    )
    .unwrap();
    let opened = proposal.open(&set).unwrap();
    assert!(matches!(opened, ChainSyncMsgV5::Proposal(_)));
    assert_eq!(proposal.validator, signers[0].validator_id());

    let endorsement = signers[1].sign_header_at(&block.header, 1_001).unwrap();
    let vote = ChainSyncEnvelopeV5::seal(
        &signers[1],
        ChainSyncMsgV5::Vote(VoteMsgV5 {
            chain_id: "ciphervault-sovereign-v5-sync".into(),
            header: block.header,
            observed_ms: 1_001,
            endorsement,
        }),
    )
    .unwrap();
    assert!(matches!(vote.open(&set).unwrap(), ChainSyncMsgV5::Vote(_)));

    // Serialization is the wire format.
    let json = serde_json::to_vec(&proposal).unwrap();
    let parsed: ChainSyncEnvelopeV5 = serde_json::from_slice(&json).unwrap();
    parsed.open(&set).unwrap();
}

#[test]
fn v5_envelopes_reject_non_members_and_tampering() {
    let signers = make_signers(1, 4);
    let set = set(&signers);
    let outsider = make_signers(50, 1).pop().unwrap();
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    let ledger = SovereignLedgerV5::create_genesis(
        "ciphervault-sovereign-v5-sync",
        set.clone(),
        &refs,
        1_000,
        None,
    )
    .unwrap();
    let block = ledger
        .propose_block(&signers[0], vec![], 1_001, None)
        .unwrap();
    let mut envelope =
        ChainSyncEnvelopeV5::seal(&outsider, ChainSyncMsgV5::Proposal(ProposalMsgV5 { block }))
            .unwrap();
    assert!(matches!(
        envelope.open(&set),
        Err(ChainError::UnauthorizedValidator(_))
    ));

    envelope.validator = signers[0].validator_id();
    assert!(matches!(
        envelope.open(&set),
        Err(ChainError::InvalidSignature(_))
    ));
}
