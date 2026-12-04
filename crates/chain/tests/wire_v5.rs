//! v5 wire-size checks: CVSP keys and signatures must remain compact enough
//! for the 64 KiB gossipsub transmit limit, including a rotation certificate.

use ciphervault_chain::{
    BlockCertificateV5, ChainSyncEnvelopeV5, ChainSyncMsgV5, CipherChainBlockV5,
    HybridConsensusSigner, ProposalMsgV5, SovereignLedgerV5, ValidatorKey, ValidatorSetV5,
    VoteMsgV5,
};

const CHAIN_ID: &str = "ciphervault-v5-wire-test";
const GOSSIP_MAX_TRANSMIT_SIZE: usize = 64 * 1024;

fn signers(n: u8) -> Vec<HybridConsensusSigner> {
    (1..=n)
        .map(|i| HybridConsensusSigner::from_seeds([i; 32], [0x80 + i; 32]))
        .collect()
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

fn ledger(signers: &[HybridConsensusSigner], set: &ValidatorSetV5) -> SovereignLedgerV5 {
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    SovereignLedgerV5::create_genesis(CHAIN_ID, set.clone(), &refs, 1_000, None).unwrap()
}

fn signed_block(
    ledger: &SovereignLedgerV5,
    set: &ValidatorSetV5,
    signers: &[HybridConsensusSigner],
    next: Option<Vec<ValidatorKey>>,
) -> CipherChainBlockV5 {
    let mut block = ledger
        .propose_block(&signers[0], vec![], 1_001, next)
        .unwrap();
    for signer in signers.iter().skip(1).take(set.quorum_threshold() - 1) {
        block
            .header
            .hybrid_signatures
            .push(signer.sign_header_at(&block.header, 1_001).unwrap());
    }
    block
}

fn json_bytes<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn assert_below_limit(label: &str, n: usize, bytes: &[u8]) {
    eprintln!("{label} n={n}: {} bytes", bytes.len());
    assert!(
        bytes.len() < GOSSIP_MAX_TRANSMIT_SIZE,
        "{label} at {n} validators serializes to {} bytes, above the {} byte gossip limit",
        bytes.len(),
        GOSSIP_MAX_TRANSMIT_SIZE
    );
}

#[test]
fn v5_wire_sizes_fit_the_gossip_cap() {
    for n in [4u8, 7, 10] {
        let signers = signers(n);
        let set = validator_set(&signers);
        let ledger = ledger(&signers, &set);
        let block = signed_block(&ledger, &set, &signers, None);

        let proposal = ChainSyncEnvelopeV5::seal(
            &signers[0],
            ChainSyncMsgV5::Proposal(ProposalMsgV5 {
                block: block.clone(),
            }),
        )
        .unwrap();
        let proposal_bytes = json_bytes(&proposal);
        assert_below_limit("proposal", n as usize, &proposal_bytes);
        let parsed: ChainSyncEnvelopeV5 = serde_json::from_slice(&proposal_bytes).unwrap();
        assert_eq!(parsed, proposal);

        let vote = ChainSyncEnvelopeV5::seal(
            &signers[1],
            ChainSyncMsgV5::Vote(VoteMsgV5 {
                chain_id: CHAIN_ID.to_string(),
                header: block.header.clone(),
                observed_ms: 1_001,
                endorsement: signers[1].sign_header_at(&block.header, 1_001).unwrap(),
            }),
        )
        .unwrap();
        let vote_bytes = json_bytes(&vote);
        assert_below_limit("vote", n as usize, &vote_bytes);
        let parsed: ChainSyncEnvelopeV5 = serde_json::from_slice(&vote_bytes).unwrap();
        assert_eq!(parsed, vote);

        let certified =
            ChainSyncEnvelopeV5::seal(&signers[0], ChainSyncMsgV5::CertifiedBlock(block.clone()))
                .unwrap();
        let certified_bytes = json_bytes(&certified);
        assert_below_limit("certified", n as usize, &certified_bytes);
        let parsed: ChainSyncEnvelopeV5 = serde_json::from_slice(&certified_bytes).unwrap();
        assert_eq!(parsed, certified);

        // The persisted block uses the same base64 key/signature encoding.
        let block_json = json_bytes(&block);
        assert_below_limit("block", n as usize, &block_json);
        assert!(
            !block_json
                .windows(b"\"signature\":[".len())
                .any(|window| window == b"\"signature\":["),
            "v5 block still serializes a signature as a JSON number array"
        );

        // A rotation carries the full next validator set in the same
        // certified block; this is the largest normal v5 envelope.
        let next: Vec<ValidatorKey> = signers
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect();
        let rotation_block = signed_block(&ledger, &set, &signers, Some(next));
        let rotation = ChainSyncEnvelopeV5::seal(
            &signers[0],
            ChainSyncMsgV5::CertifiedBlock(rotation_block.clone()),
        )
        .unwrap();
        let rotation_bytes = json_bytes(&rotation);
        assert_below_limit("rotation", n as usize, &rotation_bytes);
        let parsed: ChainSyncEnvelopeV5 = serde_json::from_slice(&rotation_bytes).unwrap();
        assert_eq!(parsed, rotation);

        let key = signers[0].validator_key();
        let key_json = serde_json::to_string(&key).unwrap();
        assert!(key_json.contains("cv5b64:"));
        assert!(
            key_json.len() < 3_000,
            "validator key JSON grew to {}",
            key_json.len()
        );

        let sig = rotation_block.header.hybrid_signatures[0].clone();
        let sig_json = serde_json::to_string(&sig).unwrap();
        assert!(sig_json.contains("cv5b64:"));
        assert!(
            sig_json.len() < 5_000,
            "hybrid signature JSON grew to {}",
            sig_json.len()
        );

        // The prefix is a wire-format gate: a legacy JSON number array must
        // not silently decode as the new field encoding.
        let mut legacy = serde_json::to_value(&sig).unwrap();
        legacy["signature"] = serde_json::json!([0, 1, 2]);
        assert!(
            serde_json::from_value::<ciphervault_chain::HybridBlockSignature>(legacy).is_err(),
            "legacy numeric signature arrays must be rejected"
        );

        let certificate =
            BlockCertificateV5::from_signatures(rotation_block.header.hybrid_signatures.clone());
        serde_json::from_slice::<BlockCertificateV5>(&serde_json::to_vec(&certificate).unwrap())
            .unwrap();
    }
}
