//! CHAIN-06 slice C (ADR-020): a multi-party v5 activation. One party
//! proposes the first v5 block from its v4 tip; each member of the new set
//! checks it against its own v4 chain and signs; anyone holding the same v4
//! chain assembles the quorum.

use ciphervault_chain::{
    ActivationBaseV5, ActivationProposalV5, ChainError, CommitmentTx, ConsensusSigner,
    HybridBlockSignature, HybridConsensusSigner, SovereignLedger, SovereignLedgerV5, ValidatorKey,
    ValidatorSet, EMPTY_TREE_ROOT, V5_GENESIS_VALIDATORS_FILE, V5_INITIAL_STATE_FILE,
};
use std::path::{Path, PathBuf};

const CHAIN: &str = "ciphervault-sovereign-v5-test";

/// One edit to a proposal, which a check must refuse.
type ProposalEdit = Box<dyn Fn(&mut ActivationProposalV5)>;

fn make_signers(start: u8, count: u8) -> Vec<HybridConsensusSigner> {
    (0..count)
        .map(|i| {
            let n = start + i;
            HybridConsensusSigner::from_seeds([n; 32], [0x80 + n; 32])
        })
        .collect()
}

fn keys(signers: &[HybridConsensusSigner]) -> Vec<ValidatorKey> {
    signers
        .iter()
        .map(HybridConsensusSigner::validator_key)
        .collect()
}

fn client(n: u8) -> ConsensusSigner {
    ConsensusSigner::from_bytes(&[0x40 + n; 32])
}

/// A one-validator v4 chain at height 1 whose block commits one transaction
/// from each of two clients, so the imported state has leaves, raw keys and
/// nonces.
fn v4_chain() -> (ConsensusSigner, SovereignLedger) {
    let validator = ConsensusSigner::from_bytes(&[7; 32]);
    let set = ValidatorSet::new(vec![validator.public_key()]).unwrap();
    let mut v4 = SovereignLedger::create_genesis(CHAIN, set, &[&validator], 1_000, None).unwrap();
    let txs = (1..=2u8)
        .map(|n| {
            let salt = [n; 32];
            let head = [0x10 + n; 32];
            let mut tx = CommitmentTx {
                version: 1,
                vault_id: [0x30 + n; 32],
                salt,
                head_cid: head,
                commitment: CommitmentTx::calculate_commitment(&salt, &head),
                client_pubkey: [0u8; 32],
                signature: [0u8; 64],
                nonce: u64::from(n),
                timestamp_ms: 1_500,
            };
            client(n).sign_tx(&mut tx, CHAIN);
            tx
        })
        .collect();
    let block = v4.propose_block(&validator, txs, 2_000, None).unwrap();
    v4.commit_block(block).unwrap();
    (validator, v4)
}

fn signer_for<'a>(
    signers: &'a [HybridConsensusSigner],
    id: &[u8; 32],
) -> &'a HybridConsensusSigner {
    signers
        .iter()
        .find(|signer| &signer.validator_id() == id)
        .expect("signer in the set")
}

/// Signatures from the proposer plus `others` more members, proposer first.
fn collect(
    proposal: &ActivationProposalV5,
    signers: &[HybridConsensusSigner],
    others: usize,
) -> Vec<HybridBlockSignature> {
    let proposer = proposal.header.proposer;
    let mut sigs = vec![signer_for(signers, &proposer)
        .sign_header(&proposal.header)
        .unwrap()];
    sigs.extend(
        signers
            .iter()
            .filter(|signer| signer.validator_id() != proposer)
            .take(others)
            .map(|signer| signer.sign_header(&proposal.header).unwrap()),
    );
    sigs
}

fn fresh_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("cv-activation-v5-{tag}-{}", rand::random::<u128>()))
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

#[test]
fn activation_base_reads_the_v4_tip_and_state() {
    let (_, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    assert_eq!(base.chain_id, CHAIN);
    assert_eq!(base.parent_height, 1);
    assert_eq!(base.parent_hash, v4.latest_block().header.block_hash());
    assert_eq!(base.parent_timestamp_ms, 2_000);
    assert_eq!(base.state_root, v4.state_root());
    assert_eq!(base.commitments.len(), 2);
    assert_eq!(base.commitment_keys.len(), 2);
    assert_eq!(base.nonces.len(), 2);
    assert_eq!(base.nonces[&client(1).public_key()], 1);
}

#[test]
fn proposal_builds_the_unsigned_activation_header() {
    let (_, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    let signers = make_signers(60, 4);
    let proposal = ActivationProposalV5::new(keys(&signers), None, 3_000, &base).unwrap();
    let set = proposal.validator_set().unwrap();

    let header = &proposal.header;
    assert_eq!(header.height, 2);
    assert_eq!(header.prev_block_hash, base.parent_hash);
    assert_eq!(header.state_root, base.state_root);
    assert_eq!(header.tx_root, EMPTY_TREE_ROOT);
    assert_eq!(header.timestamp_ms, 3_000);
    assert_eq!(
        header.proposer,
        set.ids()[0],
        "proposer defaults to the first member"
    );
    assert_eq!(header.validator_set_hash, set.set_hash());
    assert_eq!(header.activation_nonce_root, Some(base.nonce_root()));
    assert!(header.next_validator_keys.is_none());
    assert!(header.hybrid_signatures.is_empty());

    assert_eq!(proposal.chain_id, CHAIN);
    assert_eq!(proposal.parent_height, 1);
    assert_eq!(proposal.parent_hash, hex::encode(base.parent_hash));
    assert_eq!(proposal.parent_state_root, hex::encode(base.state_root));
    assert_eq!(proposal.nonce_root, hex::encode(base.nonce_root()));
    let listed: Vec<String> = set.keys().iter().map(|key| hex::encode(&key.key)).collect();
    assert_eq!(
        proposal.validators, listed,
        "keys are listed in canonical order"
    );

    // A named proposer replaces the default.
    let chosen = set.ids()[2];
    let named = ActivationProposalV5::new(keys(&signers), Some(chosen), 3_000, &base).unwrap();
    assert_eq!(named.header.proposer, chosen);

    // The file form survives a round trip and still checks.
    let json = serde_json::to_string_pretty(&proposal).unwrap();
    let parsed: ActivationProposalV5 = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, proposal);
    assert_eq!(parsed.check(&base).unwrap().set_hash(), set.set_hash());
}

#[test]
fn proposal_refuses_bad_inputs() {
    let (_, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    let signers = make_signers(60, 4);

    // Not after the v4 tip.
    for ts in [1_000, 2_000] {
        assert!(matches!(
            ActivationProposalV5::new(keys(&signers), None, ts, &base),
            Err(ChainError::InvalidTimestamp { .. })
        ));
    }
    // A proposer outside the set.
    let outsider = make_signers(90, 1).remove(0).validator_id();
    assert!(matches!(
        ActivationProposalV5::new(keys(&signers), Some(outsider), 3_000, &base),
        Err(ChainError::InvalidProposer(_))
    ));
    // An empty set.
    assert!(ActivationProposalV5::new(Vec::new(), None, 3_000, &base).is_err());
    // A zero parent hash.
    let mut zero_parent = base.clone();
    zero_parent.parent_hash = [0u8; 32];
    assert!(ActivationProposalV5::new(keys(&signers), None, 3_000, &zero_parent).is_err());
    // Commitments that do not yield the state root.
    let mut torn = base.clone();
    torn.commitments.pop();
    assert!(matches!(
        ActivationProposalV5::new(keys(&signers), None, 3_000, &torn),
        Err(ChainError::InvalidStateRoot { .. })
    ));
}

#[test]
fn assembled_activation_matches_the_solo_path_and_reloads() {
    let (_, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    let signers = make_signers(60, 4);
    let proposal = ActivationProposalV5::new(keys(&signers), None, 3_000, &base).unwrap();
    // Quorum of 4 is 3: the proposer and two more; the fourth stays offline.
    let mut sigs = collect(&proposal, &signers, 2);
    sigs.reverse();

    let root = fresh_dir("assemble");
    let ledger =
        SovereignLedgerV5::assemble_activation(&proposal, sigs, base.clone(), Some(root.clone()))
            .unwrap();
    assert_eq!(ledger.height(), 2);
    let tip = ledger.latest_block().header.clone();
    assert_eq!(tip.hybrid_signatures.len(), 3);
    assert!(tip
        .hybrid_signatures
        .windows(2)
        .all(|pair| pair[0].validator < pair[1].validator));

    // Same block as the single-holder path for the same inputs.
    let proposer = signer_for(&signers, &proposal.header.proposer);
    let refs: Vec<&HybridConsensusSigner> = std::iter::once(proposer)
        .chain(
            signers
                .iter()
                .filter(|signer| signer.validator_id() != proposal.header.proposer)
                .take(2),
        )
        .collect();
    let solo = SovereignLedgerV5::create_activation(
        CHAIN,
        proposal.validator_set().unwrap(),
        &refs,
        3_000,
        base.parent_height,
        base.parent_hash,
        base.state_root,
        base.commitments.clone(),
        base.commitment_keys.clone(),
        base.nonces.clone(),
        None,
    )
    .unwrap();
    assert_eq!(solo.latest_block().header.block_hash(), tip.block_hash());

    drop(ledger);
    let loaded = SovereignLedgerV5::load(CHAIN, root.clone()).unwrap();
    assert_eq!(loaded.height(), 2);
    assert_eq!(loaded.latest_block().header.block_hash(), tip.block_hash());
    assert_eq!(loaded.state_root(), v4.state_root());
    assert_eq!(loaded.last_nonce(&client(1).public_key()), 1);
    assert_eq!(loaded.last_nonce(&client(2).public_key()), 2);

    // The new set extends it.
    let mut loaded = loaded;
    let next_proposer = signer_for(&signers, &proposal.header.proposer);
    let mut block = loaded
        .propose_block(next_proposer, vec![], 4_000, None)
        .unwrap();
    for signer in signers
        .iter()
        .filter(|signer| signer.validator_id() != proposal.header.proposer)
        .take(2)
    {
        block
            .header
            .hybrid_signatures
            .push(signer.sign_header_at(&block.header, 4_000).unwrap());
    }
    loaded.commit_block(block).unwrap();
    assert_eq!(loaded.height(), 3);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn proposal_check_refuses_another_v4_tip_or_an_edited_field() {
    let (validator, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    let signers = make_signers(60, 4);
    let proposal = ActivationProposalV5::new(keys(&signers), None, 3_000, &base).unwrap();
    proposal.check(&base).unwrap();

    // The v4 chain moved on after the proposal was built.
    let mut advanced = v4.clone();
    let block = advanced
        .propose_block(&validator, vec![], 2_500, None)
        .unwrap();
    advanced.commit_block(block).unwrap();
    let err = proposal
        .check(&ActivationBaseV5::from_v4(&advanced))
        .unwrap_err()
        .to_string();
    assert!(err.contains("parent height"), "{err}");

    // A signer on another chain refuses it even with the same tip.
    let mut foreign = base.clone();
    foreign.chain_id = "other-chain".to_string();
    let err = proposal.check(&foreign).unwrap_err().to_string();
    assert!(err.contains("chain id"), "{err}");

    // Each edit is refused against the honest base.
    let edits: Vec<(&str, ProposalEdit)> = vec![
        (
            "chain id",
            Box::new(|p| p.chain_id = "other-chain".to_string()),
        ),
        (
            "chain id",
            Box::new(|p| p.header.chain_id = "other-chain".to_string()),
        ),
        (
            "parent hash",
            Box::new(|p| p.header.prev_block_hash = [9; 32]),
        ),
        (
            "parent hash",
            Box::new(|p| p.parent_hash = hex::encode([9u8; 32])),
        ),
        ("state root", Box::new(|p| p.header.state_root = [9; 32])),
        (
            "state root",
            Box::new(|p| p.parent_state_root = hex::encode([9u8; 32])),
        ),
        (
            "nonce root",
            Box::new(|p| p.header.activation_nonce_root = Some([9; 32])),
        ),
        (
            "nonce root",
            Box::new(|p| p.nonce_root = hex::encode([9u8; 32])),
        ),
        ("parent height", Box::new(|p| p.header.height = 7)),
        ("parent height", Box::new(|p| p.parent_height = 7)),
        (
            "validator set",
            Box::new(|p| {
                p.validators.pop();
            }),
        ),
        (
            "validator set",
            Box::new(|p| p.header.validator_set_hash = [9; 32]),
        ),
        ("transaction root", Box::new(|p| p.header.tx_root = [9; 32])),
        (
            "rotation",
            Box::new(|p| {
                p.header.next_validator_keys = Some(vec![make_signers(90, 1)[0].validator_key()])
            }),
        ),
        ("version", Box::new(|p| p.header.version = 4)),
    ];
    for (field, edit) in edits {
        let mut edited = proposal.clone();
        edit(&mut edited);
        let err = edited.check(&base).unwrap_err().to_string();
        assert!(err.contains(field), "edit of {field} gave: {err}");
    }

    // A proposal is unsigned; one that already carries signatures is not.
    let mut signed = proposal.clone();
    signed.header.hybrid_signatures = collect(&proposal, &signers, 2);
    assert!(signed.check(&base).is_err());

    // Assembly re-checks against the assembler's own v4 tip.
    let root = fresh_dir("moved");
    let sigs = collect(&proposal, &signers, 2);
    assert!(SovereignLedgerV5::assemble_activation(
        &proposal,
        sigs,
        ActivationBaseV5::from_v4(&advanced),
        Some(root.clone()),
    )
    .is_err());
    assert_nothing_written(&root);
}

#[test]
fn assembly_requires_a_quorum_that_includes_the_proposer() {
    let (_, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    let signers = make_signers(60, 4);
    let proposal = ActivationProposalV5::new(keys(&signers), None, 3_000, &base).unwrap();
    let root = fresh_dir("quorum");
    let assemble = |sigs: Vec<HybridBlockSignature>| {
        SovereignLedgerV5::assemble_activation(&proposal, sigs, base.clone(), Some(root.clone()))
    };

    // Two of four.
    assert!(matches!(
        assemble(collect(&proposal, &signers, 1)),
        Err(ChainError::InsufficientQuorum {
            required: 3,
            actual: 2
        })
    ));
    // Three, but not the proposer.
    let without_proposer: Vec<HybridBlockSignature> = signers
        .iter()
        .filter(|signer| signer.validator_id() != proposal.header.proposer)
        .map(|signer| signer.sign_header(&proposal.header).unwrap())
        .collect();
    assert_eq!(without_proposer.len(), 3);
    assert!(assemble(without_proposer).is_err());
    // A signature from outside the set.
    let mut outsider = collect(&proposal, &signers, 1);
    outsider.push(
        make_signers(90, 1)[0]
            .sign_header(&proposal.header)
            .unwrap(),
    );
    assert!(matches!(
        assemble(outsider),
        Err(ChainError::UnauthorizedValidator(_))
    ));
    // A signature over a different header. (A v5 signature covers the
    // header without its timestamp plus the signer's observed time, so the
    // edit must be to a signed field.)
    let mut other = proposal.header.clone();
    other.state_root = [9; 32];
    let mut wrong = collect(&proposal, &signers, 1);
    let third = signers
        .iter()
        .filter(|signer| signer.validator_id() != proposal.header.proposer)
        .nth(1)
        .unwrap();
    wrong.push(third.sign_header_at(&other, 3_000).unwrap());
    assert!(matches!(
        assemble(wrong),
        Err(ChainError::InvalidSignature(_))
    ));
    // The same member twice.
    let mut doubled = collect(&proposal, &signers, 1);
    doubled.push(doubled[1].clone());
    assert!(matches!(
        assemble(doubled),
        Err(ChainError::DuplicateValidatorSignature(_))
    ));
    assert_nothing_written(&root);
}

/// Why every signer must confirm the full activation hash, not only the
/// set (ADR-020 §4): a v5 signature covers the header without its
/// timestamp, plus the signer's observed time. Signatures on two proposals
/// that differ only in time therefore combine, and the median picks the
/// block. Each signer signed one proposal, yet the other one certifies.
#[test]
fn signatures_on_time_variants_combine_under_the_median_rule() {
    let (_, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    let signers = make_signers(60, 4);
    let early = ActivationProposalV5::new(keys(&signers), None, 3_000, &base).unwrap();
    let late = ActivationProposalV5::new(keys(&signers), None, 3_001, &base).unwrap();
    assert_ne!(early.header.block_hash(), late.header.block_hash());
    let proposer = early.header.proposer;
    let others: Vec<&HybridConsensusSigner> = signers
        .iter()
        .filter(|signer| signer.validator_id() != proposer)
        .collect();
    // The proposer signs only `early`; two members sign only `late`.
    let sigs = vec![
        signer_for(&signers, &proposer)
            .sign_header(&early.header)
            .unwrap(),
        others[0].sign_header(&late.header).unwrap(),
        others[1].sign_header(&late.header).unwrap(),
    ];
    let ledger = SovereignLedgerV5::assemble_activation(&late, sigs, base, None).unwrap();
    assert_eq!(
        ledger.latest_block().header.block_hash(),
        late.header.block_hash()
    );
}

#[test]
fn assembly_refuses_a_directory_that_holds_blocks() {
    let (_, v4) = v4_chain();
    let base = ActivationBaseV5::from_v4(&v4);
    let signers = make_signers(60, 4);
    let proposal = ActivationProposalV5::new(keys(&signers), None, 3_000, &base).unwrap();
    let root = fresh_dir("occupied");
    SovereignLedgerV5::assemble_activation(
        &proposal,
        collect(&proposal, &signers, 2),
        base.clone(),
        Some(root.clone()),
    )
    .unwrap();
    let block_file = root.join("blocks").join(format!("{:012}.json", 2));
    let first = std::fs::read(&block_file).unwrap();

    // A second ceremony at a later time must not overwrite the first.
    let later = ActivationProposalV5::new(keys(&signers), None, 3_500, &base).unwrap();
    assert!(SovereignLedgerV5::assemble_activation(
        &later,
        collect(&later, &signers, 3),
        base,
        Some(root.clone()),
    )
    .is_err());
    assert_eq!(std::fs::read(&block_file).unwrap(), first);
    assert_eq!(
        SovereignLedgerV5::load(CHAIN, root.clone())
            .unwrap()
            .height(),
        2
    );
    std::fs::remove_dir_all(root).unwrap();
}
