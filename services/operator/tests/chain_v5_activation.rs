//! CHAIN-06 slice C (ADR-020): operators sign a multi-party v5 activation.
//! Each operator checks the proposal against its own v4 replica and signs
//! under its v5 vote lock, so it endorses at most one activation block per
//! height. The signatures assemble into a v5 chain an operator then loads.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ciphervault_chain::{
    ActivationBaseV5, ActivationProposalV5, CommitmentTx, ConsensusSigner, HybridBlockSignature,
    HybridConsensusSigner, SovereignLedger, SovereignLedgerV5, ValidatorKey, ValidatorSet,
    MAX_PROPOSAL_CLOCK_SKEW_MS, SOVEREIGN_CHAIN_ID_STR, V5_GENESIS_VALIDATORS_FILE,
};
use ciphervault_crypto::generate_signing_key;
use ciphervault_operator::chain_activation_v5::{chain_validator_key_v5, sign_chain_activation_v5};
use ciphervault_operator::OperatorState;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

const V5_VALIDATOR_SEED_FILE: &str = "validator_v5.seed";
const V5_VOTE_LOCK_FILE: &str = "chain_vote_lock_v5.json";
/// The signers' wall clock in these tests.
const NOW_MS: u64 = 10_000;

fn fresh_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ciphervault-v5-activation-{}-{}-{tag}",
        std::process::id(),
        DIR_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// An `(Ed25519 seed, ML-DSA-65 seed)` pair, as stored in the seed file.
type SeedPair = ([u8; 32], [u8; 32]);

fn signers(count: u8) -> (Vec<SeedPair>, Vec<HybridConsensusSigner>) {
    let seeds: Vec<_> = (0..count)
        .map(|i| ([0x61 + i; 32], [0xb1 + i; 32]))
        .collect();
    let signers = seeds
        .iter()
        .map(|(ed, ml)| HybridConsensusSigner::from_seeds(*ed, *ml))
        .collect();
    (seeds, signers)
}

fn keys(signers: &[HybridConsensusSigner]) -> Vec<ValidatorKey> {
    signers
        .iter()
        .map(HybridConsensusSigner::validator_key)
        .collect()
}

fn write_seed(dir: &Path, (ed, ml): SeedPair) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(V5_VALIDATOR_SEED_FILE), [ed, ml].concat()).unwrap();
}

/// Writes the v4 chain the fleet replicates into `dir/chain`: one Ed25519
/// validator, then blocks 1..=`height`. Block 1 commits a transaction, so
/// the imported state carries a leaf and a nonce. The same inputs give the
/// same chain in every directory.
fn write_v4_replica(dir: &Path, height: u64) {
    let chain_dir = dir.join("chain");
    std::fs::create_dir_all(&chain_dir).unwrap();
    let validator = ConsensusSigner::from_bytes(&[9; 32]);
    let set = ValidatorSet::new(vec![validator.public_key()]).unwrap();
    let mut v4 = SovereignLedger::create_genesis(
        SOVEREIGN_CHAIN_ID_STR,
        set,
        &[&validator],
        1_000,
        Some(chain_dir),
    )
    .unwrap();
    for h in 1..=height {
        let txs = if h == 1 {
            let client = ConsensusSigner::from_bytes(&[0x33; 32]);
            let salt = [1; 32];
            let head = [2; 32];
            let mut tx = CommitmentTx {
                version: 1,
                vault_id: [3; 32],
                salt,
                head_cid: head,
                commitment: CommitmentTx::calculate_commitment(&salt, &head),
                client_pubkey: [0u8; 32],
                signature: [0u8; 64],
                nonce: 1,
                timestamp_ms: 1_500,
            };
            client.sign_tx(&mut tx, SOVEREIGN_CHAIN_ID_STR);
            vec![tx]
        } else {
            Vec::new()
        };
        let block = v4
            .propose_block(&validator, txs, 1_000 + 1_000 * h, None)
            .unwrap();
        v4.commit_block(block).unwrap();
    }
}

fn v4_base(dir: &Path) -> ActivationBaseV5 {
    let chain_dir = dir.join("chain");
    let set = SovereignLedger::read_genesis_validators(&chain_dir)
        .unwrap()
        .unwrap();
    let v4 = SovereignLedger::open(SOVEREIGN_CHAIN_ID_STR, set, &chain_dir).unwrap();
    ActivationBaseV5::from_v4(&v4)
}

/// An operator data directory holding `seed` and a v4 replica at `height`.
fn operator(tag: &str, seed: Option<SeedPair>, height: u64) -> PathBuf {
    let dir = fresh_dir(tag);
    if let Some(seed) = seed {
        write_seed(&dir, seed);
    }
    write_v4_replica(&dir, height);
    dir
}

fn proposal_for(
    base: &ActivationBaseV5,
    signers: &[HybridConsensusSigner],
    timestamp_ms: u64,
) -> ActivationProposalV5 {
    ActivationProposalV5::new(
        keys(signers),
        Some(signers[0].validator_id()),
        timestamp_ms,
        base,
    )
    .unwrap()
}

/// Signs as an operator whose members confirmed this very proposal's
/// activation hash.
fn sign(
    dir: &Path,
    proposal: &ActivationProposalV5,
    now_ms: u64,
) -> Result<HybridBlockSignature, String> {
    sign_chain_activation_v5(dir, proposal, &proposal.header.block_hash(), now_ms)
}

fn assert_no_lock(dir: &Path) {
    assert!(
        !dir.join(V5_VOTE_LOCK_FILE).exists(),
        "{} gained a vote lock",
        dir.display()
    );
}

#[test]
fn operator_exports_a_stable_v5_validator_key() {
    let (seeds, signers) = signers(1);
    let dir = fresh_dir("export");
    write_seed(&dir, seeds[0]);
    let key = chain_validator_key_v5(&dir).unwrap();
    assert_eq!(key, signers[0].validator_key());
    assert_eq!(chain_validator_key_v5(&dir).unwrap(), key);
    let state = OperatorState::new_with_security(
        "chain-v5-activation".to_string(),
        dir.clone(),
        generate_signing_key(),
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    );
    assert_eq!(
        state.chain_validator_key_v5(),
        key,
        "the daemon signs with the exported key"
    );
    drop(state);

    // A new operator gets a key on first export, and keeps it.
    let fresh = fresh_dir("export-new");
    let created = chain_validator_key_v5(&fresh).unwrap();
    assert!(fresh.join(V5_VALIDATOR_SEED_FILE).is_file());
    assert_eq!(chain_validator_key_v5(&fresh).unwrap(), created);

    // A damaged seed is an error, not a new key.
    let damaged = fresh_dir("export-damaged");
    std::fs::create_dir_all(&damaged).unwrap();
    std::fs::write(damaged.join(V5_VALIDATOR_SEED_FILE), [1u8; 10]).unwrap();
    assert!(chain_validator_key_v5(&damaged).is_err());
    assert_eq!(
        std::fs::read(damaged.join(V5_VALIDATOR_SEED_FILE)).unwrap(),
        vec![1u8; 10]
    );
    for dir in [dir, fresh, damaged] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn operators_sign_an_activation_that_assembles_and_loads() {
    let (seeds, signers) = signers(4);
    // Three operators sign; the fourth member is offline.
    let dirs: Vec<PathBuf> = (0..3)
        .map(|i| operator(&format!("signer{i}"), Some(seeds[i]), 1))
        .collect();
    let base = v4_base(&dirs[0]);
    assert_eq!(base.parent_height, 1);
    assert_eq!(base.nonces.len(), 1);
    let proposal = proposal_for(&base, &signers, 5_000);

    let mut sigs: Vec<HybridBlockSignature> = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let sig = sign(dir, &proposal, NOW_MS).unwrap();
        assert_eq!(sig.validator, signers[i].validator_id());
        assert_eq!(sig.observed_ms, Some(5_000));
        let lock: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join(V5_VOTE_LOCK_FILE)).unwrap()).unwrap();
        assert_eq!(lock["height"], 2);
        assert_eq!(
            lock["block_hash"],
            hex::encode(proposal.header.block_hash())
        );
        sigs.push(sig);
    }

    // The offline member's operator assembles into its fresh chain dir and
    // loads the result as its v5 replica.
    let joiner = fresh_dir("joiner");
    write_seed(&joiner, seeds[3]);
    let ledger = SovereignLedgerV5::assemble_activation(
        &proposal,
        sigs,
        base.clone(),
        Some(joiner.join("chain")),
    )
    .unwrap();
    assert_eq!(ledger.height(), 2);
    assert!(joiner
        .join("chain")
        .join(V5_GENESIS_VALIDATORS_FILE)
        .is_file());
    let state = OperatorState::new_with_security(
        "chain-v5-activation".to_string(),
        joiner.clone(),
        generate_signing_key(),
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    );
    assert_eq!(state.chain_hub_height_v5(), Some(2));
    assert!(state.chain_hub_complete_v5());
    drop(state);
    for dir in dirs.into_iter().chain([joiner]) {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn operator_refuses_an_activation_its_v4_replica_does_not_match() {
    let (seeds, signers) = signers(4);
    let dir = operator("mismatch", Some(seeds[0]), 1);
    let base = v4_base(&dir);

    // Built on a v4 chain that has moved past this replica's tip.
    let ahead = operator("ahead", None, 2);
    let moved = proposal_for(&v4_base(&ahead), &signers, 5_000);
    let err = sign(&dir, &moved, NOW_MS).unwrap_err();
    assert!(err.contains("parent height"), "{err}");

    // An edited field.
    let mut edited = proposal_for(&base, &signers, 5_000);
    edited.header.activation_nonce_root = Some([7; 32]);
    let err = sign(&dir, &edited, NOW_MS).unwrap_err();
    assert!(err.contains("nonce root"), "{err}");

    // Another chain id, even on the same tip.
    let mut foreign_base = base.clone();
    foreign_base.chain_id = "ciphervault-sovereign-other".to_string();
    let foreign = proposal_for(&foreign_base, &signers, 5_000);
    let err = sign(&dir, &foreign, NOW_MS).unwrap_err();
    assert!(err.contains("chain id"), "{err}");

    // Consistent proposals that are not the one the members confirmed: the
    // agreed four plus a fifth key, and the agreed set at another time. A
    // v5 signature does not cover the header timestamp, so signing a
    // time variant would also count toward the agreed block.
    let agreed = proposal_for(&base, &signers, 5_000).header.block_hash();
    let (_, five) = self::signers(5);
    for unexpected in [
        proposal_for(&base, &five, 5_000),
        proposal_for(&base, &signers, 5_001),
    ] {
        let err = sign_chain_activation_v5(&dir, &unexpected, &agreed, NOW_MS).unwrap_err();
        assert!(err.contains("agreed"), "{err}");
    }

    // A timestamp beyond the allowed clock skew.
    let early = proposal_for(&base, &signers, NOW_MS + MAX_PROPOSAL_CLOCK_SKEW_MS + 1);
    let err = sign(&dir, &early, NOW_MS).unwrap_err();
    assert!(err.contains("future"), "{err}");

    assert_no_lock(&dir);
    for dir in [dir, ahead] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn operator_signs_one_activation_per_height() {
    let (seeds, signers) = signers(4);
    let dir = operator("once", Some(seeds[0]), 1);
    let base = v4_base(&dir);
    let first = proposal_for(&base, &signers, 5_000);
    sign(&dir, &first, NOW_MS).unwrap();
    // The same activation again is allowed (a lost signature file).
    sign(&dir, &first, NOW_MS).unwrap();
    // A different activation at the same height is not.
    let second = proposal_for(&base, &signers, 5_001);
    let err = sign(&dir, &second, NOW_MS).unwrap_err();
    assert!(err.contains("already voted"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn operator_outside_the_set_or_without_a_key_refuses() {
    let (seeds, signers) = signers(5);
    let members = &signers[..4];
    // A configured key that is not in the set.
    let outsider = operator("outsider", Some(seeds[4]), 1);
    let proposal = proposal_for(&v4_base(&outsider), members, 5_000);
    let err = sign(&outsider, &proposal, NOW_MS).unwrap_err();
    assert!(err.contains("not a member"), "{err}");
    assert_no_lock(&outsider);

    // No v5 key yet: refused, and no key is created by signing.
    let keyless = operator("keyless", None, 1);
    let err = sign(&keyless, &proposal, NOW_MS).unwrap_err();
    assert!(err.contains(V5_VALIDATOR_SEED_FILE), "{err}");
    assert!(!keyless.join(V5_VALIDATOR_SEED_FILE).exists());
    assert_no_lock(&keyless);
    for dir in [outsider, keyless] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn operator_refuses_without_a_complete_v4_replica_or_with_a_v5_chain() {
    let (seeds, signers) = signers(4);
    let reference = operator("reference", None, 1);
    let proposal = proposal_for(&v4_base(&reference), &signers, 5_000);

    // No chain at all.
    let empty = fresh_dir("empty");
    write_seed(&empty, seeds[0]);
    assert!(sign(&empty, &proposal, NOW_MS).is_err());
    assert!(
        !empty.join("chain").exists(),
        "signing must not create a chain dir"
    );
    assert_no_lock(&empty);

    // A replica adopted from a certified tip, without its history.
    let partial = operator("partial", Some(seeds[0]), 1);
    std::fs::write(partial.join("chain").join("tip.json"), b"{}").unwrap();
    let err = sign(&partial, &proposal, NOW_MS).unwrap_err();
    assert!(err.contains("tip"), "{err}");
    assert_no_lock(&partial);

    // An operator that already runs v5.
    let v5 = operator("v5", Some(seeds[0]), 1);
    std::fs::write(v5.join("chain").join(V5_GENESIS_VALIDATORS_FILE), b"[]").unwrap();
    let err = sign(&v5, &proposal, NOW_MS).unwrap_err();
    assert!(err.contains("v5 chain"), "{err}");
    assert_no_lock(&v5);
    for dir in [reference, empty, partial, v5] {
        let _ = std::fs::remove_dir_all(dir);
    }
}
