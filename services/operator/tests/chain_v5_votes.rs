//! CHAIN-06 (ADR-018): an operator in the v5 validator set endorses the
//! proposals its hub accepts, at most once per height, and the vote lock
//! survives a restart. These tests drive `OperatorState` directly; the
//! gossip path is covered by `swarm_chain::v5_operators_vote_proposals_into_blocks`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ciphervault_chain::sync::IngestOutcome;
use ciphervault_chain::{
    ChainSyncEnvelopeV5, ChainSyncMsgV5, CipherChainBlockV5, HybridConsensusSigner, ProposalMsgV5,
    SovereignLedgerV5, ValidatorSetV5, VoteMsgV5, SOVEREIGN_CHAIN_ID_STR,
};
use ciphervault_crypto::generate_signing_key;
use ciphervault_operator::OperatorState;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

const V5_VALIDATOR_SEED_FILE: &str = "validator_v5.seed";
const V5_VOTE_LOCK_FILE: &str = "chain_vote_lock_v5.json";

fn fresh_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ciphervault-v5-votes-{}-{}-{tag}",
        std::process::id(),
        DIR_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// An `(Ed25519 seed, ML-DSA-65 seed)` pair, as stored in the seed file.
type SeedPair = ([u8; 32], [u8; 32]);

/// Seed pairs and their signers.
fn signers(count: u8) -> (Vec<SeedPair>, Vec<HybridConsensusSigner>) {
    let seeds: Vec<_> = (0..count)
        .map(|i| ([0x51 + i; 32], [0xa1 + i; 32]))
        .collect();
    let signers = seeds
        .iter()
        .map(|(ed, ml)| HybridConsensusSigner::from_seeds(*ed, *ml))
        .collect();
    (seeds, signers)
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

fn open_state(dir: &Path, seed: Option<SeedPair>) -> OperatorState {
    if let Some((ed, ml)) = seed {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(V5_VALIDATOR_SEED_FILE), [ed, ml].concat()).unwrap();
    }
    OperatorState::new_with_security(
        "chain-v5-voter".to_string(),
        dir.to_path_buf(),
        generate_signing_key(),
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    )
}

fn persist_genesis(dir: &Path, signers: &[HybridConsensusSigner]) {
    let chain_dir = dir.join("chain");
    std::fs::create_dir_all(&chain_dir).unwrap();
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    SovereignLedgerV5::create_genesis(
        SOVEREIGN_CHAIN_ID_STR,
        set(signers),
        &refs,
        1_000,
        Some(chain_dir),
    )
    .unwrap();
}

fn propose(dir: &Path, proposer: &HybridConsensusSigner, offset_ms: u64) -> CipherChainBlockV5 {
    let ledger = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, dir.join("chain")).unwrap();
    let parent_ms = ledger.latest_block().header.timestamp_ms;
    ledger
        .propose_block(proposer, vec![], parent_ms + offset_ms, None)
        .unwrap()
}

fn ingest_proposal(
    state: &OperatorState,
    proposer: &HybridConsensusSigner,
    block: &CipherChainBlockV5,
) -> IngestOutcome {
    state.ingest_chain_msg_v5(
        proposer.validator_id(),
        ChainSyncMsgV5::Proposal(ProposalMsgV5 {
            block: block.clone(),
        }),
    )
}

fn opened_vote(envelope: &ChainSyncEnvelopeV5, set: &ValidatorSetV5) -> VoteMsgV5 {
    match envelope.open(set).expect("vote envelope opens") {
        ChainSyncMsgV5::Vote(vote) => vote.clone(),
        other => panic!("expected a vote, got {other:?}"),
    }
}

/// One endorsement per height, never a second hash at a locked height, and
/// the lock is on disk before the vote leaves, so a restart keeps it.
#[test]
fn operator_votes_once_per_height_and_keeps_the_lock_across_restarts() {
    let (seeds, signers) = signers(4);
    let set = set(&signers);
    let operator = &signers[0];
    let dir = fresh_dir("lock");
    let state = open_state(&dir, Some(seeds[0]));
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set.clone());
    assert_eq!(state.chain_validator_key_v5(), operator.validator_key());

    let first = propose(&dir, &signers[1], 1);
    let second = propose(&dir, &signers[2], 2);
    let (first_hash, second_hash) = (first.header.block_hash(), second.header.block_hash());
    assert_ne!(first_hash, second_hash);

    assert!(matches!(
        ingest_proposal(&state, &signers[1], &first),
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));
    let envelope = state.chain_vote_v5(1, first_hash).expect("operator votes");
    assert_eq!(envelope.validator, operator.validator_id());
    let vote = opened_vote(&envelope, &set);
    assert_eq!(vote.header.block_hash(), first_hash);
    assert_eq!(vote.endorsement.validator, operator.validator_id());
    assert_eq!(vote.endorsement.observed_ms, Some(vote.observed_ms));
    assert!(dir.join(V5_VOTE_LOCK_FILE).is_file());

    // The same vote is not sent twice, and the competing proposal at the
    // locked height gets no endorsement.
    assert!(state.chain_vote_v5(1, first_hash).is_none());
    assert!(matches!(
        ingest_proposal(&state, &signers[2], &second),
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));
    assert!(state.chain_vote_v5(1, second_hash).is_none());
    drop(state);

    // After a restart the lock still refuses the competing hash, and allows
    // the locked one again (its vote may have been lost in the crash).
    let state = open_state(&dir, None);
    state.set_chain_validators_v5(set.clone());
    assert_eq!(state.chain_validator_key_v5(), operator.validator_key());
    ingest_proposal(&state, &signers[2], &second);
    assert!(state.chain_vote_v5(1, second_hash).is_none());
    ingest_proposal(&state, &signers[1], &first);
    let again = state
        .chain_vote_v5(1, first_hash)
        .expect("locked hash re-votes");
    assert_eq!(opened_vote(&again, &set).header.block_hash(), first_hash);

    // A third validator's vote completes the quorum (proposer, operator,
    // voter). The operator then votes at the next height, not the old one.
    let voter = &signers[3];
    let vote = VoteMsgV5 {
        chain_id: SOVEREIGN_CHAIN_ID_STR.to_string(),
        header: first.header.clone(),
        observed_ms: first.header.timestamp_ms,
        endorsement: voter
            .sign_header_at(&first.header, first.header.timestamp_ms)
            .unwrap(),
    };
    assert!(matches!(
        state.ingest_chain_msg_v5(voter.validator_id(), ChainSyncMsgV5::Vote(vote)),
        IngestOutcome::Committed { height: 1, .. }
    ));
    assert!(state.chain_vote_v5(1, first_hash).is_none());
    let next = propose(&dir, &signers[2], 1);
    ingest_proposal(&state, &signers[2], &next);
    assert!(state.chain_vote_v5(2, next.header.block_hash()).is_some());

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A vote that failed (here, an unreadable lock) is retried when the same
/// proposal arrives again, and still sent only once.
#[test]
fn vote_is_retried_when_a_pending_proposal_arrives_again() {
    let (seeds, signers) = signers(4);
    let set = set(&signers);
    let dir = fresh_dir("retry");
    let state = open_state(&dir, Some(seeds[0]));
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set.clone());

    std::fs::write(dir.join(V5_VOTE_LOCK_FILE), b"not a lock").unwrap();
    let block = propose(&dir, &signers[1], 1);
    let msg = ChainSyncMsgV5::Proposal(ProposalMsgV5 {
        block: block.clone(),
    });
    let proposer = signers[1].validator_id();
    let (outcome, vote) = state.ingest_and_vote_chain_msg_v5(proposer, msg.clone());
    assert!(matches!(
        outcome,
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));
    assert!(vote.is_none(), "an unreadable lock refuses the vote");

    std::fs::remove_file(dir.join(V5_VOTE_LOCK_FILE)).unwrap();
    let (outcome, vote) = state.ingest_and_vote_chain_msg_v5(proposer, msg.clone());
    assert!(matches!(outcome, IngestOutcome::Duplicate));
    let vote = vote.expect("the repeated proposal gets the vote");
    assert_eq!(
        opened_vote(&vote, &set).header.block_hash(),
        block.header.block_hash()
    );
    let (_, vote) = state.ingest_and_vote_chain_msg_v5(proposer, msg);
    assert!(vote.is_none(), "one vote per height");

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two operator processes on one data directory must not both pass the
/// lock check: the read-check-write of the vote lock holds an exclusive
/// lock on `chain_vote_lock_v5.json.lock`, and waits for another holder.
#[test]
fn vote_lock_waits_for_another_holder() {
    let (seeds, signers) = signers(4);
    let dir = fresh_dir("sidecar");
    let state = Arc::new(open_state(&dir, Some(seeds[0])));
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set(&signers));
    let block = propose(&dir, &signers[1], 1);
    assert!(matches!(
        ingest_proposal(&state, &signers[1], &block),
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));

    let holder = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("chain_vote_lock_v5.json.lock"))
        .unwrap();
    holder.lock().unwrap();
    let worker = state.clone();
    let hash = block.header.block_hash();
    let voting = std::thread::spawn(move || worker.chain_vote_v5(1, hash));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!voting.is_finished(), "the vote waits for the other holder");
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists());
    holder.unlock().unwrap();
    drop(holder);
    assert!(voting.join().unwrap().is_some());
    assert!(dir.join(V5_VOTE_LOCK_FILE).is_file());

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An operator outside the set relays but never endorses, and writes no
/// lock; an unknown proposal hash is never endorsed either.
#[test]
fn operator_outside_the_set_never_votes() {
    let (seeds, signers) = signers(5);
    let dir = fresh_dir("outsider");
    let state = open_state(&dir, Some(seeds[4]));
    persist_genesis(&dir, &signers[..4]);
    state.set_chain_validators_v5(set(&signers[..4]));

    let block = propose(&dir, &signers[1], 1);
    assert!(matches!(
        ingest_proposal(&state, &signers[1], &block),
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));
    assert!(state.chain_vote_v5(1, block.header.block_hash()).is_none());
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists());

    let member_dir = fresh_dir("member");
    let member = open_state(&member_dir, Some(seeds[0]));
    persist_genesis(&member_dir, &signers[..4]);
    member.set_chain_validators_v5(set(&signers[..4]));
    assert!(member.chain_vote_v5(1, [0x77; 32]).is_none());
    assert!(!member_dir.join(V5_VOTE_LOCK_FILE).exists());

    drop(state);
    drop(member);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&member_dir);
}

/// The consensus key is created once with the operator, persists, and is
/// not the operator's identity key.
#[test]
fn operator_v5_consensus_key_is_persistent_and_independent() {
    let dir = fresh_dir("key");
    let state = open_state(&dir, None);
    let key = state.chain_validator_key_v5();
    let seed = std::fs::read(dir.join(V5_VALIDATOR_SEED_FILE)).unwrap();
    assert_eq!(seed.len(), 64);
    assert_ne!(key.key, state.hybrid_signing_key.to_verifying_bytes());
    drop(state);

    let reopened = open_state(&dir, None);
    assert_eq!(reopened.chain_validator_key_v5(), key);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}
