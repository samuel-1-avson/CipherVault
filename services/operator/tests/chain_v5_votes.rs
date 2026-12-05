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
    SovereignLedgerV5, ValidatorSetV5, VoteMsgV5, MAX_PROPOSAL_CLOCK_SKEW_MS,
    SOVEREIGN_CHAIN_ID_STR,
};
use ciphervault_crypto::generate_signing_key;
use ciphervault_operator::OperatorState;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

const V5_VALIDATOR_SEED_FILE: &str = "validator_v5.seed";
const V5_VOTE_LOCK_FILE: &str = "chain_vote_lock_v5.json";

/// Operators judge a proposal's time by their own clock (ADR-021), so the
/// fixtures use real time: genesis this long ago, and proposals a few
/// seconds in the past (a vote at the operator's own clock would differ).
const GENESIS_AGE_MS: u64 = 10 * 60_000;
const PROPOSAL_AGE_MS: u64 = 5_000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A proposal time on the operator's clock, after `parent_ms`.
fn fresh_ms(parent_ms: u64) -> u64 {
    (now_ms() - PROPOSAL_AGE_MS).max(parent_ms + 1)
}

/// One genesis time for the whole test binary, so every replica a test
/// builds is of the same chain.
fn genesis_ms() -> u64 {
    static GENESIS_MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *GENESIS_MS.get_or_init(|| now_ms() - GENESIS_AGE_MS)
}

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
        genesis_ms(),
        Some(chain_dir),
    )
    .unwrap();
}

/// A proposal on the operator's chain; `offset_ms` tells proposals apart.
fn propose(dir: &Path, proposer: &HybridConsensusSigner, offset_ms: u64) -> CipherChainBlockV5 {
    let ledger = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, dir.join("chain")).unwrap();
    let parent_ms = ledger.latest_block().header.timestamp_ms;
    propose_at(dir, proposer, fresh_ms(parent_ms) + offset_ms)
}

fn propose_at(
    dir: &Path,
    proposer: &HybridConsensusSigner,
    timestamp_ms: u64,
) -> CipherChainBlockV5 {
    let ledger = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, dir.join("chain")).unwrap();
    ledger
        .propose_block(proposer, vec![], timestamp_ms, None)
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
    // ADR-021: the vote is at the proposal's time, not the operator's clock.
    assert_eq!(vote.observed_ms, first.header.timestamp_ms);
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
    let (outcome, votes) = state.ingest_and_vote_chain_msg_v5(proposer, msg.clone());
    assert!(matches!(
        outcome,
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));
    assert!(votes.is_empty(), "an unreadable lock refuses the vote");

    std::fs::remove_file(dir.join(V5_VOTE_LOCK_FILE)).unwrap();
    let (outcome, votes) = state.ingest_and_vote_chain_msg_v5(proposer, msg.clone());
    assert!(matches!(outcome, IngestOutcome::Duplicate));
    assert_eq!(votes.len(), 1, "the repeated proposal gets the vote");
    assert_eq!(
        opened_vote(&votes[0], &set).header.block_hash(),
        block.header.block_hash()
    );
    let (_, votes) = state.ingest_and_vote_chain_msg_v5(proposer, msg);
    assert!(votes.is_empty(), "one vote per height");

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A second replica of the same chain in its own directory, so a test can
/// build certified blocks and later proposals without touching the
/// operator's.
fn scratch_ledger(signers: &[HybridConsensusSigner]) -> (PathBuf, SovereignLedgerV5) {
    let dir = fresh_dir("scratch");
    persist_genesis(&dir, signers);
    let ledger = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, dir.join("chain")).unwrap();
    (dir, ledger)
}

/// Extends `ledger` by one block from `proposer`, endorsed by `endorsers`
/// at the header time, and returns the certified block.
fn certify_next(
    ledger: &mut SovereignLedgerV5,
    proposer: &HybridConsensusSigner,
    endorsers: &[&HybridConsensusSigner],
) -> CipherChainBlockV5 {
    let mut block = next_proposal(ledger, proposer);
    for signer in endorsers {
        let sig = signer.sign_header(&block.header).unwrap();
        block.header.hybrid_signatures.push(sig);
    }
    block
        .header
        .hybrid_signatures
        .sort_by_key(|sig| sig.validator);
    ledger.commit_block(block.clone()).unwrap();
    block
}

fn next_proposal(
    ledger: &SovereignLedgerV5,
    proposer: &HybridConsensusSigner,
) -> CipherChainBlockV5 {
    let parent_ms = ledger.latest_block().header.timestamp_ms;
    ledger
        .propose_block(proposer, vec![], fresh_ms(parent_ms), None)
        .unwrap()
}

fn proposal_msg(block: &CipherChainBlockV5) -> ChainSyncMsgV5 {
    ChainSyncMsgV5::Proposal(ProposalMsgV5 {
        block: block.clone(),
    })
}

/// Review finding 9 on #118: a proposal that arrives while the operator is
/// behind is kept, and gets the vote once catch-up reaches its parent.
#[test]
fn proposal_ahead_of_the_tip_gets_the_vote_after_catch_up() {
    let (seeds, signers) = signers(4);
    let set = set(&signers);
    let dir = fresh_dir("ahead");
    let state = open_state(&dir, Some(seeds[0]));
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set.clone());
    let (scratch, mut ledger) = scratch_ledger(&signers);
    let first = certify_next(&mut ledger, &signers[1], &[&signers[2], &signers[3]]);
    let second = next_proposal(&ledger, &signers[2]);

    let (outcome, votes) =
        state.ingest_and_vote_chain_msg_v5(signers[2].validator_id(), proposal_msg(&second));
    assert!(matches!(
        outcome,
        IngestOutcome::NeedCatchup {
            height: 2,
            latest: 0
        }
    ));
    assert!(votes.is_empty());
    assert!(state.replay_deferred_chain_v5().is_empty(), "still behind");

    assert_eq!(state.chain_catchup_v5(vec![first]), Ok(1));
    let votes = state.replay_deferred_chain_v5();
    assert_eq!(votes.len(), 1, "the kept proposal gets the vote");
    assert_eq!(
        opened_vote(&votes[0], &set).header.block_hash(),
        second.header.block_hash()
    );
    assert!(state.replay_deferred_chain_v5().is_empty(), "replayed once");

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&scratch);
}

/// A kept proposal for a height that catch-up shows was decided otherwise
/// is dropped, and nothing is signed or locked for it.
#[test]
fn kept_proposal_is_dropped_once_its_height_is_decided() {
    let (seeds, signers) = signers(4);
    let dir = fresh_dir("decided");
    let state = open_state(&dir, Some(seeds[0]));
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set(&signers));
    let (scratch, mut ledger) = scratch_ledger(&signers);
    let first = certify_next(&mut ledger, &signers[1], &[&signers[2], &signers[3]]);
    let losing = next_proposal(&ledger, &signers[2]);
    let decided = certify_next(&mut ledger, &signers[3], &[&signers[1], &signers[2]]);
    assert_ne!(losing.header.block_hash(), decided.header.block_hash());

    let (outcome, _) =
        state.ingest_and_vote_chain_msg_v5(signers[2].validator_id(), proposal_msg(&losing));
    assert!(matches!(outcome, IngestOutcome::NeedCatchup { .. }));
    assert_eq!(state.chain_catchup_v5(vec![first, decided]), Ok(2));
    assert!(state.replay_deferred_chain_v5().is_empty());
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists());

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&scratch);
}

/// An operator with no replica yet keeps the proposal that makes it
/// bootstrap, and votes on it once the bootstrap reaches its parent.
#[test]
fn proposal_received_before_bootstrap_gets_the_vote_after_it() {
    let (seeds, signers) = signers(4);
    let set = set(&signers);
    let (scratch, mut ledger) = scratch_ledger(&signers);
    let first = certify_next(&mut ledger, &signers[1], &[&signers[2], &signers[3]]);
    let second = next_proposal(&ledger, &signers[2]);

    // A peer that holds block 1 serves the origin.
    let peer_dir = fresh_dir("origin");
    let peer = open_state(&peer_dir, None);
    persist_genesis(&peer_dir, &signers);
    peer.set_chain_validators_v5(set.clone());
    assert_eq!(peer.chain_catchup_v5(vec![first]), Ok(1));

    // The operator holds only the pinned set.
    let dir = fresh_dir("fresh");
    let state = open_state(&dir, Some(seeds[0]));
    state.set_chain_validators_v5(set.clone());
    assert_eq!(state.chain_hub_height_v5(), None);
    let (outcome, votes) =
        state.ingest_and_vote_chain_msg_v5(signers[2].validator_id(), proposal_msg(&second));
    assert!(matches!(outcome, IngestOutcome::Rejected(_)), "no replica");
    assert!(votes.is_empty());

    let (initial_state, blocks) = peer.chain_origin_v5().expect("peer serves its origin");
    assert_eq!(state.chain_bootstrap_v5(initial_state, blocks), Ok(1));
    let votes = state.replay_deferred_chain_v5();
    assert_eq!(votes.len(), 1, "the kept proposal gets the vote");
    assert_eq!(
        opened_vote(&votes[0], &set).header.block_hash(),
        second.header.block_hash()
    );

    drop(state);
    drop(peer);
    for dir in [dir, peer_dir, scratch] {
        let _ = std::fs::remove_dir_all(&dir);
    }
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

/// ADR-021: the block time is the proposer's, so each voter bounds it by
/// its own clock. A proposal stamped more than the allowed skew ahead, or
/// already older than that when it arrives, gets no vote and no lock. One
/// inside the window does.
#[test]
fn operator_refuses_a_proposal_outside_its_clock_window() {
    let (seeds, signers) = signers(4);
    let set = set(&signers);
    let dir = fresh_dir("window");
    let state = open_state(&dir, Some(seeds[0]));
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set.clone());

    let now = now_ms();
    let ahead = propose_at(&dir, &signers[1], now + MAX_PROPOSAL_CLOCK_SKEW_MS + 60_000);
    let stale = propose_at(&dir, &signers[2], now - MAX_PROPOSAL_CLOCK_SKEW_MS - 60_000);
    for (proposer, block) in [(&signers[1], &ahead), (&signers[2], &stale)] {
        let (outcome, votes) =
            state.ingest_and_vote_chain_msg_v5(proposer.validator_id(), proposal_msg(block));
        assert!(
            matches!(outcome, IngestOutcome::ProposalAccepted { height: 1, .. }),
            "{outcome:?}"
        );
        assert!(votes.is_empty(), "no vote outside the clock window");
        assert!(state.chain_vote_v5(1, block.header.block_hash()).is_none());
    }
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists(), "nothing locked");

    let timely = propose(&dir, &signers[3], 0);
    let (_, votes) =
        state.ingest_and_vote_chain_msg_v5(signers[3].validator_id(), proposal_msg(&timely));
    assert_eq!(votes.len(), 1, "a proposal inside the window gets the vote");
    assert_eq!(
        opened_vote(&votes[0], &set).observed_ms,
        timely.header.timestamp_ms
    );

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-021: a proposal that reached this operator late still gets its
/// vote once f + 1 members have endorsed it, since one of them is honest
/// and saw it on time. Without this, members already locked on it could
/// never complete the height. Four members tolerate one faulty member, so
/// the proposer and one voter are enough.
#[test]
fn late_proposal_gets_the_vote_once_enough_members_endorsed_it() {
    let (seeds, signers) = signers(4);
    let set = set(&signers);
    let dir = fresh_dir("late");
    let state = open_state(&dir, Some(seeds[0]));
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set.clone());

    let late = propose_at(
        &dir,
        &signers[1],
        now_ms() - MAX_PROPOSAL_CLOCK_SKEW_MS - 60_000,
    );
    let proposer = signers[1].validator_id();
    let (outcome, votes) = state.ingest_and_vote_chain_msg_v5(proposer, proposal_msg(&late));
    assert!(matches!(
        outcome,
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));
    assert!(votes.is_empty(), "only the proposer vouches for it");
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists());

    let vote = VoteMsgV5 {
        chain_id: SOVEREIGN_CHAIN_ID_STR.to_string(),
        header: late.header.clone(),
        observed_ms: late.header.timestamp_ms,
        endorsement: signers[2].sign_header(&late.header).unwrap(),
    };
    assert!(matches!(
        state.ingest_chain_msg_v5(signers[2].validator_id(), ChainSyncMsgV5::Vote(vote)),
        IngestOutcome::VoteCollected { .. }
    ));

    // The proposer re-sends it (ADR-019); now two members vouch for it.
    let (outcome, votes) = state.ingest_and_vote_chain_msg_v5(proposer, proposal_msg(&late));
    assert!(matches!(outcome, IngestOutcome::Duplicate), "{outcome:?}");
    assert_eq!(votes.len(), 1, "the late proposal gets the vote");
    assert_eq!(
        opened_vote(&votes[0], &set).observed_ms,
        late.header.timestamp_ms
    );
    assert_eq!(state.chain_hub_height_v5(), Some(1), "the quorum completes");

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}
