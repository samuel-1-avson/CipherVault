//! CHAIN-06 slice B (ADR-019): a v5 validator operator takes vault
//! transactions into a bounded pool and proposes them in its own time slot.
//! A proposal is the proposer's endorsement, so the operator takes the vote
//! lock before the proposal leaves it and never proposes at a height it
//! already voted on. These tests drive `OperatorState` and the HTTP routes
//! directly; the gossip path is
//! `swarm_chain::v5_operator_fleet_commits_submitted_transactions`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use ciphervault_chain::sync::IngestOutcome;
use ciphervault_chain::{
    ChainSyncEnvelopeV5, ChainSyncMsgV5, CipherChainBlockV5, CommitmentTx, ConsensusSigner,
    HybridConsensusSigner, ProposalMsgV5, SovereignLedgerV5, ValidatorSetV5, VoteMsgV5,
    SOVEREIGN_CHAIN_ID_STR,
};
use ciphervault_crypto::{generate_signing_key, signatures::sign_with_domain};
use ciphervault_operator::chain_producer_v5::{
    eligible_proposer, ProducerConfigV5, MAX_PENDING_PER_SUBMITTER, MAX_TXS_PER_BLOCK,
};
use ciphervault_operator::state::{
    ChainTxRejectV5, OperatorSecurityConfig, PERMISSION_VAULT_DEFAULT,
};
use ciphervault_operator::swarm::behaviour::GOSSIP_MAX_TRANSMIT_SIZE;
use ciphervault_operator::{create_router, OperatorState};
use ed25519_dalek::SigningKey;
use tower::ServiceExt;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

const V5_VALIDATOR_SEED_FILE: &str = "validator_v5.seed";
const V5_VOTE_LOCK_FILE: &str = "chain_vote_lock_v5.json";

/// An `(Ed25519 seed, ML-DSA-65 seed)` pair, as stored in the seed file.
type SeedPair = ([u8; 32], [u8; 32]);

fn fresh_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ciphervault-v5-producer-{}-{}-{tag}",
        std::process::id(),
        DIR_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn signers(count: u8) -> (Vec<SeedPair>, Vec<HybridConsensusSigner>) {
    let seeds: Vec<SeedPair> = (0..count)
        .map(|i| ([0x61 + i; 32], [0xb1 + i; 32]))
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

fn open_state(
    dir: &Path,
    seed: Option<SeedPair>,
    security: OperatorSecurityConfig,
) -> Arc<OperatorState> {
    if let Some((ed, ml)) = seed {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(V5_VALIDATOR_SEED_FILE), [ed, ml].concat()).unwrap();
    }
    Arc::new(OperatorState::new_with_security(
        "chain-v5-producer".to_string(),
        dir.to_path_buf(),
        generate_signing_key(),
        security,
    ))
}

/// Genesis a few seconds ago on the real clock. Proposals in these tests
/// are stamped just after their parent, and a voting operator checks that
/// time against its own clock (ADR-021).
fn persist_genesis(dir: &Path, signers: &[HybridConsensusSigner]) {
    let chain_dir = dir.join("chain");
    std::fs::create_dir_all(&chain_dir).unwrap();
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    SovereignLedgerV5::create_genesis(
        SOVEREIGN_CHAIN_ID_STR,
        set(signers),
        &refs,
        now_ms - 10_000,
        Some(chain_dir),
    )
    .unwrap();
}

/// An operator holding `signers[0]`'s key in a four-validator v5 fleet.
fn operator(
    tag: &str,
    security: OperatorSecurityConfig,
) -> (
    PathBuf,
    Arc<OperatorState>,
    Vec<HybridConsensusSigner>,
    ValidatorSetV5,
) {
    let (seeds, signers) = signers(4);
    let set = set(&signers);
    let dir = fresh_dir(tag);
    let state = open_state(&dir, Some(seeds[0]), security);
    persist_genesis(&dir, &signers);
    state.set_chain_validators_v5(set.clone());
    (dir, state, signers, set)
}

fn client_key(byte: u8) -> ConsensusSigner {
    ConsensusSigner::from_bytes(&[byte; 32])
}

/// A v5-signed commitment transaction; `seed` picks a distinct commitment.
fn v5_tx(client: &ConsensusSigner, seed: u8, nonce: u64) -> CommitmentTx {
    let salt = [seed; 32];
    let head_cid = [seed.wrapping_add(1); 32];
    let mut tx = CommitmentTx {
        version: 0,
        vault_id: [0x44; 32],
        salt,
        head_cid,
        commitment: CommitmentTx::calculate_commitment(&salt, &head_cid),
        client_pubkey: [0u8; 32],
        signature: [0u8; 64],
        nonce,
        timestamp_ms: 2_000,
    };
    client.sign_tx_v5(&mut tx, SOVEREIGN_CHAIN_ID_STR);
    tx
}

/// The replica's tip: `(height, finalized timestamp)`.
fn tip(state: &OperatorState) -> (u64, u64) {
    let height = state.chain_hub_height_v5().expect("v5 replica");
    let block = &state.chain_block_range_v5(height, 1)[0];
    (height, block.header.timestamp_ms)
}

/// The first moment after `tip_ms` at which `id` may propose `height`.
fn slot_for(
    set: &ValidatorSetV5,
    height: u64,
    tip_ms: u64,
    id: [u8; 32],
    config: &ProducerConfigV5,
) -> u64 {
    (0..2 * set.len() as u64)
        .map(|k| tip_ms + k * config.slot_ms + config.guard_ms)
        .find(|&now| eligible_proposer(set.ids(), height, tip_ms, now, config) == Some(id))
        .expect("every validator gets a slot")
}

fn proposal(raw: &[u8], set: &ValidatorSetV5) -> Option<CipherChainBlockV5> {
    let envelope: ChainSyncEnvelopeV5 = serde_json::from_slice(raw).unwrap();
    match envelope.open(set).expect("producer envelope opens") {
        ChainSyncMsgV5::Proposal(proposal) => Some(proposal.block.clone()),
        _ => None,
    }
}

fn vote(voter: &HybridConsensusSigner, block: &CipherChainBlockV5) -> ChainSyncMsgV5 {
    let observed_ms = block.header.timestamp_ms;
    ChainSyncMsgV5::Vote(VoteMsgV5 {
        chain_id: SOVEREIGN_CHAIN_ID_STR.to_string(),
        header: block.header.clone(),
        observed_ms,
        endorsement: voter.sign_header_at(&block.header, observed_ms).unwrap(),
    })
}

/// The operator proposes once per height, only inside its own slot, and
/// only after the vote lock records the block.
#[test]
fn producer_proposes_only_in_its_own_slot_and_locks_first() {
    let (dir, state, signers, set) = operator("slot", OperatorSecurityConfig::legacy());
    let config = ProducerConfigV5::default();
    let me = signers[0].validator_id();
    assert_eq!(
        state.submit_chain_tx_v5(v5_tx(&client_key(0x01), 1, 1), "vault-a"),
        Ok(1)
    );

    let (height, tip_ms) = tip(&state);
    assert_eq!(height, 0);
    let mine = slot_for(&set, 1, tip_ms, me, &config);
    let theirs = slot_for(&set, 1, tip_ms, signers[1].validator_id(), &config);
    // Not in another validator's slot, not before the guard, not late.
    assert!(state.chain_producer_tick_v5(theirs, true).is_empty());
    assert!(state.chain_producer_tick_v5(mine - 1, true).is_empty());
    assert!(state
        .chain_producer_tick_v5(mine + config.slot_ms / 2, true)
        .is_empty());
    // Not while the operator has no peer to send the proposal to.
    assert!(state.chain_producer_tick_v5(mine, false).is_empty());
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists());

    let sent = state.chain_producer_tick_v5(mine, true);
    assert_eq!(sent.len(), 1);
    let block = proposal(&sent[0], &set).expect("a proposal");
    assert_eq!(block.header.height, 1);
    assert_eq!(block.header.proposer, me);
    assert_eq!(block.transactions.len(), 1);
    let lock: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join(V5_VOTE_LOCK_FILE)).unwrap()).unwrap();
    assert_eq!(lock["height"], 1);
    assert_eq!(lock["block_hash"], hex::encode(block.header.block_hash()));
    // The proposal is the operator's endorsement; it sends no extra vote.
    assert!(state.chain_vote_v5(1, block.header.block_hash()).is_none());

    // One proposal per height, re-sent only after the rebroadcast interval.
    assert!(state.chain_producer_tick_v5(mine + 1, true).is_empty());
    let again = state.chain_producer_tick_v5(mine + config.rebroadcast_ms, true);
    assert_eq!(again.len(), 1);
    assert_eq!(
        proposal(&again[0], &set).unwrap().header.block_hash(),
        block.header.block_hash()
    );

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Proposing at a height the operator already voted on would sign two
/// blocks at that height. The lock forbids it, also after a restart.
#[test]
fn producer_never_proposes_at_a_height_it_voted_on() {
    let (dir, state, signers, set) = operator("voted", OperatorSecurityConfig::legacy());
    let config = ProducerConfigV5::default();
    let (_, tip_ms) = tip(&state);
    let mine = slot_for(&set, 1, tip_ms, signers[0].validator_id(), &config);

    let ledger = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, dir.join("chain")).unwrap();
    let theirs = ledger
        .propose_block(&signers[1], vec![], tip_ms + 1, None)
        .unwrap();
    assert!(matches!(
        state.ingest_chain_msg_v5(
            signers[1].validator_id(),
            ChainSyncMsgV5::Proposal(ProposalMsgV5 {
                block: theirs.clone()
            }),
        ),
        IngestOutcome::ProposalAccepted { height: 1, .. }
    ));
    assert!(state.chain_vote_v5(1, theirs.header.block_hash()).is_some());

    // A proposal is pending at this height: the operator does not compete.
    let tx = v5_tx(&client_key(0x02), 3, 1);
    assert_eq!(state.submit_chain_tx_v5(tx.clone(), "vault-a"), Ok(1));
    let sent = state.chain_producer_tick_v5(mine, true);
    assert!(sent.iter().all(|raw| proposal(raw, &set).is_none()));
    drop(state);

    // After a restart nothing is pending, but the lock still holds height 1.
    let state = open_state(&dir, None, OperatorSecurityConfig::legacy());
    state.set_chain_validators_v5(set.clone());
    assert_eq!(state.submit_chain_tx_v5(tx, "vault-a"), Ok(1));
    assert!(state.chain_producer_tick_v5(mine, true).is_empty());
    let lock: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join(V5_VOTE_LOCK_FILE)).unwrap()).unwrap();
    assert_eq!(lock["height"], 1);
    assert_eq!(lock["block_hash"], hex::encode(theirs.header.block_hash()));

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// No empty blocks, and no intake or proposals without a replica or
/// outside the set.
#[test]
fn producer_needs_transactions_a_replica_and_membership() {
    let (dir, state, signers, set) = operator("idle", OperatorSecurityConfig::legacy());
    let config = ProducerConfigV5::default();
    let (_, tip_ms) = tip(&state);
    let mine = slot_for(&set, 1, tip_ms, signers[0].validator_id(), &config);
    assert!(state.chain_producer_tick_v5(mine, true).is_empty());
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists());

    let outsider_dir = fresh_dir("outsider");
    let outsider = open_state(
        &outsider_dir,
        Some(([0x7a; 32], [0x7b; 32])),
        OperatorSecurityConfig::legacy(),
    );
    outsider.set_chain_validators_v5(set.clone());
    assert_eq!(
        outsider.submit_chain_tx_v5(v5_tx(&client_key(0x03), 5, 1), "vault-a"),
        Err(ChainTxRejectV5::NoReplica)
    );
    persist_genesis(&outsider_dir, &signers);
    outsider.set_chain_validators_v5(set.clone());
    assert_eq!(
        outsider.submit_chain_tx_v5(v5_tx(&client_key(0x03), 5, 1), "vault-a"),
        Err(ChainTxRejectV5::NotValidator)
    );
    for k in 0..8 {
        let now = tip_ms + k * config.slot_ms + config.guard_ms;
        assert!(outsider.chain_producer_tick_v5(now, true).is_empty());
    }
    assert!(!outsider_dir.join(V5_VOTE_LOCK_FILE).exists());

    drop(state);
    drop(outsider);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outsider_dir);
}

/// Intake checks the v5 signature, refuses a commitment it already holds,
/// and caps what one submitter can queue.
#[test]
fn transaction_intake_rejects_invalid_duplicate_and_excess() {
    let (dir, state, _signers, _set) = operator("intake", OperatorSecurityConfig::legacy());
    let alice = client_key(0x04);

    let mut v4_signed = v5_tx(&alice, 10, 1);
    alice.sign_tx(&mut v4_signed, SOVEREIGN_CHAIN_ID_STR);
    assert!(matches!(
        state.submit_chain_tx_v5(v4_signed, "vault-a"),
        Err(ChainTxRejectV5::Invalid(_))
    ));
    let mut tampered = v5_tx(&alice, 11, 1);
    tampered.nonce = 2;
    assert!(matches!(
        state.submit_chain_tx_v5(tampered, "vault-a"),
        Err(ChainTxRejectV5::Invalid(_))
    ));

    let tx = v5_tx(&alice, 12, 1);
    assert_eq!(state.submit_chain_tx_v5(tx.clone(), "vault-a"), Ok(1));
    assert_eq!(
        state.submit_chain_tx_v5(tx, "vault-b"),
        Err(ChainTxRejectV5::Duplicate)
    );
    assert_eq!(
        state.submit_chain_tx_v5(v5_tx(&alice, 12, 2), "vault-b"),
        Err(ChainTxRejectV5::Duplicate)
    );

    for i in 1..MAX_PENDING_PER_SUBMITTER {
        let tx = v5_tx(&alice, 20 + i as u8, 10 + i as u64);
        assert!(state.submit_chain_tx_v5(tx, "vault-a").is_ok());
    }
    assert_eq!(
        state.submit_chain_tx_v5(v5_tx(&alice, 100, 100), "vault-a"),
        Err(ChainTxRejectV5::SubmitterLimit)
    );
    assert!(state
        .submit_chain_tx_v5(v5_tx(&alice, 101, 101), "vault-b")
        .is_ok());
    assert_eq!(state.chain_pending_txs_v5(), MAX_PENDING_PER_SUBMITTER + 1);

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A full block stays under the gossip limit; what commits leaves the pool,
/// stale and anchored transactions are refused, and the next height takes
/// the rest.
#[test]
fn full_blocks_fit_the_gossip_limit_and_committed_transactions_leave_the_pool() {
    let (dir, state, signers, set) = operator("full", OperatorSecurityConfig::legacy());
    let config = ProducerConfigV5::default();
    let me = signers[0].validator_id();
    let extra = 8;
    let total = MAX_TXS_PER_BLOCK + extra;
    let txs: Vec<CommitmentTx> = (0..total)
        .map(|i| v5_tx(&client_key(i as u8 + 1), i as u8 + 1, 5))
        .collect();
    for (i, tx) in txs.iter().enumerate() {
        let submitter = format!("vault-{}", i / MAX_PENDING_PER_SUBMITTER);
        assert!(state.submit_chain_tx_v5(tx.clone(), &submitter).is_ok());
    }

    let (_, tip_ms) = tip(&state);
    let sent = state.chain_producer_tick_v5(slot_for(&set, 1, tip_ms, me, &config), true);
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].len() < GOSSIP_MAX_TRANSMIT_SIZE,
        "a {MAX_TXS_PER_BLOCK}-transaction proposal is {} bytes",
        sent[0].len()
    );
    let block = proposal(&sent[0], &set).unwrap();
    assert_eq!(block.transactions.len(), MAX_TXS_PER_BLOCK);
    assert_eq!(state.chain_pending_txs_v5(), total);

    // The proposer's endorsement plus two votes reach the quorum of 3.
    assert!(matches!(
        state.ingest_chain_msg_v5(signers[1].validator_id(), vote(&signers[1], &block)),
        IngestOutcome::VoteCollected { .. }
    ));
    assert!(matches!(
        state.ingest_chain_msg_v5(signers[2].validator_id(), vote(&signers[2], &block)),
        IngestOutcome::Committed { height: 1, .. }
    ));
    assert_eq!(state.chain_pending_txs_v5(), extra);

    // Anchored commitments and spent nonces are refused at intake.
    let included = &block.transactions[0];
    assert_eq!(
        state.submit_chain_tx_v5(included.clone(), "vault-z"),
        Err(ChainTxRejectV5::Duplicate)
    );
    let stale_client = txs
        .iter()
        .position(|tx| tx == included)
        .map(|i| client_key(i as u8 + 1))
        .unwrap();
    assert!(matches!(
        state.submit_chain_tx_v5(v5_tx(&stale_client, 200, 4), "vault-z"),
        Err(ChainTxRejectV5::Invalid(_))
    ));

    let (height, tip_ms) = tip(&state);
    assert_eq!(height, 1);
    let sent = state.chain_producer_tick_v5(slot_for(&set, 2, tip_ms, me, &config), true);
    let next = sent
        .iter()
        .find_map(|raw| proposal(raw, &set))
        .expect("a proposal at height 2");
    assert_eq!(next.header.height, 2);
    assert_eq!(next.transactions.len(), extra);

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Enrolls one device and returns its session token.
fn session(state: &OperatorState, key: &SigningKey, vault: &str) -> String {
    let pk = hex::encode(key.verifying_key().as_bytes());
    state
        .enroll_identity_with_binding(vault, &pk, PERMISSION_VAULT_DEFAULT, None, None)
        .unwrap();
    let (challenge, nonce, _) = state
        .issue_challenge_with_binding(vault, &pk, None, None)
        .unwrap();
    state
        .verify_and_create_session(
            &challenge,
            &pk,
            &hex::encode(sign_with_domain(
                key,
                b"operator_challenge",
                &hex::decode(nonce).unwrap(),
            )),
        )
        .unwrap()
        .unwrap()
}

async fn post(
    router: axum::Router,
    path: &str,
    session: Option<(&str, &str)>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some((token, vault)) = session {
        builder = builder
            .header("authorization", format!("Bearer {token}"))
            .header("x-ciphervault-id", vault);
    }
    let response = router
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// Transaction intake needs a vault session: without one, anybody could
/// write commitments to the chain.
#[tokio::test]
async fn transaction_endpoint_requires_a_vault_session() {
    let (dir, state, _signers, _set) =
        operator("http-tx", OperatorSecurityConfig::from_flags(None, None));
    let router = create_router(state.clone());
    let vault = hex::encode([0x42u8; 32]);
    let tx = serde_json::to_value(v5_tx(&client_key(0x09), 9, 1)).unwrap();

    let (status, _) = post(router.clone(), "/v1/chain/v5/tx", None, tx.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(state.chain_pending_txs_v5(), 0);

    let token = session(&state, &generate_signing_key(), &vault);
    let (status, body) = post(
        router.clone(),
        "/v1/chain/v5/tx",
        Some((&token, &vault)),
        tx.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(body["status"], "queued");
    assert_eq!(body["pending"], 1);

    let (status, _) = post(router, "/v1/chain/v5/tx", Some((&token, &vault)), tx).await;
    assert_eq!(status, StatusCode::CONFLICT);

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The v5 publish route takes a sealed proposal like gossip does, and the
/// operator votes on it. A seal from outside the set is refused.
#[tokio::test]
async fn v5_publish_endpoint_takes_a_proposal_and_votes() {
    let (dir, state, signers, _set) = operator("http-publish", OperatorSecurityConfig::legacy());
    let router = create_router(state.clone());
    let (_, tip_ms) = tip(&state);
    let ledger = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, dir.join("chain")).unwrap();
    let block = ledger
        .propose_block(&signers[1], vec![], tip_ms + 1, None)
        .unwrap();
    let msg = ChainSyncMsgV5::Proposal(ProposalMsgV5 { block });

    let outsider = HybridConsensusSigner::from_seeds([0x7c; 32], [0x7d; 32]);
    let forged = ChainSyncEnvelopeV5::seal(&outsider, msg.clone()).unwrap();
    let (status, _) = post(
        router.clone(),
        "/v1/chain/v5/publish",
        None,
        serde_json::to_value(&forged).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!dir.join(V5_VOTE_LOCK_FILE).exists());

    let envelope = ChainSyncEnvelopeV5::seal(&signers[1], msg).unwrap();
    let (status, body) = post(
        router,
        "/v1/chain/v5/publish",
        None,
        serde_json::to_value(&envelope).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["outcome"], "proposal_accepted");
    assert_eq!(body["voted"], true);
    assert_eq!(body["gossip_published"], false);
    assert!(dir.join(V5_VOTE_LOCK_FILE).is_file());

    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}
