//! Chain-sync gossip transport tests (Phase 2, item 3).
//!
//! Two live operator swarms prove envelopes cross the mesh and the
//! transport admission gate classifies them: well-formed fleet messages
//! are accepted and relayed, forgeries and non-members are rejected
//! (Byzantine penalty), wrong-chain payloads and the unset-validator case
//! are ignored without penalty. Consensus decisions stay in
//! `ciphervault-chain::sync` unit tests; this suite covers the bytes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ciphervault_chain::sync::{ChainSyncEnvelope, ChainSyncMsg, ProposalMsg, VoteMsg};
use ciphervault_chain::{
    hash_leaf, BlockHeader, ChainSyncEnvelopeV5, ChainSyncMsgV5, CipherChainBlock,
    CipherChainBlockV5, CommitmentTx, ConsensusSigner, HybridConsensusSigner, MerkleTree,
    ProposalMsgV5, SovereignLedger, SovereignLedgerV5, ValidatorSet, ValidatorSetV5,
    SOVEREIGN_CHAIN_ID_STR,
};
use ciphervault_crypto::generate_signing_key;
use ciphervault_operator::chain_producer_v5::{self, ProducerConfigV5};
use ciphervault_operator::state::ChainAdmissionV5;
use ciphervault_operator::swarm::behaviour::GOSSIP_MAX_TRANSMIT_SIZE;
use ciphervault_operator::swarm::repair::RepairConfig;
use ciphervault_operator::swarm::{boot_swarm, ChainStats, SwarmHandle, SwarmNodeConfig};
use ciphervault_operator::OperatorState;
use ciphervault_storage::types::PeerDescriptor;

static NODE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestNode {
    handle: SwarmHandle,
    _task: tokio::task::JoinHandle<()>,
    dir: std::path::PathBuf,
}

impl Drop for TestNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn legacy_state(
    id: String,
    dir: std::path::PathBuf,
    key: ed25519_dalek::SigningKey,
) -> OperatorState {
    OperatorState::new_with_security(
        id,
        dir,
        key,
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    )
}

async fn boot_node(operator_id: &str) -> (TestNode, Arc<OperatorState>) {
    boot_node_with(operator_id, None).await
}

/// The operator's v5 consensus seed file: the Ed25519 seed, then the
/// ML-DSA-65 seed.
const V5_VALIDATOR_SEED_FILE: &str = "validator_v5.seed";

/// Boots an operator whose v5 consensus seed file is written before it
/// starts, so the test knows its validator key.
async fn boot_node_with(
    operator_id: &str,
    v5_seeds: Option<([u8; 32], [u8; 32])>,
) -> (TestNode, Arc<OperatorState>) {
    let slot = NODE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ciphervault-swarm-chain-{}-{}-{}",
        std::process::id(),
        slot,
        operator_id,
    ));
    if let Some((ed, ml)) = v5_seeds {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(V5_VALIDATOR_SEED_FILE), [ed, ml].concat()).unwrap();
    }
    let state = Arc::new(legacy_state(
        operator_id.to_string(),
        dir.clone(),
        generate_signing_key(),
    ));
    let (handle, task) = boot_swarm(
        SwarmNodeConfig {
            key_path: dir.join("swarm.key"),
            tcp_listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            quic_listen: "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
            bootstrap: Vec::new(),
            enable_mdns: false,
            enable_relay_server: false,
            enable_dcutr: true,
            bootstrap_list_path: None,
            bootstrap_signer_hex: None,
            enable_rendezvous_server: false,
            advertise_addrs: Vec::new(),
            max_established_connections: None,
            max_established_per_peer: None,
            blocked_peers: Vec::new(),
            max_rpc_per_sec_per_peer: None,
            heartbeat_interval: Duration::from_millis(100),
            heartbeat_timeout: Duration::from_millis(600),
            repair: RepairConfig::default(),
        },
        state.clone(),
    )
    .await
    .expect("swarm node boots");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let listeners = handle.listeners().await.unwrap();
        let has_tcp = listeners.iter().any(|addr| {
            addr.iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::Tcp(_)))
        });
        if has_tcp || tokio::time::Instant::now() > deadline {
            assert!(has_tcp, "tcp listen addr: {listeners:?}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (
        TestNode {
            handle,
            _task: task,
            dir,
        },
        state,
    )
}

async fn dial_and_wait(a: &TestNode, b: &TestNode) {
    let b_tcp = b
        .handle
        .listeners()
        .await
        .unwrap()
        .into_iter()
        .find(|addr| {
            addr.iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::Tcp(_)))
        })
        .expect("B has a tcp listen addr");
    let dial_addr: libp2p::Multiaddr = format!("{b_tcp}/p2p/{}", b.handle.peer_id).parse().unwrap();
    a.handle.dial(dial_addr).await.expect("A dials B");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if a.handle.is_connected(b.handle.peer_id).await.unwrap() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "A never connected to B"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_chain_stats(node: &TestNode, want: ChainStats) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let stats = node.handle.chain_stats().await.unwrap();
        if stats.accepted >= want.accepted
            && stats.rejected >= want.rejected
            && stats.ignored >= want.ignored
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "chain stats stuck at {stats:?}, want at least {want:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn publish_chain_until_ok(node: &TestNode, data: Vec<u8>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match node.handle.publish_chain(data.clone()).await {
            Ok(_) => break,
            Err(e) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "chain publish never accepted: {e}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

fn fleet(signers: &[ConsensusSigner]) -> ValidatorSet {
    ValidatorSet::new(signers.iter().map(|s| s.public_key()).collect()).unwrap()
}

fn dummy_header(proposer: &[u8; 32]) -> BlockHeader {
    BlockHeader {
        version: 1,
        chain_id: SOVEREIGN_CHAIN_ID_STR.to_string(),
        height: 1,
        prev_block_hash: [0u8; 32],
        state_root: [0u8; 32],
        tx_root: [0u8; 32],
        timestamp_ms: 2_000,
        proposer: *proposer,
        next_validators: None,
        signatures: Vec::new(),
    }
}

fn sealed_vote_bytes(signer: &ConsensusSigner) -> Vec<u8> {
    let header = dummy_header(&signer.public_key());
    let endorsement = signer.sign_header(&header);
    let envelope = ChainSyncEnvelope::seal(
        signer,
        ChainSyncMsg::Vote(VoteMsg {
            chain_id: SOVEREIGN_CHAIN_ID_STR.to_string(),
            observed_ms: header.timestamp_ms,
            header,
            endorsement,
        }),
    );
    serde_json::to_vec(&envelope).unwrap()
}

fn sealed_proposal_bytes(signer: &ConsensusSigner) -> Vec<u8> {
    let mut header = dummy_header(&signer.public_key());
    header.signatures.push(signer.sign_header(&header));
    let envelope = ChainSyncEnvelope::seal(
        signer,
        ChainSyncMsg::Proposal(ProposalMsg {
            block: CipherChainBlock {
                header,
                transactions: Vec::new(),
            },
        }),
    );
    serde_json::to_vec(&envelope).unwrap()
}

#[tokio::test]
async fn chain_envelope_propagates_and_admits() {
    let (node_a, _state_a) = boot_node("chain-op-a").await;
    let (node_b, _state_b) = boot_node("chain-op-b").await;

    let validators: Vec<ConsensusSigner> = (0..3).map(|_| ConsensusSigner::generate()).collect();
    let set = fleet(&validators);
    node_a
        .handle
        .set_chain_validators(set.clone())
        .await
        .unwrap();
    node_b.handle.set_chain_validators(set).await.unwrap();

    dial_and_wait(&node_a, &node_b).await;

    publish_chain_until_ok(&node_a, sealed_vote_bytes(&validators[0])).await;
    wait_chain_stats(
        &node_b,
        ChainStats {
            accepted: 1,
            rejected: 0,
            ignored: 0,
        },
    )
    .await;

    publish_chain_until_ok(&node_a, sealed_proposal_bytes(&validators[1])).await;
    wait_chain_stats(
        &node_b,
        ChainStats {
            accepted: 2,
            rejected: 0,
            ignored: 0,
        },
    )
    .await;
}

#[tokio::test]
async fn chain_forgeries_rejected_and_disabled_ignored() {
    let (node_a, _state_a) = boot_node("chain-op-a2").await;
    let (node_b, _state_b) = boot_node("chain-op-b2").await;
    let (node_c, _state_c) = boot_node("chain-op-c2").await;

    let validators: Vec<ConsensusSigner> = (0..3).map(|_| ConsensusSigner::generate()).collect();
    let outsider = ConsensusSigner::generate();
    let set = fleet(&validators);
    node_a
        .handle
        .set_chain_validators(set.clone())
        .await
        .unwrap();
    node_b.handle.set_chain_validators(set).await.unwrap();
    // Node C never sets validators: chain sync disabled there.

    dial_and_wait(&node_a, &node_b).await;
    dial_and_wait(&node_a, &node_c).await;

    // Tampered bytes fail admission.
    let mut tampered = sealed_vote_bytes(&validators[0]);
    tampered[20] ^= 0xff;
    publish_chain_until_ok(&node_a, tampered).await;

    // Non-member seal is a Byzantine forgery.
    publish_chain_until_ok(&node_a, sealed_vote_bytes(&outsider)).await;

    // Wrong-chain payloads are ignored, not penalized.
    let header = dummy_header(&validators[1].public_key());
    let wrong_chain = ChainSyncEnvelope::seal(
        &validators[1],
        ChainSyncMsg::Vote(VoteMsg {
            chain_id: "other-chain".to_string(),
            header: header.clone(),
            observed_ms: header.timestamp_ms,
            endorsement: validators[1].sign_header(&header),
        }),
    );
    publish_chain_until_ok(&node_a, serde_json::to_vec(&wrong_chain).unwrap()).await;

    wait_chain_stats(
        &node_b,
        ChainStats {
            accepted: 0,
            rejected: 2,
            ignored: 1,
        },
    )
    .await;

    // A well-formed fleet envelope is ignored (not rejected) while disabled.
    publish_chain_until_ok(&node_a, sealed_vote_bytes(&validators[2])).await;
    wait_chain_stats(
        &node_c,
        ChainStats {
            accepted: 0,
            rejected: 0,
            ignored: 1,
        },
    )
    .await;
}

#[tokio::test]
async fn chain_oversize_publish_rejected() {
    let (node_a, _state_a) = boot_node("chain-op-solo").await;
    let big = vec![0u8; 70_000];
    assert!(node_a.handle.publish_chain(big).await.is_err());
}

fn client_tx(client: &ConsensusSigner, salt_byte: u8, cid_byte: u8, nonce: u64) -> CommitmentTx {
    let salt = [salt_byte; 32];
    let head_cid = [cid_byte; 32];
    let commitment = CommitmentTx::calculate_commitment(&salt, &head_cid);
    let mut tx = CommitmentTx {
        version: 0,
        vault_id: [0x33; 32],
        salt,
        head_cid,
        commitment,
        client_pubkey: [0u8; 32],
        signature: [0u8; 64],
        nonce,
        timestamp_ms: 1_100,
    };
    client.sign_tx(&mut tx, SOVEREIGN_CHAIN_ID_STR);
    tx
}

async fn wait_hub_complete(state: &Arc<OperatorState>, height: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if state.chain_hub_complete() && state.chain_hub_height() == Some(height) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "hub did not complete at height {height}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn chain_backfill_brings_lagging_node_to_tip() {
    let validators: Vec<ConsensusSigner> = (0..3).map(|_| ConsensusSigner::generate()).collect();
    let set = fleet(&validators);
    let client = ConsensusSigner::generate();

    // Node A starts with a full 3-block history on disk.
    let (node_a, state_a) = boot_node("chain-op-full").await;
    {
        let refs: Vec<&ConsensusSigner> = validators.iter().collect();
        let chain_dir = node_a.dir.join("chain");
        let mut ledger = SovereignLedger::create_genesis(
            SOVEREIGN_CHAIN_ID_STR,
            set.clone(),
            &refs,
            1_000,
            Some(chain_dir),
        )
        .unwrap();
        for n in 1..=2u64 {
            let tx = client_tx(&client, n as u8, n as u8, n);
            let mut block = ledger
                .propose_block(&validators[0], vec![tx], 1_000 + n * 1_000, None)
                .unwrap();
            for signer in [&validators[1], &validators[2]] {
                block
                    .header
                    .signatures
                    .push(signer.sign_header(&block.header));
            }
            ledger.commit_block(block).unwrap();
        }
        assert_eq!(ledger.height(), 2);
    }
    node_a
        .handle
        .set_chain_validators(set.clone())
        .await
        .unwrap();
    wait_hub_complete(&state_a, 2).await;

    // Node B starts empty.
    let (node_b, state_b) = boot_node("chain-op-empty").await;
    node_b
        .handle
        .set_chain_validators(set.clone())
        .await
        .unwrap();
    assert!(!state_b.chain_hub_complete());
    assert_eq!(state_b.chain_hub_height(), None);

    dial_and_wait(&node_a, &node_b).await;

    // A gossips the certified tip; B adopts it, then backfills to genesis.
    let tip = state_a
        .chain_block_range(2, 1)
        .0
        .into_iter()
        .next()
        .unwrap();
    let tip_raw = serde_json::to_vec(&ChainSyncEnvelope::seal(
        &validators[0],
        ChainSyncMsg::CertifiedBlock(tip),
    ))
    .unwrap();
    publish_chain_until_ok(&node_a, tip_raw).await;

    wait_hub_complete(&state_b, 2).await;
    // Backfill cleared the tip snapshot: restarts would open genesis-anchored.
    assert!(!node_b.dir.join("chain").join("tip.json").exists());
}

async fn publish_chain_v5_until_ok(node: &TestNode, data: Vec<u8>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match node.handle.publish_chain_v5(data.clone()).await {
            Ok(_) => break,
            Err(e) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "v5 chain publish never accepted: {e}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn wait_v5_height(state: &Arc<OperatorState>, height: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if state.chain_hub_height_v5() == Some(height) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "v5 hub did not reach height {height}; current {:?}",
            state.chain_hub_height_v5()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn v5_certificate_propagates_and_commits() {
    let (node_a, state_a) = boot_node("chain-op-v5-a").await;
    let (node_b, state_b) = boot_node("chain-op-v5-b").await;

    let signers: Vec<HybridConsensusSigner> = (1..=4u8)
        .map(|i| HybridConsensusSigner::from_seeds([i; 32], [0x80 + i; 32]))
        .collect();
    let set = ValidatorSetV5::new(
        signers
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap();

    for (node, state) in [(&node_a, &state_a), (&node_b, &state_b)] {
        let chain_dir = node.dir.join("chain");
        std::fs::create_dir_all(&chain_dir).unwrap();
        let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
        SovereignLedgerV5::create_genesis(
            SOVEREIGN_CHAIN_ID_STR,
            set.clone(),
            &refs,
            1_000,
            Some(chain_dir.clone()),
        )
        .unwrap();
        assert!(
            SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, chain_dir.clone()).is_ok(),
            "persisted v5 genesis loads"
        );
        node.handle
            .set_chain_validators_v5(set.clone())
            .await
            .unwrap();
        state.set_chain_validators_v5(set.clone());
        assert_eq!(state.chain_hub_height_v5(), Some(0));
    }

    dial_and_wait(&node_a, &node_b).await;

    let ledger =
        SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, state_a.data_dir.join("chain")).unwrap();
    let mut block = ledger
        .propose_block(&signers[0], vec![], 1_001, None)
        .unwrap();
    for signer in &signers[1..3] {
        block
            .header
            .hybrid_signatures
            .push(signer.sign_header_at(&block.header, 1_001).unwrap());
    }
    let envelope =
        ChainSyncEnvelopeV5::seal(&signers[0], ChainSyncMsgV5::CertifiedBlock(block.clone()))
            .unwrap();
    let raw = serde_json::to_vec(&envelope).unwrap();
    assert!(
        raw.len() < GOSSIP_MAX_TRANSMIT_SIZE,
        "4-validator v5 certificate is {} bytes",
        raw.len()
    );

    publish_chain_v5_until_ok(&node_a, raw).await;
    wait_v5_height(&state_b, 1).await;
}

/// Adds endorsements from `signers` at the header time, so the certificate's
/// median time equals the header time.
fn certify_v5(
    mut block: CipherChainBlockV5,
    signers: &[&HybridConsensusSigner],
) -> CipherChainBlockV5 {
    for signer in signers {
        let id = signer.validator_id();
        if block
            .header
            .hybrid_signatures
            .iter()
            .any(|sig| sig.validator == id)
        {
            continue;
        }
        let sig = signer.sign_header(&block.header).unwrap();
        block.header.hybrid_signatures.push(sig);
    }
    block
        .header
        .hybrid_signatures
        .sort_by_key(|sig| sig.validator);
    block
}

/// Extends `ledger` by `steps` certified blocks, one second apart. The
/// second rotates `signers[3]` out for `signers[4]`, and every block after
/// it carries `signers[4]`'s endorsement, so it verifies only under the
/// rotated set. Returns the rotated set.
fn extend_v5_with_rotation(
    ledger: &mut SovereignLedgerV5,
    signers: &[HybridConsensusSigner],
    steps: u64,
) -> ValidatorSetV5 {
    assert!(steps >= 2, "the history must include the rotation block");
    let rotated_keys: Vec<_> = [&signers[0], &signers[1], &signers[2], &signers[4]]
        .iter()
        .map(|signer| signer.validator_key())
        .collect();
    let rotated_set = ValidatorSetV5::new(rotated_keys.clone()).unwrap();
    for step in 1..=steps {
        let rotation = (step == 2).then(|| rotated_keys.clone());
        let timestamp = ledger.latest_block().header.timestamp_ms + 1_000;
        let block = ledger
            .propose_block(&signers[0], vec![], timestamp, rotation)
            .unwrap();
        let quorum = if step <= 2 {
            [&signers[0], &signers[1], &signers[2]]
        } else {
            [&signers[0], &signers[1], &signers[4]]
        };
        ledger.commit_block(certify_v5(block, &quorum)).unwrap();
    }
    assert_eq!(ledger.validator_set().set_hash(), rotated_set.set_hash());
    rotated_set
}

/// Persists a v5 chain in `dir`: genesis under `signers[0..4]`, then blocks
/// 1..=`tip` with the rotation of [`extend_v5_with_rotation`] at block 2.
/// Returns every block and the rotated set.
fn persist_v5_history_with_rotation(
    dir: &std::path::Path,
    signers: &[HybridConsensusSigner],
    genesis_set: &ValidatorSetV5,
    tip: u64,
) -> (Vec<CipherChainBlockV5>, ValidatorSetV5) {
    std::fs::create_dir_all(dir).unwrap();
    let founders: Vec<&HybridConsensusSigner> = signers[..4].iter().collect();
    let mut ledger = SovereignLedgerV5::create_genesis(
        SOVEREIGN_CHAIN_ID_STR,
        genesis_set.clone(),
        &founders,
        1_000,
        Some(dir.to_path_buf()),
    )
    .unwrap();
    let rotated_set = extend_v5_with_rotation(&mut ledger, signers, tip);
    assert_eq!(ledger.height(), tip);
    (ledger.blocks().to_vec(), rotated_set)
}

/// Height of the activation block in [`persist_v5_activation_history`]:
/// the v4 parent sits at height 7.
const ACTIVATION_HEIGHT: u64 = 8;

/// Persists an activation-rooted v5 chain in `dir`, as `chain activate-pq`
/// leaves it: the activation block under `signers[0..4]` links to a v4
/// parent and imports its commitment leaves, their raw keys and its nonce
/// table. `steps` blocks follow with the rotation of
/// [`extend_v5_with_rotation`]. Returns every block and the rotated set.
fn persist_v5_activation_history(
    dir: &std::path::Path,
    signers: &[HybridConsensusSigner],
    activation_set: &ValidatorSetV5,
    steps: u64,
) -> (Vec<CipherChainBlockV5>, ValidatorSetV5) {
    std::fs::create_dir_all(dir).unwrap();
    let commitment_keys: Vec<[u8; 32]> = (1..=3u8).map(|k| [k; 32]).collect();
    let commitments: Vec<[u8; 32]> = commitment_keys
        .iter()
        .map(|key| hash_leaf(&key[..]))
        .collect();
    let nonces: HashMap<[u8; 32], u64> = [([0x21u8; 32], 5u64), ([0x22u8; 32], 9u64)]
        .into_iter()
        .collect();
    let founders: Vec<&HybridConsensusSigner> = signers[..4].iter().collect();
    let mut ledger = SovereignLedgerV5::create_activation(
        SOVEREIGN_CHAIN_ID_STR,
        activation_set.clone(),
        &founders,
        1_000,
        ACTIVATION_HEIGHT - 1,
        [0x44; 32],
        MerkleTree::new(commitments.clone()).root(),
        commitments,
        commitment_keys,
        nonces,
        Some(dir.to_path_buf()),
    )
    .unwrap();
    assert_eq!(ledger.height(), ACTIVATION_HEIGHT);
    let rotated_set = extend_v5_with_rotation(&mut ledger, signers, steps);
    (ledger.blocks().to_vec(), rotated_set)
}

/// Copies a persisted v5 chain directory up to and including `max_height`:
/// the state a node leaves on disk when it goes offline at that height.
fn copy_v5_prefix(from: &std::path::Path, to: &std::path::Path, max_height: u64) {
    std::fs::create_dir_all(to.join("blocks")).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        if entry.path().is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
    for height in 0..=max_height {
        let name = format!("{height:012}.json");
        std::fs::copy(
            from.join("blocks").join(&name),
            to.join("blocks").join(&name),
        )
        .unwrap();
    }
}

/// CHAIN-05: a v5 operator that restarts behind the fleet fetches the
/// missing range from a peer, verifies it under the set derived from its
/// own history (following an in-range rotation), persists it, and moves
/// admission to the rotated set.
#[tokio::test]
async fn v5_restarted_node_catches_up_across_a_rotation() {
    let signers: Vec<HybridConsensusSigner> = (1..=5u8)
        .map(|i| HybridConsensusSigner::from_seeds([i; 32], [0x80 + i; 32]))
        .collect();
    let genesis_set = ValidatorSetV5::new(
        signers[..4]
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap();

    // Node A holds the fleet history: genesis and blocks 1..=4.
    let (node_a, state_a) = boot_node("chain-op-v5-current").await;
    let a_chain = node_a.dir.join("chain");
    let (history, rotated_set) =
        persist_v5_history_with_rotation(&a_chain, &signers, &genesis_set, 4);
    node_a
        .handle
        .set_chain_validators_v5(genesis_set.clone())
        .await
        .unwrap();
    state_a.set_chain_validators_v5(genesis_set.clone());
    assert_eq!(state_a.chain_hub_height_v5(), Some(4));

    // Node B went offline at height 1 and restarts from its own disk. It
    // missed blocks 2..=4, including the rotation.
    let (node_b, state_b) = boot_node("chain-op-v5-lagging").await;
    let b_chain = node_b.dir.join("chain");
    copy_v5_prefix(&a_chain, &b_chain, 1);
    node_b
        .handle
        .set_chain_validators_v5(genesis_set.clone())
        .await
        .unwrap();
    state_b.set_chain_validators_v5(genesis_set.clone());
    assert_eq!(state_b.chain_hub_height_v5(), Some(1));

    dial_and_wait(&node_a, &node_b).await;

    // The fleet gossips its certified tip. B cannot verify height 4 from
    // height 1; it must fetch blocks 2..=4 and verify each one.
    let tip = history.last().unwrap().clone();
    let tip_raw = serde_json::to_vec(
        &ChainSyncEnvelopeV5::seal(&signers[0], ChainSyncMsgV5::CertifiedBlock(tip.clone()))
            .unwrap(),
    )
    .unwrap();
    publish_chain_v5_until_ok(&node_a, tip_raw).await;

    wait_v5_height(&state_b, 4).await;
    assert!(state_b.chain_hub_complete_v5());

    // Admission follows the chain: the joined validator is admitted and the
    // rotated-out one is not.
    let probe = ChainSyncMsgV5::CertifiedBlock(tip.clone());
    let joined = ChainSyncEnvelopeV5::seal(&signers[4], probe.clone()).unwrap();
    let removed = ChainSyncEnvelopeV5::seal(&signers[3], probe).unwrap();
    assert!(matches!(
        state_b.admit_chain_envelope_v5(&joined),
        ChainAdmissionV5::Admitted { .. }
    ));
    assert!(matches!(
        state_b.admit_chain_envelope_v5(&removed),
        ChainAdmissionV5::Reject(_)
    ));

    // A second restart replays the caught-up range from disk.
    let reloaded = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, b_chain).unwrap();
    assert_eq!(reloaded.height(), 4);
    assert_eq!(
        reloaded.latest_block().header.block_hash(),
        tip.header.block_hash()
    );
    assert_eq!(reloaded.validator_set().set_hash(), rotated_set.set_hash());
}

/// CHAIN-05: a gap wider than one `GetChainBlocksV5` window (32 blocks) is
/// fetched as consecutive windows from one trigger.
#[tokio::test]
async fn v5_catch_up_spans_multiple_windows() {
    const TIP: u64 = 40;
    let signers: Vec<HybridConsensusSigner> = (1..=5u8)
        .map(|i| HybridConsensusSigner::from_seeds([i; 32], [0x80 + i; 32]))
        .collect();
    let genesis_set = ValidatorSetV5::new(
        signers[..4]
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap();

    let (node_a, state_a) = boot_node("chain-op-v5-long").await;
    let a_chain = node_a.dir.join("chain");
    let (history, _rotated_set) =
        persist_v5_history_with_rotation(&a_chain, &signers, &genesis_set, TIP);
    node_a
        .handle
        .set_chain_validators_v5(genesis_set.clone())
        .await
        .unwrap();
    state_a.set_chain_validators_v5(genesis_set.clone());
    assert_eq!(state_a.chain_hub_height_v5(), Some(TIP));

    // Node B holds genesis only.
    let (node_b, state_b) = boot_node("chain-op-v5-genesis-only").await;
    copy_v5_prefix(&a_chain, &node_b.dir.join("chain"), 0);
    node_b
        .handle
        .set_chain_validators_v5(genesis_set.clone())
        .await
        .unwrap();
    state_b.set_chain_validators_v5(genesis_set.clone());
    assert_eq!(state_b.chain_hub_height_v5(), Some(0));

    dial_and_wait(&node_a, &node_b).await;

    let tip = history.last().unwrap().clone();
    let tip_raw = serde_json::to_vec(
        &ChainSyncEnvelopeV5::seal(&signers[0], ChainSyncMsgV5::CertifiedBlock(tip.clone()))
            .unwrap(),
    )
    .unwrap();
    publish_chain_v5_until_ok(&node_a, tip_raw).await;

    wait_v5_height(&state_b, TIP).await;
    assert_eq!(
        state_b.chain_block_range_v5(TIP, 1)[0].header.block_hash(),
        tip.header.block_hash()
    );
}

fn v5_signers() -> (Vec<HybridConsensusSigner>, ValidatorSetV5) {
    let signers: Vec<HybridConsensusSigner> = (1..=5u8)
        .map(|i| HybridConsensusSigner::from_seeds([i; 32], [0x80 + i; 32]))
        .collect();
    let founding_set = ValidatorSetV5::new(
        signers[..4]
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap();
    (signers, founding_set)
}

/// CHAIN-05 part 2: a new operator holding only the pinned activation set,
/// with no v5 history, bootstraps the fleet's activation-rooted chain from
/// a peer. It verifies the served boundary state against the activation
/// block's state and nonce roots and every block against the pinned set
/// and the rotations after it, then fetches the rest in catch-up windows.
#[tokio::test]
async fn v5_fresh_node_bootstraps_from_its_pinned_activation_set() {
    // Origin window (32 blocks from the activation block) plus one more.
    const STEPS: u64 = 40;
    let tip_height = ACTIVATION_HEIGHT + STEPS;
    let (signers, activation_set) = v5_signers();

    let (node_a, state_a) = boot_node("chain-op-v5-origin").await;
    let a_chain = node_a.dir.join("chain");
    let (history, rotated_set) =
        persist_v5_activation_history(&a_chain, &signers, &activation_set, STEPS);
    node_a
        .handle
        .set_chain_validators_v5(activation_set.clone())
        .await
        .unwrap();
    state_a.set_chain_validators_v5(activation_set.clone());
    assert_eq!(state_a.chain_hub_height_v5(), Some(tip_height));

    // The new operator has pinned the activation set out of band and holds
    // nothing else.
    let (node_b, state_b) = boot_node("chain-op-v5-fresh").await;
    node_b
        .handle
        .set_chain_validators_v5(activation_set.clone())
        .await
        .unwrap();
    state_b.set_chain_validators_v5(activation_set.clone());
    assert_eq!(state_b.chain_hub_height_v5(), None);

    dial_and_wait(&node_a, &node_b).await;

    let tip = history.last().unwrap().clone();
    let tip_raw = serde_json::to_vec(
        &ChainSyncEnvelopeV5::seal(&signers[0], ChainSyncMsgV5::CertifiedBlock(tip.clone()))
            .unwrap(),
    )
    .unwrap();
    publish_chain_v5_until_ok(&node_a, tip_raw).await;

    wait_v5_height(&state_b, tip_height).await;
    assert!(state_b.chain_hub_complete_v5());
    assert_eq!(
        state_b.chain_block_range_v5(tip_height, 1)[0]
            .header
            .block_hash(),
        tip.header.block_hash()
    );

    // Admission followed the rotation inside the bootstrapped range.
    let probe = ChainSyncMsgV5::CertifiedBlock(tip.clone());
    let joined = ChainSyncEnvelopeV5::seal(&signers[4], probe.clone()).unwrap();
    let removed = ChainSyncEnvelopeV5::seal(&signers[3], probe).unwrap();
    assert!(matches!(
        state_b.admit_chain_envelope_v5(&joined),
        ChainAdmissionV5::Admitted { .. }
    ));
    assert!(matches!(
        state_b.admit_chain_envelope_v5(&removed),
        ChainAdmissionV5::Reject(_)
    ));

    // A restart replays from the activation block under the pinned set,
    // with the imported boundary state.
    let b_chain = node_b.dir.join("chain");
    let reloaded = SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, b_chain.clone()).unwrap();
    assert_eq!(reloaded.height(), tip_height);
    assert_eq!(reloaded.blocks()[0].header.height, ACTIVATION_HEIGHT);
    assert_eq!(
        reloaded.latest_block().header.block_hash(),
        tip.header.block_hash()
    );
    assert_eq!(reloaded.validator_set().set_hash(), rotated_set.set_hash());
    assert_eq!(reloaded.last_nonce(&[0x22; 32]), 9);
    assert_eq!(
        SovereignLedgerV5::read_initial_state(&b_chain).unwrap(),
        SovereignLedgerV5::read_initial_state(&a_chain).unwrap()
    );
}

/// CHAIN-05 part 2: the operator takes its bootstrap trust anchor only from
/// its pinned set. A forged origin leaves it exactly as it was, a node that
/// already holds a v5 replica is never bootstrapped again, and a node with
/// v4 chain sync configured on the same directory is never bootstrapped.
#[tokio::test]
async fn v5_bootstrap_requires_a_pinned_set_and_no_replica() {
    let (signers, activation_set) = v5_signers();
    let source = std::env::temp_dir().join(format!(
        "ciphervault-v5-origin-{}-{}",
        std::process::id(),
        NODE_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let (history, _) = persist_v5_activation_history(&source, &signers, &activation_set, 3);
    let origin = SovereignLedgerV5::read_initial_state(&source).unwrap();

    let dir = std::env::temp_dir().join(format!(
        "ciphervault-v5-bootstrap-{}-{}",
        std::process::id(),
        NODE_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let state = legacy_state(
        "chain-op-v5-boot".to_string(),
        dir.clone(),
        generate_signing_key(),
    );
    let blocks_dir = dir.join("chain").join("blocks");

    // Nothing pinned: no trust anchor, no bootstrap.
    assert!(state
        .chain_bootstrap_v5(origin.clone(), history.clone())
        .is_err());
    assert!(!blocks_dir.exists());

    state.set_chain_validators_v5(activation_set.clone());

    // A nonce table that does not match the activation block's nonce root.
    let mut forged = origin.clone();
    forged.nonces[0].1 += 1;
    assert!(state.chain_bootstrap_v5(forged, history.clone()).is_err());
    assert_eq!(state.chain_hub_height_v5(), None);
    assert!(!blocks_dir.exists());
    // Admission is still the pinned set: the validator the history rotates
    // out is a member.
    let probe = ChainSyncMsgV5::CertifiedBlock(history.last().unwrap().clone());
    let removed = ChainSyncEnvelopeV5::seal(&signers[3], probe).unwrap();
    assert!(matches!(
        state.admit_chain_envelope_v5(&removed),
        ChainAdmissionV5::Admitted { .. }
    ));

    // The genuine origin bootstraps, and admission moves to the rotated set.
    let tip_height = ACTIVATION_HEIGHT + 3;
    assert_eq!(
        state.chain_bootstrap_v5(origin.clone(), history.clone()),
        Ok(tip_height)
    );
    assert_eq!(state.chain_hub_height_v5(), Some(tip_height));
    assert!(matches!(
        state.admit_chain_envelope_v5(&removed),
        ChainAdmissionV5::Reject(_)
    ));

    // A replica is extended by catch-up, never replaced by a bootstrap.
    assert!(state
        .chain_bootstrap_v5(origin.clone(), history.clone())
        .is_err());
    assert_eq!(state.chain_hub_height_v5(), Some(tip_height));

    // The v4 replica backfills into the same chain directory: with a v4 set
    // installed, a v5 bootstrap is refused before anything is written.
    let dual_dir = std::env::temp_dir().join(format!(
        "ciphervault-v5-bootstrap-dual-{}-{}",
        std::process::id(),
        NODE_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let dual = legacy_state(
        "chain-op-v5-dual".to_string(),
        dual_dir.clone(),
        generate_signing_key(),
    );
    let v4_validators: Vec<ConsensusSigner> = (0..3).map(|_| ConsensusSigner::generate()).collect();
    dual.set_chain_validators(fleet(&v4_validators));
    dual.set_chain_validators_v5(activation_set);
    assert!(dual.chain_bootstrap_v5(origin, history).is_err());
    assert_eq!(dual.chain_hub_height_v5(), None);
    assert!(!dual_dir.join("chain").join("blocks").exists());

    drop(state);
    drop(dual);
    let _ = std::fs::remove_dir_all(&source);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dual_dir);
}

/// Seed pairs for the voting tests: `(Ed25519 seed, ML-DSA-65 seed)`.
fn v5_vote_seeds(count: u8) -> Vec<([u8; 32], [u8; 32])> {
    (0..count)
        .map(|i| ([0x31 + i; 32], [0xc1 + i; 32]))
        .collect()
}

/// Persists a v5 genesis certified by all of `signers` into the node's
/// chain directory and installs `set` on the node.
async fn install_v5_genesis(
    node: &TestNode,
    state: &Arc<OperatorState>,
    signers: &[HybridConsensusSigner],
    set: &ValidatorSetV5,
) {
    let chain_dir = node.dir.join("chain");
    std::fs::create_dir_all(&chain_dir).unwrap();
    let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
    SovereignLedgerV5::create_genesis(
        SOVEREIGN_CHAIN_ID_STR,
        set.clone(),
        &refs,
        1_000,
        Some(chain_dir),
    )
    .unwrap();
    node.handle
        .set_chain_validators_v5(set.clone())
        .await
        .unwrap();
    state.set_chain_validators_v5(set.clone());
    assert_eq!(state.chain_hub_height_v5(), Some(0));
}

/// A v5 proposal time after `parent_ms` on the real clock. Voting
/// operators check a proposal's time against their own clock (ADR-021).
fn proposal_time_v5(parent_ms: u64) -> u64 {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    now_ms.max(parent_ms + 1)
}

/// CHAIN-06: operators in the v5 set vote on the proposals they accept.
///
/// Four validators, quorum 3: operators A and B, a third validator that is
/// offline, and a device key that proposes. A relay outside the set takes
/// each proposal in, as the HTTP publish path does, and gossips it. The
/// proposer's endorsement plus the two operator votes certify each height
/// on every node, at the proposal's time (ADR-021).
#[tokio::test]
async fn v5_operators_vote_proposals_into_blocks() {
    let seeds = v5_vote_seeds(4);
    let signers: Vec<HybridConsensusSigner> = seeds
        .iter()
        .map(|(ed, ml)| HybridConsensusSigner::from_seeds(*ed, *ml))
        .collect();
    let set = ValidatorSetV5::new(
        signers
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap();
    assert_eq!(set.quorum_threshold(), 3);
    let device = &signers[3];

    let (node_a, state_a) = boot_node_with("chain-op-v5-vote-a", Some(seeds[0])).await;
    let (node_b, state_b) = boot_node_with("chain-op-v5-vote-b", Some(seeds[1])).await;
    let (relay, state_r) = boot_node("chain-op-v5-vote-relay").await;
    for (node, state) in [(&node_a, &state_a), (&node_b, &state_b), (&relay, &state_r)] {
        install_v5_genesis(node, state, &signers, &set).await;
    }
    dial_and_wait(&relay, &node_a).await;
    dial_and_wait(&relay, &node_b).await;
    dial_and_wait(&node_a, &node_b).await;

    for height in 1..=2u64 {
        let ledger =
            SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, state_r.data_dir.join("chain"))
                .unwrap();
        assert_eq!(ledger.height(), height - 1);
        let parent_ms = ledger.latest_block().header.timestamp_ms;
        let block = ledger
            .propose_block(device, vec![], proposal_time_v5(parent_ms), None)
            .unwrap();
        let proposed_ms = block.header.timestamp_ms;
        let msg = ChainSyncMsgV5::Proposal(ProposalMsgV5 { block });
        state_r.ingest_chain_msg_v5(device.validator_id(), msg.clone());
        let raw = serde_json::to_vec(&ChainSyncEnvelopeV5::seal(device, msg).unwrap()).unwrap();
        publish_chain_v5_until_ok(&relay, raw).await;

        for state in [&state_a, &state_b, &state_r] {
            wait_v5_height(state, height).await;
        }
        let tip =
            |state: &Arc<OperatorState>| state.chain_block_range_v5(height, 1)[0].header.clone();
        assert_eq!(tip(&state_a).block_hash(), tip(&state_b).block_hash());
        assert_eq!(tip(&state_a).block_hash(), tip(&state_r).block_hash());
        assert_eq!(tip(&state_a).timestamp_ms, proposed_ms);
    }
}

/// ADR-018, review finding 9 on #118: a validator one block behind gets a
/// proposal it cannot check yet. It catches up from the peer that relayed
/// it, then replays the proposal and votes.
///
/// Four validators, quorum 3: operators A and B, a third validator that is
/// offline, and a device key that proposes. Block 1 is already on B and the
/// relay, not on A. Height 2 then certifies only with A's vote: the
/// device's endorsement and B's make two.
#[tokio::test]
async fn v5_operator_behind_votes_after_catching_up() {
    let seeds = v5_vote_seeds(4);
    let signers: Vec<HybridConsensusSigner> = seeds
        .iter()
        .map(|(ed, ml)| HybridConsensusSigner::from_seeds(*ed, *ml))
        .collect();
    let set = ValidatorSetV5::new(
        signers
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap();
    assert_eq!(set.quorum_threshold(), 3);
    let device = &signers[3];

    let (node_a, state_a) = boot_node_with("chain-op-v5-behind-a", Some(seeds[0])).await;
    let (node_b, state_b) = boot_node_with("chain-op-v5-behind-b", Some(seeds[1])).await;
    let (relay, state_r) = boot_node("chain-op-v5-behind-relay").await;
    for (node, state) in [(&node_a, &state_a), (&node_b, &state_b), (&relay, &state_r)] {
        install_v5_genesis(node, state, &signers, &set).await;
    }

    let ledger =
        SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, state_r.data_dir.join("chain")).unwrap();
    let parent_ms = ledger.latest_block().header.timestamp_ms;
    let first = certify_v5(
        ledger
            .propose_block(device, vec![], parent_ms + 1, None)
            .unwrap(),
        &[&signers[1], &signers[2]],
    );
    for state in [&state_b, &state_r] {
        assert_eq!(state.chain_catchup_v5(vec![first.clone()]), Ok(1));
    }
    assert_eq!(state_a.chain_hub_height_v5(), Some(0));

    dial_and_wait(&relay, &node_a).await;
    dial_and_wait(&relay, &node_b).await;
    dial_and_wait(&node_a, &node_b).await;

    let ledger =
        SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, state_r.data_dir.join("chain")).unwrap();
    assert_eq!(ledger.height(), 1);
    let parent_ms = ledger.latest_block().header.timestamp_ms;
    let block = ledger
        .propose_block(device, vec![], proposal_time_v5(parent_ms), None)
        .unwrap();
    let msg = ChainSyncMsgV5::Proposal(ProposalMsgV5 { block });
    state_r.ingest_chain_msg_v5(device.validator_id(), msg.clone());
    let raw = serde_json::to_vec(&ChainSyncEnvelopeV5::seal(device, msg).unwrap()).unwrap();
    publish_chain_v5_until_ok(&relay, raw).await;

    for state in [&state_b, &state_r] {
        wait_v5_height(state, 2).await;
        let decided = &state.chain_block_range_v5(2, 1)[0];
        assert!(
            decided
                .header
                .hybrid_signatures
                .iter()
                .any(|sig| sig.validator == signers[0].validator_id()),
            "height 2 carries A's endorsement"
        );
    }
    assert!(state_a.chain_hub_height_v5() >= Some(1), "A caught up");
}

/// CHAIN-06 slice B: operator validators commit submitted transactions on
/// their own. Four validators, quorum 3: operators A, B and C run the
/// producer, and the fourth validator is offline, so its slots pass with no
/// block. No device and no relay proposes. Each height gets exactly one
/// block, with the submitted transaction in it, on every operator.
#[tokio::test]
async fn v5_operator_fleet_commits_submitted_transactions() {
    let seeds = v5_vote_seeds(4);
    let signers: Vec<HybridConsensusSigner> = seeds
        .iter()
        .map(|(ed, ml)| HybridConsensusSigner::from_seeds(*ed, *ml))
        .collect();
    let set = ValidatorSetV5::new(
        signers
            .iter()
            .map(HybridConsensusSigner::validator_key)
            .collect(),
    )
    .unwrap();
    let offline = signers[3].validator_id();

    let (node_a, state_a) = boot_node_with("chain-op-v5-prod-a", Some(seeds[0])).await;
    let (node_b, state_b) = boot_node_with("chain-op-v5-prod-b", Some(seeds[1])).await;
    let (node_c, state_c) = boot_node_with("chain-op-v5-prod-c", Some(seeds[2])).await;
    let nodes = [
        (&node_a, &state_a),
        (&node_b, &state_b),
        (&node_c, &state_c),
    ];
    for (node, state) in nodes {
        install_v5_genesis(node, state, &signers, &set).await;
    }
    // The producer proposes only with a live peer, and liveness counts
    // verified heartbeats from announced fleet peers, as in production.
    for (_, receiver) in nodes {
        for (_, sender) in nodes {
            if !Arc::ptr_eq(receiver, sender) {
                receiver
                    .register_peer(PeerDescriptor::new(
                        sender.operator_id.clone(),
                        "http://127.0.0.1:1".to_string(),
                        &sender.signing_key,
                    ))
                    .expect("announce accepted");
            }
        }
    }
    dial_and_wait(&node_a, &node_b).await;
    dial_and_wait(&node_b, &node_c).await;
    dial_and_wait(&node_a, &node_c).await;

    // Three swarms and their producers share one test thread, and debug
    // builds verify ML-DSA slowly. Half a slot must cover a proposal's
    // delivery to the next proposer (ADR-019): at 400 ms slots it did not,
    // two operators proposed at one height, and the height stalled.
    let config = ProducerConfigV5 {
        slot_ms: 2_000,
        guard_ms: 200,
        rebroadcast_ms: 600,
    };
    let producers: Vec<_> = nodes
        .iter()
        .map(|(node, state)| {
            state.set_chain_producer_v5(config.clone());
            chain_producer_v5::spawn(
                (*state).clone(),
                node.handle.clone(),
                Duration::from_millis(20),
            )
        })
        .collect();

    let client = ConsensusSigner::from_bytes(&[0x5a; 32]);
    for height in 1..=2u64 {
        let salt = [height as u8; 32];
        let head_cid = [0xa0 + height as u8; 32];
        let mut tx = CommitmentTx {
            version: 0,
            vault_id: [0x44; 32],
            salt,
            head_cid,
            commitment: CommitmentTx::calculate_commitment(&salt, &head_cid),
            client_pubkey: [0u8; 32],
            signature: [0u8; 64],
            nonce: height,
            timestamp_ms: 2_000,
        };
        client.sign_tx_v5(&mut tx, SOVEREIGN_CHAIN_ID_STR);
        for (_, state) in nodes {
            state.submit_chain_tx_v5(tx.clone(), "vault-fleet").unwrap();
        }
        for (_, state) in nodes {
            wait_v5_height(state, height).await;
        }
        let blocks: Vec<CipherChainBlockV5> = nodes
            .iter()
            .map(|(_, state)| state.chain_block_range_v5(height, 1)[0].clone())
            .collect();
        assert!(blocks
            .iter()
            .all(|block| block.header.block_hash() == blocks[0].header.block_hash()));
        assert_eq!(blocks[0].transactions, vec![tx]);
        assert_ne!(blocks[0].header.proposer, offline);
        for (_, state) in nodes {
            assert_eq!(state.chain_pending_txs_v5(), 0);
        }
    }
    for producer in producers {
        producer.abort();
    }
}
