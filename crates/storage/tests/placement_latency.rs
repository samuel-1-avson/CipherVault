// Copyright (c) 2026 CipherVault
// SPDX-License-Identifier: Apache-2.0

//! # Placement and latency model (no sockets)
//!
//! Pins the two rules `docs/LOW_LATENCY_DECISION.md` builds on:
//!
//! 1. **Placement.** Under a declared topology a same-host operator is never
//!    an independent replica, and one failure domain counts once. Without a
//!    declared topology the historical count is unchanged.
//! 2. **Round trips.** Every wire call in a push is a sequential network
//!    round trip per operator, and today's push waits for the slowest
//!    operator. A [`DelayTransport`] charges a fixed one-way-trip cost per
//!    call on tokio's paused clock, so elapsed virtual time divided by the
//!    per-call cost is the critical-path round-trip count. These are model
//!    numbers, not network measurements: the measured RTTs live in the
//!    decision document.
//! 3. **Batch reads (WP7).** `pull`, `recover` and `run` fetch missing
//!    chunks through [`MultiOperatorPool::fetch_objects_from_any`]: N chunks
//!    at concurrency c cost ⌈N/c⌉ round trips, every copy is still
//!    digest-checked, and one chunk no operator can serve fails the batch.

use std::sync::Arc;
use std::time::Duration;

use ciphervault_crypto::generate_signing_key;
use ciphervault_format::{compute_digest, to_canonical_cbor, GenesisRecord, PROTOCOL_VERSION};
use ciphervault_storage::invites::{JoinInvite, JoinRefreshResponse, JoinResponse};
use ciphervault_storage::pool::DEFAULT_FETCH_CONCURRENCY;
use ciphervault_storage::transport::BoxFuture;
use ciphervault_storage::types::{
    ChallengeRequest, ChallengeResponse, LeaseListResponse, PendingApprovalChallenge, PosBatchItem,
    PosBatchResponse, RecoveryBatchResponse, SessionRequest, SessionResponse,
};
use ciphervault_storage::vouchers::WriteVoucher;
use ciphervault_storage::{
    DurableReplication, LeaseReceipt, MemoryTransport, MultiOperatorPool, OperatorClient,
    OperatorInfo, OperatorTopology, OperatorTransport, PeerDescriptor, ProofOfStorageReceipt,
    StorageError,
};
use ed25519_dalek::SigningKey;

/// One upload or batch-challenge call, in the order the pipeline made it.
#[derive(Debug, PartialEq, Eq)]
enum RecordedCall {
    Put {
        cid_hex: String,
    },
    /// `(cid_hex, nonce_hex)` per item, in request order.
    Batch {
        items: Vec<(String, String)>,
    },
}

type CallLog = Arc<std::sync::Mutex<Vec<RecordedCall>>>;

/// Wraps a [`MemoryTransport`] and charges `rtt` of virtual time before
/// every pipeline call, like a network round trip to that operator.
/// `tamper` names one object whose bytes this operator serves corrupted.
#[derive(Clone)]
struct DelayTransport {
    inner: MemoryTransport,
    rtt: Duration,
    /// Forward the push-v2 calls. `false` keeps the trait defaults (501,
    /// no round trip), like a transport that does not speak v2.
    forward_v2: bool,
    /// When set, uploads and batch challenges are appended here, in order.
    events: Option<CallLog>,
    tamper: Option<[u8; 32]>,
}

impl DelayTransport {
    async fn trip(&self) {
        tokio::time::sleep(self.rtt).await;
    }

    fn record(&self, call: RecordedCall) {
        if let Some(events) = &self.events {
            events.lock().expect("call log").push(call);
        }
    }
}

impl OperatorTransport for DelayTransport {
    fn request_challenge<'a>(
        &'a self,
        req: ChallengeRequest,
    ) -> BoxFuture<'a, Result<ChallengeResponse, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.request_challenge(req).await
        })
    }
    fn redeem_session<'a>(
        &'a self,
        req: SessionRequest,
    ) -> BoxFuture<'a, Result<SessionResponse, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.redeem_session(req).await
        })
    }
    fn revoke_session<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.revoke_session(token).await
        })
    }
    fn fetch_info<'a>(&'a self) -> BoxFuture<'a, Result<OperatorInfo, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.fetch_info().await
        })
    }
    fn put_object<'a>(
        &'a self,
        token: &'a str,
        cid: &'a [u8; 32],
        data: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.record(RecordedCall::Put {
            cid_hex: hex::encode(cid),
        });
        Box::pin(async move {
            self.trip().await;
            self.inner.put_object(token, cid, data).await
        })
    }
    fn fetch_object_bytes<'a>(
        &'a self,
        token: &'a str,
        cid: &'a [u8; 32],
    ) -> BoxFuture<'a, Result<Vec<u8>, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            let mut bytes = self.inner.fetch_object_bytes(token, cid).await?;
            if self.tamper == Some(*cid) {
                if let Some(first) = bytes.first_mut() {
                    *first ^= 0xff;
                }
            }
            Ok(bytes)
        })
    }
    fn challenge_object_pos<'a>(
        &'a self,
        token: &'a str,
        cid: &'a [u8; 32],
        nonce: &'a [u8; 32],
    ) -> BoxFuture<'a, Result<ProofOfStorageReceipt, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.challenge_object_pos(token, cid, nonce).await
        })
    }
    fn commit_lease<'a>(
        &'a self,
        token: &'a str,
        closure_digest: &'a [u8; 32],
        byte_count: u64,
        term_days: u32,
    ) -> BoxFuture<'a, Result<LeaseReceipt, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner
                .commit_lease(token, closure_digest, byte_count, term_days)
                .await
        })
    }
    fn renew_lease<'a>(
        &'a self,
        token: &'a str,
        lease_id: &'a str,
        additional_days: u32,
        byte_count: u64,
    ) -> BoxFuture<'a, Result<LeaseReceipt, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner
                .renew_lease(token, lease_id, additional_days, byte_count)
                .await
        })
    }
    fn list_leases<'a>(
        &'a self,
        token: &'a str,
        limit: u32,
    ) -> BoxFuture<'a, Result<LeaseListResponse, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.list_leases(token, limit).await
        })
    }
    fn append_recovery_record<'a>(
        &'a self,
        token: &'a str,
        locator: &'a [u8; 32],
        record_bytes: Vec<u8>,
    ) -> BoxFuture<'a, Result<u64, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner
                .append_recovery_record(token, locator, record_bytes)
                .await
        })
    }
    fn get_recovery_records<'a>(
        &'a self,
        locator: &'a [u8; 32],
    ) -> BoxFuture<'a, Result<Vec<Vec<u8>>, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.get_recovery_records(locator).await
        })
    }
    fn expire_recovery<'a>(
        &'a self,
        locator: &'a [u8; 32],
        commitment_bytes: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, StorageError>> {
        Box::pin(async move {
            self.trip().await;
            self.inner.expire_recovery(locator, commitment_bytes).await
        })
    }
    fn announce_peer<'a>(
        &'a self,
        descriptor: &'a PeerDescriptor,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.announce_peer(descriptor)
    }
    fn get_peers<'a>(&'a self) -> BoxFuture<'a, Result<Vec<PeerDescriptor>, StorageError>> {
        self.inner.get_peers()
    }
    fn join_with_invite<'a>(
        &'a self,
        descriptor: &'a PeerDescriptor,
        invite: &'a JoinInvite,
    ) -> BoxFuture<'a, Result<JoinResponse, StorageError>> {
        self.inner.join_with_invite(descriptor, invite)
    }
    fn refresh_join<'a>(
        &'a self,
        descriptor: &'a PeerDescriptor,
    ) -> BoxFuture<'a, Result<JoinRefreshResponse, StorageError>> {
        self.inner.refresh_join(descriptor)
    }
    fn get_pending_approvals<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<PendingApprovalChallenge>, StorageError>> {
        self.inner.get_pending_approvals()
    }
    fn issue_voucher<'a>(
        &'a self,
        holder_pk_hex: &'a str,
        quota_bytes: u64,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<WriteVoucher, StorageError>> {
        OperatorTransport::issue_voucher(&self.inner, holder_pk_hex, quota_bytes, ttl_secs)
    }
    fn set_write_voucher(&self, voucher: Option<WriteVoucher>) {
        OperatorTransport::set_write_voucher(&self.inner, voucher);
    }
    fn challenge_objects_batch<'a>(
        &'a self,
        token: &'a str,
        items: Vec<PosBatchItem>,
    ) -> BoxFuture<'a, Result<PosBatchResponse, StorageError>> {
        self.record(RecordedCall::Batch {
            items: items
                .iter()
                .map(|item| (item.cid_hex.clone(), item.nonce_hex.clone()))
                .collect(),
        });
        if !self.forward_v2 {
            return Box::pin(async {
                Err(ciphervault_storage::transport::push_v2_unsupported(
                    "challenge_objects_batch",
                ))
            });
        }
        Box::pin(async move {
            self.trip().await;
            self.inner.challenge_objects_batch(token, items).await
        })
    }
    fn append_recovery_batch<'a>(
        &'a self,
        token: &'a str,
        locator: &'a [u8; 32],
        records: Vec<Vec<u8>>,
    ) -> BoxFuture<'a, Result<RecoveryBatchResponse, StorageError>> {
        if !self.forward_v2 {
            return Box::pin(async {
                Err(ciphervault_storage::transport::push_v2_unsupported(
                    "append_recovery_batch",
                ))
            });
        }
        Box::pin(async move {
            self.trip().await;
            self.inner
                .append_recovery_batch(token, locator, records)
                .await
        })
    }
}

fn delayed_client(endpoint: &str, rtt_ms: u64) -> (OperatorClient, MemoryTransport) {
    tampering_client(endpoint, rtt_ms, None)
}

fn tampering_client(
    endpoint: &str,
    rtt_ms: u64,
    tamper: Option<[u8; 32]>,
) -> (OperatorClient, MemoryTransport) {
    let inner = MemoryTransport::new(endpoint.rsplit('/').next().unwrap_or(endpoint));
    let transport = DelayTransport {
        inner: inner.clone(),
        rtt: Duration::from_millis(rtt_ms),
        forward_v2: true,
        events: None,
        tamper,
    };
    let client = OperatorClient::with_transport(
        endpoint.to_string(),
        Arc::new(transport) as Arc<dyn OperatorTransport>,
    );
    (client, inner)
}

/// Like [`delayed_client`], but uploads and batch challenges are recorded
/// so a test can assert their order and nonces.
fn recording_client(endpoint: &str) -> (OperatorClient, MemoryTransport, CallLog) {
    let inner = MemoryTransport::new(endpoint.rsplit('/').next().unwrap_or(endpoint));
    let events: CallLog = Arc::new(std::sync::Mutex::new(Vec::new()));
    let transport = DelayTransport {
        inner: inner.clone(),
        rtt: Duration::from_millis(1),
        forward_v2: true,
        events: Some(events.clone()),
        tamper: None,
    };
    let client = OperatorClient::with_transport(
        endpoint.to_string(),
        Arc::new(transport) as Arc<dyn OperatorTransport>,
    );
    (client, inner, events)
}

/// Stores `objects` on one memory operator directly, without charging
/// delay: the memory backend needs a session for writes. Returns the CIDs.
async fn seed(inner: &MemoryTransport, objects: &[Vec<u8>]) -> Vec<[u8; 32]> {
    let key = generate_signing_key();
    let public_key_hex = hex::encode(key.verifying_key().as_bytes());
    let challenge = inner
        .request_challenge(ChallengeRequest {
            vault_id_hex: hex::encode([1u8; 32]),
            public_key_hex: public_key_hex.clone(),
            account_id: None,
            device_id_hex: None,
        })
        .await
        .unwrap();
    let nonce = hex::decode(&challenge.nonce_hex).unwrap();
    let signature =
        ciphervault_crypto::signatures::sign_with_domain(&key, b"operator_challenge", &nonce);
    let session = inner
        .redeem_session(SessionRequest {
            challenge_id: challenge.challenge_id,
            public_key_hex,
            signature_hex: hex::encode(signature),
        })
        .await
        .unwrap();
    let mut cids = Vec::with_capacity(objects.len());
    for bytes in objects {
        let cid = compute_digest(bytes);
        inner
            .put_object(&session.token, &cid, bytes.clone())
            .await
            .unwrap();
        cids.push(cid);
    }
    cids
}

/// `n` distinct chunk-sized fixtures.
fn chunk_fixtures(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| format!("chunk fixture {i:04}").into_bytes())
        .collect()
}

fn genesis_bytes(vault_id: &[u8; 32], recovery_key: &SigningKey) -> Vec<u8> {
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: recovery_key.verifying_key().as_bytes().to_vec(),
        recovery_encryption_pk: vec![7u8; 32],
        policy_digest: vec![0u8; 32],
        created_at_utc: chrono::Utc::now().timestamp().max(0) as u64,
        creation_nonce: vec![9u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(recovery_key).expect("genesis signs");
    to_canonical_cbor(&genesis).expect("genesis encodes")
}

/// One push of a single new object plus the genesis bootstrap record.
async fn push_one_object(
    pool: &MultiOperatorPool,
    required: usize,
) -> Result<Vec<(String, LeaseReceipt)>, StorageError> {
    let vault_id: [u8; 32] = rand::random();
    let recovery_key = generate_signing_key();
    let bytes = format!("placement fixture {}", hex::encode(vault_id)).into_bytes();
    let cid = compute_digest(&bytes);
    let closure_digest: [u8; 32] = rand::random();
    let locator: [u8; 32] = rand::random();
    let genesis = genesis_bytes(&vault_id, &recovery_key);
    pool.replicate_and_verify_with_endpoints(
        &vault_id,
        &recovery_key,
        &[(cid, bytes.clone())],
        &closure_digest,
        bytes.len() as u64,
        30,
        &locator,
        &genesis,
        std::slice::from_ref(&genesis),
        required,
    )
    .await
}

const TOPOLOGY: &str = "local=memory://op-local;regional@metro-a=memory://op-near-a;regional@metro-b=memory://op-near-b;us-central1=memory://op1,memory://op2;us-east1=memory://op3";

fn topology_pool(endpoints: &[(&str, u64)]) -> (MultiOperatorPool, Vec<MemoryTransport>) {
    let mut clients = Vec::new();
    let mut inners = Vec::new();
    for (endpoint, rtt) in endpoints {
        let (client, inner) = delayed_client(endpoint, *rtt);
        clients.push(client);
        inners.push(inner);
    }
    let pool =
        MultiOperatorPool::from_clients(clients).with_topology(OperatorTopology::parse(TOPOLOGY));
    (pool, inners)
}

#[tokio::test(start_paused = true)]
async fn single_object_push_costs_ten_sequential_round_trips_per_operator() {
    // auth challenge + session, info, dedup challenge, put, lease, readback
    // challenge, genesis append, head append, discovery readback.
    let (client, _) = delayed_client("memory://op1", 100);
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let started = tokio::time::Instant::now();
    push_one_object(&pool, 1).await.expect("single replica");
    assert_eq!(started.elapsed(), Duration::from_millis(10 * 100));
}

#[tokio::test(start_paused = true)]
async fn todays_push_waits_for_the_slowest_operator_even_with_near_replicas() {
    // Near replicas alone would satisfy a quorum of two, but the pool waits
    // for every authenticated operator, so the far one sets the latency.
    let (pool, _) = topology_pool(&[
        ("memory://op-near-a", 5),
        ("memory://op-near-b", 8),
        ("memory://op3", 240),
    ]);
    let started = tokio::time::Instant::now();
    let issued = push_one_object(&pool, 2).await.expect("quorum");
    assert_eq!(issued.len(), 3);
    assert_eq!(started.elapsed(), Duration::from_millis(10 * 240));
}

#[tokio::test(start_paused = true)]
async fn same_host_operator_is_not_an_independent_replica() {
    let (pool, _) = topology_pool(&[("memory://op-local", 1), ("memory://op3", 240)]);
    match push_one_object(&pool, 2).await {
        Err(StorageError::PlacementDeficit {
            required,
            verified,
            independent,
        }) => {
            assert_eq!((required, verified, independent), (2, 2, 1));
        }
        other => panic!("expected a placement deficit, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn one_failure_domain_counts_once() {
    let (pool, _) = topology_pool(&[("memory://op1", 230), ("memory://op2", 230)]);
    assert!(matches!(
        push_one_object(&pool, 2).await,
        Err(StorageError::PlacementDeficit { independent: 1, .. })
    ));

    let (pool, _) = topology_pool(&[
        ("memory://op1", 230),
        ("memory://op2", 230),
        ("memory://op3", 240),
    ]);
    let issued = push_one_object(&pool, 2).await.expect("two regions");
    assert_eq!(issued.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn regional_pair_in_distinct_domains_meets_a_quorum_of_two() {
    let (pool, _) = topology_pool(&[
        ("memory://op-local", 1),
        ("memory://op-near-a", 5),
        ("memory://op-near-b", 8),
    ]);
    let issued = push_one_object(&pool, 2).await.expect("two metro domains");
    assert_eq!(issued.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn undeclared_topology_keeps_the_historical_count() {
    // Loopback-style endpoints with no declared topology: every verified
    // operator still counts, so local drills and docker-compose fleets work.
    let mut clients = Vec::new();
    for port in [8201, 8202] {
        let (client, _) = delayed_client(&format!("http://127.0.0.1:{port}"), 1);
        clients.push(client);
    }
    let pool = MultiOperatorPool::from_clients(clients);
    assert!(!pool.topology().is_explicit());
    let issued = push_one_object(&pool, 2).await.expect("historical rule");
    assert_eq!(issued.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn reads_are_served_by_the_nearest_tier_holding_the_object() {
    let (pool, inners) = topology_pool(&[
        ("memory://op-local", 1),
        ("memory://op-near-a", 5),
        ("memory://op3", 240),
    ]);
    let bytes = b"near read fixture".to_vec();
    let cid = compute_digest(&bytes);
    for inner in &inners {
        seed(inner, std::slice::from_ref(&bytes)).await;
    }

    let started = tokio::time::Instant::now();
    assert_eq!(pool.fetch_object_from_any(&cid).await.unwrap(), bytes);
    // The local tier answers in one local round trip.
    assert_eq!(started.elapsed(), Duration::from_millis(1));

    // Without the local copy the regional tier answers next.
    inners[0].set_offline(true);
    let started = tokio::time::Instant::now();
    assert_eq!(pool.fetch_object_from_any(&cid).await.unwrap(), bytes);
    assert_eq!(started.elapsed(), Duration::from_millis(5));

    // With no nearby copy the read falls back to the far fleet.
    inners[1].set_offline(true);
    let started = tokio::time::Instant::now();
    assert_eq!(pool.fetch_object_from_any(&cid).await.unwrap(), bytes);
    assert_eq!(started.elapsed(), Duration::from_millis(5 + 240));
}

// ---------------------------------------------------------------------------
// WP5: quorum-first acknowledgement
// ---------------------------------------------------------------------------

/// Inputs of one push of a single new object plus the genesis record, kept
/// so a later run (the offsite outbox drain) can replay the same closure.
struct Push {
    vault_id: [u8; 32],
    key: SigningKey,
    cid: [u8; 32],
    bytes: Vec<u8>,
    closure_digest: [u8; 32],
    locator: [u8; 32],
    genesis: Vec<u8>,
}

impl Push {
    fn new() -> Self {
        let vault_id: [u8; 32] = rand::random();
        let key = generate_signing_key();
        let bytes = format!("quorum-first fixture {}", hex::encode(vault_id)).into_bytes();
        let genesis = genesis_bytes(&vault_id, &key);
        Self {
            vault_id,
            cid: compute_digest(&bytes),
            bytes,
            closure_digest: rand::random(),
            locator: rand::random(),
            genesis,
            key,
        }
    }

    async fn until_durable(
        &self,
        pool: &MultiOperatorPool,
        required: usize,
    ) -> Result<DurableReplication, StorageError> {
        pool.replicate_until_durable(
            &self.vault_id,
            &self.key,
            &[(self.cid, self.bytes.clone())],
            &self.closure_digest,
            self.bytes.len() as u64,
            30,
            &self.locator,
            &self.genesis,
            std::slice::from_ref(&self.genesis),
            required,
        )
        .await
    }

    async fn wait_for_all(
        &self,
        pool: &MultiOperatorPool,
        required: usize,
    ) -> Result<Vec<(String, LeaseReceipt)>, StorageError> {
        pool.replicate_and_verify_with_endpoints(
            &self.vault_id,
            &self.key,
            &[(self.cid, self.bytes.clone())],
            &self.closure_digest,
            self.bytes.len() as u64,
            30,
            &self.locator,
            &self.genesis,
            std::slice::from_ref(&self.genesis),
            required,
        )
        .await
    }
}

fn endpoints_of(durable: &DurableReplication) -> Vec<&str> {
    durable.receipts.iter().map(|(e, _)| e.as_str()).collect()
}

#[tokio::test(start_paused = true)]
async fn quorum_first_ack_lands_at_the_kth_fastest_independent_domain() {
    let (pool, _) = topology_pool(&[
        ("memory://op-local", 1),
        ("memory://op-near-a", 5),
        ("memory://op-near-b", 8),
        ("memory://op3", 240),
    ]);
    let started = tokio::time::Instant::now();
    let durable = Push::new()
        .until_durable(&pool, 2)
        .await
        .expect("two metro domains");
    // Authentication runs inside each pipeline, so the ack costs the second
    // independent domain's 10 round trips: 10 x 8 ms, not 10 x 240 ms.
    assert_eq!(started.elapsed(), Duration::from_millis(10 * 8));
    assert_eq!(durable.independent, 2);
    // The same-host copy is held but does not count toward independence.
    assert_eq!(
        endpoints_of(&durable),
        vec![
            "memory://op-local",
            "memory://op-near-a",
            "memory://op-near-b"
        ]
    );
    assert_eq!(durable.pending, vec!["memory://op3".to_string()]);
}

#[tokio::test(start_paused = true)]
async fn one_regional_down_waits_for_the_next_independent_domain() {
    let (pool, inners) = topology_pool(&[
        ("memory://op-near-a", 5),
        ("memory://op-near-b", 8),
        ("memory://op3", 240),
    ]);
    inners[1].set_offline(true);
    let started = tokio::time::Instant::now();
    let durable = Push::new()
        .until_durable(&pool, 2)
        .await
        .expect("metro-a plus us-east1");
    assert_eq!(started.elapsed(), Duration::from_millis(10 * 240));
    assert_eq!(durable.independent, 2);
    assert_eq!(durable.pending, vec!["memory://op-near-b".to_string()]);
}

#[tokio::test(start_paused = true)]
async fn both_regional_down_acknowledges_on_two_offsite_domains() {
    let (pool, inners) = topology_pool(&[
        ("memory://op-near-a", 5),
        ("memory://op-near-b", 8),
        ("memory://op1", 230),
        ("memory://op3", 240),
    ]);
    inners[0].set_offline(true);
    inners[1].set_offline(true);
    let started = tokio::time::Instant::now();
    let durable = Push::new()
        .until_durable(&pool, 2)
        .await
        .expect("us-central1 plus us-east1");
    assert_eq!(started.elapsed(), Duration::from_millis(10 * 240));
    assert_eq!(endpoints_of(&durable), vec!["memory://op1", "memory://op3"]);
    assert_eq!(
        durable.pending,
        vec![
            "memory://op-near-a".to_string(),
            "memory://op-near-b".to_string()
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn quorum_first_never_acknowledges_a_placement_deficit() {
    // A same-host copy plus two operators in one region can never make two
    // independent replicas: refused before any request is sent.
    let (pool, inners) = topology_pool(&[
        ("memory://op-local", 1),
        ("memory://op1", 230),
        ("memory://op2", 230),
    ]);
    let started = tokio::time::Instant::now();
    match Push::new().until_durable(&pool, 2).await {
        Err(StorageError::PlacementDeficit {
            required: 2,
            verified: 0,
            independent: 1,
        }) => {}
        other => panic!("expected an up-front placement deficit, got {other:?}"),
    }
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert!(inners.iter().all(|inner| inner.stats().puts == 0));

    // Failures that make two domains unreachable end the wait early instead
    // of waiting out the last operator still running.
    let (pool, inners) = topology_pool(&[
        ("memory://op-near-a", 5),
        ("memory://op1", 230),
        ("memory://op3", 240),
    ]);
    inners[0].set_offline(true);
    inners[2].set_offline(true);
    let started = tokio::time::Instant::now();
    match Push::new().until_durable(&pool, 2).await {
        Err(StorageError::QuorumDeficit {
            required: 2,
            successful: 0,
        }) => {}
        other => panic!("expected a quorum deficit, got {other:?}"),
    }
    assert_eq!(started.elapsed(), Duration::from_millis(240));
}

#[tokio::test(start_paused = true)]
async fn quorum_first_refuses_an_undeclared_topology() {
    let (client, inner) = delayed_client("memory://op1", 100);
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let started = tokio::time::Instant::now();
    assert!(matches!(
        Push::new().until_durable(&pool, 1).await,
        Err(StorageError::QuorumAckNeedsTopology)
    ));
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(inner.stats().challenges, 0);
}

#[tokio::test(start_paused = true)]
async fn pending_operator_catches_up_by_replaying_the_full_pipeline() {
    let (pool, inners) = topology_pool(&[
        ("memory://op-near-a", 5),
        ("memory://op-near-b", 8),
        ("memory://op3", 240),
    ]);
    let push = Push::new();
    let durable = push.until_durable(&pool, 2).await.expect("metro pair");
    assert_eq!(durable.pending, vec!["memory://op3".to_string()]);
    assert!(inners[2]
        .get_recovery_records(&push.locator)
        .await
        .unwrap()
        .is_empty());

    // The outbox drain: the same closure, replayed to the pending operator
    // alone through a fresh client, must complete its replica.
    let op3 = OperatorClient::with_transport(
        "memory://op3".to_string(),
        Arc::new(DelayTransport {
            inner: inners[2].clone(),
            rtt: Duration::from_millis(240),
            forward_v2: true,
            events: None,
            tamper: None,
        }) as Arc<dyn OperatorTransport>,
    );
    let drain =
        MultiOperatorPool::from_clients(vec![op3]).with_topology(OperatorTopology::parse(TOPOLOGY));
    let issued = push
        .wait_for_all(&drain, 1)
        .await
        .expect("offsite catch-up");
    assert_eq!(issued.len(), 1);
    assert!(inners[2]
        .get_recovery_records(&push.locator)
        .await
        .unwrap()
        .contains(&push.genesis));
    // Replaying again is harmless: the closure is already there.
    push.wait_for_all(&drain, 1)
        .await
        .expect("idempotent replay");
}

// ---------------------------------------------------------------------------
// WP6: protocol v2, fewer round trips
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn push_v2_single_object_costs_six_round_trips_per_operator() {
    let (client, inner) = delayed_client("memory://op1", 100);
    inner.set_protocol_v2(true);
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let push = Push::new();

    // Challenge (now carrying the signed identity), session, presence,
    // upload, lease overlapped with the readback proof, one batch append.
    let started = tokio::time::Instant::now();
    assert_eq!(
        push.wait_for_all(&pool, 1).await.expect("v2 replica").len(),
        1
    );
    assert_eq!(started.elapsed(), Duration::from_millis(6 * 100));
    assert!(inner
        .get_recovery_records(&push.locator)
        .await
        .unwrap()
        .contains(&push.genesis));

    // Pushing the same closure again skips the upload: presence proves it.
    let puts_before = inner.stats().puts;
    let started = tokio::time::Instant::now();
    push.wait_for_all(&pool, 1).await.expect("v2 replay");
    assert_eq!(started.elapsed(), Duration::from_millis(5 * 100));
    assert_eq!(inner.stats().puts, puts_before);
}

#[tokio::test(start_paused = true)]
async fn push_v2_falls_back_to_v1_when_the_transport_cannot_serve_it() {
    // The operator advertises push v2 and sends its identity with the
    // challenge, but this transport cannot carry the v2 calls (as P2P).
    let inner = MemoryTransport::new("op1");
    inner.set_protocol_v2(true);
    let client = OperatorClient::with_transport(
        "memory://op1".to_string(),
        Arc::new(DelayTransport {
            inner: inner.clone(),
            rtt: Duration::from_millis(100),
            forward_v2: false,
            events: None,
            tamper: None,
        }) as Arc<dyn OperatorTransport>,
    );
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let started = tokio::time::Instant::now();
    Push::new()
        .wait_for_all(&pool, 1)
        .await
        .expect("v1 fallback replica");
    // Challenge and session, then the full v1 pipeline minus its identity
    // fetch: dedup challenge, put, lease, readback, genesis, head, discovery.
    assert_eq!(started.elapsed(), Duration::from_millis(9 * 100));
}

#[tokio::test(start_paused = true)]
async fn push_v2_rejects_storage_proofs_over_another_nonce() {
    let (client, inner) = delayed_client("memory://op1", 1);
    inner.set_protocol_v2(true);
    inner.set_stale_pos_receipts(true);
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let push = Push::new();
    match push.wait_for_all(&pool, 1).await {
        Err(StorageError::QuorumDeficit {
            required: 1,
            successful: 0,
        }) => {}
        other => panic!("a stale proof must not count as a replica: {other:?}"),
    }
    // The presence proof was refused, so the object was re-sent, and the
    // readback proof over the post-upload nonce was refused too: the
    // operator does not count and no head is published.
    assert_eq!(inner.stats().puts, 1);
    assert!(inner
        .get_recovery_records(&push.locator)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test(start_paused = true)]
async fn push_v2_shortens_the_quorum_first_ack() {
    let (pool, inners) = topology_pool(&[
        ("memory://op-near-a", 5),
        ("memory://op-near-b", 8),
        ("memory://op3", 240),
    ]);
    for inner in &inners {
        inner.set_protocol_v2(true);
    }
    let started = tokio::time::Instant::now();
    let durable = Push::new()
        .until_durable(&pool, 2)
        .await
        .expect("metro pair");
    // WP5 alone acknowledged after 10 x 8 ms; with v2 it is 6 x 8 ms.
    assert_eq!(started.elapsed(), Duration::from_millis(6 * 8));
    assert_eq!(durable.pending, vec!["memory://op3".to_string()]);
}

#[tokio::test(start_paused = true)]
async fn push_v2_readback_nonces_are_fresh_and_sent_after_the_upload() {
    let (client, inner, events) = recording_client("memory://op1");
    inner.set_protocol_v2(true);
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let push = Push::new();
    push.wait_for_all(&pool, 1).await.expect("v2 replica");

    let events = events.lock().expect("call log");
    // Presence, then the upload, then the readback: the readback nonce
    // reaches the operator only in a request after the data (R04), never
    // in the same request as the data and never the presence nonce.
    assert_eq!(events.len(), 3, "{events:?}");
    let (
        RecordedCall::Batch { items: presence },
        RecordedCall::Put { cid_hex },
        RecordedCall::Batch { items: readback },
    ) = (&events[0], &events[1], &events[2])
    else {
        panic!("unexpected call order: {events:?}");
    };
    assert_eq!(cid_hex, &hex::encode(push.cid));
    assert_eq!(presence.len(), 1);
    assert_eq!(readback.len(), 1);
    assert_eq!(presence[0].0, hex::encode(push.cid));
    assert_eq!(readback[0].0, hex::encode(push.cid));
    assert_ne!(
        presence[0].1, readback[0].1,
        "readback reuses the presence nonce"
    );
}

#[tokio::test(start_paused = true)]
async fn missing_chunks_cost_ceil_n_over_c_round_trips() {
    // One far operator and no declared topology, so every read is one
    // 240 ms round trip. The old per-chunk loop is concurrency 1.
    const RTT_MS: u64 = 240;
    const N: usize = 40;
    let (client, inner) = delayed_client("memory://op1", RTT_MS);
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let objects = chunk_fixtures(N);
    let cids = seed(&inner, &objects).await;
    let expected: Vec<([u8; 32], Vec<u8>)> = cids.iter().copied().zip(objects).collect();

    // (requested concurrency, ⌈N/c⌉ with c clamped to 1..=32)
    for (concurrency, round_trips) in [
        (0, 40),
        (1, 40),
        (3, 14),
        (DEFAULT_FETCH_CONCURRENCY, 5),
        (32, 2),
        (64, 2),
    ] {
        let started = tokio::time::Instant::now();
        let fetched = pool
            .fetch_objects_from_any(&cids, concurrency)
            .await
            .expect("every chunk is stored");
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(round_trips * RTT_MS),
            "concurrency {concurrency}"
        );
        assert_eq!(fetched, expected, "concurrency {concurrency}");
    }

    // Repeated CIDs are fetched once and returned once.
    let doubled: Vec<[u8; 32]> = cids.iter().chain(cids.iter()).copied().collect();
    let started = tokio::time::Instant::now();
    let fetched = pool
        .fetch_objects_from_any(&doubled, DEFAULT_FETCH_CONCURRENCY)
        .await
        .unwrap();
    assert_eq!(started.elapsed(), Duration::from_millis(5 * RTT_MS));
    assert_eq!(fetched, expected);
}

#[tokio::test(start_paused = true)]
async fn batch_fetch_keeps_nearby_reads_and_request_order() {
    let (pool, inners) = topology_pool(&[("memory://op-local", 1), ("memory://op3", 240)]);
    let objects = chunk_fixtures(16);
    // The far operator holds every chunk; the local one only the even ones.
    let cids = seed(&inners[1], &objects).await;
    let even: Vec<Vec<u8>> = objects.iter().step_by(2).cloned().collect();
    let even_cids = seed(&inners[0], &even).await;

    // Chunks with a local copy are served locally: one 1 ms round trip.
    let started = tokio::time::Instant::now();
    let fetched = pool
        .fetch_objects_from_any(&even_cids, DEFAULT_FETCH_CONCURRENCY)
        .await
        .unwrap();
    assert_eq!(started.elapsed(), Duration::from_millis(1));
    assert_eq!(fetched.len(), 8);

    // Mixed batch: even chunks finish at 1 ms, odd ones after a local miss
    // and a far read (1 + 240 ms). The result still follows request order.
    let mut requested = cids.clone();
    requested.reverse();
    let started = tokio::time::Instant::now();
    let fetched = pool.fetch_objects_from_any(&requested, 16).await.unwrap();
    assert_eq!(started.elapsed(), Duration::from_millis(1 + 240));
    let expected: Vec<([u8; 32], Vec<u8>)> = cids.iter().copied().zip(objects).rev().collect();
    assert_eq!(fetched, expected);
}

#[tokio::test(start_paused = true)]
async fn one_missing_or_corrupted_chunk_fails_the_whole_fetch() {
    const RTT_MS: u64 = 240;
    let objects = chunk_fixtures(12);
    let bad = compute_digest(&objects[5]);
    let names_cid = |error: &StorageError, cid: &[u8; 32]| {
        matches!(error, StorageError::OperatorUnreachable { details, .. }
            if details.contains(&hex::encode(cid)))
    };

    // The only copy of one chunk fails its digest check.
    let (client, inner) = tampering_client("memory://op1", RTT_MS, Some(bad));
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let cids = seed(&inner, &objects).await;
    let started = tokio::time::Instant::now();
    let error = pool
        .fetch_objects_from_any(&cids, DEFAULT_FETCH_CONCURRENCY)
        .await
        .expect_err("a corrupted chunk must fail the batch");
    assert!(names_cid(&error, &bad), "{error:?}");
    // It fails in the first window and starts no further round trips.
    assert_eq!(started.elapsed(), Duration::from_millis(RTT_MS));

    // The tolerant variant (`run`) still fetches the rest and reports
    // exactly that chunk as failed.
    let outcomes = pool
        .fetch_each_object_from_any(&cids, DEFAULT_FETCH_CONCURRENCY)
        .await;
    assert_eq!(outcomes.len(), objects.len());
    let failed: Vec<[u8; 32]> = outcomes
        .iter()
        .filter(|(_, outcome)| outcome.is_err())
        .map(|(cid, _)| *cid)
        .collect();
    assert_eq!(failed, vec![bad]);

    // A chunk that no operator stores fails the batch the same way.
    let (client, inner) = delayed_client("memory://op1", RTT_MS);
    let pool = MultiOperatorPool::from_clients(vec![client]);
    let mut cids = seed(&inner, &objects).await;
    let absent = compute_digest(b"never stored");
    cids.insert(3, absent);
    let error = pool
        .fetch_objects_from_any(&cids, DEFAULT_FETCH_CONCURRENCY)
        .await
        .expect_err("a missing chunk must fail the batch");
    assert!(names_cid(&error, &absent), "{error:?}");

    // A corrupted copy is skipped when another operator holds a good one.
    let (bad_client, bad_inner) = tampering_client("memory://op1", 5, Some(bad));
    let (good_client, good_inner) = delayed_client("memory://op2", RTT_MS);
    let cids = seed(&bad_inner, &objects).await;
    seed(&good_inner, &objects).await;
    let pool = MultiOperatorPool::from_clients(vec![bad_client, good_client]);
    let fetched = pool
        .fetch_objects_from_any(&cids, DEFAULT_FETCH_CONCURRENCY)
        .await
        .expect("the good copy serves the chunk");
    let expected: Vec<([u8; 32], Vec<u8>)> = cids.iter().copied().zip(objects).collect();
    assert_eq!(fetched, expected);
}
