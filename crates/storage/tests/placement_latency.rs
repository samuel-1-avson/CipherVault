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
    ChallengeRequest, ChallengeResponse, LeaseListResponse, PendingApprovalChallenge,
    SessionRequest, SessionResponse,
};
use ciphervault_storage::vouchers::WriteVoucher;
use ciphervault_storage::{
    LeaseReceipt, MemoryTransport, MultiOperatorPool, OperatorClient, OperatorInfo,
    OperatorTopology, OperatorTransport, PeerDescriptor, ProofOfStorageReceipt, StorageError,
};
use ed25519_dalek::SigningKey;

/// Wraps a [`MemoryTransport`] and charges `rtt` of virtual time before
/// every pipeline call, like a network round trip to that operator.
/// `tamper` names one object whose bytes this operator serves corrupted.
#[derive(Clone)]
struct DelayTransport {
    inner: MemoryTransport,
    rtt: Duration,
    tamper: Option<[u8; 32]>,
}

impl DelayTransport {
    async fn trip(&self) {
        tokio::time::sleep(self.rtt).await;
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
        tamper,
    };
    let client = OperatorClient::with_transport(
        endpoint.to_string(),
        Arc::new(transport) as Arc<dyn OperatorTransport>,
    );
    (client, inner)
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
