use ed25519_dalek::SigningKey;

use crate::client::OperatorClient;
use crate::error::StorageError;
use crate::topology::OperatorTopology;
use crate::types::{
    LeaseReceipt, PosBatchItem, ProofOfStorageReceipt, FEATURE_PUSH_V2, MAX_RECOVERY_BATCH_RECORDS,
};
use futures_util::future::join_all;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Default per-operator object concurrency for replication pipelines.
pub const DEFAULT_OBJECT_CONCURRENCY: usize = 4;
/// Upper bound for per-operator object concurrency (`push --concurrency`).
pub const MAX_OBJECT_CONCURRENCY: usize = 32;
/// Default number of objects a read path (`pull`, `recover`, `run`) fetches
/// at once with [`MultiOperatorPool::fetch_objects_from_any`]: N missing
/// objects cost ⌈N/8⌉ round trips instead of N (WP7 in
/// `docs/LOW_LATENCY_DECISION.md`).
pub const DEFAULT_FETCH_CONCURRENCY: usize = 8;
/// Default replicas required by `replicate_and_verify` when the caller
/// passes no explicit count (`push --replicas`, `repair --replicas`).
/// Matches the documented 3-operator topology (compose, docs, tests).
pub const DEFAULT_REQUIRED_REPLICAS: usize = 3;

/// Mirrors the operator's `MAX_RECORDS_PER_LOCATOR`. The operator remains
/// authoritative; this is only used to warn before a push starts failing.
pub const RECOVERY_LOG_RECORD_LIMIT: u64 = 10_000;
/// Warn once per process when a locator passes this many records.
pub const RECOVERY_LOG_WARN_AT: u64 = 7_000;

static RECOVERY_LOG_CAPACITY_WARNED: AtomicBool = AtomicBool::new(false);

fn decode_operator_pk(info: &crate::types::OperatorInfo) -> Option<[u8; 32]> {
    let bytes = hex::decode(&info.operator_signing_pk_hex).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

fn verify_pos_receipt(
    receipt: &crate::types::ProofOfStorageReceipt,
    info: &crate::types::OperatorInfo,
    expected_proof: &[u8; 32],
) -> bool {
    if receipt
        .signature_hex
        .starts_with(crate::signature_blob::HYBRID_PREFIX)
    {
        receipt
            .verify_with_key_hex(&info.operator_hybrid_signing_pk_hex, expected_proof)
            .is_ok()
    } else {
        decode_operator_pk(info).is_some_and(|pk| receipt.verify(&pk, expected_proof).is_ok())
    }
}

fn verify_lease_receipt(receipt: &LeaseReceipt, info: &crate::types::OperatorInfo) -> bool {
    if receipt
        .signature_hex
        .starts_with(crate::signature_blob::HYBRID_PREFIX)
    {
        receipt
            .verify_with_key_hex(&info.operator_hybrid_signing_pk_hex)
            .is_ok()
    } else {
        decode_operator_pk(info).is_some_and(|pk| receipt.verify(&pk).is_ok())
    }
}

fn warn_if_recovery_log_is_full(endpoint: &str, sequence: u64) {
    if sequence < RECOVERY_LOG_WARN_AT || RECOVERY_LOG_CAPACITY_WARNED.swap(true, Ordering::Relaxed)
    {
        return;
    }
    eprintln!(
        "Warning: recovery log on {endpoint} is at {sequence}/{RECOVERY_LOG_RECORD_LIMIT} records. \
         Once it fills, pushes fail and no new head can be published; retire old snapshots or \
         compact the log before that happens."
    );
}

/// Objects per push-v2 presence request: well under the operator's
/// `MAX_POS_BATCH_ITEMS`, and small enough to bound the response.
const PRESENCE_BATCH: usize = 256;

/// Outcome of one operator's push-v2 pipeline.
enum V2Outcome {
    /// The pipeline ran: `Some` is a verified replica, `None` a failure.
    Done(Option<([u8; 32], LeaseReceipt)>),
    /// A v2 call is not served here; run the v1 pipeline instead.
    Unsupported,
}

/// Client-side rollback switch: `CIPHERVAULT_PUSH_PROTOCOL=v1` keeps every
/// push on the v1 pipeline even against operators that advertise push v2.
pub const PUSH_PROTOCOL_ENV: &str = "CIPHERVAULT_PUSH_PROTOCOL";

fn push_v2_enabled() -> bool {
    !std::env::var(PUSH_PROTOCOL_ENV).is_ok_and(|value| value.trim().eq_ignore_ascii_case("v1"))
}

/// 501 (the transport does not implement the call) or 404/405 (an older
/// operator has no such route) mean "use v1". Any other error is a real
/// failure for this operator.
fn is_v2_unsupported(error: &StorageError) -> bool {
    matches!(
        error,
        StorageError::ServerError {
            status: 404 | 405 | 501,
            ..
        }
    )
}

/// The distinct CIDs of `cids`, in the order each first appears.
fn distinct_in_order(cids: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut seen = std::collections::HashSet::with_capacity(cids.len());
    cids.iter()
        .copied()
        .filter(|cid| seen.insert(*cid))
        .collect()
}

pub struct MultiOperatorPool {
    clients: Vec<OperatorClient>,
    object_concurrency: AtomicUsize,
    /// Read preference and independent-replica accounting. See
    /// [`OperatorTopology`] and `docs/LOW_LATENCY_DECISION.md`.
    topology: OperatorTopology,
}

/// Outcome of [`MultiOperatorPool::replicate_until_durable`].
#[derive(Debug)]
pub struct DurableReplication {
    /// Verified, read-back receipts held when durability was reached,
    /// sorted by operator ID. Same-host operators may appear here; they
    /// never count toward `independent`.
    pub receipts: Vec<(String, LeaseReceipt)>,
    /// Independent replicas among `receipts` under the declared topology.
    pub independent: usize,
    /// Endpoints without a verified receipt when the call returned: still
    /// in flight (their requests were dropped) or failed. The caller owes
    /// each of them a full replication later (the offsite outbox).
    pub pending: Vec<String>,
}

/// Trims trailing slashes, sorts and deduplicates operator endpoints, the
/// canonical form every pool constructor uses.
fn normalize_endpoints(endpoints: Vec<String>) -> Vec<String> {
    let mut endpoints: Vec<String> = endpoints
        .into_iter()
        .map(|e| e.trim_end_matches('/').to_string())
        .collect();
    endpoints.sort();
    endpoints.dedup();
    endpoints
}

impl MultiOperatorPool {
    pub fn new(endpoints: Vec<String>) -> Self {
        let pins = std::env::var("CIPHERVAULT_OPERATOR_PINS").ok();
        Self::build(endpoints, pins.as_deref(), OperatorClient::new)
    }

    /// Like [`Self::new`], but every operator client sends its requests
    /// through `http`, a caller-owned connection pool (cloning a
    /// `reqwest::Client` shares its pool). Only TCP/TLS connections are
    /// shared: pins, vault scope, account identity, trace ID and write
    /// voucher start empty per client exactly as with [`Self::new`], and
    /// each replication still fetches and verifies every operator identity.
    /// See [`OperatorConnectionCache`].
    pub fn with_http_client(endpoints: Vec<String>, http: reqwest::Client) -> Self {
        let pins = std::env::var("CIPHERVAULT_OPERATOR_PINS").ok();
        Self::build(endpoints, pins.as_deref(), |endpoint| {
            OperatorClient::with_http_client(endpoint, http.clone())
        })
    }

    /// Shared body of the constructors: normalizes the endpoints, makes one
    /// client per endpoint and applies `CIPHERVAULT_OPERATOR_PINS` (`pins`).
    fn build(
        endpoints: Vec<String>,
        pins: Option<&str>,
        client_for: impl Fn(String) -> OperatorClient,
    ) -> Self {
        let clients = normalize_endpoints(endpoints)
            .into_iter()
            .map(|endpoint| {
                let client = client_for(endpoint.clone());
                if let Some(pins) = pins {
                    let pin = pins.split(',').find_map(|entry| {
                        entry
                            .trim()
                            .rsplit_once('=')
                            .filter(|(configured, _)| {
                                configured.trim().trim_end_matches('/') == endpoint
                            })
                            .map(|(_, key)| key.trim())
                    });
                    match pin
                        .and_then(|key| hex::decode(key).ok())
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    {
                        Some(key) => client.pin_signing_key(key),
                        None => client.reject_identity_pin(format!(
                            "Configured operator pin missing or invalid for {endpoint}"
                        )),
                    }
                }
                client
            })
            .collect();
        Self {
            clients,
            object_concurrency: AtomicUsize::new(DEFAULT_OBJECT_CONCURRENCY),
            topology: OperatorTopology::from_env(),
        }
    }

    /// Builds a pool from pre-constructed clients (loopback memory, future
    /// P2P transports). Endpoints are sorted and deduplicated like [`Self::new`].
    /// The topology starts implicit; see [`Self::with_topology`].
    pub fn from_clients(mut clients: Vec<OperatorClient>) -> Self {
        clients.sort_by(|a, b| a.endpoint().cmp(b.endpoint()));
        clients.dedup_by(|a, b| a.endpoint() == b.endpoint());
        Self {
            clients,
            object_concurrency: AtomicUsize::new(DEFAULT_OBJECT_CONCURRENCY),
            topology: OperatorTopology::default(),
        }
    }

    /// Replaces the placement used for read preference and quorum
    /// accounting ([`Self::new`] reads `CIPHERVAULT_OPERATOR_REGIONS`).
    pub fn with_topology(mut self, topology: OperatorTopology) -> Self {
        self.topology = topology;
        self
    }

    pub fn topology(&self) -> &OperatorTopology {
        &self.topology
    }

    pub fn clients(&self) -> &[OperatorClient] {
        &self.clients
    }

    pub fn endpoints(&self) -> Vec<String> {
        self.clients
            .iter()
            .map(|c| c.endpoint().to_string())
            .collect()
    }

    /// Propagates the optional account/device identity to every operator
    /// client so challenge issuance and subsequent requests carry the same
    /// device-registry binding.
    pub fn set_account_identity(&self, account_id: &str, device_id_hex: &str) {
        for client in &self.clients {
            client.with_account_identity(account_id, device_id_hex);
        }
    }

    pub fn clear_account_identity(&self) {
        for client in &self.clients {
            client.clear_account_identity();
        }
    }

    /// Propagates one trace ID to every operator client so spans from a
    /// single push/repair correlate across the quorum (R11).
    pub fn set_trace_id(&self, trace_id: &str) {
        for client in &self.clients {
            client.set_trace_id(trace_id);
        }
    }

    pub fn clear_trace_id(&self) {
        for client in &self.clients {
            client.clear_trace_id();
        }
    }

    /// Bounds how many objects replicate concurrently per operator (1-32).
    pub fn set_object_concurrency(&self, concurrency: usize) {
        self.object_concurrency.store(
            concurrency.clamp(1, MAX_OBJECT_CONCURRENCY),
            Ordering::Relaxed,
        );
    }

    /// Opens a connection to every operator before replication by fetching
    /// its public `/v1/info`, so the TCP+TLS handshake (and DNS) overlaps
    /// the caller's local work instead of preceding the first write.
    ///
    /// Nothing secret or vault-scoped is sent: `/v1/info` is an anonymous
    /// GET that carries no session, vault scope, account identity, trace ID
    /// or voucher, whatever this pool's clients hold. A client whose pin
    /// configuration was rejected sends nothing. The answers are only
    /// counted: replication fetches and checks every identity again.
    ///
    /// The returned future owns clones of the clients, which share their
    /// connection pools with this pool, so it can be spawned while the
    /// caller works. It resolves to the number of operators that answered
    /// with a valid identity.
    pub fn preconnect(&self) -> impl std::future::Future<Output = usize> + Send + 'static {
        let clients = self.clients.clone();
        async move {
            join_all(clients.iter().map(OperatorClient::get_info))
                .await
                .into_iter()
                .filter(Result::is_ok)
                .count()
        }
    }

    /// Discovers active peer operators from current endpoints via P2P gossip and dynamically expands the pool.
    /// Returns the number of newly discovered and verified peer operators.
    pub async fn discover_and_expand_peers(&mut self) -> Result<usize, StorageError> {
        let mut new_clients: Vec<OperatorClient> = Vec::new();
        let existing: std::collections::HashSet<String> = self
            .clients
            .iter()
            .map(|c| c.endpoint().trim_end_matches('/').to_string())
            .collect();

        for client in &self.clients {
            if let Ok(peers) = client.get_peers().await {
                for peer in peers {
                    let enrolled = std::env::var("CIPHERVAULT_TRUSTED_OPERATOR_IDENTITIES")
                        .unwrap_or_default()
                        .split(',')
                        .any(|entry| {
                            entry.trim().split_once('=').is_some_and(|(id, key)| {
                                id.trim() == peer.operator_id
                                    && key.trim().eq_ignore_ascii_case(&peer.signing_pk_hex)
                            })
                        });
                    let now = chrono::Utc::now().timestamp().max(0) as u64;
                    if enrolled
                        && peer.verify().is_ok()
                        && peer.timestamp_utc <= now.saturating_add(300)
                        && now.saturating_sub(peer.timestamp_utc) <= 86_400
                    {
                        let normalized = peer.endpoint.trim_end_matches('/').to_string();
                        if !existing.contains(&normalized)
                            && !new_clients
                                .iter()
                                .any(|client| client.endpoint() == normalized)
                        {
                            let Ok(key) = hex::decode(&peer.signing_pk_hex) else {
                                continue;
                            };
                            let Ok(key): Result<[u8; 32], _> = key.try_into() else {
                                continue;
                            };
                            let candidate = OperatorClient::new_pinned(normalized.clone(), key);
                            if candidate.get_info_pinned(&key).await.is_ok() {
                                new_clients.push(candidate);
                            }
                        }
                    }
                }
            }
        }

        let count = new_clients.len();
        self.clients.extend(new_clients);

        Ok(count)
    }

    /// Authenticates against all configured operators in parallel.
    /// Returns a list of (OperatorClient, session_token) for successful operators.
    pub async fn authenticate_all(
        &self,
        vault_id: &[u8; 32],
        signing_key: &SigningKey,
    ) -> Vec<(OperatorClient, String)> {
        let attempts = self.clients.iter().cloned().map(|client| async move {
            let result = client.authenticate(vault_id, signing_key).await;
            (client, result)
        });
        let mut authenticated = Vec::new();
        for (client, result) in join_all(attempts).await {
            match result {
                Ok(token) => authenticated.push((client, token)),
                Err(e) => eprintln!(
                    "Warning: Failed to authenticate with operator {}: {}",
                    client.endpoint(),
                    e
                ),
            }
        }
        authenticated
    }

    /// Push v2 (WP6 in `docs/LOW_LATENCY_DECISION.md`): the same guarantees
    /// as the v1 pipeline in fewer round trips.
    ///
    /// 1. One presence request per [`PRESENCE_BATCH`] objects. The operator
    ///    returns a signed proof-of-storage receipt over the stored bytes and
    ///    a fresh client nonce for every object it holds. For objects stored
    ///    by an earlier push this is already the R04 readback: the nonce
    ///    reaches the operator in a later request than the data did.
    /// 2. Objects without a verifying receipt are uploaded with plain PUTs.
    /// 3. Only after every upload completes are fresh readback nonces drawn.
    ///    The lease commit and one batched readback proof for exactly the
    ///    uploaded objects then run concurrently, so the mandatory readback
    ///    (R04) costs no extra round trip: every object ends up proven by an
    ///    operator signature over a nonce sent after its data, as in v1,
    ///    before anything is published. When nothing was uploaded the lease
    ///    runs alone and the presence receipts are the readback.
    /// 4. Bootstrap records and the head in one ordered batch append. The
    ///    response says whether each record is in the log, which is the
    ///    discovery check. A rejected bootstrap record is tolerated, as in
    ///    v1; a rejected head or any absent record fails this operator.
    ///
    /// Warm round trips per operator: 4 + ceil(n/256) + ceil(u/c), where n
    /// is the closure size, u the objects not already held and c the upload
    /// concurrency: challenge (now carrying the identity) and session,
    /// presence, uploads, lease overlapped with the readback, append. One
    /// new object costs 6 and a replay 5, against 6 + 3 * ceil(n/4) + B
    /// for v1.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit protocol bindings matching replicate_and_verify"
    )]
    async fn replicate_to_single_operator_v2(
        client: &OperatorClient,
        token: &str,
        info: &crate::types::OperatorInfo,
        operator_pk: [u8; 32],
        objects: &[([u8; 32], Vec<u8>)],
        closure_digest: &[u8; 32],
        total_bytes: u64,
        term_days: u32,
        locator: &[u8; 32],
        head_record_bytes: &[u8],
        recovery_records: &[Vec<u8>],
        object_concurrency: usize,
    ) -> V2Outcome {
        if recovery_records.len() + 1 > MAX_RECOVERY_BATCH_RECORDS {
            return V2Outcome::Unsupported;
        }

        // 1. Presence proofs.
        let mut to_upload: Vec<usize> = Vec::new();
        for (batch_index, batch) in objects.chunks(PRESENCE_BATCH).enumerate() {
            let nonces: Vec<[u8; 32]> = batch.iter().map(|_| rand::random()).collect();
            let items = batch
                .iter()
                .zip(&nonces)
                .map(|((cid, _), nonce)| PosBatchItem {
                    cid_hex: hex::encode(cid),
                    nonce_hex: hex::encode(nonce),
                })
                .collect();
            let presence = match client.challenge_objects_batch(token, items).await {
                Ok(presence) => presence,
                Err(e) if is_v2_unsupported(&e) => return V2Outcome::Unsupported,
                Err(e) => {
                    eprintln!("Presence check failed on {}: {}", client.endpoint(), e);
                    return V2Outcome::Done(None);
                }
            };
            let receipts: std::collections::HashMap<String, ProofOfStorageReceipt> = presence
                .receipts
                .into_iter()
                .map(|receipt| (receipt.cid_hex.to_ascii_lowercase(), receipt))
                .collect();
            for (offset, ((cid, data), nonce)) in batch.iter().zip(&nonces).enumerate() {
                let expected = crate::compute_pos_proof(cid, nonce, data);
                let proven = receipts
                    .get(&hex::encode(cid))
                    .is_some_and(|receipt| verify_pos_receipt(receipt, info, &expected));
                if !proven {
                    to_upload.push(batch_index * PRESENCE_BATCH + offset);
                }
            }
        }

        // 2. Upload what is not proven. Plain PUTs: the readback proof
        // comes later, over nonces drawn after the data was sent.
        for chunk in to_upload.chunks(object_concurrency.max(1)) {
            let uploads = chunk.iter().map(|&index| {
                let (cid, data) = &objects[index];
                async move {
                    client
                        .put_object(token, cid, data.clone())
                        .await
                        .map_err(|e| {
                            eprintln!(
                                "Upload to {} failed for object {}: {}",
                                client.endpoint(),
                                hex::encode(cid),
                                e
                            );
                        })
                }
            });
            if join_all(uploads).await.iter().any(Result::is_err) {
                return V2Outcome::Done(None);
            }
        }

        // 3. Lease and readback together. The readback nonces are drawn
        // only now, after every upload has completed, so a proof can never
        // be computed from an upload request instead of stored bytes. With
        // nothing uploaded this step is the lease alone: the presence
        // receipts above are the readback for already-held objects.
        let uploaded: Vec<&([u8; 32], Vec<u8>)> =
            to_upload.iter().map(|&index| &objects[index]).collect();
        let readback_nonces: Vec<[u8; 32]> = uploaded.iter().map(|_| rand::random()).collect();
        let readback = async {
            let mut results = Vec::new();
            for (objects_chunk, nonces_chunk) in uploaded
                .chunks(PRESENCE_BATCH)
                .zip(readback_nonces.chunks(PRESENCE_BATCH))
            {
                let items = objects_chunk
                    .iter()
                    .zip(nonces_chunk)
                    .map(|((cid, _), nonce)| PosBatchItem {
                        cid_hex: hex::encode(cid),
                        nonce_hex: hex::encode(nonce),
                    })
                    .collect();
                results.push(client.challenge_objects_batch(token, items).await);
            }
            results
        };
        let (lease, readback) = futures_util::future::join(
            client.commit_lease(token, closure_digest, total_bytes, term_days),
            readback,
        )
        .await;
        let mut readback_receipts: std::collections::HashMap<String, ProofOfStorageReceipt> =
            std::collections::HashMap::new();
        for result in readback {
            match result {
                Ok(response) => {
                    for receipt in response.receipts {
                        readback_receipts.insert(receipt.cid_hex.to_ascii_lowercase(), receipt);
                    }
                }
                Err(e) if is_v2_unsupported(&e) => return V2Outcome::Unsupported,
                Err(e) => {
                    eprintln!("Readback check failed on {}: {}", client.endpoint(), e);
                    return V2Outcome::Done(None);
                }
            }
        }
        for ((cid, data), nonce) in uploaded.iter().zip(&readback_nonces) {
            let expected = crate::compute_pos_proof(cid, nonce, data);
            let proven = readback_receipts
                .get(&hex::encode(cid))
                .is_some_and(|receipt| verify_pos_receipt(receipt, info, &expected));
            if !proven {
                eprintln!(
                    "Readback verification failed on {} for {}",
                    client.endpoint(),
                    hex::encode(cid),
                );
                return V2Outcome::Done(None);
            }
        }
        let receipt = match lease {
            Ok(receipt) => receipt,
            Err(e) => {
                eprintln!("Lease commitment failed on {}: {}", client.endpoint(), e);
                return V2Outcome::Done(None);
            }
        };
        if !verify_lease_receipt(&receipt, info)
            || receipt.operator_id != info.operator_id
            || receipt.closure_digest_hex != hex::encode(closure_digest)
            || receipt.bytes != total_bytes
            || receipt.term_days != term_days
        {
            return V2Outcome::Done(None);
        }

        // 4. Bootstrap records, then the head, in one ordered append.
        let mut batch: Vec<Vec<u8>> = recovery_records.to_vec();
        batch.push(head_record_bytes.to_vec());
        let response = match client.append_recovery_batch(token, locator, batch).await {
            Ok(response) => response,
            Err(e) if is_v2_unsupported(&e) => return V2Outcome::Unsupported,
            Err(e) => {
                eprintln!(
                    "Recovery batch append failed on {}: {}",
                    client.endpoint(),
                    e
                );
                return V2Outcome::Done(None);
            }
        };
        let expected = recovery_records.len() + 1;
        if response.results.len() != expected || response.present.len() != expected {
            eprintln!(
                "Warning: malformed recovery batch response from {}",
                client.endpoint()
            );
            return V2Outcome::Done(None);
        }
        for (index, result) in response.results.iter().enumerate() {
            match (&result.sequence, &result.error) {
                (Some(sequence), _) => warn_if_recovery_log_is_full(client.endpoint(), *sequence),
                (None, error) if index + 1 == expected => {
                    eprintln!(
                        "Failed to append recovery head record on {}: {}",
                        client.endpoint(),
                        error.as_deref().unwrap_or("no reason given")
                    );
                    return V2Outcome::Done(None);
                }
                (None, error) => eprintln!(
                    "Warning: operator {} rejected a bootstrap record ({}); continuing, discovery decides",
                    client.endpoint(),
                    error.as_deref().unwrap_or("no reason given")
                ),
            }
        }
        if !response.present.iter().all(|present| *present) {
            eprintln!(
                "Warning: discovery mismatch on {}: {} of {} records present after the batch",
                client.endpoint(),
                response.present.iter().filter(|present| **present).count(),
                expected
            );
            return V2Outcome::Done(None);
        }

        V2Outcome::Done(Some((operator_pk, receipt)))
    }

    /// Replicates the snapshot closure to one authenticated operator: object upload
    /// with PoS deduplication, lease commitment plus signature verification, mandatory
    /// readback verification, and recovery-log publication with discovery readback.
    /// Returns the operator identity key and verified lease receipt on success, or
    /// `None` when this operator must be skipped from quorum accounting.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit protocol bindings matching replicate_and_verify"
    )]
    async fn replicate_to_single_operator(
        client: &OperatorClient,
        token: &str,
        objects: &[([u8; 32], Vec<u8>)], // (cid, raw_bytes)
        closure_digest: &[u8; 32],
        total_bytes: u64,
        term_days: u32,
        locator: &[u8; 32],
        head_record_bytes: &[u8],
        recovery_records: &[Vec<u8>],
        object_concurrency: usize,
    ) -> Option<([u8; 32], LeaseReceipt)> {
        // Fetch + pin the operator identity first: the dedup challenge
        // below must verify the signed receipt, not just compare a
        // proof hash anyone who read the object could compute. A push-v2
        // operator already delivered it, verified, with the challenge.
        let Ok(info) = client.session_or_fetched_info().await else {
            return None;
        };
        let operator_pk = decode_operator_pk(&info)?;

        if info.has_feature(FEATURE_PUSH_V2) && push_v2_enabled() {
            match Self::replicate_to_single_operator_v2(
                client,
                token,
                &info,
                operator_pk,
                objects,
                closure_digest,
                total_bytes,
                term_days,
                locator,
                head_record_bytes,
                recovery_records,
                object_concurrency,
            )
            .await
            {
                V2Outcome::Done(outcome) => return outcome,
                // Every v2 step is idempotent, so the v1 pipeline below can
                // safely start over on this operator.
                V2Outcome::Unsupported => {}
            }
        }

        // 1. Upload all objects (with bandwidth-conserving deduplication via PoS challenge)
        for chunk in objects.chunks(object_concurrency.max(1)) {
            let uploads = chunk.iter().map(|(cid, data)| {
                let info = info.clone();
                async move {
                    let mut challenge_nonce = [0u8; 32];
                    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut challenge_nonce);
                    let expected_proof = crate::compute_pos_proof(cid, &challenge_nonce, data);

                    let already_present = match client
                        .challenge_object_pos(token, cid, &challenge_nonce)
                        .await
                    {
                        Ok(receipt) => verify_pos_receipt(&receipt, &info, &expected_proof),
                        Err(_) => false,
                    };
                    if already_present {
                        return Ok(());
                    }
                    client
                        .put_object(token, cid, data.clone())
                        .await
                        .map_err(|error| {
                            eprintln!(
                                "Upload to {} failed for object {}: {}",
                                client.endpoint(),
                                hex::encode(cid),
                                error
                            );
                        })
                }
            });
            if join_all(uploads).await.iter().any(|result| result.is_err()) {
                return None;
            }
        }

        // 2. Commit lease
        let receipt = match client
            .commit_lease(token, closure_digest, total_bytes, term_days)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Lease commitment failed on {}: {}", client.endpoint(), e);
                return None;
            }
        };

        // Cryptographically verify operator lease signature (identity
        // was fetched and pinned before the upload phase above).
        if !verify_lease_receipt(&receipt, &info)
            || receipt.operator_id != info.operator_id
            || receipt.closure_digest_hex != hex::encode(closure_digest)
            || receipt.bytes != total_bytes
            || receipt.term_days != term_days
        {
            return None;
        }

        // 3. Mandatory Readback Verification (R04) via Bandwidth-Optimized Proof-of-Storage
        for chunk in objects.chunks(object_concurrency.max(1)) {
            let verifications = chunk.iter().map(|(cid, data)| {
                let info = info.clone();
                async move {
                    let mut nonce = [0u8; 32];
                    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
                    let expected_proof = crate::compute_pos_proof(cid, &nonce, data);

                    let verified = match client.challenge_object_pos(token, cid, &nonce).await {
                        Ok(receipt) => verify_pos_receipt(&receipt, &info, &expected_proof),
                        Err(_) => {
                            // Transparent fallback to full object readback for older operator versions
                            match client.get_object(token, cid).await {
                                Ok(bytes) => ciphervault_format::compute_digest(&bytes) == *cid,
                                Err(_) => false,
                            }
                        }
                    };
                    if !verified {
                        eprintln!(
                            "Readback verification failed on {} for {}",
                            client.endpoint(),
                            hex::encode(cid),
                        );
                    }
                    verified
                }
            });
            if join_all(verifications)
                .await
                .iter()
                .any(|verified| !verified)
            {
                return None;
            }
        }

        // Publish recovery records before the head, and verify discovery readback.
        // A prior interrupted push may have left a partial log (for example a
        // genesis record whose device certificate never landed because quorum
        // early-exit cancelled this operator in flight). The operator then
        // rejects already-registered records with 400 while still accepting
        // the missing suffix, so a rejection must not abort the pipeline: skip
        // the record and let the discovery readback below decide. A rejection
        // proves the operator is alive; transport errors still fail fast.
        for record in recovery_records {
            match client
                .append_recovery_record(token, locator, record.clone())
                .await
            {
                Ok(sequence) => warn_if_recovery_log_is_full(client.endpoint(), sequence),
                Err(e) => {
                    if matches!(e, StorageError::ServerError { .. }) {
                        eprintln!(
                            "Warning: operator {} rejected a bootstrap record ({}); continuing, discovery readback will decide",
                            client.endpoint(),
                            e
                        );
                        continue;
                    }
                    return None;
                }
            }
        }
        // 4. Append head record to recovery log
        match client
            .append_recovery_record(token, locator, head_record_bytes.to_vec())
            .await
        {
            Ok(sequence) => warn_if_recovery_log_is_full(client.endpoint(), sequence),
            Err(e) => {
                eprintln!(
                    "Failed to append recovery head record on {}: {}",
                    client.endpoint(),
                    e
                );
                return None;
            }
        }

        let discovered = match client.get_recovery_records(locator).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!(
                    "Warning: discovery readback failed on {}: {}",
                    client.endpoint(),
                    e
                );
                return None;
            }
        };
        if !discovered.iter().any(|r| r == head_record_bytes)
            || !recovery_records.iter().all(|r| discovered.contains(r))
        {
            eprintln!(
                "Warning: discovery mismatch on {}: log holds {} records, {} bootstrap plus head required",
                client.endpoint(),
                discovered.len(),
                recovery_records.len()
            );
            return None;
        }

        Some((operator_pk, receipt))
    }

    /// Replicates a complete snapshot closure across operators with full readback verification.
    /// Per-operator pipelines run concurrently; receipts are sorted by operator ID so
    /// concurrent completion order never leaks into the result.
    /// Returns the verified lease receipts.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit protocol bindings in the existing public API"
    )]
    pub async fn replicate_and_verify(
        &self,
        vault_id: &[u8; 32],
        signing_key: &SigningKey,
        objects: &[([u8; 32], Vec<u8>)], // (cid, raw_bytes)
        closure_digest: &[u8; 32],
        total_bytes: u64,
        term_days: u32,
        locator: &[u8; 32],
        head_record_bytes: &[u8],
        recovery_records: &[Vec<u8>],
        required_replicas: usize,
    ) -> Result<Vec<LeaseReceipt>, StorageError> {
        Ok(self
            .replicate_and_verify_inner(
                vault_id,
                signing_key,
                objects,
                closure_digest,
                total_bytes,
                term_days,
                locator,
                head_record_bytes,
                recovery_records,
                required_replicas,
            )
            .await?
            .into_iter()
            .map(|(_, receipt)| receipt)
            .collect())
    }

    /// Same pipeline as [`Self::replicate_and_verify`], but each verified
    /// receipt is paired with the endpoint that issued it so callers can
    /// file per-operator records (e.g. the CLI lease receipt log) without
    /// guessing which receipt came from where.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit protocol bindings matching replicate_and_verify"
    )]
    pub async fn replicate_and_verify_with_endpoints(
        &self,
        vault_id: &[u8; 32],
        signing_key: &SigningKey,
        objects: &[([u8; 32], Vec<u8>)], // (cid, raw_bytes)
        closure_digest: &[u8; 32],
        total_bytes: u64,
        term_days: u32,
        locator: &[u8; 32],
        head_record_bytes: &[u8],
        recovery_records: &[Vec<u8>],
        required_replicas: usize,
    ) -> Result<Vec<(String, LeaseReceipt)>, StorageError> {
        self.replicate_and_verify_inner(
            vault_id,
            signing_key,
            objects,
            closure_digest,
            total_bytes,
            term_days,
            locator,
            head_record_bytes,
            recovery_records,
            required_replicas,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit protocol bindings in the existing public API"
    )]
    async fn replicate_and_verify_inner(
        &self,
        vault_id: &[u8; 32],
        signing_key: &SigningKey,
        objects: &[([u8; 32], Vec<u8>)], // (cid, raw_bytes)
        closure_digest: &[u8; 32],
        total_bytes: u64,
        term_days: u32,
        locator: &[u8; 32],
        head_record_bytes: &[u8],
        recovery_records: &[Vec<u8>],
        required_replicas: usize,
    ) -> Result<Vec<(String, LeaseReceipt)>, StorageError> {
        let sessions = self.authenticate_all(vault_id, signing_key).await;
        if sessions.len() < required_replicas {
            return Err(StorageError::QuorumDeficit {
                required: required_replicas,
                successful: sessions.len(),
            });
        }

        // Replicate to every authenticated operator concurrently. Each operator's
        // pipeline (upload, lease, readback, recovery log) is independent, so quorum
        // latency becomes the slowest operator instead of the sum of all operators.
        // Completion order also drives quorum-aware early exit: once the remaining
        // operators cannot possibly reach quorum, stragglers are abandoned.
        let object_concurrency = self.object_concurrency.load(Ordering::Relaxed);
        let attempts = sessions.iter().map(|(client, token)| {
            let endpoint = client.endpoint().to_string();
            let pipeline = Self::replicate_to_single_operator(
                client,
                token,
                objects,
                closure_digest,
                total_bytes,
                term_days,
                locator,
                head_record_bytes,
                recovery_records,
                object_concurrency,
            );
            async move {
                pipeline
                    .await
                    .map(|(operator_pk, receipt)| (operator_pk, endpoint, receipt))
            }
        });

        let mut pending: FuturesUnordered<_> = attempts.collect();
        let mut verified_receipts: Vec<(String, LeaseReceipt)> = Vec::new();
        let mut verified_keys = std::collections::HashSet::new();
        while let Some(outcome) = pending.next().await {
            if let Some((operator_pk, endpoint, receipt)) = outcome {
                if verified_keys.insert(operator_pk) {
                    verified_receipts.push((endpoint, receipt));
                }
            }
            if verified_receipts.len() + pending.len() < required_replicas {
                break;
            }
        }
        // Concurrent tasks complete in nondeterministic order; restore a stable
        // receipt ordering so callers never observe completion order.
        verified_receipts.sort_by(|a, b| a.1.operator_id.cmp(&b.1.operator_id));

        if verified_receipts.len() < required_replicas {
            return Err(StorageError::QuorumDeficit {
                required: required_replicas,
                successful: verified_receipts.len(),
            });
        }

        // A declared topology also demands placement: replicas on the
        // client's own host never count, and one failure domain counts once.
        // Undeclared topologies keep the historical count above unchanged.
        if self.topology.is_explicit() {
            let independent = self.topology.independent_replicas(
                verified_receipts
                    .iter()
                    .map(|(endpoint, _)| endpoint.as_str()),
            );
            if independent < required_replicas {
                return Err(StorageError::PlacementDeficit {
                    required: required_replicas,
                    verified: verified_receipts.len(),
                    independent,
                });
            }
        }

        Ok(verified_receipts)
    }

    /// Quorum-first acknowledgement (WP5 in `docs/LOW_LATENCY_DECISION.md`).
    ///
    /// Runs every operator's whole pipeline, authentication included,
    /// independently, and returns as soon as `required_replicas` verified,
    /// read-back receipts sit in distinct off-host failure domains of the
    /// declared topology. A slow far operator therefore never delays the
    /// acknowledgement once nearer independent replicas hold the closure.
    ///
    /// Operators that have not finished by then come back in
    /// [`DurableReplication::pending`], and their in-flight requests are
    /// dropped. Re-running the pipeline against them later is safe: objects
    /// pass the proof-of-storage dedup, recovery appends of identical bytes
    /// are no-ops on the operator, and only an extra lease is written.
    ///
    /// The placement rule never weakens: when nearby domains fail the call
    /// keeps waiting for farther ones, and it fails as soon as the operators
    /// still running cannot reach `required_replicas` domains. Without a
    /// declared topology it refuses to run
    /// ([`StorageError::QuorumAckNeedsTopology`]): independence is undefined.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit protocol bindings matching replicate_and_verify"
    )]
    pub async fn replicate_until_durable(
        &self,
        vault_id: &[u8; 32],
        signing_key: &SigningKey,
        objects: &[([u8; 32], Vec<u8>)], // (cid, raw_bytes)
        closure_digest: &[u8; 32],
        total_bytes: u64,
        term_days: u32,
        locator: &[u8; 32],
        head_record_bytes: &[u8],
        recovery_records: &[Vec<u8>],
        required_replicas: usize,
    ) -> Result<DurableReplication, StorageError> {
        if !self.topology.is_explicit() {
            return Err(StorageError::QuorumAckNeedsTopology);
        }
        let all_endpoints = self.endpoints();
        let reachable = self
            .topology
            .independent_replicas(all_endpoints.iter().map(String::as_str));
        if reachable < required_replicas {
            return Err(StorageError::PlacementDeficit {
                required: required_replicas,
                verified: 0,
                independent: reachable,
            });
        }

        let object_concurrency = self.object_concurrency.load(Ordering::Relaxed);
        let attempts = self.clients.iter().map(|client| async move {
            let outcome = match client.authenticate(vault_id, signing_key).await {
                Ok(token) => {
                    Self::replicate_to_single_operator(
                        client,
                        &token,
                        objects,
                        closure_digest,
                        total_bytes,
                        term_days,
                        locator,
                        head_record_bytes,
                        recovery_records,
                        object_concurrency,
                    )
                    .await
                }
                Err(e) => {
                    eprintln!(
                        "Warning: Failed to authenticate with operator {}: {}",
                        client.endpoint(),
                        e
                    );
                    None
                }
            };
            (client.endpoint().to_string(), outcome)
        });

        let mut in_flight: FuturesUnordered<_> = attempts.collect();
        let mut running: HashSet<String> = all_endpoints.iter().cloned().collect();
        let mut receipts: Vec<(String, LeaseReceipt)> = Vec::new();
        let mut verified_keys = HashSet::new();
        let mut independent = 0;
        while let Some((endpoint, outcome)) = in_flight.next().await {
            running.remove(&endpoint);
            if let Some((operator_pk, receipt)) = outcome {
                if verified_keys.insert(operator_pk) {
                    receipts.push((endpoint, receipt));
                }
            }
            let verified: Vec<&str> = receipts.iter().map(|(e, _)| e.as_str()).collect();
            independent = self.topology.independent_replicas(verified.iter().copied());
            if independent >= required_replicas {
                break;
            }
            let reachable = self.topology.independent_replicas(
                verified
                    .iter()
                    .copied()
                    .chain(running.iter().map(String::as_str)),
            );
            if reachable < required_replicas {
                break;
            }
        }
        // Dropping the stream cancels every pipeline still running.
        drop(in_flight);
        receipts.sort_by(|a, b| a.1.operator_id.cmp(&b.1.operator_id));

        if independent < required_replicas {
            return Err(if receipts.len() < required_replicas {
                StorageError::QuorumDeficit {
                    required: required_replicas,
                    successful: receipts.len(),
                }
            } else {
                StorageError::PlacementDeficit {
                    required: required_replicas,
                    verified: receipts.len(),
                    independent,
                }
            });
        }

        let verified: HashSet<&str> = receipts.iter().map(|(e, _)| e.as_str()).collect();
        let pending = all_endpoints
            .iter()
            .filter(|endpoint| !verified.contains(endpoint.as_str()))
            .cloned()
            .collect();
        Ok(DurableReplication {
            receipts,
            independent,
            pending,
        })
    }

    /// Queries all surviving operators for recovery records (candidate heads and envelopes).
    pub async fn query_recovery_records(&self, locator: &[u8; 32]) -> Vec<Vec<u8>> {
        let queries = self
            .clients
            .iter()
            .cloned()
            .map(|client| async move { client.get_recovery_records(locator).await });
        let mut all_records = Vec::new();
        for records in join_all(queries).await.into_iter().flatten() {
            for record in records {
                if !all_records.contains(&record) {
                    all_records.push(record);
                }
            }
        }
        all_records
    }

    /// Fetches an object by CID from any available operator in the pool.
    ///
    /// Nearby tiers (local, LAN, regional; see [`OperatorTopology`]) are
    /// tried first, then the full fleet. Writes still replicate across every
    /// configured operator; this preference only changes which copy
    /// satisfies a read, and every copy is digest-checked against its CID.
    pub async fn fetch_object_from_any(&self, cid: &[u8; 32]) -> Result<Vec<u8>, StorageError> {
        let local_clients: Vec<OperatorClient> = self
            .clients
            .iter()
            .filter(|client| self.topology.is_read_preferred(client.endpoint()))
            .cloned()
            .collect();
        if !local_clients.is_empty() {
            if let Ok(Some(bytes)) = tokio::time::timeout(
                std::time::Duration::from_millis(250),
                Self::first_verified_object(local_clients, cid),
            )
            .await
            {
                return Ok(bytes);
            }
        }
        let clients = self.clients.to_vec();
        if let Some(bytes) = Self::first_verified_object(clients, cid).await {
            return Ok(bytes);
        }
        Err(StorageError::OperatorUnreachable {
            endpoint: "all".into(),
            details: format!(
                "Object {} not found on any surviving operator",
                hex::encode(cid)
            ),
        })
    }

    /// Fetches every object in `cids` with at most `concurrency` reads in
    /// flight, so N objects cost ⌈N/concurrency⌉ round trips instead of N.
    ///
    /// Each object goes through [`Self::fetch_object_from_any`], so the
    /// nearby-tier preference and the per-copy digest check are unchanged.
    /// The result holds one `(cid, bytes)` per distinct CID, in the order
    /// each CID first appears in `cids`, whatever order the reads finish in.
    ///
    /// All or nothing: the first CID that no operator can serve with a
    /// matching digest fails the whole call, and reads still in flight are
    /// dropped. `concurrency` is clamped to 1..=[`MAX_OBJECT_CONCURRENCY`];
    /// callers normally pass [`DEFAULT_FETCH_CONCURRENCY`].
    pub async fn fetch_objects_from_any(
        &self,
        cids: &[[u8; 32]],
        concurrency: usize,
    ) -> Result<Vec<([u8; 32], Vec<u8>)>, StorageError> {
        let cids = distinct_in_order(cids);
        let mut fetched = Vec::with_capacity(cids.len());
        let mut failure = None;
        self.fetch_bounded(&cids, concurrency, |index, outcome| match outcome {
            Ok(bytes) => {
                fetched.push((index, bytes));
                ControlFlow::Continue(())
            }
            Err(error) => {
                failure = Some(error);
                ControlFlow::Break(())
            }
        })
        .await;
        if let Some(error) = failure {
            return Err(error);
        }
        fetched.sort_unstable_by_key(|(index, _)| *index);
        Ok(fetched
            .into_iter()
            .map(|(index, bytes)| (cids[index], bytes))
            .collect())
    }

    /// Like [`Self::fetch_objects_from_any`], but a failed CID does not stop
    /// the others: every distinct CID gets its own outcome, in first-seen
    /// order. For callers that tolerate misses, such as `run` counting the
    /// chunks it still lacks.
    pub async fn fetch_each_object_from_any(
        &self,
        cids: &[[u8; 32]],
        concurrency: usize,
    ) -> Vec<([u8; 32], Result<Vec<u8>, StorageError>)> {
        let cids = distinct_in_order(cids);
        let mut outcomes = Vec::with_capacity(cids.len());
        self.fetch_bounded(&cids, concurrency, |index, outcome| {
            outcomes.push((index, outcome));
            ControlFlow::Continue(())
        })
        .await;
        outcomes.sort_unstable_by_key(|(index, _)| *index);
        outcomes
            .into_iter()
            .map(|(index, outcome)| (cids[index], outcome))
            .collect()
    }

    /// Runs [`Self::fetch_object_from_any`] for each CID with at most
    /// `concurrency` reads in flight, handing `(index into cids, outcome)` to
    /// `on_outcome` as reads finish. Stops when `on_outcome` breaks,
    /// dropping the reads still in flight.
    async fn fetch_bounded(
        &self,
        cids: &[[u8; 32]],
        concurrency: usize,
        mut on_outcome: impl FnMut(usize, Result<Vec<u8>, StorageError>) -> ControlFlow<()>,
    ) {
        let limit = concurrency.clamp(1, MAX_OBJECT_CONCURRENCY);
        let mut queued = cids.iter().enumerate();
        let mut in_flight = FuturesUnordered::new();
        loop {
            while in_flight.len() < limit {
                let Some((index, cid)) = queued.next() else {
                    break;
                };
                in_flight.push(async move { (index, self.fetch_object_from_any(cid).await) });
            }
            let Some((index, outcome)) = in_flight.next().await else {
                return;
            };
            if on_outcome(index, outcome).is_break() {
                return;
            }
        }
    }

    async fn first_verified_object(
        clients: Vec<OperatorClient>,
        cid: &[u8; 32],
    ) -> Option<Vec<u8>> {
        let queries = clients.into_iter().map(|client| async move {
            // For public recovery fetch or with open access.
            client.get_object("recovery_anonymous", cid).await
        });
        let mut pending: FuturesUnordered<_> = queries.collect();
        while let Some(result) = pending.next().await {
            if let Ok(bytes) = result {
                if ciphervault_format::compute_digest(&bytes) == *cid {
                    return Some(bytes);
                }
            }
        }
        None
    }
}

/// Keeps one HTTP connection pool alive across short-lived
/// [`MultiOperatorPool`]s, for a resident process such as the watcher agent.
///
/// [`MultiOperatorPool::new`] builds new HTTP clients, so every sync pays a
/// new TCP+TLS handshake (2 round trips plus DNS) to every operator.
/// [`Self::pool`] instead returns a fresh pool, with fresh per-sync client
/// state, over one cached `reqwest::Client`: a sync that starts within the
/// 90 s idle timeout of the previous one reuses its connections. The cached
/// client is replaced whenever the operator list or
/// `CIPHERVAULT_OPERATOR_PINS` changes, so a changed identity configuration
/// never rides on an old connection.
///
/// Use it from one Tokio runtime: a connection belongs to the runtime that
/// opened it.
#[derive(Default)]
pub struct OperatorConnectionCache {
    slot: std::sync::Mutex<Option<CachedHttp>>,
}

struct CachedHttp {
    endpoints: Vec<String>,
    pins: Option<String>,
    http: reqwest::Client,
}

impl OperatorConnectionCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a new pool for `endpoints` (as [`MultiOperatorPool::new`]
    /// would build it) over the cached connection pool, and whether that
    /// connection pool was carried over from an earlier call (`false` the
    /// first time and after the operator list or pins changed).
    pub fn pool(&self, endpoints: Vec<String>) -> (MultiOperatorPool, bool) {
        self.pool_with_pins(endpoints, std::env::var("CIPHERVAULT_OPERATOR_PINS").ok())
    }

    /// [`Self::pool`] with the pin configuration passed in, so the cache key
    /// and the pool are built from the same read of the environment.
    fn pool_with_pins(
        &self,
        endpoints: Vec<String>,
        pins: Option<String>,
    ) -> (MultiOperatorPool, bool) {
        let endpoints = normalize_endpoints(endpoints);
        let (http, reused) = {
            let mut slot = self
                .slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match slot.as_ref() {
                Some(cached) if cached.endpoints == endpoints && cached.pins == pins => {
                    (cached.http.clone(), true)
                }
                _ => {
                    let http = OperatorClient::default_http_client();
                    *slot = Some(CachedHttp {
                        endpoints: endpoints.clone(),
                        pins: pins.clone(),
                        http: http.clone(),
                    });
                    (http, false)
                }
            }
        };
        let pool = MultiOperatorPool::build(endpoints, pins.as_deref(), |endpoint| {
            OperatorClient::with_http_client(endpoint, http.clone())
        });
        (pool, reused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ProofOfStorageReceipt;

    fn operator_info(
        ed: &ed25519_dalek::SigningKey,
        hybrid_pk_hex: String,
    ) -> crate::types::OperatorInfo {
        crate::types::OperatorInfo {
            operator_id: "op-alpha".into(),
            operator_signing_pk_hex: hex::encode(ed.verifying_key().to_bytes()),
            supported_version: 1,
            retention_terms: "test".into(),
            identity_signature_hex: String::new(),
            identity_expires_at_utc: 1,
            binary_version: String::new(),
            build_sha: String::new(),
            operator_hybrid_signing_pk_hex: hybrid_pk_hex,
            operator_hybrid_key_signature_hex: String::new(),
            receipt_suite: String::new(),
            features: Vec::new(),
        }
    }

    #[test]
    fn receipt_verification_selects_the_key_from_the_tag() {
        let ed = ciphervault_crypto::generate_signing_key();
        let hybrid = ciphervault_crypto::pq::HybridSigningKey::from_seeds([0x71; 32], [0x72; 32]);
        let info = operator_info(&ed, hex::encode(hybrid.to_verifying_bytes()));

        let mut lease = LeaseReceipt {
            lease_id: "lease-1".into(),
            operator_id: "op-alpha".into(),
            closure_digest_hex: "aa".repeat(32),
            term_days: 30,
            bytes: 1024,
            issued_at_utc: 1,
            expires_at_utc: 2,
            signature_hex: String::new(),
        };
        lease.sign_legacy(&ed);
        assert!(!lease.signature_hex.starts_with("cvpq1:"));
        assert!(verify_lease_receipt(&lease, &info));
        lease.sign_hybrid(&hybrid).unwrap();
        assert!(verify_lease_receipt(&lease, &info));

        let cid = [0x42u8; 32];
        let nonce = [0x77u8; 32];
        let data = b"chunk-bytes";
        let proof = crate::compute_pos_proof(&cid, &nonce, data);
        let mut receipt = ProofOfStorageReceipt {
            operator_id: "op-alpha".into(),
            cid_hex: hex::encode(cid),
            nonce_hex: hex::encode(nonce),
            proof_hex: hex::encode(proof),
            signature_hex: String::new(),
            size_bytes: data.len() as u64,
        };
        receipt.sign_legacy(&ed);
        assert!(!receipt.signature_hex.starts_with("cvpq1:"));
        assert!(verify_pos_receipt(&receipt, &info, &proof));
        receipt.sign_hybrid(&hybrid).unwrap();
        assert!(verify_pos_receipt(&receipt, &info, &proof));
        receipt.size_bytes += 1;
        assert!(!verify_pos_receipt(&receipt, &info, &proof));
    }

    type RequestLog = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

    /// Keep-alive HTTP/1.1 stub: counts accepted TCP connections, logs each
    /// request head and answers `{}`. That is not a valid identity, so
    /// `get_info` fails, but only after reading the whole body, which hands
    /// the connection back to the client's pool for the next request.
    async fn counting_operator() -> (String, std::sync::Arc<AtomicUsize>, RequestLog) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let requests = RequestLog::default();
        let (count, log) = (connections.clone(), requests.clone());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        while let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head: Vec<u8> = buffer.drain(..end + 4).collect();
                            log.lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(&head).into_owned());
                            let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
                            if socket.write_all(response).await.is_err() {
                                return;
                            }
                        }
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                        }
                    }
                });
            }
        });
        (endpoint, connections, requests)
    }

    /// Lets the client return a finished connection to its idle pool before
    /// the next request checks one out.
    async fn settle() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn connection_cache_reuses_connections_across_pools_but_not_client_state() {
        let (endpoint, connections, _) = counting_operator().await;

        // A new pool per sync (the watcher before WP4) reconnects every time.
        for expected in 1..=2 {
            let pool = MultiOperatorPool::build(vec![endpoint.clone()], None, OperatorClient::new);
            let _ = pool.clients()[0].get_info().await;
            settle().await;
            assert_eq!(connections.load(Ordering::SeqCst), expected);
        }

        let cache = OperatorConnectionCache::new();
        let (first, reused) = cache.pool_with_pins(vec![format!("{endpoint}/")], None);
        assert!(!reused);
        first.set_trace_id(&OperatorClient::new_trace_id());
        first.set_account_identity("acct-1", &"ab".repeat(32));
        let _ = first.clients()[0].get_info().await;
        settle().await;
        assert_eq!(connections.load(Ordering::SeqCst), 3);

        // The next sync gets fresh client state over the same connection.
        let (second, reused) = cache.pool_with_pins(vec![endpoint.clone()], None);
        assert!(reused);
        assert_eq!(second.endpoints(), vec![endpoint.clone()]);
        assert_eq!(second.clients()[0].trace_id(), None);
        assert!(second.clients()[0].account_identity().is_none());
        let _ = second.clients()[0].get_info().await;
        settle().await;
        assert_eq!(connections.load(Ordering::SeqCst), 3);

        // A pin change replaces the connection pool, and the pin applies.
        let pins = format!("{endpoint}={}", "11".repeat(32));
        let (pinned, reused) = cache.pool_with_pins(vec![endpoint.clone()], Some(pins.clone()));
        assert!(!reused);
        let _ = pinned.clients()[0].get_info().await;
        settle().await;
        assert_eq!(connections.load(Ordering::SeqCst), 4);
        let (_, reused) = cache.pool_with_pins(vec![endpoint.clone()], Some(pins.clone()));
        assert!(reused);

        // So does a change of the operator list.
        let (_, reused) = cache.pool_with_pins(
            vec![endpoint.clone(), "http://127.0.0.1:9".into()],
            Some(pins),
        );
        assert!(!reused);
    }

    #[tokio::test]
    async fn preconnect_sends_one_anonymous_info_request_and_warms_the_pool() {
        let (endpoint, connections, requests) = counting_operator().await;
        let http = OperatorClient::default_http_client();
        let pool = MultiOperatorPool::build(vec![endpoint.clone()], None, |endpoint| {
            OperatorClient::with_http_client(endpoint, http.clone())
        });
        pool.set_trace_id(&OperatorClient::new_trace_id());
        pool.set_account_identity("acct-1", &"ab".repeat(32));

        // `{}` is no identity, so no operator counts as answered.
        assert_eq!(tokio::spawn(pool.preconnect()).await.unwrap(), 0);
        settle().await;
        {
            let requests = requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            let head = requests[0].to_ascii_lowercase();
            assert!(head.starts_with("get /v1/info http/1.1\r\n"), "{head}");
            assert!(!head.contains("x-ciphervault-"), "{head}");
            assert!(!head.contains("authorization"), "{head}");
        }

        // The pool's next request rides the warmed connection.
        let _ = pool.clients()[0].get_info().await;
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // A client whose pin configuration was rejected sends nothing.
        let rejected = MultiOperatorPool::build(
            vec![endpoint.clone()],
            Some("http://elsewhere.invalid=00"),
            OperatorClient::new,
        );
        assert_eq!(rejected.preconnect().await, 0);
        assert_eq!(requests.lock().unwrap().len(), 2);
    }

    #[test]
    fn batch_fetch_order_is_first_appearance_without_duplicates() {
        let (a, b, c) = ([3u8; 32], [1u8; 32], [2u8; 32]);
        assert_eq!(distinct_in_order(&[a, b, a, c, b]), vec![a, b, c]);
        assert!(distinct_in_order(&[]).is_empty());
    }
}
