// Copyright (c) 2026 CipherVault
// SPDX-License-Identifier: Apache-2.0

//! # Loopback latency of the local operator tier (measurement, opt-in)
//!
//! Real operators (the production [`create_router`], real signing, real
//! on-disk state in the OS temp dir) on 127.0.0.1, driven by the real
//! `OperatorClient`/`MultiOperatorPool` over HTTP. This is the floor a
//! local operator can reach on this machine: no WAN, no TLS (loopback is
//! plain HTTP), no proxy. It is a measurement, not a gate, so it is ignored
//! by default:
//!
//! ```text
//! cargo test --locked -p ciphervault-operator --test loopback_latency -- --ignored --nocapture
//! ```
//!
//! Operators run in the explicit legacy security mode used by the transport
//! conformance suite (no enrollment lookups), so production strict-auth
//! handlers will be slightly slower than these numbers.
//!
//! [`create_router`]: ciphervault_operator::create_router

use std::sync::Arc;
use std::time::{Duration, Instant};

use ciphervault_crypto::generate_signing_key;
use ciphervault_format::{
    compute_digest, to_canonical_cbor, DeviceCertificate, GenesisRecord, HeadRecord,
    PROTOCOL_VERSION,
};
use ciphervault_operator::{create_router, OperatorState};
use ciphervault_storage::{MultiOperatorPool, OperatorClient, OperatorConnectionCache};
use ed25519_dalek::SigningKey;

const INFO_WARM_SAMPLES: usize = 200;
const INFO_COLD_SAMPLES: usize = 50;
const PUSH_SAMPLES: usize = 30;

struct Operator {
    endpoint: String,
    task: tokio::task::JoinHandle<()>,
    dir: std::path::PathBuf,
}

impl Drop for Operator {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn spawn_operator(index: usize) -> Operator {
    let dir = std::env::temp_dir().join(format!(
        "ciphervault-loopback-latency-{}-{index}",
        std::process::id()
    ));
    let state = Arc::new(OperatorState::new_with_security(
        format!("loopback-{index}"),
        dir.clone(),
        generate_signing_key(),
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener binds");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = create_router(state);
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("operator serves");
    });
    let probe = OperatorClient::new(endpoint.clone());
    for _ in 0..100 {
        if probe.get_info().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    probe.get_info().await.expect("operator ready");
    Operator {
        endpoint,
        task,
        dir,
    }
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

fn cert_bytes(
    vault_id: &[u8; 32],
    recovery_key: &SigningKey,
    device_key: &SigningKey,
    certificate_id: u8,
) -> Vec<u8> {
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        certificate_id: vec![certificate_id; 32],
        device_signing_pk: device_key.verifying_key().as_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1001,
        signature: Vec::new(),
    };
    cert.sign(recovery_key).expect("cert signs");
    to_canonical_cbor(&cert).expect("cert encodes")
}

fn head_bytes(vault_id: &[u8; 32], device_key: &SigningKey, counter: u64) -> Vec<u8> {
    let mut snapshot_id = [0xAAu8; 32];
    snapshot_id[..8].copy_from_slice(&counter.to_be_bytes());
    let mut head = HeadRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        snapshot_id: snapshot_id.to_vec(),
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![0xBBu8; 32],
        device_id: vec![0xCCu8; 32],
        device_counter: counter,
        authority_generation: None,
        signature: Vec::new(),
    };
    head.sign(device_key).expect("head signs");
    to_canonical_cbor(&head).expect("head encodes")
}

async fn push_once(pool: &MultiOperatorPool, replicas: usize) -> Duration {
    let vault_id: [u8; 32] = rand::random();
    let recovery_key = generate_signing_key();
    // Opaque fixture bytes the size of a small encrypted chunk.
    let bytes: Vec<u8> = (0..4096).map(|_| rand::random::<u8>()).collect();
    let cid = compute_digest(&bytes);
    let closure: [u8; 32] = rand::random();
    let locator: [u8; 32] = rand::random();
    let genesis = genesis_bytes(&vault_id, &recovery_key);
    let started = Instant::now();
    pool.replicate_and_verify(
        &vault_id,
        &recovery_key,
        &[(cid, bytes.clone())],
        &closure,
        bytes.len() as u64,
        30,
        &locator,
        &genesis,
        std::slice::from_ref(&genesis),
        replicas,
    )
    .await
    .expect("loopback push replicates");
    started.elapsed()
}

fn summary(label: &str, samples: &mut [Duration]) -> String {
    samples.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let pct = |p: f64| {
        let k = (samples.len() - 1) as f64 * p;
        let lo = k.floor() as usize;
        let hi = (lo + 1).min(samples.len() - 1);
        ms(samples[lo]) + (ms(samples[hi]) - ms(samples[lo])) * (k - lo as f64)
    };
    format!(
        "{{\"case\":\"{label}\",\"n\":{},\"p50_ms\":{:.3},\"p95_ms\":{:.3},\"p99_ms\":{:.3},\"min_ms\":{:.3},\"max_ms\":{:.3}}}",
        samples.len(),
        pct(0.50),
        pct(0.95),
        pct(0.99),
        ms(samples[0]),
        ms(samples[samples.len() - 1]),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "latency measurement; run explicitly with --ignored --nocapture"]
async fn loopback_operator_latency() {
    // Measurement hygiene: no rate limiters (the anonymous recovery-read tier
    // allows 60/min, below one discovery readback per push at this pace), no
    // pins or topology from the developer shell.
    std::env::set_var("CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN", "0");
    std::env::set_var("CIPHERVAULT_RECOVERY_READ_LIMIT_PER_MIN", "0");
    for name in [
        "CIPHERVAULT_OPERATOR_PINS",
        "CIPHERVAULT_OPERATOR_REGIONS",
        "CIPHERVAULT_OPERATOR_STRICT_AUTH",
        "CIPHERVAULT_OPERATOR_REQUIRE_ENROLLMENT",
    ] {
        std::env::remove_var(name);
    }

    let operators = vec![
        spawn_operator(1).await,
        spawn_operator(2).await,
        spawn_operator(3).await,
    ];
    let endpoints: Vec<String> = operators.iter().map(|op| op.endpoint.clone()).collect();
    let info_url = format!("{}/v1/info", endpoints[0]);

    // /v1/info over one reused connection.
    let http = reqwest::Client::builder()
        .pool_idle_timeout(Duration::from_secs(90))
        .build()
        .unwrap();
    http.get(&info_url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut warm = Vec::with_capacity(INFO_WARM_SAMPLES);
    for _ in 0..INFO_WARM_SAMPLES {
        let started = Instant::now();
        let body = http
            .get(&info_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        warm.push(started.elapsed());
        assert!(!body.is_empty());
    }
    println!("{}", summary("info_warm_reused_connection", &mut warm));

    // /v1/info with a new client (new TCP connection) every request.
    let mut cold = Vec::with_capacity(INFO_COLD_SAMPLES);
    for _ in 0..INFO_COLD_SAMPLES {
        let client = reqwest::Client::new();
        let started = Instant::now();
        let body = client
            .get(&info_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        cold.push(started.elapsed());
        assert!(!body.is_empty());
    }
    println!("{}", summary("info_cold_new_connection", &mut cold));

    // Protocol v1 for comparison (WP6): the client switch forces it. Every
    // push case below runs push v2, which these operators advertise.
    std::env::set_var(ciphervault_storage::pool::PUSH_PROTOCOL_ENV, "v1");
    let mut push_v1 = Vec::with_capacity(PUSH_SAMPLES);
    for _ in 0..PUSH_SAMPLES {
        let pool = MultiOperatorPool::from_clients(
            endpoints.iter().cloned().map(OperatorClient::new).collect(),
        );
        push_v1.push(push_once(&pool, 3).await);
    }
    println!("{}", summary("push_3_replicas_fresh_pool_v1", &mut push_v1));
    std::env::remove_var(ciphervault_storage::pool::PUSH_PROTOCOL_ENV);

    // Full 3-replica push of one 4 KiB object plus genesis and head, with a
    // fresh pool each time: what a new CLI process pays.
    let mut push_cold = Vec::with_capacity(PUSH_SAMPLES);
    for _ in 0..PUSH_SAMPLES {
        let pool = MultiOperatorPool::from_clients(
            endpoints.iter().cloned().map(OperatorClient::new).collect(),
        );
        push_cold.push(push_once(&pool, 3).await);
    }
    println!("{}", summary("push_3_replicas_fresh_pool", &mut push_cold));

    // Same push through one long-lived pool: what a resident agent pays.
    let pool = MultiOperatorPool::from_clients(
        endpoints.iter().cloned().map(OperatorClient::new).collect(),
    );
    push_once(&pool, 3).await;
    let mut push_warm = Vec::with_capacity(PUSH_SAMPLES);
    for _ in 0..PUSH_SAMPLES {
        push_warm.push(push_once(&pool, 3).await);
    }
    println!("{}", summary("push_3_replicas_reused_pool", &mut push_warm));

    // A fresh pool per push over cached connections: what the watcher agent
    // pays since WP4 (new per-sync client state, reused TCP connections).
    let cache = OperatorConnectionCache::new();
    push_once(&cache.pool(endpoints.clone()).0, 3).await;
    let mut push_cached = Vec::with_capacity(PUSH_SAMPLES);
    for _ in 0..PUSH_SAMPLES {
        let (pool, reused) = cache.pool(endpoints.clone());
        assert!(reused, "the cache keeps one connection pool");
        push_cached.push(push_once(&pool, 3).await);
    }
    println!(
        "{}",
        summary("push_3_replicas_cached_connections", &mut push_cached)
    );

    drop(operators);
}

/// WP9 stall hunt: a few hundred fresh-pool v2 pushes, each under its own
/// trace ID. Pushes over 1 s are printed with that ID; with
/// `CIPHERVAULT_TRACE_LOG=1` the operator prints one span per request for
/// the same ID, so a stall can be attributed to one request (its route
/// and server elapsed) versus everything outside the server (connect,
/// write, first byte on the client).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stall hunt; run explicitly with --ignored --nocapture"]
async fn push_stall_hunt() {
    const PUSHES: usize = 300;
    std::env::set_var("CIPHERVAULT_HTTP_RATE_LIMIT_PER_MIN", "0");
    std::env::set_var("CIPHERVAULT_RECOVERY_READ_LIMIT_PER_MIN", "0");
    for name in [
        "CIPHERVAULT_OPERATOR_PINS",
        "CIPHERVAULT_OPERATOR_REGIONS",
        "CIPHERVAULT_OPERATOR_STRICT_AUTH",
        "CIPHERVAULT_OPERATOR_REQUIRE_ENROLLMENT",
        ciphervault_storage::pool::PUSH_PROTOCOL_ENV,
    ] {
        std::env::remove_var(name);
    }

    let operators = vec![
        spawn_operator(1).await,
        spawn_operator(2).await,
        spawn_operator(3).await,
    ];
    let endpoints: Vec<String> = operators.iter().map(|op| op.endpoint.clone()).collect();

    let mut durations = Vec::with_capacity(PUSHES);
    for push in 0..PUSHES {
        let trace_id = OperatorClient::new_trace_id();
        let clients: Vec<OperatorClient> =
            endpoints.iter().cloned().map(OperatorClient::new).collect();
        for client in &clients {
            client.set_trace_id(&trace_id);
        }
        let pool = MultiOperatorPool::from_clients(clients);
        let elapsed = push_once(&pool, 3).await;
        if elapsed > Duration::from_secs(1) {
            println!(
                "{{\"slow_push\":{push},\"trace_id\":\"{trace_id}\",\"duration_ms\":{:.3}}}",
                elapsed.as_secs_f64() * 1000.0
            );
        }
        durations.push(elapsed);
    }
    println!(
        "{}",
        summary("push_stall_hunt_fresh_pool_v2", &mut durations)
    );

    drop(operators);
}

/// Where an operator's write-path time goes (WP6 profile): each state
/// operation a push triggers, timed directly with no HTTP or TLS. Same
/// legacy security mode and on-disk state as the bench above.
#[test]
#[ignore = "write-path profile; run explicitly with --ignored --nocapture"]
fn operator_write_path_costs() {
    const SAMPLES: usize = 50;
    let dir =
        std::env::temp_dir().join(format!("ciphervault-write-profile-{}", std::process::id()));
    let state = OperatorState::new_with_security(
        "profile".into(),
        dir.clone(),
        generate_signing_key(),
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    );
    let mut put = Vec::with_capacity(SAMPLES);
    let mut pos = Vec::with_capacity(SAMPLES);
    let mut lease = Vec::with_capacity(SAMPLES);
    let mut append_new = Vec::with_capacity(SAMPLES);
    let mut append_duplicate = Vec::with_capacity(SAMPLES);
    let mut read_log = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let bytes: Vec<u8> = (0..4096).map(|_| rand::random::<u8>()).collect();
        let cid_hex = hex::encode(compute_digest(&bytes));
        let started = Instant::now();
        state
            .put_object_with_voucher(&cid_hex, &bytes, None)
            .unwrap();
        put.push(started.elapsed());

        let nonce: [u8; 32] = rand::random();
        let started = Instant::now();
        state.generate_pos_proof(&cid_hex, &nonce).unwrap();
        pos.push(started.elapsed());

        let closure_hex = hex::encode(rand::random::<[u8; 32]>());
        let started = Instant::now();
        state
            .create_lease_with_voucher(&closure_hex, bytes.len() as u64, 30, None)
            .unwrap();
        lease.push(started.elapsed());

        let vault_id: [u8; 32] = rand::random();
        let genesis = genesis_bytes(&vault_id, &generate_signing_key());
        let locator_hex = hex::encode(rand::random::<[u8; 32]>());
        let started = Instant::now();
        state
            .append_recovery_record(&locator_hex, &genesis)
            .unwrap();
        append_new.push(started.elapsed());
        let started = Instant::now();
        state
            .append_recovery_record(&locator_hex, &genesis)
            .unwrap();
        append_duplicate.push(started.elapsed());
        let started = Instant::now();
        assert!(state.get_recovery_records(&locator_hex).contains(&genesis));
        read_log.push(started.elapsed());
    }
    for (label, samples) in [
        ("state_put_object_4k", &mut put),
        ("state_pos_proof", &mut pos),
        ("state_create_lease", &mut lease),
        ("state_append_record_new", &mut append_new),
        ("state_append_record_duplicate", &mut append_duplicate),
        ("state_read_recovery_log", &mut read_log),
    ] {
        println!("{}", summary(label, samples));
    }

    // WP9 attribution: which phase of proof generation and of a recovery
    // append costs what, and how the append grows with the log length.
    // The phases come from the operators' own timed variants, so these
    // numbers split the operations above without forking their logic.

    // Proof of storage, split into read / hash / sign, legacy suite.
    let mut pos_read = Vec::with_capacity(SAMPLES);
    let mut pos_hash = Vec::with_capacity(SAMPLES);
    let mut pos_sign = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let bytes: Vec<u8> = (0..4096).map(|_| rand::random::<u8>()).collect();
        let cid_hex = hex::encode(compute_digest(&bytes));
        state
            .put_object_with_voucher(&cid_hex, &bytes, None)
            .unwrap();
        let nonce: [u8; 32] = rand::random();
        let (_receipt, timings) = state.generate_pos_proof_timed(&cid_hex, &nonce).unwrap();
        pos_read.push(timings.read);
        pos_hash.push(timings.hash);
        pos_sign.push(timings.sign);
    }
    println!("{}", summary("state_pos_read", &mut pos_read));
    println!("{}", summary("state_pos_hash", &mut pos_hash));
    println!("{}", summary("state_pos_sign_legacy", &mut pos_sign));

    // Same split under the hybrid receipt suite production may sign with.
    let hybrid_dir = dir.with_extension("hybrid");
    let hybrid_state = OperatorState::new_with_security(
        "profile-hybrid".into(),
        hybrid_dir.clone(),
        generate_signing_key(),
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    )
    .with_receipt_suite(ciphervault_operator::receipt_suite::ReceiptSuite::Hybrid);
    let mut pos_hybrid_read = Vec::with_capacity(SAMPLES);
    let mut pos_hybrid_hash = Vec::with_capacity(SAMPLES);
    let mut pos_hybrid_sign = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let bytes: Vec<u8> = (0..4096).map(|_| rand::random::<u8>()).collect();
        let cid_hex = hex::encode(compute_digest(&bytes));
        hybrid_state
            .put_object_with_voucher(&cid_hex, &bytes, None)
            .unwrap();
        let nonce: [u8; 32] = rand::random();
        let (_receipt, timings) = hybrid_state
            .generate_pos_proof_timed(&cid_hex, &nonce)
            .unwrap();
        pos_hybrid_read.push(timings.read);
        pos_hybrid_hash.push(timings.hash);
        pos_hybrid_sign.push(timings.sign);
    }
    println!("{}", summary("state_pos_hybrid_read", &mut pos_hybrid_read));
    println!("{}", summary("state_pos_hybrid_hash", &mut pos_hybrid_hash));
    println!("{}", summary("state_pos_hybrid_sign", &mut pos_hybrid_sign));
    drop(hybrid_state);
    let _ = std::fs::remove_dir_all(&hybrid_dir);

    // Recovery appends against logs of 1, 16, 64 and 256 records
    // (genesis, one device certificate, then heads). Duplicates re-append
    // the genesis; new appends add the certificate first at length 1 and
    // heads after that, so the log grows by one per new-append sample.
    const SCALING_SAMPLES: usize = 20;
    for log_len in [1usize, 16, 64, 256] {
        let vault_id: [u8; 32] = rand::random();
        let recovery_key = generate_signing_key();
        let device_key = generate_signing_key();
        let genesis = genesis_bytes(&vault_id, &recovery_key);
        let locator_hex = hex::encode(rand::random::<[u8; 32]>());
        state
            .append_recovery_record(&locator_hex, &genesis)
            .unwrap();
        let mut next_counter = 1u64;
        if log_len >= 2 {
            state
                .append_recovery_record(
                    &locator_hex,
                    &cert_bytes(&vault_id, &recovery_key, &device_key, 2),
                )
                .unwrap();
            for _ in 2..log_len {
                state
                    .append_recovery_record(
                        &locator_hex,
                        &head_bytes(&vault_id, &device_key, next_counter),
                    )
                    .unwrap();
                next_counter += 1;
            }
        }
        assert_eq!(state.get_recovery_records(&locator_hex).len(), log_len);

        let mut dup_total = Vec::with_capacity(SCALING_SAMPLES);
        let mut dup_scan = Vec::with_capacity(SCALING_SAMPLES);
        let mut dup_write = Vec::with_capacity(SCALING_SAMPLES);
        for _ in 0..SCALING_SAMPLES {
            let started = Instant::now();
            let (_seq, timings) = state
                .append_recovery_record_timed(&locator_hex, &genesis)
                .unwrap();
            dup_total.push(started.elapsed());
            dup_scan.push(timings.scan);
            dup_write.push(timings.write_sync);
        }
        let mut new_total = Vec::with_capacity(SCALING_SAMPLES);
        let mut new_scan = Vec::with_capacity(SCALING_SAMPLES);
        let mut new_verify = Vec::with_capacity(SCALING_SAMPLES);
        let mut new_write = Vec::with_capacity(SCALING_SAMPLES);
        for sample in 0..SCALING_SAMPLES {
            let record = if log_len == 1 && sample == 0 {
                cert_bytes(&vault_id, &recovery_key, &device_key, 2)
            } else {
                head_bytes(&vault_id, &device_key, next_counter)
            };
            if log_len > 1 || sample > 0 {
                next_counter += 1;
            }
            let started = Instant::now();
            let (_seq, timings) = state
                .append_recovery_record_timed(&locator_hex, &record)
                .unwrap();
            new_total.push(started.elapsed());
            new_scan.push(timings.scan);
            new_verify.push(timings.verify_incoming);
            new_write.push(timings.write_sync);
        }
        println!(
            "{}",
            summary(&format!("append_dup_len{log_len}_total"), &mut dup_total)
        );
        println!(
            "{}",
            summary(&format!("append_dup_len{log_len}_scan"), &mut dup_scan)
        );
        println!(
            "{}",
            summary(&format!("append_dup_len{log_len}_write"), &mut dup_write)
        );
        println!(
            "{}",
            summary(&format!("append_new_len{log_len}_total"), &mut new_total)
        );
        println!(
            "{}",
            summary(&format!("append_new_len{log_len}_scan"), &mut new_scan)
        );
        println!(
            "{}",
            summary(&format!("append_new_len{log_len}_verify"), &mut new_verify)
        );
        println!(
            "{}",
            summary(&format!("append_new_len{log_len}_write"), &mut new_write)
        );
    }

    drop(state);
    let _ = std::fs::remove_dir_all(dir);
}
