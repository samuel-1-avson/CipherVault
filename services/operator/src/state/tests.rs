use super::*;
use crate::receipt_suite::ReceiptSuite;
use ciphervault_format::PROTOCOL_VERSION;
fn legacy_state(id: String, dir: PathBuf, key: SigningKey) -> OperatorState {
    // Legacy security config. 1.0.39 also defaults receipts to the legacy
    // suite; tests that need hybrid receipts opt in with `with_receipt_suite`.
    OperatorState::new_with_security(id, dir, key, OperatorSecurityConfig::legacy())
}

#[test]
fn lease_persistence_renewal_and_signed_fields() {
    let root = std::env::temp_dir().join(format!("cv-lease-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), key.clone());
    let receipt = state.create_lease(&"a".repeat(64), 100, 90).unwrap();
    assert!(!receipt.signature_hex.starts_with("cvpq1:"));
    let hybrid_pk = state.issuer_pk_hex();
    receipt.verify_with_key_hex(&hybrid_pk).unwrap();
    let mut tampered = receipt.clone();
    tampered.bytes += 1;
    assert!(tampered.verify_with_key_hex(&hybrid_pk).is_err());
    drop(state);
    let restarted = legacy_state("test".into(), root.clone(), key);
    let renewed = restarted.renew_lease(&receipt.lease_id, 30, 100).unwrap();
    assert_eq!(renewed.closure_digest_hex, receipt.closure_digest_hex);
    assert_eq!(renewed.expires_at_utc, receipt.expires_at_utc + 30 * 86400);
    assert!(restarted.renew_lease("../escape", 30, 100).is_err());
    assert!(restarted.renew_lease(&"0".repeat(32), 30, 100).is_err());
    assert!(restarted.renew_lease(&receipt.lease_id, 30, 999).is_err());
    drop(restarted);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_lease_is_still_listable_and_renewable_after_cutover() {
    let root = std::env::temp_dir().join(format!("cv-lease-legacy-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), key.clone());
    let vault = "a".repeat(64);
    let lease_id = "b".repeat(32);
    let mut receipt = LeaseReceipt {
        lease_id: lease_id.clone(),
        operator_id: state.operator_id.clone(),
        closure_digest_hex: "c".repeat(64),
        term_days: 30,
        bytes: 1024,
        issued_at_utc: 1,
        expires_at_utc: 2,
        signature_hex: String::new(),
    };
    let signed = ciphervault_crypto::signatures::sign_with_domain(
        &key,
        b"operator_lease",
        &receipt.signing_bytes(),
    );
    receipt.signature_hex = hex::encode(signed);

    fs::create_dir_all(root.join("leases")).unwrap();
    fs::write(
        root.join("leases").join(format!("{lease_id}.json")),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    state.record_lease_owner(&lease_id, &vault).unwrap();

    let listed = state.list_leases_for_vault(&vault);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].lease_id, lease_id);

    // The public renewal path has no caller-vault argument; ownership was
    // checked above, so remove the sidecar before exercising renewal.
    fs::remove_file(root.join("leases").join(format!("{lease_id}.owner"))).unwrap();
    let renewed = state.renew_lease(&lease_id, 30, 1024).unwrap();
    assert!(!renewed.signature_hex.starts_with("cvpq1:"));
    assert_eq!(renewed.lease_id, lease_id);

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn lease_listing_is_vault_scoped_and_skips_legacy() {
    let root = std::env::temp_dir().join(format!("cv-leaselist-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), key);
    let vault_a = "a".repeat(64);
    let vault_b = "b".repeat(64);
    let first = state.create_lease(&"c".repeat(64), 100, 90).unwrap();
    let second = state.create_lease(&"d".repeat(64), 200, 30).unwrap();
    let legacy = state.create_lease(&"e".repeat(64), 300, 30).unwrap();
    state.record_lease_owner(&first.lease_id, &vault_a).unwrap();
    state
        .record_lease_owner(&second.lease_id, &vault_b)
        .unwrap();
    // No sidecar for `legacy`: it stays invisible to every vault.
    let listed_a = state.list_leases_for_vault(&vault_a);
    assert_eq!(listed_a.len(), 1);
    assert_eq!(listed_a[0].lease_id, first.lease_id);
    let listed_b = state.list_leases_for_vault(&vault_b);
    assert_eq!(listed_b.len(), 1);
    assert_eq!(listed_b[0].lease_id, second.lease_id);
    assert!(listed_a.iter().all(|r| r.lease_id != legacy.lease_id));
    assert!(state.list_leases_for_vault(&"f".repeat(64)).is_empty());
    // Bad inputs never write.
    assert!(state.record_lease_owner("../escape", &vault_a).is_err());
    assert!(state.record_lease_owner(&first.lease_id, "short").is_err());
    // Corrupt records are skipped, not fatal.
    fs::write(
        root.join("leases")
            .join(format!("{}.json", second.lease_id)),
        b"{not json",
    )
    .unwrap();
    assert_eq!(state.list_leases_for_vault(&vault_b).len(), 0);
    assert_eq!(state.list_leases_for_vault(&vault_a).len(), 1);
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn rejects_failed_persistence_and_anonymous_writes() {
    let root = std::env::temp_dir().join(format!("cv-write-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    assert!(state.validate_read_session("recovery_anonymous"));
    assert!(!state.validate_write_session("recovery_anonymous"));
    fs::remove_dir(root.join("leases")).unwrap();
    fs::write(root.join("leases"), b"block writes").unwrap();
    assert!(state.create_lease(&"a".repeat(64), 100, 90).is_err());
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn challenge_binds_device_key_and_vault_and_persists_session() {
    std::env::set_var("CIPHERVAULT_OPERATOR_STRICT_AUTH", "false");
    let root = std::env::temp_dir().join(format!("cv-session-{}", rand::random::<u128>()));
    let operator_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test-auth".into(), root.clone(), operator_key);
    let device_key = ciphervault_crypto::generate_signing_key();
    let other_key = ciphervault_crypto::generate_signing_key();
    let vault_id = "11".repeat(32);
    let other_vault = "22".repeat(32);
    let device_pk = hex::encode(device_key.verifying_key().as_bytes());

    let (challenge_id, nonce_hex, _) = state
        .issue_challenge(&vault_id, &device_pk)
        .expect("valid challenge inputs");
    let nonce = hex::decode(nonce_hex).unwrap();
    let signature = ciphervault_crypto::signatures::sign_with_domain(
        &device_key,
        b"operator_challenge",
        &nonce,
    );
    assert!(state
        .verify_and_create_session(
            &challenge_id,
            &hex::encode(other_key.verifying_key().as_bytes()),
            &hex::encode(signature)
        )
        .expect("persist ok")
        .is_none());

    let (challenge_id, nonce_hex, _) = state
        .issue_challenge(&vault_id, &device_pk)
        .expect("valid challenge inputs");
    let nonce = hex::decode(nonce_hex).unwrap();
    let signature = ciphervault_crypto::signatures::sign_with_domain(
        &device_key,
        b"operator_challenge",
        &nonce,
    );
    let token = state
        .verify_and_create_session(&challenge_id, &device_pk, &hex::encode(signature))
        .expect("persist ok")
        .expect("bound session");
    assert!(state.validate_session_for_vault(&token, &vault_id));
    assert!(!state.validate_session_for_vault(&token, &other_vault));

    drop(state);
    let restarted = legacy_state(
        "test-auth".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    assert!(restarted.validate_session_for_vault(&token, &vault_id));
    assert!(restarted.revoke_session(&token).expect("persist ok"));
    assert!(!restarted.validate_write_session(&token));
    drop(restarted);
    fs::remove_dir_all(root).unwrap();
    std::env::remove_var("CIPHERVAULT_OPERATOR_STRICT_AUTH");
}

#[test]
fn test_operator_recovery_record_cryptographic_authorization() {
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::to_canonical_cbor;

    let root = std::env::temp_dir().join(format!("cv-auth-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key);

    let vault_id = vec![0x42u8; 32];
    let locator_hex = "a".repeat(64);

    let r_secret = RecoverySecret::generate();
    let r_sk = r_secret.derive_recovery_signing_key().unwrap();
    let (_, r_enc_pk) = r_secret.derive_recovery_encryption_keys().unwrap();

    // 1. Poisoning attempt with arbitrary bytes must be rejected
    let poisoned = b"malicious random garbage payload";
    assert!(state
        .append_recovery_record(&locator_hex, poisoned)
        .is_err());

    // 2. GenesisRecord signed by recovery authority must be accepted
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_sk.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: r_enc_pk.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1000,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&r_sk).unwrap();
    let genesis_cbor = to_canonical_cbor(&genesis).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &genesis_cbor)
        .is_ok());

    // 3. Forged GenesisRecord for the same locator must be rejected
    let rogue_sk = ciphervault_crypto::generate_signing_key();
    let mut forged_genesis = genesis.clone();
    forged_genesis.recovery_signing_pk = rogue_sk.verifying_key().to_bytes().to_vec();
    forged_genesis.sign(&rogue_sk).unwrap();
    let forged_genesis_cbor = to_canonical_cbor(&forged_genesis).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &forged_genesis_cbor)
        .is_err());

    // 4. Valid DeviceCertificate signed by recovery authority must be accepted
    let dev_sk = ciphervault_crypto::generate_signing_key();
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        certificate_id: vec![2u8; 32],
        device_signing_pk: dev_sk.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1001,
        signature: Vec::new(),
    };
    cert.sign(&r_sk).unwrap();
    let cert_cbor = to_canonical_cbor(&cert).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &cert_cbor)
        .is_ok());

    // 5. Forged DeviceCertificate signed by attacker must be rejected
    let mut forged_cert = cert.clone();
    forged_cert.certificate_id = vec![3u8; 32];
    forged_cert.sign(&rogue_sk).unwrap();
    let forged_cert_cbor = to_canonical_cbor(&forged_cert).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &forged_cert_cbor)
        .is_err());

    // 6. Valid HeadRecord signed by authorized device must be accepted
    let mut head = HeadRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        snapshot_id: vec![0xAAu8; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![0xBBu8; 32],
        device_id: vec![0xCCu8; 32],
        device_counter: 1,
        authority_generation: None,
        signature: Vec::new(),
    };
    head.sign(&dev_sk).unwrap();
    let head_cbor = to_canonical_cbor(&head).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &head_cbor)
        .is_ok());

    // 7. Forged HeadRecord signed by unauthorized key must be rejected
    let mut forged_head = head.clone();
    forged_head.device_counter = 2;
    forged_head.sign(&rogue_sk).unwrap();
    let forged_head_cbor = to_canonical_cbor(&forged_head).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &forged_head_cbor)
        .is_err());

    // Verify that only the 3 valid records were committed to disk
    let stored = state.get_recovery_records(&locator_hex);
    assert_eq!(stored.len(), 3);

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn test_operator_pos_challenge_and_proof() {
    let root = std::env::temp_dir().join(format!("cv-pos-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test-pos-operator".into(), root.clone(), key);

    let data = b"encrypted-blob-for-proof-of-storage-challenge";
    let cid = ciphervault_format::compute_digest(data);
    let cid_hex = hex::encode(cid);

    // Put object
    state.put_object(&cid_hex, data).unwrap();

    // 1. Valid challenge generates matching verifiable receipt
    let nonce = [0x55u8; 32];
    let receipt = state.generate_pos_proof(&cid_hex, &nonce).unwrap();
    assert!(!receipt.signature_hex.starts_with("cvpq1:"));
    assert_eq!(receipt.operator_id, "test-pos-operator");
    assert_eq!(receipt.cid_hex, cid_hex);
    assert_eq!(receipt.nonce_hex, hex::encode(nonce));
    assert_eq!(receipt.size_bytes, data.len() as u64);

    let expected_proof = ciphervault_storage::compute_pos_proof(&cid, &nonce, data);
    assert!(receipt
        .verify_with_key_hex(&state.issuer_pk_hex(), &expected_proof)
        .is_ok());

    // 2. Nonexistent CID fails with Object not found
    let missing_cid = hex::encode([0x99u8; 32]);
    let err = state.generate_pos_proof(&missing_cid, &nonce).unwrap_err();
    assert_eq!(err, "Object not found");

    // 3. Invalid CID hex length fails
    assert!(state.generate_pos_proof("short_cid", &nonce).is_err());

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn test_peer_gossip_registry() {
    let root = std::env::temp_dir().join(format!("cv-peer-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test-op".into(), root.clone(), key);

    let peer_key = ciphervault_crypto::generate_signing_key();
    let peer_pk = peer_key.verifying_key().to_bytes();
    let mut peer = ciphervault_storage::PeerDescriptor {
        operator_id: "peer-1".into(),
        endpoint: "http://127.0.0.1:8102".into(),
        signing_pk_hex: hex::encode(peer_pk),
        timestamp_utc: Utc::now().timestamp() as u64,
        signature_hex: String::new(),
    };
    peer.sign(&peer_key);

    assert_eq!(state.register_peer(peer.clone()).unwrap(), 1);
    let peers = state.get_active_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].operator_id, "peer-1");

    // Invalid signature rejected
    let mut bad_peer = peer.clone();
    bad_peer.signature_hex = hex::encode([0x00u8; 64]);
    assert!(state.register_peer(bad_peer).is_err());

    // Stale and future-dated announces are rejected even with a VALID
    // signature (re-signed after backdating so only freshness fails).
    // Margins are an hour past each bound: register_peer reads its own
    // clock, so a 1s margin flakes when a loaded runner stalls the
    // thread across a second boundary between the two reads.
    let now = Utc::now().timestamp() as u64;
    let mut stale = peer.clone();
    stale.timestamp_utc = now - MAX_PEER_ANNOUNCE_AGE_SECS - 3600;
    stale.sign(&peer_key);
    assert!(state.register_peer(stale).is_err());

    let mut future = peer.clone();
    future.timestamp_utc = now + MAX_PEER_ANNOUNCE_SKEW_SECS + 3600;
    future.sign(&peer_key);
    assert!(state.register_peer(future).is_err());

    // Control: the fresh descriptor still registers.
    assert!(state.register_peer(peer.clone()).is_ok());

    // Routing state survives an operator restart.
    drop(state);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    let peers = reopened.get_active_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].operator_id, "peer-1");
    assert_eq!(peers[0].endpoint, "http://127.0.0.1:8102");

    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn byte_size_limits_parse_and_clamp() {
    assert_eq!(parse_byte_size("8388608"), Some(8_388_608));
    assert_eq!(parse_byte_size("8MB"), Some(8 * 1024 * 1024));
    assert_eq!(parse_byte_size("64kb"), Some(64 * 1024));
    assert_eq!(parse_byte_size("512"), Some(512));
    assert_eq!(parse_byte_size(""), None);
    assert_eq!(parse_byte_size("nope"), None);
    std::env::set_var("CIPHERVAULT_TEST_LIMIT_BYTES", "2MB");
    assert_eq!(
        operator_limit_from_env("CIPHERVAULT_TEST_LIMIT_BYTES", 1024, 512),
        2 * 1024 * 1024
    );
    std::env::set_var("CIPHERVAULT_TEST_LIMIT_BYTES", "1");
    assert_eq!(
        operator_limit_from_env("CIPHERVAULT_TEST_LIMIT_BYTES", 1024, 512),
        1024
    );
    std::env::remove_var("CIPHERVAULT_TEST_LIMIT_BYTES");
    assert_eq!(
        operator_limit_from_env("CIPHERVAULT_TEST_LIMIT_BYTES", 1024, 512),
        1024
    );
}

#[test]
fn test_approval_challenge_registry() {
    let root = std::env::temp_dir().join(format!("cv-appr-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test-op".into(), root.clone(), key);

    let vault_id = [0xAAu8; 32];
    let device_id = [0xBBu8; 32];
    let challenge = ciphervault_recovery::ApprovalChallenge::new(
        &vault_id,
        ciphervault_recovery::ApprovalAction::EmergencyRecovery,
        &device_id,
        "Recovery test".into(),
        300,
    );

    state
        .register_approval_challenge(challenge.clone())
        .unwrap();
    let pending = state.get_pending_challenges();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].challenge_id, challenge.challenge_id);

    let approver_key = ciphervault_crypto::generate_signing_key();
    let receipt = ciphervault_recovery::SignedApprovalReceipt::sign(
        &challenge,
        "Alice Lead".into(),
        &approver_key,
    );

    assert_eq!(state.submit_approval_receipt(receipt.clone()).unwrap(), 1);

    let status = state.get_challenge_status(&challenge.challenge_id).unwrap();
    assert_eq!(status.1.len(), 1);
    assert_eq!(status.1[0].approver_name, "Alice Lead");

    // Challenge + receipts survive an operator restart.
    drop(state);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    let status = reopened
        .get_challenge_status(&challenge.challenge_id)
        .unwrap();
    assert_eq!(status.1.len(), 1);
    assert_eq!(status.1[0].approver_name, "Alice Lead");

    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn io_stripes_shard_by_key() {
    let root = std::env::temp_dir().join(format!("cv-stripes-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    // Distinct keys must spread across stripes so concurrent uploads for
    // different CIDs do not serialize on one lock.
    let mut shards = std::collections::HashSet::new();
    for index in 0..256u32 {
        shards.insert(state.io_stripe(&format!("{index:064x}")) as *const _ as usize);
    }
    assert!(
        shards.len() > 16,
        "expected striped locks to spread 256 keys, got {}",
        shards.len()
    );
    // The same key must always resolve to the same stripe.
    let first = state.io_stripe(&"ab".repeat(32)) as *const _ as usize;
    let second = state.io_stripe(&"ab".repeat(32)) as *const _ as usize;
    assert_eq!(first, second);
    drop(state);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn metrics_count_operations_and_render_prometheus() {
    let root = std::env::temp_dir().join(format!("cv-metrics-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    let payload = b"metrics-observed-object";
    let cid_hex = hex::encode(ciphervault_format::compute_digest(payload));
    state.put_object(&cid_hex, payload).unwrap();
    assert!(state.put_object(&cid_hex, b"wrong bytes!!").is_err());
    assert_eq!(state.get_object(&cid_hex).as_deref(), Some(&payload[..]));
    assert!(state.get_object(&"00".repeat(32)).is_none());
    let nonce = [0x77u8; 32];
    assert!(state.generate_pos_proof(&cid_hex, &nonce).is_ok());
    assert!(state.generate_pos_proof(&"00".repeat(32), &nonce).is_err());
    assert!(!state.validate_session_for_vault("bogus", &"11".repeat(32)));

    let exposition = state.metrics.render_prometheus();
    for line in [
        "ciphervault_operator_objects_put_total 1",
        "ciphervault_operator_objects_put_failures_total 1",
        "ciphervault_operator_objects_get_total 2",
        "ciphervault_operator_pos_challenges_total 2",
        "ciphervault_operator_pos_failures_total 1",
        "ciphervault_operator_auth_failures_total 1",
        "ciphervault_operator_uptime_seconds ",
    ] {
        assert!(
            exposition.contains(line),
            "missing metric line {line:?} in:\n{exposition}"
        );
    }
    assert!(exposition.contains("# TYPE ciphervault_operator_put_latency_ms histogram"));
    drop(state);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn poisoned_locks_recover_with_prior_state() {
    let root = std::env::temp_dir().join(format!("cv-poison-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    lock_or_recover(&state.sessions, "sessions").insert("tok".into(), u64::MAX);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = state.sessions.lock().unwrap();
        panic!("intentional poison");
    }));
    assert!(state.sessions.is_poisoned());
    // Recovery, not panic: prior state is intact and the lock works again.
    assert!(state.validate_write_session("tok"));
    assert!(!state.sessions.is_poisoned());
    assert!(state.revoke_session("tok").expect("revoke recovers"));
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

/// Blocks an atomic-persist target the way a full disk would: the temp
/// file writes fine but the rename onto a non-empty directory fails on
/// every platform.
fn block_persist_target(path: &std::path::Path) {
    let _ = fs::remove_file(path);
    fs::create_dir(path).unwrap();
    fs::write(path.join("block"), b"no renames here").unwrap();
}

#[test]
fn session_persist_failure_rolls_back_and_errors() {
    let root = std::env::temp_dir().join(format!("cv-sessfail-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    lock_or_recover(&state.sessions, "sessions").insert("tok".into(), u64::MAX);
    lock_or_recover(&state.session_keys, "session_keys").insert("tok".into(), [9u8; 32]);
    lock_or_recover(&state.session_vaults, "session_vaults").insert("tok".into(), "ab".repeat(32));
    block_persist_target(&root.join("sessions.json"));
    assert!(state.persist_sessions().is_err());
    // Revocation fails loudly and restores the in-memory session so
    // memory still matches the (unwritten) disk state.
    let error = state.revoke_session("tok").expect_err("persist must fail");
    assert!(
        error.contains("Unable to persist session revocation"),
        "{error}"
    );
    assert!(state.validate_write_session("tok"));
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn challenge_persist_failure_rolls_back_and_errors() {
    std::env::set_var("CIPHERVAULT_OPERATOR_STRICT_AUTH", "false");
    let root = std::env::temp_dir().join(format!("cv-chalfail-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    block_persist_target(&root.join("challenges.json"));
    let error = state
        .issue_challenge(&"11".repeat(32), &"22".repeat(32))
        .expect_err("persist must fail");
    assert!(error.contains("Unable to persist challenges"), "{error}");
    assert!(lock_or_recover(&state.challenges, "challenges").is_empty());
    // The removal persist runs before validation, so a seeded challenge
    // also surfaces the store error rather than an auth verdict.
    lock_or_recover(&state.challenges, "challenges").insert(
        "cid".into(),
        ChallengeRecord {
            nonce_hex: "00".repeat(32),
            expires_at_utc: u64::MAX,
            vault_id_hex: "11".repeat(32),
            public_key_hex: "22".repeat(32),
            account_id: None,
            device_id_hex: None,
        },
    );
    let error = state
        .verify_and_create_session("cid", &"22".repeat(32), &"00".repeat(64))
        .expect_err("persist must fail");
    assert!(
        error.contains("Unable to persist challenge removal"),
        "{error}"
    );
    drop(state);
    fs::remove_dir_all(root).unwrap();
    std::env::remove_var("CIPHERVAULT_OPERATOR_STRICT_AUTH");
}

#[test]
fn session_issue_persist_failure_rolls_back_login() {
    std::env::set_var("CIPHERVAULT_OPERATOR_STRICT_AUTH", "false");
    let root = std::env::temp_dir().join(format!("cv-loginfail-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    let device_key = ciphervault_crypto::generate_signing_key();
    let device_pk = hex::encode(device_key.verifying_key().as_bytes());
    let vault_id = "11".repeat(32);
    let (challenge_id, nonce_hex, _) = state.issue_challenge(&vault_id, &device_pk).expect("issue");
    let nonce = hex::decode(nonce_hex).unwrap();
    let signature = ciphervault_crypto::signatures::sign_with_domain(
        &device_key,
        b"operator_challenge",
        &nonce,
    );
    block_persist_target(&root.join("sessions.json"));
    let error = state
        .verify_and_create_session(&challenge_id, &device_pk, &hex::encode(signature))
        .expect_err("persist must fail");
    assert!(error.contains("Unable to persist session"), "{error}");
    // No half-minted session lingers in memory.
    assert!(lock_or_recover(&state.sessions, "sessions").is_empty());
    drop(state);
    fs::remove_dir_all(root).unwrap();
    std::env::remove_var("CIPHERVAULT_OPERATOR_STRICT_AUTH");
}

fn assert_quota_exhausted(result: Result<(), StorageError>, what: &str) {
    match result {
        Err(StorageError::ServerError { status, .. }) => {
            assert_eq!(status, 429, "{what}");
        }
        other => panic!("expected 429 quota exhaustion for {what}, got {other:?}"),
    }
}

#[test]
fn voucher_spend_survives_restart() {
    let root = std::env::temp_dir().join(format!("cv-voucherrestart-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let holder = hex::encode(
        ciphervault_crypto::generate_signing_key()
            .verifying_key()
            .to_bytes(),
    );
    let payload = vec![0xABu8; 64];
    let cid_hex = hex::encode(compute_digest(&payload));
    let voucher = {
        let state = legacy_state("test".into(), root.clone(), key.clone());
        let voucher = state.issue_voucher(holder, 64, 3600).expect("issue");
        state
            .put_object_with_voucher(&cid_hex, &payload, Some(&voucher))
            .expect("first write spends the quota");
        // Control: exhaustion is enforced before any restart.
        let extra = vec![0xCDu8; 1];
        let extra_cid = hex::encode(compute_digest(&extra));
        assert_quota_exhausted(
            state.put_object_with_voucher(&extra_cid, &extra, Some(&voucher)),
            "pre-restart over-quota write",
        );
        assert!(root.join("voucher-ledger.json").is_file());
        voucher
    };
    let restarted = legacy_state("test".into(), root.clone(), key);
    let extra = vec![0xCDu8; 1];
    let extra_cid = hex::encode(compute_digest(&extra));
    assert_quota_exhausted(
        restarted.put_object_with_voucher(&extra_cid, &extra, Some(&voucher)),
        "post-restart over-quota write",
    );
    drop(restarted);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn corrupt_voucher_ledger_preserves_evidence_and_disables_writes() {
    let root = std::env::temp_dir().join(format!("cv-vouchercorrupt-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    drop(legacy_state("test".into(), root.clone(), key.clone()));
    fs::write(root.join("voucher-ledger.json"), b"{oops").unwrap();
    let reopened = legacy_state("test".into(), root.clone(), key);
    let backups: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("voucher-ledger.corrupt-")
        })
        .collect();
    assert!(backups.is_empty());
    assert_eq!(
        fs::read(root.join("voucher-ledger.json")).unwrap(),
        b"{oops"
    );
    let holder = hex::encode(
        ciphervault_crypto::generate_signing_key()
            .verifying_key()
            .to_bytes(),
    );
    let voucher = reopened.issue_voucher(holder, 10, 3600).expect("issue");
    let payload = b"0123456789".to_vec();
    let cid_hex = hex::encode(compute_digest(&payload));
    assert!(matches!(
        reopened.put_object_with_voucher(&cid_hex, &payload, Some(&voucher)),
        Err(StorageError::ServerError { status: 503, .. })
    ));
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

/// Serializes tests that mutate join-related env (`CIPHERVAULT_FLEET_KEY`,
/// `CIPHERVAULT_PROBATION_SECS`, ...): process env is global, so parallel
/// tests would otherwise read each other's pins.
static JOIN_TEST_SERIALIZER: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn join_test_guard() -> std::sync::MutexGuard<'static, ()> {
    JOIN_TEST_SERIALIZER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn join_test_state(tag: &str) -> (OperatorState, PathBuf) {
    let root = std::env::temp_dir().join(format!("cv-{tag}-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test-op".into(), root.clone(), key);
    (state, root)
}

fn join_test_peer(operator_id: &str) -> (ciphervault_storage::PeerDescriptor, SigningKey) {
    let peer_key = ciphervault_crypto::generate_signing_key();
    let mut peer = ciphervault_storage::PeerDescriptor {
        operator_id: operator_id.into(),
        endpoint: "http://127.0.0.1:8301".into(),
        signing_pk_hex: hex::encode(peer_key.verifying_key().to_bytes()),
        timestamp_utc: Utc::now().timestamp() as u64,
        signature_hex: String::new(),
    };
    peer.sign(&peer_key);
    (peer, peer_key)
}

fn backdate_membership(root: &std::path::Path, operator_id: &str, joined_ago: u64, seen_ago: u64) {
    let path = root.join("peer-membership.json");
    let raw = fs::read_to_string(&path).unwrap();
    let mut records: HashMap<String, PeerMembership> = serde_json::from_str(&raw).unwrap();
    let now = Utc::now().timestamp() as u64;
    let record = records.get_mut(operator_id).unwrap();
    record.joined_utc = now - joined_ago;
    record.last_seen_utc = now - seen_ago;
    fs::write(&path, serde_json::to_vec_pretty(&records).unwrap()).unwrap();
}

fn quorum_test_keys(n: usize) -> (Vec<SigningKey>, Vec<String>) {
    let keys: Vec<SigningKey> = (0..n)
        .map(|_| ciphervault_crypto::generate_signing_key())
        .collect();
    let pks = keys
        .iter()
        .map(|key| hex::encode(key.verifying_key().to_bytes()))
        .collect();
    (keys, pks)
}

fn pin_quorum_keys(pks: &[String], k: Option<usize>) {
    std::env::set_var("CIPHERVAULT_FLEET_KEYS", pks.join(","));
    match k {
        Some(threshold) => std::env::set_var("CIPHERVAULT_QUORUM_K", threshold.to_string()),
        None => std::env::remove_var("CIPHERVAULT_QUORUM_K"),
    }
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
}

fn unpin_quorum_keys() {
    std::env::remove_var("CIPHERVAULT_FLEET_KEYS");
    std::env::remove_var("CIPHERVAULT_QUORUM_K");
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
}

fn quorum_ticket(keys: &[SigningKey], approvers: &[usize], node_pk_hex: String) -> JoinInvite {
    use ciphervault_storage::invites::{InviteApproval, InviteRequest};
    let request = InviteRequest::new(node_pk_hex, 3600).unwrap();
    let approvals: Vec<InviteApproval> = approvers
        .iter()
        .map(|index| InviteApproval::approve(&keys[*index], &request).unwrap())
        .collect();
    JoinInvite::issue_quorum(&request, &approvals).unwrap()
}

#[test]
fn quorum_join_admits_and_logs_evidence() {
    let _guard = join_test_guard();
    let (keys, pks) = quorum_test_keys(3);
    pin_quorum_keys(&pks, None);
    let (state, root) = join_test_state("quorum-join");
    let (peer, _) = join_test_peer("quorum-joiner");
    let invite = quorum_ticket(&keys, &[0, 2], peer.signing_pk_hex.clone());
    assert_eq!(state.join_with_invite(peer.clone(), &invite).unwrap(), 1);
    assert!(state.is_probationary("quorum-joiner"));
    let admissions = state.admissions_snapshot();
    assert_eq!(admissions.len(), 1);
    let record = &admissions[0];
    assert_eq!(record.ticket_version, 2);
    assert_eq!(record.operator_id, "quorum-joiner");
    assert_eq!(record.node_pk_hex, peer.signing_pk_hex);
    assert_eq!(record.nonce_hex, invite.nonce_hex);
    assert_eq!(record.signer_pks, vec![pks[0].clone(), pks[2].clone()]);
    assert_eq!(record.ticket_sha256.len(), 64);
    assert!(root.join("join-admissions.json").is_file());
    // Evidence survives restarts.
    drop(state);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    assert_eq!(reopened.admissions_snapshot().len(), 1);
    drop(reopened);
    unpin_quorum_keys();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn quorum_join_rejects_below_threshold_without_side_effects() {
    let _guard = join_test_guard();
    let (keys, pks) = quorum_test_keys(3);
    pin_quorum_keys(&pks, None);
    let (state, root) = join_test_state("quorum-short");
    let (peer, _) = join_test_peer("short-joiner");
    let invite = quorum_ticket(&keys, &[1], peer.signing_pk_hex.clone());
    let err = state
        .join_with_invite(peer.clone(), &invite)
        .expect_err("below threshold");
    assert!(err.contains("have 1 of 2"), "{err}");
    assert!(state.admissions_snapshot().is_empty());
    assert!(state.membership_snapshot().is_empty());
    // A quorate ticket for the same node still works: nothing poisoned.
    let full = quorum_ticket(&keys, &[0, 1], peer.signing_pk_hex.clone());
    assert_eq!(state.join_with_invite(peer, &full).unwrap(), 1);
    assert_eq!(state.admissions_snapshot().len(), 1);
    drop(state);
    unpin_quorum_keys();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn quorum_v1_ticket_counts_as_single_approval_at_k1() {
    let _guard = join_test_guard();
    let (keys, pks) = quorum_test_keys(2);
    pin_quorum_keys(&pks, Some(1));
    let (state, root) = join_test_state("quorum-v1");
    let (peer, _) = join_test_peer("v1-joiner");
    let invite = JoinInvite::issue(&keys[1], peer.signing_pk_hex.clone(), 3600).unwrap();
    assert_eq!(state.join_with_invite(peer, &invite).unwrap(), 1);
    let admissions = state.admissions_snapshot();
    assert_eq!(admissions.len(), 1);
    assert_eq!(admissions[0].ticket_version, 1);
    assert_eq!(admissions[0].signer_pks, vec![pks[1].clone()]);
    drop(state);
    unpin_quorum_keys();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn quorum_config_fails_closed() {
    let _guard = join_test_guard();
    let (keys, pks) = quorum_test_keys(2);
    let (state, root) = join_test_state("quorum-closed");
    let (peer, _) = join_test_peer("closed-joiner");
    let invite = quorum_ticket(&keys, &[0, 1], peer.signing_pk_hex.clone());
    for bad_k in ["0", "3", "99", "nope"] {
        pin_quorum_keys(&pks, None);
        std::env::set_var("CIPHERVAULT_QUORUM_K", bad_k);
        let err = state
            .join_with_invite(peer.clone(), &invite)
            .expect_err("bad K fails closed");
        assert_eq!(err, "Verified join is not configured on this node");
    }
    // Default K with 2 keys is strict majority (2): the 2-approval
    // ticket passes once K is valid again.
    pin_quorum_keys(&pks, None);
    assert_eq!(state.join_with_invite(peer, &invite).unwrap(), 1);
    drop(state);
    unpin_quorum_keys();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn quorum_rotation_rejects_old_tickets() {
    let _guard = join_test_guard();
    let (keys_a, pks_a) = quorum_test_keys(2);
    let (_, pks_b) = quorum_test_keys(2);
    pin_quorum_keys(&pks_a, Some(1));
    let (state, root) = join_test_state("quorum-rotate");
    let (peer, _) = join_test_peer("rotate-joiner");
    let invite = quorum_ticket(&keys_a, &[0], peer.signing_pk_hex.clone());
    assert_eq!(state.join_with_invite(peer.clone(), &invite).unwrap(), 1);
    // Same ticket under the rotated set: signer no longer pinned.
    pin_quorum_keys(&pks_b, Some(1));
    let (peer2, _) = join_test_peer("rotate-joiner-2");
    let stale = quorum_ticket(&keys_a, &[1], peer2.signing_pk_hex.clone());
    let err = state
        .join_with_invite(peer2, &stale)
        .expect_err("rotated signer rejected");
    assert!(err.contains("not in fleet key set"), "{err}");
    assert_eq!(state.admissions_snapshot().len(), 1);
    drop(state);
    unpin_quorum_keys();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_mode_join_logs_evidence() {
    let _guard = join_test_guard();
    unpin_quorum_keys();
    let fleet = ciphervault_crypto::generate_signing_key();
    let fleet_pk = hex::encode(fleet.verifying_key().to_bytes());
    std::env::set_var("CIPHERVAULT_FLEET_KEY", &fleet_pk);
    let (state, root) = join_test_state("legacy-evidence");
    let (peer, _) = join_test_peer("legacy-joiner");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert_eq!(state.join_with_invite(peer, &invite).unwrap(), 1);
    let admissions = state.admissions_snapshot();
    assert_eq!(admissions.len(), 1);
    assert_eq!(admissions[0].ticket_version, 1);
    assert_eq!(admissions[0].signer_pks, vec![fleet_pk]);
    drop(state);
    unpin_quorum_keys();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn verified_join_admits_into_probation() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    let (state, root) = join_test_state("join");
    let (peer, _) = join_test_peer("joiner-1");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert_eq!(state.join_with_invite(peer.clone(), &invite).unwrap(), 1);
    assert!(state.is_probationary("joiner-1"));
    let views = state.membership_snapshot();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].operator_id, "joiner-1");
    assert_eq!(views[0].status, MembershipStatus::Probation);
    assert!(views[0].graduated_utc.is_none());
    assert!(root.join("join-invites.json").is_file());
    assert!(root.join("peer-membership.json").is_file());
    drop(state);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn verified_join_fails_closed_without_fleet_pin() {
    let _guard = join_test_guard();
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    let (state, root) = join_test_state("joinclosed");
    let (peer, _) = join_test_peer("joiner-1");
    let fleet = ciphervault_crypto::generate_signing_key();
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    let err = state.join_with_invite(peer, &invite).unwrap_err();
    assert_eq!(err, "Verified join is not configured on this node");
    assert!(state.get_active_peers().is_empty());
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn verified_join_rejects_forged_expired_and_mismatched() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    let (state, root) = join_test_state("joinreject");
    let (peer, _) = join_test_peer("joiner-1");
    // Wrong issuer: signed by a non-fleet key.
    let rogue = ciphervault_crypto::generate_signing_key();
    let forged = JoinInvite::issue(&rogue, peer.signing_pk_hex.clone(), 3600).unwrap();
    let err = state.join_with_invite(peer.clone(), &forged).unwrap_err();
    assert!(err.contains("issuer mismatch"), "unexpected: {err}");
    // Tampered node binding breaks the fleet signature.
    let mut tampered = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    tampered.node_pk_hex = hex::encode([9u8; 32]);
    let err = state.join_with_invite(peer.clone(), &tampered).unwrap_err();
    assert!(
        err.contains("signature verification failed"),
        "unexpected: {err}"
    );
    // Expired invite (re-signed over a past expiry so only TTL fails).
    let mut expired = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    expired.expires_utc = Utc::now().timestamp() as u64 - 1;
    let sig = ciphervault_crypto::signatures::sign_with_domain(
        &fleet,
        b"operator_join_invite",
        &expired.signing_bytes(),
    );
    expired.signature_hex = hex::encode(sig);
    let err = state.join_with_invite(peer.clone(), &expired).unwrap_err();
    assert!(err.contains("expired"), "unexpected: {err}");
    // Valid ticket, wrong presenter: descriptor key must equal the grant.
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    let (other, _) = join_test_peer("joiner-1");
    let err = state.join_with_invite(other, &invite).unwrap_err();
    assert_eq!(
        err,
        "Invite node key does not match the announced descriptor"
    );
    assert!(state.get_active_peers().is_empty());
    drop(state);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn verified_join_ticket_is_single_use_per_admission() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    let (state, root) = join_test_state("joinonce");
    let (peer, peer_key) = join_test_peer("joiner-1");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert!(state.join_with_invite(peer.clone(), &invite).is_ok());
    // Same admission re-presents the spent ticket: grace rejoin, still
    // probationary, no duplicate routing entry.
    assert_eq!(state.join_with_invite(peer.clone(), &invite).unwrap(), 1);
    assert!(state.is_probationary("joiner-1"));
    // Same key under a NEW operator id is a new admission: 409 stands.
    // (Signed with the original key so only the id differs.)
    let (mut renamed, _) = join_test_peer("joiner-2");
    renamed.signing_pk_hex = peer.signing_pk_hex.clone();
    renamed.timestamp_utc = Utc::now().timestamp() as u64;
    renamed.sign(&peer_key);
    let err = state.join_with_invite(renamed, &invite).unwrap_err();
    assert_eq!(err, "Join invite was already spent");
    // Grace survives restarts: membership + spend both persist.
    drop(state);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    assert!(reopened.join_with_invite(peer, &invite).is_ok());
    assert!(reopened.is_probationary("joiner-1"));
    drop(reopened);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn grace_rejoin_after_lapse_keeps_probation_clock() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    let (state, root) = join_test_state("joinlapse");
    let (peer, peer_key) = join_test_peer("joiner-1");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 7200).unwrap();
    assert!(state.join_with_invite(peer.clone(), &invite).is_ok());
    drop(state);
    // 25 h pass with no refresh: served time, but lapsed.
    backdate_membership(&root, "joiner-1", 90_000, 90_000);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    // Simulate the 24 h routing eviction (membership survives it).
    lock_or_recover(&reopened.peer_routing_table, "peer_routing_table").remove("joiner-1");
    let mut fresh = peer.clone();
    fresh.timestamp_utc = Utc::now().timestamp() as u64;
    fresh.sign(&peer_key);
    let err = reopened.refresh_peer_join(fresh.clone()).unwrap_err();
    assert!(err.starts_with("Unknown joiner"), "unexpected: {err}");
    // Same ticket re-admits without an admin round-trip.
    assert_eq!(reopened.join_with_invite(peer.clone(), &invite).unwrap(), 1);
    // Probation clock survived the lapse: time served + fresh
    // liveness graduates immediately.
    assert_eq!(
        reopened.refresh_peer_join(fresh).unwrap(),
        MembershipStatus::Full
    );
    assert!(!reopened.is_probationary("joiner-1"));
    drop(reopened);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn join_refresh_extends_own_entry_only() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    let (state, root) = join_test_state("joinrefresh");
    let (peer, peer_key) = join_test_peer("joiner-1");
    // Unknown joiners cannot refresh their way in.
    let err = state.refresh_peer_join(peer.clone()).unwrap_err();
    assert!(err.starts_with("Unknown joiner"), "unexpected: {err}");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert!(state.join_with_invite(peer.clone(), &invite).is_ok());
    // Same operator id, different node key: not our entry.
    let (mut impostor, impostor_key) = join_test_peer("joiner-1");
    impostor.sign(&impostor_key);
    let err = state.refresh_peer_join(impostor).unwrap_err();
    assert!(err.starts_with("Unknown joiner"), "unexpected: {err}");
    // Control: the key holder refreshes and stays probationary (time
    // not yet served under the default 24 h probation).
    let mut fresh = peer.clone();
    fresh.timestamp_utc = Utc::now().timestamp() as u64;
    fresh.sign(&peer_key);
    assert_eq!(
        state.refresh_peer_join(fresh).unwrap(),
        MembershipStatus::Probation
    );
    assert!(state.is_probationary("joiner-1"));
    drop(state);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn probation_graduation_needs_time_and_liveness() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    std::env::set_var("CIPHERVAULT_PROBATION_SECS", "60");
    std::env::set_var("CIPHERVAULT_JOIN_LIVENESS_GRACE_SECS", "60");
    let (state, root) = join_test_state("joingraduate");
    let (peer, peer_key) = join_test_peer("joiner-1");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert!(state.join_with_invite(peer.clone(), &invite).is_ok());
    drop(state);
    // Time served but silent beyond the grace window: no graduation.
    backdate_membership(&root, "joiner-1", 61, 61);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    let views = reopened.membership_snapshot();
    assert_eq!(views[0].status, MembershipStatus::Probation);
    // A fresh proof of life graduates: time served, liveness now.
    let mut fresh = peer.clone();
    fresh.timestamp_utc = Utc::now().timestamp() as u64;
    fresh.sign(&peer_key);
    assert_eq!(
        reopened.refresh_peer_join(fresh).unwrap(),
        MembershipStatus::Full
    );
    assert!(!reopened.is_probationary("joiner-1"));
    let views = reopened.membership_snapshot();
    assert_eq!(views[0].status, MembershipStatus::Full);
    assert!(views[0].graduated_utc.is_some());
    drop(reopened);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    std::env::remove_var("CIPHERVAULT_PROBATION_SECS");
    std::env::remove_var("CIPHERVAULT_JOIN_LIVENESS_GRACE_SECS");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn heartbeat_liveness_graduates_served_probation() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    std::env::set_var("CIPHERVAULT_PROBATION_SECS", "60");
    let (state, root) = join_test_state("joinheartbeat");
    let (peer, _) = join_test_peer("joiner-1");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert!(state.join_with_invite(peer, &invite).is_ok());
    // Early heartbeat: liveness noted, still probationary.
    state.note_peer_heartbeat("joiner-1");
    assert!(state.is_probationary("joiner-1"));
    drop(state);
    backdate_membership(&root, "joiner-1", 61, 61);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    reopened.note_peer_heartbeat("joiner-1");
    assert!(!reopened.is_probationary("joiner-1"));
    drop(reopened);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    std::env::remove_var("CIPHERVAULT_PROBATION_SECS");
    fs::remove_dir_all(root).unwrap();
}

/// Regression for the 2026-11 fleet outage: every route expired 24 h after
/// its announce, so the live mesh fell back to `unknown_sender` drops. A
/// verified heartbeat must now keep the route alive past the descriptor
/// TTL, in memory and across a restart, while a silent peer still expires.
#[test]
fn verified_heartbeats_keep_routes_alive_past_descriptor_ttl() {
    let _guard = join_test_guard();
    let (state, root) = join_test_state("routelive");
    let (peer, peer_key) = join_test_peer("peer-live");
    assert_eq!(state.register_peer(peer.clone()).unwrap(), 1);
    let now = Utc::now().timestamp() as u64;
    let expired = now - PEER_ROUTE_TTL_SECS - 3600;
    // The announce is 25 h old (re-signed, so only its age differs).
    let mut aged = peer.clone();
    aged.timestamp_utc = expired;
    aged.sign(&peer_key);
    let age_route = |state: &OperatorState| {
        lock_or_recover(&state.peer_routing_table, "peer_routing_table")
            .insert("peer-live".into(), aged.clone());
    };

    // No liveness for 25 h either: the route expires (pre-fix behaviour
    // for silent peers is kept).
    age_route(&state);
    lock_or_recover(&state.peer_membership, "peer_membership")
        .get_mut("peer-live")
        .unwrap()
        .last_seen_utc = expired;
    assert!(state.get_active_peers().is_empty());

    // A verified heartbeat keeps the same aged route alive.
    age_route(&state);
    state.note_peer_heartbeat("peer-live");
    assert_eq!(state.get_active_peers().len(), 1);
    assert!(state.is_routing_member("peer-live"));

    // The heartbeat's liveness was persisted, so a restart keeps the route.
    let snapshot = lock_or_recover(&state.peer_routing_table, "peer_routing_table").clone();
    state.persist_peer_routing_table(&snapshot).unwrap();
    drop(state);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    assert_eq!(reopened.get_active_peers().len(), 1);
    drop(reopened);

    // Silent for 25 h before the restart: the aged route is dropped at load.
    backdate_membership(&root, "peer-live", 90_000, 90_000);
    let reopened = legacy_state(
        "test-op".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    assert!(reopened.get_active_peers().is_empty());
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

/// Routed peers meshed before membership records existed get a Full record
/// on their first verified heartbeat, so liveness can keep them routed.
#[test]
fn heartbeat_records_liveness_for_unrecorded_routed_peer() {
    let _guard = join_test_guard();
    let (state, root) = join_test_state("routenorecord");
    let (peer, _) = join_test_peer("legacy-peer");
    assert_eq!(state.register_peer(peer).unwrap(), 1);
    lock_or_recover(&state.peer_membership, "peer_membership").remove("legacy-peer");
    state.note_peer_heartbeat("legacy-peer");
    assert!(!state.is_probationary("legacy-peer"));
    let views = state.membership_snapshot();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].status, MembershipStatus::Full);
    assert!(views[0].last_seen_utc.is_some());
    let raw = fs::read_to_string(root.join("peer-membership.json")).unwrap();
    assert!(
        raw.contains("legacy-peer"),
        "record must be persisted: {raw}"
    );
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn control_announce_promotes_probation_to_full() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    let (state, root) = join_test_state("joinpromote");
    let (peer, _) = join_test_peer("joiner-1");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert!(state.join_with_invite(peer.clone(), &invite).is_ok());
    assert!(state.is_probationary("joiner-1"));
    // An admin announce is an explicit trust grant: probation ends now.
    assert!(state.register_peer(peer).is_ok());
    assert!(!state.is_probationary("joiner-1"));
    let views = state.membership_snapshot();
    assert_eq!(views[0].status, MembershipStatus::Full);
    drop(state);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn graduate_peer_admin_override() {
    let _guard = join_test_guard();
    let fleet = ciphervault_crypto::generate_signing_key();
    std::env::set_var(
        "CIPHERVAULT_FLEET_KEY",
        hex::encode(fleet.verifying_key().to_bytes()),
    );
    let (state, root) = join_test_state("joingrad");
    let (peer, _) = join_test_peer("joiner-1");
    let invite = JoinInvite::issue(&fleet, peer.signing_pk_hex.clone(), 3600).unwrap();
    assert!(state.join_with_invite(peer, &invite).is_ok());
    assert!(state.graduate_peer("joiner-1").unwrap());
    assert!(!state.is_probationary("joiner-1"));
    assert!(!state.graduate_peer("unknown-node").unwrap());
    drop(state);
    std::env::remove_var("CIPHERVAULT_FLEET_KEY");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn test_operator_allows_v1_to_pq_transition_with_the_same_root() {
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::{
        to_canonical_cbor, DeviceCertificate, GenesisRecord, HeadRecord, HEAD_RECORD_VERSION_PQ,
        PROTOCOL_VERSION_PQ,
    };

    let root = std::env::temp_dir().join(format!("cv-pq-transition-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key);
    let vault_id = vec![0x42u8; 32];
    let locator_hex = "a".repeat(64);

    let root_material = RecoverySecret::generate();
    let r_v1 = root_material.derive_recovery_signing_key().unwrap();
    let (_, r_v1_enc) = root_material.derive_recovery_encryption_keys().unwrap();

    let mut genesis_v1 = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_v1.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: r_v1_enc.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis_v1.sign(&r_v1).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&genesis_v1).unwrap())
        .is_ok());

    let dev_v1 = ciphervault_crypto::generate_signing_key();
    let mut cert_v1 = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        certificate_id: vec![2u8; 32],
        device_signing_pk: dev_v1.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert_v1.sign(&r_v1).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&cert_v1).unwrap())
        .is_ok());

    let mut head_v1 = HeadRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        snapshot_id: vec![0xAA; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![0xBB; 32],
        device_id: vec![0xCC; 32],
        device_counter: 1,
        authority_generation: None,
        signature: Vec::new(),
    };
    head_v1.sign(&dev_v1).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&head_v1).unwrap())
        .is_ok());

    // The v2 genesis shares the v1 Ed25519 root half, so the operator may
    // transition this locator to CV-PQ-1.
    let r_v2 = root_material.derive_recovery_pq_signing_key().unwrap();
    let (_, r_v2_enc) = root_material.derive_recovery_pq_encryption_keys().unwrap();
    let mut genesis_v2 = GenesisRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_v2.to_verifying_bytes(),
        recovery_encryption_pk: r_v2_enc.to_bytes(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 2,
        creation_nonce: vec![3u8; 32],
        signature: Vec::new(),
    };
    genesis_v2.sign_pq(&r_v2).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&genesis_v2).unwrap())
        .is_ok());

    let dev_v2 = ciphervault_crypto::pq::HybridSigningKey::from_ed25519(
        ciphervault_crypto::generate_signing_key(),
    );
    let mut cert_v2 = DeviceCertificate {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.clone(),
        certificate_id: vec![4u8; 32],
        device_signing_pk: dev_v2.to_verifying_bytes(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 2,
        signature: Vec::new(),
    };
    cert_v2.sign_pq(&r_v2).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&cert_v2).unwrap())
        .is_ok());

    let mut head_v3 = HeadRecord {
        version: HEAD_RECORD_VERSION_PQ,
        vault_id: vault_id.clone(),
        snapshot_id: vec![0xDD; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![0xEE; 32],
        device_id: vec![0xFF; 32],
        device_counter: 2,
        authority_generation: Some(1),
        signature: Vec::new(),
    };
    head_v3.sign_pq(&dev_v2).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&head_v3).unwrap())
        .is_ok());

    // Once the locator is PQ, a classical head is rejected.
    let mut late_v1 = head_v1.clone();
    late_v1.device_counter = 3;
    late_v1.sign(&dev_v1).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&late_v1).unwrap())
        .is_err());

    // A different offline root cannot transition this locator.
    let rogue = RecoverySecret::generate();
    let rogue_pq = rogue.derive_recovery_pq_signing_key().unwrap();
    let (_, rogue_enc) = rogue.derive_recovery_pq_encryption_keys().unwrap();
    let mut rogue_genesis = genesis_v2.clone();
    rogue_genesis.recovery_signing_pk = rogue_pq.to_verifying_bytes();
    rogue_genesis.recovery_encryption_pk = rogue_enc.to_bytes();
    rogue_genesis.signature.clear();
    rogue_genesis.sign_pq(&rogue_pq).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&rogue_genesis).unwrap())
        .is_err());

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

/// PQ-MIG-01: `migrate pq` re-roots the vault on a new device key, so the first
/// PQ push reaches the operator over that device's session. The test above
/// appends without a caller and never exercised the caller check, and the
/// operator rejected the same-root PQ genesis as an unauthorized caller. The
/// locator then stayed legacy and refused the PQ certificate, envelope and
/// head, so no migrated vault could publish its PQ recovery path.
#[test]
fn pq_transition_is_accepted_from_the_migrating_device_session() {
    use ciphervault_crypto::pq::{verification_ed25519_half, HybridSigningKey};
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::{
        to_canonical_cbor, DeviceCertificate, GenesisRecord, HeadRecord, HEAD_RECORD_VERSION_PQ,
        PROTOCOL_VERSION_PQ,
    };

    let root = std::env::temp_dir().join(format!("cv-pq-mig-caller-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    let vault_id = vec![0x51u8; 32];
    let locator_hex = "c".repeat(64);
    let append = |record: Vec<u8>, caller: &[u8; 32]| {
        state.append_authorized_recovery_record(&locator_hex, &record, Some(caller))
    };

    // A legacy vault pushed by its legacy device.
    let root_material = RecoverySecret::generate();
    let r_v1 = root_material.derive_recovery_signing_key().unwrap();
    let (_, r_v1_enc) = root_material.derive_recovery_encryption_keys().unwrap();
    let dev_v1 = ciphervault_crypto::generate_signing_key();
    let dev_v1_session = dev_v1.verifying_key().to_bytes();
    let mut genesis_v1 = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_v1.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: r_v1_enc.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis_v1.sign(&r_v1).unwrap();
    append(to_canonical_cbor(&genesis_v1).unwrap(), &dev_v1_session).unwrap();
    let mut cert_v1 = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        certificate_id: vec![2u8; 32],
        device_signing_pk: dev_v1_session.to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert_v1.sign(&r_v1).unwrap();
    append(to_canonical_cbor(&cert_v1).unwrap(), &dev_v1_session).unwrap();

    // `migrate pq`: same offline root, new hybrid device key.
    let dev_v2 = HybridSigningKey::from_ed25519(ciphervault_crypto::generate_signing_key());
    let dev_v2_session = verification_ed25519_half(&dev_v2.to_verifying_bytes()).unwrap();
    let r_v2 = root_material.derive_recovery_pq_signing_key().unwrap();
    let (_, r_v2_enc) = root_material.derive_recovery_pq_encryption_keys().unwrap();

    // A different root is still refused, even from the migrating session.
    let rogue = RecoverySecret::generate();
    let rogue_pq = rogue.derive_recovery_pq_signing_key().unwrap();
    let (_, rogue_enc) = rogue.derive_recovery_pq_encryption_keys().unwrap();
    let mut rogue_genesis = GenesisRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.clone(),
        recovery_signing_pk: rogue_pq.to_verifying_bytes(),
        recovery_encryption_pk: rogue_enc.to_bytes(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 2,
        creation_nonce: vec![9u8; 32],
        signature: Vec::new(),
    };
    rogue_genesis.sign_pq(&rogue_pq).unwrap();
    assert!(append(to_canonical_cbor(&rogue_genesis).unwrap(), &dev_v2_session).is_err());

    let mut genesis_v2 = GenesisRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_v2.to_verifying_bytes(),
        recovery_encryption_pk: r_v2_enc.to_bytes(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 2,
        creation_nonce: vec![3u8; 32],
        signature: Vec::new(),
    };
    genesis_v2.sign_pq(&r_v2).unwrap();
    append(to_canonical_cbor(&genesis_v2).unwrap(), &dev_v2_session)
        .expect("the same-root PQ genesis must be accepted from the migrating device session");

    let mut cert_v2 = DeviceCertificate {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.clone(),
        certificate_id: vec![4u8; 32],
        device_signing_pk: dev_v2.to_verifying_bytes(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 2,
        signature: Vec::new(),
    };
    cert_v2.sign_pq(&r_v2).unwrap();
    append(to_canonical_cbor(&cert_v2).unwrap(), &dev_v2_session)
        .expect("the PQ certificate must be accepted once the locator is PQ");

    let mut head_v3 = HeadRecord {
        version: HEAD_RECORD_VERSION_PQ,
        vault_id: vault_id.clone(),
        snapshot_id: vec![0xDD; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![0xEE; 32],
        device_id: vec![0xFF; 32],
        device_counter: 2,
        authority_generation: Some(1),
        signature: Vec::new(),
    };
    head_v3.sign_pq(&dev_v2).unwrap();
    append(to_canonical_cbor(&head_v3).unwrap(), &dev_v2_session)
        .expect("the PQ head must be accepted from the certified device");

    // The relaxation covers only the genesis transition: an uncertified
    // session still cannot write a record to the transitioned locator.
    let stranger = ciphervault_crypto::generate_signing_key()
        .verifying_key()
        .to_bytes();
    let mut head_v3_next = head_v3.clone();
    head_v3_next.device_counter = 3;
    head_v3_next.signature.clear();
    head_v3_next.sign_pq(&dev_v2).unwrap();
    let refused = append(to_canonical_cbor(&head_v3_next).unwrap(), &stranger).unwrap_err();
    assert!(refused.contains("Caller session key"), "{refused}");

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn duplicate_recovery_records_are_idempotent() {
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::to_canonical_cbor;

    let root = std::env::temp_dir().join(format!("cv-pq-dedupe-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key);
    let vault_id = vec![0x42u8; 32];
    let locator_hex = "b".repeat(64);

    let root_material = RecoverySecret::generate();
    let r_sk = root_material.derive_recovery_signing_key().unwrap();
    let (_, r_enc) = root_material.derive_recovery_encryption_keys().unwrap();

    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_sk.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: r_enc.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&r_sk).unwrap();
    let genesis_cbor = to_canonical_cbor(&genesis).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &genesis_cbor)
        .is_ok());
    assert!(state
        .append_recovery_record(&locator_hex, &genesis_cbor)
        .is_ok());
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 1);

    let device = ciphervault_crypto::generate_signing_key();
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        certificate_id: vec![2u8; 32],
        device_signing_pk: device.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert.sign(&r_sk).unwrap();
    let cert_cbor = to_canonical_cbor(&cert).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &cert_cbor)
        .is_ok());
    assert!(state
        .append_recovery_record(&locator_hex, &cert_cbor)
        .is_ok());
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 2);

    let mut head = HeadRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        snapshot_id: vec![0xAA; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![0xBB; 32],
        device_id: vec![0xCC; 32],
        device_counter: 1,
        authority_generation: None,
        signature: Vec::new(),
    };
    head.sign(&device).unwrap();
    let head_cbor = to_canonical_cbor(&head).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &head_cbor)
        .is_ok());
    assert!(state
        .append_recovery_record(&locator_hex, &head_cbor)
        .is_ok());
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 3);

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn compact_recovery_log_drops_superseded_records_and_keeps_appends_working() {
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::{compute_digest, to_canonical_cbor, CompactedRecoveryLog};

    let root = std::env::temp_dir().join(format!("cv-pq-compact-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key);
    let vault_id = vec![0x42u8; 32];
    let locator_hex = "c".repeat(64);

    let root_material = RecoverySecret::generate();
    let r_sk = root_material.derive_recovery_signing_key().unwrap();
    let (_, r_enc) = root_material.derive_recovery_encryption_keys().unwrap();

    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_sk.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: r_enc.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&r_sk).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&genesis).unwrap())
        .is_ok());

    let device = ciphervault_crypto::generate_signing_key();
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        certificate_id: vec![2u8; 32],
        device_signing_pk: device.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert.sign(&r_sk).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&cert).unwrap())
        .is_ok());

    let mut heads = Vec::new();
    for counter in 1..=4u64 {
        let mut head = HeadRecord {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            snapshot_id: vec![counter as u8; 32],
            parent_snapshot_ids: Vec::new(),
            closure_digest: vec![7u8; 32],
            device_id: vec![0xCC; 32],
            device_counter: counter,
            authority_generation: None,
            signature: Vec::new(),
        };
        head.sign(&device).unwrap();
        assert!(state
            .append_recovery_record(&locator_hex, &to_canonical_cbor(&head).unwrap())
            .is_ok());
        heads.push(head);
    }
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 6);

    let retained = vec![
        compute_digest(&to_canonical_cbor(&genesis).unwrap()).to_vec(),
        compute_digest(&to_canonical_cbor(&cert).unwrap()).to_vec(),
        compute_digest(&to_canonical_cbor(&heads[3]).unwrap()).to_vec(),
    ];
    let mut commitment = CompactedRecoveryLog {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        retained_record_cids: retained,
        created_at_utc: 10,
        signature: Vec::new(),
    };
    commitment.sign(&r_sk).unwrap();

    let mut tampered = commitment.clone();
    tampered.retained_record_cids[0][0] ^= 1;
    tampered.signature.clear();
    assert!(state
        .compact_recovery_log(&locator_hex, &to_canonical_cbor(&tampered).unwrap())
        .is_err());

    let (retained_count, _bytes) = state
        .compact_recovery_log(&locator_hex, &to_canonical_cbor(&commitment).unwrap())
        .unwrap();
    assert_eq!(retained_count, 4);
    let compacted = state.get_recovery_records(&locator_hex);
    assert_eq!(compacted.len(), 4);
    assert!(!compacted
        .iter()
        .any(|r| *r == to_canonical_cbor(&heads[0]).unwrap()));

    // The compacted log still accepts new appends and re-finds the genesis.
    let mut head5 = HeadRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        snapshot_id: vec![9u8; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![8u8; 32],
        device_id: vec![0xCC; 32],
        device_counter: 5,
        authority_generation: None,
        signature: Vec::new(),
    };
    head5.sign(&device).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&head5).unwrap())
        .is_ok());
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 5);

    // Replaying the old (valid) commitment after a newer head must fail: it
    // would drop head5 and roll the log back.
    assert!(state
        .compact_recovery_log(&locator_hex, &to_canonical_cbor(&commitment).unwrap())
        .is_err());

    // A commitment that drops the genesis is rejected.
    let mut no_genesis = commitment.clone();
    no_genesis.retained_record_cids =
        vec![compute_digest(&to_canonical_cbor(&heads[3]).unwrap()).to_vec()];
    no_genesis.signature.clear();
    no_genesis.sign(&r_sk).unwrap();
    assert!(state
        .compact_recovery_log(&locator_hex, &to_canonical_cbor(&no_genesis).unwrap())
        .is_err());

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn expiry_removes_envelopes_and_objects_and_returns_a_verifiable_receipt() {
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::{compute_digest, to_canonical_cbor, EpochEnvelope, ExpiryCommitment};

    let root = std::env::temp_dir().join(format!("cv-pq-expire-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key.clone());
    let vault_id = vec![0x52u8; 32];
    let locator_hex = "d".repeat(64);
    let locator_bytes = hex::decode(&locator_hex).unwrap();

    let root_material = RecoverySecret::generate();
    let r_sk = root_material.derive_recovery_signing_key().unwrap();
    let (_, r_enc) = root_material.derive_recovery_encryption_keys().unwrap();

    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_sk.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: r_enc.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&r_sk).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&genesis).unwrap())
        .is_ok());

    let device = ciphervault_crypto::generate_signing_key();
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        certificate_id: vec![2u8; 32],
        device_signing_pk: device.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert.sign(&r_sk).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&cert).unwrap())
        .is_ok());

    let mut envelope = EpochEnvelope {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        epoch: 1,
        recipient_fingerprint: vec![0x77u8; 32],
        sealed_epoch_key: vec![0x88u8; 96],
        created_at_utc: 1,
        signer_device_id: vec![0xCCu8; 32],
        signature: Vec::new(),
    };
    envelope.sign(&device).unwrap();
    let envelope_record = to_canonical_cbor(&envelope).unwrap();
    assert!(state
        .append_recovery_record(&locator_hex, &envelope_record)
        .is_ok());

    for counter in 1..=3u64 {
        let mut head = HeadRecord {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            snapshot_id: vec![counter as u8; 32],
            parent_snapshot_ids: Vec::new(),
            closure_digest: vec![7u8; 32],
            device_id: vec![0xCCu8; 32],
            device_counter: counter,
            authority_generation: None,
            signature: Vec::new(),
        };
        head.sign(&device).unwrap();
        assert!(state
            .append_recovery_record(&locator_hex, &to_canonical_cbor(&head).unwrap())
            .is_ok());
    }

    let payload = b"old snapshot object ciphertext";
    let object_cid = compute_digest(payload);
    let object_hex = hex::encode(object_cid);
    state.put_object(&object_hex, payload).unwrap();

    let envelope_cid = compute_digest(&envelope_record);
    let mut commitment = ExpiryCommitment {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        locator: locator_bytes,
        snapshot_ids: vec![vec![1u8; 32]],
        epochs: vec![1],
        envelope_cids: vec![envelope_cid.to_vec()],
        object_cids: vec![object_cid.to_vec()],
        created_at_utc: 10,
        signature: Vec::new(),
    };
    commitment.sign(&r_sk).unwrap();

    // The active head (snapshot 3) cannot be retired.
    let mut active = commitment.clone();
    active.snapshot_ids = vec![vec![3u8; 32]];
    active.signature.clear();
    active.sign(&r_sk).unwrap();
    assert!(state
        .expire_recovery_records(&locator_hex, &to_canonical_cbor(&active).unwrap())
        .is_err());

    // Genesis/head/certificate records are not envelopes and cannot be named.
    let mut authority = commitment.clone();
    authority.envelope_cids = vec![compute_digest(&to_canonical_cbor(&genesis).unwrap()).to_vec()];
    authority.object_cids.clear();
    authority.signature.clear();
    authority.sign(&r_sk).unwrap();
    assert!(state
        .expire_recovery_records(&locator_hex, &to_canonical_cbor(&authority).unwrap())
        .is_err());

    let commitment_bytes = to_canonical_cbor(&commitment).unwrap();
    let receipt = state
        .expire_recovery_records(&locator_hex, &commitment_bytes)
        .unwrap();
    assert_eq!(receipt.deleted_envelopes, vec![envelope_cid.to_vec()]);
    assert_eq!(receipt.deleted_objects, vec![object_cid.to_vec()]);
    receipt.verify(&op_key.verifying_key().to_bytes()).unwrap();
    assert!(!state
        .get_recovery_records(&locator_hex)
        .iter()
        .any(|r| r.as_slice() == envelope_record.as_slice()));
    assert!(state.get_object(&object_hex).is_none());
    assert!(state.put_object(&object_hex, payload).is_err());
    assert!(state.is_object_expired(&object_hex));

    // Re-applying the same commitment is idempotent and reports the targets
    // as already absent; nothing is deleted twice.
    let replay = state
        .expire_recovery_records(&locator_hex, &commitment_bytes)
        .unwrap();
    assert!(replay.deleted_envelopes.is_empty());
    assert!(replay
        .already_absent
        .iter()
        .any(|cid| cid.as_slice() == object_cid.as_slice()));

    // Tombstones and the rewritten log survive an operator restart.
    drop(state);
    let reopened = legacy_state("test".into(), root.clone(), op_key);
    assert!(reopened.is_object_expired(&object_hex));
    assert!(reopened.get_object(&object_hex).is_none());
    assert!(!reopened
        .get_recovery_records(&locator_hex)
        .iter()
        .any(|r| r.as_slice() == envelope_record.as_slice()));

    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

/// Files under `dir` (recursively) whose bytes contain `needle`.
fn files_containing(dir: &std::path::Path, needle: &[u8]) -> Vec<std::path::PathBuf> {
    let mut hits = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return hits;
    };
    for entry in entries.filter_map(|entry| entry.ok()) {
        let path = entry.path();
        if path.is_dir() {
            hits.extend(files_containing(&path, needle));
        } else if let Ok(bytes) = fs::read(&path) {
            if bytes.windows(needle.len()).any(|window| window == needle) {
                hits.push(path);
            }
        }
    }
    hits
}

/// PQ-EXP-03: an expiry receipt that reports an envelope as deleted must not
/// leave a copy of that envelope in a rollback backup (`.pre-expire`) or in a
/// compaction backup (`.pre-compact`) that predates the expiry.
#[test]
fn expiry_leaves_no_copy_of_a_deleted_envelope_on_disk() {
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::{
        compute_digest, to_canonical_cbor, CompactedRecoveryLog, EpochEnvelope, ExpiryCommitment,
    };

    let root = std::env::temp_dir().join(format!("cv-pq-expire-disk-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key);
    let vault_id = vec![0x53u8; 32];
    let locator_hex = "c".repeat(64);
    let locator_bytes = hex::decode(&locator_hex).unwrap();

    let root_material = RecoverySecret::generate();
    let r_sk = root_material.derive_recovery_signing_key().unwrap();
    let (_, r_enc) = root_material.derive_recovery_encryption_keys().unwrap();
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        recovery_signing_pk: r_sk.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: r_enc.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![3u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&r_sk).unwrap();
    let genesis_record = to_canonical_cbor(&genesis).unwrap();
    state
        .append_recovery_record(&locator_hex, &genesis_record)
        .unwrap();

    let device = ciphervault_crypto::generate_signing_key();
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        certificate_id: vec![4u8; 32],
        device_signing_pk: device.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert.sign(&r_sk).unwrap();
    let cert_record = to_canonical_cbor(&cert).unwrap();
    state
        .append_recovery_record(&locator_hex, &cert_record)
        .unwrap();

    let mut envelope = EpochEnvelope {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        epoch: 1,
        recipient_fingerprint: vec![0x71u8; 32],
        sealed_epoch_key: vec![0x81u8; 96],
        created_at_utc: 1,
        signer_device_id: vec![0xCDu8; 32],
        signature: Vec::new(),
    };
    envelope.sign(&device).unwrap();
    let envelope_record = to_canonical_cbor(&envelope).unwrap();
    state
        .append_recovery_record(&locator_hex, &envelope_record)
        .unwrap();

    let mut heads = Vec::new();
    for counter in 1..=3u64 {
        let mut head = HeadRecord {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            snapshot_id: vec![counter as u8; 32],
            parent_snapshot_ids: Vec::new(),
            closure_digest: vec![7u8; 32],
            device_id: vec![0xCDu8; 32],
            device_counter: counter,
            authority_generation: None,
            signature: Vec::new(),
        };
        head.sign(&device).unwrap();
        let bytes = to_canonical_cbor(&head).unwrap();
        state.append_recovery_record(&locator_hex, &bytes).unwrap();
        heads.push(bytes);
    }

    // Compaction keeps the envelope and drops the two older heads, leaving a
    // `.pre-compact` rollback copy that still holds the envelope bytes.
    let mut compaction = CompactedRecoveryLog {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        retained_record_cids: vec![
            compute_digest(&genesis_record).to_vec(),
            compute_digest(&cert_record).to_vec(),
            compute_digest(&envelope_record).to_vec(),
            compute_digest(&heads[2]).to_vec(),
        ],
        created_at_utc: 5,
        signature: Vec::new(),
    };
    compaction.sign(&r_sk).unwrap();
    state
        .compact_recovery_log(&locator_hex, &to_canonical_cbor(&compaction).unwrap())
        .unwrap();

    let mut commitment = ExpiryCommitment {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.clone(),
        locator: locator_bytes,
        snapshot_ids: vec![vec![1u8; 32]],
        epochs: vec![1],
        envelope_cids: vec![compute_digest(&envelope_record).to_vec()],
        object_cids: Vec::new(),
        created_at_utc: 10,
        signature: Vec::new(),
    };
    commitment.sign(&r_sk).unwrap();
    let commitment_bytes = to_canonical_cbor(&commitment).unwrap();
    let receipt = state
        .expire_recovery_records(&locator_hex, &commitment_bytes)
        .unwrap();
    assert_eq!(
        receipt.deleted_envelopes,
        vec![compute_digest(&envelope_record).to_vec()]
    );

    let leftovers = files_containing(&root, &envelope_record);
    assert!(
        leftovers.is_empty(),
        "expired envelope bytes are still on disk in {leftovers:?}"
    );

    // A retried (idempotent) expiry still converges to no on-disk copy, and
    // also clears a rollback copy left by an older release or a crash.
    let stale = root
        .join("recovery")
        .join(format!("{locator_hex}.pre-expire"));
    fs::write(&stale, &envelope_record).unwrap();
    state
        .expire_recovery_records(&locator_hex, &commitment_bytes)
        .unwrap();
    assert!(files_containing(&root, &envelope_record).is_empty());
    // The live log still serves the retained authority records.
    let records = state.get_recovery_records(&locator_hex);
    assert!(records
        .iter()
        .any(|r| r.as_slice() == genesis_record.as_slice()));
    assert!(records.iter().any(|r| r.as_slice() == heads[2].as_slice()));

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

/// COMPACT-01 fixture: a legacy locator log holding a genesis, a device
/// certificate, one epoch envelope and three heads, and a signed compaction
/// that keeps everything except the two older heads.
struct CompactionFixture {
    root: PathBuf,
    state: OperatorState,
    locator_hex: String,
    vault_id: Vec<u8>,
    recovery_key: SigningKey,
    records: Vec<Vec<u8>>,
    envelope: Vec<u8>,
    compaction: Vec<u8>,
}

impl CompactionFixture {
    fn new(tag: &str) -> Self {
        use ciphervault_crypto::RecoverySecret;
        use ciphervault_format::{
            compute_digest, to_canonical_cbor, CompactedRecoveryLog, EpochEnvelope,
        };

        let root =
            std::env::temp_dir().join(format!("cv-compact01-{tag}-{}", rand::random::<u128>()));
        let state = legacy_state(
            "test".into(),
            root.clone(),
            ciphervault_crypto::generate_signing_key(),
        );
        let vault_id = vec![0x5Au8; 32];
        let locator_hex = "d".repeat(64);
        let root_material = RecoverySecret::generate();
        let recovery_key = root_material.derive_recovery_signing_key().unwrap();
        let (_, recovery_encryption) = root_material.derive_recovery_encryption_keys().unwrap();

        let mut genesis = GenesisRecord {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            recovery_signing_pk: recovery_key.verifying_key().to_bytes().to_vec(),
            recovery_encryption_pk: recovery_encryption.as_bytes().to_vec(),
            policy_digest: vec![0u8; 32],
            created_at_utc: 1,
            creation_nonce: vec![5u8; 32],
            signature: Vec::new(),
        };
        genesis.sign(&recovery_key).unwrap();

        let device = ciphervault_crypto::generate_signing_key();
        let mut cert = DeviceCertificate {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            certificate_id: vec![6u8; 32],
            device_signing_pk: device.verifying_key().to_bytes().to_vec(),
            permissions: 1,
            authority_generation: 1,
            issued_at_utc: 1,
            signature: Vec::new(),
        };
        cert.sign(&recovery_key).unwrap();

        let mut envelope = EpochEnvelope {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            epoch: 1,
            recipient_fingerprint: vec![0x72u8; 32],
            sealed_epoch_key: vec![0x82u8; 96],
            created_at_utc: 1,
            signer_device_id: vec![0xCEu8; 32],
            signature: Vec::new(),
        };
        envelope.sign(&device).unwrap();

        let mut records = vec![
            to_canonical_cbor(&genesis).unwrap(),
            to_canonical_cbor(&cert).unwrap(),
            to_canonical_cbor(&envelope).unwrap(),
        ];
        for counter in 1..=3u64 {
            let mut head = HeadRecord {
                version: PROTOCOL_VERSION,
                vault_id: vault_id.clone(),
                snapshot_id: vec![counter as u8; 32],
                parent_snapshot_ids: Vec::new(),
                closure_digest: vec![7u8; 32],
                device_id: vec![0xCEu8; 32],
                device_counter: counter,
                authority_generation: None,
                signature: Vec::new(),
            };
            head.sign(&device).unwrap();
            records.push(to_canonical_cbor(&head).unwrap());
        }
        for record in &records {
            state.append_recovery_record(&locator_hex, record).unwrap();
        }

        let envelope = records[2].clone();
        let mut compaction = CompactedRecoveryLog {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            retained_record_cids: [&records[0], &records[1], &records[2], &records[5]]
                .iter()
                .map(|record| compute_digest(record).to_vec())
                .collect(),
            created_at_utc: 5,
            signature: Vec::new(),
        };
        compaction.sign(&recovery_key).unwrap();
        let compaction = to_canonical_cbor(&compaction).unwrap();

        Self {
            root,
            state,
            locator_hex,
            vault_id,
            recovery_key,
            records,
            envelope,
            compaction,
        }
    }

    fn log_path(&self) -> PathBuf {
        self.root
            .join("recovery")
            .join(format!("{}.log", self.locator_hex))
    }

    fn copy_path(&self, extension: &str) -> PathBuf {
        self.root
            .join("recovery")
            .join(format!("{}.{extension}", self.locator_hex))
    }

    /// Leaves the files as releases up to 1.0.38 did when they stopped
    /// between the two renames of a log rewrite: the live log moved to
    /// `<locator>.<extension>` and nothing in its place.
    fn stop_between_renames(&self, extension: &str) {
        fs::rename(self.log_path(), self.copy_path(extension)).unwrap();
    }

    /// Expires the fixture's envelope with a recovery-key-signed commitment.
    fn expire_envelope(&self) -> Result<ciphervault_format::ExpiryReceipt, String> {
        use ciphervault_format::{compute_digest, to_canonical_cbor, ExpiryCommitment};

        let mut commitment = ExpiryCommitment {
            version: PROTOCOL_VERSION,
            vault_id: self.vault_id.clone(),
            locator: hex::decode(&self.locator_hex).unwrap(),
            snapshot_ids: vec![vec![1u8; 32]],
            epochs: vec![1],
            envelope_cids: vec![compute_digest(&self.envelope).to_vec()],
            object_cids: Vec::new(),
            created_at_utc: 10,
            signature: Vec::new(),
        };
        commitment.sign(&self.recovery_key).unwrap();
        self.state
            .expire_recovery_records(&self.locator_hex, &to_canonical_cbor(&commitment).unwrap())
    }

    fn finish(self) {
        let Self { root, state, .. } = self;
        drop(state);
        fs::remove_dir_all(root).unwrap();
    }
}

/// A valid genesis for the same vault under a recovery key it never had.
fn foreign_genesis(vault_id: &[u8]) -> Vec<u8> {
    use ciphervault_crypto::RecoverySecret;

    let other = RecoverySecret::generate();
    let key = other.derive_recovery_signing_key().unwrap();
    let (_, encryption) = other.derive_recovery_encryption_keys().unwrap();
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: key.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: encryption.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 2,
        creation_nonce: vec![9u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&key).unwrap();
    ciphervault_format::to_canonical_cbor(&genesis).unwrap()
}

/// COMPACT-01: a compaction stopped after any of its steps leaves the
/// locator's live log on disk, byte for byte, and a retry then completes.
#[test]
fn a_compaction_stopped_after_any_step_leaves_the_live_log_in_place() {
    for step in ["compact:wrote-new-log", "compact:kept-rollback-copy"] {
        let fixture = CompactionFixture::new("stop");
        let before = fs::read(fixture.log_path()).unwrap();

        super::methods_recovery::simulate_crash_at(Some(step));
        let stopped = fixture
            .state
            .compact_recovery_log(&fixture.locator_hex, &fixture.compaction);
        super::methods_recovery::simulate_crash_at(None);
        assert!(
            stopped.is_err(),
            "{step}: the simulated crash must stop the compaction"
        );
        assert_eq!(
            fs::read(fixture.log_path()).ok(),
            Some(before),
            "{step}: the live log must still be on disk, unchanged"
        );

        let (count, _) = fixture
            .state
            .compact_recovery_log(&fixture.locator_hex, &fixture.compaction)
            .unwrap();
        assert_eq!(count, 5, "{step}: four retained records and the commitment");
        fixture.finish();
    }
}

/// COMPACT-01: releases up to 1.0.38 moved the live log to `.pre-compact`
/// (compaction) or `.pre-expire` (expiry) before installing the rewritten
/// one. A log left that way is put back on next use, through either read
/// path, instead of the locator reading as empty.
#[test]
fn a_log_left_between_renames_by_an_older_release_is_restored_on_next_use() {
    for copy in ["pre-compact", "pre-expire"] {
        for paged in [false, true] {
            let fixture = CompactionFixture::new("restore");
            fixture.stop_between_renames(copy);

            let served = if paged {
                fixture
                    .state
                    .get_recovery_page(&fixture.locator_hex, 0)
                    .unwrap()
                    .records
            } else {
                fixture.state.get_recovery_records(&fixture.locator_hex)
            };
            assert_eq!(
                served, fixture.records,
                "{copy} (paged: {paged}): the locator must serve its log, not an empty one"
            );
            assert!(fixture.log_path().exists(), "{copy}: the log is back");
            assert!(
                !fixture.copy_path(copy).exists(),
                "{copy}: the copy became the log"
            );
            fixture.finish();
        }
    }
}

/// COMPACT-01: a locator whose log was missing read as empty, so the first
/// genesis to arrive registered a new recovery authority over it.
#[test]
fn a_locator_left_without_its_log_cannot_be_claimed_by_another_genesis() {
    let fixture = CompactionFixture::new("claim");
    fixture.stop_between_renames("pre-compact");

    let claimed = fixture
        .state
        .append_recovery_record(&fixture.locator_hex, &foreign_genesis(&fixture.vault_id));
    assert!(
        claimed.is_err(),
        "another recovery key must not register on this locator"
    );
    assert_eq!(
        fixture.state.get_recovery_records(&fixture.locator_hex),
        fixture.records
    );
    fixture.finish();
}

/// COMPACT-01: an expiry after an interrupted compaction applies to the
/// restored log, keeps every record it does not expire, and leaves no
/// rollback copy behind.
#[test]
fn an_expiry_after_an_interrupted_compaction_keeps_the_log() {
    use ciphervault_format::compute_digest;

    let fixture = CompactionFixture::new("expire");
    fixture.stop_between_renames("pre-compact");

    let receipt = fixture
        .expire_envelope()
        .expect("the expiry applies to the restored log");
    assert_eq!(
        receipt.deleted_envelopes,
        vec![compute_digest(&fixture.envelope).to_vec()]
    );
    let kept: Vec<Vec<u8>> = fixture
        .records
        .iter()
        .filter(|record| **record != fixture.envelope)
        .cloned()
        .collect();
    let served = fixture.state.get_recovery_records(&fixture.locator_hex);
    assert_eq!(
        served.len(),
        kept.len() + 1,
        "kept records and the commitment"
    );
    assert_eq!(served[..kept.len()], kept[..]);
    assert!(!fixture.copy_path("pre-compact").exists());
    fixture.finish();
}

/// An expiry receipt is a signed statement that records and objects are gone,
/// so the directories they were removed from are flushed first. When a flush
/// fails there is no receipt, and a retry flushes again although the files
/// are already gone.
#[test]
fn an_expiry_receipt_waits_for_the_directory_syncs() {
    use crate::log_store::sync_dir_probe;
    use ciphervault_format::{compute_digest, to_canonical_cbor, ExpiryCommitment};

    let fixture = CompactionFixture::new("expire-sync");
    let recovery = fixture.root.join("recovery");
    let objects = fixture.root.join("objects");
    let object = b"object to expire".to_vec();
    let object_cid = compute_digest(&object).to_vec();
    fixture
        .state
        .put_object(&hex::encode(&object_cid), &object)
        .unwrap();
    let mut commitment = ExpiryCommitment {
        version: PROTOCOL_VERSION,
        vault_id: fixture.vault_id.clone(),
        locator: hex::decode(&fixture.locator_hex).unwrap(),
        snapshot_ids: vec![vec![1u8; 32]],
        epochs: vec![1],
        envelope_cids: vec![compute_digest(&fixture.envelope).to_vec()],
        object_cids: vec![object_cid.clone()],
        created_at_utc: 10,
        signature: Vec::new(),
    };
    commitment.sign(&fixture.recovery_key).unwrap();
    let commitment = to_canonical_cbor(&commitment).unwrap();
    let expire = || {
        fixture
            .state
            .expire_recovery_records(&fixture.locator_hex, &commitment)
    };

    for (dir, name) in [(&objects, "object"), (&recovery, "recovery")] {
        sync_dir_probe::fail_for(Some(dir.clone()));
        let refused = expire().expect_err("no receipt without the sync");
        sync_dir_probe::fail_for(None);
        assert!(
            refused.contains(&format!("syncing the {name} directory")),
            "{refused}"
        );
    }

    // The files are gone by now, but nothing has confirmed it on disk yet.
    sync_dir_probe::take_synced();
    let receipt = expire().expect("the retry completes");
    let synced = sync_dir_probe::take_synced();
    assert!(synced.contains(&objects), "{synced:?}");
    assert!(synced.contains(&recovery), "{synced:?}");
    assert!(receipt.already_absent.contains(&object_cid));
    assert!(!fixture
        .state
        .get_recovery_records(&fixture.locator_hex)
        .contains(&fixture.envelope));
    fixture.finish();
}

/// COMPACT-01: with the log missing and both rollback copies present, nothing
/// on disk says which copy is newer. The locator stays closed until an
/// operator restores one by hand, and neither copy is touched.
#[test]
fn a_locator_with_two_rollback_copies_and_no_log_stays_closed() {
    let fixture = CompactionFixture::new("ambiguous");
    fs::copy(fixture.log_path(), fixture.copy_path("pre-expire")).unwrap();
    fixture.stop_between_renames("pre-compact");

    let refused = fixture
        .state
        .append_recovery_record(&fixture.locator_hex, &foreign_genesis(&fixture.vault_id))
        .expect_err("an ambiguous locator must refuse appends");
    assert!(refused.contains("by hand"), "{refused}");
    assert!(fixture
        .state
        .get_recovery_page(&fixture.locator_hex, 0)
        .is_err());
    assert!(fixture
        .state
        .get_recovery_records(&fixture.locator_hex)
        .is_empty());
    assert!(fixture.expire_envelope().is_err());
    assert!(fixture
        .state
        .compact_recovery_log(&fixture.locator_hex, &fixture.compaction)
        .is_err());
    assert!(!fixture.log_path().exists());
    assert!(fixture.copy_path("pre-compact").exists());
    assert!(fixture.copy_path("pre-expire").exists());
    fixture.finish();
}

#[test]
fn pq_expiry_receipt_is_hybrid_and_covers_the_commitment() {
    use ciphervault_format::{
        compute_digest, to_canonical_cbor, ExpiryCommitment, GenesisRecord, PROTOCOL_VERSION_PQ,
    };

    let root = std::env::temp_dir().join(format!("cv-pq-expire-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key);
    let vault_id = vec![0x62u8; 32];
    let locator_hex = "e".repeat(64);
    let locator = hex::decode(&locator_hex).unwrap();

    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.clone(),
        recovery_signing_pk: state.hybrid_signing_key.to_verifying_bytes(),
        recovery_encryption_pk: vec![0x22u8; 32],
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis.sign_pq(&state.hybrid_signing_key).unwrap();
    state
        .append_recovery_record(&locator_hex, &to_canonical_cbor(&genesis).unwrap())
        .unwrap();

    let payload = b"pq expiry object";
    let object_cid = compute_digest(payload);
    let object_hex = hex::encode(object_cid);
    state.put_object(&object_hex, payload).unwrap();

    let mut commitment = ExpiryCommitment {
        version: PROTOCOL_VERSION_PQ,
        vault_id,
        locator,
        snapshot_ids: vec![vec![1u8; 32]],
        epochs: Vec::new(),
        envelope_cids: Vec::new(),
        object_cids: vec![object_cid.to_vec()],
        created_at_utc: 10,
        signature: Vec::new(),
    };
    commitment.sign_pq(&state.hybrid_signing_key).unwrap();

    let receipt = state
        .expire_recovery_records(&locator_hex, &to_canonical_cbor(&commitment).unwrap())
        .unwrap();
    assert_eq!(receipt.suite, Some(PROTOCOL_VERSION_PQ));
    receipt
        .verify_hybrid(&state.hybrid_signing_key.to_verifying_bytes())
        .unwrap();
    receipt.verify_coverage(&commitment).unwrap();
    assert_eq!(receipt.deleted_objects, vec![object_cid.to_vec()]);
    assert!(state.get_object(&object_hex).is_none());

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn operator_advertises_signed_hybrid_key_and_issues_hybrid_vouchers() {
    use ciphervault_storage::vouchers::WriteVoucher;

    let root = std::env::temp_dir().join(format!("cv-hybrid-op-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), key.clone())
        .with_receipt_suite(ReceiptSuite::Hybrid);

    let info = crate::handlers::build_operator_info(&state);
    assert!(info.verify_identity_signature());
    assert!(info.verify_hybrid_key_signature());
    assert!(!info.operator_hybrid_signing_pk_hex.is_empty());
    let first_pk = info.operator_hybrid_signing_pk_hex.clone();

    // A correctly signed advertisement whose CVSP Ed25519 half does not match
    // the operator identity key is still rejected.
    let other_hybrid = ciphervault_crypto::pq::HybridSigningKey::from_seeds([0x91; 32], [0x92; 32]);
    let mut mismatched = info.clone();
    mismatched.operator_hybrid_signing_pk_hex = hex::encode(other_hybrid.to_verifying_bytes());
    mismatched.operator_hybrid_key_signature_hex =
        hex::encode(ciphervault_crypto::signatures::sign_with_domain(
            &state.signing_key,
            b"operator_hybrid_key",
            &mismatched.hybrid_key_signing_bytes(),
        ));
    assert!(!mismatched.verify_hybrid_key_signature());

    let holder = hex::encode([0x11u8; 32]);
    let voucher = state.issue_voucher(holder.clone(), 1_000, 60).unwrap();
    assert!(voucher.signature_hex.starts_with("cvpq1:"));
    let now = chrono::Utc::now().timestamp() as u64;
    voucher
        .verify(&info.operator_hybrid_signing_pk_hex, now)
        .unwrap();
    state.authorize_write(Some(&voucher), 100).unwrap();

    // A voucher from the legacy Ed25519 key is still honored during cutover.
    let legacy = WriteVoucher::issue(&state.signing_key, holder, 1_000, 60).unwrap();
    assert!(!legacy.signature_hex.starts_with("cvpq1:"));
    let legacy_pk = hex::encode(state.signing_key.verifying_key().to_bytes());
    legacy
        .verify_with_issuers(
            &[
                legacy_pk.as_str(),
                info.operator_hybrid_signing_pk_hex.as_str(),
            ],
            now,
        )
        .unwrap();
    state.authorize_write(Some(&legacy), 100).unwrap();

    // A voucher from neither issuer is rejected.
    let foreign_key = ciphervault_crypto::generate_signing_key();
    let foreign = WriteVoucher::issue(&foreign_key, hex::encode([0x12u8; 32]), 1_000, 60).unwrap();
    assert!(state.authorize_write(Some(&foreign), 100).is_err());

    // The independent ML-DSA seed survives restart, so the CVSP identity is stable.
    drop(state);
    let restarted = legacy_state("test".into(), root.clone(), key);
    let restarted_info = crate::handlers::build_operator_info(&restarted);
    assert_eq!(restarted_info.operator_hybrid_signing_pk_hex, first_pk);
    assert!(restarted_info.verify_hybrid_key_signature());
    drop(restarted);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn v5_operator_slot_loads_and_accepts_a_cvsp_proposal() {
    use ciphervault_chain::{
        ChainSyncEnvelopeV5, ChainSyncMsgV5, HybridConsensusSigner, ProposalMsgV5,
        SovereignLedgerV5, ValidatorSetV5,
    };

    let root = std::env::temp_dir().join(format!("cv-chain-v5-{}", rand::random::<u128>()));
    let chain_dir = root.join("chain");
    let signer = HybridConsensusSigner::from_seeds([7u8; 32], [0x77; 32]);
    let set = ValidatorSetV5::new(vec![signer.validator_key()]).unwrap();
    let ledger = SovereignLedgerV5::create_genesis(
        SOVEREIGN_CHAIN_ID_STR,
        set.clone(),
        &[&signer],
        1_000,
        Some(chain_dir),
    )
    .unwrap();
    let block = ledger.propose_block(&signer, vec![], 1_001, None).unwrap();

    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), key);
    state.set_chain_validators_v5(set);
    assert_eq!(state.chain_hub_height_v5(), Some(0));
    assert!(state.chain_hub_complete_v5());

    let envelope =
        ChainSyncEnvelopeV5::seal(&signer, ChainSyncMsgV5::Proposal(ProposalMsgV5 { block }))
            .unwrap();
    let admission = state.admit_chain_envelope_v5(&envelope);
    let (sender, msg) = match admission {
        ChainAdmissionV5::Admitted { sender, msg } => (sender, msg),
        other => panic!("expected v5 admission, got {other:?}"),
    };
    assert!(matches!(
        state.ingest_chain_msg_v5(sender, msg),
        ciphervault_chain::sync::IngestOutcome::ProposalAccepted { .. }
    ));
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn receipt_suite_legacy_signs_lease_pos_and_voucher_with_the_identity_key() {
    let root = std::env::temp_dir().join(format!("cv-suite-legacy-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("suite-legacy".into(), root.clone(), key);
    assert_eq!(state.receipt_suite, ReceiptSuite::Legacy);

    let identity_pk = state.issuer_pk_hex();
    let lease = state.create_lease(&"a".repeat(64), 100, 30).unwrap();
    assert!(!lease.signature_hex.starts_with("cvpq1:"));
    lease.verify_with_key_hex(&identity_pk).unwrap();

    let data = b"legacy-suite-object";
    let cid = ciphervault_format::compute_digest(data);
    let cid_hex = hex::encode(cid);
    state.put_object(&cid_hex, data).unwrap();
    let nonce = [0x31u8; 32];
    let pos = state.generate_pos_proof(&cid_hex, &nonce).unwrap();
    assert!(!pos.signature_hex.starts_with("cvpq1:"));
    let proof = ciphervault_storage::compute_pos_proof(&cid, &nonce, data);
    pos.verify_with_key_hex(&identity_pk, &proof).unwrap();

    let voucher = state
        .issue_voucher(hex::encode([0x22u8; 32]), 1_000, 60)
        .unwrap();
    assert!(!voucher.signature_hex.starts_with("cvpq1:"));
    let now = chrono::Utc::now().timestamp() as u64;
    voucher.verify(&identity_pk, now).unwrap();

    let info = crate::handlers::build_operator_info(&state);
    assert_eq!(info.receipt_suite, "legacy");
    assert!(info.verify_identity_signature());

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn receipt_suite_hybrid_signs_lease_pos_and_voucher_with_cvpq1() {
    let root = std::env::temp_dir().join(format!("cv-suite-hybrid-{}", rand::random::<u128>()));
    let key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("suite-hybrid".into(), root.clone(), key)
        .with_receipt_suite(ReceiptSuite::Hybrid);
    assert_eq!(state.receipt_suite, ReceiptSuite::Hybrid);
    let hybrid_pk = state.operator_hybrid_pk_hex();

    let lease = state.create_lease(&"b".repeat(64), 100, 30).unwrap();
    assert!(lease.signature_hex.starts_with("cvpq1:"));
    lease.verify_with_key_hex(&hybrid_pk).unwrap();
    // Renewal keeps the configured suite.
    let renewed = state.renew_lease(&lease.lease_id, 30, 100).unwrap();
    assert!(renewed.signature_hex.starts_with("cvpq1:"));

    let data = b"hybrid-suite-object";
    let cid = ciphervault_format::compute_digest(data);
    let cid_hex = hex::encode(cid);
    state.put_object(&cid_hex, data).unwrap();
    let nonce = [0x32u8; 32];
    let pos = state.generate_pos_proof(&cid_hex, &nonce).unwrap();
    assert!(pos.signature_hex.starts_with("cvpq1:"));
    let proof = ciphervault_storage::compute_pos_proof(&cid, &nonce, data);
    pos.verify_with_key_hex(&hybrid_pk, &proof).unwrap();

    let voucher = state
        .issue_voucher(hex::encode([0x23u8; 32]), 1_000, 60)
        .unwrap();
    assert!(voucher.signature_hex.starts_with("cvpq1:"));
    let now = chrono::Utc::now().timestamp() as u64;
    voucher.verify(&hybrid_pk, now).unwrap();

    let info = crate::handlers::build_operator_info(&state);
    assert_eq!(info.receipt_suite, "hybrid");

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

// ---------------------------------------------------------------------------
// WP9: the derived recovery-authorization cache must make exactly the
// decisions a full log scan makes. Every append below after the first is
// served from the cache unless the test forces a rescan.
// ---------------------------------------------------------------------------

fn cache_test_genesis(r_sk: &SigningKey, vault_id: &[u8]) -> Vec<u8> {
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: r_sk.verifying_key().to_bytes().to_vec(),
        recovery_encryption_pk: vec![7u8; 32],
        policy_digest: vec![0u8; 32],
        created_at_utc: 1000,
        creation_nonce: vec![1u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(r_sk).unwrap();
    ciphervault_format::to_canonical_cbor(&genesis).unwrap()
}

fn cache_test_cert(
    r_sk: &SigningKey,
    vault_id: &[u8],
    dev_sk: &SigningKey,
    certificate_id: u8,
) -> Vec<u8> {
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        certificate_id: vec![certificate_id; 32],
        device_signing_pk: dev_sk.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1001,
        signature: Vec::new(),
    };
    cert.sign(r_sk).unwrap();
    ciphervault_format::to_canonical_cbor(&cert).unwrap()
}

fn cache_test_head(dev_sk: &SigningKey, vault_id: &[u8], counter: u64) -> Vec<u8> {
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
    head.sign(dev_sk).unwrap();
    ciphervault_format::to_canonical_cbor(&head).unwrap()
}

#[test]
fn recovery_auth_cache_matches_full_scan_decisions() {
    let root = std::env::temp_dir().join(format!("cv-authcache-{}", rand::random::<u128>()));
    let state = legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    );
    let vault_id = vec![0x42u8; 32];
    let locator_hex = "c".repeat(64);
    let r_sk = ciphervault_crypto::generate_signing_key();
    let dev_sk = ciphervault_crypto::generate_signing_key();
    let rogue_sk = ciphervault_crypto::generate_signing_key();
    let genesis = cache_test_genesis(&r_sk, &vault_id);
    let cert = cache_test_cert(&r_sk, &vault_id, &dev_sk, 2);

    // Genesis absent: a device certificate alone is not authorized.
    assert!(state.append_recovery_record(&locator_hex, &cert).is_err());

    // First append scans; the duplicate and the certificate then hit
    // the cache.
    assert_eq!(state.append_recovery_record(&locator_hex, &genesis), Ok(1));
    assert_eq!(state.append_recovery_record(&locator_hex, &genesis), Ok(1));
    assert_eq!(state.append_recovery_record(&locator_hex, &cert), Ok(2));

    // Forged and foreign records stay rejected with a warm cache.
    let forged_cert = cache_test_cert(&rogue_sk, &vault_id, &dev_sk, 3);
    assert!(state
        .append_recovery_record(&locator_hex, &forged_cert)
        .is_err());
    let foreign_head = cache_test_head(&rogue_sk, &vault_id, 1);
    assert!(state
        .append_recovery_record(&locator_hex, &foreign_head)
        .is_err());

    // Valid heads append repeatedly (cache folds each append in), and a
    // duplicate reports the unchanged count.
    let head1 = cache_test_head(&dev_sk, &vault_id, 1);
    let head2 = cache_test_head(&dev_sk, &vault_id, 2);
    assert_eq!(state.append_recovery_record(&locator_hex, &head1), Ok(3));
    assert_eq!(state.append_recovery_record(&locator_hex, &head1), Ok(3));
    assert_eq!(state.append_recovery_record(&locator_hex, &head2), Ok(4));

    // The caller check also runs against cached authorization: a foreign
    // caller is refused, the certified device is not.
    let head3 = cache_test_head(&dev_sk, &vault_id, 3);
    let rogue_pk = rogue_sk.verifying_key().to_bytes();
    let dev_pk = dev_sk.verifying_key().to_bytes();
    assert!(state
        .append_authorized_recovery_record(&locator_hex, &head3, Some(&rogue_pk))
        .is_err());
    assert_eq!(
        state.append_authorized_recovery_record(&locator_hex, &head3, Some(&dev_pk)),
        Ok(5)
    );
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 5);

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn recovery_auth_cache_rescans_on_torn_tail_restart_and_restore() {
    let root = std::env::temp_dir().join(format!("cv-authcache2-{}", rand::random::<u128>()));
    let op_key = ciphervault_crypto::generate_signing_key();
    let state = legacy_state("test".into(), root.clone(), op_key.clone());
    let vault_id = vec![0x43u8; 32];
    let locator_hex = "d".repeat(64);
    let r_sk = ciphervault_crypto::generate_signing_key();
    let dev_sk = ciphervault_crypto::generate_signing_key();
    let rogue_sk = ciphervault_crypto::generate_signing_key();
    let genesis = cache_test_genesis(&r_sk, &vault_id);
    let cert = cache_test_cert(&r_sk, &vault_id, &dev_sk, 2);
    state
        .append_recovery_record(&locator_hex, &genesis)
        .unwrap();
    state.append_recovery_record(&locator_hex, &cert).unwrap();
    state
        .append_recovery_record(&locator_hex, &cache_test_head(&dev_sk, &vault_id, 1))
        .unwrap();

    // Torn tail: a partial frame behind the committed records. The
    // length mismatch forces a rescan, and the duplicate append repairs
    // the tail instead of trusting the cache.
    let log_path = root.join("recovery").join(format!("{locator_hex}.log"));
    {
        let mut file = OpenOptions::new().append(true).open(&log_path).unwrap();
        file.write_all(&[0, 0, 0, 10, 1, 2, 3]).unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(state.append_recovery_record(&locator_hex, &genesis), Ok(3));
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 3);
    assert_eq!(
        state.append_recovery_record(&locator_hex, &cache_test_head(&dev_sk, &vault_id, 2)),
        Ok(4)
    );

    // Restart: an empty cache makes the same decisions.
    drop(state);
    let state = legacy_state("test".into(), root.clone(), op_key);
    assert!(state
        .append_recovery_record(&locator_hex, &cache_test_head(&rogue_sk, &vault_id, 3))
        .is_err());
    assert_eq!(
        state.append_recovery_record(&locator_hex, &cache_test_head(&dev_sk, &vault_id, 3)),
        Ok(5)
    );

    // Interrupted rewrite: the live log is gone and the pre-compact copy
    // is restored. The warm cache from before the rename is dropped and
    // appends continue on the restored log.
    let copy_path = log_path.with_extension("pre-compact");
    fs::rename(&log_path, &copy_path).unwrap();
    assert_eq!(
        state.append_recovery_record(&locator_hex, &cache_test_head(&dev_sk, &vault_id, 4)),
        Ok(6)
    );
    let records = state.get_recovery_records(&locator_hex);
    assert_eq!(records.len(), 6);
    assert!(records.contains(&genesis));

    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn recovery_auth_cache_concurrent_appends_serialize() {
    let root = std::env::temp_dir().join(format!("cv-authcache3-{}", rand::random::<u128>()));
    let state = std::sync::Arc::new(legacy_state(
        "test".into(),
        root.clone(),
        ciphervault_crypto::generate_signing_key(),
    ));
    let vault_id = vec![0x44u8; 32];
    let locator_hex = "e".repeat(64);
    let r_sk = ciphervault_crypto::generate_signing_key();
    let dev_sk = ciphervault_crypto::generate_signing_key();
    state
        .append_recovery_record(&locator_hex, &cache_test_genesis(&r_sk, &vault_id))
        .unwrap();
    state
        .append_recovery_record(&locator_hex, &cache_test_cert(&r_sk, &vault_id, &dev_sk, 2))
        .unwrap();

    std::thread::scope(|scope| {
        for base in [100u64, 200] {
            let state = &state;
            let locator_hex = &locator_hex;
            let vault_id = &vault_id;
            let dev_sk = &dev_sk;
            scope.spawn(move || {
                for counter in base..base + 10 {
                    state
                        .append_recovery_record(
                            locator_hex,
                            &cache_test_head(dev_sk, vault_id, counter),
                        )
                        .unwrap();
                }
            });
        }
    });
    assert_eq!(state.get_recovery_records(&locator_hex).len(), 22);

    drop(state);
    fs::remove_dir_all(root).unwrap();
}
