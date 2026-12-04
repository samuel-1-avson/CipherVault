//! CV-PQ-1 record compatibility tests (ADR-015).
//!
//! These prove the version-gated containers: v2 genesis/device cert/envelope
//! verify only with hybrid keys, v1 records keep their legacy path, and v2
//! records cannot be downgraded to an Ed25519-only check.

use ciphervault_crypto::pq::{open_hybrid, seal_hybrid, HybridSigningKey};
use ciphervault_crypto::{generate_signing_key, RecoverySecret, VaultEpochKey};
use ciphervault_format::{
    to_canonical_cbor, CompactedRecoveryLog, DeviceCertificate, EpochEnvelope, ExpiryCommitment,
    ExpiryReceipt, GenesisRecord, HeadRecord, LegacyCiphertextInventory, SnapshotRecord, Suite,
    HEAD_RECORD_VERSION_PQ, PROTOCOL_VERSION, PROTOCOL_VERSION_PQ,
};

fn recovery_material() -> (RecoverySecret, HybridSigningKey, Vec<u8>, HybridSigningKey) {
    let root_material = RecoverySecret::generate();
    let recovery_key = root_material.derive_recovery_pq_signing_key().unwrap();
    let (kem_holder, kem_public) = root_material.derive_recovery_pq_encryption_keys().unwrap();
    let device_ed = generate_signing_key();
    let device_key = HybridSigningKey::from_ed25519(device_ed);
    let _ = kem_holder;
    (
        root_material,
        recovery_key,
        kem_public.to_bytes(),
        device_key,
    )
}

fn genesis_v2(root: &HybridSigningKey, kem_public: &[u8]) -> GenesisRecord {
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vec![7u8; 32],
        recovery_signing_pk: root.to_verifying_bytes(),
        recovery_encryption_pk: kem_public.to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![9u8; 32],
        signature: Vec::new(),
    };
    genesis.sign_pq(root).unwrap();
    genesis
}

#[test]
fn pq_genesis_roundtrip_and_rejects_ed25519_only_signature() {
    let (_root_material, root, kem_public, _device) = recovery_material();
    let genesis = genesis_v2(&root, &kem_public);
    assert!(genesis.verify().is_ok());

    // Tampering the body fails.
    let mut tampered = genesis.clone();
    tampered.created_at_utc += 1;
    assert!(tampered.verify().is_err());

    // A v1 Ed25519 signature over the same body is not accepted by a v2 root.
    let ed_only = generate_signing_key();
    let mut downgraded = genesis.clone();
    let unsigned = downgraded.unsigned_bytes().unwrap();
    downgraded.recovery_signing_pk = ed_only.verifying_key().as_bytes().to_vec();
    downgraded.signature =
        ciphervault_crypto::sign_with_domain(&ed_only, b"genesis_record", &unsigned).to_vec();
    assert!(downgraded.verify().is_err());

    // The v1 helper refuses to sign a v2 record.
    let mut wrong_tool = genesis.clone();
    assert!(wrong_tool.sign(&ed_only).is_err());
}

#[test]
fn pq_legacy_ciphertext_inventory_binds_and_rejects_tamper() {
    let (_root_material, root, _kem_public, _device) = recovery_material();
    let mut inventory = LegacyCiphertextInventory {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vec![7u8; 32],
        locator: vec![8u8; 32],
        source_backup: "vault.db.pre-pq.20261203-120000".into(),
        snapshot_ids: vec![vec![1u8; 32]],
        epochs: vec![1, 2],
        envelope_cids: vec![vec![2u8; 32]],
        object_cids: vec![vec![3u8; 32]],
        manifest_cids: vec![vec![4u8; 32]],
        created_at_utc: 1,
        signature: Vec::new(),
    };
    inventory.sign_pq(&root).unwrap();
    assert!(inventory.verify(&root.to_verifying_bytes()).is_ok());

    let mut tampered = inventory.clone();
    tampered.object_cids[0] = vec![9u8; 32];
    assert!(tampered.verify(&root.to_verifying_bytes()).is_err());

    let mut wrong_version = inventory.clone();
    wrong_version.version = PROTOCOL_VERSION;
    assert!(wrong_version.verify(&root.to_verifying_bytes()).is_err());
}

#[test]
fn pq_device_certificate_binds_the_hybrid_device_key() {
    let (_root_material, root, kem_public, device) = recovery_material();
    let genesis = genesis_v2(&root, &kem_public);

    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION_PQ,
        vault_id: genesis.vault_id.clone(),
        certificate_id: vec![3u8; 32],
        device_signing_pk: device.to_verifying_bytes(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert.sign_pq(&root).unwrap();
    assert!(cert.verify(&genesis.recovery_signing_pk).is_ok());

    // Another recovery authority cannot verify it.
    let other_root = RecoverySecret::generate()
        .derive_recovery_pq_signing_key()
        .unwrap();
    assert!(cert.verify(&other_root.to_verifying_bytes()).is_err());

    // A v1 device certificate (32-byte Ed25519 key) is rejected by the v2 root.
    let ed_only = generate_signing_key();
    let mut legacy = cert.clone();
    legacy.device_signing_pk = ed_only.verifying_key().as_bytes().to_vec();
    assert!(legacy.verify(&genesis.recovery_signing_pk).is_err());
}

#[test]
fn pq_epoch_envelope_uses_hybrid_kem_and_hybrid_signature() {
    let root_material = RecoverySecret::generate();
    let (_kem_holder, kem_public) = root_material.derive_recovery_pq_encryption_keys().unwrap();
    let (kem_secret, _same_public) = root_material.derive_recovery_pq_encryption_keys().unwrap();
    let device = HybridSigningKey::from_ed25519(generate_signing_key());
    let epoch = VaultEpochKey::generate();

    let sealed = seal_hybrid(&kem_public, epoch.as_bytes()).unwrap();
    let mut envelope = EpochEnvelope {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vec![7u8; 32],
        epoch: 1,
        recipient_fingerprint: kem_public.fingerprint().to_vec(),
        sealed_epoch_key: sealed,
        created_at_utc: 1,
        signer_device_id: vec![4u8; 32],
        signature: Vec::new(),
    };
    envelope.sign_pq(&device).unwrap();
    assert!(envelope.verify(&device.to_verifying_bytes()).is_ok());

    let opened = open_hybrid(&kem_secret, &envelope.sealed_epoch_key).unwrap();
    assert_eq!(opened, epoch.as_bytes());

    // Tampering the sealed key fails both the signature and the AEAD.
    let mut tampered = envelope.clone();
    tampered.sealed_epoch_key[10] ^= 1;
    assert!(tampered.verify(&device.to_verifying_bytes()).is_err());
    assert!(open_hybrid(&kem_secret, &tampered.sealed_epoch_key).is_err());
}

#[test]
fn pq_snapshot_and_head_records_use_the_hybrid_device_key() {
    let device = HybridSigningKey::from_ed25519(generate_signing_key());
    let device_pk = device.to_verifying_bytes();

    let mut snapshot = SnapshotRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vec![7u8; 32],
        snapshot_id: vec![8u8; 32],
        parent_snapshot_ids: Vec::new(),
        device_id: vec![4u8; 32],
        device_counter: 1,
        authority_generation: 1,
        epoch: 1,
        encrypted_manifest_cid: vec![5u8; 32],
        encrypted_manifest_len: 100,
        advisory_timestamp_utc: 1,
        signature: Vec::new(),
    };
    snapshot.sign_pq(&device).unwrap();
    assert!(snapshot.verify(&device_pk).is_ok());

    let mut head = HeadRecord {
        version: HEAD_RECORD_VERSION_PQ,
        vault_id: vec![7u8; 32],
        snapshot_id: vec![8u8; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![6u8; 32],
        device_id: vec![4u8; 32],
        device_counter: 1,
        authority_generation: Some(1),
        signature: Vec::new(),
    };
    head.sign_pq(&device).unwrap();
    assert!(head.verify(&device_pk).is_ok());
    assert!(head.validate_version_and_generation().is_ok());

    // The v1 helpers refuse the PQ versions.
    assert!(head.sign(device.ed25519()).is_err());
    assert!(snapshot.sign(device.ed25519()).is_err());
}

#[test]
fn suite_versions_are_fail_closed_and_follow_the_key_not_the_record() {
    let legacy = Suite::Legacy;
    let pq = Suite::Pq1;

    assert!(legacy.accepts_genesis(PROTOCOL_VERSION));
    assert!(!legacy.accepts_genesis(PROTOCOL_VERSION_PQ));
    assert!(!legacy.accepts_genesis(99));
    assert!(pq.accepts_genesis(PROTOCOL_VERSION_PQ));
    assert!(!pq.accepts_genesis(PROTOCOL_VERSION));

    assert!(legacy.accepts_head(PROTOCOL_VERSION));
    assert!(legacy.accepts_head(ciphervault_format::HEAD_RECORD_VERSION_V2));
    assert!(!legacy.accepts_head(HEAD_RECORD_VERSION_PQ));
    assert!(pq.accepts_head(HEAD_RECORD_VERSION_PQ));
    assert!(!pq.accepts_head(PROTOCOL_VERSION));
    assert!(!pq.accepts_head(ciphervault_format::HEAD_RECORD_VERSION_V2));

    assert_eq!(Suite::from_recovery_key(&[7u8; 32]).unwrap(), legacy);
    let hybrid = HybridSigningKey::from_ed25519(generate_signing_key()).to_verifying_bytes();
    assert_eq!(Suite::from_recovery_key(&hybrid).unwrap(), pq);
    assert!(Suite::from_recovery_key(&[7u8; 33]).is_err());
    assert!(Suite::from_recovery_key(&[]).is_err());
}

#[test]
fn unknown_snapshot_version_never_falls_back_to_ed25519() {
    let device = generate_signing_key();
    let mut snapshot = SnapshotRecord {
        version: 99,
        vault_id: vec![7u8; 32],
        snapshot_id: vec![8u8; 32],
        parent_snapshot_ids: Vec::new(),
        device_id: vec![4u8; 32],
        device_counter: 1,
        authority_generation: 1,
        epoch: 1,
        encrypted_manifest_cid: vec![5u8; 32],
        encrypted_manifest_len: 100,
        advisory_timestamp_utc: 1,
        signature: Vec::new(),
    };
    let unsigned = snapshot.unsigned_bytes().unwrap();
    snapshot.signature =
        ciphervault_crypto::sign_with_domain(&device, b"snapshot_record", &unsigned).to_vec();
    assert!(snapshot.verify(device.verifying_key().as_bytes()).is_err());
}

#[test]
fn v1_records_still_serialize_and_verify_unchanged() {
    let root_material = RecoverySecret::generate();
    let ed_root = root_material.derive_recovery_signing_key().unwrap();
    let (_, ed_encryption) = root_material.derive_recovery_encryption_keys().unwrap();
    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vec![1u8; 32],
        recovery_signing_pk: ed_root.verifying_key().as_bytes().to_vec(),
        recovery_encryption_pk: ed_encryption.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![2u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&ed_root).unwrap();
    assert!(genesis.verify().is_ok());

    let encoded = to_canonical_cbor(&genesis).unwrap();
    let decoded: GenesisRecord = ciphervault_format::from_canonical_cbor(&encoded).unwrap();
    assert_eq!(decoded, genesis);
    assert_eq!(decoded.recovery_signing_pk.len(), 32);
    assert_eq!(decoded.signature.len(), 64);
}

#[test]
fn compacted_recovery_log_binds_the_retained_cids() {
    let root_material = RecoverySecret::generate();
    let root = root_material.derive_recovery_pq_signing_key().unwrap();
    let mut commitment = CompactedRecoveryLog {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vec![7u8; 32],
        retained_record_cids: vec![vec![1u8; 32], vec![2u8; 32]],
        created_at_utc: 1,
        signature: Vec::new(),
    };
    commitment.sign_pq(&root).unwrap();
    assert!(commitment.verify(&root.to_verifying_bytes()).is_ok());

    let mut tampered = commitment.clone();
    tampered.retained_record_cids[0][0] ^= 1;
    assert!(tampered.verify(&root.to_verifying_bytes()).is_err());

    let mut empty = commitment.clone();
    empty.retained_record_cids.clear();
    assert!(empty.verify(&root.to_verifying_bytes()).is_err());

    let mut wrong_length = commitment.clone();
    wrong_length.retained_record_cids.push(vec![3u8; 31]);
    assert!(wrong_length.verify(&root.to_verifying_bytes()).is_err());

    // The v1 helper refuses a v2 commitment, and vice versa.
    let ed_root = root_material.derive_recovery_signing_key().unwrap();
    let mut wrong_tool = commitment.clone();
    wrong_tool.signature.clear();
    assert!(wrong_tool.sign(&ed_root).is_err());
}

#[test]
fn expiry_commitment_and_receipt_bind_every_field() {
    let (root_material, root, _kem_public, _device) = recovery_material();
    let locator = vec![3u8; 32];
    let mut commitment = ExpiryCommitment {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vec![7u8; 32],
        locator: locator.clone(),
        snapshot_ids: vec![vec![4u8; 32]],
        epochs: vec![2],
        envelope_cids: vec![vec![5u8; 32]],
        object_cids: vec![vec![6u8; 32]],
        created_at_utc: 1,
        signature: Vec::new(),
    };
    commitment.sign_pq(&root).unwrap();
    assert!(commitment.verify(&root.to_verifying_bytes()).is_ok());

    let mut tampered_snapshot = commitment.clone();
    tampered_snapshot.snapshot_ids[0][0] ^= 1;
    assert!(tampered_snapshot
        .verify(&root.to_verifying_bytes())
        .is_err());

    let mut tampered_object = commitment.clone();
    tampered_object.object_cids[0][0] ^= 1;
    assert!(tampered_object.verify(&root.to_verifying_bytes()).is_err());

    let mut tampered_locator = commitment.clone();
    tampered_locator.locator[0] ^= 1;
    assert!(tampered_locator.verify(&root.to_verifying_bytes()).is_err());

    let mut repeated = commitment.clone();
    repeated.object_cids.push(repeated.snapshot_ids[0].clone());
    assert!(repeated.verify(&root.to_verifying_bytes()).is_err());

    let mut no_targets = commitment.clone();
    no_targets.envelope_cids.clear();
    no_targets.object_cids.clear();
    assert!(no_targets.verify(&root.to_verifying_bytes()).is_err());

    // The v1 helper refuses a v2 commitment.
    let ed_root = root_material.derive_recovery_signing_key().unwrap();
    let mut wrong_tool = commitment.clone();
    wrong_tool.signature.clear();
    assert!(wrong_tool.sign(&ed_root).is_err());

    // A legacy commitment still verifies with the v1 recovery key.
    let mut legacy = ExpiryCommitment {
        version: PROTOCOL_VERSION,
        vault_id: vec![7u8; 32],
        locator,
        snapshot_ids: vec![vec![4u8; 32]],
        epochs: vec![2],
        envelope_cids: vec![vec![5u8; 32]],
        object_cids: Vec::new(),
        created_at_utc: 1,
        signature: Vec::new(),
    };
    legacy.sign(&ed_root).unwrap();
    assert!(legacy.verify(&ed_root.verifying_key().to_bytes()).is_ok());

    let mut receipt = ExpiryReceipt {
        version: PROTOCOL_VERSION_PQ,
        suite: None,
        operator_id: "operator-test".into(),
        locator: vec![3u8; 32],
        commitment_cid: vec![7u8; 32],
        deleted_envelopes: vec![vec![5u8; 32]],
        deleted_objects: vec![vec![6u8; 32]],
        already_absent: Vec::new(),
        created_at_utc: 1,
        signature: Vec::new(),
    };
    let operator_key = HybridSigningKey::from_ed25519(generate_signing_key());
    receipt.sign_pq(&operator_key).unwrap();
    assert!(receipt
        .verify_hybrid(&operator_key.to_verifying_bytes())
        .is_ok());
    assert!(receipt
        .verify(&generate_signing_key().verifying_key().to_bytes())
        .is_err());
    receipt.verify_coverage(&commitment).unwrap();

    let mut no_op = receipt.clone();
    no_op.deleted_envelopes.clear();
    no_op.deleted_objects.clear();
    no_op.already_absent.clear();
    assert!(no_op.verify_coverage(&commitment).is_err());

    let mut missing = receipt.clone();
    missing.deleted_envelopes.clear();
    assert!(missing.verify_coverage(&commitment).is_err());

    let mut extra = receipt.clone();
    extra.deleted_objects.push(vec![9u8; 32]);
    assert!(extra.verify_coverage(&commitment).is_err());

    let mut absent = receipt.clone();
    absent.deleted_objects.clear();
    absent.already_absent.push(vec![6u8; 32]);
    assert!(absent.verify_coverage(&commitment).is_ok());

    let mut tampered_receipt = receipt.clone();
    tampered_receipt.deleted_objects[0][0] ^= 1;
    assert!(tampered_receipt
        .verify_hybrid(&operator_key.to_verifying_bytes())
        .is_err());

    let other_operator = HybridSigningKey::from_ed25519(generate_signing_key());
    assert!(receipt
        .verify_hybrid(&other_operator.to_verifying_bytes())
        .is_err());

    // A PQ receipt must reject the legacy Ed25519 signing helper and a
    // receipt with no explicit PQ suite tag.
    let mut legacy_signed = receipt.clone();
    legacy_signed.signature.clear();
    assert!(legacy_signed.sign(&generate_signing_key()).is_err());
    let mut untagged = receipt.clone();
    untagged.suite = None;
    untagged.signature.clear();
    assert!(untagged
        .verify_hybrid(&operator_key.to_verifying_bytes())
        .is_err());
}
