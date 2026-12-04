//! CV-PQ-1 suite-continuity tests (WP-1, findings F-01 and F-13).
//!
//! A PQ vault must never accept a v1 record signed only by the Ed25519 half of
//! a v2 certificate, and a legacy vault must never accept a v2/v3 record. These
//! tests build a complete PQ fixture and then forge the classical downgrade.

use ciphervault_crypto::pq::{seal_hybrid, HybridSigningKey};
use ciphervault_crypto::{generate_signing_key, RecoverySecret, VaultEpochKey};
use ciphervault_format::{
    to_canonical_cbor, DeviceCertificate, EpochEnvelope, GenesisRecord, HeadRecord, SnapshotRecord,
    HEAD_RECORD_VERSION_PQ, HEAD_RECORD_VERSION_V2, PROTOCOL_VERSION, PROTOCOL_VERSION_PQ,
};
use ciphervault_recovery::trust::{select_envelope, select_head, verify_snapshot};

struct Fixture {
    vault_id: [u8; 32],
    genesis: GenesisRecord,
    cert: DeviceCertificate,
    snapshot: SnapshotRecord,
    head: HeadRecord,
    envelope: EpochEnvelope,
    device: HybridSigningKey,
    records: Vec<Vec<u8>>,
}

fn pq_fixture() -> Fixture {
    let vault_id = [7u8; 32];
    let root_material = RecoverySecret::generate();
    let root = root_material.derive_recovery_pq_signing_key().unwrap();
    let (_kem_holder, kem_public) = root_material.derive_recovery_pq_encryption_keys().unwrap();
    let device = HybridSigningKey::from_ed25519(generate_signing_key());

    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: root.to_verifying_bytes(),
        recovery_encryption_pk: kem_public.to_bytes(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![9u8; 32],
        signature: Vec::new(),
    };
    genesis.sign_pq(&root).unwrap();

    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.to_vec(),
        certificate_id: vec![3u8; 32],
        device_signing_pk: device.to_verifying_bytes(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert.sign_pq(&root).unwrap();

    let epoch_key = VaultEpochKey::generate();
    let mut envelope = EpochEnvelope {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.to_vec(),
        epoch: 1,
        recipient_fingerprint: kem_public.fingerprint().to_vec(),
        sealed_epoch_key: seal_hybrid(&kem_public, epoch_key.as_bytes()).unwrap(),
        created_at_utc: 1,
        signer_device_id: vec![4u8; 32],
        signature: Vec::new(),
    };
    envelope.sign_pq(&device).unwrap();

    let mut snapshot = SnapshotRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.to_vec(),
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

    let mut head = HeadRecord {
        version: HEAD_RECORD_VERSION_PQ,
        vault_id: vault_id.to_vec(),
        snapshot_id: snapshot.compute_record_cid().unwrap().to_vec(),
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![6u8; 32],
        device_id: vec![4u8; 32],
        device_counter: 1,
        authority_generation: Some(1),
        signature: Vec::new(),
    };
    head.sign_pq(&device).unwrap();

    let records = vec![
        to_canonical_cbor(&genesis).unwrap(),
        to_canonical_cbor(&cert).unwrap(),
        to_canonical_cbor(&envelope).unwrap(),
        to_canonical_cbor(&snapshot).unwrap(),
        to_canonical_cbor(&head).unwrap(),
    ];

    Fixture {
        vault_id,
        genesis,
        cert,
        snapshot,
        head,
        envelope,
        device,
        records,
    }
}

#[test]
fn pq_fixture_verifies_end_to_end() {
    let fixture = pq_fixture();
    let (head, cert) = select_head(
        &fixture.records,
        &fixture.vault_id,
        &fixture.genesis.recovery_signing_pk,
    )
    .unwrap();
    assert_eq!(head, fixture.head);
    assert_eq!(cert, fixture.cert);
    verify_snapshot(&fixture.snapshot, &head, &cert).unwrap();
    let envelope = select_envelope(
        &fixture.records,
        &fixture.snapshot,
        &cert,
        &fixture
            .envelope
            .recipient_fingerprint
            .clone()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(envelope, fixture.envelope);
}

#[test]
fn pq_vault_rejects_v1_head_snapshot_and_envelope_signed_by_ed25519_half() {
    let fixture = pq_fixture();
    let ed = fixture.device.ed25519();

    // Forge a classical snapshot signed by the Ed25519 half of the v2 device key.
    let mut v1_snapshot = fixture.snapshot.clone();
    v1_snapshot.version = PROTOCOL_VERSION;
    v1_snapshot.signature.clear();
    v1_snapshot.sign(ed).unwrap();
    assert!(v1_snapshot.verify(&fixture.cert.device_signing_pk).is_err());

    // Forge a classical head, chained onto the real v3 snapshot so it would be
    // the unique maximal head if the suite check were missing.
    let mut v1_head = fixture.head.clone();
    v1_head.version = PROTOCOL_VERSION;
    v1_head.authority_generation = None;
    v1_head.parent_snapshot_ids = vec![fixture.snapshot.compute_record_cid().unwrap().to_vec()];
    v1_head.snapshot_id = v1_snapshot.compute_record_cid().unwrap().to_vec();
    v1_head.device_counter = 2;
    v1_head.signature.clear();
    v1_head.sign(ed).unwrap();

    let mut v1_envelope = fixture.envelope.clone();
    v1_envelope.version = PROTOCOL_VERSION;
    v1_envelope.signature.clear();
    v1_envelope.sign(ed).unwrap();

    let mut records = fixture.records.clone();
    records.push(to_canonical_cbor(&v1_head).unwrap());
    records.push(to_canonical_cbor(&v1_envelope).unwrap());

    // The forged v1 head is ignored; the real v3 head wins.
    let (head, cert) = select_head(
        &records,
        &fixture.vault_id,
        &fixture.genesis.recovery_signing_pk,
    )
    .unwrap();
    assert_eq!(head.version, HEAD_RECORD_VERSION_PQ);
    assert_eq!(head.snapshot_id, fixture.head.snapshot_id);

    // A v1 snapshot under the v2 certificate is rejected even though its
    // Ed25519 signature is valid for the classical half.
    assert!(verify_snapshot(&v1_snapshot, &v1_head, &cert).is_err());
    assert!(select_envelope(
        &records,
        &v1_snapshot,
        &cert,
        &fixture
            .envelope
            .recipient_fingerprint
            .clone()
            .try_into()
            .unwrap(),
    )
    .is_err());

    // With only the forged v1 head present, no authenticated head remains.
    let classical_only = vec![
        to_canonical_cbor(&fixture.genesis).unwrap(),
        to_canonical_cbor(&fixture.cert).unwrap(),
        to_canonical_cbor(&v1_head).unwrap(),
    ];
    assert!(select_head(
        &classical_only,
        &fixture.vault_id,
        &fixture.genesis.recovery_signing_pk,
    )
    .is_err());
}

#[test]
fn legacy_vault_still_accepts_v1_and_v2_heads() {
    let vault_id = [1u8; 32];
    let root_material = RecoverySecret::generate();
    let root = root_material.derive_recovery_signing_key().unwrap();
    let (_, encryption_pk) = root_material.derive_recovery_encryption_keys().unwrap();

    let mut genesis = GenesisRecord {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: root.verifying_key().as_bytes().to_vec(),
        recovery_encryption_pk: encryption_pk.as_bytes().to_vec(),
        policy_digest: vec![0u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![2u8; 32],
        signature: Vec::new(),
    };
    genesis.sign(&root).unwrap();

    let device = generate_signing_key();
    let mut cert = DeviceCertificate {
        version: PROTOCOL_VERSION,
        vault_id: vault_id.to_vec(),
        certificate_id: vec![3u8; 32],
        device_signing_pk: device.verifying_key().to_bytes().to_vec(),
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: Vec::new(),
    };
    cert.sign(&root).unwrap();

    for version in [PROTOCOL_VERSION, HEAD_RECORD_VERSION_V2] {
        let mut head = HeadRecord {
            version,
            vault_id: vault_id.to_vec(),
            snapshot_id: vec![8u8; 32],
            parent_snapshot_ids: Vec::new(),
            closure_digest: vec![6u8; 32],
            device_id: device.verifying_key().to_bytes().to_vec(),
            device_counter: 1,
            authority_generation: if version == PROTOCOL_VERSION {
                None
            } else {
                Some(1)
            },
            signature: Vec::new(),
        };
        head.sign(&device).unwrap();
        let records = vec![
            to_canonical_cbor(&genesis).unwrap(),
            to_canonical_cbor(&cert).unwrap(),
            to_canonical_cbor(&head).unwrap(),
        ];
        assert!(select_head(&records, &vault_id, &genesis.recovery_signing_pk,).is_ok());
    }
}
