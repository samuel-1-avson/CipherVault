//! Binding tests for the CV-PQ-1 hybrid combiner and signature transcript.
//!
//! These exercise the failure directions that a KAT cannot: every component of
//! the hybrid KEM transcript and every component of the hybrid signature must
//! be load-bearing. Tampering with any one of them must fail closed.

use ciphervault_crypto::pq::{
    open_hybrid, seal_hybrid, HybridKemPublicKey, HybridKemSecretKey, HybridSigningKey,
};

fn seed32(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn seed64(byte: u8) -> [u8; 64] {
    [byte; 64]
}

fn recipient() -> (HybridKemSecretKey, HybridKemPublicKey) {
    let kem_key = HybridKemSecretKey::from_seeds(seed32(1), seed64(2));
    let public = kem_key.public_key();
    (kem_key, public)
}

#[test]
fn hybrid_kem_round_trip_and_recipient_binding() {
    let (kem_key, public) = recipient();
    let sealed = seal_hybrid(&public, b"hybrid binding").expect("seal");
    assert_eq!(
        open_hybrid(&kem_key, &sealed).expect("open"),
        b"hybrid binding"
    );

    let other = HybridKemSecretKey::from_seeds(seed32(7), seed64(8));
    assert!(
        open_hybrid(&other, &sealed).is_err(),
        "a different recipient key must not open the box"
    );
}

#[test]
fn every_sealed_box_region_is_authenticated() {
    let (kem_key, public) = recipient();
    let sealed = seal_hybrid(&public, b"every region counts").expect("seal");
    let mut positions: Vec<usize> = (0..sealed.len()).step_by(139).collect();
    positions.extend([
        0,
        1,
        2,
        3,
        4,
        33,
        34,
        35,
        sealed.len() / 2,
        sealed.len() - 2,
        sealed.len() - 1,
    ]);
    positions.sort_unstable();
    positions.dedup();
    for position in positions {
        let mut tampered = sealed.clone();
        tampered[position] ^= 0x01;
        assert!(
            open_hybrid(&kem_key, &tampered).is_err(),
            "byte {position} was not authenticated"
        );
    }
}

#[test]
fn hybrid_public_key_rejects_magic_version_and_length_changes() {
    let (_, public) = recipient();
    let encoded = public.to_bytes();
    for position in 0..5 {
        let mut tampered = encoded.clone();
        tampered[position] ^= 0x01;
        assert!(
            HybridKemPublicKey::from_bytes(&tampered).is_err(),
            "header byte {position} was accepted"
        );
    }
    assert!(HybridKemPublicKey::from_bytes(&encoded[..encoded.len() - 1]).is_err());
    assert!(HybridKemPublicKey::from_bytes(&[encoded.as_slice(), &[0u8]].concat()).is_err());
}

#[test]
fn public_key_fingerprints_are_key_bound() {
    let (_, first) = recipient();
    let second = HybridKemSecretKey::from_seeds(seed32(3), seed64(4)).public_key();
    assert_ne!(first.fingerprint(), second.fingerprint());
    assert_eq!(first.fingerprint(), first.fingerprint());
}

#[test]
fn hybrid_signature_binds_context_message_and_key() {
    let signing_key = HybridSigningKey::from_seeds(seed32(5), seed32(6));
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key.sign(b"binding", b"payload").expect("sign");
    verifying_key
        .verify(b"binding", b"payload", &signature)
        .expect("valid signature");

    assert!(verifying_key
        .verify(b"other-context", b"payload", &signature)
        .is_err());
    assert!(verifying_key
        .verify(b"binding", b"other-payload", &signature)
        .is_err());
    assert!(verifying_key
        .verify(b"binding", b"payload:", &signature)
        .is_err());

    let other = HybridSigningKey::from_seeds(seed32(9), seed32(10));
    assert!(other
        .verifying_key()
        .verify(b"binding", b"payload", &signature)
        .is_err());
}

#[test]
fn every_hybrid_signature_region_is_authenticated() {
    let signing_key = HybridSigningKey::from_seeds(seed32(11), seed32(12));
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key.sign(b"binding", b"payload").expect("sign");
    let mut positions: Vec<usize> = (0..signature.len()).step_by(211).collect();
    positions.extend([
        0,
        1,
        2,
        3,
        4,
        5,
        68,
        69,
        70,
        signature.len() - 2,
        signature.len() - 1,
    ]);
    positions.sort_unstable();
    positions.dedup();
    for position in positions {
        let mut tampered = signature.clone();
        tampered[position] ^= 0x01;
        assert!(
            verifying_key
                .verify(b"binding", b"payload", &tampered)
                .is_err(),
            "signature byte {position} was not authenticated"
        );
    }
}

#[test]
fn debug_output_is_redacted() {
    let (kem_key, _) = recipient();
    assert_eq!(format!("{kem_key:?}"), "HybridKemSecretKey([REDACTED])");

    let signing_key = HybridSigningKey::from_seeds(seed32(13), seed32(14));
    assert_eq!(format!("{signing_key:?}"), "HybridSigningKey([REDACTED])");
}
