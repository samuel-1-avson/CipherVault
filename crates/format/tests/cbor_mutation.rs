//! Stable-Rust mutation tests for the canonical-CBOR record decoders.

use ciphervault_format::{
    from_canonical_cbor, to_canonical_cbor, DeviceCertificate, GenesisRecord, HeadRecord,
};
use rand::{rngs::StdRng, RngExt, SeedableRng};

fn random_bytes(rng: &mut StdRng, max_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; rng.random_range(0..=max_len)];
    rng.fill(out.as_mut_slice());
    out
}

fn mutate(rng: &mut StdRng, valid: &[u8]) -> Vec<u8> {
    let mut out = valid.to_vec();
    if out.is_empty() {
        return random_bytes(rng, 64);
    }
    match rng.random_range(0..6) {
        0 => {
            let index = rng.random_range(0..out.len());
            out[index] ^= 1 << rng.random_range(0..8);
        }
        1 => {
            let index = rng.random_range(0..out.len());
            out.truncate(index);
        }
        2 => {
            let index = rng.random_range(0..=out.len());
            out.insert(index, rng.random());
        }
        3 => {
            let index = rng.random_range(0..out.len());
            out.remove(index);
        }
        4 => {
            let index = rng.random_range(0..out.len());
            let count = rng.random_range(1..=16).min(out.len() - index);
            for byte in &mut out[index..index + count] {
                *byte = rng.random();
            }
        }
        _ => out = random_bytes(rng, 4096),
    }
    out
}

fn genesis() -> Vec<u8> {
    to_canonical_cbor(&GenesisRecord {
        version: 1,
        vault_id: vec![0u8; 32],
        recovery_signing_pk: vec![1u8; 32],
        recovery_encryption_pk: vec![2u8; 32],
        policy_digest: vec![3u8; 32],
        created_at_utc: 1,
        creation_nonce: vec![4u8; 32],
        signature: vec![5u8; 64],
    })
    .expect("genesis CBOR")
}

fn certificate() -> Vec<u8> {
    to_canonical_cbor(&DeviceCertificate {
        version: 1,
        vault_id: vec![0u8; 32],
        certificate_id: vec![6u8; 32],
        device_signing_pk: vec![7u8; 32],
        permissions: 1,
        authority_generation: 1,
        issued_at_utc: 1,
        signature: vec![8u8; 64],
    })
    .expect("certificate CBOR")
}

fn head() -> Vec<u8> {
    to_canonical_cbor(&HeadRecord {
        version: 1,
        vault_id: vec![0u8; 32],
        snapshot_id: vec![9u8; 32],
        parent_snapshot_ids: Vec::new(),
        closure_digest: vec![10u8; 32],
        device_id: vec![11u8; 32],
        device_counter: 1,
        authority_generation: Some(1),
        signature: vec![12u8; 64],
    })
    .expect("head CBOR")
}

#[test]
fn genesis_decoder_survives_mutations() {
    let valid = genesis();
    let mut rng = StdRng::seed_from_u64(0x4342_4f52_4745_0001);
    for _ in 0..20_000 {
        let input = mutate(&mut rng, &valid);
        let _ = from_canonical_cbor::<GenesisRecord>(&input);
    }
}

#[test]
fn certificate_decoder_survives_mutations() {
    let valid = certificate();
    let mut rng = StdRng::seed_from_u64(0x4342_4f52_4345_0001);
    for _ in 0..10_000 {
        let input = mutate(&mut rng, &valid);
        let _ = from_canonical_cbor::<DeviceCertificate>(&input);
    }
}

#[test]
fn head_decoder_survives_mutations() {
    let valid = head();
    let mut rng = StdRng::seed_from_u64(0x4342_4f52_4845_0001);
    for _ in 0..10_000 {
        let input = mutate(&mut rng, &valid);
        let _ = from_canonical_cbor::<HeadRecord>(&input);
    }
}
