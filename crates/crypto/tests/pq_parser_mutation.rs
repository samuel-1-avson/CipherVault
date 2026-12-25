//! Stable-Rust mutation tests for the CV-PQ-1 parsers.
//!
//! These are not coverage-guided fuzzing, but they run tens of thousands of
//! malformed inputs on every test run and fail on any panic. The nightly
//! libFuzzer targets in `fuzz/` cover the same entry points with coverage
//! feedback.

use ciphervault_crypto::pq::{
    open_hybrid, seal_hybrid, HybridKemPublicKey, HybridKemSecretKey, HybridSigningKey,
    HybridVerificationKey,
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
    match rng.random_range(0..7) {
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
        5 => out.extend(random_bytes(rng, 64)),
        _ => out = random_bytes(rng, 4096),
    }
    out
}

#[test]
fn hybrid_kem_public_key_parser_survives_mutations() {
    let kem_key = HybridKemSecretKey::from_seeds([0u8; 32], [0u8; 64]);
    let valid = kem_key.public_key().to_bytes();
    let mut rng = StdRng::seed_from_u64(0x4b45_4d5f_504b_0001);
    for _ in 0..20_000 {
        let input = mutate(&mut rng, &valid);
        let _ = HybridKemPublicKey::from_bytes(&input);
    }
}

#[test]
fn hybrid_verification_key_parser_survives_mutations() {
    let signing_key = HybridSigningKey::from_seeds([0u8; 32], [0u8; 32]);
    let valid = signing_key.verifying_key().to_bytes();
    let mut rng = StdRng::seed_from_u64(0x4d4c_4453_415f_0001);
    for _ in 0..10_000 {
        let input = mutate(&mut rng, &valid);
        let _ = HybridVerificationKey::from_bytes(&input);
    }
}

#[test]
fn open_hybrid_survives_mutations() {
    let kem_key = HybridKemSecretKey::from_seeds([0u8; 32], [0u8; 64]);
    let public = kem_key.public_key();
    let valid = seal_hybrid(&public, b"mutation test").expect("seal");
    let mut rng = StdRng::seed_from_u64(0x4859_4245_4f50_0001);
    for _ in 0..1_000 {
        let input = mutate(&mut rng, &valid);
        let _ = open_hybrid(&kem_key, &input);
    }
}

#[test]
fn hybrid_verify_survives_mutations() {
    let signing_key = HybridSigningKey::from_seeds([0u8; 32], [0u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let valid = signing_key.sign(b"fuzz", b"message").expect("sign");
    let mut rng = StdRng::seed_from_u64(0x4859_4253_4947_0001);
    for _ in 0..1_000 {
        let input = mutate(&mut rng, &valid);
        let _ = verifying_key.verify(b"fuzz", b"message", &input);
    }
}
