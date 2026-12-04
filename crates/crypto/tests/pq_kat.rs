//! Known-answer tests from the NIST ACVP-Server vectors.
//!
//! The fixtures are extracted unchanged from the `internalProjection.json`
//! files published by NIST (tag `v1.1.0.43`); the source file names and
//! SHA-256 digests are recorded alongside the cases. These tests pin the
//! primitives CipherVault actually calls: ML-KEM-768 key generation,
//! deterministic encapsulation and decapsulation, and ML-DSA-65 key
//! generation, deterministic pure signing and verification.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes,
    Keypair as _, MlDsa65, Seed as MlDsaSeed, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::kem::{Decapsulate, Key as KemKey, KeyExport as KemKeyExport};
use ml_kem::ml_kem_768::Ciphertext as MlKemCiphertext;
use ml_kem::{
    DecapsulationKey as MlKemDecapsulationKey, EncapsulationKey as MlKemEncapsulationKey,
    ExpandedDecapsulationKey, MlKem768, Seed as MlKemSeed, B32 as KemB32,
};

fn fixture(name: &str) -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).expect("read fixture")).expect("parse fixture")
}

fn hex_field(case: &serde_json::Value, key: &str) -> Vec<u8> {
    hex::decode(
        case[key]
            .as_str()
            .unwrap_or_else(|| panic!("missing {key}")),
    )
    .unwrap_or_else(|_| panic!("invalid hex in {key}"))
}

#[test]
#[allow(deprecated)]
fn ml_kem_768_keygen_matches_nist_acvp() {
    let fixture = fixture("pq_kat_kem_768.json");
    for case in fixture["keygen"].as_array().expect("keygen cases") {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&hex_field(case, "d"));
        seed[32..].copy_from_slice(&hex_field(case, "z"));
        let dk = MlKemDecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(seed));
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            hex_field(case, "ek").as_slice(),
            "tc {} encapsulation key",
            case["tcId"]
        );
        // RustCrypto exports the 64-byte seed form, while ACVP publishes the
        // 2400-byte expanded key. Check the seed export and prove the expanded
        // key parses to the same encapsulation key.
        assert_eq!(
            dk.to_bytes().as_slice(),
            seed.as_slice(),
            "tc {} seed export",
            case["tcId"]
        );
        let encoded: ExpandedDecapsulationKey<MlKem768> =
            hex_field(case, "dk").try_into().expect("dk length");
        let expanded =
            MlKemDecapsulationKey::<MlKem768>::from_expanded(&encoded).expect("valid expanded dk");
        assert_eq!(
            expanded.encapsulation_key().to_bytes().as_slice(),
            hex_field(case, "ek").as_slice(),
            "tc {} expanded key pair",
            case["tcId"]
        );
    }
}

#[test]
fn ml_kem_768_deterministic_encapsulation_matches_nist_acvp() {
    let fixture = fixture("pq_kat_kem_768.json");
    for case in fixture["encapsulation"]
        .as_array()
        .expect("encapsulation cases")
    {
        let encoded: KemKey<MlKemEncapsulationKey<MlKem768>> =
            hex_field(case, "ek").try_into().expect("ek length");
        let ek = MlKemEncapsulationKey::<MlKem768>::new(&encoded).expect("valid ek");
        let m: [u8; 32] = hex_field(case, "m").try_into().expect("m length");
        let (ciphertext, shared) = ek.encapsulate_deterministic(&KemB32::from(m));
        assert_eq!(
            ciphertext.as_slice(),
            hex_field(case, "c").as_slice(),
            "tc {} ciphertext",
            case["tcId"]
        );
        assert_eq!(
            shared.as_slice(),
            hex_field(case, "k").as_slice(),
            "tc {} shared secret",
            case["tcId"]
        );
    }
}

#[test]
#[allow(deprecated)]
fn ml_kem_768_decapsulation_matches_nist_acvp() {
    let fixture = fixture("pq_kat_kem_768.json");
    for case in fixture["decapsulation"]
        .as_array()
        .expect("decapsulation cases")
    {
        let encoded: ExpandedDecapsulationKey<MlKem768> =
            hex_field(case, "dk").try_into().expect("dk length");
        let dk = MlKemDecapsulationKey::<MlKem768>::from_expanded(&encoded).expect("valid dk");
        let ciphertext =
            MlKemCiphertext::try_from(hex_field(case, "c").as_slice()).expect("ct length");
        let shared = dk.decapsulate(&ciphertext);
        assert_eq!(
            shared.as_slice(),
            hex_field(case, "k").as_slice(),
            "tc {} shared secret",
            case["tcId"]
        );
    }
}

#[test]
#[allow(deprecated)] // ACVP publishes the expanded key form; the replacement seed API cannot reproduce it.
fn ml_dsa_65_keygen_matches_nist_acvp() {
    let fixture = fixture("pq_kat_dsa_65.json");
    for case in fixture["keygen"].as_array().expect("keygen cases") {
        let seed: [u8; 32] = hex_field(case, "seed").try_into().expect("seed length");
        let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(seed));
        assert_eq!(
            signing_key.verifying_key().encode().as_slice(),
            hex_field(case, "pk").as_slice(),
            "tc {} verifying key",
            case["tcId"]
        );
        assert_eq!(
            signing_key.expanded_key().to_expanded().as_slice(),
            hex_field(case, "sk").as_slice(),
            "tc {} expanded signing key",
            case["tcId"]
        );
    }
}

#[test]
#[allow(deprecated)] // ACVP publishes the expanded key form; parse it to verify the published signature.
fn ml_dsa_65_deterministic_signing_matches_nist_acvp() {
    let fixture = fixture("pq_kat_dsa_65.json");
    for case in fixture["siggen"].as_array().expect("siggen cases") {
        let encoded: ExpandedSigningKeyBytes<MlDsa65> =
            hex_field(case, "sk").try_into().expect("sk length");
        let signing_key = ExpandedSigningKey::<MlDsa65>::from_expanded(&encoded);
        let signature = signing_key
            .sign_deterministic(&hex_field(case, "message"), &hex_field(case, "context"))
            .expect("deterministic signature");
        assert_eq!(
            signature.encode().as_slice(),
            hex_field(case, "signature").as_slice(),
            "tc {} signature",
            case["tcId"]
        );
    }
}

#[test]
fn ml_dsa_65_verification_matches_nist_acvp() {
    let fixture = fixture("pq_kat_dsa_65.json");
    for case in fixture["sigver"].as_array().expect("sigver cases") {
        let encoded_key: EncodedVerifyingKey<MlDsa65> =
            hex_field(case, "pk").try_into().expect("pk length");
        let verifying_key = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_key);
        let encoded_signature: EncodedSignature<MlDsa65> = hex_field(case, "signature")
            .try_into()
            .expect("signature length");
        let expected = case["testPassed"].as_bool().expect("testPassed");
        let verified = MlDsaSignature::<MlDsa65>::decode(&encoded_signature)
            .map(|signature| {
                verifying_key.verify_with_context(
                    &hex_field(case, "message"),
                    &hex_field(case, "context"),
                    &signature,
                )
            })
            .unwrap_or(false);
        assert_eq!(
            verified, expected,
            "tc {} ({})",
            case["tcId"], case["reason"]
        );
    }
}
