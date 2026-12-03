# Fuzz targets for CipherVault's parsers

These targets use [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and libFuzzer:

| Target | Surface |
|---|---|
| `hybrid_kem_public_key` | `HybridKemPublicKey::from_bytes` |
| `hybrid_verification_key` | `HybridVerificationKey::from_bytes` |
| `open_hybrid` | `open_hybrid` with arbitrary sealed boxes |
| `hybrid_verify` | `HybridVerificationKey::verify` with arbitrary signature blobs and messages |
| `kit_parser` | `OfflineRecoveryKit::parse_from_printable` |
| `cbor_records` | canonical-CBOR decoding of genesis and snapshot records |

## Requirements

- Rust **nightly**
- `cargo install cargo-fuzz`
- libFuzzer (Linux/macOS; cargo-fuzz does not support Windows)

No target is built by the main workspace: `fuzz/Cargo.toml` declares its own `[workspace]`.

## Run

```bash
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run hybrid_kem_public_key -- -max_total_time=60
cargo +nightly fuzz run kit_parser -- -max_total_time=60
```

A crash writes an artifact under `fuzz/artifacts/<target>/`; reproduce it with
`cargo +nightly fuzz run <target> artifacts/<target>/<file>`.

Stable-Rust mutation tests that run in CI and on the developer machine live in
`crates/crypto/tests/pq_parser_mutation.rs` and `crates/format/tests/cbor_mutation.rs`.
They are not a substitute for coverage-guided fuzzing, but they exercise tens of
thousands of malformed inputs per run and catch panics.
