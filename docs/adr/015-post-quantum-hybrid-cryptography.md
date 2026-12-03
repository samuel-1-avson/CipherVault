# ADR-015: Hybrid post-quantum cryptography (CV-PQ-1)

Date: 2026-12-03 · Status: Accepted (Phases 1-3 implemented: hybrid recovery
root, certificates, envelopes/kits, hybrid snapshot/head signing,
`migrate pq` re-root, and re-encryption of all locally retained snapshots;
Phase 3b operator expiry and Phases 4-5 planned).

## Context

CipherVault's confidentiality rests on 256-bit symmetric keys, but its
long-term trust anchors are classical: X25519 for the recovery key
encapsulation and Ed25519 for the root, device, snapshot and head signatures.
Operators retain recovery envelopes indefinitely, so a future quantum computer
running Shor's algorithm could recover historical epoch keys from stored
envelopes (harvest-now-decrypt-later). Ed25519 forgery would also allow
history and recovery-hijack attacks.

The `ml-dsa` crate is already used for transparency-log witness cosignatures
(ADR-014), and RustCrypto now provides FIPS 203 ML-KEM. A pure-PQ migration
would replace young lattice primitives as the sole trust anchor; a hybrid
migration keeps a classical and a PQ half so the system survives a break of
either.

## Decision

1. Adopt suite **CV-PQ-1**:
   - key establishment: X25519 + ML-KEM-768, combined with HKDF-SHA256 over a
     transcript that binds both public keys and the ML-KEM ciphertext;
   - signatures: Ed25519 + ML-DSA-65 over the same domain-separated payload;
   - unchanged: XChaCha20-Poly1305, HKDF-SHA256, BLAKE2b-512, SHA-256,
     Argon2id, Shamir GF(2^8).
2. Derive the recovery ML-DSA-65 seed (32 bytes) and ML-KEM-768 seed
   (64 bytes) deterministically from the existing 32-byte recovery secret R
   with HKDF-SHA256 and the domain `CipherVault-PQ-Recovery-v1`. Existing
   `CV_RSIGN` / `CV_RENCR` outputs stay unchanged.
3. Version every object independently. A v2 record carries algorithm-tagged
   key/signature containers with fixed magic, version and suite bytes; unknown
   containers fail closed. Legacy v1 objects remain readable and byte-identical.
4. A vault is PQ iff its genesis record is version 2. PQ vaults never create
   v1 envelopes or accept v1 authority. Legacy vaults are upgraded only by a
   deliberate re-root ceremony (Phase 3), never silently.
5. Keep the ML-KEM/ML-DSA implementations behind `ciphervault-crypto::pq` so a
   future suite (for example SLH-DSA for the root) can be added without
   touching call sites.

## Consequences

- Envelopes grow by ~1.1 KiB, genesis records by ~5 KiB, certificates by
  ~3.4 KiB. The operator recovery-record limit (64 KiB) still fits.
- Recovery kits gain long public descriptor hex strings; R stays 32 bytes and
  Shamir shares are unchanged.
- PIV hardware tokens cannot sign ML-DSA, so hardware-backed init remains v1
  until a PQ token or a sealed software PQ half is designed.
- Hybrid does not remove metadata leakage: chunk equality, sizes, epochs and
  access patterns remain observable.
- The RustCrypto PQ crates are not independently audited; this ADR records a
  migration decision, not a certification claim.
