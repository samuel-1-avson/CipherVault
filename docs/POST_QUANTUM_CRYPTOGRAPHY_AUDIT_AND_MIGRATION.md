# Post-Quantum Cryptography: Full Audit and Migration Plan

Status: Phases 1-3 implemented (hybrid recovery root, certificates, envelopes,
kits, snapshot/head signing, and `migrate pq` re-root plus re-encryption of every
locally retained snapshot). Operator-side expiry of old envelopes remains
Phase 3b; Phases 4-5 are planned, not shipped.
Scope: every cryptographic surface in this repository, not only the `ciphervault-crypto` crate.
Audience: maintainers, external cryptographers, release engineering.

This document is an engineering audit, not an independent certification. The
post-quantum crates used here (`ml-kem`, `ml-dsa`) are RustCrypto
implementations that have not been independently audited. FIPS 203/204
conformance is inherited from those crates and must be re-verified by an
external lab before any claim of certification.

---

## 1. Executive summary

CipherVault's **symmetric** core is already post-quantum adequate: 256-bit
XChaCha20-Poly1305, 256-bit BLAKE2b/HKDF-SHA256 derivations, SHA-256 content
identifiers, Argon2id at 64 MiB, and information-theoretically secure Shamir
sharing over GF(2^8). Grover's algorithm reduces a 256-bit symmetric key to
roughly 128-bit classical work; that is still infeasible and is the standard
"PQ-safe" position. No symmetric primitive needs replacement.

The **asymmetric** core is not post-quantum safe:

| Surface | Current | Quantum risk |
|---|---|---|
| Recovery epoch envelopes | X25519 sealed box | **Critical (harvest-now-decrypt-later)** |
| Root of trust | Ed25519 recovery key | **Critical (forge genesis / device certs)** |
| Device, snapshot, head records | Ed25519 | **High (forge history)** |
| Transparency-log checkpoints | Ed25519 + ML-DSA-65 log keys | Low (hybrid required by `open_checkpoint_hybrid`; legacy verifiers ignore the PQ line) |
| CipherChain validator signatures | Ed25519 | **Medium** (solo-chain evidence) |
| Account-plane DPoP | Ed25519 | **Medium** (session takeover, not HNDL) |
| WebAuthn credentials | Ed25519 / ES256 | **Low/Medium** (hardware-bound, user-presence) |
| Operator transport auth | Ed25519 vouchers/receipts | **Low** (ephemeral sessions) |

The single most urgent exposure is the **X25519 sealed epoch-key envelope**.
Operators store those envelopes forever. An adversary who records them today
can recover the X25519 recovery private key with Shor's algorithm later and
decrypt every historical snapshot. Re-encrypting the data later does not undo
that: the historical ciphertexts and envelopes remain.

**Decision:** move to a hybrid suite, not a pure-PQ suite:

```
CV-PQ-1: X25519 + ML-KEM-768 (FIPS 203)   for key establishment
         Ed25519 + ML-DSA-65 (FIPS 204)   for signatures
         XChaCha20-Poly1305               for AEAD (unchanged)
         HKDF-SHA256 / BLAKE2b-512        for derivation (unchanged)
         SHA-256                          for content addressing (unchanged)
```

Hybrid means the construction stays secure if **either** component survives.
That protects against a future break of ML-KEM/ML-DSA (new lattice
cryptanalysis) and against today's quantum adversary, without betting the
vault on one young primitive.

---

## 2. Cryptographic inventory (evidence)

### 2.1 Symmetric encryption

| Item | Where | Parameters | PQ status |
|---|---|---|---|
| Chunk / manifest AEAD | `crates/crypto/src/aead.rs` | XChaCha20-Poly1305, 32-byte key, 24-byte nonce, 16-byte tag | Safe (256-bit) |
| Scoped value envelopes | `crates/crypto/src/envelope.rs` | fresh 32-byte DEK per version, scope AAD, XChaCha KEK wrap | Safe |
| Passphrase backup | `crates/crypto/src/passphrase_backup.rs` | Argon2id + XChaCha20-Poly1305 | Safe |
| Keystore at rest | `crates/local-store/src/keyring.rs` | `CVK2` + XChaCha20-Poly1305 under OS-keyring/Argon2 key | Safe |
| Local DB key wrapping | `crates/local-store/src/db/mod.rs` | `protect_secret` / `unprotect_secret` | Safe |

### 2.2 Hashing and derivation

| Item | Where | Parameters | PQ status |
|---|---|---|---|
| Legacy KDF | `crates/crypto/src/kdf.rs` | BLAKE2b-512, `CipherVault-KDF-v1`, 32-byte output | Safe (256-bit preimage) |
| Chunk v2 KDF | `crates/crypto/src/chunk_v2.rs` | HKDF-SHA256, length-prefixed domains | Safe |
| Content IDs | `crates/format/src/canonical.rs`, `schema.rs` | SHA-256 over canonical CBOR | Acceptable; quantum collision search ~2^85, preimage ~2^128 |
| Password KDF | `crates/crypto/src/password.rs` | Argon2id, 64 MiB, t=3, p=4, 32-byte output | Safe |
| Audit-chain hashing | `services/account/src/audit_chain.rs` | SHA-256 chain | Safe for integrity today |
| Anchor commitment | `crates/format/src/schema.rs` | SHA-256(`CIPHERVAULT-ANCHOR-V1`+salt+head CID) | Safe |

### 2.3 Asymmetric key establishment

| Item | Where | Parameters | PQ status |
|---|---|---|---|
| Recovery epoch envelope | `crates/crypto/src/sealed_box.rs` | ephemeral X25519 + BLAKE2b KDF + XChaCha20-Poly1305 | **Broken by Shor** |
| Recovery key derivation | `crates/crypto/src/keys.rs` | X25519 static secret from 32-byte R via `CV_RENCR` | **Broken by Shor** |
| Recovery locator | `crates/crypto/src/keys.rs` | BLAKE2b(R) - public opaque index | Safe (one-way) |

### 2.4 Signatures

| Item | Where | Parameters | PQ status |
|---|---|---|---|
| Root / device / snapshot / head | `crates/crypto/src/signatures.rs`, `crates/format/src/schema.rs` | Ed25519, domain prefix | **Broken by Shor** |
| Hardware token | `crates/crypto/src/piv.rs`, `hsm.rs` | PIV Ed25519 slot 9C | **Broken by Shor** (hardware cannot add PQ) |
| Transparency log checkpoint | `crates/translog/src/note.rs`, `checkpoint.rs`, `mldsa65.rs` | Ed25519 note type `0x01` + ML-DSA-65 type `0xff` | **Hybrid** (new verifier requires both; legacy verifier checks Ed25519) |
| Transparency witnesses | `crates/translog/src/mldsa.rs` | ML-DSA-44, type `0x06` | **Already PQ** |
| CipherChain blocks | `crates/chain/src/types.rs`, `consensus.rs` | Ed25519, `[u8;64]` signature | **Broken by Shor** |
| Operator vouchers / leases / PoS | `crates/storage/src/types.rs` | Ed25519, hex fields | **Broken by Shor** (short-lived) |
| DPoP | `services/account/src/dpop.rs` | Ed25519 proof | **Broken by Shor** (short-lived) |
| WebAuthn | `services/account/src/webauthn_crypto.rs` | Ed25519 / ES256 | Hardware-bound; migration depends on authenticators |

### 2.5 Other primitives

| Item | Where | Status |
|---|---|---|
| Shamir M-of-N | `crates/crypto/src/shamir.rs` | Information-theoretic; PQ-safe. Shares remain 32 bytes of R. |
| FastCDC chunking | `crates/snapshot/src/fastcdc.rs` | Not cryptographic; unchanged. |
| Signed PoS receipt | `crates/storage/src/types.rs` | Ed25519; PQ phase 4. |
| Session tokens | `services/operator/src/state/methods_sessions.rs` | 32 random bytes; PQ-safe unpredictable session token. |
| ML-DSA witness cosignatures | `crates/translog/src/mldsa.rs` | Already FIPS 204 ML-DSA-44. |

### 2.6 Key hierarchy today

```
R (32-byte offline root recovery material)
|- Ed25519 recovery signing key        (CV_RSIGN)
|- X25519 recovery encryption key      (CV_RENCR)  -- seals epoch keys
|- recovery locator                    (CV_RLOCA)

device Ed25519 key (random, DB-protected)
|- signs SnapshotRecord, HeadRecord
|- signs EpochEnvelope

VaultEpochKey (random per epoch, DB-protected)
|- manifest key                        (CV_MANIF)
|- file version key / chunk domain key (CV_FVERS / HKDF v2)
|- chunk nonces                        (CV_CNONC / HKDF v2)
```

CV-PQ-1 adds two children to the same root and one derived device key:

```
R (unchanged, 32 bytes)
|- Ed25519 recovery key               (CV_RSIGN, unchanged)
|- X25519 recovery key                (CV_RENCR, unchanged)
|- ML-DSA-65 recovery seed            (CipherVault-PQ-Recovery-v1/mldsa65-seed)
|- ML-KEM-768 recovery seed           (CipherVault-PQ-Recovery-v1/mlkem768-seed)
|- recovery locator                   (CV_RLOCA, unchanged)

device Ed25519 key (random, DB-protected)
|- ML-DSA-65 device seed              (HKDF-SHA256, CipherVault-Device-MLDSA65-v1)
```

The device ML-DSA seed is currently derived from the Ed25519 secret. Phase 2
replaces it with an independent random seed stored encrypted in the vault DB.

---

## 3. Threat model and why hybrid

### 3.1 Harvest-now-decrypt-later (HNDL)

An operator, backup, or network observer can store:

- encrypted chunks and manifests (indefinitely),
- recovery envelopes containing `seal_box(X25519_recovery_pk, epoch_key)`,
- genesis records with the X25519 public key.

None of that is decryptable today. After a cryptographically relevant quantum
computer exists, Shor's algorithm recovers the X25519 private key from the
public key in the genesis record, then opens every envelope ever stored. This
is the canonical HNDL failure and it is **not** mitigated by rotating keys now,
because old envelopes stay old.

ML-KEM-768 closes it. Hybrid keeps the X25519 half so that a break of ML-KEM
does not immediately expose history either.

### 3.2 Signature forgery

A quantum adversary who can forge Ed25519 can mint:

- a replacement genesis record for the same locator (if they can also write
  to operators - the locator is public),
- a device certificate for a key they control,
- snapshot/head records pointing at attacker-chosen ciphertext,
- transparency checkpoints consistent with a forged history.

Confidentiality of chunks still requires an epoch key, so this is primarily an
**integrity and recovery-hijack** risk, not bulk decryption. It matters because
recovery trusts whichever certified head it can authenticate. Hybrid
Ed25519+ML-DSA-65 signatures close it.

### 3.3 What hybrid does not fix

- A compromised endpoint with the recovery material or device key still wins.
- Deterministic chunk equality, object sizes, epochs and access patterns remain
  visible (documented leakage model, unchanged).
- WebAuthn authenticators and PIV tokens that only speak Ed25519/ES256 remain
  classical. Their compromise is a session/hardware compromise, not HNDL.
- Traffic analysis and metadata are out of scope.
- Ciphertext length grows: KEM envelopes +~1.1 KiB; hybrid signatures +~3.3 KiB.

---

## 4. Findings

Severity uses: Critical = confidentiality of historical vault data at risk
under HNDL; High = long-term integrity/recovery hijack; Medium = session or
short-lived evidence; Low = defense-in-depth or workflow.

| ID | Severity | Finding | Evidence | Disposition |
|---|---|---|---|---|
| PQ-01 | Critical | X25519 epoch envelopes are HNDL-exposed | `sealed_box.rs`, `keys.rs`, `local-store/db/mod.rs` envelope creation | **Fixed in Phase 1**: hybrid X25519+ML-KEM-768 |
| PQ-02 | High | Ed25519 root/device/record signatures quantum-forgeable | `signatures.rs`, `format/schema.rs` | **Phase 1**: genesis + device cert hybrid; snapshot/head Phase 2 |
| PQ-03 | High | No suite/version agility in records; version checks hardcoded to 1 | `trust.rs`, `methods_recovery.rs`, `recover.rs` | **Phase 1**: per-type versions + encoded key/signature containers |
| PQ-04 | High | Recovery kit cannot carry PQ descriptors; old kits would silently fail | `recovery/kit.rs` | **Phase 1**: kit v2, v1 still readable |
| PQ-05 | Medium | ML-KEM/ML-DSA crates are unaudited; no independent vectors | `Cargo.toml` | Track; add KATs and external review before certification claims |
| PQ-06 | Medium | Hardware PIV path cannot produce PQ signatures | `piv.rs`, `hsm.rs`, `init.rs` | Hardware init stays v1 until a PQ token or sealed software PQ half exists |
| PQ-07 | Medium | Account DPoP / WebAuthn remain classical | `services/account/*` | Phase 4; short-lived, not HNDL |
| PQ-08 | Medium | CipherChain block format fixes signatures at 64 bytes and validators at 32 bytes | `chain/src/types.rs` | Phase 5; needs block v5 and new validator IDs |
| PQ-09 | Low | Transparency log checkpoint key Ed25519 while witnesses are already ML-DSA-44 | `translog/note.rs`, `checkpoint.rs` | **Implemented**: independent ML-DSA-65 log key, hybrid `open_checkpoint_hybrid` |
| PQ-10 | Low | Operator voucher/lease/PoS signatures Ed25519 | `storage/types.rs` | Phase 4; short-lived, hex fields are already variable-length |
| PQ-11 | Low | 32-byte root material gives ~128-bit Grover security | `keys.rs` | Acceptable; consider 64-byte R in a future suite |
| PQ-12 | Low | No explicit hybrid-combiner transcript binding | `sealed_box.rs` | **Fixed in Phase 1** for the new envelope |
| PQ-13 | Info | Symmetric/AEAD/hash choices are PQ-adequate | `aead.rs`, `kdf.rs`, `password.rs` | No change |
| PQ-14 | Info | RNG is `rand::thread_rng()` (OS CSPRNG); deterministic nonces are domain-separated | multiple | No change |

---

## 5. Target design: suite CV-PQ-1

### 5.1 Wire encodings

All new containers are fixed-layout, versioned, and fail closed on any
unknown magic, version, length, or suite.

```
Hybrid KEM public key  (1221 bytes)
  "CVKP" | version=2 | X25519 pk (32) | ML-KEM-768 ek (1184)

Hybrid signature public key  (1989 bytes)
  "CVSP" | version=2 | Ed25519 pk (32) | ML-DSA-65 vk (1952)

Hybrid signature blob  (3378 bytes)
  "CVSG" | version=2 | Ed25519 sig (64) | ML-DSA-65 sig (3309)

Hybrid sealed box  (1138 + plaintext bytes)
  version=2 | suite=1 | ephemeral X25519 pk (32) | ML-KEM-768 ct (1088)
  | XChaCha20-Poly1305 ciphertext+tag
```

A v1 verifier sees a length or magic mismatch and rejects. A v2 verifier
accepts v1 only where the record's `version` says v1. There is no
"try both" parsing of an ambiguous field.

### 5.2 Hybrid KEM combiner

```
ss_x  <- X25519(ephemeral_sk, recipient_x25519_pk)          (reject non-contributory)
(ct, ss_m) <- ML-KEM-768.Encapsulate(recipient_mlkem_ek)
transcript <- SHA-256("CipherVault-HybridKEM-v1" || eph_pk || recipient_x_pk
                      || SHA-256(recipient_mlkem_ek) || ct)
(aead_key, nonce) <- HKDF-SHA256(salt <- transcript,
                                 ikm  <- ss_x || ss_m,
                                 info <- "CipherVault-HybridKEM-v1/key",
                                 len  <- 56)
ciphertext <- XChaCha20-Poly1305(aead_key, nonce, plaintext,
                                 aad <- "CipherVault-HybridBox-v1")
```

Properties:

- Secure if either X25519 or ML-KEM-768 is secure (standard hybrid argument).
- The transcript binds both public keys and the ML-KEM ciphertext, so a
  mismatch fails before AEAD.
- The recipient fingerprint is
  `SHA-256("CipherVault-HybridKEM-v1/fingerprint" || x_pk || mlkem_ek)`.
  It is a 32-byte digest, so existing 32-byte fingerprint fields keep working.
- ML-KEM implicit rejection is irrelevant: a bad ciphertext yields a wrong key
  and AEAD authentication fails.

### 5.3 Hybrid signature

```
payload <- "CipherVault-HybridSig-v1:" || context || ":" || message
ed_sig  <- Ed25519_sign(ed_sk, payload)
ml_sig  <- ML-DSA-65_sign_deterministic(ml_sk, message' <- payload,
                                        ctx <- "CipherVault-HybridSig-v1")
verify  <- Ed25519_verify_strict(ed_pk, payload, ed_sig)
           AND ML-DSA-65_verify_with_context(ml_pk, payload, ctx, ml_sig)
```

Both halves cover the same bytes. Context is non-empty and must not contain
`:`, preserving the prefix-free property of the existing Ed25519 domain
scheme. Verification requires **both** signatures; there is no
"either-succeeds" mode.

### 5.4 Deterministic PQ recovery keys from R

Reuse the existing 32-byte R; do not change Shamir shares or kit container
format:

```
ml_dsa_seed  <- HKDF-SHA256(ikm <- R, info <- "CipherVault-PQ-Recovery-v1/mldsa65-seed",  len <- 32)
ml_kem_seed  <- HKDF-SHA256(ikm <- R, info <- "CipherVault-PQ-Recovery-v1/mlkem768-seed", len <- 64)
```

The existing `CV_RSIGN` / `CV_RENCR` derivations remain untouched so v1 kits,
old recovery envelopes and all historical records still work. The PQ keys are
additional children of R, not replacements for the v1 children.

### 5.5 Version matrix (Phase 1)

| Object | v1 (legacy) | v2 (PQ suite) | Reader rule |
|---|---|---|---|
| `GenesisRecord` | Ed25519, 32-byte X25519 pk | hybrid sig, hybrid KEM pk blob | v2 only for v2 vaults |
| `DeviceCertificate` | Ed25519, 32-byte device pk | hybrid sig, hybrid device pk blob | implemented in Phase 1 |
| `EpochEnvelope` | X25519 sealed box, Ed25519 sig | hybrid box, hybrid sig | select by snapshot epoch |
| `OfflineRecoveryKit` | v1 descriptors | v2 hybrid descriptors | both parse |
| `SnapshotRecord` | Ed25519 | hybrid device signature | implemented in Phase 2 |
| `HeadRecord` | v1/v2 Ed25519 | v3 hybrid device signature | implemented in Phase 2 |

Phase 1 landed the root of trust, device certificates and the HNDL-critical
recovery path. Phase 2 now signs every new snapshot (v2) and head (v3) with the
hybrid device key; historical v1 snapshots and v2 heads remain verifiable under
their original Ed25519 rules.

### 5.6 Downgrade rules

- A vault is "PQ" iff its genesis record is version 2.
- A PQ vault MUST refuse to create v1 envelopes and MUST reject v1 device
  certificates presented as authority.
- A legacy vault continues to create and accept v1 records. It can be upgraded
  only by a deliberate re-root ceremony (Phase 3), never by a silent write.
- Old binaries fail closed on v2 records (length/magic mismatch) rather than
  accepting them with a weaker check.
---

## 6. Implementation plan

### Phase 0 - baseline and guardrails (this change)

- Freeze the audit above.
- Add `ml-kem` dependency at the workspace level.
- Add cross-version tests: v1 records must remain byte-identical and verify.

### Phase 1 - PQ root of trust and recovery path (this change)

Work packages:

1. **`ciphervault-crypto::pq`**
   - `HybridKemSecretKey` / `HybridKemPublicKey`, `seal_hybrid` / `open_hybrid`.
   - `HybridSigningKey` / `HybridVerificationKey`, `sign` / `verify`.
   - fixed-layout encoding/decoding with magic + version + suite.
   - deterministic derivations from R.
   - unit tests: roundtrip, tamper, wrong key, downgrade, low-order X25519.
2. **`ciphervault-format`**
   - genesis v2 sign/verify via hybrid recovery key.
   - device certificate v2 sign/verify via hybrid recovery key.
   - epoch envelope v2 sign/verify + hybrid sealed key.
   - keep v1 paths bit-for-bit.
3. **`ciphervault-recovery`**
   - kit v2 create/parse/validate/open-envelope; v1 read compatibility.
   - trust selection accepts v2 genesis/cert/envelope.
4. **`ciphervault-local-store`**
   - store hybrid device PQ key (encrypted) and PQ recovery descriptors.
   - create v2 envelopes for PQ vaults; fail closed if descriptors are wrong.
5. **CLI init / recover**
   - init creates v2 genesis, v2 device cert, v2 kit for software vaults.
   - `--hardware-token` stays v1 with an explicit warning.
   - recover derives hybrid descriptors from R and opens v2 envelopes.
6. **Operator ingestion**
   - accept genesis/cert/envelope v2 in the recovery log authorization path.
7. **Docs**
   - this document, ADR-015, `CURRENT_SECURITY_GUARANTEES.md` update.

Acceptance:

- `cargo test -p ciphervault-crypto -p ciphervault-format -p ciphervault-recovery -p ciphervault-local-store`
- A freshly initialized vault has genesis version 2, hybrid kit, and a v2
  envelope after `push --local`; `recovery test`/`restore --dry-run` succeeds.
- A v1 vault fixture still initializes, pushes, restores and recovers.
- Every new parser rejects: wrong magic, wrong version, truncated blob,
  swapped halves, Ed25519-only signature under a v2 key.

### Phase 2 - device and record signatures (implemented)

- Each PQ vault stores an independently generated 32-byte ML-DSA-65 seed,
  encrypted with the same local key protection as the Ed25519 key
  (`vault_metadata.device_pq_seed`, schema v6). Older Phase-1 vaults are
  backfilled with the seed their certificate already commits to.
- `DeviceCertificate` v2 carries the hybrid device public key.
- `SnapshotRecord` v2 and `HeadRecord` v3 are signed with the hybrid device key
  by `push`, `vault secret`, the watcher and maintenance capture paths.
- v1 snapshot/head writes remain only for legacy vaults and the PIV path.
- HSM path: hybrid = PIV Ed25519 signature + software ML-DSA half sealed to the
  device; document that the software half is only as strong as local custody.

### Phase 3 - legacy re-root and local history (implemented)

Command: `ciphervault migrate pq --kit <file> [--vault <dir>] [--purge-legacy]`

1. Parses and validates the offline kit, then checks that its Ed25519 recovery
   key matches the legacy genesis.
2. Refuses hardware-bound (PIV) vaults, already-PQ vaults and vaults with no
   retained snapshots.
3. Iterates every locally retained snapshot in chronological order, decrypts it
   under its original epoch, and re-captures it under a fresh epoch with a v2
   snapshot and v3 head chain. Parent IDs link the new history in order.
4. Builds a new database with a v2 genesis, v2 device certificate, independent
   device ML-DSA seed and the same recovery locator; imports the current
   tracked-file IDs; keeps the working tree untouched.
5. Swaps the new database into place and keeps the pre-migration database as a
   timestamped backup unless `--purge-legacy` is passed.
6. Writes a matching **v2 recovery kit** next to the input kit (for
   `kit.txt` it writes `kit.pq.txt`) and prints the required follow-up:
   `ciphervault push`, then `ciphervault recovery test --kit kit.pq.txt`.

Use the v2 kit for recovery: the old v1 kit contains the Ed25519 descriptors and
cannot verify the v2 genesis or v2 device certificate.

This re-encrypts every snapshot the local vault still holds. It does **not**
delete old X25519 envelopes already held by operators, and it cannot prove an
operator dropped a copy. Those copies remain HNDL-exposed until operator-side
expiry is implemented and completed.

### Phase 3b - operator expiry (planned)

- Add an authenticated retention call that proves old snapshot IDs and their
  envelopes were dropped by every operator, not just locally.
- Gate `--purge-legacy` on that proof for fleets; keep local purge available for
  single-machine vaults.
- Recovery drill mandatory after migration.

### Phase 4 - transport and account plane

- DPoP: add `bind_pubkey_hybrid_hex` claim and accept it alongside the existing
  Ed25519 claim during a transition window (planned).
- Operator vouchers/leases/PoS: **implemented in this change.** `/v1/info`
  advertises `operator_hybrid_signing_pk_hex` plus an Ed25519-signed
  `operator_hybrid_key_signature_hex` over
  `(operator_id, operator_signing_pk_hex, hybrid_pk)` in domain
  `operator_hybrid_key`; vouchers, leases and PoS receipts are emitted as
  `cvpq1:` CVSP blobs; the voucher ledger accepts either the legacy Ed25519
  issuer or the CVSP issuer, selecting the verifier from the signature tag, so
  outstanding Ed25519 vouchers drain without a flag day. The ML-DSA seed is
  independent (`operator_mldsa.seed`), never derived from the Ed25519 key.
- Transparency log: ML-DSA-65 checkpoint signature alongside Ed25519
  (**implemented**). Type `0xff` plus `ciphervault/mldsa65-note-v1`, because
  C2SP type `0x06` is specifically ML-DSA-44 cosignatures; the operator
  advertises `pq_verifier_key` in `/v1/log/info` and `open_checkpoint_hybrid`
  requires both lines. Witnesses can pin the PQ key with
  `CIPHERVAULT_WITNESS_TRUSTED_LOGS_PQ` and then reject Ed25519-only
  checkpoints.
- WebAuthn: cannot force PQ; document as accepted, hardware-bound factor.

### Phase 5 - CipherChain

- Block v5: variable-length validator public keys and signatures
  (algorithm-tagged), validator identity = SHA-256 of the encoded key.
- Hybrid validator signatures; consensus rules unchanged.
- Old blocks remain verifiable; new blocks require hybrid quorum.
- Design: [ADR-016](adr/016-cipherchain-block-v5.md) (format, consensus
  primitives and parallel v5 ledger implemented; activation, gossip and CLI
  wiring pending).

---

### Implementation status: Phases 1-3 (3 December 2026)

Verified on the working tree; all commands below were run with `cargo` and the
MSVC toolchain.

| Deliverable | Where | Status |
|---|---|---|
| Hybrid KEM/signature containers, encodings, derivations | `crates/crypto/src/pq.rs` | implemented, unit-tested |
| `GenesisRecord` v2 hybrid verify | `crates/format/src/schema.rs` | implemented |
| `DeviceCertificate` v2 hybrid verify | `crates/format/src/schema.rs` | implemented |
| `EpochEnvelope` v2 hybrid verify | `crates/format/src/schema.rs` | implemented |
| Kit v2 create/parse/validate/open | `crates/recovery/src/kit.rs` | implemented |
| `init` creates v2 genesis/cert/kit | `apps/cli/src/commands/init.rs` | implemented |
| Independent encrypted device ML-DSA seed, schema v6 | `crates/local-store/src/db/mod.rs` | implemented |
| `SnapshotRecord` v2 hybrid signing | `crates/snapshot/src/engine.rs` | implemented |
| `HeadRecord` v3 hybrid signing | `push`, `vault_secret`, `watcher` | implemented |
| `push --local` creates v2 envelopes | `crates/local-store/src/db/mod.rs` | implemented |
| `recover` derives hybrid descriptors and opens v2 envelopes | `apps/cli/src/commands/recover.rs` | implemented |
| Operator recovery-log authorization accepts v2/v3 | `services/operator/src/state/methods_recovery.rs` | implemented |
| Maintenance inventory carries the tagged root key | `services/maintenance/src/scheduler.rs` | implemented |
| `migrate pq` re-root + all retained snapshots re-encrypted | `apps/cli/src/commands/pq_migrate.rs` | implemented, tested |
| v1 records unchanged and verifiable | `crates/format/tests/schema_battery.rs` | 25/25 pass |

Test evidence:

- `cargo test --workspace --exclude ciphervault-cli`: every crate and
  integration suite passed (account, agent, chain, crypto, format, local-store,
  maintenance, operator, recovery, redact, snapshot, storage, translog).
- `cargo test --manifest-path apps/cli/Cargo.toml`: all CLI unit and integration
  suites passed, including the full PQ guardian disaster drill
  (`chaos_federation_drill`) and watcher replication.
- `crates/local-store/src/db/tests.rs::pq_vault_prepare_recovery_set_creates_hybrid_envelope`
  proves that a v2 vault stores a loadable independent device seed, binds it to
  the certificate, signs a v2 snapshot, produces a v2 envelope whose ML-KEM half
  opens to the epoch key, and stores a verifiable v3 head.
- `crates/format/tests/pq_schema.rs` proves v2 genesis/cert/envelope/snapshot
  and v3 head signatures verify and that tampering fails.
- `apps/cli/src/commands/pq_migrate.rs::rekey_rebuilds_v1_vault_as_pq_and_preserves_content`
  builds a legacy v1 vault with two signed snapshots and a v1 kit, runs the
  migration, then verifies: two re-encrypted v2 snapshots with a parent chain,
  v2 genesis, v2 device certificate, v3 head, a v2 kit whose recovery signing key
  matches the new genesis, and that the latest content restores byte-for-byte
  while the working file is untouched.

Known limits after Phase 3: every locally retained snapshot is re-encrypted, but
old X25519 envelopes already held by operators are not deleted, and the
timestamped legacy database still contains the old epochs and ciphertext until
`--purge-legacy` is used or the file is removed. PIV hardware vaults remain v1.
Phase-1 vaults created before schema v6 are backfilled with the device seed their
certificate already commits to; that seed is derived from Ed25519, while new
vaults use an independent random seed.

---

## 7. Test strategy

1. **Known-answer and roundtrip**: ML-KEM encap/decap, ML-DSA sign/verify,
   hybrid combiner, deterministic recovery derivation.
2. **Negative**: wrong magic/version/length, flipped bytes in each field,
   Ed25519-only blob under a v2 key, ML-DSA-only blob, low-order X25519,
   cross-vault/cross-epoch envelope replay.
3. **Backward compatibility**: v1 kit -> v1 envelope -> v1 genesis/cert/head;
   byte-identical CBOR for v1 records (CID stability).
4. **End-to-end**: init -> track -> push --local -> status -> restore preview ->
   recovery test -> recover --shares.
5. **Operator conformance**: append v2 genesis/cert/envelope to a recovery log,
   then push a v2 head; replayed v2 records must not downgrade v1 state.
6. **Performance**: measure ML-KEM decap and ML-DSA verify on the supported
   platforms; record envelope size growth. No benchmark claims without data.
7. **Fuzz**: decode paths for all new blobs (`cargo-fuzz` target suggestion).

---

## 8. Operational impact

| Metric | v1 | v2 | Delta |
|---|---|---|---|
| Recovery envelope | ~100 bytes + epoch key | ~1.2 KiB + epoch key | +~1.1 KiB per snapshot |
| Genesis record | ~250 bytes | ~5 KiB (hybrid pk + sig) | +~4.8 KiB once |
| Device certificate | ~200 bytes | ~3.6 KiB | +~3.4 KiB per cert |
| Kit printable | ~1 KiB | ~8 KiB (hex descriptors) | larger, file-first workflow |
| Operator record limit | 64 KiB | 64 KiB | still fits |
| CPU | X25519 + Ed25519 | + ML-KEM-768 + ML-DSA-65 | measure; both are millisecond-scale |

Recovery logs hold one envelope per snapshot; at 10,000 snapshots the added
envelope bytes are ~11 MiB, still within the 64 MiB per-locator log cap but
worth monitoring. `MAX_RECORDS_PER_LOCATOR` is unchanged.

---

## 9. Risks and open questions

1. **Unaudited PQ libraries.** `ml-kem 0.3.4` and `ml-dsa 0.1.2` are RustCrypto
   implementations without independent audit. Treat this as a Phase 0 risk;
   commission review before claiming PQ certification.
2. **Hybrid combiner review.** The construction follows standard practice but
   is project-specific. External review should check the transcript binding and
   the exact HKDF salt/info strings.
3. **Kit hand-transcription.** A v2 kit's public descriptors are long hex
   strings. The root material R remains 64 hex characters and
   hand-transcribable; the descriptors are validated by re-derivation, so a
   truncated descriptor fails closed. Recommend saving kits as files, not hand
   copies.
4. **Hardware tokens.** PIV cannot sign ML-DSA. Until PQ tokens exist, hardware
   vaults stay v1; document this in the init warning and release notes.
5. **Downgrade policy.** A PQ vault must never fall back to v1. The
   implementation enforces this at envelope creation, snapshot/head signing and
   record verification; a PQ vault with a missing device seed fails closed (or
   backfills only the Phase-1 derived seed its certificate already commits to).
6. **Recovery locator is public.** An attacker can enumerate a locator and
   download envelopes. That is unchanged; hybrid KEM is what protects them.
7. **Quantum-safe but not quantum-proof.** Hybrid is a risk-management choice,
   not a proof. State it that way in user-facing material.
8. **Historical envelopes cannot be un-recorded.** Phase 1 protects epoch keys
   sealed after the upgrade. Any X25519 envelope already copied by an operator
   or observer remains decryptable after a quantum break, even if a new hybrid
   envelope for the same epoch is published. Remediation requires re-encrypting
   the snapshot content under fresh epoch keys (Phase 3) and expiring the old
   snapshots; deleting the local epoch key alone does not help because R still
   derives the old X25519 key.
9. **Rollout order is operator-first.** Older operators do not understand v2
   records and a PQ vault will fail closed when it meets one. Upgrade the
   operator fleet (and any mirror/verifier) before initializing v2 vaults;
   never add a fallback that would let a PQ vault write v1 envelopes to an old
   operator.

---

## 10. References

- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard.
- FIPS 204, Module-Lattice-Based Digital Signature Standard.
- FIPS 205, Stateless Hash-Based Digital Signature Standard (future option for
  long-lived root signatures).
- RFC 9180, Hybrid Public Key Encryption (combiner conventions).
- `draft-ietf-tls-hybrid-design`, hybrid key exchange in TLS 1.3.
- `crates/snapshot/CHUNK_PROTOCOL_V2.md` for the existing v2 chunk protocol.
- `docs/CURRENT_SECURITY_GUARANTEES.md` for the current operational claims.
