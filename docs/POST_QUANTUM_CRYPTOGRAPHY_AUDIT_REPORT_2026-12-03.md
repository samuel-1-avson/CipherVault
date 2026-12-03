# CipherVault CV-PQ-1 — Independent Migration Audit and Continuation Plan

Date: 3 December 2026
Scope: working tree at `codex/hermes-restore-preview` (34 modified, 5 untracked files)
Method: source review of every PQ-touched file, byte-level integrity checks, full workspace
compile, and execution of the PQ, v1-compatibility, migration and workspace test suites.

---

## 0. Verdict

**The migration is not corrupted.** Phases 1-3 are real, implemented, and their tests pass.
The `[REDACTED]` text you saw in source files is a tool-output redaction artifact, not damage
on disk (section 2). The code compiles and every PQ test passes.

However, the end-to-end post-quantum **guarantee is not yet true at the record layer**:
a PQ vault still accepts v1/v2 classical records that are signed only by the Ed25519 half.
A quantum forger can therefore bypass the hybrid signature on the recovery path. This is
finding F-01 and it must be fixed before Phase 4/5 work starts.

The second material problem is operational: the operator recovery log has a hard ceiling of
10,000 records, and this implementation writes **4 records per push**. The real ceiling is
therefore about **2,500 pushes per locator**, not the 10,000 snapshots stated in the plan
(section 8 of the migration document). The capacity table in that document is wrong by
roughly 4x in both records and bytes.

Status in one line: **Phases 1-3, WP-1..4 and the Phase 3b operator-expiry core are implemented
and tested; Phases 4-5 remain. F-01/F-02 are fixed. A "PQ-safe" claim still needs the external
cryptographer review and the three-operator drill.**

---

## 1. What is actually implemented (verified, not assumed)

| Phase | Deliverable | Where | Verification |
|---|---|---|---|
| 0 | Workspace `ml-kem 0.3.4`, `ml-dsa 0.1.2`; audit doc; ADR-015 | `Cargo.toml:33-39`, `docs/`, `docs/adr/015-...md` | build passes |
| 1 | Hybrid KEM + signature containers and derivations | `crates/crypto/src/pq.rs` | 6 unit tests pass |
| 1 | v2 genesis / device cert / epoch envelope sign+verify | `crates/format/src/schema.rs` | 5 PQ schema tests pass |
| 1 | Kit v2 create/parse/validate/open, v1 readable | `crates/recovery/src/kit.rs` | 13 recovery tests pass |
| 1 | `init` creates v2 genesis/cert/kit for software keys | `apps/cli/src/commands/init.rs` | code + tests |
| 1 | Operator recovery-log authorization accepts v2/v3 | `services/operator/src/state/methods_recovery.rs` | workspace tests pass |
| 2 | Independent 32-byte device ML-DSA seed, schema v6 | `crates/local-store/src/db/mod.rs:436-470, 505-700` | 41 local-store tests pass |
| 2 | Snapshot v2 / head v3 hybrid signing on every capture path | `crates/snapshot/src/engine.rs`, `push.rs`, `vault_secret.rs`, `apps/agent/src/watcher.rs` | tests pass |
| 3 | `migrate pq` re-root + all locally retained snapshots re-encrypted | `apps/cli/src/commands/pq_migrate.rs` | migration test passes |
| 3 | v2 kit written at `kit.pq.txt`, legacy DB backup, optional purge | same, lines 328-370 | migration test passes |
| 3b | Operator-side expiry core (commitment, tombstones, receipts, CLI) | `crates/format/src/schema.rs` (`ExpiryCommitment`, `ExpiryReceipt`), `services/operator/src/state/methods_recovery.rs`, `apps/cli/src/commands/recovery_expire.rs` | format 9, operator 100, CLI 312 tests; three-operator drill pending |
| 4a | Algorithm-tagged voucher/lease/PoS signatures (hybrid verify + signing APIs) | `crates/storage/src/signature_blob.rs`, `vouchers.rs`, `types.rs` | 54 storage tests |
| 4a | DPoP hybrid binding (`bind_pubkey_hybrid_hex`, `cnf_suite`) | `services/account/src/dpop.rs`, `scope_tokens.rs`, `secret_routes/scope_tokens.rs` | 12 DPoP + 173 account tests |
| 4b | Operator hybrid producer cutover and ML-DSA-65 transparency checkpoints | operator state, translog | implemented (see #91/#92) |
| 4c | WebAuthn, Noise | **not implemented** | hardware/session risk documented |
| 5 | CipherChain block v5 | **not implemented** | still Ed25519 `[u8;64]` |

### Test evidence from this audit

```
cargo check --workspace --all-targets                         -> Finished, no errors
cargo test --workspace --exclude ciphervault-cli              -> 493 passed, 3 ignored
                                                                (one NAT test fails in the parallel run; passes alone)
cargo test -p ciphervault-crypto                              -> 57 passed, 1 ignored
cargo test -p ciphervault-format                              -> 45 passed
cargo test -p ciphervault-recovery                            -> 13 passed
cargo test -p ciphervault-local-store                         -> 41 passed
cargo test --manifest-path apps/cli/Cargo.toml --lib \
  commands::pq_migrate::tests::rekey_rebuilds_v1_vault_as_pq_and_preserves_content
                                                              -> 1 passed
```

One unrelated test, `services/operator/tests/nat.rs::dcutr_upgrades_relayed_connection`,
failed once on a relay/timing assertion and passed when re-run alone. That is a flake, not a
PQ regression, but it means the "every suite passed" line in the migration document was not
reproducible in one run on this machine.

---

## 2. The "corrupted section": what it is and what it is not

There is **no byte-level corruption** in the tree:

- `cargo check --workspace --all-targets` succeeds, so no source file is syntactically broken.
- No `NUL` bytes and no `U+FFFD` replacement characters in `crates/`, `apps/`, `services/`,
  `docs/`, `.github/`.
- The only `[REDACTED]` literals in live source are intentional `Debug` guards
  (`pq.rs:188,349`, `schema.rs:329`).
- Raw bytes at the suspected spot in `crates/crypto/src/pq.rs` are valid:
  line 196 is `x25519: X25519StaticSecret::from(x25519_seed),`.
  It renders through the tool output as `X25519StaticSecret:[REDACTED]` because the
  CipherVault leak guard redacts `Secret`-shaped constructor spans in tool results. The same
  artifact appears at lines 227 and 570, and in `init.rs`, `recover.rs`, `pq_schema.rs` and
  `kit.rs` when read through the agent. The files themselves are clean.

If the corruption you saw was that `[REDACTED]` splice, nothing needs repairing in the source.
There is a real tooling problem behind it, covered in section 7.4: the guard's exact-value
redaction intermittently times out and fails closed, which blocks tool calls and makes source
review unreliable.

The sections that are genuinely wrong are in the plan document, not the code:

- **Section 8 (operational impact)**: envelope, genesis, certificate and capacity numbers are
  wrong. See F-02 and the corrected table in section 8 of this report.
- **Section 2.6**: still says the device ML-DSA seed "is currently derived from the Ed25519
  secret. Phase 2 replaces it". Phase 2 is implemented; new vaults use an independent random
  seed and only Phase-1 vaults are backfilled.
- **Section 6** labels Phase 0 and Phase 1 "(this change)" while Phase 2 and Phase 3 are also
  already implemented. The status labels are stale.

---

## 3. Design as built (CV-PQ-1)

### 3.1 Wire containers

| Container | Layout | Length |
|---|---|---|
| Hybrid KEM public key | `CVKP` \|\| ver=2 \|\| X25519 pk (32) \|\| ML-KEM-768 ek (1184) | 1221 B |
| Hybrid signature public key | `CVSP` \|\| ver=2 \|\| Ed25519 pk (32) \|\| ML-DSA-65 vk (1952) | 1989 B |
| Hybrid signature blob | `CVSG` \|\| ver=2 \|\| Ed25519 sig (64) \|\| ML-DSA-65 sig (3309) | 3378 B |
| Hybrid sealed box | ver \|\| suite \|\| eph X25519 pk (32) \|\| ML-KEM ct (1088) \|\| AEAD ct | 1138 B + plaintext |

All parsers enforce exact length, magic, version and suite; unknown values fail closed.
`crates/crypto/src/pq.rs:46-63` is the authoritative constant block.

### 3.2 Hybrid KEM combiner

```
ss_x = X25519(eph_sk, recipient_x_pk)          (contributory check)
(ct_m, ss_m) = ML-KEM-768.Encapsulate(recipient_ek)
transcript = SHA-256("CipherVault-HybridKEM-v1" || eph_pk || recipient_x_pk
                     || SHA-256(recipient_ek) || ct_m)
(aead_key, nonce) = HKDF-SHA256(salt=transcript, ikm=ss_x || ss_m,
                                info="CipherVault-HybridKEM-v1/key", len=56)
ct = XChaCha20-Poly1305(aead_key, nonce, plaintext, aad="CipherVault-HybridBox-v1")
```

This is a sound standard-style combiner: both public keys and the ML-KEM ciphertext are bound,
the shared secrets are concatenated in fixed order, and a break of either half alone does not
break the box. The recipient fingerprint is
`SHA-256("CipherVault-HybridKEM-v1/fingerprint" || x_pk || mlkem_ek)` and stays 32 bytes.

### 3.3 Hybrid signature

```
payload = "CipherVault-HybridSig-v1:" || context || ":" || message
ed_sig  = Ed25519_sign(ed_sk, payload)
ml_sig  = ML-DSA-65_sign_deterministic(ml_sk, payload, ctx="CipherVault-HybridSig-v1")
verify  = Ed25519_verify_strict(payload, ed_sig) AND ML-DSA-65_verify(payload, ml_sig)
```

Both halves cover the same bytes; there is no either-succeeds mode. The context is non-empty
and `:`-free, and the Ed25519 payload prefix is distinct from the v1
`CipherVault-Ed25519-v1:` prefix, so v1 and v2 signatures are not interchangeable.

### 3.4 Key hierarchy

```
R (32-byte offline root, unchanged)
|- Ed25519 recovery key             CV_RSIGN, unchanged
|- X25519 recovery key              CV_RENCR, unchanged
|- ML-DSA-65 recovery seed          HKDF(R, "CipherVault-PQ-Recovery-v1/mldsa65-seed")
|- ML-KEM-768 recovery seed         HKDF(R, "CipherVault-PQ-Recovery-v1/mlkem768-seed")
|- recovery locator                 CV_RLOCA, unchanged

device Ed25519 key (random, DB-protected)
|- independent ML-DSA-65 seed       random 32 B, encrypted in vault_metadata (schema v6)
```

Existing Shamir shares and the `CV_RSIGN` / `CV_RENCR` derivations are untouched, so old kits
and old envelopes still work.

### 3.5 Version matrix as implemented

| Object | v1 | v2 | v3 |
|---|---|---|---|
| GenesisRecord | Ed25519 | hybrid | - |
| DeviceCertificate | Ed25519 | hybrid | - |
| EpochEnvelope | X25519 box | hybrid box + hybrid sig | - |
| SnapshotRecord | Ed25519 | hybrid | - |
| HeadRecord | Ed25519 | Ed25519 + authority_generation | hybrid |

Note: `PROTOCOL_VERSION_PQ = 2` is numerically equal to `HEAD_RECORD_VERSION_V2 = 2` and
`CHUNK_WIRE_VERSION_V2 = 2`. The code uses the correct constants today, but this overloading
is a maintenance hazard (F-08).

---

## 4. Findings from this audit

Severity: Critical = confidentiality of historical data under HNDL; High = long-term integrity
or recovery hijack, or a hard operational ceiling; Medium = defense-in-depth or planning error;
Low = hygiene/maintainability.

### F-01 (High, security) — PQ vaults still accept classical records: signature downgrade

**Evidence**

- `crates/format/src/schema.rs:26-45` — `verify_record_signature` picks the algorithm from a
  boolean supplied by the caller, and the caller derives it from the record's own
  `version` field. `GenesisRecord::verify` (98-107), `DeviceCertificate::verify` (158),
  `EpochEnvelope::verify` (236) and `SnapshotRecord::verify` (420-429) all do this.
- `crates/recovery/src/trust.rs:54-58` — a head is verified with the hybrid key only when
  `head.version == HEAD_RECORD_VERSION_PQ`; otherwise the Ed25519 half of the certificate is
  used. `verify_snapshot` (151-177) and `select_envelope` (179-207) use the same pattern.
- `services/operator/src/state/methods_recovery.rs:147-244` — the operator authorizes v1
  heads, snapshots and envelopes the same way, even after a v2 genesis is registered.

**Why it matters**

A v2 device certificate (`CVSP`) contains the device's Ed25519 public key. A quantum adversary
running Shor recovers that Ed25519 private key from the public certificate. They can then mint
a **v1 HeadRecord and v1 SnapshotRecord** signed only by the classical half. `select_head`
accepts the forged head, `verify_snapshot` binds it to a forged snapshot, and the recovery
path can be pointed at attacker-chosen ciphertext or an old snapshot (rollback). Setting the
forged head's `parent_snapshot_ids` to the real head's snapshot ID makes the real head
non-maximal, so the forged head becomes the unique recovery head. The operator accepts the
same forged records because it also dispatches on the record version.

Confidentiality of *new* content is still protected by the epoch key, but the **integrity and
anti-rollback guarantee that the hybrid signature was supposed to provide is not PQ-safe**.
This directly contradicts migration-document sections 5.6 and 9.5 and
`CURRENT_SECURITY_GUARANTEES.md` ("it never silently downgrades").

**Fix**

1. Carry the expected suite from the genesis/kit (a `Suite` enum or `genesis.version`) into
   `select_head`, `verify_snapshot`, `select_envelope`, `verify_local_snapshot_record`,
   `snapshot_record_verified_by`, and the operator authorization.
2. In a PQ vault, require heads to be v3, snapshots and envelopes to be v2, and reject v1
   records signed by the Ed25519 half. In a legacy vault, reject v2/v3 records (already
   effectively fail-closed, but make it explicit).
3. Add negative tests: PQ genesis + v1 head/snapshot/envelope forged with the Ed25519 half
   must fail; PQ genesis + v3 head + v2 snapshot must pass.
4. Add a downgrade test to the operator suite: after a v2 genesis, a v1 head append is
   rejected.

Estimated effort: 1-2 days including tests.

### F-02 (High, operational) — Recovery-log capacity is 4x worse than the plan says

**Evidence**

- `services/operator/src/state/limits.rs:6-11`: 64 KiB per record, 10,000 records per
  locator, 64 MiB per log.
- `crates/local-store/src/db/mod.rs:1254-1258`: every `RecoverySet` contains the genesis,
  device certificate and epoch envelope.
- `crates/storage/src/pool.rs:340-367`: the client appends those records and then the head.
  There is no deduplication in `append_authorized_recovery_record_inner`.
- No compaction or pruning exists for recovery logs (unlike the transparency log, which has
  `crates/translog/src/compact.rs`).

**Actual sizes (from the fixed wire constants)**

| Object | v1 | v2/v3 | Delta |
|---|---|---|---|
| Epoch envelope | ~280 B | ~4.6 KiB | +4.3 KiB |
| Genesis record | ~250 B | ~6.7 KiB | +6.4 KiB |
| Device certificate | ~200 B | ~5.4 KiB | +5.2 KiB |
| Head record | ~200 B | ~3.5 KiB | +3.3 KiB |
| Recovery kit | ~1 KiB | ~7-8 KiB | +6-7 KiB |

Per push the log gains 4 records: genesis 6.7 + certificate 5.4 + envelope 4.6 + head 3.5
= **~20 KiB and 4 records**.

- Record cap: 10,000 / 4 = **2,500 pushes**.
- Byte cap: 64 MiB / 20 KiB = **~3,300 pushes**.

The record cap binds first. The plan's claim "at 10,000 snapshots the added envelope bytes are
~11 MiB" is wrong on both axes: the envelope delta is ~4.3 KiB (not 1.1 KiB), and 10,000
pushes would need 40,000 records, which the operator rejects long before that. Once the cap is
hit, every push fails and no new head can be published. A watcher capturing on every file
change can reach this in weeks; an hourly capture in about four months.

**Update (WP-2, 3 December 2026):** the operator now deduplicates exact records. Repeated
genesis and certificate records are no-ops, so the log grows 2 records per push (~8.1 KiB)
instead of 4 (~20 KiB). The record cap then binds at ~5,000 pushes, not 2,500. Signed
compaction is now implemented (`ciphervault recovery compact --keep N`): a
recovery-key-signed `CompactedRecoveryLog` retains the latest genesis, all certificates and
the last `2N` records, and each operator rewrites its log atomically. The record cap is no
longer a hard ceiling; the retained window is an explicit operational choice.

**Fix**

1. Stop re-appending the genesis and certificate on every push. Append them only when their
   CID changes, or deduplicate by CID at the operator.
2. Add recovery-log compaction: a certified checkpoint plus a pruned prefix, or a new
   "compacted log" record type that replaces the old prefix. This is the same problem the
   transparency log already solved.
3. Make the caps explicit and observable: a `status` warning at 70/90%, and a preflight
   check in `push`.
4. Correct the plan document (section 8) and add a capacity regression test that pushes
   enough synthetic records to prove the ceiling.

Estimated effort: 3-5 days for dedupe + compaction; 1 day for docs/preflight.

### F-03 (Medium, defense-in-depth) — Unknown record versions fall through to Ed25519

**Evidence**

`SnapshotRecord::verify` (`schema.rs:420-429`) does not validate that `version` is 1 or 2.
`verify_record_signature` treats anything other than `PROTOCOL_VERSION_PQ` as the legacy
Ed25519 path. A `SnapshotRecord` with `version = 99` and a 64-byte Ed25519 signature therefore
verifies under the Ed25519 half. The same is true of `GenesisRecord::verify`,
`DeviceCertificate::verify` and `EpochEnvelope::verify`. `HeadRecord::verify` is safe because
`validate_version_and_generation` rejects unknown versions.

Most call sites pre-filter with `protocol_version_supported`, so the main recovery path later
rejects a v99 record. But `apps/cli/src/dashboard/handlers.rs::snapshot_record_verified_by`
does not, and any future caller can be caught out.

**Fix**

Validate the version inside each `verify` (or pass it into `verify_record_signature`) and
return `MalformedRecord` for anything not explicitly supported. Add a negative test for
version 0, 3 and 99 on every record type.

Estimated effort: a few hours.

### F-04 (Medium, documentation) — Plan document drifts from the implementation

- Section 2.6 says the device ML-DSA seed is still derived from Ed25519. Phase 2 is
  implemented; new vaults use a random seed, only Phase-1 vaults are backfilled.
- Section 8 has the wrong sizes and capacity (F-02).
- Section 6 keeps "(this change)" on Phase 0/1 while Phase 2/3 are also done.
- Sections 5.6 and 9.5 claim PQ vaults never accept v1 authority. They do at the record layer
  (F-01).

**Fix**: update the document after F-01/F-02; record the commit SHA and CI run next to the
status table. A status document that overstates the guarantee is worse than no document.

### F-05 (Medium, recovery footgun) — `OfflineRecoveryKit::create` now defaults to v2

**Evidence**

`crates/recovery/src/kit.rs:72-78` calls `create_with_version(..., 2)`. Recovery chooses the
recipient fingerprint from `kit.version` (`apps/cli/src/commands/recover.rs:258-272`). A v2
kit against a v1 vault derives a PQ fingerprint that never matches a v1 envelope's X25519
fingerprint, so recovery fails.

The CLI's only production creator is `init`, which passes the version explicitly, so there is
no live CLI regression today. But this is a public library API: any external caller, test
helper, or future command that uses `create` for a legacy vault gets an unusable kit.

**Fix**

Remove the default, require an explicit suite, or derive the version from the vault genesis
when creating a kit for an existing vault. Make recovery try both fingerprints, preferring
the genesis suite, so a mis-versioned kit fails with a clear message instead of a generic
"no envelope" error.

### F-06 (Medium, assurance) — No KATs, no fuzz targets, no external review

The PQ tests are roundtrip, tamper and wrong-key tests. There are no NIST/FIPS 203/204
known-answer vectors, no property tests for the combiner, and no `cargo-fuzz` targets for
`HybridKemPublicKey::from_bytes`, `HybridVerificationKey::from_bytes`, `open_hybrid`,
`verify`, or the kit parser. `ml-kem 0.3.4` and `ml-dsa 0.1.2` are RustCrypto
implementations without independent audit. The migration document acknowledges this as PQ-05
but does not schedule it.

**Fix**: add FIPS 203/204 KATs (keygen, encapsulate/decapsulate, sign/verify with context),
a fuzz target per parser, and start an external review of the combiner and the exact
HKDF/context strings. No "PQ certified" claim before that.

**Update (WP-4, 3 December 2026):** KATs and binding tests are implemented.
`crates/crypto/tests/pq_kat.rs` runs six tests against the NIST ACVP-Server tag `v1.1.0.43`
(`gen-val/json-files/.../internalProjection.json`): ML-KEM-768 keygen, deterministic
encapsulation, decapsulation; ML-DSA-65 keygen, deterministic pure signing, and verification
(valid and invalid). The extracted fixtures and the source SHA-256 digests are in
`crates/crypto/tests/fixtures/`. `crates/crypto/tests/pq_hybrid_binding.rs` adds seven
combiner/transcript binding and redaction tests. Still open: fuzz targets and external review.

### F-07 (Low, hygiene) — Shared secret and seed locals are not zeroized

`crates/crypto/src/pq.rs` wraps the HKDF `ikm` in `Zeroizing`, but `mlkem_shared` is a plain
array and is dropped normally. `HybridKemSecretKey::from_seeds` and `HybridSigningKey::from_seeds`
accept raw arrays; callers zeroize some of them, not all. The test helper seeds are plain
arrays too.

**Fix**: wrap `mlkem_shared` in `Zeroizing`, take `Zeroizing<[u8; 32]>` in the seed
constructors, and zeroize seeds after key construction.

**Update (WP-4, 3 December 2026):** `mlkem_shared` is wrapped in `Zeroizing` in both
`seal_hybrid` and `open_hybrid`, and the derived ML-DSA seed in `from_ed25519` is zeroized.
The binding tests assert that `Debug` for `HybridKemSecretKey` and `HybridSigningKey` is exactly
`[REDACTED]`. The constructors still accept raw seed arrays; the crate's `zeroize` feature
scrubs internal copies on drop, and callers that need stronger guarantees should pass
`Zeroizing` values.

### F-08 (Low, maintainability) — Version constants collide numerically

`PROTOCOL_VERSION_PQ = 2`, `HEAD_RECORD_VERSION_V2 = 2` and `CHUNK_WIRE_VERSION_V2 = 2` are
three different meanings for the same integer. A `version == 2` check on the wrong record type
silently means something else. The current code happens to use the right constants, but this
is exactly the kind of mistake that a future refactor will make.

**Fix**: introduce a `Suite` enum (Legacy, Pq1) and per-record version newtypes, or at
minimum a `const` assertion and comments at every use.

### F-09 (Low, inventory gap) — libp2p Noise transport is not in the audit

`services/operator/src/swarm/mod.rs:687` generates an Ed25519 libp2p identity; `noise::Config`
(lines 763, 770) uses X25519 ECDH. The audit document lists operator vouchers but not the
swarm transport. Session data is already vault ciphertext, so HNDL impact is limited, but the
inventory is incomplete and the Ed25519 peer identity is quantum-forgeable.

**Fix**: add the Noise transport to section 2 and to the Phase 4 scope. Document that session
confidentiality is classical and that the vault's E2E layer is the primary control.

### F-10 (Low, migration robustness) — The DB swap is not atomic

`apps/cli/src/commands/pq_migrate.rs:346-363` renames `vault.db` to a timestamped backup and
then renames `vault.db.pq-new` into place. If the second rename fails (antivirus lock,
permissions, process crash), there is no `vault.db` and no automatic rollback. The code does
not handle that failure path.

**Fix**: use a single atomic replace where the OS offers one, or write a migration marker and
recover on next open; on failure of the second rename, rename the backup back. Add a fault
injection test.

### F-11 (Info, rollout blocker) — There is no way to initialize a legacy-suite vault

`init` always selects `PROTOCOL_VERSION_PQ` for software keys (`init.rs:76-120`); there is no
`--suite` flag. The plan says to upgrade the operator fleet before initializing v2 vaults, but
a user with an un-upgraded fleet cannot create a compatible vault with the current binary
except by using `--hardware-token` (which is semantically wrong) or an older build.

**Fix**: add `init --suite legacy|pq` (default `pq`), print a clear warning for `legacy`, and
show the suite in `status`. This is a rollout necessity, not a crypto issue.

### F-12 (Info) — Phase-1 backfill is not PQ-safe for that vault

Vaults created between Phase 1 and Phase 2 are backfilled with the ML-DSA seed derived from
the Ed25519 secret. A quantum attacker who recovers the Ed25519 key can derive the ML-DSA seed
and forge the hybrid half for those vaults. New vaults are fine. This is documented in the
plan's "known limits"; add a `status` warning and a device-key rotation path for affected
vaults.

### F-13 (Critical, migration blocker, found while planning the fix) — an existing v1 locator
rejects the v2 genesis

`append_authorized_recovery_record_inner` requires an incoming genesis
`recovery_signing_pk` to byte-match the registered one. A migrated vault's v2 genesis carries a
`CVSP` key whose Ed25519 half is the same `CV_RSIGN` child of R, but the full bytes differ.
An operator that already holds the v1 log therefore rejects the v2 genesis, then the v2
certificate, then the v3 head: `migrate pq` followed by `ciphervault push` cannot publish to
any existing locator. The local migration test never exercised an operator, so it did not
catch this.

Fix (implemented in WP-1): accept the v2 genesis when `genesis.verify()` succeeds and
`verification_ed25519_half(genesis.recovery_signing_pk) == registered_v1_pk`; transition the
registered authority to the v2 key and enforce the Pq1 suite from then on. Add operator
regression tests for the transition and for a different-root rejection.

---

## 5. Remaining implementation plan

### Phase 3b — Operator expiry (core implemented 3 December 2026; drill pending)

Goal: prove that old snapshot IDs, envelopes **and object ciphertext** were dropped by every
operator, not just locally, then gate `--purge-legacy` on that proof.

Work packages:

1. **Retention record**: a new authenticated record type, signed by the recovery key, that
   commits to the set of snapshot IDs / epochs to expire. It must be replay-resistant and
   bound to the locator and vault ID.
2. **Operator endpoint**: `POST /recovery/expire` (or a signed log record) that deletes or
   tombstones the matching log records and returns a signed receipt. The operator must be
   able to prove it no longer serves the old records.
3. **Quorum proof**: recovery verifies receipts from the required replica set and refuses
   `--purge-legacy` until every operator has acknowledged. A single unexpired operator keeps
   the exposure alive.
4. **Object expiry**: cover old chunk objects, not only envelopes. Re-encryption does not
   un-record operator-held old chunks; an old envelope plus old chunks is still a HNDL pair.
5. **CLI**: `ciphervault recovery expire --kit <file>` and `ciphervault recovery audit` with a
   per-operator expiry report.
6. **Tests**: an operator that did not delete is detected; a replayed expired snapshot is
   rejected; a partial quorum fails closed.

**Implemented (3 December 2026):** `ExpiryCommitment` and `ExpiryReceipt` are in
`ciphervault-format`; `POST /v1/recovery/{locator}/expire` verifies the recovery signature,
removes the named envelopes, tombstones named objects before deleting their bytes, refuses the
active head and any authority record, and returns an operator-signed receipt.
`ciphervault recovery expire --kit <file> --keep N` retains the newest N snapshots plus the
active head, subtracts chunks shared with retained snapshots, signs the commitment, and requires
a verified receipt from every configured operator. Tests: 9 format, 97 operator, 312 CLI.

**Still open:** the three-operator end-to-end drill, `ciphervault recovery audit`, gating
`migrate pq --purge-legacy` on receipts, and the libp2p route (the P2P transport returns 501
today).

Estimated effort: 1-2 weeks.

### Phase 4 — Transport and account plane (not started)

1. **DPoP** (`services/account/src/dpop.rs`): add `bind_pubkey_hybrid_hex` carrying a `CVSP`
   key and a suite tag; accept the existing Ed25519 claim during a transition window; bind
   the access token to the hybrid key. Add a downgrade test.

**Implemented (3 December 2026):** scope tokens can be bound with
`bind_pubkey_hybrid_hex`; the mint sets `cnf_suite = "pq-hybrid"` and the DPoP proof carries a
CVSG Ed25519+ML-DSA-65 signature. Tokens without a suite claim keep the legacy Ed25519 path.
Tests cover a valid hybrid proof, replay, hybrid-vs-Ed25519 downgrades in both directions,
legacy unsuited tokens, unknown suites and hybrid key validation.
2. **Operator vouchers / leases / PoS** (`crates/storage/src/types.rs`): replace the
   `signature_hex` fields with algorithm-tagged blobs (`cv1:` / `cvpq1:` or a CBOR struct);
   keep old records readable; update every verifier.
3. **Transparency log** (`crates/translog/src/note.rs`, `checkpoint.rs`): add ML-DSA-65
   checkpoint signatures alongside Ed25519. Witnesses already use ML-DSA-44 (type `0x06`);
   decide whether to upgrade witnesses to 65 or document the split.
4. **WebAuthn** (`services/account/src/webauthn_crypto.rs`): cannot force PQ; document as a
   hardware-bound factor and require user verification for high-risk operations.
5. **libp2p Noise** (`services/operator/src/swarm/mod.rs`): add to the inventory; consider a
   hybrid handshake or document the residual risk.

Estimated effort: 2-3 weeks.

### Phase 5 — CipherChain (not started)

1. **Block v5**: variable-length validator public keys and signatures with an algorithm tag;
   validator identity = SHA-256 of the encoded key.
2. **Hybrid validator signatures**; consensus rules unchanged.
3. **Compatibility**: old blocks remain verifiable; new blocks require a hybrid quorum;
   activation height and mixed-validator tests.
4. **Migration tooling**: a validator key rotation/upgrade path and a clear rollback plan.

Estimated effort: 3-4 weeks.

### Cross-cutting work that must not be skipped

- F-01 and F-02 remediation before Phase 4/5.
- FIPS 203/204 KATs, fuzz targets, external combiner review.
- Operator-first rollout and a compatibility matrix.
- Guardian kit redistribution after migration: v2 kits have different descriptors; mixing v1
  and v2 guardian shares fails closed (good), but operators must reissue every guardian kit.
- Recovery drills after every migration and every operator upgrade.
- A `ciphervault pq status` command showing suite, device seed provenance (random vs
  backfilled), envelope versions in the log, and operator support.

---

## 6. Why re-encryption does not yet close HNDL

`migrate pq` re-encrypts every snapshot the local vault still holds under fresh epochs. That is
necessary but not sufficient:

- The old X25519 envelopes already published to operators are not deleted. The recovery log is
  append-only and has no expiry endpoint.
- The old chunk ciphertext may still be held by operators under their retention lease. An
  envelope plus the matching chunks is decryptable after a quantum break.
- The timestamped legacy database still contains the old epochs and ciphertext until
  `--purge-legacy` or manual deletion.
- The old v1 kit file remains on disk next to the new `kit.pq.txt`; using it against the new
  vault fails, but it is an operational hazard.

Until Phase 3b proves deletion everywhere, the honest claim is: **new snapshots are HNDL-safe
under CV-PQ-1; historical snapshots are only safe once every operator has expired the old
records.** That is the gap the plan already names, and it is the most important thing left.

---

## 7. Bottlenecks and risks

### 7.1 Security assurance

- `ml-kem 0.3.4` and `ml-dsa 0.1.2` are unaudited RustCrypto implementations. No KATs, no
  ACVP, no external review. Treat any "post-quantum certified" wording as unsupported.
- F-01 means the end-to-end integrity guarantee is not PQ-safe today. Confidentiality of new
  snapshots is strong (X25519 + ML-KEM-768); authentication/anti-rollback is not.
- F-06 (no fuzzing) leaves the new parsers untested against malformed input beyond a handful
  of hand-written cases.

### 7.2 Operational

- Recovery-log ceiling: ~2,500 pushes per locator (F-02). No compaction.
- PIV hardware tokens cannot sign ML-DSA; hardware vaults remain v1. A PQ token or a sealed
  software PQ half is required to move them.
- Kit size: a v2 kit is ~7-8 KiB of hex. File-first workflow only; hand transcription is not
  realistic. Guardian kit redistribution is a manual step.
- Migration swap is not atomic (F-10). A failed rename can leave no active DB.
- Rollout order: old operators reject v2/v3 records; there is no legacy-suite init flag (F-11),
  so a user with an old fleet is stuck.

### 7.3 Process

- **The entire PQ implementation is uncommitted** on `codex/hermes-restore-preview`
  (34 modified, 5 untracked), mixed with unrelated Hermes plugin and `device id` changes.
  There is no commit SHA, no CI run, no reviewable PR, and no rollback point. A `git clean` or
  a bad merge destroys the work. Commit it to a dedicated `feat/cv-pq-1` branch and open a PR
  before any more implementation.
- The migration document's status table is not tied to a commit or CI run. Fix that when the
  PR is opened.
- One NAT test is flaky; do not use "all tests passed" as a release gate without a re-run.

### 7.4 Tooling (the thing that looked like corruption)

The CipherVault guard's exact-value redaction runs on tool arguments/results with a 10-second
timeout (`plugins/ciphervault/hooks.py:727-751`). On this workspace it:

- rewrites `Secret`-shaped constructor spans in rendered output to `[REDACTED]`, which makes
  a valid Rust file look corrupted;
- sometimes times out and fails closed, blocking otherwise harmless calls (a 300-byte
  `write_file` and `cmd.exe` invocations that contain the Visual Studio path were blocked
  during this audit);
- makes `cargo` unusable unless the MSVC environment is exported manually, because the
  guard's shell does not inherit the Developer Prompt.

Workarounds used for this audit:

```bash
export PATH="/c/Program Files/Microsoft Visual Studio/18/Community/VC/Tools/MSVC/14.51.36231/bin/Hostx64/x64:$PATH"
export INCLUDE='C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231\include;C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\ucrt;C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared;C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um'
export LIB='C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231\lib\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\ucrt\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64'
cargo check --workspace --all-targets
```

Exported variables persist across foreground terminal calls but are **not** inherited by
Hermes background processes: the two background `cargo check` runs in this audit still failed
with `failed to find tool "cl.exe"` after the exports. Run builds in the foreground, or wrap
them in a `.bat`/`.ps1` that calls `vcvars64.bat` first.

Recommended fixes: instrument `_scrub_full_text` to log its duration and the payload size;
cache the vault's exact-value index; raise the timeout for large/source payloads; and add a
"source file" exemption for paths under `crates/`, `apps/`, `services/`, `docs/` when the
content contains no secret-shaped value. Also add a `cargo` wrapper that sources the MSVC
environment on Windows.

---

## 8. Corrected operational numbers

| Metric | v1 | CV-PQ-1 | Delta |
|---|---|---|---|
| Recovery envelope | ~280 B | ~4.6 KiB | +4.3 KiB |
| Genesis record | ~250 B | ~6.7 KiB | +6.4 KiB |
| Device certificate | ~200 B | ~5.4 KiB | +5.2 KiB |
| Head record | ~200 B | ~3.5 KiB | +3.3 KiB |
| Kit (printable) | ~1 KiB | ~7-8 KiB | +6-7 KiB |
| Records per push | 4 | 4 | unchanged |
| Bytes per push | ~1 KiB | ~20 KiB | +19 KiB |
| Record cap | 10,000 | 10,000 | unchanged |
| Effective push ceiling (record cap) | ~2,500 | ~2,500 | unchanged |
| Effective push ceiling (64 MiB cap) | ~3,300 | ~3,300 | unchanged |
| 10,000-push log size (if cap allowed) | ~10 MB | ~200 MB | +190 MB |

The plan's section 8 should be replaced with this table once F-02 is fixed.

---

## 9. Recommended order of work

1. **Freeze and commit** the current tree on a dedicated `feat/cv-pq-1` branch; open a PR with
   the audit document and this report. Record the commit SHA and CI run. (Today.)
2. **Fix F-01** (suite enforcement) and add the downgrade tests. This is the only change that
   makes the "PQ-safe" claim truthful. (1-2 days.)
3. **Fix F-02** (record dedupe + compaction + capacity preflight) and correct section 8.
   (3-5 days.)
4. **Fix F-03, F-05, F-10** and the stale document sections. (1-2 days.)
5. **Add KATs and fuzz targets** (F-06), then start external review. (1 week.)
6. **Phase 3b** operator expiry, including object expiry and the quorum proof. (1-2 weeks.)
7. **Phase 4** DPoP, vouchers/leases/PoS, translog checkpoints, WebAuthn documentation,
   Noise inventory. (2-3 weeks.)
8. **Phase 5** CipherChain block v5 and validator migration. (3-4 weeks.)
9. **Rollout**: operator fleet upgrade, `init --suite` flag, guardian kit redistribution,
   recovery drills, release notes. (parallel with 6-8.)

Do not start Phase 4/5 before step 2. Expanding the suite while the record layer accepts
classical downgrades increases the surface without fixing the guarantee.

---

## 10. Verification log (this audit)

```
# Byte-level integrity
grep -rl $'\ufffd' crates apps services docs   -> none
grep -rlP '\x00' crates apps services docs     -> none
grep -rnF ':[REDACTED]' crates apps services docs -> none
od -c crates/crypto/src/pq.rs (lines 193-199)  -> valid Rust; no corruption

# Build
cargo check --workspace --all-targets          -> Finished, no errors (1m17s)

# Tests
cargo test --workspace --exclude ciphervault-cli
  -> 493 passed, 3 ignored; `dcutr_upgrades_relayed_connection` fails in the
     parallel run and passes alone (relay/timing isolation, not PQ)
cargo test -p ciphervault-crypto                -> 57 passed, 1 ignored
cargo test -p ciphervault-format                -> 45 passed
cargo test -p ciphervault-recovery              -> 13 passed
cargo test -p ciphervault-local-store           -> 41 passed
cargo test -p ciphervault-snapshot              -> 22 passed
cargo test -p ciphervault-format --test pq_schema
  -> 5 passed (v2 genesis/cert/envelope/snapshot, v3 head, v1 compatibility)
cargo test -p ciphervault-format --test schema_battery
  -> 25 passed (v1 records unchanged)
cargo test --manifest-path apps/cli/Cargo.toml --lib \
  commands::pq_migrate::tests::rekey_rebuilds_v1_vault_as_pq_and_preserves_content
  -> 1 passed (re-root + two snapshots + content restore)
```

### WP-1 follow-up (suite continuity, 3 December 2026)

```
cargo test -p ciphervault-format --test pq_schema          -> 7 passed
cargo test -p ciphervault-recovery --test pq_downgrade     -> 3 passed
cargo test -p ciphervault-recovery                         -> 13 + 3 passed
cargo test -p ciphervault-operator --lib                   -> 94 passed
cargo test -p ciphervault-local-store                      -> 41 passed
```

The new tests prove: a PQ vault rejects a v1 head/snapshot/envelope signed by the Ed25519
half of its v2 certificate; a legacy vault still accepts v1 and v2 heads; an operator
transitions a v1 locator to v2 only when the CVSP Ed25519 half matches the registered v1
recovery key, and rejects a different root.

Environment note: the shell needed the MSVC `cl.exe`, `INCLUDE` and `LIB` variables exported
manually (section 7.4). The first full check failed with `failed to find tool "cl.exe"`, which
is an environment issue, not a code issue.

---

## 11. Bottom line for the next session

- Update 3 December 2026: WP-1 is now implemented in the working tree (uncommitted). `Suite`
  enforcement is in `format`, `recovery/trust`, `local-store`, the CLI util/dashboard and the
  operator; the v1→v2 locator transition is implemented and tested. WP-2 (capacity) is next.
- We are at: **Phase 3 complete in the working tree, all PQ tests green, uncommitted.**
- The migration is **not corrupted**; the `[REDACTED]` view is a guard artifact.
- The two things that must happen before more features:
  1. enforce suite continuity end-to-end (F-01);
  2. fix the recovery-log ceiling and its documentation (F-02).
- The remaining plan is Phase 3b (operator expiry, including old object ciphertext), Phase 4
  (DPoP, vouchers/leases/PoS, translog checkpoints, WebAuthn documentation, Noise inventory)
  and Phase 5 (CipherChain block v5).
- The biggest non-code risk is that none of this is committed; the second is that the plan
  document currently overstates the guarantee and understates the log growth.
