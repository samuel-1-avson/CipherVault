# CV-PQ-1 Remediation and Continuation Plan

Status: approved for execution
Date: 3 December 2026
Basis: `POST_QUANTUM_CRYPTOGRAPHY_AUDIT_REPORT_2026-12-03.md`
Scope: fix the record-layer suite downgrade, make migration publishable to existing
operator logs, fix recovery-log capacity, harden parsers, then complete Phases 3b-5.

---

## 0. Decisions

1. **Keep the algorithm suite as it is: Ed25519 + ML-DSA-65 and X25519 + ML-KEM-768.**
   Both PQ halves are NIST category 3 (~192-bit classical), which is matched and stronger
   than ML-DSA-44 (category 2). Do not downgrade the vault to ML-DSA-44 to save bytes.
2. **Do not remove Ed25519/X25519.** They are the classical halves of the hybrid and the
   compatibility path for v1 records. The suite stays secure if either half survives.
3. **ML-DSA-44 stays only in the transparency-log witness path.** C2SP type `0x06` is defined
   over the 1312-byte ML-DSA-44 key; changing it is a separate key-rotation project. Phase 4
   adds ML-DSA-65 checkpoint signatures alongside Ed25519 instead.
4. **Add a `Suite` abstraction now.** It is the minimum needed to enforce suite continuity and
   the first step toward CV-PQ-2 agility (for example ML-KEM-1024 + ML-DSA-87 or an SLH-DSA
   root) without touching every call site.
5. **No new feature work before WP-1 and WP-2 pass.** Expanding the suite while records can
   downgrade is worse than standing still.

---

## 1. Work packages

| WP | Finding | Outcome | Estimate | Depends on |
|---|---|---|---|---|
| WP-0 | process | commit the current tree on `feat/cv-pq-1`; record SHA and CI | 0.5 day | - |
| WP-1 | F-01, F-13 | suite continuity enforced client- and operator-side; v1→v2 locator transition | 2-3 days | WP-0 |
| WP-2 | F-02 | recovery-log dedupe/compaction, capacity preflight, corrected numbers | 3-5 days | WP-1 |
| WP-3 | F-03, F-05, F-10 | version validation in `verify()`, kit suite pinning, atomic migration swap | 2 days | WP-1 |
| WP-4 | F-06, F-07 | KATs, fuzz targets, zeroization, external review kickoff | 1 week | WP-1 |
| WP-5 | Phase 3b | operator expiry proof incl. object ciphertext, quorum gate | 1-2 weeks | WP-2 |
| WP-6 | Phase 4 | DPoP, vouchers/leases/PoS, translog checkpoints, WebAuthn, Noise | 2-3 weeks | WP-3, WP-4 |
| WP-7 | Phase 5 | CipherChain block v5 and validator migration | 3-4 weeks | WP-6 |
| WP-8 | F-11, rollout | `init --suite`, `pq status`, operator-first rollout, kit reissue, drills | parallel | WP-1 |

**Status (3 December 2026):** WP-1 is implemented in the working tree and its tests pass:
`Suite` in `ciphervault-format`, suite enforcement in `trust`, local-store, util, dashboard and
the operator, the v1→v2 locator transition, and the new regression tests
(`crates/format/tests/pq_schema.rs`, `crates/recovery/tests/pq_downgrade.rs`,
`services/operator/src/state/tests.rs`). The work is still uncommitted (WP-0).

Definition of done for every WP: code compiles, new tests fail before the fix and pass after,
v1 fixtures remain byte-identical, and the audit report/plan are updated with the new state.

---

## 2. WP-1 — suite continuity (the security fix)

**Status: implemented in the working tree; tests green (3 December 2026).**

### Problem

`crates/recovery/src/trust.rs`, `apps/cli/src/util.rs`,
`apps/cli/src/dashboard/handlers.rs`, `crates/local-store/src/db/mod.rs` and
`services/operator/src/state/methods_recovery.rs` choose the verifier from the **record's own
version**. A PQ vault therefore accepts a v1 head/snapshot/envelope signed only by the
Ed25519 half of a v2 certificate. A quantum forger who recovers that Ed25519 key can mint a
v1 head, chain it onto the real head, and force recovery to an old or attacker-chosen
snapshot. The hybrid signature is bypassed.

### Second problem: migration cannot publish

`append_authorized_recovery_record_inner` requires an incoming genesis `recovery_signing_pk`
to byte-match the registered one. A migrated vault's v2 genesis carries a `CVSP` key whose
Ed25519 half is the same `CV_RSIGN` child of R, but the full bytes differ, so an operator
that already holds the v1 log rejects the v2 genesis, then the v2 certificate, then the v3
head. `ciphervault migrate pq` followed by `ciphervault push` fails against every existing
locator. This is a **migration blocker** (new finding F-13).

### Design

Add to `crates/format/src/schema.rs`:

```rust
pub enum Suite { Legacy, Pq1 }

impl Suite {
    pub fn from_genesis(&GenesisRecord) -> Result<Self, FormatError>;
    pub fn from_recovery_key(&[u8]) -> Result<Self, FormatError>; // 32 B vs CVSP
    pub fn is_pq(self) -> bool;
    pub fn record_version(self) -> u32;      // 1 or 2
    pub fn accepts_genesis(self, u32) -> bool;
    pub fn accepts_certificate(self, u32) -> bool;
    pub fn accepts_snapshot(self, u32) -> bool;
    pub fn accepts_envelope(self, u32) -> bool;
    pub fn accepts_head(self, u32) -> bool;  // Legacy: 1|2, Pq1: 3
}
```

Rules:

- PQ vault (genesis v2): only v2 certs, v3 heads, v2 snapshots, v2 envelopes.
- Legacy vault (genesis v1): only v1 certs, v1/v2 heads, v1 snapshots, v1 envelopes.
- Unknown versions fail closed in `Suite` and in each record's `verify()`.

Call sites to thread the suite through:

- `crates/recovery/src/trust.rs`: `select_head`, `verify_snapshot`, `select_envelope`.
- `apps/cli/src/util.rs`: `verify_local_snapshot_record`.
- `apps/cli/src/dashboard/handlers.rs`: `trusted_snapshot_keys`,
  `snapshot_record_verified_by`, `local_snapshot_signature_verified`.
- `crates/local-store/src/db/mod.rs`: new `suite()`, `validate_capture_authority_for_key`,
  `latest_capture_authority_for_key`, `prepare_recovery_set_signed`.
- `services/operator/src/state/methods_recovery.rs`: track `registered_suite`; enforce on
  every incoming head/snapshot/envelope/cert.
- `crates/recovery/src/kit.rs`: a v2 kit only opens v2 envelopes, a v1 kit only v1.
- `apps/cli/src/commands/recover.rs`: keep the kit as a first filter, but the genesis is
  authoritative; fail with a clear suite-mismatch error.

Operator transition rule (F-13):

1. Scan the log; remember the latest valid genesis and its suite.
2. Incoming v2 genesis when the registered authority is v1:
   accept only if `genesis.verify()` succeeds and
   `verification_ed25519_half(genesis.recovery_signing_pk) == registered_v1_pk`.
   This proves the same offline root R produced both keys, because the v2 Ed25519 half is the
   existing `CV_RSIGN` child. Transition the registered authority to the v2 key and set the
   suite to Pq1.
3. Once Pq1, reject every v1 cert/head/snapshot/envelope append.
4. Once Legacy, reject v2/v3 records (already fail-closed by key parsing; make it explicit).

### Tests

- `crates/format/tests/pq_schema.rs`: `Suite` accepts/rejects the full version matrix and
  rejects 0, 3 and 99 where appropriate.
- `crates/recovery/tests/pq_downgrade.rs` (new):
  - PQ vault fixture: v2 genesis, v2 cert, v3 head, v2 snapshot, v2 envelope → all pass.
  - Forge a v1 head and v1 snapshot signed by the Ed25519 half of the v2 cert → `select_head`
    and `verify_snapshot` reject.
  - Same for a v1 envelope → `select_envelope` rejects.
  - Legacy fixture still accepts v1 and v2 heads.
- `services/operator/src/state/tests.rs`:
  - v1 genesis + v1 cert + v1 head append accepted.
  - v2 genesis whose Ed25519 half matches the v1 recovery key → accepted and transitions.
  - v2 genesis with a different Ed25519 half → rejected.
  - after transition, a v1 head or v1 cert append → rejected.
  - a v3 head and v2 cert under the transitioned authority → accepted.
- `crates/local-store/src/db/tests.rs`: a PQ vault refuses to prepare a recovery set for a v1
  snapshot, and a legacy vault refuses a v2 snapshot.

### Acceptance

```
cargo test -p ciphervault-format --test pq_schema
cargo test -p ciphervault-recovery
cargo test -p ciphervault-local-store
cargo test -p ciphervault-operator
cargo test --manifest-path apps/cli/Cargo.toml --lib commands::pq_migrate
cargo check --workspace --all-targets
```

All pass; the new downgrade test fails if the suite checks are removed (verify by temporarily
disabling one check).

---

## 3. WP-2 — recovery-log capacity

**Status: implemented (3 December 2026).** Operator dedupe, the client capacity warning, and
recovery-key-signed compaction are in place. `ciphervault recovery compact --kit <file>
--keep N` keeps the latest genesis, every device certificate, and the last `2N` records,
signs a `CompactedRecoveryLog`, and asks every operator to rewrite its log to that set. The
operator verifies the commitment against the registered recovery authority, requires every
retained record to exist, and copies the previous log to `<locator>.pre-compact` before one
rename replaces it, so the locator never goes without a log (COMPACT-01, fixed 5 December
2026). On first use, the operator also restores a log that releases up to 1.0.38 left between
the two renames of a compaction or expiry. The command warns that snapshots outside the window are no longer recoverable from the compacted
operators; the local database still holds them. The compact endpoint has its own tight rate
limit because each accepted request rewrites the whole log.

### Problem

Each push appends 4 records (genesis, certificate, envelope, head) at roughly 20 KiB in
CV-PQ-1. The 10,000-record cap therefore binds at **2,500 pushes**, not the 10,000 snapshots
in the plan. There is no dedupe or compaction, and the 64 MiB byte cap binds around 3,300
pushes. Once hit, pushes fail permanently.

### Design

1. **Dedupe at the operator**: before append, compute the record CID and skip (return the
   existing offset, not an error) when the exact bytes are already in the log. This alone
   removes repeated genesis/cert records.
2. **Append genesis/cert only on change**: the client already has the previous log; skip
   `set.records` entries whose CID is already published. Keep a `published_record_cids` set
   in the local DB, or ask the operator for the CID index.
3. **Compaction**: a `CompactedRecoveryLog` record signed by the recovery key that commits to
   the retained prefix/suffix CIDs, plus an operator-side rewrite that keeps the latest
   certified head, the current genesis/cert, and the envelopes referenced by retained
   snapshots. Old records are replaced by the compacted record, not silently deleted.
4. **Capacity preflight**: `push` warns at 70% and refuses at 95% with a clear message and a
   `ciphervault recovery compact` instruction.
5. **Correct the numbers** in the migration document and add a synthetic test that appends
   enough records to prove the ceiling and the post-compaction behavior.

### Acceptance

- A vault with 3,000 synthetic pushes can still publish after compaction.
- The log size stays below 64 MiB with 5,000 retained snapshots.
- Dedupe is idempotent: appending the same genesis twice does not grow the log.
- The capacity table in the plan matches measured bytes (test prints them).

---

## 4. WP-3 — parser and migration hardening

**Status: implemented (3 December 2026).** Version validation in every `verify()` and kit suite
pinning landed with WP-1. The migration activation now restores the legacy database (and its
sidecars) if the second rename fails, so a failed activation no longer leaves the workspace
without an active vault. A `vault.db.pq-swap` marker is written before the legacy database is
moved aside; on the next `migrate pq` run a missing `vault.db` is restored from the backup named
in the marker, a completed swap clears the stale marker, and a malformed marker is rejected.
After a successful migration the old kit gets a `<kit>.retired` marker naming the v2 kit, and
loading a retired kit prints a warning. Tests cover interrupted-swap restore, completed-swap
cleanup, malformed markers and the retired-kit marker.

1. **Version validation in every `verify()`** (`GenesisRecord`, `DeviceCertificate`,
   `EpochEnvelope`, `SnapshotRecord`): reject anything not explicitly supported instead of
   falling through to the Ed25519 path. `HeadRecord` already does this.
2. **Kit suite pinning**: `OfflineRecoveryKit::create` must not default to v2. Require an
   explicit `Suite`, or derive it from the vault genesis. `open_envelope` must reject an
   envelope whose version does not match the kit suite.
3. **Atomic migration swap**: replace the two-rename sequence with a single replace where
   possible, or write a `migration.pending` marker and recover on next open; on failure of the
   second rename, restore the backup. Add a fault-injection test.
4. **Old-kit quarantine**: rename `kit.txt` to `kit.v1.retired.txt` after a successful
   migration (or print a prominent warning and write a `.retired` marker). The v2 kit is the
   only valid recovery material for the new vault.

---

## 5. WP-4 — cryptographic assurance

**Status: KATs, binding tests and zeroization implemented (3 December 2026); fuzz targets and
external review remain open.** `crates/crypto/tests/pq_kat.rs` runs six NIST ACVP-Server
(v1.1.0.43) KATs for ML-KEM-768 keygen/encapsulation/decapsulation and ML-DSA-65
keygen/deterministic signing/verification; fixtures carry the source SHA-256 digests.
`pq_hybrid_binding.rs` covers combiner and transcript binding plus Debug redaction.
`mlkem_shared` and the derived ML-DSA seed are zeroized.

1. **KATs**: FIPS 203 ML-KEM-768 keygen/encap/decap vectors and FIPS 204 ML-DSA-65
   keygen/sign/verify vectors (including context handling), committed as fixtures.
2. **Property tests**: hybrid combiner binding (swap ephemeral key, recipient key, ML-KEM ct,
   shared-secret order), signature transcript binding (context, message, domain prefix).
3. **Fuzz targets**: `HybridKemPublicKey::from_bytes`, `HybridVerificationKey::from_bytes`,
   `open_hybrid`, `HybridVerificationKey::verify`, kit parser, envelope/CBOR parsers.
4. **Zeroization**: wrap `mlkem_shared` and all seed locals in `Zeroizing`; add a test that
   the debug output of every secret type is redacted.
5. **External review**: send the combiner, the exact HKDF/context strings and the version
   transition rule to an independent cryptographer. Record the review in `docs/`.
6. **Agility registry**: document the suite ID, the algorithm pair and the version matrix in
   one place; add a `Suite` test that a hypothetical CV-PQ-2 ID is rejected until implemented.

**Fuzz coverage (3 December 2026):** six `cargo-fuzz` targets in `fuzz/` cover
`HybridKemPublicKey::from_bytes`, `HybridVerificationKey::from_bytes`, `open_hybrid`,
`HybridVerificationKey::verify`, the recovery-kit parser and canonical-CBOR record decoding.
The fuzz crate compiles with `cargo check --manifest-path fuzz/Cargo.toml --bins`. Stable
mutation tests (`crates/crypto/tests/pq_parser_mutation.rs`,
`crates/format/tests/cbor_mutation.rs`) execute 72,000 malformed inputs per run. libFuzzer
execution needs nightly on Linux/macOS and was not run on this Windows host. External review
remains the only open WP-4 item.

---

## 6. WP-5 — Phase 3b operator expiry

**Status: core implemented (3 December 2026); three-operator drill, `recovery audit`, purge
gating and the P2P route remain open.**

1. A recovery-key-signed `ExpiryCommitment` naming the snapshot IDs, epochs, envelope CIDs
   and object CIDs to retire.
2. `POST /recovery/expire` on each operator: verify the commitment, delete or tombstone the
   matching log records and objects, return a signed receipt bound to the locator and
   commitment.
3. Client `ciphervault recovery expire --kit` and `ciphervault recovery audit`; require
   receipts from the full replica set before `--purge-legacy`.
4. A replayed expired snapshot must be rejected by `select_head`/`verify_snapshot`.
5. Cover **object ciphertext**, not only envelopes: re-encryption does not un-record old
   chunks.

Acceptance: a three-operator drill where one operator withholds its receipt blocks the purge;
after all three receipts, the old records and objects are gone and recovery of the old
snapshot fails closed.

---

## 7. WP-6 — Phase 4

**Status: DPoP hybrid binding, algorithm-tagged voucher/lease/PoS signatures, operator producer
cutover, ML-DSA-65 transparency checkpoints, and WebAuthn/Noise risk documentation implemented
(3 December 2026).**

1. **DPoP**: add `bind_pubkey_hybrid_hex` (CVSP) and a suite claim; accept Ed25519 during a
   transition; bind the token to the hybrid key; downgrade tests.
2. **Vouchers / leases / PoS**: replace `signature_hex` with algorithm-tagged blobs; keep old
   records readable; update every verifier and the operator's voucher path.

**Implemented:** shared `crates/storage/src/signature_blob.rs` codec; bare Ed25519 and `cv1:`
blobs verify with a 32-byte key, `cvpq1:` blobs require a CVSP key and a CVSG signature, and a
key/suite mismatch fails closed. `WriteVoucher::issue_hybrid`, `LeaseReceipt::sign_hybrid` and
`ProofOfStorageReceipt::sign_hybrid` provide hybrid producers; all verifiers accept both
formats. The operator publishes its CVSP key in `/v1/info`, issues `cvpq1:` vouchers/leases/
receipts by default, and accepts legacy Ed25519 issuers during drain.
3. **Transparency log**: add ML-DSA-65 checkpoint signatures alongside Ed25519; keep witness
   ML-DSA-44 (type `0x06`) and document the split, or plan a witness key rotation to 65.
4. **WebAuthn**: document as hardware-bound and not PQ; require user verification for
   high-risk operations.
5. **libp2p Noise**: add to the inventory; document X25519/Ed25519 session risk; consider a
   hybrid handshake if libp2p exposes one.

---

## 8. WP-7 — Phase 5

**Status: v5 format, hybrid consensus, activation, anchor proofs, gossip envelopes, a v5 sync
hub, local operator loading, and CLI genesis/init/activation landed; multi-party activation and
the v4/v5 explorer/backfill boundary remain rollout work.**

1. Block v5 with variable-length, algorithm-tagged validator keys and signatures.
2. Validator identity = SHA-256 of the encoded key.
3. Hybrid validator signatures; consensus rules unchanged; old blocks verifiable.
4. Activation height, mixed-validator tests, key rotation and rollback plan.

---

## 9. WP-8 — rollout

Runbook: [POST_QUANTUM_ROLLOUT.md](POST_QUANTUM_ROLLOUT.md). Release notes:
[RELEASE_NOTES_PQ.md](RELEASE_NOTES_PQ.md).

1. `init --suite legacy|pq` (default `pq`) with a clear warning for legacy; `status` shows the
   suite, device seed provenance and envelope versions.
2. Operator-first rollout: publish a compatibility matrix (old operator ↔ v1/v2/v3 records),
   upgrade mirrors and verifiers before creating PQ vaults.
3. Guardian kit reissue after migration; mixed v1/v2 share sets fail closed by design.
4. Recovery drill after every migration, operator upgrade and compaction.
5. Release notes: state plainly that historical envelopes/objects remain HNDL-exposed until
   Phase 3b proves deletion everywhere.

---

## 10. Order of execution

1. WP-0 commit today.
2. WP-1 suite enforcement + locator transition (this change).
3. WP-2 capacity.
4. WP-3 hardening.
5. WP-4 assurance.
6. WP-5 Phase 3b.
7. WP-6 Phase 4.
8. WP-7 Phase 5.
9. WP-8 rollout in parallel from WP-1 onward.

Do not start WP-6/WP-7 before WP-1 and WP-2 are green.
