# CV-PQ-1 Remediation Implementation Plan

- **Status:** Proposed
- **Date:** 2026-12-04
- **Baseline:** `main` at `3a1ac47` (v1.0.38)
- **Audit basis:** read-only audit of the vault, operator, maintenance and CipherChain v5 paths
- **Scope:** security fixes, correctness fixes, rollout blockers, test/CI recovery, and the work required to make the PQ claim honest
- **Out of scope:** external certification, a PQ WebAuthn factor, a PQ replacement for PIV hardware keys, and a PQ replacement for libp2p Noise. Those remain documented boundaries.

The purpose of this plan is to turn the audit findings into small, reviewable, test-backed changes. It is deliberately ordered so that **fail-closed security fixes land before feature work**, and so that consensus-critical v5 changes are designed in an ADR before code changes touch the block format.

---

## 1. Operating rules

1. **Fail closed.** A PQ path that cannot find its PQ material must error. It must never fall back to a classical record, key, receipt or chain.
2. **Suite comes from the key or the kit, never from the record's self-declared version.** The one exception is an explicit version-matrix check that also verifies the encoded key.
3. **v1-v4 compatibility is byte-for-byte.** Do not change old record hashes, JSON shapes, or Ed25519 verification rules. Add new formats behind new versions or separate types.
4. **v5 is a separate format, ledger, topic and domain.** Never reinterpret a v4 block as v5, never mix validator files, and never let a v5 chain fall back to v4.
5. **No `PROTOCOL_VERSION` bump until the release gates in section 9 pass.** v5 remains opt-in.
6. **Every fix needs a negative test that fails before the fix.** A happy-path test is not enough for a downgrade, replay, no-op receipt, or missing-signature bug.
7. **One work package per PR.** Consensus changes are not bundled with rollout or formatting changes.
8. **Do not read or print secret/kit contents.** Use paths, names, hashes and masked output only.
9. **Work in clean worktrees.** The primary checkout contains parallel user work; never stage the whole tree and never rewrite unrelated files.
10. **A green local build is necessary but not sufficient.** The three-operator drill and the v5 devnet are release gates, not optional demos.

---

## 2. Baseline and current blockers

The audit established:

- The workspace compiles and the release binaries (`ciphervault`, `ciphervault-operator`, `ciphervault-witness` 1.0.38) build.
- Library tests pass, but the full workspace run is not green: one real maintenance failure, stale transport/throughput fixtures, and a NAT/DCUtR environment failure.
- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` fail.
- `cargo audit` reports four vulnerabilities; the security workflow's `--deny unmaintained` mode adds at least one more failure.
- GitHub Actions cannot execute steps in this repository; local evidence is the current authority.
- All previously open PRs are merged; this plan starts from a clean `origin/main`.

The plan does not treat the merged PR list as evidence that the migration is complete. The remaining work is grouped below by the invariant it restores.

---

## 3. Work-package summary

| ID | Priority | Work package | Primary outcome | Estimate | Depends on |
|---|---|---:|---|---:|---|
| PQ-REC-01 | P0 | Recovery suite selection | A PQ kit can never rebuild a Legacy store | 1-2 d | none |
| PQ-OPS-01 | P0 | Hybrid receipt consumers | Maintenance and operator lease paths work with both receipt generations | 2-3 d | none |
| PQ-EXP-01 | P0 | Expiry receipt integrity | Receipts prove the requested deletions and are PQ-suite aware | 3-5 d | none |
| PQ-EXP-02 | P0 | Legacy inventory and purge gate | Pre-migration ciphertext can be named, expired and audited | 5-7 d | PQ-EXP-01 |
| PQ-CHAIN-01 | P0 | v5 transaction domain and activation nonces | v4 anchors cannot replay into v5 | 3-4 d | ADR |
| PQ-CHAIN-02 | P0 | v5 certificate determinism, proposer, median | Honest hubs cannot split on signature subsets | 4-5 d | ADR, CHAIN-01 |
| PQ-CHAIN-03 | P0 | v5 chain-ID and genesis binding | A v5 ledger rejects foreign-chain and malformed genesis blocks | 2-3 d | ADR |
| PQ-CHAIN-04 | P0 | v5 wire encoding and gossip size | A normal quorum certificate fits the gossip limit | 2-3 d | none |
| PQ-HYG-01 | P0 | Tests, CI, formatting, dependencies | The local release gate is green and the audit is clean | 2-4 d | parallel |
| PQ-CHAIN-05 | P1 | v5 catch-up and backfill | A late v5 operator can reconstruct the certified chain | 5-7 d | CHAIN-01..04 |
| PQ-CHAIN-06 | P1 | v5 producer, voter, multi-party activation | A multi-validator v5 fleet can make progress | 7-10 d | CHAIN-01..05 |
| PQ-CHAIN-07 | P1 | v5 anchor evidence and verify path | A v5 anchor is independently verifiable | 2-3 d | CHAIN-02, CHAIN-06 |
| PQ-ROLL-01 | P1 | Rollout CLI and audit surface | `init --suite`, suite status, `recovery audit`, `verify-anchor --suite pq` | 3-4 d | EXP-02, CHAIN-07 |
| PQ-CHAIN-08 | P1/P2 | v5 client transaction suite | Decision: hybrid client tx or an explicit boundary | 5-7 d if yes | ADR decision |
| PQ-HARD-01 | P2 | Smaller hardening items | Retention, vote-cap, object namespace, constructors, rotation policy | 3-5 d | P0 work |
| PQ-DOC-01 | P2 | Documentation and assurance | Canonical docs match the code; external review package is ready | 2-3 d | all |

**Calendar estimate:** The work-package estimates sum to roughly 47-75 developer-days, with a realistic midpoint around 60. That is **9-11 calendar weeks for one senior engineer plus a reviewer** once review, rebases and drill setup are included. A second engineer can run the security/expiry and v5 streams in parallel and reduce this to **6-7 weeks**, but **PQ-CHAIN-01/02/03 must stay with one owner** because they change the same consensus invariants. The stage schedule below assumes the one-engineer case; do not compress it into one-week stages without adding capacity.

---

## 4. Detailed work packages

### PQ-REC-01 — Recovery suite selection (P0)

**Problem.** `find_genesis_record` searches the PQ genesis and then falls back to the v1 genesis. `rebuild_store_after_recovery` chooses the reconstructed suite from the selected genesis. A v2 kit with only the old v1 genesis present produces a Legacy store and an Ed25519 device certificate.

**Changes.**

- Add an expected-suite input to `find_genesis_record` derived from the offline kit / recovery secret, not from the selected record.
- For a PQ kit, search only the PQ genesis. Do not use `.or_else()` to the Ed25519 genesis.
- For a Legacy kit, search only the Legacy genesis.
- Make the failure message actionable: the kit is PQ but the locator has no PQ genesis; the operator set is incomplete or stale.
- Pass the expected suite through `select_head`, `verify_snapshot`, `select_envelope`, `verify_local_snapshot_record` and the rebuilt-device-certificate path.
- Add a guard that a v2 kit can never write a v1 certificate or a Legacy store.

**Tests.**

- `recovery_rejects_a_pq_kit_with_only_a_v1_genesis` (red before, green after).
- `recovery_accepts_a_pq_kit_with_a_pq_genesis`.
- `recovery_accepts_a_legacy_kit_with_a_v1_genesis`.
- `recovery_rejects_a_v1_genesis_signed_by_the_ed25519_half_under_a_v2_kit`.
- Update the existing recovery tests that currently use only the legacy genesis.

**Acceptance.** A v2 kit fails closed when the PQ genesis is missing; a v1 kit still recovers a v1 vault; no test can construct a Legacy store from a PQ kit.

**PR.** Small, self-contained `fix(pq): make recovery suite selection fail closed`.

---

### PQ-OPS-01 — Hybrid receipt consumers (P0)

**Problem.** Maintenance decodes only the 32-byte `operator_signing_pk_hex` and verifies both lease and PoS receipts with it. Hybrid receipts use `cvpq1:` and a CVSP key. The scheduler therefore renews zero leases and always takes the full-object fallback. Separately, operator lease renewal/listing verifies only against the hybrid key, so pre-cutover Ed25519 leases fail.

**Changes.**

- Add one shared receipt verifier that takes `OperatorInfo` and dispatches on the signature tag. Reuse the logic already in `crates/storage/src/pool.rs`; do not duplicate a second interpretation of the tag.
- In `services/maintenance`, carry `OperatorInfo` (or both the Ed25519 and CVSP public keys) in the operator map. Do not store `[u8; 32]` as the only key.
- For a `cvpq1:` receipt with no hybrid key, **fail that operator**; do not silently skip and do not fall back to Ed25519.
- In `services/operator/src/state/methods_leases.rs`, make renewal and listing accept both the legacy Ed25519 receipt and the hybrid receipt. Re-sign the renewed lease with the operator's current suite.
- Update the transport-conformance and throughput fixtures to verify receipts with the correct key/tag. They are test drift, not product behavior, but they must not hide the real mismatch.
- Add a scheduler regression that starts with a hybrid operator and asserts all expected leases renew and PoS challenges verify.

**Tests.**

- `maintenance_repair::test_maintenance_audit_and_self_repair` (currently 0/3 leases, must be 3/3).
- New `maintenance_renews_hybrid_leases` and `maintenance_pos_accepts_cvpq1`.
- New `operator_renews_legacy_lease_after_cutover` and `operator_lists_legacy_and_hybrid_leases`.
- `cargo test -p ciphervault-operator --test transport_conformance`.
- `cargo test -p ciphervault-cli --test throughput_benchmark` (or the maintained equivalent).

**Acceptance.** Fleet audit/repair works against the current operator; legacy leases remain renewable/listable; no hybrid receipt is silently dropped.

**PR.** `fix(receipts): use suite-aware verification in maintenance and lease paths`.

---

### PQ-EXP-01 — Expiry receipt integrity (P0)

**Problem.** `ExpiryReceipt` signs and verifies with Ed25519 only, never validates its version, and the CLI checks only the locator, commitment CID and self-asserted operator ID. It does not compare the receipt's deleted/absent CIDs with the requested CIDs. It also reads the operator key from an unpinned `/v1/info`.

**Design decision (recommended).** Add an explicit receipt signature suite and require a version matrix:

- Legacy receipt: receipt version 1, Ed25519 signature.
- PQ receipt: receipt version 2, CVSP signature, and the operator's advertised hybrid key.
- Absent suite on an old receipt means Legacy **only when the commitment is Legacy**; a PQ commitment with a Legacy receipt must fail.
- Do not infer the suite from the signature length alone. Make the suite explicit and include it in the signed bytes.

**Changes.**

- Extend the format type with the suite tag (or a new versioned receipt type) and make `signing_bytes` validate the version/suite pair.
- Operator signs a PQ receipt with `self.hybrid_signing_key` and a Legacy receipt with `self.signing_key`.
- CLI loads the operator's pinned identity and hybrid key; for PQ, require the hybrid key and CVSP signature. A Legacy receipt is accepted only for a Legacy commitment.
- Compare the receipt's `deleted_envelopes`, `deleted_objects` and `already_absent` against the commitment's requested envelope/object sets. Reject missing, extra or mismatched CIDs. An empty receipt for a non-empty request is a failure.
- Compare the operator ID only after a pinned identity check; the self-asserted `/v1/info` value is not sufficient.
- Preserve the existing no-secret-output behavior and the receipt directory layout.

**Tests.**

- PQ receipt signed with Ed25519 is rejected.
- Legacy commitment with a Legacy receipt still verifies.
- Receipt with an empty deletion list for a non-empty request is rejected.
- Receipt with a missing or extra CID is rejected.
- Receipt from a different operator identity or unpinned key is rejected.
- `receipt.version` 99 / unknown suite is rejected.
- Existing `pq_schema` expiry binding test is updated so it no longer blesses an Ed25519 signature on a PQ-version receipt.

**Acceptance.** A no-op receipt cannot produce a success message; PQ deletion evidence is hybrid; the CLI requires a pinned operator identity.

**PR.** `fix(expiry): bind receipts to requested deletions and the PQ suite`.

---

### PQ-EXP-02 — Legacy inventory, purge gate and recovery audit (P0)

**Problem.** `migrate pq` rebuilds the database from re-encrypted snapshots. The new store does not retain the old v1 snapshot IDs, old epoch envelopes, or old object CIDs. `recovery expire` therefore cannot name pre-migration ciphertext. `--purge-legacy` deletes the old database backup without any receipt check. `recovery audit` does not exist.

**Changes.**

- Before the database swap, write a signed **legacy ciphertext inventory** containing:
  - vault ID, migration timestamp, source database backup name;
  - old snapshot record IDs;
  - old epoch numbers and envelope CIDs found in the local backup/log;
  - old object CIDs and manifest CIDs.
- Store the inventory in a durable location and sign it with the recovery authority. It is metadata, not secret material, but its integrity matters.
- Make `recovery expire` merge the inventory with the current store. A pre-migration inventory item must appear in the commitment, and the operator receipts must cover it.
- Make `--purge-legacy` refuse to delete the backup until:
  - the inventory is written and signed;
  - every configured operator returns a receipt covering the inventory;
  - the receipt set is verified against pinned identities and the expected suite.
- Add `recovery audit`: read-only comparison of inventory, current store, operator records and receipts; print counts and failures, never secret contents.
- Add a three-operator drill test: one operator withholds or returns a partial receipt; the command exits non-zero, keeps the backup, and does not purge. A retry after all receipts arrive is idempotent.
- Update the migration test to assert that old object CIDs appear in the generated commitment and that `--purge-legacy` is refused before receipts.

**Tests.**

- `migrate_pq_writes_legacy_inventory`.
- `recovery_expire_includes_pre_migration_objects`.
- `purge_legacy_requires_all_receipts`.
- `purge_legacy_succeeds_after_verified_receipts`.
- `recovery_audit_reports_missing_receipts_without_deleting`.
- Three-operator withholding drill (real in-process operators; no mocks).
- Existing `rekey_rebuilds_v1_vault_as_pq_and_preserves_content` remains green.

**Acceptance.** The first post-migration expiry can name and retire the old HNDL-exposed ciphertext. No backup is deleted without verified receipts. The drill proves a withholding operator fails the run.

**PRs.** Two PRs: `feat(expiry): preserve a legacy ciphertext inventory` and `feat(expiry): gate purge and add recovery audit`.

---

### PQ-CHAIN-01 — v5 transaction domain and activation nonces (P0)

**Problem.** `CommitmentTx::signing_bytes` contains only the chain ID and transaction fields. v5 activation reuses the v4 chain ID and seeds commitments but leaves nonces empty. A historical v4 anchor transaction verifies on v5 and passes `check_nonce(0)`. v5 transactions can also be replayed into v4.

**ADR first.** Write `docs/adr/017-cipherchain-v5-transaction-domain.md` before changing the wire format. It must specify:

- the v5 transaction signing domain and how it differs from v4;
- whether the suite is a domain prefix, a signed field, or both;
- the activation state import rule (commitments + nonces);
- compatibility rules for v4 transactions and old clients;
- rollback implications.

**Changes.**

- Add a v5 transaction signing/verification domain. Keep the v4 domain and v4 verifier unchanged.
- Include the transaction suite/version and chain ID in the v5 signing bytes.
- Extend `SovereignLedgerV5::create_activation` to accept the v4 nonce table and initial commitment leaves.
- Persist the nonce table in `initial_state_v5.json`; load must reconstruct it.
- Reject a transaction whose commitment already exists in the imported v4 commitment history.
- Ensure `anchor-pq` and the future v5 producer sign with the v5 domain.
- Keep v4 `CommitmentTx` and v4 block hashes byte-for-byte unchanged.

**Tests.**

- A v4 transaction with the shared chain ID fails v5 verification.
- A v5 transaction fails v4 verification.
- A historical v4 commitment cannot be anchored again at v5 activation.
- Nonces imported from v4 reject a reused v4 nonce and accept the next nonce.
- Activation reload preserves the nonce table and commitment history.
- Existing v4 chain tests remain green.

**Acceptance.** Cross-suite replay is impossible; activation carries the state needed to enforce it; the ADR is reviewed before the code PR.

**PR.** ADR PR, then `fix(chain): separate v5 transaction domain and seed activation nonces`.

---

### PQ-CHAIN-02 — v5 certificate determinism, proposer and median (P0)

**Problem.** Three coupled defects:

1. `attempt_commit` commits as soon as any quorum subset is collected; the block hash includes the exact signature vector. Different vote orders can produce different block hashes at the same height.
2. The ledger and hub do not require the proposer's signature; the light client does.
3. `attempt_commit` rewrites the header timestamp to the median, but `verify_proposer_signature` requires the proposer's `observed_ms` to equal the median.

**Design decision (recommended).**

- Make the canonical block hash independent of the variable signature subset. Keep a separate certificate containing the quorum signatures. The proposal hash and block hash are deterministic from the header/transactions; the certificate is evidence, not part of the block identity.
- Require the proposer's signature in `verify_header_signatures` for every committed block.
- Verify the proposer's endorsement against the proposer's own `observed_ms`; the median is enforced across all signatures. Do not require the proposer's sample to equal the median.

**Changes.**

- Update `BlockHeaderV5::block_hash` / `payload_for_signature` only in the ADR-approved way; do not silently change v4.
- Change `VoteCollectorV5` and `ChainSyncHubV5` to commit a deterministic block plus a certificate.
- Add proposer verification to `verify_header_signatures` or to every commit/load path.
- Fix `verify_proposer_signature` to accept the proposer's own sample.
- Update the v5 anchor proof and light client to verify the certificate and the canonical block.
- Add a test that two hubs receiving the same votes in different order commit the same block hash.

**Tests.**

- `v5_commit_is_deterministic_under_vote_reordering`.
- `v5_rejects_a_quorum_without_the_proposer`.
- `v5_light_client_accepts_a_median_that_differs_from_the_proposer_sample`.
- `v5_anchor_proof_verifies_when_median_differs`.
- `v5_rotation_verifies_when_median_differs`.
- Existing one-validator and four-validator tests updated; do not force the proposer to the median.

**Acceptance.** Honest hubs cannot split at one height; ledger, hub, light client and anchor proof agree; the proposer is accountable.

**PR.** ADR update, then `fix(chain): deterministic v5 certificates and proposer verification`.

---

### PQ-CHAIN-03 — v5 chain-ID and genesis binding (P0)

**Problem.** `check_block`, `replay_history`, and `assemble_genesis` do not compare the header chain ID with the ledger. `replay_history` ignores genesis height, previous hash and transaction root. `assemble_genesis` can write a chain that `load` rejects. `create_genesis`/`create_activation` do not canonicalize signature order.

**Changes.**

- `check_block`: reject `header.chain_id != self.chain_id`.
- `replay_history`: require the first block to have the activation height expected by the ledger (0 for genesis, or the explicitly stored activation height); zero previous hash for a genesis; the expected canonical transaction root; and a state root matching the imported initial state.
- `assemble_genesis`: validate chain ID, height, previous hash, transaction root and state root; reject `next_validator_keys` on a genesis; sort signatures deterministically.
- `create_genesis` / `create_activation`: canonical signature ordering; activation carries or verifies the v4 parent finality checkpoint.
- `load`: reject a block directory whose first block is not the expected genesis/activation.
- CLI readers (`anchor-pq`, `chain-explorer`, operator reload) must use the same chain ID as the writer; do not hardcode the canonical ID when a `--chain-id` was selected.

**Tests.**

- `v5_rejects_a_block_with_a_foreign_chain_id`.
- `v5_load_rejects_a_genesis_with_nonzero_prev_hash`.
- `v5_assemble_genesis_rejects_noncanonical_roots`.
- `v5_assemble_genesis_rejects_a_rotation`.
- `v5_custom_chain_id_round_trips_and_rejects_canonical_reload`.
- `v5_activation_rejects_a_wrong_parent_height`.
- Existing v4 compatibility tests remain green.

**Acceptance.** A v5 ledger cannot accept a mixed-chain history; an invalid genesis cannot be persisted; CLI readers and writers agree on the chain ID.

**PR.** `fix(chain): bind v5 genesis and block acceptance to the chain`.

---

### PQ-CHAIN-04 — v5 wire encoding and gossip size (P0)

**Problem.** `ValidatorKey.key`, `HybridBlockSignature.signature` and `ChainSyncEnvelopeV5.signature` are plain byte vectors serialized as JSON number arrays. A CVSP signature is 3,378 bytes, roughly 10-13 KB in JSON; a multi-signature certificate can exceed the 64 KiB gossip cap.

**Changes.**

- Use a compact, versioned encoding for binary fields: base64/hex strings with a dedicated serde module, or a binary envelope for v5 gossip. Do not change v4 JSON.
- Apply the same encoding to v5 block files and envelope serialization.
- Keep the 64 KiB cap unless measurements justify a change; compact encoding should fit a normal 7-validator certificate.
- Add size assertions for `Proposal`, `Vote`, `CertifiedBlock` and a rotation envelope at 4, 7 and 10 validators.
- Add a round-trip test for a 4-validator block and a large-set rotation.

**Tests.**

- Serialized v5 signature/key sizes are bounded.
- `Proposal`, `Vote` and `CertifiedBlock` envelopes below `GOSSIP_MAX_TRANSMIT_SIZE` at expected fleet sizes.
- A 4-validator certificate can be published and ingested over the real gossip path.
- Existing v5 JSON round-trip tests updated for the new encoding.

**Acceptance.** v5 gossip does not fail with `PublishError::MessageTooLarge` at normal fleet sizes; block files shrink substantially; no v4 wire change.

**PR.** `perf(chain): compact v5 key and signature wire encoding`.

---

### PQ-CHAIN-05 — v5 catch-up and backfill (P1)

**Problem.** `NeedCatchup` has no fetch target. `ChainSyncHubV5` has no adopt-tip/backfill/rebuild-with-storage. The only backfill RPC serves v4 blocks. A late or lagging v5 operator stays permanently stuck.

**Changes.**

- Add a v5 history rebuild/adopt-tip API: `SovereignLedgerV5::from_certified_tip` or an equivalent that takes a certified tip, validator set and block range, verifies each block and persists it.
- Add a v5 P2P/HTTP block-range fetch with a bounded window.
- Add `ChainSyncHubV5` state semantics: `complete` is false until the local history reaches the certified tip; `NeedCatchup` triggers a fetch; successful catch-up restores `complete`.
- Reject a peer-supplied genesis/validator set unless it contains the local tip and derives the same validator set, following the v4 untrusted-history rule.
- Add a late 4-validator hub test with multiple missing blocks and a rotation.
- Add a restart test: persisted chain reload plus missing-history catch-up.

**Acceptance.** A fresh v5 operator can bootstrap from a certified tip; a node missing more than one block or a rotation catches up; it does not accept a forked history; `complete` reflects reality.

**PR.** `feat(chain): add v5 catch-up and adopt-tip`.

---

### PQ-CHAIN-06 — v5 producer, voter and multi-party activation (P1)

**Problem.** Only `anchor-pq` produces a v5 block, and it requires a one-validator set and commits locally. `VoteMsgV5` exists only in tests. `publish_chain_v5` has no production caller. The operator has no v5 HTTP producer. `chain activate-pq` is the local solo path; there is no multi-party activation ceremony. Validator rotation has no CLI.

**Changes.**

- Add an operator-side v5 proposal path: block construction, local proposer signature, publish to `ciphervault/chain/5`, vote on valid proposals, collect certificates and commit.
- Add authenticated operator endpoints for v5 publish/admission and v5 block-range fetch, parallel to the v4 endpoints; do not overload the v4 envelope parser.
- Add a multi-party activation ceremony: a v4 finality certificate/checkpoint, an activation proposal, signature files, assembly and a reviewed activation command.
- Add a rotation command that uses the current set's quorum and applies at the next height.
- Replace the solo-only `anchor-pq` restriction for fleet mode with the operator producer; keep solo mode as a development path.
- Add a 4-validator devnet: propose, vote, commit, restart, catch up, rotate, anchor; one validator offline.
- Add a fork test: two proposals at one height; no reorg; the hub rejects a conflicting certified block.

**Acceptance.** A four-validator v5 fleet makes progress without a local solo chain; multi-party activation is reproducible from signature files; rotation works; no production command silently creates a one-validator fork.

**PRs.** Split into `feat(chain): v5 producer and votes`, `feat(chain): multi-party activation`, and `feat(chain): v5 rotation CLI`.

---

### PQ-CHAIN-07 — v5 anchor evidence and verify path (P1)

**Problem.** `anchor-pq` writes no checkpoint evidence. `verify-anchor` is v4-only. The v5 light client has no production caller. `anchor-pq` hardcodes the default chain directory and writes legacy version-0 transactions.

**Changes.**

- Make `anchor-pq` accept `--chain-dir`, `--chain-id` and the same transaction-version policy as v4, including the private form.
- Persist `CheckpointEvidence` for v5 anchors.
- Add `verify-anchor --suite pq` that loads the evidence, calls `SovereignLightClientV5::verify_anchor`, and prints a verified result.
- Make `chain-explorer --suite pq` accept the same chain directory/ID.
- Add tests for a valid proof, tampered proof, wrong chain ID, wrong validator set and missing evidence.

**Acceptance.** A v5 anchor is not write-only; an auditor can verify it offline against a trusted CVSP set; custom chain paths are honored.

**PR.** `feat(cli): persist and verify v5 anchor evidence`.

---

### PQ-ROLL-01 — Rollout CLI and audit surface (P1)

**Problem.** Vault `init` has no `--suite`; `status` does not show the suite, device seed provenance or envelope versions; `recovery audit` is absent; `recovery expire --purge-legacy` is not wired; the v5 chain paths are inconsistent.

**Changes.**

- `ciphervault init --suite legacy|pq` with `pq` as the default and a prominent warning for legacy. Hardware-token init remains Legacy-only and says so.
- `status --json` exposes the suite, device seed provenance (random/backfilled/hardware) and envelope/snapshot/head versions.
- Add `recovery audit` (read-only inventory/receipt comparison) and `recovery expire --purge-legacy` gated on receipts.
- Add `verify-anchor --suite pq`.
- Add `--chain-dir`/`--chain-id` to the v5 CLI commands that read or write a chain.
- Update help text and `HELP_TEMPLATE` exactly; add CLI tests.

**Acceptance.** A user can choose and see the suite; PQ init cannot silently create a legacy vault; recovery audit and purge have explicit, tested behavior; v5 commands cannot silently use a different chain directory.

**PR.** `feat(cli): expose PQ suite, recovery audit and v5 chain paths`.

---

### PQ-CHAIN-08 — v5 client transaction suite (P1/P2 decision)

**Problem.** v5 validator consensus is hybrid, but `CommitmentTx` still has a 32-byte Ed25519 client key and a 64-byte Ed25519 signature. `anchor-pq` writes version 0 transactions. A v5 anchor proof therefore trusts a classical client transaction.

**Decision.** Choose one:

- **Implement hybrid client transactions:** a new v5 transaction type with an algorithm-tagged client key/signature, a v5 signing domain, proof support, CLI support and a migration plan. This is a consensus/wire change and needs its own ADR.
- **Document the boundary:** release notes and security guarantees state clearly that v5 provides PQ validator consensus, not PQ client transaction authenticity. Do not call the chain fully post-quantum.

**Recommendation.** Make the decision explicit before PQ-CHAIN-06 ships. If the goal is a full PQ chain, implement it; if not, keep the claim narrow and do not let the ambiguity survive into release notes.

**Acceptance.** Either a hybrid transaction suite is implemented and proven, or the documentation and release notes consistently state the classical boundary.

**PR.** ADR PR first; implementation PR only if approved.

---

### PQ-HYG-01 — Tests, CI, formatting and dependencies (P0)

**Problem.** The full workspace is not green, formatting and clippy fail, and the dependency audit reports four vulnerabilities plus unmaintained/yanked crates. GitHub Actions reports `failure` with `steps: 0`, so there is no CI evidence.

**Changes.**

- Update the stale transport-conformance and throughput fixtures to use the tag-aware receipt path.
- Update the recovery-log duplicate append test to expect exact-record dedupe, not duplicate records; keep the torn-tail repair assertion.
- Run the NAT/DCUtR test alone; if it still fails in this environment, mark it environment-gated or fix the test setup, but do not hide it in the default green run.
- Fix the known clippy deprecations (`ml_dsa` seed methods) and the private-interface warning, or update the API with a tested shim.
- Run `cargo fmt --all` in a mechanical PR after the code PRs; keep formatting-only commits separate from logic. If formatting the whole tree is too disruptive, do it in its own isolated worktree and review it once.
- Bump/repair the dependency advisories:
  - `curve25519-dalek` to a fixed release (>=5.1.0 where compatible);
  - `snow` to a fixed release through the libp2p dependency chain;
  - `url` to >=2.5.9;
  - assess `chrono` and `paste` unmaintained status and keep the CI exception explicit;
  - address the yanked `pin-project-lite` where possible.
- Run `cargo audit --deny unsound --deny unmaintained` locally with the same exceptions as CI.
- Add `--no-fail-fast` to the workspace test command so all failures are reported.
- Keep the CI runner/billing outage separate from code: document that Actions did not execute; do not use `--admin` as a substitute for local evidence.

**Acceptance.** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --no-fail-fast`, `cargo audit` (CI flags), and the release build are green locally. CI is recorded as externally blocked until the runner is fixed.

**PRs.** Separate `chore(deps)`, `test(hygiene)` and `style(fmt)` PRs; do not combine a 1,000-line format diff with security code.

---

### PQ-HARD-01 — Smaller hardening items (P2)

- Fix expiry retention ordering: sort by the snapshot DAG/timestamp, not `device_counter`, or use a global ordering that is stable across devices. Keep the active head.
- Bind object deletion to the vault/locator: namespace objects or require the commitment's object CIDs to be present in the retained/expired record set. Do not allow a commitment for one vault to tombstone another vault's object.
- Cap `VoteCollectorV5` buckets and require a pending proposal for a vote, or evict non-winning buckets at the height boundary.
- Make v5 operator load failures loud: a corrupt v5 chain directory or malformed genesis must not leave the operator silently relaying unvalidated v5 traffic. Return an error or enter an explicit degraded state with metrics.
- Add a minimum validator-set size/overlap/timelock policy for v5 rotation, or document the single-key rotation risk as an explicit governance decision.
- Make `create_genesis`/`create_activation` refuse to overwrite an existing block file or non-empty chain directory; keep the CLI guard but enforce it in the library too.
- Add a `complete` state transition and tests for `ChainSyncHubV5`; `mark_syncing` must have a matching recovery path.
- Fix the deterministic genesis proposer limitation (lowest validator ID) or document the ceremony requirement and add a fallback proposer path.

**Acceptance.** Each item has a focused test; none changes the P0 release gate.

---

### PQ-DOC-01 — Documentation and assurance (P2)

- Update `docs/CV_PQ_1_REMEDIATION_PLAN.md` to remove “uncommitted” and reflect the actual merged state.
- Update `docs/POST_QUANTUM_CRYPTOGRAPHY_AUDIT_AND_MIGRATION.md` to say v5 activation/gossip/CLI is implemented only to the extent it is; link ADR-017 and the v5 safety fixes.
- Update `docs/adr/016-cipherchain-block-v5.md` status and add ADR-017 for the transaction domain/certificate decisions.
- Add a v5 section to `docs/CURRENT_SECURITY_GUARANTEES.md` with the validator-PQ/client-tx boundary.
- Add PQ links and status to `README.md` and `docs/README.md`.
- Update `docs/RELEASE_NOTES_PQ.md` after the fixes; do not claim full PQ until CHAIN-08 is decided.
- Prepare the external cryptographer review package: combiner, domains, version matrix, v5 certificate model, transaction domain, receipt suite.
- Run libFuzzer on Linux/macOS (nightly) and record the result; stable mutation tests already exist.
- Record CI evidence and the `steps: 0` outage explicitly.

**Acceptance.** A reader cannot find a stale “pending” status for a landed feature, and no document claims more PQ coverage than the code provides.

---

## 5. Execution sequence

### Stage 0 — Baseline (0.5 day)

- Confirm `origin/main` and create clean worktrees for each P0 package.
- Re-run the audit commands and record the exact failing-test list.
- Open the plan PR (this document).
- No source change until the plan is reviewed.

### Stage 1 — Fail-closed security and broken consumers (weeks 1-2)

1. PQ-REC-01 recovery suite.
2. PQ-OPS-01 hybrid receipt consumers.
3. PQ-CHAIN-03 chain/genesis binding (small, independent).
4. Start PQ-HYG-01 dependency inventory and fixture fixes in parallel.
5. Write ADR-017 for v5 transaction/certificate decisions.
6. Start the PQ-EXP-01 format/suite decision; do not code the receipt format until that decision is recorded.

### Stage 2 — Expiry and v5 safety (weeks 3-4)

1. PQ-EXP-01 receipt integrity.
2. PQ-CHAIN-01 transaction domain and activation nonces (after ADR-017).
3. PQ-CHAIN-02 certificate determinism/proposer/median (after CHAIN-01).
4. PQ-CHAIN-04 wire encoding and size (after CHAIN-02 to avoid hash churn).
5. Finish PQ-HYG-01 dependency and test fixes; leave repo-wide formatting for Stage 5.

### Stage 3 — HNDL and rollout slices (weeks 5-6)

1. PQ-EXP-02 legacy inventory and receipt-gated purge.
2. PQ-ROLL-01A `init --suite` and suite/device-seed status (no dependency on expiry).
3. PQ-CHAIN-05 backfill/adopt-tip.
4. PQ-CHAIN-07A solo v5 anchor evidence and `verify-anchor` path (can start after CHAIN-02; fleet integration waits for CHAIN-06).
5. Start the PQ-EXP-02 three-operator harness.

### Stage 4 — Fleet v5 and rollout completion (weeks 7-8)

1. PQ-CHAIN-06 producer/voter/multi-party activation.
2. PQ-CHAIN-07B fleet anchor integration.
3. PQ-ROLL-01B `recovery audit` and `--purge-legacy` (after EXP-02), and PQ-ROLL-01C `verify-anchor --suite pq` (after CHAIN-07).
4. Decide PQ-CHAIN-08 client transaction suite before CHAIN-06 ships.
5. Run the first four-validator devnet and the real three-operator withholding drill.

### Stage 5 — Hardening and release candidate (weeks 9-10)

1. PQ-HARD-01 smaller items.
2. Finish the three-operator expiry/recovery drill and the four-validator v5 devnet: activation, proposal, vote, commit, restart, catch-up, rotation, anchor.
3. Full local gate, dependency audit, release build.
4. PQ-HYG-01 repo-wide formatting and clippy cleanup after all behavior changes.
5. PQ-DOC-01 and external review package.

---

## 6. PR sequence

| Order | PR | Base | Notes |
|---:|---|---|---|
| 0 | `docs(pq): add remediation implementation plan` | `main` | This document |
| 1 | `fix(pq): make recovery suite selection fail closed` | `main` | Small; merge first |
| 2 | `fix(receipts): use suite-aware verification in maintenance and leases` | `main` | Independent |
| 3 | `fix(expiry): bind receipts to requested deletions and the PQ suite` | `main` | Needs expiry format decision |
| 4 | `docs(adr): add ADR-017 v5 transaction and certificate domains` | `main` | Design gate |
| 5 | `fix(chain): bind v5 genesis and block acceptance to the chain` | ADR | Small consensus fix |
| 6 | `fix(chain): separate v5 transaction domain and seed activation nonces` | ADR | Consensus |
| 7 | `fix(chain): deterministic v5 certificates and proposer verification` | #6 | Consensus; do not parallelize |
| 8 | `perf(chain): compact v5 key and signature wire encoding` | #7 | Wire format |
| 9 | `feat(expiry): preserve a legacy ciphertext inventory` | #3 | HNDL |
| 10 | `feat(expiry): gate purge and add recovery audit` | #9 | HNDL + CLI |
| 11 | `feat(cli): expose PQ suite, recovery audit and v5 chain paths` | #10, #5 | Rollout; split into 11A init/status, 11B recovery audit/purge, 11C v5 verify |
| 12 | `feat(chain): add v5 catch-up and adopt-tip` | #8 | Fleet |
| 13 | `feat(chain): v5 producer and votes` | #12 | Fleet |
| 14 | `feat(chain): multi-party activation` | #13 | Fleet |
| 15 | `feat(cli): persist and verify v5 anchor evidence` | #14 | Fleet; split 15A solo evidence, 15B fleet integration |
| 16 | `chore(deps): remediate audit advisories` | `main` | In parallel; isolate |
| 17 | `test(hygiene): repair stale fixtures and full-suite gate` | #1-#15 | After behavior changes |
| 18 | `style(fmt): apply rustfmt to the workspace` | #17 | Mechanical only |
| 19 | `docs(pq): sync status, guarantees and release notes` | #18 | Last |

If the user wants a shorter review surface, stack only the consensus PRs (#4-#8) and keep all other PRs main-based. Never combine #6/#7 with rollout or formatting.

ROLL-01 and CHAIN-07 are one work-package ID each in the summary table, but they are intentionally released in dependency-safe slices: 11A/11B/11C and 15A/15B. Do not merge a slice that depends on an unreleased slice just to keep the numbering tidy.

---

## 7. Test and evidence matrix

| Area | Command / test | Gate |
|---|---|---|
| Recovery suite | `cargo test -p ciphervault-cli --lib recover` and new suite tests | No PQ→Legacy fallback |
| Expiry receipts | `cargo test -p ciphervault-format --test pq_schema`; `cargo test -p ciphervault-operator --lib expiry`; `cargo test -p ciphervault-cli --lib recovery_expire` | Coverage, pinning, PQ signature |
| Legacy inventory | new `pq_migrate` + `recovery_expire` tests; three-operator drill | Pre-migration CIDs covered |
| Maintenance | `cargo test -p ciphervault-cli --test maintenance_repair`; scheduler test | 3/3 leases, PoS verifies |
| Operator leases | operator lib and `transport_conformance` | Legacy + hybrid leases |
| v5 block safety | `cargo test -p ciphervault-chain --test block_v5 --test ledger_v5 --test sync_v5` | Determinism, proposer, median, chain ID |
| v5 transaction replay | new v5/v4 replay tests | No cross-suite verification |
| v5 wire size | new serialized-size tests | Under 64 KiB at expected sets |
| v5 backfill | late 4-validator hub test; restart test | Fresh node catches up |
| v5 fleet | devnet: propose/vote/commit/restart/rotate/anchor | One validator offline still commits a quorum |
| Full build | `cargo check --workspace --all-targets` | Clean |
| Full tests | `cargo test --workspace --no-fail-fast` | All green |
| Format | `cargo fmt --all -- --check` | Clean |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | Clean |
| Supply chain | `cargo audit --deny unsound --deny unmaintained` | Only documented exceptions |
| Release | `cargo build -p ciphervault-cli --release`, operator, witness | Binaries report 1.0.x |
| CI | `gh run list/view` | If `steps: 0`, record the outage; do not call it green |
| Drill | real 3-operator withholding/expiry/recovery drill | Partial receipts fail; purge waits |

---

## 8. Bottlenecks and risk register

| Risk | Impact | Mitigation |
|---|---|---|
| v5 transaction/certificate changes are consensus-critical and coupled | A small change can fork honest nodes | ADR first; one owner; adversarial tests; no parallel agents on CHAIN-01/02/03 |
| Legacy inventory requires old snapshot/object metadata that the new store no longer holds | HNDL cleanup remains impossible | Write the inventory before swap; test with a two-snapshot v1 vault; keep the old DB backup |
| Expiry receipt format compatibility | Old receipt verification breaks or a PQ receipt remains classical | Explicit suite/version matrix; legacy fixtures; fail closed on unknown versions |
| No real multi-operator fleet in local CI | The three-operator drill may pass only in theory | In-process operator harness; one withholding operator; real CLI; no mocks |
| GitHub Actions does not execute steps | No external CI evidence | Local gate; document outage; separate code work from billing/runner issue; user-approved admin merge only if needed |
| `snow`/`curve25519-dalek` upgrades may require libp2p changes | Dependency fix cascades | Isolate in a dependency PR; build/test crypto and chain first; fall back to a documented risk if upstream blocks |
| Repo-wide formatting drift conflicts with parallel user edits | Noisy rebase and accidental file changes | Format only after code PRs; isolated worktree; explicit paths; never stage the user's tree |
| No independent cryptographic review | Cannot claim certification | Schedule the review package early; keep release notes honest |
| v5 producer/backfill is a large feature | Safety fixes get blocked behind feature work | Land P0 safety fixes first; keep v5 feature PRs separate and follow the devnet gate |
| The user edits the primary checkout in parallel | Mixed diffs / accidental staging | Clean worktrees, explicit pathspecs, never `git add -A` |
| Historical v1 ciphertext remains exposed until expiry | HNDL risk persists | Make the legacy inventory and receipt gate a P0; do not call migration retroactive protection |

---

## 9. Release gates

Do not call this release “post-quantum complete” until all of the following are true:

1. No P0 work package is open.
2. A PQ kit cannot rebuild a Legacy store; a PQ receipt cannot be Ed25519-only; a no-op expiry receipt cannot succeed.
3. Pre-migration ciphertext is represented in the legacy inventory and can be expired; `--purge-legacy` is receipt-gated.
4. Maintenance and operator lease paths work with both legacy and hybrid receipts.
5. v5 transaction replay is impossible; v5 certificate assembly is deterministic; proposer and median verification agree across ledger, hub, light client and anchor proof.
6. v5 chain-ID/genesis binding rejects foreign or malformed histories.
7. v5 gossip fits the cap at 4-10 validators with compact encoding.
8. A fresh v5 operator catches up; a multi-validator v5 devnet can propose, vote, commit, restart, rotate and anchor.
9. Full workspace tests, format, clippy, audit (CI flags) and release build are green.
10. A real three-operator expiry/recovery drill passes, including one withholding operator and a failed purge.
11. Documentation states the exact boundaries: v5 validator consensus vs client transactions, PIV/WebAuthn/Noise, historical HNDL, external review.
12. `PROTOCOL_VERSION` remains 4 until the activation and rollout gates are reviewed and approved.

---

## 10. Decisions to make before implementation

| Decision | Recommendation | Needed by |
|---|---|---|
| Expiry receipt suite representation | Explicit suite field or a versioned receipt type; include it in signed bytes | PQ-EXP-01 |
| v5 block identity vs certificate | Canonical block hash excludes the variable signature subset; certificate carries quorum evidence | PQ-CHAIN-02 |
| v5 activation finality | Carry a v4 quorum certificate/checkpoint in the activation record; do not rely on operator out-of-band notes alone | PQ-CHAIN-03/06 |
| v5 client transaction suite | Implement hybrid client tx if the claim is a full PQ chain; otherwise document the validator-only boundary | PQ-CHAIN-08 |
| `--purge-legacy` receipt threshold | Every configured replica, not a quorum; a withholding operator blocks purge | PQ-EXP-02 |
| Repo-wide formatting | Mechanical PR after all code PRs; do not mix with logic | PQ-HYG-01 |

---

## 11. Definition of done

A work package is done only when:

- the production code and its negative test are merged;
- the test fails before the fix and passes after;
- the relevant named test target and the full workspace check pass;
- the change is fail-closed and does not introduce a v1/v4 fallback;
- the documentation and release notes are updated in the same or a linked PR;
- the PR body states what is deferred and what is not proven;
- the user has reviewed and merged it (no self-approval);
- for v5, the devnet/drill evidence is attached, not just unit tests.

---

## 12. First three actions after approval

1. **PQ-REC-01** — remove the recovery `.or_else()` fallback and land the negative test.
2. **PQ-OPS-01** — make maintenance and operator lease verification suite-aware; confirm the scheduler renews 3/3 leases.
3. **ADR-017** — write the v5 transaction/certificate design before any v5 wire change; then land PQ-CHAIN-03 as the first small chain fix.

These three actions do not depend on each other and can run in parallel. They remove the most dangerous silent-downgrade paths before the larger v5 work begins.
