# CV-PQ-1 / CipherChain v5 Audit Findings — 2026-12-04

| Field | Value |
|---|---|
| Baseline | `origin/main` **`69187c0b6dd3c513029a999d07dcd1de0f5b6af4`** (merge of #110), workspace **1.0.38** |
| Scope | Independent verification of `PQ_MIGRATION_STATUS_REPORT_2026-12-04.md` against code and tests; remediation of the top findings |
| Verdict | **Not production post-quantum complete.** Three P0s are open at baseline; two of them (EXP-04, MIG-01) were found in this audit. |
| Evidence class | Local Windows runs only. GitHub Actions executes no steps (see §1.3). |

Every claim below cites code at `69187c0` or a recorded local run. No secret, recovery kit, guardian share, private key, `.env` value, session token or vault database content was read. Drills use disposable temp vaults and synthetic values.

---

## 1. Environment and commands

### 1.1 Host and toolchain

| Item | Value |
|---|---|
| OS | Windows 11 Pro 10.0.26320, 16 logical CPUs |
| Rust | `rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1`, host `x86_64-pc-windows-msvc`, LLVM 22.1.8 |
| C toolchain | MSVC 14.51.36231 (VS 18 Community), exported via `vcvars64.bat` in the same `cmd` as every cargo call |
| Target dir | `C:\Users\samue\cv-tgt\shared` (see §1.4 for why) |
| Worktrees | clean worktree per work package, each from `69187c0` (`CipherVault-pqa` detached for gates) |

### 1.2 Phase 1 gate at `69187c0`

| Gate | Command | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | **pass** (exit 0) |
| Lint | `cargo clippy --workspace --all-targets -j 4 -- -D warnings` | **pass** (exit 0, 4 m 36 s) |
| Tests | `cargo test --workspace --no-fail-fast -j 2 -- --skip connect_authenticates_before_enrollment_and_keeps_bound_browser_handoff --skip required_mfa_with_null_stdin_exits_without_prompt_or_enrollment --skip cli_exports_pinned_inventory_consumable_after_restart` | **pass**: 121 test binaries, **1,252 passed, 0 failed, 6 ignored** |
| Advisories | `cargo audit` | **pass**: 0 vulnerabilities; 3 allowed warnings (chrono 0.4.45 unmaintained RUSTSEC-2026-0543, paste 1.0.15 unmaintained RUSTSEC-2024-0436, pin-project-lite 0.2.17 yanked) |
| Advisories (strict) | `cargo audit --deny unsound --deny unmaintained` | **FAIL** (exit 1): 2 denied warnings (chrono, paste) |
| v5 wire | `cargo test -p ciphervault-chain --test wire_v5 -- --nocapture` | pass (1/1) |
| v5 gossip | `cargo test -p ciphervault-operator --test swarm_chain v5_certificate_propagates_and_commits` | pass |
| PQ schema | `cargo test -p ciphervault-format --test pq_schema` | pass (10/10) |
| Migration | `cargo test -p ciphervault-cli --lib pq_migrate` | pass |
| Release | `cargo build --release -p ciphervault-cli -p ciphervault-operator -j 2` + `--version` of `ciphervault`, `ciphervault-operator`, `ciphervault-witness` | **pass**: all three report `1.0.38` (§1.5) |

**Exclusions, stated rather than hidden:**
- Three tests were skipped (`--skip`, names above) because they are known to hang on this host: two in `auth_connect`, one in `maintenance_inventory`. The root cause was not diagnosed in this audit. They are **not** counted as passing, and they need a run on another host.
- Six tests are `#[ignore]` in the tree. Two need hardware (PIV token) or a UDP-capable Linux NAT host (DCUtR). One is a ten-node chaos gate. Two are scoped secret-route gates. One is a benchmark.

### 1.3 CI

GitHub Actions is not evidence. On the PRs opened by this audit (runs `47330840285`, `47330840324`, `47330840218`, `47330840334`, and the four runs on the EXP-03 branch), **every job** finished in 2–4 s with `conclusion=failure` and **`steps=0`**. That covers Rust on ubuntu, macos and windows, MSRV 1.89, CipherChain, CodeQL and the security scans. This is an external runner/billing outage, not a code failure. Linux and macOS behaviour at `69187c0` is **unverified**.

### 1.4 Host failures (recorded, not code failures)

- The first full test run (`-j 4`) exited 101. An external process deleted the cargo target directory and the registry cache mid-run: the target's fingerprint directories were recreated at 11:35 and sibling target dirs were gone. The rerun at `-j 2` on a new target directory is the result in §1.2.
- The status report's "compile-quota" failures (`STATUS_STACK_BUFFER_OVERRUN`, `os error 1453`) did **not** reproduce at `-j 2`. The report's claim that the final-main full suite is not reproducible is therefore **outdated**: it is reproducible at `-j 2`, with the exclusions above.

### 1.5 Release build

`cargo build --release -p ciphervault-cli -p ciphervault-operator -j 2` at `69187c0`: **exit 0**. `ciphervault --version` → `ciphervault 1.0.38`; `ciphervault-operator 1.0.38`; `ciphervault-witness 1.0.38`. This closes the status report's "the final #110 tree was not release-built" gap on this host.

The WIRE-01 measurements come from an audit-only test (`crates/chain/tests/zz_audit_tx_size_probe.rs`, not committed). It builds empty and rotation v5 gossip envelopes at 4, 7 and 10 validators with the same `serde_json` encoding as `wire_v5`, then counts how many ~909 B commitment transactions fit under the cap.

---

## 2. Findings

Severity: **P0** breaks a stated security invariant now; **P1** must close before a production PQ claim; **P2** hardening or assurance.

| ID | Sev | Invariant | Evidence (at `69187c0`) | Failing test (red) | Fix | Residual risk |
|---|---|---|---|---|---|---|
| **EXP-02** | **P0** | Legacy key material is only deleted locally after every operator has verifiably deleted its copy | `apps/cli/src/commands/pq_migrate.rs:560-565` deletes the backup whenever `--purge-legacy` is set, with no receipt check, and discards errors (`let _ =`). `:581-582` then prints "purged" even if the delete failed. `recovery_expire.rs` never reads the legacy inventory. There is no `recovery audit` and no drill | `pq_migrate::tests::rekey_rebuilds_v1_vault_as_pq_and_preserves_content` (now asserts `--purge-legacy` is refused) and `apps/cli/tests/pq_purge_drill.rs` | **#114** (stacked on #113 ← #112) | Drill is in-process on loopback, not a real fleet. Receipts prove what an honest operator did, not what a malicious one kept |
| **EXP-04** (new) | **P0** | An envelope reported deleted by an expiry receipt is no longer served | `push` uploads every recovery-set record (genesis, certificate, **epoch envelope**) as an object: `crates/local-store/src/db/mod.rs:1343-1345`. Operator expiry removes the envelope only from the **log** (`services/operator/src/state/methods_recovery.rs`, `expire_recovery_records`). A commitment may not name one CID twice (`crates/format/src/schema.rs:360-372`), so no single commitment can remove both copies. The object copy stays anonymously readable with the `recovery_anonymous` token (`services/operator/src/handlers.rs:222`). This affects **every** expiry, PQ vaults included, not only the legacy purge | Drill asserts no inventoried record object remains on any operator after the purge | Client side, in **#114**: a second signed commitment retires the object copies, and the purge probes each copy anonymously (404/410 counts as absent, anything else blocks) | Server-side "delete both copies" is still open. Snapshot-record objects (metadata) are not retired, because they share a CID with `snapshot_ids`. An older CLI still leaves copies behind |
| **MIG-01** (new) | **P0** | A migrated vault can publish its PQ recovery path to the operators that hold its legacy log | `migrate pq` re-roots on a new device key (`apps/cli/src/commands/pq_migrate.rs:318`), and `push` sends the PQ genesis over that device's session. The operator accepts the same-root genesis as a record (`services/operator/src/state/methods_recovery.rs:153-163`) but rejects the caller (`:302-325`): not the recovery key, not a certified device. The locator stays legacy, so the v2 certificate, envelopes and v3 head fail `accepts_*`. The push ends with "Quorum deficit: required 3 operators, only 0 succeeded". The only transition test (`state/tests.rs:1386`) appends with **no caller key** and never reaches the check. Combined with the baseline `--purge-legacy`, a user lost the local legacy backup while no operator held a PQ recovery path | Found by the EXP-02 drill: 0/3 operators accepted the first post-migration push. Unit: `state::tests::pq_transition_is_accepted_from_the_migrating_device_session` (red: "Caller session key is not authorized for this vault locator") **#113**: a same-root PQ genesis is self-authorizing for the caller check, like a first genesis | Replaying a published v2 genesis to a lagging operator moves that locator to PQ early. It grants no write access, and the owner's push does the same. **Every operator in the fleet must run the fix before any user runs `migrate pq`** |
| **EXP-03** | P1 | No copy of an expired envelope stays on the operator's disk | `expire_recovery_records` renames the live log to `<locator>.pre-expire` and never deletes it (`methods_recovery.rs:677-685`). A `.pre-compact` copy from compaction (`:494-497`) holds the same bytes | `state::tests::expiry_leaves_no_copy_of_a_deleted_envelope_on_disk` (red: both files contained the envelope) | **#111**: single-rename replacement, and every call removes `.pre-expire/.pre-compact/.expire.tmp/.compact.tmp` | Deletion is `unlink` only; filesystem snapshots, backups and SSD remanence are out of scope |
| **PIN-01** | P1 | A PQ receipt key is pinned independently of the Ed25519 identity | No hybrid pin exists anywhere in the CLI. The hybrid key is accepted as advertised (`apps/cli/src/commands/recovery_expire.rs:208-211`), authenticated only by the Ed25519 identity | Drill pins both keys; a mismatch stops the run for that operator before deletion | **#114**: `operator_hybrid_pins.json` / `CIPHERVAULT_OPERATOR_HYBRID_PINS`, required for `--purge-legacy` on a PQ vault and checked before deletion | Only the expiry/purge/audit paths use it. Lease, PoS and voucher verification still trust the advertisement. Enrollment is manual |
| **ROLL-01A** | P1 | Suite choice is explicit and a legacy vault is visibly not PQ | `init` had no `--suite`. `--hardware-token` silently produced v1 with no harvest-now-decrypt-later warning | `apps/cli/tests/init_suite.rs` (red: 3/5 failed, `unexpected argument '--suite'`) | **#112**: `init --suite pq\|legacy`, refuses `pq` + token, warns on legacy | `status` / suite / device-seed visibility, `verify-anchor --suite pq` (`VerifyAnchor` has only `--head`, `apps/cli/src/lib.rs:772-778`), and `--chain-dir/--chain-id` are still open |
| **CHAIN-05** | P1 | A lagging v5 operator catches up | A v5 `IngestOutcome::NeedCatchup` is counted as accepted and dropped (`services/operator/src/swarm/mod.rs:1048`). Only the v4 hub has `start_chain_backfill` | — (not started) | — | A fresh or restarted v5 node never becomes current |
| **CHAIN-06** | P1 | A v5 fleet proposes, votes and commits without manual steps | No operator-side v5 proposer or voter exists; the only propose/vote code is a round-trip test (`crates/chain/tests/sync_v5.rs:28`). `chain activate-pq` and `anchor-pq` are solo-only | — | — | Running the solo commands on a production set forks the chain |
| **WIRE-01** (new evidence) | P1 | A v5 rotation block can carry transactions | Measured with the same JSON encoding as `wire_v5`. Empty envelope sizes against the 65,536-byte cap: 4 validators 19,476 B (50 commitment txs fit), 7 → 28,844 B (40), **10 → 38,184 B (30)**. With rotation: 4 → 30,236 B (38), 7 → 47,656 B (**19**), **10 → 65,048 B, 488 B headroom, 0 transactions fit**. One commitment tx is about 909 B | `zz_audit_tx_size_probe` (audit-only probe, not committed) | — | At 10 validators, a rotation block cannot carry a single commitment. The status report's "PASS with caveat" is a **FAIL** for any transaction-bearing rotation |
| **CHAIN-07** | P1 | v5 anchors are fleet-produced and persisted | `anchor-pq` is solo-chain only (status report §5.2; consistent with no v5 producer above) | — | — | — |
| **CHAIN-08** | P1 | Client transactions are PQ-authenticated, or the boundary is explicit | `CommitmentTx` carries `client_pubkey: [u8; 32]` and a 64-byte Ed25519 signature (`crates/chain/src/types.rs:534-546`) | — | Needs an ADR first (consensus/format change) | v5 gives PQ **validator** consensus, not PQ client authenticity |
| **COMPACT-01** | P2 | The recovery log always exists after a crash | Compaction renames log→`.pre-compact`, then tmp→log (`methods_recovery.rs:497-498`). A crash between the two leaves no active log | — | Not fixed (EXP-03 fixed this for expiry only) | Recoverable by hand from `.pre-compact`. #111 deletes that file on the next expiry, so a compaction crash followed by an expiry loses the log |
| **DEP-01** | P2 | `audit --deny unmaintained` is clean | chrono 0.4.45 and paste 1.0.15 | `cargo audit --deny unsound --deny unmaintained` exit 1 | Replace or explicitly allow-list with an expiry date | Unmaintained crates on the vault/chain path |
| **CI-01** | P2 (gate) | Release evidence is reproducible off this host | Every Actions job `steps=0` | — | Restore the runner/billing | Linux/macOS untested at this baseline |
| **DOC-01** | P2 | Status documents match the code | The status report says the 10-validator rotation "fits" (it fits only with zero transactions), says the final full suite is not reproducible (it is at `-j 2`), and omits EXP-04 and EXP-03 | — | This document; the status report needs a correction pass | Readers may act on optimistic tables |
| **HARD-01** | P2 | Remediation-plan hardening items | Retention ordering, vote-bucket caps, object namespace isolation, constructor guards (remediation plan) | — | Not started | — |

---

## 3. Strengths and weaknesses

**Strengths (verified):**
1. Real hybrid composition. Both halves are required (CVSP/CVSG, CVKP), the vault suite stays at ML-DSA-65 / ML-KEM-768, and ML-DSA-44 is confined to the witness path.
2. The suite is derived from the key, not from the record's own version. The PQ schema tests (10/10) cover suite fail-closed, cross-suite rejection and tamper.
3. Expiry receipts are suite-tagged and coverage-checked (`verify_coverage`). Duplicate and extra CIDs are rejected.
4. `migrate pq` is a real rebuild: every retained snapshot is re-encrypted under fresh epochs, and the locator is preserved (`pq_migrate.rs:296,349`).
5. The v5 core has separate types, topics and domains, deterministic certificates, and a real libp2p certificate commit (`swarm_chain` passes).
6. Local gate depth: 1,252 tests, warning-clean clippy, `PROTOCOL_VERSION` still 4 (`crates/chain/src/types.rs:10`).

**Weaknesses (verified):**
1. The migration path was never tested end to end. Unit tests appended records without a caller key, so `migrate pq` → `push` against an operator holding the legacy log failed on 3/3 operators (MIG-01). The first real multi-operator drill found it within minutes.
2. Expiry's deletion claims were wider than its deletions. Envelope object copies (EXP-04) and rollback files (EXP-03) survived every expiry.
3. The P0 purge at baseline (EXP-02) could print "purged" after a failed delete and without a single receipt.
4. v5 is not a running fleet: no catch-up (CHAIN-05), no producer or voter (CHAIN-06), and zero transaction capacity in a 10-validator rotation (WIRE-01).
5. Identity pinning is half PQ (PIN-01). Client transactions are classical (CHAIN-08), and so is libp2p Noise.
6. No external review, no executed libFuzzer run, no CI, and the strict advisory gate fails.

---

## 4. Scorecard

Weights from the brief. Scores 0–10 reflect **production readiness** evidence, not design elegance. The status report's design-oriented numbers are higher (for example 9.0 for crypto, 7.2 for v5).

| Area | Weight | Baseline `69187c0` | If #111–#114 merge and #113 is on every operator | Why |
|---|---:|---:|---:|---|
| Cryptographic construction | 25% | **7.5** | 8.0 | Sound hybrid design and KATs. No external review, no fuzz run, hybrid identity not pinned |
| Vault suite | 20% | **6.0** | 7.5 | Fail-closed suite matrix, but an existing vault with operators could not complete `migrate pq` (MIG-01). The suite was implicit at init and is still invisible in `status` |
| Recovery / expiry | 15% | **3.0** | 6.5 | EXP-02, EXP-04 and EXP-03 each break "deleted means deleted". After the PRs: gated purge, audit, drill. The server-side copy deletion and snapshot-record objects remain |
| CipherChain v5 | 20% | **3.5** | 3.5 | Good core, not operable as a fleet. Zero tx capacity at 10-validator rotation |
| Operations | 10% | **3.0** | 3.5 | No CI. No v5 fleet path (CHAIN-05/06). Fleet validator quorum not verified in this audit. Manual pin enrollment |
| Assurance | 10% | **4.5** | 5.0 | Broad local tests. No CI, no external review, 3 local skips, strict audit fails |
| **Weighted total** | 100% | **≈ 50 / 100** | **≈ 60 / 100** | |

Downside risk at baseline:
- **MIG-01 + EXP-02.** A user who ran `migrate pq --purge-legacy` lost the local legacy backup. Every operator then refused the PQ push, so the only remote recovery path left was the legacy one, and their current content existed only locally.
- **EXP-04.** Any user who ran `recovery expire` (PQ or legacy) and relied on the receipt believed their sealed epoch keys were gone while operators still served them anonymously. That is exactly the HNDL exposure the migration exists to close.

---

## 5. Release gates

| # | Gate | Status at `69187c0` | After the open PRs |
|---:|---|---|---|
| 1 | No P0 open | **FAIL** (EXP-02, EXP-04, MIG-01) | Pending review, merge **and fleet rollout** (MIG-01 is operator-side); the EXP-04 server-side half stays open |
| 2 | PQ kit cannot rebuild Legacy; PQ receipt not Ed25519-only; no-op expiry fails | PASS (local) | — |
| 3 | Pre-migration ciphertext inventoried and purge receipt-gated | **FAIL** (`pq_migrate.rs:560-565`) | PASS locally (#114 drill) |
| 4 | Lease/maintenance paths accept both receipt generations | PASS (local workspace run) | — |
| 5 | v5 replay impossible; certificate/proposer/median deterministic | PASS (tests) | — |
| 6 | v5 chain-ID/genesis binding | PASS (tests) | — |
| 7 | v5 gossip fits 4–10 validators | **FAIL for transaction-bearing rotations** (WIRE-01); PASS for empty blocks | unchanged |
| 8 | Fresh v5 operator catches up; multi-validator devnet runs | **FAIL** (CHAIN-05/06) | unchanged |
| 9 | Full local gate green; CI green | Local: **PASS with stated exclusions**. CI: **FAIL (external)** | unchanged |
| 10 | Three-operator expiry/recovery drill with a withholding operator | **FAIL** (absent) | PASS **in-process** (#114, three real `OperatorState` routers on loopback). A three-host drill is still owed |
| 11 | Docs state exact PQ boundaries | **PARTIAL** (DOC-01) | This document |
| 12 | `PROTOCOL_VERSION` stays 4 | PASS (`types.rs:10`) | — |
| 13 | Expiry leaves no copy of deleted key material (log, rollback files, objects) | **FAIL** (EXP-03, EXP-04) | Partial: #111 and the client-side commitment; the server-side half is open |
| 14 | Hybrid operator key pinned independently | **FAIL** (PIN-01) | Expiry/purge paths only |
| 15 | `cargo audit --deny unmaintained` clean | **FAIL** (DEP-01) | unchanged |
| 16 | `migrate pq` → `push` → `recover` works against operators that hold the legacy log | **FAIL** (MIG-01: 0/3 operators accept) | PASS in-process with #113 (#114 drill). Needs #113 deployed on every operator |

**Verdict: not production PQ complete.** Gates 1, 7, 8, 13, 14, 15 and 16 fail at baseline, and gate 9 has no CI half. A green local drill does not substitute for a real three-host drill, and does not substitute for external review.

---

## 6. Remediation delivered in this audit (PRs open, not merged)

| WP | PR | Acceptance command | Result |
|---|---|---|---|
| EXP-03 | #111 `fix(operator): leave no copy of expired envelopes on disk` | `cargo test -p ciphervault-operator --lib expir` | red on baseline; green: 6 passed. `recovery` 3 passed, `compact` 1 passed, clippy `-D warnings` and fmt clean |
| ROLL-01A | #112 `feat(cli): make the vault suite an explicit init choice` | `cargo test -p ciphervault-cli --test init_suite` | red: 2 passed / 3 failed; green: 5 passed. Unit test passed, clippy and fmt clean |
| MIG-01 | **#113** `fix(operator): accept the PQ genesis transition from the migrating device` (base #112) | `cargo test -p ciphervault-operator --lib` | red: the new test fails with "Caller session key is not authorized"; green: 104 passed. Clippy and fmt clean |
| EXP-02 + EXP-04 (client) + PIN-01 (expiry) | **#114** `feat(expiry): gate the legacy purge on receipts and add recovery audit` (base #113) | `cargo test -p ciphervault-cli --lib -- legacy_inventory recovery_expire pq_migrate`; `cargo test -p ciphervault-cli --test pq_purge_drill` | unit: 9 passed. Drill: **failed on the first run** at the post-migration push (0/3 operators, which is how MIG-01 was found); **1 passed** on #112 + #113 + EXP-02. Clippy and fmt clean |

Merge order: #111 (independent); #112 → #113 → #114. The whole CLI suite (`cargo test -p ciphervault-cli`, 3 known local-hang skips) exits 0 on the #114 stack. All results are local Windows runs. CI executes no steps.

**What the drill does not prove:**
- behaviour on three real hosts, or with the production transport security mode;
- behaviour against operators that run 1.0.38 without #113;
- anything about a malicious operator that keeps the bytes and still signs a receipt.

---

## 7. Remaining capacity estimate

| Work | Estimate |
|---|---:|
| EXP-02 review fixes; server-side EXP-04 (operator deletes the log record and the object copy for one CID; ADR, because it changes commitment semantics) | 3–5 d |
| ROLL-01 remainder (`status` suite/device-seed/version, `verify-anchor --suite pq`, `--chain-dir/--chain-id`, help template) | 2–3 d |
| CHAIN-05 catch-up/backfill and late-node tests | 3–5 d |
| CHAIN-06 producer/voter, multi-party activation, rotation CLI | 5–8 d |
| WIRE-01 binary/compact envelope or a transaction cap on rotation blocks (ADR) | 3–5 d |
| CHAIN-07 persisted and fleet anchors | 3–5 d |
| CHAIN-08 ADR, then hybrid client transactions (or about 1 d to document the boundary) | 4–6 d |
| PIN-01 remaining consumers and pin enrollment UX | 1–2 d |
| HARD-01 + COMPACT-01 + DEP-01 + DOC-01 | 3–5 d |
| CI restore, Linux/macOS gate, libFuzzer on Linux, three-host drill, fleet rollout of #113 before any user migrates | 3–5 d |
| **Total** | **≈ 30–50 engineer-days**, plus an external cryptographic review (2–4 weeks of calendar time) |

None of CHAIN-05..08 or HARD-01 was started in this audit; capacity went to the two P0s, which block every later claim.
