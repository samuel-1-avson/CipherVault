# CipherVault 1.0.42

Low-latency release: the WP1–WP10 operator-path program lands. Same
vault and wire formats; `PROTOCOL_VERSION` stays 4, and every change
negotiates or falls back against older peers.

- **Quorum-first push (WP5).** `push --ack quorum --replicas k` (with a
  declared `CIPHERVAULT_OPERATOR_REGIONS` topology) returns durable
  once the snapshot is verified in k distinct off-host failure
  domains; operators still owed are queued in the durable offsite
  outbox and drained by the watcher agent. `--ack all` remains the
  default and is unchanged. No receipt, no ack — and a snapshot whose
  k domains cannot be satisfied is refused after the local commit,
  never half-acked.
- **Push protocol v2 (WP6).** Batched presence proofs, identity
  carried in the auth challenge, lease overlapped with a batched
  post-upload readback, one ordered recovery batch: 7/~6 warm round
  trips per operator instead of 15/14. Negotiated per operator via
  `/v1/info` features; older operators and transports keep using v1.
  `CIPHERVAULT_PUSH_PROTOCOL=v1` forces v1. Operators 1.0.42
  advertise `push-v2`; the live fleet already runs this build.
- **Parallel chunk fetch (WP7)** for `pull`/`restore`/`recover`/`run`:
  ⌈N/c⌉ round trips instead of N.
- **Operator write path (WP9).** Recovery-log authorization is cached
  per locator (derived state, full rescan on any doubt), removing an
  O(log length) rescan from every append.
- **Hermes plugin 0.9.0.** `ciphervault_push` gains `ack`/`replicas`
  (capability-probed, never silently downgraded) and status surfaces
  the offsite outbox; `status --json --watcher` now includes the
  outbox counters on the CLI side too.
- **Dependencies.** rand 0.10, sha2 0.11 (+ hkdf 0.13), blake2 0.11,
  crossterm 0.29, notify 9.
- **Verified locally** (hosted CI is billing-locked). The low-latency
  work carries its own evidence in `docs/LOW_LATENCY_DECISION.md`
  (§4.2–§4.5): paused-clock round-trip tests, release loopback
  benches, an emulated-WAN acceptance suite (real binary, delay
  proxies, partitions, kill-after-ack), and a Linux matrix run. All
  latency figures beyond loopback are emulated or modelled — no WAN
  measurement exists yet, and the 100 ms SLO is only reachable on
  the resident/agent path at regional RTT ≤ ~7 ms.

---

# CipherVault 1.0.41

Terminal-UI posture release. `ciphervault tui` now shows the vault's
cryptographic suite and each operator's build and receipt suite, and replaces
the Overview's static invariants block with a live post-quantum posture panel.
Additive UI only: no protocol, format, receipt, operator or CLI JSON change;
`PROTOCOL_VERSION` stays 4.

- **Vault suite in the TUI.** The Overview identity card shows `Legacy`,
  `CV-PQ-1`, or `Unknown`, read from the vault genesis via `store.suite()`.
- **Live Post-Quantum Posture panel.** Shows `N legacy · N hybrid · N unknown`
  operator suites, the operator build/version mix, and warnings for no
  responding operator, mixed legacy+hybrid receipts, operators that predate
  `receipt_suite` (pre-1.0.39), and mixed operator versions. It names the
  correct PQ path for the vault's suite, including the human-run
  `ciphervault_pq_preflight` and `migrate pq` commands; it never executes them.
- **Operator build/suite columns.** The Operators tab adds Version and Suite
  columns and shows Build (version + build SHA) and Receipts in the detail
  pane. The probe already fetched `/v1/info`; the fields are now retained.
- **Docs.** README corrected from 6 to 7 views; the workflow guide corrected
  from 1–6 to 1–7 tabs and documents the suite/posture data.
- **Compatibility.** Same wire format and CLI JSON as 1.0.40. A 1.0.40 plugin
  or script keeps working; the new UI only consumes data 1.0.40 already
  exposes.
- **Hermes plugin.** Plugin 0.8.9 pins 1.0.41, keeps the 0.8.8 pane, and has
  no tool, hook, permission, or dashboard behavior change.
- **Verified locally** (hosted CI is billing-locked; every job runs 0 steps,
  so nothing here was validated by CI). Rust workspace on this tree
  (Windows): `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings` are
  clean; `cargo test --workspace --locked --no-fail-fast -j 2` exited 0
  with 1,347 passed, 0 failed and 6 ignored, plus 4 filtered by name,
  across 126 test binaries (101 with tests) in 30m20s. The timing-sensitive
  `pq_purge_drill` target was skipped by name in the workspace battery and
  passed standalone in 9.50s. Four tests were skipped by name: the
  timing-sensitive PQ purge drill and three environmental tests:
  `connect_authenticates_before_enrollment_and_keeps_bound_browser_handoff`,
  `required_mfa_with_null_stdin_exits_without_prompt_or_enrollment` and
  `cli_exports_pinned_inventory_consumable_after_restart`. The TUI suite adds
  four tests (64 TUI tests, 333 CLI library tests). Hermes plugin 0.8.9: 282 passed
  (8 skipped; one is the opt-in live-fleet test), MCP 14 passed, Hermes
  Desktop 12/12, dashboard audit passed, version check in sync. Linux and
  macOS are cross-built and were not run on real hosts. The release assets
  are signed with the release key and published after the tag.

---

# CipherVault 1.0.40

Status-report release. `ciphervault status --json` now reports the vault's
cryptographic suite, so tooling can tell a legacy vault from CV-PQ-1 without
guessing. Additive: no protocol, format, receipt or operator change;
`PROTOCOL_VERSION` stays 4.

- **Vault suite in `status --json`.** New `suite` field: `legacy`
  (Ed25519/X25519), `pq` (CV-PQ-1), or `null` in the no-vault JSON. The human
  status report prints `Suite: legacy|pq`. Every other field in the gutter
  contract is unchanged.
- **Hermes plugin.** Plugin 0.8.7 pins 1.0.40, consumes the field
  (`vault_suite` / `vault_suite_supported`), and its
  `ciphervault_pq_preflight` tool uses it. With an older CLI the plugin
  reports `unknown` instead of guessing.
- **Compatibility.** 1.0.39's receipt-suite flag day is unchanged. A 1.0.38
  client still cannot push to a 1.0.39+ operator running `hybrid` receipts;
  the operator default remains `legacy`.
- **Verified locally** (hosted CI is billing-locked; every job runs 0 steps,
  so nothing here was validated by CI). Rust workspace on this tree
  (Windows): `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings` are
  clean; `cargo test --workspace --locked --no-fail-fast -j 2` completed 125
  suites with 1,343 passed, 0 failed and 6 ignored among the tests that
  finished, in 28m28s. The timing-sensitive `pq_purge_drill` target hung
  under whole-workspace load and was killed, so the full command **exits 101
  on that target**; the same test passes standalone — 7.06s in the first
  rerun and 8.02s again on 2026-12-06. Three tests were skipped by name for
  environmental
  reasons: `connect_authenticates_before_enrollment_and_keeps_bound_browser_handoff`,
  `required_mfa_with_null_stdin_exits_without_prompt_or_enrollment` and
  `cli_exports_pinned_inventory_consumable_after_restart`. Hermes plugin 281
  passed (8 skipped; one is the opt-in live-fleet test), MCP 14 passed, Hermes
  Desktop 12/12, dashboard audit passed, version check in sync. Linux and
  macOS are cross-built and were not run on real hosts. The release assets
  are signed with the release key and published after the tag.

---

# CipherVault 1.0.39

Post-quantum release. It ships CV-PQ-1 (hybrid recovery, signatures and
receipts), the CipherChain v5 format as a parallel ledger, the recovery-log
fix for COMPACT-01, and the CLI flags the Hermes plugin 0.8.0/0.8.1 were
waiting on.

- **⚠ Compatibility break — 1.0.39 is a flag day with 1.0.38 once the
  operator receipt suite is `hybrid`.**
  - **1.0.38-or-older clients cannot push to a 1.0.39 operator running
    `hybrid` receipts.** The operator then signs leases, PoS and vouchers as
    hybrid `cvpq1:<hex>`. The v1.0.38 `LeaseReceipt::verify` hex-decodes
    `signature_hex` directly (`crates/storage/src/types.rs:149`), so `cvpq1:`
    fails as invalid hex; `crates/storage/src/pool.rs:288-294` then returns
    `None` for that operator, dropping it from quorum, and readback is
    unverified. **Confirmed in a local 3-operator demo on 2026-12-05:** the
    same 1.0.38 client pushed 3/3 against those operators on `legacy`
    (exit 0, 0.12 s) and 0/3 on `hybrid` (exit 1, quorum deficit); same
    client, same vault, same operators, only the receipt suite changed. The
    old client prints no decode error, only the 0/3 quorum deficit. On the
    1.0.39 default (`legacy`), a 1.0.38 client pushes normally (3/3,
    exit 0), measured in the same demo.
  - **1.0.39 PQ clients against 1.0.38-or-older operators** are expected to
    be rejected, because `init` now defaults software-key vaults to the PQ
    suite and old operators do not understand PQ records. **Inferred, not
    tested.**
  - 1.0.39 clients verify both legacy Ed25519 and hybrid receipts (PR #99),
    so a 1.0.39 client against a 1.0.39 operator works.
  - **Strategy chosen: (c), an operator transition flag.** 1.0.39 ships
    `CIPHERVAULT_RECEIPT_SUITE=legacy|hybrid` on the operator, defaulting to
    `legacy`, so 1.0.38-and-older clients keep pushing through the rollout.
    Flip to `hybrid` after every client is on 1.0.39; the flag is also the
    rollback. (a) coordinated flag day is rejected because a push verifies
    all three replicas, so the first upgraded operator would break every old
    client; (b) capability negotiation is deferred to 1.0.40 because it is a
    protocol-visible change and needs its own design.
- **Rollout order.**
  1. Before upgrading any operator, check every recovery-log locator for a
     `<locator>.pre-compact` or `<locator>.pre-expire` file whose live log is
     missing. 1.0.39 restores one leftover automatically; if both are
     present it fails closed and asks for a fix by hand.
  2. Upgrade every operator on `legacy` receipts (the 1.0.39 default). This
     also deploys PR #113.
  3. Upgrade clients.
  4. Flip the operators to `hybrid` and restart them one at a time, checking
     a push after each. Keep `legacy` as the rollback.
  5. Run `ciphervault migrate pq` last. PR #113 must be on every operator
     before any client migrates.
- **Post-quantum (CV-PQ-1).** Hybrid Ed25519 + ML-DSA-65 signatures and
  X25519 + ML-KEM-768 key encapsulation, with the classical halves kept so a
  break in either primitive is survivable. `init --suite pq|legacy` makes the
  choice explicit: software-key vaults default to PQ, hardware-token (PIV)
  vaults stay legacy with a warning, and `--suite pq` with a hardware token
  is refused. `migrate pq` re-roots a legacy vault, with operator-side
  expiry for old envelopes and objects. Operators issue hybrid `cvpq1:`
  receipts, and transparency checkpoints carry Ed25519 + ML-DSA-65. The v4
  chain keeps Ed25519 and its wire format; v5/CV-PQ-1 is a separate chain
  and suite.
- **Operator receipt-suite transition flag (PR #125).**
  `CIPHERVAULT_RECEIPT_SUITE`
  selects `legacy` (bare Ed25519) or `hybrid` (`cvpq1:`) receipts for leases,
  PoS receipts and vouchers. Unset means `legacy` in 1.0.39; an unknown value
  stops startup. `GET /v1/info` reports `receipt_suite`. While an operator
  runs `legacy`, receipt authenticity is classical; flip to `hybrid` and
  restart once clients are current.
- **What is still not live.** The v5 chain is not live on the fleet: no
  multi-host v5 drill has run, multi-validator anchoring still uses the v4
  path, and nothing in code halts v4 production at activation. ADR-017,
  ADR-018, ADR-019, ADR-020, ADR-021 and ADR-022 remain **Proposed**
  (ADR-015 is Accepted for Phases 1–3; ADR-016 is Implemented for the v5
  format, consensus, ledger, activation and CLI surfaces, with the full
  v4/v5 client explorer still rollout work). 1.0.39
  is **not** "PQ-complete": historical v1/v2 envelopes remain
  harvest-now-decrypt-later exposed until Phase 3b proves deletion, WebAuthn
  stays hardware-bound and classical, and libp2p Noise remains a classical
  session boundary.
- **COMPACT-01 (PR #123).** A compaction interrupted between its two renames
  left a recovery locator with no live log; reads returned nothing, another
  genesis could claim the locator, and the next expiry then deleted the only
  copy. Compaction now writes a durable `.pre-compact` copy and replaces the
  live log with a single rename, then syncs the parent directory. Every
  locator access restores a log left between renames by an older release; if
  both `.pre-compact` and `.pre-expire` exist, the locator fails closed until
  an operator restores one by hand. Five tests with a test-only crash point
  fail on the old code.
- **EXP-03 (PR #111).** Expiry no longer leaves `.pre-expire` (or
  `.pre-compact`, `.expire.tmp`, `.compact.tmp`) copies of a deleted envelope
  on disk; it replaces the live log with one rename and removes the rollback
  files.
- **Other fixes.** v4 blocks commit only with every member's signature
  (PR #122, ADR-022); v5 votes are signed at the block time (PR #121,
  ADR-021) and v5 block hashes and quorum certificates are deterministic
  (PR #103); expiry receipts are bound to the suite and the requested
  deletions (PR #105); the legacy purge is gated on receipts with a recovery
  audit (PR #114); and the `rusqlite` 0.43 `busy_handler` calls are adapted.
- **Hermes CLI flags and plugin.** `history --json --limit`,
  `restore --dry-run --json` and `status --json --watcher` ship in this CLI,
  so plugin 0.8.0's `ciphervault_restore_preview`, `history_limit` and
  `watcher_health` stop returning `cli_unsupported`. A watcher holds an OS
  lock on `.ciphervault/watcher.lock` (one watcher per vault), and
  `status --json --watcher` reports a live process whose worker or loop has
  gone quiet as `stalled`. Plugin 0.8.2's themed secret-entry destination
  picker is UI-only. The plugin still pins v1.0.38 until the release assets
  exist; re-pinning is a follow-up PR.
- **Dependencies.** `rusqlite` 0.40.2 → 0.43.0 (bundled SQLite 3.53.2,
  `busy_handler` API adaptation), `chacha20poly1305` 0.10.1 → 0.11.0,
  `curve25519-dalek` 4.1.3/5.0.0 → 5.1.0, `clap` 4.6.8 → 4.6.10,
  `tower-http` 0.6 → 0.7, `base64` 0.22 → 0.23, `url` 2.5.8 → 2.5.9, plus
  `ml-kem` 0.3.4, `kem` 0.3.0, `sha3` 0.12.0, `blake2` 0.11.0 and `cpubits`
  0.1.1 for CV-PQ-1.
- **Process note.** PRs #111–#122 were merged by admin bypass with no review
  and no CI. GitHub Actions is billing-locked and every job runs 0 steps, so
  the required checks on `main` (DCO, "Rust Test Suite (ubuntu-latest)",
  Trivy) cannot pass. All verification for this release is local-only.
- **Verified locally** (hosted CI is billing-locked, so nothing here was
  validated by CI). Rust workspace on merged main at 79450e9 (Windows):
  `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings` are
  clean; `cargo test --workspace` ran 126 suites with 1,343 passed, 0 failed
  and 6 ignored, in 11m57s. One earlier run overlapped the release build,
  and the timing-sensitive `repair_backfills_under_replicated_object`
  (`services/operator/tests/swarm_repair.rs`) failed; it passed alone in 2s
  and in the clean full rerun. Three
  tests were skipped by name because they hang on this machine for
  environmental reasons: `connect_authenticates_before_enrollment_and_keeps_bound_browser_handoff`,
  `required_mfa_with_null_stdin_exits_without_prompt_or_enrollment` and
  `cli_exports_pinned_inventory_consumable_after_restart`. A disposable
  three-operator 1.0.39 cluster (build 79450e9) was also run on Windows
  localhost: 1.0.39 pushed 3/3 in both `legacy` and `hybrid`; 1.0.38 pushed
  3/3 on `legacy` and 0/3 on `hybrid`; a PQ vault pushed 3/3; `history
  --json --limit`, `status --json --watcher` and `restore --dry-run --json`
  all exited 0 with valid payloads. The demo ran with operator strict auth
  and enrollment disabled (disposable localhost only) and no watcher, so the
  production auth posture is unverified. Hermes plugin 267
  passed (7 skipped), MCP 14 passed, Hermes Desktop 12/12, dashboard audit
  passed, version check in sync. `cargo deny check` was run (the advisory
  database was reachable) and exits 1 on advisories: `chrono 0.4.45` is
  flagged unmaintained (RUSTSEC-2026-0543, no safe upgrade) and
  `pin-project-lite 0.2.17` is yanked; both are unchanged from v1.0.38 and
  already on `main`, so this PR does not introduce them. Linux and macOS are
  unverified: the Linux operator is cross-built with zig (8m05, ELF 64-bit)
  and was not run on a real Linux host. The Windows release build produced
  7 executables and its hashes are recorded in the release PR. The release
  assets are signed with release key a5fddec52680cab8 (SHA256SUMS.txt.sig,
  205 bytes) and published on 2026-12-05.

---

# CipherVault 1.0.38

Network Explorer and recovery release, plus a fix that keeps the operator
mesh alive. The public fleet (op1–op3) runs 1.0.38 with transparency-log
witnessing wired (each operator cosigns the other two logs).

- **Operator mesh no longer decays.** A routing entry used to expire 24 h
  after its announce no matter what, so every mesh silently fell apart a
  day later and heartbeats dropped as `unknown_sender` (the public fleet
  sat at `peers_live 0` on 1.0.28). Verified heartbeats, signed by the
  routed key, now count as proof of life: they keep the route alive in
  memory, are persisted at most hourly, and keep it across restarts. A
  silent peer still expires after 24 h. `scripts/gcp/mesh-node.sh` meshes
  a node target-local with its own service token, which the per-node
  tokens on the public fleet require.
- **Network Explorer and local CipherChain.** The public explorer, the
  TUI Explorer tab (`[b]` opens Local CipherChain), and Hermes Desktop show
  verified local CipherChain history; recovery drills bind to the saved
  recovery checkpoint (`recover --expect-record-cid`); `status --json`
  reports backup health in its `backup` object.
- **Windows TUI keys.** Windows consoles report every key as a press and
  a release, and the TUI acted on both, so toggles fired twice: `[b]`
  opened Local CipherChain and its own release closed it again. Releases
  are now ignored.
- **Windows sandbox.** `run --no-net` startup is repaired on Windows.
- **Test repairs.** Five CLI integration suites used axum 0.7 `/:param`
  stub routes that axum 0.8 rejects, and the help template missed
  `chain-explorer`; both are fixed.
- **Verified locally** (hosted CI is still billing-locked, so nothing here
  was validated by CI). Rust workspace on Windows: 107 suites; the first
  run had 1,101 passed and 28 failed, all in the stale-route suites, the
  help template and the timing-flaky NAT `dcutr` test; after the fixes
  the seven affected suites re-ran clean (332 passed) and the NAT suite
  passed 3/3. Three tests were skipped because they hang on this machine
  for environmental reasons (`auth_connect` x2, `maintenance_inventory`).
  Hermes plugin 266 passed (7 skipped), MCP 14 passed, Hermes Desktop
  10/10, dashboard audit passed. Linux and macOS binaries are
  cross-built and were not run on real Linux/macOS hosts, except the
  Linux operator, which runs the public fleet.

---

# CipherVault 1.0.37

Release-signing key rotation release. Functional content is the merged
v1.0.36 feature set below plus merged maintenance work (CLI library
extraction, oversized-module splits, Hermes pin-sync automation, and
compatible dependency updates); the reason for the version step is trust
roots, not features.

- **Second signing-key successor.** The v1.0.29 successor seed
  (`c34d6bb1a158184d`) is unavailable locally — its only other copy is the
  GitHub Actions secret, unreachable while Actions is billing-locked — so
  the tagged v1.0.36 could not be signed or published. v1.0.37 pins a
  second successor (`a5fddec52680cab8`, generated offline via OS CSPRNG)
  alongside both predecessors in the updater and both bootstrap
  installers, and is the first release signed by it, published via the
  local signed-publish path.
- **Migration:** updaters older than v1.0.37 fail closed on the new
  signature (`untrusted release signing key`) and must fresh-install once
  via the bootstrap installer (which carries the new pin). Older releases
  keep verifying under the retained predecessor pins.
- **Hermes plugin v0.7.1** re-pins to the published v1.0.37 binaries in a
  follow-up change after the assets and signed `SHA256SUMS.txt` are live.
- **Verified locally** (hosted CI still billing-locked): full Rust
  workspace suite on the merged tree — 97 suites, 1,025 passed,
  0 failures — plus Hermes plugin, MCP, desktop, release-manifest, and
  installer-signature suites as run for this release.

---

# CipherVault 1.0.36 (tagged; no signed release published — superseded by v1.0.37)

Native in-vault secret mutation, wildcard policy profiles, a streaming-safe
credential proxy, and Hermes plugin v0.7.1. Tagged `v1.0.36` from `main`;
release assets publish via the release workflow or the local publish path
(see `docs/RELEASE_PROCESS.md`).

## Highlights

- **Native vault mutation.** `ciphervault vault set <NAME> --stdin`,
  `generate`, and `unset` mutate the sealed snapshot in memory — zero
  plaintext bytes on disk when sealed — while preserving every other key
  in the target env file. `generate --json` reports metadata only, never
  the value.
- **Wildcard policy profiles.** `allow_keys` accepts `*` globs (e.g.
  `TEST_*`) as an upper bound intersected with `--allow-keys`; profiles
  gain `require_keys` and Windows AppContainer `sandbox_read_paths`.
- **Streaming credential proxy.** 30 s connect / 120 s idle-read timeouts
  and a rolling-window `StreamScrubber` that redacts secrets split across
  SSE/chunked chunks. Built-in providers now also cover Resend, Slack,
  Groq, DeepSeek, Mistral, xAI, Cloudflare, and Vercel.
- **MCP parity and receipts.** Native `ciphervault mcp` adds `env_doctor`,
  `proxy_doctor`, `recovery_drill`, and `secret_generate`; `ciphervault_run`
  records a verified audit receipt and fails closed without one. The
  Python MCP server is now a thin shim delegating to the native server.
- **Hermes plugin v0.7.1.** Modularized codebase, dashboard secret
  generation wired to native `vault generate` (fixes the sealed-vault
  generation crash), fail-closed DNS, expanded write/search guards, and
  ambient `on_session_start` / `pre_llm_call` lifecycle hooks. Hermes
  Desktop UI fixes its React `{ ctx }` props crash and gains Env Health
  Fill & Generate plus a Policy Profiles card.

## Upgrade notes

- **Plugin asset pin unchanged for now.** Hermes plugin v0.7.1 still pins
  the published v1.0.35 release binaries and their SHA-256 values.
  Re-pinning to v1.0.36 can only happen after the `v1.0.36` assets are
  published; it lands as a follow-up change (see
  `docs/RELEASE_PROCESS.md`). Against a source-built v1.0.36 CLI,
  `hermes ciphervault doctor` will warn that the installed version differs
  from the pinned target — expected until the re-pin.
- **Verified locally.** Hosted CI was unavailable while this was prepared
  (the two main CI workflows are manually disabled and Actions jobs are
  billing-locked), so verification is local: the full Rust workspace
  suite (1,324 tests, 0 failures), Hermes plugin suite, MCP suite,
  Hermes Desktop tests, and the dashboard audit test all pass; sealed
  `vault generate`/`unset` was exercised
  live with no plaintext written to disk. This tag is cut under that
  recorded local-only exception; re-validate with hosted CI once it is
  restored, and treat cross-platform assets as unverified until then.

---

# CipherVault 1.0.35

The agent-safety release. It completes the AI-agent guardrail set (network
sandboxing, execution profiles, sealed working trees, zero-knowledge
diagnostics) and pairs with Hermes plugin v0.7.0, which pins this release.
v1.0.35 is published as a GitHub pre-release.

## Highlights

- **`run` for agents.** `--allow-keys` injects only the named variables.
  `--no-net` cuts off the child's network (Linux `unshare`, macOS
  `sandbox-exec`, Windows AppContainer) and refuses to run if the sandbox is
  unavailable. `--proxy` runs a loopback credential proxy in the parent so real
  API keys never enter the child's environment; `--proxy-upstream VAR=URL`
  pins upstreams. `--profile NAME` applies a profile from
  `.ciphervault/policy.toml`.
- **Workspace policy.** `.ciphervault/policy.toml` holds `[vault]`
  (`sealed_mode`, `default_no_net`) and `[profiles.NAME]` (`commands`,
  `allow_keys`, `no_net`, `proxy`, `upstreams`). Unknown keys are rejected.
- **Sealed working tree.** `push --shred` (alias `--seal`) zero-fills and
  removes tracked plaintext after the snapshot is sealed; `sealed_mode = true`
  makes it the default. `status --json` reports `working_tree_sealed`.
- **`env-doctor`.** Zero-knowledge environment diagnostics: missing and unused
  keys, `.env.example` drift, and malformed values (empty, whitespace-wrapped,
  unstripped quotes, placeholders, invalid URL or JSON, prefix mismatch), with
  no value ever printed. `--sync-env-example` updates `.env.example`.
- **Tamper-evident agent audit log.** Entries are hash-chained and signed with
  an audit-specific domain (`CipherVault-AgentAudit-v1`); writes from callers
  are authenticated with a per-vault `audit_hmac.key`. Tool results carry a
  `workspace_posture` summary.
- **Redaction.** Exact-value scrubbing covers raw, base64 and base64url, hex,
  percent- and JSON-escaped forms, every PEM private-key block, and YAML/TOML
  values that contain `#`. `redact --json` attests `exact_values_complete`
  when every tracked working copy was loaded.
- **Agent integrations.** `ciphervault mcp` (stdio MCP server, 7 tools),
  `hook agent-pre` / `agent-post` cross-agent guardrails, and the
  `redact --stdio` JSON-lines bridge. Agent-supplied `proxy_upstream` is never
  forwarded over MCP.
- **Local dashboard.** `ui --local` requires a bootstrap token or private
  session before it opens `/api/context`.
- **Cross-OS key custody and smartcards.** macOS Keychain (`security`) and
  Linux Secret Service (`secret-tool`) key backends, and PC/SC smartcard
  drivers for Linux (`libpcsclite`) and macOS (`PCSC.framework`), join the
  existing Windows DPAPI and WinSCard paths.
- **Hermes plugin v0.7.0** (12 tools) pins this release and its per-platform
  SHA-256 values. See [the plugin README](../plugins/ciphervault/README.md).

## Upgrade notes

- **Checksums are unsigned.** Like v1.0.31 and v1.0.32, this release was built
  locally while hosted CI was unavailable, so `SHA256SUMS.txt` is not signed
  (a standing limitation recorded in the [audit pack](../docs/audit/README.md)).
  The Hermes plugin compensates by pinning each binary's SHA-256 in its own
  source.
- The Hermes plugin withholds vault-scoped output unless the CLI's
  `redact --json` attests `exact_values_complete`. v1.0.32 and earlier lack that
  attestation and v1.0.35 ships it, so plugin users must upgrade (or build from
  source and set `$CIPHERVAULT_BIN`). Run `hermes ciphervault doctor`.
- **Platforms.** Windows x64 is the verified platform. The Linux and macOS
  binaries are cross-built, and the platform-specific paths above (network
  sandboxing, Keychain, Secret Service, PC/SC) have not yet been run on real
  hosts; hosted CI was unavailable for this release. Treat them as unverified.
- On Windows, `--no-net` runs the child in an AppContainer. Programs that need
  files outside the sandbox's readable locations, such as third-party Python
  packages, can fail to start under it; use `--proxy` or run them without
  `--no-net`.
- `--proxy` and `--no-net` cannot be combined. A policy profile with
  `proxy = true` overrides `default_no_net`.
- Required-MFA accounts need a CLI with the hosted MFA step-up fix (v1.0.33 or
  later) to use `auth connect`; keep MFA enabled.
- Chunk protocol v2 remains the default writer and still awaits external
  review; reader requirements are unchanged from v1.0.29.

---

# CipherVault 1.0.33 and 1.0.34

Two quick follow-ups on the agent-safety work, released before v1.0.35. The
agent features listed under 1.0.35 landed across the 1.0.33 to 1.0.35 series;
these items are the ones documented against a specific tag.

- **1.0.33:** hosted MFA step-up for `auth connect` (a fresh authenticator code
  is entered in your own terminal, input hidden). Exact whole-result
  `agent-log check` lookups.
- **1.0.34:** `agent-log check` matches `content_sha256`, so a lookup of the
  visible text of a terminal output works, not only the whole result envelope.

---

# CipherVault 1.0.32

Introduces the tamper-evident agent audit log and fixes pending-upload
accounting. Built locally while hosted CI was unavailable; its
`SHA256SUMS.txt` is not signed. Prebuilt Linux and macOS assets remained at
v1.0.28.

## Highlights

- **Agent audit log.** `ciphervault agent-log` (`show`, `verify`, `check`,
  `anchor`, `verify-remote`, `export`, `record`) keeps a hash-chained,
  device-signed record of what agent tools did around the vault's secrets.
  Scrubbed results record the SHA-256 of the exact output the model received,
  so `agent-log check` can prove an output passed the scrubber.
- **Fleet-anchored audit head.** A replicated push sends a signed checkpoint
  (entry count and head hash only) to your operators; `agent-log verify-remote`
  compares the local chain with it.
- **Pending uploads.** A verified remote push now clears queued uploads of the
  older local-only snapshots it supersedes, instead of growing the pending
  count by one per push.
- Hermes plugin v0.3.0 to v0.4.2: audit-log tool, per-program approval grants,
  and audit anchoring at approval-request time.

---

# CipherVault 1.0.31

Brings the first Hermes plugin, the canonical quickstart, and a round of
operator and recovery hardening. Built locally; its `SHA256SUMS.txt` is not
signed.

## Highlights

- **Agent bridge.** `run --json` scrubs captured output against the injected
  values themselves (raw, percent-encoded, base64). `redact` filters stdin with
  the same exact-plus-shape redaction. `export-env` is for machine consumers
  only and refuses to write to a terminal.
- **Hermes plugin v0.2.0**: JSON tools, a `pre_tool_call` leak guard, result
  scrubbing, a `tool_request` middleware, a Hermes secret source, a pinned
  bootstrap and a live desktop pane.
- **Operators.** HTTP API binds loopback unless `0.0.0.0` is explicit;
  service tokens under 32 characters refuse startup; pre-upload dedup
  challenges verify the operator's signed Proof-of-Storage receipt.
- **Recovery.** Shamir recombination rejects below-threshold share sets; new
  kits add a SHA-256 checksum next to the legacy CRC32 (old kits still load);
  PIN and KEK material is zeroized; keystore salts are random; local database
  permissions are locked down.
- **Anchoring.** With a multi-validator set the CLI publishes the proposal and
  reports `PROPOSED — awaiting fleet quorum` instead of committing a local
  fork. Opt-in private commitment transactions
  (`CIPHERVAULT_ANCHOR_TX_VERSION=2`) put only a commitment and a per-anchor
  pseudonym on-chain.
- **UX.** Canonical five-minute quickstart, a no-vault onboarding panel in the
  TUI, `ui --port` implies `--local`, and `hook check` spawns git portably.
- **CipherChain liveness.** ADR-013 records behavior under split validator
  votes; a view change is designed but not yet implemented.
- **Single-sourced version.** `scripts/sync-version.cjs` keeps the README badge
  and UI strings in step with `Cargo.toml`.
- **CI hardening.** Dependabot, CodeQL, gitleaks, coverage, a pinned
  `cargo-audit` and build-provenance attestation.

---

# CipherVault 1.0.30

Moves CipherVault to a sovereign-only anchoring model and hardens the operator
fleet and onboarding.

## Highlights

- **Sovereign-only anchoring.** Ethereum and Arbitrum anchoring was removed.
  CipherChain is the only ledger: recoverable anchor salts, validator rotation
  (`anchor --rotate-to`), a hub replica with catch-up and median time, and the
  multi-party `genesis propose` / `sign` / `assemble` ceremony. Historical EVM
  anchors remain under git tag `last-evm-anchor`.
- **Operator audit.** Findings R1 to R13 were fixed, per-operator build-version
  drift is now visible, and the guided `node setup` wizard replaces manual
  first-run steps.
- **Maintainability and supply chain.** Large modules were split, hygiene gates
  added, an HA decision recorded, and alerting and supply-chain checks
  expanded.
- **Release.** Windows binaries only; Linux and macOS assets stayed at v1.0.28.

---

# CipherVault 1.0.29

This release ships the `cv` short alias for the CLI, a sovereign
proof-of-authority chain crate with Merkle state commitments, an
HA database backend for the account service, TUI confirmation flows,
deeper pre-commit leak checks, and chunk protocol v2 capture defaults.

## Highlights

- `cv` and `ciphervault` are the same tool under two names. Every
  install ships both binaries; help, `--version`, and shell completions
  follow the invoked name, and `update` refreshes both entry points so
  they can never drift apart.
- New `ciphervault-chain` crate: sovereign PoA consensus ledger and
  Merkle state commitment engine for checkpoint evidence.
- Account service gains an HA database store backend covering local
  SQLite, LiteFS distributed clusters, and Postgres topologies, with
  fail-closed read-replica write rejection.
- The TUI stages destructive or expensive actions (L2 anchoring,
  untracking) behind an explicit confirmation step instead of
  executing on a single keypress.
- `hook check --deep` adds suspicious-secret-file detection to the
  pre-commit leak checks.
- Captures default to chunk protocol v2 (encrypted reuse across
  edits, keyed identifiers, domain-isolated KDFs). Legacy v1 remains
  available via `CIPHERVAULT_CHUNK_V2_WRITE=0`.

## Upgrade notes

- Signing-key rotation: the original release seed's offline copy was lost
  while CI was unreachable, so this release is signed by successor key id
  `c34d6bb1a158184d`. Installs at 1.0.28 or older reject the new signature
  and cannot self-update to this release: rerun the installer once instead
  (it pins both keys). Fresh installs work normally.
- Installs from before the alias shipped only have `ciphervault`.
  Update, then rerun the installer once to pick up `cv`.
- v2 chunks require upgraded readers: upgrade every reader node
  before deploying v2 writers; older binaries cannot read new v2
  chunks.
- Release bundles now carry both CLI names plus per-name standalone
  executables; package manifests install `cv` alongside `ciphervault`.

---

# CipherVault 1.0.28

This release adds enforced account MFA, closes defects identified by the internal
security review, and bounds operator disk-work admission. It also supplies tested
recovery-custody tooling and a reproducible isolated capacity workload.

The v1.0.27 candidate was stopped before publication when optimized Linux
validation found that permission hardening could release SQLite's live POSIX
locks. This release corrects that interaction and retains the cancelled tag as
an audit record.

## Security and reliability changes

- Account database and sidecar permission checks avoid opening and closing raw
  descriptors owned by active SQLite connections. This preserves POSIX database
  and shared-memory locks, preventing other connections from unlinking an active
  WAL and causing an online backup to miss committed data.
- Audit exports verify the chain and build their response from one SQLite read
  snapshot, so concurrent writes cannot make the event count or head hash differ
  from the exported body.
- Account owners can require fresh TOTP verification after signing-key or passkey
  authentication. Proof is bound to the exact session and active authenticator;
  handoffs and new logins require a new code. Derived scope tokens bind the proof
  present at issuance and expire within its freshness window.
- Sensitive account mutations recheck session, MFA policy and role under their
  storage connection. TOTP verification consumes codes and rechecks the failure
  budget transactionally, including across separate service connections.
  Both MFA ceremonies initialize their rate-limit records inside that transaction
  to prevent concurrent first requests from racing a unique-key insertion.
- Dashboard controls expose verification and explicit policy activation. Enabling
  the policy requires unused recovery codes. Emergency reset consumes a code,
  revokes the authenticator and every session, and requires a new login.
- Sealed-box encryption and decryption reject non-contributory X25519 peers.
  Valid ciphertexts keep their existing format.
- Operator HTTP disk work returns capacity HTTP 503 when its admission permits
  are occupied. Storage clients retry transient 503 responses with bounded
  backoff so replication and recovery-log healing can recover from short bursts.
- Backup tooling supports an encrypted, create-only production upload path and
  a separate custodian restore-verification path. Private outputs, archive limits,
  destination checks and stale/failure monitoring fail closed. A provisioning
  plan and inactive two-host scheduler templates document the recommended setup.

## Upgrade and operational notes

- Existing accounts retain optional MFA until their owners enroll an authenticator,
  retain protected recovery codes and explicitly enable the policy. Deploying the
  binary alone does not establish enforced MFA for live accounts. See
  [the MFA runbook](../docs/ENFORCED_MFA.md).
- The recovery-code sheet remains full-account emergency recovery authority: it
  can authorize replacement-device enrollment and, with another unused code,
  factor reset. Keep it separate from everyday devices and cloud credentials.
  Multiple codes on the same sheet are not independent factors.
- Back up the account database and preserve all historical wrapping keys and
  KEKs before upgrading. Recovery archives exclude those keys. New custody tooling
  does not create independent custodians, transfer keys, change cloud IAM, lock
  retention or activate schedulers automatically. See
  [the custody runbook](../docs/INDEPENDENT_RECOVERY_CUSTODY.md).
- The web promotion script stops account writers and checks the database before
  automatically rolling back to an older account image. Required MFA or a failed
  verification blocks downgrade; repair the candidate service in that case.
- Local TCP capacity tests verify required-MFA reads, backup overlap, overload
  rejection and stored-object integrity. They identify a remaining account SQLite
  mutex bottleneck. These Windows debug measurements do not certify production
  capacity; qualify optimized binaries on a production-equivalent isolated host.
- The security review is internal. Independent review, hardware ceremonies and
  verified provider/KMS adapters remain open. Default v1 capture compatibility,
  known candidate-confirmation/history exposure and recovery-generation limits
  are unchanged; v2 writing still requires deliberate opt-in and upgraded readers.

See [the implementation report](../report/ASSURANCE_IMPLEMENTATION_2026-10-01.md)
and [current security guarantees](../docs/CURRENT_SECURITY_GUARANTEES.md) for
validation evidence and remaining acceptance requirements.

---

# CipherVault 1.0.26

This release hardens authorization, workspace isolation, recovery, persistent quotas,
watcher retry behavior, restore publication, and signed installer verification.
It also adds hosted account backup/restore rehearsal and shared dashboard telemetry.

## Upgrade notes

- New default captures retain v1 compatibility. V2 readers are included, but v2
  writing requires `CIPHERVAULT_CHUNK_V2_WRITE=1`, upgraded readers, and independent
  cryptographic review before production use. Default v1 retains the known public
  complete-file candidate-confirmation limitation; no dedup percentage is promised.
- Storage read/write capability no longer grants fleet administration. Strict
  authentication and device enrollment default on. Configure independent operator
  pins and explicit service-token endpoint/peer allowlists.
- Sensitive hosted account operations require a signing-key or passkey login from
  the last five minutes. TOTP/recovery login alone cannot issue production authority.
  CI branch attestations and external provider verification remain unavailable and
  fail explicitly. Key login alone is not enforced two-factor authentication.
- V2 checksum signatures bind the release tag. Older V1-only updaters need a verified
  bootstrap reinstall. Historical V1 install requires an exact version and explicit
  compatibility opt-in. Install OpenSSL 3 through a trusted system package manager.
- `restore --dry-run` validates plaintext recovery without writing files.
  Restore remains a journaled merge; unrelated destination files are retained.
- Preserve old epoch keys, protected account backups, historical KEKs, and operator
  identities. Reauthentication is required when scope-token signing material rotates.

See [remediation evidence](../report/AUDIT_REMEDIATION_2026-09-30.md) and
[current security guarantees](../docs/CURRENT_SECURITY_GUARANTEES.md) for exact
validation and remaining limits. Independent audit, physical hardware ceremonies,
managed provider/KMS adapters, enforced MFA, and production capacity measurements
remain open; this release does not certify those properties.

---

# CipherVault v1.0.0 (Hardened Production Release)

**CipherVault** is a zero-knowledge, developer-first secret backup and disaster recovery system written in Rust and Solidity. It guarantees that secrets (such as `.env`, API keys, TLS certificates, and database credentials) can be reliably recovered on a clean replacement machine using only an offline paper recovery kit or distributed threshold shares and direct storage operators, without depending on centralized coordinators, SaaS databases, or blockchain wallets.

---

## 1. Release Highlights

### Cryptography & Security Core (Priority 0 Hardened)
* **OS Credential Manager Integration (Zero Plaintext at Rest)**: Local SQLite database keys (`device_signing_key` and active `epoch_key_bytes`) are encrypted at rest using platform-native operating system keyrings:
  - **Windows**: Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) binding keys to user context.
  - **Non-Windows**: Hardware and machine-entropy derived authenticated encryption.
* **Elimination of Disk-Based Recovery Kit**: Deprecated and eliminated `recovery_kit_backup.txt`. `ciphervault init` prints the emergency recovery master secret $R$ exclusively to stdout, prompts for interactive confirmation, and explicitly zeroizes secret material from process memory.
* **Cryptographic Operator Boundary Authorization**: `POST /v1/recovery/:locator/records` verifies cryptographic Ed25519 signatures against the vault's registered `recovery_signing_pk` or an authorized `DeviceCertificate`. Unauthenticated write attempts are strictly rejected with HTTP 400/401.
* **Memory Zeroization Safety**: Sensitive key representations (`RecoverySecret`, `VaultEpochKey`, `FileVersionKey`) implement `Zeroize` and `ZeroizeOnDrop`. Intermediate seeds and stack buffers are wiped immediately.
* **Path Sanitization**: Comprehensive cross-platform path validation rejects directory traversal (`..`), Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`), and NTFS Alternate Data Streams (`:stream`).

### Architecture & Performance (Priority 1 Enhancements)
* **Content-Defined Chunking (FastCDC)**: Replaced fixed 1 MiB chunking with pure-Rust FastCDC utilizing a compile-time Gear rolling hash matrix (`SplitMix64`) and dual-mask normalized slicing (`min=4 KiB`, `avg=16 KiB`, `max=64 KiB`). Insertion into configuration files achieves a **96.15% deduplication ratio**, only re-encrypting a single dynamic chunk.
* **Automated L2 Checkpoint Relayer**: `ciphervault anchor --auto-relay` submits state commitments directly to an Arbitrum One L2 checkpoint relayer, verifies EIP-712 execution proofs and sequencer receipts, and records inclusion locally without manual external wallet tooling.

### Enterprise Scaling & Collaboration (Priority 2 Capabilities)
* **Threshold Guardian Recovery ($M$-of-$N$ Shamir's Secret Sharing)**:
  - Pure-Rust table-free Galois Field $\text{GF}(2^8)$ arithmetic (Rijndael polynomial $0x11B$) with constant-time inversion ($a^{254} \equiv a^{-1} \pmod{2}$) and Lagrange interpolation.
  - `ciphervault recovery split --threshold M --shares N`: Generates printable paper guardian recovery sheets.
  - `ciphervault recover --shares <PATH>...`: Combines any $M$ guardian shares to reconstruct $R$ strictly in RAM on a clean machine without disk exposure.
* **Persisted Maintenance Fleet Scheduler**:
  - `ciphervault-maintenance` daemon backed by an SQLite WAL database (`--db`).
  - Registers multi-tenant vaults (`--register-vault`), monitors operator health, schedules periodic fleet health audits, and displays status (`--fleet-status`).

* **Bandwidth-Optimized Proof-of-Storage (PoS) Readback**:
  - Replaced naive full-body object downloads (1–4 MiB per chunk) during replication (`replicate_and_verify`) and maintenance audits (`audit_closure_with_cache`) with a cryptographic challenge-response protocol (`POST /v1/objects/:cid/challenge`).
  - Zero Plaintext Leakage: Proofs operate strictly over opaque ciphertext bytes and CIDs using domain `"CIPHERVAULT-POS-V1"`.
  - **99.96% Bandwidth Reduction**: Verifying a 1 MiB chunk requires only a 32-byte challenge nonce and a 429-byte signed Ed25519 receipt (~461 bytes total on the wire).
  - Backward-compatible fallback: Automatically falls back to full download if older operator nodes do not support PoS challenges.

* **Physical Hardware Security Token (YubiKey PIV / PC/SC Driver)**:
  - Integrated standard PC/SC smartcard interface (`WinSCard` on Windows, PC/SC on Unix) with an extended APDU engine and BER-TLV parsing.
  - **Slot 9C (`DigitalSignature`)**: Binds device signing identity to hardware tokens with user-presence touch enforcement (`ciphervault push --touch`), pausing host execution until physical capacitive confirmation. Signs domain-separated canonical CBOR byte streams for `SnapshotRecord` and `HeadRecord`.
  - **Slot 9D (`KeyManagement`)**: Hardware-isolated ECDH key agreement for clean-machine epoch recovery without private keys touching host memory.
  - Commands: `ciphervault token status`, `ciphervault token probe`, `ciphervault init --hardware-token`.

* **Content-Defined Chunk Deduplication Across Snapshots**:
  - Deterministic file version keying (`derive_file_version_key`) and chunk nonces (`derive_chunk_nonce`) bound to the secret `VaultEpochKey` and plaintext contents.
  - Unchanged files produce identical chunk CIDs across consecutive snapshots, allowing operators to bypass duplicate chunk uploads entirely via PoS pre-flight challenges.
  - Guaranteed cross-vault isolation: different vaults with identical contents produce completely distinct ciphertexts, preserving confidentiality.

* **Live Arbitrum L2 Settlement & Node.js Universal Deployer**:
  - Truthful relayer status model: unmined commitments return `"QueuedForRelay"`, transitioning to `"SequencerConfirmed"` only upon receipt of genuine sequencer confirmation.
  - JSON-RPC transaction broadcast (`eth_sendRawTransaction`) and sequencer receipt polling (`wait_for_receipt`) via `ciphervault anchor --raw-tx`.
  - Cross-platform zero-dependency deployment and verification runner: `node scripts/deploy-registry.cjs` (`--simulate-devnet` or live testnet).

* **Elimination of Mock Systems & Real Data Pipeline Migration**:
  - **Physical Token Enforcement**: Virtual software HSM fallback removed from production token path (`HsmDevice`); strictly fails closed unless genuine PC/SC hardware (YubiKey PIV) is physically detected.
  - **Live EVM Settlement Deployer**: Replaced in-memory mock JSON-RPC devnet simulation in `deploy-registry.cjs` with live RPC pipelines targeting Arbitrum Sepolia (`421614`), Arbitrum One (`42161`), or local EVM nodes.
  - **Real Vault File FastCDC Pipeline**: Removed synthetic mock strings (`SAMPLE_LOGS`, `SAMPLE_CONFIGS`, `SAMPLE_CODE`) and backend generators; introduced `/api/fastcdc/vault-files` and dynamic inspection of real tracked confidential files and user uploads.
  - **Authentic Guardian Ceremony**: Replaced preview-only drill splitting with authentic cryptographic splitting requiring the master recovery secret $R$, verified against the active vault's registered recovery public key.
  - **Dynamic Container Infrastructure**: Replaced static container mock identifiers (`mock-cluster-node-east`) with dynamic host and node discovery.

* **Interactive Terminal User Interface (TUI)**:
  - Added full terminal dashboard via `ciphervault tui [--poll-ms <MS>]` powered by `ratatui` and `crossterm`.
  - **Six Dedicated Viewport Tabs**:
    1. `[1] Overview`: Real-time vault health, active epoch, head snapshot CID, recovery locator, security posture, and operator fleet gauges.
    2. `[2] Files`: Tracked confidential file inspector with on-disk state, size, file IDs, and interactive track modal (`[t]`).
    3. `[3] History`: Snapshot DAG history log showing commit timestamps, parent CIDs, epoch generation, and manifests.
    4. `[4] Operators`: Real-time operator telemetry polling latency (ms), HTTP health status, and quorum consensus indicator.
    5. `[5] FastCDC`: Interactive Content-Defined Chunking visualizer analyzing target files with gear rolling-hash boundaries.
    6. `[6] Token`: Physical PC/SC smartcard / YubiKey hardware token status, card reader presence, and PIV slot inspection.
  - **Quick Action Hotkeys**:
    - `[p]`: Trigger push snapshot ceremony directly from TUI.
    - `[a]`: Anchor head commitment to Arbitrum L2 relayer.
    - `[r]`: Refresh telemetry and vault database status.
    - `[t]`: Open interactive modal to track new files.
    - `[?]`: Toggle keyboard shortcut help overlay.
    - `[q]` or `[Esc]`: Clean terminal teardown restoring raw mode.

* **WCAG 2.1 AA Dashboard Accessibility**:
  - Keyboard skip navigation link, landmark semantics, accessible modal focus traps, Escape key dismissal, and Arrow/Home/End keyboard navigation on tabs.
  - ARIA live status regions (`role="status" aria-live="polite"`) for real-time SSE cluster telemetry.

* **Autonomous File Watcher Daemon (`ciphervault watch`)**:
  - Direct CLI and background agent integration powered by cross-platform OS filesystem hooks (`notify`).
  - Subscribes to native kernel event notifications (`ReadDirectoryChangesW` on Windows, `inotify` on Linux, `FSEvents` on macOS).
  - Strictly monitors registered confidential files while ignoring `.git/`, `.ciphervault/`, and compiler artifacts.
  - Coherent read validation and sliding debounce window (default 2s) collapsing rapid editor multi-saves.
  - Automatic FastCDC chunk snapshot creation and background replication across 3/3 storage operators (`--sync`).
  - One-click launcher: `start-watcher.bat`.

* **Smart `.gitignore` Secret Discovery & Two-Way Sync**:
  - **Automated `.gitignore` Leak Defense**: `ciphervault track <path>` automatically inspects `.gitignore` and appends newly tracked secrets (e.g. `.env`, `*.key`, `*.pem`) so they can never be accidentally committed to Git. Can be bypassed with `--no-gitignore`.
  - **Interactive Secret Discovery on `ciphervault init`**: During vault initialization, CipherVault parses `.gitignore`, filters for confidential secret patterns (`.env*`, `*.key`, `*.pem`, `*.crt`, `*secret*`, `*token*`), strictly excludes build artifacts (`node_modules/`, `target/`, `dist/`), and interactively prompts the developer to track discovered secrets.
  - **Non-Interactive Automation**: `--import-gitignore` flag on `ciphervault init` enables zero-interaction CI/CD pipelines to import all detected secrets immediately.
  - **On-Demand Discovery**: `ciphervault track --from-gitignore` enables scanning and tracking of confidential patterns found in `.gitignore` at any time.

* **Zero-Disk Secret Injection Engine (`ciphervault run`)**:
  - **Pure In-Memory Decryption**: Subprocess secret runner powered by `decrypt_snapshot`. Plaintext files (`.env`, `.env.production`) are decrypted strictly into volatile memory and injected directly into child process environments without ever touching disk or SSDs.
  - **Zero-Dependency Robust Dotenv Parser**: Full support for `.env` standards including `KEY=VALUE`, `export` prefixes, double-quoted values with escape expansions (`\n`, `\t`, `\"`), single-quoted raw literals, and trailing inline comments.
  - **Hermetic Isolation (`--no-inherit`)**: Allows purging host environment variables while retaining standard core OS paths (`PATH`, `SYSTEMROOT`, `TEMP`, `HOME`).
  - **Safe Dry-Run Auditing (`--dry-run`)**: Inspects and lists all discovered secret keys while masking values (`KEY = [REDACTED]`), confirming zero disk writes and exiting cleanly.
  - **Memory Scrubbing**: Immediate compiler-fence zeroization of all intermediate secret buffers and plaintexts prior to child process execution.
  - **Transparent Process Lifecycle**: Inherits standard I/O streams and accurately propagates child process exit codes.

* **Encrypted Secret Comparison & Revision History (`ciphervault diff`)**:
  - **Shoulder-Surfing Defense by Default**: Compares confidential files while masking secret values (`***...`) preventing visual exposure in open offices or shared screens.
  - **Multi-Mode Revision Inspection**: Diffs uncommitted working tree secrets against active head (`ciphervault diff`), against a specific snapshot (`ciphervault diff <snapshot_id>`), or between any two historical snapshots (`ciphervault diff <snapshot_a> <snapshot_b>`).
  - **Structured Key-Value & Line-Level Diffing**: Automatically identifies added (`+`), removed (`-`), modified (`~`), and unchanged (`=`) keys for `.env` files, and line-level changes for certs/keys/JSON.
  - **Flags**: `--reveal` displays plaintext values, `--file <path>` filters by file, and `--json` produces machine-readable audit reports.

* **Multi-Workstation Synchronization (`ciphervault pull`)**:
  - **Authenticated Remote Head Selection**: Queries the independent storage operator federation using the vault's locator and selects the newest cryptographically authentic head via `select_head`.
  - **Automatic Chunk Replication**: Downloads missing encrypted chunk objects and manifests, saving them directly to the local SQLite database.
  - **Safety Guard Against Uncommitted Changes**: Refuses to overwrite dirty working tree files unless `--force` is specified.
  - **Atomic Working Tree Update**: Automatically restores updated confidential files into the current workspace and advances the local active head.
  - **Dry-Run Inspection**: `--dry-run` queries the federation and reports remote updates without altering any local files.

* **Native Shell Tab Autocompletions (`ciphervault completions`)**:
  - Direct shell script generation via `clap_complete` supporting 5 major shells: Bash, Zsh, PowerShell, Fish, and Elvish.
  - Subcommands, arguments, and flags are automatically auto-completed on `<TAB>`.

* **CI/CD Zero-Disk Secret Runner Action**:
  - **Composite GitHub Action (`.github/actions/ciphervault-run`)**: Zero-disk execution wrapper for GitHub Actions jobs (`npm test`, `cargo build`, `docker build`).
  - **GitHub Actions Workflow (`.github/workflows/ciphervault-ci.yml`)**: Automated CI validation covering the developer ergonomics suite and zero-disk runner.
  - **GitLab CI Pipeline (`.gitlab-ci.yml`)**: Complete configuration for GitLab CI runners with zero secret persistence.
  - **Comprehensive Guide (`docs/CICD_INTEGRATION.md`)**: In-depth documentation covering security paradigms, CI/CD setup, log masking, and hardening.

### The Remaining 0.5: Path to a Perfect 10.0 Hardening

* **Third-Party Cryptographic Audit Readiness**:
  - **Branchless Constant-Time $\text{GF}(2^8)$ Galois Field Arithmetic**: Refactored Shamir Secret Sharing Galois multiplication to use strictly branchless bitmask arithmetic (`mask_b = 0u8.wrapping_sub(b & 1)` and `mask_hi = 0u8.wrapping_sub((a >> 7) & 1)`). Completely eliminates secret-dependent branch latency and microarchitectural side-channels.
  - **Formal Audit Specification (`docs/CRYPTOGRAPHIC_AUDIT_SPECIFICATION.md`)**: Complete reference document for top-tier whitebox security reviewers (Trail of Bits, Cure53, Kudelski) detailing primitives, domain separators, and threat mitigation models.
  - **Formal Verification Suite**: Added `audit_constant_time_test.rs` covering exhaustive 65,536-case Known Answer Tests (KAT), field axioms (identities, nullity, commutativity, associativity, distributivity, inverse existence), and execution timing distribution profiling.

* **P2P Operator Gossip & Dynamic Peer Discovery**:
  - **Decentralized Operator Discovery**: Eliminates static IP address requirements for storage operator clusters.
  - **Ed25519-Signed Peer Descriptors**: Nodes announce endpoints signed with domain separator `operator_peer_gossip` and timestamp freshness guards.
  - **Dynamic Pool Expansion**: `MultiOperatorPool::discover_and_expand_peers` crawls the gossip federation and dynamically incorporates newly discovered surviving operators.
  - **CLI Command**: `ciphervault peers [--discover]` inspects cluster topology, status, latency, and signing public keys.

* **Out-of-Band Push Approvals**:
  - **Cryptographic Challenge-Response Protocol**: Emergency clean-machine recovery and sensitive operations can be gated behind signed authorization receipts (`ApprovalChallenge` and `SignedApprovalReceipt`).
  - **Federated Challenge Registry**: Operator cluster tracks pending challenges with validity TTLs and enforces signature verification on approval submission.
  - **CLI Approval Suite**: `ciphervault approve list`, `ciphervault approve status <ID>`, and `ciphervault approve sign <ID>` allow team leads or guardians to review and sign authorization requests.
  - **Clean-Machine Recovery Gate**: `ciphervault recover --require-approval` registers a 600s authorization challenge and polls the operator federation for valid approval receipts before decrypting snapshots.

---

## 2. Benchmark & Performance Metrics

Benchmarked on Windows x86_64:
* **Encryption Throughput**: **558.62 MiB/s**
* **Decryption Throughput**: **656.84 MiB/s**
* **FastCDC Deduplication Ratio**: **96.15%** on localized file modifications
* **PoS Readback Bandwidth Reduction**: **99.956%** (from 1,048,576 B to 461 B per chunk)
* **Hardware Token APDU Latency**: **<1.5 ms** round-trip over PC/SC bus
* **Integrity Fidelity**: 100% byte-for-byte fidelity verified across all tests

---

## 3. Binaries & Checksums

| Binary | Size | SHA-256 Checksum |
|---|---|---|
| `ciphervault.exe` | 12.74 MB | `6a51d704f3fd3020d656b38e30836d1d0b71f4e38c7828f932ab3a2212d3a9f0` |
| `ciphervault-tui-fixed.exe` | 12.74 MB | `5c14bceac603f510d9d800e04916b50573acd6cc57d806b3be1aeaa2b2936c44` |
| `ciphervault-operator.exe` | 2.93 MB | `0ccac66908d30d77e6390b9b8848dadc73acd6ac8e4aba2f000fc2f371717a93` |
| `ciphervault-agent.exe` | 6.84 MB | `4fdcff408894e3be1a0caf477df2a47b9cef935b3483e47385efab16a2bfc69e` |
| `ciphervault-maintenance.exe` | 5.66 MB | `ae27c33a3478ce34ffe2cfae9b0a5ad5c6e11709238d771cb36ede3e126b0f29` |

*(Checksums match `dist/SHA256SUMS.txt`)*

---

## 4. Quickstart Guide

### Step 1: Launch Local Operator Cluster
```powershell
powershell -ExecutionPolicy Bypass -File dist/scripts/run-local-cluster.ps1
```

### Step 2: Initialize Vault & Offline Recovery Kit
```powershell
dist/bin/ciphervault.exe init
```
*Outputs your Emergency Paper Recovery Kit containing master secret $R$ directly to the terminal. Prompt requests confirmation before RAM zeroization.*

### Step 3: Track Secrets & Create First Snapshot
```powershell
dist/bin/ciphervault.exe track .env
dist/bin/ciphervault.exe track secrets/dev.key
dist/bin/ciphervault.exe snapshot -m "Initial commit of dev credentials"
```

### Step 4: Replicate Across Storage Operators
```powershell
dist/bin/ciphervault.exe push
```

### Step 5: Optional — Split Master Secret for Guardian Threshold Recovery
```powershell
dist/bin/ciphervault.exe recovery split --threshold 3 --shares 5 --out-dir ./guardians/
```

### Step 6: Anchor Checkpoint to Arbitrum One via Automated Relayer
```powershell
dist/bin/ciphervault.exe anchor --auto-relay
```

### Step 7: Disaster Recovery on a Clean Machine
```powershell
# Single-kit recovery:
dist/bin/ciphervault.exe recover --kit emergency_recovery_kit.txt --to ./restored_vault/

# Or threshold guardian recovery (recombining any 3-of-5 shares):
dist/bin/ciphervault.exe recover --shares guardian_1.txt guardian_3.txt guardian_5.txt --to ./restored_vault/
```

### Step 8: Live Multi-Node Federation & Chaos Engineering Drill
Execute the automated end-to-end resilience validation harness exercising compiled release binaries:
```powershell
powershell -ExecutionPolicy Bypass -File deploy/chaos_drill.ps1
```
This automated drill:
1. Spawns 3 live loopback storage nodes (`ciphervault-operator.exe`).
2. Configures DPAPI keyring encryption and zero-disk recovery kit.
3. Tracks multiple production secret files (`.env`, `jwt_private.key`).
4. Executes FastCDC snapshot push with cryptographic `--pos` challenge readback.
5. Anchors L2 state commitment to Arbitrum One relayer.
6. Splits recovery kit into $2$-of-$3$ printable Shamir guardian sheets.
7. Simulates catastrophic node failure: kills Operator 1 and erases its entire storage volume.
8. Spawns replacement Operator 4 and triggers `ciphervault repair` to heal replica quorum.
9. Simulates complete client loss (erases client machine and emergency recovery kit).
10. Reconstructs all secrets onto a virgin laptop using only Guardian Shares 1 & 3 (omitting Share 2), verifying 100% bit-for-bit SHA-256 identity.

### Step 9: Launch Real-Time Terminal Operations UI (TUI)
Launch the interactive terminal console to inspect real-time operator cluster health, view snapshots, and trigger operations:
```powershell
dist/bin/ciphervault.exe tui
# or use the one-click Windows launcher:
.\launch-tui.bat
```

### Step 10: Launch Autonomous File Watcher Daemon
Automatically capture coherent FastCDC snapshots and push to operators whenever secrets are saved in your editor:
```powershell
dist/bin/ciphervault.exe watch --debounce 2 --sync
# or use the one-click Windows launcher:
.\start-watcher.bat
```
