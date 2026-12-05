# Current security and operational guarantees

Updated 3 December 2026 (v1.0.38 + CV-PQ-1 Phases 1-3, the Phase 4 operator cutover, and ML-DSA-65 log checkpoints). Sections added or revised since v1.0.31 cover chunk v2 as the default writer, agent-safety surfaces, non-Windows key custody, HeadRecord v2 and the post-quantum hybrid suite. This describes the working implementation, not independent cryptographic certification or a claim that unpromoted changes run in production. Run current checks and review their actual results before release.

## Post-quantum suite CV-PQ-1 (Phases 1-3)

New software-key vaults select the hybrid suite described in
[POST_QUANTUM_CRYPTOGRAPHY_AUDIT_AND_MIGRATION.md](POST_QUANTUM_CRYPTOGRAPHY_AUDIT_AND_MIGRATION.md)
and [ADR-015](adr/015-post-quantum-hybrid-cryptography.md):

- **Recovery key establishment** is X25519 + ML-KEM-768 (`ml-kem 0.3.4`),
  combined with HKDF-SHA256 over a transcript that binds both public keys and
  the ML-KEM ciphertext. The epoch-key envelope is version 2 and its recipient
  fingerprint is a 32-byte hash of both public keys.
- **Root and device-certificate signatures** are Ed25519 + ML-DSA-65
  (`ml-dsa 0.1.2`). Both halves must verify; there is no either-succeeds mode.
- The recovery ML-DSA-65 and ML-KEM-768 seeds are deterministic,
  domain-separated children of the existing 32-byte recovery value R. Shamir
  shares and the v1 `CV_RSIGN` / `CV_RENCR` derivations are unchanged.
- Recovery kits are version 2. Version 1 kits remain readable, and legacy
  vaults continue to create and verify v1 records. A vault is PQ only if its
  genesis record is version 2; it never silently downgrades.
- **Snapshot and head signatures** are Ed25519 + ML-DSA-65 on every new capture
  from a PQ vault: snapshot records are v2 and head records are v3. Each PQ
  vault stores an independent 32-byte ML-DSA seed encrypted under the same local
  key protection as the Ed25519 device key (schema v6); a missing seed fails
  closed, except that Phase-1 vaults are backfilled with the derived seed their
  existing certificate already commits to.
- Historical v1 snapshots and v2 heads remain Ed25519-signed and keep verifying
  under their original rules. `ciphervault migrate pq --kit <file>` re-roots a
  legacy vault and re-encrypts every **locally retained** snapshot under fresh
  epochs; it writes a v2 kit next to the v1 kit for recovery.
  `ciphervault recovery expire --kit <file> --keep N` then signs an
  `ExpiryCommitment` and asks every configured operator to remove the named
  envelopes and tombstone the named objects before deleting them. The command
  requires a verified signed receipt from each operator and aborts on a partial
  set; a tombstone stops mesh repair from resurrecting deleted ciphertext on an
  operator that has applied the commitment. A receipt is an operator
  attestation, not cryptographic proof of deletion: a malicious or compromised
  operator can lie, and one operator that withholds its receipt leaves the
  exposure alive.
- An operator rewrites a recovery log (compaction or expiry) into a temporary
  file and replaces the live log in one rename, so a crash never leaves a
  locator without its log (COMPACT-01). Releases up to 1.0.38 moved the live
  log aside first, and a crash in between made the locator read as empty and
  accept any new genesis. The operator now puts such a log back on first use.
  If both a `.pre-compact` and a `.pre-expire` copy exist, it refuses the
  locator until an operator restores one by hand.
- Phase 1 protects envelopes created after the upgrade. X25519 envelopes
  already recorded by operators for older snapshots remain harvest-now-
  decrypt-later exposed until both steps happen: re-encrypting the content
  under fresh epochs (Phase 3) removes the local copy, and operator-side expiry
  removes the replicated old envelopes and chunks.
- PIV hardware tokens cannot produce ML-DSA, so `init --hardware-token` keeps
  the legacy v1 suite and prints a warning. Hybrid recovery-set creation fails
  closed for a PQ vault on the hardware path.
- The RustCrypto PQ crates are **not independently audited**. This is a
  migration, not a certification claim.

## What changed in v1.0.31

- **Agent-bridge scrubbing is exact:** `ciphervault run --json` scrubs captured output against the injected values themselves (raw, percent-encoded, base64) before returning it; every vault-sourced value is treated as secret. `ciphervault redact` exposes the same exact+shape redaction as a stdin filter, and `ciphervault export-env` (machine consumers only) refuses to write to a terminal.
- **Private commitment transactions (opt-in):** `CIPHERVAULT_ANCHOR_TX_VERSION=2` anchors with only the commitment + a per-anchor vault pseudonym on-chain; salt/head stay in local checkpoint evidence. Default remains v1 (plaintext salt/head) until v1.0.31+ validators are deployed; both forms validate.
- **Anchor quorum honesty:** with a multi-validator set the CLI publishes the proposal first and reports `PROPOSED — awaiting fleet quorum` instead of committing a local fork; solo mode is labeled as such.
- **Transparency log (ADR-014, server-side):** each operator now also runs an append-only transparency log (`POST /v1/log/add`, session-authenticated and rate-limited per device; signed C2SP checkpoints, tiles and inclusion/consistency proofs served publicly). Devices submit commitments and are never validators, closing the submission side of review CC-04. Operators can now also run a C2SP `tlog-witness` witness (Phase 3) that cosigns other operators' checkpoints with ML-DSA-44 only after checking consistency with what it cosigned before, refuses forks and keeps the evidence pair; logs publish a checkpoint once a witness quorum cosigned it (`GET /v1/log/checkpoint/witnessed`). The ML-DSA implementation (RustCrypto `ml-dsa` 0.1.2) is not independently audited. The log's own checkpoint now carries an Ed25519 signature plus an independent ML-DSA-65 signature (`log.mldsa.key`, advertised as `pq_verifier_key`); `open_checkpoint_hybrid` requires both, and a witness can pin `pq_verifier_key` to require both before cosigning. Pre-cutover verifiers ignore the unknown PQ line. The CLI does not anchor to the log until Phase 4 - CLI anchors remain solo CipherChain until then.
- **Signed dedup proofs:** the pre-upload dedup challenge now verifies the operator's signed PoS receipt, not just a proof hash.
- **Threshold-aware recovery:** `combine_shares_with_threshold` rejects below-threshold share sets in the guardian path; new recovery kits add a SHA-256 checksum alongside the legacy CRC32 (old kits still load).
- **Operator defaults tightened:** HTTP API binds loopback unless `0.0.0.0` is explicit; service tokens under 32 chars refuse startup (temporary override `CIPHERVAULT_OPERATOR_ALLOW_SHORT_TOKEN=1`).

## CipherChain anchoring (2026-11-19 review fixes)

- **What verifies:** `ciphervault verify-anchor` checks, offline:
  - the commitment from the local preimage;
  - the carried transaction and its Merkle path at the stated position;
  - the validator quorum, against the configured set (`validators.json`), which must be the chain's genesis set or the set active at the anchor's height;
  - for block v4, the block time as the median of validator-signed samples; for v5, that every signature is at the block time (ADR-021, proposed).

  It exits non-zero on any failure.
- **What an anchor proves:** a solo anchor (this device is the only validator) is tamper-evident against anyone without this device's key, not independent third-party evidence. Multi-validator fleet anchoring does not commit yet. v4 operators do not vote. v5 operators pinned in a set vote (ADR-018) and propose from a session-gated transaction pool (ADR-019), both proposed and tested in-process only. No CLI command anchors through them yet, and a v5 transaction is still signed with a classical Ed25519 client key (PQ-CHAIN-08).
- **Block time:** only v1 and v4+ block times are signed. v2/v3 times are reported as unsigned.
- **Operators:** catch-up history and peer-supplied genesis sets are untrusted: a replica accepts history only if it contains its own tip and derives the same validator set there. Ledger writes are atomic (temp file, fsync, rename).
- **Replica agreement (ADR-022, proposed):** a v1-v4 block hash covers its certificate, so a hub commits or adopts a block above genesis only when every member has signed it. Sets of three or fewer members are unchanged, because their quorum is every member. Larger v4 sets stall while any member is down, and no v4 set tolerates a member that signs a proposal twice. The ledger, the light client and `verify-anchor` still accept any quorum.

Open findings are tracked in [`audit/CIPHERCHAIN_REVIEW_2026-11-19.md`](audit/CIPHERCHAIN_REVIEW_2026-11-19.md).

Stated limits, plainly: the operator challenge ("Proof-of-Storage") proves an operator can produce the object at challenge time — it is a possession/readback check, not a proof of storage over time. The account plane is **single-writer SQLite** (LiteFS optional); the documented PostgreSQL topology is not implemented and fails closed. CipherChain liveness under split votes needs operator coordination (see ADR-013); gossip state is capped, and proposal vetting is O(log n) in history.

## Agent-safety surfaces (v1.0.32 to v1.0.35)

These controls keep secret values out of an AI agent's context and leave a verifiable record of what the agent touched. They apply to `ciphervault run`, `redact`, `hook agent-pre` / `agent-post`, `ciphervault mcp`, `agent-log`, `env-doctor` and the Hermes plugin ([README](../plugins/ciphervault/README.md)). They are not a defense against a malicious process running as the same OS user, and they do not constrain what an approved child process does with secrets it was given.

**Exact-value scrubbing.** `run --json`, `redact`, the stdio bridge, `hook agent-post` and the plugin's result scrubber match every vault-sourced value in raw, percent-encoded, base64, base64url, hex and JSON-escaped forms, every PEM private-key block (including a dump of body lines without headers), and common credential shapes. `redact --json` reports `exact_values_complete`; if any tracked working copy could not be loaded, callers must treat the output as incomplete and the plugin withholds it. Stated limits: values shorter than 6 characters are not exact-matched, and a child that transforms a secret in some other way (splitting, reversing, encrypting) before printing can evade matching. That is the reason `--no-net` and `--proxy` exist.

**Least privilege and network control.** `run --allow-keys` injects only the named variables. `run --no-net` runs the child without network access using Linux `unshare`, macOS `sandbox-exec` or a Windows AppContainer, and refuses to run when none is available. It is a network sandbox, not a general process sandbox. On Windows, programs that need files outside the sandbox's readable locations (for example third-party Python packages) can fail to start. `run --proxy` keeps real API keys in a loopback credential proxy in the parent process, so they never enter the child's environment. The child can still *use* the proxy to make authenticated requests to the pinned upstreams, so it limits exposure of the key, not use of it. `--proxy` and `--no-net` cannot be combined.

**Workspace policy.** `.ciphervault/policy.toml` defines `[vault]` (`sealed_mode`, `default_no_net`) and `[profiles.NAME]` (`commands`, `allow_keys`, `no_net`, `proxy`, `upstreams`). `run --profile` enforces the profile's command allowlist and merges its `allow_keys`; unknown keys are rejected. The file is plain text protected only by filesystem permissions (it is not signed). The Hermes leak guard blocks agent edits to it.

**Sealed working tree.** `push --shred` (alias `--seal`), or `sealed_mode = true`, zero-fills and removes tracked plaintext from the working directory after the snapshot is sealed. This is best-effort: journaling or copy-on-write filesystems, SSD wear levelling, cloud-synced folders and backups can retain earlier copies of the plaintext.

**Agent audit log.** `ciphervault agent-log` stores hash-chained entries signed by the device key under the domain `CipherVault-AgentAudit-v1`. Entries hold tool, path, decision, counts and hashes, never contents. Writes from callers carry an HMAC under a per-vault `audit_hmac.key`. Scrubbed results record the SHA-256 of the exact output the model received, so `agent-log check` can show whether an output passed the scrubber. Any mid-chain edit, deletion or reorder is detected. Tail truncation is detected only against the fleet-anchored checkpoint (`agent-log verify-remote`), which a replicated push and a plugin run-approval request send to your operators (entry count and head hash only). An attacker who can sign as the device on the same machine can re-forge and re-anchor the chain; hardware-token signing mitigates this.

**Local dashboard.** `ciphervault ui --local` requires a startup bootstrap token or an existing private session before `/api/context` issues a session cookie.

**Agent hosts.** The Hermes plugin routes every `ciphervault_run` through Hermes' human-approval gate; "always" grants cover only the same execution envelope (program, profile, inline-code hash, network mode, `allow_keys`). Where a vault is present its result scrubber fails closed, scanning up to 4 MB per result and truncating beyond that instead of passing text unscanned. Network requests include the pinned `bootstrap` download, audit-head checkpoints, and public dashboard requests from the Desktop Network Explorer. Desktop object lookups send the entered CID. The local CipherChain view reads verified ledger metadata from the CLI. `ciphervault mcp` exposes seven tools, defaults `run` to `--no-net` where supported, and never forwards an agent-supplied `proxy_upstream`. Hook-based guards cover only tool calls that pass through the agent host's hooks.

**Verification status.** Windows is the verified platform. The Linux and macOS code paths for `--no-net`, key custody and smartcards are implemented but have not yet been run on real hosts, and hosted CI is currently paused; see [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md). The plugin and these surfaces have had internal review only.

## Chunk versions and deployment gate

The default writer is **chunk protocol v2**. Set `CIPHERVAULT_CHUNK_V2_WRITE=0` to force legacy v1 captures. Unset or `1` selects protocol v2; empty, other or non-Unicode values fail capture before file processing. Library callers can pass `ChunkWriteVersion` explicitly to `create_snapshot_with_write_version` or `create_snapshot_with_signer_and_write_version`, avoiding process environment changes. Readers accept v1 and v2 independently of this gate and reject unknown chunk versions. Recovery records, certificates and encrypted manifests retain protocol version 1.

V1 preserves historical IDs, KDFs and ciphertext addresses. Its public complete-file identifier permits an operator to confirm a candidate file using public vault/epoch fields. V1 also binds chunk encryption to the whole file version, preventing encrypted reuse across edits. These limitations apply to v1 objects (written only under the explicit opt-out since v2 became the default) and to existing remote history; enabling v2 does not rewrite old objects.

Chunk protocol v2 (the default writer) uses HKDF-SHA256 for keyed opaque file/chunk identifiers and separately derived chunk keys/nonces, with explicit version, domain, vault, epoch and identifier bindings. Unchanged padded chunk content has the same ciphertext CID within one vault and epoch, including chunks shifted by an insertion or repeated in one file. Cross-vault and cross-epoch reuse is deliberately excluded. Content-defined boundaries can change around an edit; no fixed deduplication percentage is promised. Small files receive a 4 KiB padding floor. The encrypted manifest authenticates file order, raw/padded lengths and the whole-file digest.

Operators without epoch keys cannot compute v2 opaque IDs from public candidate hashes. They still observe chunk equality within an epoch, ciphertext lengths, object counts, vault/epoch identifiers, traffic and access patterns. Compromised keys or an encryption oracle can restore candidate-confirmation ability. Deterministic encryption is therefore not a claim of semantic security without equality leakage. Exact derivations and compatibility boundaries are in [CHUNK_PROTOCOL_V2.md](../crates/snapshot/CHUNK_PROTOCOL_V2.md).

## Capture and restore

Capture rejects traversal, linked/reparse-point paths, nonregular files and files above 256 MiB before unbounded allocation. It bounds reads, checks opened-handle and pathname metadata before/after, and hashes the bytes actually captured. This detects ordinary concurrent edits; metadata checks are not an OS transaction or a defense against a privileged attacker deliberately restoring metadata and racing ancestor replacement.

Restore decrypts and verifies every file before publication, preflights destinations, and stages new files plus prior-file backups in a private `.ciphervault-restore` directory. A durable journal precedes publication. A per-target lock serializes cooperating restores; each file replacement is atomic. Failure rolls back prior publications. A subsequent restore or library `recover_interrupted_restore` rolls back an uncommitted journal, or cleans up a committed one. If another writer changes a destination, rollback stops and retains the journal rather than overwrite that edit; reconcile it before retrying. Empty created directories may remain after rollback.

This provides recovery from interrupted publication, **not simultaneous atomic visibility of an entire directory tree**. Noncooperating readers can observe intermediate files. Restore uses merge semantics: unrelated destination files remain, and historical deletion tombstones do not delete unrelated current files. Published plaintext and backups receive restrictive file permissions (Unix `0600`; Windows protected owner DACL); stage directories are private. Plaintext is intentionally present on disk during restore.

`ciphervault restore --snapshot <id> --to <directory> --dry-run` verifies snapshot data and previews create/replace/unchanged actions without creating the target, lock, journal or plaintext files. Restore, diff and legacy snapshot `run` verify recorded signing authority and load each snapshot's recorded epoch, preserving access to historical data after rekeying.

## Watcher

Native notifications feed a bounded 128-event queue and a one-job capture queue. Bursts coalesce; overflow requests a rescan. A three-second fallback scan detects missed native events. The hash baseline comes from the committed manifest and advances using captured bytes only after the local head is saved. Detection alone never acknowledges bytes; a failed capture stays dirty for later retry. Dry-run acknowledges only its in-memory inspection baseline and writes no snapshot/counter/activity state.

Hashing, capture and replication run in a dedicated worker. Upload cancellation keeps a locally committed pending upload durable; shutdown can cancel a stalled async request. Synchronous disk operations can still delay shutdown on a slow filesystem. Upload retries use each snapshot's retained signed head and original immutable recovery inventory, including the exact sealed envelope bytes. A local commit is not a remote durability guarantee; inspect replication status and rehearse recovery. Dry-run inspection persists nothing to disk; it advances only the watcher instance's in-memory baseline, and a dry-run instance never performs real captures (`dry_run` is fixed at construction).

## Local keys and recovery authority

Windows local device/epoch keys use user-bound DPAPI. On other platforms, the same authenticated envelope is keyed in this order: an explicit `CIPHERVAULT_MASTER_KEY` or `CIPHERVAULT_KEYSTORE_PATH` override; otherwise a key held in the OS credential store (macOS Keychain through `/usr/bin/security`, Linux Secret Service through `secret-tool`); otherwise an already-provisioned private 32-byte file (default `$HOME/.config/ciphervault/keystore.key`). A fresh install provisions a credential-store key when it can. With no usable credential store the CLI falls back to the file keystore unless `CIPHERVAULT_REQUIRE_OS_KEYRING=1` is set, in which case it fails instead. File provisioning publishes a fully written key exclusively; concurrent creators converge on one key, and malformed, unreadable or existing files are never replaced. The credential-store paths are implemented but have not yet been exercised on real macOS or Linux hosts, so confirm which backend is active (`ciphervault doctor`) and protect and back up the key file separately from the vault. The file keystore is not TPM binding.

Recovery kits validate their checksum and derived public descriptors. Guardian reconstruction validates bounds, share descriptors and reconstructed authority, rejecting inconsistent combinations. Recovery authenticates device certificates against the offline recovery root and selects a unique maximal head in the certified snapshot DAG. Counters order one device; they are not a global multi-device clock. Concurrent incomparable certified heads require explicit fork resolution.

A push that reports `RemoteDurable` prints the signed snapshot record CID as its **Recovery checkpoint**. Save it independently of the operators. `recover` and `recovery test` accept it as `--expect-record-cid <CID>` and compare it with the authenticated head before downloading the snapshot or writing to the destination. The selected backup must match exactly, including when the fleet advertises a newer head. The signed record and restored content are then authenticated as usual. This verifies the backup you saved a checkpoint for. If you omit the checkpoint, discovery alone cannot detect a rollback when every available operator withholds newer history.

Software and hardware capture prevalidate certified signing authority before advancing local state. Hardware recovery inventories use the same certified token key to sign their epoch envelopes. Simulator regressions verify protocol composition; they do not establish physical token availability or touch behavior on every platform. See [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md).

## Operator authentication and pins

Operators default to strict authentication and require enrollment. Strict startup requires a nonempty `CIPHERVAULT_OPERATOR_SERVICE_TOKEN`. Administrative enrollment is `POST /v1/identities` with `X-CipherVault-Service-Token`; its body includes `vault_id_hex`, `public_key_hex`, permissions, and optional paired account/device binding. Obtain signing keys through an independent trusted channel, then configure the client with `.ciphervault/operator_pins.json` (endpoint-to-64-hex-key JSON map) or `CIPHERVAULT_OPERATOR_PINS=endpoint=64hex,endpoint=64hex`.

If pins are configured, missing/malformed entries and key mismatches fail closed. Clean-machine recovery verifies configured pins before using an operator for discovery or object downloads. Bring the independently obtained pins to the new machine through `CIPHERVAULT_OPERATOR_PINS`. An operator's self-signed identity response alone is not independent authentication when no pin exists. Deploy with complete pins and protected transport. The shared client sends the privileged service token only to exact endpoints listed in `CIPHERVAULT_OPERATOR_SERVICE_TOKEN_ENDPOINTS`; ordinary snapshot sessions should not receive fleet administration credentials. Compatibility flags `CIPHERVAULT_OPERATOR_STRICT_AUTH=false` and `CIPHERVAULT_OPERATOR_REQUIRE_ENROLLMENT=false` explicitly enable legacy behavior and should be confined to isolated migration/tests.

Quorum counts distinct verified signing keys. Verification proves current possession of stored ciphertext, not future availability, economic independence or ownership across operators. Keep off-network recovery material, multiple failure domains and restore drills.

`ciphervault audit --recovery-drill --operator-pin <endpoint>=<64hex>` additionally fetches the current certified head's record, manifest, unique chunks and bootstrap objects from authenticated pinned operators, checks CID/discovery/authority/closure bindings, and decrypts all files in zeroizing memory using the locally retained historical epoch key. It prints verified file/byte/object counts, writes no plaintext and opens the vault read-only. Complete configured pins can replace repeated `--operator-pin` arguments. Missing pins, corrupt/unavailable objects, missing discovery and failed plaintext integrity abort the drill; local cached ciphertext is never a fallback. The drill limits padded plaintext to 1 GiB and encrypted manifest to 16 MiB. It checks reconstruction of the locally expected head; it does not establish quorum, remote freshness or clean-machine recovery without local keys. Ordinary `audit` checks ciphertext availability only; `recover` with offline material remains the clean-machine exercise.

## Account second-factor policy

[Enforced MFA](ENFORCED_MFA.md) adds an owner-controlled durable policy, fresh
device/passkey plus session-bound one-time TOTP proof, factor/source revalidation
for scoped credentials, and explicit recovery. Existing accounts remain optional
until enrolled and enabled; upgrades do not silently change their policy.
Handoffs lose factor proof. The recovery-code sheet remains full-account recovery
authority, not independent multi-party approval. The dated deployment ledger
describes production before these working changes.

## Scope-token DPoP binding

Scope tokens support two confirmation-key suites. `bind_pubkey_ed25519_hex` keeps the original
32-byte Ed25519 binding; `bind_pubkey_hybrid_hex` binds a CVSP Ed25519+ML-DSA-65 key and sets
`cnf_suite = "pq-hybrid"`. Tokens minted before the suite claim keep verifying as Ed25519. A
hybrid-bound token rejects an Ed25519-only proof and an Ed25519-bound token rejects a hybrid
proof; unknown suites fail closed. The hybrid proof header carries the full CVSG signature
(about 4.5 KB base64url), so deployments with small HTTP header limits must account for it.

## Operator-issued receipts

Voucher, lease and Proof-of-Storage receipts carry algorithm-tagged signatures. Legacy records
with bare 64-byte Ed25519 hex (or a `cv1:` prefix) keep verifying with the 32-byte operator key.
`cvpq1:` records carry a CVSG Ed25519+ML-DSA-65 signature and verify only against a CVSP key;
mixing a tag with the wrong key suite fails closed.

**Operator cutover (Phase 4, implemented):** the operator now issues hybrid receipts by
default. `/v1/info` advertises `operator_hybrid_signing_pk_hex` with an Ed25519 signature
under domain `operator_hybrid_key`, and the voucher ledger accepts either the legacy
Ed25519 issuer or the CVSP issuer so outstanding Ed25519 vouchers drain without a flag day.
The ML-DSA seed is independent (`operator_mldsa.seed`), never derived from the Ed25519 key.
Bare-Ed25519 producers (`WriteVoucher::issue`, `LeaseReceipt::sign`, `ProofOfStorageReceipt::sign`)
remain for older clients and tests.

## Scoped execution

Scoped `run` resolves project/environment grants using the account endpoint and scope token. It lists metadata, then obtains requested values in one authorized batch at `POST /v1/projects/{project}/environments/{environment}/materialize`. It supports at most 100 requested secrets and 128 KiB total values. Missing/duplicate/unexpected names, full possibly partial metadata pages and revision mismatches abort before starting the child. `--revision <64hex>` pins the expected batch revision. `--dry-run` obtains metadata only; no values are materialized. Legacy snapshot execution remains available with `--legacy`.

CipherVault avoids writing injected values to plaintext files. Child processes, inherited environment, OS process inspection, swap and crash dumps remain separate exposure paths. `--no-inherit` reduces inherited variables; it is not a process sandbox. `--allow-keys` and `--no-net` narrow what the child receives and can reach; see [Agent-safety surfaces](#agent-safety-surfaces-v1032-to-v1035).

## Open assurance and deployment work

Independent review of the v2 deterministic construction, legacy custom Blake2b KDF, sealed envelopes, hardware signing and recovery rollback/fork rules remains required. Test results and standard primitives are not a formal proof. Portable credential-service integration, physical hardware platform validation, independent freshness/checkpoint expectations, deployment-specific TLS/pin ceremonies and production load/recovery evidence must be completed for the intended deployment. Chunk v2 is the default writer while that review remains open; v1 objects and history written before the default changed keep their privacy limitation, and `CIPHERVAULT_CHUNK_V2_WRITE=0` still writes v1. External review of the agent-safety surfaces and the Hermes plugin is also outstanding.

## Deployment and capacity additions

See [account backup and recovery](ACCOUNT_BACKUP_AND_RECOVERY.md) for protected consistent backups and isolated restore verification. The GCP bootstrap accepts validated versioned local KEK keyrings while retaining legacy hex support. Keep historical key material separately.

Private dashboard telemetry shares bounded samplers per immutable vault/operator context, retains only the latest sample, closes after authorization loss and reports durable pending uploads. Hardware presence is not verified slot readiness. [HTTP response limits](../crates/storage/HTTP_RESPONSE_LIMITS.md) bound actual streamed objects/errors and discovery pages; aggregate capture memory and production capacity still require separate measurement.

HeadRecord v2 records the signing authority generation, and recovery matches a head only to a certificate of that generation. Heads written as HeadRecord v1 do not encode it. For those, same-key recertification across generations can make an older head select the newest certificate and fail the later snapshot-generation check. This fails closed; general same-key renewal recovery needs a reviewed protocol/migration decision. Use independently verified recovery drills and preserve prior certificates and keys.
