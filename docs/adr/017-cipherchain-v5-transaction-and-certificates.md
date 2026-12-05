# ADR-017: CipherChain v5 transaction domain and deterministic certificates

- **Status:** Proposed
- **Date:** 2026-12-04
- **Supersedes:** none
- **Amends:** ADR-016 (CipherChain block v5 with hybrid validator keys)
- **Amended by:** ADR-021 (the timestamp rule of §3 below is replaced: every
  v5 signature, the proposer's included, must be at the block time)
- **Related:** ADR-013 (Sovereign Chain consensus), ADR-015 (CV-PQ-1)

## Context

The v5 format and consensus primitives landed, but the audit found four
coupled correctness problems before a multi-validator fleet can use them:

1. **Cross-suite transaction replay.** `CommitmentTx::signing_bytes` binds the
   chain ID and transaction fields but has no suite or block-version
   separator. v5 activation deliberately reuses the v4 chain ID and seeds
   commitments but leaves nonces empty. A historical v4 anchor transaction
   therefore verifies on v5 and passes `check_nonce(0)`. v5-to-v4 replay is
   also possible.
2. **Non-deterministic block identity.** `ChainSyncHubV5::attempt_commit`
   adds the votes it has collected, commits as soon as the signature count
   reaches quorum, and hashes the exact signature vector into the block hash.
   Two honest hubs receiving the same votes in different orders can commit
   different blocks at the same height.
3. **Proposer/median disagreement.** `attempt_commit` replaces the header
   timestamp with the median of all observed times, but
   `verify_proposer_signature` requires the proposer's `observed_ms` to equal
   that finalized median. The ledger and hub do not require a proposer
   signature at all; the light client does. Valid certified blocks can fail
   light-client and anchor verification, and a quorum can finalize a block
   whose named proposer never signed it.
4. **Weak domain binding.** `SovereignLedgerV5::check_block`,
   `replay_history` and `assemble_genesis` do not compare the header chain ID
   with the ledger, and the genesis/replay paths do not enforce the canonical
   empty roots or activation height.

This ADR defines the v5 rules before code changes. v5 is not a production
format yet; any development v5 chain created with the current hash/signature
rules is a disposable test chain.

## Decision

### 1. v5 transaction domain and activation state

Define a distinct v5 transaction signing domain:

```text
TX_SIGNING_DOMAIN_V5 = "CIPHERVAULT_TX_V5:"
```

The v5 signing bytes are:

```text
TX_SIGNING_DOMAIN_V5 || chain_id || 0x00
|| tx_version (u8) || tx fields in the existing order
```

The v4 domain and v4 signing bytes are unchanged. A v5 transaction must not
verify under the v4 domain, and a v4 transaction must not verify under the v5
domain.

Activation imports the v4 state needed to reject replay:

- the cumulative commitment leaves;
- the last committed nonce for every client key in the v4 ledger.

`initial_state_v5.json` carries the nonce table alongside the commitment
leaves and the raw commitment keys. `SovereignLedgerV5::create_activation`
requires both the imported nonce table and the raw commitment set;
`replay_history` reconstructs them, and `commit_block`/`load` use them. The
activation header also commits to a domain-separated `activation_nonce_root`
over the sorted nonce entries, so an activation cannot silently import a
different nonce table. A v5 transaction whose commitment already exists in
the imported history is rejected even if its nonce is otherwise valid.

This is a v5-only rule. v4 nonce state and v4 transaction bytes stay
untouched.

### 2. Canonical block identity and a separate certificate

The canonical v5 block hash MUST NOT include the variable quorum signature
subset. Define:

- `BlockHeaderV5::block_hash()` covers the signed header fields, including
  version, chain ID, height, previous hash, state root, transaction root,
  finalized timestamp, proposer ID, validator-set hash, activation nonce
  root and rotation.
- `BlockCertificateV5` carries the quorum `HybridBlockSignature` vector,
  sorted by validator ID; `verify_certificate` rejects an unsorted vector and
  requires the proposer's endorsement.
- A block is committed with a deterministic header/block hash and a
  certificate proving quorum.

A hub may collect votes in any order. Once a valid quorum certificate exists,
the block hash and header are identical across honest hubs; the certificate
is evidence and may contain a different valid signer subset. A conflicting
certificate for the same height/block hash is a duplicate; a conflicting
block at the same height is a fork rejection.

The certificate is what gossip carries alongside the block. The existing
`hybrid_signatures` field may remain for wire compatibility during the
development cutover, but it MUST NOT be an input to the canonical block hash.
The implementation uses `BlockCertificateV5` as a view over the sorted
`hybrid_signatures` vector; a separate wire field can be added without
changing the block hash. The invariant is what matters.

**Rejected alternative:** waiting for every validator to vote. It makes block
production depend on all validators being online and does not solve the
different-subset problem for a certificate that is assembled later.

**Rejected alternative:** a deterministic first-N-signer subset. It requires
all hubs to learn the same votes in the same order and does not survive
gossip reordering.

### 3. Proposer and timestamp rules

- `header.proposer` MUST be in the active set.
- Every commit, load, certified-block ingest and light-client verification
  MUST require a valid proposer signature over the proposer's own
  `observed_ms`.
- The committed timestamp is the upper median of the verified
  `observed_ms` samples. The proposer's sample need not equal the median.
  **Superseded by ADR-021:** the median let one signature per member
  certify two blocks; every v5 signature must now be at the block time.
- A proposer signature with a missing `observed_ms` is invalid.
- The ledger, hub, light client and anchor-proof verifier must agree on this
  rule. A quorum certificate that excludes the proposer is invalid.

### 4. Chain-ID and genesis binding

`check_block` MUST reject a header whose `chain_id` differs from the ledger
chain ID. `replay_history` and `assemble_genesis` MUST reject a first block
whose chain ID differs from the requested chain.

A v5 genesis/activation record MUST have:

- the expected first height (0 for genesis, the stored activation height for
  an activation chain);
- the expected previous hash (zero for genesis, the v4 parent hash for
  activation);
- the canonical empty transaction root for a transaction-free block;
- the state root matching the imported/genesis commitment set;
- no rotation at the genesis/activation height;
- signatures sorted by validator ID before hashing.

The activation record SHOULD carry or bind a v4 parent finality checkpoint
(quorum certificate or reviewed checkpoint). A v5-only verifier must not need
to trust an operator's out-of-band assertion that a parent hash was valid.
The exact certificate encoding is a follow-up to this ADR, but the activation
must not be accepted solely because a local CLI wrote it.

### 5. Wire and test consequences

- The v5 transaction domain and block-hash change are v5-only; v1-v4 bytes,
  hashes and JSON remain unchanged.
- The certificate must be encoded compactly enough for the gossip cap. That
  work is covered by PQ-CHAIN-04, but the certificate shape must be fixed
- v5 key, signature and envelope-signature byte vectors use the
  `cv5b64:<base64>` JSON encoding (see `V5_B64_PREFIX`). A decoder rejects
  the legacy numeric-array form; a v5 development chain written before this
  encoding must be rebuilt rather than shimmed.
  first.
- Existing v5 unit tests that hardcode signature-inclusive hashes are
  disposable test fixtures; update them, do not add compatibility shims for
  pre-production v5 chains.
- Light-client anchor proofs must verify the certificate and canonical block
  hash separately from the block header/commitment proof.

## Compatibility and rollout

v5 remains opt-in by version. `PROTOCOL_VERSION` stays 4 until the rollout
gates in the remediation plan pass. A node with existing v5 development
blocks must rebuild its test chain; there is no production v5 history to
preserve.

v4 validators reject v5 blocks. v5 validators must reject v4 transactions
under the v5 domain. The activation path is the only bridge, and it imports
state only after verifying the v4 parent.

## Code map

| Area | Change |
|---|---|
| `crates/chain/src/types.rs` | v5 transaction signing bytes/domain; canonical block hash; certificate/header separation |
| `crates/chain/src/ledger_v5.rs` | activation nonce import, duplicate commitment rejection, chain-ID/genesis checks, canonical roots |
| `crates/chain/src/consensus.rs` | proposer verification against own sample; certificate verification; no median equality |
| `crates/chain/src/sync_v5.rs` | deterministic certificate assembly; vote-order tests |
| `crates/chain/src/light_client_v5.rs` | certificate + canonical hash verification |
| `apps/cli/src/commands/chain_init.rs` | activation state import and v5 transaction signing |
| `apps/cli/src/commands/anchor.rs` | v5 transaction domain and certificate usage |
| `services/operator` | v5 publish/ingest paths consume certificates, not signature-dependent block identities |

## Test plan

1. v4 transaction is rejected by v5 verification and vice versa.
2. A v4 anchor commitment cannot be replayed at v5 activation; its nonce is
   already consumed.
3. Two hubs receiving the same votes in different orders commit the same block
   hash.
4. A quorum certificate without the proposer is rejected by ledger, hub and
   light client.
5. A proposer sample that differs from the median still verifies; a missing
   proposer signature fails.
6. v5 anchor proof and rotation verification succeed with a non-median
   proposer sample.
7. A foreign chain ID is rejected by `check_block`, `load` and `assemble_genesis`.
8. A genesis with non-zero previous hash, non-empty transaction root, wrong
   state root or a rotation is rejected.
9. Signature ordering does not change the canonical hash.
10. v1-v4 fixture hashes and JSON remain byte-identical.

## Rollback

Before v5 activation, keep producing v4 and discard the v5 proposal. After a
v5 block commits, rollback requires a new chain genesis; the v5 certificate is
evidence and is never silently reinterpreted as a v4 block. Operators must
back up the chain directory before activation.

## Open questions

1. Exact `BlockCertificateV5` encoding and whether it is a header field, a
   block field, or a separate gossip object.
2. Whether activation finality uses an existing v4 quorum certificate or a
   separately reviewed checkpoint file.
3. Whether a v5 transaction carries an explicit suite byte in addition to the
   domain prefix.
4. Whether the certificate is persisted with every block or only in the
   gossip/evidence store.
