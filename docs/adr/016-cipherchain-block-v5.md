# ADR-016: CipherChain block v5 with hybrid validator keys

- **Status:** Implemented for v5 format/consensus, a parallel ledger, activation, anchor proofs, gossip envelopes, a v5 sync hub, local operator loading, and the CLI genesis/init/activation surfaces. Multi-party activation is ADR-020 (proposed). The full v4/v5 client explorer remains rollout work.
- **Date:** 2026-12-03
- **Supersedes:** none
- **Amended by:** ADR-017 (certificates outside the block hash), ADR-021 (the
  v5 time rule: every signature is at the block time; the median rule below
  no longer applies to v5)
- **Related:** ADR-013 (Sovereign Chain consensus), ADR-015 (CV-PQ-1)

## Context

CipherChain blocks commit validator signatures as fixed-width Ed25519 values:

- `BlockHeader.proposer: [u8; 32]`
- `next_validators: Option<Vec<[u8; 32]>>`
- `BlockSignature { validator: [u8; 32], signature: [u8; 64], observed_ms }`

Those layouts cannot carry a CVSP Ed25519+ML-DSA-65 key (1,989 bytes) or a
CVSP signature (3,378 bytes). A PQ validator therefore cannot endorse a block
without changing the block format, and a verifier cannot distinguish an
algorithm tag from key material.

Block v4 is the current signed-time format. Blocks v1-v3 must keep verifying
byte-for-byte; they are historical evidence and are never rewritten.

## Decision

Introduce block version 5 with algorithm-tagged validator keys and hybrid
validator signatures. v5 is a **new block format**, not a reinterpretation of
v4 fields. Old blocks keep their existing verifiers.

### Validator identity

A validator is identified by:

```text
validator_id = SHA-256(algorithm_tag || encoded_public_key)
```

For CV-PQ-1 the encoded key is the CVSP key: `CVSP || 0x02 || Ed25519 pk ||
ML-DSA-65 pk` (1,989 bytes). The algorithm tag is a single byte:

- `0x01` — Ed25519 (`32`-byte key); accepted only for legacy set transitions.
- `0x02` — CVSP Ed25519+ML-DSA-65 (`1,989`-byte key).

A v5 validator set is a sorted, deduplicated list of algorithm-tagged keys.
The set hash is `SHA-256("CipherVault-ValidatorSet-v5" || count || keys...)`.

### Header additions

Add to `BlockHeader`, all `#[serde(default, skip_serializing_if = "...")]`
so v1-v4 JSON is unchanged:

```rust
pub validator_set_hash: Option<[u8; 32]>,          // v5: active set commitment
pub next_validator_keys: Option<Vec<ValidatorKey>>, // v5 rotation, effective next height
pub hybrid_signatures: Vec<HybridBlockSignature>,   // v5 endorsements
```

`ValidatorKey` is the algorithm tag plus encoded key bytes. `next_validators`
(the existing 32-byte field) stays `None` in v5; a v5 block must not carry
both rotation encodings.

`HybridBlockSignature`:

```rust
pub validator_id: [u8; 32],  // SHA-256(tag || key)
pub signature: Vec<u8>,      // CVSP signature blob (3,378 bytes)
pub observed_ms: Option<u64>,
```

The full key is **not** repeated in every signature. The active set is taken
from genesis or the previous v5 rotation, and `validator_set_hash` binds the
header to it. Light clients that do not track the set must fetch the genesis
or rotation block; the alternative (2 KiB per signer per block) is rejected
for chain growth.

### Signing payload

`vote_bytes_v5(observed_ms)` commits, in order:

```text
"CIPHERVAULT_BLOCK_V5:" || version(u16 LE) || chain_id || 0x00
|| height(u64 LE) || prev_block_hash || state_root || tx_root
|| timestamp-free proposer id || validator_set_hash
|| rotation tag (0x00/0x01) || next keys (tag || len || key...)
|| "OBSERVED_MS:" || observed_ms(u64 LE)
```

The CVSP key signs this payload with the CVSP domain (the existing
`CipherVault-PQ-Sign-v1` context). Both halves must verify; there is no
Ed25519-only fallback for a v5 signature.

`block_hash()` for v5 hashes the v5 payload, the finalized median timestamp,
and each hybrid signature (id, length-prefixed signature, observed flag/time).
The version byte is inside the payload, so v4 signatures cannot be replayed.

### Quorum and time

- Authorization: each `validator_id` must be in the active set exactly once.
- Quorum: `floor(2N/3) + 1` valid CVSP signatures, same as v4.
- Timestamp: `timestamp_ms` must equal the upper median of verified
  `observed_ms` samples; a v5 signature without `observed_ms` is invalid.
- Proposer: `header.proposer` is the proposer's `validator_id`; the proposer
  must be in the active set and must have signed the block.

### Activation and rotation

- `PROTOCOL_VERSION` becomes `5`; `SIGNED_TIME_VERSION` remains `4`.
- A single-validator chain may create v5 blocks immediately.
- A multi-validator chain keeps its parent version until
  `propose_block_upgrading` is called by a build that verifies v5 **and**
  every active validator has a CVSP key. v4 blocks remain valid until then.
- v5 rotation uses `next_validator_keys`; the current set's quorum certifies
  it. A rotation may add, remove, or change key algorithms, but a v5 set must
  remain non-empty and deduplicated.
- Downgrade rule: once a v5 block is committed, later blocks cannot use a
  lower version.

### Genesis

`ValidatorSet` grows a v5 representation. `create_genesis` and the ceremony
path accept either:

- legacy Ed25519 keys (v4 genesis), or
- CVSP keys (v5 genesis), with `validator_set_hash` populated.

A v5 genesis requires every genesis signer to sign the v5 payload. Mixed
v4/v5 genesis is rejected.

## Compatibility

- v1-v4 blocks, hashes, signatures and JSON serialization are unchanged.
- v5 fields are omitted from pre-v5 JSON; old readers ignore unknown fields.
- Old validators reject v5 blocks (unknown version) and keep following v4
  until the explicit upgrade activation.
- No v4 block can be reinterpreted as v5: the version is in the signed
  payload and in the hash.

## Code map

| Area | Change |
|---|---|
| `crates/chain/src/types.rs` | `ValidatorKey`, `HybridBlockSignature`, v5 header fields, `vote_bytes_v5`, `block_hash` branch |
| `crates/chain/src/consensus.rs` | `ValidatorSetV5`, v5 quorum/median/proposer verification; v4 path untouched |
| `crates/chain/src/ledger.rs` | active-set enum, v5 propose/commit/rotation, genesis paths |
| `crates/chain/src/light_client.rs` | v5 header verification and set tracking |
| `crates/chain/src/sync.rs` | v5 gossip/consensus envelopes and rotation replay |
| `services/operator` | bootstrap/genesis config and swarm signing with CVSP keys |
| `apps/cli` | `chain init --suite pq`, validator key export/pinning |
| `docs/CURRENT_SECURITY_GUARANTEES.md` | state v5 status and activation requirements |

## Test plan

1. v1-v4 fixture blocks verify unchanged (golden hashes/signatures).
2. v5 genesis with 1 and 4 CVSP validators; quorum boundary tests
   (`2N/3 + 1`), duplicate IDs, unknown key, wrong set hash.
3. Hybrid signature tampering: flip each half; v5 rejects, no Ed-only fallback.
4. Timestamp median: missing `observed_ms`, forged samples, out-of-range skew.
5. Rotation: v4 → v5, v5 → v5 add/remove, duplicate key, empty set, rollback
   attempt after v5.
6. Mixed fleet: v4 validators reject v5; v5 validators keep accepting v4 until
   activation; no split-brain at the activation height.
7. Light-client proofs across the v4/v5 boundary; old proof verifiers still
   accept v1-v4 proofs.
8. Persistence/reload of a v5 chain; gossip sync and restart at the boundary.

## Rollback

Before activation, abandon the v5 proposal and keep producing v4. After a v5
block commits, rollback requires a new chain genesis: the v5 quorum
certificate is evidence and is never silently reinterpreted. Operators must
back up the chain directory before enabling v5.

## Open questions

1. Activation mechanism: fixed height vs. `propose_block_upgrading` vote.
2. Whether a v5 set may contain Ed25519-only validators during a transition,
   or must be all-CVSP.
3. Validator key discovery/pinning UX in the CLI and operator bootstrap.
4. Whether `validator_set_hash` should also be included in the v5 genesis
   ceremony transcript.
