# Post-quantum rollout runbook (WP-8)

Status: working runbook for CV-PQ-1 and CipherChain v5. Commands marked
**planned** are not wired into the CLI yet; do not run them as if they exist.

## Compatibility matrix

| Component | v1-v4 chain | v5 chain |
|---|---|---|
| Block format | `BlockHeader` + Ed25519 `BlockSignature` | `BlockHeaderV5` + CVSP `HybridBlockSignature` |
| Validator identity | 32-byte Ed25519 key | `SHA-256(0x02 || CVSP key)` |
| Consensus quorum | floor(2N/3)+1 Ed25519 | floor(2N/3)+1 CVSP |
| Timestamp | v4: median of signed observed samples | v5: every signature at the block time (ADR-021) |
| Rotation | `next_validators` (Ed25519) | `next_validator_keys` (algorithm-tagged) |
| Light client | `SovereignLightClient` | `SovereignLightClientV5` |
| Gossip | `ChainSyncEnvelope` (Ed25519) | `ChainSyncEnvelopeV5` (CVSP) |
| Anchor proof | `AnchorProofResponse` | `AnchorProofResponseV5` |
| Operator receipts | Ed25519 or `cvpq1:` | `cvpq1:` expected |
| Transparency checkpoints | Ed25519 only (legacy) | Ed25519 + ML-DSA-65 |

Old nodes reject v5 blocks as an unknown version. v5 nodes must keep accepting
v1-v4 blocks until the explicit activation boundary.

### Client and operator versions (1.0.39 rollout)

| Combination | Result |
|---|---|
| client ≤1.0.38 × operator 1.0.39 (`legacy` receipts, the 1.0.39 default) | Works: the operator signs legacy Ed25519 receipts and the old client verifies them. **Confirmed in a local 3-operator demo (3/3, exit 0).** |
| client ≤1.0.38 × operator 1.0.39 (`hybrid` receipts) | **Pushes fail**: the operator's lease receipt is `cvpq1:<hex>` and the old client cannot decode it. **Confirmed in the same demo (0/3, exit 1); the v1.0.38 client prints no decode error.** |
| client 1.0.39 (PQ vault) × operator ≤1.0.38 | Expected rejection (inferred, not tested). |
| client 1.0.39 × operator 1.0.39 | Works: the client verifies legacy Ed25519 and hybrid receipts. **Confirmed in the demo in both receipt modes (3/3 each).** |

### Local demonstration (2026-12-05)

A disposable three-operator 1.0.39 cluster (build `79450e9`) was run on
Windows localhost; every operator reported its `receipt_suite` through
`GET /v1/info`, and pushes were read back from all three replicas:

| Client | Operator receipts | Result |
|---|---|---|
| 1.0.39 | `legacy` | 3/3, exit 0, 0.14 s |
| 1.0.38 | `legacy` | 3/3, exit 0, 0.12 s |
| 1.0.39 | `hybrid` | 3/3, exit 0, 0.14 s |
| 1.0.38 | `hybrid` | 0/3, exit 1 (quorum deficit) |

A PQ-suite vault also pushed 3/3 against the `hybrid` operators. The cluster
ran with operator strict auth and enrollment disabled (disposable localhost
only; strict auth forces enrollment on, so both must be off), and no watcher
was started. This confirms the `legacy`/`hybrid` split on Windows; Linux and
macOS operators and the production auth posture remain unverified.

Rollout order:

1. Before upgrading any operator, check every recovery-log locator for a
   `<locator>.pre-compact` or `<locator>.pre-expire` file whose live log is
   missing. 1.0.39 restores one leftover automatically; it fails closed if
   both exist.
2. Upgrade every operator on `legacy` receipts (the 1.0.39 default). This
   also deploys PR #113.
3. Upgrade clients.
4. Flip the operators to `hybrid` (`CIPHERVAULT_RECEIPT_SUITE=hybrid`) and
   restart them one at a time, checking a push after each. Keep `legacy` as
   the rollback.
5. Run `ciphervault migrate pq` last. PR #113 must be on every operator
   before any client migrates.

## Operator runtime

- A v5 operator detects `chain/genesis_validators_v5.json` on boot, opens the
  v5 replica from `chain/blocks`, and serves the `ciphervault/chain/5` topic.
- A new v5 operator needs only the pinned set: place the chain's first-block
  validator set (the genesis or activation set, not the current one) in
  `chain/genesis_validators_v5.json` with an empty `chain/blocks`. On the
  first admitted v5 gossip it fetches the origin from that peer
  (`GetChainOriginV5`), verifies the boundary state and every block against
  the pinned set and the rotations after it, and then catches up over
  `GetChainBlocksV5`. Admission uses the pinned set until then, so at least
  one gossiping validator must still belong to it.
- `chain/` holds either a v4 or a v5 chain, never both. Move the v4 history
  to the pre-activation backup before pinning a v5 set on that operator. A
  bootstrap refuses a `chain/blocks` that already holds blocks, and refuses
  to run while a v4 validator set is installed (the v4 replica backfills
  into the same directory).
- V4 and v5 gossip are separate topics; a v4-only operator ignores v5
  envelopes and keeps producing v4 blocks.
- Every operator has its own v5 consensus key in `validator_v5.seed` in the
  data directory: owner-only, created at first start, never derived from the
  operator identity keys. The startup banner prints its validator id.
  `ciphervault-operator --data-dir <dir> chain-v5-key` prints the public key
  for a set (ADR-020). It creates the seed if the operator never started.
- An operator whose key is pinned in the v5 set is a validator (ADR-018). It
  endorses the first valid proposal its replica accepts at the next height
  and gossips the vote. An operator outside the set relays and never signs.
- The vote lock `chain_vote_lock_v5.json` sits beside the seed, outside
  `chain/`. It is written and synced before every endorsement and refuses a
  second block at a height already voted on. An unreadable lock stops voting
  until an operator repairs it; the next copy of the pending proposal then
  gets the vote.
- The vote lock and the seed each have a `.lock` file beside them. Leave
  them in place; they are empty and only carry an exclusive lock, which
  stops two processes on one data directory from voting twice or creating
  two keys.
- An existing seed is restricted to its owner at every start. On Unix a
  seed that others could read is reset to `0600` with a warning: rotate
  that validator key if anyone else had access.
- The hub refuses a proposal that carries any signature other than its
  proposer's.
- An operator that is behind keeps an admitted proposal it cannot check
  yet, in memory and at most one per proposer. It votes on it once
  catch-up or bootstrap reaches its parent. A restart drops it.
- A validator also proposes (ADR-019). It takes v5-signed transactions on
  `POST /v1/chain/v5/tx` (vault session required, memory-only pool) and
  proposes up to 32 of them in its own time slot: 6 s slots in set order,
  starting at the parent block's time, with a 1 s guard at the start. It
  proposes only with a live peer and when no proposal for the height is
  pending. Its proposal goes through the same vote lock as a vote, so it
  never proposes at a height it voted on. It re-sends its pending proposal
  and vote every 2 s until the height is decided.
- Keep validator clocks within the 1 s guard (NTP). Larger skew lets two
  validators propose at one height, which splits the votes and stalls the
  height (no view change, ADR-013).
- `chain activate-pq` is the local single-validator activation path. It links
  the activation block to the v4 parent and reuses the v4 state root. Never
  run it on a production multi-validator chain.
- A fleet activates v5 through the multi-party ceremony (ADR-020, below).
  An operator signs an activation only against its own complete v4 replica,
  only after confirming the activation hash, and under its v5 vote lock.

## Pre-activation checklist

1. Every active validator has an independent CVSP key and a secure backup.
2. The v5 validator set is agreed out of band; record the set hash.
3. The v4 parent height, block hash and state root are recorded and backed up.
4. The v4 chain directory is copied to offline/immutable storage.
5. All validators run a build that verifies v5 (`cargo test -p
   ciphervault-chain` locally; CI is currently unavailable).
6. The activation timestamp is later than the v4 tip and agreed by quorum.
7. A recovery drill has passed on the v4 chain immediately before activation.
8. A v5 genesis/activation block is produced with no transactions and the
   exact v4 state root.

## Activation procedure

Current libraries and CLI:

```text
SovereignLedgerV5::create_activation(
  chain_id, v5_set, signers, timestamp_ms,
  parent_height, parent_hash, parent_state_root,
  v4.cumulative_commitments().to_vec(), storage_path)
```

Local v5 chain:

```text
ciphervault chain init --suite pq --chain-dir <dir> --chain-id <id> --timestamp <ms>
ciphervault chain key-export --suite pq --out validator.v5.vkey
ciphervault chain activate-pq --v4-chain-dir <v4> --v5-chain-dir <v5> --timestamp <ms>
ciphervault chain-explorer --suite pq --query <height|hash|commitment>
ciphervault anchor-pq
```

Multi-party v5 genesis (a new chain with no v4 history):

```text
ciphervault genesis propose-pq <hex,hex,...> --timestamp <ms> --chain-id <id>
ciphervault genesis sign-pq genesis_proposal_v5.json
ciphervault genesis assemble-pq genesis_proposal_v5.json <sig...> --chain-dir <dir>
```

Multi-party v5 activation of a fleet's v4 chain (ADR-020):

1. Each member exports its key:
   `ciphervault-operator --data-dir <dir> chain-v5-key > <op>.v5.key`.
   Collect the key files.
2. Stop v4 production: no anchoring and no v4 proposals. The ceremony
   cannot stop a v4 chain that keeps going. If it moves, every honest
   signer refuses the proposal; if it moves after assembly, v4 and v5
   fork from the old tip.
3. The coordinator proposes from a complete copy of the v4 chain:

   ```text
   ciphervault chain activate-propose --v4-chain-dir <v4> \
     --validator-key-file <op1>.v5.key --validator-key-file <op2>.v5.key ... \
     --timestamp <ms> [--proposer <validator id>] --out activation_proposal_v5.json
   ```

   It prints the set hash, the parent and the activation hash.
4. Every member confirms the **activation hash** out of band, for example
   by reading it back on a call. Do not settle for the set hash: two
   proposals that differ only in timestamp share signatures.
5. Each member operator signs against its own replica:

   ```text
   ciphervault-operator --data-dir <dir> sign-chain-activation-v5 activation_proposal_v5.json \
     --activation-hash <hash> --out <op>.sig.json
   ```

   It refuses a proposal that does not match its v4 tip, and a timestamp
   more than 60 s ahead of its clock. It writes the v5 vote lock for the
   activation height. A second, different activation at that height is
   then refused. Re-signing the same one is fine.
6. Anyone with a complete v4 copy assembles a quorum of signatures,
   including the proposer's, into an empty directory:

   ```text
   ciphervault chain activate-assemble activation_proposal_v5.json <sig...> \
     --v4-chain-dir <v4> --chain-dir <v5>
   ```

7. Cut over each operator:
   1. stop it;
   2. move `chain/` to the pre-activation backup;
   3. install the assembled directory as `chain/`, or pin
      `genesis_validators_v5.json` in an empty `chain/` and bootstrap from a
      peer;
   4. remove its v4 validator configuration;
   5. start it.

The activation block is the first v5 block. It must link to the v4 parent by
hash and reuse its state root; otherwise abort and restore the v4 backup.

An abandoned ceremony leaves each signer's vote lock at the activation
height. To redo it, re-use the same proposal, or let v4 advance one block
so the height moves. Delete a lock only if no one holds a quorum of
signatures for the first proposal, since anyone holding them can assemble
it.

## Rollback and backup

- **Before activation:** discard the v5 activation proposal and keep producing
  v4 blocks. No on-chain change has occurred.
- **After a v5 block commits:** a rollback is a new chain genesis, not a reorg.
  The v5 certificate is evidence and must never be reinterpreted as v4.
- Restore from the pre-activation v4 backup only if the activation block did
  not commit; if it did, treat the v4 backup as historical evidence.
- Keep validator CVSP keys and the v5 genesis validator-set file with the
  chain backup. Losing either makes the v5 history unverifiable.
- Back up an operator's `validator_v5.seed` with its identity keys. Never
  start two operators from one seed on different data directories, or on
  a data directory shared over a network file system (the advisory lock
  does not cross hosts). Never restore an older `chain_vote_lock_v5.json`
  over a newer one. Each of these lets the key sign two blocks at one
  height.
- Test the restore path on a copy before declaring the backup valid.

## WebAuthn and libp2p Noise risks

- **WebAuthn** cannot be forced to PQ. It remains a hardware-bound,
  user-presence factor. Require user verification for high-risk operations;
  do not claim it resists a future quantum attacker.
- **libp2p Noise** sessions use X25519/Ed25519. They are ephemeral, so the
  exposure is session takeover or retrospective decryption of captured
  traffic, not long-term vault keys. Add a hybrid handshake only if libp2p
  exposes one; otherwise document and monitor.
- Vault records, recovery kits and transparency checkpoints carry the PQ
  assurance; transport and WebAuthn remain classical boundaries.

## Recovery drill

After every migration, operator upgrade, compaction or v5 activation:

1. Save the signed head/checkpoint CID independently of the operators.
2. Run `ciphervault audit --recovery-drill --operator-pin ...` or
   `ciphervault recover` with the offline kit on a clean machine.
3. Verify the restored head, file count, byte count and plaintext integrity.
4. For a v5 chain, verify the activation block's parent hash/state root and
   the full CVSP quorum before trusting any later block.
5. Record the drill result with the chain backup; a drill that only checks
   local ciphertext is not a recovery proof.

## Current limits

- Operator-side expiry receipts and the three-operator drill remain a
  deployment exercise.
- The multi-party activation ceremony (ADR-020) has only in-process
  evidence. The tests drive the operator library and the CLI functions. The
  operator subcommands and the cutover have not run on a fleet.
- The CI runner is unavailable on this repository; local MSVC results are the
  review basis.
