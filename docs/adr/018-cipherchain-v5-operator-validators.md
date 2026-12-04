# ADR-018: Operators as CipherChain v5 validators (consensus key and vote lock)

- **Status:** Proposed
- **Date:** 2026-12-04
- **Supersedes:** none
- **Related:** ADR-013 (chain liveness), ADR-016 (block v5), ADR-017 (v5
  transaction domain and certificates), PQ-CHAIN-06 in
  `PQ_REMEDIATION_IMPLEMENTATION_PLAN_2026-12-04.md`

## Context

A v5 block commits when a quorum certificate (`floor(2N/3)+1` hybrid
endorsements) forms in `ChainSyncHubV5`. Until now nothing in production
produced a v5 vote: `VoteMsgV5` existed only in tests, `anchor-pq` commits a
one-validator chain locally, and operators only relayed and replicated v5
messages. A multi-validator v5 fleet therefore could not make progress.

The v4 chain has the same gap: its validators are device keys
(`chain/device.key` plus `validators.json`), the CLI proposes through
`POST /v1/chain/publish`, and no operator ever votes.

PQ-CHAIN-06 is split into four slices. This ADR covers slice A (voting). The
producer, the multi-party activation ceremony and the rotation CLI are later
slices and get their own review.

## Decision

### 1. Each operator has its own v5 consensus key

- The key lives in `data_dir/validator_v5.seed`: 64 bytes, the Ed25519 seed
  followed by the ML-DSA-65 seed, loaded with
  `HybridConsensusSigner::from_seeds`.
- It is created at first start from the OS RNG, written owner-only (mode
  `0600` on Unix, the operator's secret-file ACL on Windows), fsynced and
  renamed into place. The directory is synced after the rename on Unix; on
  Windows the rename is write-through. A file of the wrong length stops the
  operator at startup instead of silently minting a new key.
- Creation runs under an exclusive lock on `validator_v5.seed.lock`. Two
  processes starting together on an empty data directory therefore get one
  key: the second waits and loads the first one's seed.
- An existing seed is restricted to its owner each time it is loaded. On
  Unix a seed that group or others could read is set to `0600`, with a
  warning to rotate the key; the operator stops if that fails. On Windows
  the owner-only ACL is re-applied, with a warning if that fails.
- It is **not** derived from the operator identity keys (`signing_key`,
  `hybrid_signing_key`). Consensus and identity keys rotate and are revoked
  independently, and a signature in one domain is never usable in the other.
- The validator id is `SHA-256(algorithm || public key)`. The operator prints
  it in its startup banner. The seed is never printed, logged or served.

### 2. When an operator votes

`OperatorState::chain_vote_v5(height, block_hash)` endorses a proposal only
if all of these hold:

1. its validator id is in the v5 set its own replica derived (an operator
   outside the set relays but never signs);
2. its v5 hub is complete (backfilled to genesis or activation);
3. `height` is exactly its tip + 1;
4. the proposal is pending in its hub, i.e. it passed the hub's full
   proposal checks (`check_block`, proposer signature, set membership);
5. it has not already endorsed that proposal (it is not the proposer and
   its vote is not in the collector);
6. the vote lock (below) allows it.

The hub accepts a proposal only if its header carries exactly one
signature, the proposer's. Any other entry would sit unverified until
commit. A forged entry naming a validator would make that validator believe
it had already endorsed, and the hub would skip its real vote while
counting the forged entry. The certificate would then fail at commit, after
honest validators had locked onto it.

The gossip path calls it for an accepted proposal and for a repeated copy of
a proposal that is still pending. A vote that failed the first time, for
example on an unreadable lock, is therefore retried when the proposal
arrives again. Step 5 keeps that to one vote. The vote is applied to the
local hub first, where it may complete the certificate, and is then
published on `ciphervault/chain/5` after the proposal itself is relayed.

### 3. Vote lock: one height, one hash, across restarts

- `data_dir/chain_vote_lock_v5.json` holds `{height, block_hash}`.
- It is written atomically and fsynced **before** the endorsement is signed.
  A crash after the write and before the publish loses at most that one vote;
  on restart the operator may re-sign the same hash, never another.
- It refuses a different hash at the locked height and any height below the
  lock. An unreadable or corrupt lock refuses every vote (fail closed) and
  the operator logs why.
- It lives outside `chain/`, so restoring the chain directory from a backup
  cannot roll it back.
- The read, check and write run under an exclusive lock on
  `chain_vote_lock_v5.json.lock`. Two operator processes on one data
  directory cannot both pass the check for different hashes at one height:
  the second waits, reads the first one's lock and refuses.

### 4. Liveness is unchanged

Voting is first-seen: an operator endorses the first valid proposal it sees
at a height. With no proposer schedule and no view change (ADR-013), two
concurrent proposals can split the votes below quorum and stall that height.
This slice does not fix that; it makes it reachable with operators instead of
only with test code. A lost vote publish is not retried, because the lock is
already written; the height can still certify with the other validators. A
vote that was never produced is retried when the proposal arrives again
(section 2).

### 5. Proposals ahead of the replica

A proposal above tip + 1 cannot be checked yet: its parent, and perhaps the
validator set at its height, are missing. The hub answers `NeedCatchup` and
the swarm fetches the missing blocks from the peer that relayed it. Before
this section, the operator then had nothing to vote on at that height.

- The operator keeps the admitted proposal, unverified and in memory
  (`state/deferred_v5.rs`). It does the same while it has no replica yet
  and bootstraps.
- It replays the kept proposals for tip + 1 after each catch-up window or
  bootstrap it applies, and after every v5 message it ingests. A replay
  runs the hub's full checks against the replica as it is then, and votes
  under section 2. A proposal for a height already decided is dropped
  without signing anything.
- It keeps one entry per proposer: the newest height, and at one height the
  first proposal, as the hub does. The sender must be the proposer, and
  only admitted members get this far. At most 64 entries; a full store gives
  way only to a proposal above its lowest entry. A Byzantine member can
  displace only its own entry.
- A restart drops the kept proposals.

Not covered: the hub rejects votes above tip + 1, so a lagging operator
drops the other validators' votes for the height it later votes on. Its
vote still reaches them and can complete their certificate. Its own
replica commits that height only through a later catch-up. The swarm
answers gossipsub with `Reject` for such a vote. The operator does not
enable gossipsub peer scoring, so `Reject` acts as `Ignore` does: the vote
is dropped and not forwarded, and no peer is scored. If peer scoring is
enabled later, a vote that is only ahead must return `Ignore`, or honest
relays would be penalised.

## Rejected alternatives

- **Derive the consensus key from the operator identity key.** Couples two
  rotation schedules and makes an identity-key compromise a consensus-key
  compromise.
- **Keep device keys as the only validators.** Devices are intermittently
  online, so a device-only set cannot sustain quorum.
- **Lock after signing.** A crash between the signature and the lock write
  would let the restarted operator sign a second hash at the same height.
- **Keep the lock in `chain/`.** Operators back up and restore that
  directory, which would silently erase the lock.

## Consequences

- **Trust model change.** Pinning an operator's v5 key in a genesis,
  activation or rotation set makes that operator a consensus validator. With
  N = 4 and a quorum of 3, one Byzantine validator is tolerated. Two
  colluding validators can stall the chain. If the honest votes split, they
  can also certify two conflicting blocks at one height. Choose the set
  accordingly.
- **Key custody.**
  - Back up `validator_v5.seed` like the operator identity keys.
  - Never run two operators from the same seed on different data
    directories: each has its own lock, so together they can sign two
    hashes at one height (equivocation). Two processes on one data
    directory share the lock file and its advisory lock, so that case is
    serialized. The advisory lock does not work across hosts, so a data
    directory shared over a network file system is not covered.
  - Never restore an older `chain_vote_lock_v5.json` over a newer one. A
    restored lock at a lower height re-opens heights this key already voted
    on.
- **No wire or consensus-rule change.**
  - `VoteMsgV5`, the sealed envelope and the v5 topic already exist (ADR-016,
    ADR-017).
  - v1–v4 bytes and `PROTOCOL_VERSION` (4) are unchanged.
  - Operators that are not in a v5 set behave exactly as before.
- **No equivocation penalty.** The hub records equivocation evidence. Nothing
  acts on it.

## Not in this slice

- A v5 producer and proposer schedule (slice B), including an authenticated
  `POST /v1/chain/v5/publish`.
- The multi-party activation ceremony and the export of operator v5 keys for
  it (slice C).
- The rotation CLI (slice D).
- The PQ-CHAIN-08 decision (hybrid client transactions or a documented
  classical boundary), which the plan requires before CHAIN-06 ships.
- A four-validator devnet on separate hosts. The evidence here is in-process
  only.

## Code map

| Area | Change |
|---|---|
| `crates/chain/src/sync_v5.rs` | `ChainSyncHubV5::proposal(height, hash)`: read a pending proposal; a proposal must carry only the proposer's signature |
| `services/operator/src/state/methods_chain.rs` | consensus-key load or create under a lock file; owner-only restriction on load; `chain_validator_key_v5`; `chain_vote_v5`; `ingest_and_vote_chain_msg_v5`; `replay_deferred_chain_v5`; vote lock under a lock file |
| `services/operator/src/state/deferred_v5.rs` | proposals kept while the replica is behind (section 5) |
| `services/operator/src/swarm/mod.rs` | vote on an accepted or repeated pending proposal, publish after the proposal is relayed; replay kept proposals after each catch-up window or bootstrap |
| `services/operator/src/main.rs` | v5 validator id in the startup banner |

## Test plan

1. Two operators in a four-validator set, one validator offline, a
   non-member relay: device proposals at heights 1 and 2 certify on every
   node with identical tips (`swarm_chain::v5_operators_vote_proposals_into_blocks`).
2. One vote per height; no repeat; no vote for a competing hash at the locked
   height, also after a restart; the locked hash may be re-signed after a
   restart; no vote at a decided height; the next height votes.
3. An operator outside the set never votes and writes no lock; an unknown
   hash is never endorsed.
4. The consensus key is 64 bytes on disk, survives a restart and differs from
   the operator identity key.
5. The hub rejects a proposal that carries a second signature, genuine or
   forged.
6. A vote refused by an unreadable lock is sent when the same proposal
   arrives again after the lock is repaired, and only once.
7. A vote waits while another holder has the vote lock's lock file, and
   writes nothing until it is released.
8. Eight threads creating one seed at once all get the seed on disk. An
   existing seed is restricted on load: the Unix mode test runs only on
   Unix, the Windows ACL test only on Windows.
9. A proposal that arrives ahead of the tip, or before a bootstrap, gets the
   vote once the replica reaches its parent. One for a height that was
   decided otherwise is dropped, and nothing is signed or locked
   (`chain_v5_votes`).
10. A validator one block behind catches up from the relaying peer, replays
    the proposal and votes; height 2 certifies only with that vote
    (`swarm_chain::v5_operator_behind_votes_after_catching_up`).
11. The store keeps only proposals ahead of the tip from their proposer,
    one per proposer at its newest height; it drops decided heights, keeps
    arrival order, and when full gives way only to a higher proposal
    (`state::deferred_v5` unit tests).

## Rollback

The voter acts only when the operator's key is pinned in a v5 set. Unpinning
it (a rotation, or not installing a v5 set) disables it. Deleting
`validator_v5.seed` mints a new key at the next start; the old key stays in
any set that pinned it until a rotation removes it.
