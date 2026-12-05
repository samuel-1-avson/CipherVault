# ADR-019: CipherChain v5 operator producer and transaction intake

- **Status:** Proposed
- **Date:** 2026-12-04
- **Supersedes:** none
- **Builds on:** ADR-018 (operators as v5 validators, vote lock)
- **Related:** ADR-013 (chain liveness), ADR-017 (v5 transactions and
  certificates), PQ-CHAIN-06 in `PQ_REMEDIATION_IMPLEMENTATION_PLAN_2026-12-04.md`

## Context

ADR-018 lets operator validators vote, but nothing in production proposed a
v5 block to a fleet. In v4 the device that anchors is a validator and
proposes its own block. With operators as v5 validators the device usually
is not in the set, so it cannot propose. It can only sign a transaction.

Letting every operator propose whenever it holds a transaction would make
validators propose at the same height at the same time. Votes are
first-seen and locked (ADR-018), and there is no view change (ADR-013).
Concurrent proposals therefore split the votes and stall the height for
good.

This is slice B of PQ-CHAIN-06: the producer, transaction intake and the v5
publish route. The CLI fleet path and inclusion evidence follow with
PQ-CHAIN-07B; the activation ceremony and key export are slice C, and the
rotation CLI is slice D.

## Decision

### 1. Transaction intake: `POST /v1/chain/v5/tx`

- The body is one `CommitmentTx` signed in the v5 domain (ADR-017).
- It **requires a vault session with write permission**, like
  `POST /v1/log/add`. The client signature only proves who made the
  transaction. Anyone can make a key, so an open route would let anyone
  write commitments to the chain.
- The operator accepts it only while it has a complete v5 replica and its
  consensus key is in the set. Otherwise it would hold a transaction it will
  never propose.
- It checks the v5 signature and the version, refuses a commitment it
  already holds or the chain already anchors, and refuses a nonce at or
  below the client's last committed nonce.
- The pool is memory-only. It holds at most 1,024 transactions, and one
  submitter at most 16; the submitter is the session's device key, or the
  vault when there is none. A restart drops the pool and the client
  resubmits.
- Answers:

  | Status | Meaning |
  |---|---|
  | 202 | queued |
  | 400 | invalid |
  | 401 | no session |
  | 409 | duplicate |
  | 429 | pool or submitter limit |
  | 503 | no replica, or not a validator |

The client posts the transaction to every operator it knows. Any validator
whose slot comes up can include it. There is no transaction gossip, so no
new wire message.

### 2. Proposer slots

Slot `s` for height `h` is `(now - parent_time) / slot_ms`, where
`parent_time` is the parent block's committed time. Its proposer
is `ids[(h + s) mod n]`, in the set's canonical order. Every honest
validator computes the same schedule from the same tip.

A validator proposes only:

- from `guard_ms` to half of its own slot;
- with at least one includable transaction (there are no empty blocks);
- with at least one live peer, unless it is the only validator. A live
  peer is an announced fleet operator whose signed heartbeat arrived within
  the liveness timeout, the same signal repair uses. A gossip connection
  alone does not count;
- when no proposal for the height is pending in its hub;
- when its vote lock holds no entry at this height or above.

Defaults: `slot_ms` 6,000, `guard_ms` 1,000 and a rebroadcast every 2,000
ms. The rebroadcast must come before the next slot's proposer may start.

An offline validator's slot passes with no block, and the next slot's
proposer takes over. This is local policy, not a consensus rule: the hub
still accepts a valid proposal from any member, so the block format, the
validity rules and `PROTOCOL_VERSION` (4) are unchanged.

### 3. Proposing is endorsing

The proposer's signature in the header counts toward the quorum. A
proposal is therefore subject to the same vote lock as a vote (ADR-018):
the lock records `{height, proposal hash}` before the proposal leaves the
operator. The block is signed first, but it is sent only if the lock write
succeeds. A validator that voted at a height never proposes there, also
after a restart.

### 4. Block contents

- Up to 32 transactions, oldest first. A client's nonces must rise within a
  block, so an out-of-order transaction waits, and is dropped once a higher
  nonce commits.
- The timestamp is `max(now, parent_time + 1)`. Since ADR-021 the
  committed time is this timestamp: every endorser signs it, after checking
  it against its own clock.
- If the sealed proposal exceeds the gossip limit less 2 KiB, the producer
  halves the batch. A 32-transaction proposal is about half of the 64 KiB
  limit.
- The proposer applies its own proposal to its hub before gossiping it.

### 5. Re-sending its own messages

Until the height is decided, the operator re-sends its pending proposal
and its vote every `rebroadcast_ms`. Gossipsub gives each publish a new
message id, and receivers treat the repeat as a duplicate. This closes
ADR-018's lost-vote gap and covers a proposal whose first publish reached
nobody. A validator that has not endorsed the pending proposal votes on
the repeat (ADR-018), so a vote that failed on lock I/O or signing is
retried with each copy. A validator that is behind keeps the repeat and
votes once catch-up reaches its parent (ADR-018 §5). If a restart drops
the kept copy, the next re-send restores it.

### 6. `POST /v1/chain/v5/publish`

This is the v5 counterpart of `POST /v1/chain/publish`. It takes a sealed
`ChainSyncEnvelopeV5` and applies the same admission as gossip:
- 400 for a bad seal or a non-member;
- 422 when consensus rejects the message;
- 200 with the outcome otherwise.

On a new or repeated pending proposal the operator votes if it has not
endorsed it yet, through the same `ingest_and_vote_chain_msg_v5` path as
gossip. When a swarm is running it relays the envelope and every vote the
message produced. That includes votes on proposals kept while the
operator was behind, which the message let it replay (ADR-018 §5). Those
votes are locked and signed already, so they go out even when consensus
rejects the message itself. The route is public because envelopes
authenticate themselves, as in v4.

## Rejected alternatives

- **Any validator proposes as soon as it has transactions.** This
  guarantees concurrent proposals and split votes.
- **A strict schedule with no fallback.** One offline validator would stall
  the chain at every height it owns.
- **Transaction gossip.** It needs a new v5 message type, so a wire change,
  and lets any session holder flood every operator through one. Clients
  posting to each operator is enough for now.
- **Public transaction intake with only rate limits.** Anybody could anchor
  arbitrary commitments.
- **Release the lock when a publish fails.** That is safe only if nobody
  saw the proposal, which the producer cannot prove. It re-sends instead.

## Consequences

- **Liveness is better, not solved.** Two proposals at one height still
  happen in these cases, and then the height stalls as before (ADR-013):
  - clocks disagree by more than `guard_ms`;
  - a proposal takes longer than about half a slot to reach the next
    proposer;
  - a Byzantine member proposes out of turn or equivocates.

  The second case is not hypothetical. It reproduced in the fleet test
  during development: a debug build, three swarms on one thread, 400 ms
  slots and a 150 ms rebroadcast. Two operators proposed at height 1 and
  the height stalled. Two costs make delivery slow under load:
  - v5 gossip is validated inline on the swarm event loop;
  - the hub verifies a proposal's signatures before it checks for a
    duplicate, so every re-sent copy costs each receiver two ML-DSA
    verifications.

  The test now uses 2 s slots. The production defaults are 6 s slots with
  a 2 s rebroadcast, in release builds.
- **Latency.** A transaction commits in the first slot whose proposer holds
  it and is online. With the defaults that is up to about 6 s per offline
  validator ahead of it in the rotation, plus the vote round trip.
- **Who can write to the chain.** Any device with a vault session on a
  validator operator. A validator decides what to include in its own
  blocks, so one validator can delay a transaction until another
  validator's slot. It cannot drop it, as long as the client posted it to
  every operator.
- **Lost pool.** A restart drops pending transactions. Nothing tells the
  client except the absence of inclusion. PQ-CHAIN-07B adds the inclusion
  check.
- **Client keys stay classical.** The transaction signature is still
  Ed25519 (PQ-CHAIN-08 is open). The PQ property of v5 is validator
  consensus, not client authenticity.

## Code map

| Area | Change |
|---|---|
| `crates/chain/src/ledger_v5.rs` | `has_commitment` |
| `crates/chain/src/sync_v5.rs` | `ChainSyncHubV5::has_proposal_at` |
| `services/operator/src/chain_producer_v5.rs` | pool, limits, slot schedule, producer task |
| `services/operator/src/state/methods_chain_producer.rs` | intake, producer tick, re-sending |
| `services/operator/src/state/methods_chain.rs` | the vote records itself for re-sending |
| `services/operator/src/chain_v5_api.rs` | `POST /v1/chain/v5/tx`, `POST /v1/chain/v5/publish` |
| `services/operator/src/handlers.rs` | one outcome mapping shared by the v4 and v5 publish routes |
| `services/operator/src/main.rs` | starts the producer with the swarm |

## Test plan

1. A validator proposes only in its own slot window, never with no peer,
   and only once per height. The lock is on disk before the proposal is
   returned. The pending proposal is re-sent after the interval.
2. A validator that voted at a height never proposes there, also after a
   restart.
3. No proposal without transactions. No intake without a replica, or for
   an operator outside the set.
4. Intake refuses:
   - a v4-domain signature;
   - a tampered transaction;
   - a duplicate commitment;
   - a submitter over the limit;
   - an anchored commitment;
   - a spent nonce.
5. A 32-transaction proposal fits the gossip limit. The committed
   transactions leave the pool, and the next height takes the rest.
6. Transaction intake needs a session. The v5 publish route votes on a
   proposal and refuses an outside seal.
7. Three live operators out of four validators commit two heights of
   submitted transactions over gossip, with no device or relay proposing.
   The operators announce each other first, as a fleet does: without a
   verified heartbeat no operator proposes.

## Rollback

The producer acts only for an operator whose key is in a v5 set and only
while transactions are pending. Removing the operator from the set, or
not routing transactions to it, stops it. Blocks it produced are
certified history and stay.
