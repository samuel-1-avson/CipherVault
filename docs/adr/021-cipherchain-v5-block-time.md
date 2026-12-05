# ADR-021: CipherChain v5 block time is the proposer's, signed by every endorser

- **Status:** Proposed
- **Date:** 2026-12-05
- **Supersedes:** the v5 time rule of ADR-016 and ADR-017 (median of the
  signers' observed times)
- **Builds on:** ADR-017 (v5 certificates), ADR-018 (operator votes, vote
  lock), ADR-019 (v5 producer, re-sends)
- **Related:** ADR-020 (activation ceremony), PQ-CHAIN-06

## Context

A v5 signature covers the header without its timestamp, plus a time the
signer chooses, `observed_ms` (ADR-017). Until this ADR:

- the committed `timestamp_ms` had to equal the upper median of the
  `observed_ms` values in the certificate;
- `ChainSyncHubV5::attempt_commit` committed at the **first** quorum a hub
  collected, and set the block time to that subset's median;
- the block hash covers the timestamp but not the signatures;
- operators (ADR-018) voted at their own clock.

### The defect

Two hubs that hear votes in different orders commit different blocks at the
same height.

While building ADR-020 a throwaway probe showed it. The setup was 4
validators, quorum 3, and voter clocks of 1002, 1004 and 1006 ms:

| Hub | Heard first | Committed time | Committed hash |
|---|---|---|---|
| 0 | voters 1 and 2 | 1002 | `e28174ca…` |
| 1 | voters 3 and 2 | 1004 | `167b691e…` |

Later votes do not reconcile them, and the next height forks.

The existing tests missed it for two reasons:

- `vote_order_does_not_change_the_committed_hash` gave every voter the same
  time;
- the fleet test ran 3 live validators of 4, so every hub saw the same 3
  votes.

### The deeper problem: one signature per member, two blocks

The divergence is a symptom. Under the median rule, a certificate does not
pin one block.

Suppose each member signs **once**, at 102, 101, 103 and 104 ms. Anyone who
holds those four signatures can build two certificates:

| Certificate | Signatures | Median, so block time |
|---|---|---|
| A | 102, 101, 103 | 102 |
| B | 102, 103, 104 | 103 |

The two blocks have different hashes. Both verify, and so do light-client
proofs against either.

This needs no faulty validator, and no assembler that is a member: votes
are gossiped. The "one vote per height" lock of ADR-018 does not prevent
it. It is a safety failure, not only a liveness one.

The same mechanism let ADR-020's activation signatures on two time variants
combine. ADR-020 worked around it by having members confirm the full
activation hash.

## Decision

### 1. Every v5 signature is at the block time

A v5 signature counts only if its `observed_ms` equals the header's
`timestamp_ms`.

The rule applies wherever v5 signatures are verified:

- certificates (`verify_header_signatures`, `verify_certificate`);
- the proposer's endorsement on a proposal (`verify_proposer_signature`);
- votes the hub collects (`VoteCollectorV5::add_vote`);
- catch-up, bootstrap and activation assembly, all of which verify
  through the first item.

A violation is `ChainError::SignatureNotAtBlockTime`, or a rejected vote.

The block time is therefore the time the proposer stamped. Every endorser
signs that exact time. Any quorum of valid signatures certifies the same
header, and so the same block hash.

The block format, the signed bytes and the wire messages do not change:

- `observed_ms` stays in `HybridBlockSignature` and `VoteMsgV5`; it must now
  equal the header time;
- `PROTOCOL_VERSION` stays 4;
- the v1-v4 rules, including the v4 median, are untouched.

### 2. The hub keeps the proposal's time

`attempt_commit` no longer rewrites `timestamp_ms`. The committed block is
the proposal plus a quorum of signatures, and its hash is the proposal's
hash.

Which quorum a hub happens to assemble changes only the signature list it
stores, which the hash does not cover.

### 3. Voters bound the proposer's time with their own clock

With the median gone, the proposer chooses the time. Each operator checks it
before voting, with the existing 60 s bound
(`MAX_PROPOSAL_CLOCK_SKEW_MS`). An operator refuses to vote, and writes no
vote lock, when:

- **ahead:** `timestamp_ms > now + 60 s`. A later copy of the proposal can
  still get the vote once the operator's clock catches up.
- **late:** `timestamp_ms + 60 s < arrival`, where `arrival` is when this
  copy of the proposal reached the operator. For a proposal kept while the
  replica was behind (ADR-018 §5), `arrival` is when it was kept, not when
  it is replayed.

The ledger has no clock, so the hub cannot apply this check; voters do.

### 4. Late proposals vouched for by f + 1 members

A late refusal alone would let a short outage halt the chain for good:

1. Members that voted for proposal P at height h are locked to P (ADR-018).
2. If too few others saw P on time, none of them may vote for it.
3. No other proposal can reach a quorum at h.

So an operator votes for a late proposal when at least `f + 1` distinct
members other than itself have already endorsed it in its hub, the
proposer included. Here `f = members − quorum`, the number of faulty
members the set tolerates (1 of 4, 2 of 7).

Of `f + 1` endorsers, at least one is honest. That member checked the time
against its own clock when the proposal reached it, which is the bound the
median gave.

ADR-019 re-sends make this converge: the proposer re-sends P, and each voter
re-sends its vote, until the height is decided. A late member that refused
P therefore sees it again once enough votes have reached it.

This follows the timeliness rule of proposer-based timestamps in other BFT
systems: a value is checked for timeliness when first proposed, and one that
enough validators already back is accepted later.

## Consequences

- **Safety.** One signature per member certifies at most one block per
  height. Replicas no longer diverge on time.
- **Time evidence.** A block's time is within 60 s of the clock of at least
  one honest endorser when the proposal reached it. Previously it was the
  median of the certificate's signers. The bound now depends on voters'
  clocks being roughly right, as it did before.
- **Compatibility.** Every v5 block that released code can produce already
  meets the rule:
  - genesis, `create_activation`, `chain activate-pq` and the ADR-020
    ceremony all sign at the header time;
  - only the unreleased ADR-018 operator vote (#118) signed at the
    operator's clock, and it now signs at the header time.

  No stored chain needs migration.
- **ADR-020** keeps the activation-hash confirmation as defense in depth. Its
  time-variant hazard is closed by §1.

## Rejected alternatives

1. **Keep the median, commit only certificates the proposer assembles.** Any
   holder of the votes can still build two valid certificates with
   different medians (see Context). This fixes the hub, not the certificate.
2. **Leave the timestamp out of the block hash.** Replicas would agree on
   the hash but store different times, and a proof could not say which time
   was certified.
3. **Commit only when every member has voted, or a fixed member subset.**
   This halts whenever one member is down. It also leaves the certificate
   ambiguous for anyone holding more votes.
4. **Voter bounds without the f + 1 exception.** One member outage plus one
   late member halts the chain for good under the ADR-018 lock.
5. **Only an upper bound on the time.** A single faulty proposer could
   backdate a block to any time after its parent, for example hours back on
   an idle chain, and honest voters would sign it.

## Residual risks

- **Sets of three or fewer members tolerate no faulty member (f = 0).** The
  proposer's own endorsement is then enough to vouch for a late proposal,
  so a faulty proposer can backdate a block to any time after its parent.
  The BFT bound gives such a set no tolerance either way. Four or more
  members are needed for this protection.
- **A late proposal with fewer than f + 1 backers gets no new votes.** If
  members are locked on it and too few others saw it on time, the height
  stalls until enough re-sent votes arrive. If they never can, the ADR-018
  lock still has no release; that is a pre-existing liveness gap (no view
  change, see ADR-013).
- **Clock trust.** Voters with clocks more than 60 s wrong refuse honest
  proposals, or accept times that are off by as much.
- **Kept proposals and arrival times are in memory.** A restart forgets
  when a kept proposal arrived. A replay after restart is judged by the
  replay time, which can refuse it; the re-sends then decide.
- **No multi-host evidence.** Local tests only; CI is down.
- **v4 is not changed.** The v4 hub also commits the first quorum, and the
  v4 block hash covers the signature list. A v4 set with more members than
  its quorum can therefore diverge in the same way, even with equal times.
  The live fleet has 3 members and quorum 3, so every certificate holds all
  three signatures. A v4 fix needs its own ADR.

## Code map

| File | Change |
|---|---|
| `crates/chain/src/consensus.rs` | signatures must be at the block time; proposer endorsement too |
| `crates/chain/src/sync_v5.rs` | votes at another time are refused; commit keeps the proposal time |
| `crates/chain/src/error.rs` | `SignatureNotAtBlockTime` |
| `crates/chain/src/types.rs` | doc updates for the v5 rule |
| `services/operator/src/state/vote_time_v5.rs` | the voter's time policy (§3, §4) |
| `services/operator/src/state/methods_chain.rs` | votes sign at the header time and pass the policy; arrival times for kept proposals |
| `services/operator/src/state/deferred_v5.rs` | kept proposals record their arrival time |

## Test plan

- **Chain hub:**
  - hubs that hear different quorums commit one block, at the proposal
    time;
  - the probe scenario: votes at other times are refused, and nothing
    commits;
  - a proposer endorsement at another time is refused.
- **Chain header:**
  - a quorum whose median matches but whose signatures straddle the time is
    refused;
  - one signature per member certifies at most one block;
  - a genuine proposer endorsement at another time is refused.
- **Activation:** signatures on a time variant no longer combine.
- **Operator:**
  - the vote is at the proposal's time;
  - proposals ahead or late are refused with no lock;
  - a late proposal gets the vote once f + 1 members endorsed it;
  - kept proposals keep their arrival time;
  - the policy function's bounds, including 3, 4 and 7 members.
- **Fleet (swarm):** the committed block's time is the proposal's time on
  every node.

## Rollback

Revert the commit. Blocks certified under this rule also satisfy the median
rule, because every signature is at the block time and so is the median.
Rollback therefore needs no data migration.
