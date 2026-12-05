# ADR-022: v4 hubs commit only certificates signed by every member

- **Status:** Proposed
- **Date:** 2026-12-05
- **Supersedes:** none
- **Builds on:** ADR-013 (chain liveness), the Phase 2 sync hub
  (`crates/chain/src/sync.rs`)
- **Related:** ADR-021 (the same defect in v5, in the open PQ stack; ADR
  numbers 018 to 021 are taken by that stack)

## Context

### The defect

A v1-v4 block hash covers its certificate: `BlockHeader::block_hash`
hashes every signature, and from v4 each signer's observed time too.
`ChainSyncHub::attempt_commit` commits at the **first** quorum a hub
collects.

When a set has more members than its quorum, hubs that hear the same votes
in different orders therefore commit different blocks at one height.

A throwaway probe on 2026-12-05 used 4 validators, quorum 3, and every vote
at ts 2000:

| Hub | Heard | Committed hash |
|---|---|---|
| 0 | votes 1, 2 | `7361d102…` |
| 1 | votes 3, 2 | `8cca6691…` |

Each replica then rejects the other's next block, because its
`prev_block_hash` does not match. In v4, where the time is the median of
the certificate's observed times, the two blocks can also differ in time.

### The certificate is not unique

This is not only about vote order. Votes are gossiped, so anyone who holds
them can assemble any quorum subset. Each subset is a valid certificate
with its own hash:

- `verify_header_signatures` accepts it;
- so do `SovereignLedger::commit_block`, catch-up and the light client.

### Exposure today

The live fleet has 3 members, and its quorum is 3. Sets of 3 or fewer need
every member for a quorum, so their certificates already hold every
member's signature, and the defect cannot occur.

No released code casts a v4 vote. The CLI only publishes proposals; it
commits locally only on a solo chain. Operators do not vote. So the
defect is latent. It becomes real once:

- a v4 set has 4 or more members, and
- someone circulates votes: a member signing by hand, or any future voter.

### Why the v5 fix does not carry over

ADR-021 fixed v5 by making every signature sign the block time. That works
only because the v5 hash leaves the certificate out (ADR-017). The v4 hash
covers the certificate, so pinning the time alone still leaves one hash
per subset.

## Decision

### 1. Hubs commit only when every member has signed

A v4 `ChainSyncHub` commits or adopts a block above genesis only when every
member of the set that certifies it has signed. Any smaller quorum is
ignored by the hub, even though it is valid evidence. This applies to:

- **assembly** (`attempt_commit`): the hub waits for every member's vote;
- **certified blocks from gossip** (`ingest_certified`): these are refused,
  with the reason naming "every member";
- **a fresh node adopting a tip** (`adopt_tip`): refused with
  `InsufficientQuorum { required: members, actual }`;
- **history a peer serves beyond this replica's tip** (`backfill`): refused
  the same way.

History up to the replica's own tip keeps the old rule. It is pinned by
the hash link, so replicas cannot disagree about it.

Each honest member signs a proposal once, and the hub keeps the first vote
it gets from each member. Every honest hub therefore assembles the same
certificate: all members, in validator order. All hubs commit the same
hash and the same median time.

`VoteCollected.required` now reports the member count, which is what the
hub waits for.

### 2. Nothing else changes

- **Format and hashing:** the block format, the signed bytes and the hash
  are unchanged, and `PROTOCOL_VERSION` stays 4.
- **Validity rules:** `verify_header_signatures`, the ledger, the light
  client and `verify-anchor` still accept any quorum.
- **Stored chains:** they all still open, including a 4-member genesis
  assembled from 3 signatures.
- **Genesis:** height 0 is exempt. The genesis ceremony has a single
  assembler, and members confirm the genesis hash out of band.
- **Sets of 3 or fewer members:** the hub's behaviour is identical to
  before.

## Consequences

- **Safety:** with honest members, v4 hubs agree on one block per height,
  whatever order votes arrive in.
- **Liveness, sets of 4 or more:** the hub needs every member, so one
  member down stalls the chain until it returns. This is the price of
  keeping the v4 format. Sets that need to tolerate a faulty member should
  use v5 (ADR-016, ADR-017, ADR-021), whose hash does not depend on which
  quorum signed.
- **Compatibility:** there is no migration, and nothing changes for the
  live 3-member fleet.

## Rejected alternatives

1. **A new v4 block version whose hash leaves the certificate out.** This
   changes the format and needs an activation boundary. It would rebuild
   for Ed25519 what v5 already provides with hybrid keys. v5 is the
   successor; spend the effort there.
2. **Make every-member certificates the validity rule** (in
   `verify_header_signatures`). The ledger, the light client and catch-up
   would agree with the hubs. But stored chains could stop opening, for
   example a 4-member genesis assembled from 3 signatures. The genesis
   ceremony assembles a quorum, so such chains can exist.
3. **Cap v4 sets at 3 members.** This gives the same safety as the
   decision, but makes 4-member v4 sets unusable instead of merely
   unforgiving of a downed member.
4. **Choose the certificate deterministically from the votes a hub holds**
   (for example, the quorum of lowest validator IDs). The choice depends on
   which votes each hub has heard. A hub that has not heard the lowest IDs
   picks another subset, so this does not converge.
5. **Prefer certificate variants with the same content.** This means
   treating blocks that differ only in their certificate as one, and
   reorganising to whichever the next block links to. That is complex, a
   light client still sees two hashes, and in v4 the variants can carry
   different times.
6. **Pin each vote's time to the block time (ADR-021) for v4.** This removes
   the variation in time, but not the variation in hash.

## Residual risks

- **A member that signs twice breaks it.** A member can sign the same
  proposal twice, either with different observed times or with a second
  valid Ed25519 signature (signing need not be deterministic). Two hubs
  can then keep different signatures from it and commit different hashes.
  v4 hash uniqueness therefore tolerates **no** faulty member, at any set
  size. For sets of 3 or fewer this was already true, since their quorum
  is every member. Only v5 removes this risk.
- **Consumers outside the hubs still accept any quorum.** The ledger,
  light clients and `verify-anchor` do, so a holder of the votes can show
  a light client a valid variant of a block. In v4 the variant's time can
  differ from the hubs' block, within the range of the honest samples.
- **A 4-member genesis assembled from 3 signatures can still be
  ambiguous.** Members must compare the genesis hash out of band, as
  `genesis assemble` already tells them to.
- **Liveness:** v4 sets of 4 or more have no tolerance for a downed
  member, as described above.
- **No multi-host evidence:** this is tested in-process only, and CI is
  down. No production code casts v4 votes, so the new path has never run
  outside tests.

## Code map

| File | Change |
|---|---|
| `crates/chain/src/sync.rs` | `require_every_member`; `attempt_commit`, `ingest_certified`, `adopt_tip` and `backfill` use it; the collector's `required` is the member count |

## Test plan

All in `crates/chain/src/sync.rs`. With 4 members and quorum 3:

- hubs that hear votes in four different orders, at different observed
  times, each commit only after the last vote, and all commit one hash and
  one time;
- a certified block missing a member is refused, and the full one commits;
- a tip above genesis is adopted only with every member's signature;
- backfill refuses a new block that is missing a member.

The existing 3-member hub, catch-up and backfill tests run unchanged.

One existing test changes its setup:
`test_backfill_rejects_history_deriving_another_validator_set` (review
CC-05).

- **Why:** it adopted a 4-member tip that carries 3 signatures, which
  `adopt_tip` now refuses. Its history must keep 3 signatures, so that the
  narrowed 3-member genesis set can verify it.
- **The change:** it now opens the replica the way a node that adopted that
  tip before this rule would hold it.
- **What it still checks:** CC-05 still holds, and history up to the
  replica's own tip keeps the old rule.

## Rollback

Revert the commit. Blocks committed under this rule carry every member's
signature, so they also satisfy the quorum rule. No data needs migrating.
