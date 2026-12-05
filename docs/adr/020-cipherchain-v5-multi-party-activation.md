# ADR-020: CipherChain v5 multi-party activation ceremony

- **Status:** Proposed
- **Date:** 2026-12-04
- **Supersedes:** none
- **Builds on:** ADR-016 (v5 block and activation), ADR-018 (operators as v5
  validators, vote lock)
- **Related:** ADR-019 (v5 producer), PQ-CHAIN-06 in
  `PQ_REMEDIATION_IMPLEMENTATION_PLAN_2026-12-04.md`

## Context

A v5 chain on top of a v4 chain starts with an activation block (ADR-016).
The activation block:

- links to the v4 tip by hash and height;
- keeps the v4 state root;
- commits to the imported v4 nonce table;
- is signed by a quorum of the new CVSP set.

Until now there were two ways to make one:

- `chain activate-pq`, which makes the CLI's own device key the whole v5 set;
- `SovereignLedgerV5::create_activation`, which needs every signer's secret
  key in one process.

A fleet's v5 keys live on separate operators (ADR-018). None of them
should leave its host. ADR-018 also had no command to export an operator's v5
public key for the set.

This is slice C of PQ-CHAIN-06: the ceremony and the key export. The
rotation CLI is slice D.

## Decision

### 1. The proposal file

`ActivationProposalV5` is a JSON file with these fields:

- the chain id;
- the new set as hex CVSP keys, in canonical order;
- the v4 parent height, hash and state root;
- the nonce root;
- the unsigned activation header.

The hex fields repeat the header so people can review them. No party trusts
them.

`ciphervault chain activate-propose` builds the proposal from the
proposer's own v4 chain. It takes:

- `--v4-chain-dir`;
- `--validator-key-file`, repeatable;
- `--timestamp`;
- `--proposer`, optional. It defaults to the first member in canonical
  order, and the proposer must sign.

It prints the set hash, the parent and the unsigned activation hash. The
activation hash is the value every member confirms out of band before
signing (§4).

The v5 chain keeps the v4 chain id.

### 2. Checking means rebuilding

Each signer and the assembler opens its own copy of the v4 chain and checks
every block. From that copy it reads the base:

- the tip's height, hash and timestamp;
- the state root and commitment leaves;
- the raw commitment keys;
- the nonce table.

It then rebuilds the proposal from the base with the proposal's set,
proposer and timestamp, and refuses any difference. The error names each
field that differs. A proposal that carries signatures is also refused.

A party never signs or assembles an activation for a tip it does not hold
itself. A forged parent, state root or nonce root therefore fails at every
honest party.

### 3. Operator key export

```text
ciphervault-operator --data-dir <dir> chain-v5-key > op.v5.key
```

The command prints the operator's CVSP public key as hex on stdout and the
validator id on stderr. It creates `validator_v5.seed` on first use, as the
daemon does at start, so the exported key is the key the daemon signs
with. A seed of the wrong length is an error and is never replaced.

### 4. Operator signing

```text
ciphervault-operator --data-dir <dir> sign-chain-activation-v5 <proposal> --activation-hash <agreed> --out <sig>
```

The operator refuses before anything is written unless all of these hold:

1. The proposal is for the operator's chain id.
2. `chain/` holds no v5 chain.
3. `chain/` holds a complete v4 replica that verifies. A replica adopted
   from a certified tip without its history is refused.
4. The proposal is the activation of that replica's tip (§2).
5. The unsigned activation hash equals `--activation-hash`, the hash the
   members confirmed out of band. That hash commits to the set, the parent,
   the imported state, the proposer and the timestamp. Two things depend
   on this check:
   - A coordinator cannot slip in a different set that also names this
     operator.
   - A coordinator cannot hand out variants. A v5 signature covers the
     header *without* its timestamp, plus the signer's observed time
     (ADR-017). Signatures on two proposals that differ only in timestamp
     therefore combine, and the median rule picks the block: one quorum
     mixes them into either variant. Checking the set alone would let
     honest members, each signing once, certify two activations at one
     height. A test showed the mix certifying. ADR-021 closes this in the
     verifier (every v5 signature must be at the block time, so signatures
     on two time variants no longer combine); this check stays as defense
     in depth.
6. The timestamp is at most `MAX_PROPOSAL_CLOCK_SKEW_MS` (60 s) ahead of the
   operator's clock.
7. The operator already has a v5 key, and that key is a member. Signing
   never creates a key.

The operator then writes the v5 vote lock (ADR-018) for
`{activation height, activation hash}` and signs the header at its own
timestamp. It signs at most one activation block per height. It never signs
one at a height it has already voted at. Signing the same activation again
is allowed, for example after losing the file.

The lock is the daemon's lock, through the same lock file, so a running
daemon and the ceremony cannot both pass. The signature file is public.

### 5. Assembly

```text
ciphervault chain activate-assemble <proposal> <sig>... --v4-chain-dir <v4> --chain-dir <new>
```

Assembly works as follows:

1. It re-checks the proposal against the assembler's own v4 chain.
2. It refuses a directory that already holds blocks.
3. It sorts the signatures.
4. It requires a quorum, `floor(2N/3)+1`, that includes the proposer. Each
   signature is verified on both halves and must be from a distinct member.
   Each signer's observed time is the header time, as ADR-021 requires.

The result is the same block that `create_activation` makes for the same
inputs; a test checks that the block hashes match. Anyone who holds the v4
chain and the files can assemble it.

### 6. Cutover

An operator keeps exactly one chain in `<data-dir>/chain`, either v4 or v5.
After assembly, each operator:

1. stops;
2. moves `chain/` to its pre-activation backup;
3. installs the assembled directory as `chain/`, or pins
   `genesis_validators_v5.json` in an empty `chain/` and bootstraps from a
   peer (CHAIN-05);
4. removes its v4 validator configuration;
5. starts.

This step is operational. No code performs it.

### What does not change

- The activation header is the ADR-016 activation header.
- There is no new consensus rule, block field or gossip message.
- `PROTOCOL_VERSION` stays 4.

This ADR adds a procedure, a file format and two operator subcommands.

## Rejected alternatives

- **Trust the proposal's parent fields.** One edited file would let a
  member sign a fork of a tip it never saw.
- **Collect the secret keys on one host and use `create_activation`.**
  This defeats the separate keys of ADR-018.
- **Sign outside the vote lock.** An operator could sign two activations at
  one height, and two quorums could then assemble two v5 chains.
- **Membership alone as the signing condition.** A coordinator could build
  a consistent proposal for any set that includes the operator. The lock
  would then keep the operator from signing the real one.
- **An agreed set hash instead of the activation hash.** This is not enough,
  because time variants of the same proposal share signatures (§4, item 5).
- **A v4-quorum handover signature.** It would need a new v4 message or
  block field, which is a v4 format change. See the residual risks below.

## Consequences and residual risks

- **The v4 chain must stop at the parent, and nothing enforces it.** If the
  v4 fleet commits another block before signing ends, honest signers and
  assemblers refuse the stale proposal. If it commits one after assembly,
  v4 and v5 diverge from that tip. Stop v4 production (anchoring and the v4
  producer) before proposing.
- **Authority of the v5 set.** The v4 validators do not sign the handover.
  The set's legitimacy comes from the members agreeing on its hash out of
  band, and from the pinning every operator and client does
  (`genesis_validators_v5.json`). A v5 quorum can activate from any v4 tip it
  holds. The plan's "v4 finality certificate" is met only in the sense that
  the parent is a v4 block certified by a v4 quorum. Each party verifies
  that block from its own replica.
- **Abandoned ceremonies.** Signing locks the activation height. A redo with
  a different timestamp or set at the same height is refused by every
  operator that signed the first one. To recover:
  - re-use the first proposal, which those operators can sign again;
  - or extend v4 by one block, which moves the activation height.

  Deleting the lock file is safe only if no one can assemble the first
  proposal. Anyone holding a quorum of its signatures can.
- **Members are operators.** A CLI device key cannot sign an activation in
  this slice.
- **Lagging or leading replicas refuse.** An operator whose v4 replica is
  behind or ahead of the proposal's parent refuses until it matches. The
  ceremony has no automatic retry.
- **Evidence is in-process.** The tests drive the operator library and the
  CLI functions. The operator subcommands compile, but no test runs the
  binaries. The cutover has not been exercised on a fleet. CI is down.

## Code map

| Area | Change |
|---|---|
| `crates/chain/src/ledger_v5.rs` | `ActivationBaseV5`, `ActivationProposalV5` (`new`, `validator_set`, `check`), `SovereignLedgerV5::assemble_activation`; `create_activation` shares the ledger construction |
| `services/operator/src/chain_activation_v5.rs` | `chain_validator_key_v5`, `sign_chain_activation_v5` |
| `services/operator/src/state/methods_chain.rs` | vote lock as `lock_vote_v5_in(data_dir, ..)`; seed loader shared |
| `services/operator/src/main.rs` | `chain-v5-key`, `sign-chain-activation-v5` subcommands |
| `apps/cli/src/commands/activation_v5.rs` | `chain activate-propose`, `chain activate-assemble` |

## Test plan

1. The base reads the v4 tip, state, raw keys and nonces. The proposal is
   the unsigned activation header, round-trips as JSON and checks.
2. Proposal building refuses:
   - a timestamp at or before the tip;
   - an outside proposer;
   - an empty set;
   - a zero parent hash;
   - commitments that do not give the state root.
3. A check refuses:
   - a v4 chain that moved on;
   - another chain id;
   - an edit to any of 15 header or summary fields;
   - a signed proposal.
4. Assembly from three of four signatures gives the `create_activation`
   block, reloads with the imported nonces and is extended by the new set.
5. Assembly refuses:
   - below quorum;
   - a quorum without the proposer;
   - an outside signer;
   - a signature over another header;
   - a duplicate signer;
   - an occupied directory, leaving the first activation intact.

   Signatures on two time variants certify one of them (the hazard §4 item
   5 closes).
6. Operators:
   - export a stable key, the daemon's key, and refuse a damaged seed;
   - three of four sign, and the offline member's operator assembles and
     loads the v5 replica (`chain_hub_height_v5 == parent + 1`);
   - refuse, with no lock written:
     - a moved tip;
     - an edited field;
     - a foreign chain id;
     - a proposal other than the confirmed one (another set, or the same
       set at another time);
     - a future timestamp;
   - sign once per height;
   - refuse when outside the set, or without a key, creating none;
   - refuse with no chain, a tip-only replica, or an existing v5 chain.
7. CLI:
   - the proposal from key files checks against the v4 chain;
   - bad input writes nothing;
   - assembly from signature files loads;
   - assembly refuses a moved v4 chain, an occupied directory and a wrong
     chain id.

## Rollback

Before cutover, no chain changes. The only state written is each signer's
vote lock at the activation height, which also binds a v5 chain later
built at that height (see Abandoned ceremonies). After cutover, the
rollback is the one in `POST_QUANTUM_ROLLOUT.md`: the v4 history is the
archived backup, and a v5 block that committed is never reinterpreted.
