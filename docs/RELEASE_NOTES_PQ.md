# CV-PQ-1 release notes (draft)

CipherVault now has two chain suites:

- **v4**: Ed25519 validator keys and signatures, unchanged wire format and
  block hashes.
- **v5 / CV-PQ-1**: algorithm-tagged validator keys, CVSP (Ed25519 + ML-DSA-65)
  signatures, a distinct v5 header/block type, and a separate gossip topic.

## What is live

- Hybrid DPoP binding, algorithm-tagged voucher/lease/PoS signatures, and the
  operator producer cutover.
- ML-DSA-65 transparency-checkpoint signatures alongside Ed25519, with optional
  witness PQ key pinning (`CIPHERVAULT_WITNESS_TRUSTED_LOGS_PQ`).
- The v5 chain format, consensus rules, activation from a v4 tip, anchor
  proofs, gossip envelopes, a v5 sync hub, local operator loading, and CLI
  `chain init/key-export/activate-pq` plus `chain-explorer --suite pq`.
- A v4/v5 compatibility matrix and rollout runbook.

## What is not live

- Multi-party v5 **activation** ceremony; `chain activate-pq` is the local
  single-validator path.
- Multi-validator v5 anchoring from the CLI. Operators in a v5 set now vote
  (ADR-018) and propose in rotating time slots from a session-gated
  transaction pool, `POST /v1/chain/v5/tx` (ADR-019; both proposed). This
  has been tested in-process only, with no multi-host drill. No CLI command
  submits to that pool or checks inclusion yet (PQ-CHAIN-07B), and there is
  no command to export an operator's v5 key for a set. `anchor-pq` is local
  solo-chain only; multi-validator anchoring still uses the v4 anchor path.
- Bootstrapping a v5 replica while the operator's `chain/` directory still
  holds v4 blocks. The v5 replica shares that directory, so the v4 history
  must be moved to its backup first (see `POST_QUANTUM_ROLLOUT.md`). An
  operator with an empty chain directory and a pinned
  `genesis_validators_v5.json` bootstraps from a peer over
  `GetChainOriginV5`, and one that falls behind catches up over
  `GetChainBlocksV5`.
- WebAuthn cannot be made post-quantum; it remains a hardware-bound factor.
  libp2p Noise remains classical and is documented as a session boundary.
- Historical v1/v2 envelopes and objects remain HNDL-exposed until Phase 3b
  proves deletion everywhere. Do not describe migration as retroactive
  protection.

## Migration warning

Do not run `chain activate-pq` against a production multi-validator set. It
creates a one-validator v5 activation chain and would strand the other
validators. Use the multi-party ceremony and a reviewed activation block.
