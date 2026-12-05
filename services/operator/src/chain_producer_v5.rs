//! CipherChain v5 block producer for operator validators (CHAIN-06 slice B,
//! ADR-019).
//!
//! Vault transactions arrive over `POST /v1/chain/v5/tx` into a bounded,
//! memory-only pool. Each validator proposes only in its own time slot: slots
//! start at the parent block's finalized time and rotate round-robin over the
//! set's canonical order. An operator never proposes while any proposal for
//! the height is pending, and never at a height its vote lock already holds,
//! because a proposal is its endorsement. The schedule is local policy, not a
//! consensus rule: the hub still accepts a valid proposal from any member.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ciphervault_chain::{ChainSyncEnvelopeV5, CommitmentTx, SovereignLedgerV5};

use crate::state::{ChainTxRejectV5, OperatorState};
use crate::swarm::SwarmHandle;

/// Most transactions in one proposal. A full proposal with one hybrid
/// signature stays well under the 64 KiB gossip limit (see the producer
/// tests); the producer still halves the batch if the sealed envelope is too
/// large.
pub const MAX_TXS_PER_BLOCK: usize = 32;

/// Most pending transactions an operator holds.
pub const MAX_POOL_TXS: usize = 1024;

/// Most pending transactions one submitter (one session identity) may hold.
pub const MAX_PENDING_PER_SUBMITTER: usize = 16;

/// Largest sealed proposal the producer sends: the gossip limit less room
/// for gossipsub framing.
pub const MAX_PROPOSAL_BYTES: usize = crate::swarm::behaviour::GOSSIP_MAX_TRANSMIT_SIZE - 2048;

/// Producer timing. The defaults suit a fleet whose clocks agree to well
/// under a second.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducerConfigV5 {
    /// Length of one proposer slot.
    pub slot_ms: u64,
    /// Start of a slot in which nobody proposes, so a validator whose clock
    /// runs ahead does not overlap the previous slot.
    pub guard_ms: u64,
    /// How often the operator re-sends its own pending proposal and vote
    /// until the height is decided.
    pub rebroadcast_ms: u64,
}

impl Default for ProducerConfigV5 {
    fn default() -> Self {
        Self {
            slot_ms: 6_000,
            guard_ms: 1_000,
            rebroadcast_ms: 2_000,
        }
    }
}

impl ProducerConfigV5 {
    /// A slot must leave a proposal window: `guard_ms < slot_ms / 2`. The
    /// rebroadcast must come before the next slot's proposer may start.
    pub fn is_valid(&self) -> bool {
        self.slot_ms >= 2
            && self.guard_ms < self.slot_ms / 2
            && self.rebroadcast_ms > 0
            && self.rebroadcast_ms < self.slot_ms / 2 + self.guard_ms
    }
}

/// The validator allowed to propose `height` at `now_ms`, if any.
///
/// Slot `s` is `(now_ms - tip_ms) / slot_ms`; its proposer is
/// `ids[(height + s) % n]`. A proposal is allowed only from `guard_ms` to
/// half of the slot. The second half leaves time for the proposal to reach
/// the next slot's proposer before that one may start.
pub fn eligible_proposer(
    ids: &[[u8; 32]],
    height: u64,
    tip_ms: u64,
    now_ms: u64,
    config: &ProducerConfigV5,
) -> Option<[u8; 32]> {
    if ids.is_empty() || !config.is_valid() || now_ms < tip_ms {
        return None;
    }
    let elapsed = now_ms - tip_ms;
    let slot = elapsed / config.slot_ms;
    let offset = elapsed % config.slot_ms;
    if offset < config.guard_ms || offset >= config.slot_ms / 2 {
        return None;
    }
    let index = (height.wrapping_add(slot) % ids.len() as u64) as usize;
    Some(ids[index])
}

/// A message this operator signed for an undecided height, kept so it can
/// be re-sent until the height is decided.
#[derive(Debug, Clone)]
pub struct OwnMessageV5 {
    pub height: u64,
    pub envelope: ChainSyncEnvelopeV5,
    pub last_sent_ms: u64,
}

#[derive(Debug, Clone)]
struct PoolEntry {
    tx: CommitmentTx,
    submitter: String,
    seq: u64,
}

/// Pending v5 transactions, keyed by commitment. Memory-only: a restart
/// drops them, and the client resubmits.
#[derive(Debug, Default)]
pub struct TxPoolV5 {
    entries: HashMap<[u8; 32], PoolEntry>,
    per_submitter: HashMap<String, usize>,
    next_seq: u64,
}

impl TxPoolV5 {
    /// Pending transactions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Queues a transaction the caller already verified. Returns the number
    /// pending.
    pub fn insert(&mut self, tx: CommitmentTx, submitter: &str) -> Result<usize, ChainTxRejectV5> {
        if self.entries.contains_key(&tx.commitment) {
            return Err(ChainTxRejectV5::Duplicate);
        }
        if self.entries.len() >= MAX_POOL_TXS {
            return Err(ChainTxRejectV5::PoolFull);
        }
        let held = self.per_submitter.get(submitter).copied().unwrap_or(0);
        if held >= MAX_PENDING_PER_SUBMITTER {
            return Err(ChainTxRejectV5::SubmitterLimit);
        }
        self.per_submitter.insert(submitter.to_string(), held + 1);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.insert(
            tx.commitment,
            PoolEntry {
                tx,
                submitter: submitter.to_string(),
                seq,
            },
        );
        Ok(self.entries.len())
    }

    /// Drops transactions the ledger has made invalid: an anchored
    /// commitment or a nonce at or below the client's last committed one.
    pub fn prune(&mut self, ledger: &SovereignLedgerV5) {
        let stale: Vec<[u8; 32]> = self
            .entries
            .iter()
            .filter(|(commitment, entry)| {
                ledger.has_commitment(commitment)
                    || entry.tx.nonce <= ledger.last_nonce(&entry.tx.client_pubkey)
            })
            .map(|(commitment, _)| *commitment)
            .collect();
        for commitment in stale {
            if let Some(entry) = self.entries.remove(&commitment) {
                if let Some(held) = self.per_submitter.get_mut(&entry.submitter) {
                    *held -= 1;
                    if *held == 0 {
                        self.per_submitter.remove(&entry.submitter);
                    }
                }
            }
        }
    }

    /// Up to `max` transactions for the next block, oldest first. A client's
    /// nonces must rise within a block, so a transaction whose nonce is not
    /// above that client's previous one in the batch waits; it is pruned
    /// once a higher nonce commits.
    pub fn select(&self, ledger: &SovereignLedgerV5, max: usize) -> Vec<CommitmentTx> {
        let mut entries: Vec<&PoolEntry> = self.entries.values().collect();
        entries.sort_by_key(|entry| entry.seq);
        let mut last: HashMap<[u8; 32], u64> = HashMap::new();
        let mut selected = Vec::new();
        for entry in entries {
            if selected.len() >= max {
                break;
            }
            let client = entry.tx.client_pubkey;
            let floor = *last
                .entry(client)
                .or_insert_with(|| ledger.last_nonce(&client));
            if entry.tx.nonce <= floor {
                continue;
            }
            last.insert(client, entry.tx.nonce);
            selected.push(entry.tx.clone());
        }
        selected
    }
}

/// Runs the producer: every `tick`, offers this operator a chance to
/// propose and to re-send its own pending messages, and gossips what it
/// returns. Signing runs on the blocking pool, off the swarm event loop.
pub fn spawn(
    state: Arc<OperatorState>,
    handle: SwarmHandle,
    tick: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            // No live peer means a new proposal would reach nobody while
            // its lock binds this validator. Wait for one. The producer
            // stops with the swarm.
            let connected = match handle.live_peers().await {
                Ok(peers) => !peers.is_empty(),
                Err(_) => return,
            };
            let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
            let worker = state.clone();
            let Ok(messages) = tokio::task::spawn_blocking(move || {
                worker.chain_producer_tick_v5(now_ms, connected)
            })
            .await
            else {
                continue;
            };
            for raw in messages {
                if let Err(e) = handle.publish_chain_v5(raw).await {
                    eprintln!("chain v5 producer: publish failed: {e}");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(commitment: u8, client: u8, nonce: u64) -> CommitmentTx {
        CommitmentTx {
            version: 0,
            vault_id: [0; 32],
            salt: [0; 32],
            head_cid: [0; 32],
            commitment: [commitment; 32],
            client_pubkey: [client; 32],
            signature: [0; 64],
            nonce,
            timestamp_ms: 0,
        }
    }

    fn ledger() -> SovereignLedgerV5 {
        let signer = ciphervault_chain::HybridConsensusSigner::from_seeds([1; 32], [2; 32]);
        let set = ciphervault_chain::ValidatorSetV5::new(vec![signer.validator_key()]).unwrap();
        SovereignLedgerV5::create_genesis("producer-pool-test", set, &[&signer], 1_000, None)
            .unwrap()
    }

    #[test]
    fn pool_caps_total_and_per_submitter() {
        let mut pool = TxPoolV5::default();
        for i in 0..MAX_POOL_TXS {
            let submitter = format!("s{}", i / MAX_PENDING_PER_SUBMITTER);
            let commitment = (i % 256) as u8;
            let mut tx = tx(commitment, 1, 1);
            tx.commitment[1] = (i / 256) as u8;
            pool.insert(tx, &submitter).unwrap();
        }
        let mut overflow = tx(0xff, 1, 1);
        overflow.commitment[1] = 0xff;
        assert_eq!(
            pool.insert(overflow, "fresh"),
            Err(ChainTxRejectV5::PoolFull)
        );

        let mut pool = TxPoolV5::default();
        for i in 0..MAX_PENDING_PER_SUBMITTER {
            pool.insert(tx(i as u8, 1, i as u64 + 1), "one").unwrap();
        }
        assert_eq!(
            pool.insert(tx(0xee, 1, 99), "one"),
            Err(ChainTxRejectV5::SubmitterLimit)
        );
        assert_eq!(
            pool.insert(tx(0, 2, 1), "two"),
            Err(ChainTxRejectV5::Duplicate)
        );
    }

    #[test]
    fn selection_keeps_arrival_order_and_rising_nonces() {
        let ledger = ledger();
        let mut pool = TxPoolV5::default();
        pool.insert(tx(1, 7, 5), "a").unwrap();
        pool.insert(tx(2, 8, 1), "a").unwrap();
        pool.insert(tx(3, 7, 4), "a").unwrap();
        pool.insert(tx(4, 7, 6), "a").unwrap();
        let picked: Vec<u8> = pool
            .select(&ledger, 10)
            .iter()
            .map(|tx| tx.commitment[0])
            .collect();
        // Client 7's nonce 4 arrived after its nonce 5 and waits.
        assert_eq!(picked, vec![1, 2, 4]);
        assert_eq!(pool.select(&ledger, 2).len(), 2);
    }

    #[test]
    fn slots_rotate_and_leave_guard_and_tail_empty() {
        let config = ProducerConfigV5::default();
        let ids = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let tip = 10_000;
        let at = |slot: u64, offset: u64| {
            eligible_proposer(&ids, 1, tip, tip + slot * config.slot_ms + offset, &config)
        };
        assert_eq!(at(0, config.guard_ms), Some(ids[1]));
        assert_eq!(at(1, config.guard_ms), Some(ids[2]));
        assert_eq!(at(2, config.guard_ms), Some(ids[0]));
        assert_eq!(at(0, config.guard_ms - 1), None);
        assert_eq!(at(0, config.slot_ms / 2), None);
        assert_eq!(eligible_proposer(&ids, 1, tip, tip - 1, &config), None);
        let invalid = ProducerConfigV5 {
            guard_ms: config.slot_ms,
            ..config
        };
        assert_eq!(at(0, 0), None);
        assert_eq!(eligible_proposer(&ids, 1, tip, tip + 1_500, &invalid), None);
    }
}
