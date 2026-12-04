//! CipherChain v5 producer and transaction intake (CHAIN-06 slice B,
//! ADR-019).

use super::*;
use crate::chain_producer_v5::{
    eligible_proposer, OwnMessageV5, ProducerConfigV5, MAX_PROPOSAL_BYTES, MAX_TXS_PER_BLOCK,
};
use ciphervault_chain::sync::IngestOutcome;
use ciphervault_chain::{ChainSyncEnvelopeV5, ChainSyncMsgV5, CommitmentTx, ProposalMsgV5};

impl OperatorState {
    /// Queues a v5 vault transaction for this operator's proposals
    /// (`POST /v1/chain/v5/tx`). `submitter` is the session identity that
    /// the per-submitter limit counts against. Returns the number pending.
    pub fn submit_chain_tx_v5(
        &self,
        tx: CommitmentTx,
        submitter: &str,
    ) -> Result<usize, ChainTxRejectV5> {
        let mut guard = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let slot = &mut *guard;
        let hub = match slot.hub.as_ref() {
            Some(hub) if hub.is_complete() => hub,
            _ => return Err(ChainTxRejectV5::NoReplica),
        };
        let ledger = hub.ledger();
        if !ledger
            .validator_set()
            .contains_id(&self.chain_signer_v5.validator_id())
        {
            return Err(ChainTxRejectV5::NotValidator);
        }
        tx.verify_signature_v5(ledger.chain_id())
            .map_err(|e| ChainTxRejectV5::Invalid(e.to_string()))?;
        if ledger.has_commitment(&tx.commitment) {
            return Err(ChainTxRejectV5::Duplicate);
        }
        tx.check_nonce(ledger.last_nonce(&tx.client_pubkey))
            .map_err(|e| ChainTxRejectV5::Invalid(e.to_string()))?;
        slot.pool.prune(ledger);
        slot.pool.insert(tx, submitter)
    }

    /// Pending v5 transactions, after dropping those the chain has made
    /// invalid (anchored, or a spent nonce).
    pub fn chain_pending_txs_v5(&self) -> usize {
        let mut guard = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let slot = &mut *guard;
        if let Some(hub) = slot.hub.as_ref() {
            slot.pool.prune(hub.ledger());
        }
        slot.pool.len()
    }

    /// Sets the producer timing. An invalid configuration (no proposal
    /// window, or a rebroadcast slower than the next slot's start) is
    /// refused and the current one kept.
    pub fn set_chain_producer_v5(&self, config: ProducerConfigV5) {
        if !config.is_valid() {
            eprintln!("chain v5 producer: invalid timing {config:?}; keeping the current one");
            return;
        }
        lock_or_recover(&self.chain_sync_v5, "chain_sync_v5").producer = config;
    }

    /// One producer step at `now_ms`; returns the sealed messages to
    /// gossip. It re-sends this operator's own proposal and vote for the
    /// undecided height when they are due, then proposes if ADR-019 allows
    /// it now. `connected` says whether the operator has a live peer.
    pub fn chain_producer_tick_v5(&self, now_ms: u64, connected: bool) -> Vec<Vec<u8>> {
        let mut guard = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let slot = &mut *guard;
        let Some(next) = slot.hub.as_ref().map(|hub| hub.ledger().height() + 1) else {
            return Vec::new();
        };
        for own in [&mut slot.own_proposal, &mut slot.own_vote] {
            if own.as_ref().is_some_and(|message| message.height < next) {
                *own = None;
            }
        }
        let mut out = Vec::new();
        if connected {
            let every = slot.producer.rebroadcast_ms;
            for own in [&mut slot.own_proposal, &mut slot.own_vote]
                .into_iter()
                .flatten()
            {
                if now_ms.saturating_sub(own.last_sent_ms) < every {
                    continue;
                }
                if let Ok(raw) = serde_json::to_vec(&own.envelope) {
                    own.last_sent_ms = now_ms;
                    out.push(raw);
                }
            }
        }
        if let Some(raw) = self.propose_v5(slot, now_ms, connected) {
            out.push(raw);
        }
        out
    }

    /// Builds, locks and applies this operator's proposal for the next
    /// height when the slot, the pool and the vote lock allow one, and
    /// returns the sealed envelope.
    fn propose_v5(
        &self,
        slot: &mut ChainSyncSlotV5,
        now_ms: u64,
        connected: bool,
    ) -> Option<Vec<u8>> {
        let id = self.chain_signer_v5.validator_id();
        let hub = slot.hub.as_mut()?;
        let set = hub.ledger().validator_set();
        if !hub.is_complete() || !set.contains_id(&id) {
            return None;
        }
        // Without a peer the proposal would reach nobody while its lock
        // binds this validator. A one-validator set needs no peer.
        if !connected && set.len() > 1 {
            return None;
        }
        let tip = hub.ledger().latest_block();
        let height = tip.header.height + 1;
        let tip_ms = tip.header.timestamp_ms;
        if eligible_proposer(set.ids(), height, tip_ms, now_ms, &slot.producer) != Some(id) {
            return None;
        }
        if slot.own_proposal.is_some() || hub.has_proposal_at(height) {
            return None;
        }
        match self.vote_lock_height_v5() {
            Ok(Some(locked)) if locked >= height => return None,
            Ok(_) => {}
            Err(e) => {
                eprintln!("chain v5 producer: no proposal at height {height}: {e}");
                return None;
            }
        }
        slot.pool.prune(hub.ledger());
        let mut txs = slot.pool.select(hub.ledger(), MAX_TXS_PER_BLOCK);
        if txs.is_empty() {
            return None;
        }
        let timestamp = now_ms.max(tip_ms + 1);
        let (hash, msg, envelope, raw) = loop {
            let block = match hub.ledger().propose_block(
                &self.chain_signer_v5,
                txs.clone(),
                timestamp,
                None,
            ) {
                Ok(block) => block,
                Err(e) => {
                    eprintln!("chain v5 producer: proposal at height {height} failed: {e}");
                    return None;
                }
            };
            let hash = block.header.block_hash();
            let msg = ChainSyncMsgV5::Proposal(ProposalMsgV5 { block });
            let envelope = ChainSyncEnvelopeV5::seal(&self.chain_signer_v5, msg.clone()).ok()?;
            let raw = serde_json::to_vec(&envelope).ok()?;
            if raw.len() <= MAX_PROPOSAL_BYTES {
                break (hash, msg, envelope, raw);
            }
            if txs.len() == 1 {
                eprintln!("chain v5 producer: a one-transaction proposal exceeds the gossip limit");
                return None;
            }
            txs.truncate(txs.len() / 2);
        };
        // The proposer's signature is its endorsement, so the proposal is
        // bound by the same lock as a vote. It leaves only once recorded.
        if let Err(e) = self.lock_vote_v5(height, &hash) {
            eprintln!("chain v5 producer: no proposal at height {height}: {e}");
            return None;
        }
        match hub.ingest_msg(id, &msg) {
            IngestOutcome::ProposalAccepted { .. } => {}
            IngestOutcome::Committed { .. } => {
                slot.validators = Some(hub.ledger().validator_set().clone());
            }
            IngestOutcome::Rejected(reason) => {
                eprintln!("chain v5 producer: own proposal refused at height {height}: {reason}");
                return None;
            }
            _ => {
                eprintln!("chain v5 producer: own proposal at height {height} not accepted");
                return None;
            }
        }
        slot.own_proposal = Some(OwnMessageV5 {
            height,
            envelope,
            last_sent_ms: now_ms,
        });
        Some(raw)
    }
}
