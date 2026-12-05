//! Proposals that reach a v5 operator before its replica can check them
//! (ADR-018).
//!
//! A proposal above `tip + 1` cannot be validated yet: its parent, and
//! perhaps the validator set at its height, are missing. The hub answers
//! `NeedCatchup` and the swarm fetches the missing blocks. Without a copy,
//! the operator would skip its vote at that height, which costs the fleet
//! one endorsement and can leave the height short of quorum. The operator
//! keeps the admitted proposal here, unverified, and replays it through the
//! hub's full checks once the replica reaches its parent.

use ciphervault_chain::CipherChainBlockV5;

/// Most proposals kept at once. There is one entry per proposer, and only
/// admitted set members can send one, so this is a sanity bound: at most
/// this many gossip messages of memory.
pub(crate) const MAX_DEFERRED_PROPOSALS_V5: usize = 64;

/// A proposal kept for later, with the member that sealed it and when it
/// arrived. Its time is judged against its arrival (ADR-021).
#[derive(Debug, Clone)]
pub(crate) struct DeferredProposalV5 {
    pub sender: [u8; 32],
    pub block: CipherChainBlockV5,
    pub received_ms: u64,
}

/// Proposals ahead of the replica, in arrival order. Nothing here is
/// trusted: a replay runs every hub check against the replica as it is
/// then.
#[derive(Debug, Default)]
pub(crate) struct DeferredProposalsV5 {
    entries: Vec<DeferredProposalV5>,
}

impl DeferredProposalsV5 {
    /// Keeps `block` when it is ahead of `tip` (`None`: no replica yet, so
    /// any height above genesis) and `sender` is its proposer.
    ///
    /// One entry per proposer. A later proposal at a higher height replaces
    /// that proposer's entry, since only the newest can still be undecided;
    /// at the same height the first one stays, as in the hub. A member can
    /// therefore only ever displace its own entry. When the store is full,
    /// a proposal higher than the lowest entry evicts it. `received_ms` is
    /// when the proposal arrived.
    pub(crate) fn defer(
        &mut self,
        received_ms: u64,
        tip: Option<u64>,
        sender: [u8; 32],
        block: CipherChainBlockV5,
    ) -> bool {
        let height = block.header.height;
        let ahead = match tip {
            Some(tip) => height > tip.saturating_add(1),
            None => height > 0,
        };
        if !ahead || block.header.proposer != sender {
            return false;
        }
        if let Some(index) = self.entries.iter().position(|entry| entry.sender == sender) {
            if self.entries[index].block.header.height >= height {
                return false;
            }
            self.entries.remove(index);
        } else if self.entries.len() >= MAX_DEFERRED_PROPOSALS_V5 {
            let lowest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.block.header.height)
                .map(|(index, entry)| (index, entry.block.header.height));
            match lowest {
                Some((index, lowest)) if lowest < height => {
                    self.entries.remove(index);
                }
                _ => return false,
            }
        }
        self.entries.push(DeferredProposalV5 {
            sender,
            block,
            received_ms,
        });
        true
    }

    /// Drops the proposals at or below `tip`, which are decided, and
    /// returns those for `tip + 1` in arrival order.
    pub(crate) fn take_ready(&mut self, tip: u64) -> Vec<DeferredProposalV5> {
        let next = tip.saturating_add(1);
        let (ready, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.entries)
            .into_iter()
            .filter(|entry| entry.block.header.height > tip)
            .partition(|entry| entry.block.header.height == next);
        self.entries = later;
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphervault_chain::{
        HybridConsensusSigner, SovereignLedgerV5, ValidatorSetV5, SOVEREIGN_CHAIN_ID_STR,
    };

    /// A real block at height 1. Tests move it to other heights and
    /// proposers by editing the header: deferral never verifies anything.
    fn base_block() -> CipherChainBlockV5 {
        let signer = HybridConsensusSigner::from_seeds([0x31; 32], [0x41; 32]);
        let set = ValidatorSetV5::new(vec![signer.validator_key()]).unwrap();
        let ledger =
            SovereignLedgerV5::create_genesis(SOVEREIGN_CHAIN_ID_STR, set, &[&signer], 1_000, None)
                .unwrap();
        ledger.propose_block(&signer, vec![], 1_001, None).unwrap()
    }

    fn block(base: &CipherChainBlockV5, height: u64, proposer: u8) -> CipherChainBlockV5 {
        let mut block = base.clone();
        block.header.height = height;
        block.header.proposer = [proposer; 32];
        block
    }

    const ARRIVED_MS: u64 = 5_000;

    fn kept(store: &DeferredProposalsV5) -> Vec<(u64, u8)> {
        store
            .entries
            .iter()
            .map(|entry| (entry.block.header.height, entry.sender[0]))
            .collect()
    }

    #[test]
    fn keeps_only_proposals_ahead_of_the_tip_from_their_proposer() {
        let base = base_block();
        let mut store = DeferredProposalsV5::default();
        assert!(
            !store.defer(ARRIVED_MS, Some(5), [1; 32], block(&base, 6, 1)),
            "tip + 1"
        );
        assert!(
            !store.defer(ARRIVED_MS, Some(5), [1; 32], block(&base, 3, 1)),
            "decided"
        );
        assert!(
            !store.defer(ARRIVED_MS, Some(5), [2; 32], block(&base, 7, 1)),
            "relayed"
        );
        assert!(store.defer(ARRIVED_MS, Some(5), [1; 32], block(&base, 7, 1)));
        assert!(
            !store.defer(ARRIVED_MS, None, [3; 32], block(&base, 0, 3)),
            "genesis"
        );
        assert!(
            store.defer(ARRIVED_MS, None, [3; 32], block(&base, 1, 3)),
            "no replica"
        );
        assert_eq!(kept(&store), vec![(7, 1), (1, 3)]);
    }

    #[test]
    fn one_entry_per_proposer_and_its_newest_height_wins() {
        let base = base_block();
        let mut store = DeferredProposalsV5::default();
        assert!(store.defer(ARRIVED_MS, Some(1), [1; 32], block(&base, 7, 1)));
        let mut rival = block(&base, 7, 1);
        rival.header.timestamp_ms += 1;
        assert!(
            !store.defer(ARRIVED_MS, Some(1), [1; 32], rival),
            "same height: first stays"
        );
        assert!(
            !store.defer(ARRIVED_MS, Some(1), [1; 32], block(&base, 6, 1)),
            "older height"
        );
        assert!(store.defer(ARRIVED_MS, Some(1), [1; 32], block(&base, 9, 1)));
        assert_eq!(kept(&store), vec![(9, 1)]);
        assert_eq!(
            store.entries[0].block.header.timestamp_ms,
            base.header.timestamp_ms
        );
    }

    #[test]
    fn take_ready_drops_decided_heights_and_keeps_arrival_order() {
        let base = base_block();
        let mut store = DeferredProposalsV5::default();
        assert!(store.defer(ARRIVED_MS, Some(1), [1; 32], block(&base, 3, 1)));
        assert!(store.defer(ARRIVED_MS, Some(1), [2; 32], block(&base, 3, 2)));
        assert!(store.defer(ARRIVED_MS, Some(1), [3; 32], block(&base, 5, 3)));
        assert!(store.take_ready(1).is_empty());
        assert_eq!(kept(&store), vec![(3, 1), (3, 2), (5, 3)]);
        let ready: Vec<u8> = store
            .take_ready(2)
            .iter()
            .map(|entry| entry.sender[0])
            .collect();
        assert_eq!(ready, vec![1, 2]);
        assert_eq!(kept(&store), vec![(5, 3)]);
        assert!(store.take_ready(5).is_empty(), "height 5 is decided");
        assert!(kept(&store).is_empty());
    }

    /// A replay judges the proposal's time by when it arrived (ADR-021).
    #[test]
    fn kept_proposals_remember_when_they_arrived() {
        let base = base_block();
        let mut store = DeferredProposalsV5::default();
        assert!(store.defer(7_000, Some(1), [1; 32], block(&base, 3, 1)));
        assert!(store.defer(9_000, Some(1), [2; 32], block(&base, 3, 2)));
        let arrivals: Vec<(u8, u64)> = store
            .take_ready(2)
            .iter()
            .map(|entry| (entry.sender[0], entry.received_ms))
            .collect();
        assert_eq!(arrivals, vec![(1, 7_000), (2, 9_000)]);
    }

    #[test]
    fn a_full_store_gives_way_only_to_a_higher_proposal() {
        let base = base_block();
        let mut store = DeferredProposalsV5::default();
        for i in 0..MAX_DEFERRED_PROPOSALS_V5 as u8 {
            assert!(store.defer(ARRIVED_MS, Some(1), [i; 32], block(&base, 10 + i as u64, i)));
        }
        assert!(!store.defer(ARRIVED_MS, Some(1), [200; 32], block(&base, 5, 200)));
        assert!(store.defer(ARRIVED_MS, Some(1), [201; 32], block(&base, 500, 201)));
        let kept = kept(&store);
        assert_eq!(kept.len(), MAX_DEFERRED_PROPOSALS_V5);
        assert!(!kept.contains(&(10, 0)), "the lowest entry gave way");
        assert!(kept.contains(&(500, 201)));
    }
}
