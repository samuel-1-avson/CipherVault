//! Version-5 chain gossip envelope: proposal, vote and certified-block
//! messages carrying CVSP validator identities and signatures.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::consensus::ValidatorSetV5;
use crate::error::ChainError;
use crate::ledger_v5::SovereignLedgerV5;
use crate::sync::{Equivocation, IngestOutcome, VoteOutcome};
use crate::types::{BlockHeaderV5, CipherChainBlockV5, HybridBlockSignature};
use ciphervault_crypto::pq::HybridVerificationKey;

/// Domain separator for v5 gossip envelope signatures.
pub const SYNC_V5_CONTEXT: &[u8] = b"ciphervault-chain-sync-v5";

/// Gossip topic for v5 envelopes.
pub const CHAIN_SYNC_V5_TOPIC: &str = "ciphervault/chain/5";

/// A v5 consensus message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainSyncMsgV5 {
    Proposal(ProposalMsgV5),
    Vote(VoteMsgV5),
    CertifiedBlock(CipherChainBlockV5),
}

impl ChainSyncMsgV5 {
    /// Chain ID carried by the message.
    pub fn chain_id(&self) -> &str {
        match self {
            ChainSyncMsgV5::Proposal(p) => &p.block.header.chain_id,
            ChainSyncMsgV5::Vote(v) => &v.chain_id,
            ChainSyncMsgV5::CertifiedBlock(b) => &b.header.chain_id,
        }
    }

    /// Block height the message is about. A claim until the message is
    /// verified against a replica.
    pub fn height(&self) -> u64 {
        match self {
            ChainSyncMsgV5::Proposal(p) => p.block.header.height,
            ChainSyncMsgV5::Vote(v) => v.header.height,
            ChainSyncMsgV5::CertifiedBlock(b) => b.header.height,
        }
    }
}

/// A full v5 block proposal with the proposer's endorsement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalMsgV5 {
    pub block: CipherChainBlockV5,
}

/// A v5 header endorsement by one validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteMsgV5 {
    pub chain_id: String,
    pub header: BlockHeaderV5,
    pub observed_ms: u64,
    pub endorsement: HybridBlockSignature,
}

/// Signed v5 gossip envelope. The envelope signature covers the serialized
/// message under a domain separator and is verified against the validator's
/// CVSP key from the trusted set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainSyncEnvelopeV5 {
    /// `ValidatorKey::id()` of the sender.
    pub validator: [u8; 32],
    pub msg: ChainSyncMsgV5,
    /// CVSP signature over the domain-prefixed JSON body.
    #[serde(with = "crate::types::serde_b64")]
    pub signature: Vec<u8>,
}

impl ChainSyncEnvelopeV5 {
    /// Seals a v5 message with the sender's CVSP key.
    pub fn seal(
        signer: &crate::consensus::HybridConsensusSigner,
        msg: ChainSyncMsgV5,
    ) -> Result<Self, ChainError> {
        let signature = signer.sign_raw(&Self::body_bytes(&msg))?;
        Ok(Self {
            validator: signer.validator_id(),
            msg,
            signature,
        })
    }

    fn body_bytes(msg: &ChainSyncMsgV5) -> Vec<u8> {
        serde_json::to_vec(msg).expect("sync message serializes")
    }

    /// Verifies set membership and the CVSP envelope signature.
    pub fn open<'a>(
        &'a self,
        validator_set: &ValidatorSetV5,
    ) -> Result<&'a ChainSyncMsgV5, ChainError> {
        let key = validator_set
            .key_for_id(&self.validator)
            .ok_or_else(|| ChainError::UnauthorizedValidator(hex::encode(self.validator)))?;
        let verifying_key = HybridVerificationKey::from_bytes(&key.key)
            .map_err(|e| ChainError::InvalidSignature(e.to_string()))?;
        verifying_key
            .verify(
                SYNC_V5_CONTEXT,
                &Self::body_bytes(&self.msg),
                &self.signature,
            )
            .map_err(|e| ChainError::InvalidSignature(e.to_string()))?;
        Ok(&self.msg)
    }
}

type VoteKeyV5 = (u64, [u8; 32]);

/// Quorum vote accumulator for v5 headers. Votes bind to the proposal hash
/// and each carries the voter's CVSP endorsement plus observed time.
#[derive(Debug)]
pub struct VoteCollectorV5 {
    validator_set: ValidatorSetV5,
    votes: HashMap<VoteKeyV5, HashMap<[u8; 32], HybridBlockSignature>>,
    equivocations: Vec<Equivocation>,
    certified: HashSet<VoteKeyV5>,
}

impl VoteCollectorV5 {
    pub fn new(validator_set: ValidatorSetV5) -> Self {
        Self {
            validator_set,
            votes: HashMap::new(),
            equivocations: Vec::new(),
            certified: HashSet::new(),
        }
    }

    pub fn mark_certified(&mut self, height: u64, hash: [u8; 32]) {
        self.certified.insert((height, hash));
        self.votes.remove(&(height, hash));
    }

    pub fn votes_for(
        &self,
        height: u64,
        hash: &[u8; 32],
    ) -> Option<&HashMap<[u8; 32], HybridBlockSignature>> {
        self.votes.get(&(height, *hash))
    }

    pub fn set_validator_set(&mut self, validator_set: ValidatorSetV5) {
        self.validator_set = validator_set;
    }

    pub fn equivocations(&self) -> &[Equivocation] {
        &self.equivocations
    }

    pub fn record_equivocation(&mut self, evidence: Equivocation) {
        const MAX_EQUIVOCATIONS: usize = 256;
        if self.equivocations.len() >= MAX_EQUIVOCATIONS {
            self.equivocations.remove(0);
        }
        self.equivocations.push(evidence);
    }

    pub fn add_vote(&mut self, vote: &VoteMsgV5, latest_height: u64) -> VoteOutcome {
        if vote.header.height <= latest_height
            || self.certified.iter().any(|(h, _)| *h == vote.header.height)
        {
            return VoteOutcome::Stale;
        }
        if vote.header.height > latest_height + 1 {
            return VoteOutcome::Rejected(format!(
                "vote for future height {} (latest {})",
                vote.header.height, latest_height
            ));
        }
        if vote.header.version != crate::types::BLOCK_VERSION_V5 {
            return VoteOutcome::Rejected("vote is not a v5 header".to_string());
        }
        if vote.header.validator_set_hash != self.validator_set.set_hash() {
            return VoteOutcome::Rejected(
                "vote validator set hash does not match the active set".to_string(),
            );
        }
        if !self.validator_set.contains_id(&vote.endorsement.validator) {
            return VoteOutcome::Rejected("endorser not in validator set".to_string());
        }
        if vote.endorsement.observed_ms != Some(vote.observed_ms) {
            return VoteOutcome::Rejected(
                "vote observed time does not match the signed endorsement".to_string(),
            );
        }
        if vote.observed_ms != vote.header.timestamp_ms {
            return VoteOutcome::Rejected(format!(
                "vote is signed at {}, not at the proposal time {} (ADR-021)",
                vote.observed_ms, vote.header.timestamp_ms
            ));
        }
        let Some(key) = self.validator_set.key_for_id(&vote.endorsement.validator) else {
            return VoteOutcome::Rejected("endorser key missing".to_string());
        };
        let Ok(verifying_key) = HybridVerificationKey::from_bytes(&key.key) else {
            return VoteOutcome::Rejected("invalid endorser CVSP key".to_string());
        };
        let Ok(payload) = vote.header.payload_for_signature(&vote.endorsement) else {
            return VoteOutcome::Rejected("endorsement has no observed time".to_string());
        };
        if verifying_key
            .verify(
                crate::types::BLOCK_V5_SIGNING_CONTEXT,
                &payload,
                &vote.endorsement.signature,
            )
            .is_err()
        {
            return VoteOutcome::Rejected("CVSP endorsement verification failed".to_string());
        }

        let key = (vote.header.height, vote.header.block_hash());
        for ((h, hash), voters) in &self.votes {
            if *h == vote.header.height
                && *hash != key.1
                && voters.contains_key(&vote.endorsement.validator)
            {
                let evidence = Equivocation {
                    validator: vote.endorsement.validator,
                    height: vote.header.height,
                    first_hash: *hash,
                    second_hash: key.1,
                };
                self.record_equivocation(evidence.clone());
                return VoteOutcome::Equivocation(evidence);
            }
        }
        let voters = self.votes.entry(key).or_default();
        if voters.contains_key(&vote.endorsement.validator) {
            return VoteOutcome::Duplicate;
        }
        voters.insert(vote.endorsement.validator, vote.endorsement.clone());
        VoteOutcome::Accepted {
            count: voters.len(),
            required: self.validator_set.quorum_threshold(),
        }
    }
}

/// Node-side v5 consensus engine: owns a v5 replica, collects CVSP votes,
/// assembles certificates, and commits.
#[derive(Debug)]
pub struct ChainSyncHubV5 {
    ledger: SovereignLedgerV5,
    collector: VoteCollectorV5,
    proposals: HashMap<(u64, [u8; 32]), CipherChainBlockV5>,
    equivocating_proposers: HashSet<(u64, [u8; 32])>,
    complete: bool,
}

impl ChainSyncHubV5 {
    pub fn new(ledger: SovereignLedgerV5) -> Self {
        let collector = VoteCollectorV5::new(ledger.validator_set().clone());
        Self {
            ledger,
            collector,
            proposals: HashMap::new(),
            equivocating_proposers: HashSet::new(),
            complete: true,
        }
    }

    pub fn mark_syncing(&mut self) {
        self.complete = false;
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn ledger(&self) -> &SovereignLedgerV5 {
        &self.ledger
    }

    pub fn collector(&self) -> &VoteCollectorV5 {
        &self.collector
    }

    /// A proposal this hub accepted for `height` and has not yet decided.
    /// A validator endorses only proposals returned here.
    pub fn proposal(&self, height: u64, hash: &[u8; 32]) -> Option<&CipherChainBlockV5> {
        self.proposals.get(&(height, *hash))
    }

    /// Whether any proposal for `height` is pending in this hub. A producer
    /// that follows ADR-019 does not compete with one.
    pub fn has_proposal_at(&self, height: u64) -> bool {
        self.proposals.keys().any(|(pending, _)| *pending == height)
    }

    /// Validates and applies one JSON `ChainSyncEnvelopeV5`.
    pub fn ingest(&mut self, raw: &[u8]) -> IngestOutcome {
        let envelope: ChainSyncEnvelopeV5 = match serde_json::from_slice(raw) {
            Ok(envelope) => envelope,
            Err(e) => return IngestOutcome::Rejected(format!("unparsable v5 envelope: {e}")),
        };
        let msg = match envelope.open(self.ledger.validator_set()) {
            Ok(msg) => msg.clone(),
            Err(e) => return IngestOutcome::Rejected(e.to_string()),
        };
        if msg.chain_id() != self.ledger.chain_id() {
            return IngestOutcome::Rejected(format!("wrong chain: {}", msg.chain_id()));
        }
        self.ingest_msg(envelope.validator, &msg)
    }

    /// Validates and applies an already-admitted message.
    pub fn ingest_msg(&mut self, sender: [u8; 32], msg: &ChainSyncMsgV5) -> IngestOutcome {
        match msg {
            ChainSyncMsgV5::Proposal(proposal) => {
                self.ingest_proposal(sender, proposal.block.clone())
            }
            ChainSyncMsgV5::Vote(vote) => {
                if vote.endorsement.validator != sender {
                    return IngestOutcome::Rejected(
                        "vote relay not accepted: endorser must seal own vote".to_string(),
                    );
                }
                self.ingest_vote(vote)
            }
            ChainSyncMsgV5::CertifiedBlock(block) => self.ingest_certified(block.clone()),
        }
    }

    fn ingest_proposal(&mut self, sender: [u8; 32], block: CipherChainBlockV5) -> IngestOutcome {
        let height = block.header.height;
        let hash = block.header.block_hash();
        let latest = self.ledger.height();
        if height <= latest {
            return match self.ledger.block_at_height(height) {
                Some(existing) if existing.header.block_hash() == hash => IngestOutcome::Duplicate,
                _ => IngestOutcome::Rejected(format!("stale proposal for decided height {height}")),
            };
        }
        if height > latest + 1 {
            return IngestOutcome::NeedCatchup { height, latest };
        }
        if !self.complete {
            return IngestOutcome::Rejected(
                "replica syncing: backfill required to validate proposals".to_string(),
            );
        }
        if block.header.proposer != sender {
            return IngestOutcome::Rejected("proposal sender is not the proposer".to_string());
        }
        // A proposal carries exactly its proposer's endorsement. Any other
        // entry would sit unverified until commit: it could stand in for a
        // validator's vote, or fill a quorum the ledger then refuses.
        if block.header.hybrid_signatures.len() != 1
            || block.header.hybrid_signatures[0].validator != block.header.proposer
        {
            return IngestOutcome::Rejected(
                "a proposal must carry only its proposer's signature".to_string(),
            );
        }
        if let Err(e) = self.ledger.check_block(&block) {
            return IngestOutcome::Rejected(format!("proposal failed validation: {e}"));
        }
        if let Err(e) = self
            .ledger
            .validator_set()
            .verify_proposer_signature(&block.header)
        {
            return IngestOutcome::Rejected(format!("bad proposer endorsement: {e}"));
        }
        let key = (height, hash);
        if self.proposals.contains_key(&key) {
            return IngestOutcome::Duplicate;
        }
        let proposer = block.header.proposer;
        let earlier = self
            .proposals
            .iter()
            .find(|((h, _), b)| *h == height && b.header.proposer == proposer)
            .map(|((_, first_hash), _)| *first_hash);
        if let Some(first_hash) = earlier {
            if !self.equivocating_proposers.insert((height, proposer)) {
                return IngestOutcome::Rejected(format!(
                    "proposer {} already equivocated at height {height}",
                    hex::encode(proposer)
                ));
            }
            let evidence = Equivocation {
                validator: proposer,
                height,
                first_hash,
                second_hash: hash,
            };
            self.collector.record_equivocation(evidence.clone());
            return IngestOutcome::EquivocationDetected(evidence);
        }
        const MAX_PROPOSALS_TOTAL: usize = 256;
        if self.proposals.len() >= MAX_PROPOSALS_TOTAL {
            return IngestOutcome::Rejected(format!(
                "proposal capacity reached at height {height}; try again after commit"
            ));
        }
        self.proposals.insert(key, block);
        if let Some(outcome) = self.attempt_commit(height, hash) {
            return outcome;
        }
        IngestOutcome::ProposalAccepted {
            height,
            hash: hex::encode(hash),
        }
    }

    fn ingest_vote(&mut self, vote: &VoteMsgV5) -> IngestOutcome {
        let latest = self.ledger.height();
        if vote.header.height == latest + 1 {
            let tip = self.ledger.latest_block().header.block_hash();
            if vote.header.prev_block_hash != tip || vote.header.chain_id != *self.ledger.chain_id()
            {
                return IngestOutcome::Rejected(
                    "vote header does not extend the local tip".to_string(),
                );
            }
        }
        match self.collector.add_vote(vote, latest) {
            VoteOutcome::Accepted { count, required } => {
                let height = vote.header.height;
                let hash = vote.header.block_hash();
                if let Some(outcome) = self.attempt_commit(height, hash) {
                    return outcome;
                }
                IngestOutcome::VoteCollected {
                    height,
                    count,
                    required,
                }
            }
            VoteOutcome::Duplicate => IngestOutcome::Duplicate,
            VoteOutcome::Stale => IngestOutcome::Stale,
            VoteOutcome::Rejected(reason) => IngestOutcome::Rejected(reason),
            VoteOutcome::Equivocation(evidence) => IngestOutcome::EquivocationDetected(evidence),
        }
    }

    fn attempt_commit(&mut self, height: u64, proposal_hash: [u8; 32]) -> Option<IngestOutcome> {
        if !self.complete {
            return None;
        }
        let key = (height, proposal_hash);
        let proposal = self.proposals.get(&key)?.clone();
        let collected = self.collector.votes_for(height, &proposal_hash)?;
        let quorum = self.ledger.validator_set().quorum_threshold();
        let mut block = proposal;
        let mut seen: HashSet<[u8; 32]> = block
            .header
            .hybrid_signatures
            .iter()
            .map(|sig| sig.validator)
            .collect();
        let mut fresh: Vec<HybridBlockSignature> = collected
            .values()
            .filter(|sig| !seen.contains(&sig.validator))
            .cloned()
            .collect();
        fresh.sort_by_key(|sig| sig.validator);
        for sig in fresh {
            seen.insert(sig.validator);
            block.header.hybrid_signatures.push(sig);
        }
        if block.header.hybrid_signatures.len() < quorum {
            return None;
        }
        block
            .header
            .hybrid_signatures
            .sort_by_key(|sig| sig.validator);
        // ADR-021: the block keeps the proposal's time. Which quorum this
        // hub heard changes only the signature list, which the hash does
        // not cover, so every hub commits the proposal's hash.
        match self.ledger.commit_block(block) {
            Ok(()) => {
                let set = self.ledger.validator_set().clone();
                self.collector.set_validator_set(set);
                let committed = self.ledger.latest_block().header.block_hash();
                debug_assert_eq!(committed, proposal_hash);
                self.collector.mark_certified(height, committed);
                self.proposals.remove(&key);
                self.proposals.retain(|(h, _), _| *h > height);
                self.equivocating_proposers.retain(|(h, _)| *h > height);
                Some(IngestOutcome::Committed {
                    height,
                    hash: hex::encode(committed),
                })
            }
            Err(e) => Some(IngestOutcome::Rejected(format!(
                "assembly commit failed: {e}"
            ))),
        }
    }

    fn ingest_certified(&mut self, block: CipherChainBlockV5) -> IngestOutcome {
        let height = block.header.height;
        let hash = block.header.block_hash();
        let latest = self.ledger.height();
        if height <= latest {
            return match self.ledger.block_at_height(height) {
                Some(existing) if existing.header.block_hash() == hash => IngestOutcome::Duplicate,
                Some(existing) => IngestOutcome::ForkRejected {
                    height,
                    existing: hex::encode(existing.header.block_hash()),
                    incoming: hex::encode(hash),
                },
                None => {
                    IngestOutcome::Rejected(format!("no local block at decided height {height}"))
                }
            };
        }
        if height > latest + 1 {
            return IngestOutcome::NeedCatchup { height, latest };
        }
        if let Err(e) = self.ledger.check_block(&block) {
            return IngestOutcome::Rejected(format!("certified block invalid: {e}"));
        }
        if let Err(e) = self
            .ledger
            .validator_set()
            .verify_header_signatures(&block.header)
        {
            return IngestOutcome::Rejected(format!("quorum verification failed: {e}"));
        }
        match self.ledger.commit_block(block) {
            Ok(()) => {
                self.record_certified_commit(height, hash);
                IngestOutcome::Committed {
                    height,
                    hash: hex::encode(hash),
                }
            }
            Err(e) => IngestOutcome::Rejected(format!("certified commit failed: {e}")),
        }
    }

    /// Bookkeeping after a certified block commits: votes follow a rotation
    /// the block applied, and state for decided heights is dropped.
    fn record_certified_commit(&mut self, height: u64, hash: [u8; 32]) {
        let set = self.ledger.validator_set().clone();
        self.collector.set_validator_set(set);
        self.collector.mark_certified(height, hash);
        self.proposals.retain(|(h, _), _| *h > height);
        self.equivocating_proposers.retain(|(h, _)| *h > height);
    }

    /// Applies certified blocks fetched from an untrusted peer (v5
    /// catch-up), in height order. Each block is checked like a gossiped
    /// certificate: it must extend the local tip and carry a quorum of the
    /// validator set derived from local history. A peer therefore cannot
    /// inject a fork or a foreign set, and a rotation inside the range
    /// moves verification to the rotated set for the blocks after it. A
    /// block the replica already holds must have the same hash.
    ///
    /// Stops at the first block that fails. The blocks before it stay
    /// committed, because each one was certified on its own. Returns the
    /// new height.
    pub fn catch_up(&mut self, blocks: Vec<CipherChainBlockV5>) -> Result<u64, ChainError> {
        for block in blocks {
            let height = block.header.height;
            let hash = block.header.block_hash();
            if height <= self.ledger.height() {
                match self.ledger.block_at_height(height) {
                    Some(existing) if existing.header.block_hash() == hash => continue,
                    Some(existing) => {
                        return Err(ChainError::ForkDetected {
                            height,
                            existing: hex::encode(existing.header.block_hash()),
                            incoming: hex::encode(hash),
                        })
                    }
                    None => return Err(ChainError::BlockNotFound(height)),
                }
            }
            // `commit_block` runs `check_block` (height, parent, set hash,
            // transactions, roots) and the quorum check before persisting.
            self.ledger.commit_block(block)?;
            self.record_certified_commit(height, hash);
        }
        Ok(self.ledger.height())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::HybridConsensusSigner;

    const CHAIN_ID: &str = "ciphervault-v5-sync-test";

    fn setup(
        n: usize,
    ) -> (
        Vec<HybridConsensusSigner>,
        ValidatorSetV5,
        Vec<ChainSyncHubV5>,
    ) {
        let signers: Vec<HybridConsensusSigner> = (1..=n)
            .map(|i| HybridConsensusSigner::from_seeds([i as u8; 32], [0x80 + i as u8; 32]))
            .collect();
        let set = ValidatorSetV5::new(
            signers
                .iter()
                .map(HybridConsensusSigner::validator_key)
                .collect(),
        )
        .unwrap();
        let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
        let genesis =
            SovereignLedgerV5::create_genesis(CHAIN_ID, set.clone(), &refs, 1_000, None).unwrap();
        let hubs = (0..n)
            .map(|_| ChainSyncHubV5::new(genesis.clone()))
            .collect();
        (signers, set, hubs)
    }

    fn proposal_raw(proposer: &HybridConsensusSigner, block: &CipherChainBlockV5) -> Vec<u8> {
        let envelope = ChainSyncEnvelopeV5::seal(
            proposer,
            ChainSyncMsgV5::Proposal(ProposalMsgV5 {
                block: block.clone(),
            }),
        )
        .unwrap();
        serde_json::to_vec(&envelope).unwrap()
    }

    /// A sealed vote for `block` signed at `signed_ms`.
    fn vote_raw(
        voter: &HybridConsensusSigner,
        block: &CipherChainBlockV5,
        signed_ms: u64,
    ) -> Vec<u8> {
        let envelope = ChainSyncEnvelopeV5::seal(
            voter,
            ChainSyncMsgV5::Vote(VoteMsgV5 {
                chain_id: CHAIN_ID.to_string(),
                header: block.header.clone(),
                observed_ms: signed_ms,
                endorsement: voter.sign_header_at(&block.header, signed_ms).unwrap(),
            }),
        )
        .unwrap();
        serde_json::to_vec(&envelope).unwrap()
    }

    #[test]
    fn four_validators_commit_a_v5_block() {
        let (signers, _set, mut hubs) = setup(4);
        let block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        let proposal = ChainSyncEnvelopeV5::seal(
            &signers[0],
            ChainSyncMsgV5::Proposal(ProposalMsgV5 {
                block: block.clone(),
            }),
        )
        .unwrap();
        let raw = serde_json::to_vec(&proposal).unwrap();
        for hub in hubs.iter_mut() {
            assert!(matches!(
                hub.ingest(&raw),
                IngestOutcome::ProposalAccepted { .. }
            ));
        }
        for signer in &signers[1..] {
            let vote = VoteMsgV5 {
                chain_id: CHAIN_ID.to_string(),
                header: block.header.clone(),
                observed_ms: 1_001,
                endorsement: signer.sign_header_at(&block.header, 1_001).unwrap(),
            };
            let envelope = ChainSyncEnvelopeV5::seal(signer, ChainSyncMsgV5::Vote(vote)).unwrap();
            let raw = serde_json::to_vec(&envelope).unwrap();
            for hub in hubs.iter_mut() {
                hub.ingest(&raw);
            }
        }
        for hub in &hubs {
            assert_eq!(hub.ledger().height(), 1);
            assert_eq!(hub.ledger().latest_block().header.timestamp_ms, 1_001);
        }
    }

    /// A proposal carries only its proposer's signature. Any other entry
    /// would sit unverified until commit, where it could stand in for a
    /// validator's vote or count toward a quorum the ledger then refuses.
    #[test]
    fn proposal_carrying_another_signature_is_rejected() {
        let (signers, _set, mut hubs) = setup(4);
        let block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        let mut genuine = block.clone();
        genuine
            .header
            .hybrid_signatures
            .push(signers[1].sign_header_at(&block.header, 1_001).unwrap());
        let mut forged = block.clone();
        let mut fake = block.header.hybrid_signatures[0].clone();
        fake.validator = signers[2].validator_id();
        forged.header.hybrid_signatures.push(fake);
        for bad in [genuine, forged] {
            let outcome = hubs[1].ingest_msg(
                signers[0].validator_id(),
                &ChainSyncMsgV5::Proposal(ProposalMsgV5 { block: bad }),
            );
            assert!(matches!(outcome, IngestOutcome::Rejected(_)), "{outcome:?}");
            assert!(hubs[1].proposal(1, &block.header.block_hash()).is_none());
        }
        assert!(matches!(
            hubs[1].ingest_msg(
                signers[0].validator_id(),
                &ChainSyncMsgV5::Proposal(ProposalMsgV5 { block }),
            ),
            IngestOutcome::ProposalAccepted { height: 1, .. }
        ));
    }

    /// ADR-021: every vote signs the proposal's own time, so any quorum of
    /// them certifies the same block. Hubs that hear different votes first
    /// commit one block, the proposal, at the proposal's time.
    #[test]
    fn hubs_that_hear_different_quorums_commit_one_block() {
        let (signers, _set, mut hubs) = setup(4);
        let block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        let raw = proposal_raw(&signers[0], &block);
        for hub in hubs.iter_mut() {
            hub.ingest(&raw);
        }
        let votes: Vec<Vec<u8>> = signers[1..]
            .iter()
            .map(|signer| vote_raw(signer, &block, block.header.timestamp_ms))
            .collect();
        // Each hub completes its quorum with a different pair of votes.
        let orders = [[0usize, 1, 2], [2, 1, 0], [0, 2, 1], [1, 2, 0]];
        for (hub, order) in hubs.iter_mut().zip(orders) {
            for i in order {
                hub.ingest(&votes[i]);
            }
        }
        for hub in &hubs {
            assert_eq!(hub.ledger().height(), 1);
            let committed = &hub.ledger().latest_block().header;
            assert_eq!(committed.block_hash(), block.header.block_hash());
            assert_eq!(committed.timestamp_ms, 1_001);
        }
    }

    /// The divergence ADR-021 fixes. With votes signed at the voters' own
    /// clocks (here 1_002, 1_004 and 1_006), a hub that heard voters 1 and 2
    /// first committed at 1_002 and one that heard voters 3 and 2 first
    /// committed at 1_004: two blocks at one height. Such votes are now
    /// refused, so neither hub commits on them.
    #[test]
    fn votes_signed_at_another_time_are_refused() {
        let (signers, _set, mut hubs) = setup(4);
        let block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        let raw = proposal_raw(&signers[0], &block);
        let votes: Vec<Vec<u8>> = signers[1..]
            .iter()
            .zip([1_002u64, 1_004, 1_006])
            .map(|(signer, signed_ms)| vote_raw(signer, &block, signed_ms))
            .collect();
        for (hub, order) in hubs.iter_mut().zip([[0usize, 1, 2], [2, 1, 0]]) {
            hub.ingest(&raw);
            for i in order {
                let outcome = hub.ingest(&votes[i]);
                assert!(
                    matches!(outcome, IngestOutcome::Rejected(ref reason) if reason.contains("proposal time")),
                    "{outcome:?}"
                );
            }
            assert_eq!(hub.ledger().height(), 0);
        }
    }

    /// The proposer's endorsement must be at the proposal's time too.
    #[test]
    fn proposal_endorsed_at_another_time_is_refused() {
        let (signers, _set, mut hubs) = setup(4);
        let mut block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        block.header.hybrid_signatures =
            vec![signers[0].sign_header_at(&block.header, 1_000).unwrap()];
        let outcome = hubs[1].ingest_msg(
            signers[0].validator_id(),
            &ChainSyncMsgV5::Proposal(ProposalMsgV5 {
                block: block.clone(),
            }),
        );
        assert!(matches!(outcome, IngestOutcome::Rejected(_)), "{outcome:?}");
        assert!(hubs[1].proposal(1, &block.header.block_hash()).is_none());
    }

    #[test]
    fn proposals_and_votes_must_be_admitted() {
        let (signers, _set, mut hubs) = setup(4);
        let block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        let outsider = HybridConsensusSigner::from_seeds([9u8; 32], [0x99; 32]);
        let envelope =
            ChainSyncEnvelopeV5::seal(&outsider, ChainSyncMsgV5::Proposal(ProposalMsgV5 { block }))
                .unwrap();
        assert!(matches!(
            hubs[0].ingest(&serde_json::to_vec(&envelope).unwrap()),
            IngestOutcome::Rejected(_)
        ));
    }

    #[test]
    fn certified_block_is_accepted_by_a_late_hub() {
        let (signers, set, mut hubs) = setup(4);
        let block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        let envelope = ChainSyncEnvelopeV5::seal(
            &signers[0],
            ChainSyncMsgV5::Proposal(ProposalMsgV5 {
                block: block.clone(),
            }),
        )
        .unwrap();
        for hub in hubs.iter_mut() {
            hub.ingest(&serde_json::to_vec(&envelope).unwrap());
        }
        for signer in &signers[1..] {
            let vote = VoteMsgV5 {
                chain_id: CHAIN_ID.to_string(),
                header: block.header.clone(),
                observed_ms: 1_001,
                endorsement: signer.sign_header_at(&block.header, 1_001).unwrap(),
            };
            let envelope = ChainSyncEnvelopeV5::seal(signer, ChainSyncMsgV5::Vote(vote)).unwrap();
            for hub in hubs.iter_mut() {
                hub.ingest(&serde_json::to_vec(&envelope).unwrap());
            }
        }
        let committed = hubs[0].ledger().latest_block().clone();
        assert_eq!(committed.header.hybrid_signatures.len(), 3);
        let refs: Vec<&HybridConsensusSigner> = signers.iter().collect();
        let fresh_ledger =
            SovereignLedgerV5::create_genesis(CHAIN_ID, set, &refs, 1_000, None).unwrap();
        let mut fresh = ChainSyncHubV5::new(fresh_ledger);
        let cert =
            ChainSyncEnvelopeV5::seal(&signers[0], ChainSyncMsgV5::CertifiedBlock(committed))
                .unwrap();
        assert!(matches!(
            fresh.ingest(&serde_json::to_vec(&cert).unwrap()),
            IngestOutcome::Committed { .. }
        ));
    }

    #[test]
    fn votes_must_extend_the_local_tip() {
        let (signers, _set, mut hubs) = setup(4);
        let block = hubs[0]
            .ledger()
            .propose_block(&signers[0], vec![], 1_001, None)
            .unwrap();
        let mut header = block.header;
        header.prev_block_hash = [0xbb; 32];
        let vote = VoteMsgV5 {
            chain_id: CHAIN_ID.to_string(),
            observed_ms: 1_001,
            endorsement: signers[1].sign_header_at(&header, 1_001).unwrap(),
            header,
        };
        let envelope = ChainSyncEnvelopeV5::seal(&signers[1], ChainSyncMsgV5::Vote(vote)).unwrap();
        assert!(matches!(
            hubs[0].ingest(&serde_json::to_vec(&envelope).unwrap()),
            IngestOutcome::Rejected(_)
        ));
    }

    /// Adds endorsements at the header time, so the median equals it.
    fn certify(
        mut block: CipherChainBlockV5,
        signers: &[&HybridConsensusSigner],
    ) -> CipherChainBlockV5 {
        for signer in signers {
            let id = signer.validator_id();
            if block
                .header
                .hybrid_signatures
                .iter()
                .any(|sig| sig.validator == id)
            {
                continue;
            }
            let sig = signer.sign_header(&block.header).unwrap();
            block.header.hybrid_signatures.push(sig);
        }
        block
            .header
            .hybrid_signatures
            .sort_by_key(|sig| sig.validator);
        block
    }

    /// Fleet history on `genesis`: blocks 1..=4. Block 2 rotates
    /// `signers[3]` out for `joiner`, and blocks 3 and 4 carry the joiner's
    /// endorsement, so they verify only under the rotated set.
    fn history_with_rotation(
        genesis: &SovereignLedgerV5,
        signers: &[HybridConsensusSigner],
        joiner: &HybridConsensusSigner,
    ) -> (Vec<CipherChainBlockV5>, ValidatorSetV5) {
        let mut fleet = genesis.clone();
        let rotated_keys = vec![
            signers[0].validator_key(),
            signers[1].validator_key(),
            signers[2].validator_key(),
            joiner.validator_key(),
        ];
        let rotated = ValidatorSetV5::new(rotated_keys.clone()).unwrap();
        for height in 1..=4u64 {
            let rotation = (height == 2).then(|| rotated_keys.clone());
            let block = fleet
                .propose_block(&signers[0], vec![], 1_000 + height, rotation)
                .unwrap();
            let quorum = if height <= 2 {
                [&signers[0], &signers[1], &signers[2]]
            } else {
                [&signers[0], &signers[1], joiner]
            };
            fleet.commit_block(certify(block, &quorum)).unwrap();
        }
        (fleet.blocks()[1..].to_vec(), rotated)
    }

    #[test]
    fn late_hub_catches_up_across_a_rotation() {
        let (signers, _set, mut hubs) = setup(4);
        let joiner = HybridConsensusSigner::from_seeds([5u8; 32], [0x85; 32]);
        let genesis = hubs[0].ledger().clone();
        let (blocks, rotated) = history_with_rotation(&genesis, &signers, &joiner);
        let late = &mut hubs[1];

        // The certified tip alone is out of reach.
        let tip = ChainSyncEnvelopeV5::seal(
            &signers[0],
            ChainSyncMsgV5::CertifiedBlock(blocks[3].clone()),
        )
        .unwrap();
        assert!(matches!(
            late.ingest(&serde_json::to_vec(&tip).unwrap()),
            IngestOutcome::NeedCatchup {
                height: 4,
                latest: 0
            }
        ));

        assert_eq!(late.catch_up(blocks.clone()).unwrap(), 4);
        assert_eq!(
            late.ledger().latest_block().header.block_hash(),
            blocks[3].header.block_hash()
        );
        assert_eq!(late.ledger().validator_set().set_hash(), rotated.set_hash());
        // A repeated window is a no-op.
        assert_eq!(late.catch_up(blocks).unwrap(), 4);

        // Live consensus continues under the rotated set: the joiner's vote
        // completes the quorum for height 5.
        let next = late
            .ledger()
            .propose_block(&signers[0], vec![], 2_000, None)
            .unwrap();
        let proposal = ChainSyncEnvelopeV5::seal(
            &signers[0],
            ChainSyncMsgV5::Proposal(ProposalMsgV5 {
                block: next.clone(),
            }),
        )
        .unwrap();
        assert!(matches!(
            late.ingest(&serde_json::to_vec(&proposal).unwrap()),
            IngestOutcome::ProposalAccepted { .. }
        ));
        let mut last = None;
        for signer in [&signers[1], &joiner] {
            let vote = VoteMsgV5 {
                chain_id: CHAIN_ID.to_string(),
                header: next.header.clone(),
                observed_ms: 2_000,
                endorsement: signer.sign_header_at(&next.header, 2_000).unwrap(),
            };
            let envelope = ChainSyncEnvelopeV5::seal(signer, ChainSyncMsgV5::Vote(vote)).unwrap();
            last = Some(late.ingest(&serde_json::to_vec(&envelope).unwrap()));
        }
        assert!(matches!(
            last,
            Some(IngestOutcome::Committed { height: 5, .. })
        ));
    }

    #[test]
    fn catch_up_rejects_gaps_missing_quorum_and_forks() {
        let (signers, _set, mut hubs) = setup(4);
        let joiner = HybridConsensusSigner::from_seeds([5u8; 32], [0x85; 32]);
        let outsider = HybridConsensusSigner::from_seeds([6u8; 32], [0x86; 32]);
        let genesis = hubs[0].ledger().clone();
        let (blocks, _rotated) = history_with_rotation(&genesis, &signers, &joiner);
        let late = &mut hubs[1];

        // A gap: block 2 without block 1.
        assert!(matches!(
            late.catch_up(blocks[1..].to_vec()),
            Err(ChainError::InvalidHeight {
                expected: 1,
                found: 2
            })
        ));
        assert_eq!(late.ledger().height(), 0);

        // Endorsements from keys outside the derived set do not count.
        let mut foreign = blocks[0].clone();
        let proposer = foreign.header.proposer;
        foreign
            .header
            .hybrid_signatures
            .retain(|sig| sig.validator == proposer);
        let foreign = certify(foreign, &[&joiner, &outsider]);
        assert!(late.catch_up(vec![foreign]).is_err());
        assert_eq!(late.ledger().height(), 0);

        // Partial progress is kept: block 1 commits, and block 2 with only
        // the proposer's endorsement stops the run.
        let mut below_quorum = blocks[1].clone();
        below_quorum
            .header
            .hybrid_signatures
            .retain(|sig| sig.validator == proposer);
        assert!(matches!(
            late.catch_up(vec![blocks[0].clone(), below_quorum]),
            Err(ChainError::InsufficientQuorum { .. })
        ));
        assert_eq!(late.ledger().height(), 1);

        // A different certified block at a held height is a fork.
        let fork = certify(
            genesis
                .propose_block(&signers[0], vec![], 1_500, None)
                .unwrap(),
            &[&signers[0], &signers[1], &signers[2]],
        );
        assert_ne!(fork.header.block_hash(), blocks[0].header.block_hash());
        assert!(matches!(
            late.catch_up(vec![fork]),
            Err(ChainError::ForkDetected { height: 1, .. })
        ));
        assert_eq!(
            late.ledger().latest_block().header.block_hash(),
            blocks[0].header.block_hash()
        );
    }
}
