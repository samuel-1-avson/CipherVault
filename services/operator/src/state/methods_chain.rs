//! OperatorState: Chain admission, constructors, and sovereign hub sync.

use super::*;
use crate::receipt_suite::ReceiptSuite;

impl OperatorState {
    pub fn admit_chain_envelope(&self, envelope: &ChainSyncEnvelope) -> ChainAdmission {
        let slot = lock_or_recover(&self.chain_sync, "chain_sync");
        let Some(set) = slot.validators.as_ref() else {
            return ChainAdmission::Ignore;
        };
        let msg = match envelope.open(set) {
            Ok(msg) => msg.clone(),
            Err(e) => return ChainAdmission::Reject(e.to_string()),
        };
        if msg.chain_id() != SOVEREIGN_CHAIN_ID_STR {
            return ChainAdmission::Ignore;
        }
        ChainAdmission::Admitted {
            sender: envelope.validator,
            msg,
        }
    }

    pub fn new(operator_id: String, data_dir: PathBuf, signing_key: SigningKey) -> Self {
        Self::new_with_security(
            operator_id,
            data_dir,
            signing_key,
            OperatorSecurityConfig::from_env(),
        )
    }

    pub fn new_with_security(
        operator_id: String,
        data_dir: PathBuf,
        signing_key: SigningKey,
        security: OperatorSecurityConfig,
    ) -> Self {
        Self::new_with_options(
            operator_id,
            data_dir,
            signing_key,
            security,
            crate::log_store::LogConfig::from_env(),
            crate::witness_store::WitnessConfig::from_env(),
        )
    }

    /// Full constructor: security policy plus transparency-log and witness
    /// config (ADR-014 Phases 2 and 3). The log origin and witness name
    /// are fixed at construction because they are pinned on first open.
    pub fn new_with_options(
        operator_id: String,
        data_dir: PathBuf,
        signing_key: SigningKey,
        security: OperatorSecurityConfig,
        log_config: crate::log_store::LogConfig,
        witness_config: crate::witness_store::WitnessConfig,
    ) -> Self {
        fs::create_dir_all(data_dir.join("objects")).expect("operator data dir must be creatable");
        fs::create_dir_all(data_dir.join("recovery")).expect("operator data dir must be creatable");
        fs::create_dir_all(data_dir.join("leases")).expect("operator data dir must be creatable");
        let ml_dsa_seed = load_or_create_operator_ml_dsa_seed(&data_dir);
        let hybrid_signing_key = ciphervault_crypto::pq::HybridSigningKey::from_seeds(
            signing_key.to_bytes(),
            ml_dsa_seed,
        );
        let chain_signer_v5 = load_or_create_chain_signer_v5(&data_dir);

        let mut state = Self {
            operator_id,
            signing_key,
            hybrid_signing_key,
            receipt_suite: ReceiptSuite::Legacy,
            data_dir,
            security,
            identity_lock: Mutex::new(()),
            event_lock: Mutex::new(()),
            io_stripes: (0..IO_STRIPE_COUNT)
                .map(|_| Mutex::new(()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            recovery_auth_cache: Mutex::new(super::methods_recovery::RecoveryAuthCache::default()),
            metrics: OperatorMetrics::new(),
            challenges: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            session_keys: Mutex::new(HashMap::new()),
            session_vaults: Mutex::new(HashMap::new()),
            session_bindings: Mutex::new(HashMap::new()),
            enrolled_identities: Mutex::new(Vec::new()),
            peer_routing_table: Mutex::new(HashMap::new()),
            peer_membership: Mutex::new(HashMap::new()),
            membership_persisted_utc: AtomicU64::new(0),
            spent_invites: Mutex::new(HashMap::new()),
            admissions: Mutex::new(Vec::new()),
            join_requests: Mutex::new(Vec::new()),
            approval_challenges: Mutex::new(HashMap::new()),
            voucher_ledger: Mutex::new(VoucherLedger::new(u64::MAX)),
            voucher_ledger_failed: AtomicBool::new(false),
            vouchers_required: AtomicBool::new(false),
            repair_budget: Mutex::new(TokenBucket::new(DEFAULT_REPAIR_BUDGET_PER_SEC)),
            swarm_handle: Mutex::new(None),
            chain_sync: Mutex::new(ChainSyncSlot::default()),
            chain_sync_v5: Mutex::new(ChainSyncSlotV5::default()),
            chain_signer_v5,
            transparency_log: None,
            transparency_log_error: None,
            witness: std::sync::Arc::new(crate::witness_api::WitnessService::disabled()),
        };
        state.open_transparency_log(&log_config);
        state.open_witness(&witness_config);
        state.load_enrolled_identities();
        state.load_sessions();
        state.load_challenges();
        // Membership first: route retention at load reads each peer's
        // last verified proof of life (see `route_is_fresh`).
        state.load_peer_membership();
        state.load_peer_routing_table();
        state.load_spent_invites();
        state.load_admissions();
        state.load_join_requests();
        state.load_approval_challenges();
        state.load_voucher_ledger();
        state.load_v5_chain_on_start();
        state
    }

    /// Selects the receipt signature suite before the state is shared.
    /// `main` applies `CIPHERVAULT_RECEIPT_SUITE` here; tests set it
    /// explicitly rather than touching process environment.
    pub fn with_receipt_suite(mut self, suite: ReceiptSuite) -> Self {
        self.receipt_suite = suite;
        self
    }

    /// Stores the live swarm handle at boot (dual mode only).
    pub fn set_swarm_handle(&self, handle: SwarmHandle) {
        *lock_or_recover(&self.swarm_handle, "swarm_handle") = Some(handle);
    }

    /// Clones the live swarm handle, if P2P is enabled on this node.
    pub fn swarm_handle(&self) -> Option<SwarmHandle> {
        lock_or_recover(&self.swarm_handle, "swarm_handle").clone()
    }

    /// Installs the fleet validator set authorizing chain-sync gossip. Opens
    /// the hub replica from `data_dir/chain` when blocks are present
    /// (complete when no tip snapshot lingers); otherwise the hub is
    /// created on the first adopted certified tip.
    pub fn set_chain_validators(&self, validators: ValidatorSet) {
        let mut slot = lock_or_recover(&self.chain_sync, "chain_sync");
        let dir = self.data_dir.join("chain");
        if dir.join("blocks").exists() {
            if let Ok(ledger) =
                SovereignLedger::open(SOVEREIGN_CHAIN_ID_STR, validators.clone(), &dir)
            {
                let mut hub = ChainSyncHub::new(ledger);
                if dir.join("tip.json").exists() {
                    hub.mark_syncing();
                }
                // Trust the chain over the file: replay derives in-band
                // rotations, so admission must follow the derived set. The
                // file remains the seed for fresh chains and the human's
                // declared intent.
                slot.validators = Some(hub.ledger().validator_set().clone());
                slot.hub = Some(hub);
                return;
            }
        }
        slot.validators = Some(validators);
    }

    /// Feeds an admitted chain message to the hub replica, adopting the
    /// first certified tip when no hub exists yet. `sender` is the envelope
    /// sealer (the hub re-verifies endorsements cryptographically and
    /// rejects relayed votes). Returns the hub outcome.
    pub fn ingest_chain_msg(
        &self,
        sender: [u8; 32],
        msg: ciphervault_chain::sync::ChainSyncMsg,
    ) -> ciphervault_chain::sync::IngestOutcome {
        use ciphervault_chain::sync::{ChainSyncHub, IngestOutcome};
        let mut slot = lock_or_recover(&self.chain_sync, "chain_sync");
        if slot.hub.is_none() {
            let (Some(validators), ciphervault_chain::sync::ChainSyncMsg::CertifiedBlock(block)) =
                (slot.validators.clone(), &msg)
            else {
                return IngestOutcome::Rejected(
                    "no chain replica yet: only certified tips bootstrap".to_string(),
                );
            };
            let dir = self.data_dir.join("chain");
            match ChainSyncHub::adopt_tip(
                SOVEREIGN_CHAIN_ID_STR,
                validators,
                block.clone(),
                Some(dir),
            ) {
                Ok(hub) => {
                    let height = hub.ledger().height();
                    let hash = hex::encode(hub.ledger().latest_block().header.block_hash());
                    // A rotation carried by the adopted tip is already
                    // applied: admission follows the chain from here on.
                    slot.validators = Some(hub.ledger().validator_set().clone());
                    slot.hub = Some(hub);
                    return IngestOutcome::Committed { height, hash };
                }
                Err(e) => {
                    return IngestOutcome::Rejected(format!("tip adoption failed: {e}"));
                }
            }
        }
        let hub = slot.hub.as_mut().expect("hub present");
        let outcome = hub.ingest_msg(sender, &msg);
        // Rotations commit through the hub: admission follows the chain,
        // not the operator's (possibly stale) configured file.
        if matches!(
            outcome,
            ciphervault_chain::sync::IngestOutcome::Committed { .. }
        ) {
            slot.validators = Some(hub.ledger().validator_set().clone());
        }
        outcome
    }

    /// Rebuilds the hub replica from backfilled blocks (marks complete).
    /// `genesis` is the set the serving peer says certified block 0; `None`
    /// (legacy peers) falls back to the hub's current set, which verifies
    /// block 0 only when no rotation ever happened. Both the blocks and the
    /// set are untrusted: the hub accepts them only if they contain its own
    /// tip and derive its trusted validator set there (review CC-05), so a
    /// lying peer cannot replace the replica or change admission.
    pub fn chain_backfill(
        &self,
        blocks: Vec<ciphervault_chain::CipherChainBlock>,
        genesis: Option<ciphervault_chain::ValidatorSet>,
    ) -> Result<(), String> {
        let mut slot = lock_or_recover(&self.chain_sync, "chain_sync");
        let hub = slot.hub.as_mut().ok_or("no chain hub".to_string())?;
        let genesis_set = genesis.unwrap_or_else(|| hub.ledger().validator_set().clone());
        hub.backfill(blocks, genesis_set)
            .map_err(|e| e.to_string())?;
        // Replay may have applied rotations: admission follows the chain.
        slot.validators = Some(hub.ledger().validator_set().clone());
        Ok(())
    }

    /// Hub replica height, if a hub exists (adopted or full).
    pub fn chain_hub_height(&self) -> Option<u64> {
        let slot = lock_or_recover(&self.chain_sync, "chain_sync");
        slot.hub.as_ref().map(|hub| hub.ledger().height())
    }

    /// Whether the hub replica holds genesis-anchored history.
    pub fn chain_hub_complete(&self) -> bool {
        let slot = lock_or_recover(&self.chain_sync, "chain_sync");
        slot.hub
            .as_ref()
            .map(|hub| hub.is_complete())
            .unwrap_or(false)
    }

    /// Backfill target when the hub exists but is unanchored; `None` when
    /// complete or absent. Single-flight is enforced by the event loop.
    pub fn chain_needs_backfill(&self) -> Option<u64> {
        let slot = lock_or_recover(&self.chain_sync, "chain_sync");
        let hub = slot.hub.as_ref()?;
        if hub.is_complete() {
            None
        } else {
            Some(hub.ledger().height())
        }
    }

    /// Serves a chain catch-up window from the hub replica. Returns the
    /// blocks, the earliest locally held height (tip snapshot when
    /// unbackfilled, genesis otherwise), and the genesis validator set that
    /// certified block 0 (disk record when present, else the hub's current
    /// set — which authenticates block 0 exactly when no rotation ever
    /// happened, since verification itself fails closed otherwise).
    pub fn chain_block_range(
        &self,
        from_height: u64,
        limit: u64,
    ) -> (
        Vec<ciphervault_chain::CipherChainBlock>,
        u64,
        Option<Vec<[u8; 32]>>,
    ) {
        let slot = lock_or_recover(&self.chain_sync, "chain_sync");
        let Some(hub) = slot.hub.as_ref() else {
            return (Vec::new(), 0, None);
        };
        let limit = (limit.min(256)) as usize;
        let mut blocks = Vec::new();
        let mut height = from_height;
        while blocks.len() < limit {
            match hub.ledger().block_at_height(height) {
                Some(block) => {
                    blocks.push(block.clone());
                    height += 1;
                }
                None => break,
            }
        }
        let genesis = self
            .chain_genesis_validators()
            .map(|set| set.validators().to_vec());
        (blocks, hub.ledger().earliest_height(), genesis)
    }

    /// The validator set that certified block 0: the on-disk genesis record
    /// when present, else the hub's current set (correct exactly when no
    /// rotation ever happened; otherwise backfill verification fails
    /// closed on block 0 and the peer must upgrade).
    pub fn chain_genesis_validators(&self) -> Option<ciphervault_chain::ValidatorSet> {
        let dir = self.data_dir.join("chain");
        match ciphervault_chain::SovereignLedger::read_genesis_validators(&dir) {
            Ok(Some(set)) => Some(set),
            _ => {
                let slot = lock_or_recover(&self.chain_sync, "chain_sync");
                slot.hub
                    .as_ref()
                    .map(|hub| hub.ledger().validator_set().clone())
            }
        }
    }

    /// Installs the CVSP v5 validator set. When a v5 chain directory is
    /// present it is opened as the operator's replica; otherwise the set is
    /// remembered for future v5 genesis/load.
    pub fn set_chain_validators_v5(&self, validators: ValidatorSetV5) {
        let mut slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let dir = self.data_dir.join("chain");
        if dir.join("blocks").exists() {
            if let Ok(ledger) =
                ciphervault_chain::SovereignLedgerV5::load(SOVEREIGN_CHAIN_ID_STR, dir.clone())
            {
                let hub = ChainSyncHubV5::new(ledger);
                slot.validators = Some(hub.ledger().validator_set().clone());
                slot.hub = Some(hub);
                return;
            }
        }
        slot.validators = Some(validators);
    }

    /// Verifies a v5 gossip envelope against the installed v5 set.
    pub fn admit_chain_envelope_v5(
        &self,
        envelope: &ciphervault_chain::ChainSyncEnvelopeV5,
    ) -> ChainAdmissionV5 {
        let slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let Some(set) = slot.validators.as_ref() else {
            return ChainAdmissionV5::Ignore;
        };
        let msg = match envelope.open(set) {
            Ok(msg) => msg.clone(),
            Err(e) => return ChainAdmissionV5::Reject(e.to_string()),
        };
        if msg.chain_id() != SOVEREIGN_CHAIN_ID_STR {
            return ChainAdmissionV5::Ignore;
        }
        ChainAdmissionV5::Admitted {
            sender: envelope.validator,
            msg,
        }
    }

    /// Feeds an admitted v5 message to the v5 hub. A proposal the replica
    /// cannot check yet, because it is ahead of the tip or there is no
    /// replica, is kept for `replay_deferred_chain_v5` (ADR-018).
    pub fn ingest_chain_msg_v5(
        &self,
        sender: [u8; 32],
        msg: ciphervault_chain::ChainSyncMsgV5,
    ) -> ciphervault_chain::sync::IngestOutcome {
        use ciphervault_chain::sync::IngestOutcome;
        use ciphervault_chain::ChainSyncMsgV5;
        let mut guard = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let slot = &mut *guard;
        let Some(hub) = slot.hub.as_mut() else {
            if let ChainSyncMsgV5::Proposal(proposal) = msg {
                slot.deferred_proposals
                    .defer(wall_clock_ms(), None, sender, proposal.block);
            }
            return IngestOutcome::Rejected(
                "no v5 chain replica: initialize the v5 chain first".to_string(),
            );
        };
        let tip = hub.ledger().height();
        let outcome = hub.ingest_msg(sender, &msg);
        if matches!(outcome, IngestOutcome::Committed { .. }) {
            slot.validators = Some(hub.ledger().validator_set().clone());
        }
        if let (IngestOutcome::NeedCatchup { .. }, ChainSyncMsgV5::Proposal(proposal)) =
            (&outcome, msg)
        {
            slot.deferred_proposals
                .defer(wall_clock_ms(), Some(tip), sender, proposal.block);
        }
        outcome
    }

    /// Loads a v5 chain directory on operator start when its genesis file is
    /// present. The v5 suite is opt-in; a v4 chain continues to load through
    /// the legacy path.
    pub fn load_v5_chain_on_start(&self) {
        let dir = self.data_dir.join("chain");
        let path = dir.join("genesis_validators_v5.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return;
        };
        let Ok(keys) = serde_json::from_str::<Vec<ciphervault_chain::ValidatorKey>>(&raw) else {
            return;
        };
        if let Ok(set) = ValidatorSetV5::new(keys) {
            self.set_chain_validators_v5(set);
        }
    }

    /// v5 hub height, if a v5 replica exists.
    pub fn chain_hub_height_v5(&self) -> Option<u64> {
        let slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        slot.hub.as_ref().map(|hub| hub.ledger().height())
    }

    /// Serves a v5 catch-up window: committed blocks from `from_height` in
    /// height order, at most `limit` and at most
    /// [`crate::swarm::behaviour::CHAIN_BLOCKS_V5_WINDOW`]. Empty without a
    /// v5 replica.
    pub fn chain_block_range_v5(
        &self,
        from_height: u64,
        limit: u64,
    ) -> Vec<ciphervault_chain::CipherChainBlockV5> {
        let slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let Some(hub) = slot.hub.as_ref() else {
            return Vec::new();
        };
        let limit = limit.min(crate::swarm::behaviour::CHAIN_BLOCKS_V5_WINDOW) as usize;
        let blocks = hub.ledger().blocks();
        let start = blocks.partition_point(|block| block.header.height < from_height);
        blocks[start..].iter().take(limit).cloned().collect()
    }

    /// Applies a v5 catch-up window fetched from a peer (CHAIN-05). The
    /// blocks are untrusted: the hub commits only blocks that extend its tip
    /// under a quorum of the set derived from local history, and persists
    /// each one. Progress before a failing block is kept, since each block
    /// was certified on its own. Admission follows any rotation the window
    /// committed. Returns the new height.
    pub fn chain_catchup_v5(
        &self,
        blocks: Vec<ciphervault_chain::CipherChainBlockV5>,
    ) -> Result<u64, String> {
        let mut slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let Some(hub) = slot.hub.as_mut() else {
            return Err("no v5 chain replica".to_string());
        };
        let result = hub.catch_up(blocks).map_err(|e| e.to_string());
        let set = hub.ledger().validator_set().clone();
        slot.validators = Some(set);
        result
    }

    /// Serves a v5 bootstrap origin (CHAIN-05): this replica's
    /// activation-boundary state and its first blocks, at most one
    /// [`crate::swarm::behaviour::CHAIN_BLOCKS_V5_WINDOW`]. `None` without
    /// a v5 replica.
    pub fn chain_origin_v5(
        &self,
    ) -> Option<(
        ciphervault_chain::InitialStateV5,
        Vec<ciphervault_chain::CipherChainBlockV5>,
    )> {
        let blocks: Vec<_> = {
            let slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
            let hub = slot.hub.as_ref()?;
            let window = crate::swarm::behaviour::CHAIN_BLOCKS_V5_WINDOW as usize;
            hub.ledger().blocks().iter().take(window).cloned().collect()
        };
        let initial_state =
            ciphervault_chain::SovereignLedgerV5::read_initial_state(&self.data_dir.join("chain"))
                .ok()?;
        Some((initial_state, blocks))
    }

    /// Builds the v5 replica of an operator that holds no v5 history from a
    /// peer's origin (CHAIN-05). The served state and blocks are untrusted:
    /// the trust anchor is the set pinned from
    /// `chain/genesis_validators_v5.json`, the origin is verified against
    /// it before anything is written, and a chain directory that already
    /// holds blocks is refused. Admission then follows the set the origin
    /// derived. Returns the new height.
    ///
    /// Refused while a v4 validator set is installed: the v4 replica
    /// backfills into the same `chain/blocks`, and the two histories must
    /// never share it.
    pub fn chain_bootstrap_v5(
        &self,
        initial_state: ciphervault_chain::InitialStateV5,
        blocks: Vec<ciphervault_chain::CipherChainBlockV5>,
    ) -> Result<u64, String> {
        if lock_or_recover(&self.chain_sync, "chain_sync")
            .validators
            .is_some()
        {
            return Err(
                "v4 chain sync is configured on this chain directory; v5 bootstrap refused"
                    .to_string(),
            );
        }
        let mut slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        if slot.hub.is_some() {
            return Err("a v5 replica already exists; catch-up extends it".to_string());
        }
        let Some(pinned) = slot.validators.clone() else {
            return Err("no pinned v5 validator set".to_string());
        };
        let ledger = ciphervault_chain::SovereignLedgerV5::bootstrap(
            SOVEREIGN_CHAIN_ID_STR,
            pinned,
            initial_state,
            blocks,
            self.data_dir.join("chain"),
        )
        .map_err(|e| e.to_string())?;
        let height = ledger.height();
        let hub = ChainSyncHubV5::new(ledger);
        slot.validators = Some(hub.ledger().validator_set().clone());
        slot.hub = Some(hub);
        Ok(height)
    }

    /// Whether the v5 hub holds a complete replica.
    pub fn chain_hub_complete_v5(&self) -> bool {
        let slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        slot.hub
            .as_ref()
            .map(|hub| hub.is_complete())
            .unwrap_or(false)
    }

    /// This operator's v5 validator key, for pinning in a genesis,
    /// activation or rotation set. Public.
    pub fn chain_validator_key_v5(&self) -> ciphervault_chain::ValidatorKey {
        self.chain_signer_v5.validator_key()
    }

    /// Endorses a proposal this operator's v5 hub accepted (CHAIN-06,
    /// ADR-018) and returns the sealed vote to gossip on the v5 topic.
    ///
    /// Votes only as a member of the set the replica derived, on a complete
    /// replica, for a pending proposal at the next height that it has not
    /// already endorsed, whose time passes this operator's clock check
    /// (ADR-021 §3-4, `vote_time_v5`). The vote lock is written and synced
    /// before the endorsement is signed: one height, one block hash, also
    /// across restarts. The endorsement is at the proposal's own time. The
    /// vote is then applied to the local hub, where it may complete the
    /// certificate. `None` means no vote.
    pub fn chain_vote_v5(
        &self,
        height: u64,
        block_hash: [u8; 32],
    ) -> Option<ciphervault_chain::ChainSyncEnvelopeV5> {
        self.chain_vote_v5_arrived(height, block_hash, wall_clock_ms())
    }

    /// `chain_vote_v5` for a proposal that reached this operator at
    /// `arrival_ms`: for a kept proposal, when it was kept (ADR-021 §3).
    fn chain_vote_v5_arrived(
        &self,
        height: u64,
        block_hash: [u8; 32],
        arrival_ms: u64,
    ) -> Option<ciphervault_chain::ChainSyncEnvelopeV5> {
        use ciphervault_chain::sync::IngestOutcome;
        use ciphervault_chain::{ChainSyncEnvelopeV5, ChainSyncMsgV5, VoteMsgV5};
        let mut slot = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
        let hub = slot.hub.as_mut()?;
        let id = self.chain_signer_v5.validator_id();
        if !hub.is_complete()
            || height != hub.ledger().height() + 1
            || !hub.ledger().validator_set().contains_id(&id)
        {
            return None;
        }
        let header = hub.proposal(height, &block_hash)?.header.clone();
        // A pending proposal carries only its proposer's verified signature
        // (the hub refuses any other entry), so the proposer has endorsed;
        // anyone else has endorsed once its own vote is collected.
        let endorsed = header.proposer == id
            || hub
                .collector()
                .votes_for(height, &block_hash)
                .is_some_and(|votes| votes.contains_key(&id));
        if endorsed {
            return None;
        }
        // ADR-021: the block time is the proposer's, so check it against
        // this clock before anything is locked or signed. Endorsers are the
        // distinct members other than this one that endorsed here: the
        // proposer, plus every other collected vote.
        let now_ms = wall_clock_ms();
        let endorsers = 1 + hub
            .collector()
            .votes_for(height, &block_hash)
            .map(|votes| {
                votes
                    .keys()
                    .filter(|voter| **voter != id && **voter != header.proposer)
                    .count()
            })
            .unwrap_or(0);
        let set = hub.ledger().validator_set();
        if let Err(e) = super::vote_time_v5::vote_time_v5(
            header.timestamp_ms,
            arrival_ms.min(now_ms),
            now_ms,
            endorsers,
            set.len(),
            set.quorum_threshold(),
        ) {
            eprintln!("chain v5: no vote at height {height}: {e}");
            return None;
        }
        if let Err(e) = self.lock_vote_v5(height, &block_hash) {
            eprintln!("chain v5: no vote at height {height}: {e}");
            return None;
        }
        // The lock is written. If signing fails, a repeated copy of the
        // proposal retries the vote (`ingest_and_vote_chain_msg_v5`).
        let observed_ms = header.timestamp_ms;
        let endorsement = match self.chain_signer_v5.sign_header(&header) {
            Ok(endorsement) => endorsement,
            Err(e) => {
                eprintln!("chain v5: no vote at height {height}: signing failed: {e}");
                return None;
            }
        };
        let msg = ChainSyncMsgV5::Vote(VoteMsgV5 {
            chain_id: header.chain_id.clone(),
            header,
            observed_ms,
            endorsement,
        });
        let envelope = match ChainSyncEnvelopeV5::seal(&self.chain_signer_v5, msg.clone()) {
            Ok(envelope) => envelope,
            Err(e) => {
                eprintln!("chain v5: no vote at height {height}: sealing failed: {e}");
                return None;
            }
        };
        if matches!(hub.ingest_msg(id, &msg), IngestOutcome::Committed { .. }) {
            let set = hub.ledger().validator_set().clone();
            slot.validators = Some(set);
        }
        // Re-sent by the producer until the height is decided (ADR-019).
        slot.own_vote = Some(crate::chain_producer_v5::OwnMessageV5 {
            height,
            envelope: envelope.clone(),
            last_sent_ms: now_ms,
        });
        Some(envelope)
    }

    /// Applies an admitted v5 message, and votes when it is a proposal that
    /// is now pending: a new one, or a repeated copy of one this operator
    /// has not endorsed yet. The repeat retries a vote that failed before,
    /// for example on an unreadable lock; `chain_vote_v5` still sends at
    /// most one vote per height. Then replays any proposal kept while the
    /// replica was behind (`replay_deferred_chain_v5`). Returns the outcome
    /// for `msg` and every vote to publish. Gossip and the HTTP publish
    /// route use it.
    pub fn ingest_and_vote_chain_msg_v5(
        &self,
        sender: [u8; 32],
        msg: ciphervault_chain::ChainSyncMsgV5,
    ) -> (
        ciphervault_chain::sync::IngestOutcome,
        Vec<ciphervault_chain::ChainSyncEnvelopeV5>,
    ) {
        let (outcome, vote) = self.ingest_and_vote_one_chain_msg_v5(sender, msg, None);
        let mut votes: Vec<_> = vote.into_iter().collect();
        votes.extend(self.replay_deferred_chain_v5());
        (outcome, votes)
    }

    /// Replays the proposals this operator kept because they arrived ahead
    /// of its replica (ADR-018), once the replica has reached their parent
    /// by catch-up, bootstrap or commit. Each one goes through the hub's
    /// full checks against the replica as it is now, and gets a vote under
    /// the usual rules, its time judged by when it was kept (ADR-021 §3).
    /// Proposals for decided heights are dropped. Returns the votes to
    /// publish.
    pub fn replay_deferred_chain_v5(&self) -> Vec<ciphervault_chain::ChainSyncEnvelopeV5> {
        use ciphervault_chain::{ChainSyncMsgV5, ProposalMsgV5};
        let mut votes = Vec::new();
        loop {
            let (tip, ready) = {
                let mut guard = lock_or_recover(&self.chain_sync_v5, "chain_sync_v5");
                let slot = &mut *guard;
                let Some(hub) = slot.hub.as_ref() else {
                    return votes;
                };
                let tip = hub.ledger().height();
                (tip, slot.deferred_proposals.take_ready(tip))
            };
            if ready.is_empty() {
                return votes;
            }
            for kept in ready {
                let msg = ChainSyncMsgV5::Proposal(ProposalMsgV5 { block: kept.block });
                let (_, vote) =
                    self.ingest_and_vote_one_chain_msg_v5(kept.sender, msg, Some(kept.received_ms));
                votes.extend(vote);
            }
            // A replayed proposal can commit at once (its votes were already
            // collected), which may make the next kept height ready.
            if self.chain_hub_height_v5() == Some(tip) {
                return votes;
            }
        }
    }

    /// `arrival_ms` is when a kept proposal reached this operator; `None`
    /// means now.
    fn ingest_and_vote_one_chain_msg_v5(
        &self,
        sender: [u8; 32],
        msg: ciphervault_chain::ChainSyncMsgV5,
        arrival_ms: Option<u64>,
    ) -> (
        ciphervault_chain::sync::IngestOutcome,
        Option<ciphervault_chain::ChainSyncEnvelopeV5>,
    ) {
        use ciphervault_chain::sync::IngestOutcome;
        use ciphervault_chain::ChainSyncMsgV5;
        let proposal = match &msg {
            ChainSyncMsgV5::Proposal(proposal) => Some((
                proposal.block.header.height,
                proposal.block.header.block_hash(),
            )),
            _ => None,
        };
        let outcome = self.ingest_chain_msg_v5(sender, msg);
        let vote = match (&outcome, proposal) {
            (
                IngestOutcome::ProposalAccepted { .. } | IngestOutcome::Duplicate,
                Some((height, hash)),
            ) => self.chain_vote_v5_arrived(height, hash, arrival_ms.unwrap_or_else(wall_clock_ms)),
            _ => None,
        };
        (outcome, vote)
    }

    /// The height of this operator's v5 vote lock, if it holds one. An
    /// unreadable lock is an error, so callers refuse rather than endorse.
    /// A plain read for the producer's early check; `lock_vote_v5` checks
    /// again under the lock file before anything is signed.
    pub(super) fn vote_lock_height_v5(&self) -> Result<Option<u64>, String> {
        match fs::read(self.data_dir.join(V5_VOTE_LOCK_FILE)) {
            Ok(raw) => serde_json::from_slice::<VoteLockV5>(&raw)
                .map(|lock| Some(lock.height))
                .map_err(|e| format!("unreadable v5 vote lock: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("unreadable v5 vote lock: {e}")),
        }
    }

    /// Records the v5 vote lock before an endorsement is signed. Allowed:
    /// no lock yet, a lock at a lower height, or the same height and block
    /// hash. Anything else, and a lock that cannot be read, refuses. The
    /// read, check and write hold the lock file's exclusive lock, so two
    /// operator processes on one data directory cannot both pass.
    pub(super) fn lock_vote_v5(&self, height: u64, block_hash: &[u8; 32]) -> Result<(), String> {
        lock_vote_v5_in(&self.data_dir, height, block_hash)
    }
}

/// The operator's wall clock in Unix milliseconds.
fn wall_clock_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}

/// `OperatorState::lock_vote_v5` for the operator whose data directory is
/// `data_dir`. The activation ceremony (ADR-020) signs through it from a
/// separate process, so the daemon and the ceremony share one lock.
pub(crate) fn lock_vote_v5_in(
    data_dir: &std::path::Path,
    height: u64,
    block_hash: &[u8; 32],
) -> Result<(), String> {
    let path = data_dir.join(V5_VOTE_LOCK_FILE);
    let block_hash = hex::encode(block_hash);
    with_lock_file(&path, || {
        match fs::read(&path) {
            Ok(raw) => {
                let lock: VoteLockV5 = serde_json::from_slice(&raw)
                    .map_err(|e| format!("unreadable v5 vote lock: {e}"))?;
                if lock.height > height {
                    return Err(format!("already voted at height {}", lock.height));
                }
                if lock.height == height {
                    return if lock.block_hash == block_hash {
                        Ok(())
                    } else {
                        Err(format!(
                            "already voted for another block at height {height}"
                        ))
                    };
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("unreadable v5 vote lock: {e}")),
        }
        let bytes =
            serde_json::to_vec(&VoteLockV5 { height, block_hash }).map_err(|e| e.to_string())?;
        crate::log_store::write_atomic(&path, &bytes).map_err(|e| e.to_string())
    })
    .map_err(|e| format!("v5 vote lock file unavailable: {e}"))?
}

/// Runs `f` while holding an exclusive advisory lock on `<path>.lock`, and
/// waits for any other holder. Operator processes that share a data
/// directory, and threads within one, then serialize a read-check-write of
/// `path`. The lock is released when the file closes, also on a panic.
fn with_lock_file<T>(path: &std::path::Path, f: impl FnOnce() -> T) -> std::io::Result<T> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::path::PathBuf::from(name))?;
    file.lock()?;
    let out = f();
    drop(file);
    Ok(out)
}

/// The operator's v5 consensus seed (ADR-018): the Ed25519 seed, then the
/// ML-DSA-65 seed.
pub(crate) const V5_VALIDATOR_SEED_FILE: &str = "validator_v5.seed";

/// Length of [`V5_VALIDATOR_SEED_FILE`]: two 32-byte seeds.
pub(crate) const V5_VALIDATOR_SEED_LEN: usize = 64;

/// The v5 voter's lock (ADR-018). It sits beside the consensus seed, not in
/// `chain/`, so restoring the chain directory from a backup cannot erase it.
const V5_VOTE_LOCK_FILE: &str = "chain_vote_lock_v5.json";

/// The last height this operator endorsed in v5, and the block it endorsed.
#[derive(Serialize, Deserialize)]
struct VoteLockV5 {
    height: u64,
    block_hash: String,
}

/// Loads the operator's independent 32-byte ML-DSA seed, creating it with
/// owner-only permissions on first start. The seed is not derived from the
/// Ed25519 key: a compromise of the classical half must not yield the PQ half.
fn load_or_create_operator_ml_dsa_seed(data_dir: &std::path::Path) -> [u8; 32] {
    load_or_create_secret_seed(
        &data_dir.join("operator_mldsa.seed"),
        32,
        "operator ML-DSA seed",
    )
    .try_into()
    .expect("seed length is checked")
}

/// Loads the operator's v5 consensus key, creating its seed on first start.
/// It is independent of the operator identity keys: a compromise of the
/// key that signs receipts and leases does not grant consensus authority,
/// and the consensus key can rotate without changing the identity.
pub(crate) fn load_or_create_chain_signer_v5(
    data_dir: &std::path::Path,
) -> ciphervault_chain::HybridConsensusSigner {
    let seed = load_or_create_secret_seed(
        &data_dir.join(V5_VALIDATOR_SEED_FILE),
        V5_VALIDATOR_SEED_LEN,
        "operator v5 consensus seed",
    );
    let (ed25519_seed, ml_dsa_seed) = seed.split_at(32);
    ciphervault_chain::HybridConsensusSigner::from_seeds(
        ed25519_seed.try_into().expect("32-byte half"),
        ml_dsa_seed.try_into().expect("32-byte half"),
    )
}

/// Loads a secret seed of exactly `len` bytes, or creates one from fresh
/// randomness with owner-only permissions (temp file, fsync, rename, then a
/// directory sync). A file of the wrong length stops the operator rather
/// than replacing a key. The check and the creation hold the seed's lock
/// file, so processes starting together on an empty data directory end up
/// with one key: later ones wait and load it.
fn load_or_create_secret_seed(path: &std::path::Path, len: usize, what: &str) -> Vec<u8> {
    with_lock_file(path, || {
        if path.is_file() {
            restrict_existing_secret(path, what);
            let bytes = fs::read(path).unwrap_or_else(|e| panic!("{what} must be readable: {e}"));
            assert_eq!(bytes.len(), len, "{what} must be exactly {len} bytes");
            return bytes;
        }
        create_secret_seed(path, len, what)
    })
    .unwrap_or_else(|e| panic!("{what} lock file must be usable: {e}"))
}

/// Restricts an existing seed to its owner. On Unix a seed that group or
/// others could read is set to `0600` with a warning, because the key may
/// already have been copied; the operator stops if that fails. On Windows
/// the protected owner-only DACL is re-applied, best effort with a warning
/// like the operator identity key, since some filesystems have no ACLs.
fn restrict_existing_secret(path: &std::path::Path, what: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .unwrap_or_else(|e| panic!("{what} must be readable: {e}"))
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            eprintln!(
                "WARNING: {what} at {} was readable by other users (mode {:o}); \
                 restricting it to 0600. If anyone else had access, rotate this key.",
                path.display(),
                mode & 0o777
            );
            ciphervault_file_lock::lock_secret_file(path)
                .unwrap_or_else(|e| panic!("{what} must be restricted to its owner: {e}"));
        }
    }
    #[cfg(windows)]
    if let Err(e) = ciphervault_file_lock::lock_secret_file(path) {
        eprintln!(
            "WARNING: could not restrict {what} at {} to the current user ({e}); \
             anyone with disk access may read it.",
            path.display()
        );
    }
}

/// Writes a new random seed of `len` bytes to `path`. The caller holds the
/// seed's lock file and has checked that no seed exists.
fn create_secret_seed(path: &std::path::Path, len: usize, what: &str) -> Vec<u8> {
    let mut seed = Vec::with_capacity(len);
    while seed.len() < len {
        seed.extend_from_slice(&rand::random::<[u8; 32]>());
    }
    seed.truncate(len);
    let tmp = path.with_extension(format!("tmp-{}", rand::random::<u128>()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .unwrap_or_else(|e| panic!("{what} temp must be creatable: {e}"));
    {
        use std::io::Write as _;
        file.write_all(&seed)
            .unwrap_or_else(|e| panic!("{what} must be writable: {e}"));
    }
    file.sync_all()
        .unwrap_or_else(|e| panic!("{what} must fsync: {e}"));
    drop(file);
    #[cfg(windows)]
    ciphervault_file_lock::lock_secret_file(&tmp)
        .unwrap_or_else(|e| panic!("{what} ACL must be owner-only: {e:?}"));
    // Write-through on Windows; on Unix the directory entry is synced next.
    ciphervault_file_lock::atomic_replace(&tmp, path)
        .unwrap_or_else(|e| panic!("{what} must be persisted: {e}"));
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    ciphervault_file_lock::sync_directory(dir)
        .unwrap_or_else(|e| panic!("{what} directory must be synced: {e}"));
    seed
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cv-seed-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Operator processes starting together on an empty data directory end
    /// up with one key: the one on disk.
    #[test]
    fn concurrent_first_starts_agree_on_one_seed() {
        let dir = scratch("race");
        let path = dir.join("race.seed");
        let start = std::sync::Arc::new(std::sync::Barrier::new(8));
        let starts: Vec<_> = (0..8)
            .map(|_| {
                let (path, start) = (path.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    load_or_create_secret_seed(&path, 64, "race seed")
                })
            })
            .collect();
        let seeds: Vec<Vec<u8>> = starts.into_iter().map(|t| t.join().unwrap()).collect();
        let on_disk = fs::read(&path).unwrap();
        assert!(seeds.iter().all(|seed| *seed == on_disk));
        let _ = fs::remove_dir_all(&dir);
    }

    /// An existing seed that other users could read is restricted to its
    /// owner when it is loaded.
    #[cfg(unix)]
    #[test]
    fn an_exposed_seed_is_restricted_on_load() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("unix-mode");
        let path = dir.join("exposed.seed");
        fs::write(&path, [7u8; 32]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            load_or_create_secret_seed(&path, 32, "exposed seed"),
            [7u8; 32]
        );
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    /// On Windows an existing seed that others can read gets the protected
    /// owner-only DACL on load: one access entry, the current user's.
    #[cfg(windows)]
    #[test]
    fn an_exposed_seed_gets_the_owner_only_acl_on_load() {
        fn entries(path: &std::path::Path) -> usize {
            let query = std::process::Command::new("icacls")
                .arg(path)
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(query.status.success());
            String::from_utf8_lossy(&query.stdout).matches(":(").count()
        }
        let dir = scratch("win-acl");
        let path = dir.join("exposed.seed");
        fs::write(&path, [7u8; 32]).unwrap();
        // Everyone (S-1-1-0) may read it.
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-1-0:(R)"])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(grant.status.success());
        assert!(entries(&path) > 1);
        assert_eq!(
            load_or_create_secret_seed(&path, 32, "exposed seed"),
            [7u8; 32]
        );
        assert_eq!(entries(&path), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
