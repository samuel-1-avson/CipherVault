//! Multi-party v5 activation ceremony, operator side (CHAIN-06 slice C,
//! ADR-020): export this operator's v5 validator key for the new set, and
//! sign an activation proposal checked against the operator's own v4
//! replica, under its v5 vote lock.

use std::path::Path;

use ciphervault_chain::{
    ActivationBaseV5, ActivationProposalV5, HybridBlockSignature, SovereignLedger, ValidatorKey,
    MAX_PROPOSAL_CLOCK_SKEW_MS, SOVEREIGN_CHAIN_ID_STR, V5_GENESIS_VALIDATORS_FILE,
};

use crate::state::{
    load_or_create_chain_signer_v5, lock_vote_v5_in, V5_VALIDATOR_SEED_FILE, V5_VALIDATOR_SEED_LEN,
};

/// Marks a v4 replica adopted from a certified tip whose history is not
/// backfilled yet (the v4 ledger's tip snapshot).
const V4_TIP_SNAPSHOT_FILE: &str = "tip.json";

/// Whether this operator holds a v5 consensus seed. A seed of the wrong
/// length is an error: it is never replaced.
fn v5_seed_present(data_dir: &Path) -> Result<bool, String> {
    let path = data_dir.join(V5_VALIDATOR_SEED_FILE);
    match std::fs::metadata(&path) {
        Ok(meta) if meta.len() == V5_VALIDATOR_SEED_LEN as u64 => Ok(true),
        Ok(meta) => Err(format!(
            "{} holds {} bytes, not {V5_VALIDATOR_SEED_LEN}; refusing to use or replace it",
            path.display(),
            meta.len()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{} is unreadable: {e}", path.display())),
    }
}

/// This operator's v5 validator key, for pinning in an activation, genesis
/// or rotation set. Creates the consensus seed on first use, as the daemon
/// does on start, so the key exported here is the key the daemon signs with.
pub fn chain_validator_key_v5(data_dir: &Path) -> Result<ValidatorKey, String> {
    v5_seed_present(data_dir)?;
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    Ok(load_or_create_chain_signer_v5(data_dir).validator_key())
}

/// Signs `proposal` as this operator's endorsement of the v5 activation
/// block (ADR-020). Refuses, before anything is written, unless:
///
/// - the proposal is for this operator's chain id;
/// - the operator holds no v5 chain yet, and a complete v4 replica (not a
///   tip adopted without its history) that verifies;
/// - the proposal is exactly the activation of that replica's tip
///   ([`ActivationProposalV5::check`]);
/// - its unsigned activation hash is `agreed_activation_hash`, the hash the
///   members confirmed out of band. It commits to the set, the parent, the
///   imported state, the proposer and the timestamp. A coordinator can then
///   neither slip in another set nor hand out variants: a v5 signature
///   covers the header without its timestamp, so signatures on two
///   proposals that differ only in time would combine into either block
///   under the median rule;
/// - its timestamp is not beyond the allowed clock skew of `now_ms`;
/// - the operator already has a v5 key, and that key is a member.
///
/// The v5 vote lock is then written for the activation height, so this
/// operator signs at most one activation block per height, and never one
/// at a height it already voted at. Signing the same activation again is
/// allowed.
pub fn sign_chain_activation_v5(
    data_dir: &Path,
    proposal: &ActivationProposalV5,
    agreed_activation_hash: &[u8; 32],
    now_ms: u64,
) -> Result<HybridBlockSignature, String> {
    if proposal.chain_id != SOVEREIGN_CHAIN_ID_STR
        || proposal.header.chain_id != SOVEREIGN_CHAIN_ID_STR
    {
        return Err(format!(
            "the proposal's chain id {:?} is not this operator's chain id {SOVEREIGN_CHAIN_ID_STR:?}",
            proposal.chain_id
        ));
    }
    let chain_dir = data_dir.join("chain");
    if chain_dir.join(V5_GENESIS_VALIDATORS_FILE).exists() {
        return Err(
            "this operator already holds a v5 chain; an activation extends a v4 replica"
                .to_string(),
        );
    }
    if chain_dir.join(V4_TIP_SNAPSHOT_FILE).exists() {
        return Err(
            "the v4 replica was adopted from a certified tip and lacks its history; \
             let it backfill before signing"
                .to_string(),
        );
    }
    let v4_set = SovereignLedger::read_genesis_validators(&chain_dir)
        .map_err(|e| format!("unreadable v4 genesis validator record: {e}"))?
        .ok_or_else(|| {
            format!(
                "no v4 replica at {} (no genesis validator record)",
                chain_dir.display()
            )
        })?;
    let v4 = SovereignLedger::open(SOVEREIGN_CHAIN_ID_STR, v4_set, &chain_dir)
        .map_err(|e| format!("the v4 replica does not verify: {e}"))?;
    let set = proposal
        .check(&ActivationBaseV5::from_v4(&v4))
        .map_err(|e| e.to_string())?;
    let activation_hash = proposal.header.block_hash();
    if &activation_hash != agreed_activation_hash {
        return Err(format!(
            "the proposal's activation hash {} is not the agreed {}",
            hex::encode(activation_hash),
            hex::encode(agreed_activation_hash)
        ));
    }
    let latest = now_ms.saturating_add(MAX_PROPOSAL_CLOCK_SKEW_MS);
    if proposal.header.timestamp_ms > latest {
        return Err(format!(
            "the activation timestamp {} is more than {MAX_PROPOSAL_CLOCK_SKEW_MS} ms in the \
             future of this operator's clock ({now_ms})",
            proposal.header.timestamp_ms
        ));
    }
    if !v5_seed_present(data_dir)? {
        return Err(format!(
            "no v5 validator key ({V5_VALIDATOR_SEED_FILE}) in {}; export it with \
             `chain-v5-key` and pin it in the set first",
            data_dir.display()
        ));
    }
    let signer = load_or_create_chain_signer_v5(data_dir);
    if !set.contains_id(&signer.validator_id()) {
        return Err(format!(
            "this operator's v5 key {} is not a member of the proposed set",
            hex::encode(signer.validator_id())
        ));
    }
    lock_vote_v5_in(data_dir, proposal.header.height, &activation_hash)?;
    signer
        .sign_header(&proposal.header)
        .map_err(|e| format!("signing the activation failed: {e}"))
}
