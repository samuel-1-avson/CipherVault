//! Multi-party CipherChain v5 activation ceremony (ADR-020), CLI side:
//! build the proposal from a v4 chain, and assemble the members'
//! signatures into the v5 chain. Operators sign with
//! `ciphervault-operator sign-chain-activation-v5`.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use ciphervault_chain::{
    ActivationBaseV5, ActivationProposalV5, HybridBlockSignature, SovereignLedger,
    SovereignLedgerV5, ValidatorKey,
};

/// Marks a v4 replica adopted from a certified tip whose history is not
/// backfilled yet (the v4 ledger's tip snapshot).
const V4_TIP_SNAPSHOT_FILE: &str = "tip.json";

/// Opens a complete v4 chain, verifying every block, and reads the tip and
/// state an activation extends. Nothing is created when the directory is
/// missing.
fn v4_base(v4_chain_dir: &str, chain_id: &str) -> Result<ActivationBaseV5> {
    let dir = Path::new(v4_chain_dir);
    if dir.join(V4_TIP_SNAPSHOT_FILE).exists() {
        bail!(
            "the v4 chain at {v4_chain_dir} was adopted from a certified tip and lacks its \
             history; backfill it first"
        );
    }
    let set = SovereignLedger::read_genesis_validators(dir)?
        .ok_or_else(|| anyhow!("no v4 chain at {v4_chain_dir} (no genesis validator record)"))?;
    let v4 = SovereignLedger::open(chain_id, set, dir)
        .with_context(|| format!("the v4 chain at {v4_chain_dir} does not verify"))?;
    Ok(ActivationBaseV5::from_v4(&v4))
}

/// Reads CVSP validator keys from files of hex keys, one or more per file.
fn read_validator_keys(paths: &[String]) -> Result<Vec<ValidatorKey>> {
    if paths.is_empty() {
        bail!("no validator key files; pass --validator-key-file for each member");
    }
    let mut raw = Vec::with_capacity(paths.len());
    for path in paths {
        raw.push(
            std::fs::read_to_string(path)
                .with_context(|| format!("failed to read validator key file {path}"))?,
        );
    }
    super::genesis_v5::parse_validator_keys(&raw.join(","))
}

fn parse_validator_id(raw: &str) -> Result<[u8; 32]> {
    hex::decode(raw.trim().trim_start_matches("0x"))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| anyhow!("--proposer must be a 32-byte validator id in hex"))
}

pub(crate) fn cmd_chain_activate_propose(
    v4_chain_dir: &str,
    validator_key_files: &[String],
    proposer: Option<&str>,
    timestamp_ms: u64,
    chain_id: &str,
    out_path: &str,
) -> Result<()> {
    let base = v4_base(v4_chain_dir, chain_id)?;
    let keys = read_validator_keys(validator_key_files)?;
    let proposer = proposer.map(parse_validator_id).transpose()?;
    let proposal = ActivationProposalV5::new(keys, proposer, timestamp_ms, &base)?;
    let set = proposal.validator_set()?;
    std::fs::write(out_path, serde_json::to_string_pretty(&proposal)?)
        .with_context(|| format!("failed to write proposal to {out_path}"))?;
    let header = &proposal.header;
    println!("CipherChain v5 activation proposal written to {out_path}");
    println!("  Chain ID:      {}", proposal.chain_id);
    println!(
        "  Parent:        {} {}",
        proposal.parent_height, proposal.parent_hash
    );
    println!("  State root:    {}", proposal.parent_state_root);
    println!(
        "  Members:       {} (quorum {})",
        set.len(),
        set.quorum_threshold()
    );
    println!("  Set hash:      {}", hex::encode(set.set_hash()));
    println!("  Proposer:      {}", hex::encode(header.proposer));
    println!(
        "  Activation:    {} {}",
        header.height,
        hex::encode(header.block_hash())
    );
    println!("Every member confirms the activation hash out of band, then signs with");
    println!("  ciphervault-operator --data-dir <dir> sign-chain-activation-v5 <proposal> --activation-hash <hash>");
    Ok(())
}

pub(crate) fn cmd_chain_activate_assemble(
    proposal_path: &str,
    signature_paths: &[String],
    v4_chain_dir: &str,
    chain_dir: &str,
    chain_id: &str,
) -> Result<()> {
    let raw = std::fs::read_to_string(proposal_path)
        .with_context(|| format!("failed to read proposal {proposal_path}"))?;
    let proposal: ActivationProposalV5 =
        serde_json::from_str(&raw).context("proposal is not a v5 activation proposal")?;
    if proposal.chain_id != chain_id {
        bail!(
            "the proposal is for chain {:?}, not {chain_id:?}",
            proposal.chain_id
        );
    }
    let base = v4_base(v4_chain_dir, chain_id)?;
    let mut signatures = Vec::with_capacity(signature_paths.len());
    for path in signature_paths {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read signature {path}"))?;
        signatures.push(
            serde_json::from_str::<HybridBlockSignature>(&raw)
                .with_context(|| format!("{path} is not a v5 block signature"))?,
        );
    }
    let ledger = SovereignLedgerV5::assemble_activation(
        &proposal,
        signatures,
        base,
        Some(PathBuf::from(chain_dir)),
    )?;
    let tip = &ledger.latest_block().header;
    println!("CipherChain v5 activation assembled in {chain_dir}");
    println!("  Height:        {}", ledger.height());
    println!(
        "  Members:       {} (quorum {})",
        ledger.validator_set().len(),
        ledger.validator_set().quorum_threshold()
    );
    println!("  Signatures:    {}", tip.hybrid_signatures.len());
    println!("  Activation:    {}", hex::encode(tip.block_hash()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphervault_chain::{
        ActivationBaseV5, ConsensusSigner, HybridConsensusSigner, SovereignLedger,
        SovereignLedgerV5, ValidatorSetV5,
    };
    use std::path::{Path, PathBuf};

    const CHAIN: &str = "test-activation-v5";

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("cv-activate-v5-{name}-{}", rand::random::<u128>()))
    }

    fn s(path: &Path) -> String {
        path.to_string_lossy().to_string()
    }

    fn signers() -> Vec<HybridConsensusSigner> {
        (1..=4u8)
            .map(|i| HybridConsensusSigner::from_seeds([0x20 + i; 32], [0xc0 + i; 32]))
            .collect()
    }

    /// A v4 chain at height 0 from `chain init --suite v4`.
    fn v4_chain(name: &str) -> PathBuf {
        let dir = temp(name);
        super::super::chain_init::cmd_chain_init("v4", Some(&s(&dir)), CHAIN, Some(1_000)).unwrap();
        dir
    }

    fn open_v4(dir: &Path) -> SovereignLedger {
        let set = SovereignLedger::read_genesis_validators(dir)
            .unwrap()
            .unwrap();
        SovereignLedger::open(CHAIN, set, dir).unwrap()
    }

    fn advance_v4(dir: &Path, timestamp_ms: u64) {
        let device = ConsensusSigner::load_or_create(&dir.join("device.key")).unwrap();
        let mut v4 = open_v4(dir);
        let block = v4
            .propose_block(&device, Vec::new(), timestamp_ms, None)
            .unwrap();
        v4.commit_block(block).unwrap();
    }

    /// Two key files: the first holds two keys on separate lines (one with
    /// a `0x` prefix), the second holds the other two, comma-separated.
    fn key_files(signers: &[HybridConsensusSigner], name: &str) -> Vec<String> {
        let hex_key = |signer: &HybridConsensusSigner| hex::encode(&signer.validator_key().key);
        let a = temp(&format!("{name}-keys-a"));
        let b = temp(&format!("{name}-keys-b"));
        std::fs::write(
            &a,
            format!("{}\n0x{}\n", hex_key(&signers[0]), hex_key(&signers[1])),
        )
        .unwrap();
        std::fs::write(
            &b,
            format!("{},{}", hex_key(&signers[2]), hex_key(&signers[3])),
        )
        .unwrap();
        vec![s(&a), s(&b)]
    }

    fn read_proposal(path: &Path) -> ActivationProposalV5 {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn remove(paths: impl IntoIterator<Item = PathBuf>) {
        for path in paths {
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(path);
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    #[test]
    fn activate_propose_writes_a_proposal_that_checks_against_the_v4_chain() {
        let signers = signers();
        let v4 = v4_chain("propose-v4");
        let files = key_files(&signers, "propose");
        let out = temp("propose.json");
        cmd_chain_activate_propose(&s(&v4), &files, None, 5_000, CHAIN, &s(&out)).unwrap();
        let proposal = read_proposal(&out);
        let set = ValidatorSetV5::new(
            signers
                .iter()
                .map(HybridConsensusSigner::validator_key)
                .collect(),
        )
        .unwrap();
        assert_eq!(proposal.validators.len(), 4);
        assert_eq!(proposal.header.height, 1);
        assert_eq!(proposal.header.proposer, set.ids()[0]);
        let base = ActivationBaseV5::from_v4(&open_v4(&v4));
        assert_eq!(proposal.check(&base).unwrap().set_hash(), set.set_hash());

        // A named proposer.
        let named = temp("propose-named.json");
        let chosen = hex::encode(signers[2].validator_id());
        cmd_chain_activate_propose(&s(&v4), &files, Some(&chosen), 5_000, CHAIN, &s(&named))
            .unwrap();
        assert_eq!(
            read_proposal(&named).header.proposer,
            signers[2].validator_id()
        );
        remove([v4, out, named]);
        remove(files.into_iter().map(PathBuf::from));
    }

    #[test]
    fn activate_propose_refuses_bad_input_and_writes_nothing() {
        let signers = signers();
        let v4 = v4_chain("refuse-v4");
        let files = key_files(&signers, "refuse");
        let out = temp("refuse.json");
        let propose = |dir: &Path, files: &[String], proposer: Option<&str>, ts: u64| {
            cmd_chain_activate_propose(&s(dir), files, proposer, ts, CHAIN, &s(&out))
        };

        // Not after the v4 tip.
        assert!(propose(&v4, &files, None, 1_000).is_err());
        // A proposer outside the set, or not an id.
        let outsider =
            hex::encode(HybridConsensusSigner::from_seeds([0x77; 32], [0x78; 32]).validator_id());
        assert!(propose(&v4, &files, Some(&outsider), 5_000).is_err());
        assert!(propose(&v4, &files, Some("not-hex"), 5_000).is_err());
        // A key file that holds no valid key.
        let garbage = temp("refuse-garbage");
        std::fs::write(&garbage, "zz").unwrap();
        assert!(propose(&v4, &[s(&garbage)], None, 5_000).is_err());
        // No key files.
        assert!(propose(&v4, &[], None, 5_000).is_err());
        // A v4 replica without its history.
        let partial = v4_chain("refuse-partial");
        std::fs::write(partial.join("tip.json"), b"{}").unwrap();
        let err = propose(&partial, &files, None, 5_000)
            .unwrap_err()
            .to_string();
        assert!(err.contains("tip"), "{err}");
        // No v4 chain at all, which is not created either.
        let missing = temp("refuse-missing");
        assert!(propose(&missing, &files, None, 5_000).is_err());
        assert!(!missing.exists());

        assert!(!out.exists(), "a refused proposal must not be written");
        remove([v4, garbage, partial, missing, out]);
        remove(files.into_iter().map(PathBuf::from));
    }

    fn sign_files(
        proposal: &ActivationProposalV5,
        signers: &[HybridConsensusSigner],
        name: &str,
    ) -> Vec<String> {
        signers
            .iter()
            .enumerate()
            .map(|(i, signer)| {
                let sig = signer.sign_header(&proposal.header).unwrap();
                let path = temp(&format!("{name}-sig{i}.json"));
                std::fs::write(&path, serde_json::to_string_pretty(&sig).unwrap()).unwrap();
                s(&path)
            })
            .collect()
    }

    #[test]
    fn activate_assemble_builds_a_v5_chain_from_member_signatures() {
        let signers = signers();
        let v4 = v4_chain("assemble-v4");
        let files = key_files(&signers, "assemble");
        let out = temp("assemble.json");
        let chosen = hex::encode(signers[0].validator_id());
        cmd_chain_activate_propose(&s(&v4), &files, Some(&chosen), 5_000, CHAIN, &s(&out)).unwrap();
        let proposal = read_proposal(&out);
        // Three of four members sign, the proposer among them.
        let sigs = sign_files(&proposal, &signers[..3], "assemble");
        let v5 = temp("assemble-v5");
        cmd_chain_activate_assemble(&s(&out), &sigs, &s(&v4), &s(&v5), CHAIN).unwrap();

        let loaded = SovereignLedgerV5::load(CHAIN, v5.clone()).unwrap();
        assert_eq!(loaded.height(), 1);
        assert_eq!(
            loaded.latest_block().header.prev_block_hash,
            open_v4(&v4).latest_block().header.block_hash()
        );
        assert_eq!(loaded.latest_block().header.hybrid_signatures.len(), 3);
        remove([v4, out, v5]);
        remove(files.into_iter().chain(sigs).map(PathBuf::from));
    }

    #[test]
    fn activate_assemble_refuses_a_moved_v4_chain_or_an_occupied_dir() {
        let signers = signers();
        let v4 = v4_chain("moved-v4");
        let files = key_files(&signers, "moved");
        let out = temp("moved.json");
        let chosen = hex::encode(signers[0].validator_id());
        cmd_chain_activate_propose(&s(&v4), &files, Some(&chosen), 5_000, CHAIN, &s(&out)).unwrap();
        let proposal = read_proposal(&out);
        let sigs = sign_files(&proposal, &signers[..3], "moved");

        // Another chain id.
        let v5 = temp("moved-v5");
        assert!(
            cmd_chain_activate_assemble(&s(&out), &sigs, &s(&v4), &s(&v5), "other-chain").is_err()
        );
        assert!(!v5.join("blocks").exists());

        // Assembled once; a second assembly into the same dir is refused.
        cmd_chain_activate_assemble(&s(&out), &sigs, &s(&v4), &s(&v5), CHAIN).unwrap();
        assert!(cmd_chain_activate_assemble(&s(&out), &sigs, &s(&v4), &s(&v5), CHAIN).is_err());

        // The v4 chain moved on after the proposal was built.
        advance_v4(&v4, 2_000);
        let late = temp("moved-late");
        let err = cmd_chain_activate_assemble(&s(&out), &sigs, &s(&v4), &s(&late), CHAIN)
            .unwrap_err()
            .to_string();
        assert!(err.contains("parent height"), "{err}");
        assert!(!late.join("blocks").exists());
        remove([v4, out, v5, late]);
        remove(files.into_iter().chain(sigs).map(PathBuf::from));
    }
}
