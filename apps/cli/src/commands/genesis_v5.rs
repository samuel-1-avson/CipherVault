//! Multi-party CipherChain v5 genesis ceremony.

use anyhow::{bail, Context, Result};
use ciphervault_chain::{
    BlockHeaderV5, HybridBlockSignature, HybridConsensusSigner, SovereignLedgerV5, ValidatorKey,
    ValidatorSetV5, BLOCK_VERSION_V5, EMPTY_TREE_ROOT,
};

#[derive(serde::Serialize, serde::Deserialize)]
struct GenesisProposalFileV5 {
    chain_id: String,
    validators: Vec<String>,
    header: BlockHeaderV5,
}

fn parse_validator_keys(raw: &str) -> Result<Vec<ValidatorKey>> {
    let mut keys = Vec::new();
    for (i, part) in raw
        .split([',', ';', ' ', '\n', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        let bytes = hex::decode(part.trim_start_matches("0x"))
            .with_context(|| format!("validator {i} is not hex"))?;
        keys.push(ValidatorKey::cvsp(bytes).with_context(|| format!("validator {i} is invalid"))?);
    }
    if keys.is_empty() {
        bail!("no CVSP validator keys supplied");
    }
    Ok(keys)
}

pub(crate) fn cmd_genesis_propose_pq(
    validators_raw: &str,
    timestamp_ms: u64,
    chain_id: &str,
    out_path: &str,
) -> Result<()> {
    let keys = parse_validator_keys(validators_raw)?;
    let set = ValidatorSetV5::new(keys.clone())?;
    let header = BlockHeaderV5 {
        version: BLOCK_VERSION_V5,
        chain_id: chain_id.to_string(),
        height: 0,
        prev_block_hash: [0u8; 32],
        state_root: EMPTY_TREE_ROOT,
        tx_root: EMPTY_TREE_ROOT,
        timestamp_ms,
        proposer: set.ids()[0],
        validator_set_hash: set.set_hash(),
        activation_nonce_root: None,
        next_validator_keys: None,
        hybrid_signatures: Vec::new(),
    };
    let file = GenesisProposalFileV5 {
        chain_id: chain_id.to_string(),
        validators: keys.iter().map(|key| hex::encode(&key.key)).collect(),
        header,
    };
    std::fs::write(out_path, serde_json::to_string_pretty(&file)?)
        .with_context(|| format!("failed to write proposal to {out_path}"))?;
    println!("CipherChain v5 genesis proposal written to {out_path}");
    println!("  Chain ID:      {chain_id}");
    println!(
        "  Members:       {} (quorum {})",
        set.len(),
        set.quorum_threshold()
    );
    println!("  Set hash:      {}", hex::encode(set.set_hash()));
    println!("  Proposer:      {}", hex::encode(set.ids()[0]));
    println!("  Unsigned hash: {}", hex::encode(file.header.block_hash()));
    Ok(())
}

fn load_or_create_mldsa_seed(path: &std::path::Path) -> Result<[u8; 32]> {
    if path.exists() {
        let bytes = std::fs::read(path).context("read v5 device seed")?;
        return bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("v5 device seed must be exactly 32 bytes"));
    }
    let seed: [u8; 32] = rand::random();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&seed)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, seed)?;
        ciphervault_file_lock::lock_secret_file(path)?;
    }
    Ok(seed)
}

pub(crate) fn local_v5_signer(chain_dir: &std::path::Path) -> Result<HybridConsensusSigner> {
    let device =
        ciphervault_chain::ConsensusSigner::load_or_create(&chain_dir.join("device.key"))
            .context("load device consensus key")?;
    let ml_seed = load_or_create_mldsa_seed(&chain_dir.join("device_mldsa.seed"))?;
    Ok(HybridConsensusSigner::from_seeds(
        device.seed_bytes(),
        ml_seed,
    ))
}

pub(crate) fn cmd_genesis_sign_pq(proposal_path: &str, out_path: &str) -> Result<()> {
    let raw = std::fs::read_to_string(proposal_path)
        .with_context(|| format!("failed to read proposal {proposal_path}"))?;
    let file: GenesisProposalFileV5 =
        serde_json::from_str(&raw).context("proposal is not a v5 genesis proposal")?;
    if file.header.height != 0 || file.header.version != BLOCK_VERSION_V5 {
        bail!("proposal is not a v5 height-0 genesis");
    }
    if !file.header.hybrid_signatures.is_empty() {
        bail!("proposal already carries signatures");
    }
    let keys = parse_validator_keys(&file.validators.join(","))?;
    let set = ValidatorSetV5::new(keys)?;
    let (chain_dir, _device, _ed_set) = super::anchor::load_device_and_validators()?;
    let signer = local_v5_signer(&chain_dir)?;
    if !set.contains_id(&signer.validator_id()) {
        bail!("local CVSP key is not a member of this ceremony set");
    }
    let signature = signer.sign_header(&file.header)?;
    std::fs::write(out_path, serde_json::to_string_pretty(&signature)?)
        .with_context(|| format!("failed to write signature to {out_path}"))?;
    println!("Signature written to {out_path}");
    println!("  Validator: {}", hex::encode(signature.validator));
    Ok(())
}

pub(crate) fn cmd_genesis_assemble_pq(
    proposal_path: &str,
    signature_paths: &[String],
    chain_dir: &str,
) -> Result<()> {
    let raw = std::fs::read_to_string(proposal_path)
        .with_context(|| format!("failed to read proposal {proposal_path}"))?;
    let file: GenesisProposalFileV5 =
        serde_json::from_str(&raw).context("proposal is not a v5 genesis proposal")?;
    let keys = parse_validator_keys(&file.validators.join(","))?;
    let set = ValidatorSetV5::new(keys)?;
    let mut signatures = Vec::with_capacity(signature_paths.len());
    for path in signature_paths {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read signature {path}"))?;
        signatures.push(
            serde_json::from_str::<HybridBlockSignature>(&raw)
                .context("signature file is not a v5 block signature")?,
        );
    }
    let dir = std::path::PathBuf::from(chain_dir);
    if dir.join("blocks").exists() {
        bail!("chain dir {chain_dir} already holds blocks; assemble into an empty dir");
    }
    let ledger = SovereignLedgerV5::assemble_genesis(
        &file.chain_id,
        set,
        file.header,
        signatures,
        Some(dir),
    )?;
    println!("CipherChain v5 genesis assembled in {chain_dir}");
    println!("  Height:        {}", ledger.height());
    println!(
        "  Members:       {} (quorum {})",
        ledger.validator_set().len(),
        ledger.validator_set().quorum_threshold()
    );
    println!(
        "  Genesis hash:  {}",
        hex::encode(ledger.latest_block().header.block_hash())
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signers() -> Vec<HybridConsensusSigner> {
        (1..=2)
            .map(|i| HybridConsensusSigner::from_seeds([i; 32], [0x80 + i; 32]))
            .collect()
    }

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "cv-genesis-v5-{name}-{}",
            rand::random::<u128>()
        ))
    }

    #[test]
    fn propose_pq_is_deterministic_and_canonical() {
        let signers = signers();
        let keys = signers
            .iter()
            .map(|s| hex::encode(&s.validator_key().key))
            .collect::<Vec<_>>()
            .join(",");
        let a = temp("a.json");
        let b = temp("b.json");
        cmd_genesis_propose_pq(&keys, 1_000, "test-v5", &a.to_string_lossy()).unwrap();
        cmd_genesis_propose_pq(&keys, 1_000, "test-v5", &b.to_string_lossy()).unwrap();
        let fa: GenesisProposalFileV5 =
            serde_json::from_str(&std::fs::read_to_string(&a).unwrap()).unwrap();
        let fb: GenesisProposalFileV5 =
            serde_json::from_str(&std::fs::read_to_string(&b).unwrap()).unwrap();
        assert_eq!(fa.header, fb.header);
        assert_eq!(fa.header.version, BLOCK_VERSION_V5);
        assert_eq!(fa.header.height, 0);
        assert_eq!(fa.validators.len(), 2);
        std::fs::remove_file(a).unwrap();
        std::fs::remove_file(b).unwrap();
    }

    #[test]
    fn assemble_pq_writes_a_verifiable_chain() {
        let signers = signers();
        let keys = signers
            .iter()
            .map(|s| hex::encode(&s.validator_key().key))
            .collect::<Vec<_>>()
            .join(",");
        let proposal = temp("proposal.json");
        cmd_genesis_propose_pq(&keys, 1_000, "test-v5", &proposal.to_string_lossy()).unwrap();
        let file: GenesisProposalFileV5 =
            serde_json::from_str(&std::fs::read_to_string(&proposal).unwrap()).unwrap();
        let mut sig_paths = Vec::new();
        for (i, signer) in signers.iter().enumerate() {
            let sig = signer.sign_header(&file.header).unwrap();
            let path = temp(&format!("sig{i}.json"));
            std::fs::write(&path, serde_json::to_string(&sig).unwrap()).unwrap();
            sig_paths.push(path.to_string_lossy().to_string());
        }
        let dir = temp("chain");
        cmd_genesis_assemble_pq(
            &proposal.to_string_lossy(),
            &sig_paths,
            &dir.to_string_lossy(),
        )
        .unwrap();
        let loaded = SovereignLedgerV5::load("test-v5", dir.clone()).unwrap();
        assert_eq!(loaded.height(), 0);
        assert_eq!(loaded.validator_set().len(), 2);
        assert_eq!(loaded.latest_block().header.hybrid_signatures.len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_file(proposal).unwrap();
        for path in sig_paths {
            std::fs::remove_file(path).unwrap();
        }
    }
}
