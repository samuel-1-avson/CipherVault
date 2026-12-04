//! Local CipherChain initialization and validator-key export.

use anyhow::{bail, Context, Result};
use ciphervault_chain::{
    ConsensusSigner, SovereignLedger, SovereignLedgerV5, ValidatorSet, ValidatorSetV5,
    BLOCK_VERSION_V5,
};

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

fn chain_dir(explicit: Option<&str>) -> std::path::PathBuf {
    explicit
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| crate::util::get_vault_directory().join("chain"))
}

fn is_pq(suite: &str) -> Result<bool> {
    match suite.to_ascii_lowercase().as_str() {
        "pq" | "v5" | "hybrid" => Ok(true),
        "v4" | "legacy" | "ed25519" => Ok(false),
        other => bail!("unknown suite {other:?}; expected pq or v4"),
    }
}

pub(crate) fn cmd_chain_init(
    suite: &str,
    chain_dir_arg: Option<&str>,
    chain_id: &str,
    timestamp: Option<u64>,
) -> Result<()> {
    let dir = chain_dir(chain_dir_arg);
    if dir.join("blocks").exists() {
        bail!("chain dir {} already holds blocks", dir.display());
    }
    std::fs::create_dir_all(&dir)?;
    let timestamp = timestamp.unwrap_or_else(now_ms);

    if is_pq(suite)? {
        let signer = super::genesis_v5::local_v5_signer(&dir)?;
        let set = ValidatorSetV5::new(vec![signer.validator_key()])?;
        let ledger = SovereignLedgerV5::create_genesis(
            chain_id,
            set,
            &[&signer],
            timestamp,
            Some(dir.clone()),
        )?;
        write_validators(
            &dir,
            "validators_v5.json",
            &[hex::encode(signer.validator_key().key)],
        )?;
        println!("Initialized CipherChain v5 at {}", dir.display());
        println!("  Chain ID:      {chain_id}");
        println!("  Validator:     {}", hex::encode(signer.validator_id()));
        println!(
            "  Genesis hash:  {}",
            hex::encode(ledger.latest_block().header.block_hash())
        );
        println!("  Version:       {BLOCK_VERSION_V5}");
    } else {
        let signer = ConsensusSigner::load_or_create(&dir.join("device.key"))?;
        let set = ValidatorSet::new(vec![signer.public_key()])?;
        let ledger = SovereignLedger::create_genesis(
            chain_id,
            set,
            &[&signer],
            timestamp,
            Some(dir.clone()),
        )?;
        write_validators(&dir, "validators.json", &[hex::encode(signer.public_key())])?;
        println!("Initialized CipherChain v4 at {}", dir.display());
        println!("  Chain ID:      {chain_id}");
        println!("  Validator:     {}", hex::encode(signer.public_key()));
        println!(
            "  Genesis hash:  {}",
            hex::encode(ledger.latest_block().header.block_hash())
        );
    }
    Ok(())
}

fn write_validators(dir: &std::path::Path, file: &str, keys: &[String]) -> Result<()> {
    std::fs::write(dir.join(file), serde_json::to_string_pretty(&keys)?)
        .with_context(|| format!("write {file}"))
}

pub(crate) fn cmd_chain_key_export(suite: &str, out: Option<&str>) -> Result<()> {
    let dir = crate::util::get_vault_directory().join("chain");
    let (kind, key) = if is_pq(suite)? {
        let signer = super::genesis_v5::local_v5_signer(&dir)?;
        ("cvsp", hex::encode(signer.validator_key().key))
    } else {
        let signer = ConsensusSigner::load_or_create(&dir.join("device.key"))?;
        ("ed25519", hex::encode(signer.public_key()))
    };
    match out {
        Some(path) => {
            std::fs::write(path, format!("{key}\n"))
                .with_context(|| format!("failed to write {path}"))?;
            println!("{} validator key written to {path}", kind);
        }
        None => println!("{key}"),
    }
    Ok(())
}

pub(crate) fn cmd_chain_activate_pq(
    v4_chain_dir: &str,
    v5_chain_dir: &str,
    chain_id: &str,
    timestamp: u64,
) -> Result<()> {
    let v4_dir = std::path::PathBuf::from(v4_chain_dir);
    let v4_set = SovereignLedger::read_genesis_validators(&v4_dir)?
        .ok_or_else(|| anyhow::anyhow!("v4 chain has no genesis validator record"))?;
    let v4 = SovereignLedger::open(chain_id, v4_set, &v4_dir)?;
    if timestamp <= v4.latest_block().header.timestamp_ms {
        bail!(
            "activation timestamp {timestamp} must exceed the v4 tip timestamp {}",
            v4.latest_block().header.timestamp_ms
        );
    }
    let v5_dir = std::path::PathBuf::from(v5_chain_dir);
    if v5_dir.join("blocks").exists() {
        bail!("v5 chain dir {} already holds blocks", v5_dir.display());
    }
    std::fs::create_dir_all(&v5_dir)?;
    let signer = super::genesis_v5::local_v5_signer(&v5_dir)?;
    let v5_set = ValidatorSetV5::new(vec![signer.validator_key()])?;
    let parent_height = v4.height();
    let parent_hash = v4.latest_block().header.block_hash();
    let parent_state_root = v4.state_root();
    let ledger = SovereignLedgerV5::create_activation(
        chain_id,
        v5_set,
        &[&signer],
        timestamp,
        parent_height,
        parent_hash,
        parent_state_root,
        v4.cumulative_commitments().to_vec(),
        v4.commitment_keys(),
        v4.nonce_table().clone(),
        Some(v5_dir.clone()),
    )?;
    write_validators(
        &v5_dir,
        "validators_v5.json",
        &[hex::encode(signer.validator_key().key)],
    )?;
    println!("Activated CipherChain v5 at {}", v5_dir.display());
    println!("  Chain ID:      {chain_id}");
    println!(
        "  Parent:        {parent_height} {}",
        hex::encode(parent_hash)
    );
    println!("  State root:    {}", hex::encode(parent_state_root));
    println!(
        "  Activation:    {} {}",
        ledger.height(),
        hex::encode(ledger.latest_block().header.block_hash())
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("cv-chain-{name}-{}", rand::random::<u128>()))
    }

    #[test]
    fn init_pq_creates_a_loadable_v5_chain() {
        let dir = temp("pq");
        cmd_chain_init("pq", Some(&dir.to_string_lossy()), "test-v5", Some(1_000)).unwrap();
        let loaded = SovereignLedgerV5::load("test-v5", dir.clone()).unwrap();
        assert_eq!(loaded.height(), 0);
        assert_eq!(loaded.validator_set().len(), 1);
        assert!(dir.join("validators_v5.json").exists());
        assert!(!dir.join("validators.json").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn init_v4_creates_a_loadable_chain() {
        let dir = temp("v4");
        cmd_chain_init("v4", Some(&dir.to_string_lossy()), "test-v4", Some(1_000)).unwrap();
        let set = ValidatorSet::new(vec![ConsensusSigner::load_or_create(
            &dir.join("device.key"),
        )
        .unwrap()
        .public_key()])
        .unwrap();
        let loaded = SovereignLedger::open("test-v4", set, &dir).unwrap();
        assert_eq!(loaded.height(), 0);
        assert!(dir.join("validators.json").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_suite_is_rejected() {
        assert!(is_pq("ml-dsa").is_err());
        assert!(is_pq("pq").unwrap());
        assert!(!is_pq("v4").unwrap());
    }

    #[test]
    fn activate_pq_links_to_the_v4_tip() {
        let v4 = temp("activate-v4");
        let v5 = temp("activate-v5");
        cmd_chain_init(
            "v4",
            Some(&v4.to_string_lossy()),
            "test-activation",
            Some(1_000),
        )
        .unwrap();
        cmd_chain_activate_pq(
            &v4.to_string_lossy(),
            &v5.to_string_lossy(),
            "test-activation",
            1_001,
        )
        .unwrap();
        let loaded = SovereignLedgerV5::load("test-activation", v5.clone()).unwrap();
        assert_eq!(loaded.height(), 1);
        assert_eq!(loaded.latest_block().header.prev_block_hash, {
            let set = SovereignLedger::read_genesis_validators(&v4)
                .unwrap()
                .unwrap();
            SovereignLedger::open("test-activation", set, &v4)
                .unwrap()
                .latest_block()
                .header
                .block_hash()
        });
        assert_eq!(loaded.latest_block().header.state_root, loaded.state_root());
        std::fs::remove_dir_all(v4).unwrap();
        std::fs::remove_dir_all(v5).unwrap();
    }
}
