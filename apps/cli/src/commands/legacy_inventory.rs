//! PQ-EXP-02: the legacy ciphertext inventory written by `migrate pq`, and the
//! files that gate deleting the pre-migration database backup.
//!
//! The inventory is public metadata (CIDs, epochs, a backup file name) signed
//! by the CV-PQ-1 recovery authority. `recovery expire` merges it into the
//! next expiry commitment; `recovery expire --purge-legacy` deletes the backup
//! only after every operator returned a verified receipt and no operator still
//! serves a legacy envelope; `recovery audit` reports what is left.

use anyhow::{bail, Context, Result};
use ciphervault_format::{
    from_canonical_cbor, EpochEnvelope, LegacyCiphertextInventory, PROTOCOL_VERSION,
};
use ciphervault_local_store::LocalVaultStore;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::util::{DB_FILE, VAULT_DIR};

pub(crate) const INVENTORY_FILE: &str = "legacy-ciphertext-inventory.cbor";
pub(crate) const RETIRED_MARKER_FILE: &str = "legacy-ciphertext-inventory.retired.json";
pub(crate) const LEGACY_BACKUP_PREFIX: &str = "vault.db.pre-pq.";

/// State of the legacy inventory in a vault directory.
pub(crate) enum InventoryState {
    /// No migration inventory: the vault was never re-rooted.
    Absent,
    /// A verified inventory whose legacy ciphertext is not yet purged.
    Pending(Box<LegacyCiphertextInventory>),
    /// A verified inventory for which `recovery expire --purge-legacy`
    /// completed.
    Retired(Box<LegacyCiphertextInventory>),
}

/// The `.ciphervault` directory for the current working directory.
pub(crate) fn vault_dir_from_cwd() -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    let vault_dir = if cwd.file_name().and_then(|name| name.to_str()) == Some(VAULT_DIR) {
        cwd
    } else {
        cwd.join(VAULT_DIR)
    };
    let db_path = vault_dir.join(DB_FILE);
    if !db_path.is_file() {
        bail!("No vault database found at '{}'", db_path.display());
    }
    Ok(vault_dir)
}

/// Writes `bytes` to a temporary sibling, syncs it, then renames it over
/// `path`, so a crash never leaves a truncated file behind.
pub(crate) fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut file =
            fs::File::create(&tmp).with_context(|| format!("creating '{}'", tmp.display()))?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .with_context(|| format!("writing '{}'", tmp.display()))?;
    }
    fs::rename(&tmp, path).with_context(|| format!("replacing '{}'", path.display()))?;
    Ok(())
}

/// Loads the inventory and verifies it against this vault's recovery
/// authority, vault ID and locator. A tampered or foreign inventory is an
/// error, never silently ignored.
pub(crate) fn load_inventory(vault_dir: &Path, store: &LocalVaultStore) -> Result<InventoryState> {
    let path = vault_dir.join(INVENTORY_FILE);
    if !path.is_file() {
        return Ok(InventoryState::Absent);
    }
    let bytes = fs::read(&path).with_context(|| format!("reading '{}'", path.display()))?;
    let inventory: LegacyCiphertextInventory =
        from_canonical_cbor(&bytes).context("parsing the legacy ciphertext inventory")?;
    let genesis = store.get_genesis_record()?;
    inventory.verify(&genesis.recovery_signing_pk).context(
        "the legacy ciphertext inventory is not signed by this vault's recovery authority",
    )?;
    if inventory.vault_id.as_slice() != store.get_vault_id()?.as_slice() {
        bail!("the legacy ciphertext inventory belongs to a different vault");
    }
    if inventory.locator.as_slice() != store.get_recovery_descriptor_blobs()?.2.as_slice() {
        bail!("the legacy ciphertext inventory names a different recovery locator");
    }
    if vault_dir.join(RETIRED_MARKER_FILE).is_file() {
        return Ok(InventoryState::Retired(Box::new(inventory)));
    }
    Ok(InventoryState::Pending(Box::new(inventory)))
}

/// Object CIDs under which `push` also uploaded the legacy recovery-set
/// records (genesis, certificate and epoch envelope). The inventory names
/// them in `envelope_cids`; an envelope's object copy holds the same
/// X25519-sealed epoch key as its recovery-log record.
pub(crate) fn bootstrap_object_cids(
    inventory: &LegacyCiphertextInventory,
) -> Result<BTreeSet<[u8; 32]>> {
    inventory
        .envelope_cids
        .iter()
        .map(|cid| {
            <[u8; 32]>::try_from(cid.as_slice())
                .map_err(|_| anyhow::anyhow!("legacy inventory record CID is not 32 bytes"))
        })
        .collect()
}

/// Outcome of probing one operator for object copies.
pub(crate) struct CopyProbe {
    pub present: usize,
    pub unverifiable: Vec<String>,
}

/// Reads each CID anonymously: an object served is still present, a 404/410
/// is absent, anything else cannot be verified.
pub(crate) async fn probe_object_copies(
    client: &ciphervault_storage::client::OperatorClient,
    cids: &BTreeSet<[u8; 32]>,
) -> CopyProbe {
    let mut probe = CopyProbe {
        present: 0,
        unverifiable: Vec::new(),
    };
    for cid in cids {
        match client.get_object("recovery_anonymous", cid).await {
            Ok(_) => probe.present += 1,
            Err(ciphervault_storage::StorageError::ServerError { status, .. })
                if status == 404 || status == 410 => {}
            Err(error) => probe
                .unverifiable
                .push(format!("{}: {error}", hex::encode(&cid[..8]))),
        }
    }
    probe
}

/// An epoch envelope that still exposes legacy key material: any v1 (X25519
/// sealed) envelope of this vault, or any envelope of an inventoried epoch.
pub(crate) fn is_legacy_envelope(
    envelope: &EpochEnvelope,
    vault_id: &[u8],
    legacy_epochs: &BTreeSet<u64>,
) -> bool {
    envelope.vault_id.as_slice() == vault_id
        && (envelope.version == PROTOCOL_VERSION || legacy_epochs.contains(&envelope.epoch))
}

/// Counts the legacy envelopes of this vault in one operator's log.
pub(crate) fn count_legacy_envelopes(
    records: &[Vec<u8>],
    vault_id: &[u8],
    legacy_epochs: &BTreeSet<u64>,
) -> usize {
    records
        .iter()
        .filter_map(|record| from_canonical_cbor::<EpochEnvelope>(record).ok())
        .filter(|envelope| is_legacy_envelope(envelope, vault_id, legacy_epochs))
        .count()
}

/// Pre-migration database backups present in the vault directory.
pub(crate) fn legacy_backups(vault_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(vault_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|name| name.starts_with(LEGACY_BACKUP_PREFIX))
        {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Deletes the inventoried backup and its SQLite sidecars. Absent files are
/// fine (a retry after a partial purge); any other failure is an error.
pub(crate) fn purge_legacy_backup(
    vault_dir: &Path,
    inventory: &LegacyCiphertextInventory,
) -> Result<usize> {
    // `LegacyCiphertextInventory::verify` already rejected path separators
    // and `..` in `source_backup`; check the prefix too.
    if !inventory.source_backup.starts_with(LEGACY_BACKUP_PREFIX) {
        bail!("the legacy inventory names an unexpected backup file");
    }
    let backup = vault_dir.join(&inventory.source_backup);
    let mut removed = 0;
    for suffix in ["", "-wal", "-shm"] {
        let path = PathBuf::from(format!("{}{suffix}", backup.display()));
        match fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("deleting '{}'", path.display()))
            }
        }
    }
    Ok(removed)
}

/// Records that the inventory's legacy ciphertext was purged. The marker is
/// public metadata: the commitment CID, the operator count and the time.
pub(crate) fn write_retired_marker(
    vault_dir: &Path,
    inventory: &LegacyCiphertextInventory,
    commitment_cid: &[u8; 32],
    operators: usize,
) -> Result<()> {
    let marker = serde_json::json!({
        "source_backup": inventory.source_backup,
        "commitment_cid": hex::encode(commitment_cid),
        "operators": operators,
        "retired_at_utc": chrono::Utc::now().timestamp(),
    });
    write_atomically(
        &vault_dir.join(RETIRED_MARKER_FILE),
        serde_json::to_string_pretty(&marker)?.as_bytes(),
    )
}

/// File stem for one operator's receipts: stable per endpoint, no URL
/// characters in the path.
pub(crate) fn receipt_file_stem(endpoint: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(endpoint.trim_end_matches('/').as_bytes());
    format!("op-{}", hex::encode(&digest[..8]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(version: u32, epoch: u64, vault: u8) -> EpochEnvelope {
        EpochEnvelope {
            version,
            vault_id: vec![vault; 32],
            epoch,
            recipient_fingerprint: vec![0u8; 32],
            sealed_epoch_key: vec![0u8; 8],
            created_at_utc: 1,
            signer_device_id: vec![0u8; 32],
            signature: Vec::new(),
        }
    }

    #[test]
    fn legacy_envelopes_are_v1_or_inventoried_epochs_of_this_vault() {
        let epochs: BTreeSet<u64> = [3].into_iter().collect();
        assert!(is_legacy_envelope(
            &envelope(PROTOCOL_VERSION, 9, 1),
            &[1u8; 32],
            &epochs
        ));
        assert!(is_legacy_envelope(&envelope(2, 3, 1), &[1u8; 32], &epochs));
        assert!(!is_legacy_envelope(&envelope(2, 9, 1), &[1u8; 32], &epochs));
        assert!(!is_legacy_envelope(
            &envelope(PROTOCOL_VERSION, 3, 2),
            &[1u8; 32],
            &epochs
        ));
    }

    #[test]
    fn receipt_names_are_stable_and_path_safe() {
        let a = receipt_file_stem("http://127.0.0.1:8080/");
        assert_eq!(a, receipt_file_stem("http://127.0.0.1:8080"));
        assert_ne!(a, receipt_file_stem("http://127.0.0.1:8081"));
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    }

    #[test]
    fn purge_refuses_a_backup_name_outside_the_legacy_prefix() {
        let dir =
            std::env::temp_dir().join(format!("cv-purge-name-{:032x}", rand::random::<u128>()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("vault.db"), b"active").unwrap();
        let inventory = LegacyCiphertextInventory {
            version: ciphervault_format::PROTOCOL_VERSION_PQ,
            vault_id: vec![1u8; 32],
            locator: vec![2u8; 32],
            source_backup: "vault.db".into(),
            snapshot_ids: vec![vec![3u8; 32]],
            epochs: vec![1],
            envelope_cids: Vec::new(),
            object_cids: Vec::new(),
            manifest_cids: Vec::new(),
            created_at_utc: 1,
            signature: Vec::new(),
        };
        assert!(purge_legacy_backup(&dir, &inventory).is_err());
        assert!(dir.join("vault.db").is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}
