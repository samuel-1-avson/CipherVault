//! CV-PQ-1 Phase 3: re-root a legacy vault and re-encrypt its latest snapshot.
//!
//! The migration is deliberately rebuild-based. The old database is kept as a
//! timestamped backup, while a fresh database gets a v2 genesis, a v2 device
//! certificate and a fresh epoch. The latest committed snapshot is decrypted
//! into a private temporary directory, re-captured under the new epoch with a
//! hybrid device signature, and only then is the new database swapped in.
//!
//! This protects the content that is still retained. It does not un-record old
//! X25519 envelopes already held by operators; those remain HNDL-exposed until
//! the old snapshots are expired everywhere.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use colored::Colorize;
use rand::RngCore;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use ciphervault_crypto::{decrypt_chunk, generate_signing_key, VaultEpochKey};
use ciphervault_format::{
    from_canonical_cbor, to_canonical_cbor, DeviceCertificate, GenesisRecord, HeadRecord,
    LegacyCiphertextInventory, SnapshotManifest, HEAD_RECORD_VERSION_PQ, PROTOCOL_VERSION,
    PROTOCOL_VERSION_PQ,
};
use ciphervault_local_store::LocalVaultStore;
use ciphervault_recovery::OfflineRecoveryKit;
use ciphervault_snapshot::{create_snapshot_with_signer, DeviceSigner};

use crate::util::{DB_FILE, VAULT_DIR};

fn random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut out);
    out
}

fn suite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

/// Marker written before the legacy database is moved aside during a migration.
const PQ_SWAP_MARKER: &str = "vault.db.pq-swap";

fn pq_swap_marker(vault_dir: &Path) -> PathBuf {
    vault_dir.join(PQ_SWAP_MARKER)
}

fn restore_legacy_sidecars(db_path: &Path, backup: &Path) {
    for suffix in ["-wal", "-shm"] {
        let source = suite_sidecar(backup, suffix);
        if source.exists() {
            let _ = fs::rename(&source, suite_sidecar(db_path, suffix));
        }
    }
}

/// Recover a migration that crashed between the two database renames.
///
/// The marker is written before `vault.db` is moved aside and removed after the
/// migrated database is activated. On the next run:
/// - `vault.db` exists: the swap completed; only the marker is stale.
/// - `vault.db` is missing: restore the backup named in the marker, so the
///   workspace is never left without a database.
fn recover_interrupted_swap(vault_dir: &Path) -> Result<()> {
    let marker = pq_swap_marker(vault_dir);
    if !marker.is_file() {
        return Ok(());
    }
    let backup_name = fs::read_to_string(&marker).context("reading migration swap marker")?;
    let backup_name = backup_name.trim();
    let backup = vault_dir.join(backup_name);
    let bare_name = backup.file_name().and_then(|name| name.to_str());
    if bare_name != Some(backup_name) || !backup_name.starts_with("vault.db.pre-pq.") {
        bail!("migration swap marker is malformed");
    }
    let db_path = vault_dir.join(DB_FILE);
    if db_path.is_file() {
        let _ = fs::remove_file(&marker);
        return Ok(());
    }
    if !backup.is_file() {
        bail!(
            "an interrupted migration left no active database and the backup '{}' is missing; restore it manually",
            backup.display()
        );
    }
    fs::rename(&backup, &db_path).with_context(|| {
        format!(
            "restoring '{}' after an interrupted migration",
            backup.display()
        )
    })?;
    restore_legacy_sidecars(&db_path, &backup);
    let _ = fs::remove_file(&marker);
    println!(
        "{}",
        "Recovered an interrupted CV-PQ-1 migration; the legacy database is active again.".yellow()
    );
    Ok(())
}

fn push_cid(set: &mut BTreeSet<[u8; 32]>, bytes: &[u8], label: &str) -> Result<()> {
    let cid: [u8; 32] = bytes
        .try_into()
        .with_context(|| format!("invalid {label} CID in the legacy inventory source"))?;
    set.insert(cid);
    Ok(())
}

/// Builds the pre-swap metadata inventory. The old store may already have a
/// persisted recovery set for a snapshot; otherwise the encrypted manifest is
/// decrypted locally so the inventory still names every chunk.
fn collect_legacy_ciphertext_inventory(
    old_store: &LocalVaultStore,
    snapshots: &[ciphervault_format::SnapshotRecord],
    vault_id: [u8; 32],
    locator: [u8; 32],
    backup_name: &str,
    recovery_pq: &ciphervault_crypto::pq::HybridSigningKey,
) -> Result<LegacyCiphertextInventory> {
    let mut snapshot_ids = BTreeSet::new();
    let mut epochs = BTreeSet::new();
    let mut envelope_cids = BTreeSet::new();
    let mut object_cids = BTreeSet::new();
    let mut manifest_cids = BTreeSet::new();

    for record in snapshots {
        let record_cid = record.compute_record_cid()?;
        snapshot_ids.insert(record_cid);
        epochs.insert(record.epoch);
        push_cid(
            &mut manifest_cids,
            &record.encrypted_manifest_cid,
            "manifest",
        )?;

        if let Ok(set) = old_store.get_recovery_set(&record_cid) {
            for cid in &set.closure.envelope_ids {
                push_cid(&mut envelope_cids, cid, "envelope")?;
            }
            for cid in &set.closure.chunk_cids {
                push_cid(&mut object_cids, cid, "object")?;
            }
            if !set.closure.manifest_cid.is_empty() {
                push_cid(&mut manifest_cids, &set.closure.manifest_cid, "manifest")?;
            }
            continue;
        }

        let (stored, encrypted_manifest) = old_store.get_snapshot(&record_cid)?;
        if stored.compute_record_cid()? != record_cid {
            bail!("legacy snapshot does not round-trip to the same CID during inventory");
        }
        let epoch_key = old_store.get_epoch_key(record.epoch)?;
        let manifest_key = Zeroizing::new(epoch_key.derive_manifest_key(record.epoch)?);
        let aad = [
            b"CipherVault-Manifest:".as_slice(),
            vault_id.as_slice(),
            &record.epoch.to_le_bytes(),
        ]
        .concat();
        let manifest_bytes =
            Zeroizing::new(decrypt_chunk(&manifest_key, &encrypted_manifest, &aad)?);
        let manifest: SnapshotManifest = from_canonical_cbor(&manifest_bytes)?;
        for file in &manifest.files {
            for cid in &file.chunk_cids {
                push_cid(&mut object_cids, cid, "object")?;
            }
        }
    }

    let mut inventory = LegacyCiphertextInventory {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.to_vec(),
        locator: locator.to_vec(),
        source_backup: backup_name.to_string(),
        snapshot_ids: snapshot_ids.iter().map(|cid| cid.to_vec()).collect(),
        epochs: epochs.into_iter().collect(),
        envelope_cids: envelope_cids.iter().map(|cid| cid.to_vec()).collect(),
        object_cids: object_cids.iter().map(|cid| cid.to_vec()).collect(),
        manifest_cids: manifest_cids.iter().map(|cid| cid.to_vec()).collect(),
        created_at_utc: Utc::now().timestamp() as u64,
        signature: Vec::new(),
    };
    inventory
        .sign_pq(recovery_pq)
        .context("signing the legacy ciphertext inventory")?;
    Ok(inventory)
}

/// Re-root a legacy vault to CV-PQ-1 and re-encrypt all locally retained snapshots.
///
/// `purge_legacy` is refused before anything changes (PQ-EXP-02): the backup
/// is the only local copy of the legacy recovery material, and it may only be
/// deleted by `recovery expire --purge-legacy` once every operator has
/// receipted the legacy ciphertext as deleted.
pub(crate) async fn cmd_pq_rekey(vault: &str, kit_path: &Path, purge_legacy: bool) -> Result<()> {
    if purge_legacy {
        bail!(
            "'migrate pq --purge-legacy' is refused: the legacy operator ciphertext still exists at this point. \
             Run 'ciphervault migrate pq' without it, then 'ciphervault push', then \
             'ciphervault recovery expire --kit <new PQ kit> --purge-legacy', which deletes the backup only after \
             every operator returns a verified deletion receipt."
        );
    }
    let root = Path::new(vault);
    let vault_dir = if root.file_name().and_then(|name| name.to_str()) == Some(VAULT_DIR) {
        root.to_path_buf()
    } else {
        root.join(VAULT_DIR)
    };
    let db_path = vault_dir.join(DB_FILE);
    recover_interrupted_swap(&vault_dir)?;
    if !db_path.is_file() {
        bail!("No vault database found at '{}'", db_path.display());
    }

    let kit_text = fs::read_to_string(kit_path)
        .with_context(|| format!("reading recovery kit '{}'", kit_path.display()))?;
    let kit =
        OfflineRecoveryKit::parse_from_printable(&kit_text).context("parsing the recovery kit")?;
    let root_material = kit
        .validate_and_extract_secret()
        .context("validating the recovery kit against its descriptors")?;

    let old_store = LocalVaultStore::open(&db_path)?;
    if old_store.is_pq_vault()? {
        bail!("This vault already uses the CV-PQ-1 suite; no re-root is needed.");
    }

    let vault_id = old_store.get_vault_id()?;
    let genesis = old_store.get_genesis_record()?;
    genesis
        .verify()
        .context("legacy genesis signature is invalid")?;
    if genesis.version != PROTOCOL_VERSION {
        bail!("Unsupported legacy genesis version {}", genesis.version);
    }
    let recovery_ed = root_material.derive_recovery_signing_key()?;
    if genesis.recovery_signing_pk.as_slice() != recovery_ed.verifying_key().as_bytes() {
        bail!("The supplied kit does not match this vault's recovery authority.");
    }

    let (_, old_device_sk, _, old_epoch) = old_store.get_device_state()?;
    let old_device_pk = old_device_sk.verifying_key().to_bytes();
    let certificates = old_store.list_device_certificates()?;
    let hardware_bound = certificates.iter().any(|certificate| {
        ciphervault_crypto::pq::verification_ed25519_half(&certificate.device_signing_pk)
            .map(|key| key != old_device_pk)
            .unwrap_or(true)
    });
    if hardware_bound {
        bail!(
            "This vault is hardware-bound (PIV). Hardware vaults cannot produce the ML-DSA half \
             yet; migrate to a software-key PQ vault instead."
        );
    }

    let active_head = old_store.get_active_head()?.context(
        "The vault has no active snapshot to re-encrypt. Capture one with 'ciphervault push --local' first.",
    )?;
    let active_cid: [u8; 32] = active_head
        .snapshot_id
        .as_slice()
        .try_into()
        .context("Invalid active head snapshot id")?;
    let mut snapshots = old_store.list_snapshots()?;
    if snapshots.is_empty() {
        bail!("The vault has no snapshots to re-encrypt.");
    }
    if let Some(version) = snapshots
        .iter()
        .find(|record| record.version != PROTOCOL_VERSION)
        .map(|record| record.version)
    {
        bail!("Unsupported legacy snapshot version {version}; expected only v1 snapshots.");
    }
    snapshots.sort_by_key(|record| (record.advisory_timestamp_utc, record.device_counter));
    if let Some(position) = snapshots
        .iter()
        .position(|record| record.compute_record_cid().ok() == Some(active_cid))
    {
        let active = snapshots.remove(position);
        snapshots.push(active);
    } else {
        bail!("The active head does not point at a retained local snapshot.");
    }

    let tracked = old_store.list_tracked_files()?;
    if tracked.is_empty() {
        bail!("The vault has no tracked files to migrate.");
    }
    let locator = old_store.get_recovery_descriptor_blobs()?.2;
    let backup_name = format!("vault.db.pre-pq.{}", Utc::now().format("%Y%m%d-%H%M%S"));

    let recovery_pq = root_material.derive_recovery_pq_signing_key()?;
    let (_, recovery_encryption_pk) = root_material.derive_recovery_pq_encryption_keys()?;
    let mut new_genesis = GenesisRecord {
        version: PROTOCOL_VERSION_PQ,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: recovery_pq.to_verifying_bytes(),
        recovery_encryption_pk: recovery_encryption_pk.to_bytes(),
        policy_digest: genesis.policy_digest,
        created_at_utc: Utc::now().timestamp() as u64,
        creation_nonce: random_32().to_vec(),
        signature: Vec::new(),
    };
    new_genesis.sign_pq(&recovery_pq)?;

    // Write the inventory before the destructive swap. If this fails the
    // legacy database is still active and no metadata is lost.
    let inventory_path = vault_dir.join(super::legacy_inventory::INVENTORY_FILE);
    let inventory = collect_legacy_ciphertext_inventory(
        &old_store,
        &snapshots,
        vault_id,
        locator,
        &backup_name,
        &recovery_pq,
    )?;
    super::legacy_inventory::write_atomically(&inventory_path, &to_canonical_cbor(&inventory)?)
        .with_context(|| format!("writing legacy inventory '{}'", inventory_path.display()))?;

    let new_epoch = old_epoch
        .checked_add(1)
        .context("Vault epoch counter overflow")?;
    let new_epoch_key = VaultEpochKey::generate();
    let new_device_sk = generate_signing_key();
    let new_device_id = random_32();
    let new_db = vault_dir.join("vault.db.pq-new");
    if new_db.exists() {
        fs::remove_file(&new_db)?;
    }
    let temp_dir =
        std::env::temp_dir().join(format!("cv-pq-rekey-{:032x}", rand::random::<u128>()));

    let rekey_result = (|| -> Result<(PathBuf, Vec<u8>)> {
        let new_store = LocalVaultStore::open(&new_db)?;
        let new_pq = new_store
            .init_vault_pq_at_epoch(
                &vault_id,
                &new_genesis,
                &new_device_sk,
                &new_device_id,
                &new_epoch_key,
                &locator,
                new_epoch,
                None,
            )?
            .context("the new vault did not return a hybrid device signer")?;

        let mut certificate = DeviceCertificate {
            version: PROTOCOL_VERSION_PQ,
            vault_id: vault_id.to_vec(),
            certificate_id: random_32().to_vec(),
            device_signing_pk: new_pq.to_verifying_bytes(),
            permissions: 0xFFFFFFFF,
            authority_generation: 1,
            issued_at_utc: Utc::now().timestamp() as u64,
            signature: Vec::new(),
        };
        certificate.sign_pq(&recovery_pq)?;
        new_store.save_device_certificate(&certificate)?;

        for (path, file_id) in &tracked {
            new_store.import_tracked_file(&path.to_string_lossy(), file_id)?;
        }

        let total = snapshots.len();
        let mut parent_ids: Vec<[u8; 32]> = Vec::new();
        let mut last_record: Option<ciphervault_format::SnapshotRecord> = None;
        let mut last_cid: [u8; 32] = [0u8; 32];

        for (index, record) in snapshots.iter().enumerate() {
            let record_cid = record.compute_record_cid()?;
            let (stored_record, encrypted_manifest) = old_store.get_snapshot(&record_cid)?;
            if stored_record.compute_record_cid()? != record_cid {
                bail!(
                    "Local snapshot {}/{} does not round-trip to the same CID",
                    index + 1,
                    total
                );
            }
            let old_epoch_key = old_store.get_epoch_key(record.epoch)?;
            let manifest_key = Zeroizing::new(old_epoch_key.derive_manifest_key(record.epoch)?);
            let aad = [
                b"CipherVault-Manifest:".as_slice(),
                vault_id.as_slice(),
                &record.epoch.to_le_bytes(),
            ]
            .concat();
            let manifest_bytes =
                Zeroizing::new(decrypt_chunk(&manifest_key, &encrypted_manifest, &aad)?);
            let manifest: SnapshotManifest = from_canonical_cbor(&manifest_bytes)?;

            let mut snapshot_tracked = Vec::with_capacity(manifest.files.len());
            let mut chunk_cids = Vec::new();
            for file in &manifest.files {
                let file_id: [u8; 32] = file
                    .file_id
                    .as_slice()
                    .try_into()
                    .context("Invalid file id in a legacy snapshot manifest")?;
                snapshot_tracked.push((PathBuf::from(&file.relative_path), file_id));
                for cid in &file.chunk_cids {
                    chunk_cids.push(
                        <[u8; 32]>::try_from(cid.as_slice())
                            .context("Invalid chunk CID in a legacy snapshot manifest")?,
                    );
                }
            }
            let chunks = old_store.get_chunks(&chunk_cids)?;
            if chunks.len() != chunk_cids.len() {
                bail!(
                    "Snapshot {}/{} is missing {} chunk(s) locally",
                    index + 1,
                    total,
                    chunk_cids.len().saturating_sub(chunks.len())
                );
            }

            if temp_dir.exists() {
                let _ = fs::remove_dir_all(&temp_dir);
            }
            fs::create_dir_all(&temp_dir)?;
            let _ = ciphervault_file_lock::lock_secret_directory(&temp_dir);
            ciphervault_snapshot::restore_snapshot(
                &temp_dir,
                &vault_id,
                &old_epoch_key,
                record.epoch,
                &encrypted_manifest,
                &chunks,
            )
            .with_context(|| {
                format!(
                    "decrypting snapshot {}/{} ({})",
                    index + 1,
                    total,
                    hex::encode(record_cid)
                )
            })?;

            let (epoch, epoch_key) = if index == 0 {
                (new_epoch, new_epoch_key.clone())
            } else {
                new_store.rotate_epoch_key()?
            };
            let output = create_snapshot_with_signer(
                &temp_dir,
                &snapshot_tracked,
                &vault_id,
                epoch,
                &epoch_key,
                parent_ids.clone(),
                &new_device_id,
                (index + 1) as u64,
                1,
                &DeviceSigner::SoftwarePq(&new_pq),
            )?;
            if output.record.version != PROTOCOL_VERSION_PQ {
                bail!("Re-capture did not produce a v2 snapshot record");
            }
            new_store.save_snapshot(&output.record, &output.encrypted_manifest, &output.chunks)?;
            new_store.increment_device_counter()?;
            println!(
                "  Re-encrypted snapshot {}/{} into epoch {}",
                index + 1,
                total,
                epoch
            );

            last_cid = output.record.compute_record_cid()?;
            parent_ids = vec![last_cid];
            last_record = Some(output.record);

            let _ = super::push::shred_working_tree_files(&temp_dir, &snapshot_tracked);
            let _ = fs::remove_dir_all(&temp_dir);
        }

        let last_record = last_record.context("no snapshot was re-encrypted")?;
        let recovery_set = new_store.prepare_recovery_set(&last_record)?;
        let mut new_head = HeadRecord {
            version: HEAD_RECORD_VERSION_PQ,
            vault_id: vault_id.to_vec(),
            snapshot_id: last_cid.to_vec(),
            parent_snapshot_ids: last_record.parent_snapshot_ids.clone(),
            closure_digest: recovery_set.closure.compute_base_closure_digest()?.to_vec(),
            device_id: new_device_id.to_vec(),
            device_counter: snapshots.len() as u64,
            authority_generation: Some(1),
            signature: Vec::new(),
        };
        new_head.sign_pq(&new_pq)?;
        new_store.set_head(&new_head)?;
        let new_snapshot_id = last_record.snapshot_id.clone();
        drop(new_store);
        Ok((new_db.clone(), new_snapshot_id))
    })();

    // Always remove any plaintext materialization, even on failure.
    let _ = fs::remove_dir_all(&temp_dir);
    drop(old_store);
    let (new_db, new_snapshot_id) = rekey_result?;

    // Write the matching v2 kit before the destructive swap: if this fails the
    // legacy database is still intact and the operator can retry.
    let new_kit_path = kit_path.with_file_name(format!(
        "{}.pq.txt",
        kit_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|stem| !stem.is_empty())
            .unwrap_or("recovery-kit")
    ));
    let new_kit = OfflineRecoveryKit::create_with_version(
        &vault_id,
        &root_material,
        kit.operator_endpoints.clone(),
        2,
    )?;
    fs::write(&new_kit_path, new_kit.format_printable())?;

    // The old kit cannot verify the v2 genesis or the v2 certificate. Mark it
    // retired instead of moving or deleting the user's file.
    let retired_marker = PathBuf::from(format!("{}.retired", kit_path.display()));
    fs::write(
        &retired_marker,
        format!(
            "This v1 recovery kit is retired.\nUse '{}' for the migrated vault.\nThe v1 kit cannot verify the v2 genesis or the v2 device certificate.\n",
            new_kit_path.display()
        ),
    )?;

    let backup = vault_dir.join(&backup_name);
    fs::write(pq_swap_marker(&vault_dir), &backup_name)?;
    fs::rename(&db_path, &backup)?;
    for suffix in ["-wal", "-shm"] {
        let old = suite_sidecar(&db_path, suffix);
        if old.exists() {
            fs::rename(&old, suite_sidecar(&backup, suffix))?;
        }
    }
    if let Err(error) = fs::rename(&new_db, &db_path) {
        // Never leave the workspace without an active database: put the legacy
        // database and its sidecars back before returning the activation error.
        let _ = fs::rename(&backup, &db_path);
        for suffix in ["-wal", "-shm"] {
            let backup_sidecar = suite_sidecar(&backup, suffix);
            if backup_sidecar.exists() {
                let _ = fs::rename(&backup_sidecar, suite_sidecar(&db_path, suffix));
            }
        }
        let _ = fs::remove_file(pq_swap_marker(&vault_dir));
        return Err(error).with_context(|| {
            format!(
                "activating the migrated database failed; the legacy database was restored from '{}'",
                backup.display()
            )
        });
    }
    for suffix in ["-wal", "-shm"] {
        let new = suite_sidecar(&new_db, suffix);
        if new.exists() {
            fs::rename(&new, suite_sidecar(&db_path, suffix))?;
        }
    }
    let _ = fs::remove_file(pq_swap_marker(&vault_dir));

    println!(
        "{}",
        "✓ Vault re-rooted to CV-PQ-1 and all locally retained snapshots re-encrypted."
            .bold()
            .green()
    );
    println!("  New epoch:    {}", new_epoch);
    println!("  New snapshot: {}", hex::encode(new_snapshot_id));
    println!("  New PQ kit:   {}", new_kit_path.display());
    println!("  Legacy inventory: {}", inventory_path.display());
    println!(
        "  Old kit:      {} (marked retired)",
        retired_marker.display()
    );
    println!(
        "  Legacy DB:    {} (kept as a backup; contains the old Ed25519/X25519 material)",
        backup.display()
    );
    println!();
    println!(
        "{}",
        format!(
            "Next: run 'ciphervault push' to publish the new genesis, certificate, envelope and head, then 'ciphervault recovery test --kit {}'.",
            new_kit_path.display()
        )
        .yellow()
    );
    println!(
        "{}",
        "Snapshots and X25519 envelopes already held by operators remain exposed until they are expired everywhere: \
         after the push, run 'ciphervault recovery expire --kit <new PQ kit> --purge-legacy' and check 'ciphervault recovery audit'."
            .yellow()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphervault_crypto::RecoverySecret;
    use ciphervault_format::HEAD_RECORD_VERSION_V2;
    use ciphervault_snapshot::create_snapshot;

    #[tokio::test]
    async fn rekey_rebuilds_v1_vault_as_pq_and_preserves_content() {
        let root =
            std::env::temp_dir().join(format!("cv-pq-rekey-test-{:032x}", rand::random::<u128>()));
        let vault_dir = root.join(VAULT_DIR);
        fs::create_dir_all(&vault_dir).unwrap();
        let db_path = vault_dir.join(DB_FILE);

        let vault_id = [7u8; 32];
        let device_id = [8u8; 32];
        let device_sk = generate_signing_key();
        let recovery = RecoverySecret::generate();
        let recovery_sk = recovery.derive_recovery_signing_key().unwrap();
        let (_, recovery_enc) = recovery.derive_recovery_encryption_keys().unwrap();
        let epoch_key = VaultEpochKey::generate();

        let mut genesis = GenesisRecord {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.to_vec(),
            recovery_signing_pk: recovery_sk.verifying_key().as_bytes().to_vec(),
            recovery_encryption_pk: recovery_enc.as_bytes().to_vec(),
            policy_digest: vec![0u8; 32],
            created_at_utc: 1,
            creation_nonce: vec![0u8; 32],
            signature: Vec::new(),
        };
        genesis.sign(&recovery_sk).unwrap();

        let store = LocalVaultStore::open(&db_path).unwrap();
        store
            .init_vault(
                &vault_id,
                &genesis,
                &device_sk,
                &device_id,
                &epoch_key,
                &recovery.derive_recovery_locator().unwrap(),
            )
            .unwrap();
        let mut certificate = DeviceCertificate {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.to_vec(),
            certificate_id: vec![9u8; 32],
            device_signing_pk: device_sk.verifying_key().to_bytes().to_vec(),
            permissions: 0xFFFFFFFF,
            authority_generation: 1,
            issued_at_utc: 1,
            signature: Vec::new(),
        };
        certificate.sign(&recovery_sk).unwrap();
        store.save_device_certificate(&certificate).unwrap();

        fs::write(root.join(".env"), b"hello migration\n").unwrap();
        let file_id = store.track_file(".env").unwrap();
        let output = create_snapshot(
            &root,
            &[(PathBuf::from(".env"), file_id)],
            &vault_id,
            1,
            &epoch_key,
            Vec::new(),
            &device_id,
            1,
            1,
            &device_sk,
        )
        .unwrap();
        store
            .save_snapshot(&output.record, &output.encrypted_manifest, &output.chunks)
            .unwrap();
        store.increment_device_counter().unwrap();
        let mut head = HeadRecord {
            version: HEAD_RECORD_VERSION_V2,
            vault_id: vault_id.to_vec(),
            snapshot_id: output.record.compute_record_cid().unwrap().to_vec(),
            parent_snapshot_ids: Vec::new(),
            closure_digest: Vec::new(),
            device_id: device_id.to_vec(),
            device_counter: 1,
            authority_generation: Some(1),
            signature: Vec::new(),
        };
        head.sign(&device_sk).unwrap();
        store.set_head(&head).unwrap();

        fs::write(root.join(".env"), b"hello migration v2\n").unwrap();
        let second = create_snapshot(
            &root,
            &[(PathBuf::from(".env"), file_id)],
            &vault_id,
            1,
            &epoch_key,
            vec![output.record.compute_record_cid().unwrap()],
            &device_id,
            2,
            1,
            &device_sk,
        )
        .unwrap();
        store
            .save_snapshot(&second.record, &second.encrypted_manifest, &second.chunks)
            .unwrap();
        store.increment_device_counter().unwrap();
        let mut second_head = HeadRecord {
            version: HEAD_RECORD_VERSION_V2,
            vault_id: vault_id.to_vec(),
            snapshot_id: second.record.compute_record_cid().unwrap().to_vec(),
            parent_snapshot_ids: second.record.parent_snapshot_ids.clone(),
            closure_digest: Vec::new(),
            device_id: device_id.to_vec(),
            device_counter: 2,
            authority_generation: Some(1),
            signature: Vec::new(),
        };
        second_head.sign(&device_sk).unwrap();
        store.set_head(&second_head).unwrap();
        drop(store);

        let first_cid = output.record.compute_record_cid().unwrap();
        let second_cid = second.record.compute_record_cid().unwrap();
        let old_object_cids: BTreeSet<[u8; 32]> = output
            .chunks
            .iter()
            .chain(second.chunks.iter())
            .map(|chunk| chunk.compute_cid().unwrap())
            .collect();
        assert!(!old_object_cids.is_empty());

        let kit =
            OfflineRecoveryKit::create_with_version(&vault_id, &recovery, Vec::new(), 1).unwrap();
        let kit_path = root.join("kit.txt");
        fs::write(&kit_path, kit.format_printable()).unwrap();

        // PQ-EXP-02: purging during the migration is refused before anything
        // changes; the legacy operator ciphertext has no receipts yet.
        let refused = cmd_pq_rekey(root.to_str().unwrap(), &kit_path, true).await;
        assert!(
            refused.is_err(),
            "migrate pq --purge-legacy must be refused"
        );
        assert!(!vault_dir.join("legacy-ciphertext-inventory.cbor").exists());
        assert!(!LocalVaultStore::open(&db_path)
            .unwrap()
            .is_pq_vault()
            .unwrap());

        cmd_pq_rekey(root.to_str().unwrap(), &kit_path, false)
            .await
            .unwrap();

        let inventory_path = vault_dir.join("legacy-ciphertext-inventory.cbor");
        let inventory: LegacyCiphertextInventory =
            from_canonical_cbor(&fs::read(&inventory_path).unwrap()).unwrap();
        assert_eq!(inventory.version, PROTOCOL_VERSION_PQ);
        assert_eq!(inventory.vault_id, vault_id.to_vec());
        assert!(inventory.source_backup.starts_with("vault.db.pre-pq."));
        assert!(
            vault_dir.join(&inventory.source_backup).is_file(),
            "the legacy backup must survive the migration"
        );
        assert!(inventory
            .snapshot_ids
            .iter()
            .any(|cid| cid == &first_cid.to_vec()));
        assert!(inventory
            .snapshot_ids
            .iter()
            .any(|cid| cid == &second_cid.to_vec()));
        assert!(inventory.object_cids.iter().any(|cid| {
            old_object_cids
                .iter()
                .any(|old| old.as_slice() == cid.as_slice())
        }));

        let store = LocalVaultStore::open(&db_path).unwrap();
        assert!(store.is_pq_vault().unwrap());
        let new_genesis = store.get_genesis_record().unwrap();
        assert_eq!(new_genesis.version, PROTOCOL_VERSION_PQ);
        assert!(new_genesis.verify().is_ok());
        assert!(inventory.verify(&new_genesis.recovery_signing_pk).is_ok());
        let new_kit_path = root.join("kit.pq.txt");
        let new_kit =
            OfflineRecoveryKit::parse_from_printable(&fs::read_to_string(&new_kit_path).unwrap())
                .unwrap();
        assert_eq!(new_kit.version, 2);
        assert_eq!(
            new_kit.recovery_signing_pk_hex,
            hex::encode(&new_genesis.recovery_signing_pk)
        );
        let device_pk = store.device_capture_public_key().unwrap();
        let head = store.get_active_head().unwrap().expect("head");
        assert_eq!(head.version, HEAD_RECORD_VERSION_PQ);
        assert!(head.verify(&device_pk).is_ok());
        assert_eq!(head.device_counter, 2);
        assert_eq!(head.parent_snapshot_ids.len(), 1);
        assert_eq!(store.list_snapshots().unwrap().len(), 2);

        let cid: [u8; 32] = head.snapshot_id.as_slice().try_into().unwrap();
        let (record, encrypted_manifest) = store.get_snapshot(&cid).unwrap();
        assert_eq!(record.version, PROTOCOL_VERSION_PQ);
        let epoch_key = store.get_epoch_key(record.epoch).unwrap();
        let manifest_key = Zeroizing::new(epoch_key.derive_manifest_key(record.epoch).unwrap());
        let aad = [
            b"CipherVault-Manifest:".as_slice(),
            vault_id.as_slice(),
            &record.epoch.to_le_bytes(),
        ]
        .concat();
        let manifest_bytes =
            Zeroizing::new(decrypt_chunk(&manifest_key, &encrypted_manifest, &aad).unwrap());
        let manifest: SnapshotManifest = from_canonical_cbor(&manifest_bytes).unwrap();
        let mut cids = Vec::new();
        for file in &manifest.files {
            for cid in &file.chunk_cids {
                cids.push(<[u8; 32]>::try_from(cid.as_slice()).unwrap());
            }
        }
        let chunks = store.get_chunks(&cids).unwrap();
        let out_dir = root.join("restored");
        ciphervault_snapshot::restore_snapshot(
            &out_dir,
            &vault_id,
            &epoch_key,
            record.epoch,
            &encrypted_manifest,
            &chunks,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(out_dir.join(".env")).unwrap(),
            "hello migration v2\n"
        );
        assert_eq!(
            fs::read_to_string(root.join(".env")).unwrap(),
            "hello migration v2\n"
        );

        let records = store.list_snapshots().unwrap();
        let oldest = records
            .iter()
            .find(|record| record.device_counter == 1)
            .expect("the first historical snapshot");
        let oldest_cid = oldest.compute_record_cid().unwrap();
        let (oldest_record, oldest_manifest) = store.get_snapshot(&oldest_cid).unwrap();
        let oldest_key = store.get_epoch_key(oldest_record.epoch).unwrap();
        let oldest_manifest_key =
            Zeroizing::new(oldest_key.derive_manifest_key(oldest_record.epoch).unwrap());
        let oldest_aad = [
            b"CipherVault-Manifest:".as_slice(),
            vault_id.as_slice(),
            &oldest_record.epoch.to_le_bytes(),
        ]
        .concat();
        let oldest_plain = Zeroizing::new(
            decrypt_chunk(&oldest_manifest_key, &oldest_manifest, &oldest_aad).unwrap(),
        );
        let oldest_parsed: SnapshotManifest = from_canonical_cbor(&oldest_plain).unwrap();
        let mut oldest_cids = Vec::new();
        for file in &oldest_parsed.files {
            for cid in &file.chunk_cids {
                oldest_cids.push(<[u8; 32]>::try_from(cid.as_slice()).unwrap());
            }
        }
        let oldest_chunks = store.get_chunks(&oldest_cids).unwrap();
        let oldest_out = root.join("restored-oldest");
        ciphervault_snapshot::restore_snapshot(
            &oldest_out,
            &vault_id,
            &oldest_key,
            oldest_record.epoch,
            &oldest_manifest,
            &oldest_chunks,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(oldest_out.join(".env")).unwrap(),
            "hello migration\n"
        );
        let retired_marker = root.join("kit.txt.retired");
        assert!(retired_marker.is_file());
        assert!(fs::read_to_string(&retired_marker)
            .unwrap()
            .contains("kit.pq.txt"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn interrupted_swap_marker_restores_the_legacy_database() {
        let root =
            std::env::temp_dir().join(format!("cv-pq-swap-test-{:032x}", rand::random::<u128>()));
        let vault_dir = root.join(VAULT_DIR);
        fs::create_dir_all(&vault_dir).unwrap();
        let backup_name = "vault.db.pre-pq.20261203-120000";
        fs::write(vault_dir.join(backup_name), b"legacy").unwrap();
        fs::write(pq_swap_marker(&vault_dir), backup_name).unwrap();

        recover_interrupted_swap(&vault_dir).unwrap();

        assert_eq!(
            fs::read(vault_dir.join(DB_FILE)).unwrap(),
            b"legacy".to_vec()
        );
        assert!(!pq_swap_marker(&vault_dir).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn completed_swap_marker_is_cleared_without_touching_the_database() {
        let root = std::env::temp_dir().join(format!(
            "cv-pq-swap-complete-test-{:032x}",
            rand::random::<u128>()
        ));
        let vault_dir = root.join(VAULT_DIR);
        fs::create_dir_all(&vault_dir).unwrap();
        let backup_name = "vault.db.pre-pq.20261203-120000";
        fs::write(vault_dir.join(DB_FILE), b"pq").unwrap();
        fs::write(vault_dir.join(backup_name), b"legacy").unwrap();
        fs::write(pq_swap_marker(&vault_dir), backup_name).unwrap();

        recover_interrupted_swap(&vault_dir).unwrap();

        assert_eq!(fs::read(vault_dir.join(DB_FILE)).unwrap(), b"pq".to_vec());
        assert!(!pq_swap_marker(&vault_dir).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_swap_marker_is_rejected() {
        let root = std::env::temp_dir().join(format!(
            "cv-pq-swap-bad-test-{:032x}",
            rand::random::<u128>()
        ));
        let vault_dir = root.join(VAULT_DIR);
        fs::create_dir_all(&vault_dir).unwrap();
        fs::write(pq_swap_marker(&vault_dir), "../vault.db.pre-pq.evil").unwrap();

        assert!(recover_interrupted_swap(&vault_dir).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
