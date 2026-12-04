//! `ciphervault recovery expire` — retire old snapshots, epoch envelopes and
//! object ciphertext from every operator replica.
//!
//! The command retains the newest `--keep` snapshots plus the active head,
//! computes the object set that is unique to the retired snapshots, finds the
//! envelopes whose epochs are no longer used by a retained snapshot, signs a
//! recovery-authority `ExpiryCommitment`, and requires a verified receipt from
//! every configured operator before reporting success.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use ciphervault_crypto::decrypt_chunk;
use ciphervault_format::{
    compute_digest, from_canonical_cbor, to_canonical_cbor, EpochEnvelope, ExpiryCommitment,
    ExpiryReceipt, SnapshotManifest, SnapshotRecord, Suite,
};
use ciphervault_local_store::LocalVaultStore;
use ciphervault_recovery::OfflineRecoveryKit;
use ciphervault_storage::client::OperatorClient;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use crate::util::{DB_FILE, VAULT_DIR};

pub(crate) async fn cmd_recovery_expire(
    kit: Option<PathBuf>,
    keep: usize,
    operators: Vec<String>,
    dry_run: bool,
) -> Result<()> {
    if keep == 0 {
        bail!("--keep must be at least 1");
    }
    let text = super::recovery_key::load_canonical_kit_text(kit, Vec::new())?;
    let kit = OfflineRecoveryKit::parse_from_printable(text.as_str())
        .context("parsing the recovery kit")?;
    let root_material = kit
        .validate_and_extract_secret()
        .context("validating the recovery kit")?;
    let vault_id: [u8; 32] = hex::decode(&kit.vault_id_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("kit vault id is not 32 bytes"))?;
    let locator: [u8; 32] = hex::decode(&kit.recovery_locator_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("kit locator is not 32 bytes"))?;
    let suite = match kit.version {
        1 => Suite::Legacy,
        2 => Suite::Pq1,
        other => bail!("unsupported recovery kit version {other}"),
    };

    let cwd = std::env::current_dir()?;
    let vault_dir = if cwd.file_name().and_then(|name| name.to_str()) == Some(VAULT_DIR) {
        cwd.clone()
    } else {
        cwd.join(VAULT_DIR)
    };
    let db_path = vault_dir.join(DB_FILE);
    if !db_path.is_file() {
        bail!("No vault database found at '{}'", db_path.display());
    }

    // Keep the store borrow inside this block: LocalVaultStore is !Sync and
    // must not be held across the operator awaits below.
    let (snapshot_ids, epochs, object_cids) = {
        let store = LocalVaultStore::open(&db_path)?;
        if store.get_vault_id()? != vault_id {
            bail!("The recovery kit does not belong to this vault");
        }
        if store.is_pq_vault()? != suite.is_pq() {
            bail!("The recovery kit suite does not match the vault");
        }
        let active_head = store.get_active_head()?;
        let active = active_head
            .as_ref()
            .and_then(|head| <[u8; 32]>::try_from(head.snapshot_id.as_slice()).ok());
        let (retained, expired) = partition_snapshots(store.list_snapshots()?, keep, active)?;
        if expired.is_empty() {
            bail!("No snapshots are older than the retention window");
        }

        let mut expired_objects = BTreeSet::new();
        let mut expired_epochs = BTreeSet::new();
        for record in &expired {
            let (objects, epoch) = snapshot_objects(&store, &vault_id, record)?;
            expired_objects.extend(objects);
            expired_epochs.insert(epoch);
        }
        let mut retained_objects = BTreeSet::new();
        let mut retained_epochs = BTreeSet::new();
        for cid in &retained {
            let record = store
                .get_snapshot(cid)
                .with_context(|| format!("reading retained snapshot {}", hex::encode(cid)))?
                .0;
            let (objects, epoch) = snapshot_objects(&store, &vault_id, &record)?;
            retained_objects.extend(objects);
            retained_epochs.insert(epoch);
        }

        let object_cids: Vec<[u8; 32]> = expired_objects
            .difference(&retained_objects)
            .copied()
            .collect();
        let envelope_epochs: Vec<u64> = expired_epochs
            .difference(&retained_epochs)
            .copied()
            .collect();
        let snapshot_ids: Vec<Vec<u8>> = expired
            .iter()
            .map(|record| record.compute_record_cid().map(|cid| cid.to_vec()))
            .collect::<Result<_, _>>()?;
        (snapshot_ids, envelope_epochs, object_cids)
    };

    let endpoints = if operators.is_empty() {
        crate::util::get_configured_operators()
    } else {
        operators
    };
    if endpoints.is_empty() {
        bail!("no operator endpoints configured; pass --operator <url>");
    }

    // Envelopes live in the operator log. Read one reachable replica; every
    // operator is asked to apply the same commitment below.
    let mut records = None;
    for endpoint in &endpoints {
        let client = OperatorClient::new(endpoint.clone());
        if let Ok(found) = client.get_recovery_records(&locator).await {
            if !found.is_empty() {
                records = Some(found);
                break;
            }
        }
    }
    let records = records.context("no operator returned recovery records for this locator")?;
    let mut envelope_cids = BTreeSet::new();
    for record in &records {
        if let Ok(envelope) = from_canonical_cbor::<EpochEnvelope>(record) {
            if envelope.vault_id == vault_id.to_vec() && epochs.contains(&envelope.epoch) {
                envelope_cids.insert(compute_digest(record));
            }
        }
    }
    if object_cids.is_empty() && envelope_cids.is_empty() {
        bail!("Nothing to retire: no unique object ciphertext and no envelope in the window");
    }

    let mut commitment = ExpiryCommitment {
        version: suite.record_version(),
        vault_id: vault_id.to_vec(),
        locator: locator.to_vec(),
        snapshot_ids,
        epochs: epochs.to_vec(),
        envelope_cids: envelope_cids.iter().map(|cid| cid.to_vec()).collect(),
        object_cids: object_cids.iter().map(|cid| cid.to_vec()).collect(),
        created_at_utc: Utc::now().timestamp() as u64,
        signature: Vec::new(),
    };
    match suite {
        Suite::Legacy => commitment.sign(&root_material.derive_recovery_signing_key()?)?,
        Suite::Pq1 => commitment.sign_pq(&root_material.derive_recovery_pq_signing_key()?)?,
    }
    let body = to_canonical_cbor(&commitment)?;
    let commitment_cid = compute_digest(&body);

    println!(
        "Retiring {} snapshot(s), {} envelope(s), {} object(s).",
        commitment.snapshot_ids.len(),
        commitment.envelope_cids.len(),
        commitment.object_cids.len()
    );
    for cid in &commitment.snapshot_ids {
        println!("  snapshot {}", hex::encode(cid));
    }
    if dry_run {
        println!("Dry run: no operator was contacted.");
        return Ok(());
    }

    let mut failures = Vec::new();
    let mut receipts = Vec::new();
    let operator_pins = crate::util::configured_operator_pins()
        .context("loading independently pinned operator identities")?;
    for endpoint in &endpoints {
        let endpoint_key = endpoint.trim_end_matches('/');
        let pin = *operator_pins.get(endpoint_key).with_context(|| {
            format!(
                "No independently pinned signing key for {endpoint}; configure operator_pins.json"
            )
        })?;
        let client = OperatorClient::new(endpoint.clone());
        client.pin_signing_key(pin);
        match client.expire_recovery(&locator, body.clone()).await {
            Ok(bytes) => match from_canonical_cbor::<ExpiryReceipt>(&bytes) {
                Ok(receipt) => {
                    let info = client
                        .get_info()
                        .await
                        .context("reading operator identity")?;
                    match suite {
                        Suite::Legacy => receipt
                            .verify(&pin)
                            .context("verifying legacy operator receipt")?,
                        Suite::Pq1 => {
                            if info.operator_hybrid_signing_pk_hex.is_empty() {
                                bail!("PQ operator did not advertise a hybrid signing key");
                            }
                            let hybrid_pk = hex::decode(&info.operator_hybrid_signing_pk_hex)
                                .context("decoding operator hybrid signing key")?;
                            receipt
                                .verify_hybrid(&hybrid_pk)
                                .context("verifying hybrid operator receipt")?;
                        }
                    }
                    receipt
                        .verify_coverage(&commitment)
                        .context("verifying operator receipt coverage")?;
                    if receipt.locator != locator.to_vec() {
                        bail!("operator receipt is bound to a different locator");
                    }
                    if receipt.commitment_cid != commitment_cid.to_vec() {
                        bail!("operator receipt is bound to a different commitment");
                    }
                    if receipt.operator_id != info.operator_id {
                        bail!("operator receipt identity mismatch");
                    }
                    println!(
                        "  {}: deleted {} envelope(s), {} object(s)",
                        endpoint,
                        receipt.deleted_envelopes.len(),
                        receipt.deleted_objects.len()
                    );
                    receipts.push(receipt);
                }
                Err(error) => failures.push(format!("{endpoint}: invalid receipt: {error}")),
            },
            Err(error) => failures.push(format!("{endpoint}: {error}")),
        }
    }

    let receipt_dir = vault_dir
        .join("expiry-receipts")
        .join(hex::encode(commitment_cid));
    fs::create_dir_all(&receipt_dir)?;
    for (index, receipt) in receipts.iter().enumerate() {
        fs::write(
            receipt_dir.join(format!("{index}.cbor")),
            to_canonical_cbor(receipt)?,
        )?;
    }
    if !failures.is_empty() {
        bail!(
            "expiry applied to {}/{} operator(s); receipts saved under '{}'; failures: {}",
            receipts.len(),
            endpoints.len(),
            receipt_dir.display(),
            failures.join("; ")
        );
    }
    println!(
        "Expiry applied to all {} operator(s); receipts: {}",
        endpoints.len(),
        receipt_dir.display()
    );
    Ok(())
}

/// Retains the newest `keep` snapshots plus the active head; everything else
/// is eligible for retirement.
fn partition_snapshots(
    mut snapshots: Vec<SnapshotRecord>,
    keep: usize,
    active: Option<[u8; 32]>,
) -> Result<(Vec<[u8; 32]>, Vec<SnapshotRecord>)> {
    snapshots.sort_by_key(|record| record.device_counter);
    let mut retained: Vec<[u8; 32]> = Vec::new();
    for record in snapshots.iter().rev().take(keep) {
        let cid = record.compute_record_cid()?;
        if !retained.contains(&cid) {
            retained.push(cid);
        }
    }
    if let Some(active) = active {
        if !retained.contains(&active) {
            retained.push(active);
        }
    }
    let expired = snapshots
        .into_iter()
        .filter(|record| match record.compute_record_cid() {
            Ok(cid) => !retained.contains(&cid),
            Err(_) => true,
        })
        .collect::<Vec<_>>();
    Ok((retained, expired))
}

/// Object CIDs and epoch for one snapshot. The manifest is decrypted locally;
/// a missing or corrupt manifest aborts the expiry rather than risking shared
/// chunks of a retained snapshot.
fn snapshot_objects(
    store: &LocalVaultStore,
    vault_id: &[u8; 32],
    record: &SnapshotRecord,
) -> Result<(Vec<[u8; 32]>, u64)> {
    let cid = record.compute_record_cid()?;
    let (stored, encrypted_manifest) = store.get_snapshot(&cid)?;
    let epoch_key = store.get_epoch_key(stored.epoch)?;
    let manifest_key = epoch_key.derive_manifest_key(stored.epoch)?;
    let aad = [
        b"CipherVault-Manifest:".as_slice(),
        vault_id.as_slice(),
        &stored.epoch.to_le_bytes(),
    ]
    .concat();
    let plain = decrypt_chunk(&manifest_key, &encrypted_manifest, &aad)?;
    let manifest: SnapshotManifest = from_canonical_cbor(&plain)?;
    let mut objects = Vec::new();
    objects.push(
        <[u8; 32]>::try_from(stored.encrypted_manifest_cid.as_slice())
            .map_err(|_| anyhow::anyhow!("manifest CID is not 32 bytes"))?,
    );
    for file in &manifest.files {
        for chunk in &file.chunk_cids {
            objects.push(
                <[u8; 32]>::try_from(chunk.as_slice())
                    .map_err(|_| anyhow::anyhow!("chunk CID is not 32 bytes"))?,
            );
        }
    }
    Ok((objects, stored.epoch))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(counter: u64) -> SnapshotRecord {
        SnapshotRecord {
            version: 1,
            vault_id: vec![0u8; 32],
            snapshot_id: vec![counter as u8; 32],
            parent_snapshot_ids: Vec::new(),
            device_id: vec![1u8; 32],
            device_counter: counter,
            authority_generation: 1,
            epoch: counter,
            encrypted_manifest_cid: vec![counter as u8 + 10; 32],
            encrypted_manifest_len: 1,
            advisory_timestamp_utc: counter,
            signature: vec![0u8; 64],
        }
    }

    #[test]
    fn active_head_is_always_retained() {
        let snapshots = vec![record(1), record(2), record(3)];
        let active = record(2).compute_record_cid().unwrap();
        let (retained, expired) = partition_snapshots(snapshots, 1, Some(active)).unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].device_counter, 1);
    }

    #[test]
    fn newest_keep_snapshots_are_retained() {
        let snapshots = vec![record(1), record(2), record(3), record(4)];
        let (retained, expired) = partition_snapshots(snapshots, 2, None).unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(expired.len(), 2);
        assert!(expired.iter().all(|record| record.device_counter <= 2));
    }
}
