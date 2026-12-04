//! `ciphervault recovery expire` — retire old snapshots, epoch envelopes and
//! object ciphertext from every operator replica.
//!
//! The command retains the newest `--keep` snapshots plus the active head,
//! computes the object set that is unique to the retired snapshots, finds the
//! envelopes whose epochs are no longer used by a retained snapshot, signs a
//! recovery-authority `ExpiryCommitment`, and requires a verified receipt from
//! every configured operator before reporting success.
//!
//! After `migrate pq`, the signed legacy ciphertext inventory is merged into
//! the commitment (PQ-EXP-02): the pre-migration snapshots, epochs, manifests
//! and objects, plus every legacy envelope of this vault that any reachable
//! replica still serves. `--purge-legacy` deletes the pre-migration database
//! backup only after every operator returned a receipt verified against an
//! independent Ed25519 pin and an independent hybrid-key pin, and a fresh read
//! of every operator log shows no legacy envelope left.

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use ciphervault_crypto::decrypt_chunk;
use ciphervault_format::{
    compute_digest, from_canonical_cbor, to_canonical_cbor, EpochEnvelope, ExpiryCommitment,
    ExpiryReceipt, HeadRecord, SnapshotManifest, SnapshotRecord, Suite, HEAD_RECORD_VERSION_PQ,
};
use ciphervault_local_store::LocalVaultStore;
use ciphervault_recovery::OfflineRecoveryKit;
use ciphervault_storage::client::OperatorClient;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::legacy_inventory::{self, InventoryState};
use crate::util::DB_FILE;

/// One operator endpoint with its independently pinned identities.
struct Target {
    endpoint: String,
    signing_pin: [u8; 32],
    hybrid_pin: Option<[u8; 32]>,
}

/// What the local vault says must be retired.
struct Plan {
    snapshot_ids: Vec<Vec<u8>>,
    epochs: BTreeSet<u64>,
    object_cids: Vec<[u8; 32]>,
    inventory: Option<Box<ciphervault_format::LegacyCiphertextInventory>>,
    active_head_snapshot: Option<Vec<u8>>,
}

pub(crate) async fn cmd_recovery_expire(
    kit: Option<PathBuf>,
    keep: usize,
    operators: Vec<String>,
    dry_run: bool,
    purge_legacy: bool,
) -> Result<()> {
    if keep == 0 {
        bail!("--keep must be at least 1");
    }
    if purge_legacy && dry_run {
        bail!("--purge-legacy deletes the legacy backup; it cannot be combined with --dry-run");
    }
    let text = super::recovery_key::load_canonical_kit_text(kit, Vec::new())?;
    let kit = OfflineRecoveryKit::parse_from_printable(text.as_str())
        .context("parsing the recovery kit")?;
    let root_material = kit
        .validate_and_extract_secret()
        .context("validating the recovery kit")?;
    let vault_id: [u8; 32] = hex::decode(&kit.vault_id_hex)?
        .try_into()
        .map_err(|_| anyhow!("kit vault id is not 32 bytes"))?;
    let locator: [u8; 32] = hex::decode(&kit.recovery_locator_hex)?
        .try_into()
        .map_err(|_| anyhow!("kit locator is not 32 bytes"))?;
    let suite = match kit.version {
        1 => Suite::Legacy,
        2 => Suite::Pq1,
        other => bail!("unsupported recovery kit version {other}"),
    };

    let vault_dir = legacy_inventory::vault_dir_from_cwd()?;
    let plan = plan_retirement(&vault_dir, &vault_id, suite, keep, purge_legacy)?;

    let endpoints = if operators.is_empty() {
        crate::util::get_configured_operators()
    } else {
        operators
    };
    if endpoints.is_empty() {
        bail!("no operator endpoints configured; pass --operator <url>");
    }

    // Resolve every pin before any operator receives a deletion request, so a
    // missing pin can never leave the fleet half-expired.
    let targets = if dry_run {
        Vec::new()
    } else {
        resolve_targets(&endpoints, suite, purge_legacy)?
    };

    // Envelopes live in the operator logs. Read every replica: one replica
    // that withholds or lost a record must not hide an envelope that another
    // replica still serves.
    let mut logs: BTreeMap<String, Result<Vec<Vec<u8>>, String>> = BTreeMap::new();
    for endpoint in &endpoints {
        let client = OperatorClient::new(endpoint.clone());
        let records = client
            .get_recovery_records(&locator)
            .await
            .map_err(|error| error.to_string());
        logs.insert(endpoint.clone(), records);
    }
    if logs.values().all(|records| match records {
        Ok(records) => records.is_empty(),
        Err(_) => true,
    }) {
        bail!("no operator returned recovery records for this locator");
    }
    let mut envelope_cids = BTreeSet::new();
    for records in logs.values().filter_map(|records| records.as_ref().ok()) {
        for record in records {
            if let Ok(envelope) = from_canonical_cbor::<EpochEnvelope>(record) {
                if envelope.vault_id.as_slice() != vault_id.as_slice() {
                    continue;
                }
                let legacy = plan.inventory.is_some()
                    && legacy_inventory::is_legacy_envelope(&envelope, &vault_id, &plan.epochs);
                if legacy || plan.epochs.contains(&envelope.epoch) {
                    envelope_cids.insert(compute_digest(record));
                }
            }
        }
    }
    // `push` uploads every recovery-set record (genesis, certificate, epoch
    // envelope) as an object too, so an envelope's sealed epoch key also sits
    // at `objects/<envelope CID>`. A commitment may name a CID only once, so
    // the object copies of the envelopes removed from the logs are retired by
    // a second commitment; every other copy joins the first one.
    let mut copy_cids: BTreeSet<[u8; 32]> = envelope_cids.clone();
    if let Some(inventory) = &plan.inventory {
        copy_cids.extend(legacy_inventory::bootstrap_object_cids(inventory)?);
    }
    let snapshot_cids: BTreeSet<Vec<u8>> = plan.snapshot_ids.iter().cloned().collect();
    let mut object_cids: BTreeSet<[u8; 32]> = plan.object_cids.iter().copied().collect();
    object_cids.extend(
        copy_cids
            .iter()
            .filter(|cid| !envelope_cids.contains(*cid) && !snapshot_cids.contains(&cid[..]))
            .copied(),
    );
    if object_cids.is_empty() && envelope_cids.is_empty() {
        bail!("Nothing to retire: no unique object ciphertext and no envelope in the window");
    }

    let created_at_utc = Utc::now().timestamp() as u64;
    let sign = |envelopes: &BTreeSet<[u8; 32]>, objects: &BTreeSet<[u8; 32]>| -> Result<Signed> {
        let mut commitment = ExpiryCommitment {
            version: suite.record_version(),
            vault_id: vault_id.to_vec(),
            locator: locator.to_vec(),
            snapshot_ids: plan.snapshot_ids.clone(),
            epochs: plan.epochs.iter().copied().collect(),
            envelope_cids: envelopes.iter().map(|cid| cid.to_vec()).collect(),
            object_cids: objects.iter().map(|cid| cid.to_vec()).collect(),
            created_at_utc,
            signature: Vec::new(),
        };
        match suite {
            Suite::Legacy => commitment.sign(&root_material.derive_recovery_signing_key()?)?,
            Suite::Pq1 => commitment.sign_pq(&root_material.derive_recovery_pq_signing_key()?)?,
        }
        let body = to_canonical_cbor(&commitment)?;
        let cid = compute_digest(&body);
        Ok(Signed {
            commitment,
            body,
            cid,
        })
    };
    let primary = sign(&envelope_cids, &object_cids)?;
    let copies = if envelope_cids.is_empty() {
        None
    } else {
        Some(sign(&BTreeSet::new(), &envelope_cids)?)
    };

    if let Some(inventory) = &plan.inventory {
        println!(
            "Including the legacy ciphertext inventory: {} pre-migration snapshot(s), {} epoch(s).",
            inventory.snapshot_ids.len(),
            inventory.epochs.len()
        );
    }
    println!(
        "Retiring {} snapshot(s), {} envelope(s) (log record and object copy), {} other object(s).",
        primary.commitment.snapshot_ids.len(),
        envelope_cids.len(),
        primary.commitment.object_cids.len()
    );
    for cid in &primary.commitment.snapshot_ids {
        println!("  snapshot {}", hex::encode(cid));
    }
    if dry_run {
        println!("Dry run: operator logs were read; no deletion was sent.");
        return Ok(());
    }

    // Persist the commitments before any deletion so the evidence for a
    // partially applied run is never lost.
    let receipt_dir = vault_dir
        .join("expiry-receipts")
        .join(hex::encode(primary.cid));
    fs::create_dir_all(&receipt_dir)?;
    legacy_inventory::write_atomically(&receipt_dir.join("commitment.cbor"), &primary.body)?;
    if let Some(copies) = &copies {
        legacy_inventory::write_atomically(
            &receipt_dir.join("copies-commitment.cbor"),
            &copies.body,
        )?;
    }

    let mut failures = Vec::new();
    let mut covered = 0usize;
    for target in &targets {
        let stem = legacy_inventory::receipt_file_stem(&target.endpoint);
        let applied = async {
            if plan.inventory.is_some() {
                let log = logs
                    .get(&target.endpoint)
                    .cloned()
                    .unwrap_or_else(|| Err("not read".into()));
                check_pq_head_interlock(plan.active_head_snapshot.as_deref(), log)?;
            }
            let receipt = apply_to_operator(
                target,
                suite,
                &locator,
                &primary,
                &receipt_dir.join(format!("{stem}.cbor")),
            )
            .await?;
            let deleted_envelopes = receipt.deleted_envelopes.len();
            let mut deleted_objects = receipt.deleted_objects.len();
            let mut absent = receipt.already_absent.len();
            if let Some(copies) = &copies {
                let receipt = apply_to_operator(
                    target,
                    suite,
                    &locator,
                    copies,
                    &receipt_dir.join(format!("{stem}.copies.cbor")),
                )
                .await
                .context("retiring the envelope object copies")?;
                deleted_objects += receipt.deleted_objects.len();
                absent += receipt.already_absent.len();
            }
            Ok::<_, anyhow::Error>((deleted_envelopes, deleted_objects, absent))
        }
        .await;
        match applied {
            Ok((envelopes, objects, absent)) => {
                covered += 1;
                println!(
                    "  {}: deleted {envelopes} envelope(s), {objects} object(s); {absent} already absent",
                    target.endpoint
                );
            }
            Err(error) => failures.push(format!("{}: {error:#}", target.endpoint)),
        }
    }

    if !failures.is_empty() {
        bail!(
            "expiry applied to {covered}/{} operator(s); the commitment and receipts are saved under '{}'{}; failures: {}",
            targets.len(),
            receipt_dir.display(),
            if purge_legacy {
                "; the legacy backup was NOT deleted"
            } else {
                ""
            },
            failures.join("; ")
        );
    }
    println!(
        "Expiry applied to all {} operator(s); receipts: {}",
        targets.len(),
        receipt_dir.display()
    );

    if purge_legacy {
        let inventory = plan
            .inventory
            .as_ref()
            .context("--purge-legacy needs a pending legacy inventory")?;
        purge_after_receipts(
            &vault_dir,
            &targets,
            &locator,
            &vault_id,
            inventory,
            &plan.epochs,
            &copy_cids,
            &primary.cid,
        )
        .await?;
    }
    Ok(())
}

/// A signed commitment and its canonical bytes and CID.
struct Signed {
    commitment: ExpiryCommitment,
    body: Vec<u8>,
    cid: [u8; 32],
}

/// Legacy material may only leave an operator that already stores the
/// migrated PQ head; otherwise it would hold neither recovery path.
fn check_pq_head_interlock(active: Option<&[u8]>, log: Result<Vec<Vec<u8>>, String>) -> Result<()> {
    let active =
        active.context("the vault has no active head; push before retiring legacy ciphertext")?;
    let records = log.map_err(|error| anyhow!("unreachable while reading its log: {error}"))?;
    let stores_pq_head = records.iter().any(|record| {
        from_canonical_cbor::<HeadRecord>(record).is_ok_and(|head| {
            head.version == HEAD_RECORD_VERSION_PQ && head.snapshot_id.as_slice() == active
        })
    });
    if !stores_pq_head {
        bail!(
            "does not store the migrated PQ head yet; run 'ciphervault push' first (nothing was deleted on it)"
        );
    }
    Ok(())
}

/// Reads the local vault and the legacy inventory into a retirement plan.
fn plan_retirement(
    vault_dir: &Path,
    vault_id: &[u8; 32],
    suite: Suite,
    keep: usize,
    purge_legacy: bool,
) -> Result<Plan> {
    // LocalVaultStore is !Sync: keep it out of the async operator calls.
    let store = LocalVaultStore::open(vault_dir.join(DB_FILE))?;
    if store.get_vault_id()? != *vault_id {
        bail!("The recovery kit does not belong to this vault");
    }
    if store.is_pq_vault()? != suite.is_pq() {
        bail!("The recovery kit suite does not match the vault");
    }
    let inventory = match legacy_inventory::load_inventory(vault_dir, &store)? {
        InventoryState::Pending(inventory) => Some(inventory),
        InventoryState::Retired(_) if purge_legacy => {
            bail!("The legacy ciphertext inventory is already retired; nothing to purge")
        }
        InventoryState::Absent if purge_legacy => bail!(
            "--purge-legacy needs the legacy ciphertext inventory written by 'ciphervault migrate pq'; none was found"
        ),
        InventoryState::Retired(_) | InventoryState::Absent => None,
    };

    let active_head = store.get_active_head()?;
    let active = active_head
        .as_ref()
        .and_then(|head| <[u8; 32]>::try_from(head.snapshot_id.as_slice()).ok());
    let (retained, expired) = partition_snapshots(store.list_snapshots()?, keep, active)?;

    let mut expired_objects = BTreeSet::new();
    let mut expired_epochs = BTreeSet::new();
    for record in &expired {
        let (objects, epoch) = snapshot_objects(&store, vault_id, record)?;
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
        let (objects, epoch) = snapshot_objects(&store, vault_id, &record)?;
        retained_objects.extend(objects);
        retained_epochs.insert(epoch);
    }

    let mut snapshot_ids: BTreeSet<Vec<u8>> = expired
        .iter()
        .map(|record| record.compute_record_cid().map(|cid| cid.to_vec()))
        .collect::<Result<_, _>>()?;
    let mut epochs: BTreeSet<u64> = expired_epochs
        .difference(&retained_epochs)
        .copied()
        .collect();
    if let Some(inventory) = &inventory {
        for epoch in &inventory.epochs {
            if retained_epochs.contains(epoch) {
                bail!(
                    "legacy inventory epoch {epoch} is still used by a retained snapshot; refusing to retire it"
                );
            }
            epochs.insert(*epoch);
        }
        snapshot_ids.extend(inventory.snapshot_ids.iter().cloned());
        for cid in inventory
            .object_cids
            .iter()
            .chain(inventory.manifest_cids.iter())
        {
            expired_objects.insert(
                <[u8; 32]>::try_from(cid.as_slice())
                    .map_err(|_| anyhow!("legacy inventory object CID is not 32 bytes"))?,
            );
        }
    }
    if snapshot_ids.is_empty() {
        bail!(
            "No snapshots are older than the retention window and no legacy inventory is pending"
        );
    }
    let object_cids: Vec<[u8; 32]> = expired_objects
        .difference(&retained_objects)
        .copied()
        .collect();
    Ok(Plan {
        snapshot_ids: snapshot_ids.into_iter().collect(),
        epochs,
        object_cids,
        inventory,
        active_head_snapshot: active_head.map(|head| head.snapshot_id),
    })
}

/// Pairs every endpoint with its pins, or fails before any operator is asked
/// to delete anything.
fn resolve_targets(endpoints: &[String], suite: Suite, purge_legacy: bool) -> Result<Vec<Target>> {
    let signing_pins = crate::util::configured_operator_pins()
        .context("loading independently pinned operator identities")?;
    let hybrid_pins = crate::util::configured_operator_hybrid_pins()
        .context("loading independently pinned operator hybrid keys")?;
    let mut missing = Vec::new();
    let mut targets = Vec::new();
    for endpoint in endpoints {
        let key = endpoint.trim_end_matches('/');
        let hybrid_pin = hybrid_pins.get(key).copied();
        if purge_legacy && suite.is_pq() && hybrid_pin.is_none() {
            missing.push(format!(
                "{endpoint}: no hybrid key pin (operator_hybrid_pins.json); --purge-legacy requires one"
            ));
        }
        match signing_pins.get(key) {
            Some(pin) => targets.push(Target {
                endpoint: endpoint.clone(),
                signing_pin: *pin,
                hybrid_pin,
            }),
            None => missing.push(format!(
                "{endpoint}: no independently pinned signing key (operator_pins.json)"
            )),
        }
    }
    if !missing.is_empty() {
        bail!(
            "Refusing to send the expiry to any operator: {}",
            missing.join("; ")
        );
    }
    Ok(targets)
}

/// Sends one commitment to one operator and verifies its receipt. The receipt
/// is written to `receipt_path` as soon as it verifies.
async fn apply_to_operator(
    target: &Target,
    suite: Suite,
    locator: &[u8; 32],
    signed: &Signed,
    receipt_path: &Path,
) -> Result<ExpiryReceipt> {
    let client = OperatorClient::new(target.endpoint.clone());
    client.pin_signing_key(target.signing_pin);
    // Identity first: a mismatched hybrid key must stop the run before the
    // operator is asked to delete anything.
    let info = client
        .get_info()
        .await
        .context("reading the pinned operator identity")?;
    let hybrid_pk = if suite.is_pq() {
        if info.operator_hybrid_signing_pk_hex.is_empty() {
            bail!("PQ operator did not advertise a hybrid signing key");
        }
        let hybrid_pk = hex::decode(&info.operator_hybrid_signing_pk_hex)
            .context("decoding operator hybrid signing key")?;
        match target.hybrid_pin {
            Some(pin) if crate::util::operator_hybrid_key_fingerprint(&hybrid_pk) != pin => {
                bail!("advertised hybrid key does not match operator_hybrid_pins.json")
            }
            Some(_) => {}
            None => eprintln!(
                "  warning: {} has no hybrid key pin; its PQ receipt key is authenticated only by its Ed25519 identity",
                target.endpoint
            ),
        }
        Some(hybrid_pk)
    } else {
        None
    };

    let bytes = client
        .expire_recovery(locator, signed.body.clone())
        .await
        .context("sending the expiry commitment")?;
    let receipt: ExpiryReceipt = from_canonical_cbor(&bytes).context("invalid receipt")?;
    match &hybrid_pk {
        None => receipt
            .verify(&target.signing_pin)
            .context("verifying legacy operator receipt")?,
        Some(hybrid_pk) => receipt
            .verify_hybrid(hybrid_pk)
            .context("verifying hybrid operator receipt")?,
    }
    receipt
        .verify_coverage(&signed.commitment)
        .context("verifying operator receipt coverage")?;
    if receipt.locator != locator.to_vec() {
        bail!("operator receipt is bound to a different locator");
    }
    if receipt.commitment_cid != signed.cid.to_vec() {
        bail!("operator receipt is bound to a different commitment");
    }
    if receipt.operator_id != info.operator_id {
        bail!("operator receipt identity mismatch");
    }
    legacy_inventory::write_atomically(receipt_path, &to_canonical_cbor(&receipt)?)?;
    Ok(receipt)
}

/// Deletes the pre-migration backup once a fresh read of every operator shows
/// no legacy envelope left in its log and no legacy record left as an object.
#[allow(
    clippy::too_many_arguments,
    reason = "One call site; the arguments are the verified expiry context"
)]
async fn purge_after_receipts(
    vault_dir: &Path,
    targets: &[Target],
    locator: &[u8; 32],
    vault_id: &[u8; 32],
    inventory: &ciphervault_format::LegacyCiphertextInventory,
    legacy_epochs: &BTreeSet<u64>,
    copy_cids: &BTreeSet<[u8; 32]>,
    commitment_cid: &[u8; 32],
) -> Result<()> {
    let mut remaining = Vec::new();
    for target in targets {
        let client = OperatorClient::new(target.endpoint.clone());
        client.pin_signing_key(target.signing_pin);
        match client.get_recovery_records(locator).await {
            Ok(records) => {
                let left =
                    legacy_inventory::count_legacy_envelopes(&records, vault_id, legacy_epochs);
                if left > 0 {
                    remaining.push(format!(
                        "{}: {left} legacy envelope(s) still in its log",
                        target.endpoint
                    ));
                }
            }
            Err(error) => remaining.push(format!(
                "{}: unreachable for the post-expiry check: {error}",
                target.endpoint
            )),
        }
        let probe = legacy_inventory::probe_object_copies(&client, copy_cids).await;
        if probe.present > 0 {
            remaining.push(format!(
                "{}: still serves {} legacy record object copy(ies)",
                target.endpoint, probe.present
            ));
        }
        if !probe.unverifiable.is_empty() {
            remaining.push(format!(
                "{}: {} object copy(ies) could not be verified as absent",
                target.endpoint,
                probe.unverifiable.len()
            ));
        }
    }
    if !remaining.is_empty() {
        bail!(
            "the legacy backup was NOT deleted: {}",
            remaining.join("; ")
        );
    }
    let removed = legacy_inventory::purge_legacy_backup(vault_dir, inventory)?;
    legacy_inventory::write_retired_marker(vault_dir, inventory, commitment_cid, targets.len())?;
    println!(
        "Legacy backup '{}' purged ({removed} file(s)); every operator receipted the legacy ciphertext and serves no legacy envelope.",
        inventory.source_backup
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
            .map_err(|_| anyhow!("manifest CID is not 32 bytes"))?,
    );
    for file in &manifest.files {
        for chunk in &file.chunk_cids {
            objects.push(
                <[u8; 32]>::try_from(chunk.as_slice())
                    .map_err(|_| anyhow!("chunk CID is not 32 bytes"))?,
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
