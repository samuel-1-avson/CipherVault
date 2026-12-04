//! `ciphervault recovery audit` — read-only report of legacy (pre-PQ)
//! recovery exposure (PQ-EXP-02).
//!
//! Needs no recovery kit: it reads the local genesis, the signed legacy
//! inventory, the vault directory and every operator's recovery log, and
//! prints counts, file names and key fingerprints only. It exits non-zero
//! while any legacy exposure or verification gap remains.

use anyhow::{bail, Result};
use ciphervault_format::{from_canonical_cbor, HeadRecord, HEAD_RECORD_VERSION_PQ};
use ciphervault_local_store::LocalVaultStore;
use ciphervault_storage::client::OperatorClient;
use std::collections::BTreeSet;

use super::legacy_inventory::{self, InventoryState};
use crate::util::DB_FILE;

pub(crate) async fn cmd_recovery_audit(operators: Vec<String>) -> Result<()> {
    let vault_dir = legacy_inventory::vault_dir_from_cwd()?;
    let mut gaps: Vec<String> = Vec::new();

    // LocalVaultStore is !Sync: read everything before the operator awaits.
    let (vault_id, locator, is_pq, active_snapshot, inventory) = {
        let store = LocalVaultStore::open(vault_dir.join(DB_FILE))?;
        let inventory = legacy_inventory::load_inventory(&vault_dir, &store)?;
        (
            store.get_vault_id()?,
            store.get_recovery_descriptor_blobs()?.2,
            store.is_pq_vault()?,
            store.get_active_head()?.map(|head| head.snapshot_id),
            inventory,
        )
    };

    println!("Recovery audit (read-only)");
    println!(
        "  Vault suite:      {}",
        if is_pq {
            "CV-PQ-1 (hybrid Ed25519+ML-DSA-65 / X25519+ML-KEM-768)"
        } else {
            "legacy Ed25519/X25519 (NOT post-quantum)"
        }
    );
    if !is_pq {
        gaps.push("the vault uses the legacy suite; run 'ciphervault migrate pq'".into());
    }
    let legacy_epochs: BTreeSet<u64> = match &inventory {
        InventoryState::Absent => {
            println!("  Legacy inventory: none");
            BTreeSet::new()
        }
        InventoryState::Retired(inventory) => {
            println!(
                "  Legacy inventory: retired (purge completed); {} epoch(s) still checked",
                inventory.epochs.len()
            );
            inventory.epochs.iter().copied().collect()
        }
        InventoryState::Pending(inventory) => {
            println!(
                "  Legacy inventory: PENDING — {} snapshot(s), {} epoch(s), {} object(s), {} manifest(s); verified against the recovery authority",
                inventory.snapshot_ids.len(),
                inventory.epochs.len(),
                inventory.object_cids.len(),
                inventory.manifest_cids.len()
            );
            gaps.push(
                "the legacy inventory is not retired; run 'ciphervault recovery expire --kit <PQ kit> --purge-legacy'"
                    .into(),
            );
            inventory.epochs.iter().copied().collect()
        }
    };
    // Legacy recovery-set records that `push` also uploaded as objects.
    let copy_cids = match &inventory {
        InventoryState::Pending(inventory) | InventoryState::Retired(inventory) => {
            legacy_inventory::bootstrap_object_cids(inventory)?
        }
        InventoryState::Absent => BTreeSet::new(),
    };
    let backups = legacy_inventory::legacy_backups(&vault_dir)?;
    if backups.is_empty() {
        println!("  Legacy backups:   none");
    } else {
        for backup in &backups {
            let name = backup
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            println!("  Legacy backup:    {name} (holds pre-migration key material)");
        }
        gaps.push(format!(
            "{} pre-migration database backup file(s) remain",
            backups.len()
        ));
    }

    let endpoints = if operators.is_empty() {
        crate::util::get_configured_operators()
    } else {
        operators
    };
    if endpoints.is_empty() {
        bail!("no operator endpoints configured; pass --operator <url>");
    }
    let signing_pins = crate::util::configured_operator_pins()?;
    let hybrid_pins = crate::util::configured_operator_hybrid_pins()?;

    println!("  Operators:        {}", endpoints.len());
    for endpoint in &endpoints {
        let key = endpoint.trim_end_matches('/');
        let client = OperatorClient::new(endpoint.clone());
        match signing_pins.get(key) {
            Some(pin) => client.pin_signing_key(*pin),
            None => gaps.push(format!("{endpoint}: no Ed25519 identity pin")),
        }

        let hybrid = match client.get_info().await {
            Err(error) => {
                gaps.push(format!("{endpoint}: identity check failed: {error}"));
                "identity unverified".to_string()
            }
            Ok(info) if info.operator_hybrid_signing_pk_hex.is_empty() => {
                if is_pq {
                    gaps.push(format!("{endpoint}: advertises no hybrid key"));
                }
                "no hybrid key".to_string()
            }
            Ok(info) => match hex::decode(&info.operator_hybrid_signing_pk_hex) {
                Err(_) => {
                    gaps.push(format!("{endpoint}: malformed hybrid key"));
                    "malformed hybrid key".to_string()
                }
                Ok(pk) => {
                    let fingerprint = crate::util::operator_hybrid_key_fingerprint(&pk);
                    let short = hex::encode(&fingerprint[..8]);
                    match hybrid_pins.get(key) {
                        Some(pin) if *pin == fingerprint => format!("hybrid {short}… pinned"),
                        Some(_) => {
                            gaps.push(format!("{endpoint}: hybrid key does not match its pin"));
                            format!("hybrid {short}… PIN MISMATCH")
                        }
                        None => {
                            if is_pq {
                                gaps.push(format!("{endpoint}: hybrid key is not pinned"));
                            }
                            format!("hybrid {short}… unpinned")
                        }
                    }
                }
            },
        };

        let probe = legacy_inventory::probe_object_copies(&client, &copy_cids).await;
        if probe.present > 0 {
            gaps.push(format!(
                "{endpoint}: still serves {} legacy record object copy(ies)",
                probe.present
            ));
        }
        if !probe.unverifiable.is_empty() {
            gaps.push(format!(
                "{endpoint}: {} legacy object copy(ies) could not be checked",
                probe.unverifiable.len()
            ));
        }
        let copies = format!(
            "{}/{} legacy object copy(ies) served",
            probe.present,
            copy_cids.len()
        );

        match client.get_recovery_records(&locator).await {
            Err(error) => {
                gaps.push(format!("{endpoint}: recovery log unreadable: {error}"));
                println!("    {endpoint}: {hybrid}; {copies}; log unreadable");
            }
            Ok(records) => {
                let legacy =
                    legacy_inventory::count_legacy_envelopes(&records, &vault_id, &legacy_epochs);
                let stores_active_head = active_snapshot.as_ref().is_some_and(|active| {
                    records.iter().any(|record| {
                        from_canonical_cbor::<HeadRecord>(record).is_ok_and(|head| {
                            head.snapshot_id == *active
                                && (!is_pq || head.version == HEAD_RECORD_VERSION_PQ)
                        })
                    })
                });
                println!(
                    "    {endpoint}: {hybrid}; {} record(s); {legacy} legacy envelope(s); {copies}; active head {}",
                    records.len(),
                    if stores_active_head { "stored" } else { "MISSING" }
                );
                if legacy > 0 {
                    gaps.push(format!(
                        "{endpoint}: still serves {legacy} legacy envelope(s)"
                    ));
                }
                if !stores_active_head {
                    gaps.push(format!("{endpoint}: does not store the active head"));
                }
            }
        }
    }

    if gaps.is_empty() {
        println!(
            "No legacy recovery exposure found on {} operator(s).",
            endpoints.len()
        );
        return Ok(());
    }
    for gap in &gaps {
        eprintln!("  GAP: {gap}");
    }
    bail!("recovery audit found {} gap(s)", gaps.len())
}
