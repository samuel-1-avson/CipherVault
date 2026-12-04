//! `ciphervault recovery compact` — shrink an operator recovery log to a
//! recovery-key-signed retained window.
//!
//! The commitment names the records the operator must keep. Older heads and
//! envelopes are dropped, so snapshots outside the window are no longer
//! recoverable from the compacted operators; the local database still holds
//! them. The command prints the retained window and asks every configured
//! operator to apply the same commitment.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use ciphervault_format::{
    compute_digest, from_canonical_cbor, to_canonical_cbor, CompactedRecoveryLog,
    DeviceCertificate, GenesisRecord, Suite,
};
use ciphervault_recovery::OfflineRecoveryKit;
use ciphervault_storage::client::OperatorClient;
use std::collections::HashSet;
use std::path::PathBuf;

pub(crate) async fn cmd_recovery_compact(
    kit: Option<PathBuf>,
    keep: usize,
    operators: Vec<String>,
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

    let endpoints = if operators.is_empty() {
        crate::util::get_configured_operators()
    } else {
        operators
    };
    if endpoints.is_empty() {
        bail!("no operator endpoints configured; pass --operator <url>");
    }

    // Read the log from the first operator that answers. Compaction is only
    // applied where the commitment's CIDs exist; a divergent replica fails
    // closed and is reported below.
    let mut records: Option<Vec<Vec<u8>>> = None;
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
    let retained = select_retained(&records, keep)?;
    if retained.len() + 1 >= records.len() {
        bail!(
            "the log is already within the retention window ({} records, {} retained); nothing to compact",
            records.len(),
            retained.len()
        );
    }

    let mut commitment = CompactedRecoveryLog {
        version: suite.record_version(),
        vault_id: vault_id.to_vec(),
        retained_record_cids: retained
            .iter()
            .map(|record| compute_digest(record).to_vec())
            .collect(),
        created_at_utc: Utc::now().timestamp() as u64,
        signature: Vec::new(),
    };
    match suite {
        Suite::Legacy => commitment.sign(&root_material.derive_recovery_signing_key()?)?,
        Suite::Pq1 => commitment.sign_pq(&root_material.derive_recovery_pq_signing_key()?)?,
    }
    let body = to_canonical_cbor(&commitment)?;
    let locator_hex = hex::encode(locator);
    let http = reqwest::Client::new();
    let mut succeeded = 0usize;
    let mut failures = Vec::new();

    for endpoint in &endpoints {
        let url = format!(
            "{}/v1/recovery/{}/compact",
            endpoint.trim_end_matches('/'),
            locator_hex
        );
        let response = http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body.clone())
            .send()
            .await;
        match response {
            Ok(resp) if resp.status().is_success() => {
                let value: serde_json::Value = resp.json().await.unwrap_or_default();
                println!(
                    "  {}: retained={} bytes={}",
                    endpoint,
                    value.get("retained").and_then(|v| v.as_u64()).unwrap_or(0),
                    value.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0)
                );
                succeeded += 1;
            }
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                failures.push(format!("{endpoint}: HTTP {status} {text}"));
            }
            Err(error) => failures.push(format!("{endpoint}: {error}")),
        }
    }

    if succeeded == 0 {
        bail!(
            "compaction failed on every operator: {}",
            failures.join("; ")
        );
    }
    if !failures.is_empty() {
        eprintln!("Warning: compaction did not complete on every operator:");
        for failure in &failures {
            eprintln!("  {failure}");
        }
    }
    println!(
        "Compacted {succeeded}/{} operator(s); retained {} records (~{} pushes) plus the commitment.",
        endpoints.len(),
        retained.len(),
        keep
    );
    Ok(())
}

/// Keep the latest genesis, every device certificate, and the last
/// `2 * keep` records (heads and envelopes, in append order).
fn select_retained(records: &[Vec<u8>], keep: usize) -> Result<Vec<Vec<u8>>> {
    let genesis_index = records
        .iter()
        .rposition(|record| from_canonical_cbor::<GenesisRecord>(record).is_ok())
        .context("the log has no genesis record")?;
    let window_start = records.len().saturating_sub(keep.saturating_mul(2));
    let mut selected: Vec<Vec<u8>> = Vec::new();
    selected.push(records[genesis_index].clone());
    for (index, record) in records.iter().enumerate() {
        if index == genesis_index {
            continue;
        }
        let is_certificate = from_canonical_cbor::<DeviceCertificate>(record).is_ok();
        if is_certificate || index >= window_start {
            selected.push(record.clone());
        }
    }
    let mut seen = HashSet::new();
    selected.retain(|record| seen.insert(compute_digest(record)));
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphervault_crypto::{generate_signing_key, RecoverySecret};
    use ciphervault_format::{to_canonical_cbor, HeadRecord, PROTOCOL_VERSION};

    #[test]
    fn retained_keeps_genesis_certificate_and_latest_window() {
        let root_material = RecoverySecret::generate();
        let root = root_material.derive_recovery_signing_key().unwrap();
        let (_, encryption_pk) = root_material.derive_recovery_encryption_keys().unwrap();
        let vault_id = vec![7u8; 32];

        let mut genesis = GenesisRecord {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            recovery_signing_pk: root.verifying_key().to_bytes().to_vec(),
            recovery_encryption_pk: encryption_pk.as_bytes().to_vec(),
            policy_digest: vec![0u8; 32],
            created_at_utc: 1,
            creation_nonce: vec![1u8; 32],
            signature: Vec::new(),
        };
        genesis.sign(&root).unwrap();

        let device = generate_signing_key();
        let mut cert = DeviceCertificate {
            version: PROTOCOL_VERSION,
            vault_id: vault_id.clone(),
            certificate_id: vec![2u8; 32],
            device_signing_pk: device.verifying_key().to_bytes().to_vec(),
            permissions: 1,
            authority_generation: 1,
            issued_at_utc: 1,
            signature: Vec::new(),
        };
        cert.sign(&root).unwrap();

        let mut records = vec![
            to_canonical_cbor(&genesis).unwrap(),
            to_canonical_cbor(&cert).unwrap(),
        ];
        for counter in 1..=4u64 {
            let mut head = HeadRecord {
                version: PROTOCOL_VERSION,
                vault_id: vault_id.clone(),
                snapshot_id: vec![counter as u8; 32],
                parent_snapshot_ids: Vec::new(),
                closure_digest: vec![9u8; 32],
                device_id: vec![0xCC; 32],
                device_counter: counter,
                authority_generation: None,
                signature: Vec::new(),
            };
            head.sign(&device).unwrap();
            records.push(to_canonical_cbor(&head).unwrap());
        }

        let retained = select_retained(&records, 1).unwrap();
        assert_eq!(retained.len(), 4);
        assert_eq!(retained[0], records[0]);
        assert_eq!(retained[1], records[1]);
        assert_eq!(retained[2], records[4]);
        assert_eq!(retained[3], records[5]);
    }
}
