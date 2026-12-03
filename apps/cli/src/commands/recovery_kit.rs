//! Recovery-kit export, test and split commands.

use anyhow::{bail, Result};
use colored::Colorize;
use std::fs;
use std::path::{Path, PathBuf};

use ciphervault_recovery::OfflineRecoveryKit;

use super::{cmd_recover, RecoveryRequest};
use crate::util::{get_configured_operators, get_vault_store, DB_FILE, RECOVERY_FILE, VAULT_DIR};

pub(crate) fn cmd_recovery_export() -> Result<()> {
    let kit_path = Path::new(VAULT_DIR).join(RECOVERY_FILE);
    if kit_path.exists() {
        let content = fs::read_to_string(kit_path)?;
        println!("{}", content);
        return Ok(());
    }

    let store = get_vault_store()?;
    let vault_id = store.get_vault_id()?;
    let (sig_pk, enc_pk, locator) = store.get_recovery_descriptor_blobs()?;
    let operators = get_configured_operators();

    println!("{}", "CipherVault Public Recovery Descriptors".bold());
    println!("--------------------------------------------------------------------------------");
    println!("  Vault ID:             {}", hex::encode(vault_id).yellow());
    println!("  Recovery Signing PK:  {}", hex::encode(sig_pk).cyan());
    println!("  Recovery Encrypt PK:  {}", hex::encode(enc_pk).cyan());
    println!("  Recovery Locator:     {}", hex::encode(locator).green());
    println!("\nConfigured Recovery Operators ({}):", operators.len());
    for op in &operators {
        println!("  - {}", op.dimmed());
    }
    println!();
    println!(
        "{}",
        "This is NOT your secret kit: these descriptors alone cannot restore anything.".bold()
    );
    println!(
        "{}",
        "Lost your paper kit? Work through this triage in order:"
            .yellow()
            .bold()
    );
    println!("  1. Paper copy — check the offline location where you stored it at init.");
    println!("  2. Guardian shares — gather M-of-N sheets and run 'recovery split' in reverse via 'recover --shares'.");
    println!("  3. Passphrase key-backup — if you ran 'recovery key-backup', restore with 'recovery key-restore --locator <HEX>'.");
    println!();
    println!(
        "{}",
        "In accordance with zero-disk-recovery policy, the emergency recovery secret (R)".yellow()
    );
    println!("is kept offline and is not saved unencrypted on disk.");
    println!("To test disaster recovery or restore, supply your recovery kit using:");
    println!("  ciphervault recovery test --kit <PATH> --to <TEST_DIR>");
    Ok(())
}

pub(crate) async fn cmd_recovery_test(
    kit_opt: Option<PathBuf>,
    target_dir: PathBuf,
    via: Vec<String>,
    expect_record_cid: Option<[u8; 32]>,
) -> Result<()> {
    let kit_path = match kit_opt {
        Some(p) => p,
        None => {
            let legacy = Path::new(VAULT_DIR).join(RECOVERY_FILE);
            if legacy.exists() {
                legacy
            } else {
                bail!(
                    "No recovery kit specified and no legacy kit found at '{}'.\nSpecify the kit using: ciphervault recovery test --kit <PATH> --to {}",
                    legacy.display(),
                    target_dir.display()
                );
            }
        }
    };

    println!(
        "Running offline clean-machine recovery test into '{}'...",
        target_dir.display()
    );
    let kit_vault_id = fs::read_to_string(&kit_path)
        .ok()
        .and_then(|text| OfflineRecoveryKit::parse_from_printable(&text).ok())
        .map(|kit| kit.vault_id_hex.to_ascii_lowercase());
    let used_via = !via.is_empty();
    cmd_recover(RecoveryRequest {
        kit: Some(kit_path),
        shares: None,
        to: target_dir,
        require_approval: false,
        approver_keys: Vec::new(),
        force: false,
        via,
        expect_record_cid,
    })
    .await?;
    record_passed_drill(kit_vault_id.as_deref(), used_via, expect_record_cid);
    Ok(())
}

/// A drill run inside the vault it restored is recovery coverage: record
/// it so `doctor` stops reporting the vault as unrecoverable. Best effort:
/// the drill itself already passed, so a log failure only warns.
fn record_passed_drill(
    kit_vault_id: Option<&str>,
    used_via: bool,
    expect_record_cid: Option<[u8; 32]>,
) {
    if !Path::new(VAULT_DIR).join(DB_FILE).exists() {
        return;
    }
    let recorded = (|| -> Result<bool> {
        let store = get_vault_store()?;
        let vault_id = hex::encode(store.get_vault_id()?);
        if kit_vault_id != Some(vault_id.as_str()) {
            return Ok(false);
        }
        store.record_activity(
            "RECOVERY_TEST_OK",
            "Recovery kit drill restored this vault",
            &serde_json::json!({
                "vault_id_short": &vault_id[..8],
                "via": used_via,
                "matched_record_cid": expect_record_cid.map(hex::encode),
            })
            .to_string(),
        )?;
        Ok(true)
    })();
    match recorded {
        Ok(true) => println!("  Recorded in this vault's activity log as recovery coverage."),
        Ok(false) => println!(
            "  Not recorded: the kit belongs to a different vault than the one in this directory."
        ),
        Err(error) => eprintln!("warning: could not record the passed drill: {error}"),
    }
}

pub(crate) async fn cmd_recovery_split(
    threshold: u8,
    shares: u8,
    kit_opt: Option<PathBuf>,
    out_dir_opt: Option<PathBuf>,
    stdout: bool,
) -> Result<()> {
    if threshold < 2 {
        bail!("Threshold must be at least 2 guardians");
    }
    if shares < threshold {
        bail!(
            "Total shares ({}) cannot be less than threshold ({})",
            shares,
            threshold
        );
    }

    let kit = if let Some(kit_path) = kit_opt {
        let text = fs::read_to_string(&kit_path)?;
        OfflineRecoveryKit::parse_from_printable(&text)?
    } else {
        let legacy = Path::new(VAULT_DIR).join(RECOVERY_FILE);
        if legacy.exists() {
            let text = fs::read_to_string(&legacy)?;
            OfflineRecoveryKit::parse_from_printable(&text)?
        } else {
            // U-M: never retype the master secret on stdin — it fails often and
            // teaches pasting R into terminals. Require --kit (a file) instead.
            bail!(
                "no kit available: pass --kit <saved kit file> (never retype the master secret by hand)"
            );
        }
    };

    println!(
        "Splitting vault {} recovery key into {}-of-{} threshold scheme...",
        kit.vault_id_hex.yellow(),
        threshold,
        shares
    );

    let guardian_kits =
        ciphervault_recovery::ThresholdRecoveryKit::split_kit(&kit, threshold, shares)?;

    if let Some(out_dir) = out_dir_opt {
        fs::create_dir_all(&out_dir)?;
        for g in &guardian_kits {
            let file_name = format!(
                "guardian_share_{}_of_{}.txt",
                g.guardian_index, g.total_shares
            );
            let file_path = out_dir.join(file_name);
            fs::write(&file_path, g.format_guardian_sheet())?;
            println!(
                "  ✓ Written guardian share {} to '{}'",
                g.guardian_index,
                file_path.display()
            );
        }
        println!(
            "\n{}",
            "Successfully exported all guardian threshold sheets!"
                .green()
                .bold()
        );
        println!(
            "Distribute each share file to a different guardian and delete the directory from this machine."
        );
    } else if !stdout {
        // U-M: printing all guardian shares to one terminal defeats M-of-N
        // separation. Require --out-dir (or explicit --stdout to override).
        bail!("refusing to print all guardian shares to one terminal: pass --out-dir <DIR> (preferred) or --stdout to override");
    } else {
        println!(
            "\n{}",
            "================================================================================"
                .green()
        );
        for g in &guardian_kits {
            println!("{}", g.format_guardian_sheet());
        }
    }

    Ok(())
}
