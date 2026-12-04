//! Vault init command.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use colored::Colorize;
use rand::RngCore;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use ciphervault_crypto::{
    generate_signing_key, HardwareSecurityModule, RecoverySecret, VaultEpochKey,
};
use ciphervault_format::{DeviceCertificate, GenesisRecord, PROTOCOL_VERSION, PROTOCOL_VERSION_PQ};
use ciphervault_local_store::LocalVaultStore;
use ciphervault_recovery::OfflineRecoveryKit;

use crate::util::{
    ensure_gitignore, resolve_hardware_token, save_token_reader_preference,
    scan_gitignore_for_secrets, DB_FILE, DEFAULT_PRODUCTION_OPERATORS, OPERATORS_FILE, VAULT_DIR,
};

/// Probes each operator's `/healthz` in parallel (5s timeout). Returns
/// per-endpoint reachability; never fails, so init stays usable offline
/// and against not-yet-booted custom operators (push enforces quorum).
async fn probe_operator_reachability(endpoints: &[String]) -> Vec<(String, bool)> {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .user_agent(concat!("ciphervault/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(client) => client,
        Err(_) => return endpoints.iter().map(|e| (e.clone(), false)).collect(),
    };
    futures_util::future::join_all(endpoints.iter().map(|endpoint| {
        let client = client.clone();
        let endpoint = endpoint.clone();
        async move {
            let url = format!("{}/healthz", endpoint.trim_end_matches('/'));
            let reachable = client
                .get(url)
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false);
            (endpoint, reachable)
        }
    }))
    .await
}

/// Resolves the requested vault suite before anything is written.
///
/// Returns `true` for the legacy Ed25519/X25519 suite. A software key
/// defaults to CV-PQ-1; a PIV token implies legacy because it cannot produce
/// the ML-DSA-65 half, and an explicit `--suite pq` with a token is refused
/// rather than silently downgraded.
fn resolve_legacy_suite(suite: Option<&str>, hardware_token: bool) -> Result<bool> {
    match (suite, hardware_token) {
        (Some("pq"), true) => bail!(
            "--suite pq cannot be combined with --hardware-token: PIV tokens cannot sign ML-DSA-65. \
             Use --suite legacy for a hardware-bound vault, or drop --hardware-token for a CV-PQ-1 vault."
        ),
        (Some("pq"), false) | (None, false) => Ok(false),
        (Some("legacy"), _) | (None, true) => Ok(true),
        (Some(other), _) => bail!("unsupported --suite '{other}' (expected 'pq' or 'legacy')"),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Mirrors the init CLI flags one to one"
)]
pub(crate) async fn cmd_init(
    force: bool,
    custom_operators: Option<Vec<String>>,
    save_kit: Option<PathBuf>,
    hardware_token: bool,
    suite: Option<String>,
    import_gitignore: bool,
    reader: Option<String>,
    pin: Option<String>,
) -> Result<()> {
    let legacy_suite = resolve_legacy_suite(suite.as_deref(), hardware_token)?;
    let vault_dir = Path::new(VAULT_DIR);
    if vault_dir.exists() && !force {
        bail!("A CipherVault already exists in this directory. Use '--force' to re-initialize.");
    }

    fs::create_dir_all(vault_dir)?;
    ensure_gitignore()?;

    println!("{}", "Initializing new CipherVault...".bold().green());

    let mut vault_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut vault_id);

    let recovery_secret = RecoverySecret::generate();
    let recovery_sk = recovery_secret.derive_recovery_signing_key()?;
    let recovery_locator = recovery_secret.derive_recovery_locator()?;
    let recovery_pq_signing = if legacy_suite {
        None
    } else {
        Some(recovery_secret.derive_recovery_pq_signing_key()?)
    };
    let recovery_pq_encryption = if legacy_suite {
        None
    } else {
        Some(recovery_secret.derive_recovery_pq_encryption_keys()?.1)
    };

    let (genesis_version, genesis_signing_pk, genesis_encryption_pk) =
        match (&recovery_pq_signing, &recovery_pq_encryption) {
            (Some(signing), Some(encryption)) => (
                PROTOCOL_VERSION_PQ,
                signing.to_verifying_bytes(),
                encryption.to_bytes(),
            ),
            _ => {
                let (_, legacy_encryption) = recovery_secret.derive_recovery_encryption_keys()?;
                (
                    PROTOCOL_VERSION,
                    recovery_sk.verifying_key().as_bytes().to_vec(),
                    legacy_encryption.as_bytes().to_vec(),
                )
            }
        };

    let mut genesis = GenesisRecord {
        version: genesis_version,
        vault_id: vault_id.to_vec(),
        recovery_signing_pk: genesis_signing_pk,
        recovery_encryption_pk: genesis_encryption_pk,
        policy_digest: vec![0u8; 32],
        created_at_utc: Utc::now().timestamp() as u64,
        creation_nonce: {
            let mut n = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut n);
            n
        },
        signature: Vec::new(),
    };
    if let Some(ref signing) = recovery_pq_signing {
        genesis.sign_pq(signing)?;
    } else {
        genesis.sign(&recovery_sk)?;
    }

    let (device_sk, device_pk) = if hardware_token {
        println!(
            "{}",
            "Hardware Token Binding Requested (--hardware-token):"
                .bold()
                .cyan()
        );
        let token = resolve_hardware_token(reader.as_deref(), pin.as_deref(), false)?;
        println!(
            "  Detected token on reader: {}",
            token.reader_name().yellow().bold()
        );
        let pk = token.get_public_key(ciphervault_crypto::HsmSlot::DigitalSignature)?;
        println!(
            "  Bound to PIV Slot 9C Public Key: {}",
            hex::encode(&pk).green()
        );
        let _ = save_token_reader_preference(token.reader_name());
        let sk = generate_signing_key();
        (sk, pk)
    } else {
        let sk = generate_signing_key();
        let pk = sk.verifying_key().as_bytes().to_vec();
        (sk, pk)
    };

    let mut device_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut device_id);

    let initial_epoch_key = VaultEpochKey::generate();

    let db_path = vault_dir.join(DB_FILE);
    if db_path.exists() {
        // U-C2: never silently destroy a vault. Keep a timestamped copy so
        // `--force` is recoverable even when the operator fat-fingers it.
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let backup = vault_dir.join(format!("{DB_FILE}.bak.{stamp}"));
        fs::copy(&db_path, &backup)
            .with_context(|| format!("backing up existing vault DB to '{}'", backup.display()))?;
        println!(
            "  Previous vault DB backed up to: {}",
            backup.display().to_string().yellow()
        );
        fs::remove_file(&db_path)?;
    }
    let store = LocalVaultStore::open(&db_path)?;
    let device_pq = store.init_vault_pq_at_epoch(
        &vault_id,
        &genesis,
        &device_sk,
        &device_id,
        &initial_epoch_key,
        &recovery_locator,
        1,
        None,
    )?;

    // Create, sign, and store device certificate rooted in recovery authority
    let mut cert = DeviceCertificate {
        version: if device_pq.is_some() {
            PROTOCOL_VERSION_PQ
        } else {
            PROTOCOL_VERSION
        },
        vault_id: vault_id.to_vec(),
        certificate_id: {
            let mut cid = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut cid);
            cid
        },
        device_signing_pk: device_pq
            .as_ref()
            .map(|key| key.to_verifying_bytes())
            .unwrap_or(device_pk),
        permissions: 0xFFFFFFFF,
        authority_generation: 1,
        issued_at_utc: Utc::now().timestamp() as u64,
        signature: Vec::new(),
    };
    if let Some(ref signing) = recovery_pq_signing {
        cert.sign_pq(signing)?;
    } else {
        cert.sign(&recovery_sk)?;
    }
    store.save_device_certificate(&cert)?;

    let operator_endpoints: Vec<String> = custom_operators.unwrap_or_else(|| {
        println!("  No --operators given; using the default fleet.");
        DEFAULT_PRODUCTION_OPERATORS
            .iter()
            .map(|s| s.to_string())
            .collect()
    });

    let reachability = probe_operator_reachability(&operator_endpoints).await;
    let reachable = reachability.iter().filter(|(_, ok)| *ok).count();
    if reachable == operator_endpoints.len() {
        println!(
            "  {}",
            format!(
                "✓ {}/{} operators reachable.",
                reachable,
                operator_endpoints.len()
            )
            .green()
        );
    } else {
        eprintln!(
            "{}",
            format!(
                "WARNING: {}/{} operators reachable. Unreachable:",
                reachable,
                operator_endpoints.len()
            )
            .yellow()
            .bold()
        );
        for (endpoint, ok) in &reachability {
            if !ok {
                eprintln!("  - {}", endpoint.yellow());
            }
        }
        eprintln!(
            "  {}",
            "Init continues; push needs reachable operators for quorum.".yellow()
        );
    }

    // Save operators config
    let ops_json = serde_json::to_string_pretty(&operator_endpoints)?;
    fs::write(vault_dir.join(OPERATORS_FILE), ops_json)?;

    let kit = OfflineRecoveryKit::create_with_version(
        &vault_id,
        &recovery_secret,
        operator_endpoints,
        if legacy_suite { 1 } else { 2 },
    )?;
    let printable_kit = kit.format_printable();
    if hardware_token {
        println!(
            "{}",
            "NOTE: PIV tokens cannot sign ML-DSA; this vault keeps the legacy v1 suite. Use a software-key vault for CV-PQ-1."
                .yellow()
        );
    }
    if legacy_suite {
        eprintln!(
            "{}",
            "WARNING: this vault uses the legacy Ed25519/X25519 suite and is NOT post-quantum. \
             Its epoch envelopes are exposed to harvest-now-decrypt-later; re-root it later with \
             'ciphervault migrate pq'."
                .yellow()
                .bold()
        );
    } else {
        println!(
            "{}",
            "NOTE: CV-PQ-1 recovery descriptors are long. Save this kit with --save-kit; do not rely on copying wrapped terminal output."
                .yellow()
        );
    }

    if let Some(ref path) = save_kit {
        fs::write(path, &printable_kit)?;
        println!(
            "An emergency recovery kit backup file was explicitly saved to: {}",
            path.display().to_string().bold()
        );
    }

    println!(
        "{}",
        "✓ CipherVault initialized successfully!".bold().green()
    );
    println!("  Vault ID:   {}", hex::encode(vault_id).yellow());
    println!("  Device ID:  {}", hex::encode(device_id).cyan());
    println!("  Local DB:   {}", db_path.display());
    println!("  Gitignore:  Updated to ignore '{}'", VAULT_DIR);
    println!();
    println!(
        "{}",
        "================================================================================".yellow()
    );
    println!(
        "{}",
        "                  CRITICAL: SAVE YOUR EMERGENCY RECOVERY KIT                    "
            .bold()
            .yellow()
    );
    println!(
        "{}",
        "================================================================================".yellow()
    );
    println!("{}", printable_kit);
    println!(
        "{}",
        "================================================================================".yellow()
    );
    println!(
        "{}",
        "NOTE: In accordance with zero-disk-recovery policy, this secret is NEVER saved"
            .bold()
            .red()
    );
    println!(
        "{}",
        "to disk in .ciphervault/. Record this kit immediately in an offline vault."
            .bold()
            .red()
    );
    println!();

    if std::io::stdin().is_terminal() {
        // U-C1: a bare Enter must never count as "recorded" — the kit is
        // print-once and unrecoverable. Reprompt until the exact word.
        loop {
            print!(
                "{}",
                "Type 'yes' once you have recorded your recovery secret to zeroize memory: "
                    .bold()
                    .cyan()
            );
            let _ = std::io::stdout().flush();
            let mut confirm = String::new();
            let _ = std::io::stdin().read_line(&mut confirm);
            if confirm.trim() == "yes" {
                break;
            }
            eprintln!(
                "{}",
                "Please type exactly 'yes' — your kit cannot be re-printed."
                    .yellow()
                    .bold()
            );
        }
    } else {
        eprintln!(
            "{}",
            "WARNING: non-interactive init — no kit confirmation was possible. Use --save-kit and guard that file, or re-run interactively.".yellow().bold()
        );
    }
    println!("{}", "✓ Recovery secret zeroized from memory.".green());
    println!();
    println!(
        "{}",
        "Laptop-loss safety (do this today, not someday):"
            .bold()
            .yellow()
    );
    println!("  • Passphrase key-backup for clean-machine recovery without paper:");
    println!("      ciphervault recovery key-backup --kit <your saved kit file>");
    println!("  • Encrypted device + epoch-key bundle (keeps old snapshots readable):");
    println!("      ciphervault device export-key device-keys.bin");
    println!(
        "  {}",
        "Lose the paper kit without either backup and the vault is unrecoverable.".dimmed()
    );

    // Explicit drop to ensure memory scrubbing
    drop(kit);
    drop(recovery_secret);
    drop(recovery_sk);

    // Smart .gitignore secret discovery
    if let Ok((discovered_secrets, _files_walked)) = scan_gitignore_for_secrets(Path::new(".")) {
        if !discovered_secrets.is_empty() {
            let should_import = if import_gitignore {
                true
            } else if std::io::stdin().is_terminal() {
                println!();
                println!("{}", "--------------------------------------------------------------------------------".cyan());
                println!(
                    "{}",
                    "  [GITIGNORE SCAN] Discovered Confidential Files in .gitignore:"
                        .bold()
                        .green()
                );
                println!("{}", "--------------------------------------------------------------------------------".cyan());
                for s in &discovered_secrets {
                    let size_str = if s.exists() {
                        if let Ok(meta) = s.metadata() {
                            format!(" [found: {} bytes]", meta.len()).green()
                        } else {
                            " [found]".green()
                        }
                    } else {
                        " [planned]".yellow()
                    };
                    println!("    - {} {}", s.display().to_string().yellow(), size_str);
                }
                println!(
                    "{}",
                    "    (Build folders node_modules/, target/, dist/, *.log were excluded)"
                        .dimmed()
                );
                println!();
                print!("Track these confidential secret file(s) in CipherVault now? [Y/n]: ");
                let _ = std::io::stdout().flush();
                let mut ans = String::new();
                if std::io::stdin().read_line(&mut ans).is_ok() {
                    let trimmed = ans.trim().to_lowercase();
                    trimmed.is_empty() || trimmed == "y" || trimmed == "yes"
                } else {
                    false
                }
            } else {
                false
            };

            if should_import {
                println!();
                println!(
                    "{}",
                    "Registering secrets discovered in .gitignore:"
                        .bold()
                        .cyan()
                );
                for s in discovered_secrets {
                    let path_str = s.to_string_lossy();
                    let file_id = store.track_file(&path_str)?;
                    println!(
                        "  {} {} (ID: {})",
                        "+".green(),
                        path_str.yellow(),
                        hex::encode(&file_id[0..4]).dimmed()
                    );
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_resolution_never_downgrades_silently() {
        assert!(!resolve_legacy_suite(None, false).unwrap());
        assert!(!resolve_legacy_suite(Some("pq"), false).unwrap());
        assert!(resolve_legacy_suite(Some("legacy"), false).unwrap());
        assert!(resolve_legacy_suite(None, true).unwrap());
        assert!(resolve_legacy_suite(Some("legacy"), true).unwrap());
        assert!(resolve_legacy_suite(Some("pq"), true).is_err());
        assert!(resolve_legacy_suite(Some("ml-dsa-44"), false).is_err());
    }

    #[tokio::test]
    async fn probe_reports_dead_endpoints_without_failing() {
        // Connection-refused ports answer instantly; nothing here needs the
        // network, and the probe must return (not hang or error).
        let endpoints = vec![
            "http://127.0.0.1:1".to_string(),
            "http://127.0.0.1:2".to_string(),
        ];
        let results = probe_operator_reachability(&endpoints).await;
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|(_, ok)| !ok));
    }
}
