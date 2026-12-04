//! Shared CLI leaves: vault paths, device identity, operator config, gitignore, UI helpers.

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use colored::Colorize;
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use ciphervault_local_store::{AccountStore, LocalVaultStore};
use ciphervault_storage::MultiOperatorPool;

pub(crate) const VAULT_DIR: &str = ".ciphervault";
pub(crate) const DB_FILE: &str = "vault.db";
pub(crate) const OPERATORS_FILE: &str = "operators.json";
pub(crate) const RECOVERY_FILE: &str = "recovery_kit_backup.txt";

/// Tests that alter process environment/session state share one serializer.
#[cfg(test)]
pub(crate) static TEST_PROCESS_STATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// An immutable workspace selection shared by all operations in one request.
/// Browser tabs select independently; unscoped CLI calls use their working directory.
#[derive(Clone, Debug)]
pub(crate) struct VaultContext {
    pub db_path: PathBuf,
    pub root_dir: PathBuf,
}

tokio::task_local! {
    pub(crate) static REQUEST_VAULT_CONTEXT: VaultContext;
}

impl VaultContext {
    pub(crate) fn from_db_path(path: impl AsRef<Path>) -> Result<Self> {
        let db_path = path
            .as_ref()
            .canonicalize()
            .context("Cannot resolve workspace database")?;
        let vault_dir = db_path
            .parent()
            .context("Workspace database has no parent directory")?;
        if db_path.file_name().and_then(|name| name.to_str()) != Some(DB_FILE)
            || vault_dir.file_name().and_then(|name| name.to_str()) != Some(VAULT_DIR)
        {
            bail!("Workspace database must be at <workspace>/.ciphervault/vault.db");
        }
        let root_dir = vault_dir
            .parent()
            .context("Workspace has no root directory")?
            .to_path_buf();
        Ok(Self { db_path, root_dir })
    }
}

pub fn get_active_vault_path() -> PathBuf {
    if let Ok(path) = REQUEST_VAULT_CONTEXT.try_with(|context| context.db_path.clone()) {
        return path;
    }
    Path::new(VAULT_DIR).join(DB_FILE)
}

pub(crate) fn get_workspace_root() -> Result<PathBuf> {
    if let Ok(root) = REQUEST_VAULT_CONTEXT.try_with(|context| context.root_dir.clone()) {
        return Ok(root);
    }
    let db_path = get_active_vault_path();
    let absolute = if db_path.is_absolute() {
        db_path
    } else {
        std::env::current_dir()?.join(db_path)
    };
    let parent = absolute
        .parent()
        .context("Vault database has no parent directory")?;
    let root = if parent.file_name().and_then(|name| name.to_str()) == Some(VAULT_DIR) {
        parent.parent().context("Vault has no workspace root")?
    } else {
        parent
    };
    root.canonicalize().context("Cannot resolve workspace root")
}

pub(crate) fn get_vault_directory() -> PathBuf {
    get_active_vault_path()
        .parent()
        .unwrap_or_else(|| Path::new(VAULT_DIR))
        .to_path_buf()
}

pub fn get_vault_store() -> Result<LocalVaultStore> {
    let path = get_active_vault_path();
    if !path.exists() {
        bail!(
            "No CipherVault found at '{}'. Run '{}' first.",
            path.display(),
            "ciphervault init".cyan()
        );
    }
    LocalVaultStore::open(&path).context("Failed to open local vault database")
}

pub(crate) fn verify_local_snapshot_record(
    store: &LocalVaultStore,
    record: &ciphervault_format::SnapshotRecord,
) -> Result<()> {
    let genesis = store.get_genesis_record()?;
    genesis
        .verify()
        .context("Invalid vault genesis signature")?;
    let suite = ciphervault_format::Suite::from_genesis(&genesis)?;
    let vault_id = store.get_vault_id()?;
    anyhow::ensure!(
        genesis.vault_id == vault_id
            && record.vault_id == vault_id
            && suite.accepts_snapshot(record.version),
        "Snapshot does not belong to the trusted vault suite"
    );
    let root = genesis.recovery_signing_pk.clone();
    let authorized = store.list_device_certificates()?.iter().any(|certificate| {
        if !suite.accepts_certificate(certificate.version)
            || certificate.vault_id != vault_id
            || certificate.permissions & 1 == 0
            || certificate.authority_generation != record.authority_generation
            || certificate.verify(&root).is_err()
        {
            return false;
        }
        let key = if suite.is_pq() {
            Some(certificate.device_signing_pk.clone())
        } else {
            ciphervault_crypto::pq::verification_ed25519_half(&certificate.device_signing_pk)
                .ok()
                .map(|key| key.to_vec())
        };
        key.is_some_and(|key| record.verify(&key).is_ok())
    });
    anyhow::ensure!(
        authorized,
        "Snapshot signature has no trusted signing certificate"
    );
    Ok(())
}

pub(crate) fn current_device_identity() -> Result<(String, String, String)> {
    let store = get_vault_store()?;
    let vault_id = store.get_vault_id()?;
    let (device_id, device_key, _, _) = store.get_device_state()?;
    Ok((
        hex::encode(vault_id),
        hex::encode(device_id),
        hex::encode(device_key.verifying_key().as_bytes()),
    ))
}

/// Resolves `--replicas` to the count `replicate_and_verify` must reach.
/// Absent means the documented 3-operator default; 0 is rejected (it would
/// trivially "succeed" with zero receipts). Larger-than-fleet values are
/// passed through so replication fails honestly with `QuorumDeficit`.
pub(crate) fn resolve_required_replicas(replicas: Option<usize>) -> Result<usize> {
    match replicas {
        None => Ok(ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS),
        Some(0) => bail!("--replicas must be at least 1"),
        Some(n) => Ok(n),
    }
}

/// Creates an operator pool and, when this vault is linked to the optional
/// account registry, propagates the same account/device identifiers into every
/// operator client. Accountless vaults retain the legacy protocol.
pub(crate) fn configured_operator_pool(endpoints: Vec<String>) -> MultiOperatorPool {
    let pool = MultiOperatorPool::new(endpoints);
    match configured_operator_pins() {
        Ok(pins) if !pins.is_empty() => {
            for client in pool.clients() {
                if let Some(key) = pins.get(client.endpoint()) {
                    client.pin_signing_key(*key);
                } else {
                    client.reject_configuration(
                        "The configured operator has no independently enrolled signing key",
                    );
                }
            }
        }
        Err(error) => {
            for client in pool.clients() {
                client.reject_configuration(format!("Invalid operator pin configuration: {error}"));
            }
        }
        _ => {}
    }
    if let (Ok(account), Ok((vault_id, device_id, device_pk))) =
        (AccountStore::open(None), current_device_identity())
    {
        if account.is_vault_linked(&vault_id) && account.is_device_active(&device_id, &device_pk) {
            pool.set_account_identity(account.account_id(), &device_id);
        }
    }
    pool
}

pub(crate) fn configured_operator_pins() -> Result<std::collections::BTreeMap<String, [u8; 32]>> {
    let mut raw: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let path = get_vault_directory().join("operator_pins.json");
    if path.exists() {
        raw = serde_json::from_str(&fs::read_to_string(path)?)?;
    }
    if let Ok(config) = std::env::var("CIPHERVAULT_OPERATOR_PINS") {
        for entry in config
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let (endpoint, key) = entry
                .rsplit_once('=')
                .context("Expected endpoint=64hex in CIPHERVAULT_OPERATOR_PINS")?;
            raw.insert(
                endpoint.trim().trim_end_matches('/').to_string(),
                key.trim().to_string(),
            );
        }
    }
    raw.into_iter()
        .map(|(endpoint, key)| {
            let bytes = hex::decode(key).context("Operator pin must be hexadecimal")?;
            let key: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .context("Operator pin must be 32 bytes")?;
            Ok((endpoint.trim_end_matches('/').to_string(), key))
        })
        .collect()
}

/// Domain separator for an operator hybrid-key pin (PQ-EXP-02).
const OPERATOR_HYBRID_PIN_DOMAIN: &[u8] = b"CipherVault-OperatorHybridKey-v1";

/// Pin value for an operator's CVSP hybrid verification key:
/// SHA-256(`CipherVault-OperatorHybridKey-v1` || CVSP bytes).
pub(crate) fn operator_hybrid_key_fingerprint(cvsp: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(OPERATOR_HYBRID_PIN_DOMAIN);
    hasher.update(cvsp);
    hasher.finalize().into()
}

/// Independently pinned operator hybrid-key fingerprints, by endpoint, from
/// `.ciphervault/operator_hybrid_pins.json` (`{"<endpoint>": "<64 hex>"}`) and
/// `CIPHERVAULT_OPERATOR_HYBRID_PINS` (`endpoint=64hex`, comma separated).
///
/// Without such a pin a PQ receipt key is authenticated only by the operator's
/// Ed25519 advertisement signature, which a quantum adversary could forge.
pub(crate) fn configured_operator_hybrid_pins(
) -> Result<std::collections::BTreeMap<String, [u8; 32]>> {
    let mut raw: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let path = get_vault_directory().join("operator_hybrid_pins.json");
    if path.exists() {
        raw = serde_json::from_str(&fs::read_to_string(&path)?)
            .with_context(|| format!("parsing '{}'", path.display()))?;
    }
    if let Ok(config) = std::env::var("CIPHERVAULT_OPERATOR_HYBRID_PINS") {
        for entry in config
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let (endpoint, pin) = entry
                .rsplit_once('=')
                .context("Expected endpoint=64hex in CIPHERVAULT_OPERATOR_HYBRID_PINS")?;
            raw.insert(
                endpoint.trim().trim_end_matches('/').to_string(),
                pin.trim().to_string(),
            );
        }
    }
    raw.into_iter()
        .map(|(endpoint, pin)| {
            let bytes = hex::decode(pin).context("Operator hybrid pin must be hexadecimal")?;
            let pin: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .context("Operator hybrid pin must be 32 bytes")?;
            Ok((endpoint.trim_end_matches('/').to_string(), pin))
        })
        .collect()
}

pub fn resolve_hardware_token(
    reader_arg: Option<&str>,
    pin_arg: Option<&str>,
    headless: bool,
) -> Result<ciphervault_crypto::PcscHardwareToken> {
    let saved_reader = get_saved_token_reader();
    let reader_filter = reader_arg.or(saved_reader.as_deref());

    let tokens = ciphervault_crypto::probe_all()?;
    if tokens.is_empty() {
        bail!(
            "Hardware token required (--hardware-token, --touch, or hardware-bound vault), but no physical YubiKey or PIV smartcard token was detected in PC/SC readers."
        );
    }

    let selected_token = if let Some(filter) = reader_filter {
        let f_lower = filter.to_lowercase();
        tokens
            .into_iter()
            .find(|t| t.reader_name().to_lowercase().contains(&f_lower))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "No attached hardware token matched reader filter '{}'",
                    filter
                )
            })?
    } else if tokens.len() == 1 {
        tokens.into_iter().next().unwrap()
    } else {
        if !headless && std::io::stdin().is_terminal() {
            println!(
                "\n{}",
                "Multiple PIV hardware security tokens detected:"
                    .bold()
                    .cyan()
            );
            for (idx, t) in tokens.iter().enumerate() {
                println!("  [{}] {}", idx + 1, t.reader_name().green().bold());
            }
            print!("Select hardware token [1-{}]: ", tokens.len());
            let _ = std::io::stdout().flush();
            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;
            let choice: usize = input.trim().parse().unwrap_or(1);
            let idx = if choice >= 1 && choice <= tokens.len() {
                choice - 1
            } else {
                0
            };
            tokens[idx].clone()
        } else {
            let best = tokens
                .iter()
                .find(|t| t.reader_name().to_lowercase().contains("yubi"))
                .unwrap_or(&tokens[0])
                .clone();
            eprintln!(
                "{} Headless token resolution: auto-selected '{}'",
                "[ciphervault]".bold().cyan(),
                best.reader_name().yellow()
            );
            best
        }
    };

    let resolved_pin = if let Some(p) = pin_arg {
        Some(p.as_bytes().to_vec())
    } else if let Some(cached) = selected_token.get_pin() {
        Some(cached)
    } else if let Some(cached) = ciphervault_crypto::get_cached_pin() {
        Some(cached)
    } else if !headless && std::io::stdin().is_terminal() {
        if let Ok(prompted) =
            rpassword::prompt_password("Enter hardware token PIN (or press Enter to skip): ")
        {
            let trimmed = prompted.trim();
            if !trimmed.is_empty() {
                Some(trimmed.as_bytes().to_vec())
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Some(pin) = resolved_pin {
        selected_token.set_pin(&pin);
        if let Err(e) = selected_token.verify_pin(&pin) {
            bail!("Hardware token PIN authentication failed: {}", e);
        }
    }

    Ok(selected_token)
}

/// Reads `.gitignore` as text, translating an encoding failure into an
/// actionable error: Windows PowerShell 5.1's `>` redirection writes
/// UTF-16, which is the common way this file becomes non-UTF-8.
fn read_gitignore_text(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidData {
            anyhow!(
                "'{}' is not valid UTF-8 (PowerShell 5.1 '>' writes UTF-16; re-save the file as UTF-8 and retry): {}",
                path.display(),
                e
            )
        } else {
            e.into()
        }
    })
}

pub(crate) fn ensure_gitignore() -> Result<()> {
    let gitignore_path = get_workspace_root()?.join(".gitignore");
    let entry = "\n# CipherVault local keys, database, and cache\n.ciphervault/\n";

    if gitignore_path.exists() {
        let content = read_gitignore_text(&gitignore_path)?;
        if !content.contains(".ciphervault") {
            let mut file = OpenOptions::new().append(true).open(&gitignore_path)?;
            file.write_all(entry.as_bytes())?;
        }
    } else {
        fs::write(gitignore_path, entry.trim_start())?;
    }
    Ok(())
}

pub(crate) fn ensure_file_in_gitignore(rel_path: &Path) -> Result<bool> {
    let gitignore_path = get_workspace_root()?.join(".gitignore");
    let norm = rel_path.to_string_lossy().replace('\\', "/");
    let target = norm.trim_start_matches("./");

    let existing = if gitignore_path.exists() {
        read_gitignore_text(&gitignore_path)?
    } else {
        String::new()
    };

    for line in existing.lines() {
        let trimmed = line.trim().replace('\\', "/");
        if trimmed == target || trimmed == format!("/{}", target) {
            return Ok(false);
        }
        if trimmed.ends_with('*') {
            let prefix = trimmed.trim_end_matches('*');
            if target.starts_with(prefix) {
                return Ok(false);
            }
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(gitignore_path)?;

    if !existing.ends_with('\n') && !existing.is_empty() {
        file.write_all(b"\n")?;
    }
    writeln!(file, "{}", target)?;
    Ok(true)
}

/// U-H10: removes the `.gitignore` line that `track` appends, so an
/// untracked file returns to normal git visibility instead of lingering in
/// the worst of both worlds (git-invisible AND un-backed-up). Only exact
/// (`path` or `/path`) lines are removed — wildcards and hand-written
/// rules are left alone precisely because they might cover other files.
/// Returns true when a line was removed.
pub(crate) fn remove_file_from_gitignore(rel_path: &Path) -> Result<bool> {
    let gitignore_path = get_workspace_root()?.join(".gitignore");
    if !gitignore_path.exists() {
        return Ok(false);
    }
    let norm = rel_path.to_string_lossy().replace('\\', "/");
    let target = norm.trim_start_matches("./");
    let existing = read_gitignore_text(&gitignore_path)?;
    let mut removed = false;
    let mut kept = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim().replace('\\', "/");
        if !removed && (trimmed == target || trimmed == format!("/{}", target)) {
            removed = true;
            continue;
        }
        kept.push(line);
    }
    if removed {
        let mut out = kept.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        fs::write(&gitignore_path, out)?;
    }
    Ok(removed)
}

pub(crate) fn is_secret_pattern(pattern: &str) -> bool {
    let lower = pattern.to_lowercase();
    let name = pattern.rsplit('/').next().unwrap_or(pattern).to_lowercase();

    if lower.contains("node_modules")
        || lower.contains("target")
        || lower.contains("dist")
        || lower.contains("build")
        || lower.contains("vendor")
        || lower.contains(".next")
        || lower.contains(".cache")
        || lower.contains(".git")
        || lower.contains(".ciphervault")
        || lower.contains("coverage")
        || lower.contains("__pycache__")
        || lower.ends_with(".log")
        || lower.ends_with(".lock")
        || lower == ".ds_store"
        || lower == "thumbs.db"
    {
        return false;
    }

    if name.ends_with(".key")
        || name.ends_with(".pem")
        || name.ends_with(".crt")
        || name.ends_with(".pfx")
        || name.ends_with(".p12")
        || name.ends_with(".asc")
    {
        return true;
    }

    if name.starts_with(".env") || name.contains(".env.") || name == ".env" {
        return true;
    }

    if name.contains("secret")
        || name.contains("credential")
        || name.contains("token")
        || name.contains("password")
        || name.contains("seed")
        || name.contains("id_rsa")
        || name.contains("id_ed25519")
        || name.contains("keystore")
    {
        return true;
    }

    false
}

pub(crate) fn scan_gitignore_for_secrets(root_dir: &Path) -> Result<(Vec<PathBuf>, usize)> {
    let gitignore_path = root_dir.join(".gitignore");
    if !gitignore_path.exists() {
        return Ok((Vec::new(), 0));
    }

    let content = read_gitignore_text(&gitignore_path)?;
    let mut candidate_patterns = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        // `!` negates (re-includes) a pattern: the file is meant to be
        // tracked in git, so it must never be proposed as a secret.
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let clean = trimmed.trim_start_matches('/').trim_start_matches("./");
        if is_secret_pattern(clean) {
            candidate_patterns.push(clean.to_string());
        }
    }

    let mut discovered = std::collections::BTreeSet::new();
    let mut files_walked = 0usize;

    for pat in &candidate_patterns {
        if !pat.contains('*') {
            let p = PathBuf::from(pat);
            let full = root_dir.join(&p);
            if full.is_file() || (!full.exists() && is_secret_pattern(pat)) {
                discovered.insert(p);
            }
        }
    }

    for entry in walkdir::WalkDir::new(root_dir)
        .max_depth(4)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_dir() {
            continue;
        }
        files_walked += 1;
        let rel = match entry.path().strip_prefix(root_dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let rel_norm = rel.to_string_lossy().replace('\\', "/");

        if rel_norm.starts_with(".ciphervault")
            || rel_norm.starts_with(".git")
            || rel_norm.starts_with("target")
            || rel_norm.starts_with("node_modules")
            || rel_norm.starts_with("dist")
        {
            continue;
        }

        for pat in &candidate_patterns {
            let pat_norm = pat.replace('\\', "/");
            let is_match = if pat_norm.contains('*') {
                let parts: Vec<&str> = pat_norm.split('*').collect();
                if parts.len() == 2 {
                    rel_norm.starts_with(parts[0]) && rel_norm.ends_with(parts[1])
                } else {
                    rel_norm.contains(pat_norm.trim_matches('*'))
                }
            } else {
                rel_norm == pat_norm
            };

            if is_match {
                discovered.insert(rel.to_path_buf());
            }
        }
    }

    Ok((discovered.into_iter().collect(), files_walked))
}

pub const DEFAULT_PRODUCTION_OPERATORS: &[&str] = &[
    "https://op1.cipherv.online",
    "https://op2.cipherv.online",
    "https://op3.cipherv.online",
];

pub fn mask_operator_endpoint(endpoint: &str) -> String {
    let ep = endpoint.trim_end_matches('/');
    if ep.ends_with("/op/1")
        || ep.contains("op1.cipherv.online")
        || ep.contains("136.65.43.84")
        || ep.contains("10.128.0.39")
    {
        "https://op1.cipherv.online".to_string()
    } else if ep.ends_with("/op/2")
        || ep.contains("op2.cipherv.online")
        || ep.contains("34.9.157.167")
        || ep.contains("10.128.0.40")
    {
        "https://op2.cipherv.online".to_string()
    } else if ep.ends_with("/op/3")
        || ep.contains("op3.cipherv.online")
        || ep.contains("34.73.53.40")
        || ep.contains("10.142.0.2")
    {
        "https://op3.cipherv.online".to_string()
    } else if let Some(stripped) = ep
        .strip_prefix("http://")
        .or_else(|| ep.strip_prefix("https://"))
    {
        let host_port = stripped.split('/').next().unwrap_or(stripped);
        let host = host_port.split(':').next().unwrap_or(host_port);
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() == 4
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            let port_suffix = if host_port.contains(':') {
                format!(":{}", host_port.split(':').nth(1).unwrap_or(""))
            } else {
                String::new()
            };
            format!(
                "Operator ({}.***.***.{}){}",
                parts[0], parts[3], port_suffix
            )
        } else {
            endpoint.to_string()
        }
    } else {
        endpoint.to_string()
    }
}

/// Strict operator source resolution. Unlike `get_configured_operators`,
/// a present-but-unreadable operators file is a hard error — silently
/// falling back to the default fleet has pushed snapshots at the wrong
/// fleet before (U-H1). Absent file still means defaults.
pub(crate) fn load_configured_operators() -> Result<Vec<String>> {
    if let Ok(env_ops) = std::env::var("CIPHERVAULT_OPERATORS") {
        let list: Vec<String> = env_ops
            .split([',', ';', ' '])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            return Ok(list);
        }
    }
    let config_path = get_vault_directory().join(OPERATORS_FILE);
    if config_path.exists() {
        let content = fs::read_to_string(&config_path)
            .with_context(|| format!("reading operator config '{}'", config_path.display()))?;
        let ops: Vec<String> = serde_json::from_str(&content).with_context(|| {
            format!(
                "parsing operator config '{}' as a JSON array of endpoint strings",
                config_path.display()
            )
        })?;
        return Ok(ops);
    }
    Ok(DEFAULT_PRODUCTION_OPERATORS
        .iter()
        .map(|s| s.to_string())
        .collect())
}

pub(crate) fn get_configured_operators() -> Vec<String> {
    let config_path = get_vault_directory().join(OPERATORS_FILE);
    // U-H (env shadow): when both sources exist, say which one won — a
    // stale export otherwise sends pushes somewhere the config file
    // doesn't show.
    if std::env::var("CIPHERVAULT_OPERATORS")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
        && config_path.exists()
    {
        eprintln!(
            "{}",
            "Note: using operators from CIPHERVAULT_OPERATORS, ignoring operators.json.".yellow()
        );
    }
    match load_configured_operators() {
        Ok(ops) => ops,
        Err(error) => {
            eprintln!(
                "{}",
                format!(
                    "WARNING: {error:#}; falling back to the default fleet. Fix operators.json instead of pushing here."
                )
                .red()
                .bold()
            );
            DEFAULT_PRODUCTION_OPERATORS
                .iter()
                .map(|s| s.to_string())
                .collect()
        }
    }
}

/// Operators from explicit local configuration only (env var or
/// `operators.json`) — WITHOUT the production defaults. Chain proposal
/// federation requires explicit intent: default installs must never spray
/// proposals at the public fleet, and offline tests stay offline.
pub(crate) fn get_explicitly_configured_operators() -> Vec<String> {
    if let Ok(env_ops) = std::env::var("CIPHERVAULT_OPERATORS") {
        return env_ops
            .split([',', ';', ' '])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let config_path = get_vault_directory().join(OPERATORS_FILE);
    if config_path.exists() {
        if let Ok(content) = fs::read_to_string(config_path) {
            if let Ok(ops) = serde_json::from_str::<Vec<String>>(&content) {
                return ops;
            }
        }
    }
    Vec::new()
}

/// Returns the public collector's endpoint/region pairs. Operators can be
/// grouped with `CIPHERVAULT_OPERATOR_REGIONS` using
/// `region=url1,url2;other-region=url3`. When unset, the legacy operator list
/// remains in a single `default` region.
pub(crate) fn get_configured_operator_regions() -> Vec<(String, String)> {
    if let Ok(raw) = std::env::var("CIPHERVAULT_OPERATOR_REGIONS") {
        let mut pairs = Vec::new();
        for entry in raw.split(';') {
            let Some((region, endpoints)) = entry.split_once('=') else {
                continue;
            };
            let region = region.trim();
            if region.is_empty() {
                continue;
            }
            for endpoint in endpoints
                .split([',', ' '])
                .map(str::trim)
                .filter(|endpoint| !endpoint.is_empty())
            {
                pairs.push((endpoint.to_string(), region.to_string()));
            }
        }
        if !pairs.is_empty() {
            return pairs;
        }
    }
    get_configured_operators()
        .into_iter()
        .map(|endpoint| (endpoint, "default".to_string()))
        .collect()
}

pub(crate) fn operator_service_request(
    request: reqwest::RequestBuilder,
) -> reqwest::RequestBuilder {
    match std::env::var("CIPHERVAULT_OPERATOR_SERVICE_TOKEN") {
        Ok(token) if !token.is_empty() => request.header("X-CipherVault-Service-Token", token),
        _ => request,
    }
}

pub(crate) fn parse_ui_host(host: &str) -> Result<std::net::IpAddr> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }

    host.parse::<std::net::IpAddr>().with_context(|| {
        format!(
            "Invalid UI bind address '{}'. Use a literal IP address or localhost.",
            host
        )
    })
}

pub(crate) fn ui_browser_url(host: std::net::IpAddr, port: u16) -> String {
    let browser_host = if host.is_unspecified() {
        if host.is_ipv4() {
            "127.0.0.1".to_string()
        } else {
            "[::1]".to_string()
        }
    } else if host.is_ipv6() {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    format!("http://{}:{}", browser_host, port)
}

pub(crate) fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("powershell")
            .args(["-Command", &format!("Start-Process '{}'", url)])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

pub(crate) fn get_saved_token_reader() -> Option<String> {
    let cfg_path = get_vault_directory().join("token_config.json");
    if cfg_path.exists() {
        if let Ok(text) = fs::read_to_string(&cfg_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                return val
                    .get("reader")
                    .and_then(|r| r.as_str())
                    .map(|s| s.to_string());
            }
        }
    }
    None
}

pub(crate) fn save_token_reader_preference(reader: &str) -> Result<()> {
    let vault_dir = get_vault_directory();
    if vault_dir.exists() {
        let cfg_path = vault_dir.join("token_config.json");
        let payload = serde_json::json!({
            "reader": reader,
            "updated_at": Utc::now().to_rfc3339(),
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&payload)?)?;
    }
    Ok(())
}

pub(crate) const DEFAULT_REKEY_WARN_DAYS: u64 = 90;

/// Returns (age in days, stale) for an epoch key. Unknown-age (0) keys report
/// `(None, true)` so pre-migration keys always prompt one baseline rotation.
pub(crate) fn epoch_key_status(
    created_at_utc: u64,
    warn_days: u64,
    now_utc: u64,
) -> (Option<u64>, bool) {
    if created_at_utc == 0 {
        return (None, true);
    }
    let age_days = now_utc.saturating_sub(created_at_utc) / 86_400;
    (Some(age_days), age_days >= warn_days)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn workspace_fixture(base: &Path, name: &str, seed: u8) -> VaultContext {
        use ciphervault_crypto::{generate_signing_key, RecoverySecret, VaultEpochKey};
        use ciphervault_format::{GenesisRecord, PROTOCOL_VERSION};
        let root = base.join(name);
        fs::create_dir_all(root.join(VAULT_DIR)).unwrap();
        let recovery = RecoverySecret::generate();
        let signing = recovery.derive_recovery_signing_key().unwrap();
        let (_, encryption) = recovery.derive_recovery_encryption_keys().unwrap();
        let mut genesis = GenesisRecord {
            version: PROTOCOL_VERSION,
            vault_id: vec![seed; 32],
            recovery_signing_pk: signing.verifying_key().to_bytes().to_vec(),
            recovery_encryption_pk: encryption.as_bytes().to_vec(),
            policy_digest: vec![0; 32],
            created_at_utc: 1,
            creation_nonce: vec![seed; 32],
            signature: vec![],
        };
        genesis.sign(&signing).unwrap();
        let device = generate_signing_key();
        let store = LocalVaultStore::open(root.join(VAULT_DIR).join(DB_FILE)).unwrap();
        store
            .init_vault(
                &[seed; 32],
                &genesis,
                &device,
                &[seed; 32],
                &VaultEpochKey::generate(),
                &recovery.derive_recovery_locator().unwrap(),
            )
            .unwrap();
        fs::write(root.join(".env"), format!("WORKSPACE={name}\n")).unwrap();
        drop(store);
        VaultContext::from_db_path(root.join(VAULT_DIR).join(DB_FILE)).unwrap()
    }

    #[tokio::test]
    async fn concurrent_workspace_operations_keep_files_and_databases_together() {
        let base = std::env::temp_dir().join(format!(
            "cv-context-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let a = workspace_fixture(&base, "alpha", 1);
        let b = workspace_fixture(&base, "beta", 2);
        let operate = |context: VaultContext, name: &'static str, seed: u8| async move {
            REQUEST_VAULT_CONTEXT
                .scope(context.clone(), async {
                    tokio::task::yield_now().await;
                    crate::cmd_track(vec![PathBuf::from(".env")], false, false, false).unwrap();
                    assert_eq!(get_workspace_root().unwrap(), context.root_dir);
                    assert_eq!(
                        get_vault_store().unwrap().get_vault_id().unwrap(),
                        [seed; 32]
                    );
                    ensure_gitignore().unwrap();
                    let content =
                        fs::read_to_string(get_workspace_root().unwrap().join(".env")).unwrap();
                    assert_eq!(content, format!("WORKSPACE={name}\n"));
                    assert!(fs::read_to_string(context.root_dir.join(".gitignore"))
                        .unwrap()
                        .contains(".env"));
                    tokio::task::yield_now().await;
                    assert_eq!(get_active_vault_path(), context.db_path);
                })
                .await;
        };
        tokio::join!(operate(a, "alpha", 1), operate(b, "beta", 2));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn context_rejects_ambiguous_database_root() {
        let path = std::env::temp_dir().join(format!(
            "cv-ambiguous-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::write(&path, []).unwrap();
        assert!(VaultContext::from_db_path(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn replicas_flag_resolution() {
        use ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS;
        assert_eq!(
            resolve_required_replicas(None).unwrap(),
            DEFAULT_REQUIRED_REPLICAS
        );
        assert_eq!(resolve_required_replicas(Some(1)).unwrap(), 1);
        assert_eq!(resolve_required_replicas(Some(5)).unwrap(), 5);
        assert!(resolve_required_replicas(Some(0)).is_err());
    }

    #[test]
    fn epoch_key_status_flags_stale_and_unknown() {
        let now = 2_000_000_000u64;
        assert_eq!(
            epoch_key_status(now - 10 * 86_400, 90, now),
            (Some(10), false)
        );
        assert_eq!(
            epoch_key_status(now - 90 * 86_400, 90, now),
            (Some(90), true)
        );
        assert_eq!(
            epoch_key_status(now - 200 * 86_400, 90, now),
            (Some(200), true)
        );
        assert_eq!(epoch_key_status(0, 90, now), (None, true));
        // Future timestamps saturate to age 0, never stale.
        assert_eq!(epoch_key_status(now + 86_400, 90, now), (Some(0), false));
    }

    #[test]
    fn gitignore_encoding_failure_names_file_and_fix() {
        let dir = std::env::temp_dir().join(format!("cv-gitignore-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".gitignore");
        // UTF-16 LE BOM + ASCII, exactly what PowerShell 5.1 `>` writes.
        std::fs::write(&path, [0xFFu8, 0xFE, b'.', 0, b'e', 0]).unwrap();
        let err = read_gitignore_text(&path).unwrap_err().to_string();
        assert!(err.contains(".gitignore"), "names the file: {err}");
        assert!(err.contains("UTF-8"), "names the fix: {err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn gitignore_scan_skips_negated_patterns() {
        let dir = std::env::temp_dir().join(format!("cv-neg-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("deploy/docker")).unwrap();
        std::fs::write(
            dir.join(".gitignore"),
            "!deploy/docker/.env.example\nsecrets.env\n",
        )
        .unwrap();
        std::fs::write(dir.join("deploy/docker/.env.example"), "EXAMPLE=1").unwrap();
        std::fs::write(dir.join("secrets.env"), "K=V").unwrap();
        let (found, _walked) = scan_gitignore_for_secrets(&dir).unwrap();
        assert!(
            found.iter().all(|p| !p.to_string_lossy().starts_with('!')),
            "negations excluded: {found:?}"
        );
        assert!(
            found.iter().any(|p| p.ends_with("secrets.env")),
            "real secret kept: {found:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
