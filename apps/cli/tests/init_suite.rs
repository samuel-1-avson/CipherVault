//! PQ-ROLL-01A: `ciphervault init --suite pq|legacy`.
//!
//! The suite is an explicit, visible choice. PQ stays the default for
//! software keys; `--suite legacy` must create a v1 vault and say it is not
//! post-quantum; a PIV token can never claim the PQ suite.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use ciphervault_local_store::LocalVaultStore;
use ciphervault_recovery::OfflineRecoveryKit;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ciphervault"))
}

fn workspace(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cv-init-suite-{label}-{:032x}",
        rand::random::<u128>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `init` against an unreachable operator so the test stays offline.
fn init(dir: &Path, extra: &[&str]) -> Output {
    let kit = dir.join("kit.txt");
    let mut args = vec![
        "init",
        "--operators",
        "http://127.0.0.1:9",
        "--save-kit",
        kit.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    Command::new(bin())
        .args(&args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .env("NO_COLOR", "1")
        .env(
            "CIPHERVAULT_ACCOUNT_PATH",
            dir.join("no-account-store.json"),
        )
        .env_remove("CIPHERVAULT_ACCOUNT_ENDPOINT")
        .env_remove("CIPHERVAULT_SCOPE_TOKEN")
        .env_remove("CIPHERVAULT_PROJECT")
        .env_remove("CIPHERVAULT_ENV")
        .output()
        .expect("running ciphervault init")
}

fn kit_version(dir: &Path) -> u32 {
    let text = fs::read_to_string(dir.join("kit.txt")).unwrap();
    OfflineRecoveryKit::parse_from_printable(&text)
        .unwrap()
        .version
}

fn store_is_pq(dir: &Path) -> bool {
    LocalVaultStore::open(dir.join(".ciphervault").join("vault.db"))
        .unwrap()
        .is_pq_vault()
        .unwrap()
}

#[test]
fn init_defaults_to_the_pq_suite() {
    let dir = workspace("default");
    let output = init(&dir, &[]);
    assert!(
        output.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(store_is_pq(&dir));
    assert_eq!(kit_version(&dir), 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_suite_pq_is_explicit_and_hybrid() {
    let dir = workspace("pq");
    let output = init(&dir, &["--suite", "pq"]);
    assert!(
        output.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(store_is_pq(&dir));
    assert_eq!(kit_version(&dir), 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_suite_legacy_creates_a_v1_vault_and_warns() {
    let dir = workspace("legacy");
    let output = init(&dir, &["--suite", "legacy"]);
    assert!(
        output.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!store_is_pq(&dir));
    assert_eq!(kit_version(&dir), 1);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains("NOT post-quantum"),
        "legacy init must warn that the vault is not post-quantum: {text}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_rejects_an_unknown_suite_without_creating_a_vault() {
    let dir = workspace("bogus");
    let output = init(&dir, &["--suite", "ml-dsa-44"]);
    assert!(!output.status.success());
    assert!(!dir.join(".ciphervault").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_refuses_the_pq_suite_with_a_hardware_token() {
    let dir = workspace("piv");
    let output = init(&dir, &["--suite", "pq", "--hardware-token"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--suite legacy"),
        "the refusal must name the legacy suite: {stderr}"
    );
    assert!(!dir.join(".ciphervault").exists());
    let _ = fs::remove_dir_all(&dir);
}
