//! PQ-EXP-02 three-operator withholding drill (real in-process operators, no
//! mocks).
//!
//! A legacy vault is pushed to three operators, re-rooted with `migrate pq`
//! and pushed again. Operator 3 then withholds its expiry receipt:
//! `recovery expire --purge-legacy` must exit non-zero, keep the legacy
//! backup, keep the receipts it did get, and `recovery audit` must report the
//! gap. Once operator 3 answers again, a retry converges, deletes the backup,
//! leaves no legacy envelope (log record or object copy) and no inventoried
//! object on any operator, and `recovery audit` exits zero.
//!
//! These fixtures use the local legacy *transport* security mode, like the
//! other CLI drills; the vault crypto suite is what the drill exercises.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use ciphervault_format::{
    compute_digest, from_canonical_cbor, EpochEnvelope, ExpiryCommitment,
    LegacyCiphertextInventory, PROTOCOL_VERSION,
};
use ciphervault_operator::{create_router, OperatorState};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

struct Operator {
    url: String,
    dir: PathBuf,
    state: Arc<OperatorState>,
    signing_pk: [u8; 32],
}

/// Returns 503 for expiry requests while `withhold` is set: the operator
/// keeps serving reads but never issues a deletion receipt.
async fn withhold_expiry(
    State(withhold): State<Arc<AtomicBool>>,
    request: Request,
    next: Next,
) -> Response {
    if withhold.load(Ordering::SeqCst) && request.uri().path().ends_with("/expire") {
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(request).await
}

async fn spawn_operator(base: &Path, index: usize, withhold: Arc<AtomicBool>) -> Operator {
    let dir = base.join(format!("op{index}"));
    let key = ciphervault_crypto::generate_signing_key();
    let signing_pk = key.verifying_key().to_bytes();
    let state = Arc::new(OperatorState::new_with_security(
        format!("operator-{index}"),
        dir.clone(),
        key,
        ciphervault_operator::state::OperatorSecurityConfig::legacy(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = create_router(state.clone())
        .layer(middleware::from_fn_with_state(withhold, withhold_expiry));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Operator {
        url,
        dir,
        state,
        signing_pk,
    }
}

fn cli(workspace: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ciphervault"))
        .args(args)
        .current_dir(workspace)
        .stdin(Stdio::null())
        .env("NO_COLOR", "1")
        .env(
            "CIPHERVAULT_ACCOUNT_PATH",
            workspace.join("no-account-store.json"),
        )
        .env_remove("CIPHERVAULT_ACCOUNT_ENDPOINT")
        .env_remove("CIPHERVAULT_SCOPE_TOKEN")
        .env_remove("CIPHERVAULT_PROJECT")
        .env_remove("CIPHERVAULT_ENV")
        .env_remove("CIPHERVAULT_OPERATORS")
        .env_remove("CIPHERVAULT_OPERATOR_PINS")
        .env_remove("CIPHERVAULT_OPERATOR_HYBRID_PINS")
        .output()
        .expect("running ciphervault")
}

fn describe(output: &Output) -> String {
    format!(
        "status {:?}\nSTDOUT:\n{}\nSTDERR:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[track_caller]
fn ok(output: Output) -> Output {
    assert!(output.status.success(), "{}", describe(&output));
    output
}

fn legacy_backups(vault_dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(vault_dir)
        .unwrap()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("vault.db.pre-pq."))
        })
        .collect();
    found.sort();
    found
}

/// Legacy (v1) envelopes of the vault in one operator's recovery log.
fn legacy_log_envelopes(operator: &Operator, locator_hex: &str, vault_id: &[u8]) -> usize {
    operator
        .state
        .get_recovery_records(locator_hex)
        .iter()
        .filter_map(|record| from_canonical_cbor::<EpochEnvelope>(record).ok())
        .filter(|envelope| {
            envelope.vault_id.as_slice() == vault_id && envelope.version == PROTOCOL_VERSION
        })
        .count()
}

fn objects_present(operator: &Operator, cids: &[Vec<u8>]) -> usize {
    cids.iter()
        .filter(|cid| {
            operator
                .dir
                .join("objects")
                .join(hex::encode(cid))
                .is_file()
        })
        .count()
}

fn hybrid_fingerprint(state: &OperatorState) -> String {
    let cvsp = hex::decode(state.operator_hybrid_pk_hex()).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(b"CipherVault-OperatorHybridKey-v1");
    hasher.update(&cvsp);
    hex::encode(hasher.finalize())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_operator_withholding_drill_gates_the_legacy_purge() {
    let base =
        std::env::temp_dir().join(format!("cv-pq-purge-drill-{:032x}", rand::random::<u128>()));
    fs::create_dir_all(&base).unwrap();
    let base = fs::canonicalize(base).unwrap();

    let withhold = Arc::new(AtomicBool::new(false));
    let operators = vec![
        spawn_operator(&base, 1, Arc::new(AtomicBool::new(false))).await,
        spawn_operator(&base, 2, Arc::new(AtomicBool::new(false))).await,
        spawn_operator(&base, 3, withhold.clone()).await,
    ];
    tokio::time::sleep(Duration::from_millis(150)).await;

    let workspace = base.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let vault_dir = workspace.join(".ciphervault");
    let kit = base.join("kit.txt");
    let pq_kit = base.join("kit.pq.txt");

    // 1. A legacy vault with two pushed snapshots.
    let mut init = vec!["init", "--suite", "legacy", "--operators"];
    for operator in &operators {
        init.push(operator.url.as_str());
    }
    init.extend(["--save-kit", kit.to_str().unwrap()]);
    ok(cli(&workspace, &init));

    let signing_pins: BTreeMap<&str, String> = operators
        .iter()
        .map(|operator| (operator.url.as_str(), hex::encode(operator.signing_pk)))
        .collect();
    let hybrid_pins: BTreeMap<&str, String> = operators
        .iter()
        .map(|operator| (operator.url.as_str(), hybrid_fingerprint(&operator.state)))
        .collect();
    fs::write(
        vault_dir.join("operator_pins.json"),
        serde_json::to_vec_pretty(&signing_pins).unwrap(),
    )
    .unwrap();
    fs::write(
        vault_dir.join("operator_hybrid_pins.json"),
        serde_json::to_vec_pretty(&hybrid_pins).unwrap(),
    )
    .unwrap();

    fs::write(workspace.join(".env"), b"SYNTHETIC_DRILL_VALUE=one\n").unwrap();
    ok(cli(&workspace, &["track", ".env"]));
    ok(cli(&workspace, &["push", "--message", "legacy one"]));
    fs::write(workspace.join(".env"), b"SYNTHETIC_DRILL_VALUE=two\n").unwrap();
    ok(cli(&workspace, &["push", "--message", "legacy two"]));

    // 2. Re-root to CV-PQ-1 and publish the PQ recovery path.
    let refused = cli(
        &workspace,
        &[
            "migrate",
            "pq",
            "--kit",
            kit.to_str().unwrap(),
            "--purge-legacy",
        ],
    );
    assert!(
        !refused.status.success(),
        "migrate pq --purge-legacy must be refused: {}",
        describe(&refused)
    );
    ok(cli(
        &workspace,
        &["migrate", "pq", "--kit", kit.to_str().unwrap()],
    ));
    assert!(pq_kit.is_file(), "migrate pq must write the PQ kit");
    let backups = legacy_backups(&vault_dir);
    assert_eq!(backups.len(), 1, "one legacy backup after the migration");
    // The inventory is public metadata: it names the locator and vault, so the
    // drill never has to open the recovery kit.
    let inventory: LegacyCiphertextInventory =
        from_canonical_cbor(&fs::read(vault_dir.join("legacy-ciphertext-inventory.cbor")).unwrap())
            .unwrap();
    let locator_hex = hex::encode(&inventory.locator);
    let vault_id = inventory.vault_id.clone();
    assert_eq!(inventory.snapshot_ids.len(), 2);
    for operator in &operators {
        assert!(
            legacy_log_envelopes(operator, &locator_hex, &vault_id) >= 2,
            "{} should hold the legacy envelopes before the expiry",
            operator.url
        );
        assert!(
            objects_present(operator, &inventory.envelope_cids) > 0,
            "{} should hold the legacy recovery records as objects too",
            operator.url
        );
    }
    fs::write(workspace.join(".env"), b"SYNTHETIC_DRILL_VALUE=three\n").unwrap();
    ok(cli(&workspace, &["push", "--message", "pq one"]));

    // 3. Operator 3 withholds its receipt: no purge, evidence kept, audit fails.
    withhold.store(true, Ordering::SeqCst);
    let expire = [
        "recovery",
        "expire",
        "--kit",
        pq_kit.to_str().unwrap(),
        "--keep",
        "10",
        "--purge-legacy",
    ];
    let withheld = cli(&workspace, &expire);
    assert!(
        !withheld.status.success(),
        "a withheld receipt must fail the purge: {}",
        describe(&withheld)
    );
    let stderr = String::from_utf8_lossy(&withheld.stderr);
    assert!(
        stderr.contains("2/3") && stderr.contains("NOT deleted"),
        "the failure must say 2/3 and that the backup was kept: {}",
        describe(&withheld)
    );
    assert_eq!(
        legacy_backups(&vault_dir),
        backups,
        "purge_legacy_requires_all_receipts: the backup must survive a withheld receipt"
    );
    assert!(!vault_dir
        .join("legacy-ciphertext-inventory.retired.json")
        .exists());

    // The first commitment names every inventoried object and snapshot
    // (recovery_expire_includes_pre_migration_objects) and its receipts from
    // the two answering operators are on disk.
    let receipt_dirs: Vec<PathBuf> = fs::read_dir(vault_dir.join("expiry-receipts"))
        .unwrap()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    assert_eq!(receipt_dirs.len(), 1);
    let commitment: ExpiryCommitment =
        from_canonical_cbor(&fs::read(receipt_dirs[0].join("commitment.cbor")).unwrap()).unwrap();
    assert_eq!(
        hex::encode(compute_digest(
            &fs::read(receipt_dirs[0].join("commitment.cbor")).unwrap()
        )),
        receipt_dirs[0].file_name().unwrap().to_str().unwrap()
    );
    for cid in inventory
        .object_cids
        .iter()
        .chain(inventory.manifest_cids.iter())
    {
        assert!(
            commitment.object_cids.contains(cid),
            "the commitment must retire inventoried object {}",
            hex::encode(cid)
        );
    }
    for cid in &inventory.snapshot_ids {
        assert!(commitment.snapshot_ids.contains(cid));
    }
    let receipts = fs::read_dir(&receipt_dirs[0])
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("op-") && !name.contains("copies")
        })
        .count();
    assert_eq!(
        receipts, 2,
        "receipts of the two answering operators are kept"
    );

    assert_eq!(
        legacy_log_envelopes(&operators[0], &locator_hex, &vault_id),
        0
    );
    assert_eq!(
        legacy_log_envelopes(&operators[1], &locator_hex, &vault_id),
        0
    );
    assert!(legacy_log_envelopes(&operators[2], &locator_hex, &vault_id) >= 2);

    // recovery_audit_reports_missing_receipts_without_deleting
    let audit = cli(&workspace, &["recovery", "audit"]);
    assert!(
        !audit.status.success(),
        "audit must fail while operator 3 holds legacy envelopes: {}",
        describe(&audit)
    );
    assert!(
        String::from_utf8_lossy(&audit.stderr).contains("legacy envelope"),
        "{}",
        describe(&audit)
    );
    assert_eq!(legacy_backups(&vault_dir), backups);

    // 4. Operator 3 answers again: the retry converges and purges.
    withhold.store(false, Ordering::SeqCst);
    let retried = ok(cli(&workspace, &expire));
    assert!(
        String::from_utf8_lossy(&retried.stdout).contains("purged"),
        "{}",
        describe(&retried)
    );
    assert!(
        legacy_backups(&vault_dir).is_empty(),
        "purge_legacy_succeeds_after_verified_receipts: the backup must be gone"
    );
    assert!(vault_dir
        .join("legacy-ciphertext-inventory.retired.json")
        .is_file());

    let bootstrap: Vec<Vec<u8>> = inventory.envelope_cids.clone();
    let data: Vec<Vec<u8>> = inventory
        .object_cids
        .iter()
        .chain(inventory.manifest_cids.iter())
        .cloned()
        .collect();
    for operator in &operators {
        assert_eq!(
            legacy_log_envelopes(operator, &locator_hex, &vault_id),
            0,
            "{} still logs a legacy envelope",
            operator.url
        );
        assert_eq!(
            objects_present(operator, &bootstrap),
            0,
            "{} still stores a legacy recovery record as an object",
            operator.url
        );
        assert_eq!(
            objects_present(operator, &data),
            0,
            "{} still stores inventoried legacy ciphertext",
            operator.url
        );
    }

    ok(cli(&workspace, &["recovery", "audit"]));

    // The PQ vault still recovers its current content from the operators.
    let restored = base.join("restored");
    fs::create_dir_all(&restored).unwrap();
    let recovered = ok(cli(
        &base,
        &[
            "recover",
            "--kit",
            pq_kit.to_str().unwrap(),
            "--to",
            restored.to_str().unwrap(),
        ],
    ));
    assert_eq!(
        fs::read(restored.join(".env")).unwrap(),
        b"SYNTHETIC_DRILL_VALUE=three\n",
        "{}",
        describe(&recovered)
    );

    let _ = fs::remove_dir_all(&base);
}
