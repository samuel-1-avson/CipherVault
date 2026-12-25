use anyhow::{bail, Context, Result};
use colored::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use ciphervault_format::{
    to_canonical_cbor, HeadRecord, HEAD_RECORD_VERSION_PQ, HEAD_RECORD_VERSION_V2,
};
use ciphervault_local_store::{LocalVaultStore, OffsiteOutboxEntry};
use ciphervault_snapshot::{create_snapshot, create_snapshot_with_signer, DeviceSigner};
use ciphervault_storage::{MultiOperatorPool, OperatorConnectionCache};
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};

/// Configuration for the background watcher agent.
#[derive(Clone, Debug)]
pub struct WatcherConfig {
    pub root_dir: PathBuf,
    pub debounce: Duration,
    pub replicate_remote: bool,
    pub operators: Vec<String>,
    /// Inspector mode: report captures without persisting or replicating anything.
    pub dry_run: bool,
}

/// Inspector report: what a watcher capture would do, computed without
/// persisting anything (R15 dry-run mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchInspection {
    pub files: usize,
    pub chunks: usize,
    pub bytes: u64,
    pub would_replicate: bool,
    pub operator_count: usize,
}

/// In-memory cache of file content digests to avoid redundant snapshots.
#[derive(Default)]
pub struct FileHashCache {
    hashes: HashMap<PathBuf, Option<[u8; 32]>>,
}

pub struct VaultWatcher {
    config: WatcherConfig,
    store: LocalVaultStore,
    hash_cache: Arc<Mutex<FileHashCache>>,
    /// Watcher-owned status record; `None` outside `run_loop` and in dry-run.
    status: Option<Arc<crate::status::WatcherStatusWriter>>,
    /// Operator connections kept across syncs (WP4): each sync gets a fresh
    /// pool over them, rebuilt when the operator list or pins change.
    operator_connections: OperatorConnectionCache,
    /// When the offsite drain last tried each endpoint, so that endpoints
    /// take turns even when a pass is cut off by the worker's time budget.
    offsite_last_tried: Mutex<HashMap<String, Instant>>,
}

impl VaultWatcher {
    pub fn new(config: WatcherConfig) -> Result<Self> {
        let db_path = config.root_dir.join(".ciphervault").join("vault.db");
        if !db_path.exists() {
            bail!(
                "Vault database not found at {}. Run 'ciphervault init' first.",
                db_path.display()
            );
        }
        let store = LocalVaultStore::open(db_path)?;
        let mut baseline = FileHashCache::default();
        if let Some(head) = store.get_active_head()? {
            let id: [u8; 32] = head
                .snapshot_id
                .as_slice()
                .try_into()
                .context("Invalid snapshot head")?;
            let (record, encrypted) = store.get_snapshot(&id)?;
            let key = store.get_epoch_key(record.epoch)?;
            let aad = [
                b"CipherVault-Manifest:",
                record.vault_id.as_slice(),
                &record.epoch.to_le_bytes(),
            ]
            .concat();
            let manifest_key = Zeroizing::new(key.derive_manifest_key(record.epoch)?);
            let plaintext = Zeroizing::new(ciphervault_crypto::decrypt_chunk(
                &manifest_key,
                &encrypted,
                &aad,
            )?);
            let manifest: ciphervault_format::SnapshotManifest =
                ciphervault_format::from_canonical_cbor(&plaintext)?;
            for file in &manifest.files {
                let digest = if file.is_deleted {
                    None
                } else {
                    Some(
                        file.plaintext_sha256
                            .as_slice()
                            .try_into()
                            .context("Invalid captured digest")?,
                    )
                };
                baseline
                    .hashes
                    .insert(PathBuf::from(&file.relative_path), digest);
            }
        }
        Ok(Self {
            config,
            store,
            hash_cache: Arc::new(Mutex::new(baseline)),
            status: None,
            operator_connections: OperatorConnectionCache::new(),
            offsite_last_tried: Mutex::new(HashMap::new()),
        })
    }

    /// Performs a coherent read of a tracked file:
    /// verifies that size and modification time match before and after reading.
    pub fn read_file_coherently<P: AsRef<Path>>(path: P) -> Result<Option<Vec<u8>>> {
        let p = path.as_ref();
        validate_no_links(p)?;
        let pre_meta = match fs::symlink_metadata(p) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
            bail!("Tracked path is not a regular file: {}", p.display());
        }
        if pre_meta.len() > ciphervault_snapshot::MAX_FILE_SIZE {
            bail!(
                "Tracked file exceeds the capture size limit: {}",
                p.display()
            );
        }
        let mut file = ciphervault_file_lock::open_regular_file(p)?;
        let opened_pre_meta = file.metadata()?;
        if opened_pre_meta.len() > ciphervault_snapshot::MAX_FILE_SIZE {
            bail!(
                "Tracked file exceeds the capture size limit: {}",
                p.display()
            );
        }
        let mut data = Zeroizing::new(Vec::with_capacity(opened_pre_meta.len() as usize));
        (&mut file)
            .take(ciphervault_snapshot::MAX_FILE_SIZE + 1)
            .read_to_end(&mut data)?;
        let opened_post_meta = file.metadata()?;
        validate_no_links(p)?;
        let post_meta = fs::symlink_metadata(p)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if pre_meta.dev() != opened_pre_meta.dev()
                || pre_meta.ino() != opened_pre_meta.ino()
                || post_meta.dev() != opened_post_meta.dev()
                || post_meta.ino() != opened_post_meta.ino()
            {
                bail!("Tracked file was replaced during hashing: {}", p.display());
            }
        }
        if data.len() as u64 > ciphervault_snapshot::MAX_FILE_SIZE
            || pre_meta.len() != post_meta.len()
            || pre_meta.modified()? != post_meta.modified()?
            || opened_pre_meta.len() != opened_post_meta.len()
            || opened_pre_meta.modified()? != opened_post_meta.modified()?
            || post_meta.len() != opened_post_meta.len()
            || post_meta.modified()? != opened_post_meta.modified()?
            || !post_meta.is_file()
        {
            bail!("Tracked file changed during hashing: {}", p.display());
        }
        Ok(Some(std::mem::take(&mut *data)))
    }

    /// Detect changes against the committed snapshot. Detection never acknowledges
    /// bytes: a failed capture and a second fallback scan must still see them.
    pub fn check_for_changes(&self) -> Result<bool> {
        let tracked = self.store.list_tracked_files()?;
        let cache = self
            .hash_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("Watcher cache lock failed"))?;
        for (rel_path, _) in &tracked {
            ciphervault_snapshot::validate_safe_relative_path(&rel_path.to_string_lossy())?;
            let maybe_data = Self::read_file_coherently(self.config.root_dir.join(rel_path))?;
            let digest = maybe_data.map(|bytes| {
                let bytes = Zeroizing::new(bytes);
                let digest: [u8; 32] = Sha256::digest(&*bytes).into();
                digest
            });
            if cache.hashes.get(rel_path) != Some(&digest) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn acknowledge_capture(&self, hashes: &[(PathBuf, Option<[u8; 32]>)]) -> Result<()> {
        let mut cache = self
            .hash_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("Watcher cache lock failed"))?;
        cache.hashes = hashes.iter().cloned().collect();
        Ok(())
    }

    /// Builds the pending snapshot in memory and reports what a capture
    /// would do. Persists nothing, touches no counters, replicates nothing.
    pub fn inspect_pending_capture(&self) -> Result<WatchInspection> {
        let vault_id = self.store.get_vault_id()?;
        let (device_id, device_sk, counter, epoch) = self.store.get_device_state()?;
        let epoch_key = self.store.get_epoch_key(epoch)?;
        let tracked = self.store.list_tracked_files()?;
        let authority_generation = self
            .store
            .latest_capture_authority_for_key(&self.store.device_capture_public_key()?)?
            .authority_generation;

        let active_head = self.store.get_active_head()?;
        let parent_ids = match active_head {
            Some(ref h) => vec![{
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&h.snapshot_id);
                arr
            }],
            None => Vec::new(),
        };

        let device_pq = self.store.get_device_pq_signing_key()?;
        let output = if let Some(device_pq) = device_pq.as_ref() {
            create_snapshot_with_signer(
                &self.config.root_dir,
                &tracked,
                &vault_id,
                epoch,
                &epoch_key,
                parent_ids,
                &device_id,
                counter + 1,
                authority_generation,
                &DeviceSigner::SoftwarePq(device_pq),
            )?
        } else {
            create_snapshot(
                &self.config.root_dir,
                &tracked,
                &vault_id,
                epoch,
                &epoch_key,
                parent_ids,
                &device_id,
                counter + 1,
                authority_generation,
                &device_sk,
            )?
        };
        let bytes: u64 = output
            .chunks
            .iter()
            .map(|chunk| chunk.payload.len() as u64)
            .sum();
        // In-memory acknowledgement only: a dry-run watcher never
        // persists or captures for real (`dry_run` is fixed at
        // construction), so advancing this baseline cannot hide a
        // change from a real capture in this process. It exists so
        // repeated inspections don't re-report the same edit forever.
        if self.config.dry_run {
            self.acknowledge_capture(&output.captured_file_hashes)?;
        }
        Ok(WatchInspection {
            files: tracked.len(),
            chunks: output.chunks.len(),
            bytes,
            would_replicate: self.config.replicate_remote && !self.config.operators.is_empty(),
            operator_count: self.config.operators.len(),
        })
    }

    /// Triggers snapshot creation and optional multi-operator replication.
    pub async fn capture_and_sync(&self, _message: Option<String>) -> Result<[u8; 32]> {
        let vault_id = self.store.get_vault_id()?;
        let (device_id, device_sk, counter, epoch) = self.store.get_device_state()?;
        let epoch_key = self.store.get_epoch_key(epoch)?;
        let tracked = self.store.list_tracked_files()?;
        let authority_generation = self
            .store
            .latest_capture_authority_for_key(&self.store.device_capture_public_key()?)?
            .authority_generation;

        let active_head = self.store.get_active_head()?;
        let parent_ids = match active_head {
            Some(ref h) => vec![{
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&h.snapshot_id);
                arr
            }],
            None => Vec::new(),
        };

        println!("{}", "Agent: Capturing new snapshot...".cyan());

        let device_pq = self.store.get_device_pq_signing_key()?;
        let output = if let Some(device_pq) = device_pq.as_ref() {
            create_snapshot_with_signer(
                &self.config.root_dir,
                &tracked,
                &vault_id,
                epoch,
                &epoch_key,
                parent_ids,
                &device_id,
                counter + 1,
                authority_generation,
                &DeviceSigner::SoftwarePq(device_pq),
            )?
        } else {
            create_snapshot(
                &self.config.root_dir,
                &tracked,
                &vault_id,
                epoch,
                &epoch_key,
                parent_ids,
                &device_id,
                counter + 1,
                authority_generation,
                &device_sk,
            )?
        };

        self.store
            .save_snapshot(&output.record, &output.encrypted_manifest, &output.chunks)?;
        self.store.increment_device_counter()?;

        let recovery_set = self.store.prepare_recovery_set(&output.record)?;
        let record_cid = output.record.compute_record_cid()?;

        let head_pq = self.store.get_device_pq_signing_key()?;
        let mut head = HeadRecord {
            version: if head_pq.is_some() {
                HEAD_RECORD_VERSION_PQ
            } else {
                HEAD_RECORD_VERSION_V2
            },
            vault_id: vault_id.to_vec(),
            snapshot_id: record_cid.to_vec(),
            parent_snapshot_ids: output.record.parent_snapshot_ids.clone(),
            closure_digest: recovery_set.closure.compute_base_closure_digest()?.to_vec(),
            device_id: device_id.to_vec(),
            device_counter: counter + 1,
            authority_generation: Some(authority_generation),
            signature: Vec::new(),
        };
        if let Some(device_pq) = head_pq.as_ref() {
            head.sign_pq(device_pq)?;
        } else {
            head.sign(&device_sk)?;
        }
        self.store.set_head(&head)?;
        self.acknowledge_capture(&output.captured_file_hashes)?;
        if let Some(status) = &self.status {
            status.captured(&record_cid, &output.record.snapshot_id);
        }

        let snapshot_hex = hex::encode(&output.record.snapshot_id);
        println!(
            "{} Snapshot {} captured ({} files, {} chunks)",
            "Agent:".green().bold(),
            snapshot_hex.yellow(),
            tracked.len(),
            output.chunks.len()
        );
        let _ = self.store.record_activity(
            "WATCH_SNAPSHOT",
            &format!("Watcher captured snapshot {snapshot_hex}"),
            &serde_json::json!({
                "snapshot_id": snapshot_hex,
                "record_cid": hex::encode(record_cid),
                "files": tracked.len(),
                "chunks": output.chunks.len(),
            })
            .to_string(),
        );

        let snap_id_arr: [u8; 32] = {
            let mut a = [0u8; 32];
            if output.record.snapshot_id.len() == 32 {
                a.copy_from_slice(&output.record.snapshot_id);
            }
            a
        };

        if self.config.replicate_remote && !self.config.operators.is_empty() {
            println!(
                "Agent: Replicating across {} operators in background...",
                self.config.operators.len()
            );

            let (pool, connection_pool_reused) = self
                .operator_connections
                .pool(self.config.operators.clone());
            let wire_objects = self.store.recovery_objects(&recovery_set)?;
            let closure_digest = recovery_set.closure.compute_base_closure_digest()?;
            let head_cbor = to_canonical_cbor(&head)?;
            let replication_started = Instant::now();
            let replication = pool
                .replicate_and_verify_with_endpoints(
                    &vault_id,
                    &device_sk,
                    &wire_objects,
                    &closure_digest,
                    recovery_set.closure.total_bytes,
                    90,
                    &recovery_set.locator,
                    &head_cbor,
                    &recovery_set.records,
                    ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS,
                )
                .await;
            let replication_ms = elapsed_ms(replication_started);
            match replication {
                Ok(issued) => {
                    let _ = self.store.mark_upload_completed(&snap_id_arr);
                    if let Some(status) = &self.status {
                        status.synced(Some(&record_cid), "verified", None);
                    }
                    let _ = self.store.record_activity(
                        "WATCH_SYNC_OK",
                        &format!("Watcher replicated snapshot {snapshot_hex}"),
                        &serde_json::json!({
                            "snapshot_id": snapshot_hex,
                            "operators": self.config.operators.len(),
                            "replicas": issued.len(),
                            "required_replicas": ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS,
                            "closure_digest_hex": hex::encode(closure_digest),
                            "endpoints": issued
                                .iter()
                                .map(|(endpoint, _)| endpoint.clone())
                                .collect::<Vec<_>>(),
                            "replication_ms": replication_ms,
                            "connection_pool_reused": connection_pool_reused,
                        })
                        .to_string(),
                    );
                    println!("Agent: Complete recovery set verified on three operators");
                }
                Err(e) => {
                    let err_msg = e.to_string();
                    if let Some(status) = &self.status {
                        status.synced(Some(&record_cid), "failed", Some(&err_msg));
                    }
                    let _ = self.store.record_upload_failure(&snap_id_arr, &err_msg);
                    let _ = self.store.record_activity(
                        "WATCH_SYNC_FAILED",
                        &format!("Watcher replication failed for snapshot {snapshot_hex}"),
                        &serde_json::json!({ "snapshot_id": snapshot_hex, "error": err_msg })
                            .to_string(),
                    );
                    return Err(e.into());
                }
            }
        } else {
            let _ = self.store.mark_upload_completed(&snap_id_arr);
        }

        Ok(record_cid)
    }

    /// Retries replication for any snapshots that were saved locally but failed remote replication.
    pub async fn retry_pending_uploads(&self) -> Result<()> {
        if !self.config.replicate_remote || self.config.operators.is_empty() {
            return Ok(());
        }

        let pending = self.store.list_pending_uploads()?;
        if pending.is_empty() {
            return Ok(());
        }

        let vault_id = self.store.get_vault_id()?;
        let (_, device_sk, _, _) = self.store.get_device_state()?;
        let (pool, connection_pool_reused) = self
            .operator_connections
            .pool(self.config.operators.clone());

        for (index, item) in pending.into_iter().enumerate() {
            // Later items in this pass ride the first item's connections.
            let connection_pool_reused = connection_pool_reused || index > 0;
            let outcome = async {
                let inputs = self.replication_inputs(&item.snapshot_id, &item.record_cid)?;
                let replication_started = Instant::now();
                pool.replicate_and_verify(
                    &vault_id,
                    &device_sk,
                    &inputs.wire_objects,
                    &inputs.closure_digest,
                    inputs.recovery_set.closure.total_bytes,
                    90,
                    &inputs.recovery_set.locator,
                    &inputs.head_cbor,
                    &inputs.recovery_set.records,
                    ciphervault_storage::pool::DEFAULT_REQUIRED_REPLICAS,
                )
                .await?;
                Ok::<u64, anyhow::Error>(elapsed_ms(replication_started))
            }
            .await;
            match outcome {
                Ok(replication_ms) => {
                    self.store.mark_upload_completed(&item.snapshot_id)?;
                    if let Some(status) = &self.status {
                        status.synced(Some(&item.record_cid), "verified", None);
                    }
                    let snapshot_hex = hex::encode(item.snapshot_id);
                    let _ = self.store.record_activity(
                        "WATCH_SYNC_OK",
                        &format!("Watcher replicated pending snapshot {snapshot_hex}"),
                        &serde_json::json!({
                            "snapshot_id": snapshot_hex,
                            "replication_ms": replication_ms,
                            "connection_pool_reused": connection_pool_reused,
                        })
                        .to_string(),
                    );
                    println!(
                        "Agent: Retry succeeded for pending snapshot {}",
                        snapshot_hex
                    );
                }
                Err(error) => {
                    if let Some(status) = &self.status {
                        status.synced(Some(&item.record_cid), "failed", Some(&error.to_string()));
                    }
                    self.store
                        .record_upload_failure(&item.snapshot_id, &error.to_string())?;
                }
            }
        }

        Ok(())
    }

    /// Rebuilds everything a replication of a retained snapshot needs from
    /// the local store, checking that the stored head still binds to it.
    fn replication_inputs(
        &self,
        snapshot_id: &[u8; 32],
        record_cid: &[u8; 32],
    ) -> Result<ReplicationInputs> {
        let (record, _) = self.store.get_snapshot(snapshot_id)?;
        if record.compute_record_cid()? != *record_cid {
            bail!("Queued upload does not match its snapshot record");
        }
        // Sealed epoch envelopes are randomized. Rebuilding this set
        // would change the closure already authenticated by the head.
        let recovery_set = self.store.get_recovery_set(record_cid)?;
        let wire_objects = self.store.recovery_objects(&recovery_set)?;
        let head = self
            .store
            .get_head_for_snapshot(record_cid)?
            .context("Queued snapshot has no retained signed head")?;
        let closure_digest = recovery_set.closure.compute_base_closure_digest()?;
        if head.snapshot_id != record_cid.as_slice()
            || head.parent_snapshot_ids != record.parent_snapshot_ids
            || head.closure_digest != closure_digest
        {
            bail!("Queued snapshot's retained head has inconsistent bindings");
        }
        Ok(ReplicationInputs {
            head_cbor: to_canonical_cbor(&head)?,
            wire_objects,
            closure_digest,
            recovery_set,
        })
    }

    /// Drains the offsite outbox (WP5 in `docs/LOW_LATENCY_DECISION.md`):
    /// replays each snapshot that a quorum-first push acknowledged to every
    /// operator that had not finished. Each endpoint gets its own one-operator
    /// pool and must verify and read back its whole replica before its row is
    /// cleared. Placement does not apply here: the durable quorum was already
    /// met, and a same-host operator still deserves its copy.
    ///
    /// At most [`OFFSITE_DRAIN_BATCH`] rows run per pass so a pass fits the
    /// worker's 90 s budget; the rest wait for the next pass. Endpoints take
    /// turns ([`OffsitePass`]), so an operator that is down delays its own
    /// rows and nobody else's. Rows for endpoints no longer configured are
    /// dropped and logged: the user removed that operator.
    pub async fn drain_offsite_outbox(&self) -> Result<()> {
        if !self.config.replicate_remote {
            return Ok(());
        }
        let rows = self.store.list_offsite_outbox()?;
        if rows.is_empty() {
            return Ok(());
        }
        let configured: HashSet<String> = self
            .config
            .operators
            .iter()
            .map(|endpoint| endpoint.trim_end_matches('/').to_string())
            .collect();
        let vault_id = self.store.get_vault_id()?;
        let (_, device_sk, _, _) = self.store.get_device_state()?;

        let (rows, dropped): (Vec<_>, Vec<_>) = rows
            .into_iter()
            .partition(|row| configured.contains(&row.endpoint));
        for row in dropped {
            let snapshot_hex = hex::encode(row.snapshot_id);
            self.store
                .complete_offsite(&row.snapshot_id, &row.endpoint)?;
            let _ = self.store.record_activity(
                "OFFSITE_DROPPED",
                &format!(
                    "Offsite replica of {snapshot_hex} dropped: {} is no longer a configured operator",
                    row.endpoint
                ),
                &serde_json::json!({
                    "snapshot_id": snapshot_hex,
                    "endpoint": row.endpoint,
                })
                .to_string(),
            );
        }

        let mut pass = {
            let last_tried = self
                .offsite_last_tried
                .lock()
                .map_err(|_| anyhow::anyhow!("Offsite queue lock failed"))?;
            OffsitePass::new(rows, &last_tried)
        };
        for _ in 0..OFFSITE_DRAIN_BATCH {
            let Some(row) = pass.next_row() else {
                break;
            };
            let snapshot_hex = hex::encode(row.snapshot_id);
            self.offsite_last_tried
                .lock()
                .map_err(|_| anyhow::anyhow!("Offsite queue lock failed"))?
                .insert(row.endpoint.clone(), Instant::now());
            let attempt = OffsiteAttempt::begin(&self.store, &row);
            let inputs = match self.replication_inputs(&row.snapshot_id, &row.record_cid) {
                Ok(inputs) => inputs,
                // A problem with this snapshot's local records says nothing
                // about the operator, so its other rows keep their turns.
                Err(error) => {
                    attempt.failed(&error.to_string())?;
                    continue;
                }
            };
            let outcome = async {
                let pool = MultiOperatorPool::new(vec![row.endpoint.clone()])
                    .with_topology(ciphervault_storage::OperatorTopology::default());
                let replication_started = Instant::now();
                pool.replicate_and_verify(
                    &vault_id,
                    &device_sk,
                    &inputs.wire_objects,
                    &inputs.closure_digest,
                    inputs.recovery_set.closure.total_bytes,
                    90,
                    &inputs.recovery_set.locator,
                    &inputs.head_cbor,
                    &inputs.recovery_set.records,
                    1,
                )
                .await?;
                Ok::<u64, anyhow::Error>(elapsed_ms(replication_started))
            }
            .await;
            match outcome {
                Ok(replication_ms) => {
                    self.store
                        .complete_offsite(&row.snapshot_id, &row.endpoint)?;
                    attempt.completed();
                    let superseded = self
                        .store
                        .supersede_offsite_ancestors(&row.snapshot_id, &row.endpoint)?;
                    let lag_secs = unix_now_secs().saturating_sub(row.created_at_utc);
                    let _ = self.store.record_activity(
                        "OFFSITE_SYNC_OK",
                        &format!(
                            "Offsite replica of {snapshot_hex} verified on {}",
                            row.endpoint
                        ),
                        &serde_json::json!({
                            "snapshot_id": snapshot_hex,
                            "endpoint": row.endpoint,
                            "replication_ms": replication_ms,
                            "lag_secs": lag_secs,
                            "superseded": superseded,
                        })
                        .to_string(),
                    );
                    println!(
                        "Agent: Offsite replica of {snapshot_hex} verified on {} ({lag_secs}s after acknowledgement)",
                        row.endpoint
                    );
                }
                Err(error) => {
                    attempt.failed(&error.to_string())?;
                    pass.skip_endpoint(&row.endpoint);
                }
            }
        }
        Ok(())
    }

    /// Native events are coalesced into a bounded queue. A dedicated worker owns
    /// blocking hashing/capture and remote uploads, keeping shutdown and event
    /// reception responsive even while an operator is slow.
    pub async fn run_loop(
        &self,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
    ) -> Result<()> {
        // One watcher per vault. Two would race on the device counter and the
        // head, and overwrite each other's status record. Held until return;
        // the OS releases it even if the process dies. Dry-run captures
        // nothing, so it needs no lock and never blocks a real watcher.
        let _instance_lock = if self.config.dry_run {
            None
        } else {
            Some(
                crate::status::WatcherInstanceLock::acquire(&self.config.root_dir)
                    .map_err(|error| anyhow::anyhow!(error))?,
            )
        };
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel::<notify::Result<Event>>(128);
        let overflow = Arc::new(AtomicBool::new(false));
        let callback_overflow = overflow.clone();
        let watcher_result = RecommendedWatcher::new(
            move |result| {
                if event_tx.try_send(result).is_err() {
                    callback_overflow.store(true, Ordering::Release);
                }
            },
            Config::default(),
        );
        let mut watcher = watcher_result.ok();
        if let Some(native) = watcher.as_mut() {
            if let Err(error) = native.watch(&self.config.root_dir, RecursiveMode::Recursive) {
                eprintln!("Native watcher unavailable ({error}); using periodic scans.");
                watcher = None;
            }
        }
        let (work_tx, mut work_rx) = tokio::sync::mpsc::channel::<String>(1);
        let config = self.config.clone();
        let hashes = self.hash_cache.clone();
        // Inspector mode persists nothing, so it keeps no status record either.
        let status = if self.config.dry_run {
            None
        } else {
            Some(Arc::new(crate::status::WatcherStatusWriter::start(
                &self.config.root_dir,
                &self.store.get_vault_id()?,
                self.config.replicate_remote && !self.config.operators.is_empty(),
                self.config.operators.len(),
                self.config.debounce.as_secs(),
            )))
        };
        let worker_status = status.clone();
        let mut worker_shutdown = shutdown_rx.resubscribe();
        let worker = std::thread::Builder::new().name("ciphervault-capture".into()).spawn(move || -> Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            runtime.block_on(async move {
                let mut worker = VaultWatcher::new(config)?;
                worker.hash_cache = hashes;
                worker.status = worker_status;
                if let Some(status) = &worker.status {
                    status.worker_started();
                }
                let mut last_retry = Instant::now();
                loop {
                    let label = tokio::select! {
                        _ = worker_shutdown.recv() => break,
                        job = work_rx.recv() => match job { Some(job) => job, None => break },
                    };
                    let operation = async {
                        if worker.check_for_changes()? {
                            if let Some(status) = &worker.status {
                                status.change_detected();
                            }
                            if worker.config.dry_run {
                                let report = worker.inspect_pending_capture()?;
                                println!("[DRY-RUN] Would capture {} file(s), {} chunks, {} bytes", report.files, report.chunks, report.bytes);
                            } else {
                                worker.capture_and_sync(Some(format!("Auto-snapshot: {label}"))).await?;
                            }
                        }
                        if !worker.config.dry_run && last_retry.elapsed() >= Duration::from_secs(30) {
                            last_retry = Instant::now();
                            worker.retry_pending_uploads().await?;
                            worker.drain_offsite_outbox().await?;
                        }
                        Ok::<(), anyhow::Error>(())
                    };
                    tokio::select! {
                        _ = worker_shutdown.recv() => break,
                        result = tokio::time::timeout(Duration::from_secs(90), operation) => {
                            match result {
                                Ok(Ok(())) => {},
                                Ok(Err(error)) => { eprintln!("Watcher capture/sync failed: {error}");
                                    if let Some(status) = &worker.status { status.failed(&error.to_string()); }
                                    let _ = worker.store.record_activity("WATCH_CAPTURE_FAILED", "Watcher capture or sync failed; pending work will retry", &serde_json::json!({"error": error.to_string()}).to_string()); },
                                Err(_) => { eprintln!("Watcher upload timed out; durable pending upload will retry");
                                    if let Some(status) = &worker.status { status.synced(None, "timeout", Some("capture or upload exceeded 90s; pending upload retained")); }
                                    let _ = worker.store.record_activity("WATCH_SYNC_TIMEOUT", "Watcher upload timed out; pending upload retained", "{}"); },
                            }
                            // Every finished cycle (ok, failed, or timed out) proves the
                            // worker is still turning over; a hung one stops beating.
                            if let Some(status) = &worker.status {
                                status.worker_beat();
                            }
                        }
                    }
                }
                Ok(())
            })
        })?;
        let mut ticker = tokio::time::interval(Duration::from_millis(100));
        let mut last_change = Some((Instant::now(), "startup scan".to_string()));
        let mut last_poll = Instant::now();
        let mut last_beat = Instant::now();
        let beat_every = Duration::from_secs(crate::status::HEARTBEAT_INTERVAL_SECS);
        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => break,
                Some(result) = event_rx.recv() => {
                    match result {
                        Ok(event) if event.paths.iter().any(|path| !is_ignored_path(path)) => {
                            last_change = Some((Instant::now(), "filesystem change".into()));
                        },
                        Err(_) => { overflow.store(true, Ordering::Release); },
                        _ => {},
                    }
                },
                _ = ticker.tick() => {
                    if overflow.swap(false, Ordering::AcqRel) {
                        last_change = Some((Instant::now(), "coalesced filesystem changes".into()));
                    }
                    if let Some((at, label)) = &last_change {
                        if at.elapsed() >= self.config.debounce && work_tx.try_send(label.clone()).is_ok() {
                            last_change = None;
                        }
                    }
                    if last_poll.elapsed() >= Duration::from_secs(3) {
                        last_poll = Instant::now();
                        // Lost events never advance the committed baseline.
                        if last_change.is_none() { let _ = work_tx.try_send("fallback scan".into()); }
                    }
                    if last_beat.elapsed() >= beat_every {
                        last_beat = Instant::now();
                        if let Some(status) = &status { status.heartbeat(); }
                    }
                }
            }
        }
        drop(watcher);
        drop(work_tx);
        let joined = tokio::task::spawn_blocking(move || {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("Watcher worker panicked"))?
        })
        .await;
        // Only a clean shutdown writes the stop record; a crash leaves the
        // heartbeat to go stale, which readers report as unknown.
        if let Some(status) = &status {
            status.stopped();
        }
        joined??;
        Ok(())
    }
}

/// Whole milliseconds since `started`, for activity records.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Outbox rows replayed per drain pass. One offsite replica costs about
/// 15-19 WAN round trips (several seconds), so a batch stays well inside the
/// worker's 90 s operation budget.
pub const OFFSITE_DRAIN_BATCH: usize = 8;

/// The order in which one drain pass tries the outstanding offsite rows.
///
/// Endpoints take turns, one row each: the endpoint tried longest ago goes
/// first, and one that fails gives up its remaining turns in this pass.
/// Within an endpoint, the row with the fewest attempts goes first, then the
/// oldest, so a row that keeps failing does not hold back the others.
struct OffsitePass {
    turns: VecDeque<(String, VecDeque<OffsiteOutboxEntry>)>,
}

impl OffsitePass {
    /// `rows` are the outstanding rows, oldest first.
    fn new(mut rows: Vec<OffsiteOutboxEntry>, last_tried: &HashMap<String, Instant>) -> Self {
        // Stable sorts: equal keys keep the oldest-first order.
        rows.sort_by_key(|row| row.attempts);
        let mut turns: Vec<(String, VecDeque<OffsiteOutboxEntry>)> = Vec::new();
        for row in rows {
            match turns.iter_mut().find(|(name, _)| *name == row.endpoint) {
                Some((_, queue)) => queue.push_back(row),
                None => turns.push((row.endpoint.clone(), VecDeque::from([row]))),
            }
        }
        // Never tried (`None`) sorts before any time.
        turns.sort_by_key(|(endpoint, _)| last_tried.get(endpoint).copied());
        Self {
            turns: turns.into(),
        }
    }

    /// The next row to try; its endpoint then goes to the back of the line.
    fn next_row(&mut self) -> Option<OffsiteOutboxEntry> {
        let (endpoint, mut queue) = self.turns.pop_front()?;
        let row = queue.pop_front();
        if !queue.is_empty() {
            self.turns.push_back((endpoint, queue));
        }
        row
    }

    /// Leaves an endpoint's remaining rows for a later pass.
    fn skip_endpoint(&mut self, endpoint: &str) {
        self.turns.retain(|(name, _)| name != endpoint);
    }
}

/// One drain attempt of an offsite row. If it is dropped before it ends (the
/// worker's time budget ran out), it counts as a failed attempt, so the row
/// does not go first again.
struct OffsiteAttempt<'a> {
    store: &'a LocalVaultStore,
    row: &'a OffsiteOutboxEntry,
    ended: bool,
}

impl<'a> OffsiteAttempt<'a> {
    fn begin(store: &'a LocalVaultStore, row: &'a OffsiteOutboxEntry) -> Self {
        Self {
            store,
            row,
            ended: false,
        }
    }

    fn completed(mut self) {
        self.ended = true;
    }

    fn failed(mut self, error: &str) -> Result<()> {
        self.ended = true;
        self.store
            .record_offsite_failure(&self.row.snapshot_id, &self.row.endpoint, error)?;
        Ok(())
    }
}

impl Drop for OffsiteAttempt<'_> {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.store.record_offsite_failure(
                &self.row.snapshot_id,
                &self.row.endpoint,
                "the attempt was cut off before it finished",
            );
        }
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Everything needed to replay one retained snapshot to operators.
struct ReplicationInputs {
    recovery_set: ciphervault_format::RecoverySet,
    wire_objects: Vec<([u8; 32], Vec<u8>)>,
    closure_digest: [u8; 32],
    head_cbor: Vec<u8>,
}

/// Reject links in every existing ancestor as well as the final component.
/// Repeating this after the handle read also detects path substitution while
/// hashing; the handle itself is opened without following a final-component link.
fn validate_no_links(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let metadata = match fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let is_link = metadata.file_type().is_symlink();
        #[cfg(windows)]
        let is_link = {
            use std::os::windows::fs::MetadataExt;
            is_link || metadata.file_attributes() & 0x400 != 0
        };
        if is_link {
            bail!("Tracked path contains a link: {}", ancestor.display());
        }
    }
    Ok(())
}

#[cfg(test)]
fn is_path_matching_tracked(event_path: &Path, rel_path: &Path, root_dir: &Path) -> bool {
    let target = root_dir.join(rel_path);
    if event_path == target {
        return true;
    }
    if let (Ok(c1), Ok(c2)) = (event_path.canonicalize(), target.canonicalize()) {
        if c1 == c2 {
            return true;
        }
    }
    false
}

fn is_ignored_path(path: &Path) -> bool {
    path.components().any(|part| {
        matches!(
            part.as_os_str().to_str(),
            Some(".git" | ".ciphervault" | "target" | "node_modules")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An outstanding row; `age` orders rows like the store does.
    fn offsite_row(endpoint: &str, age: u8, attempts: u32) -> OffsiteOutboxEntry {
        OffsiteOutboxEntry {
            snapshot_id: [age; 32],
            record_cid: [age; 32],
            endpoint: endpoint.to_string(),
            attempts,
            last_error: None,
            created_at_utc: i64::from(age),
        }
    }

    /// Runs one drain pass in which every endpoint in `down` fails, and
    /// returns the (endpoint, snapshot) pairs tried.
    fn run_pass(
        rows: Vec<OffsiteOutboxEntry>,
        last_tried: &HashMap<String, Instant>,
        down: &[&str],
    ) -> Vec<(String, u8)> {
        let mut pass = OffsitePass::new(rows, last_tried);
        let mut tried = Vec::new();
        for _ in 0..OFFSITE_DRAIN_BATCH {
            let Some(row) = pass.next_row() else {
                break;
            };
            if down.contains(&row.endpoint.as_str()) {
                pass.skip_endpoint(&row.endpoint);
            }
            tried.push((row.endpoint, row.snapshot_id[0]));
        }
        tried
    }

    #[test]
    fn an_operator_that_is_down_does_not_block_the_offsite_queue() {
        // The operator that is down owes the 20 oldest rows, more than a pass.
        let mut rows: Vec<_> = (0..20).map(|age| offsite_row("down", age, 3)).collect();
        rows.extend((20..26).map(|age| offsite_row("up", age, 0)));

        let tried = run_pass(rows, &HashMap::new(), &["down"]);
        let up: Vec<u8> = tried
            .iter()
            .filter(|(endpoint, _)| endpoint == "up")
            .map(|(_, age)| *age)
            .collect();
        assert_eq!(up, vec![20, 21, 22, 23, 24, 25], "oldest first: {tried:?}");
        assert_eq!(tried.len(), 7, "the down operator is tried once: {tried:?}");
    }

    #[test]
    fn offsite_endpoints_take_turns_across_passes() {
        // A pass cut off on its first attempt only ever reaches one endpoint.
        let names = ["a", "b", "c"];
        let start = Instant::now();
        let mut last_tried = HashMap::new();
        let mut first = Vec::new();
        for turn in 0..6u64 {
            let rows = names.iter().map(|name| offsite_row(name, 1, 0)).collect();
            let row = OffsitePass::new(rows, &last_tried).next_row().unwrap();
            last_tried.insert(row.endpoint.clone(), start + Duration::from_secs(turn));
            first.push(row.endpoint);
        }
        assert_eq!(first, ["a", "b", "c", "a", "b", "c"]);
    }

    #[test]
    fn an_offsite_row_that_keeps_failing_goes_after_the_others() {
        let rows = vec![
            offsite_row("op", 1, 5),
            offsite_row("op", 2, 0),
            offsite_row("op", 3, 0),
        ];
        let tried = run_pass(rows, &HashMap::new(), &[]);
        let order: Vec<u8> = tried.into_iter().map(|(_, age)| age).collect();
        assert_eq!(order, vec![2, 3, 1]);
    }

    #[test]
    fn a_cut_off_offsite_attempt_is_recorded_as_failed() {
        let store = LocalVaultStore::open(":memory:").unwrap();
        let endpoint = "https://op1.example".to_string();
        store
            .record_durable_ack(&[1; 32], &[1; 32], std::slice::from_ref(&endpoint))
            .unwrap();
        let attempts = || {
            let row = store.list_offsite_outbox().unwrap().remove(0);
            (row.attempts, row.last_error)
        };

        let row = store.list_offsite_outbox().unwrap().remove(0);
        drop(OffsiteAttempt::begin(&store, &row));
        let (count, error) = attempts();
        assert_eq!(count, 1);
        assert!(error.unwrap().contains("cut off"));

        OffsiteAttempt::begin(&store, &row)
            .failed("refused")
            .unwrap();
        assert_eq!(attempts(), (2, Some("refused".to_string())));

        OffsiteAttempt::begin(&store, &row).completed();
        assert_eq!(attempts().0, 2, "a completed attempt records no failure");
    }

    #[test]
    fn test_is_path_matching_tracked() {
        let root = Path::new("/workspace");
        let tracked = Path::new(".env");
        let event = Path::new("/workspace/.env");
        assert!(is_path_matching_tracked(event, tracked, root));

        let sub_tracked = Path::new("config/secrets.json");
        let sub_event = Path::new("/workspace/config/secrets.json");
        assert!(is_path_matching_tracked(sub_event, sub_tracked, root));

        let other = Path::new("/workspace/src/main.rs");
        assert!(!is_path_matching_tracked(other, tracked, root));
    }

    #[test]
    fn test_is_ignored_path() {
        assert!(is_ignored_path(Path::new("/workspace/.git/HEAD")));
        assert!(is_ignored_path(Path::new(
            "/workspace/.ciphervault/vault.db"
        )));
        assert!(is_ignored_path(Path::new("/workspace/target/debug/app")));
        assert!(!is_ignored_path(Path::new("/workspace/.env")));
        assert!(!is_ignored_path(Path::new("/workspace/config/key.pem")));
    }
}
