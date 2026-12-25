//! OperatorState: Recovery records and paginated recovery log.

use super::*;

/// Phase timings of one recovery-log append, for the write-path profile
/// (WP9). Returned by
/// [`OperatorState::append_recovery_record_timed`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RecoveryAppendTimings {
    /// Checking for (and restoring) an interrupted log rewrite.
    pub rewrite_check: std::time::Duration,
    /// Scanning the whole log: decoding and verifying existing records
    /// to rebuild the authorization state.
    pub scan: std::time::Duration,
    /// Capacity check, verifying the incoming record and the caller.
    pub verify_incoming: std::time::Duration,
    /// Opening the log, repairing a torn tail if needed, writing the
    /// frame and `sync_all`. Zero when nothing was written.
    pub write_sync: std::time::Duration,
}

/// Authorization state a full scan of one locator log derives: the
/// registered recovery authority and the device keys its certificates
/// authorize. Built record by record, in log order, by
/// [`RecoveryAuthState::absorb`] — the same derivation whether the
/// records come from a scan or from appends this process just made.
#[derive(Clone, Default)]
pub(crate) struct RecoveryAuthState {
    registered_recovery_pk: Option<Vec<u8>>,
    registered_suite: Option<ciphervault_format::Suite>,
    authorized_device_pks: Vec<[u8; 32]>,
    authorized_certificate_pks: Vec<Vec<u8>>,
}

impl RecoveryAuthState {
    /// Folds one stored record into the authorization state, exactly as
    /// the pre-cache scan did: a verifying genesis (re)registers the
    /// recovery authority, and a certificate verifying against the
    /// authority registered *so far* authorizes its device key.
    fn absorb(&mut self, record: &[u8]) {
        if let Ok(genesis) = from_canonical_cbor::<GenesisRecord>(record) {
            if genesis.verify().is_ok() && !genesis.recovery_signing_pk.is_empty() {
                if let Ok(suite) = ciphervault_format::Suite::from_genesis(&genesis) {
                    self.registered_recovery_pk = Some(genesis.recovery_signing_pk.clone());
                    self.registered_suite = Some(suite);
                }
            }
        }
        if let Ok(cert) = from_canonical_cbor::<DeviceCertificate>(record) {
            if let Some(r_pk) = self.registered_recovery_pk.as_ref() {
                if cert.verify(r_pk).is_ok() && !cert.device_signing_pk.is_empty() {
                    if let Ok(ed_key) =
                        ciphervault_crypto::pq::verification_ed25519_half(&cert.device_signing_pk)
                    {
                        if !self.authorized_device_pks.contains(&ed_key) {
                            self.authorized_device_pks.push(ed_key);
                        }
                    }
                    if !self
                        .authorized_certificate_pks
                        .contains(&cert.device_signing_pk)
                    {
                        self.authorized_certificate_pks
                            .push(cert.device_signing_pk.clone());
                    }
                }
            }
        }
    }
}

/// One locator's derived state as of `committed_offset`: the
/// authorization a full scan computed, the digests of the records it
/// saw, and the record count. Only usable while the log on disk is
/// still exactly `committed_offset` bytes long.
#[derive(Clone)]
pub(crate) struct CachedRecoveryAuth {
    auth: RecoveryAuthState,
    present: std::collections::HashSet<[u8; 32]>,
    record_count: usize,
    committed_offset: u64,
}

/// Bounded LRU of derived per-locator authorization state (WP9).
/// Entries are a pure cache: a miss, an eviction or an invalidation
/// only costs a full scan, never a different decision.
#[derive(Default)]
pub(crate) struct RecoveryAuthCache {
    entries: std::collections::HashMap<String, CachedRecoveryAuth>,
    /// Locators from least to most recently used.
    order: std::collections::VecDeque<String>,
}

/// Most locators held in [`RecoveryAuthCache`]. Each entry also holds
/// one digest per record in its log, so the bound caps that too.
const RECOVERY_AUTH_CACHE_LOCATORS: usize = 64;

impl RecoveryAuthCache {
    fn get(&mut self, locator_hex: &str, file_len: u64) -> Option<CachedRecoveryAuth> {
        let entry = self.entries.get(locator_hex)?;
        if entry.committed_offset != file_len {
            return None;
        }
        let entry = entry.clone();
        self.touch(locator_hex);
        Some(entry)
    }

    fn store(&mut self, locator_hex: &str, entry: CachedRecoveryAuth) {
        self.entries.insert(locator_hex.to_string(), entry);
        self.touch(locator_hex);
        while self.entries.len() > RECOVERY_AUTH_CACHE_LOCATORS {
            let Some(evicted) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&evicted);
        }
    }

    fn invalidate(&mut self, locator_hex: &str) {
        self.entries.remove(locator_hex);
        self.order.retain(|locator| locator != locator_hex);
    }

    fn touch(&mut self, locator_hex: &str) {
        self.order.retain(|locator| locator != locator_hex);
        self.order.push_back(locator_hex.to_string());
    }
}

// Test-only crash simulation. A rewrite step that calls `crash_point` returns
// at once when a test names that step, leaving the files exactly as a process
// stopped there would. Every non-test build compiles it to `Ok(())`.
#[cfg(test)]
thread_local! {
    static CRASH_AT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn simulate_crash_at(step: Option<&'static str>) {
    CRASH_AT.with(|at| at.set(step));
}

#[cfg(test)]
fn crash_point(step: &'static str) -> Result<(), String> {
    if CRASH_AT.with(|at| at.get()) == Some(step) {
        return Err(format!("simulated crash at {step}"));
    }
    Ok(())
}

#[cfg(not(test))]
#[inline(always)]
fn crash_point(_step: &'static str) -> Result<(), String> {
    Ok(())
}

impl OperatorState {
    pub fn append_authorized_recovery_record(
        &self,
        locator_hex: &str,
        record: &[u8],
        caller_pk: Option<&[u8; 32]>,
    ) -> Result<u64, String> {
        self.require_voucher_legacy()?;
        let outcome = self.append_authorized_recovery_record_inner(locator_hex, record, caller_pk);
        self.metrics
            .observe_recovery_append(record.len() as u64, outcome.is_ok());
        outcome.map(|(sequence, _timings)| sequence)
    }

    /// Voucher-carrying recovery append: authorizes and charges quota before
    /// touching disk, releases the charge when persistence fails. Appends
    /// always store new bytes, so success never releases. Inner errors keep
    /// the legacy 400 mapping.
    pub fn append_recovery_record_with_voucher(
        &self,
        locator_hex: &str,
        record: &[u8],
        caller_pk: Option<&[u8; 32]>,
        voucher: Option<&WriteVoucher>,
    ) -> Result<u64, StorageError> {
        let charge = self.authorize_write(voucher, record.len() as u64)?;
        let outcome = self.append_authorized_recovery_record_inner(locator_hex, record, caller_pk);
        self.metrics
            .observe_recovery_append(record.len() as u64, outcome.is_ok());
        match outcome {
            Ok((sequence, _timings)) => Ok(sequence),
            Err(e) => {
                // The write error is the true cause; a release-persist
                // failure on top is logged loudly but must not mask it.
                if let Err(release_error) = self.release_write(charge) {
                    eprintln!(
                        "operator voucher release persist failed after write error: {release_error}"
                    );
                }
                Err(StorageError::ServerError {
                    status: 400,
                    message: e,
                })
            }
        }
    }

    fn append_authorized_recovery_record_inner(
        &self,
        locator_hex: &str,
        record: &[u8],
        caller_pk: Option<&[u8; 32]>,
    ) -> Result<(u64, RecoveryAppendTimings), String> {
        if locator_hex.len() != 64 || hex::decode(locator_hex).is_err() {
            return Err("Invalid recovery locator (must be 64 hex characters)".into());
        }
        let limit = max_recovery_record_size();
        if record.len() > limit {
            return Err(format!(
                "Record exceeds maximum size limit of {} bytes",
                limit
            ));
        }

        // The locator lock covers authority/capacity validation and durable append.
        let _stripe_guard = lock_or_recover(self.io_stripe(locator_hex), "io_stripe");
        let log_path = self
            .data_dir
            .join("recovery")
            .join(format!("{}.log", locator_hex));
        let mut timings = RecoveryAppendTimings::default();
        let phase_started = std::time::Instant::now();
        let restored = Self::restore_interrupted_rewrite(&log_path)?;
        timings.rewrite_check = phase_started.elapsed();
        if restored {
            self.invalidate_recovery_auth_cache(locator_hex);
        }
        // Cryptographic Authorization Check
        // Inspect existing records to find registered recovery_signing_pk and
        // authorized device public keys — from the derived cache when the
        // log is still exactly the length that state was derived from,
        // and from a full scan otherwise. Any doubt (a restored log, a
        // length mismatch, a torn tail, a restart) takes the scan.
        let record_digest = compute_digest(record);
        let scan_started = std::time::Instant::now();
        let (auth, record_count, committed_offset, already_present, mut present) = match (!restored)
            .then(|| self.cached_recovery_auth(locator_hex, &log_path))
        {
            Some(Some(cached)) => {
                let already_present = cached.present.contains(&record_digest);
                let auth = cached.auth;
                let present = cached.present;
                (
                    auth,
                    cached.record_count,
                    cached.committed_offset,
                    already_present,
                    present,
                )
            }
            _ => {
                let mut auth = RecoveryAuthState::default();
                let mut present = std::collections::HashSet::new();
                let mut already_present = false;
                let (record_count, committed_offset) = Self::scan_recovery_log(&log_path, |r| {
                    present.insert(compute_digest(r));
                    // Idempotent append: an exact duplicate is already
                    // authorized and already durable, and returns below
                    // without consuming the record budget. It is still
                    // folded into the derived state, so what this scan
                    // caches is what a fresh scan would derive.
                    if r == record {
                        already_present = true;
                    }
                    auth.absorb(r);
                })?;
                (
                    auth,
                    record_count,
                    committed_offset,
                    already_present,
                    present,
                )
            }
        };
        timings.scan = scan_started.elapsed();
        if already_present {
            let write_started = std::time::Instant::now();
            // An idempotent append still repairs a torn tail left by an
            // interrupted write; otherwise the caller would get an "ok" while
            // the log stayed unreadable. A cache hit has already proven the
            // file length equals the committed offset, so on that path this
            // check finds nothing to repair.
            if std::fs::metadata(&log_path)
                .map(|metadata| metadata.len())
                .unwrap_or(0)
                != committed_offset
            {
                let file = OpenOptions::new()
                    .write(true)
                    .open(&log_path)
                    .map_err(|e| e.to_string())?;
                file.set_len(committed_offset)
                    .and_then(|_| file.sync_all())
                    .map_err(|e| e.to_string())?;
            }
            self.store_recovery_auth_cache(
                locator_hex,
                CachedRecoveryAuth {
                    auth,
                    present,
                    record_count,
                    committed_offset,
                },
            );
            timings.write_sync = write_started.elapsed();
            return Ok((record_count as u64, timings));
        }
        // Keep the as-scanned state so a successful append below can fold
        // the new record into it for the cache, and verify the incoming
        // record against the same fields a full scan produced.
        let mut auth_after_scan = auth.clone();
        let RecoveryAuthState {
            registered_recovery_pk,
            registered_suite,
            authorized_device_pks,
            authorized_certificate_pks,
        } = auth;
        let verify_started = std::time::Instant::now();
        let next_bytes = committed_offset.saturating_add(4 + record.len() as u64);
        if record_count >= MAX_RECORDS_PER_LOCATOR || next_bytes > MAX_RECOVERY_LOG_BYTES {
            return Err(format!(
                "Locator recovery log capacity exceeded: {record_count}/{MAX_RECORDS_PER_LOCATOR} records, {next_bytes}/{MAX_RECOVERY_LOG_BYTES} bytes; compact or retire old snapshots before pushing again"
            ));
        }

        // Verify incoming record against authority
        let mut is_authorized = false;
        // Set when the record is a same-root v1 -> CV-PQ-1 genesis transition.
        let mut pq_genesis_transition = false;

        // 1. GenesisRecord: must be signed by the recovery authority. A v2
        // genesis may transition an existing v1 locator when its CVSP Ed25519
        // half is the registered v1 recovery key (same offline root R).
        if let Ok(genesis) = from_canonical_cbor::<GenesisRecord>(record) {
            if genesis.verify().is_ok() && !genesis.recovery_signing_pk.is_empty() {
                match registered_recovery_pk.as_ref() {
                    Some(existing_pk) if existing_pk == &genesis.recovery_signing_pk => {
                        is_authorized = true;
                    }
                    Some(existing_pk) => {
                        let pq_suite = ciphervault_format::Suite::from_genesis(&genesis)
                            .is_ok_and(|suite| suite.is_pq());
                        let same_root = ciphervault_crypto::pq::verification_ed25519_half(
                            &genesis.recovery_signing_pk,
                        )
                        .map(|ed| ed.as_slice() == existing_pk.as_slice())
                        .unwrap_or(false);
                        if pq_suite && existing_pk.len() == 32 && same_root {
                            is_authorized = true;
                            pq_genesis_transition = true;
                        }
                    }
                    None => is_authorized = true,
                }
            }
        }

        // 2. DeviceCertificate: Must be signed by registered recovery authority (r_pk)
        if !is_authorized {
            if let Ok(cert) = from_canonical_cbor::<DeviceCertificate>(record) {
                if registered_suite.is_some_and(|suite| suite.accepts_certificate(cert.version))
                    && !cert.device_signing_pk.is_empty()
                {
                    if let Some(r_pk) = registered_recovery_pk.as_ref() {
                        if cert.verify(r_pk).is_ok() {
                            is_authorized = true;
                        }
                    }
                }
            }
        }

        // 3. HeadRecord: Must be signed by an authorized device key or recovery authority
        if !is_authorized {
            if let Ok(head) = from_canonical_cbor::<HeadRecord>(record) {
                if head.validate_version_and_generation().is_ok()
                    && head.snapshot_id.len() == 32
                    && registered_suite.is_some_and(|suite| suite.accepts_head(head.version))
                {
                    let pq_suite = registered_suite.is_some_and(|suite| suite.is_pq());
                    let head_key = |authority: &[u8]| -> Option<Vec<u8>> {
                        if pq_suite {
                            Some(authority.to_vec())
                        } else {
                            ciphervault_crypto::pq::verification_ed25519_half(authority)
                                .ok()
                                .map(|key| key.to_vec())
                        }
                    };
                    for cert_pk in &authorized_certificate_pks {
                        if let Some(key) = head_key(cert_pk) {
                            if head.verify(&key).is_ok() {
                                is_authorized = true;
                                break;
                            }
                        }
                    }
                    if !is_authorized {
                        if let Some(r_pk) = registered_recovery_pk.as_ref() {
                            if let Some(key) = head_key(r_pk) {
                                if head.verify(&key).is_ok() {
                                    is_authorized = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. EpochEnvelope: Must be signed by an authorized device key or recovery authority
        if !is_authorized {
            if let Ok(envelope) = from_canonical_cbor::<EpochEnvelope>(record) {
                if registered_suite.is_some_and(|suite| suite.accepts_envelope(envelope.version))
                    && envelope.recipient_fingerprint.len() == 32
                {
                    let pq_suite = registered_suite.is_some_and(|suite| suite.is_pq());
                    let envelope_key = |authority: &[u8]| -> Option<Vec<u8>> {
                        if pq_suite {
                            Some(authority.to_vec())
                        } else {
                            ciphervault_crypto::pq::verification_ed25519_half(authority)
                                .ok()
                                .map(|key| key.to_vec())
                        }
                    };
                    for cert_pk in &authorized_certificate_pks {
                        if let Some(key) = envelope_key(cert_pk) {
                            if envelope.verify(&key).is_ok() {
                                is_authorized = true;
                                break;
                            }
                        }
                    }
                    if !is_authorized {
                        if let Some(r_pk) = registered_recovery_pk.as_ref() {
                            if let Some(key) = envelope_key(r_pk) {
                                if envelope.verify(&key).is_ok() {
                                    is_authorized = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. SnapshotRecord: Must be signed by an authorized device key or recovery authority
        if !is_authorized {
            if let Ok(snap) = from_canonical_cbor::<SnapshotRecord>(record) {
                if registered_suite.is_some_and(|suite| suite.accepts_snapshot(snap.version)) {
                    let pq_suite = registered_suite.is_some_and(|suite| suite.is_pq());
                    let snapshot_key = |authority: &[u8]| -> Option<Vec<u8>> {
                        if pq_suite {
                            Some(authority.to_vec())
                        } else {
                            ciphervault_crypto::pq::verification_ed25519_half(authority)
                                .ok()
                                .map(|key| key.to_vec())
                        }
                    };
                    for cert_pk in &authorized_certificate_pks {
                        if let Some(key) = snapshot_key(cert_pk) {
                            if snap.verify(&key).is_ok() {
                                is_authorized = true;
                                break;
                            }
                        }
                    }
                    if !is_authorized {
                        if let Some(r_pk) = registered_recovery_pk.as_ref() {
                            if let Some(key) = snapshot_key(r_pk) {
                                if snap.verify(&key).is_ok() {
                                    is_authorized = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        if !is_authorized {
            return Err("Record failed cryptographic authorization against registered vault recovery key or authorized device certificate".into());
        }

        // Caller authorization check:
        // Once recovery authority is registered, any caller modifying the log MUST be either
        // the recovery authority or one of the certified device public keys.
        if let Some(c_pk) = caller_pk {
            if let Some(r_pk) = registered_recovery_pk.as_ref() {
                let recovery_ed_key = ciphervault_crypto::pq::verification_ed25519_half(r_pk).ok();
                let newly_certified_pk = if let Ok(cert) =
                    from_canonical_cbor::<DeviceCertificate>(record)
                {
                    if cert.verify(r_pk).is_ok() {
                        ciphervault_crypto::pq::verification_ed25519_half(&cert.device_signing_pk)
                            .ok()
                    } else {
                        None
                    }
                } else {
                    None
                };

                // A same-root PQ genesis is signed by the recovery authority
                // itself, like a first genesis (never caller-checked). `migrate
                // pq` sends it from the new device's session, which only the
                // next record, the PQ certificate, can authorize.
                let is_trusted_caller = pq_genesis_transition
                    || recovery_ed_key.as_ref() == Some(c_pk)
                    || authorized_device_pks.contains(c_pk)
                    || newly_certified_pk.as_ref() == Some(c_pk);
                if !is_trusted_caller {
                    return Err(
                        "Caller session key is not authorized for this vault locator".into(),
                    );
                }
            }
        }

        timings.verify_incoming = verify_started.elapsed();
        let write_started = std::time::Instant::now();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&log_path)
            .map_err(|e| e.to_string())?;

        // Discard only the incomplete final frame left by an interrupted write.
        // Valid acknowledged frames are kept; oversized/corrupt frames fail closed.
        if file.metadata().map_err(|e| e.to_string())?.len() != committed_offset {
            file.set_len(committed_offset)
                .and_then(|_| file.sync_all())
                .map_err(|e| e.to_string())?;
        }
        file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;

        // Format: [4 bytes length prefix in big endian][record bytes]
        let len = (record.len() as u32).to_be_bytes();
        let original_len = file.metadata().map_err(|e| e.to_string())?.len();
        if let Err(e) = file
            .write_all(&len)
            .and_then(|_| file.write_all(record))
            .and_then(|_| file.sync_all())
        {
            let _ = file.set_len(original_len);
            let _ = file.sync_all();
            return Err(e.to_string());
        }

        timings.write_sync = write_started.elapsed();
        // Fold the record just durably appended into the derived state,
        // exactly as a rescan would derive it, and cache the result.
        auth_after_scan.absorb(record);
        present.insert(record_digest);
        self.store_recovery_auth_cache(
            locator_hex,
            CachedRecoveryAuth {
                auth: auth_after_scan,
                present,
                record_count: record_count + 1,
                committed_offset: committed_offset + 4 + record.len() as u64,
            },
        );
        Ok((record_count as u64 + 1, timings))
    }

    pub fn append_recovery_record(&self, locator_hex: &str, record: &[u8]) -> Result<u64, String> {
        self.append_authorized_recovery_record(locator_hex, record, None)
    }

    /// Like [`Self::append_recovery_record`], plus per-phase timings.
    /// For the write-path profile (WP9); authorization and durability are
    /// unchanged.
    #[doc(hidden)]
    pub fn append_recovery_record_timed(
        &self,
        locator_hex: &str,
        record: &[u8],
    ) -> Result<(u64, RecoveryAppendTimings), String> {
        self.require_voucher_legacy()?;
        let outcome = self.append_authorized_recovery_record_inner(locator_hex, record, None);
        self.metrics
            .observe_recovery_append(record.len() as u64, outcome.is_ok());
        outcome
    }

    /// The cached authorization for `locator_hex`, if one is held and the
    /// log on disk is still exactly the length it was derived from. The
    /// caller holds the locator stripe, so no append races the length.
    fn cached_recovery_auth(
        &self,
        locator_hex: &str,
        log_path: &std::path::Path,
    ) -> Option<CachedRecoveryAuth> {
        let file_len = match std::fs::metadata(log_path) {
            Ok(metadata) => metadata.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(_) => return None,
        };
        lock_or_recover(&self.recovery_auth_cache, "recovery_auth_cache").get(locator_hex, file_len)
    }

    fn store_recovery_auth_cache(&self, locator_hex: &str, entry: CachedRecoveryAuth) {
        lock_or_recover(&self.recovery_auth_cache, "recovery_auth_cache").store(locator_hex, entry);
    }

    /// Drops any derived state for `locator_hex`. Called whenever
    /// anything rewrites, restores or deletes from its log other than an
    /// append this process then folds into the cache itself.
    fn invalidate_recovery_auth_cache(&self, locator_hex: &str) {
        lock_or_recover(&self.recovery_auth_cache, "recovery_auth_cache").invalidate(locator_hex);
    }

    /// Compact the locator log to the records committed to by a
    /// recovery-key-signed `CompactedRecoveryLog`.
    ///
    /// The commitment is self-authenticating: it must verify against the
    /// recovery authority already registered in the log. Every retained CID
    /// must exist in the current log exactly once, and the retained set must
    /// include the registered genesis record. The compacted log is written to
    /// a temporary file, the live log is copied to `<locator>.pre-compact`,
    /// and one rename then replaces the live log, so the locator has a log at
    /// every instant (COMPACT-01).
    pub fn compact_recovery_log(
        &self,
        locator_hex: &str,
        record: &[u8],
    ) -> Result<(u64, u64), String> {
        use ciphervault_format::{
            compute_digest, from_canonical_cbor, CompactedRecoveryLog, GenesisRecord, HeadRecord,
            Suite,
        };
        use std::collections::HashSet;

        if locator_hex.len() != 64 || hex::decode(locator_hex).is_err() {
            return Err("Invalid recovery locator (must be 64 hex characters)".into());
        }
        let commitment: CompactedRecoveryLog = from_canonical_cbor(record)
            .map_err(|e| format!("invalid compaction commitment: {e}"))?;
        let log_path = self
            .data_dir
            .join("recovery")
            .join(format!("{locator_hex}.log"));
        let _guard = lock_or_recover(self.io_stripe(locator_hex), "io_stripe");
        // Compaction rewrites the log; derived authorization is dropped
        // whether or not this attempt then succeeds.
        self.invalidate_recovery_auth_cache(locator_hex);

        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut registered_pk: Option<Vec<u8>> = None;
        let mut registered_suite: Option<Suite> = None;
        let mut genesis_vault: Option<Vec<u8>> = None;
        Self::restore_interrupted_rewrite(&log_path)?;
        let (record_count, committed_offset) = Self::scan_recovery_log(&log_path, |r| {
            records.push(r.to_vec());
            if let Ok(genesis) = from_canonical_cbor::<GenesisRecord>(r) {
                if genesis.verify().is_ok() {
                    if let Ok(suite) = Suite::from_genesis(&genesis) {
                        registered_pk = Some(genesis.recovery_signing_pk.clone());
                        registered_suite = Some(suite);
                        genesis_vault = Some(genesis.vault_id.clone());
                    }
                }
            }
        })?;
        let recovery_pk = registered_pk.ok_or("No registered recovery authority")?;
        let suite = registered_suite.ok_or("No registered recovery suite")?;
        if commitment.vault_id.as_slice() != genesis_vault.as_deref().unwrap_or(&[]) {
            return Err("Compaction commitment vault does not match the log".into());
        }
        commitment
            .verify(&recovery_pk)
            .map_err(|e| format!("invalid compaction signature: {e}"))?;
        if !suite.accepts_compacted(commitment.version) {
            return Err("Compaction commitment suite mismatch".into());
        }

        let mut retained_cids: HashSet<&[u8]> = HashSet::new();
        for cid in &commitment.retained_record_cids {
            if !retained_cids.insert(cid.as_slice()) {
                return Err("Compaction commitment repeats a retained CID".into());
            }
        }

        // Replay guard: the commitment must retain the most recently appended
        // head. Otherwise an old (but validly signed) commitment could be
        // replayed to drop newer heads and roll the log back.
        let mut latest_head_cid: Option<[u8; 32]> = None;
        for r in &records {
            if from_canonical_cbor::<HeadRecord>(r).is_ok() {
                latest_head_cid = Some(compute_digest(r));
            }
        }
        if let Some(head_cid) = latest_head_cid {
            if !retained_cids.contains(head_cid.as_slice()) {
                return Err("Compaction commitment must retain the latest head".into());
            }
        }

        // Keep the retained records in their original log order. Duplicate
        // record bytes appear at most once in the new log.
        let mut new_records: Vec<Vec<u8>> = Vec::new();
        let mut found: HashSet<[u8; 32]> = HashSet::new();
        let mut keeps_genesis = false;
        for r in &records {
            let cid = compute_digest(r);
            if retained_cids.contains(cid.as_slice()) && found.insert(cid) {
                if let Ok(genesis) = from_canonical_cbor::<GenesisRecord>(r) {
                    keeps_genesis = genesis.recovery_signing_pk == recovery_pk;
                }
                new_records.push(r.clone());
            }
        }
        if found.len() != retained_cids.len() {
            return Err("Compaction commitment references a record not in the log".into());
        }
        if !keeps_genesis {
            return Err("Compaction commitment must retain the registered genesis".into());
        }

        new_records.push(record.to_vec());
        let new_bytes: u64 = new_records.iter().map(|r| 4 + r.len() as u64).sum();
        if new_records.len() > MAX_RECORDS_PER_LOCATOR || new_bytes > MAX_RECOVERY_LOG_BYTES {
            return Err("Compaction result exceeds the log limits".into());
        }
        if new_records.len() >= record_count && new_bytes >= committed_offset {
            return Err("Compaction would not reduce the log".into());
        }

        let tmp_path = log_path.with_extension("compact.tmp");
        let backup_path = log_path.with_extension("pre-compact");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| e.to_string())?;
            for r in &new_records {
                let len = (r.len() as u32).to_be_bytes();
                file.write_all(&len)
                    .and_then(|_| file.write_all(r))
                    .map_err(|e| e.to_string())?;
            }
            file.sync_all().map_err(|e| e.to_string())?;
        }
        crash_point("compact:wrote-new-log")?;
        // Keep the rollback copy by copying the live log, never by moving it.
        // The locator then has a log at every instant, and a crash at any
        // step leaves it serving the old log or the new one (COMPACT-01).
        if let Err(e) = Self::copy_durably(&log_path, &backup_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("keeping the pre-compact copy of the log: {e}"));
        }
        crash_point("compact:kept-rollback-copy")?;
        // One rename replaces the live log, as expiry does.
        if let Err(e) = fs::rename(&tmp_path, &log_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
        crate::log_store::sync_parent_dir(&log_path);
        Ok((new_records.len() as u64, new_bytes))
    }

    /// Copies `from` over `to` and flushes the copy to disk.
    fn copy_durably(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        fs::copy(from, to)?;
        OpenOptions::new().write(true).open(to)?.sync_all()
    }

    /// Puts back a locator log that an older release left between the two
    /// renames of a rewrite. Releases up to 1.0.38 moved the live log to
    /// `<locator>.pre-compact` (compaction) or `<locator>.pre-expire` (expiry)
    /// before installing the rewritten log, so a crash in between left no log.
    /// The locator then read as empty: any genesis could register a new
    /// recovery authority over it, and that authority's next expiry deleted
    /// the copy. With the log missing and exactly one copy present, that copy
    /// is the log as it stood when the rewrite began, and it goes back in
    /// place. With both present nothing on disk says which is newer, so the
    /// locator stays closed until an operator restores one by hand. Callers
    /// hold the locator stripe.
    /// Returns whether a rollback copy was put back in place, so callers
    /// can drop state derived from the log that was there before.
    fn restore_interrupted_rewrite(log_path: &std::path::Path) -> Result<bool, String> {
        match fs::symlink_metadata(log_path) {
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        let copies: Vec<(&str, std::path::PathBuf)> = ["pre-compact", "pre-expire"]
            .into_iter()
            .map(|extension| (extension, log_path.with_extension(extension)))
            .filter(|(_, copy)| copy.exists())
            .collect();
        match copies.as_slice() {
            [] => Ok(false),
            [(extension, copy)] => {
                fs::rename(copy, log_path).map_err(|e| {
                    format!("restoring the recovery log from its {extension} copy: {e}")
                })?;
                crate::log_store::sync_parent_dir(log_path);
                eprintln!(
                    "recovery log {} restored from its {extension} copy, left by an interrupted rewrite",
                    log_path.display()
                );
                Ok(true)
            }
            _ => {
                eprintln!(
                    "recovery log {} is missing and both its pre-compact and pre-expire copies exist; restore the right one by hand",
                    log_path.display()
                );
                Err("The recovery log for this locator is missing and both of its rollback copies exist; an operator must restore the right one by hand".into())
            }
        }
    }

    /// Apply a recovery-authority-signed `ExpiryCommitment`.
    ///
    /// Envelopes named by CID are removed from the log, objects are tombstoned
    /// before their bytes are deleted, and the commitment is appended for
    /// audit. The operator refuses to retire the active head, the genesis, any
    /// certificate, any head, or any record that is not an envelope. The log
    /// is replaced without keeping a rollback copy, and `.pre-expire`,
    /// `.pre-compact` and temporary rewrite files are removed on every call,
    /// so no copy of a deleted envelope stays under the recovery directory.
    /// Returns a signed receipt bound to the locator and the commitment CID.
    pub fn expire_recovery_records(
        &self,
        locator_hex: &str,
        record: &[u8],
    ) -> Result<ciphervault_format::ExpiryReceipt, String> {
        use ciphervault_format::{
            compute_digest, from_canonical_cbor, DeviceCertificate, EpochEnvelope,
            ExpiryCommitment, ExpiryReceipt, GenesisRecord, HeadRecord, Suite,
        };
        use std::collections::HashSet;

        if locator_hex.len() != 64 || hex::decode(locator_hex).is_err() {
            return Err("Invalid recovery locator (must be 64 hex characters)".into());
        }
        let commitment: ExpiryCommitment =
            from_canonical_cbor(record).map_err(|e| format!("invalid expiry commitment: {e}"))?;
        let log_path = self
            .data_dir
            .join("recovery")
            .join(format!("{locator_hex}.log"));
        let _guard = lock_or_recover(self.io_stripe(locator_hex), "io_stripe");
        // Expiry rewrites the log; derived authorization is dropped
        // whether or not this attempt then succeeds.
        self.invalidate_recovery_auth_cache(locator_hex);

        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut registered_pk: Option<Vec<u8>> = None;
        let mut registered_suite: Option<Suite> = None;
        let mut genesis_vault: Option<Vec<u8>> = None;
        Self::restore_interrupted_rewrite(&log_path)?;
        let (_record_count, _committed_offset) = Self::scan_recovery_log(&log_path, |r| {
            records.push(r.to_vec());
            if let Ok(genesis) = from_canonical_cbor::<GenesisRecord>(r) {
                if genesis.verify().is_ok() {
                    if let Ok(suite) = Suite::from_genesis(&genesis) {
                        registered_pk = Some(genesis.recovery_signing_pk.clone());
                        registered_suite = Some(suite);
                        genesis_vault = Some(genesis.vault_id.clone());
                    }
                }
            }
        })?;
        let recovery_pk = registered_pk.ok_or("No registered recovery authority")?;
        let suite = registered_suite.ok_or("No registered recovery suite")?;
        let vault = genesis_vault.ok_or("No registered genesis vault")?;
        if commitment.vault_id != vault {
            return Err("Expiry commitment vault does not match the log".into());
        }
        if commitment.locator.as_slice() != hex::decode(locator_hex).map_err(|e| e.to_string())? {
            return Err("Expiry commitment locator does not match the request".into());
        }
        commitment
            .verify(&recovery_pk)
            .map_err(|e| format!("invalid expiry signature: {e}"))?;
        if !suite.accepts_expiry(commitment.version) {
            return Err("Expiry commitment suite mismatch".into());
        }

        let mut active_head_snapshot: Option<Vec<u8>> = None;
        let mut genesis_cids: HashSet<[u8; 32]> = HashSet::new();
        let mut certificate_cids: HashSet<[u8; 32]> = HashSet::new();
        let mut head_cids: HashSet<[u8; 32]> = HashSet::new();
        let mut present_envelopes: HashSet<[u8; 32]> = HashSet::new();
        for r in &records {
            let cid = compute_digest(r);
            if let Ok(genesis) = from_canonical_cbor::<GenesisRecord>(r) {
                if genesis.verify().is_ok() {
                    genesis_cids.insert(cid);
                }
            } else if from_canonical_cbor::<DeviceCertificate>(r).is_ok() {
                certificate_cids.insert(cid);
            } else if let Ok(head) = from_canonical_cbor::<HeadRecord>(r) {
                active_head_snapshot = Some(head.snapshot_id);
                head_cids.insert(cid);
            } else if from_canonical_cbor::<EpochEnvelope>(r).is_ok() {
                present_envelopes.insert(cid);
            }
        }
        if let Some(active) = &active_head_snapshot {
            if commitment.snapshot_ids.iter().any(|id| id == active) {
                return Err("Expiry commitment must not retire the active head".into());
            }
        }

        let mut requested_envelopes: HashSet<[u8; 32]> = HashSet::new();
        for cid in &commitment.envelope_cids {
            let cid: [u8; 32] = cid
                .as_slice()
                .try_into()
                .map_err(|_| "Expiry commitment has a malformed envelope CID")?;
            if genesis_cids.contains(&cid)
                || certificate_cids.contains(&cid)
                || head_cids.contains(&cid)
            {
                return Err("Expiry commitment names an authority record".into());
            }
            let exists = records.iter().any(|r| compute_digest(r) == cid);
            if exists && !present_envelopes.contains(&cid) {
                return Err("Expiry commitment names a non-envelope record".into());
            }
            requested_envelopes.insert(cid);
        }

        // Delete objects first: tombstoning is idempotent, so a later log
        // failure leaves no bytes behind and a retry completes the log work.
        let mut deleted_objects = Vec::new();
        let mut already_absent = Vec::new();
        for cid in &commitment.object_cids {
            if self.delete_object(&hex::encode(cid))? {
                deleted_objects.push(cid.clone());
            } else {
                already_absent.push(cid.clone());
            }
        }
        // Flush the removals even when every object was already absent: an
        // earlier attempt may have removed them and stopped before this sync.
        if !commitment.object_cids.is_empty() {
            crate::log_store::sync_dir(&self.data_dir.join("objects"))
                .map_err(|e| format!("syncing the object directory: {e}"))?;
        }

        let commitment_cid = compute_digest(record);
        let mut new_records: Vec<Vec<u8>> = Vec::new();
        let mut deleted_envelopes: Vec<Vec<u8>> = Vec::new();
        let mut commitment_present = false;
        for r in &records {
            let cid = compute_digest(r);
            if cid == commitment_cid {
                commitment_present = true;
            }
            if requested_envelopes.contains(&cid) && present_envelopes.contains(&cid) {
                deleted_envelopes.push(cid.to_vec());
                continue;
            }
            new_records.push(r.clone());
        }
        for cid in &commitment.envelope_cids {
            let cid: [u8; 32] = cid
                .as_slice()
                .try_into()
                .map_err(|_| "Expiry commitment has a malformed envelope CID")?;
            if !present_envelopes.contains(&cid) {
                already_absent.push(cid.to_vec());
            }
        }
        already_absent.sort();
        already_absent.dedup();
        if !commitment_present {
            new_records.push(record.to_vec());
        }

        let log_changed = !deleted_envelopes.is_empty() || !commitment_present;
        if log_changed {
            let new_bytes: u64 = new_records.iter().map(|r| 4 + r.len() as u64).sum();
            if new_records.len() > MAX_RECORDS_PER_LOCATOR || new_bytes > MAX_RECOVERY_LOG_BYTES {
                return Err("Expiry result exceeds the log limits".into());
            }
            let tmp_path = log_path.with_extension("expire.tmp");
            {
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&tmp_path)
                    .map_err(|e| e.to_string())?;
                for r in &new_records {
                    let len = (r.len() as u32).to_be_bytes();
                    file.write_all(&len)
                        .and_then(|_| file.write_all(r))
                        .map_err(|e| e.to_string())?;
                }
                file.sync_all().map_err(|e| e.to_string())?;
            }
            // Replace the log in one rename. A rollback copy of the old log
            // would keep the expired envelope bytes on disk after the receipt
            // reports them deleted.
            if let Err(e) = fs::rename(&tmp_path, &log_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.to_string());
            }
        }
        // Every call, an idempotent retry included, removes the copies that
        // can still hold expired envelope bytes: the `.pre-expire` copy older
        // releases kept, a `.pre-compact` copy taken before this expiry, and
        // temporary files from an interrupted rewrite. A failure is an error,
        // so no receipt claims a deletion this disk does not reflect.
        for extension in ["pre-expire", "pre-compact", "expire.tmp", "compact.tmp"] {
            match fs::remove_file(log_path.with_extension(extension)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("removing the {extension} copy of the log: {e}")),
            }
        }
        // Until the directory itself is flushed, a power loss can bring back
        // the old log or a removed copy. The receipt is a signed promise that
        // they are gone, so it waits for this sync, on retries too.
        crate::log_store::sync_dir(&self.data_dir.join("recovery"))
            .map_err(|e| format!("syncing the recovery directory: {e}"))?;

        let mut receipt = ExpiryReceipt {
            version: commitment.version,
            suite: None,
            operator_id: self.operator_id.clone(),
            locator: commitment.locator.clone(),
            commitment_cid: commitment_cid.to_vec(),
            deleted_envelopes,
            deleted_objects,
            already_absent,
            created_at_utc: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            signature: Vec::new(),
        };
        if suite.is_pq() {
            receipt
                .sign_pq(&self.hybrid_signing_key)
                .map_err(|e| format!("signing expiry receipt: {e}"))?;
        } else {
            receipt
                .sign(&self.signing_key)
                .map_err(|e| format!("signing expiry receipt: {e}"))?;
        }
        Ok(receipt)
    }

    pub fn get_recovery_records(&self, locator_hex: &str) -> Vec<Vec<u8>> {
        let records = self.get_recovery_records_inner(locator_hex);
        self.metrics.observe_recovery_read(&records);
        records
    }

    fn get_recovery_records_inner(&self, locator_hex: &str) -> Vec<Vec<u8>> {
        if locator_hex.len() != 64 || hex::decode(locator_hex).is_err() {
            return Vec::new();
        }
        let _stripe_guard = lock_or_recover(self.io_stripe(locator_hex), "io_stripe");
        let log_path = self
            .data_dir
            .join("recovery")
            .join(format!("{}.log", locator_hex));
        match Self::restore_interrupted_rewrite(&log_path) {
            Ok(true) => self.invalidate_recovery_auth_cache(locator_hex),
            Ok(false) => {}
            Err(_) => return Vec::new(),
        }
        let mut out = Vec::new();
        if Self::scan_recovery_log(&log_path, |record| out.push(record.to_vec())).is_err() {
            return Vec::new();
        }
        out
    }

    /// Read one frame at a time; callers hold the locator stripe. An incomplete
    /// tail returns the last committed offset for append-time crash recovery.
    fn scan_recovery_log(
        path: &std::path::Path,
        mut visit: impl FnMut(&[u8]),
    ) -> Result<(usize, u64), String> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(e) => return Err(e.to_string()),
        };
        if file.metadata().map_err(|e| e.to_string())?.len() > MAX_RECOVERY_LOG_BYTES {
            return Err("Recovery log exceeds byte limit".into());
        }
        let mut reader = std::io::BufReader::new(file);
        let mut count = 0;
        let mut offset = 0;
        loop {
            let mut prefix = [0u8; 4];
            match reader.read_exact(&mut prefix) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok((count, offset))
                }
                Err(e) => return Err(e.to_string()),
            }
            let len = u32::from_be_bytes(prefix) as usize;
            if len == 0 || len > max_recovery_record_size() {
                return Err("Invalid recovery record length".into());
            }
            let mut record = vec![0; len];
            match reader.read_exact(&mut record) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok((count, offset))
                }
                Err(e) => return Err(e.to_string()),
            }
            visit(&record);
            count += 1;
            offset += 4 + len as u64;
            if count > MAX_RECORDS_PER_LOCATOR {
                return Err("Recovery log exceeds record limit".into());
            }
        }
    }

    pub fn get_recovery_page(
        &self,
        locator_hex: &str,
        cursor: u64,
    ) -> Result<RecoveryPage, String> {
        if hex::decode(locator_hex).map(|bytes| bytes.len()) != Ok(32) {
            return Err("Invalid recovery locator".into());
        }
        let _stripe_guard = lock_or_recover(self.io_stripe(locator_hex), "io_stripe");
        let path = self
            .data_dir
            .join("recovery")
            .join(format!("{locator_hex}.log"));
        if Self::restore_interrupted_rewrite(&path)? {
            self.invalidate_recovery_auth_cache(locator_hex);
        }
        let mut file = match fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && cursor == 0 => {
                return Ok(RecoveryPage {
                    records: Vec::new(),
                    next_cursor: None,
                })
            }
            Err(e) => return Err(e.to_string()),
        };
        let end = file.metadata().map_err(|e| e.to_string())?.len();
        if end > MAX_RECOVERY_LOG_BYTES || cursor > end {
            return Err("Invalid recovery cursor or oversized log".into());
        }
        file.seek(SeekFrom::Start(cursor))
            .map_err(|e| e.to_string())?;
        let mut offset = cursor;
        let mut bytes = 0;
        let mut records = Vec::new();
        while offset < end {
            let mut prefix = [0u8; 4];
            file.read_exact(&mut prefix)
                .map_err(|_| "Incomplete recovery log tail; repair required")?;
            let len = u32::from_be_bytes(prefix) as usize;
            if len == 0 || len > max_recovery_record_size() || offset + 4 + len as u64 > end {
                return Err("Invalid or incomplete recovery record".into());
            }
            if bytes + len > RECOVERY_PAGE_BYTES && !records.is_empty() {
                break;
            }
            let mut record = vec![0; len];
            file.read_exact(&mut record).map_err(|e| e.to_string())?;
            offset += 4 + len as u64;
            bytes += len;
            records.push(record);
        }
        self.metrics.observe_recovery_read(&records);
        Ok(RecoveryPage {
            records,
            next_cursor: (offset < end).then_some(offset),
        })
    }
}
